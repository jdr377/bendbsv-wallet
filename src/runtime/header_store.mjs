import * as consumer from '@bendbsv/core/consumer';

export class HeaderChainError extends Error {
  constructor(status, message = `Bend header-chain error: ${status}`) {
    super(message);
    this.name = 'HeaderChainError';
    this.status = status;
  }
}

/* Browser- and Node-safe byte/hex helpers (zero node:buffer dependency). */
export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; ++i) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new HeaderChainError('bad-argument', 'invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; ++i) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; ++i) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function beBytesToBigInt(bytes) {
  let n = 0n;
  for (let i = 0; i < bytes.length; ++i) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

function bigIntToBeBytes32(value) {
  const out = new Uint8Array(32);
  let v = value;
  for (let i = 31; i >= 0; --i) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function cloneTip(tip) {
  return {
    height: tip.height,
    headerId: tip.headerId.slice(),
    cumulativeWork: tip.cumulativeWork.slice(),
  };
}

function sameTip(a, b) {
  return a.height === b.height && bytesEqual(a.headerId, b.headerId) &&
    bytesEqual(a.cumulativeWork, b.cumulativeWork);
}

function validateCheckpoint(cp) {
  if (!cp || typeof cp !== 'object') {
    throw new HeaderChainError('bad-argument', 'checkpoint must be an object');
  }
  if (typeof cp.height !== 'bigint' || cp.height < 0n) {
    throw new HeaderChainError('bad-argument', 'checkpoint.height must be a non-negative bigint');
  }
  if (!(cp.headerId instanceof Uint8Array) || cp.headerId.length !== 32) {
    throw new HeaderChainError('bad-argument', 'checkpoint.headerId must be 32 bytes');
  }
  if (!(cp.cumulativeWork instanceof Uint8Array) || cp.cumulativeWork.length !== 32) {
    throw new HeaderChainError('bad-argument', 'checkpoint.cumulativeWork must be 32 bytes');
  }
  if (cp.header != null) {
    if (!(cp.header instanceof Uint8Array) || cp.header.length !== 80) {
      throw new HeaderChainError('bad-argument', 'checkpoint.header must be 80 bytes when provided');
    }
    const hashed = consumer.hash256(cp.header);
    if (hashed.status !== 'ok') {
      throw new HeaderChainError(hashed.status, `checkpoint header hash failed: ${hashed.status}`);
    }
    if (!bytesEqual(hashed.digest, cp.headerId)) {
      throw new HeaderChainError('invalid-receipt', 'checkpoint.header hash does not match checkpoint.headerId');
    }
  }
  return {
    height: cp.height,
    headerId: cp.headerId.slice(),
    cumulativeWork: cp.cumulativeWork.slice(),
    header: cp.header ? cp.header.slice() : null,
  };
}

/**
 * Bitcoin SV / Bitcoin mainnet genesis block (height 0).
 * headerId is in internal wire byte order (display order reversed).
 */
export const MAINNET_GENESIS_CHECKPOINT = Object.freeze({
  height: 0n,
  header: hexToBytes(
    '01000000' +
    '0000000000000000000000000000000000000000000000000000000000000000' +
    '3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a' +
    '29ab5f49ffff001d1dac2b7c'
  ),
  headerId: hexToBytes('6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000'),
  cumulativeWork: hexToBytes('0000000000000000000000000000000000000000000000000000000100010001'),
});

// The opaque state begins with the 72-byte Bend chain tip and its wire version.
export function mainnetStateMatchesTip(state, tip) {
  if (!(state instanceof Uint8Array)) return false;
  if (tip.height === 0n) return state.length === 0 && sameTip(tip, MAINNET_GENESIS_CHECKPOINT);
  const count = tip.height >= 146n ? 147 : Number(tip.height) + 1;
  return state.length === 77 + count * 40 && state[72] === 1 &&
    new DataView(state.buffer, state.byteOffset, state.byteLength).getBigUint64(0, true) === tip.height &&
    bytesEqual(state.subarray(8, 40), tip.headerId) &&
    bytesEqual(state.subarray(40, 72), tip.cumulativeWork);
}

/** Genesis stores verify the mainnet schedule. Explicit checkpoints use anchored PoW. */
export class VerifiedHeaderStore {
  constructor({ backend, checkpoint = MAINNET_GENESIS_CHECKPOINT } = {}) {
    if (!backend || typeof backend.load !== 'function' ||
        (typeof backend.save !== 'function' && typeof backend.commit !== 'function')) {
      throw new HeaderChainError('bad-argument', 'VerifiedHeaderStore requires a persistence backend');
    }
    this._backend = backend;
    this._initialCheckpoint = validateCheckpoint(checkpoint);
    this._loaded = false;
    this._loading = null;
    this._checkpoint = null;
    this._tip = null;
    this._mainnetState = null;
    /** @type {Map<bigint, { height: bigint, header: Uint8Array, headerId: Uint8Array, cumulativeWork: Uint8Array | null }>} */
    this._headers = new Map();
    /** @type {Map<string, bigint>} */
    this._byHash = new Map();
    /** @type {Set<(ev: unknown) => void>} */
    this._reorgListeners = new Set();
    this._lockChain = Promise.resolve();
  }

  _withLock(fn) {
    const run = this._lockChain.then(fn, fn);
    this._lockChain = run.then(() => {}, () => {});
    return run;
  }

  async _ensureLoaded() {
    if (this._loaded) return;
    if (!this._loading) this._loading = this._load();
    try {
      await this._loading;
    } finally {
      this._loading = null;
    }
  }

  async _load() {
    const raw = await this._backend.load();
    if (raw) {
      this._hydrate(raw);
      if (this._isMainnet() && this._mainnetState === null) await this._qualifyLegacyHistory();
    } else {
      this._initFromCheckpoint(this._initialCheckpoint);
      if (this._backend.commit) {
        await this._backend.commit({
          previousTip: null, metadata: this._serialize(), added: [...this._headers.values()], removed: [],
        });
        this._headers.clear();
        this._byHash.clear();
      } else {
        await this._backend.save(this._serialize());
      }
    }
    this._loaded = true;
  }

  _getRecord(height) {
    return this._backend.getRecord ? this._backend.getRecord(height) : this._headers.get(height);
  }

  _isMainnet() {
    return sameTip(this._checkpoint, MAINNET_GENESIS_CHECKPOINT);
  }

  async _commitRecords(previousTip, nextTip, added, removed = [], state = null) {
    const metadata = this._serialize(nextTip, state);
    await this._backend.commit({ previousTip, metadata, added, removed }).catch((error) => {
      // A durable compare-and-swap conflict requires reloading on the next operation.
      this._loaded = false;
      throw error;
    });
    this._tip = cloneTip(nextTip);
    this._mainnetState = state;
  }

  _initFromCheckpoint(cp) {
    this._checkpoint = {
      height: cp.height,
      headerId: cp.headerId.slice(),
      cumulativeWork: cp.cumulativeWork.slice(),
      header: cp.header ? cp.header.slice() : null,
    };
    this._tip = {
      height: cp.height,
      headerId: cp.headerId.slice(),
      cumulativeWork: cp.cumulativeWork.slice(),
    };
    this._headers = new Map();
    this._byHash = new Map();
    this._byHash.set(bytesToHex(cp.headerId), cp.height);
    this._mainnetState = this._isMainnet() ? new Uint8Array() : null;
    if (cp.header) {
      this._headers.set(cp.height, {
        height: cp.height,
        header: cp.header.slice(),
        headerId: cp.headerId.slice(),
        cumulativeWork: cp.cumulativeWork.slice(),
      });
    }
  }

  _serialize(tip = this._tip, state = this._mainnetState) {
    const entries = [...this._headers.values()]
      .sort((a, b) => (a.height < b.height ? -1 : a.height > b.height ? 1 : 0))
      .map((rec) => ({
        height: rec.height.toString(),
        headerHex: bytesToHex(rec.header),
        headerIdHex: bytesToHex(rec.headerId),
        cumulativeWorkHex: rec.cumulativeWork ? bytesToHex(rec.cumulativeWork) : null,
        ...(rec.difficultyState ? { difficultyStateHex: bytesToHex(rec.difficultyState) } : {}),
      }));
    return {
      schema: 1,
      checkpoint: {
        height: this._checkpoint.height.toString(),
        headerIdHex: bytesToHex(this._checkpoint.headerId),
        cumulativeWorkHex: bytesToHex(this._checkpoint.cumulativeWork),
        headerHex: this._checkpoint.header ? bytesToHex(this._checkpoint.header) : null,
      },
      tip: {
        height: tip.height.toString(),
        headerIdHex: bytesToHex(tip.headerId),
        cumulativeWorkHex: bytesToHex(tip.cumulativeWork),
      },
      headers: entries,
      ...(state ? { difficultyStateHex: bytesToHex(state) } : {}),
    };
  }

  _hydrate(doc) {
    if (!doc || doc.schema !== 1 || !doc.checkpoint || !doc.tip || !Array.isArray(doc.headers)) {
      throw new HeaderChainError('invalid-format', 'corrupt persisted header store snapshot');
    }
    const cp = {
      height: BigInt(doc.checkpoint.height),
      headerId: hexToBytes(doc.checkpoint.headerIdHex),
      cumulativeWork: hexToBytes(doc.checkpoint.cumulativeWorkHex),
      header: doc.checkpoint.headerHex ? hexToBytes(doc.checkpoint.headerHex) : null,
    };
    this._checkpoint = validateCheckpoint(cp);
    this._tip = {
      height: BigInt(doc.tip.height),
      headerId: hexToBytes(doc.tip.headerIdHex),
      cumulativeWork: hexToBytes(doc.tip.cumulativeWorkHex),
    };
    this._mainnetState = doc.difficultyStateHex == null ? null : hexToBytes(doc.difficultyStateHex);
    if (this._mainnetState && (!this._isMainnet() || !mainnetStateMatchesTip(this._mainnetState, this._tip))) {
      throw new HeaderChainError('invalid-format', 'mainnet difficulty state does not match the persisted tip');
    }
    this._headers = new Map();
    this._byHash = new Map();
    this._byHash.set(bytesToHex(cp.headerId), cp.height);
    for (const item of doc.headers) {
      const h = BigInt(item.height);
      const header = hexToBytes(item.headerHex);
      const headerId = hexToBytes(item.headerIdHex);
      const cumulativeWork = item.cumulativeWorkHex ? hexToBytes(item.cumulativeWorkHex) : null;
      const difficultyState = item.difficultyStateHex == null ? null : hexToBytes(item.difficultyStateHex);
      this._headers.set(h, { height: h, header, headerId, cumulativeWork, difficultyState });
      this._byHash.set(bytesToHex(headerId), h);
    }
  }

  _verifyMainnet(parent, headers) {
    if (headers.length === 0) return parent;
    if (typeof consumer.headerChainVerifyMainnetBatch !== 'function') {
      throw new HeaderChainError('unsupported', 'installed Bend core lacks mainnet difficulty verification');
    }
    const result = consumer.headerChainVerifyMainnetBatch(parent.state, headers);
    if (result.status !== 'ok') {
      throw new HeaderChainError(result.status,
        `Bend mainnet difficulty verification rejected headers from height ${parent.tip.height + 1n}: ${result.status}`);
    }
    return result;
  }

  async _replayMainnet(base, height, onBoundary) {
    let verified = base;
    while (verified.tip.height < height) {
      const first = verified.tip.height + 1n;
      const remaining = height - first + 1n;
      const limit = BigInt(consumer.limits.headers);
      const maximum = Number(remaining < limit ? remaining : limit);
      const count = this._backend.replayBatchSize?.(first, maximum) ?? maximum;
      const heights = Array.from({ length: count }, (_, i) => first + BigInt(i));
      const records = this._backend.getRecords
        ? await this._backend.getRecords(heights)
        : heights.map((h) => this._headers.get(h));
      if (records.some((record) => !record)) {
        throw new HeaderChainError('missing-dependency', `missing canonical headers at ${first}`);
      }
      verified = this._verifyMainnet(verified, records.map((record) => record.header));
      const last = records.at(-1);
      if (!bytesEqual(verified.tip.headerId, last.headerId) ||
          (last.cumulativeWork && !bytesEqual(verified.tip.cumulativeWork, last.cumulativeWork))) {
        throw new HeaderChainError('invalid-receipt', 'replayed mainnet headers disagree with archived ID or chainwork');
      }
      onBoundary?.({ ...last, cumulativeWork: verified.tip.cumulativeWork, difficultyState: verified.state });
    }
    return verified;
  }

  async _qualifyLegacyHistory() {
    const previousTip = cloneTip(this._tip);
    const boundaries = [];
    const verified = await this._replayMainnet(
      { tip: this._checkpoint, state: new Uint8Array() }, this._tip.height,
      (record) => { if (this._backend.updateDifficulty || !this._backend.commit) boundaries.push(record); },
    );
    if (!sameTip(previousTip, verified.tip)) {
      throw new HeaderChainError('invalid-receipt', 'replayed mainnet headers disagree with legacy tip');
    }
    if (this._backend.updateDifficulty) {
      await this._backend.updateDifficulty(previousTip, this._serialize(verified.tip, verified.state), boundaries);
    } else if (!this._backend.commit) {
      for (const record of boundaries) this._headers.set(record.height, record);
      await this._backend.save(this._serialize(verified.tip, verified.state));
    }
    this._mainnetState = verified.state;
  }

  async _mainnetAt(height) {
    if (height === this._tip.height) return { tip: this._tip, state: this._mainnetState };
    let base = { tip: this._checkpoint, state: new Uint8Array() };
    if (this._backend.getDifficultyCheckpoint) {
      base = await this._backend.getDifficultyCheckpoint(height) ?? base;
    } else {
      for (let h = height; h > 0n; --h) {
        const record = await this._getRecord(h);
        if (!record?.difficultyState) continue;
        base = { tip: record, state: record.difficultyState };
        break;
      }
    }
    if (!mainnetStateMatchesTip(base.state, base.tip)) {
      throw new HeaderChainError('invalid-format', 'archived difficulty state does not match its branch');
    }
    return this._replayMainnet(base, height);
  }

  /**
   * Resolve exact Bend-computed ChainTip (including cumulativeWork) for any canonical height.
   * Uses Bend `headerChainVerifyBatch` from the nearest cached work boundary if needed — zero JS PoW math.
   */
  async _resolveTipAtHeight(height) {
    if (height < this._checkpoint.height || height > this._tip.height) {
      throw new HeaderChainError('bad-argument', `height ${height} outside canonical range [${this._checkpoint.height}, ${this._tip.height}]`);
    }
    if (height === this._tip.height) return cloneTip(this._tip);
    if (height === this._checkpoint.height) {
      return {
        height: this._checkpoint.height,
        headerId: this._checkpoint.headerId.slice(),
        cumulativeWork: this._checkpoint.cumulativeWork.slice(),
      };
    }
    const targetRec = await this._getRecord(height);
    if (!targetRec) {
      throw new HeaderChainError('bad-argument', `missing canonical header at height ${height}`);
    }
    if (targetRec.cumulativeWork) {
      return {
        height: targetRec.height,
        headerId: targetRec.headerId.slice(),
        cumulativeWork: targetRec.cumulativeWork.slice(),
      };
    }
    // Walk back to the nearest height with Bend-computed cumulativeWork (at most 1 batch back).
    let baseH = height - 1n;
    while (baseH > this._checkpoint.height) {
      const rec = await this._getRecord(baseH);
      if (rec?.cumulativeWork) break;
      baseH -= 1n;
    }
    let stageTip;
    if (baseH === this._checkpoint.height) {
      stageTip = {
        height: this._checkpoint.height,
        headerId: this._checkpoint.headerId.slice(),
        cumulativeWork: this._checkpoint.cumulativeWork.slice(),
      };
    } else {
      const baseRec = await this._getRecord(baseH);
      stageTip = {
        height: baseRec.height,
        headerId: baseRec.headerId.slice(),
        cumulativeWork: baseRec.cumulativeWork.slice(),
      };
    }
    const maxChunk = consumer.limits.headers;
    let cursor = baseH + 1n;
    while (cursor <= height) {
      const slice = [];
      const end = cursor + BigInt(maxChunk) - 1n < height ? cursor + BigInt(maxChunk) - 1n : height;
      for (let h = cursor; h <= end; h += 1n) {
        const rec = await this._getRecord(h);
        if (!rec) throw new HeaderChainError('bad-argument', `missing canonical header at height ${h}`);
        slice.push(rec.header);
      }
      const res = consumer.headerChainVerifyBatch(stageTip, slice);
      if (res.status !== 'ok') {
        throw new HeaderChainError(res.status, `Bend tip resolution failed at height ${cursor}: ${res.status}`);
      }
      stageTip = res.tip;
      const endRec = this._backend.getRecord ? null : this._headers.get(end);
      if (endRec) endRec.cumulativeWork = res.tip.cumulativeWork.slice();
      cursor = end + 1n;
    }
    return cloneTip(stageTip);
  }

  onReorg(listener) {
    if (typeof listener !== 'function') {
      throw new HeaderChainError('bad-argument', 'onReorg listener must be a function');
    }
    this._reorgListeners.add(listener);
    return () => { this._reorgListeners.delete(listener); };
  }

  async getTip() {
    await this._ensureLoaded();
    return cloneTip(this._tip);
  }

  async hasVerifiedMainnetHistory() {
    await this._ensureLoaded();
    return this._isMainnet() && this._mainnetState !== null;
  }

  async getHeight() {
    await this._ensureLoaded();
    return this._tip.height;
  }

  async getHeaderForHeight(height) {
    if (typeof height !== 'bigint' || height < 0n) {
      throw new HeaderChainError('bad-argument', 'height must be a non-negative bigint');
    }
    await this._ensureLoaded();
    const rec = await this._getRecord(height);
    return rec ? rec.header.slice() : null;
  }

  async getHeaderRecord(height) {
    if (typeof height !== 'bigint' || height < 0n) {
      throw new HeaderChainError('bad-argument', 'height must be a non-negative bigint');
    }
    await this._ensureLoaded();
    const rec = await this._getRecord(height);
    if (!rec) return null;
    return {
      height: rec.height,
      header: rec.header.slice(),
      headerId: rec.headerId.slice(),
      cumulativeWork: rec.cumulativeWork ? rec.cumulativeWork.slice() : null,
    };
  }

  async findHeightByHash(headerId) {
    await this._ensureLoaded();
    const hex = headerId instanceof Uint8Array
      ? bytesToHex(headerId)
      : (typeof headerId === 'string' ? headerId.toLowerCase() : null);
    if (!hex || hex.length !== 64) return null;
    const h = this._backend.findHeight ? await this._backend.findHeight(hex) : this._byHash.get(hex);
    return h !== undefined ? h : null;
  }

  async getCanonicalHeaders(heights) {
    const snapshot = async () => {
      await this._ensureLoaded();
      const records = this._backend.getRecords ?
        await this._backend.getRecords(heights) : heights.map((height) => this._headers.get(height));
      if (records.some((record) => !record)) return null;
      return records.map((record) => ({
        height: record.height,
        id: record.headerId.slice(),
        header: record.header.slice(),
      }));
    };
    // Archive backends supply a consistent read without blocking on network sync.
    return this._backend.getRecords ? snapshot() : this._withLock(snapshot);
  }

  async getSpvAnchorForHeight(height) {
    if (typeof height !== 'bigint' || height < 0n) {
      throw new HeaderChainError('bad-argument', 'height must be a non-negative bigint');
    }
    await this._ensureLoaded();
    const rec = await this._getRecord(height);
    if (!rec) return null;
    return {
      baseHeight: rec.height,
      anchor: { height: rec.height, id: rec.headerId.slice() },
      headers: [rec.header.slice()],
    };
  }

  async _appendHeadersLocked(rawHeaders) {
    if (!Array.isArray(rawHeaders) || rawHeaders.length === 0) {
      throw new HeaderChainError('bad-argument', 'headers must be a non-empty array of 80-byte Uint8Array');
    }
    const headers = rawHeaders.map((h) => {
      if (!(h instanceof Uint8Array) || h.length !== 80) {
        throw new HeaderChainError('bad-argument', 'every header must be an 80-byte Uint8Array');
      }
      return h.slice();
    });

    const maxChunk = consumer.limits.headers;
    const startTip = cloneTip(this._tip);
    let stageTip = cloneTip(startTip);
    let state = this._mainnetState;
    const stagedRecords = [];
    let lastSingleBatchWork = null;

    for (let offset = 0; offset < headers.length; offset += maxChunk) {
      const chunk = headers.slice(offset, offset + maxChunk);
      const res = state ? this._verifyMainnet({ tip: stageTip, state }, chunk)
        : consumer.headerChainVerifyBatch(stageTip, chunk);
      if (res.status !== 'ok') {
        throw new HeaderChainError(res.status, `Bend headerChainVerifyBatch rejected batch: ${res.status}`);
      }
      const chunkBaseH = stageTip.height + 1n;
      for (let i = 0; i < chunk.length; ++i) {
        const h = chunkBaseH + BigInt(i);
        // Bend verified chunk[i+1].prev_block == hash256(chunk[i]), and res.tip.headerId == hash256(chunk[last]).
        const headerId = i + 1 < chunk.length ? chunk[i + 1].slice(4, 36) : res.tip.headerId.slice();
        const cumulativeWork = i + 1 === chunk.length ? res.tip.cumulativeWork.slice() : null;
        const difficultyState = cumulativeWork ? res.state : undefined;
        stagedRecords.push({ height: h, header: chunk[i], headerId, cumulativeWork, difficultyState });
      }
      stageTip = res.tip;
      state = res.state ?? null;
      lastSingleBatchWork = offset === 0 && chunk.length === headers.length ? res.batchWork?.slice() : null;
    }

    if (this._backend.commit) {
      await this._commitRecords(startTip, stageTip, stagedRecords, [], state);
    } else {
      // Commit staged records atomically with rollback if persistence fails.
      const prevTip = this._tip;
      for (const rec of stagedRecords) {
        this._headers.set(rec.height, rec);
        this._byHash.set(bytesToHex(rec.headerId), rec.height);
      }
      this._tip = cloneTip(stageTip);
      try {
        await this._backend.save(this._serialize(stageTip, state));
        this._mainnetState = state;
      } catch (err) {
        for (const rec of stagedRecords) {
          this._headers.delete(rec.height);
          this._byHash.delete(bytesToHex(rec.headerId));
        }
        this._tip = prevTip;
        throw err;
      }

    }

    const batchWork = lastSingleBatchWork ?? bigIntToBeBytes32(
      beBytesToBigInt(stageTip.cumulativeWork) - beBytesToBigInt(startTip.cumulativeWork),
    );
    return {
      tip: cloneTip(stageTip),
      addedCount: BigInt(headers.length),
      batchWork,
    };
  }

  appendHeaders(headers) {
    return this._withLock(async () => {
      await this._ensureLoaded();
      return this._appendHeadersLocked(headers);
    });
  }

  async _evaluateForkLocked(commonAncestorHeight, rawCandidateHeaders) {
    if (typeof commonAncestorHeight !== 'bigint' || !Array.isArray(rawCandidateHeaders)) {
      throw new HeaderChainError('bad-argument', 'commonAncestorHeight (bigint) and candidateHeaders (array) required');
    }
    const candidateHeaders = rawCandidateHeaders.map((h) => {
      if (!(h instanceof Uint8Array) || h.length !== 80) {
        throw new HeaderChainError('bad-argument', 'every candidate header must be an 80-byte Uint8Array');
      }
      return h.slice();
    });
    if (commonAncestorHeight < this._checkpoint.height || commonAncestorHeight > this._tip.height) {
      throw new HeaderChainError('bad-argument', `commonAncestorHeight ${commonAncestorHeight} out of range`);
    }

    if (this._tip.height - commonAncestorHeight > BigInt(consumer.limits.headers) ||
        candidateHeaders.length > consumer.limits.headers) {
      throw new HeaderChainError('resource-limit', `fork branch exceeds consumer header limit (${consumer.limits.headers})`);
    }
    const currentBranch = [];
    for (let h = commonAncestorHeight + 1n; h <= this._tip.height; h += 1n) {
      const record = await this._getRecord(h);
      if (!record) throw new HeaderChainError('bad-argument', `missing canonical header at height ${h}`);
      currentBranch.push(record.header);
    }
    const parent = this._isMainnet() ? await this._mainnetAt(commonAncestorHeight) : null;
    const ancestorTip = parent?.tip ?? await this._resolveTipAtHeight(commonAncestorHeight);
    let qualifiedCandidate;
    if (parent) {
      const current = this._verifyMainnet(parent, currentBranch);
      if (!sameTip(current.tip, this._tip)) {
        throw new HeaderChainError('invalid-receipt', 'archived branch disagrees with Bend mainnet verification');
      }
      qualifiedCandidate = this._verifyMainnet(parent, candidateHeaders);
    }
    const res = consumer.headerChainCompareFork(ancestorTip, currentBranch, candidateHeaders);
    if (res.status !== 'ok') {
      throw new HeaderChainError(res.status, `Bend headerChainCompareFork rejected fork: ${res.status}`);
    }
    if (res.decision === 'keep-current') {
      return {
        decision: 'keep-current',
        currentTip: cloneTip(res.currentTip),
        candidateTip: cloneTip(res.candidateTip),
      };
    }
    if (qualifiedCandidate && !sameTip(res.newTip, qualifiedCandidate.tip)) {
      throw new HeaderChainError('invalid-receipt', 'Bend fork choice disagrees with the qualified candidate tip');
    }
    const state = qualifiedCandidate?.state ?? null;

    // Reorg approved by Bend: atomically detach old branch > commonAncestorHeight and install candidate branch.
    const previousTip = cloneTip(this._tip);
    const detachedRecords = [];
    const detachedHeaders = [];
    for (let h = commonAncestorHeight + 1n; h <= this._tip.height; h += 1n) {
      const rec = await this._getRecord(h);
      if (rec) {
        detachedRecords.push(rec);
        detachedHeaders.push({ height: rec.height, headerIdHex: bytesToHex(rec.headerId) });
      }
    }

    const replacementRecords = [];
    for (let i = 0; i < candidateHeaders.length; ++i) {
      const h = commonAncestorHeight + 1n + BigInt(i);
      const headerId = i + 1 < candidateHeaders.length
        ? candidateHeaders[i + 1].slice(4, 36)
        : res.newTip.headerId.slice();
      const cumulativeWork = i + 1 === candidateHeaders.length
        ? res.newTip.cumulativeWork.slice()
        : null;
      const difficultyState = cumulativeWork ? state : undefined;
      replacementRecords.push({ height: h, header: candidateHeaders[i], headerId, cumulativeWork, difficultyState });
    }

    if (this._backend.commit) {
      await this._commitRecords(previousTip, res.newTip, replacementRecords, detachedRecords, state);
    } else {
      for (const rec of detachedRecords) {
        this._headers.delete(rec.height);
        this._byHash.delete(bytesToHex(rec.headerId));
      }
      for (const rec of replacementRecords) {
        this._headers.set(rec.height, rec);
        this._byHash.set(bytesToHex(rec.headerId), rec.height);
      }
      this._tip = cloneTip(res.newTip);

      try {
        await this._backend.save(this._serialize(res.newTip, state));
        this._mainnetState = state;
      } catch (err) {
        for (const rec of replacementRecords) {
          this._headers.delete(rec.height);
          this._byHash.delete(bytesToHex(rec.headerId));
        }
        for (const rec of detachedRecords) {
          this._headers.set(rec.height, rec);
          this._byHash.set(bytesToHex(rec.headerId), rec.height);
        }
        this._tip = previousTip;
        throw err;
      }

    }

    const event = {
      commonAncestorHeight: res.commonAncestorHeight,
      detachedCount: res.detachedCount,
      detachedHeaders,
      previousTip,
      newTip: cloneTip(res.newTip),
    };
    for (const listener of this._reorgListeners) {
      listener(event);
    }
    return { decision: 'reorg', event };
  }

  evaluateFork(commonAncestorHeight, candidateHeaders) {
    return this._withLock(async () => {
      await this._ensureLoaded();
      return this._evaluateForkLocked(commonAncestorHeight, candidateHeaders);
    });
  }

  applyHeaders(headers) {
    return this._withLock(async () => {
      await this._ensureLoaded();
      if (!Array.isArray(headers) || headers.length === 0) {
        throw new HeaderChainError('bad-argument', 'headers must be a non-empty array of 80-byte Uint8Array');
      }
      if (!(headers[0] instanceof Uint8Array) || headers[0].length !== 80) {
        throw new HeaderChainError('bad-argument', 'every header must be an 80-byte Uint8Array');
      }
      const prevHex = bytesToHex(headers[0].slice(4, 36));
      if (prevHex === bytesToHex(this._tip.headerId)) {
        const ext = await this._appendHeadersLocked(headers);
        return { kind: 'extended', ...ext };
      }
      const ancHeight = this._backend.findHeight ? await this._backend.findHeight(prevHex) : this._byHash.get(prevHex);
      if (ancHeight !== undefined) {
        const outcome = await this._evaluateForkLocked(ancHeight, headers);
        if (outcome.decision === 'reorg') {
          return { kind: 'reorg', event: outcome.event };
        }
        return {
          kind: 'keep-current',
          currentTip: outcome.currentTip,
          candidateTip: outcome.candidateTip,
        };
      }
      throw new HeaderChainError('invalid-receipt', 'header batch does not link to canonical tip or any known ancestor');
    });
  }

  async _findCommonAncestorFromPeer(headerSync, reorgSearchWindow, peerHeight) {
    const windowBig = BigInt(Math.min(reorgSearchWindow, consumer.limits.headers - 1));
    const minH = this._tip.height - windowBig > this._checkpoint.height
      ? this._tip.height - windowBig
      : this._checkpoint.height;
    const high = peerHeight < this._tip.height ? peerHeight : this._tip.height;
    if (high < minH) return null;
    let upper = Number(high - minH + 1n);
    const perRequest = Math.min(upper, headerSync.maxBatchSize ?? upper);
    while (upper > 0) {
      const lower = Math.max(0, upper - perRequest);
      const start = minH + BigInt(lower);
      const count = upper - lower;
      const peerHeaders = await headerSync.getHeaders(start, count);
      if (!Array.isArray(peerHeaders) || peerHeaders.length > count) {
        throw new HeaderChainError('invalid-receipt', 'peer returned an invalid reorg search range');
      }
      for (let i = peerHeaders.length - 1; i >= 0; i -= 1) {
        const height = start + BigInt(i);
        const local = await this._getRecord(height);
        const remote = peerHeaders[i];
        if (!(remote instanceof Uint8Array) || remote.length !== 80) {
          throw new HeaderChainError('invalid-receipt', 'peer returned an invalid header in reorg search');
        }
        if (local && bytesEqual(remote, local.header)) return height;
        if (!local && height === this._checkpoint.height) {
          const hash = consumer.hash256(remote);
          if (hash.status === 'ok' && bytesEqual(hash.digest, this._checkpoint.headerId)) return height;
        }
      }
      upper = lower;
    }
    return null;
  }

  syncFrom(headerSync, { batchSize = consumer.limits.headers, maxBatches = 1024, reorgSearchWindow = 64, onProgress } = {}) {
    return this._withLock(async () => {
      await this._ensureLoaded();
      if (!headerSync || typeof headerSync.getTip !== 'function' || typeof headerSync.getHeaders !== 'function') {
        throw new HeaderChainError('bad-argument', 'syncFrom requires a HeaderSync provider');
      }
      const peerBatchSize = headerSync.maxBatchSize ?? 2000;
      if (!Number.isSafeInteger(peerBatchSize) || peerBatchSize < 1 ||
          !Number.isSafeInteger(batchSize) || batchSize < 1 || batchSize > 2000 ||
          !Number.isSafeInteger(maxBatches) || maxBatches < 1 ||
          !Number.isSafeInteger(reorgSearchWindow) || reorgSearchWindow < 1) {
        throw new HeaderChainError('bad-argument', 'invalid header sync limits');
      }
      // The network range and Bend ABI batch have separate limits. Each downloaded
      // range is verified in bounded Bend chunks before a store commit.
      const step = Math.min(batchSize, peerBatchSize);
      const previousHeight = this._tip.height;
      const reorgs = [];
      let appendedCount = 0n;

      const peerTip = await headerSync.getTip();
      if (!peerTip || typeof peerTip.height !== 'bigint' || peerTip.height < 0n) {
        throw new HeaderChainError('bad-argument', 'HeaderSync.getTip returned invalid tip');
      }

      // Check if we are already on the exact same tip or if peer diverged at/below our tip (reorg).
      if (peerTip.height <= this._tip.height) {
        const sameId = peerTip.height === this._tip.height
          && typeof peerTip.headerIdHex === 'string'
          && peerTip.headerIdHex.toLowerCase() === bytesToHex(this._tip.headerId);
        if (sameId || peerTip.height < this._checkpoint.height) {
          return { previousHeight, tip: cloneTip(this._tip), appendedCount, reorgs };
        }
        // Probe whether peer's header at peerTip.height matches our canonical header.
        const localAtPeer = await this._getRecord(peerTip.height);
        const peerAtTip = await headerSync.getHeaders(peerTip.height, 1);
        if (localAtPeer && peerAtTip?.length >= 1 && bytesEqual(localAtPeer.header, peerAtTip[0])) {
          return { previousHeight, tip: cloneTip(this._tip), appendedCount, reorgs };
        }
        // Peer is on a competing branch (possibly shorter with higher difficulty): evaluate via Bend!
        const ancH = await this._findCommonAncestorFromPeer(headerSync, reorgSearchWindow, peerTip.height);
        if (ancH === null) {
          throw new HeaderChainError('invalid-receipt', 'could not locate common ancestor within reorg search window');
        }
        const candCount = Number(peerTip.height - ancH);
        if (candCount > 0) {
          const candHeaders = await headerSync.getHeaders(ancH + 1n, Math.min(candCount, consumer.limits.headers));
          const outcome = await this._evaluateForkLocked(ancH, candHeaders);
          if (outcome.decision === 'reorg') {
            reorgs.push(outcome.event);
          }
        }
        return { previousHeight, tip: cloneTip(this._tip), appendedCount, reorgs };
      }

      for (let round = 0; round < maxBatches && this._tip.height < peerTip.height; ++round) {
        const remaining = peerTip.height - this._tip.height;
        const want = remaining < BigInt(step) ? Number(remaining) : step;
        const batch = await headerSync.getHeaders(this._tip.height + 1n, want);
        if (!Array.isArray(batch) || batch.length > want) {
          throw new HeaderChainError('invalid-receipt', 'peer returned more than the requested header range');
        }
        if (batch.length === 0) break;

        if (!(batch[0] instanceof Uint8Array) || batch[0].length !== 80) {
          throw new HeaderChainError('bad-argument', 'HeaderSync.getHeaders returned non-80-byte header');
        }
        const prevHex = bytesToHex(batch[0].slice(4, 36));
        if (prevHex === bytesToHex(this._tip.headerId)) {
          const ext = await this._appendHeadersLocked(batch);
          appendedCount += ext.addedCount;
          onProgress?.({ height: ext.tip.height, target: peerTip.height, appendedCount });
          continue;
        }

        // Batch did not link to local tip: locate common ancestor and let Bend decide fork choice!
        const ancH = await this._findCommonAncestorFromPeer(headerSync, reorgSearchWindow, peerTip.height);
        if (ancH === null) {
          throw new HeaderChainError('invalid-receipt', 'peer headers diverge without a common ancestor in search window');
        }
        const candLen = Math.min(Number(peerTip.height - ancH), consumer.limits.headers);
        const candHeaders = await headerSync.getHeaders(ancH + 1n, candLen);
        const outcome = await this._evaluateForkLocked(ancH, candHeaders);
        if (outcome.decision === 'reorg') {
          reorgs.push(outcome.event);
        } else {
          // Peer's branch did not beat our canonical cumulative work: stop cleanly.
          break;
        }
      }

      return {
        previousHeight,
        tip: cloneTip(this._tip),
        appendedCount,
        reorgs,
      };
    });
  }
}
