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

/**
 * Bend-verified persistent PoW header-chain store.
 *
 * Every header linkage check, compact nBits PoW target check, 256-bit
 * cumulative chainwork update, and competing-fork reorg decision executes
 * inside @bendbsv/core (`headerChainVerifyBatch` / `headerChainCompareFork`).
 * Never advances canonical tip or emits a reorg event without a Bend `ok` verdict.
 */
export class VerifiedHeaderStore {
  constructor({ backend, checkpoint = MAINNET_GENESIS_CHECKPOINT } = {}) {
    if (!backend || typeof backend.load !== 'function' || typeof backend.save !== 'function') {
      throw new HeaderChainError('bad-argument', 'VerifiedHeaderStore requires a persistence backend');
    }
    this._backend = backend;
    this._initialCheckpoint = validateCheckpoint(checkpoint);
    this._loaded = false;
    this._checkpoint = null;
    this._tip = null;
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
    const raw = await this._backend.load();
    if (raw) {
      this._hydrate(raw);
    } else {
      this._initFromCheckpoint(this._initialCheckpoint);
      await this._backend.save(this._serialize());
    }
    this._loaded = true;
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
    if (cp.header) {
      this._headers.set(cp.height, {
        height: cp.height,
        header: cp.header.slice(),
        headerId: cp.headerId.slice(),
        cumulativeWork: cp.cumulativeWork.slice(),
      });
    }
  }

  _serialize() {
    const entries = [...this._headers.values()]
      .sort((a, b) => (a.height < b.height ? -1 : a.height > b.height ? 1 : 0))
      .map((rec) => ({
        height: rec.height.toString(),
        headerHex: bytesToHex(rec.header),
        headerIdHex: bytesToHex(rec.headerId),
        cumulativeWorkHex: rec.cumulativeWork ? bytesToHex(rec.cumulativeWork) : null,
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
        height: this._tip.height.toString(),
        headerIdHex: bytesToHex(this._tip.headerId),
        cumulativeWorkHex: bytesToHex(this._tip.cumulativeWork),
      },
      headers: entries,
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
    this._checkpoint = cp;
    this._tip = {
      height: BigInt(doc.tip.height),
      headerId: hexToBytes(doc.tip.headerIdHex),
      cumulativeWork: hexToBytes(doc.tip.cumulativeWorkHex),
    };
    this._headers = new Map();
    this._byHash = new Map();
    this._byHash.set(bytesToHex(cp.headerId), cp.height);
    for (const item of doc.headers) {
      const h = BigInt(item.height);
      const header = hexToBytes(item.headerHex);
      const headerId = hexToBytes(item.headerIdHex);
      const cumulativeWork = item.cumulativeWorkHex ? hexToBytes(item.cumulativeWorkHex) : null;
      this._headers.set(h, { height: h, header, headerId, cumulativeWork });
      this._byHash.set(bytesToHex(headerId), h);
    }
  }

  /**
   * Resolve exact Bend-computed ChainTip (including cumulativeWork) for any canonical height.
   * Uses Bend `headerChainVerifyBatch` from the nearest cached work boundary if needed — zero JS PoW math.
   */
  _resolveTipAtHeight(height) {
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
    const targetRec = this._headers.get(height);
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
      const rec = this._headers.get(baseH);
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
      const baseRec = this._headers.get(baseH);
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
        const rec = this._headers.get(h);
        if (!rec) throw new HeaderChainError('bad-argument', `missing canonical header at height ${h}`);
        slice.push(rec.header);
      }
      const res = consumer.headerChainVerifyBatch(stageTip, slice);
      if (res.status !== 'ok') {
        throw new HeaderChainError(res.status, `Bend tip resolution failed at height ${cursor}: ${res.status}`);
      }
      stageTip = res.tip;
      const endRec = this._headers.get(end);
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

  async getHeight() {
    await this._ensureLoaded();
    return this._tip.height;
  }

  async getHeaderForHeight(height) {
    if (typeof height !== 'bigint' || height < 0n) {
      throw new HeaderChainError('bad-argument', 'height must be a non-negative bigint');
    }
    await this._ensureLoaded();
    const rec = this._headers.get(height);
    return rec ? rec.header.slice() : null;
  }

  async getHeaderRecord(height) {
    if (typeof height !== 'bigint' || height < 0n) {
      throw new HeaderChainError('bad-argument', 'height must be a non-negative bigint');
    }
    await this._ensureLoaded();
    const rec = this._headers.get(height);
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
    const h = this._byHash.get(hex);
    return h !== undefined ? h : null;
  }

  async getSpvAnchorForHeight(height) {
    if (typeof height !== 'bigint' || height < 0n) {
      throw new HeaderChainError('bad-argument', 'height must be a non-negative bigint');
    }
    await this._ensureLoaded();
    const rec = this._headers.get(height);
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
    const stagedRecords = [];
    let lastSingleBatchWork = null;

    for (let offset = 0; offset < headers.length; offset += maxChunk) {
      const chunk = headers.slice(offset, offset + maxChunk);
      const res = consumer.headerChainVerifyBatch(stageTip, chunk);
      if (res.status !== 'ok') {
        throw new HeaderChainError(res.status, `Bend headerChainVerifyBatch rejected batch: ${res.status}`);
      }
      const chunkBaseH = stageTip.height + 1n;
      for (let i = 0; i < chunk.length; ++i) {
        const h = chunkBaseH + BigInt(i);
        // Bend verified chunk[i+1].prev_block == hash256(chunk[i]), and res.tip.headerId == hash256(chunk[last]).
        const headerId = i + 1 < chunk.length ? chunk[i + 1].slice(4, 36) : res.tip.headerId.slice();
        const cumulativeWork = i + 1 === chunk.length ? res.tip.cumulativeWork.slice() : null;
        stagedRecords.push({ height: h, header: chunk[i], headerId, cumulativeWork });
      }
      stageTip = res.tip;
      lastSingleBatchWork = offset === 0 && chunk.length === headers.length ? res.batchWork.slice() : null;
    }

    // Commit staged records atomically with rollback if persistence fails.
    const prevTip = this._tip;
    for (const rec of stagedRecords) {
      this._headers.set(rec.height, rec);
      this._byHash.set(bytesToHex(rec.headerId), rec.height);
    }
    this._tip = cloneTip(stageTip);
    try {
      await this._backend.save(this._serialize());
    } catch (err) {
      for (const rec of stagedRecords) {
        this._headers.delete(rec.height);
        this._byHash.delete(bytesToHex(rec.headerId));
      }
      this._tip = prevTip;
      throw err;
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

    const currentBranch = [];
    for (let h = commonAncestorHeight + 1n; h <= this._tip.height; h += 1n) {
      const rec = this._headers.get(h);
      if (!rec) throw new HeaderChainError('bad-argument', `missing canonical header at height ${h}`);
      currentBranch.push(rec.header);
    }
    if (currentBranch.length > consumer.limits.headers || candidateHeaders.length > consumer.limits.headers) {
      throw new HeaderChainError('resource-limit', `fork branch exceeds consumer header limit (${consumer.limits.headers})`);
    }

    const ancestorTip = this._resolveTipAtHeight(commonAncestorHeight);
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

    // Reorg approved by Bend: atomically detach old branch > commonAncestorHeight and install candidate branch.
    const previousTip = cloneTip(this._tip);
    const detachedRecords = [];
    const detachedHeaders = [];
    for (let h = commonAncestorHeight + 1n; h <= this._tip.height; h += 1n) {
      const rec = this._headers.get(h);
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
      replacementRecords.push({ height: h, header: candidateHeaders[i], headerId, cumulativeWork });
    }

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
      await this._backend.save(this._serialize());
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
      const ancHeight = this._byHash.get(prevHex);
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

  async _findCommonAncestorFromPeer(headerSync, reorgSearchWindow) {
    const windowBig = BigInt(Math.min(reorgSearchWindow, consumer.limits.headers));
    const minH = this._tip.height - windowBig > this._checkpoint.height
      ? this._tip.height - windowBig
      : this._checkpoint.height;
    for (let h = this._tip.height; h >= minH; h -= 1n) {
      const peerHdrs = await headerSync.getHeaders(h, 1);
      if (Array.isArray(peerHdrs) && peerHdrs.length >= 1 && peerHdrs[0] instanceof Uint8Array && peerHdrs[0].length === 80) {
        const localRec = this._headers.get(h);
        if (localRec && bytesEqual(peerHdrs[0], localRec.header)) {
          return h;
        }
        if (!localRec && h === this._checkpoint.height) {
          const hashed = consumer.hash256(peerHdrs[0]);
          if (hashed.status === 'ok' && bytesEqual(hashed.digest, this._checkpoint.headerId)) {
            return h;
          }
        }
      }
      if (h === 0n) break;
    }
    return null;
  }

  syncFrom(headerSync, { batchSize = consumer.limits.headers, maxBatches = 1024, reorgSearchWindow = 64 } = {}) {
    return this._withLock(async () => {
      await this._ensureLoaded();
      if (!headerSync || typeof headerSync.getTip !== 'function' || typeof headerSync.getHeaders !== 'function') {
        throw new HeaderChainError('bad-argument', 'syncFrom requires a HeaderSync provider');
      }
      const step = Math.max(1, Math.min(batchSize, consumer.limits.headers));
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
        const localAtPeer = this._headers.get(peerTip.height);
        const peerAtTip = await headerSync.getHeaders(peerTip.height, 1);
        if (localAtPeer && peerAtTip?.length >= 1 && bytesEqual(localAtPeer.header, peerAtTip[0])) {
          return { previousHeight, tip: cloneTip(this._tip), appendedCount, reorgs };
        }
        // Peer is on a competing branch (possibly shorter with higher difficulty): evaluate via Bend!
        const ancH = await this._findCommonAncestorFromPeer(headerSync, reorgSearchWindow);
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
        if (!Array.isArray(batch) || batch.length === 0) break;

        if (!(batch[0] instanceof Uint8Array) || batch[0].length !== 80) {
          throw new HeaderChainError('bad-argument', 'HeaderSync.getHeaders returned non-80-byte header');
        }
        const prevHex = bytesToHex(batch[0].slice(4, 36));
        if (prevHex === bytesToHex(this._tip.headerId)) {
          const ext = await this._appendHeadersLocked(batch);
          appendedCount += ext.addedCount;
          continue;
        }

        // Batch did not link to local tip: locate common ancestor and let Bend decide fork choice!
        const ancH = await this._findCommonAncestorFromPeer(headerSync, reorgSearchWindow);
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
