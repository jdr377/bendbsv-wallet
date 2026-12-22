import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import { WalletError } from './wallet_runtime.mjs';
import { buildMinedAtomicBeef } from './atomic_beef.mjs';
import { bytesToHex, hexToBytes } from './header_store.mjs';
import {
  notifyDiscovery, outpointKey, readRegistryFromMetadata, writeRegistryToMetadata,
} from './derivation_registry.mjs';

const VALID_STATUSES = new Set([
  'unsigned', 'nosend', 'nonfinal', 'sending', 'unproven', 'completed', 'failed',
]);

const BROADCAST_FAILURES = new Set(['double-spent', 'invalid', 'rejected']);

// A broadcaster can stop delivery attempts, but only verified inclusion decides mining.
function failedByBroadcaster(rec) {
  return rec.status === 'failed' && BROADCAST_FAILURES.has(rec.failureReason);
}

const NON_ABORTABLE_STATUSES = new Set(['sending', 'unproven', 'completed']);
const MAX_TIMER_MS = 0x7fffffff;
const PRUNE_AGE_MS = 30 * 24 * 60 * 60 * 1000;

function isReceiveOutpoint(txidHex, vout) {
  return typeof txidHex === 'string' && /^[0-9a-f]{64}$/i.test(txidHex) &&
    Number.isInteger(vout) && vout >= 0 && vout <= 0xffffffff;
}

function errorMessage(error) {
  return error instanceof Error ? error.message : String(error);
}

function clearPoll(run) {
  if (run.timer !== null) clearTimeout(run.timer);
  run.timer = null;
  run.nextRunAt = null;
}

function idbReq(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB request failed'));
  });
}

function txDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('IndexedDB transaction failed'));
    tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
  });
}

/**
 * Read the leading CompactSize block height from a BRC-74 BUMP byte array.
 * Used solely as an untrusted lookup hint into HeaderStore; Bend `verifySpv`
 * performs full BUMP + Merkle root + header verification.
 */
function readBumpBlockHeight(bumpBytes) {
  if (!(bumpBytes instanceof Uint8Array) || bumpBytes.length === 0) return null;
  const tag = bumpBytes[0];
  if (tag < 0xfd) return BigInt(tag);
  const dv = new DataView(bumpBytes.buffer, bumpBytes.byteOffset, bumpBytes.byteLength);
  if (tag === 0xfd) {
    if (bumpBytes.length < 3) return null;
    return BigInt(dv.getUint16(1, true));
  }
  if (tag === 0xfe) {
    if (bumpBytes.length < 5) return null;
    return BigInt(dv.getUint32(1, true));
  }
  if (bumpBytes.length < 9) return null;
  return dv.getBigUint64(1, true);
}

const RECEIVE_STATE_ATTEMPTS = 4;
const receiveText = new TextEncoder();

function receiptOutpointBytes(point) {
  return receiveText.encode(point);
}

function receiptEntriesInOrder(registry) {
  return registry.receiveEntries.slice().sort((a, b) => a.index - b.index);
}

// Outpoints the wallet still holds value for. Spent or chain-spent rows are
// drained and must not keep an address watched forever.
function spendableOutpoints(stateBytes) {
  return new Set(wallet.decodeWalletState(stateBytes).outputs
    .filter((row) => row.status !== 'spent' && !row.chainSpend)
    .map((row) => outpointKey(row.txid, row.vout)));
}

// Project the host registry into the BRC-155 receipt state consumed by the
// pure Bend transitions. Address, key, timestamps and invoice metadata stay
// host-side keyed by stable index; only {nextIndex, index, active, seen}
// crosses. Unknown statuses, malformed clock fields or a counter that does
// not cover every entry are explicit pre-existing-store errors rather than
// silent defaults.
function receiveReceiptState(registry) {
  const entries = receiptEntriesInOrder(registry)
    .map((entry) => {
      if (!Number.isSafeInteger(entry.index) || entry.index < 0) {
        throw new WalletError('invalid-format', 'receive entry index must be a non-negative integer');
      }
      if (entry.status !== 'active' && entry.status !== 'pruned') {
        throw new WalletError('invalid-format', `unknown receive entry status at index ${entry.index}`);
      }
      if (!Array.isArray(entry.seen) || entry.seen.some((point) => typeof point !== 'string')) {
        throw new WalletError('invalid-format', `invalid seen marks at receive index ${entry.index}`);
      }
      if (!Number.isSafeInteger(entry.createdAt) ||
          (entry.expiresAt != null && !Number.isSafeInteger(entry.expiresAt))) {
        throw new WalletError('invalid-format', `invalid clock metadata at receive index ${entry.index}`);
      }
      return {
        index: BigInt(entry.index),
        active: entry.status === 'active',
        seen: entry.seen.map(receiptOutpointBytes),
      };
    });
  if (!Number.isSafeInteger(registry.nextReceiveIndex) || registry.nextReceiveIndex < 0) {
    throw new WalletError('invalid-format', 'nextReceiveIndex must be a non-negative safe integer');
  }
  const nextIndex = BigInt(registry.nextReceiveIndex);
  if (entries.some((entry, i) => entry.index >= nextIndex ||
      (i > 0 && entries[i - 1].index === entry.index))) {
    throw new WalletError('invalid-format', 'receive entries must be unique and below nextReceiveIndex');
  }
  const state = wallet.receiptStateBytes({ nextIndex, entries });
  if (!state) throw new WalletError('invalid-format', 'cannot encode receive receipt state');
  return state;
}

// Apply the Bend result back onto the registry. For prune/deep-resurrect the
// only decision output is the active flag; index set, counter and seen marks
// must be preserved exactly or the projection would lose information.
function applyReceiveReceiptState(registry, state) {
  const decoded = wallet.decodeReceiptState(state);
  if (decoded.nextIndex !== BigInt(registry.nextReceiveIndex ?? 0)) {
    throw new WalletError('invalid-format', 'receipt transition changed the address counter');
  }
  const rows = new Map(decoded.entries.map((entry) => [entry.index.toString(), entry]));
  if (rows.size !== decoded.entries.length || rows.size !== registry.receiveEntries.length) {
    throw new WalletError('invalid-format', 'receipt transition changed the entry set');
  }
  const pruned = [];
  const reactivated = [];
  for (const entry of registry.receiveEntries) {
    const row = rows.get(String(entry.index));
    if (!row) throw new WalletError('invalid-format', 'receipt transition dropped an address index');
    const seen = entry.seen.map(receiptOutpointBytes);
    if (row.seen.length !== seen.length || row.seen.some((point, i) =>
      point.length !== seen[i].length || point.some((byte, j) => byte !== seen[i][j]))) {
      throw new WalletError('invalid-format', 'receipt transition changed seen marks');
    }
    const status = row.active ? 'active' : 'pruned';
    if (entry.status === status) continue;
    if (status === 'pruned') pruned.push(entry.index);
    else reactivated.push(entry.index);
    entry.status = status;
  }
  return { changed: pruned.length > 0 || reactivated.length > 0, pruned, reactivated };
}

function cloneAction(rec) {
  return {
    txidHex: rec.txidHex,
    reference: rec.reference,
    status: rec.status,
    outboxId: rec.outboxId,
    signedTx: rec.signedTx ? rec.signedTx.slice() : null,
    blockHeight: rec.blockHeight,
    blockHashHex: rec.blockHashHex,
    bumpBytes: rec.bumpBytes ? rec.bumpBytes.slice() : null,
    atomicBeef: rec.atomicBeef ? rec.atomicBeef.slice() : null,
    competingTxs: rec.competingTxs.slice(),
    failureReason: rec.failureReason,
    lastBroadcastStatus: rec.lastBroadcastStatus,
    lastProofError: rec.lastProofError,
    attempts: rec.attempts,
    reorgCount: rec.reorgCount,
  };
}

/**
 * In-memory persistence backend for WalletReconciler (browser & Node safe).
 */
export class MemoryReconcilerStore {
  constructor() {
    this._snapshot = null;
  }

  load() {
    return this._snapshot ? structuredClone(this._snapshot) : null;
  }

  save(snapshot) {
    this._snapshot = structuredClone(snapshot);
  }
}

/**
 * Browser / Extension IndexedDB atomic persistence backend for WalletReconciler.
 */
export class IndexedDbReconcilerStore {
  constructor({ dbName = 'bendbsv-reconciler', key = 'default', indexedDB = globalThis.indexedDB } = {}) {
    if (!indexedDB) {
      throw new WalletError('bad-argument', 'IndexedDbReconcilerStore requires an IndexedDB factory');
    }
    this.dbName = dbName;
    this.key = key;
    this._idb = indexedDB;
    this._dbPromise = null;
  }

  _open() {
    if (this._dbPromise) return this._dbPromise;
    this._dbPromise = new Promise((resolve, reject) => {
      const req = this._idb.open(this.dbName, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains('reconciler')) {
          db.createObjectStore('reconciler', { keyPath: 'id' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
    });
    return this._dbPromise;
  }

  async load() {
    const db = await this._open();
    const tx = db.transaction('reconciler', 'readonly');
    const rec = await idbReq(tx.objectStore('reconciler').get(this.key));
    await txDone(tx);
    return rec?.snapshot ? structuredClone(rec.snapshot) : null;
  }

  async save(snapshot) {
    const db = await this._open();
    const tx = db.transaction('reconciler', 'readwrite');
    await idbReq(tx.objectStore('reconciler').put({
      id: this.key,
      snapshot: structuredClone(snapshot),
    }));
    await txDone(tx);
  }
}

/**
 * BRC-100 Transaction Lifecycle Reconciler & Reorg-Safe Sync Engine.
 *
 * Security invariants:
 *  1. Broadcaster status strings (`MINED`, `SEEN_ON_NETWORK`, etc.) NEVER promote
 *     an action to `completed`. Promotion requires `@bendbsv/core` `verifySpv`
 *     confirming a BRC-74 BUMP against a canonical header in `headerStore`.
 *  2. On any `headerStore` reorg past `commonAncestorHeight`, every `completed`
 *     action with `blockHeight > commonAncestorHeight` is downgraded back to
 *     `unproven` with stale BUMP/Atomic BEEF cleared until re-proved.
 *  3. `abortAction` is strictly refused once an action is `sending`, `unproven`,
 *     or `completed`.
 *  4. Crash-restart recovery picks up undelivered CAS outbox entries idempotently.
 */
export class WalletReconciler {
  constructor({
    runtime,
    headerStore,
    peer = {},
    store = new MemoryReconcilerStore(),
    spvFlags = 25,
    scriptWork = 4096,
    // Test-only seam: wrap the generated @bendbsv/core/wallet receive
    // operations to record or alter their results. Production callers must
    // leave this at the real module; the runtime never bypasses it on error.
    receiveBridge = wallet,
  }) {
    if (!runtime || !headerStore) {
      throw new WalletError('bad-argument', 'WalletReconciler requires { runtime, headerStore }');
    }
    this.runtime = runtime;
    this.headerStore = headerStore;
    this.peer = peer ?? {};
    this.store = store;
    this.spvFlags = spvFlags;
    this.scriptWork = scriptWork;
    this.receiveBridge = receiveBridge;

    this._loaded = false;
    /** @type {Map<string, ReturnType<typeof cloneAction>>} */
    this._actions = new Map();
    /** @type {Set<(ev: unknown) => void>} */
    this._listeners = new Set();
    this._lockChain = Promise.resolve();
    this._reconcileChain = Promise.resolve();
    this._pendingReorgs = [];
    this._continuous = null;
    this._closed = false;

    this._unsubReorg = this.headerStore.onReorg((ev) => {
      const p = this.handleReorg(ev);
      this._pendingReorgs.push(p);
      const settled = () => {
        const idx = this._pendingReorgs.indexOf(p);
        if (idx >= 0) this._pendingReorgs.splice(idx, 1);
      };
      void p.then(settled, settled);
    });
  }

  close() {
    this._closed = true;
    const detachReorg = () => {
      this._unsubReorg?.();
      this._unsubReorg = null;
    };
    const draining = this._continuous?.inFlight;
    const stopped = this.stop();
    if (draining) return stopped.then(detachReorg);
    detachReorg();
    return stopped;
  }

  start({ pollIntervalMs = 15000, maxBackoffMs = Math.max(120000, pollIntervalMs), streams = true } = {}) {
    if (!Number.isSafeInteger(pollIntervalMs) || pollIntervalMs < 1 || !Number.isSafeInteger(maxBackoffMs) ||
        maxBackoffMs < pollIntervalMs || maxBackoffMs > MAX_TIMER_MS || typeof streams !== 'boolean') {
      throw new WalletError('bad-argument', 'invalid continuous reconciliation options');
    }
    if (this._closed || this._continuous?.state === 'stopping') {
      throw new WalletError('invalid-transition', 'reconciler is closing or stopping');
    }
    if (this._continuous?.state === 'running') return;

    const run = {
      state: 'running', pollIntervalMs, maxBackoffMs, timer: null, inFlight: null, stopped: null,
      requested: false, subscriptions: [], streamErrors: {},
      nextRunAt: null, lastStartedAt: null, lastSuccessAt: null, lastError: null, consecutiveFailures: 0,
    };
    this._continuous = run;
    this._schedulePoll(run, 0);
    if (streams) {
      void this._subscribeWakeup(run, 'tips', this.peer.headerSync, 'subscribeTips');
      void this._subscribeWakeup(run, 'statuses', this.peer.broadcaster, 'subscribeStatuses');
    }
  }

  stop() {
    const run = this._continuous;
    if (!run || run.state === 'stopped') return Promise.resolve();
    if (run.state === 'stopping') return run.stopped;
    run.state = 'stopping';
    clearPoll(run);
    run.requested = false;
    run.stopped = Promise.resolve(run.inFlight).then(() => { run.state = 'stopped'; });
    for (const [name, unsubscribe] of run.subscriptions.splice(0)) this._unsubscribeWakeup(run, name, unsubscribe);
    return run.stopped;
  }

  getHealth() {
    const run = this._continuous;
    return {
      state: run?.state ?? 'stopped',
      inFlight: Boolean(run?.inFlight),
      nextRunAt: run?.nextRunAt ?? null,
      lastStartedAt: run?.lastStartedAt ?? null,
      lastSuccessAt: run?.lastSuccessAt ?? null,
      lastError: run?.lastError ?? null,
      consecutiveFailures: run?.consecutiveFailures ?? 0,
      streamErrors: { ...run?.streamErrors },
    };
  }

  async _subscribeWakeup(run, name, peer, method) {
    if (typeof peer?.[method] !== 'function') return;
    try {
      const unsubscribe = await peer[method](() => this._wakePoll(run));
      if (typeof unsubscribe !== 'function') {
        throw new WalletError('bad-argument', 'stream subscription did not return an unsubscribe function');
      }
      if (run.state === 'running') run.subscriptions.push([name, unsubscribe]);
      else this._unsubscribeWakeup(run, name, unsubscribe);
    } catch (error) {
      run.streamErrors[name] = errorMessage(error);
    }
  }

  _unsubscribeWakeup(run, name, unsubscribe) {
    try {
      unsubscribe();
    } catch (error) {
      run.streamErrors[name] = errorMessage(error);
    }
  }

  _wakePoll(run) {
    if (run.state !== 'running' || run.consecutiveFailures > 0 || run.requested) return;
    run.requested = true;
    if (!run.inFlight) this._schedulePoll(run, 0);
  }

  _schedulePoll(run, delay) {
    clearPoll(run);
    run.nextRunAt = Date.now() + delay;
    run.timer = setTimeout(() => {
      clearPoll(run);
      if (run.state !== 'running') return;
      run.requested = false;
      run.inFlight = this._runPoll(run);
    }, delay);
  }

  async _runPoll(run) {
    run.lastStartedAt = Date.now();
    try {
      const report = await this.reconcileOnce({ discoverInbound: true, maxHeaderBatches: 1 });
      if (report.inbound?.errors.length) {
        throw new Error('receive discovery: ' + report.inbound.errors[0].error);
      }
      if (report.peerErrors?.length) {
        const { operation, message } = report.peerErrors[0];
        throw new Error(operation + ': ' + message);
      }
      run.lastSuccessAt = Date.now();
      run.lastError = null;
      run.consecutiveFailures = 0;
    } catch (error) {
      run.lastError = errorMessage(error);
      run.consecutiveFailures += 1;
    } finally {
      run.inFlight = null;
      if (run.state === 'running') {
        const delay = run.consecutiveFailures > 0
          ? Math.min(run.pollIntervalMs * (2 ** run.consecutiveFailures), run.maxBackoffMs)
          : run.requested ? 0 : run.pollIntervalMs;
        run.requested = false;
        this._schedulePoll(run, delay);
      }
    }
  }

  onUpdate(listener) {
    if (typeof listener !== 'function') {
      throw new WalletError('bad-argument', 'onUpdate listener must be a function');
    }
    this._listeners.add(listener);
    return () => { this._listeners.delete(listener); };
  }

  _emit(event) {
    for (const listener of this._listeners) {
      listener(event);
    }
  }

  _withLock(fn) {
    const run = this._lockChain.then(fn, fn);
    this._lockChain = run.then(() => {}, () => {});
    return run;
  }

  async _ensureLoaded() {
    if (this._loaded) return;
    const raw = await this.store.load();
    if (raw) {
      this._hydrate(raw);
    }
    this._loaded = true;
  }

  _serialize() {
    const items = [...this._actions.values()].map((rec) => ({
      txidHex: rec.txidHex,
      reference: rec.reference,
      status: rec.status,
      outboxId: rec.outboxId,
      signedTxHex: rec.signedTx ? bytesToHex(rec.signedTx) : null,
      blockHeight: rec.blockHeight !== null ? rec.blockHeight.toString() : null,
      blockHashHex: rec.blockHashHex,
      bumpHex: rec.bumpBytes ? bytesToHex(rec.bumpBytes) : null,
      atomicBeefHex: rec.atomicBeef ? bytesToHex(rec.atomicBeef) : null,
      competingTxs: rec.competingTxs.slice(),
      failureReason: rec.failureReason,
      lastBroadcastStatus: rec.lastBroadcastStatus,
      lastProofError: rec.lastProofError,
      attempts: rec.attempts,
      reorgCount: rec.reorgCount,
    }));
    return { schema: 1, actions: items };
  }

  _hydrate(doc) {
    if (!doc || doc.schema !== 1 || !Array.isArray(doc.actions)) {
      throw new WalletError('invalid-format', 'corrupt persisted reconciler snapshot');
    }
    this._actions = new Map();
    for (const item of doc.actions) {
      const txidHex = String(item.txidHex).toLowerCase();
      this._actions.set(txidHex, {
        txidHex,
        reference: item.reference ?? null,
        status: item.status,
        outboxId: item.outboxId ?? null,
        signedTx: item.signedTxHex ? hexToBytes(item.signedTxHex) : null,
        blockHeight: item.blockHeight != null ? BigInt(item.blockHeight) : null,
        blockHashHex: item.blockHashHex ?? null,
        bumpBytes: item.bumpHex ? hexToBytes(item.bumpHex) : null,
        atomicBeef: item.atomicBeefHex ? hexToBytes(item.atomicBeefHex) : null,
        competingTxs: Array.isArray(item.competingTxs) ? item.competingTxs.slice() : [],
        failureReason: item.failureReason ?? null,
        lastBroadcastStatus: item.lastBroadcastStatus ?? null,
        lastProofError: item.lastProofError ?? null,
        attempts: Number(item.attempts ?? 0),
        reorgCount: Number(item.reorgCount ?? 0),
      });
    }
  }

  async _persist() {
    await this.store.save(this._serialize());
  }

  async getAction(txidHex) {
    await this._ensureLoaded();
    const rec = this._actions.get(String(txidHex).toLowerCase());
    return rec ? cloneAction(rec) : null;
  }

  async getActionByReference(reference) {
    await this._ensureLoaded();
    for (const rec of this._actions.values()) {
      if (rec.reference === reference) return cloneAction(rec);
    }
    return null;
  }

  async listActions(filter = {}) {
    await this._ensureLoaded();
    const out = [];
    for (const rec of this._actions.values()) {
      if (filter.status && rec.status !== filter.status) continue;
      out.push(cloneAction(rec));
    }
    return out;
  }

  async getProofPackage(txidHex) {
    await this._ensureLoaded();
    const rec = this._actions.get(String(txidHex).toLowerCase());
    if (!rec || rec.status !== 'completed' || !rec.bumpBytes || !rec.atomicBeef || rec.blockHeight === null) {
      return null;
    }
    return {
      txidHex: rec.txidHex,
      blockHeight: rec.blockHeight,
      blockHashHex: rec.blockHashHex,
      bumpBytes: rec.bumpBytes.slice(),
      atomicBeef: rec.atomicBeef.slice(),
    };
  }

  registerAction({ txidHex, reference = null, status, signedTx = null, outboxId = null }) {
    return this._withLock(async () => {
      await this._ensureLoaded();
      if (typeof txidHex !== 'string' || txidHex.length !== 64 || !VALID_STATUSES.has(status)) {
        throw new WalletError('bad-argument', 'invalid txidHex or action status');
      }
      if (status === 'completed') {
        throw new WalletError('invalid-transition', 'cannot register action directly as completed without Bend SPV proof');
      }
      const norm = txidHex.toLowerCase();
      const existing = this._actions.get(norm);
      const prevStatus = existing?.status ?? null;
      const rec = existing ?? {
        txidHex: norm,
        reference,
        status,
        outboxId,
        signedTx: signedTx ? signedTx.slice() : null,
        blockHeight: null,
        blockHashHex: null,
        bumpBytes: null,
        atomicBeef: null,
        competingTxs: [],
        failureReason: null,
        lastBroadcastStatus: null,
        lastProofError: null,
        attempts: 0,
        reorgCount: 0,
      };
      if (reference !== null) rec.reference = reference;
      if (outboxId !== null) rec.outboxId = outboxId;
      if (signedTx) rec.signedTx = signedTx.slice();
      rec.status = status;
      this._actions.set(norm, rec);
      await this._persist();
      if (prevStatus !== status) {
        this._emit({ type: 'status-changed', txidHex: norm, previousStatus: prevStatus, status });
      }
      return cloneAction(rec);
    });
  }

  async _syncFromWalletOutboxLocked() {
    const snap = await this.runtime.store.load();
    const discovered = [];
    let dirty = false;

    for (const entry of snap.outbox) {
      if (entry.kind !== 'broadcast' && entry.kind !== 'no-send') continue;
      const norm = String(entry.txidHex).toLowerCase();
      const existing = this._actions.get(norm);
      if (!existing) {
        const status = entry.kind === 'no-send'
          ? 'nosend'
          : (entry.delivered ? 'unproven' : 'sending');
        const rec = {
          txidHex: norm,
          reference: null,
          status,
          outboxId: entry.id,
          signedTx: entry.signedTx ? entry.signedTx.slice() : null,
          blockHeight: null,
          blockHashHex: null,
          bumpBytes: null,
          atomicBeef: null,
          competingTxs: [],
          failureReason: null,
          lastBroadcastStatus: null,
          lastProofError: null,
          attempts: 0,
          reorgCount: 0,
        };
        this._actions.set(norm, rec);
        discovered.push(cloneAction(rec));
        dirty = true;
        this._emit({ type: 'status-changed', txidHex: norm, previousStatus: null, status });
      } else {
        if (existing.outboxId === null && entry.id != null) {
          existing.outboxId = entry.id;
          dirty = true;
        }
        if (!existing.signedTx && entry.signedTx) {
          existing.signedTx = entry.signedTx.slice();
          dirty = true;
        }
      }
    }

    if (dirty) await this._persist();
    return discovered;
  }

  syncFromWalletOutbox() {
    return this._withLock(async () => {
      await this._ensureLoaded();
      return this._syncFromWalletOutboxLocked();
    });
  }

  async sendPayment(options) {
    const { noSend = false, autoBroadcast = true, ...sendOpts } = options;
    const sent = await this.runtime.sendBrc29Payment({
      ...sendOpts,
      peer: sendOpts.peer ?? this.peer,
      autoBroadcast: false,
      noSend,
    });

    const snap = await this.runtime.store.load();
    const outboxMatch = snap.outbox.find((e) => e.txidHex.toLowerCase() === sent.txidHex.toLowerCase());
    const initialStatus = noSend ? 'nosend' : 'sending';

    const action = await this.registerAction({
      txidHex: sent.txidHex,
      reference: sendOpts.reference ?? null,
      status: initialStatus,
      signedTx: sent.signedTx,
      outboxId: outboxMatch?.id ?? null,
    });

    if (!noSend && autoBroadcast && this.peer.broadcaster) {
      await this.broadcastPending();
      const updated = await this.getAction(sent.txidHex);
      return { ...sent, action: updated ?? action };
    }
    return { ...sent, action };
  }

  async sendToAddress(options) {
    const { noSend = false, autoBroadcast = true, ...sendOpts } = options;
    const sent = await this.runtime.sendToAddress({
      ...sendOpts,
      peer: sendOpts.peer ?? this.peer,
      autoBroadcast: false,
      noSend,
    });

    const snap = await this.runtime.store.load();
    const outboxMatch = snap.outbox.find((e) => e.txidHex.toLowerCase() === sent.txidHex.toLowerCase());
    const initialStatus = noSend ? 'nosend' : 'sending';

    const action = await this.registerAction({
      txidHex: sent.txidHex,
      reference: sendOpts.reference ?? null,
      status: initialStatus,
      signedTx: sent.signedTx,
      outboxId: outboxMatch?.id ?? null,
    });

    if (!noSend && autoBroadcast && this.peer.broadcaster) {
      await this.broadcastPending();
      const updated = await this.getAction(sent.txidHex);
      return { ...sent, action: updated ?? action };
    }
    return { ...sent, action };
  }

  syncInboundOnce(options) {
    return this.discover(options);
  }

  discover(options = {}) {
    return this._withLock(() => this._discoverLocked(options));
  }

  prune({ pruneAgeMs = PRUNE_AGE_MS, ...options } = {}) {
    if (!Number.isSafeInteger(pruneAgeMs) || pruneAgeMs < 0) {
      throw new WalletError('bad-argument', 'pruneAgeMs must be a non-negative integer');
    }
    return this._withLock(() => this._walkReceiveAddresses('prune', { ...options, pruneAgeMs }));
  }

  async deepScanRange() {
    return (await this.runtime.listReceiveAddresses()).filter(({ status }) => status === 'pruned');
  }

  deepScan({ intervalMs = 250, ...options } = {}) {
    if (!Number.isSafeInteger(intervalMs) || intervalMs < 0 || intervalMs > MAX_TIMER_MS) {
      throw new WalletError('bad-argument', 'invalid deep-scan interval');
    }
    return this._withLock(() => this._walkReceiveAddresses('deepScan', { ...options, intervalMs }));
  }

  // Called by the host when its proof monitor knows a receipt must be retried.
  // The seen-mark reversal is the pure Bend op 60 transition; the host only
  // persists its result. Status is left to the discovery/prune decisions.
  unsee(index, outpoint) {
    const match = typeof outpoint === 'string' && /^([0-9a-f]{64})\.(0|[1-9][0-9]*)$/i.exec(outpoint);
    if (!Number.isSafeInteger(index) || index < 0 || !match || !isReceiveOutpoint(match[1], Number(match[2]))) {
      throw new WalletError('bad-argument', 'unsee requires a receive index and a valid txid.vout');
    }
    const key = outpointKey(match[1], Number(match[2]));
    return this._withLock(async () => {
      const snapshot = await this.runtime.store.load();
      const registry = readRegistryFromMetadata(snapshot.metadata, this.runtime._registryDefaults());
      const entry = registry.receiveEntries.find((row) => row.index === index);
      if (!entry || !entry.seen.includes(key)) return false;
      const expected = entry.seen.filter((point) => point !== key);
      const state = receiveReceiptState(registry);
      const result = this.receiveBridge.receiveUnsee({
        state, index: BigInt(index), outpoint: receiveText.encode(key),
      });
      if (result.status !== 'ok') throw new WalletError(result.status, 'receiveUnsee');
      const decoded = wallet.decodeReceiptState(result.state);
      if (decoded.nextIndex !== BigInt(registry.nextReceiveIndex ?? 0) ||
          decoded.entries.length !== registry.receiveEntries.length) {
        throw new WalletError('invalid-format', 'unsee transition changed the address set');
      }
      const rows = new Map(decoded.entries.map((row) => [row.index.toString(), row]));
      const wantedBytes = expected.map((point) => receiveText.encode(point));
      for (const row of registry.receiveEntries) {
        const next = rows.get(String(row.index));
        if (!next) throw new WalletError('invalid-format', 'unsee transition dropped an address index');
        // The selected entry may be reactivated by op 60; every other entry
        // must keep its exact active flag.
        if (row.index !== index && next.active !== (row.status === 'active')) {
          throw new WalletError('invalid-format', 'unsee transition changed an unrelated active flag');
        }
        const wanted = row.index === index ? wantedBytes : row.seen.map((point) => receiveText.encode(point));
        if (next.seen.length !== wanted.length || next.seen.some((point, i) =>
          point.length !== wanted[i].length || point.some((byte, j) => byte !== wanted[i][j]))) {
          throw new WalletError('invalid-format', 'unsee transition changed unrelated seen marks');
        }
      }
      entry.seen = expected;
      entry.status = rows.get(String(index)).active ? 'active' : 'pruned';
      await this.runtime.store.commitCas(snapshot.version, snapshot.stateBytes, [],
        writeRegistryToMetadata(snapshot.metadata, registry));
      return true;
    });
  }

  async _discoverLocked(options) {
    const { discovered, skippedSpent, errors } = await this._walkReceiveAddresses('discover', options);
    return { discovered, skippedSpent, errors };
  }

  async _scanReceiveAddress(address) {
    const indexer = this.peer.chainIndexer;
    const rows = await indexer.getUtxosByScriptHash(address);
    if (!Array.isArray(rows) || rows.some((row) => !isReceiveOutpoint(row?.txidHex, row?.vout))) {
      throw new WalletError('invalid-receipt', 'receive indexer returned malformed outpoints');
    }
    const unique = new Map(rows.map(({ txidHex, vout }) => [outpointKey(txidHex, vout), { txidHex, vout }]));
    const utxos = [...unique.values()];
    if (!indexer.getSpends || !utxos.length) return { utxos, skippedSpent: 0, spentOutpoints: [] };
    const live = [];
    const spentOutpoints = [];
    for (let start = 0; start < utxos.length; start += 64) {
      const batch = utxos.slice(start, start + 64);
      const reports = await this.runtime._checkSpends(batch.map(({ txidHex, vout }) => ({ txid: hexToBytes(txidHex), vout })), indexer);
      batch.forEach((utxo, index) => {
        if (reports[index].spent) spentOutpoints.push(outpointKey(utxo.txidHex, utxo.vout));
        else live.push(utxo);
      });
    }
    return { utxos: live, skippedSpent: utxos.length - live.length, spentOutpoints };
  }

  async _walkReceiveAddresses(mode, { origin, onError, onProgress, pruneAgeMs, intervalMs } = {}) {
    const report = { discovered: [], skippedSpent: 0, errors: [], pruned: [], reactivated: [] };
    if (!this.peer.chainIndexer?.getUtxosByScriptHash || !this.peer.proofSource) {
      if (mode !== 'discover') throw new WalletError('missing-dependency', 'receive scan requires an indexer and proof source');
      return report;
    }

    await this.runtime.refreshChainEvidence();
    // BRC-155 "older than"/"past": strict comparisons, matching
    // receive_discovery.is_stale. Equality is not stale.
    const now = Date.now();
    const stale = (entry) => now > entry.createdAt + pruneAgeMs ||
      (entry.expiresAt != null && now > entry.expiresAt);
    if (mode === 'prune') return this._pruneReceipts(report, { origin, onError, onProgress, stale });
    if (mode === 'deepScan') return this._deepScanReceipts(report, { origin, onError, onProgress, intervalMs });

    const entries = (await this.runtime.listReceiveAddresses()).filter((entry) => entry.status === 'active');
    const initial = await this.runtime.store.load();
    const tracked = new Set(wallet.decodeWalletState(initial.stateBytes).outputs.map((row) => outpointKey(row.txid, row.vout)));

    for (const entry of entries) {
      const { address, index } = entry;
      await notifyDiscovery(onProgress, { address, index });
      const reportError = async (error) => {
        const failure = { address, index, error: errorMessage(error) };
        report.errors.push(failure);
        await notifyDiscovery(onError, failure);
      };

      try {
        const { utxos, skippedSpent } = await this._scanReceiveAddress(address);
        report.skippedSpent += skippedSpent;
        for (const utxo of utxos) {
          const point = outpointKey(utxo.txidHex, utxo.vout);
          if (tracked.has(point) && entry.seen.includes(point)) continue;
          let item;
          try {
            item = await this._internalizeReceiveHint(entry, utxo, origin);
          } catch (error) {
            await reportError(error);
            continue;
          }
          if (!item) continue;
          tracked.add(point);
          report.discovered.push(item);
          this._emitInternalized(item, entry);
        }
      } catch (error) {
        await reportError(error);
      }
    }
    return report;
  }

  _emitInternalized(item, entry) {
    this._emit({
      type: item.blockHeight === null ? 'inbound-pending' : 'inbound-confirmed',
      txidHex: item.txidHex,
      previousStatus: null,
      status: item.blockHeight === null ? 'unproven' : 'completed',
      blockHeight: item.blockHeight,
      detail: 'internalized ' + item.satoshis + ' sats to ' + entry.address + ' (index ' + entry.index + ')',
    });
  }

  // BRC-155 prune: fresh-scan stale active entries, absorb live UTXOs first,
  // then let the pure Bend prune decide which entries retire. The host only
  // supplies staleness (clock), funded flags (untrusted scan) and the durable
  // ingestion outcome; it never flips status itself.
  async _pruneReceipts(report, { origin, onError, onProgress, stale }) {
    const initial = await this.runtime.store.load();
    const registry = readRegistryFromMetadata(initial.metadata, this.runtime._registryDefaults());
    const targets = registry.receiveEntries
      .filter((entry) => entry.status === 'active' && stale(entry))
      .sort((a, b) => a.index - b.index);
    const scan = new Map();
    for (const entry of targets) {
      await notifyDiscovery(onProgress, { address: entry.address, index: entry.index });
      try {
        const { utxos, skippedSpent, spentOutpoints } = await this._scanReceiveAddress(entry.address);
        report.skippedSpent += skippedSpent;
        scan.set(entry.index, { address: entry.address, utxos, spentOutpoints });
      } catch (error) {
        scan.set(entry.index, { address: entry.address, error });
        const failure = { address: entry.address, index: entry.index, error: errorMessage(error) };
        report.errors.push(failure);
        await notifyDiscovery(onError, failure);
      }
    }

    let ingestion = 2;
    const tracked = new Set(wallet.decodeWalletState(initial.stateBytes).outputs
      .map((row) => outpointKey(row.txid, row.vout)));
    for (const entry of targets) {
      const found = scan.get(entry.index);
      if (!found || found.error || !found.utxos.length) continue;
      for (const utxo of found.utxos) {
        const point = outpointKey(utxo.txidHex, utxo.vout);
        if (tracked.has(point) && entry.seen.includes(point)) continue;
        try {
          const item = await this._internalizeReceiveHint(entry, utxo, origin);
          if (!item) {
            ingestion = 0;
            continue;
          }
          tracked.add(point);
          report.discovered.push(item);
          this._emitInternalized(item, entry);
        } catch (error) {
          ingestion = error?.code === 'CAS_CONFLICT' ? 1 : 0;
          const failure = { address: entry.address, index: entry.index, error: errorMessage(error) };
          report.errors.push(failure);
          await notifyDiscovery(onError, failure);
        }
      }
    }

    const outcome = await this._commitReceiveReceipts((current, snapshot) => {
      const ordered = receiptEntriesInOrder(current);
      const staleFlags = new Uint8Array(ordered.length);
      const fundedFlags = new Uint8Array(ordered.length);
      const spendable = spendableOutpoints(snapshot.stateBytes);
      ordered.forEach((entry, i) => {
        const found = scan.get(entry.index);
        // Absent fresh evidence is presented as not stale: Bend can never
        // retire an address on an unscanned or failed-scanned entry.
        if (entry.status !== 'active' || !found || found.error || !stale(entry)) return;
        // The scan was positional against the entry seen at walk start. If a
        // competing writer replaced the identity at this index, its evidence
        // does not describe the current entry.
        if (found.address !== entry.address) return;
        staleFlags[i] = 1;
        // A durable credit from an earlier interrupted pass is evidence that
        // survives reopen: never retire an address that still holds value,
        // even if the untrusted hint now reports it empty.
        const absorbed = Array.isArray(entry.seen) && entry.seen.some((point) =>
          spendable.has(point) && !found.spentOutpoints.includes(point));
        fundedFlags[i] = found.utxos.length || absorbed ? 1 : 0;
      });
      const state = receiveReceiptState(current);
      const result = this.receiveBridge.receivePrune({ state, staleFlags, fundedFlags, ingestion });
      if (result.status !== 'ok') throw new WalletError(result.status, 'receivePrune');
      return applyReceiveReceiptState(current, result.state);
    });
    report.pruned.push(...outcome.pruned.sort((a, b) => a - b));
    return report;
  }

  // BRC-155 deep scan: one Bend decision per pruned entry. Resurrection is
  // granted only for a funded entry whose ingestion is durable; a failed
  // internalize still runs the decision and must leave the entry pruned.
  async _deepScanReceipts(report, { origin, onError, onProgress, intervalMs }) {
    const initial = await this.runtime.store.load();
    const registry = readRegistryFromMetadata(initial.metadata, this.runtime._registryDefaults());
    const targets = registry.receiveEntries
      .filter((entry) => entry.status === 'pruned')
      .sort((a, b) => a.index - b.index);
    const tracked = new Set(wallet.decodeWalletState(initial.stateBytes).outputs
      .map((row) => outpointKey(row.txid, row.vout)));
    let lastScanAt = null;
    for (const target of targets) {
      await notifyDiscovery(onProgress, { address: target.address, index: target.index });
      if (lastScanAt !== null) {
        const remaining = intervalMs - (Date.now() - lastScanAt);
        if (remaining > 0) await new Promise((resolve) => setTimeout(resolve, remaining));
      }
      lastScanAt = Date.now();

      let funded = false;
      let ingestion = 2;
      let spentHere = [];
      try {
        const { utxos, skippedSpent, spentOutpoints } = await this._scanReceiveAddress(target.address);
        report.skippedSpent += skippedSpent;
        spentHere = spentOutpoints;
        funded = utxos.length > 0;
        const seen = new Set(target.seen);
        for (const utxo of utxos) {
          const point = outpointKey(utxo.txidHex, utxo.vout);
          // Already credited and marked: internalize is idempotent, but the
          // receipt decision still needs the truthful durable verdict.
          if (tracked.has(point) && seen.has(point)) continue;
          try {
            const pending = [];
            const item = await this._internalizeReceiveHint(target, utxo, origin,
              { funded, ingestion: 2, spentHere, reactivated: pending });
            if (!item) {
              ingestion = 0;
              continue;
            }
            tracked.add(point);
            seen.add(point);
            report.reactivated.push(...pending);
            report.discovered.push(item);
            this._emitInternalized(item, target);
          } catch (error) {
            ingestion = error?.code === 'CAS_CONFLICT' ? 1 : 0;
            const failure = { address: target.address, index: target.index, error: errorMessage(error) };
            report.errors.push(failure);
            await notifyDiscovery(onError, failure);
          }
        }
      } catch (error) {
        const failure = { address: target.address, index: target.index, error: errorMessage(error) };
        report.errors.push(failure);
        await notifyDiscovery(onError, failure);
        continue;
      }

      try {
        const outcome = await this._commitReceiveReceipts((current, snapshot) => {
          const entry = current.receiveEntries.find((row) => row.index === target.index);
          if (!entry || entry.status !== 'pruned' || entry.address !== target.address) return { changed: false };
          // Re-derive funding from the committed snapshot: a crash after the
          // durable credit but before this decision is recovered without a
          // second network hint, and a competing writer's fresh credit is not
          // discarded by stale scan evidence.
          const spendable = spendableOutpoints(snapshot.stateBytes);
          const absorbed = Array.isArray(entry.seen) && entry.seen.some((point) =>
            spendable.has(point) && !spentHere.includes(point));
          const state = receiveReceiptState(current);
          const result = this.receiveBridge.receiveDeepResurrect({
            state,
            index: BigInt(target.index),
            funded: funded || absorbed,
            ingestion: absorbed ? 2 : ingestion,
          });
          if (result.status !== 'ok') throw new WalletError(result.status, 'receiveDeepResurrect');
          return applyReceiveReceiptState(current, result.state);
        });
        if (outcome.reactivated) report.reactivated.push(...outcome.reactivated.sort((a, b) => a - b));
      } catch (error) {
        const failure = { address: target.address, index: target.index, error: errorMessage(error) };
        report.errors.push(failure);
        await notifyDiscovery(onError, failure);
      }
    }
    return report;
  }

  // Serialized transactional boundary for receipt mutations: reload the
  // committed snapshot, run the pure Bend decision on it, persist the
  // candidate, and adopt only after the save returns. A competing writer
  // (CAS conflict) is retried from its committed version; any other save
  // failure propagates with the live registry unchanged (BRC-155 R017).
  async _commitReceiveReceipts(decide) {
    for (let attempt = 0; attempt < RECEIVE_STATE_ATTEMPTS; attempt += 1) {
      const snapshot = await this.runtime.store.load();
      const registry = readRegistryFromMetadata(snapshot.metadata, this.runtime._registryDefaults());
      const outcome = await decide(registry, snapshot);
      if (!outcome.changed) return outcome;
      try {
        await this.runtime.store.commitCas(snapshot.version, snapshot.stateBytes, [],
          writeRegistryToMetadata(snapshot.metadata, registry));
        return outcome;
      } catch (error) {
        if (error?.code !== 'CAS_CONFLICT' || attempt === RECEIVE_STATE_ATTEMPTS - 1) throw error;
      }
    }
  }

  async _internalizeReceiveHint(entry, utxo, origin, adopt = null) {
    const txidHex = utxo.txidHex.toLowerCase();
    const mp = await this.peer.proofSource.getMerklePath?.(txidHex);
    let atomicBeef;
    let blockHeight = null;
    let spvOptions;
    if (mp?.bumpBytes instanceof Uint8Array && mp.bumpBytes.length > 0) {
      const rawTx = await this.peer.proofSource.getRawTx?.(txidHex);
      if (!(rawTx instanceof Uint8Array) || !rawTx.length) return null;
      const hashed = consumer.hash256(rawTx);
      if (hashed.status !== 'ok' || bytesToHex(hashed.digest) !== txidHex) {
        throw new WalletError('invalid-receipt', 'discovered transaction ID does not match the indexer hint');
      }
      blockHeight = readBumpBlockHeight(mp.bumpBytes);
      if (blockHeight === null) throw new WalletError('invalid-receipt', 'invalid discovered BUMP height');

      atomicBeef = buildMinedAtomicBeef({ txid: hashed.digest, rawTx, bumpBytes: mp.bumpBytes });
      const canonicalHeaders = await this.headerStore.getCanonicalHeaders?.([blockHeight]);
      const anchor = canonicalHeaders ? { canonicalHeaders } : await this.headerStore.getSpvAnchorForHeight(blockHeight);
      if (!anchor) return null;
      spvOptions = { mode: 'atomic', ...anchor, flags: this.spvFlags, scriptWork: this.scriptWork };
    } else {
      if (!this.runtime.chain.requiresFundingEvidence) return null;
      const beef = await this.runtime.chain.getInputBeef(txidHex);
      if (!beef?.length) return null;
      const encoded = consumer.encodeAtomicBeef(hexToBytes(txidHex), beef);
      if (encoded.status !== 'ok') return null;
      atomicBeef = encoded.atomicBeef;
    }
    const res = await this.runtime.internalizeDeposit({
      atomicBeef, outputIndex: utxo.vout, role: 'receive', index: entry.index, spvOptions, origin,
      // When the caller has a receipt decision to make, run it on the private
      // candidate so credit+adoption persist in one CAS; a refusal returns
      // null and the credit commits alone (never lose a verified deposit).
      adoptReceipt: adopt ? ({ registry, stateBytes }) => {
        const current = registry.receiveEntries.find((row) => row.index === entry.index);
        if (!current || current.status !== 'pruned') return null;
        const spendable = spendableOutpoints(stateBytes);
        const absorbed = Array.isArray(current.seen) &&
          current.seen.some((point) => spendable.has(point) && !adopt.spentHere.includes(point));
        const result = this.receiveBridge.receiveDeepResurrect({
          state: receiveReceiptState(registry),
          index: BigInt(entry.index),
          funded: adopt.funded || absorbed,
          ingestion: absorbed ? 2 : adopt.ingestion,
        });
        if (result.status !== 'ok') return null;
        const nextRegistry = structuredClone(registry);
        const outcome = applyReceiveReceiptState(nextRegistry, result.state);
        if (!outcome.changed) return null;
        adopt.reactivated.push(...outcome.reactivated);
        return { registry: nextRegistry };
      } : null,
    }, true);
    return { txidHex: res.txidHex, vout: res.vout, satoshis: res.satoshis, address: entry.address, index: entry.index, blockHeight };
  }

  abortAction(reference, origin) {
    return this._withLock(async () => {
      await this._ensureLoaded();
      await this._syncFromWalletOutboxLocked();

      let rec = null;
      for (const candidate of this._actions.values()) {
        if (candidate.reference === reference) {
          rec = candidate;
          break;
        }
      }
      if (rec && NON_ABORTABLE_STATUSES.has(rec.status)) {
        throw new WalletError(
          'invalid-transition',
          `cannot abort action ${reference} in status '${rec.status}'`,
        );
      }

      // Also check persisted WST1 state in case process crashed before reference was linked.
      const snap = await this.runtime.store.load();
      const wst = wallet.decodeWalletState(snap.stateBytes);
      const refBytes = new TextEncoder().encode(reference);
      const draft = wst.drafts.find((d) =>
        d.reference.length === refBytes.length && d.reference.every((b, i) => b === refBytes[i]),
      );
      if (draft && draft.state === 'signed') {
        throw new WalletError(
          'invalid-transition',
          `cannot abort signed action ${reference}`,
        );
      }

      await this.runtime.abortPendingAction(reference, origin);

      if (rec) {
        const prev = rec.status;
        rec.status = 'failed';
        rec.failureReason = 'aborted';
        await this._persist();
        this._emit({
          type: 'status-changed',
          txidHex: rec.txidHex,
          previousStatus: prev,
          status: 'failed',
          detail: 'aborted',
        });
        return cloneAction(rec);
      }

      return {
        txidHex: '',
        reference,
        status: 'failed',
        outboxId: null,
        signedTx: null,
        blockHeight: null,
        blockHashHex: null,
        bumpBytes: null,
        atomicBeef: null,
        competingTxs: [],
        failureReason: 'aborted',
        lastBroadcastStatus: null,
        lastProofError: null,
        attempts: 0,
        reorgCount: 0,
      };
    });
  }

  async _tryPromoteWithBumpLocked(rec, bumpBytes) {
    if (!(bumpBytes instanceof Uint8Array) || bumpBytes.length === 0) {
      rec.lastProofError = 'invalid-receipt';
      await this._persist();
      this._emit({
        type: 'proof-rejected',
        txidHex: rec.txidHex,
        previousStatus: rec.status,
        status: rec.status,
        detail: 'empty bump bytes',
      });
      return { promoted: false, reason: 'invalid-receipt' };
    }

    let rawTx = rec.signedTx;
    if (!rawTx && this.peer.proofSource?.getRawTx) {
      const fetched = await this.peer.proofSource.getRawTx(rec.txidHex);
      if (fetched instanceof Uint8Array && fetched.length > 0) {
        const hashed = consumer.hash256(fetched);
        if (hashed.status === 'ok' && bytesToHex(hashed.digest) === rec.txidHex) {
          rawTx = fetched.slice();
          rec.signedTx = rawTx;
        }
      }
    }
    if (!rawTx) {
      rec.lastProofError = 'missing-raw-tx';
      await this._persist();
      this._emit({
        type: 'proof-rejected',
        txidHex: rec.txidHex,
        previousStatus: rec.status,
        status: rec.status,
        detail: 'missing raw transaction bytes for SPV verification',
      });
      return { promoted: false, reason: 'missing-raw-tx' };
    }

    const blockHeight = readBumpBlockHeight(bumpBytes);
    if (blockHeight === null) {
      rec.lastProofError = 'invalid-receipt';
      await this._persist();
      this._emit({
        type: 'proof-rejected',
        txidHex: rec.txidHex,
        previousStatus: rec.status,
        status: rec.status,
        detail: 'malformed BUMP blockHeight varint',
      });
      return { promoted: false, reason: 'invalid-receipt' };
    }

    const spvAnchor = await this.headerStore.getSpvAnchorForHeight(blockHeight);
    if (!spvAnchor) {
      rec.lastProofError = 'missing-header';
      await this._persist();
      this._emit({
        type: 'proof-rejected',
        txidHex: rec.txidHex,
        previousStatus: rec.status,
        status: rec.status,
        detail: `header at height ${blockHeight} not in canonical HeaderStore`,
      });
      return { promoted: false, reason: 'missing-header' };
    }

    const txidBytes = hexToBytes(rec.txidHex);
    const minedAtomicBeef = buildMinedAtomicBeef({ txid: txidBytes, rawTx, bumpBytes });

    // Delegate full BUMP Merkle path + header PoW + root binding strictly to pure Bend SPV!
    const spvRes = consumer.verifySpv(minedAtomicBeef, {
      mode: 'atomic',
      baseHeight: spvAnchor.baseHeight,
      anchor: spvAnchor.anchor,
      headers: spvAnchor.headers,
      flags: this.spvFlags,
      scriptWork: this.scriptWork,
      minimumFee: 0n,
      finality: null,
    });

    if (spvRes.status !== 'ok' || bytesToHex(spvRes.txid) !== rec.txidHex) {
      const reason = spvRes.status !== 'ok' ? spvRes.status : 'txid-mismatch';
      rec.lastProofError = reason;
      await this._persist();
      this._emit({
        type: 'proof-rejected',
        txidHex: rec.txidHex,
        previousStatus: rec.status,
        status: rec.status,
        detail: `Bend SPV rejected BUMP: ${reason}`,
      });
      return { promoted: false, reason };
    }

    const prevStatus = rec.status;
    rec.status = 'completed';
    rec.failureReason = null;
    rec.competingTxs = [];
    rec.blockHeight = blockHeight;
    rec.blockHashHex = bytesToHex(spvAnchor.anchor.id);
    rec.bumpBytes = bumpBytes.slice();
    rec.atomicBeef = minedAtomicBeef;
    rec.lastProofError = null;
    await this._persist();
    this._emit({
      type: 'status-changed',
      txidHex: rec.txidHex,
      previousStatus: prevStatus,
      status: 'completed',
      blockHeight,
    });
    return { promoted: true };
  }

  verifyAndPromote(txidHex, bumpBytes) {
    return this._withLock(async () => {
      await this._ensureLoaded();
      const rec = this._actions.get(String(txidHex).toLowerCase());
      if (!rec) {
        throw new WalletError('unknown-reference', `no tracked action for txid ${txidHex}`);
      }
      if (rec.status === 'failed' && !failedByBroadcaster(rec)) {
        throw new WalletError('invalid-transition', `cannot promote failed action ${txidHex}`);
      }
      const res = await this._tryPromoteWithBumpLocked(rec, bumpBytes);
      return { ...res, action: cloneAction(rec) };
    });
  }

  async _broadcastPendingLocked(peerErrors, promoted) {
    await this._syncFromWalletOutboxLocked();
    if (!this.peer.broadcaster) {
      return { attempted: 0, accepted: 0, failed: [] };
    }
    let attempted = 0;
    let accepted = 0;
    const failed = [];

    for (const rec of this._actions.values()) {
      if (rec.status !== 'sending' || !rec.signedTx) continue;
      attempted += 1;
      rec.attempts += 1;

      let res;
      try {
        await this.runtime.checkBroadcastInputs?.(rec.signedTx, rec.txidHex, this.peer.chainIndexer);
        res = await this.peer.broadcaster.broadcast(rec.signedTx);
      } catch (err) {
        // Transient network error: remain 'sending' and keep outbox undelivered for idempotent retry.
        rec.lastBroadcastStatus = errorMessage(err);
        peerErrors?.push({ operation: 'broadcast', txidHex: rec.txidHex, message: rec.lastBroadcastStatus });
        await this._persist();
        continue;
      }

      const prevBroadcastStatus = rec.lastBroadcastStatus;
      rec.lastBroadcastStatus = res.rawStatus ?? res.status;
      if (rec.lastBroadcastStatus && rec.lastBroadcastStatus !== prevBroadcastStatus) {
        this._emit({
          type: 'broadcast-status',
          txidHex: rec.txidHex,
          previousStatus: rec.status,
          status: rec.status,
          broadcastStatus: rec.lastBroadcastStatus,
          detail: res.detail ?? rec.lastBroadcastStatus,
        });
      }

      if (res.accepted) {
        accepted += 1;
        if (rec.outboxId !== null) {
          await this.runtime.store.markDelivered(rec.outboxId);
        }
        // SECURITY INVARIANT: Even if broadcaster claims 'completed' / 'MINED',
        // transition only to 'unproven' until Bend SPV verifies a real BUMP!
        const prev = rec.status;
        rec.status = 'unproven';
        await this._persist();
        this._emit({
          type: 'status-changed',
          txidHex: rec.txidHex,
          previousStatus: prev,
          status: 'unproven',
          detail: rec.lastBroadcastStatus,
        });
        if (res.merklePathBytes instanceof Uint8Array && res.merklePathBytes.length > 0) {
          const proof = await this._tryPromoteWithBumpLocked(rec, res.merklePathBytes);
          if (proof.promoted) promoted?.push(rec.txidHex);
        }
      } else if (BROADCAST_FAILURES.has(res.status)) {
        if (rec.outboxId !== null) {
          await this.runtime.store.markDelivered(rec.outboxId);
        }
        if (res.merklePathBytes instanceof Uint8Array && res.merklePathBytes.length > 0) {
          const proof = await this._tryPromoteWithBumpLocked(rec, res.merklePathBytes);
          if (proof.promoted) {
            promoted?.push(rec.txidHex);
            continue;
          }
        }
        const prev = rec.status;
        rec.status = 'failed';
        rec.failureReason = res.status;
        rec.competingTxs = Array.isArray(res.competingTxs) ? res.competingTxs.slice() : [];
        await this._persist();
        failed.push(rec.txidHex);
        this._emit({
          type: 'status-changed',
          txidHex: rec.txidHex,
          previousStatus: prev,
          status: 'failed',
          detail: res.detail ?? res.status,
        });
      } else {
        // Unknown / transient rejection status: keep 'sending' for retry.
        await this._persist();
      }
    }

    return { attempted, accepted, failed };
  }

  broadcastPending() {
    return this._withLock(async () => {
      await this._ensureLoaded();
      return this._broadcastPendingLocked();
    });
  }

  handleReorg(reorgEvent) {
    return this._withLock(async () => {
      await this._ensureLoaded();
      if (!reorgEvent || typeof reorgEvent.commonAncestorHeight !== 'bigint') {
        throw new WalletError('bad-argument', 'handleReorg requires a valid ReorgEvent');
      }
      await this.runtime.refreshChainEvidence?.();
      const ancestorH = reorgEvent.commonAncestorHeight;
      const downgraded = [];

      for (const rec of this._actions.values()) {
        if (rec.status === 'completed' && rec.blockHeight !== null && rec.blockHeight > ancestorH) {
          const oldHeight = rec.blockHeight;
          rec.status = 'unproven';
          rec.blockHeight = null;
          rec.blockHashHex = null;
          rec.bumpBytes = null;
          rec.atomicBeef = null;
          rec.lastProofError = 'reorg-detached';
          rec.reorgCount += 1;
          downgraded.push(rec.txidHex);
          this._emit({
            type: 'reorg-downgraded',
            txidHex: rec.txidHex,
            previousStatus: 'completed',
            status: 'unproven',
            blockHeight: oldHeight,
            detail: `detached by reorg at ancestor ${ancestorH}`,
          });
        }
      }

      if (downgraded.length > 0) {
        await this._persist();
      }
      return downgraded;
    });
  }

  async _drainPendingReorgs() {
    const downgraded = [];
    while (this._pendingReorgs.length > 0) {
      const batch = await Promise.all(this._pendingReorgs.slice());
      for (const ids of batch) {
        if (Array.isArray(ids)) downgraded.push(...ids);
      }
    }
    return downgraded;
  }

  reconcileOnce(options) {
    // This queue covers header IO too. Reorg handlers keep using the independent wallet lock.
    const run = this._reconcileChain.then(() => this._reconcileOnce(options));
    this._reconcileChain = run.catch(() => {});
    return run;
  }

  async _reconcileOnce({
    syncHeaders = true, broadcast = true, pollProofs = true, discoverInbound = false, maxHeaderBatches,
  } = {}) {
    let headersSynced = 0n;
    const reorgsObserved = [];
    const downgraded = [];

    // Step 1 (outside lock so HeaderStore onReorg listener can run handleReorg without deadlock)
    if (syncHeaders && this.peer.headerSync) {
      const syncRep = await this.headerStore.syncFrom(this.peer.headerSync, { maxBatches: maxHeaderBatches });
      headersSynced = syncRep.appendedCount;
      reorgsObserved.push(...syncRep.reorgs);
      downgraded.push(...(await this._drainPendingReorgs()));
    }

    // Step 2 (serialized inside lock): sync outbox, broadcast pending, poll statuses & verify BUMPs
    return this._withLock(async () => {
      await this._ensureLoaded();
      await this._syncFromWalletOutboxLocked();
      let spendReconciliation;
      if (pollProofs) spendReconciliation = await this.runtime.reconcileChainSpends?.(this.peer.chainIndexer);
      else await this.runtime.refreshChainEvidence?.();

      let broadcastAttempted = 0;
      let broadcastAccepted = 0;
      const failed = [];
      const promoted = [];
      const proofsRejected = [];
      const peerErrors = [];

      if (broadcast && this.peer.broadcaster) {
        const br = await this._broadcastPendingLocked(peerErrors, promoted);
        broadcastAttempted = br.attempted;
        broadcastAccepted = br.accepted;
        failed.push(...br.failed);
      }

      if (pollProofs) {
        for (const rec of this._actions.values()) {
          if (rec.status !== 'unproven' && !failedByBroadcaster(rec)) continue;

          // 1. Cryptographic ProofSource + Bend SPV ALWAYS takes precedence over untrusted broadcaster gossip
          //    (a miner may have mined the tx even if a specific broadcaster/Arcade node rejected or forgot it).
          if (this.peer.proofSource?.getMerklePath) {
            let mp = null;
            try {
              mp = await this.peer.proofSource.getMerklePath(rec.txidHex);
            } catch (error) {
              peerErrors.push({ operation: 'proof', txidHex: rec.txidHex, message: errorMessage(error) });
            }
            if (mp && mp.bumpBytes instanceof Uint8Array && mp.bumpBytes.length > 0) {
              const pr = await this._tryPromoteWithBumpLocked(rec, mp.bumpBytes);
              if (pr.promoted) {
                promoted.push(rec.txidHex);
                continue;
              }
              proofsRejected.push({ txidHex: rec.txidHex, reason: pr.reason ?? 'invalid-receipt' });
              continue;
            }
          }

          // 2. No verified inclusion proof yet: poll broadcaster status (double-spend/invalid or piggybacked BUMP).
          if (this.peer.broadcaster?.getStatus) {
            let st;
            try {
              st = await this.peer.broadcaster.getStatus(rec.txidHex);
            } catch (error) {
              peerErrors.push({ operation: 'status', txidHex: rec.txidHex, message: errorMessage(error) });
              continue;
            }
            if (st) {
              const prevBroadcastStatus = rec.lastBroadcastStatus;
              rec.lastBroadcastStatus = st.rawStatus ?? st.status;
              if (rec.lastBroadcastStatus && rec.lastBroadcastStatus !== prevBroadcastStatus) {
                await this._persist();
                this._emit({
                  type: 'broadcast-status',
                  txidHex: rec.txidHex,
                  previousStatus: rec.status,
                  status: rec.status,
                  broadcastStatus: rec.lastBroadcastStatus,
                  detail: st.detail ?? rec.lastBroadcastStatus,
                });
              }
              if (st.merklePathBytes instanceof Uint8Array && st.merklePathBytes.length > 0) {
                const pr = await this._tryPromoteWithBumpLocked(rec, st.merklePathBytes);
                if (pr.promoted) {
                  promoted.push(rec.txidHex);
                  continue;
                }
                proofsRejected.push({ txidHex: rec.txidHex, reason: pr.reason ?? 'invalid-receipt' });
                continue;
              }
              if (rec.status !== 'failed' && BROADCAST_FAILURES.has(st.status)) {
                const prev = rec.status;
                rec.status = 'failed';
                rec.failureReason = st.status;
                rec.competingTxs = Array.isArray(st.competingTxs) ? st.competingTxs.slice() : [];
                await this._persist();
                failed.push(rec.txidHex);
                this._emit({
                  type: 'status-changed',
                  txidHex: rec.txidHex,
                  previousStatus: prev,
                  status: 'failed',
                  detail: st.detail ?? st.status,
                });
              }
            }
          }
        }
      }

      const inbound = discoverInbound ? await this._discoverLocked() : undefined;
      return {
        ...(inbound ? { inbound } : {}),
        headersSynced,
        reorgsObserved,
        spendReconciliation,
        broadcastAttempted,
        broadcastAccepted,
        promoted,
        proofsRejected,
        downgraded,
        // A proof can override an earlier rejection in this same poll.
        failed: failed.filter((id) => this._actions.get(id)?.status === 'failed'),
        ...(peerErrors.length ? { peerErrors } : {}),
      };
    });
  }
}
