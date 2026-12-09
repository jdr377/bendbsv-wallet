import * as wallet from '@bendbsv/core/wallet';
import { CasConflictError } from '../runtime/wallet_runtime.mjs';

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
 * Browser / Browser-Extension IndexedDB atomic-transaction CAS store + outbox.
 * Works with browser `globalThis.indexedDB` or an injected standards-compatible IDBFactory.
 */
export class IndexedDbCasStore {
  constructor({
    dbName = 'bendbsv-wallet',
    key = 'default',
    indexedDB = globalThis.indexedDB,
    initialState = wallet.emptyWalletState(),
    initialMetadata = null,
  } = {}) {
    if (!indexedDB) throw new Error('IndexedDbCasStore requires an IndexedDB factory');
    this.dbName = dbName;
    this.key = key;
    this.idb = indexedDB;
    this.initialBytes = initialState instanceof Uint8Array
      ? initialState.slice()
      : wallet.encodeWalletState(initialState);
    this.initialMetadata = initialMetadata ? structuredClone(initialMetadata) : null;
    this._dbPromise = null;
  }

  _open() {
    if (this._dbPromise) return this._dbPromise;
    this._dbPromise = new Promise((resolve, reject) => {
      const req = this.idb.open(this.dbName, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains('wallets')) {
          db.createObjectStore('wallets', { keyPath: 'id' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
    });
    return this._dbPromise;
  }

  async _ensureInitialized(db) {
    const tx = db.transaction('wallets', 'readwrite');
    const store = tx.objectStore('wallets');
    const existing = await idbReq(store.get(this.key));
    if (!existing) {
      await idbReq(store.put({
        id: this.key,
        version: 0,
        nextOutboxId: 1,
        stateBytes: this.initialBytes.slice(),
        outbox: [],
        metadata: this.initialMetadata ? structuredClone(this.initialMetadata) : null,
      }));
    }
    await txDone(tx);
  }

  async load() {
    const db = await this._open();
    await this._ensureInitialized(db);
    const tx = db.transaction('wallets', 'readonly');
    const rec = await idbReq(tx.objectStore('wallets').get(this.key));
    await txDone(tx);
    return {
      version: rec.version,
      stateBytes: rec.stateBytes.slice(),
      outbox: rec.outbox.map((e) => ({
        ...e,
        txid: e.txid?.slice() ?? null,
        signedTx: e.signedTx?.slice() ?? null,
      })),
      metadata: rec.metadata != null ? structuredClone(rec.metadata) : null,
    };
  }

  async commitCas(expectedVersion, nextStateBytes, newOutboxEntries = [], nextMetadata = undefined) {
    const db = await this._open();
    await this._ensureInitialized(db);
    const tx = db.transaction('wallets', 'readwrite');
    const store = tx.objectStore('wallets');
    const rec = await idbReq(store.get(this.key));
    if (rec.version !== expectedVersion) {
      tx.abort();
      throw new CasConflictError(expectedVersion, rec.version);
    }
    let nextId = rec.nextOutboxId;
    const outbox = rec.outbox.slice();
    for (const entry of newOutboxEntries) {
      outbox.push({
        id: nextId++,
        delivered: false,
        ...entry,
        txid: entry.txid?.slice() ?? null,
        signedTx: entry.signedTx?.slice() ?? null,
      });
    }
    const nextVersion = rec.version + 1;
    await idbReq(store.put({
      id: this.key,
      version: nextVersion,
      nextOutboxId: nextId,
      stateBytes: nextStateBytes.slice(),
      outbox,
      metadata: nextMetadata !== undefined
        ? (nextMetadata ? structuredClone(nextMetadata) : null)
        : (rec.metadata != null ? structuredClone(rec.metadata) : null),
    }));
    await txDone(tx);
    return nextVersion;
  }

  async markDelivered(outboxId) {
    const db = await this._open();
    const tx = db.transaction('wallets', 'readwrite');
    const store = tx.objectStore('wallets');
    const rec = await idbReq(store.get(this.key));
    if (rec) {
      const item = rec.outbox.find((e) => e.id === outboxId);
      if (item && !item.delivered) {
        item.delivered = true;
        await idbReq(store.put(rec));
      }
    }
    await txDone(tx);
  }
}
