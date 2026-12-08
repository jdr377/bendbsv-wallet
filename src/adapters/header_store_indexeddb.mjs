import { VerifiedHeaderStore, HeaderChainError } from '../runtime/header_store.mjs';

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
 * Browser / Browser-Extension IndexedDB atomic Bend-verified header store.
 * Works with browser `globalThis.indexedDB` or an injected standards-compatible IDBFactory.
 */
export class IndexedDbHeaderStore extends VerifiedHeaderStore {
  constructor({
    dbName = 'bendbsv-headers',
    key = 'mainnet',
    indexedDB = globalThis.indexedDB,
    checkpoint,
  } = {}) {
    if (!indexedDB) {
      throw new HeaderChainError('bad-argument', 'IndexedDbHeaderStore requires an IndexedDB factory');
    }
    let dbPromise = null;
    const openDb = () => {
      if (dbPromise) return dbPromise;
      dbPromise = new Promise((resolve, reject) => {
        const req = indexedDB.open(dbName, 1);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains('header_chains')) {
            db.createObjectStore('header_chains', { keyPath: 'id' });
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
      });
      return dbPromise;
    };

    super({
      checkpoint,
      backend: {
        async load() {
          const db = await openDb();
          const tx = db.transaction('header_chains', 'readonly');
          const rec = await idbReq(tx.objectStore('header_chains').get(key));
          await txDone(tx);
          return rec?.snapshot ? structuredClone(rec.snapshot) : null;
        },
        async save(snapshot) {
          const db = await openDb();
          const tx = db.transaction('header_chains', 'readwrite');
          await idbReq(tx.objectStore('header_chains').put({
            id: key,
            snapshot: structuredClone(snapshot),
          }));
          await txDone(tx);
        },
      },
    });
    this.dbName = dbName;
    this.key = key;
  }
}
