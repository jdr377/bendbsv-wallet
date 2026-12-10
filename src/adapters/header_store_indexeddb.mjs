import { VerifiedHeaderStore, HeaderChainError, bytesToHex, hexToBytes } from '../runtime/header_store.mjs';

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

function storedRecord(item) {
  return {
    height: BigInt(item.height),
    header: hexToBytes(item.headerHex),
    headerId: hexToBytes(item.headerIdHex),
    cumulativeWork: item.cumulativeWorkHex ? hexToBytes(item.cumulativeWorkHex) : null,
    ...(item.difficultyStateHex ? { difficultyState: hexToBytes(item.difficultyStateHex) } : {}),
  };
}

/**
 * Canonical headers are stored as binary records. Each verified range and its
 * new tip commit in one transaction. The v1 snapshot is imported on first open.
 */
export class IndexedDbHeaderStore extends VerifiedHeaderStore {
  constructor({ dbName = 'bendbsv-headers', key = 'mainnet', indexedDB = globalThis.indexedDB, checkpoint } = {}) {
    if (!indexedDB) {
      throw new HeaderChainError('bad-argument', 'IndexedDbHeaderStore requires IndexedDB');
    }
    let dbPromise;
    function openDb() {
      if (!dbPromise) {
        dbPromise = new Promise((resolve, reject) => {
          const req = indexedDB.open(dbName, 2);
          req.onupgradeneeded = () => {
            const db = req.result;
            for (const name of ['header_chains', 'header_archive']) {
              if (!db.objectStoreNames.contains(name)) db.createObjectStore(name, { keyPath: 'id' });
            }
          };
          req.onsuccess = () => {
            req.result.onversionchange = () => {
              req.result.close();
              dbPromise = null;
            };
            resolve(req.result);
          };
          req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
        }).catch((error) => {
          dbPromise = null;
          throw error;
        });
      }
      return dbPromise;
    }

    const metadataKey = JSON.stringify([key]);
    const heightKey = (height) => JSON.stringify([key, 'height', height.toString()]);
    const hashKey = (hash) => JSON.stringify([key, 'hash', hash]);

    async function read(keys, storeName = 'header_archive') {
      const db = await openDb();
      const tx = db.transaction(storeName, 'readonly');
      const done = txDone(tx);
      const store = tx.objectStore(storeName);
      const [values] = await Promise.all([Promise.all(keys.map((id) => idbReq(store.get(id)))), done]);
      return values;
    }

    async function commit({ previousTip, metadata, added, removed }) {
      const db = await openDb();
      const tx = db.transaction('header_archive', 'readwrite');
      const done = txDone(tx);
      const store = tx.objectStore('header_archive');
      const current = store.get(metadataKey);
      let failure;
      current.onsuccess = () => {
        const actualTip = current.result?.metadata?.tip;
        const changed = previousTip === null ? actualTip !== undefined :
          (!actualTip || actualTip.height !== previousTip.height.toString() ||
            actualTip.headerIdHex !== bytesToHex(previousTip.headerId) ||
            actualTip.cumulativeWorkHex !== bytesToHex(previousTip.cumulativeWork));
        if (changed) {
          failure = new HeaderChainError('conflict', 'canonical IndexedDB tip changed before commit');
          tx.abort();
          return;
        }
        for (const record of removed) {
          store.delete(heightKey(record.height));
          store.delete(hashKey(bytesToHex(record.headerId)));
        }
        for (const record of added) {
          store.put({ id: heightKey(record.height), record });
          store.put({ id: hashKey(bytesToHex(record.headerId)), height: record.height });
        }
        store.put({ id: metadataKey, metadata: { ...metadata, headers: [] } });
      };
      await done.catch((error) => { throw failure ?? error; });
    }

    super({
      checkpoint,
      backend: {
        async load() {
          const [archive] = await read([metadataKey]);
          if (archive) return archive.metadata;
          const [legacy] = await read([key], 'header_chains');
          if (!legacy?.snapshot) return null;
          const { headers, ...snapshot } = legacy.snapshot;
          const metadata = { ...snapshot, headers: [] };
          try {
            await commit({ previousTip: null, metadata, added: headers.map(storedRecord), removed: [] });
            return metadata;
          } catch (error) {
            if (error.status !== 'conflict') throw error;
            const [other] = await read([metadataKey]);
            if (!other) throw error;
            return other.metadata;
          }
        },
        async getRecord(height) {
          const [row] = await read([heightKey(height)]);
          return row?.record ?? null;
        },
        async getRecords(heights) {
          return (await read(heights.map(heightKey))).map((row) => row?.record ?? null);
        },
        async findHeight(id) {
          const [row] = await read([hashKey(id)]);
          return row?.height ?? undefined;
        },
        commit,
        updateDifficulty(previousTip, metadata, boundaries) {
          return commit({ previousTip, metadata, added: boundaries, removed: [] });
        },
      },
    });
    this.dbName = dbName;
    this.key = key;
  }
}
