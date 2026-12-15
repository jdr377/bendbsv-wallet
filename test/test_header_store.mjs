/**
 * Wave 3 (bsv-net-interfaces) Verification Suite:
 * Tests Bend-verified HeaderStore across Memory, File, and IndexedDB backends,
 * including real mainnet header sync, restart persistence, forged PoW & broken-link
 * rejection, lower/equal-work fork rejection, higher-work reorg rollback,
 * WalletRuntime BRC-100 getHeight/getHeaderForHeight, and browser entrypoint safety.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  VerifiedHeaderStore,
  MemoryHeaderStore,
  FileHeaderStore,
  FileHeaderArchive,
  IndexedDbHeaderStore,
  HeaderChainError,
  MAINNET_GENESIS_CHECKPOINT,
  WalletRuntime,
  WalletError,
  MemoryCasStore,
  MemoryChainProvider,
  createLocalKeyProvider,
  createPacedHeaderSync,
} from '../index.mjs';
import * as browserEntry from '../browser.mjs';

import { mainnetBlock1HeaderHex } from './fixtures/mainnet_header.mjs';

const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');

/* Real Bitcoin SV mainnet blocks 1..3 extending MAINNET_GENESIS_CHECKPOINT (block 0). */
const MAINNET_BLK_1 = fromHex(mainnetBlock1HeaderHex);
const MAINNET_BLK_2 = fromHex(
  '010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000' +
  'd5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9b' +
  'b0bc6649ffff001d08d2bd61'
);
const MAINNET_BLK_3 = fromHex(
  '01000000bddd99ccfda39da1b108ce1a5d70038d0a967bacb68b6b63065f626a00000000' +
  '44f672226090d85db9a9f2fbfe5f0f9609b387af7be5b7fbb7a1767c831c9e99' +
  '5dbe6649ffff001d05e0ed6d'
);
const MAINNET_BLK_1_ID = '4860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000';
const MAINNET_BLK_2_ID = 'bddd99ccfda39da1b108ce1a5d70038d0a967bacb68b6b63065f626a00000000';
const MAINNET_BLK_3_ID = '4944469562ae1c2c74d9a535e00b6f3e40ffbad4f2fda3895501b58200000000';
const MAINNET_WORK_3 = '0000000000000000000000000000000000000000000000000000000400040004';
const MAINNET_DELTA_3 = '0000000000000000000000000000000000000000000000000000000300030003';

/* Competing-fork fixtures anchored at height 1000 (work 0x3e8), matching Bend Wave 1 fixtures. */
const FORK_ANC_HEADER = fromHex(
  '010000000000000000000000000000000000000000000000000000000000000000000000' +
  'a7154434f463a0dd3badc99ce7e517a140178d45677c234f8755a9a2d4f88882' +
  'c03e1569ffff7f2000000000'
);
const FORK_ANC = {
  height: 1000n,
  header: FORK_ANC_HEADER,
  headerId: fromHex('870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142'),
  cumulativeWork: fromHex('00000000000000000000000000000000000000000000000000000000000003e8'),
};
const CUR_1 = fromHex(
  '01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142' +
  '88c496e08947f81e90c57f2156bbc84c6ead360f74e80b672e129c62e55d3aa8' +
  'fc3e1569ffff7f2001000000'
);
const CUR_2 = fromHex(
  '0100000032b187f63374d3c54cdd267d0c800c91712d44bc399e29ece1b999ae56a84e70' +
  '86176d85607210948268314f93d4ec49563fad714c2b918fe3db2a261b433997' +
  '383f1569ffff7f2000000000'
);
const CUR_1_ID = '32b187f63374d3c54cdd267d0c800c91712d44bc399e29ece1b999ae56a84e70';
const CUR_2_ID = '45c8d22f3e6f3cbafac77cc04f26433d697f0cdab69f682e7c0f5727a9b8db6b';

const CAND_A1 = fromHex(
  '01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142' +
  'ab9ea35360e9c9d7de69416a6ac54d8cd46f7d336dfce4a8fbd729cb3018b739' +
  'fd3e1569ffff7f2000000000'
);
const CAND_A2 = fromHex(
  '010000003b7851467f13beabe5095b5d56508cdd1a0028dc379386a73db0720bc96ca11b' +
  'bb7564b820072e4cb420c753490a99ffafc03429fb40cbe4c463fcc26e41222b' +
  '393f1569ffff7f2005000000'
);
const CAND_A2_ID = '410b41bb1204e109d9769c4012fdf49152dd3685eb1792fa724abca3f370bc7b';

const CAND_HARD_1 = fromHex(
  '01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142' +
  '7c25c354488dbf29c5c69e6d5981c9a845a0dae9a22888826cc2cff8a456cdf6' +
  'fe3e1569ffff1f2004000000'
);
const CAND_HARD_1_ID = 'b596953317434d961c02af16e333b150aff804e486459389a89015fecb44a10b';
const CAND_HARD_1_WORK = '00000000000000000000000000000000000000000000000000000000000003f0';

const CAND_BAD_POW = fromHex(
  '01000000870e3b2a01be00478d12dbb2ecdbde1767bba98cf7164528d88dfee90df42142' +
  '6d749f0f11c58cd07eb02189156b190f79a2925af60fb808e34787f099c54e50' +
  '233f1569ffff001d01000000'
);
const CAND_BROKEN = fromHex(
  '01000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' +
  'f7442fb4e66b15f15e2cfeb43e656bbb1ed4deef9f79997a83af7b3b43930f6d' +
  '243f1569ffff7f2000000000'
);

function createFakeIndexedDB() {
  const dbs = new Map();
  const versions = new Map();
  return {
    open(name, version = 1) {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
      queueMicrotask(() => {
        let stores = dbs.get(name);
        const shouldUpgrade = version > (versions.get(name) ?? 0);
        if (!stores) { stores = new Map(); dbs.set(name, stores); }
        const db = {
          objectStoreNames: { contains: (s) => stores.has(s) },
          createObjectStore: (s) => { if (!stores.has(s)) stores.set(s, new Map()); },
          transaction(storeName) {
            const snapshot = new Map(stores.get(storeName));
            let aborted = false;
            let pending = 0;
            let settled = false;
            const maybeComplete = () => {
              if (!aborted && !settled && pending === 0) {
                settled = true;
                queueMicrotask(() => { if (!aborted) tx.oncomplete?.(); });
              }
            };
            const tx = {
              oncomplete: null, onerror: null, onabort: null,
              abort() { aborted = true; stores.set(storeName, snapshot); queueMicrotask(() => tx.onabort?.()); },
              objectStore() {
                const map = stores.get(storeName);
                return {
                  get(k) {
                    pending += 1;
                    const r = { result: undefined, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      r.result = map.get(k);
                      r.onsuccess?.();
                      pending -= 1;
                      queueMicrotask(maybeComplete);
                    });
                    return r;
                  },
                  delete(k) {
                    pending += 1;
                    const r = { onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      if (!aborted) map.delete(k);
                      r.onsuccess?.();
                      pending -= 1;
                      queueMicrotask(maybeComplete);
                    });
                    return r;
                  },
                  put(val) {
                    pending += 1;
                    const r = { result: undefined, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      if (!aborted) map.set(val.id, val);
                      r.result = val.id;
                      r.onsuccess?.();
                      pending -= 1;
                      queueMicrotask(maybeComplete);
                    });
                    return r;
                  },
                };
              },
            };
            queueMicrotask(maybeComplete);
            return tx;
          },
        };
        req.result = db;
        if (shouldUpgrade) {
          versions.set(name, version);
          req.onupgradeneeded?.();
        }
        req.onsuccess?.();
      });
      return req;
    },
  };
}

function makeMockHeaderSync(headersByHeight) {
  const heights = [...headersByHeight.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const tipH = heights[heights.length - 1];
  return {
    async getTip() {
      return { height: tipH, header: headersByHeight.get(tipH)?.slice() };
    },
    async getHeaders(fromHeight, count) {
      const out = [];
      for (let i = 0; i < count; ++i) {
        const h = headersByHeight.get(fromHeight + BigInt(i));
        if (!h) break;
        out.push(h.slice());
      }
      return out;
    },
  };
}

async function runBackendSuite(name, createStore, reopenStore) {
  /* 1. Mainnet blocks 1..3 sync + BRC-100 queries + SPV anchor + restart persistence */
  const store1 = createStore('mainnet', MAINNET_GENESIS_CHECKPOINT);
  assert.equal(await store1.getHeight(), 0n);
  assert.equal(toHex(await store1.getHeaderForHeight(0n)), toHex(MAINNET_GENESIS_CHECKPOINT.header));
  assert.equal(await store1.getHeaderForHeight(1n), null);

  /* Negative controls before any advance: forged PoW & broken link must leave tip at 0 */
  const badPow = MAINNET_BLK_1.slice();
  badPow[76] ^= 0x03;
  await assert.rejects(
    () => store1.appendHeaders([badPow]),
    (e) => e instanceof HeaderChainError && e.status === 'crypto-invalid',
  );
  assert.equal(await store1.getHeight(), 0n);

  await assert.rejects(
    () => store1.appendHeaders([MAINNET_BLK_1, MAINNET_BLK_3]),
    (e) => e instanceof HeaderChainError && e.status === 'invalid-receipt',
  );
  assert.equal(await store1.getHeight(), 0n);

  await assert.rejects(
    () => store1.appendHeaders([]),
    (e) => e instanceof HeaderChainError && e.status === 'bad-argument',
  );
  await assert.rejects(
    () => store1.appendHeaders([new Uint8Array(79)]),
    (e) => e instanceof HeaderChainError && e.status === 'bad-argument',
  );

  /* Sync valid mainnet blocks 1..3 through HeaderSync interface */
  const mainnetPeer = makeMockHeaderSync(new Map([
    [0n, MAINNET_GENESIS_CHECKPOINT.header],
    [1n, MAINNET_BLK_1],
    [2n, MAINNET_BLK_2],
    [3n, MAINNET_BLK_3],
  ]));
  const syncRep = await store1.syncFrom(mainnetPeer, { batchSize: 2 });
  assert.equal(syncRep.previousHeight, 0n);
  assert.equal(syncRep.appendedCount, 3n);
  assert.equal(syncRep.reorgs.length, 0);
  assert.equal(syncRep.tip.height, 3n);
  assert.equal(toHex(syncRep.tip.headerId), MAINNET_BLK_3_ID);
  assert.equal(toHex(syncRep.tip.cumulativeWork), MAINNET_WORK_3);

  assert.equal(await store1.getHeight(), 3n);
  assert.equal(toHex(await store1.getHeaderForHeight(1n)), toHex(MAINNET_BLK_1));
  assert.equal(toHex(await store1.getHeaderForHeight(2n)), toHex(MAINNET_BLK_2));
  assert.equal(toHex(await store1.getHeaderForHeight(3n)), toHex(MAINNET_BLK_3));
  assert.equal(await store1.getHeaderForHeight(4n), null);
  assert.equal(await store1.findHeightByHash(MAINNET_BLK_1_ID), 1n);
  assert.equal(await store1.findHeightByHash(MAINNET_BLK_2_ID), 2n);
  assert.equal(await store1.findHeightByHash(MAINNET_BLK_3_ID), 3n);

  const spvAnchor = await store1.getSpvAnchorForHeight(2n);
  assert.ok(spvAnchor);
  assert.equal(spvAnchor.baseHeight, 2n);
  assert.equal(spvAnchor.anchor.height, 2n);
  assert.equal(toHex(spvAnchor.anchor.id), MAINNET_BLK_2_ID);
  assert.equal(spvAnchor.headers.length, 1);

  /* Restart persistence (for File & IndexedDB) */
  if (reopenStore) {
    const reopened = reopenStore('mainnet');
    assert.equal(await reopened.getHeight(), 3n);
    const tip = await reopened.getTip();
    assert.equal(toHex(tip.headerId), MAINNET_BLK_3_ID);
    assert.equal(toHex(tip.cumulativeWork), MAINNET_WORK_3);
    assert.equal(toHex(await reopened.getHeaderForHeight(2n)), toHex(MAINNET_BLK_2));
    assert.equal(await reopened.findHeightByHash(MAINNET_BLK_1_ID), 1n);
  }

  /* 2. Competing forks & deterministic reorg rollback */
  const forkStore = createStore('forks', FORK_ANC);
  const reorgLog = [];
  const unsub = forkStore.onReorg((ev) => reorgLog.push(ev));

  const ext2 = await forkStore.appendHeaders([CUR_1, CUR_2]);
  assert.equal(ext2.tip.height, 1002n);
  assert.equal(toHex(ext2.tip.headerId), CUR_2_ID);

  /* Lower-work fork (+2 vs +4) -> ignored, no reorg */
  const lowerOut = await forkStore.applyHeaders([CAND_A1]);
  assert.equal(lowerOut.kind, 'keep-current');
  assert.equal(await forkStore.getHeight(), 1002n);
  assert.equal(reorgLog.length, 0);

  /* Malicious forks (bad PoW, broken link, disconnected branch) -> rejected, no reorg */
  await assert.rejects(
    () => forkStore.evaluateFork(1000n, [CAND_BAD_POW]),
    (e) => e instanceof HeaderChainError && e.status === 'crypto-invalid',
  );
  await assert.rejects(
    () => forkStore.evaluateFork(1000n, [CAND_BROKEN]),
    (e) => e instanceof HeaderChainError && e.status === 'invalid-receipt',
  );
  await assert.rejects(
    () => forkStore.applyHeaders([CAND_BROKEN]),
    (e) => e instanceof HeaderChainError && e.status === 'invalid-receipt',
  );
  assert.equal(await forkStore.getHeight(), 1002n);
  assert.equal(reorgLog.length, 0);

  /* Higher-work SHORTER fork (1 hard block +8 vs 2 easy blocks +4) -> deterministic reorg to 1001! */
  const reorgOut = await forkStore.applyHeaders([CAND_HARD_1]);
  assert.equal(reorgOut.kind, 'reorg');
  assert.equal(reorgOut.event.commonAncestorHeight, 1000n);
  assert.equal(reorgOut.event.detachedCount, 2n);
  assert.deepEqual(
    reorgOut.event.detachedHeaders,
    [{ height: 1001n, headerIdHex: CUR_1_ID }, { height: 1002n, headerIdHex: CUR_2_ID }],
  );
  assert.equal(reorgOut.event.newTip.height, 1001n);
  assert.equal(toHex(reorgOut.event.newTip.headerId), CAND_HARD_1_ID);
  assert.equal(toHex(reorgOut.event.newTip.cumulativeWork), CAND_HARD_1_WORK);
  assert.equal(reorgLog.length, 1);

  /* Canonical state reflects rollback cleanly: old height 1002 is gone, 1001 is new header! */
  assert.equal(await forkStore.getHeight(), 1001n);
  assert.equal(await forkStore.getHeaderForHeight(1002n), null);
  assert.equal(toHex(await forkStore.getHeaderForHeight(1001n)), toHex(CAND_HARD_1));
  assert.equal(await forkStore.findHeightByHash(CUR_1_ID), null);
  assert.equal(await forkStore.findHeightByHash(CUR_2_ID), null);
  assert.equal(await forkStore.findHeightByHash(CAND_HARD_1_ID), 1001n);

  if (reopenStore) {
    const reopenedFork = reopenStore('forks');
    assert.equal(await reopenedFork.getHeight(), 1001n);
    assert.equal(await reopenedFork.getHeaderForHeight(1002n), null);
    assert.equal(toHex(await reopenedFork.getHeaderForHeight(1001n)), toHex(CAND_HARD_1));
  }

  /* Equal-work tie-breaking (+2 vs +2) keeps current canonical branch */
  const tieStore = createStore('tie', FORK_ANC);
  await tieStore.appendHeaders([CUR_1]);
  const tieOut = await tieStore.applyHeaders([CAND_A1]);
  assert.equal(tieOut.kind, 'keep-current');
  assert.equal(toHex((await tieStore.getTip()).headerId), CUR_1_ID);

  /* Peer-driven syncFrom reorg: (a) longer higher-work fork (1001..1002 vs 1001) */
  const peerSyncStore = createStore('sync-reorg', FORK_ANC);
  await peerSyncStore.appendHeaders([CUR_1]);
  const longerPeer = makeMockHeaderSync(new Map([
    [1000n, FORK_ANC_HEADER],
    [1001n, CAND_A1],
    [1002n, CAND_A2],
  ]));
  const syncReorg1 = await peerSyncStore.syncFrom(longerPeer);
  assert.equal(syncReorg1.reorgs.length, 1);
  assert.equal(syncReorg1.reorgs[0].commonAncestorHeight, 1000n);
  assert.equal(syncReorg1.reorgs[0].detachedCount, 1n);
  assert.equal(syncReorg1.tip.height, 1002n);
  assert.equal(toHex(syncReorg1.tip.headerId), CAND_A2_ID);

  /* Peer-driven syncFrom reorg: (b) shorter HIGHER-DIFFICULTY fork (1001 hard vs 1001..1002 easy) */
  const shorterHardPeer = makeMockHeaderSync(new Map([
    [1000n, FORK_ANC_HEADER],
    [1001n, CAND_HARD_1],
  ]));
  const syncReorg2 = await peerSyncStore.syncFrom(shorterHardPeer);
  assert.equal(syncReorg2.reorgs.length, 1);
  assert.equal(syncReorg2.reorgs[0].commonAncestorHeight, 1000n);
  assert.equal(syncReorg2.reorgs[0].detachedCount, 2n);
  assert.equal(syncReorg2.tip.height, 1001n);
  assert.equal(toHex(syncReorg2.tip.headerId), CAND_HARD_1_ID);
  assert.equal(await peerSyncStore.getHeaderForHeight(1002n), null);

  /* Peer-driven syncFrom fail-closed when peer has no matching common ancestor */
  const alienPeer = makeMockHeaderSync(new Map([
    [1000n, MAINNET_GENESIS_CHECKPOINT.header],
    [1001n, CAND_A1],
    [1002n, CAND_A2],
  ]));
  await assert.rejects(
    () => peerSyncStore.syncFrom(alienPeer),
    (e) => e instanceof HeaderChainError && e.status === 'invalid-receipt',
  );
  assert.equal(toHex((await peerSyncStore.getTip()).headerId), CAND_HARD_1_ID);

  /* Idempotent syncFrom when already caught up on mainnet */
  const idempotentSync = await store1.syncFrom(mainnetPeer);
  assert.equal(idempotentSync.appendedCount, 0n);
  assert.equal(idempotentSync.reorgs.length, 0);
  assert.equal(idempotentSync.tip.height, 3n);

  unsub();
  return name;
}

/* === Run suite across ALL THREE backends: Memory, File, IndexedDB === */

// 1. MemoryHeaderStore
await runBackendSuite(
  'memory',
  (_key, cp) => new MemoryHeaderStore({ checkpoint: cp }),
  null,
);

// 2. FileHeaderStore (real disk atomic rename + restart)
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-header-store-'));
try {
  await runBackendSuite(
    'file',
    (key, cp) => new FileHeaderStore(path.join(tmpDir, `${key}.headers.json`), { checkpoint: cp }),
    (key) => new FileHeaderStore(path.join(tmpDir, `${key}.headers.json`)),
  );
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

/* Binary archive reopens without rewriting the Genesis or earlier range files. */
{
  const archiveDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-header-archive-'));
  try {
    const source = makeMockHeaderSync(new Map([[0n, MAINNET_GENESIS_CHECKPOINT.header],
      [1n, MAINNET_BLK_1], [2n, MAINNET_BLK_2], [3n, MAINNET_BLK_3]]));
    const first = new FileHeaderArchive(archiveDir);
    await first.syncFrom(source, { batchSize: 2, maxBatches: 1 });
    const before = fs.readdirSync(archiveDir).sort().map((name) => [
      name, fs.readFileSync(path.join(archiveDir, name)),
    ]);
    assert.equal(before.length, 2);
    const restored = new FileHeaderArchive(archiveDir);
    assert.equal(await restored.getHeight(), 2n);
    assert.equal(toHex(await restored.getHeaderForHeight(1n)), toHex(MAINNET_BLK_1));
    await restored.syncFrom(source);
    assert.equal(await restored.getHeight(), 3n);
    assert.equal(await restored.findHeightByHash(MAINNET_BLK_1_ID), 1n);
    for (const [name, bytes] of before) assert.deepEqual(fs.readFileSync(path.join(archiveDir, name)), bytes);
  } finally {
    fs.rmSync(archiveDir, { recursive: true, force: true });
  }
}

// 3. IndexedDbHeaderStore (fake standards-faithful IDBFactory + restart)
const fakeIdb = createFakeIndexedDB();
{
  const { exerciseIndexedDbMainnet } = await import('./header_indexeddb_resume.mjs');
  const fixture = JSON.parse(fs.readFileSync(new URL('./fixtures/header-mainnet-fork.json', import.meta.url), 'utf-8'));
  for (const phase of ['start', 'reorg', 'resume']) {
    await exerciseIndexedDbMainnet({ indexedDB: fakeIdb, dbName: 'real-mainnet-fork' }, fixture, phase);
  }
}
await runBackendSuite(
  'indexeddb',
  (key, cp) => new IndexedDbHeaderStore({ dbName: 'w3-headers', key, indexedDB: fakeIdb, checkpoint: cp }),
  (key) => new IndexedDbHeaderStore({ dbName: 'w3-headers', key, indexedDB: fakeIdb }),
);

/* A v1 snapshot can be reopened and resumed as transactional binary data. */
{
  let oldSnapshot;
  const legacy = new VerifiedHeaderStore({
    backend: { load: () => null, save: (snapshot) => { oldSnapshot = structuredClone(snapshot); } },
  });
  await legacy.appendHeaders([MAINNET_BLK_1]);
  await new Promise((resolve, reject) => {
    const req = fakeIdb.open('legacy-header-db', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('header_chains', { keyPath: 'id' });
    req.onerror = reject;
    req.onsuccess = () => {
      const tx = req.result.transaction('header_chains', 'readwrite');
      tx.oncomplete = resolve;
      tx.onerror = reject;
      tx.objectStore('header_chains').put({ id: 'mainnet', snapshot: { ...oldSnapshot, difficultyStateHex: undefined, headers: oldSnapshot.headers.map(({ difficultyStateHex, ...record }) => record) } });
    };
  });
  const migrated = new IndexedDbHeaderStore({ dbName: 'legacy-header-db', indexedDB: fakeIdb });
  assert.equal(await migrated.getHeight(), 1n);
  await migrated.appendHeaders([MAINNET_BLK_2]);
  const reopened = new IndexedDbHeaderStore({ dbName: 'legacy-header-db', indexedDB: fakeIdb });
  assert.equal(await reopened.getHeight(), 2n);
  assert.equal(toHex(await reopened.getHeaderForHeight(1n)), toHex(MAINNET_BLK_1));
}

/* === 4. Batch work exact check + corrupt checkpoint rejection + persistence failure rollback === */
{
  const mem = new MemoryHeaderStore();
  const res = await mem.appendHeaders([MAINNET_BLK_1, MAINNET_BLK_2, MAINNET_BLK_3]);
  assert.equal(res.addedCount, 3n);
  assert.equal(toHex(res.batchWork), MAINNET_DELTA_3);

  // Corrupt checkpoint header mismatch fails closed immediately
  assert.throws(
    () => new MemoryHeaderStore({
      checkpoint: {
        ...MAINNET_GENESIS_CHECKPOINT,
        headerId: new Uint8Array(32),
      },
    }),
    (e) => e instanceof HeaderChainError && e.status === 'invalid-receipt',
  );

  // Persistence failure rolls back in-memory tip cleanly
  let failSave = false;
  let saved = null;
  const flaky = new VerifiedHeaderStore({
    backend: {
      load: () => saved,
      save: (doc) => {
        if (failSave) throw new Error('disk full');
        saved = structuredClone(doc);
      },
    },
  });
  await flaky.appendHeaders([MAINNET_BLK_1]);
  assert.equal(await flaky.getHeight(), 1n);
  failSave = true;
  await assert.rejects(() => flaky.appendHeaders([MAINNET_BLK_2]), /disk full/);
  assert.equal(await flaky.getHeight(), 1n);
  assert.equal(await flaky.getHeaderForHeight(2n), null);
  assert.equal(await flaky.findHeightByHash(MAINNET_BLK_2_ID), null);
}

/* === 5. WalletRuntime BRC-100 getHeight() / getHeaderForHeight() & browser.mjs safety === */
{
  const hs = new MemoryHeaderStore();
  await hs.appendHeaders([MAINNET_BLK_1, MAINNET_BLK_2]);
  const priv = new Uint8Array(32); priv[31] = 9;
  const keys = createLocalKeyProvider({ identityPriv: priv });
  const chain = new MemoryChainProvider({ baseHeight: 0n, anchor: null, headers: [] });

  const rtWithHeaders = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new MemoryCasStore(), keys, chain, headerStore: hs });
  assert.equal(await rtWithHeaders.getHeight(), 2n);
  assert.equal(toHex(await rtWithHeaders.getHeaderForHeight(2n)), toHex(MAINNET_BLK_2));
  assert.equal(await rtWithHeaders.getHeaderForHeight(99n), null);

  const rtNoHeaders = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new MemoryCasStore(), keys, chain });
  await assert.rejects(
    () => rtNoHeaders.getHeight(),
    (e) => e instanceof WalletError && e.status === 'missing-dependency',
  );

  // Browser entrypoint exports browser-safe HeaderStore classes and excludes Node FileHeaderStore
  assert.equal(typeof browserEntry.MemoryHeaderStore, 'function');
  assert.equal(typeof browserEntry.IndexedDbHeaderStore, 'function');
  assert.equal(typeof browserEntry.VerifiedHeaderStore, 'function');
  assert.equal(typeof browserEntry.HeaderChainError, 'function');
  assert.equal(browserEntry.MAINNET_GENESIS_CHECKPOINT.height, 0n);
  assert.equal('FileHeaderStore' in browserEntry, false);
}

/* Transport throttling is exercised with a fake clock and no network. */
{
  let now = 100;
  const started = [];
  let active = 0;
  let peak = 0;
  let tries = 0;
  const source = {
    async getTip() {
      active++;
      peak = Math.max(active, peak);
      started.push(['tip', now]);
      await Promise.resolve();
      active--;
      return { height: 3n };
    },
    async getHeaders(height, count) {
      active++;
      peak = Math.max(active, peak);
      started.push(['headers', now, height, count]);
      await Promise.resolve();
      active--;
      if (tries++ === 0) throw Object.assign(new Error('rate limited'), {
        statusCode: 429, retryable: true, retryAfter: '3',
      });
      return [MAINNET_BLK_1];
    },
  };
  const paced = createPacedHeaderSync(source, {
    now: () => now,
    sleep: async (ms) => { now += ms; },
  });
  await Promise.all([paced.getTip(), paced.getHeaders(1n, 2000), paced.getTip()]);
  assert.equal(peak, 1);
  assert.deepEqual(started, [
    ['tip', 100], ['headers', 1100, 1n, 2000],
    ['headers', 4100, 1n, 2000], ['tip', 5100],
  ]);
  assert.throws(() => paced.getHeaders(1n, 2001), RangeError);
}

console.log('HEADER_STORE_OK backends=3/3 mainnet_sync=ok reorg=ok persistence=ok negative_controls=ok browser_safe=ok');
