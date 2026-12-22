/**
 * Wave 4 (bsv-net-reconciler) Deterministic Fault-Injection Suite:
 *  (1) Lying broadcaster claiming MINED without valid BUMP never promotes to completed
 *  (2) Forged BUMP root / missing header rejected by pure Bend SPV
 *  (3) 2-block reorg downgrades completed -> unproven and re-promotes once re-mined proof verifies
 *  (4) abortAction allowed when unsigned, strictly refused once sending / unproven / completed
 *  (5) Crash-restart recovery mid-sending and mid-unproven preserves CAS & outbox invariants
 *  (6) Double-spend recovery, IndexedDbReconcilerStore persistence, and browser.mjs safety
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import * as consumer from '@bendbsv/core/consumer';
import * as walletCore from '@bendbsv/core/wallet';
import {
  WalletRuntime,
  WalletError,
  WalletReconciler,
  MemoryCasStore,
  FileCasStore,
  MemoryHeaderStore,
  FileHeaderStore,
  MemoryReconcilerStore,
  FileReconcilerStore,
  IndexedDbReconcilerStore,
  MemoryChainProvider,
  createCompositePeer,
  createLocalKeyProvider,
  deterministicEntropy,
} from '../index.mjs';
import * as browserEntry from '../browser.mjs';

const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0));
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
};

async function waitFor(predicate, description) {
  const deadline = Date.now() + 5000;
  while (!predicate()) {
    if (Date.now() >= deadline) throw new Error('timed out waiting for ' + description);
    await delay(5);
  }
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

/* --- Real Mined Funding Anchor & Parent UTXO (height 1000) --- */
const ALICE_FUND_PRIV = new Uint8Array(32); ALICE_FUND_PRIV[31] = 7;
const ALICE_ID_PRIV = new Uint8Array(32); ALICE_ID_PRIV[31] = 11;
const BOB_ID_PRIV = new Uint8Array(32); BOB_ID_PRIV[31] = 42;

const PARENT_TXID = fromHex('e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa');
const PARENT_RAW_TX = fromHex(
  '02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff020101' +
  'ffffffff0188130000000000001976a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac00000000'
);
const PARENT_SCRIPT = fromHex('76a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac');
const PARENT_BUMP = fromHex(
  'fde80301020002e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0100' +
  '249a6c5c967b9301d88bb7f67ef6749668571e71eb103c45ee069f46842b4b12'
);
const ANCHOR_ID = fromHex('3edfb5d9d90f49d109fb4e70b963c9a765238e2c45cc513f4135222e93d7e938');
const ANCHOR_HEADER = fromHex(
  '010000000000000000000000000000000000000000000000000000000000000000000000' +
  '26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000'
);
const INPUT_BEEF = concat(fromHex('0200beef01'), PARENT_BUMP, new Uint8Array([0x01, 0x01, 0x00]), PARENT_RAW_TX);

const ANCHOR_CHECKPOINT = {
  height: 1000n,
  header: ANCHOR_HEADER,
  headerId: ANCHOR_ID,
  cumulativeWork: fromHex('00000000000000000000000000000000000000000000000000000000000003e8'),
};

function makeAliceInitState() {
  return {
    ...walletCore.emptyWalletState(),
    outputs: [{
      txid: PARENT_TXID, vout: 0, satoshis: 5000n, lockingScript: PARENT_SCRIPT,
      basket: 'default', tags: [], customInstructions: null, status: 'unspent', reservedBy: null,
    }],
  };
}

function makeChain() {
  return new MemoryChainProvider({
    baseHeight: 1000n,
    anchor: { height: 1000n, id: ANCHOR_ID },
    headers: [ANCHOR_HEADER],
    inputBeefs: new Map([[toHex(PARENT_TXID), INPUT_BEEF]]),
    parentRawTx: PARENT_RAW_TX,
    bumpBytes: PARENT_BUMP,
  });
}

function encodeVarInt(n) {
  const v = BigInt(n);
  if (v < 0xfdn) return new Uint8Array([Number(v)]);
  if (v <= 0xffffn) {
    const b = new Uint8Array(3);
    b[0] = 0xfd;
    new DataView(b.buffer).setUint16(1, Number(v), true);
    return b;
  }
  const b = new Uint8Array(5);
  b[0] = 0xfe;
  new DataView(b.buffer).setUint32(1, Number(v), true);
  return b;
}

function compactTargetBigInt(bits) {
  const exp = bits >>> 24;
  const mantissa = BigInt(bits & 0x7fffff);
  return exp <= 3 ? mantissa >> BigInt(8 * (3 - exp)) : mantissa << BigInt(8 * (exp - 3));
}

function leBytesToBigInt(bytes) {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; --i) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

/**
 * Mine a genuine PoW 80-byte block header (verified by Bend) and matching BRC-74 BUMP
 * committing to `txid` paired with `sibling` at `blockHeight`.
 */
function mineBlockAndBump({ prevId, txid, sibling, blockHeight, timestamp, bits = 0x207fffff }) {
  const rootRes = consumer.hash256(concat(txid, sibling));
  assert.equal(rootRes.status, 'ok');
  const merkleRoot = rootRes.digest;
  const target = compactTargetBigInt(bits);

  const hdr = new Uint8Array(80);
  const dv = new DataView(hdr.buffer);
  dv.setUint32(0, 1, true);
  hdr.set(prevId, 4);
  hdr.set(merkleRoot, 36);
  dv.setUint32(68, timestamp, true);
  dv.setUint32(72, bits, true);

  let headerId = null;
  for (let nonce = 0; nonce < 100000; ++nonce) {
    dv.setUint32(76, nonce, true);
    const h = consumer.hash256(hdr);
    assert.equal(h.status, 'ok');
    if (leBytesToBigInt(h.digest) <= target) {
      headerId = h.digest;
      break;
    }
  }
  assert.ok(headerId, 'failed to mine regtest block header');

  // BRC-74 BUMP: blockHeight | treeHeight=1 | level0_count=2 | (offset=0, flag=2=txid, txid) | (offset=1, flag=0=hash, sibling)
  const bumpBytes = concat(
    encodeVarInt(blockHeight),
    new Uint8Array([0x01, 0x02, 0x00, 0x02]),
    txid,
    new Uint8Array([0x01, 0x00]),
    sibling,
  );
  return { header: hdr, headerId, merkleRoot, bumpBytes };
}

function makeMockHeaderSync(headersByHeight) {
  return {
    async getTip() {
      const heights = [...headersByHeight.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const tipH = heights[heights.length - 1];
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

function createFakeIndexedDB() {
  const dbs = new Map();
  return {
    open(name) {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
      queueMicrotask(() => {
        let stores = dbs.get(name);
        const isNew = !stores;
        if (!stores) { stores = new Map(); dbs.set(name, stores); }
        const db = {
          objectStoreNames: { contains: (s) => stores.has(s) },
          createObjectStore: (s) => { if (!stores.has(s)) stores.set(s, new Map()); },
          transaction(storeName) {
            const map = stores.get(storeName);
            let pending = 0;
            let settled = false;
            const maybeComplete = () => {
              if (!settled && pending === 0) {
                settled = true;
                queueMicrotask(() => tx.oncomplete?.());
              }
            };
            const tx = {
              oncomplete: null, onerror: null, onabort: null,
              objectStore: () => ({
                get(k) {
                  pending += 1;
                  const r = { result: undefined, onsuccess: null, onerror: null };
                  queueMicrotask(() => { r.result = map.get(k); r.onsuccess?.(); pending -= 1; queueMicrotask(maybeComplete); });
                  return r;
                },
                put(val) {
                  pending += 1;
                  const r = { result: undefined, onsuccess: null, onerror: null };
                  queueMicrotask(() => { map.set(val.id, val); r.result = val.id; r.onsuccess?.(); pending -= 1; queueMicrotask(maybeComplete); });
                  return r;
                },
              }),
            };
            return tx;
          },
        };
        req.result = db;
        if (isNew) req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req;
    },
  };
}

const BOB_PUB = createLocalKeyProvider({ identityPriv: BOB_ID_PRIV }).identityPub;

/* ============================================================================
 * TESTS (1), (2), (3): Lying Broadcaster, Forged BUMP, Valid SPV Promotion,
 *                      and 2-Block Reorg Downgrade + Re-Mining Re-Promotion
 * ============================================================================ */
{
  const aliceKeys = createLocalKeyProvider({ identityPriv: ALICE_ID_PRIV, fundingPriv: ALICE_FUND_PRIV });
  const headerStore = new MemoryHeaderStore({ checkpoint: ANCHOR_CHECKPOINT });
  const runtime = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
    store: new MemoryCasStore(makeAliceInitState()),
    keys: aliceKeys,
    chain: makeChain(),
    headerStore,
    entropy: deterministicEntropy('11'.repeat(16)),
  });

  const peerHeaders = new Map([[1000n, ANCHOR_HEADER]]);
  let proofToServe = null;
  const events = [];

  const reconciler = new WalletReconciler({
    runtime,
    headerStore,
    peer: {
      headerSync: makeMockHeaderSync(peerHeaders),
      // Lying broadcaster claims MINED immediately without any BUMP!
      broadcaster: {
        async broadcast(signedTx) {
          const h = consumer.hash256(signedTx);
          return {
            accepted: true,
            txidHex: toHex(h.digest),
            status: 'completed',
            rawStatus: 'MINED',
            blockHeight: 1001n,
          };
        },
        async getStatus(txidHex) {
          return { txidHex, status: 'completed', rawStatus: 'MINED', blockHeight: 1001n };
        },
      },
      proofSource: {
        async getMerklePath(txidHex) {
          return proofToServe && proofToServe.txidHex === txidHex ? { bumpBytes: proofToServe.bumpBytes } : null;
        },
        async getRawTx() { return null; },
      },
    },
  });
  reconciler.onUpdate((ev) => events.push(ev));

  // Track parent tx at height 1000 as completed first via real Bend SPV (to prove <= ancestor stays completed on reorg!)
  await reconciler.registerAction({
    txidHex: toHex(PARENT_TXID),
    reference: 'parent-1000',
    status: 'unproven',
    signedTx: PARENT_RAW_TX,
  });
  const parentPromoted = await reconciler.verifyAndPromote(toHex(PARENT_TXID), PARENT_BUMP);
  assert.equal(parentPromoted.promoted, true);
  assert.equal(parentPromoted.action.status, 'completed');
  assert.equal(parentPromoted.action.blockHeight, 1000n);

  // (1) Send Alice -> Bob: lying broadcaster claims MINED, but reconciler MUST keep status === 'unproven'!
  const sent = await reconciler.sendPayment({
    reference: 'pay-w4-1',
    recipientPub: BOB_PUB,
    amountSatoshis: 3000n,
  });
  assert.equal(sent.action.status, 'unproven');
  assert.equal(sent.action.lastBroadcastStatus, 'MINED');
  assert.equal(await reconciler.getProofPackage(sent.txidHex), null);

  // Even after reconcileOnce() polls the lying broadcaster again, it stays 'unproven'!
  const repLie = await reconciler.reconcileOnce();
  assert.equal(repLie.promoted.length, 0);
  assert.equal((await reconciler.getAction(sent.txidHex)).status, 'unproven');

  // Mine canonical branch A: block 1001 (contains Alice's tx) + block 1002 (easy regtest work +2 each = +4)
  const sibling1 = fromHex('aa'.repeat(32));
  const blk1001A = mineBlockAndBump({
    prevId: ANCHOR_ID,
    txid: sent.txid,
    sibling: sibling1,
    blockHeight: 1001n,
    timestamp: 1763000100,
    bits: 0x207fffff,
  });
  const blk1002A = mineBlockAndBump({
    prevId: blk1001A.headerId,
    txid: fromHex('bb'.repeat(32)),
    sibling: fromHex('cc'.repeat(32)),
    blockHeight: 1002n,
    timestamp: 1763000160,
    bits: 0x207fffff,
  });

  // (2a) Valid BUMP before header 1001 is synced -> fails closed ('missing-header'), stays 'unproven'!
  proofToServe = { txidHex: sent.txidHex, bumpBytes: blk1001A.bumpBytes };
  const repNoHdr = await reconciler.reconcileOnce();
  assert.equal(repNoHdr.promoted.length, 0);
  assert.equal(repNoHdr.proofsRejected[0]?.reason, 'missing-header');
  assert.equal((await reconciler.getAction(sent.txidHex)).status, 'unproven');

  // Sync canonical branch A headers (1001, 1002)
  peerHeaders.set(1001n, blk1001A.header);
  peerHeaders.set(1002n, blk1002A.header);

  // (2b) Forged BUMP root (flip a byte in sibling hash) -> Bend SPV rejects, stays 'unproven'!
  const forgedBump = blk1001A.bumpBytes.slice();
  forgedBump[forgedBump.length - 1] ^= 0xff;
  proofToServe = { txidHex: sent.txidHex, bumpBytes: forgedBump };
  const repForged = await reconciler.reconcileOnce();
  assert.equal(repForged.headersSynced, 2n);
  assert.equal(repForged.promoted.length, 0);
  assert.equal(repForged.proofsRejected.length, 1);
  assert.notEqual(repForged.proofsRejected[0].reason, 'missing-header');
  assert.equal((await reconciler.getAction(sent.txidHex)).status, 'unproven');
  assert.equal(await reconciler.getProofPackage(sent.txidHex), null);

  // (2c) Serve genuine BUMP for height 1001 -> Bend SPV verifies and promotes unproven -> completed!
  proofToServe = { txidHex: sent.txidHex, bumpBytes: blk1001A.bumpBytes };
  const repValid = await reconciler.reconcileOnce();
  assert.deepEqual(repValid.promoted, [sent.txidHex]);
  const completedAct = await reconciler.getAction(sent.txidHex);
  assert.equal(completedAct.status, 'completed');
  assert.equal(completedAct.blockHeight, 1001n);
  assert.equal(completedAct.blockHashHex, toHex(blk1001A.headerId));
  const pkg1 = await reconciler.getProofPackage(sent.txidHex);
  assert.ok(pkg1 && pkg1.atomicBeef.length > sent.signedTx.length);
  // Independently verify persisted self-proving Atomic BEEF with @bendbsv/core!
  const anchor1001 = await headerStore.getSpvAnchorForHeight(1001n);
  const indie = consumer.verifySpv(pkg1.atomicBeef, {
    mode: 'atomic',
    baseHeight: anchor1001.baseHeight,
    anchor: anchor1001.anchor,
    headers: anchor1001.headers,
    flags: 25,
    scriptWork: 4096,
    minimumFee: 0n,
    finality: null,
  });
  assert.equal(indie.status, 'ok');

  // (3) 2-block reorg! Competing branch B starts at 1000 with higher difficulty (0x201fffff -> work +8 > +4)
  // Block 1001B does NOT contain Alice's tx -> tx must downgrade completed -> unproven!
  const blk1001B = mineBlockAndBump({
    prevId: ANCHOR_ID,
    txid: fromHex('dd'.repeat(32)),
    sibling: fromHex('ee'.repeat(32)),
    blockHeight: 1001n,
    timestamp: 1763000105,
    bits: 0x201fffff,
  });
  peerHeaders.delete(1002n);
  peerHeaders.set(1001n, blk1001B.header);
  // ProofSource still serves stale old BUMP from detached block 1001A!
  proofToServe = { txidHex: sent.txidHex, bumpBytes: blk1001A.bumpBytes };

  const repReorg = await reconciler.reconcileOnce();
  assert.equal(repReorg.reorgsObserved.length, 1);
  assert.equal(repReorg.reorgsObserved[0].commonAncestorHeight, 1000n);
  assert.equal(repReorg.reorgsObserved[0].detachedCount, 2n);
  assert.deepEqual(repReorg.downgraded, [sent.txidHex]);
  assert.equal(repReorg.promoted.length, 0);
  // Stale BUMP against new block 1001B was rejected by Bend SPV!
  assert.equal(repReorg.proofsRejected.length, 1);

  const downgradedAct = await reconciler.getAction(sent.txidHex);
  assert.equal(downgradedAct.status, 'unproven');
  assert.equal(downgradedAct.blockHeight, null);
  assert.equal(downgradedAct.reorgCount, 1);
  assert.equal(await reconciler.getProofPackage(sent.txidHex), null);
  // Parent tx at height 1000 (<= commonAncestorHeight) stayed completed!
  assert.equal((await reconciler.getAction(toHex(PARENT_TXID))).status, 'completed');

  // Now Alice's tx gets re-mined on winning branch B in block 1002B!
  const blk1002B = mineBlockAndBump({
    prevId: blk1001B.headerId,
    txid: sent.txid,
    sibling: fromHex('99'.repeat(32)),
    blockHeight: 1002n,
    timestamp: 1763000165,
    bits: 0x207fffff,
  });
  peerHeaders.set(1002n, blk1002B.header);
  proofToServe = { txidHex: sent.txidHex, bumpBytes: blk1002B.bumpBytes };

  const repRepromote = await reconciler.reconcileOnce();
  assert.equal(repRepromote.headersSynced, 1n);
  assert.deepEqual(repRepromote.promoted, [sent.txidHex]);
  const reCompleted = await reconciler.getAction(sent.txidHex);
  assert.equal(reCompleted.status, 'completed');
  assert.equal(reCompleted.blockHeight, 1002n);
  assert.equal(reCompleted.blockHashHex, toHex(blk1002B.headerId));
  assert.equal(reCompleted.reorgCount, 1);
  assert.ok((await reconciler.getProofPackage(sent.txidHex)) !== null);

  assert.ok(events.some((e) => e.type === 'proof-rejected'));
  assert.ok(events.some((e) => e.type === 'reorg-downgraded'));
  reconciler.close();
}

/* ============================================================================
 * TEST (4): abortAction Allowed When Unsigned, Refused Once Sending/Unproven/Completed
 * ============================================================================ */
{
  const aliceKeys = createLocalKeyProvider({ identityPriv: ALICE_ID_PRIV, fundingPriv: ALICE_FUND_PRIV });
  const casStore = new MemoryCasStore(makeAliceInitState());
  const chain = makeChain();
  const headerStore = new MemoryHeaderStore({ checkpoint: ANCHOR_CHECKPOINT });
  const runtime = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
    store: casStore,
    keys: aliceKeys,
    chain,
    headerStore,
    entropy: deterministicEntropy('22'.repeat(16)),
  });

  const peerHeaders = new Map([[1000n, ANCHOR_HEADER]]);
  let broadcastRes = null;
  let bumpToServe = null;
  const reconciler = new WalletReconciler({
    runtime,
    headerStore,
    peer: {
      headerSync: makeMockHeaderSync(peerHeaders),
      broadcaster: {
        async broadcast(signedTx) {
          const txidHex = toHex(consumer.hash256(signedTx).digest);
          return broadcastRes ?? { accepted: true, txidHex, status: 'unproven' };
        },
        async getStatus(txidHex) { return { txidHex, status: 'unproven' }; },
      },
      proofSource: {
        async getMerklePath() { return bumpToServe ? { bumpBytes: bumpToServe } : null; },
        async getRawTx() { return null; },
      },
    },
  });

  // (4a) Create an unsigned draft directly in WST1, register as 'unsigned', then abort -> succeeds & releases UTXO!
  const snap0 = casStore.load();
  const request = {
    state: snap0.stateBytes,
    reference: 'unsigned-ref-1',
    // Spend parent output 0 with an empty unlocking script. Return 4500 sats.
    draftTx: concat(fromHex('0200000001'), PARENT_TXID,
      fromHex('0000000000ffffffff01941100000000000019'), PARENT_SCRIPT, fromHex('00000000')),
    inputBeef: INPUT_BEEF,
    spv: await chain.getSpvOptions('beef'),
    sources: [{ txid: PARENT_TXID, outputs: [{ satoshis: 5000n, lockingScript: PARENT_SCRIPT }] }],
    reserved: [{ txid: PARENT_TXID, vout: 0 }],
    newOutputs: [],
  };
  // The parent itself spends a coinbase prevout, not the reserved output.
  assert.equal(walletCore.createAction({ ...request, draftTx: PARENT_RAW_TX }).status,
    'outpoint-not-spendable');
  const draftCreated = walletCore.createAction(request);
  assert.equal(draftCreated.status, 'ok');
  casStore.commitCas(snap0.version, draftCreated.nextStateBytes);
  assert.equal(await runtime.getBalance('default'), 0n); // reserved!

  await reconciler.registerAction({
    txidHex: toHex(PARENT_TXID),
    reference: 'unsigned-ref-1',
    status: 'unsigned',
  });
  const aborted = await reconciler.abortAction('unsigned-ref-1');
  assert.equal(aborted.status, 'failed');
  assert.equal(aborted.failureReason, 'aborted');
  await assert.rejects(
    () => reconciler.verifyAndPromote(toHex(PARENT_TXID), new Uint8Array()),
    (e) => e instanceof WalletError && e.status === 'invalid-transition',
  );
  assert.equal(await runtime.getBalance('default'), 5000n); // UTXO cleanly released!

  // (4b) Send with autoBroadcast=false -> status is 'sending' -> abortAction MUST be refused!
  const sent = await reconciler.sendPayment({
    reference: 'send-ref-2',
    recipientPub: BOB_PUB,
    amountSatoshis: 2500n,
    autoBroadcast: false,
  });
  assert.equal(sent.action.status, 'sending');
  await assert.rejects(
    () => reconciler.abortAction('send-ref-2'),
    (e) => e instanceof WalletError && e.status === 'invalid-transition',
  );

  // (4c) Broadcast -> status becomes 'unproven' -> abortAction MUST be refused!
  await reconciler.broadcastPending();
  assert.equal((await reconciler.getAction(sent.txidHex)).status, 'unproven');
  await assert.rejects(
    () => reconciler.abortAction('send-ref-2'),
    (e) => e instanceof WalletError && e.status === 'invalid-transition',
  );

  // (4d) Mine + verify BUMP -> status becomes 'completed' -> abortAction MUST be refused!
  const blk = mineBlockAndBump({
    prevId: ANCHOR_ID, txid: sent.txid, sibling: fromHex('55'.repeat(32)),
    blockHeight: 1001n, timestamp: 1763000200, bits: 0x207fffff,
  });
  peerHeaders.set(1001n, blk.header);
  bumpToServe = blk.bumpBytes;
  await reconciler.reconcileOnce();
  assert.equal((await reconciler.getAction(sent.txidHex)).status, 'completed');
  await assert.rejects(
    () => reconciler.abortAction('send-ref-2'),
    (e) => e instanceof WalletError && e.status === 'invalid-transition',
  );

  reconciler.close();
}

/* ============================================================================
 * TEST (5): Crash-Restart Recovery Mid-Sending & Mid-Unproven (Real Disk CAS + Files)
 * ============================================================================ */
{
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-reconciler-'));
  try {
    const walletFile = path.join(tmpDir, 'wallet.cas.json');
    const headerFile = path.join(tmpDir, 'headers.json');
    const recFile = path.join(tmpDir, 'reconciler.json');
    const aliceKeys = createLocalKeyProvider({ identityPriv: ALICE_ID_PRIV, fundingPriv: ALICE_FUND_PRIV });

    // Phase A: WalletRuntime commits signed tx + outbox atomically to disk, then CRASHES before reconciler tracks it!
    let sentTxid;
    let sentTxidHex;
    let casVersionBeforeCrash;
    {
      const hs1 = new FileHeaderStore(headerFile, { checkpoint: ANCHOR_CHECKPOINT });
      assert.equal(await hs1.getHeight(), 1000n);
      const rt1 = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
        store: new FileCasStore(walletFile, makeAliceInitState()),
        keys: aliceKeys,
        chain: makeChain(),
        headerStore: hs1,
        entropy: deterministicEntropy('33'.repeat(16)),
      });
      const sent = await rt1.sendBrc29Payment({
        reference: 'crash-pay-1',
        recipientPub: BOB_PUB,
        amountSatoshis: 3000n,
        autoBroadcast: false,
      });
      sentTxid = sent.txid;
      sentTxidHex = sent.txidHex;
      casVersionBeforeCrash = rt1.store.load().version;
      assert.equal(rt1.store.load().outbox.filter((o) => !o.delivered).length, 1);
    }

    // Phase B: Restart process! Transient network failure on broadcast attempt 1, succeeds on attempt 2 -> CRASHES mid-unproven!
    let broadcastCalls = 0;
    let failFirstBroadcast = true;
    const blk1001 = mineBlockAndBump({
      prevId: ANCHOR_ID, txid: sentTxid, sibling: fromHex('77'.repeat(32)),
      blockHeight: 1001n, timestamp: 1763000300, bits: 0x207fffff,
    });
    const peerHeaders = new Map([[1000n, ANCHOR_HEADER], [1001n, blk1001.header]]);

    {
      const cas2 = new FileCasStore(walletFile);
      const hs2 = new FileHeaderStore(headerFile);
      const rs2 = new FileReconcilerStore(recFile);
      const rt2 = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: cas2, keys: aliceKeys, chain: makeChain(), headerStore: hs2 });
      const rec2 = new WalletReconciler({
        runtime: rt2,
        headerStore: hs2,
        store: rs2,
        peer: {
          headerSync: makeMockHeaderSync(peerHeaders),
          broadcaster: {
            async broadcast(signedTx) {
              broadcastCalls += 1;
              if (failFirstBroadcast) {
                failFirstBroadcast = false;
                throw new Error('ECONNRESET');
              }
              return { accepted: true, txidHex: toHex(consumer.hash256(signedTx).digest), status: 'unproven' };
            },
            async getStatus(txidHex) { return { txidHex, status: 'unproven' }; },
          },
          // Proof not mined yet during Phase B!
          proofSource: { async getMerklePath() { return null; }, async getRawTx() { return null; } },
        },
      });

      // Attempt 1: outbox discovered -> broadcast throws -> stays 'sending', outbox STILL undelivered, CAS version intact!
      const r1 = await rec2.reconcileOnce({ syncHeaders: false, broadcast: true, pollProofs: false });
      assert.equal(r1.broadcastAttempted, 1);
      assert.equal(r1.broadcastAccepted, 0);
      assert.deepEqual(r1.peerErrors, [{ operation: 'broadcast', txidHex: sentTxidHex, message: 'ECONNRESET' }]);
      assert.equal((await rec2.getAction(sentTxidHex)).status, 'sending');
      assert.equal(cas2.load().version, casVersionBeforeCrash);
      assert.equal(cas2.load().outbox.filter((o) => !o.delivered).length, 1);

      // Attempt 2: retry succeeds -> transitions to 'unproven', outbox marked delivered, CAS version intact!
      const r2 = await rec2.reconcileOnce({ syncHeaders: false, broadcast: true, pollProofs: true });
      assert.equal(r2.broadcastAttempted, 1);
      assert.equal(r2.broadcastAccepted, 1);
      assert.equal((await rec2.getAction(sentTxidHex)).status, 'unproven');
      assert.equal(cas2.load().version, casVersionBeforeCrash);
      assert.equal(cas2.load().outbox.filter((o) => !o.delivered).length, 0);
      rec2.close();
    }

    // Phase C: Restart AGAIN mid-'unproven'! Must NOT re-broadcast; syncs header + verifies BUMP -> 'completed'!
    {
      const cas3 = new FileCasStore(walletFile);
      const hs3 = new FileHeaderStore(headerFile);
      const rs3 = new FileReconcilerStore(recFile);
      const rt3 = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: cas3, keys: aliceKeys, chain: makeChain(), headerStore: hs3 });
      const headerPeer = makeMockHeaderSync(peerHeaders);
      let tipCalls = 0;
      let statusSubscriptionClosed = false;
      const rec3 = new WalletReconciler({
        runtime: rt3,
        headerStore: hs3,
        store: rs3,
        peer: {
          headerSync: {
            ...headerPeer,
            async getTip() {
              if (++tipCalls === 1) throw new Error('peer temporarily unreachable');
              return headerPeer.getTip();
            },
            async subscribeTips() { throw new Error('tip stream disconnected'); },
          },
          broadcaster: {
            subscribeStatuses() { return () => { statusSubscriptionClosed = true; }; },
            async broadcast() { throw new Error('MUST NOT RE-BROADCAST DELIVERED TX'); },
            async getStatus(txidHex) { return { txidHex, status: 'unproven' }; },
          },
          proofSource: {
            async getMerklePath(txidHex) {
              return txidHex === sentTxidHex ? { bumpBytes: blk1001.bumpBytes } : null;
            },
            async getRawTx() { return null; },
          },
        },
      });

      try {
        assert.equal((await rec3.getAction(sentTxidHex)).status, 'unproven');
        rec3.start({ pollIntervalMs: 100, maxBackoffMs: 200 });
        await waitFor(() => rec3.getHealth().consecutiveFailures === 1, 'header poll backoff');
        assert.equal(rec3.getHealth().lastError, 'peer temporarily unreachable');
        assert.equal(rec3.getHealth().streamErrors.tips, 'tip stream disconnected');
        assert.equal(rec3.getHealth().lastSuccessAt, null);
        await waitFor(() => rec3.getHealth().lastSuccessAt !== null, 'polling recovery without events');
        assert.equal(rec3.getHealth().consecutiveFailures, 0);
        assert.equal(rec3.getHealth().lastError, null);
        await waitFor(() => tipCalls >= 3, 'steady polling with the tip stream offline');
        assert.equal(await hs3.getHeight(), 1001n);
        assert.equal((await rec3.getAction(sentTxidHex)).status, 'completed');
        assert.equal(cas3.load().version, casVersionBeforeCrash);
        assert.equal(broadcastCalls, 2);
      } finally {
        await rec3.close();
      }
      assert.equal(statusSubscriptionClosed, true);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/* ============================================================================
 * TEST (6): Double-Spend Recovery, IndexedDbReconcilerStore, & browser.mjs Safety
 * ============================================================================ */
{
  const fakeIdb = createFakeIndexedDB();
  const aliceKeys = createLocalKeyProvider({ identityPriv: ALICE_ID_PRIV, fundingPriv: ALICE_FUND_PRIV });
  const headerStore = new MemoryHeaderStore({ checkpoint: ANCHOR_CHECKPOINT });
  const runtime = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
    store: new MemoryCasStore(makeAliceInitState()),
    keys: aliceKeys,
    chain: makeChain(),
    headerStore,
    entropy: deterministicEntropy('44'.repeat(16)),
  });

  const recStore = new IndexedDbReconcilerStore({ dbName: 'w4-rec', key: 'alice', indexedDB: fakeIdb });
  const reconciler = new WalletReconciler({
    runtime,
    headerStore,
    store: recStore,
    peer: {
      broadcaster: {
        async broadcast(signedTx) {
          return {
            accepted: false,
            txidHex: toHex(consumer.hash256(signedTx).digest),
            status: 'double-spent',
            competingTxs: ['deadbeef'.repeat(8)],
            detail: 'DOUBLE_SPEND_ATTEMPTED',
          };
        },
        async getStatus(txidHex) { return { txidHex, status: 'double-spent' }; },
      },
    },
  });

  const sent = await reconciler.sendPayment({
    reference: 'ds-pay-1',
    recipientPub: BOB_PUB,
    amountSatoshis: 3000n,
  });
  assert.equal(sent.action.status, 'failed');
  assert.equal(sent.action.failureReason, 'double-spent');
  assert.deepEqual(sent.action.competingTxs, ['deadbeef'.repeat(8)]);
  reconciler.close();

  // Verify IndexedDbReconcilerStore persisted the failed double-spend record across restart
  const recStore2 = new IndexedDbReconcilerStore({ dbName: 'w4-rec', key: 'alice', indexedDB: fakeIdb });
  const mined = mineBlockAndBump({
    prevId: ANCHOR_ID, txid: sent.txid, sibling: fromHex('aa'.repeat(32)),
    blockHeight: 1001n, timestamp: 1763000100,
  });
  const reconciler2 = new WalletReconciler({
    runtime, headerStore, store: recStore2,
    peer: { proofSource: { async getMerklePath(txidHex) {
      return txidHex === sent.txidHex ? { bumpBytes: mined.bumpBytes } : null;
    } } },
  });
  const reloaded = await reconciler2.getAction(sent.txidHex);
  assert.equal(reloaded.status, 'failed');
  assert.equal(reloaded.failureReason, 'double-spent');
  assert.deepEqual(reloaded.competingTxs, ['deadbeef'.repeat(8)]);
  await headerStore.appendHeaders([mined.header]);
  const forged = mined.bumpBytes.slice();
  forged[forged.length - 1] ^= 0xff;
  const rejected = await reconciler2.verifyAndPromote(sent.txidHex, forged);
  assert.equal(rejected.promoted, false);
  assert.equal(rejected.action.status, 'failed');
  const report = await reconciler2.reconcileOnce();
  assert.deepEqual(report.promoted, [sent.txidHex]);
  const proved = await reconciler2.getAction(sent.txidHex);
  assert.equal(proved.status, 'completed');
  assert.equal(proved.failureReason, null);
  assert.deepEqual(proved.competingTxs, []);
  reconciler2.close();

  // Browser entrypoint exports browser-safe reconciler classes and excludes Node FileReconcilerStore
  assert.equal(typeof browserEntry.WalletReconciler, 'function');
  assert.equal(typeof browserEntry.MemoryReconcilerStore, 'function');
  assert.equal(typeof browserEntry.IndexedDbReconcilerStore, 'function');
  assert.equal(typeof browserEntry.buildMinedAtomicBeef, 'function');
  assert.equal('FileReconcilerStore' in browserEntry, false);
}

// An attached inclusion proof takes precedence even in the rejection response.
{
  const headerStore = new MemoryHeaderStore({ checkpoint: ANCHOR_CHECKPOINT });
  const runtime = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
    store: new MemoryCasStore(makeAliceInitState()),
    keys: createLocalKeyProvider({ identityPriv: ALICE_ID_PRIV, fundingPriv: ALICE_FUND_PRIV }),
    chain: makeChain(), headerStore, entropy: deterministicEntropy('45'.repeat(16)),
  });
  const reconciler = new WalletReconciler({
    runtime, headerStore,
    peer: { broadcaster: {
      async broadcast(raw) {
        const txid = consumer.hash256(raw).digest;
        const mined = mineBlockAndBump({
          prevId: ANCHOR_ID, txid, sibling: fromHex('bb'.repeat(32)),
          blockHeight: 1001n, timestamp: 1763000100,
        });
        await headerStore.appendHeaders([mined.header]);
        return { accepted: false, status: 'rejected', txidHex: toHex(txid), merklePathBytes: mined.bumpBytes };
      },
    } },
  });
  const sent = await reconciler.sendPayment({
    reference: 'proved-rejection', recipientPub: BOB_PUB, amountSatoshis: 3000n, autoBroadcast: false,
  });
  const report = await reconciler.reconcileOnce();
  assert.deepEqual(report.promoted, [sent.txidHex]);
  assert.deepEqual(report.failed, []);
  assert.equal((await reconciler.getAction(sent.txidHex)).status, 'completed');
  reconciler.close();
}

/* Continuous scheduling shares the manual queue and stops stream wakeups. */
{
  let reads = 0;
  let activeReads = 0;
  const headerLimits = [];
  let subscribedTips = 0;
  let closedTips = 0;
  let closedStatuses = 0;
  let onTip;
  let onStatus;
  let blocked = deferred();
  const statusSubscription = deferred();
  const peer = createCompositePeer({ peers: [{
    headerSync: {
      subscribeTips(callback) {
        subscribedTips++;
        onTip = callback;
        return () => { closedTips++; };
      },
    },
    broadcaster: {
      subscribeStatuses(callback) {
        onStatus = callback;
        return statusSubscription.promise;
      },
    },
  }] });
  const headerStore = {
    onReorg() { return () => {}; },
    async syncFrom(_peer, { maxBatches }) {
      reads++;
      headerLimits.push(maxBatches);
      assert.equal(++activeReads, 1, 'manual and scheduled header calls must serialize');
      await blocked?.promise;
      activeReads--;
      return { appendedCount: 0n, reorgs: [] };
    },
  };
  const reconciler = new WalletReconciler({ headerStore, peer, runtime: { store: new MemoryCasStore() } });
  const pollOptions = { pollIntervalMs: 60000 };
  try {
    assert.equal(reconciler.getHealth().state, 'stopped');
    assert.throws(() => reconciler.start({ pollIntervalMs: 0 }), { status: 'bad-argument' });
    reconciler.start(pollOptions);
    reconciler.start(pollOptions);
    assert.equal(subscribedTips, 1);
    await waitFor(() => reads === 1, 'initial reconciliation');
    const manual = reconciler.reconcileOnce({ broadcast: false });
    onTip({});
    for (let i = 0; i < 20; i++) onStatus({ rawStatus: 'MINED' });
    await delay(15);
    assert.equal(reads, 1);

    blocked.resolve();
    blocked = null;
    await manual;
    await waitFor(() => reads === 3 && !reconciler.getHealth().inFlight, 'one coalesced stream pass after the manual pass');
    await delay(15);
    assert.equal(reads, 3);
    assert.deepEqual(headerLimits, [1, undefined, 1]);

    blocked = deferred();
    onStatus({ rawStatus: 'SEEN_ON_NETWORK' });
    await waitFor(() => reads === 4, 'status wake before the next poll');
    const stopping = reconciler.stop();
    assert.equal(reconciler.stop(), stopping);
    assert.equal(reconciler.getHealth().state, 'stopping');
    assert.equal(reconciler.getHealth().nextRunAt, null);
    assert.throws(() => reconciler.start(pollOptions), { status: 'invalid-transition' });
    assert.equal(closedTips, 1);
    onTip({});
    onStatus({ rawStatus: 'MINED' });
    blocked.resolve();
    blocked = null;
    await stopping;
    statusSubscription.resolve(() => { closedStatuses++; });
    await waitFor(() => closedStatuses === 1, 'late subscription disposal');
    assert.equal(reconciler.getHealth().state, 'stopped');

    reconciler.start({ ...pollOptions, streams: false });
    await waitFor(() => reads === 5 && !reconciler.getHealth().inFlight, 'poll-only restart');
    onTip({});
    onStatus({ rawStatus: 'MINED' });
    await delay(15);
    assert.equal(reads, 5);
    assert.equal(subscribedTips, 1);
  } finally {
    blocked?.resolve();
    statusSubscription.resolve(() => {});
    await reconciler.close();
  }
  assert.throws(() => reconciler.start(), { status: 'invalid-transition' });
}

console.log('RECONCILER_OK lying_broadcaster=rejected forged_bump=rejected reorg_downgrade_repromote=ok abort_guards=ok crash_recovery=ok double_spend=ok browser_safe=ok continuous_poll=ok stream_wakeups=ok');
