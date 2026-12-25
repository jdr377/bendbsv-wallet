#!/usr/bin/env node
/**
 * Live bendbsv-wallet integration test for:
 *   - BRC-40 User Wallet Data Synchronization (Producer + Consumer, Bend OP_WALLET_DATA)
 *   - BRC-76 GASP exploratory local-profile bidirectional sync (Bend OP_GASP76)
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import * as consumer from '@bendbsv/core/consumer';
import {
  BRC40_ENTITY_ORDER,
  createBrc40SyncProducer,
  createBrc40SyncConsumer,
  createGaspPeer,
  runGaspSyncSession,
} from '../index.mjs';

const sha256 = (b) => crypto.createHash('sha256').update(b).digest();
const hash256 = (b) => sha256(sha256(b));

// ============================================================================
// PART 1: BRC-40 User Wallet Data Synchronization
// ============================================================================
const STORAGE_A = '02' + 'aa'.repeat(32);
const STORAGE_B = '02' + 'bb'.repeat(32);
const ALICE_ID = '03' + '11'.repeat(32);
const BOB_ID = '03' + '22'.repeat(32);

const producerData = {
  [ALICE_ID]: {
    user: { userId: 1, identityKey: ALICE_ID, activeStorage: STORAGE_A, created_at: '2026-01-01T00:00:00.000Z', updated_at: '2026-01-01T00:00:00.000Z' },
    entities: {
      outputBasket: [
        { basketId: 10, userId: 1, name: 'default', updated_at: '2026-01-01T00:00:01.000Z' },
        { basketId: 11, userId: 1, name: 'tokens', updated_at: '2026-01-01T00:00:02.000Z' },
      ],
      transaction: [
        { transactionId: 20, userId: 1, reference: 'r1', satoshis: 5000, updated_at: '2026-01-01T00:00:03.000Z' },
        { transactionId: 21, userId: 1, reference: 'r2', satoshis: 2500, updated_at: '2026-01-01T00:00:04.000Z' },
      ],
      output: [
        { outputId: 30, userId: 1, transactionId: 20, basketId: 10, vout: 0, satoshis: 5000, updated_at: '2026-01-01T00:00:05.000Z' },
      ],
    },
  },
  [BOB_ID]: {
    user: { userId: 2, identityKey: BOB_ID, activeStorage: STORAGE_A, created_at: '2026-01-01T00:00:00.000Z', updated_at: '2026-01-01T00:00:00.000Z' },
    entities: {
      outputBasket: [{ basketId: 99, userId: 2, name: 'bob-secret', updated_at: '2026-01-01T00:00:09.000Z' }],
    },
  },
};

const producer = createBrc40SyncProducer({ storageIdentityKey: STORAGE_A, usersByIdentityKey: producerData });
const aliceSync = createBrc40SyncConsumer({
  storageIdentityKey: STORAGE_B,
  identityKey: ALICE_ID,
  remoteStorageIdentityKey: STORAGE_A,
});

// 1. Multi-chunk paginated sync with maxItems=2 + mid-cycle crash & resume!
const req1 = aliceSync.buildRequest({ maxItems: 2 });
assert.equal('since' in req1, false, 'initial sync omits since');
const chunk1 = producer.getSyncChunk(req1);
const step1 = aliceSync.processSyncChunk(chunk1);
assert.equal(step1.complete, false);
assert.equal(step1.since, null, 'incomplete cycle retains since=null');
assert.equal(step1.counts[1], 2); // 2 outputBaskets fetched

// Simulate process crash and restart from persisted snapshot
const savedSnap = aliceSync.snapshotState();
const aliceResumed = createBrc40SyncConsumer({
  storageIdentityKey: STORAGE_B,
  identityKey: ALICE_ID,
  remoteStorageIdentityKey: STORAGE_A,
});
aliceResumed.restoreState(savedSnap);
const cyc1 = aliceResumed.runSyncCycle(producer, { maxItems: 2 });
assert.equal(cyc1.complete, true);
assert.equal(cyc1.since, '2026-01-01T00:00:05.000Z');
assert.deepEqual(cyc1.counts, Array(12).fill(0));
const st1 = aliceResumed.getState();
assert.equal(st1.mergedCounts.outputBasket, 2);
assert.equal(st1.mergedCounts.transaction, 2);
assert.equal(st1.mergedCounts.output, 1);

// 2. Inclusive `since` watermark replay is idempotent (no duplicate rows) & never leaks Bob's rows
const cyc2 = aliceResumed.runSyncCycle(producer, { maxItems: 10 });
assert.equal(cyc2.complete, true);
assert.equal(aliceResumed.getState().mergedCounts.outputBasket, 2);
assert.equal(aliceResumed.getState().mergedCounts.output, 1);

// 3. Producer rejects swapped offsets and calendar-invalid Feb 31 since
assert.throws(() => producer.getSyncChunk({
  fromStorageIdentityKey: STORAGE_A,
  toStorageIdentityKey: STORAGE_B,
  identityKey: ALICE_ID,
  offsets: [...BRC40_ENTITY_ORDER].reverse().map((name) => ({ name, offset: 0 })),
}));
assert.throws(() => producer.getSyncChunk({
  fromStorageIdentityKey: STORAGE_A,
  toStorageIdentityKey: STORAGE_B,
  identityKey: ALICE_ID,
  since: '2026-02-31T00:00:00.000Z',
  offsets: BRC40_ENTITY_ORDER.map((name) => ({ name, offset: 0 })),
}));

// 4. Consumer rejects null fields, wrong identityKey, and conflicting idMap remap (via Bend)
const emptyChunk = {
  fromStorageIdentityKey: STORAGE_A,
  toStorageIdentityKey: STORAGE_B,
  userIdentityKey: ALICE_ID,
  ...Object.fromEntries(BRC40_ENTITY_ORDER.map((n) => [n, []])),
};
assert.throws(() => aliceResumed.processSyncChunk({ ...emptyChunk, userIdentityKey: BOB_ID }));
assert.throws(() => aliceResumed.processSyncChunk({ ...emptyChunk, extraNull: null }));
assert.throws(() => aliceResumed.processSyncChunk({
  ...emptyChunk,
  outputBasket: [{ basketId: 10, userId: 1, name: 'conflict', _forceLocalId: 999, updated_at: '2026-01-01T00:00:06.000Z' }],
}));

// 5. Bend-bypass control for BRC-40: bypassing brc40IdMapAdvance lets conflicting remap slip through!
const bypassedConsumer = createBrc40SyncConsumer({
  storageIdentityKey: STORAGE_B,
  identityKey: ALICE_ID,
  remoteStorageIdentityKey: STORAGE_A,
  bend: {
    ...consumer,
    brc40IdMapAdvance: ({ producerId, localId }) => ({ status: 'ok', producerId: BigInt(producerId), localId: BigInt(localId) }),
  },
});
bypassedConsumer.restoreState(aliceResumed.snapshotState());
const bypassRes = bypassedConsumer.processSyncChunk({
  ...emptyChunk,
  outputBasket: [{ basketId: 10, userId: 1, name: 'conflict', _forceLocalId: 999, updated_at: '2026-01-01T00:00:06.000Z' }],
});
assert.equal(bypassRes.complete, false, 'Bend-bypass control proves Bend idMap gate is load-bearing');

// ============================================================================
// PART 2: BRC-76 GASP Exploratory Local-Profile Bidirectional Sync
// ============================================================================
function varint(n) { return Buffer.from([n]); }
function serializeTx(inputs, outputs) {
  const parts = [Buffer.from([2, 0, 0, 0]), varint(inputs.length)];
  for (const inp of inputs) {
    const v = Buffer.alloc(4); v.writeUInt32LE(inp.vout, 0);
    const s = Buffer.alloc(4); s.writeUInt32LE(0xffffffff, 0);
    parts.push(Buffer.from(inp.txid), v, varint(inp.script.length), Buffer.from(inp.script), s);
  }
  parts.push(varint(outputs.length));
  for (const o of outputs) {
    const sats = Buffer.alloc(8); sats.writeBigUInt64LE(BigInt(o.satoshis), 0);
    parts.push(sats, varint(o.script.length), Buffer.from(o.script));
  }
  parts.push(Buffer.alloc(4));
  return Buffer.concat(parts);
}
function buildBump1(height, txid) {
  const h = Buffer.alloc(3); h[0] = 0xfd; h.writeUInt16LE(height, 1);
  return Uint8Array.from(Buffer.concat([h, Buffer.from([1, 1, 0, 2]), Buffer.from(txid)]));
}
function mineHeader(prevHash, root) {
  const hdr = Buffer.alloc(80);
  hdr.writeUInt32LE(1, 0);
  Buffer.from(prevHash).copy(hdr, 4);
  Buffer.from(root).copy(hdr, 36);
  hdr.writeUInt32LE(1700000000, 68);
  hdr.writeUInt32LE(0x207fffff, 72);
  for (let n = 0; n < 100000; n++) {
    hdr.writeUInt32LE(n, 76);
    const h = hash256(hdr);
    if (h[31] < 0x80) return { header: Uint8Array.from(hdr), id: Uint8Array.from(h) };
  }
  throw new Error('mine failed');
}

// TxA mined in block 1000, TxB unmined child spending TxA[0], TxC mined in block 1001
const prev0 = Buffer.alloc(32, 0x31);
const txARaw = serializeTx([{ txid: prev0, vout: 0, script: Buffer.from([0x51]) }], [{ satoshis: 1000n, script: Buffer.from([0x51]) }]);
const txATxid = Uint8Array.from(hash256(txARaw));
const bumpA = buildBump1(1000, txATxid);
const blk1000 = mineHeader(Buffer.alloc(32), txATxid);

const prevC = Buffer.alloc(32, 0x42);
const txCRaw = serializeTx([{ txid: prevC, vout: 0, script: Buffer.from([0x51]) }], [{ satoshis: 2000n, script: Buffer.from([0x51]) }]);
const txCTxid = Uint8Array.from(hash256(txCRaw));
const bumpC = buildBump1(1001, txCTxid);
const blk1001 = mineHeader(blk1000.id, txCTxid);

const txBRaw = serializeTx([{ txid: txATxid, vout: 0, script: Buffer.alloc(0) }], [{ satoshis: 900n, script: Buffer.from([0x51]) }]);
const txBTxid = Uint8Array.from(hash256(txBRaw));
const beefB = Buffer.concat([Buffer.from([1, 0, 0xbe, 0xef, 1]), bumpA, Buffer.from([2]), txARaw, Buffer.from([1, 0]), txBRaw, Buffer.from([0])]);
const atomicB = consumer.encodeAtomicBeef(txBTxid, Uint8Array.from(beefB));
assert.equal(atomicB.status, 'ok');

const headers = [blk1000.header, blk1001.header];
const anchor = { height: 1000n, id: blk1000.id };
const dummyMetaHash = Uint8Array.from(sha256(Buffer.from('parent-meta')));

// Unanchored fake tx that Bob tries to send -> Alice MUST silently ignore (Step 6) without aborting!
const fakeTxRaw = serializeTx([{ txid: Buffer.alloc(32, 0x99), vout: 0, script: Buffer.from([0x51]) }], [{ satoshis: 500n, script: Buffer.from([0x51]) }]);
const fakeTxid = Uint8Array.from(hash256(fakeTxRaw));
const fakeBump = buildBump1(1000, fakeTxid);

const alicePeer = createGaspPeer({
  name: 'Alice',
  baseHeight: 1000n,
  anchor,
  headers,
  records: [{
    txid: txCTxid, vout: 0, rawTx: Uint8Array.from(txCRaw), proofKind: 1, proofBytes: bumpC,
    metadata: { label: 'alice-mined' },
    spent: [{ txid: Uint8Array.from(prevC), vout: 0, metadataHash: dummyMetaHash }],
  }],
});

const bobPeer = createGaspPeer({
  name: 'Bob',
  baseHeight: 1000n,
  anchor,
  headers,
  records: [
    {
      txid: txBTxid, vout: 0, rawTx: Uint8Array.from(txBRaw), proofKind: 2, proofBytes: atomicB.atomicBeef,
      metadata: { label: 'bob-atomic-child' },
      spent: [{ txid: txATxid, vout: 0, metadataHash: dummyMetaHash }],
    },
    {
      txid: fakeTxid, vout: 0, rawTx: Uint8Array.from(fakeTxRaw), proofKind: 1, proofBytes: fakeBump,
      metadata: { label: 'forged-unanchored' },
      spent: [{ txid: Uint8Array.from(Buffer.alloc(32, 0x99)), vout: 0, metadataHash: dummyMetaHash }],
    },
  ],
});

const session = runGaspSyncSession(alicePeer, bobPeer);
assert.equal(session.forward.accepted, 1);
assert.equal(session.forward.ignored, 1);
assert.equal(session.reverse.accepted, 1);
assert.equal(alicePeer.hasOutpoint(txBTxid, 0), true, 'Alice accepted proven AtomicAncestry child');
assert.equal(alicePeer.hasOutpoint(fakeTxid, 0), false, 'Alice silently ignored unanchored tx (Step 6)');
assert.equal(bobPeer.hasOutpoint(txCTxid, 0), true, 'Bob received Alice mined tx via Step 8 role reversal');

console.log('BRC40_76_WALLET_OK brc40_paginated_resume_idmap=ok gasp_mined_atomic_step6_reversal=ok');
