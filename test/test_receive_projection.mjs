#!/usr/bin/env node
// Sweep 11 receive projection tests for the BRC-155 prune path.
//
// Covers:
//   - RCV1 wire codec round-trips and rejection of malformed/invalid input
//   - explicit errors for pre-existing-store registry corruption
//   - strict "older than" staleness at the pruneAgeMs boundary
//   - a failed scan never retires its address
//   - positional stale/funded flags supplied to the Bend decision
//
// Deterministic and offline: no network, no filesystem, no secrets.
import assert from 'node:assert/strict';
import * as wallet from '@bendbsv/core/wallet';
import {
  WalletRuntime, WalletReconciler, MemoryCasStore, createLocalKeyProvider, WalletError,
} from '../index.mjs';

const IDENTITY_PRIV = Uint8Array.from(Buffer.from('00'.repeat(31) + '65', 'hex'));
const headerStub = { onReorg: () => () => {} };
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

function chainStub() {
  return {
    requiresFundingEvidence: true,
    async getSpvOptions() { throw new Error('this lane has no deposit to verify'); },
    async getInputBeef() { return null; },
    rememberAtomicBeef() {},
  };
}

function makeRuntime(store) {
  return new WalletRuntime({
    approval: { authorize: async () => 'authorized' },
    store,
    keys: createLocalKeyProvider({ identityPriv: IDENTITY_PRIV }),
    chain: chainStub(),
  });
}

// Indexer stub: `scan(address)` supplies the untrusted UTXO hints per address.
function scanPeer(scan) {
  const scanned = [];
  return {
    scanned,
    peer: {
      chainIndexer: {
        async getUtxosByScriptHash(address) {
          scanned.push(address);
          return scan(address);
        },
      },
      proofSource: {},
    },
  };
}

// Test-only seam around the real generated receivePrune: records the
// positional flag bytes the reconciler hands to the Bend decision.
function recordingBridge(calls) {
  return {
    receivePrune(request) {
      calls.push({
        staleFlags: request.staleFlags.slice(),
        fundedFlags: request.fundedFlags.slice(),
        ingestion: request.ingestion,
      });
      return wallet.receivePrune(request);
    },
  };
}

async function runCase(id, fn) {
  try {
    await fn();
    console.log(`PASS receive-projection-${id}`);
  } catch (error) {
    console.log(`FAIL receive-projection-${id}`);
    throw error;
  }
}

await runCase('rcv1-roundtrip', () => {
  const empty = wallet.receiptStateBytes({ nextIndex: 0n, entries: [] });
  assert.ok(empty instanceof Uint8Array);
  const decodedEmpty = wallet.decodeReceiptState(empty);
  assert.equal(decodedEmpty.nextIndex, 0n);
  assert.equal(decodedEmpty.entries.length, 0);
  assert.deepEqual(wallet.receiptStateBytes(decodedEmpty), empty);

  const entries = [
    { index: 0n, active: true, seen: [Uint8Array.of(1, 2, 3), new Uint8Array(0)] },
    { index: 2n, active: false, seen: [] },
    { index: 5n, active: true, seen: [new TextEncoder().encode('aa'.repeat(32) + '.0')] },
  ];
  const bytes = wallet.receiptStateBytes({ nextIndex: 6n, entries });
  assert.ok(bytes instanceof Uint8Array);
  const decoded = wallet.decodeReceiptState(bytes);
  assert.equal(decoded.nextIndex, 6n);
  assert.deepEqual(
    decoded.entries.map(({ index, active }) => ({ index, active })),
    entries.map(({ index, active }) => ({ index, active })),
  );
  assert.deepEqual(
    decoded.entries.map((entry) => entry.seen.map(hex)),
    entries.map((entry) => entry.seen.map(hex)),
  );
  // Exact re-encode equality: decode then encode reproduces the same bytes.
  assert.deepEqual(wallet.receiptStateBytes(decoded), bytes);
});

await runCase('rcv1-malformed', () => {
  const valid = wallet.receiptStateBytes({
    nextIndex: 1n,
    entries: [{ index: 0n, active: true, seen: [Uint8Array.of(7, 8)] }],
  });
  assert.ok(valid instanceof Uint8Array);
  assert.doesNotThrow(() => wallet.decodeReceiptState(valid));

  // Truncated blob.
  assert.throws(() => wallet.decodeReceiptState(valid.slice(0, valid.length - 1)));
  // Trailing byte after an otherwise valid blob.
  const trailing = new Uint8Array(valid.length + 1);
  trailing.set(valid);
  assert.throws(() => wallet.decodeReceiptState(trailing), /trailing/);
  // Active flag must be exactly 0 or 1. Entry offset:
  // magic 4 + nextIndex 8 + count 2 + index 8 = 22.
  const badActive = valid.slice();
  badActive[22] = 2;
  assert.throws(() => wallet.decodeReceiptState(badActive), /active/);
  // Bad magic.
  const badMagic = valid.slice();
  badMagic[0] = 0;
  assert.throws(() => wallet.decodeReceiptState(badMagic), /header/);
});

await runCase('rcv1-structured-invalid', () => {
  const entry = (patch) => ({ index: 0n, active: true, seen: [], ...patch });
  // Each request is duplicate-free but structurally invalid.
  assert.equal(wallet.receiptStateBytes({ nextIndex: 0n, entries: [entry({ index: -1n })] }), null);
  assert.equal(wallet.receiptStateBytes({ nextIndex: 0n, entries: [entry({ index: 2n ** 64n })] }), null);
  assert.equal(wallet.receiptStateBytes({ nextIndex: 3, entries: [] }), null);
  assert.equal(
    wallet.receiptStateBytes({ nextIndex: 0n, entries: [entry({ seen: ['not-bytes'] })] }),
    null,
  );
  // Control: the same shape with valid fields encodes.
  assert.ok(wallet.receiptStateBytes({ nextIndex: 1n, entries: [entry({})] }) instanceof Uint8Array);
});

// Corrupt one persisted-registry field, then require prune() to reject with an
// explicit WalletError instead of a RangeError or a silent no-op.
async function expectCorruptRegistryRejects(corrupt) {
  const runtime = makeRuntime(new MemoryCasStore());
  const { peer } = scanPeer(() => []);
  const reconciler = new WalletReconciler({ runtime, headerStore: headerStub, peer });
  try {
    await runtime.createReceiveAddress({ expiresAt: 1 });
    await runtime.createReceiveAddress({ expiresAt: 1 });
    const snapshot = runtime.store.load();
    const metadata = structuredClone(snapshot.metadata);
    corrupt(metadata.registry);
    runtime.store.commitCas(snapshot.version, snapshot.stateBytes, [], metadata);

    const before = (await runtime.listReceiveAddresses()).map(({ status }) => status);
    await assert.rejects(
      () => reconciler.prune(),
      (error) => error instanceof WalletError && error.status === 'invalid-format',
    );
    // The rejected projection must not have silently changed any status.
    const after = (await runtime.listReceiveAddresses()).map(({ status }) => status);
    assert.deepEqual(after, before, 'rejected projection silently changed a receive status');
  } finally {
    await reconciler.close();
  }
}

await runCase('projection-preexisting-store', async () => {
  const corruptions = [
    (registry) => { registry.receiveEntries[0].status = 'retired'; },
    (registry) => { registry.receiveEntries[1].index = registry.receiveEntries[0].index; },
    (registry) => { registry.receiveEntries[1].index = registry.nextReceiveIndex; },
    (registry) => { registry.receiveEntries[0].seen = 'not-an-array'; },
  ];
  for (const corrupt of corruptions) await expectCorruptRegistryRejects(corrupt);
});

// F7: malformed clock/counter fields are explicit projection errors.
await runCase('projection-fractional-counter', () =>
  expectCorruptRegistryRejects((registry) => { registry.nextReceiveIndex = 1.5; }));

await runCase('projection-missing-created-at', () =>
  expectCorruptRegistryRejects((registry) => { delete registry.receiveEntries[0].createdAt; }));

await runCase('stale-boundary-strict', async () => {
  const realNow = Date.now;
  const runtime = makeRuntime(new MemoryCasStore());
  const { peer, scanned } = scanPeer(() => []);
  const reconciler = new WalletReconciler({ runtime, headerStore: headerStub, peer });
  const pruneAgeMs = 60_000;
  const base = 1_700_000_000_000;
  try {
    // Two addresses with different createdAt values.
    Date.now = () => base - 10;
    const older = await runtime.createReceiveAddress();
    Date.now = () => base;
    const boundary = await runtime.createReceiveAddress();
    // now === boundary.createdAt + age (not stale) and
    // now > older.createdAt + age (stale).
    Date.now = () => base + pruneAgeMs;
    const report = await reconciler.prune({ pruneAgeMs });
    assert.deepEqual(report.pruned, [older.index]);
    const rows = await runtime.listReceiveAddresses();
    assert.equal(rows.find((row) => row.index === older.index).status, 'pruned');
    assert.equal(rows.find((row) => row.index === boundary.index).status, 'active');
    assert.deepEqual(scanned, [older.address]);
  } finally {
    Date.now = realNow;
    await reconciler.close();
  }
});

await runCase('absent-scan-evidence', async () => {
  const runtime = makeRuntime(new MemoryCasStore());
  const failed = await runtime.createReceiveAddress({ expiresAt: 1 });
  const retirable = await runtime.createReceiveAddress({ expiresAt: 1 });
  const calls = [];
  const peer = {
    chainIndexer: {
      async getUtxosByScriptHash(address) {
        if (address === failed.address) throw new Error('indexer unavailable for test');
        return [];
      },
    },
    proofSource: {},
  };
  const reconciler = new WalletReconciler({
    runtime, headerStore: headerStub, peer, receiveBridge: recordingBridge(calls),
  });
  try {
    const report = await reconciler.prune();
    assert.equal(report.errors.length, 1);
    assert.equal(report.errors[0].index, failed.index);
    assert.match(report.errors[0].error, /indexer unavailable/);
    assert.deepEqual(report.pruned, [retirable.index]);
    const rows = await runtime.listReceiveAddresses();
    assert.equal(rows.find((row) => row.index === failed.index).status, 'active');
    assert.equal(rows.find((row) => row.index === retirable.index).status, 'pruned');
    // Bend sees stale flag 0 for the failed scan and 1 for the good one.
    assert.equal(calls.length, 1);
    assert.deepEqual(Array.from(calls[0].staleFlags), [0, 1]);
    assert.deepEqual(Array.from(calls[0].fundedFlags), [0, 0]);
    assert.equal(calls[0].ingestion, 2);
  } finally {
    await reconciler.close();
  }
});

await runCase('positional-flags', async () => {
  const hint = { txidHex: '11'.repeat(32), vout: 0 };
  // A fresh address is never a prune target, so its stale flag stays 0 even
  // when the indexer would report UTXOs for it.
  {
    const runtime = makeRuntime(new MemoryCasStore());
    const stale = await runtime.createReceiveAddress({ expiresAt: 1 });
    const fresh = await runtime.createReceiveAddress();
    const calls = [];
    const { peer, scanned } = scanPeer((address) => (address === fresh.address ? [hint] : []));
    const reconciler = new WalletReconciler({
      runtime, headerStore: headerStub, peer, receiveBridge: recordingBridge(calls),
    });
    try {
      const report = await reconciler.prune();
      assert.deepEqual(report.pruned, [stale.index]);
      assert.deepEqual(scanned, [stale.address]);
      assert.deepEqual(Array.from(calls[0].staleFlags), [1, 0]);
      assert.deepEqual(Array.from(calls[0].fundedFlags), [0, 0]);
      const rows = await runtime.listReceiveAddresses();
      assert.equal(rows.find((row) => row.index === stale.index).status, 'pruned');
      assert.equal(rows.find((row) => row.index === fresh.index).status, 'active');
    } finally {
      await reconciler.close();
    }
  }
  // A stale address with a UTXO hint is flagged funded. No durable
  // internalize is available here, so prune must leave it active.
  {
    const runtime = makeRuntime(new MemoryCasStore());
    await runtime.createReceiveAddress({ expiresAt: 1 });
    const calls = [];
    const { peer } = scanPeer(() => [hint]);
    const reconciler = new WalletReconciler({
      runtime, headerStore: headerStub, peer, receiveBridge: recordingBridge(calls),
    });
    try {
      const report = await reconciler.prune();
      assert.deepEqual(report.pruned, []);
      assert.deepEqual(report.errors, []);
      assert.deepEqual(Array.from(calls[0].staleFlags), [1]);
      assert.deepEqual(Array.from(calls[0].fundedFlags), [1]);
      const rows = await runtime.listReceiveAddresses();
      assert.equal(rows[0].status, 'active');
    } finally {
      await reconciler.close();
    }
  }
});

// F1: flags are positional against the ascending-index RCV1 entry order, not
// against the persisted registry order.
await runCase('positional-flags-reversed-registry', async () => {
  const runtime = makeRuntime(new MemoryCasStore());
  const created = [];
  for (let i = 0; i < 3; i += 1) created.push(await runtime.createReceiveAddress({ expiresAt: 1 }));
  const snapshot = runtime.store.load();
  const metadata = structuredClone(snapshot.metadata);
  metadata.registry.receiveEntries.reverse();
  runtime.store.commitCas(snapshot.version, snapshot.stateBytes, [], metadata);
  assert.deepEqual((await runtime.listReceiveAddresses()).map(({ index }) => index), [2, 1, 0]);

  const middle = created[1];
  const hint = { txidHex: '22'.repeat(32), vout: 0 };
  const calls = [];
  const { peer } = scanPeer((address) => (address === middle.address ? [hint] : []));
  const reconciler = new WalletReconciler({
    runtime, headerStore: headerStub, peer, receiveBridge: recordingBridge(calls),
  });
  // Minimal internalize stub: the real SPV path is out of scope for this
  // flag-position regression. A successful item keeps ingestion durable (2),
  // so Bend keeps the funded entry active and retires the other two.
  reconciler._internalizeReceiveHint = async (entry, utxo) => ({
    txidHex: utxo.txidHex, vout: utxo.vout, satoshis: 1n,
    address: entry.address, index: entry.index, blockHeight: null,
  });
  try {
    const report = await reconciler.prune();
    assert.deepEqual(report.pruned, [0, 2]);
    const byIndex = Object.fromEntries(
      (await runtime.listReceiveAddresses()).map(({ index, status }) => [index, status]),
    );
    assert.deepEqual(byIndex, { 0: 'pruned', 1: 'active', 2: 'pruned' });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].staleFlags.length, 3);
    assert.deepEqual(Array.from(calls[0].staleFlags), [1, 1, 1]);
    // Sorted order is [0, 1, 2]: the funded flag must sit at position 1.
    assert.deepEqual(Array.from(calls[0].fundedFlags), [0, 1, 0]);
    assert.equal(calls[0].ingestion, 2);
  } finally {
    await reconciler.close();
  }
});

console.log('RECEIVE_PROJECTION_OK');
