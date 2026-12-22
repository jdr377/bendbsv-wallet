#!/usr/bin/env node
// Sweep 18 lane C: the wallet consumes the exported gap decision.
//
// Uses the real staged @bendbsv/core package. Each scenario drives
// recoverFromChain's counter-less path and checks either the committed sparse
// identities or that the recovery refused without committing:
//   * bridge dependence: real, altered, disabled, malformed and lying decisions;
//   * a failed lookup is retried, never counted as an empty address;
//   * a permanently failing source is bounded, not an infinite scan;
//   * endless activity is capped by maxGapScanAddresses;
//   * a failing store cannot look like a successful recovery;
//   * a source exhausted at 8 observations does not publish the prefix;
//   * absent counter (sparse) vs explicit 6 (full range) and next allocation.
//
// Run from the staged wallet root: node test/w18_c_wallet.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as wallet from '@bendbsv/core/wallet';
import {
  WalletRuntime, FileCasStore, MemoryHeaderStore, createLocalKeyProvider,
} from '../index.mjs';

const IDENTITY_PRIV = Uint8Array.from(Buffer.from('00'.repeat(31) + '65', 'hex'));
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'w18-c-wallet-'));

const failures = [];
const BRIDGE_ONLY = process.env.W18_CASES === 'bridge';
async function check(id, fn) {
  try {
    await fn();
    console.log(`PASS ${id}`);
  } catch (error) {
    failures.push(id);
    console.log(`FAIL ${id} ${error.message}`);
  }
}

function makeRuntime(store) {
  return new WalletRuntime({
    approval: { authorize: async () => 'authorized' },
    store,
    keys: createLocalKeyProvider({ identityPriv: IDENTITY_PRIV }),
    network: 'mainnet',
    chain: {
      requiresFundingEvidence: true,
      async getSpvOptions() { throw new Error('explicit SPV options are required'); },
      async getInputBeef() { return null; },
      rememberAtomicBeef() {},
    },
    headerStore: new MemoryHeaderStore(),
  });
}

const noProof = { async getRawTx() { return null; }, async getMerklePath() { return null; } };

// Address table from the runtime's own deterministic derivation. Address
// identity itself is independently checked by the retained W17 oracle; here it
// only lets a synthetic source answer per (role, index).
function addressTable(runtime, receive = 32, change = 8) {
  const table = new Map();
  for (let i = 0; i < receive; ++i) table.set(runtime._deriveIndexedAddress('receive', i).address, { role: 'receive', index: i });
  for (let i = 0; i < change; ++i) table.set(runtime._deriveIndexedAddress('change', i).address, { role: 'change', index: i });
  return table;
}

function syntheticIndexer(table, answer) {
  const attempts = new Map();
  const events = [];
  return {
    events,
    async getUtxosByScriptHash(address) {
      const id = table.get(address);
      assert.ok(id, `unexpected lookup address ${address}`);
      const key = `${id.role}:${id.index}`;
      const attempt = attempts.get(key) ?? 0;
      attempts.set(key, attempt + 1);
      events.push({ kind: 'lookup', ...id, attempt });
      return answer(id, attempt, events);
    },
    async getSpends(outpoints) {
      return outpoints.map((o) => ({ txidHex: o.txidHex, vout: o.vout, spent: false }));
    },
  };
}

const rowsFor = (funded) => (id) => (funded.has(`${id.role}:${id.index}`)
  ? [{ txidHex: 'aa'.repeat(32), vout: id.index }] : []);

// ============ S1: the wallet depends on the actual bridge decision ==========
async function realGapRun(name, extra = {}) {
  const runtime = makeRuntime(new FileCasStore(path.join(dir, `${name}.cas.json`)));
  const table = addressTable(runtime);
  const indexer = syntheticIndexer(table, rowsFor(new Set(['receive:0', 'receive:2', 'receive:5'])));
  const result = await runtime.recoverFromChain({
    chainIndexer: indexer, proofSource: noProof, gapLimit: 3, ...extra,
  });
  return { runtime, indexer, result };
}

await check('gap-real-bridge-recovers-sparse', async () => {
  const { runtime } = await realGapRun('real');
  const reg = await runtime.getDerivationRegistry();
  assert.deepEqual(reg.receiveEntries.map((e) => e.index), [0, 2, 5]);
  assert.equal(reg.nextReceiveIndex, 6);
});

await check('gap-altered-bridge-changes-adopted-entries', async () => {
  const altered = (request) => {
    const r = wallet.receiveGap(request);
    if (r.status !== 'ok' || r.decision !== 'recovered') return r;
    return { ...r, state: wallet.receiptStateBytes({
      nextIndex: 6n,
      entries: [0n, 1n, 2n].map((index) => ({ index, active: true, seen: [] })),
    }) };
  };
  const { runtime } = await realGapRun('altered', { gapDecision: altered });
  const reg = await runtime.getDerivationRegistry();
  assert.deepEqual(reg.receiveEntries.map((e) => e.index), [0, 1, 2],
    'the wallet adopts exactly what the bridge decision returned');
});

await check('gap-disabled-bridge-refuses', async () => {
  const runtime = makeRuntime(new FileCasStore(path.join(dir, 'disabled.cas.json')));
  const table = addressTable(runtime);
  const indexer = syntheticIndexer(table, rowsFor(new Set(['receive:0'])));
  await assert.rejects(runtime.recoverFromChain({
    chainIndexer: indexer, proofSource: noProof, gapLimit: 3,
    gapDecision: () => { throw new Error('bridge disabled'); },
  }), /bridge disabled/);
  const reg = await runtime.getDerivationRegistry();
  assert.deepEqual(reg.receiveEntries, []);
  assert.equal(reg.nextReceiveIndex, 0);
});

await check('gap-malformed-bridge-refuses', async () => {
  const runtime = makeRuntime(new FileCasStore(path.join(dir, 'malformed.cas.json')));
  const table = addressTable(runtime);
  const indexer = syntheticIndexer(table, rowsFor(new Set([])));
  await assert.rejects(runtime.recoverFromChain({
    chainIndexer: indexer, proofSource: noProof, gapLimit: 3,
    gapDecision: () => ({ status: 'ok', decision: 'recovered', state: Uint8Array.of(1, 2, 3) }),
  }));
  const reg = await runtime.getDerivationRegistry();
  assert.deepEqual(reg.receiveEntries, []);
});

await check('gap-lying-incomplete-is-bounded', async () => {
  const runtime = makeRuntime(new FileCasStore(path.join(dir, 'lying.cas.json')));
  const table = addressTable(runtime);
  const indexer = syntheticIndexer(table, rowsFor(new Set([])));
  const stuck = wallet.gapProgressBytes({ done: false, cursor: 0n, misses: 0, gapLimit: 3, hits: [] });
  await assert.rejects(runtime.recoverFromChain({
    chainIndexer: indexer, proofSource: noProof, gapLimit: 3,
    maxGapScanRetries: 2,
    gapDecision: (request) => ({ status: 'ok', decision: 'incomplete',
      progress: request.progress.length ? request.progress : stuck }),
  }), /no progress/);
  const reg = await runtime.getDerivationRegistry();
  assert.deepEqual(reg.receiveEntries, []);
});

// ============ S2: a failed lookup is never a confirmed empty ==============
if (!BRIDGE_ONLY) {
await check('gap-lookup-error-retried-not-empty', async () => {
  const runtime = makeRuntime(new FileCasStore(path.join(dir, 'transport.cas.json')));
  const table = addressTable(runtime);
  const errors = [];
  const indexer = syntheticIndexer(table, (id, attempt) => {
    if (id.role === 'receive' && id.index === 0 && attempt < 2) throw new Error('indexer offline');
    return rowsFor(new Set(['receive:0', 'receive:2', 'receive:5']))(id);
  });
  await runtime.recoverFromChain({
    chainIndexer: indexer, proofSource: noProof, gapLimit: 3,
    onError: (e) => errors.push(e),
  });
  const reg = await runtime.getDerivationRegistry();
  assert.deepEqual(reg.receiveEntries.map((e) => e.index), [0, 2, 5]);
  const receive0 = indexer.events.filter((e) => e.role === 'receive' && e.index === 0);
  assert.equal(receive0.length, 3, 'index 0 was retried twice after the failures');
  assert.equal(errors.filter((e) => String(e.error).startsWith('scan-unavailable')).length, 2);
});

await check('gap-permanent-lookup-error-bounded', async () => {
  const runtime = makeRuntime(new FileCasStore(path.join(dir, 'offline.cas.json')));
  const table = addressTable(runtime);
  const indexer = syntheticIndexer(table, () => { throw new Error('indexer offline'); });
  await assert.rejects(runtime.recoverFromChain({
    chainIndexer: indexer, proofSource: noProof, gapLimit: 3, maxGapScanRetries: 2,
  }), /no progress/);
  assert.equal(indexer.events.length, 3, 'initial attempt plus two bounded retries at index 0');
  const reg = await runtime.getDerivationRegistry();
  assert.deepEqual(reg.receiveEntries, []);
});

// ============ S3: endless activity and spent-only rows are capped =========
await check('gap-endless-activity-capped', async () => {
  const runtime = makeRuntime(new FileCasStore(path.join(dir, 'endless.cas.json')));
  const table = addressTable(runtime);
  const indexer = syntheticIndexer(table, () => [{ txidHex: 'bb'.repeat(32), vout: 0 }]);
  await assert.rejects(runtime.recoverFromChain({
    chainIndexer: indexer, proofSource: noProof, gapLimit: 3, maxGapScanAddresses: 20,
  }), /exceeded 20 addresses/);
  assert.equal(indexer.events.length, 20);
  const reg = await runtime.getDerivationRegistry();
  assert.deepEqual(reg.receiveEntries, []);
});

await check('gap-spent-only-rows-are-activity-not-credit', async () => {
  const runtime = makeRuntime(new FileCasStore(path.join(dir, 'spent.cas.json')));
  const table = addressTable(runtime);
  const indexer = syntheticIndexer(table, () => [{ txidHex: 'cc'.repeat(32), vout: 0 }]);
  indexer.getSpends = async (outpoints) => outpoints.map((o) => ({ ...o, spent: true }));
  await assert.rejects(runtime.recoverFromChain({
    chainIndexer: indexer, proofSource: noProof, gapLimit: 3, maxGapScanAddresses: 10,
  }), /exceeded 10 addresses/);
  const reg = await runtime.getDerivationRegistry();
  assert.deepEqual(reg.receiveEntries, [], 'spent-only rows never credit');
});

// ============ S4: a failing store cannot look successful ==================
await check('gap-failing-store-does-not-publish', async () => {
  const inner = new FileCasStore(path.join(dir, 'store.cas.json'));
  let commits = 0;
  const failing = new Proxy(inner, {
    get(target, prop) {
      if (prop === 'commitCas') {
        return (...a) => {
          commits += 1;
          if (commits === 1) throw new Error('injected store failure');
          return target.commitCas(...a);
        };
      }
      const value = target[prop];
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  const runtime = makeRuntime(failing);
  const table = addressTable(runtime);
  const indexer = syntheticIndexer(table, rowsFor(new Set(['receive:0'])));
  await assert.rejects(runtime.recoverFromChain({
    chainIndexer: indexer, proofSource: noProof, gapLimit: 3,
  }), /injected store failure/);
  const afterFailure = await makeRuntime(inner).getDerivationRegistry();
  assert.deepEqual(afterFailure.receiveEntries, []);
  assert.equal(afterFailure.nextReceiveIndex, 0);

  // Retry on the healthy store credits the recovered identity exactly once.
  const retry = await runtime.recoverFromChain({ chainIndexer: indexer, proofSource: noProof, gapLimit: 3 });
  assert.deepEqual(retry.recoveredOutputs, []);
  const afterRetry = await makeRuntime(inner).getDerivationRegistry();
  assert.deepEqual(afterRetry.receiveEntries.map((e) => e.index), [0]);
});

// ============ S5: an exhausted source cannot publish a prefix ============
await check('gap-source-exhausted-at-8-does-not-publish', async () => {
  const runtime = makeRuntime(new FileCasStore(path.join(dir, 'exhausted.cas.json')));
  const table = addressTable(runtime);
  const funded = new Set(['receive:0', 'receive:2', 'receive:5']);
  const indexer = syntheticIndexer(table, (id) => {
    if (id.role === 'receive' && id.index >= 8) throw new Error('source exhausted');
    return rowsFor(funded)(id);
  });
  await assert.rejects(runtime.recoverFromChain({
    chainIndexer: indexer, proofSource: noProof, gapLimit: 3, maxGapScanRetries: 2,
  }), /no progress/);
  const reg = await runtime.getDerivationRegistry();
  assert.deepEqual(reg.receiveEntries, [], 'the incomplete 8-address prefix is not published');
  const at8 = indexer.events.filter((e) => e.role === 'receive' && e.index === 8);
  assert.equal(at8.length, 3, 'index 8 was retried, never treated as the final empty');
});

// ============ S6: absent counter vs explicit 6, next allocation ==========
await check('gap-absent-vs-explicit-six', async () => {
  const funded = new Set(['receive:0', 'receive:2', 'receive:5']);
  const sparse = await realGapRun('compare-sparse');
  const sparseReg = await sparse.runtime.getDerivationRegistry();
  assert.deepEqual(sparseReg.receiveEntries.map((e) => e.index), [0, 2, 5]);

  const full = makeRuntime(new FileCasStore(path.join(dir, 'compare-full.cas.json')));
  const fullTable = addressTable(full);
  const fullIndexer = syntheticIndexer(fullTable, rowsFor(funded));
  await full.recoverFromChain({
    chainIndexer: fullIndexer, proofSource: noProof, gapLimit: 3,
    highestReceiveIndex: 6, highestChangeIndex: 0,
  });
  const fullReg = await full.getDerivationRegistry();
  assert.deepEqual(fullReg.receiveEntries.map((e) => e.index), [0, 1, 2, 3, 4, 5]);
  assert.equal(fullReg.nextReceiveIndex, 6);

  const allocated = await sparse.runtime.createReceiveAddress({});
  assert.equal(allocated.index, 6, 'next allocation after sparse recovery is 6');
});
}

fs.rmSync(dir, { recursive: true, force: true });
if (failures.length) {
  console.log(`W18_C_FAIL ${failures.join(',')}`);
  process.exit(1);
}
console.log('W18_C_WALLET_OK bridge-dependent bounded partial-never-published');
