#!/usr/bin/env node
// Sweep 15 lane A crash/reopen driver for the single-save receive path.
// Runs in a disposable child process over a FileCasStore arranged by
// test_receive_single_save.mjs.
//
// Modes:
//   gate          deepest funded internalize, stop before the single commit,
//                 wait for the release file, then continue.
//   crash         same barrier, then exit 77 (process exit before publication).
//   deep          normal deepScan with the network hint.
//   deep-no-hint  deepScan with NO hint (durable evidence alone).
//   duplicate     deepScan with the same hint again.
//   reject-cas    commitCas throws CAS_CONFLICT once at the first commit.
//   reject-generic commitCas throws a generic error once at the first commit.
//   second-fail   two pruned entries; the second address scan throws.
//   alloc         createReceiveAddress (concurrent allocator).
//   credit-only   simulate the pre-0006 durable intermediate: internalize
//                 without the receipt adoption (credit+seen durable, pruned).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import * as wallet from '@bendbsv/core/wallet';
import {
  WalletRuntime, WalletReconciler, FileCasStore, MemoryHeaderStore,
  createLocalKeyProvider, buildMinedAtomicBeef,
} from '../index.mjs';

const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const [fixturePath, mode = 'deep'] = process.argv.slice(2);
if (!fixturePath) {
  console.error('usage: receive_single_save_child.mjs <fixture.json> [mode]');
  process.exit(2);
}
const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
const checkpoint = {
  height: BigInt(fixture.checkpoint.height),
  header: fromHex(fixture.checkpoint.headerHex),
  headerId: fromHex(fixture.checkpoint.headerIdHex),
  cumulativeWork: fromHex(fixture.checkpoint.cumulativeWorkHex),
};
const headers = new MemoryHeaderStore({ checkpoint });
const headerSync = {
  getTip() {
    const last = fixture.headers.at(-1);
    return last
      ? { height: BigInt(last.height), headerIdHex: last.headerIdHex, header: fromHex(last.headerHex) }
      : { height: checkpoint.height, headerIdHex: toHex(checkpoint.headerId), header: checkpoint.header };
  },
  getHeaders(fromHeight, count) {
    return fixture.headers
      .filter((row) => BigInt(row.height) >= BigInt(fromHeight))
      .slice(0, count)
      .map((row) => fromHex(row.headerHex));
  },
};
await headers.syncFrom(headerSync);

const store = new FileCasStore(fixture.storePath);
const runtime = new WalletRuntime({
  approval: { authorize: async () => 'authorized' },
  store,
  keys: createLocalKeyProvider({ identityPriv: fromHex(fixture.identityPrivHex) }),
  chain: {
    requiresFundingEvidence: true,
    async getSpvOptions() { throw new Error('this lane verifies through its own header store'); },
    async getInputBeef() { return null; },
    rememberAtomicBeef() {},
  },
});
const peer = {
  chainIndexer: {
    async getUtxosByScriptHash(address) {
      if (mode === 'deep-no-hint') return [];
      if (mode === 'second-fail' && address === fixture.secondAddress) {
        throw new Error('indexer offline for second address');
      }
      if (address !== fixture.address) return [];
      return [{ txidHex: fixture.utxo.txidHex, vout: fixture.utxo.vout }];
    },
  },
  proofSource: {
    async getMerklePath(txidHex) {
      return txidHex === fixture.utxo.txidHex ? { bumpBytes: fromHex(fixture.bumpHex) } : null;
    },
    async getRawTx(txidHex) {
      return txidHex === fixture.utxo.txidHex ? fromHex(fixture.rawTxHex) : null;
    },
  },
};

const atomicBeefFor = () => buildMinedAtomicBeef({
  txid: fromHex(fixture.utxo.txidHex),
  rawTx: fromHex(fixture.rawTxHex),
  bumpBytes: fromHex(fixture.bumpHex),
});

if (mode === 'alloc') {
  const allocated = await runtime.createReceiveAddress({ label: 'raced-alloc' });
  console.log(`ALLOC_OK index=${allocated.index} next=${(await runtime.listReceiveAddresses()).length}`);
  process.exit(0);
}

if (mode === 'credit-only') {
  const anchorHeight = BigInt(fixture.headers.at(-1).height);
  const canonicalHeaders = await headers.getCanonicalHeaders([anchorHeight]);
  const item = await runtime.internalizeDeposit({
    atomicBeef: atomicBeefFor(), index: fixture.entryIndex,
    spvOptions: { mode: 'atomic', canonicalHeaders, flags: 25, scriptWork: 4096 },
  }, true);
  console.log(`CREDIT_ONLY_OK txid=${item.txidHex}`);
  process.exit(0);
}

const barrier = mode === 'gate' || mode === 'crash';
if (process.env.W15_DISABLE_ADOPT === '1') {
  // Test-copy switch: force the pre-0006 two-write shape (credit without the
  // receipt adoption) to prove the single-save case detects it.
  const original = runtime.internalizeDeposit.bind(runtime);
  runtime.internalizeDeposit = (options, discovered) => {
    const { adoptReceipt, ...rest } = options;
    return original(rest, discovered);
  };
}
const commits = [];
const commit = store.commitCas.bind(store);
store.commitCas = async (...args) => {
  commits.push(args[0]);
  if (barrier && commits.length === 1) {
    console.log('SINGLE_BARRIER before-first-durable-write expectedVersion=' + args[0]
      + ' adopt=' + (process.env.W15_DISABLE_ADOPT === '1' ? 'disabled' : 'on'));
    fs.writeFileSync(fixture.barrierPath, String(args[0]));
    if (mode === 'crash') process.exit(77);
    const sleeper = new Int32Array(new SharedArrayBuffer(4));
    while (!fs.existsSync(fixture.releasePath)) Atomics.wait(sleeper, 0, 0, 25);
  }
  if ((mode === 'reject-cas' || mode === 'reject-generic') && commits.length === 1) {
    if (mode === 'reject-cas') {
      const error = new Error('injected CAS conflict');
      error.code = 'CAS_CONFLICT';
      throw error;
    }
    throw new Error('injected generic save failure');
  }
  const result = await commit(...args);
  if (mode === 'premature' && commits.length === 1) process.exit(0);
  return result;
};

const rec = new WalletReconciler({ runtime, headerStore: headers, peer });
try {
  const report = await rec.deepScan({ intervalMs: 0 });
  console.log('CHILD_REPORT ' + JSON.stringify({
    reactivated: report.reactivated,
    errors: report.errors.map((e) => ({ index: e.index, error: e.error })),
  }));
  if (mode === 'deep') {
    assert.deepEqual(report.reactivated, [fixture.entryIndex],
      'single-save path must resurrect the funded entry');
  }
  if (mode === 'gate') {
    assert.deepEqual(report.reactivated, fixture.expectResurrect === false ? [] : [fixture.entryIndex],
      'single-save path must resurrect the funded entry');
  }
  if (mode === 'deep-no-hint') {
    assert.deepEqual(report.reactivated, [fixture.entryIndex],
      'durable credit must resurrect without a new hint');
  }
  if (mode === 'duplicate') {
    assert.deepEqual(report.reactivated, [], 'an active entry is not re-decided');
  }
  if (mode === 'second-fail') {
    assert.deepEqual(report.reactivated, [fixture.entryIndex]);
    assert.equal(report.errors.length, 1);
    assert.equal(report.errors[0].index, 1);
  }
  if (mode === 'reject-cas' || mode === 'reject-generic') {
    assert.equal(report.errors.length, 1, 'the rejected save is reported exactly once');
    assert.deepEqual(report.reactivated, [], 'a rejected save adopts nothing');
  }
} finally {
  await rec.close();
}
console.log('CHILD_OK ' + mode);
