#!/usr/bin/env node
// Sweep 12 R02 crash/reopen driver. Runs in a disposable child process over
// the durable FileCasStore left by test_receive_crash.mjs.
//
// Modes:
//   crash      internalize the pre-arranged late deposit, then stop at the
//              deterministic barrier before the receipt-adoption save.
//   retry      reopen and run deepScan with NO network hint. Durable credit
//              alone must resurrect the address.
//   duplicate  reopen and run deepScan with the same hint again. The credit is
//              idempotent and the already-active entry is not re-decided.
//   inspect    print the committed wallet/discovery state and exit.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import * as wallet from '@bendbsv/core/wallet';
import { WalletRuntime, WalletReconciler, FileCasStore, MemoryHeaderStore, createLocalKeyProvider, buildMinedAtomicBeef } from '../index.mjs';

const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const [fixturePath, mode = 'inspect'] = process.argv.slice(2);
if (!fixturePath) {
  console.error('usage: receive_crash_child.mjs <fixture.json> [crash|retry|duplicate|inspect]');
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

function dump(label) {
  const snap = store.load();
  const registry = snap.metadata?.registry;
  const entry = registry?.receiveEntries?.find((row) => row.index === fixture.entryIndex);
  const outputs = wallet.decodeWalletState(snap.stateBytes).outputs;
  const line = {
    label,
    version: snap.version,
    nextReceiveIndex: registry?.nextReceiveIndex ?? null,
    status: entry?.status ?? null,
    seen: entry?.seen ?? null,
    everFunded: entry?.everFunded ?? null,
    stateHex: toHex(snap.stateBytes),
    outputs: outputs.map(({ txid, vout, satoshis, status }) => ({
      txidHex: toHex(txid), vout, satoshis: String(satoshis), status,
    })),
  };
  console.log('CRASH_STATE ' + JSON.stringify(line));
  return line;
}

if (mode === 'inspect') {
  dump('inspect');
  process.exit(0);
}

if (mode === 'race-writer') {
  // A genuinely separate writer process: allocate a fresh address and credit
  // the pre-arranged deposit while the other writer holds stale scan evidence.
  const allocated = await runtime.createReceiveAddress({ label: 'raced-alloc' });
  const anchorHeight = BigInt(fixture.headers.at(-1).height);
  const canonicalHeaders = await headers.getCanonicalHeaders([anchorHeight]);
  const item = await runtime.internalizeDeposit({
    atomicBeef: buildMinedAtomicBeef({
      txid: fromHex(fixture.utxo.txidHex),
      rawTx: fromHex(fixture.rawTxHex),
      bumpBytes: fromHex(fixture.bumpHex),
    }),
    index: fixture.entryIndex,
    spvOptions: { mode: 'atomic', canonicalHeaders, flags: 25, scriptWork: 4096 },
  }, true);
  console.log(`RACE_WRITER_OK index=${allocated.index} txid=${item.txidHex} balance=${await runtime.getBalance()}`);
  process.exit(0);
}

const commits = [];
const commit = store.commitCas.bind(store);
store.commitCas = (...args) => {
  commits.push({ expected: args[0], registry: args[3]?.registry ? 'registry' : 'plain' });
  if (mode === 'crash' && commits.length === 1) {
    console.log('CRASH_BARRIER before-first-durable-write expectedVersion=' + args[0]);
    dump('at-barrier');
    process.exit(77);
  }
  return commit(...args);
};

const rec = new WalletReconciler({ runtime, headerStore: headers, peer });
try {
  const report = await rec.deepScan({ intervalMs: 0 });
  dump(mode);
  assert.deepEqual(report.errors, []);
  if (mode === 'retry') {
    assert.deepEqual(report.reactivated, [fixture.entryIndex],
      'durable credit must resurrect without a new network hint');
  }
  if (mode === 'duplicate') {
    assert.deepEqual(report.reactivated, [], 'an active entry is not re-decided');
  }
} finally {
  await rec.close();
}
console.log('CHILD_OK ' + mode);
