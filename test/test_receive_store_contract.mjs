#!/usr/bin/env node
// Sweep 12 R03/R05 store contract: copy isolation against a by-reference
// adapter, failed adoption save, and restart. The wallet must never alias a
// caller-visible registry value into durable state.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  WalletRuntime, WalletReconciler, FileCasStore, createLocalKeyProvider,
} from '../index.mjs';

const IDENTITY_PRIV = Uint8Array.from(Buffer.from('00'.repeat(31) + '65', 'hex'));
const headerStub = { onReorg: () => () => {} };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// A deliberately by-reference adapter: repeated loads return the same object
// until a commit replaces it. The runtime must copy-isolate itself from this.
class AliasingStore {
  constructor(file) { this.file = file; this.cached = null; }
  load() { if (!this.cached) this.cached = this.file.load(); return this.cached; }
  commitCas(...args) { const version = this.file.commitCas(...args); this.cached = null; return version; }
  markDelivered(id) { return this.file.markDelivered(id); }
}

function makeRuntime(store) {
  return new WalletRuntime({
    approval: { authorize: async () => 'authorized' },
    store,
    keys: createLocalKeyProvider({ identityPriv: IDENTITY_PRIV }),
    chain: {
      requiresFundingEvidence: true,
      async getSpvOptions() { throw new Error('no deposit in this lane'); },
      async getInputBeef() { return null; },
      rememberAtomicBeef() {},
    },
  });
}
const peer = () => ({ chainIndexer: { async getUtxosByScriptHash() { return []; } }, proofSource: {} });
const check = (id, condition, detail = '') => {
  const line = `${condition ? 'PASS' : 'FAIL'} ${id}${detail ? ' ' + detail : ''}`;
  console.log(line);
  if (!condition) throw new Error(line);
};

const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-receive-store-'));
try {
  const storePath = path.join(directory, 'wallet.cas.json');
  const durable = new FileCasStore(storePath);
  const aliasing = new AliasingStore(durable);
  const runtime = makeRuntime(aliasing);
  const rec = new WalletReconciler({ runtime, headerStore: headerStub, peer: peer() });
  try {
    await runtime.createReceiveAddress({ expiresAt: 1 });
    await runtime.createReceiveAddress({ expiresAt: 1 });

    // Values handed to the caller are copies: mutating them cannot reach the
    // durable document.
    const rows = await runtime.listReceiveAddresses();
    rows[0].status = 'active';
    rows[0].seen.push('ff'.repeat(32) + '.0');
    const registry = await runtime.getDerivationRegistry();
    registry.receiveEntries[1].status = 'pruned';
    registry.nextReceiveIndex = 99;
    const afterMutation = durable.load();
    check('store-read-is-copy-isolated',
      same(afterMutation.metadata.registry.receiveEntries.map((row) => row.status), ['active', 'active']) &&
      same(afterMutation.metadata.registry.receiveEntries.map((row) => row.seen), [[], []]) &&
      afterMutation.metadata.registry.nextReceiveIndex === 2);

    // A failed adoption save changes nothing: status, counter, deep range and
    // version all stay at the committed pre-operation values.
    const commit = aliasing.commitCas.bind(aliasing);
    let registryCommits = 0;
    aliasing.commitCas = (...args) => {
      if (args[3]?.registry && ++registryCommits === 1) throw new Error('injected final save failure');
      return commit(...args);
    };
    const before = durable.load();
    await assert.rejects(() => rec.prune(), /injected final save failure/);
    const failed = durable.load();
    check('store-failed-save-version-unchanged', failed.version === before.version);
    check('store-failed-save-status-unchanged',
      same(failed.metadata.registry.receiveEntries.map((row) => row.status), ['active', 'active']));
    check('store-failed-save-counter-unchanged',
      failed.metadata.registry.nextReceiveIndex === before.metadata.registry.nextReceiveIndex);
    check('store-failed-save-deep-range-unchanged',
      same((await rec.deepScanRange()).map((row) => row.index), []));

    const retried = await rec.prune();
    check('store-retry-prunes', same(retried.pruned, [0, 1]), JSON.stringify(retried.pruned));
    check('store-retry-statuses',
      same((await runtime.listReceiveAddresses()).map((row) => row.status), ['pruned', 'pruned']));
  } finally {
    await rec.close();
  }

  // Restart from the same durable file: the committed decision survives and
  // the counter/status are exactly what was saved.
  const reopened = new FileCasStore(storePath);
  const runtime2 = makeRuntime(reopened);
  const rows = await runtime2.listReceiveAddresses();
  check('store-restart-statuses', same(rows.map((row) => row.status), ['pruned', 'pruned']));
  check('store-restart-counter', reopened.load().metadata.registry.nextReceiveIndex === 2);
  const rec2 = new WalletReconciler({ runtime: runtime2, headerStore: headerStub, peer: peer() });
  try {
    check('store-restart-deep-range', same((await rec2.deepScanRange()).map((row) => row.index), [0, 1]));
    const mutated = await runtime2.listReceiveAddresses();
    mutated[0].status = 'active';
    check('store-restart-read-is-copy-isolated',
      reopened.load().metadata.registry.receiveEntries[0].status === 'pruned');
  } finally {
    await rec2.close();
  }
  console.log('RECEIVE_STORE_CONTRACT_OK');
} finally {
  fs.rmSync(directory, { recursive: true, force: true });
}
