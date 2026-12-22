#!/usr/bin/env node
// Sweep 11 I04 restart reader. Runs in a NEW process: opens the durable CAS
// file left by the parent, asserts the persisted Bend prune decision, then
// runs one more Bend deep-scan decision over the same committed state.
import { WalletRuntime, WalletReconciler, FileCasStore, createLocalKeyProvider } from '../index.mjs';

const [storePath, identityHex] = process.argv.slice(2);
if (!storePath || !identityHex) {
  console.error('usage: receive_restart_child.mjs <store> <identity-priv-hex>');
  process.exit(2);
}
const store = new FileCasStore(storePath);
const runtime = new WalletRuntime({
  approval: { authorize: async () => 'authorized' },
  store,
  keys: createLocalKeyProvider({ identityPriv: Uint8Array.from(Buffer.from(identityHex, 'hex')) }),
  chain: {
    requiresFundingEvidence: true,
    async getSpvOptions() { throw new Error('this lane has no deposit to verify'); },
    async getInputBeef() { return null; },
    rememberAtomicBeef() {},
  },
});
const rows = await runtime.listReceiveAddresses();
if (rows.length !== 2 || rows.some((row) => row.status !== 'pruned')) {
  console.error('unexpected persisted rows', rows.map(({ index, status }) => `${index}:${status}`));
  process.exit(1);
}
const balance = await runtime.getBalanceBreakdown();
if (balance.confirmed !== 0n || balance.pending !== 0n) {
  console.error('unexpected persisted balance', balance);
  process.exit(1);
}
const rec = new WalletReconciler({
  runtime,
  headerStore: { onReorg: () => () => {} },
  peer: { chainIndexer: { async getUtxosByScriptHash() { return []; } }, proofSource: {} },
});
let deep;
try {
  deep = await rec.deepScan({ intervalMs: 0 });
} finally {
  await rec.close();
}
if (deep.reactivated.length) {
  console.error('deep scan resurrected unfunded entries', deep.reactivated);
  process.exit(1);
}
console.log(`RESTART_CHILD_OK pruned=${rows.length} balance=${balance.confirmed}`);
