// Wave-6 Track A01 (BRC-0116-R038): a missing approval provider must not
// invent user consent. Offline, synthetic keys/store only; no broadcast.
// Frozen expectations derived from 0116.md SS9.2 (R038, lines 1012-1025:
// permissions MUST never be implicitly granted, decisions user-driven)
// and the runtime contract that _requireApproval throws permission-denied
// for any decision other than 'authorized'.
import assert from 'node:assert/strict';
import {
  WalletRuntime, WalletError, MemoryCasStore, MemoryChainProvider,
  createLocalKeyProvider, createApprovalPolicy,
} from '../index.mjs';

const identityPriv = Uint8Array.from(Buffer.from('11'.repeat(32), 'hex'));
const keys = () => createLocalKeyProvider({ identityPriv });
const runtime = (approval) => new WalletRuntime({
  store: new MemoryCasStore(), keys: keys(), chain: new MemoryChainProvider(), approval,
});

let failures = 0;
async function check(id, fn) {
  try { await fn(); console.log(`PASS ${id}`); }
  catch (e) { failures += 1; console.log(`FAIL ${id} ${String(e.message || e).slice(0, 300)}`); }
}
const isPermissionDenied = (e) => e instanceof WalletError && e.status === 'permission-denied';

await check('a01-absent-provider-protected-op-denied', async () => {
  const rt = runtime(undefined);
  await assert.rejects(rt.createReceiveAddress(), isPermissionDenied);
});
await check('a01-absent-provider-gate-denied', async () => {
  const rt = runtime(undefined);
  await assert.rejects(rt._requireApproval({ origin: 'wallet://local', action: 'listOutputs' }), isPermissionDenied);
});
await check('a01-explicit-approval-permits', async () => {
  const rt = runtime({ authorize: async () => 'authorized' });
  const made = await rt.createReceiveAddress();
  assert.equal(made.index, 0);
  assert.equal(typeof made.address, 'string');
});
await check('a01-explicit-refusal-denied', async () => {
  const rt = runtime({ authorize: async () => 'denied' });
  await assert.rejects(rt.createReceiveAddress(), isPermissionDenied);
});
await check('a01-provider-error-denied-as-permission', async () => {
  const rt = runtime({ authorize: async () => { throw new Error('prompt backend down'); } });
  await assert.rejects(rt.createReceiveAddress(), isPermissionDenied);
});
await check('a01-no-seek-never-prompts', async () => {
  let prompted = false;
  const approval = createApprovalPolicy({
    allowedOrigins: [],
    onPrompt: async () => { prompted = true; return 'authorized'; },
  });
  const rt = runtime(approval);
  await assert.rejects(
    rt._requireApproval({ origin: 'https://evil.example', action: 'listOutputs', seekPermission: false }),
    isPermissionDenied);
  assert.equal(prompted, false);
});
await check('a01-public-operations-preserved-without-provider', async () => {
  const k = keys();
  const rt = new WalletRuntime({ store: new MemoryCasStore(), keys: k, chain: new MemoryChainProvider() });
  assert.deepEqual(Buffer.from(rt.getIdentityKey()).toString('hex'), Buffer.from(k.identityPub).toString('hex'));
  assert.deepEqual(Buffer.from(rt.getFundingKey()).toString('hex'), Buffer.from(k.fundingPub).toString('hex'));
});

console.log(failures === 0 ? 'RESULT ok' : `RESULT fail (${failures} failures)`);
process.exit(failures === 0 ? 0 : 1);
