/**
 * W5-06 (BRC-153): listActions(includeLabels) must carry exactly one
 * wallet-authored `reference <lowercase hex>` label per returned action,
 * derived from the action's stable stored reference. A selected action
 * without a supplied reference fails the whole listing; unselected
 * incomplete rows and label-disabled listings are unaffected.
 *
 * Part A seeds raw history records directly in a MemoryCasStore (the same
 * seeding route test_brc100_outputs.mjs already uses) -- including a
 * legacy record with no referenceHex at all. Part B builds a real deferred
 * action in a fresh FileCasStore under a mkdtemp directory, reopens it
 * with a new runtime instance, recovers the reference from the label, and
 * uses it to sign (separate wallet) or abort (separate wallet) that exact
 * action. No network: MemoryChainProvider is an in-memory fake and its
 * broadcast log is asserted empty throughout.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as walletCore from '@bendbsv/core/wallet';
import { handleBrc100 } from '../extension/brc100.mjs';
import {
  MemoryCasStore,
  MemoryChainProvider,
  WalletRuntime,
  createNodeDesktopWallet,
  deterministicEntropy,
} from '../index.mjs';

const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0));
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
};
const origin = 'https://app.example';

/* --- Part A: seeded history records (missing / forged / mixed) --- */
{
  const seeded = [
    {
      origin, id: '11'.repeat(32), satoshis: 100, isOutgoing: true,
      description: 'Seeded action 1', labels: ['pay', 'reference deadbeef', 'reference 0011'],
      version: 2, lockTime: 101, inputs: [], outputs: [], trackedIndices: [],
      createdAtMs: '1000', referenceHex: 'aabbcc',
    },
    {
      // Legacy record: no referenceHex was ever stored for this action.
      origin, id: '22'.repeat(32), satoshis: 200, isOutgoing: true,
      description: 'Seeded action 2', labels: ['pay'],
      version: 2, lockTime: 102, inputs: [], outputs: [], trackedIndices: [],
      createdAtMs: '2000',
    },
    {
      origin, id: '33'.repeat(32), satoshis: 300, isOutgoing: true,
      description: 'Seeded action 3', labels: ['miss'],
      version: 2, lockTime: 103, inputs: [], outputs: [], trackedIndices: [],
      createdAtMs: '3000', referenceHex: '00ff',
    },
  ];
  const store = new MemoryCasStore(walletCore.emptyWalletState(), { brc100ActionsV1: seeded });
  const list = (args) => new WalletRuntime({approval: { authorize: async () => 'authorized' },  store, keys: {}, chain: {} })
    .listActions({ origin, labels: [], ...args });

  // Forged/duplicate reference labels are replaced by exactly one
  // wallet-authored label built from the supplied reference bytes.
  const first = await list({ includeLabels: true, limit: 1 });
  assert.equal(first.totalActions, 3);
  assert.deepEqual(first.actions[0].labels, ['pay', 'reference aabbcc']);

  // A selected action without a supplied reference fails the whole listing.
  await assert.rejects(list({ includeLabels: true, limit: 10 }), { status: 'missing-reference' });
  await assert.rejects(list({ includeLabels: true, limit: 1, offset: 1 }), { status: 'missing-reference' });
  await assert.rejects(list({ includeLabels: true, labels: ['pay'] }), { status: 'missing-reference' });

  // Unselected incomplete rows do not error: page past the legacy record,
  // and filter to a complete record only.
  const last = await list({ includeLabels: true, limit: 1, offset: 2 });
  assert.deepEqual(last.actions[0].labels, ['miss', 'reference 00ff']);
  const onlyMiss = await list({ includeLabels: true, labels: ['miss'] });
  assert.equal(onlyMiss.totalActions, 1);
  assert.deepEqual(onlyMiss.actions[0].labels, ['miss', 'reference 00ff']);

  // Labels disabled: legacy listing is unchanged and exposes no labels.
  const legacy = await list({ includeLabels: false, limit: 10 });
  assert.equal(legacy.totalActions, 3);
  assert.ok(legacy.actions.every((action) => action.labels === undefined));
}

/* --- Part B: deferred action across restart, then sign / abort --- */
// Mined parent fixture and chain double copied from test/run_all.mjs.
const ALICE_FUND_PRIV = new Uint8Array(32); ALICE_FUND_PRIV[31] = 7;
const ALICE_ID_PRIV = new Uint8Array(32); ALICE_ID_PRIV[31] = 11;
const PARENT_TXID = fromHex('e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa');
const PARENT_RAW_TX = fromHex(
  '02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff020101' +
  'ffffffff0188130000000000001976a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac00000000',
);
const PARENT_SCRIPT = fromHex('76a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac');
const BUMP_BYTES = fromHex(
  'fde80301020002e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0100' +
  '249a6c5c967b9301d88bb7f67ef6749668571e71eb103c45ee069f46842b4b12',
);
const ANCHOR_ID = fromHex('3edfb5d9d90f49d109fb4e70b963c9a765238e2c45cc513f4135222e93d7e938');
const BLOCK_HEADER = fromHex(
  '010000000000000000000000000000000000000000000000000000000000000000000000' +
  '26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000',
);
const INPUT_BEEF = concat(fromHex('0200beef01'), BUMP_BYTES, new Uint8Array([0x01, 0x01, 0x00]), PARENT_RAW_TX);

function makeChain() {
  return new MemoryChainProvider({
    baseHeight: 1000n,
    anchor: { height: 1000n, id: ANCHOR_ID },
    headers: [BLOCK_HEADER],
    inputBeefs: new Map([[toHex(PARENT_TXID), INPUT_BEEF]]),
    parentRawTx: PARENT_RAW_TX,
    bumpBytes: BUMP_BYTES,
  });
}

function makeAliceInitState() {
  return {
    ...walletCore.emptyWalletState(),
    outputs: [{
      txid: PARENT_TXID, vout: 0, satoshis: 5000n, lockingScript: PARENT_SCRIPT,
      basket: 'default', tags: [], customInstructions: null, status: 'unspent', reservedBy: null,
    }],
  };
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-w506-'));
try {
  const chain = makeChain();
  const reopen = (name) => createNodeDesktopWallet({
    dataDir: tmpDir, walletFile: name + '.json',
    identityPriv: ALICE_ID_PRIV, fundingPriv: ALICE_FUND_PRIV,
    initialState: makeAliceInitState(), chain,
    allowedOrigins: [origin], entropy: deterministicEntropy('bc'.repeat(16)),
  }).runtime;
  // The extension converts BRC-100 createAction args into a runtime
  // createPayment call; the reference is fixed per wallet file.
  const createDeferred = (runtime, reference) => handleBrc100({
    method: 'createAction',
    args: {
      description: 'Buy apples', labels: ['shopping', 'fruit'], version: 2,
      outputs: [{ outputDescription: 'Three apples', lockingScript: toHex(PARENT_SCRIPT), satoshis: 1234 }],
      options: { signAndProcess: false },
    },
  }, origin, {
    getAuthorizedWallet: () => runtime,
    createPayment: (wallet, site, payment) => wallet.createPayment({
      ...payment, origin: site, reference, reviewPayment: () => true,
    }),
  });
  const recoverReference = (labels) => {
    const found = labels.filter((label) => label.startsWith('reference '));
    assert.equal(found.length, 1, JSON.stringify(labels));
    const hex = found[0].slice('reference '.length);
    assert.match(hex, /^(?:[0-9a-f]{2})+$/);
    return Buffer.from(hex, 'hex').toString('utf8');
  };

  // Sign path: create deferred, reopen, recover, sign that exact action.
  {
    const reference = 'w506-sign-reference';
    const expectedHex = Buffer.from(reference, 'utf8').toString('hex');
    const created = await createDeferred(reopen('signer'), reference);
    assert.equal(created.reference, reference);

    const reopened = reopen('signer');
    const pending = await reopened.listActions({ origin, labels: [], includeLabels: true });
    assert.equal(pending.totalActions, 1);
    assert.equal(pending.actions[0].status, 'unsigned');
    assert.deepEqual(pending.actions[0].labels, ['shopping', 'fruit', `reference ${expectedHex}`]);
    assert.equal(recoverReference(pending.actions[0].labels), reference);
    assert.equal(chain.broadcasts.size, 0);

    const signed = await reopen('signer').signPreparedSend({
      reference: recoverReference(pending.actions[0].labels), origin, reviewPayment: () => true,
    });
    assert.match(signed.txidHex, /^[0-9a-f]{64}$/);
    assert.equal(chain.broadcasts.size, 0);

    // The same reference label survives the unsigned -> signed transition.
    const history = await reopen('signer').listActions({ origin, labels: [], includeLabels: true });
    assert.equal(history.totalActions, 1);
    assert.notEqual(history.actions[0].status, 'unsigned');
    assert.deepEqual(history.actions[0].labels, ['shopping', 'fruit', `reference ${expectedHex}`]);
    assert.equal(
      history.actions[0].txid,
      Buffer.from(signed.txidHex, 'hex').reverse().toString('hex'),
    );
  }

  // Abort path (separate wallet): recover the reference, abort that action.
  {
    const reference = 'w506-abort-reference';
    const expectedHex = Buffer.from(reference, 'utf8').toString('hex');
    const created = await createDeferred(reopen('aborter'), reference);
    assert.equal(created.reference, reference);

    const pending = await reopen('aborter').listActions({ origin, labels: [], includeLabels: true });
    assert.equal(pending.totalActions, 1);
    assert.deepEqual(pending.actions[0].labels, ['shopping', 'fruit', `reference ${expectedHex}`]);

    await reopen('aborter').abortPreparedSend({
      reference: recoverReference(pending.actions[0].labels), origin,
    });
    const after = await reopen('aborter').listActions({ origin, labels: [], includeLabels: true });
    assert.equal(after.totalActions, 0);
    assert.equal(chain.broadcasts.size, 0);
  }
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

console.log('BRC153_REFERENCE_HISTORY_OK seeded=ok deferred_sign=ok deferred_abort=ok restart=ok no_broadcast=ok');
