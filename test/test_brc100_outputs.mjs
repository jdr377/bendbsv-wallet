import assert from 'node:assert/strict';
import * as wallet from '@bendbsv/core/wallet';
import { MemoryCasStore, WalletRuntime } from '../browser.mjs';
import { handleBrc100 } from '../extension/brc100.mjs';

const bytes = (value) => new TextEncoder().encode(value);
const txid = Uint8Array.from({ length: 32 }, (_, index) => index);
const state = wallet.emptyWalletState();
const output = {
  txid, vout: 2, satoshis: 500n, lockingScript: Uint8Array.of(0x51),
  basket: bytes('mybasket'), tags: [bytes('receipt')], status: 'unspent',
};
state.outputs.push(output, { ...output, vout: 3, status: 'spent' });
const runtime = new WalletRuntime({
  store: new MemoryCasStore(wallet.encodeWalletState(state)),
  keys: {},
  chain: {},
});
const origin = 'https://wallet.example';
const context = {
  version: 'BendBSV 0.1.0',
  getAuthorizedWallet: (site) => site === origin ? runtime : null,
  requestConnection: () => {},
};
const result = await handleBrc100({
  method: 'listOutputs',
  args: { basket: 'mybasket', tags: ['receipt'], tagQueryMode: 'all', includeTags: true },
}, origin, context);
assert.deepEqual(result, {
  totalOutputs: 1,
  outputs: [{
    outpoint: '1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100.2',
    satoshis: 500,
    spendable: true,
    tags: ['receipt'],
  }],
});
assert.deepEqual(await handleBrc100({
  method: 'listOutputs', args: { basket: 'mybasket', offset: 1 },
}, origin, context), { totalOutputs: 1, outputs: [] });
// Synthetic host data. No network or transaction submission.
const eleven = wallet.emptyWalletState();
for (let vout = 0; vout < 11; ++vout) eleven.outputs.push({ ...output, vout });
const identity = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const appWallet = new WalletRuntime({
  store: new MemoryCasStore(wallet.encodeWalletState(eleven)),
  keys: { identityPub: Uint8Array.from(Buffer.from(identity, 'hex')) },
  chain: {},
});
const app = { ...context, getAuthorizedWallet: site => site === origin ? appWallet : null };
const call = (method, args) => handleBrc100({ method, args }, origin, app);
assert.equal((await appWallet.listOutputs({ basket: 'mybasket' })).rows.length, 10);
const page = await call('listOutputs', { basket: 'mybasket' });
assert.equal(page.totalOutputs, 11);
assert.equal(page.outputs.length, 10);
const rest = await call('listOutputs', { basket: 'mybasket', offset: 10 });
assert.equal(rest.outputs.length, 1);
assert.ok(!page.outputs.some(row => row.outpoint === rest.outputs[0].outpoint));

const list = offset => call('listOutputs', { basket: 'mybasket', limit: 2, offset });
for (const offset of [-4294967297, 4294967296, 0.5]) {
  await assert.rejects(list(offset), { code: 6 });
}
if (wallet.encodeListOutputsQuery({ offset: -1 })[1] === 2) {
  for (const [offset, indices] of [[-1, [10, 9]], [-2, [9, 8]], [-11, [0]], [-12, []]]) {
    const result = await list(offset);
    assert.equal(result.totalOutputs, 11);
    assert.deepEqual(result.outputs.map(o => Number(o.outpoint.split('.')[1])), indices);
  }
} else {
  await assert.rejects(list(-1), { status: 'unsupported' });
}

// Mined parent from bendbsv/conformance/consumer-artifacts/wave2_js.mjs.
// Reopen the same store with a fresh runtime before requesting evidence.
const fromHex = hex => Uint8Array.from(Buffer.from(hex, 'hex'));
const parentTxid = fromHex('e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa');
const inputBeef = fromHex(
  '0200beef01fde80301020002e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0100' +
  '249a6c5c967b9301d88bb7f67ef6749668571e71eb103c45ee069f46842b4b120101000200000001000000000000' +
  '0000000000000000000000000000000000000000000000000000ffffffff020101ffffffff018813000000000000' +
  '1976a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac00000000'
);
const anchorId = fromHex('3edfb5d9d90f49d109fb4e70b963c9a765238e2c45cc513f4135222e93d7e938');
const header = fromHex(
  '010000000000000000000000000000000000000000000000000000000000000000000000' +
  '26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000'
);
const parentScript = fromHex('76a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac');

const mined = wallet.emptyWalletState();
mined.outputs.push({ ...output, txid: parentTxid, vout: 0, satoshis: 5000n, lockingScript: parentScript }, output);
const minedStore = new MemoryCasStore(mined);
const initial = await minedStore.load();
await minedStore.commitCas(initial.version, initial.stateBytes);
let fetches = 0;
const evidenceChain = {
  getInputBeef(id) {
    assert.equal(id, Buffer.from(parentTxid).toString('hex'));
    fetches++;
    return inputBeef;
  },
  getSpvOptions(mode) {
    return { mode, baseHeight: 1000n, anchor: { height: 1000n, id: anchorId }, headers: [header] };
  },
};
const queryEvidence = (chain = evidenceChain, options = {}, approval) => {
  const reopened = new WalletRuntime({ store: minedStore, keys: {}, chain, approval });
  return handleBrc100({ method: 'listOutputs', args: {
    basket: 'mybasket', include: 'entire transactions', limit: 1, ...options,
  } }, origin, { ...app, getAuthorizedWallet: () => reopened });
};
const evidencePage = await queryEvidence();
assert.equal(evidencePage.totalOutputs, 2);
assert.deepEqual(evidencePage.BEEF, Array.from(inputBeef));
assert.equal(evidencePage.outputs.length, 1);
assert.equal(evidencePage.outputs[0].lockingScript, undefined);
assert.equal((await queryEvidence(evidenceChain, { offset: 2 })).BEEF, undefined);
assert.equal((await queryEvidence(evidenceChain, { include: 'locking scripts' })).BEEF, undefined);
await assert.rejects(queryEvidence(evidenceChain, {}, { authorize: () => 'denied' }), { status: 'permission-denied' });
assert.equal(fetches, 1);
await assert.rejects(queryEvidence({ ...evidenceChain, getInputBeef: () => null }), { status: 'missing-dependency' });
await assert.rejects(queryEvidence({ ...evidenceChain, getInputBeef: () => Uint8Array.of(1, 2, 3) }), { status: 'invalid-receipt' });
let approvals = 0;
await assert.rejects(queryEvidence(evidenceChain, {}, {
  authorize: () => ++approvals === 1 ? 'authorized' : 'denied',
}), { status: 'permission-denied' });
await assert.rejects(queryEvidence({ ...evidenceChain, async getInputBeef() {
  const snapshot = await minedStore.load();
  await minedStore.commitCas(snapshot.version, snapshot.stateBytes);
  return inputBeef;
} }), { status: 'invalid-transition' });

// BRC-42 application requests must never acquire a signing scalar.
assert.deepEqual(await call('getPublicKey', { identityKey: true }), { publicKey: identity });
for (const method of ['getPrivateKey', 'brc42DerivePrivate', 'brc43Derive', 'ecdsaSign', 'createSignature']) {
  await assert.rejects(call(method, { identityKey: true, wantPrivate: true }), { code: 2 });
}
await assert.rejects(call('getPublicKey', { identityKey: true, wantPrivate: true }), { code: 2 });

let calls = 0;
const payment = (description, outputDescription = 'merchant payment') => handleBrc100({
  method: 'createAction', args: {
    description, outputs: [{ satoshis: 1, outputDescription, lockingScript: '76a914' + '00'.repeat(20) + '88ac' }],
  },
}, origin, { ...app, createPayment: (_, site, draft) => {
  assert.equal(site, origin);
  assert.equal(draft.description, description);
  calls++;
} });
await payment('é'.repeat(5));
await payment('😀'.repeat(2000));
for (const invalid of ['é'.repeat(4), '😀'.repeat(2001), 'aaaa\ud800']) {
  await assert.rejects(payment(invalid), { code: 6 });
  await assert.rejects(payment('merchant payment', invalid), { code: 6 });
}
assert.equal(calls, 2);
console.log('BRC100_OUTPUTS_OK wire_order=ok tags=ok pagination=ok spent_excluded=ok');
