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
