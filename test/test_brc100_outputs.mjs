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
console.log('BRC100_OUTPUTS_OK wire_order=ok tags=ok pagination=ok spent_excluded=ok');
