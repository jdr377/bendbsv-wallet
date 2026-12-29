import assert from 'node:assert/strict';
import * as wallet from '@bendbsv/core/wallet';
import { MemoryCasStore, WalletRuntime } from '../browser.mjs';
import { handleBrc100, balanceSummaryNumber } from '../extension/brc100.mjs';

const bytes = (value) => new TextEncoder().encode(value);
const txid = Uint8Array.from({ length: 32 }, (_, index) => index);
const state = wallet.emptyWalletState();
const output = {
  txid, vout: 2, satoshis: 500n, lockingScript: Uint8Array.of(0x51),
  basket: bytes('mybasket'), tags: [bytes('receipt')], status: 'unspent',
};
state.outputs.push(output, { ...output, vout: 3, status: 'spent' });
const runtime = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
  store: new MemoryCasStore(wallet.encodeWalletState(state)),
  keys: {},
  chain: {},
});
const origin = 'https://wallet.example';
const context = {
  version: 'bendbsv-0.1.0',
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
const appWallet = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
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
const queryEvidence = (chain = evidenceChain, options = {}, approval = { authorize: async () => 'authorized' }) => {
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

// Synthetic persisted records independently distinguish selection, projection, and authorization.
const storedActions = Array.from({ length: 11 }, (_, index) => ({
  origin, id: Buffer.from([index, ...new Uint8Array(31)]).toString('hex'),
  satoshis: 100 + index, isOutgoing: index % 2 === 0, description: 'Test action ' + index,
  labels: index % 2 === 0 ? ['sale', 'fruit'] : ['fruit'],
  version: 2, lockTime: 500 + index, inputs: [], outputs: [], trackedIndices: [],
  referenceHex: index.toString(16).padStart(2, '0'),
}));
const historyStore = new MemoryCasStore(wallet.emptyWalletState(), { brc100ActionsV1: storedActions });
const actions = (args, approval = { authorize: async () => 'authorized' }) => handleBrc100({ method: 'listActions', args }, origin, {
  ...context, getAuthorizedWallet: () => new WalletRuntime({ store: historyStore, keys: {}, chain: {}, approval }),
});
const corrupt = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
  store: new MemoryCasStore(wallet.emptyWalletState(), {
    brc100ActionsV1: [{ ...storedActions[0], description: 'bad' }],
  }),
  keys: {}, chain: {},
});
await assert.rejects(corrupt.listActions({ origin, labels: [] }), { status: 'invalid-format' });
const first = await actions({ labels: [] });
assert.equal(first.totalActions, 11);
assert.equal(first.actions.length, 10);
assert.deepEqual(first.actions[1], {
  txid: '00'.repeat(31) + '01', satoshis: 101, description: 'Test action 1',
  isOutgoing: false, version: 2, lockTime: 501, status: 'unproven',
});
const last = await actions({ labels: [], offset: 10, includeLabels: true });
assert.equal(last.actions.length, 1);
assert.equal(last.actions[0].lockTime, 510);
assert.deepEqual(last.actions[0].labels, ['sale', 'fruit', 'reference 0a']);
assert.equal((await actions({ labels: ['sale', 'fruit'] })).totalActions, 11);
assert.equal((await actions({ labels: ['sale', 'fruit'], labelQueryMode: 'all' })).totalActions, 6);
assert.equal((await actions({ labels: ['missing'] })).totalActions, 0);
for (const args of [{}, { labels: [''] }, { labels: ['   '] }, { labels: ['a'.repeat(301)] },
  { labels: [], offset: -4294967297 }, { labels: [], offset: 4294967296 }, { labels: [], limit: 10001 }, { labels: [], includeInputs: 1 }]) {
  await assert.rejects(actions(args), { code: 6 });
}
// BRC-65 R003 (trim+lowercase) & R006 (negative offset count-back) through BRC-100 handleBrc100
assert.equal((await actions({ labels: ['  SALE  '] })).totalActions, 6);
const newestOne = await actions({ labels: [], limit: 2, offset: -1 });
assert.equal(newestOne.totalActions, 11);
assert.deepEqual(newestOne.actions.map(a => a.lockTime), [510, 509]);
await assert.rejects(actions({ labels: ['p reserved'] }), { code: 6 });
await assert.rejects(actions({ labels: ['p reserved payload'] }), { code: 1 });
const restricted = { authorize: req => req.labels.includes('sale') ? 'denied' : 'authorized' };
await assert.rejects(actions({ labels: ['fruit'], includeLabels: true }, restricted), { status: 'permission-denied' });
assert.equal((await actions({ labels: ['fruit'] }, restricted)).totalActions, 11);
let historyReads = 0;
await assert.rejects(actions({ labels: [], seekPermission: false }, { authorize(req) {
  assert.equal(req.seekPermission, false);
  assert.equal(req.action, 'listActions');
  historyReads++;
  return 'denied';
} }), { status: 'permission-denied' });
assert.equal(historyReads, 1);

// Larger than a single bridge packet, with the filtered page crossing a chunk boundary.
const longLabels = Array.from({ length: 24 }, (_, i) => ('label' + i).padEnd(295, 'x'));
const large = new MemoryCasStore(wallet.emptyWalletState(), {
  brc100ActionsV1: storedActions.map(row => ({ ...row, labels: row.labels.concat(longLabels) })),
});
const across = await new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: large, keys: {}, chain: {} }).listActions({
  origin, labels: ['sale'], offset: 2, limit: 2,
});
assert.equal(across.totalActions, 6);
assert.deepEqual(across.actions.map(a => a.lockTime), [504, 506]);

// BRC-42 application requests must never acquire a signing scalar.
assert.deepEqual(await call('getPublicKey', { identityKey: true }), { publicKey: identity });
for (const method of ['getPrivateKey', 'exportPrivateKey', 'internalizeWithPrivateKey', 'signInput', 'signMessage', 'brc42DerivePrivate', 'brc43Derive', 'ecdsaSign', 'createSignature']) {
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

// Only validation and branch selection are under test here. Funding verification
// belongs to the wallet runtime, after this synthetic application callback.
const withInput = fields => handleBrc100({
  method: 'createAction', args: {
    description: 'merchant payment', inputBEEF: [1], options: { signAndProcess: true },
    inputs: [{ outpoint: 'ab'.repeat(32) + '.0', inputDescription: 'caller input', ...fields }],
    outputs: [{ satoshis: 1, outputDescription: 'payment output', lockingScript: '76a914' + '00'.repeat(20) + '88ac' }],
  },
}, origin, { ...app, createPayment: (_, site, draft) => {
  assert.equal(site, origin);
  assert.equal(draft.defer, fields.unlockingScriptLength !== undefined);
  calls++;
} });
await assert.rejects(withInput({ unlockingScriptLength: 0 }), { code: 6 });
await assert.rejects(withInput({ unlockingScriptLength: 0, unlockingScript: '' }), { code: 6 });
await withInput({ unlockingScriptLength: 1 });
await withInput({ unlockingScriptLength: 1, unlockingScript: '51' });
await withInput({ unlockingScript: '51' });
assert.equal(calls, 5);

// BRC-100 basket, amount, version, and error boundary matrix (bsv-av1e.24)
const beforeSnap = await appWallet.store.load();
// 1. Application basket rules on listOutputs & internalizeAction
for (const bad of ['default', 'DEFAULT', 'admin', 'admin tools', 'p color asset', 'internal-vault', 'balance default', 'balance admin x']) {
  await assert.rejects(call('listOutputs', { basket: bad }), (err) => err.status === 'error' && err.code === 1 && err.description.length >= 20);
}
for (const bad of ['valid basket', 'my  savings', 'MySavings', 'my-savings', 'café-日本語', 'abcd', 'a'.repeat(301), 'a'.repeat(400), 'a'.repeat(401)]) {
  await assert.rejects(call('listOutputs', { basket: bad }), (err) => err.status === 'error' && err.code === 6 && err.description.length >= 20);
}
assert.deepEqual(await call('listOutputs', { basket: 'abcde' }), { totalOutputs: 0, outputs: [] });
assert.deepEqual(await call('listOutputs', { basket: 'a'.repeat(300) }), { totalOutputs: 0, outputs: [] });

let importCalls = 0;
const importWithBasket = (basket) => handleBrc100({
  method: 'internalizeAction',
  args: {
    tx: [1, 1, 1, 1],
    description: 'basket import boundary check',
    outputs: [{ outputIndex: 0, protocol: 'basket insertion', insertionRemittance: { basket } }],
  },
}, origin, { ...app, importAction: () => { importCalls++; return { accepted: true }; } });
for (const bad of ['default', 'change', 'admin tools', 'p color asset', 'internal-vault']) {
  await assert.rejects(importWithBasket(bad), (err) => err.status === 'error' && err.code === 1 && err.description.length >= 20);
}
for (const bad of ['valid basket', 'my  savings', 'abcd', 'a'.repeat(301), 'a'.repeat(400), 'a'.repeat(401)]) {
  await assert.rejects(importWithBasket(bad), (err) => err.status === 'error' && err.code === 6 && err.description.length >= 20);
}
assert.deepEqual(await importWithBasket('abcde'), { accepted: true });
assert.deepEqual(await importWithBasket('a'.repeat(300)), { accepted: true });
assert.equal(importCalls, 2);

// 2. SatoshiValue (1..2100000000000000) and transaction version (0..0xffffffff)
const createWith = (satoshis, version = 1) => handleBrc100({
  method: 'createAction',
  args: {
    description: 'amount and version boundary check',
    version,
    outputs: [{ satoshis, outputDescription: 'boundary payout', lockingScript: '76a914' + '00'.repeat(20) + '88ac' }],
  },
}, origin, { ...app, createPayment: () => ({ txid: '00'.repeat(32) }) });
await assert.rejects(createWith(0, 1), (err) => err.status === 'error' && err.code === 6 && err.description.length >= 20);
await assert.rejects(createWith(2100000000000001, 1), (err) => err.status === 'error' && err.code === 6 && err.description.length >= 20);
await assert.rejects(createWith(1, -1), (err) => err.status === 'error' && err.code === 6 && err.description.length >= 20);
await assert.rejects(createWith(1, 4294967296), (err) => err.status === 'error' && err.code === 6 && err.description.length >= 20);
assert.deepEqual(await createWith(1, 0), { txid: '00'.repeat(32) });
assert.deepEqual(await createWith(2100000000000000, 4294967295), { txid: '00'.repeat(32) });

// 3. VersionString base 7..30 + BRC-205 extended <=2048 bounds (leading zero, empty vendor, space, >30B base)
assert.deepEqual(await call('getVersion', {}), { version: 'bendbsv-0.1.0' });
for (const okVer of ['a-1.2.3', 'bendbsv-native-0.1.0', 'a'.repeat(24) + '-1.2.3', 'a-1.2.3; brc212=P; account-label=Pocket%20Account;']) {
  assert.deepEqual(await handleBrc100({ method: 'getVersion', args: {} }, origin, { ...app, version: okVer }), { version: okVer });
}
for (const badVer of ['a-1.2.', '-10.2.3', 'a-01.2.3', 'BendBSV 0.1.0', 'a'.repeat(25) + '-1.2.3']) {
  await assert.rejects(
    handleBrc100({ method: 'getVersion', args: {} }, origin, { ...app, version: badVer }),
    (err) => err.status === 'error' && err.code === 1 && err.description.length >= 20,
  );
}
const afterSnap = await appWallet.store.load();
assert.equal(afterSnap.version, beforeSnap.version);
assert.deepEqual(afterSnap.stateBytes, beforeSnap.stateBytes);

// BRC-112 balance queries & JS summary bounds (bsv-av1e.26)
const balState = wallet.emptyWalletState();
balState.outputs.push(
  { ...output, vout: 0, satoshis: 17n, basket: bytes('savings'), tags: [bytes('receipt')], status: 'unspent' },
  { ...output, vout: 1, satoshis: 99n, basket: bytes('savings'), tags: [bytes('receipt')], status: 'spent' },
);
const balRuntime = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
  store: new MemoryCasStore(wallet.encodeWalletState(balState)),
  keys: {},
  chain: {},
});
const balCtx = { ...context, getAuthorizedWallet: (site) => site === origin ? balRuntime : null };
assert.deepEqual(
  await handleBrc100({ method: 'listOutputs', args: { basket: 'balance savings' } }, origin, balCtx),
  { totalOutputs: 17, outputs: [] },
);
assert.deepEqual(
  await handleBrc100({ method: 'listOutputs', args: { basket: 'balance savings', include: 'entire transactions' } }, origin, balCtx),
  { totalOutputs: 17, outputs: [] },
);
assert.deepEqual(
  await handleBrc100({ method: 'listOutputs', args: { basket: 'balance savings', tags: ['receipt'], tagQueryMode: 'all' } }, origin, balCtx),
  { totalOutputs: 17, outputs: [] },
);
assert.deepEqual(
  await handleBrc100({ method: 'listOutputs', args: { basket: 'balance savings', tags: ['other'] } }, origin, balCtx),
  { totalOutputs: 0, outputs: [] },
);
await assert.rejects(
  handleBrc100({ method: 'listOutputs', args: { basket: 'balance p color asset' } }, origin, balCtx),
  { code: 1 },
);
await assert.rejects(
  handleBrc100({ method: 'listOutputs', args: { basket: 'p color balance asset' } }, origin, balCtx),
  { code: 1 },
);
// Large >32-bit exact balance & JS Number summary rounding ceiling (< 2^64)
const bigBalState = wallet.emptyWalletState();
bigBalState.outputs.push(
  { ...output, vout: 0, satoshis: 3000000000n, basket: bytes('savings'), status: 'unspent' },
  { ...output, vout: 1, satoshis: 2000000000n, basket: bytes('savings'), status: 'unspent' },
);
const bigBalRuntime = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
  store: new MemoryCasStore(wallet.encodeWalletState(bigBalState)),
  keys: {},
  chain: {},
});
assert.deepEqual(
  await handleBrc100(
    { method: 'listOutputs', args: { basket: 'balance savings' } },
    origin,
    { ...context, getAuthorizedWallet: (site) => site === origin ? bigBalRuntime : null },
  ),
  { totalOutputs: 5000000000, outputs: [] },
);
assert.equal(balanceSummaryNumber(0n), 0);
assert.equal(balanceSummaryNumber(17n), 17);
assert.equal(balanceSummaryNumber(2n ** 53n), 2 ** 53);
assert.equal(balanceSummaryNumber(2n ** 53n + 2n), 2 ** 53 + 2);
assert.equal(balanceSummaryNumber((1n << 64n) - 2048n), 2 ** 64 - 2048);
// Values >= 2^64 OR rounding to 2^64 in float64 (e.g. 2^64 - 1) MUST fail without wrapping.
for (const badBal of [-1n, (1n << 64n) - 1n, 1n << 64n, (1n << 65n)]) {
  assert.throws(() => balanceSummaryNumber(badBal), { code: 1 });
}

// BRC-65/111/112/114/153/164 history, labels, tags & restart persistence (bsv-av1e.19 / bsv-h1wa.8)
const idTagState = wallet.emptyWalletState();
idTagState.outputs.push(
  { ...output, vout: 0, satoshis: 500n, basket: bytes('savings'), tags: [bytes('id:AbC123'), bytes('Open')], status: 'unspent' },
  { ...output, vout: 1, satoshis: 700n, basket: bytes('savings'), tags: [bytes('id:other'), bytes('Closed')], status: 'unspent' },
  { ...output, vout: 2, satoshis: 999n, basket: bytes('savings'), tags: [bytes('id:abc123'), bytes('Open')], status: 'spent' },
);
const idTagStore = new MemoryCasStore(wallet.encodeWalletState(idTagState));
const reopenOutputs = (args) => handleBrc100(
  { method: 'listOutputs', args },
  origin,
  { ...context, getAuthorizedWallet: (site) => site === origin ? new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: idTagStore, keys: {}, chain: {} }) : null },
);
const idMatch = await reopenOutputs({ basket: 'savings', tags: ['ID:abc123'], tagQueryMode: 'all', includeTags: true });
assert.equal(idMatch.totalOutputs, 1);
assert.equal(idMatch.outputs.length, 1);
assert.equal(idMatch.outputs[0].satoshis, 500);
assert.deepEqual(idMatch.outputs[0].tags, ['id:AbC123', 'Open']);
assert.deepEqual(
  await reopenOutputs({ basket: 'savings', tags: ['open'], tagQueryMode: 'all' }),
  { totalOutputs: 0, outputs: [] },
);
assert.deepEqual(
  await reopenOutputs({ basket: 'balance savings', tags: ['id:abc123'], tagQueryMode: 'all' }),
  { totalOutputs: 500, outputs: [] },
);
assert.deepEqual(
  await reopenOutputs({ basket: 'balance savings' }),
  { totalOutputs: 1200, outputs: [] },
);
for (const badBalance of ['balance ', 'balance  savings']) {
  await assert.rejects(reopenOutputs({ basket: badBalance }), { code: 6 });
}
await assert.rejects(reopenOutputs({ basket: 'balance P mod x' }), { code: 1 });

// BRC-111/114/153 action time filtering, synthetic labels, forged-reference replacement & restart survival
const refHex = '0102030405060708090a0b0c0d0e0f101112';
const refB64 = Buffer.from(refHex, 'hex').toString('base64');
const timedActions = [
  { origin, id: '11'.repeat(32), satoshis: 100, isOutgoing: true, description: 'Timed action 1', labels: ['pay'], version: 2, lockTime: 101, inputs: [], outputs: [], trackedIndices: [], createdAtMs: '1000', referenceHex: refHex },
  { origin, id: '22'.repeat(32), satoshis: 200, isOutgoing: true, description: 'Timed action 2', labels: ['pay', 'reference deadbeef'], version: 2, lockTime: 102, inputs: [], outputs: [], trackedIndices: [], createdAtMs: '2000', referenceHex: refHex },
  { origin, id: '33'.repeat(32), satoshis: 300, isOutgoing: true, description: 'Timed action 3', labels: ['pay'], version: 2, lockTime: 103, inputs: [], outputs: [], trackedIndices: [], createdAtMs: '3000' },
  { origin, id: '44'.repeat(32), satoshis: 400, isOutgoing: true, description: 'Untimed action 4', labels: ['pay'], version: 2, lockTime: 104, inputs: [], outputs: [], trackedIndices: [] },
  { origin, id: '55'.repeat(32), satoshis: 500, isOutgoing: true, description: 'Near miss action 5', labels: ['action time foo'], version: 2, lockTime: 105, inputs: [], outputs: [], trackedIndices: [], createdAtMs: '1500', referenceHex: refHex },
];
const timedStore = new MemoryCasStore(wallet.emptyWalletState(), { brc100ActionsV1: timedActions });
const reopenActions = (args) => handleBrc100(
  { method: 'listActions', args },
  origin,
  { ...context, getAuthorizedWallet: (site) => site === origin ? new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: timedStore, keys: {}, chain: {} }) : null },
);
const ranged = await reopenActions({
  labels: ['action time from 1000', 'action time to 3000', 'pay'],
  labelQueryMode: 'all', limit: 1, offset: 1, includeLabels: true,
});
assert.equal(ranged.totalActions, 2);
assert.equal(ranged.actions.length, 1);
assert.equal(ranged.actions[0].lockTime, 102);
assert.deepEqual(ranged.actions[0].labels, ['pay', `reference ${refHex}`, 'action time 2000']);
const recoveredHex = ranged.actions[0].labels.find(l => l.startsWith('reference ')).slice('reference '.length);
assert.equal(Buffer.from(recoveredHex, 'hex').toString('base64'), refB64);

const rangedHidden = await reopenActions({
  labels: ['action time from 1000', 'action time to 3000', 'pay'],
  labelQueryMode: 'all', limit: 1, offset: 1, includeLabels: false,
});
assert.equal(rangedHidden.totalActions, 2);
assert.equal(rangedHidden.actions[0].labels, undefined);

const nearMiss = await reopenActions({ labels: ['action time foo'], includeLabels: true });
assert.equal(nearMiss.totalActions, 1);
assert.deepEqual(nearMiss.actions[0].labels, ['action time foo', `reference ${refHex}`]);

await assert.rejects(reopenActions({ labels: ['P custom'] }), { code: 6 });
await assert.rejects(reopenActions({ labels: ['P custom payload'] }), { code: 1 });
await assert.rejects(reopenActions({ labels: ['action time from 2000', 'action time to 2000'] }), { status: 'bad-argument' });
await assert.rejects(reopenActions({ labels: ['action time from 1000', 'action time from 1500'] }), { status: 'bad-argument' });
await assert.rejects(reopenActions({ labels: ['action time from abc'] }), { status: 'bad-argument' });

await assert.rejects(handleBrc100({
  method: 'createAction',
  args: {
    description: 'forged reference label reject',
    labels: ['reference deadbeef'],
    outputs: [{ satoshis: 1, outputDescription: 'payout', lockingScript: '76a914' + '00'.repeat(20) + '88ac' }],
  },
}, origin, { ...app, createPayment: () => ({ txid: '00'.repeat(32) }) }), { code: 6 });

await assert.rejects(handleBrc100({
  method: 'internalizeAction',
  args: {
    tx: [1, 1, 1, 1],
    description: 'forged reference label import reject',
    labels: ['reference deadbeef'],
    outputs: [{ outputIndex: 0, protocol: 'basket insertion', insertionRemittance: { basket: 'savings' } }],
  },
}, origin, { ...app, importAction: () => ({ accepted: true }) }), { code: 6 });

console.log('BRC100_OUTPUTS_OK history=ok labels=ok wire_order=ok tags=ok pagination=ok spent_excluded=ok boundaries=ok brc112=ok brc114=ok brc153=ok brc164=ok');
