import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as core from '@bendbsv/core/consumer';
import * as walletCore from '@bendbsv/core/wallet';
import { createNodeDesktopWallet } from '../src/recipes/node_desktop.mjs';
import { deterministicEntropy } from '../src/adapters/entropy.mjs';

const seed = new Uint8Array(32);
for (let i = 0; i < 32; i++) seed[i] = (i * 19 + 5) & 0xff;
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-w2c-'));
try {
const { runtime } = createNodeDesktopWallet({
  dataDir: tmpDir,
  identityPriv: seed,
  chain: {},
  entropy: deterministicEntropy('42'.repeat(32)),
});

// 1. BRC-112: Float64 boundary & module balance baskets
const FITS = (1n << 64n) - 1025n;
const ROUNDS = (1n << 64n) - 1024n;
assert.equal(runtime.fitsFloat64Balance(FITS).fits, true);
assert.equal(runtime.fitsFloat64Balance(ROUNDS).fits, false);

const modRes = runtime.evaluateModuleBalance({
  basket: 'p color balance gold',
  modules: [{ moduleId: 'color', supportsBalance: true }],
  rows: [
    { basket: 'p color gold', satoshis: 1200n, spendable: true, tags: ['id:Asset-1'] },
    { basket: 'p color gold', satoshis: 800n, spendable: true, tags: ['id:Asset-2'] },
    { basket: 'p color gold', satoshis: 9999n, spendable: false, tags: ['id:Asset-3'] },
  ],
});
assert.equal(modRes.moduleId, 'color');
assert.equal(modRes.targetBasket, 'gold');
assert.equal(modRes.totalSatoshis, 2000n);
assert.throws(() => runtime.evaluateModuleBalance({
  basket: 'balance p color gold',
  modules: [{ moduleId: 'color', supportsBalance: true }],
  rows: [],
}));
assert.throws(() => runtime.evaluateModuleBalance({
  basket: 'p color balance default',
  modules: [{ moduleId: 'color', supportsBalance: true }],
  rows: [],
}));
assert.throws(() => runtime.evaluateModuleBalance({
  basket: 'p color balance gold',
  modules: [{ moduleId: 'color', supportsBalance: true }],
  rows: [{ basket: 'p color gold', satoshis: ROUNDS, spendable: true, tags: [] }],
  float64Boundary: true,
}));

// 2. BRC-114: Action time labels + BRC-111 module interop + upstream projection
const parsed = runtime.parseTimeQueryLabels({
  labels: ['action time from 1700000000000', 'action time to 1700000005000', 'p inv paid 9', 'receipt'],
  rules: [{ moduleId: 'inv', createAction: 'allow', queryAction: 'allow', payloadPrefix: 'paid', queryTransform: { kind: 'none' } }],
});
assert.equal(parsed.hasTime, true);
assert.equal(parsed.fromMs, 1700000000000n);
assert.equal(parsed.toMs, 1700000005000n);
assert.deepEqual(parsed.ordinaryLabels, ['receipt']);
assert.deepEqual(parsed.pLabels, ['p inv paid 9']);
assert.throws(() => runtime.parseTimeQueryLabels({ labels: ['action time from 100', 'action time to 100'], rules: [] }));
assert.throws(() => runtime.parseTimeQueryLabels({ labels: ['action time from 100', 'p unknown x'], rules: [] }));

const proj = core.brc114ProjectActionLabels({
  labels: ['receipt'], createdAtMs: 1700000002500n, hasTimeFilter: true, includeLabels: true,
});
assert.equal(proj.status, 'ok');
assert.deepEqual(proj.labels, ['receipt', 'action time 1700000002500']);
assert.equal(core.brc114ProjectActionLabels({
  labels: ['receipt'], createdAtMs: 1700000002500n, hasTimeFilter: true, includeLabels: false,
}).labels, null);

// 3. BRC-153: Reference label Base64 <-> raw <-> lowercase hex recovery + 145B ceiling
const encRef = runtime.encodeActionReferenceLabel('q80B', { encoding: 'base64' });
assert.equal(encRef.label, 'reference abcd01');
const decRef = runtime.decodeActionReferenceLabel(encRef.label);
assert.equal(decRef.base64, 'q80B');
assert.deepEqual(Array.from(decRef.rawBytes), [0xab, 0xcd, 0x01]);
const maxRef = runtime.encodeActionReferenceLabel(new Uint8Array(145).fill(0x5a), { encoding: 'raw' });
assert.equal(maxRef.label.length, 300);
assert.throws(() => runtime.encodeActionReferenceLabel(new Uint8Array(146).fill(0x5a), { encoding: 'raw' }));
assert.throws(() => runtime.decodeActionReferenceLabel('reference 0xabcd01'));
assert.throws(() => runtime.decodeActionReferenceLabel('reference ABCD01'));

// 4. BRC-155: R018 copy/read isolation + 200-address recovery scale via @bendbsv/core/wallet
const emptyRcv = walletCore.receiptStateBytes({ nextIndex: 0n, entries: [] });
const alloc0 = walletCore.receiveAllocate(emptyRcv);
assert.equal(alloc0.status, 'ok');
const liveBefore = alloc0.state;
const candDisc = walletCore.receiveDiscover({
  state: liveBefore, index: 0n, outpoint: new TextEncoder().encode('tx_live:0'), ingestion: 2,
});
// Failed persistence MUST keep live snapshot untouched (R018)
const afterFailedSave = walletCore.receiveAdopt({ candidate: candDisc.state, live: liveBefore, saved: false });
assert.equal(afterFailedSave.status, 'ok');
assert.deepEqual(Array.from(afterFailedSave.state), Array.from(liveBefore));
// 200-address recovery + prune scale
const rec200 = walletCore.receiveRecover({ state: emptyRcv, force: true, counter: 200n, count: 200 });
assert.equal(rec200.status, 'ok');
assert.equal(walletCore.decodeReceiptState(rec200.state).entries.length, 200);

// 5. BRC-164: Output identity tags, BRC-165 key extraction, and case-insensitive uniqueness
const stamped = runtime.stampOutputIdTag('inv-0099');
assert.deepEqual(stamped, { status: 'ok', tag: 'id:inv-0099', caseSafe: true });
const stampedMixed = runtime.stampOutputIdTag('Inv-0099');
assert.equal(stampedMixed.caseSafe, false);
assert.equal(runtime.extractOutputIdKey('ID:Inv-0099').key, 'Inv-0099');
assert.throws(() => runtime.extractOutputIdKey('id:   '));
assert.throws(() => runtime.stampOutputIdTag(' bad'));

const rows200 = Array.from({ length: 200 }, (_, i) => [`id:key-${String(i).padStart(4, '0')}`]);
assert.equal(runtime.checkOutputIdUniqueness(rows200).uniqueCount, 200);
assert.throws(() => runtime.checkOutputIdUniqueness([...rows200, ['ID:KEY-0000']]));

console.log('WALLET_BRC112_114_153_155_164_OK');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
