import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { consumer as core } from '@bendbsv/core';
import * as wallet from '../index.mjs';
import * as browserWallet from '../browser.mjs';

const sha256d = (b) => Uint8Array.from(crypto.createHash('sha256').update(crypto.createHash('sha256').update(b).digest()).digest());
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const cs = (n) => n < 0xfd ? Uint8Array.from([n]) : n <= 0xffff ? Uint8Array.from([0xfd, n & 0xff, (n >> 8) & 0xff]) : (() => { const b = new Uint8Array(5); b[0] = 0xfe; new DataView(b.buffer).setUint32(1, n, true); return b; })();
const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; };
const u64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, n, true); return b; };
const cat = (...xs) => { const out = new Uint8Array(xs.reduce((a, x) => a + x.length, 0)); let o = 0; for (const x of xs) { out.set(x, o); o += x.length; } return out; };

function mineBlock(prevHash, merkleRoot, ts = 1700000000) {
  for (let nonce = 0; nonce < 1000000; nonce++) {
    const cand = cat(u32(1), prevHash, merkleRoot, u32(ts), u32(0x207fffff), u32(nonce));
    const h = sha256d(cand);
    if (h[31] < 0x7f) return { header: cand, hash: h };
  }
  throw new Error('failed to mine');
}

// 0. Browser-safe exports present
for (const fn of [
  'isExtendedFormatTransaction', 'encodeExtendedTransaction', 'decodeExtendedTransaction',
  'validateExtendedTransactionOffline', 'verifyExtendedTransactionAgainstBeef',
  'verifyUtxoTokenTransfer',
  'isOutpointBeef', 'encodeOutpointBeef', 'decodeOutpointBeef', 'verifyOutpointBeef',
  'encodeSubjectBeef', 'decodeSubjectBeef', 'verifySubjectBeef',
]) {
  assert.equal(typeof wallet[fn], 'function', `index.mjs exports ${fn}`);
  assert.equal(typeof browserWallet[fn], 'function', `browser.mjs exports ${fn}`);
}
console.log('PASS wallet-browser-exports-brc30-45-158-233');

// 1. Live BRC-30 EF + BRC-45 UTXO token transfer (PushDrop UTXO signed with BIP-143/FORKID)
const priv1 = new Uint8Array(32); priv1[31] = 21;
const priv2 = new Uint8Array(32); priv2[31] = 22;
const pub1 = core.publicKeyFromPrivate(priv1).publicKey;
const pub2 = core.publicKeyFromPrivate(priv2).publicKey;

const lock1 = wallet.encodePushDropLock(pub1, [Uint8Array.from([1, 2, 3]), Uint8Array.from([4, 5, 6])]);
const parentRaw = cat(u32(1), cs(1), new Uint8Array(32).fill(0x19), u32(0), cs(1), Uint8Array.from([0x51]), u32(0xffffffff),
  cs(1), u64(5000n), cs(lock1.length), lock1, u32(0));
const parentTxid = sha256d(parentRaw);
const blk100 = mineBlock(new Uint8Array(32), parentTxid, 1700000100);
const bump100 = cat(cs(100), Uint8Array.from([1, 1, 0, 2]), parentTxid);

const lock2 = wallet.encodePushDropLock(pub2, [Uint8Array.from([9, 8, 7])]);
const buildSpend = (sigScript, locktime = 0) => cat(u32(1), cs(1), parentTxid, u32(0), cs(sigScript.length), sigScript, u32(0xffffffff),
  cs(1), u64(4600n), cs(lock2.length), lock2, u32(locktime));
const { unlockingScript: unlockGood } = await wallet.signPushDropInput({
  rawTx: buildSpend(new Uint8Array(0)),
  inputIndex: 0,
  lockingScript: lock1,
  sourceSatoshis: 5000n,
  signDigest: (digest) => core.ecdsaSign(digest, priv1).signature,
});
const spendGood = buildSpend(unlockGood);
const spendGoodTxid = sha256d(spendGood);

const efBytes = wallet.encodeExtendedTransaction(spendGood, [{ satoshis: 5000n, lockingScript: lock1 }]);
assert.equal(wallet.isExtendedFormatTransaction(efBytes), true);
assert.equal(wallet.isExtendedFormatTransaction(spendGood), false);
const efDec = wallet.decodeExtendedTransaction(efBytes);
assert.ok(eq(efDec.txid, spendGoodTxid) && eq(efDec.rawTx, spendGood));

const off = wallet.validateExtendedTransactionOffline(efBytes);
assert.equal(off.inputTotal, 5000n);
assert.equal(off.outputTotal, 4600n);
assert.equal(off.fee, 400n);

// SPV BEEF cross-check (valid + inflated attack refusal)
const parentBeefV2 = cat(Uint8Array.from([2, 0, 0xbe, 0xef]), cs(1), bump100, cs(1), Uint8Array.from([1, 0]), parentRaw);
const spv100 = { baseHeight: 100n, anchor: { height: 100n, id: blk100.hash }, headers: [blk100.header] };
const efSpv = wallet.verifyExtendedTransactionAgainstBeef(efBytes, parentBeefV2, spv100);
assert.equal(efSpv.fee, 400n);
const efInflated = wallet.encodeExtendedTransaction(spendGood, [{ satoshis: 99999n, lockingScript: lock1 }]);
assert.throws(() => wallet.verifyExtendedTransactionAgainstBeef(efInflated, parentBeefV2, spv100), /invalid-receipt/);
console.log('PASS wallet-brc30-ef-live-spend-and-beef-crosscheck');

// 2. BRC-45 UTXO token transfer verification (valid + double-spend refusal)
const transferBeef = cat(Uint8Array.from([2, 0, 0xbe, 0xef]), cs(1), bump100, cs(2),
  Uint8Array.from([1, 0]), parentRaw, Uint8Array.from([0]), spendGood);
const trOk = wallet.verifyUtxoTokenTransfer({ tokenTxid: parentTxid, tokenVout: 0, beefBytes: transferBeef, ...spv100 });
assert.ok(eq(trOk.spendingTxid, spendGoodTxid) && trOk.spentSatoshis === 5000n && trOk.fee === 400n);

const { unlockingScript: unlockGood2 } = await wallet.signPushDropInput({
  rawTx: buildSpend(new Uint8Array(0), 1),
  inputIndex: 0,
  lockingScript: lock1,
  sourceSatoshis: 5000n,
  signDigest: (digest) => core.ecdsaSign(digest, priv1).signature,
});
const spend2 = buildSpend(unlockGood2, 1);
const dblBeef = cat(Uint8Array.from([2, 0, 0xbe, 0xef]), cs(1), bump100, cs(3),
  Uint8Array.from([1, 0]), parentRaw, Uint8Array.from([0]), spendGood, Uint8Array.from([0]), spend2);
assert.throws(() => wallet.verifyUtxoTokenTransfer({ tokenTxid: parentTxid, tokenVout: 0, beefBytes: dblBeef, ...spv100 }), /invalid-receipt/);
console.log('PASS wallet-brc45-utxo-token-transfer-and-double-spend');

// 3. BRC-158 Outpoint BEEF & BRC-233 Subject BEEF with non-ancestor side tx + 256 KiB scale
const bigPayload = new Uint8Array(262144);
for (let i = 0; i < bigPayload.length; i++) bigPayload[i] = (i * 19 + 3) & 0xff;
const bigSpk = cat(Uint8Array.from([0x00, 0x6a, 0x4e]), u32(bigPayload.length), bigPayload);
const sideRaw = cat(u32(1), cs(1), new Uint8Array(32).fill(0x55), u32(0), cs(1), Uint8Array.from([0x51]), u32(0xffffffff),
  cs(2), u64(500n), cs(3), Uint8Array.from([0x51, 0x6a, 0x00]), u64(1234n), cs(bigSpk.length), bigSpk, u32(0));
const sideTxid = sha256d(sideRaw);
const blk101 = mineBlock(blk100.hash, sideTxid, 1700000200);
const bump101 = cat(cs(101), Uint8Array.from([1, 1, 0, 2]), sideTxid);
const bagV2 = cat(Uint8Array.from([2, 0, 0xbe, 0xef]), cs(2), bump100, bump101, cs(2),
  Uint8Array.from([1, 0]), parentRaw, Uint8Array.from([1, 1]), sideRaw);
const spv101 = { baseHeight: 100n, anchor: { height: 100n, id: blk100.hash }, headers: [blk100.header, blk101.header] };

// BRC-158 Outpoint BEEF targeting 256 KiB sideRaw:1 with non-ancestor parentRaw retained + requiredTxids
const ob = wallet.encodeOutpointBeef(sideTxid, 1, bagV2);
assert.equal(wallet.isOutpointBeef(ob), true);
const obDec = wallet.decodeOutpointBeef(ob);
assert.equal(obDec.bodyVersion, 2);
assert.equal(obDec.vout, 1);
const obVer = wallet.verifyOutpointBeef(ob, { ...spv101, requiredTxids: [parentTxid] });
assert.equal(obVer.satoshis, 1234n);
assert.ok(eq(obVer.lockingScript, bigSpk));
assert.throws(() => wallet.verifyOutpointBeef(ob, { ...spv101, requiredTxids: [new Uint8Array(32).fill(0xee)] }), /missing-dependency/);

// BRC-233 Subject BEEF targeting 256 KiB sideRaw with non-ancestor parentRaw retained + strict V2-only
const sb = wallet.encodeSubjectBeef(sideTxid, bagV2);
assert.equal(wallet.isOutpointBeef(sb), false);
const sbDec = wallet.decodeSubjectBeef(sb);
assert.equal(sbDec.bodyVersion, 2);
const sbVer = wallet.verifySubjectBeef(sb, { ...spv101, requiredTxids: [parentTxid] });
assert.ok(eq(sbVer.txid, sideTxid) && eq(sbVer.rawTx, sideRaw));

// Negative: BRC-233 rejects V1 body; BRC-158 accepts V1 body
const beefV1 = cat(Uint8Array.from([1, 0, 0xbe, 0xef]), cs(1), bump100, cs(1), parentRaw, Uint8Array.from([1, 0]));
assert.throws(() => wallet.encodeSubjectBeef(parentTxid, beefV1), /unsupported/);
const obV1 = wallet.encodeOutpointBeef(parentTxid, 0, beefV1);
assert.equal(wallet.decodeOutpointBeef(obV1).bodyVersion, 1);

// Negative: Bend-bypass proof via injected core stub
assert.throws(() => wallet.verifySubjectBeef(sb, spv101, {
  core: { subjectBeefVerify: () => ({ status: 'invalid-receipt' }) },
}), /invalid-receipt/);
console.log(`PASS wallet-brc158-brc233-256k-non-ancestor ob=${ob.length} sb=${sb.length}`);
console.log('BRC30_45_158_233_WALLET_OK');
