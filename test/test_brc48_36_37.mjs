import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import * as core from '@bendbsv/core/consumer';
import {
  WalletRuntime,
  WalletError,
  MemoryCasStore,
  MemoryChainProvider,
  createLocalKeyProvider,
  createApprovalPolicy,
  deterministicEntropy,
  encodePushDropLock,
  decodePushDropLock,
  validatePushDropOutput,
  encodePushDropUnlock,
  decodePushDropUnlock,
  signPushDropInput,
  encodeBrc36Binary,
  decodeBrc36Binary,
  encodeBrc36Json,
  decodeBrc36Json,
  validateBrc36Structure,
  verifyBrc36Binary,
  verifyBrc36Json,
  encodeBrc37Json,
  decodeBrc37Json,
  verifyBrc37Json,
} from '../index.mjs';
import * as browserExports from '../browser.mjs';

function hex(b) { return Buffer.from(b).toString('hex'); }
function sha256(b) { return new Uint8Array(crypto.createHash('sha256').update(b).digest()); }
function hash256(b) { return sha256(sha256(b)); }
function u32le(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; }
function u64le(n) { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b; }
function compactSize(n) {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, (n >> 8) & 0xff);
  return Uint8Array.of(0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff);
}
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
function makeTx(inputs, outputs) {
  const parts = [u32le(1), compactSize(inputs.length)];
  for (const inp of inputs) {
    parts.push(inp.txid, u32le(inp.vout), compactSize(inp.scriptSig.length), inp.scriptSig, u32le(0xffffffff));
  }
  parts.push(compactSize(outputs.length));
  for (const out of outputs) {
    parts.push(u64le(out.satoshis), compactSize(out.script.length), out.script);
  }
  parts.push(u32le(0));
  return concat(...parts);
}
function mineSingleTxAtomicBeef(rawTx) {
  const txid = hash256(rawTx);
  let header = null;
  let headerHash = null;
  for (let nonce = 0; nonce < 1000000; nonce += 1) {
    const cand = concat(u32le(1), new Uint8Array(32), txid, u32le(1700000000), u32le(0x207fffff), u32le(nonce));
    const h = hash256(cand);
    if (h[31] < 0x7f) { header = cand; headerHash = h; break; }
  }
  assert.ok(header);
  const bump = concat(compactSize(100), Uint8Array.of(1, 1, 0, 2), txid);
  const beef = concat(Uint8Array.of(0x02, 0x00, 0xbe, 0xef), compactSize(1), bump, compactSize(1), Uint8Array.of(1, 0), rawTx);
  const atomic = concat(Uint8Array.of(0x01, 0x01, 0x01, 0x01), txid, beef);
  return { atomic, txid, header, headerHash };
}
function mineParentAndChildAtomicBeef(parentRaw, childRaw) {
  const parentTxid = hash256(parentRaw);
  const childTxid = hash256(childRaw);
  let header = null;
  let headerHash = null;
  for (let nonce = 0; nonce < 1000000; nonce += 1) {
    const cand = concat(u32le(1), new Uint8Array(32), parentTxid, u32le(1700000000), u32le(0x207fffff), u32le(nonce));
    const h = hash256(cand);
    if (h[31] < 0x7f) { header = cand; headerHash = h; break; }
  }
  assert.ok(header);
  const bump = concat(compactSize(100), Uint8Array.of(1, 1, 0, 2), parentTxid);
  const beef = concat(
    Uint8Array.of(0x02, 0x00, 0xbe, 0xef),
    compactSize(1), bump,
    compactSize(2),
    Uint8Array.of(1, 0), parentRaw,
    Uint8Array.of(0), childRaw,
  );
  const atomic = concat(Uint8Array.of(0x01, 0x01, 0x01, 0x01), childTxid, beef);
  return { atomic, parentTxid, childTxid, header, headerHash };
}

/* 1. Browser subpath exports */
for (const fn of [
  'encodePushDropLock', 'decodePushDropLock', 'validatePushDropOutput',
  'encodePushDropUnlock', 'decodePushDropUnlock', 'signPushDropInput',
  'encodeBrc36Binary', 'decodeBrc36Binary', 'encodeBrc36Json', 'decodeBrc36Json',
  'validateBrc36Structure', 'verifyBrc36Binary', 'verifyBrc36Json',
  'encodeBrc37Json', 'decodeBrc37Json', 'verifyBrc37Json',
]) {
  assert.equal(typeof browserExports[fn], 'function', `browser export missing ${fn}`);
}
console.log('PASS wallet-browser-exports-brc48-36-37');

/* 2. BRC-48 PushDrop live wallet key derivation + BIP-143/FORKID spend verified in Script */
{
  const priv = new Uint8Array(32); priv[31] = 0x2a;
  const wallet = new WalletRuntime({
    store: new MemoryCasStore(),
    keys: createLocalKeyProvider({ identityPriv: priv }),
    chain: new MemoryChainProvider(),
    entropy: deterministicEntropy('44'.repeat(32)),
    approval: createApprovalPolicy({ defaultDecision: 'allow' }),
  });

  // Derive live BRC-43 public key for PushDrop token ownership
  const protocolID = [2, 'pushdrop token'];
  const keyID = 'token-1';
  const pubRes = await wallet.getPublicKey({ protocolID, keyID, counterparty: 'self' });
  const pubRaw = pubRes instanceof Uint8Array ? pubRes : pubRes.publicKey;
  const pub = typeof pubRaw === 'string'
    ? Uint8Array.from(pubRaw.match(/../g).map((b) => parseInt(b, 16)))
    : pubRaw;

  const fields = [
    new TextEncoder().encode('brc48-v1'),
    new Uint8Array(0),
    new Uint8Array([0x00]),
  ];
  const lockScript = encodePushDropLock(pub, fields);
  const decoded = decodePushDropLock(lockScript);
  assert.equal(hex(decoded.publicKey), hex(pub));
  assert.deepEqual(decoded.fields.map(hex), fields.map(hex));

  // Normative >= 1 satoshi MUST
  assert.throws(() => validatePushDropOutput(0n, lockScript), WalletError);
  assert.equal(validatePushDropOutput(1000n, lockScript).fields.length, 3);

  // Spend the PushDrop token using WalletRuntime.createSignature(hashToDirectlySign)
  const fundingTx = makeTx(
    [{ txid: new Uint8Array(32).fill(0xaa), vout: 0, scriptSig: Uint8Array.of(0x51) }],
    [{ satoshis: 1000n, script: lockScript }],
  );
  const fundingTxid = hash256(fundingTx);
  const destLock = core.p2pkhLockScript(core.hash160(pub).digest).script;
  const draftSpend = makeTx(
    [{ txid: fundingTxid, vout: 0, scriptSig: new Uint8Array(0) }],
    [{ satoshis: 900n, script: destLock }],
  );
  const signed = await signPushDropInput({
    rawTx: draftSpend,
    inputIndex: 0,
    sourceSatoshis: 1000n,
    lockingScript: lockScript,
    sighashScope: 0x41,
    signDigest: async (digest) => {
      const sigRes = await wallet.createSignature({
        protocolID,
        keyID,
        counterparty: 'self',
        hashToDirectlySign: Array.from(digest),
      });
      return new Uint8Array(sigRes.signature);
    },
  });
  const decUnlock = decodePushDropUnlock(signed.unlockingScript);
  assert.equal(decUnlock.sighashType, 0x41);
  assert.equal(hex(decUnlock.signature), hex(signed.signature));

  const finalSpend = makeTx(
    [{ txid: fundingTxid, vout: 0, scriptSig: signed.unlockingScript }],
    [{ satoshis: 900n, script: destLock }],
  );
  const pkg = mineParentAndChildAtomicBeef(fundingTx, finalSpend);
  const ver = core.verifyReceipt(pkg.atomic, {
    mode: 'atomic',
    baseHeight: 100n,
    anchor: { height: 100n, id: pkg.headerHash },
    headers: [pkg.header],
    flags: 0x3f,
    scriptWork: 2048,
    minimumFee: 1n,
  });
  assert.equal(ver.status, 'ok', `live wallet PushDrop spend must pass Script: ${JSON.stringify(ver)}`);

  // Bend-bypass control on PushDrop satoshi gate
  const bypassed = validatePushDropOutput(0n, lockScript, {
    bend: { pushDropValidateOutput: () => ({ status: 'ok', publicKey: pub, fields: [] }) },
  });
  assert.deepEqual(bypassed.fields, []);

  // Scale test: 256 KiB OP_PUSHDATA4 + 199 fields (200 fields total)
  const big = new Uint8Array(262144);
  for (let i = 0; i < big.length; i += 1) big[i] = (i * 13 + 9) & 0xff;
  const f200 = [big, ...Array.from({ length: 199 }, (_, i) => Uint8Array.of(i & 0xff, (i >> 8) & 0xff))];
  const bigLock = encodePushDropLock(pub, f200);
  const bigVal = validatePushDropOutput(1n, bigLock);
  assert.equal(bigVal.fields.length, 200);
  assert.equal(hex(sha256(bigVal.fields[0])), hex(sha256(big)));
  console.log(`PASS wallet-brc48-live-spend-and-256k-200f script_bytes=${bigLock.length}`);
}

/* 3. BRC-36 & BRC-37: 256 KiB mined Atomic BEEF binary/JSON + verbatim customInstructions + SPV verify + Bend-bypass */
{
  const bigPayload = new Uint8Array(262144);
  for (let i = 0; i < bigPayload.length; i += 1) bigPayload[i] = (i * 29 + 3) & 0xff;
  const bigScript = concat(Uint8Array.of(0x00, 0x6a, 0x4e), u32le(bigPayload.length), bigPayload);
  const raw256 = makeTx(
    [{ txid: new Uint8Array(32).fill(0x55), vout: 0, scriptSig: Uint8Array.of(0x51) }],
    [{ satoshis: 1500n, script: bigScript }],
  );
  const mined = mineSingleTxAtomicBeef(raw256);
  const spvOpts = {
    mode: 'atomic',
    baseHeight: 100n,
    anchor: { height: 100n, id: mined.headerHash },
    headers: [mined.header],
    flags: 0x3f,
    scriptWork: 2048,
    minimumFee: 0n,
  };

  // BRC-36 structural validation, binary/JSON roundtrips, and SPV verify at 256 KiB
  const baseRec = { txid: mined.txid, vout: 0, satoshis: 1500n, lockingScript: null, tx: mined.atomic };
  const sVal = validateBrc36Structure(baseRec);
  assert.equal(hex(sha256(sVal.lockingScript)), hex(sha256(bigScript)));
  assert.throws(() => validateBrc36Structure({ ...baseRec, satoshis: 1499n }), WalletError);

  const b36Bin = encodeBrc36Binary({ ...baseRec, lockingScript: bigScript });
  const decBin = decodeBrc36Binary(b36Bin);
  assert.equal(hex(sha256(decBin.lockingScript)), hex(sha256(bigScript)));
  assert.equal(verifyBrc36Binary(b36Bin, spvOpts).satoshis, 1500n);

  const b36Json = encodeBrc36Json(baseRec);
  assert.equal(decodeBrc36Json(b36Json).lockingScript, null);
  assert.equal(verifyBrc36Json(b36Json, spvOpts).lockingScript.length, bigScript.length);
  assert.throws(() => verifyBrc36Json(b36Json, { ...spvOpts, anchor: null }), WalletError);

  // Bend-bypass control on BRC-36 structural validation
  const bypassed36 = validateBrc36Structure({ ...baseRec, satoshis: 1499n }, {
    bend: { brc36ValidateStructure: () => ({ status: 'ok', outpoint: { txid: mined.txid, vout: 0, satoshis: 0n, lockingScript: new Uint8Array(0) } }) },
  });
  assert.equal(bypassed36.satoshis, 0n);

  // BRC-37 JSON roundtrip + SPV verify with unknown verbatim JSON-in-JSON + Unicode customInstructions
  const ci = '{"senderIdentityKey":"03deadbeef","derivationPrefix":"p1","derivationSuffix":"s1","tag":"🚀"}';
  const b37Json = encodeBrc37Json({ ...baseRec, basket: 'tokens', customInstructions: ci });
  const dec37 = decodeBrc37Json(b37Json);
  assert.equal(dec37.basket, 'tokens');
  assert.equal(dec37.customInstructions, ci);

  const ver37 = verifyBrc37Json(b37Json, spvOpts);
  assert.equal(ver37.basket, 'tokens');
  assert.equal(ver37.customInstructions, ci);
  assert.equal(ver37.lockingScript.length, bigScript.length);

  assert.throws(() => encodeBrc37Json({ ...baseRec, basket: 'p admin' }), WalletError);
  assert.throws(() => decodeBrc37Json('{"spendable":true}'), WalletError);
  assert.throws(() => verifyBrc37Json(b37Json, { ...spvOpts, anchor: null }), WalletError);

  // Bend-bypass control on BRC-37 decode
  const bypassed37 = decodeBrc37Json('{"spendable":true}', {
    bend: { brc37DecodeJson: () => ({ status: 'ok', record: { basket: 'fake', customInstructions: null } }) },
  });
  assert.equal(bypassed37.basket, 'fake');
  console.log(`PASS wallet-brc36-37-256k-spv-and-bypass brc37_json=${b37Json.length}`);
}

console.log('BRC48_36_37_WALLET_OK');
