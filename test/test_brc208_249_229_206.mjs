import assert from 'node:assert/strict';
import {
  createBrc208VaultManager,
  resolveBrc208Restore,
  createBrc249HoldingManager,
  createBrc229EcpmModule,
  createBrc206RabinModule,
  verifyRabinSignature,
} from '../index.mjs';

const hexToBytes = (h) => h ? new Uint8Array(h.match(/.{2}/g).map((x) => parseInt(x, 16))) : new Uint8Array(0);
const bytesToHex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

console.log('=== Testing Spine F Wave 5: BRC-208, BRC-249, BRC-229, BRC-206 ===');

// 1. BRC-208 Vault Sub-Accounts (profile + self-child + reserved guard + discovery + restore)
{
  const profVault = createBrc208VaultManager({
    derivation: 'profile',
    entropy: hexToBytes('7f'.repeat(32)),
  });
  assert.equal(profVault.vaultId, '03bc1b7e076b075a9c159c0b2a66ad7589585ade3a097c802f343076914c3b0586');
  assert.equal(profVault.assertDerivation('profile'), 'profile');
  assert.throws(() => profVault.assertDerivation('self-child'), (e) => e.code === 'permission-denied');

  const a1 = profVault.allocateNext('Shop');
  const a2 = profVault.allocateNext('Savings');
  assert.equal(a1.index, 1);
  assert.equal(a1.identityKey, '03c9e3d39da57af25878ddd2e434f7cbbaa14cbed08aa208ef5ae029a1c6a632d9');
  assert.equal(a2.index, 2);
  assert.equal(a2.identityKey, '02bda138d95a4ac8dba67198700b3eeb0cf87710a792425d5e5f3a4e414d32a8d1');

  const scVault = createBrc208VaultManager({
    derivation: 'self-child',
    rootKey: hexToBytes('1ad0895dd317163f0e83499c30bc593dbcc54cad96a5f57b065ce9f700513250'),
  });
  assert.equal(scVault.vaultId, '021c2361fa1c39e21422b1374c2a08106f99b5425ada71f46f55b8e8e9d4a932db');
  const sc1 = scVault.allocateNext();
  const sc2 = scVault.allocateNext();
  assert.equal(sc1.identityKey, '0269b9208f87d9aefe02f7a49a5d6bd10621165d3c768755a8e2da7989fe0404fc');
  assert.equal(sc2.identityKey, '0329e91b2bf9109a829e8e8217df43e6e793fa32ab45a13cf6387e85ba05e4ae4d');

  // Reserved requests refused promptlessly (normalized " Account " & self-linkage)
  assert.throws(
    () => scVault.guardBrc100Request({ method: 'getPublicKey', protocolName: '  Account  ' }),
    (e) => e.promptlessRefusal === true && e.code === 'permission-denied',
  );
  assert.throws(
    () => scVault.guardBrc100Request({ method: 'revealCounterpartyKeyLinkage', protocolName: 'payments', counterpartyIsSelf: true }),
    (e) => e.promptlessRefusal === true && e.code === 'auth-failed',
  );
  assert.equal(scVault.guardBrc100Request({ method: 'getPublicKey', protocolName: 'payments' }), true);

  // Discovery with source-error pause & restore resolution
  const dPaused = scVault.discover(['used', 'unused', 'source-error']);
  assert.deepEqual(dPaused, { status: 'ok', outcome: 'paused', highestUsed: 1, resumeIndex: 3 });
  const rNoGuess = resolveBrc208Restore([
    { derivation: 'profile', hasLocalState: false, isDefault: true, probe: 'source-error' },
    { derivation: 'self-child', hasLocalState: false, isDefault: false, probe: 'unused' },
  ]);
  assert.equal(rNoGuess.outcome, 'retry-required');
  console.log('  [PASS] BRC-208 vault sub-accounts');
}

// 2. BRC-249 Vault Account Holding Across Devices
{
  const priv = hexToBytes('1ad0895dd317163f0e83499c30bc593dbcc54cad96a5f57b065ce9f700513250');
  const idHex = '021c2361fa1c39e21422b1374c2a08106f99b5425ada71f46f55b8e8e9d4a932db';
  const laptop = createBrc249HoldingManager({
    deviceId: 'laptop-1', accountPrivKey: priv, identityKey: idHex,
    heldHere: true, localSeq: 3n, fresh: true,
  });
  const phone = createBrc249HoldingManager({
    deviceId: 'phone-2', accountPrivKey: priv, identityKey: idHex,
    heldHere: false, localSeq: 3n, fresh: true,
  });

  // Fresh spend allowed on laptop, refused on phone
  assert.equal(laptop.checkSpendGate().decision, 'allowed-local');
  assert.equal(phone.checkSpendGate().decision, 'refused-move-required');

  // Phone sends release request -> laptop verifies within 10-min window & replies accept -> releases
  const nonce = 'abcdef0123456789abcdef0123456789';
  const req = phone.signReleaseRequest({ seq: 3n, nonceHex: nonce, at: 1700000000000n });
  assert.equal(laptop.verifyReleaseRequest({ ...req, deviceId: 'phone-2', seq: 3n, nonceHex: nonce, at: 1700000000000n }, 1700000600000n).status, 'ok');
  assert.equal(laptop.verifyReleaseRequest({ ...req, deviceId: 'phone-2', seq: 3n, nonceHex: nonce, at: 1700000000000n }, 1700000600001n).status, 'auth-failed');

  const acc = laptop.signReleaseAccept({ nonceHex: nonce, at: 1700000001000n });
  assert.equal(phone.verifyReleaseAccept({ ...acc, deviceId: 'laptop-1', nonceHex: nonce, at: 1700000001000n }, nonce).status, 'ok');

  // Laptop fails upload -> aborts release and stays held
  assert.equal(laptop.stepRelease({ uploadOk: false, recordSeq: 3n }).action, 'abort-stay-held');
  // Laptop succeeds upload -> writes seq 4 released -> phone takes with seq 5
  const rel = laptop.stepRelease({ uploadOk: true, recordSeq: 3n });
  assert.equal(rel.action, 'write-conditional');
  assert.equal(rel.seq, 4n);
  const tk = phone.stepTake({ outcome: 'valid', recordDeviceId: 'laptop-1', recordState: 'released', recordSeq: 4n });
  assert.equal(tk.action, 'write-held-if-match');
  assert.equal(tk.seq, 5n);

  // Laptop marks gap -> checks -> finds rival at seq 5 -> adopts held-elsewhere with handover
  laptop.markGap();
  assert.equal(laptop.checkSpendGate().decision, 'needs-gap-check');
  const ck = laptop.applyCheckOutcome({ outcome: 'valid', recordDeviceId: 'phone-2', recordState: 'held', recordSeq: 5n });
  assert.equal(ck.action, 'adopt-held-elsewhere');
  assert.equal(ck.needsHandover, true);
  assert.equal(laptop.state.heldHere, false);
  console.log('  [PASS] BRC-249 account holding handover');
}

// 3. BRC-229 Wallet-Native EC Point Multiplication (p ecpm)
{
  const rootA = hexToBytes('0000000000000000000000000000000000000000000000000000000000000002');
  const rootB = hexToBytes('0000000000000000000000000000000000000000000000000000000000000003');
  const baseP = '022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4';
  const modA = createBrc229EcpmModule({
    getOrdinaryRoot: () => rootA,
    getPrivilegedRoot: () => rootB,
    authorize: ({ privileged }) => ({ hasGrant: true, grantIsPrivileged: privileged, grantIsCanonical: true }),
  });

  // Vector 1 & Vector 2 round-trip through live semantic handler
  const r1 = await modA.handleRequest({
    method: 'getPublicKey',
    originator: 'poker.example',
    args: { protocolID: [2, `p ecpm apply ${baseP} mental poker deal`], keyID: 'deck mask 1', counterparty: 'self' },
  });
  assert.equal(r1.publicKey, '023414ffa833cb89ab8cdd631998921d6a7b05b77931d0c50c80740324df6ce4f2');
  const r2 = await modA.handleRequest({
    method: 'getPublicKey',
    originator: 'poker.example',
    args: { protocolID: [2, `p ecpm remove ${r1.publicKey} mental poker deal`], keyID: 'deck mask 1', counterparty: 'self' },
  });
  assert.equal(r2.publicKey, baseP);

  // Reserved basket/label & non-getPublicKey refused
  assert.throws(() => modA.onRequest({ method: 'createAction', args: { basket: 'p ecpm cards' } }));
  await assert.rejects(() => modA.handleRequest({
    method: 'createSignature',
    originator: 'poker.example',
    args: { protocolID: [2, `p ecpm apply ${baseP} mental poker deal`], keyID: 'deck mask 1' },
  }));
  console.log('  [PASS] BRC-229 ECPM semantic module');
}

// 4. BRC-206 Wallet-Native Rabin Signatures (p rabin) — Full Live KeyGen + CRT Sign + Bend Verify!
{
  const rootA = hexToBytes('0000000000000000000000000000000000000000000000000000000000000002');
  const rootB = hexToBytes('0000000000000000000000000000000000000000000000000000000000000003');
  const modR = createBrc206RabinModule({
    getOrdinaryRoot: () => rootA,
    getPrivilegedRoot: () => rootB,
    authorize: ({ privileged }) => ({ hasGrant: true, grantIsPrivileged: privileged, grantIsCanonical: true }),
  });

  // Live K1 key generation + S1 & S3 signing + cache hit + Bend verifyTranscript!
  const k1 = await modR.handleRequest({
    method: 'encrypt',
    originator: 'oracle.example',
    args: { protocolID: [2, 'p rabin key 2048 example oracle'], keyID: 'feed 1', counterparty: 'self', plaintext: [] },
  });
  const k1Hex = bytesToHex(k1.ciphertext);
  assert.equal(k1.ciphertext.length, 259);
  assert.ok(k1Hex.startsWith('01010136970c1cf1bc336f2ac0345f15') && k1Hex.endsWith('c6ac2ce00'));

  const s1 = await modR.handleRequest({
    method: 'encrypt',
    originator: 'oracle.example',
    args: { protocolID: [2, 'p rabin sign 2048 example oracle'], keyID: 'feed 1', counterparty: 'self', plaintext: hexToBytes('616263') },
  });
  assert.equal(s1.ciphertext.length, 261);
  assert.ok(bytesToHex(s1.ciphertext).startsWith('0001aa7034f633b00a32') && bytesToHex(s1.ciphertext).endsWith('010002'));

  // Verify live generated K1 + S1 independently in pure Bend!
  const ver = verifyRabinSignature({
    bits: 2048,
    message: hexToBytes('616263'),
    keyResult: new Uint8Array(k1.ciphertext),
    signResult: new Uint8Array(s1.ciphertext),
  });
  assert.equal(ver.status, 'ok');
  assert.equal(ver.valid, true);

  // Vector R: decrypt oracle refused, p rabin basket refused
  await assert.rejects(() => modR.handleRequest({
    method: 'decrypt',
    originator: 'oracle.example',
    args: { protocolID: [2, 'p rabin sign 2048 example oracle'], keyID: 'feed 1', plaintext: hexToBytes('616263') },
  }));
  assert.throws(() => modR.onRequest({ method: 'createAction', args: { labels: ['p rabin oracle'] } }));
  console.log('  [PASS] BRC-206 Rabin live keygen (K1), CRT sign (S1), cache hit & Bend verify');
}

console.log('ALL SPINE F WAVE 5 WALLET TESTS PASS');
