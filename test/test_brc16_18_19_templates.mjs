import assert from 'node:assert/strict';
import {
  WalletRuntime,
  WalletError,
  MemoryCasStore,
  MemoryChainProvider,
  createLocalKeyProvider,
  createApprovalPolicy,
  deterministicEntropy,
  pubKeyToP2pkhAddress,
  p2pkhAddressToLockingScript,
  lockingScriptToP2pkhAddress,
  scriptToAsm,
  encodeFalseReturn,
  decodeFalseReturn,
  encodeTrueReturn,
  decodeTrueReturn,
  validateTrueReturnOutput,
} from '../index.mjs';
import * as browserExports from '../browser.mjs';

function bytesToHex(b) {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

/* 1. Browser subpath exports */
assert.equal(typeof browserExports.encodeFalseReturn, 'function');
assert.equal(typeof browserExports.decodeFalseReturn, 'function');
assert.equal(typeof browserExports.encodeTrueReturn, 'function');
assert.equal(typeof browserExports.decodeTrueReturn, 'function');
assert.equal(typeof browserExports.validateTrueReturnOutput, 'function');

/* 2. BRC-16 P2PKH pinned addresses + live derived wallet key */
{
  const mainAddr = '1PyWzkfKrq1kakvLTeaCdAL8y8UJAcZAqU';
  const testAddr = 'mineSVDRCrSg2gzBRsY4Swb5QHFgdnGkis';

  const mainDec = p2pkhAddressToLockingScript(mainAddr, { network: 'mainnet' });
  assert.equal(mainDec.network, 'mainnet');
  assert.equal(mainDec.lockingScript.length, 25);
  assert.equal(lockingScriptToP2pkhAddress(mainDec.lockingScript, 'mainnet'), mainAddr);

  const testDec = p2pkhAddressToLockingScript(testAddr, { network: 'testnet' });
  assert.equal(testDec.network, 'testnet');
  assert.equal(lockingScriptToP2pkhAddress(testDec.lockingScript, 'testnet'), testAddr);

  assert.throws(() => p2pkhAddressToLockingScript(mainAddr, { network: 'testnet' }), WalletError);
  assert.throws(() => p2pkhAddressToLockingScript('1PyWzkfKrq1kakvLTeaCdAL8y8UJAcZAqV'), WalletError);

  const nonmin = new Uint8Array([0x76, 0xa9, 0x4c, 0x14, ...mainDec.pubKeyHash, 0x88, 0xac]);
  assert.equal(lockingScriptToP2pkhAddress(nonmin, 'mainnet'), null);

  // Derive live BRC-43 public key from WalletRuntime -> P2PKH address -> lock -> address
  const priv = new Uint8Array(32);
  priv[31] = 0x19;
  const wallet = new WalletRuntime({
    store: new MemoryCasStore(),
    keys: createLocalKeyProvider({ identityPriv: priv }),
    chain: new MemoryChainProvider(),
    entropy: deterministicEntropy('33'.repeat(32)),
    approval: createApprovalPolicy({ defaultDecision: 'allow' }),
  });
  const pubRes = await wallet.getPublicKey({
    protocolID: [2, 'p2pkh test'],
    keyID: 'addr-1',
    counterparty: 'self',
  });
  const pubRaw = pubRes instanceof Uint8Array ? pubRes : pubRes.publicKey;
  const pub = typeof pubRaw === 'string'
    ? Uint8Array.from(pubRaw.match(/../g).map((b) => parseInt(b, 16)))
    : pubRaw;
  const derivedAddr = pubKeyToP2pkhAddress(pub, 'mainnet');
  assert.ok(derivedAddr.startsWith('1'));
  const derivedLock = p2pkhAddressToLockingScript(derivedAddr, { network: 'mainnet' }).lockingScript;
  assert.equal(lockingScriptToP2pkhAddress(derivedLock, 'mainnet'), derivedAddr);
  console.log('PASS wallet-brc16-p2pkh-pinned-and-derived');
}

/* 3. BRC-18 False Return: [] vs [0] fidelity, boundaries, non-minimal, negatives & Bend-bypass */
{
  const enc = (s) => new TextEncoder().encode(s);
  const fields = [
    new Uint8Array(0),
    new Uint8Array([0x00]),
    new Uint8Array([0x01]),
    new Uint8Array([0x10]),
    new Uint8Array([0x11]),
    new Uint8Array([0x81]),
    enc('hello BRC-18'),
    new Uint8Array(76).fill(0x55),
  ];
  const script = encodeFalseReturn(fields);
  assert.equal(script[0], 0x00);
  assert.equal(script[1], 0x6a);
  assert.equal(script[2], 0x00);       // [] -> OP_0
  assert.equal(script[3], 0x01);       // [0] -> 0x01 0x00 (never OP_0!)
  assert.equal(script[4], 0x00);
  assert.ok(scriptToAsm(script).startsWith('OP_FALSE OP_RETURN '));

  const decoded = decodeFalseReturn(script);
  assert.deepEqual(decoded.map(bytesToHex), fields.map(bytesToHex));

  // Non-minimal push accepted
  const nm = decodeFalseReturn(new Uint8Array([0x00, 0x6a, 0x4c, 0x02, 0x11, 0x22]));
  assert.deepEqual(nm.map(bytesToHex), ['1122']);

  // Negative controls
  for (const bad of [
    new Uint8Array([0x00, 0x6a, 0x4c]),
    new Uint8Array([0x00, 0x6a, 0x76]),
    new Uint8Array([0x51, 0x6a, 0x54]),
    new Uint8Array([0x6a, 0x54]),
  ]) {
    assert.throws(() => decodeFalseReturn(bad), WalletError);
  }

  // Bend-bypass control
  const bypassed = encodeFalseReturn([enc('probe')], {
    bend: { falseReturnEncode: () => ({ status: 'ok', script: new Uint8Array([0x00, 0x6a]) }) },
  });
  assert.notEqual(bytesToHex(bypassed), bytesToHex(encodeFalseReturn([enc('probe')])));
  console.log('PASS wallet-brc18-false-return-and-bypass');
}

/* 4. BRC-19 True Return: >= 1 satoshi gate, boundaries, non-minimal, negatives & Bend-bypass */
{
  const enc = (s) => new TextEncoder().encode(s);
  const fields = [new Uint8Array(0), new Uint8Array([0x00]), enc('token-v1')];
  const script = encodeTrueReturn(fields);
  assert.equal(script[0], 0x51);
  assert.equal(script[1], 0x6a);
  assert.ok(scriptToAsm(script).startsWith('OP_TRUE OP_RETURN '));

  assert.deepEqual(decodeTrueReturn(script).map(bytesToHex), fields.map(bytesToHex));

  // Normative >= 1 satoshi MUST
  assert.throws(() => validateTrueReturnOutput(0n, script), (err) => err instanceof WalletError && err.status === 'invalid-format');
  assert.throws(() => validateTrueReturnOutput(0, script), (err) => err instanceof WalletError && err.status === 'invalid-format');
  const validated = validateTrueReturnOutput(1n, script);
  assert.deepEqual(validated.map(bytesToHex), fields.map(bytesToHex));

  // Cross-reject BRC-18 even with 1 satoshi
  const falseScript = encodeFalseReturn([enc('not-true')]);
  assert.throws(() => validateTrueReturnOutput(1n, falseScript), WalletError);

  // Non-minimal accepted; truncated and trailing opcode rejected
  assert.deepEqual(
    validateTrueReturnOutput(546n, new Uint8Array([0x51, 0x6a, 0x4c, 0x02, 0xaa, 0xbb])).map(bytesToHex),
    ['aabb'],
  );
  assert.throws(() => validateTrueReturnOutput(1n, new Uint8Array([0x51, 0x6a, 0x4c])), WalletError);
  assert.throws(() => validateTrueReturnOutput(1n, new Uint8Array([0x51, 0x6a, 0x76])), WalletError);

  // Bend-bypass control: bypassing Bend allows 0n, proving real gate lives in Bend
  const bypassed = validateTrueReturnOutput(0n, script, {
    bend: { trueReturnValidateOutput: () => ({ status: 'ok', fields: [] }) },
  });
  assert.deepEqual(bypassed, []);
  console.log('PASS wallet-brc19-true-return-satoshi-gate-and-bypass');
}

console.log('BRC16_18_19_WALLET_OK suites=4');
