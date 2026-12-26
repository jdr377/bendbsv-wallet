import assert from 'node:assert/strict';
import * as consumer from '@bendbsv/core/consumer';
import {
  BRC14_FORMATS,
  BRC14_SASM_COLLISION_TOKENS,
  WalletError,
  convertScriptFormat,
  scriptToHex,
  hexToScript,
  scriptToAsm,
  asmToScript,
  scriptToSasm,
  sasmToScript,
  pubKeyToP2pkhAddress,
  p2pkhAddressToLockingScript,
  lockingScriptToP2pkhAddress,
  createLocalKeyProvider,
} from '../index.mjs';

function bytesEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/* 1. Pinned BRC-14 P2PKH example across all 4x4 = 16 format pairs */
const pinned = {
  binary: hexToBytes('76a91457f50e13db98a88e9e1b8f03f65a809d6e9c9cba88ac'),
  hex: '76a91457f50e13db98a88e9e1b8f03f65a809d6e9c9cba88ac',
  asm: 'OP_DUP OP_HASH160 57f50e13db98a88e9e1b8f03f65a809d6e9c9cba OP_EQUALVERIFY OP_CHECKSIG',
  sasm: 'dup hash160 57f50e13db98a88e9e1b8f03f65a809d6e9c9cba equalverify checksig',
};

for (const from of BRC14_FORMATS) {
  for (const to of BRC14_FORMATS) {
    const out = convertScriptFormat(pinned[from], { from, to });
    if (to === 'binary') {
      assert.ok(bytesEqual(out, pinned.binary), `${from}->binary mismatch`);
    } else {
      assert.equal(out, pinned[to], `${from}->${to} mismatch`);
    }
  }
}
assert.equal(convertScriptFormat(pinned.hex.toUpperCase(), { from: 'hex', to: 'hex' }), pinned.hex);
console.log('PASS wallet-brc14-pinned-16-conversions');

/* 2. Live wallet key derivation -> P2PKH locking script -> all 4 BRC-14 formats -> address roundtrip */
{
  const identityPriv = new Uint8Array(32).fill(0x2a);
  const fundingPriv = new Uint8Array(32).fill(0x2b);
  const kp = createLocalKeyProvider({ identityPriv, fundingPriv });
  const publicKey = kp.derivePublicKey({
    securityLevel: 2,
    protocolName: '3241645161d8',
    keyId: 'brc14-wallet-check',
    counterparty: 'self',
    forSelf: true,
  });
  const addr = pubKeyToP2pkhAddress(publicKey, 'mainnet');
  const { lockingScript: lockBin } = p2pkhAddressToLockingScript(addr);
  const lockHex = scriptToHex(lockBin);
  const lockAsm = scriptToAsm(lockBin);
  const lockSasm = scriptToSasm(lockBin);

  assert.ok(lockAsm.startsWith('OP_DUP OP_HASH160 ') && lockAsm.endsWith(' OP_EQUALVERIFY OP_CHECKSIG'));
  assert.ok(lockSasm.startsWith('dup hash160 ') && lockSasm.endsWith(' equalverify checksig'));
  assert.ok(bytesEqual(hexToScript(lockHex), lockBin));
  assert.ok(bytesEqual(asmToScript(lockAsm), lockBin));
  assert.ok(bytesEqual(sasmToScript(lockSasm), lockBin));
  assert.equal(lockingScriptToP2pkhAddress(sasmToScript(lockSasm), 'mainnet'), addr);
  console.log('PASS wallet-brc14-live-derived-locking-script');
}

/* 3. Non-minimal push controls: Hex exact vs ASM/SASM minimal normalization */
{
  const nm = hexToBytes('4c021122');
  assert.equal(scriptToHex(nm), '4c021122');
  assert.equal(scriptToAsm(nm), '1122');
  assert.equal(scriptToSasm(nm), '1122');
  assert.equal(scriptToHex(sasmToScript('1122')), '021122');

  const nmEmpty = hexToBytes('4c0076');
  assert.equal(scriptToHex(nmEmpty), '4c0076');
  assert.equal(scriptToAsm(nmEmpty), 'OP_FALSE OP_DUP');
  assert.equal(scriptToSasm(nmEmpty), 'false dup');
  assert.equal(scriptToHex(sasmToScript('false dup')), '0076');
  console.log('PASS wallet-brc14-nonminimal-controls');
}

/* 4. SASM lexical collisions resolve opcode-first */
{
  const expected = [0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x8b];
  BRC14_SASM_COLLISION_TOKENS.forEach((tok, i) => {
    const bin = sasmToScript(tok);
    assert.deepEqual(Array.from(bin), [expected[i]], `collision ${tok}`);
    assert.equal(scriptToSasm(bin), tok);
  });
  console.log('PASS wallet-brc14-sasm-collisions');
}

/* 5. Negative controls throw WalletError with typed status */
{
  for (const [fn, arg, code] of [
    [hexToScript, '76a', 'invalid-format'],
    [hexToScript, '0x76', 'invalid-format'],
    [sasmToScript, 'OP_DUP', 'invalid-format'],
    [sasmToScript, 'DUP', 'invalid-format'],
    [sasmToScript, 'op_dup', 'invalid-format'],
    [asmToScript, 'dup', 'invalid-format'],
    [scriptToSasm, new Uint8Array([0xbd]), 'invalid-format'],
    [scriptToSasm, new Uint8Array([0x4c, 0x02, 0x01]), 'invalid-format'],
    [scriptToHex, 'not-bytes', 'bad-argument'],
  ]) {
    assert.throws(
      () => fn(arg),
      (err) => err instanceof WalletError && err.status === code,
      `expected ${code} for ${String(arg)}`,
    );
  }
  assert.throws(
    () => convertScriptFormat(pinned.hex, { from: 'hex', to: 'basm' }),
    (err) => err instanceof WalletError && err.status === 'bad-argument',
  );
  console.log('PASS wallet-brc14-negative-controls');
}

/* 6. Bend-bypass control: replacing Bend sasmDecode breaks wallet consumer check */
{
  const bypassedBend = {
    ...consumer,
    sasmDecode: () => ({ status: 'ok', script: new Uint8Array(0) }),
  };
  const bad = sasmToScript(pinned.sasm, { bend: bypassedBend });
  assert.equal(bytesEqual(bad, pinned.binary), false, 'bypassed Bend must break consumer equality');
  console.log('PASS wallet-brc14-control-bend-bypass');
}

console.log('BRC14_WALLET_OK cases=6');
