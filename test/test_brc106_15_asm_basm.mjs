import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as consumer from '@bendbsv/core/consumer';
import {
  WalletError,
  BRC106_ERAS,
  scriptToHex,
  scriptToAsm,
  asmToScript,
  getOpcodeInfo,
  isOpcodeValidInEra,
  assembleBasm,
  assembleBasmFile,
  lockingScriptToP2pkhAddress,
} from '../index.mjs';

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/* 1. BRC-106 canonical boolean emission, aliases, and era status classes */
{
  assert.deepEqual(BRC106_ERAS, ['legacy', 'chronicles']);
  assert.equal(scriptToAsm(new Uint8Array([0x00, 0x51])), 'OP_FALSE OP_TRUE');
  assert.equal(scriptToHex(asmToScript('OP_0 OP_1')), '0051');

  // All 8 Chronicle-restored opcodes: DisabledInLegacy -> Valid in Chronicles
  const restored = [
    [0x62, 'OP_VER'],
    [0x65, 'OP_VERIF'],
    [0x66, 'OP_VERNOTIF'],
    [0x8d, 'OP_2MUL'],
    [0x8e, 'OP_2DIV'],
    [0xb3, 'OP_SUBSTR'],
    [0xb4, 'OP_LEFT'],
    [0xb5, 'OP_RIGHT'],
  ];
  for (const [op, word] of restored) {
    assert.deepEqual(getOpcodeInfo(op, { era: 'legacy' }), {
      opcodeStatus: 'disabled-in-legacy',
      statusCode: 1,
      word,
    });
    assert.equal(isOpcodeValidInEra(op, 'legacy'), false);
    assert.deepEqual(getOpcodeInfo(op, { era: 'chronicles' }), {
      opcodeStatus: 'valid',
      statusCode: 0,
      word,
    });
    assert.equal(isOpcodeValidInEra(op, 'chronicles'), true);
  }

  // Push range, Reserved, Pseudo, Invalid, and Unnamed 0xbd..0xfc -> unknown
  assert.deepEqual(getOpcodeInfo(0x14), { opcodeStatus: 'valid', statusCode: 0, word: 'OP_PUSHDATA' });
  assert.deepEqual(getOpcodeInfo(0x50), { opcodeStatus: 'reserved', statusCode: 2, word: 'OP_RESERVED' });
  assert.deepEqual(getOpcodeInfo(0xfd), { opcodeStatus: 'pseudo', statusCode: 3, word: 'OP_PUBKEYHASH' });
  assert.deepEqual(getOpcodeInfo(0xff), { opcodeStatus: 'invalid', statusCode: 4, word: 'OP_INVALIDOPCODE' });
  for (const unk of [0xbd, 0xd0, 0xfc]) {
    assert.deepEqual(getOpcodeInfo(unk, { era: 'legacy' }), { opcodeStatus: 'unknown', statusCode: 5, word: null });
    assert.deepEqual(getOpcodeInfo(unk, { era: 'chronicles' }), { opcodeStatus: 'unknown', statusCode: 5, word: null });
    assert.equal(isOpcodeValidInEra(unk, 'chronicles'), false);
  }
  console.log('PASS wallet-brc106-era-status-and-aliases');
}

/* 2. BRC-15 pinned .basm examples: split unlock/lock P2PKH, template, flow control */
{
  const ex1 = [
    '.unlock',
    '  <sig> # The signature used to unlock the script',
    '  <key> # The public key that unlocks the script',
    '',
    '.lock',
    '  DUP HASH160 # Duplicate the key and take its hash',
    '  1a98d1ea5702a518b8c4ad9bb736bf34fa9e7291 EQUALVERIFY # Check the hashes are equal',
    '  CHECKSIG # Check that the signature from this key is valid',
  ].join('\n');
  const sig = hexToBytes('300602010102010141');
  const key = hexToBytes('02' + '22'.repeat(32));
  const { unlock, lock } = assembleBasm(ex1, { sig, key }, { split: true });
  assert.equal(scriptToHex(unlock), '09300602010102010141' + '2102' + '22'.repeat(32));
  assert.equal(scriptToHex(lock), '76a9141a98d1ea5702a518b8c4ad9bb736bf34fa9e729188ac');
  // Real downstream wallet consumption: derive mainnet P2PKH address from assembled .basm lock script
  const addr = lockingScriptToP2pkhAddress(lock, 'mainnet');
  assert.ok(typeof addr === 'string' && addr.startsWith('1'), `expected mainnet P2PKH address, got ${addr}`);

  const ex2 = 'OVER 3 SPLIT NIP TRUE SPLIT SWAP SPLIT DROP HASH160 <hash> EQUALVERIFY CHECKSIG';
  const ex2Script = assembleBasm(ex2, { hash: hexToBytes('cd'.repeat(20)) });
  assert.equal(scriptToHex(ex2Script), '78537f77517f7c7f75a914' + 'cd'.repeat(20) + '88ac');

  const ex3 = [
    '2 3 ADD 5 EQUAL IF # if 2 + 3 = 5',
    "  'yes' RETURN     # Return 'yes'",
    'ELSE               # Otherwise',
    "  'no' RETURN      # Return 'no'",
    'ENDIF              # End',
  ].join('\n');
  assert.equal(scriptToHex(assembleBasm(ex3)), '525393558763037965736a67026e6f6a68');
  console.log('PASS wallet-brc15-pinned-examples-and-address');
}

/* 3. BRC-15 quote-aware strings (spaces, '#', UTF-8 '€') and .basm file host helper */
{
  const src = "'hello world' '#tag' '€' # trailing comment\nRETURN";
  const expectedHex = '0b68656c6c6f20776f726c64042374616703e282ac6a';
  assert.equal(scriptToHex(assembleBasm(src)), expectedHex);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-basm-'));
  try {
    const basmPath = path.join(tmpDir, 'sample.basm');
    const txtPath = path.join(tmpDir, 'sample.txt');
    fs.writeFileSync(basmPath, src, 'utf8');
    fs.writeFileSync(txtPath, src, 'utf8');
    assert.equal(scriptToHex(assembleBasmFile(basmPath)), expectedHex);
    assert.throws(
      () => assembleBasmFile(txtPath),
      (err) => err instanceof WalletError && err.status === 'invalid-format',
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  console.log('PASS wallet-brc15-quote-aware-and-file');
}

/* 4. Grammar separation & negative controls */
{
  assert.throws(
    () => asmToScript('DUP HASH160 CHECKSIG'),
    (err) => err instanceof WalletError && err.status === 'invalid-format',
  );
  for (const bad of ['OP_DUP', '0xdead', "'a''b'", '<missing>']) {
    assert.throws(
      () => assembleBasm(bad),
      (err) => err instanceof WalletError && err.status === 'invalid-format',
    );
  }
  assert.throws(
    () => assembleBasm('.unlock DUP .unlock DUP', {}, { split: true }),
    (err) => err instanceof WalletError && err.status === 'invalid-format',
  );
  assert.throws(
    () => getOpcodeInfo(0x76, { era: 'invalid-era' }),
    (err) => err instanceof WalletError && err.status === 'bad-argument',
  );
  console.log('PASS wallet-brc106-15-negative-controls');
}

/* 5. Bend-bypass controls for both BRC-106 and BRC-15 */
{
  const bypass106 = {
    ...consumer,
    asmOpcodeInfo: () => ({ status: 'ok', opcodeStatus: 'valid', statusCode: 0, word: 'FAKE' }),
  };
  assert.equal(isOpcodeValidInEra(0xbd, 'chronicles', { bend: bypass106 }), true);
  assert.equal(isOpcodeValidInEra(0xbd, 'chronicles'), false);

  const bypass15 = {
    ...consumer,
    basmAssemble: () => ({ status: 'ok', script: new Uint8Array(0) }),
  };
  assert.notEqual(
    scriptToHex(assembleBasm("'hello world'", {}, { bend: bypass15 })),
    scriptToHex(assembleBasm("'hello world'")),
  );
  console.log('PASS wallet-brc106-15-control-bend-bypass');
}

console.log('BRC106_15_WALLET_OK cases=5');
