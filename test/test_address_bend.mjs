#!/usr/bin/env node
/* W6-D (bsv-av1e.30): sibling address paths must run through the checked
 * Bend BRC-16 conversion in @bendbsv/core/consumer, with display/storage
 * left to the host. Offline only: address -> locking script (payment
 * construction) with no broadcast. Frozen expectations are the BRC-16
 * pinned examples and independently computed mutations.
 * Requires a core build exporting p2pkhAddressEncode/Decode and
 * p2pkhLockingScriptToAddress (junction node_modules/@bendbsv/core to the
 * freshly built core js package before running). */
import assert from 'node:assert/strict';
import {
  pubKeyToP2pkhAddress,
  p2pkhAddressToLockingScript,
  lockingScriptToP2pkhAddress,
} from '../src/runtime/address.mjs';

const hex = (b) => Buffer.from(b).toString('hex');
const PINNED_MAIN = '1PyWzkfKrq1kakvLTeaCdAL8y8UJAcZAqU';
const PINNED_MAIN_HASH = 'fc0319ac35bd66511bae0015e937d159c6bf7ccd';
const PINNED_TEST = 'mineSVDRCrSg2gzBRsY4Swb5QHFgdnGkis';
const PINNED_TEST_HASH = '23e020e37b8e28958329b329d4d3604131b26306';
const MAIN_SCRIPT = `76a914${PINNED_MAIN_HASH}88ac`;

function throwsStatus(fn, status) {
  assert.throws(fn, (e) => e && e.status === status, `expected WalletError ${status}`);
}

// Pinned examples, both networks, explicit and detected.
const main = p2pkhAddressToLockingScript(PINNED_MAIN, { network: 'mainnet' });
assert.equal(hex(main.pubKeyHash), PINNED_MAIN_HASH);
assert.equal(hex(main.lockingScript), MAIN_SCRIPT);
assert.equal(main.network, 'mainnet');
const test = p2pkhAddressToLockingScript(PINNED_TEST);
assert.equal(test.network, 'testnet');
assert.equal(hex(test.pubKeyHash), PINNED_TEST_HASH);
assert.equal(lockingScriptToP2pkhAddress(main.lockingScript, 'mainnet'), PINNED_MAIN);
assert.equal(lockingScriptToP2pkhAddress(main.lockingScript, 'testnet'),
  'n4VUHokJfrT1MsPxBDYaT5YTq8511wZuuG');

// Precise rejections.
throwsStatus(() => p2pkhAddressToLockingScript(PINNED_MAIN, { network: 'testnet' }),
  'address-network-mismatch');
throwsStatus(() => p2pkhAddressToLockingScript('1PyWzkfKrq1kakvLTeaCdAL8y8UJAcZAqT'),
  'address-bad-checksum');
throwsStatus(() => p2pkhAddressToLockingScript('3QfXvJ9mQjL8fvcmakEo3nh57em1e1Hf9G'),
  'address-wrong-version'); // version 0x05 with valid checksum
throwsStatus(() => p2pkhAddressToLockingScript(PINNED_MAIN.slice(0, 5) + '0' + PINNED_MAIN.slice(6)),
  'invalid-format'); // excluded Base58 character '0'
throwsStatus(() => p2pkhAddressToLockingScript('1'.repeat(36)), 'too-long');

// Non-canonical scripts are null on this host path (never an address).
const pushdata1 = Buffer.concat([Buffer.from('76a94c14', 'hex'),
  Buffer.from(PINNED_MAIN_HASH, 'hex'), Buffer.from('88ac', 'hex')]);
assert.equal(lockingScriptToP2pkhAddress(new Uint8Array(pushdata1), 'mainnet'), null);
assert.equal(lockingScriptToP2pkhAddress(main.lockingScript.slice(0, 24), 'mainnet'), null);

// Offline address creation from a public key, then payment construction
// back to the identical locking script. No broadcast anywhere in this file.
const generatorPub = Buffer.from(
  '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex');
const created = pubKeyToP2pkhAddress(new Uint8Array(generatorPub), 'mainnet');
assert.ok(created.startsWith('1'));
const roundtrip = p2pkhAddressToLockingScript(created, { network: 'mainnet' });
assert.equal(lockingScriptToP2pkhAddress(roundtrip.lockingScript, 'mainnet'), created);

console.log('test_address_bend OK');
