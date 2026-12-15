import * as consumer from '@bendbsv/core/consumer';
import { WalletError } from './wallet_runtime.mjs';

const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B58_MAP = new Map(Array.from(B58_ALPHABET, (ch, idx) => [ch, BigInt(idx)]));

export const NETWORK_VERSION_BYTES = Object.freeze({
  mainnet: 0x00,
  testnet: 0x6f,
});

function unwrap(res, label) {
  if (!res || res.status !== 'ok') {
    throw new WalletError(res?.status ?? 'runtime-failed', label);
  }
  return res;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function base58Encode(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'base58Encode requires Uint8Array');
  }
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros += 1;
  let value = 0n;
  for (let i = zeros; i < bytes.length; ++i) {
    value = (value << 8n) | BigInt(bytes[i]);
  }
  let encoded = '';
  while (value > 0n) {
    const rem = Number(value % 58n);
    encoded = B58_ALPHABET[rem] + encoded;
    value /= 58n;
  }
  return '1'.repeat(zeros) + encoded;
}

export function base58Decode(str) {
  if (typeof str !== 'string' || str.length === 0) {
    throw new WalletError('invalid-format', 'Base58 string must be non-empty');
  }
  // Host-side bound before BigInt radix work (generic helper; the P2PKH
  // paths below are bounded to 35 chars inside Bend).
  if (str.length > 4096) {
    throw new WalletError('invalid-format', 'Base58 string too long');
  }
  let zeros = 0;
  while (zeros < str.length && str[zeros] === '1') zeros += 1;
  let value = 0n;
  for (let i = zeros; i < str.length; ++i) {
    const digit = B58_MAP.get(str[i]);
    if (digit === undefined) {
      throw new WalletError('invalid-format', `invalid Base58 character '${str[i]}'`);
    }
    value = value * 58n + digit;
  }
  const tail = [];
  while (value > 0n) {
    tail.push(Number(value & 0xffn));
    value >>= 8n;
  }
  tail.reverse();
  const out = new Uint8Array(zeros + tail.length);
  out.set(tail, zeros);
  return out;
}

/**
 * Base58Check encode using @bendbsv/core pure-Bend hash256 checksum.
 */
export function base58CheckEncode(versionByte, payload) {
  if (!Number.isInteger(versionByte) || versionByte < 0 || versionByte > 0xff) {
    throw new WalletError('bad-argument', 'versionByte must be 0..255');
  }
  if (!(payload instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'payload must be Uint8Array');
  }
  const body = new Uint8Array(1 + payload.length);
  body[0] = versionByte;
  body.set(payload, 1);
  const checksum = unwrap(consumer.hash256(body), 'hash256(base58check)').digest.subarray(0, 4);
  const full = new Uint8Array(body.length + 4);
  full.set(body, 0);
  full.set(checksum, body.length);
  return base58Encode(full);
}

/**
 * Base58Check decode with strict @bendbsv/core hash256 4-byte checksum verification.
 */
export function base58CheckDecode(str) {
  const raw = base58Decode(str);
  if (raw.length < 5) {
    throw new WalletError('invalid-format', 'Base58Check payload too short');
  }
  const body = raw.subarray(0, raw.length - 4);
  const actualChecksum = raw.subarray(raw.length - 4);
  const expectedChecksum = unwrap(consumer.hash256(body), 'hash256(base58check-verify)').digest.subarray(0, 4);
  for (let i = 0; i < 4; ++i) {
    if (actualChecksum[i] !== expectedChecksum[i]) {
      throw new WalletError('invalid-format', 'Base58Check checksum mismatch');
    }
  }
  return {
    versionByte: body[0],
    payload: body.slice(1),
    body: body.slice(),
  };
}

// P2PKH address conversion (W6-D, bsv-av1e.30) runs through the checked
// Bend codec in @bendbsv/core/consumer; this module keeps only host-side
// argument checks, error presentation, and display/storage concerns. The
// generic host Base58Check helpers above remain for non-P2PKH payloads
// (BIP32 extended keys in root_keys.mjs), which have no consumer decoder.
function bendAddressFn(name) {
  const fn = consumer[name];
  if (typeof fn !== 'function') {
    throw new WalletError('unsupported',
      `installed @bendbsv/core lacks Bend BRC-16 address conversion (${name}); rebuild the core package`);
  }
  return fn;
}

const ADDRESS_ERROR_MESSAGES = Object.freeze({
  'address-bad-checksum': 'Base58Check checksum mismatch',
  'address-wrong-version': 'unsupported P2PKH address version byte',
  'address-network-mismatch': 'address network does not match requested network',
  'too-long': 'P2PKH address exceeds 35 characters',
  'invalid-format': 'invalid P2PKH address',
  'script-invalid': 'not a canonical P2PKH locking script',
});

function throwAddressError(result, label) {
  throw new WalletError(result?.status ?? 'runtime-failed',
    ADDRESS_ERROR_MESSAGES[result?.status] ?? label);
}

/**
 * Encode a 33-byte (or 65-byte) SEC public key as a P2PKH Base58Check address.
 */
export function pubKeyToP2pkhAddress(pubKeyBytes, network = 'mainnet') {
  if (NETWORK_VERSION_BYTES[network] === undefined) {
    throw new WalletError('bad-argument', `unsupported network '${network}'`);
  }
  if (!(pubKeyBytes instanceof Uint8Array) || (pubKeyBytes.length !== 33 && pubKeyBytes.length !== 65)) {
    throw new WalletError('bad-argument', 'pubKeyBytes must be 33- or 65-byte SEC public key');
  }
  const pkh = unwrap(consumer.hash160(pubKeyBytes), 'hash160(pubKey)').digest;
  const res = bendAddressFn('p2pkhAddressEncode')(pkh, network);
  if (!res || res.status !== 'ok') throwAddressError(res, 'p2pkhAddressEncode(pubKey)');
  return res.address;
}

/**
 * Decode a Base58Check P2PKH address into a canonical BRC-16 P2PKH locking script via @bendbsv/core.
 */
export function p2pkhAddressToLockingScript(address, { network = null } = {}) {
  if (network !== null && NETWORK_VERSION_BYTES[network] === undefined) {
    throw new WalletError('bad-argument', `unsupported network '${network}'`);
  }
  const decode = bendAddressFn('p2pkhAddressDecode');
  const res = network === null ? decode(address) : decode(address, network);
  if (!res || res.status !== 'ok') throwAddressError(res, 'p2pkhAddressDecode(address)');
  return {
    address,
    network: res.network,
    pubKeyHash: res.pubKeyHash,
    lockingScript: res.lockingScript,
  };
}

/**
 * Extract P2PKH address from a canonical 25-byte BRC-16 P2PKH locking script, or null if non-P2PKH.
 */
export function lockingScriptToP2pkhAddress(lockingScript, network = 'mainnet') {
  if (NETWORK_VERSION_BYTES[network] === undefined) {
    throw new WalletError('bad-argument', `unsupported network '${network}'`);
  }
  if (!(lockingScript instanceof Uint8Array)) {
    return null;
  }
  const res = bendAddressFn('p2pkhLockingScriptToAddress')(lockingScript, network);
  if (res && res.status === 'ok') return res.address;
  // Bend recognition decides canonicality; non-P2PKH scripts stay null on
  // this host path, every other failure is a typed WalletError.
  if (res && res.status === 'script-invalid') return null;
  throwAddressError(res, 'p2pkhLockingScriptToAddress(script)');
}

/**
 * Compute internal-byte-order SHA-256 hex of a locking script via @bendbsv/core.
 */
export function lockingScriptHashHex(lockingScript) {
  if (!(lockingScript instanceof Uint8Array) || lockingScript.length === 0) {
    throw new WalletError('bad-argument', 'lockingScript must be non-empty Uint8Array');
  }
  return bytesToHex(unwrap(consumer.sha256(lockingScript), 'sha256(lockingScript)').digest);
}
