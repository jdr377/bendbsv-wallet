import * as consumer from '@bendbsv/core/consumer';
import { WalletError } from './wallet_runtime.mjs';
import { base58CheckDecode } from './address.mjs';

export const KEY_SCHEMES = Object.freeze({
  BRC75_V1: 'brc75-v1',
  BRC157_V1: 'brc157-v1',
});

const HARDENED_OFFSET = 0x80000000;
const XPRV_MAINNET_VERSION = [0x04, 0x88, 0xad, 0xe4];

function unwrap(res, label) {
  if (!res || res.status !== 'ok') {
    throw new WalletError(res?.status ?? 'runtime-failed', label);
  }
  return res;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function defaultRandomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}

function extractPrivateKeyFromXprv(xprv) {
  const decoded = base58CheckDecode(xprv);
  const body = decoded.body;
  if (body.length !== 78) {
    throw new WalletError('invalid-format', `expected 78-byte BIP32 xprv payload, got ${body.length}`);
  }
  for (let i = 0; i < 4; ++i) {
    if (body[i] !== XPRV_MAINNET_VERSION[i]) {
      throw new WalletError('invalid-format', 'extended key is not a mainnet xprv');
    }
  }
  if (body[45] !== 0x00) {
    throw new WalletError('invalid-format', 'BIP32 xprv private key prefix byte must be 0x00');
  }
  return body.slice(46, 78);
}

/**
 * Derive a wallet's master/identity private key from a BIP-39 mnemonic using an
 * explicitly versioned scheme so BRC-75 and BRC-157 are never confused on restore:
 *
 * - 'brc75-v1':  priv = SHA-256(BIP39_seed(mnemonic, passphrase)) via @bendbsv/core brc75KeyFromMnemonic.
 * - 'brc157-v1': priv = BIP32_master(BIP39_seed(mnemonic, passphrase)).derive("m/0'/<profileIndex>'").privKey
 *                via @bendbsv/core brc157SeedFromMnemonic + hdMaster + hdDeriveChild (BRC-157 §Root key derivation).
 */
export function deriveRootKeyFromMnemonic({
  mnemonic,
  keyScheme = KEY_SCHEMES.BRC75_V1,
  passphrase = '',
  profileIndex = 0,
} = {}) {
  if (typeof mnemonic !== 'string' || mnemonic.trim().length === 0) {
    throw new WalletError('bad-argument', 'mnemonic must be a non-empty string');
  }
  if (!Number.isInteger(profileIndex) || profileIndex < 0 || profileIndex >= HARDENED_OFFSET) {
    throw new WalletError('bad-argument', 'profileIndex must be a non-negative 31-bit integer');
  }

  const normalizedMnemonic = mnemonic.trim().replace(/\s+/g, ' ');
  let identityPriv;

  if (keyScheme === KEY_SCHEMES.BRC75_V1) {
    if (profileIndex !== 0) {
      throw new WalletError('unsupported', 'brc75-v1 does not define non-zero profileIndex; use brc157-v1 for profiles');
    }
    identityPriv = unwrap(
      consumer.brc75KeyFromMnemonic(normalizedMnemonic, passphrase),
      'brc75KeyFromMnemonic',
    ).privateKey;
  } else if (keyScheme === KEY_SCHEMES.BRC157_V1) {
    if (typeof consumer.brc157SeedFromMnemonic !== 'function') {
      throw new WalletError('unsupported', 'BRC-157 import requires a core build with brc157SeedFromMnemonic');
    }
    const seed = unwrap(
      consumer.brc157SeedFromMnemonic(normalizedMnemonic, passphrase),
      'brc157SeedFromMnemonic',
    ).seed;
    const masterXprv = unwrap(consumer.hdMaster(seed), 'hdMaster').xprv;
    const level0 = unwrap(consumer.hdDeriveChild(masterXprv, HARDENED_OFFSET + 0), "hdDeriveChild(0')").key;
    const profileXprv = unwrap(
      consumer.hdDeriveChild(level0, HARDENED_OFFSET + profileIndex),
      `hdDeriveChild(${profileIndex}')`,
    ).key;
    identityPriv = extractPrivateKeyFromXprv(profileXprv);
  } else {
    throw new WalletError('unsupported', `unsupported keyScheme '${keyScheme}' (expected 'brc75-v1' or 'brc157-v1')`);
  }

  const identityPub = unwrap(consumer.publicKeyFromPrivate(identityPriv), 'publicKeyFromPrivate(root)').publicKey;
  const hasPassphrase = typeof passphrase === 'string'
    ? passphrase.length > 0
    : (passphrase instanceof Uint8Array && passphrase.length > 0);
  return {
    keyScheme,
    profileIndex,
    identityPriv,
    identityPub,
    identityPubHex: bytesToHex(identityPub),
    ...(hasPassphrase && {
      passphraseWarning: 'A non-empty BIP-39 passphrase acts as an independent third secret that neither the mnemonic nor BRC-140 backup shares can recover.',
    }),
  };
}

/**
 * Split a 32-byte secp256k1 private key (or BRC-157 padded entropy key) into
 * BRC-140 threshold backup shares (`<x>.<y>.<threshold>.<integrity>`).
 * Draws a fresh 64-byte CSPRNG seed and fresh per-point/per-attempt tape blocks.
 */
export function splitBackupShares({
  key,
  threshold = 2,
  totalShares = 3,
  entropy = null,
} = {}) {
  if (!(key instanceof Uint8Array) || key.length !== 32) {
    throw new WalletError('bad-argument', 'key must be a 32-byte Uint8Array');
  }
  if (!Number.isInteger(threshold) || !Number.isInteger(totalShares)
      || threshold < 2 || totalShares < 2 || threshold > totalShares || totalShares > 255) {
    throw new WalletError('bad-argument', 'BRC-140 requires integer 2 <= threshold <= totalShares <= 255');
  }
  const rng = entropy?.randomBytes ? (n) => entropy.randomBytes(n) : defaultRandomBytes;
  const seed = rng(64);
  const blockCount = 2 * (threshold - 1) + 5 * totalShares;
  const tape = rng(blockCount * 32);
  const res = unwrap(
    consumer.splitRecoveryShares({ key, n: threshold, m: totalShares, seed, tape }),
    'splitRecoveryShares',
  );
  const integrityTag = res.shares[0].split('.')[3];
  return {
    shares: res.shares,
    threshold,
    totalShares,
    integrityTag,
    integrityTagNote: '4-byte HASH160 public checksum only; does not prove key ownership (BRC-140).',
  };
}

/**
 * Reconstruct a 32-byte private key from a quorum of BRC-140 backup shares.
 */
export function reconstructBackupShares(shares) {
  if (!Array.isArray(shares) || shares.length < 2) {
    throw new WalletError('bad-argument', 'at least 2 BRC-140 shares are required');
  }
  const key = unwrap(consumer.reconstructRecoveryShares(shares), 'reconstructRecoveryShares').key;
  const parts = String(shares[0]).split('.');
  return {
    key,
    threshold: Number(parts[2]),
    integrityTag: parts[3],
  };
}

/**
 * BRC-157: split 16..32-byte wallet entropy into BRC-140 shares (left-zero-padded
 * to a fixed-width 32-byte big-endian entropy key; never used for signing).
 */
export function splitEntropyBackupShares({
  entropyBytes,
  threshold = 2,
  totalShares = 3,
  entropy = null,
} = {}) {
  if (!(entropyBytes instanceof Uint8Array) || ![16, 20, 24, 28, 32].includes(entropyBytes.length)) {
    throw new WalletError('bad-argument', 'BRC-157 entropyBytes must be 16, 20, 24, 28, or 32 bytes');
  }
  const entropyKey = new Uint8Array(32);
  entropyKey.set(entropyBytes, 32 - entropyBytes.length);
  const split = splitBackupShares({ key: entropyKey, threshold, totalShares, entropy });
  return {
    ...split,
    entropyLength: entropyBytes.length,
  };
}

/**
 * BRC-157: recover entropy, identical BIP-39 mnemonic, and m/0'/<profileIndex>' root key
 * from a BRC-140 share quorum (honoring recorded entropyLength or BRC-157 fallback).
 */
export function recoverWalletFromShares({
  shares,
  entropyLength = null,
  passphrase = '',
  profileIndex = 0,
} = {}) {
  if (!Array.isArray(shares) || shares.length < 2) {
    throw new WalletError('bad-argument', 'at least 2 BRC-140 shares are required for recovery');
  }
  if (!Number.isInteger(profileIndex) || profileIndex < 0 || profileIndex >= HARDENED_OFFSET) {
    throw new WalletError('bad-argument', 'profileIndex must be a non-negative 31-bit integer');
  }
  const { key: entropyKey, integrityTag } = reconstructBackupShares(shares);
  const entropyBytes = unwrap(
    consumer.recoverEntropy(integrityTag, entropyKey, entropyLength),
    'recoverEntropy',
  ).entropy;
  const mnemonic = unwrap(
    consumer.recoverMnemonic(integrityTag, entropyKey, entropyLength),
    'recoverMnemonic',
  ).mnemonic;
  const seed = unwrap(
    consumer.seedFromRecoveryShares({ shares, width: entropyLength, passphrase }),
    'seedFromRecoveryShares',
  ).seed;
  const masterXprv = unwrap(consumer.hdMaster(seed), 'hdMaster').xprv;
  const level0 = unwrap(consumer.hdDeriveChild(masterXprv, HARDENED_OFFSET + 0), "hdDeriveChild(0')").key;
  const profileXprv = unwrap(
    consumer.hdDeriveChild(level0, HARDENED_OFFSET + profileIndex),
    `hdDeriveChild(${profileIndex}')`,
  ).key;
  const identityPriv = extractPrivateKeyFromXprv(profileXprv);
  const identityPub = unwrap(consumer.publicKeyFromPrivate(identityPriv), 'publicKeyFromPrivate(root)').publicKey;
  const hasPassphrase = typeof passphrase === 'string'
    ? passphrase.length > 0
    : (passphrase instanceof Uint8Array && passphrase.length > 0);
  return {
    keyScheme: KEY_SCHEMES.BRC157_V1,
    profileIndex,
    entropy: entropyBytes,
    entropyLength: entropyBytes.length,
    mnemonic,
    integrityTag,
    identityPriv,
    identityPub,
    identityPubHex: bytesToHex(identityPub),
    ...(hasPassphrase && {
      passphraseWarning: 'A non-empty BIP-39 passphrase acts as an independent third secret that neither the mnemonic nor BRC-140 backup shares can recover.',
    }),
  };
}

/**
 * Generate a new mnemonic-backed wallet using an explicitly versioned root-key scheme.
 *
 * - 'brc75-v1' defaults to 16 bytes (12 words); 16 or 32 bytes accepted.
 * - 'brc157-v1' defaults to 32 bytes (24 words) validated in secp256k1 [1, n-1] per BRC-157.
 */
export function generateMnemonicWallet({
  keyScheme = KEY_SCHEMES.BRC75_V1,
  entropy = null,
  entropyLength = null,
  passphrase = '',
  profileIndex = 0,
} = {}) {
  if (keyScheme !== KEY_SCHEMES.BRC75_V1 && keyScheme !== KEY_SCHEMES.BRC157_V1) {
    throw new WalletError('unsupported', `unsupported keyScheme '${keyScheme}'`);
  }
  const targetLen = entropyLength ?? (keyScheme === KEY_SCHEMES.BRC157_V1 ? 32 : 16);
  if (keyScheme === KEY_SCHEMES.BRC157_V1 && targetLen !== 32) {
    throw new WalletError('bad-argument', 'new BRC-157 wallets require 32 bytes of entropy');
  }
  if (![16, 20, 24, 28, 32].includes(targetLen)) {
    throw new WalletError('bad-argument', `invalid BIP-39 entropyLength ${targetLen}`);
  }

  const rng = entropy?.randomBytes ? (n) => entropy.randomBytes(n) : defaultRandomBytes;
  let ent = null;
  for (let attempt = 0; attempt < 16; ++attempt) {
    const candidate = rng(targetLen);
    if (!(candidate instanceof Uint8Array) || candidate.length !== targetLen) {
      throw new WalletError('bad-argument', `entropy source must return ${targetLen} bytes`);
    }
    // BRC-157 requires entropy interpreted as big-endian 32-byte scalar to lie in [1, n-1].
    const padded32 = new Uint8Array(32);
    padded32.set(candidate, 32 - candidate.length);
    const validScalar = consumer.publicKeyFromPrivate(padded32);
    if (validScalar.status === 'ok') {
      ent = candidate;
      break;
    }
  }
  if (!ent) {
    throw new WalletError('crypto-invalid', 'failed to draw valid non-zero secp256k1 entropy');
  }

  const mnemonic = unwrap(consumer.mnemonicFromEntropy(ent), 'mnemonicFromEntropy').mnemonic;
  const derived = deriveRootKeyFromMnemonic({ mnemonic, keyScheme, passphrase, profileIndex });
  return {
    ...derived,
    mnemonic,
    entropyLength: ent.length,
  };
}
