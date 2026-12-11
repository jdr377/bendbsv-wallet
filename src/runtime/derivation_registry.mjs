import * as consumer from '@bendbsv/core/consumer';
import { WalletError } from './wallet_runtime.mjs';
import { lockingScriptHashHex } from './address.mjs';

export const BRC29_PROTOCOL = '3241645161d8';
export const BRC29_SECURITY_LEVEL = 2;
export const BRC155_RECEIVE_PREFIX = 'recv';
export const BRC155_CHANGE_PREFIX = 'chg';
export const REGISTRY_SCHEMA_VERSION = 1;
export const BACKUP_SCHEMA = 'bendbsv-wallet-backup-v1';

const ONE_PRIV = new Uint8Array(32);
ONE_PRIV[31] = 1;

let _anyonePubCache = null;

/**
 * Canonical BRC-43 'anyone' public key (secp256k1 generator G = 1*G), derived via @bendbsv/core.
 */
export function getAnyonePublicKey() {
  if (!_anyonePubCache) {
    const res = consumer.publicKeyFromPrivate(ONE_PRIV);
    if (!res || res.status !== 'ok') {
      throw new WalletError(res?.status ?? 'runtime-failed', 'publicKeyFromPrivate(1)');
    }
    _anyonePubCache = res.publicKey;
  }
  return _anyonePubCache.slice();
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new WalletError('invalid-format', 'invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; ++i) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function outpointKey(txidOrHex, vout) {
  const txidHex = typeof txidOrHex === 'string'
    ? txidOrHex.toLowerCase()
    : bytesToHex(txidOrHex);
  return `${txidHex}.${Number(vout)}`;
}

/**
 * Create a clean, copy-isolated empty derivation registry.
 */
export function createEmptyRegistry({
  keyScheme = 'brc75-v1',
  profileIndex = 0,
  network = 'mainnet',
  identityPubHex = null,
} = {}) {
  return {
    schema: REGISTRY_SCHEMA_VERSION,
    keyScheme,
    profileIndex,
    network,
    identityPubHex,
    nextReceiveIndex: 0,
    nextChangeIndex: 0,
    receiveEntries: [],
    changeEntries: [],
    brc29Payments: [],
    outpointDerivations: {},
    scriptDerivations: {},
  };
}

export function cloneRegistry(reg) {
  return structuredClone(reg);
}

/**
 * Extract or initialize the derivation registry from a WalletStore metadata object.
 */
export function readRegistryFromMetadata(metadata, defaults = {}) {
  if (metadata && typeof metadata === 'object' && metadata.registry) {
    const r = metadata.registry;
    if (r.schema !== REGISTRY_SCHEMA_VERSION) {
      throw new WalletError('invalid-format', `unsupported derivation registry schema ${r.schema}`);
    }
    return cloneRegistry({
      ...createEmptyRegistry(defaults),
      ...r,
      receiveEntries: Array.isArray(r.receiveEntries) ? r.receiveEntries : [],
      changeEntries: Array.isArray(r.changeEntries) ? r.changeEntries : [],
      brc29Payments: Array.isArray(r.brc29Payments) ? r.brc29Payments : [],
      outpointDerivations: r.outpointDerivations && typeof r.outpointDerivations === 'object' ? r.outpointDerivations : {},
      scriptDerivations: r.scriptDerivations && typeof r.scriptDerivations === 'object' ? r.scriptDerivations : {},
    });
  }
  return createEmptyRegistry(defaults);
}

export function writeRegistryToMetadata(existingMetadata, registry) {
  const base = existingMetadata && typeof existingMetadata === 'object'
    ? structuredClone(existingMetadata)
    : {};
  base.registry = cloneRegistry(registry);
  return base;
}

/**
 * Build a deterministic BRC-155 receive or change derivation descriptor.
 * Uses protocol '3241645161d8' + counterparty 'anyone' so wallet.internalizeAction
 * ('wallet-payment') verifies both pull deposits and recovered change outputs natively.
 */
export function makeIndexedDerivation(role, index) {
  if (role !== 'receive' && role !== 'change') {
    throw new WalletError('bad-argument', `invalid indexed derivation role '${role}'`);
  }
  if (!Number.isInteger(index) || index < 0) {
    throw new WalletError('bad-argument', 'derivation index must be a non-negative integer');
  }
  const derivationPrefix = role === 'receive' ? BRC155_RECEIVE_PREFIX : BRC155_CHANGE_PREFIX;
  const derivationSuffix = String(index);
  return {
    role,
    index,
    securityLevel: BRC29_SECURITY_LEVEL,
    protocolName: BRC29_PROTOCOL,
    derivationPrefix,
    derivationSuffix,
    keyId: `${derivationPrefix} ${derivationSuffix}`,
    counterparty: 'anyone',
    counterpartyHex: bytesToHex(getAnyonePublicKey()),
  };
}

/**
 * Build a BRC-29 push-payment derivation descriptor from explicit sender metadata.
 */
export function makeBrc29PaymentDerivation({
  senderIdentityKey,
  derivationPrefix,
  derivationSuffix,
}) {
  const cpHex = typeof senderIdentityKey === 'string'
    ? senderIdentityKey.toLowerCase()
    : bytesToHex(senderIdentityKey);
  if (cpHex.length !== 66) {
    throw new WalletError('bad-argument', 'senderIdentityKey must be a 33-byte compressed public key');
  }
  return {
    role: 'brc29-payment',
    index: null,
    securityLevel: BRC29_SECURITY_LEVEL,
    protocolName: BRC29_PROTOCOL,
    derivationPrefix: String(derivationPrefix),
    derivationSuffix: String(derivationSuffix),
    keyId: `${derivationPrefix} ${derivationSuffix}`,
    counterparty: 'explicit',
    counterpartyHex: cpHex,
  };
}

/**
 * Convert a persisted derivation record into a KeyProvider.signInput `derivation` argument.
 */
export function toSignerDerivation(record) {
  if (!record) return null;
  let counterparty;
  if (record.counterparty === 'anyone') counterparty = 'anyone';
  else if (record.counterparty === 'self') counterparty = 'self';
  else if (typeof record.counterpartyHex === 'string' && record.counterpartyHex.length === 66) {
    counterparty = hexToBytes(record.counterpartyHex);
  } else {
    throw new WalletError('invalid-format', 'derivation record missing valid counterparty');
  }
  return {
    securityLevel: Number(record.securityLevel ?? BRC29_SECURITY_LEVEL),
    protocolName: String(record.protocolName ?? BRC29_PROTOCOL),
    keyId: String(record.keyId),
    counterparty,
  };
}

/**
 * Index a derivation record by locking script hash and (optionally) outpoint.
 */
export function registerDerivationRecord(registry, { lockingScript, outpoint = null, derivation }) {
  const scriptHex = typeof lockingScript === 'string' ? lockingScript.toLowerCase() : bytesToHex(lockingScript);
  const scriptHash = typeof lockingScript === 'string'
    ? lockingScriptHashHex(hexToBytes(scriptHex))
    : lockingScriptHashHex(lockingScript);
  const entry = {
    ...derivation,
    lockingScriptHex: scriptHex,
    scriptHashHex: scriptHash,
  };
  registry.scriptDerivations[scriptHash] = entry;
  if (outpoint) {
    registry.outpointDerivations[outpoint] = entry;
  }
  return entry;
}

/**
 * Look up the signing derivation for a UTXO by exact outpoint first, then by lockingScript hash.
 */
export function lookupDerivationForOutput(registry, { txid, vout, lockingScript }) {
  if (!registry) return null;
  if (txid != null && vout != null) {
    const byOutpoint = registry.outpointDerivations?.[outpointKey(txid, vout)];
    if (byOutpoint) return byOutpoint;
  }
  if (lockingScript instanceof Uint8Array && lockingScript.length > 0) {
    const sh = lockingScriptHashHex(lockingScript);
    const byScript = registry.scriptDerivations?.[sh];
    if (byScript) return byScript;
  }
  return null;
}

/**
 * Build a versioned, private-key-free backup bundle containing all metadata needed for
 * exact deterministic recovery (keyScheme, profileIndex, BRC-155 counters, BRC-29 sender metadata).
 */
export function buildBackupBundle(registry, { identityPubHex, keyScheme, profileIndex = 0, network = 'mainnet' }) {
  return {
    schema: BACKUP_SCHEMA,
    createdAt: new Date().toISOString(),
    keyScheme: registry.keyScheme ?? keyScheme,
    profileIndex: registry.profileIndex ?? profileIndex,
    network: registry.network ?? network,
    identityPubHex: identityPubHex.toLowerCase(),
    nextReceiveIndex: Number(registry.nextReceiveIndex ?? 0),
    nextChangeIndex: Number(registry.nextChangeIndex ?? 0),
    receiveEntries: structuredClone(registry.receiveEntries ?? []),
    changeEntries: structuredClone(registry.changeEntries ?? []),
    brc29Payments: structuredClone(registry.brc29Payments ?? []),
  };
}

/**
 * Validate a backup bundle against the active wallet's identity public key and keyScheme.
 */
export function validateBackupBundle(bundle, { expectedIdentityPubHex, expectedKeyScheme = null } = {}) {
  if (!bundle || typeof bundle !== 'object' || bundle.schema !== BACKUP_SCHEMA) {
    throw new WalletError('invalid-format', `expected backup schema '${BACKUP_SCHEMA}'`);
  }
  if (typeof bundle.identityPubHex !== 'string' || bundle.identityPubHex.length !== 66) {
    throw new WalletError('invalid-format', 'backup missing valid 33-byte identityPubHex');
  }
  if (expectedIdentityPubHex && bundle.identityPubHex.toLowerCase() !== expectedIdentityPubHex.toLowerCase()) {
    throw new WalletError(
      'wrong-recipient',
      `backup identityPubHex ${bundle.identityPubHex} does not match active wallet ${expectedIdentityPubHex}`,
    );
  }
  if (expectedKeyScheme && bundle.keyScheme && bundle.keyScheme !== expectedKeyScheme) {
    throw new WalletError(
      'invalid-format',
      `backup keyScheme '${bundle.keyScheme}' does not match wallet keyScheme '${expectedKeyScheme}'`,
    );
  }
  if (!Number.isInteger(bundle.nextReceiveIndex) || bundle.nextReceiveIndex < 0) {
    throw new WalletError('invalid-format', 'backup nextReceiveIndex must be a non-negative integer');
  }
  if (!Number.isInteger(bundle.nextChangeIndex) || bundle.nextChangeIndex < 0) {
    throw new WalletError('invalid-format', 'backup nextChangeIndex must be a non-negative integer');
  }
  return true;
}

/** Discovery telemetry can throttle scans without controlling the state transition. */
export async function notifyDiscovery(callback, detail) {
  try {
    await callback?.(detail);
  } catch {
    // Telemetry must not abort a committed or retryable discovery step.
  }
}
