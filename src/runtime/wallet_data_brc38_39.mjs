/**
 * BRC-38 (User Wallet Data Format) & BRC-39 (Encrypted Wallet Data Format `WDAT`)
 * runtime exporter and importer backed authoritatively by Bend (`@bendbsv/core/consumer`
 * OP_WALLET_DATA = 79) and zero-dependency RFC 9106 Argon2id (`./argon2id.mjs`).
 *
 * Security & interoperability invariants:
 *   - BRC-38 document validation, RFC 8785 canonicalization, and §6 export selection
 *     execute in pure Bend (`brc38Validate`, `brc38ValidatedCanonical`, `brc38SelectExport`).
 *   - BRC-39 header validation (`brc39ParseHeader`) runs STRICTLY BEFORE Argon2id key
 *     derivation, refusing hostile §11.1 headers with ZERO KDF work.
 *   - Password is NFC-normalized and UTF-8 encoded without trimming or case folding (§4.2).
 *   - AES-256-GCM sealing/opening and post-open BRC-38 validation execute in pure Bend
 *     (`brc39SealEnvelope`, `brc39OpenEnvelope`); plaintext is never applied until valid.
 *   - Weak-password warning (`BRC-0039-R024`) is surfaced on every BRC-39 export; no
 *     password hints are ever embedded in the file.
 */
import crypto from 'node:crypto';
import * as consumer from '@bendbsv/core/consumer';
import { argon2id, normalizeBrc39Password } from './argon2id.mjs';
import { WalletError } from './wallet_runtime.mjs';

const utf8Dec = new TextDecoder('utf-8', { fatal: true });

export const BRC38_FILE_EXTENSION = '.brc38.json';
export const BRC39_DEFAULT_FILENAME = 'wallet.brc39';
export const BRC39_MEDIA_TYPE = 'application/vnd.brc39.wallet';
export const BRC39_CANONICAL_DEFAULTS = Object.freeze({
  iterations: 7,
  memoryKiB: 131072,
  parallelism: 1,
  hashLength: 32,
  saltLength: 32,
  nonceLength: 32,
});

/**
 * BRC-39 §12 (BRC-0039-R024): warn users that weak passwords materially weaken the
 * encrypted export file and encourage long passphrases.
 */
export function assessBrc39PasswordStrength(password) {
  if (typeof password !== 'string') {
    throw new WalletError('bad-argument', 'BRC-39 password must be a Unicode string');
  }
  const bytes = normalizeBrc39Password(password);
  const distinctChars = new Set([...password]).size;
  const isWeak = bytes.length < 16 || distinctChars < 8;
  return {
    isWeak,
    byteLength: bytes.length,
    warning: isWeak
      ? 'Weak password: short or low-entropy passwords materially weaken a wallet.brc39 file against offline guessing. Use a long, unique passphrase.'
      : 'Notice: weak passwords materially weaken encrypted wallet exports. Keep this long passphrase secret and do not store password hints alongside wallet.brc39.',
  };
}

/**
 * Export a single user's Wallet Toolbox dataset as canonical UTF-8 JCS BRC-38 JSON.
 * Pure Bend performs §6 selection (when `sourceSnapshot` + `userId` are given),
 * §4–§9 validation, §8 PK sorting, and RFC 8785 canonical emission.
 */
export function exportBrc38Document({
  document = null,
  sourceSnapshot = null,
  userId = null,
  exportedAt = null,
  bend = consumer,
} = {}) {
  let rawDoc;
  if (sourceSnapshot !== null) {
    if (userId === null || userId === undefined) {
      throw new WalletError('bad-argument', 'userId is required when exporting from sourceSnapshot');
    }
    const srcText = typeof sourceSnapshot === 'string' ? sourceSnapshot : JSON.stringify(sourceSnapshot);
    const sel = bend.brc38SelectExport(srcText, userId);
    if (sel.status !== 'ok') {
      throw new WalletError(sel.status, `BRC-38 export selection failed (${sel.status})`);
    }
    const parsed = JSON.parse(sel.canonical);
    const full = {
      brc: 38,
      title: 'User Wallet Data Format',
      formatVersion: 1,
      exportedAt: exportedAt ?? new Date().toISOString(),
      sourceStorage: parsed.sourceStorage,
      user: parsed.user,
      tables: parsed.tables,
    };
    rawDoc = JSON.stringify(full);
  } else if (document !== null) {
    rawDoc = typeof document === 'string' ? document : JSON.stringify(document);
  } else {
    throw new WalletError('bad-argument', 'exportBrc38Document requires document or sourceSnapshot');
  }

  const res = bend.brc38ValidatedCanonical(rawDoc);
  if (res.status !== 'ok') {
    throw new WalletError(res.status, `BRC-38 validation/canonicalization failed (${res.status})`);
  }
  return {
    canonical: res.canonical,
    bytes: res.bytes,
    filename: `wallet${BRC38_FILE_EXTENSION}`,
    mediaType: 'application/json',
  };
}

/**
 * Validate a BRC-38 document through Bend before invoking an optional atomic storage importer.
 */
export function importBrc38Document(input, { applyAtomic = null, bend = consumer } = {}) {
  const res = bend.brc38Validate(input);
  if (res.status !== 'ok') {
    throw new WalletError(res.status, `BRC-38 document validation failed (${res.status})`);
  }
  const text = typeof input === 'string' ? input : utf8Dec.decode(input);
  const document = JSON.parse(text);
  if (typeof applyAtomic === 'function') {
    applyAtomic(document);
  }
  return { document, canonical: text };
}

/**
 * BRC-39 §7 Export Procedure:
 *   1. Validate & canonicalize inner BRC-38 UTF-8 JSON via Bend.
 *   2. NFC-normalize & UTF-8-encode password (no trimming or folding).
 *   3. Generate fresh random 32-byte salt and 32-byte nonce (unless caller supplies fixed test vectors).
 *   4. Derive 32-byte key via RFC 9106 Argon2id.
 *   5. Validate parameters/BRC-38 & seal WDAT header + AES-256-GCM in pure Bend.
 */
export function exportBrc39Wallet({
  document = null,
  sourceSnapshot = null,
  userId = null,
  exportedAt = null,
  password,
  salt = null,
  nonce = null,
  iterations = BRC39_CANONICAL_DEFAULTS.iterations,
  memoryKiB = BRC39_CANONICAL_DEFAULTS.memoryKiB,
  parallelism = BRC39_CANONICAL_DEFAULTS.parallelism,
  entropy = null,
  kdf = argon2id,
  bend = consumer,
} = {}) {
  const passwordAssessment = assessBrc39PasswordStrength(password);
  const exported = exportBrc38Document({ document, sourceSnapshot, userId, exportedAt, bend });

  const saltBytes = salt ?? (entropy ? entropy.randomBytes(32) : new Uint8Array(crypto.randomBytes(32)));
  const nonceBytes = nonce ?? (entropy ? entropy.randomBytes(32) : new Uint8Array(crypto.randomBytes(32)));
  const passwordBytes = normalizeBrc39Password(password);
  const key = kdf({
    password: passwordBytes,
    salt: saltBytes,
    iterations,
    memoryKiB,
    parallelism,
    hashLength: 32,
  });

  const sealed = bend.brc39SealEnvelope({
    plaintext: exported.bytes,
    key,
    salt: saltBytes,
    nonce: nonceBytes,
    iterations,
    memoryKiB,
    parallelism,
    validateBrc38: true,
  });
  if (sealed.status !== 'ok') {
    throw new WalletError(sealed.status, `BRC-39 sealing failed (${sealed.status})`);
  }
  return {
    envelope: sealed.envelope,
    filename: BRC39_DEFAULT_FILENAME,
    mediaType: BRC39_MEDIA_TYPE,
    passwordAssessment,
    canonicalPlaintext: exported.canonical,
  };
}

/**
 * BRC-39 §8 Import Procedure:
 *   1. Parse & validate 33-byte WDAT header + §11.1 resource limits in pure Bend BEFORE KDF.
 *   2. NFC-normalize & UTF-8-encode password (no trimming or folding).
 *   3. Derive 32-byte key from exact header salt & Argon2id parameters.
 *   4. Authenticate AES-256-GCM & validate inner BRC-38 document in pure Bend.
 *   5. Invoke optional atomic storage importer ONLY after full validation succeeds.
 */
export function importBrc39Wallet(envelopeBytes, {
  password,
  applyAtomic = null,
  kdf = argon2id,
  bend = consumer,
} = {}) {
  if (!(envelopeBytes instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'envelopeBytes must be a Uint8Array');
  }
  if (typeof password !== 'string') {
    throw new WalletError('bad-argument', 'password must be a Unicode string');
  }
  // Pre-derivation header validation (ZERO KDF work on hostile/malformed files)
  const parsed = bend.brc39ParseHeader(envelopeBytes);
  if (parsed.status !== 'ok') {
    throw new WalletError(parsed.status, `BRC-39 header validation failed pre-derivation (${parsed.status})`);
  }
  const h = parsed.header;
  const passwordBytes = normalizeBrc39Password(password);
  const key = kdf({
    password: passwordBytes,
    salt: h.salt,
    iterations: h.iterations,
    memoryKiB: h.memoryKiB,
    parallelism: h.parallelism,
    hashLength: h.hashLength,
  });
  const opened = bend.brc39OpenEnvelope(envelopeBytes, key, { validateBrc38: true });
  if (opened.status !== 'ok') {
    throw new WalletError(opened.status, `BRC-39 open/validation failed (${opened.status})`);
  }
  const text = utf8Dec.decode(opened.plaintext);
  const document = JSON.parse(text);
  if (typeof applyAtomic === 'function') {
    applyAtomic(document);
  }
  return {
    document,
    header: h,
    plaintext: text,
    plaintextBytes: opened.plaintext,
  };
}
