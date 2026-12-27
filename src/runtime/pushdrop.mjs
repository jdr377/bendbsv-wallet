import * as defaultConsumer from '@bendbsv/core/consumer';
import { WalletError } from './wallet_runtime.mjs';

/**
 * BRC-48 Pay to Push Drop helpers backed by pure Bend (`@bendbsv/core/consumer`,
 * OP_SCRIPT sub-ops 20..24 + OP_SIGHASH).
 *
 * - Locking script: `<field_0> ... <field_{N-1}> OP_DROP/OP_2DROP... <pubKey> OP_CHECKSIG`
 * - Recognizer accepts both BRC-48 spec order (`OP_DROP OP_2DROP*`) and
 *   `@bsv/sdk` order (`OP_2DROP* OP_DROP`), enforces exact field drop count
 *   and secp256k1 on-curve public key membership.
 * - Each PushDrop token output MUST lock at least 1 satoshi.
 * - Unlocking script: single `<DER || sighash_byte>` push.
 */

function unwrap(res, label) {
  if (!res || res.status !== 'ok') {
    throw new WalletError(res?.status ?? 'runtime-failed', label);
  }
  return res;
}

function resolveBend(options) {
  return options?.bend ?? defaultConsumer;
}

function assertFieldArray(fields, fnName) {
  if (!Array.isArray(fields)) {
    throw new WalletError('bad-argument', `${fnName} requires Uint8Array[]`);
  }
  for (const f of fields) {
    if (!(f instanceof Uint8Array)) {
      throw new WalletError('bad-argument', `${fnName} requires every field to be Uint8Array`);
    }
  }
}

export function encodePushDropLock(publicKey, fields, options = {}) {
  if (!(publicKey instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'encodePushDropLock requires Uint8Array publicKey');
  }
  assertFieldArray(fields, 'encodePushDropLock');
  const bend = resolveBend(options);
  return unwrap(bend.pushDropLockEncode(publicKey, fields), 'pushDropLockEncode').script;
}

export function decodePushDropLock(script, options = {}) {
  if (!(script instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'decodePushDropLock requires Uint8Array script');
  }
  const bend = resolveBend(options);
  const res = unwrap(bend.pushDropLockDecode(script), 'pushDropLockDecode');
  return { publicKey: res.publicKey, fields: res.fields };
}

export function validatePushDropOutput(satoshis, script, options = {}) {
  if (typeof satoshis !== 'bigint' && !Number.isSafeInteger(satoshis)) {
    throw new WalletError('bad-argument', 'validatePushDropOutput requires bigint or safe integer satoshis');
  }
  const sat = typeof satoshis === 'bigint' ? satoshis : BigInt(satoshis);
  if (sat < 0n) {
    throw new WalletError('bad-argument', 'satoshis must be non-negative');
  }
  if (!(script instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'validatePushDropOutput requires Uint8Array script');
  }
  const bend = resolveBend(options);
  const res = unwrap(bend.pushDropValidateOutput(sat, script), 'pushDropValidateOutput');
  return { publicKey: res.publicKey, fields: res.fields };
}

export function encodePushDropUnlock(derSignature, sighashType = 0x41, options = {}) {
  if (!(derSignature instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'encodePushDropUnlock requires Uint8Array derSignature');
  }
  if (!Number.isInteger(sighashType) || sighashType < 0 || sighashType > 255) {
    throw new WalletError('bad-argument', 'encodePushDropUnlock requires byte sighashType (0..255)');
  }
  const bend = resolveBend(options);
  return unwrap(bend.pushDropUnlockEncode(derSignature, sighashType), 'pushDropUnlockEncode').script;
}

export function decodePushDropUnlock(script, options = {}) {
  if (!(script instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'decodePushDropUnlock requires Uint8Array script');
  }
  const bend = resolveBend(options);
  const res = unwrap(bend.pushDropUnlockDecode(script), 'pushDropUnlockDecode');
  return { sighashType: res.sighashType, signature: res.signature };
}

export async function signPushDropInput(params, options = {}) {
  if (!params || typeof params !== 'object') {
    throw new WalletError('bad-argument', 'signPushDropInput requires params object');
  }
  const {
    rawTx,
    inputIndex,
    sourceSatoshis,
    lockingScript,
    sighashScope = 0x41,
    signDigest,
  } = params;
  if (!(rawTx instanceof Uint8Array) || !Number.isInteger(inputIndex) || inputIndex < 0) {
    throw new WalletError('bad-argument', 'signPushDropInput requires rawTx and non-negative inputIndex');
  }
  if (typeof signDigest !== 'function') {
    throw new WalletError('bad-argument', 'signPushDropInput requires signDigest callback');
  }
  const sat = typeof sourceSatoshis === 'bigint' ? sourceSatoshis : BigInt(sourceSatoshis);
  const validated = validatePushDropOutput(sat, lockingScript, options);
  const bend = resolveBend(options);
  const digest = unwrap(
    bend.sighashDigest(rawTx, {
      inputIndex,
      sourceSatoshis: sat,
      subscript: lockingScript,
      sighashScope,
    }),
    'sighashDigest',
  ).digest;
  const derSignature = await signDigest(digest);
  const unlockingScript = encodePushDropUnlock(derSignature, sighashScope, options);
  return {
    unlockingScript,
    digest,
    signature: derSignature,
    sighashType: sighashScope,
    publicKey: validated.publicKey,
    fields: validated.fields,
  };
}
