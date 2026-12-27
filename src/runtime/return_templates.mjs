import * as defaultConsumer from '@bendbsv/core/consumer';
import { WalletError } from './wallet_runtime.mjs';

/**
 * BRC-18 (False Return: `OP_FALSE OP_RETURN <data>...`) and
 * BRC-19 (Pay to True Return: `OP_TRUE OP_RETURN <data>...`, >= 1 satoshi)
 * helpers backed by pure Bend (`@bendbsv/core/consumer`, OP_SCRIPT sub-ops 15..19).
 *
 * - BRC-18 outputs are non-spendable data records; miners may prune them.
 * - BRC-19 outputs are spendable by anyone and MUST lock at least 1 satoshi.
 * - Empty field `[]` encodes as `OP_0` (`0x00`), distinct from 1-byte `[0x00]`
 *   which encodes as `0x01 0x00` (BIP-62 MINIMALDATA).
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

export function encodeFalseReturn(fields, options = {}) {
  assertFieldArray(fields, 'encodeFalseReturn');
  const bend = resolveBend(options);
  return unwrap(bend.falseReturnEncode(fields), 'falseReturnEncode').script;
}

export function decodeFalseReturn(script, options = {}) {
  if (!(script instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'decodeFalseReturn requires Uint8Array');
  }
  const bend = resolveBend(options);
  return unwrap(bend.falseReturnDecode(script), 'falseReturnDecode').fields;
}

export function encodeTrueReturn(fields, options = {}) {
  assertFieldArray(fields, 'encodeTrueReturn');
  const bend = resolveBend(options);
  return unwrap(bend.trueReturnEncode(fields), 'trueReturnEncode').script;
}

export function decodeTrueReturn(script, options = {}) {
  if (!(script instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'decodeTrueReturn requires Uint8Array');
  }
  const bend = resolveBend(options);
  return unwrap(bend.trueReturnDecode(script), 'trueReturnDecode').fields;
}

export function validateTrueReturnOutput(satoshis, script, options = {}) {
  if (typeof satoshis !== 'bigint' && !Number.isSafeInteger(satoshis)) {
    throw new WalletError('bad-argument', 'validateTrueReturnOutput requires bigint or safe integer satoshis');
  }
  const sat = typeof satoshis === 'bigint' ? satoshis : BigInt(satoshis);
  if (sat < 0n) {
    throw new WalletError('bad-argument', 'satoshis must be non-negative');
  }
  if (!(script instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'validateTrueReturnOutput requires Uint8Array script');
  }
  const bend = resolveBend(options);
  return unwrap(bend.trueReturnValidateOutput(sat, script), 'trueReturnValidateOutput').fields;
}
