import * as defaultConsumer from '@bendbsv/core/consumer';
import { WalletError } from './wallet_runtime.mjs';

/**
 * BRC-36 (Format for Bitcoin Outpoints) and BRC-37 (Basket and Custom
 * Instructions Extension) helpers backed by pure Bend (`@bendbsv/core/consumer`,
 * OP_BRC36_CODEC = 27 and OP_BRC36_VERIFY = 28).
 *
 * - `txid` is always 32 bytes in internal (wire) byte order; portable BRC-36/37
 *   binary and JSON codecs automatically reverse to/from display order.
 * - `validateBrc36Structure` verifies Atomic BEEF parsing, subject TXID,
 *   output index, satoshis, and optional lockingScript offline (no chain headers).
 * - `verifyBrc36*` and `verifyBrc37Json` verify full SPV ancestry and creation
 *   authenticity against caller-supplied authenticated chain headers/anchor;
 *   current UTXO unspent status requires external chain/overlay evidence.
 * - `customInstructions` is preserved verbatim with zero universal schema.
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

function normalizeSats(v, label) {
  if (typeof v === 'bigint') return v;
  if (Number.isSafeInteger(v) && v >= 0) return BigInt(v);
  throw new WalletError('bad-argument', `${label} requires non-negative bigint or safe integer satoshis`);
}

function normalizeBrc36Record(record, label) {
  if (!record || typeof record !== 'object') {
    throw new WalletError('bad-argument', `${label} requires record object`);
  }
  return {
    txid: record.txid,
    vout: record.vout,
    satoshis: normalizeSats(record.satoshis, label),
    lockingScript: record.lockingScript ?? null,
    tx: record.tx,
  };
}

export function encodeBrc36Binary(record, options = {}) {
  const bend = resolveBend(options);
  return unwrap(bend.brc36EncodeBinary(normalizeBrc36Record(record, 'encodeBrc36Binary')), 'brc36EncodeBinary').bytes;
}

export function decodeBrc36Binary(bytes, options = {}) {
  const bend = resolveBend(options);
  return unwrap(bend.brc36DecodeBinary(bytes), 'brc36DecodeBinary').record;
}

export function encodeBrc36Json(record, options = {}) {
  const bend = resolveBend(options);
  return unwrap(bend.brc36EncodeJson(normalizeBrc36Record(record, 'encodeBrc36Json')), 'brc36EncodeJson').json;
}

export function decodeBrc36Json(json, options = {}) {
  const bend = resolveBend(options);
  return unwrap(bend.brc36DecodeJson(json), 'brc36DecodeJson').record;
}

export function validateBrc36Structure(record, options = {}) {
  const bend = resolveBend(options);
  return unwrap(
    bend.brc36ValidateStructure(normalizeBrc36Record(record, 'validateBrc36Structure')),
    'brc36ValidateStructure',
  ).outpoint;
}

export function verifyBrc36Binary(bytes, spvOptions, options = {}) {
  const bend = resolveBend(options);
  return unwrap(bend.brc36VerifyBinary(bytes, spvOptions), 'brc36VerifyBinary').outpoint;
}

export function verifyBrc36Json(json, spvOptions, options = {}) {
  const bend = resolveBend(options);
  return unwrap(bend.brc36VerifyJson(json, spvOptions), 'brc36VerifyJson').outpoint;
}

export function encodeBrc37Json(record, options = {}) {
  if (!record || typeof record !== 'object') {
    throw new WalletError('bad-argument', 'encodeBrc37Json requires record object');
  }
  const bend = resolveBend(options);
  return unwrap(
    bend.brc37EncodeJson({
      ...normalizeBrc36Record(record, 'encodeBrc37Json'),
      basket: record.basket,
      customInstructions: record.customInstructions ?? null,
    }),
    'brc37EncodeJson',
  ).json;
}

export function decodeBrc37Json(json, options = {}) {
  const bend = resolveBend(options);
  return unwrap(bend.brc37DecodeJson(json), 'brc37DecodeJson').record;
}

export function verifyBrc37Json(json, spvOptions, options = {}) {
  const bend = resolveBend(options);
  return unwrap(bend.brc37VerifyJson(json, spvOptions), 'brc37VerifyJson').outpoint;
}
