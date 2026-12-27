/**
 * Browser-safe wallet runtime wrappers for:
 *   - BRC-30: Transaction Extended Format (EF) codec, offline validation, SPV BEEF cross-check
 *   - BRC-45: UTXO Token Transfer verification (outpoint identity, single-spend, Script, SPV)
 *   - BRC-158: Outpoint BEEF (0x16a7beef, V1/V2, non-ancestor bags, profile requiredTxids)
 *   - BRC-233: Subject BEEF (0x5709beef, strict V2-only, non-ancestor bags, profile requiredTxids)
 *
 * Every protocol decision executes in pure Bend through `@bendbsv/core`.
 */
import { consumer as defaultCore } from '@bendbsv/core';
import { WalletError } from './wallet_runtime.mjs';

function resolveCore(options) {
  return options?.core ?? defaultCore;
}

function unwrap(res, op, code = 'ERR_PROTOCOL_FAILED') {
  if (!res || res.status !== 'ok') {
    throw new WalletError(code, `${op} failed: ${res?.status ?? 'invalid-result'}`, { status: res?.status });
  }
  return res;
}

// --- BRC-30 ---

export function isExtendedFormatTransaction(bytes, options = {}) {
  const res = unwrap(resolveCore(options).isEfTransaction(bytes), 'isEfTransaction');
  return res.isEf;
}

export function encodeExtendedTransaction(rawTx, sources, options = {}) {
  const res = unwrap(resolveCore(options).efEncode(rawTx, sources), 'efEncode');
  return res.bytes;
}

export function decodeExtendedTransaction(efBytes, options = {}) {
  const res = unwrap(resolveCore(options).efDecode(efBytes), 'efDecode');
  return { txid: res.txid, rawTx: res.rawTx, sources: res.sources };
}

function withBsvDefaults(opts, core) {
  const base = opts ?? {};
  return base.flags === undefined ? { ...base, flags: core.scriptFlags?.forkId ?? 1 } : base;
}

export function validateExtendedTransactionOffline(efBytes, scriptOptions = {}, options = {}) {
  const core = resolveCore(options);
  const res = unwrap(core.efValidateOffline(efBytes, withBsvDefaults(scriptOptions, core)), 'efValidateOffline');
  return {
    txid: res.txid,
    inputTotal: res.inputTotal,
    outputTotal: res.outputTotal,
    fee: res.fee,
    inputCount: res.inputCount,
    outputCount: res.outputCount,
  };
}

export function verifyExtendedTransactionAgainstBeef(efBytes, beefBytes, spvOptions = {}, options = {}) {
  const core = resolveCore(options);
  const res = unwrap(core.efVerifyAgainstBeef(efBytes, beefBytes, withBsvDefaults(spvOptions, core)), 'efVerifyAgainstBeef');
  return {
    txid: res.txid,
    inputTotal: res.inputTotal,
    outputTotal: res.outputTotal,
    fee: res.fee,
    inputCount: res.inputCount,
    outputCount: res.outputCount,
  };
}

// --- BRC-45 ---

export function verifyUtxoTokenTransfer(args, options = {}) {
  const core = resolveCore(options);
  const res = unwrap(core.verifyUtxoTokenTransfer(withBsvDefaults(args, core)), 'verifyUtxoTokenTransfer');
  return {
    tokenTxid: res.tokenTxid,
    tokenVout: res.tokenVout,
    spentSatoshis: res.spentSatoshis,
    spendingTxid: res.spendingTxid,
    outputCount: res.outputCount,
    fee: res.fee,
  };
}

// --- BRC-158 ---

export function isOutpointBeef(bytes, options = {}) {
  const res = unwrap(resolveCore(options).isOutpointBeefPrefix(bytes), 'isOutpointBeefPrefix');
  return res.isOutpointBeef;
}

export function encodeOutpointBeef(txid, vout, beefBytes, options = {}) {
  const res = unwrap(resolveCore(options).outpointBeefEncode(txid, vout, beefBytes), 'outpointBeefEncode');
  return res.bytes;
}

export function decodeOutpointBeef(bytes, options = {}) {
  const res = unwrap(resolveCore(options).outpointBeefDecode(bytes), 'outpointBeefDecode');
  return { txid: res.txid, vout: res.vout, bodyVersion: res.bodyVersion, beef: res.beef };
}

export function verifyOutpointBeef(bytes, spvOptions = {}, options = {}) {
  const res = unwrap(resolveCore(options).outpointBeefVerify(bytes, spvOptions), 'outpointBeefVerify');
  return { txid: res.txid, vout: res.vout, satoshis: res.satoshis, lockingScript: res.lockingScript };
}

// --- BRC-233 ---

export function encodeSubjectBeef(txid, beefV2Bytes, options = {}) {
  const res = unwrap(resolveCore(options).subjectBeefEncode(txid, beefV2Bytes), 'subjectBeefEncode');
  return res.bytes;
}

export function decodeSubjectBeef(bytes, options = {}) {
  const res = unwrap(resolveCore(options).subjectBeefDecode(bytes), 'subjectBeefDecode');
  return { txid: res.txid, bodyVersion: res.bodyVersion, beef: res.beef };
}

export function verifySubjectBeef(bytes, spvOptions = {}, options = {}) {
  const res = unwrap(resolveCore(options).subjectBeefVerify(bytes, spvOptions), 'subjectBeefVerify');
  return { txid: res.txid, rawTx: res.rawTx };
}
