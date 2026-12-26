import * as defaultConsumer from '@bendbsv/core/consumer';
import { WalletError } from './wallet_runtime.mjs';

/**
 * BRC-14 Script representation helpers (Binary, Hex, ASM, SASM).
 *
 * Every format conversion delegates to the pure-Bend codecs in
 * `@bendbsv/core/consumer` (`scriptHexEncode`, `scriptHexDecode`, `asmEncode`,
 * `asmDecode`, `sasmEncode`, `sasmDecode`).
 *
 * Important caveats from BRC-14 / BRC-106:
 * - Binary <-> Hex is byte-exact for every byte sequence (up to the consumer
 *   reply limit of 32,512 script bytes).
 * - ASM and SASM text decode re-encodes push data using minimal PUSHDATA
 *   encoding; preserve raw Binary or Hex bytes for txids and sighash preimages.
 * - SASM resolves the 8 lexical collisions (`10`..`16` and `1add`) opcode-first
 *   (OP_10..OP_16 and OP_1ADD).
 */
export const BRC14_FORMATS = Object.freeze(['binary', 'hex', 'asm', 'sasm']);

export const BRC14_SASM_COLLISION_TOKENS = Object.freeze([
  '10', '11', '12', '13', '14', '15', '16', '1add',
]);

function unwrap(res, label) {
  if (!res || res.status !== 'ok') {
    throw new WalletError(res?.status ?? 'runtime-failed', label);
  }
  return res;
}

function resolveBend(options) {
  return options?.bend ?? defaultConsumer;
}

export function scriptToHex(script, options = {}) {
  if (!(script instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'scriptToHex requires Uint8Array');
  }
  const bend = resolveBend(options);
  return unwrap(bend.scriptHexEncode(script), 'scriptHexEncode').hex;
}

export function hexToScript(hex, options = {}) {
  if (typeof hex !== 'string') {
    throw new WalletError('bad-argument', 'hexToScript requires string');
  }
  const bend = resolveBend(options);
  return unwrap(bend.scriptHexDecode(hex), 'scriptHexDecode').script;
}

export function scriptToAsm(script, options = {}) {
  if (!(script instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'scriptToAsm requires Uint8Array');
  }
  const bend = resolveBend(options);
  return unwrap(bend.asmEncode(script), 'asmEncode').asm;
}

export function asmToScript(asm, options = {}) {
  if (typeof asm !== 'string') {
    throw new WalletError('bad-argument', 'asmToScript requires string');
  }
  const bend = resolveBend(options);
  return unwrap(bend.asmDecode(asm), 'asmDecode').script;
}

export function scriptToSasm(script, options = {}) {
  if (!(script instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'scriptToSasm requires Uint8Array');
  }
  const bend = resolveBend(options);
  return unwrap(bend.sasmEncode(script), 'sasmEncode').sasm;
}

export function sasmToScript(sasm, options = {}) {
  if (typeof sasm !== 'string') {
    throw new WalletError('bad-argument', 'sasmToScript requires string');
  }
  const bend = resolveBend(options);
  return unwrap(bend.sasmDecode(sasm), 'sasmDecode').script;
}

export function convertScriptFormat(input, options = {}) {
  if (!options || typeof options !== 'object') {
    throw new WalletError('bad-argument', 'convertScriptFormat requires options');
  }
  const { from, to } = options;
  if (!BRC14_FORMATS.includes(from) || !BRC14_FORMATS.includes(to)) {
    throw new WalletError('bad-argument', `unsupported BRC-14 format (${String(from)} -> ${String(to)})`);
  }

  let binary;
  if (from === 'binary') {
    if (!(input instanceof Uint8Array)) {
      throw new WalletError('bad-argument', 'binary input requires Uint8Array');
    }
    binary = input.slice();
  } else if (from === 'hex') {
    binary = hexToScript(input, options);
  } else if (from === 'asm') {
    binary = asmToScript(input, options);
  } else {
    binary = sasmToScript(input, options);
  }

  if (to === 'binary') return binary;
  if (to === 'hex') return scriptToHex(binary, options);
  if (to === 'asm') return scriptToAsm(binary, options);
  return scriptToSasm(binary, options);
}
