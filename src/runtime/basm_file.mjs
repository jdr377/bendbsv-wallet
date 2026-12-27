import fs from 'node:fs';
import { WalletError } from './wallet_runtime.mjs';
import { assembleBasm } from './script_formats.mjs';

/**
 * Node host helper for BRC-15 `.basm` files: reads UTF-8 source from disk
 * and delegates assembly strictly to pure Bend via `assembleBasm`.
 */
export function assembleBasmFile(filePath, bindings = {}, options = {}) {
  if (typeof filePath !== 'string' || filePath.length === 0) {
    throw new WalletError('bad-argument', 'assembleBasmFile requires a non-empty path');
  }
  if (!options?.allowAnyExtension && !filePath.toLowerCase().endsWith('.basm')) {
    throw new WalletError('invalid-format', 'BRC-15 source file must use the .basm extension');
  }
  const source = fs.readFileSync(filePath, 'utf8');
  return assembleBasm(source, bindings, options);
}
