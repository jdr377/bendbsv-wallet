#!/usr/bin/env node
/**
 * Verify that node_modules/@bendbsv/core matches core-package-pin.json
 * (exact file set and SHA-256 digests, no missing or extra files).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pinPath = path.join(ROOT, 'core-package-pin.json');
const pkgRoot = path.join(ROOT, 'node_modules', '@bendbsv', 'core');

const pin = JSON.parse(fs.readFileSync(pinPath, 'utf8'));
const expected = pin.files ?? {};
const expectedKeys = Object.keys(expected).sort();

if (!fs.existsSync(pkgRoot) || !fs.statSync(pkgRoot).isDirectory()) {
  console.error(`FAIL missing installed package directory: ${pkgRoot}`);
  process.exit(1);
}

function walk(dir, base = '') {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = base ? `${base}/${entry.name}` : entry.name;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full, rel));
    else if (entry.isFile()) out.push(rel);
    else {
      console.error(`FAIL unexpected non-regular entry in installed package: ${rel}`);
      process.exit(1);
    }
  }
  return out;
}

const actualKeys = walk(pkgRoot).sort();
const failures = [];
for (const rel of expectedKeys) {
  const full = path.join(pkgRoot, ...rel.split('/'));
  if (!fs.existsSync(full)) {
    failures.push(`missing ${rel}`);
    continue;
  }
  const digest = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
  if (digest !== expected[rel]) {
    failures.push(`hash-mismatch ${rel} expected=${expected[rel]} actual=${digest}`);
  }
}
for (const rel of actualKeys) {
  if (!Object.hasOwn(expected, rel)) {
    failures.push(`unexpected-extra ${rel}`);
  }
}

if (failures.length > 0) {
  for (const msg of failures) console.error(`FAIL ${msg}`);
  process.exit(1);
}

console.log(`INSTALLED_CORE_PIN_OK revision=${pin.revision} version=${pin.version} files=${expectedKeys.length}`);
