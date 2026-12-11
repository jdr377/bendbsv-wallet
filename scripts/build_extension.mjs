import { copyFile, mkdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const source = fileURLToPath(new URL('../extension/', import.meta.url));
const output = path.join(source, 'dist');
await mkdir(output, { recursive: true });
const bundle = spawnSync('bun', [
  'build', path.join(source, 'background.mjs'), '--target', 'browser', '--format', 'esm',
  '--outfile', path.join(output, 'background.js'),
], { stdio: 'inherit' });
if (bundle.error) throw bundle.error;
if (bundle.status !== 0) process.exit(bundle.status ?? 1);
const files = ['manifest.json', 'relay.js', 'page.js', 'wallet.js', 'wallet.html', 'wallet.css'];
await Promise.all(files.map((file) => copyFile(path.join(source, file), path.join(output, file))));
console.log(output);
