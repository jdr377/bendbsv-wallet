import { execFileSync, spawn } from 'node:child_process';
import { bytesToHex } from '../src/runtime/header_store.mjs';

export function headerNativePublisher(executable, worker, { wsl = process.platform === 'win32' } = {}) {
  const directories = new Map();
  return async ({ directory, previousTip, first, headers }) => {
    let dataPath = directory;
    if (wsl) {
      if (!directories.has(directory)) {
        directories.set(directory, execFileSync('wsl.exe', ['-e', 'wslpath', '-a', directory],
          { encoding: 'utf8', windowsHide: true }).trim());
      }
      dataPath = directories.get(directory);
    }
    const action = previousTip === null ? ['tip'] :
      first === previousTip.height + 1n ? ['append'] : ['replace', (first - 1n).toString()];
    const args = [worker, dataPath, ...action];
    const input = previousTip === null ? Buffer.alloc(0) : Buffer.concat(headers.map((header) => Buffer.from(header)));
    await new Promise((resolve, reject) => {
      const command = wsl ? 'wsl.exe' : executable;
      const expected = previousTip ? bytesToHex(previousTip.headerId) : '';
      const argv = wsl ? ['-e', 'env', `BENDBSV_HEADER_EXPECTED_TIP=${expected}`, executable, ...args] : args;
      const child = spawn(command, argv, {
        stdio: ['pipe', 'ignore', 'pipe'], windowsHide: true,
        env: { ...process.env, BENDBSV_HEADER_EXPECTED_TIP: expected },
      });
      let errorText = '';
      child.stderr.on('data', (part) => {
        if (errorText.length < 4096) errorText += part.toString().slice(0, 4096 - errorText.length);
      });
      child.on('error', reject);
      // A rejected worker can close stdin before consuming the whole range.
      child.stdin.on('error', (error) => { if (error.code !== 'EPIPE') reject(error); });
      child.on('close', (code, signal) => {
        if (code === 0) resolve();
        else reject(new Error(errorText.trim() || `native header archive failed (${code ?? signal})`));
      });
      child.stdin.end(input);
    });
  };
}
