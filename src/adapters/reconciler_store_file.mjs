import fs from 'node:fs';
import path from 'node:path';

let tmpSeq = 0;

function sleepSync(ms) {
  const buf = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(buf, 0, 0, ms);
}

/**
 * Crash-safe atomic temp-file + fsync + rename persistence store for WalletReconciler
 * on Node / Linux desktop wallets. Zero external dependencies.
 */
export class FileReconcilerStore {
  constructor(filePath) {
    this.filePath = path.resolve(filePath);
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
  }

  load() {
    if (!fs.existsSync(this.filePath)) return null;
    return JSON.parse(fs.readFileSync(this.filePath, 'utf-8'));
  }

  save(snapshot) {
    const tmp = `${this.filePath}.tmp.${process.pid}.${Date.now()}.${++tmpSeq}`;
    const fd = fs.openSync(tmp, 'w', 0o600);
    try {
      fs.writeSync(fd, JSON.stringify(snapshot, null, 2) + '\n', 0, 'utf-8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    for (let attempt = 0; ; ++attempt) {
      try {
        fs.renameSync(tmp, this.filePath);
        return;
      } catch (err) {
        const retryable = err && (err.code === 'EPERM' || err.code === 'EACCES' || err.code === 'EBUSY');
        if (!retryable || attempt >= 5) {
          try { fs.unlinkSync(tmp); } catch {}
          throw err;
        }
        sleepSync(5 * (attempt + 1));
      }
    }
  }
}
