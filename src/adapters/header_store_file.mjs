import fs from 'node:fs';
import path from 'node:path';
import { VerifiedHeaderStore } from '../runtime/header_store.mjs';

let tmpSeq = 0;

function sleepSync(ms) {
  const buf = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(buf, 0, 0, ms);
}

/**
 * Crash-safe atomic temp-file + fsync + rename Bend-verified header store
 * for Node / Linux desktop wallets. Zero external database dependencies.
 */
export class FileHeaderStore extends VerifiedHeaderStore {
  constructor(filePath, options = {}) {
    const resolved = path.resolve(filePath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    super({
      checkpoint: options.checkpoint,
      backend: {
        load() {
          if (!fs.existsSync(resolved)) return null;
          return JSON.parse(fs.readFileSync(resolved, 'utf-8'));
        },
        save(snapshot) {
          const tmp = `${resolved}.tmp.${process.pid}.${Date.now()}.${++tmpSeq}`;
          const fd = fs.openSync(tmp, 'w', 0o600);
          try {
            fs.writeSync(fd, JSON.stringify(snapshot, null, 2) + '\n', 0, 'utf-8');
            fs.fsyncSync(fd);
          } finally {
            fs.closeSync(fd);
          }
          for (let attempt = 0; ; ++attempt) {
            try {
              fs.renameSync(tmp, resolved);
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
        },
      },
    });
    this.filePath = resolved;
  }
}
