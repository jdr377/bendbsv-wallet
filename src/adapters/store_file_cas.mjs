import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import * as wallet from '@bendbsv/core/wallet';
import { CasConflictError } from '../runtime/wallet_runtime.mjs';

const toHex = (b) => Buffer.from(b).toString('hex');
const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));

let _tmpSeq = 0;
let _databaseSync = null;
let _databaseSyncError = null;

function loadDatabaseSync() {
  if (_databaseSync) return _databaseSync;
  if (_databaseSyncError) throw _databaseSyncError;
  try {
    const require = createRequire(import.meta.url);
    // node:sqlite is experimental in Node 22 and emits an
    // ExperimentalWarning on first load. Suppress exactly that warning
    // for this synchronous require so hosts and test harnesses keep clean
    // stderr; every other warning passes through untouched.
    const originalEmitWarning = process.emitWarning;
    process.emitWarning = (warning, ...rest) => {
      const text = typeof warning === 'string' ? warning : String(warning?.message ?? '');
      if (text.includes('SQLite is an experimental feature')) return undefined;
      return originalEmitWarning.call(process, warning, ...rest);
    };
    let mod;
    try {
      mod = require('node:sqlite');
    } finally {
      process.emitWarning = originalEmitWarning;
    }
    if (!mod || typeof mod.DatabaseSync !== 'function') {
      throw new Error('node:sqlite DatabaseSync unavailable');
    }
    _databaseSync = mod.DatabaseSync;
    return _databaseSync;
  } catch (err) {
    _databaseSyncError = new StoreOwnershipError(
      `wallet store lock requires node:sqlite (Node >= 22.5): ${err?.message ?? err}`,
      'STORE_LOCK_UNSUPPORTED',
    );
    throw _databaseSyncError;
  }
}

function isBusyError(err) {
  return err?.errcode === 5 || err?.errcode === 6 ||
    /database is locked|database table is locked|database is busy/i.test(err?.message ?? '');
}

/**
 * A mutation could not start because another live process owns the store.
 * This is an explicit refusal, never a silent wait that later overwrites it.
 */
export class StoreBusyError extends Error {
  constructor(lockPath, owner, detail = '') {
    const who = owner && Number.isSafeInteger(owner.pid) ? `pid ${owner.pid}` : 'another live writer';
    super(`wallet store is owned by ${who}${detail ? ` (${detail})` : ''}: ${lockPath}`);
    this.name = 'StoreBusyError';
    this.code = 'STORE_BUSY';
    this.lockPath = lockPath;
    this.owner = owner ?? null;
  }
}

/**
 * This instance no longer holds (or cannot obtain) store ownership. The
 * mutation must stop before writing rather than run without exclusion.
 */
export class StoreOwnershipError extends Error {
  constructor(message, code = 'STORE_OWNERSHIP_LOST') {
    super(message);
    this.name = 'StoreOwnershipError';
    this.code = code;
  }
}

/**
 * Crash-safe atomic temp-file + fsync + rename CAS store for Node desktop
 * wallets, with OS-enforced single-writer exclusion.
 *
 * Serialization point: a successful `BEGIN EXCLUSIVE` on the permanent
 * `<store>.lockdb` SQLite sidecar. SQLite's VFS advisory lock (POSIX fcntl
 * locks on Linux/macOS, LockFileEx on Windows) is arbitrated by the kernel
 * and is tied to this writer's open connection for the whole mutation,
 * including the data rename inside `_atomicWrite`. Exactly one writer can
 * hold it; every other writer is refused with `STORE_BUSY` at its deadline
 * and never waits past it into an overwrite.
 *
 * There is no stale-lock recovery code and no lock breaking by age: no code
 * path in this module renames, replaces or unlinks the lockdb. A killed
 * owner's connection death releases the kernel lock automatically, so the
 * next writer acquires cleanly once the process is gone (process-death
 * recovery, exercised with SIGKILL). A corrupt lockdb (not a database) is
 * refused fail-closed with its bytes untouched; manual *offline* recovery
 * is: stop every writer, confirm none is live, remove `<store>.lockdb`
 * (and any `-journal`/`-wal`/`-shm` sidecars), then the next writer
 * recreates it. The lockdb file's mere existence is never ownership.
 *
 * Supported deployment: Node with `node:sqlite` (>= 22.5; exercised on
 * Node 22.23.5 / Linux), one local wallet directory on a local filesystem,
 * one durable writer process at a time. Hosts without `node:sqlite` fail
 * closed with `STORE_LOCK_UNSUPPORTED` rather than falling back to a
 * second, mutually unaware locking scheme. Shared network filesystems are
 * unsupported (SQLite locking is unreliable there), as are cross-device
 * writers sharing one identity (BRC-155 offers device ranges / a lease
 * coordinator for that topology, not this store).
 */
export class FileCasStore {
  constructor(filePath, initialState = wallet.emptyWalletState(), initialMetadata = null) {
    this.filePath = path.resolve(filePath);
    this._lockPath = this.filePath + '.lockdb';
    this._held = null;
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    if (!fs.existsSync(this.filePath)) {
      this._withWriteLock(() => {
        if (fs.existsSync(this.filePath)) return;
        const initBytes = initialState instanceof Uint8Array
          ? initialState
          : wallet.encodeWalletState(initialState);
        this._atomicWrite({
          schema: 1,
          version: 0,
          nextOutboxId: 1,
          stateWst1Hex: toHex(initBytes),
          outbox: [],
          metadata: initialMetadata ? structuredClone(initialMetadata) : null,
        });
      }, 2000);
    }
  }

  _readDisk() {
    return JSON.parse(fs.readFileSync(this.filePath, 'utf-8'));
  }

  _acquire(waitMs = 0) {
    if (this._held) {
      this._held.depth += 1;
      this._assertOwned();
      return;
    }
    const DatabaseSync = loadDatabaseSync();
    // A short minimum retry grace separates "lost the race at this instant"
    // (including SQLite's shared-to-exclusive upgrade contention between
    // two simultaneous BEGIN EXCLUSIVE attempts, where both can observe
    // BUSY) from "a live owner holds the store": the loser retries on a
    // fresh connection until the deadline, then is refused explicitly.
    const deadline = Date.now() + Math.max(waitMs, 50);
    for (;;) {
      let db = null;
      try {
        db = new DatabaseSync(this._lockPath);
        db.exec('BEGIN EXCLUSIVE');
        this._held = { depth: 1, db };
        return;
      } catch (err) {
        try { db?.close(); } catch {}
        if (isBusyError(err)) {
          if (Date.now() < deadline) {
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2);
            continue;
          }
          throw new StoreBusyError(this._lockPath, null);
        }
        if (err instanceof StoreOwnershipError) throw err;
        // Corrupt/unknown lockdb: fail closed, touch nothing. Recovery is
        // the documented manual offline removal above, never a rename or
        // unlink performed on behalf of a possibly live successor.
        throw new StoreBusyError(
          this._lockPath, null,
          `lock file is unreadable (${err?.message ?? err}); manual offline recovery required`,
        );
      }
    }
  }

  _assertOwned() {
    if (!this._held || !this._held.db) {
      throw new StoreOwnershipError('wallet store mutation requires ownership');
    }
    let inTransaction;
    try {
      inTransaction = this._held.db.isTransaction;
    } catch {
      throw new StoreOwnershipError('wallet store ownership check failed during a mutation');
    }
    if (inTransaction === false) {
      throw new StoreOwnershipError('wallet store ownership changed during a mutation');
    }
  }

  _release() {
    const held = this._held;
    if (!held) return;
    held.depth -= 1;
    if (held.depth > 0) return;
    this._held = null;
    // Release is transaction rollback + close on the permanent lockdb.
    // There is deliberately no unlink (and no check-then-unlink window):
    // the lockdb path and inode are never removed or replaced by this code.
    try {
      if (held.db.isTransaction) held.db.exec('ROLLBACK');
    } catch {}
    try { held.db.close(); } catch {}
  }

  _withWriteLock(fn, waitMs = 0) {
    this._acquire(waitMs);
    try {
      this._assertOwned();
      return fn();
    } finally {
      this._release();
    }
  }

  _atomicWrite(record) {
    this._assertOwned();
    const tmp = `${this.filePath}.tmp.${process.pid}.${Date.now()}.${++_tmpSeq}`;
    const fd = fs.openSync(tmp, 'w', 0o600);
    try {
      fs.writeSync(fd, JSON.stringify(record, null, 2) + '\n', 0, 'utf-8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    let lastErr = null;
    for (let attempt = 0; attempt < 8; ++attempt) {
      try {
        this._assertOwned();
        fs.renameSync(tmp, this.filePath);
        return;
      } catch (err) {
        if (err && (err.code === 'EPERM' || err.code === 'EACCES' || err.code === 'EBUSY') && attempt < 7) {
          lastErr = err;
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5 * (attempt + 1));
          continue;
        }
        try { fs.unlinkSync(tmp); } catch {}
        throw err;
      }
    }
    try { fs.unlinkSync(tmp); } catch {}
    throw lastErr;
  }

  load() {
    const doc = this._readDisk();
    return {
      version: doc.version,
      stateBytes: fromHex(doc.stateWst1Hex),
      outbox: doc.outbox.map((e) => ({
        id: e.id,
        kind: e.kind,
        txidHex: e.txidHex,
        txid: e.txidHex ? fromHex(e.txidHex) : null,
        signedTx: e.signedTxHex ? fromHex(e.signedTxHex) : null,
        delivered: Boolean(e.delivered),
      })),
      metadata: doc.metadata != null ? structuredClone(doc.metadata) : null,
    };
  }

  commitCas(expectedVersion, nextStateBytes, newOutboxEntries = [], nextMetadata = undefined) {
    return this._withWriteLock(() => {
      const doc = this._readDisk();
      if (doc.version !== expectedVersion) {
        throw new CasConflictError(expectedVersion, doc.version);
      }
      let nextId = doc.nextOutboxId;
      const outbox = doc.outbox.slice();
      for (const entry of newOutboxEntries) {
        outbox.push({
          id: nextId++,
          kind: entry.kind,
          txidHex: entry.txidHex,
          signedTxHex: entry.signedTx ? toHex(entry.signedTx) : null,
          delivered: false,
        });
      }
      const nextDoc = {
        schema: 1,
        version: doc.version + 1,
        nextOutboxId: nextId,
        stateWst1Hex: toHex(nextStateBytes),
        outbox,
        metadata: nextMetadata !== undefined
          ? (nextMetadata ? structuredClone(nextMetadata) : null)
          : (doc.metadata != null ? structuredClone(doc.metadata) : null),
      };
      this._atomicWrite(nextDoc);
      return nextDoc.version;
    });
  }

  markDelivered(outboxId) {
    return this._withWriteLock(() => {
      const doc = this._readDisk();
      const item = doc.outbox.find((e) => e.id === outboxId);
      if (item && !item.delivered) {
        item.delivered = true;
        this._atomicWrite(doc);
      }
    });
  }
}
