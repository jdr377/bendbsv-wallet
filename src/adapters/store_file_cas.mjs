import fs from 'node:fs';
import path from 'node:path';
import * as wallet from '@bendbsv/core/wallet';
import { CasConflictError } from '../runtime/wallet_runtime.mjs';

const toHex = (b) => Buffer.from(b).toString('hex');
const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));

/**
 * Crash-safe atomic temp-file + fsync + rename CAS store for Node / Linux desktop wallets.
 * Zero external database dependencies.
 */
export class FileCasStore {
  constructor(filePath, initialState = wallet.emptyWalletState()) {
    this.filePath = path.resolve(filePath);
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    if (!fs.existsSync(this.filePath)) {
      const initBytes = initialState instanceof Uint8Array
        ? initialState
        : wallet.encodeWalletState(initialState);
      this._atomicWrite({
        schema: 1,
        version: 0,
        nextOutboxId: 1,
        stateWst1Hex: toHex(initBytes),
        outbox: [],
      });
    }
  }

  _readDisk() {
    return JSON.parse(fs.readFileSync(this.filePath, 'utf-8'));
  }

  _atomicWrite(record) {
    const tmp = `${this.filePath}.tmp.${process.pid}.${Date.now()}`;
    const fd = fs.openSync(tmp, 'w', 0o600);
    try {
      fs.writeSync(fd, JSON.stringify(record, null, 2) + '\n', 0, 'utf-8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, this.filePath);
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
    };
  }

  commitCas(expectedVersion, nextStateBytes, newOutboxEntries = []) {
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
    };
    this._atomicWrite(nextDoc);
    return nextDoc.version;
  }

  markDelivered(outboxId) {
    const doc = this._readDisk();
    const item = doc.outbox.find((e) => e.id === outboxId);
    if (item && !item.delivered) {
      item.delivered = true;
      this._atomicWrite(doc);
    }
  }
}
