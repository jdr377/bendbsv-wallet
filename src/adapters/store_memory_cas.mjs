import * as wallet from '@bendbsv/core/wallet';
import { CasConflictError } from '../runtime/wallet_runtime.mjs';

/**
 * Deterministic in-memory atomic CAS store + durable outbox.
 */
export class MemoryCasStore {
  constructor(initialState = wallet.emptyWalletState()) {
    this.version = 0;
    this.stateBytes = initialState instanceof Uint8Array
      ? initialState.slice()
      : wallet.encodeWalletState(initialState);
    this.outbox = [];
    this.nextOutboxId = 1;
  }

  load() {
    return {
      version: this.version,
      stateBytes: this.stateBytes.slice(),
      outbox: this.outbox.map((e) => ({
        ...e,
        txid: e.txid?.slice() ?? null,
        signedTx: e.signedTx?.slice() ?? null,
      })),
    };
  }

  commitCas(expectedVersion, nextStateBytes, newOutboxEntries = []) {
    if (expectedVersion !== this.version) {
      throw new CasConflictError(expectedVersion, this.version);
    }
    this.stateBytes = nextStateBytes.slice();
    for (const entry of newOutboxEntries) {
      this.outbox.push({
        id: this.nextOutboxId++,
        delivered: false,
        ...entry,
        txid: entry.txid?.slice() ?? null,
        signedTx: entry.signedTx?.slice() ?? null,
      });
    }
    this.version += 1;
    return this.version;
  }

  markDelivered(outboxId) {
    const item = this.outbox.find((e) => e.id === outboxId);
    if (item) item.delivered = true;
  }
}
