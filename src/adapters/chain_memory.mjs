import { buildAtomicBeef } from '../runtime/atomic_beef.mjs';

/**
 * Deterministic in-memory chain & mock broadcaster adapter with fault injection.
 */
export class MemoryChainProvider {
  constructor({ baseHeight = 1000n, anchor = null, headers = [], inputBeefs = new Map(), parentRawTx = null, bumpBytes = null } = {}) {
    this.baseHeight = baseHeight;
    this.anchor = anchor;
    this.headers = headers;
    this.inputBeefs = inputBeefs instanceof Map ? new Map(inputBeefs) : new Map(Object.entries(inputBeefs));
    this.parentRawTx = parentRawTx;
    this.bumpBytes = bumpBytes;
    this.broadcasts = new Map();
    this.failNextBroadcast = false;
    this.broadcastAttempts = 0;
  }

  getSpvOptions(mode) {
    return {
      mode,
      baseHeight: this.baseHeight,
      anchor: this.anchor,
      headers: this.headers,
      flags: 25,
      scriptWork: 4096,
      minimumFee: 0n,
      finality: null,
    };
  }

  getInputBeef(txidHex) {
    return this.inputBeefs.get(txidHex) ?? null;
  }

  broadcast(txidHex, signedTx) {
    this.broadcastAttempts += 1;
    if (this.failNextBroadcast) {
      this.failNextBroadcast = false;
      throw new Error('transient broadcast failure');
    }
    this.broadcasts.set(txidHex, signedTx.slice());
    return { accepted: true, txidHex };
  }

  packageAtomicBeef(subjectTxid, signedTx) {
    return buildAtomicBeef({
      subjectTxid,
      signedTx,
      parentRawTx: this.parentRawTx,
      bumpBytes: this.bumpBytes,
    });
  }
}
