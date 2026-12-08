import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

export class CasConflictError extends Error {
  constructor(expected, actual) {
    super(`CAS conflict: expected version ${expected}, store at version ${actual}`);
    this.name = 'CasConflictError';
    this.code = 'CAS_CONFLICT';
    this.expected = expected;
    this.actual = actual;
  }
}

export class WalletError extends Error {
  constructor(status, detail) {
    super(detail ? `${status}: ${detail}` : status);
    this.name = 'WalletError';
    this.status = status;
  }
}

function unwrap(result, context) {
  if (!result || result.status !== 'ok') {
    throw new WalletError(result?.status ?? 'runtime-failed', context);
  }
  return result;
}

/**
 * Layer 3 BRC-100 Wallet Runtime.
 *
 * Delegates 100% of protocol rules, cryptography, Script verification, SPV,
 * BRC-43/77/78, and scoped WST1 state transitions to the installed @bendbsv/core
 * dependency while coordinating swappable Layer 4 host adapters:
 *   - store:    atomic CAS persistence + durable outbox
 *   - keys:     BRC-42/43-capable KeyProvider (local or delegated companion signer)
 *   - chain:    authenticated SPV anchors/headers + idempotent broadcaster
 *   - approval: originator-scoped permission policy
 *   - entropy:  CSPRNG source
 */
export class WalletRuntime {
  constructor({ store, keys, chain, headerStore = null, approval = null, entropy = null, defaultOrigin = 'wallet://local' }) {
    if (!store || !keys || !chain) {
      throw new Error('WalletRuntime requires { store, keys, chain } adapters');
    }
    this.store = store;
    this.keys = keys;
    this.chain = chain;
    this.headerStore = headerStore;
    this.approval = approval ?? { authorize: () => 'authorized' };
    this.entropy = entropy ?? {
      randomBytes(n) {
        const b = new Uint8Array(n);
        globalThis.crypto.getRandomValues(b);
        return b;
      },
    };
    this.defaultOrigin = defaultOrigin;
  }

  getIdentityKey() {
    return this.keys.identityPub.slice();
  }

  getFundingKey() {
    return this.keys.fundingPub.slice();
  }

  async getCapabilities() {
    const mod = await import('@bendbsv/core/capabilities.json', { with: { type: 'json' } });
    return mod.default;
  }

  /** BRC-100 getHeight(): returns canonical Bend-verified tip height. */
  async getHeight() {
    if (!this.headerStore) {
      throw new WalletError('missing-dependency', 'WalletRuntime requires headerStore for getHeight()');
    }
    return this.headerStore.getHeight();
  }

  /** BRC-100 getHeaderForHeight(height): returns verified 80-byte canonical header or null. */
  async getHeaderForHeight(height) {
    if (!this.headerStore) {
      throw new WalletError('missing-dependency', 'WalletRuntime requires headerStore for getHeaderForHeight()');
    }
    return this.headerStore.getHeaderForHeight(height);
  }

  async _requireApproval(request) {
    const decision = await this.approval.authorize(request);
    if (decision !== 'authorized') {
      throw new WalletError('permission-denied', `${request.action} (${decision}) for ${request.origin}`);
    }
    return decision;
  }

  async sendBrc29Payment({
    reference = null,
    recipientPub,
    amountSatoshis,
    satPerKb = 1000,
    derivationPrefix = null,
    derivationSuffix = null,
    changeBasket = 'change',
    origin = this.defaultOrigin,
    autoBroadcast = true,
  }) {
    await this._requireApproval({ origin, action: 'createPayment', satoshis: amountSatoshis });

    const prefix = derivationPrefix ?? toHex(this.entropy.randomBytes(6));
    const suffix = derivationSuffix ?? toHex(this.entropy.randomBytes(6));
    const ref = reference ?? `pay-${toHex(this.entropy.randomBytes(6))}`;

    // 1. Derive recipient BRC-29 payment public key via BRC-43
    const brc29Pub = this.keys.derivePublicKey({
      securityLevel: 2,
      protocolName: '3241645161d8',
      keyId: `${prefix} ${suffix}`,
      counterparty: recipientPub,
      forSelf: false,
    });
    const recipientHash = unwrap(consumer.hash160(brc29Pub), 'hash160(brc29Pub)').digest;
    const recipientLock = unwrap(consumer.p2pkhLockScript(recipientHash), 'p2pkhLockScript(recipient)').script;

    const changeHash = unwrap(consumer.hash160(this.keys.identityPub), 'hash160(change)').digest;
    const changeLock = unwrap(consumer.p2pkhLockScript(changeHash), 'p2pkhLockScript(change)').script;

    // 2. Load scoped working set from CAS store and build draft tx
    const snap1 = await this.store.load();
    const state1 = wallet.decodeWalletState(snap1.stateBytes);
    const spendable = state1.outputs.find((o) => o.status === 'unspent');
    if (!spendable) {
      throw new WalletError('insufficient-funds', 'no unspent funding UTXO in working set');
    }

    const built = unwrap(consumer.buildTx({
      version: 2,
      locktime: 0,
      satPerKb,
      dustFloor: 546n,
      maxAttempts: 8,
      changeScript: changeLock,
      secret: this.entropy.randomBytes(32),
      sources: [{
        txid: spendable.txid,
        vout: spendable.vout,
        satoshis: spendable.satoshis,
        unlockingSize: 107,
        sequence: 0xffffffff,
        lockingScript: spendable.lockingScript,
        groupKey: new Uint8Array([1]),
      }],
      recipients: [{ satoshis: amountSatoshis, lockingScript: recipientLock }],
    }), 'buildTx');

    // 3. Phase 1: wallet.createAction + atomic CAS commit (reserves outpoint before signing)
    const spv = await this.chain.getSpvOptions('beef');
    const inputBeef = await this.chain.getInputBeef(toHex(spendable.txid));
    const newOutputs = built.change > 0n
      ? [{ outputIndex: 1, basket: changeBasket, tags: [changeBasket], customInstructions: null }]
      : [];

    const created = unwrap(wallet.createAction({
      state: snap1.stateBytes,
      reference: ref,
      draftTx: built.rawTx,
      inputBeef: inputBeef ?? new Uint8Array(0),
      spv,
      sources: [{
        txid: spendable.txid,
        outputs: [{ satoshis: spendable.satoshis, lockingScript: spendable.lockingScript }],
      }],
      reserved: [{ txid: spendable.txid, vout: spendable.vout }],
      newOutputs,
    }), 'createAction');

    await this.store.commitCas(snap1.version, created.nextStateBytes);

    // 4. Spend-bound signing through KeyProvider (local OR isolated companion hardware signer)
    const sigRes = this.keys.signInput({
      draftTx: built.rawTx,
      inputIndex: 0,
      sourceSatoshis: spendable.satoshis,
      sourceLockingScript: spendable.lockingScript,
      expectedRecipientScript: recipientLock,
      expectedRecipientSatoshis: amountSatoshis,
    });
    if (!sigRes || sigRes.status !== 'ok') {
      // Release reservation cleanly if signer declines
      const snapAbort = await this.store.load();
      const ab = wallet.abortAction(snapAbort.stateBytes, ref);
      if (ab.status === 'ok') {
        await this.store.commitCas(snapAbort.version, ab.nextStateBytes);
      }
      throw new WalletError(sigRes?.status ?? 'signer-rejected', 'KeyProvider declined to sign draft');
    }

    // 5. Phase 2: wallet.signAction (real Script verification!) + atomic CAS commit WITH outbox
    const snap2 = await this.store.load();
    const signed = unwrap(wallet.signAction({
      state: snap2.stateBytes,
      reference: ref,
      spends: [{ inputIndex: 0, unlockingScript: sigRes.unlockingScript }],
      spv,
    }), 'signAction');

    const outboxEntries = signed.events
      .filter((e) => e.kind === 'broadcast')
      .map((e) => ({
        kind: 'broadcast',
        txidHex: toHex(e.txid),
        txid: e.txid,
        signedTx: signed.signedTx,
      }));
    await this.store.commitCas(snap2.version, signed.nextStateBytes, outboxEntries);

    if (autoBroadcast) {
      await this.drainOutbox();
    }

    return {
      txid: signed.txid,
      txidHex: toHex(signed.txid),
      fee: signed.fee,
      signedTx: signed.signedTx,
      derivationPrefix: prefix,
      derivationSuffix: suffix,
      senderIdentityKey: this.keys.identityPub.slice(),
      events: signed.events,
    };
  }

  async drainOutbox() {
    const snap = await this.store.load();
    const delivered = [];
    for (const item of snap.outbox) {
      if (item.delivered) continue;
      if (item.kind === 'broadcast') {
        await this.chain.broadcast(item.txidHex, item.signedTx);
        await this.store.markDelivered(item.id);
        delivered.push(item);
      }
    }
    return delivered;
  }

  async receiveBrc29Payment({
    atomicBeef,
    derivationPrefix,
    derivationSuffix,
    senderIdentityKey,
    basketInsertions = [],
    origin = this.defaultOrigin,
  }) {
    await this._requireApproval({ origin, action: 'internalize' });
    if (typeof this.keys.internalizeWithPrivateKey !== 'function') {
      throw new WalletError('unsupported', 'KeyProvider does not expose BRC-29 internalization');
    }
    const snap = await this.store.load();
    const spv = await this.chain.getSpvOptions('atomic');
    const outputs = [
      {
        outputIndex: 0,
        protocol: 'wallet-payment',
        derivationPrefix,
        derivationSuffix,
        senderIdentityKey,
      },
      ...basketInsertions.map((b) => ({
        outputIndex: b.outputIndex,
        protocol: 'basket-insertion',
        basket: b.basket,
        customInstructions: b.customInstructions ?? null,
        tags: b.tags ?? [],
      })),
    ];

    const res = this.keys.internalizeWithPrivateKey((walletPriv) =>
      wallet.internalizeAction({
        state: snap.stateBytes,
        atomicBeef,
        walletPriv,
        outputs,
        spv,
      }),
    );
    const ok = unwrap(res, 'internalizeAction');
    await this.store.commitCas(snap.version, ok.nextStateBytes);
    return { txid: ok.txid, txidHex: toHex(ok.txid), events: ok.events };
  }

  async abortPendingAction(reference, origin = this.defaultOrigin) {
    await this._requireApproval({ origin, action: 'abortAction' });
    const snap = await this.store.load();
    const aborted = unwrap(wallet.abortAction(snap.stateBytes, reference), 'abortAction');
    await this.store.commitCas(snap.version, aborted.nextStateBytes);
    return aborted.nextState;
  }

  async listOutputs({
    basket = null,
    tags = [],
    tagMode = 'any',
    limit = 100,
    offset = 0,
    origin = this.defaultOrigin,
  } = {}) {
    const permission = await this.approval.authorize({ origin, action: 'listOutputs', basket });
    const snap = await this.store.load();
    const st = wallet.decodeWalletState(snap.stateBytes);
    const rows = st.outputs.map((o, idx) => ({
      txid: o.txid,
      vout: o.vout,
      basket: o.basket ?? new Uint8Array(0),
      tags: o.tags,
      satoshis: o.satoshis,
      spendable: o.status === 'unspent',
      createdAt: BigInt(idx + 1),
    }));
    const listed = unwrap(wallet.listOutputs({
      permission, tagMode, limit, offset, basket, tags, rows,
    }), 'listOutputs');
    return { total: listed.total, satoshis: listed.satoshis, rows: listed.rows };
  }

  async getBalance(basket = null, origin = this.defaultOrigin) {
    const res = await this.listOutputs({ basket, origin });
    return res.satoshis;
  }

  async signMessage({ message, verifierPub = null, origin = this.defaultOrigin }) {
    await this._requireApproval({ origin, action: 'signMessage' });
    return this.keys.signMessage({ message, verifierPub, keyId: this.entropy.randomBytes(32) });
  }

  verifyMessage({ envelope, message }) {
    return this.keys.verifyMessage({ envelope, message });
  }

  async encryptMessage({ recipientPub, plaintext, origin = this.defaultOrigin }) {
    await this._requireApproval({ origin, action: 'encryptMessage' });
    return this.keys.encryptMessage({
      recipientPub,
      keyId: this.entropy.randomBytes(32),
      iv: this.entropy.randomBytes(32),
      plaintext,
    });
  }

  decryptMessage(envelope) {
    return this.keys.decryptMessage(envelope);
  }
}
