import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import {
  pubKeyToP2pkhAddress,
  p2pkhAddressToLockingScript,
  lockingScriptHashHex,
} from './address.mjs';
import { buildMinedAtomicBeef, readFirstBumpHeightFromBeef } from './atomic_beef.mjs';
import {
  BRC29_PROTOCOL,
  BRC29_SECURITY_LEVEL,
  getAnyonePublicKey,
  bytesToHex,
  hexToBytes,
  outpointKey,
  readRegistryFromMetadata,
  writeRegistryToMetadata,
  makeIndexedDerivation,
  makeBrc29PaymentDerivation,
  toSignerDerivation,
  registerDerivationRecord,
  lookupDerivationForOutput,
  buildBackupBundle,
  validateBackupBundle,
} from './derivation_registry.mjs';

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

function bytesEq(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; ++i) if (a[i] !== b[i]) return false;
  return true;
}

function parseRawTxOutputs(rawTx) {
  const dv = new DataView(rawTx.buffer, rawTx.byteOffset, rawTx.byteLength);
  let pos = 4;
  const varint = () => {
    const b = rawTx[pos++];
    if (b < 0xfd) return b;
    if (b === 0xfd) { const v = dv.getUint16(pos, true); pos += 2; return v; }
    if (b === 0xfe) { const v = dv.getUint32(pos, true); pos += 4; return v; }
    throw new WalletError('invalid-format', 'unsupported 64-bit varint in tx');
  };
  const vin = varint();
  for (let i = 0; i < vin; ++i) {
    pos += 36;
    const slen = varint();
    pos += slen + 4;
  }
  const vout = varint();
  const outs = [];
  for (let i = 0; i < vout; ++i) {
    const satoshis = dv.getBigUint64(pos, true);
    pos += 8;
    const slen = varint();
    const script = rawTx.slice(pos, pos + slen);
    pos += slen;
    outs.push({ index: i, satoshis, script });
  }
  return outs;
}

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
 *   - store:    atomic CAS persistence + durable outbox + atomic derivation metadata
 *   - keys:     BRC-42/43-capable KeyProvider (local or delegated companion signer)
 *   - chain:    authenticated SPV anchors/headers + idempotent broadcaster
 *   - approval: originator-scoped permission policy
 *   - entropy:  CSPRNG source
 */
export class WalletRuntime {
  constructor({
    store,
    keys,
    chain,
    headerStore = null,
    approval = null,
    entropy = null,
    defaultOrigin = 'wallet://local',
    network = 'mainnet',
    keyScheme = 'brc75-v1',
    profileIndex = 0,
    defaultSatPerKb = 100,
    minOutputSatoshis = 1n,
  }) {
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
    this.network = network;
    this.keyScheme = keyScheme;
    this.profileIndex = profileIndex;
    this.defaultSatPerKb = defaultSatPerKb;
    this.minOutputSatoshis = BigInt(minOutputSatoshis);
    this._fundingLockCache = null;
  }

  _registryDefaults() {
    return {
      keyScheme: this.keyScheme,
      profileIndex: this.profileIndex,
      network: this.network,
      identityPubHex: toHex(this.keys.identityPub),
    };
  }

  _getFundingLockScript() {
    if (!this._fundingLockCache) {
      const pkh = unwrap(consumer.hash160(this.keys.fundingPub), 'hash160(fundingPub)').digest;
      this._fundingLockCache = unwrap(consumer.p2pkhLockScript(pkh), 'p2pkhLockScript(fundingPub)').script;
    }
    return this._fundingLockCache;
  }

  _deriveIndexedAddress(role, index) {
    const deriv = makeIndexedDerivation(role, index);
    const pubKey = this.keys.derivePublicKey({
      securityLevel: deriv.securityLevel,
      protocolName: deriv.protocolName,
      keyId: deriv.keyId,
      counterparty: 'anyone',
      forSelf: true,
    });
    const pkh = unwrap(consumer.hash160(pubKey), `hash160(${role}:${index})`).digest;
    const lockingScript = unwrap(consumer.p2pkhLockScript(pkh), `p2pkhLockScript(${role}:${index})`).script;
    const address = pubKeyToP2pkhAddress(pubKey, this.network);
    return {
      deriv,
      pubKey,
      lockingScript,
      lockingScriptHex: toHex(lockingScript),
      scriptHashHex: lockingScriptHashHex(lockingScript),
      address,
    };
  }

  _callInternalize({ state, atomicBeef, outputs, spv }) {
    if (typeof this.keys.internalizeAction === 'function') {
      return this.keys.internalizeAction({ state, atomicBeef, outputs, spv });
    }
    if (typeof this.keys.internalizeWithPrivateKey === 'function') {
      return this.keys.internalizeWithPrivateKey((walletPriv) =>
        wallet.internalizeAction({
          state,
          atomicBeef,
          walletPriv,
          outputs,
          spv,
        }),
      );
    }
    throw new WalletError('unsupported', 'KeyProvider does not expose BRC-29 internalization');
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

  /**
   * Resolve active fee rate and minimum output policy, preferring peer broadcaster policy
   * when available and falling back to explicit runtime defaults.
   */
  async getFeePolicy({ peer = null } = {}) {
    let satPerKb = this.defaultSatPerKb;
    let minOutputSatoshis = this.minOutputSatoshis;
    let source = 'runtime-default';
    let rawPolicy = null;

    if (peer?.broadcaster?.getPolicy) {
      try {
        const policy = await peer.broadcaster.getPolicy();
        if (policy && typeof policy.satPerKb === 'number' && Number.isFinite(policy.satPerKb) && policy.satPerKb > 0) {
          satPerKb = policy.satPerKb;
          source = 'peer-policy';
        }
        if (policy && policy.minOutputSatoshis != null) {
          minOutputSatoshis = BigInt(policy.minOutputSatoshis);
        }
        rawPolicy = policy?.rawPolicy ?? null;
      } catch {
        // Fall back to runtime policy when peer policy endpoint is temporarily unreachable.
      }
    }
    return { satPerKb, minOutputSatoshis, source, rawPolicy };
  }

  /**
   * Allocate the next deterministic BRC-155 receive address, persisting the monotonic
   * counter and derivation metadata atomically in the CAS store.
   */
  async createReceiveAddress({
    label = null,
    amount = null,
    expiresAt = null,
    origin = this.defaultOrigin,
  } = {}) {
    await this._requireApproval({ origin, action: 'createReceiveAddress' });
    const snap = await this.store.load();
    const registry = readRegistryFromMetadata(snap.metadata, this._registryDefaults());
    const index = registry.nextReceiveIndex;
    const derived = this._deriveIndexedAddress('receive', index);

    registry.nextReceiveIndex = index + 1;
    const entry = {
      index,
      address: derived.address,
      keyId: derived.deriv.keyId,
      derivationPrefix: derived.deriv.derivationPrefix,
      derivationSuffix: derived.deriv.derivationSuffix,
      lockingScriptHex: derived.lockingScriptHex,
      scriptHashHex: derived.scriptHashHex,
      createdAt: Date.now(),
      status: 'active',
      everFunded: false,
      seen: [],
      ...(label != null ? { label: String(label) } : {}),
      ...(amount != null ? { amount: Number(amount) } : {}),
      ...(expiresAt != null ? { expiresAt: Number(expiresAt) } : {}),
    };
    registry.receiveEntries.push(entry);
    registerDerivationRecord(registry, {
      lockingScript: derived.lockingScript,
      derivation: derived.deriv,
    });

    const nextMeta = writeRegistryToMetadata(snap.metadata, registry);
    await this.store.commitCas(snap.version, snap.stateBytes, [], nextMeta);

    return {
      index,
      address: derived.address,
      pubKey: derived.pubKey,
      lockingScript: derived.lockingScript,
      keyId: derived.deriv.keyId,
      derivationPrefix: derived.deriv.derivationPrefix,
      derivationSuffix: derived.deriv.derivationSuffix,
      senderIdentityKey: getAnyonePublicKey(),
    };
  }

  async listReceiveAddresses() {
    const snap = await this.store.load();
    const registry = readRegistryFromMetadata(snap.metadata, this._registryDefaults());
    return structuredClone(registry.receiveEntries);
  }

  async getDerivationRegistry() {
    const snap = await this.store.load();
    return readRegistryFromMetadata(snap.metadata, this._registryDefaults());
  }

  async _selectSpendableOutput(outputs, { amountSatoshis, satPerKb, outpoint = null, chainIndexer = null }) {
    let candidates = outputs.filter((o) => o.status === 'unspent');
    if (outpoint) {
      const wantTxid = String(outpoint.txidHex).toLowerCase();
      const wantVout = Number(outpoint.vout);
      candidates = candidates.filter((o) => toHex(o.txid) === wantTxid && o.vout === wantVout);
      if (candidates.length === 0) {
        throw new WalletError('outpoint-not-spendable', `requested outpoint ${wantTxid}.${wantVout} is not unspent`);
      }
    }
    if (candidates.length === 0) {
      throw new WalletError('insufficient-funds', 'no unspent funding UTXO in working set');
    }

    // Optional live spend check prevents trying to spend an externally spent UTXO.
    if (chainIndexer?.getSpends) {
      try {
        const spendInfos = await chainIndexer.getSpends(
          candidates.map((o) => ({ txidHex: toHex(o.txid), vout: o.vout })),
        );
        const spentSet = new Set(
          spendInfos
            .filter((s) => s && s.spent)
            .map((s) => outpointKey(s.txidHex, s.vout)),
        );
        if (spentSet.size > 0) {
          candidates = candidates.filter((o) => !spentSet.has(outpointKey(o.txid, o.vout)));
        }
      } catch {
        // Ignore transient indexer error during pre-check; local WST1 state stays authoritative.
      }
    }

    if (candidates.length === 0) {
      throw new WalletError('insufficient-funds', 'all candidate UTXOs are already spent on chain');
    }

    const estFee = BigInt(Math.max(1, Math.ceil((226 * satPerKb) / 1000)));
    const target = amountSatoshis + estFee;
    const sufficient = candidates
      .filter((o) => o.satoshis >= target)
      .sort((a, b) => (a.satoshis < b.satoshis ? -1 : a.satoshis > b.satoshis ? 1 : 0));
    if (sufficient.length > 0) {
      return sufficient[0];
    }
    // Fall back to largest unspent UTXO so Bend buildTx computes exact size/fee and returns insufficient-funds if truly short.
    candidates.sort((a, b) => (a.satoshis > b.satoshis ? -1 : a.satoshis < b.satoshis ? 1 : 0));
    return candidates[0];
  }

  async _sendSingleOutput({
    reference = null,
    recipientLock,
    amountSatoshis,
    satPerKb = null,
    minOutputSatoshis = null,
    changeBasket = 'change',
    origin = this.defaultOrigin,
    autoBroadcast = true,
    peer = null,
    chainIndexer = null,
    outpoint = null,
  }) {
    const amount = BigInt(amountSatoshis);
    await this._requireApproval({ origin, action: 'createPayment', satoshis: amount });

    const policy = await this.getFeePolicy({ peer });
    const effectiveSatPerKb = satPerKb ?? policy.satPerKb;
    const effectiveMinOut = minOutputSatoshis != null ? BigInt(minOutputSatoshis) : policy.minOutputSatoshis;
    if (amount < effectiveMinOut) {
      throw new WalletError('bad-argument', `amountSatoshis (${amount}) is below minOutputSatoshis (${effectiveMinOut})`);
    }

    const ref = reference ?? `pay-${toHex(this.entropy.randomBytes(6))}`;

    // 1. Load scoped working set + derivation registry from CAS store
    const snap1 = await this.store.load();
    const state1 = wallet.decodeWalletState(snap1.stateBytes);
    const registry1 = readRegistryFromMetadata(snap1.metadata, this._registryDefaults());

    const spendable = await this._selectSpendableOutput(state1.outputs, {
      amountSatoshis: amount,
      satPerKb: effectiveSatPerKb,
      outpoint,
      chainIndexer: chainIndexer ?? peer?.chainIndexer ?? null,
    });

    // Resolve signing derivation for the selected UTXO BEFORE creating any draft!
    const derivRec = lookupDerivationForOutput(registry1, spendable);
    let signerDerivation = null;
    if (derivRec) {
      signerDerivation = toSignerDerivation(derivRec);
    } else if (!bytesEq(spendable.lockingScript, this._getFundingLockScript())) {
      throw new WalletError(
        'missing-derivation',
        `no signing derivation registered for outpoint ${outpointKey(spendable.txid, spendable.vout)}`,
      );
    }

    // Derive fresh deterministic BRC-155 change address (unlinkable & recoverable!)
    const changeIndex = registry1.nextChangeIndex;
    const changeDerived = this._deriveIndexedAddress('change', changeIndex);

    // 2. Build unsigned draft tx via pure Bend buildTx
    const built = unwrap(consumer.buildTx({
      version: 2,
      locktime: 0,
      satPerKb: effectiveSatPerKb,
      dustFloor: effectiveMinOut,
      maxAttempts: 8,
      changeScript: changeDerived.lockingScript,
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
      recipients: [{ satoshis: amount, lockingScript: recipientLock }],
    }), 'buildTx');

    // Inspect draft outputs so we record the exact change outputIndex even if buildTx shuffles outputs.
    const draftOutputs = parseRawTxOutputs(built.rawTx);
    let changeOutputIndex = null;
    if (built.change > 0n) {
      const match = draftOutputs.find(
        (o) => o.satoshis === built.change && bytesEq(o.script, changeDerived.lockingScript),
      );
      if (!match) {
        throw new WalletError('runtime-failed', 'could not locate change output in buildTx draft');
      }
      changeOutputIndex = match.index;
    }

    // 3. Phase 1: wallet.createAction + atomic CAS commit (reserves outpoint + registers change key before signing)
    const inputBeef = await this.chain.getInputBeef(toHex(spendable.txid));
    const spv = await this.chain.getSpvOptions('beef', { beefBytes: inputBeef });
    const newOutputs = changeOutputIndex !== null
      ? [{ outputIndex: changeOutputIndex, basket: changeBasket, tags: [changeBasket], customInstructions: null }]
      : [];

    // When inputBeef is supplied, Bend extract_beef_bytes_sources populates ALL real outputs
    // for every vout index (including vout > 0). Only supply explicit sources when inputBeef is absent.
    let explicitSources = [];
    if (!inputBeef || inputBeef.length === 0) {
      const paddedOutputs = [];
      for (let i = 0; i < spendable.vout; ++i) {
        paddedOutputs.push({ satoshis: 0n, lockingScript: new Uint8Array(0) });
      }
      paddedOutputs.push({ satoshis: spendable.satoshis, lockingScript: spendable.lockingScript });
      explicitSources = [{ txid: spendable.txid, outputs: paddedOutputs }];
    }

    const created = unwrap(wallet.createAction({
      state: snap1.stateBytes,
      reference: ref,
      draftTx: built.rawTx,
      inputBeef: inputBeef ?? new Uint8Array(0),
      spv,
      sources: explicitSources,
      reserved: [{ txid: spendable.txid, vout: spendable.vout }],
      newOutputs,
    }), 'createAction');

    let nextMeta1 = snap1.metadata;
    if (changeOutputIndex !== null) {
      registry1.nextChangeIndex = changeIndex + 1;
      registry1.changeEntries.push({
        index: changeIndex,
        address: changeDerived.address,
        keyId: changeDerived.deriv.keyId,
        derivationPrefix: changeDerived.deriv.derivationPrefix,
        derivationSuffix: changeDerived.deriv.derivationSuffix,
        lockingScriptHex: changeDerived.lockingScriptHex,
        scriptHashHex: changeDerived.scriptHashHex,
        createdAt: Date.now(),
      });
      registerDerivationRecord(registry1, {
        lockingScript: changeDerived.lockingScript,
        derivation: changeDerived.deriv,
      });
      nextMeta1 = writeRegistryToMetadata(snap1.metadata, registry1);
    }
    await this.store.commitCas(snap1.version, created.nextStateBytes, [], nextMeta1);

    // 4. Spend-bound signing through KeyProvider (local OR isolated companion hardware signer)
    const sigRes = this.keys.signInput({
      draftTx: built.rawTx,
      inputIndex: 0,
      sourceSatoshis: spendable.satoshis,
      sourceLockingScript: spendable.lockingScript,
      expectedRecipientScript: recipientLock,
      expectedRecipientSatoshis: amount,
      derivation: signerDerivation,
      totalInputSatoshis: spendable.satoshis,
    });
    if (!sigRes || sigRes.status !== 'ok') {
      const snapAbort = await this.store.load();
      const ab = wallet.abortAction(snapAbort.stateBytes, ref);
      if (ab.status === 'ok') {
        await this.store.commitCas(snapAbort.version, ab.nextStateBytes);
      }
      throw new WalletError(sigRes?.status ?? 'signer-rejected', 'KeyProvider declined to sign draft');
    }

    // 5. Phase 2: wallet.signAction (real Script verification!) + atomic CAS commit WITH outbox + change outpoint derivation
    const snap2 = await this.store.load();
    const signed = unwrap(wallet.signAction({
      state: snap2.stateBytes,
      reference: ref,
      spends: [{ inputIndex: 0, unlockingScript: sigRes.unlockingScript }],
      spv,
    }), 'signAction');

    const signedTxidHex = toHex(signed.txid);
    let nextMeta2 = snap2.metadata;
    if (changeOutputIndex !== null) {
      const registry2 = readRegistryFromMetadata(snap2.metadata, this._registryDefaults());
      registerDerivationRecord(registry2, {
        lockingScript: changeDerived.lockingScript,
        outpoint: outpointKey(signedTxidHex, changeOutputIndex),
        derivation: changeDerived.deriv,
      });
      nextMeta2 = writeRegistryToMetadata(snap2.metadata, registry2);
    }

    const outboxEntries = signed.events
      .filter((e) => e.kind === 'broadcast')
      .map((e) => ({
        kind: 'broadcast',
        txidHex: toHex(e.txid),
        txid: e.txid,
        signedTx: signed.signedTx,
      }));
    await this.store.commitCas(snap2.version, signed.nextStateBytes, outboxEntries, nextMeta2);

    if (autoBroadcast) {
      await this.drainOutbox();
    }

    return {
      txid: signed.txid,
      txidHex: signedTxidHex,
      fee: signed.fee,
      change: built.change,
      changeOutputIndex,
      changeAddress: changeOutputIndex !== null ? changeDerived.address : null,
      changeDerivationIndex: changeOutputIndex !== null ? changeIndex : null,
      signedTx: signed.signedTx,
      events: signed.events,
    };
  }

  /**
   * Send BSV to any Base58Check P2PKH address using policy-driven fees, safe UTXO selection,
   * per-input derived signing keys, and rotated deterministic change outputs.
   */
  async sendToAddress({
    address,
    amountSatoshis,
    satPerKb = null,
    minOutputSatoshis = null,
    changeBasket = 'change',
    reference = null,
    origin = this.defaultOrigin,
    autoBroadcast = true,
    peer = null,
    chainIndexer = null,
    outpoint = null,
  }) {
    const parsed = p2pkhAddressToLockingScript(address, { network: this.network });
    const res = await this._sendSingleOutput({
      reference,
      recipientLock: parsed.lockingScript,
      amountSatoshis,
      satPerKb,
      minOutputSatoshis,
      changeBasket,
      origin,
      autoBroadcast,
      peer,
      chainIndexer,
      outpoint,
    });
    return {
      ...res,
      recipientAddress: parsed.address,
    };
  }

  async sendBrc29Payment({
    reference = null,
    recipientPub,
    amountSatoshis,
    satPerKb = 1000,
    minOutputSatoshis = null,
    derivationPrefix = null,
    derivationSuffix = null,
    changeBasket = 'change',
    origin = this.defaultOrigin,
    autoBroadcast = true,
    peer = null,
    chainIndexer = null,
    outpoint = null,
  }) {
    const prefix = derivationPrefix ?? toHex(this.entropy.randomBytes(6));
    const suffix = derivationSuffix ?? toHex(this.entropy.randomBytes(6));

    // Derive recipient BRC-29 payment public key via BRC-43
    const brc29Pub = this.keys.derivePublicKey({
      securityLevel: BRC29_SECURITY_LEVEL,
      protocolName: BRC29_PROTOCOL,
      keyId: `${prefix} ${suffix}`,
      counterparty: recipientPub,
      forSelf: false,
    });
    const recipientHash = unwrap(consumer.hash160(brc29Pub), 'hash160(brc29Pub)').digest;
    const recipientLock = unwrap(consumer.p2pkhLockScript(recipientHash), 'p2pkhLockScript(recipient)').script;

    const res = await this._sendSingleOutput({
      reference,
      recipientLock,
      amountSatoshis,
      satPerKb,
      minOutputSatoshis,
      changeBasket,
      origin,
      autoBroadcast,
      peer,
      chainIndexer,
      outpoint,
    });

    return {
      ...res,
      derivationPrefix: prefix,
      derivationSuffix: suffix,
      senderIdentityKey: this.keys.identityPub.slice(),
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
    outputIndex = 0,
    basketInsertions = [],
    origin = this.defaultOrigin,
  }) {
    await this._requireApproval({ origin, action: 'internalize' });
    const snap = await this.store.load();
    const spv = await this.chain.getSpvOptions('atomic', { beefBytes: atomicBeef });
    const outputs = [
      {
        outputIndex,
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

    const res = this._callInternalize({
      state: snap.stateBytes,
      atomicBeef,
      outputs,
      spv,
    });
    const ok = unwrap(res, 'internalizeAction');
    const txidHex = toHex(ok.txid);

    // Atomically persist BRC-29 payment derivation metadata so this output is spendable after restart/restore!
    const nextState = wallet.decodeWalletState(ok.nextStateBytes);
    const internalizedOut = nextState.outputs.find(
      (o) => toHex(o.txid) === txidHex && o.vout === outputIndex,
    );
    const registry = readRegistryFromMetadata(snap.metadata, this._registryDefaults());
    const deriv = makeBrc29PaymentDerivation({
      senderIdentityKey,
      derivationPrefix,
      derivationSuffix,
    });
    const opKey = outpointKey(txidHex, outputIndex);
    if (internalizedOut) {
      const regEntry = registerDerivationRecord(registry, {
        lockingScript: internalizedOut.lockingScript,
        outpoint: opKey,
        derivation: deriv,
      });
      const already = registry.brc29Payments.some((p) => p.outpoint === opKey);
      if (!already) {
        registry.brc29Payments.push({
          outpoint: opKey,
          txidHex,
          vout: outputIndex,
          satoshis: internalizedOut.satoshis.toString(),
          senderIdentityKeyHex: deriv.counterpartyHex,
          derivationPrefix: deriv.derivationPrefix,
          derivationSuffix: deriv.derivationSuffix,
          lockingScriptHex: regEntry.lockingScriptHex,
          scriptHashHex: regEntry.scriptHashHex,
          address: pubKeyToP2pkhAddress(
            this.keys.derivePublicKey({
              securityLevel: deriv.securityLevel,
              protocolName: deriv.protocolName,
              keyId: deriv.keyId,
              counterparty: hexToBytes(deriv.counterpartyHex),
              forSelf: true,
            }),
            this.network,
          ),
        });
      }
    }
    const nextMeta = writeRegistryToMetadata(snap.metadata, registry);
    await this.store.commitCas(snap.version, ok.nextStateBytes, [], nextMeta);
    if (typeof this.chain.rememberAtomicBeef === 'function') {
      this.chain.rememberAtomicBeef(txidHex, atomicBeef);
    }
    return { txid: ok.txid, txidHex, events: ok.events };
  }

  /**
   * SPV-verify and internalize an inbound deposit to a deterministic BRC-155 receive or change
   * address (or explicit derivation metadata), recording the signing key atomically in CAS metadata.
   */
  async internalizeDeposit({
    atomicBeef,
    outputIndex = 0,
    role = 'receive',
    index = null,
    derivationPrefix = null,
    derivationSuffix = null,
    senderIdentityKey = null,
    spvOptions = null,
    origin = this.defaultOrigin,
  }) {
    await this._requireApproval({ origin, action: 'internalize' });
    const snap = await this.store.load();
    const registry = readRegistryFromMetadata(snap.metadata, this._registryDefaults());

    let deriv;
    if (index !== null && index !== undefined) {
      deriv = makeIndexedDerivation(role, index);
    } else if (derivationPrefix != null && derivationSuffix != null) {
      deriv = senderIdentityKey
        ? makeBrc29PaymentDerivation({ senderIdentityKey, derivationPrefix, derivationSuffix })
        : makeIndexedDerivation(derivationPrefix === 'chg' ? 'change' : 'receive', Number(derivationSuffix));
    } else {
      throw new WalletError('bad-argument', 'internalizeDeposit requires { index } or { derivationPrefix, derivationSuffix }');
    }

    const cpBytes = deriv.counterparty === 'anyone'
      ? getAnyonePublicKey()
      : hexToBytes(deriv.counterpartyHex);
    const spv = spvOptions ?? await this.chain.getSpvOptions('atomic', { beefBytes: atomicBeef });

    const res = this._callInternalize({
      state: snap.stateBytes,
      atomicBeef,
      outputs: [{
        outputIndex,
        protocol: 'wallet-payment',
        derivationPrefix: deriv.derivationPrefix,
        derivationSuffix: deriv.derivationSuffix,
        senderIdentityKey: cpBytes,
      }],
      spv,
    });
    const ok = unwrap(res, 'internalizeAction');
    const txidHex = toHex(ok.txid);
    const opKey = outpointKey(txidHex, outputIndex);

    const nextState = wallet.decodeWalletState(ok.nextStateBytes);
    const internalizedOut = nextState.outputs.find(
      (o) => toHex(o.txid) === txidHex && o.vout === outputIndex,
    );
    if (internalizedOut) {
      registerDerivationRecord(registry, {
        lockingScript: internalizedOut.lockingScript,
        outpoint: opKey,
        derivation: deriv,
      });
    }
    if (deriv.role === 'receive' && deriv.index !== null) {
      if (registry.nextReceiveIndex <= deriv.index) {
        registry.nextReceiveIndex = deriv.index + 1;
      }
      const existing = registry.receiveEntries.find((e) => e.index === deriv.index);
      if (existing) {
        existing.everFunded = true;
        if (!existing.seen.includes(opKey)) existing.seen.push(opKey);
      }
    } else if (deriv.role === 'change' && deriv.index !== null) {
      if (registry.nextChangeIndex <= deriv.index) {
        registry.nextChangeIndex = deriv.index + 1;
      }
    }

    const nextMeta = writeRegistryToMetadata(snap.metadata, registry);
    await this.store.commitCas(snap.version, ok.nextStateBytes, [], nextMeta);
    if (typeof this.chain.rememberAtomicBeef === 'function') {
      this.chain.rememberAtomicBeef(txidHex, atomicBeef);
    }
    return {
      txid: ok.txid,
      txidHex,
      vout: outputIndex,
      satoshis: internalizedOut?.satoshis ?? 0n,
      events: ok.events,
    };
  }

  /**
   * Export a versioned, private-key-free backup bundle containing the keyScheme, profileIndex,
   * monotonic BRC-155 counters, and BRC-29 push-payment metadata required for lossless restore.
   */
  async exportBackup() {
    const snap = await this.store.load();
    const registry = readRegistryFromMetadata(snap.metadata, this._registryDefaults());
    return buildBackupBundle(registry, this._registryDefaults());
  }

  /**
   * Restore versioned backup metadata into the wallet's CAS store, verifying root identityPubHex
   * and keyScheme match before adopting counters and BRC-29 payment derivations.
   */
  async restoreBackup(bundle, { force = false } = {}) {
    validateBackupBundle(bundle, {
      expectedIdentityPubHex: toHex(this.keys.identityPub),
      expectedKeyScheme: this.keyScheme,
    });
    const snap = await this.store.load();
    const existing = readRegistryFromMetadata(snap.metadata, this._registryDefaults());
    if (!force && (existing.nextReceiveIndex > 0 || existing.nextChangeIndex > 0 || existing.brc29Payments.length > 0)) {
      throw new WalletError('invalid-transition', 'refusing to overwrite non-empty derivation registry without force=true');
    }

    const rebuilt = readRegistryFromMetadata(null, {
      keyScheme: bundle.keyScheme,
      profileIndex: bundle.profileIndex ?? this.profileIndex,
      network: bundle.network ?? this.network,
      identityPubHex: toHex(this.keys.identityPub),
    });
    rebuilt.nextReceiveIndex = Math.max(bundle.nextReceiveIndex, existing.nextReceiveIndex);
    rebuilt.nextChangeIndex = Math.max(bundle.nextChangeIndex, existing.nextChangeIndex);

    // Re-derive and index every receive address 0..nextReceiveIndex-1 deterministically
    const metaByRecvIdx = new Map((bundle.receiveEntries ?? []).map((e) => [e.index, e]));
    for (let i = 0; i < rebuilt.nextReceiveIndex; ++i) {
      const derived = this._deriveIndexedAddress('receive', i);
      const prev = metaByRecvIdx.get(i);
      rebuilt.receiveEntries.push({
        index: i,
        address: derived.address,
        keyId: derived.deriv.keyId,
        derivationPrefix: derived.deriv.derivationPrefix,
        derivationSuffix: derived.deriv.derivationSuffix,
        lockingScriptHex: derived.lockingScriptHex,
        scriptHashHex: derived.scriptHashHex,
        createdAt: prev?.createdAt ?? Date.now(),
        status: prev?.status ?? 'active',
        everFunded: Boolean(prev?.everFunded),
        seen: Array.isArray(prev?.seen) ? prev.seen.slice() : [],
        ...(prev?.label != null ? { label: prev.label } : {}),
      });
      registerDerivationRecord(rebuilt, {
        lockingScript: derived.lockingScript,
        derivation: derived.deriv,
      });
    }

    // Re-derive and index every change address 0..nextChangeIndex-1 deterministically
    for (let i = 0; i < rebuilt.nextChangeIndex; ++i) {
      const derived = this._deriveIndexedAddress('change', i);
      rebuilt.changeEntries.push({
        index: i,
        address: derived.address,
        keyId: derived.deriv.keyId,
        derivationPrefix: derived.deriv.derivationPrefix,
        derivationSuffix: derived.deriv.derivationSuffix,
        lockingScriptHex: derived.lockingScriptHex,
        scriptHashHex: derived.scriptHashHex,
        createdAt: Date.now(),
      });
      registerDerivationRecord(rebuilt, {
        lockingScript: derived.lockingScript,
        derivation: derived.deriv,
      });
    }

    // Re-derive and index every persisted BRC-29 push payment
    for (const p of bundle.brc29Payments ?? []) {
      const senderPub = hexToBytes(p.senderIdentityKeyHex);
      const deriv = makeBrc29PaymentDerivation({
        senderIdentityKey: senderPub,
        derivationPrefix: p.derivationPrefix,
        derivationSuffix: p.derivationSuffix,
      });
      const derivedPub = this.keys.derivePublicKey({
        securityLevel: deriv.securityLevel,
        protocolName: deriv.protocolName,
        keyId: deriv.keyId,
        counterparty: senderPub,
        forSelf: true,
      });
      const pkh = unwrap(consumer.hash160(derivedPub), 'hash160(brc29-restore)').digest;
      const lockingScript = unwrap(consumer.p2pkhLockScript(pkh), 'p2pkhLockScript(brc29-restore)').script;
      const address = pubKeyToP2pkhAddress(derivedPub, this.network);
      const regEntry = registerDerivationRecord(rebuilt, {
        lockingScript,
        outpoint: p.outpoint ?? null,
        derivation: deriv,
      });
      rebuilt.brc29Payments.push({
        ...structuredClone(p),
        lockingScriptHex: regEntry.lockingScriptHex,
        scriptHashHex: regEntry.scriptHashHex,
        address,
      });
    }

    const nextMeta = writeRegistryToMetadata(snap.metadata, rebuilt);
    await this.store.commitCas(snap.version, snap.stateBytes, [], nextMeta);
    return rebuilt;
  }

  /**
   * Recover spendable UTXOs and signing derivations from a fresh device using:
   *  - deterministic BRC-155 full-range scan (0..highestIndex-1) when counters are provided
   *    (either via `backup` or explicit `highestReceiveIndex`/`highestChangeIndex`),
   *  - best-effort gap-scan (stopping after `gapLimit` empty indices) when counters are absent,
   *  - plus every BRC-29 push payment recorded in `backup.brc29Payments`.
   *
   * Every candidate UTXO is spend-checked via `chainIndexer.getSpends` and SPV-verified
   * against `headerStore` via pure-Bend `wallet.internalizeAction` before crediting!
   */
  async recoverFromChain({
    chainIndexer,
    proofSource,
    headerStore = this.headerStore,
    backup = null,
    highestReceiveIndex = null,
    highestChangeIndex = null,
    gapLimit = 20,
    force = false,
    spvFlags = 25,
    scriptWork = 4096,
    origin = this.defaultOrigin,
  }) {
    await this._requireApproval({ origin, action: 'internalize' });
    if (!chainIndexer || !proofSource || !headerStore) {
      throw new WalletError('missing-dependency', 'recoverFromChain requires { chainIndexer, proofSource, headerStore }');
    }

    let reg;
    if (backup) {
      reg = await this.restoreBackup(backup, { force: true });
    } else {
      const snap0 = await this.store.load();
      const st0 = wallet.decodeWalletState(snap0.stateBytes);
      reg = readRegistryFromMetadata(snap0.metadata, this._registryDefaults());
      if (!force && (st0.outputs.length > 0 || reg.nextReceiveIndex > 0 || reg.nextChangeIndex > 0)) {
        throw new WalletError('invalid-transition', 'refusing to recover into non-empty wallet without force=true');
      }
    }

    const recvLimit = highestReceiveIndex ?? (backup ? backup.nextReceiveIndex : null);
    const chgLimit = highestChangeIndex ?? (backup ? backup.nextChangeIndex : null);

    const recoveredOutputs = [];
    let skippedSpent = 0;
    let scannedReceive = 0;
    let scannedChange = 0;
    let scannedBrc29 = 0;

    const alreadyTracked = () => {
      return Promise.resolve(this.store.load()).then((s) => {
        const st = wallet.decodeWalletState(s.stateBytes);
        return new Set(st.outputs.map((o) => outpointKey(o.txid, o.vout)));
      });
    };

    const scanAndAbsorb = async ({ address, deriv }) => {
      const utxos = await chainIndexer.getUtxosByScriptHash(address);
      if (!Array.isArray(utxos) || utxos.length === 0) return { foundAny: false };

      let spentSet = new Set();
      if (typeof chainIndexer.getSpends === 'function') {
        const spends = await chainIndexer.getSpends(
          utxos.map((u) => ({ txidHex: u.txidHex, vout: u.vout })),
        );
        spentSet = new Set(spends.filter((s) => s && s.spent).map((s) => outpointKey(s.txidHex, s.vout)));
      }

      const tracked = await alreadyTracked();
      for (const u of utxos) {
        const opKey = outpointKey(u.txidHex, u.vout);
        if (spentSet.has(opKey)) {
          skippedSpent += 1;
          continue;
        }
        if (tracked.has(opKey)) continue;

        const [rawTx, mp] = await Promise.all([
          proofSource.getRawTx(u.txidHex),
          proofSource.getMerklePath(u.txidHex),
        ]);
        if (!(rawTx instanceof Uint8Array) || rawTx.length === 0) continue;
        if (!mp || !(mp.bumpBytes instanceof Uint8Array) || mp.bumpBytes.length === 0) continue;

        const hashed = consumer.hash256(rawTx);
        if (hashed.status !== 'ok' || toHex(hashed.digest) !== u.txidHex.toLowerCase()) continue;

        const atomicBeef = buildMinedAtomicBeef({
          txid: hexToBytes(u.txidHex),
          rawTx,
          bumpBytes: mp.bumpBytes,
        });
        const height = readFirstBumpHeightFromBeef(atomicBeef);
        if (height === null) continue;
        const spvAnchor = await headerStore.getSpvAnchorForHeight(height);
        if (!spvAnchor) continue;

        const spvOptions = {
          mode: 'atomic',
          baseHeight: spvAnchor.baseHeight,
          anchor: spvAnchor.anchor,
          headers: spvAnchor.headers,
          flags: spvFlags,
          scriptWork,
          minimumFee: 0n,
          finality: null,
        };

        const internalized = await this.internalizeDeposit({
          atomicBeef,
          outputIndex: u.vout,
          role: deriv.role === 'change' ? 'change' : 'receive',
          index: deriv.index,
          derivationPrefix: deriv.derivationPrefix,
          derivationSuffix: deriv.derivationSuffix,
          senderIdentityKey: deriv.role === 'brc29-payment' ? hexToBytes(deriv.counterpartyHex) : null,
          spvOptions,
          origin,
        });
        recoveredOutputs.push({
          txidHex: internalized.txidHex,
          vout: u.vout,
          satoshis: internalized.satoshis,
          role: deriv.role,
          index: deriv.index,
          address,
        });
      }
      return { foundAny: true };
    };

    const scanIndexedRole = async (role, explicitCount) => {
      let emptyRun = 0;
      let i = 0;
      let highestObserved = explicitCount != null ? explicitCount : 0;
      while (explicitCount != null ? i < explicitCount : emptyRun < gapLimit) {
        const derived = this._deriveIndexedAddress(role, i);
        if (role === 'receive') scannedReceive += 1;
        else scannedChange += 1;
        const { foundAny } = await scanAndAbsorb({ address: derived.address, deriv: derived.deriv });
        if (foundAny) {
          emptyRun = 0;
          if (i + 1 > highestObserved) highestObserved = i + 1;
        } else {
          emptyRun += 1;
        }
        i += 1;
      }

      // Persist full recovered range 0..highestObserved-1 so late payments are never orphaned.
      const snap = await this.store.load();
      const curReg = readRegistryFromMetadata(snap.metadata, this._registryDefaults());
      let dirty = false;
      if (role === 'receive') {
        if (curReg.nextReceiveIndex < highestObserved) {
          curReg.nextReceiveIndex = highestObserved;
          dirty = true;
        }
        const existingSet = new Set(curReg.receiveEntries.map((e) => e.index));
        for (let idx = 0; idx < curReg.nextReceiveIndex; ++idx) {
          const derived = this._deriveIndexedAddress('receive', idx);
          if (!existingSet.has(idx)) {
            curReg.receiveEntries.push({
              index: idx,
              address: derived.address,
              keyId: derived.deriv.keyId,
              derivationPrefix: derived.deriv.derivationPrefix,
              derivationSuffix: derived.deriv.derivationSuffix,
              lockingScriptHex: derived.lockingScriptHex,
              scriptHashHex: derived.scriptHashHex,
              createdAt: Date.now(),
              status: 'active',
              everFunded: false,
              seen: [],
            });
            dirty = true;
          }
          registerDerivationRecord(curReg, { lockingScript: derived.lockingScript, derivation: derived.deriv });
        }
      } else {
        if (curReg.nextChangeIndex < highestObserved) {
          curReg.nextChangeIndex = highestObserved;
          dirty = true;
        }
        const existingSet = new Set(curReg.changeEntries.map((e) => e.index));
        for (let idx = 0; idx < curReg.nextChangeIndex; ++idx) {
          const derived = this._deriveIndexedAddress('change', idx);
          if (!existingSet.has(idx)) {
            curReg.changeEntries.push({
              index: idx,
              address: derived.address,
              keyId: derived.deriv.keyId,
              derivationPrefix: derived.deriv.derivationPrefix,
              derivationSuffix: derived.deriv.derivationSuffix,
              lockingScriptHex: derived.lockingScriptHex,
              scriptHashHex: derived.scriptHashHex,
              createdAt: Date.now(),
            });
            dirty = true;
          }
          registerDerivationRecord(curReg, { lockingScript: derived.lockingScript, derivation: derived.deriv });
        }
      }
      if (dirty) {
        await this.store.commitCas(snap.version, snap.stateBytes, [], writeRegistryToMetadata(snap.metadata, curReg));
      }
    };

    await scanIndexedRole('receive', recvLimit);
    await scanIndexedRole('change', chgLimit);

    // Scan persisted BRC-29 push payments (requires backup metadata!)
    for (const p of reg.brc29Payments ?? []) {
      scannedBrc29 += 1;
      const deriv = makeBrc29PaymentDerivation({
        senderIdentityKey: hexToBytes(p.senderIdentityKeyHex),
        derivationPrefix: p.derivationPrefix,
        derivationSuffix: p.derivationSuffix,
      });
      await scanAndAbsorb({ address: p.address, deriv });
    }

    const balanceSatoshis = await this.getBalance(null, origin);
    return {
      recoveredOutputs,
      skippedSpent,
      scannedReceive,
      scannedChange,
      scannedBrc29,
      balanceSatoshis,
    };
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
