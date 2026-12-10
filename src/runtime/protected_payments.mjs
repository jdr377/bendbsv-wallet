import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import { WalletError } from './wallet_runtime.mjs';
import { p2pkhAddressToLockingScript } from './address.mjs';
import {
  bytesToHex, hexToBytes, lookupDerivationForOutput, outpointKey, readRegistryFromMetadata,
  registerDerivationRecord, toSignerDerivation, writeRegistryToMetadata,
} from './derivation_registry.mjs';

const METADATA_KEY = 'protectedPayments177';
const ACCEPTED = new Set([
  'ACCEPTED', 'ACCEPTED_BY_NETWORK', 'SEEN_ON_NETWORK', 'SEEN_MULTIPLE_NODES', 'MINED', 'CONFIRMED', 'IMMUTABLE',
]);

function processorAccepted(status, txid) {
  return status?.txidHex === txid && ACCEPTED.has(String(status.rawStatus ?? '').trim().toUpperCase());
}

function requireOk(result, context) {
  if (result?.status !== 'ok') throw new WalletError(result?.status ?? 'runtime-failed', context);
  return result;
}

function protectedRecords(metadata) {
  return metadata?.[METADATA_KEY] ?? {};
}

function txidOf(tx) {
  return bytesToHex(requireOk(consumer.hash256(tx), 'protected transaction ID').digest);
}

export class ProtectedPayments {
  constructor(runtime) {
    this.runtime = runtime;
    this.timer = null;
    this.poll = null;
  }

  start({ intervalMs = 5000, onError = () => {} } = {}) {
    if (!Number.isSafeInteger(intervalMs) || intervalMs < 1 || typeof onError !== 'function') {
      throw new WalletError('bad-argument', 'invalid protected-payment monitor options');
    }
    const { chain, headerStore } = this.runtime;
    if (!headerStore || !chain.chainIndexer?.getSpends || !chain.getConfirmedBeef || !chain.getStatus ||
        !chain.requiresFundingEvidence) {
      throw new WalletError('missing-dependency', 'protected payments require an authoritative proof, spend, and status monitor');
    }
    if (this.timer === null) {
      this.timer = setInterval(() => this.tick().catch(onError), intervalMs);
      this.timer.unref?.();
    }
    return () => this.stop();
  }

  stop() {
    if (this.timer !== null) clearInterval(this.timer);
    this.timer = null;
  }

  async clock() {
    return { now: BigInt(Math.floor(Date.now() / 1000)), height: await this.runtime.getHeight() };
  }

  async signSpend(snapshot, source, script, amount, rate, floor, beef, spv, reference, derivation) {
    const built = requireOk(consumer.buildDistribution({
      mode: 'sweep', version: 2, satPerKb: rate, dustFloor: floor, outputScripts: [script],
      sources: [{ ...source, unlockingSize: 107 }],
    }), 'build anchor spend');
    if (built.outputTotal !== amount) throw new WalletError('invalid-receipt', 'anchor spend differs from its authorized value');
    const created = requireOk(wallet.createAction({
      state: snapshot.stateBytes, reference, draftTx: built.rawTx, inputBeef: beef,
      spv, noSend: true,
    }), 'stage anchor spend for signing');
    const sig = requireOk(await this.runtime.keys.signInput({
      draftTx: built.rawTx, inputIndex: 0, sourceSatoshis: source.satoshis,
      sourceLockingScript: source.lockingScript, expectedRecipientScript: script,
      expectedRecipientSatoshis: amount, derivation,
    }), 'sign protected anchor spend');
    return requireOk(wallet.signAction({
      state: created.nextStateBytes, reference, spv, noSend: true,
      spends: [{ inputIndex: 0, unlockingScript: sig.unlockingScript }],
    }), 'verify signed anchor spend').signedTx;
  }

  async create({ address, amountSatoshis, label, reference, peer = null, origin = this.runtime.defaultOrigin }) {
    const rt = this.runtime;
    if (this.timer === null) throw new WalletError('missing-dependency', 'start the protected-payment monitor before prefunding');
    if (typeof reference !== 'string' || !reference || reference === '__proto__') {
      throw new WalletError('bad-argument', 'protected payment requires a stable reference');
    }
    const amount = BigInt(amountSatoshis);
    const recipientScript = p2pkhAddressToLockingScript(address, { network: rt.network }).lockingScript;
    const { satPerKb, minOutputSatoshis: dustFloor } = await rt.getFeePolicy({ peer });
    const terms = { label, amount, satPerKb, dustFloor, recipientScript };
    const quoted = requireOk(wallet.quoteProtectedPayment({
      ...terms, reclaimScript: recipientScript, ...await this.clock(),
    }), 'quote finite protected payment');
    await rt._requireApproval({ origin, action: 'createPayment', satoshis: quoted.anchorSatoshis });

    if (Object.hasOwn(protectedRecords((await rt.store.load()).metadata), reference)) {
      throw new WalletError('duplicate-reference', 'protected reference already exists');
    }

    const fundingAddress = await rt.createReceiveAddress({ origin, label: 'Protected payment funding' });
    const funding = await rt._executeSpend({
      recipientLock: fundingAddress.lockingScript, amountSatoshis: quoted.anchorSatoshis,
      satPerKb, minOutputSatoshis: dustFloor, origin, autoBroadcast: false,
      trackedRecipient: true,
    });
    const queued = (await rt.store.load()).outbox.find((row) => row.txidHex === funding.txidHex);
    if (!queued) throw new WalletError('missing-dependency', 'dedicated funding outbox entry is missing');
    await rt.checkBroadcastInputs(funding.signedTx, funding.txidHex);
    const submission = await rt.chain.broadcast(funding.txidHex, funding.signedTx);
    if (!(submission?.accepted && processorAccepted(submission, funding.txidHex)) &&
        !processorAccepted(await rt.chain.getStatus(funding.txidHex), funding.txidHex)) {
      throw new WalletError('missing-dependency', 'dedicated funding was not immediately accepted by the processor');
    }
    await rt.store.markDelivered(queued.id);
    const anchor = { txid: funding.txid, vout: funding.recipientOutputIndex };
    const beef = await rt.chain.getInputBeef(funding.txidHex);
    if (!beef?.length) throw new WalletError('missing-dependency', 'accepted anchor has no verifiable BEEF');
    const spv = await rt.chain.getSpvOptions('beef', { beefBytes: beef });
    const snapshot = await rt.refreshChainEvidence();
    const registry = readRegistryFromMetadata(snapshot.metadata, rt._registryDefaults());
    const anchorRow = wallet.decodeWalletState(snapshot.stateBytes).outputs.find((row) =>
      bytesToHex(row.txid) === funding.txidHex && row.vout === anchor.vout);
    const key = anchorRow && lookupDerivationForOutput(registry, anchorRow);
    if (!key) throw new WalletError('missing-dependency', 'dedicated funding is missing its custody derivation');
    const reclaimIndex = registry.nextChangeIndex;
    const reclaim = rt._deriveIndexedAddress('change', reclaimIndex);
    const reclaimScript = reclaim.lockingScript;
    const derivation = toSignerDerivation(key);
    const rootTx = await this.signSpend(snapshot, anchorRow, recipientScript, amount, satPerKb, dustFloor, beef, spv,
      'protected-root', derivation);
    const reclaimTx = await this.signSpend(snapshot, anchorRow, reclaimScript, quoted.reclaimSatoshis, satPerKb, dustFloor, beef, spv,
      'protected-reclaim', derivation);
    const currentSpv = await rt.chain.getSpvOptions('beef', { beefBytes: beef });
    const sealed = requireOk(wallet.sealProtectedPayment({
      ...terms, ...await this.clock(), reclaimScript, state: snapshot.stateBytes, accepted: true,
      anchor, anchorScript: anchorRow.lockingScript, rootTx, reclaimTx, beef, spv: currentSpv,
    }), 'seal protected payment before release');
    const txidHex = txidOf(rootTx);
    const rootBeef = new Uint8Array(7 + rootTx.length);
    rootBeef.set([2, 0, 0xbe, 0xef, 0, 1, 0]);
    rootBeef.set(rootTx, 7);
    const merged = requireOk(consumer.mergeBeef(beef, rootBeef), 'assemble protected payment ancestry');
    const { atomicBeef } = requireOk(consumer.encodeAtomicBeef(hexToBytes(txidHex), merged.beef), 'bind protected payment BEEF');
    if (Object.hasOwn(protectedRecords(snapshot.metadata), reference)) {
      throw new WalletError('duplicate-reference', 'protected reference already exists');
    }
    registry.nextChangeIndex += 1;
    registry.changeEntries.push({
      index: reclaimIndex, address: reclaim.address, keyId: reclaim.deriv.keyId,
      derivationPrefix: reclaim.deriv.derivationPrefix, derivationSuffix: reclaim.deriv.derivationSuffix,
      lockingScriptHex: reclaim.lockingScriptHex, scriptHashHex: reclaim.scriptHashHex, createdAt: Date.now(),
    });
    registerDerivationRecord(registry, {
      lockingScript: reclaimScript, outpoint: outpointKey(txidOf(reclaimTx), 0), derivation: reclaim.deriv,
    });
    const metadata = writeRegistryToMetadata(snapshot.metadata, registry);
    metadata[METADATA_KEY] = {
      ...protectedRecords(metadata),
      [reference]: { origin, label, address, amount: amount.toString(), recordHex: bytesToHex(sealed.recordBytes) },
    };
    await rt.store.commitCas(snapshot.version, sealed.nextStateBytes, [], metadata);
    const saved = wallet.decodeProtectedPayment(sealed.recordBytes);
    return { reference, txidHex, signedTx: rootTx, atomicBeef, deadline: saved.deadline, mode: saved.mode };
  }

  async observation(record) {
    const rt = this.runtime;
    const rootId = txidOf(record.rootTx);
    let status;
    try {
      status = await rt.chain.getStatus(rootId);
    } catch {
      status = null;
    }
    const known = status?.txidHex === rootId;
    const absent = known && (status.rawStatus === 'NOT_FOUND' || status.detail === 'not found' ||
      status.status === 'rejected' || status.status === 'invalid');
    let observation = processorAccepted(status, rootId) ? 'root-accepted' : 'unknown';
    let atomicBeef = null;
    let spv = null;
    try {
      const [report] = await rt._checkSpends([record.anchor], rt.chain.chainIndexer);
      if (report && !report.spent && absent && observation === 'unknown') {
        observation = 'anchor-unspent';
      }
      if (report?.spent && /^[0-9a-f]{64}$/.test(report.spendingTxidHex ?? '')) {
        atomicBeef = await rt.chain.getConfirmedBeef(report.spendingTxidHex);
        if (atomicBeef) spv = await rt.chain.getSpvOptions('atomic', { beefBytes: atomicBeef });
      }
    } catch {
      // Missing status never authorizes a reclaim.
    }
    return { observation, atomicBeef, spv };
  }

  async step(reference, revoke, origin) {
    const rt = this.runtime;
    const snapshot = await rt.refreshChainEvidence();
    const entries = protectedRecords(snapshot.metadata);
    if (!Object.hasOwn(entries, reference)) throw new WalletError('unknown-reference', 'protected action');
    const entry = entries[reference];
    if (revoke && entry.origin !== origin) throw new WalletError('permission-denied', 'protected action origin');
    const recordBytes = hexToBytes(entry.recordHex);
    const record = wallet.decodeProtectedPayment(recordBytes);
    const { observation, atomicBeef, spv } = await this.observation(record);
    let state = snapshot.stateBytes;
    if (atomicBeef && spv) {
      const proved = wallet.observeMined({ state, atomicBeef, spv });
      if (proved.status === 'ok') state = proved.nextStateBytes;
    }
    const next = requireOk(wallet.advanceProtectedPayment({
      state, recordBytes, revoke, observation, ...await this.clock(),
    }), 'advance protected action');
    const nextHex = bytesToHex(next.recordBytes);
    if (nextHex !== entry.recordHex || bytesToHex(snapshot.stateBytes) !== bytesToHex(next.nextStateBytes)) {
      await rt.store.commitCas(snapshot.version, next.nextStateBytes, [], {
        ...snapshot.metadata, [METADATA_KEY]: { ...entries, [reference]: { ...entry, recordHex: nextHex } },
      });
    }
    if (next.directive === 'submit-reclaim') {
      const txidHex = txidOf(record.reclaimTx);
      await rt.checkBroadcastInputs(record.reclaimTx, txidHex);
      await rt.chain.broadcast(txidHex, record.reclaimTx);
    }
    return { reference, directive: next.directive, phase: wallet.decodeProtectedPayment(next.recordBytes).phase };
  }

  async tick() {
    if (this.poll) return this.poll;
    const run = async () => {
      const records = protectedRecords((await this.runtime.store.load()).metadata);
      const results = [];
      for (const reference of Object.keys(records)) {
        try {
          results.push(await this.step(reference, false));
        } catch (error) {
          results.push({ reference, error: error.status ?? 'protected-monitor-failed' });
        }
      }
      return results;
    };
    this.poll = run();
    try { return await this.poll; } finally { this.poll = null; }
  }
}
