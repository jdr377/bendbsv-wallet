import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import { WalletError } from './wallet_runtime.mjs';
import { p2pkhAddressToLockingScript } from './address.mjs';
import {
  bytesToHex, hexToBytes, lookupDerivationForOutput, outpointKey, readRegistryFromMetadata,
  registerDerivationRecord, toSignerDerivation, writeRegistryToMetadata,
} from './derivation_registry.mjs';

const METADATA_KEY = 'protectedPayments177';
const BATCH_KEY = 'protectedBatches177';
const SYNC_SCHEMA = 'bendbsv-protected-sync-v1';
const FENCE_KEY = 'protectedPublisherFences177';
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

function validChildReference(reference) {
  return typeof reference === 'string' && Boolean(reference) && reference !== '__proto__';
}

function validChildReferences(references) {
  return references === undefined || (Array.isArray(references) &&
    references.every(validChildReference) && new Set(references).size === references.length);
}

function tokenPoints(points) {
  if (!Array.isArray(points) || points.length > 64 || points.some((point) => !point ||
      !/^[0-9a-f]{64}$/.test(point.txidHex) || !Number.isInteger(point.vout) || point.vout < 0 || point.vout > 0xffffffff)) {
    throw new WalletError('bad-argument', 'invalid explicit protected token outpoints');
  }
  if (new Set(points.map(({ txidHex, vout }) => outpointKey(txidHex, vout))).size !== points.length) {
    throw new WalletError('invalid-format', 'duplicate protected token outpoint');
  }
  return points.map(({ txidHex, vout }) => ({ txid: hexToBytes(txidHex), vout }));
}

function mergeTokenFacts(...groups) {
  const facts = new Map();
  for (const row of groups.flat()) {
    const key = outpointKey(row.txidHex, row.vout);
    const previous = facts.get(key);
    if (previous && (previous.assetId !== row.assetId || previous.units !== row.units)) {
      throw new WalletError('invalid-format', 'conflicting protected token evidence');
    }
    facts.set(key, row);
  }
  if (facts.size > 64) throw new WalletError('resource-limit', 'too many protected token dependencies');
  return [...facts.values()].sort((a, b) => outpointKey(a.txidHex, a.vout).localeCompare(outpointKey(b.txidHex, b.vout)));
}

function storedTokenFacts(rows) {
  if (rows === undefined) return [];
  tokenPoints(rows);
  if (rows.some(({ assetId, units }) => !/^[0-9a-f]{64}_0$/.test(assetId) ||
      !/^[1-9][0-9]{0,19}$/.test(units) || BigInt(units) > 0xffffffffffffffffn)) {
    throw new WalletError('invalid-format', 'invalid protected token evidence');
  }
  return rows;
}

function wireAdmissions(batch) {
  return mergeTokenFacts(batch.tokens ?? [], batch.pendingChild?.tokens ?? []).map(({ txidHex, vout, assetId }) => ({
    point: { txid: hexToBytes(txidHex), vout },
    asset: { txid: hexToBytes(assetId.slice(0, 64)).reverse(), vout: 0 },
  }));
}

function factsForTransaction(rows, raw) {
  if (!rows?.length) return [];
  const { outpoints } = requireOk(consumer.txInputOutpoints(raw), 'read protected token spends');
  const keys = new Set(outpoints.map(({ txid, vout }) => outpointKey(txid, vout)));
  return rows.filter(({ txidHex, vout }) => keys.has(outpointKey(txidHex, vout)));
}

function decodeTokenFacts(beef, points) {
  const { tokens } = requireOk(wallet.describeProtectedTokens({ beef, points }), 'decode protected token sources');
  return tokens.map(({ point, asset, units }) => ({
    txidHex: bytesToHex(point.txid), vout: point.vout,
    assetId: bytesToHex(asset.txid.slice().reverse()) + '_' + asset.vout, units: units.toString(),
  }));
}

function checkStoredTokenFacts(beef, tokens) {
  if (!tokens.length) return;
  const actual = decodeTokenFacts(beef, tokenPoints(tokens));
  if (actual.some(({ assetId, units }, index) => assetId !== tokens[index].assetId || units !== tokens[index].units)) {
    throw new WalletError('invalid-format', 'protected token quantities or assets disagree with BEEF');
  }
}

function tokenApproval(tokens) {
  return tokens.length ? { protectedTokens: tokens.map(({ units, ...row }) => ({ ...row, units: BigInt(units) })) } : {};
}

export class ProtectedPayments {
  constructor(runtime) {
    this.runtime = runtime;
    this.timer = null;
    this.poll = null;
  }

  async exportSync({ references, origin = this.runtime.defaultOrigin } = {}) {
    const rt = this.runtime;
    const snapshot = await rt.store.load();
    const stored = protectedRecords(snapshot.metadata);
    const refs = references ?? Object.keys(stored).filter((key) => stored[key].origin === origin);
    if (!Array.isArray(refs) || refs.length > 64 || new Set(refs).size !== refs.length ||
        refs.some((reference) => typeof reference !== 'string' || reference === '__proto__')) {
      throw new WalletError('bad-argument', 'invalid protected sync references');
    }
    const registry = readRegistryFromMetadata(snapshot.metadata, rt._registryDefaults());
    const tracked = wallet.decodeWalletState(snapshot.stateBytes);
    const outputs = [];
    const records = refs.map((reference) => {
      const entry = Object.hasOwn(stored, reference) && stored[reference];
      if (!entry || entry.origin !== origin) throw new WalletError('permission-denied', 'protected sync reference origin');
      const record = wallet.decodeProtectedPayment(hexToBytes(entry.recordHex));
      const anchor = outpointKey(record.anchor.txid, record.anchor.vout);
      const output = tracked.outputs.find((row) => outpointKey(row.txid, row.vout) === anchor);
      const receive = output && lookupDerivationForOutput(registry, output);
      const reclaim = registry.outpointDerivations[outpointKey(txidOf(record.reclaimTx), 0)];
      if (!output || receive?.role !== 'receive' || reclaim?.role !== 'change') {
        throw new WalletError('missing-dependency', 'protected sync requires anchor and reclaim derivations');
      }
      outputs.push(output);
      const { label, address, amount, batch = false, recordHex, callerBeefHex, callerSatoshis } = entry;
      return {
        reference, label, address, amount, batch, recordHex, callerBeefHex, callerSatoshis, receive: receive.index,
        change: reclaim.index, revokePending: entry.revokeWhilePublishing === true,
      };
    });
    const batches = Object.entries(snapshot.metadata?.[BATCH_KEY] ?? {})
      .filter(([, batch]) => batch.roots.length && batch.origin === origin && batch.roots.every((reference) => refs.includes(reference)));
    if (batches.some(([, batch]) => batch.pendingChild)) {
      throw new WalletError('outpoint-reserved', 'complete or abort the pending batch child before syncing its batch');
    }
    const stateHex = bytesToHex(wallet.encodeWalletState({ ...wallet.emptyWalletState(), outputs }));
    const plaintext = new TextEncoder().encode(JSON.stringify({
      schema: SYNC_SCHEMA, profileIndex: rt.profileIndex, network: rt.network, origin, stateHex, records, batches,
    }));
    return rt.encryptMessage({ recipientPub: rt.keys.identityPub, plaintext, origin });
  }

  async importSync(options) {
    if (this.timer || this.poll || this.merging) {
      throw new WalletError('invalid-transition', 'quiesce the protected monitor before merging stores');
    }
    this.merging = true;
    try {
      return await this.mergeSync(options);
    } finally {
      this.merging = false;
    }
  }

  async mergeSync({ envelope, origin = this.runtime.defaultOrigin }) {
    const rt = this.runtime;
    if (!(envelope instanceof Uint8Array)) throw new WalletError('bad-argument', 'protected sync envelope must be bytes');
    await rt._requireApproval({ origin, action: 'internalize' });
    const { senderPub, plaintext } = await rt.decryptMessage(envelope);
    if (bytesToHex(senderPub) !== bytesToHex(rt.keys.identityPub)) {
      throw new WalletError('wrong-recipient', 'protected sync sender differs from this wallet identity');
    }
    let payload;
    try {
      payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
    } catch {
      throw new WalletError('invalid-format', 'invalid protected sync payload');
    }
    if (payload?.schema !== SYNC_SCHEMA || !Array.isArray(payload.records) || payload.records.length > 64) {
      throw new WalletError('invalid-format', 'invalid protected sync package');
    }
    if (payload.origin !== origin || payload.profileIndex !== rt.profileIndex || payload.network !== rt.network) {
      throw new WalletError('wrong-recipient', 'protected sync wallet profile or origin differs');
    }
    const peerState = hexToBytes(payload.stateHex);
    const peerOutputs = wallet.decodeWalletState(peerState).outputs;
    const snapshot = await rt.refreshChainEvidence();
    let state = snapshot.stateBytes;
    const records = { ...protectedRecords(snapshot.metadata) };
    const registry = readRegistryFromMetadata(snapshot.metadata, rt._registryDefaults());
    const seen = new Set();
    const references = [];
    for (const entry of payload.records) {
      if (!entry) throw new WalletError('invalid-format', 'missing protected sync record');
      const { reference, recordHex, label, address, amount, batch, callerBeefHex, callerSatoshis, revokePending, receive, change } = entry;
      if (typeof reference !== 'string' || !reference || reference === '__proto__' || seen.has(reference) ||
          typeof amount !== 'string' || !/^[0-9]+$/.test(amount) || typeof label !== 'string' || typeof address !== 'string' ||
          typeof batch !== 'boolean' || typeof revokePending !== 'boolean' ||
          ![receive, change].every((index) => Number.isSafeInteger(index) && index >= 0 && index < Number.MAX_SAFE_INTEGER) ||
          (callerSatoshis !== undefined && (typeof callerSatoshis !== 'string' || !/^[0-9]+$/.test(callerSatoshis)))) {
        throw new WalletError('invalid-format', 'invalid protected sync record');
      }
      seen.add(reference);
      const peerRecordBytes = hexToBytes(recordHex);
      const peer = wallet.decodeProtectedPayment(peerRecordBytes);
      const local = Object.hasOwn(records, reference) ? records[reference] : undefined;
      if (local && (local.origin !== origin || local.label !== label || local.address !== address || local.amount !== amount ||
          Boolean(local.batch) !== batch || local.callerSatoshis !== callerSatoshis)) {
        throw new WalletError('invalid-format', 'protected sync reference terms differ');
      }
      const merged = requireOk(wallet.mergeProtectedPayment({
        state, recordBytes: local && hexToBytes(local.recordHex), peerState, peerRecordBytes,
        revokePending: revokePending || local?.revokeWhilePublishing === true,
      }), 'merge protected lifecycle');
      state = merged.nextStateBytes;
      const result = wallet.decodeProtectedPayment(merged.recordBytes);
      const anchor = outpointKey(peer.anchor.txid, peer.anchor.vout);
      const reclaim = outpointKey(txidOf(peer.reclaimTx), 0);
      const receiveKey = rt._deriveIndexedAddress('receive', receive);
      const returnKey = rt._deriveIndexedAddress('change', change);
      const source = peerOutputs.find((row) => outpointKey(row.txid, row.vout) === anchor);
      if (!source || bytesToHex(source.lockingScript) !== receiveKey.lockingScriptHex) {
        throw new WalletError('invalid-format', 'protected sync anchor derivation differs');
      }
      for (const [point, key] of [[anchor, receiveKey], [reclaim, returnKey]]) {
        const existing = registry.outpointDerivations[point];
        if (existing && existing.lockingScriptHex !== key.lockingScriptHex) {
          throw new WalletError('invalid-format', 'protected sync derivation conflicts with local registry');
        }
        registerDerivationRecord(registry, { lockingScript: key.lockingScript, outpoint: point, derivation: key.deriv });
      }
      registry.nextReceiveIndex = Math.max(registry.nextReceiveIndex, receive + 1);
      registry.nextChangeIndex = Math.max(registry.nextChangeIndex, change + 1);
      const saved = { origin, label, address, amount, batch, callerBeefHex, callerSatoshis, ...local, recordHex: bytesToHex(merged.recordBytes) };
      if (merged.revokePending) saved.revokeWhilePublishing = true;
      else delete saved.revokeWhilePublishing;
      if (result.phase === 'publishing' || result.phase === 'root-observed') {
        saved.publication = { txidHex: txidOf(result.rootTx), state: result.phase === 'publishing' ? 'uncertain' : 'accepted' };
      } else if (saved.publication?.state === 'queued' && result.phase !== 'active') {
        saved.publication = { ...saved.publication, state: 'expired' };
      }
      records[reference] = saved;
      references.push(reference);
    }
    const batches = this.mergeSyncBatches(payload.batches ?? [], snapshot.metadata?.[BATCH_KEY] ?? {}, records, seen, origin);
    if (references.length) {
      const metadata = writeRegistryToMetadata(snapshot.metadata, registry);
      await rt.store.commitCas(snapshot.version, state, [], { ...metadata, [METADATA_KEY]: records, [BATCH_KEY]: batches });
    }
    return { references };
  }

  mergeSyncBatches(incoming, existing, records, rootReferences, origin) {
    if (!Array.isArray(incoming) || incoming.length > 64) {
      throw new WalletError('invalid-format', 'invalid protected sync batches');
    }
    const batches = { ...existing };
    const seen = new Set();
    const sameList = (a, b) => a.length === b.length && a.every((item, index) => item === b[index]);
    for (const row of incoming) {
      if (!Array.isArray(row) || row.length !== 2) throw new WalletError('invalid-format', 'invalid protected sync batch');
      const [reference, peer] = row;
      if (typeof reference !== 'string' || !reference || reference === '__proto__' || seen.has(reference) ||
          peer?.origin !== origin || !Array.isArray(peer.roots) || !peer.roots.length || peer.roots.length > 16 ||
          new Set(peer.roots).size !== peer.roots.length ||
          peer.roots.some((root) => !rootReferences.has(root) || !records[root]?.batch) ||
          !Array.isArray(peer.children) || peer.children.length > 48 || peer.pendingChild !== undefined ||
          !validChildReferences(peer.childReferences) || (!peer.children.length && !peer.childReferences?.length)) {
        throw new WalletError('invalid-format', 'invalid protected sync batch');
      }
      seen.add(reference);
      const foreign = peer.foreign;
      if (foreign !== undefined && (!Array.isArray(foreign?.roots) || !foreign.roots.length || foreign.roots.length > 16 ||
          !Array.isArray(foreign.ancestors) || foreign.ancestors.length > 48 ||
          foreign.ancestors.some((raw) => typeof raw !== 'string') ||
          foreign.roots.some((root) => !root || [root.rootTxHex, root.statementHex, root.signer, root.signature]
            .some((value) => typeof value !== 'string' || !/^(?:[a-f0-9]{2})+$/i.test(value))))) {
        throw new WalletError('invalid-format', 'invalid foreign protected sync members');
      }
      const local = Object.hasOwn(batches, reference) ? batches[reference] : undefined;
      if (local?.pendingChild) throw new WalletError('outpoint-reserved', 'the local protected batch has a pending child');
      const childReferences = [...new Set([...(local?.childReferences ?? []), ...(peer.childReferences ?? [])])];
      const tokens = storedTokenFacts(peer.tokens);
      if ((local && (local.origin !== origin || !sameList(local.roots, peer.roots) || !sameList(local.children, peer.children) ||
          JSON.stringify(local.foreign) !== JSON.stringify(foreign) ||
          JSON.stringify(local.tokens ?? []) !== JSON.stringify(tokens))) ||
          Object.entries(batches).some(([key, batch]) => key !== reference && batch.roots.some((root) => peer.roots.includes(root)))) {
        throw new WalletError('invalid-format', 'protected sync batch members conflict');
      }
      hexToBytes(peer.beefHex);
      const upstream = new Set([
        ...(foreign?.roots ?? []).map(({ rootTxHex }) => txidOf(hexToBytes(rootTxHex))),
        ...(foreign?.ancestors ?? []).map((raw) => txidOf(hexToBytes(raw))),
      ]);
      const ids = new Set([
        ...upstream,
        ...peer.roots.map((root) => txidOf(wallet.decodeProtectedPayment(hexToBytes(records[root].recordHex)).rootTx)),
        ...peer.children.map((child) => txidOf(hexToBytes(child))),
      ]);
      if (ids.size !== peer.roots.length + peer.children.length + (foreign?.roots.length ?? 0) + (foreign?.ancestors.length ?? 0)) {
        throw new WalletError('invalid-format', 'duplicate protected sync batch member');
      }
      const merged = { origin, roots: peer.roots, children: peer.children, beefHex: local?.beefHex ?? peer.beefHex,
        ...(foreign ? { foreign } : {}),
        ...(childReferences.length ? { childReferences } : {}),
        ...(tokens.length ? { tokens } : {}),
        ...(local?.tokenAdmitted ? { tokenAdmitted: local.tokenAdmitted } : {}),
      };
      if (peer.intent) {
        const readIntent = (intent) => {
          if (!Array.isArray(intent.ordered) || !intent.ordered.length || intent.ordered.length > 64 ||
              new Set(intent.ordered).size !== intent.ordered.length || intent.ordered.some((id) => !ids.has(id)) ||
              !Array.isArray(intent.requested) || !intent.requested.length ||
              new Set(intent.requested).size !== intent.requested.length ||
              intent.requested.some((id) => !intent.ordered.includes(id) || upstream.has(id)) ||
              !intent.results || Object.keys(intent.results).length !== intent.ordered.length) {
            throw new WalletError('invalid-format', 'invalid protected sync intent');
          }
          const binding = JSON.stringify([reference, origin, peer.roots, peer.children, intent.ordered, [...intent.requested].sort(),
            ...(foreign ? [foreign] : []), ...(tokens.length ? [tokens] : []),
          ]);
          const id = requireOk(consumer.sha256(new TextEncoder().encode(binding)), 'bind protected sync intent').digest;
          return { id, results: intent.ordered.map((txid) => intent.results[txid]) };
        };
        const source = readIntent(peer.intent);
        const destination = local?.intent ? readIntent(local.intent) : null;
        const joined = requireOk(wallet.mergeProtectedIntent({
          localId: destination?.id ?? source.id, local: destination?.results, peerId: source.id, peer: source.results,
        }), 'merge protected batch outcomes');
        merged.intent = {
          requested: local?.intent?.requested ?? peer.intent.requested,
          ordered: peer.intent.ordered,
          results: Object.fromEntries(peer.intent.ordered.map((txid, index) => [txid, joined.results[index]])),
        };
      } else if (local?.intent) {
        merged.intent = local.intent;
      }
      batches[reference] = merged;
    }
    return batches;
  }

  backup(snapshot) {
    return {
      version: 1,
      stateHex: bytesToHex(snapshot.stateBytes),
      records: structuredClone(protectedRecords(snapshot.metadata)),
      batches: structuredClone(snapshot.metadata?.[BATCH_KEY] ?? {}),
      pending: snapshot.outbox
        .filter((item) => item.kind === 'broadcast' && !item.delivered)
        .map((item) => ({ txidHex: item.txidHex, signedTxHex: bytesToHex(item.signedTx) })),
    };
  }

  restore(snapshot, saved, metadata) {
    if (snapshot.outbox.length || bytesToHex(snapshot.stateBytes) !== bytesToHex(wallet.encodeWalletState(wallet.emptyWalletState())) ||
        Object.keys(protectedRecords(snapshot.metadata)).length || Object.keys(snapshot.metadata?.[BATCH_KEY] ?? {}).length) {
      throw new WalletError('invalid-transition', 'full wallet restore requires an empty authoritative store');
    }
    const isRecordMap = (value) => value && typeof value === 'object' && !Array.isArray(value);
    const isHex = (value) => typeof value === 'string' && /^(?:[0-9a-f]{2})+$/.test(value);
    if (!saved || saved.version !== 1 || !isHex(saved.stateHex) || !isRecordMap(saved.records) ||
        !isRecordMap(saved.batches) || !Array.isArray(saved.pending)) {
      throw new WalletError('invalid-format', 'invalid private protected-state backup');
    }
    const stateBytes = hexToBytes(saved.stateHex);
    wallet.decodeWalletState(stateBytes);
    const protectedIds = new Set();
    for (const entry of Object.values(saved.records)) {
      if (!entry || !isHex(entry.recordHex) || typeof entry.origin !== 'string') {
        throw new WalletError('invalid-format', 'invalid protected backup record');
      }
      const recordBytes = hexToBytes(entry.recordHex);
      const record = wallet.decodeProtectedPayment(recordBytes);
      requireOk(wallet.advanceProtectedPayment({
        state: stateBytes, recordBytes, now: 0n, height: 0n, observation: 'unknown',
      }), 'match restored protected record to its anchor');
      const rootId = txidOf(record.rootTx);
      protectedIds.add(rootId);
      protectedIds.add(txidOf(record.reclaimTx));
      if (entry.publication && entry.publication.txidHex !== rootId) {
        throw new WalletError('invalid-format', 'protected backup publication differs from the root');
      }
    }
    for (const batch of Object.values(saved.batches)) {
      if (!batch || !Array.isArray(batch.roots) || !Array.isArray(batch.children) || !isHex(batch.beefHex) ||
          batch.roots.some((reference) => !Object.hasOwn(saved.records, reference) || saved.records[reference].origin !== batch.origin) ||
          batch.children.some((bytes) => !isHex(bytes)) || !validChildReferences(batch.childReferences)) {
        throw new WalletError('invalid-format', 'invalid protected backup batch');
      }
      storedTokenFacts(batch.tokens);
      if (batch.pendingChild !== undefined) {
        const draft = batch.pendingChild;
        if (!draft || !validChildReference(draft.reference) || batch.childReferences?.includes(draft.reference) ||
            batch.intent || (!batch.roots.length && !batch.foreign?.roots?.length) ||
            !isHex(draft.draftHex) || !isHex(draft.commitment) || draft.commitment.length !== 64 ||
            txidOf(hexToBytes(draft.draftHex)) !== draft.commitment) {
          throw new WalletError('invalid-format', 'invalid protected backup child draft');
        }
        storedTokenFacts(draft.tokens);
      }
      for (const child of batch.children) protectedIds.add(txidOf(hexToBytes(child)));
      for (const parent of batch.foreign?.ancestors ?? []) protectedIds.add(txidOf(hexToBytes(parent)));
      for (const root of batch.foreign?.roots ?? []) protectedIds.add(txidOf(hexToBytes(root.rootTxHex)));
    }
    const outbox = saved.pending.map((item) => {
      if (!item || !isHex(item.signedTxHex)) throw new WalletError('invalid-format', 'invalid backup outbox item');
      const signedTx = hexToBytes(item.signedTxHex);
      const txidHex = txidOf(signedTx);
      if (item.txidHex !== txidHex || protectedIds.has(txidHex)) {
        throw new WalletError('invalid-format', 'invalid backup outbox transaction ID');
      }
      return { kind: 'broadcast', txidHex, signedTx };
    });
    return {
      stateBytes, outbox,
      metadata: { ...metadata, [METADATA_KEY]: structuredClone(saved.records), [BATCH_KEY]: structuredClone(saved.batches) },
    };
  }

  start({ intervalMs = 5000, onError = () => {} } = {}) {
    if (this.merging) throw new WalletError('invalid-transition', 'protected sync merge is in progress');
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

  buildSpend(source, script, amount, rate, floor) {
    const built = requireOk(consumer.buildDistribution({
      mode: 'sweep', version: 2, satPerKb: rate, dustFloor: floor, outputScripts: [script],
      sources: [{ ...source, unlockingSize: 107 }],
    }), 'build anchor spend');
    if (built.outputTotal !== amount) throw new WalletError('invalid-receipt', 'anchor spend differs from its authorized value');
    return built.rawTx;
  }

  async signSpend(snapshot, source, script, amount, rate, floor, beef, spv, reference, derivation) {
    const draftTx = this.buildSpend(source, script, amount, rate, floor);
    const created = requireOk(wallet.createAction({
      state: snapshot.stateBytes, reference, draftTx, inputBeef: beef,
      spv, noSend: true,
    }), 'stage anchor spend for signing');
    const sig = requireOk(await this.runtime.keys.signInput({
      draftTx, inputIndex: 0, sourceSatoshis: source.satoshis,
      sourceLockingScript: source.lockingScript, expectedRecipientScript: script,
      expectedRecipientSatoshis: amount, derivation,
    }), 'sign protected anchor spend');
    return requireOk(wallet.signAction({
      state: created.nextStateBytes, reference, spv, noSend: true,
      spends: [{ inputIndex: 0, unlockingScript: sig.unlockingScript }],
    }), 'verify signed anchor spend').signedTx;
  }

  async create({ address, amountSatoshis, label, reference, batch = false, peer = null, origin = this.runtime.defaultOrigin, callerInputs, callerBeef }, signable = false) {
    const rt = this.runtime;
    if (this.timer === null) throw new WalletError('missing-dependency', 'start the protected-payment monitor before prefunding');
    if (typeof reference !== 'string' || !reference || reference === '__proto__' || typeof batch !== 'boolean') {
      throw new WalletError('bad-argument', 'protected payment requires a stable reference');
    }
    const amount = BigInt(amountSatoshis);
    const recipientScript = p2pkhAddressToLockingScript(address, { network: rt.network }).lockingScript;
    const { satPerKb, minOutputSatoshis: dustFloor } = await rt.getFeePolicy({ peer });
    const terms = { label, amount, satPerKb, dustFloor, recipientScript };
    const mixed = callerInputs !== undefined || callerBeef !== undefined;
    if (mixed && (!signable || !Array.isArray(callerInputs) || !(callerBeef instanceof Uint8Array))) {
      throw new WalletError('bad-argument', 'caller inputs require two-phase signing and funding BEEF');
    }
    let quoteInputs = {};
    if (mixed) {
      // The core validates descriptors and independently resolves them from this evidence.
      const snapshot = await rt.refreshChainEvidence();
      quoteInputs = {
        callerInputs, state: snapshot.stateBytes, beef: callerBeef,
        spv: await rt.chain.getSpvOptions('beef', { beefBytes: callerBeef }),
      };
    }
    const quoted = requireOk(wallet.quoteProtectedPayment({
      ...terms, reclaimScript: recipientScript, ...await this.clock(), ...quoteInputs,
    }), 'quote finite protected payment');
    if (mixed) await this.requireUnspent(callerInputs);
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
    const rootTx = mixed ? undefined : signable
      ? this.buildSpend(anchorRow, recipientScript, amount, satPerKb, dustFloor)
      : await this.signSpend(snapshot, anchorRow, recipientScript, amount, satPerKb, dustFloor, beef, spv,
        'protected-root', derivation);
    const reclaimTx = await this.signSpend(snapshot, anchorRow, reclaimScript, quoted.reclaimSatoshis, satPerKb, dustFloor, beef, spv,
      'protected-reclaim', derivation);
    if (mixed) await this.requireUnspent([anchor, ...callerInputs]);
    const fundingBeef = mixed ? requireOk(consumer.mergeBeef(beef, callerBeef), 'merge anchor and caller funding').beef : beef;
    const currentSpv = await rt.chain.getSpvOptions('beef', { beefBytes: fundingBeef });
    const seal = signable ? wallet.prepareProtectedPayment : wallet.sealProtectedPayment;
    const sealed = requireOk(seal({
      ...terms, ...await this.clock(), reclaimScript, state: snapshot.stateBytes, accepted: true,
      anchor, anchorScript: anchorRow.lockingScript, rootTx, reclaimTx, beef: fundingBeef, spv: currentSpv,
      ...(mixed ? { callerInputs } : {}),
    }), 'seal protected payment before release');
    const saved = wallet.decodeProtectedPayment(sealed.recordBytes);
    const result = signable
      ? { signableTransaction: saved.rootTx, inputBeef: fundingBeef }
      : this.delivery(saved.rootTx, fundingBeef);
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
      [reference]: {
        origin, label, address, amount: amount.toString(), recordHex: bytesToHex(sealed.recordBytes),
        ...(batch ? { batch } : {}),
        ...(mixed ? { callerBeefHex: bytesToHex(callerBeef), callerSatoshis: quoted.callerSatoshis.toString() } : {}),
      },
    };
    await rt.store.commitCas(snapshot.version, sealed.nextStateBytes, [], metadata);
    return { reference, ...result, deadline: saved.deadline, mode: saved.mode };
  }

  addGraphMember(beef, signedTx) {
    const input = new Uint8Array(7 + signedTx.length);
    input.set([2, 0, 0xbe, 0xef, 0, 1, 0]);
    input.set(signedTx, 7);
    return requireOk(consumer.mergeBeef(beef, input), 'assemble protected graph ancestry').beef;
  }

  delivery(rootTx, beef) {
    const txidHex = txidOf(rootTx);
    const merged = this.addGraphMember(beef, rootTx);
    const { atomicBeef } = requireOk(consumer.encodeAtomicBeef(hexToBytes(txidHex), merged), 'bind protected payment BEEF');
    return { txidHex, signedTx: rootTx, atomicBeef };
  }

  async requireUnspent(inputs) {
    const reports = await this.runtime._checkSpends(inputs, this.runtime.chain.chainIndexer);
    if (!reports || reports.some((item) => item.spent)) {
      throw new WalletError('outpoint-not-spendable', 'protected payment input is unavailable');
    }
  }

  async complete({ reference, origin = this.runtime.defaultOrigin, noSend = true, sendWith = [], callerSpends, callerBeef }) {
    if (noSend !== true || !Array.isArray(sendWith) || sendWith.length) {
      throw new WalletError('bad-argument', 'protected signing requires noSend and carries no publication request');
    }
    const rt = this.runtime;
    const loaded = await rt.store.load();
    const entries = protectedRecords(loaded.metadata);
    if (!Object.hasOwn(entries, reference)) throw new WalletError('unknown-reference', 'protected action');
    const entry = entries[reference];
    if (entry.origin !== origin) throw new WalletError('permission-denied', 'protected action origin');
    await rt._requireApproval({ origin, action: 'createPayment', satoshis: BigInt(entry.amount) });

    // Persist any expiry already reached before consulting custody.
    const recordBytes = hexToBytes(entry.recordHex);
    let snapshot = await rt.refreshChainEvidence();
    let clock = await this.clock();
    const canSign = wallet.canSignProtectedPayment({ state: snapshot.stateBytes, recordBytes, ...clock });
    if (canSign.status !== 'ok') {
      await this.step(reference, false);
      requireOk(canSign, 'check protected signing deadline');
    }
    const record = wallet.decodeProtectedPayment(recordBytes);
    const mixed = record.signedSizeBudget !== undefined;
    const { outpoints } = requireOk(consumer.txInputOutpoints(record.rootTx), 'read protected input list');
    if (mixed ? !Array.isArray(callerSpends) || callerSpends.length !== outpoints.length - 1
      : callerSpends !== undefined || callerBeef !== undefined) {
      throw new WalletError('bad-argument', 'completion requires one unlocking script per committed caller input');
    }
    if (mixed && callerSpends.some((spend) =>
      !Number.isInteger(spend?.inputIndex) || spend.inputIndex < 1 || spend.inputIndex >= outpoints.length ||
      !(spend.unlockingScript instanceof Uint8Array))) {
      throw new WalletError('bad-argument', 'caller spends must refer to external inputs in the prepared draft');
    }
    await this.requireUnspent(outpoints);

    const source = wallet.decodeWalletState(snapshot.stateBytes).outputs.find((row) =>
      bytesToHex(row.txid) === bytesToHex(record.anchor.txid) && row.vout === record.anchor.vout);
    const derivation = lookupDerivationForOutput(readRegistryFromMetadata(snapshot.metadata, rt._registryDefaults()), source);
    if (!derivation) throw new WalletError('missing-dependency', 'protected anchor has no custody derivation');
    const recipientScript = p2pkhAddressToLockingScript(entry.address, { network: rt.network }).lockingScript;
    const sig = requireOk(await rt.keys.signInput({
      draftTx: record.rootTx, inputIndex: 0, sourceSatoshis: source.satoshis,
      sourceLockingScript: source.lockingScript, expectedRecipientScript: recipientScript,
      expectedRecipientSatoshis: BigInt(entry.amount), derivation: toSignerDerivation(derivation),
      totalInputSatoshis: source.satoshis + BigInt(entry.callerSatoshis ?? 0),
    }), 'sign held anchor');

    await this.requireUnspent(outpoints);
    const anchorBeef = await rt.chain.getInputBeef(bytesToHex(record.anchor.txid));
    if (!anchorBeef?.length) throw new WalletError('missing-dependency', 'protected funding evidence is unavailable');
    const beef = mixed
      ? requireOk(consumer.mergeBeef(anchorBeef, callerBeef ?? hexToBytes(entry.callerBeefHex)), 'refresh mixed funding evidence').beef
      : anchorBeef;
    const spv = await rt.chain.getSpvOptions('beef', { beefBytes: beef });
    snapshot = await rt.refreshChainEvidence();
    const current = protectedRecords(snapshot.metadata);
    if (current[reference]?.recordHex !== entry.recordHex) {
      throw new WalletError('invalid-transition', 'protected action changed during signing');
    }
    clock = await this.clock();
    const next = wallet.completeProtectedPayment({
      state: snapshot.stateBytes, recordBytes, ...clock, beef, spv,
      ...(mixed ? { spends: [{ inputIndex: 0, unlockingScript: sig.unlockingScript }, ...callerSpends] }
        : { unlockingScript: sig.unlockingScript }),
    });
    if (next.status === 'invalid-transition') await this.step(reference, false);
    requireOk(next, 'finalize protected payment');
    const completed = wallet.decodeProtectedPayment(next.recordBytes);
    const delivery = this.delivery(completed.rootTx, beef);
    await rt.store.commitCas(snapshot.version, next.nextStateBytes, [], {
      ...snapshot.metadata, [METADATA_KEY]: { ...current, [reference]: { ...entry, recordHex: bytesToHex(next.recordBytes) } },
    });
    return { reference, ...delivery, deadline: completed.deadline, mode: completed.mode };
  }

  async publish({ sendWith, origin = this.runtime.defaultOrigin, delayed = false }) {
    if (!this.timer) throw new WalletError('missing-dependency', 'start the protected-payment monitor before publication');
    if (!Array.isArray(sendWith) || !sendWith.length || sendWith.length > 64 ||
        sendWith.some((id) => !/^[0-9a-f]{64}$/.test(id)) ||
        new Set(sendWith).size !== sendWith.length || typeof delayed !== 'boolean') {
      throw new WalletError('bad-argument', 'sendWith requires unique protected transaction IDs');
    }
    const rt = this.runtime;
    const snapshot = await rt.refreshChainEvidence();
    const entries = protectedRecords(snapshot.metadata);
    const members = new Map();
    for (const [reference, entry] of Object.entries(entries)) {
      const record = wallet.decodeProtectedPayment(hexToBytes(entry.recordHex));
      if (record.phase === 'active' && (!entry.publication || entry.publication.state === 'rejected')) {
        members.set(txidOf(record.rootTx), { reference, entry, record });
      }
    }
    const selected = sendWith.map((txidHex) => {
      const member = members.get(txidHex);
      if (!member || member.entry.origin !== origin) {
        throw new WalletError('permission-denied', 'sendWith member is unavailable to this origin');
      }
      return { txidHex, ...member };
    });
    for (const { txidHex, entry, record } of selected) {
      await rt._requireApproval({ origin, action: 'createPayment', satoshis: BigInt(entry.amount) });
      await rt.checkBroadcastInputs(record.rootTx, txidHex);
    }
    const clock = await this.clock();
    const queued = { ...entries };
    for (const { txidHex, reference, entry } of selected) {
      requireOk(wallet.beginProtectedPublication({
        state: snapshot.stateBytes, recordBytes: hexToBytes(entry.recordHex),
        txid: hexToBytes(txidHex), consent: true, ...clock,
      }), 'validate protected sendWith before queuing');
      queued[reference] = { ...entry, publication: { txidHex, state: 'queued' } };
    }
    await rt.store.commitCas(snapshot.version, snapshot.stateBytes, [], { ...snapshot.metadata, [METADATA_KEY]: queued });
    const sendWithResults = [];
    for (const { txidHex, reference } of selected) {
      if (delayed) {
        sendWithResults.push({ txidHex, status: 'queued' });
      } else {
        try {
          sendWithResults.push(await this.publishQueued(reference));
        } catch (error) {
          const entry = protectedRecords((await rt.store.load()).metadata)[reference];
          sendWithResults.push({ txidHex, status: entry.publication.state, error: error.status ?? 'publication-failed' });
        }
      }
    }
    return { sendWithResults };
  }

  publisherFenceKey({ txid, vout }) {
    const rt = this.runtime;
    return [rt.network, bytesToHex(rt.keys.identityPub), outpointKey(txid, vout)].join('/');
  }

  async updatePublisherFence(keys, command, expected) {
    const store = this.runtime.protectedAuthorityStore;
    for (let attempt = 0; attempt < 8; attempt++) {
      const snapshot = await store.load();
      const fences = snapshot.metadata?.[FENCE_KEY] ?? {};
      const updated = { ...fences };
      let changed = false;
      let last;
      for (const key of keys) {
        const old = fences[key] ?? '';
        if (expected !== undefined && old !== expected) return;
        const decision = wallet.protectedPublisherFence({ state: hexToBytes(old), ...command });
        if (decision.status === 'invalid-transition' && command.action !== 'claim') continue;
        requireOk(decision, 'coordinate protected publisher');
        last = { ...decision, key };
        // All inputs of a child must be claimed in the same CAS. Root and
        // reclaim use one slot, where a denied reclaim may record revocation.
        if (command.action === 'claim' && !decision.granted && keys.length > 1) return last;
        const current = bytesToHex(decision.state);
        if (old === current) continue;
        changed = true;
        if (current) updated[key] = current;
        else delete updated[key];
      }
      if (!changed) return last;
      try {
        await store.commitCas(snapshot.version, snapshot.stateBytes, [], { ...snapshot.metadata, [FENCE_KEY]: updated });
        return last;
      } catch (error) {
        if (error?.code !== 'CAS_CONFLICT' || attempt === 7) throw error;
      }
    }
  }

  async noteMinedReclaim(record, stateBytes) {
    const rt = this.runtime;
    if (!rt.protectedAuthorityStore) return;
    const key = this.publisherFenceKey(record.anchor);
    const shared = await rt.protectedAuthorityStore.load();
    const expected = shared.metadata?.[FENCE_KEY]?.[key];
    if (expected === undefined) return;
    const txid = hexToBytes(txidOf(record.reclaimTx));
    const anchor = wallet.decodeWalletState(stateBytes).outputs.find((row) =>
      row.vout === record.anchor.vout && bytesToHex(row.txid) === bytesToHex(record.anchor.txid));
    const proof = anchor?.chainSpend;
    if (!proof || bytesToHex(proof.txid) !== bytesToHex(txid)) return;
    const canonical = (await rt.headerStore.getCanonicalHeaders([proof.height]))?.[0];
    if (!canonical || bytesToHex(canonical.id) !== bytesToHex(proof.blockId)) return;
    await this.updatePublisherFence([key], {
      action: 'mined', kind: 'reclaim', txid, ticket: new Uint8Array(32),
      chain: { height: proof.height, blockId: proof.blockId },
    }, expected);
  }

  async claimDetachedReclaim(key, request, decision) {
    const { mined } = decision;
    if (!mined || bytesToHex(request.txid) !== bytesToHex(mined.txid)) return false;
    const headerStore = this.runtime.headerStore;
    const tip = await headerStore.getTip();
    if (tip.height < mined.height) return false;
    const canonical = (await headerStore.getCanonicalHeaders([mined.height]))?.[0];
    if (!canonical || bytesToHex(canonical.id) === bytesToHex(mined.blockId)) return false;
    const claim = await this.updatePublisherFence([key], {
      ...request, action: 'retry',
      chain: { height: mined.height, blockId: canonical.id, detachedId: mined.blockId },
    }, bytesToHex(decision.state));
    return claim?.granted === true;
  }

  async submitProtected(kind, txidHex, tx, anchor, validate) {
    const rt = this.runtime;
    if (!rt.protectedAuthorityStore) return rt.chain.broadcast(txidHex, tx);
    const inputs = anchor ? [anchor] : requireOk(consumer.txInputOutpoints(tx), 'protected publisher inputs').outpoints;
    const keys = inputs.map((point) => this.publisherFenceKey(point));
    const request = { kind, txid: hexToBytes(txidHex), ticket: rt.entropy.randomBytes(32) };
    const decision = await this.updatePublisherFence(keys, { ...request, action: 'claim' });
    const granted = decision.granted ||
      (kind === 'reclaim' && await this.claimDetachedReclaim(keys[0], request, decision));
    if (!granted) {
      const pending = decision.attempt;
      if (pending) {
        const pendingId = bytesToHex(pending.txid);
        const status = await rt.chain.getStatus(pendingId);
        if (processorAccepted(status, pendingId)) {
          await this.updatePublisherFence([decision.key], { ...pending, action: 'accept' });
        }
      }
      return null;
    }
    if (validate && !await validate()) {
      await this.updatePublisherFence(keys, { ...request, action: 'reject' });
      return { txidHex, rawStatus: 'REJECTED' };
    }
    // Network errors leave the durable attempt in flight. Only a response
    // tied to this call can clear it after rejection. A later positive
    // processor status can settle the very same transaction.
    const response = await rt.chain.broadcast(txidHex, tx);
    if (processorAccepted(response, txidHex)) {
      await this.updatePublisherFence(keys, { ...request, action: 'accept' });
    } else if (response?.txidHex === txidHex && response.rawStatus === 'REJECTED') {
      await this.updatePublisherFence(keys, { ...request, action: 'reject' });
    }
    return response;
  }

  async publishQueued(reference) {
    const rt = this.runtime;
    const snapshot = await rt.refreshChainEvidence();
    const entries = protectedRecords(snapshot.metadata);
    const entry = entries[reference];
    const { state, txidHex } = entry.publication;
    if (state !== 'queued') return { txidHex, status: state };
    const recordBytes = hexToBytes(entry.recordHex);
    const record = wallet.decodeProtectedPayment(recordBytes);
    const clock = await this.clock();
    const transition = wallet.beginProtectedPublication({
      state: snapshot.stateBytes, recordBytes, txid: hexToBytes(txidHex),
      consent: true, ...clock,
    });
    if (transition.status === 'invalid-transition') {
      await this.step(reference, false);
      return { txidHex, status: 'expired' };
    }
    requireOk(transition, 'begin protected sendWith');
    await rt.checkBroadcastInputs(record.rootTx, txidHex);
    const fenced = requireOk(wallet.beginProtectedPublication({
      state: snapshot.stateBytes, recordBytes, txid: hexToBytes(txidHex), consent: true, ...await this.clock(),
    }), 'recheck deadline immediately before protected sendWith');
    await rt.store.commitCas(snapshot.version, fenced.nextStateBytes, [], {
      ...snapshot.metadata,
      [METADATA_KEY]: {
        ...entries, [reference]: {
          ...entry, recordHex: bytesToHex(fenced.recordBytes), publication: { txidHex, state: 'uncertain' },
        },
      },
    });
    let response;
    try {
      response = await this.submitProtected('root', txidHex, record.rootTx, record.anchor, async () => {
        const ready = wallet.beginProtectedPublication({
          state: snapshot.stateBytes, recordBytes, txid: hexToBytes(txidHex), consent: true, ...await this.clock(),
        });
        return ready.status === 'ok';
      });
    } catch {
      return { txidHex, status: 'uncertain' };
    }
    const verdict = processorAccepted(response, txidHex) ? 'root-accepted'
      : response?.txidHex === txidHex && response.rawStatus === 'REJECTED' ? 'publication-rejected' : null;
    if (!verdict) return { txidHex, status: 'uncertain' };
    const reconciled = await this.step(reference, false, null, verdict);
    return { txidHex, status: reconciled.phase === 'root-observed' ? 'accepted' : 'rejected' };
  }

  async observedAcceptance(txidHex) {
    const rt = this.runtime;
    try {
      if (processorAccepted(await rt.chain.getStatus(txidHex), txidHex)) return true;
      const proof = await rt.chain.getConfirmedBeef(txidHex);
      if (!proof?.length) return false;
      const spv = await rt.chain.getSpvOptions('atomic', { beefBytes: proof });
      const receipt = consumer.verifySpvAtHeights(proof, { ...spv, headers: spv.canonicalHeaders });
      return receipt.status === 'ok' && bytesToHex(receipt.txid) === txidHex;
    } catch {
      return false;
    }
  }

  async foreignDelivery(batch) {
    const rt = this.runtime;
    const roots = [];
    for (const item of batch.foreign.roots) {
      const rootTx = hexToBytes(item.rootTxHex);
      const statementBytes = hexToBytes(item.statementHex);
      const signer = hexToBytes(item.signer);
      let statement;
      try {
        statement = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(statementBytes));
      } catch {
        throw new WalletError('invalid-format', 'invalid protected lifecycle statement');
      }
      const anchor = typeof statement?.anchor === 'string' && /^([0-9a-f]{64})\.(0|[1-9][0-9]*)$/.exec(statement.anchor);
      if (!anchor || !/^[0-9a-f]{64}$/.test(statement.rootTXID) ||
          !(statement.mode === 'never' ? statement.value === null : Number.isSafeInteger(statement.value) && statement.value >= 0)) {
        throw new WalletError('invalid-format', 'invalid protected lifecycle facts');
      }
      if (await rt.protectedCounterparty?.({ origin: batch.origin, signer: signer.slice(), statement: structuredClone(statement) }) !== true) {
        throw new WalletError('permission-denied', 'foreign protected signer is outside the wallet counterparty policy');
      }
      const txidHex = txidOf(rootTx);
      roots.push({
        ...statement, txid: hexToBytes(statement.rootTXID).reverse(),
        anchor: { txid: hexToBytes(anchor[1]).reverse(), vout: Number(anchor[2]) },
        rootTx, statementBytes, signer, trustedSigner: signer, signature: hexToBytes(item.signature),
        deadline: BigInt(statement.value ?? 0), accepted: await this.observedAcceptance(txidHex),
      });
    }
    return { network: rt.network, roots, ancestors: batch.foreign.ancestors.map(hexToBytes) };
  }

  async foreignPlan(snapshot, batch, requested, beef) {
    const rt = this.runtime;
    const local = this.localBatchRoots(snapshot, batch);
    const members = new Map(local.map((root) => [root.txidHex, root]));
    const delivery = await this.foreignDelivery(batch);
    for (const root of delivery.roots) {
      const txidHex = txidOf(root.rootTx);
      const inspected = requireOk(consumer.inspectRawTx(root.rootTx), 'inspect foreign protected payment');
      const amount = new DataView(inspected.amountLE.buffer, inspected.amountLE.byteOffset, 8).getBigUint64(0, true);
      members.set(txidHex, { signedTx: root.rootTx, foreign: true, observed: root.accepted, amount,
        mode: root.mode, deadline: root.deadline,
      });
      root.accepted ||= batch.intent?.results[txidHex] === 'accepted';
    }
    for (const signedTx of delivery.ancestors) {
      const txidHex = txidOf(signedTx);
      members.set(txidHex, { signedTx, foreign: true, observed: await this.observedAcceptance(txidHex) });
    }
    const children = batch.children.map(hexToBytes);
    for (const signedTx of children) members.set(txidOf(signedTx), { signedTx });
    const plan = requireOk(wallet.planProtectedDelivery({
      ...delivery, children, requested: requested.map(hexToBytes), tokenAdmissions: wireAdmissions(batch),
      ...(local.length ? { local: { state: snapshot.stateBytes, rootRecords: local.map(({ recordBytes }) => recordBytes) } } : {}),
      beef, spv: await rt.chain.getSpvOptions('beef', { beefBytes: beef }), ...await this.clock(),
    }), 'validate cross-wallet protected ancestry');
    return this.batchMembers(plan, members);
  }

  encodeForeignGraph(graph) {
    if (!Array.isArray(graph?.roots) || !graph.roots.length || graph.roots.length > 16 ||
        !Array.isArray(graph.ancestors) || graph.ancestors.length > 48 ||
        graph.ancestors.some((raw) => !(raw instanceof Uint8Array)) || !(graph.beef instanceof Uint8Array)) {
      throw new WalletError('bad-argument', 'invalid protected graph delivery');
    }
    const roots = graph.roots.map((row) => {
      if (!(row?.rootTx instanceof Uint8Array) || !(row.statementBytes instanceof Uint8Array) ||
          typeof row.signer !== 'string' || typeof row.signature !== 'string') {
        throw new WalletError('bad-argument', 'invalid foreign protected root');
      }
      return { rootTxHex: bytesToHex(row.rootTx), statementHex: bytesToHex(row.statementBytes), signer: row.signer, signature: row.signature };
    });
    return { roots, ancestors: graph.ancestors.map(bytesToHex) };
  }

  checkForeignStatements(batches, roots) {
    const rootFacts = new Map(roots.map((row) => [txidOf(hexToBytes(row.rootTxHex)), row]));
    for (const previous of Object.values(batches)) {
      for (const row of previous.foreign?.roots ?? []) {
        const counterpart = rootFacts.get(txidOf(hexToBytes(row.rootTxHex)));
        if (counterpart && (row.signer !== counterpart.signer || row.statementHex !== counterpart.statementHex)) {
          throw new WalletError('invalid-format', 'conflicting foreign protected lifecycle statements');
        }
      }
    }
  }

  async retainExtension({ reference, graph, children, localRoots = [], origin = this.runtime.defaultOrigin }) {
    const rt = this.runtime;
    if (!this.timer) throw new WalletError('missing-dependency', 'start the protected-payment monitor before retaining an extension');
    if (!validChildReference(reference) || !validChildReferences(localRoots) || localRoots.length > 16 ||
        !Array.isArray(children) || !children.length || children.length > 48 ||
        children.some((raw) => !(raw instanceof Uint8Array))) {
      throw new WalletError('bad-argument', 'invalid protected graph extension');
    }
    const foreign = this.encodeForeignGraph(graph);
    const snapshot = await rt.refreshChainEvidence();
    const batches = snapshot.metadata?.[BATCH_KEY] ?? {};
    if (Object.hasOwn(batches, reference)) throw new WalletError('duplicate-reference', 'protected extension already retained');
    if (Object.values(batches).some((batch) => batch.roots.some((root) => localRoots.includes(root)))) {
      throw new WalletError('outpoint-reserved', 'protected root already belongs to a retained batch');
    }
    const tokens = await this.resolveTokenFacts(graph.tokenInputs ?? [], graph.beef, origin, 'historical', graph.ancestors);
    const batch = {
      origin, roots: [...localRoots], children: children.map(bytesToHex), foreign,
      ...(tokens.length ? { tokens } : {}),
    };
    const local = this.localBatchRoots(snapshot, batch);
    let beef = graph.beef;
    for (const root of local) beef = await this.addLocalRootEvidence(root, beef);
    batch.beefHex = bytesToHex(beef);
    const ids = children.map(txidOf);
    const closure = await this.foreignPlan(snapshot, batch, ids, beef);
    if (local.some(({ txidHex }) => !closure.some((member) => member.txidHex === txidHex))) {
      throw new WalletError('invalid-format', 'an explicit local root is outside the authorized extension');
    }
    this.checkForeignStatements(batches, foreign.roots);
    for (const member of closure) {
      await rt.checkBroadcastInputs(member.signedTx, member.txidHex);
      if (!member.foreign) await rt._requireApproval({
        origin, action: 'createPayment', satoshis: member.budget, protectedRoots: member.protectedRoots,
        ...tokenApproval(factsForTransaction(batch.tokens, member.signedTx)),
      });
    }
    await rt.store.commitCas(snapshot.version, snapshot.stateBytes, [], {
      ...snapshot.metadata, [BATCH_KEY]: { ...batches, [reference]: batch },
    });
    return { reference, txids: ids };
  }

  async addLocalRootEvidence({ record, entry }, beef) {
    const rt = this.runtime;
    const funding = await rt.chain.getInputBeef(bytesToHex(record.anchor.txid));
    if (funding?.length) beef = beef ? requireOk(consumer.mergeBeef(beef, funding), 'merge local root funding').beef : funding;
    if (!beef?.length) throw new WalletError('missing-dependency', 'protected graph has no funding BEEF');
    if (entry.callerBeefHex) {
      beef = requireOk(consumer.mergeBeef(beef, hexToBytes(entry.callerBeefHex)), 'merge caller funding ancestry').beef;
    }
    return this.addGraphMember(beef, record.rootTx);
  }

  async exportGraph({ reference, origin = this.runtime.defaultOrigin }) {
    const rt = this.runtime;
    const snapshot = await rt.store.load();
    const batches = snapshot.metadata?.[BATCH_KEY] ?? {};
    const batch = Object.hasOwn(batches, reference) && batches[reference];
    if (batch && batch.origin !== origin) throw new WalletError('permission-denied', 'protected graph origin');
    if (batch) {
      await this.batchPlan(snapshot, batch, batch.children.map((raw) => txidOf(hexToBytes(raw))), hexToBytes(batch.beefHex));
    }
    const children = (batch?.children ?? []).map(hexToBytes);
    const roots = (batch?.foreign?.roots ?? []).map((row) => ({
      rootTx: hexToBytes(row.rootTxHex), statementBytes: hexToBytes(row.statementHex), signer: row.signer, signature: row.signature,
    }));
    const ancestors = [...(batch?.foreign?.ancestors ?? []).map(hexToBytes), ...children];
    let beef = batch ? hexToBytes(batch.beefHex) : null;
    const records = protectedRecords(snapshot.metadata);
    for (const key of batch?.roots ?? [reference]) {
      const entry = Object.hasOwn(records, key) && records[key];
      if (!entry || entry.origin !== origin) throw new WalletError('permission-denied', 'protected graph root origin');
      const record = wallet.decodeProtectedPayment(hexToBytes(entry.recordHex));
      if (!['active', 'root-observed'].includes(record.phase)) {
        throw new WalletError('invalid-transition', 'protected graph root is unavailable for handoff');
      }
      const advanced = requireOk(wallet.advanceProtectedPayment({
        state: snapshot.stateBytes, recordBytes: hexToBytes(entry.recordHex),
        observation: 'unknown', ...await this.clock(),
      }), 'check protected graph handoff deadline');
      const phase = wallet.decodeProtectedPayment(advanced.recordBytes).phase;
      if (phase === 'revoking') {
        throw new WalletError('invalid-transition', 'protected graph root expiry prevents handoff');
      }
      const carrier = await this.issueLifecycle({ reference: key, origin });
      const latest = protectedRecords((await rt.store.load()).metadata)[key];
      if (latest.recordHex !== entry.recordHex) throw new WalletError('invalid-transition', 'protected root changed during handoff');
      roots.push({
        rootTx: record.rootTx, statementBytes: new TextEncoder().encode(JSON.stringify(carrier.statement)),
        signer: carrier.signer, signature: carrier.signature,
      });
      beef = batch ? this.addGraphMember(beef, record.rootTx) : await this.addLocalRootEvidence({ record, entry }, beef);
    }
    return {
      roots, ancestors, beef: children.reduce((merged, child) => this.addGraphMember(merged, child), beef),
      ...(batch?.tokens?.length ? { tokenInputs: batch.tokens.map(({ txidHex, vout }) => ({ txidHex, vout })) } : {}),
    };
  }

  localBatchRoots(snapshot, batch) {
    const entries = protectedRecords(snapshot.metadata);
    return batch.roots.map((reference) => {
      const entry = Object.hasOwn(entries, reference) && entries[reference];
      if (!entry?.batch || entry.origin !== batch.origin) {
        throw new WalletError('permission-denied', 'protected batch requires an authorized batch root');
      }
      const recordBytes = hexToBytes(entry.recordHex);
      const record = wallet.decodeProtectedPayment(recordBytes);
      return {
        reference, entry, record, txidHex: txidOf(record.rootTx), signedTx: record.rootTx, recordBytes,
        amount: BigInt(entry.amount), mode: record.mode, deadline: record.deadline,
      };
    });
  }

  batchMembers(plan, members) {
    return plan.members.map(({ txid, roots }) => {
      const txidHex = bytesToHex(txid);
      let budget = 0n;
      const protectedRoots = roots.map((id) => {
        const rootId = bytesToHex(id);
        const root = members.get(rootId);
        budget += root.amount;
        return { txidHex: rootId, mode: root.mode, deadline: root.deadline, foreign: root.foreign === true };
      });
      return { txidHex, ...members.get(txidHex), budget, protectedRoots };
    });
  }

  async batchPlan(snapshot, batch, requested, beef) {
    if (batch.foreign) return this.foreignPlan(snapshot, batch, requested, beef);
    const rt = this.runtime;
    const roots = this.localBatchRoots(snapshot, batch);
    const children = batch.children.map(hexToBytes);
    const members = new Map(roots.map((root) => [root.txidHex, root]));
    for (const signedTx of children) members.set(txidOf(signedTx), { signedTx });
    const plan = requireOk(wallet.planProtectedBatch({
      state: snapshot.stateBytes, rootRecords: roots.map((root) => root.recordBytes), children,
      requested: requested.map(hexToBytes), beef, tokenAdmissions: wireAdmissions(batch), spv: await rt.chain.getSpvOptions('beef', { beefBytes: beef }),
      ...await this.clock(),
    }), 'validate protected batch ancestry');
    return this.batchMembers(plan, members);
  }

  async retainBatch({ reference, roots, children, beef, origin = this.runtime.defaultOrigin }) {
    const rt = this.runtime;
    if (!this.timer) throw new WalletError('missing-dependency', 'start the protected-payment monitor before retaining a batch');
    if (typeof reference !== 'string' || !reference || reference === '__proto__' ||
        !Array.isArray(roots) || !roots.length || roots.length > 16 || new Set(roots).size !== roots.length ||
        !roots.every((id) => typeof id === 'string') || !Array.isArray(children) || !children.length ||
        children.length > 48 || children.some((tx) => !(tx instanceof Uint8Array)) || !(beef instanceof Uint8Array)) {
      throw new WalletError('bad-argument', 'invalid protected batch');
    }
    const snapshot = await rt.refreshChainEvidence();
    const batches = snapshot.metadata?.[BATCH_KEY] ?? {};
    if (Object.hasOwn(batches, reference)) throw new WalletError('duplicate-reference', 'protected batch already retained');
    if (Object.values(batches).some((batch) => batch.roots.some((id) => roots.includes(id)))) {
      throw new WalletError('outpoint-reserved', 'protected root already belongs to a retained batch');
    }
    const batch = { origin, roots: [...roots], children: children.map(bytesToHex), beefHex: bytesToHex(beef) };
    const ids = children.map(txidOf);
    const closure = await this.batchPlan(snapshot, batch, ids, beef);
    for (const member of closure) await rt.checkBroadcastInputs(member.signedTx, member.txidHex);
    await rt.store.commitCas(snapshot.version, snapshot.stateBytes, [], {
      ...snapshot.metadata, [BATCH_KEY]: { ...batches, [reference]: batch },
    });
    return { reference, txids: ids };
  }

  async childSigningPlan(snapshot, batch, draft, beef, completion = {}) {
    const rt = this.runtime;
    const roots = this.localBatchRoots(snapshot, batch);
    const delivery = batch.foreign ? await this.foreignDelivery(batch) : undefined;
    const plan = requireOk(wallet.planProtectedChildSigning({
      state: snapshot.stateBytes, rootRecords: roots.map(({ recordBytes }) => recordBytes),
      children: batch.children.map(hexToBytes), draftTx: draft, heldScript: rt._getFundingLockScript(), delivery,
      beef, tokenAdmissions: wireAdmissions(batch), spv: await rt.chain.getSpvOptions('beef', { beefBytes: beef }),
      ...await this.clock(), ...completion,
    }), 'validate protected child signing');
    const facts = new Map(roots.map(({ txidHex, mode, deadline }) => [txidHex, { txidHex, mode, deadline, foreign: false }]));
    for (const root of delivery?.roots ?? []) {
      const txidHex = bytesToHex(root.txid);
      facts.set(txidHex, { txidHex, mode: root.mode, deadline: root.deadline, foreign: true });
    }
    const protectedRoots = plan.rootIds.map((id) => facts.get(bytesToHex(id)));
    const inherited = new Set(protectedRoots.map(({ txidHex }) => txidHex));
    const foreignRoots = delivery?.roots.filter((root) => inherited.has(bytesToHex(root.txid))) ?? [];
    return { ...plan, protectedRoots, foreignRoots, totalInputSatoshis: plan.sources.reduce((sum, source) => sum + source.satoshis, 0n) };
  }

  async checkChildInputs(outpoints, foreignRoots) {
    // Check for an observable early revocation or other competing spend of a foreign root.
    for (const root of foreignRoots) await this.runtime.checkBroadcastInputs(root.rootTx, bytesToHex(root.txid));
    await this.requireUnspent(outpoints);
  }

  checkChildReservations(batches, batchReference, outpoints) {
    const reserved = new Set(outpoints.map((point) => outpointKey(point.txid, point.vout)));
    for (const [key, batch] of Object.entries(batches)) {
      if (key === batchReference) continue;
      const drafts = batch.pendingChild ? [...batch.children, batch.pendingChild.draftHex] : batch.children;
      for (const raw of drafts) {
        const other = requireOk(consumer.txInputOutpoints(hexToBytes(raw)), 'read retained protected child inputs');
        if (other.outpoints.some((point) => reserved.has(outpointKey(point.txid, point.vout)))) {
          throw new WalletError('outpoint-reserved', 'another retained batch already uses a child input');
        }
      }
    }
  }

  async checkTokenFacts(tokens, origin, mode) {
    if (!tokens.length) return;
    const overlay = this.runtime.protectedTokenOverlay;
    if (typeof overlay?.checkInput !== 'function') {
      throw new WalletError('missing-dependency', 'configure authenticated token overlay admission before signing');
    }
    for (const { txidHex, vout, assetId } of tokens) {
      if (await overlay.checkInput({ txidHex, vout, assetId, origin, mode }) !== true) {
        throw new WalletError('outpoint-not-spendable', 'protected token input lacks required overlay admission');
      }
    }
  }

  async resolveTokenFacts(points, beef, origin, mode, transactions) {
    const declared = tokenPoints(points);
    if (!declared.length) return [];
    const used = new Set(transactions.flatMap((tx) => requireOk(consumer.txInputOutpoints(tx),
      'read declared token spends').outpoints.map(({ txid, vout }) => outpointKey(txid, vout))));
    if (declared.some(({ txid, vout }) => !used.has(outpointKey(txid, vout)))) {
      throw new WalletError('invalid-format', 'declared protected token is outside the inputs');
    }
    const facts = decodeTokenFacts(beef, declared);
    await this.checkTokenFacts(facts, origin, mode);
    return facts;
  }

  async prepareChild({ batchReference, reference, roots, graph, draftTx, beef, tokenInputs = [], origin = this.runtime.defaultOrigin }) {
    const rt = this.runtime;
    if (!this.timer) throw new WalletError('missing-dependency', 'start the protected-payment monitor before preparing a batch child');
    if (![batchReference, reference].every(validChildReference) ||
        !(draftTx instanceof Uint8Array) || (beef !== undefined && !(beef instanceof Uint8Array))) {
      throw new WalletError('bad-argument', 'invalid protected child draft');
    }
    const snapshot = await rt.refreshChainEvidence();
    const batches = snapshot.metadata?.[BATCH_KEY] ?? {};
    let batch = Object.hasOwn(batches, batchReference) ? batches[batchReference] : null;
    if (batch) {
      if (batch.origin !== origin) throw new WalletError('permission-denied', 'protected batch origin');
      if (roots !== undefined || graph !== undefined || batch.intent || batch.pendingChild || batch.children.length >= 48) {
        throw new WalletError('invalid-transition', 'protected batch cannot accept a new draft');
      }
      if (batch.childReferences?.includes(reference)) throw new WalletError('duplicate-reference', 'protected child reference was already used');
      beef ??= hexToBytes(batch.beefHex);
    } else {
      roots ??= [];
      if (!validChildReferences(roots) || roots.length > 16 || (graph === undefined && (!roots.length || !beef))) {
        throw new WalletError('bad-argument', 'a new signable batch requires a delivered graph or owned roots with BEEF');
      }
      if (Object.values(batches).some((other) => other.roots.some((root) => roots.includes(root)))) {
        throw new WalletError('outpoint-reserved', 'protected root already belongs to a retained batch');
      }
      batch = { origin, roots: [...roots], children: [] };
      if (graph !== undefined) {
        batch.foreign = this.encodeForeignGraph(graph);
        const ancestors = await this.resolveTokenFacts(graph.tokenInputs ?? [], graph.beef, origin, 'historical', graph.ancestors);
        if (ancestors.length) batch.tokens = mergeTokenFacts(ancestors);
        beef = beef ? requireOk(consumer.mergeBeef(graph.beef, beef), 'merge delivered signing ancestry').beef : graph.beef;
      }
    }
    const local = this.localBatchRoots(snapshot, batch);
    for (const root of local) beef = await this.addLocalRootEvidence(root, beef);
    for (const parent of batch.children) beef = this.addGraphMember(beef, hexToBytes(parent));
    const tokens = await this.resolveTokenFacts(tokenInputs, beef, origin, 'current', [draftTx]);
    const pending = tokens.length ? { tokens: mergeTokenFacts(tokens) } : {};
    const checked = await this.childSigningPlan(snapshot, { ...batch, pendingChild: pending }, draftTx, beef);
    if (graph !== undefined) {
      if (local.some(({ txidHex }) => !checked.protectedRoots.some((root) => root.txidHex === txidHex))) {
        throw new WalletError('invalid-format', 'an explicit local root is outside the signable extension');
      }
      this.checkForeignStatements(batches, batch.foreign.roots);
    }
    const { outpoints } = requireOk(consumer.txInputOutpoints(draftTx), 'read protected child inputs');
    this.checkChildReservations(batches, batchReference, outpoints);
    await this.checkChildInputs(outpoints, checked.foreignRoots);
    await rt._requireApproval({
      origin, action: 'createPayment', satoshis: checked.totalInputSatoshis, protectedRoots: checked.protectedRoots,
      ...tokenApproval(tokens),
    });
    const saved = {
      ...batch, beefHex: bytesToHex(beef),
      pendingChild: { ...pending, reference, draftHex: bytesToHex(draftTx), commitment: bytesToHex(checked.commitment) },
    };
    await rt.store.commitCas(snapshot.version, snapshot.stateBytes, [], {
      ...snapshot.metadata, [BATCH_KEY]: { ...batches, [batchReference]: saved },
    });
    return { batchReference, reference, signableTransaction: draftTx.slice(), inputBeef: beef, protectedRoots: checked.protectedRoots };
  }

  async signChild({ batchReference, reference, callerSpends = [], noSend = true, sendWith = [], origin = this.runtime.defaultOrigin }) {
    const rt = this.runtime;
    if (noSend !== true || !Array.isArray(sendWith) || sendWith.length || !Array.isArray(callerSpends)) {
      throw new WalletError('bad-argument', 'protected child signing requires noSend and carries no publication request');
    }
    const snapshot = await rt.refreshChainEvidence();
    const batches = snapshot.metadata?.[BATCH_KEY] ?? {};
    const batch = Object.hasOwn(batches, batchReference) && batches[batchReference];
    if (!batch || batch.origin !== origin) throw new WalletError('permission-denied', 'protected batch origin');
    if (!batch.pendingChild || batch.pendingChild.reference !== reference) {
      throw new WalletError('invalid-transition', 'protected child is no longer signable');
    }
    const draftTx = hexToBytes(batch.pendingChild.draftHex);
    const beef = hexToBytes(batch.beefHex);
    const tokens = factsForTransaction(mergeTokenFacts(batch.tokens ?? [], batch.pendingChild.tokens ?? []), draftTx);
    checkStoredTokenFacts(beef, tokens);
    const checked = await this.childSigningPlan(snapshot, batch, draftTx, beef);
    if (bytesToHex(checked.commitment) !== batch.pendingChild.commitment) {
      throw new WalletError('invalid-format', 'protected child draft does not match its commitment');
    }
    if (callerSpends.length !== checked.sources.length - 1 ||
        new Set(callerSpends.map((spend) => spend?.inputIndex)).size !== callerSpends.length ||
        callerSpends.some((spend) => !Number.isInteger(spend?.inputIndex) || spend.inputIndex < 1 ||
          spend.inputIndex >= checked.sources.length || !(spend.unlockingScript instanceof Uint8Array) || spend.sequenceNumber != null)) {
      throw new WalletError('bad-argument', 'supply one script for each caller input and leave wallet input zero withheld');
    }
    await rt._requireApproval({
      origin, action: 'createPayment', satoshis: checked.totalInputSatoshis, protectedRoots: checked.protectedRoots,
      ...tokenApproval(tokens),
    });
    const { outpoints } = requireOk(consumer.txInputOutpoints(draftTx), 'read protected child inputs');
    this.checkChildReservations(batches, batchReference, outpoints);
    await this.checkChildInputs(outpoints, checked.foreignRoots);
    await this.checkTokenFacts(tokens, origin, 'current');
    const held = checked.sources[0];
    const signature = requireOk(await rt.keys.signInput({
      draftTx, inputIndex: 0, sourceSatoshis: held.satoshis, sourceLockingScript: held.lockingScript,
      totalInputSatoshis: checked.totalInputSatoshis,
    }), 'sign held protected child input');
    await this.checkChildInputs(outpoints, checked.foreignRoots);
    await this.checkTokenFacts(tokens, origin, 'current');

    const current = await rt.refreshChainEvidence();
    const retained = current.metadata?.[BATCH_KEY] ?? {};
    if (JSON.stringify(retained[batchReference]) !== JSON.stringify(batch)) {
      throw new WalletError('invalid-transition', 'protected batch changed during signing');
    }
    this.checkChildReservations(retained, batchReference, outpoints);
    const signed = await this.childSigningPlan(current, batch, draftTx, beef, {
      commitment: hexToBytes(batch.pendingChild.commitment),
      spends: [{ inputIndex: 0, unlockingScript: signature.unlockingScript }, ...callerSpends],
    });
    const delivery = this.delivery(signed.signedTx, beef);
    const { pendingChild, ...history } = batch;
    await rt.store.commitCas(current.version, current.stateBytes, [], {
      ...current.metadata, [BATCH_KEY]: { ...retained, [batchReference]: {
        ...history, children: [...batch.children, bytesToHex(signed.signedTx)],
        ...(tokens.length ? { tokens: mergeTokenFacts(batch.tokens ?? [], tokens) } : {}),
        childReferences: [...(batch.childReferences ?? []), reference],
        beefHex: bytesToHex(this.addGraphMember(beef, signed.signedTx)),
      } },
    });
    return { batchReference, reference, ...delivery, protectedRoots: signed.protectedRoots };
  }

  async abortChild({ batchReference, reference, origin = this.runtime.defaultOrigin }) {
    const rt = this.runtime;
    await rt._requireApproval({ origin, action: 'abortAction' });
    const snapshot = await rt.store.load();
    const batches = snapshot.metadata?.[BATCH_KEY] ?? {};
    const batch = Object.hasOwn(batches, batchReference) && batches[batchReference];
    if (!batch || batch.origin !== origin) throw new WalletError('permission-denied', 'protected batch origin');
    if (batch.pendingChild?.reference !== reference) throw new WalletError('invalid-transition', 'protected child is no longer signable');
    const { pendingChild, ...history } = batch;
    await rt.store.commitCas(snapshot.version, snapshot.stateBytes, [], {
      ...snapshot.metadata, [BATCH_KEY]: { ...batches, [batchReference]: {
        ...history, childReferences: [...(batch.childReferences ?? []), reference],
      } },
    });
  }

  async checkTokenPublication(tokens, origin, accepted = false) {
    if (tokens.length && typeof this.runtime.protectedTokenOverlay?.submit !== 'function') {
      throw new WalletError('missing-dependency', 'configure token overlay submission before publication');
    }
    if (!accepted) await this.checkTokenFacts(tokens, origin, 'current');
  }

  async publishBatch({ reference, sendWith, beef, origin = this.runtime.defaultOrigin, delayed = false }) {
    const rt = this.runtime;
    if (!this.timer) throw new WalletError('missing-dependency', 'start the protected-payment monitor before publishing a batch');
    if (!Array.isArray(sendWith) || !sendWith.length || sendWith.length > 64 ||
        sendWith.some((id) => !/^[0-9a-f]{64}$/.test(id)) || new Set(sendWith).size !== sendWith.length ||
        typeof delayed !== 'boolean' || (beef !== undefined && !(beef instanceof Uint8Array))) {
      throw new WalletError('bad-argument', 'sendWith requires unique protected transaction IDs');
    }
    const snapshot = await rt.refreshChainEvidence();
    const batches = snapshot.metadata?.[BATCH_KEY] ?? {};
    const batch = Object.hasOwn(batches, reference) && batches[reference];
    if (!batch || batch.origin !== origin) throw new WalletError('permission-denied', 'protected batch origin');
    if (batch.intent || batch.pendingChild) throw new WalletError('outpoint-reserved', 'protected batch has a publication intent or a pending child');
    const evidence = beef ?? hexToBytes(batch.beefHex);
    const closure = await this.batchPlan(snapshot, batch, sendWith, evidence);
    const accepted = new Set(closure.filter((member) => member.observed).map(({ txidHex }) => txidHex));
    for (const member of closure) {
      await rt.checkBroadcastInputs(member.signedTx, member.txidHex);
      if (!member.foreign) {
        const tokens = factsForTransaction(batch.tokens, member.signedTx);
        checkStoredTokenFacts(evidence, tokens);
        const processed = Boolean(tokens.length) && await this.observedAcceptance(member.txidHex);
        if (processed) accepted.add(member.txidHex);
        await this.checkTokenPublication(tokens, origin, processed);
        await rt._requireApproval({
          origin, action: 'createPayment', satoshis: member.budget, protectedRoots: member.protectedRoots,
          ...tokenApproval(tokens),
        });
      }
    }
    const intent = {
      requested: [...sendWith], ordered: closure.map(({ txidHex }) => txidHex),
      results: Object.fromEntries(closure.map(({ txidHex }) => [txidHex, accepted.has(txidHex) ? 'accepted' : 'queued'])),
    };
    await rt.store.commitCas(snapshot.version, snapshot.stateBytes, [], {
      ...snapshot.metadata, [BATCH_KEY]: { ...batches, [reference]: { ...batch, beefHex: bytesToHex(evidence), intent } },
    });
    try {
      if (!delayed) await this.resumeBatch(reference);
    } catch (error) {
      const current = (await rt.store.load()).metadata[BATCH_KEY][reference].intent.results;
      return { sendWithResults: sendWith.map((txidHex) => ({
        txidHex, status: current[txidHex], ...(current[txidHex] !== 'accepted' ? { error: error.status ?? 'publication-failed' } : {}),
      })) };
    }
    const current = (await rt.store.load()).metadata[BATCH_KEY][reference].intent.results;
    return { sendWithResults: sendWith.map((txidHex) => ({ txidHex, status: current[txidHex] })) };
  }

  async saveBatchStatus(reference, txidHex, from, status) {
    const rt = this.runtime;
    const snapshot = await rt.store.load();
    const batches = snapshot.metadata[BATCH_KEY];
    const batch = batches[reference];
    if (batch.intent.results[txidHex] !== from) return false;
    const intent = { ...batch.intent, results: { ...batch.intent.results, [txidHex]: status } };
    await rt.store.commitCas(snapshot.version, snapshot.stateBytes, [], {
      ...snapshot.metadata, [BATCH_KEY]: { ...batches, [reference]: { ...batch, intent } },
    });
    return true;
  }

  async reconcileTokenSubmissions(reference, batch) {
    if (!batch.tokens?.length) return;
    const rt = this.runtime;
    for (const raw of batch.children) {
      const signedTx = hexToBytes(raw);
      const txidHex = txidOf(signedTx);
      if (batch.intent.results[txidHex] !== 'accepted' || batch.tokenAdmitted?.includes(txidHex)) continue;
      const tokens = factsForTransaction(batch.tokens, signedTx);
      if (!tokens.length) continue;
      const beef = hexToBytes(batch.beefHex);
      checkStoredTokenFacts(beef, tokens);
      const submission = {
        txidHex, origin: batch.origin,
        assetIds: [...new Set(tokens.map(({ assetId }) => assetId))],
        atomicBeef: this.delivery(signedTx, beef).atomicBeef,
      };
      if (await rt.protectedTokenOverlay?.submit?.(submission) !== true) continue;
      const snapshot = await rt.store.load();
      const batches = snapshot.metadata[BATCH_KEY];
      const current = batches[reference];
      if (current?.intent?.results[txidHex] !== 'accepted' || current.tokenAdmitted?.includes(txidHex)) continue;
      await rt.store.commitCas(snapshot.version, snapshot.stateBytes, [], {
        ...snapshot.metadata, [BATCH_KEY]: { ...batches, [reference]: {
          ...current, tokenAdmitted: [...(current.tokenAdmitted ?? []), txidHex],
        } },
      });
    }
  }

  async resumeBatch(reference) {
    const rt = this.runtime;
    const snapshot = await rt.refreshChainEvidence();
    const batch = snapshot.metadata[BATCH_KEY][reference];
    const { intent } = batch;
    if (!intent) return;
    await this.reconcileTokenSubmissions(reference, batch);
    if (intent.ordered.every((id) => intent.results[id] === 'accepted')) return;
    for (const txidHex of intent.ordered) {
      const state = intent.results[txidHex];
      if (state === 'rejected' || state === 'expired') return;
    }
    const foreignMembers = new Set(batch.foreign ? [
      ...batch.foreign.roots.map(({ rootTxHex }) => txidOf(hexToBytes(rootTxHex))),
      ...batch.foreign.ancestors.map((raw) => txidOf(hexToBytes(raw))),
    ] : []);
    // Resolve an exact accepted prefix before recomputing finite deadlines.
    // Foreign members are reconciled by the delivery verifier below.
    for (const txidHex of intent.ordered) {
      const state = intent.results[txidHex];
      if (state === 'accepted' || foreignMembers.has(txidHex)) continue;
      const report = await rt.chain.getStatus(txidHex);
      if (processorAccepted(report, txidHex)) {
        const record = protectedRecords(snapshot.metadata);
        const root = batch.roots.find((key) => txidOf(wallet.decodeProtectedPayment(hexToBytes(record[key].recordHex)).rootTx) === txidHex);
        if (root) await this.step(root, false);
        await this.saveBatchStatus(reference, txidHex, state, 'accepted');
        return;
      }
      if (state === 'uncertain') {
        if (report?.txidHex === txidHex && report.rawStatus === 'REJECTED') {
          await this.saveBatchStatus(reference, txidHex, state, 'rejected');
        }
        return;
      }
      break;
    }
    const current = await rt.refreshChainEvidence();
    let closure;
    try {
      closure = await this.batchPlan(current, batch, intent.requested, hexToBytes(batch.beefHex));
    } catch (error) {
      if (error.status !== 'invalid-transition') throw error;
      // Individual roots are monitored independently, so a losing root can
      // revoke its own descendants without reclaiming a sibling's anchor.
      return;
    }
    if (closure.length !== intent.ordered.length || closure.some(({ txidHex }, index) => txidHex !== intent.ordered[index])) {
      throw new WalletError('invalid-format', 'retained sendWith differs from the verified ancestor closure');
    }
    const foreign = closure.filter((member) => member.foreign);
    if (foreign.some((member) => !member.observed)) return;
    for (const { txidHex } of foreign) {
      const status = intent.results[txidHex];
      if (status !== 'accepted') await this.saveBatchStatus(reference, txidHex, status, 'accepted');
    }
    const remaining = closure.filter((member) => !member.foreign && intent.results[member.txidHex] === 'queued');
    for (const { txidHex, signedTx } of [...foreign, ...remaining]) await rt.checkBroadcastInputs(signedTx, txidHex);
    for (const { signedTx } of remaining) {
      const tokens = factsForTransaction(batch.tokens, signedTx);
      checkStoredTokenFacts(hexToBytes(batch.beefHex), tokens);
      await this.checkTokenPublication(tokens, batch.origin);
    }
    for (const { txidHex, reference: root, signedTx } of remaining) {
      await rt.checkBroadcastInputs(signedTx, txidHex);
      await this.checkTokenPublication(factsForTransaction(batch.tokens, signedTx), batch.origin);
      if (root) {
        const entry = protectedRecords((await rt.store.load()).metadata)[root];
        const result = entry.publication?.state === 'queued' ? await this.publishQueued(root)
          : (await this.publish({ sendWith: [txidHex], origin: batch.origin })).sendWithResults[0];
        await this.saveBatchStatus(reference, txidHex, 'queued', result.status);
        if (result.status !== 'accepted') break;
      } else {
        if (!await this.saveBatchStatus(reference, txidHex, 'queued', 'uncertain')) break;
        let response;
        try {
          response = await this.submitProtected('child', txidHex, signedTx);
        } catch {
          break;
        }
        if (!processorAccepted(response, txidHex)) {
          if (response?.txidHex === txidHex && response.rawStatus === 'REJECTED') {
            await this.saveBatchStatus(reference, txidHex, 'uncertain', 'rejected');
          }
          break;
        }
        await this.saveBatchStatus(reference, txidHex, 'uncertain', 'accepted');
      }
    }
    if (batch.tokens?.length) {
      const latest = (await rt.store.load()).metadata[BATCH_KEY][reference];
      await this.reconcileTokenSubmissions(reference, latest);
    }
  }

  async issueLifecycle({ reference, origin = this.runtime.defaultOrigin }) {
    const rt = this.runtime;
    const snapshot = await rt.store.load();
    const entries = protectedRecords(snapshot.metadata);
    const entry = Object.hasOwn(entries, reference) && entries[reference];
    if (!entry || entry.origin !== origin) throw new WalletError('permission-denied', 'protected lifecycle origin');
    await rt._requireApproval({ origin, action: 'signMessage' });
    if (entry.statement) return structuredClone(entry.statement);
    if (!rt.keys.signProtectedLifecycle) {
      throw new WalletError('unsupported', 'custody cannot issue protected lifecycle statements');
    }
    const request = { state: snapshot.stateBytes, recordBytes: hexToBytes(entry.recordHex), network: rt.network };
    const { signature } = requireOk(await rt.keys.signProtectedLifecycle(request), 'sign protected lifecycle');
    const signer = rt.keys.identityPub;
    const { message } = requireOk(wallet.protectedLifecycleMessage({ ...request, signer, signature }), 'verify protected lifecycle');
    const text = new TextDecoder().decode(message);
    const statement = { statement: JSON.parse(text.slice(text.indexOf('\n') + 1)), signer: bytesToHex(signer), signature: bytesToHex(signature) };
    await rt.store.commitCas(snapshot.version, snapshot.stateBytes, [], {
      ...snapshot.metadata, [METADATA_KEY]: { ...entries, [reference]: { ...entry, statement } },
    });
    return structuredClone(statement);
  }

  async observation(record) {
    const rt = this.runtime;
    const unsigned = record.phase === 'signable' || record.phase === 'cancelling';
    const rootId = unsigned ? null : txidOf(record.rootTx);
    let status;
    if (rootId) {
      try {
        status = await rt.chain.getStatus(rootId);
      } catch {
        status = null;
      }
    }
    const known = status?.txidHex === rootId;
    const absent = known && (status.rawStatus === 'NOT_FOUND' || status.detail === 'not found' ||
      status.status === 'rejected' || status.status === 'invalid');
    let observation = processorAccepted(status, rootId) ? 'root-accepted'
      : record.phase === 'publishing' && known && status.rawStatus === 'REJECTED' ? 'publication-rejected'
        : 'unknown';
    let atomicBeef = null;
    let spv = null;
    try {
      const [report] = await rt._checkSpends([record.anchor], rt.chain.chainIndexer);
      if (report && !report.spent && (absent || unsigned) && observation === 'unknown') {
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

  async step(reference, revoke, origin, publicationVerdict) {
    const rt = this.runtime;
    const snapshot = await rt.refreshChainEvidence();
    const entries = protectedRecords(snapshot.metadata);
    if (!Object.hasOwn(entries, reference)) throw new WalletError('unknown-reference', 'protected action');
    const entry = entries[reference];
    if (revoke && entry.origin !== origin) throw new WalletError('permission-denied', 'protected action origin');
    const recordBytes = hexToBytes(entry.recordHex);
    const record = wallet.decodeProtectedPayment(recordBytes);
    if (record.phase === 'cancelled') return { reference, directive: 'hold', phase: record.phase };
    const { observation, atomicBeef, spv } = await this.observation(record);
    const observed = record.phase === 'publishing' && observation !== 'root-accepted'
      ? publicationVerdict ?? observation : observation;
    let state = snapshot.stateBytes;
    if (atomicBeef && spv) {
      const proved = wallet.observeMined({ state, atomicBeef, spv });
      if (proved.status === 'ok') state = proved.nextStateBytes;
    }
    const next = requireOk(wallet.advanceProtectedPayment({
      state, recordBytes, revoke: revoke || entry.revokeWhilePublishing === true, observation: observed, ...await this.clock(),
    }), 'advance protected action');
    const nextHex = bytesToHex(next.recordBytes);
    const phase = wallet.decodeProtectedPayment(next.recordBytes).phase;
    const updated = { ...entry, recordHex: nextHex };
    const deferRevocation = revoke && phase === 'publishing' && !entry.revokeWhilePublishing;
    if (deferRevocation) updated.revokeWhilePublishing = true;
    if (entry.publication && nextHex !== entry.recordHex) {
      const state = phase === 'root-observed' ? 'accepted'
        : observed === 'publication-rejected' ? 'rejected'
          : entry.publication.state === 'queued' ? 'expired' : entry.publication.state;
      updated.publication = { ...entry.publication, state };
    }
    if (deferRevocation || nextHex !== entry.recordHex || bytesToHex(snapshot.stateBytes) !== bytesToHex(next.nextStateBytes)) {
      await rt.store.commitCas(snapshot.version, next.nextStateBytes, [], {
        ...snapshot.metadata, [METADATA_KEY]: { ...entries, [reference]: updated },
      });
    }
    if (next.directive === 'reclaim-won') {
      await this.noteMinedReclaim(record, next.nextStateBytes);
    }
    if (next.directive === 'submit-reclaim') {
      const txidHex = txidOf(record.reclaimTx);
      await rt.checkBroadcastInputs(record.reclaimTx, txidHex);
      const response = await this.submitProtected('reclaim', txidHex, record.reclaimTx, record.anchor);
      if (response === null) return { reference, directive: 'hold', phase };
    }
    return { reference, directive: next.directive, phase };
  }

  async tick() {
    if (this.merging) throw new WalletError('invalid-transition', 'protected sync merge is in progress');
    if (this.poll) return this.poll;
    const run = async () => {
      const { metadata } = await this.runtime.store.load();
      const records = protectedRecords(metadata);
      const results = [];
      for (const reference of Object.keys(records)) {
        try {
          if (records[reference].publication?.state === 'queued') await this.publishQueued(reference);
          results.push(await this.step(reference, false));
        } catch (error) {
          results.push({ reference, error: error.status ?? 'protected-monitor-failed' });
        }
      }
      for (const [reference, batch] of Object.entries(metadata?.[BATCH_KEY] ?? {})) {
        if (!batch.intent) continue;
        try {
          await this.resumeBatch(reference);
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
