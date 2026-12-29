import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import { CertificateRuntime } from './certificate_runtime.mjs';
import { ProtectedPayments } from './protected_payments.mjs';
import { createAuthPeer } from './auth_peer.mjs';
import { createAuthFetch } from './auth_http.mjs';
import {
  pubKeyToP2pkhAddress,
  p2pkhAddressToLockingScript,
  lockingScriptHashHex,
  lockingScriptToP2pkhAddress,
} from './address.mjs';
import { buildMinedAtomicBeef, mergeRawTxIntoBeef, readFirstBumpHeightFromBeef } from './atomic_beef.mjs';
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
  notifyDiscovery,
} from './derivation_registry.mjs';

const PENDING_SENDS = 'pendingAddressPaymentsV1';
const encodeReference = (reference) => new TextEncoder().encode(reference);

const reclaimTag = new TextEncoder().encode('p nosend reclaim');
const reclaimAwaitingProof = (row) => !row.confirmation && row.tags.some((tag) => bytesEq(tag, reclaimTag));

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

function bytesEq(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; ++i) if (a[i] !== b[i]) return false;
  return true;
}

function signerOutputPlan(outputs) {
  return outputs.map(({ script, satoshis }) => ({ lockingScript: script, satoshis }));
}

// Decode presentation fields only from transactions already built or verified by Bend.
function transactionDetails(rawTx) {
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
  const inputs = [];
  for (let i = 0; i < vin; ++i) {
    const txid = rawTx.slice(pos, pos + 32);
    const vout = dv.getUint32(pos + 32, true);
    pos += 36;
    const slen = varint();
    const unlockingScript = rawTx.subarray(pos, pos + slen);
    pos += slen;
    inputs.push({ txid, vout, unlockingScript, sequenceNumber: dv.getUint32(pos, true) });
    pos += 4;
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
  return { inputs, outputs: outs, version: dv.getUint32(0, true), lockTime: dv.getUint32(pos, true) };
}

function parseRawTxOutputs(rawTx) {
  return transactionDetails(rawTx).outputs;
}

const ACTION_HISTORY = 'brc100ActionsV1';
const HISTORY_FIELDS = new Set(['includeLabels', 'includeInputs', 'includeInputSourceLockingScripts',
  'includeInputUnlockingScripts', 'includeOutputs', 'includeOutputLockingScripts']);
const displayTxid = bytes => toHex(bytes.slice().reverse());
const decodeText = bytes => new TextDecoder().decode(bytes);

export function validActionDescription(value) {
  if (typeof value !== 'string' || value.length > 4000 || /[\uD800-\uDFFF]/u.test(value)) return false;
  const length = Array.from(value).length;
  return length >= 5 && length <= 2000;
}

export function checkActionLabels(labels, { allowTimeControls = false, labelModules = [], operation = 'create' } = {}) {
  if (!Array.isArray(labels) || labels.length > 10000) throw new WalletError('bad-argument', 'invalid action labels');
  // Leave room for one query and one result record within the packed bridge budget.
  let bytes = 0;
  const normalizedOut = [];
  for (const name of labels) {
    if (typeof name !== 'string' || !name.length || /[\uD800-\uDFFF]/u.test(name)) {
      throw new WalletError('bad-argument', 'invalid action label');
    }
    const normRes = consumer.brc65NormalizeLabel(name);
    if (normRes.status !== 'ok') {
      throw new WalletError('bad-argument', 'invalid action label');
    }
    const normalized = normRes.normalized;
    bytes += normRes.bytes.length + 2;
    if (bytes > 32000) throw new WalletError('resource-limit', 'action labels exceed the packed query budget');
    if (normalized.startsWith('admin')) throw new WalletError('permission-denied', 'reserved action label');
    if (normalized.startsWith('p ')) {
      const ev = consumer.brc111EvaluateLabel({ label: name, operation, rules: labelModules });
      if (ev.status === 'unsupported' || ev.status === 'permission-denied') {
        throw new WalletError('permission-denied', 'reserved action label');
      }
      if (ev.status !== 'ok') {
        throw new WalletError('bad-argument', 'invalid p-label');
      }
      if (ev.kind === 'module-decision' && ev.action === 'deny') {
        throw new WalletError('permission-denied', 'p-label denied by installed module');
      }
    }
    if (!allowTimeControls && normalized.startsWith('reference ')) {
      throw new WalletError('bad-argument', 'reference label is reserved for response metadata');
    }
    normalizedOut.push(normalized);
  }
  return normalizedOut;
}

function isBrc114TimeControl(label) {
  return label.startsWith('action time from ') || label.startsWith('action time to ');
}

function decodeBase64Strict(str) {
  if (typeof str !== 'string' || !str.length || str.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(str)) {
    return null;
  }
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; ++i) out[i] = bin.charCodeAt(i);
  return out;
}

function referenceToHex(reference) {
  if (reference == null) return null;
  if (reference instanceof Uint8Array) return reference.length ? toHex(reference) : null;
  const s = String(reference);
  const raw = decodeBase64Strict(s) ?? encodeReference(s);
  return raw.length ? toHex(raw) : null;
}

// Keep application metadata separate even if two origins present the same transaction.
function actionHistory(metadata, origin) {
  return new Map((metadata?.[ACTION_HISTORY] ?? []).filter(row => row.origin === origin).map(row => [row.id, row]));
}

function actionRecord({ origin, description, labels, id, rawTx, satoshis, sourceAt,
  outputDescriptions, trackedIndices, isOutgoing, reference = null, createdAtMs = null }) {
  const { inputs, outputs, version, lockTime } = transactionDetails(rawTx);
  const referenceHex = referenceToHex(reference);
  return {
    origin, description, labels, id, satoshis: Number(satoshis), version, lockTime, isOutgoing, trackedIndices,
    createdAtMs,
    ...(referenceHex ? { referenceHex } : {}),
    inputs: inputs.map(({ txid, vout, sequenceNumber, unlockingScript }, index) => {
      const source = sourceAt?.(txid, vout, index);
      return {
        sourceOutpoint: displayTxid(txid) + '.' + vout, unlockingScript: toHex(unlockingScript), sequenceNumber,
        ...(source && {
          sourceSatoshis: Number(source.satoshis), sourceLockingScript: toHex(source.lockingScript),
          inputDescription: source.inputDescription ?? (isOutgoing ? 'Wallet funding input' : description),
        }),
      };
    }),
    outputs: outputs.map(({ index, satoshis, script }) => ({
      outputIndex: index, satoshis: Number(satoshis), lockingScript: toHex(script),
      outputDescription: outputDescriptions?.[index] ?? description,
    })),
  };
}

function storeAction(metadata, { sources, ...args }) {
  const record = actionRecord({
    ...args, createdAtMs: args.createdAtMs ?? String(Date.now()),
    sourceAt: (_txid, _vout, index) => sources?.[index],
  });
  const { origin, id, labels, trackedIndices, createdAtMs, referenceHex } = record;
  const rows = [...(metadata?.[ACTION_HISTORY] ?? [])];
  const index = rows.findIndex(row => row.origin === origin && row.id === id);
  if (index < 0) {
    rows.push(record);
  } else {
    // An additional internalization of the same transaction cannot rewrite its direction,
    // creation timestamp (BRC-114), lose previously selected outputs or move it to a different history page.
    const prior = rows[index];
    const indices = [...new Set([...prior.trackedIndices, ...trackedIndices])];
    const merged = {
      ...prior, trackedIndices: indices, labels: checkActionLabels([...new Set([...prior.labels, ...labels])]),
      createdAtMs: prior.createdAtMs ?? createdAtMs,
      ...((prior.referenceHex ?? referenceHex) ? { referenceHex: prior.referenceHex ?? referenceHex } : {}),
    };
    if (!prior.isOutgoing) {
      merged.satoshis = indices.reduce((sum, i) => sum + record.outputs[i].satoshis, 0);
      if (sources) merged.inputs = record.inputs;
    }
    rows[index] = merged;
  }
  return { ...metadata, [ACTION_HISTORY]: rows };
}

// Preserve the Bend query's filtered offset and total across transport-sized chunks.
// Even after filling the page we need each remaining chunk's match count.
function selectActions(rows, options) {
  const selected = [];
  let total = 0;
  const newest = options.offset < 0;
  const wantSkip = newest ? (-options.offset - 1) : options.offset;
  function visit(chunk) {
    const chunkSkip = Math.max(0, wantSkip - total);
    const chunkOffset = newest ? -(chunkSkip + 1) : chunkSkip;
    const result = wallet.listActions({
      ...options, rows: chunk, offset: chunkOffset,
      limit: Math.max(1, options.limit - selected.length),
    });
    if (result.status === 'resource-limit' && chunk.length > 1) {
      const middle = Math.floor(chunk.length / 2);
      if (newest) {
        visit(chunk.slice(middle));
        visit(chunk.slice(0, middle));
      } else {
        visit(chunk.slice(0, middle));
        visit(chunk.slice(middle));
      }
      return;
    }
    const page = unwrap(result, 'listActions');
    total += page.total;
    if (selected.length < options.limit) selected.push(...page.rows);
  }
  visit(rows);
  return { rows: selected, total };
}

function pendingActionRecord({ reference, record, draft }, tracked) {
  const sources = new Map(draft.sources.map(source => [toHex(source.txid), source.outputs]));
  const id = toHex(unwrap(consumer.hash256(draft.rawTx), 'hash prepared transaction').digest);
  return actionRecord({
    ...record.history, id, rawTx: draft.rawTx, satoshis: record.history.amount,
    isOutgoing: true, reference,
    sourceAt: (txid, vout, index) => {
      const source = sources.get(toHex(txid))?.[vout] ?? tracked.get(outpointKey(txid, vout));
      return source && { ...source, inputDescription: record.callerInputs?.[index]?.inputDescription };
    },
  });
}

function projectAction(record, tracked, noSend, options, unsigned = false) {
  const { description, satoshis, isOutgoing, labels, version, lockTime } = record;
  if (!validActionDescription(description)) throw new WalletError('invalid-format', 'invalid stored action description');
  const txid = hexToBytes(record.id);
  const owned = new Set(record.trackedIndices);
  const outputAt = index => !unsigned && owned.has(index) ? tracked.get(outpointKey(txid, index)) : undefined;
  const confirmed = record.outputs.some(row => outputAt(row.outputIndex)?.confirmation);
  const result = {
    txid: displayTxid(txid), description, satoshis, isOutgoing, version, lockTime,
    status: unsigned ? 'unsigned' : confirmed ? 'completed' : noSend.has(record.id) ? 'nosend' : 'unproven',
  };
  if (options.includeLabels) {
    // BRC-153 & BRC-114: delegate synthetic `reference <lowercase hex>` encoding
    // and `action time <unixMillis>` projection upstream to pure Bend (@bendbsv/core).
    // Never fabricate a reference from the txid or ordinary labels.
    const referenceHex = typeof record.referenceHex === 'string' ? record.referenceHex.toLowerCase() : '';
    if (!/^(?:[0-9a-f]{2})+$/.test(referenceHex)) {
      throw new WalletError('missing-reference',
        'listActions with includeLabels requires a supplied stable action reference for every returned action');
    }
    const refLabel = consumer.brc153EncodeReference
      ? unwrap(consumer.brc153EncodeReference(hexToBytes(referenceHex), { encoding: 'raw' }), 'brc153EncodeReference').label
      : `reference ${referenceHex}`;
    let projected = labels.filter(l => !l.startsWith('reference '));
    projected.push(refLabel);
    if (consumer.brc114ProjectActionLabels) {
      projected = unwrap(consumer.brc114ProjectActionLabels({
        labels: projected,
        createdAtMs: record.createdAtMs ?? null,
        hasTimeFilter: Boolean(options.timeFilterActive),
        includeLabels: true,
      }), 'brc114ProjectActionLabels').labels;
    } else if (options.timeFilterActive && record.createdAtMs != null) {
      const timeLabel = `action time ${record.createdAtMs}`;
      if (!projected.includes(timeLabel)) projected.push(timeLabel);
    }
    result.labels = projected;
  }
  if (options.includeInputs) {
    result.inputs = record.inputs.map(({ sourceLockingScript, unlockingScript, ...row }) => {
      if (row.sourceSatoshis == null) throw new WalletError('missing-dependency', 'history lacks funding source details');
      if (!validActionDescription(row.inputDescription)) throw new WalletError('invalid-format', 'invalid stored input description');
      return {
        sourceOutpoint: row.sourceOutpoint, sourceSatoshis: row.sourceSatoshis,
        inputDescription: row.inputDescription, sequenceNumber: row.sequenceNumber,
        ...(options.includeInputSourceLockingScripts && { sourceLockingScript }),
        ...(options.includeInputUnlockingScripts && { unlockingScript }),
      };
    });
  }
  if (options.includeOutputs) {
    result.outputs = record.outputs.map(({ lockingScript, ...row }) => {
      if (!validActionDescription(row.outputDescription)) throw new WalletError('invalid-format', 'invalid stored output description');
      const trackedOutput = outputAt(row.outputIndex);
      return {
        outputIndex: row.outputIndex, satoshis: row.satoshis, outputDescription: row.outputDescription,
        ...(options.includeOutputLockingScripts && { lockingScript }),
        spendable: outputSpendable(trackedOutput, noSend),
        basket: trackedOutput?.basket ? decodeText(trackedOutput.basket) : '',
        tags: trackedOutput?.tags.map(decodeText) ?? [],
        ...(trackedOutput?.customInstructions && { customInstructions: decodeText(trackedOutput.customInstructions) }),
      };
    });
  }
  return result;
}

function outputSpendable(row, noSend) {
  return row?.status === 'unspent' && !row.chainSpend && !reclaimAwaitingProof(row) && !noSend.has(toHex(row.txid));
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

// Hint-level failures: the indexer row or its proof cannot be used for this
// address, but they do not invalidate the scan of the other addresses. Anything
// else (CAS conflict, persistence I/O, invalid transition, permission) and any
// non-WalletError is fatal to the recovery and is rethrown.
const UNUSABLE_HINT_STATUSES = new Set([
  'brc29-mismatch', 'wrong-recipient', 'bad-argument', 'invalid-receipt',
  'untrusted-anchor', 'missing-dependency', 'unknown-reference',
  'outpoint-not-spendable', 'unsupported', 'no-output', 'truncated',
  'trailing', 'bad-byte', 'non-minimal', 'too-long',
]);
function unusableHint(error) {
  return error?.name === 'WalletError' && UNUSABLE_HINT_STATUSES.has(error.status);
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
 * BRC-43/77/78, and scoped wallet state transitions to the installed @bendbsv/core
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
    certificatePolicy = null,
    discovery = null,
    protectedAuthorityStore = null,
    protectedCounterparty = null,
    protectedTokenOverlay = null,
    protocolModules = [],
    basketModules = [],
    labelModules = [],
    entropy = null,
    defaultOrigin = 'wallet://local',
    network = 'mainnet',
    version = 'bendbsv-2.0.0',
    keyScheme = 'brc75-v1',
    profileIndex = 0,
    defaultSatPerKb = 100,
    minOutputSatoshis = 1n,
  }) {
    if (!store || !keys || !chain) {
      throw new Error('WalletRuntime requires { store, keys, chain } adapters');
    }
    this.store = store;
    this.protectedAuthorityStore = protectedAuthorityStore;
    this.protectedCounterparty = protectedCounterparty;
    this.protectedTokenOverlay = protectedTokenOverlay;
    this.protocolModules = Array.isArray(protocolModules) ? [...protocolModules] : [];
    this.basketModules = Array.isArray(basketModules) ? [...basketModules] : [];
    this.labelModules = Array.isArray(labelModules) ? [...labelModules] : [];
    this.keys = keys;
    this.chain = chain;
    this.headerStore = headerStore ?? chain.headerStore ?? null;
    // BRC-0116-R038: permissions are never implicitly granted. A host that
    // supplies no approval provider gets a deny-by-default provider;
    // public operations that never call _requireApproval are unaffected.
    this.approval = approval ?? { authorize: async () => 'denied' };
    this.entropy = entropy ?? {
      randomBytes(n) {
        const b = new Uint8Array(n);
        globalThis.crypto.getRandomValues(b);
        return b;
      },
    };
    this.defaultOrigin = defaultOrigin;
    this.network = network;
    this.version = version;
    this.discovery = discovery;
    this.keyScheme = keyScheme;
    this.profileIndex = profileIndex;
    this.defaultSatPerKb = defaultSatPerKb;
    this.minOutputSatoshis = BigInt(minOutputSatoshis);
    this._fundingLockCache = null;
    this.protectedPayments = new ProtectedPayments(this);
    this.certificates = new CertificateRuntime(this, certificatePolicy);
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
    if (toHex(pubKey) === toHex(this.keys.identityPub)) {
      throw new WalletError('permission-denied', 'identity key cannot receive indexed funds');
    }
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
  _observeInternalized(state, atomicBeef, spv) {
    if (!spv.canonicalHeaders || !this.headerStore?.getCanonicalHeaders) return state;
    const observed = wallet.observeMined({ state, atomicBeef, spv });
    if (observed.status === 'missing-spend-evidence') return state;
    return unwrap(observed, 'observe internalized funding').nextStateBytes;
  }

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
    const enriched = {
      method: request.method ?? request.action,
      ...request,
    };
    let decision;
    try {
      decision = await this.approval.authorize(enriched);
    } catch (error) {
      // A failing approval provider is a refusal, never consent and never
      // a raw provider error leaking past the permission gate.
      throw new WalletError('permission-denied', `${request.action} (approval-provider-error: ${error?.message ?? error}) for ${request.origin}`);
    }
    if (decision !== 'authorized') {
      throw new WalletError('permission-denied', `${request.action} (${decision}) for ${request.origin}`);
    }
    return decision;
  }

  /** Create a BRC-103 mutual-auth peer bound to this wallet's custody boundary (Bend OP 73/74). */
  createAuthPeer(options = {}) {
    return createAuthPeer({
      keys: this.keys,
      entropy: this.entropy,
      ...options,
    });
  }

  /** Create a BRC-104 authenticated HTTP fetch client bound to this wallet's custody boundary (Bend OP 73/74). */
  createAuthFetch(options = {}) {
    return createAuthFetch({
      keys: this.keys,
      entropy: this.entropy,
      ...options,
    });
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
    if ([amount, expiresAt].some((value) => value != null && (!Number.isSafeInteger(Number(value)) || Number(value) < 0))) {
      throw new WalletError('bad-argument', 'receive amount and expiry must be non-negative integers');
    }
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const snap = await this.store.load();
      const registry = readRegistryFromMetadata(snap.metadata, this._registryDefaults());
      const index = registry.nextReceiveIndex;
      if (!Number.isSafeInteger(index) || index < 0 || !Number.isSafeInteger(index + 1)) {
        throw new WalletError('resource-limit', 'receive address counter exhausted');
      }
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
      try {
        await this.store.commitCas(snap.version, snap.stateBytes, [], nextMeta);
      } catch (error) {
        if (error?.code !== 'CAS_CONFLICT' || attempt === 3) throw error;
        continue;
      }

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

  async _checkSpends(outputs, indexer) {
    if (!indexer?.getSpends || outputs.length === 0) return null;
    const requested = outputs.map((o) => ({ txidHex: toHex(o.txid), vout: o.vout }));
    const results = await indexer.getSpends(requested);
    if (!Array.isArray(results) || results.length !== requested.length) {
      throw new WalletError('missing-dependency', 'indexer did not return a complete spend check');
    }
    const reports = new Map();
    for (const result of results) {
      if (!result || typeof result.spent !== 'boolean') {
        throw new WalletError('invalid-receipt', 'malformed indexer spend check');
      }
      reports.set(outpointKey(result.txidHex, result.vout), result);
    }
    return requested.map((output) => {
      const key = outpointKey(output.txidHex, output.vout);
      if (!reports.has(key)) throw new WalletError('missing-dependency', `indexer omitted ${key}`);
      return reports.get(key);
    });
  }

  async _excludeReportedSpends(outputs, indexer) {
    const reports = await this._checkSpends(outputs, indexer);
    return reports ? outputs.filter((_, i) => !reports[i].spent) : outputs;
  }

  async _updateWalletChainState(transition, updateMetadata) {
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const snapshot = await this.store.load();
      const stateBytes = await transition(snapshot.stateBytes);
      if (bytesEq(snapshot.stateBytes, stateBytes)) return snapshot;
      try {
        const metadata = updateMetadata?.(snapshot, stateBytes);
        const version = await this.store.commitCas(snapshot.version, stateBytes, [], metadata);
        return { ...snapshot, version, stateBytes, metadata: metadata ?? snapshot.metadata };
      } catch (error) {
        if (error?.code !== 'CAS_CONFLICT' || attempt === 3) throw error;
      }
    }
  }

  async refreshChainEvidence() {
    return this._updateWalletChainState(async (stateBytes) => {
      const state = wallet.decodeWalletState(stateBytes);
      const heights = new Set();
      for (const output of state.outputs) {
        if (output.confirmation) heights.add(output.confirmation.height);
        if (output.chainSpend) heights.add(output.chainSpend.height);
      }
      if (heights.size === 0) return stateBytes;
      const headerStore = this.headerStore;
      if (!headerStore?.getTip || !headerStore?.getCanonicalHeaders) {
        throw new WalletError('missing-dependency', 'canonical header lookup is required to reconcile stored wallet evidence');
      }

      for (let attempt = 0; attempt < 3; attempt += 1) {
        const tip = await headerStore.getTip();
        const retained = [...heights].filter((height) => height <= tip.height);
        const snapshotHeights = [...new Set([...retained, tip.height])].sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
        const headers = await headerStore.getCanonicalHeaders(snapshotHeights);
        const currentTip = await headerStore.getTip();
        if (tip.height !== currentTip.height || !bytesEq(tip.headerId, currentTip.headerId)) continue;
        if (!headers || !bytesEq(headers.at(-1)?.id, tip.headerId)) {
          throw new WalletError('missing-dependency', 'wallet evidence cannot be checked against the canonical header snapshot');
        }
        const canonicalHeaders = headers.filter(({ height }) => heights.has(height));
        return unwrap(wallet.reconcileChain({
          state: stateBytes, tipHeight: tip.height, canonicalHeaders,
        }), 'reconcile wallet evidence').nextStateBytes;
      }
      throw new WalletError('untrusted-anchor', 'canonical header tip changed during wallet reconciliation');
    }, (snapshot, stateBytes) => this._resetDetachedReceiveMarks(snapshot, stateBytes));
  }

  _resetDetachedReceiveMarks(snapshot, stateBytes) {
    if (!snapshot.metadata?.registry?.receiveEntries?.length) return;
    const previous = wallet.decodeWalletState(snapshot.stateBytes).outputs;
    const detached = new Set(previous.filter((row) => row.confirmation).map((row) => outpointKey(row.txid, row.vout)));
    if (!detached.size) return;
    for (const row of wallet.decodeWalletState(stateBytes).outputs) {
      if (row.confirmation) detached.delete(outpointKey(row.txid, row.vout));
    }
    if (!detached.size) return;
    const registry = readRegistryFromMetadata(snapshot.metadata, this._registryDefaults());
    let changed = false;
    for (const entry of registry.receiveEntries) {
      const seen = entry.seen.filter((point) => !detached.has(point));
      if (seen.length === entry.seen.length) continue;
      entry.seen = seen;
      entry.status = 'active';
      changed = true;
    }
    if (changed) return writeRegistryToMetadata(snapshot.metadata, registry);
  }

  async _updateReceiveEntry(snapshot, index, update) {
    const registry = readRegistryFromMetadata(snapshot.metadata, this._registryDefaults());
    const entry = registry.receiveEntries.find((row) => row.index === index);
    if (!entry) throw new WalletError('unknown-reference', 'unknown receive address index');
    if (!update(entry)) return false;
    await this.store.commitCas(snapshot.version, snapshot.stateBytes, [], writeRegistryToMetadata(snapshot.metadata, registry));
    return true;
  }

  async reconcileChainSpends(indexer = this.chain.chainIndexer) {
    const snapshot = await this.refreshChainEvidence();
    const rejected = [];
    const observed = [];
    if (typeof this.chain.getConfirmedBeef !== 'function') return { observed, rejected };
    const state = wallet.decodeWalletState(snapshot.stateBytes);
    const noSend = new Set(state.noSendTxids.map(toHex));
    const pending = state.outputs.filter((o) => !o.confirmation && o.status !== 'spent' &&
      !o.chainSpend && !noSend.has(toHex(o.txid)));
    const txids = new Set(pending.map((o) => toHex(o.txid)));
    const candidates = state.outputs.filter((o) => !o.chainSpend);
    for (let start = 0; start < candidates.length; start += 64) {
      try {
        const reports = await this._checkSpends(candidates.slice(start, start + 64), indexer);
        for (const report of reports ?? []) {
          const txid = report.spendingTxidHex?.toLowerCase();
          if (report.spent && /^[0-9a-f]{64}$/.test(txid)) txids.add(txid);
        }
      } catch (error) {
        rejected.push({ txidHex: null, reason: error.status ?? 'spend-index-unavailable' });
      }
    }
    for (const txidHex of txids) {
      let atomicBeef;
      try {
        atomicBeef = await this.chain.getConfirmedBeef(txidHex);
      } catch (error) {
        rejected.push({ txidHex, reason: error.status ?? 'proof-source-unavailable' });
        continue;
      }
      if (!atomicBeef) continue;
      try {
        const decoded = unwrap(consumer.decodeAtomicBeef(atomicBeef), 'decode mined wallet evidence');
        if (toHex(decoded.subjectTxid) !== txidHex) {
          throw new WalletError('invalid-receipt', 'mined evidence has a different transaction ID');
        }
        let changed = false;
        await this._updateWalletChainState(async (stateBytes) => {
          const spv = await this.chain.getSpvOptions('atomic', { beefBytes: atomicBeef });
          const next = unwrap(wallet.observeMined({ state: stateBytes, atomicBeef, spv }), 'observe mined wallet transaction');
          changed = !bytesEq(stateBytes, next.nextStateBytes);
          return next.nextStateBytes;
        });
        if (changed) observed.push(txidHex);
      } catch (error) {
        if (!error.status) throw error;
        rejected.push({ txidHex, reason: error.status });
      }
    }
    await this.refreshChainEvidence();
    return { observed, rejected };
  }

  async checkBroadcastInputs(rawTx, txidHex, indexer = this.chain.chainIndexer) {
    const { outpoints } = unwrap(consumer.txInputOutpoints(rawTx), 'txInputOutpoints');
    const snapshot = await this.refreshChainEvidence();
    const confirmedSpenders = new Map(wallet.decodeWalletState(snapshot.stateBytes).outputs
      .filter((output) => output.chainSpend || reclaimAwaitingProof(output))
      .map((output) => [outpointKey(output.txid, output.vout), output.chainSpend ? toHex(output.chainSpend.txid) : 'unconfirmed-reclaim']));
    const sending = txidHex.toLowerCase();
    if (outpoints.some((point) => {
      const known = confirmedSpenders.get(outpointKey(point.txid, point.vout));
      return known && known !== sending;
    })) {
      throw new WalletError('outpoint-not-spendable', 'canonical chain has a competing spend');
    }
    const reports = await this._checkSpends(outpoints, indexer);
    if (reports?.some((result) => result.spent && result.spendingTxidHex?.toLowerCase() !== sending)) {
      throw new WalletError('outpoint-not-spendable', 'indexer reports a competing spend before broadcast');
    }
  }

  _spendCandidates(state, registry, outpoint, sourceBasket) {
    const requested = outpoint ? outpointKey(outpoint.txidHex, outpoint.vout) : null;
    const noSend = new Set(state.noSendTxids.map(toHex));
    let fundingScript;
    return state.outputs.flatMap((output) => {
      const key = outpointKey(output.txid, output.vout);
      if (output.status !== 'unspent' || output.chainSpend || reclaimAwaitingProof(output) || noSend.has(toHex(output.txid)) ||
          (requested && key !== requested) || (sourceBasket && !bytesEq(output.basket, sourceBasket))) return [];
      const registered = lookupDerivationForOutput(registry, output);
      if (registered) return [{ ...output, derivation: toSignerDerivation(registered) }];
      fundingScript ??= this._getFundingLockScript();
      if (bytesEq(output.lockingScript, fundingScript)) return [{ ...output, derivation: null }];
      if (requested) throw new WalletError('missing-derivation', `no signing derivation registered for ${key}`);
      return [];
    });
  }

  async _callerFunding({ inputs, beef }, state, indexer) {
    const tracked = new Set(state.outputs.map((row) => outpointKey(row.txid, row.vout)));
    if (inputs.some((row) => tracked.has(outpointKey(row.txid, row.vout)))) {
      throw new WalletError('bad-argument', 'caller-signed inputs must be external to the wallet');
    }
    const bare = bytesEq(beef.slice(0, 4), Uint8Array.of(1, 1, 1, 1))
      ? unwrap(consumer.decodeAtomicBeef(beef), 'decode caller Atomic BEEF').beef : beef;
    const spv = await this.chain.getSpvOptions('beef', { beefBytes: bare });
    const checked = spv.canonicalHeaders
      ? consumer.verifySpvAtHeights(bare, { ...spv, headers: spv.canonicalHeaders })
      : consumer.verifySpv(bare, spv);
    unwrap(checked, 'verify caller funding BEEF');
    const { outputs } = unwrap(consumer.beefSourceOutputs(bare, inputs), 'resolve caller funding outputs');
    const reports = await this._checkSpends(inputs, indexer);
    if (!reports || reports.some(({ spent }) => spent)) {
      throw new WalletError('outpoint-not-spendable', 'caller input is unavailable');
    }
    return {
      beef: bare,
      sources: inputs.map((input, index) => ({ ...input, ...outputs[index], caller: true })),
    };
  }

  async _fundDraft(candidates, { distribution = null, required = null, ...options }, allowUnconfirmed) {
    const proofRequired = this.chain.requiresFundingEvidence === true;
    const proofs = new Map();
    let eligible = candidates;
    let unavailableEvidence = null;
    const requiredSources = required?.sources ?? [];
    while (eligible.length || requiredSources.length) {
      const available = [...requiredSources, ...eligible];
      const request = {
        ...options,
        sources: available.map((source) => ({
          txid: source.txid,
          vout: source.vout,
          satoshis: source.satoshis,
          unlockingSize: source.unlockingSize ?? 107,
          sequence: source.sequence ?? 0xffffffff,
          lockingScript: source.lockingScript,
          groupKey: source.lockingScript,
        })),
      };
      const draft = distribution
        ? consumer.buildDistribution({ ...request, ...distribution })
        : required ? consumer.buildTxWithRequired({ ...request, requiredInputCount: requiredSources.length })
          : consumer.buildTx(request);
      if (draft.status === 'insufficient-funds' && unavailableEvidence?.status === 'untrusted-anchor') throw unavailableEvidence;
      const built = unwrap(draft, distribution ? 'buildDistribution' : 'buildTx');
      const offered = new Map(available.map((output) => [outpointKey(output.txid, output.vout), output]));
      const { outpoints } = unwrap(consumer.txInputOutpoints(built.rawTx), 'txInputOutpoints');
      const selected = outpoints.map((input) => offered.get(outpointKey(input.txid, input.vout)));
      if (!selected.length || selected.some((output) => !output)) {
        throw new WalletError('invalid-receipt', 'Bend draft used an unexpected funding source');
      }

      const missing = new Set();
      const explicit = new Map();
      const selectedTxids = new Set(selected.filter((output) => !output.caller).map((output) => toHex(output.txid)));
      let inputBeef = required?.beef ?? null;
      for (const txidHex of selectedTxids) {
        if (!proofs.has(txidHex)) {
          try {
            proofs.set(txidHex, await this.chain.getInputBeef(txidHex, { allowUnconfirmed }));
          } catch (error) {
            if (error.status !== 'untrusted-anchor') throw error;
            unavailableEvidence = error;
            proofs.set(txidHex, null);
          }
        }
        const beef = proofs.get(txidHex);
        if (!beef?.length) {
          missing.add(txidHex);
          continue;
        }
        inputBeef = inputBeef ? unwrap(consumer.mergeBeef(inputBeef, beef), 'mergeBeef').beef : beef;
      }
      if (proofRequired && missing.size) {
        unavailableEvidence ??= new WalletError('missing-dependency', 'selected funding has no usable BEEF evidence');
        if (distribution && allowUnconfirmed) throw unavailableEvidence;
        eligible = eligible.filter((output) => !missing.has(toHex(output.txid)));
        if (!eligible.length && !requiredSources.length) throw unavailableEvidence;
        continue;
      }
      for (const output of selected) {
        const txid = toHex(output.txid);
        if (!missing.has(txid)) continue;
        if (!explicit.has(txid)) explicit.set(txid, { txid: output.txid, outputs: [] });
        const rows = explicit.get(txid).outputs;
        while (rows.length <= output.vout) rows.push({ satoshis: 0n, lockingScript: new Uint8Array() });
        rows[output.vout] = { satoshis: output.satoshis, lockingScript: output.lockingScript };
      }
      return { built, selected, inputBeef, explicitSources: [...explicit.values()] };
    }
    throw new WalletError('insufficient-funds', 'no spendable funding outputs');
  }

  async _executeSpend({
    reference = null,
    recipientLock,
    amountSatoshis,
    distribution = null,
    trackedRecipient = false,
    basket = null,
    satPerKb = null,
    minOutputSatoshis = null,
    changeBasket = 'change',
    origin = this.defaultOrigin,
    autoBroadcast = true,
    peer = null,
    chainIndexer = null,
    outpoint = null,
    allowUnconfirmed = true,
    noSend = false,
    reviewPayment = null,
    includeAtomicBeef = false,
    version = 2,
    lockTime = 0,
    payment = null,
  }) {
    const recipients = payment?.recipients ?? (distribution ? null : [{ lockingScript: recipientLock, satoshis: BigInt(amountSatoshis) }]);
    const amount = recipients?.reduce((total, output) => total + output.satoshis, 0n) ?? null;
    if (amount !== null) {
      await this._requireApproval({
        origin, method: 'createAction', action: 'createPayment', satoshis: amount,
        ...(payment?.labels?.length && { labels: payment.labels }),
        ...((reviewPayment || payment) ? { reference } : {}),
      });
    }

    const policy = await this.getFeePolicy({ peer });
    const effectiveSatPerKb = satPerKb ?? policy.satPerKb;
    const effectiveMinOut = minOutputSatoshis != null ? BigInt(minOutputSatoshis) : policy.minOutputSatoshis;
    if (recipients?.some((output) => output.satoshis < effectiveMinOut && (!payment?.recipients || output.satoshis !== 0n))) {
      throw new WalletError('bad-argument', 'a payment output is below minOutputSatoshis');
    }

    const ref = reference ?? `${distribution?.mode ?? 'pay'}-${toHex(this.entropy.randomBytes(6))}`;

    // 1. Load scoped working set + derivation registry from CAS store
    const snap1 = await this.refreshChainEvidence();
    const state1 = wallet.decodeWalletState(snap1.stateBytes);
    const registry1 = readRegistryFromMetadata(snap1.metadata, this._registryDefaults());

    const indexer = chainIndexer ?? peer?.chainIndexer ?? this.chain.chainIndexer;
    const sourceBasket = typeof basket === 'string' ? new TextEncoder().encode(basket) : basket;
    const required = payment?.callerFunding ? await this._callerFunding(payment.callerFunding, state1, indexer) : null;
    const candidates = await this._excludeReportedSpends(
      this._spendCandidates(state1, registry1, outpoint, sourceBasket), indexer,
    );
    if (candidates.length === 0 && outpoint) {
      throw new WalletError('outpoint-not-spendable', 'requested outpoint is unavailable');
    }
    const ownedCount = distribution?.outputCount ?? 0;
    const changeIndex = registry1.nextChangeIndex;
    const deriveChange = (_, offset) => {
      const index = changeIndex + offset;
      return { index, ...this._deriveIndexedAddress('change', index) };
    };
    const destinations = Array.from({ length: ownedCount }, deriveChange);
    const change = distribution ? null : deriveChange(null, 0);
    const outputScripts = ownedCount ? destinations.map((entry) => entry.lockingScript) : [recipientLock];
    const { built, selected, inputBeef, explicitSources } = await this._fundDraft(candidates, {
      version,
      locktime: lockTime,
      satPerKb: effectiveSatPerKb,
      dustFloor: effectiveMinOut,
      maxAttempts: 8,
      changeScript: change?.lockingScript,
      secret: distribution ? undefined : this._coinSelectionSecret(),
      recipients: recipients ?? undefined,
      distribution: distribution ? { mode: distribution.mode, outputScripts } : null,
      required,
    }, allowUnconfirmed);
    if (distribution) {
      await this._requireApproval({ origin, method: 'createAction', action: 'createPayment', basket, satoshis: built.inputTotal });
    }

    const draftOutputs = parseRawTxOutputs(built.rawTx);
    const tracked = destinations.map((destination) => {
      const output = draftOutputs.find((row) => bytesEq(row.script, destination.lockingScript));
      if (!output) throw new WalletError('runtime-failed', 'could not locate wallet distribution output');
      return { ...destination, outputIndex: output.index, satoshis: output.satoshis };
    });
    let changeOutputIndex = null;
    if (change && built.change > 0n) {
      const output = draftOutputs.at(-1);
      if (output?.satoshis !== built.change || !bytesEq(output?.script, change.lockingScript)) {
        throw new WalletError('runtime-failed', 'could not locate change output in buildTx draft');
      }
      changeOutputIndex = output.index;
      tracked.push({ ...change, outputIndex: output.index, satoshis: output.satoshis });
    }

    const spv = await this.chain.getSpvOptions('beef', { beefBytes: inputBeef });
    const newOutputs = tracked.map(({ outputIndex }) => ({
      outputIndex, basket: changeBasket, tags: [changeBasket], customInstructions: null,
    }));

    let recipientOutputIndex = null;
    if (trackedRecipient) {
      const output = draftOutputs.find((row) => row.satoshis === amount && bytesEq(row.script, recipientLock));
      if (!output) throw new WalletError('runtime-failed', 'could not locate dedicated funding in wallet draft');
      recipientOutputIndex = output.index;
      newOutputs.push({ outputIndex: recipientOutputIndex, basket: 'default' });
    }
    if (payment?.recipients) {
      for (let i = 0; i < payment.recipients.length; i += 1) {
        const rec = payment.recipients[i];
        if (rec.basket) {
          newOutputs.push({
            outputIndex: i,
            basket: rec.basket,
            tags: rec.tags ?? [],
            customInstructions: rec.customInstructions ?? null,
          });
        }
      }
    }

    if (required && (!spv.canonicalHeaders || explicitSources.length)) {
      throw new WalletError('missing-dependency', 'caller inputs require canonical proof for every funding input');
    }
    if ((includeAtomicBeef || payment?.defer) && !inputBeef?.length) {
      throw new WalletError('missing-dependency', 'Atomic BEEF requires proved funding');
    }
    const callerSatoshis = required?.sources.reduce((total, input) => total + input.satoshis, 0n);
    if (reviewPayment && !(await reviewPayment({ fee: built.fee, change: built.change, callerSatoshis }))) {
      throw new WalletError('permission-denied', 'payment review declined');
    }

    const initialSpends = (required?.sources ?? []).flatMap(({ unlockingScript }, inputIndex) =>
      unlockingScript === undefined ? [] : [{ inputIndex, unlockingScript }]);
    const created = unwrap(wallet.createAction({
      state: snap1.stateBytes,
      reference: ref,
      draftTx: built.rawTx,
      initialSpends,
      inputBeef: inputBeef ?? new Uint8Array(0),
      spv,
      sources: explicitSources,
      reserved: spv.canonicalHeaders ? [] : selected.map(({ txid, vout }) => ({ txid, vout })),
      newOutputs,
      noSend,
    }), 'createAction');

    let nextMeta1 = snap1.metadata;
    if (tracked.length) {
      const createdAt = Date.now();
      registry1.nextChangeIndex = changeIndex + tracked.length;
      for (const destination of tracked) {
        registry1.changeEntries.push({
          index: destination.index,
          address: destination.address,
          keyId: destination.deriv.keyId,
          derivationPrefix: destination.deriv.derivationPrefix,
          derivationSuffix: destination.deriv.derivationSuffix,
          lockingScriptHex: destination.lockingScriptHex,
          scriptHashHex: destination.scriptHashHex,
          createdAt,
        });
        registerDerivationRecord(registry1, {
          lockingScript: destination.lockingScript,
          derivation: destination.deriv,
        });
      }
      nextMeta1 = writeRegistryToMetadata(snap1.metadata, registry1);
    }
    let draftTx = built.rawTx;
    if (initialSpends.length) {
      const pending = created.nextState.drafts.find((item) => item.state === 'pending' && bytesEq(item.reference, encodeReference(ref)));
      if (!pending) throw new WalletError('runtime-failed', 'the wallet did not store the prepared transaction');
      draftTx = pending.rawTx;
    }
    const history = payment?.description && {
      origin, description: payment.description, labels: payment.labels ?? [], amount: amount.toString(),
      createdAtMs: String(Date.now()),
      outputDescriptions: payment.recipients?.map(row => row.outputDescription) ?? [payment.outputDescription],
      trackedIndices: tracked.map(row => row.outputIndex),
    };
    if (changeOutputIndex !== null && history) history.outputDescriptions[changeOutputIndex] = 'Wallet change';
    if (payment?.defer) {
      const atomicBeef = this._addressPaymentBeef(draftTx, inputBeef);
      const record = {
        origin, address: payment.address, description: payment.description, history,
        outputDescription: payment.outputDescription, amount: amount.toString(),
        ...(payment.recipients ? { outputs: payment.recipients.map(this._paymentOutputPreview) } : {}),
        fee: built.fee.toString(), inputBeefHex: toHex(inputBeef), changeOutputIndex,
        changeIndex: changeOutputIndex === null ? null : changeIndex,
        ...(required ? {
          callerSatoshis: callerSatoshis.toString(),
          callerInputs: required.sources.map(({ unlockingSize, sequence, unlockingScript, inputDescription }) =>
            ({ unlockingSize, sequence, inputDescription, ...(unlockingScript === undefined ? {} : { supplied: true }) })),
        } : {}),
      };
      const records = { ...nextMeta1?.[PENDING_SENDS], [ref]: record };
      await this.store.commitCas(snap1.version, created.nextStateBytes, [], { ...nextMeta1, [PENDING_SENDS]: records });
      return { reference: ref, atomicBeef };
    }

    await this.store.commitCas(snap1.version, created.nextStateBytes, [], nextMeta1);
    const { signed, signedTxidHex, atomicBeef } = await this._completeSpend({
      ref, draftTx, selected, inputBeef, spv, indexer, recipientLock, history,
      recipientSatoshis: recipientLock ? amount ?? built.outputTotal : null,
      inputTotal: built.inputTotal,
      expectedOutputs: distribution || payment?.recipients ? signerOutputPlan(draftOutputs) : null,
      tracked, approvedFee: reviewPayment ? built.fee : null, includeAtomicBeef, noSend, autoBroadcast,
    });

    return {
      txid: signed.txid,
      txidHex: signedTxidHex,
      fee: signed.fee,
      change: built.change,
      changeOutputIndex,
      ...(trackedRecipient ? { recipientOutputIndex } : {}),
      changeAddress: changeOutputIndex !== null ? change.address : null,
      changeDerivationIndex: changeOutputIndex !== null ? changeIndex : null,
      signedTx: signed.signedTx,
      ...(atomicBeef ? { atomicBeef } : {}),
      events: signed.events,
      ...(distribution ? {
        inputCount: selected.length,
        outputSatoshis: built.outputTotal,
        outputs: tracked.map(({ outputIndex, index, address, satoshis }) => ({
          outputIndex, derivationIndex: index, address, satoshis,
        })),
      } : {}),
    };
  }

  _addressPaymentBeef(rawTx, inputBeef, txid = null) {
    const subject = txid ?? unwrap(consumer.hash256(rawTx), 'hash transaction').digest;
    const { beef } = unwrap(mergeRawTxIntoBeef(inputBeef, rawTx), 'assemble transaction ancestry');
    return unwrap(consumer.encodeAtomicBeef(subject, beef), 'bind Atomic BEEF').atomicBeef;
  }

  async _completeSpend({
    ref, draftTx, selected, inputBeef, spv, indexer, recipientLock, recipientSatoshis,
    inputTotal, expectedOutputs, tracked, approvedFee, includeAtomicBeef, noSend, autoBroadcast,
    preserveDraft = false, callerSpends = [], history,
  }) {
    let snap2;
    let signed;
    let atomicBeef;
    try {
      const spends = [...callerSpends];
      for (const [inputIndex, source] of selected.entries()) {
        if (source.caller) continue;
        const sig = await this.keys.signInput({
          draftTx,
          inputIndex,
          sourceSatoshis: source.satoshis,
          sourceLockingScript: source.lockingScript,
          expectedRecipientScript: recipientLock,
          expectedRecipientSatoshis: recipientSatoshis,
          ...(expectedOutputs ? { expectedOutputs } : {}),
          derivation: source.derivation,
          totalInputSatoshis: inputTotal,
        });
        if (sig?.status !== 'ok') {
          throw new WalletError(sig?.status ?? 'signer-rejected', 'KeyProvider declined to sign draft');
        }
        spends.push({ inputIndex, unlockingScript: sig.unlockingScript });
      }
      if ((await this._excludeReportedSpends(selected, indexer)).length !== selected.length) {
        throw new WalletError('outpoint-not-spendable', 'external spend conflicted with the selected draft');
      }

      // Resolve proofs again after signing so a reorg during custody cannot publish
      // a child on ancestry that is no longer verifiable.
      if (spv.canonicalHeaders) {
        const current = await this.chain.getSpvOptions('beef', { beefBytes: inputBeef });
        unwrap(consumer.verifySpvAtHeights(inputBeef, { ...current, headers: current.canonicalHeaders }), 'funding BEEF after signing');
      }
      snap2 = await this.refreshChainEvidence();
      signed = unwrap(wallet.signAction({ state: snap2.stateBytes, reference: ref, spends, spv, noSend }), 'signAction');
      if (approvedFee !== null && signed.fee !== approvedFee) {
        throw new WalletError('invalid-receipt', 'signed fee differs from the approved draft');
      }
      if (includeAtomicBeef) atomicBeef = this._addressPaymentBeef(signed.signedTx, inputBeef, signed.txid);
    } catch (error) {
      if (!preserveDraft) await this._abortDraft(ref);
      throw error;
    }

    const signedTxidHex = toHex(signed.txid);
    let nextMeta2 = snap2.metadata;
    if (tracked.length) {
      const registry2 = readRegistryFromMetadata(snap2.metadata, this._registryDefaults());
      for (const destination of tracked) {
        registerDerivationRecord(registry2, {
          lockingScript: destination.lockingScript,
          outpoint: outpointKey(signedTxidHex, destination.outputIndex),
          derivation: destination.deriv,
        });
      }
      nextMeta2 = writeRegistryToMetadata(snap2.metadata, registry2);
    }

    if (preserveDraft) {
      const records = { ...nextMeta2?.[PENDING_SENDS] };
      delete records[ref];
      nextMeta2 = { ...nextMeta2, [PENDING_SENDS]: records };
    }

    if (history) {
      nextMeta2 = storeAction(nextMeta2, {
        ...history, id: signedTxidHex, rawTx: signed.signedTx, sources: selected,
        satoshis: history.amount, isOutgoing: true, reference: ref,
      });
    }
    const outboxEntries = signed.events
      .filter((e) => e.kind === 'broadcast')
      .map((e) => ({
        kind: 'broadcast',
        txidHex: toHex(e.txid),
        txid: e.txid,
        signedTx: signed.signedTx,
      }));
    try {
      await this.store.commitCas(snap2.version, signed.nextStateBytes, outboxEntries, nextMeta2);
    } catch (error) {
      if (!preserveDraft && error instanceof CasConflictError) await this._abortDraft(ref);
      throw error;
    }

    if (autoBroadcast && !noSend) {
      await this.drainOutbox();
    }
    return { signed, signedTxidHex, atomicBeef };
  }

  async prepareSendToAddress({ reference, address, amountSatoshis, origin, peer, version, reviewPayment, description, outputDescription, callerFunding }) {
    if (!reference || typeof reviewPayment !== 'function' || !validActionDescription(description) ||
        !validActionDescription(outputDescription) || callerFunding?.inputs.some(row => !validActionDescription(row.inputDescription))) {
      throw new WalletError('bad-argument', 'a reference, review and valid descriptions are required to prepare a payment');
    }
    const parsed = p2pkhAddressToLockingScript(address, { network: this.network });
    return this._executeSpend({
      reference, recipientLock: parsed.lockingScript, amountSatoshis, origin, peer, version, reviewPayment,
      payment: { defer: true, address: parsed.address, description, outputDescription, callerFunding },
    });
  }

  _paymentOutputPreview({ address, lockingScript, satoshis, outputDescription }) {
    return { destination: address ?? toHex(lockingScript), satoshis: satoshis.toString(), outputDescription };
  }

  async createPayment({ reference, recipients, callerFunding, description, labels = [], origin, peer, version, lockTime = 0, noSend = false, reviewPayment,
    randomizeOutputs = false, defer = false, includeAtomicBeef = true }) {
    if (!reference || typeof reviewPayment !== 'function' || !recipients?.length ||
        (!defer && callerFunding?.inputs.some((input) => input.unlockingScript === undefined))) {
      throw new WalletError('bad-argument', 'payment requires outputs, review and a reference, with supplied scripts for immediate signing');
    }
    labels = checkActionLabels(labels);
    if (!validActionDescription(description) || !recipients.every(row => validActionDescription(row.outputDescription)) ||
        callerFunding?.inputs.some(row => !validActionDescription(row.inputDescription))) {
      throw new WalletError('bad-argument', 'invalid action description');
    }
    const ordered = [...recipients];
    if (randomizeOutputs && ordered.length > 1) {
      const entropy = this.entropy.randomBytes((ordered.length - 1) * 4);
      const view = new DataView(entropy.buffer, entropy.byteOffset, entropy.byteLength);
      for (let i = ordered.length - 1; i > 0; i--) {
        const j = Math.floor(view.getUint32((i - 1) * 4) / 0x100000000 * (i + 1));
        [ordered[i], ordered[j]] = [ordered[j], ordered[i]];
      }
    }
    return this._executeSpend({
      reference, origin, peer, version, lockTime, noSend, autoBroadcast: false, includeAtomicBeef,
      payment: { recipients: ordered, callerFunding, description, labels, defer },
      reviewPayment: (quote) => reviewPayment({
        ...quote, description, outputs: ordered.map(this._paymentOutputPreview),
        satoshis: ordered.reduce((total, output) => total + output.satoshis, 0n),
      }),
    });
  }

  _preparedSend(snapshot, reference, origin, { allowDefaultOrigin = false } = {}) {
    const records = snapshot.metadata?.[PENDING_SENDS];
    if (!records || !Object.hasOwn(records, reference)) throw new WalletError('unknown-reference', 'prepared payment');
    const record = records[reference];
    if (record.origin !== origin && !(allowDefaultOrigin && origin === this.defaultOrigin)) {
      throw new WalletError('unknown-reference', 'prepared payment');
    }
    const state = wallet.decodeWalletState(snapshot.stateBytes);
    const refBytes = encodeReference(reference);
    const draft = state.drafts.find((item) => item.state === 'pending' && bytesEq(item.reference, refBytes));
    if (!draft) throw new WalletError('unknown-reference', 'prepared payment');
    return { record, draft, state, refBytes };
  }

  async signPreparedSend({ reference, origin, reviewPayment, includeAtomicBeef = true, callerSpends = [] }) {
    if (typeof reviewPayment !== 'function') throw new WalletError('bad-argument', 'a payment review is required');
    const snapshot = await this.refreshChainEvidence();
    const { record, draft, state, refBytes } = this._preparedSend(snapshot, reference, origin);
    const amount = BigInt(record.amount);
    const fee = BigInt(record.fee);
    await this._requireApproval({ origin, method: 'signAction', action: 'createPayment', satoshis: amount, reference, labels: record.history?.labels });
    const recipientLock = record.address ? p2pkhAddressToLockingScript(record.address, { network: this.network }).lockingScript : null;
    const registry = readRegistryFromMetadata(snapshot.metadata, this._registryDefaults());
    const { outpoints } = unwrap(consumer.txInputOutpoints(draft.rawTx), 'read prepared payment inputs');
    const inputBeef = hexToBytes(record.inputBeefHex);
    const callerInputs = record.callerInputs ?? [];
    const awaiting = callerInputs.filter((input) => !input.supplied).length;
    const scripts = new Set(callerSpends.map(({ inputIndex }) => inputIndex));
    if (callerSpends.length !== awaiting || scripts.size !== awaiting ||
        callerSpends.some(({ inputIndex, unlockingScript, sequenceNumber }) => {
          const caller = callerInputs[inputIndex];
          return !caller || caller.supplied || !Number.isInteger(inputIndex) || !(unlockingScript instanceof Uint8Array) ||
            unlockingScript.length > caller.unlockingSize ||
            (sequenceNumber !== undefined && sequenceNumber !== caller.sequence);
        })) {
      throw new WalletError('bad-argument', 'supply one bounded unlocking script for each unsigned caller input and preserve its sequence');
    }
    const callerOutputs = callerInputs.length
      ? unwrap(consumer.beefSourceOutputs(inputBeef, outpoints.slice(0, callerInputs.length)), 'resolve prepared caller sources').outputs
      : [];
    const byOutpoint = new Map(state.outputs.map((row) => [outpointKey(row.txid, row.vout), row]));
    const selected = outpoints.map((input, index) => {
      if (index < callerInputs.length) return { ...input, ...callerOutputs[index], caller: true, inputDescription: callerInputs[index].inputDescription };
      const row = byOutpoint.get(outpointKey(input.txid, input.vout));
      if (row?.status !== 'reserved' || !bytesEq(row.reservedBy, refBytes) || row.chainSpend) {
        throw new WalletError('outpoint-not-spendable', 'prepared input is unavailable');
      }
      const registered = lookupDerivationForOutput(registry, row);
      if (!registered && !bytesEq(row.lockingScript, this._getFundingLockScript())) {
        throw new WalletError('missing-derivation', 'prepared input has no signing derivation');
      }
      return { ...row, derivation: registered ? toSignerDerivation(registered) : null };
    });
    const spv = await this.chain.getSpvOptions('beef', { beefBytes: inputBeef });
    if (spv.canonicalHeaders) {
      unwrap(consumer.verifySpvAtHeights(inputBeef, { ...spv, headers: spv.canonicalHeaders }), 'verify prepared funding BEEF');
    }
    const indexer = this.chain.chainIndexer;
    if ((await this._excludeReportedSpends(selected, indexer)).length !== selected.length) {
      throw new WalletError('outpoint-not-spendable', 'prepared input was spent');
    }
    if (!(await reviewPayment({
      address: record.address, description: record.description, outputDescription: record.outputDescription,
      fee, satoshis: amount, callerSatoshis: record.callerSatoshis, outputs: record.outputs,
    }))) {
      throw new WalletError('permission-denied', 'payment review declined');
    }
    this._preparedSend(await this.store.load(), reference, origin);
    const tracked = record.changeIndex === null ? [] : [{
      ...this._deriveIndexedAddress('change', record.changeIndex), outputIndex: record.changeOutputIndex,
    }];
    const { signed, signedTxidHex, atomicBeef } = await this._completeSpend({
      ref: reference, draftTx: draft.rawTx, selected, inputBeef, spv, indexer,
      recipientLock, recipientSatoshis: amount, inputTotal: selected.reduce((total, row) => total + row.satoshis, 0n),
      expectedOutputs: record.outputs ? signerOutputPlan(parseRawTxOutputs(draft.rawTx)) : null,
      tracked, approvedFee: fee, includeAtomicBeef, preserveDraft: true, callerSpends, history: record.history,
    });
    return { txidHex: signedTxidHex, signedTx: signed.signedTx, ...(atomicBeef ? { atomicBeef } : {}) };
  }

  async abortPreparedSend({ reference, origin }) {
    const snapshot = await this.store.load();
    this._preparedSend(snapshot, reference, origin, { allowDefaultOrigin: true });
    await this._requireApproval({ origin, action: 'abortAction', reference });
    const released = unwrap(wallet.abortAction(snapshot.stateBytes, reference), 'abort prepared payment');
    const records = { ...snapshot.metadata[PENDING_SENDS] };
    delete records[reference];
    await this.store.commitCas(snapshot.version, released.nextStateBytes, [], { ...snapshot.metadata, [PENDING_SENDS]: records });
  }

  async listPreparedSends(origin = this.defaultOrigin) {
    await this._requireApproval({ origin, action: 'listOutputs' });
    const snapshot = await this.store.load();
    return Object.entries(snapshot.metadata?.[PENDING_SENDS] ?? {}).flatMap(([reference, record]) => {
      if (record.origin !== origin && origin !== this.defaultOrigin) return [];
      const { origin: site, address, description, outputDescription, fee, amount, callerSatoshis, outputs } = record;
      return [{ reference, origin: site, address, description, outputDescription, fee, satoshis: amount, callerSatoshis, outputs }];
    });
  }

  startProtectedPaymentMonitor(options) {
    return this.protectedPayments.start(options);
  }

  createProtectedPayment(options) {
    return this.protectedPayments.create(options);
  }

  prepareProtectedPayment(options) {
    return this.protectedPayments.create(options, true);
  }

  signProtectedPayment(options) {
    return this.protectedPayments.complete(options);
  }

  exportProtectedSync(options) {
    return this.protectedPayments.exportSync(options);
  }

  mergeProtectedSync(options) {
    return this.protectedPayments.importSync(options);
  }

  issueProtectedLifecycle(options) {
    return this.protectedPayments.issueLifecycle(options);
  }

  exportProtectedGraph(options) {
    return this.protectedPayments.exportGraph(options);
  }

  retainProtectedExtension(options) {
    return this.protectedPayments.retainExtension(options);
  }

  retainProtectedBatch(options) {
    return this.protectedPayments.retainBatch(options);
  }

  prepareProtectedBatchChild(options) {
    return this.protectedPayments.prepareChild(options);
  }

  signProtectedBatchChild(options) {
    return this.protectedPayments.signChild(options);
  }

  abortProtectedBatchChild(options) {
    return this.protectedPayments.abortChild(options);
  }

  publishProtectedBatch(options) {
    return this.protectedPayments.publishBatch(options);
  }

  publishProtectedPayments(options) {
    return this.protectedPayments.publish(options);
  }

  reconcileProtectedPayments() {
    return this.protectedPayments.tick();
  }

  async abortProtectedPayment(reference, origin = this.defaultOrigin) {
    await this._requireApproval({ origin, action: 'abortAction' });
    return this.protectedPayments.step(reference, true, origin);
  }

  async sweep({ address, ...options }) {
    const recipientLock = p2pkhAddressToLockingScript(address, { network: this.network }).lockingScript;
    const sent = await this._executeSpend({ ...options, recipientLock, distribution: { mode: 'sweep' } });
    return { ...sent, recipientAddress: address };
  }

  async split({ outpoint, count, ...options }) {
    if (!outpoint || typeof outpoint.txidHex !== 'string' || !/^[0-9a-f]{64}$/i.test(outpoint.txidHex) ||
        !Number.isInteger(outpoint.vout) || outpoint.vout < 0 || outpoint.vout > 0xffffffff ||
        !Number.isInteger(count) || count < 2 || count > consumer.limits.buildRecipients) {
      throw new WalletError('bad-argument', 'split requires a valid outpoint and a supported output count of at least two');
    }
    return this._executeSpend({ ...options, outpoint, distribution: { mode: 'split', outputCount: count } });
  }

  async consolidate(options = {}) {
    return this._executeSpend({ ...options, distribution: { mode: 'consolidate', outputCount: 1 } });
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
    allowUnconfirmed = true,
    noSend = false,
    reviewPayment = null,
    includeAtomicBeef = false,
    version = 2,
  }) {
    const parsed = p2pkhAddressToLockingScript(address, { network: this.network });
    const res = await this._executeSpend({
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
      allowUnconfirmed,
      noSend,
      reviewPayment,
      includeAtomicBeef,
      version,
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
    allowUnconfirmed = true,
    noSend = false,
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

    const res = await this._executeSpend({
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
      allowUnconfirmed,
      noSend,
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
        try {
          await this.checkBroadcastInputs(item.signedTx, item.txidHex);
        } catch (error) {
          if (error.status === 'outpoint-not-spendable') continue;
          throw error;
        }
        const response = await this.chain.broadcast(item.txidHex, item.signedTx);
        if (!response?.accepted) continue;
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
    return this.internalizeAction({
      atomicBeef, origin,
      outputs: [
        { outputIndex, protocol: 'wallet-payment', derivationPrefix, derivationSuffix, senderIdentityKey },
        ...basketInsertions.map((row) => ({ ...row, protocol: 'basket-insertion' })),
      ],
    });
  }

  async internalizeAction({ atomicBeef, outputs, origin = this.defaultOrigin, reference, reviewImport, description, labels = [] }) {
    labels = checkActionLabels(labels);
    if ((description !== undefined || labels.length) && !validActionDescription(description)) {
      throw new WalletError('bad-argument', 'invalid imported action description');
    }
    const basketInsert = outputs?.find?.((o) => o?.protocol === 'basket-insertion' || o?.protocol === 'basket insertion');
    const request = {
      origin,
      method: 'internalizeAction',
      action: 'internalize',
      ...(basketInsert?.basket ? { basket: basketInsert.basket } : {}),
      ...(reference ? { reference } : {}),
      ...(labels.length && { labels }),
    };
    await this._requireApproval(request);

    const verify = async () => {
      const snap = await this.store.load();
      const spv = await this.chain.getSpvOptions('atomic', { beefBytes: atomicBeef });
      const verified = unwrap(this._callInternalize({ state: snap.stateBytes, atomicBeef, outputs, spv }), 'internalizeAction');
      return { snap, spv, verified };
    };
    let result = await verify();
    if (reviewImport) {
      const { txid, nextState } = result.verified;
      const rows = new Map(nextState.outputs.filter((row) => bytesEq(row.txid, txid)).map((row) => [row.vout, row]));
      if (!(await reviewImport({ txidHex: toHex(txid), outputs: outputs.map((spec) => {
        const row = rows.get(spec.outputIndex);
        return {
          outputIndex: spec.outputIndex, protocol: spec.protocol, satoshis: row.satoshis,
          destination: lockingScriptToP2pkhAddress(row.lockingScript, this.network) ?? toHex(row.lockingScript),
          basket: spec.basket,
        };
      }) }))) {
        throw new WalletError('permission-denied', 'transaction import review declined');
      }
      // Recheck the current canonical headers and storage snapshot after waiting for review.
      result = await verify();
    }

    const { snap, spv, verified } = result;
    const txidHex = toHex(verified.txid);
    const registry = readRegistryFromMetadata(snap.metadata, this._registryDefaults());
    const payments = outputs.filter(({ protocol }) => protocol === 'wallet-payment');
    const byIndex = new Map(verified.nextState.outputs
      .filter((row) => bytesEq(row.txid, verified.txid)).map((row) => [row.vout, row]));
    for (const spec of payments) {
      const { outputIndex } = spec;
      const internalizedOut = byIndex.get(outputIndex);
      const deriv = makeBrc29PaymentDerivation(spec);
      const opKey = outpointKey(txidHex, outputIndex);
      const regEntry = registerDerivationRecord(registry, {
        lockingScript: internalizedOut.lockingScript,
        outpoint: opKey,
        derivation: deriv,
      });
      if (!registry.brc29Payments.some((row) => row.outpoint === opKey)) {
        registry.brc29Payments.push({
          outpoint: opKey, txidHex, vout: outputIndex, satoshis: internalizedOut.satoshis.toString(),
          senderIdentityKeyHex: deriv.counterpartyHex, derivationPrefix: deriv.derivationPrefix,
          derivationSuffix: deriv.derivationSuffix, lockingScriptHex: regEntry.lockingScriptHex,
          scriptHashHex: regEntry.scriptHashHex,
          address: pubKeyToP2pkhAddress(this.keys.derivePublicKey({
            securityLevel: deriv.securityLevel, protocolName: deriv.protocolName,
            keyId: deriv.keyId, counterparty: hexToBytes(deriv.counterpartyHex), forSelf: true,
          }), this.network),
        });
      }
    }

    let nextMeta = payments.length ? writeRegistryToMetadata(snap.metadata, registry) : snap.metadata;
    const stateBytes = this._observeInternalized(verified.nextStateBytes, atomicBeef, spv);
    if (description !== undefined) {
      if (!wallet.atomicSubject) throw new WalletError('missing-dependency', 'action history requires a current wallet core');
      const { rawTx } = unwrap(wallet.atomicSubject(atomicBeef), 'read imported transaction');
      const { beef } = unwrap(consumer.decodeAtomicBeef(atomicBeef), 'read imported ancestry');
      const { outpoints } = unwrap(consumer.txInputOutpoints(rawTx), 'imported transaction inputs');
      // A mined subject may have no input ancestry. Do not manufacture source amounts.
      const sources = consumer.beefSourceOutputs(beef, outpoints);
      const trackedIndices = [...new Set(outputs.map(row => row.outputIndex))];
      nextMeta = storeAction(nextMeta, {
        origin, description, labels, id: txidHex, isOutgoing: false, rawTx, trackedIndices,
        satoshis: trackedIndices.reduce((sum, i) => sum + byIndex.get(i).satoshis, 0n),
        sources: sources.status === 'ok' ? sources.outputs : undefined,
        reference: verified.txid.subarray(0, 18),
      });
    }
    if (reviewImport) await this._requireApproval(request);
    await this.store.commitCas(snap.version, stateBytes, [], nextMeta);
    this.chain.rememberAtomicBeef?.(txidHex, atomicBeef);
    return { txid: verified.txid, txidHex, events: verified.events };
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
    adoptReceipt = null,
  }, discovered = false) {
    await this._requireApproval({ origin, action: 'internalize' });
    const snap = await this.store.load();
    let registry = readRegistryFromMetadata(snap.metadata, this._registryDefaults());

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

    let prior = null;
    if (discovered) {
      if (deriv.role !== 'receive' || !registry.receiveEntries.some((entry) => entry.index === deriv.index)) {
        throw new WalletError('unknown-reference', 'discovery requires a handed-out receive address');
      }
      const { subjectTxid } = unwrap(consumer.decodeAtomicBeef(atomicBeef), 'decode discovered deposit');
      prior = wallet.decodeWalletState(snap.stateBytes).outputs.find(
        (row) => row.vout === outputIndex && bytesEq(row.txid, subjectTxid),
      );
    }
    const res = this._callInternalize({
      // A detached receipt still has a wallet row. Verify ownership and fresh
      // evidence independently, then observe it on the existing Bend state.
      state: prior ? wallet.encodeWalletState(wallet.emptyWalletState()) : snap.stateBytes,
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
    if (prior && (!internalizedOut || !bytesEq(prior.lockingScript, internalizedOut.lockingScript) ||
        prior.satoshis !== internalizedOut.satoshis)) {
      throw new WalletError('invalid-receipt', 'discovered output does not match the stored wallet row');
    }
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
        // Status transitions belong to the Bend prune/deep-resurrect decisions;
        // internalize only records the durable funding and seen mark.
        if (!Array.isArray(existing.seen)) existing.seen = [];
        if (!existing.seen.includes(opKey)) existing.seen.push(opKey);
      } else {
        // The durable credit's entry must exist even during a rebuild scan,
        // otherwise the seen mark would be dropped by the later projection.
        const derived = this._deriveIndexedAddress('receive', deriv.index);
        registry.receiveEntries.push({
          index: deriv.index,
          address: derived.address,
          keyId: derived.deriv.keyId,
          derivationPrefix: derived.deriv.derivationPrefix,
          derivationSuffix: derived.deriv.derivationSuffix,
          lockingScriptHex: derived.lockingScriptHex,
          scriptHashHex: derived.scriptHashHex,
          createdAt: Date.now(),
          status: 'active',
          everFunded: true,
          seen: [opKey],
        });
      }
    } else if (deriv.role === 'change' && deriv.index !== null) {
      if (registry.nextChangeIndex <= deriv.index) {
        registry.nextChangeIndex = deriv.index + 1;
      }
      const existing = registry.changeEntries.find((e) => e.index === deriv.index);
      if (existing) {
        if (!Array.isArray(existing.seen)) existing.seen = [];
        if (!existing.seen.includes(opKey)) existing.seen.push(opKey);
      } else {
        const derived = this._deriveIndexedAddress('change', deriv.index);
        registry.changeEntries.push({
          index: deriv.index,
          address: derived.address,
          keyId: derived.deriv.keyId,
          derivationPrefix: derived.deriv.derivationPrefix,
          derivationSuffix: derived.deriv.derivationSuffix,
          lockingScriptHex: derived.lockingScriptHex,
          scriptHashHex: derived.scriptHashHex,
          createdAt: Date.now(),
          status: 'active',
          everFunded: true,
          seen: [opKey],
        });
      }
    }

    let stateBytes = this._observeInternalized(prior ? snap.stateBytes : ok.nextStateBytes, atomicBeef, spv);
    if (adoptReceipt) {
      // Run the receipt decision on the private candidate so the credit and
      // the discovery adoption publish in one save (BRC-155 lines 91-95).
      // A refusal leaves the candidate unchanged; the credit still commits.
      const adopted = await adoptReceipt({ registry, stateBytes, snapshot: snap });
      if (adopted?.registry) registry = adopted.registry;
      if (adopted?.stateBytes) stateBytes = adopted.stateBytes;
    }
    const nextMeta = writeRegistryToMetadata(snap.metadata, registry);
    await this.store.commitCas(snap.version, stateBytes, [], nextMeta);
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
  async exportBackup({ includeProtectedState = false } = {}) {
    const snap = await this.store.load();
    const registry = readRegistryFromMetadata(snap.metadata, this._registryDefaults());
    const bundle = buildBackupBundle(registry, this._registryDefaults());
    if (includeProtectedState) bundle.protectedState = this.protectedPayments.backup(snap);
    return bundle;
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
        ...(prev?.amount != null ? { amount: prev.amount } : {}),
        ...(prev?.expiresAt != null ? { expiresAt: prev.expiresAt } : {}),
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
    if (bundle.protectedState !== undefined) {
      if (bundle.network !== this.network || bundle.profileIndex !== this.profileIndex) {
        throw new WalletError('wrong-recipient', 'protected backup belongs to a different wallet profile');
      }
      const restored = this.protectedPayments.restore(snap, bundle.protectedState, nextMeta);
      await this.store.commitCas(snap.version, restored.stateBytes, restored.outbox, restored.metadata);
    } else {
      await this.store.commitCas(snap.version, snap.stateBytes, [], nextMeta);
    }
    return rebuilt;
  }

  /**
   * Recover spendable UTXOs and signing derivations from a fresh device using:
   *  - deterministic BRC-155 full-range scan (0..highestIndex-1) when counters are provided
   *    (either via `backup` or explicit `highestReceiveIndex`/`highestChangeIndex`),
   *  - best-effort gap-scan driven by the exported Bend completion decision
   *    (op 69 wallet.receiveGap) when counters are absent: only funded
   *    identities are recovered and the scan stops after `gapLimit`
   *    consecutive confirmed-empty indices, never on a failed lookup,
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
    onProgress,
    onError,
    gapDecision = null,
    maxGapScanAddresses = 10000,
    maxGapScanRetries = 3,
    spvFlags = 25,
    scriptWork = 4096,
    origin = this.defaultOrigin,
  }) {
    await this._requireApproval({ origin, action: 'internalize' });
    if (!chainIndexer || !proofSource || !headerStore) {
      throw new WalletError('missing-dependency', 'recoverFromChain requires { chainIndexer, proofSource, headerStore }');
    }
    const recvLimit = highestReceiveIndex ?? backup?.nextReceiveIndex ?? null;
    const chgLimit = highestChangeIndex ?? backup?.nextChangeIndex ?? null;
    if ([recvLimit, chgLimit].some((count) => count !== null && (!Number.isSafeInteger(count) || count < 0)) ||
        !Number.isSafeInteger(gapLimit) || gapLimit < 1 ||
        !Number.isSafeInteger(maxGapScanAddresses) || maxGapScanAddresses < 1 ||
        !Number.isSafeInteger(maxGapScanRetries) || maxGapScanRetries < 0) {
      throw new WalletError('bad-argument', 'recovery requires non-negative counters, a positive gap limit and bounded scan options');
    }

    const snap0 = await this.store.load();
    const st0 = wallet.decodeWalletState(snap0.stateBytes);
    let reg = readRegistryFromMetadata(snap0.metadata, this._registryDefaults());
    if (!force && (st0.outputs.length > 0 || reg.nextReceiveIndex > 0 || reg.nextChangeIndex > 0)) {
      throw new WalletError('invalid-transition', 'refusing to recover into non-empty wallet without force=true');
    }
    if (backup) reg = await this.restoreBackup(backup, { force });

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

    // One address scan. The returned observation feeds the gap decision:
    //   empty       the lookup succeeded with no rows;
    //   activity    the lookup succeeded with rows - an untrusted hint, even
    //               when every row is spent, already tracked or unusable;
    //   unavailable the lookup failed - unknown, never a confirmed empty.
    // Credit is separate: rows never credit by themselves, and only a durable
    // internalize adds a seen mark. Hint-level proof/ownership failures are
    // isolated with onError; store or persistence failures and unknown errors
    // are rethrown so a broken store can never look like a successful scan.
    const scanAndAbsorb = async ({ address, deriv }) => {
      let utxos;
      try {
        utxos = await chainIndexer.getUtxosByScriptHash(address);
      } catch (error) {
        return { observation: 'unavailable', error };
      }
      if (!Array.isArray(utxos)) {
        return { observation: 'unavailable', error: new Error('indexer returned a non-array') };
      }
      if (utxos.length === 0) return { observation: 'empty' };

      let spentSet = new Set();
      if (typeof chainIndexer.getSpends === 'function') {
        try {
          const spends = await chainIndexer.getSpends(
            utxos.map((u) => ({ txidHex: u.txidHex, vout: u.vout })),
          );
          spentSet = new Set(spends.filter((s) => s && s.spent).map((s) => outpointKey(s.txidHex, s.vout)));
        } catch (error) {
          return { observation: 'unavailable', error };
        }
      }

      const tracked = await alreadyTracked();
      for (const u of utxos) {
        const opKey = outpointKey(u.txidHex, u.vout);
        if (spentSet.has(opKey)) {
          skippedSpent += 1;
          continue;
        }
        if (tracked.has(opKey)) continue;

        try {
          const [rawTx, mp] = await Promise.all([
            proofSource.getRawTx(u.txidHex),
            proofSource.getMerklePath(u.txidHex),
          ]);
          if (!(rawTx instanceof Uint8Array) || rawTx.length === 0) {
            await notifyDiscovery(onError, { address, outpoint: opKey, error: 'proof-unavailable: raw transaction' });
            continue;
          }
          if (!mp || !(mp.bumpBytes instanceof Uint8Array) || mp.bumpBytes.length === 0) {
            await notifyDiscovery(onError, { address, outpoint: opKey, error: 'proof-unavailable: merkle path' });
            continue;
          }

          const hashed = consumer.hash256(rawTx);
          if (hashed.status !== 'ok' || toHex(hashed.digest) !== u.txidHex.toLowerCase()) {
            await notifyDiscovery(onError, { address, outpoint: opKey, error: 'proof-mismatch: txid' });
            continue;
          }

          const atomicBeef = buildMinedAtomicBeef({
            txid: hexToBytes(u.txidHex),
            rawTx,
            bumpBytes: mp.bumpBytes,
          });
          const height = readFirstBumpHeightFromBeef(atomicBeef);
          if (height === null) {
            await notifyDiscovery(onError, { address, outpoint: opKey, error: 'proof-unavailable: bump height' });
            continue;
          }
          const spvAnchor = await headerStore.getSpvAnchorForHeight(height);
          if (!spvAnchor) {
            await notifyDiscovery(onError, { address, outpoint: opKey, error: 'spv-anchor-unavailable' });
            continue;
          }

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
          // A repeated row in the same scan must not be internalized twice.
          tracked.add(opKey);
          recoveredOutputs.push({
            txidHex: internalized.txidHex,
            vout: u.vout,
            satoshis: internalized.satoshis,
            role: deriv.role,
            index: deriv.index,
            address,
          });
        } catch (error) {
          if (!unusableHint(error)) throw error;
          await notifyDiscovery(onError, {
            address,
            outpoint: opKey,
            error: String(error?.message ?? error),
          });
        }
      }
      return { observation: 'activity' };
    };

    // BRC-155 line 71 counter-less path. The stop rule is the exported Bend
    // transition (op 69 wallet.receiveGap), not a host counter: each scanned
    // address contributes one observation and the decision says whether to
    // continue, publish or refuse. The returned GAP1 progress is the exact
    // resumable cursor, so the prefix is never rescanned. A partial scan can
    // never publish: only a 'recovered' decision returns entries, and the
    // registry rebuild runs after this function returns.
    const scanIndexedRole = async (role, explicitCount) => {
      const hits = [];
      let i = 0;
      let gap = null;
      if (explicitCount == null) {
        const snap = await this.store.load();
        const cur = readRegistryFromMetadata(snap.metadata, this._registryDefaults());
        const entries = role === 'receive' ? cur.receiveEntries : cur.changeEntries;
        const next = role === 'receive' ? cur.nextReceiveIndex : cur.nextChangeIndex;
        const encoder = new TextEncoder();
        const stateBytes = wallet.receiptStateBytes({
          nextIndex: BigInt(next),
          entries: entries.map((e) => ({
            index: BigInt(e.index),
            active: e.status !== 'pruned',
            seen: (Array.isArray(e.seen) ? e.seen : []).map((s) => encoder.encode(s)),
          })),
        });
        if (stateBytes === null) {
          throw new WalletError('invalid-transition', 'cannot encode receipt state for gap recovery');
        }
        gap = { progress: new Uint8Array(), stateBytes, frontier: next, retries: 0 };
      }
      while (explicitCount != null ? i < explicitCount : true) {
        if (explicitCount == null && i >= maxGapScanAddresses) {
          throw new WalletError('resource-limit',
            `gap scan exceeded ${maxGapScanAddresses} addresses without completing`);
        }
        const derived = this._deriveIndexedAddress(role, i);
        await notifyDiscovery(onProgress, { role, index: i, address: derived.address });
        if (role === 'receive') scannedReceive += 1;
        else scannedChange += 1;
        const outcome = await scanAndAbsorb({ address: derived.address, deriv: derived.deriv });
        if (explicitCount != null) {
          // A counter-supplied recovery claims the exact range 0..N-1: a failed
          // lookup cannot be recorded as if the address had been scanned.
          if (outcome.observation === 'unavailable') {
            throw outcome.error instanceof Error
              ? outcome.error : new WalletError('missing-dependency', 'scan unavailable');
          }
          if (outcome.observation !== 'empty') hits.push(i);
          i += 1;
          continue;
        }
        if (outcome.observation === 'unavailable') {
          await notifyDiscovery(onError, { address: derived.address, error: `scan-unavailable: ${String(outcome.error?.message ?? outcome.error)}` });
        }
        const reply = (gapDecision ?? ((request) => wallet.receiveGap(request)))({
          state: gap.stateBytes,
          force,
          progress: gap.progress,
          gapLimit,
          observations: wallet.gapObservationBytes([outcome.observation]),
          frontier: BigInt(Math.max(gap.frontier, i + 1)),
        });
        if (reply.status !== 'ok') {
          throw new WalletError('invalid-transition', `gap decision failed: ${reply.status}`);
        }
        if (reply.decision === 'recovered') {
          const recovered = wallet.decodeReceiptState(reply.state);
          return { scanned: i + 1, hits: recovered.entries.map((e) => Number(e.index)) };
        }
        if (reply.decision === 'refused') {
          throw new WalletError('invalid-transition', 'gap recovery refused by the Bend decision');
        }
        const progress = wallet.decodeGapProgress(reply.progress);
        const advanced = Number(progress.cursor) > i;
        gap.retries = advanced ? 0 : gap.retries + 1;
        if (gap.retries > maxGapScanRetries) {
          throw new WalletError('missing-dependency',
            `gap scan made no progress after ${maxGapScanRetries} retries at index ${i}`);
        }
        gap.progress = reply.progress;
        gap.frontier = Math.max(gap.frontier, i + 1);
        i = Number(progress.cursor);
      }
      return { scanned: i, hits };
    };

    // The registry as of the start of the scan: entries added later are
    // concurrent allocations and must survive a forced rebuild.
    const scanStartReg = readRegistryFromMetadata(
      (await this.store.load()).metadata, this._registryDefaults());
    const receiveScan = await scanIndexedRole('receive', recvLimit);
    const changeScan = await scanIndexedRole('change', chgLimit);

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

    // One registry rebuild after every scan (BRC-155 line 71). With an
    // explicit counter the full 0..N-1 range is re-added; without one the
    // gap scan recovers only the funded identities, each keeping its durable
    // index (never renumbered). Derivation records stay keyed by every
    // scanned index: bookkeeping is separate from the discovery entries.
    // The frontier is policy (the pin only says nextIndex is the counter
    // worth syncing) and never falls below a recovered or concurrently
    // allocated identity.
    {
      const snap = await this.store.load();
      const curReg = readRegistryFromMetadata(snap.metadata, this._registryDefaults());
      const rebuild = (role, explicitCount, scan) => {
        const entriesKey = role === 'receive' ? 'receiveEntries' : 'changeEntries';
        const nextKey = role === 'receive' ? 'nextReceiveIndex' : 'nextChangeIndex';
        const start = new Set((role === 'receive'
          ? scanStartReg.receiveEntries : scanStartReg.changeEntries).map((e) => e.index));
        const current = curReg[entriesKey];
        const existing = new Map(current.map((e) => [e.index, e]));
        const wanted = explicitCount != null
          ? Array.from({ length: explicitCount }, (_, i) => i)
          : scan.hits;
        const base = force ? [] : current.slice();
        const baseSet = new Set(base.map((e) => e.index));
        for (const idx of wanted) {
          if (baseSet.has(idx)) continue;
          const derived = this._deriveIndexedAddress(role, idx);
          base.push({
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
          baseSet.add(idx);
        }
        // An allocation committed while the scan was running is preserved.
        for (const entry of current) {
          if (start.has(entry.index) || baseSet.has(entry.index)) continue;
          base.push(entry);
          baseSet.add(entry.index);
        }
        // Preserve durable marks and normalize every entry to the full schema
        // (older change entries carried no status/everFunded/seen fields).
        for (const entry of base) {
          const old = existing.get(entry.index);
          if (old) {
            entry.seen = Array.isArray(old.seen) ? old.seen.slice() : [];
            entry.everFunded = old.everFunded === true;
            if (!force) entry.status = old.status ?? 'active';
          }
          if (entry.status === undefined) entry.status = 'active';
          if (entry.everFunded === undefined) entry.everFunded = false;
          if (!Array.isArray(entry.seen)) entry.seen = [];
          if (force && wanted.includes(entry.index)) entry.status = 'active';
        }
        base.sort((a, b) => a.index - b.index);
        let frontier = explicitCount != null
          ? explicitCount
          : (scan.hits.length ? scan.hits[scan.hits.length - 1] + 1 : 0);
        if (!force) frontier = Math.max(frontier, curReg[nextKey]);
        for (const entry of base) frontier = Math.max(frontier, entry.index + 1);
        curReg[entriesKey] = base;
        curReg[nextKey] = frontier;
        for (let idx = 0; idx < scan.scanned; ++idx) {
          const derived = this._deriveIndexedAddress(role, idx);
          registerDerivationRecord(curReg, { lockingScript: derived.lockingScript, derivation: derived.deriv });
        }
      };
      rebuild('receive', recvLimit, receiveScan);
      rebuild('change', chgLimit, changeScan);
      await this.store.commitCas(snap.version, snap.stateBytes, [], writeRegistryToMetadata(snap.metadata, curReg));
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

  async _abortDraft(reference) {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const snapshot = await this.store.load();
      const released = wallet.abortAction(snapshot.stateBytes, reference);
      if (released.status !== 'ok') return;
      try {
        await this.store.commitCas(snapshot.version, released.nextStateBytes);
        return;
      } catch (error) {
        if (!(error instanceof CasConflictError) || attempt === 2) throw error;
      }
    }
  }

  async abortPendingAction(reference, origin = this.defaultOrigin) {
    await this._requireApproval({ origin, action: 'abortAction' });
    const snap = await this.store.load();
    const aborted = unwrap(wallet.abortAction(snap.stateBytes, reference), 'abortAction');
    await this.store.commitCas(snap.version, aborted.nextStateBytes);
    return aborted.nextState;
  }

  /** BRC-98: Evaluate a protocol permission request against installed protocolModules via Bend OP 83. */
  evaluateProtocolPermission({ level, protocolName, keyId, counterparty = 'self', rules = this.protocolModules } = {}) {
    return unwrap(
      consumer.brc98EvaluateProtocol({ level, protocolName, keyId, counterparty, rules }),
      'evaluateProtocolPermission',
    );
  }

  /** BRC-99: Evaluate a basket permission request against installed basketModules via Bend OP 83. */
  evaluateBasketPermission({
    basket, lockingScript = new Uint8Array(0), assetCount = 1, satoshis = 0n,
    counterparty = 'self', rules = this.basketModules,
  } = {}) {
    return unwrap(
      consumer.brc99EvaluateBasket({ basket, lockingScript, assetCount, satoshis, counterparty, rules }),
      'evaluateBasketPermission',
    );
  }

  /** BRC-111: Evaluate a label permission request against installed labelModules via Bend OP 83. */
  evaluateLabelPermission({ label, operation = 'create', rules = this.labelModules } = {}) {
    return unwrap(
      consumer.brc111EvaluateLabel({ label, operation, rules }),
      'evaluateLabelPermission',
    );
  }

  async listActions({ labels, origin = this.defaultOrigin, labelQueryMode = 'any', limit = 10, offset = 0,
    seekPermission = true, ...fields } = {}) {
    labels = checkActionLabels(labels, { allowTimeControls: true, labelModules: this.labelModules, operation: 'query' });
    if (!['any', 'all'].includes(labelQueryMode) || !Number.isInteger(limit) || limit < 1 || limit > 10000 ||
        !Number.isInteger(offset) || offset < -4294967296 || offset > 4294967295 || typeof seekPermission !== 'boolean' ||
        Object.entries(fields).some(([key, value]) => !HISTORY_FIELDS.has(key) || typeof value !== 'boolean')) {
      throw new WalletError('bad-argument', 'invalid history query');
    }
    if (!wallet.listActions) throw new WalletError('missing-dependency', 'action history requires a current wallet core');
    const timeFilterActive = labels.some(isBrc114TimeControl);
    const pQueryLabels = labels.filter(l => l.startsWith('p '));
    const ordinaryQueryLabels = labels.filter(l => !isBrc114TimeControl(l) && !l.startsWith('p '));
    const promptModuleLabels = [];
    for (const pl of pQueryLabels) {
      const ev = unwrap(consumer.brc111EvaluateLabel({ label: pl, operation: 'query', rules: this.labelModules }), 'brc111EvaluateLabel');
      if (ev.kind === 'module-decision') {
        if (ev.action === 'deny') throw new WalletError('permission-denied', 'p-label query denied by module');
        if (ev.action === 'require-prompt' || ev.action === 'defer-default') promptModuleLabels.push(pl);
      }
    }
    const request = {
      origin, method: 'listActions', action: 'listActions',
      labels: [...ordinaryQueryLabels, ...promptModuleLabels], seekPermission, ...fields,
    };
    const needApproval = pQueryLabels.length === 0 || ordinaryQueryLabels.length > 0 || promptModuleLabels.length > 0;
    const permission = needApproval ? await this._requireApproval(request) : 'authorized';
    const snap = await this.refreshChainEvidence();
    const state = wallet.decodeWalletState(snap.stateBytes);
    const drafts = new Map(state.drafts.filter(draft => draft.state === 'pending').map(draft => [toHex(draft.reference), draft]));
    const history = [...actionHistory(snap.metadata, origin).values()].map(record => ({ record }));
    for (const [reference, record] of Object.entries(snap.metadata?.[PENDING_SENDS] ?? {})) {
      if (record.origin !== origin || !record.history) continue;
      const draft = drafts.get(toHex(encodeReference(reference)));
      if (draft) history.push({ reference, record, draft });
    }
    const tracked = new Map(state.outputs.map(row => [outpointKey(row.txid, row.vout), row]));
    const noSend = new Set(state.noSendTxids.map(toHex));

    let page;
    let selected;
    let labelOverrides = null;
    if (pQueryLabels.length === 0) {
      const rows = history.map(({ record, draft }, index) => {
        const metadata = draft ? record.history : record;
        // The selection bridge echoes a 32-byte ID. Use the row position so two drafts
        // with the same unsigned transaction can still have distinct action references.
        const txid = new Uint8Array(32);
        new DataView(txid.buffer).setUint32(0, index, true);
        return {
          txid, satoshis: BigInt(metadata.satoshis ?? metadata.amount), labels: metadata.labels,
          ...(timeFilterActive ? { createdAtMs: metadata.createdAtMs != null ? BigInt(metadata.createdAtMs) : null } : {}),
        };
      });
      page = selectActions(rows, { labels, labelQueryMode, limit, offset, permission });
      selected = page.rows.map(({ txid }) => history[new DataView(txid.buffer, txid.byteOffset, txid.byteLength).getUint32(0, true)]);
    } else {
      // BRC-65 / BRC-114 / BRC-111 unified query path: Bend OP 83 sub-op 7 performs
      // BRC-114 time filtering, BRC-65 label matching (any/all), BRC-111 query transforms,
      // total counting, and signed newest-first pagination in one deterministic call.
      const modRows = history.map((entry, index) => {
        const metadata = entry.draft ? entry.record.history : entry.record;
        const proj = entry.draft ? pendingActionRecord(entry, tracked) : entry.record;
        const owned = new Set(proj.trackedIndices ?? []);
        const txidBytes = hexToBytes(proj.id);
        const confirmed = (proj.outputs ?? []).some(row => !entry.draft && owned.has(row.outputIndex) && tracked.get(outpointKey(txidBytes, row.outputIndex))?.confirmation);
        const status = entry.draft ? 'unsigned' : confirmed ? 'completed' : noSend.has(proj.id) ? 'nosend' : 'unproven';
        return {
          id: String(index),
          satoshis: BigInt(metadata.satoshis ?? metadata.amount ?? 0),
          outgoing: Boolean(proj.isOutgoing),
          status,
          ...(metadata.createdAtMs != null ? { createdAtMs: BigInt(metadata.createdAtMs) } : {}),
          labels: metadata.labels ?? [],
        };
      });
      const qres = unwrap(
        consumer.brc111QueryActions({
          labels,
          labelQueryMode,
          limit,
          offset,
          rules: this.labelModules,
          rows: modRows,
        }),
        'brc111QueryActions',
      );
      labelOverrides = new Map(qres.rows.map(r => [Number(r.id), r.labels]));
      page = { total: qres.total };
      selected = qres.rows.map(r => {
        const idx = Number(r.id);
        return { ...history[idx], _rowIndex: idx };
      });
    }

    // A matching action can have ordinary labels beyond the query. Check their disclosure separately.
    const disclosed = fields.includeLabels
      ? selected.flatMap((entry) => {
        const ls = labelOverrides ? (labelOverrides.get(entry._rowIndex) ?? []) : (entry.draft ? entry.record.history : entry.record).labels;
        return ls.filter(l => !l.startsWith('p '));
      })
      : [];
    if (needApproval || disclosed.length > 0) {
      await this._requireApproval({ ...request, labels: [...new Set([...ordinaryQueryLabels, ...promptModuleLabels, ...disclosed])] });
    }
    if ((await this.store.load()).version !== snap.version) {
      throw new WalletError('invalid-transition', 'wallet changed while listing actions');
    }

    const options = { ...fields, timeFilterActive };
    const actions = selected.map(entry => {
      const baseRec = entry.draft ? pendingActionRecord(entry, tracked) : entry.record;
      const rec = labelOverrides ? { ...baseRec, labels: labelOverrides.get(entry._rowIndex) ?? baseRec.labels } : baseRec;
      return projectAction(rec, tracked, noSend, options, Boolean(entry.draft));
    });
    return { totalActions: page.total, actions };
  }

  async _outputPageBeef(rows) {
    if (!wallet.pageBeef || !this.chain.getInputBeef || !this.chain.getSpvOptions) {
      throw new WalletError('missing-dependency', 'output listings need a current core and funding evidence');
    }
    // Each page can contain several outputs from the same transaction.
    let aggregate;
    for (const id of new Set(rows.map(row => toHex(row.txid)))) {
      const evidence = await this.chain.getInputBeef(id, { allowUnconfirmed: true });
      if (!evidence?.length) throw new WalletError('missing-dependency', 'missing output transaction evidence');
      aggregate = aggregate ? unwrap(consumer.mergeBeef(aggregate, evidence), 'merge output transactions').beef : evidence;
    }
    const spv = await this.chain.getSpvOptions('beef', { beefBytes: aggregate });
    return unwrap(wallet.pageBeef({ rows, beef: aggregate, spv }), 'verify output page').beef;
  }

  async listOutputs({
    basket = null,
    tags = [],
    tagMode = 'any',
    limit = 10,
    offset = 0,
    includeDetails = false, includeEntireTransactions = false, includeLabels = false, seekPermission = true,
    origin = this.defaultOrigin,
  } = {}) {
    if (!Number.isInteger(offset) || offset < -4294967296 || offset > 4294967295 ||
        !Number.isInteger(limit) || limit < 1 || limit > 10000) {
      throw new WalletError('bad-argument', 'output page is outside the core query range');
    }
    // Older core packages encode -1 as a very large forward skip.
    if (offset < 0 && wallet.encodeListOutputsQuery({ offset: -1 })[1] !== 2) {
      throw new WalletError('unsupported', 'installed core lacks newest-first output queries');
    }
    const request = { origin, method: 'listOutputs', action: 'listOutputs', basket, includeEntireTransactions, includeLabels, seekPermission };
    const permission = await this.approval.authorize(request);
    const snap = permission === 'authorized' ? await this.refreshChainEvidence() : await this.store.load();
    const st = wallet.decodeWalletState(snap.stateBytes);
    const noSend = new Set(st.noSendTxids.map(toHex));
    const rows = st.outputs.map((o, idx) => ({
      txid: o.txid,
      vout: o.vout,
      basket: o.basket ?? new Uint8Array(0),
      tags: o.tags,
      satoshis: o.satoshis,
      spendable: outputSpendable(o, noSend),
      createdAt: BigInt(idx + 1),
    }));
    const listed = unwrap(wallet.listOutputs({
      permission, tagMode, limit, offset, basket, tags, rows,
    }), 'listOutputs');
    const result = { total: listed.total, satoshis: listed.satoshis, rows: listed.rows };
    if (includeEntireTransactions && listed.rows.length) {
      result.BEEF = await this._outputPageBeef(listed.rows);
      // Fetches can outlive the connection or a spend of a selected output.
      await this._requireApproval(request);
      if ((await this.refreshChainEvidence()).version !== snap.version) {
        throw new WalletError('invalid-transition', 'wallet changed while assembling output evidence');
      }
    }
    if (includeLabels) {
      const history = actionHistory(snap.metadata, origin);
      result.rows = listed.rows.map(row => {
        const action = history.get(toHex(row.txid));
        return action ? { ...row, labels: [...action.labels] } : row;
      });
      const labels = [...new Set(result.rows.flatMap(row => row.labels ?? []))];
      await this._requireApproval({ origin, action: 'listActions', labels, includeLabels, seekPermission });
      await this._requireApproval(request);
      if ((await this.store.load()).version !== snap.version) {
        throw new WalletError('invalid-transition', 'wallet changed while authorizing output labels');
      }
    }
    if (!includeDetails) return result;
    const byPoint = new Map(st.outputs.map((row) => [outpointKey(row.txid, row.vout), row]));
    const detailed = result.rows.map((row) => {
      const { lockingScript, customInstructions } = byPoint.get(outpointKey(row.txid, row.vout));
      return { ...row, lockingScript, customInstructions };
    });
    return { ...result, rows: detailed };
  }

  async relinquishOutput({ basket, output, origin = this.defaultOrigin } = {}) {
    const match = typeof output === 'string' && /^([a-f0-9]{64})\.(0|[1-9][0-9]{0,9})$/i.exec(output);
    const vout = match ? Number(match[2]) : -1;
    if (typeof basket !== 'string' || !match || vout > 0xffffffff || basket === 'internal-vault') {
      throw new WalletError('bad-argument', 'invalid application basket or output');
    }
    const txid = hexToBytes(match[1]).reverse();
    if (wallet.certificates?.brc66ValidateOutputRemoval) {
      const checked = wallet.certificates.brc66ValidateOutputRemoval({ txid, vout, basket });
      if (checked.status !== 'ok') {
        throw new WalletError(checked.status === 'permission-denied' ? 'permission-denied' : 'bad-argument', 'invalid or reserved basket/output');
      }
    } else if (['default', 'change'].includes(basket)) {
      throw new WalletError('bad-argument', 'invalid application basket or output');
    }
    const request = { origin, method: 'relinquishOutput', action: 'relinquishOutput', basket, output };
    await this._requireApproval(request);
    const snap = await this.store.load();
    const action = actionHistory(snap.metadata, origin).get(toHex(txid));
    if (!action || action.isOutgoing || !action.trackedIndices.includes(vout)) {
      throw new WalletError('permission-denied', 'only the importing origin may relinquish this output');
    }
    if (!wallet.relinquishOutput) throw new WalletError('missing-dependency', 'basket release requires a current wallet core');
    const released = unwrap(wallet.relinquishOutput({ state: snap.stateBytes, basket, txid, vout }), 'relinquishOutput');
    await this._requireApproval(request);
    await this.store.commitCas(snap.version, released.nextStateBytes);
    return { relinquished: true };
  }

  async getBalanceBreakdown(basket = null, origin = this.defaultOrigin, { keyControlledOnly = false } = {}) {
    await this._requireApproval({ origin, action: 'listOutputs', basket });
    const snap = await this.refreshChainEvidence();
    let stateBytes = snap.stateBytes;
    if (keyControlledOnly) {
      const state = wallet.decodeWalletState(stateBytes);
      const registry = readRegistryFromMetadata(snap.metadata, this._registryDefaults());
      const funding = this._getFundingLockScript();
      state.outputs = state.outputs.filter((output) =>
        bytesEq(output.lockingScript, funding) || lookupDerivationForOutput(registry, output));
      stateBytes = wallet.encodeWalletState(state);
    }
    const { confirmed, pending } = unwrap(wallet.balanceBreakdown(stateBytes, basket), 'wallet balance');
    return { confirmed, pending, total: confirmed + pending };
  }

  async getBalance(basket = null, origin = this.defaultOrigin) {
    return (await this.getBalanceBreakdown(basket, origin)).total;
  }

  acquireCertificate(args, origin = this.defaultOrigin) {
    return this.certificates.acquireCertificate(args, origin);
  }

  listCertificates(args, origin = this.defaultOrigin) {
    return this.certificates.listCertificates(args, origin);
  }

  proveCertificate(args, origin = this.defaultOrigin) {
    return this.certificates.proveCertificate(args, origin);
  }

  relinquishCertificate(args, origin = this.defaultOrigin) {
    return this.certificates.relinquishCertificate(args, origin);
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

  _normalizeBrc100Counterparty(counterparty, fallback = 'self') {
    const cp = counterparty === undefined ? fallback : counterparty;
    if (cp === 'self' || cp === 'anyone') return cp;
    if (cp instanceof Uint8Array && cp.length === 33) return cp;
    if (typeof cp === 'string' && /^0[23][0-9a-fA-F]{64}$/.test(cp)) return hexToBytes(cp);
    throw new WalletError('bad-argument', 'invalid BRC-100 counterparty');
  }

  _checkBrc100ProtocolAndKey(protocolID, keyID) {
    if (!Array.isArray(protocolID) || protocolID.length !== 2 ||
        !Number.isInteger(protocolID[0]) || protocolID[0] < 0 || protocolID[0] > 2 ||
        typeof protocolID[1] !== 'string' || typeof keyID !== 'string' || !keyID.length) {
      throw new WalletError('bad-argument', 'invalid BRC-43 protocolID or keyID');
    }
    const norm = protocolID[1].trim().toLowerCase().replace(/\s+/g, ' ');
    if (norm.startsWith('admin')) {
      throw new WalletError('permission-denied', 'BRC-44 reserves admin* protocols for wallet internal use');
    }
    return { securityLevel: protocolID[0], protocolName: protocolID[1], keyId: keyID, normalized: norm };
  }

  _checkBrc100Privilege(privileged, privilegedReason) {
    if (privileged !== undefined && typeof privileged !== 'boolean') {
      throw new WalletError('bad-argument', 'invalid privileged flag');
    }
    if (privileged === true) {
      if (typeof privilegedReason !== 'string' || privilegedReason.length < 5 || privilegedReason.length > 50) {
        throw new WalletError('bad-argument', 'privileged operations require a 5..50 character privilegedReason');
      }
    }
    return privileged === true;
  }

  async getPublicKey(args = {}, origin = this.defaultOrigin) {
    const priv = this._checkBrc100Privilege(args.privileged, args.privilegedReason);
    if (args.identityKey === true) {
      await this._requireApproval({
        origin, method: 'getPublicKey', action: 'getPublicKey',
        identityKey: true, privileged: priv, privilegedReason: args.privilegedReason, seekPermission: args.seekPermission,
      });
      if (priv) {
        if (!this.keys.privilegedPub) throw new WalletError('unsupported', 'privileged keyring is not configured');
        return { publicKey: toHex(this.keys.privilegedPub) };
      }
      return { publicKey: toHex(this.getIdentityKey()) };
    }
    const { securityLevel, protocolName, keyId } = this._checkBrc100ProtocolAndKey(args.protocolID, args.keyID);
    const counterparty = this._normalizeBrc100Counterparty(args.counterparty, 'self');
    const forSelf = args.forSelf === true;
    await this._requireApproval({
      origin, method: 'getPublicKey', action: 'getPublicKey',
      protocolID: [securityLevel, protocolName], keyID: keyId, counterparty,
      privileged: priv, privilegedReason: args.privilegedReason, seekPermission: args.seekPermission,
    });
    const pub = this.keys.derivePublicKey({
      securityLevel, protocolName, keyId, counterparty, forSelf, privileged: priv,
      protocolRules: this.protocolModules,
    });
    return { publicKey: toHex(pub) };
  }

  async revealCounterpartyKeyLinkage(args = {}, origin = this.defaultOrigin) {
    const priv = this._checkBrc100Privilege(args.privileged, args.privilegedReason);
    const counterparty = this._normalizeBrc100Counterparty(args.counterparty, null);
    const verifier = this._normalizeBrc100Counterparty(args.verifier, null);
    if (!(counterparty instanceof Uint8Array) || !(verifier instanceof Uint8Array)) {
      throw new WalletError('bad-argument', 'counterparty and verifier must be compressed 33-byte public keys');
    }
    // BRC-44 §BRC-29 payment namespace (0044.md:31-33): fail closed on root linkage
    // unless a live BRC-116 permission engine explicitly authorizes it with a valid,
    // non-expired, non-revoked protocol/privileged grant.
    if (this.approval?.isBrc116 !== true) {
      throw new WalletError(
        'permission-denied',
        'BRC-44 forbids counterparty root key linkage revelation because it exposes the payment namespace',
      );
    }
    await this._requireApproval({
      origin,
      method: 'revealCounterpartyKeyLinkage',
      action: 'revealCounterpartyKeyLinkage',
      protocolID: [2, 'counterparty key linkage'],
      counterparty,
      verifier,
      privileged: priv,
      privilegedReason: args.privilegedReason,
      seekPermission: args.seekPermission,
      disclosureWarning: 'BRC-69 Method 1 reveals the pair-wide root ECDH shared point across all protocols and key IDs (past and future) and allows the verifier to derive BRC-2 encryption keys for known labels and ciphertexts; decryption cannot be revoked.',
    });
    if (typeof this.keys.revealCounterpartyKeyLinkage !== 'function') {
      throw new WalletError('missing-dependency', 'KeyProvider does not expose revealCounterpartyKeyLinkage');
    }
    const epochSeconds = typeof this.approval.now === 'function' ? Number(this.approval.now()) : Math.floor(Date.now() / 1000);
    const revelationTime = args.revelationTime ?? new Date(epochSeconds * 1000).toISOString();
    const rev = this.keys.revealCounterpartyKeyLinkage({
      counterparty,
      verifier,
      revelationTime,
      nonceR: this.entropy.randomBytes(32),
      ivLinkage: this.entropy.randomBytes(32),
      ivProof: this.entropy.randomBytes(32),
      privileged: priv,
    });
    return {
      prover: rev.prover,
      verifier: rev.verifier,
      counterparty: rev.counterparty,
      revelationTime: rev.revelationTime,
      encryptedLinkage: Array.from(rev.encryptedLinkage),
      encryptedLinkageProof: Array.from(rev.encryptedLinkageProof),
    };
  }

  async revealSpecificKeyLinkage(args = {}, origin = this.defaultOrigin) {
    const priv = this._checkBrc100Privilege(args.privileged, args.privilegedReason);
    const { securityLevel, protocolName, keyId } = this._checkBrc100ProtocolAndKey(args.protocolID, args.keyID);
    const counterparty = this._normalizeBrc100Counterparty(args.counterparty, null);
    const verifier = this._normalizeBrc100Counterparty(args.verifier, null);
    if (!(counterparty instanceof Uint8Array) || !(verifier instanceof Uint8Array)) {
      throw new WalletError('bad-argument', 'counterparty and verifier must be compressed 33-byte public keys');
    }
    await this._requireApproval({
      origin, method: 'revealSpecificKeyLinkage', action: 'revealSpecificKeyLinkage',
      protocolID: [securityLevel, protocolName], keyID: keyId, counterparty, verifier,
      privileged: priv, privilegedReason: args.privilegedReason, seekPermission: args.seekPermission,
    });
    const rev = this.keys.revealSpecificKeyLinkage({
      counterparty, verifier, securityLevel, protocolName, keyId,
      ivLinkage: this.entropy.randomBytes(32),
      ivProof: this.entropy.randomBytes(32),
      privileged: priv,
    });
    return {
      prover: rev.prover,
      verifier: rev.verifier,
      counterparty: rev.counterparty,
      protocolID: rev.protocolID,
      keyID: rev.keyID,
      encryptedLinkage: Array.from(rev.encryptedLinkage),
      encryptedLinkageProof: Array.from(rev.encryptedLinkageProof),
      proofType: rev.proofType,
    };
  }

  async encrypt(args = {}, origin = this.defaultOrigin) {
    const priv = this._checkBrc100Privilege(args.privileged, args.privilegedReason);
    const { securityLevel, protocolName, keyId } = this._checkBrc100ProtocolAndKey(args.protocolID, args.keyID);
    const counterparty = this._normalizeBrc100Counterparty(args.counterparty, 'self');
    const plaintext = args.plaintext instanceof Uint8Array ? args.plaintext : Uint8Array.from(args.plaintext ?? []);
    await this._requireApproval({
      origin, method: 'encrypt', action: 'encrypt',
      protocolID: [securityLevel, protocolName], keyID: keyId, counterparty,
      privileged: priv, privilegedReason: args.privilegedReason, seekPermission: args.seekPermission,
    });
    const ciphertext = this.keys.encrypt({
      securityLevel, protocolName, keyId, counterparty,
      iv: this.entropy.randomBytes(32), plaintext, privileged: priv,
      protocolRules: this.protocolModules,
    });
    return { ciphertext: Array.from(ciphertext) };
  }

  async decrypt(args = {}, origin = this.defaultOrigin) {
    const priv = this._checkBrc100Privilege(args.privileged, args.privilegedReason);
    const { securityLevel, protocolName, keyId } = this._checkBrc100ProtocolAndKey(args.protocolID, args.keyID);
    const counterparty = this._normalizeBrc100Counterparty(args.counterparty, 'self');
    const ciphertext = args.ciphertext instanceof Uint8Array ? args.ciphertext : Uint8Array.from(args.ciphertext ?? []);
    await this._requireApproval({
      origin, method: 'decrypt', action: 'decrypt',
      protocolID: [securityLevel, protocolName], keyID: keyId, counterparty,
      privileged: priv, privilegedReason: args.privilegedReason, seekPermission: args.seekPermission,
    });
    const plaintext = this.keys.decrypt({
      securityLevel, protocolName, keyId, counterparty, ciphertext, privileged: priv,
      protocolRules: this.protocolModules,
    });
    return { plaintext: Array.from(plaintext) };
  }

  async createHmac(args = {}, origin = this.defaultOrigin) {
    const priv = this._checkBrc100Privilege(args.privileged, args.privilegedReason);
    const { securityLevel, protocolName, keyId } = this._checkBrc100ProtocolAndKey(args.protocolID, args.keyID);
    const counterparty = this._normalizeBrc100Counterparty(args.counterparty, 'self');
    const data = args.data instanceof Uint8Array ? args.data : Uint8Array.from(args.data ?? []);
    await this._requireApproval({
      origin, method: 'createHmac', action: 'createHmac',
      protocolID: [securityLevel, protocolName], keyID: keyId, counterparty,
      privileged: priv, privilegedReason: args.privilegedReason, seekPermission: args.seekPermission,
    });
    const hmac = this.keys.createHmac({
      securityLevel, protocolName, keyId, counterparty, data, privileged: priv,
      protocolRules: this.protocolModules,
    });
    return { hmac: Array.from(hmac) };
  }

  async verifyHmac(args = {}, origin = this.defaultOrigin) {
    const priv = this._checkBrc100Privilege(args.privileged, args.privilegedReason);
    const { securityLevel, protocolName, keyId } = this._checkBrc100ProtocolAndKey(args.protocolID, args.keyID);
    const counterparty = this._normalizeBrc100Counterparty(args.counterparty, 'self');
    const data = args.data instanceof Uint8Array ? args.data : Uint8Array.from(args.data ?? []);
    const hmac = args.hmac instanceof Uint8Array ? args.hmac : Uint8Array.from(args.hmac ?? []);
    await this._requireApproval({
      origin, method: 'verifyHmac', action: 'verifyHmac',
      protocolID: [securityLevel, protocolName], keyID: keyId, counterparty,
      privileged: priv, privilegedReason: args.privilegedReason, seekPermission: args.seekPermission,
    });
    return this.keys.verifyHmac({
      securityLevel, protocolName, keyId, counterparty, data, hmac, privileged: priv,
      protocolRules: this.protocolModules,
    });
  }

  async createSignature(args = {}, origin = this.defaultOrigin) {
    const priv = this._checkBrc100Privilege(args.privileged, args.privilegedReason);
    const { securityLevel, protocolName, keyId } = this._checkBrc100ProtocolAndKey(args.protocolID, args.keyID);
    const counterparty = this._normalizeBrc100Counterparty(args.counterparty, 'anyone');
    const data = args.data !== undefined ? (args.data instanceof Uint8Array ? args.data : Uint8Array.from(args.data)) : undefined;
    const hashToDirectlySign = args.hashToDirectlySign !== undefined
      ? (args.hashToDirectlySign instanceof Uint8Array ? args.hashToDirectlySign : Uint8Array.from(args.hashToDirectlySign))
      : undefined;
    await this._requireApproval({
      origin, method: 'createSignature', action: 'createSignature',
      protocolID: [securityLevel, protocolName], keyID: keyId, counterparty,
      privileged: priv, privilegedReason: args.privilegedReason, seekPermission: args.seekPermission,
    });
    const signature = this.keys.createSignature({
      securityLevel, protocolName, keyId, counterparty, data, hashToDirectlySign, privileged: priv,
      protocolRules: this.protocolModules,
    });
    return { signature: Array.from(signature) };
  }

  async verifySignature(args = {}, origin = this.defaultOrigin) {
    const priv = this._checkBrc100Privilege(args.privileged, args.privilegedReason);
    const { securityLevel, protocolName, keyId } = this._checkBrc100ProtocolAndKey(args.protocolID, args.keyID);
    const counterparty = this._normalizeBrc100Counterparty(args.counterparty, 'self');
    const forSelf = args.forSelf === true;
    const data = args.data !== undefined ? (args.data instanceof Uint8Array ? args.data : Uint8Array.from(args.data)) : undefined;
    const hashToDirectlyVerify = args.hashToDirectlyVerify !== undefined
      ? (args.hashToDirectlyVerify instanceof Uint8Array ? args.hashToDirectlyVerify : Uint8Array.from(args.hashToDirectlyVerify))
      : undefined;
    const signature = args.signature instanceof Uint8Array ? args.signature : Uint8Array.from(args.signature ?? []);
    await this._requireApproval({
      origin, method: 'verifySignature', action: 'verifySignature',
      protocolID: [securityLevel, protocolName], keyID: keyId, counterparty,
      privileged: priv, privilegedReason: args.privilegedReason, seekPermission: args.seekPermission,
    });
    return this.keys.verifySignature({
      securityLevel, protocolName, keyId, counterparty, forSelf,
      data, hashToDirectlyVerify, signature, privileged: priv,
      protocolRules: this.protocolModules,
    });
  }

  async discoverByIdentityKey(args = {}, origin = this.defaultOrigin) {
    if (typeof args.identityKey !== 'string' || !/^0[23][0-9a-fA-F]{64}$/.test(args.identityKey)) {
      throw new WalletError('bad-argument', 'invalid identityKey');
    }
    const limit = args.limit ?? 10;
    const offset = args.offset ?? 0;
    // BRC-100 lines 1398/2402: omitted seekPermission defaults to false on discovery.
    const seekPermission = args.seekPermission === true;
    if (!Number.isInteger(limit) || limit < 1 || limit > 10000 || !Number.isInteger(offset) || offset < 0) {
      throw new WalletError('bad-argument', 'invalid discovery pagination');
    }
    await this._requireApproval({
      origin, method: 'discoverByIdentityKey', action: 'discoverByIdentityKey',
      identityKey: args.identityKey, verifier: args.identityKey, seekPermission,
    });
    if (this.discovery?.discoverByIdentityKey) {
      return this.discovery.discoverByIdentityKey({ identityKey: args.identityKey, limit, offset, seekPermission }, origin);
    }
    return { totalCertificates: 0, certificates: [] };
  }

  async discoverByAttributes(args = {}, origin = this.defaultOrigin) {
    if (!args.attributes || typeof args.attributes !== 'object' || Array.isArray(args.attributes) ||
        !Object.keys(args.attributes).length) {
      throw new WalletError('bad-argument', 'attributes must be a non-empty string map');
    }
    const limit = args.limit ?? 10;
    const offset = args.offset ?? 0;
    // BRC-100 lines 1441/2441: omitted seekPermission defaults to false on discovery.
    const seekPermission = args.seekPermission === true;
    if (!Number.isInteger(limit) || limit < 1 || limit > 10000 || !Number.isInteger(offset) || offset < 0) {
      throw new WalletError('bad-argument', 'invalid discovery pagination');
    }
    await this._requireApproval({
      origin, method: 'discoverByAttributes', action: 'discoverByAttributes',
      attributes: args.attributes, fields: Object.keys(args.attributes), seekPermission,
    });
    if (this.discovery?.discoverByAttributes) {
      return this.discovery.discoverByAttributes({ attributes: args.attributes, limit, offset, seekPermission }, origin);
    }
    return { totalCertificates: 0, certificates: [] };
  }

  _coinSelectionSecret() {
    if (typeof this.keys?.getCoinSelectionSecret === 'function') {
      return this.keys.getCoinSelectionSecret();
    }
    throw new WalletError('missing-dependency', 'BRC-221 requires a stable wallet-derived coin-selection secret');
  }

  classifyBasketNamespace(basket) {
    if (!consumer.brc123ClassifyNamespace) {
      throw new WalletError('missing-dependency', 'BRC-123 namespace classification requires current @bendbsv/core');
    }
    return unwrap(consumer.brc123ClassifyNamespace(basket), 'brc123ClassifyNamespace');
  }

  validateBasketSchemeId(schemeId) {
    if (!consumer.brc123ValidateSchemeId) {
      throw new WalletError('missing-dependency', 'BRC-123 scheme validation requires current @bendbsv/core');
    }
    return unwrap(consumer.brc123ValidateSchemeId(schemeId), 'brc123ValidateSchemeId');
  }

  checkBasketSchemeRegistration(opts) {
    if (!consumer.brc123CheckRegistration) {
      throw new WalletError('missing-dependency', 'BRC-123 registration check requires current @bendbsv/core');
    }
    return unwrap(consumer.brc123CheckRegistration(opts), 'brc123CheckRegistration');
  }

  routeBasketPermissionScheme(opts) {
    if (!consumer.brc123RouteBasket) {
      throw new WalletError('missing-dependency', 'BRC-123 basket routing requires current @bendbsv/core');
    }
    return unwrap(consumer.brc123RouteBasket(opts), 'brc123RouteBasket');
  }

  fitsFloat64Balance(value) {
    if (!consumer.brc112FitsFloat64Varint) {
      throw new WalletError('missing-dependency', 'BRC-112 numeric profile requires current @bendbsv/core');
    }
    return unwrap(consumer.brc112FitsFloat64Varint(value), 'brc112FitsFloat64Varint');
  }

  evaluateModuleBalance(opts) {
    if (!consumer.brc112EvaluateModuleBalance) {
      throw new WalletError('missing-dependency', 'BRC-112 module balance requires current @bendbsv/core');
    }
    return unwrap(consumer.brc112EvaluateModuleBalance(opts), 'brc112EvaluateModuleBalance');
  }

  parseTimeQueryLabels(opts) {
    if (!consumer.brc114ParseQueryWithModules) {
      throw new WalletError('missing-dependency', 'BRC-114/BRC-111 label parsing requires current @bendbsv/core');
    }
    return unwrap(consumer.brc114ParseQueryWithModules(opts), 'brc114ParseQueryWithModules');
  }

  encodeActionReferenceLabel(input, opts) {
    if (!consumer.brc153EncodeReference) {
      throw new WalletError('missing-dependency', 'BRC-153 reference codec requires current @bendbsv/core');
    }
    return unwrap(consumer.brc153EncodeReference(input, opts), 'brc153EncodeReference');
  }

  decodeActionReferenceLabel(label) {
    if (!consumer.brc153DecodeReferenceLabel) {
      throw new WalletError('missing-dependency', 'BRC-153 reference codec requires current @bendbsv/core');
    }
    return unwrap(consumer.brc153DecodeReferenceLabel(label), 'brc153DecodeReferenceLabel');
  }

  stampOutputIdTag(key) {
    if (!consumer.brc164StampIdTag) {
      throw new WalletError('missing-dependency', 'BRC-164 output id tag requires current @bendbsv/core');
    }
    return unwrap(consumer.brc164StampIdTag(key), 'brc164StampIdTag');
  }

  extractOutputIdKey(tag) {
    if (!consumer.brc164ExtractIdKey) {
      throw new WalletError('missing-dependency', 'BRC-164/165 key extraction requires current @bendbsv/core');
    }
    return unwrap(consumer.brc164ExtractIdKey(tag), 'brc164ExtractIdKey');
  }

  checkOutputIdUniqueness(tagLists) {
    if (!consumer.brc164CheckUniqueKeys) {
      throw new WalletError('missing-dependency', 'BRC-164 uniqueness check requires current @bendbsv/core');
    }
    return unwrap(consumer.brc164CheckUniqueKeys(tagLists), 'brc164CheckUniqueKeys');
  }

  parseVersionString(versionStr) {
    if (!consumer.brc205ParseVersion) {
      throw new WalletError('missing-dependency', 'BRC-205 version parsing requires current @bendbsv/core');
    }
    return unwrap(consumer.brc205ParseVersion(versionStr), 'brc205ParseVersion');
  }

  formatVersionString(base, attributes = []) {
    if (!consumer.brc205FormatVersion) {
      throw new WalletError('missing-dependency', 'BRC-205 version formatting requires current @bendbsv/core');
    }
    return unwrap(consumer.brc205FormatVersion(base, attributes), 'brc205FormatVersion');
  }

  validateAccountLabel(label) {
    if (!consumer.brc205ValidateAccountLabel) {
      throw new WalletError('missing-dependency', 'BRC-205 account-label validation requires current @bendbsv/core');
    }
    return unwrap(consumer.brc205ValidateAccountLabel(label), 'brc205ValidateAccountLabel');
  }

  isValidVersionExtensionKey(key) {
    if (!consumer.brc205IsValidExtensionKey) {
      throw new WalletError('missing-dependency', 'BRC-205 extension key validation requires current @bendbsv/core');
    }
    return unwrap(consumer.brc205IsValidExtensionKey(key), 'brc205IsValidExtensionKey');
  }

  encodeFeatureFlags(indices) {
    if (!consumer.brc212EncodeFlags) {
      throw new WalletError('missing-dependency', 'BRC-212 flag encoding requires current @bendbsv/core');
    }
    return unwrap(consumer.brc212EncodeFlags(indices), 'brc212EncodeFlags');
  }

  formatVersionWithFlagsWithin30(base, indices) {
    if (!consumer.brc212FormatWithin30) {
      throw new WalletError('missing-dependency', 'BRC-212 30-byte formatting requires current @bendbsv/core');
    }
    return unwrap(consumer.brc212FormatWithin30(base, indices), 'brc212FormatWithin30');
  }

  decodeFeatureFlags(value) {
    if (!consumer.brc212DecodeFlags) {
      throw new WalletError('missing-dependency', 'BRC-212 flag decoding requires current @bendbsv/core');
    }
    return unwrap(consumer.brc212DecodeFlags(value), 'brc212DecodeFlags');
  }

  hasAdvertisedFeature(versionStr, flagIndex) {
    if (!consumer.brc212HasFeature) {
      throw new WalletError('missing-dependency', 'BRC-212 feature discovery requires current @bendbsv/core');
    }
    return unwrap(consumer.brc212HasFeature(versionStr, flagIndex), 'brc212HasFeature');
  }

  validateNosendLabels(opts) {
    if (!consumer.brc177ValidateActionLabels) {
      throw new WalletError('missing-dependency', 'BRC-177 label validation requires current @bendbsv/core');
    }
    return unwrap(consumer.brc177ValidateActionLabels(opts), 'brc177ValidateActionLabels');
  }

  evaluateNosendNeverTrace(opts) {
    if (!consumer.brc177NeverTrace) {
      throw new WalletError('missing-dependency', 'BRC-177 never lifecycle requires current @bendbsv/core');
    }
    return unwrap(consumer.brc177NeverTrace(opts), 'brc177NeverTrace');
  }

  buildNosendNeverLifecycleMessage(opts) {
    if (!consumer.brc177NeverLifecycleMessage) {
      throw new WalletError('missing-dependency', 'BRC-177 lifecycle statement requires current @bendbsv/core');
    }
    return unwrap(consumer.brc177NeverLifecycleMessage(opts), 'brc177NeverLifecycleMessage');
  }

  evaluatePromptTrace(opts) {
    if (!consumer.brc219RunPromptTrace) {
      throw new WalletError('missing-dependency', 'BRC-219 prompt lifecycle requires current @bendbsv/core');
    }
    return unwrap(consumer.brc219RunPromptTrace(opts), 'brc219RunPromptTrace');
  }

  decidePromptAdmission(opts) {
    if (!consumer.brc219DecideAdmission) {
      throw new WalletError('missing-dependency', 'BRC-219 prompt admission requires current @bendbsv/core');
    }
    return unwrap(consumer.brc219DecideAdmission(opts), 'brc219DecideAdmission');
  }

  checkSubstratePermissionTimeout(permissionTimeoutMs) {
    if (!consumer.brc219CheckSubstrateTimeout) {
      throw new WalletError('missing-dependency', 'BRC-219 substrate check requires current @bendbsv/core');
    }
    return unwrap(consumer.brc219CheckSubstrateTimeout(permissionTimeoutMs), 'brc219CheckSubstrateTimeout');
  }

  getNetwork() {
    return { network: this.network === 'mainnet' ? 'mainnet' : 'testnet' };
  }

  getVersion({ flags = null, accountLabel = null, attributes = null, fitWithin30 = false } = {}) {
    if (flags === null && accountLabel === null && attributes === null) {
      return { version: this.version };
    }
    if (fitWithin30 && accountLabel === null && attributes === null) {
      return { version: this.formatVersionWithFlagsWithin30(this.version, flags ?? []).version };
    }
    const attrs = Array.isArray(attributes) ? [...attributes] : [];
    if (Array.isArray(flags) && flags.length > 0) {
      const encoded = this.encodeFeatureFlags(flags).value;
      if (encoded !== null) attrs.push(['brc212', encoded]);
    }
    if (typeof accountLabel === 'string') {
      const checked = this.validateAccountLabel(accountLabel);
      if (!checked.valid) {
        throw new WalletError('bad-argument', 'invalid BRC-205 account-label');
      }
      attrs.push(['account-label', accountLabel]);
    }
    return { version: this.formatVersionString(this.version, attrs).version };
  }
}
