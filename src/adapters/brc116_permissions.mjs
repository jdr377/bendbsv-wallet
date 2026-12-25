import * as walletCore from '@bendbsv/core/wallet';
import { WalletError } from '../runtime/wallet_runtime.mjs';

const BRC44_PAYMENT_PROTOCOL = '3241645161d8';

export const ADMIN_TOKEN_BASKETS = Object.freeze({
  protocol: 'admin protocol-permission',
  basket: 'admin basket-access',
  certificate: 'admin certificate-access',
  'certificate-legacy': 'admin certificate-access',
  spending: 'admin spending-authorization',
});

const CRYPTO_METHODS = new Set([
  'getPublicKey',
  'revealCounterpartyKeyLinkage',
  'revealSpecificKeyLinkage',
  'encrypt',
  'decrypt',
  'createHmac',
  'verifyHmac',
  'createSignature',
  'verifySignature',
]);

const BASKET_METHODS = new Set([
  'internalizeAction',
  'listOutputs',
  'relinquishOutput',
]);

const CERT_METHODS = new Set([
  'acquireCertificate',
  'listCertificates',
  'proveCertificate',
  'relinquishCertificate',
  'discoverByIdentityKey',
  'discoverByAttributes',
]);

const SPEND_METHODS = new Set([
  'createAction',
  'signAction',
  'abortAction',
  'listActions',
]);

const STATUS_METHODS = new Set([
  'isAuthenticated',
  'waitForAuthentication',
  'getHeight',
  'getHeaderForHeight',
  'getNetwork',
  'getVersion',
]);

function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function hexToBytes(hex) {
  if (hex instanceof Uint8Array) return hex.slice();
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new WalletError('bad-argument', 'invalid hex bytes in BRC-116 policy');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function normalizeOriginator(origin) {
  if (typeof origin !== 'string') return '';
  const trimmed = origin.trim();
  if (!trimmed) return '';
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      return new URL(trimmed).host.toLowerCase();
    } catch {
      return trimmed.toLowerCase();
    }
  }
  return trimmed.toLowerCase();
}

function readClock(clock) {
  let v;
  if (typeof clock === 'function') v = clock();
  else if (clock && typeof clock === 'object' && typeof clock.now === 'function') v = clock.now();
  else if (typeof clock === 'bigint' || typeof clock === 'number') v = clock;
  else v = Math.floor(Date.now() / 1000);
  const bi = typeof v === 'bigint' ? v : BigInt(Math.floor(Number(v)));
  if (bi < 0n || bi > 0xffffffffffffffffn) {
    throw new WalletError('bad-argument', 'BRC-116 clock must produce a 64-bit unsigned UNIX epoch second');
  }
  return bi;
}

function normalizeCounterparty(cp, fallback = 'self') {
  const val = cp === undefined || cp === null ? fallback : cp;
  if (val === 'self' || val === 'anyone') return val;
  if (val instanceof Uint8Array) return toHex(val);
  if (typeof val === 'string') return val.toLowerCase();
  if (val && typeof val === 'object') {
    if (val.kind === 'self' || val.kind === 'anyone') return val.kind;
    if (val.kind === 'key') return val.key instanceof Uint8Array ? toHex(val.key) : String(val.key).toLowerCase();
  }
  return fallback;
}

function normalizeVerifier(verifier) {
  if (verifier instanceof Uint8Array) return verifier.slice();
  if (typeof verifier === 'string' && /^(02|03)[0-9a-fA-F]{64}$/.test(verifier)) {
    return hexToBytes(verifier);
  }
  return new Uint8Array(0);
}

function normalizeScope(scope) {
  if (!scope || typeof scope !== 'object') {
    throw new WalletError('bad-argument', 'grant scope must be an object');
  }
  if (scope.kind === 'protocol') {
    const level = scope.protocolID ? scope.protocolID[0] : scope.level;
    const protocolName = scope.protocolID ? scope.protocolID[1] : scope.protocolName;
    if (!Number.isInteger(level) || level < 0 || level > 2 || typeof protocolName !== 'string' || !protocolName) {
      throw new WalletError('bad-argument', 'invalid DPACP protocol scope');
    }
    return {
      kind: 'protocol',
      protocolID: [level, protocolName],
      counterparty: normalizeCounterparty(scope.counterparty, 'anyone'),
    };
  }
  if (scope.kind === 'basket') {
    if (typeof scope.basket !== 'string' || !scope.basket) {
      throw new WalletError('bad-argument', 'invalid DBAP basket scope');
    }
    return { kind: 'basket', basket: scope.basket };
  }
  if (scope.kind === 'certificate' || scope.kind === 'certificate-legacy') {
    const certType = scope.certType ?? scope.type;
    if (typeof certType !== 'string' || !certType) {
      throw new WalletError('bad-argument', 'invalid DCAP certificate scope');
    }
    const verifier = normalizeVerifier(scope.verifier ?? scope.verifierPublicKey);
    const out = { kind: scope.kind, certType, verifier: toHex(verifier) };
    if (scope.kind === 'certificate') {
      out.fields = Array.isArray(scope.fields) ? scope.fields.map(String) : [];
    }
    return out;
  }
  if (scope.kind === 'spending') {
    const amt = BigInt(scope.authorizedSatoshis ?? scope.amount ?? 0n);
    if (amt < 0n || amt > 0xffffffffffffffffn) {
      throw new WalletError('bad-argument', 'invalid DSAP authorizedSatoshis');
    }
    return { kind: 'spending', authorizedSatoshis: amt };
  }
  throw new WalletError('bad-argument', `unknown BRC-116 grant scope kind: ${scope.kind}`);
}

function resolveBrc116MethodAndOp(req) {
  const rawMethod = req.method ?? req.action;
  let method = rawMethod;
  if (rawMethod === 'createPayment' || rawMethod === 'createReceiveAddress') method = 'createAction';
  else if (rawMethod === 'internalize') method = 'internalizeAction';
  else if (rawMethod === 'signMessage') method = 'createSignature';
  else if (rawMethod === 'encryptMessage') method = 'encrypt';

  if (req.op && typeof req.op === 'object' && typeof req.op.kind === 'string') {
    return { method, op: req.op };
  }

  if (STATUS_METHODS.has(method)) {
    return { method, op: { kind: 'status' } };
  }

  if (CRYPTO_METHODS.has(method)) {
    if (method === 'getPublicKey' && req.identityKey === true && !req.privileged) {
      return {
        method,
        op: { kind: 'crypto', protocolID: [0, 'identity key'], counterparty: 'self' },
      };
    }
    const protocolID = req.protocolID
      ?? (rawMethod === 'signMessage'
        ? [2, 'brc77 message signing']
        : rawMethod === 'encryptMessage'
          ? [2, 'brc78 message encryption']
          : method === 'revealCounterpartyKeyLinkage'
            ? [2, 'counterparty key linkage']
            : [2, 'identity key']);
    const defaultCp = method === 'createSignature' || rawMethod === 'signMessage' ? 'anyone' : 'self';
    const counterparty = normalizeCounterparty(req.counterparty, defaultCp);
    return {
      method,
      op: { kind: 'crypto', protocolID, counterparty },
    };
  }

  if (BASKET_METHODS.has(method)) {
    let basket = typeof req.basket === 'string' ? req.basket : 'default';
    if (method === 'listOutputs' && basket.startsWith('balance ')) {
      basket = basket.slice('balance '.length);
    }
    return {
      method,
      op: { kind: 'basket', basket },
    };
  }

  if (CERT_METHODS.has(method)) {
    const certType = req.certType
      ?? req.type
      ?? (Array.isArray(req.types) && req.types.length ? String(req.types[0]) : '')
      ?? '';
    const verifier = normalizeVerifier(
      req.verifier
      ?? req.certifier
      ?? (Array.isArray(req.certifiers) && req.certifiers.length ? req.certifiers[0] : null)
      ?? req.identityKey,
    );
    const fields = Array.isArray(req.fields)
      ? req.fields.map(String)
      : (req.attributes && typeof req.attributes === 'object' ? Object.keys(req.attributes) : []);
    return {
      method,
      op: { kind: 'certificate', certType, verifier, fields },
    };
  }

  if (SPEND_METHODS.has(method)) {
    const satoshis = req.satoshis !== undefined && req.satoshis !== null ? BigInt(req.satoshis) : 0n;
    return {
      method,
      op: { kind: 'spend', satoshis },
    };
  }

  throw new WalletError('bad-argument', `unsupported BRC-116 method/action: ${String(rawMethod)}`);
}

function isBrc44ReservedPaymentCrypto(op) {
  if (!op || op.kind !== 'crypto') return false;
  const name = op.protocolID ? op.protocolID[1] : op.protocolName;
  if (typeof name !== 'string') return false;
  const norm = name.trim().toLowerCase().replace(/\s+/g, ' ');
  return norm === BRC44_PAYMENT_PROTOCOL;
}

export function parseManifest(input) {
  return walletCore.brc116.parseManifest(input);
}

export function scanManifestDescriptions(rawManifest) {
  return walletCore.brc116.scanManifestDescriptions(rawManifest);
}

export function validateManifestUrl(originator, urlString) {
  return walletCore.brc116.validateManifestUrl(normalizeOriginator(originator), urlString);
}

/**
 * Pure-Bend OP 75 (BRC-116 / BRC-73 / BRC-43) live permission engine adapter.
 *
 * All permission decisions (DPACP, DBAP, DCAP, DSAP, expiry/renewal, PACT,
 * grouped manifests, admin* namespace enforcement, and spend-ledger tracking)
 * are delegated strictly to `@bendbsv/core` `walletCore.brc116`.
 */
export function createBrc116ApprovalPolicy({
  clock = () => BigInt(Math.floor(Date.now() / 1000)),
  grants: initialGrants = [],
  events: initialEvents = [],
  spendLedger: initialSpendLedger = [],
  registry: initialRegistry = [],
  whitelist: initialWhitelist = [],
  manifestRegistry = null,
  adminOrigins = [],
  groupedEnabled = true,
  pactEnabled = true,
  seekingDisabled = false,
  rejectSuspiciousManifests = true,
  defaultGrantTtl = 86400n,
  onPrompt = null,
  onPersist = null,
} = {}) {
  if (!walletCore.brc116?.evaluate) {
    throw new WalletError('missing-dependency', 'BRC-116 permission engine requires @bendbsv/core OP 75');
  }

  const adminSet = new Set(Array.from(adminOrigins, normalizeOriginator));
  const grants = [];
  const events = [];
  let spendLedger = [];
  const registry = Array.isArray(initialRegistry) ? initialRegistry.map((r) => ({ ...r })) : [];
  const whitelist = Array.isArray(initialWhitelist)
    ? initialWhitelist.map((w) => ({
      counterparty: normalizeCounterparty(w.counterparty, 'anyone'),
      protocolName: String(w.protocolName),
    }))
    : [];
  const manifests = new Map();
  let nextGrantSeq = 1;
  let nextEventSeq = 1;

  function addGrantInternal(raw) {
    const scope = normalizeScope(raw.scope);
    const originator = normalizeOriginator(raw.originator ?? raw.origin);
    if (!originator) throw new WalletError('bad-argument', 'grant requires originator');
    const createdAt = raw.createdAt !== undefined ? BigInt(raw.createdAt) : readClock(clock);
    let expiry;
    if (scope.kind === 'spending') {
      // BRC-116 DSAP spending tokens use expiry = 0 (monthly / window-resettable budget).
      expiry = raw.expiry !== undefined && raw.expiry !== null ? BigInt(raw.expiry) : 0n;
    } else {
      expiry = raw.expiry !== undefined && raw.expiry !== null
        ? BigInt(raw.expiry)
        : createdAt + BigInt(defaultGrantTtl);
    }
    const id = raw.id ?? `brc116-grant-${nextGrantSeq++}`;
    const record = {
      id,
      originator,
      expiry,
      revoked: raw.revoked === true,
      scope,
      tokenBasket: raw.tokenBasket ?? ADMIN_TOKEN_BASKETS[scope.kind],
      createdAt,
    };
    grants.push(record);
    return record;
  }

  function cloneGrant(g) {
    return {
      ...g,
      scope: {
        ...g.scope,
        ...(g.scope.protocolID ? { protocolID: [...g.scope.protocolID] } : {}),
        ...(g.scope.fields ? { fields: [...g.scope.fields] } : {}),
      },
    };
  }

  function resolveManifestEntry(originator) {
    const norm = normalizeOriginator(originator);
    if (manifests.has(norm)) return manifests.get(norm);
    let raw = null;
    if (typeof manifestRegistry === 'function') raw = manifestRegistry(norm);
    else if (manifestRegistry instanceof Map) raw = manifestRegistry.get(norm) ?? null;
    else if (manifestRegistry && typeof manifestRegistry === 'object') {
      raw = manifestRegistry[norm] ?? manifestRegistry[originator] ?? null;
    }
    if (!raw) return null;
    if (raw.manifest && Array.isArray(raw.warnings)) return raw;
    if (raw.groupProtocols || raw.groupBaskets || raw.groupCertificates || raw.counterpartyProtocols || raw.groupSpending !== undefined) {
      return { namespace: 'metanet', deprecatedNamespace: false, warnings: [], manifest: raw, suspicious: false };
    }
    const parsed = walletCore.brc116.parseManifest(raw);
    return { ...parsed, suspicious: parsed.warnings.length > 0 };
  }

  function registerManifest(originator, rawManifest, { url = null, strict = false } = {}) {
    const norm = normalizeOriginator(originator);
    if (!norm) throw new WalletError('bad-argument', 'registerManifest requires originator');
    if (url !== null && url !== undefined) {
      const check = walletCore.brc116.validateManifestUrl(norm, url);
      if (!check.ok) {
        throw new WalletError('invalid-format', `manifest URL rejected: ${check.reason}`);
      }
    }
    const parsed = walletCore.brc116.parseManifest(rawManifest);
    const rawObj = typeof rawManifest === 'string' ? JSON.parse(rawManifest) : rawManifest;
    const warnings = walletCore.brc116.scanManifestDescriptions(rawObj);
    const allWarnings = [...new Set([...(parsed.warnings ?? []), ...warnings])];
    const suspicious = allWarnings.length > 0;
    if (strict && suspicious) {
      throw new WalletError('permission-denied', `suspicious manifest descriptions: ${allWarnings.join('; ')}`);
    }
    const entry = {
      originator: norm,
      namespace: parsed.namespace,
      deprecatedNamespace: parsed.deprecatedNamespace,
      warnings: allWarnings,
      suspicious,
      manifest: suspicious && rejectSuspiciousManifests ? null : parsed.manifest,
      parsedManifest: parsed.manifest,
    };
    manifests.set(norm, entry);
    return entry;
  }

  for (const g of initialGrants) addGrantInternal(g);
  for (const e of initialEvents) events.push({ ...e });
  for (const s of initialSpendLedger) {
    spendLedger.push({ originator: normalizeOriginator(s.originator), satoshis: BigInt(s.satoshis) });
  }
  if (manifestRegistry && typeof manifestRegistry !== 'function') {
    const pairs = manifestRegistry instanceof Map
      ? Array.from(manifestRegistry.entries())
      : Object.entries(manifestRegistry);
    for (const [orig, raw] of pairs) {
      if (raw && (raw.metanet !== undefined || raw.babbage !== undefined || typeof raw === 'string')) {
        registerManifest(orig, raw);
      } else if (raw) {
        manifests.set(normalizeOriginator(orig), {
          originator: normalizeOriginator(orig),
          namespace: 'metanet',
          deprecatedNamespace: false,
          warnings: [],
          suspicious: false,
          manifest: raw,
          parsedManifest: raw,
        });
      }
    }
  }

  function exportState() {
    return {
      version: 1,
      grants: grants.map((g) => ({
        id: g.id,
        originator: g.originator,
        expiry: g.expiry.toString(),
        revoked: g.revoked,
        tokenBasket: g.tokenBasket,
        createdAt: g.createdAt.toString(),
        scope: g.scope.kind === 'spending'
          ? { kind: 'spending', authorizedSatoshis: g.scope.authorizedSatoshis.toString() }
          : cloneGrant(g).scope,
      })),
      spendLedger: spendLedger.map((s) => ({
        originator: s.originator,
        satoshis: s.satoshis.toString(),
      })),
      whitelist: whitelist.map((w) => ({ ...w })),
    };
  }

  function importState(snapshot) {
    if (!snapshot || typeof snapshot !== 'object') {
      throw new WalletError('bad-argument', 'invalid BRC-116 permission snapshot');
    }
    grants.length = 0;
    for (const g of snapshot.grants ?? []) addGrantInternal(g);
    spendLedger = (snapshot.spendLedger ?? []).map((s) => ({
      originator: normalizeOriginator(s.originator),
      satoshis: BigInt(s.satoshis),
    }));
    whitelist.length = 0;
    for (const w of snapshot.whitelist ?? []) {
      whitelist.push({
        counterparty: normalizeCounterparty(w.counterparty, 'anyone'),
        protocolName: String(w.protocolName),
      });
    }
  }

  async function persistIfNeeded() {
    if (typeof onPersist === 'function') {
      await onPersist(exportState());
    }
  }

  function buildEvalInput(request, extraEvents = []) {
    const originator = normalizeOriginator(request.originator ?? request.origin ?? '');
    const now = readClock(clock);
    const { method, op } = resolveBrc116MethodAndOp(request);
    const isAdmin = request.isAdmin === true || adminSet.has(originator);
    const manifestEntry = resolveManifestEntry(originator);
    const activeManifest = manifestEntry
      ? (manifestEntry.suspicious && rejectSuspiciousManifests ? null : manifestEntry.manifest)
      : null;

    const evalReq = {
      method,
      originator,
      now,
      privileged: request.privileged === true,
      isAdmin,
      seekingDisabled: request.seekingDisabled ?? seekingDisabled,
      groupedEnabled: request.groupedEnabled ?? groupedEnabled,
      pactEnabled: request.pactEnabled ?? pactEnabled,
      seekPermission: request.seekPermission,
      op,
      grants: grants.map((g) => ({
        originator: g.originator,
        expiry: g.expiry,
        revoked: g.revoked,
        scope: g.scope,
      })),
      events: [...events, ...extraEvents],
      registry,
      spentLedger: spendLedger,
      whitelist,
      manifest: activeManifest,
    };
    return { evalReq, originator, now, method, op, isAdmin, manifestEntry };
  }

  function evaluate(request) {
    const { evalReq, originator, now, method, op, isAdmin, manifestEntry } = buildEvalInput(request);
    if (!isAdmin && isBrc44ReservedPaymentCrypto(op)) {
      return {
        status: 'ok',
        decision: 'denied',
        route: 'none',
        reason: 'brc44-reserved-payment-protocol',
        missingProtocols: [],
        spentLedger: spendLedger.map((s) => ({ ...s })),
        originator,
        method,
        op,
        now,
        manifestWarnings: manifestEntry?.warnings ?? [],
      };
    }
    const res = walletCore.brc116.evaluate(evalReq);
    return {
      ...res,
      originator,
      method,
      op,
      now,
      manifestWarnings: manifestEntry?.warnings ?? [],
    };
  }

  async function authorize(request) {
    if (!request || typeof request !== 'object') return 'denied';
    let built;
    try {
      built = buildEvalInput(request);
    } catch {
      return 'denied';
    }
    const { evalReq, originator, now, method, op, isAdmin, manifestEntry } = built;

    // BRC-44 defense-in-depth: external crypto calls targeting the BRC-29 payment protocol fail closed.
    if (!isAdmin && isBrc44ReservedPaymentCrypto(op)) {
      return 'denied';
    }

    const res = walletCore.brc116.evaluate(evalReq);
    if (!res || res.status !== 'ok') return 'denied';

    if (res.decision === 'authorized') {
      if (op.kind === 'spend') {
        spendLedger = res.spentLedger.map((s) => ({ originator: s.originator, satoshis: BigInt(s.satoshis) }));
        await persistIfNeeded();
      }
      return 'authorized';
    }

    if (res.decision === 'denied' || res.decision === 'unknown-extension') {
      return 'denied';
    }

    // decision === 'prompt-required'
    if (request.seekPermission === false || evalReq.seekingDisabled) {
      return 'denied';
    }
    if (typeof onPrompt !== 'function') {
      return 'prompt-required';
    }

    const promptReply = await onPrompt({
      request,
      method,
      originator,
      op,
      decision: res.decision,
      route: res.route,
      reason: res.reason,
      missingProtocols: res.missingProtocols,
      manifestWarnings: manifestEntry?.warnings ?? [],
      ...(request.disclosureWarning ? { disclosureWarning: request.disclosureWarning } : {}),
      now,
    });

    if (promptReply === 'denied' || promptReply === false || promptReply == null) {
      return 'denied';
    }

    const tempEvents = [];
    let mutatedState = false;

    if (promptReply === 'authorized' || promptReply === true) {
      tempEvents.push({
        approved: true,
        method,
        originator,
        nonce: `once-${nextEventSeq++}`,
        op,
      });
    } else if (typeof promptReply === 'object') {
      if (promptReply.decision === 'denied') return 'denied';
      if (promptReply.renewGrantId) {
        renew(promptReply.renewGrantId, promptReply.expiry);
        mutatedState = true;
      }
      if (promptReply.grant) {
        addGrantInternal({ originator, ...promptReply.grant });
        mutatedState = true;
      }
      if (Array.isArray(promptReply.grants)) {
        for (const g of promptReply.grants) addGrantInternal({ originator, ...g });
        mutatedState = true;
      }
      if (Array.isArray(promptReply.whitelist)) {
        for (const w of promptReply.whitelist) {
          whitelist.push({
            counterparty: normalizeCounterparty(w.counterparty, 'anyone'),
            protocolName: String(w.protocolName),
          });
        }
        mutatedState = true;
      }
      if (promptReply.once || request.privileged === true || (!mutatedState && promptReply.decision === 'authorized')) {
        tempEvents.push({
          approved: true,
          method,
          originator,
          nonce: promptReply.nonce ?? `once-${nextEventSeq++}`,
          op,
        });
      }
    } else {
      return 'denied';
    }

    // Always re-evaluate through Bend OP 75 so Bend enforces the final decision & ledger update.
    const rebuilt = buildEvalInput(request, tempEvents);
    const reEval = walletCore.brc116.evaluate(rebuilt.evalReq);
    if (!reEval || reEval.status !== 'ok') return 'denied';

    if (reEval.decision === 'authorized') {
      if (op.kind === 'spend') {
        spendLedger = reEval.spentLedger.map((s) => ({ originator: s.originator, satoshis: BigInt(s.satoshis) }));
        mutatedState = true;
      }
      if (mutatedState) await persistIfNeeded();
      return 'authorized';
    }

    if (mutatedState) await persistIfNeeded();
    return reEval.decision === 'prompt-required' ? 'prompt-required' : 'denied';
  }

  function grant(grantSpec) {
    const rec = addGrantInternal(grantSpec);
    if (typeof onPersist === 'function') onPersist(exportState());
    return cloneGrant(rec);
  }

  function renew(grantId, newExpiry = null) {
    const rec = grants.find((g) => g.id === grantId);
    if (!rec) throw new WalletError('unknown-reference', `unknown BRC-116 grant: ${grantId}`);
    if (rec.revoked) {
      throw new WalletError('invalid-transition', `cannot renew revoked BRC-116 grant: ${grantId}`);
    }
    const now = readClock(clock);
    if (rec.scope.kind === 'spending') {
      rec.expiry = newExpiry !== null && newExpiry !== undefined ? BigInt(newExpiry) : 0n;
    } else {
      rec.expiry = newExpiry !== null && newExpiry !== undefined
        ? BigInt(newExpiry)
        : now + BigInt(defaultGrantTtl);
    }
    if (typeof onPersist === 'function') onPersist(exportState());
    return cloneGrant(rec);
  }

  function revoke(grantId) {
    const rec = grants.find((g) => g.id === grantId);
    if (!rec) throw new WalletError('unknown-reference', `unknown BRC-116 grant: ${grantId}`);
    rec.revoked = true;
    if (typeof onPersist === 'function') onPersist(exportState());
    return cloneGrant(rec);
  }

  function listGrants({ originator = null, includeRevoked = true } = {}) {
    const norm = originator ? normalizeOriginator(originator) : null;
    return grants
      .filter((g) => (!norm || g.originator === norm) && (includeRevoked || !g.revoked))
      .map(cloneGrant);
  }

  function getSpentLedger(originator = null) {
    const norm = originator ? normalizeOriginator(originator) : null;
    return spendLedger
      .filter((s) => !norm || s.originator === norm)
      .map((s) => ({ originator: s.originator, satoshis: s.satoshis }));
  }

  function getTotalSpent(originator) {
    const norm = normalizeOriginator(originator);
    let sum = 0n;
    for (const s of spendLedger) {
      if (s.originator === norm) sum += s.satoshis;
    }
    return sum;
  }

  function resetSpendLedger(originator = null) {
    if (!originator) {
      spendLedger = [];
    } else {
      const norm = normalizeOriginator(originator);
      spendLedger = spendLedger.filter((s) => s.originator !== norm);
    }
    if (typeof onPersist === 'function') onPersist(exportState());
  }

  return {
    isBrc116: true,
    now: () => readClock(clock),
    evaluate,
    authorize,
    grant,
    renew,
    revoke,
    listGrants,
    getSpentLedger,
    getTotalSpent,
    resetSpendLedger,
    registerManifest,
    parseManifest,
    scanManifestDescriptions,
    validateManifestUrl,
    exportState,
    importState,
  };
}
