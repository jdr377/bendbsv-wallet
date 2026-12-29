import {
  brc179LoadAndVerify,
  brc179Decide,
  brc179ApplyOverlay,
} from '@bendbsv/core/consumer';

export const BRC179_SCHEMA = 'bsv-capability-manifest/v1';

export const BRC100_ALL_METHODS = Object.freeze([
  'createAction',
  'signAction',
  'abortAction',
  'listActions',
  'internalizeAction',
  'listOutputs',
  'relinquishOutput',
  'getPublicKey',
  'revealCounterpartyKeyLinkage',
  'revealSpecificKeyLinkage',
  'encrypt',
  'decrypt',
  'createHmac',
  'verifyHmac',
  'createSignature',
  'verifySignature',
  'acquireCertificate',
  'listCertificates',
  'proveCertificate',
  'relinquishCertificate',
  'discoverByIdentityKey',
  'discoverByAttributes',
  'isAuthenticated',
  'waitForAuthentication',
  'getHeight',
  'getHeaderForHeight',
  'getNetwork',
  'getVersion',
]);

export class CapabilityDeniedError extends Error {
  constructor(message, { decision, capabilityId, fingerprint } = {}) {
    super(message);
    this.name = 'CapabilityDeniedError';
    this.code = 'ERR_CAPABILITY_DENIED';
    this.decision = decision ?? 'DENY_UNKNOWN';
    this.capabilityId = capabilityId ?? '';
    this.fingerprint = fingerprint ?? '';
  }
}

function normalizeCapabilities(manifest) {
  if (!manifest || typeof manifest !== 'object' || !Array.isArray(manifest.capabilities)) {
    throw new Error('BRC-179 manifest must contain a capabilities array');
  }
  return manifest.capabilities.map((c) => ({
    id: String(c.id),
    product: String(c.product),
    surface: String(c.surface),
    method: String(c.method),
    tier: c.tier,
    allow: c.allow === undefined ? null : c.allow,
  }));
}

/**
 * Create a Bend-backed BRC-179 capability manifest enforcer.
 * Fail-closed: load verifies schema == bsv-capability-manifest/v1, self-declared
 * storedFingerprint and optional build-time pinnedFingerprint, and rejects
 * undeclared or duplicate overlay IDs.
 */
export function createCapabilityEnforcer({
  manifest,
  pinnedFingerprint = null,
  overlay = null,
} = {}) {
  const schema = String(manifest?.schema ?? manifest?.schema_version ?? BRC179_SCHEMA);
  const storedFingerprint = manifest?.fingerprint ?? null;
  let caps = normalizeCapabilities(manifest);

  const loaded = brc179LoadAndVerify({
    schema,
    capabilities: caps,
    storedFingerprint,
    pinnedFingerprint,
  });
  if (loaded.status !== 'ok') {
    throw new Error(`BRC-179 manifest verification failed: ${loaded.status}`);
  }

  let currentFingerprint = loaded.fingerprint;
  let currentPreimage = loaded.preimage;

  function applyOverlayList(overlays) {
    const normalized = overlays.map((o) => ({
      id: String(o.id),
      allow: o.allow === undefined ? null : o.allow,
    }));
    const res = brc179ApplyOverlay({
      schema,
      capabilities: caps,
      overlay: normalized,
    });
    if (res.status !== 'ok') {
      throw new Error(`BRC-179 overlay application refused: ${res.status}`);
    }
    const ovMap = new Map(normalized.map((o) => [o.id, o.allow]));
    caps = caps.map((c) => (ovMap.has(c.id) ? { ...c, allow: ovMap.get(c.id) } : c));
    currentFingerprint = res.fingerprint;
    currentPreimage = res.preimage;
    return { fingerprint: currentFingerprint, canonicalPreimage: currentPreimage };
  }

  if (Array.isArray(overlay) && overlay.length > 0) {
    applyOverlayList(overlay);
  }

  function decide(capabilityId) {
    const id = String(capabilityId);
    const res = brc179Decide({
      schema,
      capabilities: caps,
      capabilityId: id,
    });
    if (res.status !== 'ok') {
      return {
        decision: 'DENY_UNKNOWN',
        allowed: false,
        capabilityId: id,
        fingerprint: currentFingerprint,
      };
    }
    return {
      decision: res.decision,
      allowed: res.allowed,
      capabilityId: id,
      fingerprint: res.fingerprint,
    };
  }

  function assertAllowed(capabilityId) {
    const d = decide(capabilityId);
    if (!d.allowed) {
      throw new CapabilityDeniedError(
        `BRC-179 denied capability "${d.capabilityId}": ${d.decision}`,
        d,
      );
    }
    return d;
  }

  return Object.freeze({
    get schema() { return schema; },
    get fingerprint() { return currentFingerprint; },
    get canonicalPreimage() { return currentPreimage; },
    decide,
    assertAllowed,
    applyOverlay: applyOverlayList,
  });
}

/**
 * Wrap any BRC-100 wallet surface so every method invocation is gated by the
 * BRC-179 capability manifest BEFORE reaching BRC-100/103/181.
 */
export function wrapWalletWithCapabilityManifest(wallet, enforcer, {
  product = 'wallet',
  surface = 'brc100',
  resolveCapabilityId = null,
} = {}) {
  if (!wallet || typeof wallet !== 'object') {
    throw new Error('wallet object is required');
  }
  if (!enforcer || typeof enforcer.assertAllowed !== 'function') {
    throw new Error('BRC-179 enforcer is required');
  }
  const mapId = typeof resolveCapabilityId === 'function'
    ? resolveCapabilityId
    : (method) => `${product}.${surface}.${method}`;

  const wrapped = {};
  for (const method of BRC100_ALL_METHODS) {
    wrapped[method] = async (...args) => {
      const capId = mapId(method, args);
      enforcer.assertAllowed(capId);
      if (typeof wallet[method] !== 'function') {
        throw new CapabilityDeniedError(
          `Underlying wallet does not implement allowed method "${method}"`,
          { decision: 'DENY_UNKNOWN', capabilityId: capId, fingerprint: enforcer.fingerprint },
        );
      }
      return wallet[method](...args);
    };
  }
  return Object.freeze(wrapped);
}
