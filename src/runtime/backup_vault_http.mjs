/**
 * BRC-154 Pluggable Backup Services for BRC-140 Share Vaults:
 *   - Wallet HTTP client (`createBackupVaultClient`)
 *   - Reference loopback HTTP server (`createBackupVaultServer`) for offline testing
 *
 * Enforces:
 *   - Empty service list is valid; ordinary BRC-100 operation never requires a backup service.
 *   - Wallet deposits AT MOST ONE share per normalized service origin (never root key, mnemonic,
 *     or >= threshold shares to one operator).
 *   - Local-only reconstruction via BRC-140/157 (`reconstructBackupShares` / `recoverWalletFromShares`).
 *   - Unknown JSON fields ignored across `/info`, `/auth/start`, `/auth/complete`, `/share/*`.
 *   - Bearer token strictly bound server-side to provider-local account (caller account selectors ignored/rejected).
 *   - Lifecycle enforcement: `active` (enroll+retrieve), `sunset` (403 enroll/rotate; retrieve until `retireAt`),
 *     `retired` or past `retireAt` (retrieve refused).
 */
import crypto from 'node:crypto';
import { WalletError } from './wallet_runtime.mjs';
import { reconstructBackupShares, recoverWalletFromShares } from './root_keys.mjs';

const BASE58_RE = /^[1-9A-HJ-NP-Za-km-z]+$/;
const HEX8_RE = /^[0-9a-f]{8}$/;
const RFC3339_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const ROOT_DERIVED_AUTH_RE = /^(?:brc140|root)[.-](?:sig|key|signature)$/i;

/**
 * Validate BRC-140 backup share string format (`<x>.<y>.<threshold>.<integrity>`).
 * When a Bend validator callback is provided (`validateShare`), it is consulted authoritatively.
 */
export function isValidBrc140ShareFormat(share, validateShare = null) {
  if (typeof share !== 'string' || share.length === 0 || share.length > 256) return false;
  const parts = share.split('.');
  if (parts.length !== 4) return false;
  const [x, y, th, tag] = parts;
  if (!BASE58_RE.test(x) || !BASE58_RE.test(y)) return false;
  if (!/^[1-9][0-9]{0,2}$/.test(th)) return false;
  const n = Number(th);
  if (!Number.isInteger(n) || n < 2 || n > 256) return false;
  if (!HEX8_RE.test(tag)) return false;
  if (typeof validateShare === 'function') {
    return Boolean(validateShare(share));
  }
  return true;
}

export function normalizeOrigin(baseUrl) {
  if (typeof baseUrl !== 'string' || !baseUrl) {
    throw new WalletError('bad-argument', 'backup service baseUrl must be a non-empty URL string');
  }
  let u;
  try {
    u = new URL(baseUrl);
  } catch {
    throw new WalletError('bad-argument', `invalid backup service URL: ${baseUrl}`);
  }
  const isLoopback = u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLoopback)) {
    throw new WalletError('invalid-format', 'BRC-154 requires HTTPS origin (loopback HTTP allowed for development)');
  }
  return u.origin;
}

export function validateBackupInfo(info, { supportedMethods = null } = {}) {
  if (!info || typeof info !== 'object') {
    throw new WalletError('invalid-format', 'BRC-154 /info must be a JSON object');
  }
  if (typeof info.name !== 'string' || info.name.length === 0) {
    throw new WalletError('invalid-format', 'BRC-154 /info.name MUST be a non-empty string');
  }
  if (!Array.isArray(info.authMethods) || info.authMethods.length === 0
      || !info.authMethods.every((m) => typeof m === 'string' && m.length > 0)) {
    throw new WalletError('invalid-format', 'BRC-154 /info.authMethods MUST be a non-empty array of strings');
  }
  const lc = info.lifecycle;
  if (!lc || typeof lc !== 'object' || !['active', 'sunset', 'retired'].includes(lc.status)) {
    throw new WalletError('invalid-format', 'BRC-154 /info.lifecycle.status MUST be active, sunset, or retired');
  }
  if (lc.sunsetAt != null && (typeof lc.sunsetAt !== 'string' || !RFC3339_UTC_RE.test(lc.sunsetAt))) {
    throw new WalletError('invalid-format', 'BRC-154 /info.lifecycle.sunsetAt must be RFC 3339 UTC');
  }
  if (lc.retireAt != null && (typeof lc.retireAt !== 'string' || !RFC3339_UTC_RE.test(lc.retireAt))) {
    throw new WalletError('invalid-format', 'BRC-154 /info.lifecycle.retireAt must be RFC 3339 UTC');
  }
  // Filter to implemented methods (BRC-154 MUST ignore unimplemented methods) and
  // reject a service whose sole usable recovery auth is root-key-derived (circular dependency).
  const usable = supportedMethods
    ? info.authMethods.filter((m) => supportedMethods.includes(m) && !ROOT_DERIVED_AUTH_RE.test(m))
    : info.authMethods.filter((m) => !ROOT_DERIVED_AUTH_RE.test(m));
  return {
    name: info.name,
    version: typeof info.version === 'string' ? info.version : null,
    role: typeof info.role === 'string' ? info.role : null,
    authMethods: [...info.authMethods],
    usableAuthMethods: usable,
    lifecycle: {
      status: lc.status,
      sunsetAt: lc.sunsetAt ?? null,
      retireAt: lc.retireAt ?? null,
      message: typeof lc.message === 'string' ? lc.message : null,
      successorUrl: typeof lc.successorUrl === 'string' ? lc.successorUrl : null,
    },
  };
}

export function isLifecyclePastRetire(lifecycle, nowMs = Date.now()) {
  if (!lifecycle || lifecycle.status === 'retired') return true;
  if (lifecycle.retireAt) {
    const t = Date.parse(lifecycle.retireAt);
    if (Number.isFinite(t) && nowMs >= t) return true;
  }
  return false;
}

/**
 * Wallet-side BRC-154 backup vault client.
 */
export function createBackupVaultClient({
  baseUrls = [],
  supportedMethods = ['outOfBand', 'email-otp', 'challenge', 'com.example.connect'],
  fetchImpl = globalThis.fetch,
  clock = () => Date.now(),
  validateShare = null,
} = {}) {
  if (!Array.isArray(baseUrls)) {
    throw new WalletError('bad-argument', 'baseUrls must be an array (empty list is valid)');
  }
  const origins = baseUrls.map((u) => normalizeOrigin(u));
  // Enforce distinct origins at configuration time so one operator cannot receive >= 2 shares
  if (new Set(origins).size !== origins.length) {
    throw new WalletError('invalid-format', 'BRC-154 backup service URLs must have distinct origins');
  }

  async function postJson(url, body, token = null) {
    const headers = { 'content-type': 'application/json' };
    if (token) headers.authorization = `Bearer ${token}`;
    const res = await fetchImpl(url, { method: 'POST', headers, body: JSON.stringify(body) });
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : {}; } catch { json = null; }
    return { status: res.status, ok: res.ok, json };
  }

  async function getInfo(origin) {
    const norm = normalizeOrigin(origin);
    const res = await fetchImpl(`${norm}/info`, { method: 'GET' });
    if (!res.ok) throw new WalletError('runtime-failed', `GET /info failed (${res.status})`);
    const raw = await res.json();
    return validateBackupInfo(raw, { supportedMethods });
  }

  async function authenticateSession(origin, info, completeAuth) {
    const method = info.usableAuthMethods[0];
    if (!method) {
      throw new WalletError('unsupported', `no non-circular supported authMethod on ${origin}`);
    }
    const start = await postJson(`${origin}/auth/start`, { method, params: {} });
    if (!start.ok || !start.json?.requestId || !start.json?.action?.type) {
      throw new WalletError('auth-failed', `POST /auth/start failed on ${origin} (${start.status})`);
    }
    const actionType = start.json.action.type;
    if (!['redirect', 'challenge', 'outOfBand'].includes(actionType)) {
      throw new WalletError('invalid-format', `unknown BRC-154 action.type '${actionType}'`);
    }
    const response = await completeAuth({
      origin,
      method,
      requestId: start.json.requestId,
      expiresInSec: start.json.expiresInSec,
      action: start.json.action,
    });
    const comp = await postJson(`${origin}/auth/complete`, {
      requestId: start.json.requestId,
      response: response ?? {},
    });
    if (!comp.ok || typeof comp.json?.token !== 'string' || comp.json.token.length === 0) {
      throw new WalletError('auth-failed', `POST /auth/complete failed on ${origin} (${comp.status})`);
    }
    return { token: comp.json.token, expiresInSec: comp.json.expiresInSec ?? 0 };
  }

  return {
    get configuredOrigins() { return [...origins]; },

    getInfo,

    /**
     * Deposit distinct BRC-140 shares across distinct active backup services
     * (strictly AT MOST ONE share per origin; NEVER sends root key or mnemonic).
     */
    async enrollShares({ shares, services = origins, completeAuth }) {
      if (!Array.isArray(shares) || shares.length === 0) {
        throw new WalletError('bad-argument', 'shares must be a non-empty array');
      }
      const targets = services.map((u) => normalizeOrigin(u));
      if (new Set(targets).size !== targets.length) {
        throw new WalletError('permission-denied', 'BRC-154 forbids depositing multiple shares to the same origin');
      }
      if (shares.length > targets.length) {
        throw new WalletError('permission-denied', 'BRC-154 requires at least one distinct service origin per deposited share');
      }
      for (const s of shares) {
        if (!isValidBrc140ShareFormat(s, validateShare)) {
          throw new WalletError('invalid-format', 'refusing to deposit non-BRC-140 payload (never send root key or mnemonic)');
        }
      }
      const receipts = [];
      for (let i = 0; i < shares.length; i++) {
        const origin = targets[i];
        const info = await getInfo(origin);
        if (info.lifecycle.status !== 'active') {
          throw new WalletError('permission-denied', `backup service ${origin} lifecycle=${info.lifecycle.status} forbids new enrolls`);
        }
        const { token } = await authenticateSession(origin, info, completeAuth);
        const res = await postJson(`${origin}/share/enroll`, { share: shares[i] }, token);
        if (!res.ok || !res.json?.ok || typeof res.json?.enrolledAt !== 'string') {
          throw new WalletError('runtime-failed', `POST /share/enroll failed on ${origin} (${res.status})`);
        }
        receipts.push({ origin, enrolledAt: res.json.enrolledAt, token });
      }
      return receipts;
    },

    async rotateShare({ origin, share, completeAuth }) {
      const norm = normalizeOrigin(origin);
      if (!isValidBrc140ShareFormat(share, validateShare)) {
        throw new WalletError('invalid-format', 'invalid BRC-140 share for rotate');
      }
      const info = await getInfo(norm);
      if (info.lifecycle.status !== 'active') {
        throw new WalletError('permission-denied', `backup service ${norm} lifecycle=${info.lifecycle.status} forbids rotate`);
      }
      const { token } = await authenticateSession(norm, info, completeAuth);
      const res = await postJson(`${norm}/share/rotate`, { share }, token);
      if (!res.ok || !res.json?.ok) {
        throw new WalletError('runtime-failed', `POST /share/rotate failed on ${norm} (${res.status})`);
      }
      return { origin: norm, enrolledAt: res.json.enrolledAt };
    },

    async deleteShare({ origin, completeAuth }) {
      const norm = normalizeOrigin(origin);
      const info = await getInfo(norm);
      const { token } = await authenticateSession(norm, info, completeAuth);
      const res = await postJson(`${norm}/share/delete`, {}, token);
      if (!res.ok || !res.json?.ok) {
        throw new WalletError('runtime-failed', `POST /share/delete failed on ${norm} (${res.status})`);
      }
      return { origin: norm, ok: true };
    },

    async retrieveShares({ services = origins, completeAuth }) {
      const targets = services.map((u) => normalizeOrigin(u));
      const collected = [];
      const skipped = [];
      for (const origin of targets) {
        try {
          const info = await getInfo(origin);
          if (isLifecyclePastRetire(info.lifecycle, clock())) {
            skipped.push({ origin, reason: 'retired' });
            continue;
          }
          const { token } = await authenticateSession(origin, info, completeAuth);
          const res = await postJson(`${origin}/share/retrieve`, {}, token);
          if (!res.ok || typeof res.json?.share !== 'string') {
            skipped.push({ origin, reason: `http-${res.status}` });
            continue;
          }
          if (!isValidBrc140ShareFormat(res.json.share, validateShare)) {
            skipped.push({ origin, reason: 'invalid-share-format' });
            continue;
          }
          collected.push({ origin, share: res.json.share, enrolledAt: res.json.enrolledAt });
        } catch (err) {
          skipped.push({ origin, reason: err?.message ?? 'error' });
        }
      }
      return { collected, skipped };
    },

    async recoverKey({ services = origins, completeAuth }) {
      const { collected, skipped } = await this.retrieveShares({ services, completeAuth });
      const shares = collected.map((c) => c.share);
      const recovered = reconstructBackupShares(shares);
      return { ...recovered, collected, skipped };
    },

    async recoverWallet({
      services = origins, completeAuth, entropyLength = null, passphrase = '', profileIndex = 0,
    }) {
      const { collected, skipped } = await this.retrieveShares({ services, completeAuth });
      const shares = collected.map((c) => c.share);
      const wallet = recoverWalletFromShares({ shares, entropyLength, passphrase, profileIndex });
      return { ...wallet, collected, skipped };
    },
  };
}

/**
 * Reference BRC-154 HTTP operator handler for offline loopback testing.
 */
export function createBackupVaultHandler({
  name = 'Reference BRC-154 Vault',
  version = '0.1.0',
  authMethods = ['outOfBand', 'challenge'],
  lifecycle = { status: 'active', sunsetAt: null, retireAt: null, message: null, successorUrl: null },
  clock = () => Date.now(),
  validateShare = null,
  extraInfoFields = {},
} = {}) {
  let currentLifecycle = { ...lifecycle };
  const pendingAuth = new Map(); // requestId -> { method, challenge, expiresAt }
  const sessions = new Map();    // token -> { accountId, expiresAt }
  const sharesByAccount = new Map(); // accountId -> { share, enrolledAt }

  function sendJson(res, status, obj) {
    const body = JSON.stringify(obj);
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
    res.end(body);
  }

  async function readJson(req) {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString('utf8');
    return raw ? JSON.parse(raw) : {};
  }

  function requireBearer(req) {
    const auth = req.headers.authorization || '';
    if (!auth.startsWith('Bearer ')) return null;
    const token = auth.slice(7).trim();
    const sess = sessions.get(token);
    if (!sess || clock() >= sess.expiresAt) return null;
    return sess;
  }

  async function handler(req, res) {
    try {
      const url = new URL(req.url, 'http://127.0.0.1');
      if (req.method === 'GET' && url.pathname === '/info') {
        return sendJson(res, 200, {
          name,
          version,
          role: 'backup-service',
          authMethods,
          lifecycle: currentLifecycle,
          ...extraInfoFields,
        });
      }
      if (req.method !== 'POST') {
        return sendJson(res, 405, { error: 'method-not-allowed' });
      }
      let body;
      try {
        body = await readJson(req);
      } catch {
        return sendJson(res, 400, { error: 'invalid-json' });
      }

      if (url.pathname === '/auth/start') {
        if (!authMethods.includes(body.method)) {
          return sendJson(res, 400, { error: 'unsupported-auth-method' });
        }
        const requestId = crypto.randomBytes(16).toString('hex');
        const challenge = crypto.randomBytes(16).toString('hex');
        pendingAuth.set(requestId, { method: body.method, challenge, expiresAt: clock() + 600_000 });
        const action = body.method === 'challenge'
          ? { type: 'challenge', challenge, unknownExtField: 'ignored' }
          : { type: 'outOfBand', prompt: 'Enter OTP', unknownExtField: 'ignored' };
        return sendJson(res, 200, { requestId, expiresInSec: 600, action });
      }

      if (url.pathname === '/auth/complete') {
        const pending = pendingAuth.get(body.requestId);
        if (!pending || clock() >= pending.expiresAt) {
          return sendJson(res, 401, { error: 'invalid-or-expired-request' });
        }
        const accountId = body.response?.accountId;
        const proof = body.response?.proof;
        if (typeof accountId !== 'string' || accountId.length === 0 || proof !== pending.challenge) {
          return sendJson(res, 401, { error: 'auth-verification-failed' });
        }
        pendingAuth.delete(body.requestId);
        const token = crypto.randomBytes(24).toString('hex');
        sessions.set(token, { accountId, expiresAt: clock() + 1_800_000 });
        return sendJson(res, 200, { token, expiresInSec: 1800 });
      }

      // All /share/* endpoints require valid bearer session bound strictly to accountId
      const sess = requireBearer(req);
      if (!sess) return sendJson(res, 401, { error: 'unauthorized' });

      // BRC-154 §Account binding: MUST NOT accept caller-supplied account selectors
      if ('accountId' in body || 'email' in body || 'handle' in body || 'publicKey' in body || 'accountHash' in body) {
        return sendJson(res, 400, { error: 'caller-account-selector-forbidden' });
      }

      if (url.pathname === '/share/enroll' || url.pathname === '/share/rotate') {
        if (currentLifecycle.status !== 'active') {
          return sendJson(res, 403, { error: `lifecycle-${currentLifecycle.status}-forbids-enroll` });
        }
        if (!isValidBrc140ShareFormat(body.share, validateShare)) {
          return sendJson(res, 400, { error: 'invalid-brc140-share' });
        }
        const enrolledAt = new Date(clock()).toISOString();
        sharesByAccount.set(sess.accountId, { share: body.share, enrolledAt });
        return sendJson(res, 200, { ok: true, enrolledAt });
      }

      if (url.pathname === '/share/retrieve') {
        if (isLifecyclePastRetire(currentLifecycle, clock())) {
          return sendJson(res, 403, { error: 'service-retired' });
        }
        const entry = sharesByAccount.get(sess.accountId);
        if (!entry) return sendJson(res, 404, { error: 'no-share-stored' });
        return sendJson(res, 200, { share: entry.share, enrolledAt: entry.enrolledAt });
      }

      if (url.pathname === '/share/delete') {
        sharesByAccount.delete(sess.accountId);
        return sendJson(res, 200, { ok: true });
      }

      return sendJson(res, 404, { error: 'not-found' });
    } catch {
      return sendJson(res, 500, { error: 'internal-error' });
    }
  }

  return {
    handler,
    setLifecycle(next) { currentLifecycle = { ...next }; },
    getStoredCount() { return sharesByAccount.size; },
    getStoredFor(accountId) { return sharesByAccount.get(accountId) ?? null; },
  };
}
