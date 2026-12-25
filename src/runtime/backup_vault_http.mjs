/**
 * BRC-154 Pluggable Backup Services for BRC-140 Share Vaults:
 *   - Wallet HTTP client (`createBackupVaultClient`)
 *   - Reference loopback HTTP server (`createBackupVaultHandler`) for offline testing
 *
 * Pure protocol decisions (`/info` shape + circular-auth rejection, lifecycle enroll/retrieve
 * gating with `retireAt`, BRC-140 share decoding, and distinct-origin deposit planning) are
 * delegated authoritatively to Bend (`@bendbsv/core/consumer` OP_VAULT154 = 78).
 *
 * Host obligations retained here: HTTP transport, origin normalization, bearer session binding,
 * clock supply, and local BRC-140/157 reconstruction (`reconstructBackupShares` / `recoverWalletFromShares`).
 */
import crypto from 'node:crypto';
import * as consumer from '@bendbsv/core/consumer';
import { WalletError } from './wallet_runtime.mjs';
import { reconstructBackupShares, recoverWalletFromShares } from './root_keys.mjs';

const RFC3339_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const ROOT_DERIVED_AUTH_RE = /^(?:brc140|root)[.-](?:sig|key|signature)$/i;

/**
 * Validate a BRC-140 backup share string authoritatively through Bend (`vault154CheckEnroll`).
 * When a custom `validateShare` callback is also supplied, both must accept.
 */
export function isValidBrc140ShareFormat(share, validateShare = null, { bend = consumer } = {}) {
  if (typeof share !== 'string' || share.length === 0 || share.length > 256) return false;
  const r = bend.vault154CheckEnroll('active', share);
  if (r.status !== 'ok') return false;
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

export function validateBackupInfo(info, { supportedMethods = null, bend = consumer } = {}) {
  if (!info || typeof info !== 'object') {
    throw new WalletError('invalid-format', 'BRC-154 /info must be a JSON object');
  }
  if (typeof info.name !== 'string' || !Array.isArray(info.authMethods)) {
    throw new WalletError('invalid-format', 'BRC-154 /info requires name and authMethods');
  }
  const bendInfo = bend.vault154CheckInfo(info.name, info.authMethods);
  if (bendInfo.status !== 'ok' && bendInfo.status !== 'permission-denied') {
    throw new WalletError('invalid-format', `BRC-154 /info rejected by Bend (${bendInfo.status})`);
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
  // If Bend refused as circular-only auth (permission-denied), usableAuthMethods is empty.
  const usable = bendInfo.status === 'permission-denied'
    ? []
    : (supportedMethods
      ? info.authMethods.filter((m) => supportedMethods.includes(m) && !ROOT_DERIVED_AUTH_RE.test(m))
      : info.authMethods.filter((m) => !ROOT_DERIVED_AUTH_RE.test(m)));
  return {
    name: info.name,
    version: typeof info.version === 'string' ? info.version : null,
    role: typeof info.role === 'string' ? info.role : null,
    authMethods: [...info.authMethods],
    usableAuthMethods: usable,
    circularAuthOnly: bendInfo.status === 'permission-denied',
    lifecycle: {
      status: lc.status,
      sunsetAt: lc.sunsetAt ?? null,
      retireAt: lc.retireAt ?? null,
      message: typeof lc.message === 'string' ? lc.message : null,
      successorUrl: typeof lc.successorUrl === 'string' ? lc.successorUrl : null,
    },
  };
}

export function isLifecyclePastRetire(lifecycle, nowMs = Date.now(), { bend = consumer } = {}) {
  if (!lifecycle || !['active', 'sunset', 'retired'].includes(lifecycle.status)) return true;
  let retireAtEpoch = null;
  if (lifecycle.retireAt) {
    const t = Date.parse(lifecycle.retireAt);
    if (Number.isFinite(t) && t >= 0) retireAtEpoch = BigInt(Math.trunc(t));
  }
  const nowEpoch = BigInt(Math.max(0, Math.trunc(nowMs)));
  const r = bend.vault154CheckRetrieve(lifecycle.status, { retireAtEpoch, nowEpoch });
  return r.status !== 'ok';
}

/**
 * Wallet-side BRC-154 backup vault client backed by Bend OP_VAULT154.
 */
export function createBackupVaultClient({
  baseUrls = [],
  supportedMethods = ['outOfBand', 'email-otp', 'challenge', 'com.example.connect'],
  fetchImpl = globalThis.fetch,
  clock = () => Date.now(),
  validateShare = null,
  bend = consumer,
} = {}) {
  if (!Array.isArray(baseUrls)) {
    throw new WalletError('bad-argument', 'baseUrls must be an array (empty list is valid)');
  }
  const origins = baseUrls.map((u) => normalizeOrigin(u));
  // Authoritative Bend deposit-plan check on configured origins (empty list is valid per R002).
  const initPlan = bend.vault154CheckDepositPlan(origins, []);
  if (initPlan.status !== 'ok') {
    throw new WalletError('invalid-format', `BRC-154 configured origins rejected by Bend (${initPlan.status})`);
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
    return validateBackupInfo(raw, { supportedMethods, bend });
  }

  async function authenticateSession(origin, info, completeAuth) {
    const method = info.usableAuthMethods[0];
    if (!method) {
      throw new WalletError(info.circularAuthOnly ? 'permission-denied' : 'unsupported', `no non-circular supported authMethod on ${origin}`);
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
      const plan = bend.vault154CheckDepositPlan(targets, shares);
      if (plan.status !== 'ok') {
        const code = plan.status === 'permission-denied' ? 'permission-denied' : 'invalid-format';
        throw new WalletError(code, `BRC-154 deposit plan rejected by Bend (${plan.status})`);
      }
      if (typeof validateShare === 'function') {
        for (const s of shares) {
          if (!validateShare(s)) {
            throw new WalletError('invalid-format', 'custom share validator rejected share');
          }
        }
      }
      const receipts = [];
      for (let i = 0; i < shares.length; i++) {
        const origin = targets[i];
        const info = await getInfo(origin);
        const enrCheck = bend.vault154CheckEnroll(info.lifecycle.status, shares[i]);
        if (enrCheck.status !== 'ok') {
          throw new WalletError('permission-denied', `backup service ${origin} enroll refused by Bend (${enrCheck.status})`);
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
      const info = await getInfo(norm);
      const enrCheck = bend.vault154CheckEnroll(info.lifecycle.status, share);
      if (enrCheck.status !== 'ok') {
        throw new WalletError(
          enrCheck.status === 'permission-denied' ? 'permission-denied' : 'invalid-format',
          `backup service ${norm} rotate refused by Bend (${enrCheck.status})`,
        );
      }
      if (typeof validateShare === 'function' && !validateShare(share)) {
        throw new WalletError('invalid-format', 'custom share validator rejected share');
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
          if (isLifecyclePastRetire(info.lifecycle, clock(), { bend })) {
            skipped.push({ origin, reason: 'retired' });
            continue;
          }
          const { token } = await authenticateSession(origin, info, completeAuth);
          const res = await postJson(`${origin}/share/retrieve`, {}, token);
          if (!res.ok || typeof res.json?.share !== 'string') {
            skipped.push({ origin, reason: `http-${res.status}` });
            continue;
          }
          if (!isValidBrc140ShareFormat(res.json.share, validateShare, { bend })) {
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
  bend = consumer,
} = {}) {
  let currentLifecycle = { ...lifecycle };
  const pendingAuth = new Map();
  const sessions = new Map();
  const sharesByAccount = new Map();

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

      const sess = requireBearer(req);
      if (!sess) return sendJson(res, 401, { error: 'unauthorized' });

      if ('accountId' in body || 'email' in body || 'handle' in body || 'publicKey' in body || 'accountHash' in body) {
        return sendJson(res, 400, { error: 'caller-account-selector-forbidden' });
      }

      if (url.pathname === '/share/enroll' || url.pathname === '/share/rotate') {
        const check = bend.vault154CheckEnroll(currentLifecycle.status, typeof body.share === 'string' ? body.share : '');
        if (check.status === 'permission-denied') {
          return sendJson(res, 403, { error: `lifecycle-${currentLifecycle.status}-forbids-enroll` });
        }
        if (check.status !== 'ok' || (typeof validateShare === 'function' && !validateShare(body.share))) {
          return sendJson(res, 400, { error: 'invalid-brc140-share' });
        }
        const enrolledAt = new Date(clock()).toISOString();
        sharesByAccount.set(sess.accountId, { share: body.share, enrolledAt });
        return sendJson(res, 200, { ok: true, enrolledAt });
      }

      if (url.pathname === '/share/retrieve') {
        if (isLifecyclePastRetire(currentLifecycle, clock(), { bend })) {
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
