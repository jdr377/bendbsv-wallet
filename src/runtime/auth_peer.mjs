import { WalletError } from './wallet_runtime.mjs';

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function hexToBytes(hex, exactLen = null) {
  if (hex instanceof Uint8Array) {
    if (exactLen !== null && hex.length !== exactLen) {
      throw new WalletError('bad-argument', `expected ${exactLen} bytes`);
    }
    return hex.slice();
  }
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new WalletError('bad-argument', 'invalid hex string');
  }
  if (exactLen !== null && hex.length !== exactLen * 2) {
    throw new WalletError('bad-argument', `expected ${exactLen * 2} hex characters`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToBase64(bytes) {
  if (typeof Buffer === 'function') {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(str, exactLen = null) {
  if (str instanceof Uint8Array) {
    if (exactLen !== null && str.length !== exactLen) {
      throw new WalletError('bad-argument', `expected ${exactLen} bytes`);
    }
    return str.slice();
  }
  if (typeof str !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(str) || str.length % 4 !== 0) {
    throw new WalletError('invalid-format', 'invalid base64 value');
  }
  let out;
  if (typeof Buffer === 'function') {
    const buf = Buffer.from(str, 'base64');
    out = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  } else {
    const bin = atob(str);
    out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  }
  if (exactLen !== null && out.length !== exactLen) {
    throw new WalletError('invalid-format', `expected ${exactLen} decoded base64 bytes`);
  }
  return out.slice();
}

function compactSize(n) {
  if (!Number.isInteger(n) || n < 0) throw new WalletError('bad-argument', 'invalid compactSize');
  if (n < 253) return Uint8Array.of(n);
  if (n <= 65535) return Uint8Array.of(253, n & 255, n >>> 8);
  throw new WalletError('resource-limit', 'compactSize overflow');
}

function concatBytes(parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function framed(bytes) {
  return concatBytes([compactSize(bytes.length), bytes]);
}

function readClock(clock) {
  let v;
  if (typeof clock === 'function') v = clock();
  else if (clock && typeof clock === 'object' && typeof clock.now === 'function') v = clock.now();
  else if (typeof clock === 'bigint' || typeof clock === 'number') v = clock;
  else v = Math.floor(Date.now() / 1000);
  const bi = typeof v === 'bigint' ? v : BigInt(Math.floor(Number(v)));
  if (bi < 0n || bi > 0xffffffffffffffffn) {
    throw new WalletError('bad-argument', 'clock must produce a 64-bit unsigned UNIX epoch second');
  }
  return bi;
}

function unwrap(res, label) {
  if (!res || res.status !== 'ok') {
    throw new WalletError(res?.status ?? 'runtime-failed', label);
  }
  return res;
}

function defaultEntropy() {
  return {
    randomBytes(n) {
      const b = new Uint8Array(n);
      globalThis.crypto.getRandomValues(b);
      return b;
    },
  };
}

/**
 * Encode a BRC-52 verifiable certificate (`{ certificateBinary, keyringForVerifier }`)
 * into the binary framing expected by Bend OP 73 (`walletCore.brc103`).
 */
export function encodeVerifiableCertificate(cert) {
  if (cert instanceof Uint8Array) return cert.slice();
  if (!cert || typeof cert !== 'object' || !(cert.certificateBinary instanceof Uint8Array)) {
    throw new WalletError('bad-argument', 'verifiable certificate requires certificateBinary Uint8Array');
  }
  const keyring = cert.keyringForVerifier ?? cert.keyring ?? {};
  const entries = Object.entries(keyring);
  const parts = [framed(cert.certificateBinary), compactSize(entries.length)];
  for (const [name, value] of entries) {
    const rawKey = value instanceof Uint8Array ? value : base64ToBytes(value);
    parts.push(framed(utf8Enc.encode(name)), framed(rawKey));
  }
  return concatBytes(parts);
}

function normalizeCertPolicy(policy) {
  if (!policy) return null;
  const certifiers = (policy.certifiers ?? []).map((c) => hexToBytes(c, 33));
  const types = (policy.types ?? []).map((t) => ({
    typeId: t.typeId instanceof Uint8Array
      ? t.typeId.slice()
      : (typeof t.typeId === 'string' && /^[0-9a-fA-F]{64}$/.test(t.typeId)
        ? hexToBytes(t.typeId, 32)
        : base64ToBytes(t.typeId, 32)),
    fields: Array.isArray(t.fields) ? t.fields.map(String) : [],
  }));
  const rev = policy.revocation
    ? {
      observations: (policy.revocation.observations ?? []).map((o) => ({
        txid: hexToBytes(o.txid, 32),
        vout: o.vout,
        status: o.status,
      })),
      allowDisabledTypes: (policy.revocation.allowDisabledTypes ?? []).map((tid) => (
        tid instanceof Uint8Array
          ? tid.slice()
          : (/^[0-9a-fA-F]{64}$/.test(tid) ? hexToBytes(tid, 32) : base64ToBytes(tid, 32))
      )),
    }
    : undefined;
  return { certifiers, types, ...(rev ? { revocation: rev } : {}) };
}

function serializePolicy(policy) {
  if (!policy) return { certifiers: [], types: {} };
  const certifiers = (policy.certifiers ?? []).map((c) => (c instanceof Uint8Array ? toHex(c) : String(c).toLowerCase()));
  const types = {};
  for (const t of policy.types ?? []) {
    const typeKey = t.typeId instanceof Uint8Array ? bytesToBase64(t.typeId) : String(t.typeId);
    types[typeKey] = Array.isArray(t.fields) ? [...t.fields] : [];
  }
  return { certifiers, types };
}

function deserializePolicy(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const certifiers = Array.isArray(raw.certifiers) ? raw.certifiers.map((c) => hexToBytes(c, 33)) : [];
  const types = [];
  if (Array.isArray(raw.types)) {
    for (const t of raw.types) {
      types.push({
        typeId: t.typeId instanceof Uint8Array ? t.typeId : base64ToBytes(t.typeId, 32),
        fields: Array.isArray(t.fields) ? t.fields.map(String) : [],
      });
    }
  } else if (raw.types && typeof raw.types === 'object') {
    for (const [k, fields] of Object.entries(raw.types)) {
      types.push({
        typeId: /^[0-9a-fA-F]{64}$/.test(k) ? hexToBytes(k, 32) : base64ToBytes(k, 32),
        fields: Array.isArray(fields) ? fields.map(String) : [],
      });
    }
  }
  if (!certifiers.length && !types.length) return null;
  return { certifiers, types };
}

/**
 * Serialize a BRC-103 AuthMessage to a JSON-safe wire object (suitable for `/.well-known/auth` or JSON transports).
 */
export function serializeAuthMessage(msg) {
  if (!msg || typeof msg !== 'object') {
    throw new WalletError('bad-argument', 'invalid BRC-103 message');
  }
  const out = {
    version: msg.version,
    messageType: msg.messageType,
    identityKey: toHex(msg.identityKey),
  };
  if (msg.nonce) out.nonce = bytesToBase64(msg.nonce);
  if (msg.initialNonce) out.initialNonce = bytesToBase64(msg.initialNonce);
  if (msg.yourNonce) out.yourNonce = bytesToBase64(msg.yourNonce);
  if (msg.requestedCertificates) out.requestedCertificates = serializePolicy(msg.requestedCertificates);
  if (Array.isArray(msg.certificates) && msg.certificates.length > 0) {
    out.certificates = msg.certificates.map((c) => bytesToBase64(encodeVerifiableCertificate(c)));
  }
  if (msg.payload !== undefined && msg.payload !== null) {
    const payloadBytes = typeof msg.payload === 'string' ? utf8Enc.encode(msg.payload) : msg.payload;
    out.payload = bytesToBase64(payloadBytes);
  }
  if (msg.signature) out.signature = toHex(msg.signature);
  return out;
}

/**
 * Deserialize a JSON wire BRC-103 AuthMessage back into binary fields for Bend OP 73.
 */
export function deserializeAuthMessage(raw) {
  if (!raw || typeof raw !== 'object' || typeof raw.version !== 'string' || typeof raw.messageType !== 'string') {
    throw new WalletError('invalid-format', 'malformed BRC-103 JSON message');
  }
  const out = {
    version: raw.version,
    messageType: raw.messageType,
    identityKey: hexToBytes(raw.identityKey, 33),
  };
  if (raw.nonce !== undefined) out.nonce = base64ToBytes(raw.nonce, 32);
  if (raw.initialNonce !== undefined) out.initialNonce = base64ToBytes(raw.initialNonce, 32);
  if (raw.yourNonce !== undefined) out.yourNonce = base64ToBytes(raw.yourNonce, 32);
  if (raw.requestedCertificates !== undefined) {
    out.requestedCertificates = deserializePolicy(raw.requestedCertificates);
  }
  if (Array.isArray(raw.certificates)) {
    out.certificates = raw.certificates.map((c) => base64ToBytes(c));
  }
  if (raw.payload !== undefined) {
    out.payload = base64ToBytes(raw.payload);
  }
  if (raw.signature !== undefined) {
    out.signature = hexToBytes(raw.signature);
  }
  return out;
}

/**
 * BRC-103 Peer-to-Peer Mutual Auth session manager backed strictly by Bend OP 73
 * (`walletCore.brc103`) and OP 74 (`walletCore.brc104`) inside the `KeyProvider` custody boundary.
 *
 * Raw private keys never leave `KeyProvider`; `AST1` session state is opaque and updated
 * exclusively from verified Bend transitions.
 */
export function createAuthPeer({
  keys = null,
  runtime = null,
  entropy = null,
  clock = () => BigInt(Math.floor(Date.now() / 1000)),
  sessionTtl = 600n,
  maxClockSkew = 30n,
  requestedCertificates = null,
  onCertificatesRequested = null,
  onCertificatesVerified = null,
  initialState = new Uint8Array(0),
} = {}) {
  const keyProvider = keys ?? runtime?.keys ?? null;
  if (!keyProvider || typeof keyProvider.brc103Operation !== 'function') {
    throw new WalletError('missing-dependency', 'createAuthPeer requires a KeyProvider exposing brc103Operation');
  }
  const rng = entropy ?? runtime?.entropy ?? defaultEntropy();
  const ttl = BigInt(sessionTtl);
  const skew = BigInt(maxClockSkew);
  let astState = initialState instanceof Uint8Array ? initialState.slice() : new Uint8Array(0);
  const defaultPolicy = normalizeCertPolicy(requestedCertificates);

  // Local metadata index (non-authoritative lookup for sessionNonce per peer;
  // Bend AST1 state is the sole authority for cryptographic & temporal validity).
  const sessionsByPeer = new Map();
  const sessionsByNonce = new Map();
  const pendingByNonce = new Map();

  function getTimePolicy() {
    return { now: readClock(clock), sessionTtl: ttl, maxClockSkew: skew };
  }

  function resolveSessionNonce(peerIdentityKey, sessionNonce) {
    if (sessionNonce instanceof Uint8Array) return sessionNonce;
    if (typeof sessionNonce === 'string') return hexToBytes(sessionNonce, 32);
    if (peerIdentityKey) {
      const hexKey = peerIdentityKey instanceof Uint8Array
        ? toHex(peerIdentityKey)
        : String(peerIdentityKey).toLowerCase();
      const s = sessionsByPeer.get(hexKey);
      if (s) return s.sessionNonce;
    }
    throw new WalletError('unknown-reference', 'no active BRC-103 session for peer');
  }

  async function resolveCertsToSend(policy, context, explicitCerts) {
    if (explicitCerts !== null && explicitCerts !== undefined) {
      return explicitCerts.map(encodeVerifiableCertificate);
    }
    if (typeof onCertificatesRequested !== 'function') return [];
    const hasRequest = policy && ((policy.certifiers?.length ?? 0) > 0 || (policy.types?.length ?? 0) > 0);
    if (!hasRequest) return [];
    const supplied = await onCertificatesRequested(policy, context);
    return Array.isArray(supplied) ? supplied.map(encodeVerifiableCertificate) : [];
  }

  function recordSession(peerIdentityKey, sessionNonce, peerNonce, { authenticated = true, verifiedCertificates = null } = {}) {
    const peerHex = toHex(peerIdentityKey);
    const nonceHex = toHex(sessionNonce);
    const prev = sessionsByPeer.get(peerHex);
    const entry = {
      peerIdentityKey: peerIdentityKey.slice(),
      peerIdentityKeyHex: peerHex,
      sessionNonce: sessionNonce.slice(),
      peerNonce: peerNonce ? peerNonce.slice() : (prev?.peerNonce ?? null),
      authenticated,
      verifiedCertificates: verifiedCertificates ?? prev?.verifiedCertificates ?? [],
    };
    sessionsByPeer.set(peerHex, entry);
    sessionsByNonce.set(nonceHex, entry);
    return entry;
  }

  function markPeerAuthenticated(peerIdentityKey) {
    const s = sessionsByPeer.get(toHex(peerIdentityKey));
    if (s) s.authenticated = true;
  }

  function getSession(peerIdentityKey) {
    const hexKey = peerIdentityKey instanceof Uint8Array
      ? toHex(peerIdentityKey)
      : String(peerIdentityKey ?? '').toLowerCase();
    const s = sessionsByPeer.get(hexKey);
    if (!s) return null;
    return {
      peerIdentityKey: s.peerIdentityKey.slice(),
      peerIdentityKeyHex: s.peerIdentityKeyHex,
      sessionNonce: s.sessionNonce.slice(),
      peerNonce: s.peerNonce ? s.peerNonce.slice() : null,
      authenticated: s.authenticated,
      verifiedCertificates: s.verifiedCertificates.map((c) => ({
        certificateBinary: c.certificateBinary.slice(),
        revealedFields: { ...c.revealedFields },
      })),
    };
  }

  function initiateHandshake({ expectedPeer = null, certPolicy = defaultPolicy } = {}) {
    const sessionNonce = rng.randomBytes(32);
    const expBytes = expectedPeer ? hexToBytes(expectedPeer, 33) : null;
    const normPolicy = normalizeCertPolicy(certPolicy);
    const res = unwrap(keyProvider.brc103Operation('initiateHandshake', {
      state: astState,
      time: getTimePolicy(),
      sessionNonce,
      expectedPeer: expBytes,
      certPolicy: normPolicy,
    }), 'brc103.initiateHandshake');
    astState = res.nextState;
    pendingByNonce.set(toHex(sessionNonce), {
      sessionNonce: sessionNonce.slice(),
      expectedPeerHex: expBytes ? toHex(expBytes) : null,
    });
    return {
      sessionNonce: sessionNonce.slice(),
      message: res.message,
    };
  }

  async function receiveInitialRequest(request, { serverPolicy = defaultPolicy, certsToSend = null } = {}) {
    if (!request || typeof request !== 'object') {
      throw new WalletError('bad-argument', 'missing BRC-103 initialRequest');
    }
    const serverNonce = rng.randomBytes(32);
    const encodedCerts = await resolveCertsToSend(
      request.requestedCertificates,
      { peerIdentityKey: request.identityKey, sessionNonce: serverNonce },
      certsToSend,
    );
    const normPolicy = normalizeCertPolicy(serverPolicy);
    const res = unwrap(keyProvider.brc103Operation('receiveInitialRequest', {
      state: astState,
      time: getTimePolicy(),
      serverNonce,
      request,
      serverPolicy: normPolicy,
      certsToSend: encodedCerts,
    }), 'brc103.receiveInitialRequest');
    astState = res.nextState;
    recordSession(request.identityKey, serverNonce, request.initialNonce, { authenticated: false });
    return {
      sessionNonce: serverNonce.slice(),
      peerIdentityKey: request.identityKey.slice(),
      peerIdentityKeyHex: toHex(request.identityKey),
      message: res.message,
    };
  }

  async function receiveInitialResponse(response) {
    if (!response || typeof response !== 'object') {
      throw new WalletError('bad-argument', 'missing BRC-103 initialResponse');
    }
    const res = unwrap(keyProvider.brc103Operation('receiveInitialResponse', {
      state: astState,
      time: getTimePolicy(),
      response,
    }), 'brc103.receiveInitialResponse');
    astState = res.nextState;
    const sessionNonce = response.yourNonce.slice();
    pendingByNonce.delete(toHex(sessionNonce));
    recordSession(res.peerIdentityKey, sessionNonce, response.initialNonce, {
      authenticated: true,
      verifiedCertificates: res.verifiedCertificates,
    });
    if (res.verifiedCertificates.length > 0 && typeof onCertificatesVerified === 'function') {
      await onCertificatesVerified(res.verifiedCertificates, { peerIdentityKey: res.peerIdentityKey.slice() });
    }
    return {
      peerIdentityKey: res.peerIdentityKey.slice(),
      peerIdentityKeyHex: toHex(res.peerIdentityKey),
      sessionNonce,
      verifiedCertificates: res.verifiedCertificates,
      requestedCertificates: response.requestedCertificates ?? null,
    };
  }

  function sendCertificateRequest({ peerIdentityKey = null, sessionNonce = null, certPolicy }) {
    const sNonce = resolveSessionNonce(peerIdentityKey, sessionNonce);
    const messageNonce = rng.randomBytes(32);
    const res = unwrap(keyProvider.brc103Operation('sendCertificateRequest', {
      state: astState,
      time: getTimePolicy(),
      sessionNonce: sNonce,
      messageNonce,
      certPolicy: normalizeCertPolicy(certPolicy),
    }), 'brc103.sendCertificateRequest');
    astState = res.nextState;
    return { message: res.message };
  }

  function receiveCertificateRequest(message) {
    const res = unwrap(keyProvider.brc103Operation('receiveCertificateRequest', {
      state: astState,
      time: getTimePolicy(),
      message,
    }), 'brc103.receiveCertificateRequest');
    astState = res.nextState;
    markPeerAuthenticated(res.peerIdentityKey);
    return {
      peerIdentityKey: res.peerIdentityKey.slice(),
      peerIdentityKeyHex: toHex(res.peerIdentityKey),
      requestedCertificates: res.requestedCertificates,
    };
  }

  function sendCertificateResponse({ peerIdentityKey = null, sessionNonce = null, certificates = [] }) {
    const sNonce = resolveSessionNonce(peerIdentityKey, sessionNonce);
    const messageNonce = rng.randomBytes(32);
    const encoded = certificates.map(encodeVerifiableCertificate);
    const res = unwrap(keyProvider.brc103Operation('sendCertificateResponse', {
      state: astState,
      time: getTimePolicy(),
      sessionNonce: sNonce,
      messageNonce,
      certificates: encoded,
    }), 'brc103.sendCertificateResponse');
    astState = res.nextState;
    return { message: res.message };
  }

  async function receiveCertificateResponse(message) {
    const res = unwrap(keyProvider.brc103Operation('receiveCertificateResponse', {
      state: astState,
      time: getTimePolicy(),
      message,
    }), 'brc103.receiveCertificateResponse');
    astState = res.nextState;
    markPeerAuthenticated(res.peerIdentityKey);
    const peerHex = toHex(res.peerIdentityKey);
    const existing = sessionsByPeer.get(peerHex);
    if (existing) {
      existing.verifiedCertificates = res.verifiedCertificates;
    }
    if (res.verifiedCertificates.length > 0 && typeof onCertificatesVerified === 'function') {
      await onCertificatesVerified(res.verifiedCertificates, { peerIdentityKey: res.peerIdentityKey.slice() });
    }
    return {
      peerIdentityKey: res.peerIdentityKey.slice(),
      peerIdentityKeyHex: peerHex,
      verifiedCertificates: res.verifiedCertificates,
    };
  }

  function sendGeneral({ peerIdentityKey = null, sessionNonce = null, payload }) {
    const sNonce = resolveSessionNonce(peerIdentityKey, sessionNonce);
    const messageNonce = rng.randomBytes(32);
    const res = unwrap(keyProvider.brc103Operation('sendGeneral', {
      state: astState,
      time: getTimePolicy(),
      sessionNonce: sNonce,
      messageNonce,
      payload,
    }), 'brc103.sendGeneral');
    astState = res.nextState;
    return { message: res.message };
  }

  function receiveGeneral(message) {
    const res = unwrap(keyProvider.brc103Operation('receiveGeneral', {
      state: astState,
      time: getTimePolicy(),
      message,
    }), 'brc103.receiveGeneral');
    astState = res.nextState;
    markPeerAuthenticated(res.peerIdentityKey);
    return {
      peerIdentityKey: res.peerIdentityKey.slice(),
      peerIdentityKeyHex: toHex(res.peerIdentityKey),
      payload: res.payload,
      text: () => utf8Dec.decode(res.payload),
    };
  }

  function setRevocationView({ peerIdentityKey = null, sessionNonce = null, revocation }) {
    const sNonce = resolveSessionNonce(peerIdentityKey, sessionNonce);
    const res = unwrap(keyProvider.brc103Operation('setRevocationView', {
      state: astState,
      sessionNonce: sNonce,
      revocation,
    }), 'brc103.setRevocationView');
    astState = res.nextState;
    return { ok: true };
  }

  function signHttpRequest({
    peerIdentityKey = null,
    sessionNonce = null,
    requestId = null,
    method,
    path = '',
    query = null,
    headers = [],
    body = null,
  }) {
    if (typeof keyProvider.brc104Operation !== 'function') {
      throw new WalletError('missing-dependency', 'KeyProvider does not expose brc104Operation');
    }
    const sNonce = resolveSessionNonce(peerIdentityKey, sessionNonce);
    const messageNonce = rng.randomBytes(32);
    const reqId = requestId instanceof Uint8Array ? requestId.slice() : rng.randomBytes(32);
    const res = unwrap(keyProvider.brc104Operation('signHttpRequest', {
      state: astState,
      time: getTimePolicy(),
      sessionNonce: sNonce,
      messageNonce,
      requestId: reqId,
      method,
      path,
      query,
      headers,
      body,
    }), 'brc104.signHttpRequest');
    astState = res.nextState;
    return {
      auth: res.auth,
      preimage: res.preimage,
      signedHeaders: res.signedHeaders,
      requestId: reqId,
    };
  }

  function verifyHttpRequest({ auth, requestId, method, path = '', query = null, headers = [], body = null }) {
    if (typeof keyProvider.brc104Operation !== 'function') {
      throw new WalletError('missing-dependency', 'KeyProvider does not expose brc104Operation');
    }
    const res = unwrap(keyProvider.brc104Operation('verifyHttpRequest', {
      state: astState,
      time: getTimePolicy(),
      auth,
      requestId,
      method,
      path,
      query,
      headers,
      body,
    }), 'brc104.verifyHttpRequest');
    astState = res.nextState;
    markPeerAuthenticated(res.peerIdentityKey);
    return {
      peerIdentityKey: res.peerIdentityKey.slice(),
      peerIdentityKeyHex: toHex(res.peerIdentityKey),
      signedPath: res.signedPath,
      signedHeaders: res.signedHeaders,
    };
  }

  function signHttpResponse({
    peerIdentityKey = null,
    sessionNonce = null,
    requestId,
    statusCode,
    headers = [],
    body = null,
  }) {
    if (typeof keyProvider.brc104Operation !== 'function') {
      throw new WalletError('missing-dependency', 'KeyProvider does not expose brc104Operation');
    }
    const sNonce = resolveSessionNonce(peerIdentityKey, sessionNonce);
    const messageNonce = rng.randomBytes(32);
    const res = unwrap(keyProvider.brc104Operation('signHttpResponse', {
      state: astState,
      time: getTimePolicy(),
      sessionNonce: sNonce,
      messageNonce,
      requestId,
      statusCode,
      headers,
      body,
    }), 'brc104.signHttpResponse');
    astState = res.nextState;
    return {
      auth: res.auth,
      preimage: res.preimage,
      signedHeaders: res.signedHeaders,
    };
  }

  function verifyHttpResponse({
    auth,
    expectedRequestId,
    requestId,
    statusCode,
    headers = [],
    body = null,
  }) {
    if (typeof keyProvider.brc104Operation !== 'function') {
      throw new WalletError('missing-dependency', 'KeyProvider does not expose brc104Operation');
    }
    const res = unwrap(keyProvider.brc104Operation('verifyHttpResponse', {
      state: astState,
      time: getTimePolicy(),
      auth,
      expectedRequestId,
      requestId,
      statusCode,
      headers,
      body,
    }), 'brc104.verifyHttpResponse');
    astState = res.nextState;
    return {
      peerIdentityKey: res.peerIdentityKey.slice(),
      peerIdentityKeyHex: toHex(res.peerIdentityKey),
      statusCode: res.statusCode,
      signedHeaders: res.signedHeaders,
    };
  }

  return {
    get identityKey() { return keyProvider.identityPub.slice(); },
    get identityKeyHex() { return toHex(keyProvider.identityPub); },
    getStateBytes: () => astState.slice(),
    getTimePolicy,
    getSession,
    hasSession: (peerIdentityKey) => getSession(peerIdentityKey) !== null,
    initiateHandshake,
    receiveInitialRequest,
    receiveInitialResponse,
    sendCertificateRequest,
    receiveCertificateRequest,
    sendCertificateResponse,
    receiveCertificateResponse,
    sendGeneral,
    receiveGeneral,
    setRevocationView,
    signHttpRequest,
    verifyHttpRequest,
    signHttpResponse,
    verifyHttpResponse,
  };
}
