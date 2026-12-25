import * as walletCore from '@bendbsv/core/wallet';
import { WalletError } from './wallet_runtime.mjs';
import {
  createAuthPeer,
  serializeAuthMessage,
  deserializeAuthMessage,
} from './auth_peer.mjs';

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export const BRC104_HEADERS = Object.freeze({
  VERSION: 'x-bsv-auth-version',
  MESSAGE_TYPE: 'x-bsv-auth-message-type',
  IDENTITY_KEY: 'x-bsv-auth-identity-key',
  NONCE: 'x-bsv-auth-nonce',
  YOUR_NONCE: 'x-bsv-auth-your-nonce',
  REQUEST_ID: 'x-bsv-auth-request-id',
  SIGNATURE: 'x-bsv-auth-signature',
});

function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function hexToBytes(hex, exactLen = null) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new WalletError('invalid-format', 'invalid BRC-104 hex header');
  }
  if (exactLen !== null && hex.length !== exactLen * 2) {
    throw new WalletError('invalid-format', `expected ${exactLen * 2} hex characters in BRC-104 header`);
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
  if (typeof str !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(str) || str.length % 4 !== 0) {
    throw new WalletError('invalid-format', 'invalid BRC-104 base64 header');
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
    throw new WalletError('invalid-format', `expected ${exactLen} bytes in BRC-104 header`);
  }
  return out.slice();
}

export function buildBrc104AuthHeaders(auth) {
  return [
    [BRC104_HEADERS.VERSION, auth.version],
    [BRC104_HEADERS.MESSAGE_TYPE, 'general'],
    [BRC104_HEADERS.IDENTITY_KEY, toHex(auth.identityKey)],
    [BRC104_HEADERS.NONCE, bytesToBase64(auth.nonce)],
    [BRC104_HEADERS.YOUR_NONCE, bytesToBase64(auth.yourNonce)],
    [BRC104_HEADERS.REQUEST_ID, bytesToBase64(auth.requestId)],
    [BRC104_HEADERS.SIGNATURE, toHex(auth.signature)],
  ];
}

function toRawHeaderList(headers) {
  if (!headers) return [];
  if (Array.isArray(headers)) {
    if (headers.length > 0 && typeof headers[0] === 'string') return headers;
    const flat = [];
    for (const entry of headers) {
      if (Array.isArray(entry) && entry.length === 2) {
        flat.push(String(entry[0]), String(entry[1]));
      } else if (entry && typeof entry === 'object' && 'name' in entry && 'value' in entry) {
        flat.push(String(entry.name), String(entry.value));
      } else {
        throw new WalletError('invalid-format', 'malformed HTTP header pair');
      }
    }
    return flat;
  }
  if (typeof headers.forEach === 'function' && typeof headers.get === 'function') {
    const flat = [];
    headers.forEach((value, name) => {
      flat.push(String(name), String(value));
    });
    return flat;
  }
  if (typeof headers === 'object') {
    const flat = [];
    for (const [k, v] of Object.entries(headers)) {
      if (Array.isArray(v)) {
        for (const item of v) flat.push(String(k), String(item));
      } else if (v !== undefined) {
        flat.push(String(k), String(v));
      }
    }
    return flat;
  }
  throw new WalletError('invalid-format', 'unsupported HTTP headers structure');
}

/**
 * Parse raw HTTP headers through Bend OP 74 `parseRawHttpHeaders`, rejecting
 * duplicate `x-bsv-auth-*` headers and extracting the structured BRC-104 auth envelope
 * separately from application headers.
 */
export function extractBrc104Headers(rawOrHeaders) {
  const flat = toRawHeaderList(rawOrHeaders);
  const parsed = walletCore.brc104.parseRawHttpHeaders(flat);
  if (parsed.status !== 'ok') {
    const detail = parsed.duplicateHeader
      ? `duplicate BRC-104 header: ${parsed.duplicateHeader}`
      : 'malformed HTTP header list';
    throw new WalletError('invalid-format', detail);
  }
  const authMap = new Map();
  const appHeaders = [];
  for (const [name, value] of parsed.headers) {
    const lower = name.toLowerCase();
    if (lower.startsWith('x-bsv-auth-')) {
      // Also guard against folded duplicate auth headers (e.g., comma-joined by fetch/proxies).
      if (value.includes(',')) {
        throw new WalletError('invalid-format', `duplicate or comma-folded BRC-104 header: ${lower}`);
      }
      authMap.set(lower, value);
    } else {
      appHeaders.push([name, value]);
    }
  }
  const version = authMap.get(BRC104_HEADERS.VERSION);
  const messageType = authMap.get(BRC104_HEADERS.MESSAGE_TYPE) ?? 'general';
  const idHex = authMap.get(BRC104_HEADERS.IDENTITY_KEY);
  const nonceB64 = authMap.get(BRC104_HEADERS.NONCE);
  const yourNonceB64 = authMap.get(BRC104_HEADERS.YOUR_NONCE);
  const requestIdB64 = authMap.get(BRC104_HEADERS.REQUEST_ID);
  const sigHex = authMap.get(BRC104_HEADERS.SIGNATURE);
  if (!version || !idHex || !nonceB64 || !yourNonceB64 || !requestIdB64 || !sigHex) {
    return { hasAuth: false, auth: null, appHeaders, allHeaders: parsed.headers };
  }
  if (messageType !== 'general') {
    throw new WalletError('invalid-format', `unexpected BRC-104 HTTP messageType: ${messageType}`);
  }
  const auth = {
    version,
    identityKey: hexToBytes(idHex, 33),
    nonce: base64ToBytes(nonceB64, 32),
    yourNonce: base64ToBytes(yourNonceB64, 32),
    requestId: base64ToBytes(requestIdB64, 32),
    signature: hexToBytes(sigHex),
  };
  return { hasAuth: true, auth, appHeaders, allHeaders: parsed.headers };
}

function normalizeBodyBytes(body) {
  if (body === undefined || body === null) return null;
  if (body instanceof Uint8Array) return body.slice();
  if (body instanceof ArrayBuffer) return new Uint8Array(body.slice(0));
  if (ArrayBuffer.isView(body)) {
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength).slice();
  }
  if (typeof body === 'string') return utf8Enc.encode(body);
  throw new WalletError('bad-argument', 'BRC-104 body must be string, Uint8Array, ArrayBuffer, or null');
}

function readNodeRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => {
      chunks.push(chunk instanceof Uint8Array ? chunk : utf8Enc.encode(String(chunk)));
    });
    req.on('end', () => {
      let total = 0;
      for (const c of chunks) total += c.length;
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        out.set(c, off);
        off += c.length;
      }
      resolve(out);
    });
    req.on('error', reject);
  });
}

function writeJson(res, statusCode, payload, extraHeaders = []) {
  const bytes = utf8Enc.encode(JSON.stringify(payload));
  res.statusCode = statusCode;
  res.setHeader('content-type', 'application/json');
  res.setHeader('content-length', String(bytes.length));
  for (const [k, v] of extraHeaders) res.setHeader(k, v);
  res.end(bytes);
}

/**
 * Create a BRC-104 authenticated `fetch` client backed strictly by Bend OP 73 & OP 74.
 *
 * Automatically performs `/.well-known/auth` mutual authentication handshake on first
 * request to an origin (including optional BRC-52 certificate exchange), signs HTTP
 * requests with `x-bsv-auth-*` headers via OP 74, and verifies signed HTTP responses
 * before returning them to the caller.
 */
export function createAuthFetch({
  peer = null,
  keys = null,
  runtime = null,
  entropy = null,
  clock = undefined,
  sessionTtl = 600n,
  maxClockSkew = 30n,
  requestedCertificates = null,
  onCertificatesRequested = null,
  onCertificatesVerified = null,
  fetchImpl = globalThis.fetch,
  authPath = '/.well-known/auth',
} = {}) {
  if (typeof fetchImpl !== 'function') {
    throw new WalletError('missing-dependency', 'createAuthFetch requires a fetch implementation');
  }
  const authPeer = peer ?? createAuthPeer({
    keys,
    runtime,
    entropy,
    clock,
    sessionTtl,
    maxClockSkew,
    requestedCertificates,
    onCertificatesRequested,
    onCertificatesVerified,
  });

  const originToPeerHex = new Map();

  async function handshake(originUrl, { expectedPeer = null, certPolicy = undefined } = {}) {
    const url = new URL(originUrl);
    const { message: initialRequest } = authPeer.initiateHandshake({
      expectedPeer,
      ...(certPolicy !== undefined ? { certPolicy } : {}),
    });
    const authUrl = `${url.origin}${authPath}`;
    const res = await fetchImpl(authUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: utf8Enc.encode(JSON.stringify(serializeAuthMessage(initialRequest))),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new WalletError('auth-failed', `BRC-104 handshake failed (${res.status}): ${text.slice(0, 200)}`);
    }
    const wireResp = JSON.parse(text);
    const initialResponse = deserializeAuthMessage(wireResp);
    const completed = await authPeer.receiveInitialResponse(initialResponse);
    originToPeerHex.set(url.origin, completed.peerIdentityKeyHex);

    // If the server requested certificates in its initialResponse and we have a provider, send them immediately.
    const srvReq = completed.requestedCertificates;
    if (srvReq && ((srvReq.certifiers?.length ?? 0) > 0 || (srvReq.types?.length ?? 0) > 0)
        && typeof onCertificatesRequested === 'function') {
      const supplied = await onCertificatesRequested(srvReq, {
        peerIdentityKey: completed.peerIdentityKey,
        sessionNonce: completed.sessionNonce,
      });
      if (Array.isArray(supplied) && supplied.length > 0) {
        const { message: certRespMsg } = authPeer.sendCertificateResponse({
          peerIdentityKey: completed.peerIdentityKey,
          sessionNonce: completed.sessionNonce,
          certificates: supplied,
        });
        const certRes = await fetchImpl(authUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: utf8Enc.encode(JSON.stringify(serializeAuthMessage(certRespMsg))),
        });
        if (!certRes.ok) {
          throw new WalletError('auth-failed', `BRC-104 certificateResponse rejected (${certRes.status})`);
        }
      }
    }
    return completed;
  }

  async function requestCertificates(originUrl, certPolicy) {
    const url = new URL(originUrl);
    let peerHex = originToPeerHex.get(url.origin);
    if (!peerHex) {
      const hs = await handshake(url.origin);
      peerHex = hs.peerIdentityKeyHex;
    }
    const { message: certReq } = authPeer.sendCertificateRequest({
      peerIdentityKey: peerHex,
      certPolicy,
    });
    const res = await fetchImpl(`${url.origin}${authPath}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: utf8Enc.encode(JSON.stringify(serializeAuthMessage(certReq))),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new WalletError('auth-failed', `BRC-104 certificateRequest failed (${res.status}): ${text.slice(0, 200)}`);
    }
    const certResp = deserializeAuthMessage(JSON.parse(text));
    return authPeer.receiveCertificateResponse(certResp);
  }

  async function authFetch(urlInput, init = {}) {
    const url = new URL(urlInput);
    const method = String(init.method ?? 'GET').toUpperCase();

    let peerHex = originToPeerHex.get(url.origin);
    if (!peerHex || init.forceHandshake === true) {
      const hs = await handshake(url.origin, {
        expectedPeer: init.expectedPeer ?? null,
        certPolicy: init.certPolicy,
      });
      peerHex = hs.peerIdentityKeyHex;
    }

    const bodyBytes = normalizeBodyBytes(init.body);
    const callerHeaderFlat = toRawHeaderList(init.headers);
    const parsedCaller = walletCore.brc104.parseRawHttpHeaders(callerHeaderFlat);
    if (parsedCaller.status !== 'ok') {
      throw new WalletError('invalid-format', 'invalid request headers');
    }
    const appHeaders = parsedCaller.headers.filter(([name]) => !name.toLowerCase().startsWith('x-bsv-auth-'));

    const signed = authPeer.signHttpRequest({
      peerIdentityKey: peerHex,
      method,
      path: url.pathname,
      query: url.search || null,
      headers: appHeaders,
      body: bodyBytes,
    });

    const authHeaders = buildBrc104AuthHeaders(signed.auth);
    const outgoingHeaders = new Headers();
    for (const [k, v] of appHeaders) outgoingHeaders.append(k, v);
    for (const [k, v] of authHeaders) outgoingHeaders.set(k, v);

    const fetchInit = {
      method,
      headers: outgoingHeaders,
      ...(bodyBytes !== null && method !== 'GET' && method !== 'HEAD' ? { body: bodyBytes } : {}),
    };
    const response = await fetchImpl(url.toString(), fetchInit);
    const respBuf = new Uint8Array(await response.arrayBuffer());
    const rawHeaderSource = Array.isArray(response.rawHeaders) ? response.rawHeaders : response.headers;
    const extracted = extractBrc104Headers(rawHeaderSource);
    if (!extracted.hasAuth) {
      throw new WalletError('auth-failed', `server response (${response.status}) missing BRC-104 auth headers`);
    }

    const verified = authPeer.verifyHttpResponse({
      auth: extracted.auth,
      expectedRequestId: signed.requestId,
      requestId: extracted.auth.requestId,
      statusCode: response.status,
      headers: extracted.appHeaders,
      body: respBuf.length > 0 ? respBuf : null,
    });

    const session = authPeer.getSession(verified.peerIdentityKey);
    return {
      ok: response.ok,
      status: verified.statusCode,
      headers: response.headers,
      rawHeaders: extracted.allHeaders,
      signedHeaders: verified.signedHeaders,
      peerIdentityKey: verified.peerIdentityKey,
      peerIdentityKeyHex: verified.peerIdentityKeyHex,
      verifiedCertificates: session?.verifiedCertificates ?? [],
      body: respBuf,
      bytes: async () => respBuf.slice(),
      text: async () => utf8Dec.decode(respBuf),
      json: async () => JSON.parse(utf8Dec.decode(respBuf)),
    };
  }

  authFetch.peer = authPeer;
  authFetch.handshake = handshake;
  authFetch.requestCertificates = requestCertificates;
  authFetch.clearSession = (originUrl) => {
    originToPeerHex.delete(new URL(originUrl).origin);
  };
  return authFetch;
}

/**
 * Create a server-side BRC-104 authenticated HTTP handler compatible with Node `http.createServer`.
 *
 * Handles `/.well-known/auth` (initialRequest, certificateRequest, certificateResponse)
 * via Bend OP 73, enforces duplicate `x-bsv-auth-*` rejection via OP 74 `parseRawHttpHeaders`,
 * verifies every signed HTTP request via OP 74, invokes `handler`, and signs every HTTP
 * response via OP 74.
 */
export function createAuthHttpHandler({
  peer = null,
  keys = null,
  runtime = null,
  entropy = null,
  clock = undefined,
  sessionTtl = 600n,
  maxClockSkew = 30n,
  requestedCertificates = null,
  onCertificatesRequested = null,
  onCertificatesVerified = null,
  authPath = '/.well-known/auth',
  requireCertificates = false,
  handler,
} = {}) {
  if (typeof handler !== 'function') {
    throw new WalletError('bad-argument', 'createAuthHttpHandler requires a handler function');
  }
  const authPeer = peer ?? createAuthPeer({
    keys,
    runtime,
    entropy,
    clock,
    sessionTtl,
    maxClockSkew,
    requestedCertificates,
    onCertificatesRequested,
    onCertificatesVerified,
  });

  async function handleHttp(req, res) {
    try {
      const bodyBytes = await readNodeRequestBody(req);
      const rawSource = Array.isArray(req.rawHeaders) ? req.rawHeaders : req.headers;

      let extracted;
      try {
        extracted = extractBrc104Headers(rawSource);
      } catch (err) {
        writeJson(res, 400, { error: err?.status ?? 'invalid-format', message: err?.message ?? 'invalid headers' });
        return;
      }

      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const method = String(req.method ?? 'GET').toUpperCase();

      // 1. /.well-known/auth handshake & certificate exchange endpoint (BRC-103 over HTTP)
      if (url.pathname === authPath && method === 'POST') {
        let msg;
        try {
          msg = deserializeAuthMessage(JSON.parse(utf8Dec.decode(bodyBytes)));
        } catch (err) {
          writeJson(res, 400, { error: err?.status ?? 'invalid-format', message: err?.message ?? 'invalid auth payload' });
          return;
        }
        try {
          if (msg.messageType === 'initialRequest') {
            const out = await authPeer.receiveInitialRequest(msg);
            writeJson(res, 200, serializeAuthMessage(out.message));
            return;
          }
          if (msg.messageType === 'certificateRequest') {
            const reqInfo = authPeer.receiveCertificateRequest(msg);
            let certs = [];
            if (typeof onCertificatesRequested === 'function') {
              const supplied = await onCertificatesRequested(reqInfo.requestedCertificates, {
                peerIdentityKey: reqInfo.peerIdentityKey,
              });
              if (Array.isArray(supplied)) certs = supplied;
            }
            const resp = authPeer.sendCertificateResponse({
              peerIdentityKey: reqInfo.peerIdentityKey,
              certificates: certs,
            });
            writeJson(res, 200, serializeAuthMessage(resp.message));
            return;
          }
          if (msg.messageType === 'certificateResponse') {
            const verified = await authPeer.receiveCertificateResponse(msg);
            writeJson(res, 200, {
              ok: true,
              peerIdentityKey: verified.peerIdentityKeyHex,
              verifiedCertificatesCount: verified.verifiedCertificates.length,
            });
            return;
          }
          writeJson(res, 400, { error: 'unsupported', message: `unsupported auth messageType: ${msg.messageType}` });
          return;
        } catch (err) {
          const code = err?.status === 'bad-argument' || err?.status === 'invalid-format' ? 400 : 401;
          writeJson(res, code, { error: err?.status ?? 'auth-failed', message: err?.message ?? 'auth failed' });
          return;
        }
      }

      // 2. Authenticated HTTP request verification via Bend OP 74
      if (!extracted.hasAuth) {
        writeJson(res, 401, { error: 'auth-failed', message: 'missing BRC-104 auth headers' });
        return;
      }

      let verifiedReq;
      try {
        verifiedReq = authPeer.verifyHttpRequest({
          auth: extracted.auth,
          requestId: extracted.auth.requestId,
          method,
          path: url.pathname,
          query: url.search || null,
          headers: extracted.appHeaders,
          body: bodyBytes.length > 0 ? bodyBytes : null,
        });
      } catch (err) {
        const code = err?.status === 'invalid-format' || err?.status === 'bad-argument' ? 400 : 401;
        writeJson(res, code, { error: err?.status ?? 'auth-failed', message: err?.message ?? 'request verification failed' });
        return;
      }

      const session = authPeer.getSession(verifiedReq.peerIdentityKey);
      const verifiedCertificates = session?.verifiedCertificates ?? [];
      if (requireCertificates && verifiedCertificates.length === 0) {
        writeJson(res, 403, { error: 'permission-denied', message: 'verified peer certificate required' });
        return;
      }

      // 3. Dispatch to application handler
      const reply = await handler({
        method,
        path: verifiedReq.signedPath,
        query: url.search || null,
        headers: extracted.appHeaders,
        signedHeaders: verifiedReq.signedHeaders,
        body: bodyBytes,
        bodyText: bodyBytes.length > 0 ? utf8Dec.decode(bodyBytes) : '',
        json: () => JSON.parse(utf8Dec.decode(bodyBytes)),
        peerIdentityKey: verifiedReq.peerIdentityKey,
        peerIdentityKeyHex: verifiedReq.peerIdentityKeyHex,
        verifiedCertificates,
        req,
      });

      const statusCode = reply?.status ?? 200;
      const replyBody = reply?.json !== undefined
        ? utf8Enc.encode(JSON.stringify(reply.json))
        : normalizeBodyBytes(reply?.body);
      const rawReplyHeaders = toRawHeaderList(reply?.headers);
      const parsedReply = walletCore.brc104.parseRawHttpHeaders(rawReplyHeaders);
      if (parsedReply.status !== 'ok') {
        throw new WalletError('invalid-format', 'handler returned invalid response headers');
      }
      const replyHeaders = parsedReply.headers.filter(([name]) => !name.toLowerCase().startsWith('x-bsv-auth-'));
      if (reply?.json !== undefined && !replyHeaders.some(([k]) => k.toLowerCase() === 'content-type')) {
        replyHeaders.push(['content-type', 'application/json']);
      }

      // 4. Sign HTTP response via Bend OP 74
      const signedResp = authPeer.signHttpResponse({
        peerIdentityKey: verifiedReq.peerIdentityKey,
        requestId: extracted.auth.requestId,
        statusCode,
        headers: replyHeaders,
        body: replyBody && replyBody.length > 0 ? replyBody : null,
      });
      const authHeaders = buildBrc104AuthHeaders(signedResp.auth);

      res.statusCode = statusCode;
      for (const [k, v] of replyHeaders) res.setHeader(k, v);
      for (const [k, v] of authHeaders) res.setHeader(k, v);
      if (replyBody) {
        res.setHeader('content-length', String(replyBody.length));
        res.end(replyBody);
      } else {
        res.end();
      }
    } catch (err) {
      if (!res.headersSent) {
        writeJson(res, 500, { error: err?.status ?? 'runtime-failed', message: err?.message ?? 'internal error' });
      }
    }
  }

  handleHttp.peer = authPeer;
  return handleHttp;
}
