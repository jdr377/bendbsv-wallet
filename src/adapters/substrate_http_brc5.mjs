// BRC-5 HTTP Wallet Communications Substrate (JSON default port 3321 / secure 2121
// and Binary default port 3301). Every protocol route, method, content-type, port,
// and header-hygiene decision is delegated upstream to pure Bend (@bendbsv/core).

import http from 'node:http';
import {
  brc5DefaultPorts,
  brc5ValidateHttpRequest,
  brc56CallNameOfCode,
  brc56ValidateError,
} from '@bendbsv/core/consumer';

export const BRC5_DEFAULT_BINARY_PORT = 3301;
export const BRC5_DEFAULT_JSON_PORT = 3321;
export const BRC5_SECURE_JSON_PORT = 2121;

const MAX_JSON_BODY_BYTES = 16 * 1024 * 1024;

function faultStatusCode(fault) {
  switch (fault) {
    case 'invalid:method': return 405;
    case 'invalid:content-type': return 415;
    case 'invalid:route': return 404;
    case 'invalid:origin': return 403;
    default: return 400;
  }
}

function sendJsonError(res, httpStatus, code, description) {
  const safeCode = String(code || 'ERR_WALLET');
  const safeDesc = String(description || 'Wallet request failed.');
  const chk = brc56ValidateError({ status: 'error', code: safeCode, description: safeDesc });
  const payload = chk.status === 'ok' && chk.valid
    ? { status: 'error', code: safeCode, description: safeDesc }
    : { status: 'error', code: 'ERR_WALLET', description: 'Wallet request failed.' };
  const body = JSON.stringify(payload);
  res.writeHead(httpStatus, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
  });
  res.end(body);
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Request body exceeds limit.'), { httpStatus: 413, code: 'ERR_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function headerStr(value) {
  if (Array.isArray(value)) return value.join(', ');
  return typeof value === 'string' ? value : '';
}

/**
 * Create a BRC-5 JSON Wallet API HTTP handler (`POST /<BRC-100 methodName>`,
 * `application/json`, default port 3321 / secure 2121).
 *
 * All route, HTTP method, content-type, and Origin/Originator hygiene checks
 * execute in pure Bend via `brc5ValidateHttpRequest`.
 */
export function createBrc5JsonHandler({
  dispatch,
  allowMissingOrigin = false,
  checkOrigin = null,
  maxBodyBytes = MAX_JSON_BODY_BYTES,
}) {
  if (typeof dispatch !== 'function') {
    throw new TypeError('createBrc5JsonHandler requires a dispatch(method, args, originator) function');
  }
  return async function brc5JsonHandler(req, res) {
    const method = String(req.method || '');
    const path = String(req.url || '');
    const contentType = headerStr(req.headers?.['content-type']);
    const origin = headerStr(req.headers?.origin);
    const originator = headerStr(req.headers?.originator);

    const validated = brc5ValidateHttpRequest({
      substrate: 'json',
      method,
      path,
      contentType,
      origin,
      originator,
    });
    if (validated.status !== 'ok') {
      sendJsonError(res, 400, 'ERR_INVALID_REQUEST', 'Malformed BRC-5 HTTP request.');
      return;
    }
    if (!validated.valid) {
      sendJsonError(res, faultStatusCode(validated.fault), 'ERR_BRC5_REJECTED', `BRC-5 rejected request: ${validated.fault}.`);
      return;
    }

    const effectiveOrigin = origin || originator;
    if (!effectiveOrigin && !allowMissingOrigin) {
      sendJsonError(res, 403, 'ERR_ORIGIN_REQUIRED', 'Origin or Originator header is required.');
      return;
    }
    if (checkOrigin && !checkOrigin(effectiveOrigin)) {
      sendJsonError(res, 403, 'ERR_ORIGIN_FORBIDDEN', 'Origin is not authorized for this wallet.');
      return;
    }

    const nameRes = brc56CallNameOfCode(validated.callCode);
    if (nameRes.status !== 'ok') {
      sendJsonError(res, 404, 'ERR_UNKNOWN_METHOD', 'Unknown BRC-100 wallet method.');
      return;
    }

    let args;
    try {
      const raw = await readBody(req, maxBodyBytes);
      const text = raw.toString('utf8').trim();
      args = text.length === 0 ? {} : JSON.parse(text);
      if (!args || typeof args !== 'object' || Array.isArray(args)) {
        sendJsonError(res, 400, 'ERR_INVALID_PARAMS', 'BRC-5 JSON request body must be a JSON object.');
        return;
      }
    } catch (error) {
      sendJsonError(res, error?.httpStatus || 400, error?.code || 'ERR_INVALID_JSON', error?.message || 'Invalid JSON body.');
      return;
    }

    try {
      const result = await dispatch(nameRes.name, args, effectiveOrigin);
      const body = JSON.stringify(result ?? {});
      res.writeHead(200, {
        'content-type': 'application/json; charset=utf-8',
        'content-length': Buffer.byteLength(body),
      });
      res.end(body);
    } catch (error) {
      const code = error?.code !== undefined ? String(error.code) : 'ERR_WALLET_CALL';
      const desc = error?.description || error?.message || 'Wallet operation failed.';
      sendJsonError(res, 400, code, desc);
    }
  };
}

export function createBrc5JsonServer({
  dispatch,
  host = '127.0.0.1',
  port = BRC5_DEFAULT_JSON_PORT,
  allowMissingOrigin = false,
  checkOrigin = null,
}) {
  const handler = createBrc5JsonHandler({ dispatch, allowMissingOrigin, checkOrigin });
  const server = http.createServer(handler);
  return {
    server,
    start() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          server.off('error', reject);
          const addr = server.address();
          resolve({ host, port: addr.port, baseUrl: `http://${host}:${addr.port}` });
        });
      });
    },
    close() {
      return new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    },
  };
}

/**
 * Create a BRC-5 JSON HTTP wallet client (default baseUrl `http://localhost:3321`).
 */
export function createBrc5JsonClient({
  baseUrl,
  origin = '',
  originator = '',
  fetchImpl = globalThis.fetch,
} = {}) {
  const ports = brc5DefaultPorts('json');
  const resolvedBase = (baseUrl || `http://localhost:${ports.status === 'ok' ? ports.defaultPort : BRC5_DEFAULT_JSON_PORT}`).replace(/\/+$/, '');
  return {
    baseUrl: resolvedBase,
    async call(method, args = {}) {
      if (!args || typeof args !== 'object' || Array.isArray(args)) {
        throw Object.assign(new Error('BRC-5 JSON arguments must be a plain object.'), { code: 'ERR_INVALID_PARAMS' });
      }
      const path = `/${method}`;
      const check = brc5ValidateHttpRequest({
        substrate: 'json',
        method: 'POST',
        path,
        contentType: 'application/json',
        origin,
        originator,
      });
      if (check.status !== 'ok' || !check.valid) {
        throw Object.assign(new Error(`BRC-5 rejected outbound JSON request: ${check.fault || check.status}`), {
          code: 'ERR_BRC5_INVALID_REQUEST',
          fault: check.fault || check.status,
        });
      }
      const headers = { 'content-type': 'application/json' };
      if (origin) headers.origin = origin;
      if (originator) headers.originator = originator;
      const resp = await fetchImpl(`${resolvedBase}${path}`, {
        method: 'POST',
        headers,
        body: JSON.stringify(args),
      });
      const data = await resp.json();
      if (!resp.ok || data?.status === 'error') {
        const err = new Error(data?.description || `BRC-5 HTTP error ${resp.status}`);
        err.code = data?.code ?? resp.status;
        err.status = 'error';
        err.description = data?.description || err.message;
        throw err;
      }
      return data;
    },
  };
}

/**
 * Create a BRC-5 Binary wallet wire HTTP client (default baseUrl `http://localhost:3301`).
 */
export function createBrc5BinaryClient({
  baseUrl,
  origin = '',
  fetchImpl = globalThis.fetch,
} = {}) {
  const ports = brc5DefaultPorts('binary');
  const resolvedBase = (baseUrl || `http://localhost:${ports.status === 'ok' ? ports.defaultPort : BRC5_DEFAULT_BINARY_PORT}`).replace(/\/+$/, '');
  return {
    baseUrl: resolvedBase,
    async callRaw(method, bodyBytes = new Uint8Array(0)) {
      if (!(bodyBytes instanceof Uint8Array)) {
        throw Object.assign(new Error('BRC-5 binary request body must be a Uint8Array.'), { code: 'ERR_INVALID_PARAMS' });
      }
      const path = `/${method}`;
      const check = brc5ValidateHttpRequest({
        substrate: 'binary',
        method: 'POST',
        path,
        contentType: 'application/octet-stream',
        origin,
        originator: '',
      });
      if (check.status !== 'ok' || !check.valid) {
        throw Object.assign(new Error(`BRC-5 rejected outbound binary request: ${check.fault || check.status}`), {
          code: 'ERR_BRC5_INVALID_REQUEST',
          fault: check.fault || check.status,
        });
      }
      const headers = { 'content-type': 'application/octet-stream' };
      if (origin) headers.origin = origin;
      const resp = await fetchImpl(`${resolvedBase}${path}`, {
        method: 'POST',
        headers,
        body: bodyBytes,
      });
      const buf = new Uint8Array(await resp.arrayBuffer());
      if (!resp.ok) {
        throw Object.assign(new Error(`BRC-5 binary HTTP error ${resp.status}`), { httpStatus: resp.status, body: buf });
      }
      return buf;
    },
  };
}
