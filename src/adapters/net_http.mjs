import { bytesToHex, hexToBytes } from '../runtime/header_store.mjs';

export { bytesToHex, hexToBytes };

export class PeerHttpError extends Error {
  constructor(message, { statusCode = 0, code = 'HTTP_ERROR', url = '', bodyText = '', retryable = false, retryAfter = null } = {}) {
    super(message);
    this.name = 'PeerHttpError';
    this.statusCode = statusCode;
    this.code = code;
    this.url = url;
    this.bodyText = bodyText;
    this.retryable = retryable;
    this.retryAfter = retryAfter;
  }
}

export function isRetryableHttpStatus(status) {
  return status === 408 || status === 429 || status >= 500;
}

export function safeParseJson(text, url = '') {
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new PeerHttpError(`Malformed JSON from ${url || 'peer'}: ${err instanceof Error ? err.message : String(err)}`, {
      statusCode: 200,
      code: 'MALFORMED_JSON',
      url,
      bodyText: String(text).slice(0, 256),
      retryable: true,
    });
  }
}

export function reverseBytes(bytes) {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; ++i) {
    out[i] = bytes[bytes.length - 1 - i];
  }
  return out;
}

export function reverseHex(hex) {
  return bytesToHex(reverseBytes(hexToBytes(String(hex).trim())));
}

export function toWireHex(internalHex, order = 'display') {
  const clean = String(internalHex).trim().toLowerCase();
  return order === 'display' && clean.length === 64 ? reverseHex(clean) : clean;
}

export function fromWireHex(wireHex, order = 'display') {
  const clean = String(wireHex).trim().toLowerCase();
  return order === 'display' && clean.length === 64 ? reverseHex(clean) : clean;
}

export function stripTrailingSlash(url) {
  return String(url).replace(/\/+$/, '');
}

/**
 * Parse a raw 80-byte block header from Uint8Array, 160-char hex string,
 * or structured JSON header object ({ version, previousHash/prevHash/prevBlock, merkleRoot, time/timestamp, bits, nonce }).
 */
export function decodeHeader80(input) {
  if (input instanceof Uint8Array) {
    if (input.length !== 80) {
      throw new PeerHttpError(`Expected 80-byte header, got ${input.length}`, { code: 'MALFORMED_HEADER' });
    }
    return input.slice();
  }
  if (typeof input === 'string') {
    const clean = input.trim();
    if (clean.length !== 160) {
      throw new PeerHttpError(`Expected 160-char header hex, got ${clean.length}`, { code: 'MALFORMED_HEADER' });
    }
    return hexToBytes(clean);
  }
  if (input && typeof input === 'object') {
    const rawHex = input.rawHeader ?? input.headerHex ?? input.hex ?? (typeof input.header === 'string' ? input.header : null);
    if (typeof rawHex === 'string') return decodeHeader80(rawHex);
    if (input.header instanceof Uint8Array) return decodeHeader80(input.header);

    const prevHex = input.previousHash ?? input.prevHash ?? input.prevBlock ?? input.previousblockhash;
    const rootHex = input.merkleRoot ?? input.merkleroot;
    const version = Number(input.version);
    const time = Number(input.time ?? input.timestamp);
    const bitsRaw = input.bits;
    const bits = typeof bitsRaw === 'string' ? parseInt(bitsRaw, 16) : Number(bitsRaw);
    const nonce = Number(input.nonce);
    if (typeof prevHex === 'string' && prevHex.length === 64
        && typeof rootHex === 'string' && rootHex.length === 64
        && Number.isInteger(version) && Number.isInteger(time)
        && Number.isInteger(bits) && Number.isInteger(nonce)) {
      const hdr = new Uint8Array(80);
      const dv = new DataView(hdr.buffer);
      dv.setUint32(0, version >>> 0, true);
      // JSON APIs normally return display-order (big-endian) hashes; reverse to internal wire order
      // unless explicitly marked internalOrder: true.
      const prevBytes = hexToBytes(prevHex);
      const rootBytes = hexToBytes(rootHex);
      hdr.set(input.internalOrder ? prevBytes : reverseBytes(prevBytes), 4);
      hdr.set(input.internalOrder ? rootBytes : reverseBytes(rootBytes), 36);
      dv.setUint32(68, time >>> 0, true);
      dv.setUint32(72, bits >>> 0, true);
      dv.setUint32(76, nonce >>> 0, true);
      return hdr;
    }
  }
  throw new PeerHttpError('Unable to decode 80-byte block header from peer payload', { code: 'MALFORMED_HEADER' });
}

/**
 * Translate vendor status strings (ARC, Arcade, 1sat-stack, BSV P2P) strictly inside
 * adapters into the normalized TxLifecycleStatus contract.
 */
export function normalizeVendorStatus(rawStatus, httpStatus = 200) {
  const s = String(rawStatus ?? '').trim().toUpperCase();
  if (s === 'DOUBLE_SPEND_ATTEMPTED' || s === 'DOUBLE_SPEND' || httpStatus === 462) {
    return { status: 'double-spent', accepted: false };
  }
  if (s === 'INVALID' || s === 'MALFORMED' || httpStatus === 461 || httpStatus === 467) {
    return { status: 'invalid', accepted: false };
  }
  if (s === 'REJECTED' || s === 'REJECTED_BY_NETWORK' || s === 'ORPHANED'
      || (httpStatus >= 400 && httpStatus < 500 && httpStatus !== 408 && httpStatus !== 429 && httpStatus !== 404)) {
    return { status: 'rejected', accepted: false };
  }
  if (s === 'MINED' || s === 'CONFIRMED' || s === 'IMMUTABLE' || s === 'MINED_IN_STALE_BLOCK') {
    return { status: 'completed', accepted: true };
  }
  if (
    s === 'ACCEPTED' || s === 'ACCEPTED_BY_NETWORK' || s === 'SEEN_ON_NETWORK'
    || s === 'ANNOUNCED_TO_NETWORK' || s === 'STORED' || s === 'QUEUED'
    || s === 'RECEIVED' || s === 'SENT_TO_NETWORK' || s === 'SEEN_IN_ORPHAN_MEMPOOL'
  ) {
    return { status: 'unproven', accepted: true };
  }
  if (httpStatus >= 200 && httpStatus < 300 && s === '') {
    return { status: 'unproven', accepted: true };
  }
  return { status: 'unknown', accepted: false };
}

export function extractOptionalBump(payload) {
  if (!payload || typeof payload !== 'object') return null;
  const raw = payload.merklePath ?? payload.merkle_path ?? payload.bump ?? payload.proof;
  if (raw instanceof Uint8Array && raw.length > 0) return raw.slice();
  if (typeof raw === 'string' && raw.trim().length > 0 && raw.trim().length % 2 === 0 && /^[0-9a-fA-F]+$/.test(raw.trim())) {
    return hexToBytes(raw.trim());
  }
  return null;
}

export function extractCompetingTxs(payload) {
  if (!payload || typeof payload !== 'object') return [];
  const list = payload.competingTxs ?? payload.competing_txs;
  if (!Array.isArray(list)) return [];
  return list.map((x) => String(x));
}

/**
 * Parse binary or hex HTTP response body into Uint8Array.
 */
export async function readBinaryOrHexBody(res, url) {
  const ct = String(res.headers?.get?.('content-type') ?? '').toLowerCase();
  if (ct.includes('application/json')) {
    const text = await res.text();
    const json = safeParseJson(text, url);
    if (typeof json === 'string') return hexToBytes(json.trim());
    const hex = json.rawTx ?? json.rawtx ?? json.hex ?? json.bump ?? json.merklePath ?? json.proof;
    if (typeof hex === 'string') return hexToBytes(hex.trim());
    throw new PeerHttpError(`Unexpected JSON binary payload from ${url}`, {
      statusCode: res.status, code: 'MALFORMED_JSON', url,
    });
  }
  if (ct.includes('text/plain')) {
    const text = (await res.text()).trim();
    return hexToBytes(text);
  }
  const ab = await res.arrayBuffer();
  const bytes = new Uint8Array(ab);
  // Some servers send ASCII hex without text/plain content-type; detect pure hex only if caller asks?
  // Keep binary authoritative unless content-type was text/plain or json.
  return bytes;
}

/**
 * Zero-dependency fetch()-based SSE client with automatic reconnect & Last-Event-ID.
 * Works identically in Node.js 20+ and modern Browsers / Web Workers / Extensions.
 */
export function connectSseStream({
  url,
  headers = {},
  fetchImpl = globalThis.fetch,
  onEvent,
  onError = () => {},
  initialReconnectMs = 50,
  maxReconnectMs = 2000,
  maxReconnects = Infinity,
}) {
  let closed = false;
  let controller = null;
  let reconnectTimer = null;
  let attempts = 0;
  let lastEventId = null;

  const scheduleReconnect = () => {
    if (closed || attempts >= maxReconnects) return;
    const delay = Math.min(initialReconnectMs * (2 ** attempts), maxReconnectMs);
    attempts += 1;
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (!closed) void runLoop();
    }, delay);
  };

  const dispatchFrame = (frameLines) => {
    let eventName = 'message';
    let id = null;
    const dataLines = [];
    for (const line of frameLines) {
      if (!line || line.startsWith(':')) continue;
      const colon = line.indexOf(':');
      const field = colon === -1 ? line : line.slice(0, colon);
      let value = colon === -1 ? '' : line.slice(colon + 1);
      if (value.startsWith(' ')) value = value.slice(1);
      if (field === 'event') eventName = value;
      else if (field === 'data') dataLines.push(value);
      else if (field === 'id') id = value;
    }
    if (id !== null) lastEventId = id;
    if (dataLines.length > 0) {
      onEvent({ event: eventName, data: dataLines.join('\n'), id: lastEventId });
    }
  };

  const runLoop = async () => {
    if (closed) return;
    controller = new AbortController();
    const reqHeaders = { accept: 'text/event-stream', ...headers };
    if (lastEventId !== null) reqHeaders['last-event-id'] = lastEventId;
    try {
      const res = await fetchImpl(url, {
        method: 'GET',
        headers: reqHeaders,
        signal: controller.signal,
      });
      if (!res.ok) {
        const bodyText = await res.text().catch(() => '');
        throw new PeerHttpError(`SSE connect failed (${res.status}) at ${url}`, {
          statusCode: res.status,
          code: 'SSE_HTTP_ERROR',
          url,
          bodyText,
          retryable: isRetryableHttpStatus(res.status),
        });
      }
      if (!res.body || typeof res.body.getReader !== 'function') {
        throw new PeerHttpError(`SSE response has no readable stream at ${url}`, {
          statusCode: res.status, code: 'SSE_NO_STREAM', url, retryable: true,
        });
      }

      attempts = 0; // Connected cleanly -> reset backoff!
      const reader = res.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let buffer = '';
      let frameLines = [];

      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        for (;;) {
          const nl = buffer.indexOf('\n');
          if (nl === -1) break;
          let line = buffer.slice(0, nl);
          buffer = buffer.slice(nl + 1);
          if (line.endsWith('\r')) line = line.slice(0, -1);
          if (line === '') {
            if (frameLines.length > 0) {
              dispatchFrame(frameLines);
              frameLines = [];
            }
          } else {
            frameLines.push(line);
          }
        }
      }
      // Flush trailing frame on EOF if present
      if (buffer.length > 0) {
        frameLines.push(buffer.endsWith('\r') ? buffer.slice(0, -1) : buffer);
      }
      if (frameLines.length > 0) {
        dispatchFrame(frameLines);
      }
      if (!closed) scheduleReconnect();
    } catch (err) {
      if (closed || err?.name === 'AbortError') return;
      onError(err);
      if (err instanceof PeerHttpError && !err.retryable && err.statusCode >= 400 && err.statusCode < 500) {
        return; // Permanent 4xx auth/not-found error: do not spin infinitely.
      }
      scheduleReconnect();
    }
  };

  void runLoop();

  return () => {
    closed = true;
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (controller) {
      try { controller.abort(); } catch {}
      controller = null;
    }
  };
}
