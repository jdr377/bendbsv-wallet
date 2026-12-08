import * as consumer from '@bendbsv/core/consumer';
import {
  PeerHttpError,
  bytesToHex,
  hexToBytes,
  stripTrailingSlash,
  safeParseJson,
  isRetryableHttpStatus,
  decodeHeader80,
  normalizeVendorStatus,
  extractOptionalBump,
  extractCompetingTxs,
  readBinaryOrHexBody,
  connectSseStream,
} from './net_http.mjs';

function makeAuthHeaders(apiKey, extra = {}) {
  const h = { ...extra };
  if (apiKey) h.authorization = `Bearer ${apiKey}`;
  return h;
}

function parseTipPayload(json, url) {
  if (!json || typeof json !== 'object') {
    throw new PeerHttpError(`Invalid tip JSON from ${url}`, { code: 'MALFORMED_JSON', url });
  }
  const heightRaw = json.height ?? json.blockHeight ?? json.blocks;
  if (heightRaw === undefined || heightRaw === null) {
    throw new PeerHttpError(`Tip JSON missing height from ${url}`, { code: 'MALFORMED_JSON', url });
  }
  const height = BigInt(heightRaw);
  let header = null;
  try {
    if (json.rawHeader || json.headerHex || json.hex || json.header || json.merkleRoot || json.merkleroot) {
      header = decodeHeader80(json);
    }
  } catch {
    header = null;
  }
  const hashStr = json.hash ?? json.headerId ?? json.headerIdHex ?? json.blockHash;
  return {
    height,
    headerIdHex: typeof hashStr === 'string' ? hashStr.toLowerCase() : undefined,
    header: header ?? undefined,
  };
}

function parseBroadcastPayload(json, fallbackTxidHex, httpStatus) {
  const rawStatus = json?.txStatus ?? json?.status ?? json?.title ?? '';
  const { status, accepted } = normalizeVendorStatus(rawStatus, httpStatus);
  const txidHex = typeof json?.txid === 'string' && json.txid.length === 64
    ? json.txid.toLowerCase()
    : fallbackTxidHex;
  const blockHeight = json?.blockHeight != null ? BigInt(json.blockHeight) : null;
  const blockHashHex = typeof json?.blockHash === 'string' ? json.blockHash.toLowerCase() : null;
  const merklePathBytes = extractOptionalBump(json);
  const competingTxs = extractCompetingTxs(json);
  const detail = json?.extraInfo ?? json?.detail ?? json?.error?.message ?? undefined;

  return {
    accepted,
    txidHex,
    status,
    competingTxs,
    blockHashHex,
    blockHeight,
    merklePathBytes,
    rawStatus: rawStatus ? String(rawStatus) : undefined,
    detail: detail ? String(detail) : undefined,
  };
}

/**
 * Vendor-isolated 1sat-stack peer adapter implementing:
 *   - HeaderSync   (/chaintracks/tip, /chaintracks/headers, SSE /chaintracks/tip/stream)
 *   - Broadcaster  (POST /arcade/tx, GET /arcade/tx/{txid}, SSE /arcade/events/{token})
 *   - ProofSource  (GET /beef/{txid}/proof, GET /beef/{txid}/tx)
 *   - ChainIndexer (GET /owner/{owner}/txos, POST /txo/spends)
 *
 * All returned headers and BUMPs are untrusted hints verified locally by @bendbsv/core.
 */
export function create1SatStackPeer({
  baseUrl,
  apiKey = null,
  callbackToken = null,
  callbackUrl = null,
  broadcastPath = '/arcade/tx',
  fetchImpl = globalThis.fetch,
  sseOptions = {},
  onSseError = () => {},
} = {}) {
  if (!baseUrl) {
    throw new Error('create1SatStackPeer requires { baseUrl }');
  }
  const root = stripTrailingSlash(baseUrl);
  const bcastPath = broadcastPath.startsWith('/') ? broadcastPath : `/${broadcastPath}`;

  async function fetchJson(url, init = {}) {
    const res = await fetchImpl(url, {
      ...init,
      headers: makeAuthHeaders(apiKey, init.headers),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new PeerHttpError(`1sat-stack HTTP ${res.status} for ${url}`, {
        statusCode: res.status,
        code: 'HTTP_ERROR',
        url,
        bodyText: text.slice(0, 512),
        retryable: isRetryableHttpStatus(res.status),
      });
    }
    return safeParseJson(text, url);
  }

  const headerSync = {
    async getTip() {
      const url = `${root}/chaintracks/tip`;
      const json = await fetchJson(url);
      return parseTipPayload(json, url);
    },

    async getHeaders(fromHeight, count) {
      if (count <= 0) return [];
      const url = `${root}/chaintracks/headers?height=${fromHeight.toString()}&count=${count}`;
      const res = await fetchImpl(url, { headers: makeAuthHeaders(apiKey) });
      if (!res.ok) {
        const bodyText = await res.text().catch(() => '');
        throw new PeerHttpError(`1sat-stack headers HTTP ${res.status} for ${url}`, {
          statusCode: res.status,
          code: 'HTTP_ERROR',
          url,
          bodyText: bodyText.slice(0, 512),
          retryable: isRetryableHttpStatus(res.status),
        });
      }
      const ct = String(res.headers?.get?.('content-type') ?? '').toLowerCase();
      if (ct.includes('application/octet-stream')) {
        const buf = new Uint8Array(await res.arrayBuffer());
        if (buf.length % 80 !== 0) {
          throw new PeerHttpError(`1sat-stack returned ${buf.length} header bytes (not multiple of 80)`, {
            statusCode: res.status, code: 'MALFORMED_HEADER', url,
          });
        }
        const out = [];
        for (let off = 0; off < buf.length; off += 80) {
          out.push(buf.slice(off, off + 80));
        }
        return out;
      }
      const text = await res.text();
      if (ct.includes('text/plain')) {
        const clean = text.trim();
        if (clean.length === 0) return [];
        const buf = hexToBytes(clean);
        if (buf.length % 80 !== 0) {
          throw new PeerHttpError(`1sat-stack text header hex not multiple of 80 bytes`, {
            statusCode: res.status, code: 'MALFORMED_HEADER', url,
          });
        }
        const out = [];
        for (let off = 0; off < buf.length; off += 80) out.push(buf.slice(off, off + 80));
        return out;
      }
      const json = safeParseJson(text, url);
      const list = Array.isArray(json) ? json : (Array.isArray(json?.headers) ? json.headers : null);
      if (!list) {
        throw new PeerHttpError(`Unexpected headers JSON shape from ${url}`, {
          statusCode: res.status, code: 'MALFORMED_JSON', url,
        });
      }
      return list.map((item) => decodeHeader80(item));
    },

    subscribeTips(onTip) {
      const url = `${root}/chaintracks/tip/stream`;
      return connectSseStream({
        url,
        headers: makeAuthHeaders(apiKey),
        fetchImpl,
        ...sseOptions,
        onError: onSseError,
        onEvent(ev) {
          try {
            const parsed = safeParseJson(ev.data, url);
            onTip(parseTipPayload(parsed, url));
          } catch (err) {
            onSseError(err);
          }
        },
      });
    },
  };

  const broadcaster = {
    async broadcast(signedTx, options = {}) {
      const payload = options.beef instanceof Uint8Array && options.beef.length > 0
        ? options.beef
        : signedTx;
      const computed = consumer.hash256(signedTx);
      const fallbackTxidHex = computed.status === 'ok' ? bytesToHex(computed.digest) : '';

      const url = `${root}${bcastPath}`;
      const headers = makeAuthHeaders(apiKey, { 'content-type': 'application/octet-stream' });
      const cbUrl = options.callbackUrl ?? callbackUrl;
      const cbTok = options.callbackToken ?? callbackToken;
      if (cbUrl) headers['x-callbackurl'] = cbUrl;
      if (cbTok) headers['x-callbacktoken'] = cbTok;
      if (options.waitForStatus) headers['x-waitfor'] = options.waitForStatus;

      const res = await fetchImpl(url, {
        method: 'POST',
        headers,
        body: payload,
      });
      const text = await res.text();

      if (res.status >= 500 || res.status === 429 || res.status === 408) {
        throw new PeerHttpError(`1sat-stack broadcast transient HTTP ${res.status}`, {
          statusCode: res.status,
          code: 'HTTP_ERROR',
          url,
          bodyText: text.slice(0, 512),
          retryable: true,
        });
      }

      const json = text.trim() ? safeParseJson(text, url) : {};
      return parseBroadcastPayload(json, fallbackTxidHex, res.status);
    },

    async getStatus(txidHex) {
      const norm = String(txidHex).toLowerCase();
      const url = `${root}/arcade/tx/${norm}`;
      const res = await fetchImpl(url, { headers: makeAuthHeaders(apiKey) });
      if (res.status === 404) {
        return { txidHex: norm, status: 'unknown', detail: 'not found' };
      }
      const text = await res.text();
      if (!res.ok) {
        throw new PeerHttpError(`1sat-stack status HTTP ${res.status} for ${url}`, {
          statusCode: res.status,
          code: 'HTTP_ERROR',
          url,
          bodyText: text.slice(0, 512),
          retryable: isRetryableHttpStatus(res.status),
        });
      }
      const json = safeParseJson(text, url);
      const parsed = parseBroadcastPayload(json, norm, res.status);
      return {
        txidHex: parsed.txidHex,
        status: parsed.status,
        blockHashHex: parsed.blockHashHex,
        blockHeight: parsed.blockHeight,
        merklePathBytes: parsed.merklePathBytes,
        competingTxs: parsed.competingTxs,
        rawStatus: parsed.rawStatus,
        detail: parsed.detail,
      };
    },

    ...(callbackToken
      ? {
          subscribeStatuses(onStatus) {
            const url = `${root}/arcade/events/${encodeURIComponent(callbackToken)}`;
            return connectSseStream({
              url,
              headers: makeAuthHeaders(apiKey),
              fetchImpl,
              ...sseOptions,
              onError: onSseError,
              onEvent(ev) {
                try {
                  const json = safeParseJson(ev.data, url);
                  const parsed = parseBroadcastPayload(json, '', 200);
                  if (parsed.txidHex) {
                    onStatus({
                      txidHex: parsed.txidHex,
                      status: parsed.status,
                      blockHashHex: parsed.blockHashHex,
                      blockHeight: parsed.blockHeight,
                      merklePathBytes: parsed.merklePathBytes,
                      competingTxs: parsed.competingTxs,
                      rawStatus: parsed.rawStatus,
                      detail: parsed.detail,
                    });
                  }
                } catch (err) {
                  onSseError(err);
                }
              },
            });
          },
        }
      : {}),
  };

  const proofSource = {
    async getMerklePath(txidHex) {
      const norm = String(txidHex).toLowerCase();
      const url = `${root}/beef/${norm}/proof`;
      const res = await fetchImpl(url, { headers: makeAuthHeaders(apiKey) });
      if (res.status === 404) return null;
      if (!res.ok) {
        const bodyText = await res.text().catch(() => '');
        throw new PeerHttpError(`1sat-stack proof HTTP ${res.status} for ${url}`, {
          statusCode: res.status,
          code: 'HTTP_ERROR',
          url,
          bodyText: bodyText.slice(0, 512),
          retryable: isRetryableHttpStatus(res.status),
        });
      }
      const bumpBytes = await readBinaryOrHexBody(res, url);
      return bumpBytes.length > 0 ? { bumpBytes } : null;
    },

    async getRawTx(txidHex) {
      const norm = String(txidHex).toLowerCase();
      const url = `${root}/beef/${norm}/tx`;
      const res = await fetchImpl(url, { headers: makeAuthHeaders(apiKey) });
      if (res.status === 404) return null;
      if (!res.ok) {
        const bodyText = await res.text().catch(() => '');
        throw new PeerHttpError(`1sat-stack raw tx HTTP ${res.status} for ${url}`, {
          statusCode: res.status,
          code: 'HTTP_ERROR',
          url,
          bodyText: bodyText.slice(0, 512),
          retryable: isRetryableHttpStatus(res.status),
        });
      }
      const raw = await readBinaryOrHexBody(res, url);
      return raw.length > 0 ? raw : null;
    },
  };

  const chainIndexer = {
    async getUtxosByScriptHash(ownerOrScriptHash) {
      const url = `${root}/owner/${encodeURIComponent(ownerOrScriptHash)}/txos`;
      const res = await fetchImpl(url, { headers: makeAuthHeaders(apiKey) });
      if (res.status === 404) return [];
      if (!res.ok) {
        const bodyText = await res.text().catch(() => '');
        throw new PeerHttpError(`1sat-stack txos HTTP ${res.status} for ${url}`, {
          statusCode: res.status,
          code: 'HTTP_ERROR',
          url,
          bodyText: bodyText.slice(0, 512),
          retryable: isRetryableHttpStatus(res.status),
        });
      }
      const ct = String(res.headers?.get?.('content-type') ?? '').toLowerCase();
      const normalizeRow = (row) => {
        const op = String(row.outpoint ?? '');
        const sep = op.includes('.') ? '.' : '_';
        const [opTxid, opVout] = op.includes(sep) ? op.split(sep) : [row.txid ?? '', row.vout ?? 0];
        return {
          txidHex: String(opTxid).toLowerCase(),
          vout: Number(opVout),
          satoshis: BigInt(row.satoshis ?? row.sats ?? 0),
          blockHeight: row.height != null ? BigInt(row.height) : null,
          lockingScript: typeof row.script === 'string' ? hexToBytes(row.script) : null,
        };
      };
      if (ct.includes('text/event-stream')) {
        const text = await res.text();
        const rows = [];
        let curEvent = 'message';
        for (const rawLine of text.split(/\r?\n/)) {
          if (rawLine.startsWith('event:')) curEvent = rawLine.slice(6).trim();
          else if (rawLine.startsWith('data:') && (curEvent === 'txo' || curEvent === 'message')) {
            const payload = rawLine.slice(5).trim();
            if (payload) {
              const obj = safeParseJson(payload, url);
              if (obj && (obj.outpoint || obj.txid)) rows.push(normalizeRow(obj));
            }
          } else if (rawLine === '') {
            curEvent = 'message';
          }
        }
        return rows;
      }
      const json = safeParseJson(await res.text(), url);
      if (!Array.isArray(json)) {
        throw new PeerHttpError(`Expected TXO array from ${url}`, { code: 'MALFORMED_JSON', url });
      }
      return json.map(normalizeRow);
    },

    async getSpends(outpoints) {
      if (!Array.isArray(outpoints) || outpoints.length === 0) return [];
      const url = `${root}/txo/spends`;
      const keys = outpoints.map((o) => `${String(o.txidHex).toLowerCase()}.${o.vout}`);
      const json = await fetchJson(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(keys),
      });
      return outpoints.map((o, i) => {
        const spendTxid = json?.[keys[i]] ?? null;
        return {
          txidHex: String(o.txidHex).toLowerCase(),
          vout: o.vout,
          spent: Boolean(spendTxid),
          spendingTxidHex: spendTxid ? String(spendTxid).toLowerCase() : null,
          spendingHeight: null,
        };
      });
    },
  };

  return { headerSync, broadcaster, proofSource, chainIndexer };
}
