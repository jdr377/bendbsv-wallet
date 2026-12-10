import * as consumer from '@bendbsv/core/consumer';
import {
  PeerHttpError,
  bytesToHex,
  toWireHex,
  fromWireHex,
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

function parseArcStatus(json, fallbackTxidHex, httpStatus, txidOrder = 'display') {
  const rawStatus = json?.txStatus ?? json?.status ?? json?.title ?? '';
  const { status, accepted } = normalizeVendorStatus(rawStatus, httpStatus);
  const txidHex = typeof json?.txid === 'string' && json.txid.length === 64
    ? fromWireHex(json.txid, txidOrder)
    : fallbackTxidHex;
  const blockHeight = json?.blockHeight != null ? BigInt(json.blockHeight) : null;
  const blockHashHex = typeof json?.blockHash === 'string' && json.blockHash.length === 64
    ? fromWireHex(json.blockHash, txidOrder)
    : null;
  const merklePathBytes = extractOptionalBump(json);
  const competingTxs = extractCompetingTxs(json).map((x) => (x.length === 64 ? fromWireHex(x, txidOrder) : x));
  const detail = json?.extraInfo ?? json?.detail ?? undefined;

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
 * Create a standalone HeaderSync adapter for either:
 *  - 'bhs' (BSV Block Headers Service: /api/v1/chain/tip/longest & /api/v1/chain/header/byHeight)
 *  - 'woc' (WhatsOnChain-compatible: /chain/info & /block/height/{h}/header/raw)
 */
function createHttpHeaderSync({
  headerServiceUrl,
  headerServiceMode = 'bhs',
  headerApiKey = null,
  fetchImpl = globalThis.fetch,
}) {
  const root = stripTrailingSlash(headerServiceUrl);

  async function fetchJson(url) {
    const res = await fetchImpl(url, { headers: makeAuthHeaders(headerApiKey) });
    const text = await res.text();
    if (!res.ok) {
      throw new PeerHttpError(`Header service HTTP ${res.status} for ${url}`, {
        statusCode: res.status,
        code: 'HTTP_ERROR',
        url,
        bodyText: text.slice(0, 512),
        retryable: isRetryableHttpStatus(res.status),
      });
    }
    return safeParseJson(text, url);
  }

  if (headerServiceMode === 'woc') {
    return {
      maxBatchSize: 1,
      async getTip() {
        const url = `${root}/chain/info`;
        const json = await fetchJson(url);
        if (json?.blocks == null) {
          throw new PeerHttpError(`WOC /chain/info missing blocks`, { code: 'MALFORMED_JSON', url });
        }
        return {
          height: BigInt(json.blocks),
          headerIdHex: typeof json.bestblockhash === 'string' && json.bestblockhash.length === 64
            ? fromWireHex(json.bestblockhash, 'display')
            : undefined,
        };
      },

      async getHeaders(fromHeight, count) {
        if (count <= 0) return [];
        const out = [];
        for (let i = 0; i < count; ++i) {
          const h = fromHeight + BigInt(i);
          const url = `${root}/block/height/${h.toString()}/header/raw`;
          const res = await fetchImpl(url, { headers: makeAuthHeaders(headerApiKey) });
          if (res.status === 404) break;
          if (!res.ok) {
            const bodyText = await res.text().catch(() => '');
            throw new PeerHttpError(`WOC header HTTP ${res.status} for ${url}`, {
              statusCode: res.status,
              code: 'HTTP_ERROR',
              url,
              bodyText: bodyText.slice(0, 512),
              retryable: isRetryableHttpStatus(res.status),
            });
          }
          const raw = await readBinaryOrHexBody(res, url);
          out.push(decodeHeader80(raw));
        }
        return out;
      },
    };
  }

  // Default: Block Headers Service (BHS)
  return {
    async getTip() {
      const url = `${root}/api/v1/chain/tip/longest`;
      const json = await fetchJson(url);
      const heightRaw = json?.height ?? json?.header?.height;
      if (heightRaw == null) {
        throw new PeerHttpError(`BHS tip JSON missing height`, { code: 'MALFORMED_JSON', url });
      }
      let header;
      try {
        header = decodeHeader80(json.header ?? json);
      } catch {
        header = undefined;
      }
      const hash = json?.header?.hash ?? json?.hash;
      let headerIdHex;
      if (header) {
        const hashed = consumer.hash256(header);
        if (hashed.status === 'ok') headerIdHex = bytesToHex(hashed.digest);
      }
      if (!headerIdHex && typeof hash === 'string' && hash.length === 64) {
        headerIdHex = fromWireHex(hash, 'display');
      }
      return {
        height: BigInt(heightRaw),
        headerIdHex,
        header,
      };
    },

    async getHeaders(fromHeight, count) {
      if (count <= 0) return [];
      const url = `${root}/api/v1/chain/header/byHeight?height=${fromHeight.toString()}&count=${count}`;
      const res = await fetchImpl(url, { headers: makeAuthHeaders(headerApiKey) });
      if (!res.ok) {
        const bodyText = await res.text().catch(() => '');
        throw new PeerHttpError(`BHS headers HTTP ${res.status} for ${url}`, {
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
          throw new PeerHttpError(`BHS returned ${buf.length} bytes (not multiple of 80)`, {
            statusCode: res.status, code: 'MALFORMED_HEADER', url,
          });
        }
        const out = [];
        for (let off = 0; off < buf.length; off += 80) out.push(buf.slice(off, off + 80));
        return out;
      }
      const json = safeParseJson(await res.text(), url);
      const arr = Array.isArray(json) ? json : (Array.isArray(json?.headers) ? json.headers : null);
      if (!arr) {
        throw new PeerHttpError(`Unexpected BHS headers JSON from ${url}`, { code: 'MALFORMED_JSON', url });
      }
      return arr.map((item) => decodeHeader80(item));
    },
  };
}

/**
 * Independent Direct ARC + Pluggable Header Feed peer adapter (zero 1sat-stack coupling).
 *
 * Implements:
 *   - Broadcaster (POST /v1/tx, GET /v1/tx/{txid}, optional SSE statusStreamUrl)
 *   - ProofSource (extracts BRC-74 merklePath from GET /v1/tx/{txid}; optional rawTxUrl)
 *   - HeaderSync  (injected HeaderSync OR Block Headers Service OR WhatsOnChain)
 */
export function createDirectArcPeer({
  arcUrl,
  apiKey = null,
  callbackUrl = null,
  callbackToken = null,
  statusStreamUrl = null,
  rawTxBaseUrl = null,
  headerSync: injectedHeaderSync = null,
  headerServiceUrl = null,
  headerServiceMode = 'bhs',
  headerApiKey = null,
  broadcastContentType = 'application/json',
  httpTxidOrder = 'display',
  fetchImpl = globalThis.fetch,
  sseOptions = {},
  onSseError = () => {},
} = {}) {
  if (!arcUrl) {
    throw new Error('createDirectArcPeer requires { arcUrl }');
  }
  const root = stripTrailingSlash(arcUrl);

  const broadcaster = {
    async broadcast(signedTx, options = {}) {
      const computed = consumer.hash256(signedTx);
      const fallbackTxidHex = computed.status === 'ok' ? bytesToHex(computed.digest) : '';
      const payload = options.beef instanceof Uint8Array && options.beef.length > 0
        ? options.beef
        : signedTx;

      const url = `${root}/v1/tx`;
      const isBinary = broadcastContentType === 'application/octet-stream';
      const headers = makeAuthHeaders(apiKey, {
        'content-type': isBinary ? 'application/octet-stream' : 'application/json',
      });
      const cbUrl = options.callbackUrl ?? callbackUrl;
      const cbTok = options.callbackToken ?? callbackToken;
      if (cbUrl) headers['x-callbackurl'] = cbUrl;
      if (cbTok) headers['x-callbacktoken'] = cbTok;
      if (options.waitForStatus) headers['x-waitfor'] = options.waitForStatus;

      const res = await fetchImpl(url, {
        method: 'POST',
        headers,
        body: isBinary ? payload : JSON.stringify({ rawTx: bytesToHex(payload) }),
      });
      const text = await res.text();

      if (res.status >= 500 || res.status === 429 || res.status === 408) {
        throw new PeerHttpError(`ARC broadcast transient HTTP ${res.status}`, {
          statusCode: res.status,
          code: 'HTTP_ERROR',
          url,
          bodyText: text.slice(0, 512),
          retryable: true,
        });
      }

      const json = text.trim() ? safeParseJson(text, url) : {};
      return parseArcStatus(json, fallbackTxidHex, res.status, httpTxidOrder);
    },

    async getStatus(txidHex) {
      const norm = String(txidHex).toLowerCase();
      const wireId = toWireHex(norm, httpTxidOrder);
      const url = `${root}/v1/tx/${wireId}`;
      const res = await fetchImpl(url, { headers: makeAuthHeaders(apiKey) });
      if (res.status === 404) {
        return { txidHex: norm, status: 'unknown', detail: 'not found' };
      }
      const text = await res.text();
      if (!res.ok) {
        throw new PeerHttpError(`ARC status HTTP ${res.status} for ${url}`, {
          statusCode: res.status,
          code: 'HTTP_ERROR',
          url,
          bodyText: text.slice(0, 512),
          retryable: isRetryableHttpStatus(res.status),
        });
      }
      const json = safeParseJson(text, url);
      const parsed = parseArcStatus(json, norm, res.status, httpTxidOrder);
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

    async getPolicy() {
      const url = `${root}/v1/policy`;
      const res = await fetchImpl(url, { headers: makeAuthHeaders(apiKey) });
      const text = await res.text();
      if (!res.ok) {
        throw new PeerHttpError(`ARC policy HTTP ${res.status} for ${url}`, {
          statusCode: res.status,
          code: 'HTTP_ERROR',
          url,
          bodyText: text.slice(0, 512),
          retryable: isRetryableHttpStatus(res.status),
        });
      }
      const json = safeParseJson(text, url);
      const policy = json?.policy ?? json ?? {};
      const feeObj = policy?.miningFee ?? {};
      const feeSats = Number(feeObj.satoshis ?? 100);
      const feeBytes = Number(feeObj.bytes ?? 1000);
      const satPerKb = feeBytes > 0 && Number.isFinite(feeSats) && feeSats > 0
        ? Math.ceil((feeSats * 1000) / feeBytes)
        : 100;
      const minOutRaw = policy.minOutputSatoshis ?? policy.dustLimit ?? null;
      return {
        satPerKb,
        minOutputSatoshis: minOutRaw != null ? BigInt(minOutRaw) : null,
        maxTxSize: policy.maxtxsizepolicy != null ? Number(policy.maxtxsizepolicy) : null,
        rawPolicy: policy,
      };
    },

    ...(statusStreamUrl
      ? {
          subscribeStatuses(onStatus) {
            return connectSseStream({
              url: statusStreamUrl,
              headers: makeAuthHeaders(apiKey),
              fetchImpl,
              ...sseOptions,
              onError: onSseError,
              onEvent(ev) {
                try {
                  const json = safeParseJson(ev.data, statusStreamUrl);
                  const parsed = parseArcStatus(json, '', 200, httpTxidOrder);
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
      const st = await broadcaster.getStatus(txidHex);
      if (st.merklePathBytes instanceof Uint8Array && st.merklePathBytes.length > 0) {
        return {
          bumpBytes: st.merklePathBytes,
          blockHeight: st.blockHeight ?? null,
          blockHashHex: st.blockHashHex ?? null,
        };
      }
      return null;
    },

    async getRawTx(txidHex) {
      if (!rawTxBaseUrl) return null;
      const wireId = toWireHex(txidHex, httpTxidOrder);
      const url = `${stripTrailingSlash(rawTxBaseUrl)}/tx/${wireId}/hex`;
      const res = await fetchImpl(url, { headers: makeAuthHeaders(headerApiKey) });
      if (res.status === 404) return null;
      if (!res.ok) {
        const bodyText = await res.text().catch(() => '');
        throw new PeerHttpError(`Raw tx HTTP ${res.status} for ${url}`, {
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

  const headerSync = injectedHeaderSync
    ?? (headerServiceUrl
      ? createHttpHeaderSync({ headerServiceUrl, headerServiceMode, headerApiKey, fetchImpl })
      : undefined);

  return {
    ...(headerSync ? { headerSync } : {}),
    broadcaster,
    proofSource,
  };
}
