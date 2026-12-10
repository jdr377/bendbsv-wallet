import * as consumer from '@bendbsv/core/consumer';
import {
  PeerHttpError,
  bytesToHex,
  hexToBytes,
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

function parseTipPayload(json, url, hashOrder = 'display') {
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
  let headerIdHex;
  if (header) {
    const hashed = consumer.hash256(header);
    if (hashed.status === 'ok') headerIdHex = bytesToHex(hashed.digest);
  }
  if (!headerIdHex) {
    const hashStr = json.hash ?? json.headerId ?? json.headerIdHex ?? json.blockHash;
    if (typeof hashStr === 'string' && hashStr.length === 64) {
      headerIdHex = fromWireHex(hashStr, hashOrder);
    }
  }
  return {
    height,
    headerIdHex,
    header: header ?? undefined,
  };
}

function parseBroadcastPayload(json, fallbackTxidHex, httpStatus, txidOrder = 'display') {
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
  httpTxidOrder = 'display',
  // Scoped to deployed 1sat-stack build 89b2526-collections where /1sat/sse/* has a
  // Fiber context-leak SIGSEGV; leave disabled by default and use polling fallback.
  enablePubsubSse = false,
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
        retryAfter: res.headers?.get?.('retry-after') ?? null,
      });
    }
    return safeParseJson(text, url);
  }

  const headerSync = {
    maxBatchSize: 2000,

    async getTip({ signal } = {}) {
      const url = `${root}/chaintracks/tip`;
      const json = await fetchJson(url, { signal });
      return parseTipPayload(json, url, httpTxidOrder);
    },

    async getHeaders(fromHeight, count, { signal } = {}) {
      if (count <= 0) return [];
      const url = `${root}/chaintracks/headers?height=${fromHeight.toString()}&count=${count}`;
      const res = await fetchImpl(url, { headers: makeAuthHeaders(apiKey), signal });
      if (!res.ok) {
        const bodyText = await res.text().catch(() => '');
        throw new PeerHttpError(`1sat-stack headers HTTP ${res.status} for ${url}`, {
          statusCode: res.status,
          code: 'HTTP_ERROR',
          url,
          bodyText: bodyText.slice(0, 512),
          retryable: isRetryableHttpStatus(res.status),
          retryAfter: res.headers?.get?.('retry-after') ?? null,
        });
      }
      const ct = String(res.headers?.get?.('content-type') ?? '').toLowerCase();
      const declaredStart = res.headers?.get?.('x-start-height');
      const declaredCount = res.headers?.get?.('x-header-count');
      if ((declaredStart != null && declaredStart !== fromHeight.toString()) ||
          (declaredCount != null && (!/^\d+$/.test(declaredCount) || Number(declaredCount) > count))) {
        throw new PeerHttpError('1sat-stack returned a different header range', { code: 'MALFORMED_HEADER', url });
      }
      if (ct.includes('application/octet-stream')) {
        const buf = new Uint8Array(await res.arrayBuffer());
        if (buf.length % 80 !== 0 || buf.length > count * 80 ||
            (declaredCount != null && buf.length !== Number(declaredCount) * 80)) {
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
      if (list.length > count) throw new PeerHttpError('1sat-stack returned excess headers', { code: 'MALFORMED_HEADER', url });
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
            onTip(parseTipPayload(parsed, url, httpTxidOrder));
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
      return parseBroadcastPayload(json, fallbackTxidHex, res.status, httpTxidOrder);
    },

    async getStatus(txidHex) {
      const norm = String(txidHex).toLowerCase();
      const wireId = toWireHex(norm, httpTxidOrder);
      const url = `${root}/arcade/tx/${wireId}`;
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
      const parsed = parseBroadcastPayload(json, norm, res.status, httpTxidOrder);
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
      const url = `${root}/arcade/policy`;
      const json = await fetchJson(url);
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
                  const parsed = parseBroadcastPayload(json, '', 200, httpTxidOrder);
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

  async function fetchProofBytes(txidHex, suffix, label) {
    const wireId = toWireHex(txidHex, httpTxidOrder);
    const url = `${root}/beef/${wireId}${suffix}`;
    const res = await fetchImpl(url, { headers: makeAuthHeaders(apiKey) });
    if (res.status === 404) return null;
    if (!res.ok) {
      const bodyText = await res.text().catch(() => '');
      throw new PeerHttpError(`1sat-stack ${label} HTTP ${res.status} for ${url}`, {
        statusCode: res.status,
        code: 'HTTP_ERROR',
        url,
        bodyText: bodyText.slice(0, 512),
        retryable: isRetryableHttpStatus(res.status),
      });
    }
    const bytes = await readBinaryOrHexBody(res, url);
    return bytes.length > 0 ? bytes : null;
  }

  const proofSource = {
    async getMerklePath(txidHex) {
      const bumpBytes = await fetchProofBytes(txidHex, '/proof', 'proof');
      return bumpBytes ? { bumpBytes } : null;
    },

    getRawTx(txidHex) {
      return fetchProofBytes(txidHex, '/tx', 'raw tx');
    },

    getBeef(txidHex) {
      return fetchProofBytes(txidHex, '', 'BEEF');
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
          retryAfter: res.headers?.get?.('retry-after') ?? null,
        });
      }
      const ct = String(res.headers?.get?.('content-type') ?? '').toLowerCase();
      const normalizeRow = (row) => {
        const op = String(row.outpoint ?? '');
        const sep = op.includes('.') ? '.' : '_';
        const [opTxid, opVout] = op.includes(sep) ? op.split(sep) : [row.txid ?? '', row.vout ?? 0];
        return {
          txidHex: fromWireHex(opTxid, httpTxidOrder),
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
      const keys = outpoints.map((o) => `${toWireHex(o.txidHex, httpTxidOrder)}.${o.vout}`);
      const json = await fetchJson(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(keys),
      });
      const positional = Array.isArray(json);
      if (!json || typeof json !== 'object' || (positional && json.length !== outpoints.length)) {
        throw new PeerHttpError(`Malformed spend lookup response from ${url}`, { code: 'MALFORMED_JSON', url });
      }
      return outpoints.map((o, i) => {
        const spendTxid = positional ? json[i]?.spendTxid : (json[keys[i]] ?? null);
        if (spendTxid !== null && (typeof spendTxid !== 'string' || !/^[0-9a-f]{64}$/i.test(spendTxid))) {
          throw new PeerHttpError(`Invalid spend txid for ${keys[i]} from ${url}`, { code: 'MALFORMED_JSON', url });
        }
        return {
          txidHex: String(o.txidHex).toLowerCase(),
          vout: o.vout,
          spent: Boolean(spendTxid),
          spendingTxidHex: spendTxid ? fromWireHex(spendTxid, httpTxidOrder) : null,
          spendingHeight: null,
        };
      });
    },
  };

  return { headerSync, broadcaster, proofSource, chainIndexer };
}
