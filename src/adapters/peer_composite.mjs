/**
 * Multi-peer composition & failover layer (`createCompositePeer`).
 *
 * Security principle:
 *   When multiple HeaderSync peers disagree on the chain tip, NEVER pick a winner
 *   by peer priority or height alone — feed each reachable peer through the
 *   Bend-verified HeaderStore so `@bendbsv/core` cumulative PoW is the SOLE arbiter.
 */
function subscribePeers(peers, method, onEvent) {
  const subscriptions = [];
  let closed = false;
  const dispose = (unsubscribe) => {
    try { unsubscribe(); } catch {}
  };
  const retain = (unsubscribe) => {
    if (typeof unsubscribe !== 'function') return;
    if (closed) dispose(unsubscribe);
    else subscriptions.push(unsubscribe);
  };
  const forward = (event) => { if (!closed) onEvent(event); };
  for (const peer of peers) {
    try {
      const subscription = peer[method]?.(forward);
      if (typeof subscription === 'function') retain(subscription);
      else if (subscription) void Promise.resolve(subscription).then(retain, () => {});
    } catch {
      // Other peers and polling remain available.
    }
  }
  return () => {
    closed = true;
    for (const unsubscribe of subscriptions.splice(0)) dispose(unsubscribe);
  };
}

export function createCompositePeer({
  peers = [],
  broadcastStrategy = 'fallback',
} = {}) {
  if (!Array.isArray(peers) || peers.length === 0) {
    throw new Error('createCompositePeer requires a non-empty peers array');
  }

  const headerPeers = peers.map((p) => p?.headerSync).filter(Boolean);
  const broadcasters = peers.map((p) => p?.broadcaster).filter(Boolean);
  const proofSources = peers.map((p) => p?.proofSource).filter(Boolean);
  const indexers = peers.map((p) => p?.chainIndexer).filter(Boolean);
  const transports = peers.map((p) => p?.peerTransport).filter(Boolean);

  const headerSync = headerPeers.length > 0
    ? {
        async getTip() {
          const settled = await Promise.allSettled(headerPeers.map((p) => Promise.resolve(p.getTip())));
          let best = null;
          let lastErr = null;
          for (const r of settled) {
            if (r.status === 'fulfilled' && r.value && typeof r.value.height === 'bigint') {
              if (!best || r.value.height > best.height) best = r.value;
            } else if (r.status === 'rejected') {
              lastErr = r.reason;
            }
          }
          if (!best) throw lastErr ?? new Error('all HeaderSync peers failed getTip()');
          return best;
        },

        async getHeaders(fromHeight, count) {
          let lastErr = null;
          for (const p of headerPeers) {
            try {
              const hdrs = await p.getHeaders(fromHeight, count);
              if (Array.isArray(hdrs) && hdrs.length > 0) return hdrs;
            } catch (err) {
              lastErr = err;
            }
          }
          if (lastErr) throw lastErr;
          return [];
        },

        subscribeTips(onTip) {
          return subscribePeers(headerPeers, 'subscribeTips', onTip);
        },
      }
    : undefined;

  const broadcaster = broadcasters.length > 0
    ? {
        async broadcast(signedTx, options = {}) {
          if (broadcastStrategy === 'fanout') {
            const settled = await Promise.allSettled(
              broadcasters.map((b) => Promise.resolve(b.broadcast(signedTx, options))),
            );
            let acceptedRes = null;
            let doubleSpendRes = null;
            let rejectedRes = null;
            let lastErr = null;
            for (const r of settled) {
              if (r.status === 'fulfilled' && r.value) {
                if (r.value.status === 'double-spent') doubleSpendRes = r.value;
                else if (r.value.accepted && !acceptedRes) acceptedRes = r.value;
                else if (!rejectedRes) rejectedRes = r.value;
              } else if (r.status === 'rejected') {
                lastErr = r.reason;
              }
            }
            if (doubleSpendRes) return doubleSpendRes;
            if (acceptedRes) return acceptedRes;
            if (rejectedRes) return rejectedRes;
            throw lastErr ?? new Error('all Broadcaster peers failed');
          }

          // Default 'fallback': try broadcasters in order on retryable/network errors.
          let lastErr = null;
          let lastRejected = null;
          for (const b of broadcasters) {
            try {
              const res = await b.broadcast(signedTx, options);
              if (res.accepted || res.status === 'double-spent') return res;
              lastRejected = res;
            } catch (err) {
              lastErr = err;
            }
          }
          if (lastRejected) return lastRejected;
          throw lastErr ?? new Error('all Broadcaster peers failed');
        },

        async getStatus(txidHex) {
          let fallback = null;
          let lastErr = null;
          for (const b of broadcasters) {
            try {
              const st = await b.getStatus(txidHex);
              if (st?.merklePathBytes instanceof Uint8Array && st.merklePathBytes.length > 0) return st;
              if (st && st.status !== 'unknown') fallback = fallback ?? st;
              else fallback = fallback ?? st;
            } catch (err) {
              lastErr = err;
            }
          }
          if (fallback) return fallback;
          throw lastErr ?? new Error('all Broadcaster peers failed getStatus()');
        },

        subscribeStatuses(onStatus) {
          return subscribePeers(broadcasters, 'subscribeStatuses', onStatus);
        },

        async getPolicy() {
          let lastErr = null;
          for (const b of broadcasters) {
            if (typeof b.getPolicy !== 'function') continue;
            try {
              const p = await b.getPolicy();
              if (p && typeof p.satPerKb === 'number') return p;
            } catch (err) {
              lastErr = err;
            }
          }
          if (lastErr) throw lastErr;
          return null;
        },
      }
    : undefined;

  const proofSource = proofSources.length > 0
    ? {
        async getMerklePath(txidHex) {
          let lastErr = null;
          for (const ps of proofSources) {
            try {
              const mp = await ps.getMerklePath(txidHex);
              if (mp?.bumpBytes instanceof Uint8Array && mp.bumpBytes.length > 0) return mp;
            } catch (err) {
              lastErr = err;
            }
          }
          if (lastErr && proofSources.length === 1) throw lastErr;
          return null;
        },

        async getBeef(txidHex) {
          const sources = proofSources.filter((source) => typeof source.getBeef === 'function');
          let lastError;
          for (const source of sources) {
            try {
              const beef = await source.getBeef(txidHex);
              if (beef instanceof Uint8Array && beef.length > 0) return beef;
            } catch (error) {
              lastError = error;
            }
          }
          if (lastError && sources.length === 1) throw lastError;
          return null;
        },

        async getRawTx(txidHex) {
          let lastErr = null;
          for (const ps of proofSources) {
            try {
              const raw = await ps.getRawTx(txidHex);
              if (raw instanceof Uint8Array && raw.length > 0) return raw;
            } catch (err) {
              lastErr = err;
            }
          }
          if (lastErr && proofSources.length === 1) throw lastErr;
          return null;
        },
      }
    : undefined;

  const chainIndexer = indexers.length > 0
    ? {
        async getUtxosByScriptHash(scriptHashHex) {
          let lastErr = null;
          for (const ix of indexers) {
            try {
              return await ix.getUtxosByScriptHash(scriptHashHex);
            } catch (err) {
              lastErr = err;
            }
          }
          throw lastErr ?? new Error('all ChainIndexer peers failed');
        },

        async getSpends(outpoints) {
          let lastErr = null;
          for (const ix of indexers) {
            try {
              return await ix.getSpends(outpoints);
            } catch (err) {
              lastErr = err;
            }
          }
          throw lastErr ?? new Error('all ChainIndexer peers failed');
        },
      }
    : undefined;

  const peerTransport = transports.length > 0
    ? {
        async deliverPayment(envelope) {
          let lastErr = null;
          for (const t of transports) {
            try {
              const res = await t.deliverPayment(envelope);
              if (res.accepted) return res;
            } catch (err) {
              lastErr = err;
            }
          }
          throw lastErr ?? new Error('all PeerTransport peers failed deliverPayment()');
        },

        async receivePayments(options) {
          const all = [];
          for (const t of transports) {
            try {
              const items = await t.receivePayments(options);
              if (Array.isArray(items)) all.push(...items);
            } catch {
              // Tolerate single transport outage during multi-peer inbox poll
            }
          }
          return all;
        },
      }
    : undefined;

  /**
   * Synchronize a Bend-verified HeaderStore against EVERY configured HeaderSync peer.
   * Individual peer failures (HTTP 5xx, forged PoW, broken links) are captured without
   * blocking honest peers; Bend cumulative PoW alone determines the winning canonical tip!
   */
  async function syncBestHeaders(headerStore, options = {}) {
    const reports = [];
    const errors = [];
    for (let i = 0; i < headerPeers.length; ++i) {
      try {
        const rep = await headerStore.syncFrom(headerPeers[i], options);
        reports.push({ peerIndex: i, report: rep });
      } catch (err) {
        errors.push({ peerIndex: i, error: err });
      }
    }
    if (reports.length === 0 && errors.length > 0) {
      throw errors[0].error;
    }
    return {
      tip: await headerStore.getTip(),
      reports,
      errors,
    };
  }

  return {
    ...(headerSync ? { headerSync } : {}),
    ...(broadcaster ? { broadcaster } : {}),
    ...(proofSource ? { proofSource } : {}),
    ...(chainIndexer ? { chainIndexer } : {}),
    ...(peerTransport ? { peerTransport } : {}),
    syncBestHeaders,
  };
}
