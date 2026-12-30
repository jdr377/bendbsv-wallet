import {
  publicKeyFromPrivate,
  brc105ValidateChallenge,
  brc105EncodePaymentHeader,
  brc105DecodePaymentHeader,
  brc105DerivePayerScript,
  brc105VerifyPayment,
  brc105ParseKnownTxids,
  brc105BuildKnownTxids,
} from '@bendbsv/core/consumer';

const bytesToHex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

function getHeader(headers, name) {
  if (!headers) return '';
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v == null ? '' : String(v);
  }
  return '';
}

function defaultRandomHex(n = 16) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return bytesToHex(b);
}

/**
 * Live BRC-105 HTTP Service Monetization paywall handler backed 100% by pure Bend.
 * Host owns BRC-103/104 authentication, HTTP transport, prefix store, and SPV chain data.
 */
export function createBrc105PaymentServer({
  payeePrivateKey,
  priceForRequest = () => 0n,
  checkSpv = false,
  spv = null,
  knownSources = [],
  globalKnownTxidsEnabled = true,
  maxKnownTxids = 64,
  randomPrefix = () => defaultRandomHex(16),
} = {}) {
  const pubRes = publicKeyFromPrivate(payeePrivateKey);
  if (pubRes.status !== 'ok') {
    throw new Error(`Invalid payeePrivateKey: ${pubRes.status}`);
  }
  const serverIdentityKeyHex = bytesToHex(pubRes.publicKey);
  const issuedPrefixes = new Map(); // prefix -> { payerHex, consumed: boolean }
  const knownEntries = []; // { txid, payerId, validated, resolvable }
  const disabledPayers = new Set();
  let globalKnownEnabled = Boolean(globalKnownTxidsEnabled);

  return {
    serverIdentityKeyHex,
    setGlobalKnownTxidsEnabled(enabled) {
      globalKnownEnabled = Boolean(enabled);
    },
    setPayerKnownTxidsDisabled(payerHex, disabled) {
      const norm = String(payerHex).toLowerCase();
      if (disabled) disabledPayers.add(norm);
      else disabledPayers.delete(norm);
    },
    recordKnownTxid({ txid, payerId, validated = true, resolvable = true }) {
      knownEntries.push({
        txid: String(txid).toLowerCase(),
        payerId: String(payerId).toLowerCase(),
        validated: Boolean(validated),
        resolvable: Boolean(resolvable),
      });
    },
    handleRequest({ authenticated = false, payerPublicKey = new Uint8Array(0), headers = {}, request = null } = {}) {
      const priceSatoshis = BigInt(priceForRequest(request) ?? 0n);
      const paymentHeader = getHeader(headers, 'x-bsv-payment');
      const payerHex = payerPublicKey.length ? bytesToHex(payerPublicKey) : '';

      if (!authenticated) {
        const r = brc105VerifyPayment({ authenticated: false, priceSatoshis });
        return { httpStatus: 401, status: r.status, outcome: 'unauthorized' };
      }

      if (priceSatoshis === 0n) {
        const r = brc105VerifyPayment({ authenticated: true, priceSatoshis: 0n });
        return { httpStatus: 200, status: r.status, outcome: r.outcome };
      }

      if (!paymentHeader) {
        const probe = brc105VerifyPayment({ authenticated: true, priceSatoshis, paymentHeader: '' });
        if (probe.status !== 'ok' || probe.outcome !== 'challenge-required') {
          return { httpStatus: 402, status: probe.status, outcome: 'error' };
        }
        const prefix = String(randomPrefix());
        issuedPrefixes.set(prefix, { payerHex, consumed: false });
        const knownRes = brc105BuildKnownTxids({
          globalEnabled: globalKnownEnabled,
          payerDisabled: disabledPayers.has(payerHex),
          payerId: payerHex,
          entries: knownEntries,
          maxCount: maxKnownTxids,
        });
        const respHeaders = {
          'x-bsv-payment-version': '1.0',
          'x-bsv-payment-satoshis-required': String(probe.satoshisRequired),
          'x-bsv-payment-derivation-prefix': prefix,
          'x-bsv-auth-identity-key': serverIdentityKeyHex,
        };
        if (knownRes.status === 'ok' && knownRes.headerValue.length > 0) {
          respHeaders['x-bsv-payment-known-txids'] = knownRes.headerValue;
        }
        return {
          httpStatus: 402,
          status: 'ok',
          outcome: 'challenge-required',
          satoshisRequired: probe.satoshisRequired,
          derivationPrefix: prefix,
          headers: respHeaders,
        };
      }

      // Extract submitted prefix via Bend to look up our server-side issuance/replay record.
      const dec = brc105DecodePaymentHeader(paymentHeader);
      if (dec.status !== 'ok') {
        return { httpStatus: 400, status: dec.status, outcome: 'rejected' };
      }
      const rec = issuedPrefixes.get(dec.derivationPrefix);
      const expectedPrefix = rec && rec.payerHex === payerHex ? dec.derivationPrefix : '__unissued__';
      const prefixReplayed = Boolean(rec && rec.consumed);

      const vr = brc105VerifyPayment({
        authenticated: true,
        priceSatoshis,
        expectedPrefix,
        prefixReplayed,
        payeePrivateKey,
        payerPublicKey,
        paymentHeader,
        checkSpv,
        spv,
        knownSources,
      });
      if (vr.status !== 'ok') {
        return {
          httpStatus: vr.status === 'auth-failed' ? 401 : 402,
          status: vr.status,
          outcome: 'rejected',
        };
      }
      if (rec) rec.consumed = true;
      const txidHex = bytesToHex(vr.txid);
      knownEntries.push({ txid: txidHex, payerId: payerHex, validated: true, resolvable: true });
      return {
        httpStatus: 200,
        status: 'ok',
        outcome: 'funded',
        txid: vr.txid,
        txidHex,
        satoshisPaid: vr.satoshisPaid,
        expectedScript: vr.expectedScript,
        headers: { 'x-bsv-payment-satoshis-paid': String(vr.satoshisPaid) },
      };
    },
  };
}

/**
 * Live BRC-105 HTTP payment client backed 100% by pure Bend.
 */
export function createBrc105PaymentClient({
  payerPrivateKey,
  buildAtomicPaymentTx,
  randomSuffix = () => defaultRandomHex(16),
} = {}) {
  const pubRes = publicKeyFromPrivate(payerPrivateKey);
  if (pubRes.status !== 'ok') {
    throw new Error(`Invalid payerPrivateKey: ${pubRes.status}`);
  }
  return {
    payerPublicKey: pubRes.publicKey,
    payerIdentityKeyHex: bytesToHex(pubRes.publicKey),
    parseKnownTxids(headerVal, maxCount = 64) {
      return brc105ParseKnownTxids(headerVal, maxCount);
    },
    async payChallenge({ challengeHeaders, maxKnown = 64 } = {}) {
      const ch = brc105ValidateChallenge({
        version: getHeader(challengeHeaders, 'x-bsv-payment-version'),
        satoshisRequired: getHeader(challengeHeaders, 'x-bsv-payment-satoshis-required'),
        derivationPrefix: getHeader(challengeHeaders, 'x-bsv-payment-derivation-prefix'),
        serverIdentityKey: getHeader(challengeHeaders, 'x-bsv-auth-identity-key'),
        knownTxids: getHeader(challengeHeaders, 'x-bsv-payment-known-txids'),
        maxKnown,
      });
      if (ch.status !== 'ok') return ch;

      const derivationSuffix = String(randomSuffix());
      const sc = brc105DerivePayerScript({
        payerPrivateKey,
        payeePublicKey: ch.serverPublicKey,
        derivationPrefix: ch.derivationPrefix,
        derivationSuffix,
      });
      if (sc.status !== 'ok') return sc;

      const txBytes = await buildAtomicPaymentTx({
        lockingScript: sc.lockingScript,
        satoshisRequired: ch.satoshisRequired,
        knownTxids: ch.knownTxids,
        derivationPrefix: ch.derivationPrefix,
        derivationSuffix,
        serverPublicKey: ch.serverPublicKey,
      });
      const enc = brc105EncodePaymentHeader({
        derivationPrefix: ch.derivationPrefix,
        derivationSuffix,
        transaction: txBytes,
      });
      if (enc.status !== 'ok') return enc;
      return {
        status: 'ok',
        derivationPrefix: ch.derivationPrefix,
        derivationSuffix,
        lockingScript: sc.lockingScript,
        knownTxids: ch.knownTxids,
        headers: { 'x-bsv-payment': enc.headerJson },
      };
    },
  };
}
