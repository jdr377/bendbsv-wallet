import crypto from 'node:crypto';
import {
  brc206CheckBasketOrLabel,
  brc206ParseEnvelope,
  brc206RouteAndDerive,
  brc206CheckPrimePair,
  brc206EncodeKeyResult,
  brc206EncodeSignResult,
  brc206VerifyTranscript,
  brc206ScheduleDecision,
} from '@bendbsv/core/consumer';

// Sieve all 6542 primes < 65536 (BRC-206 §Prime search)
const SMALL_PRIMES = (() => {
  const limit = 65536;
  const s = new Uint8Array(limit + 1);
  s.fill(1);
  s[0] = 0;
  s[1] = 0;
  for (let i = 2; i * i <= limit; i += 1) {
    if (s[i]) {
      for (let j = i * i; j <= limit; j += i) s[j] = 0;
    }
  }
  const out = [];
  for (let i = 2; i <= limit; i += 1) if (s[i]) out.push(BigInt(i));
  return out;
})();
const MR_BASES = SMALL_PRIMES.slice(0, 32);

function bytesToBigIntBE(bytes) {
  let v = 0n;
  for (let i = 0; i < bytes.length; i += 1) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}

function bigIntToBytesBE(v, width) {
  const out = new Uint8Array(width);
  let x = v;
  for (let i = width - 1; i >= 0; i -= 1) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function bytesToBigIntLE(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i -= 1) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}

function modPow(base, exp, mod) {
  let r = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return r;
}

function modInv(a, m) {
  let t = 0n;
  let newt = 1n;
  let r = m;
  let newr = ((a % m) + m) % m;
  while (newr !== 0n) {
    const q = r / newr;
    [t, newt] = [newt, t - q * newt];
    [r, newr] = [newr, r - q * newr];
  }
  if (r !== 1n) throw new Error('BRC-206: modular inverse does not exist');
  return t < 0n ? t + m : t;
}

function isProbablePrimeBrc206(c) {
  for (let i = 0; i < SMALL_PRIMES.length; i += 1) {
    const p = SMALL_PRIMES[i];
    if (c % p === 0n) return c === p;
  }
  let d = c - 1n;
  let r = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    r += 1;
  }
  for (let i = 0; i < MR_BASES.length; i += 1) {
    let x = modPow(MR_BASES[i], d, c);
    if (x === 1n || x === c - 1n) continue;
    let passed = false;
    for (let j = 0; j < r - 1; j += 1) {
      x = (x * x) % c;
      if (x === c - 1n) {
        passed = true;
        break;
      }
    }
    if (!passed) return false;
  }
  return true;
}

async function findPrimeBrc206Async(candBe, yieldEvery = 16) {
  let c = bytesToBigIntBE(candBe);
  let steps = 0;
  while (!isProbablePrimeBrc206(c)) {
    c += 4n;
    steps += 1;
    if (yieldEvery > 0 && (steps % yieldEvery) === 0) {
      await new Promise((resolve) => setImmediate(resolve));
    }
  }
  return { prime: c, primeBe: bigIntToBytesBE(c, candBe.length), steps };
}

function signCrtBrc206(p, q, msgBytes) {
  const n = p * q;
  const digest = crypto.createHash('sha256').update(msgBytes).digest();
  const h = bytesToBigIntLE(digest);
  const qInv = modInv(q, p);
  const ep = (p - 1n) >> 1n;
  const eq = (q - 1n) >> 1n;
  const rp = (p + 1n) >> 2n;
  const rq = (q + 1n) >> 2n;
  for (let u = 0; u < 65536; u += 1) {
    const t = ((h - BigInt(u)) % n + n) % n;
    const tp = t % p;
    if (tp !== 0n && modPow(tp, ep, p) !== 1n) continue;
    const tq = t % q;
    if (tq !== 0n && modPow(tq, eq, q) !== 1n) continue;
    const sp = modPow(tp, rp, p);
    const sq = modPow(tq, rq, q);
    const diff = ((sp - sq) % p + p) % p;
    const sig = (sq + q * ((diff * qInv) % p)) % n;
    return { sig, padding: u };
  }
  throw new Error('BRC-206: no valid Rabin padding < 65536');
}

export function verifyRabinSignature({ bits, message, keyResult, signResult }) {
  return brc206VerifyTranscript({ bits, message, keyResult, signResult });
}

export function createBrc206RabinModule({
  getOrdinaryRoot,
  getPrivilegedRoot = null,
  authorize = null,
  maxQueue = 8,
  originatorCacheCap = 8,
  originatorTokensInit = 16,
  globalTokensInit = 64,
} = {}) {
  const cache = new Map(); // cacheKey -> { originator, bits, p, q, n, nBe, keyRes }
  const inFlight = new Map(); // cacheKey -> Promise<entry>
  const origTokens = new Map();
  let globalTokens = globalTokensInit;
  let activeGens = 0;
  const waitQueue = [];

  function assertNotReservedName(name, kind) {
    const r = brc206CheckBasketOrLabel(name);
    if (r.status !== 'ok' || !r.allowed) {
      const err = new Error(`BRC-206: reserved p rabin ${kind} rejected`);
      err.code = 'permission_denied';
      throw err;
    }
  }

  function evictOriginatorLru(originator) {
    for (const [k, v] of cache.entries()) {
      if (v.originator === originator) {
        v.p = 0n;
        v.q = 0n;
        cache.delete(k);
        return;
      }
    }
  }

  function countOriginatorCache(originator) {
    let cnt = 0;
    for (const v of cache.values()) if (v.originator === originator) cnt += 1;
    return cnt;
  }

  async function obtainKeyMaterial(cacheKey, originator, derived, privileged) {
    const hit = cache.get(cacheKey);
    const sameFlight = inFlight.get(cacheKey);
    const ot = origTokens.has(originator) ? origTokens.get(originator) : originatorTokensInit;
    const sched = brc206ScheduleDecision({
      cacheHit: Boolean(hit),
      inFlightSame: Boolean(sameFlight),
      activeGens,
      waitQueueLen: waitQueue.length,
      maxQueue,
      originatorTokens: ot,
      globalTokens,
      originatorCacheCount: countOriginatorCache(originator),
      originatorCacheCap,
    });
    if (sched.status !== 'ok') throw new Error(`BRC-206 schedule error: ${sched.status}`);
    if (sched.action === 'use-cache') {
      // Touch LRU
      cache.delete(cacheKey);
      cache.set(cacheKey, hit);
      return hit;
    }
    if (sched.action === 'coalesce') return sameFlight;
    if (sched.action === 'rate-limited' || sched.action === 'busy') {
      const err = new Error(`BRC-206 key generation ${sched.action}`);
      err.code = sched.action;
      throw err;
    }

    origTokens.set(originator, Math.max(0, ot - 1));
    globalTokens = Math.max(0, globalTokens - 1);

    const runGen = async () => {
      if (activeGens > 0) {
        await new Promise((resolve) => waitQueue.push(resolve));
      }
      activeGens += 1;
      try {
        const fp = await findPrimeBrc206Async(derived.candP);
        const fq = await findPrimeBrc206Async(derived.candQ);
        const chk = brc206CheckPrimePair({ bits: derived.bits, pBe: fp.primeBe, qBe: fq.primeBe });
        if (chk.status !== 'ok') {
          const err = new Error(`BRC-206 prime pair rejected by Bend: ${chk.status}`);
          err.code = chk.status;
          throw err;
        }
        const n = fp.prime * fq.prime;
        const nBe = bigIntToBytesBE(n, derived.bits / 8);
        const kr = brc206EncodeKeyResult({ bits: derived.bits, modulusBe: nBe });
        if (kr.status !== 'ok') {
          const err = new Error(`BRC-206 key encoding failed: ${kr.status}`);
          err.code = kr.status;
          throw err;
        }
        const entry = { originator, bits: derived.bits, p: fp.prime, q: fq.prime, n, nBe, keyRes: kr.ciphertext };
        if (!privileged) {
          if (sched.evictOriginatorLru) evictOriginatorLru(originator);
          cache.set(cacheKey, entry);
        }
        return entry;
      } finally {
        activeGens -= 1;
        inFlight.delete(cacheKey);
        const next = waitQueue.shift();
        if (next) next();
      }
    };

    const prom = runGen();
    inFlight.set(cacheKey, prom);
    return prom;
  }

  return {
    scheme: 'rabin',

    onRequest({ method, args = {} }) {
      if (typeof args.basket === 'string') assertNotReservedName(args.basket, 'basket');
      if (Array.isArray(args.labels)) {
        for (const l of args.labels) assertNotReservedName(l, 'label');
      }
      if (method !== 'encrypt') {
        const err = new Error(`BRC-206: method ${method} is not permitted for p rabin`);
        err.code = 'permission_denied';
        throw err;
      }
      return args;
    },

    onResponse({ method }) {
      if (method !== 'encrypt') {
        const err = new Error(`BRC-206: method ${method} is not permitted for p rabin`);
        err.code = 'permission_denied';
        throw err;
      }
    },

    parseEnvelope(protocolName) {
      return brc206ParseEnvelope(protocolName);
    },

    verifyRabinSignature,

    async handleRequest({ method = 'encrypt', args = {}, originator = '' }) {
      const [securityLevel, protocolName] = Array.isArray(args.protocolID) ? args.protocolID : [255, ''];
      const privileged = Boolean(args.privileged);
      const privilegedReason = args.privilegedReason || '';
      const seekPermission = args.seekPermission !== false;
      const plaintext = args.plaintext instanceof Uint8Array ? args.plaintext : new Uint8Array(args.plaintext || []);

      let grant = { hasGrant: true, grantIsPrivileged: privileged, grantIsCanonical: true };
      if (authorize) {
        const parsed = brc206ParseEnvelope(protocolName);
        if (parsed.status !== 'ok') {
          const err = new Error(`BRC-206 envelope invalid: ${parsed.status}`);
          err.code = parsed.status;
          throw err;
        }
        grant = await authorize({
          originator,
          securityLevel,
          canonicalProtocol: `p rabin ${parsed.logicalProtocolId}`,
          logicalProtocolId: parsed.logicalProtocolId,
          operation: parsed.operation,
          bits: parsed.bits,
          keyID: args.keyID || '',
          counterparty: args.counterparty || 'self',
          privileged,
          privilegedReason,
          seekPermission,
        });
      }

      const root = privileged ? (getPrivilegedRoot ? await getPrivilegedRoot() : null) : await getOrdinaryRoot();
      const derived = brc206RouteAndDerive({
        method,
        securityLevel,
        protocolName,
        plaintext,
        keyId: args.keyID || '',
        counterparty: args.counterparty ?? 'self',
        privileged,
        privilegedReason,
        originator,
        seekPermission,
        hasGrant: Boolean(grant?.hasGrant),
        grantIsPrivileged: Boolean(grant?.grantIsPrivileged),
        grantIsCanonical: grant?.grantIsCanonical !== false,
        rootPresent: Boolean(root),
        rootIsPrivileged: privileged,
        rootKey: root || new Uint8Array(0),
      });
      if (derived.status !== 'ok') {
        const err = new Error(`BRC-206 route/derive failed: ${derived.status}`);
        err.code = derived.status;
        throw err;
      }

      const seedHex = Buffer.from(derived.seed).toString('hex');
      const cacheKey = `${privileged ? 'priv' : 'ord'}:${derived.bits}:${seedHex}`;
      const mat = await obtainKeyMaterial(cacheKey, originator, derived, privileged);

      if (derived.operation === 'key') {
        return { ciphertext: [...mat.keyRes] };
      }

      const { sig, padding } = signCrtBrc206(mat.p, mat.q, plaintext);
      const sigBe = bigIntToBytesBE(sig, derived.bits / 8);
      const sr = brc206EncodeSignResult({ bits: derived.bits, sigBe, padding });
      if (sr.status !== 'ok') {
        const err = new Error(`BRC-206 sign encoding failed: ${sr.status}`);
        err.code = sr.status;
        throw err;
      }
      return { ciphertext: [...sr.ciphertext] };
    },
  };
}
