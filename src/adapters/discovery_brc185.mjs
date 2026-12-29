import crypto from 'node:crypto';
import http from 'node:http';
import {
  brc185ValidateIcon,
  brc185IsLoopbackOrigin,
  brc185LocalhostProbeSchedule,
  brc185SortAndSelect,
  brc185RebindAndErrorCertainty,
  brc185ConfirmationCode,
  brc185ValidateMobileOffer,
  brc185MobileAad,
  brc185OuterHeader,
  brc185EncodeRecordPlaintext,
  brc185DecodeRecordPlaintext,
  brc185MobileStep,
  brc185CheckRxSeq,
  brc185CheckAck,
} from '@bendbsv/core/consumer';

// RFC 8410 ASN.1 DER prefixes for 32-byte raw Ed25519 keys
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const DESCRIPTOR_DOMAIN = Buffer.from('BRC-185 descriptor v1\n', 'utf8');

/**
 * Deterministic RFC 8785 JCS serializer for JSON values used in BRC-185 proofs.
 */
export function canonicalizeJcs(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalizeJcs).join(',')}]`;
  }
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(value[k])}`).join(',')}}`;
}

export function ed25519PublicFromSeed(seed32) {
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seed32)]),
    format: 'der',
    type: 'pkcs8',
  });
  const pubDer = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' });
  return new Uint8Array(pubDer.subarray(pubDer.length - 32));
}

export function signBrc185DescriptorProof({ seed32, origin, challenge, descriptor }) {
  const payload = { origin, challenge, descriptor };
  const jcsUtf8 = canonicalizeJcs(payload);
  const preimage = Buffer.concat([DESCRIPTOR_DOMAIN, Buffer.from(jcsUtf8, 'utf8')]);
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seed32)]),
    format: 'der',
    type: 'pkcs8',
  });
  const sig = crypto.sign(null, preimage, priv);
  return {
    jcsUtf8,
    preimage: new Uint8Array(preimage),
    signatureBase64url: sig.toString('base64url'),
    publicKey: ed25519PublicFromSeed(seed32),
  };
}

export function verifyBrc185DescriptorProof({ publicKey32, origin, challenge, descriptor, signatureBase64url }) {
  const payload = { origin, challenge, descriptor };
  const jcsUtf8 = canonicalizeJcs(payload);
  const preimage = Buffer.concat([DESCRIPTOR_DOMAIN, Buffer.from(jcsUtf8, 'utf8')]);
  const pub = crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKey32)]),
    format: 'der',
    type: 'spki',
  });
  const sig = Buffer.from(String(signatureBase64url), 'base64url');
  if (sig.length !== 64) return false;
  return crypto.verify(null, preimage, pub, sig);
}

/**
 * Bend-backed BRC-185 discovery & selection controller.
 */
export function createBrc185DiscoveryController() {
  return Object.freeze({
    validateIcon: brc185ValidateIcon,
    isLoopbackOrigin: brc185IsLoopbackOrigin,
    localhostProbeSchedule: brc185LocalhostProbeSchedule,
    sortAndSelect: brc185SortAndSelect,
    rebindAndErrorCertainty: brc185RebindAndErrorCertainty,
    confirmationCode: brc185ConfirmationCode,
    validateMobileOffer: brc185ValidateMobileOffer,
    signDescriptorProof: signBrc185DescriptorProof,
    verifyDescriptorProof: verifyBrc185DescriptorProof,
  });
}

/**
 * Live loopback BRC-185 discovery & session server (`/.well-known/brc-wallet`,
 * `/connect`, `/brc185/v1/rpc/<method>`, `DELETE /.well-known/brc-wallet/connect/<epoch>`).
 */
export function createBrc185LoopbackServer({
  descriptor,
  ed25519Seed32,
  dispatch,
  host = '127.0.0.1',
  port = 0,
} = {}) {
  let currentEpoch = 1;
  const sessions = new Map(); // token -> { epoch, origin }

  function readJsonBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        try {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve(text ? JSON.parse(text) : {});
        } catch (e) { reject(e); }
      });
      req.on('error', reject);
    });
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const origin = String(req.headers.origin || '');
    const send = (code, body) => {
      const data = JSON.stringify(body);
      res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(data);
    };

    try {
      if (req.method === 'GET' && url.pathname === '/.well-known/brc-wallet') {
        if (descriptor.icon) {
          const ic = brc185ValidateIcon(descriptor.icon);
          if (ic.status !== 'ok' || !ic.valid) return send(500, { error: 'invalid-icon' });
        }
        const challenge = url.searchParams.get('challenge') || '';
        const proof = signBrc185DescriptorProof({
          seed32: ed25519Seed32,
          origin,
          challenge,
          descriptor,
        });
        return send(200, {
          descriptor,
          proof: proof.signatureBase64url,
          epoch: currentEpoch,
        });
      }

      if (req.method === 'POST' && url.pathname === '/.well-known/brc-wallet/connect') {
        const token = crypto.randomBytes(24).toString('base64url');
        sessions.set(token, { epoch: currentEpoch, origin });
        return send(200, { epoch: currentEpoch, sessionToken: token });
      }

      if (req.method === 'DELETE' && url.pathname.startsWith('/.well-known/brc-wallet/connect/')) {
        const targetEpoch = Number(url.pathname.slice('/.well-known/brc-wallet/connect/'.length));
        for (const [k, v] of sessions.entries()) {
          if (v.epoch === targetEpoch) sessions.delete(k);
        }
        return send(200, { revokedEpoch: targetEpoch });
      }

      if (req.method === 'POST' && url.pathname.startsWith('/brc185/v1/rpc/')) {
        const method = url.pathname.slice('/brc185/v1/rpc/'.length);
        const token = String(req.headers['x-brc185-token'] || '');
        const sess = sessions.get(token);
        if (!sess) return send(401, { error: 'unauthorized' });
        if (sess.epoch !== currentEpoch) {
          return send(412, { error: 'precondition-failed', cause: 'account-changed', epoch: currentEpoch });
        }
        const args = await readJsonBody(req);
        const result = await dispatch(method, args, origin);
        return send(200, { result });
      }

      return send(404, { error: 'not-found' });
    } catch (err) {
      return send(500, { error: String(err?.message || err) });
    }
  });

  return Object.freeze({
    server,
    rotateAccountEpoch() { currentEpoch += 1; return currentEpoch; },
    get epoch() { return currentEpoch; },
    start() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          const addr = server.address();
          const baseUrl = `http://${host}:${addr.port}`;
          const lb = brc185IsLoopbackOrigin(baseUrl);
          if (lb.status !== 'ok' || !lb.valid) {
            return reject(new Error(`Bound origin is not loopback: ${baseUrl}`));
          }
          resolve({ host, port: addr.port, baseUrl });
        });
      });
    },
    close() {
      return new Promise((resolve) => server.close(() => resolve()));
    },
  });
}

/**
 * Bend-backed BRC-185 encrypted mobile pairing session (§8-§10).
 * Uses Bend for offer validation, confirmation code, 6-state FSM, monotonic
 * seq/ACK checks, 25B record framing, 43B AAD, and 9B outer header; uses Node
 * built-in ChaCha20-Poly1305 for authenticated transport encryption.
 */
export function createBrc185MobileSession({ offer, sharedSecret32, direction = 0 } = {}) {
  const chk = brc185ValidateMobileOffer(offer);
  if (chk.status !== 'ok' || !chk.valid) {
    throw new Error(`Invalid BRC-185 mobile offer: errorCode=${chk.errorCode ?? chk.status}`);
  }
  const key = crypto.hkdfSync(
    'sha256',
    Buffer.from(sharedSecret32),
    Buffer.from(offer.topic),
    Buffer.from(`BRC-185 session key dir=${direction}`),
    32,
  );
  let state = 0; // 0=Offered, 1=Handshake, 2=Confirming, 3=Connected, 4=Suspended, 5=Closed
  let txSeq = 0n;
  let expectedRxSeq = 0n;

  function step(event) {
    const r = brc185MobileStep(state, event);
    if (r.status !== 'ok' || !r.accepted) {
      throw new Error(`BRC-185 mobile FSM rejected event ${event} in state ${state} (err=${r.errorCode ?? r.status})`);
    }
    state = r.nextState;
    return state;
  }

  function nonceFromSeq(seq) {
    const n = Buffer.alloc(12);
    n.writeBigUInt64LE(BigInt(seq), 4);
    return n;
  }

  function encryptRecord({ kind, requestId, total, offset = 0, chunk, dir = direction }) {
    if (state !== 3) throw new Error(`Cannot send RPC record in mobile state ${state}`);
    const seq = txSeq;
    const rec = brc185EncodeRecordPlaintext({ kind, requestId, total, offset, chunk });
    if (rec.status !== 'ok') throw new Error(`Record framing failed: ${rec.status}`);
    const aad = brc185MobileAad({ topic: offer.topic, direction: dir, sequence: seq });
    const hdr = brc185OuterHeader({ frameType: 2, sequence: seq });
    const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonceFromSeq(seq), { authTagLength: 16 });
    cipher.setAAD(Buffer.from(aad.aad));
    const ct = Buffer.concat([cipher.update(Buffer.from(rec.plaintext)), cipher.final()]);
    const tag = cipher.getAuthTag();
    txSeq += 1n;
    return {
      sequence: seq,
      header: hdr.header,
      aad: aad.aad,
      ciphertext: new Uint8Array(ct),
      tag: new Uint8Array(tag),
    };
  }

  function decryptRecord({ sequence, ciphertext, tag, dir = direction }) {
    if (state !== 3) throw new Error(`Cannot receive RPC record in mobile state ${state}`);
    const seqChk = brc185CheckRxSeq(expectedRxSeq, BigInt(sequence));
    if (seqChk.status !== 'ok' || (seqChk.verdict !== 'accept' && seqChk.verdict !== 'accept-drain')) {
      throw new Error(`BRC-185 RX sequence rejected: ${seqChk.verdict ?? seqChk.status}`);
    }
    const aad = brc185MobileAad({ topic: offer.topic, direction: dir, sequence: BigInt(sequence) });
    const decipher = crypto.createDecipheriv('chacha20-poly1305', key, nonceFromSeq(sequence), { authTagLength: 16 });
    decipher.setAAD(Buffer.from(aad.aad));
    decipher.setAuthTag(Buffer.from(tag));
    const pt = Buffer.concat([decipher.update(Buffer.from(ciphertext)), decipher.final()]);
    const dec = brc185DecodeRecordPlaintext(new Uint8Array(pt));
    if (dec.status !== 'ok') throw new Error(`Record decode failed: ${dec.status}`);
    expectedRxSeq = BigInt(sequence) + 1n;
    return { ...dec, seqVerdict: seqChk.verdict };
  }

  function checkAck(ackSeq) {
    const maxSent = txSeq > 0n ? txSeq - 1n : 0n;
    return brc185CheckAck(maxSent, BigInt(ackSeq));
  }

  return Object.freeze({
    get state() { return state; },
    get txSeq() { return txSeq; },
    get expectedRxSeq() { return expectedRxSeq; },
    step,
    confirmationCode: (handshakeHash32) => brc185ConfirmationCode(handshakeHash32),
    encryptRecord,
    decryptRecord,
    checkAck,
  });
}
