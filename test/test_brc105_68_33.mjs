import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  createBrc105PaymentServer,
  createBrc105PaymentClient,
  validateBrc68ManifestUrl,
  parseBrc68Manifest,
  createBrc68TrustResolver,
  validateBrc33EndpointUrl,
  createBrc33PeerServRelay,
  createBrc33PeerServClient,
} from '../index.mjs';

const hexToBytes = (h) => new Uint8Array(h.match(/.{2}/g).map((x) => parseInt(x, 16)));
const hash256 = (b) => {
  const h1 = crypto.createHash('sha256').update(b).digest();
  return new Uint8Array(crypto.createHash('sha256').update(h1).digest());
};
function varint(n) {
  if (n < 0xfd) return Uint8Array.from([n]);
  if (n <= 0xffff) return Uint8Array.from([0xfd, n & 0xff, (n >> 8) & 0xff]);
  return Uint8Array.from([0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff]);
}
function concat(...parts) {
  const total = parts.reduce((a, b) => a + b.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
function u32le(n) { return Uint8Array.from([n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff]); }
function u64le(v) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(v), true);
  return b;
}
function buildRawTx(prevTxid, prevVout, scriptSig, outputs) {
  const parts = [u32le(1), varint(1), prevTxid, u32le(prevVout), varint(scriptSig.length), scriptSig, u32le(0xffffffff), varint(outputs.length)];
  for (const [sats, spk] of outputs) parts.push(u64le(sats), varint(spk.length), spk);
  parts.push(u32le(0));
  return concat(...parts);
}
function buildAtomicBeef(subjectTx, extraTxids = []) {
  const subjTxid = hash256(subjectTx);
  const recs = [Uint8Array.from([0x02, 0x00, 0xbe, 0xef]), varint(0), varint(extraTxids.length + 1)];
  for (const tid of extraTxids) recs.push(Uint8Array.from([0x02]), tid);
  recs.push(Uint8Array.from([0x00]), subjectTx);
  return concat(Uint8Array.from([0x01, 0x01, 0x01, 0x01]), subjTxid, ...recs);
}

// ============================================================================
// 1. BRC-105 Live HTTP 402 Paywall Server <-> Client + BRC-96 SPV + >70 KiB Scale
// ============================================================================
{
  const payeePriv = hexToBytes('11'.repeat(32));
  const payerPriv = hexToBytes('22'.repeat(32));
  const parentTx = buildRawTx(new Uint8Array(32), 0, Uint8Array.from([0x51]), [[2000n, Uint8Array.from([0x51])]]);
  const parentTxid = hash256(parentTx);

  let prefixSeq = 0;
  const server = createBrc105PaymentServer({
    payeePrivateKey: payeePriv,
    priceForRequest: (req) => (req?.path === '/free' ? 0n : 250n),
    checkSpv: true,
    spv: { baseHeight: 0n, scriptFlags: 0, scriptWork: 4096, minFee: 1n, headers: [] },
    knownSources: [{ rawTx: parentTx }],
    randomPrefix: () => `srv-prefix-${++prefixSeq}`,
  });

  const client = createBrc105PaymentClient({
    payerPrivateKey: payerPriv,
    randomSuffix: () => 'cli-suffix-1',
    buildAtomicPaymentTx: ({ lockingScript, satoshisRequired }) => {
      const tx = buildRawTx(parentTxid, 0, Uint8Array.from([0x51]), [[satoshisRequired, lockingScript]]);
      return buildAtomicBeef(tx, [parentTxid]);
    },
  });

  // Unauthenticated -> 401 auth-failed
  const r401 = server.handleRequest({ authenticated: false, request: { path: '/paid' } });
  assert.equal(r401.httpStatus, 401);
  assert.equal(r401.status, 'auth-failed');

  // Free endpoint -> 200 free-pass
  const rFree = server.handleRequest({ authenticated: true, payerPublicKey: client.payerPublicKey, request: { path: '/free' } });
  assert.equal(rFree.httpStatus, 200);
  assert.equal(rFree.outcome, 'free-pass');

  // Paid endpoint without x-bsv-payment -> 402 challenge
  const r402 = server.handleRequest({ authenticated: true, payerPublicKey: client.payerPublicKey, request: { path: '/paid' } });
  assert.equal(r402.httpStatus, 402);
  assert.equal(r402.outcome, 'challenge-required');
  assert.equal(r402.headers['x-bsv-payment-version'], '1.0');
  assert.equal(r402.headers['x-bsv-payment-satoshis-required'], '250');

  // Client validates challenge, derives BRC-29 script, builds Atomic BEEF, sends x-bsv-payment
  const paidReq = await client.payChallenge({ challengeHeaders: r402.headers });
  assert.equal(paidReq.status, 'ok');
  const r200 = server.handleRequest({
    authenticated: true,
    payerPublicKey: client.payerPublicKey,
    headers: paidReq.headers,
    request: { path: '/paid' },
  });
  assert.equal(r200.httpStatus, 200);
  assert.equal(r200.outcome, 'funded');
  assert.equal(r200.satoshisPaid, 250n);

  // Prefix replay MUST be refused with duplicate-reference!
  const rReplay = server.handleRequest({
    authenticated: true,
    payerPublicKey: client.payerPublicKey,
    headers: paidReq.headers,
    request: { path: '/paid' },
  });
  assert.equal(rReplay.httpStatus, 402);
  assert.equal(rReplay.status, 'duplicate-reference');

  // Next 402 challenge to same payer advertises the validated txid via x-bsv-payment-known-txids
  const r402b = server.handleRequest({ authenticated: true, payerPublicKey: client.payerPublicKey, request: { path: '/paid' } });
  assert.equal(r402b.headers['x-bsv-payment-known-txids'], r200.txidHex);

  // Per-payer kill-switch suppresses x-bsv-payment-known-txids!
  server.setPayerKnownTxidsDisabled(client.payerIdentityKeyHex, true);
  const r402c = server.handleRequest({ authenticated: true, payerPublicKey: client.payerPublicKey, request: { path: '/paid' } });
  assert.equal(r402c.headers['x-bsv-payment-known-txids'], undefined);

  // >70 KiB OP_PUSHDATA4 payment tx accepted end-to-end!
  const bigClient = createBrc105PaymentClient({
    payerPrivateKey: payerPriv,
    randomSuffix: () => 'cli-big-1',
    buildAtomicPaymentTx: ({ lockingScript, satoshisRequired }) => {
      const data = new Uint8Array(70000).fill(0xab);
      const opRet = concat(Uint8Array.from([0x00, 0x6a, 0x4e]), u32le(data.length), data);
      const tx = buildRawTx(parentTxid, 0, Uint8Array.from([0x51]), [[satoshisRequired, lockingScript], [0n, opRet]]);
      return buildAtomicBeef(tx, [parentTxid]);
    },
  });
  const bigPaid = await bigClient.payChallenge({ challengeHeaders: r402c.headers });
  assert.equal(bigPaid.status, 'ok');
  assert.ok(bigPaid.headers['x-bsv-payment'].length > 90000);
  const rBig = server.handleRequest({
    authenticated: true,
    payerPublicKey: bigClient.payerPublicKey,
    headers: bigPaid.headers,
    request: { path: '/paid' },
  });
  assert.equal(rBig.httpStatus, 200);
  assert.equal(rBig.outcome, 'funded');
}

// ============================================================================
// 2. BRC-68 Trust Anchor Resolver (Pinned SigniCert + Fail-Closed URL Gate)
// ============================================================================
{
  assert.equal(validateBrc68ManifestUrl('https://signia.babbage.systems/manifest.json').status, 'ok');
  assert.equal(validateBrc68ManifestUrl('http://signia.babbage.systems/manifest.json').status, 'unsupported');
  assert.equal(validateBrc68ManifestUrl('https://127.0.0.1/manifest.json').status, 'invalid-format');

  let fetchCalls = 0;
  const signicertJson = JSON.stringify({
    metanet: {
      trust: {
        name: 'SigniCert',
        note: 'Certifies legal first and last name, and photos',
        icon: 'https://signia.babbage.systems/images/signiaIcon.png',
        publicKey: '0295bf1c7842d14babf60daf2c733956c331f9dcb2c79e41f85fd1dda6a3fa4549',
      },
    },
  });
  const resolver = createBrc68TrustResolver({
    fetchImpl: async () => {
      fetchCalls += 1;
      return { ok: true, status: 200, text: async () => signicertJson };
    },
  });

  // Malicious URL MUST fail closed BEFORE calling fetchImpl!
  const badUrl = await resolver.resolveDomain('http://evil.example.com/manifest.json');
  assert.equal(badUrl.status, 'unsupported');
  assert.equal(fetchCalls, 0);

  const okAnchor = await resolver.resolveDomain('signia.babbage.systems');
  assert.equal(okAnchor.status, 'ok');
  assert.equal(okAnchor.name, 'SigniCert');
  assert.equal(okAnchor.publicKeyHex, '0295bf1c7842d14babf60daf2c733956c331f9dcb2c79e41f85fd1dda6a3fa4549');
  assert.equal(okAnchor.usedLegacyBabbage, false);
  assert.equal(fetchCalls, 1);

  const legacyOnly = JSON.stringify({
    babbage: { trust: { name: 'LegacyCA', note: 'Legacy fallback entry', icon: 'https://leg.example.com/i.png', publicKey: '0295bf1c7842d14babf60daf2c733956c331f9dcb2c79e41f85fd1dda6a3fa4549' } },
  });
  assert.equal(parseBrc68Manifest(legacyOnly).status, 'missing-reference');
  assert.equal(parseBrc68Manifest(legacyOnly, { allowLegacyBabbage: true }).usedLegacyBabbage, true);
}

// ============================================================================
// 3. BRC-33 PeerServ Relay Server <-> Client + Isolation + >70 KiB Scale
// ============================================================================
{
  const alice = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
  const bob = '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5';
  assert.equal(validateBrc33EndpointUrl('https://peerserv.example.com/sendMessage').endpoint, 'sendMessage');
  assert.equal(validateBrc33EndpointUrl('http://peerserv.example.com/sendMessage').status, 'unsupported');

  const relay = createBrc33PeerServRelay();
  const makeClient = (callerKey, authenticated = true) => createBrc33PeerServClient({
    baseUrl: 'https://peerserv.example.com',
    callerIdentityKey: callerKey,
    fetchImpl: async (url, init) => {
      const r = relay.handleHttp({ url, authenticated, callerIdentityKey: callerKey, body: init.body });
      return { ok: r.httpStatus >= 200 && r.httpStatus < 300, status: r.httpStatus, text: async () => r.bodyJson };
    },
  });

  const unauthClient = makeClient(bob, false);
  const uRes = await unauthClient.sendMessage({ recipient: alice, messageBox: 'payment_inbox', body: 'nope' });
  assert.equal(uRes.httpStatus, 401);

  const bobClient = makeClient(bob, true);
  const aliceClient = makeClient(alice, true);
  const bigBody = 'Hello Alice! ' + 'M'.repeat(70000);
  const sRes = await bobClient.sendMessage({ recipient: alice, messageBox: 'payment_inbox', body: bigBody });
  assert.equal(sRes.status, 'ok');
  assert.deepEqual(sRes.body, { status: 'success' });

  // Bob cannot list or delete Alice's message!
  const bobList = await bobClient.listMessages({ messageBox: 'payment_inbox' });
  assert.deepEqual(bobList.body.messages, []);
  const bobAck = await bobClient.acknowledgeMessage({ messageIds: [1] });
  assert.equal(bobAck.status, 'ok');

  // Alice receives exact >70 KiB message with sender === bob, then acknowledges & empties inbox!
  const aList1 = await aliceClient.listMessages({ messageBox: 'payment_inbox' });
  assert.equal(aList1.body.messages.length, 1);
  assert.equal(aList1.body.messages[0].sender, bob);
  assert.equal(aList1.body.messages[0].body, bigBody);

  const aAck = await aliceClient.acknowledgeMessage({ messageIds: [aList1.body.messages[0].messageId] });
  assert.deepEqual(aAck.body, { status: 'success' });
  const aList2 = await aliceClient.listMessages({ messageBox: 'payment_inbox' });
  assert.deepEqual(aList2.body.messages, []);
}

console.log('TEST_BRC105_68_33_OK');
