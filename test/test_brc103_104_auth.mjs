import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import * as consumer from '@bendbsv/core/consumer';
import * as walletCore from '@bendbsv/core/wallet';
import {
  WalletRuntime,
  WalletError,
  MemoryCasStore,
  MemoryChainProvider,
  createLocalKeyProvider,
  createCompanionSignerDevice,
  createDelegatedKeyProvider,
  createAuthPeer,
  createAuthFetch,
  createAuthHttpHandler,
  encodeVerifiableCertificate,
  serializeAuthMessage,
  extractBrc104Headers,
  deterministicEntropy,
} from '../index.mjs';
import * as browserEntry from '../browser.mjs';

const hex = (b) => Buffer.from(b).toString('hex');

const ALICE_ID_PRIV = new Uint8Array(32); ALICE_ID_PRIV[31] = 11;
const BOB_ID_PRIV = new Uint8Array(32); BOB_ID_PRIV[31] = 42;
const CAROL_ID_PRIV = new Uint8Array(32); CAROL_ID_PRIV[31] = 63;
const CERTIFIER_PRIV = new Uint8Array(32); CERTIFIER_PRIV[31] = 91;

function assertNoSecretLeak(value, secrets, label) {
  const serialized = typeof value === 'string' ? value : JSON.stringify(value, (_, v) => (typeof v === 'bigint' ? v.toString() : v));
  for (const secret of secrets) {
    assert.equal(serialized.includes(hex(secret)), false, `secret hex leaked in ${label}`);
    assert.equal(serialized.includes(JSON.stringify(Array.from(secret))), false, `secret array leaked in ${label}`);
  }
}

async function issueVerifiableCertForSubject({ subjectRuntime, certifierPriv, certTypeBytes, serialBytes, revTxid, fieldName, fieldPlaintext, verifierPub }) {
  const certifierPub = consumer.publicKeyFromPrivate(certifierPriv).publicKey;
  const certTypeB64 = Buffer.from(certTypeBytes).toString('base64');
  const serialB64 = Buffer.from(serialBytes).toString('base64');
  const fieldKey = new Uint8Array(32).fill(0x51);
  const fieldIv = new Uint8Array(32).fill(0x41);
  const gcm = consumer.aesGcmEncrypt(fieldKey, fieldIv, new Uint8Array(0), Buffer.from(fieldPlaintext));
  assert.equal(gcm.status, 'ok');
  const encVal = Buffer.concat([fieldIv, gcm.ciphertext, gcm.tag]).toString('base64');
  const wrap = walletCore.brc2Encrypt({
    securityLevel: 2,
    protocolName: 'certificate field encryption',
    keyId: fieldName,
    counterparty: subjectRuntime.getIdentityKey(),
    iv: new Uint8Array(32).fill(0x61),
    plaintext: fieldKey,
    privateKey: certifierPriv,
  });
  assert.equal(wrap.status, 'ok');
  const preRes = walletCore.certificates.serialize({
    type: certTypeB64,
    serialNumber: serialB64,
    subject: hex(subjectRuntime.getIdentityKey()),
    certifier: hex(certifierPub),
    revocationOutpoint: hex(revTxid) + '.0',
    fields: { [fieldName]: encVal },
    signature: '3006020101020102',
  });
  assert.equal(preRes.status, 'ok');
  const certSig = walletCore.brc3CreateSignature({
    securityLevel: 2,
    protocolName: 'certificate signature',
    keyId: `${certTypeB64} ${serialB64}`,
    counterparty: 'anyone',
    data: preRes.binary.slice(0, -8),
    privateKey: certifierPriv,
  });
  assert.equal(certSig.status, 'ok');

  const acquired = await subjectRuntime.acquireCertificate({
    type: certTypeB64,
    certifier: hex(certifierPub),
    acquisitionProtocol: 'direct',
    serialNumber: serialB64,
    revocationOutpoint: hex(revTxid) + '.0',
    signature: hex(certSig.signature),
    fields: { [fieldName]: encVal },
    keyringRevealer: 'certifier',
    keyringForSubject: { [fieldName]: Buffer.from(wrap.ciphertext).toString('base64') },
  }, 'https://peer.example');

  const proved = await subjectRuntime.proveCertificate({
    certificate: acquired,
    verifier: hex(verifierPub),
    fieldsToReveal: [fieldName],
  }, 'https://peer.example');

  return {
    certificateBinary: acquired.certificateBinary,
    keyringForVerifier: proved.keyringForVerifier,
    encoded: encodeVerifiableCertificate({
      certificateBinary: acquired.certificateBinary,
      keyringForVerifier: proved.keyringForVerifier,
    }),
  };
}

function sendRawHttpRequest(port, rawHttp) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.0.0.1', port }, () => {
      socket.write(rawHttp);
    });
    const chunks = [];
    socket.on('data', (c) => chunks.push(c));
    socket.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    socket.on('error', reject);
  });
}

async function main() {
  // Browser bundle exposes BRC-103/104 exports cleanly (no node:http dependency!)
  assert.equal(typeof browserEntry.createAuthPeer, 'function');
  assert.equal(typeof browserEntry.createAuthFetch, 'function');
  assert.equal(typeof browserEntry.createAuthHttpHandler, 'function');

  const certifierPub = consumer.publicKeyFromPrivate(CERTIFIER_PRIV).publicKey;
  const certTypeBytes = new Uint8Array(32).fill(0x77);
  const revTxid = new Uint8Array(32).fill(0x11);

  const certPolicyAdapter = {
    authorize: async () => 'authorized',
    authenticateRevealer: async () => hex(certifierPub),
    revocation: async () => ({
      issuer: certifierPub,
      observation: { txid: revTxid, vout: 0, status: 'unspent' },
    }),
  };

  // Alice uses local software custody; Bob uses delegated companion signer custody!
  const aliceKeys = createLocalKeyProvider({ identityPriv: ALICE_ID_PRIV });
  const bobDevice = createCompanionSignerDevice({ identityPriv: BOB_ID_PRIV });
  const bobKeys = createDelegatedKeyProvider(bobDevice);
  const carolKeys = createLocalKeyProvider({ identityPriv: CAROL_ID_PRIV });

  const aliceWallet = new WalletRuntime({
    store: new MemoryCasStore(),
    keys: aliceKeys,
    chain: new MemoryChainProvider(),
    approval: { authorize: async () => 'authorized' },
    certificatePolicy: certPolicyAdapter,
    entropy: deterministicEntropy('aa'.repeat(16)),
  });
  const bobWallet = new WalletRuntime({
    store: new MemoryCasStore(),
    keys: createLocalKeyProvider({ identityPriv: BOB_ID_PRIV }),
    chain: new MemoryChainProvider(),
    approval: { authorize: async () => 'authorized' },
    certificatePolicy: certPolicyAdapter,
    entropy: deterministicEntropy('bb'.repeat(16)),
  });
  // Bob's delegated wallet for BRC-103/104 signing through companion signer boundary
  const bobDelegatedWallet = new WalletRuntime({
    store: new MemoryCasStore(),
    keys: bobKeys,
    chain: new MemoryChainProvider(),
    approval: { authorize: async () => 'authorized' },
    entropy: deterministicEntropy('cc'.repeat(16)),
  });

  // Issue real BRC-52 certificates for Alice and Bob
  const bobCertForAlice = await issueVerifiableCertForSubject({
    subjectRuntime: bobWallet,
    certifierPriv: CERTIFIER_PRIV,
    certTypeBytes,
    serialBytes: new Uint8Array(32).fill(0x88),
    revTxid,
    fieldName: 'email',
    fieldPlaintext: 'bob@example.com',
    verifierPub: aliceWallet.getIdentityKey(),
  });
  const aliceCertForBob = await issueVerifiableCertForSubject({
    subjectRuntime: aliceWallet,
    certifierPriv: CERTIFIER_PRIV,
    certTypeBytes,
    serialBytes: new Uint8Array(32).fill(0x99),
    revTxid,
    fieldName: 'role',
    fieldPlaintext: 'auditor',
    verifierPub: bobDelegatedWallet.getIdentityKey(),
  });

  // =========================================================================
  // PART A: BRC-103 Peer-to-Peer Mutual Auth (OP 73)
  // =========================================================================
  let now = 1700000000n;
  const alicePeer = aliceWallet.createAuthPeer({
    clock: () => now,
    sessionTtl: 600n,
    maxClockSkew: 30n,
  });
  const bobPeer = bobDelegatedWallet.createAuthPeer({
    clock: () => now,
    sessionTtl: 600n,
    maxClockSkew: 30n,
  });

  const certPolicyForBob = {
    certifiers: [certifierPub],
    types: [{ typeId: certTypeBytes, fields: ['email'] }],
    revocation: { observations: [{ txid: revTxid, vout: 0, status: 'unspent' }], allowDisabledTypes: [] },
  };
  const certPolicyForAlice = {
    certifiers: [certifierPub],
    types: [{ typeId: certTypeBytes, fields: ['role'] }],
    revocation: { observations: [{ txid: revTxid, vout: 0, status: 'unspent' }], allowDisabledTypes: [] },
  };

  // 1. Mutual handshake with certificate returned in initialResponse
  const hs1 = alicePeer.initiateHandshake({ expectedPeer: bobPeer.identityKey, certPolicy: certPolicyForBob });
  const hs2 = await bobPeer.receiveInitialRequest(hs1.message, {
    certsToSend: [bobCertForAlice],
  });
  assert.equal(hs2.peerIdentityKeyHex, alicePeer.identityKeyHex);

  // Negative control: tampered signature on initialResponse MUST fail!
  const tamperedHs2 = { ...hs2.message, signature: hs2.message.signature.slice() };
  tamperedHs2.signature[tamperedHs2.signature.length - 1] ^= 0xff;
  await assert.rejects(alicePeer.receiveInitialResponse(tamperedHs2), (e) => e instanceof WalletError);

  // Valid initialResponse completes handshake & verifies Bob's BRC-52 certificate inside Bend OP 73!
  const hs3 = await alicePeer.receiveInitialResponse(hs2.message);
  assert.equal(hs3.peerIdentityKeyHex, bobPeer.identityKeyHex);
  assert.equal(hs3.verifiedCertificates.length, 1);
  assert.deepEqual(hs3.verifiedCertificates[0].revealedFields, { email: 'bob@example.com' });

  // Before Alice sends a signed message, Bob has not yet verified Alice's signature -> Bend rejects premature server cert request!
  assert.equal(bobPeer.getSession(alicePeer.identityKey).authenticated, false);
  assert.throws(
    () => bobPeer.sendCertificateRequest({ peerIdentityKey: alicePeer.identityKey, certPolicy: certPolicyForAlice }),
    (e) => e instanceof WalletError && e.status === 'invalid-transition',
  );

  // 2. Bidirectional general signed messages + replay & tamper controls
  const msg1 = alicePeer.sendGeneral({ peerIdentityKey: bobPeer.identityKey, payload: 'hello from alice' });
  const recv1 = bobPeer.receiveGeneral(msg1.message);
  assert.equal(recv1.peerIdentityKeyHex, alicePeer.identityKeyHex);
  assert.equal(recv1.text(), 'hello from alice');
  assert.equal(bobPeer.getSession(alicePeer.identityKey).authenticated, true);

  // Replay of exact same message MUST fail!
  assert.throws(() => bobPeer.receiveGeneral(msg1.message), (e) => e instanceof WalletError && e.status === 'invalid-transition');

  // Tampered payload MUST fail!
  const msg2 = bobPeer.sendGeneral({ peerIdentityKey: alicePeer.identityKey, payload: 'reply from bob' });
  const tamperedMsg2 = { ...msg2.message, payload: new TextEncoder().encode('reply from eve') };
  assert.throws(() => alicePeer.receiveGeneral(tamperedMsg2), (e) => e instanceof WalletError);
  // Untampered msg2 succeeds
  const recv2 = alicePeer.receiveGeneral(msg2.message);
  assert.equal(recv2.text(), 'reply from bob');

  // 3. Post-handshake BRC-52 certificate request & response (now that mutual auth is complete on Bob too!)
  const cReq = bobPeer.sendCertificateRequest({ peerIdentityKey: alicePeer.identityKey, certPolicy: certPolicyForAlice });
  const cReqRecv = alicePeer.receiveCertificateRequest(cReq.message);
  assert.equal(cReqRecv.peerIdentityKeyHex, bobPeer.identityKeyHex);
  const cResp = alicePeer.sendCertificateResponse({
    peerIdentityKey: bobPeer.identityKey,
    certificates: [aliceCertForBob],
  });
  const cRespRecv = await bobPeer.receiveCertificateResponse(cResp.message);
  assert.equal(cRespRecv.verifiedCertificates.length, 1);
  assert.deepEqual(cRespRecv.verifiedCertificates[0].revealedFields, { role: 'auditor' });

  // 4. Wrong expectedPeer fails closed
  const wrongPeerClient = createAuthPeer({ keys: aliceKeys, entropy: deterministicEntropy('dd'.repeat(16)), clock: () => now });
  const badHs1 = wrongPeerClient.initiateHandshake({ expectedPeer: carolKeys.identityPub });
  const badHs2 = await bobPeer.receiveInitialRequest(badHs1.message);
  await assert.rejects(wrongPeerClient.receiveInitialResponse(badHs2.message), (e) => e instanceof WalletError);

  // 5. Revoked certificate rejected via setRevocationView (status: 'spent')
  const revClient = createAuthPeer({ keys: aliceKeys, entropy: deterministicEntropy('ee'.repeat(16)), clock: () => now });
  const revServer = createAuthPeer({ keys: bobKeys, entropy: deterministicEntropy('ef'.repeat(16)), clock: () => now });
  const rHs1 = revClient.initiateHandshake();
  const rHs2 = await revServer.receiveInitialRequest(rHs1.message);
  await revClient.receiveInitialResponse(rHs2.message);
  revClient.setRevocationView({
    peerIdentityKey: revServer.identityKey,
    revocation: { observations: [{ txid: revTxid, vout: 0, status: 'spent' }], allowDisabledTypes: [] },
  });
  const rCReq = revClient.sendCertificateRequest({
    peerIdentityKey: revServer.identityKey,
    certPolicy: { certifiers: [certifierPub], types: [{ typeId: certTypeBytes, fields: ['email'] }] },
  });
  revServer.receiveCertificateRequest(rCReq.message);
  const rCResp = revServer.sendCertificateResponse({
    peerIdentityKey: revClient.identityKey,
    certificates: [bobCertForAlice],
  });
  await assert.rejects(revClient.receiveCertificateResponse(rCResp.message), (e) => e instanceof WalletError);

  // 6. Expired session rejected when clock advances past sessionTtl
  now += 700n;
  assert.throws(
    () => alicePeer.sendGeneral({ peerIdentityKey: bobPeer.identityKey, payload: 'too late' }),
    (e) => e instanceof WalletError,
  );
  // Reset clock for Part B
  now = 1700000000n;

  // =========================================================================
  // PART B: BRC-104 Authenticated HTTP Transport (OP 74 + Real Node HTTP Loopback)
  // =========================================================================
  let serverCalls = 0;
  let requireCertsMode = false;
  const authHandler = createAuthHttpHandler({
    runtime: bobDelegatedWallet,
    clock: () => now,
    sessionTtl: 600n,
    maxClockSkew: 30n,
    onCertificatesRequested: async () => [bobCertForAlice],
    handler: async (ctx) => {
      serverCalls += 1;
      if (requireCertsMode && ctx.verifiedCertificates.length === 0) {
        return { status: 403, json: { error: 'cert-required' } };
      }
      if (ctx.method === 'GET' && ctx.path === '/api/ping') {
        return {
          status: 200,
          headers: [['x-bsv-server-tag', 'pong-v1']],
          json: {
            ok: true,
            query: ctx.query,
            peer: ctx.peerIdentityKeyHex,
            signedHeaders: ctx.signedHeaders,
          },
        };
      }
      if (ctx.method === 'POST' && ctx.path === '/api/echo') {
        const data = ctx.json();
        return {
          status: 201,
          headers: [['x-bsv-echo-id', 'echo-99']],
          json: {
            received: data,
            peer: ctx.peerIdentityKeyHex,
            certs: ctx.verifiedCertificates.map((c) => c.revealedFields),
          },
        };
      }
      return { status: 404, json: { error: 'not-found' } };
    },
  });

  const server = http.createServer(authHandler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const authFetch = aliceWallet.createAuthFetch({
      clock: () => now,
      sessionTtl: 600n,
      maxClockSkew: 30n,
      requestedCertificates: certPolicyForBob,
    });

    // 1. Automatic /.well-known/auth handshake + signed GET + signed response verification!
    const getRes = await authFetch(`${baseUrl}/api/ping?item=42&mode=fast`, {
      headers: [['x-bsv-client-note', 'hello-http']],
    });
    assert.equal(getRes.status, 200);
    assert.equal(getRes.peerIdentityKeyHex, bobDelegatedWallet.createAuthPeer().identityKeyHex);
    assert.equal(getRes.verifiedCertificates.length, 1);
    assert.deepEqual(getRes.verifiedCertificates[0].revealedFields, { email: 'bob@example.com' });
    const getJson = await getRes.json();
    assert.equal(getJson.ok, true);
    assert.equal(getJson.query, '?item=42&mode=fast');
    assert.equal(getJson.peer, hex(aliceWallet.getIdentityKey()));
    assert.deepEqual(getJson.signedHeaders, [['x-bsv-client-note', 'hello-http']]);
    assert.deepEqual(getRes.signedHeaders, [['x-bsv-server-tag', 'pong-v1']]);

    // 2. Subsequent POST reuses established session (no second handshake) & verifies signed JSON body + headers
    const postRes = await authFetch(`${baseUrl}/api/echo`, {
      method: 'POST',
      headers: [['content-type', 'application/json'], ['x-bsv-invoice', 'inv-77']],
      body: JSON.stringify({ amount: 500, memo: 'brc104-post' }),
    });
    assert.equal(postRes.status, 201);
    const postJson = await postRes.json();
    assert.deepEqual(postJson.received, { amount: 500, memo: 'brc104-post' });
    assert.deepEqual(postRes.signedHeaders, [['x-bsv-echo-id', 'echo-99']]);

    // 3. Post-handshake certificate exchange over HTTP (/.well-known/auth certificateRequest -> certificateResponse)
    const certEx = await authFetch.requestCertificates(baseUrl, certPolicyForBob);
    assert.equal(certEx.verifiedCertificates.length, 1);
    assert.deepEqual(certEx.verifiedCertificates[0].revealedFields, { email: 'bob@example.com' });

    // 4. Negative control: unauthenticated HTTP request rejected with 401
    const unauthRes = await fetch(`${baseUrl}/api/ping`);
    assert.equal(unauthRes.status, 401);

    // 5. Negative control: duplicate x-bsv-auth-* header rejected with 400 via Bend OP 74 parseRawHttpHeaders!
    assert.throws(
      () => extractBrc104Headers([
        'x-bsv-auth-version', '0.1',
        'X-BSV-Auth-Version', '0.1',
      ]),
      (e) => e instanceof WalletError && e.status === 'invalid-format',
    );
    const dupRaw = [
      'GET /api/ping HTTP/1.1',
      `Host: 127.0.0.1:${port}`,
      'Connection: close',
      'x-bsv-auth-version: 0.1',
      'X-BSV-Auth-Version: 0.1',
      '',
      '',
    ].join('\r\n');
    const dupResp = await sendRawHttpRequest(port, dupRaw);
    assert.ok(dupResp.startsWith('HTTP/1.1 400 '), `expected 400 for duplicate x-bsv-auth header, got: ${dupResp.slice(0, 80)}`);
    assert.ok(dupResp.includes('duplicate BRC-104 header'));

    // 6. Negative control: tampered signature on outgoing request rejected with 401
    const tamperReqFetch = createAuthFetch({
      peer: authFetch.peer,
      fetchImpl: async (url, init) => {
        const h = new Headers(init.headers);
        if (h.has('x-bsv-auth-signature')) {
          const orig = h.get('x-bsv-auth-signature');
          const flipped = (orig.startsWith('00') ? 'ff' : '00') + orig.slice(2);
          h.set('x-bsv-auth-signature', flipped);
        }
        return fetch(url, { ...init, headers: h });
      },
    });
    // Establish session on tamperReqFetch origin map first
    await tamperReqFetch.handshake(baseUrl);
    await assert.rejects(
      tamperReqFetch(`${baseUrl}/api/ping`),
      (e) => e instanceof WalletError && e.status === 'auth-failed',
    );

    // 7. Negative control: MITM tampers with signed HTTP response body -> authFetch rejects!
    const tamperRespFetch = createAuthFetch({
      keys: aliceKeys,
      entropy: deterministicEntropy('f1'.repeat(16)),
      clock: () => now,
      fetchImpl: async (url, init) => {
        const real = await fetch(url, init);
        if (String(url).includes('/api/ping')) {
          const buf = new Uint8Array(await real.arrayBuffer());
          buf[0] ^= 0x20; // corrupt response body after server signed it!
          return new Response(buf, { status: real.status, headers: real.headers });
        }
        return real;
      },
    });
    await assert.rejects(
      tamperRespFetch(`${baseUrl}/api/ping`),
      (e) => e instanceof WalletError,
    );

    // 8. Negative control: MITM swaps x-bsv-auth-request-id in server response -> authFetch rejects!
    const wrongReqIdFetch = createAuthFetch({
      keys: aliceKeys,
      entropy: deterministicEntropy('f2'.repeat(16)),
      clock: () => now,
      fetchImpl: async (url, init) => {
        const real = await fetch(url, init);
        if (String(url).includes('/api/ping')) {
          const h = new Headers(real.headers);
          h.set('x-bsv-auth-request-id', Buffer.alloc(32, 0x99).toString('base64'));
          return new Response(await real.arrayBuffer(), { status: real.status, headers: h });
        }
        return real;
      },
    });
    await assert.rejects(
      wrongReqIdFetch(`${baseUrl}/api/ping`),
      (e) => e instanceof WalletError,
    );

    // 9. Negative control: expired HTTP session rejected when clock advances past TTL
    now += 700n;
    await assert.rejects(
      authFetch(`${baseUrl}/api/ping`),
      (e) => e instanceof WalletError,
    );

    // 10. Private key non-leakage across custody, peer, wire messages, and state
    const secrets = [ALICE_ID_PRIV, BOB_ID_PRIV, CAROL_ID_PRIV, CERTIFIER_PRIV];
    assertNoSecretLeak(aliceKeys, secrets, 'aliceKeys');
    assertNoSecretLeak(bobKeys, secrets, 'bobKeys');
    assertNoSecretLeak(bobDevice, secrets, 'bobDevice');
    assertNoSecretLeak(serializeAuthMessage(hs1.message), secrets, 'initialRequest');
    assertNoSecretLeak(serializeAuthMessage(hs2.message), secrets, 'initialResponse');
    assertNoSecretLeak(hex(alicePeer.getStateBytes()), secrets, 'alice AST1 state');
    assertNoSecretLeak(hex(bobPeer.getStateBytes()), secrets, 'bob AST1 state');
    assert.ok(serverCalls >= 2);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }

  console.log('BRC103_104_AUTH_OK peer_handshake=ok certs=ok replay_rejected=ok tamper_rejected=ok http_loopback=ok dup_header_400=ok expiry=ok custody_clean=ok');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
