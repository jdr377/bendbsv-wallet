import assert from 'node:assert/strict';
import http from 'node:http';
import {
  WalletRuntime,
  MemoryCasStore,
  MemoryChainProvider,
  createLocalKeyProvider,
  createApprovalPolicy,
  deterministicEntropy,
  BRC5_DEFAULT_BINARY_PORT,
  BRC5_DEFAULT_JSON_PORT,
  BRC5_SECURE_JSON_PORT,
  createBrc5JsonServer,
  createBrc5JsonClient,
  createBrc5BinaryClient,
  createBrc6XdmWalletHandler,
  createBrc6XdmAppClient,
  BRC7_CWI_METHODS,
  createBrc7WindowCwi,
  invokeBrc7WindowCall,
} from '../index.mjs';
import { handleBrc100 } from '../extension/brc100.mjs';

const hexToBytes = (h) => Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));
const bytesToHex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');

// Pinned verbatim from ReferenceRepos/BRCs/wallet/0056.md lines 97-114
const ROOT_PRIV = hexToBytes('f0efba88c117ca2614554bb676d743f413822a31e3c8d70cfcc5fff119d20a07');
const CP_PUB_HEX = '03458d551018414b8fe1adbcef2d0afc17e1074bfab3fdde3e1b0750bdde58a9a7';
const DATA_BYTES = Array.from(hexToBytes('4252432d353620484d41432074657374'));
const BRC56_VECTORS = [
  { cp: 'self', keyId: 'k0', hmac: '99455edf49ea2156f6109466fb344c3027d4c14485581a50bf5ff0850328a269' },
  { cp: 'self', keyId: 'k95', hmac: '3a968ebaa25eaa4b1cfad138f96105bb1eb738defc066d01e37b32595900d48b' },
  { cp: 'self', keyId: 'k91538', hmac: '5a8b84fb2a7d9ce7b12feb8319f14dc6169e0be005a1a8e58d9b9b2d1ac29d47' },
  { cp: CP_PUB_HEX, keyId: 'k0', hmac: '986af579272261acf3e890bb1650124b0dfbc0b1edacda202f8ed0c3b876c072' },
  { cp: CP_PUB_HEX, keyId: 'k497', hmac: '3a5ea2bf5bcc9bc1461041737384bf258b0a3e5a475fb281a19c2972cdb1cff6' },
  { cp: CP_PUB_HEX, keyId: 'k29510', hmac: 'ecca769bb17b1775ce8ae4326fe721ba0f7ba272300741bf4a5b068cf0cebd60' },
];

async function makeRuntime() {
  const runtime = new WalletRuntime({
    network: 'mainnet',
    store: new MemoryCasStore(),
    keys: createLocalKeyProvider({ identityPriv: ROOT_PRIV }),
    chain: new MemoryChainProvider({ network: 'mainnet', height: 900000 }),
    approval: createApprovalPolicy({
      allowedOrigins: ['https://dapp.example', 'https://child.app', 'https://win.example'],
    }),
    entropy: deterministicEntropy('07'.repeat(32)),
    version: 'bendbsv-0.2.0',
  });
  return runtime;
}

function makeExtensionDispatcher(runtime) {
  return async (method, args, origin) => handleBrc100(
    { method, args },
    origin || 'https://app.example',
    {
      version: 'bendbsv-0.2.0',
      getAuthorizedWallet: async () => runtime,
      requestConnection: async () => true,
      createPayment: async () => { throw new Error('not used in substrate test'); },
      signPayment: async () => { throw new Error('not used in substrate test'); },
      abortPayment: async () => { throw new Error('not used in substrate test'); },
      importAction: async () => { throw new Error('not used in substrate test'); },
    },
  );
}

// ============================================================================
// 1. BRC-56: All 6 pinned leading-zero HMAC golden vectors on WalletRuntime + extension
// ============================================================================
{
  const runtime = await makeRuntime();
  const dispatch = makeExtensionDispatcher(runtime);

  for (const v of BRC56_VECTORS) {
    const created = await dispatch('createHmac', {
      protocolID: [2, 'hmac key vectors'],
      keyID: v.keyId,
      counterparty: v.cp,
      data: DATA_BYTES,
    }, 'https://dapp.example');
    assert.equal(bytesToHex(Uint8Array.from(created.hmac)), v.hmac, `BRC-56 HMAC mismatch for ${v.cp}/${v.keyId}`);

    const verified = await dispatch('verifyHmac', {
      protocolID: [2, 'hmac key vectors'],
      keyID: v.keyId,
      counterparty: v.cp,
      data: DATA_BYTES,
      hmac: Array.from(hexToBytes(v.hmac)),
    }, 'https://dapp.example');
    assert.equal(verified.valid, true);

    const bad = Array.from(hexToBytes(v.hmac));
    bad[0] ^= 0x01;
    await assert.rejects(
      () => dispatch('verifyHmac', {
        protocolID: [2, 'hmac key vectors'],
        keyID: v.keyId,
        counterparty: v.cp,
        data: DATA_BYTES,
        hmac: bad,
      }, 'https://dapp.example'),
    );
  }
}

// ============================================================================
// 2. BRC-5: Live loopback HTTP/1.1 JSON server+client & Binary client
// ============================================================================
{
  assert.equal(BRC5_DEFAULT_BINARY_PORT, 3301);
  assert.equal(BRC5_DEFAULT_JSON_PORT, 3321);
  assert.equal(BRC5_SECURE_JSON_PORT, 2121);

  const runtime = await makeRuntime();
  const dispatch = makeExtensionDispatcher(runtime);
  const srv = createBrc5JsonServer({ dispatch, port: 0 });
  const { baseUrl } = await srv.start();
  try {
    const client = createBrc5JsonClient({ baseUrl, origin: 'https://dapp.example' });
    const ver = await client.call('getVersion', {});
    assert.equal(ver.version, 'bendbsv-0.2.0');

    // Run BRC-56 2-leading-zero-byte HMAC vector over live HTTP JSON substrate!
    const hmacRes = await client.call('createHmac', {
      protocolID: [2, 'hmac key vectors'],
      keyID: 'k91538',
      counterparty: 'self',
      data: DATA_BYTES,
    });
    assert.equal(bytesToHex(Uint8Array.from(hmacRes.hmac)), BRC56_VECTORS[2].hmac);

    // Client fails closed in Bend on legacy alias and /v1 prefix
    await assert.rejects(() => client.call('createCertificate', {}), /ERR_BRC5_INVALID_REQUEST|invalid:route/);
    await assert.rejects(() => client.call('v1/getVersion', {}), /ERR_BRC5_INVALID_REQUEST|invalid:route/);

    // Raw HTTP negative controls against the live server:
    const rGet = await fetch(`${baseUrl}/getVersion`, { method: 'GET', headers: { origin: 'https://dapp.example' } });
    assert.equal(rGet.status, 405);
    const rGetBody = await rGet.json();
    assert.equal(rGetBody.status, 'error');

    const rV1 = await fetch(`${baseUrl}/v1/getVersion`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://dapp.example' },
      body: '{}',
    });
    assert.equal(rV1.status, 404);

    const rCt = await fetch(`${baseUrl}/getVersion`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream', origin: 'https://dapp.example' },
      body: new Uint8Array([1, 2]),
    });
    assert.equal(rCt.status, 415);

    const rNoOrig = await fetch(`${baseUrl}/getVersion`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(rNoOrig.status, 403);
  } finally {
    await srv.close();
  }

  // Binary HTTP client loopback verification (application/octet-stream, POST /<method>)
  let seenBinary = null;
  const binSrv = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      seenBinary = { method: req.method, url: req.url, ct: req.headers['content-type'], origin: req.headers.origin, body: Buffer.concat(chunks) };
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.end(Buffer.from([0, 0x2a]));
    });
  });
  await new Promise((r) => binSrv.listen(0, '127.0.0.1', r));
  try {
    const binClient = createBrc5BinaryClient({
      baseUrl: `http://127.0.0.1:${binSrv.address().port}`,
      origin: 'https://binapp.example',
    });
    const rawResp = await binClient.callRaw('getVersion', new Uint8Array([0x01, 0x02]));
    assert.deepEqual(Array.from(rawResp), [0, 0x2a]);
    assert.equal(seenBinary.method, 'POST');
    assert.equal(seenBinary.url, '/getVersion');
    assert.equal(seenBinary.ct, 'application/octet-stream');
    assert.equal(seenBinary.origin, 'https://binapp.example');
    await assert.rejects(() => binClient.callRaw('findCertificates', new Uint8Array(0)), /invalid:route/);
  } finally {
    await new Promise((r) => binSrv.close(r));
  }
}

// ============================================================================
// 3. BRC-6: Live XDM parent wallet <-> child app postMessage substrate
// ============================================================================
{
  const runtime = await makeRuntime();
  const dispatch = makeExtensionDispatcher(runtime);
  const walletHandler = createBrc6XdmWalletHandler({ dispatch });

  const childListeners = new Set();
  const childSource = {
    postMessage(data, targetOrigin) {
      for (const fn of [...childListeners]) {
        fn({ data, isTrusted: true, origin: 'https://wallet.parent', targetOrigin });
      }
    },
  };

  const client = createBrc6XdmAppClient({
    postMessage(data) {
      // Simulate parent wallet receiving child's message (and also echo to child!)
      for (const fn of [...childListeners]) {
        fn({ data, isTrusted: true, origin: 'https://child.app' }); // echo must be dropped!
      }
      void walletHandler({ data, isTrusted: true, origin: 'https://child.app', source: childSource });
    },
    addListener: (fn) => childListeners.add(fn),
    removeListener: (fn) => childListeners.delete(fn),
  });

  // Valid roundtrip (survives outgoing invocation echo!)
  const ver = await client.invoke('getVersion', {});
  assert.equal(ver.version, 'bendbsv-0.2.0');

  // BRC-56 counterparty 2-leading-zero-byte HMAC over BRC-6 XDM!
  const xdmHmac = await client.invoke('createHmac', {
    protocolID: [2, 'hmac key vectors'],
    keyID: 'k29510',
    counterparty: CP_PUB_HEX,
    data: DATA_BYTES,
  });
  assert.equal(bytesToHex(Uint8Array.from(xdmHmac.hmac)), BRC56_VECTORS[5].hmac);

  // Unknown call -> parent MUST reply with structured error (0006.md step 3), NOT silent drop
  let unkReply = null;
  const unkOutcome = await walletHandler({
    data: { type: 'CWI', isInvocation: true, id: 'u1', call: 'createCertificate', params: {} },
    isTrusted: true,
    origin: 'https://child.app',
    source: { postMessage: (msg, orig) => { unkReply = { msg, orig }; } },
  });
  assert.equal(unkOutcome.action, 'replied-error');
  assert.equal(unkReply.msg.type, 'CWI');
  assert.equal(unkReply.msg.status, 'error');
  assert.equal(unkReply.msg.id, 'u1');
  assert.equal(unkReply.msg.code, 'ERR_UNKNOWN_CALL');
  assert.equal(unkReply.orig, 'https://child.app');

  // Untrusted & null-origin -> silently dropped
  const untrustedOut = await walletHandler({
    data: { type: 'CWI', isInvocation: true, id: 'u2', call: 'getVersion', params: {} },
    isTrusted: false,
    origin: 'https://child.app',
    source: { postMessage: () => { throw new Error('must not reply to untrusted'); } },
  });
  assert.equal(untrustedOut.decision, 'drop-untrusted');

  const nullOrigOut = await walletHandler({
    data: { type: 'CWI', isInvocation: true, id: 'u3', call: 'getVersion', params: {} },
    isTrusted: true,
    origin: 'null',
    source: { postMessage: () => { throw new Error('must not reply to null origin'); } },
  });
  assert.equal(nullOrigOut.decision, 'drop-bad-origin');

  // App-side rejects exclusive (both result & error) response
  const badListeners = new Set();
  const badClient = createBrc6XdmAppClient({
    postMessage(data) {
      queueMicrotask(() => {
        for (const fn of [...badListeners]) {
          fn({
            data: { type: 'CWI', id: data.id, status: 'error', code: 'E', description: 'Both!', result: { version: 'x' } },
            isTrusted: true,
          });
        }
      });
    },
    addListener: (fn) => badListeners.add(fn),
    removeListener: (fn) => badListeners.delete(fn),
  });
  await assert.rejects(() => badClient.invoke('getVersion', {}), /exclusive/);
}

// ============================================================================
// 4. BRC-7: Window `window.CWI` 28-method gating, pre-auth probes, no legacy aliases
// ============================================================================
{
  assert.equal(BRC7_CWI_METHODS.length, 28);
  assert.equal(BRC7_CWI_METHODS.includes('createCertificate'), false);
  assert.equal(BRC7_CWI_METHODS.includes('findCertificates'), false);

  const runtime = await makeRuntime();
  const dispatch = makeExtensionDispatcher(runtime);
  let authed = false;
  const cwi = createBrc7WindowCwi({
    isAuthenticated: () => authed,
    dispatch: (method, params) => dispatch(method, params, 'https://win.example'),
  });

  // Pre-auth probes succeed unauthenticated
  assert.equal((await cwi.getVersion({})).version, 'bendbsv-0.2.0');
  assert.equal((await cwi.isAuthenticated({})).authenticated, true);

  // Sensitive method fails closed before authentication
  await assert.rejects(() => cwi.getPublicKey({ identityKey: true }), /ERR_AUTHENTICATION_REQUIRED|authentication is required/i);

  // Non-object params rejected even when authenticated
  authed = true;
  await assert.rejects(() => cwi.getPublicKey('not-an-object'), /ERR_INVALID_PARAMS|plain object/i);
  await assert.rejects(() => cwi.getPublicKey([1, 2, 3]), /ERR_INVALID_PARAMS|plain object/i);

  // Legacy alias rejected by Bend gate
  await assert.rejects(
    () => invokeBrc7WindowCall({ method: 'createCertificate', params: {}, authenticated: true, dispatch }),
    /ERR_UNKNOWN_METHOD|Unknown or deprecated/,
  );

  // Authenticated call succeeds including BRC-56 leading-zero HMAC vector & BRC-7 encrypt/decrypt example
  const pub = await cwi.getPublicKey({ identityKey: true });
  assert.equal(pub.publicKey, '035818cd7cc614fea816c8b39eebe6e43cafc635451ec5a873f8757b418aaae91a');
  const winHmac = await cwi.createHmac({
    protocolID: [2, 'hmac key vectors'],
    keyID: 'k497',
    counterparty: CP_PUB_HEX,
    data: DATA_BYTES,
  });
  assert.equal(bytesToHex(Uint8Array.from(winHmac.hmac)), BRC56_VECTORS[4].hmac);
  const enc = await cwi.encrypt({
    plaintext: Array.from(new TextEncoder().encode('Hello BRCs!')),
    protocolID: [0, 'Hello World'],
    keyID: '1',
  });
  const dec = await cwi.decrypt({
    ciphertext: enc.ciphertext,
    protocolID: [0, 'Hello World'],
    keyID: '1',
  });
  assert.equal(new TextDecoder().decode(Uint8Array.from(dec.plaintext)), 'Hello BRCs!');
}

console.log('TEST_BRC56_5_6_7_SUBSTRATES_OK (6/6 HMAC vectors + live BRC-5 HTTP + live BRC-6 XDM + live BRC-7 window.CWI)');
