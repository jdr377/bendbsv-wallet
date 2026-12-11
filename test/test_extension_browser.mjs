import assert from 'node:assert/strict';
import * as consumer from '@bendbsv/core/consumer';
import * as bendWallet from '@bendbsv/core/wallet';
import { buildMinedBeef } from '../browser.mjs';
import { paymentFixture } from './fixtures/browser_payment.mjs';
import { mainnetBlock1HeaderHex } from './fixtures/mainnet_header.mjs';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const sdk = process.env.BRC100_SDK_SOURCE ?? path.resolve(root, '../bendbsv/ReferenceRepos/ts-stack/packages/sdk/src/wallet/WalletClient.ts');
const chromePath = process.env.CHROME_BIN ?? (process.platform === 'win32'
  ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : 'google-chrome');
const temporaryRoot = await realpath(tmpdir());
const temporary = await mkdtemp(path.join(temporaryRoot, 'bendbsv-cwi-test-'));
const clientPath = path.join(temporary, 'client.js');
const extension = await realpath(path.join(root, 'extension/dist'));
const adapterEntry = path.join(temporary, 'sdk-entry.ts');
const transactionSource = path.resolve(path.dirname(sdk), '../transaction/Transaction.ts');
await writeFile(adapterEntry, [
  'export { default } from ' + JSON.stringify(path.resolve(sdk).replaceAll('\\', '/')) + ';',
  'export { default as Transaction } from ' + JSON.stringify(transactionSource.replaceAll('\\', '/')) + ';',
].join('\n'));
const build = spawnSync('bun', ['build', adapterEntry, '--target', 'browser', '--outfile', clientPath], { stdio: 'inherit' });
if (build.error) throw build.error;
assert.equal(build.status, 0, 'Bundle the pinned WalletClient first');
const client = await readFile(clientPath);
const server = http.createServer((request, response) => {
  if (request.url === '/client.js') {
    response.writeHead(200, { 'content-type': 'application/javascript' }).end(client);
  } else {
    response.writeHead(200, { 'content-type': 'text/html' }).end('<title>BendBSV dApp interoperability test</title>');
  }
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
let browser;
try {
  browser = spawn(chromePath, [
    '--headless=new', '--no-first-run', '--disable-sync', '--enable-unsafe-extension-debugging',
    '--remote-debugging-pipe', '--user-data-dir=' + path.join(temporary, 'chrome'), 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'], windowsHide: true });
  const exited = once(browser, 'exit');
  let buffer = '';
  let id = 0;
  let headerFixture;
  const pending = new Map();
  browser.stdio[4].setEncoding('utf8');
  browser.stdio[4].on('data', (data) => {
    buffer += data;
    let offset;
    while ((offset = buffer.indexOf('\0')) >= 0) {
      const message = JSON.parse(buffer.slice(0, offset));
      buffer = buffer.slice(offset + 1);
      const receive = pending.get(message.id);
      if (receive) receive(message);
      if (headerFixture && message.method === 'Fetch.requestPaused') {
        headerFixture(message).catch((error) => { console.error(error.message); });
      }
    }
  });
  function cdp(method, params = {}, sessionId) {
    return new Promise((resolve, reject) => {
      const ticket = ++id;
      const timer = setTimeout(() => {
        pending.delete(ticket);
        reject(new Error('Timed out on ' + method));
      }, 20000);
      pending.set(ticket, (message) => {
        clearTimeout(timer);
        pending.delete(ticket);
        if (message.error) reject(new Error(method + ': ' + message.error.message));
        else resolve(message.result);
      });
      browser.stdio[3].write(JSON.stringify({ id: ticket, sessionId, method, params }) + '\0', (error) => {
        if (!error) return;
        clearTimeout(timer);
        pending.delete(ticket);
        reject(error);
      });
    });
  }
  async function attach(targetId) {
    return (await cdp('Target.attachToTarget', { targetId, flatten: true })).sessionId;
  }
  async function evaluate(sessionId, expression) {
    const reply = await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
    assert.ok(!reply.exceptionDetails, reply.exceptionDetails?.exception?.description?.split('\n')[0] ?? 'Browser evaluation failure');
    return reply.result.value;
  }
  async function findTarget(predicate) {
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const list = await cdp('Target.getTargets');
      const found = list.targetInfos.find(predicate);
      if (found) return found.targetId;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw new Error('Browser target did not appear.');
  }
  async function waitPage(sessionId, expression) {
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const result = await evaluate(sessionId, expression);
      if (result) return;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw new Error('Page not ready: ' + expression);
  }

  try {
    const installed = await cdp('Extensions.loadUnpacked', { path: extension });
    const privateOrigin = 'chrome-extension://' + installed.id;
    const worker = await attach(await findTarget((target) => target.type === 'service_worker' && target.url.startsWith(privateOrigin)));
    const port = server.address().port;
    const origin = 'http://127.0.0.1:' + port;
    const foreignOrigin = 'http://localhost:' + port;
    const dappTarget = (await cdp('Target.createTarget', { url: origin })).targetId;
    const dapp = await attach(dappTarget);
    await waitPage(dapp, 'location.origin === ' + JSON.stringify(origin) + ' && Boolean(window.CWI)');
    const call = (method, args = {}, originator) =>
      'wallet[' + JSON.stringify(method) + '](' + JSON.stringify(args) + ',' + JSON.stringify(originator) +
      ').then(value => ({value}), error => ({error:{code:error.code, message:error.message}}))';
    assert.equal(await evaluate(dapp, 'import("/client.js").then(({default: Client}) => { window.wallet = new Client("auto"); return true; })'), true);
    const probe = await evaluate(dapp, call('getVersion'));
    assert.ok(probe.value, JSON.stringify(probe) + ' bridge: ' + JSON.stringify(await evaluate(dapp, 'window.CWI.getVersion({}).then(value => ({value}), error => ({error:error.message}))')));
    assert.match(probe.value.version, /^BendBSV /);
    assert.match((await evaluate(dapp, call('getPublicKey', { identityKey: true }))).error.message, /unlock/i);
    assert.equal(await evaluate(dapp, 'typeof window.chrome.storage'), 'undefined');
    assert.equal(await evaluate(dapp, 'typeof window.CWI.unlock'), 'undefined');
    await evaluate(dapp, 'window.connection = wallet.waitForAuthentication({}); true');

    await cdp('Target.activateTarget', { targetId: dappTarget });
    assert.equal(await evaluate(worker, 'chrome.action.openPopup().then(() => true)'), true);
    const popup = await attach(await findTarget((target) => target.url === privateOrigin + '/wallet.html'));
    await waitPage(popup, 'document.readyState === "complete"');
    const management = (method, args = {}) =>
      'chrome.runtime.sendMessage(' + JSON.stringify({ channel: 'wallet-ui', method, ...args }) + ')';
    const pass = 'temporary-test-vault-password';
    assert.equal(await evaluate(popup, 'document.querySelector("#password").value = ' + JSON.stringify(pass) +
      '; document.querySelector("#unlock-form").requestSubmit(); true'), true);
    await waitPage(popup, 'document.querySelector("#phrase").textContent.split(" ").length === 12');
    const status = await evaluate(popup, management('status'));
    assert.deepEqual(status.value.requests, [origin]);
    assert.equal((await evaluate(popup, management('grant', { origin: foreignOrigin }))).ok, false);
    await waitPage(popup, 'document.querySelector("#requests button") !== null');
    assert.equal(await evaluate(popup, 'document.querySelector("#requests button").click(); true'), true);
    assert.deepEqual(await evaluate(dapp, 'window.connection'), { authenticated: true });
    assert.deepEqual((await evaluate(dapp, call('isAuthenticated'))).value, { authenticated: true });
    assert.deepEqual((await evaluate(dapp, call('getNetwork'))).value, { network: 'mainnet' });
    const key = (await evaluate(dapp, call('getPublicKey', { identityKey: true }))).value.publicKey;
    assert.match(key, /^(02|03)[a-f0-9]{64}$/);
    const funding = paymentFixture(key);
    const broadcasts = [];
    let callerSpent = false;
    headerFixture = async ({ sessionId, params }) => {
      const { pathname } = new URL(params.request.url);
      let body;
      let responseCode = 200;
      let contentType = 'application/json';
      if (pathname.endsWith('/tip')) {
        body = { height: 1, rawHeader: mainnetBlock1HeaderHex };
      } else if (pathname.endsWith('/headers')) {
        body = Buffer.from(mainnetBlock1HeaderHex, 'hex');
      } else if (pathname.endsWith('/arcade/policy')) {
        body = { policy: { miningFee: { satoshis: 100, bytes: 1000 } } };
      } else if (pathname.endsWith('/txo/spends')) {
        body = callerSpent ? { [funding.displayTxid + '.2']: '99'.repeat(32) } : {};
      } else if (pathname.endsWith('/beef/' + funding.displayTxid + '/proof')) {
        body = funding.bump;
      } else if (pathname.endsWith('/beef/' + funding.displayTxid + '/tx')) {
        body = funding.funding;
      } else if (pathname.endsWith('/arcade/tx') && params.request.method === 'POST') {
        broadcasts.push(params.request.postDataEntries?.[0]?.bytes ?? '');
        responseCode = broadcasts.length === 1 ? 503 : 200;
        body = { txStatus: 'SEEN_ON_NETWORK' };
      } else {
        responseCode = 404;
        body = {};
      }
      if (Buffer.isBuffer(body)) contentType = 'application/octet-stream';
      else body = Buffer.from(JSON.stringify(body));
      await cdp('Fetch.fulfillRequest', {
        requestId: params.requestId, responseCode, responseHeaders: [{ name: 'Content-Type', value: contentType }],
        body: body.toString('base64'),
      }, sessionId);
    };
    await cdp('Fetch.enable', { patterns: [{ urlPattern: 'https://api.1sat.app/*' }] }, worker);
    assert.deepEqual(await evaluate(popup, management('syncHeaders')), { ok: true, value: { height: 1 } });
    assert.deepEqual((await evaluate(dapp, call('getHeight'))).value, { height: 1 });
    assert.deepEqual((await evaluate(dapp, call('getHeaderForHeight', { height: 1 }))).value, { header: mainnetBlock1HeaderHex });
    assert.deepEqual((await evaluate(dapp, call('listOutputs', { basket: 'default' }))).value, { totalOutputs: 0, outputs: [] });
    assert.ok((await evaluate(dapp, call('listOutputs', { basket: 'internal-vault' }))).error);

    // Seed only the disposable browser profile with an explicit synthetic proof anchor and wallet fixture.
    const seed = async (data) => {
      const open = (name, version) => new Promise((resolve, reject) => {
        const request = indexedDB.open(name, version);
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      const put = (db, store, value) => new Promise((resolve, reject) => {
        const tx = db.transaction(store, 'readwrite');
        tx.objectStore(store).put(value);
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error);
      });
      const headers = await open('bendbsv-extension-headers', 2);
      await put(headers, 'header_archive', {
        id: JSON.stringify(['mainnet', 'height', '2']),
        record: { height: 2n, header: Uint8Array.from(data.header), headerId: Uint8Array.from(data.headerId), cumulativeWork: new Uint8Array(32) },
      });
      headers.close();
      const db = await open('bendbsv-ext-wallet', 1);
      await put(db, 'wallets', {
        id: data.identity, version: 1, nextOutboxId: 1, stateBytes: Uint8Array.from(data.stateBytes), metadata: null, outbox: [],
      });
      db.close();
      return true;
    };
    assert.equal(await evaluate(popup, '(' + seed + ')(' + JSON.stringify({
      identity: key, header: [...funding.header], headerId: [...funding.headerId], stateBytes: [...funding.stateBytes],
    }) + ')'), true);

    const args = {
      description: 'Offline fixture payment',
      outputs: [{ outputDescription: 'Return test funds', lockingScript: funding.outputScript.toString('hex'), satoshis: 125 }],
    };
    assert.equal((await evaluate(dapp, call('createAction', { ...args, options: { noSend: true } }))).error.code, 2);
    const startPayment = async (method = 'createAction', params = args) => {
      await evaluate(dapp, 'window.payment = ' + call(method, params) + '; true');
      await waitPage(popup, 'document.querySelector("[data-approval]") !== null');
      const text = await evaluate(popup, 'document.querySelector("#payment-list").textContent');
      const amount = params.outputs ? params.outputs.reduce((total, output) => total + output.satoshis, 0) : 125;
      assert.ok(text.includes(origin) && text.includes(amount + ' sats') && text.includes('Miner fee'));
    };
    await startPayment();
    assert.equal(broadcasts.length, 0);
    await evaluate(popup, 'document.querySelector("[data-approval=false]").click(); true');
    assert.match((await evaluate(dapp, 'window.payment')).error.message, /not approved/);
    assert.equal(broadcasts.length, 0);
    assert.equal((await evaluate(dapp, call('listOutputs', { basket: 'default' }))).value.totalOutputs, 1);
    await waitPage(popup, 'document.querySelector("[data-approval]") === null');

    await startPayment();
    await cdp('Page.reload', {}, dapp);
    await waitPage(dapp, 'document.readyState === "complete" && Boolean(window.CWI) && !window.payment');
    await waitPage(popup, 'document.querySelector("[data-approval]") === null');
    assert.equal(broadcasts.length, 0);
    assert.equal(await evaluate(dapp, 'import("/client.js").then(({default: Client}) => { window.wallet = new Client("auto"); return true; })'), true);

    await startPayment();
    assert.equal(broadcasts.length, 0);
    await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
    const payment = await evaluate(dapp, 'window.payment');
    assert.ok(payment.value, JSON.stringify(payment));
    const { txid, tx } = payment.value;
    assert.match(txid, /^[a-f0-9]{64}$/);
    const verify = (beef) => consumer.verifySpvAtHeights(Uint8Array.from(beef), {
      mode: 'atomic', headers: [{ height: 2n, id: funding.headerId, header: funding.header }],
      flags: 25, scriptWork: 4096, minimumFee: 0n,
    });
    const verified = verify(tx);
    assert.equal(verified.status, 'ok');
    assert.equal(Buffer.from(verified.txid).reverse().toString('hex'), txid);
    for (let i = 0; i < 50 && broadcasts.length === 0; i++) await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(broadcasts.length, 1);
    assert.equal((await evaluate(popup, management('syncWallet'))).ok, true);
    assert.equal(broadcasts.length, 2);
    assert.ok(broadcasts[0], 'Chrome captured the submitted transaction bytes');
    assert.equal(broadcasts[0], broadcasts[1]);
    assert.equal(Buffer.from(consumer.hash256(Buffer.from(broadcasts[0], 'base64')).digest).reverse().toString('hex'), txid);
    assert.equal((await evaluate(dapp, call('listOutputs', { basket: 'default' }))).value.totalOutputs, 0);
    assert.equal(await evaluate(dapp, 'window.CWI.getNetwork({}, "spoof.example").then(() => false, () => true)'), true);

    const foreignTarget = (await cdp('Target.createTarget', { url: foreignOrigin, background: true })).targetId;
    const foreign = await attach(foreignTarget);
    await waitPage(foreign, 'location.origin === ' + JSON.stringify(foreignOrigin) + ' && Boolean(window.CWI)');
    assert.equal(await evaluate(foreign, 'window.CWI.getPublicKey({identityKey: true}).then(() => false, () => true)'), true);
    assert.equal(await evaluate(dapp, 'new Promise(resolve => { const frame = document.createElement("iframe"); frame.onload = () => resolve(typeof frame.contentWindow.CWI); frame.src = "/frame"; document.body.append(frame); })'), 'undefined');

    // Introduce a second proved fixture outpoint after the first payment has been delivered.
    const updateState = async (key, nextState) => new Promise((resolve, reject) => {
      const request = indexedDB.open('bendbsv-ext-wallet', 1);
      request.onerror = () => reject(request.error);
      request.onsuccess = () => {
        const db = request.result;
        const tx = db.transaction('wallets', nextState ? 'readwrite' : 'readonly');
        const store = tx.objectStore('wallets');
        const get = store.get(key);
        let bytes;
        get.onsuccess = () => {
          const row = get.result;
          bytes = Array.from(row.stateBytes);
          if (nextState) store.put({ ...row, version: row.version + 1, stateBytes: Uint8Array.from(nextState) });
        };
        tx.oncomplete = () => { db.close(); resolve(bytes); };
        tx.onerror = () => { db.close(); reject(tx.error); };
      };
    });
    const persisted = Uint8Array.from(await evaluate(popup, '(' + updateState + ')(' + JSON.stringify(key) + ')'));
    const withSecond = bendWallet.decodeWalletState(persisted);
    withSecond.outputs.push(funding.secondOutput);
    await evaluate(popup, '(' + updateState + ')(' + JSON.stringify(key) + ',' + JSON.stringify([...bendWallet.encodeWalletState(withSecond)]) + ')');
    assert.equal((await evaluate(dapp, call('listOutputs', { basket: 'default' }))).value.totalOutputs, 1);

    const prepare = async () => {
      await startPayment('createAction', { ...args, options: { signAndProcess: false } });
      assert.equal(await evaluate(popup, 'document.querySelector("[data-approval=true]").textContent'), 'Reserve draft inputs');
      await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
      const result = await evaluate(dapp, 'window.payment');
      assert.ok(result.value, JSON.stringify(result));
      const { signableTransaction } = result.value;
      assert.ok(signableTransaction && !result.value.txid);
      assert.equal(consumer.decodeAtomicBeef(Uint8Array.from(signableTransaction.tx)).status, 'ok');
      assert.notEqual(verify(signableTransaction.tx).status, 'ok');
      assert.equal((await evaluate(dapp, call('listOutputs', { basket: 'default' }))).value.totalOutputs, 0);
      assert.equal(broadcasts.length, 2);
      return signableTransaction;
    };
    const { reference: cancelled } = await prepare();
    assert.deepEqual((await evaluate(dapp, call('abortAction', { reference: cancelled }))).value, { aborted: true });
    assert.equal((await evaluate(dapp, call('listOutputs', { basket: 'default' }))).value.totalOutputs, 1);
    assert.match((await evaluate(dapp, call('signAction', { reference: cancelled, spends: {} }))).error.message, /unavailable/);

    const { reference, tx: unsignedBeef } = await prepare();
    await waitPage(popup, 'document.querySelector("#prepared-list article") !== null');
    // A separately approved origin still cannot touch the original site's prepared payment.
    await evaluate(foreign, 'window.CWI.isAuthenticated({}).catch(() => true)');
    assert.equal((await evaluate(popup, management('grant', { origin: foreignOrigin }))).ok, true);
    assert.equal(await evaluate(foreign, 'window.CWI.abortAction({reference:' + JSON.stringify(reference) + '}).then(() => false, () => true)'), true);
    assert.equal(await evaluate(foreign, 'window.CWI.signAction({reference:' + JSON.stringify(reference) + ',spends:{}}).then(() => false, () => true)'), true);

    assert.equal((await evaluate(popup, management('lock'))).ok, true);
    assert.equal((await evaluate(popup, management('unlock', { password: pass }))).ok, true);
    await cdp('Page.reload', {}, dapp);
    await waitPage(dapp, 'document.readyState === "complete" && Boolean(window.CWI) && !window.payment');
    await evaluate(dapp, 'import("/client.js").then(({default: Client}) => { window.wallet = new Client("auto"); return true; })');
    assert.equal((await evaluate(dapp, call('listOutputs', { basket: 'default' }))).value.totalOutputs, 0);
    await startPayment('signAction', { reference, spends: {} });
    assert.equal(await evaluate(popup, 'document.querySelector("[data-approval=true]").textContent'), 'Approve payment');
    assert.equal(broadcasts.length, 2);
    await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
    const completed = await evaluate(dapp, 'window.payment');
    assert.ok(completed.value, JSON.stringify(completed));
    const readTransactionShape = async (beef) => {
      const { Transaction } = await import('/client.js');
      const tx = Transaction.fromAtomicBEEF(beef);
      return {
        version: tx.version, lockTime: tx.lockTime,
        inputs: tx.inputs.map((input) => ({
          txid: input.sourceTXID ?? input.sourceTransaction.id('hex'),
          vout: input.sourceOutputIndex, sequence: input.sequence,
        })),
        outputs: tx.outputs.map((output) => ({
          satoshis: output.satoshis, script: output.lockingScript.toHex(),
        })),
        unlocks: tx.inputs.map((input) => input.unlockingScript?.toHex() ?? ''),
      };
    };
    const unsigned = await evaluate(dapp, '(' + readTransactionShape + ')(' + JSON.stringify(unsignedBeef) + ')');
    const signed = await evaluate(dapp, '(' + readTransactionShape + ')(' + JSON.stringify(completed.value.tx) + ')');
    assert.ok(unsigned.unlocks.every((script) => script.length === 0));
    assert.ok(signed.unlocks.every((script) => script.length > 0));
    assert.deepEqual({ ...signed, unlocks: [] }, { ...unsigned, unlocks: [] });
    const deferredProof = verify(completed.value.tx);
    assert.equal(deferredProof.status, 'ok');
    assert.equal(Buffer.from(deferredProof.txid).reverse().toString('hex'), completed.value.txid);
    for (let i = 0; i < 50 && broadcasts.length === 2; i++) await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(broadcasts.length, 3);
    assert.match((await evaluate(dapp, call('signAction', { reference, spends: {} }))).error.message, /unavailable/);
    assert.ok((await evaluate(dapp, call('abortAction', { reference }))).error);
    assert.equal(broadcasts.length, 3);

    const lastState = Uint8Array.from(await evaluate(popup, '(' + updateState + ')(' + JSON.stringify(key) + ')'));
    const funded = bendWallet.decodeWalletState(lastState);
    funded.outputs.push(funding.thirdOutput);
    await evaluate(popup, '(' + updateState + ')(' + JSON.stringify(key) + ',' + JSON.stringify([...bendWallet.encodeWalletState(funded)]) + ')');
    const caller = {
      ...args,
      inputs: [{ outpoint: funding.displayTxid + '.2', inputDescription: 'Caller coin',
        unlockingScriptLength: 107, sequenceNumber: 0xfffffffe }],
      inputBEEF: Array.from(buildMinedBeef({ rawTx: funding.funding, bumpBytes: funding.bump })),
    };
    const missing = { ...caller, inputs: [{ ...caller.inputs[0], outpoint: funding.displayTxid + '.99' }] };
    assert.ok((await evaluate(dapp, call('createAction', missing))).error);
    await startPayment('createAction', caller);
    const preview = await evaluate(popup, 'document.querySelector("#payment-list").textContent');
    assert.ok(preview.includes('Caller funding100 sats') && preview.includes('Wallet balance change'));
    await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
    const preparedMixed = await evaluate(dapp, 'window.payment');
    assert.ok(preparedMixed.value, JSON.stringify(preparedMixed));
    const mixed = preparedMixed.value.signableTransaction;
    const unpack = async (beef) => {
      const { Transaction } = await import('/client.js');
      return Transaction.fromAtomicBEEF(beef).toBinary();
    };
    const shape = await evaluate(dapp, '(' + readTransactionShape + ')(' + JSON.stringify(mixed.tx) + ')');
    assert.deepEqual(shape.inputs, [
      { txid: funding.displayTxid, vout: 2, sequence: 0xfffffffe },
      { txid: funding.displayTxid, vout: 3, sequence: 0xffffffff },
    ]);
    assert.ok(shape.unlocks.every((script) => script.length === 0));
    const rawDraft = Uint8Array.from(await evaluate(dapp, '(' + unpack + ')(' + JSON.stringify(mixed.tx) + ')'));
    const digest = consumer.sighashDigest(rawDraft, {
      inputIndex: 0, sourceSatoshis: 100n, subscript: funding.callerScript, sighashScope: 0x41,
    });
    assert.equal(digest.status, 'ok');
    const signature = consumer.ecdsaSign(digest.digest, funding.callerPrivate, { lowS: true });
    assert.equal(signature.status, 'ok');
    const unlocking = consumer.p2pkhUnlockScript(signature.signature, 0x41, funding.callerPublic);
    assert.equal(unlocking.status, 'ok');
    const unlockingScript = Buffer.from(unlocking.script).toString('hex');
    const sign = (spends) => call('signAction', { reference: mixed.reference, spends });
    assert.ok((await evaluate(dapp, sign({ 0: { unlockingScript: '00'.repeat(108) } }))).error);
    assert.ok((await evaluate(dapp, sign({ 0: { unlockingScript, sequenceNumber: 1 } }))).error);
    assert.ok((await evaluate(dapp, sign({ 1: { unlockingScript } }))).error);
    await startPayment('signAction', { reference: mixed.reference, spends: { 0: { unlockingScript: '00' } } });
    await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
    assert.ok((await evaluate(dapp, 'window.payment')).error);
    assert.equal(broadcasts.length, 3);
    await waitPage(popup, 'document.querySelector("[data-approval]") === null');
    await startPayment('signAction', { reference: mixed.reference, spends: { 0: { unlockingScript } } });
    callerSpent = true;
    await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
    assert.match((await evaluate(dapp, 'window.payment')).error.message, /no longer spendable/);
    assert.equal(broadcasts.length, 3);
    callerSpent = false;
    await waitPage(popup, 'document.querySelector("[data-approval]") === null');
    await startPayment('signAction', { reference: mixed.reference, spends: { 0: { unlockingScript, sequenceNumber: 0xfffffffe } } });
    await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
    const signedCaller = await evaluate(dapp, 'window.payment');
    assert.ok(signedCaller.value, JSON.stringify(signedCaller));
    assert.equal(verify(signedCaller.value.tx).status, 'ok');
    const signedMixed = await evaluate(dapp, '(' + readTransactionShape + ')(' + JSON.stringify(signedCaller.value.tx) + ')');
    assert.deepEqual({ ...signedMixed, unlocks: [] }, { ...shape, unlocks: [] });
    assert.equal(signedMixed.unlocks[0], unlockingScript);
    assert.ok(signedMixed.unlocks[1].length > 0);
    for (let i = 0; i < 50 && broadcasts.length === 3; i++) await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(broadcasts.length, 4);

    const generalizedOutputs = [
      { ...args.outputs[0], satoshis: 115, outputDescription: 'Receiver payment' },
      { lockingScript: '51', satoshis: 10, outputDescription: 'Custom script for the offline WalletClient transaction fixture' },
      { lockingScript: '006a0142', satoshis: 0, outputDescription: 'Data attachment' },
    ];
    const generalized = { ...args, outputs: generalizedOutputs, inputBEEF: caller.inputBEEF,
      options: { randomizeOutputs: false } };
    const makeCallerUnlock = (raw, inputIndex, sourceSatoshis, sighashScope) => {
      const digest = consumer.sighashDigest(raw, { inputIndex, sourceSatoshis, subscript: funding.callerScript, sighashScope });
      assert.equal(digest.status, 'ok');
      const signature = consumer.ecdsaSign(digest.digest, funding.callerPrivate, { lowS: true });
      assert.equal(signature.status, 'ok');
      const unlocking = consumer.p2pkhUnlockScript(signature.signature, sighashScope, funding.callerPublic);
      assert.equal(unlocking.status, 'ok');
      return Buffer.from(unlocking.script).toString('hex');
    };
    const preSign = (vout, satoshis) => {
      const quote = consumer.buildTxWithRequired({
        version: 1, satPerKb: 100, dustFloor: 1n, secret: new Uint8Array(32), requiredInputCount: 1,
        sources: [{ txid: funding.txid, vout, satoshis, lockingScript: funding.callerScript, unlockingSize: 107 }],
        recipients: [{ satoshis: 115n, lockingScript: funding.outputScript }],
      });
      // SIGHASH_SINGLE | ANYONECANPAY | FORKID commits to the caller input and its first output.
      assert.equal(quote.status, 'ok');
      return makeCallerUnlock(quote.rawTx, 0, satoshis, 0xc3);
    };
    const explicit = (vout) => ({ outpoint: funding.displayTxid + '.' + vout, inputDescription: 'Caller coin' });
    const expectedGeneralized = generalizedOutputs.map(({ satoshis, lockingScript }) => ({ satoshis, script: lockingScript }));
    const suppliedScript = preSign(4, 200n);
    const supplied = { ...generalized, inputs: [
      { ...explicit(4), unlockingScript: suppliedScript, unlockingScriptLength: suppliedScript.length / 2 },
    ] };
    assert.ok((await evaluate(dapp, call('createAction', { ...supplied, inputs: [
      { ...supplied.inputs[0], unlockingScriptLength: 1 },
    ] }))).error);
    const mismatched = { ...supplied, outputs: [
      { ...generalizedOutputs[0], satoshis: 114 }, { ...generalizedOutputs[1], satoshis: 11 }, generalizedOutputs[2],
    ] };
    await startPayment('createAction', mismatched);
    await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
    assert.match((await evaluate(dapp, 'window.payment')).error.message, /failed verification/);
    assert.equal(broadcasts.length, 4);
    await waitPage(popup, 'document.querySelector("[data-approval]") === null');

    await startPayment('createAction', supplied);
    const generalizedPreview = await evaluate(popup, 'document.querySelector("#payment-list").textContent');
    assert.match(generalizedPreview, /Receiver payment.*Custom script.*Data attachment.*006a0142.*0 sats/);
    await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
    const alreadySigned = await evaluate(dapp, 'window.payment');
    assert.ok(alreadySigned.value?.tx, JSON.stringify(alreadySigned));
    assert.equal(verify(alreadySigned.value.tx).status, 'ok');
    const alreadySignedShape = await evaluate(dapp, '(' + readTransactionShape + ')(' + JSON.stringify(alreadySigned.value.tx) + ')');
    assert.deepEqual(alreadySignedShape.outputs.slice(0, 3), expectedGeneralized);
    assert.deepEqual(alreadySignedShape.unlocks, [suppliedScript]);
    for (let i = 0; i < 50 && broadcasts.length === 4; i++) await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(broadcasts.length, 5);

    // Supply the first script up front and preserve it in the draft while the second is deferred.
    const partialScript = makeCallerUnlock(consumer.buildTxWithRequired({
      version: 1, satPerKb: 100, dustFloor: 1n, secret: new Uint8Array(32), requiredInputCount: 2,
      sources: [5, 6].map((vout) => ({ txid: funding.txid, vout, satoshis: 100n,
        lockingScript: funding.callerScript, unlockingSize: 107 })),
      recipients: [{ satoshis: 115n, lockingScript: funding.outputScript }],
    }).rawTx, 0, 100n, 0xc3);
    await startPayment('createAction', { ...generalized, inputs: [
      { ...explicit(5), unlockingScript: partialScript }, { ...explicit(6), unlockingScriptLength: 107 },
    ] });
    await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
    const partial = await evaluate(dapp, 'window.payment');
    assert.ok(partial.value?.signableTransaction, JSON.stringify(partial));
    const { reference: partialRef, tx: partialBeef } = partial.value.signableTransaction;
    const partialShape = await evaluate(dapp, '(' + readTransactionShape + ')(' + JSON.stringify(partialBeef) + ')');
    assert.deepEqual(partialShape.outputs.slice(0, 3), expectedGeneralized);
    assert.deepEqual(partialShape.unlocks, [partialScript, '']);
    const rawPartial = Uint8Array.from(await evaluate(dapp, '(' + unpack + ')(' + JSON.stringify(partialBeef) + ')'));
    const deferredScript = makeCallerUnlock(rawPartial, 1, 100n, 0x41);
    assert.ok((await evaluate(dapp, call('signAction', { reference: partialRef,
      spends: { 0: { unlockingScript: partialScript }, 1: { unlockingScript: deferredScript } },
    }))).error);
    await startPayment('signAction', { reference: partialRef, spends: { 1: { unlockingScript: deferredScript } } });
    await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
    const finalized = await evaluate(dapp, 'window.payment');
    assert.ok(finalized.value?.tx, JSON.stringify(finalized));
    assert.equal(verify(finalized.value.tx).status, 'ok');
    const finalizedShape = await evaluate(dapp, '(' + readTransactionShape + ')(' + JSON.stringify(finalized.value.tx) + ')');
    assert.deepEqual(finalizedShape.outputs, partialShape.outputs);
    assert.deepEqual(finalizedShape.unlocks, [partialScript, deferredScript]);
    for (let i = 0; i < 50 && broadcasts.length === 5; i++) await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(broadcasts.length, 6);

    const importedBasket = { basket: 'fixture tokens', customInstructions: 'Stored fixture context', tags: ['fixture'] };
    const importArgs = {
      description: 'Verified incoming transaction',
      tx: Array.from(consumer.encodeAtomicBeef(funding.txid, Uint8Array.from(caller.inputBEEF)).atomicBeef),
      outputs: [
        { outputIndex: 7, protocol: 'wallet payment', paymentRemittance: funding.paymentRemittance },
        { outputIndex: 8, protocol: 'basket insertion', insertionRemittance: importedBasket },
      ],
    };
    const importCall = (options = importArgs) => call('internalizeAction', options);
    const outputQuery = { basket: importedBasket.basket, include: 'locking scripts', includeTags: true, includeCustomInstructions: true };
    const badRemittance = {
      ...importArgs, outputs: [{ ...importArgs.outputs[0], paymentRemittance: {
        ...funding.paymentRemittance, derivationSuffix: 'eA==',
      } }, importArgs.outputs[1]],
    };
    assert.match((await evaluate(dapp, importCall(badRemittance))).error.message, /remittance/);
    const reserved = { ...importArgs, outputs: [{ ...importArgs.outputs[1], insertionRemittance: {
      ...importedBasket, basket: 'change',
    } }] };
    assert.match((await evaluate(dapp, importCall(reserved))).error.message, /reserved/);
    assert.match((await evaluate(dapp, importCall({ ...importArgs, seekPermission: false }))).error.message, /approval/);
    assert.equal((await evaluate(dapp, call('listOutputs', outputQuery))).value.totalOutputs, 0);
    const requestImport = async () => {
      await evaluate(dapp, 'window.payment = ' + importCall() + '; true');
      await waitPage(popup, 'document.querySelector("[data-approval=true]")?.textContent === "Import transaction"');
    };
    await requestImport();
    const importPreview = await evaluate(popup, 'document.querySelector("#payment-list").textContent');
    assert.ok(importPreview.includes(funding.displayTxid) && importPreview.includes('5000 sats') &&
      importPreview.includes('50 sats') && importPreview.includes(importedBasket.basket));
    await evaluate(popup, 'document.querySelector("[data-approval=false]").click(); true');
    assert.match((await evaluate(dapp, 'window.payment')).error.message, /not approved/);
    assert.equal((await evaluate(dapp, call('listOutputs', outputQuery))).value.totalOutputs, 0);
    const beforeImport = (await evaluate(popup, management('syncWallet'))).value;
    await requestImport();
    await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
    assert.deepEqual(await evaluate(dapp, 'window.payment'), { value: { accepted: true } });
    const checkImported = async () => {
      const listing = (await evaluate(dapp, call('listOutputs', outputQuery))).value;
      assert.deepEqual(listing, { totalOutputs: 1, outputs: [{
        outpoint: funding.displayTxid + '.8', satoshis: 50, lockingScript: '51', spendable: true,
        tags: importedBasket.tags, customInstructions: importedBasket.customInstructions,
      }] });
      const payments = (await evaluate(dapp, call('listOutputs', { basket: 'default' }))).value;
      assert.ok(payments.outputs.some((row) => row.outpoint === funding.displayTxid + '.7' && row.satoshis === 5000));
    };
    await checkImported();
    const afterImport = (await evaluate(popup, management('syncWallet'))).value;
    const walletTotal = ({ confirmed, pending }) => BigInt(confirmed) + BigInt(pending);
    assert.equal(walletTotal(afterImport) - walletTotal(beforeImport), 5000n);
    assert.ok((await evaluate(dapp, importCall())).error);
    assert.equal(broadcasts.length, 6);

    const records = await evaluate(popup, 'chrome.storage.local.get(null).then(data => ({keys:Object.keys(data).sort(), encrypted:Boolean(data["vault-v1"]?.sealed?.length)}))');
    assert.equal(records.encrypted, true);
    assert.deepEqual(records.keys, ['read-origins-v1', 'vault-v1']);
    assert.equal((await evaluate(popup, management('lock'))).ok, true);
    assert.match((await evaluate(dapp, call('isAuthenticated'))).error.message, /unlock/i);
    assert.equal((await evaluate(popup, management('unlock', { password: 'wrong-test-passphrase' }))).ok, false);
    assert.equal((await evaluate(popup, management('unlock', { password: pass }))).ok, true);
    assert.equal((await evaluate(dapp, call('getPublicKey', { identityKey: true }))).value.publicKey, key);
    await checkImported();
    await startPayment('createAction', { ...args, outputs: [{ ...args.outputs[0], satoshis: 4000 }] });
    await evaluate(popup, 'document.querySelector("[data-approval=true]").click(); true');
    const importedSpend = await evaluate(dapp, 'window.payment');
    assert.ok(importedSpend.value?.tx, JSON.stringify(importedSpend));
    assert.equal(verify(importedSpend.value.tx).status, 'ok');
    const importedSpendShape = await evaluate(dapp, '(' + readTransactionShape + ')(' + JSON.stringify(importedSpend.value.tx) + ')');
    assert.ok(importedSpendShape.inputs.some(({ txid, vout }) => txid === funding.displayTxid && vout === 7));
    assert.equal((await evaluate(popup, management('revoke', { origin }))).ok, true);
    assert.match((await evaluate(dapp, call('getPublicKey', { identityKey: true }))).error.message, /connect/i);
    console.log('BRC100_CHROME_OK discovery=auto identity=ok header=ok outputs=ok origin_grants=ok custody=ok payment=ok decline=ok navigation_cancel=ok outbox_retry=ok deferred_sign=ok deferred_abort=ok durable_reference=ok foreign_reference_denied=ok mixed_funding=ok caller_script_gates=ok caller_spend_race=ok generalized_outputs=ok presigned=ok mixed_scripts=ok internalize_protocols=ok import_approval=ok import_reopen=ok');
  } finally {
    await cdp('Browser.close').catch(() => {});
    await exited;
  }
} finally {
  server.close();
  const relative = path.relative(temporaryRoot, temporary);
  if (!path.isAbsolute(relative) && !relative.includes(path.sep) && relative.startsWith('bendbsv-cwi-test-')) {
    await rm(temporary, { recursive: true, force: true, maxRetries: 3 });
  }
}
