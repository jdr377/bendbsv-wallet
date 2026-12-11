import assert from 'node:assert/strict';
import { mainnetBlock1HeaderHex } from './fixtures/mainnet_header.mjs';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, realpath, rm } from 'node:fs/promises';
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
const build = spawnSync('bun', ['build', sdk, '--target', 'browser', '--outfile', clientPath], { stdio: 'inherit' });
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
    headerFixture = async ({ sessionId, params }) => {
      const { pathname } = new URL(params.request.url);
      const isTip = pathname.endsWith('/tip');
      const body = isTip
        ? Buffer.from(JSON.stringify({ height: 1, rawHeader: mainnetBlock1HeaderHex }))
        : Buffer.from(mainnetBlock1HeaderHex, 'hex');
      await cdp('Fetch.fulfillRequest', {
        requestId: params.requestId, responseCode: 200,
        responseHeaders: [{ name: 'Content-Type', value: isTip ? 'application/json' : 'application/octet-stream' }],
        body: body.toString('base64'),
      }, sessionId);
    };
    await cdp('Fetch.enable', { patterns: [{ urlPattern: 'https://api.1sat.app/1sat/chaintracks/*' }] }, worker);
    assert.deepEqual(await evaluate(popup, management('syncHeaders')), { ok: true, value: { height: 1 } });
    await cdp('Fetch.disable', {}, worker);
    assert.deepEqual((await evaluate(dapp, call('getHeight'))).value, { height: 1 });
    assert.deepEqual((await evaluate(dapp, call('getHeaderForHeight', { height: 1 }))).value, { header: mainnetBlock1HeaderHex });
    assert.deepEqual((await evaluate(dapp, call('listOutputs', { basket: 'default' }))).value, { totalOutputs: 0, outputs: [] });
    assert.ok((await evaluate(dapp, call('listOutputs', { basket: 'internal-vault' }))).error);
    assert.equal((await evaluate(dapp, call('createAction', { description: 'Send funds' }))).error.code, 2);
    assert.equal(await evaluate(dapp, 'window.CWI.getNetwork({}, "spoof.example").then(() => false, () => true)'), true);

    const foreignTarget = (await cdp('Target.createTarget', { url: foreignOrigin, background: true })).targetId;
    const foreign = await attach(foreignTarget);
    await waitPage(foreign, 'location.origin === ' + JSON.stringify(foreignOrigin) + ' && Boolean(window.CWI)');
    assert.equal(await evaluate(foreign, 'window.CWI.getPublicKey({identityKey: true}).then(() => false, () => true)'), true);
    assert.equal(await evaluate(dapp, 'new Promise(resolve => { const frame = document.createElement("iframe"); frame.onload = () => resolve(typeof frame.contentWindow.CWI); frame.src = "/frame"; document.body.append(frame); })'), 'undefined');

    const records = await evaluate(popup, 'chrome.storage.local.get(null).then(data => ({keys:Object.keys(data).sort(), encrypted:Boolean(data["vault-v1"]?.sealed?.length)}))');
    assert.equal(records.encrypted, true);
    assert.deepEqual(records.keys, ['read-origins-v1', 'vault-v1']);
    assert.equal((await evaluate(popup, management('lock'))).ok, true);
    assert.match((await evaluate(dapp, call('isAuthenticated'))).error.message, /unlock/i);
    assert.equal((await evaluate(popup, management('unlock', { password: 'wrong-test-passphrase' }))).ok, false);
    assert.equal((await evaluate(popup, management('unlock', { password: pass }))).ok, true);
    assert.equal((await evaluate(dapp, call('getPublicKey', { identityKey: true }))).value.publicKey, key);
    assert.equal((await evaluate(popup, management('revoke', { origin }))).ok, true);
    assert.match((await evaluate(dapp, call('getPublicKey', { identityKey: true }))).error.message, /connect/i);
    console.log('BRC100_CHROME_OK discovery=auto identity=ok header=ok outputs=ok origin_grants=ok custody=ok');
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
