import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mainnetBlock1HeaderHex } from './fixtures/mainnet_header.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const [endpoint, archive, worker] = process.argv.slice(2);
assert.ok(endpoint && archive && worker,
  'Usage: node test/test_native_wallet_client.mjs <Linux wallet_endpoint> <Linux header_archive> <Linux Bend worker>');
const chromeBin = process.env.CHROME_BIN ?? (process.platform === 'win32'
  ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : 'google-chrome');
const sdk = path.resolve(process.env.BRC100_SDK_SOURCE ??
  path.join(root, '../bendbsv/ReferenceRepos/ts-stack/packages/sdk/src/wallet/WalletClient.ts'));
const fixture = JSON.parse(await readFile(
  path.join(root, '../bendbsv/conformance/fixtures/m4-funding/funding.json'), 'utf8',
));
const temporary = await mkdtemp(path.join(tmpdir(), 'bendbsv-native-wallet-client-'));

function nativeArgs(command, args) {
  if (process.platform === 'win32') {
    const distro = process.env.BSV_WSL_DISTRO;
    return ['wsl.exe', [...(distro ? ['-d', distro] : []), '-e', command, ...args]];
  }
  return [command, args];
}

function native(command, args, input) {
  const [program, commandArgs] = nativeArgs(command, args);
  const result = spawnSync(program, commandArgs, { input, encoding: 'utf8' });
  assert.equal(result.status, 0, result.error?.message ?? result.stderr);
  return result.stdout.trim();
}

async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return 'http://127.0.0.1:' + server.address().port;
}

async function waitUntil(predicate, description) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    const value = await predicate();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  throw new Error('Timed out waiting for ' + description);
}

function startChrome() {
  const chrome = spawn(chromeBin, [
    '--headless=new', '--no-first-run', '--disable-sync', '--remote-debugging-pipe',
    '--user-data-dir=' + path.join(temporary, 'chrome'), 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'], windowsHide: true });
  const pending = new Map();
  let id = 0;
  let buffer = '';
  const read = chrome.stdio[4].setEncoding('utf8');
  read.on('data', (data) => {
    buffer += data;
    let end;
    while ((end = buffer.indexOf('\0')) !== -1) {
      const frame = JSON.parse(buffer.slice(0, end));
      buffer = buffer.slice(end + 1);
      const waiter = pending.get(frame.id);
      if (!waiter) continue;
      clearTimeout(waiter.timer);
      pending.delete(frame.id);
      if (frame.error) waiter.reject(new Error(frame.error.message));
      else waiter.resolve(frame.result);
    }
  });
  chrome.once('exit', () => {
    for (const { timer, reject } of pending.values()) {
      clearTimeout(timer);
      reject(new Error('Chrome exited'));
    }
    pending.clear();
  });
  const cdp = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const sequence = ++id;
    const timer = setTimeout(() => {
      pending.delete(sequence);
      reject(new Error('Chrome command timed out: ' + method));
    }, 12000);
    pending.set(sequence, { resolve, reject, timer });
    chrome.stdio[3].write(JSON.stringify({ id: sequence, method, params, sessionId }) + '\0');
  });
  return { chrome, cdp };
}

async function browserPage(cdp, origin) {
  const { targetId } = await cdp('Target.createTarget', { url: origin });
  const { sessionId } = await cdp('Target.attachToTarget', { targetId, flatten: true });
  const evaluate = async (expression) => {
    const reply = await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
    if (reply.exceptionDetails) throw new Error(reply.exceptionDetails.exception?.description ?? reply.exceptionDetails.text);
    return reply.result.value;
  };
  await waitUntil(() => evaluate('location.origin === ' + JSON.stringify(origin)), 'local dApp page');
  return evaluate;
}

function rawRequest(baseUrl, method, origin, headers = {}, bytes = []) {
  const url = new URL('/' + method, baseUrl);
  return new Promise((resolve, reject) => {
    const request = http.request(url, {
      method: 'POST',
      headers: { Origin: origin, 'Content-Length': bytes.length, 'Content-Type': 'application/octet-stream', ...headers },
    }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve({
        status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks),
      }));
    });
    request.on('error', reject);
    request.end(Buffer.from(bytes));
  });
}

let directory;
let service;
let browser;
async function stopNativeService(processHandle, walletDir) {
  if (!processHandle || processHandle.exitCode !== null || processHandle.signalCode !== null) return;
  const exited = once(processHandle, 'exit');
  if (process.platform === 'win32') {
    const [find, findArgs] = nativeArgs('pgrep', ['-f', '--', '[w]allet_endpoint serve ' + walletDir + ' ']);
    const pids = (spawnSync(find, findArgs, { encoding: 'utf8' }).stdout ?? '').match(/^\d+$/gm) ?? [];
    if (pids.length) {
      const [kill, killArgs] = nativeArgs('kill', ['--', ...pids]);
      spawnSync(kill, killArgs, { stdio: 'ignore' });
    }
  }
  processHandle.kill();
  await exited;
}
let firstSite;
let secondSite;
try {
  const entry = path.join(temporary, 'sdk-entry.ts');
  const browserBundle = path.join(temporary, 'client.js');
  const modules = path.join(path.dirname(sdk), 'substrates');
  const portable = (file) => JSON.stringify(file.replaceAll('\\', '/'));
  await writeFile(entry, [
    'export { default as WalletClient } from ' + portable(sdk),
    'export { default as Transaction } from ' + portable(path.resolve(path.dirname(sdk), '../transaction/Transaction.ts')),
    'export { default as HTTPWalletWire } from ' + portable(path.join(modules, 'HTTPWalletWire.ts')),
    'export { default as WalletWireTransceiver } from ' + portable(path.join(modules, 'WalletWireTransceiver.ts')),
  ].join('\n'));
  const built = spawnSync('bun', ['build', entry, '--target', 'browser', '--outfile', browserBundle], { stdio: 'inherit' });
  assert.equal(built.status, 0, built.error?.message ?? 'Bundle the pinned WalletClient first');
  const bundle = await readFile(browserBundle);
  const site = (request, response) => {
    if (request.url === '/client.js') response.writeHead(200, { 'content-type': 'application/javascript' }).end(bundle);
    else response.writeHead(200, { 'content-type': 'text/html' }).end('<title>Native dApp test</title>');
  };
  firstSite = http.createServer(site);
  secondSite = http.createServer(site);
  const first = await listen(firstSite), second = await listen(secondSite);

  directory = native('mktemp', ['-d', '/tmp/bendbsv-native-wallet-test-XXXXXXXX']);
  const walletDir = directory + '/wallet';
  const archiveDir = directory + '/headers';
  native(endpoint, ['init', walletDir]);
  assert.equal(native('stat', ['-c', '%a', walletDir + '/identity.key']), '600');
  native(archive, [worker, archiveDir, 'append'], Buffer.from(mainnetBlock1HeaderHex, 'hex'));
  // Feed the same synthetic canonical header used by both installed consumer fixtures.
  const fixtureArchive = directory + '/fixture-header-archive';
  const importHeader = fixture.mixedImport.header;
  const detachedHeader = directory + '/detached-header';
  const spendTip = directory + '/spend-tip';
  const forkTip = directory + '/fork-tip';
  const competing = fixture.desktopCompeting;
  native('python3', ['-c', [
    'import os, sys, pathlib',
    'p = pathlib.Path(sys.argv[1])',
    'p.write_text(sys.stdin.read())',
    'p.chmod(0o700)',
  ].join('\n'), fixtureArchive], [
    '#!/usr/bin/env python3',
    'import os, pathlib, sys',
    'spend_tip = pathlib.Path(' + JSON.stringify(spendTip) + ')',
    'fork = pathlib.Path(' + JSON.stringify(forkTip) + ').exists()',
    'branch = ' + JSON.stringify(competing.replacement) + ' if fork else ' + JSON.stringify(competing.header),
    'if spend_tip.exists() and sys.argv[3:] == ["tip"]:',
    '  import json',
    '  print(json.dumps({"height": str(branch["height"]), "headerIdHex": branch["id"]}, separators=(",", ":")))',
    'elif spend_tip.exists() and sys.argv[3:] == ["read", str(branch["height"])]:',
    '  sys.stdout.buffer.write(bytes.fromhex(branch["header"]))',
    'elif sys.argv[3:] == ["read", ' + JSON.stringify(String(importHeader.height)) + ']:',
    '  replacement = pathlib.Path(' + JSON.stringify(detachedHeader) + ')',
    '  current = replacement.read_text() if replacement.exists() else ' + JSON.stringify(importHeader.header),
    '  sys.stdout.buffer.write(bytes.fromhex(current))',
    'else:',
    '  os.execv(' + JSON.stringify(archive) + ', [' + JSON.stringify(archive) + ', *sys.argv[1:]])',
  ].join('\n'));
  // The fixture payment is addressed to the deterministic identity key 1.
  native('python3', ['-c', 'import pathlib, sys; pathlib.Path(sys.argv[1]).write_bytes(bytes(31) + bytes([1]))',
    walletDir + '/identity.key']);
  let stderr = '';
  async function startNativeService(broadcaster, spendSource) {
    const [program, args] = nativeArgs(endpoint, ['serve', walletDir, worker, fixtureArchive, archiveDir, '0', ...(spendSource ? [broadcaster ?? '-', spendSource] : broadcaster ? [broadcaster] : [])]);
    service = spawn(program, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let stdout = '', serviceError;
    service.on('error', (error) => { serviceError = error; });
    service.stdout.setEncoding('utf8').on('data', (chunk) => { stdout += chunk; });
    service.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
    const port = await waitUntil(() => {
      if (serviceError) throw serviceError;
      if (service.exitCode !== null) throw new Error(stderr || 'Native wallet exited');
      return /^Ready http:\/\/(?:localhost|127\.0\.0\.1):(\d+)/m.exec(stdout)?.[1];
    }, 'native wallet endpoint');
    const base = 'http://127.0.0.1:' + port;
    // WSL can announce the Linux socket before the Windows loopback forward is ready.
    await waitUntil(async () => {
      const result = await rawRequest(base, 'getVersion', first).catch(() => null);
      return result?.status === 200 && result.body[0] === 0;
    }, 'wallet endpoint on host loopback');
    return { base, port };
  }
  let { base: baseUrl, port } = await startNativeService();
  browser = startChrome();
  const firstPage = await browserPage(browser.cdp, first);
  const secondPage = await browserPage(browser.cdp, second);
  const connect = () => `import('/client.js').then(({ WalletClient, WalletWireTransceiver, HTTPWalletWire, Transaction }) => {
      window.decodeTransaction = (tx) => Transaction.fromAtomicBEEF(tx).toHex();
      window.client = new WalletClient(new WalletWireTransceiver(new HTTPWalletWire(undefined, ${JSON.stringify(baseUrl)})));
      window.call = async (method, args = {}) => {
        try {
          const value = await window.client[method](args);
          return { value: { ...value,
            ...(value.tx ? { tx: Array.from(value.tx) } : {}),
            ...(value.signableTransaction ? { signableTransaction: {
              ...value.signableTransaction, tx: Array.from(value.signableTransaction.tx)
            } } : {})
          } };
        }
        catch (error) { return { error: { code: error.code, message: error.message } }; }
      };
      return true;
    })`;
  await firstPage(connect());
  await secondPage(connect());

  const discovery = await firstPage('call("getVersion")');
  assert.ok(discovery.value, JSON.stringify(discovery));
  assert.match(discovery.value.version, /^BendBSV-Native /);
  // The binary transport returns the BRC-100 false verdict. This pinned WalletClient rejects false at its result-validation layer.
  assert.deepEqual([...(await rawRequest(baseUrl, 'isAuthenticated', first)).body], [0, 0]);
  assert.match((await firstPage('call("isAuthenticated")')).error.message, /expected true/);
  assert.equal((await firstPage('call("getPublicKey", { identityKey: true })')).error.code, 1);
  await firstPage('window.waiting = call("waitForAuthentication"); true');
  await waitUntil(() => stderr.includes('Connection requested by ' + first), 'desktop approval prompt');
  assert.match((await secondPage('call("isAuthenticated")')).error.message, /expected true/);
  native(endpoint, ['approve', walletDir, first]);
  assert.deepEqual(await firstPage('waiting'), { value: { authenticated: true } });
  assert.deepEqual(await firstPage('call("isAuthenticated")'), { value: { authenticated: true } });
  const identity = (await firstPage('call("getPublicKey", { identityKey: true })')).value.publicKey;
  assert.match(identity, /^0[23][0-9a-f]{64}$/);
  assert.deepEqual(await firstPage('call("getNetwork")'), { value: { network: 'mainnet' } });
  assert.deepEqual(await firstPage('call("getHeight")'), { value: { height: 1 } });
  assert.deepEqual(await firstPage('call("getHeaderForHeight", { height: 1 })'), {
    value: { header: mainnetBlock1HeaderHex },
  });
  assert.equal((await firstPage('call("getHeaderForHeight", { height: 2 })')).error.code, 1);
  assert.equal((await secondPage('call("getPublicKey", { identityKey: true })')).error.code, 1);

  const wrongHost = await rawRequest(baseUrl, 'getVersion', first, { Host: 'attacker.example:' + port });
  assert.equal(wrongHost.status, 403);
  assert.equal(wrongHost.headers['access-control-allow-origin'], undefined);
  assert.equal((await rawRequest(baseUrl, 'getVersion', 'null')).status, 403);
  const forged = await rawRequest(baseUrl, 'isAuthenticated', second, { Originator: first });
  assert.deepEqual([...forged.body], [0, 0]);
  assert.equal(forged.headers['access-control-allow-origin'], second);
  assert.equal((await rawRequest(baseUrl, 'getHeaderForHeight', first, {}, [253, 1, 0])).body[0], 6);

  const invoke = (method, args) => 'call(' + JSON.stringify(method) + ',' + JSON.stringify(args) + ')';
  const imported = fixture.mixedImport;
  const desktop = fixture.desktopFlow;
  const request = {
    tx: [...Buffer.from(imported.atomic, 'hex')], description: 'Shared desktop fixture funding',
    outputs: [
      { outputIndex: 0, protocol: 'wallet payment', paymentRemittance: {
        derivationPrefix: imported.prefix, derivationSuffix: imported.suffix, senderIdentityKey: imported.sender,
      } },
      { outputIndex: 1, protocol: 'basket insertion', insertionRemittance: {
        basket: imported.basket, customInstructions: imported.instructions, tags: [imported.tag],
      } },
    ],
  };
  assert.equal((await requestReview('internalizeAction', request, false, 'import')).error.code, 1);
  assert.deepEqual(await requestReview('internalizeAction', request, true, 'import'), { value: { accepted: true } });
  const listQuery = { basket: imported.basket, tags: [imported.tag], includeTags: true,
    includeCustomInstructions: true, include: 'locking scripts' };
  const basket = await firstPage(invoke('listOutputs', listQuery));
  assert.ok(basket.value, JSON.stringify(basket));
  assert.equal(basket.value.totalOutputs, 1);
  assert.deepEqual(basket.value.outputs[0], {
    outpoint: Buffer.from(imported.txid, 'hex').reverse().toString('hex') + '.1',
    satoshis: 50, spendable: true, lockingScript: '51', customInstructions: imported.instructions, tags: [imported.tag],
  });

  const spendSource = directory + '/spend-source';
  const reports = directory + '/spend-reports';
  const queries = directory + '/spend-queries';
  const fixtureFile = (file, contents) => native('python3', [
    '-c', 'import sys, pathlib; pathlib.Path(sys.argv[1]).write_text(sys.stdin.read())', file,
  ], contents);
  fixtureFile(spendSource, [
    '#!/usr/bin/env python3',
    'import sys, pathlib, struct',
    'polled = sys.stdin.read().splitlines()',
    'pathlib.Path(' + JSON.stringify(queries) + ').write_text("\\n".join(polled))',
    'p = pathlib.Path(' + JSON.stringify(reports) + ')',
    'if p.exists():',
    '  packet = bytes.fromhex(p.read_text())',
    '  sys.stdout.buffer.write(struct.pack("<I", len(packet)) + packet)',
  ].join('\n'));
  native('chmod', ['700', spendSource]);
  fixtureFile(spendTip, 'active');
  // A mined receipt with an altered subject cannot change the wallet.
  fixtureFile(reports, competing.atomic.slice(0, 8) + 'ff' + competing.atomic.slice(10));
  await stopNativeService(service, walletDir);
  ({ base: baseUrl } = await startNativeService(undefined, spendSource));
  await firstPage(connect());
  const defaultOutputs = async () => (await firstPage(invoke('listOutputs', { basket: 'default' }))).value?.totalOutputs;
  await waitUntil(() => {
    try { return native('cat', [queries]).includes(Buffer.from(imported.txid, 'hex').reverse().toString('hex') + '.0'); }
    catch { return false; }
  }, 'spend source to receive the tracked outpoint');
  assert.equal(await defaultOutputs(), 1);
  fixtureFile(reports, competing.atomic);
  await waitUntil(async () => await defaultOutputs() === 0, 'canonical competing spend to remove the output');
  native('rm', ['--', reports]);
  await stopNativeService(service, walletDir);
  ({ base: baseUrl } = await startNativeService(undefined, spendSource));
  await firstPage(connect());
  assert.equal(await defaultOutputs(), 0);
  fixtureFile(forkTip, 'replacement');
  await waitUntil(async () => await defaultOutputs() === 1, 'reorg to restore the unspent output');
  await stopNativeService(service, walletDir);
  ({ base: baseUrl } = await startNativeService(undefined, spendSource));
  await firstPage(connect());
  assert.equal(await defaultOutputs(), 1);

  const create = { description: 'Shared verified desktop payment', version: 2,
    outputs: desktop.recipients.map((row) => ({
      satoshis: row.satoshis, lockingScript: row.script, outputDescription: 'Fixture payout',
    })),
    options: { signAndProcess: false, randomizeOutputs: false },
  };
  async function requestReview(method, args, approve, kind, expectedQueue = "") {
    const start = stderr.length;
    await firstPage('window.waiting = ' + invoke(method, args) + '; true');
    const ticket = await waitUntil(() =>
      new RegExp('Review ([0-9a-f]{36}) ' + kind + ' from ').exec(stderr.slice(start))?.[1], 'desktop ' + kind + ' review')
      .catch(async (error) => { throw new Error(error.message + ': ' + JSON.stringify(await firstPage('waiting'))); });
    assert.equal(native(endpoint, ['queued', walletDir]), expectedQueue);
    native(endpoint, [approve ? 'approve-action' : 'reject-action', walletDir, ticket]);
    return firstPage('waiting');
  }
  const draft = await requestReview('createAction', create, true, 'draft');
  assert.ok(draft.value?.signableTransaction, JSON.stringify(draft));
  assert.equal(await firstPage('decodeTransaction(' + JSON.stringify(draft.value.signableTransaction.tx) + ')'), desktop.draft);
  const reference = draft.value.signableTransaction.reference;
  native(endpoint, ['approve', walletDir, second]);
  await secondPage(connect());
  assert.equal((await secondPage(invoke('signAction', { reference, spends: {} }))).error.code, 1);
  assert.deepEqual(await firstPage(invoke('abortAction', { reference })), { value: { aborted: true } });
  const secondDraft = await requestReview('createAction', create, true, 'draft');
  assert.ok(secondDraft.value?.signableTransaction, JSON.stringify(secondDraft));
  const sign = { reference: secondDraft.value.signableTransaction.reference, spends: {} };
  await stopNativeService(service, walletDir);
  ({ base: baseUrl } = await startNativeService());
  await firstPage(connect());
  assert.deepEqual(await firstPage('call("isAuthenticated")'), { value: { authenticated: true } });
  assert.equal((await firstPage(invoke('listOutputs', { basket: 'default' }))).value.totalOutputs, 0);
  assert.equal((await requestReview('signAction', sign, false, 'signing')).error.code, 1);
  const signed = await requestReview('signAction', sign, true, 'signing');
  assert.ok(signed.value?.tx, JSON.stringify(signed));
  const signedId = Buffer.from(desktop.txid, 'hex').reverse().toString('hex');
  assert.equal(signed.value.txid, signedId);
  assert.equal(await firstPage('decodeTransaction(' + JSON.stringify(signed.value.tx) + ')'), desktop.signed);
  assert.equal(native(endpoint, ['queued', walletDir]), signedId + ' ' + desktop.signed);
  await stopNativeService(service, walletDir);
  ({ base: baseUrl } = await startNativeService());
  await firstPage(connect());
  assert.equal(native(endpoint, ['queued', walletDir]), signedId + ' ' + desktop.signed);
  assert.equal((await firstPage(invoke('signAction', sign))).error.code, 1);
  assert.equal((await firstPage(invoke('listOutputs', { basket: 'change' }))).value.outputs[0].satoshis, desktop.change);


  const immediate = await requestReview('createAction', {
    ...create, outputs: [{ ...create.outputs[0], satoshis: 300 }],
    options: { randomizeOutputs: false, returnTXIDOnly: true },
  }, true, 'signing', signedId + ' ' + desktop.signed);
  assert.ok(immediate.value, JSON.stringify(immediate));
  assert.match(immediate.value.txid, /^[a-f0-9]{64}$/);
  assert.equal(immediate.value.tx, undefined);
  const queued = native(endpoint, ['queued', walletDir]).split(/\r?\n/);
  assert.equal(queued.length, 2);
  assert.ok(queued[1].startsWith(immediate.value.txid + ' '));

  const broadcaster = directory + '/broadcast-fixture';
  const attempts = directory + '/attempts';
  const failNext = directory + '/fail-next';
  native('python3', ['-c', [
    'import sys, pathlib',
    'p = pathlib.Path(sys.argv[1])',
    'p.write_text(sys.stdin.read())',
    'p.chmod(0o700)',
  ].join('\n'), broadcaster], [
    '#!/usr/bin/env python3',
    'import sys, pathlib',
    'p = pathlib.Path(' + JSON.stringify(attempts) + ')',
    'first = not p.exists()',
    'with p.open("a") as f:',
    '  print(sys.argv[1], sys.stdin.buffer.read().hex(), file=f)',
    'fail = pathlib.Path(' + JSON.stringify(failNext) + ')',
    'if fail.exists() and sys.argv[1] == fail.read_text():',
    '  fail.unlink()',
    '  sys.exit(75)',
    'sys.exit(75 if first else 0)',
  ].join('\n'));
  const deliveries = () => native(endpoint, ['delivery', walletDir]).split(/\r?\n/);
  assert.match(deliveries()[0], new RegExp('^' + signedId + ' queued 0 0$'));
  fixtureFile(reports, competing.atomic);
  native('rm', ['--', forkTip, queries]);
  await stopNativeService(service, walletDir);
  ({ base: baseUrl } = await startNativeService(broadcaster, spendSource));
  await waitUntil(() => {
    try { return native('cat', [queries]).length > 0; } catch { return false; }
  }, 'competing spend discovery before the first publication');
  await new Promise((resolve) => setTimeout(resolve, 1600));
  assert.match(deliveries()[0], new RegExp('^' + signedId + ' queued 0 0$'));
  assert.equal(native('test', ['!', '-e', attempts]), '');
  fixtureFile(forkTip, 'replacement');
  await stopNativeService(service, walletDir);
  ({ base: baseUrl } = await startNativeService(broadcaster));
  await waitUntil(() => {
    try { return native('cat', [attempts]) === queued[0]; } catch { return false; }
  }, 'first failed broadcast');
  const retrying = deliveries();
  assert.match(retrying[0], new RegExp('^' + signedId + ' retrying 1 [1-9][0-9]*$'));
  assert.match(retrying[1], new RegExp('^' + immediate.value.txid + ' queued 0 0$'));
  await stopNativeService(service, walletDir);
  native('python3', ['-c', 'import sys, pathlib; pathlib.Path(sys.argv[1]).write_text(sys.argv[2])',
    detachedHeader, fixture.replacement.header]);
  ({ base: baseUrl } = await startNativeService(broadcaster));
  await waitUntil(() => deliveries()[0]?.includes(' retrying 2 '), 'detached proof to defer submission');
  assert.equal(native('cat', [attempts]), queued[0]);
  native('rm', ['--', detachedHeader]);
  await waitUntil(() => deliveries().every((row) => row.includes(' delivered ')), 'both outbox acknowledgements');
  assert.deepEqual(native('cat', [attempts]).split(/\r?\n/), [queued[0], queued[0], queued[1]]);
  assert.equal(native(endpoint, ['queued', walletDir]), '');
  const delivered = deliveries();
  assert.match(delivered[0], new RegExp('^' + signedId + ' delivered 3 0$'));
  assert.match(delivered[1], new RegExp('^' + immediate.value.txid + ' delivered 1 0$'));
  await stopNativeService(service, walletDir);
  ({ base: baseUrl } = await startNativeService(broadcaster));
  assert.deepEqual(deliveries(), delivered);
  assert.deepEqual(native('cat', [attempts]).split(/\r?\n/), [queued[0], queued[0], queued[1]]);
  await firstPage(connect());

  const hold = { ...create, outputs: [{ ...create.outputs[0], satoshis: 100 }],
    options: { noSend: true, randomizeOutputs: false } };
  const parent = await requestReview('createAction', hold, true, 'signing');
  assert.ok(parent.value?.noSendChange?.[0], JSON.stringify(parent));
  assert.equal(native(endpoint, ['queued', walletDir]), '');
  assert.ok(deliveries().some((row) => row === parent.value.txid + ' held 0 0'));
  const child = await requestReview('createAction', {
    ...hold, outputs: [{ ...hold.outputs[0], satoshis: 90 }],
    options: { ...hold.options, noSendChange: parent.value.noSendChange },
  }, true, 'signing');
  assert.ok(child.value?.txid, JSON.stringify(child));
  assert.ok(deliveries().some((row) => row === child.value.txid + ' held 0 0'));
  assert.equal(native(endpoint, ['queued', walletDir]), '');

  assert.equal((await firstPage(invoke('listOutputs', { basket: 'change' }))).value.totalOutputs, 0);
  await stopNativeService(service, walletDir);
  ({ base: baseUrl } = await startNativeService(broadcaster));
  await firstPage(connect());
  assert.equal(native(endpoint, ['queued', walletDir]), '');
  assert.ok(deliveries().some((row) => row === parent.value.txid + ' held 0 0'));

  const batch = {
    description: 'Publish the held parent and child',
    options: { sendWith: [child.value.txid, parent.value.txid], acceptDelayedBroadcast: false },
  };
  const childOnly = (await firstPage(invoke('createAction', {
    ...batch, options: { sendWith: [child.value.txid] },
  })));
  assert.equal(childOnly.error.code, 6);
  await secondPage(connect());
  assert.equal((await secondPage(invoke('createAction', batch))).error.code, 6);
  assert.equal((await requestReview('createAction', batch, false, 'publication')).error.code, 1);
  fixtureFile(failNext, child.value.txid);
  const published = await requestReview('createAction', batch, true, 'publication');
  assert.deepEqual(published.value, { sendWithResults: [
    { txid: child.value.txid, status: 'failed' }, { txid: parent.value.txid, status: 'unproven' },
  ] });
  const recentAttempts = () => native('cat', [attempts]).split(/\r?\n/).slice(3);
  const parentRaw = await firstPage('decodeTransaction(' + JSON.stringify(parent.value.tx) + ')');
  const childRaw = await firstPage('decodeTransaction(' + JSON.stringify(child.value.tx) + ')');
  assert.deepEqual(recentAttempts(), [parent.value.txid + ' ' + parentRaw, child.value.txid + ' ' + childRaw]);
  await stopNativeService(service, walletDir);
  ({ base: baseUrl } = await startNativeService(broadcaster));
  await waitUntil(() => deliveries().every((row) => row.includes(' delivered ')), 'held batch retry and acknowledgement');
  assert.deepEqual(recentAttempts(), [
    parent.value.txid + ' ' + parentRaw, child.value.txid + ' ' + childRaw, child.value.txid + ' ' + childRaw,
  ]);
  await firstPage(connect());

  native(endpoint, ['revoke', walletDir, first]);
  assert.deepEqual([...(await rawRequest(baseUrl, 'isAuthenticated', first)).body], [0, 0]);
  assert.equal((await firstPage('call("getHeight")')).error.code, 1);
  console.log('NATIVE_WALLET_CLIENT_OK transport=brc5 origin_approval=ok exact_origin=ok host_guard=ok revoke=ok bend_identity=ok native_headers=ok shared_import=ok output_query=ok abort=ok desktop_review=ok shared_wallet_spend=ok durable_queue=ok restart=ok immediate_signing=ok broadcast_retry=ok detached_proof=ok ordered_ancestors=ok delivered_restart=ok discovered_spend=ok restart_reorg=ok conflict_blocks_outbox=ok held_batch=ok publication_approval=ok partial_failure=ok');
} finally {
  if (browser) {
    const exited = once(browser.chrome, 'exit');
    await browser.cdp('Browser.close').catch(() => browser.chrome.kill());
    await exited;
  }
  if (directory) await stopNativeService(service, directory + '/wallet');
  firstSite?.close();
  secondSite?.close();
  if (directory && /^\/tmp\/bendbsv-native-wallet-test-[a-z0-9]+$/i.test(directory)) {
    native('rm', ['-r', '--', directory]);
  }
  const relative = path.relative(tmpdir(), temporary);
  if (!path.isAbsolute(relative) && !relative.includes(path.sep) && relative.startsWith('bendbsv-native-wallet-client-')) {
    await rm(temporary, { recursive: true, force: true, maxRetries: 3 });
  }
}
