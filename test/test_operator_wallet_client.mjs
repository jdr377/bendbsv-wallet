import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { accessSync, constants, createWriteStream, existsSync } from 'node:fs';
import { appendFile, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mainnetBlock1HeaderHex } from './fixtures/mainnet_header.mjs';

// Companion to test_native_wallet_client.mjs (bsv-c8yt.4.3.10): drives the
// REAL endpoint in serve-operator mode (lane 2) over its operator channel
// while a real pinned WalletClient drives BRC-5 requests over HTTP.
// Grant/deny/review decisions arrive only as operator frames; the CLI
// approve/revoke/approve-action commands from the sibling test are not used.
//
// Usage: node test/test_operator_wallet_client.mjs <wallet_endpoint>
//   <header_archive> <worker> [operator-port]
// On Windows the three paths are Linux paths inside BSV_WSL_DISTRO
// (default WSL distro when unset), exactly as in the sibling test.

const root = fileURLToPath(new URL('../', import.meta.url));
const [endpoint, archive, worker, portArg] = process.argv.slice(2);
assert.ok(endpoint && archive && worker,
  'Usage: node test/test_operator_wallet_client.mjs <wallet_endpoint> <header_archive> <worker> [operator-port]');

function fatal(message) {
  console.error('FATAL (missing prerequisite): ' + message);
  process.exit(1);
}

function firstExisting(candidates) {
  return candidates.find((candidate) => candidate && existsSync(candidate)) ?? null;
}

// --- prerequisites ---------------------------------------------------------
const chromeBin = process.env.CHROME_BIN ?? (process.platform === 'win32'
  ? 'C:/Program Files/Google/Chrome/Application/chrome.exe' : 'google-chrome');
{
  const chromeOk = chromeBin.includes('/') || chromeBin.includes('\\')
    ? existsSync(chromeBin)
    : spawnSync(chromeBin, ['--version'], { timeout: 10000 }).status === 0;
  if (!chromeOk) {
    fatal(`Chrome not found at '${chromeBin}'. Install Chrome or set CHROME_BIN to the browser executable (same requirement as test_native_wallet_client.mjs).`);
  }
}
const bunBin = process.env.BUN_BIN ?? 'bun';
if (spawnSync(bunBin, ['--version'], { timeout: 10000 }).status !== 0) {
  fatal(`bun not found ('${bunBin}'). Install bun or set BUN_BIN; it bundles the pinned WalletClient, as in the sibling test.`);
}
const sdk = firstExisting([
  process.env.BRC100_SDK_SOURCE,
  path.join(root, '../bendbsv/ReferenceRepos/ts-stack/packages/sdk/src/wallet/WalletClient.ts'),
  path.join(root, '../../bendbsv/ReferenceRepos/ts-stack/packages/sdk/src/wallet/WalletClient.ts'),
]);
if (!sdk) {
  fatal('Pinned ts-stack WalletClient.ts not found. Set BRC100_SDK_SOURCE to packages/sdk/src/wallet/WalletClient.ts inside a ts-stack checkout (sibling default: ../bendbsv/ReferenceRepos/ts-stack/...).');
}
const fixturePath = firstExisting([
  process.env.BENDBSV_FIXTURE_JSON,
  path.join(root, '../bendbsv/conformance/fixtures/m4-funding/funding.json'),
  path.join(root, '../../bendbsv/conformance/fixtures/m4-funding/funding.json'),
]);
if (!fixturePath) {
  fatal('Shared funding fixture funding.json not found. Set BENDBSV_FIXTURE_JSON (sibling default: ../bendbsv/conformance/fixtures/m4-funding/funding.json).');
}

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

// Probe: this build must already understand serve-operator (lane 2).
{
  const [program, args] = nativeArgs(endpoint, ['serve-operator']);
  const probe = spawnSync(program, args, { encoding: 'utf8', timeout: 8000 });
  if (probe.error && probe.error.code === 'ENOENT') {
    fatal(`wallet_endpoint not executable/spawnable at '${endpoint}': ${probe.error.message}. On Windows pass its Linux path inside BSV_WSL_DISTRO.`);
  }
  const combined = `${probe.stdout ?? ''}${probe.stderr ?? ''}`;
  if (probe.error?.code === 'ETIMEDOUT') {
    fatal('serve-operator probe timed out; cannot tell whether this endpoint build implements lane 2.');
  }
  if (probe.status !== 0 && !combined.includes('serve-operator')) {
    fatal(`wallet_endpoint at '${endpoint}' does not implement 'serve-operator' (lane 2, bsv-c8yt.4.3.2, is not in this build). Rebuild the endpoint with lane 2 landed, then re-run. Usage probe output: ${combined.trim().split('\n').slice(0, 3).join(' | ')}`);
  }
}

let operatorPort = null;
if (portArg !== undefined) {
  const parsed = Number.parseInt(portArg, 10);
  assert.ok(Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535, 'operator-port must be 0..65535');
  operatorPort = parsed === 0 ? null : parsed;
}

const fixture = JSON.parse(await readFile(fixturePath, 'utf8'));
const temporary = await mkdtemp(path.join(tmpdir(), 'bendbsv-operator-wallet-client-'));
try { accessSync(temporary, constants.W_OK); } catch { fatal('temporary directory not writable: ' + temporary); }

async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return 'http://127.0.0.1:' + server.address().port;
}

async function pickFreePort() {
  const probeServer = http.createServer();
  await new Promise((resolve, reject) => {
    probeServer.once('error', reject);
    probeServer.listen(0, '127.0.0.1', resolve);
  });
  const port = probeServer.address().port;
  await new Promise((resolve) => probeServer.close(resolve));
  return port;
}

async function waitUntil(predicate, description, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = await predicate();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  throw new Error('Timed out waiting for ' + description);
}

async function startChrome() {
  // Transport: WebSocket CDP when the Node runtime provides a global
  // WebSocket (Node >= 22), else the fd pipe. The WS transport is
  // required on Windows hosts: recent Chrome exits its launcher process
  // immediately there, orphaning the browser, which kills pipe-fd CDP
  // but leaves --remote-debugging-port fully functional. `exited`
  // resolves when the transport closes (or the launcher exits in pipe
  // mode); cleanup races it with a timeout either way.
  const userDataDir = path.join(temporary, 'chrome');
  const pending = new Map();
  let id = 0;
  let exitedResolve;
  const exited = new Promise((resolve) => { exitedResolve = resolve; });
  const settle = (frame) => {
    const waiter = pending.get(frame?.id);
    if (!waiter) return;
    clearTimeout(waiter.timer);
    pending.delete(frame.id);
    if (frame.error) waiter.reject(new Error(frame.error.message));
    else waiter.resolve(frame.result);
  };
  const failAll = (message) => {
    for (const { timer, reject } of pending.values()) {
      clearTimeout(timer);
      reject(new Error(message));
    }
    pending.clear();
  };
  const mkCdp = (send) => (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const sequence = ++id;
    const timer = setTimeout(() => {
      pending.delete(sequence);
      reject(new Error('Chrome command timed out: ' + method));
    }, 12000);
    pending.set(sequence, { resolve, reject, timer });
    try {
      send(JSON.stringify({ id: sequence, method, params, sessionId }));
    } catch (error) {
      clearTimeout(timer);
      pending.delete(sequence);
      reject(error);
    }
  });

  if (typeof WebSocket === 'function') {
    const chrome = spawn(chromeBin, [
      '--headless=new', '--no-first-run', '--disable-sync', '--disable-gpu',
      '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
      '--user-data-dir=' + userDataDir, 'about:blank',
    ], { stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true });
    let stderrTail = '';
    chrome.stderr.on('data', (chunk) => { stderrTail = (stderrTail + chunk).slice(-4096); });
    chrome.once('exit', () => exitedResolve());
    chrome.once('error', () => exitedResolve());
    const portFile = path.join(userDataDir, 'DevToolsActivePort');
    let info;
    try {
      info = await waitUntil(async () => {
        try {
          const lines = (await readFile(portFile, 'utf8')).trim().split('\n');
          return lines.length >= 2 ? lines : null;
        } catch { return null; }
      }, 'Chrome DevToolsActivePort file', 20000);
    } catch (error) {
      throw new Error(error.message + '; chrome stderr tail: ' + stderrTail.slice(-800));
    }
    const ws = new WebSocket(`ws://127.0.0.1:${info[0]}${info[1]}`);
    await new Promise((resolve, reject) => {
      ws.onopen = resolve;
      ws.onerror = () => reject(new Error('Chrome WebSocket connect failed; stderr tail: ' + stderrTail.slice(-800)));
    });
    ws.onmessage = (event) => { try { settle(JSON.parse(String(event.data))); } catch { /* ignore non-JSON frames */ } };
    ws.onclose = () => { failAll('Chrome WebSocket closed'); exitedResolve(); };
    return { chrome, cdp: mkCdp((text) => ws.send(text)), exited, close: async () => { try { ws.close(); } catch { /* already closed */ } } };
  }

  const chrome = spawn(chromeBin, [
    '--headless=new', '--no-first-run', '--disable-sync', '--disable-gpu', '--remote-debugging-pipe',
    '--user-data-dir=' + userDataDir, 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'], windowsHide: true });
  let buffer = '';
  const read = chrome.stdio[4].setEncoding('utf8');
  read.on('data', (data) => {
    buffer += data;
    let end;
    while ((end = buffer.indexOf('\0')) !== -1) {
      const frame = JSON.parse(buffer.slice(0, end));
      buffer = buffer.slice(end + 1);
      settle(frame);
    }
  });
  chrome.once('exit', () => { failAll('Chrome exited'); exitedResolve(); });
  return {
    chrome,
    cdp: mkCdp((text) => chrome.stdio[3].write(text + '\0')),
    exited,
    close: async () => {},
  };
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

// --- operator channel client -------------------------------------------------
let service = null;
let baseUrl = null;
let operatorStderr = '';
let stderrLogStream = null;
const operatorPending = new Map();
let operatorSequence = 0;

function operatorRequest(op, params = {}, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    if (!service || service.exitCode !== null) {
      reject(new Error(`operator channel unavailable for ${op}; endpoint stderr tail: ${operatorStderr.slice(-800)}`));
      return;
    }
    const id = 'op-' + (++operatorSequence);
    const timer = setTimeout(() => {
      operatorPending.delete(id);
      reject(new Error(`operator ${op} timed out (${id}); endpoint stderr tail: ${operatorStderr.slice(-800)}`));
    }, timeoutMs);
    operatorPending.set(id, { resolve, reject, timer, op });
    service.stdin.write(JSON.stringify({ id, protocol: 1, op, params }) + '\n');
  });
}

async function operatorOk(op, params = {}, timeoutMs) {
  const frame = await operatorRequest(op, params, timeoutMs);
  assert.equal(frame.ok, true, `operator ${op} failed: ${JSON.stringify(frame.error)}`);
  if (frame.result && typeof frame.result === 'object' && 'protocol_version' in frame.result) {
    assert.equal(frame.result.protocol_version, 1, `operator ${op} protocol_version`);
  }
  return frame.result;
}

async function stopOperator(walletDir) {
  if (!service || service.exitCode !== null || service.signalCode !== null) return;
  const exited = once(service, 'exit').catch(() => []);
  if (process.platform === 'win32') {
    const [find, findArgs] = nativeArgs('pgrep', ['-f', '--', '[w]allet_endpoint serve-operator ' + walletDir + ' ']);
    const pids = (spawnSync(find, findArgs, { encoding: 'utf8' }).stdout ?? '').match(/^\d+$/gm) ?? [];
    if (pids.length) {
      const [kill, killArgs] = nativeArgs('kill', ['--', ...pids]);
      spawnSync(kill, killArgs, { stdio: 'ignore' });
    }
  }
  service.kill();
  await exited;
}

let directory;
let browser;
let firstSite;
let secondSite;
let firstOrigin;
let failure = null;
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
  const built = spawnSync(bunBin, ['build', entry, '--target', 'browser', '--outfile', browserBundle], { stdio: 'inherit' });
  assert.equal(built.status, 0, built.error?.message ?? 'Bundle the pinned WalletClient first');
  const bundle = await readFile(browserBundle);
  const site = (request, response) => {
    if (request.url === '/client.js') response.writeHead(200, { 'content-type': 'application/javascript' }).end(bundle);
    else response.writeHead(200, { 'content-type': 'text/html' }).end('<title>Native dApp test</title>');
  };
  firstSite = http.createServer(site);
  secondSite = http.createServer(site);
  const first = await listen(firstSite), second = await listen(secondSite);
  firstOrigin = first;

  directory = native('mktemp', ['-d', '/tmp/bendbsv-operator-wallet-test-XXXXXXXX']);
  const walletDir = directory + '/wallet';
  const archiveDir = directory + '/headers';
  native(endpoint, ['init', walletDir]);
  assert.equal(native('stat', ['-c', '%a', walletDir + '/identity.key']), '600');
  native(archive, [worker, archiveDir, 'append'], Buffer.from(mainnetBlock1HeaderHex, 'hex'));
  // Same deterministic fixture-header wrapper as the sibling test: serves
  // the mixed-import header (and detached replacement) to the endpoint and
  // delegates everything else (including tip) to the real header_archive.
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

  // --- start REAL endpoint in serve-operator mode --------------------------
  // serve-operator prints no Ready line (stdout is operator-only), and the
  // GUI contract always passes an explicit non-zero port, so pre-pick a
  // free port here instead of parsing stdout.
  const port = operatorPort ?? await pickFreePort();
  baseUrl = 'http://127.0.0.1:' + port;
  stderrLogStream = createWriteStream(path.join(temporary, 'endpoint-stderr.log'));
  const fixtureFile = (file, contents) => native('python3', [
    '-c', 'import sys, pathlib; pathlib.Path(sys.argv[1]).write_text(sys.stdin.read())', file,
  ], contents);
  const broadcaster = directory + '/broadcaster';
  const broadcastAttempts = directory + '/broadcaster-attempts';
  const broadcastMode = directory + '/broadcaster-mode';
  fixtureFile(broadcaster, [
    '#!/usr/bin/env python3',
    'import pathlib, sys',
    'data = sys.stdin.buffer.read()',
    'pathlib.Path(' + JSON.stringify(broadcastAttempts) + ').open("a").write(sys.argv[1] + " " + data.hex() + "\\n")',
    'mode = pathlib.Path(' + JSON.stringify(broadcastMode) + ')',
    'sys.exit(1 if mode.exists() and mode.read_text().strip() == "fail" else 0)',
  ].join('\n'));
  native('chmod', ['700', broadcaster]);
  const readAttempts = () => {
    try { return native('cat', [broadcastAttempts]); } catch { return ''; }
  };
  async function startOperator(extraArgs = []) {
    const [program, args] = nativeArgs(endpoint,
      ['serve-operator', walletDir, worker, fixtureArchive, archiveDir, String(port), ...extraArgs]);
    const svc = spawn(program, args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    service = svc;
    let stdoutBuffer = '';
    svc.stdout.setEncoding('utf8').on('data', (chunk) => {
    stdoutBuffer += chunk;
    let end;
    while ((end = stdoutBuffer.indexOf('\n')) !== -1) {
      const line = stdoutBuffer.slice(0, end).trim();
      stdoutBuffer = stdoutBuffer.slice(end + 1);
      if (!line) continue;
      let frame;
      try { frame = JSON.parse(line); }
      catch { appendFile(path.join(temporary, 'endpoint-stderr.log'), 'non-JSON operator stdout: ' + line + '\n').catch(() => {}); continue; }
      const waiter = operatorPending.get(frame.id);
      if (!waiter) continue;
      clearTimeout(waiter.timer);
      operatorPending.delete(frame.id);
      waiter.resolve(frame);
    }
  });
  service.stderr.setEncoding('utf8').on('data', (chunk) => {
    operatorStderr = (operatorStderr + chunk).slice(-262144);
    stderrLogStream.write(chunk);
  });
  service.once('exit', (code, signal) => {
    const tail = operatorStderr.slice(-800);
    for (const waiter of operatorPending.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error(`endpoint exited code=${code} signal=${signal} during ${waiter.op}; stderr tail: ${tail}`));
    }
    operatorPending.clear();
  });
  await waitUntil(async () => {
    try {
      const frame = await operatorRequest('hello', {}, 2000);
      return frame.ok === true;
    } catch { return false; }
  }, 'operator hello from serve-operator', 15000);
  await waitUntil(async () => {
    const result = await rawRequest(baseUrl, 'getVersion', first).catch(() => null);
    return result?.status === 200 && result.body[0] === 0;
  }, 'wallet HTTP endpoint on host loopback');
  }
  await startOperator();

  browser = await startChrome();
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

  async function restartOperator(extraArgs = []) {
    try { await operatorOk('shutdown', {}, 3000); } catch { /* stopOperator below is the backstop */ }
    await stopOperator(walletDir).catch(() => {});
    await startOperator(extraArgs);
    await firstPage(connect());
  }

  const invoke = (method, args) => 'call(' + JSON.stringify(method) + ',' + JSON.stringify(args) + ')';

  // --- exact-origin approval through the operator channel ------------------
  const discovery = await firstPage('call("getVersion")');
  assert.ok(discovery.value, JSON.stringify(discovery));
  assert.match(discovery.value.version, /^bendbsv-native-/);
  assert.deepEqual([...(await rawRequest(baseUrl, 'isAuthenticated', first)).body], [0, 0]);
  await firstPage('window.waiting = call("waitForAuthentication"); true');
  const pendingSeen = await waitUntil(async () => {
    const snapshot = await operatorOk('snapshot');
    return snapshot.pending_origins?.find((entry) => entry.origin === first) ?? null;
  }, 'pending origin in operator snapshot');
  assert.equal(pendingSeen.origin, first);
  const grantResult = await operatorOk('grant', { origin: first });
  assert.equal(grantResult.granted, true);
  assert.deepEqual(await firstPage('waiting'), { value: { authenticated: true } });
  assert.deepEqual(await firstPage('call("isAuthenticated")'), { value: { authenticated: true } });
  // The similar-but-different second origin is NOT authenticated by the
  // exact grant for the first (scheme/port-exact comparison).
  assert.match((await secondPage('call("isAuthenticated")')).error.message, /expected true/);
  const identity = (await firstPage('call("getPublicKey", { identityKey: true })')).value.publicKey;
  assert.match(identity, /^0[23][0-9a-f]{64}$/);

  // --- review decisions through the operator channel -----------------------
  const seenTickets = new Set();
  async function waitForNewReview(description) {
    try {
      return await waitUntil(async () => {
        const snapshot = await operatorOk('snapshot');
        const review = (snapshot.reviews ?? []).find((entry) => !seenTickets.has(entry.ticket));
        return review ?? null;
      }, description, 15000);
    } catch (error) {
      let waiting = null;
      try { waiting = await firstPage('waiting'); } catch { /* page may be gone */ }
      throw new Error(error.message + '; browser waiting=' + JSON.stringify(waiting));
    }
  }
  async function decideReview(review, approve) {
    seenTickets.add(review.ticket);
    const frame = await operatorRequest(approve ? 'approve_review' : 'reject_review', { ticket: review.ticket });
    assert.equal(frame.ok, true, `operator ${approve ? 'approve' : 'reject'}_review failed: ${JSON.stringify(frame.error)}`);
    return frame.result;
  }

  const imported = fixture.mixedImport;
  const desktop = fixture.desktopFlow;
  const importRequest = {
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
  await firstPage('window.waiting = ' + invoke('internalizeAction', importRequest) + '; true');
  const importReview = await waitForNewReview('import review in operator snapshot');
  assert.match(importReview.ticket, /^[0-9a-f]{36}$/);
  assert.equal(importReview.origin, first);
  const importDecision = await decideReview(importReview, true);
  assert.equal(importDecision.target, 'dapp');
  assert.deepEqual(await firstPage('waiting'), { value: { accepted: true } });
  const basket = await firstPage(invoke('listOutputs',
    { basket: imported.basket, tags: [imported.tag], includeTags: true, includeCustomInstructions: true, include: 'locking scripts' }));
  assert.ok(basket.value, JSON.stringify(basket));
  assert.equal(basket.value.totalOutputs, 1);

  // Balance projection (bsv-c8yt.4.3.2 fix): verified funding is confirmed,
  // but spendable only counts outputs this wallet can sign for — the
  // 50-sat basket insertion is confirmed yet NOT spendable.
  const afterImport = await operatorOk('snapshot');
  assert.deepEqual(afterImport.balances, {
    available: true, confirmed_sats: '2550', pending_sats: '0',
    spendable_sats: '2500', held_sats: '0', reserved_sats: '0', output_count: 2,
  }, 'post-import balances must be verified-confirmed with signable-only spendable');

  const create = { description: 'Shared verified desktop payment', version: 2,
    outputs: desktop.recipients.map((row) => ({
      satoshis: row.satoshis, lockingScript: row.script, outputDescription: 'Fixture payout',
    })),
    options: { signAndProcess: false, randomizeOutputs: false },
  };
  function assertDraftReview(review) {
    assert.match(review.ticket, /^[0-9a-f]{36}$/);
    assert.equal(review.origin, first);
    // The draft review must show EVERY draft output: the exact recipient
    // outputs (amount + script) plus the exact change output, and the
    // exact fee. (Lead integration fix: the original assertion omitted
    // the change output that the fixture draft contains.)
    const amounts = (review.outputs ?? []).map((row) => String(row.satoshis)).sort();
    const expected = [...desktop.recipients.map((row) => String(row.satoshis)), String(desktop.change)].sort();
    assert.deepEqual(amounts, expected, 'review outputs must be recipients + exact change');
    for (const row of desktop.recipients) {
      assert.ok((review.outputs ?? []).some((out) =>
        String(out.satoshis) === String(row.satoshis) && out.script_hex === row.script),
        `review must contain exact recipient ${row.satoshis} sats @ ${row.script}`);
    }
    assert.ok((review.outputs ?? []).some((out) =>
      String(out.satoshis) === String(desktop.change) && out.script_hex === desktop.changeScript),
      'review must contain exact change output');
    assert.equal(review.fee_sats, String(desktop.fee), 'review fee must be the exact draft fee');
  }

  // 1) createAction draft, rejected via operator -> WalletClient rejects.
  await firstPage('window.waiting = ' + invoke('createAction', create) + '; true');
  const rejectedReview = await waitForNewReview('createAction draft review in operator snapshot');
  assertDraftReview(rejectedReview);
  const rejectDecision = await decideReview(rejectedReview, false);
  assert.equal(rejectDecision.target, 'dapp');
  assert.equal((await firstPage('waiting')).error.code, 1);

  // 2) createAction draft again, approved via operator -> signable draft.
  await firstPage('window.waiting = ' + invoke('createAction', create) + '; true');
  const draftReview = await waitForNewReview('second createAction draft review');
  assertDraftReview(draftReview);
  assert.notEqual(draftReview.ticket, rejectedReview.ticket);
  await decideReview(draftReview, true);
  const draft = await firstPage('waiting');
  assert.ok(draft.value?.signableTransaction, JSON.stringify(draft));
  assert.equal(await firstPage('decodeTransaction(' + JSON.stringify(draft.value.signableTransaction.tx) + ')'), desktop.draft);
  const reference = draft.value.signableTransaction.reference;

  // 3) signAction approved via operator -> signed reply + outbox history.
  await firstPage('window.waiting = ' + invoke('signAction', { reference, spends: {} }) + '; true');
  const signingReview = await waitForNewReview('signing review in operator snapshot');
  assert.equal(signingReview.origin, first);
  await decideReview(signingReview, true);
  const signed = await firstPage('waiting');
  assert.ok(signed.value?.tx, JSON.stringify(signed));
  const signedId = Buffer.from(desktop.txid, 'hex').reverse().toString('hex');
  assert.equal(signed.value.txid, signedId);
  assert.equal(await firstPage('decodeTransaction(' + JSON.stringify(signed.value.tx) + ')'), desktop.signed);
  await waitUntil(async () => {
    const history = await operatorOk('history', { offset: 0, limit: 200 });
    return history.entries.some((entry) => entry.txid === signedId && entry.kind === 'outbox') || null;
  }, 'outbox history entry for signed txid in operator history', 15000);

  // Change is immediately spendable through its verified ancestry. Only
  // the basket output's subject has canonical block inclusion.
  const afterSign = await operatorOk('snapshot');
  assert.deepEqual(afterSign.balances, {
    available: true, confirmed_sats: '50', pending_sats: '776',
    spendable_sats: '776', held_sats: '0', reserved_sats: '0', output_count: 3,
  }, 'post-sign balances distinguish canonical inclusion from zero-conf spendability');
  const signedRows = (await operatorOk('history', { txid: signedId })).entries;
  assert.ok(signedRows.some((entry) =>
    entry.kind === 'output' && entry.satoshis === '776' && entry.status === 'pending'));
  const noDappReceipt = await operatorOk('send_result', { ticket: signingReview.ticket });
  assert.equal(noDappReceipt.decision_recorded, false);
  assert.equal(noDappReceipt.txid, null, 'dApp approvals cannot resolve a local send');

  // --- held-batch publication through the operator channel -----------------
  await restartOperator([broadcaster]);
  const recipientScript = desktop.recipients[0].script;
  const holdParent = {
    description: 'Held parent', version: 2,
    outputs: [{ satoshis: 100, lockingScript: recipientScript, outputDescription: 'Held parent' }],
    options: { noSend: true, randomizeOutputs: false },
  };
  await firstPage('window.waiting = ' + invoke('createAction', holdParent) + '; true');
  const parentReview = await waitForNewReview('held parent signing review');
  assert.equal(parentReview.kind, 'signing');
  assert.equal(parentReview.no_send, true);
  await decideReview(parentReview, true);
  const parent = await firstPage('waiting');
  assert.ok(parent.value?.txid && parent.value?.noSendChange?.[0], JSON.stringify(parent));
  await waitUntil(async () => {
    const h = await operatorOk('history', { offset: 0, limit: 200 });
    return h.entries.some((e) => e.txid === parent.value.txid && e.kind === 'outbox' &&
      e.status === 'held') || null;
  }, 'held parent in operator history', 15000);

  const holdChild = {
    ...holdParent, description: 'Held child',
    outputs: [{ satoshis: 90, lockingScript: recipientScript, outputDescription: 'Held child' }],
    options: { noSend: true, noSendChange: parent.value.noSendChange, randomizeOutputs: false },
  };
  await firstPage('window.waiting = ' + invoke('createAction', holdChild) + '; true');
  const childReview = await waitForNewReview('held child signing review');
  assert.equal(childReview.kind, 'signing');
  await decideReview(childReview, true);
  const child = await firstPage('waiting');
  assert.ok(child.value?.txid, JSON.stringify(child));

  // Restart like the sibling held-batch flow does before publishing:
  // held state is durable, and the batch is evaluated fresh.
  await restartOperator([broadcaster]);

  // Publishing the child alone must be rejected before any review exists.
  const childOnly = await firstPage(invoke('createAction', {
    description: 'Publish held batch',
    options: { sendWith: [child.value.txid], acceptDelayedBroadcast: false },
  }));
  assert.equal(childOnly.error?.code, 6, JSON.stringify(childOnly));

  await firstPage('window.waiting = ' + invoke('createAction', {
    description: 'Publish held batch',
    options: { sendWith: [child.value.txid, parent.value.txid], acceptDelayedBroadcast: false },
  }) + '; true');
  const publicationReview = await waitForNewReview('publication review for held batch');
  assert.equal(publicationReview.kind, 'publication');
  assert.deepEqual(new Set(publicationReview.publications),
    new Set([child.value.txid, parent.value.txid]),
    'publication review must list the exact batch');
  await decideReview(publicationReview, true);
  const published = await firstPage('waiting');
  assert.deepEqual(published.value, { sendWithResults: [
    { txid: child.value.txid, status: 'unproven' },
    { txid: parent.value.txid, status: 'unproven' },
  ] }, 'batch publication results: peer acks are unproven, never confirmed');
  await waitUntil(async () => {
    const h = await operatorOk('history', { offset: 0, limit: 200 });
    const byId = Object.fromEntries(
      h.entries.filter((e) => e.kind === 'outbox').map((e) => [e.txid, e]));
    return (byId[parent.value.txid]?.status === 'submitted' &&
      byId[child.value.txid]?.status === 'submitted') ? byId : null;
  }, 'held batch submitted in operator history', 20000);
  assert.ok(readAttempts().includes(parent.value.txid), 'broadcaster saw the parent');
  assert.ok(readAttempts().includes(child.value.txid), 'broadcaster saw the child');

  // --- outbox status across a detached-proof reorg -------------------------
  // Sign a probe payment against a failing broadcaster (queued -> retrying),
  // then detach its funding proof: after a restart the entry must stay
  // retrying with NO new broadcast attempt while the proof is detached.
  fixtureFile(broadcastMode, 'fail');
  const probe = {
    description: 'Reorg probe payment', version: 2,
    outputs: [{ satoshis: 50, lockingScript: recipientScript, outputDescription: 'Reorg probe' }],
    options: { randomizeOutputs: false },
  };
  await firstPage('window.waiting = ' + invoke('createAction', probe) + '; true');
  const probeReview = await waitForNewReview('reorg probe signing review');
  await decideReview(probeReview, true);
  const probeResult = await firstPage('waiting');
  assert.ok(probeResult.value?.txid, JSON.stringify(probeResult));
  const probeTxid = probeResult.value.txid;
  const probeEntry = async () => {
    const h = await operatorOk('history', { offset: 0, limit: 200 });
    return h.entries.find((e) => e.txid === probeTxid && e.kind === 'outbox') ?? null;
  };
  await waitUntil(async () => {
    const e = await probeEntry();
    return e?.status === 'retrying' && e.attempts >= 1 ? e : null;
  }, 'probe tx retrying after failed broadcast', 20000);
  const probeAttemptsBefore = () =>
    readAttempts().split('\n').filter((l) => l.startsWith(probeTxid)).length;
  assert.equal(probeAttemptsBefore(), 1, 'exactly one failed broadcast attempt before reorg');

  fixtureFile(broadcastMode, 'accept');
  fixtureFile(detachedHeader, fixture.replacement.header);
  await restartOperator([broadcaster]);
  await new Promise((resolve) => setTimeout(resolve, 3500));
  const detachedEntry = await probeEntry();
  assert.equal(detachedEntry?.status, 'retrying',
    'detached proof keeps probe retrying: ' + JSON.stringify(detachedEntry));
  assert.equal(probeAttemptsBefore(), 1, 'no broadcast attempt while proof is detached');

  native('rm', ['--', detachedHeader]);
  await waitUntil(async () => {
    const e = await probeEntry();
    return e?.status === 'submitted' ? e : null;
  }, 'probe tx submitted after proof restored', 25000);
  assert.ok(probeAttemptsBefore() >= 2, 'delivery resumed after proof restored');

  // A local approval may commit even when the GUI never receives the reply.
  // The exact approval ticket recovers the TXID after restart, with the
  // unrelated dApp outbox entries still present.
  await restartOperator();
  const rejectedSend = await operatorOk('send_draft', { amount_sats: '50', script_hex: recipientScript });
  await operatorOk('reject_review', { ticket: rejectedSend.ticket });
  const localSend = await operatorOk('send_draft', { amount_sats: '50', script_hex: recipientScript });
  const beforeApproval = await operatorOk('send_result', { ticket: localSend.ticket });
  assert.equal(beforeApproval.decision_recorded, false);
  // Leave the approval ID unregistered so the client drops the response.
  service.stdin.write(JSON.stringify({
    id: 'discarded-local-approval', protocol: 1, op: 'approve_review', params: { ticket: localSend.ticket },
  }) + '\n');
  const localApproval = await operatorOk('send_result', { ticket: localSend.ticket });
  assert.equal(localApproval.decision_recorded, true);
  assert.match(localApproval.txid, /^[0-9a-f]{64}$/);
  assert.notEqual(localApproval.txid, probeTxid);
  await restartOperator();
  const recovered = await operatorOk('send_result', { ticket: localSend.ticket });
  assert.deepEqual(recovered, localApproval, 'ticket result survives a native wallet restart');
  const afterReject = await operatorOk('send_result', { ticket: rejectedSend.ticket });
  assert.equal(afterReject.decision_recorded, false);
  assert.equal(afterReject.txid, null);
  const retried = await operatorRequest('approve_review', { ticket: localSend.ticket });
  assert.equal(retried.error?.code, 'stale_review');
  const localRows = (await operatorOk('history', { txid: recovered.txid })).entries;
  assert.ok(localRows.some((entry) => entry.kind === 'outbox' && entry.txid === recovered.txid));

  // --- revoke through operator -> authentication gone ----------------------
  const revokeResult = await operatorOk('revoke', { origin: first });
  assert.equal(revokeResult.revoked, true);
  assert.deepEqual([...(await rawRequest(baseUrl, 'isAuthenticated', first)).body], [0, 0]);
  assert.equal((await firstPage('call("getHeight")')).error.code, 1);
  const finalSnapshot = await operatorOk('snapshot');
  assert.ok(!(finalSnapshot.grants ?? []).includes(first), 'revoked origin absent from operator snapshot grants');

  console.log('OPERATOR_WALLET_CLIENT_OK transport=operator+http exact_origin_grant=ok similar_origin_denied=ok import_review=ok draft_reject=ok draft_approve=ok signing_approve=ok outbox_history=ok held_batch_publication=ok reorg_outbox_status=ok exact_send_receipt=ok zero_conf_balance=ok revoke=ok');
} catch (error) {
  failure = error;
  console.error('OPERATOR_WALLET_CLIENT_FAILED: ' + (error?.stack ?? error));
  if (operatorStderr) console.error('endpoint stderr tail:\n' + operatorStderr.slice(-2000));
} finally {
  if (browser) {
    await browser.cdp('Browser.close').catch(() => {});
    if (browser.close) await browser.close().catch(() => {});
    try { browser.chrome.kill(); } catch { /* launcher may already be gone */ }
    await Promise.race([browser.exited, new Promise((resolve) => setTimeout(resolve, 5000))])
      .catch(() => {});
  }
  if (directory) {
    if (service && service.exitCode === null && service.signalCode === null) {
      await operatorRequest('shutdown', {}, 3000).catch(() => null);
    }
    await stopOperator(directory + '/wallet').catch(() => {});
    if (stderrLogStream) stderrLogStream.end();
    try { native('rm', ['-r', '--', directory]); } catch { /* best-effort cleanup */ }
  }
  firstSite?.close();
  secondSite?.close();
  const relative = path.relative(tmpdir(), temporary);
  if (!path.isAbsolute(relative) && !relative.includes(path.sep) && relative.startsWith('bendbsv-operator-wallet-client-')) {
    await rm(temporary, { recursive: true, force: true, maxRetries: 3 }).catch(() => {});
  }
}
if (failure) process.exit(1);
