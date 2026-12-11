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

function startChrome() {
  const chrome = spawn(chromeBin, [
    '--headless=new', '--no-first-run', '--disable-sync', '--disable-gpu', '--remote-debugging-pipe',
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
  {
    const [program, args] = nativeArgs(endpoint,
      ['serve-operator', walletDir, worker, fixtureArchive, archiveDir, String(port)]);
    service = spawn(program, args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
  }
  let stdoutBuffer = '';
  service.stdout.setEncoding('utf8').on('data', (chunk) => {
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

  const invoke = (method, args) => 'call(' + JSON.stringify(method) + ',' + JSON.stringify(args) + ')';

  // --- exact-origin approval through the operator channel ------------------
  const discovery = await firstPage('call("getVersion")');
  assert.ok(discovery.value, JSON.stringify(discovery));
  assert.match(discovery.value.version, /^BendBSV-Native /);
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
    return waitUntil(async () => {
      const snapshot = await operatorOk('snapshot');
      const review = (snapshot.reviews ?? []).find((entry) => !seenTickets.has(entry.ticket));
      return review ?? null;
    }, description, 15000);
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

  // After signing: source spent, change (776) confirmed+spendable, basket
  // insertion (50) still confirmed but not spendable.
  const afterSign = await operatorOk('snapshot');
  assert.deepEqual(afterSign.balances, {
    available: true, confirmed_sats: '826', pending_sats: '0',
    spendable_sats: '776', held_sats: '0', reserved_sats: '0', output_count: 3,
  }, 'post-sign balances must reflect spent source, verified change, unsignable basket');

  // --- revoke through operator -> authentication gone ----------------------
  const revokeResult = await operatorOk('revoke', { origin: first });
  assert.equal(revokeResult.revoked, true);
  assert.deepEqual([...(await rawRequest(baseUrl, 'isAuthenticated', first)).body], [0, 0]);
  assert.equal((await firstPage('call("getHeight")')).error.code, 1);
  const finalSnapshot = await operatorOk('snapshot');
  assert.ok(!(finalSnapshot.grants ?? []).includes(first), 'revoked origin absent from operator snapshot grants');

  console.log('OPERATOR_WALLET_CLIENT_OK transport=operator+http exact_origin_grant=ok similar_origin_denied=ok import_review=ok draft_reject=ok draft_approve=ok signing_approve=ok outbox_history=ok revoke=ok');
} catch (error) {
  failure = error;
  console.error('OPERATOR_WALLET_CLIENT_FAILED: ' + (error?.stack ?? error));
  if (operatorStderr) console.error('endpoint stderr tail:\n' + operatorStderr.slice(-2000));
} finally {
  if (browser) {
    const exited = once(browser.chrome, 'exit').catch(() => []);
    await browser.cdp('Browser.close').catch(() => browser.chrome.kill());
    await exited;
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
