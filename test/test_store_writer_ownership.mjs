#!/usr/bin/env node
// Sweep 13 W02/W03, adapted in Sweep 14: enforceable single-writer ownership
// for FileCasStore via kernel-arbitrated BEGIN EXCLUSIVE on <store>.lockdb.
// Every scenario uses disposable synthetic metadata and bounded child
// processes. Contention is arranged with barriers, not sleeps or serialized
// child execution.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FileCasStore, StoreBusyError } from '../index.mjs';

const SELF = fileURLToPath(import.meta.url);
const WAIT_LIMIT_MS = 60000;

const check = (id, condition, detail = '') => {
  const line = `${condition ? 'PASS' : 'FAIL'} ${id}${detail ? ' ' + detail : ''}`;
  console.log(line);
  if (!condition) throw new Error(line);
};

async function waitForFile(file, label) {
  const limit = Date.now() + WAIT_LIMIT_MS;
  while (!fs.existsSync(file)) {
    if (Date.now() > limit) throw new Error(`barrier timeout waiting for ${label || file}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function spawnChild(args) {
  return spawn(process.execPath, [SELF, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
}

async function collect(child) {
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => { stdout += chunk; });
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const [code, signal] = await once(child, 'exit');
  return { code, signal, stdout: stdout.trim(), stderr: stderr.trim() };
}

function holdInsideWrite(store, directory, name, limitMs = WAIT_LIMIT_MS) {
  const original = store._atomicWrite.bind(store);
  store._atomicWrite = (record) => {
    fs.writeFileSync(path.join(directory, `holding.${name}`), '1');
    const limit = Date.now() + limitMs;
    const wait = new Int32Array(new SharedArrayBuffer(4));
    while (!fs.existsSync(path.join(directory, 'release'))) {
      if (Date.now() > limit) throw new Error(`hold timeout ${name}`);
      Atomics.wait(wait, 0, 0, 5);
    }
    return original(record);
  };
}

async function waitGo(directory) {
  await waitForFile(path.join(directory, 'go'), 'go');
}

async function childMain(mode, args) {
  const [file, directory, name] = args;
  if (mode === 'init') {
    await waitGo(directory);
    const store = new FileCasStore(file);
    const doc = store.load();
    console.log(`INIT name=${name} version=${doc.version} counter=${doc.metadata?.counter ?? 'none'}`);
    return;
  }
  if (mode === 'read-contend') {
    const store = new FileCasStore(file);
    const before = store.load();
    fs.writeFileSync(path.join(directory, `read.${name}.json`),
      JSON.stringify({ version: before.version, outbox: before.outbox.length }));
    await waitGo(directory);
    try {
      const version = store.commitCas(before.version, before.stateBytes, [{ kind: name }], { writer: name });
      console.log(`RESULT name=${name} ok=true version=${version}`);
    } catch (error) {
      console.log(`RESULT name=${name} ok=false code=${error?.code ?? error?.name} status=${error?.status ?? ''}`);
    }
    return;
  }
  if (mode === 'hold') {
    const store = new FileCasStore(file);
    holdInsideWrite(store, directory, name);
    try {
      if (args[3] === 'deliver') {
        await store.markDelivered(1);
        console.log(`DONE name=${name} op=deliver`);
      } else {
        const before = store.load();
        const version = store.commitCas(before.version, before.stateBytes, [{ kind: name }], { writer: name });
        console.log(`DONE name=${name} op=commit version=${version}`);
      }
    } catch (error) {
      console.log(`DONE name=${name} failed=${error?.code ?? error?.name}`);
      process.exitCode = 7;
    }
    return;
  }
  if (mode === 'hold-until-killed') {
    const store = new FileCasStore(file);
    holdInsideWrite(store, directory, name);
    const before = store.load();
    store.commitCas(before.version, before.stateBytes, [], { writer: name });
    console.log(`DONE name=${name} unexpected`);
    return;
  }
  if (mode === 'refuse') {
    try {
      const store = new FileCasStore(file);
      const before = store.load();
      store.commitCas(before.version, before.stateBytes, [{ kind: name }], { writer: name });
      console.log(`UNEXPECTED name=${name} mutation succeeded while owner held`);
      process.exitCode = 9;
    } catch (error) {
      if (!(error instanceof StoreBusyError) && error?.code !== 'STORE_BUSY') {
        console.log(`UNEXPECTED name=${name} code=${error?.code ?? error?.name}`);
        process.exitCode = 9;
        return;
      }
      console.log(`REFUSED name=${name} code=${error.code} owner_pid=${error.owner?.pid ?? 'unknown'}`);
    }
    return;
  }
  if (mode === 'retry') {
    const store = new FileCasStore(file);
    const before = store.load();
    try {
      const version = store.commitCas(before.version, before.stateBytes, [{ kind: name }], { writer: name });
      console.log(`RETRY name=${name} ok=true version=${version}`);
    } catch (error) {
      console.log(`RETRY name=${name} ok=false code=${error?.code ?? error?.name}`);
      process.exitCode = 5;
    }
    return;
  }
  throw new Error(`unknown child mode ${mode}`);
}

async function sameVersionRun(directory, order, round) {
  const file = path.join(directory, `same-version-${round}.json`);
  const barrier = path.join(directory, `same-version-${round}.d`);
  fs.mkdirSync(barrier, { recursive: true });
  const seed = new FileCasStore(file, undefined, { counter: 1 });
  check(`w03-${round}-seed-version`, seed.load().version === 0);
  const children = order.map((name) => spawnChild(['read-contend', file, barrier, name]));
  const collected = children.map((child) => collect(child));
  // The barrier is created only after every contender has read version N.
  for (const name of order) await waitForFile(path.join(barrier, `read.${name}.json`), `read ${name}`);
  const reads = order.map((name) => readJson(path.join(barrier, `read.${name}.json`)));
  check(`w03-${round}-both-read-same-version`, reads.every((row) => row.version === 0),
    JSON.stringify(reads));
  fs.writeFileSync(path.join(barrier, 'go'), '1');
  const results = await Promise.all(collected);
  for (const row of results) {
    if (row.code !== 0) throw new Error(`child failed: ${JSON.stringify(row)}`);
  }
  const lines = results.map((row) => row.stdout.split('\n').find((line) => line.startsWith('RESULT')));
  const parsed = lines.map((line) => Object.fromEntries(line.split(' ').slice(1)
    .map((field) => field.split('=')).map(([key, value]) => [key, value])));
  const winners = parsed.filter((row) => row.ok === 'true');
  const losers = parsed.filter((row) => row.ok === 'false');
  check(`w03-${round}-exactly-one-success`, winners.length === 1 && losers.length === 1,
    JSON.stringify(parsed));
  check(`w03-${round}-loser-explicit`,
    ['STORE_BUSY', 'CasConflictError', 'CAS_CONFLICT'].includes(losers[0].code) ||
      losers[0].status === 'conflict', losers[0].code);
  const after = seed.load();
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  check(`w03-${round}-durable-winner`, after.version === 1 && after.metadata?.writer === winners[0].name,
    `version=${after.version} writer=${after.metadata?.writer}`);
  check(`w03-${round}-loser-not-durable`,
    !JSON.stringify(after.metadata).includes(losers[0].name) &&
      after.outbox.every((entry) => entry.kind !== losers[0].name));
  check(`w03-${round}-single-allocation`, after.outbox.length === 1 && raw.nextOutboxId === 2,
    `outbox=${after.outbox.length} next=${raw.nextOutboxId}`);
  return { file, barrier, winner: winners[0].name, loser: losers[0].name };
}

async function parentMain() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-store-writer-'));
  try {
    // W03: initialization race. Both constructors must finish on one valid
    // version-0 document; neither may overwrite the other's initialization.
    {
      const file = path.join(root, 'init-race.json');
      const barrier = path.join(root, 'init-race.d');
      fs.mkdirSync(barrier);
      const children = ['A', 'B'].map((name) => spawnChild(['init', file, barrier, name]));
      const collected = Promise.all(children.map((child) => collect(child)));
      fs.writeFileSync(path.join(barrier, 'go'), '1');
      const results = await collected;
      check('w03-init-race-both-succeed', results.every((row) => row.code === 0),
        JSON.stringify(results.map((row) => row.code)));
      check('w03-init-race-single-valid-document',
        results.every((row) => /version=0/.test(row.stdout)) &&
          new FileCasStore(file).load().version === 0);
      check('w03-init-race-no-owner-residue',
        !fs.existsSync(file + '.lock') &&
          fs.readdirSync(path.dirname(file)).every((name) => !name.includes('.owner.') &&
            !name.endsWith('.lockdb-journal') && !name.endsWith('.lockdb-wal') && !name.endsWith('.lockdb-shm')),
        'permanent .lockdb may remain; no transient lock sidecars');
    }

    // W03: same-version contention in both spawn orders. Both processes read
    // version N first; exactly one commits, the other is explicitly refused.
    await sameVersionRun(root, ['A', 'B'], 'ab');
    await sameVersionRun(root, ['B', 'A'], 'ba');

    // W03: ownership held across a real mutation. The contender is refused
    // while the owner is inside the write, then both non-conflicting changes
    // survive after reload and retry.
    {
      const file = path.join(root, 'held.json');
      const barrier = path.join(root, 'held.d');
      fs.mkdirSync(barrier);
      const seed = new FileCasStore(file, undefined, { counter: 1 });
      const holder = spawnChild(['hold', file, barrier, 'owner']);
      const holderDone = collect(holder);
      await waitForFile(path.join(barrier, 'holding.owner'), 'owner holds');
      check('w03-held-owner-owns-before-write', seed.load().version === 0);
      const contender = await collect(spawnChild(['refuse', file, barrier, 'contender']));
      check('w03-held-contender-refused', contender.code === 0 && /REFUSED .*STORE_BUSY/.test(contender.stdout),
        contender.stdout || contender.stderr);
      check('w03-held-refusal-no-write', seed.load().version === 0);
      fs.writeFileSync(path.join(barrier, 'release'), '1');
      const ownerResult = await holderDone;
      check('w03-held-owner-commits', ownerResult.code === 0 && /DONE .*op=commit version=1/.test(ownerResult.stdout),
        ownerResult.stdout);
      const retry = await collect(spawnChild(['retry', file, barrier, 'contender']));
      check('w03-held-retry-succeeds', retry.code === 0 && /RETRY .*version=2/.test(retry.stdout), retry.stdout);
      const final = seed.load();
      const finalRaw = JSON.parse(fs.readFileSync(file, 'utf8'));
      check('w03-held-both-outbox-changes-preserved',
        final.outbox.map((row) => row.kind).join(',') === 'owner,contender' &&
          new Set(final.outbox.map((row) => row.id)).size === 2);
      check('w03-held-no-duplicate-allocation', finalRaw.nextOutboxId === 3);
      check('w03-held-lock-released',
        !fs.existsSync(file + '.lock') && !fs.existsSync(file + '.lockdb-journal') &&
          fs.statSync(file + '.lockdb').isFile());
    }

    // W03: markDelivered contends with a normal wallet commit; neither the
    // delivered flag nor the new outbox entry may be lost.
    {
      const file = path.join(root, 'delivered.json');
      const barrier = path.join(root, 'delivered.d');
      fs.mkdirSync(barrier);
      const seed = new FileCasStore(file);
      seed.commitCas(0, seed.load().stateBytes, [{ kind: 'pending' }], { counter: 1 });
      const holder = spawnChild(['hold', file, barrier, 'deliver', 'deliver']);
      const holderDone = collect(holder);
      await waitForFile(path.join(barrier, 'holding.deliver'), 'deliver holds');
      const contender = await collect(spawnChild(['refuse', file, barrier, 'deposit']));
      check('w03-deliver-contender-refused', contender.code === 0 && /REFUSED/.test(contender.stdout),
        contender.stdout || contender.stderr);
      fs.writeFileSync(path.join(barrier, 'release'), '1');
      const delivered = await holderDone;
      check('w03-deliver-owner-finishes', delivered.code === 0 && /op=deliver/.test(delivered.stdout),
        delivered.stdout);
      const retry = await collect(spawnChild(['retry', file, barrier, 'deposit']));
      check('w03-deliver-retry-succeeds', retry.code === 0, retry.stdout);
      const final = seed.load();
      check('w03-deliver-flag-durable', final.outbox[0].delivered === true);
      check('w03-deliver-new-entry-preserved',
        final.outbox.length === 2 && final.outbox[1].kind === 'deposit' && final.outbox[1].delivered === false);
      check('w03-deliver-version', final.version === 2, `version=${final.version}`);
    }

    // W03 (adapted for W14): process death. The permanent lockdb remains,
    // but the kernel releases the dead writer's SQLite lock when its
    // connection dies; the next mutation acquires without any file being
    // renamed, replaced or unlinked. Child status, signal, stderr and the
    // last completed barrier are recorded and asserted, never inferred
    // from a timeout or an empty stream.
    {
      const file = path.join(root, 'death.json');
      const barrier = path.join(root, 'death.d');
      fs.mkdirSync(barrier);
      const seed = new FileCasStore(file);
      const child = spawnChild(['hold-until-killed', file, barrier, 'killed']);
      const done = collect(child);
      await waitForFile(path.join(barrier, 'holding.killed'), 'killed holds');
      const lockStatBefore = fs.statSync(file + '.lockdb', { bigint: true });
      check('w03-death-lock-present', fs.existsSync(file + '.lockdb'));
      child.kill('SIGKILL');
      const result = await done;
      const unexpectedStderr = result.stderr.split('\n').filter((line) =>
        line && !line.includes('ExperimentalWarning') && !line.includes('trace-warnings'));
      check('w03-death-child-terminated', result.code !== 0 || result.signal != null,
        `code=${result.code} signal=${result.signal} stderr=${JSON.stringify(result.stderr)} lastBarrier=holding.killed`);
      check('w03-death-child-signal', result.signal === 'SIGKILL',
        `code=${result.code} signal=${result.signal}`);
      check('w03-death-no-unexpected-stderr', unexpectedStderr.length === 0,
        JSON.stringify(unexpectedStderr));
      check('w03-death-last-barrier', fs.existsSync(path.join(barrier, 'holding.killed')));
      check('w03-death-lock-survives-crash', fs.existsSync(file + '.lockdb'));
      const recovered = seed.commitCas(0, seed.load().stateBytes, [], { writer: 'survivor' });
      check('w03-death-ownership-recovered', recovered === 1);
      const lockStatAfter = fs.statSync(file + '.lockdb', { bigint: true });
      check('w03-death-lock-cleared', !fs.existsSync(file + '.lock') &&
        lockStatAfter.dev === lockStatBefore.dev && lockStatAfter.ino === lockStatBefore.ino &&
        !fs.existsSync(file + '.lockdb-journal'),
        'kernel released the lock; the permanent lockdb inode was never removed or replaced');
    }

    // W03 (adapted for W14): an unreadable (corrupt) lockdb is refused
    // fail-closed; its bytes are untouched. Only manual offline recovery
    // (no live writer; operator removes the lockdb) unblocks.
    {
      const file = path.join(root, 'garbage-lock.json');
      const seed = new FileCasStore(file);
      fs.writeFileSync(file + '.lockdb', 'not a database');
      let refused = null;
      try {
        seed.commitCas(0, seed.load().stateBytes);
      } catch (error) {
        refused = error;
      }
      check('w03-unreadable-lock-refused', refused instanceof StoreBusyError, refused?.name);
      check('w03-unreadable-lock-not-stolen',
        seed.load().version === 0 && fs.readFileSync(file + '.lockdb', 'utf8') === 'not a database');
      fs.unlinkSync(file + '.lockdb');
      check('w03-manual-recovery-unblocks', seed.commitCas(0, seed.load().stateBytes) === 1);
    }

    console.log('STORE_WRITER_OK init=single-document contention=explicit-refusal owner=sqlite-exclusive death=kernel-released markDelivered=preserved allocation=unique');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

if (process.argv[2]) {
  await childMain(process.argv[2], process.argv.slice(3));
} else {
  await parentMain();
}
