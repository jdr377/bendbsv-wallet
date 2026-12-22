#!/usr/bin/env node
// Sweep 14: deterministic writer-exclusion schedules for FileCasStore.
//
// The W13 hard-link lock let a stale recoverer rename a live successor's
// lock (conformance/core-wave-13/audit-lock-adoption.mjs). The W14 design
// removes that actor entirely: ownership is a kernel-arbitrated
// BEGIN EXCLUSIVE on the permanent <store>.lockdb, held across the whole
// mutation including the data rename, and no code path renames, replaces
// or unlinks the lockdb. Barriers below are placed at the corresponding
// W14 decision points:
//   - stale observer resumes its acquire attempt while P holds;
//   - successor attempts while P is paused after the last ownership
//     check, immediately before the data rename;
//   - successor attempts while P is paused at release, before rollback;
//   - two recoverers after a SIGKILLed owner, then a recoverer that is
//     itself killed while holding.
// Every child is joined; its exit code, signal, stderr and last completed
// barrier are asserted or recorded, never inferred from a timeout.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { FileCasStore } from '../index.mjs';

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

function waitSyncFor(file) {
  const limit = Date.now() + WAIT_LIMIT_MS;
  const wait = new Int32Array(new SharedArrayBuffer(4));
  while (!fs.existsSync(file)) {
    if (Date.now() > limit) throw new Error(`sync barrier timeout waiting for ${file}`);
    Atomics.wait(wait, 0, 0, 5);
  }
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

const unexpectedStderr = (row) => row.stderr.split('\n').filter((line) =>
  line && !line.includes('ExperimentalWarning') && !line.includes('trace-warnings')).join(' | ');

function lockIno(file) {
  const stat = fs.statSync(file + '.lockdb', { bigint: true });
  return `${stat.dev}:${stat.ino}`;
}

async function childMain(mode, args) {
  const [file, directory, name] = args;
  const store = new FileCasStore(file);

  if (mode === 'hold-write') {
    const original = store._atomicWrite.bind(store);
    let paused = false;
    store._atomicWrite = (record) => {
      if (!paused) {
        paused = true;
        fs.writeFileSync(path.join(directory, `holding.${name}`), '1');
        waitSyncFor(path.join(directory, 'release'));
      }
      return original(record);
    };
    const before = store.load();
    const version = store.commitCas(before.version, before.stateBytes, [{ kind: name }],
      { ...before.metadata, writer: name });
    console.log(`DONE name=${name} op=commit version=${version}`);
    return;
  }

  if (mode === 'hold-rename') {
    const target = path.resolve(file);
    const realRename = fs.renameSync.bind(fs);
    let paused = false;
    fs.renameSync = (from, to, ...rest) => {
      if (!paused && String(to) === target) {
        paused = true;
        fs.writeFileSync(path.join(directory, `at-rename.${name}`), '1');
        waitSyncFor(path.join(directory, 'release-rename'));
      }
      return realRename(from, to, ...rest);
    };
    const before = store.load();
    const version = store.commitCas(before.version, before.stateBytes, [{ kind: name }],
      { ...before.metadata, writer: name });
    console.log(`DONE name=${name} op=commit version=${version}`);
    return;
  }

  if (mode === 'hold-release') {
    const originalRelease = store._release.bind(store);
    let paused = false;
    store._release = () => {
      if (!paused) {
        paused = true;
        fs.writeFileSync(path.join(directory, `at-release.${name}`), '1');
        waitSyncFor(path.join(directory, 'release-now'));
      }
      return originalRelease();
    };
    const before = store.load();
    const version = store.commitCas(before.version, before.stateBytes, [{ kind: name }],
      { ...before.metadata, writer: name });
    console.log(`DONE name=${name} op=commit version=${version}`);
    return;
  }

  if (mode === 'stale') {
    const before = store.load();
    fs.writeFileSync(path.join(directory, `stale-read.${name}.json`),
      JSON.stringify({ version: before.version, writer: before.metadata?.writer ?? null }));
    await waitForFile(path.join(directory, 'go-stale'), 'go-stale');
    try {
      const version = store.commitCas(before.version, before.stateBytes, [{ kind: name }],
        { ...before.metadata, writer: name });
      console.log(`STALE name=${name} ok=true version=${version}`);
    } catch (error) {
      console.log(`STALE name=${name} ok=false code=${error?.code ?? error?.name}`);
    }
    return;
  }

  if (mode === 'read-contend' || mode === 'read-contend-nolock') {
    if (mode === 'read-contend-nolock') {
      // Failing control: exclusion explicitly disabled in this child only.
      store._withWriteLock = (fn) => fn();
      store._assertOwned = () => {};
    }
    const before = store.load();
    fs.writeFileSync(path.join(directory, `read.${name}.json`),
      JSON.stringify({ version: before.version }));
    await waitForFile(path.join(directory, 'go'), 'go');
    try {
      const version = store.commitCas(before.version, before.stateBytes, [{ kind: name }],
        { ...before.metadata, writer: name });
      console.log(`RESULT name=${name} ok=true version=${version}`);
    } catch (error) {
      console.log(`RESULT name=${name} ok=false code=${error?.code ?? error?.name}`);
    }
    return;
  }

  if (mode === 'refuse-commit') {
    const before = store.load();
    try {
      const version = store.commitCas(before.version, before.stateBytes, [{ kind: name }],
        { ...before.metadata, writer: name });
      console.log(`UNEXPECTED name=${name} ok=true version=${version}`);
      process.exitCode = 9;
    } catch (error) {
      console.log(`REFUSED name=${name} code=${error?.code ?? error?.name}`);
    }
    return;
  }

  if (mode === 'refuse-deliver') {
    try {
      store.markDelivered(1);
      console.log(`UNEXPECTED name=${name} deliver ok=true`);
      process.exitCode = 9;
    } catch (error) {
      console.log(`REFUSED name=${name} code=${error?.code ?? error?.name}`);
    }
    return;
  }

  if (mode === 'retry-commit') {
    const before = store.load();
    const version = store.commitCas(before.version, before.stateBytes, [{ kind: name }],
      { ...before.metadata, writer: name });
    console.log(`RETRY name=${name} ok=true version=${version}`);
    return;
  }

  if (mode === 'retry-deliver') {
    store.markDelivered(1);
    console.log(`RETRY name=${name} op=deliver ok=true`);
    return;
  }

  throw new Error(`unknown child mode ${mode}`);
}

async function joined(child, label) {
  const row = await collect(child);
  check(`w14-${label}-joined`, row.signal === null,
    `${label} code=${row.code} signal=${row.signal} stderr=${JSON.stringify(unexpectedStderr(row))} out=${JSON.stringify(row.stdout)}`);
  return row;
}

async function parentMain() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-store-exclusion-'));
  try {
    // S1: adapted stale-recoverer schedule. A stale observer that read v0
    // resumes its acquire attempt while P holds the store mid-write; Q
    // also attempts. Both must be refused explicitly; neither may
    // displace P's ownership. P commits v1; stale fresh-retries to v2.
    {
      const file = path.join(root, 'stale.json');
      const barrier = path.join(root, 'stale.d');
      fs.mkdirSync(barrier);
      const seed = new FileCasStore(file, undefined, { keep: 'seed', counter: 7 });
      const inoBefore = lockIno(file);
      const staleChild = spawnChild(['stale', file, barrier, 'stale']);
      const staleDone = collect(staleChild);
      await waitForFile(path.join(barrier, 'stale-read.stale.json'), 'stale read');
      const pChild = spawnChild(['hold-write', file, barrier, 'P']);
      const pDone = collect(pChild);
      await waitForFile(path.join(barrier, 'holding.P'), 'P holds');
      check('w14-stale-p-holds', seed.load().version === 0);
      fs.writeFileSync(path.join(barrier, 'go-stale'), '1');
      const staleRow = await staleDone;
      check('w14-stale-resumed-refused',
        staleRow.code === 0 && /STALE name=stale ok=false code=STORE_BUSY/.test(staleRow.stdout),
        staleRow.stdout || staleRow.stderr);
      check('w14-stale-no-write-while-held', seed.load().version === 0);
      const qRow = await joined(spawnChild(['refuse-commit', file, barrier, 'Q']), 'stale-q');
      check('w14-stale-q-refused', qRow.code === 0 && /REFUSED name=Q code=STORE_BUSY/.test(qRow.stdout),
        qRow.stdout);
      check('w14-stale-foreign-lock-intact',
        lockIno(file) === inoBefore && !fs.existsSync(file + '.lock'),
        `ino ${lockIno(file)} vs ${inoBefore}`);
      fs.writeFileSync(path.join(barrier, 'release'), '1');
      const pRow = await pDone;
      check('w14-stale-p-commits', pRow.code === 0 && /DONE name=P op=commit version=1/.test(pRow.stdout),
        pRow.stdout);
      const retryRow = await joined(spawnChild(['retry-commit', file, barrier, 'stale']), 'stale-retry');
      check('w14-stale-fresh-retry', retryRow.code === 0 && /RETRY name=stale ok=true version=2/.test(retryRow.stdout),
        retryRow.stdout);
      const final = seed.load();
      check('w14-stale-durable-both',
        final.version === 2 && final.metadata?.writer === 'stale' && final.metadata?.keep === 'seed' &&
          final.metadata?.counter === 7 &&
          final.outbox.map((e) => e.kind).join(',') === 'P,stale' &&
          new Set(final.outbox.map((e) => e.id)).size === 2,
        JSON.stringify({ version: final.version, metadata: final.metadata, kinds: final.outbox.map((e) => e.kind) }));
    }

    // S2: successor attempts after P's last ownership check, paused
    // immediately before the data rename. The held transaction spans the
    // rename, so Q is refused and P's commit lands first.
    {
      const file = path.join(root, 'rename.json');
      const barrier = path.join(root, 'rename.d');
      fs.mkdirSync(barrier);
      const seed = new FileCasStore(file, undefined, { keep: 'seed2' });
      const pChild = spawnChild(['hold-rename', file, barrier, 'P']);
      const pDone = collect(pChild);
      await waitForFile(path.join(barrier, 'at-rename.P'), 'P at rename');
      const qRow = await joined(spawnChild(['refuse-commit', file, barrier, 'Q']), 'rename-q');
      check('w14-rename-contender-refused',
        qRow.code === 0 && /REFUSED name=Q code=STORE_BUSY/.test(qRow.stdout), qRow.stdout);
      check('w14-rename-no-write-yet', seed.load().version === 0);
      fs.writeFileSync(path.join(barrier, 'release-rename'), '1');
      const pRow = await pDone;
      check('w14-rename-owner-commits', pRow.code === 0 && /DONE name=P op=commit version=1/.test(pRow.stdout),
        pRow.stdout);
      const retryRow = await joined(spawnChild(['retry-commit', file, barrier, 'Q']), 'rename-retry');
      const final = seed.load();
      check('w14-rename-retry-preserves-both',
        retryRow.code === 0 && final.version === 2 && final.metadata?.keep === 'seed2' &&
          final.outbox.map((e) => e.kind).join(',') === 'P,Q',
        JSON.stringify({ retry: retryRow.stdout, kinds: final.outbox.map((e) => e.kind) }));
    }

    // S3: successor attempts while P is paused at release, before the
    // rollback/close. W14 release has no unlink step at all: the
    // permanent lockdb inode must be identical before and after.
    {
      const file = path.join(root, 'release.json');
      const barrier = path.join(root, 'release.d');
      fs.mkdirSync(barrier);
      const seed = new FileCasStore(file, undefined, { keep: 'seed3' });
      const inoBefore = lockIno(file);
      const pChild = spawnChild(['hold-release', file, barrier, 'P']);
      const pDone = collect(pChild);
      await waitForFile(path.join(barrier, 'at-release.P'), 'P at release');
      check('w14-release-data-already-committed', seed.load().version === 1);
      const qRow = await joined(spawnChild(['refuse-commit', file, barrier, 'Q']), 'release-q');
      check('w14-release-contender-refused',
        qRow.code === 0 && /REFUSED name=Q code=STORE_BUSY/.test(qRow.stdout), qRow.stdout);
      check('w14-release-lockdb-intact', lockIno(file) === inoBefore);
      fs.writeFileSync(path.join(barrier, 'release-now'), '1');
      const pRow = await pDone;
      check('w14-release-owner-done', pRow.code === 0 && /version=1/.test(pRow.stdout), pRow.stdout);
      check('w14-release-no-unlink-window',
        lockIno(file) === inoBefore && !fs.existsSync(file + '.lock') && !fs.existsSync(file + '.lockdb-journal'));
      const retryRow = await joined(spawnChild(['retry-commit', file, barrier, 'Q']), 'release-retry');
      const final = seed.load();
      check('w14-release-retry-preserves-both',
        retryRow.code === 0 && final.version === 2 && final.metadata?.keep === 'seed3' &&
          final.outbox.map((e) => e.kind).join(',') === 'P,Q');
    }

    // S4: killed owner, then two simultaneous recoverers, then a
    // recoverer that is itself killed while holding. Recovery needs no
    // stale-file handling: each death releases the kernel lock.
    {
      const file = path.join(root, 'death.json');
      const barrier = path.join(root, 'death.d');
      fs.mkdirSync(barrier);
      const seed = new FileCasStore(file, undefined, { keep: 'seed4' });
      const inoBefore = lockIno(file);
      const holder = spawnChild(['hold-write', file, barrier, 'killed']);
      const holderDone = collect(holder);
      await waitForFile(path.join(barrier, 'holding.killed'), 'killed holds');
      holder.kill('SIGKILL');
      const killed = await holderDone;
      check('w14-death-holder-killed',
        killed.signal === 'SIGKILL' && killed.code === null &&
          fs.existsSync(path.join(barrier, 'holding.killed')),
        `code=${killed.code} signal=${killed.signal} stderr=${JSON.stringify(unexpectedStderr(killed))} lastBarrier=holding.killed`);
      check('w14-death-no-write', seed.load().version === 0);
      check('w14-death-lockdb-intact', lockIno(file) === inoBefore);

      const recBarrier = path.join(root, 'death-rec.d');
      fs.mkdirSync(recBarrier);
      const recChildren = ['R1', 'R2'].map((name) => spawnChild(['read-contend', file, recBarrier, name]));
      const recDone = recChildren.map((c) => collect(c));
      for (const name of ['R1', 'R2']) await waitForFile(path.join(recBarrier, `read.${name}.json`), `recoverer ${name} read`);
      fs.writeFileSync(path.join(recBarrier, 'go'), '1');
      const recResults = await Promise.all(recDone);
      const parsed = recResults.map((row) => {
        const line = row.stdout.split('\n').find((l) => l.startsWith('RESULT'));
        return Object.fromEntries((line ?? '').split(' ').slice(1).map((f) => f.split('=')));
      });
      const winners = parsed.filter((r) => r.ok === 'true');
      const losers = parsed.filter((r) => r.ok === 'false');
      check('w14-death-two-recoverers-exactly-one',
        recResults.every((r) => r.signal === null) && winners.length === 1 && losers.length === 1 &&
          ['STORE_BUSY', 'CAS_CONFLICT'].includes(losers[0].code),
        JSON.stringify(parsed));
      check('w14-death-durable-winner',
        seed.load().version === 1 && seed.load().metadata?.writer === winners[0].name);
      const loserRetry = await joined(
        spawnChild(['retry-commit', file, recBarrier, losers[0].name]), 'death-loser-retry');
      check('w14-death-loser-retry-preserves-both',
        loserRetry.code === 0 && seed.load().version === 2 &&
          new Set(seed.load().outbox.map((e) => e.id)).size === 2 && seed.load().metadata?.keep === 'seed4',
        loserRetry.stdout);

      // Recovery itself dies: a post-recovery holder is killed mid-write;
      // the next writer still acquires cleanly and nothing is lost.
      const rec2Barrier = path.join(root, 'death-rec2.d');
      fs.mkdirSync(rec2Barrier);
      const holder2 = spawnChild(['hold-write', file, rec2Barrier, 'rec-killed']);
      const holder2Done = collect(holder2);
      await waitForFile(path.join(rec2Barrier, 'holding.rec-killed'), 'second holder holds');
      holder2.kill('SIGKILL');
      const killed2 = await holder2Done;
      check('w14-death-recoverer-killed',
        killed2.signal === 'SIGKILL' && killed2.code === null &&
          unexpectedStderr(killed2) === '',
        `code=${killed2.code} signal=${killed2.signal} stderr=${JSON.stringify(unexpectedStderr(killed2))} lastBarrier=holding.rec-killed`);
      const survivorRow = await joined(spawnChild(['retry-commit', file, rec2Barrier, 'survivor']), 'death-survivor');
      const final = seed.load();
      check('w14-death-survivor-commits',
        survivorRow.code === 0 && /version=3/.test(survivorRow.stdout) && final.version === 3 &&
          final.outbox.length === 3 && new Set(final.outbox.map((e) => e.id)).size === 3 &&
          lockIno(file) === inoBefore,
        JSON.stringify({ out: survivorRow.stdout, kinds: final.outbox.map((e) => e.kind) }));
    }

    // S5: allocation (holder commit) races delivery (markDelivered) and a
    // credit commit. Both contenders are refused while the allocation
    // holds; fresh retries preserve every entry and the delivered flag.
    {
      const file = path.join(root, 'race3.json');
      const barrier = path.join(root, 'race3.d');
      fs.mkdirSync(barrier);
      const seed = new FileCasStore(file, undefined, { keep: 'seed5' });
      seed.commitCas(0, seed.load().stateBytes, [{ kind: 'pending' }], { keep: 'seed5' });
      const holder = spawnChild(['hold-write', file, barrier, 'alloc']);
      const holderDone = collect(holder);
      await waitForFile(path.join(barrier, 'holding.alloc'), 'alloc holds');
      const creditRow = await joined(spawnChild(['refuse-commit', file, barrier, 'credit']), 'race3-credit');
      check('w14-race3-credit-refused',
        creditRow.code === 0 && /REFUSED name=credit code=STORE_BUSY/.test(creditRow.stdout), creditRow.stdout);
      const deliverRow = await joined(spawnChild(['refuse-deliver', file, barrier, 'deliver']), 'race3-deliver');
      check('w14-race3-delivery-refused',
        deliverRow.code === 0 && /REFUSED name=deliver code=STORE_BUSY/.test(deliverRow.stdout), deliverRow.stdout);
      check('w14-race3-no-write-while-held', seed.load().version === 1 && seed.load().outbox[0].delivered === false);
      fs.writeFileSync(path.join(barrier, 'release'), '1');
      const allocRow = await holderDone;
      check('w14-race3-alloc-commits', allocRow.code === 0 && /op=commit version=2/.test(allocRow.stdout),
        allocRow.stdout);
      const creditRetry = await joined(spawnChild(['retry-commit', file, barrier, 'credit']), 'race3-credit-retry');
      check('w14-race3-credit-retry', creditRetry.code === 0 && /version=3/.test(creditRetry.stdout),
        creditRetry.stdout);
      const deliverRetry = await joined(spawnChild(['retry-deliver', file, barrier, 'deliver']), 'race3-deliver-retry');
      const final = seed.load();
      const finalRaw = JSON.parse(fs.readFileSync(file, 'utf8'));
      check('w14-race3-all-preserved',
        deliverRetry.code === 0 && final.version === 3 && final.metadata?.keep === 'seed5' &&
          final.outbox.map((e) => e.kind).join(',') === 'pending,alloc,credit' &&
          final.outbox[0].delivered === true && final.outbox[1].delivered === false &&
          final.outbox[2].delivered === false &&
          new Set(final.outbox.map((e) => e.id)).size === 3 && finalRaw.nextOutboxId === 4,
        JSON.stringify(final.outbox));
    }

    // S6: failing control with exclusion disabled (child-local bypass of
    // _withWriteLock/_assertOwned only). Both writers read v0 and both
    // acknowledge v1; exactly one update survives. This reproduces the
    // historical failure shape and proves the barriers above are
    // sensitive to the lock, not to scheduling luck.
    {
      const file = path.join(root, 'control.json');
      const barrier = path.join(root, 'control.d');
      fs.mkdirSync(barrier);
      const seed = new FileCasStore(file, undefined, { keep: 'seed6' });
      const children = ['A', 'B'].map((name) =>
        spawnChild(['read-contend-nolock', file, barrier, name]));
      const done = children.map((c) => collect(c));
      for (const name of ['A', 'B']) await waitForFile(path.join(barrier, `read.${name}.json`), `control ${name} read`);
      fs.writeFileSync(path.join(barrier, 'go'), '1');
      const results = await Promise.all(done);
      const acks = results.map((row) => row.stdout).join('\n');
      const final = seed.load();
      check('w14-control-disabled-double-ack',
        results.every((r) => r.code === 0 && r.signal === null) &&
          (acks.match(/ok=true version=1/g) ?? []).length === 2,
        acks);
      check('w14-control-disabled-one-lost',
        final.version === 1 && final.outbox.length === 1,
        `durable version=${final.version} kinds=${final.outbox.map((e) => e.kind).join(',')}`);
      console.log(`CONTROL disabled-exclusion both-acknowledged=1 durable-writer=${final.metadata?.writer} lost-update-reproduced`);
    }

    console.log('STORE_WRITER_EXCLUSION_OK stale=refused rename=held-across release=no-unlink death=kernel-released-twice race3=preserved control=double-ack-reproduced');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

if (process.argv[2]) {
  await childMain(process.argv[2], process.argv.slice(3));
} else {
  await parentMain();
}
