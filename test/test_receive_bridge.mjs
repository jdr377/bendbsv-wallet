#!/usr/bin/env node
// Sweep 11 I04/I05: the ordinary wallet prune/deep-scan actions reach the
// generated @bendbsv/core/wallet receive operations (ops 63/64), adopt only
// persisted Bend decisions, survive a process restart, and fail when the Bend
// decision is altered, bypassed or disabled.
//
// Modes:
//   (none) / real  run every scenario, then the disposable controls and a
//                  final unmodified rerun
//   real-only      run every scenario without spawning controls
//   mutant         same prune path, one returned active bit flipped
//   bypass         same path, bridge returns its input state unchanged
//   disabled       same path, bridge throws instead of deciding
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as wallet from '@bendbsv/core/wallet';
import {
  WalletRuntime, WalletReconciler, MemoryCasStore, FileCasStore, createLocalKeyProvider,
} from '../index.mjs';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const IDENTITY_PRIV = Uint8Array.from(Buffer.from('00'.repeat(31) + '65', 'hex'));
const argMode = process.argv.indexOf('--mode');
const MODE = argMode >= 0 ? process.argv[argMode + 1] : 'real';
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const toHex = (bytes) => Buffer.from(bytes).toString('hex');
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

const headerStub = { onReorg: () => () => {} };

function chainStub() {
  return {
    requiresFundingEvidence: true,
    async getSpvOptions() { throw new Error('this lane has no deposit to verify'); },
    async getInputBeef() { return null; },
    rememberAtomicBeef() {},
  };
}

function makeRuntime(store) {
  return new WalletRuntime({
    approval: { authorize: async () => 'authorized' },
    store,
    keys: createLocalKeyProvider({ identityPriv: IDENTITY_PRIV }),
    chain: chainStub(),
  });
}

function scanPeer(scan) {
  return {
    chainIndexer: {
      async getUtxosByScriptHash(address) { return scan(address); },
    },
    proofSource: {},
  };
}

// Test-only seam around the real generated exports. Records op, count,
// non-secret input hashes and the result hash. The mutant flips exactly one
// active byte of a valid RCV1 reply at its fixed wire offset (magic 4 +
// next 8 + count 2 + index 8 = 22); bypass returns the input unchanged;
// disabled throws before deciding.
function instrument(mode) {
  const calls = [];
  const record = (op, request, result) => {
    calls.push({
      op,
      staleFlags: request.staleFlags ? toHex(request.staleFlags) : null,
      fundedFlags: request.fundedFlags ? toHex(request.fundedFlags) : null,
      index: request.index === undefined ? null : request.index.toString(),
      funded: request.funded ?? null,
      ingestion: request.ingestion,
      input: sha256(request.state),
      output: result.status === 'ok' ? sha256(result.state) : null,
      status: result.status,
    });
  };
  const flipOneActiveByte = (state) => {
    const count = new DataView(state.buffer, state.byteOffset, state.byteLength).getUint16(12, true);
    if (!count) return state;
    const altered = state.slice();
    altered[22] = altered[22] === 1 ? 0 : 1;
    return altered;
  };
  const wrap = (op, real) => (request) => {
    if (mode === 'disabled') {
      record(op, request, { status: 'disabled' });
      throw new Error('receive bridge disabled by the test seam');
    }
    const result = real(request);
    record(op, request, result);
    if (result.status !== 'ok') return result;
    if (mode === 'mutant') return { status: 'ok', state: flipOneActiveByte(result.state) };
    if (mode === 'bypass') return { status: 'ok', state: request.state };
    return result;
  };
  return {
    calls,
    bridge: {
      receivePrune: wrap('receivePrune', wallet.receivePrune),
      receiveDeepResurrect: wrap('receiveDeepResurrect', wallet.receiveDeepResurrect),
    },
  };
}

function check(id, condition, detail = '') {
  const line = `${condition ? 'PASS' : 'FAIL'} ${id}${detail ? ' ' + detail : ''}`;
  console.log(line);
  if (!condition) throw new Error(line);
}

async function pruneAndDeepScenario(mode) {
  const { bridge, calls } = instrument(mode);
  const runtime = makeRuntime(new MemoryCasStore());
  const scanned = [];
  const peer = scanPeer((address) => { scanned.push(address); return []; });
  const rec = new WalletReconciler({ runtime, headerStore: headerStub, peer, receiveBridge: bridge });
  try {
    const stale0 = await runtime.createReceiveAddress({ expiresAt: 1 });
    const stale1 = await runtime.createReceiveAddress({ expiresAt: 1 });
    const fresh = await runtime.createReceiveAddress();

    let report = null;
    try {
      report = await rec.prune();
    } catch {
      report = null;
    }
    check('i04-prune-retires-stale', report !== null && same(report.pruned, [0, 1]),
      `pruned=${report ? JSON.stringify(report.pruned) : 'threw'}`);
    check('i04-prune-skips-fresh', !scanned.includes(fresh.address));
    const pruneCalls = calls.filter((call) => call.op === 'receivePrune');
    check('i04-prune-bend-called', pruneCalls.length === 1, `count=${pruneCalls.length}`);
    check('i04-prune-bend-flags', pruneCalls[0].staleFlags === '010100' && pruneCalls[0].fundedFlags === '000000',
      `stale=${pruneCalls[0].staleFlags} funded=${pruneCalls[0].fundedFlags}`);
    check('i04-prune-bend-ingestion', pruneCalls[0].ingestion === 2);
    check('i04-prune-bend-hashes', /^[0-9a-f]{64}$/.test(pruneCalls[0].input) &&
      /^[0-9a-f]{64}$/.test(pruneCalls[0].output) && pruneCalls[0].input !== pruneCalls[0].output);
    check('i04-prune-status-persisted',
      same((await runtime.listReceiveAddresses()).map(({ status }) => status), ['pruned', 'pruned', 'active']));

    const deep = await rec.deepScan({ intervalMs: 0 });
    check('i04-deep-unfunded-stays-pruned', same(deep.reactivated, []), `reactivated=${JSON.stringify(deep.reactivated)}`);
    const deepCalls = calls.filter((call) => call.op === 'receiveDeepResurrect');
    check('i04-deep-bend-called', deepCalls.length === 2, `count=${deepCalls.length}`);
    check('i04-deep-bend-not-funded', deepCalls.every((call) => call.funded === false && call.ingestion === 2));
    check('i04-deep-status-stays-pruned',
      same((await runtime.listReceiveAddresses()).map(({ status }) => status), ['pruned', 'pruned', 'active']));
    if (mode === 'real') {
      for (const call of calls) console.log(`BEND_CALL ${JSON.stringify(call)}`);
    }
    return { stale0: stale0.index, stale1: stale1.index };
  } finally {
    await rec.close();
  }
}

async function failedSaveScenario() {
  const runtime = makeRuntime(new MemoryCasStore());
  const rec = new WalletReconciler({ runtime, headerStore: headerStub, peer: scanPeer(() => []) });
  try {
    await runtime.createReceiveAddress({ expiresAt: 2 });
    await runtime.createReceiveAddress({ expiresAt: 2 });
    const store = runtime.store;
    const commit = store.commitCas.bind(store);
    let failOnce = true;
    store.commitCas = (...args) => {
      if (failOnce && args[3]?.registry) {
        failOnce = false;
        throw new Error('injected receipt save failure');
      }
      return commit(...args);
    };
    await assert.rejects(() => rec.prune(), /injected receipt save failure/);
    check('i04-save-failure-not-adopted',
      same((await runtime.listReceiveAddresses()).map(({ status }) => status), ['active', 'active']));
    const retried = await rec.prune();
    check('i04-save-failure-retry', same(retried.pruned, [0, 1]), `pruned=${JSON.stringify(retried.pruned)}`);
    check('i04-save-failure-final',
      same((await runtime.listReceiveAddresses()).map(({ status }) => status), ['pruned', 'pruned']));
  } finally {
    await rec.close();
  }
}

async function competingVersionScenario() {
  const { bridge, calls } = instrument('real');
  const runtime = makeRuntime(new MemoryCasStore());
  const rec = new WalletReconciler({ runtime, headerStore: headerStub, peer: scanPeer(() => []), receiveBridge: bridge });
  try {
    await runtime.createReceiveAddress({ expiresAt: 2 });
    await runtime.createReceiveAddress({ expiresAt: 2 });
    const store = runtime.store;
    const commit = store.commitCas.bind(store);
    let compete = true;
    store.commitCas = (expected, stateBytes, outbox, metadata) => {
      if (compete && metadata?.registry) {
        compete = false;
        const snap = store.load();
        commit(snap.version, snap.stateBytes, [], { ...snap.metadata, competingWriter: 'sweep11' });
      }
      return commit(expected, stateBytes, outbox, metadata);
    };
    const report = await rec.prune();
    check('i04-competing-version-retried', same(report.pruned, [0, 1]), `pruned=${JSON.stringify(report.pruned)}`);
    check('i04-competing-version-kept-writer', store.load().metadata.competingWriter === 'sweep11');
    check('i04-competing-version-two-decisions',
      calls.filter((call) => call.op === 'receivePrune').length === 2);
    const pruneCalls = calls.filter((call) => call.op === 'receivePrune');
    check('i04-competing-version-same-decision',
      pruneCalls.length === 2 && pruneCalls[0].input === pruneCalls[1].input &&
      pruneCalls[0].output === pruneCalls[1].output);
  } finally {
    await rec.close();
  }
}

async function restartScenario() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-receive-restart-'));
  try {
    const storePath = path.join(directory, 'wallet.cas.json');
    const runtime = makeRuntime(new FileCasStore(storePath));
    const rec = new WalletReconciler({ runtime, headerStore: headerStub, peer: scanPeer(() => []) });
    try {
      await runtime.createReceiveAddress({ expiresAt: 4 });
      await runtime.createReceiveAddress({ expiresAt: 4 });
      assert.deepEqual((await rec.prune()).pruned, [0, 1]);
    } finally {
      await rec.close();
    }
    const child = spawnSync(process.execPath, [
      'test/receive_restart_child.mjs', storePath, toHex(IDENTITY_PRIV),
    ], { cwd: ROOT, encoding: 'utf8' });
    check('i04-restart-fresh-process', child.status === 0 && child.stdout.includes('RESTART_CHILD_OK'),
      (child.stdout + child.stderr).trim().split('\n').at(-1) ?? '');
    check('i04-restart-reads-persisted-decision', child.stdout.includes('pruned=2'));
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

async function runScenarios() {
  await pruneAndDeepScenario('real');
  await failedSaveScenario();
  await competingVersionScenario();
  await restartScenario();
}

function runControl(mode, expected) {
  const child = spawnSync(process.execPath, [fileURLToPath(import.meta.url), '--mode', mode], {
    cwd: ROOT, encoding: 'utf8',
  });
  const fails = child.stdout.split('\n').filter((line) => line.startsWith('FAIL '))
    .map((line) => line.split(/\s+/)[1]);
  assert.equal(child.status, 1, `${mode} control must exit 1, got ${child.status}`);
  assert.deepEqual(fails, [expected], `${mode} control must fail exactly ${expected}, got ${JSON.stringify(fails)}`);
  console.log(`CONTROL ${mode} exit=1 FAIL ${expected}`);
}

if (MODE === 'mutant' || MODE === 'bypass' || MODE === 'disabled') {
  await pruneAndDeepScenario(MODE);
} else if (MODE === 'real-only') {
  await runScenarios();
  console.log('RECEIVE_BRIDGE_OK real-only');
} else {
  await runScenarios();
  runControl('mutant', 'i04-prune-retires-stale');
  runControl('bypass', 'i04-prune-retires-stale');
  runControl('disabled', 'i04-prune-retires-stale');
  const rerun = spawnSync(process.execPath, [fileURLToPath(import.meta.url), '--mode', 'real-only'], {
    cwd: ROOT, encoding: 'utf8',
  });
  assert.equal(rerun.status, 0, `unmodified rerun failed: ${rerun.stdout}${rerun.stderr}`);
  assert.ok(rerun.stdout.trimEnd().split('\n').at(-1) === 'RECEIVE_BRIDGE_OK real-only');
  console.log('RECEIVE_BRIDGE_OK controls=mutant,bypass,disabled rerun=real-only');
}
