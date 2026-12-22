#!/usr/bin/env node
// Sweep 15 R01: single-save receive publication (patch 0006).
//
// The funded late-deposit path publishes the internalize credit AND the
// BRC-155 receipt adoption in ONE durable write. Cases (stable IDs):
//   w15-a-trace                       before -> single version -> active
//   w15-a-gated-reader                reader at the barrier sees committed state
//   w15-a-exit-before-publication      crash at the barrier publishes nothing
//   w15-a-redelivery-original-hint     retry with the original hint credits once
//   w15-a-rejected-final-save         injected CAS conflict leaves state unchanged
//   w15-a-second-address-failure      per-address isolation
//   w15-a-concurrent-allocation       allocator wins; no lost update
//   w15-a-restart-no-hint             durable pre-0006 credit recovers w/o hint
//   w15-a-duplicate-delivery          one credit, no extra version
//   w15-a-premature-publication-mutant forced credit-only copy must be detected
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import {
  WalletRuntime, WalletReconciler, FileCasStore, MemoryHeaderStore,
  createLocalKeyProvider,
} from '../index.mjs';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const CHILD = path.join(ROOT, 'test', 'receive_single_save_child.mjs');
const IDENTITY_PRIV = Uint8Array.from(Buffer.from('00'.repeat(31) + '65', 'hex'));
const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0));
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
};
const u32le = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, true); return b; };
const u64le = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b; };
function encodeVarInt(n) {
  const v = BigInt(n);
  if (v < 0xfdn) return new Uint8Array([Number(v)]);
  if (v <= 0xffffn) { const b = new Uint8Array(3); b[0] = 0xfd; new DataView(b.buffer).setUint16(1, Number(v), true); return b; }
  const b = new Uint8Array(5); b[0] = 0xfe; new DataView(b.buffer).setUint32(1, Number(v), true); return b;
}
function compactTargetBigInt(bits) {
  const exp = bits >>> 24;
  const mantissa = BigInt(bits & 0x7fffff);
  return exp <= 3 ? mantissa >> BigInt(8 * (3 - exp)) : mantissa << BigInt(8 * (exp - 3));
}
function leBytesToBigInt(bytes) {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; --i) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}
function buildFundingTx(tagByte, outputs) {
  const scriptSig = new Uint8Array([0x02, 0x55, tagByte & 0xff]);
  const outChunks = outputs.map((o) => concat(u64le(o.satoshis), encodeVarInt(o.lockingScript.length), o.lockingScript));
  const rawTx = concat(
    u32le(2), new Uint8Array([0x01]), new Uint8Array(32), u32le(0xffffffff),
    encodeVarInt(scriptSig.length), scriptSig, u32le(0xffffffff),
    encodeVarInt(outputs.length), ...outChunks, u32le(0),
  );
  const h = consumer.hash256(rawTx);
  assert.equal(h.status, 'ok');
  return { txid: h.digest, txidHex: toHex(h.digest), rawTx };
}
function createFundingChain() {
  const anchorHeader = fromHex(
    '010000000000000000000000000000000000000000000000000000000000000000000000' +
    '26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000',
  );
  const anchorId = consumer.hash256(anchorHeader).digest;
  const checkpoint = {
    height: 1000n, header: anchorHeader, headerId: anchorId,
    cumulativeWork: fromHex('00000000000000000000000000000000000000000000000000000000000003e8'),
  };
  const headers = [{ height: 1000n, header: anchorHeader, headerId: anchorId }];
  let tipHeight = 1000n;
  let tipId = anchorId;
  let timestamp = 0x6553f200;
  function mineTx(rawTx, siblingByte = 0x99) {
    const txid = consumer.hash256(rawTx).digest;
    const sibling = new Uint8Array(32).fill(siblingByte);
    const root = consumer.hash256(concat(txid, sibling)).digest;
    const bits = 0x207fffff;
    const target = compactTargetBigInt(bits);
    const height = tipHeight + 1n;
    timestamp += 600;
    const hdr = new Uint8Array(80);
    const dv = new DataView(hdr.buffer);
    dv.setUint32(0, 1, true);
    hdr.set(tipId, 4);
    hdr.set(root, 36);
    dv.setUint32(68, timestamp, true);
    dv.setUint32(72, bits, true);
    let headerId = null;
    for (let nonce = 0; nonce < 100000; ++nonce) {
      dv.setUint32(76, nonce, true);
      const hh = consumer.hash256(hdr);
      if (hh.status === 'ok' && leBytesToBigInt(hh.digest) <= target) { headerId = hh.digest; break; }
    }
    assert.ok(headerId, 'failed to mine regtest block');
    const bumpBytes = concat(encodeVarInt(height), new Uint8Array([0x01, 0x02, 0x00, 0x02]), txid,
      new Uint8Array([0x01, 0x00]), sibling);
    tipHeight = height; tipId = headerId;
    headers.push({ height, header: hdr, headerId });
    return { txid, txidHex: toHex(txid), height, bumpBytes };
  }
  function headerSync() {
    return {
      getTip() {
        const tip = headers.at(-1);
        return { height: tip.height, headerIdHex: toHex(tip.headerId), header: tip.header };
      },
      getHeaders(fromHeight, count) {
        return headers.filter((row) => row.height >= BigInt(fromHeight)).slice(0, count).map((row) => row.header.slice());
      },
    };
  }
  return { checkpoint, headers, mineTx, headerSync };
}

const chainStub = () => ({
  requiresFundingEvidence: true,
  async getSpvOptions() { throw new Error('this lane verifies through its own header store'); },
  async getInputBeef() { return null; },
  rememberAtomicBeef() {},
});
const makeRuntime = (store) => new WalletRuntime({
  approval: { authorize: async () => 'authorized' },
  store,
  keys: createLocalKeyProvider({ identityPriv: IDENTITY_PRIV }),
  chain: chainStub(),
});

const tmpDirs = [];
function tmp(prefix) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(d);
  return d;
}

async function arrange({ addresses = 1, expectResurrect = true } = {}) {
  const directory = tmp('bendbsv-single-save-');
  const storePath = path.join(directory, 'wallet.cas.json');
  const sim = createFundingChain();
  const headers = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  const runtime = makeRuntime(new FileCasStore(storePath));
  const entries = [];
  for (let i = 0; i < addresses; ++i) entries.push(await runtime.createReceiveAddress({ expiresAt: 1 }));
  const peerEmpty = { chainIndexer: { async getUtxosByScriptHash() { return []; } }, proofSource: {} };
  const rec = new WalletReconciler({ runtime, headerStore: headers, peer: peerEmpty });
  try {
    const report = await rec.prune();
    assert.deepEqual(report.pruned.sort((a, b) => a - b), entries.map((e) => e.index), 'pre-arrangement prune');
  } finally {
    await rec.close();
  }
  const deposit = buildFundingTx(0xa0 + addresses, [{ satoshis: 800n, lockingScript: entries[0].lockingScript }]);
  const mined = sim.mineTx(deposit.rawTx);
  await headers.syncFrom(sim.headerSync());
  const fixturePath = path.join(directory, 'fixture.json');
  const barrierPath = path.join(directory, 'barrier');
  const releasePath = path.join(directory, 'release');
  const fixture = {
    storePath, identityPrivHex: toHex(IDENTITY_PRIV), entryIndex: entries[0].index,
    address: entries[0].address, secondAddress: entries[1]?.address ?? null,
    expectResurrect, barrierPath, releasePath,
    checkpoint: {
      height: String(sim.checkpoint.height), headerHex: toHex(sim.checkpoint.header),
      headerIdHex: toHex(sim.checkpoint.headerId), cumulativeWorkHex: toHex(sim.checkpoint.cumulativeWork),
    },
    headers: sim.headers.filter((row) => row.height > sim.checkpoint.height).map((row) => ({
      height: String(row.height), headerHex: toHex(row.header), headerIdHex: toHex(row.headerId),
    })),
    utxo: { txidHex: mined.txidHex, vout: 0 },
    bumpHex: toHex(mined.bumpBytes), rawTxHex: toHex(deposit.rawTx),
  };
  fs.writeFileSync(fixturePath, JSON.stringify(fixture));
  return { directory, storePath, fixturePath, barrierPath, releasePath, entries, mined };
}

function observe(storePath) {
  const snap = new FileCasStore(storePath).load();
  const registry = snap.metadata?.registry;
  const outputs = wallet.decodeWalletState(snap.stateBytes).outputs;
  return {
    version: snap.version,
    balance: String(outputs.reduce((s, o) => s + o.satoshis, 0n)),
    outputs: outputs.length,
    statuses: Object.fromEntries(registry.receiveEntries.map((e) => [e.index, e.status])),
    seen: Object.fromEntries(registry.receiveEntries.map((e) => [e.index, e.seen.slice()])),
    counter: registry.nextReceiveIndex,
    entries: registry.receiveEntries.length,
    labels: registry.receiveEntries.map((e) => e.label ?? null),
  };
}

function runChild(fixturePath, mode, { env = {}, expectStatus = 0 } = {}) {
  const child = spawnSync(process.execPath, [CHILD, fixturePath, mode], {
    cwd: ROOT, encoding: 'utf8', env: { ...process.env, ...env },
  });
  assert.equal(child.status, expectStatus,
    `${mode} child exit ${child.status}, want ${expectStatus}\n${child.stdout}${child.stderr}`);
  return child.stdout;
}

function startChild(fixturePath, mode, env = {}) {
  const child = spawn(process.execPath, [CHILD, fixturePath, mode], {
    cwd: ROOT, env: { ...process.env, ...env },
  });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (d) => { stdout += d; });
  child.stderr.on('data', (d) => { stderr += d; });
  const done = new Promise((resolve) => child.on('exit', (code) => resolve(code)));
  return { child, done, out: () => stdout + stderr };
}

async function waitBarrier(barrierPath, job) {
  const deadline = Date.now() + 60000;
  while (!fs.existsSync(barrierPath)) {
    if (Date.now() > deadline) throw new Error(`barrier timeout\n${job.out()}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

function assertTrace(before, after, txidHex) {
  assert.equal(after.version, before.version + 1, 'exactly one durable write');
  assert.equal(after.balance, '800');
  assert.equal(after.outputs, 1);
  assert.deepEqual(after.statuses, { 0: 'active' });
  assert.deepEqual(after.seen[0], [txidHex + '.0']);
  assert.equal(after.counter, before.counter, 'receipt decision never moves the counter');
}

const failures = [];
function check(caseId, fn) {
  try {
    fn();
    console.log(`PASS ${caseId}`);
  } catch (error) {
    failures.push(caseId);
    console.log(`FAIL ${caseId} ${error.message}`);
  }
}

try {
  // --- trace, gated reader, duplicate ------------------------------------
  {
    const env = await arrange();
    const before = observe(env.storePath);
    assert.deepEqual(before.statuses, { 0: 'pruned' });
    const job = startChild(env.fixturePath, 'gate');
    await waitBarrier(env.barrierPath, job);
    const gated = observe(env.storePath);
    check('w15-a-gated-reader', () => assert.deepEqual(gated, before));
    fs.writeFileSync(env.releasePath, 'go');
    assert.equal(await job.done, 0, job.out());
    const after = observe(env.storePath);
    check('w15-a-trace', () => {
      assertTrace(before, after, env.mined.txidHex);
      console.log(`TRACE w15-a versions=[${before.version},${after.version}] status=[pruned,active]`);
    });
    runChild(env.fixturePath, 'duplicate');
    const afterDup = observe(env.storePath);
    check('w15-a-duplicate-delivery', () => {
      assert.equal(afterDup.version, after.version, 'no extra version');
      assert.equal(afterDup.balance, '800', 'single credit');
      assert.equal(afterDup.outputs, 1);
    });
  }

  // --- premature-publication mutant -------------------------------------
  {
    const env = await arrange();
    const before = observe(env.storePath);
    runChild(env.fixturePath, 'premature', { env: { W15_DISABLE_ADOPT: '1' } });
    const after = observe(env.storePath);
    check('w15-a-premature-publication-mutant', () => {
      // The forced credit-only copy publishes v+1 with the credit but without
      // the adoption; the w15-a-trace assertion must reject exactly that.
      assert.equal(after.version, before.version + 1);
      assert.equal(after.balance, '800');
      assert.throws(() => assertTrace(before, after, env.mined.txidHex),
        /exactly one durable write|active/,
        'mutant state must be rejected by the w15-a-trace assertion');
    });
  }

  // --- exit before publication + redelivery with the original hint ------
  {
    const env = await arrange();
    const before = observe(env.storePath);
    const out = runChild(env.fixturePath, 'crash', { expectStatus: 77 });
    assert.match(out, /SINGLE_BARRIER before-first-durable-write/);
    const atCrash = observe(env.storePath);
    check('w15-a-exit-before-publication', () => assert.deepEqual(atCrash, before));
    runChild(env.fixturePath, 'deep');
    const after = observe(env.storePath);
    check('w15-a-redelivery-original-hint', () => {
      assert.equal(after.version, before.version + 1);
      assert.equal(after.balance, '800', 'exactly one credit');
      assert.deepEqual(after.statuses, { 0: 'active' });
    });
  }

  // --- rejected final save ----------------------------------------------
  {
    const env = await arrange();
    const before = observe(env.storePath);
    runChild(env.fixturePath, 'reject-cas');
    const rejected = observe(env.storePath);
    check('w15-a-rejected-final-save', () => assert.deepEqual(rejected, before));
    runChild(env.fixturePath, 'deep');
    const after = observe(env.storePath);
    check('w15-a-rejected-final-save-retry', () => {
      assert.equal(after.version, before.version + 1);
      assert.equal(after.balance, '800');
      assert.deepEqual(after.statuses, { 0: 'active' });
    });
  }

  // --- second-address failure -------------------------------------------
  {
    const env = await arrange({ addresses: 2 });
    runChild(env.fixturePath, 'second-fail');
    const after = observe(env.storePath);
    check('w15-a-second-address-failure', () => {
      assert.equal(after.statuses[0], 'active', 'first address resurrected');
      assert.equal(after.statuses[1], 'pruned', 'failed second address untouched');
      assert.equal(after.balance, '800');
    });
  }

  // --- concurrent allocation ---------------------------------------------
  {
    const env = await arrange({ expectResurrect: false });
    const before = observe(env.storePath);
    const job = startChild(env.fixturePath, 'gate');
    await waitBarrier(env.barrierPath, job);
    const allocOut = runChild(env.fixturePath, 'alloc');
    assert.match(allocOut, /ALLOC_OK index=1/);
    fs.writeFileSync(env.releasePath, 'go');
    assert.equal(await job.done, 0, job.out());
    const raced = observe(env.storePath);
    check('w15-a-concurrent-allocation', () => {
      assert.equal(raced.version, before.version + 1, 'allocator won; failed CAS wrote nothing');
      assert.equal(raced.counter, 2, 'allocation counter preserved');
      assert.equal(raced.entries, 2);
      assert.deepEqual(raced.statuses, { 0: 'pruned', 1: 'active' });
      assert.equal(raced.balance, '0', 'the failed CAS published no credit');
      assert.equal(raced.labels[1], 'raced-alloc');
    });
    runChild(env.fixturePath, 'deep');
    const after = observe(env.storePath);
    check('w15-a-concurrent-allocation-retry', () => {
      assert.equal(after.version, before.version + 2);
      assert.equal(after.balance, '800');
      assert.deepEqual(after.statuses, { 0: 'active', 1: 'active' });
      assert.equal(after.counter, 2);
    });
  }

  // --- restart without a new hint (mixed generation) ---------------------
  {
    const env = await arrange();
    runChild(env.fixturePath, 'credit-only');
    const intermediate = observe(env.storePath);
    // Same durable shape as the historical W12 barrier (credit+seen durable,
    // receipt status not adopted), written by the unchanged commit path.
    assert.equal(intermediate.balance, '800');
    assert.deepEqual(intermediate.statuses, { 0: 'pruned' });
    assert.deepEqual(intermediate.seen[0], [env.mined.txidHex + '.0']);
    runChild(env.fixturePath, 'deep-no-hint');
    const after = observe(env.storePath);
    check('w15-a-restart-no-hint', () => {
      assert.equal(after.version, intermediate.version + 1);
      assert.equal(after.balance, '800', 'no double credit');
      assert.deepEqual(after.statuses, { 0: 'active' });
    });
  }
} finally {
  for (const d of tmpDirs) fs.rmSync(d, { recursive: true, force: true });
}

if (failures.length) {
  console.log(`SINGLE_SAVE_FAIL ${failures.join(',')}`);
  process.exit(1);
}
console.log('SINGLE_SAVE_OK cases=10');
