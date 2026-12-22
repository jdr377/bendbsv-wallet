#!/usr/bin/env node
// Sweep 12 R02: the exact crash window between a durable internalize credit
// and receipt adoption.
//
// A disposable child internalizes a synthetic SPV-valid late deposit into a
// pruned BRC-155 entry and is stopped at a deterministic barrier immediately
// before the receipt save. The parent reopens the same FileCasStore and
// compares outputs, balance, seen set, status, counter and version. A second
// child then retries with NO network hint (durable credit alone must recover)
// and a third re-delivers the same hint (the credit stays single).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import {
  WalletRuntime, WalletReconciler, FileCasStore, MemoryHeaderStore,
  createLocalKeyProvider, buildMinedAtomicBeef,
} from '../index.mjs';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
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

// Minimal synthetic regtest chain: real Bend-verified PoW headers and BRC-74
// BUMPs for the mined funding transaction.
function createFundingChain() {
  const anchorHeader = fromHex(
    '010000000000000000000000000000000000000000000000000000000000000000000000' +
    '26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000',
  );
  const anchorId = consumer.hash256(anchorHeader).digest;
  const checkpoint = {
    height: 1000n,
    header: anchorHeader,
    headerId: anchorId,
    cumulativeWork: fromHex('00000000000000000000000000000000000000000000000000000000000003e8'),
  };
  const headers = [{ height: 1000n, header: anchorHeader, headerId: anchorId }];
  let tipHeight = 1000n;
  let tipId = anchorId;
  let timestamp = 0x6553f200;
  function mineTx(rawTx, siblingByte = 0x99) {
    const h = consumer.hash256(rawTx);
    const txid = h.digest;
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
    const bumpBytes = concat(
      encodeVarInt(height), new Uint8Array([0x01, 0x02, 0x00, 0x02]), txid,
      new Uint8Array([0x01, 0x00]), sibling,
    );
    tipHeight = height;
    tipId = headerId;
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

function makeRuntime(store, chain) {
  return new WalletRuntime({
    approval: { authorize: async () => 'authorized' },
    store,
    keys: createLocalKeyProvider({ identityPriv: IDENTITY_PRIV }),
    chain,
  });
}
const chainStub = () => ({
  requiresFundingEvidence: true,
  async getSpvOptions() { throw new Error('this lane verifies through its own header store'); },
  async getInputBeef() { return null; },
  rememberAtomicBeef() {},
});

const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-receive-crash-'));
try {
  const storePath = path.join(directory, 'wallet.cas.json');
  const sim = createFundingChain();
  const headers = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  const runtime = makeRuntime(new FileCasStore(storePath), chainStub());
  const entry = await runtime.createReceiveAddress({ expiresAt: 1 });
  const scanPeer = (utxos) => ({
    chainIndexer: { async getUtxosByScriptHash() { return utxos; } },
    proofSource: {},
  });
  {
    const rec = new WalletReconciler({ runtime, headerStore: headers, peer: scanPeer([]) });
    try {
      assert.deepEqual((await rec.prune()).pruned, [entry.index], 'pre-arrangement prune');
    } finally {
      await rec.close();
    }
  }
  const deposit = buildFundingTx(0xa0, [{ satoshis: 800n, lockingScript: entry.lockingScript }]);
  const mined = sim.mineTx(deposit.rawTx);
  await headers.syncFrom(sim.headerSync());
  const beef = buildMinedAtomicBeef({ txid: mined.txid, rawTx: deposit.rawTx, bumpBytes: mined.bumpBytes });
  const fixturePath = path.join(directory, 'fixture.json');
  fs.writeFileSync(fixturePath, JSON.stringify({
    storePath,
    identityPrivHex: toHex(IDENTITY_PRIV),
    entryIndex: entry.index,
    address: entry.address,
    checkpoint: {
      height: String(sim.checkpoint.height),
      headerHex: toHex(sim.checkpoint.header),
      headerIdHex: toHex(sim.checkpoint.headerId),
      cumulativeWorkHex: toHex(sim.checkpoint.cumulativeWork),
    },
    headers: sim.headers.filter((row) => row.height > sim.checkpoint.height).map((row) => ({
      height: String(row.height), headerHex: toHex(row.header), headerIdHex: toHex(row.headerId),
    })),
    utxo: { txidHex: mined.txidHex, vout: 0 },
    bumpHex: toHex(mined.bumpBytes),
    rawTxHex: toHex(deposit.rawTx),
    atomicBeefHex: toHex(beef),
  }));

  const childPath = path.join(ROOT, 'test', 'receive_crash_child.mjs');
  const runChild = (mode, expectedStatus = 0) => {
    const child = spawnSync(process.execPath, [childPath, fixturePath, mode], { cwd: ROOT, encoding: 'utf8' });
    assert.equal(child.status, expectedStatus,
      `${mode} child exit ${child.status}, want ${expectedStatus}\n${child.stdout}${child.stderr}`);
    return child.stdout;
  };
  const observe = async () => {
    const store = new FileCasStore(storePath);
    const snap = store.load();
    const registry = snap.metadata?.registry;
    const row = registry.receiveEntries.find((e) => e.index === entry.index);
    const rt = makeRuntime(store, chainStub());
    const balance = await rt.getBalance();
    const rec = new WalletReconciler({ runtime: rt, headerStore: headers, peer: scanPeer([]) });
    let deepRange;
    try { deepRange = (await rec.deepScanRange()).map((e) => e.index); } finally { await rec.close(); }
    return {
      version: snap.version,
      balance: String(balance),
      outputs: wallet.decodeWalletState(snap.stateBytes).outputs.length,
      status: row.status,
      seen: row.seen.slice(),
      counter: registry.nextReceiveIndex,
      deepRange,
    };
  };

  const before = await observe();
  assert.deepEqual(before.status, 'pruned');
  assert.deepEqual(before.seen, []);
  assert.equal(before.balance, '0');

  const crashOut = runChild('crash', 77);
  assert.match(crashOut, /CRASH_BARRIER before-first-durable-write/);
  const atBarrier = await observe();
  console.log('R02_STATE ' + JSON.stringify({ phase: 'before', ...before }));
  console.log('R02_STATE ' + JSON.stringify({ phase: 'at-barrier', ...atBarrier }));
  // Single-save (patch 0006): at the barrier nothing is published - the
  // credit and the receipt adoption share one durable write (BRC-155 91-95).
  assert.equal(atBarrier.balance, '0', 'no credit may be durable at the barrier');
  assert.equal(atBarrier.outputs, before.outputs);
  assert.deepEqual(atBarrier.seen, []);
  assert.equal(atBarrier.status, 'pruned');
  assert.equal(atBarrier.counter, before.counter, 'prune/deep never moves the address counter');
  assert.equal(atBarrier.version, before.version, 'no intermediate version publishes discovery state');
  assert.deepEqual(atBarrier.deepRange, [entry.index], 'the entry is still a deep-scan target');

  // Retry delivers the ORIGINAL hint again: no credit was committed.
  const retryOut = runChild('retry');
  assert.match(retryOut, /CHILD_OK retry/);
  const afterRetry = await observe();
  console.log('R02_STATE ' + JSON.stringify({ phase: 'after-retry', ...afterRetry }));
  assert.equal(afterRetry.version, atBarrier.version + 1, 'one durable write publishes credit+adoption');
  assert.equal(afterRetry.balance, '800', 'retry must not credit twice');
  assert.equal(afterRetry.status, 'active', 'durable credit must resurrect without a new hint');
  assert.deepEqual(afterRetry.seen, [mined.txidHex + '.0']);
  assert.deepEqual(afterRetry.deepRange, []);

  // Re-deliver the same hint. Idempotent internalize, no second credit.
  const duplicateOut = runChild('duplicate');
  assert.match(duplicateOut, /CHILD_OK duplicate/);
  const afterDuplicate = await observe();
  console.log('R02_STATE ' + JSON.stringify({ phase: 'after-duplicate', ...afterDuplicate }));
  assert.equal(afterDuplicate.balance, '800');
  assert.equal(afterDuplicate.outputs, afterRetry.outputs);
  assert.deepEqual(afterDuplicate.seen, afterRetry.seen);
  assert.equal(afterDuplicate.status, 'active');

  // R05: a second writer process allocates and credits while this prune holds
  // stale scan evidence. CAS forces a reload; revalidation must keep the now
  // funded entry and preserve the other writer's allocation and metadata.
  {
    const storePath2 = path.join(directory, 'wallet-race.cas.json');
    const sim2 = createFundingChain();
    const headers2 = new MemoryHeaderStore({ checkpoint: sim2.checkpoint });
    const runtimeA = makeRuntime(new FileCasStore(storePath2), chainStub());
    const target = await runtimeA.createReceiveAddress({ expiresAt: 1, label: 'target', amount: 750 });
    const deposit2 = buildFundingTx(0xba, [{ satoshis: 750n, lockingScript: target.lockingScript }]);
    const mined2 = sim2.mineTx(deposit2.rawTx);
    await headers2.syncFrom(sim2.headerSync());
    const fixturePath2 = path.join(directory, 'fixture-race.json');
    fs.writeFileSync(fixturePath2, JSON.stringify({
      storePath: storePath2,
      identityPrivHex: toHex(IDENTITY_PRIV),
      entryIndex: target.index,
      address: target.address,
      checkpoint: {
        height: String(sim2.checkpoint.height),
        headerHex: toHex(sim2.checkpoint.header),
        headerIdHex: toHex(sim2.checkpoint.headerId),
        cumulativeWorkHex: toHex(sim2.checkpoint.cumulativeWork),
      },
      headers: sim2.headers.filter((row) => row.height > sim2.checkpoint.height).map((row) => ({
        height: String(row.height), headerHex: toHex(row.header), headerIdHex: toHex(row.headerId),
      })),
      utxo: { txidHex: mined2.txidHex, vout: 0 },
      bumpHex: toHex(mined2.bumpBytes),
      rawTxHex: toHex(deposit2.rawTx),
    }));
    let hidden = true;
    const peerA = {
      chainIndexer: {
        async getUtxosByScriptHash(address) {
          return hidden && address === target.address ? [] : [{ txidHex: mined2.txidHex, vout: 0 }];
        },
      },
      proofSource: {},
    };
    const storeA = runtimeA.store;
    const commitA = storeA.commitCas.bind(storeA);
    let raced = false;
    let raceOut = '';
    storeA.commitCas = async (...args) => {
      if (!raced && args[3]?.registry) {
        raced = true;
        hidden = false;
        const child = spawnSync(process.execPath, [childPath, fixturePath2, 'race-writer'],
          { cwd: ROOT, encoding: 'utf8' });
        assert.equal(child.status, 0, `race writer failed\n${child.stdout}${child.stderr}`);
        raceOut = child.stdout;
      }
      return commitA(...args);
    };
    const recA = new WalletReconciler({ runtime: runtimeA, headerStore: headers2, peer: peerA });
    try {
      const report = await recA.prune();
      assert.equal(raced, true, 'the second writer must run at the barrier');
      assert.match(raceOut, /RACE_WRITER_OK index=1 /);
      assert.deepEqual(report.pruned, [], 'a concurrently credited entry must not be retired');
      const rows = await runtimeA.listReceiveAddresses();
      assert.equal(rows.find((row) => row.index === target.index).status, 'active');
      assert.equal(rows.find((row) => row.index === 1).label, 'raced-alloc');
      assert.equal(await runtimeA.getBalance(), 750n);
      assert.equal(storeA.load().metadata.registry.nextReceiveIndex, 2);
      console.log('R05_CROSS_PROCESS_OK writer=child target=kept allocation=preserved credit=single');
    } finally {
      await recA.close();
    }
  }

  console.log('RECEIVE_CRASH_OK single-save=credit+adoption redelivery=single-credit');
} finally {
  fs.rmSync(directory, { recursive: true, force: true });
}
