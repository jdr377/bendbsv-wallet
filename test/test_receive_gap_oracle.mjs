#!/usr/bin/env node
// Sweep 17 lane A: independently identify the addresses scanned.
//
// The W16 wallet test (w16_b_gap_scan_wallet.mjs) selected its indexer rows
// from `progress.at(-1)` - the callback log - not from the address argument.
// Replacing the address handed to scanAndAbsorb therefore changed nothing.
//
// This test selects every indexer response from the ACTUAL lookup argument
// through a fixed address table. The table is derived from (role, index) by
// BRC-42 over the fixed identity key and re-checked against literal vectors at
// startup, so a response can never be chosen from callbacks, call count, or
// the value under test. It then records ordered lookups, validates progress
// separately (before each lookup, throwing callbacks), and covers a
// proof-backed deposit, a hint lacking proof, an unrelated output and a
// duplicate.
//
// Run from the staged wallet root: node test/w17_a_address_oracle.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as consumer from '@bendbsv/core/consumer';
import {
  WalletRuntime, WalletReconciler, MemoryReconcilerStore, FileCasStore, MemoryHeaderStore,
  createLocalKeyProvider, pubKeyToP2pkhAddress, p2pkhAddressToLockingScript,
  BRC155_RECEIVE_PREFIX, BRC155_CHANGE_PREFIX,
} from '../index.mjs';

const IDENTITY_PRIV = Uint8Array.from(Buffer.from('00'.repeat(31) + '65', 'hex'));
const PROTOCOL = '3241645161d8';
// 'oracle' runs only the address-keyed lookup/progress assertions so mutant
// controls have an exact, minimal failure set. 'all' (default) runs everything.
const MODE = process.env.W17_CASES ?? 'all';

// Fixed vectors for the fixed identity key (BRC-42, security level 2,
// counterparty 'anyone', keyID `<recv|chg> <index>`). Literal on purpose: the
// runtime derivation below must reproduce them, so a change in derivation
// parameters cannot silently move the oracle.
const VECTORS = {
  'receive:0': '1PMmoJ3v1Xg8RUtWqPTvTNng3zHWaJLroy',
  'receive:1': '13pVnAfvV4WtiWfoerhg5F19mLobgCatkH',
  'receive:2': '12tTTTPmRQFVSkafSsZrsL81dMuBJjEt5V',
  'receive:3': '1NGcWMNodBgNzhanLC8cJexruxA6iTEctf',
  'receive:4': '19XRz1CdRbWHhd5dKT3DZq7KvhKeziTYYa',
  'receive:5': '19CzC5QFUaJ1RGpDb79sLnJvWy59B81hLM',
  'receive:6': '1B6w8uu5z2KMd4JC4BcFWGMfak8ouX5GtG',
  'receive:7': '14nK7Dhc35Z5P1ir4C8h1UZMUaFg2QiN63',
  'receive:8': '1epNzwbxn1LPGMMXPSciDvFeb8wS4yiBL',
  'change:0': '1HmPTChSLk5ZLskNeFnhkeWsqzdxrmiRFM',
  'change:1': '1NFbEreG8vef4vbsAPeDtGTDSmpHMrH1d',
  'change:2': '19mJ6zakogCSWrF4Jf7DGerT1y6LAxaUdo',
};

const vectorKeys = createLocalKeyProvider({ identityPriv: IDENTITY_PRIV });
function independentAddress(role, index) {
  const prefix = role === 'receive' ? BRC155_RECEIVE_PREFIX : BRC155_CHANGE_PREFIX;
  const pub = vectorKeys.derivePublicKey({
    securityLevel: 2,
    protocolName: PROTOCOL,
    keyId: `${prefix} ${index}`,
    counterparty: 'anyone',
    forSelf: true,
  });
  return pubKeyToP2pkhAddress(pub, 'mainnet');
}
const V = (role, index) => VECTORS[`${role}:${index}`];

const failures = [];
function check(id, fn, detail = '') {
  try {
    fn();
    console.log(`PASS ${id}${detail ? ' ' + detail : ''}`);
  } catch (error) {
    failures.push(id);
    console.log(`FAIL ${id} ${error.message}`);
  }
}

// --- fixed oracle sanity: unique destinations, literal == independent ------
check('vectors-unique', () => {
  const values = Object.values(VECTORS);
  assert.equal(new Set(values).size, values.length, 'every (role,index) has a unique address');
});
check('vectors-independent-derivation', () => {
  for (const [key, literal] of Object.entries(VECTORS)) {
    const [role, index] = key.split(':');
    assert.equal(independentAddress(role, Number(index)), literal, key);
  }
});

// --- hermetic regtest chain simulator (same technique as test_recoverable_flow)
const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0));
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
};
function encodeVarInt(n) {
  const v = BigInt(n);
  if (v < 0xfdn) return new Uint8Array([Number(v)]);
  if (v <= 0xffffn) {
    const b = new Uint8Array(3); b[0] = 0xfd;
    new DataView(b.buffer).setUint16(1, Number(v), true); return b;
  }
  const b = new Uint8Array(5); b[0] = 0xfe;
  new DataView(b.buffer).setUint32(1, Number(v), true); return b;
}
const u32le = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, true); return b; };
const u64le = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b; };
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
function parseTxInputsAndOutputs(rawTx) {
  const dv = new DataView(rawTx.buffer, rawTx.byteOffset, rawTx.byteLength);
  let pos = 4;
  const varint = () => {
    const b = rawTx[pos++];
    if (b < 0xfd) return b;
    if (b === 0xfd) { const v = dv.getUint16(pos, true); pos += 2; return v; }
    if (b === 0xfe) { const v = dv.getUint32(pos, true); pos += 4; return v; }
    throw new Error('unsupported varint');
  };
  const vin = varint();
  const inputs = [];
  for (let i = 0; i < vin; ++i) {
    const txidHex = toHex(rawTx.slice(pos, pos + 32)); pos += 32;
    const vout = dv.getUint32(pos, true); pos += 4;
    const slen = varint(); pos += slen + 4;
    inputs.push({ txidHex, vout });
  }
  const nout = varint();
  const outputs = [];
  for (let i = 0; i < nout; ++i) {
    const satoshis = dv.getBigUint64(pos, true); pos += 8;
    const slen = varint();
    const script = rawTx.slice(pos, pos + slen); pos += slen;
    outputs.push({ vout: i, satoshis, script });
  }
  return { inputs, outputs };
}
function buildFundingTx(tagByte, outputs) {
  const scriptSig = new Uint8Array([0x02, 0x55, tagByte & 0xff]);
  const chunks = outputs.map((o) => concat(u64le(o.satoshis), encodeVarInt(o.lockingScript.length), o.lockingScript));
  const rawTx = concat(
    u32le(2), new Uint8Array([0x01]), new Uint8Array(32), u32le(0xffffffff),
    encodeVarInt(scriptSig.length), scriptSig, u32le(0xffffffff),
    encodeVarInt(outputs.length), ...chunks, u32le(0),
  );
  const h = consumer.hash256(rawTx);
  assert.equal(h.status, 'ok');
  return { txid: h.digest, txidHex: toHex(h.digest), rawTx };
}
function createSimChain() {
  const anchorHeader = fromHex(
    '010000000000000000000000000000000000000000000000000000000000000000000000' +
    '26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000',
  );
  const anchorId = consumer.hash256(anchorHeader).digest;
  const checkpoint = { height: 1000n, header: anchorHeader, headerId: anchorId,
    cumulativeWork: fromHex('00000000000000000000000000000000000000000000000000000000000003e8') };
  const headersByHeight = new Map([[1000n, anchorHeader]]);
  let tipHeight = 1000n;
  let tipId = anchorId;
  let timestamp = 0x6553f200;
  const rawTxs = new Map();
  const bumps = new Map();
  function mineTx(rawTx, siblingByte = 0x99) {
    const txid = consumer.hash256(rawTx).digest;
    const txidHex = toHex(txid);
    const sibling = new Uint8Array(32).fill(siblingByte);
    const root = consumer.hash256(concat(txid, sibling));
    assert.equal(root.status, 'ok');
    const bits = 0x207fffff;
    const target = compactTargetBigInt(bits);
    const height = tipHeight + 1n;
    timestamp += 600;
    const hdr = new Uint8Array(80);
    const dv = new DataView(hdr.buffer);
    dv.setUint32(0, 1, true);
    hdr.set(tipId, 4);
    hdr.set(root.digest, 36);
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
    headersByHeight.set(height, hdr);
    rawTxs.set(txidHex, rawTx.slice());
    bumps.set(txidHex, bumpBytes);
    return { txid, txidHex, height, bumpBytes };
  }
  const peer = {
    headerSync: {
      getTip() { return { height: tipHeight, headerIdHex: toHex(tipId), header: headersByHeight.get(tipHeight) }; },
      getHeaders(fromHeight, count) {
        const out = [];
        for (let i = 0; i < count; ++i) {
          const h = headersByHeight.get(fromHeight + BigInt(i));
          if (!h) break;
          out.push(h.slice());
        }
        return out;
      },
    },
    proofSource: {
      getMerklePath(txidHex) { const b = bumps.get(txidHex.toLowerCase()); return b ? { bumpBytes: b.slice() } : null; },
      getRawTx(txidHex) { const r = rawTxs.get(txidHex.toLowerCase()); return r ? r.slice() : null; },
    },
  };
  return { checkpoint, peer, mineTx };
}

function makeRuntime(store, headerStore) {
  return new WalletRuntime({
    approval: { authorize: async () => 'authorized' },
    store,
    keys: createLocalKeyProvider({ identityPriv: IDENTITY_PRIV }),
    network: 'mainnet',
    chain: {
      requiresFundingEvidence: true,
      async getSpvOptions() { throw new Error('explicit SPV options are required'); },
      async getInputBeef() { return null; },
      rememberAtomicBeef() {},
    },
    headerStore,
  });
}

// The only source of an indexer response is the address argument itself.
function oracleIndexer(fundedByAddress, events) {
  return {
    async getUtxosByScriptHash(address) {
      events.push({ kind: 'lookup', address });
      return (fundedByAddress.get(address) ?? []).map((u) => ({ ...u }));
    },
    async getSpends(outpoints) {
      return outpoints.map((o) => ({ txidHex: o.txidHex, vout: o.vout, spent: false }));
    },
  };
}

function makeReconciler(runtime, headerStore, indexer, proofSource) {
  return new WalletReconciler({
    runtime,
    headerStore,
    peer: { chainIndexer: indexer, proofSource },
    store: new MemoryReconcilerStore(),
  });
}

const ordered = (events) => events.filter((e) => e.kind === 'lookup').map((e) => e.address);
const progressRows = (events) => events.filter((e) => e.kind === 'progress');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'w17-a-oracle-'));
try {
  // ================= scenario 1: absent counter gap scan ==================
  {
    const events = [];
    const funded = new Map([
      [V('receive', 0), [{ txidHex: 'aa'.repeat(32), vout: 0 }]],
      [V('receive', 2), [{ txidHex: 'bb'.repeat(32), vout: 1 }]],
      [V('receive', 5), [{ txidHex: 'cc'.repeat(32), vout: 2 }]],
    ]);
    const store = new FileCasStore(path.join(dir, 'gap.cas.json'));
    const headerStore = new MemoryHeaderStore();
    const runtime = makeRuntime(store, headerStore);
    let threw = false;
    const result = await runtime.recoverFromChain({
      chainIndexer: oracleIndexer(funded, events),
      proofSource: { async getRawTx() { return null; }, async getMerklePath() { return null; } },
      headerStore,
      gapLimit: 3,
      onProgress: async ({ role, index, address }) => {
        events.push({ kind: 'progress', role, index, address });
        if (!threw) { threw = true; throw new Error('throwing progress callback'); }
      },
    });

    const expectedLookups = [
      ...[0, 1, 2, 3, 4, 5, 6, 7, 8].map((i) => V('receive', i)),
      ...[0, 1, 2].map((i) => V('change', i)),
    ];
    check('gap-ordered-lookups', () => assert.deepEqual(ordered(events), expectedLookups));
    check('gap-unique-destinations', () => {
      const lookups = ordered(events);
      assert.equal(new Set(lookups).size, lookups.length, 'no address is looked up twice');
    });
    check('gap-progress-before-each-lookup', () => {
      const kinds = events.map((e) => e.kind);
      assert.equal(kinds.length % 2, 0);
      for (let i = 0; i < kinds.length; i += 2) {
        assert.equal(kinds[i], 'progress', `event ${i} is progress`);
        assert.equal(kinds[i + 1], 'lookup', `event ${i + 1} is lookup`);
      }
    });
    check('gap-progress-fields', () => {
      const rows = progressRows(events);
      const lookups = ordered(events);
      assert.equal(rows.length, lookups.length);
      rows.forEach((row, i) => {
        assert.equal(row.address, lookups[i], `progress ${i} names the lookup address`);
        assert.equal(row.address, independentAddress(row.role, row.index), `progress ${i} role/index`);
      });
    });
    check('gap-role-monotone', () => {
      const roleOf = new Map(Object.entries(VECTORS).map(([k, a]) => [a, k.split(':')[0]]));
      const roles = ordered(events).map((a) => roleOf.get(a));
      const firstChange = roles.indexOf('change');
      assert.ok(firstChange === -1 || roles.slice(firstChange).every((r) => r === 'change'),
        `roles ${roles.join(',')}`);
    });
    check('gap-index-step', () => {
      const idOf = new Map(Object.entries(VECTORS).map(([k, a]) => [a, k.split(':').map((v, i) => (i ? Number(v) : v))]));
      const byRole = new Map();
      for (const address of ordered(events)) {
        const [role, index] = idOf.get(address);
        const list = byRole.get(role) ?? [];
        list.push(index);
        byRole.set(role, list);
      }
      for (const [role, list] of byRole) {
        assert.deepEqual(list, list.map((_, i) => i), `${role} indices ${list.join(',')}`);
      }
    });
    check('gap-throwing-progress-does-not-abort', () => assert.equal(threw, true));
    check('gap-credits-nothing-without-proof', () => {
      assert.deepEqual(result.recoveredOutputs, []);
      assert.equal(result.balanceSatoshis, 0n);
    });

    if (MODE === 'all') {
    const registry = await runtime.getDerivationRegistry();
    check('gap-sparse-entries-preserved', () => {
      assert.deepEqual(registry.receiveEntries.map((e) => e.index), [0, 2, 5]);
      assert.deepEqual(registry.receiveEntries.map((e) => e.address), [V('receive', 0), V('receive', 2), V('receive', 5)]);
    });
    check('gap-frontier-is-policy-not-text', () => {
      // The pin fixes neither the post-gap frontier nor a contiguous entry set;
      // last-funded + 1 is this implementation's documented policy.
      assert.equal(registry.nextReceiveIndex, 6);
    });
    check('gap-change-entries-schema', () => {
      for (const entry of registry.changeEntries) {
        assert.equal(typeof entry.status, 'string', `change entry ${entry.index} has a status`);
        assert.equal(entry.everFunded, false, `change entry ${entry.index} has everFunded`);
        assert.deepEqual(entry.seen, [], `change entry ${entry.index} has seen`);
      }
    });

    // restart: a fresh runtime over the same store sees the committed registry
    const restarted = makeRuntime(new FileCasStore(path.join(dir, 'gap.cas.json')), new MemoryHeaderStore());
    const afterRestart = await restarted.getDerivationRegistry();
    check('gap-restart', () => {
      assert.deepEqual(afterRestart.receiveEntries.map((e) => e.index), [0, 2, 5]);
      assert.equal(afterRestart.nextReceiveIndex, 6);
    });
    // discover walks the recovered active entries, and only those
    const discoverEvents = [];
    const discoverFunded = new Map(funded);
    const reconciler = makeReconciler(
      restarted, new MemoryHeaderStore(),
      oracleIndexer(discoverFunded, discoverEvents),
      { async getRawTx() { return null; }, async getMerklePath() { return null; } },
    );
    await reconciler.discover();
    check('gap-discover-scans-recovered-entries', () => {
      assert.deepEqual(ordered(discoverEvents), [0, 2, 5].map((i) => V('receive', i)));
    });
    const allocated = await restarted.createReceiveAddress({});
    check('gap-next-allocation', () => {
      assert.equal(allocated.index, 6);
      assert.equal(allocated.address, V('receive', 6));
    });
    }
  }

  // ===== scenario 1b: explicit counter 6 with the same funded hits ======
  if (MODE === 'all') {
    const store = new FileCasStore(path.join(dir, 'full6.cas.json'));
    const runtime = makeRuntime(store, new MemoryHeaderStore());
    const events = [];
    const funded = new Map([
      [V('receive', 0), [{ txidHex: 'aa'.repeat(32), vout: 0 }]],
      [V('receive', 2), [{ txidHex: 'bb'.repeat(32), vout: 1 }]],
      [V('receive', 5), [{ txidHex: 'cc'.repeat(32), vout: 2 }]],
    ]);
    await runtime.recoverFromChain({
      chainIndexer: oracleIndexer(funded, events),
      proofSource: { async getRawTx() { return null; }, async getMerklePath() { return null; } },
      headerStore: new MemoryHeaderStore(),
      highestReceiveIndex: 6, highestChangeIndex: 0,
    });
    check('full6-scans-exact-counter',
      () => assert.deepEqual(ordered(events), [0, 1, 2, 3, 4, 5].map((i) => V('receive', i))));
    const reg = await runtime.getDerivationRegistry();
    check('full6-entries-contiguous', () => {
      assert.deepEqual(reg.receiveEntries.map((e) => e.index), [0, 1, 2, 3, 4, 5]);
      assert.equal(reg.nextReceiveIndex, 6);
    }, `entries=${reg.receiveEntries.map((e) => e.index).join(',')} next=${reg.nextReceiveIndex}`);
    const restarted = makeRuntime(new FileCasStore(path.join(dir, 'full6.cas.json')), new MemoryHeaderStore());
    const afterRestart = await restarted.getDerivationRegistry();
    check('full6-restart', () => {
      assert.deepEqual(afterRestart.receiveEntries.map((e) => e.index), [0, 1, 2, 3, 4, 5]);
      assert.equal(afterRestart.nextReceiveIndex, 6);
    });
    const allocated = await restarted.createReceiveAddress({});
    check('full6-next-allocation', () => {
      assert.equal(allocated.index, 6);
      assert.equal(allocated.address, V('receive', 6));
    });
  }

  // ============ scenario 2: proof-backed deposit and hint discipline =====
  if (MODE === 'all') {
    const sim = createSimChain();
    const headerStore = new MemoryHeaderStore({ checkpoint: sim.checkpoint });

    const lock = (role, index) => p2pkhAddressToLockingScript(V(role, index), { network: 'mainnet' }).lockingScript;
    const deposit = buildFundingTx(0x01, [{ satoshis: 7000n, lockingScript: lock('receive', 2) }]);
    const minedDeposit = sim.mineTx(deposit.rawTx, 0xaa);
    const decoy = buildFundingTx(0x02, [{ satoshis: 900n, lockingScript: lock('change', 2) }]);
    const minedDecoy = sim.mineTx(decoy.rawTx, 0xbb);
    await headerStore.syncFrom(sim.peer.headerSync);

    const events = [];
    const funded = new Map([
      // hint with no proof material at all
      [V('receive', 0), [{ txidHex: 'dd'.repeat(32), vout: 0 }]],
      // a real mined output that is unrelated to receive:1
      [V('receive', 1), [{ txidHex: minedDecoy.txidHex, vout: 0 }]],
      // the valid deposit, delivered twice
      [V('receive', 2), [
        { txidHex: minedDeposit.txidHex, vout: 0 },
        { txidHex: minedDeposit.txidHex, vout: 0 },
      ]],
    ]);
    const store = new FileCasStore(path.join(dir, 'proof.cas.json'));
    const runtime = makeRuntime(store, headerStore);
    const result = await runtime.recoverFromChain({
      chainIndexer: oracleIndexer(funded, events),
      proofSource: sim.peer.proofSource,
      headerStore,
      highestReceiveIndex: 3,
      highestChangeIndex: 0,
    });
    check('proof-exact-lookups', () => {
      assert.deepEqual(ordered(events), [0, 1, 2].map((i) => V('receive', i)));
    });
    check('proof-backed-credited-exactly-once', () => {
      assert.equal(result.recoveredOutputs.length, 1,
        result.recoveredOutputs.map((row) => `${row.txidHex}:${row.vout}@${row.index}`).join(','));
      const [row] = result.recoveredOutputs;
      assert.equal(row.txidHex, minedDeposit.txidHex);
      assert.equal(row.vout, 0);
      assert.equal(row.satoshis, 7000n);
      assert.equal(row.role, 'receive');
      assert.equal(row.index, 2);
      assert.equal(row.address, V('receive', 2));
      assert.equal(result.balanceSatoshis, 7000n);
    });
    const registry = await runtime.getDerivationRegistry();
    check('proof-full-range-entries', () => {
      assert.equal(registry.nextReceiveIndex, 3);
      assert.deepEqual(registry.receiveEntries.map((e) => e.index), [0, 1, 2]);
    });
    check('proof-seen-only-on-credited-entry', () => {
      assert.deepEqual(registry.receiveEntries[0].seen, []);
      assert.deepEqual(registry.receiveEntries[1].seen, []);
      assert.deepEqual(registry.receiveEntries[2].seen, [`${minedDeposit.txidHex}.0`]);
    });

    // restart, then discover: no duplicate credit, no phantom credit
    const restarted = makeRuntime(new FileCasStore(path.join(dir, 'proof.cas.json')), headerStore);
    const discoverEvents = [];
    const reconciler = makeReconciler(
      restarted, headerStore,
      oracleIndexer(funded, discoverEvents),
      sim.peer.proofSource,
    );
    await reconciler.discover();
    const restartBalance = await restarted.getBalance();
    check('proof-restart-balance', () => assert.equal(restartBalance, 7000n));
    const discoverBalance = await restarted.getBalance();
    check('proof-discover-no-double-credit', () => assert.equal(discoverBalance, 7000n));
    const afterDiscover = await restarted.getDerivationRegistry();
    check('proof-discover-seen-unchanged', () => {
      assert.deepEqual(afterDiscover.receiveEntries[2].seen, [`${minedDeposit.txidHex}.0`]);
    });
    const allocated = await restarted.createReceiveAddress({});
    check('proof-next-allocation', () => {
      assert.equal(allocated.index, 3);
      assert.equal(allocated.address, V('receive', 3));
    });

    // second forced recover over the same store: tracked outpoint is not re-credited
    const secondEvents = [];
    const second = await restarted.recoverFromChain({
      chainIndexer: oracleIndexer(funded, secondEvents),
      proofSource: sim.peer.proofSource,
      headerStore,
      highestReceiveIndex: 3,
      highestChangeIndex: 0,
      force: true,
    });
    check('proof-rerun-no-duplicate-credit', () => {
      assert.deepEqual(second.recoveredOutputs, []);
      assert.equal(second.balanceSatoshis, 7000n);
    });
  }
  // ===== scenario 3: interrupted restore and retry (lane C contract) =====
  if (MODE === 'all') {
    const changeAddresses = new Set([0, 1, 2].map((i) => V('change', i)));
    const failingChangeIndexer = (events, onReceive) => ({
      async getUtxosByScriptHash(address) {
        events.push(address);
        if (changeAddresses.has(address)) throw new Error('change scan offline');
        return onReceive ? onReceive(address) : [];
      },
      async getSpends(outpoints) {
        return outpoints.map((o) => ({ txidHex: o.txidHex, vout: o.vout, spent: false }));
      },
    });

    // (a) fresh store: a failure between the receive and change scans must
    // not publish a partial receive range.
    {
      const store = new FileCasStore(path.join(dir, 'restore-a.cas.json'));
      const runtime = makeRuntime(store, new MemoryHeaderStore());
      const versionBefore = (await store.load()).version;
      const events = [];
      let failed = null;
      try {
        await runtime.recoverFromChain({
          chainIndexer: failingChangeIndexer(events),
          proofSource: {}, headerStore: new MemoryHeaderStore(), gapLimit: 3,
        });
      } catch (error) { failed = error; }
      check('restore-interrupted-rejects', () => assert.ok(failed));
      const reg = await runtime.getDerivationRegistry();
      const interruptedSnap = await store.load();
      check('restore-interrupted-no-partial-entries', () => {
        assert.deepEqual(reg.receiveEntries, []);
        assert.deepEqual(reg.changeEntries, []);
        assert.equal(reg.nextReceiveIndex, 0);
        assert.equal(reg.nextChangeIndex, 0);
        assert.equal(interruptedSnap.version, versionBefore, 'no registry commit during the interrupted run');
        assert.deepEqual(Object.keys(reg.scriptDerivations ?? {}), [], 'no derivation records');
      }, `version=${versionBefore}->${interruptedSnap.version} entries=0 derivs=0`);
      const funded = new Map([
        [V('receive', 0), [{ txidHex: 'aa'.repeat(32), vout: 0 }]],
        [V('receive', 2), [{ txidHex: 'bb'.repeat(32), vout: 1 }]],
      ]);
      await runtime.recoverFromChain({
        chainIndexer: oracleIndexer(funded, []),
        proofSource: { async getRawTx() { return null; }, async getMerklePath() { return null; } },
        headerStore: new MemoryHeaderStore(), gapLimit: 3,
      });
      const retried = await runtime.getDerivationRegistry();
      check('restore-retry-sparse-identities', () => {
        assert.deepEqual(retried.receiveEntries.map((e) => e.index), [0, 2]);
        assert.equal(retried.nextReceiveIndex, 3);
      });
    }

    // (b) existing metadata: a forced rebuild that fails mid-scan leaves the
    // committed registry untouched.
    {
      const store = new FileCasStore(path.join(dir, 'restore-b.cas.json'));
      const runtime = makeRuntime(store, new MemoryHeaderStore());
      await runtime.createReceiveAddress({});
      await runtime.createReceiveAddress({});
      const before = await runtime.getDerivationRegistry();
      const versionBefore = (await store.load()).version;
      let failed = null;
      try {
        await runtime.recoverFromChain({
          chainIndexer: failingChangeIndexer([]),
          proofSource: {}, headerStore: new MemoryHeaderStore(),
          highestReceiveIndex: 2, highestChangeIndex: 1, force: true,
        });
      } catch (error) { failed = error; }
      check('restore-existing-interrupted-rejects', () => assert.ok(failed));
      const after = await runtime.getDerivationRegistry();
      const versionAfter = (await store.load()).version;
      check('restore-existing-interrupted-unchanged', () => {
        assert.deepEqual(after.receiveEntries.map((e) => e.index), before.receiveEntries.map((e) => e.index));
        assert.equal(after.nextReceiveIndex, before.nextReceiveIndex);
        assert.equal(versionAfter, versionBefore, 'no forced rebuild commit');
      }, `version=${versionBefore}->${versionAfter} next=${before.nextReceiveIndex}`);
    }

    // (c) a durable credit is an idempotent external effect: it survives the
    // interrupted restore, its seen mark is not overwritten, and the retry
    // credits nothing twice.
    {
      const sim = createSimChain();
      const headerStore = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
      const lock = p2pkhAddressToLockingScript(V('receive', 2), { network: 'mainnet' }).lockingScript;
      const deposit = buildFundingTx(0x01, [{ satoshis: 7000n, lockingScript: lock }]);
      const mined = sim.mineTx(deposit.rawTx, 0xaa);
      await headerStore.syncFrom(sim.peer.headerSync);
      const store = new FileCasStore(path.join(dir, 'restore-c.cas.json'));
      const runtime = makeRuntime(store, headerStore);
      const versionBefore = (await store.load()).version;
      const funded = new Map([[V('receive', 2), [{ txidHex: mined.txidHex, vout: 0 }]]]);
      let failed = null;
      try {
        await runtime.recoverFromChain({
          chainIndexer: failingChangeIndexer([], (address) => (funded.get(address) ?? [])),
          proofSource: sim.peer.proofSource, headerStore,
          highestReceiveIndex: 3, highestChangeIndex: 1,
        });
      } catch (error) { failed = error; }
      check('restore-credit-interrupted-rejects', () => assert.ok(failed));
      const interrupted = await runtime.getDerivationRegistry();
      const interruptedBalance = await runtime.getBalance();
      const versionInterrupted = (await store.load()).version;
      check('restore-credit-seen-preserved', () => {
        assert.equal(interruptedBalance, 7000n);
        const entry = interrupted.receiveEntries.find((e) => e.index === 2);
        assert.ok(entry, 'credited entry exists');
        assert.deepEqual(entry.seen, [`${mined.txidHex}.0`]);
      }, `version=${versionBefore}->${versionInterrupted} (credit commit only) entries=${interrupted.receiveEntries.map((e) => e.index).join(',')}`);
      await runtime.recoverFromChain({
        chainIndexer: oracleIndexer(funded, []),
        proofSource: sim.peer.proofSource, headerStore,
        highestReceiveIndex: 3, highestChangeIndex: 0, force: true,
      });
      const retried = await runtime.getDerivationRegistry();
      const retriedBalance = await runtime.getBalance();
      check('restore-credit-retry-no-duplicate', () => {
        assert.equal(retriedBalance, 7000n);
        assert.deepEqual(retried.receiveEntries.find((e) => e.index === 2).seen, [`${mined.txidHex}.0`]);
      }, `balance=${retriedBalance} entries=${retried.receiveEntries.map((e) => e.index).join(',')}`);
    }
  }

  // ===== scenario 4: allocation committed during a forced rebuild ========
  if (MODE === 'all') {
    const store = new FileCasStore(path.join(dir, 'concurrent.cas.json'));
    const runtime = makeRuntime(store, new MemoryHeaderStore());
    for (let i = 0; i < 6; i += 1) await runtime.createReceiveAddress({});
    const versionBefore = (await store.load()).version;
    let allocated = null;
    const indexer = {
      async getUtxosByScriptHash(address) {
        if (allocated === null && address === V('receive', 1)) {
          allocated = await runtime.createReceiveAddress({});
        }
        return [];
      },
      async getSpends() { return []; },
    };
    await runtime.recoverFromChain({
      chainIndexer: indexer, proofSource: {},
      headerStore: new MemoryHeaderStore(),
      highestReceiveIndex: 2, highestChangeIndex: 0, force: true,
    });
    const reg = await runtime.getDerivationRegistry();
    const versionAfter = (await store.load()).version;
    check('force-preserves-concurrent-allocation', () => {
      assert.ok(allocated, 'allocation ran during the scan');
      assert.equal(allocated.index, 6);
      assert.equal(allocated.address, V('receive', 6));
      assert.ok(reg.receiveEntries.some((e) => e.index === 6), 'allocated entry survives');
      assert.ok(reg.nextReceiveIndex >= 7, `frontier ${reg.nextReceiveIndex} covers the allocation`);
      assert.deepEqual(reg.receiveEntries.map((e) => e.index), [0, 1, 6]);
      assert.equal(new Set(reg.receiveEntries.map((e) => e.index)).size, reg.receiveEntries.length);
      assert.ok(versionAfter > versionBefore, `version ${versionBefore} -> ${versionAfter}`);
    }, `version=${versionBefore}->${versionAfter} allocated=${allocated?.index} next=${reg.nextReceiveIndex} entries=${reg.receiveEntries.map((e) => e.index).join(',')}`);
  }
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}

if (failures.length) {
  console.log(`W17_A_ORACLE_FAIL ${failures.join(',')}`);
  process.exit(1);
}
console.log(`W17_A_ORACLE_OK mode=${MODE} lookups=address-keyed progress=separate proofs=credited-once gaps=sparse`);
