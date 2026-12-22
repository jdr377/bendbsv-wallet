/**
 * M1 (bsv-wlt-m1-recoverable-flow) Offline Recovery & Continuity Gate:
 *  (1) Pure @bendbsv/core Base58Check codec + versioned BRC-75 / BRC-157 root keys
 *      (including pinned BRC-75 spec vector & negative scheme/checksum rejections)
 *  (2) Local custody end-to-end flow on real disk stores:
 *      createReceiveAddress -> confirmed SPV internalize -> peer-policy sendToAddress
 *      with deterministic change -> CRASH after signing & before broadcast -> restart
 *      from disk & outbox recovery (SEEN_ON_NETWORK -> MINED -> Bend SPV completed) ->
 *      exportBackup -> WIPE ALL LOCAL STATE -> restore from mnemonic + backup ->
 *      recoverFromChain -> SPEND RECOVERED CHANGE -> Bend SPV completed!
 *  (3) Gap-scan recovery without backup + BRC-29 push-payment spend & backup recovery
 *  (4) Delegated companion hardware signer custody: internalize -> spend derived key ->
 *      restore -> spend change (private key never leaves device; wrong derivation rejected)
 *  (5) Pre-spend ChainIndexer.getSpends guard & browser.mjs zero-node-import safety
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import {
  KEY_SCHEMES,
  WalletRuntime,
  WalletError,
  WalletReconciler,
  MemoryCasStore,
  FileCasStore,
  MemoryHeaderStore,
  FileHeaderStore,
  MemoryReconcilerStore,
  FileReconcilerStore,
  createLocalKeyProvider,
  createCompanionSignerDevice,
  createDelegatedKeyProvider,
  createPeerChainProvider,
  deterministicEntropy,
  generateMnemonicWallet,
  deriveRootKeyFromMnemonic,
  pubKeyToP2pkhAddress,
  p2pkhAddressToLockingScript,
  lockingScriptToP2pkhAddress,
  base58CheckDecode,
  buildMinedAtomicBeef,
} from '../index.mjs';
import * as browserEntry from '../browser.mjs';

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
    const b = new Uint8Array(3);
    b[0] = 0xfd;
    new DataView(b.buffer).setUint16(1, Number(v), true);
    return b;
  }
  const b = new Uint8Array(5);
  b[0] = 0xfe;
  new DataView(b.buffer).setUint32(1, Number(v), true);
  return b;
}

function u32le(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

function u64le(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), true);
  return b;
}

function compactTargetBigInt(bits) {
  const exp = bits >>> 24;
  const mantissa = BigInt(bits & 0x7fffff);
  return exp <= 3 ? mantissa >> BigInt(8 * (3 - exp)) : mantissa << BigInt(8 * (exp - 3));
}

function leBytesToBigInt(bytes) {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; --i) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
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
    const prevTxidHex = toHex(rawTx.slice(pos, pos + 32));
    pos += 32;
    const prevVout = dv.getUint32(pos, true);
    pos += 4;
    const slen = varint();
    pos += slen + 4;
    inputs.push({ txidHex: prevTxidHex, vout: prevVout });
  }
  const vout = varint();
  const outputs = [];
  for (let i = 0; i < vout; ++i) {
    const satoshis = dv.getBigUint64(pos, true);
    pos += 8;
    const slen = varint();
    const script = rawTx.slice(pos, pos + slen);
    pos += slen;
    outputs.push({ vout: i, satoshis, script });
  }
  return { inputs, outputs };
}

/**
 * Build a minimal coinbase-style funding tx paying `outputs` (array of { satoshis, lockingScript }).
 */
function buildFundingTx(tagByte, outputs) {
  const scriptSig = new Uint8Array([0x02, 0x55, tagByte & 0xff]);
  const outChunks = outputs.map((o) => concat(u64le(o.satoshis), encodeVarInt(o.lockingScript.length), o.lockingScript));
  const rawTx = concat(
    u32le(2),
    new Uint8Array([0x01]),
    new Uint8Array(32),
    u32le(0xffffffff),
    encodeVarInt(scriptSig.length),
    scriptSig,
    u32le(0xffffffff),
    encodeVarInt(outputs.length),
    ...outChunks,
    u32le(0),
  );
  const h = consumer.hash256(rawTx);
  assert.equal(h.status, 'ok');
  return { txid: h.digest, txidHex: toHex(h.digest), rawTx };
}

/**
 * Hermetic in-memory regtest chain simulator producing real Bend-verified PoW headers,
 * BRC-74 BUMPs, Broadcaster statuses (SEEN_ON_NETWORK -> MINED), and ChainIndexer UTXOs + spends.
 */
function createSimChain({ policySatPerKb = 100, policyMinOutput = 1n } = {}) {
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

  const headersByHeight = new Map([[1000n, anchorHeader]]);
  let tipHeight = 1000n;
  let tipId = anchorId;
  let timestamp = 0x6553f200;

  const rawTxs = new Map();
  const bumps = new Map();
  const txStatuses = new Map();
  const utxosByAddr = new Map();
  const spendsByOutpoint = new Map();

  function indexTxOutputs(txidHex, rawTx, blockHeight) {
    const parsed = parseTxInputsAndOutputs(rawTx);
    for (const inp of parsed.inputs) {
      if (inp.txidHex !== '00'.repeat(32)) {
        spendsByOutpoint.set(`${inp.txidHex}.${inp.vout}`, txidHex);
      }
    }
    for (const out of parsed.outputs) {
      const addr = lockingScriptToP2pkhAddress(out.script, 'mainnet');
      if (!addr) continue;
      if (!utxosByAddr.has(addr)) utxosByAddr.set(addr, []);
      const list = utxosByAddr.get(addr);
      if (!list.some((u) => u.txidHex === txidHex && u.vout === out.vout)) {
        list.push({
          txidHex,
          vout: out.vout,
          satoshis: out.satoshis,
          blockHeight,
          lockingScript: out.script.slice(),
        });
      }
    }
  }

  function mineTx(rawTx, siblingByte = 0x99) {
    const h = consumer.hash256(rawTx);
    assert.equal(h.status, 'ok');
    const txid = h.digest;
    const txidHex = toHex(txid);
    const sibling = new Uint8Array(32).fill(siblingByte);
    const rootRes = consumer.hash256(concat(txid, sibling));
    assert.equal(rootRes.status, 'ok');

    const bits = 0x207fffff;
    const target = compactTargetBigInt(bits);
    const height = tipHeight + 1n;
    timestamp += 600;

    const hdr = new Uint8Array(80);
    const dv = new DataView(hdr.buffer);
    dv.setUint32(0, 1, true);
    hdr.set(tipId, 4);
    hdr.set(rootRes.digest, 36);
    dv.setUint32(68, timestamp, true);
    dv.setUint32(72, bits, true);

    let headerId = null;
    for (let nonce = 0; nonce < 100000; ++nonce) {
      dv.setUint32(76, nonce, true);
      const hh = consumer.hash256(hdr);
      if (hh.status === 'ok' && leBytesToBigInt(hh.digest) <= target) {
        headerId = hh.digest;
        break;
      }
    }
    assert.ok(headerId, 'failed to mine regtest block');

    const bumpBytes = concat(
      encodeVarInt(height),
      new Uint8Array([0x01, 0x02, 0x00, 0x02]),
      txid,
      new Uint8Array([0x01, 0x00]),
      sibling,
    );

    tipHeight = height;
    tipId = headerId;
    headersByHeight.set(height, hdr);
    rawTxs.set(txidHex, rawTx.slice());
    bumps.set(txidHex, bumpBytes);
    txStatuses.set(txidHex, { status: 'completed', rawStatus: 'MINED', blockHeight: height, blockHashHex: toHex(headerId) });
    indexTxOutputs(txidHex, rawTx, height);
    return { txid, txidHex, height, header: hdr, headerId, bumpBytes };
  }

  function detachTip(txidHex) {
    assert.equal(txStatuses.get(txidHex)?.blockHeight, tipHeight);
    const tip = headersByHeight.get(tipHeight);
    headersByHeight.delete(tipHeight);
    tipHeight -= 1n;
    tipId = tip.slice(4, 36);
    timestamp -= 600;
    bumps.delete(txidHex);
    txStatuses.delete(txidHex);
    for (const [outpoint, spender] of spendsByOutpoint) {
      if (spender === txidHex) spendsByOutpoint.delete(outpoint);
    }
    for (const outputs of utxosByAddr.values()) {
      const row = outputs.findIndex((output) => output.txidHex === txidHex);
      if (row !== -1) outputs.splice(row, 1);
    }
  }

  const peer = {
    headerSync: {
      getTip() {
        return { height: tipHeight, headerIdHex: toHex(tipId), header: headersByHeight.get(tipHeight) };
      },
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
    broadcaster: {
      getPolicy() {
        return { satPerKb: policySatPerKb, minOutputSatoshis: policyMinOutput };
      },
      broadcast(signedTx) {
        const h = consumer.hash256(signedTx);
        assert.equal(h.status, 'ok');
        const txidHex = toHex(h.digest);
        rawTxs.set(txidHex, signedTx.slice());
        txStatuses.set(txidHex, { status: 'unproven', rawStatus: 'SEEN_ON_NETWORK' });
        return {
          accepted: true,
          txidHex,
          status: 'unproven',
          rawStatus: 'SEEN_ON_NETWORK',
        };
      },
      getStatus(txidHex) {
        const norm = txidHex.toLowerCase();
        const st = txStatuses.get(norm);
        if (!st) return { txidHex: norm, status: 'unknown', rawStatus: 'NOT_FOUND' };
        return { txidHex: norm, ...st };
      },
    },
    proofSource: {
      getMerklePath(txidHex) {
        const b = bumps.get(txidHex.toLowerCase());
        return b ? { bumpBytes: b.slice() } : null;
      },
      getRawTx(txidHex) {
        const r = rawTxs.get(txidHex.toLowerCase());
        return r ? r.slice() : null;
      },
    },
    chainIndexer: {
      getUtxosByScriptHash(addr) {
        return (utxosByAddr.get(addr) ?? []).map((u) => ({ ...u, lockingScript: u.lockingScript.slice() }));
      },
      getSpends(outpoints) {
        return outpoints.map((o) => {
          const key = `${o.txidHex.toLowerCase()}.${o.vout}`;
          const spendTx = spendsByOutpoint.get(key) ?? null;
          return {
            txidHex: o.txidHex.toLowerCase(),
            vout: o.vout,
            spent: Boolean(spendTx),
            spendingTxidHex: spendTx,
            spendingHeight: null,
          };
        });
      },
    },
  };

  return { checkpoint, peer, mineTx, detachTip, rawTxs, bumps, spendsByOutpoint };
}

/* === TEST 1: Base58Check Codec & Versioned BRC-75 vs BRC-157 Root Key Derivation === */
{
  // Pinned BRC-75 spec vector (ReferenceRepos/BRCs/key-derivation/0075.md)
  const specMnemonic = 'dial tunnel valid cry exhaust stand match purse hope since demand palace';
  const r75 = deriveRootKeyFromMnemonic({ mnemonic: specMnemonic, keyScheme: KEY_SCHEMES.BRC75_V1 });
  assert.equal(toHex(r75.identityPriv), '1ad0895dd317163f0e83499c30bc593dbcc54cad96a5f57b065ce9f700513250');
  assert.equal(r75.identityPubHex, '021c2361fa1c39e21422b1374c2a08106f99b5425ada71f46f55b8e8e9d4a932db');

  // Same mnemonic under BRC-157 MUST derive a distinct root key (m/0'/0'), and profile 1 MUST differ from profile 0!
  const r157p0 = deriveRootKeyFromMnemonic({ mnemonic: specMnemonic, keyScheme: KEY_SCHEMES.BRC157_V1, profileIndex: 0 });
  const r157p1 = deriveRootKeyFromMnemonic({ mnemonic: specMnemonic, keyScheme: KEY_SCHEMES.BRC157_V1, profileIndex: 1 });
  assert.notEqual(r157p0.identityPubHex, r75.identityPubHex);
  assert.notEqual(r157p0.identityPubHex, r157p1.identityPubHex);

  // BRC-157 allows shorter imports but rejects a checksum-valid zero scalar.
  assert.throws(() => deriveRootKeyFromMnemonic({
    mnemonic: 'abandon '.repeat(11) + 'about', keyScheme: KEY_SCHEMES.BRC157_V1,
  }), { status: 'invalid-format' });
  // Valid BIP-39 checksums cannot make zero or the curve order valid scalars.
  for (const entropy of [
    new Uint8Array(32),
    Buffer.from('fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141', 'hex'),
  ]) {
    const phrase = consumer.mnemonicFromEntropy(entropy);
    assert.equal(phrase.status, 'ok');
    assert.throws(() => deriveRootKeyFromMnemonic({
      mnemonic: phrase.mnemonic, keyScheme: KEY_SCHEMES.BRC157_V1,
    }), { status: 'invalid-format' });
  }
  for (const entropyLength of [16, 20, 24, 28]) {
    assert.throws(() => generateMnemonicWallet({
      keyScheme: KEY_SCHEMES.BRC157_V1, entropyLength,
    }), { status: 'bad-argument' });
  }

  // Unknown keyScheme and non-zero brc75 profileIndex rejected
  assert.throws(
    () => deriveRootKeyFromMnemonic({ mnemonic: specMnemonic, keyScheme: 'unknown-v9' }),
    (e) => e instanceof WalletError && e.status === 'unsupported',
  );
  assert.throws(
    () => deriveRootKeyFromMnemonic({ mnemonic: specMnemonic, keyScheme: KEY_SCHEMES.BRC75_V1, profileIndex: 1 }),
    (e) => e instanceof WalletError && e.status === 'unsupported',
  );

  // Generate fresh wallets under both schemes & roundtrip addresses
  const g75 = generateMnemonicWallet({ keyScheme: KEY_SCHEMES.BRC75_V1, entropy: deterministicEntropy('11'.repeat(16)) });
  assert.equal(g75.mnemonic.split(' ').length, 12);
  const g157 = generateMnemonicWallet({ keyScheme: KEY_SCHEMES.BRC157_V1, entropy: deterministicEntropy('22'.repeat(32)) });
  assert.equal(g157.mnemonic.split(' ').length, 24);

  const mainAddr = pubKeyToP2pkhAddress(r75.identityPub, 'mainnet');
  const testAddr = pubKeyToP2pkhAddress(r75.identityPub, 'testnet');
  assert.ok(mainAddr.startsWith('1'));
  const parsed = p2pkhAddressToLockingScript(mainAddr, { network: 'mainnet' });
  assert.equal(lockingScriptToP2pkhAddress(parsed.lockingScript, 'mainnet'), mainAddr);
  // Checksum tamper rejected
  const tampered = mainAddr.slice(0, -1) + (mainAddr.endsWith('1') ? '2' : '1');
  assert.throws(() => base58CheckDecode(tampered), (e) => e instanceof WalletError && e.status === 'invalid-format');
  // Network mismatch rejected
  assert.throws(
    () => p2pkhAddressToLockingScript(testAddr, { network: 'mainnet' }),
    (e) => e instanceof WalletError && e.status === 'address-network-mismatch',
  );
}

/* === TEST 2: Local Custody Full Flow: Receive -> Spend -> Crash-Before-Broadcast -> Restart -> Wipe & Restore -> Spend Change === */
{
  const sim = createSimChain({ policySatPerKb: 100, policyMinOutput: 1n });
  const extPriv1 = new Uint8Array(32); extPriv1[31] = 77;
  const extPriv2 = new Uint8Array(32); extPriv2[31] = 88;
  const extAddr1 = pubKeyToP2pkhAddress(consumer.publicKeyFromPrivate(extPriv1).publicKey, 'mainnet');
  const extAddr2 = pubKeyToP2pkhAddress(consumer.publicKeyFromPrivate(extPriv2).publicKey, 'mainnet');

  const seed = generateMnemonicWallet({
    keyScheme: KEY_SCHEMES.BRC75_V1,
    entropy: deterministicEntropy('33'.repeat(16)),
  });

  const tmpDir1 = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-m1-live-'));
  const tmpDir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-m1-restored-'));
  try {
    const casPath = path.join(tmpDir1, 'wallet.cas.json');
    const hdrPath = path.join(tmpDir1, 'headers.json');
    const recPath = path.join(tmpDir1, 'reconciler.json');

    const openStack = (dir, { withCheckpoint = false, keyScheme = seed.keyScheme, entropyHex = '44'.repeat(16) } = {}) => {
      const derived = deriveRootKeyFromMnemonic({ mnemonic: seed.mnemonic, keyScheme });
      const headerStore = withCheckpoint
        ? new FileHeaderStore(path.join(dir, 'headers.json'), { checkpoint: sim.checkpoint })
        : new FileHeaderStore(path.join(dir, 'headers.json'));
      const store = new FileCasStore(path.join(dir, 'wallet.cas.json'));
      const keys = createLocalKeyProvider({ identityPriv: derived.identityPriv });
      const recStore = new FileReconcilerStore(path.join(dir, 'reconciler.json'));
      let recRef = null;
      const chain = createPeerChainProvider({
        headerStore,
        peer: sim.peer,
        reconciler: { getProofPackage: (txidHex) => recRef?.getProofPackage(txidHex) ?? null },
      });
      const runtime = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
        store,
        keys,
        chain,
        headerStore,
        entropy: deterministicEntropy(entropyHex),
        keyScheme,
      });
      const reconciler = new WalletReconciler({ runtime, headerStore, peer: sim.peer, store: recStore });
      recRef = reconciler;
      return { runtime, reconciler, headerStore, store, keys, chain };
    };

    // 1. Initialize wallet & issue deterministic BRC-155 receive address #0
    let w = openStack(tmpDir1, { withCheckpoint: true });
    const addr0 = await w.runtime.createReceiveAddress({ label: 'deposit-0' });
    assert.equal(addr0.index, 0);
    assert.ok(addr0.address.startsWith('1'));

    // 2. External payer funds receive address #0 with 500 sats (placed at vout=1 to also test non-zero vout!)
    const decoyLock = p2pkhAddressToLockingScript(extAddr1, { network: 'mainnet' }).lockingScript;
    const funding = buildFundingTx(0x01, [
      { satoshis: 1000n, lockingScript: decoyLock },
      { satoshis: 500n, lockingScript: addr0.lockingScript },
    ]);
    const minedFunding = sim.mineTx(funding.rawTx, 0xaa);
    assert.equal(minedFunding.height, 1001n);

    // 3. Reconcile headers + discover & SPV-internalize inbound deposit
    const inboundEvents = [];
    w.reconciler.onUpdate((ev) => inboundEvents.push(ev));
    await w.reconciler.reconcileOnce();
    const inb1 = await w.reconciler.syncInboundOnce();
    assert.equal(inb1.discovered.length, 1);
    assert.equal(inb1.discovered[0].vout, 1);
    assert.equal(inb1.discovered[0].satoshis, 500n);
    assert.equal(await w.runtime.getBalance(), 500n);
    assert.ok(inboundEvents.some((e) => e.type === 'inbound-confirmed' && e.txidHex === funding.txidHex));
    // Idempotent second inbound scan produces 0 duplicates
    const inb2 = await w.reconciler.syncInboundOnce();
    assert.equal(inb2.discovered.length, 0);

    // 4. Spend 300 sats to external address #1 using derived child key + deterministic change,
    //    with autoBroadcast=false to simulate CRASH AFTER SIGNING AND BEFORE BROADCAST!
    const sent1 = await w.reconciler.sendToAddress({
      address: extAddr1,
      amountSatoshis: 300n,
      autoBroadcast: false,
    });
    assert.equal(sent1.action.status, 'sending');
    assert.ok(sent1.fee > 0n && sent1.fee < 100n, `expected peer-policy 100 sat/KB fee < 100, got ${sent1.fee}`);
    assert.equal(sent1.change, 500n - 300n - sent1.fee);
    assert.equal(sent1.changeDerivationIndex, 0);
    assert.ok(sent1.changeAddress && sent1.changeAddress !== addr0.address);
    assert.equal(sim.rawTxs.has(sent1.txidHex), false, 'tx must not be broadcast before simulated crash');

    // SIMULATE PROCESS CRASH!
    w.reconciler.close();
    w = null;

    // 5. Restart from disk ONLY â€” reconcileOnce recovers outbox, broadcasts (SEEN_ON_NETWORK),
    //    then after mining block 1002 promotes via Bend SPV (MINED -> completed)!
    const wRestarted = openStack(tmpDir1, { withCheckpoint: false, entropyHex: '55'.repeat(16) });
    const lifecycleEvents = [];
    wRestarted.reconciler.onUpdate((ev) => lifecycleEvents.push(ev));

    const repBroadcast = await wRestarted.reconciler.reconcileOnce();
    assert.equal(repBroadcast.broadcastAttempted, 1);
    assert.equal(repBroadcast.broadcastAccepted, 1);
    assert.equal((await wRestarted.reconciler.getAction(sent1.txidHex)).status, 'unproven');
    assert.ok(
      lifecycleEvents.some((e) => e.type === 'broadcast-status' && e.broadcastStatus === 'SEEN_ON_NETWORK'),
      'reconcileOnce must emit broadcast-status for SEEN_ON_NETWORK',
    );

    // Mine tx1 into block 1002 -> reconcileOnce syncs header, observes MINED, verifies BUMP in Bend SPV -> completed!
    const minedTx1 = sim.mineTx(sent1.signedTx, 0xbb);
    assert.equal(minedTx1.height, 1002n);
    const repMined = await wRestarted.reconciler.reconcileOnce();
    assert.deepEqual(repMined.promoted, [sent1.txidHex]);
    assert.equal((await wRestarted.reconciler.getAction(sent1.txidHex)).status, 'completed');
    assert.equal(await wRestarted.runtime.getBalance('change'), sent1.change);

    // 6. Export backup -> verify wrong keyScheme / wrong identityPub rejected on restore
    const backup = await wRestarted.runtime.exportBackup();
    assert.equal(backup.keyScheme, KEY_SCHEMES.BRC75_V1);
    assert.equal(backup.nextReceiveIndex, 1);
    assert.equal(backup.nextChangeIndex, 1);
    wRestarted.reconciler.close();

    // Negative: restoring backup into a wallet derived with WRONG keyScheme (brc157-v1) MUST fail!
    const wrongSchemeWallet = openStack(tmpDir2, { withCheckpoint: true, keyScheme: KEY_SCHEMES.BRC157_V1 });
    await assert.rejects(
      () => wrongSchemeWallet.runtime.restoreBackup(backup, { force: true }),
      (e) => e instanceof WalletError && e.status === 'wrong-recipient',
    );
    wrongSchemeWallet.reconciler.close();
    fs.rmSync(tmpDir2, { recursive: true, force: true });
    fs.mkdirSync(tmpDir2, { recursive: true });

    // 7. WIPE ALL LOCAL STATE & RESTORE into clean tmpDir2 from mnemonic + backup!
    const wRestored = openStack(tmpDir2, { withCheckpoint: true, entropyHex: '66'.repeat(16) });
    await wRestored.reconciler.reconcileOnce({ syncHeaders: true, broadcast: false, pollProofs: false });
    const recRep = await wRestored.runtime.recoverFromChain({
      chainIndexer: sim.peer.chainIndexer,
      proofSource: sim.peer.proofSource,
      headerStore: wRestored.headerStore,
      backup,
      force: true,
    });
    assert.equal(recRep.skippedSpent, 1, 'spent receive UTXO must be skipped via getSpends');
    assert.equal(recRep.recoveredOutputs.length, 1);
    assert.equal(recRep.recoveredOutputs[0].role, 'change');
    assert.equal(recRep.recoveredOutputs[0].index, 0);
    assert.equal(recRep.recoveredOutputs[0].satoshis, sent1.change);
    assert.equal(await wRestored.runtime.getBalance(), sent1.change);

    // 8. SPEND THE RECOVERED CHANGE UTXO (proves recovered child key signs & spends cleanly!)
    const sent2 = await wRestored.reconciler.sendToAddress({
      address: extAddr2,
      amountSatoshis: 100n,
    });
    assert.equal(sent2.action.status, 'unproven');
    assert.equal(sent2.changeDerivationIndex, 1, 'nextChangeIndex must advance monotonically after restore');
    assert.equal(sent2.change, sent1.change - 100n - sent2.fee);
    const minedTx2 = sim.mineTx(sent2.signedTx, 0xcc);
    assert.equal(minedTx2.height, 1003n);
    const rep2 = await wRestored.reconciler.reconcileOnce();
    assert.deepEqual(rep2.promoted, [sent2.txidHex]);
    assert.equal((await wRestored.reconciler.getAction(sent2.txidHex)).status, 'completed');
    assert.equal(await wRestored.runtime.getBalance(), sent2.change);

    // 9. Best-effort gap-scan recovery WITHOUT backup also finds deterministic change UTXO #1!
    const gapStore = new MemoryCasStore();
    const gapHeaders = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
    await gapHeaders.syncFrom(sim.peer.headerSync);
    const gapChain = createPeerChainProvider({ headerStore: gapHeaders, peer: sim.peer });
    const gapRuntime = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
      store: gapStore,
      keys: createLocalKeyProvider({ identityPriv: seed.identityPriv }),
      chain: gapChain,
      headerStore: gapHeaders,
      keyScheme: seed.keyScheme,
    });
    const gapRep = await gapRuntime.recoverFromChain({
      chainIndexer: sim.peer.chainIndexer,
      proofSource: sim.peer.proofSource,
      headerStore: gapHeaders,
      gapLimit: 4,
      force: true,
    });
    assert.equal(gapRep.recoveredOutputs.length, 1);
    assert.equal(gapRep.recoveredOutputs[0].satoshis, sent2.change);
    assert.equal(gapRep.recoveredOutputs[0].index, 1);

    // At 100 sat/kB, allocate 23 sats for a one-input P2PKH spend and return the rest.
    const finalSpend = await wRestored.reconciler.sendToAddress({
      address: extAddr2,
      amountSatoshis: sent2.change - 23n,
    });
    assert.equal(finalSpend.change, 0n);
    assert.equal(finalSpend.fee, 23n);
    sim.mineTx(finalSpend.signedTx, 0xfd);
    const finalReport = await wRestored.reconciler.reconcileOnce();
    assert.deepEqual(finalReport.promoted, [finalSpend.txidHex]);
    assert.equal(await wRestored.runtime.getBalance(), 0n);

    wRestored.reconciler.close();
  } finally {
    fs.rmSync(tmpDir1, { recursive: true, force: true });
    fs.rmSync(tmpDir2, { recursive: true, force: true });
  }
}

/* === TEST 3: BRC-29 Push Payment (Explicit Sender Metadata) Spend + Backup Recovery === */
{
  const sim = createSimChain({ policySatPerKb: 100, policyMinOutput: 1n });
  const senderSeed = generateMnemonicWallet({ keyScheme: KEY_SCHEMES.BRC157_V1, entropy: deterministicEntropy('77'.repeat(32)) });
  const recvSeed = generateMnemonicWallet({ keyScheme: KEY_SCHEMES.BRC157_V1, entropy: deterministicEntropy('88'.repeat(32)) });
  const extAddr = pubKeyToP2pkhAddress(senderSeed.identityPub, 'mainnet');

  const senderKeys = createLocalKeyProvider({ identityPriv: senderSeed.identityPriv });
  const prefix = 'inv-abc';
  const suffix = 'slot-42';
  const brc29Pub = senderKeys.derivePublicKey({
    securityLevel: 2,
    protocolName: '3241645161d8',
    keyId: `${prefix} ${suffix}`,
    counterparty: recvSeed.identityPub,
    forSelf: false,
  });
  const brc29Lock = consumer.p2pkhLockScript(consumer.hash160(brc29Pub).digest).script;
  const tx = buildFundingTx(0x09, [{ satoshis: 3000n, lockingScript: brc29Lock }]);
  const mined = sim.mineTx(tx.rawTx, 0xdd);

  const hdrs = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  await hdrs.syncFrom(sim.peer.headerSync);
  const store = new MemoryCasStore();
  const chain = createPeerChainProvider({ headerStore: hdrs, peer: sim.peer });
  const rt = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
    store,
    keys: createLocalKeyProvider({ identityPriv: recvSeed.identityPriv }),
    chain,
    headerStore: hdrs,
    keyScheme: KEY_SCHEMES.BRC157_V1,
    entropy: deterministicEntropy('99'.repeat(16)),
  });

  const atomicBeef = buildMinedAtomicBeef({ txid: tx.txid, rawTx: tx.rawTx, bumpBytes: mined.bumpBytes });
  await rt.receiveBrc29Payment({
    atomicBeef,
    derivationPrefix: prefix,
    derivationSuffix: suffix,
    senderIdentityKey: senderSeed.identityPub,
  });
  assert.equal(await rt.getBalance(), 3000n);

  // Export backup (captures BRC-29 sender metadata!), wipe store, recover into fresh runtime, and SPEND the BRC-29 output!
  const backup = await rt.exportBackup();
  assert.equal(backup.brc29Payments.length, 1);

  const freshRt = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
    store: new MemoryCasStore(),
    keys: createLocalKeyProvider({ identityPriv: recvSeed.identityPriv }),
    chain: createPeerChainProvider({ headerStore: hdrs, peer: sim.peer }),
    headerStore: hdrs,
    keyScheme: KEY_SCHEMES.BRC157_V1,
    entropy: deterministicEntropy('aa'.repeat(16)),
  });
  const rec = await freshRt.recoverFromChain({
    chainIndexer: sim.peer.chainIndexer,
    proofSource: sim.peer.proofSource,
    headerStore: hdrs,
    backup,
    force: true,
  });
  assert.equal(rec.scannedBrc29, 1);
  assert.equal(rec.recoveredOutputs.length, 1);
  assert.equal(rec.recoveredOutputs[0].role, 'brc29-payment');

  const spend = await freshRt.sendToAddress({ address: extAddr, amountSatoshis: 1500n });
  assert.ok(spend.txidHex.length === 64);
  assert.equal(spend.change, 3000n - 1500n - spend.fee);
}

/* === TEST 4: Delegated Companion Hardware Signer Custody (Receive -> Spend -> Restore -> Spend Change) === */
{
  const sim = createSimChain({ policySatPerKb: 100, policyMinOutput: 1n });
  const seed = generateMnemonicWallet({ keyScheme: KEY_SCHEMES.BRC75_V1, entropy: deterministicEntropy('ab'.repeat(16)) });
  const extAddr = pubKeyToP2pkhAddress(consumer.publicKeyFromPrivate(fromHex('00'.repeat(31) + '19')).publicKey, 'mainnet');

  const device = createCompanionSignerDevice({
    identityPriv: seed.identityPriv,
    maxFeeSatoshis: 1000n,
  });
  assert.throws(() => device.exportPrivateKey(), /forbidden by companion signer boundary/);

  const hdrs = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  const store = new MemoryCasStore();
  let recRef = null;
  const chain = createPeerChainProvider({
    headerStore: hdrs,
    peer: sim.peer,
    reconciler: { getProofPackage: (id) => recRef?.getProofPackage(id) ?? null },
  });
  const rt = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
    store,
    keys: createDelegatedKeyProvider(device),
    chain,
    headerStore: hdrs,
    keyScheme: seed.keyScheme,
    entropy: deterministicEntropy('cd'.repeat(16)),
  });
  const reconciler = new WalletReconciler({ runtime: rt, headerStore: hdrs, peer: sim.peer, store: new MemoryReconcilerStore() });
  recRef = reconciler;

  const addr0 = await rt.createReceiveAddress({ label: 'hw-deposit' });
  const funding = buildFundingTx(0x05, [{ satoshis: 4000n, lockingScript: addr0.lockingScript }]);
  sim.mineTx(funding.rawTx, 0xee);

  await reconciler.reconcileOnce();
  const inb = await reconciler.syncInboundOnce();
  assert.equal(inb.discovered.length, 1);
  assert.equal(await rt.getBalance(), 4000n);

  // Spend derived key through isolated companion device -> mine -> wipe host state -> restore -> spend change!
  const sent1 = await reconciler.sendToAddress({ address: extAddr, amountSatoshis: 1500n });
  sim.mineTx(sent1.signedTx, 0xef);
  await reconciler.reconcileOnce();
  assert.equal((await reconciler.getAction(sent1.txidHex)).status, 'completed');

  const backup = await rt.exportBackup();
  reconciler.close();

  // Wipe host store, keep companion device -> restore & spend change!
  const restoredRt = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
    store: new MemoryCasStore(),
    keys: createDelegatedKeyProvider(device),
    chain: createPeerChainProvider({ headerStore: hdrs, peer: sim.peer }),
    headerStore: hdrs,
    keyScheme: seed.keyScheme,
    entropy: deterministicEntropy('ef'.repeat(16)),
  });
  const rec = await restoredRt.recoverFromChain({
    chainIndexer: sim.peer.chainIndexer,
    proofSource: sim.peer.proofSource,
    headerStore: hdrs,
    backup,
    force: true,
  });
  assert.equal(rec.recoveredOutputs.length, 1);
  assert.equal(rec.recoveredOutputs[0].satoshis, sent1.change);

  const sent2 = await restoredRt.sendToAddress({ address: extAddr, amountSatoshis: 500n });
  assert.equal(sent2.change, sent1.change - 500n - sent2.fee);

  // Negative: wrong derivation passed directly to companion signInput fails closed with signer-key-mismatch
  const wrongSign = device.signInput({
    draftTx: sent2.signedTx,
    inputIndex: 0,
    sourceSatoshis: sent1.change,
    sourceLockingScript: addr0.lockingScript,
    derivation: { securityLevel: 2, protocolName: '3241645161d8', keyId: 'recv 999', counterparty: 'anyone' },
  });
  assert.equal(wrongSign.status, 'signer-key-mismatch');
}

/* === TEST 5: Pre-Spend getSpends Guard & browser.mjs Zero-Node-Import Parity === */
{
  const sim = createSimChain({ policySatPerKb: 100, policyMinOutput: 1n });
  const seed = generateMnemonicWallet({ keyScheme: KEY_SCHEMES.BRC75_V1, entropy: deterministicEntropy('fa'.repeat(16)) });
  const extAddr = pubKeyToP2pkhAddress(seed.identityPub, 'mainnet');

  const hdrs = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  const chain = createPeerChainProvider({ headerStore: hdrs, peer: sim.peer });
  const rt = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
    store: new MemoryCasStore(),
    keys: createLocalKeyProvider({ identityPriv: seed.identityPriv }),
    chain,
    headerStore: hdrs,
  });
  const addr0 = await rt.createReceiveAddress();
  const funding = buildFundingTx(0x0c, [{ satoshis: 2000n, lockingScript: addr0.lockingScript }]);
  sim.mineTx(funding.rawTx, 0xf1);
  const reconciler = new WalletReconciler({ runtime: rt, headerStore: hdrs, peer: sim.peer });
  await reconciler.reconcileOnce();
  await reconciler.syncInboundOnce();

  // Externally mark the UTXO as spent on chainIndexer -> sendToAddress MUST refuse before signing!
  sim.spendsByOutpoint.set(`${funding.txidHex}.0`, 'aa'.repeat(32));
  await assert.rejects(
    () => rt.sendToAddress({ address: extAddr, amountSatoshis: 1000n, chainIndexer: sim.peer.chainIndexer }),
    (e) => e instanceof WalletError && e.status === 'insufficient-funds',
  );
  reconciler.close();

  // Verify browser.mjs exposes all new M1 runtime APIs with zero node:* dependencies
  assert.equal(typeof browserEntry.generateMnemonicWallet, 'function');
  assert.equal(typeof browserEntry.deriveRootKeyFromMnemonic, 'function');
  assert.equal(typeof browserEntry.pubKeyToP2pkhAddress, 'function');
  assert.equal(typeof browserEntry.p2pkhAddressToLockingScript, 'function');
  assert.equal(typeof browserEntry.createPeerChainProvider, 'function');
  assert.equal(typeof browserEntry.buildMinedBeef, 'function');
}

/* === M4: Spend across BRC-29 and an unconfirmed BRC-155 change output === */
{
  const sim = createSimChain();
  const hdrs = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  // The trusted checkpoint and its verified descendants supply sparse SPV context.
  assert.equal(await hdrs.hasVerifiedMainnetHistory(), false);
  const lookup = hdrs.getCanonicalHeaders.bind(hdrs);
  let omitProofHeaders = false;
  hdrs.getCanonicalHeaders = (heights) => omitProofHeaders ? null : lookup(heights);

  const receiver = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '23') });
  const sender = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '24') });
  const externalAddress = pubKeyToP2pkhAddress(sender.fundingPub, 'mainnet');
  const store = new MemoryCasStore();
  const chain = createPeerChainProvider({ headerStore: hdrs, peer: sim.peer });
  let spendDuringSigning = null;
  const keys = {
    ...receiver,
    async signInput(options) {
      const signature = await receiver.signInput(options);
      if (spendDuringSigning) sim.spendsByOutpoint.set(spendDuringSigning, '44'.repeat(32));
      return signature;
    },
  };
  const runtime = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store, keys, chain, headerStore: hdrs, entropy: deterministicEntropy('ca'.repeat(16)) });
  const recv = await runtime.createReceiveAddress();
  const prefix = 'm4', suffix = 'brc29';
  const pub = sender.derivePublicKey({ securityLevel: 2, protocolName: '3241645161d8',
    keyId: prefix + ' ' + suffix, counterparty: receiver.identityPub, forSelf: false });
  const secondLock = consumer.p2pkhLockScript(consumer.hash160(pub).digest).script;

  const first = buildFundingTx(0x31, [{ satoshis: 5000n, lockingScript: recv.lockingScript }]);
  const second = buildFundingTx(0x32, [{ satoshis: 5000n, lockingScript: secondLock }]);
  const external = buildFundingTx(0x33, [{ satoshis: 20000n, lockingScript: recv.lockingScript }]);
  const firstProof = sim.mineTx(first.rawTx);
  const secondProof = sim.mineTx(second.rawTx, 0x92);
  const externalProof = sim.mineTx(external.rawTx, 0x93);
  await hdrs.syncFrom(sim.peer.headerSync);
  const atomicMined = (tx, proof) => buildMinedAtomicBeef({ txid: tx.txid, rawTx: tx.rawTx, bumpBytes: proof.bumpBytes });
  await runtime.internalizeDeposit({ atomicBeef: atomicMined(first, firstProof), index: recv.index });
  await runtime.receiveBrc29Payment({ atomicBeef: atomicMined(second, secondProof),
    derivationPrefix: prefix, derivationSuffix: suffix, senderIdentityKey: sender.identityPub });
  await runtime.internalizeDeposit({ atomicBeef: atomicMined(external, externalProof), index: recv.index });
  sim.spendsByOutpoint.set(external.txidHex + '.0', '44'.repeat(32));

  const parent = await runtime.sendToAddress({ reference: 'm4-parent', address: externalAddress,
    amountSatoshis: 500n, outpoint: { txidHex: first.txidHex, vout: 0 }, autoBroadcast: false });
  const inputBeef = concat(fromHex('0200beef01'), firstProof.bumpBytes, fromHex('020100'), first.rawTx,
    Uint8Array.of(0), parent.signedTx);
  const proof = consumer.encodeAtomicBeef(parent.txid, inputBeef);
  assert.equal(proof.status, 'ok');
  chain.rememberAtomicBeef(parent.txidHex, proof.atomicBeef);
  const payment = { address: externalAddress, amountSatoshis: 8000n, autoBroadcast: false };
  const snapshot = () => store.load();

  await assert.rejects(runtime.sendToAddress({ ...payment, reference: 'm4-confirmed-only', allowUnconfirmed: false }),
    { status: 'insufficient-funds' });
  omitProofHeaders = true;
  await assert.rejects(runtime.sendToAddress({ ...payment, reference: 'm4-absent-proof' }),
    { status: 'missing-dependency' });
  omitProofHeaders = false;

  const before = await snapshot();
  spendDuringSigning = second.txidHex + '.0';
  await assert.rejects(runtime.sendToAddress({ ...payment, reference: 'm4-racing-spend', allowUnconfirmed: true }),
    { status: 'outpoint-not-spendable' });
  assert.equal((await snapshot()).outbox.length, before.outbox.length);
  assert.equal(wallet.decodeWalletState((await snapshot()).stateBytes).outputs.filter((row) => row.status === 'reserved').length, 0);
  sim.spendsByOutpoint.delete(spendDuringSigning);
  spendDuringSigning = null;

  const commitCas = store.commitCas.bind(store);
  let finalConflict = true;
  store.commitCas = (version, state, outbox, metadata) => {
    if (finalConflict && outbox?.some((entry) => entry.kind === 'broadcast')) {
      finalConflict = false;
      commitCas(version, store.load().stateBytes);
    }
    return commitCas(version, state, outbox, metadata);
  };
  await assert.rejects(runtime.sendToAddress({
    ...payment, reference: 'm4-final-cas', reviewPayment: async () => true, includeAtomicBeef: true,
  }), { code: 'CAS_CONFLICT' });
  const afterConflict = await snapshot();
  assert.equal(afterConflict.outbox.length, before.outbox.length);
  assert.ok(wallet.decodeWalletState(afterConflict.stateBytes).outputs.every(({ status }) => status !== 'reserved'));
  store.commitCas = commitCas;

  const child = await runtime.sendToAddress({ ...payment, reference: 'm4-mixed' });
  const spent = consumer.txInputOutpoints(child.signedTx);
  assert.equal(spent.status, 'ok');
  assert.deepEqual(new Set(spent.outpoints.map((o) => toHex(o.txid) + '.' + o.vout)),
    new Set([parent.txidHex + '.' + parent.changeOutputIndex, second.txidHex + '.0']));
  assert.equal((await snapshot()).outbox.length, before.outbox.length + 1);

  const lateConflict = second.txidHex + '.0';
  sim.spendsByOutpoint.set(lateConflict, '55'.repeat(32));
  const reconciler = new WalletReconciler({ runtime, headerStore: hdrs, peer: sim.peer, store: new MemoryReconcilerStore() });
  try {
    await reconciler.broadcastPending();
    assert.equal(sim.rawTxs.has(child.txidHex), false);
    assert.equal((await snapshot()).outbox.find((item) => item.txidHex === child.txidHex).delivered, false);
    sim.spendsByOutpoint.set(lateConflict, child.txidHex);
    await reconciler.broadcastPending();
    assert.equal(sim.rawTxs.has(child.txidHex), true);
  } finally {
    reconciler.close();
  }
}

/* === M4: Verified spend observation survives restart and detaches on a reorg === */
{
  const sim = createSimChain();
  const fork = createSimChain();
  const headers = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  assert.equal(await headers.hasVerifiedMainnetHistory(), false);
  const keys = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '2a') });
  const chain = createPeerChainProvider({ headerStore: headers, peer: sim.peer });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bend-m4-reconcile-'));
  const filename = path.join(tmp, 'wallet.json');
  let runtime = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new FileCasStore(filename), keys, chain });
  const reconciler = new WalletReconciler({ runtime, headerStore: headers, peer: sim.peer, store: new MemoryReconcilerStore() });
  let receivingReconciler;
  try {
    const recv = await runtime.createReceiveAddress();
    const funding = buildFundingTx(0x6a, [{ satoshis: 9000n, lockingScript: recv.lockingScript }]);
    const fundingProof = sim.mineTx(funding.rawTx);
    fork.mineTx(funding.rawTx);
    await headers.syncFrom(sim.peer.headerSync);
    await runtime.internalizeDeposit({
      atomicBeef: buildMinedAtomicBeef({ ...funding, bumpBytes: fundingProof.bumpBytes }),
      index: recv.index,
    });
    assert.deepEqual(await runtime.getBalanceBreakdown(), { confirmed: 9000n, pending: 0n, total: 9000n });

    const snapshot = await runtime.store.load();
    const other = new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
      store: new MemoryCasStore(snapshot.stateBytes, snapshot.metadata), keys, chain,
    });
    const recipient = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '2b') });
    const receiving = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new MemoryCasStore(), keys: recipient, chain });
    receivingReconciler = new WalletReconciler({
      runtime: receiving, headerStore: headers, peer: sim.peer, store: new MemoryReconcilerStore(),
    });
    const inboundAddress = await receiving.createReceiveAddress();
    const externalPayment = await other.sendToAddress({
      address: inboundAddress.address,
      amountSatoshis: 5000n,
      autoBroadcast: false,
    });
    const pendingBeef = consumer.encodeAtomicBeef(externalPayment.txid,
      concat(fromHex('0200beef01'), fundingProof.bumpBytes, fromHex('020100'),
        funding.rawTx, Uint8Array.of(0), externalPayment.signedTx));
    assert.equal(pendingBeef.status, 'ok');
    const recipientVout = parseTxInputsAndOutputs(externalPayment.signedTx).outputs.find((output) =>
      toHex(output.script) === toHex(inboundAddress.lockingScript)).vout;
    sim.peer.proofSource.getBeef = (txid) => txid === externalPayment.txidHex ? pendingBeef.atomicBeef : null;
    const originalGetUtxos = sim.peer.chainIndexer.getUtxosByScriptHash;
    sim.peer.chainIndexer.getUtxosByScriptHash = (address) => address === inboundAddress.address
      ? [{ txidHex: externalPayment.txidHex, vout: recipientVout }]
      : originalGetUtxos(address);

    const inbound = await receivingReconciler.syncInboundOnce();
    assert.deepEqual(inbound.errors, []);
    assert.equal(inbound.discovered[0].blockHeight, null);
    assert.deepEqual(await receiving.getBalanceBreakdown(), { confirmed: 0n, pending: 5000n, total: 5000n });

    const outpoint = funding.txidHex + '.0';
    sim.spendsByOutpoint.set(outpoint, externalPayment.txidHex);
    await reconciler.reconcileOnce({ broadcast: false });
    assert.equal(await runtime.getBalance(), 9000n);

    const mined = sim.mineTx(externalPayment.signedTx);
    const observed = await reconciler.reconcileOnce({ broadcast: false });
    assert.deepEqual(observed.spendReconciliation.observed, [mined.txidHex]);
    await receivingReconciler.reconcileOnce({ broadcast: false });
    assert.deepEqual(await receiving.getBalanceBreakdown(), { confirmed: 5000n, pending: 0n, total: 5000n });
    sim.spendsByOutpoint.clear();
    runtime = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new FileCasStore(filename), keys, chain });
    assert.equal(await runtime.getBalance(), 0n);
    await assert.rejects(runtime.checkBroadcastInputs(externalPayment.signedTx, '01'.repeat(32)),
      { status: 'outpoint-not-spendable' });
    assert.equal(wallet.decodeWalletState((await runtime.store.load()).stateBytes).outputs[0].chainSpend.height, mined.height);

    // Longer fork retains the funding block and excludes the spender.
    fork.mineTx(buildFundingTx(0x6b, [{ satoshis: 1n, lockingScript: recv.lockingScript }]).rawTx);
    fork.mineTx(buildFundingTx(0x6c, [{ satoshis: 1n, lockingScript: recv.lockingScript }]).rawTx);
    const reorg = await headers.syncFrom(fork.peer.headerSync);
    assert.equal(reorg.reorgs[0].commonAncestorHeight, fundingProof.height);
    assert.deepEqual(await runtime.getBalanceBreakdown(), { confirmed: 9000n, pending: 0n, total: 9000n });
    assert.equal(wallet.decodeWalletState((await runtime.store.load()).stateBytes).outputs[0].chainSpend, undefined);
    assert.deepEqual(await receiving.getBalanceBreakdown(), { confirmed: 0n, pending: 5000n, total: 5000n });
    assert.deepEqual((await receiving.listReceiveAddresses())[0].seen, []);
    receivingReconciler.peer = fork.peer;
    assert.deepEqual((await receivingReconciler.discover()).discovered, []);
    const remined = fork.mineTx(externalPayment.signedTx);
    await headers.syncFrom(fork.peer.headerSync);
    const rediscovered = await receivingReconciler.discover();
    assert.deepEqual(rediscovered.errors, []);
    assert.deepEqual(rediscovered.discovered.map(({ blockHeight }) => blockHeight), [remined.height]);
    assert.deepEqual(await receiving.getBalanceBreakdown(), { confirmed: 5000n, pending: 0n, total: 5000n });
    assert.equal(wallet.decodeWalletState((await receiving.store.load()).stateBytes).outputs.length, 1);
    const receivePoint = externalPayment.txidHex + '.' + recipientVout;
    const check = (id, condition, detail = '') => {
      const line = `${condition ? 'PASS' : 'FAIL'} ${id}${detail ? ' ' + detail : ''}`;
      console.log(line);
      assert.ok(condition, line);
    };
    const balanceBeforeUnsee = await receiving.getBalance();
    // A second known mark gives the bypass control an unrelated entry to
    // corrupt while the selected mark is removed correctly.
    const secondAddress = await receiving.createReceiveAddress();
    const seeded = await receiving.store.load();
    const seededRegistry = structuredClone(seeded.metadata.registry);
    const secondPoint = 'ab'.repeat(32) + '.0';
    seededRegistry.receiveEntries.find((row) => row.index === secondAddress.index).seen.push(secondPoint);
    await receiving.store.commitCas(seeded.version, seeded.stateBytes, [],
      { ...seeded.metadata, registry: seededRegistry });
    const controlledVersion = (await receiving.store.load()).version;

    const runUnsee = async (mode) => {
      const calls = [];
      const bridge = {
        receiveUnsee(request) {
          if (mode === 'disabled') {
            calls.push({ mode, index: String(request.index), status: 'disabled' });
            throw new Error('receiveUnsee disabled by the test seam');
          }
          const real = wallet.receiveUnsee(request);
          let final = real;
          if (real.status === 'ok' && mode === 'altered') {
            final = { status: 'ok', state: request.state };
          } else if (real.status === 'ok' && mode === 'bypass') {
            const decoded = wallet.decodeReceiptState(real.state);
            const entries = decoded.entries.map((row) => row.index === BigInt(secondAddress.index)
              ? { ...row, seen: row.seen.slice(0, -1) }
              : row);
            final = { status: 'ok', state: wallet.receiptStateBytes({ nextIndex: decoded.nextIndex, entries }) };
          }
          calls.push({
            mode, index: String(request.index), status: real.status,
            input: toHex(request.state), output: final.status === 'ok' ? toHex(final.state) : null,
          });
          return final;
        },
      };
      const seam = new WalletReconciler({
        runtime: receiving, headerStore: headers, peer: fork.peer,
        store: new MemoryReconcilerStore(), receiveBridge: bridge,
      });
      try {
        try {
          return { value: await seam.unsee(inboundAddress.index, receivePoint), error: null, calls };
        } catch (error) {
          return { value: null, error, calls };
        }
      } finally {
        await seam.close();
      }
    };

    // Op 60 altered result: the host returns the input bytes unchanged for a
    // selected known mark. The runtime must refuse and adopt nothing.
    const altered = await runUnsee('altered');
    check('i04-unsee-altered-returned-unchanged', altered.calls[0]?.input === altered.calls[0]?.output);
    check('i04-unsee-altered-refused', altered.error?.status === 'invalid-format', altered.error?.message);
    let unseeDoc = await receiving.store.load();
    check('i04-unsee-altered-no-adoption', unseeDoc.version === controlledVersion &&
      (await receiving.listReceiveAddresses()).find((row) => row.index === inboundAddress.index)
        .seen.includes(receivePoint));

    // Op 60 bypass: the selected mark is removed correctly but an unrelated
    // entry's mark is corrupted. The runtime must still refuse.
    const bypass = await runUnsee('bypass');
    check('i04-unsee-bypass-refused', bypass.error?.status === 'invalid-format', bypass.error?.message);
    unseeDoc = await receiving.store.load();
    check('i04-unsee-bypass-no-adoption', unseeDoc.version === controlledVersion &&
      (await receiving.listReceiveAddresses()).find((row) => row.index === secondAddress.index)
        .seen.includes(secondPoint));

    const disabled = await runUnsee('disabled');
    check('i04-unsee-disabled-refused', /disabled/.test(disabled.error?.message ?? ''), disabled.error?.message);
    check('i04-unsee-disabled-no-adoption', (await receiving.store.load()).version === controlledVersion);

    // Real op 60: reverse only the selected mark, keep the unrelated mark and
    // the balance, then reverify redelivery.
    check('i04-unsee-real-removes-mark',
      await receivingReconciler.unsee(inboundAddress.index, receivePoint) === true);
    check('i04-unsee-real-balance-unchanged', await receiving.getBalance() === balanceBeforeUnsee);
    check('i04-unsee-real-adopted', (await receiving.store.load()).version === controlledVersion + 1);
    check('i04-unsee-unrelated-mark-preserved',
      (await receiving.listReceiveAddresses()).find((row) => row.index === secondAddress.index)
        .seen.includes(secondPoint));
    check('i04-unsee-duplicate-noop',
      await receivingReconciler.unsee(inboundAddress.index, receivePoint) === false);
    check('i04-unsee-duplicate-version', (await receiving.store.load()).version === controlledVersion + 1);
    const redelivered = await receivingReconciler.discover();
    check('i04-unsee-redelivery-reverified', redelivered.errors.length === 0 &&
      (await receiving.listReceiveAddresses()).find((row) => row.index === inboundAddress.index)
        .seen.includes(receivePoint) &&
      await receiving.getBalance() === balanceBeforeUnsee);
  } finally {
    reconciler.close();
    receivingReconciler?.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

/* === M4: Split one proved output, consolidate the fresh outputs, sweep the result === */
{
  const sim = createSimChain({ policySatPerKb: 1001 });
  const headers = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  const chain = createPeerChainProvider({ headerStore: headers, peer: sim.peer });
  const device = createCompanionSignerDevice({ identityPriv: fromHex('00'.repeat(31) + '3a') });
  const keys = createDelegatedKeyProvider(device);
  const store = new MemoryCasStore();
  const origin = 'wallet://distribution-test';
  let approvals = [];
  const approval = {
    authorize(request) {
      approvals.push(request);
      return request.origin === origin ? 'authorized' : 'denied';
    },
  };
  const newRuntime = () => new WalletRuntime({ store, keys, chain, approval, defaultOrigin: origin });
  let runtime = newRuntime();
  const deposit = await runtime.createReceiveAddress();
  const funding = buildFundingTx(0x7a, [{ satoshis: 12001n, lockingScript: deposit.lockingScript }]);
  const mined = sim.mineTx(funding.rawTx);
  await headers.syncFrom(sim.peer.headerSync);
  await runtime.internalizeDeposit({
    atomicBeef: buildMinedAtomicBeef({ ...funding, bumpBytes: mined.bumpBytes }), index: deposit.index,
  });
  const fundingOutpoint = { txidHex: funding.txidHex, vout: 0 };
  const before = store.load();
  await assert.rejects(runtime.consolidate({ autoBroadcast: false }), { status: 'bad-argument' });
  await assert.rejects(runtime.split({ outpoint: fundingOutpoint, count: 3, minOutputSatoshis: 5000n }),
    { status: 'insufficient-funds' });
  assert.equal(store.load().version, before.version);

  const split = await runtime.split({ outpoint: fundingOutpoint, count: 3, autoBroadcast: false });
  assert.equal(approvals.at(-1).satoshis, 12001n);
  assert.equal(split.inputCount, 1);
  assert.equal(split.outputSatoshis + split.fee, 12001n);
  assert.equal(split.outputs.length, 3);
  assert.equal(new Set(split.outputs.map((output) => output.address)).size, 3);
  assert.equal(split.outputs.reduce((total, output) => total + output.satoshis, 0n), split.outputSatoshis);
  assert.deepEqual(split.outputs.map((output, index) => output.satoshis - BigInt(index < Number(split.outputSatoshis % 3n))),
    Array(3).fill(split.outputSatoshis / 3n));
  sim.mineTx(split.signedTx);
  await headers.syncFrom(sim.peer.headerSync);

  // Fresh runtime must use the persisted derivations to sign all split inputs.
  runtime = newRuntime();
  const consolidated = await runtime.consolidate({ basket: 'change', autoBroadcast: false });
  assert.equal(consolidated.inputCount, 3);
  assert.equal(consolidated.outputSatoshis + consolidated.fee, split.outputSatoshis);
  assert.equal(consolidated.outputs.length, 1);
  assert.equal(consolidated.outputs[0].derivationIndex, split.outputs[2].derivationIndex + 1);
  sim.mineTx(consolidated.signedTx);
  await headers.syncFrom(sim.peer.headerSync);

  const external = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '3b') });
  const address = pubKeyToP2pkhAddress(external.fundingPub, 'mainnet');
  const swept = await runtime.sweep({ address, autoBroadcast: false });
  assert.equal(swept.inputCount, 1);
  assert.equal(swept.outputSatoshis + swept.fee, consolidated.outputSatoshis);
  assert.deepEqual(swept.outputs, []);
  assert.equal(swept.recipientAddress, address);
  const [sweepOutput] = parseTxInputsAndOutputs(swept.signedTx).outputs;
  assert.equal(lockingScriptToP2pkhAddress(sweepOutput.script, 'mainnet'), address);
  assert.equal(await runtime.getBalance(), 0n);
  assert.equal(store.load().outbox.length, 3);
}

/* === M4: Finite protected funding, restart, early revoke, and proved reclaim === */
{
  const sim = createSimChain({ policySatPerKb: 1000 });
  const headers = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  const custody = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '4a') });
  const requests = [];
  const keys = {
    ...custody,
    signInput(request) {
      requests.push(request);
      return custody.signInput(request);
    },
  };
  const intervalMs = 60000;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bend-protected-'));
  const pathToWallet = path.join(tmp, 'wallet.json');
  const sentByWallet = [];
  let mineNext = true;
  let queuedOnly = false;
  let failOnce = false;
  let loseResponseFor;
  let intercept;
  const broadcast = sim.peer.broadcaster.broadcast;
  sim.peer.broadcaster.broadcast = async (tx) => {
    sentByWallet.push(toHex(consumer.hash256(tx).digest));
    if (intercept?.txid === sentByWallet.at(-1)) return intercept.submit();
    if (failOnce) {
      failOnce = false;
      throw new Error('processor connection lost');
    }
    if (queuedOnly) return { accepted: true, txidHex: sentByWallet.at(-1), status: 'unproven', rawStatus: 'QUEUED' };
    if (sentByWallet.at(-1) === loseResponseFor) {
      loseResponseFor = undefined;
      throw new Error('child submission response lost');
    }
    const response = broadcast(tx);
    if (mineNext) {
      mineNext = false;
      sim.mineTx(tx);
      await headers.syncFrom(sim.peer.headerSync);
    }
    return response;
  };
  const chain = createPeerChainProvider({ headerStore: headers, peer: sim.peer });
  const open = () => new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new FileCasStore(pathToWallet), keys, chain });
  let runtime = open();
  let stop = runtime.startProtectedPaymentMonitor({ intervalMs });
  try {
    const receive = await runtime.createReceiveAddress();
    const initial = buildFundingTx(0x7b, [{ satoshis: 12001n, lockingScript: receive.lockingScript }]);
    const mined = sim.mineTx(initial.rawTx);
    await headers.syncFrom(sim.peer.headerSync);
    await runtime.internalizeDeposit({
      atomicBeef: buildMinedAtomicBeef({ ...initial, bumpBytes: mined.bumpBytes }), index: receive.index,
    });
    const recipient = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '4b') });
    const address = pubKeyToP2pkhAddress(recipient.fundingPub, 'mainnet');
    const root = await runtime.createProtectedPayment({
      address, amountSatoshis: 600n, reference: 'finite-root', label: 'p nosend expiry seconds 300', peer: sim.peer,
    });
    assert.equal(sentByWallet.length, 1);
    assert.equal(sim.rawTxs.has(root.txidHex), false);
    const checked = await chain.getSpvOptions('atomic', { beefBytes: root.atomicBeef });
    assert.equal(consumer.verifySpvAtHeights(root.atomicBeef, { ...checked, headers: checked.canonicalHeaders }).status, 'ok');
    stop();

    runtime = open();
    stop = runtime.startProtectedPaymentMonitor({ intervalMs });
    const balance = await runtime.getBalance();
    assert.equal((await runtime.reconcileProtectedPayments())[0].directive, 'hold');
    assert.equal((await runtime.abortProtectedPayment('finite-root')).directive, 'submit-reclaim');
    assert.equal(sentByWallet.length, 2);
    const reclaimId = sentByWallet[1];
    assert.notEqual(root.txidHex, reclaimId);
    assert.equal(await runtime.getBalance(), balance);
    const reclaimTx = sim.rawTxs.get(reclaimId);
    const proved = sim.mineTx(reclaimTx);
    await headers.syncFrom(sim.peer.headerSync);
    assert.equal((await runtime.reconcileProtectedPayments())[0].directive, 'reclaim-won');
    assert.equal(await runtime.getBalance(), balance + 600n);
    const credited = wallet.decodeWalletState((await runtime.store.load()).stateBytes).outputs.find((row) => toHex(row.txid) === reclaimId);
    assert.equal(credited.confirmation.height, proved.height);
    assert.equal(sentByWallet.length, 2);

    mineNext = true;
    const deadline = await headers.getHeight() + 2n;
    const expiring = await runtime.createProtectedPayment({
      address, amountSatoshis: 500n, reference: 'height-expiry',
      label: `p nosend expiry blockheight ${deadline}`, peer: sim.peer,
    });
    const expiryReport = async () => (await runtime.reconcileProtectedPayments())
      .find((result) => result.reference === 'height-expiry');
    assert.equal((await expiryReport()).directive, 'hold');
    assert.equal(sentByWallet.length, 3);
    sim.mineTx(buildFundingTx(0x7c, [{ satoshis: 1n, lockingScript: receive.lockingScript }]).rawTx);
    await headers.syncFrom(sim.peer.headerSync);
    assert.equal(await headers.getHeight(), expiring.deadline);
    failOnce = true;
    assert.equal((await expiryReport()).error, 'protected-monitor-failed');
    assert.equal((await expiryReport()).directive, 'submit-reclaim');
    assert.equal(sentByWallet.length, 5);
    assert.equal(sentByWallet[3], sentByWallet[4]);
    assert.equal(sim.rawTxs.has(expiring.txidHex), false);
    const beforeProof = await runtime.getBalance();
    sim.mineTx(sim.rawTxs.get(sentByWallet[4]));
    await headers.syncFrom(sim.peer.headerSync);
    assert.equal((await expiryReport()).directive, 'reclaim-won');
    assert.equal(await runtime.getBalance(), beforeProof + 500n);

    mineNext = true;
    const signedBefore = requests.length;
    const prepared = await runtime.prepareProtectedPayment({
      address, amountSatoshis: 450n, reference: 'sign-after-restart', label: 'p nosend expiry seconds 300', peer: sim.peer,
    });
    assert.equal(prepared.signableTransaction[41], 0);
    assert.equal(requests.slice(signedBefore).some((request) =>
      toHex(request.draftTx) === toHex(prepared.signableTransaction)), false);
    const submittedBeforeSign = sentByWallet.length;
    const initialSync = await runtime.exportProtectedSync({ references: [prepared.reference] });
    const replica = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new FileCasStore(path.join(tmp, 'independent.json')), keys, chain });
    const fork = await runtime.exportBackup({ includeProtectedState: true });
    await replica.restoreBackup(fork);
    assert.equal((await replica.abortProtectedPayment(prepared.reference)).phase, 'cancelled');
    await assert.rejects(runtime.issueProtectedLifecycle({ reference: prepared.reference }), { status: 'bad-argument' });
    stop();
    runtime = open();
    stop = runtime.startProtectedPaymentMonitor({ intervalMs });
    await assert.rejects(runtime.signProtectedPayment({ reference: prepared.reference, noSend: false }), { status: 'bad-argument' });
    await assert.rejects(runtime.signProtectedPayment({ reference: prepared.reference, sendWith: ['irrelevant'] }), { status: 'bad-argument' });
    const signed = await runtime.signProtectedPayment({ reference: prepared.reference });
    assert.equal(signed.deadline, prepared.deadline);
    const signedSync = await runtime.exportProtectedSync({ references: [signed.reference] });
    const newReplica = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new FileCasStore(path.join(tmp, 'new-replica.json')), keys, chain });
    assert.deepEqual(await newReplica.mergeProtectedSync({ envelope: signedSync }), { references: [signed.reference] });
    assert.equal(await newReplica.getBalance(), 0n);
    await replica.mergeProtectedSync({ envelope: signedSync });
    await replica.mergeProtectedSync({ envelope: initialSync });
    const synced = (await replica.store.load()).metadata.protectedPayments177[signed.reference];
    const syncedRecord = wallet.decodeProtectedPayment(fromHex(synced.recordHex));
    assert.equal(syncedRecord.phase, 'revoking');
    assert.deepEqual(syncedRecord.rootTx, signed.signedTx);
    assert.equal(syncedRecord.deadline, signed.deadline);
    const damaged = signedSync.slice();
    damaged[damaged.length - 1] ^= 1;
    const unchanged = await replica.store.load();
    await assert.rejects(replica.mergeProtectedSync({ envelope: damaged }));
    assert.equal((await replica.store.load()).version, unchanged.version);
    await assert.rejects(runtime.mergeProtectedSync({ envelope: signedSync }), { status: 'invalid-transition' });
    const lifecycle = await runtime.issueProtectedLifecycle({ reference: signed.reference });
    assert.equal(lifecycle.statement.rootTXID, toHex(fromHex(signed.txidHex).reverse()));
    assert.equal(lifecycle.statement.value, Number(signed.deadline));
    assert.deepEqual(await runtime.issueProtectedLifecycle({ reference: signed.reference }), lifecycle);
    await assert.rejects(runtime.issueProtectedLifecycle({ reference: signed.reference, origin: 'other-origin' }), { status: 'permission-denied' });
    assert.equal(requests.filter((request) => toHex(request.draftTx) === toHex(prepared.signableTransaction)).length, 1);
    assert.equal(sentByWallet.length, submittedBeforeSign);
    const signedSpv = await chain.getSpvOptions('atomic', { beefBytes: signed.atomicBeef });
    assert.equal(consumer.verifySpvAtHeights(signed.atomicBeef, { ...signedSpv, headers: signedSpv.canonicalHeaders }).status, 'ok');
    await assert.rejects(runtime.signProtectedPayment({ reference: prepared.reference }), { status: 'invalid-transition' });

    mineNext = true;
    const unsignedHeight = (await headers.getHeight()) + 2n;
    const unsigned = await runtime.prepareProtectedPayment({
      address, amountSatoshis: 400n, reference: 'unused-draft', label: `p nosend expiry blockheight ${unsignedHeight}`, peer: sim.peer,
    });
    const restrictedBalance = await runtime.getBalance();
    const beforeUnsignedExpiry = sentByWallet.length;
    sim.mineTx(buildFundingTx(0x7d, [{ satoshis: 1n, lockingScript: receive.lockingScript }]).rawTx);
    await headers.syncFrom(sim.peer.headerSync);
    assert.equal(await headers.getHeight(), unsigned.deadline);
    const released = (await runtime.reconcileProtectedPayments()).find((item) => item.reference === unsigned.reference);
    assert.equal(released.directive, 'anchor-released');
    assert.equal(await runtime.getBalance(), restrictedBalance + 592n);
    await assert.rejects(runtime.signProtectedPayment({ reference: unsigned.reference }), { status: 'invalid-transition' });
    assert.equal(sentByWallet.length, beforeUnsignedExpiry);
    assert.equal(requests.some((request) => toHex(request.draftTx) === toHex(unsigned.signableTransaction)), false);

    const beforePublication = sentByWallet.length;
    await assert.rejects(runtime.publishProtectedPayments({ sendWith: [signed.txidHex, '11'.repeat(32)] }), { status: 'permission-denied' });
    await assert.rejects(runtime.publishProtectedPayments({ sendWith: [signed.txidHex], origin: 'another-origin' }), { status: 'permission-denied' });
    assert.equal(sentByWallet.length, beforePublication);
    assert.deepEqual(await runtime.publishProtectedPayments({ sendWith: [signed.txidHex], delayed: true }), {
      sendWithResults: [{ txidHex: signed.txidHex, status: 'queued' }],
    });
    assert.equal(sentByWallet.length, beforePublication);
    stop();
    runtime = open();
    stop = runtime.startProtectedPaymentMonitor({ intervalMs });
    failOnce = true;
    const failedReport = (await runtime.reconcileProtectedPayments()).find((item) => item.reference === signed.reference);
    assert.equal(failedReport.phase, 'publishing');
    assert.equal(sentByWallet.length, beforePublication + 1);
    assert.equal((await runtime.abortProtectedPayment(signed.reference)).directive, 'hold');
    assert.equal(sentByWallet.length, beforePublication + 1);
    broadcast(signed.signedTx);
    const acceptedReport = (await runtime.reconcileProtectedPayments()).find((item) => item.reference === signed.reference);
    assert.equal(acceptedReport.phase, 'root-observed');
    assert.equal(sentByWallet.length, beforePublication + 1);

    mineNext = true;
    const batchRoot = await runtime.createProtectedPayment({
      address, amountSatoshis: 600n, reference: 'batch-root', label: 'p nosend expiry seconds 300', batch: true,
    });
    const source = parseTxInputsAndOutputs(batchRoot.signedTx).outputs[0];
    const rootId = fromHex(batchRoot.txidHex);
    const childDraft = concat(u32le(2), new Uint8Array([1]), rootId, u32le(0), new Uint8Array([0]),
      u32le(0xffffffff), new Uint8Array([1]), u64le(400n), encodeVarInt(source.script.length), source.script, u32le(0));
    const childSig = recipient.signInput({
      draftTx: childDraft, inputIndex: 0, sourceSatoshis: source.satoshis, sourceLockingScript: source.script,
    });
    assert.equal(childSig.status, 'ok');
    const child = concat(childDraft.slice(0, 41), encodeVarInt(childSig.unlockingScript.length),
      childSig.unlockingScript, childDraft.slice(42));
    const childId = toHex(consumer.hash256(child).digest);
    const batchBefore = sentByWallet.length;
    const batch = await runtime.retainProtectedBatch({
      reference: 'finite-batch', roots: ['batch-root'], children: [child], beef: batchRoot.atomicBeef.slice(36),
    });
    assert.deepEqual(batch.txids, [childId]);
    await assert.rejects(runtime.publishProtectedBatch({ reference: batch.reference, sendWith: [childId, '22'.repeat(32)] }),
      { status: 'invalid-format' });
    assert.equal(sentByWallet.length, batchBefore);
    const batchReplica = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new FileCasStore(path.join(tmp, 'batch-replica.json')), keys, chain });
    await batchReplica.restoreBackup(await runtime.exportBackup({ includeProtectedState: true }));
    const concurrent = open();
    const stopConcurrent = concurrent.startProtectedPaymentMonitor({ intervalMs });
    try {
      const queue = { reference: batch.reference, sendWith: [childId], delayed: true };
      const attempts = await Promise.allSettled([runtime.publishProtectedBatch(queue), concurrent.publishProtectedBatch(queue)]);
      assert.equal(attempts.filter(({ status }) => status === 'fulfilled').length, 1);
    } finally {
      stopConcurrent();
    }
    stop();
    const syncBatch = { references: ['batch-root'] };
    const queuedBatch = await runtime.exportProtectedSync(syncBatch);
    await batchReplica.mergeProtectedSync({ envelope: queuedBatch });
    const resultAt = async (target) => (await target.store.load()).metadata.protectedBatches177[batch.reference].intent.results[childId];
    assert.equal(await resultAt(batchReplica), 'queued');

    runtime = open();
    stop = runtime.startProtectedPaymentMonitor({ intervalMs });
    const childSource = batchRoot.txidHex + '.0';
    sim.spendsByOutpoint.set(childSource, 'aa'.repeat(32));
    const blocked = (await runtime.reconcileProtectedPayments()).find(({ reference }) => reference === batch.reference);
    assert.equal(blocked.error, 'outpoint-not-spendable');
    assert.equal(sentByWallet.length, batchBefore);
    sim.spendsByOutpoint.delete(childSource);
    loseResponseFor = childId;
    await runtime.reconcileProtectedPayments();
    assert.deepEqual(sentByWallet.slice(batchBefore), [batchRoot.txidHex, childId]);
    assert.equal(await resultAt(runtime), 'uncertain');
    stop();
    const attemptedBatch = await runtime.exportProtectedSync(syncBatch);
    await batchReplica.mergeProtectedSync({ envelope: attemptedBatch });
    await batchReplica.mergeProtectedSync({ envelope: queuedBatch });
    assert.equal(await resultAt(batchReplica), 'uncertain');
    const stopBatchReplica = batchReplica.startProtectedPaymentMonitor({ intervalMs });
    try {
      await batchReplica.reconcileProtectedPayments();
      assert.equal(await resultAt(batchReplica), 'uncertain');
      assert.equal(sentByWallet.length, batchBefore + 2);
      broadcast(child);
      await batchReplica.reconcileProtectedPayments();
      assert.equal(await resultAt(batchReplica), 'accepted');
    } finally {
      stopBatchReplica();
    }
    await runtime.mergeProtectedSync({ envelope: await batchReplica.exportProtectedSync(syncBatch) });
    await runtime.mergeProtectedSync({ envelope: attemptedBatch });
    assert.equal(await resultAt(runtime), 'accepted');
    assert.equal(sentByWallet.length, batchBefore + 2);
    stop = runtime.startProtectedPaymentMonitor({ intervalMs });
    assert.equal(Object.hasOwn(await runtime.exportBackup(), 'protectedState'), false);
    const backup = await runtime.exportBackup({ includeProtectedState: true });
    const restored = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new FileCasStore(path.join(tmp, 'restored.json')), keys, chain });
    await assert.rejects(runtime.restoreBackup(backup, { force: true }), { status: 'invalid-transition' });
    await restored.restoreBackup(JSON.parse(JSON.stringify(backup)));
    const restoredSnapshot = await restored.store.load();
    const currentSnapshot = await runtime.store.load();
    assert.deepEqual(restoredSnapshot.stateBytes, currentSnapshot.stateBytes);
    assert.deepEqual(restoredSnapshot.metadata.protectedPayments177, currentSnapshot.metadata.protectedPayments177);
    assert.deepEqual(restoredSnapshot.metadata.protectedBatches177, currentSnapshot.metadata.protectedBatches177);

    queuedOnly = true;
    await assert.rejects(runtime.createProtectedPayment({
      address, amountSatoshis: 600n, reference: 'queued-funding', label: 'p nosend expiry seconds 300',
    }), { status: 'missing-dependency' });
    assert.deepEqual(Object.keys((await runtime.store.load()).metadata.protectedPayments177), ['finite-root', 'height-expiry', 'sign-after-restart', 'unused-draft', 'batch-root']);

    stop();
    const protectedAuthorityStore = new MemoryCasStore();
    const fencedRuntime = (file) => new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new FileCasStore(file), keys, chain, protectedAuthorityStore });
    runtime = fencedRuntime(pathToWallet);
    stop = runtime.startProtectedPaymentMonitor({ intervalMs });
    queuedOnly = false;
    const fenceAddress = await runtime.createReceiveAddress();
    const fenceDeposit = buildFundingTx(0x7e, [{ satoshis: 5100n, lockingScript: fenceAddress.lockingScript }]);
    const fenceProof = sim.mineTx(fenceDeposit.rawTx);
    await headers.syncFrom(sim.peer.headerSync);
    await runtime.internalizeDeposit({
      atomicBeef: buildMinedAtomicBeef({ ...fenceDeposit, bumpBytes: fenceProof.bumpBytes }), index: fenceAddress.index,
    });
    mineNext = true;
    const fencedRoot = await runtime.createProtectedPayment({
      address, amountSatoshis: 510n, reference: 'shared-fence', label: 'p nosend expiry seconds 300',
    });
    const competingWriter = fencedRuntime(path.join(tmp, 'fenced-replica.json'));
    await competingWriter.restoreBackup(await runtime.exportBackup({ includeProtectedState: true }));
    const stopFenceReplica = competingWriter.startProtectedPaymentMonitor({ intervalMs });
    const rootReachedProcessor = Promise.withResolvers();
    const rootResponse = Promise.withResolvers();
    const fenceBefore = sentByWallet.length;
    intercept = {
      txid: fencedRoot.txidHex,
      submit() {
        rootReachedProcessor.resolve();
        return rootResponse.promise;
      },
    };
    try {
      const send = runtime.publishProtectedPayments({ sendWith: [fencedRoot.txidHex] });
      await Promise.race([rootReachedProcessor.promise, send.then(() => {
        throw new Error('protected root never reached the processor');
      })]);
      assert.equal((await competingWriter.abortProtectedPayment(fencedRoot.reference)).directive, 'hold');
      assert.deepEqual(sentByWallet.slice(fenceBefore), [fencedRoot.txidHex]);
      rootResponse.resolve({ txidHex: fencedRoot.txidHex, accepted: false, rawStatus: 'REJECTED' });
      assert.equal((await send).sendWithResults[0].status, 'rejected');
      const revoke = await Promise.all([
        runtime.abortProtectedPayment(fencedRoot.reference),
        competingWriter.abortProtectedPayment(fencedRoot.reference),
      ]);
      assert.deepEqual(revoke.map(({ directive }) => directive).sort(), ['hold', 'submit-reclaim']);
      assert.equal(sentByWallet.length, fenceBefore + 2);
      const coordinatedReclaimId = sentByWallet.at(-1);
      assert.notEqual(coordinatedReclaimId, fencedRoot.txidHex);
      const coordinatedReclaim = sim.rawTxs.get(coordinatedReclaimId);
      const reclaimed = sim.mineTx(coordinatedReclaim);
      await headers.syncFrom(sim.peer.headerSync);
      assert.equal((await runtime.reconcileProtectedPayments())
        .find(({ reference }) => reference === fencedRoot.reference).directive, 'reclaim-won');
      assert.equal((await competingWriter.reconcileProtectedPayments())
        .find(({ reference }) => reference === fencedRoot.reference).directive, 'reclaim-won');
      assert.equal(sentByWallet.length, fenceBefore + 2);

      sim.detachTip(coordinatedReclaimId);
      sim.mineTx(buildFundingTx(0x7f, [{ satoshis: 2n, lockingScript: fenceAddress.lockingScript }]).rawTx);
      sim.mineTx(buildFundingTx(0x80, [{ satoshis: 3n, lockingScript: fenceAddress.lockingScript }]).rawTx);
      const branch = await headers.syncFrom(sim.peer.headerSync);
      assert.equal(branch.reorgs[0].commonAncestorHeight, reclaimed.height - 1n);
      const [retryOne, retryTwo] = await Promise.all([
        runtime.abortProtectedPayment(fencedRoot.reference),
        competingWriter.abortProtectedPayment(fencedRoot.reference),
      ]);
      assert.deepEqual([retryOne.directive, retryTwo.directive].sort(), ['hold', 'submit-reclaim']);
      assert.deepEqual(sentByWallet.slice(fenceBefore), [fencedRoot.txidHex, coordinatedReclaimId, coordinatedReclaimId]);
      assert.equal((await runtime.abortProtectedPayment(fencedRoot.reference)).directive, 'hold');
      assert.equal(sentByWallet.length, fenceBefore + 3);
    } finally {
      rootResponse.resolve({ txidHex: fencedRoot.txidHex, rawStatus: 'REJECTED' });
      stopFenceReplica();
      intercept = undefined;
    }
  } finally {
    stop();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

/* === BRC-177: Separate wallets authenticate and extend a protected graph === */
{
  const sim = createSimChain({ policySatPerKb: 1000 });
  const headers = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  const chain = createPeerChainProvider({ headerStore: headers, peer: sim.peer });
  const senderKeys = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '55') });
  const recipientKeys = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '56') });
  const onwardKeys = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '57') });
  const trustSender = ({ signer }) => toHex(signer) === toHex(senderKeys.identityPub);
  const sender = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new MemoryCasStore(), keys: senderKeys, chain });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bend-foreign-protected-'));
  const recipientFile = path.join(tmp, 'recipient.json');
  const inheritedApprovals = [];
  let denyJoined = false;
  const open = (trust) => new WalletRuntime({
    store: new FileCasStore(recipientFile), keys: recipientKeys, chain, protectedCounterparty: trust,
    approval: { authorize(request) {
      if (request.protectedRoots?.length === 2) {
        inheritedApprovals.push(request.protectedRoots);
        if (denyJoined) return 'denied';
      }
      return 'authorized';
    } },
  });
  let onwardSigns = 0;
  let spendDuringOnwardSigning;
  const onwardCustody = { ...onwardKeys, signInput(request) {
    const signed = onwardKeys.signInput(request);
    onwardSigns++;
    if (spendDuringOnwardSigning) sim.spendsByOutpoint.set(spendDuringOnwardSigning, 'aa'.repeat(32));
    return signed;
  } };
  const openOnward = () => new WalletRuntime({approval: { authorize: async () => 'authorized' }, 
    store: new MemoryCasStore(), keys: onwardCustody, chain, protectedCounterparty: trustSender,
  });
  let onward = openOnward();
  let receiver = open(() => false);
  const stopSender = sender.startProtectedPaymentMonitor({ intervalMs: 60000 });
  let stopReceiver = receiver.startProtectedPaymentMonitor({ intervalMs: 60000 });
  let stopOnward = onward.startProtectedPaymentMonitor({ intervalMs: 60000 });
  const published = [];
  const broadcast = sim.peer.broadcaster.broadcast;
  let mineFunding = true;
  sim.peer.broadcaster.broadcast = async (tx) => {
    const response = broadcast(tx);
    published.push(response.txidHex);
    if (mineFunding) {
      mineFunding = false;
      sim.mineTx(tx);
      await headers.syncFrom(sim.peer.headerSync);
    }
    return response;
  };
  const draftChild = (parent, address, amount) => {
    const locking = p2pkhAddressToLockingScript(address, { network: 'mainnet' }).lockingScript;
    return concat(u32le(2), new Uint8Array([1]), consumer.hash256(parent).digest, u32le(0), new Uint8Array([0]),
      u32le(0xffffffff), new Uint8Array([1]), u64le(amount), encodeVarInt(locking.length), locking, u32le(0));
  };
  const signChild = (parent, key, address, amount) => {
    const source = parseTxInputsAndOutputs(parent).outputs[0];
    const draft = draftChild(parent, address, amount);
    const result = key.signInput({ draftTx: draft, inputIndex: 0, sourceSatoshis: source.satoshis, sourceLockingScript: source.script });
    assert.equal(result.status, 'ok');
    return concat(draft.slice(0, 41), encodeVarInt(result.unlockingScript.length), result.unlockingScript, draft.slice(42));
  };
  try {
    const deposit = await sender.createReceiveAddress();
    const funding = buildFundingTx(0x91, [{ satoshis: 14000n, lockingScript: deposit.lockingScript }]);
    const proved = sim.mineTx(funding.rawTx);
    await headers.syncFrom(sim.peer.headerSync);
    await sender.internalizeDeposit({ atomicBeef: buildMinedAtomicBeef({ ...funding, bumpBytes: proved.bumpBytes }), index: deposit.index });
    const address = pubKeyToP2pkhAddress(recipientKeys.fundingPub, 'mainnet');
    const original = await sender.createProtectedPayment({
      address, amountSatoshis: 1500n, reference: 'offered', label: 'p nosend expiry seconds 300',
    });
    const delivery = await sender.exportProtectedGraph({ reference: original.reference });
    assert.deepEqual(delivery.roots[0].rootTx, original.signedTx);
    const onwardAddress = pubKeyToP2pkhAddress(onwardKeys.fundingPub, 'mainnet');
    const child = signChild(original.signedTx, recipientKeys, onwardAddress, 1200n);
    const childId = toHex(consumer.hash256(child).digest);
    const intake = { reference: 'forwarded', graph: delivery, children: [child] };
    await assert.rejects(receiver.retainProtectedExtension(intake), { status: 'permission-denied' });
    await assert.rejects(receiver.prepareProtectedBatchChild({
      batchReference: intake.reference, reference: 'draft', graph: delivery, draftTx: draftChild(original.signedTx, onwardAddress, 1200n),
    }), { status: 'permission-denied' });
    stopReceiver();
    receiver = open(trustSender);
    stopReceiver = receiver.startProtectedPaymentMonitor({ intervalMs: 60000 });
    const tampered = {
      ...delivery, roots: [{ ...delivery.roots[0], statementBytes: concat(delivery.roots[0].statementBytes, new Uint8Array([32])) }],
    };
    await assert.rejects(receiver.retainProtectedExtension({ ...intake, graph: tampered }), { status: 'invalid-format' });

    assert.deepEqual(await receiver.retainProtectedExtension(intake), { reference: intake.reference, txids: [childId] });
    const packet = await receiver.exportProtectedGraph({ reference: intake.reference });
    assert.deepEqual(packet.roots, delivery.roots);
    assert.deepEqual(packet.ancestors, [child]);
    const onwardSigning = { batchReference: 'onward', reference: 'grandchild' };
    const grandchildDraft = draftChild(child, address, 900n);
    const basePublicationCount = published.length;
    const pending = await onward.prepareProtectedBatchChild({ ...onwardSigning, graph: packet, draftTx: grandchildDraft });
    assert.deepEqual(pending.signableTransaction, grandchildDraft);
    assert.equal(onwardSigns, 0);
    await assert.rejects(onward.prepareProtectedBatchChild({
      ...onwardSigning, batchReference: 'competing', graph: packet, draftTx: grandchildDraft,
    }), { status: 'outpoint-reserved' });
    const backup = await onward.exportBackup({ includeProtectedState: true });
    stopOnward();
    onward = openOnward();
    await onward.restoreBackup(backup);
    stopOnward = onward.startProtectedPaymentMonitor({ intervalMs: 60000 });
    const anchor = wallet.decodeProtectedPayment(fromHex((await sender.store.load()).metadata.protectedPayments177[original.reference].recordHex)).anchor;
    const anchorKey = toHex(anchor.txid) + '.' + anchor.vout;
    sim.spendsByOutpoint.set(anchorKey, 'aa'.repeat(32));
    await assert.rejects(onward.signProtectedBatchChild(onwardSigning), { status: 'outpoint-not-spendable' });
    assert.equal(onwardSigns, 0);
    sim.spendsByOutpoint.delete(anchorKey);
    spendDuringOnwardSigning = anchorKey;
    await assert.rejects(onward.signProtectedBatchChild(onwardSigning), { status: 'outpoint-not-spendable' });
    assert.equal(onwardSigns, 1);
    const retainedDraft = (await onward.store.load()).metadata.protectedBatches177[onwardSigning.batchReference];
    assert.equal(retainedDraft.pendingChild.reference, onwardSigning.reference);
    assert.deepEqual(retainedDraft.children, []);
    spendDuringOnwardSigning = undefined;
    sim.spendsByOutpoint.delete(anchorKey);
    const signedGrandchild = await onward.signProtectedBatchChild(onwardSigning);
    const grandchildId = signedGrandchild.txidHex;
    assert.equal(onwardSigns, 2);
    assert.equal(published.length, basePublicationCount);
    assert.deepEqual(signedGrandchild.protectedRoots, [
      { txidHex: original.txidHex, mode: 'timestamp', deadline: original.deadline, foreign: true },
    ]);
    await assert.rejects(receiver.publishProtectedBatch({ reference: intake.reference, sendWith: [original.txidHex] }),
      { status: 'invalid-format' });
    await assert.rejects(onward.publishProtectedBatch({ reference: 'onward', sendWith: [childId] }), { status: 'invalid-format' });
    assert.deepEqual((await receiver.publishProtectedBatch({ reference: intake.reference, sendWith: [childId] })).sendWithResults,
      [{ txidHex: childId, status: 'queued' }]);
    await onward.publishProtectedBatch({ reference: 'onward', sendWith: [grandchildId] });
    assert.equal(published.length, 1);
    assert.equal(await receiver.getBalance(), 0n);
    stopReceiver();
    receiver = open(trustSender);
    stopReceiver = receiver.startProtectedPaymentMonitor({ intervalMs: 60000 });
    await receiver.reconcileProtectedPayments();
    assert.equal(published.length, 1);
    await sender.publishProtectedPayments({ sendWith: [original.txidHex] });
    await onward.reconcileProtectedPayments();
    assert.deepEqual(published.slice(1), [original.txidHex]);
    await receiver.reconcileProtectedPayments();
    await onward.reconcileProtectedPayments();
    assert.deepEqual(published.slice(1), [original.txidHex, childId, grandchildId]);
    assert.equal((await receiver.store.load()).metadata.protectedBatches177[intake.reference].intent.results[childId], 'accepted');

    for (const [tag, target] of [[0x92, sender], [0x93, receiver]]) {
      const depositAddress = await target.createReceiveAddress();
      const funded = buildFundingTx(tag, [{ satoshis: 5000n, lockingScript: depositAddress.lockingScript }]);
      const block = sim.mineTx(funded.rawTx);
      await headers.syncFrom(sim.peer.headerSync);
      await target.internalizeDeposit({ atomicBeef: buildMinedAtomicBeef({ ...funded, bumpBytes: block.bumpBytes }), index: depositAddress.index });
    }
    mineFunding = true;
    const offered = await sender.createProtectedPayment({
      address, amountSatoshis: 1500n, reference: 'joined-foreign', label: 'p nosend expiry seconds 300',
    });
    const imported = await sender.exportProtectedGraph({ reference: offered.reference });
    mineFunding = true;
    const heightDeadline = (await headers.getHeight()) + 15n;
    const localRoot = await receiver.createProtectedPayment({
      address: onwardAddress, amountSatoshis: 1000n, reference: 'joined-local',
      label: 'p nosend expiry blockheight ' + heightDeadline, batch: true,
    });
    const parents = [offered, localRoot];
    const inheritedInputs = parents.map((parent) => parseTxInputsAndOutputs(parent.signedTx).outputs[0]);
    const input = (parent, unlocking) => concat(fromHex(parent.txidHex), u32le(0), encodeVarInt(unlocking.length), unlocking, u32le(0xffffffff));
    const sendScript = p2pkhAddressToLockingScript(onwardAddress, { network: 'mainnet' }).lockingScript;
    const prefix = concat(u32le(2), new Uint8Array([2]));
    const suffix = concat(new Uint8Array([1]), u64le(2000n), encodeVarInt(sendScript.length), sendScript, u32le(0));
    const rawDraft = concat(prefix, ...parents.map((parent) => input(parent, new Uint8Array())), suffix);
    const caller = inheritedInputs[1];
    const callerSignature = onwardKeys.signInput({
      draftTx: rawDraft, inputIndex: 1, sourceSatoshis: caller.satoshis, sourceLockingScript: caller.script,
    });
    assert.equal(callerSignature.status, 'ok');
    const extension = { reference: 'mixed-join' };
    const joinedSigning = { batchReference: extension.reference, reference: 'joined-child' };
    const joinedOptions = { ...joinedSigning, graph: imported, draftTx: rawDraft, roots: [localRoot.reference] };
    denyJoined = true;
    await assert.rejects(receiver.prepareProtectedBatchChild(joinedOptions), { status: 'permission-denied' });
    denyJoined = false;
    await receiver.prepareProtectedBatchChild(joinedOptions);
    await assert.rejects(receiver.signProtectedBatchChild(joinedSigning), { status: 'bad-argument' });
    const released = await receiver.signProtectedBatchChild({
      ...joinedSigning, callerSpends: [{ inputIndex: 1, unlockingScript: callerSignature.unlockingScript }],
    });
    const { signedTx: joinedChild, txidHex: joinedId } = released;
    assert.deepEqual(inheritedApprovals.at(-1), [
      { txidHex: localRoot.txidHex, mode: 'blockheight', deadline: heightDeadline, foreign: false },
      { txidHex: offered.txidHex, mode: 'timestamp', deadline: offered.deadline, foreign: true },
    ]);
    const onwardGraph = await receiver.exportProtectedGraph({ reference: extension.reference });
    assert.deepEqual(onwardGraph.roots[0], imported.roots[0]);
    assert.deepEqual(onwardGraph.roots[1].rootTx, localRoot.signedTx);
    assert.equal(onwardGraph.roots[1].signer, toHex(recipientKeys.identityPub));
    assert.deepEqual(onwardGraph.ancestors, [joinedChild]);

    const sentBeforeJoin = published.length;
    assert.deepEqual((await receiver.publishProtectedBatch({ reference: extension.reference, sendWith: [joinedId] })).sendWithResults,
      [{ txidHex: joinedId, status: 'queued' }]);
    const copy = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new MemoryCasStore(), keys: recipientKeys, chain, protectedCounterparty: trustSender });
    const synced = await receiver.exportProtectedSync({ references: [localRoot.reference] });
    await copy.mergeProtectedSync({ envelope: synced });
    const retained = (await receiver.store.load()).metadata.protectedBatches177[extension.reference];
    assert.deepEqual((await copy.store.load()).metadata.protectedBatches177[extension.reference], retained);
    assert.equal(published.length, sentBeforeJoin);
    await sender.publishProtectedPayments({ sendWith: [offered.txidHex] });
    await receiver.reconcileProtectedPayments();
    assert.deepEqual(published.slice(sentBeforeJoin), [offered.txidHex, localRoot.txidHex, joinedId]);
    assert.equal((await receiver.store.load()).metadata.protectedBatches177[extension.reference].intent.results[joinedId], 'accepted');
  } finally {
    stopReceiver();
    stopSender();
    stopOnward();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

/* === BRC-177: External input value and unlocking script, across restart === */
{
  const sim = createSimChain({ policySatPerKb: 1000 });
  const headers = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  const custody = createCompanionSignerDevice({ identityPriv: fromHex('00'.repeat(31) + '51') });
  const external = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '52') });
  const target = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '53') });
  const chain = createPeerChainProvider({ headerStore: headers, peer: sim.peer });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bend-protected-callers-'));
  const filename = path.join(dir, 'wallet.json');
  const open = () => new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: new FileCasStore(filename), keys: createDelegatedKeyProvider(custody), chain });
  let runtime = open();
  let stop = runtime.startProtectedPaymentMonitor({ intervalMs: 60000 });
  const published = [];
  const broadcast = sim.peer.broadcaster.broadcast;
  sim.peer.broadcaster.broadcast = async (tx) => {
    published.push(tx);
    const response = broadcast(tx);
    sim.mineTx(tx);
    await headers.syncFrom(sim.peer.headerSync);
    return response;
  };
  try {
    const deposit = await runtime.createReceiveAddress();
    const local = buildFundingTx(0x81, [{ satoshis: 12000n, lockingScript: deposit.lockingScript }]);
    const ownBlock = sim.mineTx(local.rawTx);
    const externalAddress = pubKeyToP2pkhAddress(external.fundingPub, 'mainnet');
    const { lockingScript: externalScript } = p2pkhAddressToLockingScript(externalAddress, { network: 'mainnet' });
    const foreign = buildFundingTx(0x82, [{ satoshis: 5000n, lockingScript: externalScript }]);
    sim.mineTx(foreign.rawTx);
    await headers.syncFrom(sim.peer.headerSync);
    await runtime.internalizeDeposit({
      atomicBeef: buildMinedAtomicBeef({ ...local, bumpBytes: ownBlock.bumpBytes }), index: deposit.index,
    });
    const caller = { txid: foreign.txid, vout: 0, unlockingSize: 107 };
    const callerBeef = await chain.getInputBeef(foreign.txidHex);
    const address = pubKeyToP2pkhAddress(target.fundingPub, 'mainnet');
    const opts = { address, amountSatoshis: 5500n, label: 'p nosend expiry seconds 300', peer: sim.peer,
      reference: 'mixed-root', callerInputs: [caller], callerBeef };
    await assert.rejects(runtime.prepareProtectedPayment({ ...opts, callerInputs: [caller, caller] }), { status: 'invalid-format' });
    assert.equal(published.length, 0);

    const prepared = await runtime.prepareProtectedPayment(opts);
    assert.equal(published.length, 1);
    const parsed = consumer.txInputOutpoints(prepared.signableTransaction);
    assert.equal(parsed.status, 'ok');
    assert.deepEqual(parsed.outpoints[1], { txid: foreign.txid, vout: 0 });
    const pendingRecord = wallet.decodeProtectedPayment(fromHex((await runtime.store.load()).metadata.protectedPayments177['mixed-root'].recordHex));
    assert.equal(pendingRecord.signedSizeBudget, 340);
    const anchor = parseTxInputsAndOutputs(published[0]).outputs[pendingRecord.anchor.vout];
    assert.equal(anchor.satoshis, 840n);
    assert.equal(consumer.txInputOutpoints(pendingRecord.reclaimTx).outpoints.length, 1);

    stop();
    runtime = open();
    stop = runtime.startProtectedPaymentMonitor({ intervalMs: 60000 });
    await assert.rejects(runtime.signProtectedPayment({ reference: 'mixed-root' }), { status: 'bad-argument' });
    const callerSignature = external.signInput({
      draftTx: prepared.signableTransaction, inputIndex: 1, sourceSatoshis: 5000n, sourceLockingScript: externalScript,
    });
    assert.equal(callerSignature.status, 'ok');
    const callerSpends = [{ inputIndex: 1, unlockingScript: callerSignature.unlockingScript }];
    sim.spendsByOutpoint.set(foreign.txidHex + '.0', 'ef'.repeat(32));
    await assert.rejects(runtime.signProtectedPayment({ reference: 'mixed-root', callerSpends }), { status: 'outpoint-not-spendable' });
    sim.spendsByOutpoint.delete(foreign.txidHex + '.0');
    const signed = await runtime.signProtectedPayment({ reference: 'mixed-root', callerSpends });
    assert.equal(signed.deadline, prepared.deadline);
    assert.equal(published.length, 1);
    const spv = await chain.getSpvOptions('atomic', { beefBytes: signed.atomicBeef });
    assert.equal(consumer.verifySpvAtHeights(signed.atomicBeef, { ...spv, headers: spv.canonicalHeaders }).status, 'ok');
    assert.deepEqual(consumer.txInputOutpoints(signed.signedTx).outpoints, parsed.outpoints);

    assert.equal((await runtime.abortProtectedPayment('mixed-root')).directive, 'submit-reclaim');
    assert.equal(published.length, 2);
    assert.deepEqual(consumer.txInputOutpoints(published[1]).outpoints, [parsed.outpoints[0]]);
    assert.equal((await sim.peer.chainIndexer.getSpends([{ txidHex: foreign.txidHex, vout: 0 }]))[0].spent, false);
  } finally {
    stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/* === BRC-177: A retained child draft withholds its signature across restart === */
{
  const sim = createSimChain({ policySatPerKb: 1000 });
  const headers = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  const chain = createPeerChainProvider({ headerStore: headers, peer: sim.peer });
  const custody = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '61') });
  const target = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '62') });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bend-signable-child-'));
  const filename = path.join(dir, 'wallet.json');
  let signCalls = 0;
  const keys = { ...custody, signInput(request) { signCalls++; return custody.signInput(request); } };
  const open = (store = new FileCasStore(filename)) => new WalletRuntime({approval: { authorize: async () => 'authorized' },  store, keys, chain });
  let runtime = open();
  let stop = runtime.startProtectedPaymentMonitor({ intervalMs: 60000 });
  const published = [];
  const broadcast = sim.peer.broadcaster.broadcast;
  sim.peer.broadcaster.broadcast = async (tx) => {
    published.push(tx);
    const result = broadcast(tx);
    sim.mineTx(tx);
    await headers.syncFrom(sim.peer.headerSync);
    return result;
  };
  try {
    const deposit = await runtime.createReceiveAddress();
    const funding = buildFundingTx(0x92, [{ satoshis: 14000n, lockingScript: deposit.lockingScript }]);
    const proved = sim.mineTx(funding.rawTx);
    await headers.syncFrom(sim.peer.headerSync);
    await runtime.internalizeDeposit({ atomicBeef: buildMinedAtomicBeef({ ...funding, bumpBytes: proved.bumpBytes }), index: deposit.index });
    const root = await runtime.createProtectedPayment({
      address: pubKeyToP2pkhAddress(keys.fundingPub, 'mainnet'), amountSatoshis: 1500n, reference: 'owned-root',
      label: 'p nosend expiry seconds 300', batch: true,
    });
    const { beef } = await runtime.exportProtectedGraph({ reference: root.reference });
    const address = pubKeyToP2pkhAddress(target.fundingPub, 'mainnet');
    const { lockingScript } = p2pkhAddressToLockingScript(address, { network: 'mainnet' });
    const draftTx = concat(u32le(2), new Uint8Array([1]), consumer.hash256(root.signedTx).digest, u32le(0),
      new Uint8Array([0]), u32le(0xffffffff), new Uint8Array([1]), u64le(1200n),
      encodeVarInt(lockingScript.length), lockingScript, u32le(0));
    const cancelled = { batchReference: 'child-batch', reference: 'cancelled-child' };
    const signing = { ...cancelled, reference: 'kept-child' };
    const selected = { references: [root.reference] };
    const initialCalls = signCalls;
    await runtime.prepareProtectedBatchChild({ ...cancelled, roots: [root.reference], draftTx, beef });
    assert.equal(signCalls, initialCalls);
    await assert.rejects(runtime.exportProtectedSync(selected), { status: 'outpoint-reserved' });
    await runtime.abortProtectedBatchChild(cancelled);
    const replica = open(new MemoryCasStore());
    await replica.mergeProtectedSync({ envelope: await runtime.exportProtectedSync(selected) });
    const stopReplica = replica.startProtectedPaymentMonitor({ intervalMs: 60000 });
    try {
      await assert.rejects(replica.prepareProtectedBatchChild({ ...cancelled, draftTx }), { status: 'duplicate-reference' });
    } finally {
      stopReplica();
    }
    const prepared = await runtime.prepareProtectedBatchChild({ ...signing, draftTx });
    assert.deepEqual(prepared.signableTransaction, draftTx);
    assert.equal(prepared.signableTransaction[41], 0);
    assert.deepEqual(prepared.protectedRoots, [{ txidHex: root.txidHex, mode: root.mode, deadline: root.deadline, foreign: false }]);
    assert.equal(signCalls, initialCalls);
    assert.equal(published.length, 1);
    await assert.rejects(runtime.publishProtectedBatch({ reference: signing.batchReference, sendWith: [root.txidHex] }),
      { status: 'outpoint-reserved' });

    stop();
    runtime = open();
    stop = runtime.startProtectedPaymentMonitor({ intervalMs: 60000 });
    await assert.rejects(runtime.signProtectedBatchChild({ ...signing, noSend: false }), { status: 'bad-argument' });
    await assert.rejects(runtime.signProtectedBatchChild({
      ...signing, callerSpends: [{ inputIndex: 0, unlockingScript: new Uint8Array([1]) }],
    }), { status: 'bad-argument' });
    assert.equal(signCalls, initialCalls);
    const signed = await runtime.signProtectedBatchChild(signing);
    assert.equal(signCalls, initialCalls + 1);
    assert.equal(published.length, 1);
    const spv = await chain.getSpvOptions('atomic', { beefBytes: signed.atomicBeef });
    assert.equal(consumer.verifySpvAtHeights(signed.atomicBeef, { ...spv, headers: spv.canonicalHeaders }).status, 'ok');
    await assert.rejects(runtime.signProtectedBatchChild(signing), { status: 'invalid-transition' });
    const graph = await runtime.exportProtectedGraph({ reference: signing.batchReference });
    assert.deepEqual(graph.ancestors, [signed.signedTx]);
  } finally {
    stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/* === BRC-177: Conserved 1Color children use ordinary overlay admission === */
{
  const sim = createSimChain({ policySatPerKb: 1000 });
  const headers = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  const chain = createPeerChainProvider({ headerStore: headers, peer: sim.peer });
  const custody = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '63') });
  const tokenOwner = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '64') });
  const lock = (key) => p2pkhAddressToLockingScript(pubKeyToP2pkhAddress(key.fundingPub, 'mainnet'), { network: 'mainnet' }).lockingScript;
  const tokenLock = concat(new Uint8Array([0, 0x59, 0x6d]), lock(tokenOwner));
  const token = buildFundingTx(0x96, [{ satoshis: 10n, lockingScript: tokenLock }]);
  const assetId = toHex(token.txid.slice().reverse()) + '_0';
  const tokenInputs = [{ txidHex: token.txidHex, vout: 0 }];
  let current = false, overlayAccepts = false, signCount = 0;
  const submissions = [], approvals = [], published = [];
  const overlay = {
    checkInput(request) {
      assert.equal(request.assetId, assetId);
      assert.equal(request.txidHex, token.txidHex);
      assert.equal(request.vout, 0);
      return request.mode === 'historical' || current;
    },
    submit(request) {
      assert.deepEqual(request.assetIds, [assetId]);
      submissions.push(request);
      return overlayAccepts;
    },
  };
  const keys = { ...custody, signInput(request) { signCount++; return custody.signInput(request); } };
  const open = (store = new MemoryCasStore()) => new WalletRuntime({
    store, keys, chain, protectedTokenOverlay: overlay,
    approval: { authorize(request) { if (request.protectedTokens) approvals.push(request.protectedTokens); return 'authorized'; } },
  });
  let runtime = open();
  let stop = runtime.startProtectedPaymentMonitor({ intervalMs: 60000 });
  const broadcast = sim.peer.broadcaster.broadcast;
  sim.peer.broadcaster.broadcast = async (tx) => {
    published.push(toHex(consumer.hash256(tx).digest));
    const response = broadcast(tx);
    sim.mineTx(tx);
    await headers.syncFrom(sim.peer.headerSync);
    return response;
  };
  try {
    sim.mineTx(token.rawTx);
    const deposit = await runtime.createReceiveAddress();
    const funding = buildFundingTx(0x97, [{ satoshis: 14000n, lockingScript: deposit.lockingScript }]);
    const proof = sim.mineTx(funding.rawTx);
    await headers.syncFrom(sim.peer.headerSync);
    await runtime.internalizeDeposit({ atomicBeef: buildMinedAtomicBeef({ ...funding, bumpBytes: proof.bumpBytes }), index: deposit.index });
    const root = await runtime.createProtectedPayment({
      address: pubKeyToP2pkhAddress(custody.fundingPub, 'mainnet'), amountSatoshis: 1800n, reference: 'token-root',
      label: 'p nosend expiry seconds 300', batch: true,
    });
    const delivery = await runtime.exportProtectedGraph({ reference: root.reference });
    const carrier = concat(new Uint8Array([32]), token.txid, new Uint8Array([0x59, 0x6d]), lock(custody));
    const input = (id) => concat(id, u32le(0), new Uint8Array([0]), u32le(0xffffffff));
    const output = (sat, script) => concat(u64le(sat), encodeVarInt(script.length), script);
    const draftTx = concat(u32le(2), new Uint8Array([2]), input(fromHex(root.txidHex)), input(token.txid),
      new Uint8Array([2]), output(10n, carrier), output(1300n, lock(custody)), u32le(0));
    const evidence = consumer.mergeBeef(delivery.beef, await chain.getInputBeef(token.txidHex));
    assert.equal(evidence.status, 'ok');
    const signing = { batchReference: 'color-batch', reference: 'color-child' };
    const prepare = { ...signing, roots: [root.reference], draftTx, beef: evidence.beef };
    const priorSignCount = signCount;
    await assert.rejects(runtime.prepareProtectedBatchChild(prepare), { status: 'invalid-format' });
    await assert.rejects(runtime.prepareProtectedBatchChild({ ...prepare, tokenInputs }), { status: 'outpoint-not-spendable' });
    current = true;
    await runtime.prepareProtectedBatchChild({ ...prepare, tokenInputs });
    const backup = await runtime.exportBackup({ includeProtectedState: true });
    stop();
    runtime = open();
    await runtime.restoreBackup(backup);
    stop = runtime.startProtectedPaymentMonitor({ intervalMs: 60000 });
    const signature = tokenOwner.signInput({ draftTx, inputIndex: 1, sourceSatoshis: 10n, sourceLockingScript: tokenLock });
    assert.equal(signature.status, 'ok');
    const complete = { ...signing, callerSpends: [{ inputIndex: 1, unlockingScript: signature.unlockingScript }] };
    current = false;
    await assert.rejects(runtime.signProtectedBatchChild(complete), { status: 'outpoint-not-spendable' });
    assert.equal(signCount, priorSignCount);
    current = true;
    const signed = await runtime.signProtectedBatchChild(complete);
    assert.deepEqual(approvals.at(-1), [{ txidHex: token.txidHex, vout: 0, assetId, units: 9n }]);
    assert.equal(signCount, priorSignCount + 1);
    assert.equal(published.length, 1);
    const graph = await runtime.exportProtectedGraph({ reference: signing.batchReference });
    assert.deepEqual(graph.tokenInputs, tokenInputs);

    const readyBackup = await runtime.exportBackup({ includeProtectedState: true });
    const publish = { reference: signing.batchReference, sendWith: [signed.txidHex] };
    current = false;
    await assert.rejects(runtime.publishProtectedBatch(publish), { status: 'outpoint-not-spendable' });
    assert.equal(published.length, 1);
    current = true;
    assert.deepEqual((await runtime.publishProtectedBatch(publish)).sendWithResults, [{ txidHex: signed.txidHex, status: 'accepted' }]);
    assert.deepEqual(published.slice(1), [root.txidHex, signed.txidHex]);
    assert.equal(submissions.length, 1);
    const stored = async () => (await runtime.store.load()).metadata.protectedBatches177[signing.batchReference];
    assert.equal((await stored()).tokenAdmitted, undefined);
    overlayAccepts = true;
    await runtime.reconcileProtectedPayments();
    assert.deepEqual((await stored()).tokenAdmitted, [signed.txidHex]);
    assert.equal(submissions.length, 2);
    assert.deepEqual(submissions[0], submissions[1]);
    assert.deepEqual(published.slice(1), [root.txidHex, signed.txidHex]);
    // A restored copy can reconcile an already accepted spend of the token
    // input without treating that consumed input as currently spendable.
    current = false;
    const recovered = open();
    await recovered.restoreBackup(readyBackup);
    const stopRecovered = recovered.startProtectedPaymentMonitor({ intervalMs: 60000 });
    try {
      assert.deepEqual((await recovered.publishProtectedBatch(publish)).sendWithResults,
        [{ txidHex: signed.txidHex, status: 'accepted' }]);
      assert.deepEqual(submissions[2], submissions[0]);
      assert.deepEqual(published.slice(1), [root.txidHex, signed.txidHex]);
    } finally {
      stopRecovered();
    }
  } finally {
    stop();
  }
}

/* === BRC-155: Fresh pruning, rollback, and recovery of late deposits === */
{
  const sim = createSimChain();
  const headers = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
  const chain = createPeerChainProvider({ headerStore: headers, peer: sim.peer });
  const keys = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '65') });
  const store = new MemoryCasStore();
  const runtime = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store, keys, chain });
  const [late, live, drained] = await Promise.all([
    runtime.createReceiveAddress({ expiresAt: 1, label: 'invoice', amount: 800 }),
    runtime.createReceiveAddress({ expiresAt: 1 }),
    runtime.createReceiveAddress({ expiresAt: 1 }),
  ]);
  assert.deepEqual([late.index, live.index, drained.index].sort((a, b) => a - b), [0, 1, 2]);
  const unreliable = await runtime.createReceiveAddress({ expiresAt: 1 });
  const fresh = await runtime.createReceiveAddress();
  const paid = (entry, tag, satoshis) => buildFundingTx(tag, [{ satoshis, lockingScript: entry.lockingScript }]);
  const soon = paid(live, 0x9e, 1300n);
  const spent = paid(drained, 0x9f, 700n);
  const initiallySpent = sim.mineTx(spent.rawTx);
  await headers.syncFrom(sim.peer.headerSync);
  await runtime.internalizeDeposit({
    atomicBeef: buildMinedAtomicBeef({ ...spent, bumpBytes: initiallySpent.bumpBytes }), index: drained.index,
  });
  sim.spendsByOutpoint.set(spent.txidHex + '.0', '91'.repeat(32));
  let failUnreliable = true;
  const scanned = [];
  const originalScan = sim.peer.chainIndexer.getUtxosByScriptHash;
  sim.peer.chainIndexer.getUtxosByScriptHash = (address) => {
    scanned.push(address);
    if (address === unreliable.address && failUnreliable) throw new Error('indexer offline for this address');
    return originalScan(address);
  };
  const rec = new WalletReconciler({ runtime, headerStore: headers, peer: sim.peer });
  try {
    const initial = await rec.discover();
    assert.deepEqual(initial.discovered, []);
    assert.deepEqual(initial.errors.map(({ index }) => index), [unreliable.index]);
    sim.mineTx(soon.rawTx);
    await headers.syncFrom(sim.peer.headerSync);
    scanned.length = 0;
    const errors = [];
    const pruned = await rec.prune({ onError(error) { errors.push(error); throw new Error('telemetry'); } });
    assert.deepEqual(pruned.pruned, [late.index, drained.index].sort((a, b) => a - b));
    assert.deepEqual(pruned.discovered.map(({ index }) => index), [live.index]);
    assert.equal(pruned.skippedSpent, 1);
    assert.deepEqual(errors.map(({ index }) => index), [unreliable.index]);
    assert.ok(!scanned.includes(fresh.address));
    // Counterexample path: a stale but funded entry is absorbed and held
    // active; Bend must not retire it.
    assert.equal((await runtime.listReceiveAddresses()).find(({ index }) => index === live.index).status, 'active');
    const retired = await rec.deepScanRange();
    assert.deepEqual(retired.map(({ index }) => index), pruned.pruned);
    failUnreliable = false;

    const latePayment = paid(late, 0xa0, 800n);
    sim.mineTx(latePayment.rawTx);
    await headers.syncFrom(sim.peer.headerSync);
    scanned.length = 0;
    assert.deepEqual((await rec.discover()).discovered, []);
    assert.ok(!scanned.includes(late.address));

    // A save failure must leave both the wallet credit and discovery mark retryable.
    const commit = store.commitCas.bind(store);
    let failCommit = true;
    store.commitCas = (...args) => {
      if (failCommit && args[3]?.registry?.receiveEntries.some(
        (entry) => entry.index === late.index && entry.seen.includes(latePayment.txidHex + '.0'),
      )) {
        failCommit = false;
        throw new Error('injected discovery save failure');
      }
      return commit(...args);
    };
    const failed = await rec.deepScan({ intervalMs: 0 });
    assert.deepEqual(failed.reactivated, []);
    assert.equal(failed.errors[0].error, 'injected discovery save failure');
    assert.deepEqual((await rec.deepScanRange()).map(({ index }) => index), pruned.pruned);
    const balanceAfterFailedSave = await runtime.getBalance();
    assert.ok(!(await runtime.listReceiveAddresses()).find(({ index }) => index === late.index)
      .seen.includes(latePayment.txidHex + '.0'), 'failed save must not record the seen mark');
    const progress = [];
    const retried = await rec.deepScan({
      intervalMs: 0, async onProgress({ index }) { progress.push(index); throw new Error('telemetry'); },
    });
    assert.deepEqual(progress, pruned.pruned);
    assert.deepEqual(retried.reactivated, [late.index]);
    assert.deepEqual(retried.discovered.map(({ satoshis }) => satoshis), [800n]);
    assert.equal(await runtime.getBalance(), balanceAfterFailedSave + 800n, 'retry credits exactly once');
    // unsee reverses only the mark; it can never debit a balance. The next
    // discover re-checks the outpoint and the idempotent internalize keeps
    // the credit single.
    const balanceAfterLate = await runtime.getBalance();
    assert.equal(await rec.unsee(late.index, latePayment.txidHex + '.0'), true);
    assert.equal(await runtime.getBalance(), balanceAfterLate);
    assert.deepEqual((await rec.discover()).discovered.map(({ index }) => index), [late.index]);
    assert.equal(await runtime.getBalance(), balanceAfterLate, 'rediscovery must not double credit');
    assert.deepEqual((await rec.discover()).discovered, []);
    assert.deepEqual((await rec.deepScanRange()).map(({ index }) => index), [drained.index]);
    const backup = await runtime.exportBackup();
    const restoredStore = new MemoryCasStore();
    const restored = new WalletRuntime({approval: { authorize: async () => 'authorized' },  store: restoredStore, keys, chain });
    await restored.restoreBackup(backup);
    const invoice = (await restored.listReceiveAddresses()).find(({ index }) => index === late.index);
    assert.equal(invoice.amount, 800);
    assert.equal(invoice.expiresAt, 1);
    const recRestored = new WalletReconciler({ runtime: restored, headerStore: headers, peer: sim.peer });
    try {
      assert.deepEqual((await recRestored.deepScanRange()).map(({ index }) => index), [drained.index]);
      const report = await recRestored.reconcileOnce({ broadcast: false, discoverInbound: true });
      assert.ok(report.inbound.discovered.some(({ txidHex }) => txidHex === latePayment.txidHex));
      await assert.rejects(restored.recoverFromChain({
        chainIndexer: sim.peer.chainIndexer, proofSource: sim.peer.proofSource, highestReceiveIndex: -1, force: true,
      }), { status: 'bad-argument' });
      await assert.rejects(restored.recoverFromChain({
        chainIndexer: sim.peer.chainIndexer, proofSource: sim.peer.proofSource, backup,
      }), { status: 'invalid-transition' });
    } finally {
      await recRestored.close();
    }

    // A normal wallet action spends the resurrected deposit. Expected values
    // come from this scenario: the selected source is the 800 sat late deposit,
    // so change = 800 - 500 - fee and the fee follows the peer policy.
    const balanceBefore = await runtime.getBalance();
    assert.equal(balanceBefore, 2800n); // 800 late + 1300 live + 700 drained (not yet reconciled spent)
    const recipientPriv = new Uint8Array(32); recipientPriv[31] = 0x91;
    const recipientAddress = pubKeyToP2pkhAddress(consumer.publicKeyFromPrivate(recipientPriv).publicKey, 'mainnet');
    const recipientScript = p2pkhAddressToLockingScript(recipientAddress, { network: 'mainnet' }).lockingScript;
    const spent = await rec.sendToAddress({
      address: recipientAddress, amountSatoshis: 500n,
      outpoint: { txidHex: latePayment.txidHex, vout: 0 },
    });
    assert.equal(spent.change, 800n - 500n - spent.fee);
    assert.ok(spent.fee > 0n && spent.fee < 100n, `expected peer-policy fee < 100, got ${spent.fee}`);
    const parsedSpend = parseTxInputsAndOutputs(spent.signedTx);
    assert.equal(parsedSpend.inputs.filter((inp) => inp.txidHex === latePayment.txidHex && inp.vout === 0).length, 1);
    assert.equal(parsedSpend.outputs.filter((out) =>
      out.satoshis === 500n && toHex(out.script) === toHex(recipientScript)).length, 1);
    assert.equal(await runtime.getBalance(), balanceBefore - 500n - spent.fee);
    sim.mineTx(spent.signedTx, 0xa1);
    await headers.syncFrom(sim.peer.headerSync);
    const promotedSpend = await rec.reconcileOnce({ broadcast: false });
    assert.ok(promotedSpend.promoted.includes(spent.txidHex));
    assert.equal((await rec.getAction(spent.txidHex)).status, 'completed');
    console.log(`BRC155_SPEND source=${latePayment.txidHex}.0 amount=500 fee=${spent.fee} change=${spent.change} changeIndex=${spent.changeDerivationIndex} balance=${await runtime.getBalance()}`);
  } finally {
    await rec.close();
  }
}

/* === BRC-155 R04: funded deep resurrection depends on the Bend op 64 decision === */
{
  const keys = createLocalKeyProvider({ identityPriv: fromHex('00'.repeat(31) + '65') });
  const results = [];
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const check = (id, condition, detail = '') => {
    const line = `${condition ? 'PASS' : 'FAIL'} ${id}${detail ? ' ' + detail : ''}`;
    console.log(line);
    if (!condition) throw new Error(line);
  };
  const paid = (entry, tag, satoshis) => buildFundingTx(tag, [{ satoshis, lockingScript: entry.lockingScript }]);

  // Fresh wallet: two stale addresses retired to pruned, then one receives a
  // real mined deposit. The other stays an unrelated pruned entry.
  const fundedPruned = async (tag, satoshis = 700n, { proof = true } = {}) => {
    const sim = createSimChain();
    const headers = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
    const chain = createPeerChainProvider({ headerStore: headers, peer: sim.peer });
    const runtime = new WalletRuntime({ approval: { authorize: async () => 'authorized' }, store: new MemoryCasStore(), keys, chain });
    const entry = await runtime.createReceiveAddress({ expiresAt: 1 });
    const other = await runtime.createReceiveAddress({ expiresAt: 1 });
    const rec0 = new WalletReconciler({ runtime, headerStore: headers, peer: sim.peer });
    try {
      assert.deepEqual((await rec0.prune()).pruned, [entry.index, other.index]);
    } finally {
      await rec0.close();
    }
    const payment = paid(entry, tag, satoshis);
    sim.mineTx(payment.rawTx);
    await headers.syncFrom(sim.peer.headerSync);
    if (!proof) sim.peer.proofSource.getRawTx = () => null;
    return { sim, headers, runtime, entry, other, payment };
  };

  const instrumentDeep = (mode, selected) => {
    const calls = [];
    const real = wallet.receiveDeepResurrect;
    return {
      calls,
      bridge: {
        receiveDeepResurrect(request) {
          if (mode === 'disabled') {
            calls.push({ mode, index: String(request.index), status: 'disabled', input: toHex(request.state) });
            throw new Error('receiveDeepResurrect disabled by the test seam');
          }
          const result = real(request);
          const decoded = result.status === 'ok' ? wallet.decodeReceiptState(result.state) : null;
          const before = decoded?.entries.find((row) => row.index === BigInt(request.index));
          let final = result;
          if (result.status === 'ok') {
            if (mode === 'mutant' && request.index === BigInt(selected)) {
              const entries = decoded.entries.map((row) => (row.index === BigInt(request.index)
                ? { ...row, active: !row.active }
                : row));
              final = { status: 'ok', state: wallet.receiptStateBytes({ nextIndex: decoded.nextIndex, entries }) };
            } else if (mode === 'bypass') {
              final = { status: 'ok', state: request.state };
            }
          }
          calls.push({
            mode,
            index: String(request.index),
            funded: request.funded,
            ingestion: request.ingestion,
            status: result.status,
            input: toHex(request.state),
            output: final.status === 'ok' ? toHex(final.state) : null,
            selectedActive: before ? before.active : null,
          });
          return final;
        },
      },
    };
  };

  const runDeep = async (setup, bridge) => {
    const rec = new WalletReconciler({
      runtime: setup.runtime, headerStore: setup.headers, peer: setup.sim.peer, receiveBridge: bridge,
    });
    try {
      return await rec.deepScan({ intervalMs: 0 });
    } finally {
      await rec.close();
    }
  };
  const statusOf = async (runtime, index) =>
    (await runtime.listReceiveAddresses()).find((row) => row.index === index).status;

  // (1) Real op 64: funded pruned entry resurrects; the unrelated pruned entry
  // and the wallet's active set are untouched. The same assertion set is
  // applied unchanged to the altered reply in (2).
  const fundedAssertions = async (setup, report) => [
    ['i04-deep-funded-real-resurrects', same(report.reactivated, [setup.entry.index]),
      `reactivated=${JSON.stringify(report.reactivated)}`],
    ['i04-deep-funded-real-balance', await setup.runtime.getBalance() === 700n],
    ['i04-deep-unrelated-stays-pruned', await statusOf(setup.runtime, setup.other.index) === 'pruned'],
  ];
  const assertFundedSuccess = async (setup, report) => {
    const rows = await fundedAssertions(setup, report);
    for (const [id, ok, detail] of rows) check(id, ok, detail);
    return rows;
  };
  {
    const setup = await fundedPruned(0xb0);
    const report = await runDeep(setup, wallet);
    results.push({ id: 'i04-deep-funded-real', activated: report.reactivated, balance: String(await setup.runtime.getBalance()) });
    await assertFundedSuccess(setup, report);
  }

  // (2) Mutant: call the real op 64, then flip only the selected entry in the
  // valid decoded reply. The original funded-success assertion must fail on
  // the intended deep ID, and the host must not resurrect.
  {
    const setup = await fundedPruned(0xb1);
    const seam = instrumentDeep('mutant', setup.entry.index);
    const report = await runDeep(setup, seam.bridge);
    const call = seam.calls.find((row) => row.index === String(setup.entry.index));
    check('i04-deep-mutant-real-called-first', call?.status === 'ok' && call?.selectedActive === true,
      `call=${JSON.stringify(call)}`);
    const rows = await fundedAssertions(setup, report);
    const failed = rows.filter(([, ok]) => !ok).map(([id]) => id);
    check('i04-deep-mutant-fails-original-funded-assertion',
      same(failed, ['i04-deep-funded-real-resurrects']), JSON.stringify(failed));
    check('i04-deep-mutant-status-stays-pruned', await statusOf(setup.runtime, setup.entry.index) === 'pruned');
    check('i04-deep-mutant-unrelated-unchanged', await statusOf(setup.runtime, setup.other.index) === 'pruned');
  }

  // (3) Bypass returns the input unchanged; (4) disabled throws. Neither may
  // fall back to a host status flip.
  {
    const setup = await fundedPruned(0xb2);
    const seam = instrumentDeep('bypass', setup.entry.index);
    const report = await runDeep(setup, seam.bridge);
    const call = seam.calls.find((row) => row.index === String(setup.entry.index));
    check('i04-deep-bypass-input-unchanged', call?.input === call?.output);
    check('i04-deep-bypass-not-resurrected', same(report.reactivated, []));
    check('i04-deep-bypass-status-stays-pruned', await statusOf(setup.runtime, setup.entry.index) === 'pruned');
  }
  {
    const setup = await fundedPruned(0xb3);
    const seam = instrumentDeep('disabled', setup.entry.index);
    const report = await runDeep(setup, seam.bridge);
    check('i04-deep-disabled-reports-error', report.errors.length > 0 &&
      /disabled/.test(report.errors[0].error), JSON.stringify(report.errors));
    check('i04-deep-disabled-no-host-fallback', same(report.reactivated, []) &&
      await statusOf(setup.runtime, setup.entry.index) === 'pruned');
  }

  // (5) Funded hint but failed durable ingestion: Bend sees funded=true with a
  // non-durable verdict and must leave the entry pruned with no credit.
  {
    const setup = await fundedPruned(0xb4, 700n, { proof: false });
    const seam = instrumentDeep('real', setup.entry.index);
    const report = await runDeep(setup, seam.bridge);
    const call = seam.calls.find((row) => row.index === String(setup.entry.index));
    check('i04-deep-failed-ingestion-called', call?.funded === true && call?.ingestion === 0,
      `call=${JSON.stringify(call)}`);
    check('i04-deep-failed-ingestion-stays-pruned', same(report.reactivated, []) &&
      await statusOf(setup.runtime, setup.entry.index) === 'pruned');
    check('i04-deep-failed-ingestion-no-credit', await setup.runtime.getBalance() === 0n);
  }

  // (6) Unfunded pruned entry: the real decision runs and keeps it pruned.
  {
    const setup = await fundedPruned(0xb5);
    // Spend the deposit before the deep scan so the hint is empty.
    setup.sim.spendsByOutpoint.set(setup.payment.txidHex + '.0', '92'.repeat(32));
    const seam = instrumentDeep('real', setup.entry.index);
    const report = await runDeep(setup, seam.bridge);
    const call = seam.calls.find((row) => row.index === String(setup.entry.index));
    check('i04-deep-unfunded-called', call?.funded === false && call?.ingestion === 2,
      `call=${JSON.stringify(call)}`);
    check('i04-deep-unfunded-stays-pruned', same(report.reactivated, []) &&
      await statusOf(setup.runtime, setup.entry.index) === 'pruned');
  }

  // (7) Single save (patch 0006): the one registry write fails before
  // publication. Nothing is durable, and the retry with the same hint credits
  // once and resurrects exactly once. The pre-0006 intermediate (credit
  // durable, adoption pending) is recovered by w15-a-restart-no-hint.
  {
    const setup = await fundedPruned(0xb6);
    const store = setup.runtime.store;
    const commit = store.commitCas.bind(store);
    let registryCommits = 0;
    store.commitCas = (...args) => {
      if (args[3]?.registry) {
        registryCommits += 1;
        if (registryCommits === 1) throw new Error('injected deep adoption failure');
      }
      return commit(...args);
    };
    const failed = await runDeep(setup, wallet);
    check('i04-deep-adoption-failure-reported', failed.errors.length > 0 &&
      /injected deep adoption failure/.test(failed.errors[0].error));
    check('i04-deep-save-failure-nothing-published', await setup.runtime.getBalance() === 0n &&
      (await setup.runtime.listReceiveAddresses()).find((row) => row.index === setup.entry.index)
        .seen.length === 0);
    check('i04-deep-adoption-failure-not-resurrected', await statusOf(setup.runtime, setup.entry.index) === 'pruned');
    store.commitCas = commit;
    const retried = await runDeep(setup, wallet);
    check('i04-deep-already-credited-retry-resurrects', same(retried.reactivated, [setup.entry.index]),
      `reactivated=${JSON.stringify(retried.reactivated)}`);
    check('i04-deep-already-credited-single-credit', await setup.runtime.getBalance() === 700n);
    const duplicate = await runDeep(setup, wallet);
    check('i04-deep-already-active-not-redecided', same(duplicate.reactivated, []) &&
      await setup.runtime.getBalance() === 700n);
  }
  // (8) Two pruned addresses: the first is funded, the second scan fails. The
  // funded one still resurrects; the failed one is isolated, reported and not
  // decided on absent evidence.
  {
    const setup = await fundedPruned(0xb7);
    const scan = setup.sim.peer.chainIndexer.getUtxosByScriptHash;
    setup.sim.peer.chainIndexer.getUtxosByScriptHash = (address) => {
      if (address === setup.other.address) throw new Error('indexer offline for second address');
      return scan(address);
    };
    const seam = instrumentDeep('real', setup.entry.index);
    const report = await runDeep(setup, seam.bridge);
    check('i04-multi-address-funded-resurrects', same(report.reactivated, [setup.entry.index]),
      `reactivated=${JSON.stringify(report.reactivated)}`);
    check('i04-multi-address-failed-scan-isolated', report.errors.length === 1 &&
      report.errors[0].index === setup.other.index, JSON.stringify(report.errors));
    check('i04-multi-address-failed-stays-pruned', await statusOf(setup.runtime, setup.other.index) === 'pruned');
    check('i04-multi-address-failed-no-decision',
      !seam.calls.some((row) => row.index === String(setup.other.index)));
  }

  // (9) Mid-save reader: while the single credit+adoption save is paused,
  // external readers must still observe the committed pre-publication state.
  {
    const setup = await fundedPruned(0xb8);
    const store = setup.runtime.store;
    const counterBefore = store.load().metadata.registry.nextReceiveIndex;
    const commit = store.commitCas.bind(store);
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    let pausedResolve;
    const paused = new Promise((resolve) => { pausedResolve = resolve; });
    let registryCommits = 0;
    store.commitCas = (...args) => {
      if (args[3]?.registry) {
        registryCommits += 1;
        if (registryCommits === 1) {
          pausedResolve();
          return gate.then(() => commit(...args));
        }
      }
      return commit(...args);
    };
    const rec = new WalletReconciler({ runtime: setup.runtime, headerStore: setup.headers, peer: setup.sim.peer });
    try {
      const running = rec.deepScan({ intervalMs: 0 });
      await paused;
      const midRows = await setup.runtime.listReceiveAddresses();
      const midCounter = store.load().metadata.registry.nextReceiveIndex;
      const midRange = (await rec.deepScanRange()).map((row) => row.index);
      check('i04-mid-save-reader-status',
        midRows.find((row) => row.index === setup.entry.index).status === 'pruned');
      check('i04-mid-save-reader-counter', midCounter === counterBefore);
      check('i04-mid-save-reader-deep-range',
        same(midRange, [setup.entry.index, setup.other.index].sort((a, b) => a - b)));
      release();
      const report = await running;
      check('i04-mid-save-final-adopted', same(report.reactivated, [setup.entry.index]));
    } finally {
      await rec.close();
    }
  }
  // (10) R05: a prune walk races a second writer that allocates a fresh
  // address and credits a deposit to the very entry being retired. CAS forces
  // a reload; the retry must revalidate identity/funding and keep the entry.
  {
    const sim = createSimChain();
    const headers = new MemoryHeaderStore({ checkpoint: sim.checkpoint });
    const chain = createPeerChainProvider({ headerStore: headers, peer: sim.peer });
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-receive-writers-'));
    const file = path.join(directory, 'wallet.cas.json');
    const runtimeA = new WalletRuntime({ approval: { authorize: async () => 'authorized' }, store: new FileCasStore(file), keys, chain });
    const runtimeB = new WalletRuntime({ approval: { authorize: async () => 'authorized' }, store: new FileCasStore(file), keys, chain });
    const recA = new WalletReconciler({ runtime: runtimeA, headerStore: headers, peer: sim.peer });
    try {
      const target = await runtimeA.createReceiveAddress({ expiresAt: 1, label: 'target', amount: 750 });
      const empty = await runtimeA.createReceiveAddress({ expiresAt: 1 });
      const payment = paid(target, 0xb9, 750n);
      const mined = sim.mineTx(payment.rawTx);
      await headers.syncFrom(sim.peer.headerSync);
      const beef = buildMinedAtomicBeef({ ...payment, bumpBytes: mined.bumpBytes });
      // A scans before the deposit is visible (stale evidence); B sees the
      // durable credit at the commit barrier.
      const scan = sim.peer.chainIndexer.getUtxosByScriptHash;
      let hidden = true;
      sim.peer.chainIndexer.getUtxosByScriptHash = (address) =>
        (hidden && address === target.address ? [] : scan(address));
      const storeA = runtimeA.store;
      const commitA = storeA.commitCas.bind(storeA);
      let raced = false;
      let allocated = null;
      storeA.commitCas = async (...args) => {
        if (!raced && args[3]?.registry) {
          raced = true;
          hidden = false;
          allocated = await runtimeB.createReceiveAddress({ label: 'raced-alloc' });
          await runtimeB.internalizeDeposit({ atomicBeef: beef, index: target.index }, true);
        }
        return commitA(...args);
      };
      const report = await recA.prune();
      check('r05-prune-ran-after-race', raced === true);
      check('r05-unfunded-stale-pruned', same(report.pruned, [empty.index]), JSON.stringify(report.pruned));
      check('r05-funded-entry-not-retired',
        (await runtimeA.listReceiveAddresses()).find((row) => row.index === target.index).status === 'active');
      check('r05-credit-single', await runtimeA.getBalance() === 750n);
      const rows = await runtimeA.listReceiveAddresses();
      check('r05-allocation-no-collision',
        allocated !== null && new Set([target.index, empty.index, allocated.index]).size === 3);
      check('r05-allocated-metadata-preserved',
        rows.find((row) => row.index === allocated.index)?.label === 'raced-alloc' &&
        rows.find((row) => row.index === target.index)?.amount === 750);
      check('r05-counter-preserved', (await runtimeA.listReceiveAddresses()).length === 3 &&
        storeA.load().metadata.registry.nextReceiveIndex === 3);
      check('r05-credit-seen-mark',
        rows.find((row) => row.index === target.index).seen.includes(mined.txidHex + '.0'));
    } finally {
      await recA.close();
      fs.rmSync(directory, { recursive: true, force: true });
    }
  }
  console.log('R04_DEEP_OK cases=' + results.map((row) => row.id).join(','));
}

console.log('RECOVERABLE_FLOW_OK local=ok crash_restart=ok restore_spend_change=ok gap_scan=ok brc29=ok companion_hw=ok m4_mixed_funding=ok m4_spend_reorg=ok m4_distribution=ok m4_protected=ok brc177_two_phase=ok brc177_callers=ok brc177_publication=ok brc177_batch=ok brc177_backup=ok brc177_lifecycle=ok brc177_sync=ok brc177_batch_sync=ok brc177_fence=ok brc177_reclaim_reorg=ok brc177_cross_wallet=ok brc177_mixed_roots=ok brc177_signable_child=ok brc177_signable_delivery=ok brc177_color=ok brc155_discovery=ok browser_safe=ok');
