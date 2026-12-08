#!/usr/bin/env node
/**
 * Wave 6 (bsv-net-mainnet-e2e) — Live BSV Mainnet Verification against 1sat-stack.
 *
 * Default mode (zero funds spent):
 *   1. Syncs real mainnet blocks 1..170 from Genesis (height 0) through pure Bend HeaderStore.
 *   2. Runs WalletReconciler end-to-end on Satoshi's block-170 mainnet transaction
 *      (f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16):
 *      fetches live BRC-74 BUMP + raw tx from 1sat-stack, rejects a 1-bit tampered BUMP
 *      fail-closed, then verifies the genuine BUMP in pure Bend SPV and promotes
 *      unproven -> completed with a self-proving mined Atomic BEEF.
 *   3. Syncs a live recent mainnet window (tip - 20 .. tip) to the current BSV mainnet
 *      tip into a crash-safe FileHeaderStore, verifies every live block's PoW and
 *      256-bit chainwork in pure Bend, restarts from disk, and verifies persistence.
 *
 * Usage:
 *   node test/verify_live_mainnet.mjs [--stack-url http://127.0.0.1:18080/1sat] [--window 20]
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as consumer from '@bendbsv/core/consumer';
import {
  WalletRuntime,
  WalletReconciler,
  MemoryCasStore,
  MemoryHeaderStore,
  FileHeaderStore,
  MemoryChainProvider,
  MAINNET_GENESIS_CHECKPOINT,
  createLocalKeyProvider,
  create1SatStackPeer,
  reverseHex,
} from '../index.mjs';

const toHex = (b) => Buffer.from(b).toString('hex');

function parseArgs(argv) {
  const args = {
    stackUrl: process.env.ONESAT_STACK_URL ?? 'http://127.0.0.1:18080/1sat',
    apiKey: process.env.ONESAT_API_KEY ?? null,
    window: 20,
  };
  for (let i = 2; i < argv.length; ++i) {
    if (argv[i] === '--stack-url' && argv[i + 1]) args.stackUrl = argv[++i];
    else if (argv[i] === '--api-key' && argv[i + 1]) args.apiKey = argv[++i];
    else if (argv[i] === '--window' && argv[i + 1]) args.window = Math.max(2, Math.min(200, Number(argv[++i])));
  }
  return args;
}

const cfg = parseArgs(process.argv);
const peer = create1SatStackPeer({ baseUrl: cfg.stackUrl, apiKey: cfg.apiKey });

/* 1. Genesis -> Block 170 + Live Mainnet Satoshi->Hal Finney SPV via WalletReconciler */
const SATOSHI_TX_DISPLAY = 'f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16';
const SATOSHI_TX_INTERNAL = reverseHex(SATOSHI_TX_DISPLAY);

const genesisStore = new MemoryHeaderStore({ checkpoint: MAINNET_GENESIS_CHECKPOINT });
const t0 = performance.now();
const hdrs170 = await peer.headerSync.getHeaders(1n, 170);
assert.equal(hdrs170.length, 170, 'expected 170 headers from 1sat-stack');
const ext170 = await genesisStore.appendHeaders(hdrs170);
const dt170 = (performance.now() - t0).toFixed(0);
assert.equal(ext170.tip.height, 170n);
assert.equal(toHex(ext170.tip.cumulativeWork), '000000000000000000000000000000000000000000000000000000ab00ab00ab');

const dummyPriv = new Uint8Array(32); dummyPriv[31] = 1;
const runtime = new WalletRuntime({
  store: new MemoryCasStore(),
  keys: createLocalKeyProvider({ identityPriv: dummyPriv }),
  chain: new MemoryChainProvider({ baseHeight: 0n, anchor: null, headers: [] }),
  headerStore: genesisStore,
});
assert.equal(await runtime.getHeight(), 170n);

const reconciler = new WalletReconciler({ runtime, headerStore: genesisStore, peer });
await reconciler.registerAction({
  txidHex: SATOSHI_TX_INTERNAL,
  reference: 'live-mainnet-block-170',
  status: 'unproven',
});

// Negative control: flip 1 bit in the live mainnet BUMP -> Bend SPV MUST reject!
const liveMp = await peer.proofSource.getMerklePath(SATOSHI_TX_INTERNAL);
assert.ok(liveMp && liveMp.bumpBytes.length > 0, 'failed to fetch live BUMP for block 170 tx');
const tamperedBump = liveMp.bumpBytes.slice();
tamperedBump[tamperedBump.length - 1] ^= 0x01;
const badPromote = await reconciler.verifyAndPromote(SATOSHI_TX_INTERNAL, tamperedBump);
assert.equal(badPromote.promoted, false);
assert.equal((await reconciler.getAction(SATOSHI_TX_INTERNAL)).status, 'unproven');

// Positive: reconcileOnce fetches live BUMP + raw tx via ProofSource, verifies in pure Bend SPV -> completed!
const rep170 = await reconciler.reconcileOnce({ syncHeaders: false, broadcast: false, pollProofs: true });
assert.deepEqual(rep170.promoted, [SATOSHI_TX_INTERNAL]);
const completed = await reconciler.getAction(SATOSHI_TX_INTERNAL);
assert.equal(completed.status, 'completed');
assert.equal(completed.blockHeight, 170n);
const proofPkg = await reconciler.getProofPackage(SATOSHI_TX_INTERNAL);
assert.ok(proofPkg && proofPkg.atomicBeef.length > 300);
reconciler.close();

/* 2. Live Mainnet Tip Window Sync (tip - window .. live tip) + Disk Persistence */
const liveTip = await peer.headerSync.getTip();
assert.ok(liveTip.height > 800000n, `unexpected mainnet tip height ${liveTip.height}`);
const cpHeight = liveTip.height - BigInt(cfg.window);
const cpHdrs = await peer.headerSync.getHeaders(cpHeight, 1);
assert.equal(cpHdrs.length, 1);
const cpHash = consumer.hash256(cpHdrs[0]);
assert.equal(cpHash.status, 'ok');
const pinnedCheckpoint = {
  height: cpHeight,
  header: cpHdrs[0],
  headerId: cpHash.digest,
  cumulativeWork: new Uint8Array(32), // relative work from pinned checkpoint
};

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-live-mainnet-'));
try {
  const hdrFile = path.join(tmpDir, 'mainnet.headers.json');
  const fileStore = new FileHeaderStore(hdrFile, { checkpoint: pinnedCheckpoint });
  const t1 = performance.now();
  const liveSync = await fileStore.syncFrom(peer.headerSync, { batchSize: 64 });
  const dtTip = (performance.now() - t1).toFixed(0);
  assert.ok(liveSync.tip.height >= liveTip.height);
  assert.ok(liveSync.appendedCount >= BigInt(cfg.window));
  // Cumulative work over real high-difficulty mainnet blocks must be strictly positive!
  assert.ok(liveSync.tip.cumulativeWork.some((b) => b !== 0));

  // Restart FileHeaderStore from disk and verify canonical tip + header persist cleanly
  const reopened = new FileHeaderStore(hdrFile);
  assert.equal(await reopened.getHeight(), liveSync.tip.height);
  const tipHdr = await reopened.getHeaderForHeight(liveSync.tip.height);
  assert.ok(tipHdr && tipHdr.length === 80);
  const tipHdrHash = consumer.hash256(tipHdr);
  assert.equal(toHex(tipHdrHash.digest), toHex(liveSync.tip.headerId));

  // Verify unknown txid status returns 'unknown' cleanly
  const unknownSt = await peer.broadcaster.getStatus('00'.repeat(32));
  assert.equal(unknownSt.status, 'unknown');

  console.log(JSON.stringify({
    ok: true,
    stackUrl: cfg.stackUrl,
    genesisTo170Ms: Number(dt170),
    satoshiBlock170Spv: 'completed',
    satoshiAtomicBeefBytes: proofPkg.atomicBeef.length,
    tamperedBumpRejected: true,
    liveTipHeight: liveSync.tip.height.toString(),
    liveTipDisplayHash: reverseHex(toHex(liveSync.tip.headerId)),
    liveWindowSynced: liveSync.appendedCount.toString(),
    liveWindowMs: Number(dtTip),
    liveWindowWorkHex: toHex(liveSync.tip.cumulativeWork),
    diskPersistence: 'ok',
  }));
  console.log(
    `LIVE_MAINNET_OK tip=${liveSync.tip.height} window=${liveSync.appendedCount} ` +
    `satoshi_spv=completed tampered_bump=rejected persist=ok`
  );
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
