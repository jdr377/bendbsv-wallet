import { mountReceiveWorkbench } from './receive.mjs';
import * as consumer from '@bendbsv/core/consumer';
import * as walletCore from '@bendbsv/core/wallet';
import caps from '@bendbsv/core/capabilities.json' with { type: 'json' };
import {
  IndexedDbCasStore,
  IndexedDbHeaderStore,
  IndexedDbReconcilerStore,
  MemoryHeaderStore,
  MAINNET_GENESIS_CHECKPOINT,
  WalletReconciler,
  MemoryChainProvider,
  createCompanionSignerDevice,
  createDelegatedKeyProvider,
  createBrowserExtensionWallet,
  create1SatStackPeer,
  createPacedHeaderSync,
  createDirectArcPeer,
  reverseHex,
  webCryptoEntropy,
} from '/browser.mjs';

const $ = (id) => document.getElementById(id);
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (h) => Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));
const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0));
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
};

/* Real mined funding anchor + parent UTXO (5000 sats) */
const ALICE_FUND_PRIV = new Uint8Array(32); ALICE_FUND_PRIV[31] = 7;
const ALICE_ID_PRIV = new Uint8Array(32); ALICE_ID_PRIV[31] = 11;
const BOB_ID_PRIV = new Uint8Array(32); BOB_ID_PRIV[31] = 42;

const PARENT_TXID = fromHex('e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa');
const PARENT_RAW_TX = fromHex(
  '02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff020101' +
  'ffffffff0188130000000000001976a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac00000000'
);
const PARENT_SCRIPT = fromHex('76a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac');
const BUMP_BYTES = fromHex(
  'fde80301020002e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0100' +
  '249a6c5c967b9301d88bb7f67ef6749668571e71eb103c45ee069f46842b4b12'
);
const ANCHOR_ID = fromHex('3edfb5d9d90f49d109fb4e70b963c9a765238e2c45cc513f4135222e93d7e938');
const BLOCK_HEADER = fromHex(
  '010000000000000000000000000000000000000000000000000000000000000000000000' +
  '26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000'
);
const INPUT_BEEF = concat(fromHex('0200beef01'), BUMP_BYTES, new Uint8Array([0x01, 0x01, 0x00]), PARENT_RAW_TX);

const DB_NAME = 'bendbsv-live-demo-v1';
const HDR_DB_NAME = 'bendbsv-live-headers-v1';
const REC_DB_NAME = 'bendbsv-live-reconciler-v1';
const REMIT_KEY = 'bendbsv-demo-remittances';

function log(msg, cls = 'log-info') {
  const el = $('log');
  const line = document.createElement('div');
  line.className = cls;
  const ts = new Date().toLocaleTimeString();
  line.textContent = `[${ts}] ${msg}`;
  el.appendChild(line);
  el.scrollTop = el.scrollHeight;
}

function makeAliceInit() {
  return {
    ...walletCore.emptyWalletState(),
    outputs: [{
      txid: PARENT_TXID, vout: 0, satoshis: 5000n, lockingScript: PARENT_SCRIPT,
      basket: 'default', tags: [], customInstructions: null, status: 'unspent', reservedBy: null,
    }],
  };
}

const chain = new MemoryChainProvider({
  baseHeight: 1000n,
  anchor: { height: 1000n, id: ANCHOR_ID },
  headers: [BLOCK_HEADER],
  inputBeefs: new Map([[toHex(PARENT_TXID), INPUT_BEEF]]),
  parentRawTx: PARENT_RAW_TX,
  bumpBytes: BUMP_BYTES,
});

let alice = null;
let bob = null;
let headerStore = null;
let reconciler = null;
let archiveSync = null;
let lastMsgMode = null; // 'brc77' | 'brc78'

function getActivePeer() {
  const mode = $('peer-mode').value;
  if (mode === '1sat-stack') {
    return create1SatStackPeer({ baseUrl: '/proxy/1sat' });
  }
  if (mode === 'direct-arc') {
    return createDirectArcPeer({
      arcUrl: '/proxy/arc',
      headerServiceUrl: '/proxy/headers',
      headerServiceMode: 'woc',
    });
  }
  return {
    headerSync: {
      async getTip() { return { height: 1000n, header: BLOCK_HEADER }; },
      async getHeaders(h) { return h === 1000n ? [BLOCK_HEADER] : []; },
    },
    broadcaster: {
      async broadcast(signedTx) {
        const id = consumer.hash256(signedTx);
        return { accepted: true, txidHex: toHex(id.digest), status: 'unproven', rawStatus: 'MOCK_ACCEPTED' };
      },
      async getStatus(txidHex) { return { txidHex, status: 'unproven' }; },
    },
    proofSource: {
      async getMerklePath(txidHex) {
        return txidHex === toHex(PARENT_TXID) ? { bumpBytes: BUMP_BYTES } : null;
      },
      async getRawTx(txidHex) {
        return txidHex === toHex(PARENT_TXID) ? PARENT_RAW_TX : null;
      },
    },
  };
}

function buildNetworkEngines() {
  if (reconciler) void reconciler.close();
  headerStore = new IndexedDbHeaderStore({
    dbName: HDR_DB_NAME,
    key: 'mainnet-genesis',
    indexedDB: window.indexedDB,
    checkpoint: MAINNET_GENESIS_CHECKPOINT,
  });
  const recStore = new IndexedDbReconcilerStore({
    dbName: REC_DB_NAME,
    key: 'demo-actions',
    indexedDB: window.indexedDB,
  });
  reconciler = new WalletReconciler({
    runtime: alice.runtime,
    headerStore,
    store: recStore,
    peer: getActivePeer(),
  });
  reconciler.onUpdate((ev) => {
    log(`Reconciler [${ev.type}] ${reverseHex(ev.txidHex).slice(0, 16)}… ${ev.previousStatus ?? 'new'} → ${ev.status}${ev.detail ? ` (${ev.detail})` : ''}`,
      ev.status === 'completed' ? 'log-ok' : ev.type === 'proof-rejected' ? 'log-err' : 'log-warn');
  });
}

async function refreshNetworkUI() {
  if (!headerStore || !reconciler) return;
  try {
    const tip = await headerStore.getTip();
    $('net-height').textContent = tip.height.toString();
    $('net-hash').textContent = reverseHex(toHex(tip.headerId));
    $('net-work').textContent = '0x' + toHex(tip.cumulativeWork).replace(/^0+/, '') || '0x0';
  } catch (err) {
    $('net-height').textContent = `err: ${err.message}`;
  }

  const actions = await reconciler.listActions();
  const tbody = $('tx-lifecycle');
  if (actions.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4" class="sub">No tracked network transactions yet.</td></tr>';
    return;
  }
  tbody.innerHTML = '';
  for (const act of actions) {
    const tr = document.createElement('tr');
    const badgeCls = act.status === 'completed' ? 'ok' : act.status === 'failed' ? 'err' : 'warn';
    const detail = act.status === 'completed'
      ? `Bend SPV OK · Atomic BEEF ${act.atomicBeef?.length ?? 0} B`
      : (act.lastProofError ?? act.failureReason ?? act.lastBroadcastStatus ?? 'awaiting BUMP');
    const badge = document.createElement('span');
    badge.className = 'badge ' + badgeCls;
    badge.textContent = act.status;
    tr.insertCell().append(badge);
    tr.insertCell().textContent = act.blockHeight?.toString() ?? '—';
    tr.insertCell().textContent = reverseHex(act.txidHex).slice(0, 20) + '…';
    tr.insertCell().textContent = detail;
    tbody.appendChild(tr);
  }
}

async function onSyncLiveTip() {
  if (archiveSync) {
    archiveSync.abort();
    return;
  }
  if ($('peer-mode').value !== '1sat-stack') {
    log('Select 1Sat Stack to sync consecutive mainnet header ranges.', 'log-warn');
    return;
  }
  const peer = getActivePeer();
  const controller = new AbortController();
  archiveSync = controller;
  const button = $('btn-sync-tip');
  button.textContent = 'Pause header sync';
  $('peer-mode').disabled = true;
  $('net-badge').className = 'badge warn';
  $('net-badge').textContent = 'Syncing Genesis archive';
  try {
    buildNetworkEngines();
    const store = headerStore;
    const paced = createPacedHeaderSync(peer.headerSync, { signal: controller.signal });
    const rep = await store.syncFrom(paced, {
      batchSize: 2000,
      onProgress: ({ height, target }) => {
        $('net-height').textContent = height.toString();
        $('net-badge').textContent = `${height} / ${target} headers`;
      },
    });
    $('net-badge').textContent = `PoW checked to #${rep.tip.height}`;
    log(`Saved ${rep.appendedCount} headers in IndexedDB. Mainnet difficulty and proof of work checked.`, 'log-info');
    await refreshNetworkUI();
  } catch (error) {
    if (controller.signal.aborted) {
      $('net-badge').textContent = 'Header sync paused';
      await refreshNetworkUI();
    } else {
      $('net-badge').textContent = 'Header sync failed';
      $('net-badge').className = 'badge err';
      log(error.message, 'log-err');
    }
  } finally {
    archiveSync = null;
    button.textContent = 'Sync Genesis headers';
    $('peer-mode').disabled = false;
  }
}

async function onSync170AndVerifySatoshi() {
  const peer = getActivePeer();
  const satoshiDisplay = 'f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16';
  $('spv-txid').value = satoshiDisplay;
  $('net-badge').textContent = 'syncing 0 → 170…';
  $('net-badge').className = 'badge warn';
  try {
    buildNetworkEngines();
    const curH = await headerStore.getHeight();
    if (curH < 170n) {
      const t0 = performance.now();
      const hdrs = await peer.headerSync.getHeaders(curH + 1n, Number(170n - curH));
      await headerStore.appendHeaders(hdrs);
      const dt = (performance.now() - t0).toFixed(0);
      log(`Synced & Bend-verified mainnet blocks ${curH + 1n}..170 in ${dt} ms (persisted in IndexedDB)`, 'log-ok');
    }
    const internalHex = reverseHex(satoshiDisplay);
    await reconciler.registerAction({
      txidHex: internalHex,
      reference: 'mainnet-satoshi-170',
      status: 'unproven',
    });
    const t1 = performance.now();
    const rep = await reconciler.reconcileOnce({ syncHeaders: false, broadcast: false, pollProofs: true });
    const dt1 = (performance.now() - t1).toFixed(0);
    if (rep.promoted.includes(internalHex)) {
      $('net-badge').textContent = 'SPV verified #170';
      $('net-badge').className = 'badge ok';
      log(`Satoshi block-170 tx promoted unproven → completed by pure Bend SPV in ${dt1} ms!`, 'log-ok');
    } else {
      $('net-badge').textContent = 'SPV rejected';
      $('net-badge').className = 'badge err';
      log(`SPV did not promote block-170 tx: ${JSON.stringify(rep.proofsRejected)}`, 'log-err');
    }
    await refreshNetworkUI();
  } catch (err) {
    $('net-badge').textContent = 'error';
    $('net-badge').className = 'badge err';
    log(`Genesis→170 SPV verify failed: ${err.message}`, 'log-err');
  }
}

async function onVerifyMainnetTx() {
  const displayHex = $('spv-txid').value.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(displayHex)) {
    log('Enter a valid 64-character hex mainnet txid (display byte order).', 'log-err');
    return;
  }
  const peer = getActivePeer();
  const internalHex = reverseHex(displayHex);
  $('net-badge').textContent = 'verifying BUMP…';
  $('net-badge').className = 'badge warn';
  try {
    const mp = await peer.proofSource.getMerklePath(internalHex);
    if (!mp) throw new Error('peer returned no BRC-74 BUMP for this txid (unmined or not found)');
    // Read block height from BUMP leading CompactSize so we can ensure HeaderStore has that block!
    const b = mp.bumpBytes;
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    const blkH = b[0] < 0xfd ? BigInt(b[0]) : b[0] === 0xfd ? BigInt(dv.getUint16(1, true)) : BigInt(dv.getUint32(1, true));
    const anchor = await headerStore.getSpvAnchorForHeight(blkH);
    if (!anchor) {
      throw new Error(`Block ${blkH} is missing from the verified archive. Sync Genesis headers before verifying this transaction.`);
    }
    await reconciler.registerAction({ txidHex: internalHex, reference: `spv-${displayHex.slice(0, 8)}`, status: 'unproven' });
    const t0 = performance.now();
    const res = await reconciler.reconcileOnce({ syncHeaders: false, broadcast: false, pollProofs: true });
    const dt = (performance.now() - t0).toFixed(0);
    if (res.promoted.includes(internalHex)) {
      $('net-badge').textContent = `SPV OK #${blkH}`;
      $('net-badge').className = 'badge ok';
      log(`Verified mainnet tx ${displayHex.slice(0, 16)}… in block #${blkH} via pure Bend SPV in ${dt} ms!`, 'log-ok');
    } else {
      $('net-badge').textContent = 'SPV rejected';
      $('net-badge').className = 'badge err';
      log(`Bend SPV rejected BUMP for ${displayHex.slice(0, 16)}…: ${JSON.stringify(res.proofsRejected)}`, 'log-err');
    }
    await refreshNetworkUI();
  } catch (err) {
    $('net-badge').textContent = 'verify failed';
    $('net-badge').className = 'badge err';
    log(`Mainnet tx SPV check failed: ${err.message}`, 'log-err');
  }
}

function loadRemittances() {
  try { return JSON.parse(localStorage.getItem(REMIT_KEY) || '{}'); } catch { return {}; }
}
function saveRemittance(txidHex, info) {
  const all = loadRemittances();
  all[txidHex] = info;
  localStorage.setItem(REMIT_KEY, JSON.stringify(all));
}

function askHardwareModal({ outputs, fee }) {
  return new Promise((resolve) => {
    $('hw-details').innerHTML =
      `<div class="k">Outputs</div><div class="mono">${outputs.length} (${outputs.map((o) => `${o.satoshis} sats`).join(' + ')})</div>` +
      `<div class="k">Miner Fee</div><div class="mono">${fee} sats (verified <= 2000 sat ceiling)</div>` +
      `<div class="k">Recipient Lock</div><div class="mono">${toHex(outputs[0].script)}</div>`;
    $('hw-modal').classList.add('open');
    const done = (ok) => {
      $('hw-modal').classList.remove('open');
      $('hw-approve').onclick = null;
      $('hw-reject').onclick = null;
      resolve(ok);
    };
    $('hw-approve').onclick = () => done(true);
    $('hw-reject').onclick = () => done(false);
  });
}

function buildWallets() {
  const mode = $('alice-custody').value;
  let customKeys = null;
  if (mode === 'companion') {
    const baseDevice = createCompanionSignerDevice({
      identityPriv: ALICE_ID_PRIV,
      fundingPriv: ALICE_FUND_PRIV,
      maxFeeSatoshis: 2000n,
    });
    customKeys = createDelegatedKeyProvider(baseDevice);
  }
  alice = createBrowserExtensionWallet({
    dbName: DB_NAME,
    walletKey: 'alice',
    indexedDB: window.indexedDB,
    identityPriv: customKeys ? null : ALICE_ID_PRIV,
    fundingPriv: customKeys ? null : ALICE_FUND_PRIV,
    keys: customKeys,
    initialState: makeAliceInit(),
    chain,
    allowedOrigins: ['https://app.example'],
    maxAutoSpendSatoshis: 100000n,
    entropy: webCryptoEntropy(),
  });
  bob = createBrowserExtensionWallet({
    dbName: DB_NAME,
    walletKey: 'bob',
    indexedDB: window.indexedDB,
    identityPriv: BOB_ID_PRIV,
    chain,
    allowedOrigins: ['https://app.example'],
    entropy: webCryptoEntropy(),
  });
}

async function refreshUI() {
  const aSnap = await alice.store.load();
  const bSnap = await bob.store.load();
  const aList = await alice.runtime.listOutputs({ origin: 'https://app.example' });
  const bList = await bob.runtime.listOutputs({ origin: 'https://app.example' });
  const pendingOutbox = aSnap.outbox.filter((e) => !e.delivered).length;

  $('alice-ver').textContent = `CAS v${aSnap.version}`;
  $('bob-ver').textContent = `CAS v${bSnap.version}`;
  $('alice-bal').textContent = aList.satoshis.toString();
  $('bob-bal').textContent = bList.satoshis.toString();
  $('alice-pub').textContent = toHex(alice.runtime.getIdentityKey());
  $('bob-pub').textContent = toHex(bob.runtime.getIdentityKey());
  $('alice-outbox').textContent = `${pendingOutbox} pending / ${aSnap.outbox.length} total`;
  $('bob-outs').textContent = `${bList.total} output(s)`;
  $('bob-txid').textContent = bList.rows[0] ? toHex(bList.rows[0].txid) : '—';
}

/* 1. Live BIP-39 / BRC-75 Wallet Keygen */
function generateFreshWallet() {
  const t0 = performance.now();
  const entropy = webCryptoEntropy().randomBytes(16);
  const mn = consumer.mnemonicFromEntropy(entropy);
  const key = consumer.brc75KeyFromMnemonic(mn.mnemonic, '');
  const pub = consumer.publicKeyFromPrivate(key.privateKey);
  const h160 = consumer.hash160(pub.publicKey);
  const lock = consumer.p2pkhLockScript(h160.digest);
  const asm = consumer.asmEncode(lock.script);
  const brc43 = walletCore.brc43Derive({
    securityLevel: 2, protocolName: 'payments', keyId: 'browser-demo-1',
    counterparty: 'self', forSelf: false, wantPrivate: false, privateKey: key.privateKey,
  });
  const dt = (performance.now() - t0).toFixed(1);

  $('kg-mnemonic').textContent = mn.mnemonic;
  $('kg-pub').textContent = toHex(pub.publicKey);
  $('kg-asm').textContent = asm.asm;
  $('kg-brc43').textContent = toHex(brc43.publicKey);
  log(`Generated fresh BIP-39 + BRC-75 + BRC-43 wallet in ${dt} ms (100% in-browser Bend ESM)`, 'log-ok');
}

/* 2. Send Payment (Local or Companion Signer) */
async function onSend() {
  buildWallets();
  const origin = $('caller-origin').value;
  const amount = BigInt(Number($('send-amt').value));
  const pauseBeforeBroadcast = $('opt-pause').checked;
  const isCompanion = $('alice-custody').value === 'companion';

  try {
    if (isCompanion) {
      // Interactive confirmation before letting companion signer sign
      const ok = await askHardwareModal({
        outputs: [{ satoshis: amount, script: PARENT_SCRIPT }, { satoshis: 5000n - amount - 226n, script: PARENT_SCRIPT }],
        fee: 226n,
      });
      if (!ok) {
        log('Companion Hardware Signer: user rejected spend (zero UTXOs reserved)', 'log-warn');
        return;
      }
    }
    const t0 = performance.now();
    const sent = await alice.runtime.sendBrc29Payment({
      recipientPub: bob.runtime.getIdentityKey(),
      amountSatoshis: amount,
      origin,
      autoBroadcast: false,
    });
    const dt = (performance.now() - t0).toFixed(1);
    saveRemittance(sent.txidHex, {
      derivationPrefix: sent.derivationPrefix,
      derivationSuffix: sent.derivationSuffix,
      senderIdentityKeyHex: toHex(sent.senderIdentityKey),
    });
    log(
      `Alice committed BRC-29 payment (${amount} sats, fee=${sent.fee} sats, custody=${alice.keys.kind}) in ${dt} ms\n` +
      `  txid: ${sent.txidHex}\n  signedTx (${sent.signedTx.length} B): ${toHex(sent.signedTx).slice(0, 96)}…`,
      'log-ok',
    );
    await refreshUI();

    if (pauseBeforeBroadcast) {
      log('PAUSED before broadcast! Refresh the page now to test IndexedDB crash recovery, then click "Drain Outbox".', 'log-warn');
    } else {
      await onDrainAndDeliver();
    }
  } catch (err) {
    log(`Send failed: ${err.message}`, 'log-err');
    await refreshUI();
  }
}

async function onDrainAndDeliver() {
  try {
    const t0 = performance.now();
    const delivered = await alice.runtime.drainOutbox();
    if (delivered.length === 0) {
      log('Outbox is empty — nothing pending to broadcast.', 'log-warn');
      return;
    }
    const remits = loadRemittances();
    for (const item of delivered) {
      const atomicBeef = chain.packageAtomicBeef(item.txid, item.signedTx);
      const rem = remits[item.txidHex];
      const recv = await bob.runtime.receiveBrc29Payment({
        atomicBeef,
        derivationPrefix: rem.derivationPrefix,
        derivationSuffix: rem.derivationSuffix,
        senderIdentityKey: fromHex(rem.senderIdentityKeyHex),
        origin: 'https://app.example',
      });
      const dt = (performance.now() - t0).toFixed(1);
      log(
        `Broadcast + Atomic BEEF (${atomicBeef.length} B) verified & internalized by Bob in ${dt} ms!\n` +
        `  PoW + BUMP + BSV Script + BRC-29 forSelf verified -> txid ${recv.txidHex}`,
        'log-ok',
      );
    }
    await refreshUI();
  } catch (err) {
    log(`Drain/Deliver failed: ${err.message}`, 'log-err');
    await refreshUI();
  }
}

async function onCheckOrigin() {
  const origin = $('caller-origin').value;
  try {
    const res = await alice.runtime.listOutputs({ origin });
    log(`listOutputs(${origin}): AUTHORIZED -> ${res.total} output(s), ${res.satoshis} sats`, 'log-ok');
  } catch (err) {
    log(`listOutputs(${origin}): ${err.message}`, 'log-err');
  }
}

/* 3. BRC-77 & BRC-78 Messaging */
async function onSign77() {
  const msg = $('msg-input').value;
  const env = await alice.runtime.signMessage({
    message: msg, verifierPub: bob.runtime.getIdentityKey(), origin: 'https://app.example',
  });
  lastMsgMode = 'brc77';
  $('msg-envelope').value = toHex(env);
  $('msg-result').textContent = `Signed BRC-77 designated-verifier envelope (${env.length} bytes)`;
  log(`BRC-77 signed (${env.length} B) by Alice for Bob`, 'log-info');
}

async function onEnc78() {
  const msg = $('msg-input').value;
  const env = await alice.runtime.encryptMessage({
    recipientPub: bob.runtime.getIdentityKey(), plaintext: msg, origin: 'https://app.example',
  });
  lastMsgMode = 'brc78';
  $('msg-envelope').value = toHex(env);
  $('msg-result').textContent = `Encrypted BRC-78 envelope (${env.length} bytes)`;
  log(`BRC-78 encrypted (${env.length} B) by Alice for Bob`, 'log-info');
}

function onTamper() {
  const hex = $('msg-envelope').value.trim();
  if (!hex) return;
  const bytes = fromHex(hex);
  bytes[bytes.length - 1] ^= 0x01;
  $('msg-envelope').value = toHex(bytes);
  $('msg-result').textContent = 'Tampered 1 bit in the last byte of the envelope — click Verify/Decrypt to test!';
  log('Flipped 1 bit in envelope', 'log-warn');
}

function onVerifyOrDecrypt() {
  const hex = $('msg-envelope').value.trim();
  if (!hex || !lastMsgMode) return;
  try {
    const env = fromHex(hex);
    if (lastMsgMode === 'brc77') {
      const signer = bob.runtime.verifyMessage({ envelope: env, message: $('msg-input').value });
      $('msg-result').textContent = `BRC-77 VERIFIED! Authenticated signer pubkey = ${toHex(signer)}`;
      log(`Bob verified BRC-77 signature from ${toHex(signer)}`, 'log-ok');
    } else {
      const dec = bob.runtime.decryptMessage(env);
      const pt = new TextDecoder().decode(dec.plaintext);
      $('msg-result').textContent = `BRC-78 DECRYPTED from ${toHex(dec.senderPub)}: "${pt}"`;
      log(`Bob decrypted BRC-78 message: "${pt}"`, 'log-ok');
    }
  } catch (err) {
    $('msg-result').textContent = `REJECTED: ${err.message}`;
    log(`Bob rejected tampered/invalid envelope: ${err.message}`, 'log-err');
  }
}

async function onReset() {
  await receiveWorkbench.stop();
  for (const db of [DB_NAME, HDR_DB_NAME, REC_DB_NAME]) {
    await new Promise((resolve) => {
      const req = window.indexedDB.deleteDatabase(db);
      req.onsuccess = req.onerror = req.onblocked = () => resolve();
    });
  }
  localStorage.removeItem(REMIT_KEY);
  buildWallets();
  buildNetworkEngines();
  await refreshUI();
  await refreshNetworkUI();
  log('IndexedDB wiped (wallets + headers + reconciler) & Alice re-funded with 5,000-sat mined UTXO.', 'log-warn');
}

const receiveWorkbench = mountReceiveWorkbench({
  getNetwork: () => ({ peer: getActivePeer(), mode: $('peer-mode').value, headerStore, archiveBusy: Boolean(archiveSync) }),
  lockNetwork(locked) {
    for (const id of ['peer-mode', 'btn-sync-tip', 'btn-sync-170', 'btn-reset']) {
      if (!archiveSync) $(id).disabled = Boolean(locked);
    }
  },
});

/* Boot */
$('core-badge').textContent = `@bendbsv/core ABI v${caps.abi_version} · ${caps.exports.c_symbol_count} C ops · 0 npm deps`;
$('core-badge').classList.add('ok');
$('btn-sync-tip').onclick = onSyncLiveTip;
$('btn-sync-170').onclick = onSync170AndVerifySatoshi;
$('btn-verify-tx').onclick = onVerifyMainnetTx;
$('peer-mode').onchange = async () => {
  buildNetworkEngines();
  await refreshNetworkUI();
  log(`Switched active network peer → ${$('peer-mode').value}`, 'log-info');
};
$('btn-keygen').onclick = generateFreshWallet;
$('btn-send').onclick = onSend;
$('btn-drain').onclick = onDrainAndDeliver;
$('btn-check-origin').onclick = onCheckOrigin;
$('btn-sign77').onclick = onSign77;
$('btn-enc78').onclick = onEnc78;
$('btn-tamper').onclick = onTamper;
$('btn-verify-dec').onclick = onVerifyOrDecrypt;
$('btn-reset').onclick = onReset;
$('btn-clear-log').onclick = () => { $('log').textContent = ''; };
$('alice-custody').onchange = () => { buildWallets(); log(`Switched Alice custody -> ${$('alice-custody').value}`, 'log-info'); };

try {
  const cfg = await (await fetch('/demo/config.json')).json();
  $('net-upstream').textContent = `/proxy/1sat → ${cfg.onesatStackUrl}`;
} catch {
  $('net-upstream').textContent = 'standalone';
}

buildWallets();
buildNetworkEngines();
await refreshUI();
await refreshNetworkUI();
generateFreshWallet();
log('BendBSV Live Browser Wallet ready! All crypto, Script, SPV, header-chain PoW, and BRC-100 transitions run locally in your browser.', 'log-ok');
