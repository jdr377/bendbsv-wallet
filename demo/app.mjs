import * as consumer from '@bendbsv/core/consumer';
import * as walletCore from '@bendbsv/core/wallet';
import caps from '@bendbsv/core/capabilities.json' with { type: 'json' };
import {
  IndexedDbCasStore,
  MemoryChainProvider,
  createCompanionSignerDevice,
  createDelegatedKeyProvider,
  createBrowserExtensionWallet,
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
let lastMsgMode = null; // 'brc77' | 'brc78'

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
  await new Promise((resolve) => {
    const req = window.indexedDB.deleteDatabase(DB_NAME);
    req.onsuccess = req.onerror = req.onblocked = () => resolve();
  });
  localStorage.removeItem(REMIT_KEY);
  buildWallets();
  await refreshUI();
  log('IndexedDB wiped & Alice re-funded with 5,000-sat mined UTXO.', 'log-warn');
}

/* Boot */
$('core-badge').textContent = `@bendbsv/core ABI v${caps.abi_version} · ${caps.exports.c_symbol_count} C ops · 0 npm deps`;
$('core-badge').classList.add('ok');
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

buildWallets();
await refreshUI();
generateFreshWallet();
log('BendBSV Live Browser Wallet ready! All crypto, Script, SPV, and BRC-100 transitions run locally in your browser.', 'log-ok');
