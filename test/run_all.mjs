/**
 * End-to-End Verification Suite for @bendbsv/wallet-kit
 * Consumes @bendbsv/core strictly as an installed package dependency.
 */
import * as cryptoCore from '@bendbsv/core/consumer';
import { createLocalKeyProvider } from '../index.mjs';
import { separateKey } from '../src/adapters/signing_keys.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { handleBrc100 } from '../extension/brc100.mjs';
import * as walletCore from '@bendbsv/core/wallet';
import {
  WalletError,
  CasConflictError,
  MemoryCasStore,
  FileCasStore,
  MemoryChainProvider,
  ArcHttpChainProvider,
  createCompanionSignerDevice,
  deterministicEntropy,
  createNodeDesktopWallet,
  createBrowserExtensionWallet,
  createCompanionHostWallet,
} from '../index.mjs';

const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0));
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
};

/* --- Real Mined Funding Anchor & Parent UTXO --- */
const ALICE_FUND_PRIV = new Uint8Array(32); ALICE_FUND_PRIV[31] = 7;
const ALICE_ID_PRIV = new Uint8Array(32); ALICE_ID_PRIV[31] = 11;
const BOB_ID_PRIV = new Uint8Array(32); BOB_ID_PRIV[31] = 42;


function testSignerBoundary() {
  const root = new Uint8Array(32).fill(7);
  const funding = '03bbd9d9ae170ebec87a4fe45d4b87a6aa5944e5544c92ca08ffd25e9d84525a36';
  const lock = pub => cryptoCore.p2pkhLockScript(cryptoCore.hash160(pub).digest).script;
  const draftTx = fromHex('0200000001' + '11'.repeat(32) + '0000000000ffffffff01' +
    '8403000000000000015100000000');
  for (const create of [createLocalKeyProvider, createCompanionSignerDevice]) {
    assert.throws(() => create({ identityPriv: root, fundingPriv: root.slice() }), /distinct funding/);
    const source = Buffer.from(root);
    const signer = create({ identityPriv: source });
    source.fill(0);
    assert.equal(signer.internalizeWithPrivateKey, undefined);
    if (signer.exportPrivateKey) assert.throws(() => signer.exportPrivateKey());
    assert.equal(toHex(signer.fundingPub), funding);
    assert.notDeepEqual(signer.fundingPub, signer.identityPub);
    assert.deepEqual(signer.derivePublicKey({ securityLevel: 2, protocolName: 'wallet funding',
      keyId: '1', counterparty: 'self', forSelf: true }), signer.fundingPub);
    const request = { draftTx, inputIndex: 0, sourceSatoshis: 1000n };
    const denied = signer.signInput({ ...request, sourceLockingScript: lock(signer.identityPub) });
    assert.deepEqual(denied, { status: 'signer-key-mismatch' });
    const accepted = signer.signInput({ ...request, sourceLockingScript: lock(signer.fundingPub) });
    assert.equal(accepted.status, 'ok');
    assert.deepEqual(Object.keys(accepted).sort(), ['status', 'unlockingScript']);
    assert.equal(toHex(accepted.unlockingScript.slice(-33)), funding);
    const child = cryptoCore.brc42DerivePrivate(root, signer.identityPub, '2-wallet funding-1').privateKey;
    for (const key of [root, child]) assert(!toHex(accepted.unlockingScript).includes(toHex(key)));
    assert(!JSON.stringify(signer).includes(JSON.stringify(Array.from(root))));
  }
  assert.equal(separateKey(root, root.slice()), false);
}
testSignerBoundary();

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

function makeAliceInitState() {
  return {
    ...walletCore.emptyWalletState(),
    outputs: [{
      txid: PARENT_TXID, vout: 0, satoshis: 5000n, lockingScript: PARENT_SCRIPT,
      basket: 'default', tags: [], customInstructions: null, status: 'unspent', reservedBy: null,
    }],
  };
}

function makeChain() {
  return new MemoryChainProvider({
    baseHeight: 1000n,
    anchor: { height: 1000n, id: ANCHOR_ID },
    headers: [BLOCK_HEADER],
    inputBeefs: new Map([[toHex(PARENT_TXID), INPUT_BEEF]]),
    parentRawTx: PARENT_RAW_TX,
    bumpBytes: BUMP_BYTES,
  });
}

/* --- Minimal Standards-Faithful In-Memory IndexedDB Double for Extension Recipe --- */
function createFakeIndexedDB() {
  const dbs = new Map();
  return {
    open(name) {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
      queueMicrotask(() => {
        let stores = dbs.get(name);
        const isNew = !stores;
        if (!stores) { stores = new Map(); dbs.set(name, stores); }
        const db = {
          objectStoreNames: { contains: (s) => stores.has(s) },
          createObjectStore: (s) => { if (!stores.has(s)) stores.set(s, new Map()); },
          transaction(storeName) {
            const snapshot = new Map(stores.get(storeName));
            let aborted = false;
            let pending = 0;
            let settled = false;
            const maybeComplete = () => {
              if (!aborted && !settled && pending === 0) {
                settled = true;
                queueMicrotask(() => { if (!aborted) tx.oncomplete?.(); });
              }
            };
            const tx = {
              oncomplete: null, onerror: null, onabort: null,
              abort() { aborted = true; stores.set(storeName, snapshot); queueMicrotask(() => tx.onabort?.()); },
              objectStore() {
                const map = stores.get(storeName);
                return {
                  get(k) {
                    pending += 1;
                    const r = { result: undefined, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      r.result = map.get(k);
                      r.onsuccess?.();
                      pending -= 1;
                      queueMicrotask(maybeComplete);
                    });
                    return r;
                  },
                  put(val) {
                    pending += 1;
                    const r = { result: undefined, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      if (!aborted) map.set(val.id, val);
                      r.result = val.id;
                      r.onsuccess?.();
                      pending -= 1;
                      queueMicrotask(maybeComplete);
                    });
                    return r;
                  },
                };
              },
            };
            return tx;
          },
        };
        req.result = db;
        if (isNew) req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req;
    },
  };
}

/* === TEST 1: Node / Linux Desktop Recipe (Real Disk FileCasStore + Crash/Restart + Retry) === */
{
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-wallet-node-'));
  try {
    const chain = makeChain();
    const bob = createNodeDesktopWallet({
      dataDir: tmpDir, walletFile: 'bob.cas.json',
      identityPriv: BOB_ID_PRIV, chain, entropy: deterministicEntropy('aa'.repeat(16)),
    });
    let alice = createNodeDesktopWallet({
      dataDir: tmpDir, walletFile: 'alice.cas.json',
      identityPriv: ALICE_ID_PRIV, fundingPriv: ALICE_FUND_PRIV,
      initialState: makeAliceInitState(), chain, entropy: deterministicEntropy('bb'.repeat(16)),
    });

    // Capabilities introspection straight from installed @bendbsv/core
    const caps = await alice.runtime.getCapabilities();
    assert.equal(caps.abi_version, 1);
    assert.deepEqual(caps.runtime_dependencies.js, []);

    // Send with autoBroadcast=false -> commits atomically to alice.cas.json WITH outbox, then simulate crash!
    const sent = await alice.runtime.sendBrc29Payment({
      recipientPub: bob.runtime.getIdentityKey(),
      amountSatoshis: 3000n,
      autoBroadcast: false,
    });
    assert.ok(sent.fee > 0n);
    assert.equal(chain.broadcasts.size, 0);
    alice = null; // Process crashed!

    // Restart from disk ONLY (no initialState passed!) + inject transient network failure
    const aliceRestarted = createNodeDesktopWallet({
      dataDir: tmpDir, walletFile: 'alice.cas.json',
      identityPriv: ALICE_ID_PRIV, fundingPriv: ALICE_FUND_PRIV,
      chain, entropy: deterministicEntropy('cc'.repeat(16)),
    });
    chain.failNextBroadcast = true;
    await assert.rejects(() => aliceRestarted.runtime.drainOutbox(), /transient broadcast failure/);
    assert.equal(chain.broadcasts.size, 0);

    // Retry succeeds idempotently
    const delivered = await aliceRestarted.runtime.drainOutbox();
    assert.equal(delivered.length, 1);
    assert.equal(chain.broadcasts.size, 1);
    assert.equal((await aliceRestarted.runtime.drainOutbox()).length, 0);

    // Bob receives real Atomic BEEF + BRC-29 payment and persists to bob.cas.json
    const atomicBeef = chain.packageAtomicBeef(sent.txid, sent.signedTx);
    const recv = await bob.runtime.receiveBrc29Payment({
      atomicBeef,
      derivationPrefix: sent.derivationPrefix,
      derivationSuffix: sent.derivationSuffix,
      senderIdentityKey: sent.senderIdentityKey,
    });
    assert.equal(recv.txidHex, sent.txidHex);
    assert.equal(await bob.runtime.getBalance('default'), 3000n);

    // Public wallet records must contain no private signing material.
    const receiverChild = cryptoCore.brc42DerivePrivate(BOB_ID_PRIV, sent.senderIdentityKey,
      '2-3241645161d8-' + sent.derivationPrefix + ' ' + sent.derivationSuffix);
    assert.equal(receiverChild.status, 'ok');
    for (const name of ['alice', 'bob']) {
      const record = fs.readFileSync(path.join(tmpDir, name + '.cas.json'), 'utf8');
      const compact = JSON.stringify(JSON.parse(record));
      for (const secret of [ALICE_ID_PRIV, ALICE_FUND_PRIV, BOB_ID_PRIV, receiverChild.privateKey]) {
        assert(!record.includes(toHex(secret)));
        assert(!compact.includes(JSON.stringify(Array.from(secret))));
      }
    }
    // Restart Bob from disk and verify balance persists!
    const bobRestarted = createNodeDesktopWallet({
      dataDir: tmpDir, walletFile: 'bob.cas.json', identityPriv: BOB_ID_PRIV, chain,
    });
    assert.equal(await bobRestarted.runtime.getBalance('default'), 3000n);
    assert.equal(await aliceRestarted.runtime.getBalance('change'), 5000n - 3000n - sent.fee);

    // Stale CAS conflict on FileCasStore
    const fstore = new FileCasStore(path.join(tmpDir, 'alice.cas.json'));
    const snap = fstore.load();
    assert.throws(() => fstore.commitCas(snap.version - 1, snap.stateBytes), CasConflictError);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

// BRC-100 application history uses authenticated origins and durable CAS data.
// The fixture signs locally and never broadcasts. Reopen before signing and listing.
{
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-wallet-history-'));
  try {
    const origin = 'https://app.example';
    const other = 'https://unrelated.example';
    const chain = makeChain();
    const reopen = (name, sender) => createNodeDesktopWallet({
      dataDir: tmpDir, walletFile: name + '.json', identityPriv: sender ? ALICE_ID_PRIV : BOB_ID_PRIV,
      ...(sender && { initialState: makeAliceInitState(), fundingPriv: ALICE_FUND_PRIV }),
      chain, allowedOrigins: [origin, other], entropy: deterministicEntropy('bc'.repeat(16)),
    }).runtime;
    const call = (runtime, method, args, site = origin) => handleBrc100({ method, args }, site, {
      getAuthorizedWallet: () => runtime,
      createPayment: (wallet, origin, payment) => wallet.createPayment({
        ...payment, origin, reference: 'offline history test', reviewPayment: () => true,
      }),
      importAction: (wallet, origin, action) => wallet.internalizeAction({
        ...action, origin, reviewImport: () => true,
      }),
    });
    const labels = ['shopping', 'fruit'];
    const options = { labels: [], includeInputs: true, includeOutputs: true, includeLabels: true };
    const all = { ...options, includeInputSourceLockingScripts: true,
      includeInputUnlockingScripts: true, includeOutputLockingScripts: true };
    const payment = {
      description: 'Buy apples', labels, version: 2,
      outputs: [{ outputDescription: 'Three apples', lockingScript: toHex(PARENT_SCRIPT), satoshis: 1234 }],
    };
    for (const defer of [false, true]) {
      const sender = () => reopen('sender-' + defer, true);
      const result = await call(sender(), 'createAction', { ...payment, options: { signAndProcess: !defer } });
      if (defer) {
        const pending = await call(sender(), 'listActions', { ...all, labels });
        assert.equal(pending.totalActions, 1);
        assert.equal(pending.actions.length, 1);
        const [draft] = pending.actions;
        const refHex = Buffer.from(result.reference, 'utf8').toString('hex');
        assert.deepEqual(draft.labels, [...labels, 'reference ' + refHex]);
        assert.equal(draft.status, 'unsigned');
        assert.equal(draft.inputs[0].sourceSatoshis, 5000);
        assert.equal(draft.inputs[0].sourceLockingScript, toHex(PARENT_SCRIPT));
        assert.equal(draft.inputs[0].unlockingScript, '');
        assert.equal(draft.outputs[0].outputDescription, 'Three apples');
        assert.equal(draft.outputs[1].outputDescription, 'Wallet change');
        assert.equal(draft.outputs[1].spendable, false);
        await assert.rejects(sender().signPreparedSend({ reference: result.reference, origin: other,
          reviewPayment: () => true }), { status: 'unknown-reference' });
        await assert.rejects(sender().abortPreparedSend({ reference: result.reference, origin: other }),
          { status: 'unknown-reference' });
        // Symmetric check: second allowedOrigin creates a draft; first allowedOrigin must NOT sign or abort it.
        const revSender = () => reopen('sender-rev', true);
        const revDraft = await call(revSender(), 'createAction', { ...payment, options: { signAndProcess: false } }, other);
        await assert.rejects(revSender().signPreparedSend({ reference: revDraft.reference, origin,
          reviewPayment: () => true }), { status: 'unknown-reference' });
        await assert.rejects(revSender().abortPreparedSend({ reference: revDraft.reference, origin }),
          { status: 'unknown-reference' });
        await revSender().abortPreparedSend({ reference: revDraft.reference, origin: other });
      }
      const signed = defer ? await sender().signPreparedSend({
        reference: result.reference, origin, reviewPayment: () => true,
      }) : result;
      const txid = Buffer.from(signed.txidHex, 'hex').reverse().toString('hex');
      const history = await call(sender(), 'listActions', all);
      assert.equal(history.totalActions, 1);
      const [action] = history.actions;
      assert.equal(action.txid, txid);
      assert.equal(action.isOutgoing, true);
      assert.equal(action.satoshis, 1234);
      assert.equal(action.description, payment.description);
      assert.equal(action.version, 2);
      assert.equal(action.lockTime, 0);
      assert.deepEqual(action.labels.filter((l) => !l.startsWith('reference ')), labels);
      const refLabels = action.labels.filter((l) => l.startsWith('reference '));
      assert.equal(refLabels.length, 1);
      assert.match(refLabels[0], /^reference (?:[0-9a-f]{2})+$/);
      if (defer) {
        const refBytes = Buffer.from(refLabels[0].slice('reference '.length), 'hex');
        const roundtrip = /^[A-Za-z0-9+/]+={0,2}$/.test(result.reference) && result.reference.length % 4 === 0
          ? refBytes.toString('base64')
          : refBytes.toString('utf8');
        assert.equal(roundtrip, result.reference);
      }
      assert.equal(action.inputs[0].sourceOutpoint, toHex(PARENT_TXID.slice().reverse()) + '.0');
      assert.equal(action.inputs[0].sourceSatoshis, 5000);
      assert.equal(action.inputs[0].sourceLockingScript, toHex(PARENT_SCRIPT));
      assert.equal(action.inputs[0].sequenceNumber, 0xffffffff);
      assert.ok(action.inputs[0].unlockingScript.length > 0);
      assert.equal(action.outputs[0].outputDescription, 'Three apples');
      assert.equal(action.outputs[0].lockingScript, toHex(PARENT_SCRIPT));
      assert.equal(action.outputs[1].basket, 'change');
      assert.equal(action.outputs[1].spendable, true);
      const [partial] = (await call(sender(), 'listActions', options)).actions;
      assert.equal(Object.hasOwn(partial.inputs[0], 'sourceLockingScript'), false);
      assert.equal(Object.hasOwn(partial.inputs[0], 'unlockingScript'), false);
      assert.equal(Object.hasOwn(partial.outputs[0], 'lockingScript'), false);
      assert.deepEqual(await call(sender(), 'listActions', all, other), { totalActions: 0, actions: [] });
      const outputQuery = { basket: 'change', includeLabels: true };
      assert.deepEqual((await call(sender(), 'listOutputs', outputQuery)).outputs[0].labels, labels);
      assert.equal((await call(sender(), 'listOutputs', outputQuery, other)).outputs[0].labels, undefined);

      const receiver = () => reopen('receiver-' + defer, false);
      await call(receiver(), 'internalizeAction', {
        tx: Array.from(signed.atomicBeef), description: 'Apples receipt', labels: ['receipt'],
        outputs: [{ outputIndex: 0, protocol: 'basket insertion',
          insertionRemittance: { basket: 'receipts', tags: ['fresh'], customInstructions: 'keep cool' } }],
      });
      const [incoming] = (await call(receiver(), 'listActions', all)).actions;
      assert.equal(incoming.txid, txid);
      assert.equal(incoming.isOutgoing, false);
      assert.equal(incoming.satoshis, 1234);
      assert.equal(incoming.description, 'Apples receipt');
      assert.deepEqual(incoming.labels, ['receipt', `reference ${signed.txidHex.slice(0, 36)}`]);
      assert.equal(incoming.inputs[0].sourceSatoshis, 5000);
      assert.equal(incoming.outputs[0].basket, 'receipts');
      assert.deepEqual(incoming.outputs[0].tags, ['fresh']);
      assert.equal(incoming.outputs[0].customInstructions, 'keep cool');
      const basket = 'receipts';
      const query = { basket, includeLabels: true, includeTags: true };
      const [received] = (await call(receiver(), 'listOutputs', query)).outputs;
      assert.deepEqual(received.labels, ['receipt']);
      const release = { basket, output: received.outpoint };
      const snapshot = await receiver().store.load();
      const refused = { code: 1, message: 'The basket output is unavailable to this origin.' };
      await assert.rejects(call(receiver(), 'relinquishOutput', release, other), refused);
      await assert.rejects(call(receiver(), 'relinquishOutput', { ...release, basket: 'unrelated' }), refused);
      await assert.rejects(call(receiver(), 'relinquishOutput', { ...release, output: txid + '.99' }), refused);
      await assert.rejects(call(receiver(), 'relinquishOutput', { ...release, output: txid + '.00' }), { code: 6 });
      const denied = receiver();
      const approval = denied.approval;
      denied.approval = { authorize: req => req.action === 'relinquishOutput' && req.basket === basket
        ? 'denied' : approval.authorize(req) };
      await assert.rejects(call(denied, 'relinquishOutput', release), refused);
      assert.deepEqual(await receiver().store.load(), snapshot);

      assert.deepEqual(await call(receiver(), 'relinquishOutput', release), { relinquished: true });
      assert.deepEqual(await call(receiver(), 'listOutputs', query), { totalOutputs: 0, outputs: [] });
      const [unbasketed] = (await call(receiver(), 'listActions', all)).actions;
      assert.deepEqual(unbasketed.outputs[0], { ...incoming.outputs[0], basket: '' });
      assert.equal(unbasketed.outputs[0].spendable, true);
      await assert.rejects(call(receiver(), 'relinquishOutput', release), refused);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/* === TEST 2: Browser Extension Recipe (IndexedDB CAS + Originator Approvals) === */
{
  const fakeIdb = createFakeIndexedDB();
  const chain = makeChain();
  const promptLog = [];
  const extAlice = createBrowserExtensionWallet({
    dbName: 'ext-db', walletKey: 'alice', indexedDB: fakeIdb,
    identityPriv: ALICE_ID_PRIV, fundingPriv: ALICE_FUND_PRIV,
    initialState: makeAliceInitState(), chain,
    allowedOrigins: ['https://app.example'],
    deniedBaskets: ['internal-vault'],
    maxAutoSpendSatoshis: 2000n,
    onPrompt: (req) => {
      promptLog.push(req);
      return req.origin === 'https://app.example' ? 'authorized' : 'denied';
    },
    entropy: deterministicEntropy('dd'.repeat(16)),
  });
  const extBob = createBrowserExtensionWallet({
    dbName: 'ext-db', walletKey: 'bob', indexedDB: fakeIdb,
    identityPriv: BOB_ID_PRIV, chain, allowedOrigins: ['https://app.example'],
  });

  // Unknown origin denied
  await assert.rejects(
    () => extAlice.runtime.listOutputs({ origin: 'https://evil.example', basket: 'default' }),
    (e) => e instanceof WalletError && e.status === 'permission-denied',
  );
  // Blocked basket denied even for allowed origin
  await assert.rejects(
    () => extAlice.runtime.listOutputs({ origin: 'https://app.example', basket: 'internal-vault' }),
    (e) => e instanceof WalletError && e.status === 'permission-denied',
  );
  // Spend above auto-spend threshold triggers onPrompt and succeeds when user authorizes
  const sent = await extAlice.runtime.sendBrc29Payment({
    recipientPub: extBob.runtime.getIdentityKey(),
    amountSatoshis: 3000n,
    origin: 'https://app.example',
  });
  assert.ok(promptLog.some((r) => r.action === 'createPayment' && r.satoshis === 3000n));
  const atomicBeef = chain.packageAtomicBeef(sent.txid, sent.signedTx);
  await extBob.runtime.receiveBrc29Payment({
    atomicBeef,
    derivationPrefix: sent.derivationPrefix,
    derivationSuffix: sent.derivationSuffix,
    senderIdentityKey: sent.senderIdentityKey,
    origin: 'https://app.example',
  });
  assert.equal(await extBob.runtime.getBalance('default', 'https://app.example'), 3000n);
}

/* === TEST 3: Companion Hardware Signer Recipe (Isolated Key Custody + Spend Policy) === */
{
  const chain = makeChain();
  let userApproves = false;
  const device = createCompanionSignerDevice({
    identityPriv: ALICE_ID_PRIV,
    fundingPriv: ALICE_FUND_PRIV,
    maxFeeSatoshis: 1000n,
    confirmSpend: () => userApproves,
  });
  assert.throws(() => device.exportPrivateKey(), /forbidden by companion signer boundary/);

  const hostAlice = createCompanionHostWallet({
    device, store: new MemoryCasStore(makeAliceInitState()), chain,
    entropy: deterministicEntropy('ee'.repeat(16)),
  });
  const bob = createNodeDesktopWallet({
    dataDir: fs.mkdtempSync(path.join(os.tmpdir(), 'bendbsv-wallet-bob-')),
    identityPriv: BOB_ID_PRIV, chain,
  });

  // When companion device declines spend, host automatically aborts reservation so UTXO stays spendable!
  await assert.rejects(
    () => hostAlice.runtime.sendBrc29Payment({
      recipientPub: bob.runtime.getIdentityKey(), amountSatoshis: 3000n,
    }),
    (e) => e instanceof WalletError && e.status === 'signer-user-rejected',
  );
  // UTXO was cleanly released -> user approves on retry -> succeeds!
  userApproves = true;
  const sent = await hostAlice.runtime.sendBrc29Payment({
    recipientPub: bob.runtime.getIdentityKey(), amountSatoshis: 3000n,
  });
  const atomicBeef = chain.packageAtomicBeef(sent.txid, sent.signedTx);
  await bob.runtime.receiveBrc29Payment({
    atomicBeef,
    derivationPrefix: sent.derivationPrefix,
    derivationSuffix: sent.derivationSuffix,
    senderIdentityKey: sent.senderIdentityKey,
  });
  assert.equal(await bob.runtime.getBalance('default'), 3000n);

  // BRC-77 & BRC-78 messaging through companion signer <-> local wallet
  const env77 = await hostAlice.runtime.signMessage({
    message: 'hardware-signed receipt',
    verifierPub: bob.runtime.getIdentityKey(),
  });
  const signerPub = bob.runtime.verifyMessage({ envelope: env77, message: 'hardware-signed receipt' });
  assert.equal(toHex(signerPub), toHex(hostAlice.runtime.getIdentityKey()));

  const env78 = await hostAlice.runtime.encryptMessage({
    recipientPub: bob.runtime.getIdentityKey(),
    plaintext: 'hardware-encrypted memo',
  });
  const dec = bob.runtime.decryptMessage(env78);
  assert.equal(toHex(dec.senderPub), toHex(hostAlice.runtime.getIdentityKey()));
  assert.equal(new TextDecoder().decode(dec.plaintext), 'hardware-encrypted memo');

  // Negative: untrusted anchor fails closed without mutating Bob's store
  const noAnchorChain = new MemoryChainProvider({
    baseHeight: 1000n, anchor: null, headers: [BLOCK_HEADER],
  });
  const freshBob = createBrowserExtensionWallet({
    dbName: 'neg-db', walletKey: 'fresh', indexedDB: createFakeIndexedDB(),
    identityPriv: BOB_ID_PRIV, chain: noAnchorChain, allowedOrigins: ['wallet://test'],
  });
  await assert.rejects(
    () => freshBob.runtime.receiveBrc29Payment({
      atomicBeef,
      derivationPrefix: sent.derivationPrefix,
      derivationSuffix: sent.derivationSuffix,
      senderIdentityKey: sent.senderIdentityKey,
      origin: 'wallet://test',
    }),
    (e) => e instanceof WalletError && e.status === 'untrusted-anchor',
  );
  assert.equal(await freshBob.runtime.getBalance('default', 'wallet://test'), 0n);

  // Clean up Bob temp dir
  fs.rmSync(path.dirname(bob.store.filePath), { recursive: true, force: true });
}

/* === TEST 4: ArcHttpChainProvider (Zero-Dep fetch() Adapter Contract) === */
{
  const posted = [];
  const arc = new ArcHttpChainProvider({
    arcUrl: 'https://arc.example.invalid/',
    apiKey: 'test-key',
    getAnchorAndHeaders: async () => ({
      baseHeight: 1000n, anchor: { height: 1000n, id: ANCHOR_ID }, headers: [BLOCK_HEADER],
    }),
    fetchImpl: async (url, init) => {
      posted.push({ url, headers: init.headers, body: JSON.parse(init.body) });
      return { ok: true, status: 200, text: async () => '{"txStatus":"SEEN_ON_NETWORK"}' };
    },
  });
  const spv = await arc.getSpvOptions('atomic');
  assert.equal(spv.mode, 'atomic');
  assert.equal(spv.anchor.height, 1000n);
  const res = await arc.broadcast('abcd', new Uint8Array([0x01, 0x02]));
  assert.equal(res.accepted, true);
  assert.equal(posted.length, 1);
  assert.equal(posted[0].url, 'https://arc.example.invalid/v1/tx');
  assert.equal(posted[0].headers.authorization, 'Bearer test-key');
  assert.equal(posted[0].body.rawTx, '0102');
}

console.log('WALLET_KIT_JS_OK brc100_history_restart=ok brc46_relinquish=ok recipes=3/3 arc_http=ok negative_controls=ok');
