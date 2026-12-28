import assert from 'node:assert/strict';
import * as wallet from '@bendbsv/core/wallet';
import {
  MemoryCasStore,
  WalletRuntime,
  createLocalKeyProvider,
  deterministicEntropy,
  normalizeActionLabel,
  classifyPScheme,
  parseBrc98Invoice,
  evaluatePProtocol,
  evaluatePBasket,
  evaluatePLabel,
  applyPLabelQuery,
  queryActionsWithPLabels,
} from '../browser.mjs';
import { handleBrc100 } from '../extension/brc100.mjs';

const origin = 'https://spine-f.example';

// ============================================================================
// 1. BRC-98: P Protocols (composite invoice, all-level rejection, installed rules)
// ============================================================================
{
  const inv = parseBrc98Invoice('2-p 222 xxxxx-kkkkk');
  assert.deepEqual(inv, {
    status: 'ok',
    level: 2,
    schemeId: '222',
    remainder: 'xxxxx',
    keyId: 'kkkkk',
  });
  assert.throws(() => parseBrc98Invoice('3-p 222 xxxxx-kkkkk'), { status: 'invalid-format' });

  const longScheme = 'Custom-Long-MixedCase-Protocol-Identifier-Over-30-Chars';
  const runtime = new WalletRuntime({
    store: new MemoryCasStore(wallet.emptyWalletState()),
    keys: {},
    chain: {},
    approval: { authorize: async () => 'authorized' },
    protocolModules: [
      {
        schemeId: '222',
        allowedPayloadPrefix: 'xxxxx',
        allowedKeyPrefix: 'kkkkk',
        counterparty: 'alice-key',
        action: 'require-prompt',
      },
      {
        schemeId: longScheme,
        allowedPayloadPrefix: 'v2/',
        action: 'allow',
      },
    ],
  });

  // Unsupported scheme rejected at ALL security levels 0, 1, 2
  for (const level of [0, 1, 2]) {
    assert.throws(
      () => runtime.evaluateProtocolPermission({ level, protocolName: 'p unknown pay', keyId: 'k1' }),
      { status: 'unsupported' },
    );
  }
  // Padded/uppercase variant cannot bypass reserved-prefix guard
  assert.throws(
    () => runtime.evaluateProtocolPermission({ level: 0, protocolName: '  P unknown pay  ', keyId: 'k1' }),
    { status: 'unsupported' },
  );

  // Installed rules enforced
  const dec = runtime.evaluateProtocolPermission({
    level: 2, protocolName: 'p 222 xxxxx', keyId: 'kkkkk', counterparty: 'alice-key',
  });
  assert.equal(dec.kind, 'module-decision');
  assert.equal(dec.action, 'require-prompt');
  assert.throws(
    () => runtime.evaluateProtocolPermission({
      level: 2, protocolName: 'p 222 xxxxx', keyId: 'kkkkk', counterparty: 'bob-key',
    }),
    { status: 'permission-denied' },
  );
  const longDec = runtime.evaluateProtocolPermission({
    level: 1, protocolName: `p ${longScheme} v2/auth`, keyId: 'any-k',
  });
  assert.equal(longDec.kind, 'module-decision');
  assert.equal(longDec.action, 'allow');
  assert.equal(longDec.schemeId, longScheme);

  // Live end-to-end BRC-98 crypto execution through WalletRuntime + Bend OP 43/71/72:
  // installed BRC-98 module authorizes real getPublicKey, encrypt/decrypt, HMAC, and ECDSA sign/verify;
  // uninstalled or mismatched p-protocols fail closed atomically upstream in Bend.
  const idPriv = new Uint8Array(32);
  idPriv[31] = 0x11;
  const fundPriv = new Uint8Array(32);
  fundPriv[31] = 0x22;
  const cryptoRt = new WalletRuntime({
    store: new MemoryCasStore(wallet.emptyWalletState()),
    keys: createLocalKeyProvider({ identityPriv: idPriv, fundingPriv: fundPriv }),
    chain: {},
    entropy: deterministicEntropy('42'.repeat(32)),
    approval: { authorize: async () => 'authorized' },
    protocolModules: [
      {
        schemeId: '222',
        allowedPayloadPrefix: 'inv',
        allowedKeyPrefix: 'k',
        counterparty: 'any',
        action: 'allow',
      },
    ],
  });
  await assert.rejects(
    () => cryptoRt.getPublicKey({ protocolID: [2, 'p 999 inv1'], keyID: 'k1', counterparty: 'self', forSelf: true }, origin),
    { status: 'unsupported' },
  );
  await assert.rejects(
    () => cryptoRt.getPublicKey({ protocolID: [2, 'p 222 wrong'], keyID: 'k1', counterparty: 'self', forSelf: true }, origin),
    { status: 'permission-denied' },
  );
  const pPub = await cryptoRt.getPublicKey({ protocolID: [2, 'p 222 inv1'], keyID: 'k1', counterparty: 'self', forSelf: true }, origin);
  assert.equal(pPub.publicKey.length, 66);
  const msgBytes = new TextEncoder().encode('brc98-e2e-payload');
  const enc = await cryptoRt.encrypt({ protocolID: [2, 'p 222 inv1'], keyID: 'k1', counterparty: 'self', plaintext: msgBytes }, origin);
  const decPt = await cryptoRt.decrypt({ protocolID: [2, 'p 222 inv1'], keyID: 'k1', counterparty: 'self', ciphertext: enc.ciphertext }, origin);
  assert.deepEqual(Uint8Array.from(decPt.plaintext), msgBytes);
  const macRes = await cryptoRt.createHmac({ protocolID: [2, 'p 222 inv1'], keyID: 'k1', counterparty: 'self', data: msgBytes }, origin);
  assert.equal(macRes.hmac.length, 32);
  const verMac = await cryptoRt.verifyHmac({ protocolID: [2, 'p 222 inv1'], keyID: 'k1', counterparty: 'self', data: msgBytes, hmac: macRes.hmac }, origin);
  assert.equal(verMac.valid, true);
  const sigRes = await cryptoRt.createSignature({ protocolID: [2, 'p 222 inv1'], keyID: 'k1', counterparty: 'anyone', data: msgBytes }, origin);
  assert.ok(sigRes.signature.length > 60);
  const verSig = await cryptoRt.verifySignature({ protocolID: [2, 'p 222 inv1'], keyID: 'k1', counterparty: 'anyone', forSelf: true, data: msgBytes, signature: sigRes.signature }, origin);
  assert.equal(verSig.valid, true);
}

// ============================================================================
// 2. BRC-99: P Baskets (pinned p dollarToken xxxxx, >64 KiB script, limits)
// ============================================================================
{
  const cls = classifyPScheme('basket', 'p dollarToken xxxxx');
  assert.equal(cls.kind, 'p-scheme');
  assert.equal(cls.schemeId, 'dollarToken');
  assert.equal(cls.payload, 'xxxxx');

  const runtime = new WalletRuntime({
    store: new MemoryCasStore(wallet.emptyWalletState()),
    keys: {},
    chain: {},
    approval: { authorize: async () => 'authorized' },
    basketModules: [
      {
        schemeId: 'dollarToken',
        requiredScriptPrefix: new Uint8Array([0x51, 0x76]),
        maxAssetCount: 3,
        maxSatoshis: 1000n,
        counterparty: 'any',
        action: 'allow',
      },
    ],
  });

  // Unsupported & padded uppercase rejected
  assert.throws(
    () => runtime.evaluateBasketPermission({ basket: 'p otherToken yyy' }),
    { status: 'unsupported' },
  );
  assert.throws(
    () => runtime.evaluateBasketPermission({ basket: '  P otherToken yyy  ' }),
    { status: 'unsupported' },
  );

  // >64 KiB OP_PUSHDATA4 PushDrop-style locking script accepted when prefix/count/sats pass
  const bigScript = new Uint8Array(70000);
  bigScript[0] = 0x51; bigScript[1] = 0x76; bigScript[2] = 0x4e;
  new DataView(bigScript.buffer).setUint32(3, 70000 - 7, true);
  bigScript.fill(0xbb, 7);
  const ok = runtime.evaluateBasketPermission({
    basket: 'p dollarToken xxxxx', lockingScript: bigScript, assetCount: 2, satoshis: 500n,
  });
  assert.equal(ok.kind, 'module-decision');
  assert.equal(ok.action, 'allow');

  // Script prefix, count, and satoshi violations rejected
  assert.throws(
    () => runtime.evaluateBasketPermission({
      basket: 'p dollarToken xxxxx', lockingScript: new Uint8Array([0x00, 0x6a]), assetCount: 1, satoshis: 100n,
    }),
    { status: 'permission-denied' },
  );
  assert.throws(
    () => runtime.evaluateBasketPermission({
      basket: 'p dollarToken xxxxx', lockingScript: bigScript, assetCount: 4, satoshis: 100n,
    }),
    { status: 'permission-denied' },
  );
  assert.throws(
    () => runtime.evaluateBasketPermission({
      basket: 'p dollarToken xxxxx', lockingScript: bigScript, assetCount: 1, satoshis: 1001n,
    }),
    { status: 'permission-denied' },
  );
}

// ============================================================================
// 3. BRC-65: Label Normalization, 150-row & Chunked Negative-Offset Pagination
// ============================================================================
{
  assert.equal(normalizeActionLabel('  Payment/2026-\u{1F680}  '), 'payment/2026-\u{1F680}');
  assert.equal(normalizeActionLabel('a'.repeat(300)).length, 300);
  assert.throws(() => normalizeActionLabel('a'.repeat(301)), { status: 'too-long' });
  assert.throws(() => normalizeActionLabel('   '), { status: 'too-long' });

  const makeRow = (index, extraLabels = []) => ({
    origin,
    id: Buffer.from([index & 0xff, (index >> 8) & 0xff, ...new Uint8Array(30)]).toString('hex'),
    satoshis: 1000 + index,
    isOutgoing: index % 2 === 0,
    description: `Scale action ${index}`,
    labels: [index % 2 === 0 ? 'invoice-2026' : 'receipt/a', ...extraLabels],
    version: 2,
    lockTime: 1000 + index,
    inputs: [],
    outputs: [],
    trackedIndices: [],
    referenceHex: index.toString(16).padStart(4, '0'),
  });

  // 150 actions: 75 match "invoice-2026" (even indices 0, 2, ..., 148)
  const stored150 = Array.from({ length: 150 }, (_, i) => makeRow(i));
  const store150 = new MemoryCasStore(wallet.emptyWalletState(), { brc100ActionsV1: stored150 });
  const rt150 = new WalletRuntime({
    store: store150, keys: {}, chain: {}, approval: { authorize: async () => 'authorized' },
  });

  // Trimmed/uppercase query label matches normalized lowercase stored label
  const oldPage = await rt150.listActions({ origin, labels: ['  INVOICE-2026  '], limit: 3, offset: 0 });
  assert.equal(oldPage.totalActions, 75);
  assert.deepEqual(oldPage.actions.map(a => a.lockTime), [1000, 1002, 1004]);

  // Negative offsets -1, -2, -100 over 150 rows
  const neg1 = await rt150.listActions({ origin, labels: ['INVOICE-2026'], limit: 3, offset: -1 });
  assert.equal(neg1.totalActions, 75);
  assert.deepEqual(neg1.actions.map(a => a.lockTime), [1148, 1146, 1144]);

  const neg2 = await rt150.listActions({ origin, labels: ['invoice-2026'], limit: 3, offset: -2 });
  assert.equal(neg2.totalActions, 75);
  assert.deepEqual(neg2.actions.map(a => a.lockTime), [1146, 1144, 1142]);

  const neg100 = await rt150.listActions({ origin, labels: ['invoice-2026'], limit: 3, offset: -100 });
  assert.equal(neg100.totalActions, 75);
  assert.deepEqual(neg100.actions, []);

  // Also test through BRC-100 extension handleBrc100
  const extCtx = { version: 'bendbsv-2.0.0', getAuthorizedWallet: () => rt150, requestConnection: () => {} };
  const extNeg = await handleBrc100(
    { method: 'listActions', args: { labels: ['  INVOICE-2026  '], limit: 2, offset: -1 } },
    origin,
    extCtx,
  );
  assert.equal(extNeg.totalActions, 75);
  assert.deepEqual(extNeg.actions.map(a => a.lockTime), [1148, 1146]);

  // Verify nosend status spelling
  const nsState = wallet.emptyWalletState();
  nsState.noSendTxids.push(Uint8Array.from(Buffer.from(stored150[0].id, 'hex')));
  const nsRt = new WalletRuntime({
    store: new MemoryCasStore(nsState, { brc100ActionsV1: [stored150[0]] }),
    keys: {}, chain: {}, approval: { authorize: async () => 'authorized' },
  });
  const nsRes = await nsRt.listActions({ origin, labels: ['invoice-2026'] });
  assert.equal(nsRes.actions[0].status, 'nosend');

  // Chunked negative-offset pagination: pack big labels so selectActions splits chunks
  const padLabels = Array.from({ length: 24 }, (_, i) => (`pad${i}-`).padEnd(295, 'z'));
  const chunkedStore = new MemoryCasStore(wallet.emptyWalletState(), {
    brc100ActionsV1: Array.from({ length: 12 }, (_, i) => makeRow(i, padLabels)),
  });
  const rtChunk = new WalletRuntime({
    store: chunkedStore, keys: {}, chain: {}, approval: { authorize: async () => 'authorized' },
  });
  // Even indices matching invoice-2026: 0, 2, 4, 6, 8, 10 (6 total). offset=-2, limit=3 -> [8, 6, 4]
  const chunkNeg = await rtChunk.listActions({ origin, labels: ['invoice-2026'], limit: 3, offset: -2 });
  assert.equal(chunkNeg.totalActions, 6);
  assert.deepEqual(chunkNeg.actions.map(a => a.lockTime), [1008, 1006, 1004]);
}

// ============================================================================
// 4. BRC-111: P Labels (override/bypass default policy, query input check, 150-row transform)
// ============================================================================
{
  const invLabel = 'p invoicing invoice 2026-02-02';
  const pRows = Array.from({ length: 150 }, (_, i) => ({
    origin,
    id: Buffer.from([i & 0xff, (i >> 8) & 0xff, ...new Uint8Array(30)]).toString('hex'),
    satoshis: 500 + i * 10,
    isOutgoing: i % 2 === 0,
    description: `Invoice action ${i}`,
    labels: [invLabel, 'ledger'],
    version: 2,
    lockTime: 2000 + i,
    inputs: [],
    outputs: [],
    trackedIndices: [],
    referenceHex: i.toString(16).padStart(4, '0'),
  }));

  // Deny-by-default wallet approval policy (no approval provider supplied!)
  const rtMod = new WalletRuntime({
    store: new MemoryCasStore(wallet.emptyWalletState(), { brc100ActionsV1: pRows }),
    keys: {},
    chain: {},
    // approval intentionally omitted -> deny-by-default!
    labelModules: [
      {
        moduleId: 'invoicing',
        createAction: 'allow',
        queryAction: 'allow',
        requiredPayloadPrefix: 'invoice ',
        queryTransform: 'outgoing-only',
      },
      {
        moduleId: 'audit',
        createAction: 'require-prompt',
        queryAction: 'require-prompt',
        requiredPayloadPrefix: 'q/',
        queryTransform: 'strip-module-labels',
      },
    ],
  });

  // Unsupported p-label rejected even when other modules are installed
  await assert.rejects(
    rtMod.listActions({ origin, labels: ['p unknown foo'] }),
    { status: 'permission-denied' },
  );

  // Module query input check: wrong payload prefix rejected
  await assert.rejects(
    rtMod.listActions({ origin, labels: ['p invoicing receipt 2026-02-02'] }),
    { status: 'permission-denied' },
  );

  // Module overrides/bypasses deny-by-default approval AND applies outgoing-only transform + negative offset!
  const modRes = await rtMod.listActions({ origin, labels: [invLabel], limit: 3, offset: -1 });
  assert.equal(modRes.totalActions, 75);
  assert.deepEqual(modRes.actions.map(a => a.lockTime), [2148, 2146, 2144]);
  assert.ok(modRes.actions.every(a => a.isOutgoing));

  // Module requiring prompt fails under deny-by-default, succeeds when approved, and strips p-labels!
  await assert.rejects(
    rtMod.listActions({ origin, labels: ['p audit q/1'] }),
    { status: 'permission-denied' },
  );

  const auditRows = pRows.slice(0, 4).map(r => ({ ...r, labels: ['p audit q/1', 'ledger'] }));
  const rtAudit = new WalletRuntime({
    store: new MemoryCasStore(wallet.emptyWalletState(), { brc100ActionsV1: auditRows }),
    keys: {},
    chain: {},
    approval: { authorize: async () => 'authorized' },
    labelModules: [{
      moduleId: 'audit',
      createAction: 'allow',
      queryAction: 'require-prompt',
      requiredPayloadPrefix: 'q/',
      queryTransform: 'strip-module-labels',
    }],
  });
  const stripped = await rtAudit.listActions({ origin, labels: ['p audit q/1'], includeLabels: true });
  assert.equal(stripped.totalActions, 4);
  for (const act of stripped.actions) {
    assert.ok(!act.labels.some(l => l.startsWith('p ')), `p-label leaked: ${act.labels}`);
    assert.ok(act.labels.includes('ledger'));
    assert.ok(act.labels.some(l => l.startsWith('reference ')));
  }

  // Standalone p_schemes helper sanity
  const ev = evaluatePLabel({ label: invLabel, operation: 'query', rules: rtMod.labelModules });
  assert.equal(ev.kind, 'module-decision');
  assert.equal(ev.action, 'allow');
  const directRows = applyPLabelQuery({
    label: invLabel,
    rules: rtMod.labelModules,
    rows: [
      { id: '1', satoshis: 100n, outgoing: true, status: 'completed', labels: [invLabel] },
      { id: '2', satoshis: 200n, outgoing: false, status: 'completed', labels: [invLabel] },
    ],
  });
  assert.equal(directRows.length, 1);
  assert.equal(directRows[0].id, '1');

  // Unified OP 83 sub-op 7: BRC-114 time window + BRC-111 transform + BRC-65 negative offset in one Bend call
  const unified = queryActionsWithPLabels({
    labels: ['action time from 2000', 'action time to 5000', invLabel],
    labelQueryMode: 'all',
    limit: 1,
    offset: -1,
    rules: rtMod.labelModules,
    rows: [
      { id: 'r1', satoshis: 100n, outgoing: true, status: 'completed', createdAtMs: 1000n, labels: [invLabel] },
      { id: 'r2', satoshis: 200n, outgoing: true, status: 'completed', createdAtMs: 2000n, labels: [invLabel] },
      { id: 'r3', satoshis: 300n, outgoing: false, status: 'completed', createdAtMs: 3000n, labels: [invLabel] },
      { id: 'r4', satoshis: 400n, outgoing: true, status: 'completed', createdAtMs: 4000n, labels: [invLabel] },
      { id: 'r5', satoshis: 500n, outgoing: true, status: 'completed', createdAtMs: 5000n, labels: [invLabel] },
    ],
  });
  assert.equal(unified.total, 2);
  assert.equal(unified.hasTimeFilter, true);
  assert.equal(unified.needsPrompt, false);
  assert.equal(unified.rows.length, 1);
  assert.equal(unified.rows[0].id, 'r4');

  const pb = evaluatePBasket({ basket: 'my-basket' });
  assert.equal(pb.kind, 'standard');
  const pp = evaluatePProtocol({ level: 2, protocolName: 'my-proto', keyId: 'k1' });
  assert.equal(pp.kind, 'standard');
}

console.log('BRC98_99_65_111_WALLET_OK');
