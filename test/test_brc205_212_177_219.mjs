// Spine F Wave 2d live wallet integration test:
//   - BRC-205: Extensible getVersion strings (7..2048B), account-label, percent-decoding,
//              opaque-legacy non-fatal handling, extension/brc100.mjs validVersionString.
//   - BRC-212: Compact base64url feature flags (including digit mapping 7B/7BAA),
//              30-byte budget formatting, and OR-equivalence with BRC-205 attributes.
//   - BRC-177: Action label-list fold (root/child/batch/duplicates), never-mode
//              permanent disposition (tick-immune, abort refused post-release),
//              portable BRC177-LIFECYCLE-V1 never statement.
//   - BRC-219: Prompt liveness contract (TimeElapsed invariance, seekPermission=false
//              overspend refusal in approval_policy.mjs, no permission timers in
//              extension/page.js & extension/background.mjs, admission & substrate checks).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as consumer from '@bendbsv/core/consumer';
import {
  WalletRuntime,
  WalletError,
  MemoryCasStore,
  MemoryChainProvider,
  createLocalKeyProvider,
  createApprovalPolicy,
} from '../index.mjs';
import { validVersionString, handleBrc100 } from '../extension/brc100.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const identityPriv = Uint8Array.from(Buffer.from('24'.repeat(32), 'hex'));

function makeRuntime(approval = { authorize: async () => 'authorized' }) {
  return new WalletRuntime({
    store: new MemoryCasStore(),
    keys: createLocalKeyProvider({ identityPriv }),
    chain: new MemoryChainProvider(),
    approval,
    version: 'bendbsv-2.0.0',
  });
}

async function main() {
  const rt = makeRuntime();

  // --- 1. BRC-205: extended version strings, account-label, opaque-legacy, extension handler ---
  assert.equal(validVersionString('bendbsv-2.0.0'), true);
  assert.equal(validVersionString('My_Wallet.1-2.0.0'), true);
  const extended = rt.getVersion({
    flags: [0, 3],
    accountLabel: 'Caf\u00e9 Account',
  }).version;
  assert.equal(extended, 'bendbsv-2.0.0; brc212=J; account-label=Caf%C3%A9%20Account;');
  assert.equal(validVersionString(extended), true);

  // Extension handleBrc100 getVersion accepts extended BRC-205 string (>30 bytes)
  const extVer = await handleBrc100({ method: 'getVersion', args: {} }, 'https://app.example', {
    version: extended,
    getAuthorizedWallet: async () => rt,
  });
  assert.deepEqual(extVer, { version: extended });

  // Duplicate key rejected by validVersionString; parsed as base-only with attributesInvalid=true
  assert.equal(validVersionString('bendbsv-2.0.0; a=1; a=1;'), false);
  const dupParsed = rt.parseVersionString('bendbsv-2.0.0; a=1; a=1;');
  assert.equal(dupParsed.kind, 'base-only');
  assert.equal(dupParsed.base, 'bendbsv-2.0.0');
  assert.equal(dupParsed.attributesInvalid, true);

  // Opaque legacy string does not error (BRC-205 R009)
  const legacyParsed = rt.parseVersionString('0.3.80');
  assert.equal(legacyParsed.kind, 'opaque-legacy');
  assert.equal(legacyParsed.accountLabel, null);

  // Invalid account-label (non-NFC NFD e + combining acute) is treated as absent while sibling brc212 remains usable
  const nfdParsed = rt.parseVersionString('bendbsv-2.0.0; brc212=P; account-label=Cafe%CC%81;');
  assert.equal(nfdParsed.kind, 'parsed');
  assert.equal(nfdParsed.accountLabel, null);
  assert.equal(nfdParsed.attributes.brc212, 'P');
  assert.equal(rt.validateAccountLabel('Cafe\u0301').valid, false);
  assert.equal(rt.validateAccountLabel('Caf\u00e9').valid, true);
  assert.equal(rt.isValidVersionExtensionKey('brc212').valid, true);
  assert.equal(rt.isValidVersionExtensionKey('brc0212').valid, false);

  // --- 2. BRC-212: compact feature flags (digit mapping 7B/7BAA, <=30B budget, OR-equivalence) ---
  assert.equal(rt.encodeFeatureFlags([0, 1, 3, 4, 5, 6]).value, '7B');
  assert.deepEqual(rt.decodeFeatureFlags('7B').flags, [0, 1, 3, 4, 5, 6]);
  assert.deepEqual(rt.decodeFeatureFlags('7BAA').flags, [0, 1, 3, 4, 5, 6]);
  assert.equal(rt.hasAdvertisedFeature('bendbsv-2.0.0; brc212=7B;', 3).advertised, true);
  assert.equal(rt.hasAdvertisedFeature('bendbsv-2.0.0; brc177-nosend=2;', 3).advertised, true);
  assert.equal(rt.hasAdvertisedFeature('bendbsv-2.0.0; brc212=B;', 0).advertised, true);
  assert.equal(rt.hasAdvertisedFeature('bendbsv-2.0.0; brc212=e.; brc177-nosend=2;', 3).advertised, true);
  assert.equal(rt.hasAdvertisedFeature('bendbsv-2.0.0; brc212=7B;', 4).advertised, false);

  const compact30 = rt.getVersion({ flags: [0, 1, 2, 3], fitWithin30: true }).version;
  assert.equal(compact30, 'bendbsv-2.0.0; brc212=P;');
  assert.ok(compact30.length <= 30);

  // --- 3. BRC-177: label-list fold, never-mode permanent disposition, lifecycle statement ---
  const lblRoot = rt.validateNosendLabels({
    labels: ['pay', 'p nosend expiry seconds 300', 'p nosend batch'],
    isChild: false,
  });
  assert.equal(lblRoot.mode, 'seconds');
  assert.equal(lblRoot.value, 300n);
  assert.equal(lblRoot.isBatch, true);

  // Duplicate expiry label fails closed
  assert.throws(
    () => rt.validateNosendLabels({ labels: ['p nosend expiry seconds 60', 'p nosend expiry never'] }),
    (e) => e instanceof WalletError,
  );
  // Batch child with reclaimable ancestor cannot declare 'never'
  assert.throws(
    () => rt.validateNosendLabels({
      labels: ['p nosend expiry never'],
      isChild: true,
      hasReclaimableAncestor: true,
    }),
    (e) => e instanceof WalletError,
  );

  // Never-mode lifecycle: release -> ticks/restart/policy-change keep committed; post-release abort rejected
  const neverSt = rt.evaluateNosendNeverTrace({
    phase: 'signable',
    debitedSatoshis: 2500n,
    events: [
      'release',
      { type: 'tick', now: 9999999999n, height: 9999999n },
      'lease-expired',
      'restart',
      'policy-changed',
    ],
  });
  assert.equal(neverSt.phase, 'released');
  assert.equal(neverSt.directive, 'hold-committed');
  assert.equal(neverSt.debitedSatoshis, 2500n);

  const neverAbort = consumer.brc177NeverTrace({
    phase: 'signable',
    debitedSatoshis: 2500n,
    events: ['release', 'abort'],
  });
  assert.equal(neverAbort.status, 'permission-denied');

  // Pre-release abort returns anchor cleanly
  const preAbort = rt.evaluateNosendNeverTrace({
    phase: 'signable',
    debitedSatoshis: 2500n,
    events: ['abort'],
  });
  assert.equal(preAbort.phase, 'cancelled');
  assert.equal(preAbort.directive, 'anchor-returned');
  assert.equal(preAbort.debitedSatoshis, 2500n);

  // Portable BRC177-LIFECYCLE-V1 never statement
  const msg = rt.buildNosendNeverLifecycleMessage({
    network: 'mainnet',
    rootTxid: new Uint8Array(32).fill(0xaa),
    anchorTxid: new Uint8Array(32).fill(0xbb),
    anchorVout: 0,
  }).message;
  const msgText = new TextDecoder().decode(msg);
  assert.ok(msgText.startsWith('BRC177-LIFECYCLE-V1\n'));
  assert.ok(msgText.includes('"mode":"never"'));
  assert.ok(msgText.includes('"value":null'));

  // --- 4. BRC-219: prompt liveness, seekPermission=false overspend, no substrate timers ---
  const promptDone = rt.evaluatePromptTrace({
    phase: 'idle',
    events: ['request-accepted', 'prompt-presented', 'time-elapsed', 'prompt-restored', 'time-elapsed', 'user-granted'],
  });
  assert.equal(promptDone.phase, 'granted');
  assert.equal(promptDone.terminalFailure, null);

  assert.equal(rt.decidePromptAdmission({ interactive: false, seekPermission: true }).decision, 'immediate-cannot-prompt');
  assert.equal(rt.decidePromptAdmission({ interactive: true, seekPermission: false }).decision, 'immediate-denied');
  assert.equal(rt.decidePromptAdmission({ interactive: true, isProbe: true }).decision, 'immediate-grant');
  assert.equal(rt.checkSubstratePermissionTimeout(0).allowed, true);
  assert.equal(rt.checkSubstratePermissionTimeout(120000).allowed, false);

  // Live approval_policy.mjs check (BRC-0219-R007): overspend + seekPermission=false MUST NOT prompt
  let overspendPrompted = false;
  const overspendPolicy = createApprovalPolicy({
    allowedOrigins: ['https://app.example'],
    maxAutoSpendSatoshis: 1000n,
    onPrompt: async () => { overspendPrompted = true; return 'authorized'; },
  });
  const overspendDecision = await overspendPolicy.authorize({
    origin: 'https://app.example',
    action: 'createPayment',
    satoshis: 50000n,
    seekPermission: false,
  });
  assert.equal(overspendDecision, 'denied');
  assert.equal(overspendPrompted, false);

  // Static regression guard on extension substrates (BRC-0219-R003): no fixed permission timers
  const pageSrc = fs.readFileSync(path.join(ROOT, 'extension', 'page.js'), 'utf8');
  const bgSrc = fs.readFileSync(path.join(ROOT, 'extension', 'background.mjs'), 'utf8');
  assert.ok(!pageSrc.includes('120000'), 'extension/page.js must not reintroduce 120s permission timeout');
  assert.ok(!bgSrc.includes('115000'), 'extension/background.mjs must not reintroduce 115s payment timeout');
  assert.ok(!bgSrc.includes('300000'), 'extension/background.mjs must not silently drop pending connections after 300s');

  console.log('WALLET_BRC205_212_177_219_OK');
}

await main();
