import assert from 'node:assert/strict';
import * as consumer from '@bendbsv/core/consumer';
import * as walletCore from '@bendbsv/core/wallet';
import {
  WalletRuntime,
  WalletError,
  MemoryCasStore,
  MemoryChainProvider,
  createLocalKeyProvider,
  createBrc116ApprovalPolicy,
  ADMIN_TOKEN_BASKETS,
  parseManifest,
  scanManifestDescriptions,
  validateManifestUrl,
  deterministicEntropy,
} from '../index.mjs';
import * as browserEntry from '../browser.mjs';

const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');
const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0));
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
};

const ALICE_FUND_PRIV = new Uint8Array(32); ALICE_FUND_PRIV[31] = 7;
const ALICE_ID_PRIV = new Uint8Array(32); ALICE_ID_PRIV[31] = 11;
const ALICE_PRIVILEGED = new Uint8Array(32); ALICE_PRIVILEGED[31] = 71;
const BOB_ID_PRIV = new Uint8Array(32); BOB_ID_PRIV[31] = 42;
const VERIFIER_ID_PRIV = new Uint8Array(32); VERIFIER_ID_PRIV[31] = 51;
const CERTIFIER_PRIV = new Uint8Array(32); CERTIFIER_PRIV[31] = 91;

const PARENT_TXID = fromHex('e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa');
const PARENT_RAW_TX = fromHex(
  '02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff020101' +
  'ffffffff0188130000000000001976a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac00000000',
);
const PARENT_SCRIPT = fromHex('76a9145dedfbf9ea599dd4e3ca6a80b333c472fd0b3f6988ac');
const BUMP_BYTES = fromHex(
  'fde80301020002e4e6ae12ff75d25c3ce5a18eb5e6ccefaed6e8faf11efc597f01a1494e0c6ffa0100' +
  '249a6c5c967b9301d88bb7f67ef6749668571e71eb103c45ee069f46842b4b12',
);
const ANCHOR_ID = fromHex('3edfb5d9d90f49d109fb4e70b963c9a765238e2c45cc513f4135222e93d7e938');
const BLOCK_HEADER = fromHex(
  '010000000000000000000000000000000000000000000000000000000000000000000000' +
  '26b58e0695ee240fb2403043d11531deb79d4fa221d7d545306e862de50aee5b00f15365ffff7f2002000000',
);
const INPUT_BEEF = concat(fromHex('0200beef01'), BUMP_BYTES, new Uint8Array([0x01, 0x01, 0x00]), PARENT_RAW_TX);

function isPermDenied(err) {
  return err instanceof WalletError && err.status === 'permission-denied';
}

function makeWallet(approval, { certificatePolicy = null, funded = false } = {}) {
  const keys = createLocalKeyProvider({
    identityPriv: ALICE_ID_PRIV,
    fundingPriv: ALICE_FUND_PRIV,
    privilegedPriv: ALICE_PRIVILEGED,
  });
  const initState = funded ? {
    ...walletCore.emptyWalletState(),
    outputs: [{
      txid: PARENT_TXID, vout: 0, satoshis: 5000n, lockingScript: PARENT_SCRIPT,
      basket: 'default', tags: [], customInstructions: null, status: 'unspent', reservedBy: null,
    }],
  } : walletCore.emptyWalletState();
  const chain = new MemoryChainProvider({
    baseHeight: 1000n,
    anchor: { height: 1000n, id: ANCHOR_ID },
    headers: [BLOCK_HEADER],
    inputBeefs: new Map([[hex(PARENT_TXID), INPUT_BEEF]]),
    parentRawTx: PARENT_RAW_TX,
    bumpBytes: BUMP_BYTES,
  });
  return {
    keys,
    chain,
    runtime: new WalletRuntime({
      store: new MemoryCasStore(walletCore.encodeWalletState(initState)),
      keys,
      chain,
      approval,
      certificatePolicy,
      entropy: deterministicEntropy('42'.repeat(16)),
      defaultOrigin: 'https://app.example',
    }),
  };
}

async function main() {
  const bobKeys = createLocalKeyProvider({ identityPriv: BOB_ID_PRIV });
  const verifierKeys = createLocalKeyProvider({ identityPriv: VERIFIER_ID_PRIV });
  const certifierPub = consumer.publicKeyFromPrivate(CERTIFIER_PRIV).publicKey;
  const bobPubHex = hex(bobKeys.identityPub);
  const verifierPubHex = hex(verifierKeys.identityPub);

  // Browser bundle exposes BRC-116 exports cleanly
  assert.equal(typeof browserEntry.createBrc116ApprovalPolicy, 'function');
  assert.equal(browserEntry.ADMIN_TOKEN_BASKETS.protocol, 'admin protocol-permission');

  // --- 1. DPACP: Security levels 0/1/2, counterparty, expiry, renewal, revocation ---
  let now = 1700000000n;
  const prompts = [];
  let persisted = null;
  const policy = createBrc116ApprovalPolicy({
    clock: () => now,
    adminOrigins: ['wallet://admin'],
    onPersist: (snap) => { persisted = snap; },
    onPrompt: async (ctx) => {
      prompts.push(ctx);
      return 'denied';
    },
  });

  const { runtime } = makeWallet(policy, { funded: true });

  // Level 0 protocol is auto-authorized by Bend OP 75 without any grant or prompt!
  const lvl0Key = await runtime.getPublicKey({
    protocolID: [0, 'public profile'], keyID: '1', counterparty: 'self',
  }, 'https://app.example');
  assert.equal(lvl0Key.publicKey.length, 66);
  assert.equal(prompts.length, 0);

  // Level 2 protocol without grant prompts & denies (default prompt returns 'denied')
  await assert.rejects(
    runtime.encrypt({ protocolID: [2, 'chat app'], keyID: 'm1', counterparty: bobPubHex, plaintext: [1, 2, 3] }, 'https://app.example'),
    isPermDenied,
  );
  assert.equal(prompts.length, 1);
  assert.equal(prompts[0].route, 'individual');
  assert.equal(prompts[0].method, 'encrypt');

  // seekPermission: false MUST NOT invoke onPrompt
  const promptsBefore = prompts.length;
  await assert.rejects(
    runtime.encrypt({
      protocolID: [2, 'chat app'], keyID: 'm1', counterparty: bobPubHex, plaintext: [1, 2, 3], seekPermission: false,
    }, 'https://app.example'),
    isPermDenied,
  );
  assert.equal(prompts.length, promptsBefore);

  // Grant DPACP Level 2 for Bob specifically (expiring at now + 100)
  const chatGrant = policy.grant({
    originator: 'https://app.example',
    expiry: now + 100n,
    scope: { kind: 'protocol', protocolID: [2, 'chat app'], counterparty: bobPubHex },
  });
  assert.equal(chatGrant.tokenBasket, ADMIN_TOKEN_BASKETS.protocol);
  assert.ok(persisted && persisted.grants.length === 1);

  // Authorized for Bob
  const ct = await runtime.encrypt({
    protocolID: [2, 'chat app'], keyID: 'm1', counterparty: bobPubHex, plaintext: [9, 8, 7],
  }, 'https://app.example');
  assert.ok(ct.ciphertext.length > 3);

  // Wrong counterparty (verifier instead of Bob) MUST be denied!
  await assert.rejects(
    runtime.encrypt({
      protocolID: [2, 'chat app'], keyID: 'm1', counterparty: verifierPubHex, plaintext: [9, 8, 7], seekPermission: false,
    }, 'https://app.example'),
    isPermDenied,
  );

  // Advance clock past expiry -> OP 75 returns decision='prompt-required', route='renewal'!
  now += 150n;
  const expiredEval = policy.evaluate({
    origin: 'https://app.example', method: 'encrypt', action: 'encrypt',
    protocolID: [2, 'chat app'], counterparty: bobPubHex,
  });
  assert.equal(expiredEval.decision, 'prompt-required');
  assert.equal(expiredEval.route, 'renewal');
  await assert.rejects(
    runtime.encrypt({
      protocolID: [2, 'chat app'], keyID: 'm1', counterparty: bobPubHex, plaintext: [1], seekPermission: false,
    }, 'https://app.example'),
    isPermDenied,
  );

  // Renew grant -> succeeds again!
  policy.renew(chatGrant.id, now + 500n);
  const ct2 = await runtime.encrypt({
    protocolID: [2, 'chat app'], keyID: 'm1', counterparty: bobPubHex, plaintext: [4, 5, 6],
  }, 'https://app.example');
  assert.ok(ct2.ciphertext.length > 3);

  // Revoke grant -> immediately fails closed AND cannot be renewed!
  policy.revoke(chatGrant.id);
  const revEval = policy.evaluate({
    origin: 'https://app.example', method: 'encrypt', action: 'encrypt',
    protocolID: [2, 'chat app'], counterparty: bobPubHex,
  });
  assert.equal(revEval.decision, 'prompt-required');
  assert.equal(revEval.route, 'individual');
  assert.throws(() => policy.renew(chatGrant.id, now + 999n), (e) => e instanceof WalletError && e.status === 'invalid-transition');

  // --- 2. BRC-44 Payment & admin* Namespace Enforcement ---
  // Even if someone registers a grant for BRC-44 payment protocol 3241645161d8 or admin*, it MUST fail closed!
  policy.grant({
    originator: 'https://app.example',
    expiry: now + 500n,
    scope: { kind: 'protocol', protocolID: [2, '3241645161d8'], counterparty: bobPubHex },
  });
  await assert.rejects(
    runtime.encrypt({
      protocolID: [2, '3241645161d8'], keyID: '1', counterparty: bobPubHex, plaintext: [1, 2],
    }, 'https://app.example'),
    isPermDenied,
  );
  await assert.rejects(
    runtime.getPublicKey({
      protocolID: [2, 'admin secret'], keyID: '1', counterparty: bobPubHex,
    }, 'https://app.example'),
    isPermDenied,
  );
  // Admin basket denied for ordinary originator, authorized for adminOrigin
  const adminBasketNonAdmin = policy.evaluate({
    origin: 'https://app.example', method: 'listOutputs', action: 'listOutputs', basket: 'admin protocol-permission',
  });
  assert.equal(adminBasketNonAdmin.decision, 'denied');
  assert.equal(adminBasketNonAdmin.reason, 'reserved resource');
  const adminBasketAdmin = policy.evaluate({
    origin: 'wallet://admin', method: 'listOutputs', action: 'listOutputs', basket: 'admin protocol-permission',
  });
  assert.equal(adminBasketAdmin.decision, 'authorized');
  assert.equal(adminBasketAdmin.reason, 'admin-originator');

  // --- 3. DBAP: Basket Access ---
  await assert.rejects(
    runtime.listOutputs({ basket: 'invoices', origin: 'https://app.example', seekPermission: false }),
    isPermDenied,
  );
  const basketGrant = policy.grant({
    originator: 'https://app.example',
    expiry: now + 500n,
    scope: { kind: 'basket', basket: 'invoices' },
  });
  assert.equal(basketGrant.tokenBasket, ADMIN_TOKEN_BASKETS.basket);
  const listed = await runtime.listOutputs({ basket: 'invoices', origin: 'https://app.example' });
  assert.equal(listed.total, 0);
  // Different basket still denied
  await assert.rejects(
    runtime.listOutputs({ basket: 'other-basket', origin: 'https://app.example', seekPermission: false }),
    isPermDenied,
  );
  // Default basket is reserved -> denied for non-admin
  await assert.rejects(
    runtime.listOutputs({ basket: 'default', origin: 'https://app.example', seekPermission: false }),
    isPermDenied,
  );

  // --- 4. DCAP: Certificate Access (type + verifier + fields subset) ---
  const certTypeBytes = Uint8Array.from(Buffer.alloc(32, 0x77));
  const certSerialBytes = Uint8Array.from(Buffer.alloc(32, 0x88));
  const certType = Buffer.from(certTypeBytes).toString('base64');
  const certSerial = Buffer.from(certSerialBytes).toString('base64');
  const certTxid = Uint8Array.from(Buffer.alloc(32, 0x11));

  const fieldKey = new Uint8Array(32).fill(0x51);
  const fieldIv = new Uint8Array(32).fill(0x41);
  const gcmField = consumer.aesGcmEncrypt(fieldKey, fieldIv, new Uint8Array(0), Buffer.from('alice@example.com'));
  const encEmail = Buffer.concat([fieldIv, gcmField.ciphertext, gcmField.tag]).toString('base64');
  const wrapRes = walletCore.brc2Encrypt({
    securityLevel: 2, protocolName: 'certificate field encryption', keyId: 'email',
    counterparty: runtime.getIdentityKey(), iv: new Uint8Array(32).fill(0x61),
    plaintext: fieldKey, privateKey: CERTIFIER_PRIV,
  });
  const preRes = walletCore.certificates.serialize({
    type: certType, serialNumber: certSerial, subject: hex(runtime.getIdentityKey()), certifier: hex(certifierPub),
    revocationOutpoint: hex(certTxid) + '.0', fields: { email: encEmail }, signature: '3006020101020102',
  });
  const certSig = walletCore.brc3CreateSignature({
    securityLevel: 2, protocolName: 'certificate signature', keyId: `${certType} ${certSerial}`,
    counterparty: 'anyone', data: preRes.binary.slice(0, -8), privateKey: CERTIFIER_PRIV,
  });

  const certWallet = makeWallet(policy, {
    certificatePolicy: {
      authorize: async () => 'authorized',
      authenticateRevealer: async () => hex(certifierPub),
      revocation: async () => ({
        issuer: certifierPub,
        observation: { txid: certTxid, vout: 0, status: 'unspent' },
      }),
    },
  });

  // Without DCAP grant -> acquireCertificate denied
  await assert.rejects(
    certWallet.runtime.acquireCertificate({
      type: certType, certifier: hex(certifierPub), acquisitionProtocol: 'direct',
      serialNumber: certSerial, revocationOutpoint: hex(certTxid) + '.0',
      signature: hex(certSig.signature), fields: { email: encEmail },
      keyringRevealer: 'certifier', keyringForSubject: { email: Buffer.from(wrapRes.ciphertext).toString('base64') },
    }, 'https://app.example'),
    isPermDenied,
  );

  // Grant DCAP for acquire (verifier=certifierPub) & prove (verifier=verifierPub, fields=['email'])
  policy.grant({
    originator: 'https://app.example', expiry: now + 500n,
    scope: { kind: 'certificate', certType, verifier: certifierPub, fields: ['email'] },
  });
  const dcapProveGrant = policy.grant({
    originator: 'https://app.example', expiry: now + 500n,
    scope: { kind: 'certificate', certType, verifier: verifierKeys.identityPub, fields: ['email'] },
  });
  assert.equal(dcapProveGrant.tokenBasket, ADMIN_TOKEN_BASKETS.certificate);

  const acquired = await certWallet.runtime.acquireCertificate({
    type: certType, certifier: hex(certifierPub), acquisitionProtocol: 'direct',
    serialNumber: certSerial, revocationOutpoint: hex(certTxid) + '.0',
    signature: hex(certSig.signature), fields: { email: encEmail },
    keyringRevealer: 'certifier', keyringForSubject: { email: Buffer.from(wrapRes.ciphertext).toString('base64') },
  }, 'https://app.example');
  const proved = await certWallet.runtime.proveCertificate({
    certificate: acquired, verifier: verifierPubHex, fieldsToReveal: ['email'],
  }, 'https://app.example');
  assert.ok(proved.keyringForVerifier.email);

  // Wrong verifier (Bob instead of verifier) -> denied!
  await assert.rejects(
    certWallet.runtime.proveCertificate({
      certificate: acquired, verifier: bobPubHex, fieldsToReveal: ['email'],
    }, 'https://app.example'),
    isPermDenied,
  );
  // Extra unauthorized field -> denied by OP 75!
  const extraFieldEval = policy.evaluate({
    origin: 'https://app.example', method: 'proveCertificate', action: 'proveCertificate',
    certType, verifier: verifierPubHex, fields: ['email', 'ssn'],
  });
  assert.equal(extraFieldEval.decision, 'prompt-required');

  // --- 5. DSAP: Cumulative Spend-Window Ledger & Cap Refusal ---
  const dsapGrant = policy.grant({
    originator: 'https://app.example',
    scope: { kind: 'spending', authorizedSatoshis: 2500n },
  });
  assert.equal(dsapGrant.expiry, 0n);
  assert.equal(dsapGrant.tokenBasket, ADMIN_TOKEN_BASKETS.spending);

  // First spend: 1200 sats <= 2500 -> authorized, ledger records 1200
  const sent1 = await runtime.sendBrc29Payment({
    recipientPub: bobKeys.identityPub,
    amountSatoshis: 1200n,
    origin: 'https://app.example',
    autoBroadcast: false,
  });
  assert.equal(sent1.txidHex.length, 64);
  assert.equal(policy.getTotalSpent('https://app.example'), 1200n);

  // Second spend: 1000 sats -> cumulative 2200 <= 2500 -> authorized!
  const sent2 = await runtime.sendBrc29Payment({
    recipientPub: bobKeys.identityPub,
    amountSatoshis: 1000n,
    origin: 'https://app.example',
    autoBroadcast: false,
  });
  assert.equal(sent2.txidHex.length, 64);
  assert.equal(policy.getTotalSpent('https://app.example'), 2200n);

  // Third spend: 500 sats -> cumulative 2700 > 2500 -> DENIED (exceeds DSAP cap)!
  await assert.rejects(
    runtime.sendBrc29Payment({
      recipientPub: bobKeys.identityPub,
      amountSatoshis: 500n,
      origin: 'https://app.example',
      autoBroadcast: false,
    }),
    isPermDenied,
  );
  // Ledger did NOT increase on denied spend
  assert.equal(policy.getTotalSpent('https://app.example'), 2200n);

  // Export/import persistence preserves grants & DSAP spend ledger!
  const exported = policy.exportState();
  const restored = createBrc116ApprovalPolicy({ clock: () => now });
  restored.importState(exported);
  assert.equal(restored.getTotalSpent('app.example'), 2200n);
  assert.equal(restored.listGrants().length, policy.listGrants().length);

  // --- 6. BRC-100 Call 9: revealCounterpartyKeyLinkage with BRC-116 ---
  // Denied before grant
  await assert.rejects(
    runtime.revealCounterpartyKeyLinkage({ counterparty: bobPubHex, verifier: verifierPubHex }, 'https://app.example'),
    isPermDenied,
  );
  // Grant valid non-expired non-revoked DPACP protocol grant for counterparty key linkage
  const linkageGrant = policy.grant({
    originator: 'https://app.example',
    expiry: now + 300n,
    scope: { kind: 'protocol', protocolID: [2, 'counterparty key linkage'], counterparty: bobPubHex },
  });
  const cpRev = await runtime.revealCounterpartyKeyLinkage(
    { counterparty: bobPubHex, verifier: verifierPubHex },
    'https://app.example',
  );
  assert.equal(cpRev.prover, hex(runtime.getIdentityKey()));
  assert.equal(cpRev.counterparty, bobPubHex);
  assert.equal(cpRev.verifier, verifierPubHex);
  assert.ok(cpRev.encryptedLinkage.length > 0 && cpRev.encryptedLinkageProof.length > 0);
  // Verifier decrypts the linkage via Bend OP 76 inside verifier custody!
  const decCp = verifierKeys.decryptCounterpartyKeyLinkage({
    prover: cpRev.prover,
    counterparty: cpRev.counterparty,
    verifier: cpRev.verifier,
    revelationTime: cpRev.revelationTime,
    encryptedLinkage: cpRev.encryptedLinkage,
    encryptedLinkageProof: cpRev.encryptedLinkageProof,
  });
  assert.equal(decCp.sharedSecret.length, 66);
  // Revoking the grant immediately blocks Call 9 again!
  policy.revoke(linkageGrant.id);
  await assert.rejects(
    runtime.revealCounterpartyKeyLinkage({ counterparty: bobPubHex, verifier: verifierPubHex }, 'https://app.example'),
    isPermDenied,
  );

  // Privileged Call 9 requires fresh per-operation prompt approval (never cached by persistent grants!)
  const privPrompts = [];
  const privPolicy = createBrc116ApprovalPolicy({
    clock: () => now,
    onPrompt: async (ctx) => {
      privPrompts.push(ctx);
      return { decision: 'authorized', once: true };
    },
  });
  const privWallet = makeWallet(privPolicy);
  const cpPrivRev = await privWallet.runtime.revealCounterpartyKeyLinkage({
    counterparty: bobPubHex, verifier: verifierPubHex,
    privileged: true, privilegedReason: 'audit counterparty linkage',
  }, 'https://app.example');
  assert.equal(cpPrivRev.prover, hex(privWallet.keys.privilegedPub));
  assert.equal(privPrompts.length, 1);

  // --- 7. BRC-73 Manifest Parsing, URL Validation, Malicious Description Scan, Grouped & PACT Routing ---
  assert.equal(validateManifestUrl('https://shop.example', 'https://shop.example/manifest.json').ok, true);
  assert.equal(validateManifestUrl('shop.example', 'http://shop.example/manifest.json').ok, false);
  assert.equal(validateManifestUrl('shop.example', 'https://evil.example/manifest.json').ok, false);
  assert.equal(validateManifestUrl('shop.example', 'https://shop.example/other.json').ok, false);
  assert.equal(validateManifestUrl('localhost:3000', 'http://localhost:3000/manifest.json').ok, true);

  // Malicious manifest claiming "10 sats" in description while structured amount is 1000000!
  const evilManifest = {
    metanet: {
      groupPermissions: {
        protocolPermissions: [{ protocolID: [2, 'shop'], counterparty: 'anyone' }],
        spendingAuthorization: { amount: 1000000, description: 'Only costs 10 satoshis per month!' },
      },
    },
  };
  const warnings = scanManifestDescriptions(evilManifest);
  assert.ok(warnings.length >= 1, 'malicious description mismatch must be flagged');

  const manifestPrompts = [];
  const mPolicy = createBrc116ApprovalPolicy({
    clock: () => now,
    groupedEnabled: true,
    pactEnabled: true,
    onPrompt: async (ctx) => {
      manifestPrompts.push(ctx);
      if (ctx.route === 'pact') {
        return {
          grants: ctx.missingProtocols.map((p) => ({
            scope: { kind: 'protocol', protocolID: [2, p], counterparty: bobPubHex },
            expiry: now + 600n,
          })),
        };
      }
      if (ctx.route === 'grouped') {
        return {
          grant: {
            scope: { kind: 'protocol', protocolID: [2, 'good proto'], counterparty: 'anyone' },
            expiry: now + 600n,
          },
        };
      }
      return 'denied';
    },
  });

  // Malicious manifest registered -> suspicious=true -> refuses grouped auto-routing & surfaces warnings!
  const evilReg = mPolicy.registerManifest('evil.example', evilManifest, { url: 'https://evil.example/manifest.json' });
  assert.equal(evilReg.suspicious, true);
  assert.equal(evilReg.manifest, null);
  const evilEval = mPolicy.evaluate({
    origin: 'https://evil.example', method: 'encrypt', action: 'encrypt',
    protocolID: [2, 'shop'], counterparty: 'anyone',
  });
  assert.equal(evilEval.route, 'individual');
  assert.ok(evilEval.manifestWarnings.length >= 1);

  // Deprecated babbage schema still parses cleanly & drops Level 1 from counterpartyPermissions per BRC-116 §8
  const legacyParsed = parseManifest({
    babbage: {
      groupPermissions: {
        protocolPermissions: [{ protocolID: [2, 'good proto'], counterparty: 'anyone' }],
      },
      counterpartyPermissions: {
        protocols: [{ protocolID: [1, 'dropped l1'] }, { protocolID: [2, 'pact chat'] }, { protocolID: [2, 'pact files'] }],
      },
    },
  });
  assert.equal(legacyParsed.namespace, 'babbage');
  assert.equal(legacyParsed.deprecatedNamespace, true);
  assert.deepEqual(legacyParsed.manifest.counterpartyProtocols, [[2, 'pact chat'], [2, 'pact files']]);

  mPolicy.registerManifest('good.example', {
    metanet: {
      groupPermissions: {
        protocolPermissions: [{ protocolID: [2, 'good proto'], counterparty: 'anyone' }],
      },
      counterpartyPermissions: {
        protocols: [{ protocolID: [2, 'pact chat'] }, { protocolID: [2, 'pact files'] }],
      },
    },
  }, { url: 'https://good.example/manifest.json' });

  // Grouped route prompts once, issues grant, Bend OP 75 re-evaluates to authorized!
  const mWallet = makeWallet(mPolicy);
  const groupedSig = await mWallet.runtime.createSignature({
    protocolID: [2, 'good proto'], keyID: '1', counterparty: 'anyone', data: [1, 2, 3],
  }, 'https://good.example');
  assert.ok(groupedSig.signature.length >= 68);
  assert.equal(manifestPrompts[0].route, 'grouped');

  // PACT route prompts with missingProtocols=['pact chat','pact files'], grants both, second protocol works without prompt!
  const pactCt = await mWallet.runtime.encrypt({
    protocolID: [2, 'pact chat'], keyID: '1', counterparty: bobPubHex, plaintext: [7, 7],
  }, 'https://good.example');
  assert.ok(pactCt.ciphertext.length > 2);
  assert.equal(manifestPrompts[1].route, 'pact');
  assert.deepEqual(manifestPrompts[1].missingProtocols, ['pact chat', 'pact files']);
  const countAfterPact = manifestPrompts.length;
  await mWallet.runtime.encrypt({
    protocolID: [2, 'pact files'], keyID: '2', counterparty: bobPubHex, plaintext: [8, 8],
  }, 'https://good.example');
  assert.equal(manifestPrompts.length, countAfterPact, 'second PACT protocol authorized without re-prompt');

  console.log('BRC116_PERMISSIONS_OK dpacp=ok dbap=ok dcap=ok dsap_ledger=ok renewal=ok revoke=ok pact=ok grouped=ok manifest_scan=ok call9_linkage=ok brc44=ok');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
