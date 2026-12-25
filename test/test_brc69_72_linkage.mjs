#!/usr/bin/env node
/**
 * Live WalletRuntime + Custody (local & delegated) integration tests for:
 *   - BRC-69 (Revealing Key Linkages: Method 1, Method 2, pair-wide BRC-2 consequence,
 *     R003 disclosureWarning before authorization, SelfLinkage & BRC-44 refusals)
 *   - BRC-72 (Protecting BRC-69 Key Linkage Information in Transit: pure BRC-72 payloads
 *     without proof fields, verifier!=anyone, ISO-8601 UTC timestamp validation,
 *     wrong-verifier & GCM tamper rejection)
 *   - Installed @bendbsv/core freshness check (confirms OP 77 BRC-96 exports are present)
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { consumer, wallet as walletCore } from '@bendbsv/core';
import {
  WalletRuntime,
  createLocalKeyProvider,
  createCompanionSignerDevice,
  createDelegatedKeyProvider,
  MemoryCasStore,
  MemoryChainProvider,
  deterministicEntropy,
  createBrc116ApprovalPolicy,
} from '../index.mjs';

const hex = (b) => Buffer.from(b).toString('hex');
const ANYONE_PUB = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';

async function main() {
  // 0. Fresh @bendbsv/core check: OP 77 BRC-96 + OP 76 BRC-69/72 sub-ops 5..10
  assert.equal(typeof consumer.verifySpvWithKnown, 'function', 'installed @bendbsv/core must expose BRC-96 OP 77');
  assert.equal(typeof walletCore.linkage.encryptCounterpartyPayload72, 'function');
  assert.equal(typeof walletCore.linkage.decryptCounterpartyPayload72, 'function');
  assert.equal(typeof walletCore.linkage.encryptSpecificPayload72, 'function');
  assert.equal(typeof walletCore.linkage.decryptSpecificPayload72, 'function');
  assert.equal(typeof walletCore.linkage.deriveBrc2KeyFromRootSecret, 'function');
  assert.equal(typeof walletCore.linkage.deriveOffsetFromSharedSecret, 'function');

  const alicePriv = new Uint8Array(32); alicePriv[31] = 17;
  const aliceFund = new Uint8Array(32); aliceFund[31] = 18;
  const alicePrivKey = new Uint8Array(32); alicePrivKey[31] = 19;
  const bobPriv = new Uint8Array(32); bobPriv[31] = 29;
  const verPriv = new Uint8Array(32); verPriv[31] = 43;
  const wrongPriv = new Uint8Array(32); wrongPriv[31] = 59;

  const bobFund = new Uint8Array(32); bobFund[31] = 30;
  const verFund = new Uint8Array(32); verFund[31] = 44;
  const wrongFund = new Uint8Array(32); wrongFund[31] = 60;
  const aliceKeys = createLocalKeyProvider({ identityPriv: alicePriv, fundingPriv: aliceFund, privilegedPriv: alicePrivKey });
  const bobKeys = createLocalKeyProvider({ identityPriv: bobPriv, fundingPriv: bobFund });
  const verKeys = createLocalKeyProvider({ identityPriv: verPriv, fundingPriv: verFund });
  const wrongKeys = createLocalKeyProvider({ identityPriv: wrongPriv, fundingPriv: wrongFund });
  const delegatedAlice = createDelegatedKeyProvider(createCompanionSignerDevice({
    identityPriv: alicePriv, fundingPriv: aliceFund, privilegedPriv: alicePrivKey,
  }));

  const alicePub = hex(aliceKeys.identityPub);
  const bobPub = hex(bobKeys.identityPub);
  const verPub = hex(verKeys.identityPub);

  let now = 1766620800n;
  const seenPrompts = [];
  const policy = createBrc116ApprovalPolicy({
    clock: () => now,
    onPrompt: async (ctx) => {
      seenPrompts.push(ctx);
      return { decision: 'authorized', once: true };
    },
  });

  const runtime = new WalletRuntime({
    keys: aliceKeys,
    store: new MemoryCasStore(),
    chain: new MemoryChainProvider(),
    entropy: deterministicEntropy('07'.repeat(32)),
    approval: policy,
    defaultOrigin: 'https://audit.example',
  });

  // 1. BRC-69 Method 1 via WalletRuntime: approval prompt MUST receive pair-wide BRC-69 R003 disclosureWarning!
  const cpRev = await runtime.revealCounterpartyKeyLinkage({
    counterparty: bobPub,
    verifier: verPub,
    privileged: true,
    privilegedReason: 'tax audit',
  }, 'https://audit.example');
  assert.equal(seenPrompts.length, 1);
  assert.ok(
    typeof seenPrompts[0].disclosureWarning === 'string'
    && seenPrompts[0].disclosureWarning.includes('pair-wide')
    && seenPrompts[0].disclosureWarning.includes('BRC-2')
    && seenPrompts[0].disclosureWarning.includes('cannot be revoked'),
    'BRC-69 R003 requires pair-wide BRC-2 non-revocable warning before authorization',
  );
  assert.equal(cpRev.prover, hex(aliceKeys.privilegedPub));
  const decCp = verKeys.decryptCounterpartyKeyLinkage({
    prover: cpRev.prover, counterparty: cpRev.counterparty, verifier: cpRev.verifier,
    revelationTime: cpRev.revelationTime,
    encryptedLinkage: cpRev.encryptedLinkage, encryptedLinkageProof: cpRev.encryptedLinkageProof,
  });
  assert.equal(decCp.sharedSecret.length, 66);

  // 2. BRC-69 R002 pair-wide BRC-2 consequence through live wallet:
  //    Grant identity-key Method 1 linkage, encrypt an UNRELATED protocol message via runtime.encrypt,
  //    then show verifier derives the exact AES-256-GCM key from ONLY disclosed root S + public keys!
  policy.grant({
    originator: 'https://audit.example',
    expiry: now + 600n,
    scope: { kind: 'protocol', protocolID: [2, 'counterparty key linkage'], counterparty: bobPub },
  });
  policy.grant({
    originator: 'https://audit.example',
    expiry: now + 600n,
    scope: { kind: 'protocol', protocolID: [2, 'private diary'], counterparty: bobPub },
  });
  const cpIdRev = await runtime.revealCounterpartyKeyLinkage({ counterparty: bobPub, verifier: verPub }, 'https://audit.example');
  const decIdCp = verKeys.decryptCounterpartyKeyLinkage({
    prover: cpIdRev.prover, counterparty: cpIdRev.counterparty, verifier: cpIdRev.verifier,
    revelationTime: cpIdRev.revelationTime,
    encryptedLinkage: cpIdRev.encryptedLinkage, encryptedLinkageProof: cpIdRev.encryptedLinkageProof,
  });
  const secretPlain = Buffer.from('Unrelated protocol plaintext decrypted from Method 1 root S');
  const encRes = await runtime.encrypt({
    protocolID: [2, 'private diary'],
    keyID: 'entry-99',
    counterparty: bobPub,
    plaintext: Array.from(secretPlain),
  }, 'https://audit.example');
  const derivedKey = walletCore.linkage.deriveBrc2KeyFromRootSecret({
    sharedSecret: decIdCp.sharedSecret,
    prover: alicePub,
    counterparty: bobPub,
    invoice: '2-private diary-entry-99',
  });
  assert.equal(derivedKey.status, 'ok');
  const ctBuf = Buffer.from(encRes.ciphertext);
  const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(derivedKey.symmetricKeyBytes), ctBuf.subarray(0, 32));
  decipher.setAuthTag(ctBuf.subarray(ctBuf.length - 16));
  const decrypted = Buffer.concat([decipher.update(ctBuf.subarray(32, ctBuf.length - 16)), decipher.final()]);
  assert.deepEqual(decrypted, secretPlain);

  // 3. BRC-69 Method 2 via WalletRuntime + child key match + BRC-44 & self refusals
  const spRev = await runtime.revealSpecificKeyLinkage({
    counterparty: bobPub, verifier: verPub, protocolID: [2, 'private diary'], keyID: 'entry-99',
  }, 'https://audit.example');
  assert.equal(spRev.proofType, 0);
  const decSp = verKeys.decryptSpecificKeyLinkage({
    prover: spRev.prover, counterparty: spRev.counterparty, verifier: spRev.verifier,
    securityLevel: 2, protocolName: 'private diary', keyId: 'entry-99',
    encryptedLinkage: spRev.encryptedLinkage, encryptedLinkageProof: spRev.encryptedLinkageProof,
  });
  const offFromRoot = walletCore.linkage.deriveOffsetFromSharedSecret({
    sharedSecret: decIdCp.sharedSecret, invoice: '2-private diary-entry-99',
  });
  assert.equal(Buffer.from(decSp.offset).toString('hex'), offFromRoot.offsetHex);
  const linkedChild = walletCore.linkage.deriveChildPublicFromOffset({ offset: decSp.offset, targetPub: alicePub });
  const expectedChild = await runtime.getPublicKey({
    protocolID: [2, 'private diary'], keyID: 'entry-99', counterparty: bobPub, forSelf: true,
  }, 'https://audit.example');
  assert.equal(linkedChild.publicKey, expectedChild.publicKey);

  // Self-linkage MUST fail closed on both Method 1 (privileged & identity key) and Method 2
  await assert.rejects(runtime.revealCounterpartyKeyLinkage({
    counterparty: hex(aliceKeys.privilegedPub), verifier: verPub, privileged: true, privilegedReason: 'self test',
  }, 'https://audit.example'));
  await assert.rejects(runtime.revealCounterpartyKeyLinkage({
    counterparty: alicePub, verifier: verPub,
  }, 'https://audit.example'));
  await assert.rejects(runtime.revealSpecificKeyLinkage({
    counterparty: alicePub, verifier: verPub, protocolID: [2, 'private diary'], keyID: 'entry-99',
  }, 'https://audit.example'));
  // BRC-44 payment namespace MUST fail closed on Method 2
  await assert.rejects(runtime.revealSpecificKeyLinkage({
    counterparty: bobPub, verifier: verPub, protocolID: [2, '3241645161d8'], keyID: '1',
  }, 'https://audit.example'));

  // 4. Pure BRC-72 counterparty & specific payloads (without proof fields) across BOTH local & delegated custody
  const iv = new Uint8Array(32).fill(0x42);
  const rtime = '2026-12-25T12:30:00.000Z';
  for (const [label, keys] of [['local', aliceKeys], ['delegated', delegatedAlice]]) {
    const cp72 = keys.encryptCounterpartyPayload72({
      counterparty: bobPub, verifier: verPub, revelationTime: rtime, ivLinkage: iv,
    });
    assert.equal(cp72.type, 'counterparty-revelation', label);
    assert.equal(cp72.encryptedLinkage.length, 81, label);
    const decCp72 = verKeys.decryptCounterpartyPayload72({
      prover: cp72.prover, counterparty: cp72.counterparty, verifier: cp72.verifier,
      revelationTime: cp72.revelationTime, encryptedLinkage: cp72.encryptedLinkage,
    });
    assert.equal(decCp72.sharedSecret, decIdCp.sharedSecret, label);
    assert.equal(decCp72.verifiedProof, false, label);

    const sp72 = keys.encryptSpecificPayload72({
      counterparty: bobPub, verifier: verPub, securityLevel: 2,
      protocolName: 'private diary', keyId: 'entry-99', ivLinkage: iv,
    });
    assert.equal(sp72.type, 'specific-revelation', label);
    assert.equal(sp72.encryptedLinkage.length, 80, label);
    const decSp72 = verKeys.decryptSpecificPayload72({
      prover: sp72.prover, counterparty: sp72.counterparty, verifier: sp72.verifier,
      securityLevel: 2, protocolName: 'private diary', keyId: 'entry-99',
      encryptedLinkage: sp72.encryptedLinkage,
    });
    assert.equal(Buffer.from(decSp72.offset).toString('hex'), offFromRoot.offsetHex, label);
    assert.equal(decSp72.verifiedProof, false, label);

    // Negative controls: verifier == anyone, bad ISO timestamp, wrong verifier, tampered GCM tag
    assert.throws(() => keys.encryptCounterpartyPayload72({
      counterparty: bobPub, verifier: ANYONE_PUB, revelationTime: rtime, ivLinkage: iv,
    }));
    assert.throws(() => keys.encryptCounterpartyPayload72({
      counterparty: bobPub, verifier: verPub, revelationTime: 'not-iso', ivLinkage: iv,
    }));
    assert.throws(() => wrongKeys.decryptCounterpartyPayload72({
      prover: cp72.prover, counterparty: cp72.counterparty, verifier: cp72.verifier,
      revelationTime: cp72.revelationTime, encryptedLinkage: cp72.encryptedLinkage,
    }));
    const badCt = Uint8Array.from(cp72.encryptedLinkage);
    badCt[badCt.length - 1] ^= 1;
    assert.throws(() => verKeys.decryptCounterpartyPayload72({
      prover: cp72.prover, counterparty: cp72.counterparty, verifier: cp72.verifier,
      revelationTime: cp72.revelationTime, encryptedLinkage: badCt,
    }));
  }

  console.log('BRC69_72_WALLET_OK method1=ok method2=ok pairwide_brc2=ok r003_warning=ok pure_brc72=ok local+delegated=ok op77_fresh=ok');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
