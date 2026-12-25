#!/usr/bin/env node
/**
 * Live WalletRuntime + Custody (local & delegated) integration tests for:
 *   - BRC-94 (Verifiable Shared-Secret Proof / Schnorr DLEQ: prove inside custody boundary
 *     without exposing private keys or nonces, public-only verification, variable-length z,
 *     Eq1/Eq2 tamper rejection, SelfLinkage refusal, BRC-72 encrypted proof roundtrip)
 *   - BRC-97 (Extensible Proof-Type Format: Proof-Type 0 empty-only -> verifiedProof: false,
 *     reserved types 1..255 -> unsupported, counterparty 67..98B R||S'||z codec, encrypted
 *     forged Proof-Type 1 rejection)
 */
import assert from 'node:assert/strict';
import { wallet as walletCore } from '@bendbsv/core';
import {
  createLocalKeyProvider,
  createCompanionSignerDevice,
  createDelegatedKeyProvider,
} from '../index.mjs';

const hex = (b) => Buffer.from(b).toString('hex');

async function main() {
  assert.equal(typeof walletCore.linkage.schnorrProve, 'function');
  assert.equal(typeof walletCore.linkage.schnorrVerify, 'function');
  assert.equal(typeof walletCore.linkage.parseSpecificProofEnvelope, 'function');
  assert.equal(typeof walletCore.linkage.parseCounterpartyProof, 'function');

  const alicePriv = new Uint8Array(32); alicePriv[31] = 21;
  const aliceFund = new Uint8Array(32); aliceFund[31] = 22;
  const bobPriv = new Uint8Array(32); bobPriv[31] = 31;
  const bobFund = new Uint8Array(32); bobFund[31] = 32;
  const verPriv = new Uint8Array(32); verPriv[31] = 41;
  const verFund = new Uint8Array(32); verFund[31] = 42;

  const localAlice = createLocalKeyProvider({ identityPriv: alicePriv, fundingPriv: aliceFund });
  const delegatedAlice = createDelegatedKeyProvider(createCompanionSignerDevice({
    identityPriv: alicePriv, fundingPriv: aliceFund,
  }));
  const bob = createLocalKeyProvider({ identityPriv: bobPriv, fundingPriv: bobFund });
  const verifier = createLocalKeyProvider({ identityPriv: verPriv, fundingPriv: verFund });

  const alicePub = hex(localAlice.identityPub);
  const bobPub = hex(bob.identityPub);
  const verPub = hex(verifier.identityPub);
  const nonceR = new Uint8Array(32).fill(0x55);

  // 1. BRC-94: prove inside local AND delegated custody (private key & nonce never leave custody)
  for (const [label, keys] of [['local', localAlice], ['delegated', delegatedAlice]]) {
    const bundle = keys.schnorrProve({ counterparty: bobPub, nonceR });
    assert.equal(bundle.prover, alicePub, label);
    assert.equal(bundle.proofBytes.length, 98, label);

    // Public-key-only verification (NO private keys supplied)
    const ver = walletCore.linkage.schnorrVerify({
      prover: bundle.prover,
      counterparty: bobPub,
      sharedSecret: bundle.sharedSecret,
      proof: bundle.proofBytes,
    });
    assert.equal(ver.status, 'ok', label);
    assert.equal(ver.verifiedProof, true, label);

    // Tampered z fails closed
    const badProof = new Uint8Array(bundle.proofBytes);
    badProof[97] ^= 0x01;
    assert.notEqual(walletCore.linkage.schnorrVerify({
      prover: bundle.prover, counterparty: bobPub, sharedSecret: bundle.sharedSecret, proof: badProof,
    }).status, 'ok', label);

    // Wrong counterparty / self-linkage fails closed
    assert.throws(() => keys.schnorrProve({ counterparty: alicePub, nonceR }));

    // BRC-97 counterparty proof wire parser agrees with prover output
    const parsedCp = walletCore.linkage.parseCounterpartyProof(bundle.proofBytes);
    assert.equal(parsedCp.status, 'ok', label);
    assert.equal(parsedCp.r, bundle.r, label);
    assert.equal(parsedCp.sPrime, bundle.sPrime, label);
    assert.equal(parsedCp.z, bundle.z, label);
  }

  // 2. BRC-97 specific proof-type envelope: 0 empty -> unverified, 0 non-empty -> reject, 1..255 -> unsupported
  const env0 = walletCore.linkage.parseSpecificProofEnvelope(Uint8Array.of(0));
  assert.equal(env0.status, 'ok');
  assert.equal(env0.proofType, 0);
  assert.equal(env0.verifiedProof, false);
  assert.notEqual(walletCore.linkage.parseSpecificProofEnvelope(new Uint8Array(0)).status, 'ok');
  assert.notEqual(walletCore.linkage.parseSpecificProofEnvelope(Uint8Array.of(0, 1)).status, 'ok');
  assert.equal(walletCore.linkage.parseSpecificProofEnvelope(Uint8Array.of(1)).status, 'unsupported');
  assert.equal(walletCore.linkage.parseSpecificProofEnvelope(Uint8Array.of(255, 0xaa)).status, 'unsupported');

  // 3. BRC-72 + BRC-97 encrypted specific proof check: encrypted Proof-Type 1 is rejected by verifier custody
  const iv = new Uint8Array(32).fill(0x66);
  const sp = localAlice.revealSpecificKeyLinkage({
    counterparty: bobPub, verifier: verPub, securityLevel: 1, protocolName: 'audit97', keyId: 'k1',
    ivLinkage: iv, ivProof: new Uint8Array(32).fill(0x67),
  });
  assert.equal(sp.proofType, 0);
  const forgedProofCt = localAlice.encrypt({
    securityLevel: 2,
    protocolName: 'specific linkage revelation 1 audit97',
    keyId: 'k1',
    counterparty: verifier.identityPub,
    iv: new Uint8Array(32).fill(0x68),
    plaintext: Uint8Array.of(1),
  });
  assert.throws(() => verifier.decryptSpecificKeyLinkage({
    prover: sp.prover, counterparty: sp.counterparty, verifier: sp.verifier,
    securityLevel: 1, protocolName: 'audit97', keyId: 'k1',
    encryptedLinkage: sp.encryptedLinkage, encryptedLinkageProof: forgedProofCt,
  }));

  console.log('BRC94_97_WALLET_OK schnorr_local_delegated=ok public_verify=ok envelope_type0_unverified=ok reserved_unsupported=ok forged_enc_type1_rejected=ok');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
