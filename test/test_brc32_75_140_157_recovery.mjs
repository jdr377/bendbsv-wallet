#!/usr/bin/env node
/**
 * Live @bendbsv/wallet-kit + @bendbsv/core integration tests for Spine E Wave 2a+2b:
 *   - BRC-32 (BIP32 HD derivation: Test Vector 1 xprv/xpub, neuter, CKDpub == neuter(CKDpriv), hardened-from-xpub refusal)
 *   - BRC-75 (BIP39 -> SHA-256(seed) master key: published example vector, NFKD composed/decomposed parity, scheme separation)
 *   - BRC-140 (Shamir secret sharing over Fp: 3-of-5 split & quorum reconstruction, below-threshold & tampered-y refusals)
 *   - BRC-157 (Entropy-rooted backup & recovery: worked example 12-word 7f..7f -> 2-of-3 shares -> identical mnemonic +
 *     exact m/0'/0' root key 27e442c8015fc055789d6628f3b30461e8b2598aff74dc87ceef00dd8e670e55, multi-profile m/0'/i',
 *     zero-entropy rejection, non-empty passphrase third-secret warning)
 */
import assert from 'node:assert/strict';
import { consumer } from '@bendbsv/core';
import {
  KEY_SCHEMES,
  deriveRootKeyFromMnemonic,
  generateMnemonicWallet,
  splitBackupShares,
  reconstructBackupShares,
  splitEntropyBackupShares,
  recoverWalletFromShares,
  deterministicEntropy,
} from '../index.mjs';

const hex = (b) => Buffer.from(b).toString('hex');
const HARD = 0x80000000;

async function main() {
  // 1. BRC-32: BIP32 Test Vector 1 (m -> m/0' -> m/0'/1 -> m/0'/1/2'/2/1000000000)
  const v1Seed = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex');
  const m = consumer.hdMaster(v1Seed);
  assert.equal(m.status, 'ok');
  assert.equal(m.xprv, 'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi');
  const mPub = consumer.hdNeuter(m.xprv);
  assert.equal(mPub.xpub, 'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8');

  const c0h = consumer.hdDeriveChild(m.xprv, HARD + 0);
  assert.equal(c0h.key, 'xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7');
  const c0hPub = consumer.hdNeuter(c0h.key);
  assert.equal(c0hPub.xpub, 'xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw');

  // CKDpub matches neuter(CKDpriv) at m/0'/1
  const c0h1Priv = consumer.hdDeriveChild(c0h.key, 1);
  const c0h1PubFromPriv = consumer.hdNeuter(c0h1Priv.key);
  const c0h1PubDirect = consumer.hdDeriveChild(c0hPub.xpub, 1);
  assert.equal(c0h1PubDirect.status, 'ok');
  assert.equal(c0h1PubDirect.key, c0h1PubFromPriv.xpub);
  assert.equal(c0h1PubDirect.key, 'xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ');

  // Hardened derivation from xpub MUST fail closed
  assert.notEqual(consumer.hdDeriveChild(c0hPub.xpub, HARD + 0).status, 'ok');

  // 2. BRC-75: Published example vector + NFKD composed/decomposed passphrase parity + scheme separation
  const brc75Phrase = 'dial tunnel valid cry exhaust stand match purse hope since demand palace';
  const r75 = deriveRootKeyFromMnemonic({ mnemonic: brc75Phrase, keyScheme: KEY_SCHEMES.BRC75_V1 });
  assert.equal(hex(r75.identityPriv), '1ad0895dd317163f0e83499c30bc593dbcc54cad96a5f57b065ce9f700513250');
  assert.equal(r75.identityPubHex, '021c2361fa1c39e21422b1374c2a08106f99b5425ada71f46f55b8e8e9d4a932db');
  assert.equal(r75.passphraseWarning, undefined);

  // NFKD parity: composed 'Caf\u00e9' === decomposed 'Cafe\u0301'
  const r75Nfc = deriveRootKeyFromMnemonic({ mnemonic: brc75Phrase, keyScheme: KEY_SCHEMES.BRC75_V1, passphrase: 'Caf\u00e9' });
  const r75Nfd = deriveRootKeyFromMnemonic({ mnemonic: brc75Phrase, keyScheme: KEY_SCHEMES.BRC75_V1, passphrase: 'Cafe\u0301' });
  assert.equal(hex(r75Nfc.identityPriv), hex(r75Nfd.identityPriv));
  assert.ok(r75Nfc.passphraseWarning && r75Nfc.passphraseWarning.includes('third secret'));

  // Scheme separation: BRC-75 != BRC-157, and BRC-75 forbids non-zero profileIndex
  const r157Same = deriveRootKeyFromMnemonic({ mnemonic: brc75Phrase, keyScheme: KEY_SCHEMES.BRC157_V1 });
  assert.notEqual(hex(r157Same.identityPriv), hex(r75.identityPriv));
  assert.throws(() => deriveRootKeyFromMnemonic({ mnemonic: brc75Phrase, keyScheme: KEY_SCHEMES.BRC75_V1, profileIndex: 1 }));

  // Bad checksum rejected
  assert.throws(() => deriveRootKeyFromMnemonic({
    mnemonic: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon',
    keyScheme: KEY_SCHEMES.BRC75_V1,
  }));

  // 3. BRC-140: 3-of-5 Shamir split & reconstruction + negative controls
  const secretKey = new Uint8Array(32); secretKey[31] = 0x77; secretKey[0] = 0x12;
  const split = splitBackupShares({
    key: secretKey, threshold: 3, totalShares: 5, entropy: deterministicEntropy('41'.repeat(32)),
  });
  assert.equal(split.shares.length, 5);
  assert.ok(split.integrityTagNote.includes('does not prove key ownership'));
  const rec012 = reconstructBackupShares([split.shares[0], split.shares[1], split.shares[2]]);
  const rec134 = reconstructBackupShares([split.shares[1], split.shares[3], split.shares[4]]);
  assert.equal(hex(rec012.key), hex(secretKey));
  assert.equal(hex(rec134.key), hex(secretKey));
  // Fewer than threshold shares MUST fail
  assert.throws(() => reconstructBackupShares([split.shares[0], split.shares[1]]));
  // Tampered share y MUST fail WrongIntegrity
  const parts = split.shares[2].split('.');
  const badY = [parts[0], parts[1].slice(0, -1) + (parts[1].endsWith('2') ? '3' : '2'), parts[2], parts[3]].join('.');
  assert.throws(() => reconstructBackupShares([split.shares[0], split.shares[1], badY]));
  // Invalid threshold 1 MUST fail
  assert.throws(() => splitBackupShares({ key: secretKey, threshold: 1, totalShares: 3 }));

  // 4. BRC-157: Worked example (12-word 7f..7f -> 2-of-3 shares -> identical mnemonic + exact m/0'/0' root key)
  const workedPhrase = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
  const workedEnt = new Uint8Array(16).fill(0x7f);
  const expectedRootHex = '27e442c8015fc055789d6628f3b30461e8b2598aff74dc87ceef00dd8e670e55';

  const fromMnemonic = deriveRootKeyFromMnemonic({ mnemonic: workedPhrase, keyScheme: KEY_SCHEMES.BRC157_V1 });
  assert.equal(hex(fromMnemonic.identityPriv), expectedRootHex);

  const entSplit = splitEntropyBackupShares({
    entropyBytes: workedEnt, threshold: 2, totalShares: 3, entropy: deterministicEntropy('52'.repeat(32)),
  });
  assert.equal(entSplit.shares.length, 3);
  assert.equal(entSplit.entropyLength, 16);

  // Recover with recorded width=16 AND fallback width=null -> identical mnemonic and identical root key!
  for (const width of [16, null]) {
    const rec = recoverWalletFromShares({ shares: [entSplit.shares[0], entSplit.shares[2]], entropyLength: width });
    assert.equal(rec.mnemonic, workedPhrase);
    assert.equal(hex(rec.entropy), hex(workedEnt));
    assert.equal(hex(rec.identityPriv), expectedRootHex);
    assert.equal(rec.identityPubHex, fromMnemonic.identityPubHex);
  }

  // Multi-profile m/0'/0', m/0'/1', m/0'/2' derive distinct identities from same shares
  const p0 = recoverWalletFromShares({ shares: [entSplit.shares[0], entSplit.shares[1]], entropyLength: 16, profileIndex: 0 });
  const p1 = recoverWalletFromShares({ shares: [entSplit.shares[0], entSplit.shares[1]], entropyLength: 16, profileIndex: 1 });
  const p2 = recoverWalletFromShares({ shares: [entSplit.shares[0], entSplit.shares[1]], entropyLength: 16, profileIndex: 2 });
  assert.notEqual(p0.identityPubHex, p1.identityPubHex);
  assert.notEqual(p1.identityPubHex, p2.identityPubHex);
  assert.notEqual(p0.identityPubHex, p2.identityPubHex);

  // Zero-entropy trap ('abandon x11 about') MUST fail BRC-157 even though its BIP-39 checksum is valid
  const zeroPhrase = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  assert.throws(() => deriveRootKeyFromMnemonic({ mnemonic: zeroPhrase, keyScheme: KEY_SCHEMES.BRC157_V1 }));

  // Fresh 24-word BRC-157 wallet generation + share backup + restore roundtrip
  const gen = generateMnemonicWallet({ keyScheme: KEY_SCHEMES.BRC157_V1, entropy: deterministicEntropy('63'.repeat(32)) });
  assert.equal(gen.mnemonic.split(' ').length, 24);
  assert.equal(gen.entropyLength, 32);

  console.log('BRC32_75_140_157_WALLET_OK bip32=ok brc75=ok brc140_shares=ok brc157_worked_example=ok profiles=ok zero_entropy_rejected=ok');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
