import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as consumer from '@bendbsv/core/consumer';
import * as coreWallet from '@bendbsv/core/wallet';
import { createLocalKeyProvider } from '../src/adapters/custody_local.mjs';
import { createCompanionSignerDevice, createDelegatedKeyProvider } from '../src/adapters/custody_delegated.mjs';
import { createNodeDesktopWallet } from '../src/recipes/node_desktop.mjs';
import { deterministicEntropy } from '../src/adapters/entropy.mjs';

const toHex = (b) => Buffer.from(b).toString('hex');
const toB64 = (b) => Buffer.from(b).toString('base64');

function hkdfOracle(ikm) {
  return new Uint8Array(crypto.hkdfSync(
    'sha256',
    Buffer.from(ikm),
    Buffer.alloc(0),
    Buffer.from('bsv/coin-selection/v1/wallet-secret', 'utf8'),
    32,
  ));
}

function sha256(a, b) {
  return new Uint8Array(crypto.createHash('sha256').update(a).update(b).digest());
}

// =========================================================================
// 1. BRC-221: Deterministic, Order-Independent Coin Selection (R007 FIXED!)
// =========================================================================
{
  const idPrivA = new Uint8Array(32); idPrivA[31] = 0x21;
  const fundPrivA = new Uint8Array(32); fundPrivA[31] = 0x22;
  const idPrivB = new Uint8Array(32); idPrivB[31] = 0x23;

  const localA1 = createLocalKeyProvider({ identityPriv: idPrivA, fundingPriv: fundPrivA });
  const localA2 = createLocalKeyProvider({ identityPriv: idPrivA, fundingPriv: fundPrivA });
  const deviceA = createCompanionSignerDevice({ identityPriv: idPrivA, fundingPriv: fundPrivA });
  const delegatedA = createDelegatedKeyProvider(deviceA);
  const localB = createLocalKeyProvider({ identityPriv: idPrivB });

  const sLocal1 = localA1.getCoinSelectionSecret();
  const sLocal2 = localA2.getCoinSelectionSecret();
  const sDelegated = delegatedA.getCoinSelectionSecret();
  const sB = localB.getCoinSelectionSecret();
  const expectedA = hkdfOracle(idPrivA);

  assert.equal(sLocal1.length, 32);
  assert.deepEqual(sLocal1, expectedA, 'Local KeyProvider must match RFC 5869 HKDF-SHA256 oracle');
  assert.deepEqual(sLocal1, sLocal2, 'Coin-selection secret must be stable across wallet restarts');
  assert.deepEqual(sLocal1, sDelegated, 'Delegated companion KeyProvider must match local secret');
  assert.notDeepEqual(sLocal1, idPrivA, 'Coin-selection secret must be domain-separated from identity key');
  assert.notDeepEqual(sLocal1, fundPrivA, 'Coin-selection secret must be distinct from funding key');
  assert.notDeepEqual(sLocal1, sB, 'Distinct identities must produce distinct secrets');

  // Verify WalletRuntime._coinSelectionSecret() ignores ephemeral entropy PRNG differences
  const tmp1 = fs.mkdtempSync(path.join(os.tmpdir(), 'bend-brc221-a-'));
  const tmp2 = fs.mkdtempSync(path.join(os.tmpdir(), 'bend-brc221-b-'));
  try {
    const w1 = createNodeDesktopWallet({
      dataDir: tmp1, identityPriv: idPrivA, fundingPriv: fundPrivA,
      chain: {}, entropy: deterministicEntropy('11'.repeat(32)),
    }).runtime;
    const w2 = createNodeDesktopWallet({
      dataDir: tmp2, identityPriv: idPrivA, fundingPriv: fundPrivA,
      chain: {}, entropy: deterministicEntropy('99'.repeat(32)),
    }).runtime;

    const ws1 = w1._coinSelectionSecret();
    const ws2 = w2._coinSelectionSecret();
    assert.deepEqual(ws1, expectedA);
    assert.deepEqual(ws1, ws2, 'BRC-0221-R007: independent restarts/PRNGs must share stable secret');

    // Permutation invariance & tie-break determinism across 150 candidates (realistic scale!)
    const candidates = [];
    for (let i = 0; i < 150; i += 1) {
      const txid = new Uint8Array(32);
      txid[0] = i & 0xff;
      txid[1] = (i >>> 8) & 0xff;
      txid[31] = 0xaa;
      candidates.push({ txid, vout: i % 5, satoshis: 10000n });
    }
    const permuted = [...candidates].reverse();
    const sel1 = consumer.brc221Choose({ secret: ws1, candidates, targetSatoshis: 25000n });
    const sel2 = consumer.brc221Choose({ secret: ws2, candidates: permuted, targetSatoshis: 25000n });
    assert.equal(sel1.status, 'ok');
    assert.equal(sel2.status, 'ok');
    assert.deepEqual(
      sel1.outpoints.map((c) => `${toHex(c.txid)}:${c.vout}`),
      sel2.outpoints.map((c) => `${toHex(c.txid)}:${c.vout}`),
      'BRC-221 150-candidate selection must be order-independent and identical across restarts',
    );
  } finally {
    fs.rmSync(tmp1, { recursive: true, force: true });
    fs.rmSync(tmp2, { recursive: true, force: true });
  }
}

// =========================================================================
// 2. BRC-123: Basket Permission Scheme Registry and Governance
// =========================================================================
{
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bend-brc123-'));
  try {
    const idPriv = new Uint8Array(32); idPriv[31] = 0x31;
    const { runtime } = createNodeDesktopWallet({
      dataDir: tmp, identityPriv: idPriv, chain: {}, entropy: deterministicEntropy('22'.repeat(32)),
    });

    assert.equal(runtime.classifyBasketNamespace('default').kind, 'system-reserved');
    assert.equal(runtime.classifyBasketNamespace('admin test').kind, 'system-reserved');
    assert.equal(runtime.classifyBasketNamespace('balance foo').kind, 'virtual-balance');
    assert.equal(runtime.classifyBasketNamespace('my basket').kind, 'prohibited-suffix');
    assert.equal(runtime.classifyBasketNamespace('p color asset').kind, 'permission-scheme');
    assert.equal(runtime.classifyBasketNamespace('my receipts').kind, 'unreserved');
    assert.equal(runtime.classifyBasketNamespace('my-receipts').kind, 'invalid');

    assert.equal(runtime.validateBasketSchemeId('bsv21').schemeId, 'bsv21');
    assert.throws(() => runtime.validateBasketSchemeId('BadID'), { status: 'invalid-format' });
    assert.throws(() => runtime.validateBasketSchemeId('a'), { status: 'invalid-format' });

    // BasketMap non-registration (§6)
    assert.equal(runtime.checkBasketSchemeRegistration({
      schemeId: 'newscheme1', isBasketMapOnly: false,
    }).schemeId, 'newscheme1');
    assert.throws(() => runtime.checkBasketSchemeRegistration({
      schemeId: 'newscheme1', isBasketMapOnly: true,
    }), { status: 'permission-denied' });
    assert.throws(() => runtime.checkBasketSchemeRegistration({
      schemeId: 'color', isBasketMapOnly: false,
    }), { status: 'permission-denied' });

    // All 7 pinned §4 rows + p app refusal + category inertness + duplicate registry refusal (R010)
    for (const sid of ['color', '1sat', 'bntft', 'bntnft', 'iptft', 'iptnft']) {
      const r = runtime.routeBasketPermissionScheme({ basket: `p ${sid} item1` });
      assert.equal(r.route, 'module');
      assert.equal(r.schemeId, sid);
    }
    assert.throws(() => runtime.routeBasketPermissionScheme({
      basket: 'p app something',
    }), { status: 'permission-denied' });

    // Category inertness (§2 & §5)
    const rAsset = runtime.routeBasketPermissionScheme({
      basket: 'p custom1 item',
      registry: [{ schemeId: 'custom1', category: 'asset', definingBrc: 250, isDraft: false }],
    });
    const rInfra = runtime.routeBasketPermissionScheme({
      basket: 'p custom1 item',
      registry: [{ schemeId: 'custom1', category: 'infrastructure', definingBrc: 250, isDraft: false }],
    });
    assert.deepEqual(rAsset, rInfra);

    // Duplicate registry contradiction (§4, BRC-0123-R010)
    assert.throws(() => runtime.routeBasketPermissionScheme({
      basket: 'p dup1 item',
      registry: [
        { schemeId: 'dup1', category: 'asset', definingBrc: 250, isDraft: false },
        { schemeId: 'dup1', category: 'infrastructure', definingBrc: 251, isDraft: false },
      ],
    }), { status: 'invalid-format' });
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// =========================================================================
// 3. BRC-53 & BRC-66: Live Certificate Lifecycle (>64 KiB scale!) + Relinquish
// =========================================================================
{
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bend-brc53-66-'));
  try {
    const subjectPriv = new Uint8Array(32); subjectPriv[31] = 0x41;
    const issuerPriv = new Uint8Array(32); issuerPriv[31] = 0x42;
    const verifierPriv = new Uint8Array(32); verifierPriv[31] = 0x43;
    const subjectPub = consumer.publicKeyFromPrivate(subjectPriv).publicKey;
    const issuerPub = consumer.publicKeyFromPrivate(issuerPriv).publicKey;
    const verifierPub = consumer.publicKeyFromPrivate(verifierPriv).publicKey;
    const origin = 'https://wave2b-live.example.test';
    const typeId = new Uint8Array(32).fill(0x53);

    // BRC-53 /initialRequest SHA-256 & CSR checks
    const cn = new Uint8Array(32).fill(0x11);
    const vn = new Uint8Array(32).fill(0x22);
    const sn = new Uint8Array(32).fill(0x33);
    const init = coreWallet.certificates.brc53DeriveInitial({ clientNonce: cn, validationNonce: vn, serialNonce: sn });
    assert.equal(init.status, 'ok');
    assert.deepEqual(init.validationKey, sha256(cn, vn));
    assert.deepEqual(init.serialNumber, sha256(cn, sn));
    assert.equal(coreWallet.certificates.brc53DeriveInitial({ clientNonce: cn, validationNonce: vn, serialNonce: vn }).status, 'auth-failed');

    const csrOk = coreWallet.certificates.brc53ValidateCsr({
      messageType: 'certificateSigningRequest',
      type: typeId,
      clientNonce: cn,
      serverSerialNonce: sn,
      serverValidationNonce: vn,
      validationKey: init.validationKey,
      serialNumber: init.serialNumber,
      fields: { email: 'enc-1' },
      keyring: { email: 'key-1' },
    });
    assert.equal(csrOk.status, 'ok');

    // Helper to build a real signed BRC-52 certificate (including optional >64 KiB field!)
    function makeSignedCert(serialBytes, bigValue) {
      const salt = new Uint8Array(16).fill(0x77);
      const prep = coreWallet.certificates.prepare({
        type: typeId,
        issuer: issuerPub,
        salt,
        privateKey: subjectPriv,
        fields: [
          { name: 'email', plaintext: 'alice@example.test', key: new Uint8Array(32).fill(1), iv: new Uint8Array(32).fill(2), wrapIv: new Uint8Array(32).fill(3) },
          { name: 'role', plaintext: 'maintainer', key: new Uint8Array(32).fill(4), iv: new Uint8Array(32).fill(5), wrapIv: new Uint8Array(32).fill(6) },
          { name: 'document', plaintext: bigValue, key: new Uint8Array(32).fill(7), iv: new Uint8Array(32).fill(8), wrapIv: new Uint8Array(32).fill(9) },
        ],
      });
      assert.equal(prep.status, 'ok');
      const revTxid = '00'.repeat(32);
      const unsigned = {
        type: toB64(typeId),
        serialNumber: toB64(serialBytes),
        subject: toHex(subjectPub),
        certifier: toHex(issuerPub),
        revocationOutpoint: `${revTxid}.0`,
        fields: prep.request.fields,
        signature: '',
      };
      const preimage = coreWallet.certificates.serialize(unsigned);
      assert.equal(preimage.status, 'ok', 'unsigned BRC-52 serialize failed: ' + preimage.status);
      const sig = coreWallet.brc3CreateSignature({
        privateKey: issuerPriv,
        securityLevel: 2,
        protocolName: 'certificate signature',
        keyId: `${unsigned.type} ${unsigned.serialNumber}`,
        counterparty: 'anyone',
        data: preimage.binary,
      });
      assert.equal(sig.status, 'ok');
      const signed = { ...unsigned, signature: toHex(sig.signature) };
      const bin = coreWallet.certificates.serialize(signed);
      assert.equal(bin.status, 'ok');
      return {
        certificate: signed,
        binary: bin.binary,
        masterKeyring: prep.request.masterKeyring,
      };
    }

    const cert1 = makeSignedCert(init.serialNumber, 'Z'.repeat(70000)); // >64 KiB scale!
    const cert2 = makeSignedCert(new Uint8Array(32).fill(0x88), 'small-doc');
    assert.ok(cert1.binary.length > 65536, `Expected >64 KiB cert binary, got ${cert1.binary.length}`);

    const policy = {
      async authorize(req) {
        if (req.origin !== origin) return 'denied';
        if (req.action === 'proveCertificate' && req.fields.includes('role')) return 'denied';
        return 'authorized';
      },
      async authenticateRevealer() { return toHex(issuerPub); },
      async revocation() { return { issuer: issuerPub, allowDisabledType: typeId }; },
    };

    const { runtime } = createNodeDesktopWallet({
      dataDir: tmp,
      identityPriv: subjectPriv,
      chain: {},
      entropy: deterministicEntropy('33'.repeat(32)),
      allowedOrigins: [origin],
      defaultOrigin: origin,
      certificatePolicy: policy,
    });

    // Live acquireCertificate (direct) -> runs brc53CreationResponseCore in Bend!
    const acq1 = await runtime.acquireCertificate({
      ...cert1.certificate,
      acquisitionProtocol: 'direct',
      keyringRevealer: 'certifier',
      keyringForSubject: cert1.masterKeyring,
    }, origin);
    assert.equal(acq1.keyringForSubject, undefined, 'BRC-53 creation response must strip keyring');
    assert.deepEqual(acq1.certificateBinary, cert1.binary);

    await runtime.acquireCertificate({
      ...cert2.certificate,
      acquisitionProtocol: 'direct',
      keyringRevealer: 'certifier',
      keyringForSubject: cert2.masterKeyring,
    }, origin);

    // Live proveCertificate on >64 KiB certificate -> runs brc53CheckProofKeyring in Bend!
    const proof = await runtime.proveCertificate({
      certificate: acq1,
      verifier: toHex(verifierPub),
      fieldsToReveal: ['email', 'document'],
    }, origin);
    assert.deepEqual(Object.keys(proof.keyringForVerifier).sort(), ['document', 'email']);
    assert.equal(proof.keyringForVerifier.role, undefined, 'Must never over-reveal unrequested field');

    // Denied over-revelation
    await assert.rejects(runtime.proveCertificate({
      certificate: acq1,
      verifier: toHex(verifierPub),
      fieldsToReveal: ['email', 'role'],
    }, origin), { status: 'permission-denied' });

    // BRC-66: Live relinquishCertificate -> pure Bend brc66RelinquishCertificateStore
    const beforeList = await runtime.listCertificates({ certifiers: [toHex(issuerPub)], types: [toB64(typeId)] }, origin);
    assert.equal(beforeList.totalCertificates, 2);

    const rel1 = await runtime.relinquishCertificate({
      type: cert1.certificate.type,
      serialNumber: cert1.certificate.serialNumber,
      certifier: cert1.certificate.certifier,
    }, origin);
    assert.deepEqual(rel1, { relinquished: true });

    const afterList = await runtime.listCertificates({ certifiers: [toHex(issuerPub)], types: [toB64(typeId)] }, origin);
    assert.equal(afterList.totalCertificates, 1);
    assert.equal(afterList.certificates[0].serialNumber, cert2.certificate.serialNumber);

    // Second relinquish on same (now absent) cert MUST fail closed (ERR_CERTIFICATE_NOT_FOUND)
    await assert.rejects(runtime.relinquishCertificate({
      type: cert1.certificate.type,
      serialNumber: cert1.certificate.serialNumber,
      certifier: cert1.certificate.certifier,
    }, origin), { status: 'invalid-transition' });

    // BRC-66: Live relinquishOutput reserved-basket refusals via Bend brc66ValidateOutputRemoval
    const fakeOutpoint = `${'11'.repeat(32)}.0`;
    for (const reserved of ['default', 'change', 'balance total', 'spec v1', 'p app']) {
      await assert.rejects(
        runtime.relinquishOutput({ basket: reserved, output: fakeOutpoint, origin }),
        (err) => err.status === 'permission-denied' || err.status === 'bad-argument',
        `Reserved basket '${reserved}' must be refused`,
      );
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

console.log('TEST_BRC53_66_123_221_OK brc221=ok brc123=ok brc53=ok brc66=ok');
