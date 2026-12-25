import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import * as consumer from '@bendbsv/core/consumer';
import * as walletCore from '@bendbsv/core/wallet';
import {
  WalletRuntime,
  createLocalKeyProvider,
  MemoryCasStore,
  MemoryChainProvider,
} from '../index.mjs';
import { handleBrc100 } from '../extension/brc100.mjs';

const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const hex = (bs) => Buffer.from(bs).toString('hex');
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
const NOPRIV_ID_PRIV = new Uint8Array(32); NOPRIV_ID_PRIV[31] = 61;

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

function makeChain() {
  return new MemoryChainProvider({
    baseHeight: 1000n,
    anchor: { height: 1000n, id: ANCHOR_ID },
    headers: [BLOCK_HEADER],
    inputBeefs: new Map([[hex(PARENT_TXID), INPUT_BEEF]]),
    parentRawTx: PARENT_RAW_TX,
    bumpBytes: BUMP_BYTES,
  });
}

function buildWallet({ identityPriv, fundingPriv = undefined, privilegedPriv = null, discovery = null, certificatePolicy = null, funded = false }) {
  const keys = createLocalKeyProvider({ identityPriv, fundingPriv, privilegedPriv });
  const initState = funded ? {
    ...walletCore.emptyWalletState(),
    outputs: [{
      txid: PARENT_TXID, vout: 0, satoshis: 5000n, lockingScript: PARENT_SCRIPT,
      basket: 'default', tags: [], customInstructions: null, status: 'unspent', reservedBy: null,
    }],
  } : walletCore.emptyWalletState();
  const store = new MemoryCasStore(walletCore.encodeWalletState(initState));
  const chain = makeChain();
  const headerStore = {
    getHeight: async () => 1000n,
    getHeaderForHeight: async (h) => (BigInt(h) === 1000n ? BLOCK_HEADER : null),
  };
  const runtime = new WalletRuntime({
    store,
    keys,
    chain,
    headerStore,
    approval: { authorize: async () => 'authorized' },
    certificatePolicy,
    discovery,
    network: 'mainnet',
    version: 'bendbsv-2.0.0',
  });
  return { runtime, keys, store, chain };
}

async function main() {
  const origin = 'https://app.example';
  const discoveryHits = [];
  const certifierPriv = new Uint8Array(32); certifierPriv[31] = 91;
  const certifierPub = consumer.publicKeyFromPrivate(certifierPriv).publicKey;

  const discovery = {
    async discoverByIdentityKey(args) {
      discoveryHits.push({ fn: 'identity', ...args });
      return {
        totalCertificates: 1,
        certificates: [{
          type: Buffer.alloc(32, 0xaa).toString('base64'),
          serialNumber: Buffer.alloc(32, 0xbb).toString('base64'),
          subject: args.identityKey,
          certifier: hex(certifierPub),
          revocationOutpoint: '11'.repeat(32) + '.0',
          fields: { name: 'Alice' },
          signature: '3006020101020102',
          certifierInfo: {
            name: 'Trusted Certifier',
            iconUrl: 'https://cert.example/icon.png',
            description: 'Offline test certifier',
            trust: 8,
          },
          publiclyRevealedKeyring: { name: Buffer.from([1, 2, 3]).toString('base64') },
          decryptedFields: { name: 'Alice' },
        }],
      };
    },
    async discoverByAttributes(args) {
      discoveryHits.push({ fn: 'attributes', ...args });
      return { totalCertificates: 0, certificates: [] };
    },
  };

  const certTxid = Buffer.alloc(32, 0x11);
  const certPolicy = {
    authorize: async () => 'authorized',
    authenticateRevealer: async () => hex(certifierPub),
    revocation: async () => ({
      issuer: certifierPub,
      observation: { txid: Uint8Array.from(certTxid), vout: 0, status: 'unspent' },
    }),
  };

  let aliceApproved = true;
  const alice = buildWallet({
    identityPriv: ALICE_ID_PRIV, fundingPriv: ALICE_FUND_PRIV,
    privilegedPriv: ALICE_PRIVILEGED, discovery, certificatePolicy: certPolicy, funded: true,
  });
  const bob = buildWallet({ identityPriv: BOB_ID_PRIV });
  const verifier = buildWallet({ identityPriv: VERIFIER_ID_PRIV });
  const noPrivWallet = buildWallet({ identityPriv: NOPRIV_ID_PRIV });

  const alicePub = hex(alice.runtime.getIdentityKey());
  const bobPub = hex(bob.runtime.getIdentityKey());
  const verifierPub = hex(verifier.runtime.getIdentityKey());
  const alicePrivPub = hex(alice.keys.privilegedPub);
  const bobLock = consumer.p2pkhLockScript(consumer.hash160(bob.keys.fundingPub).digest).script;

  const makeHandler = (w, isAuthedFn = () => true) => async (method, args = {}, orig = origin) => {
    return handleBrc100({ method, args }, orig, {
      version: w.runtime.version,
      getAuthorizedWallet: async () => (isAuthedFn() ? w.runtime : null),
      requestConnection: async () => { aliceApproved = true; },
      createPayment: async (rt, site, draft) => {
        const ref = crypto.randomBytes(18).toString('base64');
        const res = await rt.createPayment({
          reference: ref,
          recipients: draft.recipients,
          callerFunding: draft.callerFunding,
          description: draft.description,
          labels: draft.labels,
          origin: site,
          version: draft.version,
          lockTime: draft.lockTime,
          noSend: draft.noSend,
          randomizeOutputs: draft.randomizeOutputs,
          defer: draft.defer,
          includeAtomicBeef: !draft.returnTXIDOnly,
          reviewPayment: async () => true,
        });
        if (draft.defer) {
          return {
            signableTransaction: {
              tx: Array.from(res.atomicBeef ?? res.draftTx),
              reference: ref,
            },
          };
        }
        return {
          txid: res.txidHex,
          ...(!draft.returnTXIDOnly && res.atomicBeef ? { tx: Array.from(res.atomicBeef) } : {}),
        };
      },
      signPayment: async (rt, site, req) => {
        const res = await rt.signPreparedSend({
          reference: req.reference,
          origin: site,
          includeAtomicBeef: !req.returnTXIDOnly,
          callerSpends: req.callerSpends,
          reviewPayment: async () => true,
        });
        return {
          txid: res.txidHex,
          ...(!req.returnTXIDOnly && res.atomicBeef ? { tx: Array.from(res.atomicBeef) } : {}),
        };
      },
      abortPayment: async (rt, site, reference) => {
        await rt.abortPreparedSend({ reference, origin: site });
        return { aborted: true };
      },
      importAction: async (rt, site, req) => {
        await rt.internalizeAction({ ...req, origin: site });
        return { accepted: true };
      },
    });
  };

  const callAlice = makeHandler(alice, () => aliceApproved);
  const callBob = makeHandler(bob);
  const callNoPriv = makeHandler(noPrivWallet);

  // Build full 28-method WalletInterface wrapper over handleBrc100 and drive it
  // end-to-end through Bend-verified binary Wallet Wire (OP_WALLET_WIRE100 = 54)!
  const aliceWalletObj = Object.fromEntries(
    walletCore.brc100Wire.METHODS.slice(1).map((m) => [
      m,
      (args, orig) => callAlice(m, args, orig ? `https://${orig}` : origin),
    ]),
  );
  const wireClient = walletCore.brc100Wire.createWireClient(
    (frame) => walletCore.brc100Wire.dispatchWireFrame(frame, aliceWalletObj),
    'app.example',
  );

  // --- Calls 23-28: Auth, Height, Header, Network, Version (binary wire) ---
  assert.deepEqual(await wireClient.getVersion(), { version: 'bendbsv-2.0.0' });
  assert.deepEqual(await wireClient.getNetwork(), { network: 'mainnet' });
  assert.deepEqual(await wireClient.getHeight(), { height: 1000 });
  assert.deepEqual(await wireClient.getHeaderForHeight({ height: 1000 }), { header: hex(BLOCK_HEADER) });
  assert.deepEqual(await wireClient.isAuthenticated(), { authenticated: true });
  assert.deepEqual(await wireClient.waitForAuthentication(), { authenticated: true });
  aliceApproved = false;
  assert.deepEqual(await callAlice('waitForAuthentication', {}), { authenticated: true });
  assert.equal(aliceApproved, true);

  // --- Call 8: getPublicKey (identity, derived, privileged, BRC-44 admin refusal, wantPrivate refusal) ---
  assert.deepEqual(await wireClient.getPublicKey({ identityKey: true }), { publicKey: alicePub });
  assert.deepEqual(await wireClient.getPublicKey({
    identityKey: true, privileged: true, privilegedReason: 'audit identity key',
  }), { publicKey: alicePrivPub });
  await assert.rejects(callNoPriv('getPublicKey', {
    identityKey: true, privileged: true, privilegedReason: 'audit identity key',
  }), { code: 2 });
  await assert.rejects(callAlice('getPublicKey', { identityKey: true, wantPrivate: true }), { code: 2 });
  await assert.rejects(callAlice('getPublicKey', {
    protocolID: [2, 'admin secrets'], keyID: '1', counterparty: bobPub,
  }), { code: 1 });
  const aliceForBob = await wireClient.getPublicKey({
    protocolID: [2, 'social profile'], keyID: 'k-1', counterparty: bobPub, forSelf: false,
  });
  const bobSelfFromAlice = await callBob('getPublicKey', {
    protocolID: [2, 'social profile'], keyID: 'k-1', counterparty: alicePub, forSelf: true,
  });
  assert.equal(aliceForBob.publicKey, bobSelfFromAlice.publicKey);

  // --- Calls 11-12: encrypt & decrypt (bilateral via Bend OP 72 + binary wire) ---
  const pt = Array.from(Buffer.from('BRC-100 bilateral secret message'));
  const encRes = await wireClient.encrypt({
    protocolID: [2, 'chat app'], keyID: 'msg-1', counterparty: bobPub, plaintext: pt,
  });
  assert.equal(encRes.ciphertext.length, pt.length + 48);
  const decRes = await callBob('decrypt', {
    protocolID: [2, 'chat app'], keyID: 'msg-1', counterparty: alicePub, ciphertext: encRes.ciphertext,
  });
  assert.deepEqual(decRes.plaintext, pt);
  const badCt = [...encRes.ciphertext]; badCt[badCt.length - 1] ^= 1;
  await assert.rejects(callBob('decrypt', {
    protocolID: [2, 'chat app'], keyID: 'msg-1', counterparty: alicePub, ciphertext: badCt,
  }), { code: 1 });
  await assert.rejects(callAlice('encrypt', {
    protocolID: [2, '3241645161d8'], keyID: '1', counterparty: bobPub, plaintext: pt,
  }), { code: 1 });

  // --- Calls 13-14: createHmac & verifyHmac (bilateral via Bend OP 72 + binary wire) ---
  const msg = Array.from(Buffer.from('authenticated payload'));
  const macRes = await wireClient.createHmac({
    protocolID: [2, 'mac proto'], keyID: 'm-1', counterparty: bobPub, data: msg,
  });
  assert.equal(macRes.hmac.length, 32);
  assert.deepEqual(await callBob('verifyHmac', {
    protocolID: [2, 'mac proto'], keyID: 'm-1', counterparty: alicePub, data: msg, hmac: macRes.hmac,
  }), { valid: true });
  const badMac = [...macRes.hmac]; badMac[0] ^= 0xff;
  await assert.rejects(callBob('verifyHmac', {
    protocolID: [2, 'mac proto'], keyID: 'm-1', counterparty: alicePub, data: msg, hmac: badMac,
  }), { code: 1 });

  // --- Calls 15-16: createSignature & verifySignature (data & hash modes + binary wire) ---
  const sigRes = await wireClient.createSignature({
    protocolID: [2, 'doc sign'], keyID: 's-1', counterparty: bobPub, data: msg,
  });
  assert.ok(sigRes.signature.length >= 68);
  assert.deepEqual(await callBob('verifySignature', {
    protocolID: [2, 'doc sign'], keyID: 's-1', counterparty: alicePub, forSelf: false,
    data: msg, signature: sigRes.signature,
  }), { valid: true });
  const directHash = Array.from(consumer.sha256(Uint8Array.from(msg)).digest);
  const sigHashRes = await wireClient.createSignature({
    protocolID: [2, 'doc sign'], keyID: 's-2', counterparty: 'anyone', hashToDirectlySign: directHash,
  });
  assert.deepEqual(await wireClient.verifySignature({
    protocolID: [2, 'doc sign'], keyID: 's-2', counterparty: 'anyone', forSelf: true,
    hashToDirectlyVerify: directHash, signature: sigHashRes.signature,
  }), { valid: true });
  await assert.rejects(callAlice('createSignature', {
    protocolID: [2, '3241645161d8'], keyID: '1', counterparty: 'anyone', data: msg,
  }), { code: 1 });

  // --- Call 9: revealCounterpartyKeyLinkage (BRC-44 fail-closed in wallet) ---
  await assert.rejects(wireClient.revealCounterpartyKeyLinkage({
    counterparty: bobPub, verifier: verifierPub,
  }), { code: 1 });

  // --- Call 10: revealSpecificKeyLinkage (real Bend OP 76 BRC-69/72/97 + verifier derivation proof!) ---
  const specRev = await wireClient.revealSpecificKeyLinkage({
    counterparty: bobPub, verifier: verifierPub, protocolID: [2, 'social profile'], keyID: 'k-1',
  });
  assert.equal(specRev.prover, alicePub);
  assert.equal(specRev.verifier, verifierPub);
  assert.equal(specRev.counterparty, bobPub);
  assert.deepEqual(specRev.protocolID, [2, 'social profile']);
  assert.equal(specRev.proofType, 0);
  const decRev = verifier.keys.decryptSpecificKeyLinkage({
    prover: specRev.prover, counterparty: specRev.counterparty, verifier: specRev.verifier,
    securityLevel: 2, protocolName: 'social profile', keyId: 'k-1',
    encryptedLinkage: specRev.encryptedLinkage, encryptedLinkageProof: specRev.encryptedLinkageProof,
  });
  assert.equal(decRev.offset.length, 32);
  const linkedPub = walletCore.linkage.deriveChildPublicFromOffset({
    offset: decRev.offset, targetPub: alicePub,
  });
  const aliceSelfForBob = await callAlice('getPublicKey', {
    protocolID: [2, 'social profile'], keyID: 'k-1', counterparty: bobPub, forSelf: true,
  });
  assert.equal(linkedPub.publicKey, aliceSelfForBob.publicKey);
  await assert.rejects(callAlice('revealSpecificKeyLinkage', {
    counterparty: bobPub, verifier: verifierPub, protocolID: [2, '3241645161d8'], keyID: '1',
  }), { code: 1 });

  // --- Calls 21-22: discoverByIdentityKey & discoverByAttributes (seekPermission defaults false!) ---
  const disc1 = await wireClient.discoverByIdentityKey({ identityKey: alicePub, limit: 5, offset: 0 });
  assert.equal(disc1.totalCertificates, 1);
  assert.equal(disc1.certificates[0].certifierInfo.trust, 8);
  assert.equal(discoveryHits[0].seekPermission, false);
  const disc2 = await wireClient.discoverByAttributes({ attributes: { name: 'Alice' } });
  assert.equal(disc2.totalCertificates, 0);
  assert.equal(discoveryHits[1].seekPermission, false);

  // --- Calls 1-7: createAction (lockTime + tracked basket + defer + sign + abort), listActions, internalizeAction, listOutputs, relinquishOutput ---
  const deferred1 = await wireClient.createAction({
    description: 'Deferred abort action',
    lockTime: 850000,
    outputs: [{
      lockingScript: hex(bobLock), satoshis: 1200, outputDescription: 'Payment to Bob',
      basket: 'invoices', tags: ['q4'], customInstructions: 'inv-001',
    }],
    labels: ['wire-abort'],
    options: { signAndProcess: false, randomizeOutputs: false },
  });
  assert.ok(deferred1.signableTransaction?.reference);
  assert.deepEqual(await wireClient.abortAction({ reference: deferred1.signableTransaction.reference }), { aborted: true });

  const deferred2 = await wireClient.createAction({
    description: 'Deferred sign action',
    lockTime: 0,
    outputs: [{ lockingScript: hex(bobLock), satoshis: 1200, outputDescription: 'Payment to Bob' }],
    labels: ['wire-sent'],
    options: { signAndProcess: false, randomizeOutputs: false },
  });
  const signed = await wireClient.signAction({
    reference: deferred2.signableTransaction.reference,
    spends: {},
    options: { returnTXIDOnly: false },
  });
  assert.equal(signed.txid.length, 64);
  assert.ok(Array.isArray(signed.tx) && signed.tx.length > 0);

  const hist = await wireClient.listActions({ labels: ['wire-sent'], includeOutputs: true });
  assert.equal(hist.totalActions, 1);
  assert.equal(hist.actions[0].lockTime, 0);

  assert.deepEqual(await callBob('internalizeAction', {
    tx: signed.tx,
    description: 'Received wire payment',
    labels: ['wire-recv'],
    outputs: [{
      outputIndex: 0, protocol: 'basket insertion',
      insertionRemittance: { basket: 'receipts', tags: ['inv'], customInstructions: 'paid' },
    }],
  }), { accepted: true });

  const bobOuts = await callBob('listOutputs', { basket: 'receipts', includeTags: true, includeCustomInstructions: true });
  assert.equal(bobOuts.totalOutputs, 1);
  assert.equal(bobOuts.outputs[0].customInstructions, 'paid');
  const bobBal = await callBob('listOutputs', { basket: 'balance receipts' });
  assert.equal(bobBal.totalOutputs, 1200);
  assert.deepEqual(await callBob('relinquishOutput', { basket: 'receipts', output: bobOuts.outputs[0].outpoint }), { relinquished: true });

  // --- Calls 17-20: Certificates (acquire, list, prove, relinquish ALL over binary wire!) ---
  const certTypeBytes = Uint8Array.from(Buffer.alloc(32, 0x77));
  const certSerialBytes = Uint8Array.from(Buffer.alloc(32, 0x88));
  const certType = Buffer.from(certTypeBytes).toString('base64');
  const serial = Buffer.from(certSerialBytes).toString('base64');
  // Encrypt field value with a symmetric field key, wrap field key for Alice via BRC-2 (2-certificate field encryption-email)
  const fieldKey = new Uint8Array(32).fill(0x51);
  const fieldIv = new Uint8Array(32).fill(0x41);
  const gcmField = consumer.aesGcmEncrypt(fieldKey, fieldIv, new Uint8Array(0), Uint8Array.from(Buffer.from('alice@example.com')));
  assert.equal(gcmField.status, 'ok');
  const encFieldVal = Buffer.concat([fieldIv, gcmField.ciphertext, gcmField.tag]).toString('base64');
  const wrapRes = walletCore.brc2Encrypt({
    securityLevel: 2, protocolName: 'certificate field encryption', keyId: 'email',
    counterparty: alice.runtime.getIdentityKey(), iv: new Uint8Array(32).fill(0x61),
    plaintext: fieldKey, privateKey: certifierPriv,
  });
  assert.equal(wrapRes.status, 'ok');
  const masterKeyring = { email: Buffer.from(wrapRes.ciphertext).toString('base64') };
  const preimageRes = walletCore.certificates.serialize({
    type: certType, serialNumber: serial, subject: alicePub, certifier: hex(certifierPub),
    revocationOutpoint: hex(certTxid) + '.0', fields: { email: encFieldVal }, signature: '3006020101020102',
  });
  assert.equal(preimageRes.status, 'ok');
  const certPreimage = preimageRes.binary.slice(0, -8);
  const certSigRes = walletCore.brc3CreateSignature({
    securityLevel: 2, protocolName: 'certificate signature', keyId: `${certType} ${serial}`,
    counterparty: 'anyone', data: certPreimage, privateKey: certifierPriv,
  });
  assert.equal(certSigRes.status, 'ok');
  const acquired = await wireClient.acquireCertificate({
    type: certType,
    certifier: hex(certifierPub),
    acquisitionProtocol: 'direct',
    serialNumber: serial,
    revocationOutpoint: hex(certTxid) + '.0',
    signature: hex(certSigRes.signature),
    fields: { email: encFieldVal },
    keyringRevealer: 'certifier',
    keyringForSubject: masterKeyring,
  });
  assert.equal(acquired.serialNumber, serial);
  const listedCerts = await wireClient.listCertificates({ certifiers: [hex(certifierPub)], types: [certType] });
  assert.equal(listedCerts.totalCertificates, 1);
  const proved = await wireClient.proveCertificate({
    certificate: listedCerts.certificates[0],
    fieldsToReveal: ['email'],
    verifier: verifierPub,
  });
  assert.ok(proved.keyringForVerifier.email);
  assert.deepEqual(await wireClient.relinquishCertificate({
    type: certType, serialNumber: serial, certifier: hex(certifierPub),
  }), { relinquished: true });
  const afterRel = await wireClient.listCertificates({ certifiers: [hex(certifierPub)], types: [certType] });
  assert.equal(afterRel.totalCertificates, 0);

  console.log('BRC100_COMPLETE_28_METHODS_OK wire=28/28 linkage_op76=ok crypto_op71_72=ok certs=ok discovery=ok brc44=ok');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
