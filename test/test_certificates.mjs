import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createNodeDesktopWallet } from '../src/recipes/node_desktop.mjs';
import { handleBrc100 } from '../extension/brc100.mjs';
import { CasConflictError } from '../src/runtime/wallet_runtime.mjs';
import { deterministicEntropy } from '../src/adapters/entropy.mjs';

const oraclePath = process.argv[2];
assert.ok(oraclePath, 'pass the independent BendBSV certificate oracle path');
const { fixture, issueCore, point, scalarBytes, serial, nonce, base64, b64, open, sharedKey } =
  await import(pathToFileURL(path.resolve(oraclePath)));

const f = fixture();
const issuer = point(f.issuer).toString('hex');
const revealer = point(f.revealer).toString('hex');
const verifier = point(f.verifier).toString('hex');
const origin = 'https://certificate-wallet.example.test';
const requestedField = f.fieldNames[1];
const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'bend-certificate-test-'));
const type = b64(f.type);
const requestNotes = [];
let mode = '';
let issueCalls = 0;
let oldResponse = null;
let outpointStatus = 'unspent';
const policy = {
  async authorize(request) {
    requestNotes.push(request);
    if (request.origin !== origin) return 'denied';
    if (request.action === 'proveCertificate' &&
        (request.verifier !== verifier || request.fields.some(name => name !== requestedField))) return 'denied';
    return 'authorized';
  },
  async authenticateRevealer({ origin: caller }) {
    assert.equal(caller, origin);
    return mode === 'wrong-revealer' ? issuer : revealer;
  },
  async revocation({ certifier }) {
    assert.equal(certifier, issuer);
    return { issuer: point(f.issuer), observation: { txid: f.txid, vout: f.vout, status: outpointStatus } };
  },
  async issue({ request, issuer: expectedIssuer, url }) {
    ++issueCalls;
    assert.equal(expectedIssuer, issuer);
    assert.equal(url, 'https://issuer.example.test/');
    assert.equal(request.subject, point(f.subject).toString('hex'));
    if (mode === 'old-response') return oldResponse;
    const client = base64(request.clientNonce);
    const server = nonce(Buffer.alloc(16, issueCalls), f.issuer, f.subject);
    const issued = issueCore({
      ...f, fields: request.fields, serialNumber: serial(client, server, f.issuer, f.subject),
    });
    const name = requestedField;
    const tagKey = sharedKey(f.subject, f.issuer, '2-certificate field encryption-' + name);
    const fieldKey = open(tagKey, request.masterKeyring[name]);
    assert.equal(open(fieldKey, request.fields[name]).toString('utf8'), f.plaintext[1]);
    return {
      certificate: issued.certificate,
      authenticatedIssuer: issuer,
      serverNonce: b64(server),
    };
  },
};
const options = {
  dataDir: directory,
  identityPriv: scalarBytes(f.subject),
  fundingPriv: scalarBytes(19n),
  chain: {},
  entropy: deterministicEntropy(),
  allowedOrigins: [origin],
  defaultOrigin: origin,
  certificatePolicy: policy,
};
const direct = { ...f.certificate, acquisitionProtocol: 'direct', keyringRevealer: revealer, keyringForSubject: f.masterKeyring };
const issuance = { type, certifier: issuer, acquisitionProtocol: 'issuance',
  fields: { [requestedField]: f.plaintext[1] }, certifierUrl: 'https://issuer.example.test/' };
const find = runtime => runtime.listCertificates({ certifiers: [issuer], types: [type] }, origin);
const snapshot = store => fs.readFileSync(store.filePath, 'utf8');
const denied = (runtime, args, caller = origin) => assert.rejects(runtime.proveCertificate(args, caller), { status: 'permission-denied' });

try {
  const { runtime, store } = createNodeDesktopWallet(options);
  const initial = snapshot(store);
  await assert.rejects(runtime.acquireCertificate(direct, 'https://unapproved.example.test'), { status: 'permission-denied' });
  mode = 'wrong-revealer';
  await assert.rejects(runtime.acquireCertificate(direct, origin), { status: 'auth-failed' });
  mode = '';
  await assert.rejects(runtime.acquireCertificate({ ...direct, revocationOutpoint: f.txid.toString('hex') + '.258' }, origin), { status: 'auth-failed' });
  assert.equal(snapshot(store), initial);
  const saved = await runtime.acquireCertificate(direct, origin);
  assert.equal(saved.signature, f.certificate.signature);
  assert.deepEqual(Buffer.from(saved.certificateBinary), f.binary);
  assert.equal(saved.keyringForSubject, undefined);
  const afterDirect = snapshot(store);
  await runtime.acquireCertificate(direct, origin);
  assert.equal(snapshot(store), afterDirect, 'identical direct acquisition commits exactly once');

  const restarted = createNodeDesktopWallet(options).runtime;
  const page = await find(restarted);
  assert.equal(page.totalCertificates, 1);
  assert.deepEqual(Buffer.from(page.certificates[0].certificateBinary), f.binary);
  const proof = { certificate: page.certificates[0], verifier, fieldsToReveal: [requestedField] };
  const disclosed = await restarted.proveCertificate(proof, origin);
  assert.deepEqual(Object.keys(disclosed.keyringForVerifier), [requestedField]);
  const revealKey = sharedKey(f.subject, f.verifier, '2-certificate field encryption-' + saved.serialNumber + ' ' + requestedField);
  const disclosedKey = open(revealKey, disclosed.keyringForVerifier[requestedField]);
  assert.equal(open(disclosedKey, saved.fields[requestedField]).toString('utf8'), f.plaintext[1]);
  await denied(restarted, { ...proof, verifier: issuer });
  await denied(restarted, { ...proof, fieldsToReveal: f.fieldNames });
  await denied(restarted, proof, 'https://unapproved.example.test');
  const dispatch = (method, args, originator = new URL(origin).host) => handleBrc100(
    { method, args, originator }, origin, { getAuthorizedWallet: async () => restarted });
  const browserDirect = await dispatch('acquireCertificate',
    { ...direct, certificateBinary: Array.from(direct.certificateBinary) });
  assert.deepEqual(Buffer.from(browserDirect.certificateBinary), f.binary);
  const browserPage = await dispatch('listCertificates', { certifiers: [issuer], types: [type] });
  assert.deepEqual(Buffer.from(browserPage.certificates[0].certificateBinary), f.binary);
  const browserProof = { ...proof, certificate: browserPage.certificates[0] };
  assert.deepEqual(Object.keys((await dispatch('proveCertificate', browserProof)).keyringForVerifier), [requestedField]);
  await assert.rejects(dispatch('proveCertificate', browserProof, 'substituted.example.test'), { code: 6 });
  await assert.rejects(dispatch('proveCertificate', { ...browserProof, verifier: issuer }), { status: 'permission-denied' });
  outpointStatus = 'spent';
  await assert.rejects(restarted.proveCertificate(proof, origin), { status: 'auth-failed' });
  outpointStatus = 'unspent';

  const realIssue = policy.issue;
  const realCommit = store.commitCas.bind(store);
  policy.issue = async args => { oldResponse = await realIssue(args); return oldResponse; };
  store.commitCas = () => { throw new Error('fixture: disk commit failed'); };
  await assert.rejects(runtime.acquireCertificate(issuance, origin), /fixture: disk commit failed/);
  assert.equal(snapshot(store), afterDirect, 'a failed commit leaves no partial state or certificate');

  store.commitCas = realCommit;
  policy.issue = realIssue;
  mode = 'old-response';
  await assert.rejects(runtime.acquireCertificate(issuance, origin), { status: 'auth-failed' });
  assert.equal(snapshot(store), afterDirect);

  mode = '';
  let race = true;
  store.commitCas = (version, ...args) => {
    if (race) {
      race = false;
      const snap = store.load();
      realCommit(version, snap.stateBytes, [], { ...snap.metadata, competingWrite: true });
      throw new CasConflictError(version, version + 1);
    }
    return realCommit(version, ...args);
  };
  const callsBefore = issueCalls;
  const issued = await runtime.acquireCertificate(issuance, origin);
  assert.equal(issueCalls, callsBefore + 1, 'a persistence race does not recontact the issuer');
  assert.equal(store.load().metadata.competingWrite, true);
  assert.equal((await find(restarted)).totalCertificates, 2);
  assert.ok(requestNotes.some(r => r.action === 'proveCertificate' && r.verifier === verifier &&
    r.fields[0] === requestedField && r.serialNumber === f.certificate.serialNumber));

  const relinquished = await dispatch('relinquishCertificate', { type, serialNumber: issued.serialNumber, certifier: issuer });
  assert.deepEqual(relinquished, { relinquished: true });
  assert.equal((await find(restarted)).totalCertificates, 1);
  console.log('WALLET_CERTIFICATES_OK direct issuance CAS restart retry private-revealer selective-disclosure');
} finally {
  fs.rmSync(directory, { recursive: true, force: true });
}
