#!/usr/bin/env node
/**
 * Live bendbsv-wallet integration test for BRC-38 (User Wallet Data Format)
 * and BRC-39 (Encrypted Wallet Data Format `WDAT`) wired with pure Bend OP_WALLET_DATA
 * and zero-dependency RFC 9106 Argon2id.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as consumer from '@bendbsv/core/consumer';
import {
  exportBrc38Document,
  importBrc38Document,
  exportBrc39Wallet,
  importBrc39Wallet,
  assessBrc39PasswordStrength,
  BRC39_DEFAULT_FILENAME,
  BRC39_MEDIA_TYPE,
} from '../index.mjs';

const sha256Hex = (b) => crypto.createHash('sha256').update(b).digest('hex');
const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));

const TS = '2026-01-02T03:04:05.006Z';
const ID_STORAGE = '02' + '11'.repeat(32);
const ID_USER = '03' + '22'.repeat(32);

function makeVector1Doc() {
  return {
    title: 'User Wallet Data Format',
    formatVersion: 1,
    brc: 38,
    exportedAt: TS,
    user: {
      userId: 1,
      identityKey: ID_USER,
      activeStorage: ID_STORAGE,
      created_at: TS,
      updated_at: TS,
    },
    sourceStorage: {
      storageIdentityKey: ID_STORAGE,
      storageName: 'synthetic',
      chain: 'test',
      dbtype: 'SQLite',
      maxOutputScript: 1024,
      created_at: TS,
      updated_at: TS,
    },
    tables: {
      outputBaskets: [],
      provenTxs: [],
      provenTxReqs: [],
      transactions: [],
      commissions: [],
      outputs: [],
      outputTags: [],
      outputTagMaps: [],
      txLabels: [],
      txLabelMaps: [],
      certificates: [],
      certificateFields: [],
      syncStates: [],
    },
  };
}

// 1. BRC-38 export selection + canonicalization + atomic import refusal
const snapshot = {
  settings: makeVector1Doc().sourceStorage,
  users: [
    makeVector1Doc().user,
    { userId: 2, identityKey: '02' + '99'.repeat(32), activeStorage: ID_STORAGE, created_at: TS, updated_at: TS },
  ],
  monitorEvents: [{ id: 1, event: 'global-log', created_at: TS }],
  ...makeVector1Doc().tables,
  outputBaskets: [
    { basketId: 2, userId: 1, name: 'second', numberOfDesiredUTXOs: 0, minimumDesiredUTXOValue: 0, isDeleted: false, created_at: TS, updated_at: TS },
    { basketId: 1, userId: 1, name: 'default', numberOfDesiredUTXOs: 1, minimumDesiredUTXOValue: 100, isDeleted: false, created_at: TS, updated_at: TS },
    { basketId: 9, userId: 2, name: 'other', numberOfDesiredUTXOs: 0, minimumDesiredUTXOValue: 0, isDeleted: false, created_at: TS, updated_at: TS },
  ],
  transactions: [
    { transactionId: 10, userId: 1, status: 'completed', reference: 'cmVmMTA=', isOutgoing: false, satoshis: 500, description: 'mine', created_at: TS, updated_at: TS },
    { transactionId: 99, userId: 2, status: 'completed', reference: 'cmVmOTk=', isOutgoing: false, satoshis: 900, description: 'other', created_at: TS, updated_at: TS },
  ],
};
const exp38 = exportBrc38Document({ sourceSnapshot: snapshot, userId: 1, exportedAt: TS });
const importedBaskets = [];
const imp38 = importBrc38Document(exp38.canonical, {
  applyAtomic: (doc) => { importedBaskets.push(...doc.tables.outputBaskets); },
});
assert.deepEqual(imp38.document.tables.outputBaskets.map((b) => b.basketId), [1, 2]);
assert.deepEqual(imp38.document.tables.transactions.map((t) => t.transactionId), [10]);
assert.equal(importedBaskets.length, 2);
assert.equal('monitorEvents' in imp38.document.tables, false);

// Invalid BRC-38 (Feb 30) refuses BEFORE applyAtomic runs
let atomicTouched = false;
const badDoc = makeVector1Doc();
badDoc.exportedAt = '2026-02-30T03:04:05.006Z';
assert.throws(() => importBrc38Document(JSON.stringify(badDoc), {
  applyAtomic: () => { atomicTouched = true; },
}));
assert.equal(atomicTouched, false);

// 2. BRC-39 §14.1 Vector 1 full password -> NFC + Argon2id(7,131072,1) -> Bend AES-256-GCM -> exact 987B SHA-256
const vec1PasswordNfc = 'Caf\u00e9 wallet export';
const vec1PasswordNfd = 'Cafe\u0301 wallet export';
const vec1Salt = Uint8Array.from({ length: 32 }, (_, i) => i);
const vec1Nonce = Uint8Array.from({ length: 32 }, (_, i) => 0x20 + i);
const vec1ExpectedSha = '90e7c4cb45ae17b529374a3b8c86f7147cdbbf5af5efe4fa9b1d5fda8b84a30a';
const vec1PtSha = 'e76c1eb7a57cdf87e8d8a9c50b783e50decffb54c586bb86fa63186d7a31e48c';

const expVec1 = exportBrc39Wallet({
  document: makeVector1Doc(),
  password: vec1PasswordNfc,
  salt: vec1Salt,
  nonce: vec1Nonce,
});
assert.equal(expVec1.filename, BRC39_DEFAULT_FILENAME);
assert.equal(expVec1.mediaType, BRC39_MEDIA_TYPE);
assert.equal(expVec1.envelope.length, 987);
assert.equal(sha256Hex(expVec1.envelope), vec1ExpectedSha);
assert.ok(expVec1.passwordAssessment.warning.includes('weak passwords'));
assert.equal(assessBrc39PasswordStrength('12345').isWeak, true);

// Open Vector 1 using NFD decomposed password -> identical key & exact 874B plaintext!
let appliedCount = 0;
const impVec1Nfd = importBrc39Wallet(expVec1.envelope, {
  password: vec1PasswordNfd,
  applyAtomic: (doc) => { appliedCount += doc.brc === 38 ? 1 : 0; },
});
assert.equal(appliedCount, 1);
assert.equal(impVec1Nfd.plaintextBytes.length, 874);
assert.equal(sha256Hex(impVec1Nfd.plaintextBytes), vec1PtSha);

// 3. BRC-39 §14.2 Vector 2: real Wallet Toolbox 2.14.4 file opened with real password 'Café synthetic pw'
const vecPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../bendbsv/conformance/fixtures/outpoint-metadata/brc39_vectors.jsonl');
const vec2 = readFileSync(vecPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l)).find((v) => v.id === 'brc39-toolbox-authenticated');
assert.ok(vec2);
const toolboxBytes = fromHex(vec2.file);
assert.equal(sha256Hex(toolboxBytes), '6343ecc88ba3f38228e419fa1803be78a178e13f0f059537b395d9de472f6e6f');
const impToolbox = importBrc39Wallet(toolboxBytes, { password: 'Caf\u00e9 synthetic pw' });
assert.equal(impToolbox.plaintextBytes.length, 874);
assert.equal(sha256Hex(impToolbox.plaintextBytes), vec1PtSha);

// 4. Hostile §14.3 headers execute ZERO Argon2id calls (pre-derivation Bend gate!)
let kdfCalls = 0;
const spyKdf = (opts) => { kdfCalls++; return new Uint8Array(32); };
const hostileIters15 = Uint8Array.from(expVec1.envelope); hostileIters15[14] = 15;
const hostileMem = Uint8Array.from(expVec1.envelope); new DataView(hostileMem.buffer).setUint32(15, 0xffffffff, false);
const hostileMagic = Uint8Array.from(expVec1.envelope); hostileMagic[0] = 0x00;
for (const bad of [hostileIters15, hostileMem, hostileMagic]) {
  assert.throws(() => importBrc39Wallet(bad, { password: 'any', kdf: spyKdf }));
}
assert.equal(kdfCalls, 0, 'hostile headers must never invoke Argon2id');

// 5. Fast in-bounds roundtrip + trailing-space password NOT trimmed (§4.2) + wrong password fails closed
const fastExp = exportBrc39Wallet({
  document: makeVector1Doc(),
  password: 'correct horse battery staple',
  iterations: 1,
  memoryKiB: 64,
  parallelism: 1,
});
assert.equal(importBrc39Wallet(fastExp.envelope, { password: 'correct horse battery staple' }).document.brc, 38);
assert.throws(() => importBrc39Wallet(fastExp.envelope, { password: 'correct horse battery staple ' }));

// 6. Bend-bypass control: bypassing brc39ParseHeader causes hostile header to leak into Argon2id!
let bypassKdfCalls = 0;
const fakeBend = {
  ...consumer,
  brc39ParseHeader: () => ({
    status: 'ok',
    header: { iterations: 15, memoryKiB: 131072, parallelism: 1, hashLength: 32, salt: vec1Salt, nonce: vec1Nonce },
  }),
};
try {
  importBrc39Wallet(hostileIters15, {
    password: 'any',
    kdf: () => { bypassKdfCalls++; return new Uint8Array(32); },
    bend: fakeBend,
  });
} catch { /* expected open failure after KDF leak */ }
assert.equal(bypassKdfCalls, 1, 'Bend-bypass control proves Bend header gate is load-bearing');

console.log('BRC38_39_WALLET_OK brc38_select_canon=ok vec1_nfc_nfd=ok vec2_toolbox=ok hostile_zero_kdf=ok bend_bypass_control=ok');
