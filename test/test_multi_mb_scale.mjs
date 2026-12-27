#!/usr/bin/env node
/**
 * Live bendbsv-wallet multi-MB & high-field-count scale test (bsv-uzwf).
 * Exercises the installed @bendbsv/core package end-to-end through the real
 * wallet runtime exports at realistic BSV transaction and backup sizes that
 * previously failed under ABI v1's 64 KiB / 32-binding / 64-field ceilings.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import * as consumer from '@bendbsv/core/consumer';
import {
  buildMinedAtomicBeef,
  scriptToHex,
  hexToScript,
  assembleBasm,
  encodeFalseReturn,
  decodeFalseReturn,
  encodeTrueReturn,
  decodeTrueReturn,
  validateTrueReturnOutput,
  exportBrc38Document,
  importBrc38Document,
  exportBrc39Wallet,
  importBrc39Wallet,
} from '../index.mjs';

function makeRawTxWithDataPayload(payloadLen) {
  const payload = new Uint8Array(payloadLen);
  for (let i = 0; i < payloadLen; i++) payload[i] = (i * 31 + 7) & 0xff;
  // OP_FALSE OP_RETURN OP_PUSHDATA4 <u32_le payloadLen> <payload>
  const script = new Uint8Array(2 + 1 + 4 + payloadLen);
  script[0] = 0x00;
  script[1] = 0x6a;
  script[2] = 0x4e;
  new DataView(script.buffer).setUint32(3, payloadLen, true);
  script.set(payload, 7);

  const scriptLen = script.length;
  const scriptVi = scriptLen < 0xfd
    ? new Uint8Array([scriptLen])
    : scriptLen <= 0xffff
      ? new Uint8Array([0xfd, scriptLen & 0xff, (scriptLen >> 8) & 0xff])
      : new Uint8Array([
          0xfe,
          scriptLen & 0xff,
          (scriptLen >> 8) & 0xff,
          (scriptLen >> 16) & 0xff,
          (scriptLen >>> 24) & 0xff,
        ]);

  const tx = new Uint8Array(4 + 1 + 32 + 4 + 1 + 4 + 1 + 8 + scriptVi.length + scriptLen + 4);
  const dv = new DataView(tx.buffer);
  let off = 0;
  dv.setUint32(off, 1, true); off += 4; // version
  tx[off++] = 1; // 1 input
  tx.fill(0x22, off, off + 32); off += 32; // prev txid
  dv.setUint32(off, 0, true); off += 4; // prev vout
  tx[off++] = 0; // scriptSig len 0
  dv.setUint32(off, 0xffffffff, true); off += 4; // sequence
  tx[off++] = 1; // 1 output
  dv.setBigUint64(off, 0n, true); off += 8; // 0 satoshis
  tx.set(scriptVi, off); off += scriptVi.length;
  tx.set(script, off); off += scriptLen;
  dv.setUint32(off, 0, true); off += 4; // locktime
  assert.equal(off, tx.length);
  return tx;
}

// 1. Installed @bendbsv/core limits reflect widened ABI v2 ceilings (16 MiB / 32 MiB)
{
  assert.equal(consumer.limits.rawBytes, 16 * 1024 * 1024);
  assert.equal(consumer.limits.dataBytes, 16 * 1024 * 1024);
  assert.equal(consumer.limits.receiptBytes, 32 * 1024 * 1024);
  assert.equal(consumer.limits.replyBytes, 32 * 1024 * 1024);
  console.log('PASS wallet-scale-limits-16mib-32mib');
}

// 2. 1 MiB raw transaction + 1 MiB BRC-12 frame roundtrip through @bendbsv/core
{
  const rawTx = makeRawTxWithDataPayload(1024 * 1024);
  const expectedTxid = new Uint8Array(
    crypto.createHash('sha256').update(crypto.createHash('sha256').update(rawTx).digest()).digest(),
  );
  const inspected = consumer.inspectRawTx(rawTx);
  assert.equal(inspected.status, 'ok');
  assert.deepEqual(Array.from(inspected.txid), Array.from(expectedTxid));

  const framed = consumer.txFrameEncodeRaw(rawTx);
  assert.equal(framed.status, 'ok');
  assert.equal(framed.frame.length, 44 + rawTx.length);

  const decoded = consumer.txFrameDecodeExact(framed.frame);
  assert.equal(decoded.status, 'ok');
  assert.deepEqual(Array.from(decoded.txid), Array.from(expectedTxid));
  assert.equal(decoded.payload.length, rawTx.length);
  assert.equal(decoded.payload[0], rawTx[0]);
  assert.equal(decoded.payload[rawTx.length - 1], rawTx[rawTx.length - 1]);
  console.log(`PASS wallet-scale-1mib-raw-and-brc12 bytes=${rawTx.length}`);
}

// 3. 256 KiB OP_PUSHDATA4 + 200-field BRC-18 False Return & BRC-19 True Return
{
  const fields = [];
  const bigField = new Uint8Array(256 * 1024);
  for (let i = 0; i < bigField.length; i++) bigField[i] = (i * 17 + 3) & 0xff;
  fields.push(bigField);
  for (let i = 1; i < 200; i++) {
    fields.push(new Uint8Array([i & 0xff, (i >> 8) & 0xff, 0xa5]));
  }

  const falseScript = encodeFalseReturn(fields);
  assert.equal(falseScript[0], 0x00);
  assert.equal(falseScript[1], 0x6a);
  assert.equal(falseScript[2], 0x4e); // OP_PUSHDATA4 for 256 KiB
  const falseDec = decodeFalseReturn(falseScript);
  assert.equal(falseDec.length, 200);
  assert.equal(falseDec[0].length, 256 * 1024);
  assert.equal(falseDec[0][262143], bigField[262143]);
  assert.deepEqual(Array.from(falseDec[199]), [199, 0, 0xa5]);

  const trueScript = encodeTrueReturn(fields);
  assert.equal(trueScript[0], 0x51); // OP_TRUE
  assert.equal(trueScript[1], 0x6a); // OP_RETURN
  assert.equal(trueScript[2], 0x4e); // OP_PUSHDATA4 for 256 KiB
  const trueDec = decodeTrueReturn(trueScript);
  assert.equal(trueDec.length, 200);
  assert.equal(trueDec[0].length, 256 * 1024);
  assert.deepEqual(Array.from(trueDec[199]), [199, 0, 0xa5]);

  const validated = validateTrueReturnOutput(1n, trueScript);
  assert.equal(validated.length, 200);
  console.log(`PASS wallet-scale-brc18-brc19-256k-200fields script_bytes=${falseScript.length}`);
}

// 4. 128 KiB -> 256 KiB hex BRC-14 script format roundtrip
{
  const script = new Uint8Array(128 * 1024);
  for (let i = 0; i < script.length; i++) script[i] = (i * 29 + 11) & 0xff;
  const hex = scriptToHex(script);
  assert.equal(hex.length, 256 * 1024);
  const back = hexToScript(hex);
  assert.equal(back.length, script.length);
  assert.equal(back[0], script[0]);
  assert.equal(back[back.length - 1], script[script.length - 1]);
  console.log(`PASS wallet-scale-brc14-128k-hex hex_chars=${hex.length}`);
}

// 5. 100-binding + 64 KiB value BRC-15 .basm assembly
{
  const lines = [];
  const bindings = {};
  for (let i = 0; i < 99; i++) {
    lines.push(`<k${i}> DROP`);
    bindings[`k${i}`] = new Uint8Array([i & 0xff, 0x77]);
  }
  lines.push('<big> DROP TRUE');
  const bigVal = new Uint8Array(64 * 1024).fill(0x5c);
  bindings.big = bigVal;

  const assembled = assembleBasm(lines.join('\n'), bindings);
  assert.ok(assembled.length > 65536);
  assert.equal(assembled[assembled.length - 1], 0x51); // OP_TRUE
  console.log(`PASS wallet-scale-brc15-100bindings-64k script_bytes=${assembled.length}`);
}

// 6. 256 KiB Atomic BEEF roundtrip via live wallet buildMinedAtomicBeef + @bendbsv/core
{
  const rawTx = makeRawTxWithDataPayload(256 * 1024);
  const txid = new Uint8Array(
    crypto.createHash('sha256').update(crypto.createHash('sha256').update(rawTx).digest()).digest(),
  );
  // Single-tx block height 1 BUMP: blockHeight=1 (varint 0x01), treeHeight=1 (0x01),
  // 2 leaves at level 0: offset=0 flag=2 (txid) <txid>, offset=1 flag=1 (dup)
  const bumpBytes = new Uint8Array(1 + 1 + 1 + 1 + 1 + 32 + 1 + 1);
  let p = 0;
  bumpBytes[p++] = 1; // blockHeight = 1
  bumpBytes[p++] = 1; // treeHeight = 1
  bumpBytes[p++] = 2; // 2 leaves at level 0
  bumpBytes[p++] = 0; // offset 0
  bumpBytes[p++] = 2; // flag = txid
  bumpBytes.set(txid, p); p += 32;
  bumpBytes[p++] = 1; // offset 1
  bumpBytes[p++] = 1; // flag = duplicate
  const beef = buildMinedAtomicBeef({ txid, rawTx, bumpBytes });
  assert.ok(beef.length > 256 * 1024);
  const dec = consumer.decodeAtomicBeef(beef);
  assert.equal(dec.status, 'ok');
  assert.deepEqual(Array.from(dec.subjectTxid), Array.from(txid));
  const reenc = consumer.encodeAtomicBeef(dec.subjectTxid, dec.beef);
  assert.equal(reenc.status, 'ok');
  assert.equal(reenc.atomicBeef.length, beef.length);
  console.log(`PASS wallet-scale-atomic-beef-256k bytes=${beef.length}`);
}

// 7. >300 KiB (1,200-row) BRC-38 export/import + BRC-39 WDAT seal/open via live wallet APIs
{
  const TS = '2026-01-02T03:04:05.006Z';
  const ID_STORAGE = '02' + '11'.repeat(32);
  const ID_USER = '03' + '22'.repeat(32);
  const outputBaskets = [];
  // Intentionally reverse-ordered so pure Bend O(N log N) merge sort is exercised
  for (let i = 1200; i >= 1; i--) {
    outputBaskets.push({
      basketId: i,
      userId: 1,
      name: `basket-${String(i).padStart(4, '0')}-${'x'.repeat(120)}`,
      numberOfDesiredUTXOs: 1,
      minimumDesiredUTXOValue: 100,
      isDeleted: false,
      created_at: TS,
      updated_at: TS,
    });
  }
  const snapshot = {
    settings: {
      storageIdentityKey: ID_STORAGE,
      storageName: 'scale-wallet',
      chain: 'test',
      dbtype: 'SQLite',
      maxOutputScript: 1024,
      created_at: TS,
      updated_at: TS,
    },
    users: [{
      userId: 1,
      identityKey: ID_USER,
      activeStorage: ID_STORAGE,
      created_at: TS,
      updated_at: TS,
    }],
    outputBaskets,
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
  };

  const exp38 = exportBrc38Document({ sourceSnapshot: snapshot, userId: 1, exportedAt: TS });
  assert.ok(exp38.canonical.length > 300_000);
  let importedCount = 0;
  const imp38 = importBrc38Document(exp38.canonical, {
    applyAtomic: (doc) => { importedCount = doc.tables.outputBaskets.length; },
  });
  assert.equal(importedCount, 1200);
  assert.equal(imp38.document.tables.outputBaskets[0].basketId, 1);
  assert.equal(imp38.document.tables.outputBaskets[1199].basketId, 1200);

  // Fast deterministic KDF for scale test (full Argon2id 128 MiB Vector 1 is covered in test_brc38_39_wallet_data.mjs)
  const fastKdf = ({ password, salt }) =>
    new Uint8Array(crypto.createHash('sha256').update(password).update(salt).digest());
  const salt = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  const nonce = Uint8Array.from({ length: 32 }, (_, i) => i + 0x41);

  const sealed = exportBrc39Wallet({
    document: imp38.document,
    password: 'scale-passphrase-correct-horse-battery',
    salt,
    nonce,
    kdf: fastKdf,
  });
  assert.ok(sealed.envelope.length > 300_000);

  let atomicApplied = false;
  const opened = importBrc39Wallet(sealed.envelope, {
    password: 'scale-passphrase-correct-horse-battery',
    kdf: fastKdf,
    applyAtomic: (doc) => {
      atomicApplied = doc.tables.outputBaskets.length === 1200;
    },
  });
  assert.equal(atomicApplied, true);
  assert.equal(opened.plaintext, exp38.canonical);
  console.log(`PASS wallet-scale-brc38-brc39-1200rows canon=${exp38.canonical.length} env=${sealed.envelope.length}`);
}

console.log('WALLET_MULTI_MB_SCALE_OK cases=7');
