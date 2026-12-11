import * as consumer from '@bendbsv/core/consumer';

/** Add an unmined transaction to funding BEEF through Bend's merger. */
export function mergeRawTxIntoBeef(beef, rawTx) {
  const member = new Uint8Array(7 + rawTx.length);
  member.set([2, 0, 0xbe, 0xef, 0, 1, 0]);
  member.set(rawTx, 7);
  return consumer.mergeBeef(beef, member);
}

function concatBytes(...chunks) {
  let len = 0;
  for (const c of chunks) len += c.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

/**
 * Wrap a signed child transaction, its mined parent raw transaction, and the
 * parent's BUMP proof into canonical BRC-95 Atomic BEEF (`01010101 || txid || 0200beef ...`).
 */
export function buildAtomicBeef({ subjectTxid, signedTx, parentRawTx, bumpBytes }) {
  if (!(subjectTxid instanceof Uint8Array) || subjectTxid.length !== 32) {
    throw new Error('subjectTxid must be 32 bytes');
  }
  return concatBytes(
    new Uint8Array([0x01, 0x01, 0x01, 0x01]),
    subjectTxid,
    new Uint8Array([0x02, 0x00, 0xbe, 0xef, 0x01]),
    bumpBytes,
    new Uint8Array([0x02, 0x01, 0x00]),
    parentRawTx,
    new Uint8Array([0x00]),
    signedTx,
  );
}

/**
 * Wrap a mined raw transaction and its BRC-74 BUMP inclusion proof into
 * canonical BRC-62 BEEF V2 (`0200beef 01 <bump> 01 01 00 <rawTx>`).
 */
export function buildMinedBeef({ rawTx, bumpBytes }) {
  if (!(rawTx instanceof Uint8Array) || rawTx.length === 0) {
    throw new Error('rawTx must be a non-empty Uint8Array');
  }
  if (!(bumpBytes instanceof Uint8Array) || bumpBytes.length === 0) {
    throw new Error('bumpBytes must be a non-empty Uint8Array');
  }
  return concatBytes(
    new Uint8Array([0x02, 0x00, 0xbe, 0xef, 0x01]),
    bumpBytes,
    new Uint8Array([0x01, 0x01, 0x00]),
    rawTx,
  );
}

/**
 * Wrap a mined raw transaction and its BRC-74 BUMP inclusion proof into a
 * self-proving BRC-95 Atomic BEEF (`01010101 || txid || 0200beef 01 <bump> 01 01 00 <rawTx>`).
 */
export function buildMinedAtomicBeef({ txid, rawTx, bumpBytes }) {
  if (!(txid instanceof Uint8Array) || txid.length !== 32) {
    throw new Error('txid must be 32 bytes');
  }
  return concatBytes(
    new Uint8Array([0x01, 0x01, 0x01, 0x01]),
    txid,
    buildMinedBeef({ rawTx, bumpBytes }),
  );
}

/**
 * Read the leading CompactSize block height of the first BUMP in a BRC-62 BEEF or
 * BRC-95 Atomic BEEF buffer. Used strictly as an untrusted lookup hint into HeaderStore;
 * pure-Bend verifySpv performs full BUMP + Merkle root + PoW header verification.
 */
export function readFirstBumpHeightFromBeef(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 6) return null;
  let off = 0;
  // Optional BRC-95 Atomic BEEF prefix (01 01 01 01 || 32-byte subject txid)
  if (bytes.length >= 42 && bytes[0] === 0x01 && bytes[1] === 0x01 && bytes[2] === 0x01 && bytes[3] === 0x01) {
    off = 36;
  }
  // BEEF V1 (01 00 be ef) or V2 (02 00 be ef)
  if (bytes.length < off + 6) return null;
  if ((bytes[off] !== 0x01 && bytes[off] !== 0x02) || bytes[off + 1] !== 0x00 || bytes[off + 2] !== 0xbe || bytes[off + 3] !== 0xef) {
    return null;
  }
  off += 4;
  // Read nBumps varint
  const readVarInt = () => {
    if (off >= bytes.length) return null;
    const tag = bytes[off++];
    if (tag < 0xfd) return BigInt(tag);
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (tag === 0xfd) {
      if (off + 2 > bytes.length) return null;
      const v = BigInt(dv.getUint16(off, true));
      off += 2;
      return v;
    }
    if (tag === 0xfe) {
      if (off + 4 > bytes.length) return null;
      const v = BigInt(dv.getUint32(off, true));
      off += 4;
      return v;
    }
    if (off + 8 > bytes.length) return null;
    const v = dv.getBigUint64(off, true);
    off += 8;
    return v;
  };
  const nBumps = readVarInt();
  if (nBumps === null || nBumps === 0n) return null;
  return readVarInt();
}
