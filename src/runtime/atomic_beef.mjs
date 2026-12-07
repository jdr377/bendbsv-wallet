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
