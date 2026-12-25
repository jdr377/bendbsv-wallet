/**
 * Zero-dependency RFC 9106 Argon2id (version 0x13, type 2) + RFC 7693 BLAKE2b
 * for BRC-39 password-protected wallet data exports/imports.
 *
 * Uses 32-bit typed arrays (`Uint32Array`) for high throughput in V8/browser JS
 * without external native/npm dependencies. Verified byte-for-byte against
 * BRC-39 §14.1 Vector 1 (iterations=7, memoryKiB=131072, parallelism=1,
 * hashLength=32 -> bf0d243b3ac3d65758c7b9e133431947463df931b3574a2dc8eb3ea70e42bc55)
 * and §14.2 Wallet Toolbox 2.14.4 file.
 */

const utf8Enc = new TextEncoder();

// --- RFC 7693 BLAKE2b (32-bit split arithmetic) ---

const B2B_IV = new Uint32Array([
  0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85,
  0xfe94f82b, 0x3c6ef372, 0x5f1d36f1, 0xa54ff53a,
  0xade682d1, 0x510e527f, 0x2b3e6c1f, 0x9b05688c,
  0xfb41bd6b, 0x1f83d9ab, 0x137e2179, 0x5be0cd19,
]);

const B2B_SIGMA = new Uint8Array([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
  11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
  7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
  9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
  2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
  12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
  13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
  6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
  10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
]);

const b2v = new Uint32Array(32);
const b2m = new Uint32Array(32);

function b2G(a, b, c, d, ix, iy) {
  const ai = a * 2, bi = b * 2, ci = c * 2, di = d * 2;
  let al = b2v[ai], ah = b2v[ai + 1];
  let bl = b2v[bi], bh = b2v[bi + 1];
  let cl = b2v[ci], ch = b2v[ci + 1];
  let dl = b2v[di], dh = b2v[di + 1];

  // a = a + b + x
  let l = (al + bl) >>> 0;
  let h = (ah + bh + (l < al ? 1 : 0)) >>> 0;
  const xl = b2m[ix * 2], xh = b2m[ix * 2 + 1];
  al = (l + xl) >>> 0;
  ah = (h + xh + (al < l ? 1 : 0)) >>> 0;

  // d = rotr64(d ^ a, 32)
  let t = dl ^ al; dl = dh ^ ah; dh = t;

  // c = c + d
  l = (cl + dl) >>> 0;
  ch = (ch + dh + (l < cl ? 1 : 0)) >>> 0;
  cl = l;

  // b = rotr64(b ^ c, 24)
  let rl = bl ^ cl, rh = bh ^ ch;
  bl = (rl >>> 24) | (rh << 8);
  bh = (rh >>> 24) | (rl << 8);

  // a = a + b + y
  l = (al + bl) >>> 0;
  h = (ah + bh + (l < al ? 1 : 0)) >>> 0;
  const yl = b2m[iy * 2], yh = b2m[iy * 2 + 1];
  al = (l + yl) >>> 0;
  ah = (h + yh + (al < l ? 1 : 0)) >>> 0;

  // d = rotr64(d ^ a, 16)
  rl = dl ^ al; rh = dh ^ ah;
  dl = (rl >>> 16) | (rh << 16);
  dh = (rh >>> 16) | (rl << 16);

  // c = c + d
  l = (cl + dl) >>> 0;
  ch = (ch + dh + (l < cl ? 1 : 0)) >>> 0;
  cl = l;

  // b = rotr64(b ^ c, 63)  (= rotl64(x, 1))
  rl = bl ^ cl; rh = bh ^ ch;
  bl = ((rl << 1) | (rh >>> 31)) >>> 0;
  bh = ((rh << 1) | (rl >>> 31)) >>> 0;

  b2v[ai] = al; b2v[ai + 1] = ah;
  b2v[bi] = bl; b2v[bi + 1] = bh;
  b2v[ci] = cl; b2v[ci + 1] = ch;
  b2v[di] = dl; b2v[di + 1] = dh;
}

function b2Compress(h, block, offset, tLo, tHi, last) {
  for (let i = 0; i < 16; i++) {
    b2v[i] = h[i];
    b2v[i + 16] = B2B_IV[i];
  }
  b2v[24] ^= tLo;
  b2v[25] ^= tHi;
  if (last) {
    b2v[28] = ~b2v[28];
    b2v[29] = ~b2v[29];
  }
  for (let i = 0; i < 32; i++) {
    const p = offset + i * 4;
    b2m[i] = (block[p] | (block[p + 1] << 8) | (block[p + 2] << 16) | (block[p + 3] << 24)) >>> 0;
  }
  for (let r = 0; r < 12; r++) {
    const s = r * 16;
    b2G(0, 4, 8, 12, B2B_SIGMA[s], B2B_SIGMA[s + 1]);
    b2G(1, 5, 9, 13, B2B_SIGMA[s + 2], B2B_SIGMA[s + 3]);
    b2G(2, 6, 10, 14, B2B_SIGMA[s + 4], B2B_SIGMA[s + 5]);
    b2G(3, 7, 11, 15, B2B_SIGMA[s + 6], B2B_SIGMA[s + 7]);
    b2G(0, 5, 10, 15, B2B_SIGMA[s + 8], B2B_SIGMA[s + 9]);
    b2G(1, 6, 11, 12, B2B_SIGMA[s + 10], B2B_SIGMA[s + 11]);
    b2G(2, 7, 8, 13, B2B_SIGMA[s + 12], B2B_SIGMA[s + 13]);
    b2G(3, 4, 9, 14, B2B_SIGMA[s + 14], B2B_SIGMA[s + 15]);
  }
  for (let i = 0; i < 16; i++) {
    h[i] ^= b2v[i] ^ b2v[i + 16];
  }
}

export function blake2b(input, outlen = 64) {
  if (outlen < 1 || outlen > 64) throw new RangeError('blake2b outlen must be 1..64');
  const h = new Uint32Array(B2B_IV);
  h[0] ^= 0x01010000 ^ outlen;
  const len = input.length;
  let pos = 0;
  let tLo = 0;
  let tHi = 0;
  while (len - pos > 128) {
    const nextLo = (tLo + 128) >>> 0;
    if (nextLo < tLo) tHi = (tHi + 1) >>> 0;
    tLo = nextLo;
    b2Compress(h, input, pos, tLo, tHi, false);
    pos += 128;
  }
  const rem = len - pos;
  const nextLo = (tLo + rem) >>> 0;
  if (nextLo < tLo) tHi = (tHi + 1) >>> 0;
  tLo = nextLo;
  const tail = new Uint8Array(128);
  tail.set(input.subarray(pos), 0);
  b2Compress(h, tail, 0, tLo, tHi, true);

  const out = new Uint8Array(outlen);
  for (let i = 0; i < outlen; i++) {
    out[i] = (h[i >>> 2] >>> ((i & 3) * 8)) & 0xff;
  }
  return out;
}

function u32le(v) {
  return Uint8Array.of(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
}

function concatBytes(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function blake2bLong(input, outlen) {
  const prefixed = concatBytes([u32le(outlen), input]);
  if (outlen <= 64) return blake2b(prefixed, outlen);
  const out = new Uint8Array(outlen);
  let v = blake2b(prefixed, 64);
  out.set(v.subarray(0, 32), 0);
  let pos = 32;
  let remaining = outlen - 32;
  while (remaining > 64) {
    v = blake2b(v, 64);
    out.set(v.subarray(0, 32), pos);
    pos += 32;
    remaining -= 32;
  }
  out.set(blake2b(v, remaining), pos);
  return out;
}

// --- RFC 9106 Argon2id Block Compression G(X, Y) ---
// Each 1024-byte block is 256 Uint32s (128 little-endian 64-bit words: [lo, hi]).

const tmpR = new Uint32Array(256);
const tmpQ = new Uint32Array(256);

function gb(buf, a, b, c, d) {
  const ai = a * 2, bi = b * 2, ci = c * 2, di = d * 2;
  let al = buf[ai], ah = buf[ai + 1];
  let bl = buf[bi], bh = buf[bi + 1];
  let cl = buf[ci], ch = buf[ci + 1];
  let dl = buf[di], dh = buf[di + 1];

  // a = a + b + 2 * trunc32(a) * trunc32(b)
  {
    const a0 = al & 0xffff, a1 = al >>> 16;
    const b0 = bl & 0xffff, b1 = bl >>> 16;
    const p00 = a0 * b0;
    const p01 = a0 * b1;
    const p10 = a1 * b0;
    const p11 = a1 * b1;
    const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
    const prodLo = ((p00 & 0xffff) | ((mid & 0xffff) << 16)) >>> 0;
    const prodHi = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;
    const mLo = (prodLo << 1) >>> 0;
    const mHi = ((prodHi << 1) | (prodLo >>> 31)) >>> 0;
    let l = (al + bl) >>> 0;
    let h = (ah + bh + (l < al ? 1 : 0)) >>> 0;
    al = (l + mLo) >>> 0;
    ah = (h + mHi + (al < l ? 1 : 0)) >>> 0;
  }
  // d = rotr64(d ^ a, 32)
  { const t = dl ^ al; dl = dh ^ ah; dh = t; }
  // c = c + d + 2 * trunc32(c) * trunc32(d)
  {
    const a0 = cl & 0xffff, a1 = cl >>> 16;
    const b0 = dl & 0xffff, b1 = dl >>> 16;
    const p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
    const prodLo = ((p00 & 0xffff) | ((mid & 0xffff) << 16)) >>> 0;
    const prodHi = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;
    const mLo = (prodLo << 1) >>> 0;
    const mHi = ((prodHi << 1) | (prodLo >>> 31)) >>> 0;
    let l = (cl + dl) >>> 0;
    let h = (ch + dh + (l < cl ? 1 : 0)) >>> 0;
    cl = (l + mLo) >>> 0;
    ch = (h + mHi + (cl < l ? 1 : 0)) >>> 0;
  }
  // b = rotr64(b ^ c, 24)
  {
    const rl = bl ^ cl, rh = bh ^ ch;
    bl = ((rl >>> 24) | (rh << 8)) >>> 0;
    bh = ((rh >>> 24) | (rl << 8)) >>> 0;
  }
  // a = a + b + 2 * trunc32(a) * trunc32(b)
  {
    const a0 = al & 0xffff, a1 = al >>> 16;
    const b0 = bl & 0xffff, b1 = bl >>> 16;
    const p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
    const prodLo = ((p00 & 0xffff) | ((mid & 0xffff) << 16)) >>> 0;
    const prodHi = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;
    const mLo = (prodLo << 1) >>> 0;
    const mHi = ((prodHi << 1) | (prodLo >>> 31)) >>> 0;
    let l = (al + bl) >>> 0;
    let h = (ah + bh + (l < al ? 1 : 0)) >>> 0;
    al = (l + mLo) >>> 0;
    ah = (h + mHi + (al < l ? 1 : 0)) >>> 0;
  }
  // d = rotr64(d ^ a, 16)
  {
    const rl = dl ^ al, rh = dh ^ ah;
    dl = ((rl >>> 16) | (rh << 16)) >>> 0;
    dh = ((rh >>> 16) | (rl << 16)) >>> 0;
  }
  // c = c + d + 2 * trunc32(c) * trunc32(d)
  {
    const a0 = cl & 0xffff, a1 = cl >>> 16;
    const b0 = dl & 0xffff, b1 = dl >>> 16;
    const p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
    const prodLo = ((p00 & 0xffff) | ((mid & 0xffff) << 16)) >>> 0;
    const prodHi = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;
    const mLo = (prodLo << 1) >>> 0;
    const mHi = ((prodHi << 1) | (prodLo >>> 31)) >>> 0;
    let l = (cl + dl) >>> 0;
    let h = (ch + dh + (l < cl ? 1 : 0)) >>> 0;
    cl = (l + mLo) >>> 0;
    ch = (h + mHi + (cl < l ? 1 : 0)) >>> 0;
  }
  // b = rotr64(b ^ c, 63)
  {
    const rl = bl ^ cl, rh = bh ^ ch;
    bl = ((rl << 1) | (rh >>> 31)) >>> 0;
    bh = ((rh << 1) | (rl >>> 31)) >>> 0;
  }

  buf[ai] = al; buf[ai + 1] = ah;
  buf[bi] = bl; buf[bi + 1] = bh;
  buf[ci] = cl; buf[ci + 1] = ch;
  buf[di] = dl; buf[di + 1] = dh;
}

function permute16(buf, i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13, i14, i15) {
  gb(buf, i0, i4, i8, i12);
  gb(buf, i1, i5, i9, i13);
  gb(buf, i2, i6, i10, i14);
  gb(buf, i3, i7, i11, i15);
  gb(buf, i0, i5, i10, i15);
  gb(buf, i1, i6, i11, i12);
  gb(buf, i2, i7, i8, i13);
  gb(buf, i3, i4, i9, i14);
}

function compressBlock(mem, prevOff, refOff, outArr, outOff, xorOut) {
  for (let i = 0; i < 256; i++) {
    const v = mem[prevOff + i] ^ mem[refOff + i];
    tmpR[i] = v;
    tmpQ[i] = v;
  }
  // 8 rows
  for (let r = 0; r < 8; r++) {
    const b = r * 16;
    permute16(tmpQ,
      b, b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7,
      b + 8, b + 9, b + 10, b + 11, b + 12, b + 13, b + 14, b + 15);
  }
  // 8 columns
  for (let c = 0; c < 8; c++) {
    const b = c * 2;
    permute16(tmpQ,
      b, b + 1, b + 16, b + 17, b + 32, b + 33, b + 48, b + 49,
      b + 64, b + 65, b + 80, b + 81, b + 96, b + 97, b + 112, b + 113);
  }
  if (xorOut) {
    for (let i = 0; i < 256; i++) outArr[outOff + i] ^= tmpR[i] ^ tmpQ[i];
  } else {
    for (let i = 0; i < 256; i++) outArr[outOff + i] = tmpR[i] ^ tmpQ[i];
  }
}

function compressZero(inBlock, outBlock) {
  for (let i = 0; i < 256; i++) {
    const v = inBlock[i];
    tmpR[i] = v;
    tmpQ[i] = v;
  }
  for (let r = 0; r < 8; r++) {
    const b = r * 16;
    permute16(tmpQ,
      b, b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7,
      b + 8, b + 9, b + 10, b + 11, b + 12, b + 13, b + 14, b + 15);
  }
  for (let c = 0; c < 8; c++) {
    const b = c * 2;
    permute16(tmpQ,
      b, b + 1, b + 16, b + 17, b + 32, b + 33, b + 48, b + 49,
      b + 64, b + 65, b + 80, b + 81, b + 96, b + 97, b + 112, b + 113);
  }
  for (let i = 0; i < 256; i++) outBlock[i] = tmpR[i] ^ tmpQ[i];
}

function mulHi32(a, b) {
  const a0 = a & 0xffff, a1 = a >>> 16;
  const b0 = b & 0xffff, b1 = b >>> 16;
  const p00 = a0 * b0;
  const p01 = a0 * b1;
  const p10 = a1 * b0;
  const p11 = a1 * b1;
  const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
  return (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;
}

/**
 * Normalize a BRC-39 password per §4.2: Unicode NFC, UTF-8 encoded, no trimming
 * or case folding.
 */
export function normalizeBrc39Password(password) {
  if (typeof password === 'string') {
    return utf8Enc.encode(password.normalize('NFC'));
  }
  if (password instanceof Uint8Array) {
    return password;
  }
  throw new TypeError('BRC-39 password must be a string or Uint8Array');
}

/**
 * Derive a key using RFC 9106 Argon2id (version 0x13, type 2).
 */
export function argon2id({
  password,
  salt,
  iterations = 7,
  memoryKiB = 131072,
  parallelism = 1,
  hashLength = 32,
  secret = new Uint8Array(0),
  associatedData = new Uint8Array(0),
} = {}) {
  const pwd = normalizeBrc39Password(password);
  if (!(salt instanceof Uint8Array) || salt.length < 8) {
    throw new RangeError('Argon2id salt must be Uint8Array of length >= 8');
  }
  if (!Number.isInteger(iterations) || iterations < 1) throw new RangeError('invalid iterations');
  if (!Number.isInteger(parallelism) || parallelism < 1) throw new RangeError('invalid parallelism');
  if (!Number.isInteger(memoryKiB) || memoryKiB < 8 * parallelism) throw new RangeError('invalid memoryKiB');
  if (!Number.isInteger(hashLength) || hashLength < 4) throw new RangeError('invalid hashLength');

  const p = parallelism;
  const t = iterations;
  const m = memoryKiB;
  const T = hashLength;

  const h0 = blake2b(concatBytes([
    u32le(p), u32le(T), u32le(m), u32le(t),
    u32le(0x13), u32le(2),
    u32le(pwd.length), pwd,
    u32le(salt.length), salt,
    u32le(secret.length), secret,
    u32le(associatedData.length), associatedData,
  ]), 64);

  const segmentLength = Math.floor(m / (4 * p));
  const laneLength = segmentLength * 4;
  const memoryBlocks = laneLength * p;
  const mem = new Uint32Array(memoryBlocks * 256);

  // Fill initial blocks B[i][0] and B[i][1]
  for (let i = 0; i < p; i++) {
    for (let j = 0; j < 2; j++) {
      const blk = blake2bLong(concatBytes([h0, u32le(j), u32le(i)]), 1024);
      const base = (i * laneLength + j) * 256;
      for (let w = 0; w < 256; w++) {
        const bp = w * 4;
        mem[base + w] = (blk[bp] | (blk[bp + 1] << 8) | (blk[bp + 2] << 16) | (blk[bp + 3] << 24)) >>> 0;
      }
    }
  }

  const inputBlock = new Uint32Array(256);
  const midBlock = new Uint32Array(256);
  const addrBlock = new Uint32Array(256);

  for (let pass = 0; pass < t; pass++) {
    for (let slice = 0; slice < 4; slice++) {
      const dataIndependent = (pass === 0 && slice < 2);
      for (let lane = 0; lane < p; lane++) {
        let addrCounter = 0;
        const startIdx = (pass === 0 && slice === 0) ? 2 : 0;
        const nextAddresses = () => {
          addrCounter++;
          inputBlock.fill(0);
          inputBlock[0] = pass;
          inputBlock[2] = lane;
          inputBlock[4] = slice;
          inputBlock[6] = memoryBlocks;
          inputBlock[8] = t;
          inputBlock[10] = 2; // Argon2id
          inputBlock[12] = addrCounter;
          compressZero(inputBlock, midBlock);
          compressZero(midBlock, addrBlock);
        };
        if (dataIndependent && startIdx === 2) {
          nextAddresses();
        }

        for (let idx = startIdx; idx < segmentLength; idx++) {
          let j1, j2;
          if (dataIndependent) {
            const slot = idx & 127;
            if (slot === 0) {
              nextAddresses();
            }
            j1 = addrBlock[slot * 2];
            j2 = addrBlock[slot * 2 + 1];
          } else {
            const curCol = slice * segmentLength + idx;
            const prevCol = curCol === 0 ? laneLength - 1 : curCol - 1;
            const prevOff = (lane * laneLength + prevCol) * 256;
            j1 = mem[prevOff];
            j2 = mem[prevOff + 1];
          }

          const refLane = (pass === 0 && slice === 0) ? lane : (j2 % p);
          let refAreaSize;
          if (pass === 0) {
            if (slice === 0) {
              refAreaSize = idx - 1;
            } else if (refLane === lane) {
              refAreaSize = slice * segmentLength + idx - 1;
            } else {
              refAreaSize = slice * segmentLength - (idx === 0 ? 1 : 0);
            }
          } else if (refLane === lane) {
            refAreaSize = laneLength - segmentLength + idx - 1;
          } else {
            refAreaSize = laneLength - segmentLength - (idx === 0 ? 1 : 0);
          }

          const x = mulHi32(j1, j1);
          const y = mulHi32(refAreaSize, x);
          const relPos = refAreaSize - 1 - y;
          const startPos = (pass === 0 || slice === 3) ? 0 : (slice + 1) * segmentLength;
          const refCol = (startPos + relPos) % laneLength;

          const curCol = slice * segmentLength + idx;
          const prevCol = curCol === 0 ? laneLength - 1 : curCol - 1;
          compressBlock(
            mem,
            (lane * laneLength + prevCol) * 256,
            (refLane * laneLength + refCol) * 256,
            mem,
            (lane * laneLength + curCol) * 256,
            pass > 0,
          );
        }
      }
    }
  }

  // Final block C = XOR of last blocks across lanes
  const finalWords = new Uint32Array(256);
  for (let i = 0; i < p; i++) {
    const off = (i * laneLength + laneLength - 1) * 256;
    for (let w = 0; w < 256; w++) finalWords[w] ^= mem[off + w];
  }
  const finalBytes = new Uint8Array(1024);
  for (let w = 0; w < 256; w++) {
    const v = finalWords[w];
    const bp = w * 4;
    finalBytes[bp] = v & 0xff;
    finalBytes[bp + 1] = (v >>> 8) & 0xff;
    finalBytes[bp + 2] = (v >>> 16) & 0xff;
    finalBytes[bp + 3] = (v >>> 24) & 0xff;
  }
  return blake2bLong(finalBytes, T);
}
