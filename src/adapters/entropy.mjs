import * as consumer from '@bendbsv/core/consumer';

export function webCryptoEntropy() {
  return {
    randomBytes(length) {
      const out = new Uint8Array(length);
      globalThis.crypto.getRandomValues(out);
      return out;
    },
  };
}

/** Deterministic SHA-256 counter PRNG strictly for reproducible tests. */
export function deterministicEntropy(seedHex = '0102030405060708090a0b0c0d0e0f10') {
  const seed = Uint8Array.from(seedHex.match(/../g).map((b) => parseInt(b, 16)));
  let counter = 0;
  return {
    randomBytes(length) {
      const out = new Uint8Array(length);
      let off = 0;
      while (off < length) {
        const inp = new Uint8Array(seed.length + 4);
        inp.set(seed, 0);
        new DataView(inp.buffer).setUint32(seed.length, counter++, true);
        const h = consumer.sha256(inp);
        if (h.status !== 'ok') throw new Error(`sha256 failed: ${h.status}`);
        const take = Math.min(length - off, h.digest.length);
        out.set(h.digest.subarray(0, take), off);
        off += take;
      }
      return out;
    },
  };
}
