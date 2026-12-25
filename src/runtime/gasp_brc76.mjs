/**
 * Exploratory BRC-76 GASP (Graph-Aware Sync Protocol) local-profile session driver
 * backed authoritatively by Bend (`@bendbsv/core/consumer` OP_GASP76 = 80).
 *
 * Scope notice (per ReferenceRepos/BRCs/transactions/0076.md Status Note):
 *   GASP is exploratory and superseded for Wallet Toolbox storage sync by BRC-40.
 *   BRC-76 leaves Bloom filter wire parameters and metadata-hash preimage encoding
 *   unspecified; this module uses an explicitly labelled local profile (`gasp-local-v1`)
 *   for those two host-layer details while delegating INV validation (`gaspValidateInv`),
 *   Step 4 decisions (`gaspNextStep`), and Step 3/6 proof-anchored verification
 *   (`gaspScanInv`) authoritatively to pure Bend.
 */
import crypto from 'node:crypto';
import * as consumer from '@bendbsv/core/consumer';

export const GASP_LOCAL_PROFILE = 'gasp-local-v1';

function sha256(b) {
  return new Uint8Array(crypto.createHash('sha256').update(b).digest());
}

function outpointBytes(txid, vout) {
  const out = new Uint8Array(36);
  out.set(txid, 0);
  new DataView(out.buffer).setUint32(32, vout, true);
  return out;
}

export function outpointKeyHex(txid, vout) {
  return `${Buffer.from(txid).toString('hex')}:${vout}`;
}

/**
 * Local-profile Bloom filter (256 bits, k=3 SHA-256 salted indices) over `txid(32) || vout_le(4)`.
 */
export function createLocalGaspBloom(outpoints, { bits = 256, k = 3 } = {}) {
  const buf = new Uint8Array(bits >> 3);
  function positions(txid, vout) {
    const base = outpointBytes(txid, vout);
    const out = [];
    for (let i = 0; i < k; i++) {
      const h = sha256(Buffer.concat([Buffer.from([i]), Buffer.from(base)]));
      out.push(new DataView(h.buffer, h.byteOffset, 4).getUint32(0, true) % bits);
    }
    return out;
  }
  for (const op of outpoints) {
    for (const p of positions(op.txid, op.vout)) {
      buf[p >> 3] |= 1 << (p & 7);
    }
  }
  return {
    profile: GASP_LOCAL_PROFILE,
    bits,
    k,
    bytes: buf,
    has(txid, vout) {
      return positions(txid, vout).every((p) => (buf[p >> 3] & (1 << (p & 7))) !== 0);
    },
  };
}

/**
 * Create a GASP peer holding verified spendable graph records and an SPV chain anchor.
 */
export function createGaspPeer({
  name,
  records = [],
  baseHeight = 0n,
  anchor = null,
  headers = [],
  bend = consumer,
} = {}) {
  const byOutpoint = new Map();
  for (const r of records) {
    byOutpoint.set(outpointKeyHex(r.txid, r.vout), { ...r });
  }
  const ignored = [];

  return {
    name,
    getRecords: () => [...byOutpoint.values()],
    getIgnored: () => [...ignored],
    hasOutpoint: (txid, vout) => byOutpoint.has(outpointKeyHex(txid, vout)),
    getMetadata: (txid, vout) => byOutpoint.get(outpointKeyHex(txid, vout))?.metadata ?? null,

    /** Step 1: emit local-profile Bloom filter of current spendable outpoints. */
    buildBloomFilter() {
      const ops = [...byOutpoint.values()].map((r) => ({ txid: r.txid, vout: r.vout }));
      return createLocalGaspBloom(ops);
    },

    /** Step 2–3: build validated INV payloads for local records absent from peer's Bloom filter. */
    buildNonMemberInvs(peerBloom) {
      const invs = [];
      for (const rec of byOutpoint.values()) {
        if (!peerBloom.has(rec.txid, rec.vout)) {
          invs.push({
            txid: rec.txid,
            vout: rec.vout,
            rawTx: rec.rawTx,
            proofKind: rec.proofKind,
            proofBytes: rec.proofBytes,
            metadata: rec.metadata ?? null,
            metadataHash: rec.metadataHash ?? sha256(Buffer.from(JSON.stringify(rec.metadata ?? {}), 'utf8')),
            spent: rec.spent ?? [],
          });
        }
      }
      return invs;
    },

    /** Step 4: decide per-INV action authoritatively via Bend `gaspNextStep`. */
    classifyInv(inv) {
      const key = outpointKeyHex(inv.txid, inv.vout);
      const local = byOutpoint.get(key);
      const hasTx = Boolean(local);
      const localHash = local
        ? (local.metadataHash ?? sha256(Buffer.from(JSON.stringify(local.metadata ?? {}), 'utf8')))
        : null;
      const metaMatches = Boolean(localHash && inv.metadataHash
        && Buffer.compare(Buffer.from(localHash), Buffer.from(inv.metadataHash)) === 0);
      const step = bend.gaspNextStep(hasTx, metaMatches);
      if (step.status !== 'ok') return 'NoAction';
      return step.decision;
    },

    /** Step 3 & Step 6: validate INV + proof-anchored SPV via Bend; silently ignore on error. */
    receiveInv(inv) {
      const shape = bend.gaspValidateInv({
        txid: inv.txid,
        vout: inv.vout,
        rawTx: inv.rawTx ?? null,
        proofKind: inv.proofKind ?? 0,
        proofBytes: inv.proofBytes ?? null,
        metadataHash: inv.metadataHash ?? null,
        spent: inv.spent ?? [],
      });
      if (shape.status !== 'ok') {
        ignored.push({ key: outpointKeyHex(inv.txid, inv.vout), reason: `inv-${shape.status}` });
        return { accepted: false };
      }
      const decision = this.classifyInv(inv);
      if (decision === 'NoAction') {
        return { accepted: true, decision };
      }
      if (decision === 'RequestMetadata') {
        // Verify metadata preimage matches claimed hash before updating metadata
        const recomputed = sha256(Buffer.from(JSON.stringify(inv.metadata ?? {}), 'utf8'));
        if (Buffer.compare(Buffer.from(recomputed), Buffer.from(inv.metadataHash)) !== 0) {
          ignored.push({ key: outpointKeyHex(inv.txid, inv.vout), reason: 'bad-metadata-preimage' });
          return { accepted: false };
        }
        const cur = byOutpoint.get(outpointKeyHex(inv.txid, inv.vout));
        byOutpoint.set(outpointKeyHex(inv.txid, inv.vout), { ...cur, metadata: inv.metadata, metadataHash: inv.metadataHash });
        return { accepted: true, decision };
      }
      // RequestTransaction -> full Bend proof-anchored SPV check (Step 3/Step 6)
      const scan = bend.gaspScanInv({
        txid: inv.txid,
        vout: inv.vout,
        rawTx: inv.rawTx,
        proofKind: inv.proofKind,
        proofBytes: inv.proofBytes,
        baseHeight,
        anchor,
        headers,
      });
      if (scan.status !== 'ok' || scan.outcome !== 'Accepted') {
        // Step 6 declaratory rule: silently ignore invalid/unanchored tx; never abort session
        ignored.push({ key: outpointKeyHex(inv.txid, inv.vout), reason: `scan-${scan.status}` });
        return { accepted: false };
      }
      byOutpoint.set(outpointKeyHex(inv.txid, inv.vout), {
        txid: inv.txid,
        vout: inv.vout,
        rawTx: inv.rawTx,
        proofKind: inv.proofKind,
        proofBytes: inv.proofBytes,
        metadata: inv.metadata ?? null,
        metadataHash: inv.metadataHash,
        spent: inv.spent ?? [],
      });
      return { accepted: true, decision };
    },
  };
}

/**
 * Run a full bidirectional GASP session (Steps 1–7 Alice<-Bob, then Step 8 role reversal Bob<-Alice).
 */
export function runGaspSyncSession(alice, bob) {
  function syncDirection(receiver, sender) {
    const bloom = receiver.buildBloomFilter();
    const invs = sender.buildNonMemberInvs(bloom);
    let accepted = 0;
    let ignored = 0;
    for (const inv of invs) {
      const r = receiver.receiveInv(inv);
      if (r.accepted) accepted++;
      else ignored++;
    }
    return { sent: invs.length, accepted, ignored };
  }

  const forward = syncDirection(alice, bob);
  const reverse = syncDirection(bob, alice);
  return { profile: GASP_LOCAL_PROFILE, forward, reverse };
}
