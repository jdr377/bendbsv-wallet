import * as consumer from '@bendbsv/core/consumer';
import { WalletError } from '../runtime/wallet_runtime.mjs';
import { buildMinedBeef, readFirstBumpHeightFromBeef } from '../runtime/atomic_beef.mjs';
import { bytesToHex } from '../runtime/header_store.mjs';

/**
 * Peer-backed ChainProvider adapter connecting WalletRuntime directly to a
 * Bend-verified HeaderStore + vendor-neutral WalletNetworkPeer + optional WalletReconciler.
 *
 * Zero vendor lock-in; browser & Node safe (no node:* imports).
 */
export function createPeerChainProvider({
  headerStore,
  peer = {},
  reconciler = null,
  spvFlags = 25,
  scriptWork = 4096,
  minimumFee = 0n,
} = {}) {
  if (!headerStore) {
    throw new WalletError('bad-argument', 'createPeerChainProvider requires { headerStore }');
  }

  // Cache fetched mined input BEEFs in memory during a session to avoid duplicate fetches.
  const inputBeefCache = new Map();

  return {
    async getSpvOptions(mode, context = null) {
      let targetHeight = context?.blockHeight ?? null;
      if (targetHeight === null && context?.beefBytes instanceof Uint8Array) {
        targetHeight = readFirstBumpHeightFromBeef(context.beefBytes);
      }
      if (targetHeight === null) {
        targetHeight = await headerStore.getHeight();
      }
      const spvAnchor = await headerStore.getSpvAnchorForHeight(targetHeight);
      if (!spvAnchor) {
        throw new WalletError(
          'missing-dependency',
          `header at height ${targetHeight} is not present in canonical HeaderStore`,
        );
      }
      return {
        mode,
        baseHeight: spvAnchor.baseHeight,
        anchor: spvAnchor.anchor,
        headers: spvAnchor.headers,
        flags: spvFlags,
        scriptWork,
        minimumFee,
        finality: null,
      };
    },

    async verifyPeerBeef(txidHex, { mode = 'atomic', finality = null } = {}) {
      const expected = String(txidHex).toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(expected)) throw new WalletError('bad-argument', 'invalid BEEF transaction ID');
      if (!peer.proofSource?.getBeef || !headerStore.getCanonicalHeaders ||
          typeof consumer.beefRequiredHeights !== 'function' || typeof consumer.verifySpvAtHeights !== 'function') {
        throw new WalletError('missing-dependency', 'peer BEEF, canonical header lookup, and the M3 core exports are required');
      }
      const beef = await peer.proofSource.getBeef(expected);
      if (!beef) throw new WalletError('missing-dependency', 'peer has no BEEF for the requested transaction');
      const required = consumer.beefRequiredHeights(beef);
      if (required.status !== 'ok') throw new WalletError(required.status, 'could not read BEEF proof heights');
      if (required.heights.length > consumer.limits.headers) {
        throw new WalletError('resource-limit', 'BEEF requires more headers than the SPV bridge limit');
      }
      const headers = await headerStore.getCanonicalHeaders(required.heights);
      if (!headers) throw new WalletError('missing-dependency', 'BEEF requires a header absent from the canonical store');
      const result = consumer.verifySpvAtHeights(beef, {
        mode, headers, flags: spvFlags, scriptWork, minimumFee, finality,
      });
      if (result.status !== 'ok') throw new WalletError(result.status, 'Bend rejected peer BEEF');
      if (bytesToHex(result.txid) !== expected) throw new WalletError('invalid-receipt', 'BEEF subject differs from the requested transaction');
      return { ...result, beef };
    },

    async getInputBeef(txidHex) {
      const norm = String(txidHex).toLowerCase();
      if (inputBeefCache.has(norm)) {
        return inputBeefCache.get(norm).slice();
      }

      // 1. Prefer locally SPV-verified proof package from WalletReconciler if available.
      if (reconciler?.getProofPackage) {
        const pkg = await reconciler.getProofPackage(norm);
        if (pkg && pkg.atomicBeef instanceof Uint8Array && pkg.atomicBeef.length > 36) {
          const innerBeef = pkg.atomicBeef.slice(36);
          inputBeefCache.set(norm, innerBeef);
          return innerBeef.slice();
        }
      }

      // 2. Fetch raw tx + BUMP from peer ProofSource and compose canonical BRC-62 BEEF V2.
      if (peer.proofSource?.getRawTx && peer.proofSource?.getMerklePath) {
        const [rawTx, mp] = await Promise.all([
          peer.proofSource.getRawTx(norm),
          peer.proofSource.getMerklePath(norm),
        ]);
        if (rawTx instanceof Uint8Array && rawTx.length > 0 && mp?.bumpBytes instanceof Uint8Array && mp.bumpBytes.length > 0) {
          const h = consumer.hash256(rawTx);
          if (h.status !== 'ok' || bytesToHex(h.digest) !== norm) {
            throw new WalletError('invalid-receipt', `ProofSource rawTx hash mismatch for ${norm}`);
          }
          const beef = buildMinedBeef({ rawTx, bumpBytes: mp.bumpBytes });
          inputBeefCache.set(norm, beef);
          return beef.slice();
        }
      }

      return null;
    },

    async broadcast(txidHex, signedTx, options = {}) {
      if (!peer.broadcaster?.broadcast) {
        throw new WalletError('missing-dependency', 'PeerChainProvider has no configured Broadcaster');
      }
      const res = await peer.broadcaster.broadcast(signedTx, options);
      return {
        accepted: Boolean(res?.accepted),
        txidHex: res?.txidHex ?? String(txidHex).toLowerCase(),
        status: res?.status,
        rawStatus: res?.rawStatus,
        detail: res?.detail,
      };
    },

    /** Prime the local input BEEF cache (e.g. from an already-verified Atomic BEEF). */
    rememberAtomicBeef(txidHex, atomicBeef) {
      if (atomicBeef instanceof Uint8Array && atomicBeef.length > 36) {
        inputBeefCache.set(String(txidHex).toLowerCase(), atomicBeef.slice(36));
      }
    },
  };
}
