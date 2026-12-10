import * as consumer from '@bendbsv/core/consumer';
import { WalletError } from '../runtime/wallet_runtime.mjs';
import { buildMinedBeef } from '../runtime/atomic_beef.mjs';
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

  const pendingEvidence = new Map();

  async function evidenceContext(mode, beefBytes, finality = null) {
    if (!headerStore.getCanonicalHeaders) {
      throw new WalletError('missing-dependency', 'canonical header lookup is unavailable');
    }
    const required = consumer.beefRequiredHeights(beefBytes);
    if (required.status !== 'ok') throw new WalletError(required.status, 'could not read BEEF proof heights');
    if (required.heights.length > consumer.limits.headers) {
      throw new WalletError('resource-limit', 'BEEF requires more headers than the SPV bridge limit');
    }
    const canonicalHeaders = await headerStore.getCanonicalHeaders(required.heights);
    if (!canonicalHeaders) throw new WalletError('missing-dependency', 'BEEF requires a header absent from the canonical store');
    return { mode, canonicalHeaders, flags: spvFlags, scriptWork, minimumFee, finality };
  }

  function bareAtomic(expected, bytes) {
    const result = consumer.decodeAtomicBeef(bytes);
    if (result.status !== 'ok') throw new WalletError(result.status, 'could not decode subject-bound input BEEF');
    if (bytesToHex(result.subjectTxid) !== expected) {
      throw new WalletError('invalid-receipt', 'input BEEF subject differs from the requested transaction');
    }
    return result.beef;
  }

  async function getMinedEvidence(txidHex) {
    const source = peer.proofSource;
    if (!source?.getRawTx || !source?.getMerklePath) return null;
    const mp = await source.getMerklePath(txidHex);
    if (!mp?.bumpBytes?.length) return null;
    const rawTx = await source.getRawTx(txidHex);
    const hashed = rawTx?.length ? consumer.hash256(rawTx) : null;
    if (hashed?.status !== 'ok' || bytesToHex(hashed.digest) !== txidHex) {
      throw new WalletError('invalid-receipt', `ProofSource rawTx hash mismatch for ${txidHex}`);
    }
    return { txid: hashed.digest, beef: buildMinedBeef({ rawTx, bumpBytes: mp.bumpBytes }) };
  }

  return {
    requiresFundingEvidence: true,
    chainIndexer: peer.chainIndexer,
    headerStore,
    getStatus: peer.broadcaster?.getStatus ? (txid) => peer.broadcaster.getStatus(txid) : undefined,

    async getSpvOptions(mode, context = null) {
      if (context?.beefBytes?.length) return evidenceContext(mode, context.beefBytes);
      const targetHeight = context?.blockHeight ?? await headerStore.getHeight();
      const spvAnchor = await headerStore.getSpvAnchorForHeight(targetHeight);
      if (!spvAnchor) throw new WalletError('missing-dependency', `canonical header ${targetHeight} is unavailable`);
      return { mode, ...spvAnchor, flags: spvFlags, scriptWork, minimumFee, finality: null };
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
      const options = await evidenceContext(mode, beef, finality);
      const result = consumer.verifySpvAtHeights(beef, { ...options, headers: options.canonicalHeaders });
      if (result.status !== 'ok') throw new WalletError(result.status, 'Bend rejected peer BEEF');
      if (bytesToHex(result.txid) !== expected) throw new WalletError('invalid-receipt', 'BEEF subject differs from the requested transaction');
      return { ...result, beef };
    },

    async getConfirmedBeef(txidHex) {
      const evidence = await getMinedEvidence(String(txidHex).toLowerCase());
      if (!evidence) return null;
      const result = consumer.encodeAtomicBeef(evidence.txid, evidence.beef);
      if (result.status !== 'ok') throw new WalletError(result.status, 'could not bind mined BEEF to its transaction');
      return result.atomicBeef;
    },

    async getInputBeef(txidHex, { allowUnconfirmed = true } = {}) {
      const norm = String(txidHex).toLowerCase();
      const mined = await getMinedEvidence(norm);
      if (mined) return mined.beef;
      if (!allowUnconfirmed) return null;
      const fresh = await peer.proofSource?.getBeef?.(norm);
      if (fresh?.length) return bareAtomic(norm, fresh);
      const pkg = reconciler?.getProofPackage ? await reconciler.getProofPackage(norm) : null;
      if (pkg?.atomicBeef?.length) return bareAtomic(norm, pkg.atomicBeef);
      return pendingEvidence.get(norm)?.slice() ?? null;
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

    /** Retain the transaction graph. Wallet actions recheck it against live canonical headers. */
    rememberAtomicBeef(txidHex, atomicBeef) {
      const expected = String(txidHex).toLowerCase();
      pendingEvidence.set(expected, bareAtomic(expected, atomicBeef));
    },
  };
}
