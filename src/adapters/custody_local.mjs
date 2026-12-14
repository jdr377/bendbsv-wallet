import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import { WalletError } from '../runtime/wallet_runtime.mjs';
import { fundingKey, resolveSigningKey, separateKey } from './signing_keys.mjs';
import { getAnyonePublicKey } from '../runtime/derivation_registry.mjs';

function mustOk(res, label) {
  if (!res || res.status !== 'ok') throw new WalletError(res?.status ?? 'runtime-failed', label);
  return res;
}


/**
 * Local software BRC-42/43 KeyProvider backed by @bendbsv/core.
 */
export function createLocalKeyProvider({ identityPriv, fundingPriv }) {
  const idPriv = Uint8Array.from(identityPriv);
  const identityPub = mustOk(consumer.publicKeyFromPrivate(idPriv), 'identityPub').publicKey;
  const fundPriv = mustOk(fundingKey(idPriv, identityPub, fundingPriv), 'distinct funding key required').privateKey;
  const fundingPub = mustOk(consumer.publicKeyFromPrivate(fundPriv), 'fundingPub').publicKey;

  return {
    kind: 'local',
    get identityPub() { return identityPub.slice(); },
    get fundingPub() { return fundingPub.slice(); },

    derivePublicKey({ securityLevel, protocolName, keyId, counterparty = 'self', forSelf = false }) {
      return mustOk(wallet.brc43Derive({
        securityLevel, protocolName, keyId, counterparty, forSelf, wantPrivate: false, privateKey: idPriv,
      }), 'brc43Derive').publicKey;
    },

    signInput({ draftTx, inputIndex, sourceSatoshis, sourceLockingScript, derivation = null }) {
      const keyRes = resolveSigningKey(idPriv, fundPriv, fundingPub, derivation, sourceLockingScript);
      if (keyRes.status !== 'ok') return { status: keyRes.status };
      const dig = consumer.sighashDigest(draftTx, {
        inputIndex,
        sourceSatoshis,
        subscript: sourceLockingScript,
        sighashScope: consumer.sighashFlags.all | consumer.sighashFlags.forkId,
      });
      if (dig.status !== 'ok') return { status: dig.status };
      const sig = consumer.ecdsaSign(dig.digest, keyRes.priv, { lowS: true });
      if (sig.status !== 'ok') return { status: sig.status };
      const ulk = consumer.p2pkhUnlockScript(sig.signature, 0x41, keyRes.pub);
      if (ulk.status !== 'ok') return { status: ulk.status };
      return { status: 'ok', unlockingScript: ulk.script };
    },

    certificateOperation(operation, inputs) {
      switch (operation) {
        case 'direct':
        case 'prepare':
        case 'complete':
        case 'disclose':
          return wallet.certificates?.[operation]({ ...inputs, privateKey: idPriv })
            ?? { status: 'missing-dependency' };
        default:
          return { status: 'unsupported' };
      }
    },

    signProtectedLifecycle(request) {
      const payload = wallet.protectedLifecycleMessage(request);
      if (payload.status !== 'ok') return payload;
      const key = consumer.brc42DerivePrivate(idPriv, getAnyonePublicKey(), '2-p nosend lifecycle-1');
      if (key.status !== 'ok') return key;
      if (!separateKey(idPriv, key.privateKey)) return { status: 'permission-denied' };
      const digest = consumer.sha256(payload.message);
      if (digest.status !== 'ok') return digest;
      return consumer.ecdsaSign(digest.digest, key.privateKey, { lowS: true });
    },

    signMessage({ message, verifierPub = null, keyId }) {
      return mustOk(wallet.brc77Sign({
        signerPriv: idPriv, verifierPub, keyId, message,
      }), 'brc77Sign').envelope;
    },

    verifyMessage({ envelope, message }) {
      return mustOk(wallet.brc77Verify(envelope, message, idPriv), 'brc77Verify').signerPub;
    },

    encryptMessage({ recipientPub, keyId, iv, plaintext }) {
      return mustOk(wallet.brc78Encrypt({
        senderPriv: idPriv, recipientPub, keyId, iv, plaintext,
      }), 'brc78Encrypt').envelope;
    },

    decryptMessage(envelope) {
      const d = mustOk(wallet.brc78Decrypt(envelope, idPriv), 'brc78Decrypt');
      return { senderPub: d.senderPub, plaintext: d.plaintext };
    },

    internalizeAction({ state, atomicBeef, outputs, spv }) {
      return wallet.internalizeAction({
        state,
        atomicBeef,
        walletPriv: idPriv,
        outputs,
        spv,
      });
    },
  };
}
