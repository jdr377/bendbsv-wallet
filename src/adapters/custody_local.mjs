import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import { WalletError } from '../runtime/wallet_runtime.mjs';

function mustOk(res, label) {
  if (!res || res.status !== 'ok') throw new WalletError(res?.status ?? 'runtime-failed', label);
  return res;
}

/**
 * Local software BRC-42/43 KeyProvider backed by @bendbsv/core.
 */
export function createLocalKeyProvider({ identityPriv, fundingPriv = identityPriv }) {
  const idPriv = identityPriv.slice();
  const fundPriv = fundingPriv.slice();
  const identityPub = mustOk(consumer.publicKeyFromPrivate(idPriv), 'identityPub').publicKey;
  const fundingPub = mustOk(consumer.publicKeyFromPrivate(fundPriv), 'fundingPub').publicKey;

  return {
    kind: 'local',
    identityPub,
    fundingPub,

    derivePublicKey({ securityLevel, protocolName, keyId, counterparty = 'self', forSelf = false }) {
      return mustOk(wallet.brc43Derive({
        securityLevel, protocolName, keyId, counterparty, forSelf, wantPrivate: false, privateKey: idPriv,
      }), 'brc43Derive').publicKey;
    },

    signInput({ draftTx, inputIndex, sourceSatoshis, sourceLockingScript }) {
      const dig = consumer.sighashDigest(draftTx, {
        inputIndex,
        sourceSatoshis,
        subscript: sourceLockingScript,
        sighashScope: consumer.sighashFlags.all | consumer.sighashFlags.forkId,
      });
      if (dig.status !== 'ok') return { status: dig.status };
      const sig = consumer.ecdsaSign(dig.digest, fundPriv, { lowS: true });
      if (sig.status !== 'ok') return { status: sig.status };
      const ulk = consumer.p2pkhUnlockScript(sig.signature, 0x41, fundingPub);
      if (ulk.status !== 'ok') return { status: ulk.status };
      return { status: 'ok', unlockingScript: ulk.script };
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

    internalizeWithPrivateKey(fn) {
      return fn(idPriv);
    },
  };
}
