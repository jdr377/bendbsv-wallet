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
export function createLocalKeyProvider({ identityPriv, fundingPriv, privilegedPriv = null }) {
  const idPriv = Uint8Array.from(identityPriv);
  const identityPub = mustOk(consumer.publicKeyFromPrivate(idPriv), 'identityPub').publicKey;
  const fundPriv = mustOk(fundingKey(idPriv, identityPub, fundingPriv), 'distinct funding key required').privateKey;
  const fundingPub = mustOk(consumer.publicKeyFromPrivate(fundPriv), 'fundingPub').publicKey;
  const coinSelectionSecret = consumer.brc221DeriveWalletSecret
    ? mustOk(consumer.brc221DeriveWalletSecret(idPriv), 'brc221 coin-selection secret').secret
    : null;
  if (coinSelectionSecret && (!separateKey(idPriv, coinSelectionSecret) || !separateKey(fundPriv, coinSelectionSecret))) {
    throw new WalletError('permission-denied', 'BRC-221 coin-selection secret must be distinct from identity and funding keys');
  }
  const privKey = privilegedPriv ? Uint8Array.from(privilegedPriv) : null;
  const privilegedPub = privKey ? mustOk(consumer.publicKeyFromPrivate(privKey), 'privilegedPub').publicKey : null;

  function activePriv(privileged) {
    if (!privileged) return idPriv;
    if (!privKey) throw new WalletError('unsupported', 'privileged keyring is not configured');
    return privKey;
  }

  return {
    kind: 'local',
    get identityPub() { return identityPub.slice(); },
    get fundingPub() { return fundingPub.slice(); },
    get privilegedPub() { return privilegedPub ? privilegedPub.slice() : null; },

    getCoinSelectionSecret() {
      if (!coinSelectionSecret) {
        throw new WalletError('missing-dependency', 'BRC-221 coin-selection secret derivation requires current @bendbsv/core');
      }
      return coinSelectionSecret.slice();
    },

    derivePublicKey({ securityLevel, protocolName, keyId, counterparty = 'self', forSelf = false, privileged = false, protocolRules = undefined }) {
      return mustOk(wallet.brc43Derive({
        securityLevel, protocolName, keyId, counterparty, forSelf, wantPrivate: false, privateKey: activePriv(privileged), protocolRules,
      }), 'brc43Derive').publicKey;
    },

    encrypt({ securityLevel, protocolName, keyId, counterparty = 'self', iv, plaintext, privileged = false, protocolRules = undefined }) {
      return mustOk(wallet.brc2Encrypt({
        securityLevel, protocolName, keyId, counterparty, iv, plaintext, privateKey: activePriv(privileged), protocolRules,
      }), 'brc2Encrypt').ciphertext;
    },

    decrypt({ securityLevel, protocolName, keyId, counterparty = 'self', ciphertext, privileged = false, protocolRules = undefined }) {
      return mustOk(wallet.brc2Decrypt({
        securityLevel, protocolName, keyId, counterparty, ciphertext, privateKey: activePriv(privileged), protocolRules,
      }), 'brc2Decrypt').plaintext;
    },

    createHmac({ securityLevel, protocolName, keyId, counterparty = 'self', data, privileged = false, protocolRules = undefined }) {
      return mustOk(wallet.brc2CreateHmac({
        securityLevel, protocolName, keyId, counterparty, data, privateKey: activePriv(privileged), protocolRules,
      }), 'brc2CreateHmac').hmac;
    },

    verifyHmac({ securityLevel, protocolName, keyId, counterparty = 'self', data, hmac, privileged = false, protocolRules = undefined }) {
      const res = wallet.brc2VerifyHmac({
        securityLevel, protocolName, keyId, counterparty, data, hmac, privateKey: activePriv(privileged), protocolRules,
      });
      if (res.status === 'ok') return { valid: true };
      throw new WalletError(res.status, 'brc2VerifyHmac');
    },

    createSignature({
      securityLevel, protocolName, keyId, counterparty = 'anyone',
      data = undefined, hashToDirectlySign = undefined, privileged = false, protocolRules = undefined,
    }) {
      return mustOk(wallet.brc3CreateSignature({
        securityLevel, protocolName, keyId, counterparty, data, hashToDirectlySign, privateKey: activePriv(privileged), protocolRules,
      }), 'brc3CreateSignature').signature;
    },

    verifySignature({
      securityLevel, protocolName, keyId, counterparty = 'self', forSelf = false,
      data = undefined, hashToDirectlyVerify = undefined, signature, privileged = false, protocolRules = undefined,
    }) {
      const res = wallet.brc3VerifySignature({
        securityLevel, protocolName, keyId, counterparty, forSelf,
        data, hashToDirectlyVerify, signature, privateKey: activePriv(privileged), protocolRules,
      });
      if (res.status === 'ok') return { valid: true };
      throw new WalletError(res.status, 'brc3VerifySignature');
    },

    revealSpecificKeyLinkage({
      counterparty, verifier, securityLevel, protocolName, keyId, ivLinkage, ivProof, privileged = false,
    }) {
      if (!wallet.linkage?.revealSpecific) {
        throw new WalletError('missing-dependency', 'BRC-69/72 key linkage requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.revealSpecific({
        proverPriv: activePriv(privileged), counterparty, verifier,
        securityLevel, protocolName, keyId, ivLinkage, ivProof,
      }), 'revealSpecificKeyLinkage');
    },

    decryptSpecificKeyLinkage(opts) {
      if (!wallet.linkage?.decryptSpecific) {
        throw new WalletError('missing-dependency', 'BRC-69/72 key linkage requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.decryptSpecific({
        ...opts, verifierPriv: activePriv(opts.privileged),
      }), 'decryptSpecificKeyLinkage');
    },

    revealCounterpartyKeyLinkage({
      counterparty, verifier, revelationTime, nonceR, ivLinkage, ivProof, privileged = false,
    }) {
      if (!wallet.linkage?.revealCounterparty) {
        throw new WalletError('missing-dependency', 'BRC-69/94 counterparty key linkage requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.revealCounterparty({
        proverPriv: activePriv(privileged), counterparty, verifier, revelationTime, nonceR, ivLinkage, ivProof,
      }), 'revealCounterpartyKeyLinkage');
    },

    decryptCounterpartyKeyLinkage(opts) {
      if (!wallet.linkage?.decryptCounterparty) {
        throw new WalletError('missing-dependency', 'BRC-69/94 counterparty key linkage requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.decryptCounterparty({
        ...opts, verifierPriv: activePriv(opts.privileged),
      }), 'decryptCounterpartyKeyLinkage');
    },

    encryptCounterpartyPayload72({
      counterparty, verifier, revelationTime, ivLinkage, privileged = false,
    }) {
      if (!wallet.linkage?.encryptCounterpartyPayload72) {
        throw new WalletError('missing-dependency', 'BRC-72 payload encryption requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.encryptCounterpartyPayload72({
        proverPriv: activePriv(privileged), counterparty, verifier, revelationTime, ivLinkage,
      }), 'encryptCounterpartyPayload72');
    },

    decryptCounterpartyPayload72(opts) {
      if (!wallet.linkage?.decryptCounterpartyPayload72) {
        throw new WalletError('missing-dependency', 'BRC-72 payload decryption requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.decryptCounterpartyPayload72({
        ...opts, verifierPriv: activePriv(opts.privileged),
      }), 'decryptCounterpartyPayload72');
    },

    encryptSpecificPayload72({
      counterparty, verifier, securityLevel, protocolName, keyId, ivLinkage, privileged = false,
    }) {
      if (!wallet.linkage?.encryptSpecificPayload72) {
        throw new WalletError('missing-dependency', 'BRC-72 payload encryption requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.encryptSpecificPayload72({
        proverPriv: activePriv(privileged), counterparty, verifier, securityLevel, protocolName, keyId, ivLinkage,
      }), 'encryptSpecificPayload72');
    },

    decryptSpecificPayload72(opts) {
      if (!wallet.linkage?.decryptSpecificPayload72) {
        throw new WalletError('missing-dependency', 'BRC-72 payload decryption requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.decryptSpecificPayload72({
        ...opts, verifierPriv: activePriv(opts.privileged),
      }), 'decryptSpecificPayload72');
    },

    schnorrProve({ counterparty, nonceR, privileged = false }) {
      if (!wallet.linkage?.schnorrProve) {
        throw new WalletError('missing-dependency', 'BRC-94 Schnorr prover requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.schnorrProve({
        proverPriv: activePriv(privileged), counterparty, nonceR,
      }), 'schnorrProve');
    },

    brc103Operation(operation, inputs = {}) {
      if (!wallet.brc103) return { status: 'missing-dependency' };
      const { localPriv: _ignored, ...safeInputs } = inputs ?? {};
      switch (operation) {
        case 'initiateHandshake':
        case 'receiveInitialRequest':
        case 'receiveInitialResponse':
        case 'sendCertificateRequest':
        case 'receiveCertificateRequest':
        case 'sendCertificateResponse':
        case 'receiveCertificateResponse':
        case 'sendGeneral':
        case 'receiveGeneral':
          return wallet.brc103[operation]({ ...safeInputs, localPriv: idPriv });
        case 'setRevocationView':
          return wallet.brc103.setRevocationView(safeInputs);
        default:
          return { status: 'unsupported' };
      }
    },

    brc104Operation(operation, inputs = {}) {
      if (!wallet.brc104) return { status: 'missing-dependency' };
      const { localPriv: _ignored, ...safeInputs } = inputs ?? {};
      switch (operation) {
        case 'signHttpRequest':
        case 'verifyHttpRequest':
        case 'signHttpResponse':
        case 'verifyHttpResponse':
          return wallet.brc104[operation]({ ...safeInputs, localPriv: idPriv });
        default:
          return { status: 'unsupported' };
      }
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
