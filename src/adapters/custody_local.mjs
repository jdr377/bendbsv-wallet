import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import { WalletError } from '../runtime/wallet_runtime.mjs';
import { getAnyonePublicKey, hexToBytes } from '../runtime/derivation_registry.mjs';

function mustOk(res, label) {
  if (!res || res.status !== 'ok') throw new WalletError(res?.status ?? 'runtime-failed', label);
  return res;
}

function bytesEq(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; ++i) if (a[i] !== b[i]) return false;
  return true;
}

function resolveSigningKey(idPriv, identityPub, fundPriv, fundingPub, derivation, sourceLockingScript) {
  if (!derivation) {
    return { status: 'ok', priv: fundPriv, pub: fundingPub };
  }
  const { securityLevel, protocolName, keyId, counterparty = 'self' } = derivation;
  if (![0, 1, 2].includes(securityLevel) || typeof protocolName !== 'string' || typeof keyId !== 'string') {
    return { status: 'bad-argument' };
  }
  if (protocolName.trim().toLowerCase() === 'p nosend lifecycle') return { status: 'permission-denied' };
  let cpPub;
  if (counterparty === 'self') cpPub = identityPub;
  else if (counterparty === 'anyone') cpPub = getAnyonePublicKey();
  else if (counterparty instanceof Uint8Array && counterparty.length === 33) cpPub = counterparty;
  else if (typeof counterparty === 'string' && counterparty.length === 66) cpPub = hexToBytes(counterparty);
  else return { status: 'bad-argument' };

  const invoice = `${securityLevel}-${protocolName.trim().toLowerCase()}-${keyId}`;
  const dPriv = consumer.brc42DerivePrivate(idPriv, cpPub, invoice);
  if (dPriv.status !== 'ok') return { status: dPriv.status };
  const dPub = consumer.publicKeyFromPrivate(dPriv.privateKey);
  if (dPub.status !== 'ok') return { status: dPub.status };

  if (sourceLockingScript instanceof Uint8Array && sourceLockingScript.length > 0) {
    const pkh = consumer.hash160(dPub.publicKey);
    if (pkh.status !== 'ok') return { status: pkh.status };
    const expected = consumer.p2pkhLockScript(pkh.digest);
    if (expected.status !== 'ok') return { status: expected.status };
    if (!bytesEq(expected.script, sourceLockingScript)) {
      return { status: 'signer-key-mismatch' };
    }
  }
  return { status: 'ok', priv: dPriv.privateKey, pub: dPub.publicKey };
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

    signInput({ draftTx, inputIndex, sourceSatoshis, sourceLockingScript, derivation = null }) {
      const keyRes = resolveSigningKey(idPriv, identityPub, fundPriv, fundingPub, derivation, sourceLockingScript);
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

    signProtectedLifecycle(request) {
      const payload = wallet.protectedLifecycleMessage(request);
      if (payload.status !== 'ok') return payload;
      const key = consumer.brc42DerivePrivate(idPriv, getAnyonePublicKey(), '2-p nosend lifecycle-1');
      if (key.status !== 'ok') return key;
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

    internalizeWithPrivateKey(fn) {
      return fn(idPriv);
    },
  };
}
