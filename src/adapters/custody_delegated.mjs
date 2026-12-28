import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import { WalletError } from '../runtime/wallet_runtime.mjs';
import { fundingKey, resolveSigningKey, separateKey } from './signing_keys.mjs';
import { getAnyonePublicKey } from '../runtime/derivation_registry.mjs';

function mustOk(res, label) {
  if (!res || res.status !== 'ok') throw new WalletError(res?.status ?? 'runtime-failed', label);
  return res;
}

function bytesEq(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; ++i) if (a[i] !== b[i]) return false;
  return true;
}


function parseRawOutputs(rawTx) {
  const dv = new DataView(rawTx.buffer, rawTx.byteOffset, rawTx.byteLength);
  let pos = 4;
  const varint = () => {
    const b = rawTx[pos++];
    if (b < 0xfd) return b;
    if (b === 0xfd) { const v = dv.getUint16(pos, true); pos += 2; return v; }
    if (b === 0xfe) { const v = dv.getUint32(pos, true); pos += 4; return v; }
    throw new Error('unsupported varint');
  };
  const vin = varint();
  for (let i = 0; i < vin; ++i) {
    pos += 36;
    const slen = varint();
    pos += slen + 4;
  }
  const vout = varint();
  const outs = [];
  for (let i = 0; i < vout; ++i) {
    const satoshis = dv.getBigUint64(pos, true);
    pos += 8;
    const slen = varint();
    const script = rawTx.slice(pos, pos + slen);
    pos += slen;
    outs.push({ satoshis, script });
  }
  return outs;
}

/**
 * Isolated companion / hardware signer device model.
 * Private keys stay strictly inside this closure; exportPrivateKey() always throws.
 * Every spend is independently verified on-device (wire structure, recipient output,
 * and fee ceiling) before computing sighashDigest + ecdsaSign.
 */
export function createCompanionSignerDevice({
  identityPriv,
  fundingPriv,
  privilegedPriv = null,
  maxFeeSatoshis = 2000n,
  confirmSpend = null,
}) {
  const idPriv = Uint8Array.from(identityPriv);
  const identityPub = mustOk(consumer.publicKeyFromPrivate(idPriv), 'device identityPub').publicKey;
  const fundPriv = mustOk(fundingKey(idPriv, identityPub, fundingPriv), 'distinct funding key required').privateKey;
  const fundingPub = mustOk(consumer.publicKeyFromPrivate(fundPriv), 'device fundingPub').publicKey;
  const coinSelectionSecret = consumer.brc221DeriveWalletSecret
    ? mustOk(consumer.brc221DeriveWalletSecret(idPriv), 'device brc221 coin-selection secret').secret
    : null;
  if (coinSelectionSecret && (!separateKey(idPriv, coinSelectionSecret) || !separateKey(fundPriv, coinSelectionSecret))) {
    throw new WalletError('permission-denied', 'BRC-221 coin-selection secret must be distinct from identity and funding keys');
  }
  const privKey = privilegedPriv ? Uint8Array.from(privilegedPriv) : null;
  const privilegedPub = privKey ? mustOk(consumer.publicKeyFromPrivate(privKey), 'device privilegedPub').publicKey : null;

  function activePriv(privileged) {
    if (!privileged) return idPriv;
    if (!privKey) throw new WalletError('unsupported', 'device privileged keyring is not configured');
    return privKey;
  }

  return {
    get identityPub() { return identityPub.slice(); },
    get fundingPub() { return fundingPub.slice(); },
    get privilegedPub() { return privilegedPub ? privilegedPub.slice() : null; },

    getCoinSelectionSecret() {
      if (!coinSelectionSecret) {
        throw new WalletError('missing-dependency', 'BRC-221 coin-selection secret derivation requires current @bendbsv/core');
      }
      return coinSelectionSecret.slice();
    },

    exportPrivateKey() {
      throw new Error('private key export forbidden by companion signer boundary');
    },

    derivePublicKey({ securityLevel, protocolName, keyId, counterparty = 'self', forSelf = false, privileged = false, protocolRules = undefined }) {
      return mustOk(wallet.brc43Derive({
        securityLevel, protocolName, keyId, counterparty, forSelf, wantPrivate: false, privateKey: activePriv(privileged), protocolRules,
      }), 'device brc43Derive').publicKey;
    },

    encrypt({ securityLevel, protocolName, keyId, counterparty = 'self', iv, plaintext, privileged = false, protocolRules = undefined }) {
      return mustOk(wallet.brc2Encrypt({
        securityLevel, protocolName, keyId, counterparty, iv, plaintext, privateKey: activePriv(privileged), protocolRules,
      }), 'device brc2Encrypt').ciphertext;
    },

    decrypt({ securityLevel, protocolName, keyId, counterparty = 'self', ciphertext, privileged = false, protocolRules = undefined }) {
      return mustOk(wallet.brc2Decrypt({
        securityLevel, protocolName, keyId, counterparty, ciphertext, privateKey: activePriv(privileged), protocolRules,
      }), 'device brc2Decrypt').plaintext;
    },

    createHmac({ securityLevel, protocolName, keyId, counterparty = 'self', data, privileged = false, protocolRules = undefined }) {
      return mustOk(wallet.brc2CreateHmac({
        securityLevel, protocolName, keyId, counterparty, data, privateKey: activePriv(privileged), protocolRules,
      }), 'device brc2CreateHmac').hmac;
    },

    verifyHmac({ securityLevel, protocolName, keyId, counterparty = 'self', data, hmac, privileged = false, protocolRules = undefined }) {
      const res = wallet.brc2VerifyHmac({
        securityLevel, protocolName, keyId, counterparty, data, hmac, privateKey: activePriv(privileged), protocolRules,
      });
      if (res.status === 'ok') return { valid: true };
      throw new WalletError(res.status, 'device brc2VerifyHmac');
    },

    createSignature({
      securityLevel, protocolName, keyId, counterparty = 'anyone',
      data = undefined, hashToDirectlySign = undefined, privileged = false, protocolRules = undefined,
    }) {
      return mustOk(wallet.brc3CreateSignature({
        securityLevel, protocolName, keyId, counterparty, data, hashToDirectlySign, privateKey: activePriv(privileged), protocolRules,
      }), 'device brc3CreateSignature').signature;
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
      throw new WalletError(res.status, 'device brc3VerifySignature');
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
      }), 'device revealSpecificKeyLinkage');
    },

    revealCounterpartyKeyLinkage({
      counterparty, verifier, revelationTime, nonceR, ivLinkage, ivProof, privileged = false,
    }) {
      if (!wallet.linkage?.revealCounterparty) {
        throw new WalletError('missing-dependency', 'BRC-69/94 counterparty key linkage requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.revealCounterparty({
        proverPriv: activePriv(privileged), counterparty, verifier, revelationTime, nonceR, ivLinkage, ivProof,
      }), 'device revealCounterpartyKeyLinkage');
    },

    decryptCounterpartyKeyLinkage(opts) {
      if (!wallet.linkage?.decryptCounterparty) {
        throw new WalletError('missing-dependency', 'BRC-69/94 counterparty key linkage requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.decryptCounterparty({
        ...opts, verifierPriv: activePriv(opts.privileged),
      }), 'device decryptCounterpartyKeyLinkage');
    },

    decryptSpecificKeyLinkage(opts) {
      if (!wallet.linkage?.decryptSpecific) {
        throw new WalletError('missing-dependency', 'BRC-69/72 key linkage requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.decryptSpecific({
        ...opts, verifierPriv: activePriv(opts.privileged),
      }), 'device decryptSpecificKeyLinkage');
    },

    encryptCounterpartyPayload72({
      counterparty, verifier, revelationTime, ivLinkage, privileged = false,
    }) {
      if (!wallet.linkage?.encryptCounterpartyPayload72) {
        throw new WalletError('missing-dependency', 'BRC-72 payload encryption requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.encryptCounterpartyPayload72({
        proverPriv: activePriv(privileged), counterparty, verifier, revelationTime, ivLinkage,
      }), 'device encryptCounterpartyPayload72');
    },

    decryptCounterpartyPayload72(opts) {
      if (!wallet.linkage?.decryptCounterpartyPayload72) {
        throw new WalletError('missing-dependency', 'BRC-72 payload decryption requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.decryptCounterpartyPayload72({
        ...opts, verifierPriv: activePriv(opts.privileged),
      }), 'device decryptCounterpartyPayload72');
    },

    encryptSpecificPayload72({
      counterparty, verifier, securityLevel, protocolName, keyId, ivLinkage, privileged = false,
    }) {
      if (!wallet.linkage?.encryptSpecificPayload72) {
        throw new WalletError('missing-dependency', 'BRC-72 payload encryption requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.encryptSpecificPayload72({
        proverPriv: activePriv(privileged), counterparty, verifier, securityLevel, protocolName, keyId, ivLinkage,
      }), 'device encryptSpecificPayload72');
    },

    decryptSpecificPayload72(opts) {
      if (!wallet.linkage?.decryptSpecificPayload72) {
        throw new WalletError('missing-dependency', 'BRC-72 payload decryption requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.decryptSpecificPayload72({
        ...opts, verifierPriv: activePriv(opts.privileged),
      }), 'device decryptSpecificPayload72');
    },

    schnorrProve({ counterparty, nonceR, privileged = false }) {
      if (!wallet.linkage?.schnorrProve) {
        throw new WalletError('missing-dependency', 'BRC-94 Schnorr prover requires current @bendbsv/core');
      }
      return mustOk(wallet.linkage.schnorrProve({
        proverPriv: activePriv(privileged), counterparty, nonceR,
      }), 'device schnorrProve');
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

    signInput({
      draftTx, inputIndex, sourceSatoshis, sourceLockingScript,
      expectedRecipientScript = null, expectedRecipientSatoshis = null, expectedOutputs = null,
      derivation = null, totalInputSatoshis = null,
    }) {
      const inspected = consumer.inspectRawTx(draftTx);
      if (inspected.status !== 'ok') return { status: 'signer-invalid-tx' };

      const outputs = parseRawOutputs(draftTx);
      const outputSum = outputs.reduce((acc, o) => acc + o.satoshis, 0n);
      const inputTotal = totalInputSatoshis ?? sourceSatoshis;
      const fee = inputTotal - outputSum;
      if (fee < 0n || fee > maxFeeSatoshis) {
        return { status: 'signer-fee-policy-exceeded' };
      }
      if (expectedRecipientScript && expectedRecipientSatoshis != null) {
        const matched = outputs.some(
          (o) => o.satoshis === expectedRecipientSatoshis && bytesEq(o.script, expectedRecipientScript),
        );
        if (!matched) return { status: 'signer-recipient-mismatch' };
      }
      if (expectedOutputs && (expectedOutputs.length !== outputs.length || outputs.some((output, index) =>
        output.satoshis !== expectedOutputs[index].satoshis || !bytesEq(output.script, expectedOutputs[index].lockingScript)))) {
        return { status: 'signer-recipient-mismatch' };
      }
      if (typeof confirmSpend === 'function' && !confirmSpend({ outputs, fee })) {
        return { status: 'signer-user-rejected' };
      }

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
      return mustOk(wallet.brc77Sign({ signerPriv: idPriv, verifierPub, keyId, message }), 'device brc77Sign').envelope;
    },

    verifyMessage({ envelope, message }) {
      return mustOk(wallet.brc77Verify(envelope, message, idPriv), 'device brc77Verify').signerPub;
    },

    encryptMessage({ recipientPub, keyId, iv, plaintext }) {
      return mustOk(wallet.brc78Encrypt({ senderPriv: idPriv, recipientPub, keyId, iv, plaintext }), 'device brc78Encrypt').envelope;
    },

    decryptMessage(envelope) {
      const d = mustOk(wallet.brc78Decrypt(envelope, idPriv), 'device brc78Decrypt');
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

/**
 * Host-side KeyProvider wrapping an isolated companion signer transport.
 */
export function createDelegatedKeyProvider(device) {
  return {
    kind: 'delegated-companion',
    identityPub: device.identityPub.slice(),
    fundingPub: device.fundingPub.slice(),
    privilegedPub: device.privilegedPub ? device.privilegedPub.slice() : null,
    ...(typeof device.getCoinSelectionSecret === 'function' && {
      getCoinSelectionSecret: () => device.getCoinSelectionSecret(),
    }),
    derivePublicKey: (opts) => device.derivePublicKey(opts),
    encrypt: (opts) => device.encrypt(opts),
    decrypt: (opts) => device.decrypt(opts),
    createHmac: (opts) => device.createHmac(opts),
    verifyHmac: (opts) => device.verifyHmac(opts),
    createSignature: (opts) => device.createSignature(opts),
    verifySignature: (opts) => device.verifySignature(opts),
    revealSpecificKeyLinkage: (opts) => device.revealSpecificKeyLinkage(opts),
    ...(typeof device.decryptSpecificKeyLinkage === 'function' && {
      decryptSpecificKeyLinkage: (opts) => device.decryptSpecificKeyLinkage(opts),
    }),
    ...(typeof device.revealCounterpartyKeyLinkage === 'function' && {
      revealCounterpartyKeyLinkage: (opts) => device.revealCounterpartyKeyLinkage(opts),
    }),
    ...(typeof device.decryptCounterpartyKeyLinkage === 'function' && {
      decryptCounterpartyKeyLinkage: (opts) => device.decryptCounterpartyKeyLinkage(opts),
    }),
    ...(typeof device.encryptCounterpartyPayload72 === 'function' && {
      encryptCounterpartyPayload72: (opts) => device.encryptCounterpartyPayload72(opts),
    }),
    ...(typeof device.decryptCounterpartyPayload72 === 'function' && {
      decryptCounterpartyPayload72: (opts) => device.decryptCounterpartyPayload72(opts),
    }),
    ...(typeof device.encryptSpecificPayload72 === 'function' && {
      encryptSpecificPayload72: (opts) => device.encryptSpecificPayload72(opts),
    }),
    ...(typeof device.decryptSpecificPayload72 === 'function' && {
      decryptSpecificPayload72: (opts) => device.decryptSpecificPayload72(opts),
    }),
    ...(typeof device.schnorrProve === 'function' && {
      schnorrProve: (opts) => device.schnorrProve(opts),
    }),
    ...(typeof device.brc103Operation === 'function' && {
      brc103Operation: (op, inputs) => device.brc103Operation(op, inputs),
    }),
    ...(typeof device.brc104Operation === 'function' && {
      brc104Operation: (op, inputs) => device.brc104Operation(op, inputs),
    }),
    signInput: (req) => device.signInput(req),
    ...(typeof device.signProtectedLifecycle === 'function' && {
      signProtectedLifecycle: (request) => device.signProtectedLifecycle(request),
    }),
    signMessage: (opts) => device.signMessage(opts),
    verifyMessage: (opts) => device.verifyMessage(opts),
    encryptMessage: (opts) => device.encryptMessage(opts),
    decryptMessage: (env) => device.decryptMessage(env),
    internalizeAction: (req) => device.internalizeAction(req),
  };
}
