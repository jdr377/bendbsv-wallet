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

function resolveDeviceSigningKey(idPriv, identityPub, fundPriv, fundingPub, derivation, sourceLockingScript) {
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
  fundingPriv = identityPriv,
  maxFeeSatoshis = 2000n,
  confirmSpend = null,
}) {
  const idPriv = identityPriv.slice();
  const fundPriv = fundingPriv.slice();
  const identityPub = mustOk(consumer.publicKeyFromPrivate(idPriv), 'device identityPub').publicKey;
  const fundingPub = mustOk(consumer.publicKeyFromPrivate(fundPriv), 'device fundingPub').publicKey;

  return {
    identityPub,
    fundingPub,

    exportPrivateKey() {
      throw new Error('private key export forbidden by companion signer boundary');
    },

    derivePublicKey({ securityLevel, protocolName, keyId, counterparty = 'self', forSelf = false }) {
      return mustOk(wallet.brc43Derive({
        securityLevel, protocolName, keyId, counterparty, forSelf, wantPrivate: false, privateKey: idPriv,
      }), 'device brc43Derive').publicKey;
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

      const keyRes = resolveDeviceSigningKey(idPriv, identityPub, fundPriv, fundingPub, derivation, sourceLockingScript);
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
    derivePublicKey: (opts) => device.derivePublicKey(opts),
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
