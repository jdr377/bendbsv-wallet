// Trusted signer internals. These functions hold no wallet state.
import * as consumer from '@bendbsv/core/consumer';
import * as wallet from '@bendbsv/core/wallet';
import { BRC29_PROTOCOL, BRC29_SECURITY_LEVEL, getAnyonePublicKey, hexToBytes } from '../runtime/derivation_registry.mjs';

export function separateKey(identity, candidate) {
  if (identity?.length !== 32 || candidate?.length !== 32) return false;
  let diff = 0;
  for (let i = 0; i < 32; ++i) diff |= identity[i] ^ candidate[i];
  return diff !== 0;
}

// Local deterministic self invoice, shared with native-c/wallet_spend.c.
export function fundingKey(identity, publicKey, supplied) {
  const result = supplied == null
    ? consumer.brc42DerivePrivate(identity, publicKey, '2-wallet funding-1')
    : { status: 'ok', privateKey: Uint8Array.from(supplied) };
  if (result.status !== 'ok') return result;
  return separateKey(identity, result.privateKey) ? result : { status: 'permission-denied' };
}

function bytesEq(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; ++i) if (a[i] !== b[i]) return false;
  return true;
}

export function resolveSigningKey(idPriv, fundPriv, fundingPub, derivation, sourceLockingScript) {
  if (!derivation) {
    return checkedInput(idPriv, fundPriv, fundingPub, sourceLockingScript, true);
  }
  const { securityLevel, protocolName, keyId, counterparty = 'self' } = derivation;
  if (![0, 1, 2].includes(securityLevel) || typeof protocolName !== 'string' || typeof keyId !== 'string') {
    return { status: 'bad-argument' };
  }
  if (protocolName.trim().toLowerCase() === 'p nosend lifecycle') return { status: 'permission-denied' };
  const peer = typeof counterparty === 'string' && /^[0-9a-f]{66}$/i.test(counterparty)
    ? hexToBytes(counterparty) : counterparty;
  // BRC-44 reserves 3241645161d8. The generic private export rejects it.
  // Only this internal payment signer may spend registered BRC-29 outputs.
  const payment = protocolName === BRC29_PROTOCOL && securityLevel === BRC29_SECURITY_LEVEL;
  const dPriv = payment ? consumer.brc42DerivePrivate(idPriv,
    peer === 'anyone' ? getAnyonePublicKey() : peer, '2-3241645161d8-' + keyId) : wallet.brc43Derive({
    securityLevel, protocolName, keyId, counterparty: peer,
    privateKey: idPriv, forSelf: true, wantPrivate: true,
  });
  if (dPriv.status !== 'ok') return { status: dPriv.status };
  const dPub = consumer.publicKeyFromPrivate(dPriv.privateKey);
  if (dPub.status !== 'ok') return { status: dPub.status };

  return checkedInput(idPriv, dPriv.privateKey, dPub.publicKey, sourceLockingScript);
}

function checkedInput(identity, priv, pub, source, funding = false) {
  if (!separateKey(identity, priv)) return { status: 'permission-denied' };
  const pkh = consumer.hash160(pub);
  if (pkh.status !== 'ok') return { status: pkh.status };
  const expected = consumer.p2pkhLockScript(pkh.digest);
  if (expected.status !== 'ok') return { status: expected.status };
  // Funding inputs may carry 1Color metadata before the P2PKH lock.
  // Sign the entire source script, retaining the prefix in the sighash.
  if (!(source instanceof Uint8Array) || !bytesEq(expected.script, funding ? source.subarray(-expected.script.length) : source)) return { status: 'signer-key-mismatch' };
  return { status: 'ok', priv, pub };
}
