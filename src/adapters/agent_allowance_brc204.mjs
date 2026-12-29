import crypto from 'node:crypto';
import {
  brc204CertTypeHash,
  brc204ValidateAllowanceId,
  brc204DeriveKeysPair,
  brc204BuildScripts,
  brc204AgentUnlockScript,
  brc204OwnerSweepUnlockScript,
  brc204ClassifyUnlockBranch,
  brc204VerifyReceiptTx,
  brc204VerifySweepTx,
  brc204DecideAllowance,
  brc42DerivePrivate,
  sighashDigest,
  ecdsaSign,
} from '@bendbsv/core/consumer';

const SIGHASH_ALL_FORKID = 0x41;

function concat(...arrs) {
  const total = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
}

function u32le(v) {
  return new Uint8Array([v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255]);
}

function u64le(v) {
  const b = new Uint8Array(8);
  let x = BigInt(v);
  for (let i = 0; i < 8; i++) { b[i] = Number(x & 0xffn); x >>= 8n; }
  return b;
}

function varint(n) {
  if (n < 0xfd) return new Uint8Array([n]);
  if (n <= 0xffff) return new Uint8Array([0xfd, n & 255, (n >>> 8) & 255]);
  return new Uint8Array([0xfe, n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]);
}

function buildRawTx(inputs, outputs) {
  const parts = [u32le(1), varint(inputs.length)];
  for (const inp of inputs) {
    parts.push(inp.txid, u32le(inp.vout), varint(inp.scriptSig.length), inp.scriptSig, u32le(0xffffffff));
  }
  parts.push(varint(outputs.length));
  for (const out of outputs) {
    parts.push(u64le(out.satoshis), varint(out.lockingScript.length), out.lockingScript);
  }
  parts.push(u32le(0));
  return concat(...parts);
}

export function getBrc204CertTypeHash() {
  const r = brc204CertTypeHash();
  if (r.status !== 'ok') throw new Error(`brc204CertTypeHash failed: ${r.status}`);
  return r.hash;
}

export function generateBrc204AllowanceId(numBytes = 16) {
  if (!Number.isInteger(numBytes) || numBytes < 16 || numBytes > 256) {
    throw new Error('BRC-204 allowanceId MUST be between 16 and 256 random bytes');
  }
  const b64 = crypto.randomBytes(numBytes).toString('base64');
  const chk = brc204ValidateAllowanceId(b64);
  if (chk.status !== 'ok') throw new Error(`Generated allowanceId failed Bend validation: ${chk.status}`);
  return { base64: b64, raw: chk.raw };
}

/**
 * Bend-backed BRC-204 Agent Allowance manager for both owner and agent roles.
 */
export function createBrc204AllowanceManager() {
  function deriveAllowance({ myPriv32, otherPub33, allowanceId, callerIsOwner = true }) {
    const idCheck = brc204ValidateAllowanceId(allowanceId);
    if (idCheck.status !== 'ok') {
      throw new Error(`Invalid BRC-204 allowanceId: ${idCheck.status}`);
    }
    const keys = brc204DeriveKeysPair({ myPriv32, otherPub33, allowanceId, callerIsOwner });
    if (keys.status !== 'ok') {
      throw new Error(`BRC-204 key derivation failed: ${keys.status}`);
    }
    const scripts = brc204BuildScripts({
      agentPub33: keys.agentAllowanceKey,
      ownerPub33: keys.ownerAllowanceKey,
    });
    if (scripts.status !== 'ok') {
      throw new Error(`BRC-204 script construction failed: ${scripts.status}`);
    }
    return {
      allowanceId,
      allowanceIdRaw: idCheck.raw,
      ownerAllowanceKey: keys.ownerAllowanceKey,
      agentAllowanceKey: keys.agentAllowanceKey,
      allowanceLockScript: scripts.allowanceLockScript,
      revocationLockScript: scripts.revocationLockScript,
    };
  }

  function buildAgentPaymentTx({
    allowanceId,
    agentIdentityPriv32,
    ownerIdentityPub33,
    allowanceOutpoint,
    allowanceSatoshis,
    allowanceLockScript,
    paymentOutputs,
    changeSatoshis = 0n,
  }) {
    const invoice = `2-agent allowance-${allowanceId}`;
    const derived = brc42DerivePrivate(agentIdentityPriv32, ownerIdentityPub33, invoice);
    if (derived.status !== 'ok') throw new Error(`Agent child key derivation failed: ${derived.status}`);

    const outputs = paymentOutputs.map((o) => ({
      satoshis: BigInt(o.satoshis),
      lockingScript: o.lockingScript,
    }));
    if (BigInt(changeSatoshis) > 0n) {
      outputs.push({ satoshis: BigInt(changeSatoshis), lockingScript: allowanceLockScript });
    }

    const draft = buildRawTx(
      [{ txid: allowanceOutpoint.txid, vout: allowanceOutpoint.vout, scriptSig: new Uint8Array(0) }],
      outputs,
    );
    const sh = sighashDigest(draft, {
      inputIndex: 0,
      sourceSatoshis: BigInt(allowanceSatoshis),
      subscript: allowanceLockScript,
      sighashScope: SIGHASH_ALL_FORKID,
    });
    if (sh.status !== 'ok') throw new Error(`sighashDigest failed: ${sh.status}`);

    const sig = ecdsaSign(sh.digest, derived.privateKey);
    if (sig.status !== 'ok') throw new Error(`ecdsaSign failed: ${sig.status}`);

    const sigWithForkid = concat(sig.signature, new Uint8Array([SIGHASH_ALL_FORKID]));
    const unlock = brc204AgentUnlockScript(sigWithForkid);
    if (unlock.status !== 'ok') throw new Error(`brc204AgentUnlockScript failed: ${unlock.status}`);

    const rawTx = buildRawTx(
      [{ txid: allowanceOutpoint.txid, vout: allowanceOutpoint.vout, scriptSig: unlock.unlockScript }],
      outputs,
    );
    const receipt = brc204VerifyReceiptTx({
      rawTx,
      allowanceOutpoints: [allowanceOutpoint],
      expectedAllowanceLock: allowanceLockScript,
    });
    if (receipt.status !== 'ok') throw new Error(`brc204VerifyReceiptTx failed: ${receipt.status}`);
    const branch = brc204ClassifyUnlockBranch(unlock.unlockScript);
    return { rawTx, unlockScript: unlock.unlockScript, receipt, branch: branch.branch };
  }

  function buildOwnerSweepTx({
    allowanceId,
    ownerIdentityPriv32,
    agentIdentityPub33,
    allowanceOutpoint,
    allowanceSatoshis,
    allowanceLockScript,
    revocationOutpoint,
    revocationLockScript,
    sweepLockScript,
    sweepSatoshis,
  }) {
    const invoice = `2-agent allowance-${allowanceId}`;
    const derived = brc42DerivePrivate(ownerIdentityPriv32, agentIdentityPub33, invoice);
    if (derived.status !== 'ok') throw new Error(`Owner child key derivation failed: ${derived.status}`);

    const outputs = [{ satoshis: BigInt(sweepSatoshis), lockingScript: sweepLockScript }];
    const draft = buildRawTx(
      [
        { txid: allowanceOutpoint.txid, vout: allowanceOutpoint.vout, scriptSig: new Uint8Array(0) },
        { txid: revocationOutpoint.txid, vout: revocationOutpoint.vout, scriptSig: new Uint8Array(0) },
      ],
      outputs,
    );

    const sh0 = sighashDigest(draft, {
      inputIndex: 0,
      sourceSatoshis: BigInt(allowanceSatoshis),
      subscript: allowanceLockScript,
      sighashScope: SIGHASH_ALL_FORKID,
    });
    const sig0 = ecdsaSign(sh0.digest, derived.privateKey);
    const unlock0 = brc204OwnerSweepUnlockScript(concat(sig0.signature, new Uint8Array([SIGHASH_ALL_FORKID])));
    if (unlock0.status !== 'ok') throw new Error(`brc204OwnerSweepUnlockScript failed: ${unlock0.status}`);

    const sh1 = sighashDigest(draft, {
      inputIndex: 1,
      sourceSatoshis: 1n,
      subscript: revocationLockScript,
      sighashScope: SIGHASH_ALL_FORKID,
    });
    const sig1 = ecdsaSign(sh1.digest, derived.privateKey);
    const sig1Forkid = concat(sig1.signature, new Uint8Array([SIGHASH_ALL_FORKID]));
    const unlock1 = concat(new Uint8Array([sig1Forkid.length]), sig1Forkid);

    const rawTx = buildRawTx(
      [
        { txid: allowanceOutpoint.txid, vout: allowanceOutpoint.vout, scriptSig: unlock0.unlockScript },
        { txid: revocationOutpoint.txid, vout: revocationOutpoint.vout, scriptSig: unlock1 },
      ],
      outputs,
    );
    const sweep = brc204VerifySweepTx({
      rawTx,
      allowanceOutpoints: [allowanceOutpoint],
      revocationOutpoint,
    });
    if (sweep.status !== 'ok') throw new Error(`brc204VerifySweepTx failed: ${sweep.status}`);
    const branch = brc204ClassifyUnlockBranch(unlock0.unlockScript);
    return { rawTx, unlockScript: unlock0.unlockScript, sweep, branch: branch.branch };
  }

  return Object.freeze({
    certTypeHash: getBrc204CertTypeHash,
    generateAllowanceId: generateBrc204AllowanceId,
    validateAllowanceId: brc204ValidateAllowanceId,
    deriveAllowance,
    buildAgentPaymentTx,
    buildOwnerSweepTx,
    verifyReceiptTx: brc204VerifyReceiptTx,
    verifySweepTx: brc204VerifySweepTx,
    classifyUnlockBranch: brc204ClassifyUnlockBranch,
    decideAllowance: brc204DecideAllowance,
  });
}
