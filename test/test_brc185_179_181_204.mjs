import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  publicKeyFromPrivate,
  ecdsaSign,
  sha256,
  p2pkhLockScript,
} from '@bendbsv/core/consumer';
import {
  CapabilityDeniedError,
  createCapabilityEnforcer,
  wrapWalletWithCapabilityManifest,
  AgentSpendError,
  createAgentTokenRegistry,
  createAgentSpendController,
  getBrc204CertTypeHash,
  generateBrc204AllowanceId,
  createBrc204AllowanceManager,
  canonicalizeJcs,
  signBrc185DescriptorProof,
  verifyBrc185DescriptorProof,
  createBrc185DiscoveryController,
  createBrc185LoopbackServer,
  createBrc185MobileSession,
} from '../index.mjs';

const hexToBytes = (h) => new Uint8Array(h.match(/.{2}/g).map((x) => parseInt(x, 16)));
const bytesToHex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

// ============================================================================
// 1. BRC-179: Capability Manifest & Fail-Closed Wallet Wrapper
// ============================================================================
{
  const emptyEnforcer = createCapabilityEnforcer({
    manifest: { schema: 'bsv-capability-manifest/v1', capabilities: [] },
    pinnedFingerprint: '4097d2a7d64a22abcdeaa99f1e4f0eaf363ac55a8153c66da9ddfc1aeae8107d',
  });
  assert.equal(emptyEnforcer.fingerprint, '4097d2a7d64a22abcdeaa99f1e4f0eaf363ac55a8153c66da9ddfc1aeae8107d');
  assert.equal(emptyEnforcer.decide('wallet.brc100.getVersion').decision, 'DENY_UNKNOWN');

  assert.throws(() => createCapabilityEnforcer({
    manifest: { schema: 'bsv-capability-manifest/v1', capabilities: [] },
    pinnedFingerprint: '0'.repeat(64),
  }), /verification failed/i);

  const enforcer = createCapabilityEnforcer({
    manifest: {
      schema: 'bsv-capability-manifest/v1',
      capabilities: [
        { id: 'wallet.brc100.getVersion', product: 'wallet', surface: 'brc100', method: 'getVersion', tier: 'READ', allow: null },
        { id: 'wallet.brc100.createAction', product: 'wallet', surface: 'brc100', method: 'createAction', tier: 'SPEND', allow: null },
        { id: 'wallet.brc100.relinquishOutput', product: 'wallet', surface: 'brc100', method: 'relinquishOutput', tier: 'READ', allow: false },
      ],
    },
  });

  let rawCalls = 0;
  const mockWallet = {
    async getVersion() { rawCalls += 1; return { version: '2.0.0' }; },
    async createAction() { rawCalls += 1; return { txid: 'ok-txid' }; },
    async relinquishOutput() { rawCalls += 1; return { relinquished: true }; },
    async getHeight() { rawCalls += 1; return { height: 900000 }; },
  };
  const gated = wrapWalletWithCapabilityManifest(mockWallet, enforcer, { product: 'wallet', surface: 'brc100' });

  const v = await gated.getVersion();
  assert.equal(v.version, '2.0.0');
  assert.equal(rawCalls, 1);

  await assert.rejects(() => gated.createAction({}), (e) => e instanceof CapabilityDeniedError && e.decision === 'DENY_TIER_DEFAULT');
  await assert.rejects(() => gated.relinquishOutput({}), (e) => e instanceof CapabilityDeniedError && e.decision === 'DENY_OPERATOR');
  await assert.rejects(() => gated.getHeight(), (e) => e instanceof CapabilityDeniedError && e.decision === 'DENY_UNKNOWN');
  assert.equal(rawCalls, 1, 'denied calls MUST NEVER reach underlying wallet');

  // Overlay enables createAction; undeclared overlay ID refused
  const fpBefore = enforcer.fingerprint;
  enforcer.applyOverlay([{ id: 'wallet.brc100.createAction', allow: true }]);
  assert.notEqual(enforcer.fingerprint, fpBefore);
  const ca = await gated.createAction({});
  assert.equal(ca.txid, 'ok-txid');
  assert.throws(() => enforcer.applyOverlay([{ id: 'wallet.brc100.undeclared', allow: true }]), /refused/i);
}

// ============================================================================
// 2. BRC-181: Agent Spend Policy Controller (Signed Envelope + Serial Queue)
// ============================================================================
{
  const issuerPriv = new Uint8Array(32); issuerPriv[31] = 0x33;
  const issuerPub = publicKeyFromPrivate(issuerPriv).publicKey;
  const issuerPubHex = bytesToHex(issuerPub);

  const destHash20 = new Uint8Array(20).fill(0x11);
  const destScript = p2pkhLockScript(destHash20).script;
  const destCanon = `p2pkh:${bytesToHex(destHash20)}`;

  function signPolicyEnvelope(payloadObj) {
    const canonical = canonicalizeJcs(payloadObj);
    const dig = sha256(new TextEncoder().encode(canonical)).digest;
    const sig = ecdsaSign(dig, issuerPriv).signature;
    return canonicalizeJcs({
      canonical,
      payload: payloadObj,
      sig: {
        alg: 'ECDSA-SHA256-secp256k1',
        issuer: issuerPubHex,
        signature: bytesToHex(sig),
      },
    });
  }

  const basePayload = {
    account_id: 7,
    can_create_children: true,
    cb_burst_per_s: 10,
    cb_max_new_dests: 10,
    child_budget_ceiling: 1000,
    delegation_depth: 0,
    dest_allowlist: [destCanon],
    dest_caps: [],
    escalate_off_allowlist: false,
    escalate_over_per_tx: false,
    expiry_epoch: 0,
    issued_at: 1752710400,
    issuer: issuerPubHex,
    max_fee: 100,
    nonce: 'a1b2c3d4e5f60718',
    origin_token: 'agt-wallet-01',
    per_tx_cap: 500,
    period_cap: 1000,
    period_window_s: 3600,
    purpose: 'wallet test',
    rate_limit: 20,
    rate_window_s: 60,
    total_budget: 2000,
    type: 'brc-181/agent-policy/1',
  };
  const wireV1 = signPolicyEnvelope(basePayload);

  const tokens = createAgentTokenRegistry({ nowFn: () => 1752710500n });
  const { tokenId, token } = tokens.issue({ accountId: 7 });
  assert.ok(token.startsWith('agt_'));

  // BRC-179 gate wired in front of BRC-181
  const capEnforcer = createCapabilityEnforcer({
    manifest: {
      schema: 'bsv-capability-manifest/v1',
      capabilities: [
        { id: 'wallet.agent.createAction', product: 'wallet', surface: 'agent', method: 'createAction', tier: 'SPEND', allow: true },
      ],
    },
  });

  const controller = createAgentSpendController({
    pinnedIssuer: issuerPub,
    accountId: 7,
    origin: 'agt-wallet-01',
    policyWireJson: wireV1,
    tokenRegistry: tokens,
    manifestEnforcer: capEnforcer,
    nowFn: () => 1752710500n,
    maxDepth: 2n,
  });

  // 2a. §7 action options refusal
  await assert.rejects(() => controller.executeAction({
    token,
    outputs: [{ satoshis: 100n, lockingScript: destScript }],
    options: { noSend: true },
  }), (e) => e instanceof AgentSpendError && e.code === 'ERR_FORBIDDEN_ACTION_OPTION');

  await assert.rejects(() => controller.executeAction({
    token,
    outputs: [{ satoshis: 100n, lockingScript: destScript }],
    options: { sendWith: ['deadbeef'] },
  }), (e) => e instanceof AgentSpendError && e.code === 'ERR_FORBIDDEN_ACTION_OPTION');

  await assert.rejects(() => controller.executeAction({
    token,
    outputs: [{ satoshis: 100n, lockingScript: destScript }],
    options: { acceptDelayedBroadcast: true },
  }), (e) => e instanceof AgentSpendError && e.code === 'ERR_FORBIDDEN_ACTION_OPTION');

  // 2b. Serialized concurrent actions: two 400-sat actions succeed (total 800 <= 1000), 3rd 400-sat rejects (1200 > 1000)
  const [r1, r2, r3] = await Promise.all([
    controller.executeAction({ token, outputs: [{ satoshis: 400n, lockingScript: destScript }], fee: 0n }),
    controller.executeAction({ token, outputs: [{ satoshis: 400n, lockingScript: destScript }], fee: 0n }),
    controller.executeAction({ token, outputs: [{ satoshis: 400n, lockingScript: destScript }], fee: 0n }),
  ]);
  assert.equal(r1.status, 'allow-auto');
  assert.equal(r2.status, 'allow-auto');
  assert.notEqual(r3.status, 'allow-auto');
  assert.equal(controller.ledger.periodSpent, 800n);

  // 2c. Post-build fee overrun rolls back reservation cleanly (800 + 150 + actualFee 100 = 1050 > 1000)
  const rb = await controller.executeAction({
    token,
    outputs: [{ satoshis: 150n, lockingScript: destScript }],
    fee: 0n,
    executeTxFn: async () => ({ actualFee: 100n }),
  });
  assert.equal(rb.committed, false);
  assert.equal(rb.rolledBack, true);
  assert.equal(controller.ledger.periodSpent, 800n);

  // 2d. BRC-179 disabled overlay blocks BEFORE BRC-181 runs
  capEnforcer.applyOverlay([{ id: 'wallet.agent.createAction', allow: false }]);
  await assert.rejects(() => controller.executeAction({
    token,
    outputs: [{ satoshis: 10n, lockingScript: destScript }],
  }), (e) => e instanceof CapabilityDeniedError && e.decision === 'DENY_OPERATOR');
  capEnforcer.applyOverlay([{ id: 'wallet.agent.createAction', allow: true }]);

  // 2e. Child delegation attenuation (§3.5)
  assert.equal(controller.checkChildDelegation({
    parentCanCreate: true, parentCeiling: 1000n, parentDepth: 0n,
    engineMaxDepth: 2n, childCanCreate: false, childDepth: 1n, childTotalBudget: 1000n, childCeiling: 0n,
  }).allowed, true);
  assert.equal(controller.checkChildDelegation({
    parentCanCreate: true, parentCeiling: 1000n, parentDepth: 0n,
    engineMaxDepth: 2n, childCanCreate: false, childDepth: 1n, childTotalBudget: 1001n, childCeiling: 0n,
  }).allowed, false);

  // 2f. §9 revision supersession (install-first -> supersede -> refuse replay)
  const rev1 = { accountId: '7', originToken: 'agt-wallet-01', issuedAt: 1752710400n, nonce: 'a1b2c3d4e5f60718', payloadFingerprint: 'fp-1' };
  const rev2 = { accountId: '7', originToken: 'agt-wallet-01', issuedAt: 1752710500n, nonce: 'b2c3d4e5f6071829', payloadFingerprint: 'fp-2' };
  const wireV2 = signPolicyEnvelope({ ...basePayload, issued_at: 1752710500, nonce: 'b2c3d4e5f6071829', period_cap: 1500 });
  const up1 = await controller.updatePolicy({ wireJson: wireV1, candidateRevision: rev1 });
  assert.equal(up1.outcome, 'install-first');
  const up2 = await controller.updatePolicy({ wireJson: wireV2, candidateRevision: rev2 });
  assert.equal(up2.outcome, 'supersede');
  await assert.rejects(() => controller.updatePolicy({ wireJson: wireV1, candidateRevision: rev1 }), /refused/i);

  // 2g. Instant token revocation
  assert.equal(tokens.revoke(tokenId), true);
  await assert.rejects(() => controller.executeAction({
    token,
    outputs: [{ satoshis: 10n, lockingScript: destScript }],
  }), (e) => e instanceof AgentSpendError && e.code === 'ERR_UNAUTHORIZED');
}

// ============================================================================
// 3. BRC-204: Agent Allowances (Dual-Party Keys, 73B/35B Scripts, OP_1 / OP_0)
// ============================================================================
{
  const mgr = createBrc204AllowanceManager();
  assert.equal(bytesToHex(getBrc204CertTypeHash()), crypto.createHash('sha256').update('agent allowance').digest('hex'));

  const { base64: allowanceId } = generateBrc204AllowanceId(16);
  const ownerPriv = new Uint8Array(32); ownerPriv[31] = 0x41;
  const agentPriv = new Uint8Array(32); agentPriv[31] = 0x42;
  const ownerPub = publicKeyFromPrivate(ownerPriv).publicKey;
  const agentPub = publicKeyFromPrivate(agentPriv).publicKey;

  const ownerView = mgr.deriveAllowance({ myPriv32: ownerPriv, otherPub33: agentPub, allowanceId, callerIsOwner: true });
  const agentView = mgr.deriveAllowance({ myPriv32: agentPriv, otherPub33: ownerPub, allowanceId, callerIsOwner: false });
  assert.equal(bytesToHex(ownerView.ownerAllowanceKey), bytesToHex(agentView.ownerAllowanceKey));
  assert.equal(bytesToHex(ownerView.agentAllowanceKey), bytesToHex(agentView.agentAllowanceKey));
  assert.equal(ownerView.allowanceLockScript.length, 73);
  assert.equal(ownerView.revocationLockScript.length, 35);

  const fundTxid = new Uint8Array(32).fill(0xcd);
  const allowOp = { txid: fundTxid, vout: 0 };
  const revOp = { txid: fundTxid, vout: 1 };
  const payeeLock = p2pkhLockScript(new Uint8Array(20).fill(0x77)).script;

  // Agent spend (OP_1) with change back to allowance lock
  const agentPay = mgr.buildAgentPaymentTx({
    allowanceId,
    agentIdentityPriv32: agentPriv,
    ownerIdentityPub33: ownerPub,
    allowanceOutpoint: allowOp,
    allowanceSatoshis: 10000n,
    allowanceLockScript: agentView.allowanceLockScript,
    paymentOutputs: [{ satoshis: 2500n, lockingScript: payeeLock }],
    changeSatoshis: 7000n,
  });
  assert.equal(agentPay.branch, 'agent');
  assert.equal(agentPay.receipt.paymentSatoshis, 2500n);
  assert.equal(agentPay.receipt.changeSatoshis, 7000n);

  // Owner sweep (OP_0) + 1-sat revocation outpoint spend
  const ownerSweep = mgr.buildOwnerSweepTx({
    allowanceId,
    ownerIdentityPriv32: ownerPriv,
    agentIdentityPub33: agentPub,
    allowanceOutpoint: allowOp,
    allowanceSatoshis: 10000n,
    allowanceLockScript: ownerView.allowanceLockScript,
    revocationOutpoint: revOp,
    revocationLockScript: ownerView.revocationLockScript,
    sweepLockScript: payeeLock,
    sweepSatoshis: 9500n,
  });
  assert.equal(ownerSweep.branch, 'owner-sweep');
  assert.equal(ownerSweep.sweep.revocationSpent, true);

  // Negative cross-checks
  assert.notEqual(mgr.verifyReceiptTx({ rawTx: ownerSweep.rawTx, allowanceOutpoints: [allowOp], expectedAllowanceLock: ownerView.allowanceLockScript }).status, 'ok');
  assert.notEqual(mgr.verifySweepTx({ rawTx: agentPay.rawTx, allowanceOutpoints: [allowOp], revocationOutpoint: revOp }).status, 'ok');
}

// ============================================================================
// 4. BRC-185: Ed25519 Descriptor Vector, Live Loopback Server & Mobile Session
// ============================================================================
{
  // 4a. Pinned 0185-vectors.json descriptorProof bit-for-bit verification!
  const seed32 = hexToBytes('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
  const expectedPubHex = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
  const expectedSig = 'QJK8mC5s_STpsfSIolI3SpWPFOaeICv5Tz49O42IhC6u6Go36Xqp0GwoDvilT4TVt7yd7KE57y7OUxE_FfqpDg';
  const vecDesc = {
    version: 1,
    instanceId: '11111111-1111-4111-8111-111111111111',
    name: 'Example Wallet',
    instanceLabel: '',
    vendor: 'example.wallet',
    continuityKey: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
    endpoints: [{ id: 'wire', type: 'http-wire', address: 'http://localhost:3302' }],
  };
  const signed = signBrc185DescriptorProof({
    seed32,
    origin: 'https://app.example',
    challenge: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8',
    descriptor: vecDesc,
  });
  assert.equal(bytesToHex(signed.publicKey), expectedPubHex);
  assert.equal(signed.signatureBase64url, expectedSig);
  assert.equal(verifyBrc185DescriptorProof({
    publicKey32: signed.publicKey,
    origin: 'https://app.example',
    challenge: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8',
    descriptor: vecDesc,
    signatureBase64url: expectedSig,
  }), true);
  assert.equal(verifyBrc185DescriptorProof({
    publicKey32: signed.publicKey,
    origin: 'https://evil.example',
    challenge: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8',
    descriptor: vecDesc,
    signatureBase64url: expectedSig,
  }), false);

  // 4b. Discovery controller (148 probes + confirmation code + neutral sort)
  const ctrl = createBrc185DiscoveryController();
  assert.equal(ctrl.localhostProbeSchedule(64).count, 148);
  assert.equal(ctrl.confirmationCode(new Uint8Array(32).map((_, i) => i)).display, '9420 8747');

  // 4c. Live loopback discovery + connect + RPC + 412 account-changed rebind + DELETE revoke
  const srv = createBrc185LoopbackServer({
    descriptor: { ...vecDesc, icon: 'https://wallet.example/icon.png' },
    ed25519Seed32: seed32,
    dispatch: async (method) => ({ method, version: '2.0.0' }),
  });
  const { baseUrl } = await srv.start();
  try {
    const ch = 'live-challenge-01';
    const wellKnown = await fetch(`${baseUrl}/.well-known/brc-wallet?challenge=${ch}`, {
      headers: { Origin: 'https://app.example' },
    }).then((r) => r.json());
    assert.equal(verifyBrc185DescriptorProof({
      publicKey32: signed.publicKey,
      origin: 'https://app.example',
      challenge: ch,
      descriptor: wellKnown.descriptor,
      signatureBase64url: wellKnown.proof,
    }), true);

    const conn = await fetch(`${baseUrl}/.well-known/brc-wallet/connect`, {
      method: 'POST',
      headers: { Origin: 'https://app.example' },
    }).then((r) => r.json());
    const rpcOk = await fetch(`${baseUrl}/brc185/v1/rpc/getVersion`, {
      method: 'POST',
      headers: { Origin: 'https://app.example', 'X-BRC185-Token': conn.sessionToken, 'Content-Type': 'application/json' },
      body: '{}',
    }).then((r) => r.json());
    assert.equal(rpcOk.result.version, '2.0.0');

    // Rotate account epoch -> 412 account-changed -> Bend confirms automatic rebind eligible
    srv.rotateAccountEpoch();
    const res412 = await fetch(`${baseUrl}/brc185/v1/rpc/getVersion`, {
      method: 'POST',
      headers: { Origin: 'https://app.example', 'X-BRC185-Token': conn.sessionToken, 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.equal(res412.status, 412);
    const body412 = await res412.json();
    const rebind = ctrl.rebindAndErrorCertainty({
      httpStatus: res412.status,
      mode: 'automatic',
      causeAccountChanged: body412.cause === 'account-changed',
      verifiedContinuity: true,
      sameIdentity: true,
      freshProof: true,
      errorCode: 8,
      inFlight: true,
    });
    assert.equal(rebind.rebindEligible, true);
    assert.equal(rebind.certainty, 'not-sent');

    // Revoke session epoch -> 401
    await fetch(`${baseUrl}/.well-known/brc-wallet/connect/${conn.epoch}`, { method: 'DELETE' });
    const res401 = await fetch(`${baseUrl}/brc185/v1/rpc/getVersion`, {
      method: 'POST',
      headers: { Origin: 'https://app.example', 'X-BRC185-Token': conn.sessionToken, 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.equal(res401.status, 401);
  } finally {
    await srv.close();
  }

  // 4d. Encrypted mobile pairing session (6-state FSM + ChaCha20-Poly1305 + monotonic seq)
  const offer = {
    version: 1,
    topic: hexToBytes('101112131415161718191a1b1c1d1e1f'),
    relay: 'wss://relay.example/ws',
    walletToken: new Uint8Array(32).fill(0x22),
    psk: new Uint8Array(32).fill(0x33),
    challenge: new Uint8Array(32).fill(0x44),
    origin: 'https://app.example',
    originator: 'app.example',
    mode: 'client',
    now: 1000n,
    expires: 1300n,
    decodedLength: 512,
  };
  const sharedSecret = crypto.randomBytes(32);
  const clientSess = createBrc185MobileSession({ offer, sharedSecret32: sharedSecret, direction: 0 });
  const walletSess = createBrc185MobileSession({ offer, sharedSecret32: sharedSecret, direction: 0 });

  for (const s of [clientSess, walletSess]) {
    assert.throws(() => s.step(3), /rejected/i); // RPC in Offered refused
    assert.equal(s.step(0), 1); // Handshake
    assert.equal(s.step(1), 2); // Confirming
    assert.equal(s.step(2), 3); // Connected
  }
  const reqId = hexToBytes('000102030405060708090a0b0c0d0e0f');
  const reqBody = hexToBytes('1c0b6170702e6578616d706c65');
  const enc = clientSess.encryptRecord({ kind: 0x10, requestId: reqId, total: reqBody.length, offset: 0, chunk: reqBody });
  assert.equal(bytesToHex(enc.aad), '4252432d313835207265636f72642076310a101112131415161718191a1b1c1d1e1f000000000000000000');
  assert.equal(bytesToHex(enc.header), '020000000000000000');

  const dec = walletSess.decryptRecord({ sequence: enc.sequence, ciphertext: enc.ciphertext, tag: enc.tag });
  assert.equal(dec.kind, 0x10);
  assert.equal(bytesToHex(dec.chunk), '1c0b6170702e6578616d706c65');
  assert.equal(clientSess.checkAck(0n).valid, true);
  assert.equal(clientSess.checkAck(1n).valid, false);
  // Duplicate seq 0 rejected; Closed is terminal
  assert.throws(() => walletSess.decryptRecord({ sequence: enc.sequence, ciphertext: enc.ciphertext, tag: enc.tag }), /duplicate-drop/i);
  assert.equal(clientSess.step(6), 5); // Closed
  assert.throws(() => clientSess.step(0), /rejected/i);
}

console.log('WALLET_BRC185_179_181_204_PASS (BRC-179 manifest wrapper, BRC-181 signed policy + serial queue + rollback, BRC-204 dual-party scripts + BIP-143 OP_1/OP_0, BRC-185 Ed25519 vector + live loopback + encrypted mobile)');
