#!/usr/bin/env node
/**
 * Live offline 127.0.0.1:0 loopback HTTP integration test for BRC-154
 * (Pluggable Backup Services for BRC-140 Share Vaults) wired with BRC-140/157
 * local reconstruction and ordinary BRC-100 zero-backup-service usability.
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  WalletRuntime,
  createLocalKeyProvider,
  MemoryCasStore,
  MemoryChainProvider,
  deterministicEntropy,
  createApprovalPolicy,
  splitEntropyBackupShares,
  createBackupVaultClient,
  createBackupVaultHandler,
  validateBackupInfo,
} from '../index.mjs';

const hex = (b) => Buffer.from(b).toString('hex');

async function startVault(opts) {
  const vault = createBackupVaultHandler(opts);
  const server = http.createServer(vault.handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    origin: `http://127.0.0.1:${port}`,
    vault,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function main() {
  // 1. BRC-0154-R002: empty URL list is valid and ordinary BRC-100 wallet works with 0 backup services
  const emptyClient = createBackupVaultClient({ baseUrls: [] });
  assert.deepEqual(emptyClient.configuredOrigins, []);
  const idPriv = new Uint8Array(32); idPriv[31] = 71;
  const fundPriv = new Uint8Array(32); fundPriv[31] = 72;
  const rt = new WalletRuntime({
    keys: createLocalKeyProvider({ identityPriv: idPriv, fundingPriv: fundPriv }),
    store: new MemoryCasStore(),
    chain: new MemoryChainProvider(),
    entropy: deterministicEntropy('73'.repeat(32)),
    approval: createApprovalPolicy({ onPrompt: async () => ({ decision: 'authorized', once: true }) }),
  });
  const pub = await rt.getPublicKey({ identityKey: true });
  assert.equal(pub.publicKey.length, 66);

  // 2. Non-HTTPS remote URL rejected; duplicate origins rejected; circular sole root-key auth rejected
  assert.throws(() => createBackupVaultClient({ baseUrls: ['http://backup.example.com'] }));
  assert.throws(() => createBackupVaultClient({ baseUrls: ['https://a.example', 'https://a.example/v1'] }));
  const circ = validateBackupInfo({
    name: 'Bad Circular Vault',
    authMethods: ['brc140.signature'],
    lifecycle: { status: 'active' },
  });
  assert.deepEqual(circ.usableAuthMethods, []);

  // 3. Spin up 3 independent loopback BRC-154 vaults (with unknown JSON fields in /info)
  let nowMs = Date.parse('2026-12-26T00:00:00.000Z');
  const v1 = await startVault({
    name: 'Vault Alpha', authMethods: ['challenge', 'com.unimplemented.sso'],
    clock: () => nowMs, extraInfoFields: { futureField: 42 },
  });
  const v2 = await startVault({ name: 'Vault Beta', authMethods: ['challenge'], clock: () => nowMs });
  const v3 = await startVault({ name: 'Vault Gamma', authMethods: ['challenge'], clock: () => nowMs });

  try {
    const origins = [v1.origin, v2.origin, v3.origin];
    const client = createBackupVaultClient({ baseUrls: origins, clock: () => nowMs });

    // Split BRC-157 worked example entropy (7f x 16) into 2-of-3 BRC-140 shares
    const workedEnt = new Uint8Array(16).fill(0x7f);
    const workedPhrase = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
    const expectedRootHex = '27e442c8015fc055789d6628f3b30461e8b2598aff74dc87ceef00dd8e670e55';
    const split = splitEntropyBackupShares({
      entropyBytes: workedEnt, threshold: 2, totalShares: 3, entropy: deterministicEntropy('52'.repeat(32)),
    });

    const authAlice = async ({ action }) => ({ accountId: 'alice-local-acct', proof: action.challenge });

    // Wallet MUST NOT deposit raw mnemonic/key or multiple shares to one origin
    await assert.rejects(client.enrollShares({ shares: [workedPhrase], services: [v1.origin], completeAuth: authAlice }));
    await assert.rejects(client.enrollShares({
      shares: [split.shares[0], split.shares[1]], services: [v1.origin, v1.origin], completeAuth: authAlice,
    }));

    // Enroll 1 share per independent vault
    const receipts = await client.enrollShares({ shares: split.shares, completeAuth: authAlice });
    assert.equal(receipts.length, 3);
    assert.equal(v1.vault.getStoredCount(), 1);
    assert.equal(v2.vault.getStoredCount(), 1);
    assert.equal(v3.vault.getStoredCount(), 1);

    // 4. Account binding (BRC-0154-R005): unauthenticated 401, caller-supplied account selector 400
    const unauth = await fetch(`${v1.origin}/share/retrieve`, { method: 'POST', body: '{}' });
    assert.equal(unauth.status, 401);
    const crossAcct = await fetch(`${v1.origin}/share/retrieve`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${receipts[0].token}` },
      body: JSON.stringify({ email: 'bob@example.com' }),
    });
    assert.equal(crossAcct.status, 400);

    // Non-BRC-140 share rejected by server with 400
    const badShareRes = await fetch(`${v1.origin}/share/enroll`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${receipts[0].token}` },
      body: JSON.stringify({ share: 'not-a-valid-share' }),
    });
    assert.equal(badShareRes.status, 400);

    // 5. Lifecycle: Vault 1 -> sunset (403 on enroll, retrieve OK before retireAt); Vault 2 -> retired (retrieve refused)
    v1.vault.setLifecycle({
      status: 'sunset',
      sunsetAt: '2026-12-26T00:00:00.000Z',
      retireAt: '2027-01-26T00:00:00.000Z',
      message: 'Migrating',
      successorUrl: v3.origin,
    });
    v2.vault.setLifecycle({ status: 'retired', sunsetAt: null, retireAt: null, message: 'Closed', successorUrl: null });

    // Server MUST 403 enroll when sunset
    const sunsetEnroll = await fetch(`${v1.origin}/share/enroll`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${receipts[0].token}` },
      body: JSON.stringify({ share: split.shares[0] }),
    });
    assert.equal(sunsetEnroll.status, 403);
    // Client also refuses enroll on sunset vault
    await assert.rejects(client.enrollShares({
      shares: [split.shares[0]], services: [v1.origin], completeAuth: authAlice,
    }));

    // Local recovery succeeds using surviving Vault 1 (sunset) + Vault 3 (active), skipping Vault 2 (retired)!
    const recovered = await client.recoverWallet({ completeAuth: authAlice, entropyLength: 16 });
    assert.equal(recovered.collected.length, 2);
    assert.equal(recovered.skipped.length, 1);
    assert.equal(recovered.mnemonic, workedPhrase);
    assert.equal(hex(recovered.identityPriv), expectedRootHex);

    // Past retireAt clock: expired token -> 401, and freshly authenticated token -> 403 (service retired)!
    nowMs = Date.parse('2027-02-01T00:00:00.000Z');
    const expiredTok = await fetch(`${v1.origin}/share/retrieve`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${receipts[0].token}` },
      body: '{}',
    });
    assert.equal(expiredTok.status, 401);
    const s2 = await (await fetch(`${v1.origin}/auth/start`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ method: 'challenge', params: {} }),
    })).json();
    const c2 = await (await fetch(`${v1.origin}/auth/complete`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ requestId: s2.requestId, response: { accountId: 'alice-local-acct', proof: s2.action.challenge } }),
    })).json();
    const pastRetire = await fetch(`${v1.origin}/share/retrieve`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${c2.token}` },
      body: '{}',
    });
    assert.equal(pastRetire.status, 403);

    // Reset clock & test rotate + idempotent delete + 404 on Vault 3
    nowMs = Date.parse('2026-12-26T00:10:00.000Z');
    const rotated = await client.rotateShare({ origin: v3.origin, share: split.shares[2], completeAuth: authAlice });
    assert.equal(rotated.origin, v3.origin);
    const del1 = await client.deleteShare({ origin: v3.origin, completeAuth: authAlice });
    const del2 = await client.deleteShare({ origin: v3.origin, completeAuth: authAlice });
    assert.equal(del1.ok, true);
    assert.equal(del2.ok, true);
    const afterDel = await fetch(`${v3.origin}/share/retrieve`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${receipts[2].token}` },
      body: '{}',
    });
    assert.equal(afterDel.status, 404);

    // 6. Bend-bypass control: bypassing vault154CheckDepositPlan lets duplicate origins pass config!
    const fakeBend = {
      vault154CheckDepositPlan: () => ({ status: 'ok' }),
      vault154CheckInfo: () => ({ status: 'ok' }),
      vault154CheckEnroll: () => ({ status: 'ok' }),
      vault154CheckRetrieve: () => ({ status: 'ok', allowed: true }),
    };
    const bypassed = createBackupVaultClient({ baseUrls: [v1.origin, v1.origin], bend: fakeBend });
    assert.equal(bypassed.configuredOrigins.length, 2, 'Bend-bypass control proves Bend deposit-plan gate is load-bearing');

    console.log('BRC154_WALLET_OK zero_vaults=ok multi_origin=ok account_binding=ok lifecycle_sunset_retired=ok local_recover=ok rotate_delete=ok bend_bypass_control=ok');
  } finally {
    await Promise.all([v1.close(), v2.close(), v3.close()]);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
