import { WalletRuntime } from '../runtime/wallet_runtime.mjs';
import { MemoryCasStore } from '../adapters/store_memory_cas.mjs';
import { createDelegatedKeyProvider } from '../adapters/custody_delegated.mjs';
import { createApprovalPolicy } from '../adapters/approval_policy.mjs';
import { webCryptoEntropy } from '../adapters/entropy.mjs';

/**
 * Recipe 3: Host Wallet Paired With an Isolated Companion Hardware Signer
 * Host owns discovery, WST1 state, SPV verification, and broadcast retry;
 * companion device owns root private keys and spend-bound signing approval.
 */
export function createCompanionHostWallet({
  device,
  store = new MemoryCasStore(),
  chain,
  allowedOrigins = ['wallet://companion-host'],
  defaultOrigin = 'wallet://companion-host',
  entropy = webCryptoEntropy(),
}) {
  const keys = createDelegatedKeyProvider(device);
  const approval = createApprovalPolicy({ allowedOrigins });
  const runtime = new WalletRuntime({
    store, keys, chain, approval, entropy, defaultOrigin,
  });
  return { runtime, store, keys, approval };
}
