import { WalletRuntime } from '../runtime/wallet_runtime.mjs';
import { IndexedDbCasStore } from '../adapters/store_indexeddb_cas.mjs';
import { createLocalKeyProvider } from '../adapters/custody_local.mjs';
import { createApprovalPolicy } from '../adapters/approval_policy.mjs';
import { webCryptoEntropy } from '../adapters/entropy.mjs';

/**
 * Recipe 2: Browser Extension Wallet
 * IndexedDB atomic-transaction CAS store + originator-scoped permission policy
 * + local or delegated KeyProvider over zero-dep @bendbsv/core ESM.
 */
export function createBrowserExtensionWallet({
  dbName = 'bendbsv-ext-wallet',
  walletKey = 'primary',
  indexedDB = globalThis.indexedDB,
  identityPriv = null,
  fundingPriv = null,
  keys = null,
  initialState = undefined,
  chain,
  allowedOrigins = [],
  defaultOrigin = 'chrome-extension://untrusted',
  deniedBaskets = ['internal-vault'],
  maxAutoSpendSatoshis = 10000n,
  onPrompt = null,
  entropy = webCryptoEntropy(),
  certificatePolicy = null,
}) {
  const store = new IndexedDbCasStore({ dbName, key: walletKey, indexedDB, initialState });
  const keyProvider = keys ?? createLocalKeyProvider({
    identityPriv, fundingPriv,
  });
  const approval = createApprovalPolicy({
    allowedOrigins, deniedBaskets, maxAutoSpendSatoshis, onPrompt,
  });
  const runtime = new WalletRuntime({
    store, keys: keyProvider, chain, approval, entropy, defaultOrigin, certificatePolicy,
  });
  return { runtime, store, keys: keyProvider, approval };
}
