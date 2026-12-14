import path from 'node:path';
import { WalletRuntime } from '../runtime/wallet_runtime.mjs';
import { FileCasStore } from '../adapters/store_file_cas.mjs';
import { createLocalKeyProvider } from '../adapters/custody_local.mjs';
import { createApprovalPolicy } from '../adapters/approval_policy.mjs';
import { webCryptoEntropy } from '../adapters/entropy.mjs';

/**
 * Recipe 1: Linux / Node Desktop Wallet
 * Atomic file CAS store + local software custody + caller-supplied chain adapter.
 */
export function createNodeDesktopWallet({
  dataDir,
  walletFile = 'wallet.cas.json',
  identityPriv,
  fundingPriv,
  initialState = undefined,
  chain,
  allowedOrigins = ['wallet://desktop'],
  defaultOrigin = 'wallet://desktop',
  maxAutoSpendSatoshis = 100000n,
  entropy = webCryptoEntropy(),
  certificatePolicy = null,
}) {
  const store = new FileCasStore(path.join(dataDir, walletFile), initialState);
  const keys = createLocalKeyProvider({ identityPriv, fundingPriv });
  const approval = createApprovalPolicy({ allowedOrigins, maxAutoSpendSatoshis });
  const runtime = new WalletRuntime({
    store, keys, chain, approval, entropy, defaultOrigin, certificatePolicy,
  });
  return { runtime, store, keys, approval };
}
