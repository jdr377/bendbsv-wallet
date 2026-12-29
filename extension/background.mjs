import * as wallet from '@bendbsv/core/wallet';
import { WalletReconciler, IndexedDbReconcilerStore } from '../src/runtime/wallet_reconciler.mjs';
import { createPaymentRequests, paymentReferencePrefix } from './payments.mjs';
import { createBrowserExtensionWallet } from '../src/recipes/browser_extension.mjs';
import { create1SatStackPeer } from '../src/adapters/peer_1sat_stack.mjs';
import { IndexedDbHeaderStore } from '../src/adapters/header_store_indexeddb.mjs';
import { createPeerChainProvider } from '../src/adapters/chain_peer.mjs';
import { createPacedHeaderSync } from '../src/runtime/header_download.mjs';
import { deriveRootKeyFromMnemonic, generateMnemonicWallet } from '../src/runtime/root_keys.mjs';
import { callerOrigin, failure, handleBrc100 } from './brc100.mjs';
import { openMnemonic, sealMnemonic } from './vault.mjs';

const { local, session } = chrome.storage;
const ready = Promise.all([
  local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }),
  session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }),
]);
void ready.catch(() => {});

const version = 'bendbsv-' + chrome.runtime.getManifest().version;
const popup = chrome.runtime.getURL('wallet.html');
const versionKey = 'vault-v1';
const originsKey = 'read-origins-v1';
const sessionKey = 'private-session-v1';
const pendingKey = 'connection-requests-v1';
const peer = create1SatStackPeer({ baseUrl: 'https://api.1sat.app/1sat' });
const headerStore = new IndexedDbHeaderStore({ dbName: 'bendbsv-extension-headers' });
const headerSync = createPacedHeaderSync(peer.headerSync);
let cachedWallet;
let managementQueue = Promise.resolve();
const payments = createPaymentRequests({
  peer, getAuthorizedWallet: authorizedWallet,
  onQueued(runtime) {
    if (cachedWallet?.runtime === runtime) void cachedWallet.reconciler.broadcastPending().catch(() => {});
  },
});

async function privateSession() {
  return (await session.get(sessionKey))[sessionKey] ?? null;
}

async function grants() {
  return (await local.get(originsKey))[originsKey] ?? [];
}

async function isAuthorized(origin) {
  const [allowed, key] = await Promise.all([grants(), privateSession()]);
  return allowed.includes(origin) ? key : null;
}

async function recoverUnfinishedPayments(runtime) {
  const snapshot = await runtime.store.load();
  const drafts = wallet.decodeWalletState(snapshot.stateBytes).drafts;
  const decoder = new TextDecoder();
  for (const draft of drafts) {
    const reference = decoder.decode(draft.reference);
    if (draft.state === 'pending' && reference.startsWith(paymentReferencePrefix) && !payments.hasReference(reference)) {
      await runtime.abortPendingAction(reference, popup);
    }
  }
}

function walletWithKey(key) {
  if (cachedWallet?.identity !== key.identity) {
    const { runtime } = createBrowserExtensionWallet({
      walletKey: key.identity,
      identityPriv: Uint8Array.from(key.privateKey),
      chain: createPeerChainProvider({ headerStore, peer }),
    });
    runtime.approval = {
      async authorize({ action, origin, basket, reference }) {
        if (origin === popup && ['listOutputs', 'listActions', 'abortAction', 'createReceiveAddress', 'internalize'].includes(action)) {
          return await privateSession() ? 'authorized' : 'denied';
        }
        if (!await isAuthorized(origin)) return 'denied';
        // The runtime restricts application history to the authenticated origin.
        if (action === 'listActions') return 'authorized';
        if (action === 'listOutputs' && basket !== 'internal-vault' && basket !== 'default' &&
            !basket?.startsWith('admin') && !basket?.startsWith('p ')) return 'authorized';
        // The runtime also requires a persisted import for this exact origin and outpoint.
        if (action === 'relinquishOutput') return 'authorized';
        if (action === 'abortAction' && reference) return 'authorized';
        if (action === 'internalize' && payments.hasReference(reference, origin, 'import')) return 'authorized';
        if (action === 'createPayment' && payments.hasReference(reference, origin)) return 'authorized';
        return 'denied';
      },
    };
    runtime.defaultOrigin = popup;
    cachedWallet = {
      identity: key.identity, runtime,
      reconciler: new WalletReconciler({
        runtime, headerStore, peer: { ...peer, headerSync },
        store: new IndexedDbReconcilerStore({ dbName: 'bendbsv-extension-reconciler', key: key.identity }),
      }),
      recovered: recoverUnfinishedPayments(runtime),
    };
    void cachedWallet.recovered.catch(() => {});
  }
  return cachedWallet;
}

async function authorizedWallet(origin) {
  const key = await isAuthorized(origin);
  if (!key) return null;
  const current = walletWithKey(key);
  await current.recovered;
  return current.runtime;
}

async function syncWallet() {
  await ready;
  const key = await privateSession();
  if (!key) return null;
  const current = walletWithKey(key);
  await current.recovered;
  await current.reconciler.reconcileOnce({ discoverInbound: true, maxHeaderBatches: 1 });
  const balance = await current.runtime.getBalanceBreakdown(null, popup, { keyControlledOnly: true });
  return { confirmed: balance.confirmed.toString(), pending: balance.pending.toString() };
}

async function unlockRoot(root) {
  const key = { identity: root.identityPubHex, privateKey: Array.from(root.identityPriv) };
  await session.set({ [sessionKey]: key });
  await cachedWallet?.reconciler.close();
  cachedWallet = undefined;
  return key;
}

async function pendingConnections() {
  // BRC-219: never silently drop pending permission prompts on wall-clock age.
  return (await session.get(pendingKey))[pendingKey] ?? [];
}

function serializeManagement(operation) {
  const result = managementQueue.then(operation);
  managementQueue = result.catch(() => {});
  return result;
}

function requestConnection(origin) {
  return serializeManagement(async () => {
    const [allowed, pending] = await Promise.all([grants(), pendingConnections()]);
    if (allowed.includes(origin) || pending.some((row) => row.origin === origin)) return;
    const entries = [...pending.slice(-15), { origin, requestedAt: Date.now() }];
    await session.set({ [pendingKey]: entries });
  });
}

async function status() {
  const [vault, key, origins, pending, height] = await Promise.all([
    local.get(versionKey), privateSession(), grants(), pendingConnections(), headerStore.getHeight(),
  ]);
  return {
    initialized: Boolean(vault[versionKey]), unlocked: Boolean(key), origins,
    requests: pending.map(({ origin }) => origin), height: Number(height),
  };
}

async function manage(request) {
  switch (request.method) {
    case 'status':
      return status();
    case 'create':
    case 'restore': {
      if ((await local.get(versionKey))[versionKey]) throw new Error('This extension already holds a wallet.');
      if (request.method === 'restore' && (typeof request.mnemonic !== 'string' || request.mnemonic.length > 512)) {
        throw new Error('Enter a valid recovery phrase.');
      }
      const root = request.method === 'create' ? generateMnemonicWallet() : deriveRootKeyFromMnemonic({ mnemonic: request.mnemonic });
      const mnemonic = root.mnemonic ?? request.mnemonic.trim().replace(/\s+/g, ' ');
      const vault = await sealMnemonic(mnemonic, request.password);
      await local.set({ [versionKey]: vault });
      await unlockRoot(root);
      return request.method === 'create' ? { mnemonic } : {};
    }
    case 'unlock': {
      const { [versionKey]: vault } = await local.get(versionKey);
      const mnemonic = await openMnemonic(vault, request.password);
      await unlockRoot(deriveRootKeyFromMnemonic({ mnemonic }));
      return {};
    }
    case 'lock':
      payments.cancel();
      await session.remove(sessionKey);
      await cachedWallet?.reconciler.close();
      cachedWallet = undefined;
      return {};
    case 'grant': {
      if (!await privateSession()) throw new Error('Unlock the wallet first.');
      const pending = await pendingConnections();
      const { origin } = request;
      if (!pending.some((entry) => entry.origin === origin)) throw new Error('The site no longer has a pending request.');
      await local.set({ [originsKey]: [...new Set([...(await grants()), origin])] });
      await session.set({ [pendingKey]: pending.filter((entry) => entry.origin !== origin) });
      return {};
    }
    case 'revoke':
      payments.cancel(request.origin);
      await local.set({ [originsKey]: (await grants()).filter((origin) => origin !== request.origin) });
      return {};
    case 'showReceiveAddress': {
      const key = await privateSession();
      if (!key) throw new Error('Unlock the wallet first.');
      const current = walletWithKey(key);
      await current.recovered;
      const entries = await current.runtime.listReceiveAddresses();
      const existing = entries.find(({ status }) => status === 'active');
      const { address, keyId } = existing ?? await current.runtime.createReceiveAddress();
      return { address, keyId };
    }
    case 'discardPreparedPayment': {
      const key = await privateSession();
      if (!key) throw new Error('Unlock the wallet first.');
      const current = walletWithKey(key);
      await current.recovered;
      return payments.abort(current.runtime, popup, request.reference);
    }
    case 'reviewPayment':
      if (typeof request.allow !== 'boolean') throw new Error('A review decision is required.');
      await payments.decide(request.reference, request.allow);
      return {};
    default:
      throw new Error('Unsupported wallet management request.');
  }
}

async function dispatch(request, sender) {
  await ready;
  if (request.channel === 'cwi') {
    const origin = callerOrigin(sender, chrome.runtime.id);
    return handleBrc100(request, origin, {
      version, getAuthorizedWallet: authorizedWallet, requestConnection, abortPayment: payments.abort,
    });
  }
  if (request.channel !== 'wallet-ui' || sender.id !== chrome.runtime.id || sender.url !== popup) {
    throw failure(1, 'Wallet management is only available in the extension.');
  }
  if (request.method === 'syncHeaders') {
    await headerStore.syncFrom(headerSync, { maxBatches: 1 });
    return { height: Number(await headerStore.getHeight()) };
  }
  if (request.method === 'pendingPayments') {
    const key = await privateSession();
    if (!key) return { reviews: [], prepared: [] };
    const current = walletWithKey(key);
    await current.recovered;
    return { reviews: payments.list(), prepared: await current.runtime.listPreparedSends() };
  }
  if (request.method === 'syncWallet') return syncWallet();
  return serializeManagement(() => manage(request));
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request?.channel !== 'cwi' && request?.channel !== 'wallet-ui') return false;
  dispatch(request, sender).then(
    (value) => sendResponse({ ok: true, value }),
    (error) => {
      const expected = error.isError === true;
      const trustedUi = request.channel === 'wallet-ui' && sender.id === chrome.runtime.id && sender.url === popup;
      sendResponse({ ok: false, error: {
        code: expected ? error.code : 1,
        kind: expected ? error.kind : undefined,
        message: expected || trustedUi ? error.message : 'The wallet could not complete the request.',
      } });
    },
  );
  return true;
});

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== 'bendbsv-payment-v1') return;
  // BRC-219: keep pending permission prompts alive until granted, denied, or
  // transport disconnect (port.onDisconnect); never impose a wall-clock timeout.
  const controller = new AbortController();
  let started = false;
  port.onDisconnect.addListener(() => {
    controller.abort();
  });
  port.onMessage.addListener((request) => {
    if (started || !['createAction', 'signAction', 'internalizeAction'].includes(request?.method)) return;
    started = true;
    const run = async () => {
      await ready;
      const origin = callerOrigin(port.sender, chrome.runtime.id);
      return handleBrc100(request, origin, {
        version, getAuthorizedWallet: authorizedWallet, requestConnection,
        createPayment: (runtime, site, action) => payments.create(runtime, site, action, controller.signal),
        signPayment: (runtime, site, action) => payments.sign(runtime, site, action, controller.signal),
        importAction: (runtime, site, action) => payments.importAction(runtime, site, action, controller.signal),
      });
    };
    run().then(
      (value) => ({ ok: true, value }),
      (error) => ({ ok: false, error: error.isError
        ? { code: error.code, kind: error.kind, message: error.message }
        : { code: 1, message: 'The wallet could not complete this action.' } }),
    ).then((reply) => {
      if (!controller.signal.aborted) port.postMessage(reply);
    }).catch(() => {});
  });
});

const syncAlarm = 'bendbsv-wallet-sync';
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === syncAlarm) void syncWallet().catch(() => {});
});
void chrome.alarms.get(syncAlarm).then((existing) => {
  if (!existing) return chrome.alarms.create(syncAlarm, { periodInMinutes: 1 });
}).catch(() => {});
