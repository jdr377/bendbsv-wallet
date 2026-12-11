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

const version = 'BendBSV ' + chrome.runtime.getManifest().version;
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

function walletWithKey(key) {
  if (cachedWallet?.identity !== key.identity) {
    const { runtime } = createBrowserExtensionWallet({
      walletKey: key.identity,
      identityPriv: Uint8Array.from(key.privateKey),
      chain: createPeerChainProvider({ headerStore, peer }),
    });
    runtime.approval = {
      async authorize({ action, origin, basket }) {
        if (action === 'listOutputs' && basket !== 'internal-vault' && await isAuthorized(origin)) return 'authorized';
        return 'denied';
      },
    };
    cachedWallet = { identity: key.identity, runtime };
  }
  return cachedWallet.runtime;
}

async function authorizedWallet(origin) {
  const key = await isAuthorized(origin);
  return key ? walletWithKey(key) : null;
}

async function unlockRoot(root) {
  const key = { identity: root.identityPubHex, privateKey: Array.from(root.identityPriv) };
  await session.set({ [sessionKey]: key });
  cachedWallet = undefined;
  return key;
}

async function pendingConnections() {
  const pending = (await session.get(pendingKey))[pendingKey] ?? [];
  const recent = Date.now() - 300000;
  return pending.filter(({ requestedAt }) => requestedAt > recent);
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
      await session.remove(sessionKey);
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
      await local.set({ [originsKey]: (await grants()).filter((origin) => origin !== request.origin) });
      return {};
    default:
      throw new Error('Unsupported wallet management request.');
  }
}

async function dispatch(request, sender) {
  await ready;
  if (request.channel === 'cwi') {
    const origin = callerOrigin(sender, chrome.runtime.id);
    return handleBrc100(request, origin, { version, getAuthorizedWallet: authorizedWallet, requestConnection });
  }
  if (request.channel !== 'wallet-ui' || sender.id !== chrome.runtime.id || sender.url !== popup) {
    throw failure(1, 'Wallet management is only available in the extension.');
  }
  if (request.method === 'syncHeaders') {
    await headerStore.syncFrom(headerSync, { maxBatches: 1 });
    return { height: Number(await headerStore.getHeight()) };
  }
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
