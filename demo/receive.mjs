import {
  IndexedDbCasStore, WalletReconciler, WalletRuntime, createLocalKeyProvider,
  createPacedHeaderSync, createPeerChainProvider, deriveRootKeyFromMnemonic, generateMnemonicWallet,
} from '/browser.mjs';

const $ = (id) => document.getElementById('receive-' + id);
const toHex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');

export function mountReceiveWorkbench({ getNetwork, lockNetwork }) {
  let wallet = null;
  let busy = false;
  let healthTimer = null;
  let renderedAt = null;

  function updateControls() {
    const running = wallet?.reconciler?.getHealth().state === 'running';
    lockNetwork(busy || running);
    for (const id of ['create', 'open', 'mnemonic']) $(id).disabled = busy || running;
    for (const id of ['start', 'address', 'prune', 'deep-scan', 'recover', 'backup-file', 'lock']) {
      $(id).disabled = busy || running || !wallet;
    }
    $('backup').disabled = busy || !wallet;
    $('stop').disabled = busy || !running;
  }

  function updateHealth() {
    const health = wallet?.reconciler?.getHealth();
    const text = !wallet ? 'Wallet closed'
      : health?.state !== 'running' ? 'Sync stopped'
      : health.lastError ? 'Retrying: ' + health.lastError
      : health.inFlight ? 'Syncing'
      : 'Polling';
    $('health').textContent = text;
    return health;
  }

  async function refresh() {
    const current = wallet;
    updateHealth();
    if (!current?.runtime) {
      for (const id of ['address-value', 'balance', 'count', 'height']) $(id).textContent = '—';
      return;
    }
    const [addresses, balance, height] = await Promise.all([
      current.runtime.listReceiveAddresses(), current.runtime.getBalanceBreakdown(), current.headerStore.getHeight(),
    ]);
    if (current !== wallet) return;
    const active = addresses.filter(({ status }) => status === 'active');
    $('address-value').textContent = active.at(-1)?.address ?? '—';
    $('balance').textContent = balance.confirmed + ' confirmed / ' + balance.pending + ' pending sats';
    $('count').textContent = active.length + ' active / ' + (addresses.length - active.length) + ' retired';
    $('height').textContent = height.toString();
  }

  async function stop() {
    if (healthTimer !== null) clearInterval(healthTimer);
    healthTimer = null;
    await wallet?.reconciler?.stop();
    updateHealth();
    updateControls();
  }

  async function ensureNetwork() {
    const { peer, mode, headerStore, archiveBusy } = getNetwork();
    if (archiveBusy) throw new Error('Pause bulk header sync before operating the receive wallet.');
    if (wallet.headerStore === headerStore && wallet.mode === mode) return wallet;
    await wallet.reconciler?.close();
    if (mode !== 'mock' && !peer.chainIndexer) throw new Error('Select 1Sat Stack for receive discovery.');
    const receivePeer = mode === 'mock' ? {
      headerSync: {
        async getTip() {
          const tip = await headerStore.getTip();
          return { height: tip.height, headerIdHex: toHex(tip.headerId) };
        },
        async getHeaders() { return []; },
      },
      chainIndexer: { async getUtxosByScriptHash() { return []; } },
      proofSource: { async getMerklePath() { return null; }, async getRawTx() { return null; } },
    } : {
      headerSync: {
        ...createPacedHeaderSync(peer.headerSync),
        ...(peer.headerSync.subscribeTips ? { subscribeTips: (notify) => peer.headerSync.subscribeTips(notify) } : {}),
      },
      chainIndexer: peer.chainIndexer,
      proofSource: peer.proofSource,
    };
    const chain = createPeerChainProvider({ headerStore, peer: receivePeer });
    // Local single-user workbench: button actions in this page are the
    // user's own attended decisions, so the host supplies that explicit
    // local approval instead of relying on any runtime default.
    const runtime = new WalletRuntime({ keys: wallet.keys, store: wallet.store, chain, headerStore, approval: { authorize: async () => 'authorized' } });
    const reconciler = new WalletReconciler({ runtime, headerStore, peer: receivePeer });
    Object.assign(wallet, { runtime, reconciler, peer: receivePeer, headerStore, mode });
    return wallet;
  }

  function action(operation) {
    return async () => {
      if (busy) return;
      busy = true;
      updateControls();
      try {
        $('result').textContent = '';
        await operation();
        await refresh();
      } catch (error) {
        $('result').textContent = error.message;
      } finally {
        busy = false;
        updateControls();
      }
    };
  }

  function hidePhrase() {
    $('new-phrase').textContent = '';
    $('phrase-box').hidden = true;
  }

  async function open(root) {
    await stop();
    await wallet?.reconciler?.close();
    wallet = {
      keys: createLocalKeyProvider({ identityPriv: root.identityPriv }),
      store: new IndexedDbCasStore({ dbName: 'bendbsv-workbench-receive', key: root.identityPubHex }),
    };
    $('mnemonic').value = '';
    hidePhrase();
    await ensureNetwork();
  }

  $('create').onclick = action(async () => {
    const root = generateMnemonicWallet();
    // Show the phrase even if the network is unavailable during opening.
    try {
      await open(root);
    } finally {
      $('new-phrase').textContent = root.mnemonic;
      $('phrase-box').hidden = false;
    }
  });
  $('open').onclick = action(() => open(deriveRootKeyFromMnemonic({ mnemonic: $('mnemonic').value })));
  $('hide-phrase').onclick = hidePhrase;
  $('lock').onclick = action(async () => {
    await stop();
    await wallet.reconciler?.close();
    wallet = null;
    hidePhrase();
  });
  $('start').onclick = action(async () => {
    const { reconciler } = await ensureNetwork();
    reconciler.start();
    renderedAt = null;
    healthTimer = setInterval(() => {
      if (busy) return;
      const health = updateHealth();
      if (!health?.inFlight && health?.lastSuccessAt !== renderedAt) {
        renderedAt = health?.lastSuccessAt;
        void refresh().catch((error) => { $('result').textContent = error.message; });
      }
    }, 500);
  });
  $('stop').onclick = action(stop);
  $('address').onclick = action(async () => {
    const { runtime } = await ensureNetwork();
    await runtime.createReceiveAddress();
  });
  $('prune').onclick = action(async () => {
    const { reconciler } = await ensureNetwork();
    const report = await reconciler.prune();
    $('result').textContent = 'Retired ' + report.pruned.length + ' addresses. Scan errors: ' + report.errors.length;
  });
  $('deep-scan').onclick = action(async () => {
    const { reconciler } = await ensureNetwork();
    const report = await reconciler.deepScan({
      onProgress: ({ index }) => { $('result').textContent = 'Checking retired address #' + index; },
    });
    $('result').textContent = 'Reactivated ' + report.reactivated.length + ' addresses. Scan errors: ' + report.errors.length;
  });
  $('backup').onclick = action(async () => {
    const { runtime } = await ensureNetwork();
    const backup = await runtime.exportBackup();
    const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'bendbsv-receive-backup.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  });
  $('recover').onclick = action(async () => {
    const { runtime, peer, headerStore } = await ensureNetwork();
    const file = $('backup-file').files[0];
    const backup = file ? JSON.parse(await file.text()) : null;
    if (backup?.protectedState !== undefined) throw new Error('Use a receive-wallet metadata backup.');
    const report = await runtime.recoverFromChain({
      backup, headerStore, chainIndexer: peer.chainIndexer, proofSource: peer.proofSource,
      onProgress: ({ index, role }) => { $('result').textContent = 'Checking ' + role + ' index #' + index; },
    });
    $('backup-file').value = '';
    $('result').textContent = 'Recovered ' + report.recoveredOutputs.length + ' outputs.';
  });

  updateControls();
  return { stop };
}
