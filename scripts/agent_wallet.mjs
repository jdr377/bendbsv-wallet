#!/usr/bin/env node
/**
 * Thin CLI Shell over @bendbsv/wallet-kit (M1 — bsv-wlt-m1-recoverable-flow).
 *
 * Calls the exact same WalletRuntime + WalletReconciler + PeerChainProvider APIs
 * used by the Browser Workbench and offline tests — zero ad-hoc crypto or tx splicing.
 *
 * Usage:
 *   node scripts/agent_wallet.mjs init [--scheme brc75-v1|brc157-v1] [--dir .agent-wallet]
 *   node scripts/agent_wallet.mjs address [--label "..."]
 *   node scripts/agent_wallet.mjs sync [--peer http://127.0.0.1:18080/1sat] [--header-archive <directory>]
 *   node scripts/agent_wallet.mjs balance
 *   node scripts/agent_wallet.mjs send <p2pkh-address> <satoshis> [--peer http://127.0.0.1:18080/1sat]
 *   node scripts/agent_wallet.mjs sweep <p2pkh-address> [--basket <name>]
 *   node scripts/agent_wallet.mjs split <txid> <vout> <count>
 *   node scripts/agent_wallet.mjs consolidate [--basket <name>]
 *   node scripts/agent_wallet.mjs backup [--out backup.json]
 *   node scripts/agent_wallet.mjs recover --dir <new-directory> --seed-file <seed.local.json> [--backup backup.json] [--peer ...]
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  KEY_SCHEMES,
  generateMnemonicWallet,
  deriveRootKeyFromMnemonic,
  WalletRuntime,
  WalletReconciler,
  FileCasStore,
  FileHeaderStore,
  FileHeaderArchive,
  createPacedHeaderSync,
  FileReconcilerStore,
  createLocalKeyProvider,
  createApprovalPolicy,
  create1SatStackPeer,
  createPeerChainProvider,
  reverseHex,
} from '../index.mjs';

function parseArgs(argv) {
  const args = argv.slice(2);
  const cmd = args[0] ?? 'help';
  const positional = [];
  const flags = {};
  for (let i = 1; i < args.length; ++i) {
    const a = args[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      const next = args[i + 1];
      if (next && !next.startsWith('--')) {
        flags[k] = next;
        i += 1;
      } else {
        flags[k] = true;
      }
    } else {
      positional.push(a);
    }
  }
  return { cmd, positional, flags };
}

function walletPaths(dataDir, headerArchive) {
  const dir = path.resolve(dataDir);
  return {
    dir,
    seedFile: path.join(dir, 'seed.local.json'),
    casFile: path.join(dir, 'wallet.cas.json'),
    headersFile: path.join(dir, 'headers.json'),
    headersArchive: path.resolve(headerArchive ?? path.join(dir, 'headers')),
    useSharedArchive: headerArchive != null,
    reconcilerFile: path.join(dir, 'reconciler.json'),
    backupFile: path.join(dir, 'backup.json'),
  };
}

function loadSeed(paths) {
  if (!fs.existsSync(paths.seedFile)) {
    throw new Error(`Wallet not initialized at ${paths.dir}. Run 'init' or 'recover' first.`);
  }
  return JSON.parse(fs.readFileSync(paths.seedFile, 'utf-8'));
}

function writeBackup(filePath, backup) {
  const tmp = `${filePath}.tmp.${process.pid}`;
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    try {
      fs.writeFileSync(fd, JSON.stringify(backup, null, 2) + '\n');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, filePath);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

async function openWalletContext(paths, { peerUrl }) {
  const seed = loadSeed(paths);
  const derived = deriveRootKeyFromMnemonic({
    mnemonic: seed.mnemonic,
    keyScheme: seed.keyScheme,
    passphrase: seed.passphrase ?? '',
    profileIndex: seed.profileIndex ?? 0,
  });

  const networkPeer = create1SatStackPeer({ baseUrl: peerUrl });
  const legacy = !paths.useSharedArchive && fs.existsSync(paths.headersFile);
  const headerStore = legacy ? new FileHeaderStore(paths.headersFile) : new FileHeaderArchive(paths.headersArchive);
  const peer = legacy ? networkPeer : {
    ...networkPeer, headerSync: createPacedHeaderSync(networkPeer.headerSync),
  };

  const store = new FileCasStore(paths.casFile);
  const keys = createLocalKeyProvider({ identityPriv: derived.identityPriv });
  const reconcilerStore = new FileReconcilerStore(paths.reconcilerFile);
  const approval = createApprovalPolicy({
    allowedOrigins: ['wallet://agent-cli'],
    maxAutoSpendSatoshis: 1000000n,
  });

  // Wire PeerChainProvider with late-bound reconciler reference
  let reconcilerRef = null;
  const chain = createPeerChainProvider({
    headerStore,
    peer,
    reconciler: {
      getProofPackage: (txidHex) => reconcilerRef?.getProofPackage(txidHex) ?? null,
    },
  });

  const runtime = new WalletRuntime({
    store,
    keys,
    chain,
    headerStore,
    approval,
    defaultOrigin: 'wallet://agent-cli',
    network: seed.network ?? 'mainnet',
    keyScheme: seed.keyScheme,
    profileIndex: seed.profileIndex ?? 0,
  });

  const reconciler = new WalletReconciler({
    runtime,
    headerStore,
    peer,
    store: reconcilerStore,
  });
  reconcilerRef = reconciler;

  reconciler.onUpdate((ev) => {
    const dispTxid = ev.txidHex && ev.txidHex.length === 64 ? reverseHex(ev.txidHex) : ev.txidHex;
    console.log(
      `[event:${ev.type}] txid=${dispTxid} status=${ev.status}` +
      (ev.broadcastStatus ? ` broadcast=${ev.broadcastStatus}` : '') +
      (ev.blockHeight != null ? ` height=${ev.blockHeight}` : '') +
      (ev.detail ? ` detail="${ev.detail}"` : ''),
    );
  });

  return { seed, derived, peer, headerStore, runtime, reconciler };
}

const { cmd, positional, flags } = parseArgs(process.argv);
const dataDir = typeof flags.dir === 'string' ? flags.dir : path.join(process.cwd(), '.agent-wallet');
const peerUrl = typeof flags.peer === 'string' ? flags.peer : 'http://127.0.0.1:18080/1sat';
const paths = walletPaths(dataDir, typeof flags['header-archive'] === 'string' ? flags['header-archive'] : undefined);

if (cmd === 'init') {
  if (fs.existsSync(paths.seedFile) && !flags.force) {
    throw new Error(`Wallet already exists at ${paths.dir}. Pass --force to re-initialize.`);
  }
  fs.mkdirSync(paths.dir, { recursive: true });
  const keyScheme = typeof flags.scheme === 'string' ? flags.scheme : KEY_SCHEMES.BRC75_V1;
  const generated = generateMnemonicWallet({ keyScheme });
  fs.writeFileSync(
    paths.seedFile,
    JSON.stringify({
      keyScheme: generated.keyScheme,
      profileIndex: generated.profileIndex,
      network: 'mainnet',
      identityPubHex: generated.identityPubHex,
      mnemonic: generated.mnemonic,
      createdAt: new Date().toISOString(),
    }, null, 2) + '\n',
    { mode: 0o600 },
  );
  // Initialize empty CAS store and issue receive address #0
  const ctx = await openWalletContext(paths, { peerUrl });
  const addr0 = await ctx.runtime.createReceiveAddress({ label: 'initial-receive' });
  const backup = await ctx.runtime.exportBackup();
  writeBackup(paths.backupFile, backup);
  ctx.reconciler.close();
  console.log(JSON.stringify({
    status: 'initialized',
    dir: paths.dir,
    keyScheme: generated.keyScheme,
    identityPubHex: generated.identityPubHex,
    firstReceiveAddress: addr0.address,
    backupFile: paths.backupFile,
  }, null, 2));
} else if (cmd === 'address') {
  const ctx = await openWalletContext(paths, { peerUrl });
  const addr = await ctx.runtime.createReceiveAddress({
    label: typeof flags.label === 'string' ? flags.label : null,
  });
  const backup = await ctx.runtime.exportBackup();
  writeBackup(paths.backupFile, backup);
  ctx.reconciler.close();
  console.log(JSON.stringify({
    index: addr.index,
    address: addr.address,
    keyId: addr.keyId,
  }, null, 2));
} else if (cmd === 'sync') {
  const ctx = await openWalletContext(paths, { peerUrl });
  // A previous process may have queued a spend and stopped before exporting its change index.
  writeBackup(paths.backupFile, await ctx.runtime.exportBackup());
  const recRep = await ctx.reconciler.reconcileOnce();
  const inbRep = await ctx.reconciler.syncInboundOnce();
  const bal = await ctx.runtime.getBalanceBreakdown();
  const height = await ctx.runtime.getHeight();
  const backup = await ctx.runtime.exportBackup();
  writeBackup(paths.backupFile, backup);
  ctx.reconciler.close();
  console.log(JSON.stringify({
    height: height.toString(),
    headersSynced: recRep.headersSynced.toString(),
    promoted: recRep.promoted.map(reverseHex),
    discoveredInbound: inbRep.discovered.map((d) => ({
      txid: reverseHex(d.txidHex),
      vout: d.vout,
      satoshis: d.satoshis.toString(),
      address: d.address,
      index: d.index,
      blockHeight: d.blockHeight?.toString() ?? null,
    })),
    inboundErrors: inbRep.errors,
    balanceSatoshis: bal.total.toString(),
    confirmedSatoshis: bal.confirmed.toString(),
    pendingSatoshis: bal.pending.toString(),
  }, null, 2));
} else if (cmd === 'balance') {
  const ctx = await openWalletContext(paths, { peerUrl });
  const listed = await ctx.runtime.listOutputs();
  const balances = await ctx.runtime.getBalanceBreakdown();
  const actions = await ctx.reconciler.listActions();
  const addrs = await ctx.runtime.listReceiveAddresses();
  ctx.reconciler.close();
  console.log(JSON.stringify({
    identityPubHex: ctx.derived.identityPubHex,
    keyScheme: ctx.seed.keyScheme,
    spendableOutputs: listed.total,
    balanceSatoshis: balances.total.toString(),
    confirmedSatoshis: balances.confirmed.toString(),
    pendingSatoshis: balances.pending.toString(),
    receiveAddresses: addrs.map((a) => ({ index: a.index, address: a.address, seen: a.seen })),
    trackedActions: actions.map((a) => ({
      txid: reverseHex(a.txidHex),
      status: a.status,
      lastBroadcastStatus: a.lastBroadcastStatus,
      blockHeight: a.blockHeight != null ? a.blockHeight.toString() : null,
    })),
  }, null, 2));
} else if (cmd === 'send') {
  const [recipientAddress, amountRaw] = positional;
  if (!recipientAddress || !amountRaw) {
    throw new Error('Usage: send <p2pkh-address> <satoshis>');
  }
  const ctx = await openWalletContext(paths, { peerUrl });
  if (flags['sync-headers']) {
    await ctx.reconciler.reconcileOnce({ syncHeaders: true, broadcast: false, pollProofs: false });
  }
  const sent = await ctx.reconciler.sendToAddress({
    address: recipientAddress,
    amountSatoshis: BigInt(amountRaw),
    autoBroadcast: false,
  });
  writeBackup(paths.backupFile, await ctx.runtime.exportBackup());
  await ctx.reconciler.broadcastPending();
  const action = await ctx.reconciler.getAction(sent.txidHex) ?? sent.action;
  ctx.reconciler.close();
  console.log(JSON.stringify({
    txid: reverseHex(sent.txidHex),
    recipientAddress: sent.recipientAddress,
    feeSatoshis: sent.fee.toString(),
    changeSatoshis: sent.change.toString(),
    changeAddress: sent.changeAddress,
    actionStatus: action.status,
    lastBroadcastStatus: action.lastBroadcastStatus,
  }, null, 2));
} else if (['sweep', 'split', 'consolidate'].includes(cmd)) {
  const [destination, outputIndex, count] = positional;
  if (cmd === 'sweep' && positional.length !== 1) throw new Error('Usage: sweep <p2pkh-address> [--basket <name>]');
  if (cmd === 'split' && (positional.length !== 3 || !/^[0-9a-f]{64}$/i.test(destination) || !/^\d+$/.test(outputIndex) || !/^\d+$/.test(count))) {
    throw new Error('Usage: split <txid> <vout> <count>');
  }
  if (cmd === 'consolidate' && positional.length !== 0) throw new Error('Usage: consolidate [--basket <name>]');
  const ctx = await openWalletContext(paths, { peerUrl });
  try {
    if (flags['sync-headers']) {
      await ctx.reconciler.reconcileOnce({ syncHeaders: true, broadcast: false, pollProofs: false });
    }
    const options = { autoBroadcast: false, basket: typeof flags.basket === 'string' ? flags.basket : null };
    let sent;
    if (cmd === 'sweep') sent = await ctx.runtime.sweep({ ...options, address: destination });
    else if (cmd === 'split') sent = await ctx.runtime.split({
      ...options, outpoint: { txidHex: reverseHex(destination), vout: Number(outputIndex) }, count: Number(count),
    });
    else sent = await ctx.runtime.consolidate(options);
    writeBackup(paths.backupFile, await ctx.runtime.exportBackup());
    await ctx.reconciler.broadcastPending();
    const action = await ctx.reconciler.getAction(sent.txidHex);
    console.log(JSON.stringify({
      txid: reverseHex(sent.txidHex),
      inputCount: sent.inputCount,
      feeSatoshis: sent.fee.toString(),
      outputSatoshis: sent.outputSatoshis.toString(),
      recipientAddress: sent.recipientAddress,
      outputs: sent.outputs.map((output) => ({ ...output, satoshis: output.satoshis.toString() })),
      actionStatus: action?.status,
      lastBroadcastStatus: action?.lastBroadcastStatus,
    }, null, 2));
  } finally {
    ctx.reconciler.close();
  }
} else if (cmd === 'backup') {
  const ctx = await openWalletContext(paths, { peerUrl });
  const backup = await ctx.runtime.exportBackup();
  const outPath = typeof flags.out === 'string' ? path.resolve(flags.out) : paths.backupFile;
  writeBackup(outPath, backup);
  ctx.reconciler.close();
  console.log(JSON.stringify({ status: 'backup-written', outPath, nextReceiveIndex: backup.nextReceiveIndex, nextChangeIndex: backup.nextChangeIndex }, null, 2));
} else if (cmd === 'recover') {
  if ([paths.seedFile, paths.casFile, paths.headersFile, paths.reconcilerFile].some((p) => fs.existsSync(p))) {
    throw new Error('Recover into a new wallet directory using --dir.');
  }
  const seed = typeof flags['seed-file'] === 'string'
    ? JSON.parse(fs.readFileSync(path.resolve(flags['seed-file']), 'utf-8'))
    : null;
  const mnemonic = seed?.mnemonic ?? (typeof flags.mnemonic === 'string' ? flags.mnemonic : null);
  if (!mnemonic) throw new Error('Usage: recover --dir <new-directory> --seed-file <seed.local.json> [--backup backup.json]');
  const keyScheme = seed?.keyScheme ?? (typeof flags.scheme === 'string' ? flags.scheme : KEY_SCHEMES.BRC75_V1);
  const profileIndex = seed?.profileIndex ?? 0;
  const passphrase = seed?.passphrase ?? '';
  const network = seed?.network ?? 'mainnet';
  const backup = typeof flags.backup === 'string'
    ? JSON.parse(fs.readFileSync(path.resolve(flags.backup), 'utf-8'))
    : null;
  const derived = deriveRootKeyFromMnemonic({ mnemonic, keyScheme, profileIndex, passphrase });
  fs.mkdirSync(paths.dir, { recursive: true });
  fs.writeFileSync(
    paths.seedFile,
    JSON.stringify({
      keyScheme,
      profileIndex,
      network,
      identityPubHex: derived.identityPubHex,
      mnemonic,
      ...(passphrase ? { passphrase } : {}),
      recoveredAt: new Date().toISOString(),
    }, null, 2) + '\n',
    { mode: 0o600 },
  );
  const ctx = await openWalletContext(paths, { peerUrl });
  await ctx.reconciler.reconcileOnce({ syncHeaders: true, broadcast: false, pollProofs: false });
  const rep = await ctx.runtime.recoverFromChain({
    chainIndexer: ctx.peer.chainIndexer,
    proofSource: ctx.peer.proofSource,
    headerStore: ctx.headerStore,
    backup,
    force: true,
  });
  writeBackup(paths.backupFile, await ctx.runtime.exportBackup());
  ctx.reconciler.close();
  console.log(JSON.stringify({
    status: 'recovered',
    identityPubHex: derived.identityPubHex,
    recoveredOutputs: rep.recoveredOutputs.map((o) => ({ ...o, txid: reverseHex(o.txidHex), satoshis: o.satoshis.toString() })),
    skippedSpent: rep.skippedSpent,
    balanceSatoshis: rep.balanceSatoshis.toString(),
  }, null, 2));
} else {
  console.log('Commands: init | address | sync | balance | send <addr> <sats> | sweep <addr> | split <txid> <vout> <count> | consolidate | backup | recover');
}
