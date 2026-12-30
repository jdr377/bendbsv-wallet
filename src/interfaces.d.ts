import type { ChainTip } from '@bendbsv/core/consumer';
import type { WalletSpvOptions as SpvOptions, WalletWorkingSet as WalletState, AdapterEvent } from '@bendbsv/core/wallet';

export interface OutboxEntry {
  id: number;
  kind: 'broadcast' | 'send-with' | 'store-internalized' | 'no-send';
  txidHex: string;
  txid: Uint8Array;
  signedTx?: Uint8Array | null;
  delivered: boolean;
}

export interface StoreSnapshot {
  version: number;
  stateBytes: Uint8Array;
  outbox: OutboxEntry[];
  metadata?: Record<string, unknown> | null;
}

export interface WalletStore {
  load(): Promise<StoreSnapshot> | StoreSnapshot;
  commitCas(
    expectedVersion: number,
    nextStateBytes: Uint8Array,
    newOutboxEntries?: Omit<OutboxEntry, 'id' | 'delivered'>[],
    nextMetadata?: Record<string, unknown> | null,
  ): Promise<number> | number;
  markDelivered(outboxId: number): Promise<void> | void;
}

export interface InputDerivation {
  securityLevel: 0 | 1 | 2;
  protocolName: string;
  keyId: string;
  counterparty?: 'self' | 'anyone' | Uint8Array;
}

export interface SignInputRequest {
  draftTx: Uint8Array;
  inputIndex: number;
  sourceSatoshis: bigint;
  sourceLockingScript: Uint8Array;
  expectedRecipientScript?: Uint8Array;
  expectedRecipientSatoshis?: bigint;
  derivation?: InputDerivation | null;
  totalInputSatoshis?: bigint | null;
}

export interface SignedCertificate {
  type: string;
  serialNumber: string;
  subject: string;
  certifier: string;
  revocationOutpoint: string;
  signature: string;
  fields: Record<string, string>;
  certificateBinary?: Uint8Array;
}

export interface CertificateIdentity {
  type: string;
  serialNumber: string;
  certifier: string;
}

export type CertificateAcquireArgs = {
  type: string;
  certifier: string;
  fields: Record<string, string>;
  privileged?: boolean;
  privilegedReason?: string;
} & ({
  acquisitionProtocol: 'direct';
  keyringRevealer: string;
  keyringForSubject: Record<string, string>;
} & ({ certificateBinary: Uint8Array }
    | { serialNumber: string; revocationOutpoint: string; signature: string })
  | { acquisitionProtocol: 'issuance'; certifierUrl: string });

export type CertificateApprovalRequest =
  { action: 'acquireCertificate'; origin: string; type: string; certifier: string; fields: readonly string[] } &
  ({ acquisitionProtocol: 'direct'; revealer: string } | { acquisitionProtocol: 'issuance'; certifierUrl: string })
  | { action: 'proveCertificate'; origin: string; subject: string; verifier: string; fields: readonly string[] } & CertificateIdentity
  | { action: 'listCertificates'; origin: string; certifiers: readonly string[]; types: readonly string[] }
  | { action: 'relinquishCertificate'; origin: string } & CertificateIdentity;

export interface CertificatePolicy {
  authorize(request: CertificateApprovalRequest): 'authorized' | 'denied' | Promise<'authorized' | 'denied'>;
  /** Return the revealer identity authenticated for these exact signed bytes and origin. */
  authenticateRevealer?(request: { origin: string; revealer: string; certificate: SignedCertificate; signedCore: Uint8Array }):
    string | Promise<string>;
  /** Obtain a current, authenticated observation for the exact signed outpoint. */
  revocation?(request: { type: string; certifier: string; revocationOutpoint: string }):
    CertificateRevocation | Promise<CertificateRevocation>;
  /** Return the identity authenticated for this exact issuance response. */
  issue?(input: { origin: string; url: string; issuer: string; request: {
    type: string; subject: string; certifier: string; clientNonce: string;
    fields: Record<string, string>; masterKeyring: Record<string, string>;
  } }): Promise<{ certificate: SignedCertificate; authenticatedIssuer: string; serverNonce: string }>;
}

export interface CertificateRevocation {
  issuer: Uint8Array;
  observation?: { txid: Uint8Array; vout: number; status: 'unspent' | 'spent' | 'unknown' };
  allowDisabledType?: Uint8Array;
}

export interface KeyProvider {
  readonly kind: 'local' | 'delegated-companion';
  readonly identityPub: Uint8Array;
  readonly fundingPub: Uint8Array;
  derivePublicKey(options: {
    securityLevel: 0 | 1 | 2;
    protocolName: string;
    keyId: string;
    counterparty?: 'self' | 'anyone' | Uint8Array;
    forSelf?: boolean;
  }): Uint8Array;
  signInput(request: SignInputRequest): { status: 'ok'; unlockingScript: Uint8Array } | { status: string };
  certificateOperation?(operation: 'direct' | 'prepare' | 'complete' | 'disclose', inputs: Record<string, unknown>):
    { status: string; [key: string]: unknown };
  signProtectedLifecycle?(request: { state: Uint8Array; recordBytes: Uint8Array; network: 'mainnet' | 'testnet' }):
    { status: string; signature?: Uint8Array } | Promise<{ status: string; signature?: Uint8Array }>;
  signMessage(options: { message: Uint8Array | string; verifierPub?: Uint8Array | null; keyId: Uint8Array }): Uint8Array;
  verifyMessage(options: { envelope: Uint8Array; message: Uint8Array | string }): Uint8Array;
  encryptMessage(options: { recipientPub: Uint8Array; keyId: Uint8Array; iv: Uint8Array; plaintext: Uint8Array | string }): Uint8Array;
  decryptMessage(envelope: Uint8Array): { senderPub: Uint8Array; plaintext: Uint8Array };
  /**
   * Custody-contained BRC-29 / BRC-155 internalization (keeps private keys inside local or companion custody).
   */
  internalizeAction?(request: {
    state: Uint8Array;
    atomicBeef: Uint8Array;
    outputs: Array<Record<string, unknown>>;
    spv: SpvOptions;
  }): unknown;
  revealCounterpartyKeyLinkage?(options: {
    counterparty: Uint8Array | string;
    verifier: Uint8Array | string;
    revelationTime: string;
    nonceR: Uint8Array | string;
    ivLinkage: Uint8Array | string;
    ivProof: Uint8Array | string;
    privileged?: boolean;
  }): Record<string, unknown>;
  decryptCounterpartyKeyLinkage?(options: Record<string, unknown>): Record<string, unknown>;
  decryptSpecificKeyLinkage?(options: Record<string, unknown>): Record<string, unknown>;
  encryptCounterpartyPayload72?(options: {
    counterparty: Uint8Array | string;
    verifier: Uint8Array | string;
    revelationTime: string;
    ivLinkage: Uint8Array | string;
    privileged?: boolean;
  }): Record<string, unknown>;
  decryptCounterpartyPayload72?(options: Record<string, unknown>): Record<string, unknown>;
  encryptSpecificPayload72?(options: {
    counterparty: Uint8Array | string;
    verifier: Uint8Array | string;
    securityLevel: 0 | 1 | 2;
    protocolName: string;
    keyId: string;
    ivLinkage: Uint8Array | string;
    privileged?: boolean;
  }): Record<string, unknown>;
  decryptSpecificPayload72?(options: Record<string, unknown>): Record<string, unknown>;
  brc103Operation?(operation: string, inputs?: Record<string, unknown>): { status: string; [key: string]: unknown };
  brc104Operation?(operation: string, inputs?: Record<string, unknown>): { status: string; [key: string]: unknown };
}

export interface ChainProvider {
  getSpvOptions(
    mode: 'beef' | 'atomic',
    context?: { blockHeight?: bigint | null; beefBytes?: Uint8Array | null } | null,
  ): Promise<SpvOptions> | SpvOptions;
  getInputBeef(txidHex: string, policy?: { allowUnconfirmed?: boolean }): Promise<Uint8Array | null> | Uint8Array | null;
  getStatus?(txidHex: string): Promise<{ txidHex: string; status: TxLifecycleStatus; rawStatus?: string } | null> | { txidHex: string; status: TxLifecycleStatus; rawStatus?: string } | null;
  getConfirmedBeef?(txidHex: string): Promise<Uint8Array | null> | Uint8Array | null;
  /** Canonical archive used to recheck persisted wallet evidence. */
  headerStore?: HeaderStore;
  requiresFundingEvidence?: boolean;
  chainIndexer?: ChainIndexer;
  broadcast(txidHex: string, signedTx: Uint8Array): Promise<{ accepted: boolean; txidHex: string }> | { accepted: boolean; txidHex: string };
  rememberAtomicBeef?(txidHex: string, atomicBeef: Uint8Array): void;
}

/* ============================================================================
 * 5 Peer-Agnostic Network Interfaces (Wave 3 — bsv-net-interfaces)
 * Zero vendor lock-in: callers may mix-and-match 1sat-stack, direct ARC,
 * WhatsOnChain, GorillaPool, Teranode, BSV P2P, or private enterprise peers.
 * All returned headers and Merkle paths are treated as UNTRUSTED hints until
 * verified by @bendbsv/core pure-Bend SPV / HeaderChain operations.
 * ============================================================================ */

/** (1) HeaderSync — Untrusted block header feed verified locally by Bend. */
export interface HeaderTipInfo {
  height: bigint;
  headerIdHex?: string;
  header?: Uint8Array;
}

export declare function createPacedHeaderSync(source: HeaderSync, options?: {
  intervalMs?: number;
  retries?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
}): HeaderSync;

export interface HeaderSync {
  maxBatchSize?: number;
  getTip(): Promise<HeaderTipInfo> | HeaderTipInfo;
  getHeaders(fromHeight: bigint, count: number): Promise<Uint8Array[]> | Uint8Array[];
  subscribeTips?(onTip: (tip: HeaderTipInfo) => void): Promise<() => void> | (() => void);
}

/** (2) Broadcaster — Transaction submission and lifecycle status feed. */
export type TxLifecycleStatus =
  | 'sending'
  | 'unproven'
  | 'completed'
  | 'invalid'
  | 'double-spent'
  | 'rejected'
  | 'unknown';

export interface BroadcastOptions {
  /** Optional raw BEEF / EF bytes when the target peer supports extended format. */
  beef?: Uint8Array | null;
  /** Optional callback URL / token for async status delivery (ARC / peer specific). */
  callbackUrl?: string;
  callbackToken?: string;
  waitForStatus?: string;
}

export interface BroadcastResult {
  accepted: boolean;
  txidHex: string;
  status: TxLifecycleStatus;
  competingTxs?: string[];
  blockHashHex?: string | null;
  blockHeight?: bigint | null;
  merklePathBytes?: Uint8Array | null;
  rawStatus?: string;
  detail?: string;
}

export interface TxStatusResult {
  txidHex: string;
  status: TxLifecycleStatus;
  blockHashHex?: string | null;
  blockHeight?: bigint | null;
  merklePathBytes?: Uint8Array | null;
  competingTxs?: string[];
  rawStatus?: string;
  detail?: string;
}

export interface BroadcasterPolicy {
  satPerKb: number;
  minOutputSatoshis?: bigint | null;
  maxTxSize?: number | null;
  rawPolicy?: Record<string, unknown> | null;
}

export interface Broadcaster {
  broadcast(signedTx: Uint8Array, options?: BroadcastOptions): Promise<BroadcastResult> | BroadcastResult;
  getStatus(txidHex: string): Promise<TxStatusResult> | TxStatusResult;
  getPolicy?(): Promise<BroadcasterPolicy | null> | BroadcasterPolicy | null;
  subscribeStatuses?(onStatus: (update: TxStatusResult) => void): Promise<() => void> | (() => void);
}

/** (3) ProofSource — Raw BRC-74 BUMP and raw tx retrieval (untrusted until Bend SPV). */
export interface MerklePathResult {
  bumpBytes: Uint8Array;
  blockHeight?: bigint | null;
  blockHashHex?: string | null;
}

export interface ProofSource {
  getBeef?(txidHex: string): Promise<Uint8Array | null> | Uint8Array | null;
  getMerklePath(txidHex: string): Promise<MerklePathResult | null> | MerklePathResult | null;
  getRawTx(txidHex: string): Promise<Uint8Array | null> | Uint8Array | null;
}

/** (4) ChainIndexer — Optional UTXO discovery and spend tracking for recovery/sync. */
export interface IndexedUtxo {
  txidHex: string;
  vout: number;
  satoshis: bigint;
  blockHeight?: bigint | null;
  lockingScript?: Uint8Array | null;
}

export interface SpendInfo {
  txidHex: string;
  vout: number;
  spent: boolean;
  spendingTxidHex?: string | null;
  spendingHeight?: bigint | null;
}

export interface ChainIndexer {
  getUtxosByScriptHash(scriptHashHex: string): Promise<IndexedUtxo[]> | IndexedUtxo[];
  getSpends(outpoints: Array<{ txidHex: string; vout: number }>): Promise<SpendInfo[]> | SpendInfo[];
}

/** (5) PeerTransport — Peer-to-peer payment/envelope exchange (BRC-29/33/103/104). */
export interface PeerPaymentEnvelope {
  messageId?: string;
  recipientIdentityKeyHex: string;
  senderIdentityKeyHex: string;
  atomicBeef: Uint8Array;
  derivationPrefix?: string;
  derivationSuffix?: string;
  metadata?: Record<string, unknown>;
}

export interface PeerDeliveryReceipt {
  accepted: boolean;
  messageId?: string;
  detail?: string;
}

export interface PeerTransport {
  deliverPayment(envelope: PeerPaymentEnvelope): Promise<PeerDeliveryReceipt> | PeerDeliveryReceipt;
  receivePayments(options?: { since?: string; limit?: number }): Promise<PeerPaymentEnvelope[]> | PeerPaymentEnvelope[];
  acknowledgePayment?(messageId: string): Promise<void> | void;
}

/** Composite peer container combining any mix of the 5 network capabilities. */
export interface WalletNetworkPeer {
  headerSync?: HeaderSync;
  broadcaster?: Broadcaster;
  proofSource?: ProofSource;
  chainIndexer?: ChainIndexer;
  peerTransport?: PeerTransport;
}

/* ============================================================================
 * Bend-Verified Persistent HeaderStore (BRC-9 / BRC-100 getHeight/getHeaderForHeight)
 * ============================================================================ */

export interface HeaderCheckpoint {
  height: bigint;
  headerId: Uint8Array;
  cumulativeWork: Uint8Array;
  header?: Uint8Array | null;
}

export interface StoredHeaderRecord {
  height: bigint;
  header: Uint8Array;
  headerId: Uint8Array;
  cumulativeWork?: Uint8Array | null;
}

export interface ReorgEvent {
  commonAncestorHeight: bigint;
  detachedCount: bigint;
  detachedHeaders: Array<{ height: bigint; headerIdHex: string }>;
  previousTip: ChainTip;
  newTip: ChainTip;
}

export type HeaderForkOutcome =
  | { decision: 'keep-current'; currentTip: ChainTip; candidateTip: ChainTip }
  | { decision: 'reorg'; event: ReorgEvent };

export interface HeaderSyncReport {
  previousHeight: bigint;
  tip: ChainTip;
  appendedCount: bigint;
  reorgs: ReorgEvent[];
}

export declare class HeaderChainError extends Error {
  readonly status: string;
}

export interface HeaderStore {
  getTip(): Promise<ChainTip>;
  getHeight(): Promise<bigint>;
  hasVerifiedMainnetHistory?(): Promise<boolean>;
  getHeaderForHeight(height: bigint): Promise<Uint8Array | null>;
  getHeaderRecord(height: bigint): Promise<StoredHeaderRecord | null>;
  getCanonicalHeaders?(heights: bigint[]): Promise<Array<{ height: bigint; id: Uint8Array; header: Uint8Array }> | null>;
  findHeightByHash(headerId: Uint8Array | string): Promise<bigint | null>;
  getSpvAnchorForHeight(height: bigint): Promise<{
    baseHeight: bigint;
    anchor: { height: bigint; id: Uint8Array };
    headers: Uint8Array[];
  } | null>;
  appendHeaders(headers: Uint8Array[]): Promise<{
    tip: ChainTip;
    addedCount: bigint;
    batchWork: Uint8Array;
  }>;
  evaluateFork(commonAncestorHeight: bigint, candidateHeaders: Uint8Array[]): Promise<HeaderForkOutcome>;
  applyHeaders(headers: Uint8Array[]): Promise<
    | { kind: 'extended'; tip: ChainTip; addedCount: bigint; batchWork: Uint8Array }
    | { kind: 'keep-current'; currentTip: ChainTip; candidateTip: ChainTip }
    | { kind: 'reorg'; event: ReorgEvent }
  >;
  syncFrom(
    headerSync: HeaderSync,
    options?: {
      batchSize?: number;
      maxBatches?: number;
      reorgSearchWindow?: number;
      onProgress?: (event: { height: bigint; target: bigint; appendedCount: bigint }) => void;
    },
  ): Promise<HeaderSyncReport>;
  onReorg(listener: (event: ReorgEvent) => void): () => void;
}

export declare const MAINNET_GENESIS_CHECKPOINT: Readonly<HeaderCheckpoint>;

export declare class MemoryHeaderStore implements HeaderStore {
  constructor(options?: { checkpoint?: HeaderCheckpoint });
  getTip(): Promise<ChainTip>;
  getHeight(): Promise<bigint>;
  hasVerifiedMainnetHistory?(): Promise<boolean>;
  getHeaderForHeight(height: bigint): Promise<Uint8Array | null>;
  getHeaderRecord(height: bigint): Promise<StoredHeaderRecord | null>;
  getCanonicalHeaders?(heights: bigint[]): Promise<Array<{ height: bigint; id: Uint8Array; header: Uint8Array }> | null>;
  findHeightByHash(headerId: Uint8Array | string): Promise<bigint | null>;
  getSpvAnchorForHeight(height: bigint): Promise<{
    baseHeight: bigint;
    anchor: { height: bigint; id: Uint8Array };
    headers: Uint8Array[];
  } | null>;
  appendHeaders(headers: Uint8Array[]): Promise<{ tip: ChainTip; addedCount: bigint; batchWork: Uint8Array }>;
  evaluateFork(commonAncestorHeight: bigint, candidateHeaders: Uint8Array[]): Promise<HeaderForkOutcome>;
  applyHeaders(headers: Uint8Array[]): Promise<
    | { kind: 'extended'; tip: ChainTip; addedCount: bigint; batchWork: Uint8Array }
    | { kind: 'keep-current'; currentTip: ChainTip; candidateTip: ChainTip }
    | { kind: 'reorg'; event: ReorgEvent }
  >;
  syncFrom(
    headerSync: HeaderSync,
    options?: {
      batchSize?: number;
      maxBatches?: number;
      reorgSearchWindow?: number;
      onProgress?: (event: { height: bigint; target: bigint; appendedCount: bigint }) => void;
    },
  ): Promise<HeaderSyncReport>;
  onReorg(listener: (event: ReorgEvent) => void): () => void;
}

export declare class FileHeaderArchive extends MemoryHeaderStore {
  constructor(directory: string, options?: {
    publishWithNative?: (request: {
      directory: string;
      previousTip: ChainTip | null;
      first: bigint;
      headers: Uint8Array[];
    }) => Promise<void> | void;
  });
  readonly directory: string;
}

export declare class FileHeaderStore extends MemoryHeaderStore {
  constructor(filePath: string, options?: { checkpoint?: HeaderCheckpoint });
}

export declare class IndexedDbHeaderStore extends MemoryHeaderStore {
  constructor(options?: {
    dbName?: string;
    key?: string;
    indexedDB?: IDBFactory;
    checkpoint?: HeaderCheckpoint;
  });
}

/* ============================================================================
 * BRC-100 TxLifecycle Reconciler & Reorg-Safe Sync (Wave 4 — bsv-net-reconciler)
 * ============================================================================ */

export type ActionStatus =
  | 'unsigned'
  | 'nosend'
  | 'nonfinal'
  | 'sending'
  | 'unproven'
  | 'completed'
  | 'failed';

export interface TrackedAction {
  txidHex: string;
  reference: string | null;
  status: ActionStatus;
  outboxId: number | null;
  signedTx: Uint8Array | null;
  blockHeight: bigint | null;
  blockHashHex: string | null;
  bumpBytes: Uint8Array | null;
  atomicBeef: Uint8Array | null;
  competingTxs: string[];
  failureReason: string | null;
  lastBroadcastStatus: string | null;
  lastProofError: string | null;
  attempts: number;
  reorgCount: number;
}

export interface ReconcilerEvent {
  type: 'status-changed' | 'broadcast-status' | 'proof-rejected' | 'reorg-downgraded' | 'inbound-confirmed' | 'inbound-pending';
  txidHex: string;
  previousStatus: ActionStatus | null;
  status: ActionStatus;
  broadcastStatus?: string;
  blockHeight?: bigint | null;
  detail?: string;
}

export interface SpendReconciliationReport {
  observed: string[];
  rejected: Array<{ txidHex: string | null; reason: string }>;
}

export interface ContinuousReconcileOptions {
  pollIntervalMs?: number;
  maxBackoffMs?: number;
  streams?: boolean;
}

export interface ReconcilerHealth {
  state: 'running' | 'stopping' | 'stopped';
  inFlight: boolean;
  /** Unix milliseconds. */
  nextRunAt: number | null;
  lastStartedAt: number | null;
  lastSuccessAt: number | null;
  lastError: string | null;
  consecutiveFailures: number;
  /** Setup or cleanup errors reported by stream subscriptions. */
  streamErrors: Partial<Record<'tips' | 'statuses', string>>;
}

export interface ReceiveAddressEntry {
  index: number;
  address: string;
  keyId: string;
  derivationPrefix: string;
  derivationSuffix: string;
  lockingScriptHex: string;
  scriptHashHex: string;
  createdAt: number;
  status: 'active' | 'pruned';
  everFunded: boolean;
  seen: string[];
  amount?: number;
  label?: string;
  expiresAt?: number;
}

export interface ReceiveDiscoveryProgress { address: string; index: number }
export interface ReceiveDiscoveryError extends ReceiveDiscoveryProgress { error: string }

export interface ReceiveDiscoveryOptions {
  origin?: string;
  onError?: (failure: ReceiveDiscoveryError) => void | Promise<void>;
  onProgress?: (progress: ReceiveDiscoveryProgress) => void | Promise<void>;
}

export interface ReceiveDiscoveryReport {
  discovered: Array<{
    txidHex: string;
    vout: number;
    satoshis: bigint;
    address: string;
    index: number;
    blockHeight: bigint | null;
  }>;
  skippedSpent: number;
  errors: ReceiveDiscoveryError[];
}

export interface ReceiveDiscoveryLifecycleReport extends ReceiveDiscoveryReport {
  pruned: number[];
  reactivated: number[];
}

export interface ReconcileReport {
  inbound?: ReceiveDiscoveryReport;
  spendReconciliation?: SpendReconciliationReport;
  peerErrors?: Array<{ operation: 'broadcast' | 'proof' | 'status'; txidHex: string; message: string }>;
  headersSynced: bigint;
  reorgsObserved: ReorgEvent[];
  broadcastAttempted: number;
  broadcastAccepted: number;
  promoted: string[];
  proofsRejected: Array<{ txidHex: string; reason: string }>;
  downgraded: string[];
  failed: string[];
}

export interface ReconcilerStore {
  load(): Promise<Record<string, unknown> | null> | Record<string, unknown> | null;
  save(snapshot: Record<string, unknown>): Promise<void> | void;
}

export declare class MemoryReconcilerStore implements ReconcilerStore {
  load(): Record<string, unknown> | null;
  save(snapshot: Record<string, unknown>): void;
}

export declare class FileReconcilerStore implements ReconcilerStore {
  readonly filePath: string;
  constructor(filePath: string);
  load(): Record<string, unknown> | null;
  save(snapshot: Record<string, unknown>): void;
}

export declare class IndexedDbReconcilerStore implements ReconcilerStore {
  readonly dbName: string;
  readonly key: string;
  constructor(options?: { dbName?: string; key?: string; indexedDB?: IDBFactory });
  load(): Promise<Record<string, unknown> | null>;
  save(snapshot: Record<string, unknown>): Promise<void>;
}

export declare function buildMinedBeef(options: {
  rawTx: Uint8Array;
  bumpBytes: Uint8Array;
}): Uint8Array;

export declare function buildMinedAtomicBeef(options: {
  txid: Uint8Array;
  rawTx: Uint8Array;
  bumpBytes: Uint8Array;
}): Uint8Array;

export declare function readFirstBumpHeightFromBeef(bytes: Uint8Array): bigint | null;

export type RootKeyScheme = 'brc75-v1' | 'brc157-v1';

export declare const KEY_SCHEMES: Readonly<{
  BRC75_V1: 'brc75-v1';
  BRC157_V1: 'brc157-v1';
}>;

export declare function deriveRootKeyFromMnemonic(options: {
  mnemonic: string;
  keyScheme?: RootKeyScheme;
  passphrase?: string;
  profileIndex?: number;
}): {
  keyScheme: RootKeyScheme;
  profileIndex: number;
  identityPriv: Uint8Array;
  identityPub: Uint8Array;
  identityPubHex: string;
};

export declare function generateMnemonicWallet(options?: {
  keyScheme?: RootKeyScheme;
  entropy?: EntropyProvider | null;
  /** New brc157-v1 wallets require 32 bytes. Shorter lengths are for brc75-v1. */
  entropyLength?: 16 | 20 | 24 | 28 | 32 | null;
  passphrase?: string;
  profileIndex?: number;
}): {
  keyScheme: RootKeyScheme;
  profileIndex: number;
  mnemonic: string;
  entropyLength: number;
  identityPriv: Uint8Array;
  identityPub: Uint8Array;
  identityPubHex: string;
};

export declare function pubKeyToP2pkhAddress(pubKeyBytes: Uint8Array, network?: 'mainnet' | 'testnet'): string;
export declare function p2pkhAddressToLockingScript(
  address: string,
  options?: { network?: 'mainnet' | 'testnet' | null },
): { address: string; network: 'mainnet' | 'testnet'; pubKeyHash: Uint8Array; lockingScript: Uint8Array };
export declare function lockingScriptToP2pkhAddress(lockingScript: Uint8Array, network?: 'mainnet' | 'testnet'): string | null;
export declare function lockingScriptHashHex(lockingScript: Uint8Array): string;

export declare function createPeerChainProvider(options: {
  headerStore: HeaderStore;
  peer?: WalletNetworkPeer;
  reconciler?: WalletReconciler | null;
  spvFlags?: number;
  scriptWork?: number;
  minimumFee?: bigint;
}): ChainProvider & {
  verifyPeerBeef(txidHex: string, options?: {
    mode?: 'beef' | 'atomic';
    finality?: { height: bigint; medianTimePast: bigint } | null;
  }): Promise<{ status: 'ok'; txid: Uint8Array; totalFeeLE: Uint8Array; beef: Uint8Array }>;
};

export declare class WalletReconciler {
  constructor(options: {
    runtime: WalletRuntime;
    headerStore: HeaderStore;
    peer?: WalletNetworkPeer;
    store?: ReconcilerStore;
    spvFlags?: number;
    scriptWork?: number;
  });
  onUpdate(listener: (event: ReconcilerEvent) => void): () => void;
  start(options?: ContinuousReconcileOptions): void;
  stop(): Promise<void>;
  getHealth(): ReconcilerHealth;
  close(): Promise<void>;
  getAction(txidHex: string): Promise<TrackedAction | null>;
  getActionByReference(reference: string): Promise<TrackedAction | null>;
  listActions(filter?: { status?: ActionStatus }): Promise<TrackedAction[]>;
  getProofPackage(txidHex: string): Promise<{
    txidHex: string;
    blockHeight: bigint;
    blockHashHex: string;
    bumpBytes: Uint8Array;
    atomicBeef: Uint8Array;
  } | null>;
  registerAction(input: {
    txidHex: string;
    reference?: string | null;
    status: ActionStatus;
    signedTx?: Uint8Array | null;
    outboxId?: number | null;
  }): Promise<TrackedAction>;
  sendPayment(options: {
    reference?: string;
    recipientPub: Uint8Array;
    amountSatoshis: bigint;
    satPerKb?: number;
    derivationPrefix?: string;
    derivationSuffix?: string;
    changeBasket?: string;
    origin?: string;
    noSend?: boolean;
    autoBroadcast?: boolean;
    /** Defaults to true for peer-backed spending. Pass false for mined funding only. */
    allowUnconfirmed?: boolean;
  }): Promise<{
    txid: Uint8Array;
    txidHex: string;
    fee: bigint;
    signedTx: Uint8Array;
    derivationPrefix: string;
    derivationSuffix: string;
    senderIdentityKey: Uint8Array;
    action: TrackedAction;
  }>;
  sendToAddress(options: {
    address: string;
    amountSatoshis: bigint;
    satPerKb?: number | null;
    minOutputSatoshis?: bigint | null;
    changeBasket?: string;
    reference?: string;
    origin?: string;
    noSend?: boolean;
    autoBroadcast?: boolean;
    /** Defaults to true for peer-backed spending. Pass false for mined funding only. */
    allowUnconfirmed?: boolean;
    outpoint?: { txidHex: string; vout: number } | null;
  }): Promise<{
    txid: Uint8Array;
    txidHex: string;
    fee: bigint;
    change: bigint;
    changeOutputIndex: number | null;
    changeAddress: string | null;
    changeDerivationIndex: number | null;
    signedTx: Uint8Array;
    recipientAddress: string;
    action: TrackedAction;
  }>;
  syncInboundOnce(options?: ReceiveDiscoveryOptions): Promise<ReceiveDiscoveryReport>;
  discover(options?: ReceiveDiscoveryOptions): Promise<ReceiveDiscoveryReport>;
  prune(options?: ReceiveDiscoveryOptions & { pruneAgeMs?: number }): Promise<ReceiveDiscoveryLifecycleReport>;
  deepScan(options?: ReceiveDiscoveryOptions & { intervalMs?: number }): Promise<ReceiveDiscoveryLifecycleReport>;
  deepScanRange(): Promise<ReceiveAddressEntry[]>;
  unsee(index: number, outpoint: string): Promise<boolean>;
  abortAction(reference: string, origin?: string): Promise<TrackedAction>;
  syncFromWalletOutbox(): Promise<TrackedAction[]>;
  broadcastPending(): Promise<{ attempted: number; accepted: number; failed: string[] }>;
  verifyAndPromote(txidHex: string, bumpBytes: Uint8Array): Promise<{
    promoted: boolean;
    reason?: string;
    action: TrackedAction;
  }>;
  handleReorg(event: ReorgEvent): Promise<string[]>;
  reconcileOnce(options?: { syncHeaders?: boolean; broadcast?: boolean; pollProofs?: boolean; discoverInbound?: boolean; maxHeaderBatches?: number }): Promise<ReconcileReport>;
}

/* ============================================================================
 * Independent Peer Adapters & Composite Peer (Wave 5 — bsv-net-adapters)
 * ============================================================================ */

export declare class PeerHttpError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly url: string;
  readonly bodyText: string;
  readonly retryable: boolean;
}

export declare function normalizeVendorStatus(
  rawStatus: string,
  httpStatus?: number,
): { status: TxLifecycleStatus; accepted: boolean };

export declare function reverseHex(hex: string): string;

export declare function create1SatStackPeer(options: {
  baseUrl: string;
  apiKey?: string | null;
  callbackToken?: string | null;
  callbackUrl?: string | null;
  broadcastPath?: string;
  fetchImpl?: typeof fetch;
  sseOptions?: { initialReconnectMs?: number; maxReconnectMs?: number; maxReconnects?: number };
  onSseError?: (err: unknown) => void;
}): Required<Pick<WalletNetworkPeer, 'headerSync' | 'broadcaster' | 'proofSource' | 'chainIndexer'>>;

export declare function createDirectArcPeer(options: {
  arcUrl: string;
  apiKey?: string | null;
  callbackUrl?: string | null;
  callbackToken?: string | null;
  statusStreamUrl?: string | null;
  rawTxBaseUrl?: string | null;
  headerSync?: HeaderSync | null;
  headerServiceUrl?: string | null;
  headerServiceMode?: 'bhs' | 'woc';
  headerApiKey?: string | null;
  broadcastContentType?: 'application/json' | 'application/octet-stream';
  fetchImpl?: typeof fetch;
  sseOptions?: { initialReconnectMs?: number; maxReconnectMs?: number; maxReconnects?: number };
  onSseError?: (err: unknown) => void;
}): WalletNetworkPeer & Required<Pick<WalletNetworkPeer, 'broadcaster' | 'proofSource'>>;

export interface CompositePeer extends WalletNetworkPeer {
  syncBestHeaders(
    headerStore: HeaderStore,
    options?: {
      batchSize?: number;
      maxBatches?: number;
      reorgSearchWindow?: number;
      onProgress?: (event: { height: bigint; target: bigint; appendedCount: bigint }) => void;
    },
  ): Promise<{
    tip: ChainTip;
    reports: Array<{ peerIndex: number; report: HeaderSyncReport }>;
    errors: Array<{ peerIndex: number; error: unknown }>;
  }>;
}

export declare function createCompositePeer(options: {
  peers: WalletNetworkPeer[];
  broadcastStrategy?: 'fallback' | 'fanout';
}): CompositePeer;

export interface ApprovalRequest {
  origin: string;
  method?: string;
  labels?: string[];
  seekPermission?: boolean;
  includeLabels?: boolean;
  action: 'listOutputs' | 'relinquishOutput' | 'listActions' | 'createPayment' | 'createReceiveAddress' | 'abortAction' | 'internalize' | 'signMessage' | 'encryptMessage'
    | 'acquireCertificate' | 'listCertificates' | 'proveCertificate' | 'relinquishCertificate'
    | 'getPublicKey' | 'revealCounterpartyKeyLinkage' | 'revealSpecificKeyLinkage'
    | 'encrypt' | 'decrypt' | 'createHmac' | 'verifyHmac' | 'createSignature' | 'verifySignature'
    | 'discoverByIdentityKey' | 'discoverByAttributes';
  protocolID?: [0 | 1 | 2, string];
  keyID?: string;
  counterparty?: 'self' | 'anyone' | Uint8Array | string;
  basket?: string | null;
  certType?: string;
  verifier?: Uint8Array | string;
  fields?: readonly string[];
  output?: string;
  satoshis?: bigint;
  reference?: string;
  privileged?: boolean;
  privilegedReason?: string;
  identityKey?: boolean | string;
  protectedRoots?: Array<{ txidHex: string; mode: 'timestamp' | 'blockheight'; deadline: bigint; foreign: boolean }>;
  protectedTokens?: Array<ProtectedTokenOutpoint & { assetId: string; units: bigint }>;
}

export interface ApprovalPolicy {
  readonly isBrc116?: boolean;
  authorize(request: ApprovalRequest): Promise<'authorized' | 'prompt-required' | 'denied'> | ('authorized' | 'prompt-required' | 'denied');
}

/* ============================================================================
 * BRC-116 / BRC-73 / BRC-43 Live Permission Engine (OP 75)
 * ============================================================================ */

export type Brc116Clock = bigint | number | (() => bigint | number) | { now(): bigint | number };

export type Brc116GrantScope =
  | { kind: 'protocol'; protocolID: [0 | 1 | 2, string]; counterparty?: 'self' | 'anyone' | Uint8Array | string }
  | { kind: 'basket'; basket: string }
  | { kind: 'certificate'; certType: string; verifier: Uint8Array | string; fields: string[] }
  | { kind: 'certificate-legacy'; certType: string; verifier: Uint8Array | string }
  | { kind: 'spending'; authorizedSatoshis: bigint | number };

export interface Brc116GrantRecord {
  id: string;
  originator: string;
  expiry: bigint;
  revoked: boolean;
  scope: Brc116GrantScope;
  tokenBasket: string;
  createdAt: bigint;
}

export interface Brc116PromptContext {
  request: ApprovalRequest;
  method: string;
  originator: string;
  op: Record<string, unknown>;
  decision: 'prompt-required';
  route: 'none' | 'renewal' | 'pact' | 'peer-grouped' | 'grouped' | 'individual';
  reason: string;
  missingProtocols: string[];
  manifestWarnings: string[];
  now: bigint;
}

export type Brc116PromptReply =
  | 'authorized'
  | 'denied'
  | boolean
  | {
      decision?: 'authorized' | 'denied';
      grant?: { scope: Brc116GrantScope; expiry?: bigint | number | null };
      grants?: Array<{ scope: Brc116GrantScope; expiry?: bigint | number | null }>;
      renewGrantId?: string;
      expiry?: bigint | number | null;
      whitelist?: Array<{ counterparty: 'self' | 'anyone' | Uint8Array | string; protocolName: string }>;
      once?: boolean;
      nonce?: string;
    };

export interface Brc116ApprovalPolicy extends ApprovalPolicy {
  readonly isBrc116: true;
  now(): bigint;
  evaluate(request: ApprovalRequest & { op?: Record<string, unknown>; originator?: string }): Record<string, unknown>;
  grant(spec: { id?: string; originator: string; scope: Brc116GrantScope; expiry?: bigint | number | null }): Brc116GrantRecord;
  renew(grantId: string, newExpiry?: bigint | number | null): Brc116GrantRecord;
  revoke(grantId: string): Brc116GrantRecord;
  listGrants(filter?: { originator?: string | null; includeRevoked?: boolean }): Brc116GrantRecord[];
  getSpentLedger(originator?: string | null): Array<{ originator: string; satoshis: bigint }>;
  getTotalSpent(originator: string): bigint;
  resetSpendLedger(originator?: string | null): void;
  registerManifest(originator: string, rawManifest: string | Record<string, unknown>, options?: { url?: string | null; strict?: boolean }): {
    originator: string;
    namespace: 'metanet' | 'babbage' | null;
    deprecatedNamespace: boolean;
    warnings: string[];
    suspicious: boolean;
    manifest: Record<string, unknown> | null;
    parsedManifest: Record<string, unknown> | null;
  };
  parseManifest(input: string | Record<string, unknown>): Record<string, unknown>;
  scanManifestDescriptions(rawManifest: Record<string, unknown>): string[];
  validateManifestUrl(originator: string, urlString: string): { ok: boolean; reason?: string; normalizedOriginator?: string };
  exportState(): Record<string, unknown>;
  importState(snapshot: Record<string, unknown>): void;
}

export declare const ADMIN_TOKEN_BASKETS: Readonly<{
  protocol: 'admin protocol-permission';
  basket: 'admin basket-access';
  certificate: 'admin certificate-access';
  'certificate-legacy': 'admin certificate-access';
  spending: 'admin spending-authorization';
}>;

export declare function normalizeOriginator(origin: string): string;
export declare function parseManifest(input: string | Record<string, unknown>): Record<string, unknown>;
export declare function scanManifestDescriptions(rawManifest: Record<string, unknown>): string[];
export declare function validateManifestUrl(originator: string, urlString: string): { ok: boolean; reason?: string; normalizedOriginator?: string };

export declare function createBrc116ApprovalPolicy(options?: {
  clock?: Brc116Clock;
  grants?: Array<{ id?: string; originator: string; scope: Brc116GrantScope; expiry?: bigint | number | null; revoked?: boolean }>;
  events?: Array<Record<string, unknown>>;
  spendLedger?: Array<{ originator: string; satoshis: bigint | number }>;
  registry?: Array<{ namespace: 'protocol' | 'basket' | 'label' | number; category?: 'asset' | 'infrastructure' | 'reserved' | number; schemeId: string }>;
  whitelist?: Array<{ counterparty: 'self' | 'anyone' | Uint8Array | string; protocolName: string }>;
  manifestRegistry?: Map<string, Record<string, unknown>> | Record<string, Record<string, unknown>> | ((originator: string) => Record<string, unknown> | null) | null;
  adminOrigins?: string[];
  groupedEnabled?: boolean;
  pactEnabled?: boolean;
  seekingDisabled?: boolean;
  rejectSuspiciousManifests?: boolean;
  defaultGrantTtl?: bigint | number;
  onPrompt?: ((context: Brc116PromptContext) => Brc116PromptReply | Promise<Brc116PromptReply>) | null;
  onPersist?: ((snapshot: Record<string, unknown>) => void | Promise<void>) | null;
}): Brc116ApprovalPolicy;

/* ============================================================================
 * BRC-103 Mutual Auth Peer & BRC-104 Authenticated HTTP Transport (OP 73 / OP 74)
 * ============================================================================ */

export interface AuthCertPolicy {
  certifiers?: Array<Uint8Array | string>;
  types?: Array<{ typeId: Uint8Array | string; fields?: string[] }>;
  revocation?: {
    observations?: Array<{ txid: Uint8Array | string; vout: number; status: 'unknown' | 'unspent' | 'spent' }>;
    allowDisabledTypes?: Array<Uint8Array | string>;
  };
}

export interface AuthPeerOptions {
  keys?: KeyProvider | null;
  runtime?: WalletRuntime | null;
  entropy?: EntropyProvider | null;
  clock?: Brc116Clock;
  sessionTtl?: bigint | number;
  maxClockSkew?: bigint | number;
  requestedCertificates?: AuthCertPolicy | null;
  onCertificatesRequested?: ((policy: Record<string, unknown>, context: { peerIdentityKey: Uint8Array; sessionNonce?: Uint8Array }) => Array<Uint8Array | { certificateBinary: Uint8Array; keyringForVerifier: Record<string, string | Uint8Array> }> | Promise<Array<Uint8Array | { certificateBinary: Uint8Array; keyringForVerifier: Record<string, string | Uint8Array> }>>) | null;
  onCertificatesVerified?: ((certs: Array<{ certificateBinary: Uint8Array; revealedFields: Record<string, string> }>, context: { peerIdentityKey: Uint8Array }) => void | Promise<void>) | null;
  initialState?: Uint8Array;
}

export interface AuthPeer {
  readonly identityKey: Uint8Array;
  readonly identityKeyHex: string;
  getStateBytes(): Uint8Array;
  getTimePolicy(): { now: bigint; sessionTtl: bigint; maxClockSkew: bigint };
  getSession(peerIdentityKey: Uint8Array | string): {
    peerIdentityKey: Uint8Array;
    peerIdentityKeyHex: string;
    sessionNonce: Uint8Array;
    peerNonce: Uint8Array | null;
    authenticated: boolean;
    verifiedCertificates: Array<{ certificateBinary: Uint8Array; revealedFields: Record<string, string> }>;
  } | null;
  hasSession(peerIdentityKey: Uint8Array | string): boolean;
  initiateHandshake(options?: { expectedPeer?: Uint8Array | string | null; certPolicy?: AuthCertPolicy | null }): { sessionNonce: Uint8Array; message: Record<string, unknown> };
  receiveInitialRequest(request: Record<string, unknown>, options?: { serverPolicy?: AuthCertPolicy | null; certsToSend?: Array<Uint8Array | { certificateBinary: Uint8Array; keyringForVerifier: Record<string, string | Uint8Array> }> | null }): Promise<{ sessionNonce: Uint8Array; peerIdentityKey: Uint8Array; peerIdentityKeyHex: string; message: Record<string, unknown> }>;
  receiveInitialResponse(response: Record<string, unknown>): Promise<{ peerIdentityKey: Uint8Array; peerIdentityKeyHex: string; sessionNonce: Uint8Array; verifiedCertificates: Array<{ certificateBinary: Uint8Array; revealedFields: Record<string, string> }>; requestedCertificates: Record<string, unknown> | null }>;
  sendCertificateRequest(options: { peerIdentityKey?: Uint8Array | string | null; sessionNonce?: Uint8Array | string | null; certPolicy: AuthCertPolicy }): { message: Record<string, unknown> };
  receiveCertificateRequest(message: Record<string, unknown>): { peerIdentityKey: Uint8Array; peerIdentityKeyHex: string; requestedCertificates: Record<string, unknown> };
  sendCertificateResponse(options: { peerIdentityKey?: Uint8Array | string | null; sessionNonce?: Uint8Array | string | null; certificates?: Array<Uint8Array | { certificateBinary: Uint8Array; keyringForVerifier: Record<string, string | Uint8Array> }> }): { message: Record<string, unknown> };
  receiveCertificateResponse(message: Record<string, unknown>): Promise<{ peerIdentityKey: Uint8Array; peerIdentityKeyHex: string; verifiedCertificates: Array<{ certificateBinary: Uint8Array; revealedFields: Record<string, string> }> }>;
  sendGeneral(options: { peerIdentityKey?: Uint8Array | string | null; sessionNonce?: Uint8Array | string | null; payload: Uint8Array | string }): { message: Record<string, unknown> };
  receiveGeneral(message: Record<string, unknown>): { peerIdentityKey: Uint8Array; peerIdentityKeyHex: string; payload: Uint8Array; text(): string };
  setRevocationView(options: { peerIdentityKey?: Uint8Array | string | null; sessionNonce?: Uint8Array | string | null; revocation: NonNullable<AuthCertPolicy['revocation']> }): { ok: true };
  signHttpRequest(options: Record<string, unknown>): { auth: Record<string, unknown>; preimage: Uint8Array; signedHeaders: Array<[string, string]>; requestId: Uint8Array };
  verifyHttpRequest(options: Record<string, unknown>): { peerIdentityKey: Uint8Array; peerIdentityKeyHex: string; signedPath: string; signedHeaders: Array<[string, string]> };
  signHttpResponse(options: Record<string, unknown>): { auth: Record<string, unknown>; preimage: Uint8Array; signedHeaders: Array<[string, string]> };
  verifyHttpResponse(options: Record<string, unknown>): { peerIdentityKey: Uint8Array; peerIdentityKeyHex: string; statusCode: number; signedHeaders: Array<[string, string]> };
}

export declare function createAuthPeer(options?: AuthPeerOptions): AuthPeer;
export declare function encodeVerifiableCertificate(cert: Uint8Array | { certificateBinary: Uint8Array; keyringForVerifier?: Record<string, string | Uint8Array> }): Uint8Array;
export declare function serializeAuthMessage(msg: Record<string, unknown>): Record<string, unknown>;
export declare function deserializeAuthMessage(raw: Record<string, unknown>): Record<string, unknown>;

export declare const BRC104_HEADERS: Readonly<{
  VERSION: 'x-bsv-auth-version';
  MESSAGE_TYPE: 'x-bsv-auth-message-type';
  IDENTITY_KEY: 'x-bsv-auth-identity-key';
  NONCE: 'x-bsv-auth-nonce';
  YOUR_NONCE: 'x-bsv-auth-your-nonce';
  REQUEST_ID: 'x-bsv-auth-request-id';
  SIGNATURE: 'x-bsv-auth-signature';
}>;

export declare function buildBrc104AuthHeaders(auth: Record<string, unknown>): Array<[string, string]>;
export declare function extractBrc104Headers(rawOrHeaders: unknown): {
  hasAuth: boolean;
  auth: Record<string, unknown> | null;
  appHeaders: Array<[string, string]>;
  allHeaders: Array<[string, string]>;
};

export interface AuthFetchResponse {
  ok: boolean;
  status: number;
  headers: Headers;
  rawHeaders: Array<[string, string]>;
  signedHeaders: Array<[string, string]>;
  peerIdentityKey: Uint8Array;
  peerIdentityKeyHex: string;
  verifiedCertificates: Array<{ certificateBinary: Uint8Array; revealedFields: Record<string, string> }>;
  body: Uint8Array;
  bytes(): Promise<Uint8Array>;
  text(): Promise<string>;
  json(): Promise<unknown>;
}

export interface AuthFetchFunction {
  (url: string | URL, init?: {
    method?: string;
    headers?: HeadersInit | Array<[string, string]>;
    body?: Uint8Array | ArrayBuffer | string | null;
    expectedPeer?: Uint8Array | string | null;
    certPolicy?: AuthCertPolicy | null;
    forceHandshake?: boolean;
  }): Promise<AuthFetchResponse>;
  readonly peer: AuthPeer;
  handshake(originUrl: string | URL, options?: { expectedPeer?: Uint8Array | string | null; certPolicy?: AuthCertPolicy | null }): Promise<Record<string, unknown>>;
  requestCertificates(originUrl: string | URL, certPolicy: AuthCertPolicy): Promise<{ peerIdentityKey: Uint8Array; peerIdentityKeyHex: string; verifiedCertificates: Array<{ certificateBinary: Uint8Array; revealedFields: Record<string, string> }> }>;
  clearSession(originUrl: string | URL): void;
}

export declare function createAuthFetch(options?: AuthPeerOptions & {
  peer?: AuthPeer | null;
  fetchImpl?: typeof fetch;
  authPath?: string;
}): AuthFetchFunction;

export declare function createAuthHttpHandler(options: AuthPeerOptions & {
  peer?: AuthPeer | null;
  authPath?: string;
  requireCertificates?: boolean;
  handler: (ctx: {
    method: string;
    path: string;
    query: string | null;
    headers: Array<[string, string]>;
    signedHeaders: Array<[string, string]>;
    body: Uint8Array;
    bodyText: string;
    json(): unknown;
    peerIdentityKey: Uint8Array;
    peerIdentityKeyHex: string;
    verifiedCertificates: Array<{ certificateBinary: Uint8Array; revealedFields: Record<string, string> }>;
    req: unknown;
  }) => { status?: number; headers?: Record<string, string> | Array<[string, string]>; body?: Uint8Array | string | null; json?: unknown } | Promise<{ status?: number; headers?: Record<string, string> | Array<[string, string]>; body?: Uint8Array | string | null; json?: unknown }>;
}): ((req: unknown, res: unknown) => Promise<void>) & { readonly peer: AuthPeer };

export interface EntropyProvider {
  randomBytes(length: number): Uint8Array;
}

export declare class CasConflictError extends Error {
  readonly code: 'CAS_CONFLICT';
  readonly expected: number;
  readonly actual: number;
}

export declare class WalletError extends Error {
  readonly status: string;
}

export interface WalletDistributionOptions {
  basket?: string | Uint8Array | null;
  changeBasket?: string;
  satPerKb?: number | null;
  minOutputSatoshis?: bigint | null;
  reference?: string;
  origin?: string;
  autoBroadcast?: boolean;
  allowUnconfirmed?: boolean;
  peer?: WalletNetworkPeer | null;
  chainIndexer?: ChainIndexer | null;
}

export interface WalletDistributionResult {
  txid: Uint8Array;
  txidHex: string;
  signedTx: Uint8Array;
  fee: bigint;
  inputCount: number;
  outputSatoshis: bigint;
  outputs: Array<{ outputIndex: number; derivationIndex: number; address: string; satoshis: bigint }>;
  events: AdapterEvent[];
}

export interface ProtectedPaymentTransition {
  reference: string;
  directive: 'hold' | 'submit-reclaim' | 'root-won' | 'reclaim-won' | 'other-won' | 'anchor-released';
  phase: 'active' | 'revoking' | 'root-observed' | 'signable' | 'cancelling' | 'cancelled' | 'publishing';
}

export interface ProtectedTokenOutpoint { txidHex: string; vout: number }
export interface ProtectedTokenOverlay {
  /** Verify this exact asset outpoint under the wallet's authenticated overlay policy. */
  checkInput(request: ProtectedTokenOutpoint & {
    assetId: string; origin: string; mode: 'current' | 'historical';
  }): boolean | Promise<boolean>;
  /** Idempotently submit the exact Bitcoin-accepted transfer and verify its admission. */
  submit(request: { txidHex: string; origin: string; assetIds: string[]; atomicBeef: Uint8Array }): boolean | Promise<boolean>;
}

export interface ProtectedGraphDelivery {
  roots: Array<{ rootTx: Uint8Array; statementBytes: Uint8Array; signer: string; signature: string }>;
  ancestors: Uint8Array[];
  beef: Uint8Array;
  tokenInputs?: ProtectedTokenOutpoint[];
}

export type ProtectedPaymentReport = ProtectedPaymentTransition | { reference: string; error: string };

export interface CallerPaymentFunding {
  inputs: Array<{ txid: Uint8Array; vout: number; inputDescription: string; unlockingSize: number; sequence: number; unlockingScript?: Uint8Array }>;
  beef: Uint8Array;
}

export interface PaymentOutputPreview {
  destination: string;
  satoshis: string;
  outputDescription: string;
}

export declare class WalletRuntime {
  constructor(options: {
    store: WalletStore;
    /** Durable linearizable CAS shared by every active protected publisher for this wallet. */
    protectedAuthorityStore?: Pick<WalletStore, 'load' | 'commitCas'> | null;
    certificatePolicy?: CertificatePolicy | null;
    protectedTokenOverlay?: ProtectedTokenOverlay | null;
    protectedCounterparty?: (request: { origin: string; signer: Uint8Array; statement: unknown }) => boolean | Promise<boolean>;
    keys: KeyProvider;
    chain: ChainProvider;
    headerStore?: HeaderStore | null;
    approval?: ApprovalPolicy;
    entropy?: EntropyProvider;
    defaultOrigin?: string;
    network?: 'mainnet' | 'testnet';
    keyScheme?: RootKeyScheme;
    profileIndex?: number;
    defaultSatPerKb?: number;
    minOutputSatoshis?: bigint;
  });
  getIdentityKey(): Uint8Array;
  getFundingKey(): Uint8Array;
  getCapabilities(): Promise<Record<string, unknown>>;
  getHeight(): Promise<bigint>;
  getHeaderForHeight(height: bigint): Promise<Uint8Array | null>;
  getFeePolicy(options?: { peer?: WalletNetworkPeer | null }): Promise<{
    satPerKb: number;
    minOutputSatoshis: bigint;
    source: 'peer-policy' | 'runtime-default';
    rawPolicy: Record<string, unknown> | null;
  }>;
  createReceiveAddress(options?: {
    label?: string | null;
    amount?: number | null;
    expiresAt?: number | null;
    origin?: string;
  }): Promise<{
    index: number;
    address: string;
    pubKey: Uint8Array;
    lockingScript: Uint8Array;
    keyId: string;
    derivationPrefix: string;
    derivationSuffix: string;
    senderIdentityKey: Uint8Array;
  }>;
  listReceiveAddresses(): Promise<ReceiveAddressEntry[]>;
  getDerivationRegistry(): Promise<Record<string, unknown>>;
  sendToAddress(options: {
    address: string;
    amountSatoshis: bigint;
    satPerKb?: number | null;
    minOutputSatoshis?: bigint | null;
    changeBasket?: string;
    reference?: string;
    origin?: string;
    autoBroadcast?: boolean;
    /** Defaults to true for peer-backed spending. Pass false for mined funding only. */
    allowUnconfirmed?: boolean;
    noSend?: boolean;
    reviewPayment?: ((draft: { fee: bigint; change: bigint }) => boolean | Promise<boolean>) | null;
    includeAtomicBeef?: boolean;
    version?: number;
    peer?: WalletNetworkPeer | null;
    chainIndexer?: ChainIndexer | null;
    outpoint?: { txidHex: string; vout: number } | null;
  }): Promise<{
    txid: Uint8Array;
    txidHex: string;
    fee: bigint;
    change: bigint;
    changeOutputIndex: number | null;
    changeAddress: string | null;
    changeDerivationIndex: number | null;
    signedTx: Uint8Array;
    atomicBeef?: Uint8Array;
    recipientAddress: string;
    events: AdapterEvent[];
  }>;
  prepareSendToAddress(options: {
    reference: string; address: string; amountSatoshis: bigint; origin: string;
    peer?: WalletNetworkPeer | null; version?: number; description: string; outputDescription: string;
    callerFunding?: CallerPaymentFunding;
    reviewPayment: (draft: { fee: bigint; change: bigint; callerSatoshis?: bigint }) => boolean | Promise<boolean>;
  }): Promise<{ reference: string; atomicBeef: Uint8Array }>;
  createPayment(options: {
    reference: string; origin: string; description: string; labels?: string[];
    recipients: Array<{ lockingScript: Uint8Array; satoshis: bigint; outputDescription: string; address?: string | null }>;
    callerFunding?: CallerPaymentFunding;
    peer?: WalletNetworkPeer | null; version?: number; randomizeOutputs?: boolean; includeAtomicBeef?: boolean; defer?: boolean;
    reviewPayment: (draft: { description: string; outputs: PaymentOutputPreview[]; satoshis: bigint;
      fee: bigint; change: bigint; callerSatoshis?: bigint }) => boolean | Promise<boolean>;
  }): Promise<{ reference: string; atomicBeef: Uint8Array } | { txidHex: string; signedTx: Uint8Array; atomicBeef?: Uint8Array }>;
  signPreparedSend(options: {
    reference: string; origin: string; includeAtomicBeef?: boolean;
    callerSpends?: Array<{ inputIndex: number; unlockingScript: Uint8Array; sequenceNumber?: number }>;
    reviewPayment: (draft: { address?: string; description: string; outputDescription?: string; outputs?: PaymentOutputPreview[]; satoshis: bigint; fee: bigint; callerSatoshis?: string }) =>
      boolean | Promise<boolean>;
  }): Promise<{ txidHex: string; signedTx: Uint8Array; atomicBeef?: Uint8Array }>;
  abortPreparedSend(options: { reference: string; origin: string }): Promise<void>;
  listPreparedSends(origin?: string): Promise<Array<{
    reference: string; origin: string; address?: string; description: string; outputDescription?: string; outputs?: PaymentOutputPreview[]; fee: string; satoshis: string; callerSatoshis?: string;
  }>>;
  startProtectedPaymentMonitor(options?: { intervalMs?: number; onError?: (error: unknown) => void }): () => void;
  createProtectedPayment(options: { address: string; amountSatoshis: bigint; label: string; reference: string; batch?: boolean; peer?: WalletNetworkPeer | null; origin?: string }):
    Promise<{ reference: string; txidHex: string; signedTx: Uint8Array; atomicBeef: Uint8Array; deadline: bigint; mode: 'timestamp' | 'blockheight' }>;
  prepareProtectedPayment(options: {
    address: string;
    amountSatoshis: bigint;
    label: string;
    reference: string;
    peer?: WalletNetworkPeer | null;
    origin?: string;
    batch?: boolean;
    callerInputs?: Array<{ txid: Uint8Array; vout: number; unlockingSize: number }>;
    callerBeef?: Uint8Array;
  }): Promise<{ reference: string; signableTransaction: Uint8Array; inputBeef: Uint8Array; deadline: bigint; mode: 'timestamp' | 'blockheight' }>;
  signProtectedPayment(options: {
    reference: string;
    origin?: string;
    noSend?: true;
    sendWith?: [];
    callerSpends?: Array<{ inputIndex: number; unlockingScript: Uint8Array }>;
    callerBeef?: Uint8Array;
  }):
    ReturnType<WalletRuntime['createProtectedPayment']>;
  exportProtectedSync(options?: { references?: string[]; origin?: string }): Promise<Uint8Array>;
  mergeProtectedSync(options: { envelope: Uint8Array; origin?: string }): Promise<{ references: string[] }>;
  issueProtectedLifecycle(options: { reference: string; origin?: string }): Promise<{
    statement: { version: 1; network: 'mainnet' | 'testnet'; rootTXID: string; anchor: string; mode: 'timestamp' | 'blockheight'; value: number };
    signer: string;
    signature: string;
  }>;
  exportProtectedGraph(options: { reference: string; origin?: string }): Promise<ProtectedGraphDelivery>;
  retainProtectedExtension(options: { reference: string; graph: ProtectedGraphDelivery; children: Uint8Array[]; localRoots?: string[]; origin?: string }):
    Promise<{ reference: string; txids: string[] }>;
  retainProtectedBatch(options: { reference: string; roots: string[]; children: Uint8Array[]; beef: Uint8Array; origin?: string }):
    Promise<{ reference: string; txids: string[] }>;
  prepareProtectedBatchChild(options: {
    batchReference: string; reference: string; roots?: string[]; graph?: ProtectedGraphDelivery;
    draftTx: Uint8Array; beef?: Uint8Array; tokenInputs?: ProtectedTokenOutpoint[]; origin?: string;
  }): Promise<{ batchReference: string; reference: string; signableTransaction: Uint8Array; inputBeef: Uint8Array;
    protectedRoots: NonNullable<ApprovalRequest['protectedRoots']> }>;
  signProtectedBatchChild(options: {
    batchReference: string; reference: string; callerSpends?: Array<{ inputIndex: number; unlockingScript: Uint8Array }>;
    noSend?: true; sendWith?: []; origin?: string;
  }): Promise<{ batchReference: string; reference: string; txidHex: string; signedTx: Uint8Array; atomicBeef: Uint8Array;
    protectedRoots: NonNullable<ApprovalRequest['protectedRoots']> }>;
  abortProtectedBatchChild(options: { batchReference: string; reference: string; origin?: string }): Promise<void>;
  publishProtectedBatch(options: { reference: string; sendWith: string[]; beef?: Uint8Array; origin?: string; delayed?: boolean }):
    ReturnType<WalletRuntime['publishProtectedPayments']>;
  publishProtectedPayments(options: { sendWith: string[]; origin?: string; delayed?: boolean }): Promise<{
    sendWithResults: Array<{ txidHex: string; status: 'queued' | 'uncertain' | 'accepted' | 'rejected' | 'expired'; error?: string }>;
  }>;
  reconcileProtectedPayments(): Promise<ProtectedPaymentReport[]>;
  abortProtectedPayment(reference: string, origin?: string): Promise<ProtectedPaymentTransition>;
  sweep(options: WalletDistributionOptions & { address: string }): Promise<WalletDistributionResult & { recipientAddress: string }>;
  split(options: WalletDistributionOptions & {
    outpoint: { txidHex: string; vout: number };
    count: number;
  }): Promise<WalletDistributionResult>;
  consolidate(options?: WalletDistributionOptions): Promise<WalletDistributionResult>;
  sendBrc29Payment(options: {
    reference?: string;
    recipientPub: Uint8Array;
    amountSatoshis: bigint;
    satPerKb?: number;
    minOutputSatoshis?: bigint | null;
    derivationPrefix?: string;
    derivationSuffix?: string;
    changeBasket?: string;
    origin?: string;
    autoBroadcast?: boolean;
    /** Defaults to true for peer-backed spending. Pass false for mined funding only. */
    allowUnconfirmed?: boolean;
    noSend?: boolean;
    peer?: WalletNetworkPeer | null;
    chainIndexer?: ChainIndexer | null;
    outpoint?: { txidHex: string; vout: number } | null;
  }): Promise<{
    txid: Uint8Array;
    txidHex: string;
    fee: bigint;
    change: bigint;
    changeOutputIndex: number | null;
    changeAddress: string | null;
    changeDerivationIndex: number | null;
    signedTx: Uint8Array;
    derivationPrefix: string;
    derivationSuffix: string;
    senderIdentityKey: Uint8Array;
    events: AdapterEvent[];
  }>;
  checkBroadcastInputs(rawTx: Uint8Array, txidHex: string, indexer?: ChainIndexer): Promise<void>;
  drainOutbox(): Promise<OutboxEntry[]>;
  receiveBrc29Payment(options: {
    atomicBeef: Uint8Array;
    derivationPrefix: string;
    derivationSuffix: string;
    senderIdentityKey: Uint8Array;
    outputIndex?: number;
    basketInsertions?: Array<{
      outputIndex: number;
      basket: string;
      customInstructions?: string | null;
      tags?: string[];
    }>;
    origin?: string;
  }): Promise<{ txid: Uint8Array; txidHex: string; events: AdapterEvent[] }>;
  internalizeAction(options: {
    description?: string;
    labels?: string[];
    atomicBeef: Uint8Array;
    outputs: Array<
      { outputIndex: number; protocol: 'wallet-payment'; derivationPrefix: string; derivationSuffix: string; senderIdentityKey: Uint8Array } |
      { outputIndex: number; protocol: 'basket-insertion'; basket: string; customInstructions?: string | null; tags?: string[] }
    >;
    origin?: string;
    reference?: string;
    reviewImport?: (draft: { txidHex: string; outputs: Array<{
      outputIndex: number; protocol: 'wallet-payment' | 'basket-insertion'; satoshis: bigint;
      destination: string; basket?: string;
    }> }) => boolean | Promise<boolean>;
  }): Promise<{ txid: Uint8Array; txidHex: string; events: AdapterEvent[] }>;
  internalizeDeposit(options: {
    atomicBeef: Uint8Array;
    outputIndex?: number;
    role?: 'receive' | 'change';
    index?: number | null;
    derivationPrefix?: string | null;
    derivationSuffix?: string | null;
    senderIdentityKey?: Uint8Array | null;
    spvOptions?: SpvOptions | null;
    origin?: string;
  }): Promise<{ txid: Uint8Array; txidHex: string; vout: number; satoshis: bigint; events: AdapterEvent[] }>;
  exportBackup(options?: { includeProtectedState?: boolean }): Promise<Record<string, unknown>>;
  restoreBackup(bundle: Record<string, unknown>, options?: { force?: boolean }): Promise<Record<string, unknown>>;
  recoverFromChain(options: {
    chainIndexer: ChainIndexer;
    proofSource: ProofSource;
    headerStore?: HeaderStore | null;
    backup?: Record<string, unknown> | null;
    highestReceiveIndex?: number | null;
    highestChangeIndex?: number | null;
    gapLimit?: number;
    force?: boolean;
    onProgress?: (progress: ReceiveDiscoveryProgress & { role: 'receive' | 'change' }) => void | Promise<void>;
    spvFlags?: number;
    scriptWork?: number;
    origin?: string;
  }): Promise<{
    recoveredOutputs: Array<{
      txidHex: string;
      vout: number;
      satoshis: bigint;
      role: string;
      index: number | null;
      address: string;
    }>;
    skippedSpent: number;
    scannedReceive: number;
    scannedChange: number;
    scannedBrc29: number;
    balanceSatoshis: bigint;
  }>;
  abortPendingAction(reference: string, origin?: string): Promise<WalletState>;
  listActions(options: {
    labels: string[];
    labelQueryMode?: 'any' | 'all';
    origin?: string;
    limit?: number;
    offset?: number;
    seekPermission?: boolean;
    includeLabels?: boolean;
    includeInputs?: boolean;
    includeInputSourceLockingScripts?: boolean;
    includeInputUnlockingScripts?: boolean;
    includeOutputs?: boolean;
    includeOutputLockingScripts?: boolean;
  }): Promise<{ totalActions: number; actions: Array<{
    txid: string; satoshis: number; status: 'completed' | 'unproven' | 'nosend'; isOutgoing: boolean;
    description: string; version: number; lockTime: number; labels?: string[];
    inputs?: Array<{
      sourceOutpoint: string; sourceSatoshis: number; sourceLockingScript?: string;
      unlockingScript?: string; inputDescription: string; sequenceNumber: number;
    }>;
    outputs?: Array<{
      outputIndex: number; satoshis: number; lockingScript?: string; spendable: boolean;
      outputDescription: string; basket: string; tags: string[]; customInstructions?: string;
    }>;
  }> }>;
  listOutputs(options?: {
    basket?: string | null;
    tags?: string[];
    tagMode?: 'any' | 'all';
    limit?: number;
    offset?: number;
    includeDetails?: boolean;
    includeEntireTransactions?: boolean;
    includeLabels?: boolean;
    seekPermission?: boolean;
    origin?: string;
  }): Promise<{ total: number; satoshis: bigint; rows: Array<Record<string, unknown>>; BEEF?: Uint8Array }>;
  reconcileChainSpends(indexer?: ChainIndexer): Promise<SpendReconciliationReport>;
  acquireCertificate(args: CertificateAcquireArgs, origin?: string): Promise<SignedCertificate & { certificateBinary: Uint8Array }>;
  listCertificates(args: { certifiers: string[]; types: string[]; limit?: number; offset?: number;
    privileged?: boolean; privilegedReason?: string }, origin?: string):
    Promise<{ totalCertificates: number; certificates: (SignedCertificate & { certificateBinary: Uint8Array })[] }>;
  proveCertificate(args: { certificate: SignedCertificate; verifier: string; fieldsToReveal: string[];
    privileged?: boolean; privilegedReason?: string }, origin?: string): Promise<{ keyringForVerifier: Record<string, string> }>;
  relinquishCertificate(args: CertificateIdentity, origin?: string): Promise<{ relinquished: true }>;
  relinquishOutput(options: { basket: string; output: string; origin?: string }): Promise<{ relinquished: true }>;
  getBalanceBreakdown(basket?: string | Uint8Array | null, origin?: string, options?: { keyControlledOnly?: boolean }): Promise<{ confirmed: bigint; pending: bigint; total: bigint }>;
  getBalance(basket?: string | null, origin?: string): Promise<bigint>;
  signMessage(options: { message: Uint8Array | string; verifierPub?: Uint8Array | null; origin?: string }): Promise<Uint8Array>;
  verifyMessage(options: { envelope: Uint8Array; message: Uint8Array | string }): Uint8Array;
  encryptMessage(options: { recipientPub: Uint8Array; plaintext: Uint8Array | string; origin?: string }): Promise<Uint8Array>;
  decryptMessage(envelope: Uint8Array): { senderPub: Uint8Array; plaintext: Uint8Array };
  createAuthPeer(options?: Omit<AuthPeerOptions, 'keys' | 'runtime'>): AuthPeer;
  createAuthFetch(options?: Omit<AuthPeerOptions, 'keys' | 'runtime'> & { peer?: AuthPeer | null; fetchImpl?: typeof fetch; authPath?: string }): AuthFetchFunction;
}

export type Brc14Format = 'binary' | 'hex' | 'asm' | 'sasm';
export declare const BRC14_FORMATS: readonly Brc14Format[];
export declare const BRC14_SASM_COLLISION_TOKENS: readonly string[];
export interface Brc14FormatOptions {
  bend?: Record<string, (...args: unknown[]) => unknown>;
}
export declare function scriptToHex(script: Uint8Array, options?: Brc14FormatOptions): string;
export declare function hexToScript(hex: string, options?: Brc14FormatOptions): Uint8Array;
export declare function scriptToAsm(script: Uint8Array, options?: Brc14FormatOptions): string;
export declare function asmToScript(asm: string, options?: Brc14FormatOptions): Uint8Array;
export declare function scriptToSasm(script: Uint8Array, options?: Brc14FormatOptions): string;
export declare function sasmToScript(sasm: string, options?: Brc14FormatOptions): Uint8Array;
export declare function convertScriptFormat(
  input: Uint8Array | string,
  options: Brc14FormatOptions & { from: Brc14Format; to: 'binary' },
): Uint8Array;
export declare function convertScriptFormat(
  input: Uint8Array | string,
  options: Brc14FormatOptions & { from: Brc14Format; to: 'hex' | 'asm' | 'sasm' },
): string;

export type Brc106Era = 'legacy' | 'chronicles';
export type Brc106OpcodeStatus = 'valid' | 'disabled-in-legacy' | 'reserved' | 'pseudo' | 'invalid' | 'unknown';
export declare const BRC106_ERAS: readonly Brc106Era[];
export declare function getOpcodeInfo(
  opcode: number,
  options?: Brc14FormatOptions & { era?: Brc106Era },
): { opcodeStatus: Brc106OpcodeStatus; statusCode: number; word: string | null };
export declare function isOpcodeValidInEra(
  opcode: number,
  era?: Brc106Era,
  options?: Brc14FormatOptions,
): boolean;
export declare function assembleBasm(
  source: string,
  bindings?: Record<string, Uint8Array>,
  options?: Brc14FormatOptions & { split?: false },
): Uint8Array;
export declare function assembleBasm(
  source: string,
  bindings: Record<string, Uint8Array> | undefined,
  options: Brc14FormatOptions & { split: true },
): { unlock: Uint8Array; lock: Uint8Array };
export declare function assembleBasmFile(
  filePath: string,
  bindings?: Record<string, Uint8Array>,
  options?: Brc14FormatOptions & { split?: boolean; allowAnyExtension?: boolean },
): Uint8Array | { unlock: Uint8Array; lock: Uint8Array };

/** BRC-18 False Return (`OP_FALSE OP_RETURN <data>...`) and BRC-19 True Return (`OP_TRUE OP_RETURN <data>...`, >= 1 satoshi). */
export declare function encodeFalseReturn(fields: Uint8Array[], options?: Brc14FormatOptions): Uint8Array;
export declare function decodeFalseReturn(script: Uint8Array, options?: Brc14FormatOptions): Uint8Array[];
export declare function encodeTrueReturn(fields: Uint8Array[], options?: Brc14FormatOptions): Uint8Array;
export declare function decodeTrueReturn(script: Uint8Array, options?: Brc14FormatOptions): Uint8Array[];
export declare function validateTrueReturnOutput(
  satoshis: bigint | number,
  script: Uint8Array,
  options?: Brc14FormatOptions,
): Uint8Array[];

/** BRC-48 Pay to Push Drop locking/unlocking templates & >= 1 satoshi output validator. */
export declare function encodePushDropLock(
  publicKey: Uint8Array,
  fields: Uint8Array[],
  options?: Brc14FormatOptions,
): Uint8Array;
export declare function decodePushDropLock(
  script: Uint8Array,
  options?: Brc14FormatOptions,
): { publicKey: Uint8Array; fields: Uint8Array[] };
export declare function validatePushDropOutput(
  satoshis: bigint | number,
  script: Uint8Array,
  options?: Brc14FormatOptions,
): { publicKey: Uint8Array; fields: Uint8Array[] };
export declare function encodePushDropUnlock(
  derSignature: Uint8Array,
  sighashType?: number,
  options?: Brc14FormatOptions,
): Uint8Array;
export declare function decodePushDropUnlock(
  script: Uint8Array,
  options?: Brc14FormatOptions,
): { sighashType: number; signature: Uint8Array };
export declare function signPushDropInput(
  params: {
    rawTx: Uint8Array;
    inputIndex: number;
    sourceSatoshis: bigint | number;
    lockingScript: Uint8Array;
    sighashScope?: number;
    signDigest: (digest: Uint8Array) => Uint8Array | Promise<Uint8Array>;
  },
  options?: Brc14FormatOptions,
): Promise<{
  unlockingScript: Uint8Array;
  digest: Uint8Array;
  signature: Uint8Array;
  sighashType: number;
  publicKey: Uint8Array;
  fields: Uint8Array[];
}>;

/** BRC-36 portable outpoint & BRC-37 basket/customInstructions codecs and verifiers. */
export interface WalletBrc36Record {
  /** 32-byte TXID in internal (wire) byte order. */
  txid: Uint8Array;
  vout: number;
  satoshis: bigint | number;
  lockingScript?: Uint8Array | null;
  tx: Uint8Array;
}
export interface WalletBrc36Decoded {
  txid: Uint8Array;
  vout: number;
  satoshis: bigint;
  lockingScript: Uint8Array | null;
  tx: Uint8Array;
}
export interface WalletBrc36Verified {
  txid: Uint8Array;
  vout: number;
  satoshis: bigint;
  lockingScript: Uint8Array;
}
export interface WalletBrc37Record extends WalletBrc36Record {
  basket: string;
  customInstructions?: string | null;
}
export interface WalletBrc37Decoded extends WalletBrc36Decoded {
  basket: string;
  customInstructions: string | null;
}
export interface WalletBrc37Verified extends WalletBrc36Verified {
  basket: string;
  customInstructions: string | null;
}
export declare function encodeBrc36Binary(record: WalletBrc36Record, options?: Brc14FormatOptions): Uint8Array;
export declare function decodeBrc36Binary(bytes: Uint8Array, options?: Brc14FormatOptions): WalletBrc36Decoded;
export declare function encodeBrc36Json(record: WalletBrc36Record, options?: Brc14FormatOptions): string;
export declare function decodeBrc36Json(json: string | Uint8Array, options?: Brc14FormatOptions): WalletBrc36Decoded;
export declare function validateBrc36Structure(record: WalletBrc36Record, options?: Brc14FormatOptions): WalletBrc36Verified;
export declare function verifyBrc36Binary(bytes: Uint8Array, spvOptions: Record<string, unknown>, options?: Brc14FormatOptions): WalletBrc36Verified;
export declare function verifyBrc36Json(json: string | Uint8Array, spvOptions: Record<string, unknown>, options?: Brc14FormatOptions): WalletBrc36Verified;
export declare function encodeBrc37Json(record: WalletBrc37Record, options?: Brc14FormatOptions): string;
export declare function decodeBrc37Json(json: string | Uint8Array, options?: Brc14FormatOptions): WalletBrc37Decoded;
export declare function verifyBrc37Json(json: string | Uint8Array, spvOptions: Record<string, unknown>, options?: Brc14FormatOptions): WalletBrc37Verified;


// BRC-30, BRC-45, BRC-158, BRC-233
export interface WalletEfSourceOutput {
  satoshis: bigint;
  lockingScript: Uint8Array;
}
export interface WalletEfDecoded {
  txid: Uint8Array;
  rawTx: Uint8Array;
  sources: WalletEfSourceOutput[];
}
export interface WalletEfValidated {
  txid: Uint8Array;
  inputTotal: bigint;
  outputTotal: bigint;
  fee: bigint;
  inputCount: number;
  outputCount: number;
}
export interface WalletUtxoTokenTransferVerified {
  tokenTxid: Uint8Array;
  tokenVout: number;
  spentSatoshis: bigint;
  spendingTxid: Uint8Array;
  outputCount: number;
  fee: bigint;
}
export declare function isExtendedFormatTransaction(bytes: Uint8Array, options?: Brc14FormatOptions): boolean;
export declare function encodeExtendedTransaction(rawTx: Uint8Array, sources: WalletEfSourceOutput[], options?: Brc14FormatOptions): Uint8Array;
export declare function decodeExtendedTransaction(efBytes: Uint8Array, options?: Brc14FormatOptions): WalletEfDecoded;
export declare function validateExtendedTransactionOffline(efBytes: Uint8Array, scriptOptions?: Record<string, unknown>, options?: Brc14FormatOptions): WalletEfValidated;
export declare function verifyExtendedTransactionAgainstBeef(efBytes: Uint8Array, beefBytes: Uint8Array, spvOptions?: Record<string, unknown>, options?: Brc14FormatOptions): WalletEfValidated;
export declare function verifyUtxoTokenTransfer(args: Record<string, unknown>, options?: Brc14FormatOptions): WalletUtxoTokenTransferVerified;
export declare function isOutpointBeef(bytes: Uint8Array, options?: Brc14FormatOptions): boolean;
export declare function encodeOutpointBeef(txid: Uint8Array, vout: number, beefBytes: Uint8Array, options?: Brc14FormatOptions): Uint8Array;
export declare function decodeOutpointBeef(bytes: Uint8Array, options?: Brc14FormatOptions): { txid: Uint8Array; vout: number; bodyVersion: 1 | 2; beef: Uint8Array };
export declare function verifyOutpointBeef(bytes: Uint8Array, spvOptions?: Record<string, unknown>, options?: Brc14FormatOptions): { txid: Uint8Array; vout: number; satoshis: bigint; lockingScript: Uint8Array };
export declare function encodeSubjectBeef(txid: Uint8Array, beefV2Bytes: Uint8Array, options?: Brc14FormatOptions): Uint8Array;
export declare function decodeSubjectBeef(bytes: Uint8Array, options?: Brc14FormatOptions): { txid: Uint8Array; bodyVersion: 2; beef: Uint8Array };
export declare function verifySubjectBeef(bytes: Uint8Array, spvOptions?: Record<string, unknown>, options?: Brc14FormatOptions): { txid: Uint8Array; rawTx: Uint8Array };

// BRC-98, BRC-99, BRC-65, BRC-111
export declare function normalizeActionLabel(label: string | Uint8Array): string;
export declare function classifyPScheme(namespace: 'protocol' | 'basket' | 'label', raw: string | Uint8Array): Record<string, unknown>;
export declare function parseBrc98Invoice(raw: string | Uint8Array): { level: number; schemeId: string; remainder: string; keyId: string };
export declare function evaluatePProtocol(args: Record<string, unknown>): Record<string, unknown>;
export declare function evaluatePBasket(args: Record<string, unknown>): Record<string, unknown>;
export declare function evaluatePLabel(args: Record<string, unknown>): Record<string, unknown>;
export declare function applyPLabelQuery(args: Record<string, unknown>): Array<Record<string, unknown>>;
export declare function queryActionsWithPLabels(args?: Record<string, unknown>): {
  total: number;
  needsPrompt: boolean;
  hasTimeFilter: boolean;
  rows: Array<Record<string, unknown>>;
};

// Spine F Wave 3: Wallet-to-App Substrates (BRC-5, BRC-6, BRC-7, BRC-56)
export declare const BRC5_DEFAULT_BINARY_PORT: 3301;
export declare const BRC5_DEFAULT_JSON_PORT: 3321;
export declare const BRC5_SECURE_JSON_PORT: 2121;
export declare function createBrc5JsonHandler(options: {
  dispatch: (method: string, args: Record<string, unknown>, originator: string) => Promise<unknown> | unknown;
  allowMissingOrigin?: boolean;
  checkOrigin?: ((origin: string) => boolean) | null;
  maxBodyBytes?: number;
}): (req: unknown, res: unknown) => Promise<void>;
export declare function createBrc5JsonServer(options: {
  dispatch: (method: string, args: Record<string, unknown>, originator: string) => Promise<unknown> | unknown;
  host?: string;
  port?: number;
  allowMissingOrigin?: boolean;
  checkOrigin?: ((origin: string) => boolean) | null;
}): {
  server: unknown;
  start(): Promise<{ host: string; port: number; baseUrl: string }>;
  close(): Promise<void>;
};
export declare function createBrc5JsonClient(options?: {
  baseUrl?: string;
  origin?: string;
  originator?: string;
  fetchImpl?: typeof fetch;
}): {
  baseUrl: string;
  call(method: string, args?: Record<string, unknown>): Promise<Record<string, unknown>>;
};
export declare function createBrc5BinaryClient(options?: {
  baseUrl?: string;
  origin?: string;
  fetchImpl?: typeof fetch;
}): {
  baseUrl: string;
  callRaw(method: string, bodyBytes?: Uint8Array): Promise<Uint8Array>;
};
export declare function createBrc6XdmWalletHandler(options: {
  dispatch: (method: string, params: Record<string, unknown>, origin: string) => Promise<unknown> | unknown;
  allowedOrigins?: ((origin: string) => boolean) | null;
}): (event: { data?: Record<string, unknown>; isTrusted?: boolean; origin?: string; source?: { postMessage(msg: unknown, targetOrigin: string): void } }) => Promise<Record<string, unknown>>;
export declare function createBrc6XdmAppClient(options: {
  postMessage: (msg: unknown, targetOrigin: string) => void;
  addListener: (fn: (event: unknown) => void) => void;
  removeListener: (fn: (event: unknown) => void) => void;
  targetOrigin?: string;
  idGenerator?: () => string;
}): {
  invoke(call: string, params?: Record<string, unknown>): Promise<unknown>;
};
export declare const BRC7_CWI_METHODS: readonly string[];
export declare function invokeBrc7WindowCall(options: {
  method: string;
  params?: unknown;
  authenticated?: boolean;
  dispatch: (method: string, params: Record<string, unknown>) => Promise<unknown> | unknown;
}): Promise<unknown>;
export declare function createBrc7WindowCwi(options: {
  dispatch: (method: string, params: Record<string, unknown>) => Promise<unknown> | unknown;
  isAuthenticated: boolean | (() => boolean);
}): Readonly<Record<string, (params?: Record<string, unknown>) => Promise<unknown>>>;

// Spine F Wave 4: Capability Manifest (BRC-179), Agent Spend Policy (BRC-181),
// Agent Allowances (BRC-204), Wallet Discovery & Encrypted Mobile (BRC-185)
export declare const BRC100_ALL_METHODS: readonly string[];
export declare class CapabilityDeniedError extends Error {
  readonly code: 'ERR_CAPABILITY_DENIED';
  readonly decision: string;
  readonly capabilityId: string;
  readonly fingerprint: string;
}
export declare function createCapabilityEnforcer(options: {
  manifest: Record<string, unknown>;
  pinnedFingerprint?: string | null;
  overlay?: Array<{ id: string; allowed: boolean | null }> | null;
}): {
  readonly schemaVersion: string;
  readonly fingerprint: string;
  readonly canonicalPreimage: string;
  decide(capabilityId: string): { decision: string; allowed: boolean; capabilityId: string; fingerprint: string };
  assertAllowed(capabilityId: string): { decision: string; allowed: boolean; capabilityId: string; fingerprint: string };
  applyOverlay(overlays: Array<{ id: string; allowed: boolean | null }>): { fingerprint: string; canonicalPreimage: string };
};
export declare function wrapWalletWithCapabilityManifest(
  wallet: Record<string, (...args: unknown[]) => unknown>,
  enforcer: ReturnType<typeof createCapabilityEnforcer>,
  options?: { product?: string; surface?: string; resolveCapabilityId?: ((method: string, args: unknown[]) => string) | null },
): Readonly<Record<string, (...args: unknown[]) => Promise<unknown>>>;
export declare class AgentSpendError extends Error {
  readonly code: string;
  readonly details: Record<string, unknown>;
}
export declare function createAgentTokenRegistry(options?: { nowFn?: () => bigint | number }): {
  issue(params: { accountId: bigint | number }): { tokenId: string; token: string };
  verify(rawToken: string): { valid: boolean; tokenId?: string; accountId?: bigint; reason?: string };
  revoke(tokenId: string): boolean;
};
export declare function createAgentSpendController(options: Record<string, unknown>): {
  readonly ledger: Record<string, unknown>;
  readonly currentRevision: Record<string, unknown> | null;
  updatePolicy(params: Record<string, unknown>): Promise<Record<string, unknown>>;
  checkChildDelegation(params: Record<string, unknown>): Record<string, unknown>;
  executeAction(params: Record<string, unknown>): Promise<Record<string, unknown>>;
};
export declare function getBrc204CertTypeHash(): Uint8Array;
export declare function generateBrc204AllowanceId(numBytes?: number): { base64: string; raw: Uint8Array };
export declare function createBrc204AllowanceManager(): Readonly<Record<string, (...args: unknown[]) => unknown>>;
export declare function canonicalizeJcs(value: unknown): string;
export declare function ed25519PublicFromSeed(seed32: Uint8Array): Uint8Array;
export declare function signBrc185DescriptorProof(params: {
  seed32: Uint8Array;
  origin: string;
  challenge: string;
  descriptor: Record<string, unknown>;
}): { jcsUtf8: string; preimage: Uint8Array; signatureBase64url: string; publicKey: Uint8Array };
export declare function verifyBrc185DescriptorProof(params: {
  publicKey32: Uint8Array;
  origin: string;
  challenge: string;
  descriptor: Record<string, unknown>;
  signatureBase64url: string;
}): boolean;
export declare function createBrc185DiscoveryController(): Readonly<Record<string, (...args: unknown[]) => unknown>>;
export declare function createBrc185LoopbackServer(options: Record<string, unknown>): Readonly<Record<string, unknown>>;
export declare function createBrc185MobileSession(options: Record<string, unknown>): Readonly<Record<string, unknown>>;

// Spine F Wave 5: Vault Sub-Accounts (BRC-208), Vault Account Holding (BRC-249),
// Wallet-Native ECPM (BRC-229), Wallet-Native Rabin Signatures (BRC-206)
export declare function createBrc208VaultManager(options: {
  derivation: 'profile' | 'self-child';
  entropy?: Uint8Array | null;
  seed?: Uint8Array | null;
  rootKey?: Uint8Array | null;
}): Readonly<Record<string, unknown>>;
export declare function resolveBrc208Restore(
  readings: Array<{ derivation: 'profile' | 'self-child'; hasLocalState?: boolean; isDefault?: boolean; probe: 'used' | 'unused' | 'source-error' }>,
): { status: 'ok'; outcome: 'open'; derivation: 'profile' | 'self-child'; fromLocal: boolean } | { status: 'ok'; outcome: 'retry-required' };
export declare function createBrc249HoldingManager(options: Record<string, unknown>): Readonly<Record<string, unknown>>;
export declare function createBrc229EcpmModule(options: Record<string, unknown>): Readonly<Record<string, unknown>>;
export declare function createBrc206RabinModule(options: Record<string, unknown>): Readonly<Record<string, unknown>>;
export declare function verifyRabinSignature(params: {
  bits: 2048 | 3072 | 4096;
  message: Uint8Array | string;
  keyResult: Uint8Array;
  signResult: Uint8Array;
}): { status: string; valid?: boolean };

// Spine G Wave 1: BRC-105 HTTP Service Monetization, BRC-68 Trust Anchors, BRC-33 PeerServ Relay
export declare function createBrc105PaymentServer(options: Record<string, unknown>): Readonly<Record<string, unknown>>;
export declare function createBrc105PaymentClient(options: Record<string, unknown>): Readonly<Record<string, unknown>>;
export declare function validateBrc68ManifestUrl(url: string): { status: string };
export declare function parseBrc68Manifest(json: string, opts?: { allowLegacyBabbage?: boolean; requireHttpsIcon?: boolean }): Record<string, unknown>;
export declare function createBrc68TrustResolver(options?: Record<string, unknown>): Readonly<Record<string, unknown>>;
export declare function validateBrc33EndpointUrl(url: string): { status: string; endpoint?: string };
export declare function createBrc33PeerServRelay(options?: { initialState?: Uint8Array }): Readonly<Record<string, unknown>>;
export declare function createBrc33PeerServClient(options: Record<string, unknown>): Readonly<Record<string, unknown>>;
