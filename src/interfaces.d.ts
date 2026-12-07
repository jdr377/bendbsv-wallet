import type { SpvOptions, WalletState, AdapterEvent } from '@bendbsv/core/wallet';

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
}

export interface WalletStore {
  load(): Promise<StoreSnapshot> | StoreSnapshot;
  commitCas(
    expectedVersion: number,
    nextStateBytes: Uint8Array,
    newOutboxEntries?: Omit<OutboxEntry, 'id' | 'delivered'>[],
  ): Promise<number> | number;
  markDelivered(outboxId: number): Promise<void> | void;
}

export interface SignInputRequest {
  draftTx: Uint8Array;
  inputIndex: number;
  sourceSatoshis: bigint;
  sourceLockingScript: Uint8Array;
  expectedRecipientScript?: Uint8Array;
  expectedRecipientSatoshis?: bigint;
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
  signMessage(options: { message: Uint8Array | string; verifierPub?: Uint8Array | null; keyId: Uint8Array }): Uint8Array;
  verifyMessage(options: { envelope: Uint8Array; message: Uint8Array | string }): Uint8Array;
  encryptMessage(options: { recipientPub: Uint8Array; keyId: Uint8Array; iv: Uint8Array; plaintext: Uint8Array | string }): Uint8Array;
  decryptMessage(envelope: Uint8Array): { senderPub: Uint8Array; plaintext: Uint8Array };
  /**
   * Optional local-custody private key for BRC-29 internalizeAction.
   * Delegated / companion signers may omit this or delegate internalization.
   */
  internalizeWithPrivateKey?(
    fn: (walletPriv: Uint8Array) => unknown,
  ): unknown;
}

export interface ChainProvider {
  getSpvOptions(mode: 'beef' | 'atomic'): Promise<SpvOptions> | SpvOptions;
  getInputBeef(txidHex: string): Promise<Uint8Array | null> | Uint8Array | null;
  broadcast(txidHex: string, signedTx: Uint8Array): Promise<{ accepted: boolean; txidHex: string }> | { accepted: boolean; txidHex: string };
}

export interface ApprovalRequest {
  origin: string;
  action: 'listOutputs' | 'createPayment' | 'abortAction' | 'internalize' | 'signMessage' | 'encryptMessage';
  basket?: string | null;
  satoshis?: bigint;
}

export interface ApprovalPolicy {
  authorize(request: ApprovalRequest): Promise<'authorized' | 'prompt-required' | 'denied'> | ('authorized' | 'prompt-required' | 'denied');
}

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

export declare class WalletRuntime {
  constructor(options: {
    store: WalletStore;
    keys: KeyProvider;
    chain: ChainProvider;
    approval?: ApprovalPolicy;
    entropy?: EntropyProvider;
    defaultOrigin?: string;
  });
  getIdentityKey(): Uint8Array;
  getFundingKey(): Uint8Array;
  getCapabilities(): Promise<Record<string, unknown>>;
  sendBrc29Payment(options: {
    reference?: string;
    recipientPub: Uint8Array;
    amountSatoshis: bigint;
    satPerKb?: number;
    derivationPrefix?: string;
    derivationSuffix?: string;
    changeBasket?: string;
    origin?: string;
    autoBroadcast?: boolean;
  }): Promise<{
    txid: Uint8Array;
    txidHex: string;
    fee: bigint;
    signedTx: Uint8Array;
    derivationPrefix: string;
    derivationSuffix: string;
    senderIdentityKey: Uint8Array;
    events: AdapterEvent[];
  }>;
  drainOutbox(): Promise<OutboxEntry[]>;
  receiveBrc29Payment(options: {
    atomicBeef: Uint8Array;
    derivationPrefix: string;
    derivationSuffix: string;
    senderIdentityKey: Uint8Array;
    basketInsertions?: Array<{
      outputIndex: number;
      basket: string;
      customInstructions?: string | null;
      tags?: string[];
    }>;
    origin?: string;
  }): Promise<{ txid: Uint8Array; txidHex: string; events: AdapterEvent[] }>;
  abortPendingAction(reference: string, origin?: string): Promise<WalletState>;
  listOutputs(options?: {
    basket?: string | null;
    tags?: string[];
    tagMode?: 'any' | 'all';
    limit?: number;
    offset?: number;
    origin?: string;
  }): Promise<{ total: number; satoshis: bigint; rows: Array<Record<string, unknown>> }>;
  getBalance(basket?: string | null, origin?: string): Promise<bigint>;
  signMessage(options: { message: Uint8Array | string; verifierPub?: Uint8Array | null; origin?: string }): Promise<Uint8Array>;
  verifyMessage(options: { envelope: Uint8Array; message: Uint8Array | string }): Uint8Array;
  encryptMessage(options: { recipientPub: Uint8Array; plaintext: Uint8Array | string; origin?: string }): Promise<Uint8Array>;
  decryptMessage(envelope: Uint8Array): { senderPub: Uint8Array; plaintext: Uint8Array };
}
