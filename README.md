# @bendbsv/wallet-kit — Reference Wallet Runtime & Host Adapters

A modular, zero-third-party-dependency **Wallet Runtime** (Layer 3) and swappable **Host Adapters & Recipes** (Layer 4) built on top of installed [`@bendbsv/core`](https://github.com/jdr377/bendbsv) and `libbendbsv` release artifacts.

> **One verified set of BRC rules, assembled into any kind of wallet.**
> `@bendbsv/core` / `libbendbsv` own all deterministic BRC protocol rules, cryptography, Script verification, SPV, and scoped `WST1` transitions. This kit supplies the swappable host lego blocks — storage, custody, approvals, networking, and entropy — with working recipes for **Node/Linux desktop**, **browser extensions**, **companion hardware signers**, and **native C99 desktop shells**.

## Architecture (Lego Blocks)

| Seam | Interface | Included Adapters |
|---|---|---|
| **Storage (Atomic CAS + Outbox)** | `WalletStore` | `MemoryCasStore`, `FileCasStore` (`temp + fsync + rename`), `IndexedDbCasStore` (browser/extension) |
| **Custody (BRC-42/43 + Spend-Bound Sign)** | `KeyProvider` | `createLocalKeyProvider`, `createCompanionSignerDevice` + `createDelegatedKeyProvider` (never exports root keys; verifies wire tx outputs & fee cap on-device) |
| **Chain & Broadcast** | `ChainProvider` | `MemoryChainProvider` (with fault injection), `ArcHttpChainProvider` (zero-dep `fetch()`) |
| **Permissions** | `ApprovalPolicy` | `createApprovalPolicy` (originator-scoped allowlist, basket blocklist, spend threshold, interactive prompt hook, deny-by-default) |
| **Entropy** | `EntropyProvider` | `webCryptoEntropy` (`crypto.getRandomValues`), `deterministicEntropy` (tests only) |

## Quickstart (JS / TS)

Install the packaged `@bendbsv/core` release tarball (zero transitive dependencies):

```sh
npm install /path/to/bendbsv-core-2.0.0.tgz
npm test
```

### Live Browser Wallet Workbench (0 Bundler, 0 Third-Party Deps)

Experience BendBSV running 100% client-side in your browser with real `IndexedDB` persistence, `WebCrypto` CSPRNG, live BIP-39/BRC-75 key generation, two-wallet BRC-29 payments with Atomic BEEF SPV + Script verification, companion hardware signer modal, and BRC-77/78 messaging:

```sh
npm run demo
# or: bun demo/server.mjs
# open http://127.0.0.1:4173/
```

### Pick a Recipe

- **Node / Linux Desktop:** `createNodeDesktopWallet({ dataDir, identityPriv, chain })`
- **Browser Extension:** `createBrowserExtensionWallet({ indexedDB, identityPriv, chain, allowedOrigins, onPrompt })`
- **Companion Hardware Signer:** `createCompanionHostWallet({ device, store, chain })` paired with `createCompanionSignerDevice({ identityPriv, maxFeeSatoshis, confirmSpend })`

## Native C99 Desktop Shell (`native-c/`)

See [native-c/README.md](native-c/README.md) for the pure C99 reference wallet shell using Wave 4's persistent `bendbsv_session` API and an atomic POSIX CAS file store against an installed `libbendbsv` release archive.

## Capability Disclosure & Host Assumptions

This kit inherits all protocol guarantees, resource bounds, and target limits from the installed `@bendbsv/core/capabilities.json` / `libbendbsv` release. Callers choosing custom adapters remain responsible for authenticated block-header anchors, CSPRNG entropy, secure key storage, and backup/recovery UX.


## Local mainnet header archive

`node scripts/sync_headers.mjs --dir <archive-directory> --peer http://127.0.0.1:18080/1sat` starts from the built-in Genesis header and resumes at the last committed height. The Workbench's **Sync Genesis headers** button does the same against its 1Sat proxy, with its binary records in IndexedDB. Pause preserves committed ranges.

Each wallet makes one request at a time, with at least one second between request starts by default. The self-hosted range route accepts up to 2,000 requested 80-byte headers per download. Bend verifies those bytes in its smaller ABI batches. The downloader honors `Retry-After` and uses capped exponential backoff with jitter for transient failures. Catch-up belongs on a bulk-capable peer. The per-height WhatsOnChain fallback is for point lookups and short windows.

Node and the native C tool share the BHA2 binary archive. Each immutable generation stores the start height, record count, internal-order tip hash, 256-bit chainwork, contiguous raw headers, and Bend's difficulty state for the segment tip. Genesis uses the existing BHA1 frame. Legacy BHA1 ranges are read and replayed before their work enters live validation. A winning fork starts from the verified state at its common ancestor and publishes the replacement headers and state in one generation.

Use `--native-archive <absolute header_archive path> --native-worker <absolute bendbsv-worker path>` with the downloader to have the native C process verify and publish each update. The JS side checks that the native generation's tip and work agree. The native `audit` command replays expected BSV mainnet difficulty, proof of work and cumulative work from Genesis using bounded Bend batches. It compares the resulting tip and work at each retained segment boundary.

Live appends and reorgs verify expected BSV mainnet difficulty in both implementations. Run the native `audit` to replay the whole snapshot from Genesis. Genesis-backed IndexedDB stores commit the same Bend state with canonical headers and the tip in one transaction. On upgrade they replay existing records once, and later opens resume from the stored state.

The Agent Wallet uses a Genesis archive for new wallets. Pass `--header-archive <directory>` to reuse a synced archive from either writer. Existing wallets with `headers.json` continue using that explicitly anchored store until pointed at an archive. Use a Bend core build that exports `headerChainVerifyMainnetBatch`.

## Multi-input payments

The runtime supplies eligible wallet outputs to Bend's coin selector, signs the selected inputs in Bend's transaction order with their registered derivations, and asks Bend to verify merged funding BEEF and reserve the draft inputs. Peer-backed spending uses verified pending ancestry by default. Pass `allowUnconfirmed: false` for mined funding only. Bend needs trusted canonical headers at the proof heights in the transaction's BEEF package. A verified checkpoint-backed header store can supply them, and a full local archive makes every verified height available. The CLI uses the configured header store for sends. Use `sync` to update the full archive or `send <address> <satoshis> --sync-headers` to sync before sending.

`getBalanceBreakdown()` reports available `confirmed`, `pending`, and `total` amounts. A tracked output without a current canonical funding proof contributes to pending and still needs valid funding evidence before spending. Bend records any mined spender that actually consumes a tracked input. On a reorg the wallet removes detached evidence and retains local reservations and signed spends. Indexer reports can hold sends and retries while their proofs are unavailable.

`sweep({ address })` sends the eligible wallet balance to a P2PKH address. `split({ outpoint, count })` divides one input across fresh wallet addresses, with any remainder assigned one satoshi at a time to the first outputs. `consolidate()` combines at least two outputs into one fresh wallet address. Bend calculates the fee and output values. Sweep and consolidation accept an optional source basket. The CLI exposes the same three commands. Each transaction is subject to the consumer's 64-input and 64-output limits.

For a finite protected payment, start an authoritative monitor with `startProtectedPaymentMonitor()`, then call `createProtectedPayment({ address, amountSatoshis, label, reference })`. Keep the wallet CAS store in the private wallet backup so the monitor can resume using the exact signed transactions and deadline. The key-derivation backup export omits these records and signed transactions. Call `abortProtectedPayment(reference)` for early revocation if processor and anchor status permit it. This adapter covers a single finite P2PKH root. Batch graphs, indefinite `never` policies, and wallet-side root `sendWith` publication require separate support.

For two-phase signing of the same finite single-anchor payment, call `prepareProtectedPayment()` with the same payment options. The returned draft has an empty unlocking script. The anchor and absolute deadline are already recorded. Call `signProtectedPayment({ reference })` to complete it, including after wallet restart. The wallet releases the signed transaction and Atomic BEEF without publishing it. At expiry or early cancellation, a still-unreleased and unspent anchor returns to the default basket. This path supports one wallet-controlled P2PKH input. Caller-supplied inputs and protected batch children require further support.
