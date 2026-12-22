# @bendbsv/wallet-kit â€” Reference Wallet Runtime & Host Adapters

A modular, zero-third-party-dependency **Wallet Runtime** (Layer 3) and swappable **Host Adapters & Recipes** (Layer 4) built on top of installed [`@bendbsv/core`](https://github.com/jdr377/bendbsv) and `libbendbsv` release artifacts.

> **One verified set of BRC rules, assembled into any kind of wallet.**
> `@bendbsv/core` / `libbendbsv` own all deterministic BRC protocol rules, cryptography, Script verification, SPV, and scoped `WST1` transitions. This kit supplies the swappable host lego blocks â€” storage, custody, approvals, networking, and entropy â€” with working recipes for **Node/Linux desktop**, **browser extensions**, **companion hardware signers**, and **native C99 desktop shells**.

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

BRC-157 requires a core package that exports `brc157SeedFromMnemonic` from
`@bendbsv/core/consumer`. New BRC-157 wallets use 32 bytes of entropy.
Existing shorter mnemonics can be imported when Bend validates the checksum
and the underlying entropy. Older core builds return an unsupported error
for this scheme.

### BRC-52 certificates

`WalletRuntime` and the desktop and browser recipes accept a
`certificatePolicy`. The host authorizes the actual origin, operation and
scope through this policy and ordinary wallet approval. For proof requests the
scope includes the exact certificate identity, selected field names and
verifier. Direct acquisition also requires an authenticated master-keyring
revealer. Issuance requires a transport callback that authenticates the issuer
for the current response. Both acquisition and disclosure use a current signed
outpoint observation from the host's trusted source. The wallet uses Bend to
validate certificate bytes and for keyring operations.

The runtime atomically stores the signed BRC-52 binary, encrypted master
envelope and authenticated revealer in the wallet store. The public results
include `certificateBinary` alongside the BRC-100 structured record. Preserve
the binary when exchanging certificates with an issuer that uses a different
field order. Only verifier-encrypted wraps for authorized fields leave custody.
An identical direct acquisition is idempotent. A storage conflict retries
persistence without another issuer request.

The extension dispatcher supports the same four methods when the wallet has a
certificate policy. The stock extension requires host configuration for
authentication and revocation. Requires a core build with the `certificates`
wallet export.

With that core package installed, run the offline lifecycle test with the
independent oracle from the paired core checkout:

```sh
node test/test_certificates.mjs ../bendbsv/conformance/consumer-artifacts/certificate_oracle.mjs
```

### Live Browser Wallet Workbench (0 Bundler, 0 Third-Party Deps)

Experience BendBSV running 100% client-side in your browser with real `IndexedDB` persistence, `WebCrypto` CSPRNG, live BIP-39/BRC-75 key generation, two-wallet BRC-29 payments with Atomic BEEF SPV + Script verification, companion hardware signer modal, and BRC-77/78 messaging:

```sh
npm run demo
# or: bun demo/server.mjs
# open http://127.0.0.1:4173/
```

The **Receive wallet** panel uses a BRC-75 wallet opened from its recovery phrase and a separate IndexedDB wallet store. Keep the phrase separately. The downloadable backup contains address and recovery metadata. Start or stop polling against the verified IndexedDB archive, allocate receive addresses, scan retired addresses, or recover into a fresh wallet with the matching phrase and optional backup. Bulk header download remains available in the network panel.

### Pick a Recipe

- **Node / Linux Desktop:** `createNodeDesktopWallet({ dataDir, identityPriv, chain })`
- **Chrome Extension:** Build the isolated BRC-100 browser wallet with `npm run build:extension`. See [extension/README.md](extension/README.md) for WalletClient usage and supported calls.
- **Browser Extension Recipe:** `createBrowserExtensionWallet({ indexedDB, identityPriv, chain, allowedOrigins, onPrompt })`
- **Companion Hardware Signer:** `createCompanionHostWallet({ device, store, chain })` paired with `createCompanionSignerDevice({ identityPriv, maxFeeSatoshis, confirmSpend })`

## Native C99 Desktop Shell (`native-c/`)

See [native-c/README.md](native-c/README.md) for the pure C99 reference wallet shell using Wave 4's persistent `bendbsv_session` API and an atomic POSIX CAS file store against an installed `libbendbsv` release archive. The native build also includes a [loopback BRC-100 endpoint](native-c/README.md#local-brc-100-endpoint) for dApp authentication, wallet identity and verified header reads.

## Capability Disclosure & Host Assumptions

This kit inherits all protocol guarantees, resource bounds, and target limits from the installed `@bendbsv/core/capabilities.json` / `libbendbsv` release. Callers choosing custom adapters remain responsible for authenticated block-header anchors, CSPRNG entropy, secure key storage, and backup/recovery UX.

### Local Store & Platform Limits

- **Installed core verification:** `npm run check:core` verifies every file under `node_modules/@bendbsv/core` against [`core-package-pin.json`](core-package-pin.json). `npm run test:installed` runs the pin check, core wallet tests (including approval and BRC-16 address controls), and the consolidated BRC-155 receive/store/gap suites offline without any patch loader.
- **`FileCasStore` writer exclusion:** Single-writer exclusion uses a permanent `<store>.lockdb` SQLite sidecar (`BEGIN EXCLUSIVE`, kernel-arbitrated POSIX `fcntl` on Linux/macOS and `LockFileEx` on Windows). It requires Node with `node:sqlite` (`>= 22.5`; exercised on Node `22.23.5` on Linux/WSL2 and Windows/NTFS). Hosts without `node:sqlite` fail closed with `STORE_LOCK_UNSUPPORTED` rather than falling back to an unaware lock scheme.
- **Supported deployment topology:** One local wallet directory on a local filesystem, one durable writer process at a time. Shared network filesystems (NFS/SMB) and cross-device writers sharing one identity are unsupported.
- **Crash and corrupt-lock recovery:** Process death (`SIGKILL` / abrupt exit) releases the kernel lock automatically. A corrupt `<store>.lockdb` fails closed with its bytes untouched; offline manual recovery requires stopping all writers, confirming none are live, and removing `<store>.lockdb` (and any SQLite sidecars).
- **Acceptance scope boundary:** Current acceptance is **offline installed acceptance only**. No power-loss durability claim, live-wallet / mainnet broadcast claim, or browser production qualification claim is made.


## Local mainnet header archive

`node scripts/sync_headers.mjs --dir <archive-directory> --peer http://127.0.0.1:18080/1sat` starts from the built-in Genesis header and resumes at the last committed height. The Workbench's **Sync Genesis headers** button does the same against its 1Sat proxy, with its binary records in IndexedDB. Pause preserves committed ranges.

Each wallet makes one request at a time, with at least one second between request starts by default. The self-hosted range route accepts up to 2,000 requested 80-byte headers per download. Bend verifies those bytes in its smaller ABI batches. The downloader honors `Retry-After` and uses capped exponential backoff with jitter for transient failures. Catch-up belongs on a bulk-capable peer. The per-height WhatsOnChain fallback is for point lookups and short windows.

Node and the native C tool share the BHA2 binary archive. Each immutable generation stores the start height, record count, internal-order tip hash, 256-bit chainwork, contiguous raw headers, and Bend's difficulty state for the segment tip. Genesis uses the existing BHA1 frame. Legacy BHA1 ranges are read and replayed before their work enters live validation. A winning fork starts from the verified state at its common ancestor and publishes the replacement headers and state in one generation.

Use `--native-archive <absolute header_archive path> --native-worker <absolute bendbsv-worker path>` with the downloader to have the native C process verify and publish each update. The JS side checks that the native generation's tip and work agree. The native `audit` command replays expected BSV mainnet difficulty, proof of work and cumulative work from Genesis using bounded Bend batches. It compares the resulting tip and work at each retained segment boundary.

Live appends and reorgs verify expected BSV mainnet difficulty in both implementations. Run the native `audit` to replay the whole snapshot from Genesis. Genesis-backed IndexedDB stores commit the same Bend state with canonical headers and the tip in one transaction. On upgrade they replay existing records once, and later opens resume from the stored state.

The Agent Wallet uses a Genesis archive for new wallets. Pass `--header-archive <directory>` to reuse a synced archive from either writer. Existing wallets with `headers.json` continue using that explicitly anchored store until pointed at an archive. Use a Bend core build that exports `headerChainVerifyMainnetBatch`.

## Continuous wallet reconciliation

Call `reconciler.start()` to run a pass immediately and poll again 15 seconds after each successful pass. Set `pollIntervalMs` and `maxBackoffMs` to tune the bounded retry delay. Tip and broadcaster streams wake the same reconciler early. Set `streams: false` to use polling alone. Stream payloads carry no authority over wallet state. Manual and scheduled calls to `reconcileOnce()` share one queue.

`getHealth()` reports lifecycle state, the next poll time, the last successful pass, consecutive failures, and stream subscription errors. A scheduled pass that encounters a header, broadcast, proof, or status error retries with backoff. Await `stop()` to cancel polling, release stream subscriptions, and drain the active pass. The same reconciler can then restart. Reopening with the same persistent stores resumes the verified header archive and pending wallet actions.

### Receive discovery

Continuous passes discover payments to active handed-out addresses. Use `discover()` for a one-off scan (`syncInboundOnce()` remains available). `prune()` checks addresses past their expiry or older than 30 days against a fresh indexer result. It retires empty addresses, including addresses with spent deposits, and keeps addresses with live outputs active. `deepScanRange()` lists retired addresses. Run `deepScan()` explicitly to check them and reactivate addresses with verified deposits. It starts requests at least 250 ms apart by default. Discovery and recovery progress callbacks may be awaited for throttling. Keep callbacks observational while a scan is in progress.

The indexer's hints never credit a deposit. Bend verifies the receipt and the wallet commits its state and seen marker together. A canonical reorg clears the discovery marker for detached deposits. Hosts can call `unsee(index, 'txid.vout')` when their proof monitor knows a receipt must be retried. This clears the marker and reactivates the address. It leaves wallet evidence to Bend. The backup's receive counter lets recovery rebuild every handed-out index, including addresses that are empty at restore time.

## Multi-input payments

The runtime supplies eligible wallet outputs to Bend's coin selector, signs the selected inputs in Bend's transaction order with their registered derivations, and asks Bend to verify merged funding BEEF and reserve the draft inputs. Peer-backed spending uses verified pending ancestry by default. Pass `allowUnconfirmed: false` for mined funding only. Bend needs trusted canonical headers at the proof heights in the transaction's BEEF package. A verified checkpoint-backed header store can supply them, and a full local archive makes every verified height available. The CLI uses the configured header store for sends. Use `sync` to update the full archive or `send <address> <satoshis> --sync-headers` to sync before sending.

`getBalanceBreakdown()` reports available `confirmed`, `pending`, and `total` amounts. A tracked output without a current canonical funding proof contributes to pending and still needs valid funding evidence before spending. Bend records any mined spender that actually consumes a tracked input. On a reorg the wallet removes detached evidence and retains local reservations and signed spends. Indexer reports can hold sends and retries while their proofs are unavailable.

`sweep({ address })` sends the eligible wallet balance to a P2PKH address. `split({ outpoint, count })` divides one input across fresh wallet addresses, with any remainder assigned one satoshi at a time to the first outputs. `consolidate()` combines at least two outputs into one fresh wallet address. Bend calculates the fee and output values. Sweep and consolidation accept an optional source basket. The CLI exposes the same three commands. Each transaction is subject to the consumer's 64-input and 64-output limits.

For a finite protected payment, start an authoritative monitor with `startProtectedPaymentMonitor()`, then call `createProtectedPayment({ address, amountSatoshis, label, reference })`. Call `abortProtectedPayment(reference)` for early revocation if processor and anchor status permit it. Expiry modes are seconds, absolute timestamp and block height.

Use `publishProtectedPayments({ sendWith: [txidHex] })` for explicit publication of a signed root. Set `delayed: true` to queue the intent in the wallet store. When the monitor is ready to submit, Bend rechecks the deadline and fences the anchor against simultaneous reclaim. An uncertain processor response keeps the fence active while the monitor reconciles the same transaction.

For a finite satoshi batch, create the designated P2PKH roots with `batch: true`. Call `retainProtectedBatch({ reference, roots, children, beef })` with the root references, topologically ordered signed P2PKH children and supporting BEEF. Bend checks that child inputs come from the same batch and validates their scripts, values and fees. Call `publishProtectedBatch({ reference, sendWith })` to authorize publication of the named members and their ancestors. Results and exact transaction bytes persist across restart. The batch is a fixed graph of locally registered roots and already signed children. Each root retains its own deadline.

Call `issueProtectedLifecycle({ reference })` to issue and persist an authenticated absolute deadline for a signed root. Custody signs the canonical BRC-177 statement with the reserved child key. Receivers can use the statement as signed policy evidence for the root.

Use `exportBackup({ includeProtectedState: true })` for a private, current backup of the authoritative wallet. It contains exact protected transactions, reclaim signatures, reservations and pending submissions. Quiesce the old wallet and its monitor before transferring authority to an empty store with `restoreBackup()`. The ordinary derivation backup stays private-key-free and excludes these records. Coordinated runtimes must use a common transactional CAS store. Independent directory copies or restored backups each start a separate authority.

For two-phase signing of the same finite single-anchor payment, call `prepareProtectedPayment()` with the same payment options. The returned draft has an empty unlocking script. The anchor and absolute deadline are already recorded. Call `signProtectedPayment({ reference })` to complete it, including after wallet restart. The wallet releases the signed transaction and Atomic BEEF without publishing it. At expiry or early cancellation, a still-unreleased and unspent anchor returns to the default basket. The wallet-controlled P2PKH anchor is input 0. To include external inputs, supply `callerInputs` as an ordered list of `{ txid, vout, unlockingSize }` and `callerBeef` as BEEF for their previous transactions. Bend uses the proved value to reduce the anchor while preserving an economical reclaim. During signing, pass `callerSpends` with each caller input's index and unlocking script. Indices start at 1 in descriptor order. The one-recipient profile rejects surplus that would require change. Reclaim spends only the anchor.

Use `exportProtectedSync({ references })` to encrypt selected finite root records to the current wallet identity. Apply the package with `mergeProtectedSync({ envelope })` on another store for the same identity, network and profile. Quiesce both protected writers before merging and resume one monitor when transferring authority. The merge keeps local chain evidence and unrelated wallet state. It preserves signature exposure, expiry, revocation and uncertain publication, and rejects conflicting protected terms. An exposed anchor unknown to the destination is recorded as spent until local chain evidence settles it. Root sync carries the associated receive and reclaim derivations. When all roots of a retained batch are selected, the package includes its signed children and publication intent. Bend preserves accepted and uncertain outcomes across stale replays. The receiving monitor verifies the saved ancestor closure before submitting queued members.

Independently active protected publishers can share a durable, linearizable `protectedAuthorityStore` passed to each runtime. All publishers for the wallet must use the same authority. Before a protected root, reclaim or child submission, the runtime commits a Bend-authorized attempt in that authority. Roots and reclaims share the same anchor fence. A child claims all of its input outpoints atomically, so a competing child cannot submit against one of those inputs while the exact attempt is pending. A missing processor response keeps the fence held until the exact attempt is reconciled. A later positive processor report can settle it. A terminal rejection tied to the original call lets the authorized retry or reclamation proceed. The authority coordinates protected submissions separately from each wallet's local state and normal prefund coin selection. Memory CAS is suitable in one process for tests. Deployments across devices need a common durable transactional backend and a common verified canonical-header view. Once a reclaim is mined, the monitor records its locally verified inclusion in that authority. If a reorg replaces the confirming header and the anchor is unspent, the authority permits one coordinated retry of the same signed reclaim for that detached confirmation. A shorter branch must reach the old confirmation height before this retry can proceed.

For cross-wallet handoff, the sender calls `exportProtectedGraph({ reference })` on a signed root or retained batch. Supply a `protectedCounterparty` policy when constructing the receiving wallet. It must explicitly trust the signed root's identity and policy. The receiving wallet calls `retainProtectedExtension({ reference, graph, children })` with its already signed P2PKH children in dependency order. The wallet validates the BEEF and signed upstream deadline before storing the extension. It can forward the new graph with the original statements via `exportProtectedGraph()`. Call `publishProtectedBatch()` with the local child TXIDs to authorize submission. The receiver waits for independent processor acceptance or canonical proof of the foreign predecessors. Full private backup carries the retained extension. Same-identity sync carries a retained batch when every local root is selected. A delivery with only foreign roots uses private backup for continuity.

To sign a child of a finite satoshi batch, call `prepareProtectedBatchChild({ batchReference, reference, draftTx, roots, beef })` with a fully unsigned P2PKH draft. For a new cross-wallet or mixed batch pass the exported `graph` and include any local `roots`. The graph already carries BEEF. Input 0 must spend a graph output locked to the wallet's funding key. Omit `roots` and `graph` when appending to a retained batch. Call `signProtectedBatchChild({ batchReference, reference, callerSpends })` after signing each remaining input. The wallet rechecks the draft and deadlines, commits its signed bytes, then returns the transaction and Atomic BEEF for delivery. Publishing requires a separate `publishProtectedBatch()` call with explicit TXIDs. An aborted child reference cannot be reused. Pending drafts survive local restart and private backup. Complete or abort the draft before syncing the batch to another store.

For a protected binary 1Color transfer, give `prepareProtectedBatchChild()` the explicit `tokenInputs: [{ txidHex, vout }]` and BEEF carrying the token sources and fixed deploys. Input 0 still spends the wallet-held P2PKH graph output. The caller supplies the token input unlocking scripts during completion. The wallet derives asset IDs and amounts from the scripts, discloses them for approval, and uses the configured `protectedTokenOverlay` to verify current admission. Provide `checkInput()` with the wallet's authenticated provider and freshness policy. Provide idempotent `submit()` to send the exact Bitcoin-accepted child's Atomic BEEF to its asset overlays and report admission. Receiver wallets use `checkInput()` in historical mode for previously signed ancestors carried in a protected graph. Overlay admission is tracked separately from Bitcoin acceptance, and a successor must have its own current token evidence. This profile supports conserved binary value transfers from payload-free fixed deploys.

To join a local root, create a finite protected payment with `batch: true` and pass its reference in `localRoots` when retaining the extension. The approved signed child inherits every connected root's absolute deadline. The approval adapter receives those policies in `protectedRoots`. Onward delivery includes the original foreign statements and newly issued statements for the wallet's own roots.

## BRC-42 signer boundary

Treat the core package, custody providers and wallet runtime as trusted wallet code. Expose the extension dispatcher or native BRC-5 endpoint to applications. Never hand applications a provider, a key store, a raw worker channel or an object that can run code inside the signer. The companion model demonstrates the interface in software. Production hardware isolation depends on the deployment.

Funding now defaults to the BRC-42 self child with invoice `2-wallet funding-1`. This is a local convention shared with native C. A supplied JS funding key must differ from the identity. Use `getFundingKey()` for this funding public key. Use `createReceiveAddress()` for indexed deposits. Old outputs locked directly to the identity are no longer signable through these wallets. There is no automatic migration.

Indexed addresses use the public counterparty and the returned BRC-29 key ID. Check the child public key before locking funds. Anyone can compute its tweak. Exposure of **one child private key reveals the master identity private key**, even if the child was used only once. The extension displays the key ID and this warning. A protocol-specific signer returns a signature or unlocking script. Never expose the child's scalar.
