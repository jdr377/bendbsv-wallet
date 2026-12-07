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

### Pick a Recipe

- **Node / Linux Desktop:** `createNodeDesktopWallet({ dataDir, identityPriv, chain })`
- **Browser Extension:** `createBrowserExtensionWallet({ indexedDB, identityPriv, chain, allowedOrigins, onPrompt })`
- **Companion Hardware Signer:** `createCompanionHostWallet({ device, store, chain })` paired with `createCompanionSignerDevice({ identityPriv, maxFeeSatoshis, confirmSpend })`

## Native C99 Desktop Shell (`native-c/`)

See [native-c/README.md](native-c/README.md) for the pure C99 reference wallet shell using Wave 4's persistent `bendbsv_session` API and an atomic POSIX CAS file store against an installed `libbendbsv` release archive.

## Capability Disclosure & Host Assumptions

This kit inherits all protocol guarantees, resource bounds, and target limits from the installed `@bendbsv/core/capabilities.json` / `libbendbsv` release. Callers choosing custom adapters remain responsible for authenticated block-header anchors, CSPRNG entropy, secure key storage, and backup/recovery UX.
