# BendBSV Chrome wallet

The Manifest V3 extension exposes a BRC-100 connection through BRC-7 `window.CWI`. It supports discovery, per-origin read approval, identity-key retrieval, verified chain queries, and basic basket output listing. Use the extension popup to create or restore a wallet, unlock it, allow or revoke a site's reads and sync one header batch at a time.

## Build and load

Install the wallet-kit dependencies and Bun. From wallet-kit, run:

    npm run build:extension

Open Chrome's Extensions page and use **Developer mode → Load unpacked** on `extension/dist`. The unpacked folder contains the manifest and a local service-worker bundle. The extension has a separate Chrome origin and IndexedDB wallet and header stores.

From a top-level HTTPS page, or localhost during development, use `WalletClient('auto')` or `WalletClient('window.CWI')` from the BSV SDK. Call `waitForAuthentication({})` to request a connection. While it waits, open the extension popup, unlock the wallet, and choose **Allow reads** beside the exact site origin. Previously approved sites reconnect when the wallet is unlocked. A site's port and protocol are part of the grant.

The popup shows a recovery phrase when creating a wallet. The encrypted backup lives in trusted extension local storage. Unlocking derives the signing key in Bend and retains it in trusted extension session storage until locking or browser exit. A page receives public results via the content script relay.

## Supported BRC-100 calls

| Operation | Availability |
| --- | --- |
| `getVersion` | Public discovery |
| `isAuthenticated`, `waitForAuthentication` | Unlocked wallet and explicit site grant |
| `getNetwork`, `getHeight`, `getHeaderForHeight` | Mainnet and locally Bend-verified headers. Sync from the popup to make heights available. |
| `getPublicKey` | Identity-key requests |
| `listOutputs` | Spendable basket outputs, tag filters, optional tags and pagination |

Transaction, signing, arbitrary key derivation, certificate, and advanced output-attachment calls return an unsupported-operation error in this slice. This build is for connection testing. Beads `bsv-c8yt.2` and `bsv-c8yt.3` track the remaining BRC-100 surface.

## Browser interoperability test

    npm run build:extension
    node test/test_extension_browser.mjs

The test loads the unpacked extension in a temporary Chrome profile and bundles the pinned `WalletClient.ts` under the sibling Bend checkout's `ReferenceRepos/ts-stack`. Set `BRC100_SDK_SOURCE` or `CHROME_BIN` to override those paths. It uses a fixture for header sync and never broadcasts.
