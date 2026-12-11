# BendBSV Chrome wallet

The Manifest V3 extension exposes a BRC-100 connection through BRC-7 `window.CWI`. It supports discovery, per-origin read approval, identity-key retrieval, verified chain queries, basic basket output listing, and one-output P2PKH payments. Use the extension popup to create or restore a wallet, unlock it, allow or revoke a site's reads and sync one header batch at a time.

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
| `createAction` | One wallet-funded P2PKH output with immediate signing and delayed broadcast. The extension reviews the requesting site, recipient, amount, and exact miner fee. |

## Make a payment

Use **Show receive address** and **Sync wallet** in the popup to fund the extension's wallet. Sync the verified header store through the required funding proof heights. With the wallet unlocked, polling continues about once per minute and resumes after unlocking following a browser restart.

A connected dApp can call `createAction` with a description and one P2PKH output with its locking script, satoshi amount, and output description. Open the popup to approve the exact payment. The dApp receives the display-order TXID and Atomic BEEF after the wallet signs and durably queues it. The result represents a queued transaction. The wallet submits the signed bytes through the hosted peer and retries transient failures. Closing or navigating the dApp before approval cancels the request.

This payment profile supports the default `signAndProcess` and `acceptDelayedBroadcast` behaviors and the `returnTXIDOnly` option. Explicit inputs, immediate broadcast status, `noSend`/`sendWith`, tracked recipient metadata, two-phase actions, and remaining BRC-100 calls are tracked in beads `bsv-c8yt.2` and `bsv-c8yt.3`.

## Browser interoperability test

    npm run build:extension
    node test/test_extension_browser.mjs

The test loads the unpacked extension in a temporary Chrome profile and bundles the pinned `WalletClient.ts` under the sibling Bend checkout's `ReferenceRepos/ts-stack`. Set `BRC100_SDK_SOURCE` or `CHROME_BIN` to override those paths. It uses fixture headers, funding, and a simulated broadcaster to verify signing, denial, cancellation, and retry.
