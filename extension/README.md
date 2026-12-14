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
| `listOutputs` | Spendable basket outputs, tag filters, pagination and optional tags, labels, locking scripts, custom instructions or aggregate BEEF |
| `relinquishOutput` | Release an output from the ordinary basket into which the exact approved site imported it. The transaction output stays in the wallet’s spendable state. |
| `listActions` | Prepared, signed and imported application actions from this origin, filtered by labels, with optional input, output and script details |
| `createAction` | One or more script outputs, funded by the wallet, caller inputs or both. Sign after approval or reserve a draft with `signAndProcess: false`. |
| `signAction` | Review and sign a prepared draft. Supply scripts for any deferred caller inputs. |
| `abortAction` | Release a prepared draft owned by the requesting site. |
| `internalizeAction` | Review and import verified BRC-29 wallet payments and BRC-46 basket insertions from Atomic BEEF. |

## Make a payment

Use **Show receive address** and **Sync wallet** in the popup to fund the extension's wallet. Sync the verified header store through the required funding proof heights. With the wallet unlocked, polling continues about once per minute and resumes after unlocking following a browser restart.

The wallet stores descriptions and labels with prepared drafts, signed transactions and verified imports. After reopening, call `listActions({ labels: [], includeLabels: true })` to see the first ten actions. Signed and imported actions appear first, followed by pending drafts in storage order. Use `offset` for subsequent pages. Multiple labels match any by default. Set `labelQueryMode: 'all'` to require all of them.

History is scoped to the connected site. Existing wallets have no backfilled descriptions or labels for earlier payments. Labels must be trimmed, use 1–300 UTF-8 bytes each and fit the local 32,000-byte packed label budget. The wallet reserves prefixes `admin`, `p ` and `reference `. Set `includeInputs` or `includeOutputs` before asking for their respective scripts. If a mined import has no funding records, input details are unavailable and an input query fails. A transaction remains unproven until the wallet has a confirmed tracked output. Wallet-generated change and funding inputs have wallet descriptions. For imports without per-input or per-output descriptions, the wallet uses the import description.

A connected dApp can call `createAction` with a description and outputs with their locking scripts, amounts and descriptions. The review shows each recipient address or script, including zero-satoshi data outputs. Open the popup to approve the exact payment. The dApp receives the display-order TXID and Atomic BEEF after the wallet signs and durably queues it. The result represents a queued transaction. The wallet submits the signed bytes through the hosted peer and retries transient failures. Closing or navigating the dApp before approval cancels the request.

For deferred signing, pass `options: { signAndProcess: false }`. The popup shows **Reserve draft inputs**. Approval stores the exact draft and its reservations in IndexedDB, and the dApp receives a base64 reference and draft Atomic BEEF. The site can later call `signAction({ reference, spends: {} })` for a separate payment approval. It can also call `abortAction({ reference })` to release the inputs. The wallet owner can discard a draft from the popup. A prepared draft belongs to its original site and survives locking and reopening the wallet. To recover a lost reference, query `listActions({ labels: ['my-flow-label'], includeLabels: true })` with an ordinary label supplied at creation. Find the `unsigned` action and convert the hex bytes from its wallet-authored `reference <hex>` label to standard base64. Use the recovered reference with `signAction` or `abortAction`. Signing keeps the reference on the signed record. Aborting removes the pending row.

Wallet-owned inputs and caller inputs with verified BEEF can fund the same transaction. Supply each caller outpoint and input description with either the unlocking script or the length of the script you will provide in `signAction`. The draft preserves caller input order and sequence. In `signAction`, supply unlocking scripts only for the caller inputs whose scripts were deferred. The extension signs its own inputs after approval. Excess funding becomes wallet change when it meets the fee policy.

Caller signatures must verify against the transaction the wallet builds. Set `randomizeOutputs: false` to preserve the requested output order. By default, the wallet shuffles requested outputs before adding any wallet change. A signature that commits to all inputs and outputs needs the exact final transaction shape, including any wallet funding or change.

This profile supports delayed broadcast and the `returnTXIDOnly` option on the signing call. Immediate broadcast status, `noSend`/`sendWith`, tracked recipient metadata, and remaining BRC-100 calls are tracked in beads `bsv-c8yt.2` and `bsv-c8yt.3`.

## Import an existing transaction

Call `WalletClient.internalizeAction` with Atomic BEEF, a description, and the output index and remittance for each output to import. Open the popup to review the transaction and the verified amounts and destinations. One import can include wallet payments and basket insertions. The wallet stores payment derivations with the imported outputs in IndexedDB. Imported basket outputs appear through `listOutputs` and can return locking scripts, tags and custom instructions.

Each import requires approval. Use `seekPermission: false` to receive an error without prompting. Wallet-owned basket names and protected-payment tags are reserved. The popup balance counts key-controlled outputs.

## Browser interoperability test

    npm run build:extension
    node test/test_extension_browser.mjs

The test loads the unpacked extension in a temporary Chrome profile and bundles the pinned `WalletClient.ts` under the sibling Bend checkout's `ReferenceRepos/ts-stack`. Set `BRC100_SDK_SOURCE` or `CHROME_BIN` to override those paths. It uses fixture headers, funding, and a simulated broadcaster to verify payment approval, denial, cancellation, retry, deferred signing, abort, reopen, site isolation, mixed caller/wallet funding, multiple script outputs, supplied unlocking scripts, and reviewed imports that remain visible after reopening.
