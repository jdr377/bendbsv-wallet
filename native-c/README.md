# Native C99 Reference Desktop Wallet Shell

Pure C99 reference shell consuming an installed `libbendbsv` release prefix (`include/bendbsv.h`, `lib/libbendbsv.a`, `libexec/bendbsv-worker`, `libexec/bendbsv-wallet-worker`) via Wave 4's persistent `bendbsv_session` API and an atomic POSIX `temp + fsync + rename` CAS store.

## Build (via `BENDBSV_PREFIX` or `pkg-config`)

```sh
# Using an extracted libbendbsv release prefix:
make BENDBSV_PREFIX=/path/to/libbendbsv-2.0.0-x86_64-linux-gnu

# Or via CMake:
cmake -B build -DCMAKE_PREFIX_PATH=/path/to/libbendbsv-2.0.0-x86_64-linux-gnu
cmake --build build
```

## Run

```sh
./wallet_shell \
  /path/to/libbendbsv-2.0.0-x86_64-linux-gnu/libexec/bendbsv-worker \
  /path/to/libbendbsv-2.0.0-x86_64-linux-gnu/libexec/bendbsv-wallet-worker \
  /tmp/wallet-data
```


## Local BRC-100 endpoint

`wallet_endpoint` exposes the native wallet over BRC-5 binary HTTP. It supports discovery, authentication, identity-key and chain queries, basket output and action history queries, basket release, transaction import, drafting, signing and abort. Bend derives the wallet identity and verifies headers when they enter the archive.

Build with the same Make or CMake commands above. Initialize a private wallet directory and start the endpoint against an existing native header archive:

```sh
./wallet_endpoint init "$HOME/.bendbsv-native"
./wallet_endpoint serve "$HOME/.bendbsv-native" "$BENDBSV_PREFIX/libexec/bendbsv-worker" \
  "$(realpath ./header_archive)" "/path/to/mainnet-header-archive"
```

### Recoverable native profiles

The recovery profile uses the same `brc75-v1` derivation as the JavaScript
wallet-kit default. The native endpoint uses Bend's mnemonic and private-key
derivation exports. This stage supports English recovery words with an empty
mnemonic passphrase.

- `wallet_endpoint generate-recovery <worker>` writes a new 12-word phrase
  to stdout and creates no wallet. A setup client should capture this output
  for the recovery screen and confirm the backup before creating the profile.
- `wallet_endpoint restore-recovery <new-wallet-dir> <worker>` reads one
  mnemonic line from a private stdin pipe. The command creates a new identity
  from valid words and refuses to replace an existing identity or wallet
  state. Keep the words out of command arguments, logs, and temporary files.
- `wallet_endpoint profile-info <wallet-dir> <worker>` emits the scheme and
  compressed public identity key as JSON. `serve` and `serve-operator` open
  both recoverable and existing legacy profiles.

The native profile stores its derived identity in the owner-only
`identity.brc75-v1` file. Recovery words are held separately by the user.
This procedure restores the signing identity. Funds discovery and recovery,
ordinary address input, and the GTK setup flow are tracked in
`bsv-c8yt.4.4`.

The offline identity regression uses the same pinned BRC-75 fixture and
checksum control in C and JS. Run from the wallet-kit root with existing native
artifacts. On Windows use Linux paths inside the configured WSL distribution.
Set `BENDBSV_HD_FIXTURES` to the absolute path to Bend's
`conformance/fixtures/hd/runtime_fixtures.jsonl` for non-sibling checkouts.

```sh
node test/test_native_wallet_recovery.mjs /absolute/path/to/wallet_endpoint \
  /absolute/path/to/header_archive "$BENDBSV_PREFIX/libexec/bendbsv-worker"
```

### Connect a dApp

The default endpoint is `http://localhost:3301` when both loopback addresses are available. With IPv4 alone it advertises `http://127.0.0.1:3301`. Supply an explicit port as the last argument, or use `0` for an ephemeral port. The service checks the HTTP Host and uses the browser's exact Origin, including scheme and port. Loopback transport relies on the operating system user boundary for local processes.

When a dApp calls `WalletClient.waitForAuthentication({})`, the endpoint prints the requesting site in the desktop terminal. Approve that site from another desktop terminal with the exact printed origin:

```sh
./wallet_endpoint approve "$HOME/.bendbsv-native" https://app.example
./wallet_endpoint revoke "$HOME/.bendbsv-native" https://app.example
```

Approval and the generated identity survive restart. The identity key stays in a POSIX owner-only file under the wallet directory. Additional BRC-100 methods are tracked under `bsv-c8yt.4`.

### Review transactions in the desktop terminal

Use `WalletClient.internalizeAction` to import Atomic BEEF with BRC-29 payment remittance, BRC-46 basket insertion, or both. The endpoint verifies against its native header archive and prints the transaction, outputs and review ticket. `listOutputs` can include locking scripts, tags, and custom instructions from the saved working set.

`createAction` accepts generalized outputs and optional caller inputs with verified BEEF. It supports an immediate signing review or an origin-bound draft via `signAndProcess: false` or deferred caller scripts. Use `signAction` to request a separate signing review and `abortAction` to release a draft. The terminal prints approved transaction outputs and fee. In another terminal run:

```sh
./wallet_endpoint approve-action "$HOME/.bendbsv-native" <review-ticket>
./wallet_endpoint reject-action "$HOME/.bendbsv-native" <review-ticket>
./wallet_endpoint queued "$HOME/.bendbsv-native"
```

Approved signed transactions enter a durable local outbox. `queued` prints each display-order TXID and exact raw transaction. The native profile uses 100 sats/kB and sends change to its desktop identity script.

### Release an imported basket output

Call `WalletClient.relinquishOutput({ basket, output })` with the basket name
and the outpoint returned by `listOutputs`. The exact approved origin must have
imported that outpoint, and the wallet must still track it in that basket. The
endpoint removes the basket assignment and retains the output, scripts and
spendability. Imports from older wallet snapshots without an origin record are
unavailable for application release.

### List actions and recover a draft

The BRC-100 binary endpoint lists recorded actions for the exact approved
origin. Query ordinary labels with any/all matching, a default limit of ten
and an offset into the filtered results. Include input or output details before
requesting their scripts. The endpoint uses the shared Wallet Wire codec's
absent-value representation for omitted labels, details and scripts. Input
details require the retained funding proof to contain all source outputs.

Create a deferred action with an ordinary correlator label. After restarting,
call `listActions` with that label and `includeLabels: true`. On the unsigned
row, decode the bytes from its `reference <hex>` label and encode them as
standard base64 for `signAction` or `abortAction`. Signing keeps the reference
and creation timestamp on the signed row. Aborting removes the row. BRC-114
queries use an inclusive `action time from` and exclusive `action time to`
bound in Unix milliseconds, and include the creation timestamp when labels
are requested. The native adapter trims ASCII spaces and lowercases ASCII
label letters. Stored actions accept up to 64 labels and individual labels
accept up to 300 UTF-8 bytes.

The endpoint records descriptions and labels with new creations and imports.
Earlier snapshots retain their wallet state and draft operations, but their
action descriptions and labels cannot be reconstructed.

The offline binary-endpoint fixture uses the sibling Bend repository's
synthetic funding case:

```sh
python3 test/test_native_list_actions.py native-c/wallet_endpoint "$BENDBSV_PREFIX/libexec/bendbsv-worker"
```

### Deliver signed transactions

To enable automatic publication, pass the absolute path to a trusted broadcaster executable after the port.

```sh
./wallet_endpoint serve "$HOME/.bendbsv-native" "$BENDBSV_PREFIX/libexec/bendbsv-worker" \
  "$(realpath ./header_archive)" "/path/to/mainnet-header-archive" 3301 /path/to/broadcaster
./wallet_endpoint delivery "$HOME/.bendbsv-native"
```

The executable receives the expected display-order TXID as its first argument and the exact signed transaction as binary stdin. Configure it to exit zero only after the configured peer accepts that TXID or confirms that it already knows the transaction. Nonzero exits and timeouts retry with a persisted backoff. The executable should tolerate resubmission of identical bytes after an interrupted attempt. The wallet checks the retained Atomic BEEF against the current canonical archive before each attempt and publishes queued parents before their children. `delivery` reports the TXID, delivery status, attempt count and next retry as Unix seconds. `queued` lists transactions still awaiting delivery.

BRC-100 responses distinguish signing from delivery. Use `noSend: true` to store signed bytes without queuing them for submission. A held payment's change can fund a later held payment from the same origin through `noSendChange`. Use `createAction` with `options.sendWith` and no outputs to review and release a held batch. Bend requires the batch to include its held ancestors. The current desktop profile accepts up to 64 named transactions per batch.

With `acceptDelayedBroadcast: false`, the endpoint waits up to nine seconds for the committed outbox to report results. A peer acknowledgement returns `unproven`, an unfinished submission returns `sending`, and an unsuccessful attempt returns `failed`. Retryable work remains in the durable outbox. Tracked recipient metadata remains follow-up work.

The compatibility test launches an isolated endpoint and drives two sites in Chrome using the pinned `ts-stack` `WalletClient`. It also imports and spends the same funding fixture exercised by the C and JS consumer gate. On Windows pass Linux executable paths for the WSL distribution that contains the build.

```sh
node test/test_native_wallet_client.mjs /absolute/path/to/wallet_endpoint \
  /absolute/path/to/header_archive "$BENDBSV_PREFIX/libexec/bendbsv-worker"
```

### Discover and reconcile external spends

Supply the absolute path to a spend-source executable after the broadcaster. Use `-` to enable spend discovery without publication.

```sh
./wallet_endpoint serve "$HOME/.bendbsv-native" "$BENDBSV_PREFIX/libexec/bendbsv-worker" \
  "$(realpath ./header_archive)" "/path/to/mainnet-header-archive" 3301 - /path/to/spend-source
```

The wallet-kit includes `scripts/native_spend_source.mjs` for 1sat-stack. On the desktop host, make the script executable, set `BENDBSV_1SAT_URL` to your stack's base URL including `/1sat`, and pass the absolute script path as the source. Set `BENDBSV_1SAT_API_KEY` if the stack requires authentication. This optional network adapter uses Node and the existing wallet-kit peer. The wallet endpoint and its state transitions still run through native C and Bend.

The desktop polls the source in batches. The source receives one display-order `txid.vout` per line on stdin, including reserved and locally spent outputs. On success its stdout is a sequence of mined Atomic BEEF receipts, each preceded by its four-byte little-endian length. Empty output means no observations. Return a nonzero status if the source cannot complete the query. A receipt is limited to the Bend bridge limit, with a 512 KiB response limit and a five-second source deadline.

The source supplies evidence. Bend verifies each receipt against the local canonical archive before updating wallet observations. The wallet persists those changes, rechecks stored observations when the archive changes, and lets Bend detach observations from orphaned blocks while retaining local draft reservations and signed state. With discovery configured, the outbox waits for a successful poll on the current tip and holds transactions that conflict with observed mined spends, including through locally queued ancestors.

## Local header archive

`make` also builds `header_archive` against the same C consumer library.

```sh
./header_archive /absolute/path/to/bendbsv-worker /path/to/archive tip
./header_archive /absolute/path/to/bendbsv-worker /path/to/archive read 1000 > block1000.bin
./header_archive /absolute/path/to/bendbsv-worker /path/to/archive audit
```

The read-only `audit` replays the canonical archive from the pinned Genesis header through Bendâ€™s mainnet difficulty, proof-of-work, and chainwork verifier. It checks the recorded tip and cumulative work at every retained segment boundary.

`append` reads up to 2,000 consecutive 80-byte headers on stdin. `replace <common-ancestor-height>` verifies the current and competing branches from the same Bend difficulty state, then publishes only if the candidate has strictly more verified work. Both operations write BHA2 generations with atomic header and difficulty-state publication. BHA1 generations remain readable and are replayed from Genesis or the nearest qualified boundary. The paced wallet-kit downloader can call this executable with `--native-archive` and `--native-worker`.

## Signer qualification

Change and plain funding use the self child `2-wallet funding-1`. BRC-29 spends use the stored payment invoice and sender. Identity P2PKH outputs are ineligible, including legacy outputs. Do not fund the identity address. Keep both worker executables and profile files within the trusted wallet boundary.

With BENDBSV_PREFIX exported to a freshly built core installation, run these offline synthetic tests on Linux.

```sh
make test_signer wallet_endpoint header_archive
./test_signer "$BENDBSV_PREFIX/libexec/bendbsv-worker" "$BENDBSV_PREFIX/libexec/bendbsv-wallet-worker"
bash test_operator_smoke.sh
```

The tests cover key selection, rejected identity use, child signature verification, public-only HTTP calls and worker descriptors. They assume trusted local executables and an uncompromised OS account.
