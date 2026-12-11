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

`wallet_endpoint` is the native wallet's read profile on the BRC-5 binary HTTP transport. It supports discovery, authentication, identity-key queries, and mainnet height and header reads from the native archive. Bend derives the wallet identity and verifies headers when they enter the archive.

Build with the same Make or CMake commands above. Initialize a private wallet directory and start the endpoint against an existing native header archive:

```sh
./wallet_endpoint init "$HOME/.bendbsv-native"
./wallet_endpoint serve "$HOME/.bendbsv-native" "$BENDBSV_PREFIX/libexec/bendbsv-worker" \
  "$(realpath ./header_archive)" "/path/to/mainnet-header-archive"
```

The default endpoint is `http://localhost:3301` when both loopback addresses are available. With IPv4 alone it advertises `http://127.0.0.1:3301`. Supply an explicit port as the last argument, or use `0` for an ephemeral port. The service checks the HTTP Host and uses the browser's exact Origin, including scheme and port. Loopback transport relies on the operating system user boundary for local processes.

When a dApp calls `WalletClient.waitForAuthentication({})`, the endpoint prints the requesting site in the desktop terminal. Approve that site from another desktop terminal with the exact printed origin:

```sh
./wallet_endpoint approve "$HOME/.bendbsv-native" https://app.example
./wallet_endpoint revoke "$HOME/.bendbsv-native" https://app.example
```

Approval and the generated identity survive restart. The identity key stays in a POSIX owner-only file under the wallet directory. Transaction actions, output queries, and additional BRC-100 methods are tracked under `bsv-c8yt.4`.

The compatibility test launches an isolated endpoint and drives two sites in Chrome using the pinned `ts-stack` `WalletClient`. On Windows pass Linux executable paths for the WSL distribution that contains the build.

```sh
node test/test_native_wallet_client.mjs /absolute/path/to/wallet_endpoint \
  /absolute/path/to/header_archive "$BENDBSV_PREFIX/libexec/bendbsv-worker"
```

## Local header archive

`make` also builds `header_archive` against the same C consumer library.

```sh
./header_archive /absolute/path/to/bendbsv-worker /path/to/archive tip
./header_archive /absolute/path/to/bendbsv-worker /path/to/archive read 1000 > block1000.bin
./header_archive /absolute/path/to/bendbsv-worker /path/to/archive audit
```

The read-only `audit` replays the canonical archive from the pinned Genesis header through Bendâ€™s mainnet difficulty, proof-of-work, and chainwork verifier. It checks the recorded tip and cumulative work at every retained segment boundary.

`append` reads up to 2,000 consecutive 80-byte headers on stdin. `replace <common-ancestor-height>` verifies the current and competing branches from the same Bend difficulty state, then publishes only if the candidate has strictly more verified work. Both operations write BHA2 generations with atomic header and difficulty-state publication. BHA1 generations remain readable and are replayed from Genesis or the nearest qualified boundary. The paced wallet-kit downloader can call this executable with `--native-archive` and `--native-worker`.
