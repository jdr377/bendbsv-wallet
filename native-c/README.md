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


## Local header archive

`make` also builds `header_archive` against the same C consumer library.

```sh
./header_archive /absolute/path/to/bendbsv-worker /path/to/archive tip
./header_archive /absolute/path/to/bendbsv-worker /path/to/archive read 1000 > block1000.bin
./header_archive /absolute/path/to/bendbsv-worker /path/to/archive audit
```

The read-only `audit` replays the canonical archive from the pinned Genesis header through Bendâ€™s mainnet difficulty, proof-of-work, and chainwork verifier. It checks the recorded tip and cumulative work at every retained segment boundary.

`append` reads up to 2,000 consecutive 80-byte headers on stdin. `replace <common-ancestor-height>` verifies the current and competing branches from the same Bend difficulty state, then publishes only if the candidate has strictly more verified work. Both operations write BHA2 generations with atomic header and difficulty-state publication. BHA1 generations remain readable and are replayed from Genesis or the nearest qualified boundary. The paced wallet-kit downloader can call this executable with `--native-archive` and `--native-worker`.
