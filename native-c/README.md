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
