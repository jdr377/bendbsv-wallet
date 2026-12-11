# BendBSV native wallet UI (C / GTK 4)

Desktop management UI for the native C wallet. Private keys, wallet state,
origin grants, native reviews, and delivery stay in the managed
`wallet_endpoint` child; the GUI talks to it only through the versioned
operator channel over the child's stdin/stdout pipes. See
[OPERATOR.md](OPERATOR.md) for the frozen wire contract and ownership map.

Targets: native GTK 4 on Linux, and a native Windows executable that launches
the existing Linux wallet through a configured WSL2 distribution
(`wsl.exe -d <distro> --exec <linux exe> serve-operator ...`). There is no
Windows port of the wallet runtime in this alpha and no public installer.

The development alpha includes wallet balance and refresh, local history,
origin grants and native approvals, outbox status, profile setup, P2PKH
locking-script sends, and diagnostics. Fixture mode exercises the same GTK
views with a scripted wallet process.

## Linux build

```sh
# Debian/Ubuntu: build-essential cmake ninja-build pkg-config libgtk-4-dev libjson-glib-dev
cmake --preset linux-dev
cmake --build --preset linux-dev
ctest --preset linux-dev --output-on-failure
```

Minimum GTK is 4.14 on both platforms; do not use newer APIs.

## Windows build (MSYS2 UCRT64)

Install into UCRT64: `gcc pkgconf cmake ninja gtk4 json-glib clang`, then from
a UCRT64 shell (so `gcc`/`pkg-config` resolve to UCRT64):

```powershell
cmake --preset windows-dev
cmake --build --preset windows-dev
ctest --preset windows-dev --output-on-failure
```

The resulting `bendbsv_wallet_ui.exe` needs the UCRT64 GTK runtime DLLs at
launch (run from the UCRT64 environment or put `C:\msys64\ucrt64\bin` on
`PATH`). It still launches the wallet itself inside your configured WSL2
distro; GTK is native Windows.

## Configuration

The app reads launch configuration from the environment (the profile view
collects the same values interactively):

| Variable | Meaning |
| --- | --- |
| `BW_WALLET_EXE` | wallet_endpoint executable (Linux absolute path inside the distro on Windows) |
| `BW_WSL_DISTRO` | Windows only: configured WSL2 distribution, never guessed |
| `BW_PROFILE_DIR` | native wallet profile directory (contains `identity.key`; GUI never reads it) |
| `BW_WORKER` | `bendbsv-worker` executable path |
| `BW_ARCHIVE_TOOL` | `header_archive` executable path |
| `BW_ARCHIVE_DIR` | header archive directory |
| `BW_PORT` | endpoint port (default 3301 when unset/0) |
| `BW_BROADCASTER` | optional absolute broadcaster path |
| `BW_SPEND_SOURCE` | optional absolute spend-source path |

Example (Linux):

```sh
BW_WALLET_EXE=$PWD/../wallet_endpoint \
BW_PROFILE_DIR=$HOME/.bendbsv-native \
BW_WORKER=$BENDBSV_PREFIX/libexec/bendbsv-worker \
BW_ARCHIVE_TOOL=$PWD/../header_archive \
BW_ARCHIVE_DIR=/path/to/mainnet-header-archive \
./build/linux-dev/bendbsv_wallet_ui
```

## Fixture mode

`--fixture` (or `BW_FIXTURE=1`) runs the same UI against `bw_fake_wallet`, a
scripted in-memory double behind the real operator client, and shows a
persistent "FIXTURE DATA" badge. `BW_FAKE_WALLET` points at the fake
executable (on Windows: its Linux path inside the configured distro), and
`BW_FIXTURE_FILE` optionally selects a fixture JSON file (see OPERATOR.md).

## Lint and sanitizers

Use `scripts/check.sh` on Linux and `scripts/check.ps1` on Windows.
The checks cover clang-format, `-Wall -Wextra -Wpedantic -Werror
-Wformat=2`, clang-tidy `clang-analyzer-*` over new C code, `git diff
--check`, and the GTK build and fixture suite. Configure a separate Linux
build with `-DBW_SANITIZERS=ON` and run `ctest --test-dir <sanitizer-build>`.
