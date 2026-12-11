# Lane 10 verification evidence (bsv-c8yt.4.3.10)

Last updated from the runs below on this branch (base `dd5cdc1`).
Everything here is a claim about commands actually run in this lane; a
`SKIP`/`FAIL` line is recorded as-is, never upgraded.

## What shipped in this lane

- `tools/bw_fake_wallet.c` — full stateful fake-child replacement
  (stdlib + glib only, portable `fgets` line reader, no `getline`).
  - Framing: NDJSON stdin→stdout, protocol-only stdout, one stderr banner,
    request limit 65536 bytes excl. newline (over-limit line consumed →
    `frame_too_large` with `id:null`, stream stays in sync), partial frame
    at EOF discarded, `protocol != 1` → `unsupported_version` (absent
    protocol treated as 1), missing/non-string `id`/`op` → `malformed`
    (id echoed when extractable), unknown op → `unknown_op`.
  - Request parsing is hand-rolled (the CMake target links glib only; see
    Limitations): string extraction decodes full JSON escapes including
    `\"` (verified: id `a\"b` round-trips).
  - Every operation from OPERATOR.md: `hello`, `snapshot`, `refresh`
    (fake clock starts 1700000000000, +1000 per refresh; `refreshed_at_ms`
    injected), `history`, `grants`, `grant` (origin must contain `://`
    else `invalid_argument`), `revoke` (ok even when absent),
    `deny_origin` (`not_pending` when absent), `approve_review` /
    `reject_review` (one-shot; unknown ticket → `stale_review`),
    `send_draft` (strict even-hex script + strict decimal amount, fee
    `"250"`, change output `"99750"` to the 40-zero P2PKH script),
    `shutdown` (ok, then exit 0).
  - Builtin review ticket `aaaa…` (36×`a`, kind `signing`, source `dapp`):
    approve → `{target:"dapp", txid:null}`. Operator tickets are
    32×`b` + 4-hex counter (`bbbb…0001` first): approve →
    `{target:"operator", txid: 60×`c` + 4-hex counter}` plus a queued
    outbox history entry (`operator:local`).
  - Builtin dataset: balances confirmed `"123456"` / pending `"5000"` /
    spendable `"128456"` / held `"7000"` / reserved `"900"`, output_count 3;
    health tip `"900123"`, sync `synced`, `last_refresh_ms:null` until the
    first refresh; grants `https://app.example`, `http://localhost:3301`;
    pending pair `https://app.example:8443` + `http://app.example`.
  - History: 1000 deterministic entries (10 outbox cycling
    held/queued/retrying/submitted, 1 draft at index 10 with
    `operator:local`/fee `"250"`, 989 outputs cycling
    confirmed/pending/held/reserved/spent, every 97th `satoshis:null`, all
    `time_unix:null`). `limit` clamped 1..200 (default 50), `offset`
    clamped ≥0, `status` exact, `txid` case-insensitive substring,
    `total` = filtered count, hard cap 2048 (`truncated`).

### Fixture-file override format (`BW_FIXTURE_FILE`)

Bounded read (≤1 MiB). Format implemented by the fake (this lane's task
definition, which simplifies the OPERATOR.md fixture-contract shape):

```json
{
  "snapshot_result": "<snapshot result object, as a JSON string>",
  "history_entries": [ { "id": "...", "...": "..." } ]
}
```

- `snapshot_result` (optional) is returned verbatim as the `snapshot`
  result (minified onto one NDJSON line; `refresh` injects
  `refreshed_at_ms` before the closing brace).
- `history_entries` (optional) replaces the builtin history base (raw
  entry objects, minified on load; approved-send outbox entries are still
  prepended). `status`/`txid` filtering extracts those fields from each
  raw entry.
- Only snapshot + history are overridden; grants/pending/reviews stay
  builtin and mutable, so approve/grant flows still work over a fixture
  file. Unknown/missing keys, unreadable, oversized, or malformed files
  fall back to the builtin dataset with a stderr note.
- `fixtures/fixture.json` is a valid example (profile
  `fixture-file-profile`, confirmed `"42"`, exactly 3 history entries);
  verified live (below).

Deviation note for the lead: OPERATOR.md's fixture contract shows
`{snapshot:{...}, history_entries:[...], pending_origins:[...],
reviews:[...], grants:[...]}`. The implemented format covers only
snapshot+history with `snapshot_result` as a string. If the lead wants
the OPERATOR.md shape (and grants/reviews overrides), linking json-glib
into `bw_fake_wallet` (one CMake line; the fake currently hand-parses
because that target links glib only) is the clean path — the parserswap
is contained to the extraction layer.

## Commands run and results

### Linux (docker `bw-dev`, gcc 13.3.0, GTK 4.14.5, json-glib 1.8.0,
clang-format/clang-tidy 18.1.3, node v18.19.1, bun absent in container)

```
cmake --preset linux-dev && cmake --build --preset linux-dev
ctest --preset linux-dev --output-on-failure
# 100% tests passed (smoke, test_fake_wallet)

# sanitizers (separate build dir, documented command):
cmake -S . -B build/linux-asan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBW_SANITIZERS=ON
cmake --build build/linux-asan && ctest --test-dir build/linux-asan --output-on-failure
# 100% tests passed under ASan+UBSan+LSan (fake child included)

# fixture override, live over pipes:
BW_FIXTURE_FILE=$PWD/fixtures/fixture.json bw_fake_wallet
# snapshot profile_name = fixture-file-profile, history total = 3,
# refresh refreshed_at_ms = 1700000001000, shutdown ok, exit 0

# lane-owned files only:
clang-format --dry-run --Werror tools/bw_fake_wallet.c test/test_fake_wallet.c  # clean
```

`test_fake_wallet` (8 cases, one batch over real pipes, shutdown last,
`G_DEBUG=fatal-warnings;BW_FAKE_WALLET=<fake>` from CMake, 20 s watchdog):
hello fields; exact snapshot balance/health/grant/pending/review strings;
history total 1000, limit 500→200 clamp, offset 990→10 entries,
`status=held` total 201 all-held, case-insensitive `txid:"2A"` filter
finds entry 42; grant→snapshot→revoke transitions; deny builtin pending
then `not_pending`; builtin approve (`dapp`, txid null) then
`stale_review`; send_draft (`bbbb…0001`, outputs `1000`/`99750`) →
approve (`operator`, deterministic `cccc…0001` txid) → history scan of
6×200 pages finds the outbox entry (total 1001) → second approve
`stale_review`; `{oops` → `malformed`, unknown op → `unknown_op`,
protocol 2 → `unsupported_version`, all in order; 70000-byte line →
`frame_too_large` (id null) and the following hello still answered.
Result: `PASS 1..8`, exit 0, on Linux, Windows, and ASan builds.

### Windows (MSYS2 UCRT64 bash, gcc 16.2.0, GTK 4.24.2, glib 2.90.2,
json-glib 1.10.8, clang-format 23.1.7)

```
cmake --preset windows-dev && cmake --build --preset windows-dev
ctest --preset windows-dev --output-on-failure
# 100% tests passed out of 2 (smoke, test_fake_wallet)
```

### Check scripts

Linux (`native-c/ui/scripts/check.sh`, run in docker `bw-dev`):

```
bash scripts/check.sh --quick
# FAIL clang-format (see below)
# SKIP git diff --check (git rev-parse failed: docker cannot resolve the
#   worktree .git file, which contains a Windows-absolute gitdir path)
bash scripts/check.sh
# FAIL clang-format / SKIP git diff --check (same reason)
# PASS cmake linux-dev build + ctest
# PASS clang-tidy (12 files)
# exit 1 (format gate only)
```

Windows (`native-c/ui/scripts/check.ps1`, host pwsh 7.7.1):

```
pwsh -File scripts/check.ps1 -Quick
# FAIL clang-format (exit 1) / PASS git diff --check / exit 1
pwsh -File scripts/check.ps1
# FAIL clang-format / PASS git diff --check
# PASS cmake windows-dev build + ctest
# SKIP clang-tidy (Linux-side only) / exit 1 (format gate only)
```

Format-gate detail (honest failure, not in this lane's files): 134
clang-format violations in the pre-existing lead skeleton at base
`dd5cdc1` — `include/bw_operator.h` (31), `src/bw_operator.c` (26),
`src/bw_client.c` (25), `src/bw_diagnostics.c` (9), `src/bw_connections.c`
(8), `src/bw_history.c` (7), `src/bw_overview.c` (7),
`src/bw_profile_send.c` (7), `test/test_smoke.c` (7), `src/main.c` (4),
`src/bw_app.c` (3). Zero violations in lane-10 files
(`tools/bw_fake_wallet.c`, `test/test_fake_wallet.c`) under both
clang-format 18 (docker) and 23 (UCRT64). Each owning lane/lead must
run `clang-format -i` on its files; until then the gate correctly
fails. `git diff --check` passes on the host worktree (pwsh run);
after staging, `git diff --cached --check` was also run clean (see
commit-time verification in the lane report).

clang-tidy (inline `--config` in `check.sh`, no `.clang-tidy` file —
that path is outside this lane's ownership): `clang-analyzer-*` +
bugprone subset (`unchecked-ret-val`, `infinite-loop`,
`suspicious-include`) as errors, over `src/ tools/ test/` (12 files)
with `-Wall -Wextra -Wpedantic -Wformat=2` extra args against
`compile_commands.json`. One narrow exclusion, documented in the
script: `clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling`
(it flags every `memset`/`memcpy`/`fprintf`, including the lead
skeleton; bounded glib APIs + `-Wformat=2` cover those sites). Result:
PASS, zero diagnostics in lane-10 files (a genuine dead-store the
analyzer found in the fake was fixed).

### Real WalletClient + operator integration (`test/test_operator_wallet_client.mjs`)

Companion to `test/test_native_wallet_client.mjs`. It drives the real
endpoint `serve-operator` child and the pinned WalletClient together:
exact-origin grant via operator frame (similar second origin stays
unauthenticated), internalize import approved via operator, createAction
draft rejected via operator (exact outputs/fee asserted from the
operator snapshot review), second draft approved → signable tx,
signAction approved via operator → `desktop.signed` txid/tx bytes,
outbox entry found via operator `history`, revoke via operator →
`isAuthenticated` false. Decisions use operator frames only (no CLI
approve commands).

Status in this environment: **BLOCKED, not passed.**
`node --check` passes (host node and docker node v18.19.1). Live run on
the host (Windows, WSL default distro `Ubuntu-E`; Chrome, bun 1.4.4,
ts-stack SDK, and the m4 funding fixture all found via the prereq
search):

```
node test/test_operator_wallet_client.mjs \
  /mnt/e/bendbsv/.scratch/native-cwi/wallet_endpoint \
  /mnt/e/bendbsv/.scratch/native-cwi/header_archive \
  /mnt/e/bendbsv/.scratch/consumer-dev/bendbsv-worker
# FATAL (missing prerequisite): wallet_endpoint ... does not implement
# 'serve-operator' (lane 2, bsv-c8yt.4.3.2, is not in this build).  exit 1
```

The probe is by design: base `dd5cdc1`'s endpoint has `serve` only
(lane 2 branch `lane/bsv-c8yt.4.3.02-operator` is still at `dd5cdc1`),
so no build available here can run the flow. Re-run the same command
with a lane-2-built `wallet_endpoint` (plus its `header_archive` /
`bendbsv-worker`) once lane 2 lands; expected success line starts
`OPERATOR_WALLET_CLIENT_OK`. If any step fails there, the test prints
the endpoint stderr tail and exits nonzero — it never fakes a pass.

## Limitations

- Hand-rolled request parsing (glib-only CMake target): key lookup is
  first-occurrence over the whole line, so a key word inside an earlier
  string value could shadow a real field. Real client frames (flat
  id/op/params) and all generated tests are unaffected. Linking
  json-glib into `bw_fake_wallet` (lead-owned CMake) would remove this.
- Fixture-file override: snapshot+history only (see format section);
  a large `snapshot_result` is emitted verbatim and could exceed the
  262144-byte response cap — keep fixture snapshots small. The 1000-entry
  builtin history and the 2048 cap are far below it.
- `send_draft` change output is the fixed fixture amount `"99750"`
  regardless of the requested amount (lane spec: fixed 100000-sat
  fixture pool, 250 fee). Real endpoint computes real change.
- Check-script format gate fails on pre-existing skeleton files (above);
  docker `git diff --check` is SKIPped there because the container
  cannot resolve the Windows-absolute worktree gitdir (host runs pass).
- Operator+WalletClient integration is syntax-checked and
  prerequisite-probed, but not yet executed end-to-end (lane 2 missing).
- Windows launch path (WSL distro) for the *GUI* against the fake/real
  child is exercised here only via the ctest batch test on the native
  Windows fake binary; the WSL-wrapped real endpoint path awaits lane 2
  + lane 3/4 integration and is covered by the mjs probe above.

## Final integration matrix (lead, integration tip `f8b493e` + this section)

All lane commits integrated onto `codex/native-wallet-ui-alpha`. Results:

- Linux (Docker `bw-dev`, Ubuntu 24.04, GTK 4.14.5): `scripts/check.sh`
  exit 0 — clang-format PASS (18 files), `git diff --check` PASS,
  build+ctest PASS (4/4: smoke, test_client, test_history,
  test_fake_wallet), clang-tidy PASS (14 files; two documented narrow
  exclusions, see check.sh). ASan/UBSan/LSan build (`-DBW_SANITIZERS=ON`)
  ctest 4/4 PASS.
- Windows (MSYS2 UCRT64, GTK 4.24.2): `scripts/check.ps1` failures=0
  (build+ctest 4/4, format PASS, tidy SKIP Linux-side).
- WSL2 launch: Windows `test_client.exe` WSL scenario PASS against the
  Linux fake in distro `Ubuntu-E` (`BW_FAKE_WALLET_LINUX` set; hello +
  shutdown + exited(0) asserted). Real endpoint in Ubuntu-E driven from
  WSL python: hello/snapshot/grant/history/send_draft(insufficient)/
  shutdown all correct (`WSL_REAL_ENDPOINT_OK`). Windows GUI fixture mode
  via WSL fake: stable ≥9s and screenshot mode exit 0 at 1280×800 and
  720×540 (visually verified).
- WalletClient companion (`test/test_operator_wallet_client.mjs`): PASS
  in the Linux container (Chrome 159 + bun; Windows Chrome
  `--remote-debugging-pipe` exits immediately in this environment, hence
  the container run): `OPERATOR_WALLET_CLIENT_OK` — exact-origin grant,
  similar-origin denial, import approval, draft reject, draft approve,
  signing approve, outbox history, revoke. Lead fixes applied: exact
  change/fee assertions in the draft-review check, `--disable-gpu`.
- GUI screenshots at the tip: Linux fixture (xvfb) and Windows fixture
  (direct + WSL) at 1280×800 and 720×540, visually verified (fixture
  badge, connected status, pending banner, balances, all tabs reachable).
- Standalone Windows launch: the 62-DLL UCRT64 closure copied beside
  `bendbsv_wallet_ui.exe` launches and renders with UCRT64 removed from
  PATH (one benign `win32 session dbus binary not found` GLib-GIO
  warning). Wallet function on Windows still requires a provisioned
  WSL2 distro (see README); a clean-machine test without any MSYS2
  installation was not possible here.
- Bugs found by the lead's cross-lane runs and fixed at integration:
  payload double-ownership between client and views (heap-use-after-free
  under split-chunk responses; ASan reproducer now clean), connections
  array double-free with element destructors, shell/diagnostics payload
  leaks, endpoint wire timestamps now epoch ms.
- Remaining gaps (recorded on the beads): 150%-scaling screenshots not
  captured; dApp publication-batch review not live-exercised (held
  create and signing are); response-size hard cap in the endpoint is
  by-construction bounded (page limit + script sizes), not a builder
  cap; Windows installer/DLL bundling and WSL provisioning for normal
  users are follow-up packaging work.

## Chief-of-staff acceptance fixes (post-`0a53591`, tip `3bd5cc8` + this entry)

Four findings addressed and re-verified:

1. **Spendable overstated (P1)** — `compute_balances` now uses the native
   draft path's own checks: confirmed = retained funding proof verifies
   against the canonical archive (or chain observation); spendable =
   confirmed AND signable by this wallet (identity/BRC-29 key match) AND
   no conflicting observed spend. Companion asserts the chief's fixture
   numbers exactly: post-import confirmed 2550 / spendable 2500 /
   pending 0 (50-sat basket insertion confirmed but not spendable);
   post-sign confirmed 826 / spendable 776. History `confirmed` status
   uses the same verified rule. Commits `2823e4d`.
2. **Lost approval response (P1)** — Send view captures an outbox baseline
   at draft creation and gates Approve on it; any approve failure clears
   the draft, blocks Send, and reloads snapshot + paged outbox history,
   diffing for a newly committed txid before Send is re-enabled. Stale
   after a lost response now reports the recovered txid, never "wallet
   unchanged". White-box harness (both scenarios) passes, also under ASan
   (only fontconfig-init LSan noise). Commit `78e59b9`.
3. **Support export retained secrets (P1)** — export is now structured
   metadata only (per-event seq/bytes/redaction counts + allowlisted
   header fields); log text is never written to the bundle. The display
   redactor additionally masks whole mnemonic word-runs (>=8 bare
   lowercase words, or keyword value + >=4 word tail). Harness proves
   raw secret lines in the store cannot appear in the bundle. Commit
   `ede81d0`.
4. **Response limit exceeded (P2)** — endpoint enforces a 248000-byte
   result budget: snapshot grants paginate by budget with
   `grants_total`/`grants_truncated`, the `grants` op is paged
   (offset/limit/total/truncated), history pages truncate explicitly.
   Client gained `bw_client_grants`; Connections auto-loads remaining
   grant pages. Smoke covers 1,150 grants (frame <= cap, paging exact).
   Commit `e363f6b`.

Acceptance runs completed after the fixes:

- **Bend prefix rebuilt** from bendbsv `763ad13` (the Dec-11 worker build
  predated `fb69e6c` held-batch release support in Bend, which made
  publication fail BAD_ARGUMENT with both companion and sibling tests).
- WalletClient companion PASS in Docker **and on the Windows host**
  against the WSL2 endpoint (Windows Chrome pipe CDP exits immediately
  in this environment; the test now uses WebSocket CDP transport with
  pipe fallback): exact grant, similar-origin denial, import/draft/
  signing approvals, **held-batch publication**, **reorg outbox status**
  (retrying with no broadcast while detached, submitted after restore),
  revoke, plus the exact balance assertions — `OK` line includes
  `held_batch_publication=ok reorg_outbox_status=ok`.
- 150% scaling: Linux/Xvfb at `GDK_SCALE=2` (200%, stricter than 150%)
  at 1280×800 and 720×540 — all controls reachable, health line wraps
  cleanly; screenshots in `build/shots-200/` (gitignored). Windows
  150% not captured (display at 100%; same logical layout code path
  verified at both sizes).
- Full gates at the new tip: Linux `check.sh` PASS, ASan ctest 4/4,
  Windows build+ctest 4/4.

Remaining gaps: Windows 150%-scaling screenshot; endpoint response
budget is enforced for snapshot/history/grants (single-review results
are bounded by the 64KiB raw-tx limit); installer/native-Windows wallet
runtime remain follow-ups per the brief.

## Alpha stabilization after the second review

- The native WalletClient fixture distinguishes canonical block inclusion
  from verified zero-conf ancestry. Immediately after signing it observes
  50 confirmed sats, 776 pending sats and 776 spendable sats. The change
  output is pending in history and funds a subsequent draft.
- The fixture discards the local approval reply, then reads the exact
  ticket's committed TXID after endpoint restart. A dApp approval and a
  rejected local ticket return no local-send receipt. Replaying the
  consumed approval returns a stale-review error.
- The native smoke test uses 1,150 saved grants, a maximally escaped valid
  request ID, and a 24,000-byte ID. The endpoint rejects the oversized ID
  and enforces the byte limit on the complete encoded response.
- The real WalletClient fixture passed on Linux and Windows-to-WSL,
  including held-batch publication and outbox retry across a detached proof.
  The GUI launched on Windows with a real empty WSL profile. These runs use
  fixture transactions and a controlled broadcaster or no broadcaster.
- Windows 150% scaling is deferred for the development alpha.
