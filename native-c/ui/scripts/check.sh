#!/usr/bin/env bash
# BendBSV native wallet UI — single lint/build entry point (Linux).
#
# Usage: scripts/check.sh [--quick]
#   --quick  run only the clang-format gate and git diff --check.
#
# Steps (each prints PASS / SKIP / FAIL; skips never fail the run, real
# failures make the script exit nonzero):
#   1. clang-format --dry-run --Werror over src include tools test
#      (SKIP when clang-format is not installed).
#   2. git diff --check against the repository root.
#   3. cmake --preset linux-dev, build, ctest (SKIP when cmake is absent).
#   4. clang-tidy (clang-analyzer-* plus a bugprone subset) over the C
#      sources in src/, tools/, and test/test_fake_wallet.c, using an
#      inline --config (this lane owns no .clang-tidy file) and requiring
#      a compile_commands.json (generated into build/linux-dev when
#      missing). SKIP when clang-tidy or the compile database is absent.
#
# Sanitizers are a separate documented build (see fixtures/EVIDENCE.md):
#   cmake --preset linux-dev -DBW_SANITIZERS=ON && cmake --build --preset linux-dev
#
# Windows uses scripts/check.ps1 (MSYS2 UCRT64) instead.
set -u

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
UI_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$UI_DIR" || exit 2

QUICK=0
for arg in "$@"; do
    case "$arg" in
        --quick) QUICK=1 ;;
        *)
            echo "usage: scripts/check.sh [--quick]" >&2
            exit 2
            ;;
    esac
done

failures=0

pass() { echo "PASS $1"; }
skip() { echo "SKIP $1 ($2)"; }
fail() {
    echo "FAIL $1 ($2)"
    failures=$((failures + 1))
}

# --- 1. clang-format -------------------------------------------------------
if command -v clang-format >/dev/null 2>&1; then
    format_files=()
    while IFS= read -r -d '' file; do
        format_files+=("$file")
    done < <(find src include tools test -type f \( -name '*.c' -o -name '*.h' \) -print0 | sort -z)
    if [ "${#format_files[@]}" -eq 0 ]; then
        skip "clang-format" "no C sources found"
    elif clang-format --dry-run --Werror "${format_files[@]}"; then
        pass "clang-format (${#format_files[@]} files)"
    else
        fail "clang-format" "run clang-format -i on the listed files"
    fi
else
    skip "clang-format" "clang-format not installed"
fi

# --- 2. git diff --check ---------------------------------------------------
repo_root="$(git -C "$UI_DIR" rev-parse --show-toplevel 2>/dev/null || true)"
if [ -n "$repo_root" ]; then
    if git -C "$repo_root" diff --check; then
        pass "git diff --check"
    else
        fail "git diff --check" "whitespace errors in working tree diff"
    fi
else
    skip "git diff --check" "git rev-parse failed (not a git work tree, or gitdir unreadable here)"
fi

if [ "$QUICK" -eq 1 ]; then
    echo "check.sh --quick finished: failures=$failures"
    [ "$failures" -eq 0 ] || exit 1
    exit 0
fi

# --- 3. build + ctest (linux-dev preset) -----------------------------------
if command -v cmake >/dev/null 2>&1; then
    if cmake --preset linux-dev && cmake --build --preset linux-dev &&
        ctest --preset linux-dev --output-on-failure; then
        pass "cmake linux-dev build + ctest"
    else
        fail "cmake linux-dev build + ctest" "see output above"
    fi
else
    skip "cmake linux-dev build + ctest" "cmake not installed"
fi

# --- 4. clang-tidy ---------------------------------------------------------
if ! command -v clang-tidy >/dev/null 2>&1; then
    skip "clang-tidy" "clang-tidy not installed"
elif ! command -v cmake >/dev/null 2>&1; then
    skip "clang-tidy" "cmake not installed; cannot generate compile_commands.json"
else
    compile_db="build/linux-dev/compile_commands.json"
    if [ ! -f "$compile_db" ]; then
        cmake --preset linux-dev -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >/dev/null 2>&1 || true
    fi
    if [ ! -f "$compile_db" ]; then
        skip "clang-tidy" "compile_commands.json unavailable"
    else
        tidy_files=()
        while IFS= read -r -d '' file; do
            tidy_files+=("$file")
        done < <(find src tools test -type f -name '*.c' -print0 | sort -z)
        # Inline tidy config (no .clang-tidy in this lane's scope). Two narrow
        # exclusions: clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling
        # flags every memset/memcpy/fprintf (including the lead skeleton);
        # bounded glib APIs plus -Wformat=2 cover those call sites here.
        # clang-analyzer-optin.core.EnumCastOutOfRange expects a single
        # enumerator and false-positives on GLib flag combinations such as
        # G_SUBPROCESS_FLAGS_STDIN_PIPE|STDOUT_PIPE|STDERR_PIPE (bw_client.c),
        # where bitwise combination of valid flags is the API contract.
        tidy_config=$'Checks: "clang-analyzer-*,-clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling,-clang-analyzer-optin.core.EnumCastOutOfRange,bugprone-unchecked-ret-val,bugprone-infinite-loop,bugprone-suspicious-include"\nWarningsAsErrors: "clang-analyzer-*,bugprone-unchecked-ret-val,bugprone-infinite-loop,bugprone-suspicious-include"\nHeaderFilterRegex: ".*"'
        if clang-tidy --config="$tidy_config" \
            --extra-arg=-Wall --extra-arg=-Wextra --extra-arg=-Wpedantic \
            --extra-arg=-Wformat=2 -p build/linux-dev "${tidy_files[@]}"; then
            pass "clang-tidy (${#tidy_files[@]} files)"
        else
            fail "clang-tidy" "see output above"
        fi
    fi
fi

echo "check.sh finished: failures=$failures"
[ "$failures" -eq 0 ] || exit 1
exit 0
