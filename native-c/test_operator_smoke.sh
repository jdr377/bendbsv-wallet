#!/usr/bin/env bash
# Lane 2 operator-bridge smoke test (bsv-c8yt.4.3.2).
#
# Drives the real `wallet_endpoint serve-operator` child over stdio pipes
# against a fresh temporary profile, then proves plain `serve` still
# answers a BRC-5 getVersion request. Run inside the Linux dev container:
#
#   make BENDBSV_PREFIX=/tmp/bw-prefix
#   BENDBSV_PREFIX=/tmp/bw-prefix ./test_operator_smoke.sh
#
# The profile and every artifact stay under a mktemp directory in /tmp.
set -u

here=$(cd "$(dirname "$0")" && pwd)
endpoint="$here/wallet_endpoint"
archive_tool="$here/header_archive"
prefix=${BENDBSV_PREFIX:-/tmp/bw-prefix}
worker="$prefix/libexec/bendbsv-worker"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

[ -x "$endpoint" ] || fail "wallet_endpoint not built at $endpoint"
[ -x "$archive_tool" ] || fail "header_archive not built at $archive_tool"
[ -x "$worker" ] || fail "bendbsv-worker not found at $worker (set BENDBSV_PREFIX)"

work=$(mktemp -d /tmp/operator-smoke-XXXXXXXX)
case "$work" in
    /tmp/operator-smoke-*) ;;
    *) fail "unexpected work dir $work" ;;
esac
profile="$work/profile"
archive_dir="$work/headers"
mkdir -p "$archive_dir"
chmod 700 "$archive_dir"
stderr_log="$work/stderr.log"
plain_out="$work/plain.out"

cleanup() {
    if [ -n "${op_pid:-}" ] && kill -0 "$op_pid" 2>/dev/null; then
        kill "$op_pid" 2>/dev/null
        wait "$op_pid" 2>/dev/null
    fi
    if [ -n "${plain_pid:-}" ] && kill -0 "$plain_pid" 2>/dev/null; then
        kill "$plain_pid" 2>/dev/null
        wait "$plain_pid" 2>/dev/null
    fi
    rm -rf "$work"
}
trap cleanup EXIT

"$endpoint" init "$profile" || fail "wallet_endpoint init failed"

PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
export OPERATOR_SMOKE_ENDPOINT="$endpoint"
export OPERATOR_SMOKE_PROFILE="$profile"
export OPERATOR_SMOKE_WORKER="$worker"
export OPERATOR_SMOKE_ARCHIVE_TOOL="$archive_tool"
export OPERATOR_SMOKE_ARCHIVE_DIR="$archive_dir"
export OPERATOR_SMOKE_STDERR="$stderr_log"
export OPERATOR_SMOKE_PORT="$PORT"

python3 - <<'PY'
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time

endpoint = os.environ["OPERATOR_SMOKE_ENDPOINT"]
profile = os.environ["OPERATOR_SMOKE_PROFILE"]
worker = os.environ["OPERATOR_SMOKE_WORKER"]
archive_tool = os.environ["OPERATOR_SMOKE_ARCHIVE_TOOL"]
archive_dir = os.environ["OPERATOR_SMOKE_ARCHIVE_DIR"]
stderr_path = os.environ["OPERATOR_SMOKE_STDERR"]
port = os.environ["OPERATOR_SMOKE_PORT"]

counter = 0


def check(cond, message):
    if not cond:
        raise AssertionError(message)


def fetch_grants(snapshot):
    return snapshot["grants"]


stderr_file = open(stderr_path, "wb")
proc = subprocess.Popen(
    [endpoint, "serve-operator", profile, worker, archive_tool, archive_dir, port],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=stderr_file,
)


def send_raw(line):
    if isinstance(line, str):
        line = line.encode()
    proc.stdin.write(line + b"\n")
    proc.stdin.flush()
    response = proc.stdout.readline()
    check(response, "no response frame (process exited?)")
    return json.loads(response.decode())


def call(op, params=None, protocol=1):
    global counter
    counter += 1
    frame = {"id": f"bw-{counter}", "protocol": protocol, "op": op}
    if params is not None:
        frame["params"] = params
    return send_raw(json.dumps(frame))


def ok_result(response, what):
    check(response.get("ok") is True, f"{what}: expected ok, got {json.dumps(response)[:400]}")
    return response["result"]


def error_code(response, what):
    check(response.get("ok") is False, f"{what}: expected error, got {json.dumps(response)[:400]}")
    return response["error"]["code"]


try:
    hello = ok_result(call("hello"), "hello")
    check(hello["protocol_version"] == 1, "hello protocol_version")
    check(re.fullmatch(r"[0-9a-f]{32}", hello["instance_id"]), "hello instance_id is 32 hex")
    check(hello["wallet_version"] == "bendbsv-native-0.1.0", "hello wallet_version")
    check(hello["bridge_version"] == "operator/1", "hello bridge_version")
    check(hello["network"] == "mainnet", "hello network")
    for cap in ("snapshot", "history", "grant", "send_draft", "shutdown"):
        check(cap in hello["capabilities"], f"hello capabilities contains {cap}")
    instance = hello["instance_id"]
    print("PASS hello")

    snap = ok_result(call("snapshot"), "snapshot")
    check(snap["instance_id"] == instance, "snapshot instance matches hello")
    check(snap["profile_name"], "snapshot profile_name present")
    check(snap["balances"]["available"] is True, f"snapshot balances available: {snap['balances']}")
    for field in ("confirmed_sats", "pending_sats", "spendable_sats", "held_sats", "reserved_sats"):
        check(snap["balances"][field] == "0", f"snapshot balances {field} zero")
    check(snap["balances"]["output_count"] == 0, "snapshot output_count 0")
    # An empty header archive still answers the genesis tip (height 0).
    check(snap["health"]["tip_height"] == "0", f"empty archive tip height: {snap['health']}")
    check(snap["health"]["tip_id"] == "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000",
          "empty archive tip id is genesis")
    check(snap["health"]["sync_state"] == "unknown", "no discovery configured -> unknown")
    check(snap["health"]["last_refresh_ms"] is None, "last_refresh null before refresh")
    check(snap["pending_origins"] == [] and snap["reviews"] == [], "no pending/reviews on fresh profile")
    check(fetch_grants(snap) == [], "no grants on fresh profile")
    print("PASS snapshot")

    snap = ok_result(call("refresh"), "refresh")
    check(isinstance(snap.get("refreshed_at_ms"), int), "refresh refreshed_at_ms")
    check(snap["health"]["last_refresh_ms"] == snap["refreshed_at_ms"], "refresh last_refresh_ms tracked")
    print("PASS refresh")

    granted = ok_result(call("grant", {"origin": "https://app.example"}), "grant")
    check(granted == {"origin": "https://app.example", "granted": True}, f"grant result {granted}")
    snap = ok_result(call("snapshot"), "snapshot after grant")
    check(fetch_grants(snap) == ["https://app.example"], f"grants after grant: {fetch_grants(snap)}")
    granted = ok_result(call("grant", {"origin": "https://app.example"}), "grant again (idempotent)")
    check(granted["granted"] is True, "second grant idempotent")
    print("PASS grant (idempotent)")

    revoked = ok_result(call("revoke", {"origin": "https://app.example"}), "revoke")
    check(revoked == {"origin": "https://app.example", "revoked": True}, "revoke result")
    snap = ok_result(call("snapshot"), "snapshot after revoke")
    check(fetch_grants(snap) == [], "grants empty after revoke")
    ok_result(call("grant", {"origin": "https://app.example"}), "grant again after revoke")
    print("PASS revoke + re-grant")

    history = ok_result(call("history"), "history")
    check(history["total"] == 0 and history["entries"] == [] and history["truncated"] is False,
          f"history empty: {history}")
    check(history["offset"] == 0 and history["limit"] == 50, "history defaults")
    history = ok_result(call("history", {"status": "submitted", "txid": "AB", "limit": 9999}), "history filters")
    check(history["limit"] == 200, "history limit clamped to 200")
    print("PASS history")

    # P2 budget: 1,150 additional saved grants must never overflow the
    # 262144-byte response frame. Snapshot paginates by budget and the
    # grants operation pages explicitly.
    grants_dir = os.path.join(profile, "approved-https")
    check(os.path.isdir(grants_dir), "approved-https dir exists after earlier grant")
    bulk_name = lambda i: ("a" * 60 + ".") * 3 + f"bulk{i:04d}." + "b" * 40 + ".example"
    for i in range(1150):
        fd = os.open(os.path.join(grants_dir, bulk_name(i)),
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
    counter += 1
    max_id = "\x1f" * 128  # Forces the largest JSON encoding of a valid ID.
    frame = json.dumps({"id": max_id, "protocol": 1, "op": "snapshot", "params": {}})
    proc.stdin.write(frame.encode() + b"\n")
    proc.stdin.flush()
    raw_line = proc.stdout.readline()
    check(raw_line and len(raw_line) <= 262144,
          f"snapshot frame within cap ({len(raw_line) if raw_line else 0} bytes)")
    big_snap = json.loads(raw_line.decode())
    check(big_snap.get("ok") is True and big_snap["id"] == max_id, "big snapshot ok with max ID")
    long_id = send_raw(json.dumps({"id": "x" * 24000, "protocol": 1, "op": "snapshot"}))
    check(long_id["id"] is None and error_code(long_id, "long ID") == "malformed",
          "over-limit ID refused without echo")
    result = big_snap["result"]
    check(result["grants_total"] == 1151, f"grants_total {result.get('grants_total')}")
    check(result["grants_truncated"] is True, "snapshot grants truncated by budget")
    check(0 < len(result["grants"]) < 1151, f"snapshot grants page {len(result['grants'])}")
    page = ok_result(call("grants", {"offset": 1145, "limit": 200}), "grants last page")
    check(page["total"] == 1151 and page["offset"] == 1145 and len(page["grants"]) == 6
          and page["truncated"] is False, f"grants last page: {str(page)[:200]}")
    page = ok_result(call("grants", {"offset": 0, "limit": 500}), "grants first page")
    check(len(page["grants"]) == 500 and page["truncated"] is True, "grants first page truncated")
    page = ok_result(call("grants", {"offset": 1151, "limit": 200}), "grants past end")
    check(page["grants"] == [] and page["total"] == 1151 and page["truncated"] is False,
          "grants past end empty")
    # Clean up bulk grants so later checks see the small grant set.
    for i in range(1150):
        os.unlink(os.path.join(grants_dir, bulk_name(i)))
    print("PASS grants paging + byte budget (1150 grants)")

    denied = send_raw("this is not json")
    check(denied["ok"] is False and denied["error"]["code"] == "malformed" and denied["id"] is None,
          f"malformed frame: {denied}")
    ok_result(call("hello"), "hello after malformed")
    print("PASS malformed frame, peer still in sync")

    oversized = send_raw(b"x" * 70000)
    check(oversized["ok"] is False and oversized["error"]["code"] == "frame_too_large" and oversized["id"] is None,
          f"oversized frame: {str(oversized)[:200]}")
    ok_result(call("hello"), "hello after oversized")
    print("PASS oversized frame, peer still in sync")

    exact = json.dumps({"id": "bw-exact", "protocol": 1, "op": "hello"})
    exact = exact + " " * (65536 - len(exact))
    check(len(exact) == 65536, "exact-size frame construction")
    exact_reply = send_raw(exact)
    check(exact_reply.get("ok") is True and exact_reply["id"] == "bw-exact", "exact 65536-byte frame accepted")
    print("PASS exact-size frame accepted")

    check(error_code(call("hello", protocol=2), "bad protocol") == "unsupported_version", "unsupported_version")
    check(error_code(call("no_such_op"), "unknown op") == "unknown_op", "unknown_op")
    check(error_code(call("deny_origin", {"origin": "https://notpending.example"}), "deny none")
          == "not_pending", "deny_origin not_pending")
    stale = call("approve_review", {"ticket": "0" * 36})
    check(error_code(stale, "stale ticket") == "stale_review", "unknown ticket stale_review")
    bad_origin = call("grant", {"origin": "not an origin"})
    check(error_code(bad_origin, "bad grant origin") == "invalid_argument", "invalid origin")
    print("PASS error codes")

    script_hex = "76a914" + "00" * 20 + "88ac"
    draft = call("send_draft", {"script_hex": script_hex, "amount_sats": "1000"})
    check(error_code(draft, "send_draft unfunded") == "insufficient_funds",
          f"send_draft unfunded must be insufficient_funds, got {json.dumps(draft)[:300]}")
    print("PASS send_draft unfunded -> insufficient_funds (no crash)")

    bad_amount = call("send_draft", {"script_hex": script_hex, "amount_sats": "10.5"})
    check(error_code(bad_amount, "bad amount") == "invalid_argument", "decimal amount rejected")
    bad_script = call("send_draft", {"script_hex": "76a91", "amount_sats": "1000"})
    check(error_code(bad_script, "odd hex") == "invalid_argument", "odd hex rejected")
    print("PASS send_draft argument validation")

    # Live pending origins: a dApp waitForAuthentication over HTTP must be
    # visible in snapshot, deniable, and completable by an operator grant.
    import http.client

    # An approved web origin gets exactly the public SEC identity. Raw core
    # operations and operator commands have no route through the HTTP bridge.
    def web_request(method, payload=b""):
        conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=15)
        conn.request("POST", "/" + method, body=payload, headers={
            "Origin": "https://app.example", "Content-Type": "application/octet-stream"})
        response = conn.getresponse()
        body = response.read()
        conn.close()
        return response.status, body

    status, public = web_request("getPublicKey", bytes([1, 255, 255, 255]))
    check(status == 200 and len(public) == 34 and public[0] == 0 and public[1] in (2, 3), "public identity")
    for method in ("exportPrivateKey", "derivePrivateKey", "brc42DerivePrivate", "brc43Derive",
                   "createSignature", "ecdsaSign", "signMessage", "worker", "getPrivateKey"):
        status, data = web_request(method, bytes(32))
        check(status != 200 or data[:1] not in (b"", bytes([0])), "unexpected success for " + method)
    status, data = web_request("getPublicKey", bytes([1, 255, 255, 255, 1]))
    check(status != 200 or data[:1] in (bytes([2]), bytes([6])), "reject extra return flags")
    print("PASS approved origin public-only signer boundary")

    # Linux session workers receive only their private socket and /dev/null.
    # A granted web client must never gain an inherited operator/profile FD.
    from pathlib import Path
    children = Path(f"/proc/{proc.pid}/task/{proc.pid}/children").read_text().split()
    checked = set()
    for pid in children:
        task = Path("/proc") / pid
        exe = (task / "exe").resolve().name
        if exe not in ("bendbsv-worker", "bendbsv-wallet-worker"):
            continue
        links = {fd.name: os.readlink(fd) for fd in (task / "fd").iterdir()}
        check(set(links) == {"0", "1", "2"}, "worker inherited extra descriptors")
        check(links["0"].startswith("socket:[") and links["0"] == links["1"], "worker channel")
        check(links["2"] == "/dev/null", "worker stderr")
        checked.add(exe)
    check(checked == {"bendbsv-worker", "bendbsv-wallet-worker"}, "missing core session worker")
    print("PASS worker descriptor isolation", sorted(checked))

    def wait_auth(origin_value, sink):
        try:
            conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=15)
            conn.request(
                "POST",
                "/waitForAuthentication",
                body=b"",
                headers={
                    "Origin": origin_value,
                    "Content-Type": "application/octet-stream",
                    "Content-Length": "0",
                },
            )
            resp = conn.getresponse()
            sink["value"] = (resp.status, resp.read())
            conn.close()
        except Exception as exc:  # noqa: BLE001
            sink["error"] = repr(exc)

    def poll_pending(origin_value):
        deadline = time.time() + 10
        while time.time() < deadline:
            snap = ok_result(call("snapshot"), "snapshot pending poll")
            if any(p["origin"] == origin_value for p in snap["pending_origins"]):
                return snap
            time.sleep(0.05)
        raise AssertionError(f"origin {origin_value} never became pending")

    deny_origin_value = f"http://localhost:{port}"
    sink = {}
    thread = threading.Thread(target=wait_auth, args=(deny_origin_value, sink), daemon=True)
    thread.start()
    snap = poll_pending(deny_origin_value)
    entry = [p for p in snap["pending_origins"] if p["origin"] == deny_origin_value][0]
    check(isinstance(entry["expires_at_ms"], int), "pending expires_at_ms numeric")
    denied = ok_result(call("deny_origin", {"origin": deny_origin_value}), "deny_origin live")
    check(denied == {"origin": deny_origin_value, "denied": True}, f"deny result {denied}")
    thread.join(timeout=10)
    check("value" in sink and sink["value"][1][:1] == b"\x01", f"denied waiter wire error: {sink}")
    print("PASS live pending origin listed and denied")

    grant_origin_value = f"http://127.0.0.1:{port}"
    sink = {}
    thread = threading.Thread(target=wait_auth, args=(grant_origin_value, sink), daemon=True)
    thread.start()
    poll_pending(grant_origin_value)
    ok_result(call("grant", {"origin": grant_origin_value}), "grant completes pending wait")
    thread.join(timeout=10)
    check("value" in sink and sink["value"] == (200, b"\x00"), f"granted waiter reply: {sink}")
    print("PASS pending wait completed by operator grant")

    shutdown = ok_result(call("shutdown"), "shutdown")
    check(shutdown == {"shutdown": True}, "shutdown result")
    proc.stdin.close()
    code = proc.wait(timeout=10)
    check(code == 0, f"operator process exit code {code}, expected 0")
    print("PASS shutdown exits 0")

    # The HTTP port must be free once the operator child has exited.
    probe = socket.socket()
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        probe.bind(("127.0.0.1", int(port)))
    finally:
        probe.close()
    print("PASS port free after exit")

    # A partial line at EOF is discarded: no frame, clean exit.
    proc2 = subprocess.Popen(
        [endpoint, "serve-operator", profile, worker, archive_tool, archive_dir, port],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=stderr_file,
    )
    proc2.stdin.write(b'{"id":"bw-partial","protocol":1,"op":"hello"')
    proc2.stdin.flush()
    proc2.stdin.close()
    leftover = proc2.stdout.read()
    code2 = proc2.wait(timeout=10)
    check(code2 == 0, f"EOF exit code {code2}")
    check(leftover == b"", f"partial line produced output: {leftover[:100]!r}")
    print("PASS partial line at EOF discarded, clean exit")
except Exception as exc:  # noqa: BLE001 - surface the frame context below
    try:
        proc.kill()
    except Exception:
        pass
    with open(stderr_path, "rb") as handle:
        tail = handle.read()[-2000:].decode(errors="replace")
    print(f"FAIL: {exc}", file=sys.stderr)
    print(f"--- child stderr tail ---\n{tail}", file=sys.stderr)
    sys.exit(1)
PY
[ $? -eq 0 ] || fail "operator python driver failed (see above)"

grep -q "Ready" "$stderr_log" && fail "operator mode leaked a Ready line to stderr log file check" || true

echo "--- plain serve regression ---"
"$endpoint" serve "$profile" "$worker" "$archive_tool" "$archive_dir" "$PORT" </dev/null >"$plain_out" 2>"$work/plain.stderr" &
plain_pid=$!
ready=""
for _ in $(seq 1 50); do
    if grep -q "Ready" "$plain_out" 2>/dev/null; then
        ready=1
        break
    fi
    sleep 0.1
done
[ -n "$ready" ] || fail "plain serve did not print Ready line"
grep -q "Ready http://" "$plain_out" || fail "plain serve Ready line shape changed"

python3 - "$PORT" <<'PY'
import http.client
import sys

port = sys.argv[1]
conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=5)
conn.request(
    "POST",
    "/getVersion",
    body=b"",
    headers={
        "Origin": f"http://127.0.0.1:{port}",
        "Content-Type": "application/octet-stream",
        "Content-Length": "0",
    },
)
resp = conn.getresponse()
body = resp.read()
assert resp.status == 200, resp.status
assert body[0] == 0, body
assert body[1:] == b"bendbsv-native-0.1.0", body
print("PASS plain serve getVersion unchanged")

# Operator operations must be unreachable over loopback HTTP, even from a
# granted origin: /snapshot is not a BRC-100 method (wire error code 2).
conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=5)
conn.request(
    "POST",
    "/snapshot",
    body=b"",
    headers={
        "Origin": "https://app.example",
        "Content-Type": "application/octet-stream",
        "Content-Length": "0",
    },
)
resp = conn.getresponse()
body = resp.read()
assert resp.status == 200, resp.status
assert body and body[0] == 2, body
print("PASS operator op unreachable over HTTP (method unavailable)")
PY
[ $? -eq 0 ] || fail "plain serve getVersion check failed"

kill "$plain_pid" 2>/dev/null
wait "$plain_pid" 2>/dev/null
plain_pid=""

echo "OPERATOR_SMOKE_OK"
