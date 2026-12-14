#!/usr/bin/env python3
"""Exercise native BRC-100 call 4 over loopback HTTP with an offline wallet."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


ORIGIN = "https://history.example"
OTHER = "https://other.example"
UNAPPROVED = "https://denied.example"
ABSENT = (1 << 64) - 1
FIXTURE = Path(__file__).resolve().parents[2] / "bendbsv/conformance/fixtures/m4-funding/funding.json"


def varint(value):
    if value < 253:
        return bytes([value])
    tag, width = (253, 2) if value <= 65535 else (254, 4) if value <= 0xffffffff else (255, 8)
    return bytes([tag]) + value.to_bytes(width, "little")


def field(value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    return varint(len(value)) + value


def labels(*values):
    return varint(len(values)) + b"".join(map(field, values))


class Reader:
    def __init__(self, body):
        self.body = body

    def take(self, size):
        assert size <= len(self.body), (size, self.body.hex())
        value, self.body = self.body[:size], self.body[size:]
        return value

    def number(self):
        code = self.take(1)[0]
        return code if code < 253 else int.from_bytes(self.take({253: 2, 254: 4, 255: 8}[code]), "little")

    def field(self):
        size = self.number()
        return None if size == ABSENT else self.take(size)

    def text(self):
        value = self.field()
        return value.decode() if value is not None else None

    def array(self, item):
        count = self.number()
        return None if count == ABSENT else [item() for _ in range(count)]


def history(body):
    r = Reader(body)
    assert r.take(1) == b"\0", body
    total = r.number()
    records = []

    def input_row():
        return (r.take(32).hex(), r.number(), r.number(), r.field(), r.field(), r.text(), r.number())

    def output_row():
        return (r.number(), r.number(), r.field(), r.take(1)[0], r.text(), r.text(), r.array(r.text), r.text())

    while r.body:
        records.append({
            "txid": r.take(32).hex(), "amount": r.number(), "status": r.take(1)[0], "outgoing": r.take(1)[0],
            "description": r.text(), "labels": r.array(r.text), "version": r.number(), "locktime": r.number(),
            "inputs": r.array(input_row), "outputs": r.array(output_row),
        })
    return total, records


def list_request(*terms, mode=255, include=(255,) * 6, limit=ABSENT, offset=ABSENT, seek=255):
    return labels(*terms) + bytes([mode, *include]) + varint(limit) + varint(offset) + bytes([seek])


def reference(row):
    found = [value for value in row["labels"] if value.startswith("reference ")]
    assert len(found) == 1 and re.fullmatch(r"reference [0-9a-f]{36}", found[0]), found
    return bytes.fromhex(found[0][10:])


def payment_request(script, amount, name, *terms):
    no = varint(ABSENT)
    return b"".join([
        field(name), no, no, varint(1), field(script), varint(amount), field("Fixture payout"),
        no, no, no, no, varint(2), labels(*terms),
        bytes([1, 0, 255, 255]), no, bytes([255, 255]), no, no, bytes([0]),
    ])


def import_request(fixture):
    from base64 import b64decode
    return b"".join([
        field(bytes.fromhex(fixture["atomic"])), varint(2),
        bytes([0, 1]), bytes.fromhex(fixture["sender"]), field(b64decode(fixture["prefix"])),
        field(b64decode(fixture["suffix"])), bytes([1, 2]), field(fixture["basket"]),
        field(fixture["instructions"]), labels(fixture["tag"]), labels("funding", "fruit"),
        field("Synthetic wallet funding"), bytes([255]),
    ])


class Endpoint:
    def __init__(self, binary, worker, work, header):
        self.binary = binary
        self.worker = worker
        self.profile = work / "profile"
        self.archive = work / "archive"
        self.log = work / "wallet.log"
        self.service = None
        self.command("init")
        (self.profile / "identity.key").write_bytes(bytes(31) + b"\x01")
        tip = json.dumps({"height": str(header["height"]), "headerIdHex": header["id"]}, separators=(",", ":"))
        self.archive.write_text(
            "#!/usr/bin/env python3\nimport sys\n"
            f"if sys.argv[3:] == ['tip']: print({tip!r})\n"
            f"elif sys.argv[3:] == ['read', {str(header['height'])!r}]: "
            f"sys.stdout.buffer.write(bytes.fromhex({header['header']!r}))\n"
            "else: sys.exit(1)\n", encoding="utf-8",
        )
        os.chmod(self.archive, 0o700)

    def command(self, method, *args):
        subprocess.run([self.binary, method, self.profile, *args], check=True, capture_output=True)

    def wait(self, pattern, start=0):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            log = self.log.read_text(encoding="utf-8", errors="replace")
            found = re.search(pattern, log[start:], re.M)
            if found:
                return found[1]
            if self.service.poll() is not None:
                break
            time.sleep(0.03)
        raise AssertionError(f"Missing {pattern!r} in native log: {log}")

    def start(self):
        offset = self.log.stat().st_size if self.log.exists() else 0
        with self.log.open("ab") as log:
            self.service = subprocess.Popen(
                [self.binary, "serve", self.profile, self.worker, self.archive, self.archive.parent, "0"],
                stdout=log, stderr=log,
            )
        self.port = int(self.wait(r"^Ready http://(?:localhost|127\.0\.0\.1):(\d+)", offset))

    def stop(self):
        if self.service is not None:
            self.service.terminate()
            self.service.wait(timeout=10)
            self.service = None

    def call(self, method, body=b"", origin=ORIGIN):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=25)
        try:
            conn.request("POST", "/" + method, body, {"Origin": origin, "Content-Type": "application/octet-stream"})
            response = conn.getresponse()
            data = response.read()
            assert response.status == 200 and response.getheader("Access-Control-Allow-Origin") == origin, data
            return data
        finally:
            conn.close()

    def review(self, method, body, kind, approve=True):
        offset = self.log.stat().st_size
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(self.call, method, body)
            ticket = self.wait(r"Review ([a-f0-9]{36}) " + kind + " from ", offset)
            self.command("approve-action" if approve else "reject-action", ticket)
            return result.result()


def test(endpoint, fixture):
    endpoint.start()
    endpoint.command("approve", ORIGIN)
    endpoint.command("approve", OTHER)
    assert endpoint.call("listActions", list_request(seek=0), UNAPPROVED)[0] == 1
    assert history(endpoint.call("listActions", list_request())) == (0, [])
    assert endpoint.review("internalizeAction", import_request(fixture), "import") == b"\0"
    total, [incoming] = history(endpoint.call("listActions", list_request("funding", include=(1, 0, 0, 0, 1, 1))))
    assert total == 1 and incoming["txid"] == bytes.fromhex(fixture["txid"])[::-1].hex()
    assert incoming["outgoing"] == 0 and incoming["status"] == 1 and incoming["description"] == "Synthetic wallet funding", incoming
    assert incoming["inputs"] is None
    assert incoming["labels"][:2] == ["funding", "fruit"]
    assert incoming["outputs"][1][2:] == (b"\x51", 1, "Synthetic wallet funding", fixture["basket"],
                                         [fixture["tag"]], fixture["instructions"])

    # BRC-46 uses the same authorized binary endpoint and persistent snapshot.
    basket = fixture["basket"]
    release = field(basket) + bytes.fromhex(incoming["txid"]) + varint(1)
    list_basket = field(basket) + bytes([0, 255, 255, 255, 255, 255]) + varint(ABSENT) + b"\0\xff"
    endpoint.stop()
    endpoint.start()
    state_file = endpoint.profile / "wallet.snapshot"
    retained = state_file.read_bytes()
    listed = Reader(endpoint.call("listOutputs", list_basket))
    assert listed.take(1) == b"\0" and listed.number() == 1
    assert endpoint.call("relinquishOutput", release, UNAPPROVED)[0] == 1
    assert endpoint.call("relinquishOutput", release, OTHER)[0] == 1
    assert endpoint.call("relinquishOutput", field("other tokens") + bytes.fromhex(incoming["txid"]) + b"\x01")[0] == 1
    assert endpoint.call("relinquishOutput", release[:-1] + b"\x02")[0] == 1
    assert endpoint.call("relinquishOutput", release + b"\0")[0] == 6
    assert state_file.read_bytes() == retained
    assert endpoint.call("relinquishOutput", release) == b"\0"
    endpoint.stop()
    endpoint.start()
    empty_list = Reader(endpoint.call("listOutputs", list_basket))
    assert empty_list.take(1) == b"\0" and empty_list.number() == 0
    _, [released] = history(endpoint.call("listActions", list_request("funding", include=(1, 0, 0, 0, 1, 1))))
    expected = list(incoming["outputs"][1])
    expected[5] = None
    assert released["outputs"] == [incoming["outputs"][0], tuple(expected)]
    assert released["outputs"][1][3] == 1
    assert endpoint.call("relinquishOutput", release)[0] == 1

    payout = bytes.fromhex("76a914" + "ab" * 20 + "88ac")
    def make(name, correlator):
        return payment_request(payout, 1234, name, correlator, "fruit")

    assert endpoint.call("createAction", make("Reserved reference label", "reference aa"))[0] == 6
    assert endpoint.review("createAction", make("Abandoned payment", "abandoned"), "draft")[0] == 0
    endpoint.stop()
    endpoint.start()
    include_labels = (1, 0, 1, 1, 0, 1)
    query = lambda *terms: history(endpoint.call("listActions", list_request(*terms, include=include_labels)))
    total, [abandoned] = query("abandoned")
    assert total == 1 and abandoned["status"] == 5 and abandoned["inputs"] is None and abandoned["outputs"] is None
    abort = field(reference(abandoned))
    assert endpoint.call("abortAction", abort, OTHER)[0] == 8
    assert endpoint.call("abortAction", abort) == b"\0"
    assert query("abandoned") == (0, [])
    assert endpoint.call("signAction", b"\0" + abort + b"\0")[0] == 1

    draft = Reader(endpoint.review("createAction", make("Recovered payment", "correlator"), "draft"))
    assert draft.take(3) == b"\0\0\0"
    assert draft.number() == ABSENT and draft.number() == ABSENT and draft.take(1) == b"\x01"
    unsigned_id = draft.field()[4:36][::-1].hex()
    # Leave the reference field unread. Obtain the reference from history after restarting.
    endpoint.stop()
    endpoint.start()
    assert history(endpoint.call("listActions", list_request("correlator"), OTHER)) == (0, [])
    assert endpoint.call("listActions", list_request("correlator", seek=0), UNAPPROVED)[0] == 1
    snapshot = endpoint.profile / "wallet.snapshot"
    before = snapshot.read_bytes()
    assert endpoint.call("listActions", list_request("p scheme private"))[0] == 6
    assert endpoint.call("listActions", list_request("action time from wrong"))[0] == 6
    assert endpoint.call("listActions", list_request("action time from 1", "action time from 2"))[0] == 6
    assert endpoint.call("listActions", list_request("action time from 4", "action time to 4"))[0] == 6
    assert endpoint.call("listActions", list_request("fruit", offset=0x100000000))[0] == 6
    assert endpoint.call("listActions", list_request("fruit") + b"\0")[0] == 6
    assert endpoint.call("listActions", labels(b"\xff") + list_request()[1:])[0] == 6
    assert endpoint.call("listActions", list_request("fruit", include=(2, 0, 0, 0, 0, 0)))[0] == 6
    assert snapshot.read_bytes() == before
    for include in [(255,) * 6, (0,) * 6]:
        total, [hidden] = history(endpoint.call("listActions", list_request("correlator", include=include)))
        assert total == 1 and hidden["labels"] is None and hidden["inputs"] is None and hidden["outputs"] is None

    # Normalize ordinary labels and let Bend compute fully filtered totals and pages.
    total, [page] = history(endpoint.call("listActions", list_request(" FRUIT ", limit=1, offset=1)))
    assert total == 2 and page["description"] == "Recovered payment"
    assert history(endpoint.call("listActions", list_request("fruit", limit=1, offset=2))) == (2, [])
    assert history(endpoint.call("listActions", list_request("fruit", "missing", mode=1)))[0] == 2
    total, [both] = history(endpoint.call("listActions", list_request("fruit", "correlator", mode=2)))
    assert total == 1 and both["txid"] == unsigned_id
    total, [pending] = history(endpoint.call("listActions", list_request(
        "correlator", "action time from 1", include=(1,) * 6,
    )))
    assert total == 1 and pending["status"] == 5 and pending["txid"] == unsigned_id
    assert pending["outgoing"] == 1 and pending["version"] == 2 and pending["locktime"] == 0
    assert pending["amount"] == 1234 and pending["description"] == "Recovered payment"
    assert pending["inputs"][0][0] == incoming["txid"]
    assert pending["inputs"][0][1:3] == (0, 2500)
    assert pending["inputs"][0][3] == incoming["outputs"][0][2]
    assert pending["inputs"][0][4:] == (b"", "Wallet funding input", 0xffffffff)
    assert pending["outputs"][0] == (0, 1234, payout, 0, "Fixture payout", None, None, None)
    assert pending["outputs"][1][3:6] == (0, "Wallet change", None)
    total, [scripts_omitted] = history(endpoint.call("listActions", list_request(
        "correlator", include=(0, 1, 0, 0, 1, 0),
    )))
    assert total == 1 and scripts_omitted["inputs"][0][3:5] == (None, None)
    assert scripts_omitted["outputs"][0][2] is None
    timestamp = next(value for value in pending["labels"] if value.startswith("action time "))
    stamp = int(timestamp.removeprefix("action time "))
    assert query("correlator", f"action time to {stamp}") == (0, [])
    assert query("correlator", f"action time from {stamp}", f"action time to {stamp + 1}")[0] == 1
    assert query("action time from 1")[0] == 2
    sign = b"\0" + field(reference(pending)) + b"\0"
    assert endpoint.call("signAction", sign, OTHER)[0] == 1
    assert endpoint.review("signAction", sign, "signing", approve=False)[0] == 1
    assert snapshot.read_bytes() == before
    expected_ref = reference(pending)
    signed = Reader(endpoint.review("signAction", sign, "signing"))
    assert signed.take(2) == b"\0\x01"
    signed_id = signed.take(32).hex()

    endpoint.stop()
    endpoint.start()
    total, [settled] = history(endpoint.call("listActions", list_request(
        "correlator", "action time from 1", include=(1,) * 6,
    )))
    assert total == 1 and settled["status"] == 4 and settled["txid"] == signed_id
    assert reference(settled) == expected_ref and timestamp in settled["labels"]
    assert settled["inputs"][0][4] and settled["outputs"][1][3:6] == (1, "Wallet change", "change")
    assert query("abandoned") == (0, [])
    assert endpoint.call("signAction", sign)[0] == 1
    assert endpoint.call("abortAction", field(expected_ref))[0] == 8
    assert history(endpoint.call("listActions", list_request("fruit"), OTHER)) == (0, [])
    endpoint.command("revoke", ORIGIN)
    assert endpoint.call("listActions", list_request("fruit", seek=0))[0] == 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("endpoint", type=Path)
    parser.add_argument("worker", type=Path)
    parser.add_argument("--fixture", type=Path, default=FIXTURE)
    args = parser.parse_args()
    fixture = json.loads(args.fixture.read_text(encoding="utf-8"))["mixedImport"]
    with tempfile.TemporaryDirectory(prefix="bendbsv-native-history-") as tmp:
        endpoint = Endpoint(args.endpoint.resolve(), args.worker.resolve(), Path(tmp), fixture["header"])
        try:
            test(endpoint, fixture)
        finally:
            endpoint.stop()
    print("NATIVE_BRC100_HISTORY_OK restart filtering pagination omissions origin denial recovered_sign recovered_abort brc46_relinquish")


if __name__ == "__main__":
    main()
