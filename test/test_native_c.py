#!/usr/bin/env python3
"""Build and run native-c/wallet_shell.c strictly against an installed libbendbsv release archive."""

import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--c-archive", type=Path, required=True, help="Path to libbendbsv-*.tar.gz release archive.")
    args = parser.parse_args()

    archive = args.c_archive.resolve()
    assert archive.is_file(), f"missing C archive: {archive}"

    with tempfile.TemporaryDirectory(prefix="bendbsv-wallet-c-test-") as tmp:
        work = Path(tmp)
        extract = work / "prefix"
        extract.mkdir()
        subprocess.run(["tar", "-xzf", str(archive), "-C", str(extract)], check=True)
        prefixes = [p for p in extract.iterdir() if p.is_dir()]
        assert len(prefixes) == 1
        c_prefix = prefixes[0]

        src_dir = work / "native-c"
        shutil.copytree(ROOT / "native-c", src_dir)
        subprocess.run(["make", f"BENDBSV_PREFIX={c_prefix}", "all", "test_brc100_boundaries"], cwd=src_dir, check=True)

        data_dir = work / "wallet-data"
        data_dir.mkdir()
        out = subprocess.check_output(
            [
                str(src_dir / "wallet_shell"),
                str(c_prefix / "libexec/bendbsv-worker"),
                str(c_prefix / "libexec/bendbsv-wallet-worker"),
                str(data_dir),
            ],
            text=True,
        ).strip()
        assert out.startswith("NATIVE_C_WALLET_OK "), out
        assert "bob_sats=3000" in out and "cas_restart=ok" in out and "brc77_78=ok" in out, out
        assert (data_dir / "alice.cas").is_file() and (data_dir / "bob.cas").is_file()
        print(out, flush=True)

        boundary_dir = work / "boundary-data"
        boundary_dir.mkdir(mode=0o700)
        bout = subprocess.check_output(
            [
                str(src_dir / "test_brc100_boundaries"),
                str(c_prefix / "libexec/bendbsv-worker"),
                str(c_prefix / "libexec/bendbsv-wallet-worker"),
                str(boundary_dir),
            ],
            text=True,
        ).strip()
        assert bout.startswith("NATIVE_C_BOUNDARIES_OK "), bout
        print(bout, flush=True)


if __name__ == "__main__":
    main()
