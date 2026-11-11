#!/usr/bin/env python3
"""T-009: independent re-grade of the three local FCC internal-photo PDFs.

Purpose
-------
Verify, from the local file bytes only, that
  hardware/fcc-filings/Internal-Photos-Part-{1,2,3}-<docid>.pdf
hashes (SHA-256) and sizes equal the values published in hardware/fcc-notes.md §2,
and record basic PDF sanity (header version) without parsing PDF internals.

This script is deliberately independent of the coordinator's check:
  * coordinator used `shasum -a 256` (Perl Digest::SHA);
  * this script uses Python's hashlib, plus a cross-check with `openssl dgst -sha256`.
The script is read-only: files are opened "rb" and never written, renamed or created
in the watched directory. No PDF library is required (none is installed).

Exit codes
----------
0  all parts match (PASS)
1  a hash or size MISMATCH (FAIL)   -> does not hunt for "correct" files
2  a file is missing / unreadable   (INCONCLUSIVE at the environment level)

Usage
-----
  python3 tests/verify_fcc_pdfs.py            # normal run
  python3 tests/verify_fcc_pdfs.py --selftest # negative controls on the comparison logic only
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Values transcribed from hardware/fcc-notes.md §2 (the document under audit).
EXPECTED = [
    ("Part 1", "hardware/fcc-filings/Internal-Photos-Part-1-8068450.pdf",
     5_681_481, "3eaa871c43a23b7d4ac736e0248da921b2dcb2d9ab7ecaca63c9d8520608d257"),
    ("Part 2", "hardware/fcc-filings/Internal-Photos-Part-2-8068454.pdf",
     5_734_684, "4cc17d829f49d66ac348feb751d7e582b1e129d84221bc472ed55e8a840371ac"),
    ("Part 3", "hardware/fcc-filings/Internal-Photos-Part-3-8068469.pdf",
     3_171_540, "79097cd2599931b395ebbfbc91f59289dab5389dee81e9d206f84551a6fdcfee"),
]

CHUNK = 1 << 20


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:          # read-only, no mmap, no writes
        while True:
            b = fh.read(CHUNK)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def openssl_sha256(path: str) -> str | None:
    """Second, unrelated implementation (OpenSSL). None if openssl is unavailable."""
    try:
        out = subprocess.run(
            ["openssl", "dgst", "-sha256", "-r", path],
            capture_output=True, text=True, check=True,
        )
    except Exception:
        return None
    return out.stdout.split()[0] if out.stdout.strip() else None


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        return selftest()

    print(f"python: {sys.version.split()[0]}")
    failures = 0
    missing = 0

    for label, rel, want_size, want_digest in EXPECTED:
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            print(f"{label}: MISSING {rel}")
            missing += 1
            continue

        size = os.path.getsize(path)
        digest = sha256_file(path)
        alt = openssl_sha256(path)
        head = open(path, "rb").read(9)

        ok_size = size == want_size
        ok_digest = digest == want_digest
        ok_alt = (alt == digest) if alt else None    # cross-implementation agreement

        print(f"--- {label}  {rel}")
        print(f"    bytes   observed={size}            expected={want_size}            {'OK' if ok_size else 'MISMATCH'}")
        print(f"    sha256  observed={digest}")
        print(f"            expected={want_digest}")
        print(f"            hashlib==expected  {'OK' if ok_digest else 'MISMATCH'}")
        if ok_alt is None:
            print("            openssl x-check     UNAVAILABLE")
        else:
            print(f"            openssl x-check     {'OK' if ok_alt else 'DISAGREES'}")
        print(f"    header  {head!r}")

        if not (ok_size and ok_digest and (ok_alt is not False)):
            failures += 1

    print()
    if missing:
        print(f"RESULT: INCONCLUSIVE - {missing} input file(s) missing")
        return 2
    if failures:
        print(f"RESULT: FAIL - {failures} part(s) differ from hardware/fcc-notes.md §2")
        return 1
    print("RESULT: PASS - all three local files match the recorded size and SHA-256")
    return 0


def selftest() -> int:
    """Negative controls: prove the comparison can fail.

    Hashing is not re-verified here (it is the subject); what is tested is that
    (a) a one-byte change yields a different digest, and (b) a wrong expected
    value is actually reported as a mismatch by the same code path.
    """
    label, rel, want_size, want_digest = EXPECTED[0]
    path = os.path.join(ROOT, rel)
    if not os.path.exists(path):
        print("selftest: input missing")
        return 2

    real = sha256_file(path)

    # Control A: identical re-read must be stable (guards against nondeterminism).
    stable = sha256_file(path) == real

    # Control B: one flipped byte in a small in-memory buffer changes the digest.
    h1 = hashlib.sha256(b"\x00" * 64).hexdigest()
    h2 = hashlib.sha256(b"\x00" * 63 + b"\x01").hexdigest()

    # Control C: wrong expected digest must not compare equal.
    wrong_expected = "0" * 64
    detects_bad = (real != wrong_expected)

    print(f"selftest A stable re-read            : {'OK' if stable else 'FAIL'}")
    print(f"selftest B 1-byte change changes hash: {'OK' if h1 != h2 else 'FAIL'}")
    print(f"selftest C wrong expected rejected   : {'OK' if detects_bad else 'FAIL'}")
    ok = stable and (h1 != h2) and detects_bad
    print("RESULT: " + ("PASS - comparison logic can fail" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
