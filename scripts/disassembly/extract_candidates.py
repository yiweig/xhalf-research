#!/usr/bin/env python3
"""T-015: materialize the two owner-approved executable candidates from 2.00.

Deterministic, bounds-checked, read-only on the source. Refuses to overwrite an
existing output whose bytes differ from the expected digest; it never deletes.

Usage:
    python3 scripts/disassembly/extract_candidates.py            # extract + verify
    python3 scripts/disassembly/extract_candidates.py --check    # verify only, write nothing

Exit status: 0 on all PASS, 1 on any FAIL/refusal.
"""
from __future__ import annotations

import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SOURCE = os.path.join(ROOT, "firmware/original/2.00/FPUPDATE.DAT")
SOURCE_SIZE = 165_795_434
SOURCE_SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

CANDIDATES = [
    {
        "name": "A updater",
        "start": 0x000200,
        "end": 0x0A2C00,
        "out": os.path.join(ROOT, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"),
        "sha256": "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
    },
    {
        "name": "B main application",
        "start": 0x8FE3D20,
        "end": 0x9E1C120,
        "out": os.path.join(ROOT, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"),
        "sha256": "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    },
]


def sha256_file(path: str, length: int | None = None) -> str:
    h = hashlib.sha256()
    remaining = length
    with open(path, "rb") as f:
        while True:
            n = 1 << 20 if remaining is None else min(1 << 20, remaining)
            if n == 0:
                break
            chunk = f.read(n)
            if not chunk:
                break
            h.update(chunk)
            if remaining is not None:
                remaining -= len(chunk)
    return h.hexdigest()


def main() -> int:
    check_only = "--check" in sys.argv[1:]
    failures: list[str] = []

    # --- input gate ---------------------------------------------------------
    if not os.path.isfile(SOURCE):
        print(f"FAIL source missing: {SOURCE}")
        return 1
    size = os.path.getsize(SOURCE)
    src_hash = sha256_file(SOURCE)
    print(f"source path    : {os.path.relpath(SOURCE, ROOT)}")
    print(f"source size    : {size} (expected {SOURCE_SIZE})")
    print(f"source sha256  : {src_hash}")
    if size != SOURCE_SIZE or src_hash != SOURCE_SHA256:
        print("FAIL input gate: source size/hash mismatch — STOP, nothing extracted")
        return 1
    print("input gate     : PASS")

    for c in CANDIDATES:
        length = c["end"] - c["start"]
        rel = os.path.relpath(c["out"], ROOT)
        print(f"\n[{c['name']}]")
        print(f"  source range : [0x{c['start']:X}, 0x{c['end']:X})  length {length} (0x{length:X})")
        print(f"  output       : {rel}")

        # bounds check before any read
        if c["start"] < 0 or c["end"] > size or c["start"] >= c["end"]:
            print("  FAIL bounds: range outside source file")
            failures.append(f"{c['name']}: bounds")
            continue

        exists = os.path.exists(c["out"])
        if exists:
            existing = sha256_file(c["out"])
            existing_size = os.path.getsize(c["out"])
            if existing_size == length and existing == c["sha256"]:
                print(f"  existing     : size {existing_size}, sha256 {existing} — identical, left untouched")
                print("  VERDICT      : PASS (already materialized)")
                continue
            print(f"  FAIL existing output differs: size {existing_size} sha256 {existing}")
            print("  REFUSING to overwrite; file left in place for inspection")
            failures.append(f"{c['name']}: existing output mismatch")
            continue

        if check_only:
            print("  --check: not materializing")
            failures.append(f"{c['name']}: absent")
            continue

        os.makedirs(os.path.dirname(c["out"]), exist_ok=True)
        with open(SOURCE, "rb") as src, open(c["out"], "xb") as dst:
            src.seek(c["start"])
            remaining = length
            while remaining:
                chunk = src.read(min(1 << 20, remaining))
                if not chunk:
                    raise RuntimeError(f"short read at {c['start']}")
                dst.write(chunk)
                remaining -= len(chunk)

        out_size = os.path.getsize(c["out"])
        out_hash = sha256_file(c["out"])
        print(f"  written      : size {out_size}, sha256 {out_hash}")
        ok = out_size == length and out_hash == c["sha256"]
        print(f"  VERDICT      : {'PASS' if ok else 'FAIL'} (expected {c['sha256']})")
        if not ok:
            failures.append(f"{c['name']}: output hash/size mismatch")

    # --- source untouched ---------------------------------------------------
    post_hash = sha256_file(SOURCE)
    post_size = os.path.getsize(SOURCE)
    print("\n[post-write source re-check]")
    print(f"  size {post_size}, sha256 {post_hash}")
    if post_size != SOURCE_SIZE or post_hash != SOURCE_SHA256:
        print("  FAIL source changed during run")
        failures.append("source mutated")
    else:
        print("  PASS source unchanged")

    print("\nOVERALL:", "PASS" if not failures else "FAIL " + "; ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
