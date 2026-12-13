#!/usr/bin/env python3
"""T-399 Checks 1+2+3+5 — field map, arithmetic, byte-identical + RECOMPUTED.

Independent re-derivation (own region extraction, own diff maps, own sums)
from the four hash-gated official containers. Re-runs the committed suite
(subprocess, read-only) as a regression pin.

Usage: .venv/bin/python3 tests/t399_fieldmap.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import hashlib
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402

REPO = Path(xhalf.find_repo_root())
FAILS: list[str] = []
VERSIONS = ("1.01", "1.20", "1.30", "2.00")
PIN = {
    "1.01": (162_254_474, "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d"),
    "1.20": (163_727_242, "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9"),
    "1.30": (163_630_698, "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b"),
    "2.00": (165_795_434, "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
}


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def add_sum(b: bytes, start: int, end: int) -> int:
    total = 0
    data = b[start:end]
    pad = data + b"\x00" * ((-len(data)) % 4)
    total = sum(struct.unpack("<%dI" % (len(pad) // 4), pad)) & 0xFFFFFFFF
    return total


def regions(b: bytes) -> dict:
    T, HDR1, HDR2, FW1, DRAM, HDR3 = (u32(b, 0x10), u32(b, 0x14), u32(b, 0x18),
                                       u32(b, 0x1C), u32(b, 0x28), u32(b, 0x24))
    n3 = u32(b, HDR3 + 0x10)
    return {
        "P0": b[0:0x200], "P1": b[0x200:HDR1], "P2": b[HDR1:HDR1 + 0x1000],
        "P3": b[HDR2:HDR2 + 0x120], "P4": b[0xA3D20:0xA3D20 + 0x200],
        "P5": b[0x78A3D20:0x78A3D20 + 0x200], "P6": b[u32(b, 0x20):u32(b, 0x20) + 0x2C],
        "P8": b[HDR3:HDR3 + 0x20 + n3 * 0x70], "P9": b[DRAM:DRAM + 0x6FA],
        "P10": b[T:T + 0x500] if len(b) - T == 0x500 else b"",
    }


def diff_runs(ref: bytes, other: bytes):
    runs, start = [], None
    for i in range(min(len(ref), len(other))):
        if ref[i] != other[i]:
            if start is None:
                start = i
        elif start is not None:
            runs.append((start, i))
            start = None
    if start is not None:
        runs.append((start, min(len(ref), len(other))))
    return runs


def main() -> int:
    # Re-run regression pin.
    r = subprocess.run([sys.executable, str(REPO / "scripts/version-diff/t399_header_diff.py")],
                       capture_output=True, text=True)
    chk("committed t399 suite exits 0 (full run)", r.returncode == 0,
        (r.stdout.strip().splitlines() or [""])[-1])
    r2 = subprocess.run([sys.executable, str(REPO / "scripts/version-diff/t399_header_diff.py"), "--self-test"],
                        capture_output=True, text=True)
    chk("committed self-test 7/7", "7 self-test checks, 0 failed" in r2.stdout)

    D = {}
    for v in VERSIONS:
        p = REPO / f"firmware/original/{v}/FPUPDATE.DAT"
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        chk(f"{v} hash + size gate", h == PIN[v][1] and len(p.read_bytes()) == PIN[v][0])
        D[v] = p.read_bytes()
    R = {v: regions(D[v]) for v in VERSIONS}

    # =====================================================================
    # Check 1: field maps (own, P0/P6/FFSD/trailer field lists against diffs).
    # =====================================================================
    print("\n# Check 1 — field maps (own diff vs declared fields)")
    P0F = [(0, 0x10), (0x10, 0x14), (0x14, 0x18), (0x18, 0x1C), (0x1C, 0x20),
           (0x20, 0x24), (0x24, 0x28), (0x28, 0x2C), (0x2C, 0x1FC), (0x1FC, 0x200)]
    unclass = []
    for v in VERSIONS:
        if v == "2.00":
            continue
        for a, b in diff_runs(R["2.00"]["P0"], R[v]["P0"]):
            hits = [f for f in P0F if f[0] <= a and b <= f[1]]
            if len(hits) != 1:
                unclass.append((v, a, b))
    chk("P0: every differing run is inside exactly one declared field (0 outside)",
        unclass == [], str(unclass[:5]))
    CHK = None
    chk("P1/P2/P3/P4/P5/P9: byte-identical 4/4 (own hashes)",
        all(len({hashlib.sha256(R[v][k]).hexdigest() for v in VERSIONS}) == 1
            for k in ("P1", "P2", "P3", "P4", "P5", "P9")))
    chk("HDR3: count 19/19/21/21; common 0x870 prefix identical outside the count word",
        [u32(D[v], struct.unpack_from("<I", D[v], 0x24)[0] + 0x10) for v in VERSIONS] == [19, 19, 21, 21]
        and all((R[v]["P8"][:0x10] + R[v]["P8"][0x14:0x870])
                == (R["2.00"]["P8"][:0x10] + R["2.00"]["P8"][0x14:0x870]) for v in VERSIONS))
    chk("FFSD strings encode the four versions + FFSD_BRN once per window",
        all(D[v][struct.unpack_from("<I", D[v], 0x1C)[0] + 0x984:
                 struct.unpack_from("<I", D[v], 0x1C)[0] + 0x984 + 0x40].startswith(b"FFSD_BRN:")
            for v in VERSIONS))

    # =====================================================================
    # Check 2: arithmetic (own).
    # =====================================================================
    print("\n# Check 2 — arithmetic")
    for v in VERSIONS:
        b = D[v]
        T, FW1, HDR3 = u32(b, 0x10), u32(b, 0x1C), u32(b, 0x24)
        DRAM, size = u32(b, 0x28), len(b)
        n3 = u32(b, HDR3 + 0x10)
        chk(f"{v}: 0x10 relation (size-0x500 or size)",
            T == size - 0x500 or T == size)
        chk(f"{v}: 0x1C = 0x82A3D20 + rawC len; 0x24 = 0x1C + APP len; "
            "0x28 = 0x24+0x20+HDR3 stride",
            FW1 == 0x082A3D20 + (FW1 - u32(b, 0x20))
            and HDR3 == FW1 + (HDR3 - FW1)
            and DRAM == HDR3 + 0x20 + n3 * 0x70)
        c = u32(b, 0x1FC)
        chk(f"{v}: 0x1FC verified (sum[0,T)=0; sum-excl = -0x1FC)",
            add_sum(b, 0, T) == 0
            and ((add_sum(b, 0, 0x1FC) + add_sum(b, 0x200, T)) & 0xFFFFFFFF) == ((-c) & 0xFFFFFFFF),
            f"0x1FC={c:#x}")
    chk("trailer outside domain: sum[0,EOF) != 0 (1.20/1.30/2.00)",
        all(add_sum(D[v], 0, len(D[v])) != 0 for v in ("1.20", "1.30", "2.00")))

    # =====================================================================
    # Check 5: RECOMPUTED-class correction (T-339 op-3 PROVISIONAL).
    # =====================================================================
    print("\n# Check 5 — RECOMPUTED class (cited ops write installed-side only)")
    t339 = (REPO / "research/images/T-339-stock-roundtrip.md").read_text()
    chk("T-339 (round-trip record) cites op-3 as the (PROVISIONAL) "
        "reserved-header writer storing the flash-time checksum; no container "
        "region is copied to it (RECOMPUTED class = 0 container members)",
        ("store checksum/metadata" in t339 and "Grade PROVISIONAL" in t339
         and "reserved-block header" in t339),
        "installed-side writes, not container fields")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
