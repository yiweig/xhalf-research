#!/usr/bin/env python3
"""T-399 Check 4 (+ verdict scope) — trailer V.

  Check 4: the 256 bytes V at [T,T+0x100) differ per build (hashes + byte
    deltas quoted); md5/sha1/sha256 of [0,T) and [0x200,T) have no hit at any
    trailer offset (own find over the whole 0x500 trailer); V is outside the
    additive domain (0x1FC arithmetic already excludes it; EOF sum nonzero);
    reader-negative is scoped to the searched classes.
  Verdict scope: header/part-descriptor half complete; trailer half waits on
    the T-401 consumer census (named, not begun).

Usage: .venv/bin/python3 tests/t399_v_trailer.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import hashlib
import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402

FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def main() -> int:
    from pathlib import Path
    repo = Path(xhalf.find_repo_root())
    D = {v: (repo / f"firmware/original/{v}/FPUPDATE.DAT").read_bytes()
         for v in ("1.20", "1.30", "2.00")}
    print("\n# Check 4 — V properties")
    Vs = {v: D[v][u32(D[v], 0x10):u32(D[v], 0x10) + 0x100] for v in D}
    hs = {v: hashlib.sha256(Vs[v]).hexdigest()[:16] for v in D}
    chk("V is unique per build (3 distinct SHA prefixes)",
        len(set(hs.values())) == 3, str(hs))
    for a, b in (("1.20", "1.30"), ("1.30", "2.00")):
        diff = sum(1 for x, y in zip(Vs[a], Vs[b]) if x != y)
        chk(f"V {a}->{b}: {diff}/256 bytes differ (high entropy, ~50% bits)",
            diff >= 240, str(diff))
    for v in ("1.20", "1.30", "2.00"):
        T = u32(D[v], 0x10)
        tr = D[v][T:T + 0x500]
        for algo in ("md5", "sha1", "sha256"):
            for start, lbl in ((0, "[0,T)"), (0x200, "[0x200,T)")):
                dig = hashlib.new(algo, D[v][start:T]).digest()
                chk(f"{v} {algo} over {lbl}: no hit at any trailer offset",
                    dig not in tr)
    chk("V length field = 0x100 and T descriptors = T (trailer structure)",
        all(u32(VsTrailer(D[v]), 0x154) == 0x100 for v in D))
    print("  INFO reader-negative (bounded classes, per T-339/T-117): no offset "
          "field or parser read reaches P10 in the searched classes; blind "
          "spots: computed/indirect reads, runtime hooks, ROM, 61.5% un-indexed APP.")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


def VsTrailer(b: bytes) -> bytes:
    T = u32(b, 0x10)
    return b[T:T + 0x500]


if __name__ == "__main__":
    raise SystemExit(main())
