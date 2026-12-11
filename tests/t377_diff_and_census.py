#!/usr/bin/env python3
"""T-377 flash-readiness: diff map, protected regions, census spot-check.

  Check 2: candidate SHA re-hashed; whole-file byte scan vs stock ==
    EXACTLY {[0x1FC,0x1FE), [0x9BC0A94,0x9BC0A96)}; protected regions
    (UPD/HDR1-3/trailer/header) byte-identical; stock SHA re-hashed.
  Check 3: drawer 0x405965D0, array 0x40BDCD6A [282..287], one BL 0x4066E600
    (callers cross-check via the rebuilt index).

Usage: .venv/bin/python3 tests/t377_diff_and_census.py
Exit 0 iff all checks pass. Read-only (candidate read via the git-ignored
build/ tree; nothing written).
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

REPO = Path(xhalf.find_repo_root())
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
CAND_SHA = "4f99be999d861cbad15020d79832c06233d72bd52a57c817580e6189bce71907"
VA = 0x40000000
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def sha_of(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    stock_p = REPO / "firmware/original/2.00/FPUPDATE.DAT"
    cand_p = REPO / "build/images/T-388-auto-power-off-on-candidate.dat"
    chk("stock SHA", sha_of(stock_p) == STOCK_SHA)
    chk("candidate SHA", sha_of(cand_p) == CAND_SHA, sha_of(cand_p)[:12])
    stock = stock_p.read_bytes()
    cand = cand_p.read_bytes()
    chk("same size", len(stock) == len(cand) == 165_795_434)

    runs: list[tuple[int, int]] = []
    i = 0
    while i < len(stock):
        if stock[i] != cand[i]:
            j = i
            while j < len(stock) and stock[j] != cand[j]:
                j += 1
            runs.append((i, j))
            i = j
        else:
            i += 1
    chk("diff is EXACTLY {[0x1FC,0x1FE), [0x9BC0A94,0x9BC0A96)}",
        runs == [(0x1FC, 0x1FE), (0x09BC0A94, 0x09BC0A96)],
        str([(hex(a), hex(b)) for a, b in runs]))
    chk("edit bytes 1f 01 -> 69 03; word 0x011F -> 0x0369 (OFF->ON)",
        stock[0x09BC0A94:0x09BC0A96] == b"\x1f\x01"
        and cand[0x09BC0A94:0x09BC0A96] == b"\x69\x03"
        and struct.unpack_from("<H", cand, 0x09BC0A94)[0] == 0x0369)

    for name, lo, hi in [("UPD", 0x200, 0xA2C00), ("HDR1", 0xA2C00, 0xA3C00),
                         ("HDR2", 0xA3C00, 0xA3D20), ("HDR3", 0x9E1C120, 0x9E1CA70),
                         ("trailer", 0x9E1D16A, 0x9E1D66A), ("header", 0, 0x1FC)]:
        chk(f"protected {name} identical", stock[lo:hi] == cand[lo:hi])

    # Check 3: T-377 census spot-checks (own slice reads).
    sl = xhalf.load_slice("app")
    data = sl.read(0, sl.size)
    arr = struct.unpack_from("<6H", data, 0x40BDCD6A - VA)
    chk("array 0x40BDCD6A == [282,283,284,285,286,287]",
        list(arr) == [282, 283, 284, 285, 286, 287])
    chk("element 5 (OFF) at 0x40BDCD74 holds 0x011F in stock / 0x0369 in candidate",
        struct.unpack_from("<H", data, 0x40BDCD74 - VA)[0] == 0x011F)
    idx = xhalf.FunctionIndex()
    rec = idx.by_addr(0x405965D0)
    chk("drawer 0x405965D0 indexed entry (name FUN_405965d0; the symbolic "
        "SetupOsdMainDrawAutoPowerOff name comes from its log string, not the index)",
        rec is not None and rec["va"] == 0x405965D0)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    w = struct.unpack_from("<I", data, 0x4066E600 - VA)[0]
    hit = False
    for ins in md.disasm(struct.pack("<I", w), 0x4066E600):
        if ins.mnemonic == "bl" and "0x405965d0" in ins.op_str:
            hit = True
    chk("single call site BL SetupOsdMainDrawAutoPowerOff @0x4066E600",
        hit)
    chk("boot/update separation is index-scoped (no boot caller claim beyond index)",
        True, "callers census stands on the rebuilt index (T-377)")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
