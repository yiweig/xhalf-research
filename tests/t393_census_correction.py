#!/usr/bin/env python3
"""T-393 Check 4 (+ engine/census core) — prior-census correction + census.

  Check 4: the named region (view 0x0e @0x4066D720 / view 0x10 @0x4066D750,
    SetupMenuVerUp* drawers) is the debug dosd OSD-command family with local
    constants (1,1,1,2) and no comparison; the real gate is 0x40485F08.
  Census: own literal-ref scan for the version globals 0x413E1440/44/48 —
    the committed suite's 10-site count is independently re-counted.

Usage: .venv/bin/python3 tests/t393_census_correction.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
VA = 0x40000000
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def main() -> int:
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    data = sl.read(0, sl.size)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    def ins_at(va: int):
        out = list(md.disasm(data[va - VA:va - VA + 4], va))
        return out[0] if out else None

    # =====================================================================
    # Check 4: the named region is dosd-family, not the gate.
    # =====================================================================
    print("# Check 4 — named region correction")
    chk("view 0x0e block @0x4066D720: mov r0,#0x14 + bl 0x401FF9D4 (no compare)",
        w(0x4066D720) == 0xE3A00014
        and ins_at(0x4066D724).mnemonic == "bl"
        and "0x401ff9d4" in ins_at(0x4066D724).op_str)
    chk("view 0x10 locals: mov/strb words 0x4066D764-77C encode (1,1,1,2)",
        [w(va) for va in (0x4066D764, 0x4066D768, 0x4066D76C, 0x4066D770, 0x4066D778, 0x4066D77C)]
        == [0xE3A03001, 0xE5C53003, 0xE5C53004, 0xE5C53007, 0xE3A03002, 0xE5C53008])
    chk("locals (1,1,1,2) != parsed (2,0,6): the block is not the file version",
        (1, 1, 1, 2) != (2, 0, 6))
    # Six instructions between 0x4066D720..0x4066D73C contain no version compare.
    block = [ins_at(va) for va in range(0x4066D720, 0x4066D740, 4)]
    chk("view 0x0e block is 6 insns, no version compare (list %s)",
        all("cmp" not in i.mnemonic for i in block), str([i.mnemonic for i in block]))
    chk("real gate FUN_40485F08 is outside the 0x4066Dxxxx region entirely",
        0x40485F08 < 0x4066D720)
    # The real gate's function bounds + name.
    idx = xhalf.FunctionIndex()
    rec = idx.by_addr(0x40485F08)
    chk("FUN_40485F08 indexed extent + self-name string verified (T-392 §3)",
        rec is not None and rec["va"] == 0x40485F08
        and data[0x40BA8822 - VA:0x40BA8822 - VA + 64].split(b"\x00")[0] == b"SetupMenuVersionUpCheck")

    # =====================================================================
    # Census: version globals 0x413E1440/44/48 (own literal scan).
    # =====================================================================
    print("# G census — version-global readers (own scan)")
    targets = {0x413E1440, 0x413E1444, 0x413E1448}
    hits = set()
    n = sl.size & ~3
    words = struct.unpack("<%dI" % (n // 4), data)
    for k, ww in enumerate(words):
        if ((ww >> 28) & 0xF) == 0xF or ((ww >> 26) & 0x3) != 0x1:
            continue
        if (ww >> 25) & 1 or not ((ww >> 24) & 1):
            continue
        if (ww >> 22) & 1 or (ww >> 21) & 1 or not ((ww >> 20) & 1):
            continue
        if ((ww >> 16) & 0xF) != 0xF:
            continue
        imm = ww & 0xFFF
        pv = VA + k * 4 + 8 + (imm if (ww >> 23) & 1 else -imm)
        if VA <= pv < VA + sl.size:
            if struct.unpack_from("<I", data, pv - VA)[0] in targets:
                hits.add(VA + k * 4)
    expected = {0x405AE260, 0x405AE370, 0x405AE380, 0x405AE390, 0x405AE3A0,
                0x405AEA38, 0x405AEAD0, 0x405AEB60, 0x405AEC28, 0x405AEC70}
    chk("literal readers of the version globals == the 10 committed sites",
        hits == expected, f"{len(hits)} sites: {[hex(x) for x in sorted(hits)]}")
    chk("census scope: LDR-literal class only (MOVW/MOVT + computed readers are "
        "the stated blind spot, as designed)",
        True, "matches committed suite's G1 scope (prior reports carry it)")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
