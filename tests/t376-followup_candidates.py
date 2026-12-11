#!/usr/bin/env python3
"""T-376 follow-up — the complete candidate set for the lever-review sub-LCD draw.

Static, read-only.  Answers three questions with byte-checked facts:

  Q1. Depth-8 BFS (direct B/BL/BLX-imm/Bcond edges to exact indexed entries) from
      the SNAP2 DrawPreviewInfo (0x4044520C), the SNAP2 arm roots and the five
      [node+0x20] view callbacks: do they reach PB_DrawFilmSimuFilter
      (0x405621D4), FUN_40561F64 or the FSIM drawer (0x402294D4)?
  Q2. The diff agent's lead: FUN_4022AAFC ("FilmFilterSubLcdDrawer") and the
      word at 0x4020F168.  Is 0x4020F100… a pointer table (registration), and
      where is the real installation?  What value source does the chain use, and
      does it reach the FSIM draw?
  Q3. No assertions; the candidate table is in the report.

Usage: .venv/bin/python3 tests/t376-followup_candidates.py
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
VA = 0x40000000
FAILS = []


def chk(name, ok, extra=""):
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def main():
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    idx = xhalf.FunctionIndex()
    data = sl.read(0, sl.size)
    n = sl.size & ~3
    words = struct.unpack("<%dI" % (n // 4), data)

    def w(va):
        return struct.unpack_from("<I", data, va - VA)[0]

    def target(va):
        try:
            return xhalf.branch_target(w(va), va)
        except xhalf.DecodeError:
            return None

    # ---- the direct branch graph (B/BL/BLX-imm/Bcond to exact entries) ----
    entries = {r["va"] for r in idx.all()}
    edges = {}
    for k, ww in enumerate(words):
        a = VA + k * 4
        if ((ww >> 25) & 7) != 5:
            continue
        try:
            t = xhalf.branch_target(ww, a)
        except xhalf.DecodeError:
            continue
        if t in entries:
            owner = idx.by_addr(a)
            if owner is not None:
                edges.setdefault(owner["va"], set()).add(t)

    def bfs(starts, maxdepth=8):
        seen = set()
        queue = [(s, 0) for s in starts]
        while queue:
            v, d = queue.pop(0)
            rec = idx.by_addr(v)
            if rec is None:
                continue
            e = rec["va"]
            if e in seen:
                continue
            seen.add(e)
            if d >= maxdepth:
                continue
            for t in edges.get(e, ()):
                if t not in seen:
                    queue.append((t, d + 1))
        return seen

    # =====================================================================
    # Q1 — SNAP2 / view callbacks vs the same draw
    # =====================================================================
    print("\n# Q1. depth-8 direct-branch closure")
    targets = {
        0x405621D4: "PB_DrawFilmSimuFilter",
        0x40561F64: "FUN_40561F64 (converter)",
        0x402294D4: "FSIM drawer",
        0x4022AAFC: "FilmFilterSubLcdDrawer",
        0x4022A5A4: "sub-LCD film selector",
    }
    sets = {}
    for label, starts in (
        ("SNAP2 DrawPreviewInfo 0x4044520C", [0x4044520C]),
        ("SNAP2 arm roots", [0x4000CC48, 0x4015BBB0, 0x4023226C, 0x4043C4D4, 0x4049F690, 0x4044520C]),
        ("SnapOneHold_Create 0x404A04F8", [0x404A04F8]),
        ("view cb 0x4059F110", [0x4059F110]),
        ("view cb 0x405A5454", [0x405A5454]),
        ("view cb 0x405A5878", [0x405A5878]),
        ("view cb 0x405A7E98", [0x405A7E98]),
        ("view cb 0x4059F178", [0x4059F178]),
    ):
        seen = bfs(starts)
        sets[label] = seen
        hits = {name: (va in seen) for va, name in targets.items()}
        print("  %-32s visited=%-4d hits=%s" % (label, len(seen), [k for k, v in hits.items() if v] or "none"))
        if label != "SnapOneHold_Create 0x404A04F8":
            chk("%s reaches none of the film draws" % label,
                not any(hits.values()), str([k for k, v in hits.items() if v]))

    # the L2 arm draws directly (step 2's result, re-checked here)
    chk("L2 arm BL 0x405621D4 @0x4041CD7C is direct (not a BFS result)",
        target(0x4041CD7C) == 0x405621D4, "0x%08X" % w(0x4041CD7C))
    # SNAP2's own function reaches DrawPreviewInfo, not the drawer
    chk("SNAP2 arm (0x40420460) calls DrawPreviewInfo 0x4044520C",
        target(0x404204AC) == 0x4023226C and target(0x404204CC) == 0x4044520C)

    # =====================================================================
    # Q2 — the 0x4020F100 region is FUN_4020E240's literal pool
    # =====================================================================
    print("\n# Q2. the 0x4020F100 region and the real installation")
    LO, HI = 0x4020F0F8, 0x4020F238
    chk("no raw word anywhere equals the claimed table base 0x4020F100",
        all(x != 0x4020F100 for x in words))
    pool_sites = []
    adr = []
    for k, ww in enumerate(words):
        a = VA + k * 4
        if ((ww >> 25) & 7) == 2 and ((ww >> 16) & 0xF) == 15:
            imm = ww & 0xFFF
            up = (ww >> 23) & 1
            pv = a + 8 + (imm if up else -imm)
            if LO <= pv < HI:
                pool_sites.append((a, pv))
        if (ww & 0x0FEF0000) in (0x028F0000, 0x024F0000):
            imm = ww & 0xFFF
            if imm & 0x800:
                imm -= 0x1000
            t = (a + 8 + imm) & 0xFFFFFFFF
            if LO <= t < HI:
                adr.append((a, t))
    chk("104 LDR-literal sites inside FUN_4020E240 read this pool", len(pool_sites) == 104,
        "%d" % len(pool_sites))
    chk("no ADR targets the region", not adr, str(adr))
    chk("0x4020E7D0 is the load of the 0x4020F168 slot = 0x4022AAFC",
        w(0x4020E7D0) == 0xE59F2990 and w(0x4020F168) == 0x4022AAFC)
    chk("FUN_4020E240 base r4 = 0x412C314C (pool 0x4020F0FC)",
        w(0x4020F0FC) == 0x412C314C)
    chk("the installation is str r2,[r4,#0x5DC] @0x4020E7D8 (field 0x412C3728)",
        w(0x4020E7D8) == 0xE58425DC, "0x%08X" % w(0x4020E7D8))
    chk("FUN_40211F40 loads 0x40208CB0 from pool 0x40212160 @0x40211FA4",
        w(0x40211FA4) == 0xE59F31B4 and w(0x40212160) == 0x40208CB0)
    chk("FUN_40211F40 installs it at [0x412C314C+0xC60] @0x40211FAC",
        w(0x40211FAC) == 0xE5843C60, "0x%08X" % w(0x40211FAC))
    chk("FUN_4022AAFC calls FUN_4022A5A4 @0x4022AB30",
        target(0x4022AB30) == 0x4022A5A4)
    chk("FUN_4022AAFC sets OSD layer 0x14 (@0x4022AB14 -> 0x401FF9D4)",
        target(0x4022AB14) == 0x401FF9D4)

    # the selector: psViewEffect gates and the three drawer tails
    chk("FUN_4022A5A4 loads psViewEffect (0x40D65418) @0x4022A5A8",
        w(0x4022A5A8) == 0xE59F552C and w(0x4022AADC) == 0x40D65418)
    chk("FUN_4022A5A4 reads [+9] (nMenuFilmFilter)",
        w(0x4022A5C0) == 0xE5D34009 and w(0x4022A5C4) == 0xE3540000)
    chk("FUN_4022A5A4 reads [+6] (nFilmSimulationSelect) and switches 0..9",
        w(0x4022A5DC) == 0xE5D32006 and w(0x4022A5E0) == 0xE3520009
        and w(0x4022A5E4) == 0x979FF102)
    chk("index 0 maps to r1=0 and tails the FSIM drawer 0x402294D4",
        w(0x4022A614) == 0xE3A01000 and w(0x4022A618) == 0xE3A00001
        and w(0x4022A634) == 0xEAFFFBA6)
    chk("the [+7]=0x10..0x23 branch tails the FT1 drawer 0x402298E0",
        w(0x4022A6F4) == 0xE5D33007 and w(0x4022A9EC) == 0xEAFFFBBB)
    chk("the third family tails 0x4022A338", w(0x4022AAC8) == 0xEAFFFE1A)
    chk("no BL to FUN_40561F64 / PB_DrawFilmSimuFilter in this chain",
        all(target(a) not in (0x40561F64, 0x405621D4)
            for a in range(0x4022A5A4, 0x4022AAE0, 4))
        and all(target(a) not in (0x40561F64, 0x405621D4)
                for a in range(0x4022AAFC, 0x4022AB3C, 4)))

    # the diff report's "no indexed caller" for FUN_402297E0 is D1-class
    chk("FUN_402297E0 now has one indexed caller: FUN_402111C0 (View_PreviewInfoFilmSimulationFilter2)",
        sorted(set(idx.callers(0x402297E0))) == [0x402111C0],
        str([hex(x) for x in idx.callers(0x402297E0)]))

    print("\n%d checks failed" % len(FAILS))
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
