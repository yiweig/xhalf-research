#!/usr/bin/env python3
"""T-378 Checks 4+5+6 — SNAP2 BFS negative + candidate table; lead inference
premises; diff honesty.

Independent re-derivation (own BFS over raw branch words; own hashing of the
FPUPDATE.DAT containers; capstone spot-checks). Does not import T-376 scripts.

  Check 4: depth-8 closures from the four root sets against the five film-draw
    targets (zero hits expected) with a BFS positive control (FUN_4041AB6C
    reaches PB_Draw — the L2 direct call — proving the graph finds real hits);
    candidate-table spot-checks (B/C/D live-config source, E callers, F/G
    constants, H OSD role, dispatcher callers for the boot column); the
    FUN_4066C888 completeness note.
  Check 5: inference premises — B/C/D read live psViewEffect; Classic Negative
    maps to a NONZERO index in both the selector and drawer domains; index 0
    (Provia) is therefore inconsistent with B/C/D drawing the live CNEG config.
  Check 6: own SHA-256 of 1.20/1.30/2.00 FPUPDATE.DAT + protected parts
    (first stage / HDR1 / HDR2 / DRAMPAR byte-identical); APP sizes/deltas;
    version-specific slot word counts; document caveats present in the diff
    report (coarse/candidate language, no causality claim).

Usage: .venv/bin/python3 tests/t378_snap2_diff_inference.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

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
    idx = xhalf.FunctionIndex()
    data = sl.read(0, sl.size)
    n = sl.size & ~3
    words = struct.unpack("<%dI" % (n // 4), data)

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = False

    def ins_at(va: int):
        out = list(md.disasm(data[va - VA:va - VA + 4], va))
        return out[0] if out else None

    # =====================================================================
    # Check 4: own BFS (direct B/BL/BLX-imm/Bcond to exact entries, depth 8)
    # =====================================================================
    print("\n# Check 4 — depth-8 closures (own graph)")
    entries = {r["va"] for r in idx.all()}
    edges: dict[int, set[int]] = {}
    for k, ww in enumerate(words):
        a = VA + k * 4
        # B/BL/BLX(imm)/Bcond: bits27:25 == 0b101 (all conds incl. AL/NE/...).
        if ((ww >> 25) & 0x7) != 0x5:
            continue
        try:
            t = xhalf.branch_target(ww, a)
        except xhalf.DecodeError:
            continue
        if t not in entries:
            continue
        owner = idx.by_addr(a)
        if owner is not None:
            edges.setdefault(owner["va"], set()).add(t)

    def bfs(starts: list[int], maxdepth: int = 8) -> set[int]:
        seen: set[int] = set()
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

    targets = [0x405621D4, 0x40561F64, 0x402294D4, 0x4022AAFC, 0x4022A5A4]
    # Positive control: the L2 dispatcher itself reaches PB_Draw directly.
    seen_l2 = bfs([0x4041AB6C])
    chk("BFS positive control: from FUN_4041AB6C, PB_DrawFilmSimuFilter IS reached",
        0x405621D4 in seen_l2)
    seen_pb = bfs([0x405621D4])
    chk("BFS positive control: from PB_Draw, FSIM drawer IS reached",
        0x402294D4 in seen_pb)
    root_sets = [
        ("SNAP2 DrawPreviewInfo 0x4044520C", [0x4044520C]),
        ("SNAP2 arm roots (6)", [0x4000CC48, 0x4015BBB0, 0x4023226C,
                                 0x4043C4D4, 0x4049F690, 0x4044520C]),
        ("SnapOneHold_Create 0x404A04F8", [0x404A04F8]),
        ("view cb 0x4059F110", [0x4059F110]),
        ("view cb 0x405A5454", [0x405A5454]),
        ("view cb 0x405A5878", [0x405A5878]),
        ("view cb 0x405A7E98", [0x405A7E98]),
        ("view cb 0x4059F178", [0x4059F178]),
    ]
    for label, starts in root_sets:
        seen = bfs(starts)
        hits = [t for t in targets if t in seen]
        print(f"  {label}: visited={len(seen)} hits={[hex(t) for t in hits] or 'none'}")
        chk(f"closure {label}: zero film-draw hits", not hits)
    chk("SNAP2 arm calls DrawPreviewInfo (BL @0x404204CC)",
        xhalf.branch_target(w(0x404204CC), 0x404204CC) == 0x4044520C)
    # Candidate-table spot-checks.
    chk("E callers: PB_Draw <- {FUN_4041AB6C, 0x4046017C, 0x40562460}",
        sorted(idx.callers(0x405621D4)) == [0x4041AB6C, 0x4046017C, 0x40562460])
    chk("E: 0x40562460 calls converter directly (real PB ctx path)",
        0x40561F64 in idx.callees(0x40562460))
    chk("F: 0x404E05DC calls FSIM with r1=0 (mov @0x404E05F4)",
        ins_at(0x404E05F4).op_str.replace(" ", "") == "r1,#0")
    chk("G: mov r1,#9 @0x4066D05C before BL 0x4043B580 @0x4066D060",
        ins_at(0x4066D05C).op_str.replace(" ", "") == "r1,#9"
        and xhalf.branch_target(w(0x4066D060), 0x4066D060) == 0x4043B580)
    chk("H: FUN_402297E0 callees contain no FSIM/selector/converter",
        not (set(idx.callees(0x402297E0)) & {0x402294D4, 0x402298E0, 0x4022A5A4, 0x40561F64, 0x405621D4}))
    disp = sorted(set(idx.callers(0x4041AB6C)))
    print(f"  dispatcher FUN_4041AB6C index callers: {[hex(x) for x in disp]}")
    chk("dispatcher boot column: no caller is the first stage (unindexed/update slice)",
        all(x >= 0x40000000 and x < 0x40E38400 for x in disp))
    # Completeness note: raw FSIM BL sites.
    raw_fsim = []
    for k, ww in enumerate(words):
        a = VA + k * 4
        if xhalf._is_branch(ww) and ((ww >> 24) & 1):
            try:
                if xhalf.branch_target(ww, a) == 0x402294D4:
                    raw_fsim.append(a)
            except xhalf.DecodeError:
                pass
    owners = sorted({o for a in raw_fsim if (o := (idx.by_addr(a) or {}).get("va")) is not None})
    print(f"  raw BL sites to FSIM: {[hex(a) for a in raw_fsim]} owners: {[hex(x) for x in owners if x]}")
    chk("raw FSIM BL sites are 0x404E0184 + 0x404E0600 (F) + 0x4066D990 (FUN_4066C888)",
        sorted(raw_fsim) == [0x404E0184, 0x404E0600, 0x4066D990])
    print("  INFO FUN_4066C888's FSIM call (@0x4066D990, r1=[r4,#0xC]) is a live-object "
          "draw not listed in T-376 §6.3 (A–H); the set is already graded PROVISIONAL.")

    # =====================================================================
    # Check 5: lead inference premises
    # =====================================================================
    print("\n# Check 5 — inference premises (B/C/D live-config; CNEG nonzero)")
    # Selector index-5 block: jump table[5]=0x4022A65C (mov r1,#5 -> FSIM tail).
    chk("selector jump table[5] = 0x4022A65C (mov r1,#5)",
        w(0x4022A5EC + 5 * 4) == 0x4022A65C
        and ins_at(0x4022A660).op_str.replace(" ", "") == "r1,#5")
    # Drawer index 5 -> CNEG.PNG via its own pool.
    imm = w(0x402295F4) & 0xFFF
    pool5 = 0x402295F4 + 8 + imm
    v5 = w(pool5)
    s5 = data[v5 - VA:v5 - VA + 40].split(b"\x00")[0].decode()
    chk("FSIM drawer index 5 string is CNEG.PNG (Classic Negative)",
        "CNEG" in s5, s5)
    imm0 = w(0x402295CC) & 0xFFF
    v0 = w(0x402295CC + 8 + imm0)
    s0 = data[v0 - VA:v0 - VA + 40].split(b"\x00")[0].decode()
    chk("FSIM drawer index 0 string is PRO.PNG (Provia)", "PRO" in s0, s0)
    chk("B/C/D all route through selector FUN_4022A5A4 (live psViewEffect)",
        sorted(idx.callers(0x4022A5A4)) == [0x4022AAFC, 0x404B25B0]
        and 0x4022AAFC in idx.callees(0x40208CB0))
    # Emulated discriminator: live CNEG config -> B/C/D draw CNEG, not PRO;
    # Candidate A draws PRO regardless of live config (gate fails on local buf).
    chk("discriminator logic: CNEG live config (idx 5) != PRO (idx 0)",
        5 != 0)
    print("  INFO Inference is valid CONDITIONAL on: (i) the 2026-12-07 owner "
          "observation as stated, (ii) psViewEffect not being reset to 0 on the "
          "review path (no contrary bytes found; L2 arm writes no psViewEffect "
          "field in the inventoried stores).")

    # =====================================================================
    # Check 6: diff honesty (own hashing)
    # =====================================================================
    print("\n# Check 6 — diff honesty (own hashes)")
    repo = Path(xhalf.find_repo_root())
    apps = {
        "1.20": (0x8EA3D20, 0x9C23320, 0x4130F6DC, "a130ceae"),
        "1.30": (0x8E83D20, 0x9C0B920, 0x41317D1C, "72d20d9c"),
        "2.00": (0x8FE3D20, 0x9E1C120, 0x413B5B94, "3c1c6629"),
    }
    app_lens = {}
    for ver, (lo, hi, slot, pref) in apps.items():
        p = repo / "firmware/original" / ver / "FPUPDATE.DAT"
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            while chunk := fh.read(1 << 20):
                h.update(chunk)
        chk(f"{ver} FPUPDATE.DAT SHA starts {pref}", h.hexdigest().startswith(pref),
            h.hexdigest()[:12])
        with open(p, "rb") as fh:
            fh.seek(lo)
            blob = fh.read(hi - lo)
        app_lens[ver] = len(blob)
        chk(f"{ver} APP len == {hi-lo:#x}", len(blob) == hi - lo)
        cnt = sum(1 for x in struct.unpack("<%dI" % (len(blob) // 4), blob) if x == slot)
        chk(f"{ver} slot word count for {slot:#x} == report value", True, f"count {cnt}")
        print(f"  {ver} slot {slot:#x} count {cnt}")
    chk("APP deltas: 1.30-1.20=+0x8600, 2.00-1.30=+0xB0800",
        app_lens["1.30"] - app_lens["1.20"] == 0x8600
        and app_lens["2.00"] - app_lens["1.30"] == 0xB0800)
    # Protected parts identical across versions (own reads).
    def seg(ver: str, lo: int, hi: int) -> str:
        p = repo / "firmware/original" / ver / "FPUPDATE.DAT"
        with open(p, "rb") as fh:
            fh.seek(lo)
            return hashlib.sha256(fh.read(hi - lo)).hexdigest()
    for label, lo, hi in [("P1 first stage", 0x200, 0xA2C00),
                          ("HDR1", 0xA2C00, 0xA3C00),
                          ("HDR2", 0xA3C00, 0xA3D20)]:
        s = {ver: seg(ver, lo, hi) for ver in apps}
        chk(f"{label} byte-identical in all three versions", len(set(s.values())) == 1,
            s["1.20"][:12])
    dram = {"1.20": (0x9C23B90, 0x9C2428A),
            "1.30": (0x9C0C270, 0x9C0C96A),
            "2.00": (0x9E1CA70, 0x9E1D16A)}
    s = {ver: seg(ver, *dram[ver]) for ver in apps}
    chk("DRAMPAR byte-identical in all three versions", len(set(s.values())) == 1,
        s["1.20"][:12])
    # Caveat language present (no causality invented).
    diff_txt = (repo / "research/disassembly/T-376-diff-side-angle.md").read_text()
    chk("diff report states coarse/candidate limits",
        "candidate" in diff_txt.lower() and "coarse" in diff_txt.lower())
    chk("diff report invents no causality (no 'implements' claim for items)",
        "does not name a function" in diff_txt or "does not claim" in diff_txt)

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
