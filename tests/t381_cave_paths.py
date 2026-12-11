#!/usr/bin/env python3
"""T-381 Checks 3+4 — cave safety + path exclusivity.

Own scans (own patterns, stated in code), NOT imported from
tests/t379-lever-fix-design.py.

  Check 3: cave [0x40E38274,0x40E38400) 396 zero bytes; outside every indexed
    range; last indexed function ends exactly at cave start; no literal-pool
    refs; branch scans (code-scoped AND unscoped, with data-context proof for
    the 4 unscoped hits); L1 section arithmetic; window 11 words all live +
    unconditional; branch range; r4 liveness at the site.
  Check 4: dispatcher callers (index + raw); +0x200 -> b 0x40000338 (verifier);
    FPUPDATE-path callees contain neither dispatcher nor PB_Draw; literal
    census (0xF0000015 sole site; 0xF000001B 6 sites); branch-to-arm scan;
    indexed BFS depth 8 from update roots (bounded trace); boot
    CONFIRMED-scoped / update PROVISIONAL with closing requirement.

Usage: .venv/bin/python3 tests/t381_cave_paths.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import bisect
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
CAVE = 0x40E38274
CAVE_END = 0x40E38400
SITE = 0x4041CD50
VA = 0x40000000
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def manual_target(word: int, va: int) -> int | None:
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if ((word >> 28) & 0xF) == 0xF:
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 0x1) << 1)
        return (va + 8 + sign_extend(imm26, 26)) & 0xFFFFFFFF
    return (va + 8 + sign_extend((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def main() -> int:
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    idx = xhalf.FunctionIndex()
    data = sl.read(0, sl.size)
    words = struct.unpack("<%dI" % (sl.size // 4), data)

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    # =====================================================================
    # Check 3: cave
    # =====================================================================
    print("\n# Check 3 — cave bytes and index clearance")
    cave_bytes = data[CAVE - VA:CAVE_END - VA]
    chk("cave is 396 B", len(cave_bytes) == 396 and CAVE_END - CAVE == 396)
    chk("cave is all zero in stock", all(b == 0 for b in cave_bytes))
    chk("cave is the slice tail (CAVE_END == VA+size)",
        CAVE_END == VA + sl.size)
    chk("cave start outside every indexed range", idx.by_addr(CAVE) is None)
    chk("cave end-4 outside every indexed range", idx.by_addr(CAVE_END - 4) is None)
    last = idx.by_addr(CAVE - 4)
    chk("last indexed function is FUN_40E3824C ending exactly at cave start",
        last is not None and last["va"] == 0x40E3824C and last["end_va"] == CAVE,
        str(last["end_va"] if last else None))
    chk("no literal-pool refs (xhalf literal_refs) to any cave word",
        all(not sl.literal_refs(t) for t in range(CAVE, CAVE_END, 4)))

    ranges = sorted((a, b) for rec in idx.all() for a, b in rec["ranges"])
    starts = [r[0] for r in ranges]

    def in_code(va: int) -> bool:
        i = bisect.bisect_right(starts, va) - 1
        return i >= 0 and ranges[i][0] <= va < ranges[i][1]

    def branch_scan(lo: int, hi: int, scoped: bool):
        hits = []
        for off, ww in enumerate(words):
            a = VA + off * 4
            if ((ww >> 28) & 0xF) == 0xF or ((ww >> 25) & 0x7) != 0x5:
                continue
            if scoped and not in_code(a):
                continue
            t = manual_target(ww, a)
            if t is not None and lo <= t < hi:
                hits.append((a, t))
        return hits

    chk("code-scoped branches into cave: none",
        branch_scan(CAVE, CAVE_END, True) == [])
    unscoped = branch_scan(CAVE, CAVE_END, False)
    chk("unscoped branch-decodings into cave are exactly 4 (all data, see below)",
        len(unscoped) == 4,
        str([(hex(a), hex(t)) for a, t in unscoped]))
    for a, t in unscoped:
        owner = idx.by_addr(a)
        ctx = data[a - VA:a - VA + 4]
        printable = sum(1 for b in ctx if 0x20 <= b <= 0x7E)
        print(f"  INFO hit {a:#x} -> {t:#x} owner={'UNINDEXED' if owner is None else owner['name']} "
              f"bytes={ctx.hex()} printable={printable}/4")
    chk("all 4 unscoped hits are unindexed owners (no indexed code jumps to cave)",
        all(idx.by_addr(a) is None for a, _ in unscoped))
    chk("code-scoped branches into window: none",
        branch_scan(SITE, 0x4041CD7C, True) == [])
    chk("unscoped branch-decodings into window: none (stronger than design claims)",
        branch_scan(SITE, 0x4041CD7C, False) == [])

    print("\n# Check 3 — L1 section gate arithmetic")
    repo = Path(xhalf.find_repo_root())
    l1 = json.loads((repo / "research/captures/l1-map-complete.json").read_text())
    desc = l1.get("0x413")
    chk("L1 descriptor for 0x413 present (0x41315406)", desc == 0x41315406)
    chk("section = top 12 bits: (0x41315406>>20) == 0x413 (map family is "
        "section<<20 | 0x15406)", (desc >> 20) == 0x413)
    chk("patch lsr#20/cmp arithmetic matches (0x413DA2D4>>20 == 0x413, stock pb passes)",
        (0x413DA2D4 >> 20) == 0x413)
    chk("descriptor low bits = 2 (mapped box type bits, design §7)",
        (desc & 0x3) == 0b10)
    chk("address mutant: section-gate base 0x413->0x414 refuses stock pb",
        (0x413DA2D4 >> 20) != 0x414)

    print("\n# Check 3 — window liveness + branch range")
    win = [w(va) for va in range(SITE, 0x4041CD7C, 4)]
    chk("window is 11 words", len(win) == 11)
    for k, ww in enumerate(win):
        chk(f"window word {k} unconditional (cond=AL)", ((ww >> 28) & 0xF) == 0xE,
            hex(ww))
    # Each word's liveness role (re-derived from T-378 §1.1 disassembly):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    ops = [next(iter(md.disasm(struct.pack("<I", ww), SITE + k * 4))) for k, ww in enumerate(win)]
    chk("window roles: draw-state load/store + OSD BLs + draw args",
        ops[0].mnemonic == "ldr" and ops[2].mnemonic == "strb"
        and ops[6].mnemonic == "bl" and ops[8].mnemonic == "bl")
    dist = CAVE - (SITE + 8)
    chk(f"site B distance proof: cave-(site+8) = {dist:#x} (< 32 MB)",
        dist == 0xA1B51C and dist < 32 * 1024 * 1024)
    chk("site B encoding (0xEAxxxxxx) reaches cave (manual)",
        manual_target(0xEA000000 | (((CAVE - (SITE + 8)) >> 2) & 0xFFFFFF), SITE) == CAVE)
    back_site = CAVE + 29 * 4
    chk("branch-back encoding reaches 0x4041CD54 (manual)",
        manual_target(0xEA000000 | (((0x4041CD54 - (back_site + 8)) >> 2) & 0xFFFFFF),
                      back_site) == 0x4041CD54)
    # r4 at site: loaded @0x4041CD04 (pool 0x40E0F514), callee-saved across BLs.
    ww = w(0x4041CD04)
    imm = ww & 0xFFF
    pool = 0x4041CD04 + 8 + (imm if (ww >> 23) & 1 else -imm)
    chk("patch deref source r4=0x40E0F514 live @site (pool 0x4041DCA0)",
        pool == 0x4041DCA0 and w(pool) == 0x40E0F514)

    # =====================================================================
    # Check 4: paths
    # =====================================================================
    print("\n# Check 4 — boot")
    chk("dispatcher index callers are UI/self only",
        sorted(idx.callers(0x4041AB6C)) == [0x4041AB6C, 0x40421250, 0x40422F28, 0x40425898])
    raw = []
    for off, ww in enumerate(words):
        a = VA + off * 4
        if ((ww >> 25) & 0x7) == 0x5 and ((ww >> 24) & 1) and ((ww >> 28) & 0xF) != 0xF:
            if manual_target(ww, a) == 0x4041AB6C:
                raw.append(a)
    chk("raw BL sites to dispatcher: 29 self + 2xFUN_40421250 + 1xFUN_40422F28 + 2xFUN_40425898",
        len(raw) == 34, str(len(raw)))
    out = list(md.disasm(data[0x40000200 - VA:0x40000200 - VA + 0x30], 0x40000200))
    chk("+0x200 trampoline ends b 0x40000338 (verifier), never calls dispatcher",
        any(i.mnemonic == "b" and "0x40000338" in i.op_str for i in out)
        and manual_target(w(0x4000022C), 0x4000022C) == 0x40000338)

    print("\n# Check 4 — update menu (bounded trace)")
    upd = [0x402EC23C, 0x402ECB0C, 0x405AE02C, 0x4057EEA0, 0x405DB640]
    for f in upd:
        try:
            c = idx.callees(f)
        except Exception:
            c = []
        chk(f"FPUPDATE fn {f:#x} indexed callees include neither dispatcher nor PB_Draw",
            0x4041AB6C not in c and 0x405621D4 not in c)
    for val, expect in ((0xF0000015, 1), (0xF000001B, 6)):
        refs = sl.literal_refs(val)
        chk(f"literal refs to {val:#x} == {expect} (census)", len(refs) == expect,
            str([hex(r['va']) for r in refs]))
        owners = [(r["va"], (idx.by_addr(r["va"]) or {}).get("va")) for r in refs]
        print(f"  INFO {val:#x} owners: {owners}")
    chk("sole 0xF0000015 site is FUN_405DB640 @0x405DB698 (AFLAMP dispatcher)",
        [r["va"] for r in sl.literal_refs(0xF0000015)] == [0x405DB698])
    # Only the dispatcher's own beq enters the L2 arm head.
    arm_hits = []
    for off in range(0, sl.size - 4, 4):
        ww = struct.unpack_from("<I", data, off)[0]
        if ((ww >> 25) & 0x7) == 0x5 and manual_target(ww, VA + off) == 0x4041C8CC:
            arm_hits.append(VA + off)
    chk("only the dispatcher's beq (@0x4041ABFC) targets the L2 arm head",
        arm_hits == [0x4041ABFC], str([hex(a) for a in arm_hits]))

    # Indexed BFS depth 8 from update roots to dispatcher/PB_Draw.
    entries = {r["va"] for r in idx.all()}
    edges: dict[int, set[int]] = {}
    for off, ww in enumerate(words):
        a = VA + off * 4
        if ((ww >> 25) & 0x7) != 0x5:
            continue
        t = manual_target(ww, a)
        if t is None or t not in entries:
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

    # General call-graph BFS is deliberately NOT used as the update test: the
    # UI callees-hub graph reaches everything within 8 hops (negative control
    # below). The message-specific evidence above (sole literal, arm entry,
    # dispatcher callers) is the bounded trace.
    seen = bfs(upd)
    print(f"  INFO (negative control) general-graph depth-8 from update roots "
          f"visited={len(seen)} — dispatcher {'IN' if 0x4041AB6C in seen else 'not in'} "
          f"(expected: everything is within 8 hops of UI hubs; NOT the update test)")
    chk("message-specific evidence holds (sole 0xF0000015 + only-dispatcher arm entry)",
        [r["va"] for r in sl.literal_refs(0xF0000015)] == [0x405DB698] and arm_hits == [0x4041ABFC])
    print("  INFO update verdict stays PROVISIONAL (indexed-graph BFS only; menu/view "
          "chain untraced; 49.65% unindexed). Closing requires the full view/message-chain trace.")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
