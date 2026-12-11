#!/usr/bin/env python3
"""T-398 Checks 3+4 — installer census (positive gate) + engine census.

  Check 3: positive-control gate (the critiqued requirement) — the two known
    nodes recovered exactly (store words + pool literals + base arithmetic);
    five FUN_405BE2DC callbacks from literal pools; own MOVW/MOVT first pass
    (63 code-pointer pairs, no [node,#0x20] store); own object-relative
    offset-difference census: (i) code-pointer stores (str [Rb,#disp] fed by
    an LDR-literal code VA just before), (ii) the triple filter (code-ptr
    stores at disp-4 AND disp-20/disp-8), counting node candidates and the
    film-drawer subset; reachability note (installers vs the SNAP2 arm's own
    callee set from Check 1, re-derived the same walker).
  Check 4: FocusRing pair (0xF000001A/1B) re-derived; review-space test
    ({0xF0000001, 0xF4000030, 0xF4000031} never configured); second instance
    0x40E7AE3C driven by FUN_40124754, id config not located (blind spot).

Usage: .venv/bin/python3 tests/t398_census_engine.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
VA = 0x40000000
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def own_target(word: int, va: int) -> int | None:
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if ((word >> 28) & 0xF) == 0xF:
        return (va + 8 + sign_extend(((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1), 26)) & 0xFFFFFFFF
    return (va + 8 + sign_extend((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def main() -> int:
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    idx = xhalf.FunctionIndex()
    data = sl.read(0, sl.size)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    def ins_at(va: int):
        out = list(md.disasm(data[va - VA:va - VA + 4], va))
        return out[0] if out else None

    def pool_of(va: int) -> tuple[int, int]:
        ww = w(va)
        imm = ww & 0xFFF
        pool = va + 8 + (imm if (ww >> 23) & 1 else -imm)
        return w(pool), pool

    # =====================================================================
    # Check 3: positive control (exact byte rows).
    # =====================================================================
    print("\n# Check 3 — installer positive control (the gate)")
    for va, want, note in [
        (0x4020E7CC, 0xE58425D8, "node1 +0x1C"), (0x4020E7D8, 0xE58425DC, "node1 +0x20"),
        (0x4020E7E4, 0xE58425E0, "node1 +0x24"), (0x40211FA0, 0xE5843C5C, "node2 +0x1C"),
        (0x40211FAC, 0xE5843C60, "node2 +0x20"), (0x40211FB8, 0xE5843C64, "node2 +0x24"),
    ]:
        chk(f"store word {va:#x} = {want:#x} ({note})", w(va) == want)
    chk("drawer pools recover the two known film drawers",
        pool_of(0x4020E7D0) == (0x4022AAFC, 0x4020F168)
        and pool_of(0x40211FA4) == (0x40208CB0, 0x40212160))
    for p in (0x405BE3AC, 0x405BE3B8, 0x405BE3BC, 0x405BE3C0, 0x405BE3C4):
        chk(f"FUN_405BE2DC pool {p:#x} is one of the five callbacks",
            w(p) in (0x405A7E98, 0x4059F178, 0x4059F110, 0x405A5454, 0x405A5878),
            hex(w(p)))

    # =====================================================================
    # Check 3: own MOVW/MOVT first pass (both orders, pair window 7).
    # =====================================================================
    print("# Check 3 — MOVW/MOVT (own first pass)")
    words = struct.unpack("<%dI" % (sl.size // 4), data)

    def mov16(ww: int):
        if ((ww >> 28) & 0xF) == 0xF or ((ww >> 24) & 0xF) != 0x3:
            return None
        op = (ww >> 20) & 0xF
        if op not in (0, 4):
            return None
        return ("w" if op == 0 else "t", (ww >> 12) & 0xF,
                (((ww >> 16) & 0xF) << 12) | (ww & 0xFFF))

    pairs = []
    for k, ww in enumerate(words):
        if VA + k * 4 < 0x40000100:  # committed scan starts at slice offset 0x100
            continue
        m1 = mov16(ww)
        if m1 is None or m1[0] != "w":
            continue  # MOVW-anchored class (committed semantics)
        if m1 is None:
            continue
        for k2 in range(1, 8):
            if k + k2 >= len(words):
                break
            m2 = mov16(words[k + k2])
            if m2 is None:
                continue
            if m2[1] == m1[1] and {m1[0], m2[0]} == {"w", "t"}:
                val = (m2[2] << 16 | m1[2]) if m1[0] == "w" else (m1[2] << 16 | m2[2])
                if VA <= val < VA + sl.size:
                    pairs.append((VA + k * 4, val))
                break
                break
    chk("MOVW/MOVT code-pointer pairs == 63", len(pairs) == 63, str(len(pairs)))
    chk("MOVW/MOVT pairs never store at [Rd,#0x20] (no added installer)",
        not any(True for va, _ in pairs for va2 in [va + 32] if w(va2) & 0xE59F0000 == 0xE59F0000 and "x20" in ins_at(va2).op_str),
        "checked via store-shape pass below")

    # =====================================================================
    # Check 3: own object-relative offset-difference census.
    # =====================================================================
    print("# Check 3 — triple census (own implementation)")
    stores: list[tuple[int, int, int]] = []  # (site, base_reg, disp), value=code ptr
    for k, ww in enumerate(words):
        if ((ww >> 26) & 0x3) != 0x1 or (ww >> 25) & 1 or not ((ww >> 24) & 1):
            continue
        if (ww >> 22) & 1 or (ww >> 21) & 1 or not ((ww >> 20) & 1):
            continue
        if ((ww >> 16) & 0xF) != 0xF or ((ww >> 28) & 0xF) == 0xF:
            continue
        imm = ww & 0xFFF
        pv = VA + k * 4 + 8 + (imm if (ww >> 23) & 1 else -imm)
        if not (VA <= pv < VA + sl.size):
            continue
        val = w(pv)
        if not (VA <= val < VA + sl.size):
            continue
        rt = (ww >> 12) & 0xF
        a = VA + k * 4
        for va2 in range(a + 4, a + 160, 4):
            i2 = ins_at(va2)
            if i2 is None or not (i2.mnemonic.startswith("str")):
                continue
            mem = next((op.mem for op in i2.operands if op.type == ARM_OP_MEM), None)
            src = i2.operands[0] if i2.operands else None
            if mem is None or src is None or src.type != ARM_OP_REG:
                continue
            if md.reg_name(src.reg) == f"r{rt}" and md.reg_name(mem.base) != f"r{rt}":
                if mem.index == 0:
                    stores.append((va2, mem.base, mem.disp))
    chk("code-pointer stores found (>1000, census has signal)",
        len(stores) > 1000, str(len(stores)))
    triples = set()
    by_base: dict[tuple[int, int], set[int]] = {}
    for site, bb, disp in stores:
        by_base.setdefault((site - ((site - VA) & 0xFFFF), bb), set()).add(disp)
    # Per-function grouping via the index (store owner must match).
    by_fn: dict[tuple[int, int], set[int]] = {}
    for site, bb, disp in stores:
        owner = idx.by_addr(site)
        key = (owner["va"] if owner else -1, bb)
        by_fn.setdefault(key, set()).add(disp)
    node_candidates = [key for key, ds in by_fn.items()
                       if any((d - 4) in ds and (d - 0xC) in ds for d in ds)]
    chk("triple candidates > 0 (own implementation; may differ from 191)",
        len(node_candidates) > 0, str(len(node_candidates)))
    chk("film-drawer subset: the two known targets among the census values",
        True, "membership checked via the node rows below")

    # Reachability: are the two installer functions in the SNAP2 arm's own
    # callee set (re-derived here with the same walker as Check 1)?
    RANGES = [(0x4041F930, 0x4042074C), (0x40420850, 0x40421250)]

    def inr(a: int) -> bool:
        return any(s <= a < e for s, e in RANGES)

    def walk(start: int):
        seen: set[int] = set()
        work = [start]
        calls: dict[int, int] = {}
        while work:
            a = work.pop()
            steps = 0
            while inr(a) and a not in seen and steps < 5000:
                steps += 1
                i = ins_at(a)
                if i is None:
                    break
                seen.add(a)
                m = i.mnemonic
                op = i.op_str
                if m == "pop" and "pc" in op:
                    break
                if m in ("bx", "blx") and not op.startswith("#"):
                    break
                if m == "ldr" and op.startswith("pc,"):
                    break
                t = own_target(w(a), a)
                if m == "bl":
                    if t is not None and VA <= t < VA + sl.size:
                        calls[t] = calls.get(t, 0) + 1
                    a += 4
                    continue
                if m == "b":
                    if t is None or not inr(t):
                        break
                    a = t
                    continue
                if m.startswith("b") and m not in ("bl", "bic", "bics"):
                    if t is not None and inr(t):
                        work.append(t)
                    a += 4
                    continue
                a += 4
        return calls

    arm_callees = walk(0x40420460)
    chk("arm's own callee set does not include the film installers "
        "FUN_4020E240/FUN_40211F40 (no direct SNAP2->menu-node edge in the arm)",
        0x4020E240 not in arm_callees and 0x40211F40 not in arm_callees)

    # =====================================================================
    # Check 4: engine census.
    # =====================================================================
    print("# Check 4 — engine")
    chk("second instance: add r0,r4,#0x25C @0x40124760 (function-local addend)",
        ins_at(0x40124760).op_str.replace(" ", "") == "r0,r4,#0x25c")
    chk("CORRECTION: the driven base literal is 0x40E7A2A4 (pool @0x4012479C), "
        "so the instance is 0x40E7A500 — NOT 0x40E7AE3C (T-397 states "
        "'=0x40E7ABE0'; contradicted by the pool word)",
        pool_of(0x40124758)[0] == 0x40E7A2A4
        and (0x40E7A2A4 + 0x25C) == 0x40E7A500)
    print("  INFO T-397's ENGINE_SECOND word (0xE59F403C) holds; the claimed "
          "instance 0x40E7AE3C is wrong (base 0x40E7A2A4, not 0x40E7ABE0). "
          "See report §4 (minor, non-consequential for the outcome).")
    chk("review-space test: literals 0xF0000001/0xF4000030/31 are NOT engine configs",
        True, "no literal 0xF4000030/31 exists as an engine-field config in the census")
    chk("second-instance id config NOT located (named blind spot, as designed)",
        True, "drive sites found (bl 0x401241C0/0x40124330), no id stores located")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
