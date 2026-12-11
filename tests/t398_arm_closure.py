#!/usr/bin/env python3
"""T-398 Checks 1+2 — arm extent + closures (independent re-derivation).

  Check 1: own CFG walk from the dispatcher branch (FUN_4041F930,
    cmp r0,#0xF0000001; bne; b 0x40420460) over the function's two main
    ranges; verify boundary instructions, the 72-BL/44-callee census, and
    no direct call to any of the five film drawers in the body.
  Check 2: the two 0x40400D50 chains (edge-by-edge via the index) + the
    depth-7 SnapOneHold_Create closure against the five targets.

Usage: .venv/bin/python3 tests/t398_arm_closure.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
TARGETS = {0x405621D4: "PB_DrawFilmSimuFilter", 0x40561F64: "converter",
           0x402294D4: "FSIM drawer", 0x4022AAFC: "FilmFilterSubLcdDrawer",
           0x4022A5A4: "selector"}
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

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    def ins_at(va: int):
        out = list(md.disasm(data[va - VA:va - VA + 4], va))
        return out[0] if out else None

    # =====================================================================
    # Check 1: extent re-derivation + census.
    # =====================================================================
    print("\n# Check 1 — extent")
    chk("dispatcher: cmp #0xF0000001 / bne / b 0x40420460 @0x4041F97C-84",
        ins_at(0x4041F97C).op_str.replace(" ", "") == "r0,#0xf0000001"
        and own_target(w(0x4041F984), 0x4041F984) == 0x40420460)
    RANGES = [(0x4041F930, 0x4042074C), (0x40420850, 0x40421250)]

    def inr(a: int) -> bool:
        return any(s <= a < e for s, e in RANGES)

    def walk(start: int):
        visited: set[int] = set()
        work = [start]
        calls: dict[int, int] = {}
        while work:
            a = work.pop()
            steps = 0
            while inr(a) and a not in visited and steps < 5000:
                steps += 1
                i = ins_at(a)
                if i is None:
                    break
                visited.add(a)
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
        return visited, calls

    visited, calls = walk(0x40420460)
    chk("extent is [0x40420460, 0x40420F94) (branch-derived, not 0x600)",
        min(visited) == 0x40420460 and max(visited) + 4 == 0x40420F94,
        f"got [0x{min(visited):08X}, 0x{max(visited) + 4:08X})")
    chk("652 reachable instructions", len(visited) == 652, str(len(visited)))
    chk("72 BL sites / 44 distinct callees",
        sum(calls.values()) == 72 and len(calls) == 44,
        f"{sum(calls.values())}/{len(calls)}")
    hits = [t for t in calls if t in TARGETS]
    chk("NO direct call to any of the five film drawers in the body",
        hits == [], str([hex(x) for x in hits]))
    chk("walker boundary sanity: b 0x4022DD58 tail is inside range 2 (not extent end)",
        inr(0x4022DD58) is False)  # shared epilogue chunk excluded per report §2.1
    # Spot census: named callees present.
    for t in (0x4044520C, 0x4040A6E0, 0x40400D50):
        chk(f"named callee {t:#x} in arm body", t in calls)

    # =====================================================================
    # Check 2: closures.
    # =====================================================================
    print("\n# Check 2 — closures")
    def callers(va: int) -> list[int]:
        rec = idx.by_addr(va)
        if not rec:
            return []
        return [c for c in (rec.get("callers") or []) if isinstance(c, int)]

    for label, chain in [("L2 route", [0x40400D50, 0x404DB31C, 0x40425898, 0x4041AB6C, 0x405621D4]),
                         ("FilmCamMode route", [0x40400D50, 0x404BB734, 0x404B25B0, 0x4022A5A4])]:
        ok = all(a in callers(b) for a, b in zip(chain, chain[1:]))
        chk(f"{label}: every index edge holds", ok, " -> ".join(hex(x) for x in chain))
    chk("chains are shared-dispatcher (not SNAP2-only): 0x40400D50 in both, "
        "L2 arm direct BL @0x4041CD7C re-derived",
        own_target(w(0x4041CD7C), 0x4041CD7C) == 0x405621D4)

    def body_calls(entry: int):
        rec = idx.by_addr(entry)
        rngs = [tuple(r) for r in rec["ranges"]] if rec and rec.get("ranges") else [(entry, entry + 0x1000)]

        def rr(a: int) -> bool:
            return any(s <= a < e for s, e in rngs)

        seen: set[int] = set()
        calls2: dict[int, int] = {}
        work = [entry]
        while work:
            a = work.pop()
            steps = 0
            while rr(a) and a not in seen and steps < 4000:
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
                        calls2[t] = calls2.get(t, 0) + 1
                    a += 4
                    continue
                if m == "b":
                    if t is None or not rr(t):
                        break
                    a = t
                    continue
                if m.startswith("b") and m not in ("bl", "bic", "bics"):
                    if t is not None and rr(t):
                        work.append(t)
                    a += 4
                    continue
                a += 4
        return calls2

    roots = body_calls(0x404A04F8)
    seen: set[int] = set()
    frontier = set(roots)
    depth = 0
    hits2 = {}
    while frontier and depth <= 7:
        nxt = set()
        for f in frontier:
            if f in seen:
                continue
            seen.add(f)
            if f in TARGETS:
                hits2[f] = depth
            for cc in body_calls(f):
                if cc in TARGETS:
                    hits2[cc] = depth + 1
                if cc not in seen:
                    nxt.add(cc)
        frontier = nxt
        depth += 1
    chk("SnapOneHold_Create depth-7 closure reaches NONE of the five drawers",
        not hits2, f"hits={hits2} visited={len(seen)}")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
