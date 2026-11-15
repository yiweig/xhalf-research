#!/usr/bin/env python3
"""T-113 targeted scans over the hash-verified 2.00 APP slice.

Read-only. Uses scripts/analysis/xhalf.py for the hash-pinned slice, address
translation and function index; Capstone 5.0.7 for instruction text.

Commands
--------
slot      Every load/store with immediate offset 0x148/0x14c, every indirect
          BLX/BX/mov-pc site and a backwards window looking for a slot load
          feeding the branch register.
dataflow  Every LDR/STR immediate touching a given offset (repeatable).
dis       Linear disassembly of one or more [start,end) VA ranges.
fn        Disassemble an indexed function, following direct BL into callees one
          level (bounded).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "analysis"))
import xhalf  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
MD.detail = False


def dis1(sl, va):
    off = sl.va_to_off(va)
    raw = sl.read(off, 4)
    for ins in MD.disasm(raw, va):
        return ins
    return None


def fmt(ins):
    if ins is None:
        return ".word        ???"
    return f"{ins.mnemonic:<10} {ins.op_str}"


# --- raw-word helpers (independent of Capstone text) -----------------------
def imm_ldst(word):
    """Return (is_load, rn, rt, imm12, add) for an A32 LDR/STR immediate.

    cond!=0xF; bits 27:26==01; I=0; P=1; W=0; B=0/1 allowed; Rn != PC.
    Handles both U=1 (add) and U=0 (subtract).
    """
    if (word >> 28) & 0xF == 0xF:
        return None
    if (word >> 26) & 0x3 != 0x1:
        return None
    if (word >> 25) & 0x1:          # I=1 register offset
        return None
    if not (word >> 24) & 0x1:      # P=1
        return None
    if (word >> 21) & 0x1:          # W=0
        return None
    rn = (word >> 16) & 0xF
    if rn == 0xF:
        return None
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    add = bool((word >> 23) & 0x1)
    is_load = bool((word >> 20) & 0x1)
    return is_load, rn, rt, imm, add


REG = [f"r{i}" for i in range(13)] + ["sp", "lr", "pc"]


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("slot")
    p.add_argument("--off", action="append", default=None,
                   help="struct offset to census (hex allowed), repeatable; default 148,14c")
    p.add_argument("--back", type=int, default=14, help="backwards window size")

    p = sub.add_parser("dis")
    p.add_argument("ranges", nargs="+", help="START:END VA, hex allowed")

    p = sub.add_parser("fn")
    p.add_argument("vas", nargs="+", help="function entry VAs")
    p.add_argument("--depth", type=int, default=1)

    args = ap.parse_args()
    sl = xhalf.load_slice("app")
    idx = xhalf.FunctionIndex()

    def attr(va):
        rec = idx.by_addr(va)
        if rec is None:
            return "-"
        return f"{rec['name']}@{rec['va']:#x}"

    if args.cmd == "slot":
        offs = [int(x, 0) for x in (args.off or ["0x148", "0x14c"])]
        blob = sl.read(0, sl.size)
        print(f"# slice sha256 {sl.sha256} size {sl.size}")
        print(f"# immediate-offset census for {[hex(o) for o in offs]}")
        for i in range(0, sl.size, 4):
            w = int.from_bytes(blob[i:i+4], "little")
            f = imm_ldst(w)
            if not f:
                continue
            is_load, rn, rt, imm, add = f
            if imm not in offs or not add:
                continue
            va = 0x40000000 + i
            print(f"{'LDR' if is_load else 'STR'} {va:#010x} {REG[rn]:>3},{REG[rt]:<3} "
                  f"[+{imm:#x}]  {attr(va)}")
        print("\n# indirect branches (BLX/BX/mov pc) with a backwards window")
        hits = 0
        print_ctx = 0
        for i in range(0, sl.size, 4):
            va = 0x40000000 + i
            ins = dis1(sl, va)
            if ins is None:
                continue
            m = ins.mnemonic
            op = ins.op_str
            if not ((m.startswith("blx") or m.startswith("bx") or
                     (m == "mov" and op.startswith("pc, ")))):
                continue
            if " " in op and not op.startswith("pc"):
                pass
            hits += 1
            # backward window
            prev = []
            for k in range(1, args.back + 1):
                pv = va - 4 * k
                if pv < 0x40000000:
                    break
                pi = dis1(sl, pv)
                prev.append((pv, pi))
            print_ctx += 1
            # look for a load of any slot offset into the branch register
            interesting = False
            for pv, pi in prev:
                if pi is None:
                    continue
                pw = int.from_bytes(sl.read(sl.va_to_off(pv), 4), "little")
                f2 = imm_ldst(pw)
                if f2 and f2[0] and f2[3] in offs and f2[4]:
                    interesting = True
            for pv, pi in prev:
                if pi is None:
                    continue
                pw = int.from_bytes(sl.read(sl.va_to_off(pv), 4), "little")
                f2 = imm_ldst(pw)
                if f2 and f2[0] and f2[3] in offs and f2[4]:
                    print("  CANDIDATE")
                    for qv, qi in sorted(prev):
                        print(f"    {qv:#010x} {fmt(qi)}")
                    print(f"  >>  {va:#010x} {fmt(ins)}   {attr(va)}")
                    break
        print(f"# indirect-branch sites seen: {hits}; candidate slot-feeding sites printed above")
        return

    if args.cmd == "dis":
        for r in args.ranges:
            a, b = r.split(":")
            start, end = int(a, 0), int(b, 0)
            print(f"\n# [{start:#x},{end:#x})  {attr(start)}")
            for va in range(start, end, 4):
                ins = dis1(sl, va)
                print(f"{va:#010x}  {sl.read(sl.va_to_off(va),4).hex()}  {fmt(ins)}")
        return

    if args.cmd == "fn":
        seen = set()

        def walk(va, depth):
            if va in seen or depth > args.depth:
                return
            seen.add(va)
            rec = idx.by_addr(va)
            if rec is None:
                print(f"\n## {va:#x} (no indexed record)")
                return
            start, end = rec["va"], rec["end_va"]
            if end - start > 0x3000 or end <= start:
                print(f"\n## {start:#x} {rec['name']} extent {end-start:#x} too large/short, skip")
                return
            print(f"\n## {start:#x}..{end:#x} {rec['name']} "
                  f"[{rec['source']}] strings={rec['strings'][:2]}")
            callees = []
            for va2 in range(start, end, 4):
                ins = dis1(sl, va2)
                print(f"{va2:#010x}  {sl.read(sl.va_to_off(va2),4).hex()}  {fmt(ins)}")
                if ins and ins.mnemonic in ("bl", "blx") and ins.op_str.startswith("#"):
                    t = int(ins.op_str[1:], 0)
                    callees.append(t)
            for t in dict.fromkeys(callees):
                if depth < args.depth:
                    walk(t, depth + 1)
        for v in args.vas:
            walk(int(v, 0), 0)
        return


if __name__ == "__main__":
    main()
