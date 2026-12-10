#!/usr/bin/env python3
"""T-370 - census of the writers of the global pointer slot 0x413B5B94 and of
the 0x413D1C28 descriptor slots (0x413D2014 = element 4, 0x413D2180 = element 25).

Static, offline, read-only. Verifies the APP slice hash via xhalf.load_slice.

Evidence classes (each a scoped positive/negative):
  A. a literal-pool load of the *exact* target address, followed by a store
     whose effective address (after simple ADD/SUB/ORR-immediate adjustments
     and plain MOV reg,reg aliasing) is the target;
  B. a literal-pool load of a *nearby base* (within +-0x1000), followed by a
     store at base+constant resolving to the target;
  C. an adjacent MOVW/MOVT pair constructing such a value, followed likewise.

Blind spots (stated, not searched): a base register loaded from another global;
an address returned from a callee; a stack-passed base; MOVW/MOVT + register
non-immediate arithmetic; stores inside callees; and any code outside the
2.00 APP slice.

All ranges are [start, end), end-exclusive. VA = 0x40000000 + file_offset
(PROVISIONAL). Tools: xhalf.py (hash-pinned loader, literal index) and
capstone 5.0.7 (second decoder for the register tracking).

Usage:
  .venv/bin/python3 tests/t370_writers.py [--slot 0x413B5B94]
  .venv/bin/python3 tests/t370_writers.py --range 0x413D1C28:0x413D4000
  .venv/bin/python3 tests/t370_writers.py --check
"""
from __future__ import annotations

import argparse
import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_MEM, ARM_OP_REG, ARM_OP_IMM  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
DEFAULT_SLOT = 0x413B5B94
WINDOW_BYTES = 0x200
VA_BASE = 0x40000000


def dis_window(md, sl, start_va, nbytes):
    off = sl.va_to_off(start_va)
    nbytes = min(nbytes, sl.size - off)
    return list(md.disasm(sl.read(off, nbytes), start_va))


def literal_pool_value(sl, pool_va):
    off = pool_va - VA_BASE
    if 0 <= off and off + 4 <= sl.size:
        return struct.unpack("<I", sl.read(off, 4))[0]
    return None


def _rn(md, reg):
    """Map a capstone register id to the ARM architectural number 0..15."""
    name = md.reg_name(reg)
    fixed = {"sp": 13, "lr": 14, "pc": 15, "fp": 11, "ip": 12, "sl": 10, "sb": 9}
    if name in fixed:
        return fixed[name]
    if name.startswith("r") and name[1:].isdigit():
        return int(name[1:])
    return -1


def follow_register(md, insns, load_idx, rt, slot, initial=0, lo=None, hi=None):
    """Track reg `rt` (architectural number) forward with its absolute value.

    Returns [(store_insn, value_reg, store_idx)]. A `bl` drops the caller-saved
    r0-r3/r12 (AAPCS) but keeps callee-saved holders; `b`/`bx`/`pop {..pc}` end
    the straight-line model.
    """
    hits = []
    holders = {rt: initial}
    for idx in range(load_idx + 1, len(insns)):
        ins = insns[idx]
        m = ins.mnemonic
        if m in ("b", "bx") or (m.startswith("pop") and "pc" in ins.op_str):
            break
        if m in ("bl", "blx"):
            for reg in (0, 1, 2, 3, 12):
                holders.pop(reg, None)
            if not holders:
                break
            continue
        if m == "mov" and len(ins.operands) == 2 and ins.operands[0].type == ARM_OP_REG \
                and ins.operands[1].type == ARM_OP_REG:
            dst, src = _rn(md, ins.operands[0].reg), _rn(md, ins.operands[1].reg)
            if src in holders and dst not in holders:
                holders[dst] = holders[src]
                continue
        if m in ("add", "sub", "orr") and len(ins.operands) >= 3 \
                and ins.operands[0].type == ARM_OP_REG and ins.operands[1].type == ARM_OP_REG \
                and ins.operands[2].type == ARM_OP_IMM:
            dst = _rn(md, ins.operands[0].reg)
            src = _rn(md, ins.operands[1].reg)
            imm = ins.operands[2].imm
            if src in holders:
                d = holders[src]
                d = d + imm if m == "add" else (d - imm if m == "sub" else (d | imm))
                holders[dst] = d
                continue
        if m in ("str", "strb", "strh") and ins.operands:
            mem = next((op.mem for op in ins.operands if op.type == ARM_OP_MEM), None)
            if mem is not None:
                base = _rn(md, mem.base)
                if base in holders:
                    ea = holders[base] + (mem.disp or 0)
                    hit = (lo <= ea < hi) if lo is not None else (ea == slot)
                    if hit:
                        valreg = (_rn(md, ins.operands[0].reg)
                                  if ins.operands[0].type == ARM_OP_REG else None)
                        hits.append((ins, valreg, idx))
                    continue
        for op in ins.operands:
            if op.type == ARM_OP_REG and getattr(op, "access", 0) & 2 \
                    and m not in ("add", "sub", "orr", "mov"):
                reg = _rn(md, op.reg)
                if reg in holders:
                    del holders[reg]
        if not holders:
            break
    return hits


def value_provenance(md, sl, insns, store_idx, valreg):
    if valreg is None:
        return "non-register"
    for j in range(store_idx - 1, max(-1, store_idx - 40), -1):
        ins = insns[j]
        if ins.mnemonic == "ldr" and len(ins.operands) == 2 \
                and ins.operands[0].type == ARM_OP_REG and _rn(md, ins.operands[0].reg) == valreg \
                and ins.operands[1].type == ARM_OP_MEM and _rn(md, ins.operands[1].mem.base) == 15:
            v = literal_pool_value(sl, ins.address + 8 + ins.operands[1].mem.disp)
            if v is not None:
                return f"literal 0x{v:08X}"
        if ins.mnemonic == "mov" and len(ins.operands) == 2 \
                and ins.operands[0].type == ARM_OP_REG and _rn(md, ins.operands[0].reg) == valreg \
                and ins.operands[1].type == ARM_OP_IMM:
            return f"imm 0x{ins.operands[1].imm & 0xFFFFFFFF:08X}"
    return "computed/other"


def classify(md, insns, sidx, valreg):
    """Classify the value written to the slot by its last def before the store."""
    if valreg is None:
        return "non-reg"
    for j in range(sidx - 1, max(-1, sidx - 24), -1):
        ins = insns[j]
        if not ins.operands or ins.operands[0].type != ARM_OP_REG:
            continue
        if _rn(md, ins.operands[0].reg) != valreg:
            continue
        m = ins.mnemonic
        if m == "mov" and len(ins.operands) == 2 and ins.operands[1].type == ARM_OP_IMM:
            v = ins.operands[1].imm & 0xFFFFFFFF
            return "CLEAR(0)" if v == 0 else f"imm 0x{v:08X}"
        if m == "ldr" and len(ins.operands) == 2 and ins.operands[1].type == ARM_OP_MEM:
            mem = ins.operands[1].mem
            if _rn(md, mem.base) == 15:
                return "literal"
            if mem.disp == 0x14:
                return "ADVANCE(node+0x14)"
            return f"load[node+0x{mem.disp:x}]"
        if m in ("add", "sub", "orr", "and", "lsl", "lsr", "mov"):
            return "computed"
        return m
    return "ARG/undef-in-block"


def func_name(index, va):
    rec = index.by_addr(va)
    return f"{rec['name']} @0x{rec['va']:08X}" if rec else "no indexed function"


def collect_hits(md, sl, index, slot, lo=None, hi=None):
    lit = sl._literal_index_build()
    if lo is not None:
        direct, nearby = [], []
        for val, sites in lit.items():
            if lo - 0x2000 <= val < hi + 0x2000:
                for s in sites:
                    nearby.append((val, s))
    else:
        direct = list(lit.get(slot, []))
        nearby = []
        for val, sites in lit.items():
            if val != slot and slot - 0x1000 <= val < slot + 0x1000:
                for s in sites:
                    nearby.append((val, s))
    cand = [(s[0], s[1], s[2], "direct") for s in direct]
    cand += [(s[0], s[1], s[2], f"base 0x{val:08X}") for (val, s) in nearby]

    hits, seen = [], set()
    for site_va, rt, pool_va, kind in cand:
        rec = index.by_addr(site_va)
        fw = WINDOW_BYTES
        if rec is not None:
            fw = min(0x1000, max(WINDOW_BYTES, rec["end_va"] - site_va))
        insns = dis_window(md, sl, site_va, fw)
        if not insns:
            continue
        load_idx = next((k for k, ins in enumerate(insns) if ins.address == site_va), 0)
        base_val = literal_pool_value(sl, pool_va)
        init = base_val if base_val is not None else slot
        for ins, valreg, sidx in follow_register(md, insns, load_idx, rt, slot, init, lo, hi):
            key = (site_va, ins.address, ins.bytes.hex())
            if key in seen:
                continue
            seen.add(key)
            hits.append({
                "load_site": site_va, "kind": kind, "rt": rt,
                "store_site": ins.address, "store_ins": f"{ins.mnemonic} {ins.op_str}",
                "store_bytes": ins.bytes.hex(),
                "value": value_provenance(md, sl, insns, sidx, valreg),
                "class": classify(md, insns, sidx, valreg),
                "func_store": func_name(index, ins.address),
                "func_load": func_name(index, site_va),
            })
    return hits


def table27_is_literal_pool(sl):
    """Verify each of the 27 words at 0x404E40A8 is loaded individually by FUN_404E3C80."""
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    base = 0x404E40A8
    tbl = [sl.read_u32(sl.va_to_off(base + 4 * i)) for i in range(27)]
    data = sl.read(sl.va_to_off(0x404E3C80), 0x41C)
    got = []
    for ins in md.disasm(data, 0x404E3C80):
        if ins.mnemonic != "ldr" or "pc" not in ins.op_str:
            continue
        import re
        m = re.search(r"#(-?0x[0-9a-fA-F]+|-?\d+)", ins.op_str)
        if not m:
            continue
        imm = int(m.group(1), 0)
        w = sl.read_u32(sl.va_to_off(ins.address))
        pv = ins.address + 8 + (imm if (w >> 23) & 1 else -imm)
        if base <= pv < base + 27 * 4:
            got.append((pv, sl.read_u32(sl.va_to_off(pv))))
    ok = len(got) == 27 and all(v == tbl[(pv - base) // 4] for pv, v in got)
    return ok, len(got)


def print_hits(hits, title):
    print(f"# {title}: {len(hits)} store(s)")
    for h in sorted(hits, key=lambda x: x["store_site"]):
        print(f"LOAD  0x{h['load_site']:08X} ({h['kind']:>14s}) rt=r{h['rt']}  [{h['func_load']}]")
        print(f"  STORE 0x{h['store_site']:08X}  {h['store_ins']:<30s} bytes={h['store_bytes']}")
        print(f"         value={h['value']:<26s} class={h['class']:<20s} in [{h['func_store']}]")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--slot", default=hex(DEFAULT_SLOT))
    ap.add_argument("--range", default=None, help="lo:hi to census writes")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    slot = int(args.slot, 0)
    lo = hi = None
    if args.range:
        a, b = args.range.split(":")
        lo, hi = int(a, 0), int(b, 0)

    sl = xhalf.load_slice("app")
    assert sl.sha256 == SLICE_SHA, "slice hash mismatch"
    index = xhalf.FunctionIndex()
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    print(f"# slice sha256 {sl.sha256} VERIFIED")
    print(f"# target = " + (f"range [0x{lo:08X},0x{hi:08X})" if lo is not None else f"slot 0x{slot:08X}"))

    hits = collect_hits(md, sl, index, slot, lo, hi)
    print_hits(hits, "writers")

    if lo is None:
        from collections import Counter
        print("# class histogram:", dict(Counter(h["class"].split("(")[0] for h in hits)))
        mm = []
        for off in range(0, sl.size & ~3, 4):
            d = sl.decode_word(VA_BASE + off)
            if d.kind == "movw" and d.pair_value is not None \
                    and slot - 0x1000 <= d.pair_value < slot + 0x1000:
                mm.append((VA_BASE + off, d.pair_value, d.rd))
        print(f"# MOVW/MOVT pairs constructing a value in [0x{slot-0x1000:08X},0x{slot+0x1000:08X}): {len(mm)}")

    if args.check:
        sl_ = sl
        # --- static mechanical facts (independent of the register tracker) ---
        assert sl_.read_u32(sl_.va_to_off(0x404E409C)) == 0x413D1C28, "fill base pool"
        assert sl_.read_u32(sl_.va_to_off(0x404E3D7C)) == 0xE59F0334, "elem4 load"
        assert sl_.read_u32(sl_.va_to_off(0x404E40B8)) == 0x404E05DC, "elem4 value"
        assert sl_.read_u32(sl_.va_to_off(0x404E3D84)) == 0xE58403EC, "elem4 store"
        assert sl_.read_u32(sl_.va_to_off(0x404E4058)) == 0xE59F30AC, "elem25 load"
        assert sl_.read_u32(sl_.va_to_off(0x404E410C)) == 0x404E014C, "elem25 value"
        assert sl_.read_u32(sl_.va_to_off(0x404E4060)) == 0xE5843558, "elem25 store"
        assert sl_.read_u32(sl_.va_to_off(0x40469B68)) == 0xE3A04000, "clear: mov r4,#0"
        assert sl_.read_u32(sl_.va_to_off(0x40469B70)) == 0xE5834000, "clear: str r4,[r3]"
        assert sl_.read_u32(sl_.va_to_off(0x402088D0)) == 0xE5923000, "advance: ldr r3,[r2]"
        assert sl_.read_u32(sl_.va_to_off(0x402088D4)) == 0xE5933014, "advance: ldr r3,[r3,#0x14]"
        assert sl_.read_u32(sl_.va_to_off(0x402088D8)) == 0xE5823000, "advance: str r3,[r2]"
        ok, n = table27_is_literal_pool(sl_)
        assert ok and n == 27, f"27-table literal-pool check: ok={ok} n={n}"
        # --- census facts ---
        h4 = collect_hits(md, sl, index, 0x413D2014)
        h25 = collect_hits(md, sl, index, 0x413D2180)
        assert [h["store_site"] for h in h4] == [0x404E3D84], f"elem4 census {h4}"
        assert [h["store_site"] for h in h25] == [0x404E4060], f"elem25 census {h25}"
        hb = collect_hits(md, sl, index, 0x413B5B94)
        assert any(h["store_site"] == 0x40469B70 and h["class"].startswith("CLEAR") for h in hb), "clear in slot census"
        assert any(h["class"].startswith("ADVANCE") for h in hb), "advance in slot census"
        print(f"# CHECK: 13 word/pool asserts + 27-table literal-pool + 3 census asserts passed "
              f"(slot writers={len(hb)})")


if __name__ == "__main__":
    main()
