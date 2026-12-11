#!/usr/bin/env python3
"""T-373 (XHF-607) independent verification of T-370 state-map claims.

Offline, read-only. Verifies the APP slice hash via scripts/analysis/xhalf.py
before any content access. Re-derives, with fresh code (not importing
tests/t370_writers.py):

  Q1  census of writers of 0x413B5B94 (forward register tracking, fresh
      implementation; capstone 5.x as second decoder + manual A32 field
      decodes for the decisive words);
  Q2  exclusivity of 0x413D2014 / 0x413D2180 fills (literal refs + per-slot
      range census), caller edges (index + independent BL scan), and the
      constant-index-0 drawer calls (immediate-word proof + straight-line
      scan + drawer index-0 resource);
  Q3  0x404E40A8 as 27-word literal pool (27 distinct PC-relative loads,
      each pool value equals the table word at its index); value anchors
      0x40D65418->0x40E65930 and 0x40E0F51C->0x413DA2D4.

All VAs are VA = 0x40000000 + file_offset (PROVISIONAL, per xhalf.py).
All ranges are [start, end), end-exclusive.

Usage:
  .venv/bin/python3 tests/t373_independent_verify.py
Exit 0 iff every check passes; each failed check prints FAIL and exit 1.
"""
from __future__ import annotations

import struct
import sys
from collections import Counter

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLOT = 0x413B5B94
ELEM4 = 0x413D2014
ELEM25 = 0x413D2180
DESC = 0x413D1C28
DEFAULT_NODE = 0x413CB274
DRAWER = 0x402294D4
VA_BASE = 0x40000000

_checks = 0
_failures: list[str] = []


def check(cond: bool, label: str, detail: str = "") -> None:
    global _checks
    _checks += 1
    if cond:
        print(f"PASS {label}" + (f"  ({detail})" if detail else ""))
    else:
        _failures.append(label)
        print(f"FAIL {label}" + (f"  ({detail})" if detail else ""))


class Ctx:
    def __init__(self) -> None:
        self.sl = xhalf.load_slice("app")
        assert self.sl.sha256 == SLICE_SHA, "slice hash mismatch"
        self.idx = xhalf.FunctionIndex()
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        self.md.detail = True
        self.capver = __import__("capstone").__version__

    def w(self, va: int) -> int:
        return self.sl.read_u32(self.sl.va_to_off(va))

    def pool(self, va: int) -> int:
        return self.sl.read_u32(self.sl.va_to_off(va))

    def regnum(self, reg: int) -> int:
        name = self.md.reg_name(reg)
        fixed = {"sp": 13, "lr": 14, "pc": 15, "fp": 11, "ip": 12, "sl": 10, "sb": 9}
        if name in fixed:
            return fixed[name]
        if name.startswith("r") and name[1:].isdigit():
            return int(name[1:])
        return -1

    def dis1(self, va: int):
        off = self.sl.va_to_off(va)
        for ins in self.md.disasm(self.sl.read(off, 4), va):
            return ins
        raise AssertionError(f"capstone failed to decode single word at 0x{va:08X}")

    def dis_range(self, start: int, end: int):
        off = self.sl.va_to_off(start)
        return list(self.md.disasm(self.sl.read(off, end - start), start))


# ---------------------------------------------------------------------------
# Manual A32 field decoders (independent of capstone; second decoder for the
# decisive words). Each returns fields or raises ValueError on class mismatch.
# ---------------------------------------------------------------------------

def decode_str_imm(word: int) -> dict:
    """Decode an A32 STR/STRB with immediate offset (I=0)."""
    if (word >> 28) & 0xF == 0xF:
        raise ValueError("cond==0xF excluded")
    if ((word >> 26) & 0x3) != 0x1:
        raise ValueError("bits27:26 != 01")
    if (word >> 25) & 0x1:
        raise ValueError("I!=0 (not immediate offset)")
    if (word >> 20) & 0x1:
        raise ValueError("L==1 (load, not store)")
    p = (word >> 24) & 0x1
    u = (word >> 23) & 0x1
    b = (word >> 22) & 0x1
    wbit = (word >> 21) & 0x1
    rn = (word >> 16) & 0xF
    rd = (word >> 12) & 0xF
    imm12 = word & 0xFFF
    # P=1,W=0 is the pre-indexed form used at every cited site (W=1 would be
    # post-indexed writeback; none of the cited stores use it).
    return {"mnemonic": "strb" if b else "str", "rn": rn, "rd": rd,
            "imm12": imm12, "P": p, "U": u, "B": b, "W": wbit}


def decode_ldr_lit(word: int, va: int) -> tuple[int, int]:
    """Decode an A32 LDR-literal word; return (rt, pool_va)."""
    if (word >> 28) & 0xF == 0xF:
        raise ValueError("cond==0xF excluded")
    if ((word >> 26) & 0x3) != 0x1:
        raise ValueError("bits27:26 != 01")
    if (word >> 25) & 0x1:
        raise ValueError("I!=0")
    if not ((word >> 24) & 0x1):
        raise ValueError("P!=1")
    if (word >> 22) & 0x1:
        raise ValueError("B!=0 (byte load)")
    if (word >> 21) & 0x1:
        raise ValueError("W!=0")
    if not ((word >> 20) & 0x1):
        raise ValueError("L!=0 (not a load)")
    if ((word >> 16) & 0xF) != 0xF:
        raise ValueError("Rn!=PC")
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    pool_va = va + 8 + (imm if (word >> 23) & 1 else -imm)
    return rt, pool_va


def decode_mov_imm(word: int) -> dict:
    """Decode an A32 MOV (immediate). Only the rotation-0 / simple cases are
    needed here (all cited movs use imm 0/1 with rot 0); the decoder rejects
    anything whose fields are not MOV-immediate."""
    if (word >> 28) & 0xF == 0xF:
        raise ValueError("cond==0xF excluded")
    if ((word >> 26) & 0x3) != 0x0:
        raise ValueError("bits27:26 != 00")
    if not ((word >> 25) & 0x1):
        raise ValueError("I!=1 (not immediate)")
    # Data-processing opcode bits 24:21 == 1101 (MOV).
    if ((word >> 21) & 0xF) != 0xD:
        raise ValueError("opcode != MOV")
    rd = (word >> 12) & 0xF
    rn = (word >> 16) & 0xF
    imm12 = word & 0xFFF
    rot = ((imm12 >> 8) & 0xF) * 2
    imm8 = imm12 & 0xFF
    val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return {"rd": rd, "rn": rn, "imm12": imm12, "val": val, "rot": rot}


def main() -> int:
    ctx = Ctx()
    sl, idx, md = ctx.sl, ctx.idx, ctx.md
    print(f"# slice sha256 {sl.sha256} VERIFIED (xhalf.load_slice)")
    print(f"# capstone {ctx.capver}; index records {len(idx)}")

    # ------------------------------------------------------------------
    # 0. Raw-word pins (T-370 --check facts, re-read here)
    # ------------------------------------------------------------------
    print("\n== 0. Raw words / pools ==")
    pins = {
        0x404E409C: 0x413D1C28,  # fill base pool (loaded at 0x404E3C84)
        0x404E3D7C: 0xE59F0334,  # elem4 value load
        0x404E40B8: 0x404E05DC,  # elem4 callback value
        0x404E3D84: 0xE58403EC,  # elem4 store str r0,[r4,#0x3EC]
        0x404E4058: 0xE59F30AC,  # elem25 value load
        0x404E410C: 0x404E014C,  # elem25 callback value
        0x404E4060: 0xE5843558,  # elem25 store str r3,[r4,#0x558]
        0x40469B68: 0xE3A04000,  # clear mov r4,#0
        0x40469B70: 0xE5834000,  # clear str r4,[r3]
        0x402088D0: 0xE5923000,  # advance ldr r3,[r2]
        0x402088D4: 0xE5933014,  # advance ldr r3,[r3,#0x14]
        0x402088D8: 0xE5823000,  # advance str r3,[r2]
        0x404E05F4: 0xE3A01000,  # cb4 mov r1,#0
        0x404E0178: 0xE3A01000,  # cb25 mov r1,#0
    }
    for va, exp in sorted(pins.items()):
        got = ctx.w(va)
        check(got == exp, f"word @0x{va:08X}", f"got 0x{got:08X}, want 0x{exp:08X}")

    # ------------------------------------------------------------------
    # 0b. Double decode of the decisive words (capstone + manual fields)
    # ------------------------------------------------------------------
    print("\n== 0b. Dual decode (capstone vs manual A32 fields) ==")
    for va, exp in [(0x404E3D84, {"rn": 4, "rd": 0, "imm12": 0x3EC}),
                    (0x404E4060, {"rn": 4, "rd": 3, "imm12": 0x558}),
                    (0x40469B70, {"rn": 3, "rd": 4, "imm12": 0x0}),
                    (0x402088D8, {"rn": 2, "rd": 3, "imm12": 0x0}),
                    (0x402088D4, {"rn": 3, "rd": 3, "imm12": 0x14})]:
        try:
            got = decode_str_imm(ctx.w(va)) if va not in (0x402088D4,) else decode_str_imm(ctx.w(va))
            # NOTE: 0x402088D4 is LDR, not STR; decode as LDR fields below.
        except ValueError:
            got = None
        ins = ctx.dis1(va)
        if va == 0x402088D4:
            # LDR r3,[r3,#0x14]: manual STR decoder must reject L=1.
            ok = got is None and ins.mnemonic == "ldr" and "#0x14" in ins.op_str
            check(ok, f"double-decode LDR @0x{va:08X}",
                  f"capstone '{ins.mnemonic} {ins.op_str}'")
            continue
        ok = (got is not None and got["rn"] == exp["rn"] and got["rd"] == exp["rd"]
              and got["imm12"] == exp["imm12"] and ins.mnemonic in ("str", "strb"))
        check(ok, f"double-decode STR @0x{va:08X}",
              f"manual {got} vs capstone '{ins.mnemonic} {ins.op_str}'")
    # LDR-literal double decode for the value loads.
    for va, pool_exp, rt_exp in [(0x404E3D7C, 0x404E40B8, 0),
                                  (0x404E4058, 0x404E410C, 3),
                                  (0x404E3C84, 0x404E409C, 4)]:
        rt, pool_va = decode_ldr_lit(ctx.w(va), va)
        ins = ctx.dis1(va)
        check(rt == rt_exp and pool_va == pool_exp and ins.mnemonic == "ldr",
              f"double-decode LDR-lit @0x{va:08X}",
              f"rt=r{rt} pool 0x{pool_va:08X} capstone '{ins.mnemonic} {ins.op_str}'")
    # MOV-immediate double decode (constant-index proof at the word level).
    for va in (0x404E05F4, 0x404E0178, 0x40469B68):
        d = decode_mov_imm(ctx.w(va))
        ins = ctx.dis1(va)
        check(d["val"] == 0 and d["rd"] in (1, 4) and ins.mnemonic == "mov"
              and "{" not in ins.op_str and ", #" in ins.op_str,
              f"double-decode MOV-imm @0x{va:08X}",
              f"manual rd=r{d['rd']} val={d['val']} capstone '{ins.mnemonic} {ins.op_str}'")
    # BL target agreement: xhalf.branch_target vs capstone op_str.
    for va, tgt in [(0x404E0600, DRAWER), (0x404E0184, DRAWER)]:
        dw = sl.decode_word(va)
        try:
            bt = xhalf.branch_target(ctx.w(va), va)
        except xhalf.DecodeError:
            bt = None
        ins = ctx.dis1(va)
        check(dw.kind == "bl" and bt == tgt and dw.target == tgt
              and f"0x{tgt:x}" in ins.op_str.lower(),
              f"BL target @0x{va:08X}", f"xhalf={dw.kind}->{dw.target:#x} branch_target={bt:#x} capstone {ins.op_str}")

    # ------------------------------------------------------------------
    # 1. Q1 census (fresh forward tracker)
    # ------------------------------------------------------------------
    print("\n== 1. Q1 census (fresh tracker) ==")
    check(len(sl.literal_refs(SLOT)) == 1705, "Q1 direct literal refs",
          f"got {len(sl.literal_refs(SLOT))}")
    lit = sl._literal_index_build()
    nearby_n = sum(len(v) for k, v in lit.items()
                   if k != SLOT and SLOT - 0x1000 <= k < SLOT + 0x1000)
    check(nearby_n == 569, "Q1 nearby-base literal refs",
          f"got {nearby_n}")
    mm = []
    for off in range(0, sl.size & ~3, 4):
        d = sl.decode_word(VA_BASE + off)
        if d.kind == "movw" and d.pair_value is not None \
                and SLOT - 0x1000 <= d.pair_value < SLOT + 0x1000:
            mm.append(VA_BASE + off)
    check(len(mm) == 0, "Q1 MOVW/MOVT pairs in window", f"got {len(mm)}")

    def census(target: int) -> list[tuple[int, int, int, list, int]]:
        """Fresh forward census: literal/nearby loads -> tracked stores.
        Returns [(load_site, store_site, value_reg, insns, store_idx)]."""
        cand: list[tuple[int, int, int, str]] = []
        for site, rt, pool in lit.get(target, []):
            cand.append((site, rt, pool, "direct"))
        for val, sites in lit.items():
            if val != target and target - 0x1000 <= val < target + 0x1000:
                for site, rt, pool in sites:
                    cand.append((site, rt, pool, f"base 0x{val:08X}"))
        out: list[tuple[int, int, int, list, int]] = []
        seen: set[tuple[int, int]] = set()
        for site, rt, pool, kind in cand:
            rec = idx.by_addr(site)
            fw = min(0x1000, max(0x200, rec["end_va"] - site)) if rec else 0x200
            off = sl.va_to_off(site)
            insns = list(md.disasm(sl.read(off, min(fw, sl.size - off)), site))
            if not insns:
                continue
            li = next((k for k, i in enumerate(insns) if i.address == site), 0)
            holders = {rt: target if kind == "direct" else ctx.pool(pool)}
            for j in range(li + 1, len(insns)):
                ins = insns[j]
                m = ins.mnemonic
                if m in ("b", "bx", "bxj"):
                    break
                if m.startswith("pop") and "pc" in ins.op_str:
                    break
                if m in ("bl", "blx"):
                    for r in (0, 1, 2, 3, 12):
                        holders.pop(r, None)
                    if not holders:
                        break
                    continue
                if m == "mov" and len(ins.operands) == 2 \
                        and ins.operands[0].type == ARM_OP_REG \
                        and ins.operands[1].type == ARM_OP_REG:
                    dst = ctx.regnum(ins.operands[0].reg)
                    src = ctx.regnum(ins.operands[1].reg)
                    if src in holders and dst not in holders:
                        holders[dst] = holders[src]
                        continue
                if m in ("add", "sub", "orr") and len(ins.operands) >= 3 \
                        and ins.operands[0].type == ARM_OP_REG \
                        and ins.operands[1].type == ARM_OP_REG \
                        and ins.operands[2].type == ARM_OP_IMM:
                    dst = ctx.regnum(ins.operands[0].reg)
                    src = ctx.regnum(ins.operands[1].reg)
                    imm = ins.operands[2].imm
                    if src in holders:
                        holders[dst] = (holders[src] + imm if m == "add"
                                        else holders[src] - imm if m == "sub"
                                        else holders[src] | imm)
                        continue
                if m in ("str", "strb", "strh") and ins.operands:
                    mem = next((op.mem for op in ins.operands
                                if op.type == ARM_OP_MEM), None)
                    if mem is not None:
                        base = ctx.regnum(mem.base)
                        if base in holders:
                            ea = holders[base] + (mem.disp or 0)
                            if ea == target and (site, ins.address) not in seen:
                                seen.add((site, ins.address))
                                vr = (ctx.regnum(ins.operands[0].reg)
                                      if ins.operands[0].type == ARM_OP_REG else None)
                                out.append((site, ins.address, vr, insns, j))
                            continue
                if m not in ("add", "sub", "orr", "mov"):
                    for op in ins.operands:
                        if op.type == ARM_OP_REG and (op.access & 2):
                            r = ctx.regnum(op.reg)
                            if r in holders:
                                del holders[r]
                if not holders:
                    break
        return out

    def classify(insns: list, sidx: int, vr: int | None) -> str:
        if vr is None:
            return "non-reg"
        for j in range(sidx - 1, max(-1, sidx - 24), -1):
            ins = insns[j]
            if not ins.operands or ins.operands[0].type != ARM_OP_REG:
                continue
            if ctx.regnum(ins.operands[0].reg) != vr:
                continue
            m = ins.mnemonic
            if m == "mov" and len(ins.operands) == 2 \
                    and ins.operands[1].type == ARM_OP_IMM:
                v = ins.operands[1].imm & 0xFFFFFFFF
                return "CLEAR" if v == 0 else f"imm 0x{v:08X}"
            if m == "ldr" and len(ins.operands) == 2 \
                    and ins.operands[1].type == ARM_OP_MEM:
                mem = ins.operands[1].mem
                if ctx.regnum(mem.base) == 15:
                    return "literal"
                if mem.disp == 0x14:
                    return "ADVANCE"
                return f"load+0x{mem.disp:x}"
            if m in ("add", "sub", "orr", "and", "lsl", "lsr", "mov"):
                return "computed"
            return m
        return "ARG/undef-in-block"

    pairs = census(SLOT)
    classes = [classify(insns, j, vr) for _, _, vr, insns, j in pairs]
    hist = Counter(classes)
    check(len(pairs) == 68, "Q1 total store sites", f"got {len(pairs)}")
    check(hist.get("ADVANCE", 0) == 52, "Q1 ADVANCE", f"got {hist.get('ADVANCE')}")
    check(hist.get("ARG/undef-in-block", 0) == 12, "Q1 ARG/undef",
          f"got {hist.get('ARG/undef-in-block')}")
    check(hist.get("literal", 0) == 2, "Q1 literal", f"got {hist.get('literal')}")
    check(hist.get("CLEAR", 0) == 1, "Q1 CLEAR (classifier)", f"got {hist.get('CLEAR')}")
    check(hist.get("strb", 0) == 1, "Q1 strb (classifier artifact)",
          f"got {hist.get('strb')}")

    stores = sorted(s for _, s, _, _, _ in pairs)
    check(0x40469B70 in stores, "Q1 clear store present")
    check(0x402088D8 in stores, "Q1 advance store present")
    check(0x405BCE48 in stores and 0x405BD4C4 in stores, "Q1 default-node stores present")
    # Store opcodes are all STR (the 'strb' class is provenance, not opcode).
    all_str = all(ctx.dis1(s).mnemonic == "str" for s in stores)
    check(all_str, "Q1 all 68 stores are STR opcodes")
    # Unindexed vs indexed stores.
    unindexed = [s for s in stores if idx.by_addr(s) is None]
# re-pinned 2026-12-11 (the lead, Tier 0): the D1 multi-range index fix (T-376 @5aaa462,
# validated T-378 @d15529a) changed the index's tool-output values. This test pins tool
# output, not firmware claims.
    check(len(unindexed) == 7, "Q1 unindexed stores",
          f"got {len(unindexed)}: {[hex(x) for x in unindexed]}")
    indexed_funcs = {idx.by_addr(s)["va"] for s in stores if idx.by_addr(s) is not None}
    # Re-pinned 2026-12-11 (the lead): the old index undercounted (the D1 blind
    # spot); the fixed index restores T-370's original 51 distinct indexed
    # functions (61 indexed stores) + 7 unindexed stores = 68.
    check(len(indexed_funcs) == 51, "Q1 distinct indexed functions",
          f"got {len(indexed_funcs)} (T-370 says 51; see report correction)")
    # CLEAR is unique in the classifier and is in FUN_40469B18.
    clear_pairs = [(ld, st) for (ld, st, vr, insns, j), c in zip(pairs, classes)
                   if c == "CLEAR"]
    clear_ok = (len(clear_pairs) == 1 and clear_pairs[0][1] == 0x40469B70
                and idx.by_addr(0x40469B70)["va"] == 0x40469B18)
    check(clear_ok, "Q1 single classifier CLEAR in FUN_40469B18",
          f"clear_pairs={[(hex(a), hex(b)) for a, b in clear_pairs]}")
    rec_clear = idx.by_addr(0x40469B18)
    check(rec_clear is not None and "PBMainMenuReturnToMain" in (rec_clear.get("strings") or []),
          "Q1 clear function name string", f"strings={rec_clear.get('strings') if rec_clear else None}")
    # Default-node literal provenance (both literal-class sites load 0x413CB274).
    for st in (0x405BCE48, 0x405BD4C4):
        # Find its pair and re-derive the literal pool value backwards.
        pair = next(p for p in pairs if p[1] == st)
        _, _, vr, insns, j = pair
        val = None
        for k in range(j - 1, max(-1, j - 40), -1):
            ins = insns[k]
            if ins.mnemonic == "ldr" and len(ins.operands) == 2 \
                    and ins.operands[0].type == ARM_OP_REG \
                    and ctx.regnum(ins.operands[0].reg) == vr \
                    and ins.operands[1].type == ARM_OP_MEM \
                    and ctx.regnum(ins.operands[1].mem.base) == 15:
                val = ctx.pool(ins.address + 8 + ins.operands[1].mem.disp)
                break
        check(val == DEFAULT_NODE, f"Q1 default-node value @0x{st:08X}",
              f"got {val:#x}" if val is not None else "not found")

    # Correction check (validator-side): the semantic second clear at
    # 0x4020F354 (r5 == 0, set at 0x4020F284 and 0x4020F308, callee-saved
    # across the intervening BLs). Re-derive by widening the window to the
    # function start, which the classifier window (anchored at the load
    # site 0x4020F34C) cannot see.
    wide = ctx.dis_range(0x4020F23C, 0x4020F358)
    mov5 = [i.address for i in wide
            if i.mnemonic == "mov" and len(i.operands) == 2
            and i.operands[0].type == ARM_OP_REG and ctx.regnum(i.operands[0].reg) == 5
            and i.operands[1].type == ARM_OP_IMM and i.operands[1].imm == 0]
    writes5 = [i.address for i in wide
               if any(op.type == ARM_OP_REG and ctx.regnum(op.reg) == 5
                      and (op.access & 2) for op in i.operands)
               and i.address > 0x4020F308 and i.address < 0x4020F354]
    check(sorted(mov5) == [0x4020F284, 0x4020F308] and writes5 == [],
          "Q1 semantic 2nd clear @0x4020F354 (r5=0, callee-saved)",
          f"mov5={[hex(x) for x in mov5]} writes5={[hex(x) for x in writes5]}")
    # Its pool is the slot (wider-window check, not the classifier's).
    check(ctx.pool(0x4020F6A4) == SLOT, "Q1 0x4020F354 base pool is the slot",
          f"got {ctx.pool(0x4020F6A4):#x}")
    # PUSH base check: 0x40451434 == slot-8, store is [base,#8].
    check(ctx.pool(0x40451434) == SLOT - 8, "Q1 PUSH nearby base (slot-8)",
          f"got {ctx.pool(0x40451434):#x}")
    # Advance triple is straight-line (no branch between the three words).
    adv = ctx.dis_range(0x402088D0, 0x402088DC)
    check([i.mnemonic for i in adv] == ["ldr", "ldr", "str"],
          "Q1 advance triple straight-line",
          f"{[(hex(i.address), i.mnemonic, i.op_str) for i in adv]}")

    # ------------------------------------------------------------------
    # 2. Q2 exclusivity + constants
    # ------------------------------------------------------------------
    print("\n== 2. Q2 exclusivity, callers, constant index ==")
    check(len(sl.literal_refs(ELEM4)) == 0, "Q2 elem4 no literal refs",
          f"got {len(sl.literal_refs(ELEM4))}")
    check(len(sl.literal_refs(ELEM25)) == 0, "Q2 elem25 no literal refs",
          f"got {len(sl.literal_refs(ELEM25))}")
    check(len(sl.literal_refs(DESC)) == 37, "Q2 descriptor base refs",
          f"got {len(sl.literal_refs(DESC))}")
    # Range census over the descriptor [DESC, DESC+0xE00): per-slot hits.
    def census_range(lo: int, hi: int) -> list[tuple[int, int, int]]:
        cand: list[tuple[int, int, int]] = []
        for val, sites in lit.items():
            if lo - 0x2000 <= val < hi + 0x2000:
                for site, rt, pool in sites:
                    cand.append((site, rt, val))
        out2: list[tuple[int, int, int]] = []
        seen2: set[tuple[int, int]] = set()
        for site, rt, baseval in cand:
            rec = idx.by_addr(site)
            fw = min(0x1000, max(0x200, rec["end_va"] - site)) if rec else 0x200
            off = sl.va_to_off(site)
            insns = list(md.disasm(sl.read(off, min(fw, sl.size - off)), site))
            if not insns:
                continue
            li = next((k for k, i in enumerate(insns) if i.address == site), 0)
            holders = {rt: baseval}
            for j in range(li + 1, len(insns)):
                ins = insns[j]
                m = ins.mnemonic
                if m in ("b", "bx", "bxj"):
                    break
                if m.startswith("pop") and "pc" in ins.op_str:
                    break
                if m in ("bl", "blx"):
                    for r in (0, 1, 2, 3, 12):
                        holders.pop(r, None)
                    if not holders:
                        break
                    continue
                if m == "mov" and len(ins.operands) == 2 \
                        and ins.operands[0].type == ARM_OP_REG \
                        and ins.operands[1].type == ARM_OP_REG:
                    dst = ctx.regnum(ins.operands[0].reg)
                    src = ctx.regnum(ins.operands[1].reg)
                    if src in holders and dst not in holders:
                        holders[dst] = holders[src]
                        continue
                if m in ("add", "sub", "orr") and len(ins.operands) >= 3 \
                        and ins.operands[0].type == ARM_OP_REG \
                        and ins.operands[1].type == ARM_OP_REG \
                        and ins.operands[2].type == ARM_OP_IMM:
                    dst = ctx.regnum(ins.operands[0].reg)
                    src = ctx.regnum(ins.operands[1].reg)
                    imm = ins.operands[2].imm
                    if src in holders:
                        holders[dst] = (holders[src] + imm if m == "add"
                                        else holders[src] - imm if m == "sub"
                                        else holders[src] | imm)
                        continue
                if m in ("str", "strb", "strh") and ins.operands:
                    mem = next((op.mem for op in ins.operands
                                if op.type == ARM_OP_MEM), None)
                    if mem is not None:
                        base = ctx.regnum(mem.base)
                        if base in holders:
                            ea = holders[base] + (mem.disp or 0)
                            if lo <= ea < hi and (site, ins.address) not in seen2:
                                seen2.add((site, ins.address))
                                out2.append((site, ins.address, ea))
                            continue
                if m not in ("add", "sub", "orr", "mov"):
                    for op in ins.operands:
                        if op.type == ARM_OP_REG and (op.access & 2):
                            r = ctx.regnum(op.reg)
                            if r in holders:
                                del holders[r]
                if not holders:
                    break
        return out2

    rhits = census_range(DESC, DESC + 0xE00)
    for slot, st_exp in [(ELEM4, 0x404E3D84), (ELEM25, 0x404E4060)]:
        hs = sorted(s for _, s, ea in rhits if ea == slot)
        check(hs == [st_exp], f"Q2 slot 0x{slot:08X} exactly one store",
              f"got {[hex(x) for x in hs]}")
        rec = idx.by_addr(st_exp)
        check(rec is not None and rec["va"] == 0x404E3C80,
              f"Q2 slot 0x{slot:08X} in FUN_404E3C80",
              f"func={rec['name'] if rec else None}")
    # Fill base: r4 loaded at 0x404E3C84 from 0x404E409C == DESC.
    check(ctx.pool(0x404E409C) == DESC, "Q2 fill base pool")
    # Fill function + caller names via index strings.
    rec_fill = idx.by_addr(0x404E3C80)
    check(rec_fill is not None and "CommBtPairMenuInit" in (rec_fill.get("strings") or []),
          "Q2 fill name string", f"{rec_fill.get('strings') if rec_fill else None}")
    callers = sorted(set(idx.callers(0x404E3C80)))
    check(callers == [0x404E4114, 0x404E66B4], "Q2 fill direct callers (index)",
          f"got {[hex(x) for x in callers]}")
    # Independent BL scan of the two callers' extents (not the index).
    def bl_hits(func_va: int) -> list[int]:
        rec = idx.by_addr(func_va)
        off = sl.va_to_off(rec["va"])
        out3: list[int] = []
        for ins in md.disasm(sl.read(off, rec["end_va"] - rec["va"]), rec["va"]):
            if ins.mnemonic not in ("bl", "blx"):
                continue
            try:
                out3.append(xhalf.branch_target(ctx.w(ins.address), ins.address))
            except xhalf.DecodeError:
                continue
        return out3
    check(0x404E3C80 in bl_hits(0x404E4114), "Q2 EnterBtPairMenu BLs fill (scan)")
    check(0x404E3C80 in bl_hits(0x404E66B4), "Q2 CommBluetoothMenuInit BLs fill (scan)")
    rec_e = idx.by_addr(0x404E4114)
    rec_b = idx.by_addr(0x404E66B4)
    check(rec_e is not None and "EnterBtPairMenu" in (rec_e.get("strings") or []),
          "Q2 EnterBtPairMenu name string")
    check(rec_b is not None and "CommBluetoothMenuInit" in (rec_b.get("strings") or []),
          "Q2 CommBluetoothMenuInit name string")
    # Second-level callers (context: per-menu-entry, not boot).
    check(sorted(set(idx.callers(0x404E4114))) == [0x4021A8C4, 0x404E41D8],
          "Q2 EnterBtPairMenu callers",
          f"got {[hex(x) for x in sorted(set(idx.callers(0x404E4114)))]}")
    rec_p = idx.by_addr(0x4021A8C4)
    rec_c = idx.by_addr(0x404E41D8)
    check(rec_p is not None and "ViewMenuHandlerPairing" in (rec_p.get("strings") or []),
          "Q2 ViewMenuHandlerPairing name string")
    check(rec_c is not None and "CommBtPairConfirmMenuHandler" in (rec_c.get("strings") or []),
          "Q2 CommBtPairConfirmMenuHandler name string")
    # Elem25 value flows across the intervening store (r3 not clobbered).
    mid = ctx.dis_range(0x404E4058, 0x404E4064)
    check([i.mnemonic for i in mid] == ["ldr", "str", "str"],
          "Q2 elem25 straight-line value flow",
          f"{[(hex(i.address), i.mnemonic, i.op_str) for i in mid]}")

    # Constant index: both callbacks set r1 with MOV-immediate 0, copy to r2,
    # and BL the drawer with no intervening write to r1. The drawer copies
    # r1 -> r4 (0x402294EC) and dispatches on r4.
    for cb, mov_va, bl_va in [(0x404E05DC, 0x404E05F4, 0x404E0600),
                               (0x404E014C, 0x404E0178, 0x404E0184)]:
        d = decode_mov_imm(ctx.w(mov_va))
        straight = ctx.dis_range(mov_va, bl_va + 4)
        # Every instruction strictly between mov and bl must not write r1,
        # must not be a call/branch, and r1 must still be 0 at the bl.
        between = [i for i in straight if mov_va < i.address < bl_va]
        writes_r1 = [i.address for i in between
                     if any(op.type == ARM_OP_REG and ctx.regnum(op.reg) == 1
                            and (op.access & 2) for op in i.operands)]
        calls = [i.address for i in between if i.mnemonic in ("bl", "blx", "b", "bx")]
        check(d["rd"] == 1 and d["val"] == 0 and writes_r1 == [] and calls == [],
              f"Q2 constant index 0 @cb 0x{cb:08X}",
              f"mov val={d['val']} writes_r1={[hex(x) for x in writes_r1]} calls={[hex(x) for x in calls]}")
        # The copy mov r2,r1 must occur between mov and bl.
        copy_ok = any(i.mnemonic == "mov" and len(i.operands) == 2
                      and i.operands[0].type == ARM_OP_REG
                      and ctx.regnum(i.operands[0].reg) == 2
                      and i.operands[1].type == ARM_OP_REG
                      and ctx.regnum(i.operands[1].reg) == 1 for i in between)
        check(copy_ok, f"Q2 r2<-r1 copy @cb 0x{cb:08X}")
    # Drawer: r1->r4 copy + index-0 branch to 0x402295CC pool 0x402296B0.
    check(ctx.w(0x402294EC) == 0xE1A04001, "Q2 drawer r4<-r1 copy word",
          f"got {ctx.w(0x402294EC):08X}")
    b0 = ctx.dis1(0x40229560)
    check(b0.mnemonic == "beq" and "0x402295cc" in b0.op_str.lower(),
          "Q2 drawer index-0 branch", f"{b0.mnemonic} {b0.op_str}")
    check(ctx.pool(0x402296B0) == 0x40B2354A, "Q2 drawer index-0 pool")
    off_pro = 0x40B2354A - VA_BASE
    raw = sl.read(off_pro, 32)
    check(raw.startswith(b"A:\\RO_RES\\PNG\\FIC\\FSIM\\PRO.PNG"),
          "Q2 index-0 string is PRO.PNG", f"{raw[:28]!r}")

    # ------------------------------------------------------------------
    # 3. Q3 literal pool + anchors
    # ------------------------------------------------------------------
    print("\n== 3. Q3 literal pool + anchors ==")
    import re as _re
    base = 0x404E40A8
    tbl = [ctx.w(base + 4 * i) for i in range(27)]
    data = sl.read(sl.va_to_off(0x404E3C80), 0x41C)
    got_pools: list[int] = []
    for ins in md.disasm(data, 0x404E3C80):
        if ins.mnemonic != "ldr" or "pc" not in ins.op_str:
            continue
        mm2 = _re.search(r"#(-?0x[0-9a-fA-F]+|-?\d+)", ins.op_str)
        if not mm2:
            continue
        imm = int(mm2.group(1), 0)
        w = ctx.w(ins.address)
        pv = ins.address + 8 + (imm if (w >> 23) & 1 else -imm)
        if base <= pv < base + 27 * 4:
            got_pools.append(pv)
    check(len(got_pools) == 27, "Q3 27 literal loads", f"got {len(got_pools)}")
    check(len(set(got_pools)) == 27
          and sorted(got_pools) == [base + 4 * i for i in range(27)],
          "Q3 27 distinct pools covering the block",
          f"distinct={len(set(got_pools))}")
    check(got_pools[0] == base and ctx.pool(base) == 0x404E3BAC,
          "Q3 pool[0] example", f"load? pool0={tbl[0]:#x}")
    check(ctx.pool(0x404E40B8) == 0x404E05DC and ctx.pool(0x404E410C) == 0x404E014C,
          "Q3 pool[4]/pool[25] are the callback values")
    # Every load independently: decode_ldr_lit recomputes the same pool VA.
    load_vas = [0x404E3CC8, 0x404E3CD4, 0x404E3CE0, 0x404E3D70, 0x404E3D7C,
                0x404E3D88, 0x404E3DE0, 0x404E3DEC, 0x404E3DF8, 0x404E3E50,
                0x404E3E5C, 0x404E3E68, 0x404E3EB8, 0x404E3EC4, 0x404E3ED0,
                0x404E3F1C, 0x404E3F28, 0x404E3F34, 0x404E3F88, 0x404E3F94,
                0x404E3FA0, 0x404E3FEC, 0x404E3FF8, 0x404E4004, 0x404E404C,
                0x404E4058, 0x404E4064]
    ld_ok = True
    for lv in load_vas:
        _, pv = decode_ldr_lit(ctx.w(lv), lv)
        if not (base <= pv < base + 27 * 4):
            ld_ok = False
    check(ld_ok and len(load_vas) == 27, "Q3 all 27 loads decode into the block")
    # Anchors: pointer slots are in-image initialised data; targets are BSS.
    check(ctx.w(0x40D65418) == 0x40E65930, "Q3 anchor psViewEffect pointer",
          f"got {ctx.w(0x40D65418):#x}")
    check(ctx.w(0x40E0F51C) == 0x413DA2D4, "Q3 anchor PB-info pointer",
          f"got {ctx.w(0x40E0F51C):#x}")
    for tgt, name in [(0x40E65930, "psViewEffect target"), (0x413DA2D4, "PB-info target")]:
        outside = not (VA_BASE <= tgt < VA_BASE + sl.size)
        check(outside, f"Q3 {name} is outside the slice (BSS)",
              f"{tgt:#x} vs slice [0x{VA_BASE:08X},0x{VA_BASE + sl.size:08X})")

    print(f"\n# T-373 verify: {_checks - len(_failures)}/{_checks} checks passed")
    if _failures:
        print(f"# FAILURES: {_failures}")
        return 1
    print("# ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
