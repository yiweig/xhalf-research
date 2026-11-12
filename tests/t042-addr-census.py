#!/usr/bin/env python3
"""T-042 independent address-access census (read-only, deterministic).

Purpose: independently test T-041's "0x10001300 is read twice and never written
in either supplied image" and related strap read-only claims, without reusing
t041_state.py / t041_negatives.py.

Method (independent of the investigator scripts):
  1. Fast 4-aligned mask scan for `LDR Rd,[pc,#imm]` words and for MOVW/MOVT.
     Record every site whose resolved constant lies in a chosen window.
  2. From each constant-producing site, decode forward up to N instructions
     inside the basic block and constant-propagate register values
     (literal load, mov/arithmetic immediates, register copies).  Kill a value
     on ANY redefinition of the register, including add/sub/mov/pop/ldm -- the
     defect in t041_state.py is that it only kills on `ldr` into the base and
     therefore keeps a stale base across `add r3,r2,r4`.
  3. Report effective addresses equal to the watched words, marking load vs
     store, and stop at the first control-flow instruction.

Limits: linear basic-block scan; does not follow joins, register copies across
branches, computed tables, or values loaded from memory other than LDR-literal.
It is a stronger locator than the investigator's, not a formal absence proof.

Usage: python3 tests/t042-addr-census.py [--window BASE] [--len BYTES]
Default: report accesses to 0x10001300 (base window 0x10000000..0x10002300).
Exit 0 always (analysis, not a pass/fail assertion harness).
"""
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import (
    ARM_OP_MEM, ARM_OP_REG, ARM_OP_IMM, ARM_REG_PC, ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[1]
UPD = ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_ORIG = 0x200
APP_ORIG = 0x8FE3D20
BASE = 0x40000000

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True
md.skipdata = False

CONTROL = {"b", "bl", "bx", "blx", "cbz", "cbnz"}
WRITE_MN = {"str", "strb", "strh", "strd", "stm", "stmia", "stmib", "stmda",
            "stmdb", "push", "strt", "strex"}


def decode(buf, off):
    ins = list(md.disasm(buf[off:off + 4], BASE + off))
    return ins[0] if ins else None


def const_sites(buf):
    """Yield (off, value, kind) for literals and movw/movt/mov-immediate."""
    n = len(buf)
    out = []
    for off in range(0, n - 3, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if (w & 0x0F7F0000) == 0x051F0000:
            tgt = (BASE + off + 8 + (w & 0xFFF)) & 0xFFFFFFFF
            lf = tgt - BASE
            if 0 <= lf <= n - 4:
                out.append((off, struct.unpack_from("<I", buf, lf)[0], "ldrlit"))
    # movw/movt pairs, per register, in address order; plus MOV/MVN immediate
    pend = {}
    mv = {}
    for off in range(0, n - 3, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if (w & 0x0FE00000) == 0x03A00000:      # MOV immediate (any cond)
            rd = (w >> 12) & 0xF
            rot = ((w >> 8) & 0xF) * 2
            imm = w & 0xFF
            v = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
            out.append((off, v, "mov-imm"))
        elif (w & 0x0FE00000) == 0x03E00000:    # MVN immediate
            rd = (w >> 12) & 0xF
            rot = ((w >> 8) & 0xF) * 2
            imm = w & 0xFF
            v = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
            out.append((off, (~v) & 0xFFFFFFFF, "mvn-imm"))
        if (w & 0x0FF00000) == 0x03000000:      # movw
            rd = (w >> 12) & 0xF
            imm = ((w >> 16) & 0xF) << 12 | (w & 0xFFF)
            pend[rd] = (off, imm)
            mv[rd] = imm                     # movw alone (low 16 bits)
            out.append((off, imm, "movw"))
        elif (w & 0x0FF00000) == 0x03400000:    # movt
            rd = (w >> 12) & 0xF
            imm = ((w >> 16) & 0xF) << 12 | (w & 0xFFF)
            if rd in pend:
                out.append((off, (imm << 16) | pend[rd][1], "movt-pair"))
                mv.pop(rd, None)
                pend.pop(rd, None)
    # mov immediate (modified immediate), only decode where first word hints AL mov/mvn
    return out


def eval_ea(i, regs):
    """Return list of (ea, kind) for memory operands with resolvable address."""
    res = []
    for op in i.operands:
        if op.type != ARM_OP_MEM:
            continue
        b = op.mem.base
        idx = op.mem.index
        if b == ARM_REG_PC:
            continue
        if b not in regs:
            continue
        ea = regs[b][1] + op.mem.disp
        if idx != 0 and idx is not None:
            if idx not in regs:
                continue
            ea += regs[idx][1] * (op.mem.scale or 1)
        res.append(ea & 0xFFFFFFFF)
    return res


def written_regs(i):
    """Registers definitely/clobbered-written by instruction i."""
    mn = i.mnemonic
    if mn in ("cmp", "cmn", "tst", "teq", "b", "bl", "nop", "dmb", "dsb", "isb",
              "mcr", "mrc", "cdp", "svc", "cps", "cpsid", "cpsie", "pld", "pli",
              "clrex", "wfi", "wfe", "sev", "yield"):
        return set()
    if mn in ("push",):
        return {ARM_REG_SP}
    if mn in ("pop", "ldm", "ldmia", "ldmib", "ldmda", "ldmdb"):
        s = set()
        if mn in ("pop",) or (i.operands and i.operands[0].type == ARM_OP_REG):
            for op in i.operands:
                if op.type == ARM_OP_REG:
                    s.add(op.reg)
        if i.writeback:
            s.add(i.operands[0].reg)
        return s
    s = set()
    if mn.startswith("str"):
        if i.writeback and i.operands and i.operands[0].type == ARM_OP_MEM:
            s.add(i.operands[0].mem.base)
    else:
        # any data-processing / load / mul / mov / mrs / ldr
        if i.operands and i.operands[0].type == ARM_OP_REG:
            s.add(i.operands[0].reg)
        if i.writeback and len(i.operands) > 1 and i.operands[1].type == ARM_OP_MEM:
            s.add(i.operands[1].mem.base)
    return s


def step_regs(i, regs):
    """Update constant map for a decoded instruction (conservative)."""
    mn = i.mnemonic
    wr = written_regs(i)
    new = {}
    if mn == "mov" and len(i.operands) == 2:
        d, s = i.operands
        if d.type == ARM_OP_REG and s.type == ARM_OP_REG and s.reg in regs:
            new[d.reg] = regs[s.reg]
        elif d.type == ARM_OP_REG and s.type == ARM_OP_IMM:
            new[d.reg] = ("c", s.imm & 0xFFFFFFFF)
    elif mn in ("add", "sub") and len(i.operands) == 3:
        d, a, b = i.operands
        if d.type == ARM_OP_REG and a.type == ARM_OP_REG and b.type == ARM_OP_IMM and a.reg in regs:
            v = regs[a.reg][1] + (b.imm if mn == "add" else -b.imm)
            new[d.reg] = ("c", v & 0xFFFFFFFF)
        elif d.type == ARM_OP_REG and a.type == ARM_OP_REG and b.type == ARM_OP_REG \
                and a.reg == ARM_REG_SP:
            new[d.reg] = ("stack", 0)
    elif mn in ("add", "sub") and len(i.operands) == 2:
        d, b = i.operands
        if d.type == ARM_OP_REG and b.type == ARM_OP_IMM and d.reg in regs:
            v = regs[d.reg][1] + (b.imm if mn == "add" else -b.imm)
            new[d.reg] = ("c", v & 0xFFFFFFFF)
    elif mn == "ldr" and len(i.operands) == 2:
        d, src = i.operands
        if d.type == ARM_OP_REG and src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC:
            ea = (i.address + 8 + src.mem.disp) & 0xFFFFFFFF
            lf = ea - BASE
            if 0 <= lf <= len(REG_BUF) - 4:
                new[d.reg] = ("c", struct.unpack_from("<I", REG_BUF, lf)[0])
    for r in wr:
        regs.pop(r, None)
    regs.update(new)


def analyse(name, buf, watch, window_lo, window_hi, orig_base, max_insn=80):
    """Report accesses to `watch` (dict ea->label) from constant base sites."""
    hits = []
    sites = const_sites(buf)
    cand = [s for s in sites if window_lo <= s[1] < window_hi]
    print(f"\n== {name}: constant-base sites in [0x{window_lo:08X},0x{window_hi:08X}) : {len(cand)}")
    for off, val, kind in cand:
        regs = {}
        # seed: decode the producing instruction and its destination register
        i0 = decode(buf, off)
        if i0 is None:
            continue
        if kind == "ldrlit" and len(i0.operands) == 2 and i0.operands[0].type == ARM_OP_REG:
            regs[i0.operands[0].reg] = ("c", val)
        elif kind in ("movw", "movt-pair", "mov-imm", "mvn-imm"):
            # use the capstone register id, not the raw 0-15 field
            if i0.operands and i0.operands[0].type == ARM_OP_REG:
                regs[i0.operands[0].reg] = ("c", val)
        # for movw alone the high half is unknown; only keep if val >= window_lo
        for k in range(1, max_insn + 1):
            o2 = off + 4 * k
            if o2 + 4 > len(buf):
                break
            j = decode(buf, o2)
            if j is None:
                break
            for ea in eval_ea(j, regs):
                if ea in watch:
                    kindw = "WRITE" if j.mnemonic in WRITE_MN else "read"
                    hits.append((watch[ea], ea, off, val, o2, j.mnemonic, j.op_str, kindw))
            if j.mnemonic in CONTROL or (j.mnemonic == "mov" and j.op_str.startswith("pc")) \
                    or (j.mnemonic == "ldr" and j.op_str.startswith("pc")) \
                    or (j.mnemonic in ("pop", "ldm", "ldmia") and "pc" in j.op_str):
                break
            step_regs(j, regs)
    seen = set()
    for h in hits:
        key = (h[2], h[4], h[5], h[6])
        if key in seen:
            continue
        seen.add(key)
        label, ea, src, val, use, mn, ops, kindw = h
        print(f"  {label}: 0x{ea:08X} {kindw:5s} {mn} {ops}  "
              f"[base-load f=0x{src:X} orig=0x{orig_base+src:X} val=0x{val:08X} use f=0x{use:X} orig=0x{orig_base+use:X}]")
    if not hits:
        print("  (no accesses found by this method)")
    return hits


REG_BUF = b""


def main(argv):
    global REG_BUF
    watch_ea = 0x10001300
    window_lo, window_hi = 0x10000000, 0x10002300
    if len(argv) >= 2:
        watch_ea = int(argv[1], 0)
    if len(argv) >= 4:
        window_lo, window_hi = int(argv[2], 0), int(argv[3], 0)
    watch = {watch_ea: f"EA_0x{watch_ea:08X}"}
    for name, path, ob in (("UPD", UPD, UPD_ORIG), ("APP", APP, APP_ORIG)):
        buf = path.read_bytes()
        REG_BUF = buf
        analyse(name, buf, watch, window_lo, window_hi, ob)
    print("\nNote: watch covers exact EA only. For 0x10001300 the relevant bases are")
    print("0x10001000 (+0x300) and 0x10000000 (+0x1300); both are inside the window.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
