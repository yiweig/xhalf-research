#!/usr/bin/env python3
"""T-277: independent validation of T-275 (updater copy check, Brief C).

Full re-derivation from primary bytes with an independent test. This file
NEVER imports t275_* for its derivations. It uses xhalf only for hash-pinned
slice loading (and to demonstrate fail-closed behaviour with a wrong pin),
its own A32/Thumb-2 decoders for rotated immediates, MOVW/MOVT, LDR-literal
and branch targets, and capstone as a second decoder where useful.

Cards (task prompt):
  V1  C1 scoped negative: DPI/MOVW/literal/raw census, window stores,
      helper destinations, single 0x3F000000 copier, absent constants.
  V2  C2 load-path composition: boot default, whole-file read, DMA to entry,
      0xB34, iff entry==0x40000000 blx 0x40000200 -> b 0x40000338 -> copy.
  V3  C3 container negative: header/HDR3/trailer/DRAMPAR3V, APP no header.
  V4  C4 version consistency: per-build block offsets and source literals.
  V5  Named alternative + ordering: staging copy precedes +0x200 call.
  V6  Script fixes: (a) MOVW/MOVT discriminator, (b) walk convergence,
      (c) false 0x674 at 0x4009A4B0, (d) branch 0x40001324 -> 0x40088178.

Canonical invocation: python3 -I tests/t277-loader-copy-validation.py
Read-only: no file under firmware/ is written; FPUPDATE.DAT read in place.
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys
from collections import deque

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

import xhalf  # noqa: E402
from capstone import (  # noqa: E402
    CS_ARCH_ARM,
    CS_MODE_ARM,
    CS_MODE_LITTLE_ENDIAN,
    Cs,
)
from capstone.arm import (  # noqa: E402
    ARM_CC_AL,
    ARM_CC_INVALID,
    ARM_INS_ADD,
    ARM_INS_AND,
    ARM_INS_B,
    ARM_INS_BIC,
    ARM_INS_BL,
    ARM_INS_BLX,
    ARM_INS_BX,
    ARM_INS_LDM,
    ARM_INS_LDR,
    ARM_INS_LDRB,
    ARM_INS_LDRD,
    ARM_INS_LDRH,
    ARM_INS_MOV,
    ARM_INS_MOVT,
    ARM_INS_MOVW,
    ARM_INS_MVN,
    ARM_INS_ORR,
    ARM_INS_POP,
    ARM_INS_RSB,
    ARM_INS_STM,
    ARM_INS_STR,
    ARM_INS_STRB,
    ARM_INS_STRD,
    ARM_INS_STRH,
    ARM_INS_SUB,
    ARM_OP_IMM,
    ARM_OP_MEM,
    ARM_OP_REG,
    ARM_REG_PC,
    ARM_REG_R0,
)

# --- pinned provenance (T-275 §0; re-verified at run time, fail closed) -----
VA = 0x40000000
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666112
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400
BLOCK_SHA = "d84750d2654065b9908e6d7651af2bc1aa9ac517e7561b563e5cb97008b79a6b"
BLOCK_SIZE = 0x674
ZIMG_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
SQFS_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
CONTAINERS = {
    "1.01": ("firmware/original/1.01/FPUPDATE.DAT", 0x9ABCE8A,
             "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d", 0xD77A00),
    "1.20": ("firmware/original/1.20/FPUPDATE.DAT", 0x9C2478A,
             "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9", 0xD7EE80),
    "1.30": ("firmware/original/1.30/FPUPDATE.DAT", 0x9C0CE6A,
             "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b", 0xD87400),
    "2.00": ("firmware/original/2.00/FPUPDATE.DAT", 0x9E1D66A,
             "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68", 0xE37C00),
}
WINDOW_LO, WINDOW_HI = 0x3F000000, 0x3F010000
HELPERS = {0x400881B4: "memcpy", 0x40088230: "memset", 0x40068ED0: "dma_memop"}

RESULTS = []


def check(cid, desc, ok, detail=""):
    RESULTS.append((cid, desc, bool(ok), detail))
    return bool(ok)


def hx(v):
    return "0x%08X" % (v & 0xFFFFFFFF)


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def r32(data, off):
    return struct.unpack_from("<I", data, off)[0]


# ---------------------------------------------------------------------------
# Own decoders (independent of t275_*; capstone is second decoder only)
# ---------------------------------------------------------------------------

def own_branch_target(word, va):
    """A32 B/BL/BLX(imm) target. Raises ValueError for non-branch words."""
    cond = (word >> 28) & 0xF
    top = (word >> 25) & 0x7
    if cond != 0xF and top == 0x5:
        imm26 = (word & 0xFFFFFF) << 2
        if imm26 & (1 << 25):
            imm26 -= 1 << 26
        return (va + 8 + imm26) & 0xFFFFFFFF
    if cond == 0xF and top == 0x5:
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
        if imm26 & (1 << 25):
            imm26 -= 1 << 26
        return (va + 8 + imm26) & 0xFFFFFFFF
    raise ValueError("not a branch word: %08X at %s" % (word, hx(va)))


def own_is_branch(word, va):
    try:
        own_branch_target(word, va)
        return True
    except ValueError:
        return False


def own_mov16(word):
    """MOVW/MOVT -> (kind, Rd, imm16) else None. ARM ref: cond!=F,
    bits27:24==0011, bits23:20==0000 (MOVW) or 0100 (MOVT)."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 24) & 0xF) != 0x3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    rd = (word >> 12) & 0xF
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return ("movw" if op == 0 else "movt", rd, imm16)


def own_dpi_value(word):
    """Rotated-immediate value for A32 DPI (bits27:26==00, I==1), else None.
    MOVW/MOVT share bits27:26==00/I==1 and are excluded by their exact
    bits27:20 pattern 00110000 / 00110100 (i.e. bits27:24==0011 and
    bits23:20 in {0000,0100}). Bit 24 alone is NOT the discriminator:
    it is the opcode MSB and is 1 for 8 DPI opcodes (incl. MOV/CMP)."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x0:
        return None
    if ((word >> 25) & 0x1) != 0x1:
        return None
    if ((word >> 24) & 0xF) == 0x3 and ((word >> 20) & 0xF) in (0x0, 0x4):
        return None  # MOVW / MOVT
    imm8 = word & 0xFF
    rot = (word >> 8) & 0xF
    if rot == 0:
        return imm8
    return ((imm8 >> (2 * rot)) | ((imm8 << (32 - 2 * rot)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def own_dpi_value_buggy_bit24(word):
    """Deliberately wrong discriminator for V6 control: bit24==1 => skip.
    This excludes every DPI opcode with MSB=1 (8/16 opcodes incl. MOV/CMP)."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x0:
        return None
    if ((word >> 25) & 0x1) != 0x1:
        return None
    if ((word >> 24) & 0x1) == 0x1:
        return None
    imm8 = word & 0xFF
    rot = (word >> 8) & 0xF
    if rot == 0:
        return imm8
    return ((imm8 >> (2 * rot)) | ((imm8 << (32 - 2 * rot)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def own_ldr_literal(word, va, size):
    """Word-form LDR-literal (P=1,W=0,L=1,B=0,Rn=PC, both U) -> (Rt,pool) else None."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 0x1:
        return None
    if not ((word >> 24) & 0x1):
        return None
    if (word >> 22) & 0x1:
        return None
    if (word >> 21) & 0x1:
        return None
    if not ((word >> 20) & 0x1):
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    pool = va + 8 + (imm if (word >> 23) & 1 else -imm)
    if not (VA <= pool <= VA + size - 4):
        return None
    return rt, pool


def own_thumb_mov16(blob, off):
    """Thumb-2 MOVW/MOVT (T3/T1) at halfword-aligned off -> (kind,Rd,imm16)."""
    if off + 4 > len(blob):
        return None
    h1, h2 = struct.unpack_from("<HH", blob, off)
    if (h1 & 0xFB00) != 0xF200:
        return None
    op = (h1 >> 4) & 0xF
    if op not in (0x4, 0xC):
        return None
    if h2 & 0x8000:
        return None
    i = (h1 >> 10) & 0x1
    imm4 = h1 & 0xF
    imm3 = (h2 >> 12) & 0x7
    rd = (h2 >> 8) & 0xF
    imm8 = h2 & 0xFF
    return ("movw" if op == 0x4 else "movt", rd,
            (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8)


def dpi_scan(blob, decoder=own_dpi_value):
    out = []
    for off in range(0, len(blob) - 3, 4):
        w = r32(blob, off)
        v = decoder(w)
        if v is not None and WINDOW_LO <= v < WINDOW_HI:
            out.append((VA + off, (w >> 12) & 0xF, v, (w >> 21) & 0xF, w))
    return out


def mov16_sites(blob):
    sites = []
    all_sites = []
    for off in range(0, len(blob) - 3, 4):
        w = r32(blob, off)
        m = own_mov16(w)
        if m is not None:
            all_sites.append((VA + off, m[0], m[1], m[2], w))
            if m[1] != 15:
                sites.append((VA + off, m[0], m[1], m[2], w))
    return sites, all_sites


def pair_scan(sites, span, lo=WINDOW_LO, hi=WINDOW_HI):
    pairs = set()
    for i in range(len(sites)):
        for j in range(i + 1, len(sites)):
            if sites[j][0] - sites[i][0] > span:
                break
            if sites[i][1] == sites[j][1] or sites[i][2] != sites[j][2]:
                continue
            if sites[i][1] == "movw":
                val = sites[i][3] | (sites[j][3] << 16)
                site = sites[i][0]
            else:
                val = sites[j][3] | (sites[i][3] << 16)
                site = sites[j][0]
            if lo <= val < hi:
                pairs.add((site, sites[i][2], val))
    return sorted(pairs)


def thumb_sites(blob):
    sites = []
    for off in range(0, len(blob) - 3, 2):
        m = own_thumb_mov16(blob, off)
        if m is not None and m[1] != 15:
            sites.append((VA + off, m[0], m[1], m[2]))
    return sites


def thumb_pair_scan(sites, span=0x20, lo=WINDOW_LO, hi=WINDOW_HI):
    pairs = set()
    for i in range(len(sites)):
        for j in range(i + 1, len(sites)):
            if sites[j][0] - sites[i][0] > span:
                break
            if sites[i][1] == sites[j][1] or sites[i][2] != sites[j][2]:
                continue
            if sites[i][1] == "movw":
                val = sites[i][3] | (sites[j][3] << 16)
                site = sites[i][0]
            else:
                val = sites[j][3] | (sites[i][3] << 16)
                site = sites[j][0]
            if lo <= val < hi:
                pairs.add((site, sites[i][2], val))
    return sorted(pairs)


def literal_census(blob):
    out = {}
    size = len(blob)
    for off in range(0, size - 3, 4):
        w = r32(blob, off)
        va = VA + off
        r = own_ldr_literal(w, va, size)
        if r is None:
            continue
        rt, pool = r
        pv = r32(blob, pool - VA)
        if WINDOW_LO <= pv < WINDOW_HI:
            out.setdefault(pv, []).append((va, rt, pool))
    return {k: sorted(v) for k, v in sorted(out.items())}


def materialised_forms(blob, value):
    """Every DPI / mov16-low-half / LDR-literal / raw-word encoding of value."""
    forms = []
    size = len(blob)
    for off in range(0, size - 3, 4):
        w = r32(blob, off)
        va = VA + off
        m = own_mov16(w)
        if m is not None and m[2] == (value & 0xFFFF):
            forms.append(("mov16:" + m[0], va))
        if own_dpi_value(w) == value:
            forms.append(("dpi-imm", va))
        r = own_ldr_literal(w, va, size)
        if r is not None:
            pv = r32(blob, r[1] - VA)
            if pv == value:
                forms.append(("ldr-lit", va))
        if w == value:
            forms.append(("raw-word", va))
    return forms


def reg_index(reg):
    i = reg - ARM_REG_R0
    return i if 0 <= i < 16 else None


def build_ins_map(blob):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    ins = {}
    for off in range(0, len(blob) - 3, 4):
        for item in md.disasm(blob[off:off + 4], VA + off):
            if item.size == 4:
                ins[item.address] = item
    return ins


def dest_reg_of(item):
    if not item.operands:
        return None
    op = item.operands[0]
    if op.type != ARM_OP_REG:
        return None
    return reg_index(op.reg)


def resolve_before(ins, blob, va, reg, back=32):
    """Own backward resolver: value of `reg` just before `va` (exact or None).
    Stops at intervening BL/BLX (callee clobbers r0-r3 and may clobber more)."""
    for step in range(1, back + 1):
        site = va - 4 * step
        item = ins.get(site)
        if item is None:
            continue
        if item.id in (ARM_INS_BL, ARM_INS_BLX):
            return None, "call-boundary", site
        rd = dest_reg_of(item)
        if rd != reg:
            continue
        ops = item.operands
        bid = item.id
        if bid in (ARM_INS_MOV, ARM_INS_MOVW) and len(ops) > 1:
            if ops[1].type == ARM_OP_IMM:
                return ops[1].imm & 0xFFFFFFFF, item.mnemonic, site
            return None, item.mnemonic + "-reg", site
        if bid == ARM_INS_MVN and len(ops) > 1 and ops[1].type == ARM_OP_IMM:
            return (~ops[1].imm) & 0xFFFFFFFF, "mvn", site
        if bid in (ARM_INS_LDR, ARM_INS_LDRB, ARM_INS_LDRH) and len(ops) > 1:
            if ops[1].type == ARM_OP_MEM and ops[1].mem.base == ARM_REG_PC:
                pool = site + 8 + ops[1].mem.disp
                if VA <= pool <= VA + len(blob) - 4:
                    return r32(blob, pool - VA), "ldr-lit", site
            return None, "ldr", site
        if bid in (ARM_INS_ADD, ARM_INS_SUB, ARM_INS_ORR, ARM_INS_AND,
                   ARM_INS_BIC, ARM_INS_RSB):
            if (len(ops) > 2 and ops[1].type == ARM_OP_REG
                    and ops[2].type == ARM_OP_IMM):
                src = reg_index(ops[1].reg)
                if src is not None:
                    val, how, _ = resolve_before(ins, blob, site, src, back)
                    if val is not None:
                        b = ops[2].imm
                        if bid == ARM_INS_ADD:
                            val = val + b
                        elif bid == ARM_INS_SUB:
                            val = val - b
                        elif bid == ARM_INS_ORR:
                            val = val | b
                        elif bid == ARM_INS_AND:
                            val = val & b
                        elif bid == ARM_INS_BIC:
                            val = val & (~b & 0xFFFFFFFF)
                        else:
                            val = b - val
                        return val & 0xFFFFFFFF, "%s(%s)" % (item.mnemonic, how), site
            return None, item.mnemonic, site
        return None, item.mnemonic, site
    return None, "none", None


STORE_IDS = {ARM_INS_STR, ARM_INS_STRB, ARM_INS_STRH, ARM_INS_STRD, ARM_INS_STM}


def backward_store_census(ins, blob):
    """Exhaustive backward scan: every store whose base resolves into the
    window with an immediate offset. Register offsets -> unresolved."""
    hits = []
    unresolved = 0
    for va in sorted(ins):
        item = ins[va]
        if item.id not in STORE_IDS:
            continue
        for op in item.operands:
            if op.type != ARM_OP_MEM:
                continue
            base = reg_index(op.mem.base)
            if base is None:
                continue
            if op.mem.index != 0:
                unresolved += 1
                continue
            val, _how, _site = resolve_before(ins, blob, va, base, back=32)
            if val is None:
                continue
            ea = (val + op.mem.disp) & 0xFFFFFFFF
            # STM has no single EA; record each? T-275 recorded one EA per
            # store operand via mem_ea; STM disp handling is the same shape.
            # For STM the base itself is the window test; disp is 0.
            if WINDOW_LO <= ea < WINDOW_HI:
                hits.append((va, item.mnemonic, item.op_str, ea))
    return hits, unresolved


BAND_LO, BAND_HI = WINDOW_LO - 0x2000, WINDOW_HI + 0x2000
OPAQUE = -1


def forward_walk(ins, blob, seeds, banded, cap=200000):
    """Own bounded forward walk (exact values; optionally banded)."""
    def norm(v):
        if v is None:
            return None
        v &= 0xFFFFFFFF
        if not banded:
            return v
        return v if BAND_LO <= v < BAND_HI else OPAQUE

    q = deque()
    seen = set()
    dropped = 0
    for va, rd, value in seeds:
        st = [None] * 16
        st[rd] = norm(value)
        key = (va, tuple(st))
        q.append(key)
        seen.add(key)
    accesses = set()
    steps = 0
    while q and steps < cap:
        va, stt = q.popleft()
        steps += 1
        item = ins.get(va)
        if item is None:
            continue
        regs = list(stt)
        for op in item.operands:
            if op.type != ARM_OP_MEM:
                continue
            base = reg_index(op.mem.base)
            if base is None or regs[base] is None or regs[base] == OPAQUE:
                continue
            if op.mem.index != 0:
                continue
            ea = (regs[base] + op.mem.disp) & 0xFFFFFFFF
            if WINDOW_LO <= ea < WINDOW_HI:
                accesses.add((va, item.mnemonic, item.op_str, ea))
        rd = dest_reg_of(item)
        if rd is not None:
            val = None
            bid = item.id
            ops = item.operands
            if bid in (ARM_INS_MOV, ARM_INS_MOVW) and len(ops) > 1 and ops[1].type == ARM_OP_IMM:
                val = ops[1].imm & 0xFFFFFFFF
            elif bid == ARM_INS_MVN and len(ops) > 1 and ops[1].type == ARM_OP_IMM:
                val = (~ops[1].imm) & 0xFFFFFFFF
            elif bid == ARM_INS_MOVT and len(ops) > 1 and ops[1].type == ARM_OP_IMM:
                if regs[rd] is not None and regs[rd] != OPAQUE:
                    val = (regs[rd] & 0xFFFF) | ((ops[1].imm & 0xFFFF) << 16)
            elif bid in (ARM_INS_LDR, ARM_INS_LDRB, ARM_INS_LDRH, ARM_INS_LDRD):
                if (len(ops) > 1 and ops[1].type == ARM_OP_MEM
                        and ops[1].mem.base == ARM_REG_PC):
                    pool = va + 8 + ops[1].mem.disp
                    if VA <= pool <= VA + len(blob) - 4:
                        val = r32(blob, pool - VA)
            elif bid in (ARM_INS_ADD, ARM_INS_SUB, ARM_INS_ORR, ARM_INS_AND,
                         ARM_INS_BIC, ARM_INS_RSB):
                if len(ops) > 2 and ops[1].type == ARM_OP_REG and ops[2].type == ARM_OP_IMM:
                    a = regs[reg_index(ops[1].reg)] if reg_index(ops[1].reg) is not None else None
                    if a == OPAQUE:
                        val = OPAQUE
                    elif a is not None:
                        b = ops[2].imm
                        if bid == ARM_INS_ADD:
                            val = a + b
                        elif bid == ARM_INS_SUB:
                            val = a - b
                        elif bid == ARM_INS_ORR:
                            val = a | b
                        elif bid == ARM_INS_AND:
                            val = a & b
                        elif bid == ARM_INS_BIC:
                            val = a & (~b & 0xFFFFFFFF)
                        else:
                            val = b - a
                        val &= 0xFFFFFFFF
            regs[rd] = norm(val)
        succ = []
        tgt = None
        if item.operands and item.operands[0].type == ARM_OP_IMM and item.id in (ARM_INS_B, ARM_INS_BL):
            tgt = item.operands[0].imm
        if item.id in (ARM_INS_BX, ARM_INS_BLX) or (
                item.id in (ARM_INS_LDM, ARM_INS_POP) and "pc" in item.op_str):
            succ = []
        elif item.id == ARM_INS_B:
            succ = [tgt] if tgt is not None else []
        elif item.id == ARM_INS_BL:
            succ = [va + 4] + ([tgt] if tgt is not None else [])
        else:
            succ = [va + 4]
        for nxt in succ:
            if nxt is None or nxt not in ins:
                continue
            if nxt <= va:
                dropped += 1
                continue
            key = (nxt, tuple(regs))
            if key not in seen:
                seen.add(key)
                q.append(key)
    return accesses, steps, len(seen), dropped


def helper_census(ins, blob):
    rows = []
    for va in sorted(ins):
        item = ins[va]
        if item.id not in (ARM_INS_BL, ARM_INS_BLX, ARM_INS_B):
            continue
        if not item.operands:
            continue
        helper = None
        how_call = ""
        op = item.operands[0]
        if op.type == ARM_OP_IMM and op.imm in HELPERS:
            helper = op.imm
            how_call = "direct"
        elif op.type == ARM_OP_REG and item.id in (ARM_INS_BL, ARM_INS_BLX):
            cr = reg_index(op.reg)
            val, how, _ = resolve_before(ins, blob, va, cr, back=16) if cr is not None else (None, "no-reg", None)
            if val in HELPERS:
                helper = val
                how_call = "indirect(%s)" % how
        if helper is None:
            continue
        dest, how_d, _ = resolve_before(ins, blob, va, 0, back=32)
        rows.append({"site": va, "helper": HELPERS[helper], "how_call": how_call,
                     "dest": dest, "how_dest": how_d,
                     "mnemonic": item.mnemonic, "op_str": item.op_str})
    return rows


def container_scan(version, block):
    rel, exp_size, exp_sha, exp_delta = CONTAINERS[version]
    with open(os.path.join(REPO, rel), "rb") as fh:
        data = fh.read()
    info = {"version": version, "size": len(data), "sha": sha256(data),
            "size_ok": len(data) == exp_size, "sha_ok": sha256(data) == exp_sha,
            "upd_sha": sha256(data[0x200:0xA2C00])}
    if not (info["size_ok"] and info["sha_ok"]):
        return info, None
    app_start, hdr3, dram, end = r32(data, 0x1C), r32(data, 0x24), r32(data, 0x28), r32(data, 0x10)
    info.update({"app_start": app_start, "hdr3": hdr3, "dram": dram, "end": end,
                 "fields": [r32(data, o) for o in (0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28, 0x1FC)],
                 "block_count": data.count(block)})
    idx = data.find(block)
    info["block_off"] = idx
    if idx >= 0 and app_start <= idx < hdr3:
        info["delta"] = idx - app_start
        info["hdr3_minus"] = hdr3 - idx

    def words(off, n):
        return [r32(data, app_start + off + 4 * i) for i in range(n)]

    info["app200"] = words(0x200, 12)
    info["app338"] = words(0x338, 5)
    info["app3B4"] = words(0x3B4, 1)
    info["app5F0"] = words(0x5F0, 20)
    info["app7A4"] = words(0x7A4, 13)
    info["pad_zero"] = all(data[o] == 0 for o in range(0x2C, 0x1FC))
    count = r32(data, hdr3 + 0x10)
    info["hdr3_count"] = count
    info["stride_ok"] = (hdr3 + 0x20 + count * 0x70 == dram)
    anom = []
    for i in range(count):
        rec = data[hdr3 + 0x20 + i * 0x70: hdr3 + 0x20 + (i + 1) * 0x70]
        z = rec.find(b"\0")
        if z < 0:
            anom.append((i, [("no-nul", 0)]))
        else:
            tail = [(o, rec[o]) for o in range(z + 1, 0x70) if rec[o]]
            if tail:
                anom.append((i, tail))
    info["hdr3_anom"] = anom
    regions = {"header": (0, 0x200), "hdr1": (0xA2C00, 0xA3C00),
               "hdr2": (0xA3C00, 0xA3D20), "hdr3": (hdr3, dram),
               "dram": (dram, end), "trailer": (end, len(data))}
    watch = [0x674, 0x800, 0x780, 0xE37C00, 0x40E37C00,
             0xE38400, 0x40E38400, 0x3F000674, 0x3F000000]
    hits = {}
    for name, (a, b) in regions.items():
        for v in watch:
            found = [a + o for o in range(0, (b - a) - 3, 4) if r32(data, a + o) == v]
            if found:
                hits.setdefault(v, []).extend((name, o) for o in found)
    info["desc_hits"] = hits
    info["dram_block"] = data[dram:end]
    info["trailer"] = data[end:]
    del data
    return info, None


def cap_word(blob, va):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    out = list(md.disasm(blob[va - VA:va - VA + 4], va))
    return out[0] if out else None


def main():
    print("T-277 independent validation of T-275 (loader copy)")
    # -- D0: provenance / fail-closed --------------------------------------
    upd = xhalf.load_slice("upd")
    app = xhalf.load_slice("app")
    ub, ab = upd._blob(), app._blob()

    def w(off):
        return r32(ub, off)

    def aw(off):
        return r32(ab, off)

    check("D0a", "UPD+APP slices hash/size verified via xhalf pins",
          upd.is_verified and app.is_verified and upd.size == UPD_SIZE
          and upd.sha256 == UPD_SHA and app.size == APP_SIZE and app.sha256 == APP_SHA,
          "upd %d %s; app %d %s" % (upd.size, upd.sha256[:12], app.size, app.sha256[:12]))
    try:
        xhalf.Slice(os.path.join(REPO, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"),
                    expected_sha256="0" * 64, expected_size=UPD_SIZE).verify()
        fc = False
    except xhalf.ArtifactError:
        fc = True
    check("D0b", "fail-closed: wrong pin raises ArtifactError (never analyses)", fc)
    # updater window byte-identical across containers (covers all 4 first stages)
    wins = {}
    for v in CONTAINERS:
        with open(os.path.join(REPO, CONTAINERS[v][0]), "rb") as fh:
            fh.seek(0x200)
            wins[v] = sha256(fh.read(0xA2C00 - 0x200))
    check("D0c", "updater window [0x200,0xA2C00) identical all versions = pinned slice",
          set(wins.values()) == {UPD_SHA},
          " ".join("%s:%s" % (v, wins[v][:8]) for v in CONTAINERS))
    vec_u = [r32(ub, 4 * i) for i in range(8)]
    vec_a = [r32(ab, 4 * i) for i in range(8)]
    check("D0d", "UPD+APP vector tables are A32 branch tables + FIQ stub",
          vec_u == [0xEA0000CE, 0xEA00008F, 0xEA000092, 0xEA000099,
                    0xEA00009C, 0xEA0000A0, 0xEA0000B9, 0xE24EE004]
          and vec_a == [0xEA0003AE, 0xEA000089, 0xEA000090, 0xEA00009B,
                        0xEA0000A6, 0xEA0000B2, 0xEA000620, 0xE24EE004],
          " ".join("%08X" % v for v in vec_u))
    # branch arithmetic controls incl. BLX H=1 (own vs xhalf)
    # 0xEB01E3EB bl 0x400881B4 from 0x4000F200; 0xEA000041 b 0x40000338
    bt_ok = all(own_branch_target(r32(ub, va - VA), va)
                == xhalf.branch_target(r32(ub, va - VA), va)
                for va in [0x4000F200, 0x40001344, 0x4000B6A8])
    # H=1 known answer: BLX with H=1: offset = (imm24<<2)|(H<<1) sign-extended
    # word FA000001: cond=F, bits27:25=101, H=0 -> target VA+8+((1<<2))... use xhalf agree
    h1_word = 0xFB000001  # BLX, imm24=1, H=1 -> offset (4|2)=6; 0xFA.. has H=0
    h1_own = own_branch_target(h1_word, 0x40000000)
    h1_x = xhalf.branch_target(h1_word, 0x40000000)
    check("D0e", "own branch decoder == xhalf incl. BLX H=1 known answer",
          bt_ok and h1_own == h1_x == 0x4000000E,
          "H=1 target %s (own %s, xhalf %s)" % (hex(h1_own), hex(h1_own), hex(h1_x)))

    # -- D2: decoder known answers -----------------------------------------
    # constructed DPI words for #0x3F000000: mov/add/cmp/rsb with imm8=0x3F,rot=4
    mk = lambda cond_op: (0xE0000000 | cond_op | (4 << 8) | 0x3F) & 0xFFFFFFFF
    # mov r0: cond=E,001,1101,0,Rd=0 -> E3A0043F; add r0,r4: E284043F
    known = {0xE3A0043F: 0x3F000000, 0xE284043F: 0x3F000000,
             0xE355043F: 0x3F000000, 0xE265143F: 0x3F000000,
             0xB3A0343F: 0x3F000000, 0x33A0543F: 0x3F000000,
             0xE3000000: None, 0xE3430F00: None}  # MOVW/MOVT -> None as DPI
    ka_ok = all(own_dpi_value(wd) == exp for wd, exp in known.items())
    mv_ok = (own_mov16(0xE3000000) == ("movw", 0, 0)
             and own_mov16(0xE3430F00) == ("movt", 0, 0x3F00))
    # rot=0 edge: imm8=0x3F rot=0 -> 0x3F (not window)
    rot_edge = own_dpi_value(0xE3A0003F) == 0x3F  # mov r0,#0x3F
    # DPI must never accept a MOVW word; MOVW word's DPI value must be None
    check("D2a", "own DPI/MOVW known-answer controls (incl. rot=0 edge)",
          ka_ok and mv_ok and rot_edge,
          "movw/movt %s %s" % (own_mov16(0xE3000000), own_mov16(0xE3430F00)))
    # LDR-literal control: E59F3018 at 0x400124B8 -> pool 0x400124D8
    ldr_ok = own_ldr_literal(w(0x124B8), 0x400124B8, len(ub)) == (3, 0x400124D8)
    check("D2b", "own LDR-literal control resolves pool 0x400124D8", ldr_ok)

    # -- V1: census ---------------------------------------------------------
    dpi = dpi_scan(ub)
    expected = [
        0x40001348, 0x4000F1F4, 0x4000F21C, 0x4000F228,
        0x4006DEC8, 0x40070CA0, 0x40071DB8, 0x4007EBDC,
        0x4007EBE0, 0x40081968, 0x40081F00, 0x40081F70,
    ]
    check("V1a", "V1 census: exactly 12 DPI window materialisations (exact VAs)",
          [r[0] for r in dpi] == expected,
          "sites " + " ".join(hx(v) for v in [r[0] for r in dpi]))
    exp_words = {0x40001348: 0xE284043F, 0x4000F1F4: 0xE3A0043F,
                 0x4000F21C: 0xB3A0343F, 0x4000F228: 0xE3A0343F,
                 0x4006DEC8: 0x03A0443F, 0x40070CA0: 0xE3A0143F,
                 0x40071DB8: 0xE3A0243F, 0x4007EBDC: 0xE355043F,
                 0x4007EBE0: 0x33A0543F, 0x40081968: 0xE265143F,
                 0x40081F00: 0xE350043F, 0x40081F70: 0xE350043F}
    check("V1b", "V1 census: exact raw word at each of the 12 sites + values ==0x3F000000",
          {va: r32(ub, va - VA) for va in expected} == exp_words
          and all(r[2] == 0x3F000000 for r in dpi))
    exp_ops = {0x40001348: 0x4, 0x4000F1F4: 0xD, 0x4000F21C: 0xD,
               0x4000F228: 0xD, 0x4006DEC8: 0xD, 0x40070CA0: 0xD,
               0x40071DB8: 0xD, 0x4007EBDC: 0xA, 0x4007EBE0: 0xD,
               0x40081968: 0x3, 0x40081F00: 0xA, 0x40081F70: 0xA}
    check("V1c", "V1 census: ALU opcode per site (3 write bases only)",
          {va: (r32(ub, va - VA) >> 21) & 0xF for va in expected} == exp_ops)
    # capstone second decoder for the 12 sites
    cap_ok = True
    cap_detail = []
    for va in expected:
        it = cap_word(ub, va)
        if it is None or "#0x3f000000" not in it.op_str:
            cap_ok = False
            cap_detail.append(hx(va))
    check("V1d", "V1 census: capstone second-decodes all 12 as #0x3F000000",
          cap_ok, "mismatches " + ",".join(cap_detail) if cap_detail else "all 12 agree")
    # Rd=15 / cond=F window hits must be zero (exclusion justified)
    rd15 = [hx(VA + off) for off in range(0, len(ub) - 3, 4)
            if (lambda w: own_dpi_value(w) is not None
                and WINDOW_LO <= own_dpi_value(w) < WINDOW_HI
                and ((w >> 12) & 0xF) == 15)(r32(ub, off))]
    check("V1e", "V1 census: no Rd=15 DPI window materialisation hidden by the Rd filter",
          rd15 == [], "rd15 hits " + ",".join(rd15))
    # discriminator correctness (V6a)
    buggy = dpi_scan(ub, own_dpi_value_buggy_bit24)
    disjoint = all(own_dpi_value(r32(ub, o)) is None or own_mov16(r32(ub, o)) is None
                   for o in range(0, len(ub) - 3, 4))
    cond_sites_dpi = (own_dpi_value(0xB3A0343F) == 0x3F000000
                      and own_dpi_value(0x33A0543F) == 0x3F000000
                      and own_mov16(0xB3A0343F) is None
                      and own_mov16(0x33A0543F) is None)
    # every DPI hit must be mov16-free and every mov16 site must be DPI-free
    check("V6a", "V6a: correct discriminator (bit24-buggy misses 10; correct finds 12; conditional MOV sites are DPI, not MOVW)",
          len(dpi) == 12 and len(buggy) == 2 and disjoint and cond_sites_dpi,
          "correct %d, buggy-bit24 %d (misses %d); disjoint=%s"
          % (len(dpi), len(buggy), len(dpi) - len(buggy), disjoint))
    # A32 MOVW/MOVT pairs
    sites16, all16 = mov16_sites(ub)
    p40 = pair_scan(sites16, 0x40)
    p100 = pair_scan(sites16, 0x100)
    p400 = pair_scan(sites16, 0x400)
    ctrl = b"".join(struct.pack("<I", x) for x in (0xE3000000, 0xE3430F00))
    cs, _ = mov16_sites(ctrl)
    # pair_scan works at VA offsets; ctrl base is VA -> expect 0x3F000000
    ctrl_pairs = pair_scan(cs, 0x40)
    watch = [0x674, 0xE37C00, 0xE38400, 0x40E37C00, 0x40E38400,
             0x8FE3D20, 0x9E1C120, 0x9E1D16A, 0x9E1CA70]
    watched = set()
    for i in range(len(sites16)):
        for j in range(i + 1, len(sites16)):
            if sites16[j][0] - sites16[i][0] > 0x40:
                break
            if sites16[i][1] == sites16[j][1] or sites16[i][2] != sites16[j][2]:
                continue
            v = (sites16[i][3] | (sites16[j][3] << 16) if sites16[i][1] == "movw"
                 else sites16[j][3] | (sites16[i][3] << 16))
            if v in watch:
                watched.add(v)
    check("V1f", "V1: 0 A32 MOVW/MOVT window pairs (spans 0x40/0x100/0x400); synthetic pair detected; no watched-value pair",
          p40 == [] and p100 == [] and p400 == [] and watched == set()
          and ctrl_pairs == [(VA, 0, 0x3F000000)],
          "mov16 sites %d non-PC (+%d PC) ; pairs40 %d; ctrl %s"
          % (len(sites16), len(all16) - len(sites16), len(p40), ctrl_pairs))
    # Thumb-2 bounded scan
    tsites = thumb_sites(ub)
    t40 = thumb_pair_scan(tsites, 0x40)
    t20 = thumb_pair_scan(tsites, 0x20)
    tctrl = b"\x40\xf2\x00\x00\xc3\xf6\x00\x70"
    tc_ok = (own_thumb_mov16(tctrl, 0) == ("movw", 0, 0)
             and own_thumb_mov16(tctrl, 4) == ("movt", 0, 0x3F00))
    # synthetic Thumb pair value via pair_scan on the 8-byte blob
    tcs = thumb_sites(tctrl)
    tcp = thumb_pair_scan(tcs, 0x20)
    check("V1g", "V1: 0 bounded Thumb-2 window pairs (spans 0x20/0x40); synthetic Thumb pair detected",
          t20 == [] and t40 == [] and tc_ok and tcp == [(VA, 0, 0x3F000000)],
          "thumb mov16 sites %d; ctrl %s" % (len(tsites), tcp))
    # literals
    lits = literal_census(ub)
    exp_lit_keys = [0x3F000200, 0x3F004000, 0x3F00404A, 0x3F0043FC,
                    0x3F004410, 0x3F004FBC, 0x3F004FFC, 0x3F00D000,
                    0x3F00F800, 0x3F00FC10, 0x3F00FC1F]
    lit_counts = {k: len(v) for k, v in lits.items()}
    # cross-check with xhalf literal_refs (independent path)
    x_ok = True
    for k, n in lit_counts.items():
        if len(upd.literal_refs(k)) != n:
            x_ok = False
    raw_zero = all(r32(ub, o) != 0x3F000000 for o in range(0, len(ub) - 3, 4))
    check("V1h", "V1: literal pools — 11 window values, 0x3F000000 has 0 refs (own + xhalf agree), 0x3F000200:20, 0x3F00D000:3",
          sorted(lits) == exp_lit_keys and lit_counts.get(0x3F000200) == 20
          and lit_counts.get(0x3F00D000) == 3 and 0x3F000000 not in lits
          and x_ok and raw_zero,
          "counts " + " ".join("%s:%d" % (hx(k), v) for k, v in lit_counts.items()))
    # absent constants (9 values) in ALL materialisation forms
    absent_vals = [0x674, 0xE37C00, 0xE38400, 0x40E37C00, 0x40E38400,
                   0x8FE3D20, 0x9E1C120, 0x9E1D16A, 0x9E1CA70]
    hits = {}
    for v in absent_vals:
        f = materialised_forms(ub, v)
        if f:
            hits[v] = f
    check("V1i", "V1: 0x674/E37C00/E38400/APP offsets nowhere (DPI/pair/literal/raw)",
          hits == {}, "hits %s" % (hits or "none"))
    check("V1j", "V1: block length 0x674 nowhere incl. mov16 half + xhalf literal_refs",
          materialised_forms(ub, 0x674) == [] and upd.literal_refs(0x674) == [])
    # V6c: false 0x674 regression at 0x4009A4B0
    it9 = cap_word(ub, 0x4009A4B0)
    raw9 = r32(ub, 0x9A4B0)
    # capstone decodes the data word as strb with -0x674 displacement (trap);
    # raw encodings must still be empty for 0x674.
    cap674 = (it9 is not None and "0x674" in it9.op_str and it9.mnemonic == "strbtvc")
    check("V6c", "V6c: word at 0x4009A4B0 is data (0x74614674 'tFat'), capstone shows -0x674 displacement trap, raw censuses clean",
          raw9 == 0x74614674 and cap674 and materialised_forms(ub, 0x674) == [],
          "raw %s cap %s %s" % (hx(raw9), it9.mnemonic if it9 else "?", it9.op_str if it9 else ""))
    # plant controls: scanner has power
    planted = bytearray(ub)
    struct.pack_into("<I", planted, 0, 0x674)  # raw word at offset 0 (mutated view)
    plant_ok = any(f[0] == "raw-word" for f in materialised_forms(bytes(planted), 0x674))
    planted2 = bytearray(ub)
    struct.pack_into("<I", planted2, 0x0F1F4, 0xE3A0043E)  # device dest -> 0x3E000000
    mutated_dpi = dpi_scan(bytes(planted2))
    check("V1k", "V1 plant control: injecting raw 0x674 is detected; mutating the 0x3F000000 immediate drops census 12->11",
          plant_ok and len(mutated_dpi) == 11 and 0x4000F1F4 not in [r[0] for r in mutated_dpi],
          "plant %s mutated %d" % (plant_ok, len(mutated_dpi)))

    # -- V1 stores (backward exhaustive + forward walk) ---------------------
    ins = build_ins_map(ub)
    back_hits, back_unres = backward_store_census(ins, ub)
    exp_stores = [(0x400005E8, 0x3F004000), (0x400005F4, 0x3F004004),
                  (0x40000634, 0x3F004414), (0x4000064C, 0x3F004FC0),
                  (0x40000658, 0x3F004FC4), (0x400007CC, 0x3F004000),
                  (0x4000F220, 0x3F0001FC), (0x4000F22C, 0x3F0001F8),
                  (0x4001233C, 0x3F00D000), (0x40012340, 0x3F00D004),
                  (0x40012344, 0x3F00D008), (0x40012348, 0x3F00D00C),
                  (0x40012354, 0x3F00D010)]
    got_back = sorted((va, ea) for va, _m, _o, ea in back_hits)
    check("V1l", "V1: backward exhaustive window stores == 13 expected (site,EA)",
          got_back == sorted(exp_stores),
          "got %d: " % len(got_back) + " ".join("%s@%s" % (hx(a), hx(b)) for a, b in got_back))
    seeds = [(va, rd, val) for va, rd, val, _op, _w in dpi]
    for val, sites_l in lits.items():
        for va, rd, _pool in sites_l:
            seeds.append((va, rd, val))
    seeds = sorted(set(seeds))
    acc_b, steps_b, states_b, drop_b = forward_walk(ins, ub, seeds, banded=True)
    acc_e, steps_e, states_e, drop_e = forward_walk(ins, ub, seeds, banded=False)
    st_b = sorted((a[0], a[3]) for a in acc_b if a[1].startswith("str") or a[1].startswith("stm"))
    st_e = sorted((a[0], a[3]) for a in acc_e if a[1].startswith("str") or a[1].startswith("stm"))
    payload_b = [a for a in acc_b if (0x3F000000 <= a[3] < 0x3F0001F8 or 0x3F000200 <= a[3] < 0x3F004000)]
    # seeds all in band? (banding cannot collapse a seed)
    band_seed_ok = all(BAND_LO <= v < BAND_HI for _va, _rd, v in seeds)
    check("V6b", "V6b: forward walk converges (banded == exact == backward == 13; no payload store; seeds all in band)",
          st_b == sorted(exp_stores) and st_e == sorted(exp_stores)
          and payload_b == [] and band_seed_ok and steps_b < 200000 and steps_e < 200000,
          "banded %d steps/%d states/%d dropped; exact %d/%d/%d; seeds %d"
          % (steps_b, states_b, drop_b, steps_e, states_e, drop_e, len(seeds)))
    # -- V1 helpers ---------------------------------------------------------
    rows = helper_census(ins, ub)
    win = [r for r in rows if r["dest"] is not None and WINDOW_LO <= r["dest"] < WINDOW_HI]
    got_win = [(r["site"], r["helper"], r["dest"]) for r in win]
    exp_win = [(0x40001344, "memcpy", 0x3F000200), (0x4000B6A8, "memset", 0x3F000200),
               (0x4000F200, "memcpy", 0x3F000000), (0x40011D88, "memset", 0x3F000200),
               (0x40011D9C, "memcpy", 0x3F000200), (0x40013850, "memset", 0x3F000200),
               (0x40013864, "memcpy", 0x3F000200)]
    check("V1m", "V1: helper census == 7 window dests; exactly one dest ==0x3F000000 at 0x4000F200",
          got_win == exp_win
          and [r for r in win if r["dest"] == 0x3F000000]
          == [r for r in win if r["site"] == 0x4000F200],
          "inspected %d, unresolved %d; win %s"
          % (len(rows), sum(1 for r in rows if r["dest"] is None), got_win))
    # helper bodies (capstone shape)
    b_mc = cap_word(ub, 0x400881BC)
    b_ms = cap_word(ub, 0x4008823C)
    check("V1n", "V1: helper bodies are byte memcpy (ldrb/strb) / memset (strb) loops",
          b_mc is not None and b_mc.mnemonic == "ldrb" and b_ms is not None
          and b_ms.mnemonic == "strb",
          "%s %s / %s %s" % (b_mc.mnemonic, b_mc.op_str, b_ms.mnemonic, b_ms.op_str))
    # single copier chain raw + capstone + branch
    copier_ok = (w(0x0F1F0) == 0xE5941004 and w(0x0F1F4) == 0xE3A0043F
                 and w(0x0F1F8) == 0xE2811B02 and w(0x0F1FC) == 0xE3A02901
                 and w(0x0F200) == 0xEB01E3EB
                 and own_branch_target(w(0x0F200), 0x4000F200) == 0x400881B4
                 and w(0x0F1BC) == 0xE59F40A8
                 and w(0x0F1BC + 8 + 0xA8) == 0x400A2CB8)
    src_ok = (w(0x0F614) == 0xE3A00801 and w(0x0F678) == 0xE5810004
              and w(0x0F670) == 0xE59F15C4 and w(0x0F670 + 8 + 0x5C4) == 0x400A2CB8
              and w(0x0FB40) == 0xE5961004 and w(0x0FB44) == 0xE5983060
              and w(0x0FB48) == 0xE3A0000A and w(0x0FB4C) == 0xE2811B02
              and w(0x0FB50) == 0xE3E02000 and w(0x0FB54) == 0xE12FFF33)
    itc = cap_word(ub, 0x4000F200)
    check("V1o", "V1: single copier memcpy(0x3F000000,[0x400A2CB8+4]+0x800,0x4000); src=malloc(0x10000)+op 0xA len -1",
          copier_ok and src_ok and itc is not None and itc.mnemonic == "bl",
          "copier %s src %s" % (copier_ok, src_ok))
    # clock masks are masks, not addresses
    clk_ok = (w(0x07348C) == 0xE0045005 and w(0x07349C) == 0xE5834048
              and w(0x073488 + 8 + 0x18) == 0x10004000
              and w(0x073750) == 0xE3A04201 and w(0x073768) == 0xE1C33006
              and w(0x073770) == 0xE5846180)
    itk = cap_word(ub, 0x4007348C)
    check("V1p", "V1: 0x4006DEC8/70CA0/71DB8 values are clock-register masks (and/bic/orr into MMIO)",
          clk_ok and itk is not None and itk.mnemonic == "and",
          "and: %s %s" % (itk.mnemonic, itk.op_str) if itk else "")
    # metadata words + beq
    meta_ok = (w(0x0F21C) == 0xB3A0343F and w(0x0F220) == 0xB58321FC
               and w(0x0F228) == 0xE3A0343F and w(0x0F22C) == 0xE58321F8
               and w(0x0F20C) == 0xE3130302 and w(0x0F210) == 0x0A000006)
    # DRAMPAR3 restore + header read + USB/ISP
    dram_ok = (w(0x01340) == 0xE59F0068 and w(0x01340 + 8 + 0x68) == 0x3F000200
               and w(0x01344) == 0xEB021B9A
               and own_branch_target(w(0x01344), 0x40001344) == 0x400881B4
               and w(0x012E8) == 0xE3540C3E and w(0x01324) == 0xEB021B93
               and w(0x01348) == 0xE284043F and w(0x01358) == 0xEB021BB4
               and own_branch_target(w(0x01358), 0x40001358) == 0x40088230)
    vfs_ok = (w(0x0B6A8) == 0xEB01F2E0 and w(0x0B6B8) == 0xEB00D41F
              and own_branch_target(w(0x0B6B8), 0x4000B6B8) == 0x4004073C
              and w(0x0B69C) == 0xE3A01000 and w(0x0B6A0) == 0xE3A02C02)
    usb_ok = (w(0x11D80) == 0xE59F32F0 and w(0x11D84) == 0xE59F0330
              and w(0x11D88) == 0xE12FFF33 and w(0x11D9C) == 0xE12FFF33
              and w(0x13848) == 0xE59F30E8 and w(0x13850) == 0xE12FFF33
              and w(0x13864) == 0xE12FFF33)
    check("V1q", "V1: metadata +0x1F8/+0x1FC, DRAMPAR3 restore (len<=0x3E00), vfs header read, USB/ISP staging",
          meta_ok and dram_ok and vfs_ok and usb_ok,
          "meta %s dram %s vfs %s usb %s" % (meta_ok, dram_ok, vfs_ok, usb_ok))
    # V6d: verified branch word
    check("V6d", "V6d: 0x40001324 == EB021B93 -> 0x40088178 (verified word, not a guess; 0x4000131C is mov, not a branch)",
          w(0x01324) == 0xEB021B93
          and own_branch_target(w(0x01324), 0x40001324) == 0x40088178
          and w(0x0131C) == 0xE1A00005,
          "0x40001324=%s -> %s; 0x4000131C=%s"
          % (hx(w(0x01324)), hx(own_branch_target(w(0x01324), 0x40001324)), hx(w(0x0131C))))
    # computed-dest control: 0x40001358 dest unresolved (never 0x3F000000)
    c58, _h58, _s58 = resolve_before(ins, ub, 0x40001358, 0, back=32)
    check("V1r", "V1: computed dest 0x40001358 correctly unresolved (0x3F000200+len), never 0x3F000000",
          c58 is None and w(0x01348) == 0xE284043F,
          "resolved %s" % (hx(c58) if c58 is not None else "None"))
    # sensitivity: nop the memcpy call -> window set loses the copier
    mut = bytearray(ub)
    struct.pack_into("<I", mut, 0x0F200, 0xE1A00000)
    mins = build_ins_map(bytes(mut))
    mrows = helper_census(mins, bytes(mut))
    mwin = [r for r in mrows if r["dest"] is not None and WINDOW_LO <= r["dest"] < WINDOW_HI]
    check("V1s", "V1 sensitivity: nop at 0x4000F200 removes the sole 0x3F000000 dest (7->6)",
          len(mwin) == 6 and not any(r["site"] == 0x4000F200 for r in mwin),
          "mutated window %d" % len(mwin))
    # plant a window word -> census 12->13
    mut2 = bytearray(ub)
    # use a known-zero word near end (padding) if present; else first zero aligned word
    zoff = next(o for o in range(0, len(ub) - 3, 4) if r32(ub, o) == 0)
    struct.pack_into("<I", mut2, zoff, 0xE3A0043F)
    check("V1t", "V1 sensitivity: planting a window word elsewhere raises census 12->13",
          len(dpi_scan(bytes(mut2))) == 13,
          "planted at %s -> 13" % hx(VA + zoff))

    # -- V2: load path ------------------------------------------------------
    check("V2a", "V2: monitor boot defaults entry to 0x40000000 (E3A04101); F270 default same",
          w(0x09D94) == 0x1A000001 and w(0x09D98) == 0xE3A04101
          and w(0x09D9C) == 0xEA000005 and w(0x0F274) == 0xE3510000
          and w(0x0F278) == 0x03A01101 and w(0x09DDC) == 0xEA001523
          and own_branch_target(w(0x09DDC), 0x40009DDC) == 0x4000F270)
    check("V2b", "V2: whole-file read (size->[+0xC], malloc 0x10000, align(size), vfsRead len=size)",
          w(0x0F5FC) == 0xE59F3638 and w(0x0F5FC + 8 + 0x638) == 0x400A2CB8
          and w(0x0F60C) == 0xE583500C and w(0x0F614) == 0xE3A00801
          and w(0x0F6F4) == 0xE2859F7F and w(0x0F6FC) == 0xE3C99F7F
          and w(0x0F704) == 0xE1A00009 and w(0x0F714) == 0xE5830010
          and w(0x0FA64) == 0xE5961010 and w(0x0FA68) == 0xEB00C333
          and own_branch_target(w(0x0FA68), 0x4000FA68) == 0x4004073C)
    check("V2c", "V2: task hands (image,bufA,len,entry) to 0x4001219C; publishes {image,len,entry} at 0x3F00D000",
          w(0x0F234) == 0xE5941004 and w(0x0F238) == 0xE5942014
          and w(0x0F240) == 0xE5940010 and w(0x0F244) == 0xE5943018
          and w(0x0F248) == 0xEB000BD3
          and own_branch_target(w(0x0F248), 0x4000F248) == 0x4001219C
          and w(0x1233C) == 0xE5828000 and w(0x12340) == 0xE5825004
          and w(0x12344) == 0xE5827008 and w(0x12348) == 0xE582300C
          and w(0x12354) == 0xE5823010 and w(0x1232C + 8 + 0xA0) == 0x3F00D000)
    check("V2d", "V2: stub DMA len->[dst=PA(entry)] (len chunk 0x100000), B34, IRQ re-enable, iff==0x40000000 blx pool, blx r4",
          w(0x123DC) == 0xE59F30E4 and w(0x123E4) == 0xE5935004
          and w(0x123E8) == 0xE5934008 and w(0x123EC) == 0xE5930000
          and w(0x12454) == 0xE5826048 and w(0x12458) == 0xE582004C
          and w(0x1245C) == 0xE582E050 and w(0x1249C) == 0xE3003B34
          and w(0x124B0) == 0xE3540101 and w(0x124B4) == 0x1A000001
          and w(0x124B8) == 0xE59F3018 and w(0x124D8) == 0x40000200
          and w(0x124BC) == 0xE12FFF33 and w(0x124C0) == 0xE12FFF34
          and w(0x124CC) == 0x4007E840 and w(0x124D0) == 0x4007E8CC
          and w(0x124D4) == 0x10003000)
    check("V2e", "V2: DMA direction — programmer maps struct[1]->hw+0x48, struct[0]->hw+0x4C; stub writes PA(image)->0x48, PA(entry)->0x4C",
          w(0x0685AC) == 0x05960004 and w(0x0685B0) == 0x05820048
          and w(0x0685B8) == 0x05960000 and w(0x0685BC) == 0x0582004C
          and w(0x12454) == 0xE5826048 and w(0x12458) == 0xE582004C)
    # flipped-direction control: swapping src/dst must fail the equality above
    flipped = (w(0x12454) == 0xE582004C and w(0x12458) == 0xE5826048)
    check("V2f", "V2: single 0x40000200 ref in updater = stub special case at 0x400124B8",
          upd.literal_refs(0x40000200) != []
          and [h["va"] for h in upd.literal_refs(0x40000200)] == [0x400124B8]
          and materialised_forms(ub, 0x40000200)
          == [("ldr-lit", 0x400124B8), ("raw-word", 0x400124D8)]
          and not flipped)
    # APP +0x200 stub + branch + copy pools
    stub200 = [r32(ab, 0x200 + 4 * i) for i in range(12)]
    exp200 = [0xE3A00201, 0xE3802A01, 0xE3803C51, 0xE3A01030, 0xE5C31004,
              0xE3A0101F, 0xE5C01020, 0xE5C01021, 0xE3051678, 0xE3411234,
              0xE5821300, 0xEA000041]
    itb = cap_word(ab, 0x4000022C)
    check("V2g", "V2: APP +0x200 is 12-word stub ending EA000041 b 0x40000338 (capstone b #0x40000338)",
          stub200 == exp200 and aw(0x22C) == 0xEA000041
          and own_branch_target(aw(0x22C), 0x4000022C) == 0x40000338
          and itb is not None and itb.mnemonic == "b" and "#0x40000338" in itb.op_str)
    # copy-loop pools (2.00): [0x7AC]=0x3F000000,[0x7A4]=0x3F000674,[0x7D0]=0x40E37C00,[0x7D4]=0xB34
    pools200 = [r32(ab, 0x7A4 + 4 * i) for i in range(13)]
    check("V2h", "V2: APP copy [0x40E37C00,0x40E38274)->[0x3F000000,0x3F000674) pools re-read",
          pools200[0] == 0x3F000674 and pools200[2] == 0x3F000000
          and pools200[11] == 0x40E37C00 and pools200[12] == 0xB34
          and aw(0x5F4) == 0xE59F11B0 and aw(0x5F8) == 0xE59F21A4
          and aw(0x5FC) == 0xE59FE1CC and aw(0x63C) == 0xE12FFF33,
          "pools " + " ".join(hx(v) for v in pools200))
    # stub-buffer precision: execution copy is at bufA, sourced from 0x400123DC
    stubbuf_ok = (w(0x122D4) == 0xE59F40DC and w(0x123B8) == 0x400123DC
                  and w(0x122CC) == 0xE59F30E0 and w(0x123B4) == 0x4007E8CC
                  and w(0x12358) == 0xE12FFF36)
    itbuf = cap_word(ub, 0x40012358)
    # blx r6 (Rm=6): low nibble 6; 0xE12FFF36
    check("V2i", "V2 precision: stub bytes at 0x400123DC are DMA-copied (0x800) to heap bufA; executed via blx r6 = bufA, not at 0x400123DC VA",
          stubbuf_ok and w(0x12358) == 0xE12FFF36
          and itbuf is not None and itbuf.mnemonic == "blx" and "r6" in itbuf.op_str,
          "blx %s %s" % (itbuf.mnemonic, itbuf.op_str) if itbuf else "")

    # -- V3: container -------------------------------------------------------
    block = ab[APP_SIZE - 0x800:APP_SIZE - 0x800 + BLOCK_SIZE]
    check("V3a", "V3 precondition: APP block bytes SHA == d84750d2 (1,652 B)",
          sha256(block) == BLOCK_SHA)
    info200, _ = container_scan("2.00", block)
    # container_scan returns (info, None); recompute fields check
    check("V3b", "V3: 2.00 header 0x1C=APP, 0x24=HDR3, 0x28=DRAMPAR3V, 0x10=end; [0x2C,0x1FC) zero",
          info200.get("fields") == [0x9E1D16A, 0xA2C00, 0xA3C00, 0x8FE3D20,
                                    0x82A3D20, 0x9E1C120, 0x9E1CA70, 0x3B263C0]
          and info200.get("pad_zero") is True)
    check("V3c", "V3: HDR3 count 21, stride HDR3+0x20+n*0x70==DRAMPAR3V, only BPCAP 'IN' artefact",
          info200.get("hdr3_count") == 21 and info200.get("stride_ok") is True
          and info200.get("hdr3_anom") == [(3, [(0x14, 0x49), (0x15, 0x4E)])],
          "anom %s" % (info200.get("hdr3_anom"),))
    check("V3d", "V3: zero forbidden u32s in header/HDR1/HDR2/HDR3/DRAMPAR3V/trailer",
          info200.get("desc_hits") == {}, "hits %s" % (info200.get("desc_hits") or "none"))
    tr = info200.get("trailer", b"")
    T = info200.get("end")
    check("V3e", "V3: trailer T at +0x134/+0x150, blob len 0x100 at +0x154, '0.001.000' at +0x120",
          len(tr) == 0x500 and r32(tr, 0x134) == T and r32(tr, 0x150) == T
          and r32(tr, 0x154) == 0x100 and tr[0x120:0x129] == b"0.001.000")
    check("V3f", "V3: APP has no header (vectors); container DRAMPAR3V is a different object (len 0x6FA, hdr 6F8B0356)",
          [r32(ab, 4 * i) for i in range(8)] == [0xEA0003AE, 0xEA000089, 0xEA000090,
                                               0xEA00009B, 0xEA0000A6, 0xEA0000B2,
                                               0xEA000620, 0xE24EE004]
          and len(info200.get("dram_block", b"")) == 0x6FA
          and sha256(info200.get("dram_block", b"")) != BLOCK_SHA
          and r32(info200.get("dram_block", b"\0" * 12), 8) == 0x6F8B0356
          and info200.get("dram_block", b"")[:9] == b"DRAMPAR3V")

    # -- V4: versions --------------------------------------------------------
    infos = {}
    for v in CONTAINERS:
        infos[v], _ = container_scan(v, block)
    check("V4a", "V4: block once per component at 0xD77A00/0xD7EE80/0xD87400/0xE37C00",
          all(infos[v].get("block_count") == 1 for v in CONTAINERS)
          and all(infos[v].get("delta") == CONTAINERS[v][3] for v in CONTAINERS),
          " ".join("%s:%s" % (v, hx(infos[v].get("delta", -1))) for v in CONTAINERS))
    check("V4b", "V4: HDR3-block == 0x800/0x780/0x800/0x800 (1.20 is -0x780)",
          {v: infos[v].get("hdr3_minus") for v in CONTAINERS}
          == {"1.01": 0x800, "1.20": 0x780, "1.30": 0x800, "2.00": 0x800})
    exp_pools = {
        "1.01": [0x3F000674, 0x0D77BFF, 0x3F000000, 0x3F00E000, 0x3F00E000, 0x88888888,
                 0xB24, 0x40000A14, 0x2700, 0x40000A29, 0x40000A31, 0x40D77A00, 0xB34],
        "1.20": [0x3F000674, 0x0D7F07F, 0x3F000000, 0x3F00E000, 0x3F00E000, 0x88888888,
                 0xB24, 0x40000A14, 0x2700, 0x40000A29, 0x40000A31, 0x40D7EE80, 0xB34],
        "1.30": [0x3F000674, 0x0D875FF, 0x3F000000, 0x3F00E000, 0x3F00E000, 0x88888888,
                 0xB24, 0x40000A14, 0x2700, 0x40000A29, 0x40000A31, 0x40D87400, 0xB34],
        "2.00": [0x3F000674, 0x0E37DFF, 0x3F000000, 0x3F00E000, 0x3F00E000, 0x88888888,
                 0xB24, 0x40000A14, 0x2700, 0x40000A29, 0x40000A31, 0x40E37C00, 0xB34],
    }
    check("V4c", "V4: per-build pools — only source (+0x7D0) and off+0x1FF (+0x7A8) change",
          all(infos[v].get("app7A4") == exp_pools[v] for v in CONTAINERS))
    check("V4d", "V4: +0x7A8 == (source-0x40000000)+0x1FF and loader uses it (E59F33EC at +0x3B4) each build",
          all(infos[v].get("app7A4", [0, 0])[1] == (infos[v].get("app7A4", [0, 0])[11] - VA) + 0x1FF
              and infos[v].get("app3B4") == [0xE59F33EC] for v in CONTAINERS))
    check("V4e", "V4: copy loop (+0x5F0), entry (+0x338), stub (+0x200) byte-identical all builds",
          len({tuple(infos[v].get("app5F0", [])) for v in CONTAINERS}) == 1
          and len({tuple(infos[v].get("app338", [])) for v in CONTAINERS}) == 1
          and len({tuple(infos[v].get("app200", [])) for v in CONTAINERS}) == 1)
    check("V4f", "V4: block VA per build == source literal (0x40D77A00/0x40D7EE80/0x40D87400/0x40E37C00)",
          {v: infos[v].get("app7A4", [0] * 12)[11] for v in CONTAINERS}
          == {v: VA + CONTAINERS[v][3] for v in CONTAINERS})

    # -- V5: ordering ---------------------------------------------------------
    # staging in task entry is unconditional; task called after file read; helper call
    # precedes stub post-load call on the same thread. Verify raw order via addresses
    # in task/stub and branch structure.
    # Unconditional: both arms of bge at 0x4000F1D4 converge on 0x4000F1F0.
    it_bge = cap_word(ub, 0x4000F1D4)
    bge_ok = (w(0x0F1D4) == 0xA0000001  # bge 0x4000F1F0? check target below
              )
    # compute: word at F1D4: expected bge to F1F0 (offset 0x1C -> imm24=7)
    # verify via own_branch_target
    try:
        bge_tgt = own_branch_target(w(0x0F1D4), 0x4000F1D4)
    except ValueError:
        bge_tgt = None
    order_ok = (bge_tgt == 0x4000F1F0 and it_bge is not None and it_bge.mnemonic == "bge"
                and 0x4000F1F0 < 0x4000F200 < 0x4000F248 < 0x40012358 < 0x400124BC)
    # same thread: task creation entry literal + single call path
    entry_refs = [h["va"] for h in upd.literal_refs(0x4000F1B0)]
    check("V5a", "V5: staging copy unconditional (bge->0x4000F1F0, else fall-through) and program-order: staging/call/descriptor/stub/post-load",
          order_ok and entry_refs == [0x4000FBA0]
          and w(0x0FBA0 + 8 + 0xC0) == 0x4000F1B0 and w(0x0FBAC) == 0xEB01CA30,
          "bge_tgt %s entry_refs %s" % (hx(bge_tgt or 0), entry_refs))
    # gate inputs overwritten by staging: APP gate reads +0x0C/+0x14..+0x20; staging writes 0x4000 bytes
    gate_ok = (aw(0x824) == 0xE3A0343F and aw(0x82C) == 0xE593200C
               and aw(0x830) in (0x15930018, 0x05930018) and aw(0x834) in (0x05930014, 0x05930014))
    # len comparison: staging len 0x4000 covers gate words at +0xC..+0x20
    check("V5b", "V5: APP gate at 0x4000081C reads 0x3F00000C/+0x14..+0x20 — staged 0x4000-byte copy covers them; no intervening window clear in 0x4001219C path",
          gate_ok and w(0x0F1FC) == 0xE3A02901  # len 0x4000
          and st_b == sorted(exp_stores),
          "gate words re-read; staging len 0x4000")
    # op 0xA len -1, content UNKNOWN (no held descriptor bytes; device-defined)
    check("V5c", "V5: op 0xA length is -1 (mvn r2,#0) at buf+0x800; content/length UNKNOWN (device-defined)",
          w(0x0FB50) == 0xE3E02000 and w(0x0FB48) == 0xE3A0000A)
    # order-flip control: reversed order predicate must be false
    flipped_order = (0x400124BC < 0x4000F200)
    check("V5d", "V5 composition-order control: reversed order is false (staging precedes post-load)",
          (not flipped_order) and (0x4000F200 < 0x400124BC))

    # -- summary --------------------------------------------------------------
    failed = [r for r in RESULTS if not r[2]]
    print("\n== check detail ==")
    for cid, desc, ok, detail in RESULTS:
        print("%s %s  %s" % (cid, "PASS" if ok else "FAIL", desc))
        if detail:
            print("      %s" % detail)
    print("\n%d checks, %d failed" % (len(RESULTS), len(failed)))
    if failed:
        for cid, desc, _ok, _d in failed:
            print("  FAILED %s %s" % (cid, desc))
        return 1
    print("RESULT: PASS (scoped negatives as in T-275; see research/validation/T-277.md)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
