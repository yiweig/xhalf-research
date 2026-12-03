#!/usr/bin/env python3
"""T-292 independent validation: PA-0 claims V1..V5 re-derived from primary inputs.

Read-only, deterministic, bounded.  Verifies the T-292 PA-0 question's five
verifiable claims from the pinned slices/captures/payload source with the
validator's own hand decoders (cross-checked against Capstone identities for
the census and against xhalf.branch_target for branch arithmetic).

Claims:
  V1  Low-store census (APP 8 cold-path null writes, UPD 0) + both held VA-0
      descriptors (L1[0] = 0x0001D406) decode PL1 read-only.
  V2  UPD first-stage boot chain: bl at 0x4000F778 -> map helper 0x400007C0
      (pool 0x0001D406/0x3F004000, full maintenance sequence), then
      movw blx 0xB34, then ldr 0x40000200 + blx, then blx r4.
  V3  Caller census: gate 0x4000081C's only direct caller is 0x40000340;
      blx 0xB34 sites at APP 0x4000063C / 0x401ED134 and UPD 0x400124A0.
  V4  C' payload (mode 4) has no target-line cache maintenance: only 2x
      DCCMVAU (table line) + 2x TLBIMVA; no c7,c6,1 / c7,c14,1 / c7,c5,x.
  V5  Captured PA-0 vector table absent from every held image; only same-shape
      table is the UPD's own (different targets).

Run:  python3 -I tests/t292-pa0-validation.py     (exit 0 iff every check passes)
Two consecutive runs must be byte-identical (no timestamps, no wall-clock data).
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import struct
import sys

# --------------------------------------------------------------------------
# harness (deterministic output; exit nonzero on any failure)
# --------------------------------------------------------------------------
CHECKS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((cid, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + cid + ((" :: " + detail) if detail else ""))


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
import xhalf  # noqa: E402  (read-only slice registry; verifies SHA-256)

APP = xhalf.load_slice("app")
UPD = xhalf.load_slice("upd")


def sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# P0: provenance (hash-pinned inputs verified before any verdict)
# --------------------------------------------------------------------------
check("P0.app.size", APP.size == 14910464, "APP size %d" % APP.size)
check("P0.app.sha", APP.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")
check("P0.upd.size", UPD.size == 666112, "UPD size %d" % UPD.size)
check("P0.upd.sha", UPD.sha256 == "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976")
ZPATH = os.path.join(ROOT, "firmware", "extracted", "2.00", "zimage_0x82C3D20-0x84C0D90.bin")
SPATH = os.path.join(ROOT, "firmware", "extracted", "2.00", "squashfs_0x86C3D20-0x8FD2820.bin")
ZSHA = sha_file(ZPATH)
SSHA = sha_file(SPATH)
check("P0.zimage.size+sha", ZSHA == "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118")
check("P0.squashfs.size+sha", SSHA == "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113")
CAP1 = os.path.join(ROOT, "research", "captures", "cprime-round1-capture-2026-12-02.txt")
CAP2 = os.path.join(ROOT, "research", "captures", "cprime-continuation-capture-2026-12-02.txt")
check("P0.cap1.sha", sha_file(CAP1) == "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd")
check("P0.cap2.sha", sha_file(CAP2) == "013ab71402e0e76d20f87535e69a2d0916d61c813247a515b68e64d900e9d74a")

# --------------------------------------------------------------------------
# D0: hand-decoder self-tests (positive + negative controls)
# --------------------------------------------------------------------------
def _sx(v: int, b: int) -> int:
    return v - (1 << b) if v & (1 << (b - 1)) else v


def b_target(w: int, va: int) -> int | None:
    """A32 B/BL (cond != 0xF) or BLX-imm (cond == 0xF) target, else None."""
    if ((w >> 25) & 0x7) != 0x5:
        return None
    if ((w >> 28) & 0xF) == 0xF:
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return (va + 8 + _sx(imm, 26)) & 0xFFFFFFFF
    return (va + 8 + _sx(w & 0xFFFFFF, 24) * 4) & 0xFFFFFFFF


def is_blx_imm(w: int) -> bool:
    return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 0x7) == 0x5


def movw_imm(w: int) -> tuple[int, int] | None:
    """(rd, imm16) for MOVW/MOVT encodings, else None."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0x3:
        return None
    if ((w >> 20) & 0xF) not in (0x0, 0x4):
        return None
    return ((w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF))


def ldr_lit(w: int, va: int) -> tuple[int, int] | None:
    """(rt, pool_va) for LDR-literal word form, else None."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x1:
        return None
    if ((w >> 25) & 1) or not ((w >> 24) & 1) or ((w >> 22) & 1) or ((w >> 21) & 1):
        return None
    if not ((w >> 20) & 1) or ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    return ((w >> 12) & 0xF, va + 8 + (imm if (w >> 23) & 1 else -imm))


def blx_reg(w: int) -> int | None:
    # BLX Rm register: cond 0001 0010 1111 1111 1111 0011 Rm (E12FFF3M)
    if (w & 0x0FFFFFF0) == 0x012FFF30:
        return w & 0xF
    return None


def bx_reg(w: int) -> int | None:
    # BX Rm register: cond 0001 0010 1111 1111 1111 0001 Rm (E12FFF1M)
    if (w & 0x0FFFFFF0) == 0x012FFF10:
        return w & 0xF
    return None


def cp15_mcr_crn_crm_opc2(w: int) -> tuple[int, int, int, int] | None:
    """(crn, rt, crm, opc2) for MCR p15,* encodings (cond != 0xF,
    bits27:24=1110, bit20=0), else None.  Field layout re-derived and
    cross-checked against Capstone's decode of the asserted words:
    crn=[19:16], rt=[15:12], crm=[3:0], opc2=[7:5], bits[11:8]=0xF."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0xE or ((w >> 20) & 1) != 0:
        return None
    return ((w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xF, (w >> 5) & 0x7)


check("D0.branch.b", b_target(0xEA000000, 0x40000000) == 0x40000008, "B +0 -> va+8")
check("D0.branch.bl", b_target(0xEB000000, 0x40000000) == 0x40000008, "BL +0 -> va+8")
check("D0.branch.blxH", b_target(0xFB000000, 0x40000000) == 0x4000000A, "BLX H=1 adds 2, got %#x" % b_target(0xFB000000, 0x40000000))
check("D0.branch.neg", b_target(0xE3A00000, 0x40000000) is None, "mov is not a branch")
check("D0.blximm.neg", is_blx_imm(0xEBFFC410) is False, "BL word is not BLX-imm")
check("D0.movw.b34", movw_imm(0xE3003B34) == (3, 0xB34), "movw r3,#0xB34 from E3003B34")
check("D0.movt.ctrl", movw_imm(0xE3403011) == (3, 0x0011), "movt r3,#0x0011")
check("D0.movw.neg", movw_imm(0xE59F2020) is None, "ldr is not movw")
check("D0.ldrlit.up", ldr_lit(0xE59F2020, 0x400007C4) == (2, 0x400007EC), "pool above")
check("D0.ldrlit.down", ldr_lit(0xE51F2020, 0x400007C4) == (2, 0x400007AC), "pool below (U=0)")
check("D0.blxreg", blx_reg(0xE12FFF33) == 3, "blx r3")
check("D0.bxreg", bx_reg(0xE12FFF1E) == 14, "bx lr")
check("D0.cp15.tlbimva", cp15_mcr_crn_crm_opc2(0xEE083F37) == (8, 3, 7, 1), "TLBIMVA c8,c7,1 rt r3")
check("D0.cp15.bpiall", cp15_mcr_crn_crm_opc2(0xEE073FD5) == (7, 3, 5, 6), "BPIALL c7,c5,6 rt r3")
check("D0.cp15.dccmvau", cp15_mcr_crn_crm_opc2(0xEE073F3B) == (7, 3, 11, 1), "DCCMVAU c7,c11,1 rt r3")
check("D0.cp15.dccimvac.pos", cp15_mcr_crn_crm_opc2(0xEE073F2E) == (7, 3, 14, 1), "classifier sees DCCIMVAC c7,c14,1")
check("D0.cp15.dcimvac.pos", cp15_mcr_crn_crm_opc2(0xEE073F26) == (7, 3, 6, 1), "classifier sees DCIMVAC c7,c6,1")
check("D0.cp15.neg", cp15_mcr_crn_crm_opc2(0xEE123F10) is None and cp15_mcr_crn_crm_opc2(0xEE023F50) == (2, 3, 0, 2),
      "MRC word (L=1) rejected; TTBCR mcr c2,c0,2 decodes")
# cross-check branch arithmetic against the shared library decoder
check("D0.xhalf.branch", xhalf.branch_target(0xEBFFC410, 0x4000F778) == b_target(0xEBFFC410, 0x4000F778) == 0x400007C0,
      "hand decoder and xhalf agree on the boot BL")

# --------------------------------------------------------------------------
# helpers over the slices
# --------------------------------------------------------------------------
def W(s: xhalf.Slice, va: int) -> int:
    return s.read_u32(s.va_to_off(va))


def BLOB(s: xhalf.Slice) -> bytes:
    return s.read(0, s.size)


APPB = BLOB(APP)
UPDB = BLOB(UPD)
ZB = open(ZPATH, "rb").read()
SB = open(SPATH, "rb").read()


def words_of(blob: bytes) -> list[int]:
    n = len(blob) & ~3
    return list(struct.unpack("<%dI" % (n // 4), blob[:n]))


def sect_ap_name(desc: int) -> str:
    """ARMv7 short-descriptor SECTION access permissions, DDI0406C Table B3-7:
    AP[2:0] = {bit15, bit11, bit10} (non-AFE model)."""
    ap = (((desc >> 15) & 1) << 2) | ((desc >> 10) & 3)
    table = {0: "none", 1: "PL1 RW", 2: "PL1 RW + PL0 RO", 3: "PL1 RW + PL0 RW",
             4: "reserved", 5: "PL1 RO", 6: "PL1 RO + PL0 RO (deprecated)", 7: "PL1 RO + PL0 RO"}
    return table[ap]


def sect_ap_afe_name(desc: int) -> str:
    """Same descriptors under the AFE=1 model (AP[2:1] = {bit15, bit11})."""
    ap2 = (((desc >> 15) & 1) << 1) | ((desc >> 11) & 1)
    return {0: "PL1 RW", 1: "PL1 RW + PL0 RW", 2: "PL1 RO", 3: "PL1 RO + PL0 RO"}[ap2]


def largepage_ap_name(desc: int) -> str:
    """LARGE-page descriptor AP[2:0] = {bit9, bit5:4} (DDI0406C B3.7)."""
    ap = (((desc >> 9) & 1) << 2) | ((desc >> 4) & 3)
    table = {0: "none", 1: "PL1 RW", 2: "PL1 RW + PL0 RO", 3: "PL1 RW + PL0 RW",
             4: "reserved", 5: "PL1 RO", 6: "PL1 RO + PL0 RO (deprecated)", 7: "PL1 RO + PL0 RO"}
    return table[ap]


# --------------------------------------------------------------------------
# V1: descriptors + constant-address store census
# --------------------------------------------------------------------------
D = 0x0001D406
check("V1.desc.type", (D & 3) == 2, "bits[1:0]=10 -> section (not fault/page-table)")
check("V1.desc.base", (D >> 20) & 0xFFF == 0, "section base PA 0")
check("V1.desc.domain", ((D >> 5) & 0xF) == 0, "domain 0 (client with DACR=1)")
check("V1.desc.xn", ((D >> 4) & 1) == 0, "XN=0 (executable at PL1)")
check("V1.desc.ap", sect_ap_name(D) == "PL1 RO", "AP[2:0]=101 -> %s" % sect_ap_name(D))
check("V1.desc.ap_afe", sect_ap_afe_name(D) == "PL1 RO", "AFE model AP[2:1]=10 -> %s" % sect_ap_afe_name(D))
check("V1.desc.ap.ctrl_rw", sect_ap_name(0x00000406) == "PL1 RW", "control: AP=001 is PL1 RW")
check("V1.desc.ap.ctrl_res", sect_ap_name(0x00008006) == "reserved", "control: AP=100 reserved")
check("V1.lp.ap", largepage_ap_name(0x00005615) == "PL1 RO", "L2 large page 0x5615 AP[2:0]=101 -> %s" % largepage_ap_name(0x00005615))
check("V1.lp.ap.ctrl", largepage_ap_name(0x00005015) == "PL1 RW", "control: 0x5015 AP=001 is PL1 RW")
check("V1.dacr", W(UPD, 0x400006D0) == 0xE3A03001 and cp15_mcr_crn_crm_opc2(W(UPD, 0x400006D4)) == (3, 3, 0, 0),
      "UPD reset helper writes DACR=1 -> domain 0 is client (AP enforced)")

# APP map helper [0x4000186C, 0x40001898) stores L1[0] = 0x0001D406
w_ldr1 = W(APP, 0x40001870)
r1 = ldr_lit(w_ldr1, 0x40001870)
check("V1.apphelper.ldrs", r1 == (2, 0x40001898) and W(APP, 0x40001898) == 0x0001D406,
      "ldr r2,[pc,#0x20] -> pool 0x40001898 = 0x0001D406")
check("V1.apphelper.pool2", ldr_lit(W(APP, 0x40001874), 0x40001874) == (3, 0x4000189C) and W(APP, 0x4000189C) == 0x3F004000,
      "ldr r3,pool -> 0x3F004000 (L1 base)")
check("V1.apphelper.str", W(APP, 0x40001878) == 0xE5832000, "str r2,[r3] : L1[0]=0x0001D406")

# UPD map helper [0x400007C0, 0x400007E8) stores L1[0] = 0x0001D406
r2 = ldr_lit(W(UPD, 0x400007C4), 0x400007C4)
check("V1.updhelper.ldrs", r2 == (2, 0x400007EC) and W(UPD, 0x400007EC) == 0x0001D406,
      "ldr r2,[pc,#0x20] -> pool 0x400007EC = 0x0001D406")
check("V1.updhelper.pool2", ldr_lit(W(UPD, 0x400007C8), 0x400007C8) == (3, 0x400007F0) and W(UPD, 0x400007F0) == 0x3F004000,
      "ldr r3,pool -> 0x3F004000 (TTBR0 table)")
check("V1.updhelper.str", W(UPD, 0x400007CC) == 0xE5832000, "str r2,[r3] : L1[0]=0x0001D406")


def low_store_census(blob: bytes, va_base: int) -> list[tuple[int, str, int]]:
    """Constant-address store census over Capstone ARM identities with the
    validator's own abstract interpretation (independent of the investigator's
    script).  Fails closed: any instruction outside the modeled set drops all
    constants; unconditional control transfer drops all; conditional branches
    keep constants (the 0x401D5978 setter crosses a conditional branch);
    post-index writeback kills the base."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CsError
    from capstone.arm import ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC, ARM_REG_LR, ARM_CC_AL

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    md.skipdata = True
    KN: dict[int, int | None] = {}
    hits: list[tuple[int, str, int]] = []

    _CC_SUF = ("eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le")

    def kval(reg: int):
        return KN.get(reg)

    for i in md.disasm(blob, va_base):
        try:
            m = i.mnemonic
            va = i.address
            cc = i.cc
            ops = i.operands
            otext = i.op_str
        except CsError:
            continue
        if cc != ARM_CC_AL:
            for suf in _CC_SUF:
                if m.endswith(suf) and len(m) > len(suf):
                    m = m[: -len(suf)]
                    break
            conditional = True
        else:
            conditional = False
        if m in ("b", "bl", "blx", "bx", "bxj"):
            if cc == ARM_CC_AL:
                KN.clear()
            elif m in ("bl", "blx"):
                KN.pop(ARM_REG_LR, None)
            continue
        if m in ("push", "pop", "ldm", "stm", "svc"):
            KN.clear()
            continue
        if m in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrd") and ops and ops[0].type == ARM_OP_REG and ops[0].reg == ARM_REG_PC:
            KN.clear()
            continue
        if m == "mrc" and ops and ops[0].type == ARM_OP_REG:
            KN.pop(ops[0].reg, None)
            continue
        if m in ("tst", "teq", "cmp", "cmn", "nop", "hint", "dsb", "dmb", "isb"):
            continue
        if m in ("str", "strb", "strh", "strd"):
            mem = next((op.mem for op in ops if op.type == ARM_OP_MEM), None)
            if mem is not None:
                base = va + 8 if mem.base == ARM_REG_PC else kval(mem.base)
                idx = 0
                if mem.index:
                    iv = kval(mem.index)
                    idx = iv * mem.scale if iv is not None else None
                eff = (base + idx + mem.disp) & 0xFFFFFFFF if (base is not None and idx is not None) else None
                if eff is not None and eff < 0x10000:
                    hits.append((va, m, eff))
                if "!" in otext:
                    KN[mem.base] = eff
                elif "]," in otext or ("]," in otext):
                    KN.pop(mem.base, None)  # post-index: base changes underneath us
            continue
        if m in ("mov", "movw", "movt", "mvn", "lsl", "lsr", "asr", "ror", "rrx"):
            if len(ops) < 2:
                KN.clear()
                continue
            if conditional:
                KN.pop(ops[0].reg, None)  # may-or-may-not-executed write: value unknown
                continue
            src, dst = ops[1], ops[0].reg
            if src.type == ARM_OP_IMM:
                v = src.imm & 0xFFFFFFFF
                if m == "movt":
                    KN[dst] = ((kval(dst) & 0xFFFF) | (v << 16)) & 0xFFFFFFFF if kval(dst) is not None else None
                else:
                    KN[dst] = v
            elif src.type == ARM_OP_REG:
                a = kval(src.reg)
                amt = src.shift.value if src.shift.type != 0 else 0
                if len(ops) > 2 and ops[2].type == ARM_OP_IMM:
                    amt = ops[2].imm  # lsr rD, rN, #amt alias form
                if a is None:
                    KN[dst] = None
                elif src.shift.type == 0:
                    KN[dst] = a
                elif src.shift.type == 1:
                    KN[dst] = (a << amt) & 0xFFFFFFFF
                elif src.shift.type == 2:
                    KN[dst] = (a >> amt) if amt else a
                elif src.shift.type == 3:
                    KN[dst] = (((a if a < 0x80000000 else a - 0x100000000) >> amt) & 0xFFFFFFFF) if amt else a
                elif src.shift.type == 4:
                    KN[dst] = ((a >> amt) | (a << (32 - amt))) & 0xFFFFFFFF if amt else a
                else:
                    KN[dst] = None
            else:
                KN[dst] = None
            continue
        if m in ("add", "sub", "orr", "and", "eor", "bic"):
            if conditional:
                KN.pop(ops[0].reg, None)
                continue
            dst = ops[0].reg
            rn = ops[1]
            a = (va + 8 if rn.reg == ARM_REG_PC else kval(rn.reg)) if rn.type == ARM_OP_REG else rn.imm
            b = None
            if len(ops) > 2:
                op = ops[2]
                b = op.imm if op.type == ARM_OP_IMM else kval(op.reg)
                if op.type == ARM_OP_REG and op.shift.type != 0 and b is not None:
                    amt = op.shift.value
                    b = (b << amt) & 0xFFFFFFFF if op.shift.type == 1 else (b >> amt) if op.shift.type == 2 else b
            if a is not None and b is not None:
                KN[dst] = (a + b) & 0xFFFFFFFF if m == "add" else (a - b) & 0xFFFFFFFF if m == "sub" else \
                          (a | b) if m == "orr" else (a & b) if m == "and" else (a ^ b) if m == "eor" else (a & ~b) & 0xFFFFFFFF
            else:
                KN[dst] = None
            continue
        if m in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrd"):
            dst = ops[0].reg
            if conditional:
                KN.pop(dst, None)
                continue
            mem = next((op.mem for op in ops if op.type == ARM_OP_MEM), None)
            if mem is not None and mem.base == ARM_REG_PC and not mem.index:
                pool = va + 8 + mem.disp
                po = pool - va_base
                if m == "ldr" and 0 <= po <= len(blob) - 4:
                    KN[dst] = struct.unpack_from("<I", blob, po)[0]
                elif m == "ldrb" and 0 <= po < len(blob):
                    KN[dst] = blob[po]
                else:
                    KN[dst] = None
            else:
                KN[dst] = None
                if "]," in otext and mem is not None:
                    KN.pop(mem.base, None)  # post-index load changes the base
            if "!" in otext and mem is not None:
                KN.pop(mem.base, None)
            continue
        KN.clear()
    return hits


APP_HITS = low_store_census(APPB, APP.va_base)
UPD_HITS = low_store_census(UPDB, UPD.va_base)


def rot_imm(w: int) -> int | None:
    """Value of an ARM rotated immediate if `w` is a DP-immediate word, else None."""
    if ((w >> 25) & 1) != 1:
        return None
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return ((imm8 >> rot) | ((imm8 << (32 - rot)) & 0xFFFFFFFF)) & 0xFFFFFFFF if rot else imm8


# Independent reconstruction: the claimed eight PLUS one the investigator's
# census does not list -- 0x401D0168 `strne r4,[r3]` with r3 = 0x23C0
# (mov r3,#0x23C0 = E3A03D8F at 0x401D015C; conditional word store).
EXPECTED_APP = [
    (0x40081B60, 0x0), (0x40081B64, 0x4), (0x40081B6C, 0xC), (0x40081B70, 0x10),
    (0x40081B74, 0x8), (0x40081C6C, 0xC), (0x40081D08, 0x10), (0x401D5978, 0x144),
    (0x401D0168, 0x23C0),
]
check("V1.census.app.count", len(APP_HITS) == 9, "APP low-store sites = %d (independently adjudicated)" % len(APP_HITS))
check("V1.census.app.sites", sorted((v, e) for v, _, e in APP_HITS) == sorted(EXPECTED_APP),
      "sites+effs match the adjudicated nine (eight claimed + 0x401D0168 strne)")
check("V1.census.app.claimed8.present", all((v, e) in sorted((v, e) for v, _, e in APP_HITS) for v, e in EXPECTED_APP[:8]),
      "all eight investigator-listed sites reproduced")
check("V1.census.app.extra.ninth", (0x401D0168, 0x23C0) in sorted((v, e) for v, _, e in APP_HITS) and
      W(APP, 0x401D015C) == 0xE3A03D8F and rot_imm(W(APP, 0x401D015C)) == 0x23C0 and W(APP, 0x401D0168) == 0x15834000,
      "ninth site: strne r4,[r3=0x23C0] (conditional store the claimed census omits)")
check("V1.census.upd.count", UPD_HITS == [], "UPD low-store sites = %d (want 0)" % len(UPD_HITS))
# every claimed site is a zero-based store: re-derive base==0 from the raw words
# (nearest preceding MOV/MOVW-imm to the base register in each straight-line run)
STORE_BASE = {0x40081B60: 1, 0x40081B64: 1, 0x40081B6C: 1, 0x40081B70: 1, 0x40081B74: 1,
              0x40081C6C: 3, 0x40081D08: 3, 0x401D5978: 5}
SETTLER = {0x40081B60: 0x40081B58, 0x40081B64: 0x40081B58, 0x40081B6C: 0x40081B58,
           0x40081B70: 0x40081B58, 0x40081B74: 0x40081B58, 0x40081C6C: 0x40081C64,
           0x40081D08: 0x40081D00, 0x401D5978: 0x401D5950}

ok_zero = True
for site, settler in sorted(SETTLER.items()):
    w = W(APP, settler)
    is_mov_zero = (((w >> 21) & 0xF) == 0xD and rot_imm(w) == 0 and ((w >> 12) & 0xF) == STORE_BASE[site])
    ok_zero = ok_zero and is_mov_zero
check("V1.census.app.zeroed", ok_zero, "all eight bases explicitly zeroed by the preceding mov rX,#0")
# control: a synthetic low store IS detected, a non-low one is NOT (guards the detector)
CTRL_BLOB = b"".join(struct.pack("<I", w) for w in
                      [0xE3000200, 0xE3A01007, 0xE5801000])
CTRL_HITS = low_store_census(CTRL_BLOB, 0x40000000)
check("V1.census.ctrl.pos", len([h for h in CTRL_HITS if h[2] == 0x200]) == 1,
      "positive control: movw r0,#0x200 + str detected (eff 0x200)")
CTRL2_BLOB = b"".join(struct.pack("<I", w) for w in [0xE3A00000, 0xEA000000, 0xE5817000])
CTRL2_HITS = low_store_census(CTRL2_BLOB, 0x40000000)
check("V1.census.ctrl.neg", CTRL2_HITS == [], "negative control: unconditional B kills the constant")

# --------------------------------------------------------------------------
# V2: UPD first-stage boot chain (words re-decoded in the UPD slice)
# --------------------------------------------------------------------------
boot_w = W(UPD, 0x4000F778)
check("V2.boot.bl", boot_w == 0xEBFFC410 and b_target(boot_w, 0x4000F778) == 0x400007C0,
      "0x4000F778 bl -> 0x400007C0 (word %#08x)" % boot_w)
HELPER = [0x400007C0, 0x400007C4, 0x400007C8, 0x400007CC, 0x400007D0, 0x400007D4, 0x400007D8,
          0x400007DC, 0x400007E0, 0x400007E4, 0x400007E8]
HW = [W(UPD, va) for va in HELPER]
check("V2.helper.words", HW == [0xF57FF05F, 0xE59F2020, 0xE59F3020, 0xE5832000, 0xF57FF04F,
                                 0xE3A03000, 0xEE083F37, 0xEE073FD5, 0xF57FF04F, 0xF57FF06F, 0xE12FFF1E],
      "DMB, ldr, ldr, str, DSB, mov r3,#0, TLBIMVA, BPIALL, DSB, ISB, bx lr")
check("V2.helper.maint", cp15_mcr_crn_crm_opc2(HW[6]) == (8, 3, 7, 1) and cp15_mcr_crn_crm_opc2(HW[7]) == (7, 3, 5, 6),
      "TLBIMVA mcr p15,0,r3,c8,c7,#1 ; BPIALL mcr p15,0,r3,c7,c5,#6")
check("V2.helper.bxlr", bx_reg(HW[10]) == 14, "bx lr terminates the helper")
check("V2.stub.movw", movw_imm(W(UPD, 0x4001249C)) == (3, 0xB34), "movw r3,#0xB34 at 0x4001249C")
check("V2.stub.blx1", blx_reg(W(UPD, 0x400124A0)) == 3, "blx r3 at 0x400124A0")
r3 = ldr_lit(W(UPD, 0x400124B8), 0x400124B8)
check("V2.stub.ldr200", r3 == (3, 0x400124D8) and W(UPD, 0x400124D8) == 0x40000200,
      "ldr r3,[pc,#0x18] -> 0x40000200 at 0x400124B8")
check("V2.stub.blx2", blx_reg(W(UPD, 0x400124BC)) == 3, "blx r3 at 0x400124BC (into 0x40000200)")
check("V2.stub.blx3", blx_reg(W(UPD, 0x400124C0)) == 4, "blx r4 at 0x400124C0 (continuation)")

# --------------------------------------------------------------------------
# V3: caller census (APP/UPD) + the three blx 0xB34 sites
# --------------------------------------------------------------------------
def branch_and_lit_census(blob: bytes, va_base: int, targets: set[int]):
    """All direct B/BL/BLX-imm sites and LDR-literal pool references naming
    any of `targets`."""
    br_hits: dict[int, list[int]] = {t: [] for t in targets}
    lit_hits: dict[int, list[int]] = {t: [] for t in targets}
    n = len(blob) & ~3
    for idx, (w,) in enumerate(struct.iter_unpack("<I", blob[:n])):
        va = va_base + idx * 4
        tgt = b_target(w, va)
        if tgt is not None and tgt in br_hits:
            br_hits[tgt].append(va)
        lr = ldr_lit(w, va)
        if lr is not None:
            val = W_ABS(blob, va_base, lr[1])
            if val in lit_hits:
                lit_hits[val].append(va)
    return br_hits, lit_hits


def W_ABS(blob: bytes, va_base: int, va: int) -> int | None:
    po = va - va_base
    return struct.unpack_from("<I", blob, po)[0] if 0 <= po <= len(blob) - 4 else None


br, lit = branch_and_lit_census(APPB, APP.va_base, {0x4000081C, 0x40000878, 0x40000200})
check("V3.gate.callers", br[0x4000081C] == [0x40000340], "gate 0x4000081C direct callers = %s" % [hex(x) for x in br[0x4000081C]])
check("V3.gate.litrefs", lit[0x4000081C] == [], "gate 0x4000081C literal refs = none")
check("V3.snap.callers", br[0x40000878] == [0x400005E8], "snapshot 0x40000878 direct callers = %s" % [hex(x) for x in br[0x40000878]])
check("V3.snap.litrefs", lit[0x40000878] == [], "snapshot 0x40000878 literal refs = none")
check("V3.app200.callers", br[0x40000200] == [], "APP 0x40000200 has no direct in-APP caller")
check("V3.app200.litref", lit[0x40000200] == [0x401ED14C], "APP 0x40000200 literal ref = state-6 stub only")
br_u, lit_u = branch_and_lit_census(UPDB, UPD.va_base, {0x40000200, 0x4000081C})
check("V3.app200.updlit", lit_u[0x40000200] == [0x400124B8], "UPD literal ref to 0x40000200 = handoff stub")
check("V3.gateword", W(APP, 0x40000340) == 0xEB000135 and b_target(W(APP, 0x40000340), 0x40000340) == 0x4000081C,
      "0x40000340 is bl 0x4000081C (loader-entry body)")
check("V3.stubB", W(APP, 0x4000022C) == 0xEA000041 and b_target(W(APP, 0x4000022C), 0x4000022C) == 0x40000338,
      "0x4000022C b -> backdoor body 0x40000338")
# APP backdoor blx 0xB34 with provenance: ldr r3,[pc,#0x198] -> 0xB34, then only AND r1 between
check("V3.backdoor.blx", blx_reg(W(APP, 0x4000063C)) == 3, "0x4000063C blx r3")
p34 = ldr_lit(W(APP, 0x40000634), 0x40000634)
check("V3.backdoor.ldrb34", p34 == (3, 0x400007D4) and W(APP, 0x400007D4) == 0xB34, "ldr r3,[pc,#0x198] -> 0xB34")
between = W(APP, 0x40000638)
check("V3.backdoor.between", ((between >> 12) & 0xF) == 1,
      "intervening insn writes r1 only (rsb r1,r0,r2, word %#08x); r3 survives" % between)
# DMA-stub blx 0xB34
check("V3.dma.blx", blx_reg(W(APP, 0x401ED134)) == 3, "0x401ED134 blx r3")
pD = ldr_lit(W(APP, 0x401ED130), 0x401ED130)
check("V3.dma.ldrb34", pD == (3, 0x401ED16C) and W(APP, 0x401ED16C) == 0xB34, "ldr r3,[pc,#0x34] -> 0xB34")
# UPD site already covered in V2; restated for the census claim
check("V3.upd.blx", blx_reg(W(UPD, 0x400124A0)) == 3 and movw_imm(W(UPD, 0x4001249C)) == (3, 0xB34),
      "UPD 0x400124A0 blx r3 with r3=#0xB34")

# --------------------------------------------------------------------------
# V4: C' payload (mode 4) CP15 write census from the committed word list
# --------------------------------------------------------------------------
spec = importlib.util.spec_from_file_location(
    "sidc_payload_readonly", os.path.join(ROOT, "tools", "h12", "sidc-payload.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)  # module import only; no live function is called
M4 = list(mod.MR4_IMAGE_WORDS)
IMG = b"".join(struct.pack("<I", w) for w in M4)
check("V4.payload.sha", sha_bytes(IMG) == "2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337",
      "mode-4 image SHA-256 pinned")
check("V4.payload.len", len(M4) == 106, "106 words (%d B)" % (len(M4) * 4))


def mcr_crn_crm_opc2(w: int) -> tuple[int, int, int, int] | None:
    return cp15_mcr_crn_crm_opc2(w)


mcr_idx = [(i, mcr_crn_crm_opc2(w)) for i, w in enumerate(M4) if mcr_crn_crm_opc2(w) is not None]
# the payload is executed at PLACE_VA 0x40E4EF10 in layout B; indices map linearly
map_idx = [i for i, w in enumerate(M4) if w == 0xE5832000]
check("V4.payload.maps", len(map_idx) == 2, "two L1[0] stores (map + restore)")
isb_idx = [i for i, w in enumerate(M4) if w == 0xF57FF06F]
check("V4.payload.isb", len(isb_idx) == 2, "two ISB words")
first_map = map_idx[0]
first_isb = next(i for i in isb_idx if i > first_map)
read_idx = next(i for i, w in enumerate(M4) if w == 0xE4912004 and i > first_isb)
bad = [(i, t) for i, t in mcr_idx if t[0] == 7 and t[2] in (5, 6, 14)]
check("V4.payload.no_target_maint", bad == [], "no c7,c5/c7,c6/c7,c14 in the whole image")
between_mcr = [(i, t) for i, t in mcr_idx if first_isb < i <= read_idx]
check("V4.payload.no_cp15_map_read", between_mcr == [], "no CP15 write between map ISB (word %d) and read loop (word %d)" % (first_isb, read_idx))
maint = [(i, t) for i, t in mcr_idx if t[0] == 7 and t[2] == 11 and t[3] == 1]
tlb = [(i, t) for i, t in mcr_idx if t[0] == 8 and t[2] == 7 and t[3] == 1]
check("V4.payload.dccmvau", len(maint) == 2 and all(t[1] == 3 for _, t in maint),
      "2x DCCMVAU c7,c11,1, Rt=r3 (table line)")
check("V4.payload.tlbimva", len(tlb) == 2 and all(t[1] == 0 for _, t in tlb),
      "2x TLBIMVA c8,c7,1, Rt=r0 (VA 0)")
def mrc_crn_rt_crm_opc2(w: int) -> tuple[int, int, int, int] | None:
    """(crn, rt, crm, opc2) for MRC p15,* encodings (bit20=1), else None."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0xE or ((w >> 20) & 1) != 1:
        return None
    return ((w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xF, (w >> 5) & 0x7)


pre_mrc = [(i, mrc_crn_rt_crm_opc2(w)) for i, w in enumerate(M4) if mrc_crn_rt_crm_opc2(w) is not None]
pre_check = [(i, t) for i, t in pre_mrc if i < first_map]
check("V4.payload.precheck", len(pre_check) == 3 and set(t[0] for _, t in pre_check) == {2, 3},
      "only TTBR0/TTBCR/DACR pre-check reads (MRC) precede the map: %s"
      % [(i, t) for i, t in pre_check])
# keep the imported module's side effects out of the run: reload of module flags unused

# --------------------------------------------------------------------------
# V5: captured PA-0 vector table vs held images
# --------------------------------------------------------------------------
def parse_cap1(path: str) -> dict[int, int]:
    out: dict[int, int] = {}
    for line in open(path, encoding="ascii"):
        m = re.match(r"\s*(0x[0-9a-fA-F]+)\s+([0-9a-fA-F]{8})\s+([0-9a-fA-F]{8})\s+([0-9a-fA-F]{8})\s+([0-9a-fA-F]{8})\s*$", line)
        if m:
            base = int(m.group(1), 16)
            for k in range(4):
                out[base + 4 * k] = int(m.group(2 + k), 16)
    return out


def parse_cap2(path: str) -> dict[int, int]:
    out: dict[int, int] = {}
    for line in open(path, encoding="ascii"):
        for off, val in re.findall(r"([0-9a-fA-F]{4}):([0-9a-fA-F]{8})", line):
            out[int(off, 16)] = int(val, 16)
    return out


CAP1W = parse_cap1(CAP1)
CAP2W = parse_cap2(CAP2)
PA0 = [CAP1W[0x40E4EB40 + 4 * k] for k in range(11)]
EXPECT_PA0 = [0xEA00007E, 0xEA0000CD, 0xEA0000D0, 0xEA0000D7, 0xEA0000DA, 0xEA0000DD,
              0xEA0000DD, 0xE24EE004, 0xE88D4009, 0xE3A00007, 0xEA0000E1]
check("V5.cap1.words", PA0 == EXPECT_PA0, "11-word PA-0 window re-parsed from the capture")
TGTS = []
for k in (0, 1, 2, 3, 4, 5, 6, 10):
    TGTS.append(b_target(PA0[k], 4 * k))
check("V5.cap1.targets", TGTS == [0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394, 0x3B4],
      "branch targets = %s" % [hex(t) for t in TGTS])
check("V5.cap1.fiq", PA0[7:10] == [0xE24EE004, 0xE88D4009, 0xE3A00007], "inline-FIQ prologue words")
zeros1 = all(CAP1W[0x40E4EB40 + 4 * k] == 0 for k in range(11, 88))
check("V5.cap1.zeros", zeros1, "PA [0x2C,0x160) all zero (round 1)")
cov2 = sorted(CAP2W)
check("V5.cap2.zeros", len(cov2) == 264 and cov2[0] == 0x160 and cov2[-1] == 0x57C and all(CAP2W[a] == 0 for a in cov2),
      "continuation covers [0x160,0x580), all zero (%d words)" % len(cov2))

PA0_BYTES = b"".join(struct.pack("<I", w) for w in EXPECT_PA0)
PA0_TGT_BYTES = b"".join(struct.pack("<I", t) for t in [0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394, 0x3B4])
for name, blob in (("APP", APPB), ("UPD", UPDB), ("zImage", ZB), ("squashfs", SB)):
    check("V5.seq.absent." + name.lower(), PA0_BYTES not in blob, "11-word sequence absent in " + name)
    check("V5.tgt.absent." + name.lower(), PA0_TGT_BYTES not in blob, "8-target table absent in " + name)
# positive control: the search machinery finds a sequence that IS present
UPD11 = UPDB[:44]
check("V5.seq.ctrl", UPD11 in UPDB and UPD11 not in APPB, "control: UPD's own 11 words found only in UPD")
# same-shape scan: 7x B + inline-FIQ prologue (byte-anchored on the FIQ triple)
FIQ_SIG = struct.pack("<III", 0xE24EE004, 0xE88D4009, 0xE3A00007)


def shape_hits(blob: bytes) -> list[int]:
    hits = []
    start = 0
    while True:
        pos = blob.find(FIQ_SIG, start)
        if pos < 0:
            break
        if pos >= 28 and pos % 4 == 0:
            b_ok = all(blob[pos - 28 + 4 * k + 3] == 0xEA for k in range(7))
            if b_ok:
                hits.append(pos - 28)
        start = pos + 4
    return hits


check("V5.shape.app", shape_hits(APPB) == [], "0 same-shape tables in APP")
check("V5.shape.upd", shape_hits(UPDB) == [0], "exactly 1, at file offset 0")
check("V5.shape.zimage", shape_hits(ZB) == [], "0 same-shape tables in zImage")
check("V5.shape.squash", shape_hits(SB) == [], "0 same-shape tables in squashfs")
UPD_W = words_of(UPDB[:44])
UPD_TGTS = [b_target(UPD_W[k], 4 * k) for k in (0, 1, 2, 3, 4, 5, 6, 10)]
check("V5.shape.updtargets", UPD_TGTS == [0x340, 0x248, 0x258, 0x278, 0x288, 0x29C, 0x304, 0x2A0],
      "UPD table targets = %s (FIQ 0x2A0)" % [hex(t) for t in UPD_TGTS])
check("V5.shape.updfiq", UPD_W[7:10] == [0xE24EE004, 0xE88D4009, 0xE3A00007], "UPD FIQ prologue matches")

# --------------------------------------------------------------------------
# summary
# --------------------------------------------------------------------------
failed = [c for c, ok, _ in CHECKS if not ok]
print("SUMMARY: %d checks, %d failed, exit %s" % (len(CHECKS), len(failed), "0" if not failed else "1"))
sys.exit(0 if not failed else 1)
