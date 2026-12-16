#!/usr/bin/env python3
"""T-437 validation V1: decoder-independent CP15 census (owner rule).

Own ARMv7 MCR/MRC decoder from the Reference Manual field layout:
  cond[31:28] | 1110[27:24] | opc1[23:21] | L[20] | CRn[19:16] |
  Rt[15:12] | cp[11:8] | opc2[7:5] | 1[4] | CRm[3:0]
Names CP15 tuples per ARM DDI (Cortex-A7 TRM / ARMv7-M):
  DCCMVAU   MCR p15,0,Rt,c7,c11,1 -> (opc1=0,CRn=7,CRm=11,opc2=1)
  DSB       MCR p15,0,Rt,c7,c10,4 -> (0,7,10,4)
  TLBIMVA   MCR p15,0,Rt,c8,c7,1  -> (0,8,7,1)
  ISB       MCR p15,0,Rt,c7,c5,4  -> (0,7,5,4)
  ICIALLUIS MCR p15,0,Rt,c7,c1,0  -> (0,7,1,0)
  DCCIMVAC  MCR p15,0,Rt,c7,c14,1 -> (0,7,14,1)
This file implements ONLY the census + literal/branch/adr decoders;
emulation lives in t437-validate.py. All field extractions below are
hand-written from the bit layout; capstone is used only as a second
decoder cross-check, never as the name source.
"""
import struct

CODE_VA = 0x40E4EF10


def decode_mcr_mrc(w):
    """Decode a word as MCR/MRC candidate. Returns dict or None.
    Valid iff cond==0xE, [27:24]==0xE, cp==15, bit4==1.
    L==0 -> MCR, L==1 -> MRC (the ARM discriminator; NOT bit4)."""
    if ((w >> 28) & 0xF) != 0xE:
        return None
    if ((w >> 24) & 0xF) != 0xE:
        return None
    if ((w >> 8) & 0xF) != 15:
        return None
    if ((w >> 4) & 1) != 1:
        return None
    return {
        "opc1": (w >> 21) & 0x7,
        "L": (w >> 20) & 0x1,
        "CRn": (w >> 16) & 0xF,
        "Rt": (w >> 12) & 0xF,
        "cp": (w >> 8) & 0xF,
        "opc2": (w >> 5) & 0x7,
        "CRm": w & 0xF,
    }


NAMES = {
    (0, 7, 11, 1): "DCCMVAU",
    (0, 7, 10, 4): "DSB",
    (0, 8, 7, 1): "TLBIMVA",
    (0, 7, 5, 4): "ISB",
    (0, 7, 1, 0): "ICIALLUIS",
    (0, 7, 14, 1): "DCCIMVAC",
}


def census_own(code):
    """Enumerate every MCR/MRC word in code, word-aligned, in offset order.
    Returns list of dicts {off, word, fields, name, kind}."""
    out = []
    for off in range(0, len(code) - 3, 4):
        w = struct.unpack_from("<I", code, off)[0]
        f = decode_mcr_mrc(w)
        if f is not None:
            key = (f["opc1"], f["CRn"], f["CRm"], f["opc2"])
            kind = "MRC" if f["L"] == 1 else "MCR"
            name = NAMES.get(key, "UNKNOWN") if kind == "MCR" else "MRC?"
            out.append({"off": off, "word": w, "fields": f, "name": name, "kind": kind})
    return out


def decode_branch(addr, w):
    """B/BL target per ARM: sign-extend imm24, <<2, + (addr+8)."""
    imm24 = w & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    return (addr + 8 + (imm24 << 2)) & 0xFFFFFFFF


def decode_ldr_literal(addr, w):
    """LDR Rt,[pc,#imm] literal EA = (addr+8) +/- imm12. Returns
    (Rd, ea, imm, U) or None if not an LDR-literal word."""
    if ((w >> 28) & 0xF) != 0xE:
        return None
    if ((w >> 26) & 0x3) != 0b01:  # single data transfer
        return None
    if ((w >> 16) & 0xF) != 15:  # Rn != pc
        return None
    if ((w >> 20) & 0x1) != 1:  # L != 1 (not load)
        return None
    if ((w >> 22) & 0x1) != 0:  # B != 0 (not byte)
        return None
    U = (w >> 23) & 0x1
    imm = w & 0xFFF
    ea = (addr + 8 + (imm if U == 1 else -imm)) & 0xFFFFFFFF
    Rd = (w >> 12) & 0xF
    return (Rd, ea, imm, U)


def decode_adr_add_lr_pc(w):
    """Recognise ADD lr,pc,#imm (the ADR encoding). Returns imm or None.
    Encoding: cond 0010100 0 Rn=15 Rd=14 imm12 (DP-imm ADD, S=0)."""
    if ((w >> 28) & 0xF) != 0xE:
        return None
    if ((w >> 26) & 0x3) != 0b00:
        return None
    if ((w >> 25) & 0x1) != 1:  # not imm
        return None
    if ((w >> 21) & 0xF) != 0b0100:  # ADD
        return None
    if ((w >> 20) & 0x1) != 0:  # S must be 0
        return None
    if ((w >> 16) & 0xF) != 15:
        return None
    if ((w >> 12) & 0xF) != 14:
        return None
    # imm12 = rot:imm8; for #0 rot=0,imm8=0
    rot = ((w >> 8) & 0xF) * 2
    imm8 = w & 0xFF
    # rotate right imm8 by rot
    if rot == 0:
        val = imm8
    else:
        val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF
    return val


def decode_bx(w):
    """BX Rm: cond 00010010 11111111 1111 0001 Rm. Returns Rm or None."""
    if (w & 0x0FFFFFF0) == 0x012FFF10:
        return w & 0xF
    return None
