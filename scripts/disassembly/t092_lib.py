#!/usr/bin/env python3
"""T-092 shared helpers: raw-word access to the 2.00 APP slice + minimal A32 decoders.

Read-only.  Opens the approved slice `rb`, verifies size and SHA-256, and exposes
word/byte access plus hand decoders used by t092_*.py.  Each decoder is checked
against the raw word in the task harness (t092_verify.py); Capstone is used only
to print, never to decide.
"""
import hashlib
import struct
import sys

APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400
BASE = 0x40000000
ORIG_BIAS = 0x8FE3D20


def load():
    with open(APP, "rb") as f:
        data = f.read()
    if len(data) != APP_SIZE:
        sys.exit("size mismatch %d" % len(data))
    if hashlib.sha256(data).hexdigest() != APP_SHA:
        sys.exit("sha256 mismatch")
    return data


def va2f(va):
    return va - BASE


def f2va(f):
    return f + BASE


def orig(va):
    return va2f(va) + ORIG_BIAS


def word(data, va):
    f = va2f(va)
    if f < 0 or f + 4 > len(data):
        raise IndexError(hex(va))
    return struct.unpack_from("<I", data, f)[0]


def u16(data, va):
    return struct.unpack_from("<H", data, va2f(va))[0]


def u8(data, va):
    return data[va2f(va)]


def u32_at_va(data, va):
    """Value stored at a VA (i.e. the literal-pool slot's contents)."""
    return word(data, va)


def lit(data, va):
    """Resolve `ldr rd,=imm` style literal: word at instruction's PC+8+imm12."""
    w = word(data, va)
    imm = w & 0xFFF
    up = (w >> 23) & 1
    base = va + 8
    return word(data, base + imm if up else base - imm)


def is_ldr_lit(w):
    # cond != 0xF, bits[27:20] = 0101 P U 0 1 (P=1, B=0, W=0, L=1, Rn=1111)
    return (
        ((w >> 28) & 0xF) != 0xF
        and ((w >> 20) & 0xFF) in (0x59, 0x51)
        and ((w >> 16) & 0xF) == 0xF
    )


def ldr_lit_target(w, va):
    imm = w & 0xFFF
    up = (w >> 23) & 1
    return va + 8 + (imm if up else -imm)


def is_bl(w):
    return ((w >> 28) & 0xF) == 0xE and ((w >> 25) & 0x7) == 0x5 and ((w >> 24) & 1) == 1


def bl_target(w, va):
    off = w & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return (va + 8 + (off << 2)) & 0xFFFFFFFF


def is_b(w):
    return ((w >> 28) & 0xF) == 0xE and ((w >> 25) & 0x7) == 0x5 and ((w >> 24) & 1) == 0


def b_target(w, va):
    off = w & 0xFFFFFF
    if off & 0x800000:
        off -= 0x1000000
    return (va + 8 + (off << 2)) & 0xFFFFFFFF


def is_blx_reg(w):
    return w & 0x0FFFFFF0 == 0x012FFF30


def is_mov_imm(w):
    # cond 00 1 1101 Rd 0000 imm12  -> opcode bits 24:21 == 0b1101, Rn == 0
    return (
        ((w >> 28) & 0xF) != 0xF
        and ((w >> 25) & 0x7) == 1
        and ((w >> 21) & 0xF) == 0xD
        and ((w >> 16) & 0xF) == 0
    )


def mov_imm_val(w):
    rd = (w >> 12) & 0xF
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    v = (((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF) if rot else imm8
    return rd, v


def is_mov_reg(w):
    return w & 0x0FFFFFF0 == 0x01A00000 or (w & 0x0FEFFFFF == 0x01A00000)


def is_strb_imm(w):
    # cond 01 0 P U 1 W 0 Rn Rd imm12 ; bit 22 (B) = 1
    return ((w >> 28) & 0xF) != 0xF and ((w >> 26) & 1) == 1 and ((w >> 22) & 1) == 1 and ((w >> 25) & 1) == 0 and ((w >> 20) & 1) == 0


def is_str_imm(w):
    return ((w >> 28) & 0xF) != 0xF and ((w >> 26) & 1) == 1 and ((w >> 22) & 1) == 0 and ((w >> 25) & 1) == 0 and ((w >> 20) & 1) == 0


def is_ldr_imm(w):
    return ((w >> 28) & 0xF) != 0xF and ((w >> 26) & 1) == 1 and ((w >> 22) & 1) == 0 and ((w >> 25) & 1) == 0 and ((w >> 20) & 1) == 1


def mem_imm(w):
    """(Rn, Rd, imm, up, pre) for single-dataproc imm offset forms."""
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    imm = w & 0xFFF
    up = (w >> 23) & 1
    pre = (w >> 24) & 1
    return rn, rd, (imm if up else -imm), up, pre


def is_cmp_imm(w):
    return (
        ((w >> 28) & 0xF) != 0xF
        and ((w >> 25) & 0x7) == 1
        and ((w >> 21) & 0xF) == 0xA
        and ((w >> 16) & 0xF) == ((w >> 12) & 0xF)
    )


if __name__ == "__main__":
    d = load()
    print("loaded %d bytes, sha ok" % len(d))
    print("word@0x401E1280 = %08X" % word(d, 0x401E1280))
