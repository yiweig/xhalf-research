"""T-076 shared helpers: read-only APP slice access + A32 decode + operand field access.

Own tooling (no REA). Capstone is used to *enumerate*; decision-critical
operands are re-derived from the raw little-endian word by the field helpers
below, with explicit negative controls in t076_ordering.py.
"""
import hashlib
import struct
import sys

SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 14910464  # 0xE38400
VA_BASE = 0x40000000   # f = VA - VA_BASE   (PROVISIONAL T-042 link mapping)
ORIG_BASE = 0x8FE3D20  # orig(APP) = f + ORIG_BASE


def load():
    with open(SLICE, "rb") as fh:
        data = fh.read()
    if len(data) != SLICE_SIZE:
        raise SystemExit("size mismatch: %d" % len(data))
    got = hashlib.sha256(data).hexdigest()
    if got != SLICE_SHA256:
        raise SystemExit("sha256 mismatch: %s" % got)
    return data


def f(va):
    return va - VA_BASE


def va(off):
    return off + VA_BASE


def orig(va_):
    return f(va_) + ORIG_BASE


def w(data, va_):
    """32-bit little-endian instruction word at VA."""
    off = f(va_)
    if off < 0 or off + 4 > len(data):
        raise SystemExit("VA out of slice: 0x%X" % va_)
    return struct.unpack_from("<I", data, off)[0]


def hw(data, va_):
    off = f(va_)
    return struct.unpack_from("<H", data, off)[0]


def bytes_at(data, va_, n):
    off = f(va_)
    return data[off:off + n]


# ---------------------------------------------------------------- A32 fields
def is_b(w):
    """A32 B/BL: cond != 0xF, bits 27:25 == 101."""
    return ((w >> 25) & 0x7) == 0x5 and ((w >> 28) & 0xF) != 0xF


def is_bl(w):
    return is_b(w) and ((w >> 24) & 1) == 1


def is_blx(w):
    """BLX (register) = 0x012FFF30."""
    return (w & 0x0FFFFFF0) == 0x012FFF30


def is_bx(w):
    """BX/BLX register: 0x012FFF1x / 0x012FFF3x."""
    return (w & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF30)


def _single_dt_base(w):
    """Common A32 single data transfer shape: bits27-26==01, I(25)==0,
    P(24)==1, W(21)==0.  Returns (ok, U, B, L)."""
    ok = ((w >> 26) & 0x3) == 0x1 and ((w >> 25) & 1) == 0 and \
         ((w >> 24) & 1) == 1 and ((w >> 21) & 1) == 0
    return ok, (w >> 23) & 1, (w >> 22) & 1, (w >> 20) & 1


def is_ldr_lit(w):
    """LDR (literal): cond, 01, I=0, P=1, U=1, B=0, W=0, L=1, Rn=1111."""
    ok, u, b, l = _single_dt_base(w)
    return ok and u == 1 and b == 0 and l == 1 and ((w >> 16) & 0xF) == 0xF


def ldr_lit_target(w, pc):
    """PC for LDR literal = instruction address + 8. Offset is U-signed 12-bit."""
    imm = w & 0xFFF
    if (w >> 23) & 1:
        return pc + 8 + imm
    return pc + 8 - imm


def is_ldr_imm(w):
    ok, u, b, l = _single_dt_base(w)
    return ok and l == 1 and b == 0 and ((w >> 16) & 0xF) != 0xF


def is_ldrb_imm(w):
    ok, u, b, l = _single_dt_base(w)
    return ok and l == 1 and b == 1 and ((w >> 16) & 0xF) != 0xF


def ldr_imm_fields(w):
    """(Rt, Rn, offset, U, B) for LDR/STR immediate. B selects byte."""
    rt = (w >> 12) & 0xF
    rn = (w >> 16) & 0xF
    off = w & 0xFFF
    u = (w >> 23) & 1
    b = (w >> 22) & 1
    return rt, rn, off, u, b


def is_str_imm(w):
    ok, u, b, l = _single_dt_base(w)
    return ok and l == 0 and b == 0 and ((w >> 16) & 0xF) != 0xF


def is_strb_imm(w):
    ok, u, b, l = _single_dt_base(w)
    return ok and l == 0 and b == 1 and ((w >> 16) & 0xF) != 0xF


def is_strh_imm(w):
    """STRH (immediate): cond 000 P U I W L Rn Rt imm4H 1011 imm4L.
    For extra load/store, I(22)==1 means IMMEDIATE (opposite polarity to
    single data transfer).  bits 7-4 == 1011, bits 6-5 == 01 -> unsigned half."""
    return ((w >> 25) & 0x7) == 0x0 and ((w >> 24) & 1) == 1 and \
           ((w >> 21) & 1) == 0 and ((w >> 20) & 1) == 0 and \
           ((w >> 4) & 0xF) == 0xB and ((w >> 5) & 0x3) == 0x1 and \
           ((w >> 22) & 1) == 1 and ((w >> 16) & 0xF) != 0xF


def strh_fields(w):
    rt = (w >> 12) & 0xF
    rn = (w >> 16) & 0xF
    off = ((w >> 4) & 0xF0) | (w & 0xF)
    u = (w >> 23) & 1
    return rt, rn, off, u


def is_ldrh_imm(w):
    return ((w >> 25) & 0x7) == 0x0 and ((w >> 24) & 1) == 1 and \
           ((w >> 21) & 1) == 0 and ((w >> 20) & 1) == 1 and \
           ((w >> 4) & 0xF) == 0xB and ((w >> 5) & 0x3) == 0x1 and \
           ((w >> 22) & 1) == 1 and ((w >> 16) & 0xF) != 0xF


def mov_imm(w):
    """Return immediate if this is MOV/MOVS immediate (cond 0011101 0 ...).
    Handles the 8-bit rotated immediate. Returns None otherwise."""
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    val = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot:
        val = ((val >> rot) | (val << (32 - rot))) & 0xFFFFFFFF
    return val


def mov_reg(w):
    """MOV register: (Rd, Rm) or None."""
    if (w & 0x0FFFFFFF) == 0x01A00000 + 0:  # placeholder
        pass
    if (w & 0x0FE0FFF0) == 0x01A00000:
        return (w >> 12) & 0xF, w & 0xF
    return None


def b_target(w, pc):
    """Sign-extended 24-bit branch target relative to pc+8."""
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (pc + 8 + (imm << 2)) & 0xFFFFFFFF


def swi_imm(w):
    return w & 0xFFFFFF


def blx_target_imm(w, pc):
    """BLX (immediate) A2: cond 101 H imm24 -> target, and it switches to Thumb.
    We only *report* it; this slice is analysed as A32 unless proven otherwise."""
    if ((w >> 25) & 0x7) != 0x5 or ((w >> 28) & 0xF) == 0xF:
        return None
    h = (w >> 24) & 1
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (pc + 8 + (imm << 2) + (h << 1)) & 0xFFFFFFFF


def is_push(w):
    return (w & 0xFFFF0000) == 0xE92D0000


def is_pop(w):
    return (w & 0xFFFF0000) == 0xE8BD0000


def reglist_low(w):
    """16-bit register list (R0-R15) from a push/pop/LDM/STM word."""
    return [i for i in range(16) if (w >> i) & 1]


# ---------------------------------------------------------------- disassembly
def dis(data, start_va, count, arch=None):
    """Capstone enumeration. Returns list of (va, size, mnemonic, op_str)."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = False
    code = bytes_at(data, start_va, count * 4)
    out = []
    for ins in md.disasm(code, start_va):
        out.append((ins.address, ins.size, ins.mnemonic, ins.op_str))
    return out


def dump(data, start_va, end_va):
    """Dump [start_va, end_va) aligned 4, printing words + disasm."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    code = bytes_at(data, start_va, end_va - start_va)
    rows = []
    for ins in md.disasm(code, start_va):
        rows.append((ins.address, w(data, ins.address), ins.mnemonic, ins.op_str))
    return rows


if __name__ == "__main__":
    d = load()
    print("slice ok, sha256 verified, %d bytes" % len(d))
    print("sample 0x401BA0AC:", hex(w(d, 0x401BA0AC)))

    # ---- decoder self-tests over independently-known words (negative controls)
    assert is_ldr_lit(0xE59F3098), "0x401BA0AC ldr r3,=... must be LDR literal"
    assert ldr_lit_target(0xE59F3098, 0x401BA0AC) == 0x401BA14C
    assert not is_ldr_lit(0xE5850028), "str must not be LDR literal"
    assert is_str_imm(0xE5850028) and not is_strb_imm(0xE5850028)
    assert ldr_imm_fields(0xE5850028) == (0, 5, 0x28, 1, 0)
    assert is_strb_imm(0xE5C34090), "0x401BA358 strb r4,[r3,#0x90]"
    assert ldr_imm_fields(0xE5C34090) == (4, 3, 0x90, 1, 1)
    assert is_strh_imm(0xE1C030B0), "0x401B9F30 strh r3,[r0]"
    assert strh_fields(0xE1C030B0) == (3, 0, 0x0, 1)
    assert not is_str_imm(0xE593302C), "ldr r3,[r3,#0x2c] is not a store"
    assert mov_imm(0xE3A0300A) == 10 and mov_imm(0xE3A03009) == 9
    assert mov_imm(0xE3A03009) != mov_imm(0xE3A03006)
    assert b_target(0xEBFFFF53, 0x401BA2DC) == 0x401BA030
    assert is_bl(0xEBFFFF53) and is_b(0xEAFFFFF7) and not is_bl(0xEAFFFFF7)
    assert b_target(0xEAFFFFF7, 0x401BA2E8) == 0x401BA2CC
    print("decoder self-tests: PASS")

