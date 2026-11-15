#!/usr/bin/env python3
"""T-098 shared helpers: raw-byte access + A32 decoders + a small xref engine.

Read-only. Never writes firmware. Provenance is asserted on load.

Mapping (PROVISIONAL link address; no physical claim):
    f       = VA - 0x40000000            (slice-relative offset)
    orig(A) = f + 0x8FE3D20              (byte offset in firmware/original/2.00/FPUPDATE.DAT)
"""
import hashlib
import struct
import sys

APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_BASE = 0x40000000
ORIG_APP = 0x8FE3D20

FAIL = 0


def load(path=APP, sha=APP_SHA):
    data = open(path, "rb").read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        raise SystemExit("SHA-256 MISMATCH: %s != %s" % (got, sha))
    return data


def w(buf, va):
    return struct.unpack_from("<I", buf, va - APP_BASE)[0]


def h(buf, va):
    return struct.unpack_from("<H", buf, va - APP_BASE)[0]


def b(buf, va):
    return buf[va - APP_BASE]


def u32(buf, va):
    return w(buf, va)


def f_of(va):
    return va - APP_BASE


def orig_of(va):
    return va - APP_BASE + ORIG_APP


# ---------------------------------------------------------------- decoding ----
def ror32(v, n):
    n &= 31
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF if n else v


def is_branch_imm(x):
    """B / BL / BLX(imm): bits 27:25 == 101b."""
    return (x >> 25) & 7 == 5


def branch_target(va, x):
    """Return concrete target for B/BL/BLX(imm), else None. Handles cond=0xF."""
    if not is_branch_imm(x):
        return None
    cond = x >> 28
    h = (x >> 24) & 1
    imm24 = x & 0xFFFFFF
    if cond == 0xF:
        # BLX(imm): H bit is bit24 too; target = align(pc,4) + (imm24<<2) + h*2
        off = (imm24 << 2) + (h << 1)
        tgt = (va + 8) & ~3
        return (tgt + off) & 0xFFFFFFFF
    off = imm24 << 2
    if off & 0x02000000:
        off -= 0x04000000
    return (va + 8 + off) & 0xFFFFFFFF


def is_bl(x):
    return ((x >> 25) & 7) == 5 and ((x >> 28) != 0xF) and (((x >> 24) & 1) == 1)


def is_b(x):
    return ((x >> 25) & 7) == 5 and ((x >> 28) != 0xF) and (((x >> 24) & 1) == 0)


def is_cond_b(x):
    return ((x >> 25) & 7) == 5 and ((x >> 28) not in (0xE, 0xF))


def is_ldr_literal(x):
    """LDR Rt,[pc,#imm12] : cond!=1111, 01 0 P=1 U=1 B=0 W=0 L=1, Rn=1111."""
    if (x >> 28) == 0xF:
        return False
    if ((x >> 26) & 3) != 1:
        return False
    if ((x >> 25) & 1) != 0:
        return False
    if ((x >> 24) & 1) != 1:  # P
        return False
    if ((x >> 23) & 1) != 1:  # U
        return False
    if ((x >> 22) & 1) != 0:  # B
        return False
    if ((x >> 21) & 1) != 0:  # W
        return False
    if ((x >> 20) & 1) != 1:  # L
        return False
    return ((x >> 16) & 0xF) == 0xF


def ldr_literal_target(va, x):
    off = x & 0xFFF
    if not (x >> 23) & 1:
        off = -off
    return (va + 8 + off) & 0xFFFFFFFF


def is_ldr_str_imm(x):
    """single data transfer, immediate offset, Rn != PC."""
    if (x >> 28) == 0xF:
        return False
    if ((x >> 26) & 3) != 1:
        return False
    if ((x >> 25) & 1) != 0:
        return False
    return ((x >> 16) & 0xF) != 0xF


def ls_imm(x):
    """decode (Rn, Rd, imm, load, byte, up, pre) for LDR/STR imm."""
    rn = (x >> 16) & 0xF
    rd = (x >> 12) & 0xF
    imm = x & 0xFFF
    load = (x >> 20) & 1
    byte = ((x >> 22) & 1) if ((x >> 26) & 3) == 1 else 0
    up = (x >> 23) & 1
    pre = (x >> 24) & 1
    return rn, rd, imm, load, byte, up, pre


def is_dp_imm(x):
    """data-processing immediate: bits 27:26 == 00 (and not a branch/misc)."""
    if (x >> 28) == 0xF:
        return False
    return ((x >> 26) & 3) == 0


def mov_imm(x):
    """MOV Rd,#imm (rotated). returns (rd, value) or None."""
    if not is_dp_imm(x):
        return None
    if ((x >> 25) & 1) != 1:
        return None
    if ((x >> 21) & 0xF) != 0x0D:  # opcode 1101 = MOV
        return None
    rd = (x >> 12) & 0xF
    imm8 = x & 0xFF
    rot = ((x >> 8) & 0xF) * 2
    return rd, ror32(imm8, rot)


def add_sub_imm(x):
    """ADD/SUB Rd,Rn,#imm -> (rd,rn,imm,sign) or None."""
    if not is_dp_imm(x):
        return None
    if ((x >> 25) & 1) != 1:
        return None
    op = (x >> 21) & 0xF
    if op not in (0x4, 0x2):  # ADD=0100, SUB=0010 (with S=0)
        return None
    rn = (x >> 16) & 0xF
    rd = (x >> 12) & 0xF
    imm = x & 0xFFF
    rot = ((x >> 8) & 0xF) * 2
    val = ror32(imm, rot)
    return rd, rn, val, (1 if op == 0x4 else -1)


def cmp_imm(x):
    if not is_dp_imm(x):
        return None
    if ((x >> 25) & 1) != 1:
        return None
    if ((x >> 21) & 0xF) != 0xA:  # CMP
        return None
    rn = (x >> 16) & 0xF
    imm = x & 0xFF
    rot = ((x >> 8) & 0xF) * 2
    return rn, ror32(imm, rot)


def cp15(x):
    """MCR/MRC p15 -> (Rt, CRn, CRm, opc1, opc2, is_mrc) else None."""
    if (x & 0x0F000010) != 0x0E000010:
        return None
    if ((x >> 8) & 0xF) != 0xF:
        return None
    if ((x >> 24) & 0xF) != 0xE:
        return None
    rt = (x >> 12) & 0xF
    crn = (x >> 16) & 0xF
    crm = x & 0xF
    opc1 = (x >> 21) & 7
    opc2 = (x >> 5) & 7
    is_mrc = (x >> 20) & 1
    return rt, crn, crm, opc1, opc2, is_mrc


# ---------------------------------------------------------------- searching ---
def scan_literal_refs(buf, value, lo=0x40000000, hi=None):
    """All LDR-literal sites whose pool word == value. Returns [(site, slot)]."""
    if hi is None:
        hi = APP_BASE + len(buf)
    out = []
    for va in range(lo, hi - 3, 4):
        x = w(buf, va)
        if not is_ldr_literal(x):
            continue
        slot = ldr_literal_target(va, x) & ~3
        if not (APP_BASE <= slot <= APP_BASE + len(buf) - 4):
            continue
        if w(buf, slot) == value:
            out.append((va, slot))
    return out


def scan_code_refs(buf, target, lo=0x40000000, hi=None):
    """All B/BL/BLX(imm) sites whose target == target."""
    if hi is None:
        hi = APP_BASE + len(buf)
    out = []
    for va in range(lo, hi - 3, 4):
        x = w(buf, va)
        t = branch_target(va, x)
        if t == target:
            out.append(va)
    return out


def scan_all_branch_sites(buf, lo, hi):
    """Yield (va, word, target) for every B/BL/BLX(imm) in [lo,hi)."""
    for va in range(lo, hi - 3, 4):
        x = w(buf, va)
        t = branch_target(va, x)
        if t is not None:
            yield va, x, t


def reg_defined_by(x):
    """Return Rd if this word writes Rd (conservative, common forms), else None."""
    if (x >> 28) == 0xF:
        # BLX imm: writes lr
        return 14 if is_branch_imm(x) and ((x >> 24) & 1) else None
    if ((x >> 26) & 3) == 1:  # data processing / single transfer
        return (x >> 12) & 0xF
    if ((x >> 25) & 7) == 0:  # data processing reg
        return (x >> 12) & 0xF
    return None


# ---------------------------------------------------------------- printing ----
def dis(buf, lo, hi, mark=()):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = False
    marks = set(mark)
    for ins in md.disasm(bytes(buf[f_of(lo):f_of(hi)]), lo):
        m = "*" if ins.address in marks else " "
        print("%s%08X  %08X  %-8s %s %s" % (
            m, ins.address, w(buf, ins.address), ins.mnemonic, ins.op_str, ""))


def check(name, cond, detail=""):
    global FAIL
    if cond:
        print("[PASS] %s %s" % (name, detail))
    else:
        FAIL += 1
        print("[FAIL] %s %s" % (name, detail))
    return cond


def self_test():
    buf = load()
    # decoders vs known words from validated prior work
    check("st_literal_0x4005689C", is_ldr_literal(0xE59F320C) and
          ldr_literal_target(0x4005689C, 0xE59F320C) == 0x40056AB0, hex(w(buf, 0x40056AB0)))
    check("st_branch_EA0000CE", branch_target(0x40000000, 0xEA0000CE) == 0x40000340)
    check("st_blx_EB01C06F", branch_target(0x4031D50C, 0xEB01C06F) == 0x4038D6D0)
    check("st_bl_EBF8B223", branch_target(0x4038D738, 0xEBF8B223) == 0x401B9FCC)
    check("st_movimm_E3A00004", mov_imm(0xE3A00004) == (0, 4))
    check("st_movimm_E3A00201", mov_imm(0xE3A00201) == (0, 0x10000000))
    check("st_movimm_E3A01101", mov_imm(0xE3A01101) == (1, 0x40000000))
    check("st_cmp_E35100FD", cmp_imm(0xE35100FD) == (1, 0xFD))
    check("st_cmp_E3580000", cmp_imm(0xE3580000) == (8, 0))
    check("st_blx_imm_FB000001", branch_target(0x405C88C0, 0xFB000001) == 0x405C88CE)
    check("st_cp15_EE070F36", cp15(0xEE070F36) == (0, 7, 6, 0, 1, 0))
    check("st_cp15_EE100FB0", cp15(0xEE100FB0) == (0, 0, 0, 0, 5, 1))
    check("st_state_slot_exists", w(buf, 0x40D79B21 - (0x40D79B21 % 4)) is not None)
    check("st_mode_map", bytes(buf[f_of(0x40B74837):f_of(0x40B74837) + 7]) ==
          bytes([0xFF, 3, 1, 2, 0, 1, 4]))
    check("st_ep_dispatch_pool", w(buf, 0x401E0FE8) == 0x40056AC0 and
          w(buf, 0x401E0FEC) == 0x40056798)


if __name__ == "__main__":
    self_test()
    print("\n%d failure(s)" % FAIL)
    sys.exit(1 if FAIL else 0)
