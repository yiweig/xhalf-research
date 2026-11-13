#!/usr/bin/env python3
"""T-054 helpers: hash-verified read-only access + independent A32 field decoders.

Scope: the two approved 2.00 slices only, read-only. No extraction, no execution.
Every decoder here is written from the ARM encoding layout, not from a disassembler's
mnemonic text.  Capstone is used elsewhere only as a second opinion.
"""
import hashlib
import os
import struct

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
APP_PATH = os.path.join(REPO_ROOT, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
UPD_PATH = os.path.join(REPO_ROOT, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"

# Provisional link mapping used throughout T-051/T-052; physical placement UNKNOWN.
APP_BASE = 0x40000000
APP_ORIG = 0x8FE3D20
UPD_BASE = 0x40000000
UPD_ORIG = 0x00000200


class Check:
    def __init__(self, name):
        self.name = name
        self.n = 0
        self.fail = 0

    def eq(self, label, got, want):
        self.n += 1
        if got != want:
            self.fail += 1
            print(f"FAIL [{self.name}] {label}: got {got!r} want {want!r}")
        return got == want

    def ok(self, label, cond, detail=""):
        self.n += 1
        if not cond:
            self.fail += 1
            print(f"FAIL [{self.name}] {label} {detail}")
        return bool(cond)

    def done(self):
        print(f"[{self.name}] {self.n - self.fail}/{self.n} checks passed, {self.fail} failures")
        return 0 if self.fail == 0 else 1


def load(path, want_sha):
    with open(path, "rb") as fh:
        data = fh.read()
    got = hashlib.sha256(data).hexdigest()
    if got != want_sha:
        raise SystemExit(f"hash mismatch for {path}: {got} != {want_sha}")
    return data


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def u8(data, off):
    return data[off]


def cstr(data, va, base=APP_BASE, maxlen=200):
    off = va - base
    if off < 0 or off >= len(data):
        return None
    raw = data[off:off + maxlen].split(b"\x00")[0]
    return raw.decode("ascii", "replace")


# ---------------------------------------------------------------- A32 decoders
def cond(w):
    return (w >> 28) & 0xF


def is_branch(w):
    return ((w >> 25) & 7) == 5


def branch(w, addr):
    """Return ('B'|'BL'|'BLX', target) or None.

    Layout bits: [31:28]=cond, [27:25]=101, [24]=L (B/BL) or H (BLX-imm),
    [23:0]=signed imm24.  BLX(imm) target = PC + (imm24<<2) + (H<<1);
    the H<<1 term is the defect that T-051 documented in the t044/t045 decoders.
    """
    if not is_branch(w):
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    pc = addr + 8
    if cond(w) == 0xF:
        h = (w >> 24) & 1
        return ("BLX", (pc + (imm << 2) + (h << 1)) & 0xFFFFFFFF)
    return ("BL" if (w >> 24) & 1 else "B", (pc + (imm << 2)) & 0xFFFFFFFF)


def ldr_literal(w, addr):
    """Return (Rt, literal_address) for LDR Rt,[pc,#imm] (any cond), else None.

    Layout: [27:26]=01, [25]=I=0 (immediate), [24]=P=1, [23]=U=1, [22]=B=0,
    [21]=W=0, [20]=L=1, [19:16]=Rn=1111, [15:12]=Rt, [11:0]=imm12 added to
    PC (addr+8).  So bits[23:20] must be 1001b.
    """
    if ((w >> 26) & 3) != 1:
        return None
    if ((w >> 25) & 1) != 0:
        return None
    if ((w >> 20) & 0xF) != 0x9:  # P=1,U=1,B=0,W=0,L=1
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    rt = (w >> 12) & 0xF
    imm = w & 0xFFF
    return rt, (addr + 8 + imm) & 0xFFFFFFFF


def ldr_imm_offset(w):
    """Return (Rt, Rn, imm12) for LDR Rt,[Rn,#imm12] (P=1,U=1,W=0,B=0), else None."""
    if ((w >> 26) & 3) != 1:
        return None
    if ((w >> 25) & 1) != 0:
        return None
    if ((w >> 24) & 1) != 1:   # P
        return None
    if ((w >> 23) & 1) != 1:   # U
        return None
    if ((w >> 21) & 1) != 0:   # W
        return None
    if ((w >> 20) & 1) != 1:   # L
        return None
    return (w >> 12) & 0xF, (w >> 16) & 0xF, w & 0xFFF


def _mov_imm16(w):
    """Decode MOVW/MOVT fields.  Return (kind, imm16) or None.

    ARM (A32) layout: [27:24]=0011, [23:20]=0000 (MOVW) / 0100 (MOVT),
    imm16 = imm4[19:16]:imm12[11:0]  (a plain 4+12 concatenation, NOT the
    modified-immediate imm3:imm8 split).
    cond==0xF is the unconditional encoding space and is excluded.
    """
    if cond(w) == 0xF:
        return None
    if ((w >> 24) & 0xF) != 0x3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    return ("MOVW" if op == 0 else "MOVT", imm16)


def movw_imm(w):
    r = _mov_imm16(w)
    return r[1] if r and r[0] == "MOVW" else None


def movt_imm(w):
    r = _mov_imm16(w)
    return r[1] if r and r[0] == "MOVT" else None


def cp15(w):
    """Decode MCR/MRC fields.  Return dict or None.

    Layout: [31:28]=cond, [27:24]=1110, [23:21]=opc1, [20]=L (1=MRC,0=MCR),
    [19:16]=CRn, [15:12]=Rt, [11:8]=coproc, [7:5]=opc2, [4]=1, [3:0]=CRm.
    A register-name gloss is NOT returned: the caller asserts opc1/CRn/CRm/opc2.
    """
    if ((w >> 24) & 0xF) != 0xE:
        return None
    if ((w >> 4) & 1) != 1:
        return None
    return {
        "cond": cond(w),
        "opc1": (w >> 21) & 7,
        "L": (w >> 20) & 1,
        "CRn": (w >> 16) & 0xF,
        "Rt": (w >> 12) & 0xF,
        "coproc": (w >> 8) & 0xF,
        "opc2": (w >> 5) & 7,
        "CRm": w & 0xF,
    }


def self_test(chk):
    """Control words with known, independently derivable results."""
    # Reset vector word EA0003AE at 0x40000000 must branch to 0x40000EC0.
    chk.eq("control B reset->0x40000EC0", branch(0xEA0003AE, 0x40000000),
           ("B", 0x40000EC0))
    # T-051's BLX(imm) H=1 control word FBFBFBFF at 0x402A49D0 -> 0x401A39D6
    # (naive decoder without H<<1 gives ...D4).
    chk.eq("control BLX H=1 ->0x401A39D6", branch(0xFBFBFBFF, 0x402A49D0),
           ("BLX", 0x401A39D6))
    # LDR-literal control at 0x40002B38 -> slot 0x40002B50 holding 0x40D5DC40.
    chk.eq("control LDR literal slot", ldr_literal(0xE59F3010, 0x40002B38),
           (3, 0x40002B50))
    # MOVW control: E3003B34 is MOVW r3,#0xB34 (the UPD low-VA call word).
    chk.eq("control MOVW 0xB34", movw_imm(0xE3003B34), 0xB34)
    chk.eq("control MOVT 0x4000", movt_imm(0xE3443000), 0x4000)
    # CP15 control: EE0A3F12 = MCR p15,0,r3,c10,c2,0 (PRRR encoding fields).
    chk.eq("control CP15 PRRR fields", cp15(0xEE0A3F12),
           {"cond": 0xE, "opc1": 0, "L": 0, "CRn": 10, "Rt": 3,
            "coproc": 15, "opc2": 0, "CRm": 2})
    # Negative controls: a plain MOV and a NOP are not branches / not CP15.
    chk.eq("negative MOV not branch", branch(0xE1A00000, 0x40000000), None)
    chk.eq("negative NOP not CP15", cp15(0xE1A00000), None)
    chk.eq("negative B not MOVW", movw_imm(0xEA0003AE), None)
