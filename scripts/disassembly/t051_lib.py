#!/usr/bin/env python3
"""T-051 shared helpers: read-only slice access, A32 decoding, address arithmetic.

No writes outside stdout.  No emulation.  Deterministic.

Conventions used throughout T-051:
  f    = slice-relative byte offset
  VA   = 0x40000000 + f            (PROVISIONAL link mapping)
  orig = f + <slice base>          (container/source-file offset)
All ranges are end-exclusive [start, end).
"""
import hashlib
import struct
import sys

import capstone

APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_ORIG_BASE = 0x8FE3D20
UPD_ORIG_BASE = 0x000200
LINK_BASE = 0x40000000

APP = "APP"
UPD = "UPD"

MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
MD.detail = True


def load(path, sha):
    with open(path, "rb") as fh:
        data = fh.read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        raise SystemExit("SHA-256 mismatch for %s: %s != %s" % (path, got, sha))
    return data


def orig_base(image):
    return APP_ORIG_BASE if image == APP else UPD_ORIG_BASE


def u32(data, f):
    return struct.unpack_from("<I", data, f)[0]


def wa(data, f, n=4):
    """n consecutive little-endian words starting at slice offset f."""
    return [u32(data, f + 4 * i) for i in range(n)]


def va(f):
    return LINK_BASE + f


def off(image, v):
    return v - LINK_BASE


def orig(image, f):
    return orig_base(image) + f


def rng(image, f, n_insn):
    """(VA, f, orig) triple plus end-exclusive end values for n 4-byte instructions."""
    return {
        "image": image,
        "f0": f,
        "f1": f + 4 * n_insn,
        "va0": va(f),
        "va1": va(f + 4 * n_insn),
        "orig0": orig(image, f),
        "orig1": orig(image, f + 4 * n_insn),
    }


def dis(data, f, n_insn):
    """Decode n instructions; returns [(addr, word, mnemonic, op_str, size), ...]."""
    code = data[f:f + 4 * n_insn]
    out = []
    for ins in MD.disasm(code, va(f)):
        out.append((ins.address, u32(data, ins.address - LINK_BASE), ins.mnemonic, ins.op_str, ins.size))
    return out


def dump(data, f, n_insn, label=""):
    lines = []
    for addr, word, mn, ops, size in dis(data, f, n_insn):
        lines.append("%s f=0x%06X %08X  %-8s %s" % (label, addr - LINK_BASE, word, mn, ops))
    return "\n".join(lines)


# ---------------------------------------------------------------- branch decode
def decode_branch(word, pc):
    """Hand A32 B/BL/BLX(imm) decoder.  Returns (kind, target) or (None, None).

    kind in {"B", "BL", "BLX"} (cond ignored: cond==0xF selects BLX(imm)).
    Implements the BLX(imm) H<<1 term explicitly so the known t044/t045 defect
    cannot recur here.
    """
    if (word >> 25) & 7 != 5:      # bits 27:25 must be 101
        return None, None
    cond = (word >> 28) & 0xF
    link = (word >> 24) & 1
    imm24 = word & 0xFFFFFF
    if cond == 0xF:
        if not link:
            return None, None        # 0xF... with L=0 is not B/BLX
        h = (word >> 24) & 1
        imm = (imm24 << 2) | (h << 1)
        if imm & (1 << 25):
            imm -= 1 << 26
        return "BLX", (pc + 8 + imm) & 0xFFFFFFFF
    if link:
        imm = imm24 << 2
        if imm & (1 << 25):
            imm -= 1 << 26
        return "BL", (pc + 8 + imm) & 0xFFFFFFFF
    imm = imm24 << 2
    if imm & (1 << 25):
        imm -= 1 << 26
    return "B", (pc + 8 + imm) & 0xFFFFFFFF


def decode_ldr_literal(word):
    """If word is LDR Rt,[PC,#+-imm12] return (rt, target) else None."""
    # cond != 0xF ; bits 27:26 == 01 ; bit25==0 ; P=1 U=1 W=0 ; Rn==15
    if (word >> 28) == 0xF:
        return None
    if (word >> 26) & 3 != 1:
        return None
    if (word >> 25) & 1:
        return None
    P = (word >> 24) & 1
    U = (word >> 23) & 1
    W = (word >> 21) & 1
    Rn = (word >> 16) & 0xF
    Rt = (word >> 12) & 0xF
    imm12 = word & 0xFFF
    if P != 1 or W != 0 or Rn != 15:
        return None
    return Rt, (imm12 if U else -imm12)


def ldr_literal_target(word, pc):
    d = decode_ldr_literal(word)
    if d is None:
        return None
    return (pc + 8 + d[1]) & 0xFFFFFFFF


def movw_imm(word):
    """MOVW Rd,#imm16 -> (rd, imm) else None.  cond 1110, 0011 0000 ...."""
    if (word & 0x0FF00000) != 0x03000000:
        return None
    if (word >> 28) != 0xE:
        return None
    imm = ((word >> 4) & 0xF000) | (word & 0xFFF)
    return (word >> 12) & 0xF, imm


def movt_imm(word):
    if (word & 0x0FF00000) != 0x03400000:
        return None
    if (word >> 28) != 0xE:
        return None
    imm = ((word >> 4) & 0xF000) | (word & 0xFFF)
    return (word >> 12) & 0xF, imm


# ---------------------------------------------------------------- CP15 decode
def cp15(word):
    """Decode MCR/MRC p15 words into a dict (None if not a CP15 transfer)."""
    # cond 1110 ; bits 27:24 = 1110 ; bit4=1
    if (word >> 24) & 0xF != 0xE:
        return None
    if (word >> 4) & 1 != 1:
        return None
    if (word >> 20) & 1:
        # MRC: bit20=1, bit21=L
        L = (word >> 20) & 1
    # decode common fields
    opc1 = (word >> 21) & 7
    crn = (word >> 16) & 0xF
    rt = (word >> 12) & 0xF
    crm = (word >> 0) & 0xF
    opc2 = (word >> 5) & 7
    mrc = (word >> 20) & 1
    return {
        "dir": "MRC" if mrc else "MCR",
        "opc1": opc1, "Rt": rt, "CRn": crn, "CRm": crm, "opc2": opc2,
    }


def cp15_str(d):
    return "p15,%d,R%d,c%d,c%d,%d" % (d["opc1"], d["Rt"], d["CRn"], d["CRm"], d["opc2"])


def cp15_sel(d):
    return "c%d,c%d,%d" % (d["CRn"], d["CRm"], d["opc2"])


# ---------------------------------------------------------------- scans
def literals_to(data, target):
    """All (site_f, rt) LDR-literal sites in the slice whose effective address == target."""
    out = []
    for f in range(0, len(data) - 4, 4):
        w = u32(data, f)
        t = ldr_literal_target(w, va(f))
        if t == target:
            out.append((f, (w >> 12) & 0xF))
    return out


def words_equal(data, value):
    out = []
    for f in range(0, len(data) - 4, 4):
        if u32(data, f) == value:
            out.append(f)
    return out


def movw_movt_pairs(data, value):
    """Adjacent MOVW rd,#lo ; MOVT rd,#hi building value (any cond==1110)."""
    out = []
    lo = value & 0xFFFF
    hi = (value >> 16) & 0xFFFF
    for f in range(0, len(data) - 8, 4):
        a, b = u32(data, f), u32(data, f + 4)
        da, db = movw_imm(a), movt_imm(b)
        if da and db and da[0] == db[0] and da[1] == lo and db[1] == hi:
            out.append(f)
    return out


def check(cond, msg, results):
    results.append((bool(cond), msg))
    return bool(cond)


def summarize(results, label="t051"):
    bad = [m for ok, m in results if not ok]
    print("%s: %d checks, %d failures" % (label, len(results), len(bad)))
    for m in bad:
        print("  FAIL:", m)
    return 0 if not bad else 1
