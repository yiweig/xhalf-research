#!/usr/bin/env python3
"""T-045 shared read-only helpers: raw-word access, Capstone disassembly,
literal-pool resolution, and a simple forward constant tracker.

Slice convention (PROVISIONAL, from validated T-042):
  VA = 0x40000000 + f, where f is the slice-relative offset.
  APP slice  : firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
               original file offset = f + 0x8FE3D20
  UPD slice  : firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
               original file offset = f + 0x00000200
All ranges are end-exclusive [start, end).
"""
import hashlib
import os
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

APP_PATH = os.path.join(ROOT, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
UPD_PATH = os.path.join(ROOT, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_ORIG_BASE = 0x8FE3D20
UPD_ORIG_BASE = 0x000200

BASE_VA = 0x40000000

_md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
_md.detail = True


class Slice:
    def __init__(self, name, path, expect_sha, orig_base):
        self.name = name
        self.path = path
        self.orig_base = orig_base
        with open(path, "rb") as fh:
            self.data = fh.read()
        self.sha = hashlib.sha256(self.data).hexdigest()
        if expect_sha and self.sha != expect_sha:
            raise SystemExit("SHA mismatch for %s: %s != %s" % (name, self.sha, expect_sha))

    def va_to_f(self, va):
        return va - BASE_VA

    def f_to_va(self, f):
        return BASE_VA + f

    def orig(self, f):
        return self.orig_base + f

    def in_slice(self, va, n=4):
        f = self.va_to_f(va)
        return 0 <= f and f + n <= len(self.data)

    def word(self, va):
        f = self.va_to_f(va)
        if not (0 <= f and f + 4 <= len(self.data)):
            raise ValueError("VA 0x%08X out of slice %s" % (va, self.name))
        return struct.unpack_from("<I", self.data, f)[0]

    def bytes_at(self, va, n):
        f = self.va_to_f(va)
        if not (0 <= f and f + n <= len(self.data)):
            raise ValueError("range VA 0x%08X+0x%X out of slice %s" % (va, n, self.name))
        return self.data[f:f + n]

    def dis(self, start_va, end_va):
        code = self.bytes_at(start_va, end_va - start_va)
        return list(_md.disasm(code, start_va))

    def fdis(self, start_f, end_f):
        return self.dis(self.f_to_va(start_f), self.f_to_va(end_f))


def open_app():
    return Slice("APP", APP_PATH, APP_SHA, APP_ORIG_BASE)


def open_upd():
    return Slice("UPD", UPD_PATH, UPD_SHA, UPD_ORIG_BASE)


def fmt(ins):
    return "0x%08X  %08X  %-8s %s" % (
        ins.address,
        struct.unpack("<I", ins.bytes.ljust(4, b"\x00"))[0],
        ins.mnemonic,
        ins.op_str,
    )


def dump(sl, start_va, end_va, label=""):
    if label:
        print("=== %s [0x%08X,0x%08X) %s ===" % (sl.name, start_va, end_va, label))
    for ins in sl.dis(start_va, end_va):
        print(fmt(ins))


# --- literal-pool helpers -------------------------------------------------
def ldr_literal_target(sl, ins):
    """If ins is `ldr Rt,[pc,#imm]`, return (slot_va, value); else None."""
    if ins.mnemonic not in ("ldr", "ldr.w"):
        return None
    ops = ins.operands
    if len(ops) != 2:
        return None
    # operand 1 must be memory with base == PC
    m = ops[1]
    if m.type != 3:  # ARM_OP_MEM
        return None
    # Capstone's ARM register ids differ across builds; use the textual
    # operand to identify a PC-relative literal load unambiguously.
    if "pc" not in ins.op_str.lower():
        return None
    slot = (ins.address + 8 + m.mem.disp) & 0xFFFFFFFF
    try:
        val = sl.word(slot)
    except ValueError:
        return None
    return slot, val


def bl_target(ins):
    """Return absolute branch target for B/BL/BLX(imm) else None."""
    if not ins.mnemonic.startswith(("b", "bl")):
        return None
    if ins.mnemonic.startswith("bic") or ins.mnemonic.startswith("bfi"):
        return None
    for op in ins.operands:
        if op.type == 2 and op.imm != 0:  # ARM_OP_IMM
            return op.imm & 0xFFFFFFFF
    return None


def find_literal_users(sl, value, start_f=0, end_f=None):
    """All `ldr Rt,[pc,#imm]` whose slot word == value."""
    if end_f is None:
        end_f = len(sl.data)
    hits = []
    f = start_f & ~3
    while f + 4 <= end_f:
        ins = next(iter(sl.fdis(f, f + 4)), None)
        if ins is not None:
            r = ldr_literal_target(sl, ins)
            if r and r[1] == value:
                hits.append((ins.address, r[0]))
        f += 4
    return hits


def find_movw_movt(sl, value, start_f=0, end_f=None):
    """Find MOVW/MOVT sequences that build a 32-bit constant (adjacent 2-ins window)."""
    if end_f is None:
        end_f = len(sl.data)
    lo16 = value & 0xFFFF
    hi16 = (value >> 16) & 0xFFFF
    hits = []
    f = start_f & ~3
    prev = None
    while f + 4 <= end_f:
        ins = next(iter(sl.fdis(f, f + 4)), None)
        if ins is not None:
            if ins.mnemonic == "movw" and prev is not None and prev[0] == "movt":
                # movt then movw, same reg
                pass
            if ins.mnemonic in ("movw", "movt"):
                imm = None
                if len(ins.operands) == 2 and ins.operands[1].type == 2:
                    imm = ins.operands[1].imm & 0xFFFF
                if imm is not None:
                    if ins.mnemonic == "movw" and imm == lo16:
                        hits.append((ins.address, "movw", imm))
                    if ins.mnemonic == "movt" and imm == hi16:
                        hits.append((ins.address, "movt", imm))
        f += 4
    return hits


def scan_str_u32(sl, value):
    """Every 4-aligned occurrence of a little-endian u32 == value in the slice."""
    needle = struct.pack("<I", value & 0xFFFFFFFF)
    out = []
    i = sl.data.find(needle)
    while i != -1:
        if i % 4 == 0:
            out.append(i)
        i = sl.data.find(needle, i + 1)
    return out
