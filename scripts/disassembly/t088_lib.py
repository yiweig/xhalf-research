#!/usr/bin/env python3
"""T-088 shared helpers (read-only).  Updater command-monitor transport provenance.

Artifact: firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
SHA-256 : 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
Link    : VA = 0x40000000 + file_offset   (PROVISIONAL; physical placement UNKNOWN)

Independent tooling for T-088.  No writes to the artifact.  All ranges [start,end).
"""
import hashlib
import os
import struct
import sys

import capstone

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(ROOT, "firmware", "extracted", "2.00",
                   "updater_0x000200-0x0A2C00.bin")
SHA256 = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
BASE = 0x40000000
SIZE = 666112


def load():
    with open(BIN, "rb") as f:
        data = f.read()
    got = hashlib.sha256(data).hexdigest()
    if got != SHA256:
        sys.exit("FATAL: hash mismatch %s != %s" % (got, SHA256))
    if len(data) != SIZE:
        sys.exit("FATAL: size %d != %d" % (len(data), SIZE))
    return data


def va(foff):
    return BASE + foff


def foff(addr):
    return addr - BASE


def in_image(addr):
    return BASE <= addr < BASE + SIZE


def u32(data, addr):
    return struct.unpack_from("<I", data, foff(addr))[0]


def u16(data, addr):
    return struct.unpack_from("<H", data, foff(addr))[0]


def u8(data, addr):
    return data[foff(addr)]


def i32(data, addr):
    return struct.unpack_from("<i", data, foff(addr))[0]


def cstr(data, addr, maxlen=256):
    if not in_image(addr):
        return None
    o = foff(addr)
    end = data.find(b"\x00", o, min(o + maxlen, len(data)))
    if end < 0:
        return None
    raw = data[o:end]
    if not raw:
        return ""
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if all(32 <= ord(c) < 127 or c in "\t\r\n" for c in s):
        return s
    return None


def md():
    m = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    m.detail = True
    m.skipdata = True          # do not stop at the first undecodable word
    return m


def dis(data, start, end, resolve=True):
    """Yield (addr, size, mnemonic, op_str, bytes) over [start,end)."""
    m = md()
    o = data[foff(start):foff(end)]
    for ins in m.disasm(o, start):
        yield (ins.address, ins.size, ins.mnemonic, ins.op_str, ins.bytes)


def branch_target(addr, w):
    """Recompute an A32 B/BL/BLX-imm target from the raw word. Returns (kind,target) or None."""
    if (w & 0x0E000000) != 0x0A000000:
        return None
    if (w & 0xFE000000) == 0xFA000000:           # BLX immediate
        h = (w >> 24) & 1
        imm = (w & 0x00FFFFFF) << 2
        if imm & 0x02000000:
            imm -= 0x04000000
        imm += h << 1
        return ("blx", (addr + 8 + imm) & 0xFFFFFFFF)
    if (w & 0x0F000000) == 0x0B000000:           # BL
        kind = "bl"
    elif (w & 0x0F000000) == 0x0A000000:         # B
        kind = "b"
    else:
        return None
    imm = (w & 0x00FFFFFF) << 2
    if imm & 0x02000000:
        imm -= 0x04000000
    return (kind, (addr + 8 + imm) & 0xFFFFFFFF)


def pc_literal(addr, w):
    """Return the PC-relative literal address for LDR/LDRB/LDRH/LDRD imm12, else None.
    Only the base==PC (r15) form of the 'single data transfer' class is handled here."""
    # LDR/STR immediate: cond 01 I=0 P B W L Rn Rt imm12
    if (w & 0x0C000000) != 0x04000000:
        return None
    P = (w >> 24) & 1
    U = (w >> 23) & 1
    W = (w >> 21) & 1
    L = (w >> 20) & 1
    if not (P == 1 and U == 1 and W == 0 and L == 1):
        return None
    rn = (w >> 16) & 0xF
    if rn != 0xF:
        return None
    imm12 = w & 0xFFF
    return addr + 8 + imm12


def find_u32(data, value):
    """All file offsets of a little-endian u32 equal to value."""
    needle = struct.pack("<I", value & 0xFFFFFFFF)
    out = []
    i = data.find(needle)
    while i >= 0:
        out.append(i)
        i = data.find(needle, i + 1)
    return out


def reg_name(ins, op_index):
    try:
        op = ins.operands[op_index]
        if op.type == capstone.arm.ARM_OP_REG:
            return ins.reg_name(op.reg)
    except Exception:
        pass
    return None
