"""T-079 shared helpers: read-only access to the UPD/APP slices, deterministic.

VA = 0x40000000 + file_offset (PROVISIONAL, T-072 convention).
"""
import hashlib
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB

BASE = 0x40000000

UPD = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"


def load(path, sha):
    with open(path, "rb") as f:
        data = f.read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        sys.exit("HASH MISMATCH %s: %s != %s" % (path, got, sha))
    return data


def va_of(off):
    return BASE + off


def off_of(va):
    return va - BASE


def u32(data, va):
    off = off_of(va)
    if off < 0 or off + 4 > len(data):
        return None
    return struct.unpack("<I", data[off:off + 4])[0]


def u16(data, va):
    off = off_of(va)
    return struct.unpack("<H", data[off:off + 2])[0]


def raw(data, va, n):
    off = off_of(va)
    return data[off:off + n]


def dis_arm(data, va, count, addr0=None):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    off = off_of(va)
    return list(md.disasm(data[off:off + 4 * count], va))


def dis_thumb(data, va, count):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    off = off_of(va)
    return list(md.disasm(data[off:off + 2 * count], va))


def show(insns):
    for i in insns:
        print("0x%08x  %-8s %s" % (i.address, i.mnemonic, i.op_str))
