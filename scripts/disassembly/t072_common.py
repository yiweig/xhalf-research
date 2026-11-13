#!/usr/bin/env python3
"""T-072 shared helpers: read-only constants + instruction decode/format.

Artifact: firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
SHA-256 : 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
Link    : VA = 0x40000000 + file_offset   (PROVISIONAL mapping, physical UNKNOWN)

No writes to the artifact. Every range below is [start,end) end-exclusive.
"""
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(ROOT, "firmware", "extracted", "2.00",
                   "updater_0x000200-0x0A2C00.bin")
SHA256 = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
BASE = 0x40000000


def load():
    with open(BIN, "rb") as f:
        data = f.read()
    got = hashlib.sha256(data).hexdigest()
    if got != SHA256:
        sys.exit("FATAL: hash mismatch %s != %s" % (got, SHA256))
    return data


def va(foff):
    return BASE + foff


def foff(addr):
    return addr - BASE


def u32(data, addr):
    o = foff(addr)
    return struct.unpack_from("<I", data, o)[0]


def u16(data, addr):
    o = foff(addr)
    return struct.unpack_from("<H", data, o)[0]


def u8(data, addr):
    return data[foff(addr)]
