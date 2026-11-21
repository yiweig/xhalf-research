#!/usr/bin/env python3
"""T-130 shared helpers: verified zImage slice -> decompressed ARM kernel Image.

Read-only. Nothing is written outside this process. The zImage slice is the
immutable approved input; its SHA-256 is re-checked and the script fails closed
(exit 2) before any assertion helper can be used.

Address model (documented in the T-130 report):
  file offset (0-based in the decompressed Image) <-> provisional kernel VA
  VA = 0x90008000 + file_offset
The base is PROVISIONAL-strong: it is the value that makes the driver's literal
pools, the file_operations table and the `__register_chrdev` argument agree.
Every assertion in t130_ipc_routing.py is also stated as a base-independent
file offset, so the routing claims do not depend on the base being exactly right.
"""

from __future__ import annotations

import hashlib
import sys
import zlib

# --- approved input (T-130) -------------------------------------------------
ZIMAGE_PATH = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
ZIMAGE_SHA256 = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMAGE_SIZE = 2_084_976
ZIMAGE_MAGIC_OFF = 0x24
ZIMAGE_MAGIC = 0x016F2818
ZIMAGE_END_OFF = 0x2C
ZIMAGE_END = 0x001FD070

GZIP_OFFSET = 0x3193
IMAGE_SHA256 = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMAGE_SIZE = 3_486_368

BASE = 0x90008000

# --- failure-closed verification -------------------------------------------
def load_verified():
    """Return (zimage_bytes, image_bytes) or raise SystemExit(2)."""
    with open(ZIMAGE_PATH, "rb") as fh:
        z = fh.read()
    if len(z) != ZIMAGE_SIZE:
        print(f"FAIL: zImage size {len(z)} != {ZIMAGE_SIZE}")
        raise SystemExit(2)
    if hashlib.sha256(z).hexdigest() != ZIMAGE_SHA256:
        print("FAIL: zImage SHA-256 mismatch")
        raise SystemExit(2)
    if int.from_bytes(z[ZIMAGE_MAGIC_OFF:ZIMAGE_MAGIC_OFF + 4], "little") != ZIMAGE_MAGIC:
        print("FAIL: zImage magic missing")
        raise SystemExit(2)
    if int.from_bytes(z[ZIMAGE_END_OFF:ZIMAGE_END_OFF + 4], "little") != ZIMAGE_END:
        print("FAIL: zImage end field mismatch")
        raise SystemExit(2)
    if z[GZIP_OFFSET:GZIP_OFFSET + 3] != b"\x1f\x8b\x08":
        print("FAIL: gzip magic not present at 0x3193")
        raise SystemExit(2)
    d = zlib.decompressobj(31)
    image = d.decompress(z[GZIP_OFFSET:])
    if not d.eof:
        print("FAIL: gzip stream did not reach EOF")
        raise SystemExit(2)
    if len(image) != IMAGE_SIZE:
        print(f"FAIL: decompressed size {len(image)} != {IMAGE_SIZE}")
        raise SystemExit(2)
    if hashlib.sha256(image).hexdigest() != IMAGE_SHA256:
        print("FAIL: decompressed Image SHA-256 mismatch")
        raise SystemExit(2)
    return z, image


# --- byte / address helpers -------------------------------------------------
def u8(b, off):
    return b[off]


def u16(b, off):
    return int.from_bytes(b[off:off + 2], "little")


def u32(b, off):
    return int.from_bytes(b[off:off + 4], "little")


def s32(b, off):
    return int.from_bytes(b[off:off + 4], "little", signed=True)


def foff(va):
    return va - BASE


def fva(off):
    return BASE + off


def cstr_at_off(b, off, maxlen=256):
    end = b.find(b"\0", off, off + maxlen)
    if end < 0:
        return None
    return b[off:end]


def cstr_at_va(b, va):
    return cstr_at_off(b, foff(va))


# --- minimal independent Thumb/A32 field decoders ---------------------------
def thumb_bl_target(b, off):
    """File-offset target of a 32-bit Thumb BL/BLX(imm) at *file* offset off.

    ARM ARM: S:imm10:J1:J2:imm11; I1=NOT(J1 XOR S), I2=NOT(J2 XOR S);
    imm32 = S:I1:I2:imm10:imm11:0; target = PC + SignExtend(imm32),
    PC = address of instruction + 4.  The kernel base cancels, so the result is
    a file-offset target directly.
    """
    hw1 = u16(b, off)
    hw2 = u16(b, off + 2)
    if (hw1 & 0xF800) != 0xF000:
        raise ValueError(f"not a Thumb BL at {off:#x}")
    s = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    i1 = 1 ^ (j1 ^ s)
    i2 = 1 ^ (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if s:
        imm -= 1 << 25
    return (off + 4 + imm) & 0xFFFFFFFF


def thumb_ldr_lit16(b, off):
    """File-offset literal address of a 16-bit `ldr Rt,[pc,#imm]`."""
    hw = u16(b, off)
    if (hw & 0xF800) != 0x4800:
        raise ValueError(f"not a 16-bit Thumb LDR literal at {off:#x}")
    imm8 = hw & 0xFF
    pc = (off + 4) & ~3
    return pc + imm8 * 4


def thumb_tbh_targets(b, off, count):
    """Return `count` file-offset targets for `tbh [pc,rn,lsl#1]` at file off."""
    if u16(b, off) != 0xE8DF or u16(b, off + 2) != 0xF011:
        raise ValueError(f"not a Thumb TBH at {off:#x}")
    table = (off + 4) & ~1
    out = []
    for i in range(count):
        out.append(table + 2 * u16(b, table + 2 * i))
    return out


# --- assertion bookkeeping --------------------------------------------------
class Checks:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.notes = []

    def ok(self, cond, label, detail=""):
        if cond:
            self.passed += 1
        else:
            self.failed += 1
            print(f"FAIL: {label} {detail}")
        return bool(cond)

    def eq(self, got, want, label):
        return self.ok(got == want, label, f"(got {got!r}, want {want!r})")

    def note(self, text):
        self.notes.append(text)

    def summary(self, name):
        print(f"{name}: {self.passed} PASS, {self.failed} FAIL")
        for n in self.notes:
            print(f"  note: {n}")
        return 0 if self.failed == 0 else 1
