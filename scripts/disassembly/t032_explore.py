#!/usr/bin/env python3
"""T-032 independent discovery pass 1 (static, read-only).

Dumps headers and initial A32 decodes of the two approved slices, plus
ASCII/UTF-16 string inventory (offset, VA under provisional 0x40000000 base).
No writes outside stdout. No execution of target bytes.
"""
import hashlib, re, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

FILES = {
    "updater": ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
                0x200, 0xA2C00),
    "main": ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
             0x8FE3D20, 0x9E1C120),
}
BASE = 0x40000000

def hx(b):
    return b.hex()

def dump_head(name, path, orig_start):
    data = open(path, "rb").read()
    print(f"=== {name} size=0x{len(data):X} sha256={hashlib.sha256(data).hexdigest()}")
    print(f"--- first 0x100 bytes")
    for off in range(0, 0x100, 16):
        print(f"{off:08X}  {hx(data[off:off+16])}")
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    print(f"--- A32 LE decode offset 0..0x60, VA=0x{BASE:08X}+off")
    for insn in md.disasm(data[:0x60], BASE):
        print(f"  f=0x{insn.address-BASE:06X} va=0x{insn.address:08X} orig={orig_start+insn.address-BASE:#x} "
              f"{insn.mnemonic:8s} {insn.op_str}   [{insn.bytes.hex()}]")
    # word histogram of first 0x1000
    words = [int.from_bytes(data[i:i+4], "little") for i in range(0, min(len(data), 0x1000), 4)]
    print(f"--- first-0x1000 word stats: zeros={words.count(0)}/1024 "
          f"high-byte-FF={sum(1 for w in words if w>>24==0xFF)}")
    del data

def strings(name, path):
    data = open(path, "rb").read()
    print(f"=== strings {name}")
    for m in re.finditer(rb"[\x20-\x7e]{6,}", data):
        s = m.group().decode("ascii", "replace")
        print(f"  ascii f=0x{m.start():08X} va=0x{BASE+m.start():08X} len={len(s)} {s[:120]!r}")
    # UTF-16LE printable runs
    for m in re.finditer((rb"(?:[\x20-\x7e]\x00){6,}"), data):
        s = m.group().decode("utf-16-le", "replace")
        print(f"  utf16 f=0x{m.start():08X} va=0x{BASE+m.start():08X} len={len(s)} {s[:120]!r}")

if __name__ == "__main__":
    for name, (path, o0, o1) in FILES.items():
        dump_head(name, path, o0)
    for name, (path, o0, o1) in FILES.items():
        strings(name, path)
