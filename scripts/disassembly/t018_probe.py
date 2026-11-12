#!/usr/bin/env python3
"""T-018 exploratory probe: bounded disassembly + xref/slot scans.

Read-only. Verifies input hash, then prints instruction listings for the
neighbourhoods of the four legacy hypotheses and resolves pointer slots.

Usage: python3 scripts/disassembly/t018_probe.py [--full]
"""
from __future__ import annotations

import hashlib
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs

PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

blob = open(PATH, "rb").read()
assert len(blob) == 14910464, len(blob)
assert hashlib.sha256(blob).hexdigest() == SHA256

def u32(va):
    return struct.unpack_from("<I", blob, va - BASE)[0]

def lines(start, end):
    out = []
    for ins in md.disasm(blob[start - BASE:end - BASE], start):
        out.append(ins)
    return out

def dump(start, end, note=""):
    print(f"\n===== {start:#010x}..{end:#010x} {note} =====")
    for ins in lines(start, end):
        b = " ".join(f"{x:02x}" for x in ins.bytes)
        print(f"{ins.address:#010x} f={ins.address-BASE:#08x} {b:<10} {ins.mnemonic:<8} {ins.op_str}")

def dump_n(start, n, note=""):
    dump(start, start + 4 * n, note)

if "--full" in sys.argv:
    dump(0x40000EC0, 0x40001110, "reset path / hook")
    dump(0x4000148C, 0x40001780, "0x4000148C")
    dump(0x40003300, 0x40003C00, "0x40003498/0x400037E8/0x40003B80")
    dump(0x4001F600, 0x4001FB00, "0x4001F8CC neighbourhood")
else:
    dump_n(0x4000148C, 48, "0x4000148C head")
    dump_n(0x40003380, 48, "pre-0x40003498")
    dump_n(0x40003498, 48, "0x40003498 head")
    dump_n(0x40003700, 72, "0x400037E8 region")
    dump_n(0x4001F7C0, 96, "0x4001F8CC region")

print("\n===== slot 0x40003B80 =====")
w = u32(0x40003B80)
print(f"[0x40003b80] = {w:#010x} (file {0x40003B80-BASE:#x})")
print("surrounding words:")
for va in range(0x40003B40, 0x40003BE0, 4):
    print(f"  {va:#010x} f={va-BASE:#08x} {u32(va):#010x}")

def scan_word_refs(target):
    hits = []
    for off in range(0, len(blob) - 3, 4):
        v = struct.unpack_from("<I", blob, off)[0]
        if v == target:
            hits.append(BASE + off)
    return hits

print("\nword refs to 0x40003B80:", [hex(x) for x in scan_word_refs(0x40003B80)])

def scan_branch_refs(target):
    hits = []
    for ins in md.disasm(blob, BASE):
        if ins.mnemonic.split(".")[0] in ("b", "bl", "blx") and ins.op_str.startswith("#"):
            try:
                t = int(ins.op_str[1:], 0)
            except ValueError:
                continue
            if t == target:
                hits.append((ins.address, ins.mnemonic))
    return hits

for t in (0x4000148C, 0x40003498, 0x400037E8, 0x4001F8CC):
    print(f"\nbranch refs to {t:#010x}:", [(hex(a), m) for a, m in scan_branch_refs(t)])
