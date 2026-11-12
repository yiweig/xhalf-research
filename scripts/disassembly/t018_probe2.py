#!/usr/bin/env python3
"""T-018 second probe: force per-word decode at the two non-procedure targets,
plus targeted dumps around 0x40000FBC..0x40001040, 0x400037C0..0x40003880,
0x4001F840..0x4001F940, 0x40003B30..0x40003C00."""
import hashlib, struct
from capstone import *

PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True
blob = open(PATH, "rb").read()
assert hashlib.sha256(blob).hexdigest() == SHA256 and len(blob) == 14910464

def u32(va): return struct.unpack_from("<I", blob, va - BASE)[0]

def one(va):
    code = blob[va-BASE:va-BASE+4]
    ins = next(md.disasm(code, va), None)
    return ins

def dump(start, end):
    print(f"\n===== {start:#010x}..{end:#010x} =====")
    va = start
    while va < end:
        ins = one(va)
        b = struct.unpack("<I", blob[va-BASE:va-BASE+4])[0]
        if ins is None:
            print(f"{va:#010x} f={va-BASE:#08x} {b:08x} <UNDECODED>")
        else:
            print(f"{va:#010x} f={va-BASE:#08x} {b:08x} {ins.mnemonic:<8} {ins.op_str}")
        va += 4

dump(0x40000FBC, 0x40001040)
dump(0x400037C0, 0x40003880)
dump(0x4001F840, 0x4001F940)
dump(0x40003B30, 0x40003C00)

print("\n===== words around 0x400037e8 =====")
for va in range(0x400037E0, 0x40003800, 4):
    print(f"{va:#010x} {u32(va):#010x}")
print("\n===== words around 0x4001F8C0 =====")
for va in range(0x4001F8B0, 0x4001F8E0, 4):
    print(f"{va:#010x} {u32(va):#010x}")
