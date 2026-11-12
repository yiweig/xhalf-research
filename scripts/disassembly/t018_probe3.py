#!/usr/bin/env python3
"""T-018 probe 3: literal resolution for 0x4000148C/0x40003498/0x400037E8,
data structures, ASCII strings, and zImage header fields from the original."""
import hashlib, struct
from capstone import *

PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True
blob = open(PATH, "rb").read()
assert hashlib.sha256(blob).hexdigest() == SHA256

def u32(va): return struct.unpack_from("<I", blob, va - BASE)[0]
def cstr(va, maxlen=160):
    off = va - BASE
    if not (0 <= off < len(blob)): return None
    end = blob.find(b"\0", off, min(off + maxlen, len(blob)))
    if end < 0: end = off + maxlen
    raw = blob[off:end]
    return raw.decode("ascii", "replace") if all(32 <= c < 127 for c in raw) else None

def dump_literals(start, end):
    print(f"\n===== literals in [{start:#x},{end:#x}) =====")
    va = start
    while va < end:
        ins = next(md.disasm(blob[va-BASE:va-BASE+4], va), None)
        if ins and ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
            # compute target address
            try:
                # capstone gives e.g. 'r0, [pc, #0x2c8]'
                imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
            except Exception:
                va += 4; continue
            tgt = va + 8 + imm
            val = u32(tgt)
            s = cstr(val) if 0x40000000 <= val < 0x40000000 + len(blob) else None
            extra = ""
            if s: extra = f"  ; -> {val:#x} '{s}'"
            elif 0x40000000 <= val < 0x40000000 + len(blob):
                extra = f"  ; -> {val:#x} (=file {val-BASE:#x}) words: " + ", ".join(f"{u32(val+4*i):#x}" for i in range(4))
            print(f"{va:#010x}: {ins.mnemonic} {ins.op_str}  pool@{tgt:#x} = {val:#010x}{extra}")
        va += 4

dump_literals(0x4000148C, 0x40001768)
dump_literals(0x40003498, 0x4000374C)
dump_literals(0x400037E8, 0x40003A00)

print("\n===== data 0x40001770..0x400017b0 =====")
for va in range(0x40001770, 0x400017b0, 4):
    v = u32(va); s = cstr(v)
    print(f"{va:#010x} {v:#010x}" + (f" '{s}'" if s else ""))

print("\n===== struct at 0x40D5DC40 =====")
for va in range(0x40D5DC40, 0x40D5DC80, 4):
    v = u32(va); s = cstr(v)
    print(f"{va:#010x} {v:#010x}" + (f" '{s}'" if s else ""))

print("\n===== struct at 0x40E38074 =====")
for va in range(0x40E38074, 0x40E380E0, 4):
    v = u32(va); s = cstr(v)
    print(f"{va:#010x} {v:#010x}" + (f" '{s}'" if s else ""))

print("\n===== zImage header (original FPUPDATE.DAT @0x82C3D20) =====")
orig = open("firmware/original/2.00/FPUPDATE.DAT", "rb").read()
z = 0x82C3D20
for off in (0x20,0x24,0x28,0x2C,0x30,0x34,0x38,0x3C):
    print(f"+{off:#04x}: {struct.unpack_from('<I', orig, z+off)[0]:#010x}")
print("first 64 bytes:", orig[z:z+64].hex())
