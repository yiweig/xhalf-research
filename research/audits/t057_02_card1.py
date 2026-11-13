#!/usr/bin/env python3
"""T-057 CARD1: component provenance/boundaries."""
import pathlib, struct, sys
fp = pathlib.Path("firmware/original/2.00/FPUPDATE.DAT").read_bytes()
def w(off): return struct.unpack_from("<I", fp, off)[0]
print("Header words [0x10,0x2C):")
for off in [0x10,0x14,0x18,0x1C,0x20,0x24,0x28]:
    print(f" {off:#x}: {w(off):#010x}")
print(f"file len {len(fp):#x}")
print(f"field 0x10 vs file len: {w(0x10):#x} vs {len(fp):#x} diff {len(fp)-w(0x10):#x} (0x500)")
print(f"updater end field 0x14={w(0x14):#x} expect 0xA2C00 {'PASS' if w(0x14)==0xA2C00 else 'FAIL'}")
print(f"main start field 0x1C={w(0x1C):#x} expect 0x8FE3D20 {'PASS' if w(0x1C)==0x8FE3D20 else 'FAIL'}")
print(f"main end field 0x24={w(0x24):#x} expect 0x9E1C120 {'PASS' if w(0x24)==0x9E1C120 else 'FAIL'}")
print(f"text-offset field 0x20={w(0x20):#x} expect 0x082A3D20 (firstburn text) {'PASS' if w(0x20)==0x082A3D20 else 'FAIL'}")
# HDR markers
print(f"HDR1 at 0xA2C00: {fp[0xA2C00:0xA2C00+16]!r} {'PASS' if fp[0xA2C00:0xA2C00+15]==b'SUNP BURN HDR 1' else 'FAIL'}")
print(f"HDR2 at 0xA3C00: {fp[0xA3C00:0xA3C00+16]!r} {'PASS' if fp[0xA3C00:0xA3C00+15]==b'SUNP BURN HDR 2' else 'FAIL'}")
print(f"HDR3 at 0x9E1C120: {fp[0x9E1C120:0x9E1C120+16]!r} {'PASS' if fp[0x9E1C120:0x9E1C120+15]==b'SUNP BURN HDR 3' else 'FAIL'}")
# vectors at offset 0 of each slice
for name, start in [("updater",0x200),("main",0x8FE3D20)]:
    words=[struct.unpack_from("<I",fp,start+i*4)[0] for i in range(8)]
    print(f"{name} vectors: {[hex(x) for x in words]}")
    ok=all((x>>24)==0xEA or x==0xE24EE004 or (x>>16)==0xE59F for x in words[:8]) or words[0]>>24==0xEA
    print(f" {'PASS' if words[0]>>24==0xEA and words[1]>>24==0xEA else 'FAIL'} {name} vector B encodings EAxxxxxx")
# padding zeros at ends (last 0x100 before HDR) - use bytes() to avoid escape bug
print(f"updater last 0x40 zeros: {fp[0xA2C00-0x40:0xA2C00]==bytes(0x40)}")
print(f"main last 0x40 zeros: {fp[0x9E1C120-0x40:0x9E1C120]==bytes(0x40)}")
# Negative control: content beyond ranges is HDR, not code
print(f"byte at updater end+0 = 0x53 'S' of HDR1, not code: {'PASS' if fp[0xA2C00]==0x53 else 'FAIL'}")
# Shifted range control: [0x201,0xA2C01) would start mid-vector
print(f"shifted start word at 0x201: {struct.unpack_from('<I',fp,0x201)[0]:#010x} (misaligned, not EA...)")
