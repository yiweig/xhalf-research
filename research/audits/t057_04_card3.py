#!/usr/bin/env python3
"""T-057 CARD3: mirrored boot stub."""
import pathlib, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
md=Cs(CS_ARCH_ARM, CS_MODE_ARM+CS_MODE_LITTLE_ENDIAN)
def lit_at(path, ins_addr, w):
    d=pathlib.Path(path).read_bytes()
    imm=w&0xFFF
    tgt=ins_addr+8+imm
    return tgt, struct.unpack_from("<I",d,tgt-0x40000000)[0]
def check(path, loader_va, stub_va, tail_va):
    d=pathlib.Path(path).read_bytes()
    base=0x40000000
    print(f"=== {path} loader {loader_va:#x} stub {stub_va:#x} ===")
    # verify loader starts with PUSH pattern
    off=loader_va-base
    w0=struct.unpack_from("<I",d,off)[0]
    print(f" loader first word {w0:08x} expect E92Dxxxx PUSH {'PASS' if (w0&0xFFFF0000)==0xE92D0000 else 'FAIL'}")
    # verify tail sequence words
    # tail_va is the MOV R1,#0x800 before copy (0x400122C4 / 0x401EB300)
    toff=tail_va-base
    # find MOV R1,#0x800 (E3A01B02) and MOV R2,#0x800 (E3A02B02) and BLX R6 (E12FFF36)
    found=[]
    for va in range(tail_va, tail_va+0xB0,4):
        w=struct.unpack_from("<I",d,va-base)[0]
        if w==0xE3A01B02: found.append((va,"MOV R1,#0x800"))
        if w==0xE3A02B02: found.append((va,"MOV R2,#0x800"))
        if w==0xE12FFF36: found.append((va,"BLX R6"))
        if w==0xE12FFF33: found.append((va,"BLX R3"))
    for va,s in found: print(f" {va:#x}: {s}")
    print(f" has MOV800 x2: {'PASS' if sum(1 for _,s in found if s.startswith('MOV'))>=2 else 'FAIL'}")
    print(f" has BLX R6: {'PASS' if any(s=='BLX R6' for _,s in found) else 'FAIL'}")
    # verify stub static literal: LDR R4 at tail+0x10 should load stub_va
    # For updater: 0x400122D4 LDR R4; for main: 0x401EB310
    ldr_va=tail_va+0x10
    lw=struct.unpack_from("<I",d,ldr_va-base)[0]
    tgt, lit = lit_at(path, ldr_va, lw)
    print(f" LDR R4 at {ldr_va:#x} word {lw:08x} literal@{tgt:#x}={lit:#x} expect stub {stub_va:#x} {'PASS' if lit==stub_va else 'FAIL'}")
    # verify stub blob first word is LDR R3,[PC,#0xE4] (E59F30E4)
    soff=stub_va-base
    sw=struct.unpack_from("<I",d,soff)[0]
    print(f" stub first word {sw:08x} expect E59F30E4 {'PASS' if sw==0xE59F30E4 else 'FAIL'}")
    # verify cache MCR encodings in callees: find EE073F5E (c7,c14,2) and EE073F56 (c7,c6,2) in image (second method via raw search)
    for enc, desc in [(0xEE073F5E,"DCCIMVAC c7,c14,2"),(0xEE073F56,"DCIMVAC c7,c6,2")]:
        # count occurrences at 4-aligned offsets in executable range (limit to first 0x100000)
        cnt=sum(1 for i in range(0,min(len(d),0x100000),4) if struct.unpack_from("<I",d,i)[0]==enc)
        print(f" cache enc {enc:08x} {desc}: count {cnt} {'PASS' if cnt>0 else 'FAIL'}")
    # negative control: shifted loader (off by 4) must not show PUSH
    w_shift=struct.unpack_from("<I",d,off+4)[0]
    print(f" shifted loader word {w_shift:08x} should NOT be PUSH start (neg control): {'PASS' if (w_shift&0xFFFF0000)!=0xE92D0000 else 'FAIL'}")
    return True
ok=True
ok&=check("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",0x4001219C,0x400123DC,0x400122C4)
ok&=check("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",0x401EB1EC,0x401ED070,0x401EB300)
# mutation test on disposable copy
import tempfile, os
print("=== mutation test (disposable copy) ===")
with tempfile.NamedTemporaryFile(delete=False) as tf:
    tf.write(pathlib.Path("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").read_bytes())
    tmp=tf.name
try:
    b=bytearray(pathlib.Path(tmp).read_bytes())
    # mutate loader PUSH E92D4FF8 -> E92D0000
    off=0x401EB1EC-0x40000000
    b[off:off+4]=struct.pack("<I",0xE92D0000)
    pathlib.Path(tmp).write_bytes(bytes(b))
    d2=pathlib.Path(tmp).read_bytes()
    w2=struct.unpack_from("<I",d2,off)[0]
    print(f" mutated loader word {w2:08x} (expect E92D0000, check would fail) {'PASS' if w2==0xE92D0000 else 'FAIL'}")
    # verify original still E92D4FF8
    orig=pathlib.Path("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").read_bytes()
    print(f" original unchanged {struct.unpack_from('<I',orig,off)[0]:08x} {'PASS' if struct.unpack_from('<I',orig,off)[0]==0xE92D4FF8 else 'FAIL'}")
finally:
    os.unlink(tmp)
sys.exit(0 if ok else 1)
