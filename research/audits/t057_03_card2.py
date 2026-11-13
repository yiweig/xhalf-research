#!/usr/bin/env python3
"""T-057 CARD2: architecture/addressing. Manual branch + capstone second method."""
import pathlib, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB
from capstone import CS_ARCH_ARM64
def manual(w, pc):
    imm=w&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    return (pc+8+(imm<<2))&0xFFFFFFFF
def check(path, label):
    d=pathlib.Path(path).read_bytes()
    base=0x40000000
    print(f"=== {label} len {len(d):#x} ===")
    md=Cs(CS_ARCH_ARM, CS_MODE_ARM+CS_MODE_LITTLE_ENDIAN)
    md.detail=True
    ok=True
    for i in range(0,0x20,4):
        w=struct.unpack_from("<I",d,i)[0]
        va=base+i
        if (w & 0x0F000000)==0x0A000000 and ((w>>28)&0xF)==0xE:
            mt=manual(w,va)
            # capstone second method
            ins=list(md.disasm(d[i:i+4], va))[0]
            ct=int(ins.op_str.split("#")[1],16) if "#" in ins.op_str else 0
            # op_str like "#0x40000340"
            agree=(mt==ct)
            inr=(base<=mt<base+len(d))
            print(f" off {i:#x} VA {va:#x} w {w:08x} manual->{mt:#x} capstone->{ct:#x} agree={agree} in-range={inr} {ins.mnemonic} {ins.op_str}")
            ok=ok and agree and inr
        else:
            # IRQ trampoline words (SUB etc) - still A32
            ins=list(md.disasm(d[i:i+4], va))
            print(f" off {i:#x} VA {va:#x} w {w:08x} {ins[0].mnemonic if ins else 'FAIL'} {ins[0].op_str if ins else ''}")
    # Startup non-baseline: VBAR MCR c12
    for off in [0x3B8] if "updater" in path else [0xF34]:
        w=struct.unpack_from("<I",d,off)[0]
        print(f" VBAR word at off {off:#x}: {w:08x} expect EE0C3F10 {'PASS' if w==0xEE0C3F10 else 'FAIL'}")
        # decode fields manually: opc1=(w>>21)&7, L=(w>>20)&1, CRn=(w>>16)&F, CRm=w&F, opc2=(w>>5)&7
        print(f"  fields opc1={(w>>21)&7} L={(w>>20)&1} CRn={(w>>16)&0xF} CRm={w&0xF} opc2={(w>>5)&7} -> MCR c12,c0,0 (VBAR, Virtualization ext)")
    # Literal density: count words in [0x40000000, 0x40000000+len) in first 4KB
    cnt=0
    for i in range(0,0x1000,4):
        w2=struct.unpack_from("<I",d,i)[0]
        if 0x40000000<=w2<0x40000000+len(d):
            cnt+=1
    print(f" literal pointer density first 0x1000: {cnt} words in image VA range {'PASS' if cnt>20 else 'FAIL'}")
    # Negative control: wrong base 0x40100000 would place literals out of range
    cnt2=sum(1 for i in range(0,0x1000,4) if 0x40100000<=struct.unpack_from("<I",d,i)[0]<0x40100000+len(d))
    print(f" wrong-base density: {cnt2} {'PASS (lower)' if cnt2<cnt else 'CHECK'}")
    # Competing decodings: try Thumb disasm of vector bytes
    try:
        mdt=Cs(CS_ARCH_ARM, CS_MODE_THUMB+CS_MODE_LITTLE_ENDIAN)
        bad=""
        for ins in mdt.disasm(d[0:0x10], base):
            bad+=f"{ins.mnemonic} {ins.op_str};"
        print(f" Thumb decode of vectors (should not be branch vectors): {bad[:120]}")
    except Exception as e:
        print(f" Thumb decode error {e}")
    # A64: decode first words as A64
    try:
        md64=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        bad64=""
        for ins in md64.disasm(d[0:0x20], base):
            bad64+=f"{ins.mnemonic} {ins.op_str};"
            break
        print(f" A64 decode of vectors (should not be A32 vectors): {bad64[:120]}")
    except Exception as e:
        print(f" A64 decode error {e}")
    return ok
ok1=check("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin","updater")
ok2=check("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin","main")
print(f"OVERALL {'PASS' if ok1 and ok2 else 'FAIL'}")
sys.exit(0 if ok1 and ok2 else 1)
