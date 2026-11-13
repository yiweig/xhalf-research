#!/usr/bin/env python3
"""T-062 whole-image direct xref scan (fresh implementation).

Read-only. Counts direct B (any cond), BL (any cond, correctly distinguished
from BLX by cond==1111), BLX-imm (including H bit), and aligned literal-pointer
words for the T-062 decision-critical targets. Negative controls included.

Exit 0 iff negative controls and pinned positive counts hold.
"""
import sys, struct, hashlib

BIN = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000

TARGETS = [0x405DAA2C, 0x40518C10, 0x405DD6C0, 0x405DD6B0, 0x405DD6C8,
           0x40125E4C, 0x4015B840, 0x4051D918, 0x405DA930, 0x40125D98,
           0x405DD4F0, 0x4038D6D0]

def b_target(va, word):
    imm = word & 0xFFFFFF
    if imm & 0x800000: imm -= 1<<24
    return (va + 8 + (imm<<2)) & 0xFFFFFFFF
def blx_target(va, word):
    imm = word & 0xFFFFFF
    h = (word>>24) & 1
    if imm & 0x800000: imm -= 1<<24
    return (va + 8 + (imm<<2) + (h<<1)) & 0xFFFFFFFF

def main():
    d = open(BIN,"rb").read()
    assert hashlib.sha256(d).hexdigest()==SHA
    n=len(d)
    hits={t:{"B":[],"BL":[],"BLX":[],"ptr":[]} for t in TARGETS}
    for off in range(0, n-3, 4):
        va=BASE+off
        word=struct.unpack_from("<I", d, off)[0]
        cond=(word>>28)&0xF
        if (word & 0xFE000000)==0xFA000000:
            t=blx_target(va,word)
            if t in hits: hits[t]["BLX"].append(va)
        elif (word & 0x0F000000)==0x0B000000:
            # BL any cond (bit24=1)
            t=b_target(va,word)
            if t in hits: hits[t]["BL"].append((va,cond))
        elif (word & 0x0E000000)==0x0A000000 and cond!=0xF:
            # B any cond (bit24=0)
            t=b_target(va,word)
            if t in hits: hits[t]["B"].append((va,cond))
        if word in hits:
            hits[word]["ptr"].append(va)
    fails=[]
    def expect(name, got, want):
        if got==want:
            print(f"PASS {name}")
        else:
            fails.append(name)
            print(f"FAIL {name}: got {got} want {want}")
    for t in TARGETS:
        h=hits[t]
        print(f"\ntarget {t:#x}")
        print(f"  B  {len(h['B'])}: "+", ".join(f"{v:#x}(c{c:x})" for v,c in h['B'][:12]))
        print(f"  BL {len(h['BL'])}: "+", ".join(f"{v:#x}(c{c:x})" for v,c in h['BL'][:12]))
        print(f"  BLX{len(h['BLX'])}: "+", ".join(f"{v:#x}" for v in h['BLX'][:12]))
        print(f"  ptr{len(h['ptr'])}: "+", ".join(f"{v:#x}" for v in h['ptr'][:12]))
    expect("BL->init is only 0x405dd724", [v for v,_ in hits[0x405DAA2C]["BL"]], [0x405DD724])
    expect("B->init empty", hits[0x405DAA2C]["B"], [])
    expect("BLX->init empty", hits[0x405DAA2C]["BLX"], [])
    expect("ptr->init empty", hits[0x405DAA2C]["ptr"], [])
    expect("BL->save wrapper only 0x405dad44", [v for v,_ in hits[0x40518C10]["BL"]], [0x405DAD44])
    expect("B->mode block only 0x405dd6ac", [v for v,_ in hits[0x405DD6C0]["B"]], [0x405DD6AC])
    expect("no B->uvc block", hits[0x405DD6B0]["B"], [])
    expect("no B->mode mov", hits[0x405DD6C8]["B"], [])
    expect("BL->selector only 0x405daae8", [v for v,_ in hits[0x405DA930]["BL"]], [0x405DAAE8])
    expect("BL->gate count 3", len(hits[0x4051D918]["BL"]), 3)
    expect("BL->load wrapper count 5", len(hits[0x40125D98]["BL"]), 5)
    expect("BL->writer count 62", len(hits[0x40125E4C]["BL"]), 62)
    expect("B->writer count 9", len(hits[0x40125E4C]["B"]), 9)
    expect("B->entry only 0x40518424", [v for v,_ in hits[0x405DD4F0]["B"]], [0x40518424])
    # negative controls
    ctrl=0x40100000; c=0
    for off in range(0, n-3, 4):
        va=BASE+off; word=struct.unpack_from("<I", d, off)[0]
        if (word & 0x0F000000)==0x0B000000 and b_target(va,word)==ctrl:
            c+=1
    expect("neg ctrl 0x40100000 BL=0", c, 0)
    ctrl2=0x40100004; c2=0; b2=0; x2=0
    for off in range(0, n-3, 4):
        va=BASE+off; word=struct.unpack_from("<I", d, off)[0]
        cond=(word>>28)&0xF
        if (word & 0xFE000000)==0xFA000000 and blx_target(va,word)==ctrl2: x2+=1
        elif (word & 0x0F000000)==0x0B000000 and b_target(va,word)==ctrl2: c2+=1
        elif (word & 0x0E000000)==0x0A000000 and cond!=0xF and b_target(va,word)==ctrl2: b2+=1
    expect("neg ctrl 0x40100004 all zero", (c2,b2,x2), (0,0,0))
    # BLX H trap control: synthetic
    expect("BLX H=1 synthetic target", blx_target(0x2000, 0xFB000000), 0x2008+2)
    print(f"\nfailures={len(fails)}")
    sys.exit(0 if not fails else 1)

if __name__=="__main__":
    main()
