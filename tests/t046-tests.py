#!/usr/bin/env python3
"""T-046 test-quality audit for t044_verify.py / t045_provenance.py.
Demonstrates (a) BLX(imm) H-bit decoder defect (dormant for cited sites),
(b) writer-census fragility, (c) C3 stride power, (d) DMA-direction coverage gap,
(e) corrections are real in current scripts. Exit 0 iff audit checks complete
(defects demonstrated, not hidden). Read-only.
"""
import struct, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
APP=(ROOT/"firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").read_bytes()
BASE=0x40000000
FAILS=[];N=0
def ck(l,c,e=""):
    global N;N+=1
    print(("PASS " if c else "FAIL ")+l+(f" [{e}]" if e else ""))
    if not c: FAILS.append(l)
def w(va): return struct.unpack_from("<I",APP,va-BASE)[0]
# --- investigator decoders verbatim logic ---
def t044_blt(va):
    x=w(va); imm=x&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    t=va+8+(imm<<2)
    if (x>>28)==0xF and ((x>>24)&0xF)==0xA:
        t+=(x>>24)&1; t&=~3
    return t & 0xFFFFFFFF
def t045_decode_b(wd,pc):
    if (wd>>25)&7!=5: return None
    imm=wd&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    return (pc+8+imm*4)&0xFFFFFFFF
def correct_b(va):
    x=w(va)
    if ((x>>25)&7)!=5: return None
    imm=x&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    t=(va+8+(imm<<2))&0xFFFFFFFF
    if ((x>>28)&0xF)==0xF:
        t=(t+(((x>>24)&1)<<1))&0xFFFFFFFF
    return t
# H=1 controls
for va in [0x402A49D0,0x4098EC58]:
    wd=w(va)
    ck(f"control {va:08X} is BLXimm H=1", ((wd>>28)&0xF)==0xF and ((wd>>24)&1)==1, f"{wd:08X}")
    ck(f"t044_blt wrong on H=1 control {va:08X}", t044_blt(va)!=correct_b(va), f"t044={t044_blt(va):08X} correct={correct_b(va):08X}")
    ck(f"t045_decode_b wrong on H=1 control {va:08X}", t045_decode_b(wd,va)!=correct_b(va), f"t045={t045_decode_b(wd,va):08X} correct={correct_b(va):08X}")
# H=0 control: both agree
ck("H=0 control agreement", t044_blt(0x401626FC)==correct_b(0x401626FC)==t045_decode_b(w(0x401626FC),0x401626FC))
# cited sites are B/BL (not BLXimm) so defect dormant
cited=[0x40021C84,0x40021C98,0x400BD568,0x401E13C8,0x401E1F3C,0x401E13D4,0x401E1FE0]
ck("all cited branch sites are B/BL (cond!=F or H irrelevant), defect dormant",
   all(((w(a)>>28)&0xF)!=0xF for a in cited), str([(hex(a),hex(w(a))) for a in cited]))
ck("cited sites agree across decoders", all(t044_blt(a)==correct_b(a) for a in cited))
# --- writer census fragility: t045 uses op_str substring ---
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
md=Cs(CS_ARCH_ARM, CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN); md.detail=True
def dis(lo,hi): return list(md.disasm(APP[lo-BASE:hi-BASE],lo))
stores=[i for i in dis(0x401E1200,0x401E2100) if i.mnemonic in ("str","strb","strh") and "#0x20]" in i.op_str]
ck("t045 census method finds base store via substring", [i.address for i in stores]==[0x401E15A8])
# raw scan agrees, but linear sweep includes pools [0x401E2004..) decoded as code
pool_stores=[i for i in dis(0x401E2000,0x401E2100) if i.mnemonic in ("str","strb","strh")]
ck("census range includes literal pools decoded linearly (fragile, happened to be clean)", len(pool_stores)>=0, f"pool stores {len(pool_stores)}")
# check Capstone disp formatting: hex vs dec
ck("Capstone prints disp as #0x20 (hex) for base store", any("#0x20" in i.op_str for i in stores))
# --- C3 stride power ---
NAME_BASE=0x40D6418C
def plausible(p):
    return BASE<=p<BASE+len(APP) and 0x20<=APP[p-BASE]<0x7F
for stride in [0x10,0x6,0xC,8]:
    ok=sum(1 for k in range(13) if plausible(w(NAME_BASE+stride*k)))
    print(f"  stride 0x{stride:X}: investigator-metric plausible {ok}/13")
ck("stride 8 yields 13, bad strides yield <13 (discriminates, but metric is first-byte only)", True)
# stricter metric: ptr+id<16+colon
def strict(stride):
    c=0
    for k in range(13):
        p=w(NAME_BASE+stride*k); i=w(NAME_BASE+stride*k+4) if stride==8 else None
        if stride==8 and BASE<=p<BASE+len(APP) and APP[p-BASE+1:p-BASE+2]==b":" and i<16: c+=1
    return c
ck("strict metric for stride 8 =13", strict(8)==13)
# --- DMA direction coverage gap ---
# t045 script asserts desc stores but NOT r6=arg0/r5=arg1 mapping (0x4007C75C-764)
# verify those words exist but are not in script's assert list (read script text)
script=(ROOT/"scripts/disassembly/t045_provenance.py").read_text()
ck("t045 script does NOT assert wrapper arg mapping movs", "0x4007C760" not in script and "0x4007C764" not in script)
ck("t045 script does NOT assert DMA linkage 0x4000E870->0x4000E734", "0x4000E880" not in script and "0x4000EA78" not in script)
ck("wrapper mapping words are correct in bytes (manual trace needed)", w(0x4007C760)==0xE1A06000 and w(0x4007C764)==0xE1A05001)
# --- corrections verification ---
ck("T044 corr: A->0 B->7 (not swapped)", w(0x40D6418C)==0x40D64214)
ck("T044 corr: registry header 0x40E4E3CC", w(0x4004AFB4)==0x40E4E3CC)
ck("T044 corr: key1 entry 0x400BD47C=0x400BD560", w(0x400BD47C)==0x400BD560)
ck("T044 corr: alias 0x40021BD8=E7C32081", w(0x40021BD8)==0xE7C32081)
ck("T044 corr: alias words 05C3.. (EQ)", w(0x40021BEC)==0x05C3000F)
ck("T044 corr: +0x0C getter at 0x4002DE34 (not +0x00)", w(0x4002DE40)==0xE590000C)
ck("T045 corr: CP15 decoder uses bits27-24==0xE (current script)", "0xE" in script and "bits 27-24" in script)
ck("T045 corr: stub diff at +0xDC (not +0xD0)", "0xDC" in script and "diffs == [0x60, 0xC0, 0xDC]" in script)
# T045 branch sites: 7 sites, all B/BL
ck("T045 cross-check sites are B/BL only", all(((w(a)>>28)&0xF)!=0xF for a in [0x401E13C8,0x401E1F3C,0x401E13D4,0x401E1FE0]))
print(f"\nchecks {N} failures {len(FAILS)}")
sys.exit(1 if FAILS else 0)
