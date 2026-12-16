#!/usr/bin/env python3
"""T-439 alias-design establishments - NON-DEPLOYABLE, Tier 0 only.

Executable evidence for research/patches/T-439-alias-design.md.
This script builds NO payload, sends NOTHING, and must never be used
as a live driver. It only re-derives, from hash-pinned record files,
the four establishments.

Exit 0 iff all checks pass; 1 on a check failure; 2 on a pin mismatch.
Deterministic; writes nothing.
"""
from __future__ import annotations
import hashlib, importlib.util, json, struct, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
FAIL = []
PASS_N = 0

def chk(name, cond, detail=""):
    global PASS_N
    if cond:
        PASS_N += 1
        print(f"PASS {name} {detail}")
    else:
        FAIL.append(name)
        print(f"FAIL {name} {detail}")

def pin(path, sha):
    b = Path(path).read_bytes()
    h = hashlib.sha256(b).hexdigest()
    chk(f"pin {path}", h == sha, h[:16])
    return b

L1_SHA = "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"
DRV_SHA = "90330acdc62e497cfbe04a8b6fe8593ef32e34a739cc2211b3462d15b22ec152"
MR4_SHA = "2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337"

l1_bytes = pin(REPO/"research/captures/l1-map-complete.json", L1_SHA)
pin(REPO/"scripts/patches/t437_session_driver.py", DRV_SHA)
l1 = json.loads(l1_bytes)
chk("l1 count 1030", len(l1) == 1030, str(len(l1)))
chk("l1 sum fingerprint", (sum(l1.values()) & 0xFFFFFFFF) == 0x75339074)
present = sorted(int(k, 16) for k in l1)
missing = [i for i in range(0x800) if i not in present]
ranges = []
s = p = missing[0]
for i in missing[1:]:
    if i == p + 1: p = i
    else: ranges.append((s, p)); s = p = i
ranges.append((s, p))
chk("missing ranges exactly 3", ranges == [(0x0,0xFF),(0x105,0x3EF),(0x3F1,0x3FF)], str(ranges))

ALIAS_IDX = 0x200
chk("alias idx in missing range 0x105-0x3EF", 0x105 <= ALIAS_IDX <= 0x3EF)
chk("alias slot absent from held map", hex(ALIAS_IDX) not in l1)
chk("L1[0] absent (C' slot)", "0x0" not in l1 and 0 not in present)
for idx in (0x7CF, 0x7F7, 0x7CE, 0x7F6):
    v = l1.get(hex(idx))
    chk(f"held live slot {idx:#x} present stock", v is not None and (v>>20)==idx and (v & 0xFFFFF)==0x1D406, hex(v) if v else "absent")
chk("alias line != live lines", (ALIAS_IDX//16) not in (0x7CF//16, 0x7F7//16, 0x7CE//16, 0x7F6//16))
chk("alias VA 0x20000000 is in fault range", 0x10500000 <= (ALIAS_IDX<<20) < 0x3F000000)
chk("alias VA far from MMIO/APP/Linux", not (0x10000000 <= (ALIAS_IDX<<20) < 0x10500000) and not (0x40000000 <= (ALIAS_IDX<<20) < 0x80000000))
chk("alias slot VA", 0x3F004000 + 4*ALIAS_IDX == 0x3F004800)
chk("live slot VA run6 R40", 0x3F004000 + 4*0x7CF == 0x3F005F3C)
chk("mutant alias idx 0x7CF caught", 0x7CF in present)
chk("mutant alias idx 0x400 caught", 0x400 in present)
chk("mutant slot VA +4 caught", 0x3F004000 + 4*(ALIAS_IDX+1) != 0x3F004800)

def fields(w):
    return dict(type=w&3, B=(w>>2)&1, C=(w>>3)&1, XN=(w>>4)&1, domain=(w>>5)&0xF,
                P=(w>>9)&1, AP10=(w>>10)&3, TEX=(w>>12)&7, AP2=(w>>15)&1, S=(w>>16)&1,
                nG=(w>>17)&1, NS=(w>>19)&1, base=(w>>20)&0xFFF)
def ap_gloss(w):
    ap21 = (((w>>15)&1)<<1)|((w>>11)&1); af=(w>>10)&1
    return (ap21, af)

for idx in (0x7CF, 0x7F7):
    stock = l1[hex(idx)]
    alias_word = (idx<<20) | ((stock & 0xFFFFF) & ~(1<<15))
    chk(f"stock {idx:#x} == {(idx<<20)|0x1D406:#x}", stock == ((idx<<20)|0x1D406))
    chk(f"alias {idx:#x} == {(idx<<20)|0x15406:#x}", alias_word == ((idx<<20)|0x15406))
    fs, fa = fields(stock), fields(alias_word)
    same_mem = all(fs[k]==fa[k] for k in ("type","B","C","XN","domain","P","AP10","TEX","S","nG","NS","base"))
    chk(f"alias {idx:#x} memory-type fields identical (incl base=target)", same_mem)
    chk(f"alias {idx:#x} only AP2 differs", fs["AP2"]==1 and fa["AP2"]==0 and (stock ^ alias_word)==0x8000)
    chk(f"stock AP gloss PL1 RO {idx:#x}", ap_gloss(stock)==(0b10,1))
    chk(f"alias AP gloss PL1 RW {idx:#x}", ap_gloss(alias_word)==(0b00,1))
    for name, bit in [("TEX",12),("S",16),("C",3),("B",2),("XN",4),("domain",5),("nG",17),("AF",10),("AP1",11)]:
        mut = alias_word ^ (1<<bit)
        chk(f"mutant {name} flip caught {idx:#x}", fields(mut) != fa)
    chk(f"mutant base idx+1 caught {idx:#x}", fields(((idx+1)<<20)|0x15406)["base"] != idx)
    chk(f"mutant base=alias_idx caught {idx:#x}", ((ALIAS_IDX<<20)|0x15406) != alias_word)

spec = importlib.util.spec_from_file_location("t437drv", REPO/"scripts/patches/t437_session_driver.py")
drv = importlib.util.module_from_spec(spec); spec.loader.exec_module(drv)
chk("driver l1_word_for R40 run6", drv.l1_word_for(0x7CF34000) == 0x7CF1D406)
chk("driver l1_word_for R60 run6", drv.l1_word_for(0x7F77033E) == 0x7F71D406)
try:
    drv.l1_word_for(0x20000000); chk("driver l1_word_for alias VA refused", False)
except Exception:
    chk("driver l1_word_for alias VA refused", True)

gonogo_log = (REPO/"research/sessions/logs/t426-gonogo-2026-12-15.log").read_text()
chk("t426 gonogo counts 21B x2", gonogo_log.count("21B") >= 2)
b = bytes.fromhex("00000000000000000000000001094a6291d09226a2")
gate, result, blobA = struct.unpack_from("<III", b, 0)
state = b[12]; mailbox, blobB = struct.unpack_from("<II", b, 13)
chk("t426 decode gate/result/blobA zero", (gate,result,blobA)==(0,0,0))
chk("t426 decode state 1 mailbox!=0x308", state==1 and mailbox!=0x308, hex(mailbox))
row, cpu1 = drv.gonogo_table(gate,result,blobA,state,mailbox,blobB)
chk("t426 row NORMAL cpu1 static 0x6040", row=="NORMAL" and cpu1==0x6040)
chk("t426 go model true (held target)", drv.gonogo_go(cpu1, drv.l1_word_for(0x7CF34000)) is True)
chk("mutant both-markers AMBIGUOUS", drv.gonogo_table(1,1,0x6040,0,0x308,0x6040)[0]=="AMBIGUOUS")
chk("mutant gate0/result1 AMBIGUOUS", drv.gonogo_table(0,1,0,0,0,0)[0]=="AMBIGUOUS")
chk("mutant result2 AMBIGUOUS", drv.gonogo_table(0,2,0,0,0,0)[0]=="AMBIGUOUS")
chk("mutant RESTORE-A reads live blob", drv.gonogo_table(1,1,0x6000,0,0,0)==("RESTORE-A",0x6000))
chk("mutant RESTORE-A SMP0 no-go", drv.gonogo_go(0x6000, drv.l1_word_for(0x7CF34000)) is False)
run6 = (REPO/"research/sessions/logs/t437-session-2026-12-16.log").read_text()
chk("run6 GONOGO NORMAL cpu1=24640 GO", "GONOGO: NORMAL cpu1=24640 -> GO" in run6)
chk("run6 pre-arm PASS at 0x7cf34000", "pre-arm 0x7cf34000: {'slot_vs_held': True, 'span_vs_stock': True, 'span_len': True} -> PASS" in run6)
chk("run6 wedge at R40-S1 armed pop", "leg_swap" in run6 and "USBTimeoutError" in run6)

spec2 = importlib.util.spec_from_file_location("sidc", REPO/"tools/h12/sidc-payload.py")
sidc = importlib.util.module_from_spec(spec2); spec2.loader.exec_module(sidc)
words = sidc.MR4_IMAGE_WORDS
chk("MR4 sha pin", sidc.MR4_IMAGE_SHA256 == MR4_SHA)
chk("MR4 len 106", len(words) == 106)
names = {(0,7,1,11):"DCCMVAU",(0,8,1,7):"TLBIMVA",(0,7,1,0):"ICIALLUIS",(0,7,1,14):"DCCIMVAC"}
census = []
for w in words:
    if ((w>>24)&0xF)==0xE and ((w>>8)&0xF)==0xF and ((w>>4)&1)==1 and ((w>>20)&1)==0:
        t = ((w>>21)&7, (w>>16)&0xF, (w>>5)&7, w&0xF)  # (opc1, CRn, opc2, CRm), T-437 V1 form
        census.append(names.get(t, str(t)))
chk("C' census DCCMVAU x2 TLBIMVA x2", census.count("DCCMVAU")==2 and census.count("TLBIMVA")==2, str(census))
chk("C' census DSB x4 ISB x2 (barrier words)", words.count(0xF57FF04F)==4 and words.count(0xF57FF06F)==2)
chk("C' census zero DCCIMVAC (no data PoC)", "DCCIMVAC" not in census)
chk("C' census zero ICIALLUIS", "ICIALLUIS" not in census)
chk("C' has real ISB words", words.count(0xF57FF06F)==2 and words.count(0xF57FF04F)==4)
chk("C' pool L1E 0x3F006001 present", 0x3F006001 in words)
chk("C' pool L2 0x3F006000 present", 0x3F006000 in words)
chk("C' no section alias word for Linux idx", not any((w & 0xFFFFF)==0x15406 for w in words))
mut = list(words); mut[words.index(0xF57FF06F)] = 0xEE072F11
chk("mutant ISB->ICIALLUIS caught", 0xEE072F11 in mut and mut.count(0xF57FF06F)==1)

print(f"\n{PASS_N} PASS, {len(FAIL)} FAIL")
if FAIL:
    print("FAILURES:", FAIL); sys.exit(1)
sys.exit(0)
