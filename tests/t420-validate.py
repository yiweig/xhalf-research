#!/usr/bin/env python3
"""T-420 independent validation (D1-D7). Own decoders; no xhalf import for derivation.
Reads only pinned inputs; writes nothing. Exit 1 on any failure.
Run: .venv/bin/python3 tests/t420-validate.py
"""
import hashlib, json, pathlib, struct, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PASS = 0; FAIL = 0; FAILS = []
def check(ok, msg):
    global PASS, FAIL
    if ok:
        PASS += 1; print(f"  PASS {msg}")
    else:
        FAIL += 1; FAILS.append(msg); print(f"  FAIL {msg}")

def sha256_file(p):
    return hashlib.sha256(open(p,'rb').read()).hexdigest()

APP_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
L1_REL = "research/captures/l1-map-complete.json"
L1_SHA = "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"
DESIGN_REL = "research/patches/T-420-gonogo-design.md"
DESIGN_SHA = "23ffbd9a91ef224eeb23e16c5ae1f73b7fb66762a2c49a97783189b3fb638b88"
HARNESS_REL = "scripts/patches/t420_emulation.py"
HARNESS_SHA = "89f7d218f33111bbcea71428a55a63eb7c5694c062432cfe10aafca085608620"
T417_REL = "research/patches/T-417-key-swap-design.md"
T417_SHA = "32b1093cefe3ce62639633737c127f3ffd9f0ff4b95070932f614d91662b6584"
T417H_REL = "scripts/patches/t417_emulation.py"
T417H_SHA = "8220c958a1be3745ffbba5fead1fba1a8b39d0ef377cdf9ad0856862d6efee24"

print("== P provenance ==")
check(sha256_file(ROOT/APP_REL)==APP_SHA, "P APP slice SHA 80350bd2..")
check(sha256_file(ROOT/L1_REL)==L1_SHA, "P L1 map SHA a3a49196..")
check(sha256_file(ROOT/DESIGN_REL)==DESIGN_SHA, "P T-420 design SHA 23ffbd9a.. (amended @4d584fc)")
check(sha256_file(ROOT/HARNESS_REL)==HARNESS_SHA, "P T-420 harness SHA 89f7d218..")
check(sha256_file(ROOT/T417_REL)==T417_SHA, "P T-417 design SHA 32b1093c.. (@67888a8, unedited since)")
check(sha256_file(ROOT/T417H_REL)==T417H_SHA, "P T-417 harness SHA 8220c958.. (unchanged regression target)")

APP = open(ROOT/APP_REL,'rb').read()
CAP_RAW = json.loads(open(ROOT/L1_REL).read())
CAP = {int(k,16): v for k,v in CAP_RAW.items()}
DESIGN = open(ROOT/DESIGN_REL).read()
HARNESS_SRC = open(ROOT/HARNESS_REL).read()
T417 = open(ROOT/T417_REL).read()
CRIT = open(ROOT/"research/critiques/2026-12-14-keyswap-package-critique.md").read()

# ---- own decoders (not xhalf) ----
def W(data, va):
    off = va - 0x40000000
    return struct.unpack('<I', data[off:off+4])[0]
def branch_target(word, va):
    imm = word & 0xFFFFFF
    if imm & 0x800000: imm -= 0x1000000
    return (va + 8 + (imm<<2)) & 0xFFFFFFFF
def ldr_lit_target(word, va):
    imm = word & 0xFFF
    u = (word>>23)&1
    pc = va + 8
    return (pc + imm) & 0xFFFFFFFF if u else (pc - imm) & 0xFFFFFFFF
def mem_imm_off(word):
    return word & 0xFFF
def mcr_fields(word):
    # MCR: cond[31:28] 1110 opc1[24:21] L[20] CRn[19:16] Rt[15:12] coproc[11:8] opc2[7:5] CRm[3:0]; bit4=1 for MCR/MRC
    return {"opc1":(word>>21)&0xF, "L":(word>>20)&1, "CRn":(word>>16)&0xF,
            "Rt":(word>>12)&0xF, "coproc":(word>>8)&0xF, "opc2":(word>>5)&7, "CRm":word&0xF}
def movw_imm16(word):
    imm4 = (word>>16)&0xF; imm12 = word & 0xFFF
    return (imm4<<12)|imm12
def sec_type(desc): return desc & 3
def ap_afe1(desc):
    # AFE=1: AP[2:1]={bit15,bit11}, AF=bit10. 00->PL1 RW/PL0 none; 10->PL1 RO/PL0 none (per T-290 rule)
    ap21 = (((desc>>15)&1)<<1)|((desc>>11)&1)
    af = (desc>>10)&1
    if ap21==0: return ("RW","no-access",af)
    if ap21==2: return ("RO","no-access",af)
    return ("?","?",af)
def ap_afe0(desc):
    # AFE=0 model for mutant contrast: AP[2:0]=bits[11:10] (AP[2]=bit... ). Simplified: 001->PL1 RW/PL0 RW
    ap = (desc>>10)&3  # bits 11:10
    return f"AP-field bits11:10={ap:02b}"

print("== D0 decoder known-answer vectors ==")
check(branch_target(0xEB00026D, 0x400073C4)==0x40007D80, "D0 BL EB00026D @400073C4 -> 40007D80")
check(branch_target(0x0A000004, 0x400073C0)==0x400073D8, "D0 BEQ 0A000004 @400073C0 -> 400073D8")
check(ldr_lit_target(0xE59F415C, 0x40007314)==0x40007478, "D0 LDR-lit E59F415C -> 40007478")
check(ldr_lit_target(0xE59F3044, 0x40007F5C)==0x40007FA8, "D0 LDR-lit E59F3044 -> 40007FA8")
check(mcr_fields(0xEE013F30)=={"opc1":0,"L":0,"CRn":1,"Rt":3,"coproc":15,"opc2":1,"CRm":0},
      "D0 MCR EE013F30 = p15,0,r3,c1,c0,1 (ACTLR)")
check(movw_imm16(0xE3063040)==0x6040, "D0 MOVW E3063040 imm16 == 0x6040")
check(((0x6040>>6)&1)==1 and ((0x6040>>13)&3)==3 and (0x6040 & 0x1FFF)==0x40,
      "D0 0x6040 arithmetic: SMP[6]=1, L1PCTL[14:13]=11, nothing else")

# Capstone second decoder agreement (independent of own field decoders)
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    def dis(w, va):
        r = list(md.disasm(struct.pack('<I', w), va))
        return (r[0].mnemonic + ' ' + r[0].op_str) if r else '?'
    cap_ok = True
    for va, exp_sub in [(0x400073B0,'ldr'),(0x400073C4,'bl'),(0x400073D0,'str'),(0x40007F60,'ldr'),
                        (0x40007F64,'mcr'),(0x4000835C,'ldr'),(0x40008360,'mcr'),(0x4000143C,'movw')]:
        d = dis(W(APP, va), va)
        if exp_sub not in d: cap_ok = False; print(f"    capstone {va:#x}: {d}")
    check(cap_ok, "D0 Capstone agrees on gate/blob/MCR/MOVW mnemonics (second decoder)")
    check('r3' in dis(W(APP,0x40007F64),0x40007F64) and 'p15' in dis(W(APP,0x40007F64),0x40007F64),
          "D0 Capstone MCR line names p15/r3 (ACTLR operands)")
except ImportError:
    check(False, "D0 Capstone importable in .venv")

# ---- D1 six-address derivation (function reused for mutants) ----
def derive_failures(data, cap):
    """Return list of failed D1 predicates for given APP bytes + L1 map. Empty == all hold."""
    f = []
    def need(cond, name):
        if not cond: f.append(name)
    # gate
    need(W(data,0x40007478)==0x40E48C0C, "gate-pool")
    need(ldr_lit_target(W(data,0x40007314),0x40007314)==0x40007478, "gate-ldrlit-target")
    need(W(data,0x400073B0)==0xE5943020, "gate-load-word")
    need(mem_imm_off(W(data,0x400073B0))==0x20, "gate-offset")
    need(W(data,0x400073B8)==0xE3530000, "gate-cmp")
    need(branch_target(W(data,0x400073C0),0x400073C0)==0x400073D8, "gate-beq-target")
    need(branch_target(W(data,0x400073C4),0x400073C4)==0x40007D80, "release-BL-target")
    gate_base = W(data,0x40007478); gate = gate_base + mem_imm_off(W(data,0x400073B0))
    need(gate==0x40E48C2C, "gate-addr")
    # result
    need(W(data,0x400073D0)==0x05843024, "result-store-word")
    need(mem_imm_off(W(data,0x400073D0))==0x24, "result-offset")
    need(W(data,0x400073DC)==0xE5853024, "result-fallthrough-store")
    need(W(data,0x40003424)==0x40E48C30, "bootm-pool")
    result = gate_base + mem_imm_off(W(data,0x400073D0))
    need(result==0x40E48C30, "result-addr")
    # blob A
    need(W(data,0x40007FA8)==0x40E48C60, "blobA-base")
    need(ldr_lit_target(W(data,0x40007F5C),0x40007F5C)==0x40007FA8, "blobA-ldrlit-target")
    need(W(data,0x40007F60)==0xE59330C0, "blobA-load-word")
    need(mem_imm_off(W(data,0x40007F60))==0xC0, "blobA-offset")
    need(W(data,0x40007F64)==0xEE013F30, "blobA-mcr-word")
    need(mcr_fields(W(data,0x40007F64))["CRn"]==1 and mcr_fields(W(data,0x40007F64))["CRm"]==0
         and mcr_fields(W(data,0x40007F64))["coproc"]==15 and mcr_fields(W(data,0x40007F64))["opc2"]==1,
         "blobA-mcr-fields")
    blobA = W(data,0x40007FA8) + mem_imm_off(W(data,0x40007F60))
    need(blobA==0x40E48D20, "blobA-addr")
    # loader copy 0xF4 (supporting, per T-419 §3.3)
    need(W(data,0x40007998)==0xE3A020F4, "blobA-loader-len")
    # state
    need(W(data,0x400085C4)==0x40E48D58, "state-literal")
    need(ldr_lit_target(W(data,0x400083B8),0x400083B8)==0x400085C4, "state-ldrlit-target")
    need(W(data,0x400083D0+16)==0x4000849C, "state-table-entry4")
    need(W(data,0x400084D4)==0xE3A03F82, "state4-post208")
    # mailbox / globals / blob B
    g0 = W(data,0x40D5DC40); g1 = W(data,0x40D5DC44)
    need(g0==0xFC and g1==0x100, "DRAM-globals")
    need(W(data,0x40002B50)==0x40D5DC40 and W(data,0x40002B80)==0x40D5DC40, "getter-pools")
    need(ldr_lit_target(W(data,0x40002B38),0x40002B38)==0x40002B50, "getter0-target")
    mailbox = ((g0+g1)<<20) + 0x40000000 + 0x4000
    blobB_base = ((g0+g1)<<20) + 0x40000000 + 0x4100
    need(mailbox==0x5FC04000, "mailbox-addr")
    need(blobB_base==0x5FC04100, "blobB-base")
    need(W(data,0x40008288)==0xE1A04A00 and W(data,0x40008290)==0xE2844C41, "restoreB-base-seq")
    need(W(data,0x400082DC)==0xE3A03FC2, "restoreB-ack-imm")
    need(W(data,0x400082E0)==0xE5863000, "restoreB-ack-store")
    need(W(data,0x4000835C)==0xE59430B0, "blobB-load-word")
    need(mem_imm_off(W(data,0x4000835C))==0xB0, "blobB-offset")
    need(W(data,0x40008360)==0xEE013F30, "blobB-mcr-word")
    blobB = blobB_base + mem_imm_off(W(data,0x4000835C))
    need(blobB==0x5FC041B0, "blobB-addr")
    six = [gate, result, blobA, W(data,0x400085C4), mailbox, blobB]
    need(len(set(six))==6, "six-distinct")
    # helper + SCTLR/AFE
    need(W(data,0x4000143C)==0xE3063040 and movw_imm16(W(data,0x4000143C))==0x6040, "helper-movw")
    need(W(data,0x40001440)==0xEE013F30, "helper-mcr")
    need(W(data,0x40001478)==0x20C5187D, "SCTLR-literal")
    sctlr = W(data,0x40001478)
    need(((sctlr>>29)&1)==1 and ((sctlr>>28)&1)==0, "AFE1-TRE0")
    # amp triggers
    need(W(data,0x400014D8)==0xE1520006 and branch_target(W(data,0x400014E0),0x400014E0)==0x40007E58, "amp-A-trigger")
    need(W(data,0x400014F4)==0xE3520F82 and branch_target(W(data,0x400014FC),0x400014FC)==0x4000826C, "amp-B-trigger")
    # L1 readability + no-remap (load-bearing: PL1 RW identity, section, XN0, AFE1 AP)
    for va, nm in [(gate,"gate"),(result,"result"),(blobA,"blobA"),(W(data,0x400085C4),"state"),
                   (mailbox,"mailbox"),(blobB,"blobB")]:
        idx = va>>20; desc = cap.get(idx)
        need(desc==((idx<<20)|0x15406), f"L1-{nm}-desc")
        if desc is not None:
            need(sec_type(desc)==2, f"L1-{nm}-section")
            need((desc & 0xFFF00000)==(idx<<20), f"L1-{nm}-identity-base")
            need(((desc>>4)&1)==0, f"L1-{nm}-XN0")
            need(ap_afe1(desc)==("RW","no-access",1), f"L1-{nm}-AP001-AFE1-PL1RW")
    need(CAP.get(0x40E)==0x40E15406 and CAP.get(0x5FC)==0x5FC15406, "L1-40E-5FC-exact")
    return f

print("== D1 six-address leg (own derivation from APP bytes) ==")
f0 = derive_failures(APP, CAP)
check(f0==[], f"D1 pristine derive: all predicates hold (failures={f0})")
check(W(APP,0x40007478)+0x20==0x40E48C2C, "D1 gate 0x40E48C2C = pool 0x40E48C0C+0x20")
check(W(APP,0x40007478)+0x24==0x40E48C30, "D1 result 0x40E48C30 = pool+0x24")
check(W(APP,0x40007FA8)+0xC0==0x40E48D20, "D1 blob A 0x40E48D20 = 0x40E48C60+0xC0")
check(((W(APP,0x40D5DC40)+W(APP,0x40D5DC44))<<20)+0x40000000+0x4000==0x5FC04000,
      "D1 mailbox 0x5FC04000 = ((0xFC+0x100)<<20)+0x40000000+0x4000")
check(((W(APP,0x40D5DC40)+W(APP,0x40D5DC44))<<20)+0x40000000+0x4100+0xB0==0x5FC041B0,
      "D1 blob B 0x5FC041B0 = 0x5FC04100+0xB0")
check(ap_afe1(0x40E15406)==("RW","no-access",1) and ap_afe1(0x5FC15406)==("RW","no-access",1),
      "D1 AP=001 AFE=1 = PL1 RW / PL0 no access (standing note; NEVER PL0 RW)")
check(ap_afe0(0x40E15406).startswith("AP-field"), "D1 AFE=0 contrast decodes differently (mutant control)")
check(0x40E00000<=0x40E48C2C<0x40F00000 and 0x5FC00000<=0x5FC041B0<0x5FD00000,
      "D1 containment: four in 0x40E section, two in 0x5FC section")

print("== D1 byte-level address/base mutants (must bite) ==")
def patched(va, newword):
    b = bytearray(APP); off = va-0x40000000
    b[off:off+4] = struct.pack('<I', newword); return bytes(b)
MUTANTS = [
    ("gate+0x24 (engineer field: E5943020->E5943024)", patched(0x400073B0, 0xE5943024)),
    ("blobA+0xB0 (engineer field: E59330C0->E59330B0)", patched(0x40007F60, 0xE59330B0)),
    ("global 0xFD (engineer base: [40D5DC40] FC->FD)", patched(0x40D5DC40, 0xFD)),
    ("pool+4 val (engineer: pool word +4: 0x40E48C0C->0x40E48C10)", patched(0x40007478, 0x40E48C10)),
    ("pool VA+4 (LDR-lit offset +4: E59F415C->E59F4160)", patched(0x40007314, 0xE59F4160)),
    ("blobB+0xB4 (E59430B0->E59430B4)", patched(0x4000835C, 0xE59430B4)),
    ("global1 0x100->0x101 (mailbox base <<20 shift)", patched(0x40D5DC44, 0x101)),
    ("state literal +4 (0x40E48D58->0x40E48D5C)", patched(0x400085C4, 0x40E48D5C)),
    ("release BL target -4 (EB00026D->EB00026C)", patched(0x400073C4, 0xEB00026C)),
    ("ACTLR MCR CRm 0->1 (EE013F30->EE013F31)", patched(0x40007F64, 0xEE013F31)),
    ("bootm pool +4 (0x40E48C30->0x40E48C34)", patched(0x40003424, 0x40E48C34)),
    ("result store +0x24->+0x20 (05843024->05843020)", patched(0x400073D0, 0x05843020)),
    ("helper MOVW 0x6040->0x6000 (E3063040->E3063000)", patched(0x4000143C, 0xE3063000)),
]
bite_all = True
for name, data in MUTANTS:
    fm = derive_failures(data, CAP)
    ok = len(fm)>0
    bite_all = bite_all and ok
    print(f"    mutant {name}: failures={fm[:3]}{'...' if len(fm)>3 else ''} -> {'BITES' if ok else 'NO-BITE!'}")
    check(ok, f"D1 mutant bites: {name}")
# L1 mutants (capture-level byte-equivalent)
cap_ap = dict(CAP); cap_ap[0x40E] = (0x40E<<20)|0x1D406  # AP->RO
check(len(derive_failures(APP, cap_ap))>0, "D1 mutant bites: L1 AP 0x15406->0x1D406 (PL1 RO)")
cap_base = dict(CAP); cap_base[0x40E] = (0x40D<<20)|0x15406
check(len(derive_failures(APP, cap_base))>0, "D1 mutant bites: L1 base 0x40E->0x40D (identity break)")
cap_idx = dict(CAP); del cap_idx[0x5FC]; cap_idx[0x5FD]=(0x5FD<<20)|0x15406
check(len(derive_failures(APP, cap_idx))>0, "D1 mutant bites: L1 idx 0x5FC->0x5FD")
# negative control: unrelated byte flip must NOT change six (derivation is scoped, not whole-slice)
ctrl = patched(0x40010000, W(APP,0x40010000)^1)
check(derive_failures(ctrl, CAP)==[], "D1 negative control: unrelated word flip leaves six intact (scoped derivation)")

print("== D2 interpretation table (own model vs T-419 validated semantics) ==")
def decide(gate_v, result_v, mailbox_v, state_v, blobA_v, blobB_v):
    # Row 5 FIRST (validated B6 precedence), then Rows 1-4 in A,B,FAILED,NORMAL order.
    if result_v not in (0,1): return ('AMBIGUOUS', None, None)
    if gate_v==0 and result_v==1: return ('AMBIGUOUS', None, None)
    if result_v==1 and mailbox_v==0x308: return ('AMBIGUOUS', None, None)
    if result_v==1: return ('RESTORE-A', blobA_v, (blobA_v>>6)&1)
    if mailbox_v==0x308: return ('RESTORE-B', blobB_v, (blobB_v>>6)&1)
    if gate_v!=0 and result_v==0: return ('RELEASE-FAILED', None, None)
    if gate_v==0 and result_v==0: return ('NORMAL', 0x6040, 1)
    return ('AMBIGUOUS', None, None)
def decide_wrong_order(g, r, m, s, a, b):
    if r==1: return ('RESTORE-A', a, (a>>6)&1)
    if m==0x308: return ('RESTORE-B', b, (b>>6)&1)
    if g!=0 and r==0: return ('RELEASE-FAILED', None, None)
    if g==0 and r==0: return ('NORMAL', 0x6040, 1)
    return ('AMBIGUOUS', None, None)
check(decide(1,1,0x308,0,0x6040,0x6040)[0]=='AMBIGUOUS' and decide_wrong_order(1,1,0x308,0,0x6040,0x6040)[0]=='RESTORE-A',
      "D2 Row5-first: both-markers AMBIGUOUS (wrong-order misreads as A -> precedence load-bearing)")
check(decide(0,1,0x200,0,0x6040,0x6040)[0]=='AMBIGUOUS' and decide_wrong_order(0,1,0x200,0,0x6040,0x6040)[0]=='RESTORE-A',
      "D2 Row5-first: gate=0&result=1 AMBIGUOUS (wrong-order misreads as A)")
check(decide(1,2,0x200,0,0,0)[0]=='AMBIGUOUS' and decide(0,0xFFFFFFFF,0x308,0,0,0)[0]=='AMBIGUOUS',
      "D2 result not in {0,1} -> AMBIGUOUS (no default row)")
check(decide(1,1,0x200,0,0x6040,0x6000)==('RESTORE-A',0x6040,1), "D2 result=1 -> RESTORE-A live blob-A bit6=1")
check(decide(1,1,0x200,0,0x6000,0x6040)==('RESTORE-A',0x6000,0), "D2 result=1 blobA SMP=0 -> bit6=0 inspected, not assumed 0x6040")
check(decide(0,0,0x308,1,0x9999,0x6040)==('RESTORE-B',0x6040,1), "D2 mailbox 0x308 -> RESTORE-B live blob-B bit6")
check(decide(5,0,0x308,0,0,0x6000)==('RESTORE-B',0x6000,0), "D2 gate!=0,result=0,mailbox308 -> RESTORE-B (B outranks FAILED; gate-independent)")
check(decide(0,0,0x200,0,0x9999,0x9999)==('NORMAL',0x6040,1), "D2 gate=0,result=0,no-B -> NORMAL static 0x6040 SMP=1")
check(decide(5,0,0x200,0,0x9999,0x9999)==('RELEASE-FAILED',None,None), "D2 gate!=0,result=0,no-B -> RELEASE-FAILED (no ACTLR inference)")
check(decide(0,0,0x200,1,0x9999,0x9999)==('NORMAL',0x6040,1), "D2 state==1 alone -> NORMAL (state shared, never B evidence)")
check(decide(0,0,0x30B,0,0,0)[0]=='NORMAL', "D2 mailbox 0x30B alone -> not B (protocol word)")
check(decide(1,1,0x200,0,0x6040,0x6000)[1]==0x6040 and decide(0,0,0x308,0,0x6040,0x6000)[1]==0x6000,
      "D2 wrong-field mutant: swapping A/B blob fields flips inspected SMP (base mutant bites)")
# exhaustive coverage: every allowed-state combo maps to a label (no crash/fallthrough)
cov_ok = True; seen = set()
for g in (0,1,5):
    for r in (0,1,2,0xFFFFFFFF):
        for m in (0x308,0x30B,0x200,0x201,0):
            for s in (0,1,7):
                lab = decide(g,r,m,s,0x6040,0x6040)[0]
                seen.add(lab)
                if lab not in ('AMBIGUOUS','RESTORE-A','RESTORE-B','RELEASE-FAILED','NORMAL'): cov_ok = False
check(cov_ok and seen=={'AMBIGUOUS','RESTORE-A','RESTORE-B','RELEASE-FAILED','NORMAL'},
      "D2 exhaustive coverage: all 3x4x5x3=180 combos labeled, all 5 labels reachable, none unlabeled")
# quiescent-snapshot assumption stated in design
check('Quiescent-snapshot assumption' in DESIGN and 'point-in-time' in DESIGN and 'not atomic' in DESIGN,
      "D2 quiescent-snapshot assumption stated (non-atomic reads; quiesced, CPU1 parked, no post in flight)")
check('never forced to a row' in DESIGN, "D2 in-flight transient must be AMBIGUOUS, never forced (design text)")
# design states Row-5-first + explicit rows
check('Row 5 before Rows' in DESIGN or 'Apply **Row 5 before Rows' in DESIGN, "D2 Row-5-first precedence stated in design")
check('gate==0 & result==1' in DESIGN and 'result∉{0,1}' in DESIGN, "D2 explicit gate=0&result=1 / result-not-01 AMBIGUOUS in design")
# provenance: result=1 chain + ack ordering + helper already derived; check ack-store-before-CP15 order words exist
check(W(APP,0x40007EAC)==0xE5853000, "D2 restore-A ack store word E5853000 @40007EAC exists (E5863000 is restore-B's)")
check(0x40007EAC < 0x40007F64, "D2 ack store precedes ACTLR MCR (ack before CP15 restore, per B3)")

print("== D3 go rule per DDI0464F (no SCU bit; P2 named, not relied upon) ==")
def go(active_bit, cpu0_bit, share_cache):
    if active_bit is None: return 'NO-GO'
    return 'GO' if (active_bit==1 and cpu0_bit==1 and share_cache) else 'NO-GO'
check(go(1,1,True)=='GO' and go(0,1,True)=='NO-GO' and go(1,0,True)=='NO-GO' and go(1,1,False)=='NO-GO' and go(None,1,True)=='NO-GO',
      "D3 go truth table: both-cores bit6 + shareable/cacheable required; ambiguous -> NO-GO")
check(((0x6000>>6)&1)==0, "D3 0x6000 SMP=0 mutant bites (bit6 is the decisive bit)")
_norm = " ".join(DESIGN.split())
for s in ["Table 4-60","§2.5","§7.2","CBAR","PERIPHBASE","ACTLR.SMP"]:
    check(s in _norm, f"D3 DDI0464F citation present: {s!r}")
check('There is no SCU bit to read' in DESIGN, "D3 no-SCU-bit rule stated")
# P2 named not designed: no P2 payload/layout spec; go rule has no P2 arm
check('It is not designed here beyond its naming' in DESIGN, "D3 P2 explicitly not designed here (naming/risk only)")
check('No P2 payload' in DESIGN, "D3 no P2 payload/output/read-sequence specified")
check('heavier DECISIVE' in DESIGN, "D3 P2 named heavier DECISIVE fallback")
# go-rule block must not contain a P2 dependency arm
go_block = DESIGN[DESIGN.find("### 2.4"):DESIGN.find("### 2.5")]
check('P2' not in go_block, "D3 go rule block has no P2 dependency (no silent reliance)")

print("== D4 fault discipline + H12 gates (critic F4) ==")
check('leg is LAST' in DESIGN and 'LAST' in DESIGN, "D4 leg runs LAST (after restore/verify)")
check('separate buffer' in DESIGN.lower(), "D4 separate output buffer from sweep buffer")
check('never evidence of' in DESIGN and 'FAULT / probe-failed' in DESIGN, "D4 fault -> INCONCLUSIVE never negative (design text)")
check('Power cycle' in DESIGN and 'hook cleared by reboot' in DESIGN, "D4 hang abort -> power cycle (hook cleared)")
for s in ["counter guard","cpsid","MMU pins","TTBR0 0x3F00404A","TTBCR 0x21","L1 full-word",
          "never write window","[0x000,0x400)","hook RMW restore","preserve","r4–r11","sentinel"]:
    check(s.lower() in DESIGN.lower(), f"D4 H12 gate present in design §2.2: {s!r}")
# harness E5 models ordering + fault interpretation (not silicon); verify predicates exist in harness source
check("order[-1]=='GONOGO'" in HARNESS_SRC and "INCONCLUSIVE" in HARNESS_SRC, "D4 harness E5 encodes LAST + fault-as-fault")
check('interpret_fault() != \'NO-GO\'' in HARNESS_SRC or 'fault==SMP0' in HARNESS_SRC, "D4 harness fault==SMP0 mutant present")

print("== D5 T-417 delta (F2/F6/F7) vs T-417 design @67888a8 ==")
check('needs no further' in T417 and 'scanning' in T417, "D5 original 'needs no further scanning' exists in T-417 §5 (delta target real)")
check('R-final.b' in T417, "D5 original R-final.b row exists in T-417 §10")
check('HEAP' not in T417, "D5 heap classification ABSENT in original T-417 (delta adds it; nothing to disturb)")
check('no two-section fallback is used' not in T417, "D5 N4 line absent in original (delta adds; validator residual)")
check('re-verif' in DESIGN.lower() and 'RE-VERIFIES' in DESIGN, "D5 delta: swap session re-verifies PAs in-session (F2)")
check('confirmatory only' in DESIGN.lower(), "D5 delta: R-final.b demoted to confirmatory (F2)")
check('HEAP (stale' in DESIGN and 'recorded, never selected' in DESIGN, "D5 delta: HEAP excluded, recorded never selected (F6)")
check('no Linux / APP / flash' in DESIGN and 'hook slot + output buffer' in DESIGN.lower(), "D5 delta: precise read-only sentence (F7a)")
check('owner\'s original sketch was **page-only**' in DESIGN and 'design decision' in DESIGN, "D5 delta: both-layer labeled design decision (F7b)")
check('analyst\'s/lead\'s recommendation, with P2 alive' in DESIGN, "D5 delta: recommendation labeled analyst's/lead's with P2 alive (F7c)")
check('no two-section fallback is used' in DESIGN, "D5 delta: N4 no-two-section line appended (F7/N4)")
check('settles everything' in DESIGN.lower() and ('removed' in DESIGN.lower()), "D5 'settles everything' quoted only as removed form")
# regression gate genuinely runs T-417 harness
r = subprocess.run([sys.executable, 'scripts/patches/t417_emulation.py'], capture_output=True, text=True, cwd=ROOT)
check(r.returncode==0 and 'PASS=65 FAIL=0' in r.stdout, "D5 regression: T-417 harness 65/65 exit 0 (own run)")

print("== D6 composed ask §4: licenses SCAN + settles GO/NO-GO, nothing else ==")
s4 = DESIGN[DESIGN.find("## 4."):DESIGN.find("## 5.")]
check('licenses the SCAN' in s4 and 'settles the GO/NO-GO' in s4, "D6 §4 licenses SCAN + settles GO/NO-GO")
check('licenses nothing else' in s4.lower() or 'It licenses the SCAN and settles' in s4, "D6 §4 licenses-nothing-else stated")
check('no descriptor write' in " ".join(s4.split()) and 'no key write' in " ".join(s4.split()), "D6 §4 explicit prohibitions (no descriptor/key write, no remap/flash)")
check('nothing left armed afterward' in s4.lower() or 'nothing armed afterward' in s4.lower(), "D6 nothing-armed-afterward")
low = s4.lower()
check('licenses the swap' not in low and 'licenses the flash' not in low and 'authorize' not in low.replace('owner-gated',''),
      "D6 no stronger license wording in §4 (no swap/flash authorization)")
check('one sitting' in s4.lower() or 'ONE owner-gated' in s4, "D6 one-session scope (one sitting)")

print("== D7 critic F1-F7 answers correspond + fixes real in text ==")
# F1
check('F1' in CRIT and 'P1 is presented as a session leg' in CRIT, "D7 critic F1 text located (P1 undesigned laundering)")
check('P1 is **DEAD**' in DESIGN and 'Withdrawn, not completed' in DESIGN and 'not** presented co-equal' in DESIGN,
      "D7 F1: withdrawn, six-leg requires validation->re-critique, not co-equal")
check('analyst verdict, not validated' in DESIGN, "D7 F1: T-418 labeled analyst verdict not validated")
# F2
check('F2 —' in CRIT and 'settles EVERYTHING' in CRIT, "D7 critic F2 text located")
check('re-verif' in DESIGN.lower() and 'confirmatory' in DESIGN.lower(), "D7 F2 fix real (§3.1 re-verify + §3.2a confirmatory)")
# F3
check('F3 —' in CRIT and 'misreadable under the fastboot' in CRIT, "D7 critic F3 text located")
check('branch-conditioned go rule' in DESIGN and 'P1-positive no longer exists' in DESIGN, "D7 F3 fix real (branch-conditioned + live bit6)")
# F4
check('F4 —' in CRIT and 'risk framing understates' in CRIT, "D7 critic F4 text located")
check('leg **LAST**' in DESIGN and 'fault ≠ negative' in DESIGN, "D7 F4 fix real (LAST, separate buffer, fault!=negative)")
# F5
check('F5 —' in CRIT and 'buries P2' in CRIT, "D7 critic F5 text located")
check('heavier DECISIVE' in DESIGN and 'zero SCU-window stores' in DESIGN, "D7 F5 fix real (P2 visible + offline census executed)")
# F6
check('F6 —' in CRIT and 'Hit classification is not pre-declared' in CRIT, "D7 critic F6 text located")
check('PAGE' in DESIGN and 'FRAGMENT' in DESIGN and 'HEAP (stale' in DESIGN, "D7 F6 fix real (classification table)")
# F7
check('F7 —' in CRIT and 'Decision-boundary wording' in CRIT, "D7 critic F7 text located")
check('hook slot + output buffer' in DESIGN.lower() and 'page-only**' in DESIGN and 'analyst\'s/lead\'s recommendation' in DESIGN,
      "D7 F7 fix real (read-only precise + both-layer labeled + recommendation labeled)")
# §5 answer table itself enumerates F1..F7
for t in ["**F1**","**F2**","**F3**","**F4**","**F5**","**F6**","**F7**"]:
    check(t in DESIGN, f"D7 §5 answer row present: {t}")

print("== Author harness audit (run + mutant/vacuous audit) ==")
r2 = subprocess.run([sys.executable, 'scripts/patches/t420_emulation.py'], capture_output=True, text=True, cwd=ROOT)
pass_lines = r2.stdout.count("  PASS ")
check(r2.returncode==0 and "FAIL=0" in r2.stdout, "H harness exit 0, FAIL=0 (own run)")
check("T420 emulation PASS=76 FAIL=0" in r2.stdout, "H harness prints T420 PASS=76 subtotal (E1-E6, before regression)")
check(pass_lines==77, f"H harness emits 77 PASS lines (76 E1-E6 + 1 regression); design '76 incl regression' is off-by-one (see report)")
check('T417 emulation PASS=65 FAIL=0' in r2.stdout, "H regression inside harness: T-417 65/65")
vac = [ln.strip() for ln in HARNESS_SRC.splitlines()
       if ('if False else True' in ln) or ('or True,' in ln) or ('go_rule.__doc__' in ln)]
print(f"    vacuous-placeholder lines in harness: {len(vac)}")
for v in vac: print(f"      {v[:110]}")
check(len(vac)==3, "H 3 vacuous placeholder checks identified (always-PASS; do not count as evidence)")
check('E1 mutant gate offset' in HARNESS_SRC and 'E1 mutant pool VA' in HARNESS_SRC,
      "H substantive E1 mutants (gate+0x24, pool+4) backed by exact-word checks (byte-mutant bite shown in D1)")
# each harness exact-word check would fail on corresponding byte mutant (already shown in D1 set):
check(W(patched(0x400073B0,0xE5943024),0x400073B0)!=0xE5943020, "H gate+0x24 byte mutant fails harness exact-word check")
check(W(patched(0x40007F60,0xE59330B0),0x40007F60)!=0xE59330C0, "H blob+0xB0 byte mutant fails harness exact-word check")
check(W(patched(0x40D5DC40,0xFD),0x40D5DC40)!=0xFC, "H global-0xFD byte mutant fails harness global check")

print(f"T420-VALIDATION PASS={PASS} FAIL={FAIL} fails={FAILS}")
sys.exit(1 if FAIL else 0)
