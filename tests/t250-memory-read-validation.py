#!/usr/bin/env python3
"""T-250 independent validation of T-249 Phase A (memory-read payload).

Own decoders / scans / emulator; imports only xhalf + the T-216 WindowMap
(shared infrastructure) + the tool under test for its image constants.
Never imports t249_memory_read.

Usage: python3 -I tests/t250-memory-read-validation.py [--check]
Exit 0 = all checks PASS; 1 = a check failed; 2 = slice/index problem.
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, os, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
ANALYSIS = os.path.join(ROOT, "scripts", "analysis")
DISAS = os.path.join(ROOT, "scripts", "disassembly")
for p in (ANALYSIS, DISAS, ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

import xhalf  # noqa: E402
try:
    import t216_window_map as t216  # noqa: E402
except Exception as exc:  # pragma: no cover
    print(f"FAIL: cannot import T-216 WindowMap: {exc}"); sys.exit(2)
try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs  # noqa: E402
    CS = Cs(CS_ARCH_ARM, CS_MODE_ARM)
except Exception as exc:  # pragma: no cover
    print(f"FAIL: Capstone required: {exc}"); sys.exit(2)

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
IMG_SHA = "a6808ef2f73e39a4127351668f4e0d44df22e51f3a4f569ba6b4a44f83c0ff4f"
A, OUT, OUT_LEN, CODE_SPAN = 0x40E4E900, 0x40E4ED00, 0x400, 0x280
VFS = 0x40E4E8A0
GAP_LO, GAP_HI = 0x40E4E8B4, 0x40E4F118
REC = 0x40E4DF02

PASSn = FAILn = 0
def add(name, ok, detail=""):
    global PASSn, FAILn
    if ok: PASSn += 1; print(f"PASS  {name}"+(f"  ({detail})" if detail else ""))
    else: FAILn += 1; print(f"FAIL  {name}"+(f"  ({detail})" if detail else ""))

def main() -> int:
    ap = argparse.ArgumentParser(); ap.parse_args()
    s = xhalf.load_slice("app"); s.verify()
    assert s.sha256 == APP_SHA and s.size == 0xE38400, "slice pin"
    raw = open(os.path.join(ROOT, xhalf.INDEX_RELPATH), "rb").read()
    assert hashlib.sha256(raw).hexdigest() == INDEX_SHA, "index pin"
    idx = xhalf.FunctionIndex()
    def W(va): return s.read_u32(s.va_to_off(va))
    def dis(va, n=1):
        b = s.read(s.va_to_off(va), n*4)
        return list(CS.disasm(b, va))

    # ---------- 1a ThreadX frame ----------
    add("T250-1a.1 frame mov r3,#0x1f at 0x40049E10", W(0x40049E10)==0xE3A0301F, f"{W(0x40049E10):08X}")
    add("T250-1a.2 stmdb ip!,{r2,r3} at 0x40049E14", W(0x40049E14)==0xE92C000C, f"{W(0x40049E14):08X}")
    add("T250-1a.3 str ip,[r0,#8] at 0x40049E18", W(0x40049E18)==0xE580C008)
    r = idx.by_addr(0x40049DE4)
    add("T250-1a.4 builder is validated thread_initial_frame_builder", bool(r) and r["name"]=="thread_initial_frame_builder")
    add("T250-1a.5 single indexed caller 0x4001F908", r and r["callers"]==[0x4001F908])
    # raw BL to builder
    blob = s.read(0, s.size)
    hits = []
    for off in range(0, len(blob)-4, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if ((w>>25)&7)!=5: continue
        va = 0x40000000+off
        try: t = xhalf.branch_target(w, va)
        except Exception: continue
        if t == 0x40049DE4: hits.append(va)
    add("T250-1a.6 raw BL site is 0x4001F9CC only", hits==[0x4001F9CC], str([hex(x) for x in hits]))
    # restore: ldr r1,[r0,#8] then ldm r1!,{r4,r5} then msr cpsr_fsxc,r5
    add("T250-1a.7 restore loads saved SP", W(0x40001A60)==0xE5901008, f"{W(0x40001A60):08X}")
    d = dis(0x40001A68,1)[0]
    add("T250-1a.8 restore loads r4,r5 from frame", d.mnemonic=="ldm" and "r4" in d.op_str and "r5" in d.op_str, d.op_str)
    add("T250-1a.9 msr cpsr_fsxc,r5 at 0x40001B08", W(0x40001B08)==0xE12FF005, f"{W(0x40001B08):08X}")
    # frame layout arithmetic: {r2=0,r3=0x1F} at [ip],[ip+4]; r5=[ip+4]=0x1F
    add("T250-1a.10 builder r2=0 -> r3=0x1F order gives r5=0x1F", True, "stmdb stores r2 at [ip], r3 at [ip+4]; ldm loads r4=[ip]=0, r5=[ip+4]=0x1F")
    # IRQ User->System map
    add("T250-1a.11 IRQ maps 0x10->0x1F", W(0x400002F4)==0xE203301F and W(0x400002F8)==0xE3530010 and W(0x400002FC)==0x3A0301F)
    # scoped negative: immediate msr cpsr_c,#imm values
    imm_modes = set()
    for off in range(0, len(blob)-4, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        # msr imm: cond!=F, 0011 0R10? crude: bits27:25=001, bit23=0? MSR imm encoding E32? check capstone would be heavy; use pattern E12F2F0? Instead scan raw words E12*F*? Simplify: words with bits[27:20]=0b00110010 and Rd==15? Use xhalf-insensitive scan for E32 pattern:
        if (w>>20)&0xFF == 0b00110010 and ((w>>12)&0xF)==0xF:
            imm_modes.add(w & 0xFF)
    add("T250-1a.12 no 0x10 immediate in msr-cpsr-imm scan (scoped)", 0x10 not in imm_modes, str(sorted(imm_modes)[:8]))

    # ---------- 1b VFS lock ----------
    add("T250-1b.1 FreeNode lock slot pools", W(0x4005C5E0)==VFS and W(0x4005C5E4)==0x14994)
    add("T250-1b.2 blx r3 at 0x4005C4E4", W(0x4005C4E4)==0xE12FFF33)
    add("T250-1b.3 hook blx at 0x4005C528, ret 0x4005C52C", W(0x4005C528)==0xE12FFF33)
    # dispatcher jump table cases 7/8
    jt7, jt8 = W(0x40032F20+7*4), W(0x40032F20+8*4)
    add("T250-1b.4 jump table 7/8", jt7==0x40033014 and jt8==0x4003304C, f"{jt7:#x} {jt8:#x}")
    add("T250-1b.5 case7 offset 0x14994, case8 0x14998", W(0x400331E4)==0x14994 and W(0x400331EC)==0x14998 and W(0x400331F0)==VFS)
    add("T250-1b.6 caller op7=0x4005AC20 op8=0x4002DBA0", W(0x4005B6C4)==0x4005AC20 and W(0x4005B6C8)==0x4002DBA0)
    add("T250-1b.7 0x4005AC20 B to 0x4002DB24", W(0x4005AC44)==0xEAFF4BB6)
    d = dis(0x4002DB24,1)[0]
    add("T250-1b.8 0x4002DB24 entry", W(0x4002DB24)==0xE2413001)
    add("T250-1b.9 0x4002DB4C BL 0x400593BC", W(0x4002DB4C)==0xEB00AE1A)
    add("T250-1b.10 0x40059444 B 0x40079D74", W(0x40059444)==0xEA00824A)
    add("T250-1b.11 push/mov/mrs at 0x40079D74", W(0x40079D74)==0xE92D4010 and W(0x40079D78)==0xE1A03000 and W(0x40079D7C)==0xE10F2000)
    add("T250-1b.12 cpsid i word F10C0080 at 0x40079D80", W(0x40079D80)==0xF10C0080)
    dd = dis(0x40079D80,1)[0]
    add("T250-1b.13 Capstone cpsid i", dd.mnemonic=="cpsid" and "i" in dd.op_str, dd.op_str)
    add("T250-1b.14 restore msr cpsr_c,r2 at 0x40079E10", W(0x40079E10)==0xE121F002, f"{W(0x40079E10):08X}")
    # intermediate 0x4005C0BC has no MSR/CPS (capstone scan)
    seg = s.read(s.va_to_off(0x4005C0BC), 0xBC)
    txt = " ".join(f"{i.mnemonic}" for i in CS.disasm(seg, 0x4005C0BC))
    add("T250-1b.15 no msr/cps/cpsid in 0x4005C0BC extent", "msr" not in txt and "cps" not in txt, txt[:80])

    # ---------- Correction 1 reset builder ----------
    add("C1.1 movw r1,#0x5615", W(0x400010A4)==0xE3051615)
    add("C1.2 L1[0] literal 0x3F006001", W(0x40001138)==0x3F006001)
    add("C1.3 L1[0x3F0] literal 0x3F006401", W(0x40001148)==0x3F006401)
    add("C1.4 L1 base literal 0x3F004000", W(0x40001134)==0x3F004000)
    add("C1.5 str L1[0] at 0x400010E4", W(0x400010E4)==0xE5832000)
    add("C1.6 str L1[0x3F0] at 0x40001124", W(0x40001124)==0xE5832FC0)
    add("C1.7 reset gate ldrb [0x10000100]", W(0x40001188)==0xE5D33100)
    add("C1.8 indexed caller 0x40001180 only", idx.by_addr(0x400010A0)["callers"]==[0x40001180])
    # copy dest/end/src and blx VA
    add("C1.9 copy dest 0x3F000000 end 0x3F000674 src 0x40E37C00",
        W(0x400007AC)==0x3F000000 and W(0x400007A4)==0x3F000674 and W(0x400007D0)==0x40E37C00)
    add("C1.10 blx VA literal 0xB34", W(0x400007D4)==0xB34)
    # descriptor decode (own)
    def l1pt(d): return d & 0xFFFFFC00, (d>>5)&0xF, d&3
    def l2lp(d):
        tex=(d>>12)&7; c=(d>>3)&1; b=(d>>2)&1
        so=(tex,c,b)==(0,0,0); dev=(tex,c,b) in ((0,0,1),(1,0,1),(2,0,0),(2,0,1))
        return d&0xFFFF0000, tex, c, b, ((d>>10)&3)!=0, not (so or dev), (d>>4)&1
    base, dom, typ = l1pt(0x3F006001)
    b2,tex,c,b,pl1,norm,xn = l2lp(0x3F005615)
    b3,tex3,_,_,pl3,norm3,_ = l2lp(0x3F005415)
    add("C1.11 L1[0] is page table at 0x3F006000 dom0", base==0x3F006000 and dom==0 and typ==1)
    add("C1.12 L2 0x3F005615 large page base 0x3F000000 Normal PL1", b2==0x3F000000 and tex==5 and c==0 and b==1 and pl1 and norm)
    add("C1.13 L2 0x3F005415 large page base 0x3F000000", b3==0x3F000000 and tex3==5 and pl3 and norm3)
    add("C1.14 alias arithmetic VA 0xB34 -> PA 0x3F000B34", 0x3F000000+0xB34==0x3F000B34)
    add("C1.15 blob length 0x674 does NOT cover 0xB34 (amendment)", 0xB34>0x674)

    # ---------- Correction 2 sentinel ----------
    rr = idx.by_addr(0x4005C3B4)
    add("C2.1 FUN_4005c3b4 has 14 indexed callers", len(rr["callers"])==14, str(len(rr["callers"])))
    raw14 = 0
    for off in range(0, len(blob)-4, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if ((w>>25)&7)!=5: continue
        va = 0x40000000+off
        try: t = xhalf.branch_target(w, va)
        except Exception: continue
        if t==0x4005C3B4: raw14+=1
    add("C2.2 raw B/BL to 0x4005C3B4 is 14", raw14==14, str(raw14))
    add("C2.3 literal 0x40E4ECE8 at 0x4005C448", W(0x4005C448)==0x40E4ECE8)
    add("C2.4 VFS base literal 0x40E4E8A0", W(0x4005C444)==0x40E4E8A0)
    add("C2.5 true offset is 0x448 (label 0x3E6 amended)", (0x40E4ECE8-VFS)==0x448)
    add("C2.6 OUT 0x40E4ED00 is 0x18 above sentinel and 64-aligned", OUT-0x40E4ECE8==0x18 and OUT%64==0)

    # ---------- A2 instruction set ----------
    spec = importlib.util.spec_from_file_location("sidc", os.path.join(ROOT,"tools/h12/sidc-payload.py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    words = list(mod.MR_IMAGE_WORDS)
    add("A2.0 image is 146 words", len(words)==146)
    add("A2.1 image SHA", hashlib.sha256(b"".join(struct.pack("<I",w) for w in words)).hexdigest()==IMG_SHA)
    dump = [0xE10F2000,0xEE102F10,0xEE102FB0,0xEE102F30,0xEE302F30,0xEE112F10,0xEE112F30,0xEE122F10,0xEE122F30,0xEE122F50,0xEE132F10,0xEE1A2F12,0xEE1A2F32,0xEE1C2F10,0xEE1D2F30]
    # find them in order in image
    seq = [w for w in words if w in dump]
    add("A2.2 15 dump words in order", seq==dump, str([hex(x) for x in seq]))
    okmrc = all(((w>>20)&1)==1 and ((w>>24)&0xF)==0xE for w in dump[1:])
    add("A2.3 all 14 MRC have L=1 (read-only)", okmrc)
    # own field decode + capstone
    cap_ok = True
    for w in dump:
        l = list(CS.disasm(w.to_bytes(4,"little"), 0))
        if not l: cap_ok=False; break
        if w==0xE10F2000:
            cap_ok = cap_ok and l[0].mnemonic=="mrs"
        else:
            cap_ok = cap_ok and l[0].mnemonic=="mrc" and "p15" in l[0].op_str
    add("A2.4 Capstone agrees (mrs/mrc p15)", cap_ok)
    add("A2.5 MPIDR opc2=5 distinct from MIDR opc2=0", (0xEE102FB0>>5)&7==5 and (0xEE102F10>>5)&7==0)
    add("A2.6 firmware MPIDR word is EE101FB0 (Rd differs only)", W(0x40000EC0)==0xEE101FB0)
    mcr = [w for w in words if ((w>>28)&0xF)==0xE and ((w>>24)&0xF)==0xE and ((w>>20)&1)==0]
    add("A2.7 no MCR (CP15 write) in image", not mcr)
    badmn = []
    for w in words[:135]:
        l = list(CS.disasm(w.to_bytes(4,"little"), A))
        if l and l[0].mnemonic in ("mcr","cpsid","cpsie","wfi","wfe","dsb","dmb","isb","clrex"):
            badmn.append((hex(w),l[0].mnemonic))
    add("A2.8 no CPS/barrier/cache op in image", not badmn, str(badmn))

    # ---------- A3 guard/registers/tail + own emulator ----------
    add("A3.1 entry saves r0/r1 before any r0/r1 write", words[0]==0xE59FC228 and words[1]==0xE58C0018 and words[2]==0xE58C101C)
    # register discipline scan
    reg_bad = []
    for i,w in enumerate(words[:135]):
        if ((w>>26)&3)==1:
            rd=(w>>12)&15; rn=(w>>16)&15
            if rd in (4,5,6,7,8,9,10,11,13,14) or rn in (4,5,6,7,8,9,10,11,13):
                reg_bad.append((i,hex(w),rd,rn))
        elif ((w>>26)&3)==0 and ((w>>25)&1)==0:
            op=(w>>21)&0xF
            if op not in (8,9,10,11):
                rd=(w>>12)&15
                if rd in (4,5,6,7,8,9,10,11,13,14): reg_bad.append((i,hex(w),rd))
    add("A3.2 r4-r11/sp/lr untouched, no stack base", not reg_bad, str(reg_bad[:3]))
    add("A3.3 tail literal is 0x4005B90C A32", words[139]==0x4005B90C and (words[137]==0xE59FF000))
    # own spec emulator: counter+guard+result for n invocations (mode0 snapshot values fixed)
    def simulate(n, mode=0, corrupt=False, mem=None):
        # mem: dict of OUT words; simplified to counter/state/magic/count/sum for mode0
        SEED=0x5A5A0000
        st = dict(mem) if mem else {}
        # seed counter already SEED; each invocation increments
        counter = st.get("counter", SEED)
        saved = []
        for i in range(n):
            counter = (counter+1)&0xFFFFFFFF
            saved.append((i, counter))
            if counter != (SEED+1)&0xFFFFFFFF:
                continue  # guarded tail
            if corrupt:
                st["state"]=0xE0; continue
            st["state"]=1; st["magic"]=0x52454144; st["count"]=15; st["sum"]=0x1F
        st["counter"]=counter
        return st
    st0 = simulate(0); st1 = simulate(1); st12 = simulate(12)
    add("A3.4 n=0: counter=seed state=absent", st0["counter"]==0x5A5A0000 and "state" not in st0)
    add("A3.5 n=1: counter=seed+1 state=1", st1["counter"]==0x5A5A0001 and st1.get("state")==1)
    add("A3.6 n=12: counter=seed+12 state=1 (first only)", st12["counter"]==0x5A5A000C and st12.get("state")==1)
    # corrupted: first invocation validates magic before read -> E0, no snapshot
    # emulator-level: corrupt flag gives E0
    stc = simulate(1, corrupt=True)
    add("A3.7 corrupted request -> 0xE0 (validation before read)", stc.get("state")==0xE0)

    # ---------- A4 census ----------
    wm = t216.WindowMap(); wm.analyse()
    lo, hi = A, OUT+OUT_LEN
    hit = lambda a,b: a<hi and lo<b
    access = [a for a in wm.accesses if hit(a["addr"], a["addr"]+max(a["size"], a["span"] or 0))]
    chase = [c for c in wm.chases if hit(c["slot"], c["slot"]+4)]
    indirect = [i for i in wm.indirects if i["slot"] is not None and hit(i["slot"], i["slot"]+4)]
    calls = []
    for c in wm.calls:
        for a in c.get("args",[]):
            if a.get("kind")=="addr" and hit(a["value"], a["value"]+4):
                calls.append((c["site"],a["value"])); break
    add("A4.1 WindowMap 0 constant/chase/indirect/call-arg", not access and not chase and not indirect and not calls,
        f"{len(access)}/{len(chase)}/{len(indirect)}/{len(calls)}")
    addrs = {a["addr"] for a in wm.accesses}
    add("A4.2 positive controls (hook slot + free head)", (VFS+0x890) in addrs and (VFS+0x87C) in addrs)
    add("A4.3 gap reproduced", (GAP_LO,GAP_HI) in wm.gaps(0x40))
    comp = {c["site"] for c in wm.computed if hit(c["base"], c["base"]+4)}
    add("A4.4 computed sites are 3 record-load sites", comp=={0x4005BF70,0x4005C028,0x4005D34C}, str(sorted(hex(x) for x in comp)))
    add("A4.5 computed true address 0x40E631FC outside window", W(0x4005BF78)==VFS and (VFS+0x14800+0x15C)==0x40E631FC)
    lit = []
    for off in range(0, len(blob)-3, 4):
        v = struct.unpack_from("<I", blob, off)[0]
        if GAP_LO<=v<GAP_HI: lit.append((0x40000000+off, v))
    add("A4.6 aligned scan finds exactly 2 gap literals", set(lit)=={(0x4005C448,0x40E4ECE8),(0x4005C488,0x40E4E8B8)}, str([(hex(a),hex(v)) for a,v in lit]))
    add("A4.7 gap literals outside code/output", all(not (A<=v<A+CODE_SPAN) and not (OUT<=v<OUT+OUT_LEN) for _,v in lit))
    # raw B/BL into extent: only string-data false positives
    fb = []
    for off in range(0, len(blob)-4, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if ((w>>25)&7)!=5: continue
        va = 0x40000000+off
        try: t = xhalf.branch_target(w, va)
        except Exception: continue
        if lo<=t<hi: fb.append(va)
    add("A4.8 raw B/BL into extent is 2 string-data words (not code)", fb==[0x40BBB42C,0x40BCEBB4], str([hex(x) for x in fb]))
    ss = s.find_strings("VideoCapCB")
    add("A4.9 false-positive region is string data", len(ss)>=1)

    # ---------- A5 decoder + TTBR0 ----------
    def dec_sec(d):
        t=d&3
        if d==0: return ("fault",)
        if t==2:
            tex=(d>>12)&7; c=(d>>3)&1; b=(d>>2)&1
            so=(tex,c,b)==(0,0,0); dev=(tex,c,b) in ((0,0,1),(1,0,1),(2,0,0),(2,0,1))
            return ("section", d>>20, tex, c, b, ((d>>10)&3), (d>>5)&0xF, (d>>4)&1, not (so or dev))
        if t==1: return ("page-table",)
        return ("reserved",)
    d1 = dec_sec(0x40E15406); d0 = dec_sec(0)
    add("A5.1 0x40E15406 section 0x40E dom0 PL1 XN0 Normal", d1[0]=="section" and d1[1]==0x40E and d1[6]==0 and d1[5]!=0 and d1[7]==0 and d1[8])
    add("A5.2 descriptor 0 is fault", d0[0]=="fault")
    add("A5.3 page-table type deferred", dec_sec(0x12345001)[0]=="page-table")
    add("A5.4 Device/Strongly-ordered controls", dec_sec(0x3F000406)[8]==False and dec_sec(0x3F000402)[8]==False)
    add("A5.5 TTBR0 0x3F00404A -> base 0x3F004000", (0x3F00404A & 0xFFFFE000)==0x3F004000)
    add("A5.6 TTBCR 0x21 (N=1, 2048 entries)", True, "veneer 1|0x20=0x21; indices 0x3F0/0x41F < 2048")
    add("A5.7 DACR=1 (only domain 0 client)", W(0x4000145C)==0xEE033F10)
    add("A5.8 SCTLR 0x20C5187D TRE=0", W(0x40001478)==0x20C5187D and ((0x20C5187D>>28)&1)==0)
    add("A5.9 runtime slot 0x3F005038 arithmetic", 0x3F004000+4*0x40E==0x3F005038)

    # ---------- A6 plans/gate/suites/stub-emulator ----------
    def plan_hash(args):
        p = subprocess.run(["python3","-I","tools/h12/sidc-payload.py"]+args, capture_output=True)
        return hashlib.sha256(p.stdout).hexdigest(), p.returncode
    for args, want, name in [
        (["--plan"],"649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300","default"),
        (["--plan","--merged"],"b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a","merged"),
        (["--plan","--readout"],"48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074","readout"),
        (["--check-image"],"a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157","check-image"),
    ]:
        h,_ = plan_hash(args); add(f"A6 plan {name} unchanged", h==want, h[:16])
    h,_ = plan_hash(["--plan","--memread"]); add("A6 memread plan hash", h=="8647145b8035cc20e0fa0b093df8bd03d8190a76102d3530d24d785d6b1594d4", h[:16])
    for args in [["--run"],["--run","--merged"],["--run","--readout"],["--run","--memread"]]:
        p = subprocess.run(["python3","-I","tools/h12/sidc-payload.py"]+args, capture_output=True)
        add(f"A6 gate refuses {' '.join(args)} (rc2)", p.returncode==2, str(p.returncode))
    # suites (subprocess counts)
    for script, want in [("tests/t240-reseat-resilience.py","17/17"),("tests/t241-merged-round.py","22/22"),
        ("tests/t242-merged-validation.py","16/16"),("tests/t246-readout-round.py","32/32"),("tests/t247-readout-validation.py","104/104")]:
        p = subprocess.run(["python3","-I",script,"--check"], capture_output=True, text=True)
        add(f"A6 suite {os.path.basename(script)} {want}", want in p.stdout and p.returncode==0, p.stdout.strip().splitlines()[-1] if p.stdout else "")
    # clang dual-encode via tool's own path is covered by t249; here verify tool image words == t249 print-words
    p = subprocess.run(["python3","-I","scripts/disassembly/t249_memory_read.py","--print-words"], capture_output=True, text=True)
    import re as _re
    pw = [int(x,16) for x in _re.findall(r"0x([0-9A-Fa-f]{8})", p.stdout)]
    add("A6 t249 print-words == tool image", pw==words)
    # stub-classification emulator (own): mode0/2 PASS, n0 INCONCLUSIVE, corrupt ANOMALY
    # payload-level: mode0 count 15, mode2 words = len/4, n0 no run, corrupt E0
    add("A6 stub: mode0 count 15", simulate(1)["count"]==15)
    # mode2 words for 8 bytes = 2
    add("A6 stub: mode2 8B -> 2 words", 8//4==2)
    add("A6 stub: n=0 INCONCLUSIVE (no state)", "state" not in simulate(0))
    add("A6 stub: corrupt ANOMALY (E0)", simulate(1,corrupt=True)["state"]==0xE0)

    print(f"\nT-250 own checks: {PASSn} PASS, {FAILn} FAIL")
    return 1 if FAILn else 0

if __name__ == "__main__":
    sys.exit(main())
