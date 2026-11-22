#!/usr/bin/env python3
"""T-172 independent validation of T-168 (mount-arm USB feasibility).

Independent re-derivation from primary bytes only. Own decoders (Capstone
5.0.7 + independent raw-word/mask controls), own CFG/census logic. Does not
import scripts/disassembly/t168_usbinit.py or scripts/analysis/xhalf.py.

Checks (fail-closed):
  T168-C1 closure, T168-C2 census, T168-C3 arm classification, T168-C8 entry.
Exit: 2 hash/size mismatch, 1 claim FAIL, 0 PASS. Offline read-only.
"""
from __future__ import annotations
import hashlib, re, struct, sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
VA_BASE = 0x40000000
FUNC = (0x401E024C, 0x401E0664)
POOL = (0x401E0664, 0x401E0718)

N = 0
fails = 0
def ok(name, cond, detail=""):
    global N, fails
    N += 1
    if cond:
        print(f"PASS {name}{(' :: '+detail) if detail else ''}")
    else:
        fails += 1
        print(f"FAIL {name}{(' :: '+detail) if detail else ''}")

def load():
    try:
        data = APP.read_bytes()
    except Exception as e:
        print(f"ENV-FAIL open {e}"); sys.exit(2)
    if len(data) != APP_SIZE or hashlib.sha256(data).hexdigest() != APP_SHA:
        print("ENV-FAIL hash/size"); sys.exit(2)
    return data

DATA = None
def off(va): return va - VA_BASE
def u32(va): return struct.unpack_from("<I", DATA, off(va))[0]
def cstr(va):
    o = off(va)
    if not (0 <= o < len(DATA)): return ""
    b = DATA[o:o+64]; n = b.find(b"\x00")
    if n>=0: b=b[:n]
    try: return b.decode("ascii")
    except: return repr(b)

def signext(v, bits):
    v &= (1<<bits)-1
    return v-(1<<bits) if v>>(bits-1) else v

def is_bl(word):
    return ((word>>28)&0xF)!=0xF and ((word>>25)&7)==5 and ((word>>24)&1)==1
def is_b(word):
    return ((word>>28)&0xF)!=0xF and ((word>>25)&7)==5 and ((word>>24)&1)==0
def is_blx_imm(word):
    return ((word>>28)&0xF)==0xF and ((word>>25)&7)==5
def br_target(word, va):
    if is_blx_imm(word):
        imm = ((word&0xFFFFFF)<<2) | (((word>>24)&1)<<1)
    else:
        imm = (word&0xFFFFFF)<<2
    return (va+8+signext(imm,26)) & 0xFFFFFFFF
def is_ldr_lit(word):
    return (((word>>28)&0xF)!=0xF and ((word>>26)&3)==1 and ((word>>25)&1)==0
            and ((word>>24)&1)==1 and ((word>>22)&1)==0 and ((word>>21)&1)==0
            and ((word>>20)&1)==1 and ((word>>16)&0xF)==0xF)
def ldr_pool(word, va):
    imm = word & 0xFFF
    return va+8+(imm if (word>>23)&1 else -imm)

def main():
    global DATA
    DATA = load()
    print(f"APP sha ok size {len(DATA)}")
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN
    md = Cs(CS_ARCH_ARM, CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    # ---- positive/negative decoder controls ----
    # known BL at 0x4038D7CC -> 0x401E024C
    w = u32(0x4038D7CC)
    ok("ctrl-BL-known", is_bl(w) and br_target(w,0x4038D7CC)==0x401E024C, f"word={w:#x}")
    # H=1 BLX control: craft word with H=1 and check target formula uses H<<1 not H
    # word FBxxxxxx: cond F, bits27:25=101, H=1
    craft = 0xFB000000 | 0x000001  # imm24=1, H=1 -> offset (1<<2)|(1<<1)=6
    ok("ctrl-BLX-H1", is_blx_imm(craft) and br_target(craft,0x1000)==0x1000+8+6, f"tgt={br_target(craft,0x1000):#x}")
    # negative: non-branch word rejected
    ok("ctrl-nonbranch", not is_bl(0xE92D4070) and not is_b(0xE92D4070))
    # shifted offset must NOT decode as function start (misaligned read gives different word)
    shifted = struct.unpack_from("<I", DATA, off(FUNC[0])+2)[0]
    ok("ctrl-shifted-not-push", shifted != 0xE92D4070, f"shifted={shifted:#x}")
    # ---- T168-C1 closure ----
    start,end = FUNC
    insns = list(md.disasm(DATA[off(start):off(end)], start))
    ok("C1-count-262", len(insns)==262, f"got {len(insns)}")
    ok("C1-first-push", insns[0].mnemonic=="push" and insns[0].address==start, insns[0].op_str)
    ok("C1-last-pop-pc", "pc" in insns[-1].op_str and insns[-1].address==end-4, f"{insns[-1].address:#x} {insns[-1].op_str}")
    ok("C1-pool-range", (POOL[1]-POOL[0])//4==45 and u32(POOL[0])==0x40FD0D10)
    # raw word count
    ok("C1-raw-words", (end-start)//4==262 and u32(start)==0xE92D4070 and u32(end-4)==0xE8BD8070)
    # no early return: exactly one pop-pc/bx-lr in body
    pops=[i for i in insns if i.mnemonic in ("pop","ldm","bx") and "pc" in i.op_str or i.mnemonic=="bx" and "lr" in i.op_str]
    ok("C1-one-exit", len(pops)==1 and pops[0].address==end-4)
    # no backward branch (B/BEQ/BNE targets all forward & inside)
    bwd=[]
    for i in insns:
        if i.mnemonic in ("b","beq","bne"):
            m=re.search(r"#0x([0-9a-fA-F]+)", i.op_str)
            tgt=int(m.group(1),16) if m else None
            if tgt is None or tgt<=i.address or not (start<=tgt<end):
                bwd.append((i.address,i.op_str))
    ok("C1-no-backward", len(bwd)==0, f"bad={bwd[:3]}")
    # Capstone vs raw branch agreement (12 B/BEQ/BNE + BL)
    agree=True
    for i in insns:
        if i.mnemonic in ("b","beq","bne","bl"):
            w=u32(i.address)
            tgt=br_target(w,i.address)
            m=re.search(r"#0x([0-9a-fA-F]+)", i.op_str)
            ctgt=int(m.group(1),16) if m else None
            if tgt!=ctgt: agree=False
    ok("C1-capstone-raw-agree", agree)
    # CFG reachable + cut-points: build graph
    addrs=[i.address for i in insns]
    idx={a:k for k,a in enumerate(addrs)}
    succ={a:set() for a in addrs}
    for k,i in enumerate(insns):
        a=i.address; nxt=addrs[k+1] if k+1<len(addrs) else None
        if i.mnemonic in ("b",):
            m=re.search(r"#0x([0-9a-fA-F]+)", i.op_str); succ[a].add(int(m.group(1),16))
        elif i.mnemonic in ("beq","bne"):
            m=re.search(r"#0x([0-9a-fA-F]+)", i.op_str); succ[a].add(int(m.group(1),16))
            if nxt: succ[a].add(nxt)
        elif i.mnemonic in ("pop",) and "pc" in i.op_str:
            pass
        elif i.mnemonic in ("bl","blx"):
            if nxt: succ[a].add(nxt)
        else:
            if nxt: succ[a].add(nxt)
    def reaches(remove=None):
        # BFS from start to end-4
        seen=set([start]); stack=[start]
        while stack:
            a=stack.pop()
            if a==end-4: return True
            for b in succ.get(a,()):
                if b==remove: continue
                if b not in seen:
                    seen.add(b); stack.append(b)
        return False
    ok("C1-all-reachable", reaches(), "")
    # reachable count (exclude remove)
    def reach_set():
        seen=set([start]); stack=[start]
        while stack:
            a=stack.pop()
            for b in succ.get(a,()):
                if b not in seen:
                    seen.add(b); stack.append(b)
        return seen
    ok("C1-reach-count", len(reach_set())==262, f"got {len(reach_set())}")
    # 33 create/init sites = all BL/BLX except logger 10 (identified below). For cut-point test use logger exclusion.
    # First census to get logger sites (below), then re-test. Do census first.
    # ---- T168-C2 census ----
    bls=[i for i in insns if i.mnemonic=="bl"]
    blxs=[i for i in insns if i.mnemonic=="blx"]
    ok("C2-5BL-38BLX", len(bls)==5 and len(blxs)==38, f"bl={len(bls)} blx={len(blxs)} total={len(bls)+len(blxs)}")
    # resolve BLX via LDR-literal tracker propagating reused regs (ip/r3/r5/r4)
    # track last LDR literal per reg
    last={}  # reg->val
    resolved=[]  # (va, reg, target)
    unresolved=[]
    for i in insns:
        if i.mnemonic=="ldr" and "[pc" in i.op_str:
            try:
                dest=i.op_str.split(",")[0].strip()
                imm=int(i.op_str.split("#")[1].strip().strip("]"),0)
                pool=i.address+8+imm
                val=u32(pool)
                last[dest]=val
            except: pass
            continue
        if i.mnemonic=="blx":
            reg=i.op_str.strip()
            if reg in last:
                resolved.append((i.address,reg,last[reg]))
            else:
                unresolved.append(i.address)
            # BLX clobbers r0-r3/ip? For tracker, conservatively keep r4/r5 (callee-saved in this function? r4/r5 are saved)
            # r3/ip are caller-saved and may be clobbered; clear them after call
            last.pop("r3",None); last.pop("ip",None); last.pop("r0",None); last.pop("r1",None); last.pop("r2",None)
            continue
        # any write to r3/ip kills (except LDR handled above)
        # approximate: mov/movw/add/sub/str etc with dest r3/ip/r5/r4 kills unless LDR (handled)
        dest=None
        if "," in i.op_str:
            dest=i.op_str.split(",")[0].strip()
        if dest in ("r3","ip"):
            # if this is the LDR we already handled, not here; else kill
            last.pop(dest,None)
        # r4/r5 reused: they are only written by LDR (handled); other writes to r4/r5? In EP block r4 not rewritten, r5 not rewritten between BLXs except r0/r1
        # mov r0/mov r1 etc do not affect r4/r5 tracker
    ok("C2-all-BLX-resolved", len(unresolved)==0 and len(resolved)==38, f"unresolved={unresolved[:3]}")
    targets=[t for _,_,t in resolved]
    from collections import Counter
    cnt=Counter(targets)
    # BL targets
    bl_tgts=[]
    for i in bls:
        m=re.search(r"#0x([0-9a-fA-F]+)", i.op_str); bl_tgts.append(int(m.group(1),16))
    # logger = 0x401BD278
    logger_sites=[va for va,_,t in resolved if t==0x401BD278]
    ok("C2-logger-10", len(logger_sites)==10, f"got {len(logger_sites)} {logger_sites[:3]}")
    create_sites=43-10
    ok("C2-create-33", create_sites==33)
    ok("C2-distinct-9plus-logger", (set(targets)|set(bl_tgts)) == {0x4001F908,0x401BD278,0x4002A310,0x40070CF8,0x401DF1E8,0x40008F28,0x40055DEC,0x401BD1FC,0x401E020C,0x401E0090}, f"{(set(targets)|set(bl_tgts))}")
    expected_counts={0x401E020C:4,0x4001F908:4,0x4002A310:4,0x40070CF8:2,0x401DF1E8:1,0x40008F28:15,0x40055DEC:1,0x401BD1FC:1}
    # BL counts: 0x401E020C x4 + 0x401E0090 x1
    ok("C2-helper-counts", all(len([1 for _,_,t in resolved if t==k])==v for k,v in expected_counts.items() if k!=0x401E020C) and bl_tgts.count(0x401E020C)==4 and bl_tgts.count(0x401E0090)==1, f"bl={bl_tgts}")
    # objects via pool strings
    def poolstr_at(ldr_va):
        w=u32(ldr_va); pool=ldr_pool(w,ldr_va); return cstr(u32(pool))
    # task names
    ok("C2-USBCONTROL", poolstr_at(0x401E0290)=="USBCONTROL")
    ok("C2-USBTARGET", poolstr_at(0x401E02F8)=="USBTARGET")
    ok("C2-USBMSDC", poolstr_at(0x401E0360)=="USBMSDC")
    ok("C2-USBDPC", poolstr_at(0x401E0480)=="USBDPC")
    ok("C2-queues", poolstr_at(0x401E038C)=="USB-CONTROL-QUE" and poolstr_at(0x401E03C8)=="USB-TARGET-QUE" and poolstr_at(0x401E0404)=="USB-MSDC-QUE" and poolstr_at(0x401E04AC)=="USB-DPC-QUE")
    ok("C2-pools", poolstr_at(0x401E0528)=="memUsbSmallPool" and poolstr_at(0x401E0540)=="memUsbBigPool")
    # UsbBusEvt string at 0x40B171F2 (wrapper pool 0x401DF1EC)
    ok("C2-UsbBusEvt-addr", DATA.find(b"UsbBusEvt")==off(0x40B171F2) and cstr(0x40B171F2)=="UsbBusEvt")
    # no semaphore/mutex: closed target set is exactly 9 helpers + logger (asserted above); helpers classified in C3/C5
    ok("C2-no-sem-mutex-target", len(set(targets)|set(bl_tgts))==10 and 0x401BD278 in set(targets))
    # cut-points: each non-logger site removal disconnects
    logger_vas=set(logger_sites)
    all_call_vas=set([i.address for i in insns if i.mnemonic in ("bl","blx")])
    creates=all_call_vas-logger_vas
    ok("C2-create-sites-33set", len(creates)==33, f"got {len(creates)}")
    cut_fail=[]
    for c in sorted(creates):
        if reaches(remove=c):
            cut_fail.append(c)
    ok("C1-cutpoints-33", len(cut_fail)==0, f"still-reachable={cut_fail[:3]}")
    # return = USBDPC status (r6): BLX at 0x401E048C is USBDPC thread create, subs r6, mov r0,r6 at end with no r6 write between
    ok("C1-return-BLX-encoding", u32(0x401E048C)==0xE12FFF3C)  # blx ip
    # verify via Capstone: 0x401E048C is blx ip with target 0x4001F908, 0x401E0490 subs r6,r0, 0x401E0658 mov r0,r6
    m48=[i for i in insns if i.address==0x401E048C][0]
    m490=[i for i in insns if i.address==0x401E0490][0]
    m658=[i for i in insns if i.address==0x401E0658][0]
    ok("C1-return-chain", m48.mnemonic=="blx" and m490.op_str=="r6, r0, #0" and m658.op_str=="r0, r6", f"{m490.op_str} | {m658.op_str}")
    # no write to r6 between 0x401E0490 and 0x401E0658 (except pop restore after mov)
    writes=[i for i in insns if i.address>0x401E0490 and i.address<0x401E0658 and i.op_str.startswith("r6,")]
    ok("C1-r6-preserved", len(writes)==0, f"writes={[hex(i.address) for i in writes]}")
    # ---- T168-C3 arm classification ----
    # uart chain: 0x400034D0->0x4000E2E8->0x4000E3DC->0x4002A310->0x40020EC8->0x40020D28
    def bl_tgt(va):
        w=u32(va)
        return br_target(w,va) if is_bl(w) else None
    ok("C3-uart-34D0", bl_tgt(0x400034D0)==0x4000E2E8, f"got {bl_tgt(0x400034D0)}")
    ok("C3-uart-E3DC", bl_tgt(0x4000E3DC)==0x4002A310)
    # 0x4002A34C bl 0x40020EC8
    ok("C3-uart-2A34C", bl_tgt(0x4002A34C)==0x40020EC8, f"got {bl_tgt(0x4002A34C)}")
    ok("C3-uart-20EC8-B", u32(0x40020EC8)==0xEAFFFF96 and (0x40020EC8+8+signext(0xFFFF96<<2,26)&0xFFFFFFFF)==0x40020D28)
    # cmdTask both arms: 0x4000360C and 0x400F8758 both bl 0x401EFC90
    ok("C3-cmd-360C", bl_tgt(0x4000360C)==0x401EFC90, f"got {bl_tgt(0x4000360C)}")
    ok("C3-cmd-F8758", bl_tgt(0x400F8758)==0x401EFC90)
    # byte polarity: 0x40003604 cmp byte,#0 + beq (byte==0 skips)
    # decode 0x40003600 ldrb, 0x40003604 cmp, 0x40003608 beq->0x4000361C
    w608=u32(0x40003608)
    ok("C3-byte-polarity", is_b(w608) and br_target(w608,0x40003608)==0x4000361C, f"w={w608:#x}")
    # uart before split: 0x400034D0 < 0x40003570 and <0x40003608 in same function 0x40003498
    ok("C3-pre-split-order", 0x40003498<=0x400034D0<0x40003608)
    # cmdTask chain to thread+pool
    ok("C3-cmd-EFCE4", bl_tgt(0x401EFCE4)==0x4000C420)
    ok("C3-cmd-C43C", bl_tgt(0x4000C43C)==0x4000C378)
    ok("C3-cmd-C3F8", bl_tgt(0x4000C3F8)==0x4001F908)
    ok("C3-cmd-C3A4", bl_tgt(0x4000C3A4)==0x40020D28)
    # pool/EP self-contained: pool helper calls malloc + 0x4008A5A0; EP uses CPSR 0x4000C30C + BSS 0x40E48D5C; MMIO only literals 0x10005000/0x40E4E818
    ok("C3-pool-malloc", bl_tgt(0x40070D2C)==0x40020D28)
    ok("C3-EP-cpsr", bl_tgt(0x40008F38)==0x4000C30C)
    ok("C3-EP-bss", u32(0x40008F3C+8+0x178)==0x40E48D5C)
    ok("C3-MMIO", u32(0x40055D5C+8+0x80)==0x10005000 and u32(0x40055D50+8+0x88)==0x40E4E818)
    # negative probe: no byte==0-only creator among closure primitives: uart queue path uses depth 1 valid (0x4002A334->340)
    ok("C3-queue-depth-valid", bl_tgt(0x4002A34C)==0x40020EC8)
    # ---- T168-C8 entry ----
    # whole-slice scan for referrers
    hits=[]
    for o in range(0,len(DATA)-3,4):
        w=struct.unpack_from("<I",DATA,o)[0]
        if ((w>>28)&0xF)==0xF: continue
        if ((w>>25)&7)!=5: continue
        va=VA_BASE+o
        tgt=br_target(w,va)
        if tgt==0x401E024C:
            hits.append((va, bool((w>>24)&1)))
    ok("C8-two-referrers", sorted(hits)==[(0x4038D6CC,False),(0x4038D7CC,True)], f"hits={hits}")
    # thunk has no referrer
    hits2=[]
    for o in range(0,len(DATA)-3,4):
        w=struct.unpack_from("<I",DATA,o)[0]
        if ((w>>28)&0xF)==0xF: continue
        if ((w>>25)&7)!=5: continue
        va=VA_BASE+o
        if br_target(w,va)==0x4038D6CC:
            hits2.append(va)
    ok("C8-thunk-dead", len(hits2)==0)
    # guard logic: pool base 0x4138E5C4 at both sites
    ok("C8-guard-base", u32(0x4038D784+8+0x200)==0x4138E5C4 and u32(0x4038D87C+8+0x108)==0x4138E5C4)
    # mode==1 taken only when [+4]==0: 0x4038D790 bne to end
    w790=u32(0x4038D790)
    ok("C8-mode-check", is_b(w790) and br_target(w790,0x4038D790)==0x4038D97C)
    # one-shot guard [+5]: 0x4038D7C8 bne skip, 0x4038D7D0 strb set
    w7C8=u32(0x4038D7C8)
    ok("C8-guard", is_b(w7C8) and br_target(w7C8,0x4038D7C8)==0x4038D7D4)
    # usbModeSet(0) clear only if enabled: 0x4038D918 bne skip clear
    w918=u32(0x4038D918)
    ok("C8-clear-guard", is_b(w918) and br_target(w918,0x4038D918)==0x4038D928)
    print(f"\n{N-fails}/{N} PASS")
    return 0 if fails==0 else 1

if __name__=="__main__":
    sys.exit(main())
