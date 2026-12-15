#!/usr/bin/env python3
"""T-426 independent validation (validator's own checks W1-W9).

Re-derives from bytes: payload boundary/pool, ownership spans vs FUN_40034D48
writer sites (APP slice via xhalf), exact-length driver I/O, rewrite sequence,
E-code paths, genuine clobber-model split (old-span round sequence fails,
new-span + rewrite passes, both dimensions isolated), M1/write-set/S4 with a
fresh emulator (not t424_gates.py's Cpu), address/base mutants, regressions.

Read-only except: rebuilding via t424_build.py is NOT done here (builder
determinism is checked by re-running it once and comparing hashes, same as
gates; this script itself writes nothing). Exit non-zero on any failure.
"""
import sys, os, json, struct, hashlib, importlib.util
sys.path.insert(0, 'scripts/analysis')
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_OPT_DETAIL
from capstone.arm import ARM_REG_PC, ARM_REG_SP, ARM_REG_LR

PASS = FAIL = 0; FAILS = []
def check(ok, msg):
    global PASS, FAIL
    if ok: PASS += 1; print(f"  PASS {msg}")
    else: FAIL += 1; FAILS.append(msg); print(f"  FAIL {msg}")
def sha(b): return hashlib.sha256(b).hexdigest()

CODE_VA = 0x40E4EF10; CODE_END = 0x40E4F0D8; WIN_END = 0x40E4F0E8
HDR_VA = 0x40E4EAC8; DER_VA = 0x40E4ECA0; B64_VA = 0x40E4EC70; OUT = 0x40E4EB00
REC = 0x40E4DF02; WORKER = 0x4005B8C4; CHUNK = 0x200000
PEM = b"-----BEGIN PUBLIC KEY-----"
DER = bytes([0x30,0x82,0x01,0x22,0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,
             0xF7,0x0D,0x01,0x01,0x01,0x05,0x00,0x03,0x82,0x01,0x0F,0x00])
B64 = b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
EXP_SHA = {"code":"468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f",
           "hdr":"71ebc24a89ee16abf53b12d8a3f694fb3adb488d64a001f599c2e2adcc5d2b12",
           "der":"1bdfab9a657d2ef25ff540bef938b0fb78808ee5f95b611df832f4f589d570b8",
           "b64":"21c53cc2da50ff3fb1421a608026d76b71a286006dde0f28e8a965eadff42bdf",
           "driver":"753daba43e059b12928e45ce915258e4feb9dfd3bbb959b341c7e6bceecf0522"}

code = open('build/payloads/t424_sweep_code.bin','rb').read()
hdrb = open('build/payloads/t424_example_hdr.bin','rb').read()
derb = open('build/payloads/t424_example_der.bin','rb').read()
b64b = open('build/payloads/t424_example_b64.bin','rb').read()
driver_src = open('scripts/patches/t424_session_driver.py','rb').read()
man = json.loads(open('build/payloads/t424_manifest.json').read())
l1 = json.loads(open('research/captures/l1-map-complete.json').read())

print("== identity ==")
check(sha(code)==EXP_SHA["code"] and len(code)==456, f"payload 456B sha {sha(code)[:12]} pins")
check(sha(hdrb)==EXP_SHA["hdr"] and sha(derb)==EXP_SHA["der"] and sha(b64b)==EXP_SHA["b64"],
      "HDR/DER/B64 blob shas pin")
check(sha(driver_src)==EXP_SHA["driver"], f"driver sha {sha(driver_src)[:12]} pins")
check(man["code_sha"]==EXP_SHA["code"] and man["code_len"]==456 and man["req_total_len"]==96,
      "build manifest agrees (code_len/req_total)")
check(hdrb[:12]==struct.pack('<3I',0x31505753,0x78000000,CHUNK) and hdrb[12:38]==PEM and hdrb[38:]==b"\x00\x00",
      "HDR blob = magic/base/len + PEM@+12 (26B) + 2 pad zeros (independent transcription)")
check(derb==DER and b64b==B64, "DER/B64 blobs byte-exact vs independent transcription")

print("== W1: code boundary + pool ==")
check(CODE_VA+len(code)==CODE_END==0x40E4F0D8, "code end-exclusive == 0x40E4F0D8")
check(WIN_END==REC+0x11E6 and CODE_END<WIN_END and WIN_END-CODE_END==16,
      f"window 0x11E6 == {WIN_END:#x}, 16B headroom to metadata")
check(CODE_VA==REC+0x100E, "code window offset 0x100E (T-422 live-proven start)")
pool = list(struct.unpack('<10I', code[416:456]))
check(pool==[0x40E4EB00,0x5A5A0001,0x40E4EAC8,0x31505753,0x3F004000,0x1D406,
             0x40E4ECA0,0x40E4EC70,0x52454144,0x4005B8C4],
      f"10-word pool exact: {[hex(w) for w in pool]}")
md = Cs(CS_ARCH_ARM, CS_MODE_ARM); md.detail = True
words = list(struct.unpack('<104I', code[:416]))
dis = []
for i,w in enumerate(words):
    ins = list(md.disasm(struct.pack('<I',w), CODE_VA+4*i))
    dis.append(ins[0] if ins else None)
check(all(dis), "capstone decodes all 104 code words")
# LDR-literal resolution (manual PC arithmetic, independent of builder)
def ldr_tgt(w, va):
    return va+8 + (w&0xFFF) if (w>>23)&1 else va+8 - (w&0xFFF)
expect_ldr = {0x40E4EF10:0x40E4F0B0, 0x40E4EF28:0x40E4F0B4, 0x40E4EF34:0x40E4F0B8,
              0x40E4EF3C:0x40E4F0BC, 0x40E4EF64:0x40E4F0C0, 0x40E4EF70:0x40E4F0C4,
              0x40E4EFD4:0x40E4F0C8, 0x40E4EFE0:0x40E4F0CC, 0x40E4F078:0x40E4F0D0,
              0x40E4F0AC:0x40E4F0D4}
bad = []
for i,w in enumerate(words):
    va = CODE_VA+4*i
    if va in expect_ldr:
        if ldr_tgt(w,va)!=expect_ldr[va]: bad.append((hex(va),hex(ldr_tgt(w,va))))
        # pool word at target must be the claimed value
check(not bad, f"all 10 LDR-literal targets resolve to pool slots (bad={bad})")
check(0x40E4EF4C in [CODE_VA+4*i for i,w in enumerate(words) if w==0xE3A03602],
      "0x200000 is mov r3,#0x200000 (E3A03602) at 0x40E4EF4C, not a pool word")
# branch targets
def btgt(w,va):
    imm=w&0xFFFFFF
    if imm&0x800000: imm-=0x1000000
    return va+8+(imm<<2)
outs=[]
for i,w in enumerate(words):
    va=CODE_VA+4*i
    if ((w>>28)&0xF)!=0xF and ((w>>25)&7)==5:
        t=btgt(w,va)
        if not (CODE_VA<=t<CODE_END or t==WORKER): outs.append((hex(va),hex(t)))
check(not outs, f"every B/Bcc target inside [code) or worker (outs={outs})")
# refuse branch targets specifically
bne = {CODE_VA+4*i: btgt(w,CODE_VA+4*i) for i,w in enumerate(words)
       if ((w>>25)&7)==5 and w>>28==0x1 and ((w>>24)&1)==0}
check(bne.get(0x40E4EF44)==0x40E4F08C and bne.get(0x40E4EF54)==0x40E4F094
      and bne.get(0x40E4EF7C)==0x40E4F09C,
      f"magic/len/desc bne -> E1/E2/E3 blocks ({ {hex(k):hex(v) for k,v in bne.items() if k in (0x40E4EF44,0x40E4EF54,0x40E4EF7C)} })")

print("== ownership re-derivation from APP slice ==")
sl = xhalf.load_slice("app"); sl.verify()
def raw(va): return struct.unpack('<I', sl.read(sl.va_to_off(va),4))[0]
check(raw(0x4005C444)==0x40E4E8A0 and raw(0x4005C448)==0x40E4ECE8 and raw(0x4005C488)==0x40E4E8B8,
      "selector pool: VFS/OBJ1/OBJ0 bases")
check(0x40E4ECE8-0x40E4E8B8==0x430 and 0x40E4E8B8-0x40E4E8A0==0x18, "stride 0x430, OBJ0=VFS+0x18")
check(raw(0x40034E68)==0xE5843428 and raw(0x40034EE8)==0xE5843428,
      "both OBJ0+0x428 stores are str r3,[r4,#0x428] (ldrb node+0x71 feeds r3)")
check(raw(0x40034DE4)==0xE5C23200 and raw(0x40034E08)==0xE5C03200 and raw(0x40034E0C)==0xE5C43000,
      "short-name strb +0x200 loop and OBJ+0 NUL store present")
check(raw(0x40034E28)==0xEBFF4FB8, "strcpy call (0x40008D10) for long-name at 0x40034E28")
# census all [r4,#imm] stores in FUN_40034D48 (0x40034D48..0x40034F78)
off0 = sl.va_to_off(0x40034D48); blob = sl.read(off0, 0x230)
offs=set()
for i in range(0,0x230,4):
    w=struct.unpack_from('<I',blob,i)[0]
    for ins in md.disasm(struct.pack('<I',w),0x40034D48+i):
        if ins.mnemonic.startswith('str') and 'r4' in ins.op_str:
            tail=ins.op_str.split('#')[-1].rstrip(']')
            try: offs.add(int(tail,16))
            except ValueError: pass  # [r4] with no imm -> offset 0
            if ins.op_str.strip().endswith('[r4]'): offs.add(0)
        if w==0xE18420FC: offs.update([0x420,0x424])  # STRD [r4,ip=0x420] (mov ip,#0x420 at ..E58/..ED8)
check(offs=={0x0,0x400,0x401,0x402,0x403,0x404,0x405,0x418,0x420,0x424,0x428},
      f"FUN_40034D48 [r4] store offsets exactly metadata set: {sorted(hex(o) for o in offs)}")
# memcpy 16B timestamp: r0=r4+0x406 (add r0,r4,#0x400; add r0,r0,#6), r2=0x10, bl 0x40008B8C
check(raw(0x40034E38)==0xE2840B01 and raw(0x40034E3C)==0xE2800006 and raw(0x40034E70)==0xEBFF4F45,
      "memcpy dest r4+0x406 len 0x10 (timestamp +0x406..+0x416, inside metadata)")
check(0x210 not in offs and 0x3A8 not in offs and 0x3B8 not in offs and 0x3E8 not in offs and 0x18 not in offs and 0x3F0 not in offs,
      "no writer store offset reaches any new span start (HDR/ scratch/B64/DER/code)")

print("== W2: three spans inside OBJ0 middle [0xBC6,0xDB6) ==")
def win(va): return va-REC
MID=(0xBC6,0xDB6)
for name,va,n in [("HDR+PEM",HDR_VA,40),("DER",DER_VA,24),("B64",B64_VA,32),("code",CODE_VA,456)]:
    o,e=win(va),win(va+n)
    if name=="code": check((0xFF6,0x11E6)[0]<=o and e<=(0xFF6,0x11E6)[1], f"code window [{o:#x},{e:#x}) inside OBJ1 middle [0xFF6,0x11E6)")
    else: check(MID[0]<=o and e<=MID[1], f"{name} window [{o:#x},{e:#x}) inside OBJ0 middle [0xBC6,0xDB6)")
check(win(HDR_VA)==0xBC6 and win(HDR_VA+40)==0xBEE, "HDR starts exactly at middle start 0xBC6")
check(win(DER_VA+24)==0xDB6, "DER 24B tail ends exactly at 0xDB6 (metadata boundary)")
check(B64_VA==OUT+0x170 and win(B64_VA)==0xD6E, "B64 == OUT+0x170, window 0xD6E")
check(win(OUT+0x160)==0xD5E and win(OUT+0x28)==0xC26, "scratch OUT+0x160 window 0xD5E (middle)")
# disjointness: hits [OUT+0x40,OUT+0x160), scratch [0x160,0x170), B64 [0x170,0x190)
check(OUT+0x40+72*4==OUT+0x160, "72-hit area ends exactly where scratch begins (no overlap)")
check(OUT+0x160+16==B64_VA, "scratch 16B ends exactly at B64 (no overlap)")
check(HDR_VA+40<=OUT, "HDR ends before OUT (gap 0x10)")
check(win(0x40E4ECE0)==0xDDE and 0xDB6<=0xDDE<0xDE2, "old REQ magic window 0xDDE in metadata [0xDB6,0xDE2) (OBJ0+0x428)")
check(0x40E4ECE0==0x40E4E8B8+0x428, "old magic == OBJ0+0x428 exactly")
# code touches no metadata byte: code window [0x100E,0x11D6) vs metadata [0x11E6,0x1212)
check(win(CODE_VA+456)<=0x11E6, "code tail 0x11D6 < metadata 0x11E6 (no metadata byte)")
check(win(CODE_VA)==0x100E and 0xFF6<=0x100E, "code start inside OBJ1 middle")
# T-422 live-proven subspan covers only prefix (honest caveat, checked as fact)
check(win(CODE_VA+368)==0x117E, "T-422 368B live-proven prefix ends window 0x117E; remaining 88B rely on field map")

print("== W3: exact-length wr_data/rd_data ==")
spec = importlib.util.spec_from_file_location("drv", "scripts/patches/t424_session_driver.py")
drv = importlib.util.module_from_spec(spec); spec.loader.exec_module(drv)
class RecLink:
    def __init__(self): self.mem={}; self.calls=[]
    def read16(self, off):
        w=self.mem.get(off,[0,0,0,0]); return drv.OK, [0]+list(w[:4])+[0]*(4-len(w[:4]))
    def write16(self, off, words):
        self.calls.append((off,list(words))); self.mem[off]=list(words); return drv.OK, None
for name,off,data in [("HDR",drv.HDR_OFF,hdrb),("DER",drv.DER_OFF,derb),("B64",drv.B64_OFF,b64b)]:
    lk=RecLink(); ok=drv.wr_data(lk,off,data); back=drv.rd_data(lk,off,len(data))
    nbytes=sum(4*len(w) for _,w in lk.calls)
    check(ok and back==data and nbytes==len(data) and len(lk.calls)==(len(data)+15)//16,
          f"{name}: wr_data writes exactly {len(data)}B in {(len(data)+15)//16} write16s, rd_data exact, no pad/overrun")
    # span containment per call
    check(all(any(lo<=o and o+4*len(w)<=hi for lo,hi,_ in drv.WRITE_SPANS) for o,w in lk.calls),
          f"{name}: every write16 inside a cited WRITE_SPAN")
    check(all(o>=drv.RECORD_HI for o,_ in lk.calls), f"{name}: no write into [0x000,0x400) COLDDATA")
check(drv.HDR_OFF==win(HDR_VA) and drv.DER_OFF==win(DER_VA) and drv.B64_OFF==win(B64_VA),
      "driver HDR/DER/B64 offsets match payload VAs")
check(drv.B64_OFF==drv.OUT_OFF+0x170, "driver B64 rides OUT span (+0x170)")

print("== W4: rewrite discipline sequence ==")
src = driver_src.decode()
fn = src[src.index("def run_sweep_round"):]
def pos(s, start=0): return fn.index(s, start)
p1=pos("rewrite_req(link, hdr, der, b64)"); p2=pos("io.cmd_data(0x1008",p1)
p3=pos("MERGED_GADGET",p2); p4=pos("io.cmd_data(0x1008",p3); p5=pos("restore_and_verify",p4)
p6=pos("rewrite_req(link, hdr, der, b64)",p5); p7=pos("rd_data(link, HDR_OFF, 40)",p6)
p8=pos("COUNTER_SEED",p7); p9=pos("0x40E4EF10",p8); p10=pos("io.cmd_data(0x1008",p9)
seq=[p1,p2,p3,p4,p5,p6,p7,p8,p9,p10]
check(seq==sorted(seq), "order: start-write < warm-up < gadget-arm < gadget-pop < restore < REWRITE < re-read < seed < payload-arm < trigger")
check(fn.count("io.cmd_data(0x1008")==3, "exactly 3 file-ops (0x1008) in round: warm-up, gadget pop, trigger")
check(fn.count("rewrite_req(link")==2, "REQ written exactly twice per round (start + post-warm-up rewrite)")
# re-read enforced: aborts (returns abort=True) and appears before payload arm
reread = fn[fn.index("rd_data(link, HDR_OFF, 40)"):]
check("return None, None, True" in reread[:400] and reread.index("return None, None, True")<reread.index("0x40E4EF10"),
      "pre-arm re-read mismatch aborts with NO arm (fail-closed, enforced not logged)")
check("post_magic = rd_data(link, HDR_OFF, 4)" in fn, "post-round HDR magic re-read present (success path; refusal returns before it)")
# no file-op between rewrite/re-read and trigger
between = fn[fn.index("rewrite_req(link, hdr, der, b64)", fn.index("restore_and_verify")):fn.index("io.cmd_data(0x1008", fn.index("0x40E4EF10"))]
check("cmd_data" not in between and "0x1008" not in between, "no 0x1008/file-op between rewrite+re-read and trigger")
check("cmd_data" not in fn[fn.index("rd_data(link, HDR_OFF, 40)"):fn.index("0x40E4EF10")],
      "no file-op between pre-arm re-read and payload arm")

print("== W5: E-code paths in bytes ==")
r3mov = {}
for i,w in enumerate(words):
    if (w & 0x0FFF0000)==0x03A00000 and ((w>>12)&0xF)==3:
        r3mov[CODE_VA+4*i]=w&0xFF
check(r3mov.get(0x40E4F08C)==0xE1 and r3mov.get(0x40E4F094)==0xE2 and r3mov.get(0x40E4F09C)==0xE3,
      f"E1/E2/E3 movs at refusal blocks ({ {hex(k):hex(v) for k,v in r3mov.items() if v>=0xE0} })")
check(0xE0 not in r3mov.values(), "unified 0xE0 absent from r3 movs")
check(all((w&0xFF)!=0xE0 for w in words if (w&0x0FFF0000)==0x03A00000), "no mov #0xE0 anywhere in code")
check(0xE0 not in pool and all(dis), "0xE0 absent from pool too")
# single status store shared
check(sum(1 for d in dis if d and d.mnemonic=='str' and d.op_str=='r3, [ip, #0x24]')==2,
      "two status stores str r3,[ip,#0x24]: success (0x40E4F084) + refuse_common (0x40E4F0A0)")

print("== W7a: M1 + write-set (capstone detail census) ==")
check(0xF10C00C0 not in words and 0xF10C00C0 not in pool, "no cpsid word in code or pool")
bad_mn = [d.mnemonic for d in dis if d and d.mnemonic.startswith(('cps','mrs','msr','setend'))]
check(not bad_mn, f"capstone: no cps/mrs/msr/setend (got {bad_mn})")
writes_bad=[]; stores=[]
for i,d in enumerate(dis):
    if d is None: continue
    for op in d.operands:
        pass
    # use capstone detail: regs written
    try:
        for g in d.regs_access():
            pass
    except Exception: pass
    txt=d.mnemonic+" "+d.op_str
    # dest reg = first operand for most; flag r4-r11/sp/lr as dest
    if d.operands and d.operands[0].type==1:  # REG
        r=d.operands[0].reg
        if r in (4,5,6,7,8,9,10,11,13,14) and d.mnemonic not in ('str','strb','cmp','b','beq','bne','bhs'):
            if not (d.mnemonic=='ldr' and CODE_VA+4*i==0x40E4F0AC):  # exit tail ldr pc,[pc,#0x20]
                writes_bad.append((hex(CODE_VA+4*i),txt))
    if d.mnemonic in ('str','strb'):
        stores.append((hex(CODE_VA+4*i),txt))
check(not writes_bad, f"no dest r4-r11/sp/lr (bad={writes_bad})")
check(all('ip' in t or '[r3]' in t for _,t in stores), f"all stores via ip (OUT) or computed r3 (hits): {stores[:4]}...")
check(not any(d and d.mnemonic in ('push','pop','stm','ldm','bl','blx') for d in dis),
      "no push/pop/stm/ldm/bl/blx (no stack/callee-saved use, no calls)")
check(any(d and d.mnemonic=='ldr' and d.op_str=='pc, [pc, #0x20]' for d in dis),
      "exit is ldr pc,[pc,#0x20] tail to pool worker (no bl)")

# ---- fresh emulator (validator's own, minimal A32 subset used by payload) ----
print("== W6/W7b: fresh emulation (own interpreter) ==")
class M:
    def __init__(self):
        self.b={}; self.stores=[]
    def ld(self,base,data):
        for i in range(0,len(data),4): self.b[base+i]=struct.unpack_from('<I',data,i)[0]
    def w(self,a): return self.b.get(a,0)
    def set(self,a,v): self.b[a]=v&0xFFFFFFFF; self.stores.append(a)
    def rb(self,a): return self.b.get(a,0)&0xFF
    def wb(self,a,v):
        for i in range(4): self.b[a+i]=(v>>(8*i))&0xFF
class CPU:
    def __init__(self,mem):
        self.m=mem; self.r=[0]*16; self.r[13]=0x40F00000; self.pc=CODE_VA
        self.N=self.Z=self.C=self.V=0; self.cpsr=0x6000001F
    def flags(self,res,a,b,sub):
        self.N=(res>>31)&1; self.Z=int(res==0)
        if sub: self.C=int(a>=b); self.V=int(((a^b)&(a^res))>>31 &1)
        else: self.C=int((a+b)>0xFFFFFFFF); self.V=0
    def step(self):
        pc=self.pc; w=self.m.w(pc); cond=w>>28
        ok={0:self.Z==1,1:self.Z==0,2:self.C==1,3:self.C==0,8:self.C==1 and self.Z==0,
            9:self.C==0 or self.Z==1}.get(cond,True)
        if cond not in (0xE,) and not ok: self.pc=pc+4; return
        npc=pc+4
        if ((w>>25)&7)==5:  # B
            imm=w&0xFFFFFF
            if imm&0x800000: imm-=0x1000000
            self.pc=pc+8+(imm<<2); return
        if ((w>>26)&3)==1:  # LDR/STR word/byte
            rn=(w>>16)&0xF; rt=(w>>12)&0xF; L=(w>>20)&1; B=(w>>22)&1; U=(w>>23)&1
            base=self.r[rn] if rn!=15 else pc+8
            if ((w>>25)&1)==0: off=w&0xFFF; off=off if U else -off
            else:
                rm=w&0xF; sh=(w>>7)&0x1F; st=(w>>5)&3; rv=self.r[rm]
                if st==0: rv=(rv<<sh)&0xFFFFFFFF
                elif st==1: rv=(rv>>sh)&0xFFFFFFFF
                elif st==2: rv=((rv>>sh)|((rv<<(32-sh))&0xFFFFFFFF))&0xFFFFFFFF if sh else rv
                off=rv if U else (-rv)&0xFFFFFFFF
            addr=(base+off)&0xFFFFFFFF
            if L:
                v=(self.m.rb(addr) if B else self.m.w(addr))&0xFFFFFFFF
                if rt==15: self.pc=v&~1; return
                self.r[rt]=v
            else:
                if B: self.m.wb(addr,self.r[rt])
                else: self.m.set(addr,self.r[rt])
            self.pc=npc; return
        if ((w>>26)&3)==0:  # data processing
            I=(w>>25)&1; opc=(w>>21)&0xF; S=(w>>20)&1; rn=(w>>16)&0xF; rd=(w>>12)&0xF
            if I:
                imm=w&0xFF; rot=((w>>8)&0xF)*2
                op2=((imm>>rot)|((imm<<(32-rot))&0xFFFFFFFF))&0xFFFFFFFF if rot else imm
            else:
                rm=w&0xF; sh=(w>>7)&0x1F; st=(w>>5)&3; op2=self.r[rm]
                if st==0: op2=(op2<<sh)&0xFFFFFFFF
                elif st==1: op2=(op2>>sh)&0xFFFFFFFF
                elif st==2: op2=((op2>>sh)|((op2<<(32-sh))&0xFFFFFFFF))&0xFFFFFFFF if sh else op2
                elif st==3: op2=((op2>>sh)|(op2<<(32-sh)))&0xFFFFFFFF if sh else (op2>>31)
            a=self.r[rn]
            if opc==0xA: res=(a-op2)&0xFFFFFFFF; self.flags(res,a,op2,True); self.pc=npc; return
            if opc==0x0: res=a&op2
            elif opc==0x4: res=(a+op2)&0xFFFFFFFF
            elif opc==0x2: res=(a-op2)&0xFFFFFFFF
            elif opc==0xC: res=a|op2
            elif opc==0xD: res=op2
            elif opc==0xE: res=a&(~op2)
            else: raise RuntimeError(f"opc {opc:x} at {pc:#x}")
            if S: self.flags(res,a,op2,opc==0x2)
            self.r[rd]=res&0xFFFFFFFF; self.pc=npc; return
        raise RuntimeError(f"bad word {w:08x} at {pc:#x}")
def run(mem,cpu,maxsteps=30000000):
    n=0
    while cpu.pc!=WORKER and n<maxsteps: cpu.step(); n+=1
    if cpu.pc!=WORKER: raise RuntimeError(f"stuck pc={cpu.pc:#x} n={n}")
    return n
HDRB0=bytearray(hdrb)
def setup(code_bytes, base=0x78000000, chunk=CHUNK, plants=None, hdr_va=HDR_VA, der_va=DER_VA, b64_va=B64_VA):
    mem=M(); mem.ld(CODE_VA, code_bytes)
    hb=bytearray(HDRB0); struct.pack_into('<I',hb,0,0x31505753); struct.pack_into('<I',hb,4,base); struct.pack_into('<I',hb,8,chunk)
    for i in range(0,40,4): mem.b[hdr_va+i]=struct.unpack_from('<I',hb,i)[0]
    for i,bb in enumerate(PEM): mem.b[hdr_va+12+i]=bb
    for va,pat in ((der_va,DER),(b64_va,B64)):
        for i,bb in enumerate(pat): mem.b[va+i]=bb
    mem.b[OUT+0x20]=0x5A5A0000
    for k,v in l1.items(): mem.b[0x3F004000+int(k,16)*4]=int(v)
    for a in range(base,base+chunk): mem.b[a]=0x78
    for va,pat in (plants or {}).items():
        for i,bb in enumerate(pat): mem.b[va+i]=bb
    cpu=CPU(mem); cpu.r[0]=0x1111; cpu.r[1]=0x2222; cpu.r[2]=0x3333; cpu.r[3]=0x4444
    return mem,cpu
plants={0x78001000:PEM,0x78002000:DER,0x78003000:B64}
mem,cpu=setup(code, plants=plants)
steps=run(mem,cpu)
check(mem.w(OUT+0x24)==1, f"S4 GOOD status==1 (steps={steps})")
check(mem.w(OUT+0x28)==3 and [mem.w(OUT+0x40+4*i) for i in range(3)]==[0x78001000,0x78002000,0x78003000],
      "S4 GOOD count==3, hit PAs exact")
check(mem.w(OUT+0x2C)==0x78200000 and cpu.cpsr==0x6000001F, "S4 GOOD resume + CPSR untouched")
check(25000000<steps<25300000, f"S4 step count ~25.2M (got {steps})")
check(not [a for a in mem.stores if a<REC+0x400], "S4 COLDDATA never stored")
check(all((OUT<=a<OUT+0x200) for a in mem.stores), f"S4 stores confined to OUT (n={len(mem.stores)})")
check(not any(a in (HDR_VA,DER_VA,B64_VA) for a in mem.stores), "S4 payload never stores to REQ spans")

print("== W5/W6: gate mutants + address/base mutants (own emulator) ==")
def status(**kw):
    m,c=setup(code, **kw); run(m,c); return m.w(OUT+0x24), m.w(OUT+0x28)
# value mutants (fast: refuse before scan)
m,c=setup(code, plants=plants); m.b[HDR_VA]=0x31505799; run(m,c)
check(m.w(OUT+0x24)==0xE1, "magic value mutant -> E1")
m,c=setup(code, plants=plants); m.b[HDR_VA+8]=0x100000; run(m,c)
check(m.w(OUT+0x24)==0xE2, "len value mutant -> E2")
m,c=setup(code, plants=plants); m.b[0x3F004000+0x780*4]=0x7801D407; run(m,c)
check(m.w(OUT+0x24)==0xE3, "descriptor value mutant -> E3")
# ADDRESS/BASE mutants (F107 gate): change compared address/base, not just branch/value
# 1) HDR_VA pool word -> HDR+4 (wrong address: magic gate reads base word)
bad_code=bytearray(code); struct.pack_into('<I',bad_code,416+8, HDR_VA+4)
m,c=setup(bytes(bad_code), plants=plants); run(m,c)
check(m.w(OUT+0x24)==0xE1, "ADDRESS mutant: pool HDR_VA->HDR+4 (reads base as magic) -> E1 (check bites on address)")
# 2) table base pool word shifted +4 (wrong base: slot off by one section)
bad_code=bytearray(code); struct.pack_into('<I',bad_code,416+16, 0x3F004004)
m,c=setup(bytes(bad_code), plants=plants); run(m,c)
check(m.w(OUT+0x24)==0xE3, "BASE mutant: pool table base 0x3F004000->0x3F004004 -> E3 (check bites on base)")
# 3) DER_VA pool word -> HDR (wrong base for DER pattern: DER never matches)
bad_code=bytearray(code); struct.pack_into('<I',bad_code,416+24, HDR_VA)
m,c=setup(bytes(bad_code), plants=plants); run(m,c)
check(m.w(OUT+0x24)==1 and m.w(OUT+0x28)==2, "ADDRESS mutant: pool DER_VA->HDR -> count 3->2 (DER base bites)")
# 4) B64_VA pool word -> DER (wrong base)
bad_code=bytearray(code); struct.pack_into('<I',bad_code,416+28, DER_VA)
m,c=setup(bytes(bad_code), plants=plants); run(m,c)
check(m.w(OUT+0x24)==1 and m.w(OUT+0x28)==2, "ADDRESS mutant: pool B64_VA->DER -> count 3->2 (B64 base bites)")
# 5) OUT pool word -> OUT+4 (wrong base for status/count: success invisible at OUT)
bad_code=bytearray(code); struct.pack_into('<I',bad_code,416+0, OUT+4)
m,c=setup(bytes(bad_code), plants=plants); run(m,c)
check(m.w(OUT+0x28)==0 and m.w(OUT+0x24)==1, "ADDRESS mutant: pool OUT->OUT+4 -> counter lands at OUT+0x24=1, no status at OUT+0x28 (OUT base bites)")

print("== W6: genuine clobber-model split (round-sequence, both dimensions) ==")
OLD_VA=0x40E4ECE0
# OLD geometry with NEW code: patch pool HDR/DER/B64 VAs to old 128B layout, load old blob,
# then apply writer OBJ0+0x428 store (warm-up), NO rewrite, run.
old_code=bytearray(code)
struct.pack_into('<I',old_code,416+8,OLD_VA)        # HDR_VA -> old magic
struct.pack_into('<I',old_code,416+24,OLD_VA+66)    # DER_VA -> old +66
struct.pack_into('<I',old_code,416+28,OLD_VA+90)    # B64_VA -> old +90
oldblob=bytearray(128); struct.pack_into('<3I',oldblob,0,0x31505753,0x78000000,CHUNK)
oldblob[12:38]=PEM; oldblob[40:66]=PEM; oldblob[66:90]=DER; oldblob[90:122]=B64  # +12 for new code's PEM offset (old code read +40)
def old_setup(writer_byte=None, rewrite=False):
    mem=M(); mem.ld(CODE_VA, bytes(old_code))
    for i in range(0,128,4): mem.b[OLD_VA+i]=struct.unpack_from('<I',oldblob,i)[0]
    for i in range(12,122): mem.b[OLD_VA+i]=oldblob[i]  # per-byte entries for ldrb pattern reads (header stays word-form)
    # also DER/B64 long-name region bytes (old REQ+8.. in OBJ1 buffer) pre-loaded via blob above
    mem.b[OUT+0x20]=0x5A5A0000
    for k,v in l1.items(): mem.b[0x3F004000+int(k,16)*4]=int(v)
    for a in range(0x78000000,0x78000000+CHUNK): mem.b[a]=0x78
    for va,pat in plants.items():
        for i,bb in enumerate(pat): mem.b[va+i]=bb
    # warm-up: two 0x1008 opens -> two FUN_40034D48 calls; OBJ0+0x428 = node byte (0..255)
    if writer_byte is not None:
        mem.b[OLD_VA]=writer_byte  # str r3,[r4,#0x428], r3=ldrb node+0x71
        mem.b[OLD_VA]=writer_byte
    if rewrite:
        for i in range(0,128,4): mem.b[OLD_VA+i]=struct.unpack_from('<I',oldblob,i)[0]
        for i in range(12,122): mem.b[OLD_VA+i]=oldblob[i]
    cpu=CPU(mem); return mem,cpu
for wb in (0x00,0xAB,0xFF):
    m,c=old_setup(writer_byte=wb, rewrite=False); run(m,c)
    check(m.w(OUT+0x24)==0xE1 and m.w(OUT+0x28)==0,
          f"OLD span + writer byte {wb:#04x} + no rewrite -> E1/count 0 (tonight's refusal class; old code: E0)")
m,c=old_setup(writer_byte=0xAB, rewrite=True); run(m,c)
check(m.w(OUT+0x24)==1 and m.w(OUT+0x28)==3, "OLD span + rewrite (isolated) -> passes (rewrite alone would fix)")
# NEW geometry, NO rewrite, both-object writers: must still pass (spans safe)
def new_setup_no_rewrite():
    mem,cpu=setup(code, plants=plants)
    mem.b[0x40E4ECE0]=0xAB                       # OBJ0 writer field (old magic addr)
    for a in range(0x40E4ECE8,0x40E4ECE8+0x200): mem.b[a]=0x55  # OBJ1 long-name buffer
    for a in range(0x40E4F0E8,0x40E4F0E8+0x2C,4): mem.b[a]=0x55  # OBJ1 metadata fields
    for a in range(0x40E4EAB8,0x40E4EAB8+0x10): mem.b[a]=0x55    # OBJ0 short-name field
    return mem,cpu
m,c=new_setup_no_rewrite(); run(m,c)
check(m.w(OUT+0x24)==1 and m.w(OUT+0x28)==3, "NEW spans + both-object writers + NO rewrite -> passes (relocation alone fixes)")
check(m.b[HDR_VA]==0x31505753, "NEW HDR magic untouched by either writer model")
# NEW + rewrite (full discipline)
m,c=new_setup_no_rewrite()
for i in range(0,40,4): m.b[HDR_VA+i]=struct.unpack_from('<I',HDRB0,i)[0]
for i,bb in enumerate(DER): m.b[DER_VA+i]=bb
for i,bb in enumerate(B64): m.b[B64_VA+i]=bb
run(m,c)
check(m.w(OUT+0x24)==1 and m.w(OUT+0x28)==3, "NEW spans + writers + rewrite -> passes (full discipline)")
# engineer's BAD-model audit: their gates set HDR_VA directly (no round sequence, no old VA)
check("m.d[HDR_VA]=0x000000AB" in open('scripts/patches/t424_gates.py').read(),
      "audit note: engineer's clobber check pokes HDR_VA directly (documented as weak; superseded by round-sequence model above)")

print("== W8: declared numbers ==")
check(CHUNK==0x200000 and (0x7FC00000-0x78000000)==124*1024*1024 and (124*1024*1024)//CHUNK==62,
      "2MiB / 124MiB / 62 rounds exact")
rman=json.loads(open('research/patches/T-424-build-manifest.json').read())
check(rman["declared_numbers"]["rounds"]==62 and rman["declared_numbers"]["sweep_total_est_s"]==15
      and rman["declared_numbers"]["host_timeout_min_s"]==1800, "research manifest declared numbers unchanged")

print(f"T426 VALIDATE PASS={PASS} FAIL={FAIL} fails={FAILS}")
sys.exit(1 if FAIL else 0)
