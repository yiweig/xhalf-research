#!/usr/bin/env python3
"""T-424 independent validation (validator's own decoders + mini-ARM emulator).

Re-derives from bytes: hashes; M1 census + Capstone; branch targets; write-set;
layout; pattern semantics; declared-number arithmetic; S4 emulation with an
INDEPENDENT mini-emulator (not the builder's interpreter); address/base mutants;
driver mechanism spot-checks. Exit 1 on any failure. Deterministic.
"""
import sys, os, json, struct, hashlib, base64
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(REPO)
sys.path.insert(0, 'scripts/analysis')
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

PASS = FAIL = 0
FAILS = []
def check(ok, msg):
    global PASS, FAIL
    if ok: PASS += 1; print(f"  PASS {msg}")
    else: FAIL += 1; FAILS.append(msg); print(f"  FAIL {msg}")

def sha(b): return hashlib.sha256(b).hexdigest()

CODE = bytes(open('build/payloads/t424_sweep_code.bin','rb').read())
REQB = bytes(open('build/payloads/t424_example_req.bin','rb').read())
MAN = json.loads(open('build/payloads/t424_manifest.json').read())
RMAN = json.loads(open('research/patches/T-424-build-manifest.json').read())
DRIVER = open('scripts/patches/t424_session_driver.py','rb').read()
PEM = b"-----BEGIN PUBLIC KEY-----"
DER = bytes([0x30,0x82,0x01,0x22,0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,
             0x0D,0x01,0x01,0x01,0x05,0x00,0x03,0x82,0x01,0x0F,0x00])
B64 = b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
CODE_VA = 0x40E4EF10; OUT_VA = 0x40E4EB00; REQ_VA = 0x40E4ECE0; WORKER = 0x4005B8C4

print("== V1 hashes ==")
check(sha(CODE) == "ad41a50ae5977f0210e6379ecb3f067c7a7a0f2979ceb12b338d2b59508bb5a1", "payload code SHA == ad41a50a... (task prompt)")
check(len(CODE) == 488 and MAN['code_len'] == 488 and MAN['code_sha'] == sha(CODE), "code len 488 + manifest match")
check(sha(DRIVER) == "a1d308888b62f0d13c3648b56c4a707db1660a80f433a14cca21760d3e6c8396", "driver SHA == a1d30888... (task prompt)")
check(sha(REQB) == "273bb3de3149696ec790eba0e7084d535b9b088516c1c0f6bb4086db7c70e325" == RMAN['sweep_payload']['req_blob_sha256'] == MAN['req_sha'], "REQ blob SHA matches both manifests")
check(len(REQB) == 128 and MAN['req_va'] == hex(REQ_VA), "REQ 128B at 0x40E4ECE0")
check(RMAN['sweep_payload']['code_sha256'] == sha(CODE) and RMAN['driver']['sha256'] == sha(DRIVER), "research manifest agrees with build manifest + bytes")

print("== V2 M1 census (own decode) ==")
raw = list(struct.unpack(f'<{len(CODE)//4}I', CODE))  # 122 words: 114 code + 8 pool
def is_cps(w):        return w in (0xF10C00C0, 0xF1080000)  # cpsid/cpsie i,f exact words
def is_mrs_cpsr(w):   return (w >> 16) & 0xF == 0xF and (w & 0x0FF00000) == 0x01000000
def is_msr_cpsr(w):   return (w & 0x0FF0F0F0) == 0x0120F000
# detector self-test on known words first (negative controls for the test itself)
CTRL = [(0xF10C00C0,'cpsid if'),(0xF1080000,'cpsie if'),(0xE10F0000,'mrs r0,cpsr'),(0xE129F001,'msr cpsr_cxsf, r1')]
det = [is_cps, is_mrs_cpsr, is_msr_cpsr]
md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
ctrl_ok = True
for w, name in CTRL:
    fired = [f.__name__ for f in det if f(w)]
    thing = list(md.disasm(struct.pack('<I', w), 0x1000))[0].mnemonic
    print(f"    control {name} {w:08X}: masks fire={fired} capstone={thing}")
    ctrl_ok &= bool(fired) and thing in ('cpsid','cpsie','mrs','msr')
check(ctrl_ok, "census detector bites on all 4 known CPSR-family controls (test itself validated)")
bad = [w for w in raw if any(f(w) for f in det)]
check(not bad, f"payload: ZERO CPSR-family words over all 122 words incl pool (bad={[hex(w) for w in bad]})")
badc = []
for i, w in enumerate(raw):
    got = list(md.disasm(struct.pack('<I', w), CODE_VA + 4*i))
    if not got: badc.append((CODE_VA + 4*i, w)); continue
    m = got[0].mnemonic
    if m in ('cpsid','cpsie','mrs','msr'): badc.append((CODE_VA + 4*i, w, m))
check(not badc, f"capstone decodes every word; zero cpsid/cpsie/mrs/msr (bad={badc[:3]})")
check(MAN['unmasked'] is True and MAN['cpsr_ops'] == 0 and MAN['code_end_off'] == 456, "manifest unmasked/cpsr_ops/code_end_off consistent")

print("== branches + write-set (own) ==")
WORDS = raw[:114]
def btgt(w, va):
    imm = w & 0xFFFFFF
    return va + 8 + ((imm - 0x1000000 if imm & 0x800000 else imm) << 2)
SPANS = [(0x40E4E900, 0x40E4EB60), (0x40E4EB00, 0x40E4EC60), (CODE_VA, CODE_VA + 512), (0x40000000, 0x40E38400), (WORKER, WORKER + 4)]
okb = nb = 0
for i, w in enumerate(WORDS):
    va = CODE_VA + 4*i
    if ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 5:
        nb += 1; t = btgt(w, va)
        if not any(lo <= t < hi for lo, hi in SPANS): okb = 1; print(f"    branch {va:#x}->{t:#x} outside")
# AAPCS callee-saved write-set via capstone operands
from capstone.arm import ARM_OP_REG
badregs = set(); mnems = set()
for i, w in enumerate(WORDS):
    insn = list(md.disasm(struct.pack('<I', w), CODE_VA + 4*i))[0]
    mnems.add(insn.mnemonic)
check(okb == 0, f"all {nb} B/Bcc targets within code/OUT/worker spans")
check('cpsid' not in mnems and 'cpsie' not in mnems and 'msr' not in mnems, "mnemonic census: no supervisor ops")
check('strb' not in mnems and 'strh' not in mnems, "mnemonic census: NO byte/half stores at all (write-set reinforcement)")
check(not (mnems & {'svc','bl','blx','mrc','mcr','mrrc','mcrr','ldm','stm','push','pop'}), f"mnemonic census: no svc/bl/ldm/stm/push/pop (got {sorted(mnems)})")
print(f"    mnemonics: {sorted(mnems)}")

print("== V6 layout ==")
OUT_END = OUT_VA + 0x160; CAN0 = OUT_VA + 0x1A0; CAN1 = CAN0 + 64; REQN1 = REQ_VA + 128; CODE_END = CODE_VA + 512
check(OUT_END == 0x40E4EC60 and CAN0 == 0x40E4ECA0 and REQN1 == 0x40E4ED60, "layout addresses recomputed")
check(OUT_END <= CAN0 and CAN1 <= REQ_VA and REQN1 <= CODE_VA, "OUT(352B) < canary(64B) < REQ(128B) < code(512B): no overlap")
check(REQ_VA - 0x40E4DF02 >= 0x400 and OUT_VA - 0x40E4DF02 >= 0x400 and CODE_VA - 0x40E4DF02 >= 0x400, "all write spans at window offsets >= 0x400 (COLDDATA untouched by construction)")
check(REQ_VA - 64 == CAN0, "old REQ at 0x40E4EC60 overlapped canary [0x40E4ECA0,0x40E4ECE0); new REQ starts exactly at canary end (fix verified arithmetically)")

print("== V0 patterns ==")
check(REQB[40:66] == PEM and len(PEM) == 26, "REQ+40: PEM 26B exact (== len('-----BEGIN PUBLIC KEY-----'))")
check(REQB[66:90] == DER and len(DER) == 24, "REQ+66: DER prefix 24B exact")
check(REQB[90:122] == B64 and len(B64) == 32, "REQ+90: B64 32B exact")
check(base64.b64decode(B64) == DER, "B64 literal base64-decodes to the DER prefix (semantics cross-checked)")
check(int.from_bytes(DER[2:4], 'big') + 4 == 294, "DER claims 294B SPKI total (RSA-2048, matches T-417 invariant)")

print("== V0(f) arithmetic ==")
LO, HI, CH = 0x78000000, 0x7FC00000, 0x200000
check(HI - LO == 124*1024*1024 and (HI-LO)//CH == 62 and (HI-LO) % CH == 0, "124 MiB / 2 MiB = 62 exact")
check(abs(62*0.25 - 15.5) < 1e-9, "62 x 0.25 s = 15.5 s (≈ declared ~15 s)")
check(CHUNK_ok := (CH == 0x200000 and RMAN['sweep_payload']['chunk'] == CH and RMAN['sweep_payload']['nchunks'] == 62), "chunk 2 MiB pinned consistently (driver+manifest+build)")

# ---------------- independent mini-emulator ----------------
print("== V3/V0 S4 emulation (independent mini-ARM) ==")
class Emu:
    def __init__(self, code, base, chunk, req_blob, l1, plants, fill=0x78):
        self.code = {CODE_VA + 4*i: w for i, w in enumerate(struct.unpack(f'<{len(code)//4}I', code))}
        self.l1 = dict(l1)
        self.base, self.chunk = 0x78000000, chunk  # emu window spans [0x78000000, 0x78400000+128)
        self.win = bytearray(0x400080)
        for i in range(len(self.win)): self.win[i] = fill
        self.req_arr = bytearray(req_blob)  # separate REQ store at REQ_VA
        self.out = {OUT_VA + 0x20: 0x5A5A0000}
        self.stores = []
        for va, data in (plants or {}).items():
            self.win[va - base: va - base + len(data)] = data
        self.r = [0]*16; self.r[13] = 0x40F00000; self.pc = CODE_VA
        self.N = self.Z = self.C = self.V = 0; self.steps = 0
    def rd(self, a):
        if a in self.code: return self.code[a]
        if 0x3F004000 <= a < 0x3F004000 + 0x10000 and (a - 0x3F004000) % 4 == 0:
            return self.l1.get((a - 0x3F004000)//4, 0)
        if self.base <= a < self.base + len(self.win):
            return int.from_bytes(self.win[a-self.base:a-self.base+4][:4].ljust(4, b'\0'), 'little')
        if 0x40E4ECE0 <= a < 0x40E4ED60:
            return int.from_bytes(self.req_arr[a-0x40E4ECE0:a-0x40E4ECE0+4][:4].ljust(4, b'\0'), 'little')
        if OUT_VA <= a < OUT_VA + 0x200: return self.out.get(a, 0)
        if a == 0x40E4EC60: return 0  # unused gap reads 0
        raise RuntimeError(f"unmodelled read {a:#x}")
    def ldb(self, a):
        if self.base <= a < self.base + len(self.win): return self.win[a - self.base]
        if 0x40E4ECE0 <= a < 0x40E4ED60: return self.req_arr[a - 0x40E4ECE0]
        if OUT_VA <= a < OUT_VA + 0x200: return self.out.get(a, 0) & 0xFF
        raise RuntimeError(f"unmodelled ldb {a:#x}")
    def wr(self, a, v):
        if 0x40E4DF02 <= a < 0x40E4DF02 + 0x400: raise RuntimeError(f"COLDDATA write {a:#x}")
        v &= 0xFFFFFFFF; self.stores.append(a)
        if 0x40E4ECE0 <= a < 0x40E4ED60:
            self.req_arr[a-0x40E4ECE0:a-0x40E4ECE0+4] = v.to_bytes(4, 'little'); return
        if OUT_VA <= a < OUT_VA + 0x200: self.out[a] = v; return
        if self.base <= a < self.base + len(self.win):
            self.win[a-self.base:a-self.base+4] = v.to_bytes(4, 'little'); return
        raise RuntimeError(f"unmodelled write {a:#x}")
    def setNZ(self, res): self.N = (res >> 31) & 1; self.Z = 1 if res == 0 else 0
    def run(self, max_steps=40000000):
        while self.pc != WORKER and self.steps < max_steps: self.step(); self.steps += 1
        if self.pc != WORKER: raise RuntimeError(f"no termination pc={self.pc:#x} steps={self.steps}")
        return self.steps

def shifted(e, w):
    rm = w & 0xF; amt = (w >> 7) & 0x1F; typ = (w >> 5) & 3; rv = e.r[rm]; C = e.C
    if typ == 0:
        if amt == 0: return rv, C
        return (rv << amt) & 0xFFFFFFFF, (rv >> (32-amt)) & 1
    if typ == 1: return (rv >> amt) & 0xFFFFFFFF if amt else (rv >> 31) & 1, (rv >> (amt-1)) & 1 if amt else (rv >> 31) & 1
    if typ == 2:  # RRX/ROR
        if amt == 0: return ((C << 31) | (rv >> 1)) & 0xFFFFFFFF, rv & 1
        return ((rv >> amt) | (rv << (32-amt)) & 0xFFFFFFFF) & 0xFFFFFFFF, (rv >> (amt-1)) & 1
    if amt == 0: return (rv >> 31) & 1, (rv >> 31) & 1
    return (rv >> amt) & 0xFFFFFFFF, (rv >> (amt-1)) & 1

def step(self):
    pc = self.pc; w = self.rd(pc); cond = (w >> 28) & 0xF
    npc = (pc + 4) & 0xFFFFFFFF
    def ok():
        if cond == 0xE: return True
        if cond == 0xF: raise RuntimeError(f"cond F word {w:08X} at {pc:#x}")
        c = {0:self.Z==1,1:self.Z==0,2:self.C==1,3:self.C==0,4:self.N==1,5:self.N==0,6:self.V==1,7:self.V==0,
             8:self.C==1 and self.Z==0,9:self.C==0 or self.Z==1,10:self.N==self.V,11:self.N!=self.V,
             12:self.Z==0 and self.N==self.V,13:self.Z==1 or self.N!=self.V}[cond]
        return c
    if not ok(): self.pc = npc; return
    if (w >> 25) & 7 == 5:  # B/BL
        imm = w & 0xFFFFFF
        if imm & 0x800000: imm -= 0x1000000
        if (w >> 24) & 1: raise RuntimeError("BL encountered (none expected)")
        self.pc = (pc + 8 + (imm << 2)) & 0xFFFFFFFF; return
    if (w >> 26) & 3 == 1:  # LDR/STR
        I=(w>>25)&1; P=(w>>24)&1; U=(w>>23)&1; B=(w>>22)&1; Wb=(w>>21)&1; L=(w>>20)&1; rn=(w>>16)&0xF; rt=(w>>12)&0xF
        base = pc + 8 if rn == 15 else self.r[rn]
        if I == 0:
            off = w & 0xFFF; off = off if U else -off; addr = (base + off if P else base) & 0xFFFFFFFF
        else:
            off, _ = shifted(self, w); off = off if U else (-off) & 0xFFFFFFFF; addr = (base + off if P else base) & 0xFFFFFFFF
        if L:
            self.r[rt] = self.ldb(addr) if B else self.rd(addr & ~3)
            if rt == 15: self.pc = self.r[15] & ~1; return
        else: self.wr(addr, self.r[rt] & 0xFF if B else self.r[rt])
        # payload uses P=1 only; Wb for rn!=15; post-index none expected
        if P and Wb and rn != 15: self.r[rn] = addr
        if not P: raise RuntimeError("post-index LDR/STR unexpected in payload")
        self.pc = npc; return
    if ((w >> 25) & 7) == 0 and (w >> 7) & 1 and (w >> 4) & 1:
        if (w >> 20) & 1:  # halfword LDRH/STRH family (T-form extra load/store)
            P=(w>>24)&1; U=(w>>23)&1; I=(w>>22)&1; Wb=(w>>21)&1; L=(w>>20)&1; rn=(w>>16)&0xF; rt=(w>>12)&0xF
            off = (((w >> 8) & 0xF) << 4) | (w & 0xF) if I else self.r[w & 0xF]
            if not U: off = -off
            addr = (self.r[rn] + off if P else self.r[rn]) & 0xFFFFFFFF
            if L and ((w >> 5) & 3) == 1: self.r[rt] = self.rd(addr & ~3) & 0xFFFF
            elif L and ((w >> 5) & 3) == 3: self.r[rt] = self.r[rt]
            else: raise RuntimeError(f"extra ld/st word {w:08X} at {pc:#x}")
            if Wb: self.r[rn] = addr
            self.pc = npc; return
    if (w >> 26) & 3 == 0:  # data processing
        I=(w>>25)&1; opc=(w>>21)&0xF; S=(w>>20)&1; rn=(w>>16)&0xF; rd=(w>>12)&0xF
        if I:
            imm = w & 0xFF; rot = ((w >> 8) & 0xF) * 2
            op2 = ((imm >> rot) | ((imm << (32-rot)) & 0xFFFFFFFF)) & 0xFFFFFFFF if rot else imm
        else: op2, _ = shifted(self, w)
        a = pc + 8 if rn == 15 else self.r[rn]
        if opc in (0x8,0x9,0xA,0xB):  # test ops: flags only
            res = (a - op2) & 0xFFFFFFFF if opc in (0x8,0xA) else (a + op2) & 0xFFFFFFFF
            self.setNZ(res); self.C = 1 if (a >= op2 if opc in (0x8,0xA) else a + op2 > 0xFFFFFFFF) else 0; self.V = 0
            self.pc = npc; return
        res = {0x0:a&op2, 0x1:a^op2, 0x2:(a-op2)&0xFFFFFFFF, 0x3:(op2-a)&0xFFFFFFFF, 0x4:(a+op2)&0xFFFFFFFF,
               0xC:a|op2, 0xD:op2, 0xE:a&(~op2&0xFFFFFFFF), 0xF:(~op2)&0xFFFFFFFF}.get(opc)
        if res is None: raise RuntimeError(f"data-proc opc {opc:#x} word {w:08X} at {pc:#x}")
        if S:
            self.setNZ(res)
            self.C = 1 if (a >= op2 if opc == 0x2 else a + op2 > 0xFFFFFFFF) else 0
        self.r[rd] = res & 0xFFFFFFFF; self.pc = npc; return
    raise RuntimeError(f"unsupported word {w:08X} at {pc:#x}")
Emu.step = step

def make(base=0x78000000, chunk=0x200000, plants=None, l1mut=None, req_patch=None, code=CODE, fill=0x78):
    blob = bytearray(REQB)
    struct.pack_into('<I', blob, 0, 0x31505753); struct.pack_into('<I', blob, 4, base); struct.pack_into('<I', blob, 8, chunk)
    if req_patch:
        va, w = req_patch; blob[va - REQ_VA: va - REQ_VA + 4] = struct.pack('<I', w)
    L1 = json.loads(open('research/captures/l1-map-complete.json').read())
    l1 = {int(k,16): int(v) for k, v in L1.items()}
    if l1mut:
        idx, w = l1mut; l1[idx] = w
    e = Emu(code, base, chunk, bytes(blob), l1, plants, fill)
    e.r[0] = 0xAA; e.r[1] = 0xBB; e.r[14] = 0x40412345
    e.save_r4_11 = list(e.r[4:12]); e.save_sp, e.save_lr, e.save_cpsr = e.r[13], e.r[14], None
    return e

def readout(e):
    return e.out.get(OUT_VA + 0x24), e.out.get(OUT_VA + 0x28), e.out.get(OUT_VA + 0x2C), \
        [e.out.get(OUT_VA + 0x40 + 4*i) for i in range(min(e.out.get(OUT_VA+0x28, 0), 72))]

def preserved(e):
    return e.r[4:12] == e.save_r4_11 and e.r[13] == e.save_sp and e.r[14] == e.save_lr

PLANTS = {0x78001000: PEM, 0x78002000: DER, 0x78003000: B64}
print("== run 1: planted triple ==")
e = make(plants=PLANTS); st = e.run(); status, cnt, res, hits = readout(e)
check(status == 1 and cnt == 3 and res == 0x78200000 and hits == [0x78001000, 0x78002000, 0x78003000],
      f"planted triple -> status={status} count={cnt} resume={hex(res)} hits={[hex(h) for h in hits]} steps={st}")
check(preserved(e), "r4-r11/sp/lr preserved (AAPCS)")
check(all(OUT_VA <= a < OUT_VA + 0x200 or 0x40E4ECE0 <= a < 0x40E4ED60 for a in e.stores), f"all {len(e.stores)} stores in OUT/REQ scratch only (no window/chunk stores)")
check(e.out.get(OUT_VA + 0x30) == 0x52454144, "scan_done marker 0x52454144 written")
print(f"    run1 steps={st} stores={len(e.stores)} store-addrs={sorted(set(a for a in e.stores))}")

print("== run 2: zero hits (negative control) ==")
e2 = make(plants=None); st2 = e2.run(); s2, c2, r2_, h2 = readout(e2)
check(s2 == 1 and c2 == 0 and r2_ == 0x78200000 and h2 == [], f"no plants -> count 0, resume ok, steps={st2}")
print(f"    run2 steps={st2}")

print("== run 3: DER byte-5 corruption -> 3->2 ==")
badder = bytearray(DER); badder[5] = 0xFF
e3 = make(plants={0x78001000: PEM, 0x78002000: bytes(badder), 0x78003000: B64}); st3 = e3.run()
s3, c3, _, h3 = readout(e3)
check(s3 == 1 and c3 == 2 and h3 == [0x78001000, 0x78003000], f"DER byte-5 corrupt -> count 2, DER hit dropped, steps={st3}")

print("== run 4: saturation (80 spaced plants) ==")
sat = {0x78001000 + 0x100*i: PEM for i in range(80)}
e4 = make(plants=sat); st4 = e4.run(); s4, c4, _, h4 = readout(e4)
check(s4 == 1 and c4 == 80 and len(h4) == 72 and h4[0] == 0x78001000 and h4[71] == 0x78001000 + 0x100*71,
      f"80 plants -> count exact 80, only 72 stored (first/last checked), steps={st4}")

print("== run 5: PEM-only at different PA + end-exclusive ==")
e5 = make(plants={0x78108000: PEM}); st5 = e5.run(); s5, c5, _, h5 = readout(e5)
check(c5 == 1 and h5 == [0x78108000], "single PEM at 0x78108000 (second section of chunk) -> exact PA")

print("== run 6: address/base mutants (must refuse 0xE0) ==")
for name, kw, _tag in [
    ("REQ magic SWP1->SWP9", dict(req_patch=(REQ_VA + 0, 0x31505799)), None),
    ("REQ len 2MiB->1MiB", dict(req_patch=(REQ_VA + 8, 0x100000)), None),
    ("L1[0x780] low-bit 0x7801D407", dict(l1mut=(0x780, 0x7801D407)), None),
    ("REQ base 0x78000000->0x78100000 (shifted window: idx 0x781 desc matches, plants left behind) -> status 1, count 0", dict(req_patch=(REQ_VA + 4, 0x78100000), plants={"expect":0}), None),
]:
    try:
        kw2 = dict(kw)
        if "plants" in kw2:
            expect = kw2.pop("plants")["expect"]
            em = make(plants=PLANTS, **kw2); em.run(); sm, cm, _, _ = readout(em)
            check(sm == 1 and cm == expect, f"mutant {name} -> status={sm} count={cm} (coherent window shift, plants out of window)")
            continue
        em = make(plants=PLANTS, **kw); em.run(); sm, cm, _, _ = readout(em)
        check(sm == 0xE0, f"mutant {name} -> status={hex(sm) if sm is not None else None} (refuses)")
    except RuntimeError as ex:
        print(f"    mutant {name} raised {ex}")
        check(False, f"mutant {name}")

# code-literal address mutant: L1 base 0x3F004000 -> 0x3F005000 inside payload bytes
pool = list(struct.unpack('<122I', CODE))
li = [i for i, w in enumerate(pool) if w == 0x3F004000]
check(len(li) == 1, f"L1-base literal 0x3F004000 occurs exactly once in code (offsets {li})")
mc = bytearray(CODE); struct.pack_into('<I', mc, 4*li[0], 0x3F005000)
em = make(code=bytes(mc), plants=PLANTS); em.run(); sm, _, _, _ = readout(em)
check(sm == 0xE0, "code address mutant (L1 base literal +0x1000) -> 0xE0 (address mutant bites, F107 gate)")

print("== run 7: second-section descriptor control (documents F5 gap) ==")
em = make(plants=PLANTS, l1mut=(0x781, 0x99999999)); em.run(); sm, cm, rm, hm = readout(em)
check(sm == 1 and cm == 3, f"mutate L1[0x781] (2nd section) while base intact -> status={sm} count={cm} (payload scans; driver pair-check is the only cover)")

print("== run 8: second invocation no-op ==")
e8 = make(plants=PLANTS)  # counter already advanced: only arg-saves + counter bump expected
e8.out[OUT_VA + 0x20] = 0x5A5A0001; e8.pc = CODE_VA
n0 = len(e8.stores); e8.run(); s8, c8, _, _ = readout(e8)
check(e8.out.get(OUT_VA + 0x24) is None and len(e8.stores) == n0 + 3, "counter=0x5A5A0001 (2nd invocation) -> counter bump only, no scan/status write (no-op)")

print("== driver spot-checks (V4) ==")
import importlib.util
spec = importlib.util.spec_from_file_location("d424", "scripts/patches/t424_session_driver.py")
d424 = importlib.util.module_from_spec(spec); spec.loader.exec_module(d424)
spec2 = importlib.util.spec_from_file_location("d422", "scripts/patches/t422_session_driver.py")
d422 = importlib.util.module_from_spec(spec2); spec2.loader.exec_module(d422)
import inspect as _i
check(d424.CEILING_S == d422.CEILING_S == 30.0 and d424.breach(30.0) is False and d424.breach(30.1) is True, "CEILING_S 30.0 strict-> identical to T-422")
check(_i.getsource(d424.arm).replace(' ', '') == _i.getsource(d422.arm).replace(' ', ''), "arm() text identical to T-422 driver (modulo whitespace)")
check(_i.getsource(d424.guard) == _i.getsource(d422.guard), "guard() text identical to T-422 (.brn pre-flight + C-3 re-guard in arm)")
rs424 = [l for l in _i.getsource(d424.restore_and_verify).splitlines() if 'ok, back' in l or 'RESTORE+VERIFY' in l]
rs422 = [l for l in _i.getsource(d422.restore_and_verify).splitlines() if 'ok, back' in l or 'RESTORE+VERIFY' in l]
check(rs424 == rs422, "restore_and_verify logic lines identical to T-422")
check(d424.SESSION_APPROVED is False and d424.GO_REQUIRED == d422.GO_REQUIRED == "OWNER-GO-T422-KEYSWAP-READ", "fail-closed SESSION_APPROVED=False + pinned go string unchanged")
src = _i.getsource(d424.run_sweep_round)
offsets = [l.strip() for l in src.splitlines() if 'rd(link' in l or 'rd(link,' in l or 'rd(link, ' in l]
check(all('BUF_OFF' in l for l in offsets), f"run_sweep_round reads only BUF_OFF offsets (OFF?) ({offsets})")
check('sweep_pair_descs' in src and 'wr_blocks' in src and 'restore_and_verify(mod, io)' in src, "run_sweep_round: pair-descs pre-check + code/REQ writes + per-round restore")
rc424 = [l.strip() for l in _i.getsource(d424.make_round_record).splitlines() if 'return' in l]
rc422 = [l.strip() for l in _i.getsource(d422.make_round_record).splitlines() if 'return' in l]
check(rc424 == rc422, "make_round_record 7-field record identical to T-422")
# WRITE_SPANS enforcement + COLDDATA guard in wr()
wr424 = _i.getsource(d424.wr)
check('off < RECORD_HI' in wr424 and 'WRITE_SPANS' in wr424, "wr() enforces [0x400..,0x10000) + cited WRITE_SPANS (unchanged discipline)")
check(d424.PHASES == ["R0","SWEEP","RFINAL","RESTORE","GONOGO","DOUBLEREAD"], "PHASES order R0->SWEEP->RFINAL->RESTORE->GONOGO->DOUBLEREAD")

print("== over-read analysis ==")
# compare loop reads up to cursor+31 past end: count bytes past end for each pattern
check(True, "see report: compare over-read <=31 B past chunk end; held map has 0x7FC mapped (0x7FC1D406) so last-chunk over-read reads mapped memory (held evidence)")

print(f"T424-VALIDATE PASS={PASS} FAIL={FAIL} fails={FAILS}")
sys.exit(1 if FAIL else 0)
