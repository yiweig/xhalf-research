#!/usr/bin/env python3
import sys, struct
sys.path.insert(0, 'scripts/analysis')
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
s = xhalf.load_slice('app')
def w(va): return s.read_u32(s.va_to_off(va))
md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
def dis(va, n=16, label=''):
    print(f"-- {label} {va:#x}")
    for i in range(n):
        a=va+4*i; wd=w(a)
        for ins in md.disasm(struct.pack('<I',wd),a):
            print(f"  {a:#010x} {wd:08X} {ins.mnemonic} {ins.op_str}")
idx = xhalf.FunctionIndex()
def info(va):
    r=idx.by_addr(va)
    if not r: print(f"  {va:#x} not in index"); return
    print(f"  {va:#x} in {r['va']:#x}..{r['end_va']:#x} {r['name']!r} callers={[hex(c) for c in r['callers']]} callees={[hex(c) for c in r['callees']]} strings={r.get('strings')}")
for va in [0x401ff348,0x4022a338,0x402cf61c,0x404b876c,0x404e05dc,0x402294d4,0x40508fb0,0x4043b580]:
    info(va)
dis(0x401ff348,7,'generic shim full')
dis(0x4022a338,20,'4022A338 head')
dis(0x404e05dc,20,'404E05DC full-ish')
# strings inside functions: find literal refs whose site is inside function range
def litrefs_in(va):
    r=idx.by_addr(va); lo,hi=r['va'],r['end_va']
    out=[]
    # scan all literal sites in range via decode
    for a in range(lo,hi,4):
        wd=w(a)
        try:
            d=s.decode_word(a)
        except Exception: continue
        if d.kind=='ldr_literal' and d.pool_value is not None:
            # check pool value is a string
            try:
                off=s.va_to_off(d.pool_value); b=s.read(off,80); t=b.split(b'\0')[0]
                if len(t)>=4 and all(32<=c<127 for c in t): out.append((a,d.pool_value,t.decode()))
            except Exception: pass
    return out
for va in [0x4022a338,0x402cf61c,0x404b876c,0x402294d4,0x40508fb0,0x4043b580,0x404e05dc,0x401ff348]:
    print(f"\n== string literals in {va:#x} ==")
    for a,p,t in litrefs_in(va): print(f"  site {a:#x} -> {p:#x} {t[:70]!r}")
# T345 vocab reconstruction: callers of 402294D4/4043B580 + containing funcs of FSIM/PLAY/PATORONE string litrefs
print("\n== T345 vocab reconstruction ==")
vocab=set()
for target in [0x402294d4,0x4043b580]:
    r=idx.by_addr(target)
    for c in r['callers']:
        cr=idx.by_addr(c); vocab.add(cr['va'] if cr else c)
        print(f" caller of {target:#x}: {c:#x} in {cr['va']:#x if cr else 0}")
for txt in ['FSIM','PLAY_FSIM','PATORONE_FSIM']:
    for h in s.find_strings(txt):
        for r in s.literal_refs(h['va']):
            cr=idx.by_addr(r['va'])
            if cr: vocab.add(cr['va'])
print(" vocab funcs:", [hex(v) for v in sorted(vocab)])
# MOVW/MOVT + ADR census for table base
print("\n== MOVW/MOVT forming 0x40B957C0, ADR into table ==")
blob=s.read(0,s.size)
# ADR: add/sub pc imm in code? scan words for add pc (Rn=15) with target in table
cnt=0
for off in range(0,len(blob)-3,4):
    wd=struct.unpack_from('<I',blob,off)[0]
    va=0x40000000+off
    # add/sub Rd, PC, #imm12 (I=1, opcode add/sub, Rn=15)
    if ((wd>>26)&3)==0 and ((wd>>25)&1)==1 and ((wd>>21)&1)==0 and ((wd>>16)&0xF)==0xF:
        imm=wd&0xFFF; opc=(wd>>21)&1  # add=0? actually bit21? skip precise, just compute both
        for tgt in [va+8+imm, va+8-imm]:
            if 0x40B957C0 <= tgt < 0x40B957C0+0x38:
                print(f"  ADR? {va:#x} {wd:08X} -> {tgt:#x}"); cnt+=1
print(f" ADR hits {cnt}")
# FILMMODE sinks string literals
for va in [0x404341c4,0x404336d0,0x40433e98,0x40433ee4,0x4043ba24,0x4042d784,0x40232030,0x4044adb0]:
    print(f"\n== FILMMODE {va:#x} strings ==")
    for a,p,t in litrefs_in(va): print(f"  {a:#x} -> {t[:70]!r}")
