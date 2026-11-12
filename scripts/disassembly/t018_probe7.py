#!/usr/bin/env python3
"""T-018 probe 7: thread-create API callers, 0x40003B80 slot context,
IRQ/exception tail, and literal resolution."""
import hashlib, struct
from capstone import *

PATH="firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA256="80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE=0x40000000
md=Cs(CS_ARCH_ARM, CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN)
md.detail=True
blob=open(PATH,"rb").read()
assert hashlib.sha256(blob).hexdigest()==SHA256
def u32(va): return struct.unpack_from("<I",blob,va-BASE)[0]
def cstr(va,maxlen=120):
    off=va-BASE
    if not (0<=off<len(blob)): return None
    end=blob.find(b"\0",off,min(off+maxlen,len(blob)))
    raw=blob[off:end if end>=0 else off+maxlen]
    return raw.decode("ascii","replace") if all(32<=c<127 for c in raw) else None

def dump(start,end,lit=False):
    print(f"\n===== {start:#010x}..{end:#010x} =====")
    va=start
    while va<end:
        ins=next(md.disasm(blob[va-BASE:va-BASE+4],va),None)
        w=u32(va)
        if ins is None:
            print(f"{va:#010x} {w:08x} <UNDECODED>")
        else:
            extra=""
            if lit and ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
                try:
                    imm=int(ins.op_str.split("#")[-1].rstrip("]"),0)
                    t=va+8+imm
                    if 0<=t-BASE<len(blob)-3:
                        v=u32(t); s=cstr(v)
                        extra=f"   ; pool@{t:#x}={v:#x}"+(f" '{s}'" if s else "")
                except Exception: pass
            print(f"{va:#010x} {ins.mnemonic:<8} {ins.op_str}{extra}")
        va+=4

def dump_before(addr,n):
    print(f"\n--- {n} insns before {addr:#x} ---")
    for va in range(addr-4*n,addr,4):
        ins=next(md.disasm(blob[va-BASE:va-BASE+4],va),None)
        if ins: print(f"{va:#010x} {ins.mnemonic:<8} {ins.op_str}")

def callers_of(target):
    hits=[]
    for off in range(0,len(blob)-3,4):
        va=BASE+off
        ins=next(md.disasm(blob[off:off+4],va),None)
        if ins and ins.mnemonic in ("bl","b") and ins.op_str.startswith("#"):
            try: t=int(ins.op_str[1:],0)
            except Exception: continue
            if t==target: hits.append((ins.address,ins.mnemonic))
    return hits

for t in (0x4000C420,0x4000C464,0x4000F39C,0x40003498,0x4000148C,0x400037E8,0x4001F8CC,0x40003B40):
    print(f"\n### callers/branches to {t:#x}")
    hs=callers_of(t)
    for a,k in hs:
        print(f"  {a:#010x} {k}")
        dump_before(a,6)

dump(0x40003B20,0x40003C90,lit=True)
dump(0x400018A0,0x40001C80)
dump(0x4000C300,0x4000C500,lit=True)
dump(0x4000F380,0x4000F420,lit=True)
