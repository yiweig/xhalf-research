#!/usr/bin/env python3
"""T-018 probe 8: ThreadX TCB/context-switch verification, initial-task path,
function-entry recovery around 0x40003B40, and version-structure refs."""
import hashlib, struct
from capstone import *

PATH="firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA256="80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE=0x40000000
md=Cs(CS_ARCH_ARM, CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN)
blob=open(PATH,"rb").read()
assert hashlib.sha256(blob).hexdigest()==SHA256
def u32(va): return struct.unpack_from("<I",blob,va-BASE)[0]
def cstr(va,maxlen=120):
    off=va-BASE
    if not (0<=off<len(blob)): return None
    end=blob.find(b"\0",off,min(off+maxlen,len(blob)))
    raw=blob[off:end if end>=0 else off+maxlen]
    return raw.decode("ascii","replace") if all(32<=c<127 for c in raw) else None
def one(va): return next(md.disasm(blob[va-BASE:va-BASE+4],va),None)

def dump(start,end):
    print(f"\n===== {start:#010x}..{end:#010x} =====")
    va=start
    while va<end:
        ins=one(va); w=u32(va)
        if ins is None:
            print(f"{va:#010x} {w:08x} <UNDECODED>")
        else:
            extra=""
            if ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
                try:
                    imm=int(ins.op_str.split("#")[-1].rstrip("]"),0); t=va+8+imm
                    if 0<=t-BASE<len(blob)-3:
                        v=u32(t); s=cstr(v)
                        extra=f"   ; pool@{t:#x}={v:#x}"+(f" '{s}'" if s else "")
                except Exception: pass
            print(f"{va:#010x} {ins.mnemonic:<8} {ins.op_str}{extra}")
        va+=4

def branches_to(target, lo, hi):
    hits=[]
    for va in range(lo,hi,4):
        ins=one(va)
        if ins and ins.mnemonic in ("bl","b") and ins.op_str.startswith("#"):
            try: t=int(ins.op_str[1:],0)
            except Exception: continue
            if t==target: hits.append((va,ins.mnemonic))
    return hits

for t in (0x40003B40,0x40003B84,0x40003BEC,0x40049D88,0x4001FAD8):
    print(f"\n### branches to {t:#x} in [0x40000000,0x40040000)")
    print(branches_to(t,0x40000000,0x40040000))

dump(0x400038C0,0x40003B40)
dump(0x40049D80,0x40049E60)
dump(0x4001FAD8,0x4001FC90)

print("\n===== word refs to ThreadX version struct/string =====")
for target in (0x40D5DC40,0x40D5DC5C,0x40D5DC58):
    hits=[BASE+o for o in range(0,len(blob)-3,4) if struct.unpack_from("<I",blob,o)[0]==target]
    print(f"{target:#x}:",[hex(h) for h in hits])

print("\n===== ThreadX magic constants present =====")
for name,v in [("THRD",0x54485244),("BYPT",0x42595054),("BLKT",0x424C4B54),("EVNT",0x45564E54),("QUEU",0x51554555),("SEMA",0x53454D41),("TIMR",0x54494D52),("MUTX",0x4D555458)]:
    hits=[BASE+o for o in range(0,len(blob)-3,4) if struct.unpack_from("<I",blob,o)[0]==v]
    print(name,hex(v),len(hits),[hex(h) for h in hits[:8]])
