#!/usr/bin/env python3
"""T-018 probe 5: string-cluster inventory + literal xrefs to OS/thread strings."""
import hashlib, struct, re
from capstone import *

PATH="firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA256="80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE=0x40000000
md=Cs(CS_ARCH_ARM, CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN)
blob=open(PATH,"rb").read()
assert hashlib.sha256(blob).hexdigest()==SHA256
def u32(va): return struct.unpack_from("<I",blob,va-BASE)[0]

def strings_in(a,b,minlen=4):
    out=[]
    for m in re.finditer(rb"[ -~]{%d,}"%minlen, blob[a-BASE:b-BASE]):
        out.append((BASE+a+m.start(), m.group().decode("ascii")))
    return out

print("===== strings 0x40ADA2C0..0x40ADB400 =====")
for va,s in strings_in(0x40ADA2C0,0x40ADB400):
    print(f"{va:#010x} {s[:150]}")

print("\n===== context around each 'ThreadX' hit =====")
for a in [0x40c0877c,0x40c09aa7,0x40c0d968,0x40c0e1cd,0x40c142f7,0x40d5dc89,0x40c0ef43]:
    s=blob[a-BASE-60:a-BASE+120]
    print(f"\n-- {a:#x} --")
    print(repr(s.decode('ascii','replace')))

targets=["thread info","sys_sp%08x","crt_thr%08x","System Timer Thread","THRD[%p]","sp5kOsThreadCreate","ros_thread.c","no thread","thrMboot","THR_AUD_ISR","Create upgrade IPC response receive thread"]
print("\n===== literal/ADR xrefs to selected strings =====")
# collect string addresses
saddrs={}
for va,s in strings_in(BASE, BASE+len(blob), 4):
    for t in targets:
        if s.startswith(t):
            saddrs.setdefault(t,[]).append(va)

# scan all instructions once for pc-relative load/add
hits=[]
for ins in md.disasm(blob, BASE):
    if not ins.op_str.startswith(("r","s","l","i","p","fp")) : continue
    if "[pc" in ins.op_str or "pc," in ins.op_str:
        try:
            if "[pc" in ins.op_str:
                imm=int(ins.op_str.split("#")[-1].rstrip("]"),0)
                val=ins.address+8+imm
                if ins.mnemonic.startswith("ldr"):
                    if 0 <= val-BASE < len(blob)-3: val=u32(val)
            else:
                # adr/add rX, pc, #imm
                imm=int(ins.op_str.split("#")[-1],0)
                val=ins.address+8+imm
        except Exception:
            continue
        for t,addrs in saddrs.items():
            for sa in addrs:
                if sa-4 <= val <= sa+4:
                    hits.append((t,sa,ins.address,ins.mnemonic,ins.op_str,val))
for h in hits:
    print(h)

print("\n===== words whose value is a selected string address =====")
for t,addrs in saddrs.items():
    for sa in addrs:
        refs=[BASE+o for o in range(0,len(blob)-3,4) if struct.unpack_from("<I",blob,o)[0]==sa]
        print(t,hex(sa),"word refs:",[hex(x) for x in refs[:10]])
