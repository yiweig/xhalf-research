#!/usr/bin/env python3
"""T-018 probe 6: correct string addresses + code xrefs to OS/boot strings,
and ThreadX text context."""
import hashlib, struct, re
from capstone import *

PATH="firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA256="80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE=0x40000000
md=Cs(CS_ARCH_ARM, CS_MODE_ARM|CS_MODE_LITTLE_ENDIAN)
blob=open(PATH,"rb").read()
assert hashlib.sha256(blob).hexdigest()==SHA256
def u32(va): return struct.unpack_from("<I",blob,va-BASE)[0]
def cstr(va,maxlen=200):
    off=va-BASE
    if not (0<=off<len(blob)): return None
    end=blob.find(b"\0",off,min(off+maxlen,len(blob)))
    raw=blob[off:end if end>=0 else off+maxlen]
    return raw.decode("ascii","replace")

def strings_in(a,b,minlen=4):
    out=[]
    for m in re.finditer(rb"[ -~]{%d,}"%minlen, blob[a-BASE:b-BASE]):
        out.append((a+m.start(), m.group().decode("ascii")))
    return out

print("===== ThreadX text context =====")
for a in [0x40c0877c,0x40c09aa7,0x40c0d968,0x40c0e1cd,0x40c142f7,0x40d5dc89,0x40c0ef43]:
    print(f"\n-- {a:#x} --")
    print(repr(blob[a-BASE-100:a-BASE+160].decode('ascii','replace')))

print("\n===== strings mentioning Os / OS API / boot =====")
for va,s in strings_in(0x40AD0000,0x40AF4000,5):
    if any(k in s for k in ("Os","OS","boot","Boot","BOOT","amp","AMP","Thread","thread","thr","ThreadX")):
        print(f"{va:#010x} {s[:160]}")

targets=["thread info","sys_sp%08x","crt_thr%08x","System Timer Thread",
         "THRD[%p]","sp5kOsThreadCreate","ros_thread.c","no thread","thrMboot",
         "THR_AUD_ISR","Create upgrade IPC response receive thread",
         "bootm_linux","bootm_prepare","[CPU1]amp_boot_main","[CPU1]AMP BOOT",
         "[CPU1]wait cpu0","not support ampLinux mode","ampPMCore","linuxboot/boot_arm.c",
         "amp boot linux Fail","prepare kernel or ramdisk error","Bootm Prepare Error",
         "prepare amp boot linux cost"]
saddrs=[]
for va,s in strings_in(BASE,BASE+len(blob),4):
    for t in targets:
        if s.startswith(t): saddrs.append((t,va))

print("\n===== pc-relative xrefs =====")
# build instruction list once (linear); may include data but useful
xrefs={}
tvals={}
for t,sa in saddrs:
    tvals.setdefault(t,[]).append(sa)
for ins in md.disasm(blob,BASE):
    if "[pc" in ins.op_str:
        try:
            imm=int(ins.op_str.split("#")[-1].rstrip("]"),0)
        except Exception:
            continue
        if ins.mnemonic.startswith("ldr"):
            ea=ins.address+8+imm
            if 0<=ea-BASE<len(blob)-3:
                val=u32(ea)
            else: continue
        else:
            val=ins.address+8+imm
        for t,sas in tvals.items():
            for sa in sas:
                if sa-4<=val<=sa+4:
                    xrefs.setdefault(t,[]).append((ins.address,ins.mnemonic,ins.op_str,val))
for t in tvals:
    print(f"\n{t!r} @ {[hex(x) for x in tvals[t]]}")
    for x in xrefs.get(t,[]):
        print("   ",hex(x[0]),x[1],x[2],"->",hex(x[3]))
        st=max(BASE,x[0]-0x40)
        for va in range(st,x[0]+0x30,4):
            i=next(md.disasm(blob[va-BASE:va-BASE+4],va),None)
            if i: print(f"      {va:#010x} {i.mnemonic:<8} {i.op_str}")
