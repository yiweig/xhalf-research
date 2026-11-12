#!/usr/bin/env python3
"""T-018 probe 4: IRQ/dispatch bodies, RTOS string census, and xrefs to the
'sys_sp/cur_thr' debug string."""
import hashlib, struct, re
from capstone import *

PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True
blob = open(PATH, "rb").read()
assert hashlib.sha256(blob).hexdigest() == SHA256

def u32(va): return struct.unpack_from("<I", blob, va-BASE)[0]

def one(va):
    return next(md.disasm(blob[va-BASE:va-BASE+4], va), None)

def dump(start, end):
    print(f"\n===== {start:#010x}..{end:#010x} =====")
    va=start
    while va<end:
        ins=one(va); w=u32(va)
        if ins is None:
            print(f"{va:#010x} {w:08x} <UNDECODED>")
        else:
            print(f"{va:#010x} {w:08x} {ins.mnemonic:<8} {ins.op_str}")
        va+=4

dump(0x400018A0, 0x400019D0)
dump(0x40003C80, 0x40003E00)
dump(0x4000F400, 0x4000F6C0)

print("\n===== RTOS-related ASCII strings =====")
terms=[b"ThreadX",b"threadx",b"THREADX",b"tx_",b"TX_",b"cur_thr",b"sys_sp",b"FreeRTOS",b"uC/OS",b"ucos",b"RTOS",b"rtos",b"scheduler",b"sched",b"task",b"semaphore",b"mutex"]
for t in terms:
    hits=[m.start() for m in re.finditer(re.escape(t), blob)]
    print(f"{t!r}: {len(hits)} hits", [hex(BASE+h) for h in hits[:8]], "..." if len(hits)>8 else "")

print("\n===== printable strings containing 'thr' or 'task' or 'sched' =====")
for m in re.finditer(rb"[ -~]{5,}", blob):
    s=m.group()
    if any(k in s.lower() for k in (b"thr",b"task",b"sched",b"sem",b"mutex",b"rtos")):
        print(hex(BASE+m.start()), s[:120])

print("\n===== literal loads pointing into 0x40ADA300..0x40ADA400 =====")
for ins in md.disasm(blob, BASE):
    if ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
        try: imm=int(ins.op_str.split("#")[-1].rstrip("]"),0)
        except Exception: continue
        tgt=ins.address+8+imm
        if 0 <= tgt-BASE < len(blob)-3:
            v=u32(tgt)
            if 0x40ADA300 <= v < 0x40ADA400:
                print(f"{ins.address:#010x}: {ins.mnemonic} {ins.op_str} pool@{tgt:#x} -> {v:#x}")
