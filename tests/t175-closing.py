#!/usr/bin/env python3
"""T-175 closing checks: residual T-171/T-173 confirmations (pool censuses, caller lists,
P-setter caller, queue-name strings). Fail-closed on slice hash; exit 1 on any FAIL."""
import hashlib, struct, sys, re
raw = open("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin","rb").read()
assert hashlib.sha256(raw).hexdigest() == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000
def off(a): return a - BASE
def word(a): return struct.unpack_from("<I", raw, off(a))[0]
def sext24(x): return x - (1 << 24) if x & 0x800000 else x
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
md = Cs(CS_ARCH_ARM, CS_MODE_ARM); md.detail = True
def cap(a):
    try:
        i = list(md.disasm(raw[off(a):off(a)+4], a))[0]
        return f"{i.mnemonic} {i.op_str}"
    except IndexError: return "(data)"
fails = []
def check(name, cond, detail=""):
    if not cond: fails.append(name)
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}")
words = struct.unpack("<%dI" % (len(raw)//4), raw[:(len(raw)//4)*4])
BT = {}
for i, w in enumerate(words):
    if ((w >> 25) & 7) == 0b101 and (w >> 28) != 0xF:
        a = BASE + 4*i
        t = (a + 8 + (sext24(w & 0xFFFFFF) << 2)) & 0xFFFFFFFF
        BT.setdefault(t, []).append(a)

occ = [BASE+m.start() for m in re.finditer(re.escape(struct.pack("<I", 0x40E48D5C)), raw)]
check("X1 exactly 6 pool slots hold 0x40E48D5C (all EP-subsystem region)",
      len(occ) == 6 and all(0x40008DE0 <= x < 0x40009360 for x in occ), str([hex(x) for x in occ]))
check("X2 0x40002C98 callers == {0x4000808C,0x40008408,0x40008424,0x400084AC}",
      sorted(BT.get(0x40002C98, [])) == [0x4000808C, 0x40008408, 0x40008424, 0x400084AC],
      str([hex(x) for x in BT.get(0x40002C98, [])]))
# names exist (creation is T-168-cited; existence + task recv idioms cross-checked in t175-t171)
check("X3 queue/task name strings present (USB-CONTROL/USB-TARGET/USBDPC)",
      b"USB-CONTROL" in raw and b"USB-TARGET" in raw and b"USBDPC" in raw)
# P-setter chain: 0x400DF6A8 b 0x400DF530 inside App_PreBootProc; body ldrb/orr/strb
check("X4 P-setter: 0x400DF6A8 b 0x400DF530; body has ldrb/orr #1/strb on [0x40D6D014] base",
      (0x400DF6A8 + 8 + (sext24(word(0x400DF6A8) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x400DF530 and
      cap(0x400DF55C) == "orr r2, r2, #1" and cap(0x400DF558) == "ldrb r2, [r3]" and
      cap(0x400DF560) == "strb r2, [r3]",
      f"{cap(0x400DF55C)} / {cap(0x400DF560)}")
check("X5 P-reader: 0x40123D44 reads [0x10005000+0x17A] & 1",
      cap(0x40123D48) == "ldrb r0, [r3, #0x17a]" and cap(0x40123D4C) == "and r0, r0, #1")
print(f"\nFAILURES: {fails if fails else 'none'}")
sys.exit(1 if fails else 0)
