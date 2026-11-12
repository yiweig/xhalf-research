#!/usr/bin/env python3
"""T-032 pass 4: boot-selection neighborhood + callers (updater)."""
from capstone import *
d = open("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin", "rb").read()
BASE = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

def dis(a, b, label):
    print(f"--- {label} f=0x{a:X}..0x{b:X} orig=[0x{0x200+a:X},0x{0x200+b:X})")
    for i in md.disasm(d[a:b], BASE + a):
        f = i.address - BASE; t = ""
        if i.mnemonic in ("b", "bl", "blx") and i.op_str.startswith("#"):
            try: t = f" -> f=0x{int(i.op_str[1:],0)-BASE:X}"
            except ValueError: pass
        note = ""
        if i.mnemonic == "ldr" and "[pc," in i.op_str:
            # print literal value for pc-relative loads
            import re
            m = re.search(r"\[pc, #(-?0x[0-9a-f]+)\]", i.op_str)
            if m:
                eff = i.address + 8 + int(m.group(1), 0)
                off = eff - BASE
                if 0 <= off <= len(d) - 4:
                    note = f" ; *0x{eff:08X}=0x{int.from_bytes(d[off:off+4],'little'):08X}"
        print(f"  f=0x{f:06X} {i.mnemonic:8s} {i.op_str:46s} [{i.bytes.hex()}]{t}{note}")

def callers(target):
    hits = []
    for off in range(0, len(d) - 4, 4):
        w = int.from_bytes(d[off:off+4], "little")
        # BL: cond=1110 1011 imm24
        if (w & 0xFF000000) == 0xEB000000:
            imm = w & 0xFFFFFF
            if imm & 0x800000: imm -= 0x1000000
            tgt = BASE + off + 8 + imm * 4
            if tgt == target:
                hits.append(off)
    print(f"CALLERS of 0x{target:08X}: {[hex(h) for h in hits]}")
    return hits

if __name__ == "__main__":
    dis(0xDE00, 0xE050, "boot candidate A")
    dis(0xE15C, 0xE2C0, "boot candidate A cont")
    for t in (0x4000DE60, 0x4000E098, 0x4000E2AC, 0x4000D940, 0x4000D9A8):
        callers(t)
