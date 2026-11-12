#!/usr/bin/env python3
"""T-032 independent discovery pass 2: vectors/handlers + literal-pool xrefs.

Read-only static analysis. Prints A32 disassembly of selected windows and,
for a chosen set of discovered string VAs, finds PC-relative LDR sites whose
literal equals the string address. Base hypothesis: VA = 0x40000000 + slice offset.
"""
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_REG_PC, ARM_OP_MEM, ARM_OP_REG

UPD = ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin", 0x200)
MAIN = ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin", 0x8FE3D20)
BASE = 0x40000000
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

def dis(path, orig, start, end, label):
    data = open(path, "rb").read()
    print(f"--- {label} f=0x{start:X}..0x{end:X} (orig 0x{orig+start:X}..0x{orig+end:X})")
    for insn in md.disasm(data[start:end], BASE + start):
        f = insn.address - BASE
        mark = ""
        if insn.mnemonic in ("bl", "b", "blx") and insn.op_str.startswith("#"):
            try:
                t = int(insn.op_str[1:], 0)
                mark = f" -> f=0x{t-BASE:X}"
            except ValueError:
                pass
        print(f"  f=0x{f:06X} va=0x{insn.address:08X} {insn.mnemonic:8s} {insn.op_str:34s} [{insn.bytes.hex()}]{mark}")
    print()

def find_ldr_xrefs(path, orig, targets, label, back=0x2000):
    data = open(path, "rb").read()
    print(f"=== LDR xrefs in {label} for {len(targets)} string VAs")
    for tva, tname in targets:
        hits = []
        needle = tva.to_bytes(4, "little")
        pos = data.find(needle)
        while pos != -1 and pos % 4 == 0:
            # literal pool word at file offset pos; look backwards for ldr pc-relative
            for q in range(pos - 4, max(-1, pos - back), -4):
                chunk = data[q:q+4]
                if len(chunk) < 4:
                    continue
                for insn in md.disasm(chunk, BASE + q):
                    if not insn.mnemonic.startswith("ldr") or len(insn.operands) < 2:
                        continue
                    mem = insn.operands[1]
                    if mem.type != ARM_OP_MEM or mem.mem.base != ARM_REG_PC:
                        continue
                    addr = insn.address + 8 + mem.mem.disp
                    if addr == tva:
                        hits.append((q, insn))
            pos = data.find(needle, pos + 4)
        if hits:
            for q, insn in hits:
                txt = " ".join(f"{i.mnemonic} {i.op_str}" for i in md.disasm(data[q:q+16], BASE+q))
                print(f"  {tname!r} tva=0x{tva:08X}: pool f=0x{pos if False else 0:X} ldr f=0x{q:06X} va=0x{insn.address:08X} "
                      f"orig=0x{orig+q:#x} insn={insn.mnemonic} {insn.op_str} [{insn.bytes.hex()}]")
                print(f"      ctx: {txt}")
        else:
            print(f"  {tname!r} tva=0x{tva:08X}: NO pc-relative LDR found (word occurrences absent or indirect)")

if __name__ == "__main__":
    up, uo = UPD
    ma, mo = MAIN
    dis(up, uo, 0x230, 0x370, "updater vectors+handlers")
    dis(up, uo, 0x300, 0x380, "updater reset entry")
    dis(ma, mo, 0x1FC, 0x2F8, "main vectors+handlers")
    dis(ma, mo, 0xEB0, 0xF60, "main reset entry")
    print("--- SPCA / DRAM CODE occurrences (ascii) ---")
    for p, o, lab in ((up, uo, "updater"), (ma, mo, "main")):
        d = open(p, "rb").read()
        for pat in (b"SPCA6500", b"DRAM CODE", b"SP5K", b"MAIN-00"):
            i = d.find(pat)
            while i != -1:
                print(f"  {lab} {pat!r} f=0x{i:X} va=0x{BASE+i:08X}")
                i = d.find(pat, i+1)
    targets = [
        (BASE+0x8F0F3, "FW boot error %x"),
        (BASE+0x8F105, "D:\\firmware.brn"),
        (BASE+0x8F251, "MAIN-00.00.13"),
        (BASE+0x91B8D, "BASEFW_RELEASE_VERSION"),
        (BASE+0x91C9D, "Boot File %s 0x%x"),
        (BASE+0x935B4, "Boot from bootinfo%d"),
        (BASE+0x93618, "no boot info"),
        (BASE+0x93767, "RawCBootGet%x error"),
        (BASE+0x937E3, "FW%d checksum error"),
        (BASE+0x92D1B, "dkboot"),
    ]
    find_ldr_xrefs(up, uo, targets, "updater")
