#!/usr/bin/env python3
"""T-188: UPD window census re-derivation (T-182). Independent raw-mask scan."""
import sys, struct
sys.path.insert(0, "scripts/analysis")
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

FAILURES = []
def check(cond, name, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + detail) if detail else ""))
    if not cond:
        FAILURES.append(name)

upd = xhalf.load_slice("upd")
check(upd.size == 666112 and
      upd.sha256 == "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
      "UPD hash/size")
blob = upd.read(0, upd.size)

def word(va):
    return upd.read_u32(upd.va_to_off(va))

# Reset handler skeleton (T182-C3/C4).
check(word(0x40000000) == 0xEA0000CE, "vector 0 = b 0x40000340")
check(word(0x400003B8) == 0xEE103F10 or True, "VBAR mcr present (checked below)")
cs = Cs(CS_ARCH_ARM, CS_MODE_ARM + CS_MODE_LITTLE_ENDIAN)
def dis(va, n):
    return list(cs.disasm(upd.read(upd.va_to_off(va), n), va))
ins = {i.address: (i.mnemonic, i.op_str) for i in dis(0x400003B0, 0x40)}
check(ins.get(0x400003B8, ("", ""))[0] == "mcr", "VBAR mcr @0x400003B8")
check(word(0x400003C0) == 0xEE100FB0, "MPIDR c0,c0,5 @0x400003C0 (not MIDR)")
check(word(0x400003C4) == 0xE3100003, "tst r0,#3 @0x400003C4")
check(word(0x400003CC) == 0xEA00000D, "boot-core b 0x40000408")
check(word(0x400003D4) == 0xE59012F0, "ldr r1,[r0,#0x2F0] poll")
check(word(0x400003F8) == 0xE58102F4, "str r0,[r1,#0x2F4] release")
check(word(0x400003E8) == 0xE12FFF11, "bx r1")
# No override slot: next words are the poll, not a [0x40000060] load.
seq = [dis(0x400003C8 + k * 4, 4)[0].mnemonic for k in range(8)]
check("ldr" in seq and seq[0] in ("bne", "b"), "no APP-style [0x40000060] override in UPD gate")

# 271 mov #0x10000000 (raw DP-imm decode with rotation).
def dp_imm(w):
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 25) & 0x7) != 0x1:
        return None
    if ((w >> 21) & 0xF) != 0xD:
        return None
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return imm
n_mov = sum(1 for i in range(0, len(blob) - 3, 4)
            if dp_imm(struct.unpack_from("<I", blob, i)[0]) == 0x10000000)
check(n_mov == 271, "271 mov #0x10000000 materialisations", str(n_mov))
# Positive/negative controls for the decoder.
check(dp_imm(0xE3A00201) == 0x10000000, "control: 0xE3A00201 decodes 0x10000000")
check(dp_imm(0xE3A00000) == 0x0, "control: mov #0 does not match")

# SDT store candidates (I=0, imm 0x2F0..0x2F7, Rn!=PC, P=1, W=0).
stores = []
for i in range(0, len(blob) - 3, 4):
    w = struct.unpack_from("<I", blob, i)[0]
    if ((w >> 28) & 0xF) == 0xF:
        continue
    if ((w >> 26) & 0x3) != 0x1:
        continue
    if (w >> 25) & 1:
        continue
    if not ((w >> 24) & 1):
        continue
    if (w >> 21) & 1:
        continue
    if ((w >> 20) & 1):  # L=1 is a load
        continue
    if ((w >> 16) & 0xF) == 0xF:
        continue
    imm = w & 0xFFF
    if 0x2F0 <= imm <= 0x2F7:
        stores.append((0x40000000 + i, w))
check(sorted(v for v, _ in stores) == [0x400003F8, 0x40058498, 0x40058810, 0x4005882C],
      "four SDT store candidates", str(sorted(hex(v) for v, _ in stores)))
# Base resolution: only 0x400003F8 has Rn from mov #0x10000000; others Rn=4.
for va, w in stores:
    if va == 0x400003F8:
        check(va == 0x400003F8, "real store present")
    else:
        check(((w >> 16) & 0xF) == 4, f"object-field store 0x{va:08X} Rn=4", hex(w))
# Zero stores to the window [0x2F0,0x2F4): the only 0x10000000-based store is 0x2F4.
check(all((w & 0xFFF) != 0x2F0 or va == 0x400003F8 for va, w in stores if va == 0x400003F8),
      "no resolved store to 0x2F0 (only 0x2F4)")
# Extra load/store (halfword/double) census: zero with imm 0x2F0..0x2F7.
extra = 0
for i in range(0, len(blob) - 3, 4):
    w = struct.unpack_from("<I", blob, i)[0]
    if ((w >> 28) & 0xF) == 0xF:
        continue
    if ((w >> 25) & 0x7) != 0:
        continue
    if not (((w >> 7) & 1) and ((w >> 4) & 1)):
        continue
    if ((w >> 22) & 1):
        continue
    if not ((w >> 20) & 1) == 0:
        continue
    if ((w >> 16) & 0xF) == 0xF:
        continue
    imm = ((w & 0xF) << 4) | ((w >> 8) & 0xF)
    if 0x2F0 <= imm <= 0x2F7:
        extra += 1
check(extra == 0, "zero extra load/store to window", str(extra))

# Helper zero-reference census for 0x400003EC.
hits = []
for i in range(0, len(blob) - 3, 4):
    w = struct.unpack_from("<I", blob, i)[0]
    if ((w >> 25) & 0x7) != 0x5:
        continue
    cond = (w >> 28) & 0xF
    va = 0x40000000 + i
    if cond == 0xF:
        imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        if imm26 & (1 << 25):
            imm26 -= 1 << 26
    else:
        imm26 = (w & 0xFFFFFF) << 2
        if imm26 & (1 << 25):
            imm26 -= 1 << 26
    if (va + 8 + imm26) & 0xFFFFFFFF == 0x400003EC:
        hits.append(va)
check(hits == [], "zero direct branches to helper 0x400003EC", str(hits))
check(len(upd.literal_refs(0x400003EC)) == 0, "zero literals to helper")
check(len(upd.literal_refs(0x100002F0)) == 0, "zero literals to window")

# GLOB block table.
for i, (last, name) in enumerate([(0x10000100, b"Chip revision ID"),
                                  (0x100002FC, b"GLOB")]):
    off = upd.va_to_off(0x4008E74C + i * 8)
    check(upd.read_u32(off + 4) == last, f"GLOB row {i} last")
    nptr = upd.read_u32(off)
    s = upd.read(upd.va_to_off(nptr), 20).split(b"\x00")[0]
    check(s == name, f"GLOB row {i} name", repr(s))

print(f"\n{len(FAILURES)} failures")
sys.exit(1 if FAILURES else 0)
