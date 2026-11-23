#!/usr/bin/env python3
"""T-188 independent re-derivation: slice pin + decoder controls + gate formula.

Validates T-181's conjunction arithmetic and T-184's CPU0 gate operands from
primary bytes. Uses raw A32 masks (independent of xhalf.branch_target for the
critical words) plus Capstone 5.0.7 as a second decoder. Read-only, fail-closed.
"""
import sys
sys.path.insert(0, "scripts/analysis")
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

FAILURES = []

def check(cond, name, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + detail) if detail else ""))
    if not cond:
        FAILURES.append(name)

app = xhalf.load_slice("app")
check(app.size == 14910464 and
      app.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
      "APP slice hash/size")

def word(va):
    return app.read_u32(app.va_to_off(va))

def cap(va, n=4):
    cs = Cs(CS_ARCH_ARM, CS_MODE_ARM + CS_MODE_LITTLE_ENDIAN)
    data = app.read(app.va_to_off(va), n)
    return [(i.mnemonic, i.op_str) for i in cs.disasm(data, va)]

# --- Decoder controls (raw masks) -------------------------------------------
# B/BL: cond!=0xF and bits27:25 == 101. BLX(imm): cond==0xF and bits 27:25 == 101.
def is_branch(w): return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5
def is_blx(w): return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 0x7) == 0x5

check(word(0x40001034) == 0xEA0009EB and is_branch(word(0x40001034)),
      "raw B @0x40001034 is B (link 0)", hex(word(0x40001034)))
check(word(0x400039AC) == 0xEB0065CA and is_branch(word(0x400039AC)),
      "raw BL @0x400039AC", hex(word(0x400039AC)))
# Negative control: BLX requires cond 0xF; 0xEB.. is BL, not BLX (validator-side
# label trap: cond nibble E is AL, link bit 24 set).
check(not is_blx(word(0x400039AC)) and ((word(0x400039AC) >> 24) & 1) == 1,
      "control: BL not mislabelled BLX")

# Capstone second opinion on the same sites.
check(cap(0x400039AC)[0][0].startswith("bl"), "capstone agrees BL")
check(cap(0x40001034)[0][0] == "b", "capstone agrees B")

# --- T-184 CPU0 gate operands (T184-C4) ------------------------------------
for va, w_expected in [
    (0x40000F7C, 0xE3A00201),  # mov r0,#0x10000000
    (0x40000F88, 0xE3833A01),  # orr r3,r3,#0x1000 (r3=0x10401000)
    (0x40000F8C, 0xE5D31D18),  # ldrb r1,[r3,#0xD18]
    (0x40000F90, 0xE3110040),  # tst r1,#0x40
    (0x40000F94, 0x1A000005),  # bne 0x40000FB0
    (0x40000F98, 0xE5D013A2),  # ldrb r1,[r0,#0x3A2]
    (0x40000FA0, 0x1A000002),  # bne 0x40000FB0
    (0x40000FA4, 0xE3A01004),  # mov r1,#4
    (0x40000FA8, 0xE5C013A0),  # strb r1,[r0,#0x3A0]
    (0x40000FAC, 0xEAFFFFFC),  # b self (spin)
]:
    got = word(va)
    check(got == w_expected, f"gate word 0x{va:08X}", f"{got:08X} vs {w_expected:08X}")

# Effective addresses: r3 = 0x10400000|0x1000 = 0x10401000; +0xD18 = 0x10401D18.
check(0x10400000 | 0x1000 == 0x10401000 and 0x10401000 + 0xD18 == 0x10401D18,
      "gate B24 address arithmetic")
# MPIDR selector c0,c0,5 at 0x40000F3C: mrc p15,#0,r0,c0,c0,#5 = EE100FB0.
check(word(0x40000F3C) == 0xEE100FB0, "MPIDR word c0,c0,5 (not MIDR)")
check(("mrc" in cap(0x40000F3C)[0][0]), "capstone MPIDR")
# Single incoming edge to boot fn (full-slice raw census, own masks).
import struct
blob = app.read(0, app.size)
def branch_targets():
    out = {}
    for i in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        cond = (w >> 28) & 0xF
        if ((w >> 25) & 0x7) != 0x5:
            continue
        va = 0x40000000 + i
        if cond == 0xF:
            imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            tgt = (va + 8 + imm26) & 0xFFFFFFFF
            kind = "BLX"
        else:
            imm26 = (w & 0xFFFFFF) << 2
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            tgt = (va + 8 + imm26) & 0xFFFFFFFF
            kind = "BL" if ((w >> 24) & 1) else "B"
        out.setdefault(tgt, []).append((va, kind))
    return out
bt = branch_targets()
check(bt.get(0x400037E8) == [(0x40001034, "B")],
      "boot fn sole direct edge B @0x40001034", str(bt.get(0x400037E8)))

# --- T-181 writer + evaluator skeleton (T181-C1/C2) -------------------------
check(word(0x4001D18C) == 0xE3A00001, "mov r0,#1 before cell store")
check(word(0x4001D190) == 0xE5C3000D, "strb r0,[r3,#0xD] cell store")
d = app.decode_word(0x4001D17C)
check(d.pool_value == 0x40E4AE50, "cell base pool = 0x40E4AE50")
check(word(0x400039B0) == 0xE59F319C, "boot-byte base ldr")
d2 = app.decode_word(0x400039B0)
check(d2.pool_value == 0x40E38074, "boot-byte pool = 0x40E38074")
check(word(0x400039BC) == 0xE5C30000, "boot-byte store strb r0,[r3]")

# Formula model (byte-level; D = bit11/0x08 early, E = bits13-14/0x60 late).
def formula(b15, b24, c2, byte15, P):
    if b24:
        if ((c2 - 1) & 0xFFFFFFFF) <= 1:
            return 0
        if (byte15 & 0x08) != 0:
            return 0
    if (P & 1) == 1 and b15 == 0:
        pass
    else:
        if (P & 1) == 0:
            return 0
        if not b24:
            return 0
        if (c2 & 3) != 3:
            return 0
    if (byte15 & 0x60) != 0:
        return 0
    return 1

# One-way implication over the full raw space (8192 states).
bad = sum(1 for b15 in (0, 1) for b24 in (0, 1) for c2 in range(4)
          for byte15 in range(256) for P in (0, 1)
          if formula(b15, b24, c2, byte15, P) == 1 and P != 1)
check(bad == 0, "one-way: formula==1 => P==1 (exhaustive)")

# 53/64 quotient (C = c2 4 values, D = 0x08, E = 0x60), P == 1.
def rep(D, E):
    v = 0
    if D:
        v |= 0x08
    if E:
        v |= 0x60
    return v
zeros = sum(1 for b15 in (0, 1) for b24 in (0, 1) for c2 in range(4)
            for D in (0, 1) for E in (0, 1)
            if formula(b15, b24, c2, rep(D, E), 1) == 0)
check(zeros == 53, "53/64 formula-false states with P==1", str(zeros))

# Post-normalisation (C=3, E=0, P=1): false iff (B24&D) | (~B24 & B15).
ok = True
for b15 in (0, 1):
    for b24 in (0, 1):
        for D in (0, 1):
            f = formula(b15, b24, 3, rep(D, 0), 1)
            expected_false = (bool(b24 and D) or bool((not b24) and b15))
            if bool(f == 0) != expected_false:
                ok = False
check(ok, "post-normalisation residual (B24&D)|(~B24&B15)")

# T-184 reduction: B24=1, C=3, E=0, P=1 => byte == !D (any B15).
ok2 = all(formula(b15, 1, 3, rep(D, 0), 1) == (0 if D else 1)
          for b15 in (0, 1) for D in (0, 1))
check(ok2, "T-184 reduction: B24=1 case byte == !D")

# Default-record corner, P=1 slice (sealed T-181 prose table claims success
# iff B15==0 AND B24==0; the byte model says iff B15==0). Discrepancy documented.
p1_success_is_b15_clear = all(
    (formula(b15, b24, 0, 0, 1) == 1) == (b15 == 0)
    for b15 in (0, 1) for b24 in (0, 1))
p1_success_is_origin = all(
    (formula(b15, b24, 0, 0, 1) == 1) == (b15 == 0 and b24 == 0)
    for b15 in (0, 1) for b24 in (0, 1))
check(p1_success_is_b15_clear and not p1_success_is_origin,
      "default P=1 corner is B15==0 (prose discrepancy documented)")

# Mask composition: mask[15] = b304.0 | b21.5; latch < 18 bits.
check(word(0x4001D8AC) == 0xE59F3034, "latch ldr r3 base word")
dd = app.decode_word(0x4001D8AC)
check(dd.pool_value == 0x10001000, "latch base = 0x10001000")
check(word(0x4001D8B0) == 0xE5D33304, "ldrb r3,[r3,#0x304]")
# B24 getter
check(word(0x400471C8) == 0xE5930D18, "B24 word load [r3,#0xD18]")
check(word(0x400471CC) == 0xE7E00350, "ubfx r0,#6,#1 B24 bit")
d3 = app.decode_word(0x400471C4)
check(d3.pool_value == 0x10401000, "B24 base = 0x10401000")

# 0x400283F0 is NOT caller-less: one direct BL from 0x40028168.
check(bt.get(0x400283F0) == [(0x40028168, "BL")],
      "0x400283F0 has one direct caller (not caller-less)", str(bt.get(0x400283F0)))

print(f"\n{len(FAILURES)} failures")
sys.exit(1 if FAILURES else 0)
