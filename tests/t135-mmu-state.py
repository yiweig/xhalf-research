#!/usr/bin/env python3
"""T-135 independent validation: ThreadX MMU state C2 + exclusivity C4 (+ C11 gate).

Own A32 decoders only (branch/live literal/MCR scan). Fail-closed on APP hash.
"""
import hashlib
import os
import struct
import sys

APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14910464
APP_BASE = 0x40000000

PASS = 0
FAIL = 0


def check(cond, label):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS {label}")
    else:
        FAIL += 1
        print(f"FAIL {label}")


def fail_closed(msg):
    print(f"HASHFAIL {msg}", file=sys.stderr)
    sys.exit(2)


if os.path.getsize(APP_PATH) != APP_SIZE or hashlib.sha256(open(APP_PATH, "rb").read()).hexdigest() != APP_SHA:
    fail_closed("APP slice hash/size mismatch")
print("PINS-OK APP")
app = open(APP_PATH, "rb").read()
N = len(app)


def aw(va):
    return struct.unpack_from("<I", app, va - APP_BASE)[0]


def sext(v, bits):
    s = 1 << (bits - 1)
    return (v & (s - 1)) - (v & s)


def branch_tgt(w, va):
    if ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 0x7) == 0x5:
        return (va + 8 + sext((((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)), 26)) & 0xFFFFFFFF
    if ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5:
        return (va + 8 + sext((w & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF
    return None


# Controls.
check(((0xFBFBFBFF >> 24) & 1) == 1
      and (0x402A49D0 + 8 + sext((((0xFBFBFBFF & 0xFFFFFF) << 2) | (1 << 1)), 26)) & 0xFFFFFFFF == 0x401A39D6,
      "CTRL BLX H<<1 == 0x401A39D6")
check(branch_tgt(0xEB0000A2, 0x40000EF0) == 0x40001180, "CTRL BL target 0x40000EF0 -> 0x40001180")
# Mask controls for the MCR census: CP15 MCR/MRC with CRn=2 must not be
# confused with c2,c5 (CP15 diag) or odd CRm. Require CRm=0, op2 in 0/1/2.
def is_ttbr(w):
    # MCR (bit20=0), cond!=F, bits27:24=0xE, CRn=2, cp=15, CRm=0;
    # opcode2 = bits[7:5] (0=TTBR0, 1=TTBR1, 2=TTBCR).
    return (((w >> 28) & 0xF) != 0xF and ((w >> 24) & 0xFF) == 0xEE
            and ((w >> 20) & 1) == 0 and ((w >> 16) & 0xF) == 2
            and ((w >> 8) & 0xF) == 0xF and (w & 0xF) == 0 and ((w >> 5) & 0x7) in (0, 1, 2))


check(is_ttbr(0xEE023F10) and not is_ttbr(0xEEA22F75), "CTRL TTBR mask admits EE023F10, rejects c2,c5")
check(is_ttbr(0xEE020F50) and is_ttbr(0xEE023F30), "CTRL TTBR mask admits TTBCR/TTBR1 words")

# ---- C2: reset sequence -----------------------------------------------------
check(aw(0x40000EF0) == 0xEB0000A2 and branch_tgt(aw(0x40000EF0), 0x40000EF0) == 0x40001180,
      "C2 reset bl 0x40000EF0 -> 0x40001180")
check(aw(0x40000EF4) == 0xEB000160 and branch_tgt(aw(0x40000EF4), 0x40000EF4) == 0x4000147C,
      "C2 reset bl 0x40000EF4 -> 0x4000147C")
# Exactly-one direct caller each (whole-slice BL census).
for tgt, want in ((0x40001180, [0x40000EF0]), (0x4000147C, [0x40000EF4])):
    callers = [APP_BASE + o for o in range(0, N - 4, 4) if branch_tgt(struct.unpack_from("<I", app, o)[0], APP_BASE + o) == tgt]
    check(callers == want, f"C2 sole direct caller of {tgt:#010x} == {want}")
# Gate: mov r3,#0x10000000 (0x40001184); ldrb r3,[r3,#0x100] (0x40001188);
# subs r4,r3,#0 (0x4000118C); popne {r4,pc} (0x40001190); bl builder (0x40001198).
for va, w in ((0x40001184, 0xE3A03201), (0x40001188, 0xE5D33100), (0x4000118C, 0xE2534000),
              (0x40001190, 0x18BD8010)):
    check(aw(va) == w, f"C2 gate word {va:#010x} == {w:#010x}")
check(branch_tgt(aw(0x40001198), 0x40001198) == 0x400010A0, "C2 gate bl 0x40001198 -> builder 0x400010A0")
# MMU enable words + literals.
check(aw(0x4000143C) == 0xE3063040 and aw(0x40001440) == 0xEE013F30, "C2 ACTLR 0x6040 @0x4000143C/40")
check(aw(0x40001448) == 0xE59F3024 and aw(0x4000144C) == 0xEE023F10, "C2 TTBR0 McR @0x4000144C")
check(aw(0x40001474) == 0x3F00404A, "C2 TTBR0 literal 0x3F00404A @0x40001474")
check(aw(0x40001450) == 0xE3800020 and aw(0x40001454) == 0xEE020F50, "C2 ORR/TTBCR @0x40001450/54")
check(aw(0x4000147C) == 0xE3A00001 and aw(0x40001480) == 0xEAFFFFED
      and branch_tgt(aw(0x40001480), 0x40001480) == 0x4000143C,
      "C2 veneer mov r0,#1; b 0x40001480 -> 0x4000143C (TTBCR = 1|0x20 = 0x21)")
check((1 | 0x20) == 0x21, "C2 TTBCR arithmetic 1|0x20 == 0x21")
check(aw(0x40001458) == 0xE3A03001 and aw(0x4000145C) == 0xEE033F10, "C2 DACR=1 @0x40001458/5C")
check(aw(0x40001464) == 0xE59F300C and aw(0x40001468) == 0xEE013F10, "C2 SCTLR McR @0x40001468")
check(aw(0x40001478) == 0x20C5187D and (0x20C5187D & 1) == 1, "C2 SCTLR 0x20C5187D literal, M=1")
check((0x3F00404A & 0xFFFFC000) == 0x3F004000, "C2 TTBR0 base bits[31:14] = 0x3F004000")
# End-exclusive headroom: the enable body [0x4000143C,0x4000147C) end is exclusive.
check(aw(0x40001470) == 0xE12FFF1E, "C2 enable ends with bx lr before veneer pool")

# ---- C2 exclusion census (own whole-slice A32 scan, boundary-checked) -------
ttbr0 = sorted(APP_BASE + o for o in range(0, N - 4, 4)
               if is_ttbr(struct.unpack_from("<I", app, o)[0]) and ((struct.unpack_from("<I", app, o)[0] >> 5) & 0x7) == 0)
check(ttbr0 == [0x400012E8, 0x4000144C, 0x40007ED4, 0x40008300, 0x40E37C44],
      f"C2 TTBR0 census == 5 sites (got {[hex(x) for x in ttbr0]})")
ttbcr = sorted(APP_BASE + o for o in range(0, N - 4, 4)
               if is_ttbr(struct.unpack_from("<I", app, o)[0]) and ((struct.unpack_from("<I", app, o)[0] >> 5) & 0x7) == 2)
check(len(ttbcr) >= 2 and 0x40001454 in ttbcr and 0x40001424 in ttbcr,
      "C2 TTBCR census contains reset-path writers (plus runtime writers)")
# Steady-state value of the 0x40E37C40 veneer is the same 0x21/0x3F00404A.
check(aw(0x40E37C40) == 0xE59F3024 and aw(0x40E37C6C) == 0x3F00404A,
      "C2 runtime veneer @0x40E37C40 reloads same TTBR0")
check(aw(0x40E37C48) == 0xE3A03021, "C2 runtime veneer reloads same TTBCR 0x21")
# CPU1-only restores: dispatcher MPIDR gate (0x40001494 tst #3; bne 0x400014AC),
# restores called from the Aff0!=0 leg only (0x400014E0/0x400014FC).
check(aw(0x40001494) == 0xEE103FB0 and aw(0x40001498) == 0xE3130003,
      "C2 dispatcher MPIDR Aff0 test @0x40001494/98")
check(branch_tgt(aw(0x400014E0), 0x400014E0) == 0x40007E58
      and branch_tgt(aw(0x400014FC), 0x400014FC) == 0x4000826C,
      "C2 dispatcher calls restores 0x40007E58/0x4000826C after Aff0 gate")
check(aw(0x40007ED4) == 0xEE023F10 and aw(0x40008300) == 0xEE023F10,
      "C2 restore TTBR0 words at 0x40007ED4/0x40008300 (blob-fed)")

# ---- C4: exclusivity + two installers --------------------------------------
build_callers = sorted(APP_BASE + o for o in range(0, N - 4, 4)
                       if branch_tgt(struct.unpack_from("<I", app, o)[0], APP_BASE + o) == 0x400010A0)
check(build_callers == [0x40001198, 0x400012EC], "C4 builder 0x400010A0 callers == gate + full-table")
full_callers = sorted(APP_BASE + o for o in range(0, N - 4, 4)
                      if branch_tgt(struct.unpack_from("<I", app, o)[0], APP_BASE + o) == 0x400012D4)
check(full_callers == [], "C4 full-table builder 0x400012D4 has no direct BL caller")
check(branch_tgt(aw(0x400012EC), 0x400012EC) == 0x400010A0, "C4 full-table bl 0x400012EC -> builder")
check(aw(0x400012E4) == 0xE59F30A0 and aw(0x4000138C) == 0x3F00404A, "C4 full-table TTBR0 same value")
# Only literal encoding of the L1 descriptor in the artifact.
pat = struct.pack("<I", 0x3F006401)
check(app.count(pat) == 1 and app.find(pat) == (0x40001148 - APP_BASE), "C4 0x3F006401 occurs once (pool 0x40001148)")
pat = struct.pack("<I", 0x3F005415)
check(app.count(pat) == 1 and app.find(pat) == (0x4000113C - APP_BASE), "C4 0x3F005415 occurs once (pool 0x4000113C)")


def mov16(w):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0x3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    return ("movw" if op == 0x0 else "movt", (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF))


for target in (0x3F006401, 0x3F005415, 0x400012D4):
    found = 0
    for o in range(0, N - 8, 4):
        m1, m2 = mov16(struct.unpack_from("<I", app, o)[0]), mov16(struct.unpack_from("<I", app, o + 4)[0])
        if not m1 or not m2 or m1[1] != m2[1]:
            continue
        v = m1[2] | (m2[2] << 16) if (m1[0], m2[0]) == ("movw", "movt") else (
            m2[2] | (m1[2] << 16) if (m1[0], m2[0]) == ("movt", "movw") else None)
        if v == target:
            found += 1
    check(found == 0, f"C4 no adjacent MOVW/MOVT builds {target:#010x}")
# MOVW-decoder positive control: known builder movw.
check(mov16(aw(0x400010A4)) == ("movw", 1, 0x5615), "CTRL MOVW 0x400010A4 -> movw r1,#0x5615")

print(f"\n{('ALL PASS' if FAIL == 0 else f'{FAIL} FAIL')}: {PASS} checks, {FAIL} failures")
sys.exit(0 if FAIL == 0 else 1)
