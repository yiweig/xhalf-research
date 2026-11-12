#!/usr/bin/env python3
"""T-049 independent validation of T-048 (storage-controller identity).

Fresh validator implementation. Does NOT import scripts/disassembly/t048_*.
Read-only, deterministic. Exit 0 iff every check passes.

Conventions: VA = 0x40000000 + f (PROVISIONAL), orig = 0x8FE3D20 + f for APP.
Ranges end-exclusive [start, end).
Primary: firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
Also verifies UPD slice + original hashes (read-only, in place).
"""
import hashlib
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM

ROOT = "/Users/yiweigao/Code/scratch/xhalf-research"
APP = os.path.join(ROOT, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
UPD = os.path.join(ROOT, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")
ORIG = os.path.join(ROOT, "firmware/original/2.00/FPUPDATE.DAT")
BASE = 0x40000000
ORIG_OFF = 0x8FE3D20
IMG_LEN = 0xE38400
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
ORIG_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

RAW = open(APP, "rb").read()
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

FAILS = []
N = [0]

def check(cond, label):
    N[0] += 1
    if cond:
        print("ok    %s" % label)
    else:
        FAILS.append(label)
        print("FAIL  %s" % label)

def w(va):
    assert BASE <= va <= BASE + IMG_LEN - 4
    return struct.unpack_from("<I", RAW, va - BASE)[0]

def f(va):
    return va - BASE

def orig(va):
    return ORIG_OFF + f(va)

# ---- own A32 B/BL/BLX(imm) decoder (independent of t048) ----
def branch(va):
    """Return (kind, target) or None. kind in B/BL/BLX.
    B/BL: cond!=0xF, bits27-25=101, target=va+8+sext24(imm24)<<2
    BLX(imm): cond=0xF, bits27-25=101, target=va+8+(sext24<<2 | H<<1)
    """
    word = w(va)
    cond = word >> 28
    if ((word >> 25) & 7) != 5:
        return None
    link = (word >> 24) & 1
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    if cond == 0xF:
        return ("BLX", (va + 8 + (imm << 2) + (link << 1)) & 0xFFFFFFFF)
    return ("BL" if link else "B", (va + 8 + (imm << 2)) & 0xFFFFFFFF)

def is_branch_to(va, target, kinds=("B", "BL", "BLX")):
    b = branch(va)
    return b is not None and b[1] == target and b[0] in kinds

def ldr_literal_target(va):
    """For LDR Rd,[PC,#+/-imm] (word load, I=0,L=1,B=0): return (rd, target)."""
    word = w(va)
    if ((word >> 26) & 3) != 1 or ((word >> 25) & 1) != 0 or ((word >> 20) & 1) != 1:
        return None
    if ((word >> 22) & 1) != 0:
        return None
    rn = (word >> 16) & 0xF
    if rn != 15:
        return None
    rd = (word >> 12) & 0xF
    up = (word >> 23) & 1
    imm = word & 0xFFF
    base = (va + 8) & ~3
    return (rd, (base + imm) if up else (base - imm))

def capstone_branch_targets(lo, hi):
    out = {}
    va = lo
    while va + 4 <= hi:
        got = list(md.disasm(RAW[va - BASE:va - BASE + 4], va))
        for i in got:
            if i.mnemonic in ("b", "bl", "blx") and i.operands and i.operands[0].type == ARM_OP_IMM:
                out[i.address] = i.operands[0].imm
        va += 4
    return out

# ================= provenance =================
check(len(RAW) == IMG_LEN, "P1 APP slice size")
check(hashlib.sha256(RAW).hexdigest() == APP_SHA, "P2 APP SHA-256")
updb = open(UPD, "rb").read()
check(len(updb) == 666112 and hashlib.sha256(updb).hexdigest() == UPD_SHA, "P3 UPD slice size+SHA-256")
# original: stream hash (read-only)
h = hashlib.sha256()
with open(ORIG, "rb") as fh:
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk)
check(h.hexdigest() == ORIG_SHA, "P4 original FPUPDATE.DAT SHA-256 (streamed)")

# ================= decoder controls =================
# Known H=1 BLX(imm) controls (T-046): FBFBFBFF -> 0x401A39D6 ; FB0020D0 -> 0x40996FA2
check(w(0x402A49D0) == 0xFBFBFBFF and branch(0x402A49D0) == ("BLX", 0x401A39D6),
      "DC1 H=1 BLX control 0x402A49D0 -> 0x401A39D6")
check(w(0x4098EC58) == 0xFB0020D0 and branch(0x4098EC58) == ("BLX", 0x40996FA2),
      "DC2 H=1 BLX control 0x4098EC58 -> 0x40996FA2")
# H=0 BLX control: craft check on a real BLX(imm) if present else synthetic word via branch()
# Use synthetic word evaluation: BLX with H=0, imm=0 at 0x40000000 would target 0x40000008.
# Instead verify a real B and BL adjacent:
check(branch(0x400C8B18) == ("B", 0x40008B8C), "DC3 B control 0x400C8B18 -> memcpy 0x40008B8C")
check(branch(0x400C85D0) == ("BL", 0x400CE594), "DC4 BL control 0x400C85D0 -> 0x400CE594")
# Negative: pool data word 0x400CDE5C is not a branch
check(branch(0x400CE5B8) is None, "DC5 negative: pool word 0x400CE5B8 not decoded as branch")
# Negative: shifted address (off by 4) must not give same target
check(branch(0x400C85D4) != ("BL", 0x400CE594), "DC6 negative: shifted +4 does not target initializer")
# Capstone agreement on all load-bearing ranges (own sweep)
bad = []
for lo, hi in ((0x400C8400, 0x400C9100), (0x400CDD00, 0x400CE320), (0x400BD430, 0x400BD610),
               (0x400C7200, 0x400C7400), (0x400D0A00, 0x400D3460), (0x400CBF00, 0x400CC000)):
    for addr, tgt in capstone_branch_targets(lo, hi).items():
        b = branch(addr)
        if b is None or b[1] != tgt:
            bad.append((addr, tgt, b))
check(bad == [], "DC7 own decoder agrees with Capstone on 6 ranges (%r)" % (bad[:3],))
# t048_verify.is_bl misses BLX: demonstrate (audit, not a T-048 claim failure)
# Their is_bl requires cond!=F and link==1. On H=1 BLX word it returns False.
t048_src = open(os.path.join(ROOT, "scripts/disassembly/t048_verify.py")).read()
check("or True" in t048_src, "AUD1 t048_verify.py contains vacuous 'or True' check (C6)")
check("def is_bl" in t048_src and "0xF" in t048_src, "AUD2 t048_verify.is_bl is BL-only (cond!=F)")

# ================= (a) initializer +0x4C =================
check(w(0x400CE594) == 0xE59F3018 and w(0x400CE598) == 0xE5803048 and
      w(0x400CE59C) == 0xE59F3014 and w(0x400CE5A0) == 0xE580304C and
      w(0x400CE5A4) == 0xE59F3010 and w(0x400CE5A8) == 0xE5803050,
      "A1 initializer 6 words exact (incl str r3,[r0,#0x4C] at 0x400CE5A0)")
for va, exp_pool in ((0x400CE594, 0x400CE5B4), (0x400CE59C, 0x400CE5B8), (0x400CE5A4, 0x400CE5BC)):
    lt = ldr_literal_target(va)
    check(lt is not None and lt[1] == exp_pool, "A2 pool addr for ldr at %#x -> %#x" % (va, exp_pool))
check(w(0x400CE5B4) == 0x400CE300 and w(0x400CE5B8) == 0x400CDE5C and w(0x400CE5BC) == 0x400CD750,
      "A3 pools +0x48=0x400CE300 +0x4C=0x400CDE5C +0x50=0x400CD750")
check(w(0x400CDE5C) == 0xE92D4FF0 and w(0x400CE300) == 0xE92D4FF0,
      "A4 +0x48/+0x4C values are function prologues")
# sole direct branch (B/BL/BLX) caller + no literal pointer
callers = [va for va in range(BASE, BASE + IMG_LEN, 4) if (branch(va) and branch(va)[1] == 0x400CE594)]
check(callers == [0x400C85D0] and branch(0x400C85D0)[0] == "BL", "A5 sole B/BL/BLX caller of 0x400CE594 is BL at 0x400C85D0")
lits = [BASE + i for i in range(0, IMG_LEN, 4) if struct.unpack_from("<I", RAW, i)[0] == 0x400CE594]
check(lits == [], "A6 no literal word equals 0x400CE594 (no indirect table pointer)")
# caller inside device mount, r0 = instance(id): mov r5,r0 entry; mov r0,r5; BL dispatcher; mov r4,r0; ... BL init with r0=r4
check(w(0x400C84C0) == 0xE1A05000 and w(0x400C84D0) == 0xE1A00005 and
      is_branch_to(0x400C84D8, 0x400CBF18, ("BL",)) and w(0x400C84DC) == 0xE1A04000 and
      w(0x400C85C4) == 0xE1A00004 and branch(0x400C85D0) == ("BL", 0x400CE594),
      "A7 device-mount r4=instance(id), r0=r4 at initializer BL (mov at 0x400C85C4)")
# unconditional: no branch between the re-established mov r0,r4 (0x400C85C4) and BL initializer
seg = [va for va in range(0x400C85C4, 0x400C85D0, 4) if branch(va) is not None]
check(seg == [], "A8 no B/BL/BLX between mov r0,r4 and BL initializer (cannot skip)")
# attach precedes initializer: CDD50 (which calls CDA8C) at 0x400C8584 before 0x400C85D0
check(is_branch_to(0x400C8584, 0x400CDD50, ("BL",)) and 0x400C8584 < 0x400C85D0,
      "A9 attach entry 0x400CDD50 called before initializer in device mount")
check(is_branch_to(0x400CDD9C, 0x400CDA8C, ("BL",)), "A10 0x400CDD50 calls attach dispatcher 0x400CDA8C")
# dispatcher objects
check(w(0x400CBF18) == 0xE3500001, "A11 dispatcher starts cmp r0,#1")
for va, exp in ((0x400CBF3C, 0x40E696C0), (0x400CBF44, 0x40E697E8), (0x400CBF4C, 0x40E69868), (0x400CBF84, 0x40E69768)):
    lt = ldr_literal_target(va)
    check(lt is not None and w(lt[1]) == exp, "A12 dispatcher pool at %#x -> %#x" % (va, exp))
check(len({0x40E696C0, 0x40E69768, 0x40E697E8}) == 3, "A13 instances 1/0/7 are three distinct BSS addresses")
check(all(x >= BASE + IMG_LEN for x in (0x40E696C0, 0x40E69768, 0x40E697E8, 0x40E4C864)),
      "A14 instance/table addresses lie beyond APP slice end (runtime BSS, link VA only)")

# ---- whole-image + cluster store census (own mask: word STR imm, non-SP) ----
def word_str_imm_sites(off, lo, hi):
    out = []
    for va in range(lo, hi, 4):
        word = w(va)
        if (word >> 28) == 0xF or ((word >> 26) & 3) != 1 or ((word >> 25) & 1) != 0 or ((word >> 20) & 1) != 0:
            continue
        if ((word >> 22) & 1) != 0:  # STRB excluded
            continue
        if (word & 0xFFF) != off:
            continue
        rn = (word >> 16) & 0xF
        if rn == 13:
            continue
        out.append(va)
    return out

for off, exp_cluster in ((0x4C, [0x400C7CF0, 0x400CE5A0, 0x400D52FC, 0x400DEB38]),
                         (0x2C, [0x400C6264, 0x400C75F8, 0x400C7C40, 0x400D0A48, 0x400D1F98, 0x400D32C8]),
                         (0x30, [0x400C7614, 0x400C7C5C, 0x400D0A50, 0x400D1FA0, 0x400D32D0])):
    whole = word_str_imm_sites(off, BASE, BASE + IMG_LEN)
    clus = word_str_imm_sites(off, 0x400C0000, 0x400E0000)
    win = word_str_imm_sites(off, 0x400C5000, 0x400CA000)
    check(clus == exp_cluster, "CEN %#x cluster [0x400C0000,0x400E0000) sites == %s (got %s)" %
          (off, [hex(x) for x in exp_cluster], [hex(x) for x in clus]))
    print("    census %#x: whole non-SP word STR imm = %d ; window [0x400C5000,0x400CA000) = %s" %
          (off, len(whole), [hex(x) for x in win]))
    check(len(whole) > 100, "CEN %#x whole-image count is large (>100), global 'only store' would be false" % off)
# specific exclusions
check(w(0x400C7CF0) == 0xE584304C and w(0x400C796C) == 0xE3A00901 and is_branch_to(0x400C7970, 0x40020D28, ("BL",)) and w(0x400C7974) == 0xE2504000,
      "CEN-EX1 0x400C7CF0 base r4 = malloc(0x4000) result (subs r4,r0,#0), not an instance")
check(w(0x400D52FC) == 0x1582C04C and w(0x400DEB38) == 0xE584004C,
      "CEN-EX2 other cluster +0x4C words exact (array-element / global-struct stores, not initializer)")
# +0x2C disk-record store: base from 0x40021C7C, not dispatcher
check(is_branch_to(0x400C6254, 0x40021C7C, ("BL",)) and w(0x400C6264) == 0xE580402C,
      "CEN-EX3 0x400C6264 +0x2C store base is disk-record getter 0x40021C7C result, not dispatcher")
# +0x2C/+0x30 partition-buffer stores in 0x400C7930: r4=malloc buffer
check(w(0x400C7C40) == 0xE584C02C and w(0x400C7C5C) == 0xE5843030,
      "CEN-EX4 0x400C7C40/5C stores are into malloc buffer r4 of 0x400C7930 (partition ints)")

# ================= (b) volume copy + registration =================
check(w(0x400C8B0C) == 0xE2800028 and w(0x400C8B10) == 0xE2811028 and w(0x400C8B14) == 0xE3A0202C and
      branch(0x400C8B18) == ("B", 0x40008B8C),
      "B1 copy helper add r0/r1,#0x28; mov r2,#0x2C; B memcpy")
check(0x28 + 0x2C == 0x54 and 0x28 <= 0x2C < 0x54 and 0x28 <= 0x30 < 0x54 and 0x28 <= 0x4C < 0x54,
      "B2 copy range [dst+0x28,dst+0x54) covers +0x2C,+0x30,+0x4C (0x28+0x2C=0x54 end-exclusive)")
# memcpy target is word-copy loop (orr/and/bne + ldm/stm)
check(w(0x40008B8C) == 0xE92D4001 and w(0x40008B90) == 0xE1803001 and w(0x40008BAC) == 0xE8B11070,
      "B3 0x40008B8C is memcpy-shaped (dst/src align check + word loop)")
# volume mount register flow
check(w(0x400C8D84) == 0xE1A05000 and w(0x400C8D88) == 0xE3E00000 and is_branch_to(0x400C8D8C, 0x400CBF18, ("BL",)) and
      w(0x400C8D94) == 0xE3A00001 and is_branch_to(0x400C8D98, 0x400CBF18, ("BL",)) and w(0x400C8D9C) == 0xE1A07000 and
      w(0x400C8DA0) == 0xE1A00005 and is_branch_to(0x400C8DA4, 0x400CBF18, ("BL",)) and w(0x400C8DB4) == 0xE1A04000,
      "B4 volume mount r5=id, r6=dispatcher(-1), r7=instance(1), r4=instance(id)")
check(w(0x400C8D88) == 0xE3E00000, "B5 dispatcher(-1) via mvn r0,#0 (partition object)")
check(w(0x400C8EAC) == 0xE1A00004 and w(0x400C8EB0) == 0xE1A01007 and is_branch_to(0x400C8EB8, 0x400C8B0C, ("BL",)),
      "B6 copy call args mov r0,r4 (dst=volume) mov r1,r7 (src=inst1) BL helper")
# r7 not clobbered between D9C and EB8: raw Rd==7 scan + LDM/STM list scan
clob = []
for va in range(0x400C8DA0, 0x400C8EB8, 4):
    word = w(va)
    if ((word >> 12) & 0xF) == 7 and ((word >> 26) & 3) in (0, 1, 2, 3):
        # exclude stores where Rd field is source (STR/LDR? LDR Rd is dest; STR Rd is source)
        # L=1 loads dest r7; data-proc dest r7. Stores (L=0) source r7 do not clobber.
        pass
    # precise: data-processing (bits27-26=00) or load (01,L=1) with Rd=7, plus LDM with r7 bit
    if ((word >> 26) & 3) == 0 and ((word >> 12) & 0xF) == 7:
        clob.append(va)
    if ((word >> 26) & 3) == 1 and ((word >> 20) & 1) == 1 and ((word >> 12) & 0xF) == 7:
        clob.append(va)
    if ((word >> 25) & 7) == 4 and (word & 0x0080):  # LDM/STM list bit7 (r7) - STM does not clobber, LDM does
        if (word >> 20) & 1:
            clob.append(va)
check(clob == [], "B7 r7 (inst1) not clobbered in (0x400C8DA0,0x400C8EB8) by data-proc/load/LDM raw scan (%r)" % clob)
# no store to volume +0x28..0x53 after copy in volume mount: scan r4 stores in (EB8, 0x400C9008)
after = []
for va in range(0x400C8EBC, 0x400C9008, 4):
    word = w(va)
    if (word >> 28) == 0xF or ((word >> 26) & 3) != 1 or ((word >> 25) & 1) != 0 or ((word >> 20) & 1) != 0:
        continue
    if ((word >> 16) & 0xF) == 4 and 0x28 <= (word & 0xFFF) < 0x54:
        after.append(va)
check(after == [], "B8 no STR-imm to [r4,#0x28..0x53] after copy in volume mount (%r)" % after)
# before copy, stores to r4 are outside copy range except +0x54.. boundary
before = []
for va in range(0x400C8D80, 0x400C8EB8, 4):
    word = w(va)
    if (word >> 28) == 0xF or ((word >> 26) & 3) != 1 or ((word >> 25) & 1) != 0 or ((word >> 20) & 1) != 0:
        continue
    if ((word >> 16) & 0xF) == 4 and 0x28 <= (word & 0xFFF) < 0x54:
        before.append((va, word & 0xFFF))
check(before == [], "B9 no STR-imm to [r4,#0x28..0x53] before copy either (copy is final for op fields) (%r)" % before)
# guards that can skip copy+registration (conditionality)
check(w(0x400C8DC0) == 0x0A00008D and branch(0x400C8DC0)[1] == 0x400C8FFC,
      "B10 GUARD volume early-exit beq 0x400C8FFC if [part+0x24]==0 (skips copy+register)")
check(w(0x400C8E6C) == 0x0A000006 and branch(0x400C8E6C)[1] == 0x400C8E8C,
      "B11 GUARD volume size==0 path skips copy+register (beq 0x400C8E8C -> unlock -> return)")
check(w(0x400C8E78) == 0x1A000005 and branch(0x400C8E78)[1] == 0x400C8E94,
      "B12 GUARD [inst1+0x98]==0 falls through to unlock+return, skipping copy+register")
# setter + registration (contents, not address)
check(w(0x400C8EE4) == 0xE594104C and w(0x400C8EE0) == 0xE1A00005 and is_branch_to(0x400C8EE8, 0x4002DE1C, ("BL",)),
      "B13 volume register: mov r0,r5(id); ldr r1,[r4,#0x4C] CONTENTS; BL setter")
check(w(0x400C85FC) == 0xE594104C and w(0x400C85F8) == 0xE1A00005 and is_branch_to(0x400C8600, 0x4002DE1C, ("BL",)),
      "B14 device register: mov r0,r5(id); ldr r1,[r4,#0x4C]; BL setter (same pattern)")
check(w(0x4002DE1C) == 0xE59F300C and w(0x4002DE20) == 0xE3A02028 and w(0x4002DE24) == 0xE0203092 and w(0x4002DE28) == 0xE580100C,
      "B15 setter mla r0,r2(0x28),r0,r3(base); str r1,[r0,#0x0C]")
lt = ldr_literal_target(0x4002DE1C)
check(lt is not None and lt[1] == 0x4002DE30 and w(0x4002DE30) == 0x40E4C864, "B16 setter base 0x40E4C864 stride 0x28")
# other copy callers (completeness)
cc = [va for va in range(BASE, BASE + IMG_LEN, 4) if branch(va) and branch(va)[1] == 0x400C8B0C]
check(cc == [0x400C7E74, 0x400C8CD0, 0x400C8EB8], "B17 copy helper has 3 BL callers (7E74,8CD0,8EB8), all inst1->obj63/volume")
check(w(0x400C8CCC) == 0xE1A01006 and w(0x400C8CC8) == 0xE585300C, "B18 0x400C8CD0 copy dst is dispatcher(0x63) object (r5), src r6=inst1")
# other setter callers store different literals
check(w(0x403B8328) == 0xE3A00006, "B19 literal-id setter caller uses id 6 (not 0/1/7)")

# ================= (c) mount order + guards =================
# site1
check(w(0x400BD5CC) == 0xE3A00001 and is_branch_to(0x400BD5D0, 0x400C84BC, ("BL",)) and
      w(0x400BD5F0) == 0xE3A00000 and is_branch_to(0x400BD5F4, 0x400C8D80, ("BL",)) and
      w(0x400BD5F8) == 0xE3A00007 and is_branch_to(0x400BD5FC, 0x400C8D80, ("BL",)),
      "C1 site1 ids/order 1,0,7")
check(w(0x400BD5D8) == 0x1A000008 and branch(0x400BD5D8)[1] == 0x400BD600,
      "C2 GUARD site1 bne to end if mountDevice returns !=0 (volumes skipped on failure); success=0 runs volumes")
# site2 (inside 0x400C903C)
check(w(0x400C991C) == 0xE3A00001 and is_branch_to(0x400C9920, 0x400C84BC, ("BL",)) and
      w(0x400C9924) == 0xE3A00000 and is_branch_to(0x400C9928, 0x400C8D80, ("BL",)) and
      w(0x400C992C) == 0xE3A00007 and is_branch_to(0x400C9930, 0x400C8D80, ("BL",)),
      "C3 site2 ids/order 1,0,7")
check(w(0x400C9910) == 0x0A000007 and branch(0x400C9910)[1] == 0x400C9934,
      "C4 GUARD site2 beq 0x400C9934 skips all three mounts if [sp+0x2C]==0")
# other mountDevice callers all pass 1 (direct)
md_callers = [va for va in range(BASE, BASE + IMG_LEN, 4) if branch(va) and branch(va)[1] == 0x400C84BC]
check(md_callers == [0x400BD548, 0x400BD5D0, 0x400C81E0, 0x400C9064, 0x400C9920, 0x40184818],
      "C5 mountDevice direct callers census (6)")
check(w(0x400C9060) == 0xE3A00001 and w(0x40184814) == 0xE3A00001 and w(0x400C81BC) == 0xE3550001,
      "C6 direct mountDevice callers pass 1 (mov #1 or cmp #1 gate); op-stub 0x400BD548 passes args[0] (runtime)")
check(w(0x400BD544) == 0xE5930000 and w(0x400BD554) == 0xE5930000,
      "C7 op stubs load id from args[0] (not immediate) - global 'only id1' not statically fixed there")
# op table
check(w(0x400BD454 + 4 * 8) == 0x400BD540 and w(0x400BD454 + 4 * 9) == 0x400BD550 and w(0x400BD454 + 4 * 0x0A) == 0x400BD560,
      "C8 op table entries 0x08/0x09/0x0A")
check(is_branch_to(0x400BD548, 0x400C84BC, ("BL",)) and is_branch_to(0x400BD558, 0x400C8D80, ("BL",)) and
      is_branch_to(0x400BD568, 0x400C72A4, ("BL",)),
      "C9 op stubs call mountDevice/mountVolume/rawRead")
# mountVolume callers
mv_callers = [va for va in range(BASE, BASE + IMG_LEN, 4) if branch(va) and branch(va)[1] == 0x400C8D80]
check(mv_callers == [0x400BD558, 0x400BD5F4, 0x400BD5FC, 0x400C9928, 0x400C9930], "C10 mountVolume direct callers census (5)")

# ================= (d) write wrapper =================
check(w(0x400CDE60) == 0xE1A04000, "D1 write wrapper r4 = r0 handle at entry")
check(w(0x400CDE68) == 0xE3A00001 and is_branch_to(0x400CDE78, 0x400CBF18, ("BL",)) and w(0x400CDE80) == 0xE1A06000,
      "D2 write wrapper r6 = dispatcher(1) (geometry source)")
check(w(0x400CDE7C) == 0xE594C030 and w(0x400CDE88) == 0xE594C02C and w(0x400CDE90) == 0xE594C034 and w(0x400CDE98) == 0xE594C044,
      "D3 write wrapper loads [handle+0x30,+0x2C,+0x34,+0x44] into stack slots")
check(w(0x400CE010) == 0xE59DC020 and w(0x400CE014) == 0xE12FFF3C and w(0x400CE000) == 0xE1A00004,
      "D4 write blx [sp+0x20] (=handle+0x30) with r0=handle")
check(w(0x400CE0D8) == 0xE59DC02C and w(0x400CE0DC) == 0xE12FFF3C and w(0x400CE0C8) == 0xE1A00004,
      "D5 read blx [sp+0x2C] (=handle+0x2C) with r0=handle")
check(w(0x400CE158) == 0xE59DC02C and w(0x400CE15C) == 0xE12FFF3C and w(0x400CE144) == 0xE1A00004,
      "D6 second read blx [sp+0x2C] with r0=handle")
check(w(0x400CDF08) == 0xE596508C and w(0x400CDF20) == 0xE5963084 and w(0x400CDF38) == 0xE596C098,
      "D7 geometry loads from r6=inst1 (+0x8C,+0x84,+0x98), not handle")
check(w(0x400CDF8C) == 0xEBFFF81E and is_branch_to(0x400CDF8C, 0x400CC00C, ("BL",)),
      "D8 write offset mapping call 0x400CC00C inside wrapper")
# CC00C formula
check(w(0x400CC00C) == 0xE5903070 and w(0x400CC010) == 0xE1A01081 and w(0x400CC014) == 0xE19330B1 and
      w(0x400CC020) == 0x15902054 and w(0x400CC024) == 0x10833002,
      "D9 CC00C phys=[h+0x54]+u16[[h+0x70]+2*lba] (0xFFFF guard)")

# ================= (e) boot read =================
check(w(0x400C72AC) == 0xE1A06000 and w(0x400C72B8) == 0xE3A00001 and is_branch_to(0x400C72C0, 0x400CBF18, ("BL",)) and
      w(0x400C72C8) == 0xE1A05000 and w(0x400C72CC) == 0xE590702C,
      "E1 boot read dispatcher(1); r5=instance; r7=[instance+0x2C]")
check(w(0x400C7330) == 0xE3A02020 and w(0x400C733C) == 0xE12FFF37,
      "E2 boot read 0x20 sectors; blx r7")
check(w(0x400C734C) == 0xE1A00006 and is_branch_to(0x400C7350, 0x40008B8C, ("BL",)),
      "E3 boot read memcpy(dst=r6 original arg, buf, 0x4000) after blx")
check(w(0x400C72EC) == 0xE2840001 and is_branch_to(0x400C72F4, 0x400CC154, ("BL",)) and w(0x400C72BC) == 0xE58D3004,
      "E4 boot block via CC154(unit+1, &seed0) (seed stored 0 at [sp+4])")
check(w(0x400CC15C) == 0xE3A00001 and is_branch_to(0x400CC168, 0x400CBF18, ("BL",)),
      "E5 CC154 hardcodes dispatcher(1)")

# ================= attach variants =================
# each variant stores +0x28..+0x44 from pools; verify +0x2C/+0x30 pools
for site, exp in ((0x400D0A48, 0x400D04BC), (0x400D0A50, 0x400D0764), (0x400D1F98, 0x400D180C),
                  (0x400D1FA0, 0x400D1198), (0x400D32C8, 0x400D284C), (0x400D32D0, 0x400D2184)):
    # preceding ldr is 4 bytes before? For D0A48 ldr at D0A44, etc. Recompute via ldr_literal_target on site-4
    lt = ldr_literal_target(site - 4)
    check(lt is not None and w(lt[1]) == exp, "F1 attach store at %#x pool %#x == %#x" % (site, lt[1] if lt else 0, exp))
# dispatch logic in CDA8C tail
check(w(0x400CDCDC) == 0xE5943084 and w(0x400CDCE0) == 0xE3530B01 and is_branch_to(0x400CDD10, 0x400D0A08, ("BL",)) and
      is_branch_to(0x400CDD2C, 0x400D1F8C, ("BL",)) and is_branch_to(0x400CDD34, 0x400D329C, ("BL",)),
      "F2 attach dispatch: page 0x200->0x400D0A08; 0x800/0x1000 + [0xA4]&3 -> 1F8C/329C")
check(w(0x400CDD1C) == 0xE5D430A4 and w(0x400CDD24) == 0xE3130003,
      "F3 A4&3 test at 0x400CDD1C/24 (tst r3,#3)")
# CDD50 second caller also inst1
cd50 = [va for va in range(BASE, BASE + IMG_LEN, 4) if branch(va) and branch(va)[1] == 0x400CDD50]
check(cd50 == [0x400C8584, 0x400C9080], "F4 CDD50 callers census (2), both in id-1 context")
check(w(0x400C9068) == 0xE3A00001 and w(0x400C9074) == 0xE3A01001,
      "F5 second CDD50 caller passes (dispatcher(1), 1)")

# ================= string / layer (corroboration only) =================
def cstr(va):
    p = f(va); s = b""
    while RAW[p] != 0:
        s += bytes([RAW[p]]); p += 1
    return s.decode("ascii", "replace")
check("libnand" in cstr(0x40AF1FEB), "F6 libnand string at 0x40AF1FEB (%r)" % cstr(0x40AF1FEB)[:40])
check(cstr(0x40AF1AFD) == "nandWrite", "F7 nandWrite string at 0x40AF1AFD")

print()
print("%d checks, %d failure(s)" % (N[0], len(FAILS)))
if FAILS:
    print("RESULT: FAIL")
    sys.exit(1)
print("RESULT: PASS")
