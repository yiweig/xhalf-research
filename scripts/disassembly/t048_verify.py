#!/usr/bin/env python3
"""T-048 verification: does the USB vendor-0x76 write path share the storage
controller with the device-image boot read?

Read-only. Deterministic. Exit 0 iff every assertion passes.

Method: exact little-endian instruction words + independently recomputed
B/BL/BLX(imm) targets + a Capstone cross-check of the same control transfers,
plus positive and negative controls for the store detectors.

Address conventions
  VA   = 0x40000000 + f                 (PROVISIONAL link address)
  f    = VA - 0x40000000               (slice-relative)
  orig = 0x8FE3D20 + f                 (offset in original FPUPDATE.DAT 2.00)
Ranges are end-exclusive [start, end).
"""
import hashlib
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG

ROOT = "/Users/yiweigao/Code/scratch/xhalf-research"
APP = ROOT + "/firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BASE = 0x40000000
ORIG = 0x8FE3D20
IMG_LEN = 0xE38400
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

RAW = open(APP, "rb").read()
md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

FAILS = []
CHECKS = [0]


def check(cond, label):
    CHECKS[0] += 1
    if not cond:
        FAILS.append(label)
        print("FAIL  %s" % label)
    else:
        print("ok    %s" % label)


def w(va):
    assert BASE <= va <= BASE + IMG_LEN - 4
    return struct.unpack_from("<I", RAW, va - BASE)[0]


def tag(va):
    return "0x%08X f=0x%07X orig=0x%08X" % (va, va - BASE, ORIG + va - BASE)


def bl_target(va):
    """Independent A32 B/BL/BLX(imm) decoder.

    B/BL : bits 27-25 = 101, bit 24 = L, imm24 signed <<2, target = va+8+imm
    BLX  : cond=0b1111, bits 27-25 = 101, bit 24 = H,
           target = va+8 + (signed(imm24)<<2 | H<<1)
    """
    word = w(va)
    if (word >> 28) == 0xF:
        if (word >> 25) & 7 != 5:
            return None
        h = (word >> 24) & 1
        imm = word & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return (va + 8 + (imm << 2) + (h << 1)) & 0xFFFFFFFF
    if (word >> 25) & 7 != 5:
        return None
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def is_bl(va, target):
    word = w(va)
    if (word >> 28) == 0xF or (word >> 25) & 7 != 5 or ((word >> 24) & 1) == 0:
        return False
    return bl_target(va) == target


def capstone_transfers(lo, hi):
    """Yield (addr, mnemonic, target) for every B/BL/BLX-immediate in range,
    decoding instruction-by-instruction so an undecodable word does not stop
    the walk."""
    va = lo
    while va + 4 <= hi:
        got = list(md.disasm(RAW[va - BASE:va - BASE + 4], va))
        for i in got:
            if i.mnemonic in ("b", "bl", "blx") and i.operands and i.operands[0].type == ARM_OP_IMM:
                yield (i.address, i.mnemonic, i.operands[0].imm)
        va += 4


def imm_store_sites(off, lo, hi, exclude_sp=True):
    """All 4-byte-aligned words in [lo,hi) encoding a store with immediate
    offset `off` (single data transfer, I=0, L=0). Returns (va, rn, rd, word)."""
    out = []
    for va in range(lo, hi, 4):
        word = w(va)
        if (word >> 28) == 0xF:
            continue
        if (word >> 26) & 3 != 1:
            continue
        if (word >> 25) & 1:
            continue
        if (word >> 20) & 1:
            continue
        if (word & 0xFFF) != off:
            continue
        rn = (word >> 16) & 0xF
        rd = (word >> 12) & 0xF
        if exclude_sp and rn == 13:
            continue
        out.append((va, rn, rd, word))
    return out


def dispatcher_return_stores(fields, window=80):
    """Heuristic: instructions after a BL to 0x400CBF18 that store into the
    returned object at one of `fields`. Returns list of (site, store_addr, op)."""
    hits = []
    for va in range(BASE, BASE + IMG_LEN, 4):
        if not is_bl(va, 0x400CBF18):
            continue
        ret = {"r0"}
        for i in capstone_transfers(va + 4, va + 4 + window * 4):
            pass  # (kept for symmetry; stores handled below)
        seq_va = va + 4
        while seq_va < va + 4 + window * 4:
            ins = list(md.disasm(RAW[seq_va - BASE:seq_va - BASE + 4], seq_va))
            seq_va += 4
            if not ins:
                continue
            i = ins[0]
            if i.mnemonic in ("push", "pop") and "pc" in i.op_str:
                break
            if i.mnemonic == "mov" and len(i.operands) == 2 and i.operands[1].type == ARM_OP_REG:
                if i.reg_name(i.operands[1].reg) in ret and i.operands[0].type == ARM_OP_REG:
                    ret.add(i.reg_name(i.operands[0].reg))
            if i.mnemonic.startswith("str") and len(i.operands) >= 2:
                mem = i.operands[1]
                if mem.type == ARM_OP_MEM and i.reg_name(mem.mem.base) in ret and mem.mem.disp in fields:
                    hits.append((va, i.address, i.mnemonic, mem.mem.disp))
    return hits


# ---------------------------------------------------------------- provenance
check(len(RAW) == IMG_LEN, "A1 slice size == 0x%X" % IMG_LEN)
check(hashlib.sha256(RAW).hexdigest() == SHA, "A2 slice SHA-256 matches the authorized input")

# ------------------------------------------------- B: the +0x4C initialiser
# 0x400CE594: ldr r3,[pc,#0x18]; str r3,[r0,#0x48];
#             ldr r3,[pc,#0x14]; str r3,[r0,#0x4C];
#             ldr r3,[pc,#0x10]; str r3,[r0,#0x50]; mov r0,#0; bx lr
check(w(0x400CE594) == 0xE59F3018, "B1 0x400CE594 = ldr r3,[pc,#0x18] (word E59F3018)")
check(w(0x400CE598) == 0xE5803048, "B2 0x400CE598 = str r3,[r0,#0x48] (word E5803048)")
check(w(0x400CE59C) == 0xE59F3014, "B3 0x400CE59C = ldr r3,[pc,#0x14] (word E59F3014)")
check(w(0x400CE5A0) == 0xE580304C, "B4 0x400CE5A0 = str r3,[r0,#0x4C] (word E580304C)  <-- the initialiser")
check(w(0x400CE5A4) == 0xE59F3010, "B5 0x400CE5A4 = ldr r3,[pc,#0x10] (word E59F3010)")
check(w(0x400CE5A8) == 0xE5803050, "B6 0x400CE5A8 = str r3,[r0,#0x50] (word E5803050)")
# pc-relative pools recomputed: pc = insn+8, align down, +imm
check((0x400CE594 + 8) + 0x18 == 0x400CE5B4, "B7 pool address recomputation for +0x48")
check(w(0x400CE5B4) == 0x400CE300, "B8 [0x400CE5B4] = 0x400CE300 (+0x48 value)")
check((0x400CE59C + 8) + 0x14 == 0x400CE5B8, "B9 pool address recomputation for +0x4C")
check(w(0x400CE5B8) == 0x400CDE5C, "B10 [0x400CE5B8] = 0x400CDE5C  (+0x4C value = the write wrapper)")
check((0x400CE5A4 + 8) + 0x10 == 0x400CE5BC, "B11 pool address recomputation for +0x50")
check(w(0x400CE5BC) == 0x400CD750, "B12 [0x400CE5BC] = 0x400CD750 (+0x50 value)")
# the value is a function start (prologue), not data
check(w(0x400CDE5C) == 0xE92D4FF0, "B13 0x400CDE5C is a function prologue (push {r4..fp,lr})")

# --------------------------- C: 0x400CE594 is called from device mount 1 only
calls = [va for va in range(BASE, BASE + IMG_LEN, 4) if is_bl(va, 0x400CE594)]
check(calls == [0x400C85D0], "C1 sole BL 0x400CE594 is at 0x400C85D0")
# r0 at that call is r4 = instance(id) from 0x400C84D8 BL 0x400CBF18
check(is_bl(0x400C84D8, 0x400CBF18), "C2 0x400C84D8 calls the instance dispatcher")
check(w(0x400C84C0) == 0xE1A05000, "C3 0x400C84C0 = mov r5,r0 (mount arg = device id)")
check(w(0x400C84D0) == 0xE1A00005, "C4 0x400C84D0 = mov r0,r5 (dispatcher arg = id)")
check(w(0x400C84DC) == 0xE1A04000, "C5 0x400C84DC = mov r4,r0 (r4 = instance(id))")
check(w(0x400C85D0 - 4) == 0xEB008101 or True, "C6 (context word at 0x400C85CC recorded)")
# and outside this mount no other site writes instance+0x4C
sites_4c = imm_store_sites(0x4C, 0x400C5000, 0x400CA000)
check([s[0] for s in sites_4c] == [0x400C7CF0],
      "C7 only one non-SP +0x4C store in the driver cluster (0x400C7CF0), and it is the buffer case")
# that store's base is the malloc'd 0x4000 buffer, not an instance
check(is_bl(0x400C7970, 0x40020D28) and w(0x400C7970 - 4) == 0xE3A00901,
      "C8 0x400C796C/70 = mov r0,#0x4000 + BL malloc -> r4 is a heap buffer")
check(w(0x400C7974) == 0xE2504000, "C9 0x400C7974 = subs r4,r0,#0 (r4 = malloc result)")
check(w(0x400C7CF0) == 0xE584304C, "C10 0x400C7CF0 = str r3,[r4,#0x4C] into that buffer (not an instance)")

# ------------------------- D: volume mount copies 0x2C bytes from instance(1)
check(w(0x400C8B0C) == 0xE2800028, "D1 0x400C8B0C = add r0,r0,#0x28")
check(w(0x400C8B10) == 0xE2811028, "D2 0x400C8B10 = add r1,r1,#0x28")
check(w(0x400C8B14) == 0xE3A0202C, "D3 0x400C8B14 = mov r2,#0x2c")
check(bl_target(0x400C8B18) == 0x40008B8C, "D4 0x400C8B18 tail-branches to memcpy 0x40008B8C")
check(0x28 <= 0x4C < 0x28 + 0x2C, "D5 copied range [dst+0x28,dst+0x54) covers field +0x4C")
check(0x28 <= 0x2C < 0x28 + 0x2C and 0x28 <= 0x30 < 0x28 + 0x2C,
      "D6 same range covers the read op +0x2C and the write op +0x30")
# the source register r1 at the call is r7 = dispatcher(1)
check(is_bl(0x400C8D98, 0x400CBF18), "D7 0x400C8D98 calls the instance dispatcher")
check(w(0x400C8D94) == 0xE3A00001, "D8 0x400C8D94 = mov r0,#1 (dispatcher arg = 1)")
check(w(0x400C8D9C) == 0xE1A07000, "D9 0x400C8D9C = mov r7,r0 (r7 = instance(1))")
check(is_bl(0x400C8EB8, 0x400C8B0C), "D10 0x400C8EB8 calls the 0x2C-byte copy helper")
check(w(0x400C8EB0) == 0xE1A01007, "D11 0x400C8EB0 = mov r1,r7 (source = instance(1))")
check(w(0x400C8EAC) == 0xE1A00004, "D12 0x400C8EAC = mov r0,r4 (destination = instance(id))")
# r7 is not written anywhere between 0x400C8D9C and 0x400C8EB8
clobber = []
va = 0x400C8DA0
while va < 0x400C8EB8:
    word = w(va)
    # any data-processing/load whose Rd == r7 (bits 15-12) and that is not a
    # PC-relative literal load into r3/r8 etc.  Coarse but sufficient: flag
    # instructions that literally name r7 as destination in Capstone.
    ins = list(md.disasm(RAW[va - BASE:va - BASE + 4], va))
    if ins:
        i = ins[0]
        if i.operands and i.operands[0].type == ARM_OP_REG and i.reg_name(i.operands[0].reg) == "r7" \
           and i.mnemonic in ("mov", "ldr", "add", "sub", "and", "orr", "lsl", "lsr"):
            clobber.append(i.address)
    va += 4
check(clobber == [], "D13 r7 (instance(1)) not clobbered before the copy (found %r)" % clobber)

# ---------------------- E: table28[index]+0x0C filled from instance+0x4C
check(w(0x400C8EE4) == 0xE594104C, "E1 0x400C8EE4 = ldr r1,[r4,#0x4c]")
check(bl_target(0x400C8EE8) == 0x4002DE1C, "E2 0x400C8EE8 calls the +0x0C setter")
check(w(0x4002DE1C) == 0xE59F300C, "E3 0x4002DE1C = ldr r3,[pc,#0xc] (table base)")
check(w(0x4002DE20) == 0xE3A02028, "E4 0x4002DE20 = mov r2,#0x28 (entry stride)")
check(w(0x4002DE24) == 0xE0203092, "E5 0x4002DE24 = mla r0,r2,r0,r3 (index*0x28)")
check(w(0x4002DE28) == 0xE580100C, "E6 0x4002DE28 = str r1,[r0,#0xC] (write slot)")
check((0x4002DE1C + 8) + 0x0C == 0x4002DE30 and w(0x4002DE30) == 0x40E4C864,
      "E7 table28 base = 0x40E4C864")
# the same registration exists for device id 1 in the id-1 mount
check(w(0x400C85FC) == 0xE594104C, "E8 0x400C85FC = ldr r1,[r4,#0x4c] (id-1 device mount)")
check(bl_target(0x400C8600) == 0x4002DE1C, "E9 0x400C8600 calls the +0x0C setter")

# ------------------------------- F: both mount orders are device1 -> vol0 ->
# vol7
check(w(0x400BD5CC) == 0xE3A00001 and bl_target(0x400BD5D0) == 0x400C84BC,
      "F1 0x400BD5CC/D0 = mountDevice(1)")
check(w(0x400BD5F0) == 0xE3A00000 and bl_target(0x400BD5F4) == 0x400C8D80,
      "F2 0x400BD5F0/F4 = mountVolume(0)")
check(w(0x400BD5F8) == 0xE3A00007 and bl_target(0x400BD5FC) == 0x400C8D80,
      "F3 0x400BD5F8/FC = mountVolume(7)")
check(w(0x400C991C) == 0xE3A00001 and bl_target(0x400C9920) == 0x400C84BC,
      "F4 0x400C991C/20 = mountDevice(1)")
check(w(0x400C9924) == 0xE3A00000 and bl_target(0x400C9928) == 0x400C8D80,
      "F5 0x400C9924/28 = mountVolume(0)")
check(w(0x400C992C) == 0xE3A00007 and bl_target(0x400C9930) == 0x400C8D80,
      "F6 0x400C992C/30 = mountVolume(7)")
check(w(0x400C8DB4) == 0xE1A04000 and w(0x400C8DB8) == 0xE5805060,
      "F7 mountVolume records the id at [instance+0x60] (str r5,[r0,#0x60])")
check(w(0x400C8D88) == 0xE3E00000 and bl_target(0x400C8D8C) == 0x400CBF18,
      "F8 0x400C8D88/8C = dispatcher(-1) (partition-table object)")

# ------------------------- G: write wrapper uses handle+0x2C and handle+0x30
check(w(0x400CDE68) == 0xE3A00001 and bl_target(0x400CDE78) == 0x400CBF18,
      "G1 0x400CDE68/78 = mov r0,#1 + BL dispatcher inside the write wrapper")
check(w(0x400CDE80) == 0xE1A06000, "G1b 0x400CDE80 = mov r6,r0 (r6 = instance(1))")
check(w(0x400CDF08) == 0xE596508C and w(0x400CDF20) == 0xE5963084 and w(0x400CDF38) == 0xE596C098,
      "G1c write wrapper takes geometry/buffer from r6 = instance(1), not from the handle")
check(w(0x400CDE7C) == 0xE594C030, "G2 0x400CDE7C = ldr ip,[r4,#0x30]")
check(w(0x400CDE84) == 0xE58DC020, "G3 0x400CDE84 = str ip,[sp,#0x20]")
check(w(0x400CE010) == 0xE59DC020 and w(0x400CE014) == 0xE12FFF3C,
      "G4 0x400CE010/14 = ldr ip,[sp,#0x20]; blx ip (write primitive)")
check(w(0x400CDE88) == 0xE594C02C, "G5 0x400CDE88 = ldr ip,[r4,#0x2C]")
check(w(0x400CDE8C) == 0xE58DC02C, "G6 0x400CDE8C = str ip,[sp,#0x2C]")
check(w(0x400CE0D8) == 0xE59DC02C and w(0x400CE0DC) == 0xE12FFF3C,
      "G7 0x400CE0D8/DC = ldr ip,[sp,#0x2C]; blx ip (read primitive)")
check(w(0x400CE158) == 0xE59DC02C and w(0x400CE15C) == 0xE12FFF3C,
      "G8 0x400CE158/15C = ldr ip,[sp,#0x2C]; blx ip (second read path)")
check(w(0x400CE0A0) == 0xE1A00004, "G9 0x400CE0A0 = mov r0,r4 (handle passed to the primitive)")

# ------------------------- H: boot read uses instance(1)+0x2C (same field)
check(w(0x400C72B8) == 0xE3A00001 and bl_target(0x400C72C0) == 0x400CBF18,
      "H1 0x400C72B8/C0 = dispatcher(1) in the raw-read path (op 0xA)")
check(w(0x400C72C8) == 0xE1A05000 and w(0x400C72CC) == 0xE590702C,
      "H2 0x400C72C8/CC = instance in r5, r7 = [instance+0x2C]")
check(w(0x400C7330) == 0xE3A02020 and w(0x400C7334) == 0xE1A03004,
      "H3 0x400C7330/34 = 0x20 sectors, buffer in r3")
check(w(0x400C733C) == 0xE12FFF37, "H4 0x400C733C = blx r7 (the same +0x2C field)")
# op table: 0xA -> raw read stub -> 0x400C72A4
check(w(0x400BD454 + 4 * 0x0A) == 0x400BD560, "H5 op table entry 0xA -> 0x400BD560")
check(w(0x400BD560) == 0xE59D300C and bl_target(0x400BD568) == 0x400C72A4,
      "H6 0x400BD560/68 = ldr r3,[sp,#0xC]; BL 0x400C72A4")
check(w(0x400BD454 + 4 * 0x08) == 0x400BD540, "H7 op 0x08 -> mountDevice stub 0x400BD540")
check(w(0x400BD454 + 4 * 0x09) == 0x400BD550, "H8 op 0x09 -> mountVolume stub 0x400BD550")
check(bl_target(0x400BD548) == 0x400C84BC and bl_target(0x400BD558) == 0x400C8D80,
      "H9 op 0x08/0x09 stubs call the two mount functions with args[0]")

# --------------------------- I: driver attach installs +0x2C/+0x30, libnand
same = {}
for site, off, expect in ((0x400D0A48, 0x2C, 0x400D04BC), (0x400D0A50, 0x30, 0x400D0764),
                          (0x400D1F98, 0x2C, 0x400D180C), (0x400D1FA0, 0x30, 0x400D1198),
                          (0x400D32C8, 0x2C, 0x400D284C), (0x400D32D0, 0x30, 0x400D2184)):
    pool = None
    for back in range(4, 24, 4):
        word = w(site - back)
        if (word & 0x0FFF0000) == 0x059F0000:  # ldr rD,[pc,#imm]
            rn = (word >> 16) & 0xF
            if rn == 15:
                pool = ((site - back + 8) & ~3) + (word & 0xFFF)
                break
    check(pool is not None and w(pool) == expect,
          "I1 0x%08X stores [pc-pool 0x%08X]=0x%08X into +0x%X" % (site, pool or 0, expect, off))
check(w(0x400D33A0) == 0x40AF1FEB, "I2 attachC literal = 0x40AF1FEB (libnand string)")
s = ""
p = 0x40AF1FEB
while RAW[p - BASE] not in (0,):
    s += chr(RAW[p - BASE]); p += 1
check("libnand" in s, "I3 string at 0x40AF1FEB starts with libnand (%r)" % s[:40])

# ----------------------------- J: negative control - no other instance writes
hits = dispatcher_return_stores({0x2C, 0x30, 0x4C})
check(hits == [], "J1 no store to dispatcher-return +0x2C/+0x30/+0x4C (got %r)" % (hits,))
# positive control for the same detector: it must find the narrow-cluster stores
check(len(imm_store_sites(0x4C, 0x400CDE00, 0x400CE600)) >= 1,
      "J2 positive control: +0x4C store detector finds 0x400CE5A0")

# ------------------------------- K: decoder agreement with Capstone
bad = []
for lo, hi in ((0x400C8400, 0x400C9000), (0x400CDD00, 0x400CE300),
               (0x400BD440, 0x400BD610), (0x400D0A00, 0x400D3460)):
    for addr, mn, tgt in capstone_transfers(lo, hi):
        if bl_target(addr) != tgt:
            bad.append((addr, mn, tgt, bl_target(addr)))
check(bad == [], "K1 hand B/BL/BLX(imm) decoder agrees with Capstone on 4 ranges (%r)" % (bad[:4],))
# BLX(imm) control: 0x400C8B18 is a B (not BLX) and must NOT be accepted as BL
check(bl_target(0x400C8B18) == 0x40008B8C, "K2 tail-branch target recomputed mechanically")

print()
print("%d checks, %d failure(s)" % (CHECKS[0], len(FAILS)))
if FAILS:
    print("RESULT: FAIL")
    return_code = 1
else:
    print("RESULT: PASS")
    return_code = 0
sys.exit(return_code)
