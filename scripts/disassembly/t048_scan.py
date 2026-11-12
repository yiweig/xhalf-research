#!/usr/bin/env python3
"""T-048 read-only word/capstone scanner for the 2.00 main app slice.

VA  = 0x40000000 + f        (PROVISIONAL link address)
f   = VA - 0x40000000       (slice-relative)
orig= 0x8FE3D20 + f         (absolute offset in original FPUPDATE.DAT 2.00)

Subcommands
  storerange <imm> [lo hi]     scan for stores with immediate offset <imm>
  strreg     <imm> [lo hi]     scan for register-offset stores Rt,[Rn,Rm] then imm check is n/a
  dis        <lo> <hi>
  bl         <lo> <hi>         list B/BL/BLX(imm) with self-computed targets
  str        <lo> <hi>
  refs       <target> [lo hi]  words equal to target
  xref       <target> [lo hi]  ldr-literal sites resolving to target
  funcs      <lo> <hi>         prologues (push {...,lr})

Exit 0 on success, 2 on bad args. No writes.
"""
import hashlib
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC

ROOT = "/Users/yiweigao/Code/scratch/xhalf-research"
APP = ROOT + "/firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BASE = 0x40000000
ORIG = 0x8FE3D20
IMG_LEN = 0xE38400
EXPECT_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

DATA = open(APP, "rb").read()
assert len(DATA) == IMG_LEN, hex(len(DATA))
assert hashlib.sha256(DATA).hexdigest() == EXPECT_SHA

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

LO, HI = BASE, BASE + IMG_LEN


def w(va):
    if va < LO or va + 4 > HI:
        raise ValueError("word address outside slice: 0x%08X" % va)
    return struct.unpack_from("<I", DATA, va - BASE)[0]


def tag(va):
    off = va - BASE
    return "0x%08X f=0x%07X orig=0x%08X" % (va, off, ORIG + off)


def line(i):
    return "%s %s %-8s %s" % (tag(i.address), DATA[i.address - BASE:i.address - BASE + 4].hex(),
                              i.mnemonic, i.op_str)


def dis(lo, hi):
    for i in md.disasm(DATA[lo - BASE:hi - BASE], lo):
        print(line(i))


def iter_insns(lo, hi):
    """Decode 4-byte aligned A32 words in [lo,hi), continuing past undecodable
    words (capstone's disasm() stops at the first error)."""
    va = lo
    while va + 4 <= hi:
        got = False
        for i in md.disasm(DATA[va - BASE:va - BASE + 4], va):
            got = True
            yield i
        if not got:
            yield None
        va += 4


# ---- independent B/BL/BLX(imm) decoder (checks capstone) -------------------
def bl_target(va):
    """Return (kind, target) for an A32 B/BL/BLX-immediate, else None.

    A32 encoding, cond != 0xF:
      bits 27-25 = 101
      bit 24 = L (1 = BL)
      bits 23-0 signed imm24, value = sign_extend(imm24)<<2, target = va+8+value
    BLX(imm) = cond 0b1111, bits 27-25=101, bit 24=H, imm24; target = va+8+
      (sign_extend(imm24)<<2 | H<<1). Caller must align-check.
    """
    word = w(va)
    cond = word >> 28 if True else 0
    if cond == 0xF:
        if (word >> 25) & 7 != 5:
            return None
        h = (word >> 24) & 1
        imm = word & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return ("BLX", (va + 8 + (imm << 2) + (h << 1)) & 0xFFFFFFFF)
    if (word >> 25) & 7 != 5:
        return None
    link = (word >> 24) & 1
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return ("BL" if link else "B", (va + 8 + (imm << 2)) & 0xFFFFFFFF)


def bl(lo, hi):
    va = lo
    while va < hi:
        r = bl_target(va)
        if r:
            kind, tgt = r
            inside = LO <= tgt < HI
            print("%s %s -> 0x%08X %s" % (tag(va), kind, tgt, "" if inside else "(OUTSIDE SLICE)"))
        va += 4
    # cross-check with capstone on same range
    diff = 0
    for i in md.disasm(DATA[lo - BASE:hi - BASE], lo):
        if i.mnemonic in ("b", "bl", "blx") and i.operands and i.operands[0].type == ARM_OP_IMM:
            r = bl_target(i.address)
            if not r:
                diff += 1
                print("  DISAGREE capstone=%s %s at %s" % (i.mnemonic, i.op_str, tag(i.address)))
            elif r[1] != i.operands[0].imm:
                diff += 1
                print("  DISAGREE target %s capstone=0x%08X hand=0x%08X" %
                      (tag(i.address), i.operands[0].imm, r[1]))
    print("# decoder cross-check disagreements: %d" % diff)


def storerange(imm, lo=None, hi=None):
    """Scan 4-byte-aligned words for ARM stores with immediate offset == imm.

    Masks a single-data-transfer store: bits 27-26 = 01, bit 20 (L) = 0,
    bit 25 (I) = 0, bits 11-0 = imm. Reports P/U/B/W so pre/post and byte
    forms are visible. Words with cond=0xF are skipped (unconditional space).
    """
    lo = lo or LO
    hi = hi or HI
    n = 0
    for f in range((lo - BASE) & ~3, hi - BASE, 4):
        va = BASE + f
        word = w(va)
        if (word >> 28) == 0xF:
            continue
        if (word >> 26) & 3 != 1:
            continue
        if (word >> 25) & 1:
            continue
        if (word >> 20) & 1:
            continue
        if (word & 0xFFF) != imm:
            continue
        rn = (word >> 16) & 0xF
        rd = (word >> 12) & 0xF
        p = (word >> 24) & 1
        u = (word >> 23) & 1
        b = (word >> 22) & 1
        wb = (word >> 21) & 1
        n += 1
        print("%s word=%08X  str%s r%d,[r%d,#%s0x%X]  P=%d U=%d W=%d" %
              (tag(va), word, "b" if b else "", rd, rn, "" if u else "-", imm, p, u, wb))
    print("# %d store(s) with imm offset 0x%X in [0x%08X,0x%08X)" % (n, imm, lo, hi))


def strs(lo, hi):
    cur = []
    start = None
    for f in range(lo - BASE, hi - BASE):
        c = DATA[f]
        if 0x20 <= c <= 0x7E:
            if not cur:
                start = f
            cur.append(chr(c))
        else:
            if len(cur) >= 4:
                print("0x%08X f=0x%07X orig=0x%08X %r" % (BASE + start, start, ORIG + start, "".join(cur)))
            cur = []


def refs(target, lo=None, hi=None):
    lo = lo or LO
    hi = hi or HI
    n = 0
    for f in range((lo - BASE) & ~3, hi - BASE, 4):
        if struct.unpack_from("<I", DATA, f)[0] == target:
            n += 1
            print(tag(BASE + f))
    print("# %d word(s) == 0x%08X in [0x%08X,0x%08X)" % (n, target, lo, hi))


def xref(target, lo=None, hi=None):
    lo = lo or LO
    hi = hi or HI
    n = 0
    for i in md.disasm(DATA[lo - BASE:hi - BASE], lo):
        if i.mnemonic in ("ldr", "ldrb") and len(i.operands) == 2:
            if i.operands[1].type == ARM_OP_MEM and i.operands[1].mem.base == ARM_REG_PC:
                # capstone resolves pc-relative literal into op_str; recompute
                pass
        if i.mnemonic in ("ldr", "ldrb") and "[pc" in i.op_str:
            # recompute: pc = addr+8, aligned down to 4
            wd = w(i.address)
            imm12 = wd & 0xFFF
            up = (wd >> 23) & 1
            base = (i.address + 8) & ~3
            tgt = base + imm12 if up else base - imm12
            if tgt == target:
                n += 1
                print("%s %s %s -> 0x%08X" % (tag(i.address), i.mnemonic, i.op_str, tgt))
    print("# %d ldr-literal xref(s) to 0x%08X in [0x%08X,0x%08X)" % (n, target, lo, hi))


def funcs(lo, hi):
    for i in iter_insns(lo, hi):
        if i is not None and i.mnemonic == "push" and "lr" in i.op_str:
            print("%s %s" % (tag(i.address), i.op_str))


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    hx = lambda s: int(s, 16)
    if cmd == "dis":
        dis(hx(argv[2]), hx(argv[3]))
    elif cmd == "bl":
        bl(hx(argv[2]), hx(argv[3]))
    elif cmd == "storerange":
        imm = hx(argv[2])
        lo = hx(argv[3]) if len(argv) > 3 else None
        hi = hx(argv[4]) if len(argv) > 4 else None
        storerange(imm, lo, hi)
    elif cmd == "strs":
        strs(hx(argv[2]), hx(argv[3]))
    elif cmd == "refs":
        refs(hx(argv[2]), hx(argv[3]) if len(argv) > 3 else None,
             hx(argv[4]) if len(argv) > 4 else None)
    elif cmd == "xref":
        xref(hx(argv[2]), hx(argv[3]) if len(argv) > 3 else None,
             hx(argv[4]) if len(argv) > 4 else None)
    elif cmd == "funcs":
        funcs(hx(argv[2]), hx(argv[3]))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
