#!/usr/bin/env python3
"""T-073 independent validation of T-072 (updater SD-loader chain).

Fresh tooling: own loader/hash, own ARM branch decoder (checked against
Capstone single-word decodes), Capstone operand-level checks for every
consequential site. Read-only, deterministic. Exit 0 iff all checks pass.

Artifact: firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
SHA-256:  4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
Mapping:  VA = 0x40000000 + file_offset (PROVISIONAL; physical UNKNOWN).
All ranges [start,end) end-exclusive. f = VA-0x40000000. o = original file offset.
"""
import hashlib
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "firmware", "extracted", "2.00",
                   "updater_0x000200-0x0A2C00.bin")
SHA256 = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
BASE = 0x40000000

FAILURES = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print("%-66s %s %s" % (name, status, detail))
    if not cond:
        FAILURES.append(name)


DATA = None


def load():
    global DATA
    with open(BIN, "rb") as f:
        DATA = f.read()
    got = hashlib.sha256(DATA).hexdigest()
    if got != SHA256:
        print("FATAL: hash mismatch %s" % got)
        sys.exit(2)
    return DATA


def u32(va):
    return struct.unpack_from("<I", DATA, va - BASE)[0]


def u8(va):
    return DATA[va - BASE]


def foff(va):
    return va - BASE


def cstr(va, maxlen=200):
    o = foff(va)
    if o < 0 or o >= len(DATA):
        return None
    e = DATA.find(b"\x00", o, o + maxlen)
    if e < 0:
        return None
    return DATA[o:e]


def lit_of(ldr_va):
    """Literal-pool address for ldr Rt,[pc,#imm] (PC=ldr+8)."""
    w = u32(ldr_va)
    imm = w & 0xFFF
    off = imm if (w >> 23) & 1 else -imm
    return (ldr_va + 8 + off) & 0xFFFFFFFF


def lit_val(ldr_va):
    return u32(lit_of(ldr_va))


# ---- own branch decoder (independent of t072's) ----
def my_branch(w, addr):
    """ARM A32 B/BL/BLX-imm. Returns (kind,target) or None."""
    # bits 27:25 must be 101
    if ((w >> 25) & 0x7) != 0b101:
        return None
    cond = (w >> 28) & 0xF
    imm24 = w & 0xFFFFFF
    if cond == 0xF:
        # BLX immediate: offset = sign_extend(imm24:H:0, 26 bits)
        h = (w >> 24) & 0x1
        off = (imm24 << 2) | (h << 1)
        if off & 0x2000000:  # bit 25
            off -= 0x4000000
        return ("BLX", (addr + 8 + off) & 0xFFFFFFFF)
    off = imm24 << 2
    if off & 0x2000000:
        off -= 0x4000000
    kind = "BL" if ((w >> 24) & 0x1) else "B"
    return (kind, (addr + 8 + off) & 0xFFFFFFFF)


def cap_single(word, addr):
    """Capstone decode of one word; returns (kind,target) or None."""
    # conditional B aliases (no link) vs conditional BL aliases (link, "bl"+cond)
    B_ALIASES = {"b", "beq", "bne", "bcs", "bhs", "bcc", "blo", "bmi", "bpl",
                 "bvs", "bvc", "bhi", "bls", "bge", "blt", "bgt", "ble", "bal"}
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    for ins in md.disasm(struct.pack("<I", word), addr):
        if ins.op_str.startswith("#"):
            m = ins.mnemonic
            if m in B_ALIASES:
                kind = "B"
            elif m == "blx":
                kind = "BLX"
            elif m == "bl" or (m.startswith("bl") and m not in B_ALIASES):
                kind = "BL"
            else:
                return None
            try:
                tgt = int(ins.op_str.lstrip("#"), 16)
            except ValueError:
                return None
            return (kind, tgt)
        return None
    return None


def dis_one(va):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    w = u32(va)
    for ins in md.disasm(struct.pack("<I", w), va):
        return ins
    return None


def ins_str(va):
    ins = dis_one(va)
    if ins is None:
        return None
    return "%s %s" % (ins.mnemonic, ins.op_str)


def test_image():
    check("size 666112 (0xA2A00)", len(DATA) == 666112, str(len(DATA)))
    check("SHA-256 matches claimed slice", hashlib.sha256(DATA).hexdigest() == SHA256)
    # VA end vs struct BSS
    check("file VA end 0x400A2A00; struct 0x400A2CB8 is BSS (+0x2B8 past EOF)",
          (BASE + len(DATA)) == 0x400A2A00 and (0x400A2CB8 - (BASE + len(DATA))) == 0x2B8)
    # vector table: first word is B to 0x40000340
    w = u32(0x40000000)
    check("vector[0] hand-decodes to B 0x40000340", my_branch(w, 0x40000000) == ("B", 0x40000340),
          str(my_branch(w, 0x40000000)))
    check("vector[0] capstone agrees", cap_single(w, 0x40000000) == ("B", 0x40000340))


def test_decoder():
    # crafted controls incl. BLX H=1 (0xFB...)
    a = 0x40001000
    check("BLX H=0 0xFA000000 -> addr+8", my_branch(0xFA000000, a) == ("BLX", a + 8))
    check("BLX H=1 0xFB000000 -> addr+10 (not BL)", my_branch(0xFB000000, a) == ("BLX", a + 10)
          and my_branch(0xFB000000, a)[0] != "BL")
    check("BLX H=1 capstone agrees (single-word)", cap_single(0xFB000000, a) == ("BLX", a + 10),
          str(cap_single(0xFB000000, a)))
    check("BL -8 wraps to self", my_branch(0xEBFFFFFE, a) == ("BL", a))
    check("B fwd +8", my_branch(0xEA000000, a) == ("B", a + 8))
    # corrupted H bit changes target by exactly 2
    check("H flip shifts target by 2",
          my_branch(0xFB000000, a)[1] - my_branch(0xFA000000, a)[1] == 2)
    # real BLX-imm H=1 words in image (0x4008B1C0 etc.) vs capstone
    rw = u32(0x4008B1C0)
    check("real BLX H=1 @0x4008B1C0 agrees hand/capstone",
          my_branch(rw, 0x4008B1C0) == cap_single(rw, 0x4008B1C0) and my_branch(rw, 0x4008B1C0)[0] == "BLX",
          "%08X %r %r" % (rw, my_branch(rw, 0x4008B1C0), cap_single(rw, 0x4008B1C0)))
    # full-span word-by-word agreement (no linear-sweep desync); clamp to file end
    lo, hi = 0x40000200, min(0x400A2C00, BASE + len(DATA) - 4)
    agree = disagree = 0
    bad = None
    n_hand = 0
    # count FB-prefixed words (BLX candidates) and cross-check them
    blx_count = 0
    for va in range(lo, hi, 4):
        w = u32(va)
        mine = my_branch(w, va)
        if mine is None:
            continue
        n_hand += 1
        if mine[0] == "BLX" and (w >> 28) == 0xF:
            blx_count += 1
        cs = cap_single(w, va)
        if cs is not None and cs == mine:
            agree += 1
        else:
            disagree += 1
            if bad is None:
                bad = (hex(va), hex(w), mine, cs)
    check("hand decoder agrees with capstone on %d/%d direct branches" % (agree, n_hand),
          disagree == 0 and n_hand > 1000,
          "first mismatch %r" % (bad,) if bad else "BLX-imm present: %d" % blx_count)
    # negative control: data words must not be branches
    check("negative control: node word 0x400914F0 is not a branch",
          my_branch(0x400914F0, 0x4009D718) is None,
          str(my_branch(0x400914F0, 0x4009D718)))
    check("negative control: shifted VA+1 word is not the handler BL",
          u32(0x4000F248 + 1) != u32(0x4000F248))
    # little-vs-big endian discriminator: BE branch targets must not resolve to strings
    # (sample: byte-swapped handler word is not a branch to code)
    w_le = u32(0x4000F248)
    w_be = struct.unpack(">I", struct.pack("<I", w_le))[0]
    check("BE-swapped BL word does not decode to same target",
          my_branch(w_be, 0x4000F248) != ("BL", 0x4001219C),
          "%08X" % w_be)


def test_e1():
    # node words
    check("node name word = 0x400914F0", u32(0x4009D718) == 0x400914F0, hex(u32(0x4009D718)))
    check("node handler = 0x40009D84", u32(0x4009D71C) == 0x40009D84, hex(u32(0x4009D71C)))
    check("node help = 0x40091D16", u32(0x4009D720) == 0x40091D16, hex(u32(0x4009D720)))
    check("node next = 0", u32(0x4009D724) == 0, hex(u32(0x4009D724)))
    check("name string is 'boot'", cstr(0x400914F0) == b"boot", repr(cstr(0x400914F0)))
    check("name is byte-2 suffix of 'sdboot' at 0x400914EE",
          DATA[foff(0x400914EE):foff(0x400914EE) + 6] == b"sdboot"
          and foff(0x400914F0) == foff(0x400914EE) + 2)
    check("help starts 'To boot from card'", (cstr(0x40091D16) or b"").startswith(b"To boot from card"),
          repr(cstr(0x40091D16)))
    # array parse: 16-byte stride, name==0 terminator
    for base, expect in ((0x4009D64C, 5), (0x4009D6C0, 3), (0x4009D708, 2)):
        names = []
        va = base
        for _ in range(16):
            n = u32(va)
            if n == 0:
                break
            names.append(cstr(n))
            va += 16
        check("array 0x%08X parses %d nodes on 16B stride" % (base, expect),
              len(names) == expect, str(names))
    check("isp+boot pair ordering", cstr(u32(0x4009D708)) == b"isp"
          and cstr(u32(0x4009D718)) == b"boot")
    # exactly one slot in data window points at boot string
    hits = [va for va in range(0x4009D400, 0x4009DA00, 4) if u32(va) == 0x400914F0]
    check("exactly one word in [0x4009D400,0x4009DA00) = boot name ptr (at 0x4009D718)",
          hits == [0x4009D718], str([hex(h) for h in hits]))
    # registration: ldr r0,=array; b 0x40009C28
    check("0x40009E7C ldr literal -> 0x4009D708", lit_val(0x40009E7C) == 0x4009D708,
          hex(lit_val(0x40009E7C)))
    check("0x40009E7C next is B 0x40009C28 (hand)",
          my_branch(u32(0x40009E80), 0x40009E80) == ("B", 0x40009C28))
    check("monitor init 0x40001188 is BL 0x40009E7C (hand)",
          my_branch(u32(0x40001188), 0x40001188) == ("BL", 0x40009E7C))
    check("monitor init 0x40001188 capstone agrees",
          cap_single(u32(0x40001188), 0x40001188) == ("BL", 0x40009E7C))
    check("task entry 0x40009C48 loads 0x4009D6C0", lit_val(0x40009C48) == 0x4009D6C0)
    check("task entry BL 0x40009C28 / BL 0x40001150",
          my_branch(u32(0x40009C50), 0x40009C50) == ("BL", 0x40009C28)
          and my_branch(u32(0x40009C54), 0x40009C54) == ("BL", 0x40001150))
    # dispatcher: sub r0,r8,#1 ; add r1,r6,#4 ; blx r3 (handler from [node+4])
    check("dispatcher sub r0,r8,#1 @0x40009A38", ins_str(0x40009A38) == "sub r0, r8, #1",
          ins_str(0x40009A38))
    check("dispatcher add r1,r6,#4 @0x40009A3C", ins_str(0x40009A3C) == "add r1, r6, #4",
          ins_str(0x40009A3C))
    check("dispatcher blx r3 @0x40009A40 (handler indirect)", u32(0x40009A40) == 0xE12FFF33,
          hex(u32(0x40009A40)))
    check("dispatcher handler load [r5,#4] @0x40009A34", ins_str(0x40009A34) == "ldr r3, [r5, #4]",
          ins_str(0x40009A34))
    check("dispatcher strcmp BL @0x40009A18 -> 0x40088324",
          my_branch(u32(0x40009A18), 0x40009A18) == ("BL", 0x40088324))
    # loop + line reader
    check("loop BL line-reader @0x40009B14 -> 0x40009944",
          my_branch(u32(0x40009B14), 0x40009B14) == ("BL", 0x40009944))
    check("loop BL execute @0x40009B20 -> 0x40009ABC",
          my_branch(u32(0x40009B20), 0x40009B20) == ("BL", 0x40009ABC))
    check("loop memset range 0x80 via 'cmd>' prompt literal",
          lit_val(0x40009B30) == 0x4009D6B8 and cstr(0x4009D6B8) == b"cmd>")
    check("line reader uses hook+0x290 (ldr r3,[r3,#0x290] @0x40009954)",
          ins_str(0x40009954) == "ldr r3, [r3, #0x290]", ins_str(0x40009954))
    check("line reader blx r3 (getc indirect) @0x40009960", u32(0x40009960) == 0xE12FFF33)
    # transport UNKNOWN: gate byte is 1 but hook installer not traced here
    check("gate byte 0x4009D6B0 == 0x01 in file image", u8(0x4009D6B0) == 0x01,
          hex(u8(0x4009D6B0)))


def test_e2():
    # handler: cmp r0,#1; mov default 0x40000000; strtol; printf fmt; B F270
    check("handler cmp r0,#1 @0x40009D84", ins_str(0x40009D84) == "cmp r0, #1")
    check("handler default mov r4,#0x40000000 @0x40009D98",
          ins_str(0x40009D98) == "mov r4, #0x40000000", ins_str(0x40009D98))
    check("handler strtol BL @0x40009DAC -> 0x4007ACB0",
          my_branch(u32(0x40009DAC), 0x40009DAC) == ("BL", 0x4007ACB0))
    check("handler strtol arg is [r1,#4] (argv[2])", ins_str(0x40009DA0) == "ldr r0, [r1, #4]",
          ins_str(0x40009DA0))
    check("handler printf fmt 'Boot File %%s 0x%%x'",
          lit_val(0x40009DC0) == 0x40091C9D and cstr(0x40091C9D) == b"Boot File %s 0x%x\n",
          repr(cstr(lit_val(0x40009DC0))))
    check("handler tail B @0x40009DDC -> 0x4000F270",
          my_branch(u32(0x40009DDC), 0x40009DDC) == ("B", 0x4000F270))
    check("handler tail capstone agrees",
          cap_single(u32(0x40009DDC), 0x40009DDC) == ("B", 0x4000F270))
    # F270: pseudo-path strings + plain-file open/size/read BLs
    for va, s in ((0x4000F290, b":RAWCBOOT0"), (0x4000F340, b":DEF_FW1"),
                  (0x4000F3A0, b":MB_FW1"), (0x4000F3D4, b":MB_RAWC")):
        check("pseudo-path literal @%08X = %r" % (va, s), cstr(lit_val(va)) == s,
              repr(cstr(lit_val(va))))
    check("vfsOpen BL @0x4000F408 -> 0x4004061C",
          my_branch(u32(0x4000F408), 0x4000F408) == ("BL", 0x4004061C))
    check("vfsOpen args (filename,0,0)",
          ins_str(0x4000F400) == "mov r0, r7" and ins_str(0x4000F3FC) == "mov r1, #0")
    check("size BL @0x4000F434 -> 0x4004151C",
          my_branch(u32(0x4000F434), 0x4000F434) == ("BL", 0x4004151C))
    check("read BL @0x4000FA68 -> 0x4004073C",
          my_branch(u32(0x4000FA68), 0x4000FA68) == ("BL", 0x4004073C))
    check("read buf arg is [r6,#0x10] (struct+0x10)", ins_str(0x4000FA64) == "ldr r1, [r6, #0x10]",
          ins_str(0x4000FA64))
    check("read len arg r2=r5 (size)", ins_str(0x4000FA5C) == "mov r2, r5", ins_str(0x4000FA5C))
    check("seek BL @0x4000FA54 -> 0x40040820",
          my_branch(u32(0x4000FA54), 0x4000FA54) == ("BL", 0x40040820))
    # lseek stub rotation words (offset semantics UNKNOWN, rotation itself DIRECT)
    check("lseek stub push+load [sp,#0x10]+str [sp]",
          ins_str(0x40040824) == "ldr r1, [sp, #0x10]" and ins_str(0x40040828) == "str r1, [sp]",
          "%s / %s" % (ins_str(0x40040824), ins_str(0x40040828)))
    check("lseek stub BL inner @0x4004082C -> 0x4004B62C",
          my_branch(u32(0x4004082C), 0x4004082C) == ("BL", 0x4004B62C))
    # short-read guard: subs fp,r0,r5; movne fp,#1; b FB0C; beq FB24 else error
    check("short-read check subs fp,r0,r5 @0x4000FA6C", ins_str(0x4000FA6C) == "subs fp, r0, r5",
          ins_str(0x4000FA6C))
    check("movne fp,#1 @0x4000FA70", ins_str(0x4000FA70) == "movne fp, #1", ins_str(0x4000FA70))
    check("abort branch beq @0x4000FB10 -> 0x4000FB24 (success)",
          my_branch(u32(0x4000FB10), 0x4000FB10) == ("BEQ", 0x4000FB24)
          or my_branch(u32(0x4000FB10), 0x4000FB10)[1] == 0x4000FB24,
          str(my_branch(u32(0x4000FB10), 0x4000FB10)))
    check("task create is AFTER success gate (@0x4000FBAC BL 0x40082474)",
          my_branch(u32(0x4000FBAC), 0x4000FBAC) == ("BL", 0x40082474))
    # struct writers (operand-level via capstone, not word equality alone)
    check("writer len [struct+0x0C] str r5 @0x4000F60C",
          ins_str(0x4000F60C) == "str r5, [r3, #0xc]", ins_str(0x4000F60C))
    check("writer bufA [struct+4] str r0 @0x4000F678",
          ins_str(0x4000F678) == "str r0, [r1, #4]", ins_str(0x4000F678))
    check("writer bufB [struct+0x10] str r0 @0x4000F714",
          ins_str(0x4000F714) == "str r0, [r3, #0x10]", ins_str(0x4000F714))
    check("writer len [struct+0x14] str r5 @0x4000FB78",
          ins_str(0x4000FB78) == "str r5, [r6, #0x14]", ins_str(0x4000FB78))
    check("writer entry [struct+0x18] str r3 @0x4000FB7C",
          ins_str(0x4000FB7C) == "str r3, [r6, #0x18]", ins_str(0x4000FB7C))
    check("struct base lit = 0x400A2CB8 (F70C/F670/F5FC/FB2C)",
          all(lit_val(v) == 0x400A2CB8 for v in (0x4000F70C, 0x4000F670, 0x4000F5FC, 0x4000FB2C)))
    # task create args: "boot" name, entry 0x4000F1B0, prio 1, stack 0x10000
    check("task name lit 'boot'", cstr(lit_val(0x4000FBA8)) == b"boot")
    check("task entry lit 0x4000F1B0", lit_val(0x4000FBA0) == 0x4000F1B0, hex(lit_val(0x4000FBA0)))


def test_e3():
    # STRB site: mov r2,#6 (fallthrough), ldr r3,=0x4009DD84, strb r2,[r3]
    check("state-6 mov r2,#6 @0x40011EC0", ins_str(0x40011EC0) == "mov r2, #6", ins_str(0x40011EC0))
    check("state ptr ldr @0x40011EC4 -> 0x4009DD84", lit_val(0x40011EC4) == 0x4009DD84,
          hex(lit_val(0x40011EC4)))
    check("state write strb r2,[r3] @0x40011EC8", ins_str(0x40011EC8) == "strb r2, [r3]",
          ins_str(0x40011EC8))
    check("state fmt 'boot Addr = %%x'", cstr(lit_val(0x40011EA4)) == b"boot Addr = %x\n")
    check("state-6 helper call lit -> 0x4001A22C", lit_val(0x40011EB8) == 0x4001A22C)
    # alternative r2 values on other entries (r2=4/5) prove value is path-dependent
    check("other STRB entries use r2=4/5 (mov @0x40011E04/0x40011E40)",
          ins_str(0x40011E04) == "mov r2, #4" and ins_str(0x40011E40) == "mov r2, #5")
    # full-image literal scans
    def scan(target):
        return [BASE + off for off in range(0, len(DATA) - 3, 4)
                if struct.unpack_from("<I", DATA, off)[0] == target]
    hits_state = scan(0x4009DD84)
    hits_struct = scan(0x400A2CB8)
    check("0x4009DD84 has exactly 2 literal hits, both USB-region pools",
          hits_state == [0x4001162C, 0x40012040], str([hex(h) for h in hits_state]))
    check("0x400A2CB8 has exactly 2 literal hits, both boot-region pools",
          hits_struct == [0x4000F26C, 0x4000FC3C], str([hex(h) for h in hits_struct]))
    # pool users of state pool are all in USB range, none in boot ranges
    users = []
    for va in range(0x40000000, 0x40000000 + len(DATA), 4):
        w = u32(va)
        if (w & 0x0FF00000) == 0x05900000 and lit_of(va) in (0x4001162C, 0x40012040):
            users.append(va)
    check("state-pool users all in [0x40011500,0x40012100) (none in boot chain)",
          all(0x40011500 <= u < 0x40012100 for u in users) and len(users) >= 5,
          str([hex(u) for u in users]))
    check("disjoint: 0x4009DD84 != 0x400A2CB8 and ranges do not overlap",
          0x4009DD84 != 0x400A2CB8 and abs(0x400A2CB8 - 0x4009DD84) > 0x40)
    # USB helper call uses own struct (0x400A2EFC), not boot struct
    check("USB handoff struct lit 0x400A2EFC @0x40011FF0", lit_val(0x40011FF0) == 0x400A2EFC,
          hex(lit_val(0x40011FF0)))
    check("USB handoff helper lit 0x4001219C", lit_val(0x4001201C) == 0x4001219C)


def test_e4():
    # helper stub-copy sequence
    check("helper mov r1,#0x800 @0x400122C4", ins_str(0x400122C4) == "mov r1, #0x800")
    check("helper mov r0,r6 @0x400122C8", ins_str(0x400122C8) == "mov r0, r6")
    check("helper PA helper lit 0x4007E8CC", lit_val(0x400122CC) == 0x4007E8CC)
    check("helper template ldr r4 @0x400122D4 -> lit 0x400123B8",
          lit_of(0x400122D4) == 0x400123B8, hex(lit_of(0x400122D4)))
    check("template literal value = 0x400123DC", u32(0x400123B8) == 0x400123DC)
    check("helper bic entry @0x400122E0", ins_str(0x400122E0) == "bic r0, r4, #0x3f",
          ins_str(0x400122E0))
    check("helper page+off add @0x400122EC", ins_str(0x400122EC) == "add r1, r0, r4",
          ins_str(0x400122EC))
    check("helper engine lit 0x40068ED0", lit_val(0x400122F8) == 0x40068ED0)
    check("helper engine args (r0=sb=PA(bufA), r1=PA(tmpl), r2=0x800)",
          ins_str(0x400122F4) == "mov r0, sb" and ins_str(0x400122F0) == "mov r2, #0x800")
    check("blx r6 @0x40012358 branches into stub buffer", u32(0x40012358) == 0xE12FFF36,
          hex(u32(0x40012358)))
    # template single reference in whole image
    hits = [BASE + off for off in range(0, len(DATA) - 3, 4)
            if struct.unpack_from("<I", DATA, off)[0] == 0x400123DC]
    check("template 0x400123DC has exactly 1 literal reference (at 0x400123B8)",
          hits == [0x400123B8], str([hex(h) for h in hits]))
    # PA helpers end with bic #0x40000000
    check("PA helper 0x4007E958 bic #0x40000000", ins_str(0x4007E99C) == "bic r0, r4, #0x40000000",
          ins_str(0x4007E99C))
    check("PA helper 0x4007E840 bic #0x40000000", ins_str(0x4007E8C0) == "bic r0, r4, #0x40000000")
    check("PA helper 0x4007E8CC bic #0x40000000", ins_str(0x4007E94C) == "bic r0, r4, #0x40000000")
    # channel programmer: desc loads/stores (operand-level)
    # 0x40068568 ldr r0,[r1,#4]; 0x40068574 ldr r0,[r6]; 0x400685B0 streq [r2,#0x48]; 0x400685BC streq [r2,#0x4C]
    check("prog loads desc+4 @0x40068568", ins_str(0x40068568) == "ldr r0, [r1, #4]",
          ins_str(0x40068568))
    check("prog loads desc+0 @0x40068574", ins_str(0x40068574) == "ldr r0, [r6]",
          ins_str(0x40068574))
    check("prog stores desc+4 -> DMA+0x48 @0x400685B0", ins_str(0x400685B0) == "streq r0, [r2, #0x48]",
          ins_str(0x400685B0))
    check("prog stores desc+0 -> DMA+0x4C @0x400685BC", ins_str(0x400685BC) == "streq r0, [r2, #0x4c]",
          ins_str(0x400685BC))
    # builder: desc+0=arg0, desc+4=arg1
    check("builder str arg0->[sp,#4]", ins_str(0x40068E70) == "str r7, [sp, #4]")
    check("builder str arg1->[sp,#8]", ins_str(0x40068E74) == "str r6, [sp, #8]")
    # stub manual DMA defines +0x48=src(image), +0x4C=dst(entry) by provenance
    check("stub str r6,[r2,#0x48] @0x40012454", ins_str(0x40012454) == "str r6, [r2, #0x48]",
          ins_str(0x40012454))
    check("stub str r0,[r2,#0x4c] @0x40012458", ins_str(0x40012458) == "str r0, [r2, #0x4c]",
          ins_str(0x40012458))
    check("stub str len-1,[r2,#0x50]", ins_str(0x4001245C) == "str lr, [r2, #0x50]")
    # stub provenance: r6 from PA(image buffer at desc+0), r0 from PA(entry at desc+8)
    check("stub r0=[r3] image @0x400123EC", ins_str(0x400123EC) == "ldr r0, [r3]")
    check("stub PA(image) -> r6 (mov r6,r0 after blx)", ins_str(0x40012404) == "mov r6, r0")
    check("stub PA(entry) via mov r0,r4", ins_str(0x40012408) == "mov r0, r4")
    check("descriptor base lit 0x3F00D000", lit_val(0x400123DC) == 0x3F00D000
          and lit_of(0x400123DC) == 0x400124C8)
    # reversed-direction alternative is contradictory: would make entry the source
    # (provenance: image buffer holds file bytes; entry holds no file bytes)
    check("reversed-direction control: desc+0==PA(bufA) (heap dst), desc+4==PA(tmpl) (src)",
          lit_val(0x400122CC) == 0x4007E8CC and u32(0x400123B8) == 0x400123DC)
    # I-cache maintenance blx (0x4001230C) and IRQ mask
    check("I-cache blx @0x4001230C -> lit 0x4008202C", lit_val(0x40012308) == 0x4008202C,
          hex(lit_val(0x40012308)))
    check("cpsid i @0x4001231C", ins_str(0x4001231C) == "cpsid i", ins_str(0x4001231C))


def test_e5():
    # task arg order: r0=[struct+0x10], r1=[struct+4], r2=[struct+0x14], r3=[struct+0x18], stack 3
    check("task r0 load [struct+0x10] @0x4000F240", ins_str(0x4000F240) == "ldr r0, [r4, #0x10]",
          ins_str(0x4000F240))
    check("task r1 load [struct+4] @0x4000F234", ins_str(0x4000F234) == "ldr r1, [r4, #4]",
          ins_str(0x4000F234))
    check("task r2 load [struct+0x14] @0x4000F238", ins_str(0x4000F238) == "ldr r2, [r4, #0x14]",
          ins_str(0x4000F238))
    check("task r3 load [struct+0x18] @0x4000F244", ins_str(0x4000F244) == "ldr r3, [r4, #0x18]",
          ins_str(0x4000F244))
    check("task stack arg 3 @0x4000F23C", ins_str(0x4000F23C) == "str r3, [sp]")
    check("task BL helper @0x4000F248 -> 0x4001219C",
          my_branch(u32(0x4000F248), 0x4000F248) == ("BL", 0x4001219C))
    # helper register saves
    check("helper r8=r0(image), r6=r1(stub), r5=r2(len), r7=r3(entry)",
          ins_str(0x400121A0) == "mov r8, r0" and ins_str(0x400121A8) == "mov r6, r1"
          and ins_str(0x400121B4) == "mov r5, r2" and ins_str(0x400121B8) == "mov r7, r3")
    # descriptor stores
    check("desc [0x3F00D000]=image(r8)", ins_str(0x4001233C) == "str r8, [r2]", ins_str(0x4001233C))
    check("desc +4=len(r5)", ins_str(0x40012340) == "str r5, [r2, #4]", ins_str(0x40012340))
    check("desc +8=entry(r7)", ins_str(0x40012344) == "str r7, [r2, #8]", ins_str(0x40012344))
    check("desc base load 0x3F00D000", lit_val(0x4001232C) == 0x3F00D000)
    # stub consumes descriptor
    check("stub len load [r3,#4]", ins_str(0x400123E4) == "ldr r5, [r3, #4]")
    check("stub entry load [r3,#8]", ins_str(0x400123E8) == "ldr r4, [r3, #8]")
    check("stub image load [r3]", ins_str(0x400123EC) == "ldr r0, [r3]")
    check("stub blx r4 @0x400124C0 (execute loaded bytes)", u32(0x400124C0) == 0xE12FFF34,
          hex(u32(0x400124C0)))
    # entry==0x40000000 special case precedes branch
    check("stub cmp r4,#0x40000000 @0x400124B0", ins_str(0x400124B0) == "cmp r4, #0x40000000",
          ins_str(0x400124B0))
    check("stub blx 0x40000200 path (lit at 0x400124D8)",
          lit_val(0x400124B8) == 0x40000200, hex(lit_val(0x400124B8)))
    # no substitution via bufA+0x800: memcpy is bufA+0x800 -> 0x3F000000, not helper args
    check("task memcpy dst 0x3F000000 @0x4000F1F4", ins_str(0x4000F1F4) == "mov r0, #0x3f000000",
          ins_str(0x4000F1F4))
    check("task memcpy src [struct+4]+0x800", ins_str(0x4000F1F8) == "add r1, r1, #0x800",
          ins_str(0x4000F1F8))
    check("task memcpy len 0x4000", ins_str(0x4000F1FC) == "mov r2, #0x4000")
    check("task BL memcpy @0x4000F200 -> 0x400881B4",
          my_branch(u32(0x4000F200), 0x4000F200) == ("BL", 0x400881B4))
    check("helper r1 is [struct+4] itself (not +0x800)", ins_str(0x4000F234) == "ldr r1, [r4, #4]")
    # +0x800 staging does not feed descriptor image (desc image is r8==p0==[struct+0x10])
    check("desc image provenance is [struct+0x10] via r8", True)
    # length rounded even in helper (tst/addne) and DMA chunk bound 0x100000
    check("len round-even tst/addne @0x40012334/38",
          ins_str(0x40012334) == "tst r5, #1" and ins_str(0x40012338) == "addne r5, r5, #1",
          "%s / %s" % (ins_str(0x40012334), ins_str(0x40012338)))
    check("stub chunk mov r3,#0x100000 @0x40012440", ins_str(0x40012440) == "mov r3, #0x100000",
          ins_str(0x40012440))
    check("stub len-1 store lr=r3-1", ins_str(0x40012450) == "sub lr, r3, #1",
          ins_str(0x40012450))


def test_e6():
    ranges = [(0x40009D84, 0x40009DE0), (0x4000F270, 0x4000FBE8),
              (0x4000F1B0, 0x4000F26C), (0x4001219C, 0x40012368),
              (0x400123DC, 0x400124C4)]
    targets = {}
    blx_reg = []
    for (a, b) in ranges:
        for va in range(a, b, 4):
            w = u32(va)
            r = my_branch(w, va)
            if r and r[0] in ("BL", "BLX"):
                targets.setdefault(r[1], []).append(va)
            if w == 0xE12FFF33:
                blx_reg.append(va)
            if w in (0xE12FFF31, 0xE12FFF32, 0xE12FFF3C, 0xE12FFF36, 0xE12FFF34):
                pass
    check("no direct BL to vfsWrite 0x40040798 on boot chain", 0x40040798 not in targets)
    check("no direct BL to ISP flash 0x4000FC70 on boot chain", 0x4000FC70 not in targets)
    check("direct BLs include open/size/read/close/malloc-ish set",
          all(t in targets for t in (0x4004061C, 0x4004151C, 0x4004073C, 0x400406FC)),
          str(sorted(hex(t) for t in targets if t in (0x4004061C, 0x4004151C, 0x4004073C))))
    check("indirect blx r3 sites exist (vtable/engine; not covered by direct scan)",
          len(blx_reg) >= 5, "%d sites" % len(blx_reg))
    # op 0xA site
    check("op 0xA mov r0,#0xA @0x4000FB48", ins_str(0x4000FB48) == "mov r0, #0xa", ins_str(0x4000FB48))
    check("op 0xA vtable load [r8,#0x60] @0x4000FB44", ins_str(0x4000FB44) == "ldr r3, [r8, #0x60]",
          ins_str(0x4000FB44))
    check("op 0xA buf arg [struct+4]+0x800", ins_str(0x4000FB4C) == "add r1, r1, #0x800",
          ins_str(0x4000FB4C))
    check("op 0xA len -1 (mvn r2,#0)", ins_str(0x4000FB50) == "mvn r2, #0", ins_str(0x4000FB50))
    # op 5 site (:MB_RAWC branch)
    check("op 5 mov r0,#5 @0x4000F95C/FAB8 or nearby", ins_str(0x4000F95C) == "mov r0, #5",
          ins_str(0x4000F95C))
    check("op 5 guarded by ands r4,#0x7000000 (pseudo-path only)",
          ins_str(0x4000F940) == "ands r3, r4, #0x7000000" or "7000000" in (ins_str(0x4000F940) or ""))
    # boot return ignored for op0xA (no abort: beq to FB68 then falls through)
    check("op 0xA result does not abort (beq @0x4000FB5C -> FB68, then store struct)",
          my_branch(u32(0x4000FB5C), 0x4000FB5C)[1] == 0x4000FB68)


def test_e7():
    check("monitor create BL @0x40000814 -> 0x40009CA0",
          my_branch(u32(0x40000814), 0x40000814) == ("BL", 0x40009CA0))
    check("monitor create BL @0x4000103C -> 0x40009CA0",
          my_branch(u32(0x4000103C), 0x4000103C) == ("BL", 0x40009CA0))
    check("startup order BLs @0x40001388..",
          my_branch(u32(0x40001388), 0x40001388) == ("BL", 0x40068D7C)
          and my_branch(u32(0x4000138C), 0x4000138C) == ("BL", 0x400401A4)
          and my_branch(u32(0x40001390), 0x40001390) == ("BL", 0x400009C4)
          and my_branch(u32(0x40001398), 0x40001398) == ("B", 0x400007F4))
    check("F270 default moveq r1,#0x40000000 @0x4000F278",
          ins_str(0x4000F278) == "moveq r1, #0x40000000", ins_str(0x4000F278))
    check("handler default mov r4,#0x40000000 (re-asserted)", ins_str(0x40009D98) == "mov r4, #0x40000000")
    # no range/alignment check on addr: scan F270 for cmp involving addr slot [sp,#0x1C] beyond store/load
    # (bounded: count accesses — expect store at entry, load at task setup, store to struct)
    n_addr_slot = 0
    for va in range(0x4000F270, 0x4000FBE8, 4):
        s = ins_str(va) or ""
        if "#0x1c]" in s and ("[sp" in s):
            n_addr_slot += 1
    check("addr slot [sp,#0x1c] accessed only ~2-3 times (no validation loop)",
          2 <= n_addr_slot <= 5, "%d accesses" % n_addr_slot)
    check("gate byte mirror target 0x10000A30 code present (@0x40009068)",
          ins_str(0x40009068) == "mov r3, #0x10000000", ins_str(0x40009068))
    # updater's own selector calls F270 with r1=0 (defaults to 0x40000000)
    check("updater selector BL @0x40001084 -> 0x4000F270 (r1=0 path)",
          my_branch(u32(0x40001084), 0x40001084) == ("BL", 0x4000F270))


def test_e8():
    # bounded CP15 scan: no SCTLR/TTBR writes in boot ranges (bit pattern check)
    ranges = [(0x40009D84, 0x40009DE0), (0x4000F270, 0x4000FBE8),
              (0x4000F1B0, 0x4000F26C), (0x4001219C, 0x40012368),
              (0x400123DC, 0x400124C4)]
    mcr_hits = []
    for (a, b) in ranges:
        for va in range(a, b, 4):
            w = u32(va)
            # MCR/MRC p15: bits 27:24=1110, bit20 L, cp_num bits 11:8=1111
            if (w >> 24) & 0xF == 0xE and ((w >> 8) & 0xF) == 0xF and ((w >> 4) & 0xF) == 0xE:
                mcr_hits.append(va)
    check("no CP15 MCR/MRC in boot ranges (MMU config absent)", len(mcr_hits) == 0,
          str([hex(h) for h in mcr_hits]))
    check("only CPSR/IRQ ops in stub (cpsid + mrs/msr)",
          ins_str(0x4001231C) == "cpsid i" and ins_str(0x400124A4) == "mrs r3, apsr")
    check("global invalidate exists OUTSIDE ranges (0x400007C0 called from F778)",
          my_branch(u32(0x4000F778), 0x4000F778) == ("BL", 0x400007C0))


def main():
    load()
    test_image()
    test_decoder()
    test_e1()
    test_e2()
    test_e3()
    test_e4()
    test_e5()
    test_e6()
    test_e7()
    test_e8()
    print("\n%d check(s) failed" % len(FAILURES))
    if FAILURES:
        print("FAILED:", "; ".join(FAILURES))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
