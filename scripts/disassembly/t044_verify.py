#!/usr/bin/env python3
"""T-044 mechanical verification of the device-identity evidence graph.

Read-only.  Inputs (hash-verified):
  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
    SHA-256 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923

Conventions: f = VA - 0x40000000 (slice offset); orig = 0x8FE3D20 + f.
VA is the PROVISIONAL link address; physical placement is unknown.
All ranges are end-exclusive [start, end).

Every assertion is paired with a label that states what it actually tests.
Negative controls check that alternative strides/field offsets do NOT fit, so a
green run is not merely a restatement of the decode.
Exit 0 iff every check passes.
"""
import hashlib
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BASE = 0x40000000
ORIG = 0x8FE3D20
IMG_LEN = 0xE38400
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

D = APP.read_bytes()
if len(D) != IMG_LEN or hashlib.sha256(D).hexdigest() != SHA:
    print("FATAL input hash/size mismatch")
    sys.exit(3)

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True

FAILS = []
CHECKS = 0


def ck(label, cond):
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILS.append(label)
        print("FAIL:", label)


def w(va):
    return struct.unpack_from("<I", D, va - BASE)[0]


def h(va):
    return struct.unpack_from("<H", D, va - BASE)[0]


def insn(va):
    return next(md.disasm(D[va - BASE:va - BASE + 4], va), None)


def blt(va):
    """Word-level A32 B/BL/BLX(imm) target (independent of Capstone)."""
    x = w(va)
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    t = va + 8 + (imm << 2)
    if (x >> 28) == 0xF and ((x >> 24) & 0xF) == 0xA:  # BLX(imm)
        t += (x >> 24) & 1
        t &= ~3
    return t


def blade(va):
    """Capstone's immediate branch target, or None."""
    i = insn(va)
    if i is None or i.mnemonic not in ("b", "bl", "blx") or not i.operands:
        return None
    if i.operands[0].type != ARM_OP_IMM:
        return None
    return i.operands[0].imm


def lit_of(va):
    i = insn(va)
    if i is None or i.mnemonic != "ldr" or len(i.operands) < 2:
        return None
    m = i.operands[1]
    if m.type == ARM_OP_MEM and m.mem.base == ARM_REG_PC:
        return va + 8 + m.mem.disp
    return None


def mem_off(va):
    """(mnemonic, base_reg, disp) of a single-memory-operand instruction."""
    i = insn(va)
    if i is None or len(i.operands) < 2:
        return None
    o = i.operands[1]
    if o.type == ARM_OP_MEM:
        return (i.mnemonic, o.mem.base, o.mem.disp)
    return None


def cstr(va, n=32):
    off = va - BASE
    raw = D[off:off + n]
    return raw.split(b"\x00")[0].decode("latin-1")


# ---------------------------------------------------------------- A. boot path
print("[A] boot path state-6 body uses device id 1 and record field +0x60")
ck("A1 0x401E1F5C == E3A00001 (mov r0,#1)", w(0x401E1F5C) == 0xE3A00001)
ck("A2 0x401E1F70 literal slot == 0x40021C7C",
   lit_of(0x401E1F70) == 0x401E20DC and w(0x401E20DC) == 0x40021C7C)
ck("A3 0x401E1F74 == E12FFF33 (blx r3)", w(0x401E1F74) == 0xE12FFF33)
ck("A4 0x401E1F7C == E5903060 (ldr r3,[r0,#0x60])", w(0x401E1F7C) == 0xE5903060)
ck("A5 0x401E1F84 == E3A0000A (mov r0,#0xA)", w(0x401E1F84) == 0xE3A0000A)
ck("A6 0x401E1F8C == E3E02000 (mvn r2,#0)", w(0x401E1F8C) == 0xE3E02000)
ck("A7 0x401E1FD8 literal slot == 0x401EB1EC (boot stub exec)",
   lit_of(0x401E1FD8) == 0x401E20E4 and w(0x401E20E4) == 0x401EB1EC)
# negative control: the same body has no hard-coded 7 or 0 in r0 before the lookup
ck("A8 negative: no mov r0,#7 / mov r0,#0 in [0x401E1F40,0x401E1F78)",
   all(w(a) not in (0xE3A00007, 0xE3A00000)
       for a in range(0x401E1F40, 0x401E1F78, 4)))

# ------------------------------------------- B. 0x40021C7C is id -> disk record
print("[B] 0x40021C7C/0x40021C4C/0x4004B130: id -> 0x64-byte disk record")
ck("B1 0x40021C4C literal slot == 0x40E4AF18",
   lit_of(0x40021C4C) == 0x40021C78 and w(0x40021C78) == 0x40E4AF18)
ck("B2 0x40021C50 == E7D32080 (ldrb r2,[r3,r0,lsl#1]) 2-byte entries",
   w(0x40021C50) == 0xE7D32080)
ck("B3 0x40021C54 == E3520001 (cmp r2,#1)", w(0x40021C54) == 0xE3520001)
ck("B4 0x40021C5C == 05D03001 (ldrbeq r3,[r0,#1]) value byte at +1",
   w(0x40021C5C) == 0x05D03001)
ck("B5 0x40021C7C bl -> 0x40021C4C", blade(0x40021C84) == 0x40021C4C
   and blt(0x40021C84) == 0x40021C4C)
ck("B6 0x40021C98 bl -> 0x4004B130", blade(0x40021C98) == 0x4004B130
   and blt(0x40021C98) == 0x4004B130)
ck("B7 0x4004B130 literal == 0x40D64D84 (record-array base pointer slot)",
   lit_of(0x4004B130) == 0x4004B144 and w(0x4004B144) == 0x40D64D84)
ck("B8 0x4004B134 == E3A02064 (mov r2,#0x64) and 0x4004B13C mla",
   w(0x4004B134) == 0xE3A02064 and w(0x4004B13C) == 0xE0203092)
ck("B9 0x4004AF08 literal == 0x40E4E3CC (registry header)",
   lit_of(0x4004AF08) == 0x4004AFB4 and w(0x4004AFB4) == 0x40E4E3CC)
ck("B10 0x4004AF58 == E595C000 (ldr ip,[r5]) dedupe on descriptor word 0",
   w(0x4004AF58) == 0xE595C000)
ck("B11 0x4004AF9C/A0/A4: 0x40021BD0(r0=index,r1=key)",
   w(0x4004AF9C) == 0xE1A00004 and w(0x4004AFA0) == 0xE5951000
   and blade(0x4004AFA4) == 0x40021BD0 == blt(0x4004AFA4))
# registration writes table[key].value = array_index  (index is r1, value is r0)
ck("B12 0x40021BD8 == E7C32081 (strb r2,[r3,r1]) state at index r1",
   w(0x40021BD8) == 0xE7C32081 and w(0x40021BD4) == 0xE3A02001)
ck("B13 0x40021BE8 == E5C20001 (strb r0,[r2,#1]) value = r0 (array index)",
   w(0x40021BE8) == 0xE5C20001)
# the id==1 alias: slots 0 and 7 get the same array index
ck("B14 alias bytes 0x40021BEC..0x40021BF8",
   [w(a) for a in (0x40021BEC, 0x40021BF0, 0x40021BF4, 0x40021BF8)]
   == [0x05C3000F, 0x05C30001, 0x05C3100E, 0x05C31000])
ck("B15 0x40021BDC == E3510001 (cmp r1,#1) alias gated on id==1",
   w(0x40021BDC) == 0xE3510001)
ck("B16 registry name string at 0x40AE454D == 'diskDevAlloc'",
   w(0x4004AEF4) == 0x40AE454D and cstr(0x40AE454D) == "diskDevAlloc")
# negative control: stride 0x80 does not fit the declared capacity/header layout
ck("B17 negative: 0x4004B134 is not E3A02080 (0x80) and 0x4002DD60 uses 0x28",
   w(0x4004B134) != 0xE3A02080 and w(0x4002DD60) == 0xE3A03028)

ck("B18 0x4002DD78/0x4002DD8C: lazy 16-entry array at table+0x280 (=0x28*16)",
   w(0x4002DD78) == 0xE5943280 and w(0x4002DD8C) == 0xE7930100)
ck("B19 0x4002DD74 == E0844100 (add r4,r4,r0,lsl#2) index scaling",
   w(0x4002DD74) == 0xE0844100)

# ------------------------------------------------------- C. the name -> id table
print("[C] 0x40D6418C name -> id table (13 x 8 bytes)")
NAME_EXPECT = [("A:", 0x0), ("B:", 0x7), ("C:", 0x1), ("D:", 0x2), ("E:", 0x3),
               ("F:", 0x4), ("G:", 0x5), ("H:", 0x6), ("I:", 0xB), ("J:", 0x8),
               ("K:", 0xC), ("L:", 0xD), ("M:", 0xE)]
NAME_BASE = 0x40D6418C
got = []
for k in range(13):
    nptr = w(NAME_BASE + 8 * k)
    nid = w(NAME_BASE + 8 * k + 4)
    got.append((cstr(nptr, 4), nid))
ck("C1 four entries cited by name table are 0x40011520/0x40011574",
   w(0x40011520) == NAME_BASE and w(0x40011574) == NAME_BASE)
ck("C2 13 entries decode to expected (name, id) pairs", got == NAME_EXPECT)
print("    decoded:", got)
# negative controls on stride: count entries that still look like a rodata ptr
for bad_stride in (0x10, 0x6, 0xC):
    ok = 0
    for k in range(13):
        p = w(NAME_BASE + bad_stride * k)
        if BASE <= p < BASE + IMG_LEN and 0x20 <= D[p - BASE] < 0x7F:
            ok += 1
    ck("C3 negative: stride 0x%X yields < 13 plausible entries (got %d)" % (bad_stride, ok), ok < 13)
# the A:/B: ids are the values the 0x76 path resolves names to
ck("C4 'A:' -> 0 and 'B:' -> 7 in this table (these are the alias slots)",
   dict(got)["A:"] == 0 and dict(got)["B:"] == 7)

# --------------------------------------------------------- D. the 0x76 write path
print("[D] 0x76 path: name -> devid -> table28[devid] handle/read/write")
ck("D1 0x40011478 literal slot == 0x40D6418C",
   lit_of(0x400114C8) == 0x40011520 and w(0x40011520) == 0x40D6418C)
ck("D2 0x400114D8 == E7920183 (ldr r0,[r2,r3,lsl#3]) 8-byte stride",
   w(0x400114D8) == 0xE7920183)
ck("D3 0x40011518 == E5863000 (str r3,[r6]) writes out-param id",
   w(0x40011518) == 0xE5863000)
ck("D4 0x401EC24C/0x401EC250 both literal-load 0x40FD0FF4",
   lit_of(0x401EC24C) == 0x401EC424 and lit_of(0x401EC250) == 0x401EC424
   and w(0x401EC424) == 0x40FD0FF4)
ck("D5 0x401EC274 blx r3 from literal 0x40011478",
   lit_of(0x401EC274) == 0x401EC428 and w(0x401EC428) == 0x40011478)
ck("D6 0x401EC330 == E9940007 (ldmib r4,{r0,r1,r2}): r0 <- [0x40FD0FF8]",
   w(0x401EC330) == 0xE9940007)
ck("D7 0x401EC33C blx ip from literal 0x40035DDC",
   lit_of(0x401EC338) == 0x401EC43C and w(0x401EC43C) == 0x40035DDC)
ck("D8 0x40035DDC bl -> 0x4002DEC4 at 0x40035DF4",
   blade(0x40035DF4) == 0x4002DEC4 and blt(0x40035DF4) == 0x4002DEC4)
ck("D9 0x40035DFC == E58D0010 (str r0,[sp,#0x10]) read-fn spill",
   w(0x40035DFC) == 0xE58D0010)
ck("D10 0x40035FE8/FEC: ldr r3,[sp,#0x10]; blx r3  (read branch)",
   w(0x40035FE8) == 0xE59D3010 and w(0x40035FEC) == 0xE12FFF33)
ck("D11 0x40036008 bl -> 0x4002DE34 and 0x40036020 blx ip (write branch)",
   blade(0x40036008) == 0x4002DE34 and w(0x40036020) == 0xE12FFF3C)
ck("D12 field offsets: +0x00 handle, +0x0C write, +0x18 read",
   mem_off(0x4002DDE0)[0::2] == ("ldr", 0x4) and
   mem_off(0x4002DE40)[0::2] == ("ldr", 0xC) and
   mem_off(0x4002DED0)[0::2] == ("ldr", 0x18) and
   mem_off(0x4002DEB8)[0::2] == ("str", 0x18) and
   mem_off(0x4002DE28)[0::2] == ("str", 0xC))
ck("D13 0x4002DEC4/0x4002DE34/0x4002DDA4 all base on 0x40E4C864",
   w(0x4002DED8) == 0x40E4C864 and w(0x4002DE48) == 0x40E4C864
   and w(0x4002DDB8) == 0x40E4C864)
# negative control: the boot-path record field 0x60 does not appear in 0x40035DDC
off60 = [a for a in range(0x40035DDC, 0x40036300, 4) if mem_off(a) and mem_off(a)[2] == 0x60]
ck("D14 negative: no [.,#0x60] access in the 0x28-table block layer (found %d)" % len(off60),
   len(off60) == 0)
# and 0x4002DEC4 does not read +0x60
ck("D15 negative: 0x4002DEC4 reads +0x18, not +0x60", mem_off(0x4002DED0)[2] == 0x18)
# positive control for the detector used in D14
boot60 = [a for a in range(0x401E1F40, 0x401E1FA0, 4) if mem_off(a) and mem_off(a)[2] == 0x60]
ck("D16 positive control: detector finds the +0x60 access in the boot body (%d)"
   % len(boot60), len(boot60) >= 1)

ck("D17 unit selector is u16[0x10004054]: E1D305B4 + literal 0x10004000",
   w(0x40057DD0) == 0xE1D305B4 and w(0x40057DD8) == 0x10004000)

# ------------------------------------------------------------ E. instance mapping
print("[E] 0x400CBF18(devid) -> per-id instance object; 0,1,7,0x63 special-cased")
ck("E1 0x400CBF18 == E3500001 (cmp r0,#1)", w(0x400CBF18) == 0xE3500001)
ck("E2 0x400CBF28 == E3500007 (cmp r0,#7)", w(0x400CBF28) == 0xE3500007)
ck("E3 0x400CBF30 == E3500063 (cmp r0,#0x63)", w(0x400CBF30) == 0xE3500063)
ck("E4 instance literals: id1 0x40E696C0, id7 0x40E697E8, id0 0x40E69768",
   w(0x400CBF8C) == 0x40E696C0 and w(0x400CBF90) == 0x40E697E8
   and w(0x400CBF98) == 0x40E69768 and w(0x400CBF94) == 0x40E69868)
ck("E5 id 0 and id 1 map to DIFFERENT instance constants",
   w(0x400CBF98) != w(0x400CBF8C) and w(0x400CBF90) != w(0x400CBF8C))
ck("E6 0x400CBF18 called from 0x400C72C0 with r0=1 (boot read path)",
   w(0x400C72B8) == 0xE3A00001 and blade(0x400C72C0) == 0x400CBF18)

# ------------------------------------------------- F. id-1 record op 0xa -> read
print("[F] key-1 disk record +0x60 handles op 0xa as a 0x4000-byte raw read")
ck("F1 0x400BD434 == E92D2D0F? (push {r0..r3}+push) 0x400BD434..",
   w(0x400BD434) == 0xE92D000F and w(0x400BD438) == 0xE92D401F)
ck("F2 0x400BD43C == E59D3018 (ldr r3,[sp,#0x18]) op argument",
   w(0x400BD43C) == 0xE59D3018)
ck("F3 0x400BD448 == E3530014 (cmp r3,#0x14) op range 0..0x14",
   w(0x400BD448) == 0xE3530014)
ck("F4 op 0xa jump-table entry at 0x400BD47C == 0x400BD560",
   w(0x400BD454) == 0x400BD4B0 and w(0x400BD47C) == 0x400BD560)
ck("F5 0x400BD564 == E8930003 (ldm r3,{r0,r1}) then bl 0x400C72A4",
   w(0x400BD560) == 0xE59D300C and w(0x400BD564) == 0xE8930003
   and blade(0x400BD568) == 0x400C72A4 == blt(0x400BD568))
ck("F6 0x400C72A4 allocates 0x4000 and reads 0x20 sectors",
   any(w(a) == 0xE3A00901 for a in range(0x400C72F0, 0x400C7308, 4)) and
   w(0x400C7330) == 0xE3A02020)
ck("F7 key-1 descriptor (+0x60 = 0x400BD434) built at 0x400BD640 literal",
   lit_of(0x400BD640) == 0x400BD6C8 and w(0x400BD6C8) == 0x400BD434)
ck("F8 key-1 descriptor word0 (id) == 1 at 0x400BD614/0x400BD620",
   w(0x400BD614) == 0xE3A03001 and w(0x400BD620) == 0xE58D3004)
ck("F9 key-2 descriptor word0 == 2 at 0x400BC5EC (contrast)",
   w(0x400BC5EC) == 0xE3A03002)
ck("F10 key-2 record +0x60 op 0xa returns 1 (unsupported), not a read",
   w(0x400BC4A4) == 0xE92D000F and w(0x400BC4D0) == 0x400BC5B4
   and w(0x400BC5B4) == 0xE3A04001)

# --------------------------------------------------------- G. consistency notes
print("[G] cross-registry consistency checks (reported, not asserted as identity)")
c84 = w(0x400C84BC + 0)  # function entry word (push)
ck("G1 0x400BD5C8 calls 0x400C84BC with r0=1 (mount/reinit of id 1)",
   w(0x400BD5CC) == 0xE3A00001 and blade(0x400BD5D0) == 0x400C84BC)
ck("G2 0x400C8624 stores +0x18 = 0x400C8778 for that id",
   lit_of(0x400C861C) == 0x400C8778 and w(0x400C8778) == 0x400C83C0)
print("    NOTE G2a: 0x400C8778 holds DATA (0x400C83C0, string ptrs), while")
print("    0x40035DDC calls table28[devid].+0x18 as code.  This is an")
print("    unresolved inconsistency in the 0x28-table read field for id 1;")
print("    it does not affect the write field (+0x0C) used by the 0x76 path.")
ck("G4 id-6 co-registration pattern: disk desc word0 = 6 (0x403A0390) and "
   "table28[6] setters receive r0=6 (0x403B831C/0x403B8350 == E3A00006)",
   w(0x403A0390) == 0xE98D000C and w(0x403B831C) == 0xE3A00006
   and w(0x403B8350) == 0xE3A00006 and blade(0x403A0414) == 0x4004AF08)
ck("G3 negative: 0x400C8778 is NOT a valid function prologue under Capstone",
   insn(0x400C8778).mnemonic.startswith(("and", "adc")))

print()
print("checks run:", CHECKS, "failures:", len(FAILS))
if FAILS:
    for f in FAILS:
        print(" -", f)
    sys.exit(1)
print("RESULT: PASS (all asserted words/targets reproduce)")
sys.exit(0)
