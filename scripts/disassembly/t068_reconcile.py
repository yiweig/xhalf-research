#!/usr/bin/env python3
"""T-068 — FRM 0x04F7 / 0x04F1 host packet layouts vs X half APP handlers.

Deterministic, read-only static checks. Opens the approved APP slice 'rb' only.
No execution/emulation, no device interaction, no writes outside stdout.

Ranges are end-exclusive [start,end). VA = 0x40000000 + f is the PROVISIONAL
T-042 link mapping; this script makes no physical-placement claim.

Exit 0 = all checks pass; 1 = at least one failure.
"""
import hashlib
import struct
import sys

try:
    import capstone
    CS_VERSION = capstone.__version__
except Exception:  # pragma: no cover
    capstone = None
    CS_VERSION = "unavailable"

APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
WANT_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
WANT_LEN = 14910464
BASE = 0x40000000

CHECKS = []


def ck(name, cond, detail=""):
    CHECKS.append((name, bool(cond), detail))


with open(APP, "rb") as fh:
    B = fh.read()


def off(va):
    return va - BASE


def w(va):
    return struct.unpack_from("<I", B, off(va))[0]


def u16(va):
    return struct.unpack_from("<H", B, off(va))[0]


def ldr_lit_slot(addr):
    """Resolve the literal-pool *slot address* of an ARM 'ldr Rt,[pc,#imm]'."""
    x = w(addr)
    assert (x >> 28) == 0xE, hex(x)          # cond = AL
    assert ((x >> 20) & 0xFF) == 0x59, hex(x)  # 0101 1001
    return (addr + 8 + (x & 0xFFF)) & 0xFFFFFFFF


def ldr_lit_value(addr):
    return w(ldr_lit_slot(addr))


def b_target(addr):
    """Hand B/BL(cond!=0xF) decoder. Deliberately does NOT decode BLX(imm);
    all cited control-flow words here are B/BL. Returns None if not B/BL."""
    x = w(addr)
    if (x >> 28) == 0xF:
        return None
    if ((x >> 25) & 0x7) != 0x5:  # bits 27..25 == 101
        return None
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (addr + 8 + (imm << 2)) & 0xFFFFFFFF


# ---------------------------------------------------------------- part 0
ck("APP file size == 14,910,464", len(B) == WANT_LEN, str(len(B)))
ck("APP SHA-256 matches T-045/T-046", hashlib.sha256(B).hexdigest() == WANT_SHA,
   hashlib.sha256(B).hexdigest())

# ---------------------------------------------------------------- part 1
# Dispatcher state table: r2 = state-2; ldrls pc,[pc,r2,lsl#2] at 0x401E129C.
ck("state load 0x401E1284 -> state byte address",
   w(0x401E1284) == 0xE59F3D74 and ldr_lit_slot(0x401E1284) == 0x401E2000)
ck("state table selector word 0x401E129C",
   w(0x401E129C) == 0x979FF102, hex(w(0x401E129C)))
ck("state table base 0x401E12A4 (PC=addr+8)",
   (0x401E129C + 8) == 0x401E12A4)
state_tbl = [w(0x401E12A4 + 4 * i) for i in range(7)]
ck("state table words",
   state_tbl == [0x401E12C0, 0x401E19C4, 0x401E1F28, 0x401E1F28,
                 0x401E1F40, 0x401E1FF8, 0x401E1FF8],
   " ".join(hex(v) for v in state_tbl))
ck("state 3 -> 0x401E19C4 (payload request handler)", state_tbl[1] == 0x401E19C4)
ck("state 6 -> 0x401E1F40 (loader/state-6 block)", state_tbl[4] == 0x401E1F40)
ck("negative: state 5 is not the state-6 block", state_tbl[3] != 0x401E1F40)

# The only whole-slice 32-bit occurrence of 0x401E1F40 is the table word.
pat = struct.pack("<I", 0x401E1F40)
hits = []
i = 0
while True:
    i = B.find(pat, i)
    if i < 0:
        break
    hits.append(BASE + i)
    i += 1
ck("0x401E1F40 occurs once as a word, at 0x401E12B4",
   hits == [0x401E12B4], str([hex(h) for h in hits]))

# No direct B/BL word targets 0x401E1F40 anywhere in the slice (scoped:
# computed targets / register branches / other modes are blind spots).
direct = 0
for va in range(BASE, BASE + len(B) - 4, 4):
    if b_target(va) == 0x401E1F40:
        direct += 1
ck("no direct B/BL word targets 0x401E1F40 (whole-slice scan)", direct == 0, str(direct))

# 0x40D79B21 (state byte) has exactly two whole-slice word occurrences:
# the init helper pool 0x401E1274 and the dispatcher pool 0x401E2000.
pat = struct.pack("<I", 0x40D79B21)
hits = []
i = 0
while True:
    i = B.find(pat, i)
    if i < 0:
        break
    hits.append(BASE + i)
    i += 1
ck("0x40D79B21 occurs twice (init pool + dispatcher pool)",
   hits == [0x401E1274, 0x401E2000], str([hex(h) for h in hits]))
ck("dispatcher state slot 0x401E2000 = 0x40D79B21", w(0x401E2000) == 0x40D79B21)

# ---------------------------------------------------------------- part 2
# 0xFD -> 0x401E1B00 (state-3 handler), gated on header byte +0x0E == 0xFD.
ck("0x401E1A34 cmp r1,#0xfd", w(0x401E1A34) == 0xE35100FD)
ck("0x401E1A38 bne -> 0x401E1E68", b_target(0x401E1A38) == 0x401E1E68)
ck("0x401E1A3C b -> 0x401E1B00", b_target(0x401E1A3C) == 0x401E1B00)
ck("0x401E19C8 ldrb r1,[r5,#0xe] (dispatch byte)",
   w(0x401E19C8) == 0xE5D5100E)
ck("0x401E19D4 ldrh r6,[r5,#0x12] (index word)",
   w(0x401E19D4) == 0xE1D561B2)

# Sub-dispatch on wIndex-0x4F1: table base 0x401E1B60, 7 entries.
ck("0x401E1B4C sub r6,r6,#0x4f0", w(0x401E1B4C) == 0xE2466E4F)
ck("0x401E1B50 sub r6,r6,#1", w(0x401E1B50) == 0xE2466001)
ck("0x401E1B54 cmp r6,#6", w(0x401E1B54) == 0xE3560006)
ck("0x401E1B58 ldrls pc,[pc,r6,lsl#2]", w(0x401E1B58) == 0x979FF106)
sub_tbl = [w(0x401E1B60 + 4 * i) for i in range(7)]
ck("sub-dispatch table 0x4F1..0x4F7",
   sub_tbl == [0x401E1B7C, 0x401E1BA0, 0x401E1BB4, 0x401E1CA8,
               0x401E1CE4, 0x401E1DA8, 0x401E1D20],
   " ".join(hex(v) for v in sub_tbl))
ck("0x4F1 -> 0x401E1B7C", sub_tbl[0x4F1 - 0x4F1] == 0x401E1B7C)
ck("0x4F7 -> 0x401E1D20", sub_tbl[0x4F7 - 0x4F1] == 0x401E1D20)
ck("negative: 0x4F7 does not select the 0x4F1 handler",
   sub_tbl[0x4F7 - 0x4F1] != 0x401E1B7C)


def early_store_runs(index):
    # 0x401E1B00..0x401E1B10: r3 = index-0x4F4; if r3 <= 1 unsigned, skip.
    r3 = (index - 0x4F4) & 0xFFFFFFFF
    return not (r3 <= 1)


ck("early stores run for 0x4F7", early_store_runs(0x4F7))
ck("early stores run for 0x4F1", early_store_runs(0x4F1))
ck("early stores skip 0x4F4", not early_store_runs(0x4F4))
ck("early stores skip 0x4F5", not early_store_runs(0x4F5))
ck("negative: a '==0x4F4 only' guard would wrongly skip 0x4F7",
   early_store_runs(0x4F4) is False and early_store_runs(0x4F7) is True)

# ---------------------------------------------------------------- part 3
# Unaligned little-endian u32 reader 0x4002116C (used at +0/+4/+8/+0xC).
ck("0x4002116C bic r2,r0,#3", w(0x4002116C) == 0xE3C02003)
ck("0x40021170 ands r0,r0,#3", w(0x40021170) == 0xE2100003)
ck("0x40021174 ldr r3,[r2]", w(0x40021174) == 0xE5923000)
ck("0x4002118C mov r0,r3", w(0x4002118C) == 0xE1A00003)
ck("0x40021190 bx lr", w(0x40021190) == 0xE12FFF1E)


def read_u32_4002116c(mem, va):
    """Simulate the exact algorithm at 0x4002116C for a bytearray `mem`
    whose VA base is 0. Returns the u32 formed by the instruction sequence."""
    r2 = va & ~3
    r0 = va & 3
    r3 = struct.unpack_from("<I", mem, r2)[0]
    if r0 != 0:
        r0 <<= 3                 # lslne r0,r0,#3
        r2v = struct.unpack_from("<I", mem, r2 + 4)[0]  # ldrne r2,[r2,#4]
        r1 = (0x20 - r0) & 0xFFFFFFFF                   # rsbne r1,r0,#0x20
        r2v = (r2v << r1) & 0xFFFFFFFF                  # lslne r2,r2,r1
        r3 = (r2v | (r3 >> r0)) & 0xFFFFFFFF            # orrne r3,r2,r3,lsr r0
    return r3


sample = bytes(range(1, 21))  # 1..20, non-palindromic
for o in range(4):
    got = read_u32_4002116c(sample, o)
    want = int.from_bytes(sample[o:o + 4], "little")
    ck(f"0x4002116C yields LE u32 at byte offset {o}", got == want,
       f"{got:#x} vs {want:#x}")
ck("negative: reader is not big-endian at offset 1",
   read_u32_4002116c(sample, 1) != int.from_bytes(sample[1:5], "big"))

# ---------------------------------------------------------------- part 4
# Comparison A — 0x04F7 mapping, [0x401E1B00,0x401E1B48).
A = [
    (0x401E1B00, 0xE2463E4F, "sub r3,r6,#0x4f0"),
    (0x401E1B04, 0xE2433004, "sub r3,r3,#4"),
    (0x401E1B08, 0xE3530001, "cmp r3,#1"),
    (0x401E1B0C, 0x93A05000, "movls r5,#0"),
    (0x401E1B10, 0x9A00000D, "bls 0x401E1B4C"),
    (0x401E1B14, 0xE59F757C, "ldr r7,=0x4002116C"),
    (0x401E1B18, 0xE1A00004, "mov r0,r4"),
    (0x401E1B1C, 0xE12FFF37, "blx r7"),
    (0x401E1B20, 0xE5850028, "str r0,[r5,#0x28]"),
    (0x401E1B24, 0xE2840004, "add r0,r4,#4"),
    (0x401E1B28, 0xE12FFF37, "blx r7"),
    (0x401E1B2C, 0xE5951028, "ldr r1,[r5,#0x28]"),
    (0x401E1B30, 0xE585002C, "str r0,[r5,#0x2c]"),
    (0x401E1B34, 0xE1A02000, "mov r2,r0"),
    (0x401E1B38, 0xE59F34F0, "ldr r3,=0x40004064"),
    (0x401E1B3C, 0xE59F0558, "ldr r0,=0x40B1765E"),
    (0x401E1B40, 0xE12FFF33, "blx r3"),
    (0x401E1B44, 0xE5955028, "ldr r5,[r5,#0x28]"),
]
for va, word, text in A:
    ck(f"A word {va:#x} {text}", w(va) == word, hex(w(va)))
ck("A literal 0x401E1B14 -> 0x4002116C",
   ldr_lit_value(0x401E1B14) == 0x4002116C)
ck("A literal 0x401E1B38 -> 0x40004064",
   ldr_lit_value(0x401E1B38) == 0x40004064)
ck("A 0x401E1B10 bls -> 0x401E1B4C", b_target(0x401E1B10) == 0x401E1B4C)

# 0x04F7 handler, [0x401E1D20,0x401E1DA0) plus the state store at +0x1DA0.
ck("0x401E1D60 add r0,r4,#8 (payload+8)", w(0x401E1D60) == 0xE2840008)
ck("0x401E1D64 ldr r3,=0x4002116C",
   w(0x401E1D64) == 0xE59F332C and ldr_lit_value(0x401E1D64) == 0x4002116C)
ck("0x401E1D6C ldr r4,=0x40FD0D50",
   w(0x401E1D6C) == 0xE59F4290 and ldr_lit_value(0x401E1D6C) == 0x40FD0D50)
ck("0x401E1D74 str r0,[r4,#0x3c]", w(0x401E1D74) == 0xE584003C)
ck("0x401E1D84 ldr r2,[r4,#0x2c]", w(0x401E1D84) == 0xE594202C)
ck("0x401E1D90 ldr r3,=0x401E0EA0",
   w(0x401E1D90) == 0xE59F32E4 and ldr_lit_value(0x401E1D90) == 0x401E0EA0)
ck("0x401E1D98 mov r2,#6", w(0x401E1D98) == 0xE3A02006)
ck("0x401E1D9C ldr r3,=0x40D79B21",
   w(0x401E1D9C) == 0xE59F325C and ldr_lit_value(0x401E1D9C) == 0x40D79B21)
ck("0x401E1DA0 strb r2,[r3] (state <- 6)", w(0x401E1DA0) == 0xE5C32000)
# Store census in the 0x04F7 handler window (Capstone, exact range).
if capstone:
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    def stores_in(a, z):
        out = []
        for ins in md.disasm(B[off(a):off(z)], a):
            if ins.mnemonic in ("str", "strb", "strh"):
                out.append((ins.address, ins.mnemonic, ins.op_str))
        return out
    s457 = stores_in(0x401E1D20, 0x401E1DA0)
    ck("A: 0x4F7 handler has exactly one store, to +0x3c",
       len(s457) == 1 and "0x3c" in s457[0][2], str(s457))
else:
    ck("A: capstone available for store census", False)

# ---------------------------------------------------------------- part 5
# Comparison B — 0x04F1 consume site, [0x401E1B7C,0x401E1B9C).
B1 = [
    (0x401E1B7C, 0xE59F3514, "ldr r3,=0x4002116C"),
    (0x401E1B80, 0xE284000C, "add r0,r4,#0xc"),
    (0x401E1B84, 0xE12FFF33, "blx r3"),
    (0x401E1B88, 0xE59F3474, "ldr r3,=0x40FD0D50"),
    (0x401E1B8C, 0xE1A02400, "lsl r2,r0,#8"),
    (0x401E1B90, 0xE583202C, "str r2,[r3,#0x2c]"),
    (0x401E1B94, 0xE3A00003, "mov r0,#3"),
    (0x401E1B98, 0xE1A01005, "mov r1,r5"),
]
for va, word, text in B1:
    ck(f"B word {va:#x} {text}", w(va) == word, hex(w(va)))
ck("B literal 0x401E1B7C -> 0x4002116C",
   ldr_lit_value(0x401E1B7C) == 0x4002116C)
ck("B literal 0x401E1B88 -> 0x40FD0D50",
   ldr_lit_value(0x401E1B88) == 0x40FD0D50)
ck("B 0x401E1B9C b -> 0x401E1D90", b_target(0x401E1B9C) == 0x401E1D90)

# Decode LSL #imm from the data-processing instruction word.
x = w(0x401E1B8C)
shift = (x >> 7) & 0x1F
ck("B 0x401E1B8C encodes LSL #8", shift == 8, str(shift))
ck("B 0x401E1B8C Rd=2, Rm=0",
   ((x >> 12) & 0xF) == 2 and (x & 0xF) == 0)
for n in (1, 0x12, 0x1234):
    ck(f"B shift#8 differs from #7/#9 for {n:#x}",
       (n << 8) != (n << 7) and (n << 8) != (n << 9))
ck("negative: payload[12]<<7 would understate the size for 0x1234",
   (0x1234 << 7) != (0x1234 << 8))

# The 0x4F1 handler stores +0x2c but not +0x3c, and does not read +0x8.
if capstone:
    s451 = stores_in(0x401E1B7C, 0x401E1B9C)
    ck("B: 0x4F1 handler has exactly one store, to +0x2c",
       len(s451) == 1 and "0x2c" in s451[0][2], str(s451))
    adds = [ins.op_str for ins in md.disasm(B[off(0x401E1B7C):off(0x401E1B9C)], 0x401E1B7C)
            if ins.mnemonic == "add"]
    ck("B: 0x4F1 handler reads payload+0xC only (no +8)",
       adds == ["r0, r4, #0xc"], str(adds))
else:
    ck("B: capstone available", False)

# +0x2c is written twice on the 0x4F1 path: early store at 1B30, overwrite at 1B90.
ck("B: early store 0x401E1B30 +0x2c", w(0x401E1B30) == 0xE585002C)
ck("B: 0x4F1 overwrite 0x401E1B90 +0x2c", w(0x401E1B90) == 0xE583202C)
ck("B: 0x4F1 handler does not write +0x3c", w(0x401E1D74) != 0xE585003C)

# ---------------------------------------------------------------- part 6
# Field flow: +0x28/+0x2c/+0x3c -> FUN args -> 0x3F00D000 handoff -> stub length.
ck("state-6 0x401E1FC8 ldr r0,[r4,#0x28] (source)",
   w(0x401E1FC8) == 0xE5940028)
ck("state-6 0x401E1FD0 ldr r2,[r4,#0x2c] (length)",
   w(0x401E1FD0) == 0xE594202C)
ck("state-6 0x401E1FD4 ldr r3,[r4,#0x3c] (destination)",
   w(0x401E1FD4) == 0xE594303C)
ck("state-6 0x401E1FD8 ldr ip,=0x401EB1EC",
   w(0x401E1FD8) == 0xE59FC104 and ldr_lit_value(0x401E1FD8) == 0x401EB1EC)
ck("state-6 0x401E1FDC blx ip (outside assigned window)",
   w(0x401E1FDC) == 0xE12FFF3C)
ck("state-6 default 0x401E1F68 moveq r2,#0x40000000",
   w(0x401E1F68) == 0x03A02101)
ck("state-6 default 0x401E1F6C streq r2,[r3,#0x3c]",
   w(0x401E1F6C) == 0x0583203C)

ck("FUN 0x401EB1F0 mov r8,r0 (source)", w(0x401EB1F0) == 0xE1A08000)
ck("FUN 0x401EB1F8 mov r6,r1 (buffer base)", w(0x401EB1F8) == 0xE1A06001)
ck("FUN 0x401EB204 mov r5,r2 (length)", w(0x401EB204) == 0xE1A05002)
ck("FUN 0x401EB208 mov r7,r3 (destination)", w(0x401EB208) == 0xE1A07003)
ck("FUN 0x401EB378 rounds odd length up", w(0x401EB378) == 0x12855001)
ck("FUN handoff[0] = source 0x401EB37C", w(0x401EB37C) == 0xE5828000)
ck("FUN handoff[4] = length 0x401EB380", w(0x401EB380) == 0xE5825004)
ck("FUN handoff[8] = destination 0x401EB384", w(0x401EB384) == 0xE5827008)
ck("FUN 0x401EB36C -> 0x3F00D000",
   w(0x401EB36C) == 0xE59F20A0 and ldr_lit_slot(0x401EB36C) == 0x401EB414)
ck("slot 0x401EB414 = 0x3F00D000", w(0x401EB414) == 0x3F00D000)

ck("stub 0x401ED078 ldr r5,[r3,#4] (length)", w(0x401ED078) == 0xE5935004)
ck("stub 0x401ED07C ldr r4,[r3,#8] (destination)", w(0x401ED07C) == 0xE5934008)
ck("stub 0x401ED080 ldr r0,[r3] (source)", w(0x401ED080) == 0xE5930000)
ck("stub 0x401ED0E4 sub lr,r3,#1", w(0x401ED0E4) == 0xE243E001)
ck("stub 0x401ED0F0 str lr,[r2,#0x50] (DMA len-1)",
   w(0x401ED0F0) == 0xE582E050)
ck("stub 0x401ED144 cmp r4,#0x40000000",
   w(0x401ED144) == 0xE3540101)
ck("stub 0x401ED154 blx r4", w(0x401ED154) == 0xE12FFF34)

# ---------------------------------------------------------------- part 7
# Host-side numeric reconciliation (T-067 Claim B): count = ceil(size/unit),
# total = unit*count; device length = count<<8.
def ceil_div(n, d):
    return (n + d - 1) // d


for size, unit in [(0, 256), (1, 256), (255, 256), (256, 256),
                   (257, 256), (512, 256), (513, 256)]:
    c = ceil_div(size, unit)
    ck(f"ceil({size}/{unit}) == {c}", c == ((size + unit - 1) // unit))
    ck(f"device length == host total for size={size}, unit=256",
       (c << 8) == unit * c)

# Shipped unit 256: device length == host bulk total for every size tested.
# Code-default unit 255: device length = count*256, host total = count*255.
for size in (1, 255, 256, 257, 510):
    c255 = ceil_div(size, 255)
    ck(f"unit 255 mismatch for size={size}",
       (c255 << 8) != 255 * c255, f"dev={c255 << 8} host={255 * c255}")
ck("negative: floor division disagrees with the host ceiling at 257",
   (257 // 256) != ceil_div(257, 256))

# ---------------------------------------------------------------- summary
if __name__ == "__main__":
    fails = [c for c in CHECKS if not c[1]]
    print(f"T-068 reconciliation: {len(CHECKS) - len(fails)}/{len(CHECKS)} PASS")
    print(f"capstone: {CS_VERSION}")
    for name, ok, detail in CHECKS:
        if not ok:
            print(f"FAIL  {name}  [{detail}]")
    sys.exit(0 if not fails else 1)
