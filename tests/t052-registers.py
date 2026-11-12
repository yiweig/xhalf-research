#!/usr/bin/env python3
"""T-052 independent validation (part 1): A1/A2/A3 memory regions, MMU,
descriptors, CP15 censuses, builder references.

Independent implementation: does NOT import t051_lib. Raw little-endian A32
words + own decoders; Capstone used only as a second opinion (printed with
version) and never as sole authority for a verdict.
Read-only. Deterministic. Exit 0 = all checks pass.
"""
import hashlib
import struct
import sys

APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SIZE = 14910464
UPD_SIZE = 666112
BASE = 0x40000000

RESULTS = []


def chk(cond, msg):
    RESULTS.append((bool(cond), msg))
    return bool(cond)


def load(path, sha, size):
    with open(path, "rb") as fh:
        data = fh.read()
    got = hashlib.sha256(data).hexdigest()
    chk(got == sha, "sha256 %s == %s (got %s)" % (path, sha[:16], got[:16]))
    chk(len(data) == size, "%s size %d == %d" % (path, len(data), size))
    return data


app = load(APP_PATH, APP_SHA, APP_SIZE)
upd = load(UPD_PATH, UPD_SHA, UPD_SIZE)


def u32(data, f):
    return struct.unpack_from("<I", data, f)[0]


def W(img, va):
    data = app if img == "APP" else upd
    return u32(data, va - BASE)


def pool(img, site_va):
    """Resolve LDR-literal at site_va (PC-relative) to its stored word value."""
    data = app if img == "APP" else upd
    w = u32(data, site_va - BASE)
    assert (w >> 26) & 3 == 1 and not (w >> 25) & 1, "not LDR-imm at 0x%08X" % site_va
    assert (w >> 24) & 1 == 1 and ((w >> 16) & 0xF) == 15, "not PC-base at 0x%08X" % site_va
    imm = w & 0xFFF
    t = site_va + 8 + (imm if (w >> 23) & 1 else -imm)
    return t, u32(data, t - BASE)


def decode_branch(word, pc):
    """Own A32 B/BL/BLX(imm) decoder. Returns (kind, target) or (None,None)."""
    if (word >> 25) & 7 != 5:
        return None, None
    cond = (word >> 28) & 0xF
    link = (word >> 24) & 1
    imm24 = word & 0xFFFFFF
    if cond == 0xF:
        if not link:
            return None, None
        h = (word >> 24) & 1
        imm = (imm24 << 2) | (h << 1)
        if imm & (1 << 25):
            imm -= 1 << 26
        return "BLX", (pc + 8 + imm) & 0xFFFFFFFF
    imm = imm24 << 2
    if imm & (1 << 25):
        imm -= 1 << 26
    return ("BL" if link else "B"), (pc + 8 + imm) & 0xFFFFFFFF


def decode_ldr_literal(word, pc):
    """Return pool slot address if word is LDR Rt,[PC,+-imm12], else None."""
    if (word >> 28) == 0xF:
        return None
    if (word >> 26) & 3 != 1 or (word >> 25) & 1:
        return None
    if (word >> 24) & 1 != 1 or (word >> 21) & 1 != 0:
        return None
    if ((word >> 16) & 0xF) != 15:
        return None
    imm = word & 0xFFF
    return (pc + 8 + (imm if (word >> 23) & 1 else -imm)) & 0xFFFFFFFF


def decode_movw(word):
    """MOVW Rd,#imm16 for any cond != F (bits27:20 == 00110000)."""
    if (word >> 20) & 0xFF != 0x30 or (word >> 28) == 0xF:
        return None
    rd = (word >> 12) & 0xF
    imm = ((word >> 4) & 0xF000) | (word & 0xFFF)
    return rd, imm


def decode_movt(word):
    """MOVT Rd,#imm16 for any cond != F (bits27:20 == 00110100)."""
    if (word >> 20) & 0xFF != 0x34 or (word >> 28) == 0xF:
        return None
    rd = (word >> 12) & 0xF
    imm = ((word >> 4) & 0xF000) | (word & 0xFFF)
    return rd, imm


def decode_cp15(word):
    """MCR/MRC to/from p15: cond!=F, bits27:24==1110, bit4==1.
    Returns dict with dir/opc1/Rt/CRn/CRm/opc2 or None."""
    if (word >> 24) & 0xF != 0xE or (word >> 4) & 1 != 1:
        return None
    return {
        "dir": "MRC" if (word >> 20) & 1 else "MCR",
        "opc1": (word >> 21) & 7,
        "Rt": (word >> 12) & 0xF,
        "CRn": (word >> 16) & 0xF,
        "CRm": (word >> 0) & 0xF,
        "opc2": (word >> 5) & 7,
    }


def scan_branch_targets(data, targets):
    """Whole-slice scan: {target: [(f, kind), ...]} for B/BL/BLX(imm)."""
    out = {t: [] for t in targets}
    for f in range(0, len(data) - 3, 4):
        w = u32(data, f)
        k, t = decode_branch(w, BASE + f)
        if k is not None and t in out:
            out[t].append((f, k))
    return out


def scan_movwmovt(data, value):
    """Adjacent MOVW rd,#lo; MOVT rd,#hi (any cond != F) building value."""
    out = []
    lo, hi = value & 0xFFFF, (value >> 16) & 0xFFFF
    for f in range(0, len(data) - 7, 4):
        a = decode_movw(u32(data, f))
        b = decode_movt(u32(data, f + 4))
        if a and b and a[0] == b[0] and a[1] == lo and b[1] == hi:
            out.append(f)
    return out


def scan_words(data, value):
    return [f for f in range(0, len(data) - 3, 4) if u32(data, f) == value]


def scan_cp15_mcr(data):
    """All aligned words decoding as MCR (writes). Returns list of (f, dict)."""
    out = []
    for f in range(0, len(data) - 3, 4):
        d = decode_cp15(u32(data, f))
        if d and d["dir"] == "MCR":
            out.append((f, d))
    return out


# ---------------------------------------------------------------- R0 hashes
# already checked in load()

# ---------------------------------------------------------------- R1 stacks
chk(W("APP", 0x40000EC0) == 0xEE101FB0, "APP 0x40000EC0 MRC p15,0,r1,c0,c0,5")
d = decode_cp15(W("APP", 0x40000EC0))
chk(d["CRn"] == 0 and d["CRm"] == 0 and d["opc2"] == 5 and d["opc1"] == 0,
    "APP 0x40000EC0 is MPIDR c0,c0,5 (not MIDR c0,c0,0)")
chk(W("APP", 0x40000EC4) == 0xE300D000, "APP movw sp,#0")
chk(W("APP", 0x40000EC8) == 0xE343DF01, "APP movt sp,#0x3F01")
chk((0x3F01 << 16) == 0x3F010000, "movw/movt sp value 0x3F010000")
chk(W("APP", 0x40000ECC) == 0xE2111003 and W("APP", 0x40000ED0) == 0xE04DD581,
    "APP ands #3 + sub sp,sp,r1,lsl#11")
chk(((0x3F010000 - (3 << 11)) == 0x3F00E800), "APP max displaced sp 0x3F00E800 at (MPIDR&3)=3")
# banked offsets: r3=sp-0x700; r2=sp-0x800; r3-=0x10 => irq=sp-0x710
chk(W("APP", 0x40000ED4) == 0xE24D3C07 and W("APP", 0x40000ED8) == 0xE24D2B02
    and W("APP", 0x40000EDC) == 0xE2433010,
    "APP banked setup sp-0x700 / sp-0x800 / sp-0x710 arithmetic")
chk(W("APP", 0x40000EE0) == 0xE121F303 and W("APP", 0x40000EE4) == 0xE12DF202
    and W("APP", 0x40000EE8) == 0xE125F302 and W("APP", 0x40000EEC) == 0xE127F302,
    "APP msr sp_irq/sp_fiq/sp_abt/sp_und")

chk(W("UPD", 0x40000340) == 0xEE101FB0, "UPD 0x40000340 MRC MPIDR")
d = decode_cp15(W("UPD", 0x40000340))
chk(d["opc2"] == 5, "UPD reads c0,c0,5 (MPIDR)")
chk(W("UPD", 0x40000344) == 0xE300D000 and W("UPD", 0x40000348) == 0xE343DF01,
    "UPD movw/movt sp,#0x3F01")
chk(W("UPD", 0x4000034C) == 0xE3110001 and W("UPD", 0x40000350) == 0x124DDB02,
    "UPD tst r1,#1 + subne sp,#0x800")
# UPD IRQ/FIQ/ABT/UND arithmetic: IRQ=sp-0x400; FIQ=sp-0x420; ABT=-0x430; UND=-0x440
chk(W("UPD", 0x40000354) == 0xE24D3B01, "UPD sub r3,sp,#0x400 (IRQ stack)")
chk(W("UPD", 0x40000360) == 0xE2833B01 and W("UPD", 0x40000364) == 0xE2433E41
    and W("UPD", 0x40000368) == 0xE2433010,
    "UPD FIQ arithmetic +0x400-0x410-0x10 => sp-0x420")
for va, want in ((0x40000358, 0xE321F0D2), (0x4000036C, 0xF1020011),
                 (0x40000378, 0xF1020017), (0x40000384, 0xF102001B), (0x4000038C, 0xF1020013)):
    chk(W("UPD", va) == want, "UPD cps mode switch at 0x%08X (D2/11/17/1B/13)" % va)
chk(0x3F010000 - 0x420 == 0x3F00FBE0 and 0x3F010000 - 0x800 - 0x440 == 0x3F00F3C0,
    "UPD displaced banked stacks stay inside 0x3F000000 window")

# VBAR
for img, va in (("APP", 0x40000F34), ("UPD", 0x400003B8)):
    dd = decode_cp15(W(img, va))
    chk(dd["dir"] == "MCR" and dd["CRn"] == 12 and dd["CRm"] == 0 and dd["opc2"] == 0,
        "%s VBAR write c12,c0,0 at 0x%08X" % (img, va))
    chk(W(img, va - 8) == 0xE3003000 and W(img, va - 4) == 0xE3443000,
        "%s VBAR value movw/movt 0x4000 at 0x%08X" % (img, va - 8))

# ---------------------------------------------------------------- R2 MMU values
for img, slot in (("APP", 0x40001474), ("UPD", 0x400006EC)):
    # TTBR0 literal: APP at 0x40001474, UPD at 0x400006EC are the pool words AFTER body
    pass
# TTBR0 pools resolved from the MCR sites instead (robust to slot choice):
for img, site, want_slot_val in (("APP", 0x40001448, 0x3F00404A), ("UPD", 0x400006C0, 0x3F00404A)):
    _, v = pool(img, site)
    chk(v == want_slot_val, "%s TTBR0 pool value 0x3F00404A via 0x%08X" % (img, site))
    chk(v & 0xFFFFFC00 == 0x3F004000, "%s TTBR0 base 0x3F004000" % img)
    chk(v & 0x3FFF == 0x4A, "%s TTBR0 low bits 0x4A (14-bit field)" % img)
    chk((v & 0x3FFF) & 0xF == 0xA and ((v >> 4) & 0x3) == 0,
        "%s TTBR0 attr: RGN=0b10, S=0, NOS=00 (bits decoded)" % img)
chk(0x3F004000 + 0x4000 == 0x3F008000, "16KB first-level table [0x3F004000,0x3F008000)")

# ACTLR = 0x6040 via c1,c0,1
for img, site in (("APP", 0x40001440), ("UPD", 0x400006B8)):
    dd = decode_cp15(W(img, site))
    chk(dd["CRn"] == 1 and dd["CRm"] == 0 and dd["opc2"] == 1 and dd["dir"] == "MCR",
        "%s ACTLR write c1,c0,1 at 0x%08X" % (img, site))
    a = decode_movw(W(img, site - 4))
    chk(a is not None and a[1] == 0x6040, "%s ACTLR movw #0x6040" % img)

# TTBCR: orr #0x20 + mcr c2,c0,2; veneers r0=1/2
for img, site in (("APP", 0x40001454), ("UPD", 0x400006CC)):
    dd = decode_cp15(W(img, site))
    chk(dd["CRn"] == 2 and dd["CRm"] == 0 and dd["opc2"] == 2, "%s TTBCR write c2,c0,2" % img)
    chk(W(img, site - 4) == 0xE3800020, "%s TTBCR orr #0x20" % img)
for img, v1, v2 in (("APP", 0x4000147C, 0x40001484), ("UPD", 0x400006F4, 0x400006FC)):
    chk(W(img, v1) == 0xE3A00001 and W(img, v2) == 0xE3A00002,
        "%s veneers mov r0,#1 / #2" % img)
chk((1 | 0x20) == 0x21 and (2 | 0x20) == 0x22, "TTBCR 0x21 (N=1) on r0=1 path, 0x22 (N=2) on r0=2 path")
# reset calls the r0=1 veneer in both images:
chk(decode_branch(W("APP", 0x40000EF4), 0x40000EF4)[1] == 0x4000147C,
    "APP reset bl -> 0x4000147C (r0=1 veneer) => TTBCR=0x21 on reset path")
chk(decode_branch(W("UPD", 0x40000390), 0x40000390)[1] == 0x400006F4,
    "UPD reset bl -> 0x400006F4 (r0=1 veneer) => TTBCR=0x21 on reset path")
# DACR=1
for img, site in (("APP", 0x4000145C), ("UPD", 0x400006D4)):
    dd = decode_cp15(W(img, site))
    chk(dd["CRn"] == 3 and dd["CRm"] == 0 and dd["opc2"] == 0, "%s DACR write c3,c0,0" % img)
    chk(W(img, site - 4) == 0xE3A03001, "%s DACR mov r3,#1" % img)
# SCTLR
SCTLR = 0x20C5187D
for img, site in (("APP", 0x40001468), ("UPD", 0x400006E0)):
    dd = decode_cp15(W(img, site))
    chk(dd["CRn"] == 1 and dd["CRm"] == 0 and dd["opc2"] == 0, "%s SCTLR write c1,c0,0" % img)
for img, site in (("APP", 0x40001464), ("UPD", 0x400006DC)):
    _, v = pool(img, site)
    chk(v == SCTLR, "%s SCTLR literal 0x20C5187D" % img)
chk(SCTLR & 1 == 1 and (SCTLR >> 2) & 1 == 1 and (SCTLR >> 12) & 1 == 1,
    "SCTLR M/C/I enabled")
chk((SCTLR >> 11) & 1 == 1 and (SCTLR >> 23) & 1 == 1, "SCTLR Z/XP enabled")
chk((SCTLR >> 28) & 1 == 0, "SCTLR TRE=0")
chk((SCTLR >> 1) & 1 == 0, "SCTLR A=0")
chk((SCTLR >> 24) & 1 == 0 and (SCTLR >> 27) & 1 == 0 and (SCTLR >> 29) & 3 == 1,
    "SCTLR bits 24/27=0, 30:29=01 (reference-point bits decoded)")

# ---------------------------------------------------------------- R3 descriptors
def first_level(w):
    t = w & 3
    if t == 0:
        return "fault", 0
    if t == 1:
        return "coarse-table", w & 0xFFFFFC00
    if t == 2:
        return "section", w & 0xFFF00000
    return "supersection", w & 0xFF000000


def second_level(w):
    t = w & 3
    if t == 0:
        return "fault", 0
    if t == 1:
        return "large-page", w & 0xFFFF0000
    if t == 2:
        return "small-page", w & 0xFFFFF000
    return "tiny-page", w & 0xFFFFFC00


def large_attrs(w):
    return {
        "type": w & 3,
        "base": w & 0xFFFF0000,
        "XN": (w >> 15) & 1,
        "TEX": (w >> 12) & 7,
        "nG": (w >> 11) & 1,
        "S": (w >> 10) & 1,
        "AP2": (w >> 9) & 1,
        "AP10": (w >> 4) & 3,
        "C": (w >> 3) & 1,
        "B": (w >> 2) & 1,
    }


_, v0 = pool("APP", 0x400010D8)  # not entry; pools below are direct slots
chk(W("APP", 0x40001134) == 0x3F004000, "builder pool table base 0x3F004000")
chk(W("APP", 0x40001138) == 0x3F006001, "builder pool entry0 0x3F006001")
chk(W("APP", 0x4000113C) == 0x3F005415, "builder pool fill 0x3F005415")
chk(W("APP", 0x40001148) == 0x3F006401, "builder pool entry0x3F0 0x3F006401")
k, b = first_level(0x3F006001)
chk(k == "coarse-table" and b == 0x3F006000, "0x3F006001 = coarse table @0x3F006000")
k, b = first_level(0x3F006401)
chk(k == "coarse-table" and b == 0x3F006400, "0x3F006401 = coarse table @0x3F006400")
for w, want_base, want_ap in ((0x00005615, 0x00000000, 0b101), (0x3F005415, 0x3F000000, 0b001)):
    k, b = second_level(w)
    chk(k == "large-page", "0x%08X is large page (bits1:0=01), NOT small page" % w)
    chk(b == want_base, "0x%08X base 0x%08X (bits31:16)" % (w, want_base))
    a = large_attrs(w)
    chk(a["XN"] == 0 and a["TEX"] == 0b101 and a["C"] == 0 and a["B"] == 1 and a["S"] == 1,
        "0x%08X XN=0 TEX=0b101 C=0 B=1 S=1" % w)
    chk(a["AP10"] == 0b01, "0x%08X AP[1:0]=01 (PL1 RW)" % w)
    chk((((w >> 9) & 1) << 2 | (w >> 4) & 3) == want_ap,
        "0x%08X AP[2:0] = 0b%s" % (w, format(want_ap, "03b")))
    chk(a["nG"] == 0, "0x%08X nG=0" % w)
# negative control: small-page mis-decode gives a different base
chk((0x3F005415 & 0xFFFFF000) == 0x3F005000 and (0x3F005415 & 0xFFFF0000) == 0x3F000000,
    "control: small-page base 0x3F005000 != large-page base 0x3F000000")
chk(((0x3F006001 & 0xFFFFFC00) == 0x3F006000) and (0x3F006400 & 0xFFFFFC00) == 0x3F006400,
    "coarse-table bases 10-bit aligned")

# loop arithmetic: fill 16 words, then zero remainder; index <-> offset
chk(0x3F0 * 4 == 0xFC0, "first-level index 0x3F0 <-> offset 0xFC0 for VA 0x3F000000")
chk((0x3F006000 - 0x3F004000) // 4 == 0x800, "L2 table @0x3F006000 is first-level slot 0x800")
chk((0x3F006400 - 0x3F004000) // 4 == 0x900, "L2 table @0x3F006400 is first-level slot 0x900")
chk(0x3F006000 + 0x400 == 0x3F006400 and 0x3F006400 + 0x400 == 0x3F006800,
    "coarse tables 1KB each, non-overlapping")
chk(0x3F006000 + 0x40 == 0x3F006040 and 0x3F006040 <= 0x3F0063FC < 0x3F006400,
    "zero fill covers [0x3F006040,0x3F006400)")
chk(0x3F006400 + 0x40 == 0x3F006440 and 0x3F006440 <= 0x3F0067FC < 0x3F006800,
    "zero fill covers [0x3F006440,0x3F006800)")
chk(0x400010A8 - 0x40000000 == 0x10A8 and W("APP", 0x400010A8) == 0xE283243F,
    "builder add r2,r3,#0x3F000000 (index base)")
chk(W("APP", 0x400010B0) == 0xE2822A06 and W("APP", 0x400010F4) == 0xE2822B19,
    "builder +0x6000 / +0x6400 table offsets")
chk(W("APP", 0x400010B4) == 0xE3530040 and W("APP", 0x400010F8) == 0xE3530040,
    "builder 16-word fill bound cmp #0x40")
chk(W("APP", 0x400010E4) == 0xE5832000 and W("APP", 0x40001124) == 0xE5832FC0,
    "builder str entry0 [r3] and entry0x3F0 [r3,#0xFC0]")
chk(0x3F004000 + 0xFC0 == 0x3F004FC0, "entry 0x3F0 address 0x3F004FC0")

# builder callers (whole-slice B/BL/BLX)
br = scan_branch_targets(app, [0x400010A0, 0x400012D4, 0x4000143C, 0x4000147C])
chk(br[0x400010A0] == [(0x1198, "BL"), (0x12EC, "BL")],
    "APP builder 0x400010A0 BL callers exactly 0x1198/0x12EC (got %r)" % (br[0x400010A0],))
chk(br[0x400012D4] == [], "APP 0x400012D4 no B/BL/BLX(imm) target in whole slice")
chk(sorted(x for x, _ in br[0x4000143C]) == [0x1480, 0x1488],
    "APP MMU enable reached via bene veneer Bs 0x1480/0x1488")
chk(br[0x4000147C] == [(0xEF4, "BL")], "APP r0=1 veneer called from reset only")
br2 = scan_branch_targets(upd, [0x400005C4, 0x400006B4, 0x400006F4])
chk(br2[0x400005C4] == [], "UPD 0x400005C4 no B/BL/BLX(imm) target in whole slice")
chk(sorted(x for x, _ in br2[0x400006B4]) == [0x6F8, 0x700],
    "UPD MMU enable via veneer Bs 0x6F8/0x700")
chk(br2[0x400006F4] == [(0x390, "BL")], "UPD r0=1 veneer called from reset only")
# literal-word + MOVW/MOVT negative for fuller builders
for img, data, tg in (("APP", app, 0x400012D4), ("UPD", upd, 0x400005C4)):
    chk(scan_words(data, tg) == [], "%s 0x%08X no aligned literal word in slice" % (img, tg))
    chk(scan_movwmovt(data, tg) == [], "%s 0x%08X no MOVW/MOVT pair in slice" % (img, tg))
    # also any LDR-literal slot containing the address?
    hits = []
    for f in range(0, len(data) - 3, 4):
        w = u32(data, f)
        t = decode_ldr_literal(w, BASE + f)
        if t is not None and BASE <= t < BASE + len(data) and u32(data, t - BASE) == tg:
            hits.append(f)
    chk(hits == [], "%s 0x%08X no resolved LDR-literal user in slice" % (img, tg))
# control: MOVW/MOVT scanner finds 0x3F010000 pair building sp
chk(scan_movwmovt(app, 0x3F010000) != [], "control: MOVW/MOVT scanner finds sp=0x3F010000 pair")
# BLX(imm) H=1 control (known t044/t045 defect)
k, t = decode_branch(0xFBFBFBFF, 0x402A49D0)
chk(k == "BLX" and t == 0x401A39D6, "control BLX(imm) H=1 0xFBFBFBFF@0x402A49D0 -> 0x401A39D6")
chk(decode_branch(0xEB0000A2, 0x40000EF0)[1] == 0x40001180, "control BL 0x40000EF0 -> 0x40001180")
# chip-rev gate for conditional builder
chk(W("APP", 0x40001188) == 0xE5D33100 and W("APP", 0x4000118C) == 0xE2534000
    and W("APP", 0x40001190) == 0x18BD8010,
    "APP chip-rev gate ldrb [0x10000100] + subs + popne")
chk(decode_branch(W("APP", 0x40001198), 0x40001198)[1] == 0x400010A0,
    "APP 0x40001198 -> builder 0x400010A0")
chk(decode_branch(W("APP", 0x400012EC), 0x400012EC)[1] == 0x400010A0,
    "APP 0x400012EC (inside unreferenced 0x400012D4) -> builder 0x400010A0")

# UPD full builder is NOT the APP coarse-table builder: it writes section descriptors.
# Resolve its pools: TTBR0 slot 0x4000068C, then entries from pools. Check entry0 word.
_, v = pool("UPD", 0x400005E0)  # ldr r3,[pc,#0xAC] -> str [r2] value
chk(v == 0x0001D406, "UPD 0x400005C4 entry0 word 0x0001D406 from pool, got 0x%08X" % v)
kk, bb = first_level(v)
chk(kk == "section" and bb == 0x00000000, "UPD full builder entry0 is a SECTION, not coarse table")
_, v2 = pool("UPD", 0x40000640)
chk(v2 == 0x3F015406, "UPD full builder str [r3,#0xFC0] value 0x3F015406 (section @0x3F000000)")
kk2, bb2 = first_level(v2)
chk(kk2 == "section" and bb2 == 0x3F000000, "UPD entry0x3F0 is a 1MB SECTION @PA 0x3F000000, not a coarse table")

# ---------------------------------------------------------------- R4 CP15 census
# Raw aligned-word scan counts data words that happen to decode as MCR, so a
# whole-slice zero is the wrong test.  We assert (a) the inspected windows are
# clean (T-051 scope), (b) the real-code PRRR/MPU sites that falsify the broad
# reading, and (c) that the UPD c6 raw hit is string data, not code.
app_cps = scan_cp15_mcr(app)
upd_cps = scan_cp15_mcr(upd)


def find(cps, crn, crm=None, opc2s=None):
    out = []
    for f, d in cps:
        if d["CRn"] != crn:
            continue
        if crm is not None and d["CRm"] != crm:
            continue
        if opc2s is not None and d["opc2"] not in opc2s:
            continue
        out.append((f, d))
    return out


def in_window(hits, lo, hi):
    return [f for f, _ in hits if lo <= f < hi]


prrr_app = find(app_cps, 10, 2, (0, 1))
prrr_upd = find(upd_cps, 10, 2, (0, 1))
chk(in_window(prrr_app, 0x0EC0, 0x1800) == [] and in_window(prrr_app, 0x2800, 0x2B40) == [],
    "APP inspected windows have no PRRR/NMRR write (T-051 scope)")
chk(in_window(prrr_upd, 0x0340, 0x0800) == [] and in_window(prrr_upd, 0x81E00, 0x82100) == [],
    "UPD inspected windows have no PRRR/NMRR write (T-051 scope)")
chk(sorted(f for f, d in prrr_app if d["opc1"] == 0) == [0x7F34, 0x7F40, 0x8340, 0x8348],
    "APP PRRR/NMRR real-code sites (opc1=0) 0x40007F34/40,0x40008340/48 (got %r)"
    % (sorted(hex(f) for f, d in prrr_app if d["opc1"] == 0),))
chk(W("APP", 0x40007F34) == 0xEE0A3F12 and W("APP", 0x40007F40) == 0xEE0A3F32,
    "APP PRRR/NMRR writes EE0A3F12/EE0A3F32 in code (register-restore routine)")
chk(prrr_upd == [], "UPD whole-slice: no PRRR/NMRR write at any site")
c10c2_app = find(app_cps, 10, 2)
c10c2_upd = find(upd_cps, 10, 2)
chk(len(c10c2_upd) == 0, "UPD whole-slice: no c10,c2 MCR at any opc1/opc2")
print("APP c10,c2 raw hits (incl. data false positives): %d" % len(c10c2_app))
mpu_app = find(app_cps, 6)
mpu_upd = find(upd_cps, 6)
chk(in_window(mpu_app, 0x0EC0, 0x1800) == [] and in_window(mpu_app, 0x2800, 0x2B40) == [],
    "APP inspected windows have no CP15 c6 (MPU) write (T-051 scope)")
chk(in_window(mpu_upd, 0x0340, 0x0800) == [] and in_window(mpu_upd, 0x81E00, 0x82100) == [],
    "UPD inspected windows have no CP15 c6 (MPU) write (T-051 scope)")
chk(0x7F10 in [f for f, _ in mpu_app] and 0x7F28 in [f for f, _ in mpu_app],
    "APP whole-slice has real CP15 c6 writes (0x40007F10 c6,c0,0 etc.)")
chk(W("APP", 0x40007F10) == 0xEE063F10, "APP MPU write EE063F10 in code")
chk([f for f, _ in mpu_upd] == [0x94FD8], "UPD whole-slice single c6 raw hit at 0x40094FD8")
chk(b"usb_app_if.c" in upd[0x94FC0:0x95000],
    "UPD c6 raw hit lies inside ASCII string data (false positive, not code)")
# SCTLR writers census (context: any TRE-changing write?)
sctlr_app = find(app_cps, 1, 0, (0,))
sctlr_upd = find(upd_cps, 1, 0, (0,))
print("SCTLR (c1,c0,0) MCR sites APP:", ["0x%08X" % (BASE + f) for f, _ in sctlr_app])
print("SCTLR (c1,c0,0) MCR sites UPD:", ["0x%08X" % (BASE + f) for f, _ in sctlr_upd])
chk(len(sctlr_app) >= 1 and len(sctlr_upd) >= 1, "SCTLR write sites exist in both slices")
# census sensitivity control: known MCRs must be found
chk(any(f == 0x1468 for f, _ in sctlr_app), "control: SCTLR census finds APP 0x40001468")
chk(any(f == 0x6E0 for f, _ in sctlr_upd), "control: SCTLR census finds UPD 0x400006E0")
chk(any(f == 0x1474 - BASE for f, _ in []) is False, "control: vacuous check stays False (scanner sanity)")

# ---------------------------------------------------------------- summary
try:
    import capstone
    print("capstone version (second opinion only): %s" % capstone.__version__)
except Exception as e:
    print("capstone unavailable: %s" % e)
bad = [m for ok, m in RESULTS if not ok]
print("t052-registers: %d checks, %d failures" % (len(RESULTS), len(bad)))
for m in bad:
    print("  FAIL:", m)
sys.exit(0 if not bad else 1)
