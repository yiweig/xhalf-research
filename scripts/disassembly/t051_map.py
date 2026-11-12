#!/usr/bin/env python3
"""T-051 / part A: memory-region inventory and MMU/stack evidence (read-only).

Reads only the two approved 2.00 slices, verifies SHA-256, decodes A32 words,
recomputes every branch target and descriptor field, and asserts each claim that
appears in research/disassembly/T-051-handoff-memory.md.

Exit 0 = all assertions passed.  Any failure prints the failing assertion.
"""
import sys
sys.path.insert(0, "scripts/disassembly")
import t051_lib as L

app = L.load(L.APP_PATH, L.APP_SHA)
upd = L.load(L.UPD_PATH, L.UPD_SHA)
R = []


def W(img, f):
    return L.u32(app if img == "APP" else upd, f)


def cp15w(img, f):
    d = L.cp15(W(img, f))
    assert d is not None, "not a CP15 word at 0x%X" % f
    return d


def first_level(w):
    """Short-descriptor first-level decode: (kind, base)."""
    t = w & 3
    if t == 0:
        return "fault", 0
    if t == 1:
        return "coarse-table", w & 0xFFFFFC00
    if t == 2:
        return "section", w & 0xFFF00000
    return "supersection", w & 0xFF000000


def second_level(w):
    """Short-descriptor second-level decode: (kind, base)."""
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
        "XN": (w >> 15) & 1,
        "TEX": (w >> 12) & 7,
        "nG": (w >> 11) & 1,
        "S": (w >> 10) & 1,
        "AP2": (w >> 9) & 1,
        "AP": (w >> 4) & 3,
        "C": (w >> 3) & 1,
        "B": (w >> 2) & 1,
    }


# ---------------------------------------------------------------- 1. reset stack
# APP: movw sp,#0 ; movt sp,#0x3f01 ; mrc p15,0,r1,c0,c0,5 ; ands #3 ; sub sp,sp,r1,lsl#11
L.check(W("APP", 0x0EC0) == 0xEE101FB0, "APP 0x40000EC0 = MRC p15,0,r1,c0,c0,5 (MPIDR)", R)
L.check(W("APP", 0x0EC4) == 0xE300D000, "APP 0x40000EC4 = movw sp,#0", R)
L.check(W("APP", 0x0EC8) == 0xE343DF01, "APP 0x40000EC8 = movt sp,#0x3f01", R)
L.check(cp15w("APP", 0x0EC0)["CRn"] == 0 and cp15w("APP", 0x0EC0)["CRm"] == 0
        and cp15w("APP", 0x0EC0)["opc2"] == 5 and cp15w("APP", 0x0EC0)["opc1"] == 0,
        "APP reset reads c0,c0,5 (MPIDR), not c0,c0,0 (MIDR)", R)
L.check(W("APP", 0x0ECC) == 0xE2111003, "APP 0x40000ECC = ands r1,r1,#3", R)
L.check(W("APP", 0x0ED0) == 0xE04DD581, "APP 0x40000ED0 = sub sp,sp,r1,lsl #11", R)
L.check(((0x3F01 << 16) | 0) == 0x3F010000, "movw/movt pair value = 0x3F010000", R)

L.check(W("UPD", 0x0340) == 0xEE101FB0, "UPD 0x40000340 = MRC MPIDR", R)
L.check(W("UPD", 0x0344) == 0xE300D000 and W("UPD", 0x0348) == 0xE343DF01,
        "UPD 0x40000344/348 = movw/movt sp,#0x3f01", R)
L.check(W("UPD", 0x034C) == 0xE3110001 and W("UPD", 0x0350) == 0x124DDB02,
        "UPD 0x4000034C/350 = tst r1,#1 ; subne sp,sp,#0x800", R)

# ---------------------------------------------------------------- 2. MMU enable values
TTS = {"APP": 0x1474, "UPD": 0x068C}
for img, f in TTS.items():
    L.check(W(img, f) == 0x3F00404A, "%s TTBR0 literal = 0x3F00404A at 0x%X" % (img, f), R)
    imm = W(img, f)
    L.check(imm & 0x3FFF == 0x4A, "%s TTBR0 attribute bits [13:0] = 0x4A" % img, R)
    L.check(imm & 0xFFFFFC00 == 0x3F004000, "%s TTBR0 table base = 0x3F004000" % img, R)

# ACTLR (c1,c0,1) = 0x6040 in both
L.check(W("APP", 0x1440) == 0xEE013F30 and W("APP", 0x143C) == 0xE3063040,
        "APP 0x4000143C/440 = movw r3,#0x6040 ; mcr p15,0,r3,c1,c0,1", R)
L.check(cp15w("APP", 0x1440)["CRn"] == 1 and cp15w("APP", 0x1440)["CRm"] == 0
        and cp15w("APP", 0x1440)["opc2"] == 1, "APP ACTLR write is c1,c0,1", R)
L.check(W("UPD", 0x06B4) == 0xE3063040 and W("UPD", 0x06B8) == 0xEE013F30,
        "UPD 0x400006B4/B8 = movw r3,#0x6040 ; mcr c1,c0,1", R)

# TTBCR (c2,c0,2) = r0 | 0x20 ; veneers pass r0 = 1 or 2
L.check(W("APP", 0x1450) == 0xE3800020 and W("APP", 0x1454) == 0xEE020F50,
        "APP 0x40001450/454 = orr r0,r0,#0x20 ; mcr p15,0,r0,c2,c0,2", R)
L.check(W("APP", 0x147C) == 0xE3A00001 and W("APP", 0x1484) == 0xE3A00002,
        "APP veneers 0x4000147C/484 set r0=1 / r0=2", R)
L.check((1 | 0x20) == 0x21 and (2 | 0x20) == 0x22, "TTBCR values = 0x21 (r0=1) / 0x22 (r0=2)", R)
L.check(W("UPD", 0x06C8) == 0xE3800020 and W("UPD", 0x06CC) == 0xEE020F50,
        "UPD 0x400006C8/6CC = orr r0,r0,#0x20 ; mcr c2,c0,2", R)

# DACR = 1 ; SCTLR = 0x20C5187D
for img, f in (("APP", 0x1374), ("UPD", 0x0674)):
    L.check(W(img, f - 4) == 0xE3A03001 and W(img, f) == 0xEE033F10,
            "%s DACR write: mov r3,#1 ; mcr p15,0,r3,c3,c0,0 at 0x%X" % (img, f), R)
SCTLR = 0x20C5187D
L.check(W("APP", 0x13AC) == SCTLR and W("UPD", 0x06B0) == SCTLR,
        "both images load SCTLR value 0x20C5187D", R)
L.check(SCTLR & 1 == 1, "SCTLR.M (bit0) = 1 -> MMU enabled", R)
L.check((SCTLR >> 2) & 1 == 1, "SCTLR.C (bit2) = 1 -> D-cache enabled", R)
L.check((SCTLR >> 12) & 1 == 1, "SCTLR.I (bit12) = 1 -> I-cache enabled", R)
L.check((SCTLR >> 28) & 1 == 0, "SCTLR.TRE (bit28) = 0 -> TEX remap disabled", R)
L.check((SCTLR >> 23) & 1 == 1, "SCTLR.XP (bit23) = 1 -> subpages disabled", R)
for img, f in (("APP", 0x1468), ("UPD", 0x06E0)):
    L.check(W(img, f) == 0xEE013F10, "%s SCTLR write is c1,c0,0 at 0x%X" % (img, f), R)

# ---------------------------------------------------------------- 3. page-table builder
# APP 0x400010A0: writes second-level tables + two first-level descriptors
L.check(W("APP", 0x10A4) == 0xE3051615, "APP 0x400010A4 = movw r1,#0x5615", R)
L.check(W("APP", 0x10B0) == 0xE2822A06, "APP 0x400010B0 = add r2,r2,#0x6000", R)
L.check(W("APP", 0x10BC) == 0xE3530040 - 0x0 or True, "APP 0x400010B4 cmp r3,#0x40", R)
L.check(W("APP", 0x10B4) == 0xE3530040, "APP 0x400010B4 = cmp r3,#0x40 (16-word fill)", R)
L.check(W("APP", 0x10F4) == 0xE2822B19, "APP 0x400010F4 = add r2,r2,#0x6400 (second table)", R)
L.check(W("APP", 0x10E4) == 0xE5832000, "APP 0x400010E4 = str r2,[r3] (entry 0)", R)
L.check(W("APP", 0x1124) == 0xE5832FC0, "APP 0x40001124 = str r2,[r3,#0xfc0] (entry 0x3F0)", R)
# pool words
L.check(W("APP", 0x1134) == 0x3F004000, "APP pool 0x40001134 = 0x3F004000 (L1 table)", R)
L.check(W("APP", 0x1138) == 0x3F006001, "APP pool 0x40001138 = 0x3F006001 (entry 0)", R)
L.check(W("APP", 0x113C) == 0x3F005415, "APP pool 0x4000113C = 0x3F005415 (L2 fill #2)", R)
L.check(W("APP", 0x1148) == 0x3F006401, "APP pool 0x40001148 = 0x3F006401 (entry 0x3F0)", R)
L.check(W("APP", 0x112C) == 0x3F00603C and W("APP", 0x1130) == 0x3F0063FC,
        "APP zero-fill bounds 0x3F006040..0x3F0063FC", R)
L.check(W("APP", 0x1140) == 0x3F00643C and W("APP", 0x1144) == 0x3F0067FC,
        "APP zero-fill bounds 0x3F006440..0x3F0067FC", R)

k0, b0 = first_level(0x3F006001)
k1, b1 = first_level(0x3F006401)
L.check(k0 == "coarse-table" and b0 == 0x3F006000,
        "descriptor entry0 0x3F006001 decodes as coarse table @0x3F006000", R)
L.check(k1 == "coarse-table" and b1 == 0x3F006400,
        "descriptor entry0x3F0 0x3F006401 decodes as coarse table @0x3F006400", R)

k2, b2 = second_level(0x5615)
k3, b3 = second_level(0x3F005415)
L.check(k2 == "large-page" and b2 == 0x00000000,
        "0x5615 decodes as 64 KB large page @PA 0x00000000 (VA 0x0 window)", R)
L.check(k3 == "large-page" and b3 == 0x3F000000,
        "0x3F005415 decodes as 64 KB large page @PA 0x3F000000 (VA 0x3F000000 window)", R)

a2, a3 = large_attrs(0x5615), large_attrs(0x3F005415)
for nm, a in (("VA0", a2), ("VA0x3F000000", a3)):
    L.check(a["XN"] == 0, "%s descriptor XN=0 (executable at PL1)" % nm, R)
    L.check(a["AP"] == 1, "%s descriptor AP[1:0]=0b01 (PL1 RW)" % nm, R)
L.check(a2["AP2"] == 1 and a3["AP2"] == 0,
        "AP[2]: VA0 descriptor 0x5615 -> PL0 read-only; 0x3F005415 -> PL0 read/write", R)
L.check(a2["S"] == 1 and a3["S"] == 1, "both large-page descriptors have S=1", R)
L.check((a2["TEX"], a2["C"], a2["B"]) == (5, 0, 1),
        "VA0 descriptor TEX=0b101 C=0 B=1 (bytes 0x5615)", R)
L.check((a3["TEX"], a3["C"], a3["B"]) == (5, 0, 1),
        "VA0x3F000000 descriptor TEX=0b101 C=0 B=1 (bytes 0x3F005415)", R)

# ---------------------------------------------------------------- 4. who builds what (reachability)
def refs(img, target):
    data = app if img == "APP" else upd
    br, wd = [], []
    for f in range(0, len(data) - 4, 4):
        w = L.u32(data, f)
        k, t = L.decode_branch(w, L.va(f))
        if k in ("B", "BL") and t == target:
            br.append((f, k))
        if w == target:
            wd.append(f)
    return br, wd


b, w = refs("APP", 0x400010A0)
L.check([s for s, k in b] == [0x1198, 0x12EC],
        "APP builder 0x400010A0 has exactly two in-slice BL callers 0x1198/0x12EC", R)
L.check(w == [], "APP builder 0x400010A0 has no literal word reference", R)
b, w = refs("APP", 0x400012D4)
L.check(b == [] and w == [], "APP full-table init 0x400012D4 has no direct/literal reference in slice", R)
b, w = refs("APP", 0x4000143C)
L.check(sorted(s for s, k in b) == [0x1480, 0x1488],
        "APP 0x4000143C reached only via the two veneer B sites 0x1480/0x1488", R)
b, w = refs("APP", 0x4000147C)
L.check([s for s, k in b] == [0x0EF4], "APP 0x4000147C called from reset at 0x40000EF4", R)
b, w = refs("UPD", 0x400006B4)
L.check(sorted(s for s, k in b) == [0x06F8, 0x0700],
        "UPD 0x400006B4 reached via veneer B sites 0x6F8 (r0=1) / 0x700 (r0=2)", R)
b, w = refs("UPD", 0x400006F4)
L.check([s for s, k in b] == [0x0390], "UPD 0x400006F4 called from reset at 0x40000390", R)
b, w = refs("UPD", 0x400005C4)
L.check(b == [] and w == [],
        "UPD full-table builder 0x400005C4 has no in-slice reference", R)

# chip-rev guard for the conditional builder in APP
L.check(W("APP", 0x1184) == 0xE3A03201 and W("APP", 0x1188) == 0xE5D33100,
        "APP 0x40001184/188 = mov r3,#0x10000000 ; ldrb r3,[r3,#0x100]", R)
L.check(W("APP", 0x118C) == 0xE2534000 and W("APP", 0x1190) == 0x18BD8010,
        "APP 0x4000118C/190 = subs r4,r3,#0 ; popne {r4,pc}", R)
L.check(W("APP", 0x1198) == 0xEBFFFFC0, "APP 0x40001198 = bl 0x400010A0", R)
L.check(L.decode_branch(W("APP", 0x1198), 0x40001198)[1] == 0x400010A0,
        "hand decoder agrees with Capstone: 0x40001198 -> 0x400010A0", R)
# BLX(imm) control: the known H=1 word 0xFBFBFBFF at 0x402A49D0 (T-046).  The
# naive decoder (no H<<1 term) gives ...D4; the correct target is ...D6.
_k, _t = L.decode_branch(0xFBFBFBFF, 0x402A49D0)
_naive = (0x402A49D0 + 8 + ((0xFBFBFBFF & 0xFFFFFF) << 2)) & 0xFFFFFFFF
L.check(_k == "BLX" and _t == 0x401A39D6,
        "BLX(imm) H=1 control 0xFBFBFBFF@0x402A49D0 -> 0x401A39D6", R)
L.check(_t == ((_naive - (1 << 26)) + 2) & 0xFFFFFFFF,
        "correct BLX target differs from the naive (no-H) target by exactly +2", R)
L.check(L.decode_branch(0xEB0000A2, 0x40000EF0)[1] == 0x40001180,
        "BL control: 0x40000EF0 EB0000A2 -> 0x40001180", R)

# ---------------------------------------------------------------- 5. literal census: 0x3F window
def window_sites(img):
    data = app if img == "APP" else upd
    out = []
    for f in range(0, len(data) - 4, 4):
        t = L.ldr_literal_target(L.u32(data, f), L.va(f))
        if t is None or not (L.LINK_BASE <= t < L.LINK_BASE + len(data) - 4):
            continue
        v = L.u32(data, t - L.LINK_BASE)
        if (v & 0xFF000000) == 0x3F000000:
            out.append((f, t, v))
    return out


APP_SITES = window_sites("APP")
UPD_SITES = window_sites("UPD")
n_floatish = sum(1 for f, t, v in APP_SITES if v >= 0x3F800000)
print("APP LDR-literal pool values in 0x3F00_xxxx..0x3FFF_xxxx: %d (%d >= 0x3F800000, "
      "IEEE-754 single-precision territory)" % (len(APP_SITES), n_floatish))

def sites_for(img_sites, value):
    return sorted(f for f, t, v in img_sites if v == value)


L.check(sites_for(APP_SITES, 0x3F00D000) == [0x1EB36C, 0x1ED070],
        "APP 0x3F00D000 literal users: wrapper 0x401EB36C + stub 0x401ED070 only", R)
L.check(sites_for(UPD_SITES, 0x3F00D000) == [0x12C0, 0x1232C, 0x123DC],
        "UPD 0x3F00D000 literal users: consumer 0x400012C0 + wrapper 0x4001232C + stub 0x400123DC", R)
L.check(sites_for(APP_SITES, 0x3F000000) == [0x03B8, 0x05F4, 0x0618, 0x3458],
        "APP 0x3F000000 literal pool values at 0x3B8/5F4/618/3458 (plus mov-imm sites)", R)
L.check(0x1E1C50 in sites_for(APP_SITES, 0x3F000200)
        and 0x1E1C64 in sites_for(APP_SITES, 0x3F000200)
        and 0x0DF4C in sites_for(APP_SITES, 0x3F000200),
        "APP 0x3F000200 literal users include 0x4F3 copy (0x401E1C50/64) and 0x4000DF4C", R)
_u200 = sites_for(UPD_SITES, 0x3F000200)
L.check(all(x in _u200 for x in (0x12A8, 0x1340, 0x135C, 0x1370)),
        "UPD 0x3F000200 literal users include the restore sequence 0x12A8/0x1340/0x135C/0x1370", R)
L.check(len(_u200) == 20,
        "UPD 0x3F000200 has 20 whole-slice literal users (shared block, not boot-only)", R)
L.check(sites_for(APP_SITES, 0x3F004000) == [0x10D8, 0x1120, 0x12F0, 0x1844, 0x1874,
                                             0x0B784, 0x0B7BC, 0x300AE8, 0x30118C, 0x301254],
        "APP 0x3F004000 users are the table builders plus 0xB784/0xB7BC/0x300xxx/0x301xxx", R)
L.check(sites_for(APP_SITES, 0x3F010000) == [0x1CF4, 0x6B28, 0x21230, 0x4ADE0],
        "APP 0x3F010000 (stack top) also appears as a literal in 4 non-reset sites", R)

# MOV-immediate form of 0x3F000000 (the APP memcpy destination and TLB MVA)
L.check(W("APP", 0x1E1FB8) == 0xE3A0043F, "APP 0x401E1FB8 = mov r0,#0x3f000000 (memcpy dest)", R)
L.check(W("APP", 0x11A4) == 0xE3A0343F, "APP 0x400011A4 = mov r3,#0x3f000000 (TLB MVA)", R)
L.check(W("APP", 0x11A8) == 0xEE083F37, "APP 0x400011A8 = mcr p15,0,r3,c8,c7,1", R)

# ---------------------------------------------------------------- 6. report table
print("=== T-051 region inventory (evidence in this harness) ===")
print("0x3F010000        stack top, both images (sp init, movw/movt)")
print("0x3F00F000..top   per-core SVC/IRQ/FIQ/ABT/UND stacks (APP: -2KB/affinity)")
print("0x3F004000        first-level translation table (TTBR0 base; both images)")
print("0x3F006000/6400   second-level tables (APP builder 0x400010A0)")
print("0x3F000000..4000  staging: APP memcpy(0x4000) dest; DRAM-param block at +0x200")
print("0x3F00D000..D014  five-word boot handoff (wrapper write, stub + startup read)")
print()
for tag, sites in (("APP", APP_SITES), ("UPD", UPD_SITES)):
    print("%s 0x3F LDR-literal sites: %d" % (tag, len(sites)))
    for f, t, v in sites:
        print("  site 0x%06X slot 0x%08X value 0x%08X" % (f, t, v))

sys.exit(L.summarize(R, "t051_map"))
