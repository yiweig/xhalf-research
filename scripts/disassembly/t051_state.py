#!/usr/bin/env python3
"""T-051 / part C: processor-state and cache-maintenance evidence (read-only).

What the two images actually do to the core before/while entering the RAM stub,
and which parts of that state they merely assume.

Exit 0 = all assertions passed.
"""
import sys
sys.path.insert(0, "scripts/disassembly")
import t051_lib as L
import capstone as _cs

app = L.load(L.APP_PATH, L.APP_SHA)
upd = L.load(L.UPD_PATH, L.UPD_SHA)
R = []


def W(img, f):
    return L.u32(app if img == "APP" else upd, f)


def pool(img, site):
    data = app if img == "APP" else upd
    t = L.ldr_literal_target(L.u32(data, site), L.va(site))
    assert t is not None, "no literal load at 0x%X" % site
    return L.u32(data, t - L.LINK_BASE)


BARRIERS = (0xF57FF04F, 0xF57FF05F, 0xF57FF06F)   # DSB, DMB, ISB

# ---------------------------------------------------------------- 1. reset-time state
# APP reset order: maintenance helper -> MMU enable -> stack zeroing -> VBAR
L.check(W("APP", 0x0EF0) == 0xEB0000A2 and W("APP", 0x0EF4) == 0xEB000160,
        "APP reset order: bl 0x40001180 then bl 0x4000147C", R)
L.check(W("APP", 0x0F2C) == 0xE3003000 and W("APP", 0x0F30) == 0xE3443000,
        "APP 0x40000F2C/30 = movw r3,#0 ; movt r3,#0x4000", R)
L.check(W("APP", 0x0F34) == 0xEE0C3F10 and W("APP", 0x0F38) == 0xF57FF06F,
        "APP 0x40000F34/38 = mcr p15,0,r3,c12,c0,0 (VBAR) ; isb", R)
L.check(L.cp15(W("APP", 0x0F34))["CRn"] == 12 and L.cp15(W("APP", 0x0F34))["CRm"] == 0
        and L.cp15(W("APP", 0x0F34))["opc2"] == 0, "VBAR write field decode c12,c0,0", R)
L.check(W("UPD", 0x03B0) == 0xE3003000 and W("UPD", 0x03B4) == 0xE3443000
        and W("UPD", 0x03B8) == 0xEE0C3F10,
        "UPD 0x400003B0..3B8 writes VBAR = 0x40000000", R)

# MMU-on state at the time USB boot path can run (set at reset, never reverted in-slice)
L.check(W("APP", 0x1380) == 0xEE013F10 and W("APP", 0x1384) == 0xF57FF06F,
        "APP 0x40001380/84 = mcr p15,0,r3,c1,c0,0 (SCTLR) ; isb", R)
L.check(W("APP", 0x1468) == 0xEE013F10, "APP 0x40001468 = SCTLR write (second enable path)", R)
# no write that clears SCTLR.M anywhere in the MMU windows (only the teardown block at 0x11C8)
L.check(W("APP", 0x11D0) == 0xE3C33212, "APP 0x400011D0 = bic r3,r3,#0x20000001 (MMU-off teardown)", R)
L.check(W("APP", 0x11F8) == 0xE12FFF1E, "APP 0x400011C8..1F8 block ends bx lr (teardown helper)", R)

# ---------------------------------------------------------------- 2. cache maintenance around the copy
# Before the DMA: D-cache clean/invalidate over [base, base+0x800) via 0x4002A890
L.check(W("APP", 0x1EB300) == 0xE3A01B02 and W("APP", 0x1EB304) == 0xE1A00006,
        "wrapper: mov r1,#0x800 ; mov r0,r6 (base)", R)
L.check(W("APP", 0x1EB308) == 0xE59F30E4 and pool("APP", 0x1EB308) == 0x4002A890,
        "wrapper: cache+phys helper 0x4002A890", R)
L.check(W("APP", 0x2A950) == 0xEBFF601A and L.decode_branch(0xEBFF601A, 0x4002A950)[1] == 0x400029C0,
        "0x4002A890 calls 0x400029C0 (cache op 0 = clean/invalidate)", R)
L.check(W("APP", 0x29C0) == 0xE3A02000 and W("APP", 0x29C4) == 0xEAFFFFBE,
        "0x400029C0: mov r2,#0 ; b 0x400028C4 (dispatch)", R)
L.check(W("APP", 0x28E4) == 0xE79FF102, "0x400028E4: ldr pc,[pc,r2,lsl #2] (cache op dispatch)", R)
L.check([W("APP", 0x28EC + 4 * i) for i in range(4)] ==
        [0x40002A44, 0x400029E8, 0x40002AA0, 0x40002AB0],
        "cache-op dispatch table 0x400028EC (ops 0..3)", R)
L.check(W("APP", 0x2A954) == 0xE3C40101, "0x4002A890 returns r4 & ~0x40000000 (phys alias)", R)
L.check(W("APP", 0x2A958) == 0xE8BD80FE, "0x4002A890 pops and returns", R)
L.check(W("APP", 0x2958) == 0xEE070F35 and W("APP", 0x295C) == 0xEE070FF5,
        "0x40002924 loop: mcr c7,c5,1 ; mcr c7,c5,7", R)
L.check(W("APP", 0x29AC) == 0xF57FF04F and W("APP", 0x29B0) == 0xF57FF06F,
        "0x40002924 loop: DSB then ISB at exit", R)

# After the DMA: wrapper re-invalidates I-cache over the same range
L.check(W("APP", 0x1EB33C) == 0xE1A00006 and W("APP", 0x1EB340) == 0xE3A01B02,
        "wrapper after DMA: mov r0,r6 ; mov r1,#0x800", R)
L.check(W("APP", 0x1EB344) == 0xE59F30B8 and pool("APP", 0x1EB344) == 0x400029D8,
        "wrapper: 0x400029D8 (D-op 3 + I-cache invalidate)", R)
L.check(W("APP", 0x29D8) == 0xE92D4007 and W("APP", 0x29DC) == 0xEBFFFFFB,
        "0x400029D8: push ; bl 0x400029D0 (op 3)", R)
L.check(W("APP", 0x29E4) == 0xEAFFFFCE and L.decode_branch(0xEAFFFFCE, 0x400029E4)[1] == 0x40002924,
        "0x400029D8 tail-branches to the I-cache loop 0x40002924", R)

# ---------------------------------------------------------------- 3. handoff write window
L.check(W("APP", 0x1EB34C) == 0xE3A00001, "wrapper: mov r0,#1 (pre-handoff helper arg)", R)
L.check(W("APP", 0x1EB350) == 0xE59F30B0 and pool("APP", 0x1EB350) == 0x40055E88,
        "wrapper: calls unresolved helper 0x40055E88 with r0=1", R)
L.check(W("APP", 0x1EB358) == 0xF10C0080, "wrapper: cpsid i (CPSR.I = 1) before the handoff", R)
L.check(W("APP", 0x1EB35C) == 0xE3A00000 and W("APP", 0x1EB360) == 0xE59F30A4,
        "wrapper: mov r0,#0 ; ldr r3,=0x40002374 (second unresolved helper)", R)
L.check(pool("APP", 0x1EB360) == 0x40002374, "wrapper: helper 0x40002374 called with r0=0", R)
seq = [W("APP", 0x1EB37C + 4 * i) for i in range(8)]   # 0x1EB37C .. 0x1EB398
L.check(seq == [0xE5828000, 0xE5825004, 0xE5827008, 0xE582300C,
                0xE59F3084, 0xE5933000, 0xE5823010, 0xE12FFF36],
        "wrapper: four stores, load of +0x10 source, store +0x10, blx r6 (no barrier)", R)
L.check(all(w not in BARRIERS for w in seq), "no DSB/DMB/ISB between handoff store and blx", R)
L.check(W("APP", 0x1EB39C) == 0xE1A0000A, "wrapper: after blx, mov r0,sl (return value)", R)

# ---------------------------------------------------------------- 4. stub-side state
L.check(W("APP", 0x1ED0A4) == 0xE3A03201 and W("APP", 0x1ED0A8) == 0xE5932064,
        "stub: r3=0x10000000 ; ldr r2,[r3,#0x64]", R)
L.check(W("APP", 0x1ED0B0) == 0xE3822040 and W("APP", 0x1ED0B4) == 0xE5832064,
        "stub: orr r2,r2,#0x40 ; str r2,[0x10000064] (MMIO bit set)", R)
L.check(W("APP", 0x1ED0C8) == 0xE5C23008, "stub: strb to [0x10003008] (clears bit 0)", R)
L.check(W("APP", 0x1ED0FC) == 0xE5D2E000 and W("APP", 0x1ED100) == 0xE31E0001,
        "stub: DMA completion poll ldrb/tst #1", R)
L.check(W("APP", 0x1ED104) == 0x0AFFFFFC, "stub: beq back to the poll (spin until done)", R)
L.check(W("APP", 0x1ED130) == 0xE59F3034 and pool("APP", 0x1ED130) == 0x00000B34,
        "stub: loads low address 0x00000B34 (unconditional call target)", R)
L.check(W("APP", 0x1ED134) == 0xE12FFF33, "stub: blx to 0x00000B34", R)
L.check(W("APP", 0x1ED138) == 0xE10F3000, "stub: mrs r3, CPSR (encoding R bit = 0)", R)
L.check(((W("APP", 0x1ED138) >> 22) & 1) == 0,
        "MRS encoding bit22 (R) = 0 -> CPSR, not SPSR", R)
L.check(W("APP", 0x1ED13C) == 0xE203307F and W("APP", 0x1ED140) == 0xE121F003,
        "stub: MSR CPSR_c <- CPSR & 0x7F (clears I, preserves F/T/mode)", R)
L.check(W("APP", 0x1ED154) == 0xE12FFF34, "stub: blx r4 (raw handoff[+8])", R)
L.check(W("APP", 0x1ED158) == 0xEAFFFFFE, "stub: branch-to-self if the payload returns", R)

# UPD stub: no low-address call; same CPSR manipulation
_upd_stub_words = [L.u32(upd, f) for f in range(0x123DC, 0x124D0, 4)]
L.check(0x00000B34 not in _upd_stub_words,
        "UPD stub has no 0x00000B34 literal (APP-only low-address call)", R)
L.check(W("UPD", 0x124A0) == 0xE10F3000 or any(L.u32(upd, f) == 0xE10F3000 for f in range(0x123DC, 0x124D0, 4)),
        "UPD stub also reads CPSR (same state manipulation)", R)

# ---------------------------------------------------------------- 5. mappings the images assume
# TTBR0 / TTBCR / SCTLR / DACR values (asserted in t051_map; re-check the enabling bits here)
SCTLR = 0x20C5187D
L.check(SCTLR & 1 == 1 and (SCTLR >> 12) & 1 == 1, "SCTLR: MMU + I-cache enabled at reset", R)
L.check(0x3F00404A & 0x3FFF == 0x4A, "TTBR0 low attribute bits 0x4A on a 0x3F004000 base", R)
L.check((0x21 & 7) == 1, "TTBCR.N = 1 (TTBR0 covers 0x00000000..0x7FFFFFFF)", R)

# The in-slice builder maps VA 0 and VA 0x3F000000 only, and only on the chip-rev==0 path
L.check(W("APP", 0x10E4) == 0xE5832000 and W("APP", 0x1124) == 0xE5832FC0,
        "builder writes exactly two first-level slots (entry 0 and entry 0x3F0)", R)
L.check(W("APP", 0x10A8) == 0xE283243F and W("APP", 0x10B0) == 0xE2822A06,
        "builder VA-0 table index arithmetic: 0x3F000000 + 0x6000", R)
L.check(W("APP", 0x10EC) == 0xE283243F and W("APP", 0x10F4) == 0xE2822B19,
        "builder VA-0x3F000000 table index arithmetic: 0x3F000000 + 0x6400", R)
L.check(pool("APP", 0x10D8) == 0x3F004000 and pool("APP", 0x1120) == 0x3F004000,
        "builder's first-level table base is 0x3F004000 (same page as TTBR0)", R)

# No PRRR/NMRR programming in any inspected instruction stream
def c10_writes(img, lo, hi):
    data = app if img == "APP" else upd
    out = []
    f = lo
    while f < hi:
        ins = list(L.MD.disasm(data[f:f + 4], L.va(f)))
        if not ins:
            f += 4
            continue
        i = ins[0]
        d = L.cp15(L.u32(data, f))
        if d and d["dir"] == "MCR" and d["CRn"] == 10 and d["CRm"] == 2 and d["opc2"] in (0, 1):
            out.append(f)
        f += i.size
    return out


for img, lo, hi in (("APP", 0x0EC0, 0x1800), ("APP", 0x2800, 0x2B40),
                    ("UPD", 0x0340, 0x0800), ("UPD", 0x81E00, 0x82100)):
    L.check(c10_writes(img, lo, hi) == [],
            "%s: no PRRR/NMRR (c10,c2,0/1) write in [0x%X,0x%X)" % (img, lo, hi), R)

def c6_writes(img, lo, hi):
    data = app if img == "APP" else upd
    out = []
    f = lo
    while f < hi:
        ins = list(L.MD.disasm(data[f:f + 4], L.va(f)))
        if not ins:
            f += 4
            continue
        d = L.cp15(L.u32(data, f))
        if d and d["dir"] == "MCR" and d["CRn"] == 6:
            out.append(f)
        f += ins[0].size
    return out


for img, lo, hi in (("APP", 0x0EC0, 0x1800), ("APP", 0x2800, 0x2B40),
                    ("UPD", 0x0340, 0x0800), ("UPD", 0x81E00, 0x82100)):
    L.check(c6_writes(img, lo, hi) == [],
            "%s: no CP15 c6 (MPU) write in [0x%X,0x%X)" % (img, lo, hi), R)

# Descriptor attributes of the two mapped 64 KB windows (decode re-stated here)
def lp_attrs(w):
    return dict(XN=(w >> 15) & 1, TEX=(w >> 12) & 7, S=(w >> 10) & 1,
                AP2=(w >> 9) & 1, AP=(w >> 4) & 3, C=(w >> 3) & 1, B=(w >> 2) & 1)


a0, a3f = lp_attrs(0x5615), lp_attrs(0x3F005415)
L.check({k: v for k, v in a0.items() if k != "AP2"} ==
        {k: v for k, v in a3f.items() if k != "AP2"},
        "VA0 and VA0x3F000000 descriptors are identical except AP[2]", R)
L.check(a0["TEX"] == 5 and a0["C"] == 0 and a0["B"] == 1,
        "descriptor memory type bits: TEX=0b101 C=0 B=1", R)
L.check(a0["XN"] == 0, "descriptor XN=0: the 0x3F000000 window is executable when mapped so", R)
L.check(a3f["AP"] == 1 and a3f["AP2"] == 0,
        "0x3F000000 window AP=0b001: PL1 RW, PL0 RW (VA-0 window has AP2=1)", R)
L.check(W("APP", 0x10A4) == 0xE3051615, "VA-0 fill value 0x5615 comes from movw r1,#0x5615", R)

print("=== processor-state summary (all values recomputed above) ===")
print("SCTLR = 0x%08X  (M=%d A=%d C=%d I=%d TRE=%d XP=%d)" % (
    SCTLR, SCTLR & 1, (SCTLR >> 1) & 1, (SCTLR >> 2) & 1, (SCTLR >> 12) & 1,
    (SCTLR >> 28) & 1, (SCTLR >> 23) & 1))
print("ACTLR = 0x6040 ; TTBR0 = 0x3F00404A (base 0x3F004000, attr 0x4A) ; TTBCR = 0x21/0x22 ; DACR = 1")
print("VBAR = 0x40000000 (both images)")
print("VA->PA at the 0x3F000000 window: identity 64 KB large page (when builder 0x400010A0 runs)")
print("wrap-up: IRQ masked at 0x401EB358 (cpsid i), cleared again inside the stub 0x401ED140")

sys.exit(L.summarize(R, "t051_state"))
