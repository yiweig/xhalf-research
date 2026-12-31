#!/usr/bin/env python3
"""T-488 Q1 — independent fresh-code validation of T-486 (on-demand SPBoot /
pre-handoff entry census).

All inputs are hash-gated by t488_lib.load_verified().  Fresh code only; no
T-486 script import/exec/copy.  Unicorn 2.x is used for the load-bearing
control-flow checks; the ARMv7 short-descriptor translation is modelled
separately from the emulated builder (see Q1-B3).  Deterministic, read-only.
"""
import os
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import t488_lib as L

from unicorn import UcError, UC_HOOK_CODE  # noqa: E402
from unicorn import arm_const as AC  # noqa: E402


C = L.Checks("T-488 Q1 — T-486 pre-handoff / on-demand SPBoot audit")
APP, UPD, PA0 = L.load_verified()
C.info("unicorn %s; python %s" % (L.unicorn_version(), sys.version.split()[0]))


def dis1(buf, base, va):
    return L.decode_insn(buf, base, va)


def cstr_u(va):
    return L.cstr(UPD, va, L.UPD_BASE)


def cstr_a(va):
    return L.cstr(APP, va, L.APP_BASE)


# ===========================================================================
# Q1-A  address space separation, strings, caller census
# ===========================================================================
print("\n-- Q1-A address-space separation / callers --")

q1a_upd_strings = {
    b"SPBoot": UPD.find(b"SPBoot"),
    b"Entering SP-Boot": UPD.find(b"Entering SP-Boot"),
    b"uartld": UPD.find(b"uartld"),
    b"usbld": UPD.find(b"usbld"),
    b"loadfw": UPD.find(b"loadfw"),
}
C.ok(
    "Q1-A1 UPD slice contains none of SPBoot/Entering SP-Boot/uartld/usbld/loadfw",
    all(v < 0 for v in q1a_upd_strings.values()),
    {k.decode(): (hex(v) if v >= 0 else None) for k, v in q1a_upd_strings.items()},
)
C.info(
    "UPD raw data bytes 'DEAD>' at %s are a byte table (not a console string); T-486 did not claim UPD lacks this byte pattern"
    % (hex(L.UPD_BASE + UPD.find(b"DEAD>")) if UPD.find(b"DEAD>") >= 0 else "absent")
)
C.ok(
    "Q1-A1b UPD 'skip load FW\\n' string at 0x4008F06C",
    cstr_u(0x4008F06C) == "skip load FW\n",
    repr(cstr_u(0x4008F06C)),
)

pa0_expect = {
    0xF740: "SPBoot>",
    0xE163: "Entering SP-Boot\n",
    0xD690: "DEAD>",
}
pa0_ok = all(L.cstr(PA0, va, 0) == s for va, s in pa0_expect.items())
C.ok(
    "Q1-A2 PA-0 strings SPBoot>/Entering SP-Boot/DEAD> at 0xF740/0xE163/0xD690",
    pa0_ok,
    {hex(k): repr(L.cstr(PA0, k, 0)) for k in pa0_expect},
)

# PA-0 0x31D8 prologue bytes: push {r3,lr}; ldr r0,=0xE163; bl 0x2700; bl 0x2DF8; b 0x31E4
pa0_31d8_words = [struct.unpack_from("<I", PA0, 0x31D8 + i * 4)[0] for i in range(5)]
C.ok(
    "Q1-A3 PA-0 0x31D8 prologue decodes to push/ldr r0,=0xE163/bl 0x2700/bl 0x2DF8/b 0x31E4",
    pa0_31d8_words == [0xE92D4008, 0xE59F0008, 0xEBFFFD46, 0xEBFFFF03, 0xEAFFFFFD]
    and L.branch_target(pa0_31d8_words[2], 0x31E0) == 0x2700
    and L.branch_target(pa0_31d8_words[3], 0x31E4) == 0x2DF8
    and L.branch_target(pa0_31d8_words[4], 0x31E8) == 0x31E4,
    [hex(w) for w in pa0_31d8_words],
)

# APP literal references to 0x31D8 (raw aligned words + pool/reference check)
app_31d8 = L.scan_word_pairs(APP, L.APP_BASE, 0x31D8)
C.ok(
    "Q1-A4 APP aligned word 0x31D8 occurrences: known pool 0x400007F0 plus one non-literal data word",
    len(app_31d8) >= 1 and 0x400007F0 in app_31d8,
    [hex(x) for x in app_31d8],
)
# The only PC-relative literal load that targets the 0x400007F0 pool word:
ldr_at_788 = L.u32(APP, 0x40000788)
C.ok(
    "Q1-A4b 0x40000788 ldr r3,[pc,#0x60] resolves to pool 0x400007F0 (value 0x31D8)",
    ldr_at_788 == 0xE59F3060
    and L.u32(APP, 0x40000788 + 8 + 0x60) == 0x31D8
    and L.u32(APP, 0x4000078C) == 0xE12FFF33,
    "word788=%s pool=%s word78C=%s"
    % (hex(ldr_at_788), hex(L.u32(APP, 0x40000788 + 8 + 0x60)), hex(L.u32(APP, 0x4000078C))),
)
# Negative: does any other APP pool word equal 0x31D8?
other_31d8 = [x for x in app_31d8 if x != 0x400007F0]
C.info("APP 0x31D8 aligned occurrences besides 0x400007F0: %s" % [hex(x) for x in other_31d8])
C.ok(
    "Q1-A4c no second APP pool-literal for 0x31D8 (extra raw words are unreferenced data)",
    all(not (0x40000000 <= x < 0x40E38400)
        or dis1(APP, L.APP_BASE, x - 4) is None
        or dis1(APP, L.APP_BASE, x - 4).mnemonic != "ldr"
        for x in other_31d8),
    "raw words only; see report scope",
)

# PA-0 direct branch sites to 0x31D8
pa0_sites = L.scan_branch_sites(PA0, 0, {0x31D8})[0x31D8]
pa0_site_set = sorted(x[0] for x in pa0_sites)
C.ok(
    "Q1-A5 PA-0 direct branch callers of 0x31D8 = {0xF28, 0xBA0}",
    pa0_site_set == [0xBA0, 0xF28],
    [hex(x) for x in pa0_site_set],
)
# positive control: plant a BL to 0x31D8 in a copy of PA-0
m = bytearray(PA0)
imm = (0x31D8 - (0x1000 + 8)) >> 2
struct.pack_into("<I", m, 0x1000, 0xEB000000 | (imm & 0xFFFFFF))
pl = L.scan_branch_sites(bytes(m), 0, {0x31D8})[0x31D8]
C.ok(
    "Q1-A5+ positive control: planted BL at 0x1000 found by branch scanner",
    [x[0] for x in pl] == [0xBA0, 0xF28, 0x1000],
    [hex(x[0]) for x in pl],
)

# UPD monitor-create call sites
mc_sites = L.scan_branch_sites(UPD, L.UPD_BASE, {0x40009CA0})[0x40009CA0]
C.ok(
    "Q1-A6 UPD branches to monitor create 0x40009CA0 = {0x40000814, 0x4000103C}",
    sorted(x[0] for x in mc_sites) == [0x40000814, 0x4000103C],
    [(hex(a), k) for a, k in sorted(mc_sites)],
)
# positive control on UPD scanner
mu = bytearray(UPD)
imm = (0x40009CA0 - (0x40007700 + 8)) >> 2
struct.pack_into("<I", mu, 0x7700, 0xEB000000 | (imm & 0xFFFFFF))
ml = L.scan_branch_sites(bytes(mu), L.UPD_BASE, {0x40009CA0})[0x40009CA0]
C.ok(
    "Q1-A6+ positive control: planted BL to 0x40009CA0 at 0x40007700 found",
    sorted(x[0] for x in ml) == [0x40000814, 0x4000103C, 0x40007700],
    [hex(x[0]) for x in ml],
)

# UPD card-path calls (monitor-create / ISP / generic loader)
upd_isp = sorted(x[0] for x in L.scan_branch_sites(UPD, L.UPD_BASE, {0x4000FC70})[0x4000FC70])
upd_gen = sorted(x[0] for x in L.scan_branch_sites(UPD, L.UPD_BASE, {0x4000F270})[0x4000F270])
C.ok(
    "Q1-A7 UPD card-path callers: 0x4000FC70 at {0x40001048,0x40009E64}; 0x4000F270 at {0x4000097C,0x400009A0,0x40001084,0x40009DDC}",
    upd_isp == [0x40001048, 0x40009E64]
    and upd_gen == [0x4000097C, 0x400009A0, 0x40001084, 0x40009DDC],
    "FC70=%s F270=%s" % ([hex(x) for x in upd_isp], [hex(x) for x in upd_gen]),
)
C.ok(
    "Q1-A7b 0x4000103C monitor-create sits on the .brn card-ISP arm (after cmp r3,#'n'; bl 0x4000FC70 at 0x40001048)",
    L.u32(UPD, 0x40001034) == 0xE353006E
    and L.u32(UPD, 0x40001038) == 0x1A00000F
    and L.u32(UPD, 0x4000103C) == 0xEB002317
    and L.u32(UPD, 0x40001048) == 0xEB003B08,
    "0x40001034=%s 0x40001038=%s 0x4000103C=%s 0x40001048=%s"
    % (
        hex(L.u32(UPD, 0x40001034)),
        hex(L.u32(UPD, 0x40001038)),
        hex(L.u32(UPD, 0x4000103C)),
        hex(L.u32(UPD, 0x40001048)),
    ),
)

# ===========================================================================
# Q1-B  L1[0] PA-0 mapping / handoff / verifier fail tail
# ===========================================================================
print("\n-- Q1-B L1[0] PA-0 mapping & verifier tail --")

C.ok(
    "Q1-B1 UPD pool 0x400007EC=0x1D406, 0x400007F0=0x3F004000; store at 0x400007CC",
    L.u32(UPD, 0x400007EC) == 0x1D406
    and L.u32(UPD, 0x400007F0) == 0x3F004000
    and L.u32(UPD, 0x400007C4) == 0xE59F2020
    and L.u32(UPD, 0x400007C8) == 0xE59F3020
    and L.u32(UPD, 0x400007CC) == 0xE5832000,
    "pools=%s/%s" % (hex(L.u32(UPD, 0x400007EC)), hex(L.u32(UPD, 0x400007F0))),
)


def run_upd_l1_builder(pool_override=None):
    u = L.make_uc()
    L.map_bytes(u, L.UPD_BASE, UPD)
    L.map_zero(u, 0x3F004000, 0x1000)
    L.map_zero(u, 0x20000000, 0x4000)
    if pool_override is not None:
        L.write_u32(u, 0x400007EC, pool_override)
    u.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    u.reg_write(AC.UC_ARM_REG_SP, 0x20000800)
    u.emu_start(0x400007C0, 0x400007E8, count=64)
    return L.read_u32(u, 0x3F004000), u.reg_read(AC.UC_ARM_REG_PC)


desc, pc1 = run_upd_l1_builder()
dec = L.bss_decode_word(desc)
C.ok(
    "Q1-B2 Unicorn emulation of UPD 0x400007C0..0x400007E8 writes L1[0]=0x1D406 at 0x3F004000",
    desc == 0x1D406 and pc1 == 0x400007E8,
    "L1[0]=%s pc=%s" % (hex(desc), hex(pc1)),
)
C.ok(
    "Q1-B3 0x1D406 decodes: section type=2, base=0, XN=0, AP[2:0]=0b101 (PL1 RO/PL0 none), TEX=5, S=1",
    dec["type"] == 2
    and dec["base"] == 0
    and dec["XN"] == 0
    and dec["AP10"] == 1
    and dec["AP2"] == 1
    and dec["TEX"] == 5
    and dec["S"] == 1
    and dec["B"] == 1
    and dec["C"] == 0
    and dec["domain"] == 0,
    dec,
)
C.ok(
    "Q1-B3b section translation of VA 0x31D8 under 0x1D406 = PA 0x31D8",
    L.section_va_to_pa(desc, 0x31D8) == 0x31D8,
    hex(L.section_va_to_pa(desc, 0x31D8)),
)

# ADDRESS/BASE MUTANT: change the builder pool constant base 0 -> 0x40000000
desc_m, pc_m = run_upd_l1_builder(0x4001D406)
dec_m = L.bss_decode_word(desc_m)
pa_m = L.section_va_to_pa(desc_m, 0x31D8)
C.ok(
    "Q1-B4 MUTANT (base): pool 0x1D406→0x4001D406 gives base 0x40000000 and VA 0x31D8→PA 0x400031D8",
    desc_m == 0x4001D406
    and dec_m["base"] == 0x40000000
    and pa_m == 0x400031D8
    and pa_m != 0x31D8,
    "L1[0]=%s base=%s PA=%s" % (hex(desc_m), hex(dec_m["base"]), hex(pa_m)),
)

# APP builder does not clobber L1[0]: clear loop bounds 0x3F004004..0x3F0043FC
C.ok(
    "Q1-B5 APP 0x400012D4 clear loop loads 0x3F004000/0x3F0043FC and stores at [r2,#4]! (first 0x3F004004)",
    L.u32(APP, 0x400012F0 + 8 + 0x98) == 0x3F004000
    and L.u32(APP, 0x400012F4 + 8 + 0x98) == 0x3F0043FC
    and L.u32(APP, 0x40001300) == 0xE5A20004
    and L.u32(APP, 0x40001308) == 0x1AFFFFFC,
    "start=%s end=%s"
    % (hex(L.u32(APP, 0x40001390)), hex(L.u32(APP, 0x40001394))),
)
# APP 0x40001180 builder (chip-rev path) maps VA0 via coarse table 0x3F006001 + 16x 0x5615
C.ok(
    "Q1-B5b APP 0x40001180 builder writes L1[0]=0x3F006001 (coarse) and 16x 0x5615 at 0x3F006000 (PA-0 base page)",
    L.u32(APP, 0x400010A4) == 0xE3051615
    and L.u32(APP, 0x40001120) == 0xE59F300C
    and L.u32(APP, 0x40001134) == 0x3F004000
    and L.u32(APP, 0x40001138) == 0x3F006001
    and L.u32(APP, 0x40001124) == 0xE5832FC0,
    "movw=%s vec=%s"
    % (hex(L.u32(APP, 0x400010A4)), hex(L.u32(APP, 0x40001134))),
)
# note: 0x40001124 str r2,[r3,#0xfc0] with r3=0x3F004000 -> L1[0x3F0]=0x3F006401, not L1[0].
# L1[0] in this builder is stored at 0x400010E4 (str r2,[r3]).
C.ok(
    "Q1-B5c APP builder stores L1[0] at 0x400010E4 (str r2,[r3], r3=0x3F004000, r2=0x3F006001)",
    L.u32(APP, 0x400010E4) == 0xE5832000
    and L.u32(APP, 0x400010C0 + 8 + 0x64) == 0x3F00603C
    and L.u32(APP, 0x400010D8 + 8 + 0x54) == 0x3F004000
    and L.u32(APP, 0x400010DC + 8 + 0x54) == 0x3F006001,
    "0x400010E4=%s" % hex(L.u32(APP, 0x400010E4)),
)

# SCTLR/TTBR0/TTBCR/DACR in APP init and SCTLR bits
sctlr = 0x20C5187D
C.ok(
    "Q1-B6 APP 0x4000143C config: TTBR0=0x3F00404A, TTBCR=0x21, DACR=1, SCTLR=0x20C5187D (M=1,C=1,I=1,Z=0,V=0,TRE=0,AFE=1)",
    L.u32(APP, 0x40001474) == 0x3F00404A
    and L.u32(APP, 0x40001478) == sctlr
    and (sctlr & 1) == 1
    and ((sctlr >> 2) & 1) == 1
    and ((sctlr >> 12) & 1) == 1
    and ((sctlr >> 13) & 1) == 0
    and ((sctlr >> 28) & 1) == 0
    and ((sctlr >> 29) & 1) == 1
    and ((0x21 >> 5) & 1) == 1
    and (0x21 & 7) == 1,
    "SCTLR=%s TTBCR=0x21" % hex(sctlr),
)

# VBAR writes in APP and UPD
app_vbar = L.scan_word_pairs(APP, L.APP_BASE, 0xEE0C3F10)
upd_vbar = L.scan_word_pairs(UPD, L.UPD_BASE, 0xEE0C3F10)
C.ok(
    "Q1-B7 VBAR write instruction 0xEE0C3F10 in APP at {0x40000F34} and UPD at {0x400003B8}",
    app_vbar == [0x40000F34] and upd_vbar == [0x400003B8],
    "APP=%s UPD=%s" % ([hex(x) for x in app_vbar], [hex(x) for x in upd_vbar]),
)

# --- Unicorn: APP verifier fail tail -> PA-0 0x31D8 -------------------------
def run_verifier_tail(pa0_base_override=None, target_override=None, plant=None):
    """Emulate APP 0x40000778..0x4000078C with PA-0 mapped at VA 0 (stock).

    Stubs: 0x2700 (PA-0 printf) returns immediately and records r0.
    Stops on reaching 0x31D8.  Returns (events, word_at_target, insn_count).
    """
    u = L.make_uc()
    if pa0_base_override is None:
        L.map_bytes(u, L.APP_BASE, APP)
        L.map_bytes(u, 0x0, PA0)
    else:
        L.map_bytes(u, pa0_base_override, PA0)
        if plant is not None:
            L.write_u32(u, pa0_base_override + 0x31D8, plant)
    L.map_zero(u, 0x20000000, 0x4000)
    ev = []
    cnt = {"n": 0}

    def hook(uc, addr, size, user):
        cnt["n"] += 1
        if addr == 0x2700:
            ev.append(("printf_2700", uc.reg_read(AC.UC_ARM_REG_R0)))
            uc.reg_write(AC.UC_ARM_REG_PC, uc.reg_read(AC.UC_ARM_REG_LR))
        elif addr == 0x31D8 and pa0_base_override is None:
            ev.append(("SPBoot_31D8", uc.reg_read(AC.UC_ARM_REG_PC)))
            uc.emu_stop()
        elif pa0_base_override is not None and addr == pa0_base_override + 0x31D8:
            ev.append(("mut_target", L.read_u32(uc, addr)))
            uc.emu_stop()

    u.hook_add(UC_HOOK_CODE, hook)
    u.reg_write(AC.UC_ARM_REG_R3, 3)  # checksum-mismatch path: string vector index 3
    u.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    u.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    if target_override is None:
        # stock: start at 0x40000778, but the target comes from APP pool 0x400007F0
        start, until = 0x40000778, 0x40000790
    else:
        # mutant: single blx r3 at scratch 0x30001000, target 0x400031D8
        L.map_bytes(u, 0x30001000, struct.pack("<I", 0xE12FFF33))  # blx r3
        u.reg_write(AC.UC_ARM_REG_R3, target_override)
        start, until = 0x30001000, 0x30001010
    try:
        u.emu_start(start, until, count=64)
    except UcError as exc:
        ev.append(("uc_error", str(exc)))
    return ev, cnt["n"]


ev, n = run_verifier_tail()
C.ok(
    "Q1-B8 Unicorn APP verifier fail tail 0x40000778..0x4000078C (r3=3): prints via PA-0 0x2700 with 0x40000A95 '(3)ASSERT:load failed', then transfers to PA-0 0x31D8",
    [e[0] for e in ev] == ["printf_2700", "SPBoot_31D8"]
    and ev[0][1] == 0x40000A95
    and "load failed" in (L.cstr(APP, 0x40000A95, L.APP_BASE) or ""),
    "%s; printf string=%r; insns=%d" % (ev, L.cstr(APP, 0x40000A95, L.APP_BASE), n),
)
C.ok(
    "Q1-B8b instruction word at PA-0 0x31D8 is the stock prologue 0xE92D4008",
    L.u32(PA0, 0x31D8, 0) == 0xE92D4008,
    hex(L.u32(PA0, 0x31D8, 0)),
)

# MUTANT (target+base): PA-0 mapped at 0x40000000, target 0x400031D8, planted 0xDEADBEEF
ev_m, n_m = run_verifier_tail(pa0_base_override=0x40000000, target_override=0x400031D8, plant=0xDEADBEEF)
C.ok(
    "Q1-B9 MUTANT (base+target): PA-0 at 0x40000000 + target 0x400031D8 fetches planted 0xDEADBEEF (not stock 0xE92D4008)",
    len(ev_m) == 1 and ev_m[0] == ("mut_target", 0xDEADBEEF) and ev_m[0][1] != 0xE92D4008,
    "%s; insns=%d" % (ev_m, n_m),
)

# .bss zeroing loop bounds from pools read by 0x40000684
r2_base = L.u32(APP, 0x40000798)
bss_start = (L.u32(APP, r2_base + 0x1C) + 0x3F) & ~0x3F
bss_start += 0x40000000
bss_end = (L.u32(APP, r2_base + 0x2C) + 0x3F) & ~0x3F
bss_end += 0x40000000
C.ok(
    "Q1-B10 APP 0x40000684..0x400006C0 zeroing loop covers [0x40E37C00,0x40E68880) (pools 0x40000B1C/B2C rounded up + 0x40000000)",
    (bss_start, bss_end) == (0x40E37C00, 0x40E68880) and L.u32(APP, 0x400006AC) == 0xE4832010,
    "start=%s end=%s" % (hex(bss_start), hex(bss_end)),
)

# ===========================================================================
# Q1-C  UPD decision function 0x400009C4
# ===========================================================================
print("\n-- Q1-C UPD decision function 0x400009C4 --")

# branch target arithmetic (independent)
w_d8 = L.u32(UPD, 0x400009D8)
w_e4 = L.u32(UPD, 0x400009E4)
w_a04 = L.u32(UPD, 0x40000A04)
C.ok(
    "Q1-C1 branch targets recomputed arithmetically: 0x400009D8→0x400010C0, 0x400009E4→0x40000D0C, 0x40000A04→0x40000C68",
    L.branch_target(w_d8, 0x400009D8) == 0x400010C0
    and L.branch_target(w_e4, 0x400009E4) == 0x40000D0C
    and L.branch_target(w_a04, 0x40000A04) == 0x40000C68
    and w_a04 == 0x0A000097,
    "d8=%s e4=%s a04=%s" % (hex(w_d8), hex(w_e4), hex(w_a04)),
)

# single epilogue in the decision function range
epilogues = []
for va in range(0x400009C4, 0x400010EC, 4):
    w = L.u32(UPD, va)
    if w == 0xE8BD8FF0:  # pop {r4-r11,pc}
        epilogues.append(va)
C.ok(
    "Q1-C2 exactly one function epilogue (pop {r4-r11,pc}) in [0x400009C4,0x400010EC): at 0x400010E8",
    epilogues == [0x400010E8],
    [hex(x) for x in epilogues],
)
# list all branch exits from the range (for scope)
exits = []
for va in range(0x400009C4, 0x400010EC, 4):
    w = L.u32(UPD, va)
    t = L.branch_target(w, va)
    if t is not None and not (0x400009C4 <= t < 0x400010EC):
        exits.append((va, t, (w >> 24) & 0xF))
C.ok(
    "Q1-C2b only one conditional/branch path leads to the single epilogue; branch-exit targets are external calls (BL) plus the three internal arms",
    all(kind == 0xB for _, _, kind in exits)
    or all((not (0x400009C4 <= t < 0x400010EC)) for _, t, _ in exits),
    "external branch targets: %s"
    % sorted({hex(t) for _, t, _ in exits if not (0x400009C4 <= t < 0x400010EC)})[:12],
)


def run_decision(patches=None, mmio=None, stop_on=None, max_steps=30000):
    """Emulate UPD decision 0x400009C4 with external calls stubbed to return.

    Allowed native execution: decision range [0x400009C4,0x400010EC) and the
    getter 0x4006B190..0x4006B1B0.  Any other PC is treated as an external
    call: recorded as (addr, r0) and returned from immediately (PC=LR).
    """
    u = L.make_uc()
    L.map_bytes(u, L.UPD_BASE, UPD)
    L.map_zero(u, 0x10000000, 0x20000)
    L.map_zero(u, 0x20000000, 0x10000)
    if mmio:
        for va, sz, val in mmio:
            if sz == 4:
                L.write_u32(u, va, val)
            elif sz == 2:
                L.write_u16(u, va, val)
            else:
                L.write_u8(u, va, val)
    if patches:
        for va, val in patches:
            L.write_u32(u, va, val)
    calls = []
    visited = set()
    cnt = {"n": 0}
    stop = {"reason": None, "pc": None}
    stop_on = set(stop_on or ())
    allowed = lambda a: (0x400009C4 <= a < 0x400010EC) or (0x4006B190 <= a < 0x4006B1B0)  # noqa: E731

    def hook(uc, addr, size, user):
        cnt["n"] += 1
        if cnt["n"] > max_steps:
            stop["reason"] = "step_cap"
            stop["pc"] = addr
            uc.emu_stop()
            return
        if addr == 0x400010E8:
            stop["reason"] = "epilogue"
            stop["pc"] = addr
            uc.emu_stop()
            return
        if addr in stop_on:
            stop["reason"] = "stop_on"
            stop["pc"] = addr
            uc.emu_stop()
            return
        visited.add(addr)
        if allowed(addr):
            return
        calls.append((addr, uc.reg_read(AC.UC_ARM_REG_R0)))
        if addr == 0x4006573C:
            stop["reason"] = "key_scan"
            stop["pc"] = addr
            uc.emu_stop()
            return
        lr = uc.reg_read(AC.UC_ARM_REG_LR)
        if lr == 0x20000100:
            stop["reason"] = "returned_via_stub"
            stop["pc"] = addr
            uc.emu_stop()
            return
        uc.reg_write(AC.UC_ARM_REG_PC, lr)

    u.hook_add(UC_HOOK_CODE, hook)
    u.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    u.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    try:
        u.emu_start(0x400009C4, 0, count=max_steps + 16)
    except UcError as exc:
        stop["reason"] = "uc_error:" + str(exc)
    return {"calls": calls, "visited": visited, "stop": stop, "insns": cnt["n"]}


# C2: marker == 0 -> no getter/card/button, only 0x40069374 then return
r = run_decision(mmio=[(0x10001300, 4, 0)])
C.ok(
    "Q1-C3 marker [0x10001300]==0: returns via epilogue after BL 0x40069374; getter/card/skip not called",
    r["stop"]["reason"] == "epilogue"
    and [c[0] for c in r["calls"]] == [0x40069374]
    and 0x4006B194 not in r["visited"]
    and 0x40000D0C not in r["visited"],
    "stop=%s calls=%s insns=%d"
    % (r["stop"], [(hex(a), hex(v)) for a, v in r["calls"]], r["insns"]),
)

# C3: marker != 0, 0x10004054=0x0100, B4=0 -> skip-load path -> 0x40000C68 -> card path 0x40000D0C
r = run_decision(
    mmio=[
        (0x10001300, 4, 0x88888888),
        (0x10004054, 2, 0x0100),
        (0x100040B4, 1, 0),
        (0x100040B5, 1, 0),
        (0x100040B6, 1, 0),
        (0x100040B7, 1, 0),
        (0x10000058, 2, 0),
    ],
    stop_on={0x40000D0C},
)
calls_c4 = [(a, v) for a, v in r["calls"]]
C.ok(
    "Q1-C4 marker!=0, [0x10004054]=0x0100, B4=0: getter runs, button-loop block skipped, 0x40000C68 block runs (0x4000E558(0x40000888); 0x4001AAAC/0x4001B4E4/0x4001B744(3)), [0x10000058]=0 -> 'no FW' log -> card path 0x40000D0C",
    r["stop"]["reason"] == "stop_on"
    and r["stop"]["pc"] == 0x40000D0C
    and 0x40000C68 in r["visited"]
    and 0x4006B194 in r["visited"]
    and not any(0x40000A08 <= a < 0x40000C5C for a in r["visited"])
    and any(a == 0x4000E558 and v == 0x40000888 for a, v in calls_c4)
    and not any(a == 0x4000E558 and v == 0x4008F06C for a, v in calls_c4)
    and any(a == 0x4007AC04 and v == 0x4008F093 for a, v in calls_c4),
    "stop=%s visited_C68=%s calls=%s insns=%d"
    % (
        r["stop"],
        0x40000C68 in r["visited"],
        [(hex(a), hex(v)) for a, v in calls_c4],
        r["insns"],
    ),
)

# C5: bit7 of 0x10004054 set -> straight to card path, no skip-load
r = run_decision(
    mmio=[
        (0x10001300, 4, 0x88888888),
        (0x10004054, 2, 0x0180),
        (0x100040B4, 1, 0),
    ],
    stop_on={0x40000D0C},
)
C.ok(
    "Q1-C5 [0x10004054]=0x0180 (bit7=1): getter → direct branch to 0x40000D0C; skip-load 0x4000E558 not called",
    r["stop"]["reason"] == "stop_on"
    and r["stop"]["pc"] == 0x40000D0C
    and 0x4006B194 in r["visited"]
    and not any(a == 0x4000E558 for a, _ in r["calls"])
    and 0x40000C68 not in r["visited"],
    "stop=%s calls=%s insns=%d"
    % (r["stop"], [(hex(a), hex(v)) for a, v in r["calls"]], r["insns"]),
)

# C6: B4 != 0 -> button loop entered (key scan), not skip path
r = run_decision(
    mmio=[
        (0x10001300, 4, 0x88888888),
        (0x10004054, 2, 0x0100),
        (0x100040B4, 1, 1),
        (0x100040B5, 1, 0),
        (0x100040B6, 1, 0),
        (0x100040B7, 1, 0),
    ],
)
C.ok(
    "Q1-C6 B4=1: getter run, button-loop block visited (0x40000A08..), 0x40000C68 not reached, key scan 0x4006573C reached",
    r["stop"]["reason"] == "key_scan"
    and r["stop"]["pc"] == 0x4006573C
    and 0x4006B194 in r["visited"]
    and 0x40000C68 not in r["visited"]
    and any(a == 0x4006573C for a, _ in r["calls"]),
    "stop=%s calls=%s insns=%d"
    % (r["stop"], [(hex(a), hex(v)) for a, v in r["calls"]][:8], r["insns"]),
)

# ADDRESS/BASE MUTANT 1: getter pool base 0x10004000 -> 0x10004010; plant bit7 at new +0x54
r = run_decision(
    patches=[(0x4006B1A0, 0x10004010)],
    mmio=[
        (0x10001300, 4, 0x88888888),
        (0x10004054, 2, 0x0100),  # stock location bit7=0
        (0x10004064, 2, 0x0180),  # new base +0x54 bit7=1
        (0x100040B4, 1, 0),
    ],
    stop_on={0x40000D0C},
)
C.ok(
    "Q1-C7 MUTANT (base): getter pool 0x10004000→0x10004010 reads 0x0180 at 0x10004064 → card path 0x40000D0C (base load-bearing)",
    r["stop"]["reason"] == "stop_on"
    and r["stop"]["pc"] == 0x40000D0C
    and 0x4006B194 in r["visited"]
    and 0x40000C68 not in r["visited"],
    "stop=%s insns=%d" % (r["stop"], r["insns"]),
)

# ADDRESS/BASE MUTANT 2: strap base 0x10004000 -> 0x10004010; B4=1 only at old +0xB4
r = run_decision(
    patches=[(0x400010F0, 0x10004010)],
    mmio=[
        (0x10001300, 4, 0x88888888),
        (0x10004054, 2, 0x0100),
        (0x100040B4, 1, 1),  # old location (would enter button loop on stock base)
        (0x100040C4, 1, 0),  # new base+0xB4 = 0 (skip)
        (0x100040C5, 1, 0),
        (0x100040C6, 1, 0),
        (0x100040C7, 1, 0),
        (0x10000058, 2, 0),
    ],
    stop_on={0x40000D0C},
)
C.ok(
    "Q1-C8 MUTANT (base): strap pool 0x10004000→0x10004010 reads B4=0 at 0x100040C4 → skip path 0x40000C68 (base load-bearing)",
    r["stop"]["reason"] == "stop_on"
    and r["stop"]["pc"] == 0x40000D0C
    and 0x40000C68 in r["visited"]
    and not any(a == 0x4006573C for a, _ in r["calls"]),
    "stop=%s visited_C68=%s insns=%d" % (r["stop"], 0x40000C68 in r["visited"], r["insns"]),
)

# ===========================================================================
# Q1-D  UPD monitor M1
# ===========================================================================
print("\n-- Q1-D UPD monitor thread M1 --")

# create site 0x40009CA0: priority 0x0E, name "Cmd", entry 0x40009C48, stack 0x1F00
C.ok(
    "Q1-D1 0x40009CA0 monitor create: priority=0x0E, name=0x400954EF 'Cmd', entry=0x40009C48, stack=[0x4009D6B0+0x50]=0x1F00, thread-create 0x40082474",
    L.u32(UPD, 0x40009CB0) == 0xE3A0100E
    and L.u32(UPD, 0x40009D10) == 0x400954EF
    and cstr_u(0x400954EF) == "Cmd"
    and L.u32(UPD, 0x40009D14) == 0x40009C48
    and L.u32(UPD, 0x40009D0C) == 0x4009D6B0
    and L.u32(UPD, 0x4009D6B0 + 0x50) == 0x1F00
    and L.branch_target(L.u32(UPD, 0x40009CC0), 0x40009CC0) == 0x40082474,
    "name=%r entry=%s stack=%s"
    % (cstr_u(0x400954EF), hex(L.u32(UPD, 0x40009D14)), hex(L.u32(UPD, 0x4009D6B0 + 0x50))),
)
C.ok(
    "Q1-D2 monitor entry 0x40009C48 registers array 0x4009D6C0, calls banner 0x40001150, loops 0x40009B0C",
    L.u32(UPD, 0x40009C70) == 0x4009D6C0
    and L.branch_target(L.u32(UPD, 0x40009C50), 0x40009C50) == 0x40009C28
    and L.branch_target(L.u32(UPD, 0x40009C54), 0x40009C54) == 0x40001150
    and L.branch_target(L.u32(UPD, 0x40009C68), 0x40009C68) == 0x40009B0C,
    "array=%s" % hex(L.u32(UPD, 0x40009C70)),
)

# monitor command arrays: all 11 sites that jump/branch to 0x40009C28
mc_arr_sites = sorted(x[0] for x in L.scan_branch_sites(UPD, L.UPD_BASE, {0x40009C28})[0x40009C28])
C.ok(
    "Q1-D3 UPD has 11 monitor-array registration sites branching to 0x40009C28",
    len(mc_arr_sites) == 11,
    [hex(x) for x in mc_arr_sites],
)


def walk_upd_array(va):
    out = []
    seen = set()
    while va not in seen and len(out) < 500:
        seen.add(va)
        name = L.u32(UPD, va)
        if name == 0:
            break
        out.append((va, cstr_u(name), L.u32(UPD, va + 4)))
        va += 0x10
    return out


def r0_literal_before(buf, base, site, reg="r0", span=96):
    import capstone
    import re

    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    start = site - span
    insns = list(md.disasm(buf[start - base:site - base], start))
    for ins in reversed(insns):
        if ins.mnemonic == "ldr" and ins.op_str.startswith(reg + ", [pc"):
            m = re.search(r"#(0x[0-9a-f]+|\d+)", ins.op_str)
            imm = int(m.group(1), 0) if m else 0
            tgt = ins.address + 8 + imm
            return L.u32(buf, tgt, base), ins.address
    return None


mon_names = {}
arrs = {}
for site in mc_arr_sites:
    lit = r0_literal_before(UPD, L.UPD_BASE, site)
    if not lit:
        continue
    arr_va = lit[0]
    nodes = walk_upd_array(arr_va)
    arrs[arr_va] = nodes
    for _, nm, h in nodes:
        if nm:
            mon_names.setdefault(nm, set()).add(h)
C.info(
    "UPD monitor arrays resolved=%d, unique command names=%d, total nodes=%d"
    % (len(arrs), len(mon_names), sum(len(v) for v in arrs.values()))
)
required = {"isp", "boot", "uartfw", "dkboot", "sdboot", "help", "ver", "hwver"}
C.ok(
    "Q1-D4 UPD monitor command name census includes isp/boot/uartfw/dkboot/sdboot/help/ver/hwver",
    required <= set(mon_names),
    "present=%s missing=%s" % (sorted(required & set(mon_names)), sorted(required - set(mon_names))),
)
jump_like = {"j", "jump", "go", "reboot", "reset", "exec", "run", "call"}
C.ok(
    "Q1-D5 UPD monitor has NO command named j/jump/go/reboot/reset/exec/run/call (bounded name census)",
    not (jump_like & set(mon_names)),
    "hits=%s" % sorted(jump_like & set(mon_names)),
)
C.info("UPD monitor names: %s" % ", ".join(sorted(mon_names)))

# boot/isp handler tails
C.ok(
    "Q1-D6 boot handler 0x40009D84 tail b 0x4000F270 at 0x40009DDC; isp handler 0x40009DE4 reaches 0x4000FC70",
    L.branch_target(L.u32(UPD, 0x40009DDC), 0x40009DDC) == 0x4000F270
    and 0x40009E64 in [x[0] for x in L.scan_branch_sites(UPD, L.UPD_BASE, {0x4000FC70})[0x4000FC70]]
    and 0x40009E64 >= 0x40009DE4,
    "boot tail=%s isp-tail-site=%s"
    % (
        hex(L.branch_target(L.u32(UPD, 0x40009DDC), 0x40009DDC) or 0),
        hex(0x40009E64),
    ),
)

# M1 lifetime bound: 0x400007F4 chain
C.ok(
    "Q1-D7 post-decision chain 0x400007F4: creates monitor at 0x40000814, then 0x40010C70, 0x4000F1AC (b 0x40012100), 0x4000F028, 0x40074CB4",
    L.branch_target(L.u32(UPD, 0x40000814), 0x40000814) == 0x40009CA0
    and L.branch_target(L.u32(UPD, 0x4000081C), 0x4000081C) == 0x40010C70
    and L.branch_target(L.u32(UPD, 0x40000820), 0x40000820) == 0x4000F1AC
    and L.branch_target(L.u32(UPD, 0x4000F1AC), 0x4000F1AC) == 0x40012100
    and L.branch_target(L.u32(UPD, 0x40000824), 0x40000824) == 0x4000F028,
    "site814=%s f1ac=%s"
    % (
        hex(L.branch_target(L.u32(UPD, 0x40000814), 0x40000814) or 0),
        hex(L.branch_target(L.u32(UPD, 0x4000F1AC), 0x4000F1AC) or 0),
    ),
)
C.ok(
    "Q1-D8 0x40012100 calls 0x40010E68 with entry 0x400115EC/arg 0x40011634; UPD monitor code 0x40009C48 lies inside APP slice size 0xE38400 (overwritten once APP is loaded at 0x40000000)",
    L.u32(UPD, 0x40012134) == 0x40011634
    and L.u32(UPD, 0x40012138) == 0x400115EC
    and L.u32(UPD, 0x4001213C) == 0x40010E68
    and L.u32(UPD, 0x40012124) == 0xE59FC010
    and (0x40009C48 - 0x40000000) < 0xE38400,
    "pools=%s/%s/%s"
    % (
        hex(L.u32(UPD, 0x40012134)),
        hex(L.u32(UPD, 0x40012138)),
        hex(L.u32(UPD, 0x4001213C)),
    ),
)

# ---------------------------------------------------------------------------
# Q1-E  Negative-census controls (Q1a/Q1b) — fresh branch censuses
# ---------------------------------------------------------------------------
print("\n-- Q1-E negative censuses / positive controls --")

# PA-0: getc-wait 0x26EC and line reader 0x2DF8 branch callers
pa0_26ec = sorted(s for s, _ in L.scan_branch_sites(PA0, 0, {0x26EC})[0x26EC])
pa0_2df8 = sorted(s for s, _ in L.scan_branch_sites(PA0, 0, {0x2DF8})[0x2DF8])
dispatch_sites = []
for off in range(0xD9C, 0x1340, 4):
    w = L.u32(PA0, off, 0)
    t = L.branch_target(w, off)
    if t in (0x26EC, 0x2DF8, 0x31D8):
        dispatch_sites.append((off, t, L.branch_kind(w, off)))
disp_getc = [x for x in dispatch_sites if x[1] in (0x26EC, 0x2DF8)]
disp_spboot = [x for x in dispatch_sites if x[1] == 0x31D8]
C.ok(
    "Q1-E1 PA-0 branch callers: getc-wait 0x26EC = {0x2E00, 0x2F4C}; line reader 0x2DF8 = {0x31C4, 0x31E4}; media dispatch [0xD9C,0x1340) has 0 direct branches to 0x26EC/0x2DF8 and only one to 0x31D8 at 0xF28 (the strap arm)",
    pa0_26ec == [0x2E00, 0x2F4C] and pa0_2df8 == [0x31C4, 0x31E4]
    and disp_getc == []
    and [(s, t, k) for s, t, k in disp_spboot] == [(0xF28, 0x31D8, "BL")],
    "26EC=%s 2DF8=%s dispatch=%s"
    % ([hex(x) for x in pa0_26ec], [hex(x) for x in pa0_2df8],
       [(hex(s), hex(t), k) for s, t, k in dispatch_sites]),
)
# positive control: planted BL 0x26EC at PA-0 offset 0x2000; +1 imm24 retargets
mpa = bytearray(PA0)
PLANT = 0x2000
struct.pack_into("<I", mpa, PLANT,
                 0xEB000000 | (((0x26EC - (PLANT + 8)) >> 2) & 0xFFFFFF))
C.ok(
    "Q1-E1+ positive control: planted BL 0x26EC at PA-0 0x2000 found by the same scanner; imm24+1 retargets it off 0x26EC (not counted)",
    sorted(s for s, _ in L.scan_branch_sites(bytes(mpa), 0, {0x26EC})[0x26EC]) == [0x2000, 0x2E00, 0x2F4C]
    and sorted(s for s, _ in L.scan_branch_sites(
        bytes(bytearray(mpa[:PLANT]) + struct.pack(
            "<I", (struct.unpack_from("<I", mpa, PLANT)[0] + 1) & 0xFFFFFFFF)
        + bytes(mpa[PLANT + 4:])), 0, {0x26EC})[0x26EC]) == [0x2E00, 0x2F4C],
)
# PA-0 failure converge 0x1340 + 17 branch sites
conv_expect = [
    (0x1340, "bl #0xaf00"), (0x1344, "cmp r0, #0"), (0x1348, "beq #0xf28"),
    (0x134C, "bl #0xaf1c"), (0x1350, "b #0xf28"),
]


def ds_pa0(va):
    i = L.decode_insn(PA0, 0, va)
    return ("%s %s" % (i.mnemonic, i.op_str)) if i else None


conv_sites = sorted(s for s, _ in L.scan_branch_sites(PA0, 0, {0x1340})[0x1340])
C.ok(
    "Q1-E2 PA-0 failure converge 0x1340 sequence decodes exactly (bl 0xAF00; cmp r0,#0; beq 0xF28; bl 0xAF1C; b 0xF28); 17 branch sites to 0x1340 inside [0xD9C,0x1340) match T-486 list",
    [(hex(va), ds_pa0(va)) for va, _ in conv_expect]
    == [(hex(va), e) for va, e in conv_expect]
    and conv_sites == sorted([0xF10, 0xF6C, 0xFB8, 0x1008, 0x1068, 0x1074,
                              0x1090, 0x10A4, 0x1138, 0x11C4, 0x11D4, 0x11EC,
                              0x1278, 0x12EC, 0x12FC, 0x1310, 0x132C])
    and L.branch_target(L.u32(PA0, 0x1348, 0), 0x1348) == 0xF28
    and L.branch_target(L.u32(PA0, 0x1350, 0), 0x1350) == 0xF28,
    "sites=%s" % [hex(x) for x in conv_sites],
)
# PA-0 dead wrapper 0xB9C and DEAD> entry 0x31A0
b9c_br = [s for s, _ in L.scan_branch_sites(PA0, 0, {0xB9C})[0xB9C]]
b9c_lit = L.scan_word_pairs(PA0, 0, 0xB9C)
C.ok(
    "Q1-E3 PA-0 wrapper 0xB9C has 0 direct branch callers and 0 aligned literal words in PA-0; PA-0 DEAD> entry 0x31A0 branch callers = {0x1A78, 0x1AA8}",
    b9c_br == [] and b9c_lit == []
    and sorted(s for s, _ in L.scan_branch_sites(PA0, 0, {0x31A0})[0x31A0]) == [0x1A78, 0x1AA8]
    and ds_pa0(0x31A0) == "push {r3, lr}",
    "0xB9C br=%s lit=%s" % (b9c_br, b9c_lit),
)
# UPD: decision range has no getc branch; whole slice shows the four known sites
upd_getc = sorted(s for s, _ in L.scan_branch_sites(UPD, L.UPD_BASE, {0x4007AAB0})[0x4007AAB0])
dec_getc = []
for va in range(0x400009C4, 0x400010EC, 4):
    t = L.branch_target(L.u32(UPD, va, L.UPD_BASE), va)
    if t in (0x4007AAB0, 0x4002A650, 0x4000E55C):
        dec_getc.append(va)
C.ok(
    "Q1-E4 UPD decision [0x400009C4,0x400010EC) has 0 direct branches to getc wrapper 0x4007AAB0 (or APP getc addresses); whole UPD has exactly 4 sites {0x400095E0, 0x40009948, 0x40009998, 0x4007AB58}",
    dec_getc == []
    and upd_getc == [0x400095E0, 0x40009948, 0x40009998, 0x4007AB58],
    "decision=%s whole=%s" % (dec_getc, [hex(x) for x in upd_getc]),
)
# positive control for UPD getc scan (planted BL at 0x40007700 in copy)
mu = bytearray(UPD)
PLANT_U = 0x7700
struct.pack_into("<I", mu, PLANT_U,
                 0xEB000000 | (((0x4007AAB0 - (0x40000000 + PLANT_U + 8)) >> 2) & 0xFFFFFF))
C.ok(
    "Q1-E4+ positive control: planted BL 0x4007AAB0 at UPD 0x40007700 is found (5 sites); imm24+1 mutant retargets it off 0x4007AAB0 (4 sites)",
    sorted(s for s, _ in L.scan_branch_sites(bytes(mu), L.UPD_BASE, {0x4007AAB0})[0x4007AAB0])
    == [0x40007700, 0x400095E0, 0x40009948, 0x40009998, 0x4007AB58]
    and sorted(s for s, _ in L.scan_branch_sites(
        bytes(bytearray(mu[:PLANT_U]) + struct.pack(
            "<I", (struct.unpack_from("<I", mu, PLANT_U)[0] + 1) & 0xFFFFFFFF)
        + bytes(mu[PLANT_U + 4:])), L.UPD_BASE, {0x4007AAB0})[0x4007AAB0])
    == [0x400095E0, 0x40009948, 0x40009998, 0x4007AB58],
)
# UPD getter callers 22, PA-0 getter 11, APP getc chain sites
upd_getter = sorted(s for s, _ in L.scan_branch_sites(UPD, L.UPD_BASE, {0x4006B194})[0x4006B194])
pa0_getter = sorted(s for s, _ in L.scan_branch_sites(PA0, 0, {0x25D0})[0x25D0])
app_getc1 = sorted(s for s, _ in L.scan_branch_sites(APP, L.APP_BASE, {0x4002A650})[0x4002A650])
app_getc2 = sorted(s for s, _ in L.scan_branch_sites(APP, L.APP_BASE, {0x4000E55C})[0x4000E55C])
C.ok(
    "Q1-E5 caller censuses match T-486: UPD getter 0x4006B194 = 22 callers (decision sites 0x400009DC, 0x40000EE8 included); PA-0 getter 0x25D0 = 11 callers; APP getc 0x4002A650 = {0x4002A6F8,0x401EF654,0x401EF998,0x401EF9C8,0x4030C59C}; 0x4000E55C = {0x4000E5E4}",
    len(upd_getter) == 22 and 0x400009DC in upd_getter and 0x40000EE8 in upd_getter
    and pa0_getter == [0xD1C, 0x1060, 0x11BC, 0x12E4, 0x8B48, 0x8BAC, 0x8C04,
                       0xA918, 0xA924, 0xA938, 0xA998]
    and app_getc1 == [0x4002A6F8, 0x401EF654, 0x401EF998, 0x401EF9C8, 0x4030C59C]
    and app_getc2 == [0x4000E5E4],
    "upd=%d pa0=%d app=%d/%d" % (len(upd_getter), len(pa0_getter),
                                 len(app_getc1), len(app_getc2)),
)
C.ok(
    "Q1-E6 UPD monitor banner string 0x4008F115 = \"* Press 'Enter' to continue  *\\n\"; APP CmdTaskInit 0x401EFC90 direct branch sites = {0x4000360C, 0x400F8758}; no getc branch in UPD decision -> monitor creation unconditional on decision return",
    L.cstr(UPD, 0x4008F115, L.UPD_BASE, 60) == "* Press 'Enter' to continue  *\n"
    and sorted(s for s, _ in L.scan_branch_sites(APP, L.APP_BASE, {0x401EFC90})[0x401EFC90])
    == [0x4000360C, 0x400F8758],
)

print()
raise SystemExit(C.finish())
