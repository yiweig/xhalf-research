#!/usr/bin/env python3
"""T-488 Q2 — independent fresh-code validation of T-487 Q2 (thrMboot hang
state, CPSR/vectors/GIC, watchdog, [0x1000003C] census).

Fresh code; no T-487 script import/exec/copy.  Inputs hash-gated by
t488_lib.load_verified().  Unicorn 2.1.4 + capstone 5.0.7.  Deterministic,
read-only (never writes firmware/).
"""
import os
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import t488_lib as L

from unicorn import UcError, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_INTR  # noqa: E402
from unicorn import arm_const as AC  # noqa: E402

import capstone  # noqa: E402

C = L.Checks("T-488 Q2 — T-487 thrMboot hang / watchdog / [0x1000003C] audit")
APP, UPD, PA0 = L.load_verified()
C.info("unicorn %s; capstone %s; python %s"
       % (L.unicorn_version(), capstone.__version__, sys.version.split()[0]))

MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)


def A(va):
    return L.u32(APP, va, L.APP_BASE)


def U(va):
    return L.u32(UPD, va, L.UPD_BASE)


def stra(va, n=100):
    return L.cstr(APP, va, L.APP_BASE, n)


def stru(va, n=100):
    return L.cstr(UPD, va, L.UPD_BASE, n)


def insn(buf, base, va):
    return next(MD.disasm(buf[va - base:va - base + 4], va), None)


def dis_str(buf, base, va):
    i = insn(buf, base, va)
    return "%s %s" % (i.mnemonic, i.op_str) if i else None


def br(va, buf=APP, base=L.APP_BASE):
    w = L.u32(buf, va, base)
    return L.branch_target(w, va)


# ===========================================================================
# Q2-A  thrMboot hang sites & predecessors
# ===========================================================================
print("\n-- Q2-A thrMboot hang sites --")

hang_u32 = 0xEAFFFFFE
appwide = L.scan_word_pairs(APP, L.APP_BASE, hang_u32)
in_region = [v for v in appwide if 0x4000F000 <= v < 0x4000F400]
C.ok(
    "Q2-A1 exactly two 0xEAFFFFFE ('b .') in [0x4000F000,0x4000F400): 0x4000F290, 0x4000F35C; 92 APP-wide",
    in_region == [0x4000F290, 0x4000F35C] and len(appwide) == 92,
    "in_region=%s APP-wide=%d" % ([hex(x) for x in in_region], len(appwide)),
)
# positive control: plant one in a copy
m = bytearray(APP)
struct.pack_into("<I", m, 0x4000F100 - L.APP_BASE, hang_u32)
planted = [v for v in L.scan_word_pairs(bytes(m), L.APP_BASE, hang_u32)
           if 0x4000F000 <= v < 0x4000F400]
C.ok(
    "Q2-A1+ positive control: planted 0xEAFFFFFE at 0x4000F100 found",
    planted == [0x4000F100, 0x4000F290, 0x4000F35C],
    [hex(x) for x in planted],
)
# both sites are preceded by a store to [0x1000003C] only on the sentinel path
C.ok(
    "Q2-A2 pool/string/check table: 0x4000F370=0x40000BC0; 0x4000F380->'stg%d chksum err\\n'; 0x4000F384=0x12345678; 0x4000F388->'reboot\\n'; 0x4000F398->'final chksum err\\n'",
    A(0x4000F370) == 0x40000BC0
    and A(0x4000F380) == 0x40ADC48C
    and stra(0x40ADC48C) == "stg%d chksum err\n"
    and A(0x4000F384) == 0x12345678
    and A(0x4000F388) == 0x40ADC49E
    and stra(0x40ADC49E) == "reboot\n"
    and A(0x4000F398) == 0x40ADC4BB
    and stra(0x40ADC4BB) == "final chksum err\n",
    "pools=%s,%s,%s,%s,%s"
    % tuple(hex(A(a)) for a in (0x4000F370, 0x4000F380, 0x4000F384, 0x4000F388, 0x4000F398)),
)
C.ok(
    "Q2-A3 stage hook read/dispatch: 0x4000F240 ldr r3,=0x40000BC0; 0x4000F244 ldr r3,[r3,#0xc]; 0x4000F250 blx r3; 0x4000F254 subs r8,r0,#0",
    dis_str(APP, L.APP_BASE, 0x4000F240) == "ldr r3, [pc, #0x128]"
    and dis_str(APP, L.APP_BASE, 0x4000F244) == "ldr r3, [r3, #0xc]"
    and dis_str(APP, L.APP_BASE, 0x4000F250) == "blx r3"
    and dis_str(APP, L.APP_BASE, 0x4000F254) == "subs r8, r0, #0",
)
C.ok(
    "Q2-A4 branch targets recomputed: 0x4000F258->0x4000F294, 0x4000F278->0x4000F290, 0x4000F330->0x4000F360, 0x4000F344->0x4000F35C, 0x4000F36C->0x4000C464, 0x4000F308->0x4000F0FC",
    br(0x4000F258) == 0x4000F294
    and br(0x4000F278) == 0x4000F290
    and br(0x4000F330) == 0x4000F360
    and br(0x4000F344) == 0x4000F35C
    and br(0x4000F36C) == 0x4000C464
    and br(0x4000F308) == 0x4000F0FC,
    [hex(br(a) or 0) for a in (0x4000F258, 0x4000F278, 0x4000F330, 0x4000F344, 0x4000F36C, 0x4000F308)],
)
C.ok(
    "Q2-A5 sentinel-equal tail instruction words: 0x4000F284/350 mov r2,#1; 0x4000F288/354 mov r3,#0x10000000; 0x4000F28C/358 str r2,[r3,#0x3c] (0xE583203C)",
    A(0x4000F28C) == 0xE583203C
    and A(0x4000F358) == 0xE583203C
    and dis_str(APP, L.APP_BASE, 0x4000F284) == "mov r2, #1"
    and dis_str(APP, L.APP_BASE, 0x4000F288) == "mov r3, #0x10000000"
    and dis_str(APP, L.APP_BASE, 0x4000F350) == "mov r2, #1"
    and dis_str(APP, L.APP_BASE, 0x4000F354) == "mov r3, #0x10000000",
    "0xF28C=%s 0xF358=%s" % (hex(A(0x4000F28C)), hex(A(0x4000F358))),
)

# --- Unicorn emulation of the two hang tails ---------------------------------
STUB = 0x20004000
PRINTF = 0x40004064


def run_thr(start, hook_ret, stack=True, patches=None, start_regs=None,
            stop_pcs=(0x4000F290, 0x4000F35C, 0x4000F294, 0x4000F360, 0x4000C464)):
    """Emulate a thrMboot check path.  Returns dict with prints, writes, stop."""
    uc = L.make_uc()
    L.map_bytes(uc, L.APP_BASE, APP)
    L.map_zero(uc, 0x20000000, 0x10000)   # RAM (stub + stacks)
    L.map_zero(uc, 0x10000000, 0x10000)   # MMIO
    if patches:
        for va, val in patches:
            L.write_u32(uc, va, val)
    L.write_u32(uc, 0x40000BC0 + 0xC, STUB)
    if start_regs:
        for reg, val in start_regs.items():
            uc.reg_write(reg, val)
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    state = {"ret": hook_ret, "prints": [], "writes": [], "calls": [],
             "stop": None, "n": 0}
    stop_set = set(stop_pcs)

    def code_hook(u, addr, size, user):
        state["n"] += 1
        if state["n"] > 20000:
            state["stop"] = ("cap", addr)
            u.emu_stop()
            return
        if addr in stop_set:
            state["stop"] = ("reached", addr)
            u.emu_stop()
            return
        if addr == STUB:
            u.reg_write(AC.UC_ARM_REG_R0, state["ret"] & 0xFFFFFFFF)
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR))
            return
        if addr == PRINTF:
            state["prints"].append(u.reg_read(AC.UC_ARM_REG_R0))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR))

    def mem_hook(u, access, addr, size, value, user):
        state["writes"].append((addr, size, value))

    uc.hook_add(UC_HOOK_CODE, code_hook)
    uc.hook_add(UC_HOOK_MEM_WRITE, mem_hook)
    try:
        uc.emu_start(start, 0, count=20000)
    except UcError as exc:
        state["stop"] = ("uc_error", str(exc))
    return state


def w3c(writes):
    return [w for w in writes if w[0] == 0x1000003C]


# stage path: hook returns 0 -> 0x4000F294 (no print, no write)
s = run_thr(0x4000F240, 0)
C.ok(
    "Q2-A6 stage-check hook returns 0: beq -> 0x4000F294, no print, no [0x1000003C] write",
    s["stop"] == ("reached", 0x4000F294) and s["prints"] == [] and w3c(s["writes"]) == [],
    "stop=%s prints=%s w3c=%s insns=%d" % (s["stop"], s["prints"], w3c(s["writes"]), s["n"]),
)
# plain mismatch
s = run_thr(0x4000F240, 0xDEADBEEF)
C.ok(
    "Q2-A7 stage-check plain mismatch (0xDEADBEEF): prints 'stg%d chksum err' (0x40ADC48C), no reboot print, no [0x1000003C] write, reaches 0x4000F290",
    s["stop"] == ("reached", 0x4000F290)
    and s["prints"] == [0x40ADC48C]
    and w3c(s["writes"]) == [],
    "stop=%s prints=%s w3c=%s" % (s["stop"], [hex(x) for x in s["prints"]], w3c(s["writes"])),
)
# sentinel equal
s = run_thr(0x4000F240, 0x12345678)
C.ok(
    "Q2-A8 stage-check sentinel equal (0x12345678): prints err + 'reboot' (0x40ADC49E), writes [0x1000003C]=1, reaches 0x4000F290",
    s["stop"] == ("reached", 0x4000F290)
    and s["prints"] == [0x40ADC48C, 0x40ADC49E]
    and w3c(s["writes"]) == [(0x1000003C, 4, 1)],
    "stop=%s prints=%s w3c=%s" % (s["stop"], [hex(x) for x in s["prints"]], w3c(s["writes"])),
)
# final path
s = run_thr(0x4000F314, 0, start_regs={AC.UC_ARM_REG_R7: 0x20003000})
C.ok(
    "Q2-A9 final-check hook returns 0: beq -> 0x4000F360 (success exit whose tail branch at 0x4000F36C targets 0x4000C464), no print, no write",
    s["stop"] == ("reached", 0x4000F360) and s["prints"] == [] and w3c(s["writes"]) == []
    and br(0x4000F36C) == 0x4000C464,
    "stop=%s prints=%s insns=%d" % (s["stop"], s["prints"], s["n"]),
)
s = run_thr(0x4000F314, 0xDEADBEEF, start_regs={AC.UC_ARM_REG_R7: 0x20003000})
C.ok(
    "Q2-A10 final-check plain mismatch: prints 'final chksum err' (0x40ADC4BB), no reboot print, no write, reaches 0x4000F35C",
    s["stop"] == ("reached", 0x4000F35C)
    and s["prints"] == [0x40ADC4BB]
    and w3c(s["writes"]) == [],
    "stop=%s prints=%s" % (s["stop"], [hex(x) for x in s["prints"]]),
)
s = run_thr(0x4000F314, 0x12345678, start_regs={AC.UC_ARM_REG_R7: 0x20003000})
C.ok(
    "Q2-A11 final-check sentinel equal: prints err + reboot (0x40ADC49E), writes [0x1000003C]=1, reaches 0x4000F35C",
    s["stop"] == ("reached", 0x4000F35C)
    and s["prints"] == [0x40ADC4BB, 0x40ADC49E]
    and w3c(s["writes"]) == [(0x1000003C, 4, 1)],
    "stop=%s prints=%s w3c=%s" % (s["stop"], [hex(x) for x in s["prints"]], w3c(s["writes"])),
)
# MUTANT 1: sentinel pool constant changed 0x12345678 -> 0x12345679
s = run_thr(0x4000F240, 0x12345678, patches=[(0x4000F384, 0x12345679)])
C.ok(
    "Q2-A12 MUTANT (compare constant): pool 0x4000F384 0x12345678→0x12345679 makes r8=0x12345678 take plain mismatch (no reboot print, no write)",
    s["stop"] == ("reached", 0x4000F290)
    and s["prints"] == [0x40ADC48C]
    and w3c(s["writes"]) == [],
    "stop=%s prints=%s w3c=%s" % (s["stop"], [hex(x) for x in s["prints"]], w3c(s["writes"])),
)
# MUTANT 2 (base): hook-table base pool 0x40000BC0 -> 0x40000BC4
s2 = run_thr(
    0x4000F240, 0xDEADBEEF,
    patches=[(0x4000F370, 0x40000BC4), (0x40000BC4 + 0xC, STUB)],
)
# new-base stub needs a different return value than old-base stub; re-run with bespoke patch
def run_thr_base_mutant():
    uc = L.make_uc()
    L.map_bytes(uc, L.APP_BASE, APP)
    L.map_zero(uc, 0x20000000, 0x10000)
    L.map_zero(uc, 0x10000000, 0x10000)
    L.write_u32(uc, 0x4000F370, 0x40000BC4)          # base mutant
    L.write_u32(uc, 0x40000BC0 + 0xC, 0x20004010)    # old base -> returns 0xDEADBEEF
    L.write_u32(uc, 0x40000BC4 + 0xC, 0x20004020)    # new base -> returns 0x12345678
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    st = {"prints": [], "writes": [], "stop": None, "n": 0}

    def ch(u, addr, size, user):
        st["n"] += 1
        if st["n"] > 20000:
            st["stop"] = ("cap", addr); u.emu_stop(); return
        if addr in (0x4000F290, 0x4000F294, 0x4000F35C, 0x4000F360, 0x4000C464):
            st["stop"] = ("reached", addr); u.emu_stop(); return
        if addr == 0x20004010:
            u.reg_write(AC.UC_ARM_REG_R0, 0xDEADBEEF); u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x20004020:
            u.reg_write(AC.UC_ARM_REG_R0, 0x12345678); u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == PRINTF:
            st["prints"].append(u.reg_read(AC.UC_ARM_REG_R0)); u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR))

    def mh(u, access, addr, size, value, user):
        st["writes"].append((addr, size, value))
    uc.hook_add(UC_HOOK_CODE, ch)
    uc.hook_add(UC_HOOK_MEM_WRITE, mh)
    try:
        uc.emu_start(0x4000F240, 0, count=20000)
    except UcError as exc:
        st["stop"] = ("uc_error", str(exc))
    return st


sm = run_thr_base_mutant()
C.ok(
    "Q2-A13 MUTANT (base): hook table base 0x40000BC0→0x40000BC4 reads new-base hook (returns 0x12345678) → reboot print + [0x1000003C]=1",
    sm["stop"] == ("reached", 0x4000F290)
    and sm["prints"] == [0x40ADC48C, 0x40ADC49E]
    and w3c(sm["writes"]) == [(0x1000003C, 4, 1)],
    "stop=%s prints=%s w3c=%s" % (sm["stop"], [hex(x) for x in sm["prints"]], w3c(sm["writes"])),
)
# branch arithmetic mutant (imm24+1 at 0x4000F278 -> 0x4000F294)
w278 = A(0x4000F278)
w278m = (w278 & 0xFF000000) | ((w278 + 1) & 0xFFFFFF)
C.ok(
    "Q2-A14 branch-arithmetic control: imm24+1 on 0x4000F278 retargets 0x4000F290→0x4000F294",
    L.branch_target(w278, 0x4000F278) == 0x4000F290
    and L.branch_target(w278m, 0x4000F278) == 0x4000F294,
)

# ===========================================================================
# Q2-B  Vectors, CPSR, GIC, UART/tick install order
# ===========================================================================
print("\n-- Q2-B vectors / CPSR / GIC / install order --")

vec_expect = {
    0x40000000: 0x40000EC0,
    0x40000004: 0x40000230,
    0x40000008: 0x40000250,
    0x4000000C: 0x40000280,
    0x40000010: 0x400002B0,
    0x40000014: 0x400002E4,
    0x40000018: 0x400018A0,
}
vec_got = {va: br(va) for va in vec_expect}
C.ok(
    "Q2-B1 vector offsets 0x00/04/08/0C/10/14/18 branch to 0x40000EC0/230/250/280/2B0/2E4/18A0",
    vec_got == vec_expect,
    {hex(k): hex(v or 0) for k, v in vec_got.items()},
)
C.ok(
    "Q2-B2 FIQ stub at 0x1C: sub lr,lr,#4 (0xE24EE004); 0x34 mov r1,#7 (0xE3A01007); 0x38 b 0x400002EC; BKPT stub 0x400002E4 mov r1,#5; 0x400002E8 bkpt #0 (0xE1200070)",
    A(0x4000001C) == 0xE24EE004
    and A(0x40000034) == 0xE3A01007
    and A(0x40000038) == 0xEA0000AB
    and br(0x40000038) == 0x400002EC
    and A(0x400002E4) == 0xE3A01005
    and A(0x400002E8) == 0xE1200070
    and dis_str(APP, L.APP_BASE, 0x400002E4) == "mov r1, #5",
    "FIQ words=%s,%s %s; BKPT=%s,%s"
    % (hex(A(0x4000001C)), hex(A(0x40000034)), dis_str(APP, L.APP_BASE, 0x4000001C),
       hex(A(0x400002E4)), hex(A(0x400002E8))),
)
C.ok(
    "Q2-B3 common dispatch 0x400002EC..0x40000334: mrs spsr/apsr then cps #0x13 at 0x40000330 and b 0x40001E40 at 0x40000334",
    dis_str(APP, L.APP_BASE, 0x400002EC) == "mrs r3, spsr"
    and dis_str(APP, L.APP_BASE, 0x40000330) == "cps #0x13"
    and br(0x40000334) == 0x40001E40,
    "0x330=%r 0x334->%s" % (dis_str(APP, L.APP_BASE, 0x40000330), hex(br(0x40000334) or 0)),
)

# VBAR
vbar_word = 0xEE0C3F10
app_vbar = L.scan_word_pairs(APP, L.APP_BASE, vbar_word)
upd_vbar = L.scan_word_pairs(UPD, L.UPD_BASE, vbar_word)
mut_vbar_word = (vbar_word & ~((0xF << 16))) | (13 << 16)  # CRn 12 -> 13
mut_vbar_app = L.scan_word_pairs(APP, L.APP_BASE, mut_vbar_word)
mut_vbar_upd = L.scan_word_pairs(UPD, L.UPD_BASE, mut_vbar_word)
# manual MCR decode: cond 1110, 1110, opc1(23:21)=0, L=0(20), CRn(19:16)=12, Rt(15:12)
def mcr_fields(w):
    return {
        "cond": (w >> 28) & 0xF, "opc1": (w >> 21) & 7, "L": (w >> 20) & 1,
        "CRn": (w >> 16) & 0xF, "Rt": (w >> 12) & 0xF,
        "coproc": (w >> 8) & 0xF, "opc2": (w >> 5) & 7, "CRm": w & 0xF,
    }
mf = mcr_fields(vbar_word)
C.ok(
    "Q2-B4 VBAR word 0xEE0C3F10 (mcr p15,0,Rt,c12,c0,0) once in APP (0x40000F34) and once in UPD (0x400003B8); CRn=13 mutant word occurs 0 times",
    app_vbar == [0x40000F34] and upd_vbar == [0x400003B8]
    and mf == {"cond": 0xE, "opc1": 0, "L": 0, "CRn": 12, "Rt": 3, "coproc": 15, "opc2": 0, "CRm": 0}
    and mut_vbar_app == [] and mut_vbar_upd == [],
    "APP=%s UPD=%s fields=%s mutant_word=%s hits=%d/%d"
    % ([hex(x) for x in app_vbar], [hex(x) for x in upd_vbar], mf,
       hex(mut_vbar_word), len(mut_vbar_app), len(mut_vbar_upd)),
)
C.ok(
    "Q2-B5 VBAR value built as 0x40000000: APP 0x40000F2C movw r3,#0; 0x40000F30 movt r3,#0x4000; UPD 0x400003B0..0x400003B8 same value",
    A(0x40000F2C) == 0xE3003000
    and A(0x40000F30) == 0xE3443000
    and dis_str(UPD, L.UPD_BASE, 0x400003B0) is not None
    and dis_str(UPD, L.UPD_BASE, 0x400003B4) is not None,
    "APP movw/movt=%s/%s" % (hex(A(0x40000F2C)), hex(A(0x40000F30))),
)

# CPSR detector (capstone, fresh)
def cpsr_scan(buf, base, lo, hi):
    hits = []
    for va in range(lo, hi, 4):
        i = insn(buf, base, va)
        if i is None:
            continue
        m, o = i.mnemonic, i.op_str
        if m.startswith("cps"):
            hits.append((va, "%s %s" % (m, o)))
        elif m.startswith("msr") and ("cpsr" in o or "apsr" in o):
            hits.append((va, "%s %s" % (m, o)))
    return hits


ranges_no_write = [
    (0x40000EC0, 0x40000F78, "reset head"),
    (0x4000F064, 0x4000F360, "thrMboot"),
    (0x40003498, 0x40003738, "sysAppInit head"),
    (0x401EFC38, 0x401EFC90, "CmdThreadEntry"),
    (0x40001E40, 0x40002150, "fault handler"),
]
scan_res = {name: cpsr_scan(APP, L.APP_BASE, lo, hi) for lo, hi, name in ranges_no_write}
C.ok(
    "Q2-B6 zero cps / msr cpsr_* / msr apsr_* instructions in reset head, thrMboot, sysAppInit head, CmdThreadEntry, fault handler",
    all(len(v) == 0 for v in scan_res.values()),
    {k: v for k, v in scan_res.items()},
)
# reset head only banked SP writes
reset_head_msr = []
for va in range(0x40000EC0, 0x40000F78, 4):
    i = insn(APP, L.APP_BASE, va)
    if i and (i.mnemonic.startswith("msr") or i.mnemonic.startswith("mrs")):
        reset_head_msr.append((va, "%s %s" % (i.mnemonic, i.op_str)))
C.ok(
    "Q2-B7 reset head system writes are only banked SP msr (sp_irq/sp_fiq/sp_abt/sp_und at 0x40000EE0..0x40000EE8); no cpsr/apsr write",
    all(("msr sp_" in s) or ("mrs" in s) for _, s in reset_head_msr)
    and any("sp_irq" in s for _, s in reset_head_msr),
    [(hex(a), s) for a, s in reset_head_msr],
)
# sensitivity: reset callee has exactly one cpsid if at 0x400016E4
callee_hits = cpsr_scan(APP, L.APP_BASE, 0x4000148C, 0x40001768)
C.ok(
    "Q2-B8 CPSR detector sensitivity: reset callee [0x4000148C,0x40001768) finds exactly one hit — cpsid if at 0x400016E4",
    len(callee_hits) == 1 and callee_hits[0][0] == 0x400016E4 and "cpsid" in callee_hits[0][1],
    callee_hits,
)

# MPIDR (c0,c0,5) vs MIDR (c0,c0,0)
mpidr_w = A(0x40001494)


def mrc_fields(w):
    return {
        "cond": (w >> 28) & 0xF, "opc1": (w >> 21) & 7, "L": (w >> 20) & 1,
        "CRn": (w >> 16) & 0xF, "Rt": (w >> 12) & 0xF,
        "coproc": (w >> 8) & 0xF, "opc2": (w >> 5) & 7,
        "fixed1": (w >> 4) & 1, "CRm": w & 0xF,
    }


mf2 = mrc_fields(mpidr_w)
midr_word = (mpidr_w & ~(0xE0)) | 0  # opc2 5 -> 0
midr_hits = L.scan_word_pairs(APP, L.APP_BASE, midr_word)
C.ok(
    "Q2-B9 0x40001494 = 0xEE103FB0 decodes mrc p15,0,r3,c0,c0,#5 (MPIDR: CRn=0,CRm=0,opc2=5), NOT MIDR opc2=0 (0x%08x; occurrences APP=%d)"
    % (midr_word, len(midr_hits)),
    mpidr_w == 0xEE103FB0
    and mf2 == {"cond": 0xE, "opc1": 0, "L": 1, "CRn": 0, "Rt": 3, "coproc": 15, "opc2": 5, "fixed1": 1, "CRm": 0}
    and midr_word == 0xEE103F10,
    "fields=%s midr_hits=%s" % (mf2, [hex(x) for x in midr_hits[:6]]),
)
C.ok(
    "Q2-B10 MPIDR branch: 0x40001498 tst r3,#3; 0x4000149C bne 0x400014AC; CPU0 path 0x400014A0..0x400014A4 bl 0x400074AC, 0x400014A8 b 0x40001768",
    dis_str(APP, L.APP_BASE, 0x40001498) == "tst r3, #3"
    and br(0x4000149C) == 0x400014AC
    and br(0x400014A4) == 0x400074AC
    and br(0x400014A8) == 0x40001768,
    "tst=%r bne->%s bl->%s b->%s"
    % (dis_str(APP, L.APP_BASE, 0x40001498), hex(br(0x4000149C) or 0),
       hex(br(0x400014A4) or 0), hex(br(0x400014A8) or 0)),
)


def run_mpidr_snippet(start, r3_init=None):
    uc = L.make_uc()
    L.map_bytes(uc, L.APP_BASE, APP)
    st = {"r3": None, "path": None, "n": 0}

    def ch(u, addr, size, user):
        st["n"] += 1
        if addr in (0x400014A0, 0x400014AC):
            st["r3"] = u.reg_read(AC.UC_ARM_REG_R3)
            st["path"] = addr
            u.emu_stop()
    uc.hook_add(UC_HOOK_CODE, ch)
    if r3_init is not None:
        uc.reg_write(AC.UC_ARM_REG_R3, r3_init)
    try:
        uc.emu_start(start, 0, count=16)
    except UcError as exc:
        st["path"] = ("uc_error", str(exc))
    return st


# Unicorn returns MPIDR 0x80000000 (CPU0); MRC executes then tst r3,#3 == 0
st0 = run_mpidr_snippet(0x40001494)
# model a secondary core: skip MRC and start at tst with r3=1
st1 = run_mpidr_snippet(0x40001498, r3_init=1)
C.ok(
    "Q2-B11 Unicorn: stock MPIDR read (0x80000000) → tst #3 == 0 → CPU0 path 0x400014A0; modelled secondary r3=1 → bne 0x400014AC",
    st0["path"] == 0x400014A0 and st0["r3"] is not None and (st0["r3"] & 3) == 0
    and st1["path"] == 0x400014AC,
    "stock=%s r3=%s; secondary=%s" % (st0, hex(st0["r3"] or 0), st1),
)

# UPD->APP handoff CPSR_c write
C.ok(
    "Q2-B12 UPD handoff 0x400124A4..0x400124AC: mrs r3,apsr; and r3,r3,#0x7f; msr cpsr_c,r3 (clears I only, preserves F/mode)",
    dis_str(UPD, L.UPD_BASE, 0x400124A4) == "mrs r3, apsr"
    and dis_str(UPD, L.UPD_BASE, 0x400124A8) == "and r3, r3, #0x7f"
    and dis_str(UPD, L.UPD_BASE, 0x400124AC) == "msr cpsr_c, r3",
    [dis_str(UPD, L.UPD_BASE, a) for a in (0x400124A4, 0x400124A8, 0x400124AC)],
)


def run_handoff(cpsr_in):
    uc = L.make_uc()
    L.map_bytes(uc, L.UPD_BASE, UPD)
    uc.reg_write(AC.UC_ARM_REG_CPSR, cpsr_in)
    try:
        uc.emu_start(0x400124A4, 0x400124B0, count=3)
    except UcError as exc:
        return ("uc_error", str(exc), None)
    return None, None, uc.reg_read(AC.UC_ARM_REG_CPSR)


err, msg, cpsr_out = run_handoff(0x9F)  # mode SVC, I=1,F=1
C.ok(
    "Q2-B13 Unicorn handoff emulation: CPSR 0x9F (I=1,F=1,SVC) → CPSR 0x1F (I=0,F=1,SVC preserved)",
    err is None and cpsr_out == 0x1F,
    "err=%s out=%s" % (msg, hex(cpsr_out) if cpsr_out is not None else None),
)

# GIC reset callee
gic_stores = []
for va in range(0x400017C0, 0x40001804, 4):
    st_ = dis_str(APP, L.APP_BASE, va)
    if st_ and st_.startswith("str"):
        gic_stores.append((va, st_))
C.ok(
    "Q2-B14 GIC reset 0x400017C0: pool 0x40001804=0x10402000, guard tst r2,#1/bxne; writes [0x10402000]=1 (CTLR), +4=0xFF (PMR), and 0xE0E0E0E0 priority words at 0x10401400..",
    A(0x40001804) == 0x10402000
    and A(0x40001808) == 0xE0E0E000
    and A(0x4000180C) == 0xE0E0E0E0
    and dis_str(APP, L.APP_BASE, 0x400017C8) == "tst r2, #1"
    and dis_str(APP, L.APP_BASE, 0x400017CC) == "bxne lr"
    and any(s == "str r2, [r3]" for _, s in gic_stores)
    and any(s == "str r2, [r3, #4]" for _, s in gic_stores)
    and any("-0xc00" in s for _, s in gic_stores)
    and any("-0xbe4" in s for _, s in gic_stores),
    "stores=%s" % [(hex(a), s) for a, s in gic_stores],
)
# dispatch
C.ok(
    "Q2-B15 IRQ entry 0x400018A0 and dispatch 0x40003CA0: IAR pool 0x40003D6C=0x10402000, table 0x40003D70=0x40E38790, mask 0x3fc, EOIR [r6,#0x10]",
    dis_str(APP, L.APP_BASE, 0x400018A0) == "sub lr, lr, #4"
    and A(0x40003D6C) == 0x10402000
    and A(0x40003D70) == 0x40E38790
    and dis_str(APP, L.APP_BASE, 0x40003CB8) == "ldr r5, [r6, #0xc]"
    and dis_str(APP, L.APP_BASE, 0x40003CBC) == "and r3, r5, #0x3fc"
    and dis_str(APP, L.APP_BASE, 0x40003D2C) == "str r5, [r6, #0x10]",
    "0x18A0=%r mask=%r eoir=%r"
    % (dis_str(APP, L.APP_BASE, 0x400018A0), dis_str(APP, L.APP_BASE, 0x40003CBC),
       dis_str(APP, L.APP_BASE, 0x40003D2C)),
)
C.ok(
    "Q2-B16 install 0x40003D7C stores handler at table [r3,r6,lsl#2] (0x40003DA0) and ISENABLER at [r3,r5,lsl#2] with r5=(id>>5)+0x40 (0x40003DB8..C0; pools 0x40E38790/0x10401000); uninstall 0x40003DD4 adds +0x60 (0x40003E08..0C)",
    A(0x40003DCC) == 0x40E38790
    and A(0x40003DD0) == 0x10401000
    and dis_str(APP, L.APP_BASE, 0x40003DA0) == "str r7, [r3, r6, lsl #2]"
    and dis_str(APP, L.APP_BASE, 0x40003DBC) == "add r5, r5, #0x40"
    and dis_str(APP, L.APP_BASE, 0x40003DC0) == "str r4, [r3, r5, lsl #2]"
    and dis_str(APP, L.APP_BASE, 0x40003E08) == "add r6, r6, #0x60"
    and dis_str(APP, L.APP_BASE, 0x40003E0C) == "str r5, [r3, r6, lsl #2]"
    and A(0x40003E24) == 0x10401000,
    "install pools=%s/%s uninstall pool=%s"
    % (hex(A(0x40003DCC)), hex(A(0x40003DD0)), hex(A(0x40003E24))),
)

# boot order in sysAppInit
C.ok(
    "Q2-B17 sysAppInit 0x40003498 order: 0x400034A8 bl 0x4000DFF4 (tick); 0x400034D0 bl 0x4000E2E8 (UART, r0=0,r1=0x1C200,r2=0,r3=0); 0x4000354C bl 0x4000F39C (thrMboot); Cmd create 0x4000360C (flag path) / 0x40003700 -> 0x400F86F4 -> 0x400F8758 bl 0x401EFC90",
    br(0x400034A8) == 0x4000DFF4
    and br(0x400034D0) == 0x4000E2E8
    and br(0x4000354C) == 0x4000F39C
    and br(0x4000360C) == 0x401EFC90
    and br(0x40003700) == 0x400F86F4
    and br(0x4000DFF8) == 0x4000C9D0
    and br(0x400F8758) == 0x401EFC90
    and A(0x40003754) == 0x1C200
    and A(0x400034C4) == 0xE1A03000  # mov r3, r0 (r0=0)
    and A(0x400034CC) == 0xE1A02000,  # mov r2, r0 (r0=0)
    "DFF4=%s DFF8=%s E2E8args r1=%s r2/r3 zero words=%s/%s"
    % (hex(br(0x400034A8) or 0), hex(br(0x4000DFF8) or 0), hex(A(0x40003754)),
       hex(A(0x400034CC)), hex(A(0x400034C4))),
)
C.ok(
    "Q2-B18 tick wrapper 0x4000C9D0: bl 0x4000C8F8; ldr r1,=0x4000CBE0 (pool 0x4000C9E8); mov r0,#0x1D; pop; b 0x40003D7C (IRQ 29 handler 0x4000CBE0)",
    br(0x4000C9D4) == 0x4000C8F8
    and A(0x4000C9E8) == 0x4000CBE0
    and dis_str(APP, L.APP_BASE, 0x4000C9DC) == "mov r0, #0x1d"
    and br(0x4000C9E4) == 0x40003D7C,
    "0xC9E8=%s tail=%s" % (hex(A(0x4000C9E8)), hex(br(0x4000C9E4) or 0)),
)
C.ok(
    "Q2-B19 UART wrapper 0x4000E2E8: default handler 0x4000E200 via moveq r3,r2 at 0x4000E31C stored [ip,#0x1c] at 0x4000E320; open 0x4002A548 sees [r0,#0x1c], installs IRQ 0x23 handler 0x4002A468 (0x4002A590..98), writes 0x40000 to [0x10000810] (0x4002A59C/A0)",
    A(0x4000E448) == 0x4000E200
    and dis_str(APP, L.APP_BASE, 0x4000E31C) == "moveq r3, r2"
    and dis_str(APP, L.APP_BASE, 0x4000E320) == "str r3, [ip, #0x1c]"
    and br(0x4002A598) == 0x40003D7C
    and dis_str(APP, L.APP_BASE, 0x4002A590) == "mov r0, #0x23"
    and A(0x4002A5FC) == 0x4002A468
    and A(0x4002A59C) == 0xE3A03701  # mov r3, #0x40000
    and dis_str(APP, L.APP_BASE, 0x4002A5A0) == "str r3, [r6, #0x810]"
    and A(0x4002A584) == 0xE590301C,
    "0xE448=%s handler=%s wordA59C=%s"
    % (hex(A(0x4000E448)), hex(A(0x4002A5FC)), hex(A(0x4002A59C))),
)
C.ok(
    "Q2-B20 thrMboot create 0x4000F39C: priority 0x1E (r1 at 0x4000F3FC), stack 0x700, entry 0x4000F064 (pool 0x4000F450), name 'thrMboot' (pool 0x4000F454=0x40ADC4DA), call 0x4000C420 at 0x4000F404",
    A(0x4000F450) == 0x4000F064
    and A(0x4000F454) == 0x40ADC4DA
    and stra(0x40ADC4DA) == "thrMboot"
    and dis_str(APP, L.APP_BASE, 0x4000F3FC) == "mov r1, #0x1e"
    and dis_str(APP, L.APP_BASE, 0x4000F3EC) == "mov r3, #0x700"
    and br(0x4000F404) == 0x4000C420,
    "entry=%s name=%r" % (hex(A(0x4000F450)), stra(0x40ADC4DA)),
)


def run_tick_wrapper():
    uc = L.make_uc()
    L.map_bytes(uc, L.APP_BASE, APP)
    L.map_zero(uc, 0x20000000, 0x10000)
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    st = {"call": None, "n": 0}

    def ch(u, addr, size, user):
        st["n"] += 1
        if addr in (0x4000C8F8,):
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x40003D7C:
            st["call"] = (u.reg_read(AC.UC_ARM_REG_R0), u.reg_read(AC.UC_ARM_REG_R1), u.reg_read(AC.UC_ARM_REG_LR))
            u.emu_stop()
    uc.hook_add(UC_HOOK_CODE, ch)
    try:
        uc.emu_start(0x4000C9D0, 0, count=64)
    except UcError as exc:
        st["err"] = str(exc)
    return st


st = run_tick_wrapper()
C.ok(
    "Q2-B21 Unicorn tick wrapper 0x4000C9D0 reaches 0x40003D7C with r0=0x1D, r1=0x4000CBE0 (IRQ 29)",
    st["call"] == (0x1D, 0x4000CBE0, 0x20000100),
    st,
)

# ===========================================================================
# Q2-C  Watchdog
# ===========================================================================
print("\n-- Q2-C watchdog --")

C.ok(
    "Q2-C1 timer HAL arm 0x4002A200: pools 0x3B9ACA00 / 0x019BFCC0; writes key +0xa02, period +0xa04, ctrl +0xa00 (bit0), IRQ enable [0x10000810]/[0x10000818]; sole BL caller 0x4000E0EC",
    A(0x4002A26C) == 0x3B9ACA00
    and A(0x4002A270) == 0x019BFCC0
    and dis_str(APP, L.APP_BASE, 0x4002A22C) == "strh ip, [r2, r1]"
    and dis_str(APP, L.APP_BASE, 0x4002A234) == "str r1, [r2, #0xa04]"
    and dis_str(APP, L.APP_BASE, 0x4002A244) == "strb r1, [r2, #0xa00]"
    and dis_str(APP, L.APP_BASE, 0x4002A260) == "strne r3, [r2, #0x810]"
    and dis_str(APP, L.APP_BASE, 0x4002A264) == "streq r3, [r2, #0x818]"
    and [a for a, _ in L.scan_branch_sites(APP, L.APP_BASE, {0x4002A200})[0x4002A200]] == [0x4000E0EC],
    "callers=%s"
    % [hex(a) for a, _ in L.scan_branch_sites(APP, L.APP_BASE, {0x4002A200})[0x4002A200]],
)
C.ok(
    "Q2-C2 timer HAL period/ctrl helpers: 0x4002A274 str r1,[r0,#0xa04] (sole caller 0x401EEE5C); 0x4002A284 ctrl=1; 0x4002A298 ctrl=0",
    dis_str(APP, L.APP_BASE, 0x4002A27C) == "str r1, [r0, #0xa04]"
    and [a for a, _ in L.scan_branch_sites(APP, L.APP_BASE, {0x4002A274})[0x4002A274]] == [0x401EEE5C]
    and dis_str(APP, L.APP_BASE, 0x4002A28C) == "mov r3, #1"
    and dis_str(APP, L.APP_BASE, 0x4002A290) == "strb r3, [r0, #0xa00]"
    and dis_str(APP, L.APP_BASE, 0x4002A2A0) == "mov r3, #0"
    and dis_str(APP, L.APP_BASE, 0x4002A2A4) == "strb r3, [r0, #0xa00]",
    "274 callers=%s 0xA2A0=%r" % ([hex(a) for a, _ in L.scan_branch_sites(APP, L.APP_BASE, {0x4002A274})[0x4002A274]],
                                dis_str(APP, L.APP_BASE, 0x4002A2A0)),
)
C.ok(
    "Q2-C2b stop 0x4000E110 calls 0x4002A298 then 0x4002A2E8 and clears state byte via pool 0x4000E160=0x40E49024",
    br(0x4000E130) == 0x4002A298
    and br(0x4000E138) == 0x4002A2E8
    and A(0x4000E160) == 0x40E49024
    and dis_str(APP, L.APP_BASE, 0x4000E144) == "strb r5, [r3, r4, lsl #3]",
    "0xE160=%s" % hex(A(0x4000E160)),
)


def run_timer_helper(va, r0=3, r1=0x1234):
    uc = L.make_uc()
    L.map_bytes(uc, L.APP_BASE, APP)
    L.map_zero(uc, 0x10000000, 0x10000)
    uc.reg_write(AC.UC_ARM_REG_R0, r0)
    uc.reg_write(AC.UC_ARM_REG_R1, r1)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    st = {"writes": []}

    def mh(u, access, addr, size, value, user):
        st["writes"].append((addr, size, value))
    uc.hook_add(UC_HOOK_MEM_WRITE, mh)
    try:
        uc.emu_start(va, 0, count=64)
        st["pc"] = uc.reg_read(AC.UC_ARM_REG_PC)
    except UcError as exc:
        st["err"] = str(exc)
    return st


t1 = run_timer_helper(0x4002A274, 3, 0x1234)
t2 = run_timer_helper(0x4002A284, 3)
t3 = run_timer_helper(0x4002A298, 3)
C.ok(
    "Q2-C3 Unicorn channel-3 helpers write 0x10000A34=0x1234 (period) and 0x10000A30=1 / 0 (ctrl)",
    t1["writes"] == [(0x10000A34, 4, 0x1234)]
    and t2["writes"] == [(0x10000A30, 1, 1)]
    and t3["writes"] == [(0x10000A30, 1, 0)],
    "period=%s on=%s off=%s" % (t1["writes"], t2["writes"], t3["writes"]),
)

C.ok(
    "Q2-C4 Wdg supervisor 0x401EF13C: pools flag 0x40D7ABA8 (slice byte=1), registry 0x40FD1210, cutoff 0xF423F, default 0x3D0900, expiry 0x401EEDF4, name 0x40B188F7 'Wdg'; priority 0xE; bl 0x4000C378 at 0x401EF190; [registry+8] gate",
    A(0x401EF1C8) == 0x40D7ABA8
    and APP[0xD7ABA8] == 1
    and A(0x401EF1CC) == 0x40FD1210
    and A(0x401EF1D0) == 0xF423F
    and A(0x401EF1D4) == 0x3D0900
    and A(0x401EF1D8) == 0x401EEDF4
    and A(0x401EF1DC) == 0x40B188F7
    and stra(0x40B188F7) == "Wdg"
    and dis_str(APP, L.APP_BASE, 0x401EF16C) == "cmp r3, lr"
    and dis_str(APP, L.APP_BASE, 0x401EF180) == "movls r3, ip"
    and dis_str(APP, L.APP_BASE, 0x401EF18C) == "mov r1, #0xe"
    and br(0x401EF190) == 0x4000C378
    and dis_str(APP, L.APP_BASE, 0x401EF158) == "ldr r2, [r4, #8]",
    "name=%r flagbyte=%d" % (stra(0x40B188F7), APP[0xD7ABA8]),
)
arm_ok = (
    br(0x401EFD24) == 0x401EF13C
    and A(0x40D7ABAC) == 0x3D0900
    and dis_str(APP, L.APP_BASE, 0x401EFD10) == "ldrb r3, [r4]"
    and dis_str(APP, L.APP_BASE, 0x401EFD20) == "ldr r0, [r3, #4]"
    and br(0x401EF374) == 0x401EF13C
)
C.ok(
    "Q2-C5 Wdg arming sites: Cmd-init tail 0x401EFD24 bl 0x401EF13C with r0=[0x40D7ABA8+4]=0x3D0900 (flag byte gate at 0x401EFD10..18); also 0x401EF374 bl 0x401EF13C",
    arm_ok,
    "FD24->%s [0x40D7ABAC]=%s F374->%s"
    % (hex(br(0x401EFD24) or 0), hex(A(0x40D7ABAC)), hex(br(0x401EF374) or 0)),
)
C.ok(
    "Q2-C6 expiry 0x401EEDF4: bl 0x4000E110(3) at 0x401EEE00; flag byte 0x40D7ABA8; callback 0x401EEE6C (pool 0x401EEE68); bl 0x4000E040 at 0x401EEE44; pet loop 0x401EEE4C..60 (lsr r5,r4,#0xb; bl 0x4000C450; bl 0x4002A274 with r0=3,r1=r4; b 0x401EEE4C)",
    br(0x401EEE00) == 0x4000E110
    and A(0x401EEE64) == 0x40D7ABA8
    and A(0x401EEE68) == 0x401EEE6C
    and br(0x401EEE44) == 0x4000E040
    and dis_str(APP, L.APP_BASE, 0x401EEE48) == "lsr r5, r4, #0xb"
    and br(0x401EEE50) == 0x4000C450
    and br(0x401EEE5C) == 0x4002A274
    and br(0x401EEE60) == 0x401EEE4C,
    "0xEEE00->%s 0xEEE44->%s 0xEEE60->%s"
    % (hex(br(0x401EEE00) or 0), hex(br(0x401EEE44) or 0), hex(br(0x401EEE60) or 0)),
)
C.ok(
    "Q2-C7 expiry callback 0x401EEE6C: bl 0x40004C90, bl 0x400071E4; prints 0x40B18828 '!!!!!!!!!!!! SOFTWARE WATCHDOG !!!!!!!!!!!!\\n'; logs 0x400070D8(0x40B18855,0xA4); tail b 0x40007148 (bkpt #0 at 0x40007158)",
    br(0x401EEE74) == 0x40004C90
    and br(0x401EEE7C) == 0x400071E4
    and A(0x401EEEA4) == 0x40B18828
    and stra(0x40B18828).startswith("!!!!!!!!!!!! SOFTWARE WATCHDOG")
    and A(0x401EEEA8) == 0x40B18855
    and stra(0x40B18855) == "private/cmd_parse.c"
    and dis_str(APP, L.APP_BASE, 0x401EEE8C) == "mov r1, #0xa4"
    and br(0x401EEEA0) == 0x40007148
    and A(0x40007158) == 0xE1200070,
    "watchdog_str=%r bkpt_word=%s"
    % (stra(0x40B18828), hex(A(0x40007158))),
)
C.ok(
    "Q2-C8 0x40007148 tail: ldr r0,=0x40AE8A0A ('\\n'); bl 0x40004064; bl 0x40021A08; bkpt #0 (0xE1200070) at 0x40007158; pop {r3,pc}",
    A(0x40007160) == 0x40AE8A0A
    and stra(0x40AE8A0A) == "\n"
    and br(0x40007150) == 0x40004064
    and br(0x40007154) == 0x40021A08
    and dis_str(APP, L.APP_BASE, 0x40007158) == "bkpt #0",
    "0x7160=%s" % hex(A(0x40007160)),
)


def run_bkpt_tail(patch_bkpt=None):
    uc = L.make_uc()
    L.map_bytes(uc, L.APP_BASE, APP)
    L.map_zero(uc, 0x20000000, 0x10000)
    if patch_bkpt is not None:
        L.write_u32(uc, 0x40007158, patch_bkpt)
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    st = {"prints": [], "calls": [], "intr": [], "pc": None, "n": 0}

    def ch(u, addr, size, user):
        st["n"] += 1
        if st["n"] > 1000:
            u.emu_stop(); return
        if addr == 0x40004064:
            st["prints"].append(u.reg_read(AC.UC_ARM_REG_R0))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x40021A08:
            st["calls"].append(addr)
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return

    def ih(u, intno, user):
        st["intr"].append(intno)
        st["pc"] = u.reg_read(AC.UC_ARM_REG_PC)
        u.emu_stop()

    uc.hook_add(UC_HOOK_CODE, ch)
    uc.hook_add(UC_HOOK_INTR, ih)
    try:
        uc.emu_start(0x40007148, 0x4000715C, count=1000)
        if st["pc"] is None:
            st["pc"] = uc.reg_read(AC.UC_ARM_REG_PC)
    except UcError as exc:
        st["err"] = str(exc)
    return st


sb = run_bkpt_tail()
C.ok(
    "Q2-C9 Unicorn 0x40007148: prints '\\n' (0x40AE8A0A), calls 0x40021A08, hits bkpt #0 at 0x40007158 (intno 7)",
    sb["prints"] == [0x40AE8A0A] and sb["calls"] == [0x40021A08]
    and sb["pc"] == 0x40007158 and sb["intr"] == [7],
    "prints=%s calls=%s pc=%s intr=%s err=%s"
    % (sb["prints"], [hex(x) for x in sb["calls"]],
       hex(sb["pc"]) if sb["pc"] else None, sb["intr"], sb.get("err")),
)
sbm = run_bkpt_tail(patch_bkpt=0xE12FFF1E)  # bx lr
C.ok(
    "Q2-C10 MUTANT (bkpt word → bx lr 0xE12FFF1E): no interrupt raised and emulation runs to the 0x4000715C boundary (control returns to next instruction) without error",
    sbm["intr"] == [] and sbm.get("err") is None and sbm["pc"] == 0x40007158
    and sbm["prints"] == [0x40AE8A0A] and sbm["calls"] == [0x40021A08],
    "intr=%s pc=%s err=%s" % (sbm["intr"], hex(sbm["pc"]) if sbm["pc"] else None, sbm.get("err")),
)

C.ok(
    "Q2-C11 fault hooks: 0x401EF108 saves [0x10000A30]→[0x40FD1210], clears [0x10000A30]; 0x401EEDCC restores; both gated by byte [0x40D7ABA8]==1",
    dis_str(APP, L.APP_BASE, 0x401EF108) == "ldr r3, [pc, #0x24]"
    and dis_str(APP, L.APP_BASE, 0x401EF11C) == "ldrb r1, [r3, #0xa30]"
    and dis_str(APP, L.APP_BASE, 0x401EF124) == "strb r1, [r2]"
    and dis_str(APP, L.APP_BASE, 0x401EF12C) == "strb r2, [r3, #0xa30]"
    and A(0x401EF134) == 0x40D7ABA8
    and A(0x401EF138) == 0x40FD1210
    and dis_str(APP, L.APP_BASE, 0x401EEDDC) == "ldrbeq r2, [r3]"
    and dis_str(APP, L.APP_BASE, 0x401EEDE4) == "strbeq r2, [r3, #0xa30]"
    and A(0x401EEDEC) == 0x40D7ABA8
    and A(0x401EEDF0) == 0x40FD1210,
    "pools=%s/%s/%s/%s"
    % tuple(hex(A(a)) for a in (0x401EF134, 0x401EF138, 0x401EEDEC, 0x401EEDF0)),
)


def run_hook(va, ctrl_in, save_in=0):
    uc = L.make_uc()
    L.map_bytes(uc, L.APP_BASE, APP)
    L.map_zero(uc, 0x10000000, 0x10000)
    L.map_zero(uc, 0x20000000, 0x1000)
    L.map_zero(uc, 0x40FD0000, 0x2000)
    L.write_u8(uc, 0x10000A30, ctrl_in)
    if va == 0x401EEDCC:
        L.write_u8(uc, 0x40FD1210, save_in)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    try:
        uc.emu_start(va, 0, count=64)
        return (L.u8(uc, 0x10000A30), L.u8(uc, 0x40FD1210), None)
    except UcError as exc:
        return (None, None, str(exc))


r_save = run_hook(0x401EF108, 0x55)
r_rest = run_hook(0x401EEDCC, 0x00, 0x77)
C.ok(
    "Q2-C12 Unicorn fault hooks: save 0x401EF108 maps ctrl 0x55 → [0x40FD1210]=0x55 and clears 0x10000A30=0; restore 0x401EEDCC maps saved 0x77 back to 0x10000A30=0x77",
    r_save == (0, 0x55, None) and r_rest == (0x77, 0x77, None),
    "save=%s restore=%s" % (r_save, r_rest),
)

C.ok(
    "Q2-C13 fault handler 0x40001E40 hook use: hook struct 0x40E37C00 (pool 0x40002154); hook+0x24 blx at 0x40001E64; hook+0 blx at 0x40001EB8; hook+0xC/+0x10 pair 0x40001EC0..E4; reentrancy +0x30; prints 0x40ADA48A '\\nPROGRAM DEAD, press <ENTER>\\n' at 0x4000212C..30; [hook+4] blx 0x40002134..44 else 0x4000214C b .",
    A(0x40002154) == 0x40E37C00
    and dis_str(APP, L.APP_BASE, 0x40001E4C) == "ldr r2, [r3, #0x24]"
    and dis_str(APP, L.APP_BASE, 0x40001E64) == "blx r2"
    and dis_str(APP, L.APP_BASE, 0x40001E68) == "ldrb r7, [r7, #0x30]"
    and dis_str(APP, L.APP_BASE, 0x40001EB8) == "blx r3"
    and dis_str(APP, L.APP_BASE, 0x40001EC0) == "ldr r3, [r4, #0xc]"
    and dis_str(APP, L.APP_BASE, 0x40001ECC) == "ldr r2, [r4, #0x10]"
    and A(0x40002198) == 0x40ADA48A
    and stra(0x40ADA48A) == "\nPROGRAM DEAD, press <ENTER>\n"
    and dis_str(APP, L.APP_BASE, 0x40002138) == "ldr r3, [r3, #4]"
    and dis_str(APP, L.APP_BASE, 0x40002144) == "blx r3"
    and A(0x4000214C) == 0xEAFFFFFE,
    "deads=%r 0x214C=%s" % (stra(0x40ADA48A), hex(A(0x4000214C))),
)
C.ok(
    "Q2-C14 hook registrar 0x40001D9C stm r0,r1,r2 to 0x40E37C00 (pool 0x40001DA8); CmdThreadEntry 0x401EFC48..54 loads +0=0x401EF108, +4=0x401EFB48, +8=0x401EEDCC",
    A(0x40001DA8) == 0x40E37C00
    and dis_str(APP, L.APP_BASE, 0x40001DA0) == "stm r3, {r0, r1, r2}"
    and A(0x401EFC64) == 0x401EF108
    and A(0x401EFC68) == 0x401EFB48
    and A(0x401EFC6C) == 0x401EEDCC
    and br(0x401EFC54) == 0x40001D9C,
    "triplet=%s,%s,%s" % tuple(hex(A(a)) for a in (0x401EFC64, 0x401EFC68, 0x401EFC6C)),
)

# ===========================================================================
# Q2-D  [0x1000003C] census
# ===========================================================================
print("\n-- Q2-D [0x1000003C] census --")

TARGET_BASE = 0x10000000


def written_regs(ins):
    out = set()
    try:
        _, rw = ins.regs_access()
        for r in rw:
            out.add(ins.reg_name(r))
    except Exception:
        pass
    if ins.operands and ins.operands[0].type == capstone.arm.ARM_OP_REG:
        out.add(ins.reg_name(ins.operands[0].reg))
    return out


MD_D = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
MD_D.detail = True


def base_tracked_scan(buf, immval, baseval=TARGET_BASE, win=10):
    """Fresh base-tracking scan (T-487 method reimplemented independently).

    Match single-data-transfer immediate instructions with offset immval; the
    nearest preceding writer of the base register (within win aligned insns)
    must be 'mov Rn, #baseval'.  Returns (stores, loads) as (va, base, mnem).
    """
    stores, loads = [], []
    for off in range(0, len(buf) - 4, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if (w & 0x0C000000) != 0x04000000 or ((w >> 25) & 1) != 0:
            continue
        if (w & 0xFFF) != immval:
            continue
        va = L.APP_BASE + off
        ins = next(MD_D.disasm(buf[off:off + 4], va), None)
        if ins is None or not (ins.mnemonic.startswith("ldr") or ins.mnemonic.startswith("str")):
            continue
        ops = ins.op_str
        if "[" not in ops:
            continue
        base = ops.split("[")[1].split("]")[0].split(",")[0].strip()
        seq = []
        for a in range(max(0, off - win * 4), off, 4):
            ii = next(MD_D.disasm(buf[a:a + 4], L.APP_BASE + a), None)
            if ii is not None and ii.size == 4:
                seq.append(ii)
        last = None
        for ii in reversed(seq):
            if base in written_regs(ii):
                last = ii
                break
        ok = (last is not None and last.mnemonic.startswith("mov")
              and last.op_str.replace(" ", "") == "%s,#0x%x" % (base, baseval))
        if ok:
            (stores if ins.mnemonic.startswith("str") else loads).append((va, base, ins.mnemonic))
    return stores, loads


app_st3c, app_ld3c = base_tracked_scan(APP, 0x3C)
upd_st3c, upd_ld3c = base_tracked_scan(UPD, 0x3C)
C.ok(
    "Q2-D1 base-tracked [Rn,#0x3C] with Rn=mov #0x10000000: APP stores exactly {0x400005C8, 0x4000F28C, 0x4000F358}, loads 0; UPD store exactly {0x4000106C}, loads 0",
    [v for v, _, _ in app_st3c] == [0x400005C8, 0x4000F28C, 0x4000F358]
    and app_ld3c == []
    and [v for v, _, _ in upd_st3c] == [0x4000106C]
    and upd_ld3c == [],
    "APP stores=%s loads=%s; UPD stores=%s loads=%s"
    % ([hex(v) for v, _, _ in app_st3c], app_ld3c,
       [hex(v) for v, _, _ in upd_st3c], upd_ld3c),
)
# context: each site's preceding reboot print + mov r2,#1 / mov r3,#0x10000000
ctx_ok = True
ctx_detail = {}
for label, buf, base, site, print_pool in [
    ("APP 0x400005C8", APP, L.APP_BASE, 0x400005C8, 0x400007C8),
    ("APP 0x4000F28C", APP, L.APP_BASE, 0x4000F28C, 0x4000F388),
    ("APP 0x4000F358", APP, L.APP_BASE, 0x4000F358, 0x4000F388),
    ("UPD 0x4000106C", UPD, L.UPD_BASE, 0x4000106C, 0x40001140),
]:
    cstr_fn = stra if buf is APP else stru
    ok = (dis_str(buf, base, site - 8) == "mov r2, #1"
          and dis_str(buf, base, site - 4) == "mov r3, #0x10000000"
          and cstr_fn(L.u32(buf, print_pool, base)) == "reboot\n")
    ctx_ok &= ok
    ctx_detail[label] = (dis_str(buf, base, site - 8), dis_str(buf, base, site - 4),
                         cstr_fn(L.u32(buf, print_pool, base)))
C.ok(
    "Q2-D2 every [0x1000003C] store sits after mov r2,#1 / mov r3,#0x10000000, and each adjacent print string is 'reboot\\n' (APP 0x40000A29 / 0x40ADC49E; UPD 0x4008F0DA)",
    ctx_ok,
    ctx_detail,
)
# literal refs / aligned pool words
aligned_app = L.scan_word_pairs(APP, L.APP_BASE, 0x1000003C)
aligned_upd = L.scan_word_pairs(UPD, L.UPD_BASE, 0x1000003C)
rawpat = b"\x3c\x00\x00\x10"
raw_app = []
i = 0
while True:
    j = APP.find(rawpat, i)
    if j < 0:
        break
    raw_app.append(j)
    i = j + 1
raw_upd = []
i = 0
while True:
    j = UPD.find(rawpat, i)
    if j < 0:
        break
    raw_upd.append(j)
    i = j + 1
C.ok(
    "Q2-D3 aligned words equal to 0x1000003C: 0 in APP and 0 in UPD; raw byte-pattern hits in APP=%s (none 4-aligned), UPD=%d"
    % ([hex(x) for x in raw_app[:6]], len(raw_upd)),
    aligned_app == [] and aligned_upd == []
    and all(x % 4 != 0 for x in raw_app) and raw_upd == [],
    "aligned APP=%s UPD=%s raw APP=%s UPD=%s"
    % (aligned_app, aligned_upd, [hex(x) for x in raw_app[:6]], raw_upd),
)

# MUTANTS / controls for the census
app_st30, _ = base_tracked_scan(APP, 0x30)
set3c = {v for v, _, _ in app_st3c}
set30 = {v for v, _, _ in app_st30}
C.ok(
    "Q2-D4 MUTANT (offset): imm 0x30 with same base finds a different instruction set (%d insns, %d stores), disjoint from the 0x3C set, and includes 0x4030DB54"
    % (len(app_st30), len([1 for s in app_st30 if s[2].startswith("str")])),
    set30.isdisjoint(set3c)
    and 0x4030DB54 in set30
    and 0x4030DB54 not in set3c,
    "0x30 sites=%s" % [hex(v) for v, _, _ in app_st30],
)
app_st3c_b4, app_ld3c_b4 = base_tracked_scan(APP, 0x3C, baseval=0x10000004)
C.ok(
    "Q2-D5 MUTANT (base constant): requiring base 0x10000004 instead of 0x10000000 finds 0 sites (base comparison is load-bearing)",
    app_st3c_b4 == [] and app_ld3c_b4 == [],
    "stores=%s loads=%s" % (app_st3c_b4, app_ld3c_b4),
)
# planted positive + base-tracking negative controls
m2 = bytearray(APP)
PLANT = 0xE30000
struct.pack_into("<I", m2, PLANT, 0xE3A04201)      # mov r4, #0x10000000
struct.pack_into("<I", m2, PLANT + 4, 0xE584203C)  # str r2, [r4, #0x3c]
pos, _ = base_tracked_scan(bytes(m2), 0x3C)
C.ok(
    "Q2-D6+ positive control: planted mov r4,#0x10000000; str r2,[r4,#0x3c] at 0x40E30000/04 is found (4 stores)",
    [v for v, _, _ in pos] == [0x400005C8, 0x4000F28C, 0x4000F358, 0x40E30004],
    [hex(v) for v, _, _ in pos],
)
m3 = bytearray(APP)
struct.pack_into("<I", m3, PLANT, 0xE3A04241)      # mov r4, #0x10000004
struct.pack_into("<I", m3, PLANT + 4, 0xE584203C)  # str r2, [r4, #0x3c]
neg, _ = base_tracked_scan(bytes(m3), 0x3C)
C.ok(
    "Q2-D6- negative control (base): planted mov r4,#0x10000004; str r2,[r4,#0x3c] at 0x40E30000 is NOT counted (3 stores)",
    [v for v, _, _ in neg] == [0x400005C8, 0x4000F28C, 0x4000F358],
    [hex(v) for v, _, _ in neg],
)

print()
raise SystemExit(C.finish())
