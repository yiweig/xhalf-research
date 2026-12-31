#!/usr/bin/env python3
"""T-488 Q3 — independent fresh-code validation of T-487 Q3 (DEAD> console
mechanism, command registry census, handler spot checks, tier split).

Fresh code; no T-487 script import/exec/copy.  Inputs hash-gated by
t488_lib.load_verified().  Unicorn + capstone.  Deterministic, read-only
(never writes firmware/).
"""
import collections
import os
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import t488_lib as L

from unicorn import UcError, UC_HOOK_CODE, UC_HOOK_MEM_WRITE  # noqa: E402
from unicorn import arm_const as AC  # noqa: E402

import capstone  # noqa: E402

C = L.Checks("T-488 Q3 — T-487 DEAD> console / registry / handler audit")
APP, UPD, PA0 = L.load_verified()
C.info("unicorn %s; capstone %s; python %s"
       % (L.unicorn_version(), capstone.__version__, sys.version.split()[0]))

MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
MD_D = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
MD_D.detail = True

BASE = L.APP_BASE


def A(va):
    return L.u32(APP, va, BASE)


def stra(va, n=120):
    return L.cstr(APP, va, BASE, n)


def insn(va, buf=None, base=None):
    buf = APP if buf is None else buf
    base = BASE if base is None else base
    return next(MD.disasm(buf[va - base:va - base + 4], va), None)


def ds(va, buf=None, base=None):
    i = insn(va, buf, base)
    return ("%s %s" % (i.mnemonic, i.op_str)) if i else None


def br(va, buf=None, base=None):
    buf = APP if buf is None else buf
    base = BASE if base is None else base
    return L.branch_target(L.u32(buf, va, base), va)


def scan_branches(target, buf=None, base=None):
    buf = APP if buf is None else buf
    base = BASE if base is None else base
    res = []
    for off in range(0, len(buf) - 4, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        t = L.branch_target(w, base + off)
        if t == target:
            res.append((base + off, L.branch_kind(w, base + off), w >> 28, (w >> 24) & 0xF))
    return res


# ===========================================================================
# Q3-A  DEAD> mechanism
# ===========================================================================
print("\n-- Q3-A DEAD> entry / loop / reader / dispatcher --")

C.ok(
    "Q3-A1 DEAD> entry 0x401EFB48: push {r3,lr}; 0x401EFB4C ldr r0,[pc,#0x2c]; 0x401EFB50 bl 0x4000E620 (getc setter); pools 0x401EFB80=0x40296BB8, 0x401EFB84=0x40FD1210, 0x401EFB88=0x40D7ABA8, 0x401EFB8C=0x40B18810; bytes 0x40B18810 = 'DEAD>\\0\\0\\0'",
    ds(0x401EFB48) == "push {r3, lr}"
    and ds(0x401EFB4C) == "ldr r0, [pc, #0x2c]"
    and ds(0x401EFB50) == "bl #0x4000e620"
    and A(0x401EFB80) == 0x40296BB8
    and A(0x401EFB84) == 0x40FD1210
    and A(0x401EFB88) == 0x40D7ABA8
    and A(0x401EFB8C) == 0x40B18810
    and APP[0xB18810:0xB18818] == b"DEAD>\x00\x00\x00"
    and stra(0x40B18810) == "DEAD>",
    "bytes=%s" % APP[0xB18810:0xB18818].hex(),
)
entry_seq = [(va, ds(va)) for va in range(0x401EFB54, 0x401EFB80, 4)]
entry_expect = [
    (0x401EFB54, "ldr r3, [pc, #0x28]"),
    (0x401EFB58, "mov r2, #0"),
    (0x401EFB5C, "strb r2, [r3, #0x290]"),
    (0x401EFB60, "strb r2, [r3, #0x291]"),
    (0x401EFB64, "ldr r1, [pc, #0x1c]"),
    (0x401EFB68, "ldr r3, [pc, #0x1c]"),
    (0x401EFB6C, "ldrd r2, r3, [r3]"),
    (0x401EFB70, "strd r2, r3, [r1, #8]"),
    (0x401EFB74, "bl #0x40296be4"),
    (0x401EFB78, "bl #0x401efb1c"),
    (0x401EFB7C, "b #0x401efb78"),
]
C.ok(
    "Q3-A2 entry sequence: clear registry +0x290/+0x291; ldrd from 0x40B18810; strd to [0x40D7ABA8+8]=0x40D7ABB0; bl 0x40296BE4 drain; loop bl 0x401EFB1C / b self",
    entry_seq == entry_expect,
    "mismatch=%s" % [(hex(a), s) for (a, s), (_, e) in zip(entry_seq, entry_expect) if s != e],
)


def run_dead_entry(patches=None, dest_init=0xCC):
    uc = L.make_uc()
    L.map_bytes(uc, BASE, APP)
    L.map_zero(uc, 0x20000000, 0x10000)
    L.map_zero(uc, 0x40FD0000, 0x2000)
    if patches:
        for va, val in patches:
            L.write_u32(uc, va, val)
    # sentinels
    uc.mem_write(0x40D7ABB0, bytes([dest_init]) * 8)
    uc.mem_write(0x40FD1210 + 0x290, b"\xff\xff")
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    st = {"calls": [], "stop": None, "n": 0}

    def ch(u, addr, size, user):
        st["n"] += 1
        if st["n"] > 5000:
            st["stop"] = ("cap", addr)
            u.emu_stop()
            return
        if addr == 0x401EFB78:
            st["stop"] = ("reached", addr)
            u.emu_stop()
            return
        if addr == 0x4000E620:
            st["calls"].append(("setter", u.reg_read(AC.UC_ARM_REG_R0)))
            u.reg_write(AC.UC_ARM_REG_R0, 0)
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR))
            return
        if addr == 0x40296BE4:
            st["calls"].append(("drain", 0))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR))
            return

    uc.hook_add(UC_HOOK_CODE, ch)
    try:
        uc.emu_start(0x401EFB48, 0, count=5000)
    except UcError as exc:
        st["stop"] = ("uc_error", str(exc))
    st["after_290"] = L.u8(uc, 0x40FD1210 + 0x290)
    st["after_291"] = L.u8(uc, 0x40FD1210 + 0x291)
    st["dest"] = bytes(uc.mem_read(0x40D7ABB0, 8))
    return st


se = run_dead_entry()
C.ok(
    "Q3-A3 Unicorn 0x401EFB48 stock: setter 0x4000E620(0x40296BB8), drain 0x40296BE4, clears +0x290/+0x291 to 0, prompt buffer 0x40D7ABB0 = 'DEAD>\\0\\0\\0' (0xCC sentinel overwritten)",
    se["stop"] == ("reached", 0x401EFB78)
    and se["calls"] == [("setter", 0x40296BB8), ("drain", 0)]
    and se["after_290"] == 0 and se["after_291"] == 0
    and se["dest"] == b"DEAD>\x00\x00\x00",
    "stop=%s calls=%s bytes=%s" % (se["stop"], se["calls"], se["dest"].hex()),
)
sem = run_dead_entry(patches=[(0x401EFB8C, 0x40ADC49E)])  # source pool -> "reboot\n"
C.ok(
    "Q3-A4 MUTANT (address, prompt source pool 0x401EFB8C 0x40B18810→0x40ADC49E): prompt buffer becomes bytes of 'reboot\\n…' (not DEAD>)",
    sem["dest"].startswith(b"reboot\n") and sem["dest"] != b"DEAD>\x00\x00\x00",
    sem["dest"],
)


def run_dead_entry_probe(patches=None):
    uc = L.make_uc()
    L.map_bytes(uc, BASE, APP)
    L.map_zero(uc, 0x20000000, 0x10000)
    L.map_zero(uc, 0x40FD0000, 0x2000)
    if patches:
        for va, val in patches:
            L.write_u32(uc, va, val)
    uc.mem_write(0x40D7ABB0, b"\xcc" * 8)
    uc.mem_write(0x40FD1210 + 0x290, b"\xff\xff")
    uc.mem_write(0x40FD1200 + 0x290, b"\xaa\xaa")
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    st = {"stop": None, "n": 0}

    def ch(u, addr, size, user):
        st["n"] += 1
        if st["n"] > 5000:
            st["stop"] = ("cap", addr); u.emu_stop(); return
        if addr == 0x401EFB78:
            st["stop"] = ("reached", addr); u.emu_stop(); return
        if addr == 0x4000E620:
            u.reg_write(AC.UC_ARM_REG_R0, 0)
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x40296BE4:
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return

    uc.hook_add(UC_HOOK_CODE, ch)
    try:
        uc.emu_start(0x401EFB48, 0, count=5000)
    except UcError as exc:
        st["stop"] = ("uc_error", str(exc))
    st["orig"] = (L.u8(uc, 0x40FD1210 + 0x290), L.u8(uc, 0x40FD1210 + 0x291))
    st["shift"] = (L.u8(uc, 0x40FD1200 + 0x290), L.u8(uc, 0x40FD1200 + 0x291))
    st["dest"] = bytes(uc.mem_read(0x40D7ABB0, 8))
    st["dest_shift"] = bytes(uc.mem_read(0x40D7ABA8, 8))
    return st


s5 = run_dead_entry_probe(patches=[(0x401EFB84, 0x40FD1200)])
C.ok(
    "Q3-A5 MUTANT (address/base, clear pool 0x401EFB84 0x40FD1210→0x40FD1200): clears shifted [0x40FD1490/91] to 0; original [0x40FD1290/91] stay 0xFF",
    s5["orig"] == (0xFF, 0xFF) and s5["shift"] == (0, 0),
    "orig=%s shift=%s" % (s5["orig"], s5["shift"]),
)
s6 = run_dead_entry_probe(patches=[(0x401EFB88, 0x40D7ABA0)])
C.ok(
    "Q3-A6 MUTANT (address/base, prompt dest pool 0x401EFB88 0x40D7ABA8→0x40D7ABA0): 'DEAD>' lands at 0x40D7ABA8, original prompt buffer 0x40D7ABB0 unchanged (0xCC)",
    s6["dest"] == b"\xcc" * 8 and s6["dest_shift"] == b"DEAD>\x00\x00\x00",
    "dest=%s shifted=%s" % (s6["dest"].hex(), s6["dest_shift"].hex()),
)

# loop 0x401EFB1C
loop_expect = [
    (0x401EFB1C, "push {r3, lr}"),
    (0x401EFB20, "bl #0x401ef994"),
    (0x401EFB24, "cmp r0, #0"),
    (0x401EFB28, "popeq {r3, pc}"),
    (0x401EFB2C, "bl #0x401efacc"),
    (0x401EFB30, "mov r0, #0xa"),
    (0x401EFB34, "bl #0x4000718c"),
    (0x401EFB38, "ldr r0, [pc, #4]"),
    (0x401EFB3C, "bl #0x40004064"),
    (0x401EFB40, "b #0x401efb20"),
]
C.ok(
    "Q3-A7 loop 0x401EFB1C: reader 0x401EF994; 0 → return; else dispatcher 0x401EFACC; putc 0x4000718C(0x0a); printf(prompt pool 0x401EFB44=0x40D7ABB0); loop; stock 0x40D7ABB0 starts 'cmd>'",
    [(va, ds(va)) for va in range(0x401EFB1C, 0x401EFB44, 4)] == loop_expect
    and A(0x401EFB44) == 0x40D7ABB0
    and APP[0xD7ABB0:0xD7ABB6] == b"cmd>\x00\x00",
    "prompt bytes=%s" % APP[0xD7ABB0:0xD7ABB6],
)


def run_dead_loop(patches=None, reader_values=(5, 0)):
    uc = L.make_uc()
    L.map_bytes(uc, BASE, APP)
    L.map_zero(uc, 0x20000000, 0x10000)
    if patches:
        for va, val in patches:
            L.write_u32(uc, va, val)
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    st = {"ev": [], "rvi": 0, "err": None}

    def ch(u, addr, size, user):
        if addr == 0x401EF994:
            val = reader_values[min(st["rvi"], len(reader_values) - 1)]
            st["rvi"] += 1
            st["ev"].append(("reader", val))
            u.reg_write(AC.UC_ARM_REG_R0, val)
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x401EFACC:
            st["ev"].append(("dispatch",))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x4000718C:
            st["ev"].append(("putc", u.reg_read(AC.UC_ARM_REG_R0)))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x40004064:
            st["ev"].append(("printf", u.reg_read(AC.UC_ARM_REG_R0)))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return

    uc.hook_add(UC_HOOK_CODE, ch)
    try:
        uc.emu_start(0x401EFB1C, 0x20000100, count=5000)
    except UcError as exc:
        st["err"] = str(exc)
    return st


sl = run_dead_loop()
C.ok(
    "Q3-A8 Unicorn loop 0x401EFB1C: after first non-empty line, dispatch → putc(0x0a) → printf(0x40D7ABB0), then reader returns 0 → popeq return (prompt only after dispatch)",
    sl["ev"] == [("reader", 5), ("dispatch",), ("putc", 10), ("printf", 0x40D7ABB0), ("reader", 0)]
    and sl["err"] is None,
    sl["ev"],
)
slm = run_dead_loop(patches=[(0x401EFB44, 0x40B18810)])
C.ok(
    "Q3-A9 MUTANT (address, prompt pool 0x401EFB44 0x40D7ABB0→0x40B18810): printf receives 0x40B18810 ('DEAD>') instead of the mutable prompt buffer",
    slm["ev"] == [("reader", 5), ("dispatch",), ("putc", 10), ("printf", 0x40B18810), ("reader", 0)],
    slm["ev"],
)

# reader 0x401EF994 static
reader_expect = {
    0x401EF994: "push {r4, lr}",
    0x401EF998: "bl #0x4002a650",
    0x401EF99C: "subs r4, r0, #0",
    0x401EF9A0: "blt #0x401ef9ec",
    0x401EF9A4: "mov r0, r4",
    0x401EF9A8: "bl #0x401ef4d8",
    0x401EF9AC: "cmp r4, #0xa",
    0x401EF9B0: "bne #0x401ef9c8",
    0x401EF9B4: "ldr r0, [pc, #0x40]",
    0x401EF9B8: "ldrb r3, [r0, #0x291]",
    0x401EF9BC: "cmp r3, #0",
    0x401EF9C0: "bne #0x401ef9d8",
    0x401EF9C4: "b #0x401ef9f4",
    0x401EF9C8: "bl #0x4002a650",
    0x401EF9CC: "subs r4, r0, #0",
    0x401EF9D0: "bge #0x401ef9a4",
    0x401EF9D4: "b #0x401ef9b4",
    0x401EF9D8: "mov r3, #0",
    0x401EF9DC: "strb r3, [r0, #0x290]",
    0x401EF9E0: "strb r3, [r0, #0x291]",
    0x401EF9E4: "add r0, r0, #0x210",
    0x401EF9E8: "pop {r4, pc}",
    0x401EF9EC: "mov r0, #0",
    0x401EF9F0: "pop {r4, pc}",
    0x401EF9F4: "add r0, r0, #0x2a8",
    0x401EF9F8: "pop {r4, pc}",
}
bad_reader = [(hex(va), ds(va), e) for va, e in reader_expect.items() if ds(va) != e]
C.ok(
    "Q3-A10 reader 0x401EF994 exact sequence: getc<0 → 0; per char calls 0x401EF4D8; LF -> registry+0x291 nonzero ? clear +0x290/291 & return base+0x210 : return base+0x2a8; pool 0x401EF9FC=0x40FD1210",
    not bad_reader and A(0x401EF9FC) == 0x40FD1210,
    bad_reader,
)


def run_reader(getc_seq, reg291, reg_base=0x40FD1210, pool_patch=None):
    uc = L.make_uc()
    L.map_bytes(uc, BASE, APP)
    L.map_zero(uc, 0x20000000, 0x10000)
    L.map_zero(uc, 0x40FD0000, 0x2000)
    if pool_patch:
        L.write_u32(uc, pool_patch[0], pool_patch[1])
    # seed original base for mutant visibility, then target base's tested values
    L.write_u8(uc, 0x40FD1210 + 0x290, 0x66)
    L.write_u8(uc, 0x40FD1210 + 0x291, 0x77)
    if reg_base != 0x40FD1210:
        L.write_u8(uc, reg_base + 0x290, 0x55)
    else:
        L.write_u8(uc, 0x40FD1210 + 0x290, 0x55)
    L.write_u8(uc, reg_base + 0x291, reg291)
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    st = {"gi": 0, "sink": [], "err": None}

    def ch(u, addr, size, user):
        if addr == 0x4002A650:
            val = getc_seq[min(st["gi"], len(getc_seq) - 1)]
            st["gi"] += 1
            u.reg_write(AC.UC_ARM_REG_R0, val & 0xFFFFFFFF)
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x401EF4D8:
            st["sink"].append(u.reg_read(AC.UC_ARM_REG_R0))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return

    uc.hook_add(UC_HOOK_CODE, ch)
    try:
        uc.emu_start(0x401EF994, 0x20000100, count=5000)
    except UcError as exc:
        st["err"] = str(exc)
    st["r0"] = uc.reg_read(AC.UC_ARM_REG_R0)
    st["b290"] = L.u8(uc, reg_base + 0x290)
    st["b291"] = L.u8(uc, reg_base + 0x291)
    st["orig"] = (L.u8(uc, 0x40FD1210 + 0x290), L.u8(uc, 0x40FD1210 + 0x291))
    return st


sr = run_reader([0x41, 0x42, 0x0A], 1)
C.ok(
    "Q3-A11 Unicorn reader stock (getc A,B,LF; +0x291=1): 0x401EF4D8 sees 0x41,0x42,0x0a; clears +0x290/+0x291; returns 0x40FD1420 (base+0x210)",
    sr["err"] is None and sr["sink"] == [0x41, 0x42, 0x0A]
    and sr["r0"] == 0x40FD1420 and sr["b290"] == 0 and sr["b291"] == 0,
    "r0=%s sink=%s b=%s err=%s" % (hex(sr["r0"]), sr["sink"], (sr["b290"], sr["b291"]), sr["err"]),
)
sr0 = run_reader([0x41, 0x0A], 0)
C.ok(
    "Q3-A12 Unicorn reader stock (+0x291=0): returns 0x40FD14B8 (base+0x2a8), does not clear +0x290/+0x291",
    sr0["err"] is None and sr0["r0"] == 0x40FD14B8
    and sr0["b290"] == 0x55 and sr0["b291"] == 0,
    "r0=%s b=%s" % (hex(sr0["r0"]), (sr0["b290"], sr0["b291"])),
)
srneg = run_reader([0xFFFFFFFF], 1)
C.ok(
    "Q3-A13 Unicorn reader stock (getc returns -1 first): returns 0, no 0x401EF4D8 calls, no registry clear",
    srneg["err"] is None and srneg["r0"] == 0 and srneg["sink"] == []
    and srneg["b291"] == 1,
    "r0=%s sink=%s b291=%s" % (srneg["r0"], srneg["sink"], srneg["b291"]),
)
srm = run_reader([0x41, 0x0A], 1, reg_base=0x40FD1200,
                 pool_patch=(0x401EF9FC, 0x40FD1200))
C.ok(
    "Q3-A14 MUTANT (address/base, reader pool 0x401EF9FC 0x40FD1210→0x40FD1200): reads/clears shifted [0x40FD1490/91], returns 0x40FD1410; original +0x291 stays 0x77",
    srm["r0"] == 0x40FD1410 and srm["b290"] == 0 and srm["b291"] == 0
    and srm["orig"] == (0x66, 0x77),
    "r0=%s shifted=%s orig=%s" % (hex(srm["r0"]), (srm["b290"], srm["b291"]), srm["orig"]),
)

# dispatcher 0x401EFACC
disp_expect = {
    0x401EFACC: "str lr, [sp, #-4]!",
    0x401EFAD0: "sub sp, sp, #0x6c",
    0x401EFAD4: "add r1, sp, #4",
    0x401EFAD8: "add r2, sp, #8",
    0x401EFADC: "bl #0x401ef388",
    0x401EFAE0: "ldr r0, [sp, #4]",
    0x401EFAE4: "cmp r0, #0",
    0x401EFAE8: "beq #0x401efb0c",
    0x401EFAEC: "ldr r2, [pc, #0x20]",
    0x401EFAF0: "ldr r3, [pc, #0x20]",
    0x401EFAF4: "ldr ip, [r2, #0x2ac]",
    0x401EFAF8: "add r1, sp, #8",
    0x401EFAFC: "cmp ip, #0",
    0x401EFB00: "ldr r2, [r2, #4]",
    0x401EFB04: "moveq r3, #0",
    0x401EFB08: "bl #0x401efa00",
    0x401EFB0C: "add sp, sp, #0x6c",
    0x401EFB10: "ldm sp!, {pc}",
}
bad_disp = [(hex(va), ds(va), e) for va, e in disp_expect.items() if ds(va) != e]
C.ok(
    "Q3-A15 dispatcher 0x401EFACC: tokenizer 0x401EF388(argc@sp+4, args@sp+8); argc==0 return; registry pool 0x401EFB14=0x40FD1210; fallback pool 0x401EFB18=0x40296A60 unless [registry+0x2ac]==0 (moveq r3,#0); lookup 0x401EFA00",
    not bad_disp and A(0x401EFB14) == 0x40FD1210 and A(0x401EFB18) == 0x40296A60,
    bad_disp,
)

lookup_expect = {
    0x401EFA00: "push {r4, r5, r6, r7, r8, lr}",
    0x401EFA04: "subs r8, r0, #0",
    0x401EFA08: "mov r6, r1",
    0x401EFA0C: "mov r4, r2",
    0x401EFA10: "mov r7, r3",
    0x401EFA14: "movne r5, r2",
    0x401EFA18: "popeq {r4, r5, r6, r7, r8, pc}",
    0x401EFA1C: "b #0x401efa5c",
    0x401EFA20: "ldr r0, [r6]",
    0x401EFA24: "ldr r1, [r5]",
    0x401EFA28: "bl #0x40021768",
    0x401EFA2C: "cmp r0, #0",
    0x401EFA30: "bge #0x401efa40",
    0x401EFA34: "cmp r7, #0",
    0x401EFA38: "bne #0x401efa68",
    0x401EFA3C: "b #0x401efa78",
    0x401EFA40: "bne #0x401efa58",
    0x401EFA44: "ldr r3, [r5, #4]",
    0x401EFA48: "sub r0, r8, #1",
    0x401EFA4C: "add r1, r6, #4",
    0x401EFA50: "blx r3",
    0x401EFA54: "pop {r4, r5, r6, r7, r8, pc}",
    0x401EFA58: "ldr r5, [r5, #0xc]",
    0x401EFA5C: "cmp r5, #0",
    0x401EFA60: "bne #0x401efa20",
    0x401EFA64: "b #0x401efa34",
    0x401EFA68: "mov r0, r8",
    0x401EFA6C: "mov r1, r6",
    0x401EFA70: "blx r7",
    0x401EFA74: "pop {r4, r5, r6, r7, r8, pc}",
}
bad_lookup = [(hex(va), ds(va), e) for va, e in lookup_expect.items() if ds(va) != e]
help_reads = [va for va in range(0x401EFA00, 0x401EFABC, 4)
              if ds(va) and "[r5, #8]" in ds(va)]
C.ok(
    "Q3-A16 lookup 0x401EFA00: strcmp 0x40021768 walk; equality -> handler=[r5,#4] called with r0=argc-1, r1=argv+4; next=[r5,#0xc]; miss -> fallback r7(argc,argv) or error prints; never reads node help [+8]",
    not bad_lookup and not help_reads,
    {"bad": bad_lookup, "help_reads": help_reads},
)
C.ok(
    "Q3-A17 lookup error / tail strings: 0x401EFA7C ldr r0,[pc,#0x38]->pool 0x401EFABC; 0x401EFA80/88 printf; 0x401EFA94..B8 node list print loop (r4 nodes) + return",
    ds(0x401EFA78) == "ldr r1, [r6]"
    and ds(0x401EFA7C) == "ldr r0, [pc, #0x38]"
    and ds(0x401EFA80) == "bl #0x40004064"
    and ds(0x401EFA84) == "ldr r0, [pc, #0x34]"
    and ds(0x401EFA88) == "bl #0x40004064"
    and ds(0x401EFA94) == "ldr r2, [r4, #8]"
    and ds(0x401EFAB8) == "pop {r4, r5, r6, r7, r8, pc}",
)


def run_dispatcher2(argc, argv_name_va, reg_base=0x40FD1210, fallback_flag=1,
                    patches=None, node_name_va=0x20003000,
                    handler_stub=0x20004040, alias=None):
    uc = L.make_uc()
    L.map_bytes(uc, BASE, APP)
    L.map_zero(uc, 0x20000000, 0x20000)
    L.map_zero(uc, 0x40FD0000, 0x2000)
    if patches:
        for va, val in patches:
            L.write_u32(uc, va, val)
    node = 0x20002000
    L.write_u32(uc, node + 0, node_name_va)
    L.write_u32(uc, node + 4, handler_stub)
    L.write_u32(uc, node + 8, 0)
    L.write_u32(uc, node + 0xC, 0)
    uc.mem_write(node_name_va, b"pw\x00")
    L.write_u32(uc, reg_base + 4, node)
    L.write_u32(uc, reg_base + 0x2ac, fallback_flag)
    if alias is not None:
        abase, aflag = alias
        L.write_u32(uc, abase + 4, node)
        L.write_u32(uc, abase + 0x2ac, aflag)
    uc.mem_write(0x20003100, b"zzz\x00")
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    st = {"handler": [], "fallback": [], "printf": [], "args_slot": None, "err": None}

    def ch(u, addr, size, user):
        if addr == 0x401EF388:
            aslot = u.reg_read(AC.UC_ARM_REG_R1)
            vslot = u.reg_read(AC.UC_ARM_REG_R2)
            st["args_slot"] = vslot
            u.mem_write(aslot, struct.pack("<I", argc & 0xFFFFFFFF))
            u.mem_write(vslot, struct.pack("<I", argv_name_va & 0xFFFFFFFF))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == handler_stub:
            st["handler"].append((u.reg_read(AC.UC_ARM_REG_R0), u.reg_read(AC.UC_ARM_REG_R1)))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x40296A60:
            st["fallback"].append((u.reg_read(AC.UC_ARM_REG_R0), u.reg_read(AC.UC_ARM_REG_R1)))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x40004064:
            st["printf"].append(u.reg_read(AC.UC_ARM_REG_R0))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return

    uc.hook_add(UC_HOOK_CODE, ch)
    try:
        uc.emu_start(0x401EFACC, 0x20000100, count=20000)
    except UcError as exc:
        st["err"] = str(exc)
    return st


sd_hit = run_dispatcher2(1, 0x20003000)
C.ok(
    "Q3-A18 Unicorn dispatcher hit: tokenizer argc=1 argv='pw' → handler stub called once with r0=0, r1=argv_slot+4; no fallback, no error printf",
    sd_hit["err"] is None and sd_hit["handler"] == [(0, sd_hit["args_slot"] + 4)]
    and sd_hit["fallback"] == [] and sd_hit["printf"] == [],
    "handler=%s fallback=%s printf=%s" % (sd_hit["handler"], sd_hit["fallback"], sd_hit["printf"]),
)
sd_miss = run_dispatcher2(1, 0x20003100, fallback_flag=1)
C.ok(
    "Q3-A19 Unicorn dispatcher miss with [registry+0x2ac]=1: fallback 0x40296A60 called with r0=1, r1=argv_slot; no handler, no error printf",
    sd_miss["err"] is None and sd_miss["handler"] == []
    and sd_miss["fallback"] == [(1, sd_miss["args_slot"])] and sd_miss["printf"] == [],
    "handler=%s fallback=%s printf=%s" % (sd_miss["handler"], sd_miss["fallback"], sd_miss["printf"]),
)
sd_miss0 = run_dispatcher2(1, 0x20003100, fallback_flag=0)
C.ok(
    "Q3-A20 Unicorn dispatcher miss with [registry+0x2ac]=0: fallback NOT called; error path prints 3x ('command >%.10s< not found\\n', 'available sub command(s):\\n', one '\\t%-13.12s--- %s\\n' node row), no handler",
    sd_miss0["err"] is None and sd_miss0["handler"] == [] and sd_miss0["fallback"] == []
    and sd_miss0["printf"] == [0x40B1894A, 0x40B18965, 0x40B18980]
    and stra(0x40B1894A) == "command >%.10s< not found\n"
    and stra(0x40B18965) == "available sub command(s):\n"
    and stra(0x40B18980) == "\t%-13.12s--- %s\n",
    "printf=%s" % [hex(x) for x in sd_miss0["printf"]],
)
# base mutant: shift registry base pool 0x401EFB14 0x40FD1210 -> 0x40FD1200
# stock registry at 0x40FD1210 fallback=1 (would call fallback); shifted copy at
# 0x40FD1200 has head=node, fallback=0 (should NOT call fallback).
sd_base = run_dispatcher2(1, 0x20003100, fallback_flag=1,
                          patches=[(0x401EFB14, 0x40FD1200)],
                          alias=(0x40FD1200, 0))
C.ok(
    "Q3-A21 MUTANT (address/base, dispatcher registry pool 0x401EFB14 0x40FD1210→0x40FD1200): reads shifted copy fallback=0 so stock-enabled fallback is NOT called (3 error prints instead)",
    sd_base["err"] is None and sd_base["fallback"] == []
    and sd_base["printf"] == [0x40B1894A, 0x40B18965, 0x40B18980],
    "fallback=%s printf=%s" % (sd_base["fallback"], [hex(x) for x in sd_base["printf"]]),
)

# setter 0x401EFC70
C.ok(
    "Q3-A22 setter 0x401EFC70: ldr r3,[pc,#4] pool 0x401EFC7C=0x40FD1210; str r0,[r3,#0x2ac]; bx lr; branch callers = exactly [0x402958F8]; 0x402958F0 mov r0,#1; 0x402958F4 pop {r3,lr}; 0x402958F8 b 0x401EFC70",
    ds(0x401EFC70) == "ldr r3, [pc, #4]"
    and ds(0x401EFC74) == "str r0, [r3, #0x2ac]"
    and ds(0x401EFC78) == "bx lr"
    and A(0x401EFC7C) == 0x40FD1210
    and [s for s, _, _, _ in scan_branches(0x401EFC70)] == [0x402958F8]
    and ds(0x402958F0) == "mov r0, #1"
    and ds(0x402958F4) == "pop {r3, lr}"
    and ds(0x402958F8) == "b #0x401efc70",
    "callers=%s" % [hex(s) for s, _, _, _ in scan_branches(0x401EFC70)],
)

# getc override chain
C.ok(
    "Q3-A23 getc override chain: setter 0x4000E620 stores r0 at [0x40E490A4+0x80] (pool 0x4000E634); 0x4000E5C8 reads same slot (pool 0x4000E5F4) and blx's it when nonzero, else fallback 0x4000E55C + CR→LF; 0x4002A650 calls [0x40E4B3B4+4] (pool 0x4002A684); init at 0x4000E428/42C installs 0x4000E5C8 via 0x4002A688 (pool 0x4000E458) and 0x4002A6D4 installs 0x4000E240 (pool 0x4000E45C)",
    ds(0x4000E620) == "ldr r3, [pc, #0xc]"
    and ds(0x4000E624) == "ldr r2, [r3, #0x80]"
    and ds(0x4000E628) == "str r0, [r3, #0x80]"
    and A(0x4000E634) == 0x40E490A4
    and ds(0x4000E5CC) == "ldr r3, [pc, #0x20]"
    and ds(0x4000E5D0) == "ldr r0, [r3, #0x80]"
    and ds(0x4000E5DC) == "blx r0"
    and ds(0x4000E5E4) == "bl #0x4000e55c"
    and ds(0x4000E5E8) == "cmp r0, #0xd"
    and ds(0x4000E5EC) == "moveq r0, #0xa"
    and A(0x4000E5F4) == 0x40E490A4
    and ds(0x4002A654) == "ldr r3, [pc, #0x28]"
    and A(0x4002A684) == 0x40E4B3B4
    and ds(0x4002A668) == "ldr r3, [r3, #4]"
    and ds(0x4002A670) == "beq #0x4002a67c"
    and ds(0x4002A674) == "blx r3"
    and ds(0x4002A67C) == "mvn r0, #0"
    and A(0x4000E458) == 0x4000E5C8
    and A(0x4000E45C) == 0x4000E240
    and ds(0x4002A688) == "ldr r3, [pc, #4]"
    and ds(0x4002A68C) == "str r0, [r3, #4]"
    and ds(0x4002A6D4) == "ldr r3, [pc, #4]"
    and ds(0x4002A6D8) == "str r0, [r3, #8]",
)


def run_getc_leaf(slot_stub, fallback_ret, patches=None):
    uc = L.make_uc()
    L.map_bytes(uc, BASE, APP)
    L.map_zero(uc, 0x20000000, 0x10000)
    L.map_zero(uc, 0x40E49000, 0x3000)
    if patches:
        for va, val in patches:
            L.write_u32(uc, va, val)
    if slot_stub is not None:
        L.write_u32(uc, 0x40E490A4 + 0x80, slot_stub)
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    st = {"stub": [], "fallback": [], "err": None}

    def ch(u, addr, size, user):
        if addr == 0x20005000:
            st["stub"].append(1)
            u.reg_write(AC.UC_ARM_REG_R0, 0x0D)
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x4000E55C:
            st["fallback"].append(1)
            u.reg_write(AC.UC_ARM_REG_R0, fallback_ret)
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return

    uc.hook_add(UC_HOOK_CODE, ch)
    try:
        uc.emu_start(0x4000E5C8, 0x20000100, count=2000)
    except UcError as exc:
        st["err"] = str(exc)
    st["r0"] = uc.reg_read(AC.UC_ARM_REG_R0)
    return st


sg1 = run_getc_leaf(0x20005000, 0x00)
C.ok(
    "Q3-A24 Unicorn 0x4000E5C8 stock slot = override stub: blx override directly (fallback NOT called), returns override value 0x0D unchanged by leaf",
    sg1["err"] is None and sg1["stub"] == [1] and sg1["fallback"] == []
    and sg1["r0"] == 0x0D,
    "stub=%s fallback=%s r0=%s" % (sg1["stub"], sg1["fallback"], hex(sg1["r0"])),
)
sg2 = run_getc_leaf(0, 0x0D)
C.ok(
    "Q3-A25 Unicorn 0x4000E5C8 stock slot = 0: calls fallback 0x4000E55C and converts CR 0x0D→LF 0x0A",
    sg2["err"] is None and sg2["stub"] == [] and sg2["fallback"] == [1]
    and sg2["r0"] == 0x0A,
    "fallback=%s r0=%s" % (sg2["fallback"], hex(sg2["r0"])),
)
sg3 = run_getc_leaf(0x20005000, 0x00, patches=[(0x4000E5F4, 0x40E49084)])
C.ok(
    "Q3-A26 MUTANT (address/base, 0x4000E5C8 pool 0x4000E5F4 0x40E490A4→0x40E49084): shifted slot (+0x80=0x40E49104) is 0 → calls fallback instead of the override stub",
    sg3["stub"] == [] and sg3["fallback"] == [1],
    "stub=%s fallback=%s" % (sg3["stub"], sg3["fallback"]),
)

C.ok(
    "Q3-A27 polled getter 0x40296BB8: mov r2,#0x10000000; poll [r2+0x911]&2; ldrb r0,[r3+0x91c]; CR 0x0D→0x0A; bx lr; no -1 return; drain 0x40296BE4: poll [r3+0x911]&2 discarding [r3+0x91c]",
    ds(0x40296BB8) == "mov r2, #0x10000000"
    and ds(0x40296BBC) == "ldrb r3, [r2, #0x911]"
    and ds(0x40296BC0) == "and r3, r3, #2"
    and ds(0x40296BC8) == "cmp r3, #0"
    and ds(0x40296BCC) == "beq #0x40296bbc"
    and ds(0x40296BD4) == "ldrb r0, [r3, #0x91c]"
    and ds(0x40296BD8) == "cmp r0, #0xd"
    and ds(0x40296BDC) == "moveq r0, #0xa"
    and ds(0x40296BE0) == "bx lr"
    and ds(0x40296BE4) == "mov r3, #0x10000000"
    and ds(0x40296BF0) == "ldrb r2, [r3, #0x911]"
    and ds(0x40296BFC) == "cmp r2, #0"
    and ds(0x40296C00) == "bne #0x40296bec"
    and ds(0x40296C04) == "bx lr",
)
# fault handler -> hook+4 and CmdThreadEntry loop/hook registration
C.ok(
    "Q3-A28 fault tail 0x4000212C..0x4000214C: prints pool 0x40002198=0x40ADA48A '\\nPROGRAM DEAD, press <ENTER>\\n'; hook struct pool 0x40002154=0x40E37C00; ldr r3,[r3,#4]; cmp r3,#0; beq b . at 0x4000214C; blx r3",
    ds(0x4000212C) == "ldr r0, [pc, #0x64]"
    and ds(0x40002130) == "bl #0x40004064"
    and ds(0x40002134) == "ldr r3, [pc, #0x18]"
    and ds(0x40002138) == "ldr r3, [r3, #4]"
    and ds(0x4000213C) == "cmp r3, #0"
    and ds(0x40002140) == "beq #0x4000214c"
    and ds(0x40002144) == "blx r3"
    and ds(0x40002148) == "b #0x40002150"
    and ds(0x4000214C) == "b #0x4000214c"
    and A(0x40002154) == 0x40E37C00
    and A(0x40002198) == 0x40ADA48A
    and stra(0x40ADA48A) == "\nPROGRAM DEAD, press <ENTER>\n",
)
C.ok(
    "Q3-A29 CmdThreadEntry 0x401EFC38: pools 0x401EFC60=0x40D7ABB8 (base array), 0x401EFC64=0x401EF108 (+0), 0x401EFC68=0x401EFB48 (+4), 0x401EFC6C=0x401EEDCC (+8); 0x401EFC40 bl 0x401EFC18; 0x401EFC44 bl 0x40295888; 0x401EFC54 bl 0x40001D9C; loop 0x401EFC58 bl 0x401EFB1C / b 0x401EFC58",
    ds(0x401EFC38) == "ldr r0, [pc, #0x20]"
    and ds(0x401EFC40) == "bl #0x401efc18"
    and ds(0x401EFC44) == "bl #0x40295888"
    and ds(0x401EFC48) == "ldr r0, [pc, #0x14]"
    and ds(0x401EFC4C) == "ldr r1, [pc, #0x14]"
    and ds(0x401EFC50) == "ldr r2, [pc, #0x14]"
    and ds(0x401EFC54) == "bl #0x40001d9c"
    and ds(0x401EFC58) == "bl #0x401efb1c"
    and ds(0x401EFC5C) == "b #0x401efc58"
    and A(0x401EFC60) == 0x40D7ABB8
    and A(0x401EFC64) == 0x401EF108
    and A(0x401EFC68) == 0x401EFB48
    and A(0x401EFC6C) == 0x401EEDCC,
)
C.ok(
    "Q3-A30 'same loop/registry as normal Cmd' + capture: CmdThreadEntry loop calls 0x401EFB1C (same as DEAD> 0x401EFB78); stock prompt buffer 0x40D7ABB0='cmd>' vs DEAD> overwrite; capture log lines 6178-6183 = PROGRAM DEAD, blank, blank, DEAD>, blank, DEAD>",
    APP[0xD7ABB0:0xD7ABB4] == b"cmd>"
    and APP[0xD7ABB4:0xD7ABB8] == b"\x00\x00\x00\x00"
    and APP[0xB18810:0xB18818] == b"DEAD>\x00\x00\x00"
    and open(os.path.join(L.REPO, "research/captures/2026-12-30-uart-boot1-3word-bss-crash.log"), "rb")
    .read().split(b"\n")[6177:6183] == [b"PROGRAM DEAD, press <ENTER>", b"", b"", b"DEAD>", b"", b"DEAD>"],
)


# ===========================================================================
# Q3-B  Registry census & duplicate attr
# ===========================================================================
print("\n-- Q3-B registry census / duplicate attr / sorted insert --")

FC18_SITES = [
    0x401EFC40, 0x402F959C, 0x402F9E4C, 0x402FA2F0, 0x402FB0F8, 0x402FD244,
    0x402FFBFC, 0x402FFC08, 0x40300AE0, 0x40301ECC, 0x40304AD0, 0x40307678,
    0x40307E78, 0x4030A018, 0x4030CAB8, 0x4030CBD0, 0x4030D038, 0x4030D9F4,
    0x403168B0, 0x4031860C, 0x40319C6C, 0x4031B244, 0x4031D360, 0x4031DD98,
    0x4031E6C8, 0x40345524,
]
FB90_SITES = [
    0x401EFC28, 0x402F3BD8, 0x402F3C24, 0x402FA1A8, 0x4030110C, 0x40309FEC,
    0x4030A164, 0x4030FB2C, 0x4035AA7C,
]
fc18 = scan_branches(0x401EFC18)
fb90 = scan_branches(0x401EFB90)
fbcc = scan_branches(0x401EFBCC)
C.ok(
    "Q3-B1 direct branch sites to 0x401EFC18 = exactly 26: base BL 0x401EFC40 + BL 0x402F959C + 24 tail B sites 0x402F9E4C..0x4031E6C8 + UART 0x40345524",
    [s for s, _, _, _ in fc18] == FC18_SITES
    and [(s, k) for s, k, _, _ in fc18[:2]] == [(0x401EFC40, "BL"), (0x402F959C, "BL")]
    and all(k == "B" for _, k, _, _ in fc18[2:]),
    "n=%d" % len(fc18),
)
C.ok(
    "Q3-B2 direct branch sites to 0x401EFB90 = exactly 9 (8 outside FC18 + 0x401EFC28 inside 0x401EFC18): list matches",
    [s for s, _, _, _ in fb90] == FB90_SITES and all(k == "BL" for _, k, _, _ in fb90),
    "n=%d sites=%s" % (len(fb90), [hex(s) for s, _, _, _ in fb90]),
)
fbcc_lit = L.scan_word_pairs(APP, BASE, 0x401EFBCC)
C.ok(
    "Q3-B3 negative: direct branch sites to 0x401EFBCC = 0 and aligned literal/pool refs to 0x401EFBCC = 0 (scope: direct branches + aligned literal words in APP)",
    len(fbcc) == 0 and fbcc_lit == [],
    "branches=%d literals=%d" % (len(fbcc), len(fbcc_lit)),
)
# positive controls for negative scan
mpos = bytearray(APP)
PLANT = 0xE30000
struct.pack_into("<I", mpos, PLANT, 0xEB000000 | ((0x401EFBCC - (BASE + PLANT) - 8) >> 2 & 0xFFFFFF))
struct.pack_into("<I", mpos, PLANT + 4, 0x401EFBCC)
C.ok(
    "Q3-B3+ positive control: planted BL 0x401EFBCC and literal 0x401EFBCC at APP file offset 0xE30000 are both found; imm24+1 mutant moves branch target off 0x401EFBCC and is not counted",
    [s for s, _, _, _ in scan_branches(0x401EFBCC, bytes(mpos), BASE)] == [BASE + PLANT]
    and L.scan_word_pairs(bytes(mpos), BASE, 0x401EFBCC) == [BASE + PLANT + 4]
    and [s for s, _, _, _ in scan_branches(0x401EFBCC, bytes(mpos), BASE)] == [BASE + PLANT]
    and scan_branches(
        0x401EFBCC,
        bytes(bytearray(mpos[:PLANT]) + struct.pack(
            "<I", (struct.unpack_from("<I", mpos, PLANT)[0] + 1) & 0xFFFFFFFF
        ) + bytes(mpos[PLANT + 4:])),
        BASE) == [],
)
# array resolution helpers


def fc18_array(site, buf=APP):
    if site == 0x401EFC40:
        return L.u32(buf, 0x401EFC60, BASE)
    w0 = L.u32(buf, site - 4, BASE)
    imm = w0 & 0xFFF
    pool = site - 4 + 8 + imm
    return L.u32(buf, pool, BASE)


def fb90_array(site, buf=APP):
    for back in range(1, 12):
        ia = site - back * 4
        i = insn(ia, buf, BASE)
        if i and i.mnemonic == "ldr" and i.op_str.startswith("r1, [pc"):
            imm = int(i.op_str.split("#")[1].split("]")[0], 16)
            if i.op_str.split("#")[1].startswith("-"):
                imm = -imm
            return L.u32(buf, ia + 8 + imm, BASE)
    return None


def walk_array(arr, buf=APP, maxn=1000):
    out = []
    va = arr
    seen = set()
    while va is not None and va not in seen and len(out) < maxn:
        seen.add(va)
        namep = L.u32(buf, va, BASE)
        if namep == 0:
            break
        out.append((va, L.cstr(buf, namep, BASE, 80), L.u32(buf, va + 4, BASE),
                    L.u32(buf, va + 8, BASE), L.u32(buf, va + 0xC, BASE)))
        va = va + 0x10
    return out


def census(buf=APP, fc18_sites=None, fb90_sites=None):
    fc18_sites = FC18_SITES if fc18_sites is None else fc18_sites
    fb90_sites = FB90_SITES if fb90_sites is None else fb90_sites
    arrs = {s: fc18_array(s, buf) for s in fc18_sites}
    fbar = {}
    for s in fb90_sites:
        if s == 0x401EFC28:
            continue
        fbar[s] = fb90_array(s, buf)
    nodes = {}
    fc_total = 0
    for s, arr in arrs.items():
        ns = walk_array(arr, buf)
        fc_total += len(ns)
        for n in ns:
            nodes.setdefault(n[0], []).append((s, n[1], n[2], n[3]))
    fb_total = 0
    for s, arr in fbar.items():
        ns = walk_array(arr, buf)
        fb_total += len(ns)
        for n in ns:
            nodes.setdefault(n[0], []).append((s, n[1], n[2], n[3]))
    return {"arrs": arrs, "fbar": fbar, "nodes": nodes, "fc_total": fc_total, "fb_total": fb_total}


cen = census()
node_names = {nid: v[0][1] for nid, v in cen["nodes"].items()}
C.ok(
    "Q3-B4 census totals: 262 FC18 nodes (26 arrays) + 61 FB90 nodes (8 arrays) = 323 unique node addrs, 322 unique names; duplicate only 'attr' at 0x40DF8D0C (site 0x402FB0F8, handler 0x402FAE38, help 0x40B4DC14) and 0x40DF96E8 (site 0x4030A164, handler 0x4030BD88, help 0)",
    cen["fc_total"] == 262 and cen["fb_total"] == 61
    and len(cen["nodes"]) == 323
    and len(set(node_names.values())) == 322
    and {k: v for k, v in collections.Counter(node_names.values()).items() if v > 1} == {"attr": 2}
    and cen["nodes"].get(0x40DF8D0C) == [(0x402FB0F8, "attr", 0x402FAE38, 0x40B4DC14)]
    and cen["nodes"].get(0x40DF96E8) == [(0x4030A164, "attr", 0x4030BD88, 0)],
    "fc=%d fb=%d nodes=%d names=%d" % (cen["fc_total"], cen["fb_total"],
                                       len(cen["nodes"]), len(set(node_names.values()))),
)
empty_help = sum(1 for v in cen["nodes"].values() if v[0][3] == 0x40B18919)
base_nodes = walk_array(0x40D7ABB8)
C.ok(
    "Q3-B5 71 nodes share empty help 0x40B18919; base array 0x40D7ABB8 has 5 nodes: help→0x401EEF08, ver→0x401EEEAC, hwver→0x401EEEDC, mapExe→0x40296C08, mapVar→0x40296F5C",
    empty_help == 71
    and [(n[1], n[2]) for n in base_nodes] == [
        ("help", 0x401EEF08), ("ver", 0x401EEEAC), ("hwver", 0x401EEEDC),
        ("mapExe", 0x40296C08), ("mapVar", 0x40296F5C)],
    "empty=%d base=%s" % (empty_help, [(n[1], hex(n[2])) for n in base_nodes]),
)
prefixes = {"sd": 55, "sdio": 20, "uart": 28, "dk": 12, "nand": 12, "pv": 12,
            "Test_": 10, "ipc_": 8, "cs": 7, "usb": 6, "cdsp": 5, "rtc": 4,
            "iq": 4, "htm": 3, "rca": 3}
got_prefixes = {p: sum(1 for n in node_names.values() if n.startswith(p)) for p in prefixes}
C.ok(
    "Q3-B6 name-prefix counts over 323 nodes: sd 55, sdio 20, uart 28, dk 12, nand 12, pv 12, Test_ 10, ipc_ 8, cs 7, usb 6, cdsp 5, rtc 4, iq 4, htm 3, rca 3",
    got_prefixes == prefixes,
    got_prefixes,
)
tier1_nodes = sum(len(walk_array(cen["arrs"][s])) for s in FC18_SITES if s != 0x40345524)
uart_nodes = len(walk_array(cen["arrs"][0x40345524]))
tier2_nodes = uart_nodes + cen["fb_total"]
C.ok(
    "Q3-B7 tier split: tier-1 = base 5 + 24 chain arrays = 235 nodes; tier-2 = UART array 0x40DFC940 (27 nodes, FC18 site 0x40345524) + FB90 61 = 88 nodes; total 323",
    tier1_nodes == 235 and uart_nodes == 27 and tier2_nodes == 88
    and cen["arrs"][0x40345524] == 0x40DFC940,
    "t1=%d uart=%d t2=%d" % (tier1_nodes, uart_nodes, tier2_nodes),
)
# chain 0x40295888 structure
chain_branches = []
for va in range(0x40295888, 0x402958F8, 4):
    t = br(va)
    if t is not None:
        chain_branches.append((va, t))
chain_targets = [t for _, t in chain_branches]
uart_entry = 0x40345520
C.ok(
    "Q3-B8 chain 0x40295888: 25 BL calls = 24 FC18 wrapper entries (each wrapper body has a branch to 0x401EFC18) + setup 0x402957EC; UART wrapper 0x40345520 (b 0x401EFC18) is NOT called from 0x40295888 — T-487's '25 chain wrappers' wording is imprecise (24 wrappers + setup), tier totals unchanged",
    len(chain_branches) == 25 and chain_branches[9] == (0x402958B0, 0x402957EC)
    and uart_entry not in chain_targets
    and sum(1 for t in chain_targets if any(t <= s <= t + 0x10 for s in FC18_SITES)) == 24
    and len([s for s in FC18_SITES if s not in (0x401EFC40, 0x40345524)]) == 24,
    "branches=%d uart_in_chain=%s" % (len(chain_branches), uart_entry in chain_targets),
)
C.ok(
    "Q3-B9 FC18/FB90 negative scope: registration mechanisms covered = 26 direct FC18 sites + 9 direct FB90 sites; single-node registrar 0x401EFBCC unreferenced by direct branch/literal (indirect paths remain a blind spot)",
    ds(0x401EFBCC) == "ldr r2, [pc, #0x40]"
    and A(0x401EFBCC - 0 + 0) == 0xE59F2040
    and A(0x401EFBCC + 8 + 0x40) == 0x40FD1210
    and len(fbcc) == 0 and fbcc_lit == [],
    "fbcc=%d lit=%d" % (len(fbcc), len(fbcc_lit)),
)
# sorted insert static + emulation
C.ok(
    "Q3-B10 sorted insert 0x401EF1E4 duplicate path: strcmp([r4],[r5]) at 0x401EF214; equal → 0x401EF220..230 prints pool 0x401EF22C+0x58=0x401EF28C→0x40B188FB 'redefine cmd name >%.10s<\\n' with r1=[r4]; 0x401EF234 b 0x401EF284 returns r7 (original head) without linking r4 (no store of r4 before return)",
    ds(0x401EF214) == "bl #0x40021768"
    and ds(0x401EF218) == "cmp r0, #0"
    and ds(0x401EF21C) == "bne #0x401ef238"
    and ds(0x401EF22C) == "ldr r0, [pc, #0x58]"
    and A(0x401EF28C) == 0x40B188FB
    and stra(0x40B188FB) == "redefine cmd name >%.10s<\n"
    and ds(0x401EF230) == "bl #0x40004064"
    and ds(0x401EF234) == "b #0x401ef284"
    and ds(0x401EF284) == "mov r0, r7"
    and ds(0x401EF288) == "pop {r4, r5, r6, r7, r8, pc}",
)


# node layout: name, handler, help, next; strings at 0x20003000/08/10/18
def make_node_env(s1="foo", s2="foo", s2_addr=0x20003008, s3=None):
    uc = L.make_uc()
    L.map_bytes(uc, BASE, APP)
    L.map_zero(uc, 0x20000000, 0x10000)
    # strings
    uc.mem_write(0x20003000, s1.encode() + b"\x00")
    uc.mem_write(s2_addr, s2.encode() + b"\x00")
    if s3:
        uc.mem_write(0x20003010, s3.encode() + b"\x00")
    head = 0x20001000
    new = 0x20001040
    # head: name s1, handler H1
    L.write_u32(uc, head + 0, 0x20003000)
    L.write_u32(uc, head + 4, 0x2000A001)
    L.write_u32(uc, head + 8, 0)
    L.write_u32(uc, head + 0xC, 0)
    # new node: name s2 (at s2_addr), handler H2
    L.write_u32(uc, new + 0, s2_addr)
    L.write_u32(uc, new + 4, 0x2000A002)
    L.write_u32(uc, new + 8, 0)
    L.write_u32(uc, new + 0xC, 0)
    return uc, head, new


def run_insert_env(uc, head, new):
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    uc.reg_write(AC.UC_ARM_REG_R0, head)
    uc.reg_write(AC.UC_ARM_REG_R1, new)
    st = {"printf": [], "err": None}

    def ch(u, addr, size, user):
        if addr == 0x4000C30C:
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x40004064:
            st["printf"].append((u.reg_read(AC.UC_ARM_REG_R0), u.reg_read(AC.UC_ARM_REG_R1)))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return

    uc.hook_add(UC_HOOK_CODE, ch)
    try:
        uc.emu_start(0x401EF1E4, 0x20000100, count=5000)
    except UcError as exc:
        st["err"] = str(exc)
    st["ret"] = uc.reg_read(AC.UC_ARM_REG_R0)
    st["head_next"] = L.read_u32(uc, head + 0xC)
    st["new_next"] = L.read_u32(uc, new + 0xC)
    return st


uc_dup, head_dup, new_dup = make_node_env("foo", "foo", 0x20003008)
si_dup = run_insert_env(uc_dup, head_dup, new_dup)
C.ok(
    "Q3-B11 Unicorn sorted-insert duplicate 'foo' vs 'foo' (different string addresses): printf('redefine cmd name >%.10s<\\n', new_name) once; returns head unchanged; new node NOT linked (head.next=0, new.next=0) — REFUTES T-487 'keeps both, first match wins'",
    si_dup["err"] is None
    and si_dup["printf"] == [(0x40B188FB, 0x20003008)]
    and si_dup["ret"] == head_dup
    and si_dup["head_next"] == 0 and si_dup["new_next"] == 0,
    "printf=%s ret=%s head_next=%s new_next=%s"
    % ([(hex(a), hex(b)) for a, b in si_dup["printf"]], hex(si_dup["ret"]),
       hex(si_dup["head_next"]), hex(si_dup["new_next"])),
)
# mutant: change new node's name-pointer address to a different string ("zzz")
uc_m, head_m, new_m = make_node_env("foo", "zzz", 0x20003008)
si_m = run_insert_env(uc_m, head_m, new_m)
C.ok(
  "Q3-B12 MUTANT (address, new-name pointer 0x20003008→same address holds 'zzz'): equality branch not taken → no reject printf, node inserted (head.next=new node, returns head)",
    si_m["err"] is None and si_m["printf"] == []
    and si_m["ret"] == head_m and si_m["head_next"] == new_m
    and si_m["new_next"] == 0,
    "printf=%s ret=%s head_next=%s" % (si_m["printf"], hex(si_m["ret"]), hex(si_m["head_next"])),
)
# negative-control-ish: same bytes at different address still rejected
uc_same, head_same, new_same = make_node_env("foo", "foo", 0x20003020)
si_same = run_insert_env(uc_same, head_same, new_same)
C.ok(
    "Q3-B12b control (same bytes 'foo' at a different address 0x20003020): still rejected by content comparison (printf + head.next=0)",
    si_same["err"] is None and si_same["printf"] == [(0x40B188FB, 0x20003020)]
    and si_same["ret"] == head_same and si_same["head_next"] == 0,
    "printf=%s" % [(hex(a), hex(b)) for a, b in si_same["printf"]],
)
# positive controls: insertion actually works for distinct names
uc_zzz, head_zzz, new_zzz = make_node_env("foo", "zzz", 0x20003008)
si_zzz = run_insert_env(uc_zzz, head_zzz, new_zzz)
uc_aaa, head_aaa, new_aaa = make_node_env("foo", "aaa", 0x20003008)
si_aaa = run_insert_env(uc_aaa, head_aaa, new_aaa)
C.ok(
    "Q3-B13+ positive controls: distinct names insert ('zzz' appended: head.next=new; 'aaa' prepended: returns new node, new.next=head) with no duplicate printf",
    si_zzz["err"] is None and si_zzz["printf"] == []
    and si_zzz["ret"] == head_zzz and si_zzz["head_next"] == new_zzz
    and si_aaa["err"] is None and si_aaa["printf"] == []
    and si_aaa["ret"] == new_aaa and si_aaa["new_next"] == head_aaa,
    "zzz=%s/%s aaa=%s/%s" % (hex(si_zzz["ret"]), hex(si_zzz["head_next"]),
                             hex(si_aaa["ret"]), hex(si_aaa["new_next"])),
)

# census address/base mutants
m_arr = bytearray(APP)
# shift one FC18 array pointer: site 0x402F9E4C uses ldr r0 at 0x402F9E48, pool 0x402F9E50
struct.pack_into("<I", m_arr, 0x402F9E50 - BASE, 0x40DF8ADC)  # skip first node of 7
cen_m = census(bytes(m_arr))
C.ok(
    "Q3-B14 MUTANT (address, FC18 array pool 0x402F9E50 0x40DF8ACC→0x40DF8ADC): that array walks 6 nodes instead of 7, total nodes drops 323→322, names 322→321 ('dir' node skipped)",
    len(walk_array(fc18_array(0x402F9E4C, bytes(m_arr)), bytes(m_arr))) == 6
    and len(cen_m["nodes"]) == 322
    and len({v[0][1] for v in cen_m["nodes"].values()}) == 321
    and cen_m["fc_total"] == 261,
    "fc=%d nodes=%d names=%d" % (cen_m["fc_total"], len(cen_m["nodes"]),
                                 len({v[0][1] for v in cen_m["nodes"].values()})),
)
m_arr2 = bytearray(APP)
struct.pack_into("<I", m_arr2, 0x401EFC60 - BASE, 0x40D7ABC8)  # base array +0x10 (skip help)
cen_m2 = census(bytes(m_arr2))
C.ok(
    "Q3-B15 MUTANT (address, base array pool 0x401EFC60 0x40D7ABB8→0x40D7ABC8): base array walks 4 nodes (help node skipped), total drops 323→322",
    len(walk_array(L.u32(bytes(m_arr2), 0x401EFC60, BASE), bytes(m_arr2))) == 4
    and len(cen_m2["nodes"]) == 322 and cen_m2["fc_total"] == 261,
    "base=%d nodes=%d" % (len(walk_array(L.u32(bytes(m_arr2), 0x401EFC60, BASE), bytes(m_arr2))),
                          len(cen_m2["nodes"])),
)


# ===========================================================================
# Q3-C  Handler spot checks
# ===========================================================================
print("\n-- Q3-C handler spot checks --")

C.ok(
    "Q3-C1 dump 0x402F9E20: push {r0,r1,r2,lr}; mov r0,r1; ldr r1,[pc,#0x14]→pool 0x402F9E44=0x4136CB50; str r3,[sp]; add r2,r1,#4; add r3,r1,#8; bl 0x402F9B70 at 0x402F9E3C; tail stub 0x402F9E48 ldr r0,[pc] / 0x402F9E4C b 0x401EFC18",
    ds(0x402F9E20) == "push {r0, r1, r2, lr}"
    and ds(0x402F9E24) == "mov r0, r1"
    and ds(0x402F9E28) == "ldr r1, [pc, #0x14]"
    and A(0x402F9E44) == 0x4136CB50
    and ds(0x402F9E30) == "str r3, [sp]"
    and ds(0x402F9E34) == "add r2, r1, #4"
    and ds(0x402F9E38) == "add r3, r1, #8"
    and ds(0x402F9E3C) == "bl #0x402f9b70"
    and ds(0x402F9E48) == "ldr r0, [pc]"
    and ds(0x402F9E4C) == "b #0x401efc18",
)
C.ok(
    "Q3-C2 r 0x402F9DE8: push {r0..r4,lr}; mov r3,#1; str r3,[r2,#-4]! at 0x402F9DFC; str r3,[sp,#8]; bl 0x402F9B70 at 0x402F9E10 (mode word 1 on stack)",
    ds(0x402F9DE8) == "push {r0, r1, r2, r3, r4, lr}"
    and ds(0x402F9DF8) == "mov r3, #1"
    and ds(0x402F9DFC) == "str r3, [r2, #-4]!"
    and ds(0x402F9DF0) == "str r3, [sp, #8]"
    and ds(0x402F9E10) == "bl #0x402f9b70",
)
C.ok(
    "Q3-C3 w/search/fill thunks: w 0x402F9B40 pool 0x403397CC mov r3,#1 b 0x402F9948; search 0x402F9B50 pool 0x4033980C mov r3,#0; fill 0x402F9B60 pool 0x403397CC mov r3,#0",
    A(0x402F9B4C) == 0x403397CC and ds(0x402F9B44) == "mov r3, #1"
    and ds(0x402F9B48) == "b #0x402f9948"
    and A(0x402F9B5C) == 0x4033980C and ds(0x402F9B54) == "mov r3, #0"
    and ds(0x402F9B58) == "b #0x402f9948"
    and A(0x402F9B6C) == 0x403397CC and ds(0x402F9B64) == "mov r3, #0"
    and ds(0x402F9B68) == "b #0x402f9948",
)
C.ok(
    "Q3-C4 shared worker 0x402F9948: sub ip,#0x62; uxtb; cmp ip,#0x15 (range 'b'..'v'+?); table pool 0x402F99AC+0x178=0x402F9B2C→0x40B4D05E; first 0x16 bytes 010101010101020101010401010101010101010101020100",
    ds(0x402F9994) == "ldr r3, [r5]"
    and ds(0x402F9998) == "ldrb ip, [r3]"
    and ds(0x402F999C) == "sub ip, ip, #0x62"
    and ds(0x402F99A0) == "uxtb ip, ip"
    and ds(0x402F99A4) == "cmp ip, #0x15"
    and A(0x402F9B2C) == 0x40B4D05E
    and APP[0xB4D05E:0xB4D05E + 0x18].hex() == "010101010101020101010401010101010101010101020100",
)
C.ok(
    "Q3-C5 rst 0x4030DB38: mov r4,#0x10000000; prints 0x40B53F78 'Set RESET TO AUDTOP!\\n'; RMW [r4,#0x30] orr #0x80; delay 0x4000C450(0x64); prints 0x40B53F8E 'Clr RESET TO AUDTOP!\\n'; RMW [r4,#0x34] orr #0x80; delay; tail prints 0x40B53FA4 'Audio Sw Reset\\n' — targets [0x10000030]/[0x10000034], not 0x3C",
    ds(0x4030DB3C) == "ldr r0, [pc, #0x40]"
    and A(0x4030DB84) == 0x40B53F78
    and stra(0x40B53F78) == "Set RESET TO AUDTOP!\n"
    and ds(0x4030DB40) == "mov r4, #0x10000000"
    and ds(0x4030DB48) == "ldr r3, [r4, #0x30]"
    and ds(0x4030DB50) == "orr r3, r3, #0x80"
    and ds(0x4030DB54) == "str r3, [r4, #0x30]"
    and ds(0x4030DB58) == "bl #0x4000c450"
    and A(0x4030DB88) == 0x40B53F8E
    and stra(0x40B53F8E) == "Clr RESET TO AUDTOP!\n"
    and ds(0x4030DB64) == "ldr r3, [r4, #0x34]"
    and ds(0x4030DB6C) == "orr r3, r3, #0x80"
    and ds(0x4030DB70) == "str r3, [r4, #0x34]"
    and ds(0x4030DB74) == "bl #0x4000c450"
    and A(0x4030DB8C) == 0x40B53FA4
    and stra(0x40B53FA4) == "Audio Sw Reset\n"
    and ds(0x4030DB80) == "b #0x40004064",
)
C.ok(
    "Q3-C6 sramexec 0x402F7588: cmp r0,#3; 3 parse calls 0x4004B428 at 0x402F75B0/C4/D8; calls 0x40049008(0x200) at 0x402F7628, 0x400490E4 at 0x402F7668, 0x400491B4 at 0x402F7674, 0x40049284 at 0x402F76A4; strings 0x402F7730 SramExec(%u,%u,%u) and 0x402F7738 halCpuSramEngage(&testGpioToggle0, 512); cmp r3,#5 at 0x402F76DC; state base pool 0x402F772C=0x4136CAF8 with +0x4c/+0x50 counters",
    ds(0x402F7588) == "cmp r0, #3"
    and ds(0x402F75B0) == "bl #0x4004b428"
    and ds(0x402F75C4) == "bl #0x4004b428"
    and ds(0x402F75D8) == "bl #0x4004b428"
    and ds(0x402F7628) == "bl #0x40049008"
    and ds(0x402F7668) == "bl #0x400490e4"
    and ds(0x402F7674) == "bl #0x400491b4"
    and ds(0x402F76A4) == "bl #0x40049284"
    and A(0x402F7730) == 0x40B4C6F9
    and b"SramExec(%u,%u,%u)" in APP[0xB4C6F9:0xB4C719]
    and A(0x402F7738) == 0x40B4C719
    and b"halCpuSramEngage" in APP[0xB4C719:0xB4C760]
    and ds(0x402F76DC) == "cmp r3, #5"
    and A(0x402F772C) == 0x4136CAF8
    and ds(0x402F7634) == "str r0, [r4, #0x4c]"
    and ds(0x402F76FC) == "str r3, [r4, #0x4c]",
)
C.ok(
    "Q3-C7 sramtask 0x402F3B0C pool 0x402F3BA8 = 0x4136CAF8 (NOT T-487's 0x4136CBF8); 0.4136CBF8 aligned refs = 0 in APP; 0x4136CAF8 refs = {0x402F3BA8,0x402F3BF8,0x402F3C44,0x402F772C,0x402F7858}; handler cmp r0,#1, parse 0x4004B428 at 0x402F3B28, toggle via [r6], store [r5] where both r5/r6 load pool 0x402F3BA8",
    A(0x402F3BA8) == 0x4136CAF8
    and L.scan_word_pairs(APP, BASE, 0x4136CBF8) == []
    and L.scan_word_pairs(APP, BASE, 0x4136CAF8) == [0x402F3BA8, 0x402F3BF8, 0x402F3C44, 0x402F772C, 0x402F7858]
    and ds(0x402F3B0C) == "cmp r0, #1"
    and ds(0x402F3B28) == "bl #0x4004b428"
    and ds(0x402F3B34) == "ldr r4, [r6]"
    and ds(0x402F3B38) == "rsbs r4, r4, #1"
    and ds(0x402F3B3C) == "movlo r4, #0"
    and ds(0x402F3B44) == "ldr r5, [pc, #0x5c]"
    and ds(0x402F3B74) == "streq r3, [r5]"
    and ds(0x402F3B80) == "strne r4, [r5]",
)


def run_sramtask(patches=None):
    uc = L.make_uc()
    L.map_bytes(uc, BASE, APP)
    L.map_zero(uc, 0x20000000, 0x10000)
    L.map_zero(uc, 0x4136C000, 0x2000)
    if patches:
        for va, val in patches:
            L.write_u32(uc, va, val)
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    uc.reg_write(AC.UC_ARM_REG_R0, 0)  # argc != 1 → toggle path
    st = {"printf": [], "err": None}

    def ch(u, addr, size, user):
        if addr == 0x40004064:
            st["printf"].append(u.reg_read(AC.UC_ARM_REG_R0))
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return

    uc.hook_add(UC_HOOK_CODE, ch)
    try:
        uc.emu_start(0x402F3B0C, 0x20000100, count=5000)
    except UcError as exc:
        st["err"] = str(exc)
    st["caf8"] = L.read_u32(uc, 0x4136CAF8)
    st["cbf8"] = L.read_u32(uc, 0x4136CBF8)
    return st


stk = run_sramtask()
C.ok(
    "Q3-C8 Unicorn sramtask stock (argc=0): toggles [0x4136CAF8] 0→1, [0x4136CBF8] untouched",
    stk["err"] is None and stk["caf8"] == 1 and stk["cbf8"] == 0
    and len(stk["printf"]) == 2,
    "caf8=%d cbf8=%d printf=%s" % (stk["caf8"], stk["cbf8"], [hex(x) for x in stk["printf"]]),
)
stkm = run_sramtask(patches=[(0x402F3BA8, 0x4136CBF8)])
C.ok(
    "Q3-C9 MUTANT (address, pool 0x402F3BA8 0x4136CAF8→0x4136CBF8): toggles [0x4136CBF8] 0→1 and leaves [0x4136CAF8] untouched",
    stkm["err"] is None and stkm["caf8"] == 0 and stkm["cbf8"] == 1,
    "caf8=%d cbf8=%d" % (stkm["caf8"], stkm["cbf8"]),
)
C.ok(
    "Q3-C10 ampupgrade 0x4030114C: mov r0,#7; mov r1,#0; b 0x402F38F8",
    ds(0x4030114C) == "mov r0, #7"
    and ds(0x40301150) == "mov r1, #0"
    and ds(0x40301154) == "b #0x402f38f8",
)
C.ok(
    "Q3-C11 uartfw 0x4033BFB8: argc>1 gate (cmp r0,#1; bgt); error pool 0x4033C048='Please specify file name and uart dram addr...\\n'; parse 0x4004B428 at 0x4033BFE4; pool 0x4033C04C=0x4138E158; str r0,[r4] at 0x4033BFF0",
    ds(0x4033BFBC) == "cmp r0, #1"
    and ds(0x4033BFC4) == "bgt #0x4033bfd4"
    and A(0x4033C048) == 0x40B5A9AB
    and stra(0x40B5A9AB) == "Please specify file name and uart dram addr...\n"
    and ds(0x4033BFE4) == "bl #0x4004b428"
    and A(0x4033C04C) == 0x4138E158
    and ds(0x4033BFE8) == "ldr r4, [pc, #0x5c]"
    and ds(0x4033BFF0) == "str r0, [r4]",
)
C.ok(
    "Q3-C12 dkerase 0x4033BEDC: strcmp pools A 0x40B73EE6, B 0x40B56906, C 0x40B1C04A, rawc 0x40B5A870, all 0x40B8AAC7; bl 0x40021C7C at 0x4033BF7C with mov r0,#1; ldr r3,[r0,#0x60]; mov r1,r4; mov r0,#0xf; blx r3 at 0x4033BF88..94",
    A(0x4033BFA0) == 0x40B73EE6 and stra(0x40B73EE6) == "A"
    and A(0x4033BFA4) == 0x40B56906 and stra(0x40B56906) == "B"
    and A(0x4033BFA8) == 0x40B1C04A and stra(0x40B1C04A) == "C"
    and A(0x4033BFAC) == 0x40B5A870 and stra(0x40B5A870) == "rawc"
    and A(0x4033BFB0) == 0x40B8AAC7 and stra(0x40B8AAC7) == "all"
    and ds(0x4033BF78) == "mov r0, #1"
    and ds(0x4033BF7C) == "bl #0x40021c7c"
    and ds(0x4033BF84) == "popeq {r4, pc}"
    and ds(0x4033BF88) == "ldr r3, [r0, #0x60]"
    and ds(0x4033BF8C) == "mov r1, r4"
    and ds(0x4033BF90) == "mov r0, #0xf"
    and ds(0x4033BF94) == "blx r3",
)
C.ok(
    "Q3-C13 fmt 0x402FA488: drive parser 0x40011478 at 0x402FA4B4; error strings 0x402FA544='Please specify the drive ID...\\n' / 0x402FA548='Error drive ID...\\n' (0x40B4D6C1/0x40B4D6E1); fix-up call 0x40008CAC at 0x402FA4E0",
    ds(0x402FA4B4) == "bl #0x40011478"
    and A(0x402FA544) == 0x40B4D6C1
    and stra(0x40B4D6C1) == "Please specify the drive ID...\n"
    and A(0x402FA548) == 0x40B4D6E1
    and stra(0x40B4D6E1) == "Error drive ID...\n"
    and ds(0x402FA4E0) == "bl #0x40008cac",
)
C.ok(
    "Q3-C14 nandrw 0x402FFDA0: mov r0,#1; bl 0x40075D98; bl 0x4000CD00; bl 0x40184C64; bl 0x4000CD00; mov r0,#0; bl 0x40075D98; prints pool 0x402FFDF4=0x40B4EF1E 'Nand RW %s, %u ms\\n' (PASS/FAIL strings 0x40B4EF19/0x40B5900A); single call sequence, no loop",
    ds(0x402FFDA4) == "mov r0, #1"
    and ds(0x402FFDA8) == "bl #0x40075d98"
    and ds(0x402FFDAC) == "bl #0x4000cd00"
    and ds(0x402FFDB4) == "bl #0x40184c64"
    and ds(0x402FFDBC) == "bl #0x4000cd00"
    and ds(0x402FFDC4) == "mov r0, #0"
    and ds(0x402FFDC8) == "bl #0x40075d98"
    and A(0x402FFDF4) == 0x40B4EF1E
    and stra(0x40B4EF1E) == "Nand RW %s, %u ms\n"
    and A(0x402FFDEC) == 0x40B4EF19 and stra(0x40B4EF19) == "PASS"
    and A(0x402FFDF0) == 0x40B5900A and stra(0x40B5900A) == "FAIL",
)
C.ok(
    "Q3-C15 rsvwr 0x40300A60: argc>2 gate (cmp r0,#2; bgt); error pool 0x40300AD8='Please specify sect index, #sect, DRAM addr...\\n'; 3 parse calls 0x4004B428 at 0x40300A88/9C/B0",
    ds(0x40300A60) == "cmp r0, #2"
    and ds(0x40300A6C) == "bgt #0x40300a7c"
    and A(0x40300AD8) == 0x40B4F266
    and stra(0x40B4F266) == "Please specify sect index, #sect, DRAM addr...\n"
    and ds(0x40300A88) == "bl #0x4004b428"
    and ds(0x40300A9C) == "bl #0x4004b428"
    and ds(0x40300AB0) == "bl #0x4004b428",
)
C.ok(
    "Q3-C16 sdfww 0x40305508: argc==0 → pool 0x4030574C='Please specify file ...\\n' via ldreq/beq 0x40305740; argc==2 optional parser 0x4004B428 at 0x40305538; then open 0x4001019C at 0x40305558",
    ds(0x4030550C) == "cmp r0, #0"
    and ds(0x40305510) == "ldreq r0, [pc, #0x234]"
    and ds(0x40305514) == "beq #0x40305740"
    and A(0x4030574C) == 0x40B4F1A9
    and stra(0x40B4F1A9) == "Please specify file ...\n"
    and ds(0x40305518) == "cmp r0, #2"
    and ds(0x40305520) == "beq #0x4030552c"
    and ds(0x40305538) == "bl #0x4004b428"
    and ds(0x40305558) == "bl #0x4001019c",
)
C.ok(
    "Q3-C17 dkwr 0x4033B540: argc>2 gate (cmp r0,#2; bgt 0x4033B564); error pool 0x4033B65C='Please specify dev id,secter, addr, num...\\n'; parse calls 0x4004B428 at 0x4033B570/B584/B598 (and further)",
    ds(0x4033B540) == "cmp r0, #2"
    and ds(0x4033B550) == "bgt #0x4033b564"
    and A(0x4033B65C) == 0x40B5A757
    and stra(0x40B5A757) == "Please specify dev id,secter, addr, num...\n"
    and ds(0x4033B570) == "bl #0x4004b428"
    and ds(0x4033B584) == "bl #0x4004b428"
    and ds(0x4033B598) == "bl #0x4004b428",
)
C.ok(
    "Q3-C18 fw 0x40351EE4: strcmp pools 0x40351F38=0x40B1BA45 'init' / 0x40351F3C=0x40B5E86E 'uninit'; mode 1 at 0x40351F00, mode 2 at 0x40351F1C; tail b 0x40185F9C at 0x40351F24, fallback b 0x40350978 at 0x40351F34",
    A(0x40351F38) == 0x40B1BA45 and stra(0x40B1BA45) == "init"
    and A(0x40351F3C) == 0x40B5E86E and stra(0x40B5E86E) == "uninit"
    and ds(0x40351EF8) == "bl #0x40021768"
    and ds(0x40351EFC) == "cmp r0, #0"
    and ds(0x40351F00) == "moveq r0, #1"
    and ds(0x40351F1C) == "mov r0, #2"
    and ds(0x40351F24) == "b #0x40185f9c"
    and ds(0x40351F34) == "b #0x40350978",
)


def run_fw(argc, argv0_va, patches=None):
    uc = L.make_uc()
    L.map_bytes(uc, BASE, APP)
    L.map_zero(uc, 0x20000000, 0x10000)
    if patches:
        for va, val in patches:
            L.write_u32(uc, va, val)
    args = 0x20004000
    L.write_u32(uc, args, argv0_va)
    uc.reg_write(AC.UC_ARM_REG_SP, 0x20008000)
    uc.reg_write(AC.UC_ARM_REG_LR, 0x20000100)
    uc.reg_write(AC.UC_ARM_REG_R0, argc)
    uc.reg_write(AC.UC_ARM_REG_R1, args)
    st = {"cmp": [], "stop": None, "err": None}

    def ch(u, addr, size, user):
        if addr == 0x40021768:
            a = u.reg_read(AC.UC_ARM_REG_R0)
            b = u.reg_read(AC.UC_ARM_REG_R1)
            sa = L.cstr(APP, a, BASE, 40)
            sb = L.cstr(APP, b, BASE, 40)
            st["cmp"].append((sa, sb))
            if sa == sb:
                diff = 0
            elif sa < sb:
                diff = -1
            else:
                diff = 1
            u.reg_write(AC.UC_ARM_REG_R0, diff & 0xFFFFFFFF)
            u.reg_write(AC.UC_ARM_REG_PC, u.reg_read(AC.UC_ARM_REG_LR)); return
        if addr == 0x40185F9C:
            st["stop"] = ("mode_switch", u.reg_read(AC.UC_ARM_REG_R0))
            u.emu_stop(); return
        if addr == 0x40350978:
            st["stop"] = ("fallback", u.reg_read(AC.UC_ARM_REG_R0))
            u.emu_stop(); return

    uc.hook_add(UC_HOOK_CODE, ch)
    try:
        uc.emu_start(0x40351EE4, 0, count=2000)
    except UcError as exc:
        st["err"] = str(exc)
    return st


sf_init = run_fw(1, 0x40B1BA45)
sf_uninit = run_fw(1, 0x40B5E86E)
sf_other = run_fw(1, 0x40B1C04A)  # "C"
C.ok(
    "Q3-C19 Unicorn fw 0x40351EE4: argv 'init' → mode 1 → 0x40185F9C; 'uninit' → mode 2 → 0x40185F9C; other 'C' → fallback 0x40350978",
    sf_init["stop"] == ("mode_switch", 1)
    and sf_uninit["stop"] == ("mode_switch", 2)
    and sf_other["stop"] == ("fallback", 1),
    "init=%s uninit=%s other=%s" % (sf_init["stop"], sf_uninit["stop"], sf_other["stop"]),
)
sf_mut = run_fw(1, 0x40B1C04A, patches=[(0x40351F38, 0x40B1C04A)])
C.ok(
    "Q3-C19b MUTANT (address, fw compare pool 0x40351F38 'init'→'C'): argv 'C' now matches the first compare → mode 1 (compared string address is load-bearing)",
    sf_mut["stop"] == ("mode_switch", 1),
    sf_mut["stop"],
)
C.ok(
    "Q3-C20 ver 0x401EEEAC: reads pools 0x401EEECC=0x40B18886 'BR-07.01.03' / 0x401EEED0=0x40B18869 '\\nSP5K_RELEASE_VERSION  : %s\\n'; then 0x401EEED4=0x40B18892 'BASEFW_RELEASE_VERSION: %s\\n\\n' / 0x401EEED8=0x40B188AF 'BR26-37015'; prints via 0x40004064",
    ds(0x401EEEAC) == "push {r3, lr}"
    and ds(0x401EEEB0) == "ldr r1, [pc, #0x14]"
    and ds(0x401EEEB4) == "ldr r0, [pc, #0x14]"
    and ds(0x401EEEB8) == "bl #0x40004064"
    and ds(0x401EEEBC) == "ldr r0, [pc, #0x10]"
    and ds(0x401EEEC0) == "ldr r1, [pc, #0x10]"
    and ds(0x401EEEC8) == "b #0x40004064"
    and A(0x401EEECC) == 0x40B18886 and stra(0x40B18886) == "BR-07.01.03"
    and A(0x401EEED0) == 0x40B18869 and stra(0x40B18869) == "\nSP5K_RELEASE_VERSION  : %s\n"
    and A(0x401EEED4) == 0x40B18892 and stra(0x40B18892) == "BASEFW_RELEASE_VERSION: %s\n\n"
    and A(0x401EEED8) == 0x40B188AF and stra(0x40B188AF) == "BR26-37015",
)
C.ok(
    "Q3-C21 hwver 0x401EEEDC: mov r0,#0x2000; bl 0x40020D28; then bl 0x40295720, bl 0x40004BF4, tail b 0x40020ECC",
    ds(0x401EEEE0) == "mov r0, #0x2000"
    and ds(0x401EEEE4) == "bl #0x40020d28"
    and ds(0x401EEEF0) == "bl #0x40295720"
    and ds(0x401EEEF8) == "bl #0x40004bf4"
    and ds(0x401EEF04) == "b #0x40020ecc",
)
C.ok(
    "Q3-C22 mapExe 0x40296C08: argc>0 gate; frame sizing lsl r3,r7,#2; add r3,r3,#0xa; bic r3,r3,#7; sub sp,sp,r3; error pool 0x40296F34=0x40B31278 'Invaild Para argc:%d < 1\\n' at 0x40296C28/2C",
    ds(0x40296C0C) == "subs r7, r0, #0"
    and ds(0x40296C20) == "bgt #0x40296c34"
    and ds(0x40296C34) == "lsl r3, r7, #2"
    and ds(0x40296C38) == "add r3, r3, #0xa"
    and ds(0x40296C3C) == "bic r3, r3, #7"
    and ds(0x40296C40) == "sub sp, sp, r3"
    and A(0x40296F34) == 0x40B31278
    and stra(0x40B31278) == "Invaild Para argc:%d < 1\n"
    and ds(0x40296C28) == "ldr r0, [pc, #0x304]"
    and ds(0x40296C2C) == "bl #0x40004064",
)
C.ok(
    "Q3-C23 help 0x401EEF08: pool 0x401EF0F0=0x40FD1210; ldr r4,[r3,#4] list head; strcmp 0x40021768 per node at 0x401EEF2C; help field [r4,#8] read at 0x401EEF50",
    ds(0x401EEF0C) == "ldr r3, [pc, #0x1dc]"
    and A(0x401EF0F0) == 0x40FD1210
    and ds(0x401EEF18) == "ldr r4, [r3, #4]"
    and ds(0x401EEF2C) == "bl #0x40021768"
    and ds(0x401EEF50) == "ldr r5, [r4, #8]",
)
C.ok(
    "Q3-C24 parser 0x4004B428: ctype pointer pool 0x4004B60C=0x40D64100 via ldr r3,[pc,#0x194]; ldr ip,[r3]; sign cmp r3,#0x2d at 0x4004B4A0; base mov r6,r2 at 0x4004B450; 727 direct branches APP-wide = 724 BL + 3 B",
    ds(0x4004B470) == "ldr r3, [pc, #0x194]"
    and A(0x4004B60C) == 0x40D64100
    and ds(0x4004B478) == "ldr ip, [r3]"
    and ds(0x4004B4A0) == "cmp r3, #0x2d"
    and ds(0x4004B450) == "mov r6, r2"
    and len([1 for off in range(0, len(APP) - 4, 4)
             if L.branch_target(struct.unpack_from("<I", APP, off)[0], BASE + off) == 0x4004B428
             and (struct.unpack_from("<I", APP, off)[0] >> 28) != 0xF]) == 727
    and len([1 for off in range(0, len(APP) - 4, 4)
             if L.branch_target(struct.unpack_from("<I", APP, off)[0], BASE + off) == 0x4004B428
             and (struct.unpack_from("<I", APP, off)[0] >> 28) != 0xF
             and ((struct.unpack_from("<I", APP, off)[0] >> 24) & 0xF) == 0xB]) == 724,
)
# automated indicators over 323 nodes first 0x80 bytes
ind = {}
for label, target in (("parse", 0x4004B428), ("printf", 0x40004064)):
    hits = 0
    for nid, v in cen["nodes"].items():
        h = v[0][2]
        for off in range(0, 0x80, 4):
            x = L.u32(APP, h + off, BASE)
            cond = x >> 28
            op = (x >> 24) & 0xF
            if cond != 0xF and op in (0xA, 0xB):
                imm = x & 0xFFFFFF
                if imm & 0x800000:
                    imm -= 0x1000000
                if h + off + 8 + imm * 4 == target:
                    hits += 1
                    break
    ind[label] = hits
C.ok(
    "Q3-C25 automated indicators over all 323 handlers, first 0x80 bytes, direct B/BL (unconditional): parse 0x4004B428 = 194 (matches T-487 194); printf 0x40004064 = 250 (T-487 says 249; convention/window difference noted, non-material); BL-only parse 193/printf 176",
    ind["parse"] == 194 and ind["printf"] == 250,
    ind,
)


# ===========================================================================
# Q3-D  tiers / boot order
# ===========================================================================
print("\n-- Q3-D tiers / boot order --")

C.ok(
    "Q3-D1 APP Cmd creation: sysAppInit 0x400035FC ldr r3,[pc,#0x148]→pool 0x4000374C=0x40E38074; ldrb r4,[r3]; cmp r4,#0; beq 0x4000361C; 0x4000360C bl 0x401EFC90; zero path 0x40003700 bl 0x400F86F4 → 0x400F8758 bl 0x401EFC90 (and 0x400F8754 bl 0x401EFC80)",
    ds(0x400035FC) == "ldr r3, [pc, #0x148]"
    and A(0x4000374C) == 0x40E38074
    and ds(0x40003600) == "ldrb r4, [r3]"
    and ds(0x40003604) == "cmp r4, #0"
    and ds(0x40003608) == "beq #0x4000361c"
    and ds(0x4000360C) == "bl #0x401efc90"
    and ds(0x40003700) == "bl #0x400f86f4"
    and ds(0x400F8754) == "bl #0x401efc80"
    and ds(0x400F8758) == "bl #0x401efc90",
)
C.ok(
    "Q3-D2 APP CmdTaskInit 0x401EFC90 → CmdThreadEntry 0x401EFC38: thread create 0x4000C420 at 0x401EFCE4 with r1=#0x0e priority, name pool 0x401EFD4C='Cmd' (0x40B311BA), entry pool 0x401EFD48=0x401EFC38; CmdThreadEntry base FC18/chain/hooks then loop 0x401EFB1C; CmdTaskInit tail Wdg arm 0x401EFD24 bl 0x401EF13C",
    ds(0x401EFCDC) == "mov r1, #0xe"
    and ds(0x401EFCE4) == "bl #0x4000c420"
    and A(0x401EFD4C) == 0x40B311BA and stra(0x40B311BA) == "Cmd"
    and A(0x401EFD48) == 0x401EFC38
    and ds(0x401EFC40) == "bl #0x401efc18"
    and ds(0x401EFC44) == "bl #0x40295888"
    and ds(0x401EFC54) == "bl #0x40001d9c"
    and ds(0x401EFC58) == "bl #0x401efb1c"
    and ds(0x401EFD24) == "bl #0x401ef13c",
    "name=%r entry=%s" % (stra(0x40B311BA), hex(A(0x401EFD48))),
)
# registration-site reachability split (26 of 35 at Cmd start)
cmd_start_sites = [0x401EFC40, 0x401EFC28] + [
    s for s in FC18_SITES if s not in (0x401EFC40, 0x40345524)
]
C.ok(
    "Q3-D3 registration sites total = 35 (26 FC18 + 9 FB90); CmdThreadEntry chain reaches 26 of 35 sites (base FC18 0x401EFC40 + FB90 0x401EFC28 inside FC18 + 24 wrapper FC18 sites); unreached = 8 outside FB90 sites + UART FC18 site 0x40345524, matching tier-2 88 nodes",
    len(set(FC18_SITES + FB90_SITES)) == 35
    and len(cmd_start_sites) == 26
    and set(cmd_start_sites) == (set(FC18_SITES) - {0x40345524}) | {0x401EFC28}
    and FC18_SITES[0] == 0x401EFC40
    and all(s not in chain_targets for s in FB90_SITES[1:] + [0x40345520]),
    "sites=%d chain=%d" % (len(set(FC18_SITES + FB90_SITES)), len(cmd_start_sites)),
)
bss_tbl = A(0x40000798)
bss_start = ((A(bss_tbl + 0x1C) + 0x3F) & ~0x3F) + 0x40000000
bss_end = ((A(bss_tbl + 0x2C) + 0x3F) & ~0x3F) + 0x40000000
C.ok(
    "Q3-D4 boot order consistency: sysAppInit tick 0x400034A8 → UART 0x400034D0 → thrMboot create 0x4000354C → ... → Cmd create 0x4000360C (flag path) or 0x40003700→0x400F86F4→0x400F8758; F124 .bss zeroing loop (pools 0x40000B1C/B2C via table 0x40000B00) covers [0x40E37C00,0x40E68880), which includes boot flag 0x40E38074 (APP file byte 0x09, runtime-zeroed) and hook struct 0x40E37C00 (registered later in CmdThreadEntry, after zeroing)",
    br(0x400034A8) == 0x4000DFF4 and br(0x400034D0) == 0x4000E2E8
    and br(0x4000354C) == 0x4000F39C
    and (bss_start, bss_end) == (0x40E37C00, 0x40E68880)
    and bss_start <= 0x40E38074 < bss_end
    and APP[0xE38074] == 0x09,
    "bss=%s..%s table=%s APP[0xE38074]=0x%02x"
    % (hex(bss_start), hex(bss_end), hex(bss_tbl), APP[0xE38074]),
)

print()
raise SystemExit(C.finish())
