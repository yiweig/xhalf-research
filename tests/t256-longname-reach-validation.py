#!/usr/bin/env python3 -I
"""T-256 (XHF-439) independent validation of T-255 (T-253 amendment A3).

Re-derives V1..V9 from the hash-pinned 2.00 APP slice with own decoders
(no t255/t252/t249 imports), capstone as second decoder, the T-216 census,
and the real tools/h12/sidc-payload.py round body driven by an own
bytearray-window stub that models the long-name strcpy itself.

Run: python3 -I tests/t256-longname-reach-validation.py [--check]
Exit 0 iff every check passes.  Read-only; --plan/--check-image are dry-run.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
sys.path.insert(0, os.path.join(ROOT, "scripts", "disassembly"))

import xhalf  # noqa: E402
from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs  # noqa: E402

VA_BASE = 0x40000000
REC = 0x40E4DF02
VFS = 0x40E4E8A0
OBJ0 = 0x40E4E8B8
OBJ1 = 0x40E4ECE8
OBJ_SZ = 0x430
TABLE_END = 0x40E4F118
WRITER = 0x40034D48
WRITER_END = 0x40034F78
STRCPY = 0x40008D10
STATUS_FN = 0x4005C3B4
SETTER = 0x4002A790
CODE_A = (0x40E4E900, 0x40E4EAB0)
OUT_A = (0x40E4EB00, 0x40E4ECA0)
CODE_B = (0x40E4EF10, 0x40E4F0C0)
PINS = {
    "default": "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300",
    "merged": "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a",
    "readout": "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074",
    "memread": "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408",
    "check-image": "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157",
    "memread-b": "ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199",
}

checks: list[tuple[str, bool, str]] = []


def add(name: str, ok: bool, detail: str = "") -> None:
    checks.append((name, bool(ok), detail))
    if not ok or "--check" not in sys.argv:
        print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def w_at(s, va: int) -> int:
    return s.read_u32(s.va_to_off(va))


# ---- own A32 field decoders (independent of xhalf/capstone) ---------------
def ror32(v: int, n: int) -> int:
    n &= 31
    return ((v >> n) | (v << ((32 - n) & 31))) & 0xFFFFFFFF


def sdt_imm(w: int):
    """Single-data-transfer immediate. Returns dict or None."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x1:
        return None
    if (w >> 25) & 1:
        return None
    return dict(P=(w >> 24) & 1, U=(w >> 23) & 1, B=(w >> 22) & 1,
                W=(w >> 21) & 1, L=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rd=(w >> 12) & 0xF, imm=w & 0xFFF)


def dp_imm(w: int):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x0:
        return None
    if not ((w >> 25) & 1):
        return None
    return dict(opc=(w >> 21) & 0xF, S=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rd=(w >> 12) & 0xF,
                imm=ror32(w & 0xFF, ((w >> 8) & 0xF) * 2))


def dp_reg(w: int):
    """Data-processing register (bits27:26==00, bit25==0, not MOVW/MOVT)."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x0:
        return None
    if (w >> 25) & 1:
        return None
    # BX / BLX(reg) / BXJ share the DP-reg encoding tree (bits 27:4 fixed);
    # they are not data-processing and must not be counted as a compare.
    if (w & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF20, 0x012FFF30):
        return None
    if ((w >> 24) & 0xF) == 0x3 and ((w >> 20) & 0xF) in (0x0, 0x4):
        return None  # MOVW/MOVT
    # multiply / extra load-store have bits 7+4 == 1001 / 1SH1; exclude them
    # from the DP-reg class for the compare scan (they are not compares).
    if ((w >> 4) & 0xF) == 0x9 or ((w >> 4) & 0xF) in (0xB, 0xD, 0xF):
        # still DP-reg only if bits 27:25 == 000 and bit 4 == 0 in that family;
        # our scan range contains none of these as compares, so be strict:
        return None
    return dict(opc=(w >> 21) & 0xF, S=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rd=(w >> 12) & 0xF, Rm=w & 0xF)


def own_branch_target(w: int, va: int) -> int:
    imm24 = w & 0xFFFFFF
    if ((w >> 28) & 0xF) == 0xF:  # BLX(imm): H is bit 24 -> bit 1 of offset
        imm26 = (imm24 << 2) | (((w >> 24) & 1) << 1)
    else:
        imm26 = imm24 << 2
    if imm26 & 0x02000000:
        imm26 -= 1 << 26
    return (va + 8 + imm26) & 0xFFFFFFFF


md = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def cap(s, va: int) -> str:
    for ins in md.disasm(s.read(s.va_to_off(va), 4), va):
        return f"{ins.mnemonic} {ins.op_str}"
    return "<undecoded>"


def load_tool():
    path = os.path.join(ROOT, "tools", "h12", "sidc-payload.py")
    spec = importlib.util.spec_from_file_location("sidc_t256", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    s = xhalf.load_slice("app")  # fail-closed on SHA-256 / size
    idx = xhalf.FunctionIndex()
    blob = s.read(0, s.size)
    add("S0 slice hash pinned", s.sha256 == xhalf.APP_SHA256 and s.size == xhalf.APP_SIZE,
        f"{s.sha256[:16]} {s.size}")

    # ================= V1 the copy routine =================
    loop = {0x40008D10: 0xE1A03000, 0x40008D14: 0xE4D12001, 0x40008D18: 0xE4C32001,
            0x40008D1C: 0xE3520000, 0x40008D20: 0x1AFFFFFB, 0x40008D24: 0xE12FFF1E}
    add("V1.1 six words exact", all(w_at(s, va) == w for va, w in loop.items()),
        " ".join(f"{w_at(s, va):08X}" for va in sorted(loop)))
    add("V1.2 capstone agrees (mov/ldrb/strb/cmp/bne/bx)",
        cap(s, 0x40008D10) == "mov r3, r0"
        and cap(s, 0x40008D14) == "ldrb r2, [r1], #1"
        and cap(s, 0x40008D18) == "strb r2, [r3], #1"
        and cap(s, 0x40008D1C) == "cmp r2, #0"
        and cap(s, 0x40008D20) == "bne #0x40008d14"
        and cap(s, 0x40008D24) == "bx lr",
        f"{cap(s, 0x40008D14)} / {cap(s, 0x40008D18)}")
    f1, f2 = sdt_imm(w_at(s, 0x40008D14)), sdt_imm(w_at(s, 0x40008D18))
    add("V1.3 byte post-indexed by 1 (own SDT decoder)",
        f1 and f2 and f1["B"] == 1 and f1["L"] == 1 and f1["P"] == 0 and f1["Rn"] == 1
        and f1["Rd"] == 2 and f1["imm"] == 1 and f2["B"] == 1 and f2["L"] == 0
        and f2["P"] == 0 and f2["Rn"] == 3 and f2["Rd"] == 2 and f2["imm"] == 1,
        "ldrb r2,[r1],#1 / strb r2,[r3],#1")
    # own scan: every compare/test (DP-imm and DP-reg) in the 6 words
    cmps = []
    for va in range(STRCPY, STRCPY + 0x18, 4):
        w = w_at(s, va)
        d = dp_imm(w)
        if d and d["opc"] in (0x8, 0x9, 0xA, 0xB):
            cmps.append(va)
        r = dp_reg(w)
        if r and r["opc"] in (0x8, 0x9, 0xA, 0xB):
            cmps.append(va)
    add("V1.4 the only test is cmp r2,#0 (own DP-imm+DP-reg scan)",
        cmps == [0x40008D1C] and dp_imm(w_at(s, 0x40008D1C))["Rn"] == 2
        and dp_imm(w_at(s, 0x40008D1C))["imm"] == 0,
        f"cmps={[hex(x) for x in cmps]}")
    add("V1.5 bne target is the loop head; bx lr returns (three decoders agree)",
        own_branch_target(w_at(s, 0x40008D20), 0x40008D20) == 0x40008D14
        and xhalf.branch_target(w_at(s, 0x40008D20), 0x40008D20) == 0x40008D14
        and w_at(s, 0x40008D24) == 0xE12FFF1E,
        "bne -> 0x40008D14, bx lr")
    # negative control: the word after bx lr is not part of the routine's test
    add("V1.6 negative control: no counter/limit (r2 is written before it is read; "
        "callee uses only r0/r1 as inputs)",
        (w_at(s, 0x40008D14) >> 12 & 0xF) == 2  # ldrb dest r2 (write-first)
        and (w_at(s, 0x40008D10) >> 12 & 0xF) == 3  # mov r3,r0 (dst derived from r0)
        and not any(dp_imm(w_at(s, va)) and dp_imm(w_at(s, va))["Rd"] == 4
                    for va in range(STRCPY, STRCPY + 0x18, 4)),
        "r2 write-first; no r4/counter register touched")
    # decoder control: a known BL word decodes to its known target
    add("V1.7 decoder control: BL at 0x40034E28 -> 0x40008D10 (own + xhalf + capstone)",
        own_branch_target(w_at(s, 0x40034E28), 0x40034E28) == STRCPY
        and xhalf.branch_target(w_at(s, 0x40034E28), 0x40034E28) == STRCPY
        and cap(s, 0x40034E28) == "bl #0x40008d10",
        "three decoders agree")

    # ================= V2 call site and gate =================
    pins = {0x40034E0C: 0xE5C43000, 0x40034E10: 0xE5951014, 0x40034E14: 0xE5913030,
            0x40034E18: 0xE3530020, 0x40034E1C: 0x9A000002, 0x40034E20: 0xE1A00004,
            0x40034E24: 0xE281109C, 0x40034E28: 0xEBFF4FB8}
    add("V2.1 eight words exact", all(w_at(s, va) == w for va, w in pins.items()),
        " ".join(f"{va:08X}={w_at(s, va):08X}" for va in sorted(pins)))
    add("V2.2 capstone agrees (strb/ldr/ldr/cmp/bls/mov/add/bl)",
        cap(s, 0x40034E0C) == "strb r3, [r4]"
        and cap(s, 0x40034E14) == "ldr r3, [r1, #0x30]"
        and cap(s, 0x40034E18) == "cmp r3, #0x20"
        and cap(s, 0x40034E1C) == "bls #0x40034e2c"
        and cap(s, 0x40034E20) == "mov r0, r4"
        and cap(s, 0x40034E24) == "add r1, r1, #0x9c",
        f"{cap(s, 0x40034E1C)}")
    add("V2.3 bls is LS (skip when node+0x30 <= 0x20) and lands past the call",
        (w_at(s, 0x40034E1C) >> 28) == 0x9
        and own_branch_target(w_at(s, 0x40034E1C), 0x40034E1C) == 0x40034E2C
        and xhalf.branch_target(w_at(s, 0x40034E1C), 0x40034E1C) == 0x40034E2C,
        "cond=9 (LS), target 0x40034E2C")
    # dst is status base: r4 = mov r4,r1 at entry, never rewritten before the gate
    r4_writes = []
    for va in range(WRITER, 0x40034E2C, 4):
        ins = cap(s, va)
        m = ins.split(" ")[0]
        if m.startswith(("cmp", "cmn", "tst", "teq", "b", "bl")):
            continue
        dest = ins.split(" ")[1].rstrip(",") if " " in ins else ""
        # capstone op_str first operand: parse after mnemonic
        ops = ins[len(m):].strip()
        dest = ops.split(",")[0].strip()
        if dest == "r4":
            r4_writes.append(va)
    add("V2.4 dst is the status base (r4=mov r4,r1 at 0x40034D54, only r4 write)",
        w_at(s, 0x40034D54) == 0xE1A04001 and r4_writes == [0x40034D54]
        and cap(s, 0x40034E20) == "mov r0, r4",
        f"r4 writes={[hex(x) for x in r4_writes]}")
    add("V2.5 no length prepared (mov/add write only r0/r1; callee takes 2 args)",
        ((w_at(s, 0x40034E20) >> 12) & 0xF) == 0
        and ((w_at(s, 0x40034E24) >> 12) & 0xF) == 1
        and dp_imm(w_at(s, 0x40034E24))["opc"] == 0x4
        and dp_imm(w_at(s, 0x40034E24))["imm"] == 0x9C,
        "Rd=r0/r1, add imm 0x9c")
    add("V2.6 gate is not a clamp (the following copy has no limit; V1.4)",
        (w_at(s, 0x40034E18) >> 16 & 0xF) == 3
        and dp_imm(w_at(s, 0x40034E18))["imm"] == 0x20,
        "cmp r3,#0x20 consumes only the gate field")

    # ================= V3 the field =================
    add("V3.1 builder hands (dst=node+0x9c, size=0x200)",
        w_at(s, 0x40064B64) == 0xE3A02C02 and w_at(s, 0x40064B78) == 0xE285B09C
        and w_at(s, 0x40064B7C) == 0xE58D2004 and w_at(s, 0x40064B8C) == 0xE58DB000
        and cap(s, 0x40064B64) == "mov r2, #0x200"
        and cap(s, 0x40064B78) == "add fp, r5, #0x9c",
        "mov r2,#0x200; add fp,r5,#0x9c; str [sp,#4]/[sp]")
    # frame arithmetic: builder 9 pushes (0x24) + sub 0xEC; dispatcher 0x24+0x1C=0x40;
    # FAT parser 0x24+0x14=0x38.  Verify prologue words + capstone.
    add("V3.2 frames map [sp+0x38]=dst,[sp+0x3c]=0x200 at the conversion call",
        w_at(s, 0x40064804) == 0xE92D4FF0 and w_at(s, 0x40064808) == 0xE24DD0EC
        and w_at(s, 0x40064708) == 0xE92D4FF0 and w_at(s, 0x4006470C) == 0xE24DD01C
        and w_at(s, 0x40065B4C) == 0xE92D4FF0 and w_at(s, 0x40065B50) == 0xE24DD014
        and w_at(s, 0x40065D60) == 0xE59D0038 and w_at(s, 0x40065D64) == 0xE59D103C
        and cap(s, 0x40065D60) == "ldr r0, [sp, #0x38]"
        and cap(s, 0x40065D64) == "ldr r1, [sp, #0x3c]",
        "9 pushes + 0x14 = 0x38 (FAT parser)")
    add("V3.3 units are bytes (NUL at dst[r0]; r0 is a byte count)",
        w_at(s, 0x40065D70) == 0xE59D2038 and w_at(s, 0x40065D74) == 0xE050A003
        and w_at(s, 0x40065D78) == 0xE7C23000
        and cap(s, 0x40065D78) == "strb r3, [r2, r0]",
        "ldr r2,[sp,#0x38]; subs sl,r0,#0; strb r3,[r2,r0]")
    add("V3.4 compare independently bounds the field at 0x200",
        w_at(s, 0x400641C8) == 0xE3540C02 and w_at(s, 0x400641CC) == 0x2A000009
        and w_at(s, 0x400641D4) == 0xE5D3309C
        and cap(s, 0x400641C8) == "cmp r4, #0x200"
        and cap(s, 0x400641D4) == "ldrb r3, [r3, #0x9c]",
        "cmp r4,#0x200; bhs; ldrb [r3,#0x9c]")
    add("V3.5 field is [node+0x9c,node+0x29c) = 0x200 B",
        0x29C - 0x9C == 0x200 and w_at(s, 0x40064B64) == 0xE3A02C02,
        "0x9c..0x29c")

    # ================= V4 FS-type split =================
    add("V4.1 record+0x29c selects the parser (4 -> exFAT, else FAT)",
        w_at(s, 0x40064740) == 0xE5D7829C and w_at(s, 0x4006474C) == 0xE3580004
        and w_at(s, 0x40064750) == 0x11A08002 and w_at(s, 0x40064754) == 0x01A08003
        and w_at(s, 0x400647F4) == 0x4007F4C0 and w_at(s, 0x400647F8) == 0x40065B4C
        and cap(s, 0x40064740) == "ldrb r8, [r7, #0x29c]",
        "ldrb r8,[r7,#0x29c]; cmp #4; movne/moveq r8")
    add("V4.2 node builder writes node+0x30 = out<<5",
        w_at(s, 0x40064C74) == 0xE1A02282 and w_at(s, 0x40064C78) == 0xE5852030
        and cap(s, 0x40064C74) == "lsl r2, r2, #5"
        and cap(s, 0x40064C78) == "str r2, [r5, #0x30]",
        "lsl r2,#5; str [r5,#0x30]")
    add("V4.3 exFAT out = 0x85 byte1 (GeneralSecondaryFlags) -> (flags+1)<<5",
        w_at(s, 0x4007F0F4) == 0xE5D43001 and w_at(s, 0x4007F0F8) == 0xE5863000
        and w_at(s, 0x4007F2DC) == 0xE5963000 and w_at(s, 0x4007F2E4) == 0xE2833001
        and w_at(s, 0x4007F2E8) == 0xE1A03283 and w_at(s, 0x4007F2EC) == 0xE5853030
        and cap(s, 0x4007F2E4) == "add r3, r3, #1"
        and cap(s, 0x4007F2E8) == "lsl r3, r3, #5",
        "ldrb [r4,#1]; str [r6]; ldr/add/lsl/str [r5,#0x30]")
    add("V4.4 exFAT fills node+0x9c NUL-terminated (memcpy + NUL at +len)",
        w_at(s, 0x4007F800) == 0xE287009C
        and own_branch_target(w_at(s, 0x4007F804), 0x4007F804) == 0x40008B8C
        and w_at(s, 0x4007F808) == 0xE5993004 and w_at(s, 0x4007F810) == 0xE0873003
        and w_at(s, 0x4007F814) == 0xE5C3209C
        and cap(s, 0x4007F800) == "add r0, r7, #0x9c"
        and cap(s, 0x4007F814) == "strb r2, [r3, #0x9c]",
        "add r0,r7,#0x9c; bl memcpy; NUL at node+0x9c+len")
    # FAT raw pins (evidence, not the outcome)
    add("V4.5 FAT raw pins: out=1 store and the gate triple",
        w_at(s, 0x40065DC8) == 0xE3A03001 and w_at(s, 0x40065DCC) == 0xE5883000
        and w_at(s, 0x40065E3C) == 0xE35A0001 and w_at(s, 0x40065E40) == 0x02877001
        and w_at(s, 0x40065E44) == 0x05887000
        and cap(s, 0x40065DC8) == "mov r3, #1"
        and cap(s, 0x40065E3C) == "cmp sl, #1",
        "mov/str 1; cmp sl,#1; addeq r7,#1; streq [r8]")
    # The decisive FAT evidence: sl counts chunks in the loop but is OVERWRITTEN
    # to a boolean before the gate, while r7 is the total chunk count.
    add("V4.6 FAT sl DOES count chunks in the loop (add sl,#1; cmp sl,r7; blt)",
        w_at(s, 0x40065CF0) == 0xE28AA001 and w_at(s, 0x40065CF4) == 0xE15A0007
        and w_at(s, 0x40065CF8) == 0xBA000005
        and own_branch_target(w_at(s, 0x40065CF8), 0x40065CF8) == 0x40065D14,
        "loop increment/compare")
    add("V4.7 FAT sl is OVERWRITTEN to boolean (r0!=0) before the gate -- "
        "T-255's sl-at-gate reading is invalid",
        w_at(s, 0x40065D6C) == 0xE3A03000 and w_at(s, 0x40065D74) == 0xE050A003
        and w_at(s, 0x40065D7C) == 0x13A0A001
        and cap(s, 0x40065D74) == "subs sl, r0, r3"
        and cap(s, 0x40065D7C) == "movne sl, #1",
        "mov r3,#0; subs sl,r0,#0; movne sl,#1 (sl = (byte_count!=0))")
    add("V4.8 FAT r7 is the total LFN chunk count (mla stride 26, mul length 13*seq, "
        "checksum add sl check)",
        w_at(s, 0x40065C70) == 0xE029B39C and w_at(s, 0x40065D4C) == 0xE0030793
        and w_at(s, 0x40065CB4) == 0xE083300A and w_at(s, 0x40065CB8) == 0xE1570003
        and cap(s, 0x40065C70) == "mla sb, ip, r3, fp"
        and cap(s, 0x40065D4C) == "mul r3, r3, r7",
        "sb=fp+26*(r7-1); r3=13*r7; r3+sl==r7 check")
    # r7 writes between seq load and gate: only addeq at the gate (capstone scan,
    # excluding compares).  This is the preservation-scope statement.
    r7_writes = []
    for va in range(0x40065C38, 0x40065E44, 4):
        ins = cap(s, va)
        m = ins.split(" ")[0]
        if m.startswith(("cmp", "cmn", "tst", "teq")):
            continue
        ops = ins[len(m):].strip()
        dest = ops.split(",")[0].strip() if ops else ""
        if dest == "r7":
            r7_writes.append(va)
    add("V4.9 r7 is not rewritten between the seq load and the gate "
        "(only addeq at 0x40065E40; preservation across the two calls is the "
        "named residual, not a scanned write)",
        r7_writes == [0x40065E40], f"r7 writes={[hex(x) for x in r7_writes]}")

    # ================= V5 the buffer =================
    add("V5.1 FAT op copies status+0 and status+0x200 with the same strcpy",
        w_at(s, 0x40059AF4) == 0xE1A01007 and w_at(s, 0x40059AF8) == 0xE1A00006
        and own_branch_target(w_at(s, 0x40059AFC), 0x40059AFC) == STRCPY
        and w_at(s, 0x40059B00) == 0xE2860C02 and w_at(s, 0x40059B04) == 0xE2871C02
        and own_branch_target(w_at(s, 0x40059B08), 0x40059B08) == STRCPY
        and cap(s, 0x40059B00) == "add r0, r6, #0x200",
        "out+0<-status+0; out+0x200<-status+0x200")
    add("V5.2 exFAT twin repeats the shape",
        own_branch_target(w_at(s, 0x4005E3FC), 0x4005E3FC) == STRCPY
        and w_at(s, 0x4005E400) == 0xE2860C02
        and own_branch_target(w_at(s, 0x4005E408), 0x4005E408) == STRCPY,
        "same two-strcpy shape")
    d = s.decode_word(0x4005C3B8)
    d2 = s.decode_word(0x4005C438)
    add("V5.3 FUN_4005C3B4 returns VFS+0x18 (states 1/3) / 0x40E4ECE8 (state 2)",
        d.pool_value == VFS and d2.pool_value == OBJ1
        and w_at(s, 0x4005C404) == 0xE3530002 and w_at(s, 0x4005C40C) == 0xE3530003
        and w_at(s, 0x4005C418) == 0x02840018 and w_at(s, 0x4005C430) == 0xE2840018
        and cap(s, 0x4005C418) == "addeq r0, r4, #0x18",
        f"VFS={d.pool_value:#x} obj1={d2.pool_value:#x}")
    add("V5.4 stride 0x430 and table end 0x40E4F118 (FUN_4005C44C re-derives it)",
        OBJ1 - OBJ0 == 0x430 and OBJ0 + 2 * 0x430 == TABLE_END and TABLE_END == VFS + 0x878
        and w_at(s, 0x4005C458) == 0xE2833E43
        and cap(s, 0x4005C458) == "add r3, r3, #0x430",
        "0x430 stride, end exact")

    # ================= V6 reach arithmetic =================
    def touches(obj: int, L: int, lo: int, hi: int) -> bool:
        return obj < hi and lo < obj + L
    min_code = next(L for L in range(1, 0x202) if touches(OBJ0, L, *CODE_A))
    min_out = next((L for L in range(1, 0x202) if touches(OBJ0, L, *OUT_A)), None)
    add("V6.1 code [0x40E4E900,0x40E4EAB0) is [+0x48,+0x1F8) inside object 0's buffer",
        CODE_A[0] - OBJ0 == 0x48 and CODE_A[1] - OBJ0 == 0x1F8
        and OBJ0 <= CODE_A[0] and CODE_A[1] <= OBJ0 + 0x200,
        f"+{CODE_A[0]-OBJ0:#x}..+{CODE_A[1]-OBJ0:#x}")
    add("V6.2 first code byte at L=0x49 (72 chars); 71-char boundary writes none",
        min_code == 0x49 and not touches(OBJ0, 0x48, *CODE_A) and touches(OBJ0, 0x49, *CODE_A),
        f"min L={min_code:#x}")
    add("V6.3 full code cover needs L=0x1F8 (503 chars)",
        CODE_A[1] - OBJ0 == 0x1F8 and touches(OBJ0, 0x1F8, *CODE_A)
        and not touches(OBJ0, 0x1F7, CODE_A[1] - 1, CODE_A[1]),
        "covers [code_lo,code_hi) exactly")
    add("V6.4 legal 255-char name (L=0x100) covers 0xB8 of the 0x1B0 code bytes",
        min(CODE_A[1], OBJ0 + 0x100) - CODE_A[0] == 0xB8,
        "0xB8 B")
    add("V6.5 output needs L>=0x249 (584 chars) -> unreachable within 0x200",
        OUT_A[0] - OBJ0 == 0x248 and min_out is None
        and touches(OBJ0, 0x249, *OUT_A) and not touches(OBJ0, 0x248, *OUT_A),
        f"min_out={min_out}, need 0x249")
    add("V6.6 object 1 sits above both regions -> unreachable",
        OBJ1 > OUT_A[1] and not touches(OBJ1, 0x200, *CODE_A) and not touches(OBJ1, 0x200, *OUT_A),
        f"obj1 {OBJ1:#x} > out_hi {OUT_A[1]:#x}")

    # ================= V7 exposure =================
    words_all = list(struct.iter_unpack("<I", blob[: len(blob) & ~3]))
    sites = []
    for i, (v,) in enumerate(words_all):
        if ((v >> 28) & 0xF) == 0xF or ((v >> 25) & 0x7) != 0x5:
            continue
        if not ((v >> 24) & 1):
            continue
        va = VA_BASE + i * 4
        if xhalf.branch_target(v, va) == WRITER:
            sites.append(va)
    want_sites = [0x40059AD0, 0x40059C1C, 0x40059D88, 0x40059F48, 0x4005A59C,
                  0x4005A964, 0x4005E3D0, 0x4005E51C, 0x4005E688, 0x4005E860,
                  0x4005EE44, 0x4005F1E0]
    add("V7.1 twelve direct-BL sites (own whole-slice scan)",
        sorted(sites) == sorted(want_sites), f"n={len(sites)}")
    fat_slots = {0x94: 0x4005A428, 0x98: 0x40059D34, 0x9C: 0x40059C00,
                 0xA8: 0x4005A8DC, 0xB0: 0x40059F10, 0xD4: 0x40059AB4}
    ex_slots = {0x38: 0x4005ECD0, 0x3C: 0x4005E634, 0x40: 0x4005E500,
                0x4C: 0x4005F158, 0x54: 0x4005E81C, 0x78: 0x4005E3B4}
    add("V7.2 op tables hold the 6+6 functions",
        all(w_at(s, 0x40D64F40 + k) == v for k, v in fat_slots.items())
        and all(w_at(s, 0x40D65040 + k) == v for k, v in ex_slots.items()),
        "FAT 0x40D64F40 / exFAT 0x40D65040")
    ok_first = True
    for site in sites:
        rec = idx.by_addr(site)
        if rec is None:
            ok_first = False
            break
        tgts = []
        for va in range(rec["va"], rec["end_va"], 4):
            w = w_at(s, va)
            if ((w >> 28) & 0xF) == 0xF or ((w >> 25) & 0x7) != 0x5 or not ((w >> 24) & 1):
                continue
            tgts.append((va, xhalf.branch_target(w, va)))
        st = [va for va, t in tgts if t == STATUS_FN]
        wr = [va for va, t in tgts if t == WRITER]
        if not st or not wr or min(st) > min(wr):
            ok_first = False
    add("V7.3 every enclosing function calls FUN_4005C3B4 before the writer (12/12)",
        ok_first, "status BL precedes writer BL in each function")
    add("V7.4 VFS+0x10 group inits to flags 3 (set) and only set-calls are seen here",
        w_at(s, 0x4005BE08) == 0xE3A01003 and w_at(s, 0x4005BE0C) == 0xE3A02000
        and w_at(s, 0x4005BE10) == 0xE5840010
        and own_branch_target(w_at(s, 0x4005BE14), 0x4005BE14) == SETTER
        and w_at(s, 0x4005C424) == 0xE5940010 and w_at(s, 0x4005C428) == 0xE3A01002
        and own_branch_target(w_at(s, 0x4005C42C), 0x4005C42C) == SETTER
        and w_at(s, 0x4005C47C) == 0xE5920010 and w_at(s, 0x4005C480) == 0xE3A02000
        and own_branch_target(w_at(s, 0x4005C484), 0x4005C484) == SETTER,
        "init r1=3,r2=0; set r1=2; set r1=1<<k,r2=0")
    # setter semantics: real target 0x40058890 tst r2,#2 -> beq set path (orr)
    add("V7.5 setter option bit1 selects set(orr) vs clear(and) -- r2=0 is set",
        w_at(s, 0x400588A4) == 0xE3120002 and w_at(s, 0x400588AC) == 0x0A00000E
        and own_branch_target(w_at(s, 0x400588AC), 0x400588AC) == 0x400588EC
        and w_at(s, 0x400588F8) == 0xE181C00C
        and cap(s, 0x400588F8) == "orr ip, r1, ip"
        and w_at(s, 0x4005C3F8) == 0xE2502000,
        "tst r2,#2/beq->orr; subs r2,r0,#0 gives r2=0 at 0x4005C42C")
    # scoped negative: indexed setter callers containing the VFS literal
    setter_sites = []
    for i, (v,) in enumerate(words_all):
        if ((v >> 28) & 0xF) == 0xF or ((v >> 25) & 0x7) != 0x5:
            continue
        va = VA_BASE + i * 4
        if xhalf.branch_target(v, va) == SETTER:
            setter_sites.append(va)
    with_vfs = 0
    for va in setter_sites:
        rec = idx.by_addr(va)
        if rec is None:
            continue
        seg = s.read(s.va_to_off(rec["va"]), rec["end_va"] - rec["va"])
        if any(struct.unpack_from("<I", seg, k)[0] == VFS for k in range(0, len(seg) - 3, 4)):
            with_vfs += 1
    add("V7.6 scoped negative: no indexed setter caller contains the VFS literal "
        "(blind spots: unindexed/computed/passed-in group pointer)",
        with_vfs == 0, f"setter sites={len(setter_sites)} with_vfs={with_vfs}")
    add("V7.7 live corroboration: 2026-12-01 write at 0x40E4EAB8 = object0+0x200",
        OBJ0 + 0x200 == 0x40E4EAB8
        and b"USBSTR.TXT" in open(os.path.join(ROOT, "research", "captures",
                                               "memread-stage1-diff-2026-12-01.txt"), "rb").read(),
        "observed short-name write corroborates object 0 selection")

    # ================= V8 spans and placement =================
    # own writer store scan: SDT-imm stores + capstone strd + memcpy/bl targets
    stores = []
    for va in range(WRITER, WRITER_END, 4):
        f = sdt_imm(w_at(s, va))
        if f and f["L"] == 0 and f["P"] == 1 and f["W"] == 0:
            stores.append((va, f["Rn"], f["imm"] if f["U"] else -f["imm"],
                           1 if f["B"] else 4))
    base4 = sorted({(off, sz) for (_va, rn, off, sz) in stores if rn == 4})
    cursor = sorted({(off, sz) for (_va, rn, off, sz) in stores if rn in (2, 0)})
    add("V8.1 writer single stores by base (own SDT scan)",
        base4 == [(0, 1), (0x400, 1), (0x401, 1), (0x402, 1), (0x403, 1),
                  (0x404, 1), (0x405, 1), (0x418, 4), (0x428, 4)]
        and cursor == [(0x200, 1)],
        f"base4={[(hex(o), sz) for o, sz in base4]} cursor={cursor}")
    add("V8.2 strd at +0x420 (ip) and memcpy 0x10 to +0x406",
        w_at(s, 0x40034E58) == 0xE3A0CE42 and w_at(s, 0x40034E5C) == 0xE18420FC
        and cap(s, 0x40034E5C) == "strd r2, r3, [r4, ip]"
        and w_at(s, 0x40034E38) == 0xE2840B01 and w_at(s, 0x40034E3C) == 0xE2800006
        and w_at(s, 0x40034E64) == 0xE3A02010
        and own_branch_target(w_at(s, 0x40034E70), 0x40034E70) == 0x40008B8C,
        "mov ip,#0x420; strd; +0x400+6 len 0x10 memcpy")
    unsafe = []
    for base in (OBJ0, OBJ1):
        unsafe += [(base + 0x000, base + 0x200), (base + 0x200, base + 0x210),
                   (base + 0x400, base + 0x406), (base + 0x406, base + 0x416),
                   (base + 0x418, base + 0x41C), (base + 0x420, base + 0x428),
                   (base + 0x428, base + 0x42C)]
    mid0, mid1 = (OBJ0 + 0x210, OBJ0 + 0x400), (OBJ1 + 0x210, OBJ1 + 0x400)
    add("V8.3 mid-spans are [obj+0x210,obj+0x400) = 0x1F0 each; object0 mid contains output",
        mid0[1] - mid0[0] == 0x1F0 and mid1[1] - mid1[0] == 0x1F0
        and mid0 == (0x40E4EAC8, 0x40E4ECB8) and mid1 == (0x40E4EEF8, 0x40E4F0E8)
        and mid0[0] <= OUT_A[0] and OUT_A[1] <= mid0[1],
        f"{mid0} / {mid1}")
    add("V8.4 layout-B code lies in object1 mid-span with 0x18/0x28 margins, "
        "disjoint from every writer byte",
        mid1[0] <= CODE_B[0] and CODE_B[1] <= mid1[1]
        and CODE_B[0] - mid1[0] == 0x18 and mid1[1] - CODE_B[1] == 0x28
        and not any(lo < CODE_B[1] and CODE_B[0] < hi for lo, hi in unsafe),
        "[0x40E4EF10,0x40E4F0C0) vs [0x40E4EEF8,0x40E4F0E8)")
    add("V8.5 T-252 largest span [0x40E4E8B9,0x40E4EAB8) is INSIDE object0 name buffer",
        OBJ0 <= 0x40E4E8B9 and 0x40E4EAB8 <= OBJ0 + 0x200
        and any(lo < 0x40E4EAB8 and 0x40E4E8B9 < hi for lo, hi in unsafe),
        "unsafe, not safe")
    import t216_window_map as t216  # noqa: E402
    wm = t216.WindowMap()
    wm.analyse()

    def census(lo: int, hi: int):
        def hit(a, b):
            return a < hi and lo < b
        acc = [a for a in wm.accesses if hit(a["addr"], a["addr"] + max(a["size"], a["span"] or 0))]
        ch = [c for c in wm.chases if hit(c["slot"], c["slot"] + 4)]
        ind = [i for i in wm.indirects if i["slot"] is not None and hit(i["slot"], i["slot"] + 4)]
        calls = []
        for c in wm.calls:
            for a in c.get("args", []):
                if a.get("kind") == "addr" and hit(a["value"], a["value"] + 4):
                    calls.append((c["site"], a["value"]))
                    break
        # audit T-255's computed hit: use the record's own size, not a fixed 4
        comp = {c["site"] for c in wm.computed if hit(c["base"], c["base"] + max(c["size"], 4))}
        return acc, ch, ind, calls, comp
    acc, ch, ind, calls, comp = census(*CODE_B)
    add("V8.6 census over B span: 0/0/0/0/0 (with size-aware computed audit)",
        not acc and not ch and not ind and not calls and not comp,
        f"{len(acc)}/{len(ch)}/{len(ind)}/{len(calls)}/{len(comp)}")
    addrs = {a["addr"] for a in wm.accesses}
    add("V8.7 census positive controls visible (0x40E4F130, 0x40E4F11C)",
        0x40E4F130 in addrs and 0x40E4F11C in addrs, "seen")

    # ================= V9 tool mode + stub =================
    tool_path = os.path.join(ROOT, "tools", "h12", "sidc-payload.py")
    for name, args in (("default", ["--plan"]), ("merged", ["--plan", "--merged"]),
                       ("readout", ["--plan", "--readout"]), ("memread", ["--plan", "--memread"]),
                       ("check-image", ["--check-image"]), ("memread-b", ["--plan", "--memread-b"])):
        p = subprocess.run([sys.executable, "-I", tool_path] + args, capture_output=True)
        got = hashlib.sha256(p.stdout).hexdigest()
        add(f"V9.hash {name}", p.returncode == 0 and got == PINS[name], got[:16])
    for name, args in (("memread", ["--check-image", "--memread"]),
                       ("memread-b", ["--check-image", "--memread-b"])):
        p = subprocess.run([sys.executable, "-I", tool_path] + args, capture_output=True, text=True)
        add(f"V9.check-image {name} PASS", p.returncode == 0 and "PASS" in p.stdout,
            p.stdout.strip().splitlines()[-1] if p.stdout else f"rc {p.returncode}")

    mod = load_tool()
    add("V9.1 tool image unchanged (93 words, sha pinned, B constants present)",
        len(mod.MR_IMAGE_WORDS) == 93
        and mod.MR_IMAGE_SHA256 == "10ef71212811c79a32320b8435643c612191128da45f89bd54c07727b1899542"
        and mod.MR_B_A_OFF == 0x100E and mod.MR_B_A_VA == 0x40E4EF10
        and (mod.MR_CODE_SPAN, mod.MR_OUT_OFF, mod.MR_OUT_LEN) == (0x1B0, 0x0BFE, 0x1A0),
        "unchanged image, B at 0x40E4EF10")

    # ---- own stub: bytearray window, own strcpy model, real round body ----
    class Win:
        """Window as raw bytes indexed by window offset: byte VA = REC+off."""
        def __init__(self):
            self.buf = bytearray(0x2000)

        def word(self, off):
            return struct.unpack_from("<I", self.buf, off)[0]

        def set_word(self, off, val):
            struct.pack_into("<I", self.buf, off, val & 0xFFFFFFFF)

        def block(self, off):
            return [self.word(off + 4 * i) for i in range(4)]

        def set_block(self, off, ws):
            for i, w in enumerate(ws):
                self.set_word(off + 4 * i, w)

        def strcpy_at_va(self, va: int, data: bytes):
            """Model 0x40008D10: copy bytes until NUL inclusive, from va."""
            off0 = va - REC
            for i, b in enumerate(data):
                self.buf[off0 + i] = b
                if b == 0:
                    break

    class Link:
        def __init__(self, dev):
            self.dev = dev

        def read16(self, off):
            return 0x2001, [0x2001] + self.dev.win.block(off)

        def write16(self, off, ws):
            self.dev.win.set_block(off, ws)
            return 0x2001, [0x2001] + list(ws)

        def reconnect(self, reason):
            pass

        def close_session(self):
            pass

        def close(self):
            pass

    class Dev:
        def __init__(self, m, long_name: bytes | None = None):
            self.m = m
            self.win = Win()
            self.long_name = long_name
            self.heads = [0x40E60000, 0x41A00000]
            # live-observed CP15/CPSR snapshot values (Stage-1 capture)
            self.cp15 = [0x0000001F, 0x410FC075, 0x80000000, 0x8444C004, 0x0A200023,
                         0x20C5187D, 0x00000040, 0x3F00404A, 0x00000000, 0x00000021,
                         0x00000001, 0x00000000, 0x00000000, 0x40000000, 0x00000000]
            self.win.set_block(m.HOOK_OFF, m.FAMILY)
            self.win.set_word(m.RO_HEADS_OFF, self.heads[0])
            self.win.set_word(m.RO_HEADS_OFF + 4, self.heads[1])
            self.win.set_word(m.RO_TAIL_OFF, 0x4D)

        def link(self):
            return Link(self)

        def _payload_once(self):
            m, O = self.m, self.m.MR_OUT_OFF
            def w(off):
                return self.win.word(O + off)

            def s(off, val):
                self.win.set_word(O + off, val)
            before = w(m.MR_COUNTER_OFF)
            s(m.MR_COUNTER_OFF, (before + 1) & 0xFFFFFFFF)
            if before != m.MR_SEED:
                return
            if w(m.MR_REQ_MAGIC_OFF) != m.MR_REQ_MAGIC:
                s(m.MR_RES_STATE_OFF, m.MR_RES_BAD_REQ)
                return
            mode = w(m.MR_REQ_MODE_OFF)
            a0, a1 = w(m.MR_REQ_ARG0_OFF), w(m.MR_REQ_ARG1_OFF)
            a2 = w(m.MR_REQ_ARG2_OFF)
            if mode > 0 or w(m.MR_REQ_CHECK_OFF) != m.mr_request_check(mode, a0, a1, a2):
                s(m.MR_RES_STATE_OFF, m.MR_RES_BAD_REQ)
                return
            for k, val in enumerate(self.cp15):
                s(m.MR_DATA_OFF + 4 * k, val)
            s(m.MR_RES_COUNT_OFF, len(self.cp15))
            s(m.MR_RES_SUM_OFF, sum(self.cp15) & 0xFFFFFFFF)
            s(m.MR_RES_MAGIC_OFF, m.MR_RES_MAGIC)
            s(m.MR_RES_ARG0_OFF, a0)
            s(m.MR_RES_ARG1_OFF, a1)
            s(m.MR_RES_STATE_OFF, m.MR_RES_DONE)

        def unmount(self):
            target = self.win.word(self.m.HOOK_OFF + 4)
            if target == self.m.MERGED_GADGET:
                # observed short-name write at object0+0x200 (V7.7)
                self.win.strcpy_at_va(OBJ0 + 0x200, b"USBSTR.TXT\x00")
                # modelled long-name strcpy at object0+0 (V1/V2/V3)
                if self.long_name is not None:
                    self.win.strcpy_at_va(OBJ0, self.long_name + b"\x00")
                self.heads = [0x40E60400, 0x41A00400]
            elif target == self.m.MR_A_VA:
                self._payload_once()
                self.heads = [self.heads[0] + 0x2A0, self.heads[1] + 0x2A0]
            else:
                raise AssertionError(f"unexpected hook target {target:#x}")
            self.win.set_word(self.m.RO_HEADS_OFF, self.heads[0])
            self.win.set_word(self.m.RO_HEADS_OFF + 4, self.heads[1])

    def run_stub(m, dev):
        n = [0]

        def confirm():
            n[0] += 1
            if n[0] in (1, 3):
                dev.unmount()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = m._round_body_memread(dev.link(), {}, confirm, 0, 0, 0)
        return rc

    A_OFF, A_VA = 0x09FE, 0x40E4E900
    # layout A (tool default): 71-char boundary -> 0
    add("V9.2 layout A + 71-char name -> rc 0 (boundary control)",
        run_stub(mod, Dev(mod, b"A" * 71)) == 0, "L=0x48 ends at code start")
    add("V9.3 layout A + 72-char name -> rc 115 (RC_MR_MERGED_STATE)",
        run_stub(mod, Dev(mod, b"A" * 72)) == 115, "L=0x49 hits first code byte")
    add("V9.4 layout A + short-name only -> rc 0 (control)",
        run_stub(mod, Dev(mod)) == 0, "observed case passes")
    # layout B via the tool's own switch
    saved = (mod.MR_A_OFF, mod.MR_A_VA)
    try:
        mod.use_memread_layout_b()
        add("V9.5 layout B active (tool switch sets 0x100E/0x40E4EF10)",
            (mod.MR_A_OFF, mod.MR_A_VA) == (0x100E, 0x40E4EF10), "B constants")
        add("V9.6 layout B + 200-char name -> rc 0",
            run_stub(mod, Dev(mod, b"B" * 200)) == 0, "outside both name buffers")
        add("V9.7 layout B + short-name only -> rc 0 (regression)",
            run_stub(mod, Dev(mod)) == 0, "rc 0")
        # B->A mutation: put the code back inside object 0's buffer
        mod.MR_A_OFF, mod.MR_A_VA = A_OFF, A_VA
        add("V9.8 B->A mutation + 200-char name -> rc 115 (mitigation, not stub)",
            run_stub(mod, Dev(mod, b"B" * 200)) == 115, "rc 115")
    finally:
        mod.MR_A_OFF, mod.MR_A_VA = saved

    bad = [c for c in checks if not c[1]]
    print(f"\nT-256: {len(checks) - len(bad)}/{len(checks)} checks PASS, {len(bad)} FAIL")
    for name, _, detail in bad:
        print(f"  FAIL: {name}  ({detail})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
