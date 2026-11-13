#!/usr/bin/env python3
"""T-055 independent validation of T-054 (register-restore / memory attributes).

Read-only, offline. Verifies SHA-256 of the two approved 2.00 slices, then
re-decodes load-bearing A32 words with decoders written independently for
this task (no import of scripts/disassembly/t054_lib.py). Capstone 5.0.7 is
used only as a second decoder on the same words. Whole-slice censuses use
raw 4-byte aligned scans (A32) plus explicit Thumb-2 BL/MOVW spot scans so
that data-word contamination is reported, not hidden.

Exit 0 iff every check passes. Prints one FAIL line per failed check.
"""
import hashlib
import struct
import sys

APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
BASE = 0x40000000


class Harness:
    def __init__(self):
        self.n = 0
        self.fail = 0

    def eq(self, label, got, want):
        self.n += 1
        if got != want:
            self.fail += 1
            print(f"FAIL {label}: got {got!r} want {want!r}")
        return got == want

    def ok(self, label, cond, detail=""):
        self.n += 1
        if not cond:
            self.fail += 1
            print(f"FAIL {label} {detail}")
        return bool(cond)

    def done(self):
        print(f"[t055] {self.n - self.fail}/{self.n} checks passed, {self.fail} failures")
        return 0 if self.fail == 0 else 1


def load(path, want):
    with open(path, "rb") as fh:
        data = fh.read()
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise SystemExit(f"hash mismatch {path}: {got} != {want}")
    print(f"hash OK {path} {len(data)}B sha256={got}")
    return data


def u32(data, va, base=BASE):
    return struct.unpack_from("<I", data, va - base)[0]


def u32off(data, off):
    return struct.unpack_from("<I", data, off)[0]


def cstr(data, va, base=BASE):
    off = va - base
    if off < 0 or off >= len(data):
        return None
    return data[off:off + 256].split(b"\x00")[0].decode("ascii", "replace")


# ------------------------------------------------------------------ decoders
# All decoders below were written from the ARM ARM encoding layouts for this
# validation, not copied from t054_lib. Field names follow the manual:
#   MCR/MRC: [27:24]=1110, [23:21]=opc1, [20]=L, [19:16]=CRn, [15:12]=Rt,
#            [11:8]=coproc, [7:5]=opc2, [4]=1, [3:0]=CRm, cond != 1111

def b_branch(w, addr):
    if ((w >> 25) & 7) != 5:
        return None
    cond = (w >> 28) & 0xF
    imm24 = w & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    pc = addr + 8
    if cond == 0xF:
        h = (w >> 24) & 1
        return ("BLX", (pc + (imm24 << 2) + (h << 1)) & 0xFFFFFFFF)
    return ("BL" if (w >> 24) & 1 else "B", (pc + (imm24 << 2)) & 0xFFFFFFFF)


def b_ldr_lit(w, addr):
    """LDR (literal) Rt,[PC,#+/-imm12]. Returns (Rt, slot). Handles U=0/1."""
    if ((w >> 26) & 3) != 1:  # 01 class
        return None
    if ((w >> 25) & 1) != 0:  # I must be 0 (immediate)
        return None
    p = (w >> 24) & 1
    u = (w >> 23) & 1
    b = (w >> 22) & 1
    wb = (w >> 21) & 1
    ld = (w >> 20) & 1
    if p != 1 or b != 0 or wb != 0 or ld != 1:
        return None
    rn = (w >> 16) & 0xF
    if rn != 0xF:
        return None
    rt = (w >> 12) & 0xF
    imm = w & 0xFFF
    slot = (addr + 8 + imm) & 0xFFFFFFFF if u else (addr + 8 - imm) & 0xFFFFFFFF
    return (rt, slot)


def b_ldr_imm(w):
    """LDR Rt,[Rn,#imm12] with P=1,U=1,B=0,W=0,L=1. Returns (Rt,Rn,imm)."""
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) != 0:
        return None
    if ((w >> 24) & 1) != 1 or ((w >> 23) & 1) != 1:
        return None
    if ((w >> 22) & 1) != 0:  # B must be 0 (reject LDRB)
        return None
    if ((w >> 21) & 1) != 0 or ((w >> 20) & 1) != 1:
        return None
    return ((w >> 12) & 0xF, (w >> 16) & 0xF, w & 0xFFF)


def b_mov16(w):
    """MOVW/MOVT (A32). Returns (kind, Rt, imm16) or None."""
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 24) & 0xF) != 0x3:
        return None
    sel = (w >> 20) & 0xF
    if sel not in (0x0, 0x4):
        return None
    imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    return ("MOVW" if sel == 0 else "MOVT", (w >> 12) & 0xF, imm16)


def b_cp15(w):
    """MCR/MRC field split. Returns dict or None. cond==1111 is NOT decoded
    (unconditional coprocessor space is a different encoding family)."""
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 24) & 0xF) != 0xE:
        return None
    if ((w >> 4) & 1) != 1:
        return None
    return {
        "opc1": (w >> 21) & 7,
        "L": (w >> 20) & 1,
        "CRn": (w >> 16) & 0xF,
        "Rt": (w >> 12) & 0xF,
        "cp": (w >> 8) & 0xF,
        "opc2": (w >> 5) & 7,
        "CRm": w & 0xF,
    }


def b_thumb_bl(hw1, hw2, addr):
    if (hw1 >> 11) != 0x1E:
        return None
    if ((hw2 >> 14) & 3) != 3 or ((hw2 >> 12) & 1) != 1:
        return None
    s = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    i1 = 1 - (j1 ^ s)
    i2 = 1 - (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if imm & (1 << 24):
        imm -= (1 << 25)
    return (addr + 4 + imm) & 0xFFFFFFFF


def b_thumb_mov(hw1, hw2):
    if (hw1 >> 11) != 0x1E:
        return None
    op = (hw1 >> 4) & 0x3F
    if op not in (0x24, 0x2C):
        return None
    i = (hw1 >> 10) & 1
    imm16 = ((hw1 & 0xF) << 12) | (i << 11) | (((hw2 >> 12) & 7) << 8) | (hw2 & 0xFF)
    return ("MOVW" if op == 0x24 else "MOVT", (hw2 >> 8) & 0xF, imm16)


def main():
    chk = Harness()
    APP = load(APP_PATH, APP_SHA)
    UPD = load(UPD_PATH, UPD_SHA)

    # ------------------------------------------------ decoder controls
    # Branch: forward, self, BLX H=1 (distinct word from T-054's control).
    chk.eq("ctrl B fwd", b_branch(0xEA000000, 0x40000000), ("B", 0x40000008))
    chk.eq("ctrl B self", b_branch(0xEAFFFFFE, 0x40000000), ("B", 0x40000000))
    chk.eq("ctrl BLX H=1 zero-imm", b_branch(0xFB000000, 0x40000000), ("BLX", 0x4000000A))
    chk.eq("ctrl BLX H=0 zero-imm", b_branch(0xFA000000, 0x40000000), ("BLX", 0x40000008))
    chk.eq("ctrl BLX H=1 existing word", b_branch(0xFBFBFBFF, 0x402A49D0), ("BLX", 0x401A39D6))
    chk.eq("ctrl MOV not branch", b_branch(0xE1A00000, 0x40000000), None)
    # LDR literal positive and negative; LDRB must be rejected.
    chk.eq("ctrl LDR-lit +", b_ldr_lit(0xE59F0004, 0x40000000), (0, 0x4000000C))
    chk.eq("ctrl LDR-lit -", b_ldr_lit(0xE51F0004, 0x40000000), (0, 0x40000004))
    chk.eq("ctrl LDRB-lit rejected", b_ldr_lit(0xE5DF0004, 0x40000000), None)
    chk.eq("ctrl LDR-imm ok", b_ldr_imm(0xE59330C4), (3, 3, 0xC4))
    chk.eq("ctrl LDRB-imm rejected", b_ldr_imm(0xE5D330C4), None)
    # MOVW/MOVT: imm4:imm12 split, same-Rt requirement is caller-side.
    chk.eq("ctrl MOVW zero", b_mov16(0xE3000000), ("MOVW", 0, 0))
    chk.eq("ctrl MOVW 0x1234", b_mov16(0xE3012234), ("MOVW", 2, 0x1234))
    chk.eq("ctrl MOVT 0x4000", b_mov16(0xE3444000), ("MOVT", 4, 0x4000))
    chk.eq("ctrl MOVW cond=F rejected", b_mov16(0xF3002234), None)
    chk.eq("ctrl MOV not MOVW", b_mov16(0xE1A00001), None)
    # CP15: MPIDR vs MIDR, PRRR, DFAR, CBAR; cond=F and ASCII rejected.
    chk.eq("ctrl MPIDR fields", b_cp15(0xEE103FB0),
           {"opc1": 0, "L": 1, "CRn": 0, "Rt": 3, "cp": 15, "opc2": 5, "CRm": 0})
    chk.eq("ctrl MIDR opc2", b_cp15(0xEE100F10)["opc2"], 0)  # MIDR is c0,c0,0
    chk.eq("ctrl PRRR fields", b_cp15(0xEE0A3F12),
           {"opc1": 0, "L": 0, "CRn": 10, "Rt": 3, "cp": 15, "opc2": 0, "CRm": 2})
    chk.eq("ctrl CBAR opc1", b_cp15(0xEE8F3F10)["opc1"], 4)
    chk.eq("ctrl CP15 cond=F rejected", b_cp15(0xFE86FF3B), None)
    # ASCII word decodes as MCR to coproc 9 (not CP15); filter must exclude it.
    chk.eq("ctrl ASCII cp!=15", b_cp15(0x2E66695F)["cp"], 9)
    chk.eq("ctrl MOV not CP15", b_cp15(0xE1A00000), None)
    # Negative: shifted-offset word must not equal the cited DFAR word.
    chk.eq("ctrl shifted word", u32off(APP, 0x7F10 + 1), 0x8CEE063F)
    chk.ok("ctrl shifted not DFAR word", u32off(APP, 0x7F11) != 0xEE063F10)
    # Thumb BL round-trip: encode target 0x40007E58 from 0x40000000.
    # S=0, imm25 = target-(addr+4) = 0x7E54; I1=I2=0 => J1=J2=1.
    imm25 = 0x40007E58 - (0x40000000 + 4)
    chk.eq("ctrl Thumb BL imm", imm25, 0x7E54)
    hw1 = (0x1E << 11) | (0 << 10) | ((imm25 >> 12) & 0x3FF)
    hw2 = (0x3 << 14) | (1 << 13) | (1 << 12) | (1 << 11) | ((imm25 >> 1) & 0x7FF)
    chk.eq("ctrl Thumb BL decode", b_thumb_bl(hw1, hw2, 0x40000000), 0x40007E58)
    chk.eq("ctrl Thumb MOVW decode", b_thumb_mov(0xF241, 0x2022), ("MOVW", 0, 0x1222))

    # ------------------------------------------------ A1 gates / dispatcher
    chk.eq("A1 reset MPIDR word", u32(APP, 0x40000F3C), 0xEE100FB0)
    chk.eq("A1 reset MPIDR c0,c0,5", b_cp15(0xEE100FB0),
           {"opc1": 0, "L": 1, "CRn": 0, "Rt": 0, "cp": 15, "opc2": 5, "CRm": 0})
    chk.eq("A1 reset ands", u32(APP, 0x40000F40), 0xE2100003)
    chk.eq("A1 reset bne", b_branch(u32(APP, 0x40000F44), 0x40000F44), ("B", 0x40000F4C))
    chk.eq("A1 reset ldr hook", b_ldr_lit(u32(APP, 0x40000F4C), 0x40000F4C), (0, 0x40000F78))
    chk.eq("A1 hook slot", u32(APP, 0x40000F78), 0x40000060)
    chk.eq("A1 hook word", u32(APP, 0x40000060), 0x4000148C)
    chk.eq("A1 reset bxne word", u32(APP, 0x40000F58), 0x112FFF10)
    chk.eq("A1 amp MPIDR word", u32(APP, 0x40001494), 0xEE103FB0)
    chk.eq("A1 amp tst", u32(APP, 0x40001498), 0xE3130003)
    chk.eq("A1 amp gate", b_branch(u32(APP, 0x4000149C), 0x4000149C), ("B", 0x400014AC))
    chk.eq("A1 amp movw 0x20B word", u32(APP, 0x400014B8), 0xE300620B)
    chk.eq("A1 amp movw imm", b_mov16(0xE300620B), ("MOVW", 6, 0x20B))
    chk.eq("A1 amp cmp", u32(APP, 0x400014D8), 0xE1520006)
    chk.eq("A1 amp bne-skip word", u32(APP, 0x400014DC), 0x1A000003)
    chk.eq("A1 amp bne-skip target", b_branch(0x1A000003, 0x400014DC), ("B", 0x400014F0))
    chk.eq("A1 restoreA call word", u32(APP, 0x400014E0), 0xEB001A5C)
    chk.eq("A1 restoreA call", b_branch(0xEB001A5C, 0x400014E0), ("BL", 0x40007E58))
    chk.eq("A1 post trap", b_branch(u32(APP, 0x400014EC), 0x400014EC), ("B", 0x400014EC))
    chk.eq("A1 restoreB cmp word", u32(APP, 0x400014F4), 0xE3520F82)
    chk.eq("A1 restoreB call", b_branch(u32(APP, 0x400014FC), 0x400014FC), ("BL", 0x4000826C))
    chk.eq("A1 reloop", b_branch(u32(APP, 0x40001500), 0x40001500), ("B", 0x400014C0))
    chk.eq("A1 amp last word", u32(APP, 0x4000176C), 0xE8BD85F0)
    chk.eq("A1 amp pool after", u32(APP, 0x40001770), 0x40ADA52B)
    # Handshake: initiator sev-poll, restorer wfe + 0x30B store.
    chk.eq("A1 init dsb", u32(APP, 0x40007DFC), 0xF57FF04F)
    chk.eq("A1 init sev", u32(APP, 0x40007E00), 0xE320F004)
    chk.eq("A1 restorer wfe", u32(APP, 0x40007E74), 0xE320F002)
    chk.eq("A1 restorer movw 0x30B", b_mov16(u32(APP, 0x40007EA8)), ("MOVW", 3, 0x30B))
    chk.eq("A1 restorer str 0x30B", u32(APP, 0x40007EAC), 0xE5853000)
    chk.eq("A1 init movw 0x20B post", b_mov16(u32(APP, 0x40007DEC)), ("MOVW", 3, 0x20B))
    chk.eq("A1 init movw 0x30B poll", b_mov16(u32(APP, 0x40007DF4)), ("MOVW", 4, 0x30B))
    chk.eq("A1 MMIO store", u32(APP, 0x40007DC4), 0xE58322F4)
    chk.eq("A1 MMIO vals", (u32(APP, 0x40007DBC), u32(APP, 0x40007DC0)),
           (0xE3A03201, 0xE3A02101))
    # Log strings (literal slots -> rodata).
    chk.eq("A1 str wait", cstr(APP, 0x40ADBA22), "[CPU1]wait cpu0 wakeup cpu1 to fastboot ...\n")
    chk.eq("A1 str wakeup", cstr(APP, 0x40ADBA4F), "[CPU1]cpu0 wakeup cpu1 to fastboot ...\n")
    chk.eq("A1 str disable", cstr(APP, 0x40ADBA77), "[CPU1]disable mmu\n")
    chk.eq("A1 str fastBoot", cstr(APP, 0x40ADB87A), "fastBoot")
    chk.eq("A1 str badPC", cstr(APP, 0x40ADBA0D), "[error]bad PC %s %d\n")
    for site, slot, want in [
        (0x40007E6C, 0x40007FAC, 0x40ADBA22),
        (0x40007E7C, 0x40007FB0, 0x40ADBA4F),
        (0x40007EB8, 0x40007FB4, 0x40ADBA77),
    ]:
        chk.eq(f"A1 str slot {site:08X}", b_ldr_lit(u32(APP, site), site)[1], slot)
        chk.eq(f"A1 str val {slot:08X}", u32(APP, slot), want)

    # ------------------------------------------------ A2/A4 tables
    chk.eq("A2 struct slot", u32(APP, 0x40007FA8), 0x40E48C60)
    chk.eq("A2 entry slot", u32(APP, 0x40007FB8), 0x40E48C70)
    chk.eq("A2 entry load", u32(APP, 0x40007E60), 0xE5934010)
    chk.eq("A2 entry load decode", b_ldr_imm(0xE5934010), (4, 3, 0x10))
    chk.eq("A2 bx r4", u32(APP, 0x40007F88), 0xE12FFF14)
    tableA = [
        (0x40007ED4, 0xEE023F10, 0xC4, (0, 2, 0, 0)),
        (0x40007EE0, 0xEE023F30, 0xC8, (0, 2, 0, 1)),
        (0x40007EEC, 0xEE023F50, 0xCC, (0, 2, 0, 2)),
        (0x40007EF8, 0xEE033F10, 0xD0, (0, 3, 0, 0)),
        (0x40007F04, 0xEE053F10, 0xD4, (0, 5, 0, 0)),
        (0x40007F10, 0xEE063F10, 0xD8, (0, 6, 0, 0)),
        (0x40007F1C, 0xEE053F30, 0xDC, (0, 5, 0, 1)),
        (0x40007F28, 0xEE063F50, 0xE0, (0, 6, 0, 2)),
        (0x40007F34, 0xEE0A3F12, 0xE4, (0, 10, 2, 0)),
        (0x40007F40, 0xEE0A3F32, 0xE8, (0, 10, 2, 1)),
        (0x40007F4C, 0xEE8F3F10, 0xEC, (4, 15, 0, 0)),
        (0x40007F58, 0xEE0D3F30, 0xF0, (0, 13, 0, 1)),
        (0x40007F64, 0xEE013F30, 0xC0, (0, 1, 0, 1)),
        (0x40007F70, 0xEE013F10, 0xBC, (0, 1, 0, 0)),
    ]
    for va, word, off, fields in tableA:
        chk.eq(f"A tableA mcr {va:08X}", u32(APP, va), word)
        chk.eq(f"A tableA load {va-4:08X}", b_ldr_imm(u32(APP, va - 4)), (3, 3, off))
        d = b_cp15(word)
        chk.eq(f"A tableA fields {va:08X}", (d["opc1"], d["CRn"], d["CRm"], d["opc2"]), fields)
        chk.eq(f"A tableA L=0 Rt3 {va:08X}", (d["L"], d["Rt"], d["cp"]), (0, 3, 15))
    chk.eq("A SCTLR-clear is mcr", u32(APP, 0x40007EC8), 0xEE013F10)
    chk.eq("A last body word", u32(APP, 0x40007FA4), 0xE8BD8038)
    chk.eq("A no bx lr in body",
           [va for va in range(0x40007E58, 0x40007FA8, 4) if u32(APP, va) == 0xE12FFF1E], [])
    tableB = [
        (0x40008300, 0xEE023F10, 0xB4, (0, 2, 0, 0)),
        (0x40008308, 0xEE023F30, 0xB8, (0, 2, 0, 1)),
        (0x40008310, 0xEE023F50, 0xBC, (0, 2, 0, 2)),
        (0x40008318, 0xEE033F10, 0xC0, (0, 3, 0, 0)),
        (0x40008320, 0xEE053F10, 0xC4, (0, 5, 0, 0)),
        (0x40008328, 0xEE063F10, 0xC8, (0, 6, 0, 0)),
        (0x40008330, 0xEE053F30, 0xCC, (0, 5, 0, 1)),
        (0x40008338, 0xEE063F50, 0xD0, (0, 6, 0, 2)),
        (0x40008340, 0xEE0A3F12, 0xD4, (0, 10, 2, 0)),
        (0x40008348, 0xEE0A3F32, 0xD8, (0, 10, 2, 1)),
        (0x40008350, 0xEE8F3F10, 0xDC, (4, 15, 0, 0)),
        (0x40008358, 0xEE0D3F30, 0xE0, (0, 13, 0, 1)),
        (0x40008360, 0xEE013F30, 0xB0, (0, 1, 0, 1)),
        (0x40008368, 0xEE013F10, 0xAC, (0, 1, 0, 0)),
    ]
    for va, word, off, fields in tableB:
        chk.eq(f"B tableB mcr {va:08X}", u32(APP, va), word)
        chk.eq(f"B tableB load {va-4:08X}", b_ldr_imm(u32(APP, va - 4)), (3, 4, off))
        d = b_cp15(word)
        chk.eq(f"B tableB fields {va:08X}", (d["opc1"], d["CRn"], d["CRm"], d["opc2"]), fields)
    chk.eq("B entry load", u32(APP, 0x40008294), 0xE5945000)
    chk.eq("B bx r5", u32(APP, 0x4000837C), 0xE12FFF15)
    chk.eq("B last body word", u32(APP, 0x4000838C), 0xE8BD8070)
    chk.eq("B no bx lr in body",
           [va for va in range(0x4000826C, 0x40008390, 4) if u32(APP, va) == 0xE12FFF1E], [])
    # Mailbox geometry: decode the helper returns + adds, do not just do Python math.
    chk.eq("geom A", u32(APP, 0x40D5DC40), 0xFC)
    chk.eq("geom B", u32(APP, 0x40D5DC44), 0x100)
    chk.eq("geom loader 1", b_ldr_lit(u32(APP, 0x40002B38), 0x40002B38), (3, 0x40002B50))
    chk.eq("geom loader 2", b_ldr_lit(u32(APP, 0x40002B68), 0x40002B68), (3, 0x40002B80))
    chk.eq("geom ptr", u32(APP, 0x40002B50), 0x40D5DC40)
    # Helper bodies: [base] vs [base+4].
    chk.eq("helper1 ldr", u32(APP, 0x40002B48), 0xE5930000)
    chk.eq("helper2 ldr", u32(APP, 0x40002B78), 0xE5930004)
    # RestoreA mailbox adds.
    chk.eq("A mailbox add1", u32(APP, 0x40007EA0), 0xE2855101)
    chk.eq("A mailbox add2", u32(APP, 0x40007EA4), 0xE2855901)
    # RestoreB base adds.
    chk.eq("B base add1", u32(APP, 0x4000828C), 0xE2844101)
    chk.eq("B base add2", u32(APP, 0x40008290), 0xE2844C41)

    # ------------------------------------------------ A3 origin
    chk.eq("A3 loader base ldr", b_ldr_lit(u32(APP, 0x40007978), 0x40007978), (6, 0x40007D48))
    chk.eq("A3 loader base val", u32(APP, 0x40007D48), 0x40E48C60)
    chk.eq("A3 len 0xF4 word", u32(APP, 0x40007998), 0xE3A020F4)
    chk.eq("A3 dst mov", u32(APP, 0x4000799C), 0xE1A00006)
    chk.eq("A3 src mov", u32(APP, 0x40007994), 0xE1A01007)
    chk.eq("A3 memcpy call", b_branch(u32(APP, 0x400079A0), 0x400079A0), ("BL", 0x40008B8C))
    chk.eq("A3 magic cmp", u32(APP, 0x40007964), 0xE353001F)
    chk.eq("A3 read len 0x200", u32(APP, 0x4000793C), 0xE3A01C02)
    chk.eq("A3 sl add 0x40000", u32(APP, 0x4000797C), 0xE28AA701)
    # Device method: bl 0x40021AF0 -> blx r3 (two sites).
    chk.eq("A3 method bl", b_branch(u32(APP, 0x40007938), 0x40007938), ("BL", 0x40021AF0))
    chk.eq("A3 blx r3 #1", u32(APP, 0x4000794C), 0xE12FFF33)
    chk.eq("A3 blx r3 #2", u32(APP, 0x40007990), 0xE12FFF33)
    # sl = [0x40E48C24] + [0x40E48C20] via two literal loads + add.
    chk.eq("A3 sl lit1", b_ldr_lit(u32(APP, 0x400078EC), 0x400078EC), (3, 0x40007D38))
    chk.eq("A3 sl lit2", b_ldr_lit(u32(APP, 0x400078F8), 0x400078F8), (3, 0x40007D3C))
    chk.eq("A3 sl vals", (u32(APP, 0x40007D38), u32(APP, 0x40007D3C)), (0x40E48C24, 0x40E48C20))
    chk.eq("A3 sl add", u32(APP, 0x40007900), 0xE08AA003)
    # +0xF4 separate field (outside 0xF4 copy).
    chk.eq("A3 +0xF4 store", u32(APP, 0x40007AC4), 0xE58300F4)
    # memcpy candidate behaves as (dst,src,len) copy: alignment prologue + loops.
    chk.eq("A3 memcpy push", u32(APP, 0x40008B8C), 0xE92D4001)
    # Call-chain edges (bounded linear chain).
    chk.eq("chain G->F", b_branch(u32(APP, 0x40007770), 0x40007770), ("BL", 0x40007264))
    chk.eq("chain stage->G", b_branch(u32(APP, 0x400032B4), 0x400032B4), ("BL", 0x40007760))
    chk.eq("chain F->release", b_branch(u32(APP, 0x400073C4), 0x400073C4), ("BL", 0x40007D80))
    chk.eq("chain release->loader", b_branch(u32(APP, 0x40007D84), 0x40007D84), ("BL", 0x400078E8))

    # ------------------------------------------------ whole-slice censuses
    def words(data):
        for off in range(0, len(data) - 3, 4):
            yield BASE + off, u32off(data, off)

    def branch_hits(data, want):
        out = {t: [] for t in want}
        for va, w in words(data):
            r = b_branch(w, va)
            if r and r[1] in out:
                out[r[1]].append((r[0], va))
        return out

    targets = [0x40007E58, 0x4000826C, 0x40007D80, 0x400078E8, 0x4000148C,
               0x40007264, 0x40007760, 0x40003200, 0x40002FEC]
    hits = branch_hits(APP, set(targets))
    chk.eq("census restoreA", hits[0x40007E58], [("BL", 0x400014E0)])
    chk.eq("census restoreB", hits[0x4000826C], [("BL", 0x400014FC)])
    chk.eq("census amp direct", hits[0x4000148C], [])
    chk.eq("census release", hits[0x40007D80], [("BL", 0x400073C4)])
    chk.eq("census loader", hits[0x400078E8], [("BL", 0x40007D84)])
    chk.eq("census F", hits[0x40007264], [("BL", 0x40007770)])
    chk.eq("census G", hits[0x40007760], [("BL", 0x400032B4)])
    chk.eq("census stage B", sorted(hits[0x40003200]), [("B", 0x400080D4), ("B", 0x40008414)])
    chk.eq("census ampPMCore", sorted(hits[0x40002FEC]),
           [("BL", 0x40008088), ("BL", 0x400083FC), ("BL", 0x40008420), ("BL", 0x400084A8)])
    chk.eq("census UPD restoreA", branch_hits(UPD, {0x40007E58})[0x40007E58], [])

    def raw_hits(data, v):
        needle = struct.pack("<I", v)
        out, i = [], 0
        while True:
            i = data.find(needle, i)
            if i < 0:
                break
            if i % 4 == 0:
                out.append(BASE + i)
            i += 1
        return out

    chk.eq("lit restoreA", raw_hits(APP, 0x40007E58), [])
    chk.eq("lit restoreB", raw_hits(APP, 0x4000826C), [])
    chk.eq("lit amp", raw_hits(APP, 0x4000148C), [0x40000060, 0x4030129C])
    chk.eq("lit arch", raw_hits(APP, 0x40007D80), [])
    # Unaligned control: 0x40003200 bytes occur once at offset%4==1 (data), not a literal.
    idx = APP.find(struct.pack("<I", 0x40003200))
    chk.eq("lit stage unaligned", idx % 4, 1)
    chk.eq("lit stage aligned", raw_hits(APP, 0x40003200), [])
    # Blob base literals (all aligned).
    chk.eq("blobA lits", raw_hits(APP, 0x40E48C60), [0x40007D48, 0x40007E4C, 0x40007FA8])
    chk.eq("blobB lits", raw_hits(APP, 0x5FC04100), [])
    chk.eq("blobA+0x10 lit", raw_hits(APP, 0x40E48C70), [0x40007FB8])

    # MOVW/MOVT: broader same-Rt within 64 bytes (vs T-054 +-8 any-Rt).
    def mov_hits_broad(data, want):
        found = []
        n = len(data)
        for off in range(0, n - 3, 4):
            m = b_mov16(u32off(data, off))
            if not m or m[0] != "MOVW":
                continue
            for fwd in range(4, 68, 4):
                o2 = off + fwd
                if o2 + 3 >= n:
                    break
                m2 = b_mov16(u32off(data, o2))
                if m2 and m2[0] == "MOVT" and m2[1] == m[1]:
                    if ((m2[2] << 16) | m[2]) in want:
                        found.append(((BASE + off, BASE + o2, (m2[2] << 16) | m[2])))
                    break
        return found

    chk.eq("mov broad APP", mov_hits_broad(APP, set(targets)), [])
    # Thumb BL to restore targets (2-aligned scan of whole APP).
    thumb_hits = []
    for off in range(0, len(APP) - 3, 2):
        hw1, hw2 = struct.unpack_from("<HH", APP, off)
        t = b_thumb_bl(hw1, hw2, BASE + off)
        if t in (0x40007E58, 0x4000826C, 0x4000148C):
            thumb_hits.append((BASE + off, t))
    chk.eq("thumb BL to restore/amp", thumb_hits, [])

    # CP15 census (cond==AL counted here; cond==F excluded by decoder).
    def cp15_list(data):
        out = []
        for va, w in words(data):
            d = b_cp15(w)
            if d and d["cp"] == 15:
                out.append((va, w, d))
        return out

    app_cp = cp15_list(APP)
    upd_cp = cp15_list(UPD)
    # PRRR/NMRR: opc1=0,L=0,CRn=10,CRm=2,opc2 in 0/1, ANY Rt (broader than T-054 Rt=3).
    prrr = sorted(va for va, w, d in app_cp
                  if d["opc1"] == 0 and d["L"] == 0 and d["CRn"] == 10 and d["CRm"] == 2
                  and d["opc2"] in (0, 1))
    chk.eq("census PRRR/NMRR any-Rt", prrr, [0x40007F34, 0x40007F40, 0x40008340, 0x40008348])
    # c6 writes: opc1=0 (DFAR/IFAR family). CRm!=0 must be zero among writes.
    c6_w = [(va, w, d) for va, w, d in app_cp if d["CRn"] == 6 and d["L"] == 0 and d["opc1"] == 0]
    chk.eq("census c6 opc1=0 writes", sorted(va for va, w, d in c6_w),
           [0x40007F10, 0x40007F28, 0x40008328, 0x40008338])
    chk.eq("census c6 opc1=0 CRm!=0 writes",
           [va for va, w, d in c6_w if d["CRm"] != 0], [])
    chk.eq("census c6 CRm/opc2", sorted((d["CRm"], d["opc2"]) for va, w, d in c6_w),
           [(0, 0), (0, 0), (0, 2), (0, 2)])
    # Raw shaped counts (for transparency; data-contaminated). This decoder
    # excludes cond==1111, so counts are 28/53 vs T-054's cond-inclusive 30/59.
    raw_c6_mcr = [x for x in app_cp if x[2]["CRn"] == 6 and x[2]["L"] == 0]
    chk.eq("census raw c6 MCR count (data-contaminated)", len(raw_c6_mcr), 28)
    raw_c10 = [x for x in app_cp if x[2]["CRn"] == 10]
    chk.eq("census raw c10 count (data-contaminated)", len(raw_c10), 53)
    # UPD.
    chk.eq("UPD c10 total", [x for x in upd_cp if x[2]["CRn"] == 10], [])
    chk.eq("UPD c6 writes", [x for x in upd_cp if x[2]["CRn"] == 6 and x[2]["L"] == 0], [])
    chk.eq("UPD c6 reads", [(hex(va), d["CRm"], d["opc2"]) for va, w, d in upd_cp
                             if d["CRn"] == 6 and d["L"] == 1],
           [("0x4007f020", 0, 2), ("0x4007f034", 0, 0)])
    chk.eq("UPD IFSR pair", u32(UPD, 0x4007F024), 0xEE155F30)
    chk.eq("UPD DFSR pair", u32(UPD, 0x4007F038), 0xEE155F10)
    # Reset path subset: no PRRR/NMRR/c6 writes in [0x40000EC0,0x400010A0).
    reset_cp = [(va, d) for va, w, d in app_cp if 0x40000EC0 <= va < 0x400010A0]
    chk.eq("reset PRRR/NMRR writes", [va for va, d in reset_cp
                                      if d["CRn"] == 10 and d["L"] == 0], [])
    chk.eq("reset c6 writes", [va for va, d in reset_cp
                               if d["CRn"] == 6 and d["L"] == 0], [])

    # USB window: branch targets + indirect counts (corrected register filter).
    lo, hi = 0x401E1200, 0x401E2100
    targets_win = set()
    for va in range(lo, hi, 4):
        r = b_branch(u32(APP, va), va)
        if r:
            targets_win.add(r[1])
    chk.eq("USB zero fastboot targets",
           sorted(t for t in targets_win if 0x40000000 <= t < 0x40009000), [])
    chk.eq("USB outside 0x401Exxxx", sorted(t for t in targets_win if not (0x401E0000 <= t < 0x401F0000)),
           [0x4001851C, 0x40020ECC])
    chk.ok("USB window has many targets", len(targets_win) > 20, str(len(targets_win)))
    # Indirect: raw masks + Capstone with full register-name set.
    blx_raw = [va for va in range(lo, hi, 4) if (u32(APP, va) & 0x0FFFFFF0) == 0x012FFF30]
    bx_raw = [va for va in range(lo, hi, 4) if (u32(APP, va) & 0x0FFFFFF0) == 0x012FFF10]
    chk.eq("USB BLX raw count", len(blx_raw), 81)
    chk.eq("USB BX raw (lr)", sorted(blx_raw and bx_raw), [0x401E20F0, 0x401E20FC])
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.skipdata = True
    cap_blx = [ins for ins in md.disasm(APP[lo - BASE:hi - BASE], lo) if ins.mnemonic == "blx"]
    chk.eq("USB Capstone blx all-regs", len(cap_blx), 81)
    chk.eq("USB Capstone blx r*-only (T-054 filter)",
           len([i for i in cap_blx if i.op_str.startswith("r")]), 68)
    chk.eq("USB Capstone blx sl/sb/ip",
           len([i for i in cap_blx if not i.op_str.startswith("r")]), 13)
    # Second opinion on cited instructions (mnemonic families only).
    def cap_mnem(va):
        ins = next(md.disasm(APP[va - BASE:va - BASE + 4], va), None)
        return None if ins is None else ins.mnemonic

    chk.eq("cap MPIDR", cap_mnem(0x40000F3C), "mrc")
    chk.eq("cap BL restoreA", cap_mnem(0x400014E0), "bl")
    chk.eq("cap PRRR mcr", cap_mnem(0x40007F34), "mcr")
    chk.eq("cap DFAR mcr", cap_mnem(0x40007F10), "mcr")
    chk.eq("cap CBAR mcr", cap_mnem(0x40007F4C), "mcr")
    chk.eq("cap bx r4", cap_mnem(0x40007F88), "bx")
    chk.eq("cap wfe", cap_mnem(0x40007E74), "wfe")
    chk.eq("cap sev", cap_mnem(0x40007E00), "sev")

    # C2 writer census: no literal field address; blob BSS outside slice.
    for off in (0xBC, 0xC0, 0xC4, 0xC8, 0xCC, 0xD0, 0xD4, 0xD8, 0xDC, 0xE0, 0xE4, 0xE8, 0xEC, 0xF0):
        chk.eq(f"C2 A field lit +{off:02X}", raw_hits(APP, 0x40E48C60 + off), [])
    chk.ok("C2 BSS outside slice", (0x40E48C60 - BASE) >= len(APP),
           f"f={0x40E48C60 - BASE:#x} len={len(APP):#x}")
    chk.ok("C2 DRAM-top outside slide window", 0x5FC04100 >= BASE + len(APP))

    print(f"capstone {capstone.__version__}; APP {len(APP)}B UPD {len(UPD)}B")
    return chk.done()


if __name__ == "__main__":
    sys.exit(main())
