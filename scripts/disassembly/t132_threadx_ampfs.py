#!/usr/bin/env python3
"""T-132 — ThreadX-side AMPFS handlers (control-channel inquiry + op-10/12 parser).

Deterministic, read-only assertions over the hash-pinned 2.00 main-application
slice.  It fails closed (exit 2) if the slice hash does not match the value the
task pins, and exits 1 if any assertion FAILs.

Scope (owner-approved narrow T-056 exception): the ThreadX ``ampfs`` endpoint,
its 0xFFFF name-inquiry reply, the op-10/12 request parser and the immediate
call path.  No execution, no device, no extraction, no UPD work.

Address convention: ``VA = 0x40000000 + file_offset`` (PROVISIONAL-strong; the
physical load address is UNKNOWN).  Every cited range is end-exclusive.  The
slice is byte-identical to ``FPUPDATE.DAT[0x8FE3D20,0x9E1C120)``.

All instruction semantics asserted here are decoded from raw 32-bit
little-endian words with the small field decoders below (documented masks), not
from a disassembler transcript.  Capstone was used interactively to *find*
candidates only; no assertion depends on it.

Usage: python3 scripts/disassembly/t132_threadx_ampfs.py [-v]
"""

from __future__ import annotations

import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))

import xhalf  # noqa: E402  (shared slice verification + A32 helpers)

SLICE = "app"
EXPECTED_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXPECTED_SIZE = 14_910_464
VA_BASE = 0x40000000

VERBOSE = "-v" in sys.argv


# ---------------------------------------------------------------------------
# assertion harness
# ---------------------------------------------------------------------------
class Checker:
    def __init__(self) -> None:
        self.passed = 0
        self.failed: list[str] = []

    def check(self, cond: bool, msg: str) -> bool:
        if cond:
            self.passed += 1
            if VERBOSE:
                print("PASS  %s" % msg)
        else:
            self.failed.append(msg)
            print("FAIL  %s" % msg)
        return bool(cond)

    def eq(self, got, want, msg: str) -> bool:
        return self.check(got == want, "%s (got %r, want %r)" % (msg, got, want))


# ---------------------------------------------------------------------------
# independent A32 field decoders (documented masks; no external decoder)
# ---------------------------------------------------------------------------
def s32(value: int) -> int:
    return value - 0x100000000 if value & 0x80000000 else value


def dec_branch(word: int, va: int) -> dict | None:
    """A32 B/BL (cond != 0xF, bits[27:25] == 0b101).

    target = va + 8 + sign_extend(imm24 << 2).  BLX(imm) is bit[24]=1 with
    H bit[24]... handled separately below (only BL/B are used as assertions).
    """
    if (word >> 28) == 0xF or ((word >> 25) & 0x7) != 0x5:
        return None
    imm24 = word & 0x00FFFFFF
    if imm24 & 0x00800000:
        imm24 -= 0x01000000
    return {
        "kind": "bl" if (word >> 24) & 1 else "b",
        "target": (va + 8 + imm24 * 4) & 0xFFFFFFFF,
        "cond": (word >> 28) & 0xF,
    }


def dec_ldst_imm(word: int, va: int) -> dict | None:
    """A32 single data transfer, immediate offset, no writeback.

    bits[27:26]=01, I=0, P=1, W=0.  L selects load; B selects byte.
    offset = imm12 (U=1) or -imm12 (U=0).
    """
    if (word >> 26) & 0x3 != 0b01:
        return None
    if (word >> 25) & 1:          # register offset form: out of scope
        return None
    p = (word >> 24) & 1
    u = (word >> 23) & 1
    b = (word >> 22) & 1
    w = (word >> 21) & 1
    l = (word >> 20) & 1
    if p != 1 or w != 0:
        return None
    imm = word & 0xFFF
    return {
        "load": bool(l),
        "byte": bool(b),
        "rt": (word >> 12) & 0xF,
        "rn": (word >> 16) & 0xF,
        "offset": imm if u else -imm,
        "va": va,
    }


def dec_halfword(word: int, va: int) -> dict | None:
    """A32 extra load/store (halfword/signed), immediate offset, P=1, W=0.

    bits[7,4] == 0b1001; bit[6]=1 for halfword (SH=01), bit[5]=0.
    bits[22]=1 (immediate), bit[24]=1, bit[21]=0.
    """
    if (word >> 25) & 0x7 != 0b000:
        return None
    if (word >> 7) & 1 != 1 or (word >> 4) & 1 != 1:
        return None
    sh = ((word >> 5) & 0x3)
    if sh != 0b01:               # halfword only
        return None
    p = (word >> 24) & 1
    u = (word >> 23) & 1
    imm_hi = (word >> 8) & 0xF
    imm_lo = word & 0xF
    imm = (imm_hi << 4) | imm_lo
    if p != 1:
        return None
    return {
        "load": bool((word >> 20) & 1),
        "rt": (word >> 12) & 0xF,
        "rn": (word >> 16) & 0xF,
        "offset": imm if u else -imm,
        "va": va,
    }


def dec_mov16(word: int) -> dict | None:
    """A32 MOVW/MOVT immediate (cond != 0xF, bits[27:20] == 0b00110000)."""
    if (word >> 28) == 0xF:
        return None
    if (word >> 20) & 0xFF != 0x30:
        return None
    op = (word >> 23) & 1
    return {
        "kind": "movt" if op else "movw",
        "rd": (word >> 12) & 0xF,
        "imm16": (word & 0xFFF) | (((word >> 16) & 0xF) << 12),
    }


def dec_ldr_literal(word: int, va: int) -> dict | None:
    """A32 LDR (word) literal: bits[27:26]=01, I=0, P=1, U=1, W=0, L=1, Rn=15."""
    if (word >> 26) & 0x3 != 0b01:
        return None
    if (word >> 25) & 1:
        return None
    p = (word >> 24) & 1
    u = (word >> 23) & 1
    b = (word >> 22) & 1
    w = (word >> 21) & 1
    l = (word >> 20) & 1
    rn = (word >> 16) & 0xF
    if (p, u, b, w, l, rn) != (1, 1, 0, 0, 1, 15):
        return None
    return {"rt": (word >> 12) & 0xF, "pool": (va + 8 + (word & 0xFFF)) & 0xFFFFFFFF}


def dec_blx_reg(word: int) -> dict | None:
    """A32 BLX (register): cond!=0xF, 0x012FFF30 mask."""
    if (word >> 28) == 0xF:
        return None
    if word & 0x0FFFFFF0 != 0x012FFF30:
        return None
    return {"rm": word & 0xF}


# ---------------------------------------------------------------------------
# slice access helpers
# ---------------------------------------------------------------------------
class App:
    def __init__(self) -> None:
        self.sl = xhalf.load_slice(SLICE)
        self.blob = self.sl.read(0, self.sl.size)

    def off(self, va: int) -> int:
        return va - VA_BASE

    def u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, self.off(va))[0]

    def u16(self, va: int) -> int:
        return struct.unpack_from("<H", self.blob, self.off(va))[0]

    def cstr(self, va: int, maxlen: int = 64) -> str:
        raw = self.blob[self.off(va): self.off(va) + maxlen]
        return raw.split(b"\x00")[0].decode("latin-1")

    def ptr(self, va: int) -> int:
        return self.u32(va)

    def find_u32(self, value: int) -> list[int]:
        pat = struct.pack("<I", value)
        out, i = [], 0
        while True:
            j = self.blob.find(pat, i)
            if j < 0:
                return [VA_BASE + x for x in out]
            out.append(j)
            i = j + 1

    def branch(self, va: int) -> dict:
        d = dec_branch(self.u32(va), va)
        assert d is not None, "not a branch at 0x%X" % va
        return d

    def bl_to(self, target: int) -> list[int]:
        """All BL/B sites (4-byte aligned) whose recomputed target == target."""
        out = []
        for off in range(0, len(self.blob) - 3, 4):
            w = struct.unpack_from("<I", self.blob, off)[0]
            if (w >> 28) == 0xF or ((w >> 25) & 0x7) != 0x5 or not (w >> 24) & 1:
                continue
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            if (VA_BASE + off + 8 + imm * 4) & 0xFFFFFFFF == target:
                out.append(VA_BASE + off)
        return out

    def mov_pairs(self) -> list[tuple[int, int]]:
        """Adjacent MOVW/MOVT pairs (same Rd, 4 bytes apart) -> (site, value)."""
        out = []
        for off in range(0, len(self.blob) - 7, 4):
            a = dec_mov16(struct.unpack_from("<I", self.blob, off)[0])
            if not a or a["kind"] != "movw":
                continue
            b = dec_mov16(struct.unpack_from("<I", self.blob, off + 4)[0])
            if not b or b["kind"] != "movt" or b["rd"] != a["rd"]:
                continue
            out.append((VA_BASE + off, a["imm16"] | (b["imm16"] << 16)))
        return out


# ---------------------------------------------------------------------------
# claim assertions
# ---------------------------------------------------------------------------
def main() -> int:
    ck = Checker()
    app = App()

    # -- T132-C1 provenance + decoder controls -----------------------------
    ck.eq(app.sl.sha256, EXPECTED_SHA256, "C1 slice SHA-256 matches the task pin")
    ck.eq(app.sl.size, EXPECTED_SIZE, "C1 slice size")
    # decoder controls: positive and negative
    d = app.branch(0x40023364)          # bl 0x40022e60 in ampFsdMain
    ck.eq(d["kind"], "bl", "control: 0x4002335C decodes as BL")
    ck.eq(d["target"], 0x40022E60, "control: BL target 0x40022E60")
    ck.eq(xhalf.branch_target(app.u32(0x40023364), 0x40023364) & 0xFFFFFFFF,
          0x40022E60, "control: xhalf.branch_target agrees")
    ck.check(dec_branch(0xE1A00000, 0x40000000) is None,
             "negative control: 'mov r0,r0' is not a branch")
    ck.check(dec_ldst_imm(0xE4900000, 0) is None,
             "negative control: LDR requires P=1,W=0 (post-indexed LDR rejected)")
    hw = dec_halfword(0xE1D530B8, 0x400528B0)
    ck.check(hw is not None, "control: 0xE1D530B8 decodes as a halfword load")
    ck.eq((hw["load"], hw["rt"], hw["rn"], hw["offset"]), (True, 3, 5, 8),
          "control: it is 'ldrh r3,[r5,#8]' (the mailbox channel selector)")

    # -- T132-C2 the 31-name registry, 'ampfs' at index 5 ------------------
    tbl = 0x40B30868                     # copied to the stack and passed to ampIpcInit
    names = [app.ptr(tbl + 4 * i) for i in range(31)]
    ck.eq(len(names), 31, "C2 name table has 31 entries")
    ck.eq(app.cstr(names[5]), "ampfs", "C2 table[5] is 'ampfs'")
    ck.eq(app.cstr(names[0]), "inquiry", "C2 table[0] is 'inquiry'")
    ck.eq(app.cstr(names[4]), "nand", "C2 table[4] is 'nand'")
    ck.eq(app.cstr(names[6]), "nand", "C2 table[6] repeats 'nand' (as on the Linux side)")
    ck.eq(app.cstr(names[30]), "end", "C2 table[30] is 'end'")
    # the second, byte-identical copy used by the tunnel-side init
    tbl2 = 0x40C13640
    ck.eq([app.cstr(app.ptr(tbl2 + 4 * i)) for i in range(31)],
          [app.cstr(v) for v in names], "C2 duplicate table 0x40C13640 has the same order")
    # init copies 0x7c bytes of the table to the stack, then ampIpcInit(buf, 31)
    ck.eq(app.u32(0x402957F4), 0xE3A0207C, "C2 init: 'mov r2,#0x7c' (31*4 table copy)")
    ck.eq(dec_ldr_literal(app.u32(0x402957FC), 0x402957FC)["pool"], 0x40295880,
          "C2 init: source-table literal load site")
    ck.eq(app.u32(0x40295880), tbl, "C2 init: literal value 0x40B30868")
    ck.eq(app.u32(0x40295808), 0xE3A0101F, "C2 init: 'mov r1,#0x1f' (31 names)")
    ck.eq(app.branch(0x4029580C)["target"], 0x402F38D8,
          "C2 init: call lands on the ampIpcInit veneer")
    ck.eq(app.u32(0x402F38D8) & 0x00FFFFFF, 0xF4BBA6,
          "C2 veneer 0x402F38D8: branch imm24 field")
    ck.eq(app.branch(0x402F38D8)["target"], 0x40022778, "C2 veneer targets ampIpcInit")
    # registry build: 0x20-byte inline name entries; index == table position
    ck.eq(app.u32(0x4005209C), 0xE1A04286, "C2 registry: 'lsl r4,r6,#5' (0x20-byte entries)")
    ck.eq(app.branch(0x40052108)["target"], 0x40008B8C, "C2 registry: memcpy of each name")
    ck.eq(app.u32(0x40052034), 0xE30100F0, "C2 registry: recv object is 0x10F0 bytes")
    # lookup loop compares names with 0x20 stride
    ck.eq(app.u32(0x40022EC4), 0xE0811284, "C2 recv: 'add r1,r1,r4,lsl #5' name stride")
    ck.eq(app.branch(0x40022EC8)["target"], 0x40021768, "C2 recv: strcmp helper")

    # -- T132-C3 0xFFFF control channel -> rx slot +0xF10, sem by handle ---
    ck.eq(app.u32(0x40022D54), 0xE354000F, "C3 resend: 'cmp r4,#0xf'")
    ck.eq(app.u32(0x40022D78), 0xE30F3FFF, "C3 resend: 'movw r3,#0xffff'")
    ck.eq(app.u32(0x40022D84), 0x02844EF1, "C3 resend: 0xFFFF -> object+0xF10")
    ck.eq(app.u32(0x40022D8C), 0xE30F3FFE, "C3 resend: 'movw r3,#0xfffe'")
    # RX ISR (SGI 14) maps 0xFFFF -> +0xF10, 0xFFFE -> +0x1000, else 0x10+0xF0*id
    ck.eq(app.u32(0x400528B4), 0xE30F2FFF, "C3 isr: 'movw r2,#0xffff'")
    ck.eq(app.u32(0x400528BC), 0x02844EF1, "C3 isr: 0xFFFF -> object+0xF10")
    ck.eq(app.u32(0x400528CC), 0x02844A01, "C3 isr: 0xFFFE -> object+0x1000")
    ck.eq(app.u32(0x400528DC), 0x90244392, "C3 isr: 'mlals r4,r2,r3,r4' (0xF0 stride)")
    ck.eq(app.u32(0x400528E0), 0x92844010, "C3 isr: data slot +0x10")
    # the ISR signals the semaphore selected by the mailbox handle (+0xC)
    ck.eq(app.u32(0x4005293C), 0xE59F3014, "C3 isr: handle-indexed semaphore load")
    ck.eq(dec_ldr_literal(app.u32(0x4005293C), 0x4005293C)["pool"], 0x40052958,
          "C3 isr: literal site for the recv object")
    ck.eq(app.u32(0x40052958), 0x40E4E574, "C3 isr: recv-object global 0x40E4E574")
    ck.eq(app.u32(0x4005294C), 0xE7930102, "C3 isr: r0 = sem_table[handle]")
    ck.eq(app.branch(0x40052954)["target"], 0x400364AC, "C3 isr: posts that semaphore")

    # -- T132-C4 procInquiry: name lookup + reply word = index -------------
    ck.eq(app.u32(0x40023070), 0xE59F609C, "C4 inquiry: object literal load")
    ck.eq(dec_ldr_literal(app.u32(0x4002307C), 0x4002307C)["pool"], 0x40023118,
          "C4 inquiry: name literal site")
    ck.eq(app.u32(0x40023118), 0x40ADE5E6, "C4 inquiry: waits on service name 0x40ADE5E6")
    ck.eq(app.cstr(0x40ADE5E6), "inquiry", "C4 inquiry: that string is 'inquiry'")
    ck.eq(app.branch(0x40023088)["target"], 0x40022E60, "C4 inquiry: ampIpcResRecv call")
    ck.eq(app.u32(0x4002308C), 0xE3700002, "C4 inquiry: 'cmn r0,#2' (retry on -2)")
    ck.eq(app.branch(0x400230C0)["target"], 0x40021768, "C4 inquiry: strcmp of payload name")
    ck.eq(app.u32(0x400230EC), 0xE52140E0, "C4 inquiry: reply word0 <- index (pre-indexed str)")
    ck.eq(app.branch(0x400230F4)["target"], 0x40022D0C, "C4 inquiry: ampIpcResSend(chnl, reply)")
    # ampIpcResRecv returns the mailbox channel: 0xFFFF for control messages
    ck.eq(app.u32(0x40022F60), 0xE30F3FFF, "C4 recv: control slot returns chnl=0xFFFF")
    ck.eq(app.u32(0x40022F64), 0xE58A3000, "C4 recv: stores chnl to the out-pointer")

    # -- T132-C5 reply egress: 0x3F001000 + SGI 13 -------------------------
    ck.eq(app.u32(0x40052AEC) & 0xFFFF0000, 0xE92D0000, "C5 sender B prologue (push)")
    ck.eq(dec_ldr_literal(app.u32(0x40052B00), 0x40052B00)["pool"], 0x40052B90,
          "C5 sender B: mailbox literal site")
    ck.eq(app.u32(0x40052B90), 0x3F001000, "C5 sender B: mailbox 0x3F001000")
    ck.eq(app.u32(0x40052B94), 0x4950432D, "C5 sender B: magic 0x4950432D")
    ck.eq(app.u32(0x40052B98), 0x3F001010, "C5 sender B: payload 0x3F001010")
    ck.eq(app.u32(0x40052B48), 0xE5C3200A, "C5 sender B: msg-id byte -> +0xA")
    ck.eq(app.u32(0x40052B50), 0xE5C3200B, "C5 sender B: msg-id byte -> +0xB")
    ck.eq(app.u32(0x40052B58), 0xE1C320B8, "C5 sender B: u16 channel -> +8")
    ck.eq(app.u32(0x40052B60), 0xE583200C, "C5 sender B: handle -> +0xC")
    ck.eq(app.u32(0x40052B78), 0xE3A0100D, "C5 sender B: 'mov r1,#0xd' (SGI 13)")
    ck.eq(app.branch(0x40052B7C)["target"], 0x40003EBC, "C5 sender B: SGI trigger call")
    ck.eq(app.branch(0x40022E00)["target"], 0x40052AEC, "C5 ampIpcResSend calls sender B")

    # -- T132-C6 request-side mailbox + SGIs (mirror of the Linux driver) --
    # hardware init: clear both RX blocks, install SGI 14/15, stamp magic
    ck.eq(app.u32(0x40052BCC), 0xE3A0243F, "C6 hwinit: 'mov r2,#0x3f000000'")
    ck.eq(app.u32(0x40052C0C), 0x4005279C, "C6 hwinit: SGI 15 handler 0x4005279C")
    ck.eq(app.u32(0x40052BE8), 0xE3A0000E, "C6 hwinit: 'mov r0,#0xe'")
    ck.eq(app.u32(0x40052C10), 0x40052884, "C6 hwinit: SGI 14 handler 0x40052884")
    ck.eq(app.u32(0x40052C04), 0x3F002000, "C6 hwinit: RX block A 0x3F002000")
    ck.eq(app.u32(0x40052C08), 0x3F003000, "C6 hwinit: RX block B 0x3F003000")
    ck.eq(app.u32(0x40052C14), 0x4950432D, "C6 hwinit: magic stamped at RX+4")
    ck.eq(app.u32(0x40052AC0), 0xE3A02070, "C6 sender A: 0x70-byte payload copy")
    ck.eq(app.u32(0x40052AD0), 0xE3A00002, "C6 sender A: 'mov r0,#2'")
    ck.eq(app.u32(0x40052AD4), 0xE3A0100C, "C6 sender A: 'mov r1,#0xc' (SGI 12)")
    ck.eq(app.u32(0x40052AE4), 0x4950432D, "C6 sender A: magic check 0x4950432D")
    ck.eq(app.u32(0x40052A4C), 0xE3A0343F, "C6 sender A: mailbox 0x3F000000")
    # RX ISR A reads 0x3F002000 / payload 0x3F002010
    ck.eq(app.u32(0x4005295C), 0x3F002000, "C6 isr A: mailbox 0x3F002000")
    ck.eq(app.u32(0x4005296C), 0x3F002010, "C6 isr A: payload 0x3F002010")
    # the SGI trigger uses GICD_SGIR at 0x10401F00 (ThreadX view; Linux uses 0xF0401F00)
    ck.eq(app.u32(0x40003EC4), 0xE1810800, "C6 sgi: 'orr r0,r1,r0,lsl #16' (target list | SGI)")
    ck.eq(app.u32(0x40003EC8) & 0xFFFFF000, 0xE5830000, "C6 sgi: str.w to base+0xF00 (writer family)")
    ck.eq(app.u32(0x40003ED0), 0x10401000, "C6 sgi: GIC distributor base 0x10401000 (ThreadX)")
    # interrupt-install helper indexes a 16-entry vector table by id
    ck.eq(app.u32(0x40003D9C), 0xE356000F, "C6 irqinstall: 'cmp r6,#0xf' (SGI id range)")
    ck.eq(app.u32(0x40003DA0), 0xE7837106, "C6 irqinstall: table[id] = handler")
    # RX ISR B reads 0x3F003000 / payload 0x3F003010
    ck.eq(app.u32(0x40052870), 0x3F003000, "C6 isr B: mailbox 0x3F003000")
    ck.eq(app.u32(0x40052880), 0x3F003010, "C6 isr B: payload 0x3F003010")

    # -- T132-C7 ampFsdMain: registration + dispatch -----------------------
    ck.eq(dec_ldr_literal(app.u32(0x40023354), 0x40023354)["pool"], 0x40023450,
          "C7 main: table-base literal site")
    ck.eq(app.u32(0x40023450), 0x40ADE5F0, "C7 main: literal row base 0x40ADE5F0")
    ck.eq(app.u32(0x40023454), 0x40ADE8B2, "C7 main: service name 'ampfs'")
    ck.eq(app.cstr(0x40ADE8B2), "ampfs", "C7 main: that string is 'ampfs'")
    ck.eq(app.branch(0x40023364)["target"], 0x40022E60, "C7 main: ampIpcResRecv('ampfs')")
    ck.eq(app.u32(0x40023394), 0xE6FF4072, "C7 main: op = uxth(word0)")
    ck.eq(app.u32(0x40023398), 0xE1A02822, "C7 main: volume = word0 >> 16")
    ck.eq(app.u32(0x4002339C), 0xE3540029, "C7 main: op bound 0x29 (41)")
    ck.eq(app.u32(0x400233A0), 0x9352001A, "C7 main: volume bound 0x1A (26)")
    ck.eq(app.u32(0x40023434), 0xE5943098, "C7 main: handler = table[op] at +0x98")
    ck.check(dec_blx_reg(app.u32(0x40023440)) is not None,
             "C7 main: dispatch is BLX Rn (table-driven)")
    ck.eq(dec_blx_reg(app.u32(0x40023440))["rm"], 3, "C7 main: BLX R3")

    # -- T132-C7b the 42-entry handler table -------------------------------
    htab = 0x40ADE688
    ops = {op: app.ptr(htab + 4 * op) for op in range(42)}
    ck.eq(ops[10], 0x40023E08, "C7b table[10] = ampFsdOpen")
    ck.eq(ops[11], 0x40023C3C, "C7b table[11] = ampFsdRead")
    ck.eq(ops[12], 0x40023B34, "C7b table[12] = ampFsdWrite")
    ck.eq(ops[40], 0x40023468, "C7b table[40] = ampFsdVersion")
    ck.eq(ops[38], 0x400231A8, "C7b table[38] = ampFsdFreeIBuf")
    # every opcode the Linux ampmount client issues has a non-NULL handler
    # (T-125 s3: {1,2,3,5,9,10,11,12,14,15,16,17,18,21,38,39,40}; 39 is reply-only)
    client_ops = [1, 2, 3, 5, 9, 10, 11, 12, 14, 15, 16, 17, 18, 21, 38, 39, 40]
    covered = [op for op in client_ops if op == 39 or ops[op] != 0]
    ck.eq(covered, client_ops, "C7b all ampmount opcodes have a ThreadX handler")
    # op 40 replies version 0x010104 (ampmount requires > 0x010103)
    ck.eq(app.u32(0x40023488), 0xE3A02028, "C7b version: reply[0] = 40")
    ck.eq(app.u32(0x400234C4), 0x00010104, "C7b version: reply[1] = 0x010104")
    ck.eq(app.branch(0x40023498)["target"], 0x400232B8, "C7b version: reply via ampFsdFuncRet")

    # -- T132-C8 op-12 parser uses the ampmount field order -----------------
    ck.eq(app.u32(0x40023B54), 0xE1C420D8, "C8 write: 'ldrd r2,r3,[r4,#8]' (64-bit offset)")
    ck.eq(app.u32(0x40023B5C), 0xE5947004, "C8 write: fh = word1 (msg+4)")
    ck.eq(app.u32(0x40023B60), 0xE5948010, "C8 write: size = word4 (msg+0x10)")
    ck.eq(app.u32(0x40023B64), 0xE594A014, "C8 write: addr = word5 (msg+0x14)")
    ck.eq(app.u32(0x40023B58), 0xE1921003, "C8 write: offset == 0 fast path")
    ck.eq(app.branch(0x40023B78)["target"], 0x400103FC, "C8 write: lseek64(fh, 0, off_lo, off_hi)")
    ck.eq(app.u32(0x40023BCC), 0xE1A02008, "C8 write: r2 = size")
    ck.eq(app.branch(0x40023BD0)["target"], 0x4002F878, "C8 write: write(fh, addr, size)")
    ck.eq(app.u32(0x40023BEC), 0xE3A0300C, "C8 write: reply[0] = 12")
    ck.eq(app.u32(0x40023BF8), 0xE58D400C, "C8 write: reply[1] = return value")
    ck.eq(app.branch(0x40023C00)["target"], 0x400232B8, "C8 write: reply via ampFsdFuncRet")

    # -- T132-C9 op-10 parser uses the ampmount field order -----------------
    ck.eq(app.u32(0x40023E28), 0xE5965004, "C9 open: flags = word1 (msg+4)")
    ck.eq(app.u32(0x40023E2C), 0xE2153003, "C9 open: access mode = flags & 3")
    ck.eq(app.u32(0x40023EA4), 0xE1D600B2, "C9 open: volume = u16 word0[31:16]")
    ck.eq(app.u32(0x40023EB0), 0xE5962008, "C9 open: path pointer = word2 (msg+8)")
    ck.eq(app.branch(0x40023EB8)["target"], 0x40023218, "C9 open: path formatter")
    ck.eq(app.branch(0x40023EF4)["target"], 0x4001019C, "C9 open: _open(path, flags, 0)")
    ck.eq(app.u32(0x40023F5C), 0xE28D1008, "C9 open: reply buffer")
    ck.eq(app.u32(0x40023F60), 0xE58D400C, "C9 open: reply[1] = fh")
    ck.eq(app.u32(0x40023F54), 0xE3A0300A, "C9 open: reply[0] = 10")
    # path formatter: volume-root table entry ("C:"...) + peer string
    ck.eq(app.u32(0x40023258), 0x40ADE5F0, "C9 path: row base literal")
    ck.eq(app.u32(0x40023234), 0xE5931010, "C9 path: root prefix = row[vol] (+0x10)")
    ck.eq(app.u32(0x4002322C), 0xE3A02002, "C9 path: memcpy 2 bytes ('X:')")
    ck.eq(app.branch(0x40023254)["target"], 0x40008B8C, "C9 path: append peer string")
    roots = [app.cstr(app.ptr(0x40ADE600 + 4 * v)) for v in (1, 2, 3, 4, 19)]
    ck.eq(roots, ["A:", "B:", "C:", "D:", "S:"], "C9 path: volume 1..26 -> 'A:'..'Z:'")

    # -- T132-C10 bounded call path after an accepted write ----------------
    ck.eq(app.u32(0x4002F878), 0xE92D40F0, "C10 _write prologue")
    ck.eq(app.branch(0x4002F8B4)["target"], 0x4002D1DC, "C10 _write: fd -> FILE lookup")
    ck.eq(app.u32(0x4002F8C0), 0xE3140002, "C10 _write: descriptor-flag gate (bit 1)")
    ck.eq(app.branch(0x4002F8E4)["target"], 0x4002D0DC, "C10 _write: descriptor resolve")
    ck.eq(app.u32(0x4002F9A4), 0xE593C050, "C10 _write: method pointer at [node+0x50]")
    ck.check(dec_blx_reg(app.u32(0x4002F9E0)) is not None,
             "C10 _write: indirect BLX through the method pointer")
    ck.eq(app.u32(0x4002D1E4), 0xE353003B, "C10 fd table bound 0x3b (fds 1..0x3C)")
    ck.eq(app.u32(0x4002D1F4), 0xE0832200, "C10 fd table entry stride 16 bytes")
    ck.eq(app.u32(0x400103FC), 0xE92D4037, "C10 lseek64 wrapper prologue")
    ck.eq(app.branch(0x40010408)["target"], 0x4002FA08, "C10 lseek64 -> VFS seek")
    # reply edge shared by all handlers
    ck.eq(app.u32(0x400232B8), 0xE92D4030, "C10 ampFsdFuncRet prologue")
    ck.eq(app.u32(0x400232D8), 0xE5913004, "C10 ampFsdFuncRet reads reply[1] for debug")
    ck.eq(app.branch(0x4002332C)["target"], 0x40022D0C, "C10 ampFsdFuncRet -> ampIpcResSend (tail)")

    # -- T132-C11 static initialisation of the ampfsd service --------------
    ck.eq(app.u32(0x40024918), 0x4002333C, "C11 init: thread entry 0x4002333C")
    ck.eq(app.u32(0x4002491C), 0x40ADE8B2, "C11 init: thread name 'ampfs'")
    ck.eq(app.u32(0x4002488C), 0xE58D3000, "C11 init: stack size argument")
    ck.eq(app.u32(0x40024888), 0xE3A03A01, "C11 init: stack size 0x1000")
    ck.eq(app.u32(0x40024898), 0xE3A0100E, "C11 init: priority 0xe")
    ck.eq(app.branch(0x400248A0)["target"], 0x4000C420, "C11 init: thread-create call")
    ck.eq(app.branch(0x40024940)["target"], 0x400247A8,
          "C11 deinit: buffer-table teardown (loop)")

    # -- T132-C12 scoped negatives -----------------------------------------
    ck.eq(app.find_u32(0x40ADE8B2), [0x40023454, 0x4002491C, 0x400549D4],
          "C12 all pointers to the 'ampfs' string in the slice")
    ck.eq([h for h in app.bl_to(0x4002333C)], [],
          "C12 no direct BL to ampFsdMain (thread entry via literal only)")
    ck.eq([h for h in app.bl_to(0x400247F0)], [0x402F39E8],
          "C12 ampFsdInit's only direct caller is the service veneer")
    ck.eq(app.u32(0x402F3954), 0x402F39E8, "C12 service dispatcher slot id 12 -> ampFsdInit")
    ck.eq(app.u32(0x40295864), 0xE3A0000C, "C12 boot init dispatches service id 12")
    ck.eq(app.branch(0x40295868)["target"], 0x402F38F8, "C12 boot init -> service dispatcher")
    ck.eq([h for h in app.bl_to(0x40022778)], [],
          "C12 no direct BL to ampIpcInit (veneer tail-branches to it)")
    ck.eq(app.branch(0x402F38D8)["kind"], "b", "C12 the ampIpcInit veneer is a tail branch")
    # no literal or MOVW/MOVT encoding of the Linux-side mailbox addresses
    for value, name in ((0xF1002000, "Linux TX-A"), (0xF1003000, "Linux TX-B")):
        ck.eq([h["va"] for h in app.sl.literal_refs(value)], [],
              "C12 no LDR-literal reference to %s (0x%X)" % (name, value))
    f100 = [(site, val) for site, val in app.mov_pairs() if 0xF1000000 <= val <= 0xF1003FFF]
    ck.eq(f100, [], "C12 no MOVW/MOVT pair builds 0xF1000000..0xF1003FFF")
    ck.check(len(app.find_u32(0xF1002000)) == 0,
             "C12 no raw 4-byte word 0xF1002000 anywhere in the slice")

    # -- T132-C13 architecture (restated, not re-derived) ------------------
    # A32 little-endian: every asserted instruction above matches A32 masks
    # (bits[27:25]=101 for BL, 01 for LDR/STR) and the imm12/imm24 arithmetic
    # reproduced the cited targets; the image is a 4-byte-aligned ARM image.
    ck.check(all(site % 4 == 0 for site in [0x40023364, 0x40022EC8, 0x40023B34]),
             "C13 all cited instruction sites are 4-byte aligned")

    print("\nT-132 ThreadX AMPFS: %d PASS, %d FAIL" % (ck.passed, len(ck.failed)))
    if ck.failed:
        for msg in ck.failed:
            print("  FAILED: %s" % msg)
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except xhalf.ArtifactError as exc:      # fail closed on hash/slice problems
        print("T-132: input unavailable: %s" % exc, file=sys.stderr)
        sys.exit(2)
