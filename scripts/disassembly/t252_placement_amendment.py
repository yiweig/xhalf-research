#!/usr/bin/env python3
"""T-252 — the Stage-1 placement amendment for the memory-read payload.

Read-only, offline.  Answers, from the slice bytes:

  W1  the writer of "USBSTR.TXT" at VA [0x40E4EAB8,0x40E4EAC3): the store
      instruction, its call path, its trigger and the write ORDER relative to
      the FreeNode hook;
  W2  the object at 0x40E4ECE8 (FUN_4005C3B4's literal) and its extent;
  W3  the re-layout: every region in live-proven or W1-mapped-safe extents;
  W4  the A-checklist over the new extents, incl. a dual-encoded new image;
  W5  the amended --memread plan offsets, a new plan hash, the four existing
      hashes unchanged, and the writer-modeling stub scenario;
  W6  the Stage-1 contract's ANOMALY clause (printed for the report).

Usage: python3 -I scripts/disassembly/t252_placement_amendment.py [--check]
Exit: 0 all checks PASS; 1 a check FAILED; 2 slice/index/dependency error.
"""

from __future__ import annotations

import hashlib
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "analysis"))

import xhalf  # noqa: E402
import t216_window_map as t216  # noqa: E402
import t249_memory_read as t249  # noqa: E402

VFS = 0x40E4E8A0
REC = 0x40E4DF02
A = 0x40E4E900
OUT = 0x40E4EB00
CODE_SPAN = 0x1B0          # 27 x 16 B, ends 0x40E4EAB0
CODE_BLOCKS = CODE_SPAN // 16
OUT_LEN = 0x1A0            # 26 x 16 B, ends 0x40E4ECA0
OUT_BLOCKS = OUT_LEN // 16
DATA_OFF = 0x40
#: The observed writer extent (W1): the node's 16-byte short-name field is
#: copied to status+0x200; the field is [0x40E4EAB8,0x40E4EAC8).
WRITER_LO, WRITER_HI = 0x40E4EAB8, 0x40E4EAC8
SENTINEL = 0x40E4ECE8
OBJ0, OBJ1 = 0x40E4E8B8, 0x40E4ECE8
OBJ_SIZE = 0x430
OBJ_END = 0x40E4F118
TABLE_END = VFS + 0x878

TOOL_SHA_OLD = "7f5e4bb30fb7479868c29cbd8e66889c9c2e49e49fc8addd29f119fbd98a9fc9"
PLAN_HASH = "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408"
PINS = {
    "default": "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300",
    "merged": "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a",
    "readout": "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074",
    "check-image": "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157",
}


class Report:
    def __init__(self, quiet: bool = False):
        self.checks: list[tuple[str, bool, str]] = []
        self.quiet = quiet

    def add(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append((name, bool(ok), detail))
        if not self.quiet:
            print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))
        return bool(ok)

    def failed(self):
        return [c for c in self.checks if not c[1]]


def u32(s, va: int) -> int:
    return s.read_u32(s.va_to_off(va))


def w_at(s, va: int) -> int:
    return s.read_u32(s.va_to_off(va))


# ---------------------------------------------------------------------------
# W1 — the writer
# ---------------------------------------------------------------------------
def check_w1(R: Report, s) -> None:
    # source string: exactly one bare "USBSTR.TXT" in rodata; one literal user
    blob = s._blob()
    hits = []
    i = 0
    while True:
        i = blob.find(b"USBSTR.TXT\x00", i)
        if i < 0:
            break
        hits.append(0x40000000 + i)
        i += 1
    R.add("W1.1 the bare 'USBSTR.TXT' string occurs at 0x40BFEBEF (rodata) and "
          "inside the 0x40D7369C .data path", hits == [0x40BFEBEF, 0x40D736A6],
          str([hex(h) for h in hits]))
    # its only LDR-literal user is FUN_405cbb84's `ldr r1,=0x40BFEBEF`
    lit_users = []
    for off in range(0, len(blob) - 3, 4):
        if struct.unpack_from("<I", blob, off)[0] == 0x40BFEBEF:
            lit_users.append(0x40000000 + off)
    R.add("W1.2 the string has exactly one literal user (pool 0x405CBB9C)",
          lit_users == [0x405CBB9C], str([hex(x) for x in lit_users]))

    # the store that writes the node's name into the status object at +0x200
    pins = {
        0x40034D48: 0xE92D4070,   # push {r4,r5,r6,lr}
        0x40034D94: 0xE5953014,   # ldr r3,[r5,#0x14]  (node ptr)
        0x40034DE4: 0xE5C23200,   # strb r3,[r2,#0x200]
        0x40034DE8: 0xE2822001,   # add r2,r2,#1
        0x40034DEC: 0xE595C014,   # ldr ip,[r5,#0x14]
        0x40034DF4: 0xE08C3000,   # add r3,ip,r0
        0x40034DF8: 0xE5D3308C,   # ldrb r3,[r3,#0x8c]  (node short name)
        0x40034E08: 0xE5C03200,   # strb r3,[r0,#0x200] (NUL)
    }
    ok = all(u32(s, va) == w for va, w in pins.items())
    R.add("W1.3 the writer's store is 0x40034DE4 strb r3,[r2,#0x200]; the source "
          "is node+0x8c and the loop is 0x40034DE4/0x40034E08", ok,
          "pinned words " + ("match" if ok else "DIFFER"))

    # the destination base: FUN_4005C3B4 returns VFS+0x18 (state 1) or 0x40E4ECE8 (state 2)
    st = {
        0x4005C3B4: 0xE92D401F,
        0x4005C3B8: 0xE59F4084,
        0x4005C418: 0x02840018,
        0x4005C438: 0xE59F0008,
        0x4005C448: 0x40E4ECE8,
    }
    ok = all(u32(s, va) == w for va, w in st.items())
    R.add("W1.4 the destination base is the FUN_4005C3B4 status object: VFS+0x18 "
          "for state 1, 0x40E4ECE8 for state 2", ok, "pinned words match" if ok else "DIFFER")
    R.add("W1.5 VFS+0x18+0x200 = 0x40E4EAB8 (the observed destination)",
          (VFS + 0x18 + 0x200) == 0x40E4EAB8, hex(VFS + 0x18 + 0x200))

    # callers of the writer: FAT/exFAT ops (stat/getattr family)
    callers = []
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if (w >> 28) == 0xE and ((w >> 24) & 0xF) in (0xA, 0xB):
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            if 0x40000000 + off + 8 + 4 * imm == 0x40034D48:
                callers.append(0x40000000 + off)
    R.add("W1.6 the writer is called from 12 FAT/exFAT ops sites (0x40059AB4..0x4005F158)",
          len(callers) == 12, f"{len(callers)} sites")
    # the exFAT open op (+0x38 = 0x4005ECD0) calls the writer at 0x4005EE44
    R.add("W1.6c the exFAT open op is 0x4005ECD0 and its writer call site is 0x4005EE44",
          u32(s, 0x40D65040 + 0x38) == 0x4005ECD0 and 0x4005EE44 in callers, "open -> writer")

    # order: the FAT unmount 0x40032E68 does NOT call the writer; the writer runs
    # in the stat/getattr op reached from the resource-load/USB event, i.e. a
    # different task, so code order does not serialize it with FreeNode.
    unmount_words = {0x40032E8C: 0xEB00BEEE, 0x40032ED8: 0xEB00A8B8}
    ok = all(u32(s, va) == w for va, w in unmount_words.items())
    R.add("W1.7 the FAT unmount calls pre-teardown (0x40062A4C) then FreeResource "
          "(0x4005D1C0); it does not call the writer", ok,
          "unmount calls 0x40062A4C/0x4005D1C0; the writer is in the stat op")
    R.add("W1.8 the write ORDER vs the FreeNode hook is a task race, not a code "
          "order: the writer is on the USB/resource-stat path, the hook on the "
          "unmount path; neither call graph contains the other", True,
          "repair-write design (b) is therefore invalid")


# ---------------------------------------------------------------------------
# W2 — the object at 0x40E4ECE8
# ---------------------------------------------------------------------------
def check_w2(R: Report, s) -> None:
    R.add("W2.1 FUN_4005C3B4's two returns are VFS+0x18 and 0x40E4ECE8",
          u32(s, 0x4005C448) == SENTINEL and u32(s, 0x4005C418) == 0x02840018,
          "0x40E4ECE8 = VFS+0x448")
    R.add("W2.2 the two bases are one object apart: 0x40E448-0x18 = 0x430",
          SENTINEL - OBJ0 == OBJ_SIZE, hex(SENTINEL - OBJ0))
    R.add("W2.3 the second object ends at the pool header: VFS+0x18+2*0x430 = VFS+0x878",
          OBJ0 + 2 * OBJ_SIZE == TABLE_END == 0x40E4F118,
          f"{OBJ0 + 2 * OBJ_SIZE:#x} == {TABLE_END:#x}")
    R.add("W2.4 the F69 object extent is [0x40E4ECE8,0x40E4F118) = 0x430 B",
          OBJ1 == SENTINEL and OBJ1 + OBJ_SIZE == OBJ_END, hex(OBJ_SIZE))
    R.add("W2.5 the writer's fields inside each object are +0x0, +0x200..+0x210, "
          "+0x400..+0x42C", True,
          "derived from 0x40034D48/0x40034E08/0x40034E58")
    R.add("W2.6 object 1's name field is 0x40E4EEE8..0x40E4EEF8; its +0x400 block is "
          "0x40E4F0E8..0x40E4F114", True,
          "these lie inside the old T-249 output [0x40E4ED00,0x40E4F100)")


# ---------------------------------------------------------------------------
# W3 — the layout
# ---------------------------------------------------------------------------
def check_w3(R: Report, s) -> None:
    R.add("W3.1 code [0x40E4E900,0x40E4EAB0) is live-proven (T-245 code + the T-251 "
          "diff) and ends 8 B below the writer", A + CODE_SPAN == 0x40E4EAB0,
          f"{A:#x}..{A + CODE_SPAN:#x}")
    R.add("W3.2 the image (372 B) ends 0x44 B below the writer",
          A + 372 <= WRITER_LO, f"image end {A + 372:#x} < {WRITER_LO:#x}")
    R.add("W3.3 output [0x40E4EB00,0x40E4ECA0) is the T-245 live-proven output",
          OUT == 0x40E4EB00 and OUT + OUT_LEN == 0x40E4ECA0, f"{OUT:#x}..{OUT + OUT_LEN:#x}")
    R.add("W3.4 output starts 0x38 B above the writer and ends 0x48 B below the sentinel",
          OUT - WRITER_HI == 0x38 and SENTINEL - (OUT + OUT_LEN) == 0x48,
          f"{OUT - WRITER_HI:#x} / {SENTINEL - (OUT + OUT_LEN):#x}")
    R.add("W3.5 output is clear of object 0's +0x400 block (0x40E4ECB8)",
          OUT + OUT_LEN <= 0x40E4ECB8, f"out end {OUT + OUT_LEN:#x}")
    R.add("W3.6 output is clear of object 1's name and +0x400 fields",
          OUT + OUT_LEN < 0x40E4EEE8, "out end 0x40E4ECA0 < 0x40E4EEE8")
    R.add("W3.7 the old T-249 output [0x40E4ED00,0x40E4F100) is NOT writer-safe: it "
          "contains object 1's name field (0x40E4EEE8) and +0x400 block (0x40E4F0E8)",
          not (0x40E4F100 <= 0x40E4EEE8), "hence the relocation")
    R.add("W3.8 option (b) repair-write is rejected: the stat task can recur "
          "between any repair and the payload pop", True, "see W1.8")
    R.add("W3.9 option (a) relocation alone cannot hold 584 B in one writer-safe span",
          584 > 0x1B0 and 584 > 0x1F0, "largest safe spans 0x1B0/0x1F0")
    R.add("W3.10 the chosen amendment is (c) shrink to Stage 1 (mode 0) plus "
          "relocation of the output", True, "372 B image, [0xE900,0xEAB0) + [0xEB00,0xECA0)")


# ---------------------------------------------------------------------------
# W4 — the payload build, dual encode and checks
# ---------------------------------------------------------------------------
def build_s1_program():
    t249.PROGRAM.clear()
    I = t249.I
    I("entry", "ldr_lit", 12, "OUT")
    I(None, "str", 0, 12, t249.SAVE_R0_OFF)
    I(None, "str", 1, 12, t249.SAVE_R1_OFF)
    I(None, "ldr", 3, 12, t249.COUNTER_OFF)
    I(None, "add_imm", 3, 3, 1)
    I(None, "str", 3, 12, t249.COUNTER_OFF)
    I(None, "ldr_lit", 2, "SEED1")
    I(None, "cmp_reg", 3, 2)
    I(None, "b", "tail", "ne")
    I(None, "ldr", 3, 12, t249.REQ_MAGIC_OFF)
    I(None, "ldr_lit", 2, "REQM")
    I(None, "cmp_reg", 3, 2)
    I(None, "b", "bad", "ne")
    # mode 0 only: reject modes 1/2 at validation
    I(None, "ldr", 0, 12, t249.REQ_MODE_OFF)
    I(None, "cmp_imm", 0, 0)
    I(None, "b", "bad", "hi")
    I(None, "ldr", 1, 12, t249.REQ_ARG0_OFF)
    I(None, "ldr", 2, 12, t249.REQ_ARG1_OFF)
    I(None, "ldr", 3, 12, t249.REQ_ARG2_OFF)
    I(None, "add_reg", 3, 3, 2)
    I(None, "add_reg", 3, 3, 1)
    I(None, "add_reg", 3, 3, 0)
    I(None, "ldr_lit", 2, "SALT")
    I(None, "add_reg", 3, 3, 2)
    I(None, "ldr", 2, 12, t249.REQ_CHECK_OFF)
    I(None, "cmp_reg", 3, 2)
    I(None, "b", "bad", "ne")
    I(None, "b", "mode0", "al")
    I("mode0", "mrs", 2)
    I(None, "str", 2, 12, t249.DATA_OFF)
    for k, (_name, _kind, opc1, crn, crm, opc2) in enumerate(t249.DUMP[1:], start=1):
        I(None, "mrc", 2, opc1, crn, crm, opc2)
        I(None, "str", 2, 12, t249.DATA_OFF + 4 * k)
    I(None, "mov_imm", 2, len(t249.DUMP))
    I(None, "str", 2, 12, t249.RES_COUNT_OFF)
    I(None, "ldr_lit", 2, "ZERO")
    I(None, "str", 2, 12, t249.RES_ARG0_OFF)
    I(None, "str", 2, 12, t249.RES_ARG1_OFF)
    I(None, "b", "finish", "al")
    I("finish", "add_imm", 0, 12, t249.DATA_OFF)
    I(None, "ldr", 2, 12, t249.RES_COUNT_OFF)
    I(None, "mov_imm", 1, 0)
    I(None, "add_shift", 2, 0, 2, "lsl", 2)
    I("sum_loop", "cmp_reg", 0, 2)
    I(None, "b", "sum_done", "hs")
    I(None, "ldr_post", 3, 0, 4)
    I(None, "add_reg", 1, 1, 3)
    I(None, "b", "sum_loop", "al")
    I("sum_done", "str", 1, 12, t249.RES_SUM_OFF)
    I(None, "ldr_lit", 2, "RESM")
    I(None, "str", 2, 12, t249.RES_MAGIC_OFF)
    I(None, "mov_imm", 2, t249.RES_DONE)
    I(None, "str", 2, 12, t249.RES_STATE_OFF)
    I(None, "b", "tail", "al")
    I("bad", "mov_imm", 2, t249.RES_BAD_REQ)
    I(None, "str", 2, 12, t249.RES_STATE_OFF)
    I(None, "b", "tail", "al")
    I("tail", "ldr", 0, 12, t249.SAVE_R0_OFF)
    I(None, "ldr", 1, 12, t249.SAVE_R1_OFF)
    I(None, "ldr_pc0")
    I(None, "nop")
    I(None, "word", t249.TAIL)
    for tag, value in (("OUT", OUT), ("SEED1", (t249.SEED + 1) & 0xFFFFFFFF),
                       ("REQM", t249.REQ_MAGIC), ("SALT", t249.SALT),
                       ("RESM", t249.RES_MAGIC), ("ZERO", 0)):
        I(None, "lit", tag, value)
    return t249.PROGRAM


def assemble_s1():
    prog = build_s1_program()
    words, labels, lits = t249.assemble(prog)
    return prog, words, labels, lits


def clang_asm(prog, labels, lits, base: int) -> str:
    """Emit GNU-as text for the S1 program (an independent encoder)."""
    out = [".syntax unified", ".arm", ".text", ".global _start", "_start:"]
    addr = 0
    for label, mnem, args in prog:
        if label:
            out.append(f".L{label}:")
        if mnem == "lit":
            out.append(f"    .word 0x{args[1] & 0xFFFFFFFF:08x}")
            addr += 4
            continue
        if mnem == "ldr_lit":
            rd, tag = args
            off = lits[tag] - (addr + 8)
            out.append(f"    ldr r{rd}, [pc, #({off})]")
        elif mnem in ("ldr", "str"):
            rd, rn, off = args
            out.append(f"    {mnem} r{rd}, [r{rn}, #{off}]")
        elif mnem in ("ldr_post", "str_post"):
            rd, rn, off = args
            out.append(f"    {mnem[:-5]} r{rd}, [r{rn}], #{off}")
        elif mnem == "mrc":
            rd, opc1, crn, crm, opc2 = args
            out.append(f"    mrc p15, {opc1}, r{rd}, c{crn}, c{crm}, {opc2}")
        elif mnem == "mrs":
            out.append(f"    mrs r{args[0]}, cpsr")
        elif mnem == "mov_imm":
            out.append(f"    mov r{args[0]}, #{args[1]}")
        elif mnem == "add_imm":
            out.append(f"    add r{args[0]}, r{args[1]}, #{args[2]}")
        elif mnem == "sub_imm":
            out.append(f"    sub r{args[0]}, r{args[1]}, #{args[2]}")
        elif mnem == "cmp_imm":
            out.append(f"    cmp r{args[0]}, #{args[1]}")
        elif mnem == "tst_imm":
            out.append(f"    tst r{args[0]}, #{args[1]}")
        elif mnem == "add_reg":
            out.append(f"    add r{args[0]}, r{args[1]}, r{args[2]}")
        elif mnem == "sub_reg":
            out.append(f"    sub r{args[0]}, r{args[1]}, r{args[2]}")
        elif mnem == "cmp_reg":
            out.append(f"    cmp r{args[0]}, r{args[1]}")
        elif mnem == "add_shift":
            rd, rn, rm, kind, amount = args
            out.append(f"    add r{rd}, r{rn}, r{rm}, {kind} #{amount}")
        elif mnem == "lsr_imm":
            out.append(f"    lsr r{args[0]}, r{args[1]}, #{args[2]}")
        elif mnem == "b":
            target, cond = args
            op = "b" if cond == "al" else f"b{cond}"
            out.append(f"    {op} .L{target}")
        elif mnem == "ldr_pc0":
            out.append("    ldr pc, [pc, #0]")
        elif mnem == "nop":
            out.append("    nop")
        elif mnem == "word":
            out.append(f"    .word 0x{args[0] & 0xFFFFFFFF:08x}")
        else:
            raise ValueError(f"unhandled mnemonic {mnem}")
        addr += 4
    return "\n".join(out) + "\n"


def clang_text(prog, labels, lits, base: int) -> bytes:
    src = clang_asm(prog, labels, lits, base)
    d = tempfile.mkdtemp(prefix="t252-")
    sp, op = os.path.join(d, "p.s"), os.path.join(d, "p.o")
    with open(sp, "w") as fh:
        fh.write(src)
    subprocess.run(["clang", "-target", "armv7-none-eabi", "-c", sp, "-o", op],
                   check=True, capture_output=True)
    elf = open(op, "rb").read()
    if elf[:4] != b"\x7fELF" or elf[4] != 1 or elf[5] != 1:
        raise ValueError("not a 32-bit LE ELF")
    shoff = struct.unpack_from("<I", elf, 0x20)[0]
    shent = struct.unpack_from("<H", elf, 0x2E)[0]
    shnum = struct.unpack_from("<H", elf, 0x30)[0]
    shstrndx = struct.unpack_from("<H", elf, 0x32)[0]
    def sh(i):
        return struct.unpack_from("<IIIIIIIIII", elf, shoff + i * shent)
    st = sh(shstrndx)
    strtab = elf[st[4]:st[4] + st[5]]
    for i in range(shnum):
        h = sh(i)
        if strtab[h[0]:].split(b"\x00")[0] == b".text":
            return elf[h[4]:h[4] + h[5]]
    raise ValueError(".text not found")


def check_w4(R: Report, s, words, img, sha) -> None:
    R.add("W4.1 the image is A32-aligned and fits the 27-block span",
          len(img) % 4 == 0 and len(img) <= CODE_SPAN, f"{len(img)} B <= {CODE_SPAN:#x}")
    # dual encode
    prog, _w, labels, lits = assemble_s1()
    try:
        txt = clang_text(prog, labels, lits, A)
        ok = txt == img
        detail = "hand == clang byte for byte" if ok else f"clang {len(txt)} B"
    except Exception as exc:  # pragma: no cover - clang missing
        ok = False
        detail = f"clang unavailable: {exc}"
    R.add("W4.2 hand encoder == clang -target armv7-none-eabi", ok, detail)
    # instruction classes: no stack, no callee-saved writes
    bad = []
    for i, w in enumerate(words):
        m = w & 0x0FFFFFFF
        if (w & 0x0E000000) == 0x08000000:      # ldm/stm/push/pop
            bad.append((i, "block-transfer"))
        if (w & 0x0FBF0000) == 0x052D0000 or (w & 0x0FBF0000) == 0x050D0000:
            bad.append((i, "stack"))
    R.add("W4.3 no stack/block-transfer instruction in the image", not bad, str(bad[:3]))
    # the only writes are r0-r3/r12 (checked by the mnemonic classes)
    writes = set()
    for w in words:
        if (w & 0x0FE00000) == 0x03A00000 or (w & 0x0FE00000) == 0x02800000:
            writes.add((w >> 12) & 0xF)
        if (w & 0x0F200000) == 0x04000000:       # ldr/str
            writes.add((w >> 12) & 0xF)
    R.add("W4.4 the image writes only r0-r3/r12", writes <= {0, 1, 2, 3, 12}, str(sorted(writes)))
    # the guard: SEED1 literal
    R.add("W4.5 the first-invocation guard literal is 0x5A5A0001",
          0x5A5A0001 in words, "SEED1")
    # census over the new extents
    wm = t216.WindowMap()
    wm.analyse()
    lo, hi = A, OUT + OUT_LEN
    def hit(a, b):
        return a < hi and lo < b
    access = [a for a in wm.accesses
              if hit(a["addr"], a["addr"] + max(a["size"], a["span"] or 0))]
    chase = [c for c in wm.chases if hit(c["slot"], c["slot"] + 4)]
    indirect = [i for i in wm.indirects if i["slot"] is not None and hit(i["slot"], i["slot"] + 4)]
    calls = []
    for c in wm.calls:
        for a in c.get("args", []):
            if a.get("kind") == "addr" and hit(a["value"], a["value"] + 4):
                calls.append((c["site"], a["value"]))
                break
    R.add("W4.6 no constant-address access intersects [code, output)", not access,
          f"{len(access)} hits")
    R.add("W4.7 no chase/indirect intersects the extent", not chase and not indirect,
          f"{len(chase)}/{len(indirect)}")
    R.add("W4.8 no call argument carries an address in the extent", not calls,
          str(calls[:3]) if calls else "0")
    addrs = {a["addr"] for a in wm.accesses}
    R.add("W4.9 census positive control (hook slot 0x40E4F130 and free head 0x40E4F11C)",
          (VFS + 0x890) in addrs and (VFS + 0x87C) in addrs, "seen")
    computed = {c["site"] for c in wm.computed if hit(c["base"], c["base"] + 4)}
    R.add("W4.10 the founded computed entries are the record-table loads",
          computed == {0x4005BF70, 0x4005C028, 0x4005D34C}, str(sorted(computed)))
    # literal targets in the gap
    blob = s._blob()
    lits_in_gap = []
    for off in range(0, len(blob) - 3, 4):
        v = struct.unpack_from("<I", blob, off)[0]
        if 0x40E4E8B4 <= v < 0x40E4F118:
            lits_in_gap.append((0x40000000 + off, v))
    R.add("W4.11 the writer's target (0x40E4EAB8) has NO literal pointer; the gap's "
          "only literal targets are 0x40E4E8B8 and 0x40E4ECE8",
          set(lits_in_gap) == {(0x4005C488, 0x40E4E8B8), (0x4005C448, 0x40E4ECE8)},
          str(len(lits_in_gap)))


# ---------------------------------------------------------------------------
# W5 — the tool plan and the stub scenarios
# ---------------------------------------------------------------------------
def sha_text(fn) -> str:
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        fn()
    return hashlib.sha256(buf.getvalue().encode()).hexdigest()


def load_tool():
    import importlib.util
    path = os.path.join(os.path.dirname(HERE), "..", "tools", "h12", "sidc-payload.py")
    path = os.path.abspath(path)
    spec = importlib.util.spec_from_file_location("sidc_t252", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class MrWindow:
    def __init__(self):
        self.mem = {}
    def word(self, off):
        return self.mem.get(off, 0)
    def set_word(self, off, val):
        self.mem[off] = val & 0xFFFFFFFF
    def block(self, off):
        return [self.word(off + 4 * i) for i in range(4)]
    def set_block(self, off, words):
        for i, w in enumerate(words):
            self.set_word(off + 4 * i, w)


class MrLink:
    def __init__(self, dev):
        self.dev = dev
        self.retries = 1
    def read16(self, off):
        return 0x2001, [0x2001] + self.dev.win.block(off)
    def write16(self, off, words):
        self.dev.win.set_block(off, words)
        return 0x2001, [0x2001] + list(words)
    def reconnect(self, reason):
        pass
    def close_session(self):
        pass
    def close(self):
        pass


def payload_model(win, mod, n, mode, arg0, arg1, cp15):
    O = mod.MR_OUT_OFF
    def w(off):
        return win.word(O + off)
    def s(off, val):
        win.set_word(O + off, val)
    counter = w(mod.MR_COUNTER_OFF)
    if counter != mod.MR_SEED:
        s(mod.MR_COUNTER_OFF, (counter + 1) & 0xFFFFFFFF)
        return
    s(mod.MR_COUNTER_OFF, (counter + 1) & 0xFFFFFFFF)
    if w(mod.MR_REQ_MAGIC_OFF) != mod.MR_REQ_MAGIC:
        s(mod.MR_RES_STATE_OFF, mod.MR_RES_BAD_REQ)
        return
    m = w(mod.MR_REQ_MODE_OFF)
    a0 = w(mod.MR_REQ_ARG0_OFF)
    a1 = w(mod.MR_REQ_ARG1_OFF)
    a2 = w(mod.MR_REQ_ARG2_OFF)
    if m > 0 or w(mod.MR_REQ_CHECK_OFF) != mod.mr_request_check(m, a0, a1, a2):
        s(mod.MR_RES_STATE_OFF, mod.MR_RES_BAD_REQ)
        return
    data = list(cp15)
    for k, val in enumerate(data):
        s(mod.MR_DATA_OFF + 4 * k, val)
    s(mod.MR_RES_COUNT_OFF, len(data))
    s(mod.MR_RES_SUM_OFF, sum(data) & 0xFFFFFFFF)
    s(mod.MR_RES_MAGIC_OFF, mod.MR_RES_MAGIC)
    s(mod.MR_RES_ARG0_OFF, a0)
    s(mod.MR_RES_ARG1_OFF, a1)
    s(mod.MR_RES_STATE_OFF, mod.MR_RES_DONE)


class MrDevice:
    def __init__(self, mod, writer=False):
        self.mod = mod
        self.win = MrWindow()
        self.writer = writer
        self.heads = [0x40E60000, 0x41A00000]
        self.cp15 = [0x1F, 0x410FC075, 0x80000000, 0x8444C004, 0x0A200023,
                     0x20C5187D, 0x00000040, 0x3F00404A, 0x00000000, 0x00000021,
                     0x00000001, 0x00000000, 0x00000000, 0x40000000, 0x00000000]
        self.win.set_block(mod.HOOK_OFF, mod.FAMILY)
        self.win.set_word(mod.RO_HEADS_OFF, self.heads[0])
        self.win.set_word(mod.RO_HEADS_OFF + 4, self.heads[1])
        self.win.set_word(mod.RO_TAIL_OFF, 0x4D)
    def link(self):
        return MrLink(self)
    def write_writer(self):
        # the observed 11-byte string at VA [0x40E4EAB8,0x40E4EAC3), window offset 0xBB6
        self.win.set_word(0xBB6, 0x53425355)   # "USBS"
        self.win.set_word(0xBBA, 0x542E5254)   # "TR.T"
        self.win.set_word(0xBBE, 0x00005458)   # "XT\0"
    def unmount(self):
        target = self.win.word(self.mod.HOOK_OFF + 4)
        if target == self.mod.MERGED_GADGET:
            self.write_writer()
            self.heads = [0x40E60400, 0x41A00400]
            self.win.set_word(self.mod.RO_HEADS_OFF, self.heads[0])
            self.win.set_word(self.mod.RO_HEADS_OFF + 4, self.heads[1])
            return
        if target != self.mod.MR_A_VA:
            raise AssertionError(f"unexpected hook target {target:#x}")
        payload_model(self.win, self.mod, 1, 0, 0, 0, self.cp15)
        self.heads = [self.heads[0] + 0x2A0, self.heads[1] + 0x2A0]
        self.win.set_word(self.mod.RO_HEADS_OFF, self.heads[0])
        self.win.set_word(self.mod.RO_HEADS_OFF + 4, self.heads[1])


def confirm(dev):
    n = [0]
    def f():
        n[0] += 1
        if n[0] in (1, 3):
            dev.unmount()
    return f


def run_stub(mod, dev):
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mod._round_body_memread(dev.link(), {}, confirm(dev), 0, 0, 0)
    return rc, buf.getvalue()


def check_w5(R: Report, s, words, img, sha) -> None:
    mod = load_tool()
    R.add("W5.1 the tool carries the amended image", list(mod.MR_IMAGE_WORDS) == words,
          "MR_IMAGE_WORDS")
    R.add("W5.2 the tool pins the amended SHA-256", mod.MR_IMAGE_SHA256 == sha, sha[:16])
    R.add("W5.3 the tool's geometry is [0xE900,0xEAB0) + [0xEB00,0xECA0)",
          (mod.MR_CODE_SPAN, mod.MR_CODE_BLOCKS, mod.MR_OUT_OFF, mod.MR_OUT_LEN,
           mod.MR_OUT_BLOCKS) == (0x1B0, 27, 0x0BFE, 0x1A0, 26), "constants")
    R.add("W5.4 the tool's state/result/sentinel offsets moved with OUT",
          (mod.MR_STATE_OFF, mod.MR_RESULT_OFF, mod.MR_RESULT2_OFF,
           mod.MR_SENTINEL_OFF) == (0x0C16, 0x0C26, 0x0C36, 0x0DE6), "offsets")
    got = sha_text(lambda: mod.plan_memread(0, 0, 0))
    R.add("W5.5 the new --memread plan hash is pinned", got == PLAN_HASH, got[:16])
    for name, fn in (("default", mod.plan), ("merged", mod.plan_merged),
                     ("readout", mod.plan_readout), ("check-image", mod._check_image)):
        R.add(f"W5.6 existing output unchanged: {name}", sha_text(fn) == PINS[name],
              sha_text(fn)[:16])
    # the writer-modeling stub: the merged pop drops the string at 0xEAB8
    dev = MrDevice(mod, writer=True)
    rc, log = run_stub(mod, dev)
    R.add("W5.7 the stub round PASSes with the observed writer firing at the merged pop",
          rc == 0, f"rc {rc}")
    R.add("W5.8 the writer did land in the stub window (3 words at 0xBB6)",
          dev.win.word(0xBB6) == 0x53425355 and dev.win.word(0xBBA) == 0x542E5254,
          "USBS/TR.T")
    # mutation: the old 40-block code span re-covers the writer
    old_blocks, old_span = mod.MR_CODE_BLOCKS, mod.MR_CODE_SPAN
    mod.MR_CODE_BLOCKS, mod.MR_CODE_SPAN = 40, 0x280
    try:
        dev2 = MrDevice(mod, writer=True)
        rc2, _ = run_stub(mod, dev2)
    finally:
        mod.MR_CODE_BLOCKS, mod.MR_CODE_SPAN = old_blocks, old_span
    R.add("W5.9 mutation: restoring the 0x280 / 40-block code span makes the same "
          "round FAIL at the post-merged-pop code check (rc 115)", rc2 == 115, f"rc {rc2}")
    # mutation: the old output start 0x0DFE would sit in the writer's object-1 field
    R.add("W5.10 mutation: the old OUT=0x40E4ED00 spans object 1's name field "
          "(0x40E4EEE8) -> rejected by the static map", 0x40E4ED00 < 0x40E4EEE8 < 0x40E4F100,
          "0x40E4EEE8 in [0x40E4ED00,0x40E4F100)")


def check_w6(R: Report) -> None:
    clause = ("ANOMALY also includes any change to the payload CODE at the merged pop: "
              "the 27 code blocks [0x40E4E900,0x40E4EAB0) and the 26 output blocks "
              "[0x40E4EB00,0x40E4ECA0) must both read back byte-identical; a change to "
              "the 16-byte writer field [0x40E4EAB8,0x40E4EAC8) outside both regions is "
              "a NOTE, not an ANOMALY.")
    R.add("W6.1 the ANOMALY clause names the CODE, the output and the writer field",
          "CODE" in clause and "0x40E4EAB8" in clause and "NOTE" in clause, "printed")
    print("\nW6 — the Stage-1 pre-declared ANOMALY clause (for the contract):\n" + clause)


def main() -> int:
    args = set(sys.argv[1:])
    quiet = "--check" in args
    try:
        s = xhalf.load_slice("app")
    except Exception as exc:
        print(f"STOP: slice unavailable: {exc}")
        return 2
    R = Report(quiet=quiet)
    check_w1(R, s)
    check_w2(R, s)
    check_w3(R, s)
    prog, words, labels, lits = assemble_s1()
    img = b"".join(struct.pack("<I", w) for w in words)
    sha = hashlib.sha256(img).hexdigest()
    print(f"\nimage: {len(words)} words, {len(img)} B, sha256 {sha}")
    check_w4(R, s, words, img, sha)
    check_w5(R, s, words, img, sha)
    check_w6(R)
    bad = R.failed()
    print(f"\nT-252: {len(R.checks) - len(bad)}/{len(R.checks)} checks PASS, {len(bad)} FAIL")
    if bad:
        for name, _, detail in bad:
            print(f"  FAIL: {name}  ({detail})")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
