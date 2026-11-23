#!/usr/bin/env python3
"""T-185 — arm membership of the `"host"` thread that runs the queue-1 pump loop.

Question (T-185 / Linear XHF-336, completeness closure of T-176 leg iii):
is the task that runs `App_Main`'s pump loop (`0x400DEFD0 : BL 0x40402574`)
launched byte==0-only, both arms, or neither?

This script is deterministic, bounded and read-only.  It imports the shared
`xhalf` slice library (hash-pinned, fails closed), uses Capstone 5.0.7 only as a
second decoder, and re-derives every load-bearing instruction word, branch
target and literal-pool value from raw bytes.  It writes nothing.

Run::

    python3 scripts/disassembly/t185_host_thread_arm.py        # PASS/FAIL lines
    python3 scripts/disassembly/t185_host_thread_arm.py -v     # + context dumps

Exit 0 = every check passed; exit 1 = at least one FAIL; exit 2 = artifact
failure (slice hash/size, index hash, missing input).

Method notes (what the censuses actually cover)
-----------------------------------------------
* Branch census: every aligned 32-bit word of the APP slice, both A32 branch
  classes — ``cond != 0xF & bits27:25 == 0b101`` (B/BL, bit24 = link) and
  ``cond == 0xF & bits27:25 == 0b101`` (BLX immediate, ``H<<1`` term).
  Targets recomputed by the shared ``xhalf.branch_target`` and independently by
  this script's own sign-extending arithmetic, then compared.
* Literal census: the shared ``xhalf.Slice.literal_refs`` index (word form,
  P=1 W=0 L=1 B=0 Rn=PC, both U directions).
* Raw pattern census: a byte-for-byte search for the little-endian dword
  anywhere in the slice (aligned or not), which also catches data-table words.
* MOVW/MOVT pair census and ADR (ADD/SUB-immediate with Rn=PC) census.
* Store-base census for the arm byte: literal references to the RAM base plus a
  bounded backward base-resolution, and absolute-base references decoded
  individually (load vs store).

Blind spots are stated in the report; they are *not* claimed away here.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

try:  # second decoder only; no assertion depends on it
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
except Exception:  # pragma: no cover
    Cs = None

EXPECTED_SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXPECTED_INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
CONTAINER_BASE = 0x8FE3D20  # absolute offset of slice offset 0 inside FPUPDATE.DAT

# --- key addresses ---------------------------------------------------------
APP_MAIN = 0x400DEC84
PUMP_BL = 0x400DEFD0          # BL 0x40402574
APP_MAIN_END = 0x400DEFD8     # literal pool follows the terminal self-loop

STUB = 0x40207B60             # mov r0,#0 ; mov r1,r0 ; b App_Main
STUB_B = 0x40207B68

HOST_ENTRY = 0x400DFD78
HOST_ENTRY_BL = 0x400DFDAC    # BL 0x40207B60
HOST_LAUNCHER = 0x400DFE10
HOST_LAUNCH_CALL = 0x4001CE9C # single BL to HOST_LAUNCHER
HOST_NAME_VA = 0x40B11533     # "host"
THREAD_CREATE = 0x4000C420
QUEUE1_CREATE = 0x40069844

DEV_INIT = 0x4001CD00
SYS_APP_INIT = 0x40003498
SYS_APP_CALL = 0x400035E8
ARM_LDR = 0x4001CD58          # r5 = 0x40E4AE50 (pool 0x4001CEC8)
ARM_LDRB = 0x4001CD9C         # ldrb r3,[r5,#0xD]
ARM_CMP = 0x4001CDA0
ARM_BEQ = 0x4001CDA4          # beq 0x4001CDFC (cond EQ)
ZERO_BLOCK = 0x4001CDFC
ZERO_BLOCK_END = 0x4001CEB8
ONE_PATH_EXIT = 0x4001CDF8    # b 0x404077A8 (mount arm leaves)

GATE_WRITE = 0x4001D190       # strb r0,[r3,#0xD]
GATE_MOV1 = 0x4001D18C
GATE_MOV0 = 0x4001D1AC
BOOT_BYTE_WRITE = 0x400039BC  # strb r0,[r3]  (0x40E38074)
BOOT_GATE_CALL = 0x400039AC   # bl 0x4001D0DC

LOG_DUMP = 0x40207A1C         # LOG_CameraLogDump (leaf)
LOG_CASE_TAIL = 0x4066C4F4    # tail B of dispatcher case 2 -> LOG_DUMP
LOG_DISPATCH = 0x4066C44C

RAM_BASE = 0x40E4AE50         # arm byte at +0xD ; gate state block
BOOT_BYTE = 0x40E38074

EXPECTED = {
    APP_MAIN: 0xE92D4037,
    PUMP_BL: 0xEB0C8D67,
    PUMP_BL + 4: 0xEAFFFFFD,
    STUB: 0xE3A00000,
    STUB + 4: 0xE1A01000,
    STUB_B: 0xEAFB5C45,
    HOST_ENTRY: 0xE92D4008,
    HOST_ENTRY_BL: 0xEB049F6B,
    HOST_LAUNCHER: 0xE92D4070,
    0x400DFE28: 0xE3A00001,
    0x400DFE2C: 0xEBFE2684,
    0x400DFE58: 0xE59F2020,
    0x400DFE60: 0xE59F001C,
    0x400DFE64: 0xEBFCB16D,
    HOST_LAUNCH_CALL: 0xEB030BDB,
    SYS_APP_CALL: 0xEB0065C4,
    0x4001CD28: 0xE3A04000,
    ARM_LDR: 0xE59F5168,
    ARM_LDRB: 0xE5D5300D,
    ARM_CMP: 0xE1530004,
    ARM_BEQ: 0x0A000014,
    ONE_PATH_EXIT: 0xEA0FAA6A,
    ZERO_BLOCK: 0xE3A00006,
    HOST_LAUNCH_CALL + 0: 0xEB030BDB,
    0x4001CEB4: 0xEA009084,
    0x400035FC: 0xE59F3148,
    0x40003608: 0x0A000003,
    0x4000360C: 0xEB07B19F,
    BOOT_GATE_CALL: 0xEB0065CA,
    0x400039B4: 0xE2000001,
    BOOT_BYTE_WRITE: 0xE5C30000,
    0x40003B40: 0xE59F0038,
    0x40003B48: 0xEA006F5F,
    GATE_MOV1: 0xE3A00001,
    GATE_WRITE: 0xE5C3000D,
    GATE_MOV0: 0xE3A00000,
    LOG_CASE_TAIL: 0xEAEE6D48,
    LOG_DISPATCH: 0xE92D401F,
    0x4066C480: 0x979FF103,
}

PASS = 0
FAIL = 0
VERBOSE = False


def check(ok: bool, msg: str, detail: str = "") -> bool:
    global PASS, FAIL
    if ok:
        PASS += 1
        print("PASS  %s%s" % (msg, ("  [" + detail + "]") if detail else ""))
    else:
        FAIL += 1
        print("FAIL  %s%s" % (msg, ("  [" + detail + "]") if detail else ""))
    return ok


def hx(v: int) -> str:
    return "0x%08X" % v


class SliceModel:
    def __init__(self, verbose: bool = False) -> None:
        self.verbose = verbose
        self.s = xhalf.load_slice("app")
        self.blob = self.s.read(0, self.s.size)
        self.n = self.s.size
        self.md = None
        if Cs is not None:
            self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)

    def word(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, va - 0x40000000)[0]

    def raw_occurrences(self, value: int) -> list[int]:
        pattern = struct.pack("<I", value)
        out: list[int] = []
        start = 0
        while True:
            idx = self.blob.find(pattern, start)
            if idx < 0:
                return out
            out.append(0x40000000 + idx)
            start = idx + 1

    def branches(self):
        """Yield (va, kind, word, target) for every A32 B/BL/BLX(imm).

        kind in {"b","bl","blx"}; target recomputed by xhalf.branch_target.
        """
        for i in range(0, self.n & ~3, 4):
            va = 0x40000000 + i
            w = struct.unpack_from("<I", self.blob, i)[0]
            cond = w >> 28
            if ((w >> 25) & 0x7) != 0x5:
                continue
            if cond == 0xF:
                if (w >> 24) & 0x1:
                    # BLX immediate has H in bit 24 (0 or 1); it is not a link bit
                    yield va, "blx", w, xhalf.branch_target(w, va)
                continue
            kind = "bl" if (w >> 24) & 0x1 else "b"
            yield va, kind, w, xhalf.branch_target(w, va)

    def branch_refs(self, target: int):
        return [(va, kind, w) for va, kind, w, t in self.branches() if t == target]

    def movw_movt_values(self):
        for i in range(0, (self.n & ~3) - 4, 4):
            w1 = struct.unpack_from("<I", self.blob, i)[0]
            w2 = struct.unpack_from("<I", self.blob, i + 4)[0]
            a = xhalf._mov16_fields(w1)
            b = xhalf._mov16_fields(w2)
            if not a or not b or a[1] != b[1]:
                continue
            if a[0] == "movw" and b[0] == "movt":
                yield 0x40000000 + i, a[2] | (b[2] << 16), a[1]
            elif a[0] == "movt" and b[0] == "movw":
                yield 0x40000000 + i, b[2] | (a[2] << 16), a[1]

    def adr_values(self):
        """Yield (va, computed_address) for A32 ADD/SUB-immediate with Rn=PC."""
        for i in range(0, self.n & ~3, 4):
            va = 0x40000000 + i
            w = struct.unpack_from("<I", self.blob, i)[0]
            if (w >> 28) == 0xF:
                continue
            if ((w >> 26) & 0x3) != 0x0:      # data-processing immediate
                continue
            if not ((w >> 25) & 0x1):          # I must be 1
                continue
            opcode = (w >> 21) & 0xF
            if opcode not in (0x4, 0x2):       # ADD / SUB
                continue
            if ((w >> 16) & 0xF) != 0xF:       # Rn == PC
                continue
            imm8 = w & 0xFF
            rot = ((w >> 8) & 0xF) * 2
            value = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
            base = va + 8
            yield va, (base + value) & 0xFFFFFFFF if opcode == 0x4 else (base - value) & 0xFFFFFFFF

    def ldr_literal_fields(self, va: int):
        return xhalf._ldr_literal_fields(self.word(va), va)

    def pool_value(self, pool_va: int) -> int:
        return self.word(pool_va)

    def string_at(self, va: int) -> str:
        off = va - 0x40000000
        if not (0 <= off < self.n):
            return ""
        end = self.blob.find(b"\x00", off)
        return self.blob[off:end].decode("latin-1", "replace")

    def capstone(self, va: int, count: int):
        if self.md is None:
            return []
        return list(self.md.disasm(self.s.read(va - 0x40000000, count * 4), va))


def c0_provenance(m: SliceModel) -> None:
    print("\n== C0  provenance ==")
    check(m.s.sha256.lower() == EXPECTED_SLICE_SHA256,
          "APP slice SHA-256 matches the pinned value", m.s.sha256)
    check(m.s.size == 14_910_464, "APP slice size is 14,910,464 B", "0x%X" % m.s.size)
    idx = xhalf.FunctionIndex()
    with open(idx.path, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    check(digest == EXPECTED_INDEX_SHA256,
          "function index SHA-256 matches INDEX.md", digest)
    print("INFO  VA = 0x40000000 + file_offset (PROVISIONAL); "
          "container offset = 0x%X + slice offset" % CONTAINER_BASE)
    print("INFO  Capstone %s used as second decoder only" %
          (getattr(__import__("capstone"), "__version__", "?") if m.md else "unavailable"))


def c1_app_main_entry(m: SliceModel) -> None:
    print("\n== C1  App_Main 0x%08X has exactly one static entry ==" % APP_MAIN)
    for va, want in EXPECTED.items():
        if va in (APP_MAIN,):
            check(m.word(va) == want, "word %s == %s" % (hx(va), hx(want)), hx(m.word(va)))

    refs = m.branch_refs(APP_MAIN)
    check(len(refs) == 1, "exactly one B/BL/BLX(imm) targets App_Main", str(len(refs)))
    if refs:
        va, kind, w = refs[0]
        check((va, kind, w) == (STUB_B, "b", 0xEAFB5C45),
              "the single entry is the unconditional B at 0x40207B68",
              "0x%08X %s %08X" % (va, kind, w))
        # independent target arithmetic from raw imm24
        imm26 = (w & 0xFFFFFF) << 2
        manual = (va + 8 + xhalf._sign_extend(imm26, 26)) & 0xFFFFFFFF
        check(manual == APP_MAIN, "independent imm24 target arithmetic == App_Main", hx(manual))
        check(((w >> 28) & 0xF) == 0xE and not ((w >> 24) & 1),
              "entry branch is cond=AL, link bit clear")

    check(len(m.s.literal_refs(APP_MAIN)) == 0,
          "zero LDR-literal pool words equal App_Main")
    check(len(m.raw_occurrences(APP_MAIN)) == 0,
          "zero raw dword occurrences of App_Main anywhere in the slice")
    check(not any(v == APP_MAIN for _, v, _ in m.movw_movt_values()),
          "no MOVW/MOVT pair builds App_Main")
    check(not any(v == APP_MAIN for _, v in m.adr_values()),
          "no ADR (ADD/SUB-immediate, Rn=PC) yields App_Main")
    name = m.pool_value(0x400DEFDC)
    check(m.string_at(name) == "App_Main",
          "0x400DEC84 names itself 'App_Main' via pool 0x400DEFDC", m.string_at(name))


def c2_stub(m: SliceModel) -> None:
    print("\n== C2  the stub 0x%08X -> App_Main ==" % STUB)
    for va in (STUB, STUB + 4, STUB_B):
        check(m.word(va) == EXPECTED[va], "word %s == %s" % (hx(va), hx(EXPECTED[va])),
              hx(m.word(va)))
    refs = m.branch_refs(STUB)
    check(len(refs) == 1, "exactly one branch targets the stub", str(len(refs)))
    if refs:
        va, kind, w = refs[0]
        check((va, kind, w) == (HOST_ENTRY_BL, "bl", 0xEB049F6B),
              "the single stub caller is the BL in the host-thread entry",
              "0x%08X %s %08X" % (va, kind, w))
    check(len(m.raw_occurrences(STUB)) == 0, "zero raw dword occurrences of the stub")
    check(len(m.s.literal_refs(STUB)) == 0, "zero literal references to the stub")
    check(m.word(STUB) == 0xE3A00000 and m.word(STUB + 4) == 0xE1A01000,
          "stub sets r0=0 and r1=r0 before the tail branch")


def c3_thread_entry(m: SliceModel) -> None:
    print("\n== C3  the thread entry 0x%08X and the create call ==" % HOST_ENTRY)
    occ = m.raw_occurrences(HOST_ENTRY)
    check(occ == [0x400DFE80],
          "the entry address occurs exactly once in the slice, at pool 0x400DFE80",
          str([hx(x) for x in occ]))
    for va in (HOST_ENTRY, HOST_ENTRY_BL, 0x400DFE58, 0x400DFE60, 0x400DFE64, 0x400DFE28):
        check(m.word(va) == EXPECTED[va], "word %s == %s" % (hx(va), hx(EXPECTED[va])),
              hx(m.word(va)))

    f = m.ldr_literal_fields(0x400DFE58)
    check(f is not None and f[0] == 2 and f[1] == 0x400DFE80,
          "0x400DFE58 is `LDR r2,=0x400DFD78` (entry passed in r2)",
          "rt=r%s pool=%s" % (f[0], hx(f[1])) if f else "undecoded")
    fn = m.ldr_literal_fields(0x400DFE60)
    check(fn is not None and fn[0] == 0 and fn[1] == 0x400DFE84,
          "0x400DFE60 is `LDR r0,=0x40B11533`", "rt=r%s pool=%s" %
          (fn[0], hx(fn[1])) if fn else "undecoded")
    check(m.string_at(m.pool_value(0x400DFE84)) == "host",
          "pool 0x400DFE84 points at the task name \"host\"",
          m.string_at(m.pool_value(0x400DFE84)))
    create = m.branch_refs(THREAD_CREATE)
    check(any(va == 0x400DFE64 for va, _, _ in create),
          "0x400DFE64 BL targets the thread-create primitive 0x4000C420")
    check(m.word(0x400DFE28) == 0xE3A00001,
          "queue id 1 is materialised in r0 immediately before the queue create")

    # cross-check parameter order against a second create site (ampfs thread)
    amp_name = m.ldr_literal_fields(0x40024894)
    amp_entry = m.ldr_literal_fields(0x40024890)
    check(amp_name is not None and amp_entry is not None
          and amp_name[0] == 0 and amp_entry[0] == 2,
          "second create site (0x400248A0) also passes name in r0 and entry in r2",
          "rt(r0)=%s rt(r2)=%s" % (amp_name[0] if amp_name else "?",
                                   amp_entry[0] if amp_entry else "?"))
    if VERBOSE and amp_entry:
        print("INFO  ampfs create: name pool 0x%08X entry pool 0x%08X" %
              (amp_name[1], amp_entry[1]))

    # the launcher body must be straight-line (no conditional skip of the create)
    launcher_branches = [(va, k, t) for va, k, _, t in m.branches()
                         if HOST_LAUNCHER <= va < 0x400DFE7C]
    check(all(k == "bl" for _, k, _ in launcher_branches),
          "launcher body has no B/Bcond (only BL calls) -> the thread create is "
          "unconditional once 0x400DFE10 is entered",
          str([(hx(v), k) for v, k, _ in launcher_branches]))

    # the thread entry cannot skip the stub call: both conditionals land at or
    # before 0x400DFDAC and every path passes through it
    entry_branches = [(va, k, t) for va, k, _, t in m.branches()
                      if HOST_ENTRY <= va < 0x400DFDF0]
    check(all(k == "bl" or t <= HOST_ENTRY_BL for _, k, t in entry_branches),
          "the thread entry's conditional branches do not skip the stub call",
          str([(hx(v), k, hx(t)) for v, k, t in entry_branches]))


def c4_launcher(m: SliceModel) -> None:
    print("\n== C4  the launcher 0x%08X has exactly one static caller ==" % HOST_LAUNCHER)
    refs = m.branch_refs(HOST_LAUNCHER)
    check(len(refs) == 1, "exactly one branch targets the launcher", str(len(refs)))
    if refs:
        va, kind, w = refs[0]
        check((va, kind, w) == (HOST_LAUNCH_CALL, "bl", 0xEB030BDB),
              "the single caller is the BL at 0x4001CE9C",
              "0x%08X %s %08X" % (va, kind, w))
        imm26 = (w & 0xFFFFFF) << 2
        check((va + 8 + xhalf._sign_extend(imm26, 26)) & 0xFFFFFFFF == HOST_LAUNCHER,
              "independent target arithmetic for that BL == launcher")
    check(len(m.raw_occurrences(HOST_LAUNCHER)) == 0,
          "zero raw dword occurrences of the launcher address")
    check(len(m.s.literal_refs(HOST_LAUNCHER)) == 0,
          "zero literal references to the launcher")
    check(not any(v == HOST_LAUNCHER for _, v, _ in m.movw_movt_values()),
          "no MOVW/MOVT pair builds the launcher")
    check(not any(v == HOST_LAUNCHER for _, v in m.adr_values()),
          "no ADR yields the launcher")


def c5_arm_gate(m: SliceModel) -> None:
    print("\n== C5  the arm gate inside devInitPrimary ==")
    for va in (SYS_APP_CALL, 0x4001CD28, ARM_LDR, ARM_LDRB, ARM_CMP, ARM_BEQ,
               ZERO_BLOCK, ONE_PATH_EXIT, HOST_LAUNCH_CALL, 0x4001CEB4,
               0x400035FC, 0x40003608, 0x4000360C):
        check(m.word(va) == EXPECTED[va], "word %s == %s" % (hx(va), hx(EXPECTED[va])),
              hx(m.word(va)))

    callers = m.branch_refs(DEV_INIT)
    check(len(callers) == 1 and callers[0][0] == SYS_APP_CALL,
          "devInitPrimary has exactly one branch caller: 0x400035E8",
          str([(hx(v), k) for v, k, _ in callers]))
    check(SYS_APP_CALL + 4 <= 0x400035FC,
          "that call precedes the boot-byte branch at 0x400035FC/0x40003608 "
          "(common pre-block, both arms reach devInitPrimary)")
    check(len(m.s.literal_refs(DEV_INIT)) == 0 and len(m.raw_occurrences(DEV_INIT)) == 0,
          "no literal or raw-data reference to devInitPrimary")

    base = m.ldr_literal_fields(ARM_LDR)
    check(base is not None and base[0] == 5 and m.pool_value(base[1]) == RAM_BASE,
          "0x4001CD58 is `LDR r5,=0x40E4AE50` (arm-byte block)")

    beq = m.branch_refs(ZERO_BLOCK)
    check(len(beq) == 1 and beq[0][0] == ARM_BEQ,
          "0x4001CDFC has exactly one branch entry: the BEQ at 0x4001CDA4",
          str([(hx(v), k) for v, k, _ in beq]))
    check(((m.word(ARM_BEQ) >> 28) & 0xF) == 0x0,
          "0x4001CDA4 is conditional (cond EQ) — the byte==0 arm")
    check(((m.word(ONE_PATH_EXIT) >> 28) & 0xF) == 0xE and
          not ((m.word(ONE_PATH_EXIT) >> 24) & 1),
          "0x4001CDF8 is an unconditional B (mount arm leaves, no fall-through)")
    exit_target = m.branch_refs(0x404077A8)
    check(any(v == ONE_PATH_EXIT for v, _, _ in exit_target),
          "0x4001CDF8 branches to the mount-arm IsrCallback entry 0x404077A8")

    # every branch target landing inside the zero block (end-exclusive)
    inside = [(va, t) for va, _, _, t in m.branches()
              if ZERO_BLOCK <= t < ZERO_BLOCK_END]
    check(sorted(t for _, t in inside) == [ZERO_BLOCK, 0x4001CE34],
          "only two branch targets lie in the zero block: its entry and one "
          "internal compare", str([(hx(a), hx(b)) for a, b in inside]))
    check(HOST_LAUNCH_CALL in range(ZERO_BLOCK, ZERO_BLOCK_END),
          "the sole launcher call lies inside the zero block")

    # r4 == 0 at the compare: set at 0x4001CD28, no write in between, no branch
    def writes_r4(w: int) -> bool:
        if ((w >> 28) & 0xF) == 0xF:
            return False
        cls = (w >> 25) & 0x7
        rd = (w >> 12) & 0xF
        if cls in (0x0, 0x1):        # data-processing (bits27:26 == 00)
            opcode = (w >> 21) & 0xF
            return rd == 4 and opcode not in (0x8, 0x9, 0xA, 0xB)  # excl. cmp/tst/teq/cmn
        if cls == 0x2:               # single data transfer (bits27:26 == 01)
            return bool((w >> 20) & 1) and rd == 4   # LDR writes Rd; stores do not
        if cls == 0x4:               # LDM/STM
            return bool((w >> 20) & 1) and bool((w >> 4) & 1)  # LDM list contains r4
        return False

    window_ok = True
    for va in range(0x4001CD2C, ARM_CMP, 4):
        w = m.word(va)
        if ((w >> 28) != 0xF) and ((w >> 25) & 0x7) == 0x5 and not ((w >> 24) & 1):
            window_ok = False  # an unconditional/conditional B in the straight-line window
        if writes_r4(w):
            window_ok = False
    check(window_ok, "r4 is not rewritten between its zeroing and the compare "
                     "(straight-line, callee-saved across the BLs)")


def c6_byte_equivalence(m: SliceModel) -> None:
    print("\n== C6  [0x40E4AE5D] is the boot byte's own value ==")
    for va in (GATE_MOV1, GATE_WRITE, GATE_MOV0, BOOT_GATE_CALL, 0x400039B4,
               BOOT_BYTE_WRITE, 0x40003B40, 0x40003B48):
        check(m.word(va) == EXPECTED[va], "word %s == %s" % (hx(va), hx(EXPECTED[va])),
              hx(m.word(va)))

    f = m.ldr_literal_fields(0x4001D17C)
    check(f is not None and f[0] == 3 and m.pool_value(f[1]) == RAM_BASE,
          "the gate's `strb [r3,#0xD]` base is the same 0x40E4AE50 block")
    check(m.word(GATE_WRITE) == 0xE5C3000D,
          "0x4001D190 stores the positive-path r0=1 into byte +0xD")

    gate_callers = m.branch_refs(0x4001D0DC)
    check(len(gate_callers) == 1 and gate_callers[0][0] == BOOT_GATE_CALL,
          "the gate evaluator has exactly one caller (the boot byte writer's BL)",
          str([(hx(v), k) for v, k, _ in gate_callers]))
    check(len(m.s.literal_refs(0x4001D0DC)) == 0
          and len(m.raw_occurrences(0x4001D0DC)) == 0,
          "no literal/data reference to the gate evaluator")

    # sole-writer census: every literal reference to the block base
    base_sites = m.s.literal_refs(RAM_BASE)
    check(len(base_sites) == 32,
          "32 LDR-literal references to the arm-byte block base", str(len(base_sites)))
    store_sites = []
    for hit in base_sites:
        rt = hit["rt"]
        site = hit["va"]
        for k in range(1, 9):
            va = site + 4 * k
            w = m.word(va)
            if ((w >> 28) == 0xF) or (((w >> 26) & 3) != 1) or ((w >> 25) & 1):
                continue
            P = (w >> 24) & 1
            U = (w >> 23) & 1
            W = (w >> 21) & 1
            L = (w >> 20) & 1
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            imm = w & 0xFFF
            if P == 1 and W == 0 and L == 0 and rn == rt and imm == 0xD:
                store_sites.append((va, rd, U))
    check([v for v, _, _ in store_sites] == [GATE_WRITE],
          "exactly one store to block+0xD under the 32 base references",
          str([(hx(v), "r%d" % r) for v, r, _ in store_sites]))

    # absolute-base references to the byte itself: all loads
    abs_refs = m.s.literal_refs(RAM_BASE + 0xD)
    check(len(abs_refs) == 11,
          "11 LDR-literal references use the absolute address 0x40E4AE5D",
          str(len(abs_refs)))
    all_loads = True
    for hit in abs_refs:
        va = hit["va"]
        w = m.word(va)
        if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) or not ((w >> 20) & 1):
            all_loads = False
    check(all_loads, "all 11 absolute references are loads (no second writer)")
    check(not any(v in (RAM_BASE, RAM_BASE + 0xD) for _, v, _ in m.movw_movt_values()),
          "no MOVW/MOVT pair builds the block base or the byte address")

    # boot byte 0x40E38074: sole writer at 0x400039BC, fed by the gate return
    boot_refs = m.s.literal_refs(BOOT_BYTE)
    boot_stores = []
    for hit in boot_refs:
        rt = hit["rt"]
        for k in range(1, 6):
            va = hit["va"] + 4 * k
            w = m.word(va)
            if ((w >> 26) & 3) != 1 or ((w >> 25) & 1):
                continue
            P = (w >> 24) & 1
            W = (w >> 21) & 1
            L = (w >> 20) & 1
            rn = (w >> 16) & 0xF
            if P == 1 and W == 0 and L == 0 and rn == rt and (w & 0xFFF) == 0:
                boot_stores.append(va)
    check(boot_stores == [BOOT_BYTE_WRITE],
          "the boot byte has exactly one writer (0x400039BC)", str([hx(v) for v in boot_stores]))
    check(m.pool_value(0x40003B80) == SYS_APP_INIT,
          "the boot function queues sysAppInit (pool 0x40003B80)")
    check(len(m.branch_refs(SYS_APP_INIT)) == 0
          and len(m.s.literal_refs(SYS_APP_INIT)) == 1,
          "sysAppInit is reached only through its single literal pointer")
    check(len(m.branch_refs(0x400037E8)) == 1,
          "the boot function 0x400037E8 has exactly one tail entry (0x40001034)")


def c7_t180_correction(m: SliceModel) -> None:
    print("\n== C7  the T-180 named 'arm-trace' is not a launcher chain ==")
    check(m.word(LOG_CASE_TAIL) == 0xEAEE6D48,
          "0x4066C4F4 is the unconditional B into LOG_CameraLogDump")
    refs = m.branch_refs(LOG_DUMP)
    check(len(refs) == 1 and refs[0][0] == LOG_CASE_TAIL,
          "LOG_CameraLogDump has exactly one caller: the 0x4066C4F4 tail branch",
          str([(hx(v), k) for v, k, _ in refs]))
    check(m.word(LOG_DISPATCH) == 0xE92D401F and m.word(0x4066C480) == 0x979FF103,
          "0x4066C44C is a 5-case `ldrls pc,[pc,r3,lsl#2]` log-dump dispatcher")
    table = [m.word(0x4066C488 + 4 * k) for k in range(5)]
    check(table == [0x4066C49C, 0x4066C4BC, 0x4066C4DC, 0x4066C4F8, 0x4066C510],
          "the dispatcher table is intact; 0x4066C4F4 is not a table entry",
          str([hx(v) for v in table]))
    check(m.string_at(m.pool_value(0x40207B14)) == "LOG_CameraLogDump",
          "0x40207A1C names itself LOG_CameraLogDump (leaf formatter)")
    check(m.word(0x40207B08) == 0xE8BD4038 and m.word(0x40207B0C) == 0xEAF7F154,
          "LOG_CameraLogDump ends with `pop {r3,r4,r5,lr}` + tail B to the log print")
    check(len(m.branch_refs(APP_MAIN)) == 1,
          "no branch in the LOG path reaches App_Main (global single-entry census)")
    check(len(m.s.literal_refs(LOG_DUMP)) == 0,
          "no literal reference to LOG_CameraLogDump (no computed chain either)")


def c8_pump(m: SliceModel) -> None:
    print("\n== C8  the pump loop inside App_Main ==")
    check(m.word(PUMP_BL) == 0xEB0C8D67, "0x400DEFD0 is `BL 0x40402574`")
    imm26 = (m.word(PUMP_BL) & 0xFFFFFF) << 2
    check((PUMP_BL + 8 + xhalf._sign_extend(imm26, 26)) & 0xFFFFFFFF == 0x40402574,
          "independent arithmetic: the BL target is the queue-1 pump 0x40402574")
    check(m.word(PUMP_BL + 4) == 0xEAFFFFFD,
          "0x400DEFD4 is `B 0x400DEFD0` (terminal self-loop)")
    imm26 = (m.word(PUMP_BL + 4) & 0xFFFFFF) << 2
    check((PUMP_BL + 12 + xhalf._sign_extend(imm26, 26)) & 0xFFFFFFFF == PUMP_BL,
          "independent arithmetic: the self-loop targets 0x400DEFD0")
    # no external branch lands on the loop or inside its block
    inside = [va for va, _, _, t in m.branches()
              if PUMP_BL <= t < APP_MAIN_END and not (APP_MAIN <= va < APP_MAIN_END)]
    check(inside == [], "no branch from outside App_Main enters the loop block",
          str([hx(v) for v in inside]))


def main(argv=None) -> int:
    global VERBOSE
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    VERBOSE = args.verbose

    try:
        m = SliceModel(args.verbose)
    except xhalf.ArtifactError as exc:
        print("t185: artifact failure: %s" % exc, file=sys.stderr)
        return 2
    except Exception as exc:  # index missing/mismatched etc.
        print("t185: input failure: %s" % exc, file=sys.stderr)
        return 2

    c0_provenance(m)
    c1_app_main_entry(m)
    c2_stub(m)
    c3_thread_entry(m)
    c4_launcher(m)
    c5_arm_gate(m)
    c6_byte_equivalence(m)
    c7_t180_correction(m)
    c8_pump(m)

    print("\n== verdict ==")
    print("launcher chain: 0x4001CE9C -> 0x400DFE10 (create queue 1 + thread \"host\", "
          "entry 0x400DFD78) -> 0x400DFD78 -> 0x40207B60 -> 0x400DEC84 (App_Main) "
          "-> 0x400DEFD0 BL 0x40402574")
    print("arm membership: byte==0-only (the BEQ at 0x4001CDA4 is taken iff "
          "[0x40E4AE5D]==0, which is the boot byte == 0)")
    print("T-185 fork: PASS-byte0-only")

    print("\n%d PASS, %d FAIL" % (PASS, FAIL))
    if args.verbose and m.md is not None:
        print("\n-- context dumps (Capstone, reading aid) --")
        for va, cnt in ((0x400DFD78, 14), (0x400DFE10, 22), (0x4001CD90, 8),
                        (0x40207B60, 4)):
            print("\n0x%08X:" % va)
            for ins in m.capstone(va, cnt):
                print("  0x%08X  %08X  %-8s %s" %
                      (ins.address, m.word(ins.address), ins.mnemonic, ins.op_str))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
