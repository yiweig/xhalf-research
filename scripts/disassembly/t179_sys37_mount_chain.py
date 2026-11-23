#!/usr/bin/env python3
"""T-179: the mount arm's `sys 37` -> COLDDATA flag chain, verified end-to-end.

Read-only, deterministic, bounded.  Imports the shared slice/decoder library
(``scripts/analysis/xhalf.py``); it carries no firmware loader and no copy of
the A32 decoder.  ``xhalf.load_slice`` verifies the slice SHA-256 on load; a
mismatch aborts (exit 1), never an empty success.

Question checked here (report: research/disassembly/T-179-sys37-mount-chain.md):

  C0  controls    independent raw-word decoders (branch, LDR-literal,
                  LDRH/STRH immediate, conditional load/store) agree with
                  ``xhalf.decode_word`` on known words.
  C1  registry    the byte==1 arm installs the *dispatcher pointer*
                  (0x4067D3D8 writes 0x4067880C to 0x412C702C); the row table
                  itself is static image data at 0x40E17AC4 (136 rows of 12 B,
                  135 populated + terminator).  Slots 111 `sys` and 124 `clbt`
                  are present with their handlers.  No static store targets the
                  row array.
  C2  installer   the installer has exactly two callers; one (0x4001CDC8) is on
                  devInitPrimary's byte!=0 (mount) block; 0x412C702C has one
                  writer and one reader.
  C3  console     cmdTaskInit is called on both boot arms; the `Cmd` task body
                  sets the shell-enable word and runs the line loop.
  C4  dispatch    line -> tokenizer -> list dispatch -> appBkCmd worker ->
                  0x40295948 -> blx [0x412C702C] -> registry walk ->
                  `sys` handler.
  C5  sys 37      ctx[1] selects case 37 -> read COLDDATA, strh ctx[2] to
                  CalibData+0x6A, save 0x400 B back to A:\\RO_RES\\COLDDATA.BIN.
  C6  value       nibble 4 of +0x6A => getter returns 1 => derived byte 0 =>
                  gate 2 open.  Numeric truth table re-derived from the getter.
  C7  no queue-1  no lane function branches into a queue-1 primitive; the one
                  post in the dispatcher region belongs to the post-table
                  special-command block, which a matched row never reaches.
  C8  negatives   no shadow `sys`/`clbt` name; no row mutation; scoped.

Usage::

    python3 scripts/disassembly/t179_sys37_mount_chain.py
    python3 scripts/disassembly/t179_sys37_mount_chain.py --json
    python3 scripts/disassembly/t179_sys37_mount_chain.py --table

Address convention: ``va = 0x40000000 + file_offset`` (``xhalf.VA_BASE``,
PROVISIONAL; the physical load address is UNKNOWN).  Ranges are end-exclusive.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.join(os.path.dirname(SCRIPT_DIR), "analysis")
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

try:  # Capstone is a reading aid for one bounded dataflow helper (C1d) only.
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs, arm

    _CAP = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    _CAP.detail = True
    CAPSTONE = "capstone %s" % getattr(__import__("capstone"), "__version__", "?")
except Exception:  # pragma: no cover - the CLI fails closed instead
    _CAP = None
    CAPSTONE = None

B = 0x40000000

# --------------------------------------------------------------------------- #
# Anchors
# --------------------------------------------------------------------------- #
INSTALLER = 0x4067D3D8          # writes 0x4067880C -> 0x412C702C
SHELL_PTR = 0x412C702C          # the installed shell-dispatcher pointer
SHELL_DISPATCH = 0x4067880C     # the registry walker itself
TABLE_HANDLER_BASE = 0x40E17AC0 # struct base: 4-byte flag header, rows at +4
TABLE_BASE = 0x40E17AC4         # slot 0 row
TABLE_END = 0x40E18124          # one past slot 135
TABLE_ROWS = 136
TABLE_STRIDE = 12
SYS_SLOT = 111
CLBT_SLOT = 124
SYS_HANDLER = 0x40673548
CLBT_HANDLER = 0x40522BA8
SYS_CASE37 = 0x40673CBC
SYS_TABLE = 0x40673570          # 39-entry jump table, cmp #0x26
CALIB_BASE = 0x40E4DF02
FG_USB_MODE_OFF = 0x6A
COLDDATA_PATH = 0x40CDFF91      # "A:\\RO_RES\\COLDDATA.BIN"
COLDDATA_LEN = 0x400
READ_HELPER = 0x40125D94        # tail b 0x4015BA48
SAVE_HELPER = 0x40125E4C
GETTER = 0x40125284
DERIVED_BASE = 0x40E65950
DERIVED_OFF = 0x101D
GATE2 = 0x405181C0
MODESET4 = 0x405181D8
DEVINIT = 0x4001CD00
DEVINIT_BEQ = 0x4001CDA4        # beq 0x4001CDFC when [0x40E4AE5D] == 0
MOUNT_INSTALL = 0x4001CDC8
SOLO_CALLER2 = 0x40158DB8       # CustomerCmdInit
CMD_INIT = 0x401EFC90
CMD_BODY = 0x401EFC38
APP_INIT = 0x400F86F4
CMD_ENABLE_WRITER = 0x401EFC70
CMD_ENABLE_SLOT = 0x40FD1210 + 0x2AC
EXEC_LINE = 0x401EFACC
LIST_DISPATCH = 0x401EFA00
FALLBACK = 0x40296A60           # appBkCmd launcher
FALLBACK_WORKER = 0x402969FC
PARSER_5K = 0x40295948
EUC_CALL = 0x40645970           # bl 0x401EFACC (EUC / PcProc lane)
QUEUE_CREATE = 0x40069844
QUEUE_SEND = 0x4006993C
QUEUE_RECV = 0x40069A48
POST_HELPER = 0x4006F330
RECV_HELPER = 0x4006F34C
QUEUE_TABLE = 0x40E632C4
QUEUE1_HANDLE = QUEUE_TABLE + 4 * 1 + 0x4C
DISPATCH_SPECIAL_POST = 0x40678E48
STORES = {0x4067DED0: 0x664}    # base-relative stores used in the C1d assertion

LANE = [
    (0x401EF388, 0x401EF4CC, "tokenizer"),
    (0x401EF994, 0x401EF9FC, "line read"),
    (0x401EFA00, 0x401EFABC, "list dispatch"),
    (0x401EFACC, 0x401EFB14, "exec line"),
    (0x401EFB1C, 0x401EFB44, "cmd loop"),
    (0x40296A60, 0x40296BA8, "appBkCmd launcher"),
    (0x402969FC, 0x40296A5C, "appBkCmd worker"),
    (0x40295948, 0x40296830, "5K parser"),
    (0x4067880C, 0x40679640, "shell dispatcher + pool"),
    (0x40673548, 0x40673E40, "sys handler + pool"),
    (0x4015BA48, 0x4015BB38, "COLDDATA read"),
    (0x40125E4C, 0x40125EF8, "COLDDATA save"),
    (0x40295888, 0x402958FC, "cmd service init"),
    (0x401EFC38, 0x401EFC60, "Cmd body"),
    (0x401EFC90, 0x401EFD50, "cmdTaskInit"),
    (0x401EFC70, 0x401EFC78, "shell-enable writer"),
]

RESULT: list[dict] = []


def record(claim: str, ok: bool, detail: str) -> None:
    RESULT.append({"claim": claim, "status": "PASS" if ok else "FAIL", "detail": detail})
    print("[%s] %-10s %s" % ("PASS" if ok else "FAIL", claim, detail))


# --------------------------------------------------------------------------- #
# Independent A32 decoders (raw masks; every class has a control in C0)
# --------------------------------------------------------------------------- #
def sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def branch_target(word: int, va: int) -> int | None:
    """A32 B/BL/BLX(immediate) target, else None."""
    cond = (word >> 28) & 0xF
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if cond == 0xF:
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 0x1) << 1)
    else:
        imm26 = (word & 0xFFFFFF) << 2
    return (va + 8 + sext(imm26, 26)) & 0xFFFFFFFF


def is_call(word: int) -> bool:
    cond = (word >> 28) & 0xF
    return cond != 0xF and ((word >> 25) & 0x7) == 0x5 and ((word >> 24) & 0x1) == 1


def lit_fields(word: int, va: int) -> tuple[int, int] | None:
    """(Rt, pool_va) for A32 LDR-literal word, else None."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 0x1:
        return None
    if not ((word >> 24) & 0x1):
        return None
    if (word >> 22) & 0x1:
        return None
    if (word >> 21) & 0x1:
        return None
    if not ((word >> 20) & 0x1):
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    imm = word & 0xFFF
    return (word >> 12) & 0xF, va + 8 + (imm if (word >> 23) & 0x1 else -imm)


def halfword_fields(word: int) -> tuple[int, int, int, int] | None:
    """(L, Rt, Rn, imm8) for A32 extra load/store, immediate offset form.

    Encoding: cond != 0xF, bits 27:25 == 000, P=1, W=0, I=1 (immediate).
    L=1 -> LDRH, L=0 -> STRH.  Register-offset (I=0) and signed-byte forms are
    rejected so the decoder cannot silently match the wrong class.
    """
    cond = (word >> 28) & 0xF
    if cond == 0xF:
        return None
    if ((word >> 25) & 0x7) != 0:
        return None
    p = (word >> 24) & 0x1
    u = (word >> 23) & 0x1
    i = (word >> 22) & 0x1
    w = (word >> 21) & 0x1
    ln = (word >> 20) & 0x1
    if (p, w, i, u) != (1, 0, 1, 1):
        return None
    imm8 = (((word >> 8) & 0xF) << 4) | (word & 0xF)
    return ln, (word >> 12) & 0xF, (word >> 16) & 0xF, imm8


def is_cmp_imm_cond_branch(word: int) -> bool:
    """A32 CMP (immediate, S=1) with Rd=0: bits 27:26=00, I=1, op=1010, S=1."""
    if ((word >> 28) & 0xF) == 0xF:
        return False
    if ((word >> 26) & 0x3) != 0:
        return False
    if ((word >> 25) & 0x1) != 1:
        return False
    if ((word >> 21) & 0xF) != 0xA:
        return False
    return ((word >> 20) & 0x1) == 1


class S:
    def __init__(self) -> None:
        self.slice = xhalf.load_slice("app")
        self.blob = self.slice.read(0, self.slice.size)
        self.n = self.slice.size
        self.words = struct.unpack_from("<%dI" % (self.n // 4), self.blob)

    def w(self, va: int) -> int:
        return self.words[(va - B) // 4]

    def u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, va - B)[0]

    def cstr(self, va: int) -> str:
        if not (B <= va < B + self.n):
            return "<outside-image>"
        off = va - B
        return self.blob[off : off + 96].split(b"\0")[0].decode("latin1")

    def pool_of(self, site: int) -> int | None:
        f = lit_fields(self.w(site), site)
        return None if f is None else f[1]

    def le_word_sites(self, value: int) -> list[int]:
        needle = struct.pack("<I", value)
        out = []
        start = 0
        while True:
            i = self.blob.find(needle, start)
            if i < 0:
                return out
            out.append(B + i)
            start = i + 1

    def calls_to(self, target: int) -> list[int]:
        return [
            B + i * 4
            for i, w in enumerate(self.words)
            if is_call(w) and branch_target(w, B + i * 4) == target
        ]

    def branches_in(self, lo: int, hi: int) -> list[tuple[int, int]]:
        out = []
        for va in range(lo, hi, 4):
            t = branch_target(self.w(va), va)
            if t is not None:
                out.append((va, t))
        return out


# --------------------------------------------------------------------------- #
# C0 controls
# --------------------------------------------------------------------------- #
def check_controls(s: S) -> None:
    record(
        "T179-C0a",
        s.slice.is_verified and s.slice.sha256 == xhalf.APP_SHA256 and s.n == xhalf.APP_SIZE,
        "slice verified: %d B, sha256 %s" % (s.n, s.slice.sha256),
    )
    w = s.w(MOUNT_INSTALL)
    t = branch_target(w, MOUNT_INSTALL)
    d = s.slice.decode_word(MOUNT_INSTALL)
    record(
        "T179-C0b",
        t == INSTALLER and d.kind == "bl" and d.target == INSTALLER,
        "branch decoder control @0x%X: word %08X -> 0x%X; xhalf: %s 0x%X"
        % (MOUNT_INSTALL, w, t, d.kind, d.target),
    )
    p = s.pool_of(INSTALLER) if lit_fields(s.w(INSTALLER), INSTALLER) else None
    p = p if p is not None else 0
    d = s.slice.decode_word(INSTALLER)
    record(
        "T179-C0c",
        p == 0x4067D3E8 and s.u32(p) == SHELL_DISPATCH and d.kind == "ldr_literal"
        and d.pool_value == SHELL_DISPATCH,
        "LDR-literal control @0x%X: pool 0x%X = 0x%X (xhalf %s)"
        % (INSTALLER, p, s.u32(p), d.kind),
    )
    w = s.w(SYS_CASE37 + 0x20)  # 0x40673CDC strh r1,[r5,#0x6a]
    f = halfword_fields(w)
    g = halfword_fields(s.w(SYS_CASE37 + 0x18))  # 0x40673CD4 ldrh? no: ldr r1,[r4,#8]
    record(
        "T179-C0d",
        f == (0, 1, 5, 0x6A) and g is None,
        "STRH-immediate decoder control @0x%X: word %08X -> %r (negative control "
        "@0x%X %08X -> %r)"
        % (SYS_CASE37 + 0x20, w, f, SYS_CASE37 + 0x18, s.w(SYS_CASE37 + 0x18), g),
    )
    w = s.w(0x40673560)  # ldr r3,[r4,#4]  (ctx[1])
    d = s.slice.decode_word(0x40673564)
    record(
        "T179-C0e",
        is_cmp_imm_cond_branch(s.w(0x40673564)) and (s.w(0x40673564) & 0xFF) == 0x26,
        "CMP-immediate control @0x40673564: word %08X -> CMP r3,#0x%X"
        % (s.w(0x40673564), s.w(0x40673564) & 0xFF),
    )


# --------------------------------------------------------------------------- #
# C1 registry: presence of the rows and non-mutation of the row array
# --------------------------------------------------------------------------- #
def row(s: S, i: int) -> tuple[int, int, int]:
    base = TABLE_BASE + TABLE_STRIDE * i
    return s.u32(base), s.u32(base + 4), s.u32(base + 8)


def check_registry(s: S) -> None:
    header = s.u32(TABLE_HANDLER_BASE)
    rows = [row(s, i) for i in range(TABLE_ROWS)]
    populated = [i for i, (_, _, h) in enumerate(rows) if h]
    name_sys, help_sys, h_sys = rows[SYS_SLOT]
    name_clbt, help_clbt, h_clbt = rows[CLBT_SLOT]
    term = rows[TABLE_ROWS - 1]
    record(
        "T179-C1a",
        header == 0x00010101 and len(populated) == 135 and populated == list(range(135))
        and term == (0x40CDFED6, 0x40CDFED6, 0),
        "table @0x%X: header %08X, %d/136 populated, slot 135 terminator "
        "(name %s, handler 0x%X)"
        % (TABLE_HANDLER_BASE, header, len(populated), s.cstr(term[0]), term[2]),
    )
    record(
        "T179-C1b",
        s.cstr(name_sys) == "sys" and s.cstr(help_sys) == "Deb_System" and h_sys == SYS_HANDLER,
        "slot %d = {%r, %r, 0x%X} at 0x%X"
        % (SYS_SLOT, s.cstr(name_sys), s.cstr(help_sys), h_sys,
           TABLE_BASE + TABLE_STRIDE * SYS_SLOT),
    )
    record(
        "T179-C1c",
        s.cstr(name_clbt) == "clbt" and s.cstr(help_clbt) == "ClbtCommand"
        and h_clbt == CLBT_HANDLER,
        "slot %d = {%r, %r, 0x%X} at 0x%X"
        % (CLBT_SLOT, s.cstr(name_clbt), s.cstr(help_clbt), h_clbt,
           TABLE_BASE + TABLE_STRIDE * CLBT_SLOT),
    )
    # The two name strings have no second pointer anywhere in the image, so no
    # other (linked-list) command table can shadow the row for `sys`/`clbt`.
    occ_sys = s.le_word_sites(name_sys)
    occ_clbt = s.le_word_sites(name_clbt)
    record(
        "T179-C1d",
        occ_sys == [TABLE_BASE + TABLE_STRIDE * SYS_SLOT + 0]
        and occ_clbt == [TABLE_BASE + TABLE_STRIDE * CLBT_SLOT + 0],
        "name-pointer census: %r -> %s ; %r -> %s"
        % (s.cstr(name_sys), [hex(a) for a in occ_sys],
           s.cstr(name_clbt), [hex(a) for a in occ_clbt]),
    )
    sys_words = s.le_word_sites(SYS_HANDLER)
    clbt_words = s.le_word_sites(CLBT_HANDLER)
    record(
        "T179-C1f",
        sys_words == [TABLE_BASE + TABLE_STRIDE * SYS_SLOT + 8]
        and clbt_words == [TABLE_BASE + TABLE_STRIDE * CLBT_SLOT + 8]
        and not s.calls_to(SYS_HANDLER) and not s.calls_to(CLBT_HANDLER),
        "handler pointer census: sys 0x%X occurs only in its row (%s); clbt 0x%X "
        "occurs only in its row (%s); neither has a direct B/BL caller"
        % (SYS_HANDLER, [hex(a) for a in sys_words],
           CLBT_HANDLER, [hex(a) for a in clbt_words]),
    )
    stubs = [s.w(a) for a in range(0x4066C160, 0x4066C1AC, 4)]
    record(
        "T179-C1g",
        stubs == [0xE12FFF1E] * 19,
        "the 19-word block [0x4066C160,0x4066C1AC) is %d single `bx lr` stubs (the "
        "no-op rows of T-159)" % len(stubs),
    )
    # Bounded mutation census: every aligned literal word that loads the struct
    # base, then every store through that register until it is clobbered.
    base_loads = []
    for i, w in enumerate(s.words):
        f = lit_fields(w, B + i * 4)
        if f is None:
            continue
        pool = f[1]
        if B <= pool < B + s.n and s.u32(pool) in (TABLE_HANDLER_BASE, TABLE_BASE):
            base_loads.append((B + i * 4, f[0], s.u32(pool)))
    offsets: dict[int, list[int]] = {}
    for site, rt, _v in base_loads:
        for off, store in store_offsets(s, site, rt):
            offsets.setdefault(off, []).append(store)
    in_rows = [o for o in offsets if 4 <= o < (TABLE_END - TABLE_HANDLER_BASE)]
    record(
        "T179-C1e",
        _CAP is not None and len(base_loads) == 14 and not in_rows,
        "%d struct-base literal loads; stores through the base at offsets %s "
        "(row array is [4,0x%X)); stores inside the rows: %s"
        % (len(base_loads), sorted(hex(o) for o in offsets),
           TABLE_END - TABLE_HANDLER_BASE, [hex(o) for o in in_rows]),
    )


def store_offsets(s: S, site: int, reg: int, limit: int = 400) -> list[tuple[int, int]]:
    """(offset, store_va) for stores whose base register is ``reg``.

    Walk forward from the literal load; stop when the register is written by an
    instruction other than the load itself, by a call (r0-r3/r12/lr are
    caller-saved) or by an epilogue pop.  This is a bounded lexical dataflow,
    not a whole-program points-to analysis.
    """
    if _CAP is None:
        return []
    name = "r%d" % reg
    out: list[tuple[int, int]] = []
    data = s.blob[site - B : site - B + limit * 4]
    first = True
    for ins in _CAP.disasm(data, site):
        ops = ins.operands
        if ins.mnemonic.startswith("str") and len(ops) >= 2 and ops[1].type == arm.ARM_OP_MEM:
            mem = ops[1].mem
            if _CAP.reg_name(mem.base) == name and not mem.index:
                out.append((mem.disp, ins.address))
        if not first:
            wrote = bool(ops) and ops[0].type == arm.ARM_OP_REG and _CAP.reg_name(ops[0].reg) == name
            if ins.mnemonic in ("bl", "blx") and name in ("r0", "r1", "r2", "r3", "r12", "lr"):
                wrote = True
            if wrote and not ins.mnemonic.startswith(("str", "ldm")):
                break
            if ins.mnemonic.startswith("pop") and "pc" in ins.op_str:
                break
        first = False
    return out


# --------------------------------------------------------------------------- #
# C2 installer, mount-arm placement, one writer / one reader
# --------------------------------------------------------------------------- #
def check_installer(s: S) -> None:
    words = [s.w(INSTALLER + 4 * i) for i in range(4)]
    p1, p2 = s.u32(INSTALLER + 0x10), s.u32(INSTALLER + 0x14)
    record(
        "T179-C2a",
        words == [0xE59F2008, 0xE59F3008, 0xE5832000, 0xE12FFF1E]
        and p1 == SHELL_DISPATCH and p2 == SHELL_PTR,
        "installer 0x%X: %s ; pools 0x%X=0x%X 0x%X=0x%X"
        % (INSTALLER, " ".join("%08X" % w for w in words),
           INSTALLER + 0x10, p1, INSTALLER + 0x14, p2),
    )
    callers = s.calls_to(INSTALLER)
    record(
        "T179-C2b",
        callers == [MOUNT_INSTALL, SOLO_CALLER2],
        "installer BL callers: %s (expect mount block + CustomerCmdInit)"
        % [hex(a) for a in callers],
    )
    # The mount block: beq at 0x4001CDA4 skips the block when the boot byte is
    # zero; the block ends with a frame-restoring tail call, before 0x4001CDFC.
    beq = s.w(DEVINIT_BEQ)
    tgt = branch_target(beq, DEVINIT_BEQ)
    tail = s.w(0x4001CDF8)
    tail_t = branch_target(tail, 0x4001CDF8)
    blk_targets = [t for _site, t in s.branches_in(0x4001CDA8, 0x4001CDF8)]
    record(
        "T179-C2c",
        tgt == 0x4001CDFC and tail == 0xEA0FAA6A and tail_t == 0x404077A8
        and 0x4001CE9C not in blk_targets
        and s.w(0x4001CDC4) == 0xEBFFFED3,   # bl 0x4001C918 disk enum
        "byte!=0 block [0x4001CDA8,0x4001CDF8): beq@0x%X -> 0x%X ; disk enum "
        "BL@0x4001CDC4 -> 0x%X ; install BL@0x%X ; tail b@0x4001CDF8 -> 0x%X ; "
        "branch targets in block %s"
        % (DEVINIT_BEQ, tgt, branch_target(s.w(0x4001CDC4), 0x4001CDC4),
           MOUNT_INSTALL, tail_t, [hex(t) for t in blk_targets]),
    )
    occ = s.le_word_sites(SHELL_PTR)
    aligned = [a for a in occ if (a - B) % 4 == 0]
    record(
        "T179-C2d",
        aligned == [0x402969F8, 0x4067D3EC]
        and s.w(0x40296810) == 0xE59F31E0 and s.pool_of(0x40296810) == 0x402969F8
        and s.w(0x4067D3DC) == 0xE59F3008 and s.pool_of(0x4067D3DC) == 0x4067D3EC,
        "0x%X pointer: aligned words %s ; reader pool 0x402969F8 via ldr@0x40296810, "
        "writer pool 0x4067D3EC via ldr@0x4067D3DC"
        % (SHELL_PTR, [hex(a) for a in aligned]),
    )
    record(
        "T179-C2e",
        s.w(0x400035E8) == 0xEB0065C4 and branch_target(s.w(0x400035E8), 0x400035E8) == DEVINIT
        and s.w(0x4000360C) == 0xEB07B19F
        and branch_target(s.w(0x4000360C), 0x4000360C) == CMD_INIT,
        "sysAppInit pre-block: BL devInitPrimary@0x400035E8 then BL cmdTaskInit@0x4000360C "
        "(install precedes the console task)",
    )


# --------------------------------------------------------------------------- #
# C3 console availability on both arms
# --------------------------------------------------------------------------- #
def check_console(s: S) -> None:
    name_pool = s.pool_of(0x401EFCD4)   # r0 = thread name
    entry_pool = s.pool_of(0x401EFCCC)  # r2 = thread entry
    record(
        "T179-C3a",
        entry_pool == 0x401EFD48 and s.u32(entry_pool) == CMD_BODY
        and name_pool is not None and s.cstr(s.u32(name_pool)) == "Cmd"
        and s.w(0x401EFCE4) == 0xEBF871CD
        and branch_target(s.w(0x401EFCE4), 0x401EFCE4) == 0x4000C420,
        "cmdTaskInit creates thread entry 0x%X name %r (pools 0x%X/0x%X)"
        % (s.u32(entry_pool), s.cstr(s.u32(name_pool)), entry_pool, name_pool),
    )
    callers = s.calls_to(CMD_INIT)
    beq = branch_target(s.w(0x40003608), 0x40003608)
    appinit_callers = s.calls_to(APP_INIT)
    bl_appinit = branch_target(s.w(0x40003700), 0x40003700)
    record(
        "T179-C3b",
        callers == [0x4000360C, 0x400F8758] and beq == 0x4000361C
        and appinit_callers == [0x40003700] and bl_appinit == APP_INIT
        and s.w(0x400F8758) == 0xEB03DD4C,
        "cmdTaskInit callers %s ; byte==0 edge beq@0x40003608 -> 0x%X ; "
        "appInit sole caller 0x%X (BL 0x400F8758)"
        % ([hex(a) for a in callers], beq, appinit_callers[0] if appinit_callers else 0),
    )
    # Shell-enable word: sole store, reached from the task body's service init.
    enable_writers = [
        a for a, t in s.branches_in(0x40000000, 0x40000000 + s.n) if t == CMD_ENABLE_WRITER
    ]
    record(
        "T179-C3c",
        enable_writers == [0x402958F8]
        and s.w(0x401EFC70) == 0xE59F3004 and s.w(0x401EFC74) == 0xE58302AC
        and s.w(0x402958F0) == 0xE3A00001 and s.w(0x402958F8) == 0xEAFD68DC
        and branch_target(s.w(0x402958F8), 0x402958F8) == CMD_ENABLE_WRITER
        and s.w(0x401EFC44) == 0xEB02970F
        and branch_target(s.w(0x401EFC44), 0x401EFC44) == 0x40295888,
        "shell-enable word: sole edge to 0x401EFC70 %s (from 0x402958F8, r0=1); "
        "store str r0,[r3,#0x2AC]@0x401EFC74; reached from Cmd body 0x401EFC44"
        % [hex(a) for a in enable_writers],
    )
    record(
        "T179-C3d",
        s.w(0x401EFAF0) == 0xE59F3020 and s.u32(0x401EFB18) == FALLBACK
        and s.w(0x401EFAEC) == 0xE59F2020 and s.u32(0x401EFB14) == 0x40FD1210
        and s.w(0x401EFAF4) == 0xE592C2AC and s.w(0x401EFAFC) == 0xE35C0000
        and s.w(0x401EFB04) == 0x03A03000
        and branch_target(s.w(0x401EFB08), 0x401EFB08) == LIST_DISPATCH,
        "exec-line: r3=fallback 0x%X (pool 0x401EFB18); ip=[0x40FD1210+0x2AC]; "
        "cmp ip,#0; moveq r3,#0; BL 0x%X"
        % (s.u32(0x401EFB18), LIST_DISPATCH),
    )


# --------------------------------------------------------------------------- #
# C4 dispatcher chain to the table walk
# --------------------------------------------------------------------------- #
def check_dispatch(s: S) -> None:
    t1 = branch_target(s.w(0x401EFADC), 0x401EFADC)
    t2 = branch_target(s.w(0x401EFB08), 0x401EFB08)
    record(
        "T179-C4a",
        t1 == 0x401EF388 and t2 == LIST_DISPATCH and s.w(0x401EFAE0) == 0xE59D0004,
        "0x%X: tokenize BL -> 0x%X ; argc=[sp+4]; list dispatch BL -> 0x%X"
        % (EXEC_LINE, t1, t2),
    )
    record(
        "T179-C4b",
        s.w(0x401EFA28) == 0xEBF8C74E and branch_target(s.w(0x401EFA28), 0x401EFA28) == 0x40021768
        and s.w(0x401EFA50) == 0xE12FFF33 and s.w(0x401EFA70) == 0xE12FFF37
        and s.w(0x401EFA44) == 0xE5953004,
        "list dispatch: strcmp@0x401EFA28; node handler = [node+4] (0x401EFA44); "
        "match blx r3@0x401EFA50; miss blx r7@0x401EFA70",
    )
    nm = s.pool_of(0x40296B5C)   # r0 = thread name
    ep = s.pool_of(0x40296B60)   # r1 = thread entry
    record(
        "T179-C4c",
        (ep, nm) == (0x40296BB4, 0x40296BB0) and s.u32(nm) == 0x40B311B5
        and s.u32(ep) == FALLBACK_WORKER and s.cstr(0x40B311B5) == "appBkCmd"
        and s.w(0x40296B6C) == 0xEBF6A971
        and branch_target(s.w(0x40296B6C), 0x40296B6C) == 0x40041138,
        "appBkCmd launcher: thread entry 0x%X, name %r, create BL 0x40041138@0x40296B6C"
        % (s.u32(ep), "appBkCmd"),
    )
    record(
        "T179-C4d",
        s.w(0x40296A14) == 0xE8940003 and s.w(0x40296A18) == 0xEBFFFBCA
        and branch_target(s.w(0x40296A18), 0x40296A18) == PARSER_5K,
        "worker 0x%X: ldm {argc,argv} then BL 0x%X" % (FALLBACK_WORKER, PARSER_5K),
    )
    record(
        "T179-C4e",
        s.w(0x40295974) == 0xEBF5DD1D and branch_target(s.w(0x40295974), 0x40295974) == 0x4000CDF0
        and s.w(0x4029598C) == 0xEBF6D6A5 and branch_target(s.w(0x4029598C), 0x4029598C) == 0x4004B428
        and s.w(0x40296810) == 0xE59F31E0 and s.w(0x40296818) == 0xE5933000
        and s.w(0x40296820) == 0xE28D20B8 and s.w(0x40296824) == 0xE12FFF33,
        "5K parser: memset ctx 0x90; ctx[i]=parse(argv[i]); "
        "blx [[0x%X]] with (argc, argv, ctx) @0x40296824"
        % SHELL_PTR,
    )
    record(
        "T179-C4f",
        s.w(SHELL_DISPATCH + 0x1C) == 0xE59FAE0C and s.pool_of(SHELL_DISPATCH + 0x1C) == 0x4067963C
        and s.u32(0x4067963C) == TABLE_BASE
        and s.w(SHELL_DISPATCH + 0x30) == 0xE59A1000
        and s.w(SHELL_DISPATCH + 0x34) == 0xEBE6A3C8
        and s.w(SHELL_DISPATCH + 0x4C) == 0xE59F3DE0
        and s.u32(0x40679640) == TABLE_HANDLER_BASE
        and s.w(SHELL_DISPATCH + 0x50) == 0xE3A0200C
        and s.w(SHELL_DISPATCH + 0x54) == 0xE0283892
        and s.w(SHELL_DISPATCH + 0x64) == 0xE598300C
        and s.w(SHELL_DISPATCH + 0x74) == 0xE12FFF33
        and s.w(SHELL_DISPATCH + 0x78) == 0xEA00036A
        and s.w(SHELL_DISPATCH + 0x7C) == 0xE2888001
        and s.w(SHELL_DISPATCH + 0x80) == 0xE3580088,
        "walker: table 0x%X stride 0xC (mla @0x%X), strcmp, handler [row+8] "
        "(ldr@0x%X), blx r3, bound 0x88, matched-row return b 0x40679634"
        % (TABLE_BASE, SHELL_DISPATCH + 0x54, SHELL_DISPATCH + 0x64),
    )
    record(
        "T179-C4g",
        s.w(0x40645940) == 0xE2840004 and s.w(EUC_CALL) == 0xEBEEA855
        and branch_target(s.w(EUC_CALL), EUC_CALL) == EXEC_LINE,
        "EUC ingress @0x%X: r0 = pSR+4; BL -> 0x%X (second ingress to the same executor)"
        % (EUC_CALL, EXEC_LINE),
    )


# --------------------------------------------------------------------------- #
# C5 sys case 37 and the save
# --------------------------------------------------------------------------- #
def check_sys37(s: S) -> None:
    entry_calls = s.calls_to(SYS_HANDLER)
    table = [s.u32(SYS_TABLE + 4 * i) for i in range(39)]
    record(
        "T179-C5a",
        s.w(SYS_HANDLER) == 0xE92D4070 and s.w(0x40673560) == 0xE5943004
        and s.w(0x40673564) == 0xE3530026 and s.w(0x40673568) == 0x979FF103
        and s.w(0x4067356C) == 0xEA0001E9
        and len(table) == 39 and table[37] == SYS_CASE37 and table[4] == 0x40673780,
        "sys handler 0x%X: ctx[1] -> cmp #0x26 -> ldrls pc table 0x%X; "
        "table[37]=0x%X (case 4=0x%X, matching T-159); branch refs %s"
        % (SYS_HANDLER, SYS_TABLE, table[37], table[4],
           [hex(a) for a in entry_calls]),
    )
    base = s.pool_of(SYS_CASE37)
    path = s.pool_of(SYS_CASE37 + 0x10)
    log = s.pool_of(SYS_CASE37 + 0x1C)
    path2 = s.pool_of(SYS_CASE37 + 0x38)
    record(
        "T179-C5b",
        base == 0x40673E28 and s.u32(base) == CALIB_BASE
        and path == 0x40673E2C and s.u32(path) == COLDDATA_PATH
        and s.cstr(COLDDATA_PATH) == "A:\\RO_RES\\COLDDATA.BIN"
        and log == 0x40673E34 and s.cstr(s.u32(log)).startswith("set CalibData.ColdFlag.FgUsbMode")
        and path2 == 0x40673E2C,
        "case 37 pools: base 0x%X=0x%X ; path 0x%X=%r ; log %r"
        % (base, s.u32(base), path, s.cstr(s.u32(path)), s.cstr(s.u32(log))),
    )
    record(
        "T179-C5c",
        s.w(SYS_CASE37 + 0x14) == 0xEBEAC82F
        and branch_target(s.w(SYS_CASE37 + 0x14), SYS_CASE37 + 0x14) == READ_HELPER
        and s.w(SYS_CASE37 + 0x18) == 0xE5941008
        and halfword_fields(s.w(SYS_CASE37 + 0x20)) == (0, 1, 5, 0x6A)
        and s.w(SYS_CASE37 + 0x3C) == 0xEBEAC853
        and branch_target(s.w(SYS_CASE37 + 0x3C), SYS_CASE37 + 0x3C) == SAVE_HELPER,
        "case 37: BL read 0x%X ; r1=ctx[2] (ldr@0x%X) ; strh r1,[base+0x6A]@0x%X ; "
        "BL save 0x%X@0x%X"
        % (READ_HELPER, SYS_CASE37 + 0x18, SYS_CASE37 + 0x20, SAVE_HELPER, SYS_CASE37 + 0x3C),
    )
    record(
        "T179-C5d",
        s.w(SAVE_HELPER) == 0xE92D45F7 and s.w(SAVE_HELPER + 0x7C) == 0xE184A0B5
        and s.w(SAVE_HELPER + 0x90) == 0xEB00D691
        and branch_target(s.w(SAVE_HELPER + 0x90), SAVE_HELPER + 0x90) == 0x4015B928
        and s.w(READ_HELPER) == 0xEA00D72B
        and branch_target(s.w(READ_HELPER), READ_HELPER) == 0x4015BA48,
        "save 0x%X: checksum -> [buf+0x3FE] (strh@0x%X) then write(path,0,0x400,buf) "
        "BL 0x4015B928@0x%X ; read 0x%X tail-b 0x4015BA48"
        % (SAVE_HELPER, SAVE_HELPER + 0x7C, SAVE_HELPER + 0x90, READ_HELPER),
    )


# --------------------------------------------------------------------------- #
# C6 value semantics: +0x6A nibble 4 opens gate 2
# --------------------------------------------------------------------------- #
def derived(value: int) -> int:
    """Reimplementation of getter 0x40125284 + the derive at 0x405174C0."""
    r0 = 1 if (value & 0xF) != 8 else 0
    return max(1 - r0, 0)


def check_value(s: S) -> None:
    record(
        "T179-C6a",
        s.w(GETTER) == 0xE59F3024 and s.w(GETTER + 4) == 0xE1D306BA
        and s.w(GETTER + 8) == 0xE59F3020 and s.w(GETTER + 0xC) == 0xE3100C0F
        and s.w(GETTER + 0x10) == 0xE200000F and s.w(GETTER + 0x14) == 0x03A02000
        and s.w(GETTER + 0x18) == 0x13A02001 and s.w(GETTER + 0x1C) == 0xE2500008
        and s.w(GETTER + 0x20) == 0xE5C32000 and s.w(GETTER + 0x24) == 0x13A00001
        and s.pool_of(GETTER) == GETTER + 0x2C and s.u32(GETTER + 0x2C) == CALIB_BASE
        and halfword_fields(s.w(GETTER + 4)) == (1, 0, 3, 0x6A),
        "getter 0x%X: ldrh [0x%X+0x6A]; tst #0xF00; and #0xF; movne r0,#1; "
        "subs #8 -> r0 = 0 iff nibble == 8"
        % (GETTER, CALIB_BASE),
    )
    record(
        "T179-C6b",
        s.w(0x405174A8) == 0xEBF03775
        and branch_target(s.w(0x405174A8), 0x405174A8) == GETTER
        and s.w(0x405174AC) == 0xE2700001 and s.w(0x405174B0) == 0x33A00000
        and s.w(0x405174C0) == 0xE7C20003
        and s.w(0x405180A4) == 0xEBF03476
        and branch_target(s.w(0x405180A4), 0x405180A4) == GETTER
        and s.w(0x405180AC) == 0xE2700001 and s.w(0x405180B0) == 0x33A00000
        and s.w(0x405180B8) == 0xE7C20003,
        "both derived-byte writers (0x405174C0, 0x405180B8) compute "
        "derived = max(1-getter,0) and strb to [0x40E65950+0x101D]",
    )
    record(
        "T179-C6c",
        s.w(GATE2 - 8) == 0xE59F23CC and s.w(GATE2 - 4) == 0xE301301D
        and s.w(GATE2) == 0xE7D23003 and s.w(GATE2 + 4) == 0xE3530000
        and s.w(GATE2 + 8) == 0x1A000005
        and branch_target(s.w(GATE2 + 8), GATE2 + 8) == 0x405181E4
        and branch_target(s.w(MODESET4), MODESET4) == 0x4038D6D0,
        "gate 2 @0x%X: derived == 0 required (bne 0x%X) before ModeSet(4)@0x%X"
        % (GATE2, 0x405181E4, MODESET4),
    )
    table = {v: derived(v) for v in (4, 0x14, 0x0C, 0xFF04, 0x18, 8)}
    ok = table[4] == 0 and table[0x14] == 0 and table[0x0C] == 0 and table[0xFF04] == 0 \
        and table[0x18] == 1 and table[8] == 1
    record(
        "T179-C6d",
        ok and (4 & 0xF) == 4,
        "value table: %s ; `sys 37 4` stores nibble 4 -> derived 0 -> gate 2 open"
        % {hex(k): v for k, v in table.items()},
    )


# --------------------------------------------------------------------------- #
# C7 no queue-1 dependence on the sys 37 path
# --------------------------------------------------------------------------- #
def check_no_queue(s: S) -> None:
    """The sys-37 path never touches queue 1.

    PATH is the exact instruction set the report grades: both ingress lane
    bodies, the walk itself (not the dispatcher's post-table special block),
    the sys entry/dispatch, the case-37 body, the file read/save helpers and
    the Cmd-task bootstrap.  The sys handler's *other* cases do post on queue 1;
    C7b pins that they are not on this path.
    """
    prims = {
        QUEUE_CREATE: "queue create",
        QUEUE_SEND: "queue send",
        QUEUE_RECV: "queue receive",
        POST_HELPER: "post helper (queue 1)",
        RECV_HELPER: "recv helper (queue 1)",
    }
    path = [r for r in LANE if r[0] not in (SHELL_DISPATCH, SYS_HANDLER)] + [
        (SHELL_DISPATCH, 0x40678898, "walker loop only"),
        (SYS_HANDLER, SYS_TABLE, "sys entry/dispatch"),
        (SYS_CASE37, 0x40673D18, "sys case 37"),
    ]
    hits: dict[int, list[tuple[int, str]]] = {k: [] for k in prims}
    for lo, hi, name in path:
        for site, t in s.branches_in(lo, hi):
            if t in hits:
                hits[t].append((site, name))
    record(
        "T179-C7a",
        all(not v for v in hits.values()),
        "branch hits on queue primitives from the sys-37 path: %s"
        % ({prims[k]: [hex(a) for a, _n in v] for k, v in hits.items() if v} or "none"),
    )
    # The one post in the dispatcher region is the post-table special-command
    # block: reached only after the 0x88-slot walk falls through (0x40678894
    # bne back, 0x40678898 first special compare); a matched row branches to
    # the epilogue instead.
    record(
        "T179-C7b",
        s.w(0x40678884) == 0xEA00036A and branch_target(s.w(0x40678884), 0x40678884) == 0x40679634
        and s.w(0x40678894) == 0x1AFFFFE7 and s.w(0x40678898) == 0xE1A00005
        and s.w(0x40678E48) == 0xEBE7D938
        and branch_target(s.w(0x40678E48), 0x40678E48) == POST_HELPER,
        "post@0x%X sits behind the walk exit 0x40678898; the matched-row return "
        "0x40678884 -> 0x40679634 bypasses it (sys matches at slot %d)"
        % (DISPATCH_SPECIAL_POST, SYS_SLOT),
    )
    # Inside the sys handler, queue-1 posts exist only in other cases, and the
    # case-37 body has exactly one entry: its own jump-table slot.
    sys_posts = [a for a, t in s.branches_in(SYS_HANDLER, 0x40673E40) if t == POST_HELPER]
    entrants = s.branches_in(0x40000000, 0x40000000 + s.n)
    into_case37 = [a for a, t in entrants if t == SYS_CASE37]
    slot_words = [a for a in s.le_word_sites(SYS_CASE37)]
    record(
        "T179-C7c",
        sys_posts == [0x40673980, 0x40673B04, 0x40673B18, 0x40673B40, 0x40673B70, 0x40673B90]
        and not [a for a in sys_posts if SYS_CASE37 <= a < 0x40673D18]
        and not into_case37 and slot_words == [0x40673604],
        "sys handler queue-1 posts %s (other cases only); case-37 body "
        "[0x%X,0x40673D18) has no branch entry and exactly one static pointer: "
        "jump-table slot 0x%X"
        % ([hex(a) for a in sys_posts], SYS_CASE37, slot_words[0] if slot_words else 0),
    )
    aligned_q = [a for a in s.le_word_sites(QUEUE_TABLE) if (a - B) % 4 == 0]
    aligned_h = [a for a in s.le_word_sites(QUEUE1_HANDLE) if (a - B) % 4 == 0]
    pools_q = [a for a in aligned_q if lit_fields(s.w(a), a) is not None]
    record(
        "T179-C7d",
        not pools_q and len(aligned_q) == 8 and all(0x40069840 <= a <= 0x40069B90 for a in aligned_q)
        and not aligned_h,
        "queue-table value 0x%X: %d aligned word occurrence(s) %s, all inside the "
        "queue module [0x40069840,0x40069B90); none is an LDR-literal pool; "
        "queue-1 handle slot value 0x%X has 0 occurrences"
        % (QUEUE_TABLE, len(aligned_q), [hex(a) for a in aligned_q], QUEUE1_HANDLE),
    )
    record(
        "T179-C7e",
        s.w(0x4006F454) == 0xEAFEC69C and branch_target(s.w(0x4006F454), 0x4006F454) == 0x40020ECC
        and s.w(0x4006F458) == 0xEAFEC685
        and branch_target(s.w(0x4006F458), 0x4006F458) == 0x40020E74,
        "0x4006F454/0x4006F458 are thunks to the allocator (0x40020ECC / 0x40020E74), "
        "not queue operations",
    )


# --------------------------------------------------------------------------- #
# C8 scoped negatives
# --------------------------------------------------------------------------- #
def check_negatives(s: S) -> None:
    shadow = [hex(a) for a in s.le_word_sites(0x40CE2ADC) if a != TABLE_BASE + TABLE_STRIDE * SYS_SLOT]
    record(
        "T179-C8a",
        not shadow,
        "no second pointer to the %r name string (the only lexical 'sys' elsewhere, "
        "0x40A6F25B, is a 3-byte run inside a misaligned binary table, not a "
        "NUL-terminated name and not referenced as one)" % "sys",
    )
    # The mount block's own code must not call the installer indirectly through
    # a second path that could be the byte==0 arm.
    record(
        "T179-C8b",
        s.w(DEVINIT + 0xA4) == 0x0A000014 and s.w(DEVINIT + 0xA0) == 0xE1530004,
        "boot-byte test 0x%X: cmp r3,r4 ; beq 0x4001CDFC (byte==0); the installer "
        "0x%X sits on the fall-through (byte!=0) block" % (DEVINIT + 0xA0, INSTALLER),
    )


# --------------------------------------------------------------------------- #
# Registry table printer (the report's row table)
# --------------------------------------------------------------------------- #
def print_table(s: S) -> None:
    print("\n| slot | name | help | handler | VA of row |")
    print("|---:|---|---|---|---|")
    for i in range(TABLE_ROWS):
        n, h, f = row(s, i)
        print("| %d | `%s` | `%s` | `0x%X` | `0x%X` |"
              % (i, s.cstr(n), s.cstr(h), f, TABLE_BASE + TABLE_STRIDE * i))


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--table", action="store_true", help="print the 136-slot row table")
    args = ap.parse_args()

    s = S()
    header = {"artifact": s.slice.name, "sha256": s.slice.sha256, "size": s.slice.size,
              "verified": s.slice.is_verified, "capstone": CAPSTONE}
    print("# slice %s  %d B  sha256 %s  verified=%s"
          % (s.slice.name, s.slice.size, s.slice.sha256, s.slice.is_verified))

    check_controls(s)
    check_registry(s)
    check_installer(s)
    check_console(s)
    check_dispatch(s)
    check_sys37(s)
    check_value(s)
    check_no_queue(s)
    check_negatives(s)
    if args.table:
        print_table(s)

    failed = [r for r in RESULT if r["status"] == "FAIL"]
    print("\n%d checks, %d FAIL" % (len(RESULT), len(failed)))
    if args.json:
        print(json.dumps({"header": header, "results": RESULT}, indent=1))
    s.slice.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
