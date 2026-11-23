#!/usr/bin/env python3
"""T-194 — is the IPC channel named ``"rtc"`` created anywhere in the 2.00 APP?

Read-only, deterministic, fail-closed on the slice SHA-256.  No disassembler
dependency: every cited word is decoded here with explicit A32 masks, and every
branch target is recomputed from ``imm24`` (and ``H`` for BLX).

Question
--------
T-191 (sealed @ 3588f6b) found a second bare RTC-write path: IPC opcode 5 on
the channel named ``"rtc"`` (``RTC[msg[1]] = msg[2]`` at 0x4033906C), served by
a thread whose name lookup has exactly one literal reference in the image.
This script resolves the *other* half — the channel-create/register API of the
named-resource registry used by that lookup (``ampIpcResRecv``, 0x40022E60) —
and censuses every name passed to it.

Chain established here (each link pinned from bytes)
----------------------------------------------------
  init site A  0x402957EC   memcpy(0x7c B from 0x40B30868) -> stack
  init site B  0x40644D9C   memcpy(0x7c B from 0x40C13640) -> stack
      both -> BL thunk 0x402F38D8   (8-entry API alias table)
               -> B 0x40022778   ampIpcInit(nameTable, count=0x1F)
               -> BL 0x4005202C  initResInfo(nameTable, count)
                    * malloc(0x10F0)            -> [0x40E4E574]   (registry)
                    * malloc(count*0x20)        -> [reg+8]        (name array)
                    * malloc(count*4)           -> [reg+0xC]      (per-name sems)
                    * for i: memcpy(&name[i*0x20], table[i], strlen)
                    * [reg+4] = count

Usage
-----
  python3 scripts/disassembly/t194_rtc_channel.py            # checks
  python3 scripts/disassembly/t194_rtc_channel.py --tables    # + census
  python3 scripts/disassembly/t194_rtc_channel.py --json      # machine-readable

Exit codes: 0 all checks pass, 1 artifact/hash failure or a failed check.
Nothing is written anywhere; the firmware slice is opened O_RDONLY by xhalf.
"""

from __future__ import annotations

import json
import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))
sys.path.insert(0, os.path.join(_REPO, "scripts", "analysis"))

import xhalf  # noqa: E402  (shared hash-pinned slice + VA translation)

VA_BASE = xhalf.VA_BASE  # 0x40000000 (PROVISIONAL image-local link mapping)

# ---------------------------------------------------------------------------
# Pinned bytes — every claim below depends on these exact words
# ---------------------------------------------------------------------------

PINS: dict[int, int] = {
    # --- initResInfo 0x4005202C: the only named-resource registry builder ----
    0x4005202C: 0xE92D45F8,  # push {r3,r4,r5,r6,r7,r8,sl,lr}
    0x40052034: 0xE30100F0,  # movw r0,#0x10F0        (registry struct size)
    0x40052038: 0xE1A06001,  # mov  r6,r1             (count)
    0x4005203C: 0xEBFF3B39,  # bl   malloc(0x40020D28)
    0x40052040: 0xE59F5184,  # ldr  r5,=0x40E4E570    (global base)
    0x4005204C: 0xE5850004,  # str  r0,[r5,#4]        -> [0x40E4E574] = struct
    0x4005209C: 0xE1A04286,  # lsl  r4,r6,#5          (= count*0x20)
    0x400520A4: 0xE1A00004,  # mov  r0,r4
    0x400520A8: 0xE5957004,  # ldr  r7,[r5,#4]        (struct)
    0x400520AC: 0xEBFF3B1D,  # bl   malloc
    0x400520B0: 0xE5953004,  # ldr  r3,[r5,#4]
    0x400520B4: 0xE5870008,  # str  r0,[r7,#8]        -> name array
    0x400520D8: 0xEBFEEB44,  # bl   memset(arr,0,count*0x20)
    0x400520E4: 0xE7987104,  # ldr  r7,[r8,r4,lsl #2] (table[i])
    0x400520F4: 0xEBFEDAEC,  # bl   strlen(table[i])
    0x400520F8: 0xE08AA284,  # add  sl,sl,r4,lsl #5   (entry stride 0x20)
    0x40052108: 0xEBFEDA9F,  # bl   memcpy(entry, table[i], len)
    0x4005211C: 0xE1A00104,  # lsl  r0,r4,#2          (count*4: per-name semaphores)
    0x40052124: 0xEBFF3AFF,  # bl   malloc
    0x4005212C: 0xE585000C,  # str  r0,[r5,#0xC]      -> [reg+0xC] semaphore array
    0x400521B4: 0xE5953004,  # ldr  r3,[r5,#4]
    0x400521B8: 0xE5834004,  # str  r4,[r3,#4]        -> [reg+4] = count
    # --- ampIpcInit 0x40022778: forwards (r0,r1) to initResInfo -------------
    0x40022778: 0xE92D40F7,  # push {r0,r1,r2,r4,r5,r6,r7,lr}
    0x400227C0: 0xE1A00007,  # mov  r0,r7
    0x400227C4: 0xE1A01006,  # mov  r1,r6
    0x400227C8: 0xEB00BE17,  # bl   0x4005202C
    0x40022848: 0xE3A03001,  # mov  r3,#1
    0x4002284C: 0xE59F002C,  # ldr  r0,=log string
    0x40022850: 0xE5853000,  # str  r3,[r5]           -> "ipc inited" flag = 1
    # --- 8-entry API alias table (B thunks) --------------------------------
    0x402F38D8: 0xEAF4BBA6,  # b 0x40022778  ampIpcInit
    0x402F38DC: 0xEAF4BBE8,  # b 0x40022884  (stub: return 0)
    0x402F38E0: 0xEAF4BC88,  # b 0x40022B08  ampIpcInquiry
    0x402F38E4: 0xEAF4BBE8,  # b 0x4002288C  ampIpcMsgSend
    0x402F38E8: 0xEAF4BC29,  # b 0x40022994  ampIpcEvtSend
    0x402F38EC: 0xEAF4BCBB,  # b 0x40022BE0  ampIpcNotify
    0x402F38F0: 0xEAF4BD05,  # b 0x40022D0C  ampIpcResSend
    0x402F38F4: 0xEAF4BD59,  # b 0x40022E60  ampIpcResRecv
    # --- init site A 0x402957EC --------------------------------------------
    0x402957F4: 0xE3A0207C,  # mov  r2,#0x7C          (31 * 4 pointer bytes)
    0x402957F8: 0xE28D000C,  # add  r0,sp,#0xC
    0x402957FC: 0xE59F107C,  # ldr  r1,=0x40B30868    (name table A)
    0x40295800: 0xEBF5CCE1,  # bl   memcpy
    0x40295804: 0xE28D000C,  # add  r0,sp,#0xC
    0x40295808: 0xE3A0101F,  # mov  r1,#0x1F          (count = 31)
    0x4029580C: 0xEB017831,  # bl   0x402F38D8        (thunk -> ampIpcInit)
    # --- init site B 0x40644D9C --------------------------------------------
    0x40644DA8: 0xE28D0004,  # add  r0,sp,#4
    0x40644DAC: 0xE59F1050,  # ldr  r1,=0x40C13640    (name table B)
    0x40644DB0: 0xE3A0207C,  # mov  r2,#0x7C
    0x40644DB4: 0xEBE70F74,  # bl   memcpy
    0x40644DC8: 0xE3A0101F,  # mov  r1,#0x1F
    0x40644DCC: 0xE28D0004,  # add  r0,sp,#4
    0x40644DD0: 0xEBF2BAC0,  # bl   0x402F38D8
    # --- ampIpcResRecv 0x40022E60: name lookup into that registry ----------
    0x40022E64: 0xE59F31E8,  # ldr  r3,=0x40E4AFC4    (ipc-inited flag struct)
    0x40022E98: 0xE3500000,  # cmp  r0,#0             (name NULL?)
    0x40022E9C: 0x13A04000,  # movne r4,#0            (index = 0)
    0x40022EA0: 0x159F61B8,  # ldrne r6,=0x40E4E574   (registry pointer global)
    0x40022EA4: 0x1A00000C,  # bne  0x40022EDC
    0x40022EDC: 0xE5963000,  # ldr  r3,[r6]           (registry struct)
    0x40022EE0: 0xE59F7178,  # ldr  r7,=0x40E4E574
    0x40022EE4: 0xE5932004,  # ldr  r2,[r3,#4]        (count)
    0x40022EE8: 0xE1540002,  # cmp  r4,r2
    0x40022EEC: 0x3AFFFFF2,  # blo  0x40022EBC        (in range -> compare)
    0x40022EBC: 0xE5931008,  # ldr  r1,[r3,#8]        (name array)
    0x40022EC0: 0xE1A00005,  # mov  r0,r5             (query name)
    0x40022EC4: 0xE0811284,  # add  r1,r1,r4,lsl #5   (stride 0x20)
    0x40022EC8: 0xEBFFFA26,  # bl   0x40021768        (strcmp)
    0x40022ECC: 0xE3500000,  # cmp  r0,#0
    0x40022ED0: 0x0A00000D,  # beq  0x40022F0C        (match)
    0x40022ED4: 0xE2844001,  # add  r4,r4,#1
    0x40022ED8: 0xEAFFFFFF,  # b    0x40022EDC
    0x40022EFC: 0xE3E03000,  # mvn  r3,#0             ("optId:-1")
    0x40022F04: 0xE3E06006,  # mvn  r6,#6             (return -6: not found)
    # --- the receiver 0x40338E74 and its retry loop -----------------------
    0x40338E7C: 0xE59F0228,  # ldr  r0,=0x40B5A198    ("rtc")
    0x40338E80: 0xE28D1004,  # add  r1,sp,#4          (&optId out)
    0x40338E84: 0xE28D2038,  # add  r2,sp,#0x38       (&payload, 0x70 B)
    0x40338E88: 0xEBF3A7F4,  # bl   0x40022E60        ampIpcResRecv
    0x40338E8C: 0xE3700002,  # cmn  r0,#2             (-2 = retry quietly)
    0x40338E94: 0x0AFFFFF8,  # beq  0x40338E7C
    0x40338E98: 0xE3500000,  # cmp  r0,#0
    0x40338EAC: 0xE59D1038,  # ldr  r1,[sp,#0x38]     (payload word 0 = opcode)
    0x40338EB4: 0x979FF101,  # ldrls pc,[pc,r1,lsl #2] (opcode dispatch)
    0x40338EB8: 0xEA000078,  # b    0x403390A0        (opcode > 5)
    0x40339064: 0xE59D1040,  # ldr  r1,[sp,#0x40]     (msg[2])
    0x4033906C: 0xEBF47904,  # bl   0x40057484        RTC[index] = value
    0x40339108: 0xEBF34CC4,  # bl   0x4000C420        (create thread)
    0x40339098: 0xEBF32BF1,  # bl   log
    0x4033909C: 0xEAFFFF76,  # b    0x40338E7C        (retry after any error)
}

POOL_PINS: dict[int, int] = {
    0x400521CC: 0x40E4E570,  # &g_ipcReqInfo (initReqInfo struct)
    0x4005200C: 0x40E4E570,
    0x40022860: 0x40E4AFC4,  # &g_ipcInited {flag@0, recvThread@4, inqThread@8}
    0x40023054: 0x40E4AFC4,
    0x40023060: 0x40E4E574,  # &g_ipcResInfo (named-resource registry ptr)
    0x40022E50: 0x40E4E574,  # (ampIpcResSend)
    0x40023064: 0x40ADE576,  # "[error]%s %d: invalid name:%p"
    0x40023068: 0x40ADE5CF,  # "[error]%s %d optId:%d"
    0x40022E44: 0x40E4AFC4,
    0x40295880: 0x40B30868,  # name table A
    0x40644E04: 0x40C13640,  # name table B
    0x403390AC: 0x40B5A198,  # "rtc"
    0x40339144: 0x40338E74,  # thread entry of "Rtc_resRecv"
}

STRING_PINS: dict[int, bytes] = {
    0x40B5A198: b"rtc\x00",
    0x40ADE4C8: b"ampIpcResRecv\x00",
    0x40ADE475: b"ampIpcInit\x00",
    0x40ADE544: b"[error]ipc not init.(%s %d)\n\x00",
    0x40ADE576: b"[error]%s %d: invalid name:%p\n\x00",
    0x40ADE5CF: b"[error]%s %d optId:%d\n\x00",
    0x40ADE535: b"ipcInit done1\n\x00",
    0x40ADE52D: b"Inquiry\x00",
}

# Regions are end-exclusive [start, end).
REG_INITRESINFO = (0x4005202C, 0x400521CC)
REG_AMPIPCINIT = (0x40022778, 0x40022860)
REG_THUNKS = (0x402F38D8, 0x402F38F8)
REG_INITSITE_A = (0x402957EC, 0x40295880)
REG_INITSITE_B = (0x40644D9C, 0x40644DFC)
REG_TABLE_A = (0x40B30868, 0x40B308E4)
REG_TABLE_B = (0x40C13640, 0x40C136BC)
REG_RESRECV = (0x40022E60, 0x40023054)
REG_RTC_RECV = (0x40338E74, 0x403390B0)
REG_RTC_INIT = (0x403390C0, 0x40339134)
REG_STRCMP = (0x40021768, 0x40021784)

THUNK_TARGETS = {
    0x402F38D8: (0x40022778, "ampIpcInit"),
    0x402F38DC: (0x40022884, "stub-return-0"),
    0x402F38E0: (0x40022B08, "ampIpcInquiry"),
    0x402F38E4: (0x4002288C, "ampIpcMsgSend"),
    0x402F38E8: (0x40022994, "ampIpcEvtSend"),
    0x402F38EC: (0x40022BE0, "ampIpcNotify"),
    0x402F38F0: (0x40022D0C, "ampIpcResSend"),
    0x402F38F4: (0x40022E60, "ampIpcResRecv"),
}

NAME_COUNT = 0x1F  # 31, set at both init sites and at ampIpcInit
ENTRY_STRIDE = 0x20  # bytes per name entry (copied C string, zero padded)

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


class Checks:
    def __init__(self) -> None:
        self.rows: list[dict] = []
        self.failed = 0

    def ok(self, cid: str, claim: str, detail: str = "") -> None:
        self.rows.append({"id": cid, "claim": claim, "detail": detail, "status": "PASS"})

    def fail(self, cid: str, claim: str, detail: str = "") -> None:
        self.failed += 1
        self.rows.append({"id": cid, "claim": claim, "detail": detail, "status": "FAIL"})

    def eq(self, cid: str, claim: str, got, want) -> None:
        if got == want:
            self.ok(cid, claim, f"{got!r}")
        else:
            self.fail(cid, claim, f"got {got!r}, want {want!r}")

    def true(self, cid: str, claim: str, cond: bool, detail: str = "") -> None:
        if cond:
            self.ok(cid, claim, detail)
        else:
            self.fail(cid, claim, detail)


# ---------------------------------------------------------------------------
# A32 decoders (explicit masks; no disassembler dependency)
# ---------------------------------------------------------------------------

def sign_extend(v: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (v & (sign - 1)) - (v & sign)


def is_branch_like(word: int) -> bool:
    """B/BL (cond != 0xF, bits 27:25 == 101) or BLX(imm) (cond == 0xF)."""
    if (word >> 28) & 0xF == 0xF:
        return ((word >> 25) & 0x7) == 0x5
    return ((word >> 25) & 0x7) == 0x5


def branch_kind(word: int) -> str:
    if (word >> 28) & 0xF == 0xF:
        return "BLX(imm)"
    return "BL" if (word >> 24) & 1 else "B"


def ldr_literal_fields(word: int, va: int):
    """(Rt, pool_va) for LDR-literal (P=1,W=0,L=1,B=0,Rn=PC), else None."""
    if (word >> 28) & 0xF == 0xF:
        return None
    if (word >> 26) & 0x3 != 0x1:
        return None
    if (word >> 25) & 1:
        return None
    if not (word >> 24) & 1 or (word >> 22) & 1 or (word >> 21) & 1 or not (word >> 20) & 1:
        return None
    if (word >> 16) & 0xF != 0xF:
        return None
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    return rt, va + 8 + (imm if (word >> 23) & 1 else -imm)


def str_imm_fields(word: int):
    """(Rn, Rt, imm12) for STR (immediate, word, P=1,W=0), else None."""
    if (word >> 28) & 0xF == 0xF:
        return None
    if (word >> 26) & 0x3 != 0x1:
        return None
    if (word >> 25) & 1:
        return None
    if not (word >> 24) & 1 or (word >> 22) & 1 or (word >> 21) & 1 or (word >> 20) & 1:
        return None
    return (word >> 16) & 0xF, (word >> 12) & 0xF, word & 0xFFF


def ldr_imm_fields(word: int):
    """(Rn, Rt, imm12) for LDR (immediate, word, P=1,W=0), else None."""
    if (word >> 28) & 0xF == 0xF:
        return None
    if (word >> 26) & 0x3 != 0x1:
        return None
    if (word >> 25) & 1:
        return None
    if not (word >> 24) & 1 or (word >> 22) & 1 or (word >> 21) & 1 or not (word >> 20) & 1:
        return None
    return (word >> 16) & 0xF, (word >> 12) & 0xF, word & 0xFFF


def movw_movt_fields(word: int):
    """('movw'|'movt', Rd, imm16) else None."""
    if (word >> 28) & 0xF == 0xF:
        return None
    if (word >> 24) & 0xF != 0x3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    rd = (word >> 12) & 0xF
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return ("movt" if op == 0x4 else "movw"), rd, imm16


def mov_imm(word: int):
    """(Rd, value) for MOV (immediate, rotated) else None."""
    # cond 00 1 1101 0 Rd rot imm12  (opcode 1101 = MOV)
    if (word >> 28) & 0xF == 0xF:
        return None
    if (word >> 26) & 0x3 != 0x0:
        return None
    if (word >> 25) & 1 != 1:
        return None
    if (word >> 21) & 0xF != 0xD:
        return None
    rd = (word >> 12) & 0xF
    imm = word & 0xFFF
    rot = ((word >> 8) & 0xF) * 2
    value = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
    return rd, value


def mvn_imm(word: int):
    """(Rd, value) for MVN (immediate, rotated) else None."""
    if (word >> 28) & 0xF == 0xF:
        return None
    if (word >> 26) & 0x3 != 0x0 or (word >> 25) & 1 != 1:
        return None
    if (word >> 21) & 0xF != 0xF:
        return None
    rd = (word >> 12) & 0xF
    imm = word & 0xFFF
    rot = ((word >> 8) & 0xF) * 2
    value = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
    return rd, (~value) & 0xFFFFFFFF


def writes_rd(word: int):
    """Conservative: which single register does this word write (or None)?

    Covers the classes used in this file's windows: data-processing
    register/immediate (bits 27:26 == 00), MOVW/MOVT, single and block loads,
    and multiply/MLA.  A word that belongs to none of these returns None and is
    reported by --tables as "unclassified" rather than silently trusted.
    """
    if (word >> 28) & 0xF == 0xF:
        return None
    if (word >> 27) & 0x3 == 0x0:  # data-processing (reg or imm)
        if (word >> 26) & 1 == 0 and (word >> 25) & 1 == 0 and (word >> 4) & 0xF == 0x9:
            return None  # multiply class handled by its own test below
        return (word >> 12) & 0xF
    if (word >> 25) & 0x7 == 0x0:
        m = movw_movt_fields(word)
        if m:
            return m[1]
    if (word >> 26) & 0x3 == 0x1:
        l = (word >> 20) & 1
        p = (word >> 24) & 1
        if l and p:
            return (word >> 12) & 0xF
    return None


def block_load_writes(word: int):
    """Registers loaded by LDM (P=0,W=0,L=1), else empty set."""
    if (word >> 28) & 0xF == 0xF:
        return set()
    if (word >> 25) & 0x7 != 0x4:
        return set()
    if not (word >> 20) & 1:
        return set()
    return {r for r in range(16) if (word >> r) & 1}


# ---------------------------------------------------------------------------
# Slice access helpers
# ---------------------------------------------------------------------------

class Ctx:
    def __init__(self, sl: "xhalf.Slice"):
        self.s = sl
        self.size = sl.expected_size
        self._all = sl.read(0, self.size)
        self._words = [struct.unpack_from("<I", self._all, o)[0] for o in range(0, self.size, 4)]

    def word(self, va: int) -> int:
        off = va - VA_BASE
        if off < 0 or off + 4 > self.size:
            raise xhalf.SliceBoundsError(f"VA 0x{va:08X} outside slice")
        return struct.unpack_from("<I", self._all, off)[0]

    def word_at_off(self, off: int) -> int:
        return struct.unpack_from("<I", self._all, off)[0]

    def u32(self, va: int) -> int:
        return self.word(va)

    def cstr(self, va: int, limit: int = 256) -> bytes:
        off = va - VA_BASE
        if off < 0 or off >= self.size:
            raise xhalf.SliceBoundsError(f"string VA 0x{va:08X} outside slice")
        end = self._all.find(b"\x00", off, min(off + limit, self.size))
        if end < 0:
            return self._all[off:off + limit]
        return self._all[off:end]

    def word_occurrences(self, value: int) -> list[int]:
        return [VA_BASE + 4 * i for i, w in enumerate(self._words) if w == value]

    def branch_sites(self, target: int) -> list[tuple[int, int, str]]:
        out = []
        for i, w in enumerate(self._words):
            if not is_branch_like(w):
                continue
            va = VA_BASE + 4 * i
            try:
                t = xhalf.branch_target(w, va)
            except xhalf.DecodeError:
                continue
            if t == target:
                out.append((va, w, branch_kind(w)))
        return out

    def ldr_literal_users(self, pool_va: int) -> list[tuple[int, int]]:
        """(ldr_va, Rt) for every LDR-literal in the slice that reads pool_va."""
        out = []
        for i, w in enumerate(self._words):
            va = VA_BASE + 4 * i
            f = ldr_literal_fields(w, va)
            if f and f[1] == pool_va:
                out.append((va, f[0]))
        return out


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def run(c: Checks, ctx: Ctx, tables: bool) -> dict:
    result: dict = {}

    # -- C1: provenance and pins -------------------------------------------
    c.eq("T194-C1a", "slice size is 14,910,464 B (0xE38400)", ctx.size, 0xE38400)
    bad = 0
    for va, want in PINS.items():
        got = ctx.word(va)
        if got != want:
            bad += 1
            c.fail("T194-C1b", f"pin 0x{va:08X}", f"got 0x{got:08X}, want 0x{want:08X}")
    c.true("T194-C1b", f"all {len(PINS)} instruction words match the slice", bad == 0, f"{bad} mismatch")
    bad = 0
    for va, want in POOL_PINS.items():
        got = ctx.u32(va)
        if got != want:
            bad += 1
            c.fail("T194-C1c", f"pool pin 0x{va:08X}", f"got 0x{got:08X}, want 0x{want:08X}")
    c.true("T194-C1c", f"all {len(POOL_PINS)} literal-pool words match", bad == 0, f"{bad} mismatch")
    bad = 0
    for va, want in STRING_PINS.items():
        got = ctx.cstr(va) + b"\x00"
        if got != want:
            bad += 1
            c.fail("T194-C1d", f"string pin 0x{va:08X}", f"got {got!r}, want {want!r}")
    c.true("T194-C1d", f"all {len(STRING_PINS)} strings match", bad == 0, f"{bad} mismatch")

    # Decoder self-tests against independently known encodings.
    c.eq("T194-C1e", "branch decoder: movw r0,#0x10F0", movw_movt_fields(0xE30100F0),
         ("movw", 0, 0x10F0))
    c.eq("T194-C1f", "branch decoder: EAF4BBA6 at 0x402F38D8 -> 0x40022778",
         xhalf.branch_target(0xEAF4BBA6, 0x402F38D8), 0x40022778)
    c.eq("T194-C1g", "BL decoder: EBFF3B39 at 0x4005203C -> 0x40020D28",
         xhalf.branch_target(0xEBFF3B39, 0x4005203C), 0x40020D28)
    c.eq("T194-C1h", "LDR-literal decoder: E59F5184 at 0x40052040 -> pool 0x400521CC",
         ldr_literal_fields(0xE59F5184, 0x40052040), (5, 0x400521CC))
    c.eq("T194-C1i", "str decoder: E5850004 at 0x4005204C", str_imm_fields(0xE5850004), (5, 0, 4))
    c.eq("T194-C1j", "mov decoder: E3A0101F", mov_imm(0xE3A0101F), (1, 0x1F))
    # negative control: these words must NOT decode as the class claimed
    c.eq("T194-C1k", "negative control: E5850004 is not a branch",
         is_branch_like(0xE5850004), False)
    c.eq("T194-C1l", "negative control: E1A04286 (lsl) is not a literal load",
         ldr_literal_fields(0xE1A04286, 0x4005209C), None)

    # -- C2: the create/register API ---------------------------------------
    lo, hi = REG_INITRESINFO
    c.eq("T194-C2a", "initResInfo allocates 0x10F0 bytes of registry struct",
         movw_movt_fields(ctx.word(0x40052034)), ("movw", 0, 0x10F0))
    c.eq("T194-C2b", "initResInfo takes count in r1 (moved to r6 at 0x40052038)",
         (ctx.word(0x40052038), ctx.word(0x4005203C)),
         (0xE1A06001, 0xEBFF3B39))
    # 0x40052040 ldr r5,=0x40E4E570 ; 0x4005204C str r0,[r5,#4]
    rt, pool = ldr_literal_fields(ctx.word(0x40052040), 0x40052040)
    c.eq("T194-C2c", "initResInfo loads the global base via literal 0x400521CC",
         (rt, pool), (5, 0x400521CC))
    c.eq("T194-C2d", "the global base word is 0x40E4E570", ctx.u32(0x400521CC), 0x40E4E570)
    c.eq("T194-C2e", "struct pointer is stored at [0x40E4E570+4] = 0x40E4E574",
         str_imm_fields(ctx.word(0x4005204C)), (5, 0, 4))
    # name array: count*0x20, malloc, store at [struct+8]
    c.eq("T194-C2f", "name array size is count<<5 (0x20-byte entries)", ctx.word(0x4005209C), 0xE1A04286)
    lf = ldr_imm_fields(ctx.word(0x400520A8))
    c.eq("T194-C2g", "r7 is reloaded from [r5,#4] (the struct) before the array store", lf, (5, 7, 4))
    c.eq("T194-C2h", "the name array is stored at [struct+8]", str_imm_fields(ctx.word(0x400520B4)),
         (7, 0, 8))
    c.eq("T194-C2i", "entries are copied with an 0x20-byte stride", ctx.word(0x400520F8), 0xE08AA284)
    c.eq("T194-C2j", "the copy is memcpy(entry, table[i], strlen(table[i]))",
         (ctx.word(0x400520E4), ctx.word(0x400520F4), ctx.word(0x40052108)),
         (0xE7987104, 0xEBFEDAEC, 0xEBFEDA9F))
    c.eq("T194-C2k", "the count is finally stored at [struct+4]", ctx.word(0x400521B8), 0xE5834004)
    c.eq("T194-C2l", "ampIpcInit forwards (r0,r1) straight to initResInfo",
         (ctx.word(0x400227C0), ctx.word(0x400227C4), ctx.word(0x400227C8)),
         (0xE1A00007, 0xE1A01006, 0xEB00BE17))
    c.eq("T194-C2m", "ampIpcInit stores the 'inited' flag = 1 at [0x40E4AFC4]",
         (ctx.word(0x40022848), ctx.word(0x40022850)), (0xE3A03001, 0xE5853000))
    c.eq("T194-C2n", "strcmp at 0x40021768 compares byte-by-byte until a difference/end",
         [ctx.word(0x40021768 + 4 * i) for i in range(6)],
         [0xE4D02001, 0xE4D13001, 0xE3520001, 0x21520003, 0x0AFFFFFA, 0xE0520003])
    # Idempotence: a second ampIpcInit returns before rebuilding the registry.
    c.eq("T194-C2o", "ampIpcInit returns early when the inited flag is already set",
         (ctx.word(0x40022784), ctx.word(0x4002278C), ctx.word(0x40022790),
          ctx.word(0x400227A4), ctx.word(0x40022850)),
         (0xE5953000, 0xE3530000, 0x0A000004, 0xEA00002B, 0xE5853000))

    # -- C3: the 8-entry API alias table -----------------------------------
    ok = True
    for va, (target, name) in THUNK_TARGETS.items():
        w = ctx.word(va)
        got = xhalf.branch_target(w, va) if is_branch_like(w) else None
        if got != target or branch_kind(w) != "B":
            ok = False
            c.fail("T194-C3a", f"thunk 0x{va:08X} -> {name}", f"got {got!r}")
    c.true("T194-C3a", "8-entry alias table 0x402F38D8..0x402F38F4 (B thunks)", ok,
           ", ".join(f"0x{k:08X}" for k in THUNK_TARGETS))

    # -- C4: the create-call census ----------------------------------------
    init_calls = ctx.branch_sites(0x40022778)
    c.eq("T194-C4a", "only branch into ampIpcInit is the alias-table thunk",
         [(hex(va), kind) for va, _w, kind in init_calls], [("0x402f38d8", "B")])
    res_calls = ctx.branch_sites(0x4005202C)
    c.eq("T194-C4b", "only branch into initResInfo is ampIpcInit",
         [(hex(va), kind) for va, _w, kind in res_calls], [("0x400227c8", "BL")])
    thunk_calls = ctx.branch_sites(0x402F38D8)
    c.eq("T194-C4c", "ampIpcInit thunk is reached from exactly two init sites",
         sorted(hex(va) for va, _w, _k in thunk_calls), ["0x4029580c", "0x40644dd0"])
    init_movw = [va for va in ctx.word_occurrences(0x40022778)]
    c.eq("T194-C4d", "no literal word equals ampIpcInit (no function-pointer alias)",
         init_movw, [])
    c.eq("T194-C4e", "no literal word equals initResInfo", ctx.word_occurrences(0x4005202C), [])
    # movw/movt construction of the create chain (bounded scan)
    built = []
    lo_rd: dict[int, tuple[int, int]] = {}
    for i, w in enumerate(ctx._words):
        m = movw_movt_fields(w)
        if not m:
            continue
        kind, rd, imm = m
        va = VA_BASE + 4 * i
        if kind == "movw":
            lo_rd[rd] = (va, imm)
        elif rd in lo_rd and 0 < va - lo_rd[rd][0] <= 16:
            val = (imm << 16) | lo_rd[rd][1]
            if val in (0x40022778, 0x4005202C) or 0x402F38D8 <= val < 0x402F38F8:
                built.append((hex(lo_rd[rd][0]), hex(va), hex(val)))
    c.eq("T194-C4f", "no MOVW/MOVT pairs build ampIpcInit/initResInfo/thunk addresses", built, [])

    # call-site argument provenance
    c.eq("T194-C4g", "site A copies 31 pointers (0x7C B) and passes count=31",
         (mov_imm(ctx.word(0x402957F4)), mov_imm(ctx.word(0x40295808))),
         ((2, 0x7C), (1, 0x1F)))
    c.eq("T194-C4h", "site A's table pointer literal is 0x40295880 -> 0x40B30868",
         (ldr_literal_fields(ctx.word(0x402957FC), 0x402957FC), ctx.u32(0x40295880)),
         ((1, 0x40295880), 0x40B30868))
    c.eq("T194-C4i", "site B copies 31 pointers (0x7C B) and passes count=31",
         (mov_imm(ctx.word(0x40644DB0)), mov_imm(ctx.word(0x40644DC8))),
         ((2, 0x7C), (1, 0x1F)))
    c.eq("T194-C4j", "site B's table pointer literal is 0x40644E04 -> 0x40C13640",
         (ldr_literal_fields(ctx.word(0x40644DAC), 0x40644DAC), ctx.u32(0x40644E04)),
         ((1, 0x40644E04), 0x40C13640))

    # -- C5: the name tables (the census) ----------------------------------
    def read_table(base: int, n: int) -> list[dict]:
        rows = []
        for i in range(n):
            p = ctx.u32(base + 4 * i)
            s = ctx.cstr(p, 32)
            rows.append({"i": i, "slot": base + 4 * i, "ptr": p, "name": s.decode("latin1")})
        return rows

    table_a = read_table(REG_TABLE_A[0], NAME_COUNT)
    table_b = read_table(REG_TABLE_B[0], NAME_COUNT)
    result["table_a"] = table_a
    result["table_b"] = table_b

    in_slice = all(VA_BASE <= r["ptr"] < VA_BASE + ctx.size for r in table_a + table_b)
    c.true("T194-C5a", "all 62 name pointers lie inside the verified slice", in_slice)
    names_a = [r["name"] for r in table_a]
    names_b = [r["name"] for r in table_b]
    c.eq("T194-C5b", "the two independent tables are content-identical", names_a, names_b)
    c.true("T194-C5c", "every name is non-empty ASCII and fits the 0x20-byte entry",
           all(0 < len(n) < 0x20 and all(32 <= ord(ch) < 127 for ch in n) for n in names_a),
           f"{len(names_a)} entries")
    c.eq("T194-C5d", "distinct names created in-image (nand is listed twice)", len(set(names_a)), 30)
    c.true("T194-C5e", 'the name "rtc" is NOT in the create table', "rtc" not in names_a and "rtc" not in names_b)
    c.true("T194-C5f", 'control: the name "upgrade" IS in the create table', "upgrade" in names_a)
    c.true("T194-C5g", 'control: no entry equals "rtc" case-insensitively',
           all(n.lower() != "rtc" for n in names_a + names_b))
    # the receiver's literal must be the only reference to the "rtc" string
    c.eq("T194-C5h", 'the "rtc" string 0x40B5A198 has exactly one literal word',
         ctx.word_occurrences(0x40B5A198), [0x403390AC])

    # -- C6: the receiver, its lookup and the opcode-5 site ----------------
    c.eq("T194-C6a", "the receiver's name literal is 0x40B5A198", 
         ldr_literal_fields(ctx.word(0x40338E7C), 0x40338E7C), (0, 0x403390AC))
    c.eq("T194-C6b", "the receiver calls ampIpcResRecv",
         xhalf.branch_target(ctx.word(0x40338E88), 0x40338E88), 0x40022E60)
    c.eq("T194-C6c", "the lookup reads count from [struct+4] and names from [struct+8]",
         (ctx.word(0x40022EE4), ctx.word(0x40022EBC)), (0xE5932004, 0xE5931008))
    c.eq("T194-C6d", "the lookup stride is 0x20 and compares with strcmp 0x40021768",
         (ctx.word(0x40022EC4),
          xhalf.branch_target(ctx.word(0x40022EC8), 0x40022EC8)),
         (0xE0811284, 0x40021768))
    c.eq("T194-C6e", "an exhausted lookup returns -6 (MVN r6,#6)", mvn_imm(ctx.word(0x40022F04)),
         (6, 0xFFFFFFF9))
    c.eq("T194-C6e2", "MVN decoder self-test: MVN r3,#0 = -1", mvn_imm(0xE3E03000), (3, 0xFFFFFFFF))
    c.eq("T194-C6f", "the receiver retries on any non-zero result (b 0x40338E7C)",
         (xhalf.branch_target(ctx.word(0x4033909C), 0x4033909C),
          xhalf.branch_target(ctx.word(0x40338E94), 0x40338E94)),
         (0x40338E7C, 0x40338E7C))
    c.eq("T194-C6g", "opcode dispatch table index 5 -> 0x40339064",
         ctx.u32(0x40338EBC + 4 * 5), 0x40339064)
    c.eq("T194-C6h", "opcode 5 writes RTC[msg[1]]=msg[2] via the mailbox API",
         xhalf.branch_target(ctx.word(0x4033906C), 0x4033906C), 0x40057484)
    c.eq("T194-C6i", "RTC init creates the receiver thread (0x4000C420, entry 0x40338E74)",
         (xhalf.branch_target(ctx.word(0x40339108), 0x40339108), ctx.u32(0x40339144)),
         (0x4000C420, 0x40338E74))
    c.eq("T194-C6j", "the RTC init step never reaches the channel-create chain",
         [(hex(va), kind) for va, _w, kind in ctx.branch_sites(0x4005202C)], [("0x400227c8", "BL")])
    # scoped negative: no branch into initResInfo/ampIpcInit from the RTC module
    rt_low, rt_high = 0x40338000, 0x4033A000
    c.true("T194-C6k", "no call from the RTC module (0x40338xxx-0x40339xxx) to the create chain",
           not any(rt_low <= va < rt_high for va, _w, _k in init_calls + res_calls))
    c.eq("T194-C6l", "a failed lookup takes the error branch, logs, and loops back to the recv",
         (ctx.word(0x40338EA4), ctx.word(0x40338EA8),
          xhalf.branch_target(ctx.word(0x40338EA8), 0x40338EA8),
          xhalf.branch_target(ctx.word(0x4033909C), 0x4033909C)),
         (0x13A02049, 0x1A00007A, 0x40339098, 0x40338E7C))

    # -- C7: registry writer census ----------------------------------------
    uses_base = ctx.word_occurrences(0x40E4E570)
    uses_reg = ctx.word_occurrences(0x40E4E574)
    result["uses_0x40E4E570"] = [hex(x) for x in uses_base]
    result["uses_0x40E4E574"] = [hex(x) for x in uses_reg]
    c.eq("T194-C7a", "the registry-pointer global 0x40E4E574 appears in exactly 4 pool words",
         [hex(x) for x in uses_reg], ["0x40022e50", "0x40023060", "0x40023114", "0x40052958"])
    # every store to [base+4] found by a bounded forward scan of each base use.
    # Offset 4 of 0x40E4E570 is the registry-pointer global 0x40E4E574.  Offset 8
    # is a *different* global (0x40E4E578, the message-queue pointer) and is not
    # part of this claim.
    stores = []
    for pool in uses_base:
        for ldr_va, rt in ctx.ldr_literal_users(pool):
            for va in range(ldr_va + 4, min(ldr_va + 0xA0, VA_BASE + ctx.size), 4):
                st = str_imm_fields(ctx.word(va))
                if st and st[0] == rt and st[2] == 4:
                    # invalidate when rt is redefined between the load and the store
                    redefined = False
                    for va2 in range(ldr_va + 4, va, 4):
                        w2 = ctx.word(va2)
                        if rt in block_load_writes(w2):
                            redefined = True
                            break
                        d = writes_rd(w2)
                        if d == rt:
                            redefined = True
                            break
                    stores.append({"ldr": ldr_va, "store": va, "rt": rt,
                                   "off": st[2], "redefined": redefined})
    result["base_stores"] = stores
    real = [s for s in stores if not s["redefined"]]
    c.eq("T194-C7b", "the only store to [0x40E4E570+4] is initResInfo's registry publish",
         [(hex(s["ldr"]), hex(s["store"]), s["off"]) for s in real],
         [("0x40052040", "0x4005204c", 4)])
    c.true("T194-C7c", "the apparent [r4,#4]/[r4,#8] stores at 0x40052920/0x40052938 follow a "
           "redefinition of r4 (queue-block pointer), not the registry",
           all(s["redefined"] for s in stores if s["store"] in (0x40052920, 0x40052938)))
    # no store to [registry+4] (count) or [registry+8] (array) found by scanning
    # the functions that load 0x40E4E574
    count_writers = []
    for pool in uses_reg:
        for ldr_va, rt in ctx.ldr_literal_users(pool):
            for va in range(ldr_va + 4, min(ldr_va + 0x100, VA_BASE + ctx.size), 4):
                lf2 = ldr_imm_fields(ctx.word(va))
                if not lf2 or lf2[0] != rt:
                    continue
                base_reg = lf2[1]
                for va2 in range(va + 4, min(va + 0x140, VA_BASE + ctx.size), 4):
                    st = str_imm_fields(ctx.word(va2))
                    if st and st[0] == base_reg and st[2] in (4, 8):
                        redefined = any(writes_rd(ctx.word(v)) == base_reg
                                        for v in range(va + 4, va2, 4))
                        if not redefined:
                            count_writers.append(hex(va2))
    c.eq("T194-C7d", "no other writer of [registry+4] (count) or [registry+8] (name array)",
         count_writers, [])
    c.eq("T194-C7e", "initResInfo makes exactly three allocations: struct, names, semaphores",
           [hex(v) for v, _w, _k in ctx.branch_sites(0x40020D28) if 0x40052000 <= v < 0x40052200],
           ["0x4005203c", "0x400520ac", "0x40052124"])
    c.eq("T194-C7f", "the semaphore array is count*4 and stored at [reg+0xC]",
         (ctx.word(0x4005211C), ctx.word(0x4005212C)), (0xE1A00104, 0xE585000C))

    if tables:
        result["base_stores_table"] = stores
        result["pins"] = {f"0x{k:08X}": f"0x{v:08X}" for k, v in PINS.items()}

    return result


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv: list[str]) -> int:
    show_tables = "--tables" in argv
    as_json = "--json" in argv
    sl = xhalf.load_slice("app")
    sl.verify()  # fail closed on SHA-256 / size mismatch
    ctx = Ctx(sl)
    c = Checks()
    result = run(c, ctx, show_tables)
    result["checks"] = c.rows
    result["failed"] = c.failed
    result["slice"] = {"path": xhalf.APP_RELPATH, "sha256": sl.sha256, "size": ctx.size}

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"# T-194  slice {xhalf.APP_RELPATH}")
        print(f"# sha256 {sl.sha256}  size {ctx.size} (0x{ctx.size:X})")
        if show_tables:
            print("\n## Create census — the 31 names passed to initResInfo")
            print("idx  slot        string")
            for r in result["table_a"]:
                print(f"{r['i']:3d}  0x{r['slot']:08X}  {r['name']}")
            print("\n## Literal-pool uses of the two IPC globals")
            print("0x40E4E570:", " ".join(result["uses_0x40E4E570"]))
            print("0x40E4E574:", " ".join(result["uses_0x40E4E574"]))
            print("\n## Stores to [0x40E4E570+off] within the bounded scan")
            for s in result.get("base_stores_table", []):
                print(f"  ldr 0x{s['ldr']:08X} -> store 0x{s['store']:08X} off {s['off']} "
                      f"base redefined before store: {s['redefined']}")
            print()
        for row in c.rows:
            mark = "PASS" if row["status"] == "PASS" else "FAIL"
            print(f"{mark} {row['id']:12s} {row['claim']}" + (f"  [{row['detail']}]" if row["detail"] else ""))
        print(f"\n{len(c.rows)} checks, {c.failed} FAIL")

    return 0 if c.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
