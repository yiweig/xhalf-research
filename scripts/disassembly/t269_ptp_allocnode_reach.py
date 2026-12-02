#!/usr/bin/env python3
"""T-269 - does an ordinary PTP file request reach AllocNode/C4 (the +0x88C slot)?

Deterministic, read-only, offline.  Every load-bearing instruction word is read
from the hash-pinned 2.00 APP slice and its operands are recomputed from the raw
encoding (branch targets from ``va + 8 + imm``, ``movw`` halves reassembled,
LDR-literal pools resolved).  Nothing is written, nothing is executed.

Usage::

    python3 -I scripts/disassembly/t269_ptp_allocnode_reach.py
    python3 -I scripts/disassembly/t269_ptp_allocnode_reach.py --check

Exit codes: 0 = all checks passed; 1 = a self-check failed; 2 = slice hash/size
mismatch or a missing dependency (``xhalf``).  ``--check`` prints failures plus
the summary line.

The script imports the shared library ``scripts/analysis/xhalf.py`` (slice
verification, address translation, ``FunctionIndex``); it does not copy a loader
or a branch decoder.  Capstone is not needed: every decode here is a field mask
asserted against the raw word.
"""

from __future__ import annotations

import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS not in sys.path:
    sys.path.insert(0, ANALYSIS)

try:
    import xhalf  # noqa: E402
except Exception as exc:  # pragma: no cover - environment failure
    sys.stderr.write("FATAL: cannot import scripts/analysis/xhalf.py: %r\n" % (exc,))
    raise SystemExit(2)

# Re-pinned here as well as inside xhalf.SLICES (a library edit cannot relax it).
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
VA_BASE = 0x40000000

VFS = 0x40E4E8A0          # VFS object base (literal in AllocNode / FreeNode)
REC = 0x40E4DF02          # 0x1027 window base
HOOK_OFF = 0x122A         # 16-byte block; dword 0 = +0x88C (C4), dword 1 = +0x890
SLOT0_88C = VFS + 0x88C   # 0x40E4F12C  (k = 0)
SLOT1_88C = VFS + 0x20 + 0x88C  # 0x40E4F14C (k = 1)
SLOT0_890 = VFS + 0x890   # 0x40E4F130 = off 0x122E
SLOT1_AS_8AC = VFS + 0x8AC  # 0x40E4F14C: record-1 +0x88C == record-0 +0x8AC

ALLOCNODE = 0x4005C5F4
FREENODE = 0x4005C490
C4_LOAD = 0x4005C6D8
C4_BLX = 0x4005C6EC
C4_EPILOGUE_OK = 0x4005C710
CREATE_NODE = 0x40031D78
POSIX_OPEN = 0x4002ED9C
FSOPEN = 0x40033664
PATHWALK = 0x400320B4
PATH_COMP = 0x40031FF4
FINDCHILD = 0x40064804
FILEDENTRY2ID = 0x4005C8E8
FAT_DESC = 0x40D64F9C
EXFAT_DESC = 0x40D65040
FAT_OPEN = 0x4005A428
EXFAT_OPEN = 0x4005ECD0
PTP_ENGINE = 0x405802A0
PTP_1008 = 0x40580690
OPEN_PROBE = 0x405AD608       # "does this path open" helper
OPEN_PROBE_CALLEE = 0x4001122C
PTP_HANDLE_GET = 0x405E6A18

# AllocNode direct-BL callers (whole-slice recomputed below, not trusted).
ALLOCNODE_CALLERS = [0x40031DB4, 0x40031F44, 0x40032C10,
                     0x4005C908, 0x40064AB4, 0x4007C9E4]

FAILURES: list[str] = []
CHECKS = 0


def check(cond: bool, label: str, detail: str = "") -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILURES.append("%s%s" % (label, (" | " + detail) if detail else ""))


def eq(got, want, label: str) -> None:
    check(got == want, label, "got %r want %r" % (got, want))


class App:
    def __init__(self) -> None:
        self.slice = xhalf.get_slice("app")
        eq(self.slice.sha256, APP_SHA256, "slice pin: expected SHA-256")
        eq(self.slice.size, APP_SIZE, "slice pin: expected size")
        self.slice.verify()
        eq(self.slice.sha256, APP_SHA256, "slice: verified SHA-256")
        self.blob = self.slice.read(0, self.slice.size)

    def off(self, va: int) -> int:
        return self.slice.va_to_off(va)

    def w(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, self.off(va))[0]

    def assert_word(self, va: int, word: int, label: str) -> None:
        eq(self.w(va), word, "%s @0x%08X" % (label, va))

    def ldr_literal_value(self, site: int) -> int | None:
        """Pool word of an A32 LDR-literal at *site* (word form, P=1, W=0)."""
        i = self.w(site)
        if (i >> 28) == 0xF:
            return None
        if ((i >> 26) & 0x3) != 1 or (i >> 25) & 1 or not (i >> 24) & 1:
            return None
        if (i >> 22) & 1 or (i >> 21) & 1 or not (i >> 20) & 1:
            return None
        if ((i >> 16) & 0xF) != 0xF:
            return None
        imm = i & 0xFFF
        pool = site + 8 + (imm if (i >> 23) & 1 else -imm)
        return self.w(pool)

    def branch_target(self, site: int) -> int | None:
        i = self.w(site)
        if (i >> 25) & 0x7 != 0x5:
            return None
        imm24 = i & 0xFFFFFF
        if (i >> 28) == 0xF:  # BLX(immediate): H at bit 24 adds bit 1
            imm26 = (imm24 << 2) | (((i >> 24) & 1) << 1)
            if imm26 & 0x2000000:
                imm26 -= 0x4000000
            return (site + 8 + imm26) & 0xFFFFFFFF
        imm26 = imm24 << 2
        if imm26 & 0x2000000:
            imm26 -= 0x4000000
        return (site + 8 + imm26) & 0xFFFFFFFF


def bl_census(app: App, target: int) -> list[tuple[int, int]]:
    """Whole-slice direct B/BL/BLX(imm) sites whose recomputed target is *target*."""
    out = []
    n = len(app.blob)
    for off in range(0, n - 4, 4):
        word = struct.unpack_from("<I", app.blob, off)[0]
        if (word >> 28) == 0xF:
            if ((word >> 25) & 0x7) != 0x5:
                continue
            imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
            if imm26 & 0x2000000:
                imm26 -= 0x4000000
            tgt = (VA_BASE + off + 8 + imm26) & 0xFFFFFFFF
            link = True
        else:
            if ((word >> 25) & 0x7) != 0x5:
                continue
            imm26 = (word & 0xFFFFFF) << 2
            if imm26 & 0x2000000:
                imm26 -= 0x4000000
            tgt = (VA_BASE + off + 8 + imm26) & 0xFFFFFFFF
            link = bool((word >> 24) & 1)
        if tgt == target:
            out.append((VA_BASE + off, word))
    return out


def mov_imm(app: App, site: int, reg: int, lookback: int = 8) -> int | None:
    """Immediate of the last ``mov{cond} reg,#imm`` in [site-4*lookback, site)."""
    for k in range(1, lookback + 1):
        w = app.w(site - 4 * k)
        if w >> 28 == 0xF:
            continue
        if (w >> 16) == 0xE3A0 and ((w >> 12) & 0xF) == reg:
            return w & 0xFFF
    return None


# ---------------------------------------------------------------------------
# C1 - C4 pinned, the +0x88C consumer census, and AllocNode's callers
# ---------------------------------------------------------------------------

def c1(app: App) -> None:
    # AllocNode prologue / lock / pop / hook / branch / success path.
    app.assert_word(0x4005C5F4, 0xE92D40F8, "AllocNode push {r3,r4,r5,r6,r7,lr}")
    app.assert_word(0x4005C5F8, 0xE2505000, "AllocNode subs r5,r0,#0 (rec)")
    app.assert_word(0x4005C5FC, 0xE1A06001, "AllocNode mov r6,r1 (k)")
    app.assert_word(0x4005C61C, 0xE59F4168, "AllocNode ldr r4,=VFS")
    eq(app.ldr_literal_value(0x4005C61C), VFS, "AllocNode VFS literal")
    app.assert_word(0x4005C620, 0xE59F3168, "AllocNode ldr r3,=0x14994")
    eq(app.ldr_literal_value(0x4005C620), 0x14994, "AllocNode lock offset literal")
    app.assert_word(0x4005C624, 0xE594000C, "AllocNode ldr r0,[r4,#0xC] (lock object)")
    app.assert_word(0x4005C634, 0xE12FFF33, "AllocNode blx r3 (LOCK)")
    app.assert_word(0x4005C630, 0xE0844286, "AllocNode add r4,r4,r6,lsl #5 (slot k)")
    app.assert_word(0x4005C638, 0xE594387C, "AllocNode ldr r3,[r4,#0x87C] (free head)")
    app.assert_word(0x4005C6A8, 0xE59F20DC, "AllocNode ldr r2,=VFS (slot base 2)")
    eq(app.ldr_literal_value(0x4005C6A8), VFS, "AllocNode second VFS literal")
    app.assert_word(0x4005C6AC, 0xE0822286, "AllocNode add r2,r2,r6,lsl #5")
    app.assert_word(0x4005C6B8, 0xE5934004, "AllocNode ldr r4,[r3,#4] (POP node)")
    app.assert_word(0x4005C6D0, 0xE5941000, "AllocNode ldr r1,[r4] (node->next)")
    app.assert_word(0x4005C6D4, 0xE5831004, "AllocNode str r1,[r3,#4] (head = next)")
    # The hook slot load and the call.
    app.assert_word(C4_LOAD, 0xE592388C, "C4 ldr r3,[r2,#0x88C]")
    app.assert_word(0x4005C6DC, 0xE3530000, "C4 cmp r3,#0 (null-slot gate)")
    app.assert_word(0x4005C6E0, 0x0A00000A, "C4 beq 0x4005C710")
    eq(app.branch_target(0x4005C6E0), C4_EPILOGUE_OK, "C4 null-slot branch target")
    app.assert_word(0x4005C6E4, 0xE1A00005, "C4 mov r0,r5 (arg0 = rec)")
    app.assert_word(0x4005C6E8, 0xE1A01004, "C4 mov r1,r4 (arg1 = node)")
    app.assert_word(C4_BLX, 0xE12FFF33, "C4 blx r3")
    # Only r0 == 0 vs != 0 is consumed.
    app.assert_word(0x4005C6F0, 0xE2507000, "C4 subs r7,r0,#0")
    app.assert_word(0x4005C6F4, 0x1A000005, "C4 bne 0x4005C710 (non-zero = success)")
    eq(app.branch_target(0x4005C6F4), C4_EPILOGUE_OK, "C4 non-zero branch target")
    app.assert_word(0x4005C708, 0xE1A04007, "C4 zero path: mov r4,r7 (node := 0)")
    # Success path: node[0] = 0, in-use list append, k == 0 -> node->rec = rec.
    app.assert_word(0x4005C710, 0xE59F2074, "success: ldr r2,=VFS")
    eq(app.ldr_literal_value(0x4005C710), VFS, "success VFS literal")
    app.assert_word(0x4005C71C, 0xE5843000, "success: str 0,[r4] (node->next = 0)")
    app.assert_word(0x4005C718, 0xE2861044, "success: add r1,r6,#0x44")
    app.assert_word(0x4005C720, 0xE7923281, "success: ldr r3,[r2,r1,lsl #5] (in-use head)")
    app.assert_word(0x4005C744, 0xE5834000, "success: append node to the in-use list")
    app.assert_word(0x4005C748, 0xE3560000, "success: cmp r6,#0")
    app.assert_word(0x4005C74C, 0x0584506C, "success: streq r5,[r4,#0x6C] (k=0: node->rec)")
    app.assert_word(0x4005C780, 0xE1A00004, "success: mov r0,r4 (return the node)")
    # The unlock is after both branches.
    app.assert_word(0x4005C750, 0xE59F3034, "epilogue: ldr r3,=VFS")
    app.assert_word(0x4005C754, 0xE59F2048, "epilogue: ldr r2,=0x14998")
    eq(app.ldr_literal_value(0x4005C754), 0x14998, "unlock offset literal")
    app.assert_word(0x4005C760, 0xE12FFF32, "epilogue: blx r2 (UNLOCK)")

    # Whole-slice census of ldr/sre with immediate 0x88C, L=1.
    loads = []
    n = len(app.blob)
    for off in range(0, n - 4, 4):
        i = struct.unpack_from("<I", app.blob, off)[0]
        if (i >> 28) == 0xF or ((i >> 26) & 3) != 1 or (i >> 25) & 1:
            continue
        if not (i >> 24) & 1 or (i >> 21) & 1 or not (i >> 20) & 1:
            continue
        if ((i >> 16) & 0xF) == 0xF:      # Rn != PC (literal load, not a base)
            continue
        if (i & 0xFFF) != 0x88C:
            continue
        loads.append(VA_BASE + off)
    check(len(loads) == 17, "whole-slice LDR #0x88C census size", "got %d" % len(loads))
    check(C4_LOAD in loads, "census contains the C4 load site")

    # Base resolution: a site is VFS-derived iff, within 8 preceding instructions,
    # the base register is loaded with the VFS literal and then has r?,lsl #5 added.
    def vfs_derived(site: int) -> bool:
        i = app.w(site)
        rn = (i >> 16) & 0xF
        for k in range(1, 25):
            prev = app.w(site - 4 * k)
            if (prev >> 28) == 0xF:
                continue
            # ADD (register shift): bits 27:25 = 000, bits 24:21 = 0100, S = 0
            if (prev & 0x0FE00000) != 0x00800000:
                continue
            if ((prev >> 12) & 0xF) != rn:          # Rd must be the load's base
                continue
            if ((prev >> 16) & 0xF) != rn:          # Rn = Rd
                continue
            if ((prev >> 5) & 0x3) != 0 or ((prev >> 7) & 0x1F) != 5:
                continue                            # LSL #5 (slot index)
            for j in range(k + 1, 25):
                p2 = app.w(site - 4 * j)
                if (p2 >> 28) == 0xF:
                    continue
                if (p2 >> 16) == 0xE59F and ((p2 >> 12) & 0xF) == rn:
                    if app.ldr_literal_value(site - 4 * j) == VFS:
                        return True
        return False

    derived = [va for va in loads if vfs_derived(va)]
    eq(derived, [C4_LOAD],
       "only the C4 site resolves to the VFS k-slot (others are unrelated structs)")

    # AllocNode's direct callers and their k.
    callers = [va for va, _ in bl_census(app, ALLOCNODE)]
    eq(sorted(callers), sorted(ALLOCNODE_CALLERS), "AllocNode direct BL caller set")
    ks = {}
    for site in ALLOCNODE_CALLERS:
        ks[site] = mov_imm(app, site, 1)
    eq(ks[0x40031DB4], 0, "CreateNodeIntoTree BL: k=0")
    eq(ks[0x40031F44], 0, "0x40031F44 (unindexed) BL: k=0")
    eq(ks[0x40032C10], 0, "FAT mount BL: k=0")
    eq(ks[0x4005C908], 1, "FileDentry2FileID BL: k=1")
    eq(ks[0x40064AB4], 0, "FindChildInDentryDir BL: k=0")
    eq(ks[0x4007C9E4], 0, "exFAT mount BL: k=0")
    # The two named consumers do not load the slot themselves: they BL AllocNode.
    eq(app.w(0x40031DB0), 0xE3A01000, "CreateNodeIntoTree mov r1,#0")
    eq(app.w(0x40064AB0), 0xE3A01000, "FindChildInDentryDir mov r1,#0")
    eq(app.w(0x4005C904), 0xE3A01001, "FileDentry2FileID mov r1,#1")
    # Arithmetic: the k=0 slot is dword 0 of the 0x122A block; k=1 is not covered.
    eq(SLOT0_88C, REC + HOOK_OFF, "slot-0 +0x88C == REC + 0x122A")
    eq(SLOT0_890, REC + HOOK_OFF + 4, "slot-0 +0x890 == REC + 0x122E")
    check(not (REC + HOOK_OFF <= SLOT1_88C < REC + HOOK_OFF + 16),
          "the 16-byte 0x122A write does not cover the k=1 slot 0x40E4F14C")
    eq(SLOT1_88C, VFS + 0x20 + 0x88C, "k=1 slot address arithmetic")
    eq(SLOT1_88C, SLOT1_AS_8AC, "k=1 slot == VFS+0x8AC (the initializer's record-1 hook)")

    # The one-shot initializer arms C4 (record 0 +0x88C) and record 1's hook
    # (VFS+0x8AC), which is AllocNode's k=1 slot.  Both workers are installed.
    app.assert_word(0x4005BE34, 0xE59F3080, "init: ldr r3,=0x4005B8E4")
    eq(app.ldr_literal_value(0x4005BE34), 0x4005B8E4, "init C4 worker literal")
    app.assert_word(0x4005BE3C, 0xE584388C, "init: str r3,[r4,#0x88C] (C4 armed)")
    app.assert_word(0x4005BE40, 0xE59F3078, "init: ldr r3,=0x4005B90C")
    eq(app.ldr_literal_value(0x4005BE40), 0x4005B90C, "init +0x890 worker literal")
    app.assert_word(0x4005BE48, 0xE5843890, "init: str r3,[r4,#0x890]")
    app.assert_word(0x4005BE78, 0xE59F304C, "init: ldr r3,=0x4005B8C4")
    eq(app.ldr_literal_value(0x4005BE78), 0x4005B8C4, "init record-1 hook literal")
    app.assert_word(0x4005BE84, 0xE58438AC, "init: str r3,[r4,#0x8AC] (k=1 armed)")
    # The k=1 worker memsets 0x18 bytes (record 1's node size), and returns the node.
    app.assert_word(0x4005B8C4, 0xE92D4010, "k=1 worker push {r4,lr}")
    app.assert_word(0x4005B8D0, 0xE3A02018, "k=1 worker mov r2,#0x18 (memset len)")
    app.assert_word(0x4005B8DC, 0xE1A00004, "k=1 worker returns the node (non-zero)")
    # FileDentry2FileID is straight-line after a successful PathWalk: the only
    # branch between them is the PathWalk-failure beq at 0x400336D4.
    app.assert_word(0x400336D4, 0x03E00088, "FsOpenFile_S: PathWalk failure -> -0x88")
    app.assert_word(0x400336E4, 0xE595341C, "FsOpenFile_S: ldr r3,[r5,#0x41C]")
    app.assert_word(0x400336F4, 0xEB00A47B, "FsOpenFile_S: bl FileDentry2FileID")


# ---------------------------------------------------------------------------
# C2 - the ordinary-request chain into C4
# ---------------------------------------------------------------------------

def c2(app: App) -> None:
    # posix_open: mount record -> FS descriptor -> +0x38 -> blx
    app.assert_word(0x4002ED9C, 0xE92D4070, "posix_open prologue")
    app.assert_word(0x4002EE2C, 0xE5923264, "posix_open ldr r3,[r2,#0x264] (descriptor)")
    app.assert_word(0x4002EE38, 0xE5933038, "posix_open ldr r3,[r3,#0x38] (open entry)")
    app.assert_word(0x4002EE3C, 0xE3530000, "posix_open cmp r3,#0 (null gate)")
    app.assert_word(0x4002EE5C, 0xE5920260, "posix_open ldr r0,[r2,#0x260] (FS instance)")
    app.assert_word(0x4002EE60, 0xE59D1000, "posix_open ldr r1,[sp] (path)")
    app.assert_word(0x4002EE64, 0xE1A02006, "posix_open mov r2,r6 (flags)")
    app.assert_word(0x4002EE68, 0xE12FFF33, "posix_open blx r3 (FS open entry)")
    # Static descriptor table: +0x38 entries.
    eq(app.w(FAT_DESC + 0x38), FAT_OPEN, "FAT descriptor +0x38 = 0x4005A428")
    eq(app.w(EXFAT_DESC + 0x38), EXFAT_OPEN, "exFAT descriptor +0x38 = 0x4005ECD0")
    eq(app.w(FAT_DESC + 0x5C), 0x4005A6BC, "FAT descriptor +0x5C (mount, T-223 P3)")
    eq(app.w(EXFAT_DESC + 0x5C), 0x4005EF64, "exFAT descriptor +0x5C (mount)")

    # FAT open entry -> FsOpenFile_S, twice.
    app.assert_word(0x4005A470, 0xE1A02004, "FAT open: mov r2,r4")
    app.assert_word(0x4005A498, 0xEBFF6471, "FAT open: bl 0x40033664")
    eq(app.branch_target(0x4005A498), FSOPEN, "FAT open -> FsOpenFile_S target")
    app.assert_word(0x4005A570, 0xEBFF643B, "FAT open: second bl 0x40033664")
    eq(app.branch_target(0x4005A570), FSOPEN, "second FAT open -> FsOpenFile_S")

    # FsOpenFile_S -> PathWalk and FileDentry2FileID.
    app.assert_word(0x40033688, 0xE59D0004, "FsOpenFile_S ldr r0,[sp,#4]")
    app.assert_word(0x4003368C, 0xEB00A20F, "FsOpenFile_S bl 0x4005BED0 (record)")
    app.assert_word(0x400336CC, 0xEBFFFA78, "FsOpenFile_S bl PathWalk")
    eq(app.branch_target(0x400336CC), PATHWALK, "FsOpenFile_S -> PathWalk target")
    app.assert_word(0x400336F4, 0xEB00A47B, "FsOpenFile_S bl FileDentry2FileID")
    eq(app.branch_target(0x400336F4), FILEDENTRY2ID,
       "FsOpenFile_S -> FileDentry2FileID target (k=1 slot)")

    # PathWalk -> per-component resolver -> FindChildInDentryDir -> AllocNode(k=0)
    app.assert_word(0x4003239C, 0xEBFFFF14, "PathWalk bl 0x40031FF4 (per component)")
    eq(app.branch_target(0x4003239C), PATH_COMP, "PathWalk -> 0x40031FF4 target")
    app.assert_word(0x40032070, 0xE58D5000, "0x40031FF4 str r5,[sp] (result slot)")
    app.assert_word(0x4003205C, 0xEBFFFF16, "0x40031FF4 bl tree lookup 0x40031CBC")
    eq(app.branch_target(0x4003205C), 0x40031CBC, "tree-lookup target")
    app.assert_word(0x40032060, 0xE3500000, "0x40031FF4 cmp r0,#0 (miss gate)")
    app.assert_word(0x4003206C, 0x1A00000E, "0x40031FF4 bne (hit -> skip scan)")
    app.assert_word(0x40032080, 0xEB00C9DF, "0x40031FF4 bl FindChildInDentryDir")
    eq(app.branch_target(0x40032080), FINDCHILD, "scan target")
    app.assert_word(0x4003255C, 0xE88D1400, "PathWalk stm sp,{sl,ip} (create args)")
    app.assert_word(0x40032570, 0xEBFFFE00, "PathWalk bl CreateNodeIntoTree")
    eq(app.branch_target(0x40032570), CREATE_NODE, "create target")
    app.assert_word(0x40064AB4, 0xEBFFDECE, "FindChildInDentryDir bl AllocNode")
    eq(app.branch_target(0x40064AB4), ALLOCNODE, "scan -> AllocNode target")

    # Ingress A (IP/Wi-Fi PTP engine, 0x1008 GetObjectInfo arm):
    #   handle -> path (group 0x202/0x204) -> 0x405AD608(path) -> 0x4001122C
    #   -> posix_open(path, 0x8003).
    app.assert_word(0x4058085C, 0xE1D510B6, "engine: ldrh r1,[r5,#6] (opcode)")
    app.assert_word(0x40580860, 0xE3012008, "engine: movw r2,#0x1008")
    app.assert_word(0x40580864, 0xE1510002, "engine: cmp op,0x1008")
    app.assert_word(0x405807E0, 0xE3000202, "engine: movw r0,#0x202 (handle->path)")
    app.assert_word(0x405807EC, 0xEB019889, "engine: bl 0x405E6A18")
    eq(app.branch_target(0x405807EC), PTP_HANDLE_GET, "handle resolver target")
    app.assert_word(0x4058088C, 0xE3A00F81, "engine: mov r0,#0x204")
    app.assert_word(0x40580898, 0xEB01985E, "engine: bl 0x405E6A18 (2nd)")
    app.assert_word(0x405808B0, 0xEB00B354, "engine: bl 0x405AD608(path)")
    eq(app.branch_target(0x405808B0), OPEN_PROBE, "open-probe target")
    app.assert_word(0x405809E8, 0xEB00B306, "engine: second bl 0x405AD608")
    eq(app.branch_target(0x405809E8), OPEN_PROBE, "second open-probe target")

    app.assert_word(OPEN_PROBE, 0xE92D4008, "0x405AD608 prologue")
    app.assert_word(0x405AD60C, 0xEBE98F06, "0x405AD608 bl 0x4001122C")
    eq(app.branch_target(0x405AD60C), OPEN_PROBE_CALLEE, "open-probe callee target")
    app.assert_word(0x4001122C, 0xE92D40F0, "0x4001122C prologue")
    app.assert_word(0x4001125C, 0xE1A00005, "0x4001122C mov r0,r5 (path)")
    app.assert_word(0x40011260, 0xE3081003, "0x4001122C movw r1,#0x8003 (flags)")
    app.assert_word(0x40011264, 0xEB0076CC, "0x4001122C bl posix_open")
    eq(app.branch_target(0x40011264), POSIX_OPEN, "open-probe -> posix_open target")
    app.assert_word(0x40011294, 0xEB007810, "0x4001122C bl posix_fstat")
    eq(app.branch_target(0x40011294), 0x4002F2DC, "fstat target")
    app.assert_word(0x400112A4, 0xEB00787C, "0x4001122C bl posix_close")
    eq(app.branch_target(0x400112A4), 0x4002F49C, "close target")

    # Ingress B (USB SIDC/pima module): the module contains the same file API.
    hits = []
    lo = app.off(0x402E0000)
    hi = app.off(0x40300000)
    for off in range(lo, hi - 4, 4):
        word = struct.unpack_from("<I", app.blob, off)[0]
        if (word >> 28) == 0xF or ((word >> 25) & 0x7) != 0x5:
            continue
        imm26 = (word & 0xFFFFFF) << 2
        if imm26 & 0x2000000:
            imm26 -= 0x4000000
        tgt = (VA_BASE + off + 8 + imm26) & 0xFFFFFFFF
        if tgt in (0x4001019C, 0x4013F4AC):
            hits.append((VA_BASE + off, tgt))
    check(len(hits) >= 20, "USB SIDC module calls the file API (>=20 sites)",
          "got %d" % len(hits))
    check(any(t == 0x4001019C for _, t in hits), "pima module calls vfs_open_like")


# ---------------------------------------------------------------------------
# C3 - the return contract at C4 and the existing image family's tail target
# ---------------------------------------------------------------------------

def c3(app: App) -> None:
    # Entry state: r0 = rec (from AllocNode's r5), r1 = node (r4), lr = 0x4005C6F0.
    eq(app.w(0x4005C6E4), 0xE1A00005, "entry r0 := r5 (rec)")
    eq(app.w(0x4005C6E8), 0xE1A01004, "entry r1 := r4 (node)")
    eq(C4_BLX + 4, 0x4005C6F0, "entry lr = 0x4005C6F0")
    # The installed C4 worker: memsets the node and returns the node pointer.
    app.assert_word(0x4005B8E4, 0xE92D4010, "C4 worker push {r4,lr}")
    app.assert_word(0x4005B8F0, 0xE3A0209D, "C4 worker mov r2,#0x9D (memset len)")
    app.assert_word(0x4005B8F8, 0xEBFEC53C, "C4 worker bl memset")
    eq(app.branch_target(0x4005B8F8), 0x4000CDF0, "memset target")
    app.assert_word(0x4005B904, 0xE1A00004, "C4 worker returns the node")
    # The installed C4 worker returns a pointer (non-zero): success at C4.
    check(app.w(0x4005B904) == 0xE1A00004, "installed C4 worker returns node (non-zero)")

    # The +0x890 worker (the family's tail target) is a different function.
    app.assert_word(0x4005B90C, 0xE92D4038, "0x890 worker push {r3,r4,r5,lr}")
    check(0x4005B90C != 0x4005B8E4, "family tail target != C4's installed worker")

    # FreeNode's k=0 call site used by the dentry scan: the call is taken only
    # when byte[node+0x88] == 0, and r1 is that zero -> k = 0.
    app.assert_word(0x40064F1C, 0xE5D91088, "scan: ldrb r1,[sb,#0x88]")
    app.assert_word(0x40064F24, 0xE3510000, "scan: cmp r1,#0")
    app.assert_word(0x40064F28, 0x15C98088, "scan: strbne r8,[sb,#0x88]")
    app.assert_word(0x40064F2C, 0x1A00000A, "scan: bne (skip the free when != 0)")
    app.assert_word(0x40064F30, 0xE1A00007, "scan: mov r0,r7 (rec)")
    app.assert_word(0x40064F34, 0xE1A02009, "scan: mov r2,sb (node)")
    app.assert_word(0x40064F38, 0xEBFFDD54, "scan: bl FreeNode")
    eq(app.branch_target(0x40064F38), FREENODE, "scan -> FreeNode target")
    app.assert_word(0x40064F3C, 0xE3500001, "scan: cmp r0,#1 (the ==1 caller)")
    eq(SLOT0_890, VFS + 0x890, "FreeNode k=0 slot == dword 1 of the 0x122A block")


# ---------------------------------------------------------------------------
# C4 - the 0x1004/0x1007 pass-through negative
# ---------------------------------------------------------------------------

def c4(app: App) -> None:
    # 0x1004..0x1007 share one bhs to the generic arm, which has no reply body.
    app.assert_word(0x405803E8, 0xE1D510B6, "engine: ldrh r1,[r5,#6] (dispatch)")
    app.assert_word(0x40580408, 0xE3012004, "engine: movw r2,#0x1004 (0x1004..0x1007)")
    app.assert_word(0x40580410, 0x2A0009AC, "engine: bhs generic arm")
    eq(app.branch_target(0x40580410), 0x40582AC8, "0x1004/0x1007 -> generic arm")
    # The generic arm writes no reply descriptor; pin its entry and the absence
    # of any store to [r4,#0x21]/[r4,#0x25] in the block.
    gen = 0x40582AC8
    found_store = False
    for off in range(app.off(gen), app.off(0x40582BD4), 4):
        word = struct.unpack_from("<I", app.blob, off)[0]
        if (word >> 26) & 3 == 1 and (word >> 24) & 1:
            if (word >> 20) & 1:          # L = 1 -> a load, not a store
                continue
            if (word >> 25) & 1 or (word >> 22) & 1:
                continue
            if ((word >> 16) & 0xF) == 4 and (word & 0xFFF) in (0x21, 0x25):
                found_store = True
    check(not found_store,
          "0x1004/0x1007 generic arm has no reply-descriptor store (pass-through)")


def main() -> int:
    try:
        app = App()
    except xhalf.ArtifactError as exc:
        sys.stderr.write("FATAL: %s\n" % exc)
        return 2

    for fn in (c1, c2, c3, c4):
        fn(app)

    if "--check" in sys.argv:
        for f in FAILURES:
            print("FAIL", f)
    else:
        for f in FAILURES:
            print("FAIL", f)
        print("slice 0x%08X-0x%08X sha256 %s" %
              (VA_BASE, VA_BASE + app.slice.size, APP_SHA256))
        print("C1 C4 pinned, +0x88C consumer census, AllocNode caller/k map")
        print("C2 posix_open -> [desc+0x38] -> FsOpenFile_S -> PathWalk -> AllocNode(k=0)")
        print("C2 0x1008 arm -> 0x405AD608 -> 0x4001122C -> posix_open(0x8003)")
        print("C3 return contract (non-zero = success); family tail 0x4005B90C != C4 worker")
        print("C4 FreeNode k=0 at the scan site; 0x1004/0x1007 are pass-throughs")
    print("%d checks, %d FAIL%s" % (CHECKS, len(FAILURES),
                                    "" if not FAILURES else " -> exit 1"))
    return 0 if not FAILURES else 1


if __name__ == "__main__":
    raise SystemExit(main())
