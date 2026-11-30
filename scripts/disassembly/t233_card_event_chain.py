#!/usr/bin/env python3
"""T-233 — The card-event trigger's chain identity, fingerprint and consumer selection.

Static, read-only, offline over the hash-pinned 2.00 APP slice.  This script:

  1. pins the card-IN message handler (0x404D665C, msg 0xF0000046 = "DPS CARD IN")
     and the card-OUT arm (msg 0xF0000047) in the same function;
  2. walks the card-IN arm to MountStoreMemory(1) -> MountMedia(2) -> the mount
     machinery (0x4004B9DC -> vfsUnmount/vfsMount -> posix_umount/posix_mount ->
     FS descriptor -> AllocResource -> AllocNode -> the C4 hook), re-verifying
     every T-223 word the shared tail depends on;
  3. derives the per-event node accounting (AllocNode pops / FreeNode pushes) and
     pre-declares the observable fingerprint;
  4. derives which of the three record-0 callbacks fires at which pool state
     (+0x88C = C4 at 0x40E4F12C, +0x890 at 0x40E4F130, +0x894 at 0x40E4F134).

Run:  python3 -I scripts/disassembly/t233_card_event_chain.py
      python3 -I scripts/disassembly/t233_card_event_chain.py --check   # checks only

Exit 0 = every self-check passed; 1 = a self-check failed; 2 = slice/input
problem or missing dependency.  Nothing is written, no device is touched.
"""

from __future__ import annotations

import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "analysis"))

import xhalf  # noqa: E402  (shared, hash-pinned slice access)

try:
    import capstone  # noqa: F401
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs

    _CAP = Cs(CS_ARCH_ARM, CS_MODE_ARM)
except Exception:  # pragma: no cover - optional cross-check
    _CAP = None

# ---------------------------------------------------------------------------
# Provenance
# ---------------------------------------------------------------------------

SLICE_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 14_910_464
SLICE_END = 0x40E38400  # VA of the last byte + 1; BSS above is never read

REC = 0x40E4DF02          # COLDDATA RAM record (T-214/T-216); F79 window base
VFS = 0x40E4E8A0          # VFS object (record 0 at +0, record 1 at +0x20)
POOL0 = 0x40E4F158        # record-0 node pool base
STRIDE0 = 0x2A0
COUNT0 = 0x78

CHECKS: list[tuple[bool, str, str]] = []


def chk(ok: bool, label: str, detail: str = "") -> bool:
    CHECKS.append((bool(ok), label, detail))
    return bool(ok)


S = xhalf.load_slice("app")


def W(va: int) -> int:
    return struct.unpack("<I", S.read(S.va_to_off(va), 4))[0]


def H(va: int) -> int:
    return struct.unpack("<H", S.read(S.va_to_off(va), 2))[0]


def pin(va: int, expect: int, label: str) -> bool:
    got = W(va)
    return chk(got == expect, label, "0x%08X: got 0x%08X expected 0x%08X" % (va, got, expect))


def pin_word(va: int, expect: int, label: str) -> bool:
    """Pin a literal-pool *value* stored at a data VA (not an instruction)."""
    got = W(va)
    return chk(got == expect, label, "0x%08X: got 0x%08X expected 0x%08X" % (va, got, expect))


def pin_val(va: int, expect: int, label: str) -> bool:
    """Pin a literal-pool value loaded at `va`."""
    d = S.decode_word(va)
    ok = d.kind == "ldr_literal" and d.pool_value == expect
    return chk(
        ok,
        label,
        "0x%08X: %s pool=%s expected value 0x%08X"
        % (va, d.kind, ("0x%08X" % d.pool_value) if d.pool_value is not None else "None", expect),
    )


def pin_branch(va: int, target: int, label: str, kinds=("b", "bl", "blx_imm")) -> bool:
    d = S.decode_word(va)
    ok = d.kind in kinds and d.target == target
    return chk(
        ok,
        label,
        "0x%08X: %s target=%s expected 0x%08X"
        % (va, d.kind, ("0x%08X" % d.target) if d.target is not None else "None", target),
    )


def bl_sites(target: int) -> list[int]:
    """Every BL site (cond != 0xF, bits 27:25 = 101, L=1) in the slice."""
    out = []
    n = S.size
    blob = S.read(0, n)
    for off in range(0, n - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if ((w >> 28) & 0xF) == 0xF:
            continue
        if ((w >> 25) & 0x7) != 0x5:
            continue
        if not ((w >> 24) & 1):
            continue
        if xhalf.branch_target(w, 0x40000000 + off) == target:
            out.append(0x40000000 + off)
    return out


def pool_value(va: int) -> int | None:
    d = S.decode_word(va)
    return d.pool_value if d.kind == "ldr_literal" else None


def run_checks() -> None:
    # -- 0. provenance -----------------------------------------------------
    chk(S.size == SLICE_SIZE, "slice size 0x%X" % SLICE_SIZE, "got 0x%X" % S.size)
    chk(S.sha256 == SLICE_SHA256, "slice sha256 pinned", S.sha256)

    # ======================================================================
    # 1. The card-IN handler: msg 0xF0000046 -> 0x404D69C4 -> MountStoreMemory
    # ======================================================================
    pin(0x404D665C, 0xE92D407F, "card handler entry push {r0-r3,r4-r6,lr}")
    pin(0x404D6660, 0xE1A04000, "r4 = msg id")
    pin_val(0x404D66E0, 0xF0000046, "handler compares msg 0xF0000046")
    pin_val(0x404D66E4, 0x40E65950, "r6 = gsUI base 0x40E65950")
    pin(0x404D66E8, 0xE1540003, "cmp r4, r3 (msg)")
    pin_branch(0x404D66EC, 0x404D69C4, "beq card-IN arm")

    # The arm's first gate: [gsUI+0x101F] (the 'card present' latch).
    pin(0x404D69C4, 0xE301301F, "movw r3,#0x101F")
    pin(0x404D69C8, 0xE7D63003, "ldrb r3,[r6,r3] (present latch)")
    pin(0x404D69CC, 0xE3530000, "cmp r3,#0")
    pin_branch(0x404D69D0, 0x404D6F88, "bne -> return when the latch is already present")
    pin_branch(0x404D69D4, 0x404E8A00, "bl 0x404E8A00 (card-flag refresh)")

    pin_val(0x404D69D8, 0x413CA9F8, "r3 = UI/DPS block 0x413CA9F8")
    pin(0x404D69DC, 0xE5D33A05, "ldrb r3,[r3,#0xA05]")
    pin(0x404D69E0, 0xE3530000, "cmp r3,#0")
    pin_branch(0x404D69E4, 0x404D6A50, "beq -> log-and-return without mounting")

    pin(0x404D6A00, 0xE3014008, "movw r4,#0x1008 (uwMode offset)")
    pin(0x404D6A18, 0xE19630B4, "ldrh r3,[r6,r4] (gsUI.uwMode)")
    pin(0x404D6A1C, 0xE2433902, "sub r3,r3,#0x8000")
    pin(0x404D6A20, 0xE3530008, "cmp r3,#8")
    pin(0x404D6A24, 0x979FF103, "ldrls pc,[pc,r3,lsl#2] (switch table)")

    table_expected = [
        0x404D6A58,  # 0x8000 -> card-IN arm (mount + Ptp_Init)
        0x404D6AB0,  # 0x8001 -> second mount arm
        0x404D6F88,  # 0x8002 -> return
        0x404D6AB0,  # 0x8003
        0x404D6AB0,  # 0x8004
        0x404D6AB0,  # 0x8005
        0x404D6F88,  # 0x8006
        0x404D6F88,  # 0x8007
        0x404D6A64,  # 0x8008 -> entry into the 0x8000 sequence at the mov r0,#1
    ]
    for i, exp in enumerate(table_expected):
        got = W(0x404D6A2C + 4 * i)
        chk(got == exp, "card-IN switch entry %d -> 0x%08X" % (i, exp), "got 0x%08X" % got)

    pin(0x404D6A58, 0xE59F3598, "0x8000 arm: ldr r3,=0x413E5CEC")
    pin(0x404D6A64, 0xE3A00001, "arm 0x8008 joins at mov r0,#1")
    pin(0x404D6A68, 0xEB017EE3, "bl 0x405365FC (MountStoreMemory)")
    pin_branch(0x404D6A68, 0x405365FC, "MountStoreMemory target recomputed")
    pin(0x404D6A78, 0xE3000206, "movw r0,#0x206 (PTP callback code)")
    pin(0x404D6A88, 0x13A01001, "movne r1,#1")
    pin(0x404D6A8C, 0x03A01002, "moveq r1,#2")
    pin_branch(0x404D6A90, 0x405E6868, "bl PTP callback registrar (code 0x206)")
    pin_branch(0x404D6A9C, 0x405CA428, "bl Ptp_Init (the second caller, T-214 sec.4.5)")
    pin(0x404D6AAC, 0xEAFADB2C, "tail b 0x4038D764")
    pin(0x404D6AB0, 0xE59F354C, "second mount arm: ldr r3")
    pin(0x404D6AC8, 0x15832030, "strne r2,[r3,#0x30] (clear)")
    pin(0x404D6ACC, 0xEB017ECA, "bl 0x405365FC (MountStoreMemory, second arm)")
    pin_branch(0x404D6ACC, 0x405365FC, "second MountStoreMemory target recomputed")

    # ======================================================================
    # 2. The card-OUT arm (msg 0xF0000047) -> DisMountStoreMemory(1)
    # ======================================================================
    pin(0x404D6B80, 0xE301301F, "card-OUT arm: movw r3,#0x101F")
    pin(0x404D6B84, 0xE7D63003, "ldrb r3,[r6,r3]")
    pin_branch(0x404D6B8C, 0x404D6F88, "beq -> return when the latch says absent")
    pin(0x404D6B90, 0xE59F2464, "ldr r2,=0x10009000 (card-detect register block)")
    pin(0x404D6B98, 0xE2222020, "eor r2,r2,#0x20")
    pin(0x404D6B9C, 0xE7E022D2, "ubfx r2,r2,#5,#1 (live presence bit)")
    pin_branch(0x404D6BB0, 0x404E8A00, "bl 0x404E8A00 (flag refresh)")
    pin_val(0x404D6BB4, 0x413CA9F8, "same UI/DPS gate block")
    pin(0x404D6BB8, 0xE5D33A05, "ldrb r3,[r3,#0xA05]")
    pin_branch(0x404D6BC0, 0x404D6C48, "beq -> log-and-return")
    out_table = [
        0x404D6C74, 0x404D6CA4, 0x404D6F88, 0x404D6C90, 0x404D6CA4,
        0x404D6CA4, 0x404D6F88, 0x404D6F88, 0x404D6C58,
    ]
    for i, exp in enumerate(out_table):
        got = W(0x404D6C24 + 4 * i)
        chk(got == exp, "card-OUT switch entry %d -> 0x%08X" % (i, exp), "got 0x%08X" % got)
    pin(0x404D6C58, 0xE3A00001, "card-OUT arm: mov r0,#1 (drive arg)")
    pin(0x404D6C5C, 0xEB017C60, "bl 0x40535DE4 (DisMountStoreMemory)")
    pin_branch(0x404D6C5C, 0x40535DE4, "DisMountStoreMemory target recomputed")
    pin(0x404D6CA4, 0xE3A00001, "second card-OUT arm: mov r0,#1")
    pin(0x404D6CA8, 0xEB017C4D, "bl 0x40535DE4")
    pin_branch(0x404D6CA8, 0x40535DE4, "second DisMountStoreMemory target recomputed")

    # Flag refresh 0x404E8A00: [0x10009000+0x4C] bit5 -> gsUI+0x101F (present)
    pin(0x404E8A00, 0xE59F105C, "refresh: ldr r1,=0x10009000")
    pin(0x404E8A08, 0xE5D1304C, "ldrb r3,[r1,#0x4C]")
    pin(0x404E8A0C, 0xE301001F, "movw r0,#0x101F")
    pin(0x404E8A10, 0xE2233020, "eor r3,r3,#0x20 (invert bit5)")
    pin(0x404E8A14, 0xE7E032D3, "ubfx r3,r3,#5,#1")
    pin(0x404E8A18, 0xE7C23000, "strb r3,[r2,r0]  -> gsUI+0x101F = present")
    pin(0x404E8A1C, 0xE223C001, "eor ip,r3,#1 (absent)")
    pin(0x404E8A60, 0xE12FFF1E, "bx lr (no mount inside the refresh)")

    # ======================================================================
    # 3. MountStoreMemory -> MountMedia(2)
    # ======================================================================
    pin(0x405365FC, 0xE92D4070, "MountStoreMemory entry")
    pin(0x4053664C, 0xE3540000, "cmp r4,#0 (arg)")
    pin(0x40536658, 0xE3A00001, "r0 = 1")
    pin_val(0x4053665C, 0x10009000, "ldr r3,=0x10009000 (card-detect register block)")
    pin(0x40536664, 0xE5D3204C, "ldrb r2,[r3,#0x4C]")
    pin(0x40536668, 0xE2022020, "and r2,r2,#0x20 (bit5 = card absent)")
    pin(0x40536670, 0xE3520000, "cmp r2,#0")
    pin_branch(0x40536674, 0x40536688, "bne -> skip MountMedia (card absent)")
    pin(0x40536680, 0xE3A00002, "mov r0,#2 (drive D:)")
    pin(0x40536684, 0xEBFFFE4C, "bl 0x40535FBC (MountMedia)")
    pin_branch(0x40536684, 0x40535FBC, "MountMedia target recomputed")
    pin(0x40536688, 0xE5850008, "str r0,[r5,#8] -> [0x40F129A8] status")
    pin(0x405366B0, 0xE5953008, "ldr r3,[r5,#8] (status)")
    pin_branch(0x405366C4, 0x40535DE4, "bl DisMountStoreMemory on a non-zero status")
    pin_branch(0x405366F8, 0x40535DE4, "bl DisMountStoreMemory on the MMC-type path")

    # MountMedia: re-arm the SD slot, then mount direct.
    pin(0x40535FBC, 0xE92D40F7, "MountMedia entry push {r0-r2,r4-r7,lr}")
    pin(0x40536020, 0xE3A01002, "misc(..., drive 2, ...)")
    pin_val(0x40536024, 0x40535BC0, "misc code 9 argument 0x40535BC0")
    pin(0x40536028, 0xE3A00009, "mov r0,#9")
    pin(0x4053602C, 0xE5C67002, "strb r7,[r6,#2] (clear the error latch)")
    pin_branch(0x40536030, 0x400BC690, "bl SD misc dispatcher (code 9)")
    pin_val(0x40536038, 0x40535C4C, "SD slot callback 0x40535C4C")
    pin(0x4053603C, 0xE3A00003, "mov r0,#3 (instalL callback)")
    pin_branch(0x40536040, 0x400BC690, "bl SD misc dispatcher (code 3 = re-arm)")
    pin(0x40536054, 0xE1A00004, "mov r0,r4 (drive)")
    pin(0x40536058, 0xEBEE1C66, "bl 0x400BD1F8 (mount direct)")
    pin_branch(0x40536058, 0x400BD1F8, "mount-direct target recomputed")
    pin(0x405360B4, 0xE5C64002, "strb r4,[r6,#2] (error latch = 1 on failure)")
    pin(0x4053610C, 0xE5C63002, "strb r3,[r6,#2] (FS-type mismatch)")

    # ======================================================================
    # 3b. The unmount half: DisMountStoreMemory(1) -> vfsUnmount(2) + remove
    # ======================================================================
    pin(0x40535DE4, 0xE92D4073, "DisMountStoreMemory entry")
    pin(0x40535E30, 0xE5943008, "ldr r3,[r4,#8] (last-mount status)")
    pin(0x40535E38, 0x0A000018, "beq -> 0x10002 when status == 0")
    pin(0x40535E70, 0xE5D6304C, "card-present re-test [0x10009000+0x4C]")
    pin(0x40535E80, 0x1A000006, "bne -> 0x10002 when the card is absent")
    pin(0x40535E98, 0xE3A00002, "mov r0,#2 (flagless branch)")
    pin(0x40535EA0, 0xE59F006C, "ldr r0,=0x10002 (remove + re-init)")
    pin_word(0x40535F14, 0x00010002, "0x10002 literal")
    pin(0x40535EA4, 0xEBEE1CD4, "bl 0x400BD1FC")
    pin_branch(0x40535EA4, 0x400BD1FC, "0x400BD1FC target recomputed")
    pin(0x400BD1FC, 0xE92D4038, "0x400BD1FC entry")
    pin(0x400BD200, 0xE6FF4070, "uxth r4,r0 (drive 2)")
    pin(0x400BD20C, 0xEBFD4B64, "bl vfsUnmount")
    pin_branch(0x400BD20C, 0x4000FFA4, "vfsUnmount target recomputed")
    pin(0x400BD210, 0xE3150801, "tst r5,#0x10000 (remove bit)")
    pin(0x400BD214, 0x0A000001, "beq -> skip the remove step")
    pin(0x400BD21C, 0xEB00005F, "bl 0x400BD3A0 (remove/deactivate)")
    pin_branch(0x400BD418, 0x40021DDC, "remove -> 0x40021DDC")
    pin(0x40021DE8, 0xE5802020, "store 0 into [0x40E4AF18+drive*4+0x20] (inactive)")

    # ======================================================================
    # 4. The mount machinery shared with the 0x1025 chain (T-223 M1-S1)
    # ======================================================================
    pin(0x400BD1F8, 0xEA002547, "0x400BD1F8 = b 0x400C671C")
    pin_branch(0x400BD1F8, 0x400C671C, "tail-branch target recomputed", kinds=("b",))
    pin(0x400C671C, 0xE92D4037, "0x400C671C entry")
    pin_branch(0x400C6728, 0x40021C4C, "bl 0x40021C4C (drive lookup)")
    pin_branch(0x400C67A0, 0x40021DBC, "bl 0x40021DBC (state test)")
    pin(0x400C67A8, 0x1A000007, "bne -> skip activation when the disk is active")
    pin_branch(0x400C67B0, 0x40021CA4, "bl 0x40021CA4 (activate/init)")
    pin(0x400C67CC, 0xE595303C, "ldr r3,[r5,#0x3C] (driver mount-direct)")
    pin(0x400C67F4, 0xE12FFF33, "blx r3")

    pin_word(0x400BC684, 0x4004B9DC, "SD driver +0x3C = 0x4004B9DC")
    pin(0x4004B9DC, 0xE59F306C, "0x4004B9DC: ldr r3,=0x40E4E3E0")
    pin(0x4004B9E4, 0xE5934058, "ldr r4,[r3,#0x58] (device id)")
    pin_branch(0x4004B9F4, 0x4002DE04, "bl vfs device-record check")
    pin_branch(0x4004BA18, 0x4000FFA4, "bl vfsUnmount")
    pin(0x4004BA20, 0xE3A01000, "mov r1,#0")
    pin_branch(0x4004BA24, 0x4000FE24, "bl vfsMount")

    # vfsUnmount/vfsMount -> posix_umount/posix_mount
    pin(0x4000FFA4, 0xE92D4037, "vfsUnmount entry")
    pin(0x4000FFC0, 0xE5933004, "ldr r3,[r3,#4] (drive id compare)")
    pin_branch(0x40010058, 0x400304E8, "bl posix_umount")
    pin(0x4000FFD0, 0xE3700002, "cmn r0,#2 (posix_umount -2 = no mount record)")
    pin_branch(0x4000FFD4, 0x40010068, "beq -> benign return on -2")
    pin(0x4000FE24, 0xE92D4073, "vfsMount entry")
    pin(0x4000FE70, 0xE3A0400C, "mov r4,#0xC (13 table entries)")
    pin(0x4000FF18, 0xE3A02000, "mov r2,#0 (fsname NULL)")
    pin_branch(0x4000FF24, 0x4002FC68, "bl posix_mount")

    # The vfs mount table: entry 3 = "D:" with drive id 2.
    cat = W(0x40D641A4)
    chk(cat == 0x40D6421D, "vfs table entry 3 letter -> 0x40D6421D", "got 0x%08X" % cat)
    chk(S.read(S.va_to_off(cat), 3) == b"D:\x00", "vfs table entry 3 is 'D:'")
    chk(W(0x40D641A8) == 2, "vfs table entry 3 id = 2", "got %d" % W(0x40D641A8))

    # posix_umount
    pin(0x400304E8, 0xE92D4070, "posix_umount entry")
    pin_branch(0x4003051C, 0x4002D7A0, "bl mount-record lookup")
    pin(0x40030520, 0xE2504000, "subs r4,r0,#0")
    pin(0x40030538, 0xE3E00001, "mvn r0,#1 -> return -2 when no record")
    pin(0x4003059C, 0xE5943264, "ldr r3,[r4,#0x264] (FS descriptor)")
    pin(0x400305A8, 0xE5933068, "ldr r3,[r3,#0x68] (FS unmount op)")
    pin(0x400305C8, 0xE5940260, "ldr r0,[r4,#0x260]")
    pin(0x400305CC, 0xE12FFF33, "blx r3")

    # posix_mount
    pin(0x4002FC68, 0xE92D47F0, "posix_mount entry")
    pin_branch(0x4002FC78, 0x4002FE88, "bl posix_initialization (once-guarded)")
    pin_branch(0x4002FD1C, 0x4002D7A0, "bl mount-record alloc")
    pin(0x4002FD48, 0xE5840264, "str r0,[r4,#0x264] (selected descriptor)")
    pin(0x4002FD60, 0xE5943264, "probe loop: ldr r3,[r4,#0x264]")
    pin(0x4002FD6C, 0xE593205C, "ldr r2,[r3,#0x5C] (FS mount op)")
    pin(0x4002FDB8, 0xE12FFF33, "blx r3")
    pin(0x4002FDC0, 0xBA000007, "blt -> advance on a negative result")
    pin(0x4002FDDC, 0x1A000002, "bne -> success path on a positive result")
    pin(0x4002FDEC, 0xE5943264, "advance: reload descriptor")
    pin(0x4002FDF0, 0xE59330A0, "ldr r3,[r3,#0xA0] (next descriptor)")
    pin(0x4002FDF4, 0xE5843264, "str r3,[r4,#0x264]")

    # posix_initialization: FAT, exFAT, RAM registration + VFS object init
    pin(0x4002FE88, 0xE92D4038, "posix_initialization entry")
    pin(0x4002FE90, 0xE59530A4, "once-guard load")
    pin(0x4002FE98, 0x0A000034, "beq -> already initialised")
    pin(0x4002FEA8, 0xE58530A4, "guard = 1 (only store)")
    pin_branch(0x4002FECC, 0x4005B5F0, "register FAT descriptor")
    pin_branch(0x4002FEE4, 0x4005BC7C, "VFS object init (arms +0x88C/+0x890/+0x894)")
    pin_branch(0x4002FEE8, 0x4005FD00, "register exFAT descriptor")
    pin_branch(0x4002FF00, 0x400597F0, "register RAM descriptor")
    pin_branch(0x4002FF24, 0x4002FC68, "mount the RAM FS (first AllocNode consumer)")

    # FS descriptors
    chk(W(0x40D64F9C) == 0x00544146, "FAT descriptor magic 'FAT'")
    chk(W(0x40D64F9C + 0x5C) == 0x4005A6BC, "FAT +0x5C mount op")
    chk(W(0x40D64F9C + 0x68) == 0x4005AEDC, "FAT +0x68 unmount op")
    chk(W(0x40D64F9C + 0xC) == 0x00600000, "FAT priority 0x600000")
    chk(W(0x40D65040) == 0x41467865, "exFAT descriptor magic 'exF'")
    chk(W(0x40D65040 + 0x5C) == 0x4005EF64, "exFAT +0x5C mount op")
    chk(W(0x40D65040 + 0x68) == 0x4005F740, "exFAT +0x68 unmount op")
    chk(W(0x40D65040 + 0xC) == 0x00600000, "exFAT priority 0x600000")

    # FS mount -> AllocResource -> AllocNode
    pin_branch(0x4005A87C, 0x40032B30, "FAT mount -> FsMountFileSystem_S")
    pin_branch(0x4005F0F8, 0x4007C904, "exFAT mount -> 0x4007C904")
    pin(0x40032BC8, 0xEB00AA14, "FAT: bl AllocResource")
    pin_branch(0x40032BC8, 0x4005D420, "AllocResource target recomputed")
    pin(0x40032BE0, 0xE59432A0, "FAT: ldr r3,[r4,#0x2A0]")
    pin(0x40032BE8, 0x1A000072, "bne -> skip AllocNode when +0x2A0 != 0")
    pin(0x40032C04, 0xE3A01000, "FAT: mov r1,#0 (record k=0)")
    pin(0x40032C10, 0xEB00A677, "FAT: bl AllocNode")
    pin_branch(0x40032C10, 0x4005C5F4, "AllocNode target recomputed")
    pin(0x40032C1C, 0xE58402A0, "FAT: str r0,[r4,#0x2A0] (root)")
    pin(0x4007C99C, 0xEBFF829F, "exFAT: bl AllocResource")
    pin(0x4007C9B4, 0xE59432A0, "exFAT: ldr r3,[r4,#0x2A0]")
    pin(0x4007C9BC, 0x1A000056, "exFAT: bne -> skip AllocNode")
    pin(0x4007C9D8, 0xE3A01000, "exFAT: mov r1,#0")
    pin(0x4007C9E4, 0xEBFF7F02, "exFAT: bl AllocNode")
    pin_branch(0x4007C9E4, 0x4005C5F4, "exFAT AllocNode target recomputed")
    pin(0x4007C9F0, 0xE58402A0, "exFAT: str r0,[r4,#0x2A0]")

    # ======================================================================
    # 5. AllocNode / FreeNode / FreeResource — the accounting machinery
    # ======================================================================
    pin(0x4005C5F4, 0xE92D40F8, "AllocNode entry")
    pin(0x4005C638, 0xE594387C, "ldr r3,[r4,#0x87C] (free head)")
    pin(0x4005C63C, 0xE3530000, "cmp r3,#0")
    pin(0x4005C644, 0x1A000017, "bne -> pop path when the free list is non-empty")
    pin(0x4005C648, 0xE5943894, "ldr r3,[r4,#0x894] (drained-pool hook)")
    pin(0x4005C64C, 0xE3530000, "cmp r3,#0")
    pin(0x4005C65C, 0x0A000006, "beq -> assert when the hook is null")
    pin(0x4005C660, 0xE1A00005, "mov r0,r5 (rec) -> hook argument")
    pin(0x4005C664, 0xE12FFF33, "blx r3  (HOOK +0x894, F79 offset 0x1232)")
    pin(0x4005C668, 0xE2507000, "subs r7,r0,#0 (the hook must return a node)")
    pin(0x4005C66C, 0x1A000004, "bne -> insert the returned node")
    pin(0x4005C690, 0xEBFFFF7E, "bl 0x4005C490 (FreeNode insert)")
    pin(0x4005C6A8, 0xE59F20DC, "pop path: ldr r2,=VFS")
    pin(0x4005C6B0, 0xE2823E87, "add r3,r2,#0x870")
    pin(0x4005C6B8, 0xE5934004, "ldr r4,[r3,#4] (free head = node)")
    pin(0x4005C6D0, 0xE5941000, "ldr r1,[r4] (node->next)")
    pin(0x4005C6D4, 0xE5831004, "str r1,[r3,#4] (head = next: POP)")
    pin(0x4005C6D8, 0xE592388C, "ldr r3,[r2,#0x88C] (C4 hook)")
    pin(0x4005C6E0, 0x0A00000A, "beq -> skip when the hook is null")
    pin(0x4005C6E4, 0xE1A00005, "mov r0,r5 (rec)")
    pin(0x4005C6EC, 0xE12FFF33, "blx r3  (C4, F79 offset 0x122A)")
    pin(0x4005C6F0, 0xE2507000, "subs r7,r0,#0 (non-zero required)")
    pin(0x4005C71C, 0xE5843000, "str r3,[r4] (node->next = 0)")
    pin(0x4005C720, 0xE7923281, "ldr r3,[r2,r1,lsl#5] (in-use head)")
    pin(0x4005C728, 0x07824281, "streq r4,[r2,r1,lsl#5] (head if empty)")
    pin(0x4005C72C, 0x0A000005, "beq -> done when the list was empty")
    pin(0x4005C738, 0xE5932000, "ldr r2,[r3] (walk)")
    pin(0x4005C744, 0xE5834000, "str r4,[r3] (APPEND at the tail)")
    pin(0x4005C748, 0xE3560000, "cmp r6,#0 (k)")
    pin(0x4005C74C, 0x0584506C, "streq r5,[r4,#0x6C] (rec back-pointer, k=0)")

    pin(0x4005C490, 0xE92D45F8, "FreeNode entry")
    pin(0x4005C514, 0xE5973890, "ldr r3,[r7,#0x890] (free hook)")
    pin(0x4005C51C, 0x0A000009, "beq -> skip when null")
    pin(0x4005C520, 0xE1A00008, "mov r0,r8 (rec) -> free-hook argument")
    pin(0x4005C524, 0xE1A01004, "mov r1,r4 (node)")
    pin(0x4005C528, 0xE12FFF33, "blx r3  (HOOK +0x890, F79 offset 0x122E)")
    pin(0x4005C52C, 0xE2505000, "subs r5,r0,#0 (the free hook must return >= 0)")
    pin(0x4005C530, 0xAA000004, "bge -> continue")
    pin(0x4005C570, 0xE1530004, "compare the in-use head with the node")
    pin(0x4005C574, 0x05941000, "ldreq r1,[r4] (node->next)")
    pin(0x4005C57C, 0x07831282, "streq r1,[r3,r2,lsl#5] (head = next: unlink)")
    pin(0x4005C5A8, 0xE596387C, "ldr r3,[r6,#0x87C] (free head)")
    pin(0x4005C5AC, 0xE5843000, "str r3,[r4] (node->next = old head)")
    pin(0x4005C5B0, 0xE586487C, "str r4,[r6,#0x87C] (head = node: PUSH)")

    pin(0x4005D1C0, 0xE92D40F8, "FreeResource entry")
    pin_branch(0x4005D1C8, 0x4005BED0, "bl record lookup")
    pin_branch(0x4005D244, 0x4005CD9C, "bl 0x4005CD9C (pre-free helper)")
    pin(0x4005D250, 0xE59328A0, "walk record-1 in-use head [+0x8A0]")
    pin(0x4005D26C, 0xE1530004, "compare [node+0x14]->+0x6C with rec")
    pin_branch(0x4005D27C, 0x4005C490, "FreeNode(rec, k=1, node)")
    pin(0x4005D290, 0xE5932880, "walk record-0 in-use head [+0x880]")
    pin(0x4005D2A0, 0xE1530004, "compare [node+0x6C] with rec")
    pin_branch(0x4005D2B0, 0x4005C490, "FreeNode(rec, k=0, node)")
    pin(0x4005D38C, 0xE5853004, "str 0 after freeing (clear the table slot)")

    # ======================================================================
    # 6. The three record-0 hooks and the C4 payload shape
    # ======================================================================
    pin_val(0x4005BE18, POOL0, "record-0 pool base 0x40E4F158")
    pin(0x4005BE24, 0xE3A03E2A, "record-0 stride 0x2A0 (mov r3,#0x2a0)")
    pin(0x4005BE28, 0xE5843884, "str r3,[r4,#0x884]")
    pin(0x4005BE2C, 0xE3A03078, "record-0 count 0x78 (mov r3,#0x78)")
    pin(0x4005BE30, 0xE5843888, "str r3,[r4,#0x888]")
    pin_val(0x4005BE34, 0x4005B8E4, "+0x88C hook = 0x4005B8E4 (C4)")
    pin(0x4005BE3C, 0xE584388C, "str r3,[r4,#0x88C]")
    pin_val(0x4005BE40, 0x4005B90C, "+0x890 hook = 0x4005B90C")
    pin(0x4005BE48, 0xE5843890, "str r3,[r4,#0x890]")
    pin_val(0x4005BE4C, 0x4005B72C, "+0x894 hook = 0x4005B72C")
    pin(0x4005BE54, 0xE5843894, "str r3,[r4,#0x894]")
    pin(0x4005BE58, 0xEBFFFE1C, "bl 0x4005B6D0 (free-list builder)")
    pin_val(0x4005BE5C, 0x40E62C58, "record-1 pool base")
    pin_val(0x4005BE78, 0x4005B8C4, "record-1 +0x8AC hook = 0x4005B8C4")

    pin(0x4005B6D0, 0xE59F3050, "builder entry")
    pin(0x4005B6E8, 0xE582387C, "builder: free head = pool base")
    pin(0x4005B700, 0xE5814000, "builder: node[i]->next = node[i+1]")
    pin(0x4005B71C, 0xE7832000, "builder: last->next = 0")

    # C4 hook body: memset(node, 0, 0x9D) and [node+0x70] = 1, return node.
    pin(0x4005B8E4, 0xE92D4010, "C4 hook 0x4005B8E4 entry")
    pin(0x4005B8EC, 0xE1A04001, "r4 = node (r1)")
    pin(0x4005B8F0, 0xE3A0209D, "mov r2,#0x9D (memset length)")
    pin(0x4005B8F4, 0xE3A01000, "mov r1,#0")
    pin_branch(0x4005B8F8, 0x4000CDF0, "bl memset")
    pin(0x4005B900, 0xE5C43070, "strb r3(=1),[r4,#0x70]")
    pin(0x4005B904, 0xE1A00004, "mov r0,r4 (return the node)")

    # +0x894 hook: "SpecialDentryFileFind" returns an in-use-list node.
    pin(0x4005B72C, 0xE92D41F0, "+0x894 hook entry")
    d = S.decode_word(0x4005B73C)
    name_va = d.pool_value if d.kind == "ldr_literal" else None
    chk(
        name_va is not None and S.read(S.va_to_off(name_va), 21) == b"SpecialDentryFileFind",
        "+0x894 hook name string 'SpecialDentryFileFind'",
        "0x%08X" % name_va if name_va else "no pool value",
    )
    pin(0x4005B8AC, 0xE1A00004, "+0x894 hook returns r4 (a node)")
    pin(0x4005B8B0, 0xE8BD81F0, "+0x894 hook pop {r4,r5,r6,r7,r8,pc}")

    # ======================================================================
    # 7. Censuses and scoped negatives
    # ======================================================================
    alloc = bl_sites(0x4005C5F4)
    expect_alloc = [0x40031DB4, 0x40031F44, 0x40032C10, 0x4005C908, 0x40064AB4, 0x4007C9E4]
    chk(
        alloc == expect_alloc,
        "AllocNode has exactly the 6 known BL sites",
        "got %s" % ", ".join("0x%08X" % a for a in alloc),
    )
    free = bl_sites(0x4005C490)
    expect_free = [
        0x40031E8C, 0x40032DD4, 0x40033520, 0x40033C1C, 0x40033D04, 0x40033D48,
        0x40034A44, 0x400354D4, 0x400354EC, 0x4003567C, 0x40035838, 0x4005C690,
        0x4005D27C, 0x4005D2B0, 0x40064F38, 0x4007CB38,
    ]
    chk(
        free == expect_free,
        "FreeNode has exactly the 16 known BL sites",
        "got %d sites" % len(free),
    )
    # Only one AllocNode site per FS mount function.
    fat_sites = [a for a in alloc if 0x40032B30 <= a < 0x40032E50]
    exfat_sites = [a for a in alloc if 0x4007C904 <= a < 0x4007CBC4]
    chk(fat_sites == [0x40032C10], "FAT mount allocates exactly once", "%s" % fat_sites)
    chk(exfat_sites == [0x4007C9E4], "exFAT mount allocates exactly once", "%s" % exfat_sites)

    # The handler address has no static reference (computed dispatch).
    blob = S.read(0, S.size)
    raw_hits = 0
    mov_hits = 0
    adr_hits = 0
    ldr_hits = len(S.literal_refs(0x404D665C))
    for off in range(0, S.size - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        va = 0x40000000 + off
        if w == 0x404D665C:
            raw_hits += 1
        # MOVW/MOVT pair building the address (xhalf helper)
        if ((w >> 28) & 0xF) != 0xF and ((w >> 24) & 0xF) == 0x3 and ((w >> 20) & 0xF) in (0, 4):
            d = S.decode_word(va)
            if d.kind in ("movw", "movt") and d.pair_value == 0x404D665C:
                mov_hits += 1
        # ADD/SUB immediate with Rn = PC (ADR-style)
        if ((w >> 28) & 0xF) != 0xF and ((w >> 26) & 0x3) == 0 and ((w >> 25) & 1):
            op = (w >> 21) & 0xF
            if op in (0x4, 0x2) and ((w >> 16) & 0xF) == 0xF:
                imm = w & 0xFFF
                val = va + 8 + imm if op == 0x4 else va + 8 - imm
                if val == 0x404D665C:
                    adr_hits += 1
    chk(raw_hits == 0, "no raw word equals the handler VA (scoped)")
    chk(mov_hits == 0, "no MOVW/MOVT pair builds the handler VA (scoped)")
    chk(adr_hits == 0, "no ADR (ADD/SUB pc,#imm) builds the handler VA (scoped)")
    chk(ldr_hits == 0, "no LDR-literal pool word equals the handler VA (scoped)")

    # ======================================================================
    # 8. Arithmetic: slot offsets, the 16-byte co-write footprint, pool indices
    # ======================================================================
    chk(VFS + 0x88C == 0x40E4F12C, "VFS+0x88C = 0x40E4F12C (C4 slot)")
    chk(VFS + 0x890 == 0x40E4F130, "VFS+0x890 = 0x40E4F130")
    chk(VFS + 0x894 == 0x40E4F134, "VFS+0x894 = 0x40E4F134")
    chk(VFS + 0x898 == 0x40E4F138, "VFS+0x898 = 0x40E4F138 (record-1 pool base)")
    chk((0x40E4F12C - REC) == 0x122A, "C4 F79 offset = 0x122A")
    chk((0x40E4F130 - REC) == 0x122E, "+0x890 F79 offset = 0x122E")
    chk((0x40E4F134 - REC) == 0x1232, "+0x894 F79 offset = 0x1232")
    chk(POOL0 == 0x40E4F158 and (POOL0 - REC) == 0x1256, "pool base below the window offset 0x1256")
    # A 16-byte write at 0x122A covers 0x122A..0x1239 inclusive of the 4 words.
    covered = [REC + 0x122A + 4 * i for i in range(4)]
    chk(
        covered == [0x40E4F12C, 0x40E4F130, 0x40E4F134, 0x40E4F138],
        "16 B at 0x122A co-writes +0x88C, +0x890, +0x894 and record-1's pool base",
        "%s" % ["0x%08X" % c for c in covered],
    )
    # Record-1's own in-use/free heads are inside the same 16 B window.
    chk(0x40E4F13C == REC + 0x123A and 0x40E4F140 == REC + 0x123E,
        "record-1 head words follow at F79 0x123A / 0x123E")
    # The live probe's heads decode to whole node indices in record 0's pool.
    for head, idx in ((0x40E596B8, 63), (0x40E56778, 45)):
        delta = head - POOL0
        chk(delta % STRIDE0 == 0 and delta // STRIDE0 == idx,
            "live head 0x%08X = record-0 node %d" % (head, idx))
    # 120 nodes of 0x2A0 = the whole pool.
    chk(COUNT0 * STRIDE0 == 0x13B00, "120 x 0x2A0 = 0x13B00 pool bytes")
    chk(POOL0 + COUNT0 * STRIDE0 == 0x40E62C58, "record-0 pool abuts record 1")

    # capstone class cross-check on the three hook blx sites
    if _CAP is not None:
        for site in (0x4005C664, 0x4005C6EC, 0x4005C528):
            ins = next(_CAP.disasm(S.read(S.va_to_off(site), 4), site), None)
            ok = ins is not None and ins.mnemonic == "blx" and ins.op_str.startswith("r")
            chk(ok, "capstone: 0x%08X is BLX reg" % site,
                "%s %s" % (ins.mnemonic, ins.op_str) if ins else "no decode")
    else:  # pragma: no cover
        print("# capstone unavailable — 3 BLX class cross-checks skipped")


def report() -> None:
    print("=== T-233 — the card-event chain identity, fingerprint, consumer selection ===")
    print("# slice app %s" % SLICE_SHA256)
    print("# slice size 0x%X (%d B)  VA = 0x40000000 + file offset (PROVISIONAL)" % (S.size, S.size))
    print("# decoder: xhalf A32 field decoders" + (" + capstone 5.0.7 class checks" if _CAP else ""))
    print()

    print("## 1. The chain (card event -> mount machinery -> AllocNode)")
    print("""\
 card OUT  msg 0xF0000047 arm 0x404D6B80  [gate: present latch, UI block +0xA05]
   -> 0x404E8A00            refresh card flags (no mount)
   -> 0x404D6C58/0x404D6CA4 DisMountStoreMemory(1) 0x40535DE4
        [T-225: [0x40F129A8]==0 -> 0x10002 -> vfsUnmount(2) + remove(2)]
   -> 0x400BD1FC -> vfsUnmount 0x4000FFA4 -> posix_umount 0x400304E8
   -> [mrec+0x264] FS descriptor -> [+0x68]  (FAT 0x4005AEDC / exFAT 0x4005F740)
   -> FsUnMountFileSystem_S 0x40032E68 -> FreeResource 0x4005D1C0
        -> FreeNode(rec,k,node) for every in-use node with [node+0x6C]==rec
        -> free the 0x14C8 record, clear the table slot
   -> 0x400BD3A0(2) -> [0x40E4AF18+2*4+0x20] = 0 (disk inactive)

 card IN   msg 0xF0000046 arm 0x404D69C4  [gate: present latch == 0, UI block +0xA05]
   -> 0x404E8A00            refresh card flags
   -> uwMode 0x8000/0x8008  (or 0x8001/3/4/5 via 0x404D6AB0)
   -> MountStoreMemory(1) 0x405365FC
        [gate: [0x10009000+0x4C] bit5 == 0, card present]
   -> MountMedia(2) 0x40535FBC
        -> re-arm the SD slot (misc 3, 0x40535C4C)
        -> 0x400BD1F8 = b 0x400C671C
             -> 0x40021C4C device lookup; 0x40021DBC state test
             -> 0x40021CA4 activate -> pdiskIns 0x4004E9DC(2) (card init: C1-C3)
             -> blx [driver+0x3C] = 0x4004B9DC
                  -> 0x4002DE04 device check
                  -> vfsUnmount(2)  [no record -> posix_umount -2 -> benign]
                  -> vfsMount(2,0) 0x4000FE24 -> posix_mount 0x4002FC68
                       -> posix_initialization (once-guarded; VFS object armed)
                       -> probe list FAT -> exFAT -> RAM, first >0 wins
                       -> AllocResource -> if [fsrec+0x2A0]==0:
                            AllocNode(fsrec, 0) 0x4005C5F4
                              free head != 0 -> pop -> +0x88C hook (C4)
                              free head == 0 -> +0x894 hook, FreeNode(+0x890), pop, C4""")
    print()

    print("## 2. Divergence from T-223's 0x1025 chain (link by link)")
    print("""\
 Shared, word-identical: MountMedia -> 0x400BD1F8 -> 0x400C671C -> 0x4004B9DC
   -> vfsUnmount(2)/vfsMount(2,0) -> posix_umount/posix_mount -> FS +0x5C/+0x68
   -> AllocResource -> AllocNode(k=0) -> C4.  Probe order and the 6 AllocNode
   sites are identical; a mount allocates exactly ONE node (the root).

 Divergences (all upstream of MountMedia):
   D1 entry:      PTP op handler 0x405CA67C            vs msg handler 0x404D665C
   D2 gates:      0x1025 P1==1 + card bit             vs present-latch + UI +0xA05
   D3 drivers:    one command (DisMount->Mount(1)->Mount(2)) vs two message
                  events (card-OUT DisMount; card-IN Mount(2)); no drive-1 mount
   D4 extra call: none                                vs 0x404E8A00 flag refresh
   D5 extra call: ResetUIDefaultSetting + RTC + save  vs Ptp_Init (re-register)
   D6 side effect:COLDDATA rewrite, UI defaults reset vs none known""")
    print()

    print("## 3. Per-event accounting (pre-declared fingerprint)")
    print("""\
 AllocNode: pop = one free->in-use move (head advances); append at the in-use
 TAIL.  FreeNode: push = one in-use->free move (head = freed node).  A mount
 allocates 1 node; FreeResource frees every node carrying that record's
 back-pointer (normally 1 root).

 card OUT : free +1, in-use -1 (in-window), head = the freed root R
 card IN  : free -1, in-use +0 (new node appended at the tail, often out of
            the readable window), head = R->next = the pre-event head H0
 NET (successful mount): free count = baseline, head = H0 exactly, in-use
            prefix = baseline; C4 fires once with node R.

 Failure signatures (distinct, pre-declared):
   F1 card-IN probe fails before AllocResource: head stays R (!= H0),
      free +1, in-use -1  — NO pop.  (This is the 2026-11-30 measurement.)
   F3 free head == 0 at AllocNode: +0x894 then +0x890 then C4 all fire.
   F4 AllocResource reuses a record with +0x2A0 != 0: no pop (same accounting
      as F1, different cause).""")
    print()

    print("## 4. Consumer selection at this pool state")
    print("""\
 The 2026-11-30 probe: free head 0x40E596B8 -> 0x40E56778 = record-0 nodes 63
 and 45, both non-null.  AllocNode therefore took the POP path and fired C4
 (+0x88C / 0x40E4F12C), not the drained-pool hook (+0x894 / 0x40E4F134).
 The measured net (+1 free, -1 in-use, head = the pushed node) means the
 unmount's FreeNode ran and the mount's AllocNode did NOT pop: at that moment
 C4 did not fire, but the FreeNode hook +0x890 (F79 0x122E) DID fire once,
 with (rec, root).  Reachability of the three record-0 hooks differs:
   +0x890 (0x122E): on every FreeNode, i.e. on the unmount half — the half
            the live probe proved.
   +0x88C (0x122A): on every successful AllocNode pop — the mount half.
   +0x894 (0x1232): only when the free head is 0 at AllocNode entry, and then
            the pop and C4 still follow; its return is used as a node pointer
            that firmware memsets (0x9D B) and marks +0x70=1.""")
    print()

    fails = [c for c in CHECKS if not c[0]]
    for ok, label, detail in CHECKS:
        if not ok:
            print("FAIL  %s  [%s]" % (label, detail))
    print("RESULT: %d PASS, %d FAIL" % (len(CHECKS) - len(fails), len(fails)))
    if fails:
        print("exit 1 (a self-check failed)")


def main(argv: list[str]) -> int:
    only_checks = "--check" in argv[1:]
    try:
        S.verify()
    except xhalf.ArtifactError as exc:
        print("BLOCKED: %s" % exc)
        return 2
    run_checks()
    if only_checks:
        fails = [c for c in CHECKS if not c[0]]
        for ok, label, detail in fails:
            print("FAIL  %s  [%s]" % (label, detail))
        print("RESULT: %d PASS, %d FAIL" % (len(CHECKS) - len(fails), len(fails)))
    else:
        report()
    return 0 if all(c[0] for c in CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
