#!/usr/bin/env python3
"""T-223 -- is the VFS hook slot 0x40E4F12C (+0x20*k) reachable from a USB-PTP trigger?

Vulnerability triage, static and read-only.  Follows T-222 (V4): the VFS node-allocation
hook [0x40E4E8A0 + 0x20*k + 0x88C] sits inside the F79 0x1027 write window, is armed once per
boot and never re-installed; its consumer is the `blx` at 0x4005C6EC in AllocNode 0x4005C5F4.
T-222 left one edge UNKNOWN: a USB-PTP trigger -> the file-system op vector -> AllocNode.
This script pins every word of a concrete candidate chain:

  op 0x1025 (P1=1) -> MountMedia(2) -> sp5kDiskMountDirect 0x400C671C -> SD driver +0x3C
  0x4004B9DC -> vfsUnmount / vfsMount -> posix_umount / posix_mount -> FAT|exFAT +0x68 / +0x5C
  -> FreeResource / FsMountFileSystem_S|ExFAT_MountFileSystem_S -> AllocResource -> AllocNode(k=0)
  -> C4 (blx [rec+0x88C]).

It constructs no payload, emits nothing for deployment, and contacts no device.

Usage::

    python3 -I scripts/disassembly/t223_vfs_reach.py          # report
    python3 -I scripts/disassembly/t223_vfs_reach.py --check  # checks only

Exit 0 = every self-check passed.  Exit 1 = a self-check failed.  Exit 2 = slice hash/size
mismatch or missing dependency (fail closed).

Scope: A32 only.  Direct-edge censuses cover B/BL/BLX(imm) over every aligned word of the
slice (data words that decode as BL can over-count, never under-count).  Blind spots:
indirect calls other than the tables resolved below, runtime-built pointers, Thumb, computed
addresses, memset/memcpy over a containing object.  Address model: VA = 0x40000000 + file
offset (PROVISIONAL).  BSS (addresses >= 0x40E38400) is not in the slice: its content is
runtime state and is never read here.
"""

from __future__ import annotations

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.normpath(os.path.join(HERE, "..", "analysis"))
if ANALYSIS not in sys.path:
    sys.path.insert(0, ANALYSIS)

import xhalf  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
except Exception:  # pragma: no cover
    print("MISSING DEPENDENCY: capstone (fail closed)", file=sys.stderr)
    sys.exit(2)

BASE = 0x40000000
SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 14910464

VFS_OBJ = 0x40E4E8A0
SLOT_K0 = 0x40E4F12C
WIN_LO, WIN_HI = 0x40E4DF02, 0x40E5DF11   # T-221 corrected exclusive end

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(ok), detail))


try:
    SL = xhalf.load_slice("app")  # raises ArtifactError on any hash/size mismatch
    SL.verify()
except xhalf.ArtifactError as _exc:
    print("SLICE ERROR: %s" % _exc, file=sys.stderr)
    sys.exit(2)
if SL.size != SLICE_SIZE or SL.sha256 != SLICE_SHA:
    print("SLICE ERROR: pinned size/hash mismatch", file=sys.stderr)
    sys.exit(2)

BLOB = SL._blob()
NW = len(BLOB) // 4
WORDS = struct.unpack_from("<%dI" % NW, BLOB, 0)
END = BASE + 4 * NW
MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def W(va: int) -> int:
    if not (BASE <= va < END and va % 4 == 0):
        raise IndexError("address 0x%08X outside the slice (BSS is runtime state)" % va)
    return WORDS[(va - BASE) >> 2]


def text(va: int) -> str:
    ins = list(MD.disasm(struct.pack("<I", W(va)), va))
    return ("%s %s" % (ins[0].mnemonic, ins[0].op_str)).strip() if ins else ".word"


def cstr(va: int) -> str:
    return SL.read(va - BASE, 64).split(b"\0")[0].decode("latin-1")


def lit_addr(site: int) -> int:
    """Pool address of an `ldr rX,[pc,#imm]` at `site` (checked by the caller)."""
    w = W(site)
    off = w & 0xFFF
    return site + 8 + (off if w & 0x00800000 else -off)


def is_ldr_lit(site: int) -> bool:
    return (W(site) & 0x0F7F0000) == 0x051F0000


# ---------------------------------------------------------------- censuses
BL: dict[int, list[int]] = {}    # target -> BL/BLX(imm) sites (any condition)
BR: dict[int, list[int]] = {}    # target -> plain B sites
for _i, _w in enumerate(WORDS):
    _va = BASE + 4 * _i
    if (_w >> 25) == 0x7D:                       # BLX(imm)
        BL.setdefault(xhalf.branch_target(_w, _va) & ~1, []).append(_va)
    elif (_w >> 28) != 0xF and ((_w >> 25) & 7) == 5:
        _t = xhalf.branch_target(_w, _va)
        (BL if (_w >> 24) & 1 else BR).setdefault(_t, []).append(_va)


def callers(t: int) -> list[int]:
    return sorted(BL.get(t, []))


def raw_refs(v: int) -> list[int]:
    return [BASE + 4 * i for i, w in enumerate(WORDS) if w == v]


def lit_users(v: int) -> list[int]:
    """Every `ldr rX,[pc,#imm]` whose pool word is exactly v (pool within 4 KiB behind it)."""
    out = []
    for p in raw_refs(v):
        for a in range(max(BASE, p - 0x1000), p, 4):
            if is_ldr_lit(a) and lit_addr(a) == p:
                out.append(a)
    return sorted(out)


def is_flow_break_not_bl(w: int) -> bool:
    """Any control transfer other than an unconditional BL/BLX(imm)."""
    if (w >> 28) == 0xF:
        return (w >> 25) != 0x7D
    if ((w >> 25) & 7) == 5:
        return not ((w >> 28) == 0xE and (w >> 24) & 1)
    if (w & 0x0FFFFFD0) == 0x012FFF10:
        return True
    if (w & 0x0E108000) == 0x08108000:
        return True
    if (w & 0x0C10F000) == 0x0410F000:
        return True
    return False


def pin(label: str, words: dict[int, int]) -> None:
    bad = []
    for a, w in sorted(words.items()):
        if W(a) != w:
            bad.append("%08X=%08X(want %08X)" % (a, W(a), w))
    check("words %s [%d]" % (label, len(words)), not bad, ", ".join(bad))


def br_target(site: int, want: int, kind: str = "bl") -> None:
    w = W(site)
    ok = ((w >> 28) != 0xF) and ((w >> 25) & 7) == 5 and bool((w >> 24) & 1) == (kind == "bl")
    t = xhalf.branch_target(w, site) if ok else None
    check("%s @%08X -> %08X" % (kind, site, want), ok and t == want, "%s" % (hex(t) if t else text(site)))


def lit_is(site: int, want: int) -> None:
    ok = is_ldr_lit(site)
    v = W(lit_addr(site)) if ok else None
    check("ldr-lit @%08X = %08X" % (site, want), ok and v == want, hex(v) if v is not None else text(site))


def cap(site: int, mnem: str) -> None:
    check("capstone %s @%08X" % (mnem, site), text(site).startswith(mnem + " "), text(site))


def wl(va: int, n: int = 1) -> str:
    return " | ".join("%08X %08X %s" % (a, W(a), text(a)) for a in range(va, va + 4 * n, 4))


OUT: list[str] = []


def emit(s: str = "") -> None:
    OUT.append(s)


PINS = [
    ('L1 op 0x1025 registered to handler 0x405CA67C (Ptp_Init)', {
        0x405CA4A8: 0xE3011025,  # movw r1, #0x1025
        0x405CA4AC: 0xE3A02001,  # mov r2, #1
        0x405CA4B0: 0xE59F310C,  # ldr r3, [pc, #0x10c]
        0x405CA4B4: 0xE3A00C01,  # mov r0, #0x100
        0x405CA4B8: 0xEB0070EA,  # bl #0x405e6868
        0x405CA5C4: 0x405CA67C,  # .word
    }),
    ('L1 handler jump table: sub 0x1000, sub 0x21, cmp 6, ldrls pc; entry[4]=0x405CAB14', {
        0x405CA7E8: 0xE2433A01,  # sub r3, r3, #0x1000
        0x405CA7EC: 0xE2433021,  # sub r3, r3, #0x21
        0x405CA7F0: 0xE3530006,  # cmp r3, #6
        0x405CA7F4: 0x979FF103,  # ldrls pc, [pc, r3, lsl #2]
        0x405CA80C: 0x405CAB14,  # .word
    }),
    ('L1 op-0x1025 case: P1==1 test, save call', {
        0x405CAB14: 0xE5941004,  # ldr r1, [r4, #4]
        0x405CAB20: 0xE5944004,  # ldr r4, [r4, #4]
        0x405CAB24: 0xE3540001,  # cmp r4, #1
        0x405CAB28: 0x1A00003D,  # bne #0x405cac24
        0x405CAB40: 0xE59F325C,  # ldr r3, [pc, #0x25c]
        0x405CAB48: 0xEBED6CBF,  # bl #0x40125e4c
    }),
    ('L1 card-present gate, DisMount(1), MountMedia(1), MountMedia(2)', {
        0x405CAB94: 0xE59F32BC,  # ldr r3, [pc, #0x2bc]
        0x405CAB98: 0xE5D3204C,  # ldrb r2, [r3, #0x4c]
        0x405CAB9C: 0xE2022020,  # and r2, r2, #0x20
        0x405CABA0: 0xE6EF2072,  # uxtb r2, r2
        0x405CABA4: 0xE1520005,  # cmp r2, r5
        0x405CABAC: 0x1A000003,  # bne #0x405cabc0
        0x405CABB0: 0xE1A00004,  # mov r0, r4
        0x405CABB4: 0xEBFDAC8A,  # bl #0x40535de4
        0x405CABB8: 0xE1A00004,  # mov r0, r4
        0x405CABBC: 0xEBFDACFE,  # bl #0x40535fbc
        0x405CABCC: 0xE5D5304C,  # ldrb r3, [r5, #0x4c]
        0x405CABD0: 0xE2033020,  # and r3, r3, #0x20
        0x405CABD4: 0xE6EF3073,  # uxtb r3, r3
        0x405CABD8: 0xE3530000,  # cmp r3, #0
        0x405CABDC: 0x1A000001,  # bne #0x405cabe8
        0x405CABE0: 0xE3A00002,  # mov r0, #2
        0x405CABE4: 0xEBFDACF4,  # bl #0x40535fbc
    }),
    ('L2 MountMedia: clears [0x40F129A2], re-arms SD cb, then sp5kDiskMountDirect(arg)', {
        0x4053602C: 0xE5C67002,  # strb r7, [r6, #2]
        0x40536030: 0xEBEE1996,  # bl #0x400bc690
        0x40536040: 0xEBEE1992,  # bl #0x400bc690
        0x40536054: 0xE1A00004,  # mov r0, r4
        0x40536058: 0xEBEE1C66,  # bl #0x400bd1f8
    }),
    ('L2 sp5kDiskMountDirect alias 0x400BD1F8 = b 0x400C671C', {
        0x400BD1F8: 0xEA002547,  # b #0x400c671c
    }),
    ('L3 0x400C671C: drive->dev map, driver struct, active test, +0x3C call', {
        0x400C6724: 0xE1A04000,  # mov r4, r0
        0x400C6728: 0xEBFD6D47,  # bl #0x40021c4c
        0x400C672C: 0xE3500000,  # cmp r0, #0
        0x400C6744: 0xE59D0004,  # ldr r0, [sp, #4]
        0x400C6748: 0xEBFE1278,  # bl #0x4004b130
        0x400C6778: 0xE3540007,  # cmp r4, #7
        0x400C677C: 0x1A000006,  # bne #0x400c679c
        0x400C679C: 0xE59D0004,  # ldr r0, [sp, #4]
        0x400C67A0: 0xEBFD6D85,  # bl #0x40021dbc
        0x400C67A4: 0xE3500000,  # cmp r0, #0
        0x400C67A8: 0x1A000007,  # bne #0x400c67cc
        0x400C67AC: 0xE59D0004,  # ldr r0, [sp, #4]
        0x400C67B0: 0xEBFD6D3B,  # bl #0x40021ca4
        0x400C67B4: 0xE3500000,  # cmp r0, #0
        0x400C67CC: 0xE595303C,  # ldr r3, [r5, #0x3c]
        0x400C67D0: 0xE3530000,  # cmp r3, #0
        0x400C67D4: 0x1A000006,  # bne #0x400c67f4
        0x400C67F4: 0xE12FFF33,  # blx r3
        0x400C67F8: 0xE2504000,  # subs r4, r0, #0
    }),
    ('L3 drive map: registrar passes diskDrvId to 0x40021BD0; map write', {
        0x40021BD0: 0xE59F302C,  # ldr r3, [pc, #0x2c]
        0x40021BD8: 0xE7C32081,  # strb r2, [r3, r1, lsl #1]
        0x40021BE8: 0xE5C20001,  # strb r0, [r2, #1]
        0x40021C4C: 0xE59F3024,  # ldr r3, [pc, #0x24]
        0x40021C50: 0xE7D32080,  # ldrb r2, [r3, r0, lsl #1]
        0x40021C54: 0xE3520001,  # cmp r2, #1
        0x4004AF9C: 0xE1A00004,  # mov r0, r4
        0x4004AFA0: 0xE5951000,  # ldr r1, [r5]
        0x4004AFA4: 0xEBFF5B09,  # bl #0x40021bd0
    }),
    ('L3 SD driver struct: drvId=2, +0x3C=0x4004B9DC (registrar 0x400BC5D8)', {
        0x400BC5EC: 0xE3A03002,  # mov r3, #2
        0x400BC5F8: 0xE58D3004,  # str r3, [sp, #4]
        0x400BC600: 0xE59F207C,  # ldr r2, [pc, #0x7c]
        0x400BC608: 0xE58D2040,  # str r2, [sp, #0x40]
        0x400BC66C: 0xEBFE3A25,  # bl #0x4004af08
        0x400BC684: 0x4004B9DC,  # .word
    }),
    ('L3 drive-1 driver struct: drvId=1, +0x3C=0x400C8918 (0x400BD608)', {
        0x400BD614: 0xE3A03001,  # mov r3, #1
        0x400BD61C: 0xE59F2094,  # ldr r2, [pc, #0x94]
        0x400BD620: 0xE58D3004,  # str r3, [sp, #4]
        0x400BD62C: 0xE58D2040,  # str r2, [sp, #0x40]
        0x400BD69C: 0xEBFE3619,  # bl #0x4004af08
    }),
    ('L3 drive-1 +0x3C 0x400C8918 tail: vfsUnmount(1); b vfsMount', {
        0x400C89A0: 0xEBFD9517,  # bl #0x4002de04
        0x400C89A4: 0xE3500000,  # cmp r0, #0
        0x400C89E0: 0xEBFD1D6F,  # bl #0x4000ffa4
        0x400C89E4: 0xE5941098,  # ldr r1, [r4, #0x98]
        0x400C89E8: 0xE3A00001,  # mov r0, #1
        0x400C89EC: 0xE8BD4010,  # pop {r4, lr}
        0x400C89F0: 0xEAFD1D0B,  # b #0x4000fe24
    }),
    ('L4 SD +0x3C 0x4004B9DC: r4=[0x40E4E3E0+0x58]; gate 0x4002DE04; vfsUnmount; vfsMount(r4,0)', {
        0x4004B9DC: 0xE59F306C,  # ldr r3, [pc, #0x6c]
        0x4004B9E0: 0xE92D4010,  # push {r4, lr}
        0x4004B9E4: 0xE5934058,  # ldr r4, [r3, #0x58]
        0x4004B9E8: 0xE3540000,  # cmp r4, #0
        0x4004B9EC: 0x0A000014,  # beq #0x4004ba44
        0x4004B9F0: 0xE1A00004,  # mov r0, r4
        0x4004B9F4: 0xEBFF8902,  # bl #0x4002de04
        0x4004B9F8: 0xE3500000,  # cmp r0, #0
        0x4004B9FC: 0x1A000004,  # bne #0x4004ba14
        0x4004BA14: 0xE1A00004,  # mov r0, r4
        0x4004BA18: 0xEBFF1161,  # bl #0x4000ffa4
        0x4004BA1C: 0xE1A00004,  # mov r0, r4
        0x4004BA20: 0xE3A01000,  # mov r1, #0
        0x4004BA24: 0xEBFF10FE,  # bl #0x4000fe24
        0x4004BA28: 0xE2504000,  # subs r4, r0, #0
        0x4004BA2C: 0xAA000005,  # bge #0x4004ba48
        0x4004BA50: 0x40E4E3E0,  # rscmi lr, r4, r0, ror #7
    }),
    ('L4 getter 0x4002DE04 = [0x40E4C864 + 0x28*dev + 8]; setter 0x4002DDEC', {
        0x4002DDEC: 0xE59F300C,  # ldr r3, [pc, #0xc]
        0x4002DDF0: 0xE3A02028,  # mov r2, #0x28
        0x4002DDF4: 0xE0203092,  # mla r0, r2, r0, r3
        0x4002DDF8: 0xE5801008,  # str r1, [r0, #8]
        0x4002DE04: 0xE59F300C,  # ldr r3, [pc, #0xc]
        0x4002DE08: 0xE3A02028,  # mov r2, #0x28
        0x4002DE0C: 0xE0203092,  # mla r0, r2, r0, r3
        0x4002DE10: 0xE5900008,  # ldr r0, [r0, #8]
        0x4002DE18: 0x40E4C864,  # rscmi ip, r4, r4, ror #16
    }),
    ('L4 card init 0x4004E9DC: [0x40E4E3E0+0x58]=r5 (=2) via r4=base+0x28, str r5,[r4,#0x30]', {
        0x4004EA1C: 0xE3550002,  # cmp r5, #2
        0x4004EA20: 0xE59F4FC8,  # ldr r4, [pc, #0xfc8]
        0x4004EA24: 0x03A03006,  # moveq r3, #6
        0x4004EA2C: 0x02844028,  # addeq r4, r4, #0x28
        0x4004EA50: 0xE5845030,  # str r5, [r4, #0x30]
    }),
    ('L4 card init registers vfs dev: setter(r5, 0x4004E8F0)', {
        0x400501C8: 0xE1A00005,  # mov r0, r5
        0x400501CC: 0xE51F16E8,  # ldr r1, [pc, #-0x6e8]
        0x400501D0: 0xEBFF7705,  # bl #0x4002ddec
    }),
    ('L4 SD remove 0x4004BA5C: clears +0x58 via memset(0x40E4E408,0,0x98)', {
        0x4004BAD0: 0xE3A01000,  # mov r1, #0
        0x4004BAD4: 0xEBFF88A1,  # bl #0x4002dd60
        0x4004BADC: 0xE3A02098,  # mov r2, #0x98
        0x4004BAE0: 0xE59F0010,  # ldr r0, [pc, #0x10]
        0x4004BAE4: 0xEBFF04C1,  # bl #0x4000cdf0
        0x4004BAF8: 0x40E4E408,  # rscmi lr, r4, r8, lsl #8
    }),
    ('L5 vfs mount table 0x40D6418C entry for dev 2 = "D:"', {
        0x40D641A4: 0x40D6421D,  # .word
        0x40D641A8: 0x00000002,  # andeq r0, r0, r2
    }),
    ('L5 vfsUnmount 0x4000FFA4: table scan, posix_umount', {
        0x4000FFA4: 0xE92D4037,  # push {r0, r1, r2, r4, r5, lr}
        0x4000FFA8: 0xE3A0400C,  # mov r4, #0xc
        0x4000FFAC: 0xE59F20B8,  # ldr r2, [pc, #0xb8]
        0x4000FFBC: 0xE0823184,  # add r3, r2, r4, lsl #3
        0x4000FFC0: 0xE5933004,  # ldr r3, [r3, #4]
        0x4000FFC4: 0xE1500003,  # cmp r0, r3
        0x4000FFC8: 0x1AFFFFF9,  # bne #0x4000ffb4
        0x4000FFCC: 0xEA000016,  # b #0x4001002c
        0x4001002C: 0xE59F5044,  # ldr r5, [pc, #0x44]
        0x40010044: 0xE7933184,  # ldr r3, [r3, r4, lsl #3]
        0x40010048: 0xE5D30000,  # ldrb r0, [r3]
        0x4001004C: 0xEB007328,  # bl #0x4002ccf4
        0x40010054: 0xE1A0000D,  # mov r0, sp
        0x40010058: 0xEB008122,  # bl #0x400304e8
        0x4001005C: 0xE3500000,  # cmp r0, #0
        0x40010060: 0xAAFFFFE2,  # bge #0x4000fff0
    }),
    ('L5 vfsMount 0x4000FE24: MSDC gate, table scan, posix_mount(path,buf,0)', {
        0x4000FE28: 0xE59F3148,  # ldr r3, [pc, #0x148]
        0x4000FE30: 0xE5D33450,  # ldrb r3, [r3, #0x450]
        0x4000FE34: 0xE3530000,  # cmp r3, #0
        0x4000FE38: 0x0A00000B,  # beq #0x4000fe6c
        0x4000FE3C: 0xE59F2138,  # ldr r2, [pc, #0x138]
        0x4000FE44: 0xE7D31002,  # ldrb r1, [r3, r2]
        0x4000FE48: 0xE1510006,  # cmp r1, r6
        0x4000FE4C: 0x0A000025,  # beq #0x4000fee8
        0x4000FE6C: 0xE59F210C,  # ldr r2, [pc, #0x10c]
        0x4000FE70: 0xE3A0400C,  # mov r4, #0xc
        0x4000FE74: 0xE0823184,  # add r3, r2, r4, lsl #3
        0x4000FE78: 0xE5933004,  # ldr r3, [r3, #4]
        0x4000FE80: 0xE1560003,  # cmp r6, r3
        0x4000FE84: 0x1AFFFFF5,  # bne #0x4000fe60
        0x4000FE88: 0xEA00001A,  # b #0x4000fef8
        0x4000FEF8: 0xE59F109C,  # ldr r1, [pc, #0x9c]
        0x4000FF08: 0xE7953184,  # ldr r3, [r5, r4, lsl #3]
        0x4000FF18: 0xE3A02000,  # mov r2, #0
        0x4000FF20: 0xE7950184,  # ldr r0, [r5, r4, lsl #3]
        0x4000FF24: 0xEB007F4F,  # bl #0x4002fc68
        0x4000FF28: 0xE1A05000,  # mov r5, r0
    }),
    ('L5 MSDC lun flag: setter 0x40011FC4 stores [0x40E491B8+0x450]', {
        0x40011FC4: 0xE92D4070,  # push {r4, r5, r6, lr}
        0x40011FE0: 0xE3550000,  # cmp r5, #0
        0x40011FE4: 0x13540000,  # cmpne r4, #0
        0x40011FE8: 0xE59F6028,  # ldr r6, [pc, #0x28]
        0x40011FEC: 0x03A03000,  # moveq r3, #0
        0x40011FF0: 0x13A03001,  # movne r3, #1
        0x4001200C: 0xE5C63450,  # strb r3, [r6, #0x450]
    }),
    ('L6 posix_umount 0x400304E8: mount rec r4, FS desc [r4+0x264], +0x68 call', {
        0x40030518: 0xE1A00005,  # mov r0, r5
        0x4003051C: 0xEBFFF49F,  # bl #0x4002d7a0
        0x40030594: 0xE5940270,  # ldr r0, [r4, #0x270]
        0x4003059C: 0xE5943264,  # ldr r3, [r4, #0x264]
        0x400305A0: 0xE3530000,  # cmp r3, #0
        0x400305A8: 0xE5933068,  # ldr r3, [r3, #0x68]
        0x400305AC: 0xE3530000,  # cmp r3, #0
        0x400305C8: 0xE5940260,  # ldr r0, [r4, #0x260]
        0x400305CC: 0xE12FFF33,  # blx r3
        0x400305D0: 0xE3500000,  # cmp r0, #0
        0x400305D4: 0xAA000007,  # bge #0x400305f8
    }),
    ('L6 FS descriptors: FAT 0x40D64F9C, exFAT 0x40D65040 (+0xC prio, +0x10 mask, +0x5C mount, +0x68 umount)', {
        0x40D64F04: 0x00600000,  # rsbeq r0, r0, r0
        0x40D64F08: 0x03FFFFFF,  # .word
        0x40D64FA8: 0x00600000,  # rsbeq r0, r0, r0
        0x40D64FAC: 0x03FFFFFF,  # .word
        0x40D64FF8: 0x4005A6BC,  # strhmi sl, [r5], -ip
        0x40D65004: 0x4005AEDC,  # ldrdmi sl, fp, [r5], -ip
        0x40D6504C: 0x00600000,  # rsbeq r0, r0, r0
        0x40D65050: 0x03FFFFFF,  # .word
        0x40D6509C: 0x4005EF64,  # andmi lr, r5, r4, ror #30
        0x40D650A8: 0x4005F740,  # andmi pc, r5, r0, asr #14
    }),
    ('L6 FAT +0x68 0x4005AEDC -> FsUnMountFileSystem_S 0x40032E68', {
        0x4005AEDC: 0xE92D4008,  # push {r3, lr}
        0x4005AEE0: 0xEBFF5FE0,  # bl #0x40032e68
    }),
    ('L6 FsUnMountFileSystem_S: FreeResource(r6=arg)', {
        0x40032E6C: 0xE1A06000,  # mov r6, r0
        0x40032E70: 0xEB00A416,  # bl #0x4005bed0
        0x40032ED4: 0xE1A00006,  # mov r0, r6
        0x40032ED8: 0xEB00A8B8,  # bl #0x4005d1c0
        0x40032EDC: 0xE3500000,  # cmp r0, #0
    }),
    ('L6 exFAT +0x68 0x4005F740 -> 0x4007CBDC -> FreeResource', {
        0x4005F740: 0xE92D4008,  # push {r3, lr}
        0x4005F744: 0xEB007524,  # bl #0x4007cbdc
        0x4007CC58: 0xE1A00005,  # mov r0, r5
        0x4007CC5C: 0xEBFF8157,  # bl #0x4005d1c0
    }),
    ('L6 FreeResource 0x4005D1C0: slot lookup, free struct, clear slot ptr', {
        0x4005D1C0: 0xE92D40F8,  # push {r3, r4, r5, r6, r7, lr}
        0x4005D1C8: 0xEBFFFB40,  # bl #0x4005bed0
        0x4005D1E8: 0xE3A05000,  # mov r5, #0
        0x4005D1EC: 0xE0863185,  # add r3, r6, r5, lsl #3
        0x4005D1F0: 0xE2833B52,  # add r3, r3, #0x14800
        0x4005D1F4: 0xE593315C,  # ldr r3, [r3, #0x15c]
        0x4005D200: 0xE5D33010,  # ldrb r3, [r3, #0x10]
        0x4005D340: 0xE59F30B4,  # ldr r3, [pc, #0xb4]
        0x4005D344: 0xE2852C29,  # add r2, r5, #0x2900
        0x4005D348: 0xE0832182,  # add r2, r3, r2, lsl #3
        0x4005D34C: 0xE592015C,  # ldr r0, [r2, #0x15c]
        0x4005D350: 0xE1A04003,  # mov r4, r3
        0x4005D354: 0xE3500000,  # cmp r0, #0
        0x4005D35C: 0xE59F20AC,  # ldr r2, [pc, #0xac]
        0x4005D360: 0xE7933002,  # ldr r3, [r3, r2]
        0x4005D364: 0xE3530000,  # cmp r3, #0
        0x4005D378: 0xE12FFF33,  # blx r3
        0x4005D37C: 0xE2855C29,  # add r5, r5, #0x2900
        0x4005D380: 0xE285502B,  # add r5, r5, #0x2b
        0x4005D384: 0xE0845185,  # add r5, r4, r5, lsl #3
        0x4005D388: 0xE3A03000,  # mov r3, #0
        0x4005D38C: 0xE5853004,  # str r3, [r5, #4]
    }),
    ('L6 AllocResource 0x4005D420: table scan; empty slot -> malloc(0x14C8)+memset 0', {
        0x4005D458: 0xE08B3186,  # add r3, fp, r6, lsl #3
        0x4005D45C: 0xE2833B52,  # add r3, r3, #0x14800
        0x4005D460: 0xE593415C,  # ldr r4, [r3, #0x15c]
        0x4005D464: 0xE3540000,  # cmp r4, #0
        0x4005D468: 0x0A00001C,  # beq #0x4005d4e0
        0x4005D540: 0xE0843187,  # add r3, r4, r7, lsl #3
        0x4005D544: 0xE2833B52,  # add r3, r3, #0x14800
        0x4005D548: 0xE593A15C,  # ldr sl, [r3, #0x15c]
        0x4005D54C: 0xE59F6160,  # ldr r6, [pc, #0x160]
        0x4005D550: 0xE35A0000,  # cmp sl, #0
        0x4005D554: 0x0A000049,  # beq #0x4005d680
        0x4005D578: 0xE30104C8,  # movw r0, #0x14c8
        0x4005D57C: 0xE12FFF34,  # blx r4
        0x4005D580: 0xE2877C29,  # add r7, r7, #0x2900
        0x4005D584: 0xE287702B,  # add r7, r7, #0x2b
        0x4005D5B0: 0xE1A0100A,  # mov r1, sl
        0x4005D5B4: 0xE30124C8,  # movw r2, #0x14c8
        0x4005D5B8: 0xEBFEBE0C,  # bl #0x4000cdf0
        0x4005D680: 0xE59F3048,  # ldr r3, [pc, #0x48]
        0x4005D684: 0xE7964003,  # ldr r4, [r6, r3]
    }),
    ('L7 posix_mount 0x4002FC68: init guard call, mount rec, FindFsByName(r7=0), list head', {
        0x4002FC78: 0xEB000082,  # bl #0x4002fe88
        0x4002FD14: 0xE1A01004,  # mov r1, r4
        0x4002FD18: 0xE1A00005,  # mov r0, r5
        0x4002FD1C: 0xEBFFF69F,  # bl #0x4002d7a0
        0x4002FD3C: 0xE1A00007,  # mov r0, r7
        0x4002FD40: 0xEBFFF4AB,  # bl #0x4002cff4
        0x4002FD44: 0xE1A01005,  # mov r1, r5
        0x4002FD48: 0xE5840264,  # str r0, [r4, #0x264]
    }),
    ('L7 posix_mount FS probe loop and +0x5C call', {
        0x4002FD6C: 0xE593205C,  # ldr r2, [r3, #0x5c]
        0x4002FD70: 0xE3520000,  # cmp r2, #0
        0x4002FD74: 0x1A000005,  # bne #0x4002fd90
        0x4002FD90: 0xE5931010,  # ldr r1, [r3, #0x10]
        0x4002FD94: 0xE1A00005,  # mov r0, r5
        0x4002FD98: 0xEBFFF3E0,  # bl #0x4002cd20
        0x4002FD9C: 0xE3500000,  # cmp r0, #0
        0x4002FDA4: 0x059330A0,  # ldreq r3, [r3, #0xa0]
        0x4002FDA8: 0x05843264,  # streq r3, [r4, #0x264]
        0x4002FDAC: 0x0AFFFFEB,  # beq #0x4002fd60
        0x4002FDB0: 0xE593305C,  # ldr r3, [r3, #0x5c]
        0x4002FDB4: 0xE1A00005,  # mov r0, r5
        0x4002FDB8: 0xE12FFF33,  # blx r3
        0x4002FDBC: 0xE3500000,  # cmp r0, #0
        0x4002FDC0: 0xBA000007,  # blt #0x4002fde4
        0x4002FDE4: 0xE3570000,  # cmp r7, #0
        0x4002FDEC: 0xE5943264,  # ldr r3, [r4, #0x264]
        0x4002FDF0: 0xE59330A0,  # ldr r3, [r3, #0xa0]
        0x4002FDF4: 0xE5843264,  # str r3, [r4, #0x264]
        0x4002FE24: 0xE5840260,  # str r0, [r4, #0x260]
    }),
    ('L7 FindFsByName 0x4002CFF4: name 0 -> list head [0x40E4B3C4+0x5C8]; mask test 0x4002CD20', {
        0x4002CD50: 0xE0112312,  # ands r2, r1, r2, lsl r3
        0x4002CFF8: 0xE59F3050,  # ldr r3, [pc, #0x50]
        0x4002CFFC: 0xE2505000,  # subs r5, r0, #0
        0x4002D000: 0xE59345C8,  # ldr r4, [r3, #0x5c8]
        0x4002D004: 0x1A000009,  # bne #0x4002d030
        0x4002D008: 0xEA00000E,  # b #0x4002d048
        0x4002D048: 0xE1A00004,  # mov r0, r4
    }),
    ('L7 Fat_mount 0x4005A6BC -> FsMountFileSystem_S', {
        0x4005A6BC: 0xE92D40F8,  # push {r3, r4, r5, r6, r7, lr}
        0x4005A87C: 0xEBFF60AB,  # bl #0x40032b30
        0x4005A880: 0xE2505000,  # subs r5, r0, #0
    }),
    ('L7 exFAT +0x5C 0x4005EF64 -> ExFAT_MountFileSystem_S 0x4007C904', {
        0x4005F0F8: 0xEB007601,  # bl #0x4007c904
        0x4005F0FC: 0xE2505000,  # subs r5, r0, #0
    }),
    ('L8 FsMountFileSystem_S 0x40032B30: AllocResource, +0x2A0 test, AllocNode(r4,0), store +0x2A0', {
        0x40032BC8: 0xEB00AA14,  # bl #0x4005d420
        0x40032BCC: 0xE2504000,  # subs r4, r0, #0
        0x40032BE0: 0xE59432A0,  # ldr r3, [r4, #0x2a0]
        0x40032BE4: 0xE3530000,  # cmp r3, #0
        0x40032BE8: 0x1A000072,  # bne #0x40032db8
        0x40032C04: 0xE3A01000,  # mov r1, #0
        0x40032C0C: 0xE1A00004,  # mov r0, r4
        0x40032C10: 0xEB00A677,  # bl #0x4005c5f4
        0x40032C14: 0xE3500000,  # cmp r0, #0
        0x40032C1C: 0xE58402A0,  # str r0, [r4, #0x2a0]
        0x40032DB8: 0xE59D0004,  # ldr r0, [sp, #4]
        0x40032DDC: 0xE58432A0,  # str r3, [r4, #0x2a0]
    }),
    ('L8 ExFAT_MountFileSystem_S 0x4007C904: AllocResource, +0x2A0 test, AllocNode(r4,0)', {
        0x4007C99C: 0xEBFF829F,  # bl #0x4005d420
        0x4007C9A0: 0xE2504000,  # subs r4, r0, #0
        0x4007C9B4: 0xE59432A0,  # ldr r3, [r4, #0x2a0]
        0x4007C9B8: 0xE3530000,  # cmp r3, #0
        0x4007C9BC: 0x1A000056,  # bne #0x4007cb1c
        0x4007C9D8: 0xE3A01000,  # mov r1, #0
        0x4007C9E0: 0xE1A00004,  # mov r0, r4
        0x4007C9E4: 0xEBFF7F02,  # bl #0x4005c5f4
        0x4007C9F0: 0xE58402A0,  # str r0, [r4, #0x2a0]
    }),
    ('L9 AllocNode 0x4005C5F4: free-list test, grow, pop, hook load/blx (C4)', {
        0x4005C5F4: 0xE92D40F8,  # push {r3, r4, r5, r6, r7, lr}
        0x4005C61C: 0xE59F4168,  # ldr r4, [pc, #0x168]
        0x4005C630: 0xE0844286,  # add r4, r4, r6, lsl #5
        0x4005C638: 0xE594387C,  # ldr r3, [r4, #0x87c]
        0x4005C63C: 0xE3530000,  # cmp r3, #0
        0x4005C640: 0x13A07000,  # movne r7, #0
        0x4005C644: 0x1A000017,  # bne #0x4005c6a8
        0x4005C648: 0xE5943894,  # ldr r3, [r4, #0x894]
        0x4005C64C: 0xE3530000,  # cmp r3, #0
        0x4005C660: 0xE1A00005,  # mov r0, r5
        0x4005C664: 0xE12FFF33,  # blx r3
        0x4005C668: 0xE2507000,  # subs r7, r0, #0
        0x4005C684: 0xE1A00005,  # mov r0, r5
        0x4005C690: 0xEBFFFF7E,  # bl #0x4005c490
        0x4005C6A8: 0xE59F20DC,  # ldr r2, [pc, #0xdc]
        0x4005C6AC: 0xE0822286,  # add r2, r2, r6, lsl #5
        0x4005C6B0: 0xE2823E87,  # add r3, r2, #0x870
        0x4005C6B4: 0xE2833008,  # add r3, r3, #8
        0x4005C6B8: 0xE5934004,  # ldr r4, [r3, #4]
        0x4005C6BC: 0xE3540000,  # cmp r4, #0
        0x4005C6C0: 0x059F00D8,  # ldreq r0, [pc, #0xd8]
        0x4005C6D0: 0xE5941000,  # ldr r1, [r4]
        0x4005C6D4: 0xE5831004,  # str r1, [r3, #4]
        0x4005C6D8: 0xE592388C,  # ldr r3, [r2, #0x88c]
        0x4005C6DC: 0xE3530000,  # cmp r3, #0
        0x4005C6E0: 0x0A00000A,  # beq #0x4005c710
        0x4005C6E4: 0xE1A00005,  # mov r0, r5
        0x4005C6E8: 0xE1A01004,  # mov r1, r4
        0x4005C6EC: 0xE12FFF33,  # blx r3
        0x4005C6F0: 0xE2507000,  # subs r7, r0, #0
        0x4005C6F4: 0x1A000005,  # bne #0x4005c710
        0x4005C710: 0xE59F2074,  # ldr r2, [pc, #0x74]
    }),
    ('L10 armed: FUN_4005BC7C installs +0x87C=0, +0x88C=0x4005B8E4, +0x894=0x4005B72C', {
        0x4005BE04: 0xE59F4090,  # ldr r4, [pc, #0x90]
        0x4005BE18: 0xE59F3098,  # ldr r3, [pc, #0x98]
        0x4005BE20: 0xE5843878,  # str r3, [r4, #0x878]
        0x4005BE34: 0xE59F3080,  # ldr r3, [pc, #0x80]
        0x4005BE38: 0xE584587C,  # str r5, [r4, #0x87c]
        0x4005BE3C: 0xE584388C,  # str r3, [r4, #0x88c]
        0x4005BE4C: 0xE59F3070,  # ldr r3, [pc, #0x70]
        0x4005BE54: 0xE5843894,  # str r3, [r4, #0x894]
    }),
    ('L10 once-guard in posix_initialization 0x4002FE88', {
        0x4002FE8C: 0xE59F50E4,  # ldr r5, [pc, #0xe4]
        0x4002FE90: 0xE59530A4,  # ldr r3, [r5, #0xa4]
        0x4002FE94: 0xE3530001,  # cmp r3, #1
        0x4002FE98: 0x0A000034,  # beq #0x4002ff70
        0x4002FEA0: 0xE3A03001,  # mov r3, #1
        0x4002FEA8: 0xE58530A4,  # str r3, [r5, #0xa4]
        0x4002FF70: 0xE3A00000,  # mov r0, #0
    }),
    ('L11 Card-IN arm: uwMode switch, MountStoreMemory(1)', {
        0x404D6A00: 0xE3014008,  # movw r4, #0x1008
        0x404D6A1C: 0xE2433902,  # sub r3, r3, #0x8000
        0x404D6A20: 0xE3530008,  # cmp r3, #8
        0x404D6A24: 0x979FF103,  # ldrls pc, [pc, r3, lsl #2]
        0x404D6A2C: 0x404D6A58,  # submi r6, sp, r8, asr sl
        0x404D6A30: 0x404D6AB0,  # strhmi r6, [sp], #-0xa0
        0x404D6A64: 0xE3A00001,  # mov r0, #1
        0x404D6A68: 0xEB017EE3,  # bl #0x405365fc
        0x404D6AB4: 0xE3A00001,  # mov r0, #1
        0x404D6ACC: 0xEB017ECA,  # bl #0x405365fc
    }),
    ('L11 MountStoreMemory 0x405365FC: card test, MountMedia(2) / MountMedia(1)', {
        0x4053664C: 0xE3540000,  # cmp r4, #0
        0x40536654: 0x0A00000D,  # beq #0x40536690
        0x40536664: 0xE5D3204C,  # ldrb r2, [r3, #0x4c]
        0x40536670: 0xE3520000,  # cmp r2, #0
        0x40536674: 0x1A000003,  # bne #0x40536688
        0x40536680: 0xE3A00002,  # mov r0, #2
        0x40536684: 0xEBFFFE4C,  # bl #0x40535fbc
        0x40536690: 0xE3A00001,  # mov r0, #1
        0x40536698: 0xEBFFFE47,  # bl #0x40535fbc
    }),
    ('L11 DisMount 0x40535DE4: flagged (0x10002) vs flagless (2) selection', {
        0x40535E28: 0xE3550000,  # cmp r5, #0
        0x40535E30: 0xE5943008,  # ldr r3, [r4, #8]
        0x40535E34: 0xE3530000,  # cmp r3, #0
        0x40535E38: 0x0A000018,  # beq #0x40535ea0
        0x40535E48: 0xEB02CCC3,  # bl #0x405e915c
        0x40535E70: 0xE5D6304C,  # ldrb r3, [r6, #0x4c]
        0x40535E74: 0xE2033020,  # and r3, r3, #0x20
        0x40535E7C: 0xE3530000,  # cmp r3, #0
        0x40535E80: 0x1A000006,  # bne #0x40535ea0
        0x40535E84: 0xE3550000,  # cmp r5, #0
        0x40535E88: 0x1A000002,  # bne #0x40535e98
        0x40535E8C: 0xE5D43002,  # ldrb r3, [r4, #2]
        0x40535E90: 0xE3530000,  # cmp r3, #0
        0x40535E94: 0x0A000001,  # beq #0x40535ea0
        0x40535E98: 0xE3A00002,  # mov r0, #2
        0x40535EA0: 0xE59F006C,  # ldr r0, [pc, #0x6c]
        0x40535EA4: 0xEBEE1CD4,  # bl #0x400bd1fc
        0x40535EB4: 0xE3A00001,  # mov r0, #1
        0x40535EB8: 0xEBEE1CCF,  # bl #0x400bd1fc
    }),
    ('L11 sp5k DisMount worker 0x400BD1FC: vfsUnmount(uxth), remove only if bit 0x10000', {
        0x400BD200: 0xE6FF4070,  # uxth r4, r0
        0x400BD20C: 0xEBFD4B64,  # bl #0x4000ffa4
        0x400BD210: 0xE3150801,  # tst r5, #0x10000
        0x400BD214: 0x0A000001,  # beq #0x400bd220
        0x400BD21C: 0xEB00005F,  # bl #0x400bd3a0
    }),
]


# ================================================================== pins
def run_pins() -> None:
    for lab, words in PINS:
        pin(lab, words)


# ================================================================== links
def sec_trigger() -> None:
    emit("T1 DIRECT  op 0x1025 is registered by Ptp_Init with handler 0x405CA67C (REG(0x100, 0x1025, 1, h)):")
    emit("           " + wl(0x405CA4A8, 5) + "  pool 0x405CA5C4 = 0x%08X" % W(0x405CA5C4))
    lit_is(0x405CA4B0, 0x405CA67C)
    br_target(0x405CA4B8, 0x405E6868)
    for op, site in ((0x1021, 0x405CA458), (0x1022, 0x405CA46C), (0x1023, 0x405CA480), (0x1024, 0x405CA494),
                     (0x1025, 0x405CA4A8), (0x1026, 0x405CA4BC), (0x1027, 0x405CA4D4)):
        check("Ptp_Init registers op 0x%04X (movw r1,#op @%08X)" % (op, site),
              (W(site) & 0x0FF0F000) == 0x03001000 and (((W(site) >> 4) & 0xF000) | (W(site) & 0xFFF)) == op,
              text(site))
    emit("T2 INDIRECT TARGET RESOLVED  handler 0x405CA67C dispatches (op-0x1021) through the table at 0x405CA7FC;")
    emit("           entry[4] @0x405CA80C = 0x%08X (the op-0x1025 case); %s" % (W(0x405CA80C), wl(0x405CA7E8, 4)))
    check("jump-table entry for 0x1025 = 0x405CAB14", W(0x405CA7FC + 4 * (0x1025 - 0x1021)) == 0x405CAB14)
    check("handler 0x405CA67C: one shared pool word (0x405CA5C4) loaded by exactly the 7 Ptp_Init ldr sites",
          raw_refs(0x405CA67C) == [0x405CA5C4] and len(lit_users(0x405CA67C)) == 7,
          "%s %d" % ([hex(x) for x in raw_refs(0x405CA67C)], len(lit_users(0x405CA67C))))
    emit("T3 DATA FLOW (T-214, NOT re-derived here)  USB-SIDC command -> pima dispatcher 0x402E778C -> table")
    emit("           0x4136B684 -> handler.  The ops are live only when a non-empty D:\\EnablePTPAP.txt was present at")
    emit("           attach (T-214).  This is the F79 activation gate and is runtime-only here.")
    emit("T4 DIRECT  op-0x1025 case, P1 == 1 (stage[+4]), straight-line to the save and the mount calls:")
    emit("           " + wl(0x405CAB14, 1) + " | " + wl(0x405CAB20, 2))
    emit("           save A:\\RO_RES\\COLDDATA.BIN: " + wl(0x405CAB48, 1) + "   (side effect, recorded only)")
    br_target(0x405CAB48, 0x40125E4C)
    brk = [a for a in range(0x405CAB2C, 0x405CABAC, 4) if is_flow_break_not_bl(W(a))]
    check("no branch between the P1==1 test (0x405CAB28) and the card test (0x405CABAC) except BL", brk == [], str([hex(a) for a in brk]))
    emit("           card test: %s" % wl(0x405CAB94, 5))
    emit("           bit5 of [0x10009000+0x4c] must be 0 (card present; DisMount logs IS_SD_CARD_EXIST = !bit5, words")
    emit("           0x40535E54..0x40535E60).  Then DisMount(1) @0x405CABB4, MountMedia(1) @0x405CABBC, and")
    emit("           (second bit5 test @0x405CABCC) MountMedia(2) @0x405CABE4:")
    emit("           " + wl(0x405CABB0, 4) + " | " + wl(0x405CABE0, 2))
    br_target(0x405CABB4, 0x40535DE4)
    br_target(0x405CABBC, 0x40535FBC)
    br_target(0x405CABE4, 0x40535FBC)
    check("r0 at MountMedia(1) is r4 (=P1=1): mov r0,r4 @0x405CABB8", W(0x405CABB8) == 0xE1A00004)
    check("r0 at MountMedia(2) is the constant 2: mov r0,#2 @0x405CABE0", W(0x405CABE0) == 0xE3A00002)
    check("MountMedia direct callers = 8 whole-slice sites",
          callers(0x40535FBC) == [0x40523580, 0x405235A0, 0x40536684, 0x40536698, 0x405CABBC, 0x405CABE4, 0x405E2D54, 0x405E2D74],
          str([hex(x) for x in callers(0x40535FBC)]))


def sec_mount_path() -> None:
    emit("M1 DIRECT  MountMedia 0x40535FBC: [0x40F129A2]=0 (0x4053602C), re-arms the SD callback (0x40536040), then")
    emit("           mov r0,r4 ; bl 0x400BD1F8 (sp5kDiskMountDirect = b 0x400C671C):")
    emit("           " + wl(0x40536054, 2) + " | " + wl(0x400BD1F8, 1))
    br_target(0x40536058, 0x400BD1F8)
    br_target(0x400BD1F8, 0x400C671C, "b")
    check("sp5kDiskMountDirect 0x400BD1F8 has 7 direct BL callers; 0x400C671C has 1 BL caller (0x402FFCA0) plus the alias B @0x400BD1F8",
          len(callers(0x400BD1F8)) == 7 and callers(0x400C671C) == [0x402FFCA0] and BR.get(0x400C671C) == [0x400BD1F8],
          "%d / %s / %s" % (len(callers(0x400BD1F8)), callers(0x400C671C), BR.get(0x400C671C)))
    emit("M2 DIRECT  0x400C671C(r4=drive): dev=map(drive) @0x400C6728; r5=driverStruct(dev) @0x400C6748; drive 0 and 7 special;")
    emit("           otherwise, if the device is NOT active, activate it (0x40021CA4 -> pdiskIns), then blx [r5+0x3C]:")
    emit("           " + wl(0x400C679C, 6))
    emit("           " + wl(0x400C67CC, 3) + " | " + wl(0x400C67F4, 2))
    for site, tgt in ((0x400C6728, 0x40021C4C), (0x400C6748, 0x4004B130), (0x400C67A0, 0x40021DBC), (0x400C67B0, 0x40021CA4)):
        br_target(site, tgt)
    cap(0x400C67F4, "blx")
    emit("M3 DATA FLOW  drive id -> device -> driver struct.  The registrar 0x4004AF08 copies the 0x64-byte struct to the device")
    emit("           table [0x40D64D84] and calls 0x40021BD0(devIdx, [struct+0]=diskDrvId), which writes map[2*drive]=1,")
    emit("           map[2*drive+1]=devIdx:")
    emit("           " + wl(0x4004AF9C, 3) + " | " + wl(0x40021BD8, 1) + " | " + wl(0x40021BE8, 1))
    br_target(0x4004AFA4, 0x40021BD0)
    check("0x4004AF08 registrar callers = 3 (SD 0x400BC66C, drive-1 0x400BD69C, RAM 0x403A0414)",
          callers(0x4004AF08) == [0x400BC66C, 0x400BD69C, 0x403A0414], str([hex(x) for x in callers(0x4004AF08)]))
    emit("           SD driver struct (registrar 0x400BC5D8): diskDrvId = 2 (E3A03002 -> [sp+4]), +0x3C = 0x4004B9DC (pool 0x400BC684).")
    emit("           Drive-1 driver (registrar 0x400BD608): diskDrvId = 1, +0x3C = 0x400C8918.  So MountMedia(2) -> SD,")
    emit("           MountMedia(1) -> the drive-1 driver (its +0x3C also ends in vfsUnmount(1) ; b vfsMount):")
    emit("           " + wl(0x400C89E0, 1) + " | " + wl(0x400C89F0, 1))
    check("0x4004B9DC is stored as data only at 0x400BC684", raw_refs(0x4004B9DC) == [0x400BC684], str([hex(x) for x in raw_refs(0x4004B9DC)]))
    check("0x400C8918 is stored as data only in the drive-1 registrar pool", len(raw_refs(0x400C8918)) == 1, str([hex(x) for x in raw_refs(0x400C8918)]))
    br_target(0x400C89E0, 0x4000FFA4)
    br_target(0x400C89F0, 0x4000FE24, "b")
    br_target(0x400C89A0, 0x4002DE04)
    emit("           Drive map / device table are runtime BSS: 'drive 2 = SD driver' is DATA FLOW (registrar), not DIRECT.")


def sec_sd_mount() -> None:
    emit("S1 DIRECT  SD +0x3C = 0x4004B9DC: r4 = [0x40E4E3E0+0x58] (0 -> error 0x80000000); 0x4002DE04(r4) must be non-zero;")
    emit("           then vfsUnmount(r4) @0x4004BA18 and vfsMount(r4, 0) @0x4004BA24:")
    emit("           " + wl(0x4004B9DC, 4))
    emit("           " + wl(0x4004B9F0, 4) + " | " + wl(0x4004BA14, 6))
    br_target(0x4004B9F4, 0x4002DE04)
    br_target(0x4004BA18, 0x4000FFA4)
    br_target(0x4004BA24, 0x4000FE24)
    lit_is(0x4004B9DC, 0x40E4E3E0)
    emit("S2 DATA FLOW  [0x40E4E3E0+0x58] = r5 (= 2 for the SD mode) is set in card init 0x4004E9DC: r4 = 0x40E4E3E0 (+0x28 when")
    emit("           r5 == 2) then str r5,[r4,#0x30]: " + wl(0x4004EA1C, 3) + " | " + wl(0x4004EA50, 1))
    check("arithmetic: 0x40E4E3E0 + 0x28 + 0x30 == 0x40E4E3E0 + 0x58", 0x40E4E3E0 + 0x28 + 0x30 == 0x40E4E3E0 + 0x58)
    emit("           vfs device record [0x40E4C864 + 0x28*dev + 8] (the gate 0x4002DE04 reads) is set by the setter")
    emit("           0x4002DDEC(dev=r5, 0x4004E8F0) at 0x400501D0 inside the same card init: " + wl(0x400501C8, 3))
    br_target(0x400501D0, 0x4002DDEC)
    lit_is(0x400501CC, 0x4004E8F0)
    sites = callers(0x4002DDEC)
    check("setter 0x4002DDEC has 7 direct callers", len(sites) == 7, str([hex(s) for s in sites]))
    # none of the 7 stores a constant zero as r1 (via the literal/backward scan: lits 0x4004E8F0 etc., or [r4+0x48])
    zero_sites = []
    for s in sites:
        w = W(s - 4)
        if (w & 0x0FFFFFFF) == 0x03A01000:     # mov r1,#0 immediately before
            zero_sites.append(s)
    check("no setter call is preceded by 'mov r1,#0' (the +8 gate is never cleared by it, scoped)", zero_sites == [], str(zero_sites))
    emit("           The SD remove routine 0x4004BA5C clears +0x58 (memset(0x40E4E408,0,0x98) spans it) and calls 0x4002DD60(dev,0)")
    emit("           (which writes [+0] not [+8]): " + wl(0x4004BAD0, 2) + " | " + wl(0x4004BADC, 2))
    check("remove-memset range covers [0x40E4E3E0+0x58]", 0x40E4E408 <= 0x40E4E3E0 + 0x58 < 0x40E4E408 + 0x98)
    br_target(0x4004BAE4, 0x4000CDF0)
    emit("           Card init re-sets both, so the gate holds both when the disk stayed active (+0x58 and the +8 record never")
    emit("           cleared) and when DisMount removed it (card init runs inside 0x40021CA4 before the +0x3C call).  If card")
    emit("           init fails, 0x40021CA4 returns non-zero and 0x400C67B8 errors out: that is a RUNTIME gate (card health).")
    emit("S3 DIRECT  DisMount(1) -> 0x400BD1FC(2 | 0x10002): vfsUnmount(uxth(arg)) always; the remove step (0x400BD3A0) only when")
    emit("           bit 0x10000 is set: " + wl(0x400BD200, 6))
    br_target(0x400BD20C, 0x4000FFA4)
    emit("           Flag selection in DisMount (T-222 B8 mis-read this, see corrections): bit5 != 0 (no card) -> 0x40535EA0")
    emit("           (0x10002, remove).  Card present: fall through; r5 = 0x405E915C(2,0xA,..) != 0 -> 0x40535E98 (flagless 2);")
    emit("           r5 == 0 -> [0x40F129A2] != 0 -> flagless, == 0 -> 0x10002:")
    emit("           " + wl(0x40535E70, 11))
    check("DisMount: 'bne 0x40535EA0' @0x40535E80 targets the flagged (0x10002) literal load",
          xhalf.branch_target(W(0x40535E80), 0x40535E80) == 0x40535EA0 and W(0x40535EA0) == 0xE59F006C and W(lit_addr(0x40535EA0)) == 0x10002)
    check("DisMount: flagless 'mov r0,#2' is at 0x40535E98", W(0x40535E98) == 0xE3A00002)
    emit("           Both branches reach 0x4004B9DC (flagless: disk still active, M2 skips card init; flagged: card init re-runs).")


def sec_vfs() -> None:
    emit("V1 DIRECT  vfs mount table 0x40D6418C (13 entries x 8: [+0] path string, [+4] device id): device id 2 is entry 3 = \"D:\":")
    idx = [i for i in range(13) if W(0x40D6418C + 8 * i + 4) == 2]
    check("exactly one mount-table entry has device id 2", len(idx) == 1, str(idx))
    i = idx[0]
    check("device-id-2 entry is \"D:\"", cstr(W(0x40D6418C + 8 * i)) == "D:", cstr(W(0x40D6418C + 8 * i)))
    emit("           entry %d: path %08X = %r, id %d" % (i, W(0x40D6418C + 8 * i), cstr(W(0x40D6418C + 8 * i)), W(0x40D6418C + 8 * i + 4)))
    emit("           (D: is the card carrying EnablePTPAP.txt, T-214; the A: entry is id 0.)")
    emit("V2 DIRECT  vfsUnmount 0x4000FFA4: scan entries 12..0 for [+4] == dev; then posix_umount(buf) @0x40010058:")
    emit("           " + wl(0x4000FFBC, 4) + " | " + wl(0x40010054, 3))
    br_target(0x40010058, 0x400304E8)
    emit("V3 DIRECT  vfsMount 0x4000FE24(dev): [0x40E491B8+0x450] flag gate (below), same table scan, then")
    emit("           posix_mount(path=[tbl+8i], buf, fsname=0) @0x4000FF24 with r2=0 (mov r2,#0 @0x4000FF18):")
    emit("           " + wl(0x4000FF18, 4))
    br_target(0x4000FF24, 0x4002FC68)
    check("posix_mount callers = 2 (vfsMount 0x4000FF24, posix_initialization 0x4002FF24)", callers(0x4002FC68) == [0x4000FF24, 0x4002FF24])
    emit("V4 RUNTIME GATE  [0x40E491B8+0x450] (byte) != 0 and dev in the 15-byte list at 0x40E49609 -> 'mount MSDC lun is illegal'")
    emit("           (0x4000FE30..0x4000FE4C).  The only writer is 0x40011FC4 (store @0x4001200C), with no direct callers; its")
    emit("           pool words are in the MSDC code 0x4038EC78 (set, then luns unmounted) and 0x4038ECDC (cleared by the MSDC")
    emit("           detach path 0x4038EC7C, which then re-mounts the luns).  In the PTP personality the flag is expected to be")
    emit("           0, but that is runtime state: not graded PASS.")
    check("0x40011FC4 has no direct caller; pool words only at 0x4038EC78 and 0x4038ECDC", callers(0x40011FC4) == [] and raw_refs(0x40011FC4) == [0x4038EC78, 0x4038ECDC],
          "%s %s" % (callers(0x40011FC4), [hex(x) for x in raw_refs(0x40011FC4)]))
    acc = []
    for u in lit_users(0x40E491B8):
        for b in range(u + 4, u + 4 * 41, 4):
            x = W(b)
            if (x & 0x0F000FFF) == 0x05000450 and (x >> 28) != 0xF:
                acc.append((b, "ldr" if x & 0x00100000 else "str"))
    check("[0x40E491B8+0x450] accesses within 40 words of a literal load of 0x40E491B8: load @0x4000FE30, store @0x4001200C only",
          sorted(set(acc)) == [(0x4000FE30, "ldr"), (0x4001200C, "str")], str(sorted(set((hex(a), k) for a, k in acc))))


def sec_umount() -> None:
    emit("U1 DIRECT  posix_umount 0x400304E8: finds the mount record r4, loads the FS descriptor [r4+0x264], then")
    emit("           blx [desc+0x68](r0=[r4+0x260]):")
    emit("           " + wl(0x4003059C, 3) + " | " + wl(0x400305C8, 2))
    cap(0x400305CC, "blx")
    emit("U2 INDIRECT TARGET RESOLVED  FS descriptors (pool-loaded in posix_initialization and registered by 0x4002CF74):")
    for name, d in (("FAT", 0x40D64F9C), ("exFAT", 0x40D65040)):
        emit("           %-5s %08X: +0xC prio %08X, +0x10 letter mask %08X, +0x5C mount 0x%08X, +0x68 umount 0x%08X"
             % (name, d, W(d + 0xC), W(d + 0x10), W(d + 0x5C), W(d + 0x68)))
    check("FAT +0x5C/+0x68 = 0x4005A6BC/0x4005AEDC", (W(0x40D64F9C + 0x5C), W(0x40D64F9C + 0x68)) == (0x4005A6BC, 0x4005AEDC))
    check("exFAT +0x5C/+0x68 = 0x4005EF64/0x4005F740", (W(0x40D65040 + 0x5C), W(0x40D65040 + 0x68)) == (0x4005EF64, 0x4005F740))
    lit_is(0x4005B60C, 0x40D64F9C)
    lit_is(0x4005FD1C, 0x40D65040)
    br_target(0x4005B610, 0x4002CF74)
    br_target(0x4005FD20, 0x4002CF74)
    emit("U3 DIRECT  FAT +0x68 0x4005AEDC -> FsUnMountFileSystem_S 0x40032E68 -> FreeResource(r6 = id) 0x4005D1C0 @0x40032ED8;")
    emit("           exFAT +0x68 0x4005F740 -> 0x4007CBDC -> FreeResource @0x4007CC5C:")
    emit("           " + wl(0x4005AEDC, 2) + " | " + wl(0x40032ED4, 3) + " | " + wl(0x4005F744, 1) + " | " + wl(0x4007CC58, 2))
    br_target(0x4005AEE0, 0x40032E68)
    br_target(0x40032ED8, 0x4005D1C0)
    br_target(0x4005F744, 0x4007CBDC)
    br_target(0x4007CC5C, 0x4005D1C0)
    check("FsUnMountFileSystem_S 0x40032E68 has 1 caller (FAT +0x68)", callers(0x40032E68) == [0x4005AEE0])
    check("FreeResource callers = 11 whole-slice sites", callers(0x4005D1C0) == [0x40032E2C, 0x40032ED8, 0x4005D5FC, 0x4007B210, 0x4007B56C, 0x4007C4E0, 0x4007CBA0, 0x4007CC5C, 0x4007D608, 0x4007D964, 0x4007EDB0],
          str([hex(x) for x in callers(0x4005D1C0)]))
    emit("U4 DIRECT  FreeResource 0x4005D1C0 clears the resource-table slot (answers the open question; sub-claim PASS):")
    emit("           frees the record: ldr r0,[tbl+8*i+0x14800+0x15C] ; blx [0x40E4E8A0+0x1498C] (free) @0x4005D378;")
    emit("           clears the slot pointer: str 0,[base+8*i+0x14958+4] @0x4005D38C:")
    emit("           " + wl(0x4005D340, 4) + " | " + wl(0x4005D378, 6))
    check("arithmetic: slot ptr offset (0x292B*8 + 4) == 0x14800 + 0x15C == 0x1495C", (0x292B * 8 + 4) == 0x14800 + 0x15C == 0x1495C)
    check("arithmetic: (i+0x2900)*8 + 0x15C == i*8 + 0x14800 + 0x15C", all(((i + 0x2900) * 8 + 0x15C) == (i * 8 + 0x14800 + 0x15C) for i in range(5)))
    emit("U5 DIRECT  AllocResource 0x4005D420: for each of 5 slots with a non-null pointer, compare the device name; a hit returns the")
    emit("           existing record (its +0x2A0 stays); a miss takes the first empty slot, mallocs 0x14C8 ([0x40E4E8A0+0x14988])")
    emit("           and memset(rec, sl=0, 0x14C8) @0x4005D5B8, so +0x2A0 = 0:")
    emit("           " + wl(0x4005D5B0, 3) + " | " + wl(0x4005D680, 2))
    br_target(0x4005D5B8, 0x4000CDF0)
    check("memset size 0x14C8 covers +0x2A0", 0x2A0 < 0x14C8)
    emit("           => after a successful unmount the next mount of the same device gets a fresh, zeroed record (DATA FLOW).")
    emit("           If the unmount did not reach FreeResource (no mount record / -2), the existing record keeps +0x2A0 != 0 and")
    emit("           FsMountFileSystem_S skips AllocNode (0x40032BE8 bne 0x40032DB8): RUNTIME state, listed as a gate.")


def sec_mount() -> None:
    emit("P1 DIRECT  posix_mount 0x4002FC68(path=r5, buf=r4, fsname=r7=0): calls posix_initialization first (once-guarded, see A2),")
    emit("           finds/creates the mount record (0x4002D7A0), FindFsByName(r7=0) = list head [0x40E4B3C4+0x5C8], stores it")
    emit("           at [rec+0x264]:")
    emit("           " + wl(0x4002FC78, 1) + " | " + wl(0x4002FD3C, 4))
    br_target(0x4002FC78, 0x4002FE88)
    br_target(0x4002FD1C, 0x4002D7A0)
    br_target(0x4002FD40, 0x4002CFF4)
    emit("P2 INDIRECT TARGET RESOLVED  probe loop: skip a descriptor whose +0x5C is 0 or whose letter mask (0x4002CD20(path,+0x10)) does")
    emit("           not contain the drive letter; else blx [desc+0x5C](path).  Negative or zero result with fsname==0 advances to")
    emit("           the next descriptor via +0xA0; a positive result is a successful mount:")
    emit("           " + wl(0x4002FD6C, 3) + " | " + wl(0x4002FD90, 5) + " | " + wl(0x4002FDB0, 5))
    cap(0x4002FDB8, "blx")
    check("FAT and exFAT descriptors have equal priority 0x600000 and mask 0x3FFFFFF (letter D, bit 3, is set)",
          W(0x40D64F9C + 0xC) == W(0x40D65040 + 0xC) == 0x600000 and W(0x40D64F9C + 0x10) == W(0x40D65040 + 0x10) == 0x3FFFFFF and (0x3FFFFFF >> 3) & 1)
    check("posix_initialization registers FAT (0x4002FECC), then VFS hook installer (0x4002FEE4), exFAT (0x4002FEE8), RAM (0x4002FF00)",
          [W(a) >> 24 for a in (0x4002FECC, 0x4002FEE4, 0x4002FEE8, 0x4002FF00)] == [0xEB] * 4 and
          [xhalf.branch_target(W(a), a) for a in (0x4002FECC, 0x4002FEE4, 0x4002FEE8, 0x4002FF00)] == [0x4005B5F0, 0x4005BC7C, 0x4005FD00, 0x400597F0])
    check("RAM descriptor 0x40D64EF8 +0x5C = 0x40059634 returns 0 (mov r0,#0 ; bx lr): never claims a mount",
          W(0x40D64EF8 + 0x5C) == 0x40059634 and W(0x40059634) == 0xE3A00000 and W(0x40059638) == 0xE12FFF1E)
    emit("           List order is registration order for equal priority: FAT, exFAT, RAM (the RAM mount op returns 0).  Which")
    emit("           of FAT/exFAT claims the card is runtime (card content); BOTH reach AllocNode (P3, P4).")
    emit("P3 DIRECT  FAT mount 0x4005A6BC -> (partition checks) -> FsMountFileSystem_S 0x40032B30 @0x4005A87C (sole caller);")
    emit("           exFAT mount 0x4005EF64 -> 0x4005F0F8 -> ExFAT_MountFileSystem_S 0x4007C904 (sole caller):")
    emit("           " + wl(0x4005A87C, 2) + " | " + wl(0x4005F0F8, 2))
    br_target(0x4005A87C, 0x40032B30)
    br_target(0x4005F0F8, 0x4007C904)
    check("FsMountFileSystem_S 0x40032B30 has 1 caller (Fat_mount)", callers(0x40032B30) == [0x4005A87C])
    check("ExFAT_MountFileSystem_S 0x4007C904 has 1 caller (exFAT +0x5C)", callers(0x4007C904) == [0x4005F0F8])
    emit("P4 DIRECT  both call AllocResource then, if [rec+0x2A0] == 0, AllocNode(rec, k=0) and store the node at +0x2A0:")
    emit("           FAT:   " + wl(0x40032BC8, 1) + " | " + wl(0x40032BE0, 3) + " | " + wl(0x40032C0C, 3) + " | " + wl(0x40032C1C, 1))
    emit("           exFAT: " + wl(0x4007C99C, 1) + " | " + wl(0x4007C9B4, 3) + " | " + wl(0x4007C9E0, 2) + " | " + wl(0x4007C9F0, 1))
    for site, tgt in ((0x40032BC8, 0x4005D420), (0x40032C10, 0x4005C5F4), (0x4007C99C, 0x4005D420), (0x4007C9E4, 0x4005C5F4)):
        br_target(site, tgt)
    check("mov r1,#0 (k=0) immediately before both AllocNode calls", W(0x40032C04) == 0xE3A01000 and W(0x4007C9D8) == 0xE3A01000)
    check("AllocNode callers = 6 (k = 0 x5, 1 x1)", callers(0x4005C5F4) == [0x40031DB4, 0x40031F44, 0x40032C10, 0x4005C908, 0x40064AB4, 0x4007C9E4], str([hex(x) for x in callers(0x4005C5F4)]))
    check("AllocResource callers = 8", len(callers(0x4005D420)) == 8)
    emit("           Stores to +0x2A0 (T-222/lead list): the same-register scan below finds them.")
    st = [a for a in range(BASE, END, 4) if (W(a) & 0x0FF00FFF) == 0x058002A0 and (W(a) >> 28) != 0xF]
    emit("           whole-slice 'str rX,[rY,#0x2A0]' sites: " + " ".join("%08X" % a for a in st if 0x40030000 <= a < 0x40080000))


def sec_c4() -> None:
    emit("C4 DIRECT  AllocNode 0x4005C5F4(rec=r0, k=r1): base = 0x40E4E8A0 + 32*k; if [base+0x87C] (free-list head) == 0 call the grow")
    emit("           fn [base+0x894](rec) and 0x4005C490 to refill; pop the head (0x4005C6B8); if [base+0x88C] != 0 then")
    emit("           blx [base+0x88C](rec, node) -- C4 -- and a zero result is an error:")
    emit("           " + wl(0x4005C638, 5))
    emit("           " + wl(0x4005C6A8, 4) + " | " + wl(0x4005C6B8, 2))
    emit("           " + wl(0x4005C6D8, 6))
    cap(0x4005C6EC, "blx")
    check("k=0 slot address = 0x40E4E8A0 + 0x88C = 0x40E4F12C", VFS_OBJ + 0x88C == SLOT_K0 == 0x40E4F12C)
    check("k=0 slot inside the F79 window", WIN_LO <= SLOT_K0 < WIN_HI)
    emit("           The free list is EMPTY after init (str 0,[rec+0x87C] @0x4005BE38), so the first AllocNode takes the grow path; later calls")
    emit("           pop directly.  Either way the pop is followed by C4 unless the grow function fails (allocation failure: RUNTIME).")
    check("init stores +0x87C = r5 = 0 (mov r5,#0 @0x4005BE1C)", W(0x4005BE1C) == 0xE3A05000 and W(0x4005BE38) == 0xE584587C)
    check("init stores +0x894 grow fn = 0x4005B72C, +0x88C hook = 0x4005B8E4", W(lit_addr(0x4005BE4C)) == 0x4005B72C and W(lit_addr(0x4005BE34)) == 0x4005B8E4 and W(0x4005BE54) == 0xE5843894)


def sec_armed() -> None:
    emit("A1 DIRECT  installer: FUN_4005BC7C stores the hook (0x4005B8E4) at [0x40E4E8A0+0x88C] @0x4005BE3C:")
    emit("           " + wl(0x4005BE34, 4))
    lit_is(0x4005BE34, 0x4005B8E4)
    check("FUN_4005BC7C sole direct caller = posix_initialization @0x4002FEE4; no data refs",
          callers(0x4005BC7C) == [0x4002FEE4] and raw_refs(0x4005BC7C) == [], str([hex(x) for x in callers(0x4005BC7C)]))
    emit("A2 DIRECT  posix_initialization 0x4002FE88 is once-guarded: ldr [0x40E4CB38+0xA4]; cmp #1; beq out; str #1 @0x4002FEA8.")
    emit("           posix_mount calls it first (0x4002FC78) and, after boot, takes the beq (0x4002FF70):")
    emit("           " + wl(0x4002FE8C, 4) + " | " + wl(0x4002FEA0, 3))
    guard_stores = []
    for u in lit_users(0x40E4CB38):
        for b in range(u + 4, u + 4 * 33, 4):
            x = W(b)
            if (x & 0x0F000FFF) == 0x050000A4 and not (x & 0x00100000):
                guard_stores.append(b)
    check("only store to [0x40E4CB38+0xA4] (literal-load scan, 32 words) is 0x4002FEA8 (value 1)", sorted(set(guard_stores)) == [0x4002FEA8], str([hex(x) for x in guard_stores]))
    emit("A3 DIRECT (scoped)  not re-installed: whole-slice census of every 'str/strb rX,[rY,#0x88C]' (any base register):")
    sts = [BASE + 4 * i for i, w in enumerate(WORDS)
           if (w >> 28) != 0xF and (w & 0x0C000000) == 0x04000000 and (w & 0xFFF) == 0x88C and (w & 0x02000000) == 0 and not (w & 0x00100000)]
    for a in sts:
        emit("           %08X %s" % (a, text(a)))
    want = [0x400022DC, 0x4005BE3C, 0x400A096C, 0x400AC0D0, 0x400AC11C, 0x400D41E8, 0x401E7BEC, 0x4020ED20, 0x403D8D2C,
            0x4045B474, 0x4048CEB4, 0x4049DD4C, 0x406213BC, 0x407AA45C, 0x407AAE08, 0x4095AB74, 0x40A692E8]
    check("17 store sites with immediate offset 0x88C in the slice", sts == want, str([hex(x) for x in sts]))

    def base_lits(s: int) -> list[int]:
        out = []
        for a in range(s - 160, s, 4):
            if is_ldr_lit(a):
                out.append(W(lit_addr(a)))
        return out

    vfs_like = [s for s in sts if any(0x40E4E8A0 <= v < 0x40E4F300 for v in base_lits(s))]
    check("only 0x4005BE3C has the VFS object (0x40E4E8A0..0x40E4F300) among its 40 preceding pool loads", vfs_like == [0x4005BE3C], str([hex(x) for x in vfs_like]))
    emit("           Of the other 16: 0x400A096C/0x400AC0D0/0x400AC11C are strb to 0x1000xxxx registers; 0x400D41E8 and 0x407AA45C use a")
    emit("           base that is a different object (0x40E6A254 / a caller-supplied struct whose memset size is 0x88C, 0x407AA3B4);")
    emit("           the rest load unrelated bases.  This is a pattern scan: memset/memcpy over the object or computed addresses are")
    emit("           blind spots (T-216 constant-address census and T-222 V1 agree).")
    check("0x407AA3B4 memsets its own object of size 0x88C (movw r2,#0x88C @0x407AA3B8)", W(0x407AA3B8) == 0xE300288C)


def sec_card_in() -> None:
    emit("K1 DIRECT  Card-IN arm: switch on gsUI.uwMode (movw r4,#0x1008 -> ldrh -> sub #0x8000 -> cmp #8 -> ldrls pc) at 0x404D6A00..;")
    emit("           entries reach MountStoreMemory(1) at 0x404D6A68 (mode 0x8000 arm 0x404D6A58) and 0x404D6ACC (arm 0x404D6AB0):")
    emit("           " + wl(0x404D6A1C, 4) + " | " + wl(0x404D6A64, 2) + " | " + wl(0x404D6AB4, 1) + " | " + wl(0x404D6ACC, 1))
    br_target(0x404D6A68, 0x405365FC)
    br_target(0x404D6ACC, 0x405365FC)
    check("jump-table entries for modes 0x8000 / 0x8001 are 0x404D6A58 / 0x404D6AB0", (W(0x404D6A2C), W(0x404D6A30)) == (0x404D6A58, 0x404D6AB0))
    emit("K2 DIRECT  MountStoreMemory 0x405365FC(r0=1): card present (bit5 == 0) -> MountMedia(2) @0x40536684; r0 == 0 -> MountMedia(1) @0x40536698:")
    emit("           " + wl(0x40536664, 5) + " | " + wl(0x40536680, 2) + " | " + wl(0x40536690, 4))
    br_target(0x40536684, 0x40535FBC)
    br_target(0x40536698, 0x40535FBC)
    check("MountStoreMemory has 26 direct callers (includes 0x404E8AA4, the USB-attach path of T-222 §2)", len(callers(0x405365FC)) == 26 and 0x404E8AA4 in callers(0x405365FC))
    emit("           Same MountMedia(2) -> M1..C4 chain as op 0x1025.  Trigger = a physical card-insert event while USB is up (not a PTP")
    emit("           command), so it is a SECOND, weaker trigger.  USB re-attach (0x404E8AA4 -> MountStoreMemory) re-enters the same edge.")


def summary() -> list[str]:
    return [
        "VFS hook 0x40E4F12C (k=0) -- chain from a USB-PTP command to the consumer blx 0x4005C6EC:",
        "  T1..T4  op 0x1025 (P1=1) -> DisMount(1), MountMedia(1), MountMedia(2)          DIRECT / INDIRECT TARGET RESOLVED (activation gate = T-214)",
        "  M1..M3  MountMedia -> 0x400C671C -> [SD driver +0x3C] = 0x4004B9DC             DIRECT + DATA FLOW (drive map / driver struct)",
        "  S1..S3  0x4004B9DC -> vfsUnmount(2) ; vfsMount(2, 0)                           DIRECT; gates [+0x58], 0x4002DE04 = DATA FLOW",
        "  V1..V3  vfs table dev 2 = \"D:\" -> posix_umount / posix_mount                   DIRECT",
        "  U1..U5  FS desc +0x68 -> FreeResource clears slot -> fresh zeroed record       INDIRECT TARGET RESOLVED + DATA FLOW",
        "  P1..P4  FindFsByName(0) -> FAT/exFAT +0x5C -> AllocResource -> AllocNode(k=0)  INDIRECT TARGET RESOLVED + DIRECT",
        "  C4      AllocNode: free list (grow if empty) -> blx [0x40E4E8A0+0x88C]         DIRECT",
        "  A1..A3  armed once per boot, never re-installed (scoped census)                DIRECT (scoped)",
        "  K1..K2  second trigger: Card-IN event -> MountStoreMemory(1) -> MountMedia(2)  DIRECT (physical event)",
        "RESULT: PASS (static chain complete, every edge pinned) with runtime-only gates: F79 activation file, card present,",
        "        card FS parses (partition/boot sector), MSDC lun flag clear, unmount reached FreeResource, grow/alloc succeeds,",
        "        card init succeeds on the flagged DisMount branch.  None of these is graded PASS.",
    ]


def main() -> int:
    only_check = "--check" in sys.argv[1:]
    sections = []
    run_pins()
    for title, fn in (("trigger: USB-PTP op 0x1025", sec_trigger),
                      ("MountMedia -> disk mount direct -> driver +0x3C", sec_mount_path),
                      ("SD +0x3C 0x4004B9DC and DisMount", sec_sd_mount),
                      ("vfs layer (mount table, vfsUnmount/vfsMount)", sec_vfs),
                      ("unmount: FS +0x68 -> FreeResource", sec_umount),
                      ("mount: posix_mount -> FS +0x5C -> AllocResource/AllocNode", sec_mount),
                      ("consumer C4 in AllocNode", sec_c4),
                      ("armed once, not re-installed", sec_armed),
                      ("second trigger: Card-IN arm", sec_card_in)):
        OUT.clear()
        fn()
        sections.append((title, list(OUT)))
    check("slice size/hash pinned", SL.size == SLICE_SIZE and SL.sha256 == SLICE_SHA)
    check("provisional address model: VA = 0x40000000 + file offset, slice end 0x%08X" % END, END == 0x40E38400)
    if not only_check:
        print("T-223 VFS hook reach (0x40E4F12C): USB-PTP trigger -> AllocNode C4 -- %s" % SL.path)
        print("slice SHA-256 %s, size %d" % (SL.sha256, SL.size))
        for title, lines in sections:
            print("\n== %s " % title + "=" * max(0, 70 - len(title)))
            print("\n".join(lines))
        print("\n== summary " + "=" * 62)
        print("\n".join(summary()))
        print("\n== self-checks " + "=" * 58)
    npass = sum(1 for _, ok, _ in CHECKS if ok)
    for name, ok, detail in CHECKS:
        if only_check or not ok:
            print("%s  %s%s" % ("PASS" if ok else "FAIL", name, ("  [" + detail + "]") if (detail and not ok) else ""))
    print("%d PASS, %d FAIL" % (npass, len(CHECKS) - npass))
    return 0 if npass == len(CHECKS) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except xhalf.ArtifactError as exc:
        print("SLICE ERROR: %s" % exc, file=sys.stderr)
        sys.exit(2)
