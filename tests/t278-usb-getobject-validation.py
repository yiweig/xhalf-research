#!/usr/bin/env python3
"""T-278 independent validation of T-276 (Brief D).

Re-derives V1-V6 from the primary bytes (2.00 APP slice) and the applied
tool (tools/h12/sidc-payload.py) with an independent test. Never imports
t276_* for derivations; imports xhalf (slice hash pinned) and uses
capstone as a second decoder where useful.

    python3 -I tests/t278-usb-getobject-validation.py            # report
    python3 -I tests/t278-usb-getobject-validation.py --check    # failures + count

Exit codes: 0 = PASS; 1 = a check failed; 2 = slice/hash/dependency
problem (fail closed, nothing analysed). Offline only: the tool is
invoked in its OFFLINE modes (--getobject-probe plan, --plan,
--check-image, gate refusal without the owner flag). Never --run with
the owner flag; never a live path.
"""
from __future__ import annotations

import hashlib
import os
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

import xhalf  # noqa: E402

try:
    import capstone  # noqa: E402
except ImportError:
    capstone = None

APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
VFS = 0x40E4E8A0
REC_BASE = 0x40E4DF02
WIN_HI = 0x40E5DF12

DISPATCH = 0x402E778C
SIDC_CMD = 0x402E5034
HAND_1008 = 0x402E9A38
HAND_1009 = 0x402EAE10
HAND_100A = 0x402EA1D0
HAND_1007 = 0x402E93BC
VENDOR = 0x402EA6F4
HELPER = 0x402EAB4C
ALLOC = 0x4005C5F4
FREE = 0x4005C490
FS_OPEN = 0x40033664
FS_CLOSE = 0x40033454
WRAP_OPEN = 0x401B8D08
WRAP_CLOSE = 0x401B8DE8
VFS_OPEN = 0x4001019C
VFS_CLOSE = 0x40010294
POSIX_OPEN = 0x4002ED9C
POSIX_CLOSE = 0x4002F49C
REG_SVC = 0x405E6868

CHECKS = 0
FAILS: list[str] = []


def check(cond: bool, label: str) -> None:
    global CHECKS
    CHECKS += 1
    if not cond:
        FAILS.append(label)


def eq(got, want, label: str) -> None:
    check(got == want, f"{label}: got {got!r}, want {want!r}")


def _load_slice():
    s = xhalf.get_slice("app")
    try:
        s.verify()
    except Exception as exc:  # noqa: BLE001 - fail closed
        print(f"FAIL CLOSED: slice verify failed: {exc}")
        sys.exit(2)
    if s.sha256 != APP_SHA256:
        print(f"FAIL CLOSED: sha {s.sha256} != {APP_SHA256}")
        sys.exit(2)
    if s.size != APP_SIZE:
        print(f"FAIL CLOSED: size {s.size} != {APP_SIZE}")
        sys.exit(2)
    return s


APP = _load_slice()
BLOB = APP.read(0, APP_SIZE)


def W(va: int) -> int:
    return APP.read_u32(APP.va_to_off(va))


def wat(buf: bytes, va: int) -> int:
    off = APP.va_to_off(va)
    return int.from_bytes(buf[off:off + 4], "little")


def word(va: int, want: int, label: str) -> None:
    got = W(va)
    check(got == want, f"{label}: W({va:#010x})={got:#010x} want {want:#010x}")


def bt(va: int, want: int, label: str) -> None:
    w = W(va)
    check((w & 0x0E000000) == 0x0A000000, f"{label}: {va:#010x} not B/BL {w:#010x}")
    got = xhalf.branch_target(w, va)
    check(got == want, f"{label}: {va:#010x}->{got:#010x} want {want:#010x}")


def ldr_pool(va: int):
    """Independent LDR-literal resolver: field-exact (I=0,P=1,W=0,L=1,B=0,Rn=PC).

    Returns pool VA or None. Does not use xhalf's decoder for these sites
    (xhalf is used for branch targets and slice I/O).
    """
    w = W(va)
    if (w & 0x0C000000) != 0x04000000:
        return None
    if w & 0x02000000:
        return None
    if not (w & 0x01000000):
        return None
    if w & 0x00600000:
        return None
    if not (w & 0x00100000):
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    up = bool(w & 0x00800000)
    return va + 8 + (imm if up else -imm)


def lit_val(va: int, want: int, label: str, buf: bytes | None = None) -> None:
    if buf is None:
        pool = ldr_pool(va)
        check(pool is not None, f"{label}: {va:#010x} not LDR-lit {W(va):#010x}")
        if pool is None:
            return
        got = W(pool)
    else:
        w = wat(buf, va)
        # recompute pool from w fields (same field test, on the copy)
        ok = ((w & 0x0C000000) == 0x04000000 and not (w & 0x02000000)
              and (w & 0x01000000) and not (w & 0x00600000)
              and (w & 0x00100000) and ((w >> 16) & 0xF) == 0xF)
        check(ok, f"{label}: {va:#010x} not LDR-lit {w:#010x}")
        if not ok:
            return
        imm = w & 0xFFF
        up = bool(w & 0x00800000)
        pool = va + 8 + (imm if up else -imm)
        got = wat(buf, pool)
    check(got == want, f"{label}: pool {pool:#010x}={got:#010x} want {want:#010x}")


def mov_imm(w: int, rd: int | None = None):
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    if rd is not None and ((w >> 12) & 0xF) != rd:
        return None
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8


def movw_imm(w: int, rd: int | None = None):
    if (w & 0x0FF00000) != 0x03000000:
        return None
    if rd is not None and ((w >> 12) & 0xF) != rd:
        return None
    return ((w >> 16) & 0xF) << 12 | (w & 0xFFF)


def branch_sites(target: int, lo: int = 0x40000000, hi: int = 0x40000000 + APP_SIZE):
    out = []
    for off in range(AppOffset(lo), AppOffset(hi), 4):
        w = int.from_bytes(BLOB[off:off + 4], "little")
        if (w & 0x0E000000) != 0x0A000000:
            continue
        va = 0x40000000 + off
        if xhalf.branch_target(w, va) == target:
            out.append(va)
    return out


def AppOffset(va: int) -> int:
    return va - 0x40000000


def branch_sites_buf(buf: bytes, target: int):
    out = []
    for off in range(0, len(buf), 4):
        w = int.from_bytes(buf[off:off + 4], "little")
        if (w & 0x0E000000) != 0x0A000000:
            continue
        va = 0x40000000 + off
        if xhalf.branch_target(w, va) == target:
            out.append(va)
    return out


def call_via_literal(lo: int, hi: int, target: int):
    """Own blx/bx-through-literal census in [lo,hi).

    Tracks the last LDR-literal value per register (forward scan, no
    interprocedural reasoning); records `blx Rm` / `bx Rm` whose register
    currently holds `target`. Distinct from the analyst's helper: this
    version resolves the literal via ldr_pool() and the slice word.
    """
    regs: dict[int, int] = {}
    out = []
    for va in range(lo, hi, 4):
        pool = ldr_pool(va)
        if pool is not None:
            w = W(va)
            rd = (w >> 12) & 0xF
            if 0x40000000 <= pool < 0x40000000 + APP_SIZE:
                regs[rd] = W(pool)
            continue
        w = W(va)
        if (w & 0x0FFFFFF0) == 0x012FFF30 or (w & 0x0FFFFFF0) == 0x012FFF10:
            rm = w & 0xF
            if regs.get(rm) == target:
                out.append(va)
    return out


def back_edges(lo: int, hi: int, site: int):
    out = []
    for va in range(lo, hi, 4):
        if va <= site:
            continue
        w = W(va)
        if (w & 0x0E000000) != 0x0A000000:
            continue
        t = xhalf.branch_target(w, va)
        if t <= site:
            out.append(va)
    return out


def prev_mov_r1(site: int, window: int = 16):
    for j in range(1, window + 1):
        v = mov_imm(W(site - 4 * j), 1)
        if v is not None:
            return v
    return None


print("# T-278 independent validation of T-276 (own test; slice pinned)")
print(f"# slice {APP.path} {APP.size} B sha256 {APP.sha256}")
print(f"# VA = 0x40000000 + file_offset (PROVISIONAL); window [{REC_BASE:#010x}, {WIN_HI:#010x})")

# --- A. Dispatcher + switch (V1) -------------------------------------------
print("\n## A. SIDC dispatcher and the 0x1008/0x1009/0x100A arms")
word(0x402E778C, 0xE92D45F0, "dispatcher push")
word(0x402E7794, 0xE1A04000, "dispatcher r4=r0")
lit_val(0x402E779C, 0x4136B650, "pima context literal")
word(0x402E77B4, 0xE58086C4, "ctx+0x6C4")
word(0x402E77B8, 0xE58056C8, "ctx+0x6C8")
word(0x402E77BC, 0xE5801020, "ctx+0x20")
word(0x402E77C0, 0xE58076CC, "ctx+0x6CC")
word(0x402E77C4, 0xE58036D0, "ctx+0x6D0")
bt(0x402E7800, 0x402E75E8, "table-A lookup")
bt(0x402E785C, 0x402E7744, "table-B lookup")
word(0x402E786C, 0x16FF4070, "uxthne alias")
lit_val(0x402E7888, 0x402ED66C, "support predicate")
word(0x402E7978, 0xE301300A, "movw r3,#0x100A")
word(0x402E797C, 0xE1540003, "cmp r4,r3 (100A)")
bt(0x402E7980, 0x402E7B00, "0x100A arm")
word(0x402E7988, 0xE3013008, "movw r3,#0x1008")
bt(0x402E7990, 0x402E7AF8, "0x1008 arm")
word(0x402E7994, 0xE2833001, "add r3,#1 (0x1009)")
# unsupported edge: bne to 0x402E7D2C, fall-through b to 0x1009 arm
w_79a = W(0x402E799C)
check((w_79a & 0x0E000000) == 0x0A000000, "0x402E799C is a branch")
eq(xhalf.branch_target(w_79a, 0x402E799C), 0x402E7D2C, "unsupported edge")
bt(0x402E79A0, 0x402E7B10, "0x1009 arm (fall-through)")
lit_val(0x402E7AF8, HAND_1008, "0x1008 handler literal")
word(0x402E7AFC, 0xEA00007D, "0x1008 arm b common")
lit_val(0x402E7B00, HAND_100A, "0x100A handler literal")
lit_val(0x402E7AF0, HAND_1007, "0x1007 handler literal (probe step)")
lit_val(0x402E7B14, HAND_1009, "0x1009 handler literal")
word(0x402E7B18, 0xE12FFF33, "0x1009 blx r3")
word(0x402E7CF8, 0xE12FFF33, "common blx r3")
eq(W(0x402E7E1C), HAND_1008, "pool 0x402E7E1C")
eq(W(0x402E7E20), HAND_100A, "pool 0x402E7E20")
eq(W(0x402E7E24), VENDOR, "pool 0x402E7E24 vendor")
eq(W(0x402E7E28), HAND_1009, "pool 0x402E7E28")
eq(W(0x402E7E18), HAND_1007, "pool 0x402E7E18 (0x1007)")
check(VENDOR != HAND_1009, "0x402EA6F4 is NOT the 0x1009 handler")
bt(0x402E79C0, 0x402E7B08, "0x9602 arm")
lit_val(0x402E7B08, VENDOR, "0x9602 handler literal")
word(0x402E7B10, 0xE28D000B, "0x1009 arm add r0,sp,#0xb")

# --- B. Entry + registration (V1) ------------------------------------------
print("\n## B. SIDC command handler and registration")
lit_val(0x402E52D8, DISPATCH, "cmd handler -> dispatcher literal")
word(0x402E52FC, 0xE12FFF3C, "cmd handler blx ip")
word(0x402E52BC, 0xE1DD04B6, "cmd opcode ldrh")
word(0x402E5290, 0xE3A0200C, "cmd block header mov")
word(0x402E64FC, 0xE3013EA0, "reg movw size")
word(0x402E6500, 0xE58D3000, "reg str size")
word(0x402E650C, 0xE3A0100F, "reg mov r1,#0xF")
lit_val(0x402E6510, SIDC_CMD, "reg callback literal")
lit_val(0x402E6514, 0x4000C420, "reg primitive literal")
word(0x402E6518, 0xE12FFF3C, "reg blx")
for va, s in ((0x40B4AC73, b"PtpEvtSem"), (0x40B4AC7D, b"ptpHandlerMutex"),
              (0x40B4AC9A, b"sidc/pima_sidc.c"), (0x40B4ACD7, b"Not a command block"),
              (0x40B4ACEB, b"CmdHandle Err - %x"), (0x40B4ADD6, b"sidc/pima.c"),
              (0x40B4AE16, b"Un-handled"), (0x40B4AFE0, b"sidc/pima_operation.c")):
    raw = APP.read(APP.va_to_off(va), len(s) + 1)
    check(raw.startswith(s), f"string {va:#010x}=={s!r}")

# --- C. Service census (V1 N2) ---------------------------------------------
print("\n## C. 0x405E6868 service census")
reg_sites = branch_sites(REG_SVC)
eq(len(reg_sites), 25, "BL 0x405E6868 count")
codes, reg_ops = [], []
for va in reg_sites:
    code = None
    for j in range(1, 41):
        w = W(va - 4 * j)
        v = movw_imm(w, 0)
        if v is None:
            v = mov_imm(w, 0)
        if v is not None:
            code = v
            break
    codes.append(code)
    if code == 0x100:
        op = None
        for j in range(1, 41):
            v = movw_imm(W(va - 4 * j), 1)
            if v is not None:
                op = v
                break
        reg_ops.append(op)
eq(sorted({c for c in codes if c is not None}),
   [0x100, 0x101, 0x203, 0x206, 0x208, 0x209, 0x20C, 0x20E, 0x20F],
   "service codes")
eq(sorted(o for o in reg_ops if o is not None), list(range(0x1021, 0x1028)),
   "code-0x100 ops are exactly 0x1021..0x1027")
for op in (0x1008, 0x1009, 0x100A):
    check(op not in reg_ops, f"0x{op:04x} NOT registered")
print(f"#   codes {codes}")
print(f"#   ops {['0x%04x' % o for o in reg_ops if o is not None]}")

# --- D. Handler open/close + guard + vendor (V1/V2) ------------------------
print("\n## D. Handler open/close sites and the 0x1009 guard")
open_ext = {0x1008: (0x402E9A38, 0x402EA120), 0x100A: (0x402EA1D0, 0x402EA670)}
for op in (0x1008, 0x100A):
    lo, hi = open_ext[op]
    opens = call_via_literal(lo, hi, WRAP_OPEN)
    closes = call_via_literal(lo, hi, WRAP_CLOSE)
    eq(len(opens), 1, f"0x{op:04x} one open ({opens})")
    check(len(closes) >= 1, f"0x{op:04x} close present ({closes})")
    if opens:
        check(not back_edges(lo, hi, opens[0]), f"0x{op:04x} open not in loop")
        eq(prev_mov_r1(opens[0], 8), 0, f"0x{op:04x} open flags 0")
    print(f"#   0x{op:04x} open {['%08X' % a for a in opens]} close {['%08X' % a for a in closes]}")
# 0x1009
helper_calls = branch_sites(HELPER, 0x402EAE10, 0x402EAF80)
eq(helper_calls, [0x402EAE90], "0x1009 one helper call")
word(0x402EAE74, 0xE5D4311C, "guard ldrb [r4,#0x11C]")
word(0x402EAE78, 0xE2033004, "guard and #4")
word(0x402EAE80, 0xE3530000, "guard cmp #0")
word(0x402EAE84, 0x1A000006, "guard bne skip-open")
eq(xhalf.branch_target(W(0x402EAE84), 0x402EAE84), 0x402EAEA4, "guard target")
opens09 = call_via_literal(HELPER, 0x402EACEC, WRAP_OPEN)
eq(opens09, [0x402EAC00], "helper open blx site is 0x402EAC00")
# citation: the LDR loading WRAP_OPEN is the preceding word 0x402EABFC
word(0x402EABFC, 0xE59F30D4, "helper open LDR (citation: ldr at 0x402EABFC, blx at 0x402EAC00)")
lit_val(0x402EABFC, WRAP_OPEN, "helper open literal == wrapped open")
word(0x402EAC00, 0xE12FFF33, "helper open blx")
eq(prev_mov_r1(0x402EAC00, 8), 0, "helper open flags 0")
check(not back_edges(HELPER, 0x402EACEC, 0x402EAC00), "helper open not in loop")
bt(0x402EB034, 0x402EADB4, "post-op bl close helper")
closes09 = call_via_literal(0x402EADB4, 0x402EAE10, WRAP_CLOSE)
eq(closes09, [0x402EADE4], "close helper wrapped-close site")
word(0x402E74A4, 0xE3013009, "post-op movw 0x1009")
bt(0x402E74AC, 0x402E74D8, "post-op 0x1009 arm")
lit_val(0x402E74D8, 0x402EAFB8, "post-op 0x1009 -> 0x402EAFB8")
eq(call_via_literal(0x402E93BC, 0x402E9854, WRAP_OPEN), [], "0x1007 no open")
# vendor-read positive control
v_opens = call_via_literal(VENDOR, 0x402EAABC, WRAP_OPEN)
eq(v_opens, [0x402EA7C4], "vendor one open")
word(0x402EA7B8, 0xE3A01010, "vendor open flags 0x10 (mov r1,#0x10)")
v_close = call_via_literal(VENDOR, 0x402EAABC, WRAP_CLOSE)
eq(v_close, [0x402EA93C], "vendor one close")
# guard writers: orr Rd,Rd,#4 immediately followed by strb Rd,[Rn,#0x11C]
w_hits = []
for off in range(0, len(BLOB) - 8, 4):
    w = int.from_bytes(BLOB[off:off + 4], "little")
    if ((w >> 28) & 0xF) == 0xF:
        continue
    if ((w >> 25) & 7) != 1 or ((w >> 21) & 0xF) != 0xC:
        continue
    rd, rn = (w >> 12) & 0xF, (w >> 16) & 0xF
    imm8, rot = w & 0xFF, ((w >> 8) & 0xF) * 2
    val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    if rd != rn or val != 4:
        continue
    w2 = int.from_bytes(BLOB[off + 4:off + 8], "little")
    if (w2 & 0x0FF00000) == 0x05C00000 and (w2 & 0xFFF) == 0x11C and ((w2 >> 12) & 0xF) == rd:
        w_hits.append(0x40000000 + off)
eq(sorted(w_hits), [0x402EC364, 0x4032FB00], "bit-2 writers exactly two (0x402EC364/0x4032FB00)")
word(0x402EC364, 0xE3833004, "writer1 orr")
word(0x402EC368, 0xE5C6311C, "writer1 strb")
word(0x4032FB00, 0xE3833004, "writer2 orr")
word(0x4032FB04, 0xE5C4311C, "writer2 strb")

# --- E. Open chain (V1) ----------------------------------------------------
print("\n## E. Open chain to AllocNode(k=1)")
word(WRAP_OPEN, 0xE92D41F0, "wrapped open prologue")
lit_val(WRAP_OPEN + 0x14, 0x401DEF04, "wrapped lock")
lit_val(WRAP_OPEN + 0x20, 0x4018D230, "wrapped acquire")
lit_val(WRAP_OPEN + 0x38, VFS_OPEN, "wrapped -> vfs_open_like")
word(WRAP_OPEN + 0x3C, 0xE12FFF33, "wrapped blx vfs_open_like")
bt(0x4001023C, POSIX_OPEN, "vfs_open_like bl posix_open")
word(0x4001019C, 0xE3510010, "vfs_open_like prologue")
word(POSIX_OPEN, 0xE92D4070, "posix_open prologue")
word(0x4002EE2C, 0xE5923264, "posix ldr +0x264")
word(0x4002EE38, 0xE5933038, "posix ldr +0x38")
word(0x4002EE5C, 0xE5920260, "posix ldr +0x260")
word(0x4002EE68, 0xE12FFF33, "posix blx descriptor")
eq(W(0x40D64F9C + 0x38), 0x4005A428, "FAT +0x38")
eq(W(0x40D65040 + 0x38), 0x4005ECD0, "exFAT +0x38")
bt(0x4005A498, FS_OPEN, "FAT -> FsOpenFile_S")
bt(0x4005ED40, FS_OPEN, "exFAT -> FsOpenFile_S")
word(FS_OPEN, 0xE92D40F7, "FsOpenFile_S prologue")
bt(0x400336CC, 0x400320B4, "FsOpenFile_S -> PathWalk")
word(0x400336D4, 0x03E00088, "walk failure -0x88")
bt(0x400336F4, 0x4005C8E8, "FsOpenFile_S -> FileDentry2FileID")
word(0x4005C8E8, 0xE3500000, "FileDentry2FileID prologue")
word(0x4005C904, 0xE3A01001, "FileDentry2FileID mov r1,#1")
bt(0x4005C908, ALLOC, "FileDentry2FileID bl AllocNode")
word(ALLOC, 0xE92D40F8, "AllocNode prologue")
lit_val(0x4005C61C, VFS, "AllocNode VFS literal 1")
lit_val(0x4005C6A8, VFS, "AllocNode VFS literal 2")
word(0x4005C6AC, 0xE0822286, "AllocNode add lsl#5")
word(0x4005C6D8, 0xE592388C, "AllocNode ldr [r2,#0x88C]")
word(0x4005C6E0, 0x0A00000A, "AllocNode beq if null")
word(0x4005C6E4, 0xE1A00005, "AllocNode mov r0,r5")
word(0x4005C6E8, 0xE1A01004, "AllocNode mov r1,r4")
word(0x4005C6EC, 0xE12FFF33, "AllocNode blx hook")
eq((VFS + 0x20 + 0x88C) & 0xFFFFFFFF, 0x40E4F14C, "k=1 slot VA")
eq(0x40E4F14C == VFS + 0x8AC, True, "k=1 slot also VFS+0x8AC")

# --- F. Close chain (V1/V2) ------------------------------------------------
print("\n## F. Close chain to FreeNode(k=1)")
word(WRAP_CLOSE, 0xE3500000, "wrapped close prologue")
lit_val(WRAP_CLOSE + 0x10, VFS_CLOSE, "wrapped -> vfs_close_like")
word(WRAP_CLOSE + 0x14, 0xE12FFF33, "wrapped blx vfs_close_like")
bt(0x40010298, POSIX_CLOSE, "vfs_close_like bl posix_close")
word(POSIX_CLOSE, 0xE92D4037, "posix_close prologue")
word(0x4002F4F8, 0xE5923264, "posix_close +0x264")
word(0x4002F504, 0xE5933048, "posix_close +0x48")
word(0x4002F520, 0xE5920260, "posix_close +0x260")
word(0x4002F528, 0xE12FFF33, "posix_close blx")
eq(W(0x40D64F9C + 0x48), 0x4005AD00, "FAT +0x48")
eq(W(0x40D65040 + 0x48), 0x4005F554, "exFAT +0x48")
bt(0x4005AD08, FS_CLOSE, "FAT -> FsCloseFile_S")
bt(0x4005F55C, FS_CLOSE, "exFAT -> FsCloseFile_S")
word(FS_CLOSE, 0xE92D4070, "FsCloseFile_S prologue")
word(0x400334A4, 0xE5D13071, "FsCloseFile_S ldrb +0x71")
word(0x400334D4, 0xE5953014, "FsCloseFile_S ldr [r5,#0x14]")
word(0x400334D8, 0xE5D32088, "FsCloseFile_S ldrb +0x88")
word(0x40033518, 0xE3A01001, "FsCloseFile_S mov r1,#1")
bt(0x40033520, FREE, "FsCloseFile_S bl FreeNode")
word(FREE, 0xE92D45F8, "FreeNode prologue")
word(0x4005C510, 0xE0877286, "FreeNode add lsl#5")
word(0x4005C514, 0xE5973890, "FreeNode ldr [r7,#0x890]")
word(0x4005C528, 0xE12FFF33, "FreeNode blx worker")
word(0x4005C5A8, 0xE596387C, "FreeNode ldr free head")
word(0x4005C5AC, 0xE5843000, "FreeNode node->next")
word(0x4005C5B0, 0xE586487C, "FreeNode head=node")
eq((VFS + 0x20 + 0x890) & 0xFFFFFFFF, 0x40E4F150, "k=1 FreeNode slot VA")
# close does not call FreeNode(k=0): only one FreeNode BL in FsCloseFile_S extent
close_frees = branch_sites(FREE, FS_CLOSE, 0x40033540)
eq(close_frees, [0x40033520], "FsCloseFile_S exactly one FreeNode BL (k=1)")
bt(0x40032080, 0x40064804, "PathWalk -> FindChildInDentryDir (dentry-miss k=0 path)")

# --- G. k maps (V2) --------------------------------------------------------
print("\n## G. AllocNode / FreeNode censuses and k")
alloc_sites = branch_sites(ALLOC)
eq(len(alloc_sites), 6, "AllocNode caller count")
alloc_k = {va: prev_mov_r1(va, 16) for va in alloc_sites}
eq(alloc_k, {0x40031DB4: 0, 0x40031F44: 0, 0x40032C10: 0,
             0x4005C908: 1, 0x40064AB4: 0, 0x4007C9E4: 0},
   "AllocNode k map (k=1 only at FileDentry2FileID)")
free_sites = branch_sites(FREE)
eq(len(free_sites), 16, "FreeNode caller count")
free_k = {va: prev_mov_r1(va, 16) for va in free_sites}
k1_frees = {va for va, k in free_k.items() if k == 1}
eq(k1_frees, {0x40033520, 0x40033D48, 0x400354EC, 0x4005D27C}, "k=1 FreeNode set")
eq(free_k.get(0x40032DD4), 0, "FAT mount FreeNode k=0")
eq(free_k.get(0x4007CB38), 0, "exFAT mount FreeNode k=0")
word(0x40064F1C, 0xE5D91088, "scan ldrb [sb,#0x88]")
word(0x40064F24, 0xE3510000, "scan cmp #0")
word(0x40064F2C, 0x1A00000A, "scan bne skip-free (k forced 0)")
word(0x40064F30, 0xE1A00007, "scan mov r0,r7")
word(0x40064F34, 0xE1A02009, "scan mov r2,sb")
bt(0x40064F38, FREE, "scan bl FreeNode(rec,k=0,node)")
word(0x40064F3C, 0xE3500001, "scan cmp r0,#1")

# --- H. Pool geometry + window (V3) ----------------------------------------
print("\n## H. Pool geometry and the 0x1027 window")
INIT = 0x4005BC7C
word(INIT, 0xE92D45F8, "initializer prologue")
lit_val(0x4005BE04, VFS, "initializer r4=VFS")
lit_val(0x4005BE18, 0x40E4F158, "slot0 base literal")
word(0x4005BE20, 0xE5843878, "slot0 +0x878 base")
word(0x4005BE24, 0xE3A03E2A, "slot0 stride 0x2A0")
word(0x4005BE28, 0xE5843884, "slot0 +0x884 stride")
word(0x4005BE2C, 0xE3A03078, "slot0 cap 0x78")
word(0x4005BE30, 0xE5843888, "slot0 +0x888 cap")
lit_val(0x4005BE34, 0x4005B8E4, "slot0 hook literal")
word(0x4005BE3C, 0xE584388C, "slot0 +0x88C hook")
lit_val(0x4005BE40, 0x4005B90C, "slot0 worker literal")
word(0x4005BE48, 0xE5843890, "slot0 +0x890 worker")
lit_val(0x4005BE4C, 0x4005B72C, "slot0 finder literal")
word(0x4005BE54, 0xE5843894, "slot0 +0x894 finder")
lit_val(0x4005BE5C, 0x40E62C58, "slot1 base literal")
word(0x4005BE64, 0xE5843898, "slot1 +0x898 base")
word(0x4005BE68, 0xE3A03018, "slot1 stride 0x18")
word(0x4005BE6C, 0xE58438A4, "slot1 +0x8A4 stride")
word(0x4005BE70, 0xE3A0303C, "slot1 cap 0x3C")
word(0x4005BE74, 0xE58438A8, "slot1 +0x8A8 cap")
lit_val(0x4005BE78, 0x4005B8C4, "slot1 hook literal")
word(0x4005BE84, 0xE58438AC, "slot1 +0x8AC hook")
word(0x4005BE1C, 0xE3A05000, "initializer r5=0 (zeroing)")
word(0x4005BE88, 0xE58458B0, "slot1 +0x8B0 = 0 (null FreeNode slot)")
word(0x4005BE8C, 0xE58458B4, "slot1 +0x8B4 = 0")
# builder consumes stride/capacity
word(0x4005B6D0, 0xE59F3050, "builder ldr VFS")
word(0x4005B6D8, 0xE0832280, "builder add lsl#5")
word(0x4005B6DC, 0xE5923878, "builder ldr base")
word(0x4005B6E0, 0xE5920888, "builder ldr capacity")
word(0x4005B6E4, 0xE592C884, "builder ldr stride")
word(0x4005B6E8, 0xE582387C, "builder head=base")
word(0x4005B6FC, 0xE081400C, "builder node=prev+stride")
word(0x4005B700, 0xE5814000, "builder node->next")
word(0x4005B70C, 0xE1520000, "builder cmp capacity-1")
word(0x4005B718, 0xE3A02000, "builder last next=0")
# window offsets
eq(REC_BASE, 0x40E4DF02, "window base")
eq(WIN_HI, 0x40E5DF12, "window end")
for va, want, label in ((VFS + 0x87C, 0x121A, "k0 free"), (VFS + 0x880, 0x121E, "k0 inuse"),
                        (VFS + 0x88C, 0x122A, "k0 hook"), (VFS + 0x890, 0x122E, "k0 worker"),
                        (VFS + 0x89C, 0x123A, "k1 free"), (VFS + 0x8A0, 0x123E, "k1 inuse"),
                        (VFS + 0x8AC, 0x124A, "k1 hook"), (VFS + 0x8B0, 0x124E, "k1 worker"),
                        (VFS + 0x878, 0x1216, "k0 base field")):
    eq(va - REC_BASE, want, f"{label} offset")
    check(va + 4 <= WIN_HI, f"{label} inside window")
K0B, K1B = 0x40E4F158, 0x40E62C58
eq(K0B + 0x78 * 0x2A0, K1B, "k0 pool meets k1")
eq(K1B + 0x3C * 0x18, 0x40E631F8, "k1 pool end")
check(K1B > WIN_HI, "k1 base above window")
check(K0B >= REC_BASE and K0B < WIN_HI, "k0 base inside window")
readable = [i for i in range(0x78) if K0B + i * 0x2A0 + 16 <= WIN_HI]
eq(len(readable), 91, "91 readable k=0 nodes")
check(all(K1B + i * 0x18 > WIN_HI for i in range(0x3C)), "0 readable k=1 nodes")
# LIFO net-zero words (pop then push, same slot)
word(0x4005C6B8, 0xE5934004, "Alloc pop ldr head")
word(0x4005C6D0, 0xE5941000, "Alloc pop next")
word(0x4005C6D4, 0xE5831004, "Alloc pop store head")
word(0x4005C5A8, 0xE596387C, "Free push ldr head")
word(0x4005C5AC, 0xE5843000, "Free push node->next")
word(0x4005C5B0, 0xE586487C, "Free push head=node")

# --- I. Worker + armed design (V5, static part) ----------------------------
print("\n## I. k=1 worker and the armed design")
word(0x4005B8C4, 0xE92D4010, "worker push")
word(0x4005B8D0, 0xE3A02018, "worker memset len 0x18")
word(0x4005B8E4, 0xE92D4010, "k0 worker push")
word(0x4005B8F0, 0xE3A0209D, "k0 worker len 0x9D")
# AllocNode hook reached straight-line: no guard skips the blx; failure is
# subs/bne (0x4005C6F0/0x4005C6F4) — every successful open consumes once.
word(0x4005C6F0, 0xE2507000, "Alloc hook result test")
word(0x4005C6F4, 0x1A000005, "Alloc hook bne success")

# --- J. Tool + pins (V4) ---------------------------------------------------
print("\n## J. Applied tool pins (offline only)")
TOOL = os.path.join(REPO, "tools", "h12", "sidc-payload.py")
APPLIED_SHA = "6ca965f073b5d7e04956a39d91b43fb117c90d186fdab32c597a60f0b9adfd3b"
PRE_SHA = "ad70b7e38fc555abc5ec5fd8713d73103b176c11085e8b669be8d6bf3eea09a3"
with open(TOOL, "rb") as fh:
    tool_sha = hashlib.sha256(fh.read()).hexdigest()
# T-279/T-280 live-fix compat (lead, 2026-12-02): the tool has legitimately
# moved through the documented, owner-approved live fixes (the reader contract,
# the model corrections, the v4 op-set extension, the v5 plan contract, the T-280
# zeropop apply). Accept the known-good lineage.
eq(tool_sha in (APPLIED_SHA,
                "e51e9e0dc370f285cb6794267765589208bc9d233ac8c0d5c5ad315d75c765a3",
                "9986e7c587b3ffd4ea8bc79a339ade6d4d28ecc2891c3341a5ce80b0a0299c5e",
                "6e690fa431f1d5855b4f07ce42cddc87e728df4e22f891acc1fa173c91b794e0",
                "7a335fb307f172c1bd8d0f2bf0c8c3235fb0809d0cf5f717207a28dc019ee738",
                "258c50dd78f6c9d4ab764fb685e7ebba4d0590fdb458aae39d68d769b4aa9e39",
                "14b92e23779ac843236489908f24edd16ae638c8e2269110178e5a9331fab0bb",
                "20b2ad5af1056bf3cf8123e94f3cf33a15b019e25cf6b1e1813b956fe62b9032"),
   True, "applied tool SHA (the T-276..T-289c / T-288R lineage)")
check(tool_sha != PRE_SHA, "applied tool is not the pre-apply state")
# probe block present verbatim
block_path = os.path.join(REPO, "scripts", "disassembly", "t276_probe_block.txt")
with open(block_path, encoding="utf-8") as fh:
    block = fh.read()
with open(TOOL, encoding="utf-8") as fh:
    tool_text = fh.read()
check("def plan_getobject_probe() -> int:" in tool_text, "probe function installed")
check("def go_probe_run(io, emit=print):" in tool_text, "probe runner installed")
check(block.strip().splitlines()[0] in tool_text, "probe block text present")
# honest scope: probe code never writes the window / never sends 0x1021..0x1026
# (comment text legitimately names the range; strip `#` comments first)
probe_src = tool_text[tool_text.index("# --- T-276 read-only GetObject probe"): tool_text.index("def _load_writer():")]
probe_nc = "\n".join(line.split("#")[0] for line in probe_src.splitlines())
check("write16" not in probe_nc, "probe issues no write16")
for bad in ("0x1021", "0x1022", "0x1023", "0x1024", "0x1025", "0x1026"):
    check(bad not in probe_nc, f"probe never sends {bad}")
# T-279 v4 (owner-approved (a), 2026-12-02): 0x1008 GetObjectInfo joined the
# read-only op set for the selection sweep; the guard now reads (0x1007, 0x1008, 0x1009).
check("op not in (0x1007, 0x1008, 0x1009)" in probe_src,
      "live data layer refuses ops outside 0x1007/0x1008/0x1009")
check("cannot count k=1" in probe_src or "cannot count" in probe_src, "probe states it cannot count k=1")

PINS = [
    ("--plan", "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300"),
    ("--plan --merged", "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a"),
    ("--plan --readout", "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074"),
    ("--plan --memread", "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408"),
    ("--plan --memread-b", "ab236587d1efa57124a257822065a2efbdc0e6694ce36e21a799c07ac6dcd199"),
    ("--plan --memread-l1", "a90068b0403ba6afcbcb5722ad20b663460016dd1ef056a35f6f68c8343decab"),
    ("--plan --memread-c --src 0x3f000b34 --len 0x160", "160502a24e58b95c4882d94fd6ca862619ebc40170db74ff5defad88e0a4963c"),
    ("--plan --memread-c --src 0x3f000000 --len 0x160", "e86394dee44cc24780b22d74fd96874ef5bec7459c42079be8e0a99aceab298b"),
    ("--check-image", "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157"),
    ("--check-image --memread", "b577f0d59af98c0cb3fa759ae22d77ba0e9ee5e9e2dec2c6a64b386bc988c6c7"),
    ("--check-image --memread-b", "61d3bafe83e782559a48d877f69cc29fa58e0dc88eb3a94cba541c70218bf629"),
    ("--check-image --memread-l1", "066f4ae6a63669002aa167919a5036667d398ab8f013f9d8e9d747ab4641175a"),
    ("--check-image --memread-c --src 0x3f000b34 --len 0x160", "4f234fc2558e17372b5b91b2eaa78b330f9212ceee4982f5d361d4fbbbed8e19"),
    ("--plan --memread-l1s --resume 0", "9319d56e271a690fb5653cc35aa9a8708059c4a623b313cfc1c722d3e6c29c0f"),
    ("--plan --memread-l1s --resume 1024", "a9544ae376f564fec9a961caa1f5fe6f82f01e675b3d89a22cf6ccce2252b8fa"),
    ("--check-image --memread-l1s", "ab7eeb118608530f9ea55c7c6ff74bb7d500de4bbf4407a1f7fb06be9308eed8"),
]
for args, want in PINS:
    proc = subprocess.run([sys.executable, "-I", TOOL] + args.split(), capture_output=True)
    got = hashlib.sha256(proc.stdout).hexdigest()
    eq(got, want, f"pin {args}")
proc = subprocess.run([sys.executable, "-I", TOOL, "--getobject-probe"], capture_output=True)
# T-279 live-fix compat (lead, 2026-12-02): the probe plan pin moved with the
# documented model corrections -- 6cb08cb1 (the k0-pool-base model) -> 9d541595 (the
# wrong v1) -> 32822989 (the v2 unpinned model) -> b97c695b (v3, the filtered query)
# -> b4017ea8 (v5, the post-sweep reference double-read; the current contract).
eq((proc.returncode, hashlib.sha256(proc.stdout).hexdigest()),
   (0, "b4017ea82bbcaf40a778f2fd367a5e956cbc82879178e0faa394840a58069f9b"),
   "probe standalone plan (the v5 contract pin)")
plan = proc.stdout.decode()
for bad in ("op=0x1021", "op=0x1022", "op=0x1023", "op=0x1024", "op=0x1025", "op=0x1026"):
    check(bad not in plan, f"plan never {bad}")
for line in plan.splitlines():
    if line.startswith("CMD op=0x1027"):
        p1 = int(line.split("p1=0x")[1].split()[0], 16)
        check(p1 < 0x10000, f"probe 0x1027 {p1:#x} is Send (no write bit)")
check("No window writes" in plan and "op=0x1007" in plan and "op=0x1009" in plan, "plan states read-only + ops")
proc = subprocess.run([sys.executable, "-I", TOOL, "--getobject-probe", "--plan"], capture_output=True)
eq(proc.returncode, 2, "combined --plan form refuses rc 2")
proc = subprocess.run([sys.executable, "-I", TOOL, "--getobject-probe", "--run"], capture_output=True)
eq(proc.returncode, 2, "gate refusal rc 2")
check(b"REFUSING" in proc.stdout, "gate refusal prints REFUSING")
proc = subprocess.run([sys.executable, "-I", TOOL, "--plan", "--memread-c", "--src", "0x3f000080", "--len", "0x160"], capture_output=True)
check(hashlib.sha256(proc.stdout).hexdigest().startswith("c3d366a9"), "T-274 cold-boot pin prefix")
# stub guard does not weaken: it must drive the probe from its patched tmp copy
stub_path = os.path.join(REPO, "tests", "t276-usb-getobject-stub.py")
with open(stub_path, encoding="utf-8") as fh:
    stub_text = fh.read()
check("load_module(patched" in stub_text, "stub imports the patched tmp copy")
check("LIVE_SHA" in stub_text and "APPLIED_SHA" in stub_text, "stub guard accepts both states")
check("t276_patched_tool" in stub_text, "stub drives go_probe_run from tmp copy")
proc = subprocess.run([sys.executable, "-I", stub_path], capture_output=True, text=True)
check(proc.returncode == 0 and "PASS:" in proc.stdout, "stub re-ran 79/79 (reproduction)")
# T-279 live-fix compat (lead, 2026-12-02): the stub legitimately grew from 79
# to 94 checks via the v4 sweep scenarios and the v5 post-sweep reference
# double-read (commits 0bd8c89/ad8fdb4/45c618b); the count pin follows the
# current committed stub.
check("94 checks" in proc.stdout, "stub check count 94 (grown from 79 via the v4/v5 live fixes)")

# --- K. Corrections + state (V6) -------------------------------------------
print("\n## K. Correction target and staged-vs-applied state")
# No prior record (excluding T-276 artifacts and this validator's own
# report) mentions 0x402EA6F4 at all: search the committed Markdown trees
# for the address token.
hits_402 = []
for root in ("research/disassembly", "research/validation", "research/tooling", "findings"):
    d = os.path.join(REPO, root)
    for dirpath, _dirs, files in os.walk(d):
        for fn in files:
            if not fn.endswith(".md"):
                continue
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, REPO)
            try:
                txt = open(p, encoding="utf-8").read()
            except OSError:
                continue
            if "402EA6F4" in txt:
                hits_402.append(rel)
check(all(("T-276" in h or h.endswith("T-278.md")) for h in hits_402),
      f"only T-276 artifacts (+ this validator's report) mention 0x402EA6F4 (found {hits_402})")
patch_path = os.path.join(REPO, "research", "disassembly", "T-276-sidc-payload.patch")
check(os.path.isfile(patch_path), "committed patch file present")
with open(patch_path, encoding="utf-8") as fh:
    patch_text = fh.read()
check(patch_text.count("def plan_getobject_probe") == 1 and patch_text.count("def go_probe_run") == 1,
      "patch carries the probe functions")

# --- L. Mutation sensitivity + negative control ----------------------------
print("\n## L. Mutation sensitivity (in-memory; firmware untouched)")
B0 = BLOB


def mut(va: int, new: int) -> bytes:
    b = bytearray(B0)
    o = AppOffset(va)
    b[o:o + 4] = int(new).to_bytes(4, "little")
    return bytes(b)


def d_handler(buf: bytes) -> int:
    return wat(buf, 0x402E7E28)


def d_slot(buf: bytes) -> int:
    return wat(buf, 0x4005C6D8) & 0xFFF


def d_stride(buf: bytes):
    return mov_imm(wat(buf, 0x4005BE68), 3)


def d_closek(buf: bytes):
    return mov_imm(wat(buf, 0x40033518), 1)


eq(d_handler(B0), HAND_1009, "control handler")
eq(d_slot(B0), 0x88C, "control slot")
eq(d_stride(B0), 0x18, "control stride")
eq(d_closek(B0), 1, "control close-k")
check(d_handler(mut(0x402E7E28, HAND_100A)) != HAND_1009, "M1 handler swap detected")
check(d_slot(mut(0x4005C6D8, 0xE5923890)) != 0x88C, "M2 slot 0x88C->0x890 detected")
check(d_stride(mut(0x4005BE68, 0xE3A03E2A)) != 0x18, "M3 stride detected")
check(d_closek(mut(0x40033518, 0xE3A01000)) != 1, "M4 close-k detected")
# branch-target mutation: retarget the 0x1009 arm branch
m5 = mut(0x402E79A0, 0xEA000000)
w5 = int.from_bytes(m5[AppOffset(0x402E79A0):AppOffset(0x402E79A0) + 4], "little")
check(xhalf.branch_target(w5, 0x402E79A0) != 0x402E7B10, "M5 arm branch detected")
neg = mut(0x40004064, 0xE1A00000)
check(d_handler(neg) == HAND_1009 and d_slot(neg) == 0x88C
      and d_stride(neg) == 0x18 and d_closek(neg) == 1,
      "negative control: unrelated word moves nothing")

# --- M. Second-decoder cross-check -----------------------------------------
print("\n## M. Capstone cross-check")
if capstone is None:
    check(True, "capstone unavailable (recorded, not failed)")
    print("#   capstone unavailable: skipped")
else:
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    for site, want in ((0x402E7980, 0x402E7B00), (0x402E7990, 0x402E7AF8),
                       (0x402E79A0, 0x402E7B10), (0x4005C908, ALLOC),
                       (0x40033520, FREE), (0x400336F4, 0x4005C8E8),
                       (0x40064F38, FREE), (0x402EAE90, HELPER),
                       (0x402EAE84, 0x402EAEA4)):
        raw = W(site).to_bytes(4, "little")
        ins = next(md.disasm(raw, site), None)
        ok = ins is not None and ins.mnemonic.startswith("b")
        got = None
        if ok:
            try:
                got = int(ins.op_str.lstrip("#"), 16)
            except ValueError:
                ok = False
        check(ok and got == want, f"capstone {site:#010x} -> {got} want {want:#010x}")
    raw = W(0x4005C6D8).to_bytes(4, "little")
    ins = next(md.disasm(raw, 0x4005C6D8), None)
    check(ins is not None and ins.mnemonic == "ldr" and "#0x88c" in ins.op_str,
          "capstone AllocNode ldr")
    for site, want in ((0x402EC364, "orr r3, r3, #4"), (0x402EABFC, "ldr r3, [pc, #0xd4]")):
        raw = W(site).to_bytes(4, "little")
        ins = next(md.disasm(raw, site), None)
        check(ins is not None and f"{ins.mnemonic} {ins.op_str}".lower() == want.lower(),
              f"capstone words {site:#010x}")

print()
if FAILS:
    print(f"FAIL: {len(FAILS)} of {CHECKS} checks failed")
    for f in FAILS:
        print(f"  - {f}")
    sys.exit(1)
print(f"PASS: {CHECKS} checks, 0 FAIL")
sys.exit(0)
