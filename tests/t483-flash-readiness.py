#!/usr/bin/env python3
"""T-483 independent fresh-code flash-readiness review of the T-482 V1+V3 signed image.

Read-only.  No builder/earlier-harness imports (flash_gate.py only via subprocess, and
only its stage_ranges model is cross-checked).  All byte-level verification below is
written from scratch against the pinned artifacts.

Run:  .venv/bin/python3 -B tests/t483-flash-readiness.py
"""
import sys
sys.dont_write_bytecode = True

import base64
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from array import array
from pathlib import Path

import capstone
import unicorn
from unicorn import (
    Uc, UC_ARCH_ARM, UC_MODE_ARM, UcError,
    UC_HOOK_CODE,
)
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

ROOT = Path(__file__).resolve().parents[1]
SIGNED = ROOT / "build/images/t482-v1v3-proving-signed.dat"
UNSIGNED = ROOT / "build/images/T-469-v1v3-proving-t482-candidate.dat"
OWNER_V = ROOT / "build/images/t482-V.bin"
OWNER_PUB = ROOT / "owner_pub.pem"
STOCK = ROOT / "firmware/original/2.00/FPUPDATE.DAT"
BUILDER = ROOT / "scripts/images/t469_build_6stage.py"
FLASH_GATE = ROOT / "scripts/images/flash_gate.py"
STOCK_PUB = ROOT / "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem"
ABILITY = ROOT / "firmware/extracted/2.00/linux-rootfs.unpacked/usr/sbin/AbilityWiFi"
SITTING2 = ROOT / "build/images/t461-c1-lever-fix-signed.dat"
UPD_SLICE = ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_SLICE = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"

PINNED = [
    (SIGNED, "579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4", 165_795_434),
    (UNSIGNED, "f9d4cedf2ac24e3caeb35cbb5e9cfaffce9ae2543d4ad418f85162e5a2c76ba7", 165_795_434),
    (OWNER_V, "57985a4054034ce243f643db840fd9dca3940328d3b4715ea738d54f248e2015", 256),
    (OWNER_PUB, "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608", 451),
    (STOCK, "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68", 165_795_434),
    (BUILDER, "d302571214af6c307895dfd186d1d293fef35e119ff4dbacfe73fb68827cd349", 70_306),
    (FLASH_GATE, "57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0", 9_558),
    (STOCK_PUB, "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22", 451),
    (ABILITY, "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf", 1_718_936),
    (SITTING2, "1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f", 165_795_434),
]

APP_OFF = 0x08FE3D20
APP_SIZE = 0xE38400
TRAILER_T = 0x09E1D16A
SIZE = 165_795_434
SUM_END = TRAILER_T
TABLE = 0xB00
EXPECTED = 0xB94
HOLE = (0x4C59, 0x56D1)
ENTRY_RANGES = [
    (0x100, 0x5CC), (0x56D1, 0x5770), (0x49ED, 0x4C59),
    (0x6AEB, 0x6B32), (0x71BD, 0x71BE), (0x71BE, 0x71C2),
]
# First entry range [0x100,0x5CC) is split by the RAM limit (0x200 sectors):
# RAM loop sums [0x100,0x200) at 0x40000488; the ROM helper sees [0x200,0x5CC).
ENTRY_ROM_RANGES = [(0x200, 0x5CC)] + ENTRY_RANGES[1:]
STAGES = [9, 11, 23, 28, 29, 32]
BSS_LO, BSS_HI = 0xE37C00, 0xE68880
STOCK_APP_CHANGES = {
    0x9A0: (0x36, 0x37),
    0xBA4: (0x77, 0x71),
    0x486228: (0x06, 0x00),
}
SIGNED_DIFFS = [
    (0x1FC, 0x1FC + 1, "C0", "CB"),
    (0x08FE46C0, 0x08FE46C0 + 1, "36", "37"),
    (0x08FE48C4, 0x08FE48C4 + 1, "77", "71"),
    (0x09469F48, 0x09469F48 + 1, "06", "00"),
]

PASSES = 0
FAILS = 0


def chk(name, cond, detail=""):
    global PASSES, FAILS
    ok = bool(cond)
    if ok:
        PASSES += 1
    else:
        FAILS += 1
    suffix = f": {detail}" if detail else ""
    print(f"{'PASS' if ok else 'FAIL'}  {name}{suffix}")
    return ok


def section(title):
    print(f"\n=== {title} ===")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def va_word(app, va):
    return u32(app, va - 0x40000000)


def diff_runs(a, b):
    """Exact [start,end) runs where a and b differ (same length expected)."""
    if len(a) != len(b):
        raise ValueError("diff_runs length mismatch")
    runs = []
    CH = 1 << 20
    for base in range(0, len(a), CH):
        end = min(base + CH, len(a))
        ca, cb = a[base:end], b[base:end]
        if ca == cb:
            continue
        for i, (x, y) in enumerate(zip(ca, cb)):
            if x != y:
                pos = base + i
                if runs and runs[-1][1] == pos:
                    runs[-1][1] = pos + 1
                else:
                    runs.append([pos, pos + 1])
    return [tuple(r) for r in runs]


def pins(buf, base, table):
    bad = []
    for va, want in table.items():
        got = u32(buf, va - base)
        if got != want:
            bad.append((hex(va), hex(want), hex(got)))
    return bad


def scan_bl_callers(app, target):
    hits = []
    for off in range(0, len(app) - 4, 4):
        w = u32(app, off)
        # B/BL/BLX immediate class: bits[27:25] == 101; exclude cond==0xF H-bit
        if (w & 0x0E000000) != 0x0A000000:
            continue
        cond = (w >> 28) & 0xF
        if cond == 0xF:
            # BLX immediate: imm24 in bits[23:0], H in bit24
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            hbit = (w >> 24) & 1
            dest = (0x40000000 + off + 8 + (imm << 2) + (hbit << 1)) & 0xFFFFFFFF
        else:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            dest = (0x40000000 + off + 8 + (imm << 2)) & 0xFFFFFFFF
        if dest == target:
            hits.append(0x40000000 + off)
    return hits


def scan_literal_refs(app, target):
    pat = struct.pack("<I", target)
    return [0x40000000 + i for i in range(0, len(app) - 4, 4) if app[i:i + 4] == pat]


def scan_movw_movt_refs(app, target):
    """Aligned scan for ARM MOVW (low16) / MOVT (high16) constants equal to target halves.

    Scope note: this is not a data-flow analysis; it only reports literal encodings
    of either half of the target address anywhere in the APP.
    """
    lo = target & 0xFFFF
    hi = (target >> 16) & 0xFFFF
    movw, movt = [], []
    for off in range(0, len(app) - 4, 4):
        w = u32(app, off)
        if (w & 0x0FF00000) == 0x03000000:  # MOVW
            imm = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
            if imm == lo:
                movw.append(0x40000000 + off)
        elif (w & 0x0FF00000) == 0x03400000:  # MOVT
            imm = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
            if imm == hi:
                movt.append(0x40000000 + off)
    return movw, movt


# ----------------------------------------------------------------------------
# Emulation helpers
# ----------------------------------------------------------------------------
def run_entry_verifier(appbytes, patch_words=None, hdr_words=None, label="entry"):
    """Emulate 0x40000338..0x400005E8 (stage-9 verifier), stopping at accept/reject.

    Low ROM helper 0x4E34 is modelled as the 16-bit byte sum of the requested
    APP sector range; low helper 0xB24 is a return-only stub (its return is not
    consumed by the decoded caller before r2 is reloaded from the stack).
    Header at 0x3F000000 supplies AD0/AD4/AD8 fields as the gate writes them.
    """
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x40000000, 0xE39000)
    mu.mem_write(0x40000000, appbytes)
    if patch_words:
        for off, word in patch_words.items():
            mu.mem_write(0x40000000 + off, struct.pack("<I", word))
    mu.mem_map(0x3F000000, 0x10000)
    hdr = {0xC: 0x40000, 0x14: 0x31B, 0x1C: 0xE38400}
    if hdr_words:
        hdr.update(hdr_words)
    for off, val in hdr.items():
        mu.mem_write(0x3F000000 + off, struct.pack("<I", val))
    mu.mem_map(0x10000000, 0x10000)  # [0x10004054] halfword = 0
    mu.mem_map(0x0, 0x10000)         # low ROM page (stub 0xB24)
    mu.mem_map(0x50000000, 0x10000)
    mu.reg_write(UC_ARM_REG_SP, 0x50008000)
    st = {"result": None, "rom": [], "err": None, "adc": None}

    def skip_b24(uc, addr, size, ud):
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, skip_b24, begin=0xB24, end=0xB24)

    def hook_rom(uc, addr, size, ud):
        r0 = uc.reg_read(UC_ARM_REG_R0)
        r1 = uc.reg_read(UC_ARM_REG_R1)
        ad0 = u32(uc.mem_read(0x40000AD0, 4), 0)
        start = r0 - ad0
        if start < 0 or r1 <= 0 or (start + r1) * 0x200 > len(appbytes):
            st["result"] = ("romerr", start, r1)
            uc.emu_stop()
            return
        val = sum(uc.mem_read(0x40000000 + start * 0x200, r1 * 0x200)) & 0xFFFF
        st["rom"].append((start, start + r1, val))
        uc.reg_write(UC_ARM_REG_R0, val)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, hook_rom, begin=0x4E34, end=0x4E34)

    def stop(uc, addr, size, ud):
        if addr == 0x400005E8:
            st["result"] = ("accept", uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2))
        elif addr == 0x400005A0:
            st["result"] = ("reject", uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2))
        else:
            st["result"] = ("reject_early", addr, 0)
        uc.emu_stop()

    for a in (0x400005E8, 0x400005A0, 0x40000768, 0x40000770):
        mu.hook_add(UC_HOOK_CODE, stop, begin=a, end=a)
    try:
        mu.emu_start(0x40000338, 0x40000800, count=50_000_000)
    except UcError as e:
        st["err"] = str(e)
    st["adc"] = u32(mu.mem_read(0x40000ADC, 4), 0)
    return st


def run_thrmboot(appbytes, expected_override=None, context_limit=0xE38400, label="thr"):
    """Emulate thrMboot loop 0x4000F064..0x4000F314 with the hook table installed.

    MODEL SUBSTITUTION: the real hook+8 0x40029E04 takes its beyond-limit branch
    for every thrMboot band (context block-size field [0x40000E98]=0x40000) and
    obtains each band sum via the NAND-read callback 0x40029578.  This harness
    sets [0x40000E98]=context_limit=0xE38400 so hook+8 uses its RAM-sum leg over
    the same APP ranges.  This is valid only under the premise that the flashed
    NAND content equals the APP bytes under review; the NAND callback itself is
    not emulated.  Zeroing of [0xE37C00,0xE68880) is simulated before the run.
    """
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x40000000, 0xE69000)
    mu.mem_write(0x40000000, appbytes)
    if expected_override:
        for off, word in expected_override.items():
            mu.mem_write(0x40000000 + off, struct.pack("<I", word))
    # accept-tail zeroing already happened before APP main/thrMboot
    mu.mem_write(0x40000000 + BSS_LO, bytes(BSS_HI - BSS_LO))
    mu.mem_map(0x50000000, 0x10000)
    mu.reg_write(UC_ARM_REG_SP, 0x50008000)
    mu.reg_write(UC_ARM_REG_LR, 0x5000F000)
    for i, v in enumerate([0x40029DBC, 0x40029314, 0x40029E04, 0x4002A174]):
        mu.mem_write(0x40000BC0 + 4 * i, struct.pack("<I", v))
    mu.mem_write(0x40000E98, struct.pack("<I", context_limit))
    mu.mem_write(0x40000C00, struct.pack("<I", 0))
    mu.mem_write(0x40000C40, struct.pack("<I", 0))
    st = {"bands": [], "compares": [], "status": None, "stage": None,
          "err": None, "pc": None}

    def skip_ret(uc, addr, size, ud):
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    for a in (0x40004064, 0x4000E164, 0x40029314, 0x40002924, 0x4002A7BC,
              0x4002AB54, 0x4002ABD0, 0x4002A9E8, 0x4002A790, 0x4000CC48,
              0x4002AC00, 0x40057DCC):
        mu.hook_add(UC_HOOK_CODE, skip_ret, begin=a, end=a)

    def hook_h8(uc, addr, size, ud):
        st["bands"].append((uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))

    mu.hook_add(UC_HOOK_CODE, hook_h8, begin=0x40029E04, end=0x40029E04)

    def hook_hc(uc, addr, size, ud):
        acc = u32(uc.mem_read(0x40000C00, 4), 0)
        st["compares"].append((uc.reg_read(UC_ARM_REG_R0), acc))

    mu.hook_add(UC_HOOK_CODE, hook_hc, begin=0x4002A174, end=0x4002A174)

    def stop_loop(uc, addr, size, ud):
        st["status"] = "loop_done"
        uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, stop_loop, begin=0x4000F314, end=0x4000F314)

    def stop_hang(uc, addr, size, ud):
        st["status"] = "hang"
        st["stage"] = uc.reg_read(UC_ARM_REG_R7)
        uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, stop_hang, begin=0x4000F290, end=0x4000F290)

    def stop_final_fail(uc, addr, size, ud):
        st["status"] = "final_fail"
        uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, stop_final_fail, begin=0x4000F35C, end=0x4000F35C)
    try:
        mu.emu_start(0x4000F064, 0x5000F000, count=600_000_000)
    except UcError as e:
        st["err"] = str(e)
        st["pc"] = mu.reg_read(UC_ARM_REG_PC)
    return st


def run_gate(appbytes, curr, new, patch_words=None):
    """Emulate the SetupMenuVersionUpCheck decision tree 0x404861F8..0x4048626C.

    The APP is mapped and the accept-tail .bss zeroing range is zeroed first.
    r4 points at a fake struct: [r4+3..5]=CurrVer, [r4+7..9]=NewVer.
    """
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x40000000, 0xE69000)
    mu.mem_write(0x40000000, appbytes)
    mu.mem_write(0x40000000 + BSS_LO, bytes(BSS_HI - BSS_LO))
    if patch_words:
        for off, word in patch_words.items():
            mu.mem_write(0x40000000 + off, struct.pack("<I", word))
    mu.mem_map(0x50000000, 0x10000)
    r4 = 0x50002000
    mu.mem_write(r4, bytes(0x40))
    mu.mem_write(r4 + 3, bytes(curr))
    mu.mem_write(r4 + 7, bytes(new))
    sp = 0x50008000
    sentinel = 0x5000F000
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_R4, r4)
    mu.mem_write(sp + 0x14 + 0x18, struct.pack("<I", sentinel))
    logs = []

    def logger(uc, addr, size, ud):
        logs.append(uc.reg_read(UC_ARM_REG_R0))
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, logger, begin=0x40004064, end=0x40004064)
    mu.emu_start(0x404861F8, sentinel, count=200_000)
    return mu.reg_read(UC_ARM_REG_R0), logs


def run_currver_prologue(appbytes):
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x40000000, 0xE69000)
    mu.mem_write(0x40000000, appbytes)
    mu.mem_write(0x40000000 + BSS_LO, bytes(BSS_HI - BSS_LO))
    mu.mem_map(0x50000000, 0x10000)
    r4 = 0x50002000
    mu.mem_write(r4, bytes(0x20))
    mu.mem_write(r4 + 3, bytes([0xAA, 0xBB, 0xCC]))
    mu.reg_write(UC_ARM_REG_R4, r4)
    mu.reg_write(UC_ARM_REG_SP, 0x50008000)
    mu.emu_start(0x40486090, 0x404860B0, count=10_000)
    return list(mu.mem_read(r4 + 3, 3))


def run_hook_install(appbytes):
    """Emulate the hook-table installer at 0x40000918 and read back 0x40000BC0..0x40000BD0."""
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x40000000, 0xE69000)
    mu.mem_write(0x40000000, appbytes)
    mu.mem_map(0x50000000, 0x10000)
    mu.reg_write(UC_ARM_REG_SP, 0x50008000)
    mu.reg_write(UC_ARM_REG_LR, 0x5000F000)
    mu.emu_start(0x40000918, 0x5000F000, count=10_000)
    return [u32(mu.mem_read(0x40000BC0 + 4 * i, 4), 0) for i in range(4)]


def run_zero_loop(appbytes):
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x40000000, 0xE39000)
    mu.mem_write(0x40000000, appbytes)
    mu.mem_map(0x40E39000, 0x30000)
    mu.mem_map(0x50000000, 0x10000)
    mu.reg_write(UC_ARM_REG_SP, 0x50008000)
    start, end = 0x40000000 + BSS_LO, 0x40000000 + BSS_HI
    mu.mem_write(start, bytes([0xA5]) * (end - start))
    mu.mem_write(start - 16, bytes([0x5A]) * 16)
    mu.mem_write(end, bytes([0x5A]) * 16)
    mu.emu_start(0x40000684, 0x400006C4, count=2_000_000)
    inside = bytes(mu.mem_read(start, end - start))
    before = bytes(mu.mem_read(start - 16, 16))
    after = bytes(mu.mem_read(end, 16))
    return all(x == 0 for x in inside), set(before), set(after), mu.reg_read(UC_ARM_REG_PC)


def run_tail_878(appbytes):
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x40000000, 0xE69000)
    mu.mem_write(0x40000000, appbytes)
    mu.mem_map(0x3F000000, 0x10000)
    mu.mem_map(0x50000000, 0x10000)
    mu.reg_write(UC_ARM_REG_SP, 0x50008000)
    mu.reg_write(UC_ARM_REG_LR, 0x5000F000)
    hdr = bytes((i & 0xFF) for i in range(0x200))
    ctx = bytes((0x80 + i) & 0xFF for i in range(0x24))
    mu.mem_write(0x3F000000, hdr)
    mu.mem_write(0x3F00C518, ctx)
    mu.mem_write(0x40000ADC, struct.pack("<I", 0x39310))
    mu.mem_write(0x40000C00, struct.pack("<I", 0xDEADBEEF))
    mu.mem_write(0x40000C40, struct.pack("<I", 0xDEADBEEF))
    mu.emu_start(0x40000878, 0x5000F000, count=1_000_000)
    return (
        u32(mu.mem_read(0x40000C00, 4), 0),
        u32(mu.mem_read(0x40000C40, 4), 0),
        bytes(mu.mem_read(0x40000C80, 0x200)) == hdr,
        bytes(mu.mem_read(0x40000E80, 0x24)) == ctx,
    )


def run_stage_hook(appbytes, r0_value, acc):
    """Emulate the per-stage call to 0x4002A174 (r0 != -1).

    It reads ldrh [0x40000C00], clears [0x40000C00], compares with r0; accepts
    equality or r0 == 0x88888888 (sentinel), otherwise logs 0x40ADF984 and returns 1.
    """
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x40000000, 0xE69000)
    mu.mem_write(0x40000000, appbytes)
    mu.mem_map(0x50000000, 0x10000)
    mu.reg_write(UC_ARM_REG_SP, 0x50008000)
    mu.reg_write(UC_ARM_REG_LR, 0x5000F000)
    mu.reg_write(UC_ARM_REG_R0, r0_value)
    mu.mem_write(0x40000C00, struct.pack("<I", acc))
    logs = []

    def log_hook(uc, addr, size, ud):
        logs.append(uc.reg_read(UC_ARM_REG_R0))
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, log_hook, begin=0x40004064, end=0x40004064)
    mu.emu_start(0x4002A174, 0x5000F000, count=200_000)
    cleared = u32(mu.mem_read(0x40000C00, 4), 0)
    return mu.reg_read(UC_ARM_REG_R0), logs, cleared


def run_final_hook(appbytes, acc, hdr44, flags=0, hdr48=0, patch_words=None):
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(0x40000000, 0xE69000)
    mu.mem_write(0x40000000, appbytes)
    if patch_words:
        for off, word in patch_words.items():
            mu.mem_write(0x40000000 + off, struct.pack("<I", word))
    mu.mem_map(0x50000000, 0x10000)
    mu.reg_write(UC_ARM_REG_SP, 0x50008000)
    mu.reg_write(UC_ARM_REG_LR, 0x5000F000)
    mu.reg_write(UC_ARM_REG_R0, 0xFFFFFFFF)
    mu.mem_write(0x40000C40, struct.pack("<I", acc))
    mu.mem_write(0x40000C80 + 0x44, struct.pack("<H", hdr44))
    mu.mem_write(0x40000C80 + 0x48, struct.pack("<H", hdr48))
    logs = []

    def flags_hook(uc, addr, size, ud):
        uc.reg_write(UC_ARM_REG_R0, flags)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, flags_hook, begin=0x40057DCC, end=0x40057DCC)

    def log_hook(uc, addr, size, ud):
        logs.append(uc.reg_read(UC_ARM_REG_R0))
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, log_hook, begin=0x40004064, end=0x40004064)
    mu.emu_start(0x4002A174, 0x5000F000, count=200_000)
    return mu.reg_read(UC_ARM_REG_R0), logs


# ----------------------------------------------------------------------------
# Crypto helpers (pure Python RSA PKCS#1 v1.5 SHA-256)
# ----------------------------------------------------------------------------
def der_tlv(data, pos):
    if pos >= len(data):
        raise ValueError("DER truncated")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise ValueError("DER length truncated")
    b = data[pos]
    pos += 1
    if b < 0x80:
        ln = b
    else:
        n = b & 0x7F
        if n == 0 or pos + n > len(data):
            raise ValueError("DER length invalid")
        ln = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + ln > len(data):
        raise ValueError("DER value truncated")
    return tag, data[pos:pos + ln], pos + ln


def parse_rsa_pub_pem(path):
    txt = Path(path).read_text()
    m = re.search(r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", txt, re.S)
    if not m:
        raise ValueError("not a PUBLIC KEY PEM")
    der = base64.b64decode("".join(m.group(1).split()))
    tag, spki, end = der_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("SPKI outer SEQUENCE")
    tag, alg, pos = der_tlv(spki, 0)
    if tag != 0x30:
        raise ValueError("AlgorithmIdentifier")
    tag, oid, pos2 = der_tlv(alg, 0)
    if tag != 0x06 or oid != bytes.fromhex("2a864886f70d010101"):
        raise ValueError("OID is not rsaEncryption")
    tag, null, pos2 = der_tlv(alg, pos2)
    if tag != 0x05 or null != b"" or pos2 != len(alg):
        raise ValueError("AlgorithmIdentifier NULL")
    tag, bits, pos = der_tlv(spki, pos)
    if tag != 0x03 or not bits or bits[0] != 0:
        raise ValueError("subjectPublicKey BIT STRING")
    rsapub = bits[1:]
    tag, seq, end = der_tlv(rsapub, 0)
    if tag != 0x30 or end != len(rsapub):
        raise ValueError("RSAPublicKey SEQUENCE")
    tag, nbytes, pos = der_tlv(seq, 0)
    if tag != 0x02:
        raise ValueError("modulus INTEGER")
    n = int.from_bytes(nbytes, "big")
    tag, ebytes, pos = der_tlv(seq, pos)
    if tag != 0x02 or pos != len(seq):
        raise ValueError("exponent INTEGER")
    e = int.from_bytes(ebytes, "big")
    return n, e, der


def rsa_pkcs1_sha256_verify(pub, sig, data):
    n, e = pub[0], pub[1]
    if len(sig) != 256 or n.bit_length() != 2048 or e != 65537:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(256, "big")
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420")
    digest = hashlib.sha256(data).digest()
    ps_len = 256 - 3 - len(digest_info) - len(digest)
    expected = b"\x00\x01" + b"\xff" * ps_len + b"\x00" + digest_info + digest
    return em == expected


def elf32_read_va(path, va, n):
    d = Path(path).read_bytes()
    e_phoff = struct.unpack_from("<I", d, 28)[0]
    e_phentsize = struct.unpack_from("<H", d, 42)[0]
    e_phnum = struct.unpack_from("<H", d, 44)[0]
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from("<8I", d, off)
        if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
            fo = p_offset + (va - p_vaddr)
            return d[fo:fo + n]
    raise ValueError(f"VA {va:#x} not in PT_LOAD")


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
def main():
    print("T-483 independent fresh-code flash-readiness review")
    print(f"python: {sys.version.split()[0]}  capstone: {capstone.__version__}  unicorn: {unicorn.__version__}")
    section("PINS (fail-closed, exit 2 on mismatch)")
    pin_bad = []
    for path, want_sha, want_size in PINNED:
        if not path.exists():
            pin_bad.append((str(path), "missing"))
            print(f"PIN FAIL missing {path}")
            continue
        got_sha = sha256_file(path)
        got_size = path.stat().st_size
        ok = got_sha == want_sha and got_size == want_size
        print(f"{'PIN OK  ' if ok else 'PIN FAIL'} {path.relative_to(ROOT)} {got_size} B {got_sha}")
        if not ok:
            pin_bad.append((str(path), want_sha, got_sha, want_size, got_size))
    if pin_bad:
        print(f"PIN CHECK FAILED ({len(pin_bad)} mismatches); aborting")
        return 2
    chk("pins.capstone_5.0.7", capstone.__version__ == "5.0.7", capstone.__version__)
    chk("pins.unicorn_2.1.4", unicorn.__version__ == "2.1.4", unicorn.__version__)

    stock = STOCK.read_bytes()
    unsigned = UNSIGNED.read_bytes()
    signed = SIGNED.read_bytes()
    sitting2 = SITTING2.read_bytes()
    owner_v = OWNER_V.read_bytes()
    stock_app = stock[APP_OFF:APP_OFF + APP_SIZE]
    signed_app = signed[APP_OFF:APP_OFF + APP_SIZE]
    unsigned_app = unsigned[APP_OFF:APP_OFF + APP_SIZE]
    stock_upd = stock[0x200:0xA2C00]

    # ------------------------------------------------------------------
    section("CHECK 1 — identity, stock round-trip, diff census, protected regions")
    chk("1.sizes", len(stock) == len(unsigned) == len(signed) == SIZE,
        f"stock={len(stock)} unsigned={len(unsigned)} signed={len(signed)}")
    chk("1.app_slices", len(stock_app) == len(signed_app) == APP_SIZE, hex(APP_SIZE))

    # stock round-trip from extracted parts (fresh; does not use builder)
    upd_slice = UPD_SLICE.read_bytes()
    app_slice = APP_SLICE.read_bytes()
    chk("1.extracted_upd_hash", sha256_bytes(upd_slice) == "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
        f"{len(upd_slice)} B")
    chk("1.extracted_app_hash", sha256_bytes(app_slice) == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
        f"{len(app_slice)} B")
    chk("1.extracted_slices_match_container", upd_slice == stock_upd and app_slice == stock_app)
    recon = stock[:0x200] + upd_slice + stock[0xA2C00:APP_OFF] + app_slice + stock[APP_OFF + APP_SIZE:]
    chk("1.stock_roundtrip_from_parts", recon == stock and sha256_bytes(recon) == sha256_bytes(stock),
        sha256_bytes(recon))

    header_words = {
        0x10: 0x09E1D16A, 0x14: 0x000A2C00, 0x18: 0x000A3C00,
        0x1C: 0x08FE3D20, 0x24: 0x09E1C120, 0x28: 0x09E1CA70,
    }
    chk("1.header_magic", stock[:0x10].startswith(b"SUNP BURN FILE"), stock[:0x10])
    chk("1.header_words_stock", all(u32(stock, k) == v for k, v in header_words.items()))
    chk("1.header_words_signed", all(u32(signed, k) == v for k, v in header_words.items()))
    chk("1.trailer_size_relation", TRAILER_T + 0x500 == SIZE and u32(signed, 0x10) == TRAILER_T)
    chk("1.correction_word_stock", u32(stock, 0x1FC) == 0x03B263C0, hex(u32(stock, 0x1FC)))
    chk("1.correction_word_signed", u32(signed, 0x1FC) == 0x03B263CB, hex(u32(signed, 0x1FC)))

    # exact diff census
    du = diff_runs(unsigned, stock)
    ds = diff_runs(signed, stock)
    dv = diff_runs(signed, unsigned)
    chk("1.unsigned_vs_stock_runs", du == [(0x1FC, 0x1FD), (0x08FE46C0, 0x08FE46C1),
                                           (0x08FE48C4, 0x08FE48C5), (0x09469F48, 0x09469F49)],
        f"{len(du)} runs {sum(e-s for s,e in du)} B")
    chk("1.signed_vs_unsigned_v_slot", dv == [(TRAILER_T, TRAILER_T + 0x100)],
        f"{len(dv)} runs {sum(e-s for s,e in dv)} B")
    chk("1.signed_vs_stock_runs", ds == [(0x1FC, 0x1FD), (0x08FE46C0, 0x08FE46C1),
                                         (0x08FE48C4, 0x08FE48C5), (0x09469F48, 0x09469F49),
                                         (TRAILER_T, TRAILER_T + 0x100)],
        f"{len(ds)} runs {sum(e-s for s,e in ds)} B")
    changed_ok = True
    for off, (old, new) in STOCK_APP_CHANGES.items():
        changed_ok &= unsigned_app[off] == new and stock_app[off] == old
        changed_ok &= signed_app[off] == new
    chk("1.app_changed_bytes_exact", changed_ok,
        "0x9A0 36->37, 0xBA4 77->71, 0x486228 06->00")
    chk("1.unsigned_trailer_is_stock", unsigned[TRAILER_T:TRAILER_T + 0x500] == stock[TRAILER_T:TRAILER_T + 0x500])
    chk("1.signed_v_slot_equals_owner_v", signed[TRAILER_T:TRAILER_T + 0x100] == owner_v,
        sha256_bytes(owner_v))
    chk("1.signed_trailer_header_stock", signed[TRAILER_T + 0x100:TRAILER_T + 0x500] == stock[TRAILER_T + 0x100:TRAILER_T + 0x500])
    chk("1.signed_tail_size", len(signed) == TRAILER_T + 0x500)

    # protected regions byte-identical
    protected = [
        ("header<0x1FC", 0, 0x1FC),
        ("UPD", 0x200, 0xA2C00),
        ("HDR1", 0xA2C00, 0xA3C00),
        ("HDR2", 0xA3C00, 0xA3D20),
        ("HDR3", 0x09E1C120, 0x09E1CA70),
        ("DRAMPar3v", 0x09E1CA70, TRAILER_T),
        ("trailer>V", TRAILER_T + 0x100, TRAILER_T + 0x500),
    ]
    for name, s, e in protected:
        chk(f"1.protected.{name}", signed[s:e] == stock[s:e], f"[{s:#x},{e:#x})")
    chk("1.bss_file_backed_identical", signed[APP_OFF + BSS_LO:APP_OFF + APP_SIZE] == stock[APP_OFF + BSS_LO:APP_OFF + APP_SIZE],
        f"APP [{BSS_LO:#x},{APP_SIZE:#x})")
    # changed bytes outside .bss and overwritten scratch
    changed_app_offsets = [0x9A0, 0xBA4, 0x486228]
    chk("1.no_change_in_bss", all(not (BSS_LO <= x < BSS_HI) for x in changed_app_offsets))
    overwritten = [("verifier_scratch", 0xAD0, 0xAE0), ("hook_table", 0xBC0, 0xBD0),
                   ("accumulators", 0xC00, 0xC44), ("nand_header_copy", 0xC80, 0xEA4)]
    chk("1.no_change_in_scratch", all(not (s <= x < e) for x in changed_app_offsets for _, s, e in overwritten),
        str([(n, hex(s), hex(e)) for n, s, e in overwritten]))

    # ------------------------------------------------------------------
    section("CHECK 2 — container sum 0x1FC, domain [0,T), UPD check-site decode")
    def sum_array(data, t):
        p = data[:t] + bytes((-t) % 4)
        w = array("I")
        w.frombytes(p)
        if sys.byteorder == "big":
            w.byteswap()
        return sum(w) & 0xFFFFFFFF

    def sum_bytehist(data, t):
        p = data[:t] + bytes((-t) % 4)
        total = 0
        for k in range(4):
            total = (total + (sum(p[k::4]) << (8 * k))) & 0xFFFFFFFF
        return total

    s_stock_a, s_stock_b = sum_array(stock, TRAILER_T), sum_bytehist(stock, TRAILER_T)
    s_uns_a, s_uns_b = sum_array(unsigned, TRAILER_T), sum_bytehist(unsigned, TRAILER_T)
    s_sig_a, s_sig_b = sum_array(signed, TRAILER_T), sum_bytehist(signed, TRAILER_T)
    print(f"container sums: stock a={s_stock_a:#010x} b={s_stock_b:#010x}; "
          f"unsigned a={s_uns_a:#010x} b={s_uns_b:#010x}; signed a={s_sig_a:#010x} b={s_sig_b:#010x}")
    chk("2.two_impls_agree_stock", s_stock_a == s_stock_b == 0)
    chk("2.two_impls_agree_unsigned", s_uns_a == s_uns_b == 0)
    chk("2.two_impls_agree_signed", s_sig_a == s_sig_b == 0)
    payload_delta = 0
    for i in range(TRAILER_T):
        if signed[i] != stock[i] and i != 0x1FC:
            payload_delta += signed[i] - stock[i]
    corr_delta = u32(signed, 0x1FC) - u32(stock, 0x1FC)
    chk("2.correction_delta_reconciles", corr_delta == 11 and payload_delta == -11 and corr_delta + payload_delta == 0,
        f"corr=+{corr_delta}, payload={payload_delta}, net=0")
    # checksum mutants
    m1 = bytearray(signed)
    m1[0x1FC] = (m1[0x1FC] + 1) & 0xFF
    chk("2.mutant.correction_word_plus1", sum_array(m1, TRAILER_T) != 0, hex(sum_array(m1, TRAILER_T)))
    chk("2.mutant.domain_T_minus_4", sum_array(signed, TRAILER_T - 4) != 0, hex(sum_array(signed, TRAILER_T - 4)))
    chk("2.mutant.domain_T_plus_0x100", sum_array(signed, TRAILER_T + 0x100) != 0, hex(sum_array(signed, TRAILER_T + 0x100)))

    upd_pins = {
        0x400167B0: 0xE3A02C02, 0x400167B4: 0xE1A01006, 0x400167B8: 0xE1A00004, 0x400167BC: 0xE12FFF35,
        0x4001831C: 0xE92D4FF0, 0x40018330: 0xE5917010, 0x4001833C: 0xE59FAFCC,
        0x400183E8: 0xE12FFF3A, 0x400183F0: 0xE0888000, 0x400183F8: 0xE3570000,
        0x400183FC: 0x1AFFFFD0, 0x40018400: 0xE3580000, 0x40018404: 0x0A000768,
        0x40018408: 0xE59F0F04, 0x40018418: 0xE3A05009, 0x4001841C: 0xEA000777,
        0x4006B130: 0xE1A03000, 0x4006B150: 0xE49C5004, 0x4006B154: 0xE0800005,
        0x4006B160: 0xEA000001, 0x4006B190: 0xE8BD8030,
        0x40019310: 0x4006B130, 0x40019314: 0x4009482C,
    }
    bad = pins(stock_upd, 0x40000000, upd_pins)
    chk("2.upd_check_site_pins", not bad, f"{len(upd_pins)} words" + (f" bad={bad}" if bad else ""))
    chk("2.upd_error_string", stock_upd[0x9482C:0x9482C + 25] == b"BRN file chksum err:%08x\n",
        repr(stock_upd[0x9482C:0x9482C + 25]))
    # recompute beq 0x40018404 -> 0x4001A1AC
    beq = 0x40018404 + 8 + ((0x768 << 2) if not (0x768 & 0x800000) else ((0x768 - 0x1000000) << 2))
    chk("2.upd_accept_target", beq == 0x4001A1AC, hex(beq))
    print("UPD check-site: 0x4001831C ldr r7,[r1,#0x10]; 0x4001833C ldr sl,=0x4006B130; "
          "0x400183E8 blx sl; 0x400183F0 add r8,r8,r0; 0x40018400 cmp r8,#0; "
          "0x40018404 beq 0x4001A1AC; 0x40018408 ldr r0,=0x4009482C; 0x40018418 mov r5,#9")
    print("UPD sum helper 0x4006B130: aligned u32 word loop + unaligned/remainder LE byte assembly; "
          "0x4006B150 ldr r5,[ip],#4; 0x4006B154 add r0,r0,r5; 0x4006B190 pop {r4,r5,pc}")

    # ------------------------------------------------------------------
    section("CHECK 3 — all 6 stage sums (table 0xB00, hole, entry ranges, model cross-check)")
    def derive_model(app, table_base=TABLE, hole=HOLE, app_size_sectors=APP_SIZE // 0x200,
                     expected_base=EXPECTED):
        t = struct.unpack_from("<32I", app, table_base)
        if t[0] != 6:
            raise ValueError(f"count {t[0]} != 6 at table_base {table_base:#x}")
        rows = [list(t[8 + 4 * k:12 + 4 * k]) for k in range(6)]
        entry = [
            (0x100, rows[0][0]),
            (hole[1], rows[0][1]),
            (t[5], hole[0]),
            (t[6], rows[0][2]),
            (t[2], t[3]),
            (t[3], app_size_sectors),
        ]
        stages = [entry]
        for k in range(1, 6):
            rs = [
                (rows[k - 1][0], rows[k][0]),
                (rows[k - 1][1], rows[k][1]),
                (rows[k - 1][2], rows[k][2]),
            ]
            if k == 1:
                rs.append(hole)
            stages.append(rs)
        expected = list(struct.unpack_from("<6I", app, expected_base))
        return t, rows, stages, expected

    def sum_ranges(app, ranges):
        return [sum(sum(app[s * 0x200:e * 0x200]) for s, e in rngs) & 0xFFFF for rngs in ranges]

    t_stock, rows_stock, ranges_stock, exp_stock = derive_model(stock_app)
    t_sig, rows_sig, ranges_sig, exp_sig = derive_model(signed_app)
    chk("3.table_header", t_stock[0] == 6 and t_stock[1] == 0x98400500 and list(t_stock[2:7]) == [0x71BD, 0x71BE, 7, 0x49ED, 0x6AEB],
        f"count={t_stock[0]} mask={t_stock[1]:#x} t2..6={[hex(x) for x in t_stock[2:7]]}")
    chk("3.table_rows_stock",
        rows_stock == [[0x5CC, 0x5770, 0x6B32, 0xE68858], [0x69D, 0x5791, 0x6B65, 0xE6A22C],
                       [0xF69, 0x58C2, 0x6BD6, 0xFD1138], [0x1FFF, 0x5C79, 0x701E, 0x13AB6EC],
                       [0x3360, 0x6107, 0x70BE, 0x14DA2A4], [0x49ED, 0x6AEB, 0x71BD, 0x14FB780]],
        str(rows_stock))
    chk("3.entry_ranges_stock", ranges_stock[0] == ENTRY_RANGES, str(ranges_stock[0]))
    chk("3.expected_words_stock", exp_stock == [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757],
        [hex(x) for x in exp_stock])
    chk("3.expected_words_signed", exp_sig == [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9671, 0xB757],
        [hex(x) for x in exp_sig])
    sums_stock = sum_ranges(stock_app, ranges_stock)
    sums_sig = sum_ranges(signed_app, ranges_sig)
    chk("3.stock_sums_equal_expected", sums_stock == exp_stock, [hex(x) for x in sums_stock])
    chk("3.signed_sums_equal_expected", sums_sig == exp_sig, [hex(x) for x in sums_sig])
    chk("3.only_stage29_changed", sums_stock[:4] == sums_sig[:4] and sums_stock[5] == sums_sig[5] and sums_stock[4] != sums_sig[4],
        f"stage29 {sums_stock[4]:#06x} -> {sums_sig[4]:#06x}")
    # stage 11 hole is load-bearing
    stage11_no_hole = sum(sum(signed_app[s * 0x200:e * 0x200]) for s, e in ranges_sig[1][:3]) & 0xFFFF
    hole_val = sum(signed_app[HOLE[0] * 0x200:HOLE[1] * 0x200]) & 0xFFFF
    chk("3.stage11_hole_required", stage11_no_hole != 0xBDE6 and (stage11_no_hole + hole_val) & 0xFFFF == 0xBDE6,
        f"no-hole={stage11_no_hole:#06x} hole={hole_val:#06x} with={((stage11_no_hole+hole_val)&0xFFFF):#06x}")
    chk("3.hole_sector_literals", (0x98B3FF >> 9) == 0x4C59 and (0xADA280 >> 9) == 0x56D1)
    # tiling proof
    pieces = sorted(p for rngs in ranges_sig for p in rngs)
    tile_ok = pieces[0][0] == 0x100 and pieces[-1][1] == APP_SIZE // 0x200
    cur = pieces[0][0]
    for s, e in pieces:
        if s != cur or e <= s:
            tile_ok = False
            break
        cur = e
    chk("3.ranges_tile_20000_to_app_end", tile_ok and cur == APP_SIZE // 0x200,
        f"pieces={len(pieces)} sectors [{pieces[0][0]:#x},{pieces[-1][1]:#x})")
    chk("3.stage_counts", [len(r) for r in ranges_sig] == [6, 4, 3, 3, 3, 3],
        str([len(r) for r in ranges_sig]))
    # changed positions vs summed ranges
    def in_ranges(byte_off, ranges):
        return any(s * 0x200 <= byte_off < e * 0x200 for s, e in ranges)
    chk("3.v1_and_word_outside_all_ranges",
        not any(in_ranges(0x9A0, r) for r in ranges_sig) and
        not any(in_ranges(0xBA4, r) for r in ranges_sig))
    chk("3.v3_inside_stage29_A", in_ranges(0x486228, [ranges_sig[4][0]]),
        f"stage29.A={ranges_sig[4][0]}")
    # cross-check flash_gate.stage_ranges via subprocess only
    code = (
        "import sys,json; sys.path.insert(0,'scripts/images'); import flash_gate; "
        "stock=open('firmware/original/2.00/FPUPDATE.DAT','rb').read(); "
        "app=stock[0x08FE3D20:0x08FE3D20+0xE38400]; "
        "print(json.dumps(flash_gate.stage_ranges(app)))"
    )
    p = subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT, capture_output=True, text=True)
    gate_ranges = json.loads(p.stdout) if p.returncode == 0 else None
    ours = [[[s, e] for s, e in rngs] for rngs in ranges_stock]
    chk("3.flash_gate_stage_ranges_subprocess", p.returncode == 0 and gate_ranges == ours,
        f"rc={p.returncode} stderr={p.stderr.strip()!r}")
    # static mutants
    _, _, ranges_m_expected, exp_m = derive_model(stock_app, expected_base=0xB98)
    sums_m = sum_ranges(stock_app, ranges_m_expected)
    chk("3.mutant.expected_word_address_plus4", sums_m != exp_m, f"mismatches={sum(1 for a,b in zip(sums_m, exp_m) if a!=b)}")
    try:
        _, _, ranges_m_base, _ = derive_model(stock_app, table_base=0xB04)
        base_diff = ranges_m_base != ranges_stock
    except Exception as e:
        base_diff = True
        print(f"3.mutant.table_base_plus4 exception: {e}")
    chk("3.mutant.table_base_plus4", base_diff)
    _, _, ranges_m_hole, exp_m_hole = derive_model(stock_app, hole=(0x4C59, 0x56D2))
    sums_m_hole = sum_ranges(stock_app, ranges_m_hole)
    chk("3.mutant.hole_end_plus1_sector", sums_m_hole[1] != exp_m_hole[1],
        f"stage11 {sums_m_hole[1]:#06x} vs {exp_m_hole[1]:#06x}")
    _, _, ranges_m_end, exp_m_end = derive_model(stock_app, app_size_sectors=0x71C1)
    sums_m_end = sum_ranges(stock_app, ranges_m_end)
    chk("3.mutant.entry_range6_end_minus1_sector", sums_m_end[0] != exp_m_end[0],
        f"stage9 {sums_m_end[0]:#06x} vs {exp_m_end[0]:#06x}")

    # Entry-verifier emulation
    print("\nEntry verifier 0x40000338 emulation (stage 9):")
    e_stock = run_entry_verifier(stock_app)
    e_signed = run_entry_verifier(signed_app)
    print(f"  stock:   {e_stock['result']} adc={e_stock['adc']:#x} rom={[(hex(a),hex(b),hex(c)) for a,b,c in e_stock['rom']]}")
    print(f"  signed:  {e_signed['result']} adc={e_signed['adc']:#x} rom={[(hex(a),hex(b),hex(c)) for a,b,c in e_signed['rom']]}")
    chk("3.entry_emul.stock_accept", e_stock["result"] == ("accept", 0x8E05, 0x8E05) and e_stock["err"] is None)
    chk("3.entry_emul.signed_accept", e_signed["result"] == ("accept", 0x8E05, 0x8E05) and e_signed["err"] is None)
    chk("3.entry_emul.ranges_match", [(a, b) for a, b, _ in e_signed["rom"]] == ENTRY_ROM_RANGES,
        str([(hex(a), hex(b)) for a, b, _ in e_signed["rom"]]))
    ram_part = sum(signed_app[0x100 * 0x200:0x200 * 0x200]) & 0xFFFF
    chk("3.entry_emul.ram_subrange", ram_part == 0xFAF5 and
        ((ram_part + sum(v for _, _, v in e_signed["rom"])) & 0xFFFF) == 0x8E05,
        f"RAM [0x100,0x200) sum={ram_part:#06x}; + ROM returns {sum(v for _,_,v in e_signed['rom']):#06x} -> 0x8E05")
    chk("3.entry_emul.adc_partial", e_stock["adc"] == 0x39310 and e_signed["adc"] == 0x39310,
        f"{e_stock['adc']:#x}")
    # negative / address / base / branch mutants
    flip = bytearray(signed_app); flip[0x30000] ^= 1
    e_flip = run_entry_verifier(bytes(flip))
    e_word = run_entry_verifier(signed_app, patch_words={0xB94: 0x8E06})
    e_addr = run_entry_verifier(signed_app, patch_words={0x590: 0xE2822003})
    e_base = run_entry_verifier(signed_app, patch_words={0x7A4: 0x3F000474})
    e_branch = run_entry_verifier(signed_app, patch_words={0x59C: 0x1A000011})
    for nm, res, want in [
        ("summed_byte_flip_0x30000", e_flip, "reject"),
        ("expected_word_value_0x8E06", e_word, "reject"),
        ("address_mutant_add#7->#3", e_addr, "reject"),
        ("base_mutant_literal_0x7A4-0x200", e_base, "reject"),
        ("branch_mutant_beq->bne", e_branch, "reject"),
    ]:
        print(f"  mutant {nm}: {res['result']} err={res['err']}")
        chk(f"3.entry_emul.mutant.{nm}", res["result"] is not None and res["result"][0] == want and res["err"] is None,
            str(res["result"]))
    # header +0x1C is a null on the stage-9 compare path (verifier uses in-slice literals)
    e_hdr = run_entry_verifier(signed_app, hdr_words={0x1C: 0xE37C00})
    e_hdr0 = run_entry_verifier(signed_app, hdr_words={0x1C: 0})
    chk("3.entry_emul.header_0x1C_is_null_on_compare", e_hdr["result"] == ("accept", 0x8E05, 0x8E05),
        "in-slice literals at 0x400007A4/7A8 drive range-6 end (T-476); header AD4 not used by compare")
    chk("3.entry_emul.header_0x1C_zero_early_fail", e_hdr0["result"] == ("reject_early", 0x40000768, 0),
        f"AD4=0 hits 0x40000344 beq 0x40000768; result={e_hdr0['result']}")

    # thrMboot loop emulation (model substitution documented above)
    print("\nthrMboot 0x4000F064 loop emulation (hook+8 RAM-leg model; .bss zeroed first):")
    t_stock_run = run_thrmboot(stock_app)
    t_sig_run = run_thrmboot(signed_app)
    print(f"  stock:  status={t_stock_run['status']} compares={[(hex(e),hex(a)) for e,a in t_stock_run['compares']]}")
    print(f"  signed: status={t_sig_run['status']} compares={[(hex(e),hex(a)) for e,a in t_sig_run['compares']]}")
    print(f"  signed bands={[(hex(a),hex(b)) for a,b in t_sig_run['bands']]}")
    chk("3.thr_emul.stock_loop_done", t_stock_run["status"] == "loop_done" and t_stock_run["err"] is None)
    chk("3.thr_emul.signed_loop_done", t_sig_run["status"] == "loop_done" and t_sig_run["err"] is None)
    chk("3.thr_emul.compares_match_expected",
        [e for e, _ in t_sig_run["compares"]] == [0xBDE6, 0xCD8F, 0xD350, 0x9671, 0xB757],
        str([hex(e) for e, _ in t_sig_run["compares"]]))
    chk("3.thr_emul.acc_low16_match",
        all((e & 0xFFFF) == (a & 0xFFFF) for e, a in t_sig_run["compares"]))
    chk("3.thr_emul.signed_bands", len(t_sig_run["bands"]) == 16,
        f"count={len(t_sig_run['bands'])}")
    # negative: leave stock expected word at 0xBA4 against candidate V3 content -> hang at F290
    t_badword = run_thrmboot(signed_app, expected_override={0xBA4: 0x9677})
    print(f"  mutant expected_word_stock_0x9677: status={t_badword['status']} stage={t_badword['stage']}")
    chk("3.thr_emul.mutant.expected_word_mismatch_hang",
        t_badword["status"] == "hang" and t_badword["stage"] == 29,
        f"status={t_badword['status']} stage={t_badword['stage']}")
    # negative: flip byte in stage-29 A band -> hang
    t_flip_app = bytearray(signed_app); t_flip_app[0x486300] ^= 1
    t_badbyte = run_thrmboot(bytes(t_flip_app))
    print(f"  mutant stage29_byte_flip: status={t_badbyte['status']} stage={t_badbyte['stage']}")
    chk("3.thr_emul.mutant.stage29_byte_flip_hang",
        t_badbyte["status"] == "hang" and t_badbyte["stage"] == 29,
        f"status={t_badbyte['status']} stage={t_badbyte['stage']}")

    # ------------------------------------------------------------------
    section("CHECK 4 — checksum1/checksum2 (+0x42/+0x44), updater and boot reader")
    def checksum12(app, split=0x40000):
        return sum(app[:split]) & 0xFFFF, sum(app[split:]) & 0xFFFF

    s2_app = sitting2[APP_OFF:APP_OFF + APP_SIZE]
    c_stock = checksum12(stock_app)
    c_uns = checksum12(unsigned_app)
    c_sig = checksum12(signed_app)
    c_sit = checksum12(s2_app)
    print(f"checksum1/2 split 0x40000: stock={c_stock[0]:#06x}/{c_stock[1]:#06x} "
          f"unsigned={c_uns[0]:#06x}/{c_uns[1]:#06x} signed={c_sig[0]:#06x}/{c_sig[1]:#06x} "
          f"Sitting-2={c_sit[0]:#06x}/{c_sit[1]:#06x}")
    chk("4.stock_checksum12", c_stock == (0x3828, 0x3FA3))
    chk("4.unsigned_checksum12", c_uns == (0x3823, 0x3F9D))
    chk("4.signed_checksum12", c_sig == (0x3823, 0x3F9D))
    chk("4.sitting2_checksum12_ground_truth", c_sit == (0x3829, 0x8B36),
        "Sitting-2 +0x44 live-read 0x8B36; stock +0x42/44 ground truth")
    chk("4.deltas", ((c_sig[0] - c_stock[0]) & 0xFFFF, (c_sig[1] - c_stock[1]) & 0xFFFF) == (0xFFFB, 0xFFFA),
        "cksum1 -5 = V1(+1)+word(-6); cksum2 -6 = V3")
    for split in (0x4000, 0x8000):
        cs = checksum12(stock_app, split)
        ct = checksum12(s2_app, split)
        chk(f"4.split_negative_control_{split:#x}", cs != c_stock and ct != c_sit,
            f"stock={cs[0]:#06x}/{cs[1]:#06x} sitting2={ct[0]:#06x}/{ct[1]:#06x}")
    # instruction pins
    helper_pins = {
        0x40057D40: 0xE3A03000, 0x40057D44: 0xE1A02003, 0x40057D48: 0xEA000002,
        0x40057D4C: 0xE7D0C003, 0x40057D50: 0xE2833001, 0x40057D54: 0xE082200C,
        0x40057D58: 0xE1530001, 0x40057D5C: 0x1AFFFFFA, 0x40057D60: 0xE6FF0072,
        0x40057D64: 0xE12FFF1E,
    }
    updater_pins = {
        0x405EF204: 0xE3530006, 0x405EF220: 0x13A02901, 0x405EF230: 0xE58D301C,
        0x405EF330: 0xE59D201C, 0x405EF334: 0xE59D300C, 0x405EF338: 0xE1530002,
        0x405EF350: 0x31A07006, 0x405EF354: 0x20637002, 0x405EF360: 0xE59F32B4,
        0x405EF364: 0xE12FFF33, 0x405EF368: 0xE08AA000, 0x405EF37C: 0xE59F3298,
        0x405EF388: 0xE12FFF33, 0x405EF394: 0xE58D3014, 0x405EF5A0: 0xE3A00003,
        0x405EF5A8: 0xE12FFF3C, 0x405EF61C: 0x40057D40,
    }
    boot_pins = {
        0x4002A174: 0xE3700001, 0x4002A178: 0xE92D4008, 0x4002A180: 0x1A00000B,
        0x4002A184: 0xEB00B710, 0x4002A188: 0xE59F3060, 0x4002A194: 0x03A01022,
        0x4002A198: 0xE7D32081, 0x4002A19C: 0xE0833081, 0x4002A1A0: 0xE5D33001,
        0x4002A1A4: 0xE1822403, 0x4002A1A8: 0xE59F3044, 0x4002A1AC: 0xE1D314B0,
        0x4002A1C4: 0xE1510002, 0x4002A1C8: 0x0A000006, 0x4002A1D8: 0xE59F001C,
        0x4002A1E0: 0xE3A00001, 0x4002A1E8: 0xE3A00000, 0x4002A1EC: 0xE8BD8008,
        0x4002A1F0: 0x40000C80, 0x4002A1F4: 0x40000C00, 0x4002A1F8: 0x88888888,
    }
    chk("4.helper_pins", not pins(stock_app, 0x40000000, helper_pins), f"{len(helper_pins)} words")
    chk("4.updater_pins", not pins(stock_app, 0x40000000, updater_pins), f"{len(updater_pins)} words")
    chk("4.boot_reader_pins", not pins(stock_app, 0x40000000, boot_pins), f"{len(boot_pins)} words")
    chk("4.updater_op3_literal", va_word(stock_app, 0x405EF610) == 0x413E4684 and va_word(stock_app, 0x405EF61C) == 0x40057D40,
        "op-3 dispatch target [*(0x413E4684)+0x60] outside APP slice")
    # tail 0x878 emulation and final hook 0x4002A174 emulation
    c00, c40, hdr_ok, ctx_ok = run_tail_878(stock_app)
    print(f"tail 0x40000878: C00={c00:#x} C40={c40:#x} hdr_copy={hdr_ok} ctx_copy={ctx_ok}")
    chk("4.tail878_seeds_accumulators", c00 == 0 and c40 == 0x39310 and hdr_ok and ctx_ok)
    entry_partial = e_signed["adc"] & 0xFFFF
    bands_sum = sum(sums_sig[1:]) & 0xFFFF
    chk("4.final_accumulator_arithmetic",
        ((entry_partial + bands_sum) & 0xFFFF) == c_sig[1] and entry_partial == 0x9310,
        f"entry_partial={entry_partial:#06x} + stage_bands={bands_sum:#06x} = {((entry_partial+bands_sum)&0xFFFF):#06x} == checksum2")
    f_cand = run_final_hook(signed_app, c_sig[1], c_sig[1], 0, 0)
    f_stock = run_final_hook(stock_app, c_stock[1], c_stock[1], 0, 0)
    f_mismatch = run_final_hook(signed_app, c_sig[1], c_stock[1], 0, 0)
    f_alt = run_final_hook(signed_app, c_sig[1], c_stock[1], 2, c_sig[1])
    f_alt_mismatch = run_final_hook(signed_app, c_sig[1], c_stock[1], 2, c_stock[1])
    # address/base mutants: shift the header-copy base (0x4002A1F0) or accumulator
    # base (0x4002A1F4) literals; both must turn the matching candidate into a failure.
    f_hdr_base = run_final_hook(signed_app, c_sig[1], c_sig[1], 0, 0,
                                patch_words={0x2A1F0: 0x40000C7F})
    f_acc_base = run_final_hook(signed_app, c_sig[1], c_sig[1], 0, 0,
                                patch_words={0x2A1F4: 0x40000C02})
    for nm, res in [("candidate_match", f_cand), ("stock_match", f_stock),
                    ("candidate_vs_stock_hdr44", f_mismatch), ("alt_plus48", f_alt),
                    ("alt_plus48_vs_stock", f_alt_mismatch),
                    ("mutant_hdr_base", f_hdr_base), ("mutant_acc_base", f_acc_base)]:
        print(f"final hook 0x4002A174 {nm}: r0={res[0]} logs={[hex(x) for x in res[1]]}")
    chk("4.final_hook_candidate_pass", f_cand == (0, []))
    chk("4.final_hook_stock_pass", f_stock == (0, []))
    chk("4.final_hook_mismatch_fails", f_mismatch[0] == 1 and len(f_mismatch[1]) == 1)
    chk("4.final_hook_alt_plus48", f_alt == (0, []))
    chk("4.final_hook_alt_plus48_mismatch", f_alt_mismatch[0] == 1 and len(f_alt_mismatch[1]) == 1)
    chk("4.final_hook_mutant_hdr_base", f_hdr_base[0] == 1 and len(f_hdr_base[1]) == 1,
        "header copy base 0x40000C80 -> 0x40000C7F shifts loaded checksum word")
    chk("4.final_hook_mutant_acc_base", f_acc_base[0] == 1 and len(f_acc_base[1]) == 1,
        "accumulator base 0x40000C00 -> 0x40000C02 reads [0x40000C42] instead of [0x40000C40]")
    # per-stage path (r0 != -1): compare ldrh[C00] with r0; sentinel 0x88888888 passes;
    # both paths clear [C00].
    s_match = run_stage_hook(signed_app, 0x9671, 0x9671)
    s_mismatch = run_stage_hook(signed_app, 0x9671, 0x9677)
    s_sentinel = run_stage_hook(signed_app, 0x88888888, 0x1234)
    print(f"stage hook 0x4002A174 match={s_match[0]} logs={len(s_match[1])} C00={s_match[2]:#x}; "
          f"mismatch={s_mismatch[0]} logs={[hex(x) for x in s_mismatch[1]]} C00={s_mismatch[2]:#x}; "
          f"sentinel={s_sentinel[0]} logs={len(s_sentinel[1])} C00={s_sentinel[2]:#x}")
    chk("4.stage_hook_match_passes_and_clears", s_match == (0, [], 0))
    chk("4.stage_hook_mismatch_fails_and_clears",
        s_mismatch[0] == 1 and len(s_mismatch[1]) == 1 and s_mismatch[2] == 0)
    chk("4.stage_hook_sentinel_passes", s_sentinel == (0, [], 0),
        "r0=0x88888888 sentinel branch at 0x4002A1CC; unreachable on final path (16-bit r2)")
    # final hook address/range mutant: seed wrong accumulator slot / wrong header field
    f_addr = run_final_hook(signed_app, c_stock[1], c_sig[1], 0, 0)
    chk("4.final_hook_mutant_accumulator_stock", f_addr[0] == 1,
        "stock accumulator 0x3FA3 vs candidate header 0x3F9D fails")

    # ------------------------------------------------------------------
    section("CHECK 5 — 2x2x2 signature matrix (openssl + pure-Python RSA) and AbilityWiFi pins")
    owner_pub = parse_rsa_pub_pem(OWNER_PUB)
    stock_pub = parse_rsa_pub_pem(STOCK_PUB)
    for nm, pub, path in [("owner", owner_pub, OWNER_PUB), ("stock", stock_pub, STOCK_PUB)]:
        print(f"{nm} key: modulus={len(pub[0].to_bytes((pub[0].bit_length()+7)//8,'big'))} B e={pub[1]} DER={len(pub[2])} B")
    chk("5.key_shapes", all(p[1] == 65537 and p[0].bit_length() == 2048 for p in (owner_pub, stock_pub)))
    stock_blob = stock[:TRAILER_T] + stock[TRAILER_T + 0x100:TRAILER_T + 0x500]
    cand_blob = signed[:TRAILER_T] + signed[TRAILER_T + 0x100:TRAILER_T + 0x500]
    chk("5.blob_identity", cand_blob == unsigned[:TRAILER_T] + unsigned[TRAILER_T + 0x100:TRAILER_T + 0x500],
        f"cand_blob {len(cand_blob)} B sha={sha256_bytes(cand_blob)}")
    stock_v = stock[TRAILER_T:TRAILER_T + 0x100]
    cand_v = signed[TRAILER_T:TRAILER_T + 0x100]
    chk("5.v_slot_identity", cand_v == owner_v and len(cand_v) == 256 and len(stock_v) == 256)
    with tempfile.TemporaryDirectory(prefix="t483-sig-") as td:
        td = Path(td)
        files = {
            "stock_blob": stock_blob, "cand_blob": cand_blob,
            "stock_V": stock_v, "owner_V": cand_v,
        }
        for nm, data in files.items():
            (td / nm).write_bytes(data)
        keys = {"stock_key": STOCK_PUB, "owner_key": OWNER_PUB}
        rows = []
        for blob_name, blob in [("stock_blob", stock_blob), ("cand_blob", cand_blob)]:
            for sig_name, sig in [("stock_V", stock_v), ("owner_V", cand_v)]:
                for key_name, key in [("stock_key", stock_pub), ("owner_key", owner_pub)]:
                    proc = subprocess.run(
                        ["openssl", "dgst", "-sha256", "-verify", str(keys[key_name]),
                         "-signature", str(td / sig_name), str(td / blob_name)],
                        capture_output=True, text=True,
                    )
                    ossl_ok = proc.returncode == 0 and "Verified OK" in proc.stdout
                    py_ok = rsa_pkcs1_sha256_verify(key, sig, blob)
                    rows.append((blob_name, sig_name, key_name, ossl_ok, py_ok, proc.returncode,
                                 proc.stdout.strip(), proc.stderr.strip()))
        expected_pass = {
            ("stock_blob", "stock_V", "stock_key"),
            ("cand_blob", "owner_V", "owner_key"),
        }
        print("signature matrix:")
        all_match = True
        for blob_name, sig_name, key_name, ossl_ok, py_ok, rc, out, err in rows:
            want = (blob_name, sig_name, key_name) in expected_pass
            all_match &= (ossl_ok == want and py_ok == want)
            print(f"  {blob_name:10s} {sig_name:7s} {key_name:9s} openssl={'OK' if ossl_ok else 'FAIL'} "
                  f"rc={rc} py={'OK' if py_ok else 'FAIL'} stdout={out!r}")
        chk("5.matrix_openssl_and_python", all_match,
            "only stock/stock/stock and cand/owner/owner pass")
        # explicit flipped-signature mutant
        bad_sig = bytes([cand_v[0] ^ 1]) + cand_v[1:]
        (td / "bad_V").write_bytes(bad_sig)
        proc = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(OWNER_PUB),
                               "-signature", str(td / "bad_V"), str(td / "cand_blob")],
                              capture_output=True, text=True)
        chk("5.mutant_flipped_V_byte", proc.returncode != 0 and not rsa_pkcs1_sha256_verify(owner_pub, bad_sig, cand_blob),
            f"openssl rc={proc.returncode}")
    # AbilityWiFi static pins
    magic = elf32_read_va(ABILITY, 0x1BE498, 32)
    path = elf32_read_va(ABILITY, 0x1662C8, 16)
    chk("5.ability_magic", magic == bytes.fromhex("201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201"),
        magic.hex())
    chk("5.ability_key_path", path == b"/etc/.bpub.pem\x00\x00", repr(path))
    w74f30 = struct.unpack_from("<I", elf32_read_va(ABILITY, 0x74F30, 4), 0)[0]
    w74f34 = struct.unpack_from("<I", elf32_read_va(ABILITY, 0x74F34, 4), 0)[0]
    w74f38 = struct.unpack_from("<I", elf32_read_va(ABILITY, 0x74F38, 4), 0)[0]
    chk("5.ability_magic_compare_pins", w74f30 == 0xE30E1498 and w74f34 == 0xE340101B and w74f38 == 0xE3A02020,
        f"{w74f30:#x} {w74f34:#x} {w74f38:#x} -> movw/movt 0x1BE498, len 0x20")
    w76484 = struct.unpack_from("<I", elf32_read_va(ABILITY, 0x76484, 4), 0)[0]
    w76488 = struct.unpack_from("<I", elf32_read_va(ABILITY, 0x76488, 4), 0)[0]
    chk("5.ability_path_constant_pins", w76484 == 0xE30632C8 and w76488 == 0xE3403016,
        f"{w76484:#x} {w76488:#x} -> movw/movt 0x1662C8 (/etc/.bpub.pem copy)")
    print("AbilityWiFi: path /etc/.bpub.pem at 0x1662C8; 32-byte magic compare at 0x74F30..0x74F3C; "
          "path copy at 0x76484..0x76490; stock key SHA=51527686...9c22")

    # ------------------------------------------------------------------
    section("CHECK 6 — V1/V3 version parse/gate, callers, emulation matrix, mutants")
    stock_str = stock_app[0x984:0x9B0]
    signed_str = signed_app[0x984:0x9B0]
    print(f"APP 0x984 stock={stock_str!r}")
    print(f"APP 0x984 signed={signed_str!r}")
    chk("6.v1_string_stock", stock_str == b"FFSD_BRN:KC36D10 v2.0x00.0x06@HW_KC36D10_B0\x00", repr(stock_str))
    chk("6.v1_string_signed", signed_str == b"FFSD_BRN:KC36D10 v2.0x00.0x07@HW_KC36D10_B0\x00", repr(signed_str))
    chk("6.v1_container_offset", signed[APP_OFF + 0x9A0] == 0x37 and unsigned[APP_OFF + 0x9A0] == 0x37 and stock[APP_OFF + 0x9A0] == 0x36,
        f"container {APP_OFF + 0x9A0:#x}")
    chk("6.v3_container_offset", signed[APP_OFF + 0x486228:APP_OFF + 0x48622C] == struct.pack("<I", 0xE3530000)
        and stock[APP_OFF + 0x486228:APP_OFF + 0x48622C] == struct.pack("<I", 0xE3530006),
        f"container {APP_OFF + 0x486228:#x}")
    chk("6.v3_neighbours_unchanged",
        signed_app[0x486224:0x486228] == struct.pack("<I", 0xE5D43009) and
        signed_app[0x48622C:0x486230] == struct.pack("<I", 0x9A000006),
        "ldrb r3,[r4,#9] and bls 0x4048624C unchanged")
    # parser/gate pins and callers
    gate_pins = {
        0x40486090: 0xE3A03002, 0x40486094: 0xE3A02006, 0x40486098: 0xE3A06000,
        0x404860A0: 0xE5C43003, 0x404860A4: 0xE5C42005, 0x404860AC: 0xE5C46004,
        0x40486104: 0xE1A00008, 0x40486114: 0xEB04A172,
        0x40486134: 0xE5C43007, 0x40486138: 0xE5C41008, 0x4048613C: 0xE5C42009, 0x40486140: 0xE5C4000A,
        0x404861B4: 0xE3150020, 0x404861B8: 0x0A00000E, 0x404861BC: 0xE5D4300A,
        0x404861C0: 0xE3530000, 0x404861C4: 0x0A000001, 0x404861C8: 0xE3560000,
        0x404861CC: 0x1A000009, 0x404861D0: 0xE3A02008, 0x404861D4: 0xE3A03006,
        0x404861D8: 0xE5C42001, 0x404861DC: 0xE58D2000, 0x404861E0: 0xE5C43002,
        0x404861E4: 0xE59F108C, 0x404861E8: 0xE3A02D81, 0x404861EC: 0xE59F00C8,
        0x404861F0: 0xEBEDF79B, 0x404861F4: 0xEA00001B,
        0x404861F8: 0xE5D43003, 0x404861FC: 0xE3530000, 0x40486200: 0x0A00000A,
        0x40486204: 0xE5D43007, 0x40486208: 0xE3530001, 0x4048620C: 0x9A00000E,
        0x40486210: 0xE3530002, 0x40486214: 0x1A000005, 0x40486218: 0xE5D43008,
        0x4048621C: 0xE3530000, 0x40486220: 0x1A000002, 0x40486224: 0xE5D43009,
        0x40486228: 0xE3530006, 0x4048622C: 0x9A000006, 0x40486230: 0xE59F0088,
        0x40486244: 0xE3A00000, 0x4048624C: 0xE3A02005, 0x40486268: 0xE3A00001,
        0x4048626C: 0xE28DD014,
    }
    chk("6.gate_instruction_pins", not pins(stock_app, 0x40000000, gate_pins), f"{len(gate_pins)} words")
    chk("6.gate_mutant_word", va_word(signed_app, 0x40486228) == 0xE3530000 and va_word(signed_app, 0x4048622C) == 0x9A000006,
        "0x40486228 cmp r3,#0; 0x4048622C bls 0x4048624C")
    parser_pins = {
        0x405AE6E4: 0xE92D4FF0, 0x405AE6E8: 0xE1A04000, 0x405AE720: 0xE1A00004,
        0x405AE724: 0xE3A01010, 0x405AE728: 0xEBEE435F,
    }
    chk("6.parser_instruction_pins", not pins(stock_app, 0x40000000, parser_pins), f"{len(parser_pins)} words")
    chk("6.parser_strings", stock_app[0xBE1056:0xBE105F] == b"FFSD_BRN:" and stock_app[0xBE109D:0xBE10A4] == b"KC36D10",
        "parser literal strings at 0x40BE1056 / 0x40BE109D")
    # caller census
    caller_expect = {
        "gate_0x40485F08": (0x40485F08, [0x40486B8C, 0x40498ED0, 0x40499048]),
        "parser_0x405AE6E4": (0x405AE6E4, [0x40486114]),
        "worker_0x40485D00": (0x40485D00, [0x40486BE0, 0x404990E0]),
        "skipfw_0x404862C8": (0x404862C8, [0x40498E78]),
        "builder_0x405ADE18": (0x405ADE18, [0x40485E70, 0x405AEE14, 0x405AEE40]),
        "engine_0x405EFDDC": (0x405EFDDC, []),
    }
    for nm, (target, want) in caller_expect.items():
        got = scan_bl_callers(stock_app, target)
        chk(f"6.callers.{nm}", got == want, f"got={[hex(x) for x in got]} want={[hex(x) for x in want]}")
    lit_gate = scan_literal_refs(stock_app, 0x40485F08)
    lit_parser = scan_literal_refs(stock_app, 0x405AE6E4)
    lit_engine = scan_literal_refs(stock_app, 0x405EFDDC)
    chk("6.literal_refs", lit_gate == [] and lit_parser == [] and lit_engine == [0x405F966C, 0x405F9AF8],
        f"gate={lit_gate} parser={lit_parser} engine={[hex(x) for x in lit_engine]}")
    for nm, target in [("gate", 0x40485F08), ("parser", 0x405AE6E4), ("preinstall_verify", 0x40583FC0)]:
        mw, mt = scan_movw_movt_refs(stock_app, target)
        chk(f"6.movw_movt.{nm}", mw == [] and mt == [],
            f"MOVW low16={target & 0xFFFF:#x}: {len(mw)} hits; MOVT high16={target >> 16:#x}: {len(mt)} hits "
            "(no data-flow analysis; computed/table dispatch not excluded)")
    # pre-install verify-before-version order (T-404/T-405)
    pre_pins = {
        0x40498EA8: 0xEB03AC44, 0x40498EBC: 0xE3570000, 0x40498EC0: 0x1A000005,
        0x40498ED0: 0xEBFFB40C, 0x40583FC0: 0xE92D4037, 0x40583FF8: 0xEBFD1877,
        0x40584004: 0x1A000014,
    }
    chk("6.preinstall_verify_before_gate", not pins(stock_app, 0x40000000, pre_pins),
        "0x40498EA8 bl 0x40583FC0 (verify); 0x40498EC0 bne; 0x40498ED0 bl 0x40485F08 (gate)")
    print("V1/V3 semantics: gate prologue sets CurrVer=(2,0,6); candidate V3 changes cmp #6 -> cmp #0 "
          "so rev 0 -> Older, rev 1..255 -> OK; stock gate refuses rev 0..6, accepts rev >=7.")
    # CurrVer trace
    cv = run_currver_prologue(signed_app)
    chk("6.currver_trace", cv == [2, 0, 6], f"after 0x40486090..0x404860AC: {cv}")
    # gate matrix
    stock_matrix = {
        (2, 0, 6): 1, (2, 0, 7): 0, (2, 0, 0): 1, (2, 0, 1): 1,
        (1, 0, 7): 1, (3, 0, 0): 0, (2, 1, 0): 0, (2, 0, 5): 1,
    }
    cand_matrix = {
        (2, 0, 6): 0, (2, 0, 7): 0, (2, 0, 0): 1, (2, 0, 1): 0,
        (1, 0, 7): 1, (3, 0, 0): 0, (2, 1, 0): 0, (2, 0, 5): 0,
    }
    print("gate matrix (curr=(2,0,6), verdict 0=OK/accept, 1=Older/refuse):")
    for nm, appb, want_map in [("stock", stock_app, stock_matrix), ("candidate", signed_app, cand_matrix)]:
        for new, want in want_map.items():
            got, logs = run_gate(appb, (2, 0, 6), new)
            print(f"  {nm:9s} new={new} -> {got} (want {want}) logs={len(logs)}")
            chk(f"6.gate_emul.{nm}.{new}", got == want)
    # unreachable CurrVer major 0 shortcut
    got0, _ = run_gate(signed_app, (0, 0, 0), (2, 0, 0))
    chk("6.gate_emul.currver_major0_shortcut", got0 == 0, "CurrVer [r4+3]==0 -> OK before NewVer checks")
    # normal candidate refuses NewVer major 0 (needed for the CurrVer-load address mutant)
    got_maj0, _ = run_gate(signed_app, (2, 0, 6), (0, 0, 7))
    chk("6.gate_emul.candidate.new_major0_refused", got_maj0 == 1, f"new=(0,0,7) -> {got_maj0}")
    # gate mutants (including address/base mutants)
    mutants = [
        ("cmp#5_new205", signed_app, (2, 0, 6), (2, 0, 5), {0x486228: 0xE3530005}, 1),
        ("cmp#7_new207", signed_app, (2, 0, 6), (2, 0, 7), {0x486228: 0xE3530007}, 1),
        ("branch_bhi_new200", signed_app, (2, 0, 6), (2, 0, 0), {0x48622C: 0x8A000006}, 0),
        ("addr_rev_ldr#8_new207", signed_app, (2, 0, 6), (2, 0, 7), {0x486224: 0xE5D43008}, 1),
        ("addr_major_ldr#8_new207", signed_app, (2, 0, 6), (2, 0, 7), {0x486204: 0xE5D43008}, 1),
        ("addr_currver_ldr#7_new007", signed_app, (2, 0, 6), (0, 0, 7), {0x4861F8: 0xE5D43007}, 0),
    ]
    for nm, appb, curr, new, patch, want in mutants:
        got, logs = run_gate(appb, curr, new, patch_words=patch)
        print(f"  mutant {nm}: new={new} -> {got} (want {want}) logs={len(logs)}")
        chk(f"6.gate_mutant.{nm}", got == want)

    # ------------------------------------------------------------------
    section("CHECK 7 — flash_gate.py mandatory floor (subprocess) and cross-check")
    gate_runs = {}
    for nm, path in [("signed", SIGNED), ("unsigned", UNSIGNED), ("stock", STOCK), ("sitting2", SITTING2)]:
        proc = subprocess.run([sys.executable, "-B", str(FLASH_GATE), str(path)],
                              cwd=ROOT, capture_output=True, text=True)
        gate_runs[nm] = proc
        print(f"--- flash_gate {nm} rc={proc.returncode} stderr={proc.stderr!r} ---")
        print(proc.stdout)
    chk("7.gate.signed_exit0", gate_runs["signed"].returncode == 0 and gate_runs["signed"].stderr == "" and
        "VERDICT: PASS" in gate_runs["signed"].stdout and "+0x42 0x3823" in gate_runs["signed"].stdout and
        "+0x44 0x3f9d" in gate_runs["signed"].stdout)
    chk("7.gate.unsigned_exit0", gate_runs["unsigned"].returncode == 0 and gate_runs["unsigned"].stderr == "" and
        "VERDICT: PASS" in gate_runs["unsigned"].stdout and "+0x42 0x3823" in gate_runs["unsigned"].stdout and
        "+0x44 0x3f9d" in gate_runs["unsigned"].stdout)
    chk("7.gate.stock_exit0", gate_runs["stock"].returncode == 0 and gate_runs["stock"].stderr == "" and
        "VERDICT: PASS" in gate_runs["stock"].stdout and "+0x42 0x3828" in gate_runs["stock"].stdout and
        "+0x44 0x3fa3" in gate_runs["stock"].stdout)
    s2out = gate_runs["sitting2"].stdout
    chk("7.gate.sitting2_exit1", gate_runs["sitting2"].returncode == 1 and gate_runs["sitting2"].stderr == "" and
        "VERDICT: FAIL" in s2out and "+0x42 0x3829" in s2out and "+0x44 0x8b36" in s2out and
        "FAIL          boot checksum, stage 9" in s2out and "FAIL          boot checksum, stage 28" in s2out and
        "FAIL          boot checksum, stage 29" in s2out and "FAIL          memory overwritten at startup" in s2out)
    chk("7.gate.signed_all_six_pass", all(f"PASS          boot checksum, stage {st}" in gate_runs["signed"].stdout
                                           for st in STAGES))
    chk("7.gate.signed_no_inconclusive", "INCONCLUSIVE" not in gate_runs["signed"].stdout)

    # ------------------------------------------------------------------
    section("CHECK 8 — .bss zeroing emulation, failure/recovery map, caveat census")
    zero_ok, before_set, after_set, zpc = run_zero_loop(signed_app)
    print(f"zero loop 0x40000684..0x400006C0: all-zero={zero_ok} before={before_set} after={after_set} pc={zpc:#x}")
    chk("8.zero_loop_executes_exact_bounds", zero_ok and before_set == {0x5A} and after_set == {0x5A} and zpc == 0x400006C4)
    zero_pins = {
        0x40000684: 0xE59F210C, 0x40000688: 0xE592301C, 0x4000068C: 0xE592202C,
        0x40000690: 0xE282203F, 0x40000694: 0xE3C2203F, 0x40000698: 0xE1520003,
        0x4000069C: 0x9A000020, 0x400006A0: 0xE2821101, 0x400006A4: 0xE2833101,
        0x400006AC: 0xE4832010, 0x400006B0: 0xE1530001, 0x400006B4: 0xE503200C,
        0x400006B8: 0xE5032008, 0x400006BC: 0xE5032004, 0x400006C0: 0x1AFFFFF9,
        0x400006C4: 0xEA000016,
    }
    chk("8.zero_loop_pins", not pins(stock_app, 0x40000000, zero_pins), f"{len(zero_pins)} words")
    hook_pins = {
        0x40000918: 0xE59F3020, 0x4000091C: 0xE59F2020, 0x40000920: 0xE5832000,
        0x40000924: 0xE59F201C, 0x40000928: 0xE5832004, 0x4000092C: 0xE59F2018,
        0x40000930: 0xE5832008, 0x40000934: 0xE59F2014, 0x40000938: 0xE583200C,
        0x4000093C: 0xE12FFF1E, 0x40000940: 0x40000BC0, 0x40000944: 0x40029DBC,
        0x40000948: 0x40029314, 0x4000094C: 0x40029E04, 0x40000950: 0x4002A174,
        0x40029DBC: 0xE92D4070, 0x40029314: 0xE92D4010, 0x40029E04: 0xE59F3350,
        0x4002A174: 0xE3700001,
    }
    chk("8.hook_installer_pins", not pins(stock_app, 0x40000000, hook_pins), f"{len(hook_pins)} words")
    installed = run_hook_install(stock_app)
    print(f"hook install 0x40000918 -> [0x40000BC0..0x40000BD0) = {[hex(x) for x in installed]}")
    chk("8.hook_installer_emul", installed == [0x40029DBC, 0x40029314, 0x40029E04, 0x4002A174],
        "accept path installs {0x40029DBC,0x40029314,0x40029E04,0x4002A174}")
    tail_pins = {
        0x40000878: 0xE92D4010, 0x4000088C: 0xEBFFFFDC, 0x400008A0: 0xE59F3020,
        0x400008A8: 0xE5832000, 0x400008AC: 0xE59F3018, 0x400008B0: 0xE593200C,
        0x400008B4: 0xE59F3014, 0x400008B8: 0xE5832000,
        0x400008C0: 0x40000C80, 0x400008C4: 0x3F00C518, 0x400008C8: 0x40000C00,
        0x400008CC: 0x40000AD0, 0x400008D0: 0x40000C40,
    }
    chk("8.accept_tail_878_pins", not pins(stock_app, 0x40000000, tail_pins), f"{len(tail_pins)} words")
    # recovery strings / hang pins
    chk("8.entry_fail_strings", stock_app[0xA14:0xA14 + 20] == b"cksum: %04x != %04x\n" and
        stock_app[0xA31:0xA31 + 15] == b"can't recovery\n",
        "0x40000A14 cksum format; 0x40000A31 can't recovery")
    chk("8.stage_hang_pins", va_word(stock_app, 0x4000F290) == 0xEAFFFFFE and
        va_word(stock_app, 0x4000F35C) == 0xEAFFFFFE,
        "0x4000F290 and 0x4000F35C self-loops")
    chk("8.stage_error_string", stock_app[0xADC48C:0xADC48C + 16] == b"stg%d chksum err", "0x40ADC48C")
    chk("8.check_fw_strings", stock_app[0xBAC1DA:0xBAC1DA + 20] == b"Check FW file FAILED" and
        stock_app[0xBAC20C:0xBAC20C + 22] == b"Please turn OFF camera",
        "0x40BAC1DA / 0x40BAC20C")
    # all APP changes outside .bss and overwritten scratch (already check 1) and .bss file-backed identical
    chk("8.candidate_has_no_bss_or_cave_bytes", all(not (BSS_LO <= x < BSS_HI) for x in changed_app_offsets) and
        signed_app[0x1820:0xD5EFD0] != stock_app[0x1820:0xD5EFD0],
        "V3 in .text [0x1820,0xD5EFD0); V1/word below; no cave")
    # gate callers / V3 other-caller census summary already checked; state exact scope
    mw_g, mt_g = scan_movw_movt_refs(stock_app, 0x40485F08)
    mw_p, mt_p = scan_movw_movt_refs(stock_app, 0x405AE6E4)
    chk("8.v3_other_caller_census", len(scan_bl_callers(stock_app, 0x40485F08)) == 3 and
        scan_literal_refs(stock_app, 0x40485F08) == [] and len(scan_bl_callers(stock_app, 0x405AE6E4)) == 1 and
        mw_g == [] and mt_g == [] and mw_p == [] and mt_p == [],
        "gate: 3 BL callers, 0 aligned literal refs, 0 MOVW/MOVT halves; parser: 1 BL caller, 0 literal refs, "
        "0 MOVW/MOVT halves; scan is aligned 4-byte words over the APP slice only; computed/indirect/data-driven "
        "dispatch and unaligned constants are not excluded")

    # final summary
    print(f"\nSUMMARY: {PASSES} PASS, {FAILS} FAIL")
    return 0 if FAILS == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
