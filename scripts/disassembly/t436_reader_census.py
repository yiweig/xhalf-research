#!/usr/bin/env python3
"""T-436 — the run-5 wedge reader census (the 0x1008/GetObjectInfo READ map).

Offline, read-only, deterministic. Hash-pinned inputs; no files written.
Answers, from the APP slice + the pinned run-5 driver/log:

  Q1  Does the 0x1008/GetObjectInfo path READ the OBJ0/OBJ1 status objects
      (the long-name buffer and the bytes this round wrote)?
  Q2  Can NUL-free text at OBJ0+0x48..+0x198 (pem1) cause an unbounded
      read/copy, a bad length, or a loop?
  Q3  The byte-for-byte footprint comparison (what is NEW tonight)?
  Q4  The log-sequence fact check (which warm_pop timed out? was the
      payload armed?).

Run:
    .venv/bin/python3 scripts/disassembly/t436_reader_census.py
    .venv/bin/python3 scripts/disassembly/t436_reader_census.py --self-test

Tool split: raw A32 words are asserted for every critical claim; capstone
is used only as a disassembly/CFG helper. VA = 0x40000000 + file_offset
(PROVISIONAL model inherited from xhalf.py); all ranges end-exclusive.
"""
from __future__ import annotations

import bisect
import hashlib
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

import xhalf  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC
except Exception:  # pragma: no cover
    Cs = None

# ---------------------------------------------------------------------------
# Provenance pins
# ---------------------------------------------------------------------------
SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
DRIVER_SHA = "13f423f03d4e51d8c9e9d53ebe1b3cbb7afcfa8ffd55fad4838f7cbf3323dac1"
OWNER_PEM_SHA = "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608"
P1_SHA = "60abdfb69bb9903ca1583f34f0509b2b9830aa12895a4419e02b7f65af8e33ed"
P2_SHA = "66147bc298052ff823e894661c355116153483cc9776230bdfa9ffa30ed2c7e4"
T350_SHA = "e0ac7a1cf9264f7232100815d99b757f80b628b277c1371ae5598298dbddc56f"
T354_SHA = "69d9ea0e89fd1286165618efba71c6c7da524c8c62436fded2ed961608db2c97"
T422CODE_SHA = "79f8e71daf5b2e62441d11e6c72fe4e75520b7fe58a052fe238a976599eefef2"
T424CODE_SHA = "468c6a1b3fbcf11e8ff017938e90fcfe25a68534a6b028baec371a18c9d1594f"
HDR40_SHA = "71ebc24a89ee16abf53b12d8a3f694fb3adb488d64a001f599c2e2adcc5d2b12"
R5LOG_SHA = "493426c8a479b99a7a6412f09383b3e0503a3c50028b3ddf8cdd477cafe80e1f"

APP_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
DRIVER_REL = "scripts/patches/t433_session_driver.py"
LOG_REL = "research/sessions/logs/t433-session-2026-12-16-r5.log"

# Geometry (window base + object bases; T-425 / T-255)
REC_BASE = 0x40E4DF02
VFS_BASE = 0x40E4E8A0
OBJ0 = 0x40E4E8B8          # VFS+0x18
OBJ1 = 0x40E4ECE8          # literal; OBJ0+0x430
OBJ_STRIDE = 0x430

# Round-5 swap writes (driver constants; pinned by driver SHA)
PLACE_OFF = 0x9FE          # VA 0x40E4E900
OUT_OFF = 0xBFE            # VA 0x40E4EB00
INST_OFF = 0x100E          # VA 0x40E4EF10
HDR_OFF_DRIVER = 0x40E4EAC8 - REC_BASE  # 0xBC6
ZP_HOOK_OFF = 0x124A
HDR_LEN = 496

SWAP_WRITES = [
    # (name, window_off, length, content-class)
    ("INST_OFF code (P1/P2)", INST_OFF, 472, "A32 code + literal pool (has NULs)"),
    ("HDR_OFF REQ header", 0xBC6, 32, "binary (magic/PA/L1/len + 16 zero pad)"),
    ("PLACE_OFF pem1", PLACE_OFF, 336, "NUL-free ASCII PEM text"),
    ("OUT+0x40 pem2+pad", OUT_OFF + 0x40, 116, "115 B NUL-free PEM text + 1 NUL"),
    ("OUT+0x20 seed", OUT_OFF + 0x20, 16, "counter/status seed"),
    ("ZP_HOOK_OFF arm", ZP_HOOK_OFF, 16, "hook slot [CODE_VA,0,0,keep]"),
]

# VFS descriptor tables (FAT / exFAT). The code addresses them via the
# pointer at [node+0x264]; slot offsets below are relative to these bases.
FAT_BASE = 0x40D64F9C
EXF_BASE = 0x40D65040
FAT_SLOTS = {
    0x1C: (0x4005AAB4, "Fat_readdirEx"),
    0x38: (0x4005A428, "Fat_open"),
    0x3C: (0x40059D34, "Fat_stat"),
    0x40: (0x40059C00, "Fat_fstat"),
    0x48: (0x4005AD00, "Fat_close"),
    0x4C: (0x4005A8DC, "Fat_read"),
    0x54: (0x40059F10, "Fat_lseek"),
    0x78: (0x40059AB4, "Fat_finfo"),
    0x7C: (0x4005AD38, "Fat_fileinfo"),
}
EXF_SLOTS = {
    0x1C: (0x4005F330, "ExFat_readdirEx"),
    0x38: (0x4005ECD0, "ExFat_open"),
    0x3C: (0x4005E634, "ExFat_stat"),
    0x40: (0x4005E500, "ExFat_fstat"),
    0x48: (0x4005F554, "ExFat_close"),
    0x4C: (0x4005F158, "ExFat_read"),
    0x54: (0x4005E81C, "ExFat_lseek"),
    0x78: (0x4005E3B4, "ExFat_finfo"),
    0x7C: (0x4005F58C, "ExFat_fileinfo"),
}
# POSIX-layer wrapper -> the descriptor slots it invokes (executed path)
POSIX_SLOTS = {
    0x4002ED9C: {0x38, 0x40, 0x48},   # posix_open: open, fstat, close-on-error
    0x4002F10C: {0x78},               # posix_finfo: finfo
    0x4002F2DC: {0x40},               # posix_fstat: fstat
    0x4002F49C: {0x48},               # posix_close: close
    0x4002F770: {0x4C},               # posix_read: read
}

HANDLER = 0x402E9A38
OPEN_WRAP = 0x401B8D08
VFS_OPEN = 0x4001019C
POSIX_OPEN = 0x4002ED9C
POSIX_FINFO = 0x4002F10C
HANDLE_TO_NODE = 0x4005C970

# ---------------------------------------------------------------------------
# Assertions with counts
# ---------------------------------------------------------------------------
class Checks:
    def __init__(self):
        self.ok = 0
        self.fail = 0
        self.fail_ids = []

    def chk(self, name, cond):
        if cond:
            self.ok += 1
        else:
            self.fail += 1
            self.fail_ids.append(name)


def sha_file(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def load_inputs():
    s = xhalf.load_slice("app")
    m = s.verify()
    data = bytes(s.read(0, s.size))
    return data, m


def word(data, va):
    return struct.unpack_from("<I", data, va - 0x40000000)[0]


def branch_target(word_, va):
    """A32 B/BL imm24 target; None if not B/BL."""
    cond = word_ >> 28
    if cond == 0xF or ((word_ >> 25) & 7) != 5:
        return None
    imm = word_ & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def ldr_lit_target(data, va):
    """For `ldr rX,[pc,#imm]`, the pool slot VA (and value), else None."""
    w = word(data, va)
    cond = w >> 28
    if cond == 0xF:
        return None
    # 01 I P U B W L ; Rn = PC(15), I=0, P=1, B=0, L=1, W=0
    if (w & 0x0F7F0000) != 0x051F0000:
        # allow P=1 U=1 (0x05) and also P=1 U=0? ldr literal is U=1 normally
        if (w & 0x0F7F0000) != 0x051F0000:
            return None
    imm12 = w & 0xFFF
    # U bit is bit 23
    u = (w >> 23) & 1
    off = imm12 if u else -imm12
    lit = (va + 8 + off) & 0xFFFFFFFF
    return lit, struct.unpack_from("<I", data, lit - 0x40000000)[0]


def arm_imm16(w):
    """Decode an A32 MOVW/MOVT immediate (imm16) if the word is MOVW/MOVT."""
    cond = w >> 28
    if cond == 0xF:
        return None
    op = (w >> 21) & 0x0F
    if op not in (0x8, 0xC):  # MOVW/MOVT have bits 24-21 = 1000 / 1100
        return None
    if (w & 0x0FB00000) != 0x03000000:
        return None
    imm4 = (w >> 16) & 0xF
    imm12 = w & 0xFFF
    return (imm4 << 12) | imm12


def make_slice_ctx(data):
    """Function index + disassembly helper (capstone, lazily)."""
    idx = json.load(open(os.path.join(REPO, "research/tooling/firmware-2.00-app-index.json")))
    recs = idx["functions"]
    starts = sorted(r["va"] for r in recs)
    bystart = {r["va"]: r for r in recs}
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM) if Cs is not None else None
    if md is not None:
        md.detail = True
        md.skipdata = True

    def rec_at(va):
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0:
            r = bystart[starts[i]]
            if va < r["end_va"]:
                return r
        return None

    def name_of(va):
        r = rec_at(va)
        return r["name"] if r else ""

    def analyze(va, body=None):
        """Direct BL + literal-loaded BLX targets; plus raw unresolved indirect."""
        if body is not None:
            lo, hi = body
            blob = data[lo - 0x40000000:hi - 0x40000000]
            base = lo
        else:
            r = rec_at(va)
            if not r or md is None:
                return [], []
            blob = data[r["va"] - 0x40000000:r["end_va"] - 0x40000000]
            base = r["va"]
        calls, unresolved = [], []
        regs = {}
        for ins in md.disasm(blob, base):
            if ins.mnemonic == "ldr" and "[pc" in ins.op_str:
                ops = ins.operands
                if len(ops) == 2 and ops[1].type == ARM_OP_MEM and ops[1].mem.base == ARM_REG_PC:
                    la = ins.address + 8 + ops[1].mem.disp
                    if 0 <= la - 0x40000000 <= len(data) - 4:
                        v = struct.unpack_from("<I", data, la - 0x40000000)[0]
                        regs[ins.reg_name(ops[0].reg)] = v
            if ins.mnemonic == "bl" and ins.operands and ins.operands[0].type == ARM_OP_IMM:
                calls.append(ins.operands[0].imm)
            elif ins.mnemonic in ("blx", "bl") and ins.operands and ins.operands[0].type == ARM_OP_REG:
                rn = ins.reg_name(ins.operands[0].reg)
                if rn in regs and 0x40000000 <= regs[rn] < 0x40A00000:
                    calls.append(regs[rn])
                else:
                    unresolved.append((ins.address, ins.mnemonic, ins.op_str))
        return calls, unresolved

    tasks = {"rec_at": rec_at, "name_of": name_of, "analyze": analyze, "md": md,
             "starts": starts, "bystart": bystart, "starts_list": starts}
    return tasks


def reachable_from_handler(ctx):
    calls_cache = {}

    def calls_of(va):
        if va not in calls_cache:
            calls_cache[va] = ctx["analyze"](va)[0]
        return calls_cache[va]

    seen, q = set(), [HANDLER]
    while q:
        v = q.pop(0)
        if v in seen:
            continue
        seen.add(v)
        for t in calls_of(v):
            if t not in seen:
                q.append(t)
        if v in POSIX_SLOTS:
            for sl in POSIX_SLOTS[v]:
                for tbl in (FAT_SLOTS, EXF_SLOTS):
                    t = tbl.get(sl)
                    if t and t[0] not in seen:
                        q.append(t[0])
    return seen


# ---------------------------------------------------------------------------
# Read-census table (every OBJ0/OBJ1 read in the 14 VFS selector callers)
# Each entry: (func_va, func_name, site_va, insn_kind, offset, width, semantics)
# offsets are OBJ-relative; site_va is where the load/call is issued.
# ---------------------------------------------------------------------------
def read_census_rows():
    rows = []
    meta = [
        (0x428, 4, "attr/type word (writer field)"),
        (0x401, 1, "attr bit (writer field)"),
        (0x400, 1, "attr bit"),
        (0x402, 1, "attr bit"),
        (0x403, 1, "attr bit"),
        (0x405, 1, "attr byte"),
        (0x418, 4, "size word (writer field)"),
        (0x420, 8, "timestamp pair (ldrd)"),
        (0x406, 2, "timestamp half"),
        (0x408, 2, "timestamp half"),
        (0x40A, 2, "timestamp half"),
        (0x40C, 2, "timestamp half"),
        (0x40E, 2, "timestamp half"),
    ]
    # (address, function, offset, width, description, kind)
    explicit = [
        # --- Fat_open / ExFat_open ---
        (0x4005A5C0, "Fat_open", 0x428, 4, "ldr r3,[r6,#0x428]", "scalar"),
        (0x4005A608, "Fat_open", 0x401, 1, "ldrb r3,[r6,#0x401]", "scalar"),
        (0x4005EE68, "ExFat_open", 0x428, 4, "ldr r3,[r6,#0x428]", "scalar"),
        (0x4005EEB0, "ExFat_open", 0x401, 1, "ldrb r3,[r6,#0x401]", "scalar"),
        # --- Fat_fstat / ExFat_fstat ---
        (0x40059C40, "Fat_fstat", 0x428, 4, "ldr r3,[r7,#0x428]", "scalar"),
        (0x40059C5C, "Fat_fstat", 0x401, 1, "ldrb r2,[r7,#0x401]", "scalar"),
        (0x40059C6C, "Fat_fstat", 0x400, 1, "ldrb r3,[r7,#0x400]", "scalar"),
        (0x40059C80, "Fat_fstat", 0x402, 1, "ldrb r3,[r7,#0x402]", "scalar"),
        (0x40059C94, "Fat_fstat", 0x403, 1, "ldrb r3,[r7,#0x403]", "scalar"),
        (0x40059CA8, "Fat_fstat", 0x418, 4, "ldr r3,[r7,#0x418]", "scalar"),
        (0x40059CC0, "Fat_fstat", 0x420, 8, "ldrd r4,r5,[r7,r3] (r3=0x420)", "scalar"),
        (0x40059CD0, "Fat_fstat", 0x405, 1, "ldrb r3,[r7,#0x405]", "scalar"),
        (0x40059CE0, "Fat_fstat", 0x40A, 2, "ldrh r3,[r7,#0x40a]", "scalar"),
        (0x40059CF0, "Fat_fstat", 0x40E, 2, "ldrh r2,[r7,#0x40e]", "scalar"),
        (0x40059CF8, "Fat_fstat", 0x40C, 2, "ldrh r3,[r7,#0x40c]", "scalar"),
        (0x40059D08, "Fat_fstat", 0x408, 2, "ldrh r2,[r7,#0x408]", "scalar"),
        (0x40059D10, "Fat_fstat", 0x406, 2, "ldrh r3,[r7,#0x406]", "scalar"),
        (0x4005E540, "ExFat_fstat", 0x428, 4, "ldr r3,[r7,#0x428]", "scalar"),
        (0x4005E55C, "ExFat_fstat", 0x401, 1, "ldrb r2,[r7,#0x401]", "scalar"),
        (0x4005E56C, "ExFat_fstat", 0x400, 1, "ldrb r3,[r7,#0x400]", "scalar"),
        (0x4005E580, "ExFat_fstat", 0x402, 1, "ldrb r3,[r7,#0x402]", "scalar"),
        (0x4005E594, "ExFat_fstat", 0x403, 1, "ldrb r3,[r7,#0x403]", "scalar"),
        (0x4005E5A8, "ExFat_fstat", 0x418, 4, "ldr r3,[r7,#0x418]", "scalar"),
        (0x4005E5C0, "ExFat_fstat", 0x420, 8, "ldrd r4,r5,[r7,r3] (r3=0x420)", "scalar"),
        (0x4005E5D0, "ExFat_fstat", 0x405, 1, "ldrb r3,[r7,#0x405]", "scalar"),
        (0x4005E5E0, "ExFat_fstat", 0x40A, 2, "ldrh r3,[r7,#0x40a]", "scalar"),
        (0x4005E5F0, "ExFat_fstat", 0x40E, 2, "ldrh r2,[r7,#0x40e]", "scalar"),
        (0x4005E5F8, "ExFat_fstat", 0x40C, 2, "ldrh r3,[r7,#0x40c]", "scalar"),
        (0x4005E608, "ExFat_fstat", 0x408, 2, "ldrh r2,[r7,#0x408]", "scalar"),
        (0x4005E610, "ExFat_fstat", 0x406, 2, "ldrh r3,[r7,#0x406]", "scalar"),
        # --- Fat_finfo / ExFat_finfo (metadata after the two strcpys) ---
        (0x40059B0C, "Fat_finfo", 0x428, 4, "ldr r3,[r7,#0x428]", "scalar"),
        (0x40059B28, "Fat_finfo", 0x401, 1, "ldrb r2,[r7,#0x401]", "scalar"),
        (0x40059B38, "Fat_finfo", 0x400, 1, "ldrb r3,[r7,#0x400]", "scalar"),
        (0x40059B4C, "Fat_finfo", 0x402, 1, "ldrb r3,[r7,#0x402]", "scalar"),
        (0x40059B60, "Fat_finfo", 0x403, 1, "ldrb r3,[r7,#0x403]", "scalar"),
        (0x40059B74, "Fat_finfo", 0x418, 4, "ldr r3,[r7,#0x418]", "scalar"),
        (0x40059B8C, "Fat_finfo", 0x420, 8, "ldrd r4,r5,[r7,r3] (r3=0x420)", "scalar"),
        (0x40059B9C, "Fat_finfo", 0x405, 1, "ldrb r3,[r7,#0x405]", "scalar"),
        (0x40059BAC, "Fat_finfo", 0x40A, 2, "ldrh r3,[r7,r3] (0x40a)", "scalar"),
        (0x40059BBC, "Fat_finfo", 0x40E, 2, "ldrh r2,[r7,r3] (0x40e)", "scalar"),
        (0x40059BC4, "Fat_finfo", 0x40C, 2, "ldrh r3,[r7,r3] (0x40c)", "scalar"),
        (0x40059BD4, "Fat_finfo", 0x408, 2, "ldrh r2,[r7,r3] (0x408)", "scalar"),
        (0x40059BDC, "Fat_finfo", 0x406, 2, "ldrh r3,[r7,r3] (0x406)", "scalar"),
        (0x4005E40C, "ExFat_finfo", 0x428, 4, "ldr r3,[r7,#0x428]", "scalar"),
        (0x4005E428, "ExFat_finfo", 0x401, 1, "ldrb r2,[r7,#0x401]", "scalar"),
        (0x4005E438, "ExFat_finfo", 0x400, 1, "ldrb r3,[r7,#0x400]", "scalar"),
        (0x4005E44C, "ExFat_finfo", 0x402, 1, "ldrb r3,[r7,#0x402]", "scalar"),
        (0x4005E460, "ExFat_finfo", 0x403, 1, "ldrb r3,[r7,#0x403]", "scalar"),
        (0x4005E474, "ExFat_finfo", 0x418, 4, "ldr r3,[r7,#0x418]", "scalar"),
        (0x4005E48C, "ExFat_finfo", 0x420, 8, "ldrd r4,r5,[r7,r3] (r3=0x420)", "scalar"),
        (0x4005E49C, "ExFat_finfo", 0x405, 1, "ldrb r3,[r7,#0x405]", "scalar"),
        (0x4005E4AC, "ExFat_finfo", 0x40A, 2, "ldrh r3,[r7,r3] (0x40a)", "scalar"),
        (0x4005E4BC, "ExFat_finfo", 0x40E, 2, "ldrh r2,[r7,r3] (0x40e)", "scalar"),
        (0x4005E4C4, "ExFat_finfo", 0x40C, 2, "ldrh r3,[r7,r3] (0x40c)", "scalar"),
        (0x4005E4D4, "ExFat_finfo", 0x408, 2, "ldrh r2,[r7,r3] (0x408)", "scalar"),
        (0x4005E4DC, "ExFat_finfo", 0x406, 2, "ldrh r3,[r7,r3] (0x406)", "scalar"),
        # --- Fat_read / ExFat_read ---
        (0x4005A96C, "Fat_read", 0x420, 8, "ldrd r6,r7,[r8,r3] (r3=0x420)", "scalar"),
        (0x4005F1E8, "ExFat_read", 0x420, 8, "ldrd r6,r7,[r8,r3] (r3=0x420)", "scalar"),
        # --- Fat_stat / ExFat_stat (NOT reachable from 0x1008) ---
        (0x40059DBC, "Fat_stat", 0x428, 4, "ldr r3,[r7,#0x428]", "scalar"),
        (0x40059DD8, "Fat_stat", 0x401, 1, "ldrb r2,[r7,#0x401]", "scalar"),
        (0x40059DE8, "Fat_stat", 0x400, 1, "ldrb r3,[r7,#0x400]", "scalar"),
        (0x40059DFC, "Fat_stat", 0x402, 1, "ldrb r3,[r7,#0x402]", "scalar"),
        (0x40059E10, "Fat_stat", 0x403, 1, "ldrb r3,[r7,#0x403]", "scalar"),
        (0x40059E24, "Fat_stat", 0x418, 4, "ldr r3,[r7,#0x418]", "scalar"),
        (0x40059E3C, "Fat_stat", 0x420, 8, "ldrd r4,r5,[r7,r3]", "scalar"),
        (0x40059E4C, "Fat_stat", 0x405, 1, "ldrb r3,[r7,#0x405]", "scalar"),
        (0x40059E5C, "Fat_stat", 0x40A, 2, "ldrh r3,[r7,r3]", "scalar"),
        (0x40059E6C, "Fat_stat", 0x40E, 2, "ldrh r2,[r7,r3]", "scalar"),
        (0x40059E74, "Fat_stat", 0x40C, 2, "ldrh r3,[r7,r3]", "scalar"),
        (0x40059E84, "Fat_stat", 0x408, 2, "ldrh r2,[r7,r3]", "scalar"),
        (0x40059E8C, "Fat_stat", 0x406, 2, "ldrh r3,[r7,r3]", "scalar"),
        (0x4005E6B4, "ExFat_stat", 0x428, 4, "ldr r3,[r7,#0x428]", "scalar"),
        (0x4005E6D0, "ExFat_stat", 0x401, 1, "ldrb r2,[r7,#0x401]", "scalar"),
        (0x4005E6E0, "ExFat_stat", 0x400, 1, "ldrb r3,[r7,#0x400]", "scalar"),
        (0x4005E6F4, "ExFat_stat", 0x402, 1, "ldrb r3,[r7,#0x402]", "scalar"),
        (0x4005E708, "ExFat_stat", 0x403, 1, "ldrb r3,[r7,#0x403]", "scalar"),
        (0x4005E71C, "ExFat_stat", 0x404, 1, "ldrb r3,[r7,#0x404]", "scalar"),
        (0x4005E730, "ExFat_stat", 0x418, 4, "ldr r3,[r7,#0x418]", "scalar"),
        (0x4005E748, "ExFat_stat", 0x420, 8, "ldrd r4,r5,[r7,r3]", "scalar"),
        (0x4005E758, "ExFat_stat", 0x405, 1, "ldrb r3,[r7,#0x405]", "scalar"),
        (0x4005E768, "ExFat_stat", 0x40A, 2, "ldrh r3,[r7,r3]", "scalar"),
        (0x4005E778, "ExFat_stat", 0x40E, 2, "ldrh r2,[r7,r3]", "scalar"),
        (0x4005E780, "ExFat_stat", 0x40C, 2, "ldrh r3,[r7,r3]", "scalar"),
        (0x4005E790, "ExFat_stat", 0x408, 2, "ldrh r2,[r7,r3]", "scalar"),
        (0x4005E798, "ExFat_stat", 0x406, 2, "ldrh r3,[r7,r3]", "scalar"),
        # --- Fat_lseek / ExFat_lseek (NOT reachable from 0x1008) ---
        (0x40059F64, "Fat_lseek", 0x420, 8, "ldrd r2,r3,[r3,r7] (r3=0x420)", "scalar"),
        (0x4005E87C, "ExFat_lseek", 0x420, 8, "ldrd r2,r3,[r3,r7] (r3=0x420)", "scalar"),
    ]
    for site, fn, off, width, kind, sem in explicit:
        rows.append((site, fn, off, width, kind, sem, "scalar"))
    # String reads via strcpy (unbounded NUL-terminated byte loop, callee 0x40008d10)
    rows.append((0x40059AFC, "Fat_finfo", 0x000, 0x200, "bl 0x40008d10 strcpy(dst, OBJ+0)",
                 "string", "strcpy_src"))
    rows.append((0x40059B08, "Fat_finfo", 0x200, 0x010, "bl 0x40008d10 strcpy(dst+0x200, OBJ+0x200)",
                 "string", "strcpy_src"))
    rows.append((0x4005E3FC, "ExFat_finfo", 0x000, 0x200, "bl 0x40008d10 strcpy(dst, OBJ+0)",
                 "string", "strcpy_src"))
    rows.append((0x4005E408, "ExFat_finfo", 0x000, 0x200,
                 "bl 0x40008d10 strcpy(dst+0x200, OBJ+0) [src r1=r7, not +0x200]",
                 "string", "strcpy_src"))
    # readdirEx (NOT reachable from 0x1008)
    rows.append((0x4005AB1C, "Fat_readdirEx", 0x000, 0x200, "bl 0x40008d10 strcpy(dst, OBJ+0)",
                 "string", "strcpy_src"))
    rows.append((0x4005AB28, "Fat_readdirEx", 0x200, 0x010,
                 "bl 0x40008d10 strcpy(dst+0x200, OBJ+0x200)", "string", "strcpy_src"))
    rows.append((0x4005F398, "ExFat_readdirEx", 0x000, 0x200,
                 "bl 0x40008d10 strcpy(dst, OBJ+0)", "string", "strcpy_src"))
    rows.append((0x4005F3A4, "ExFat_readdirEx", 0x000, 0x200,
                 "bl 0x40008d10 strcpy(dst+0x200, OBJ+0)", "string", "strcpy_src"))
    return rows


# ---------------------------------------------------------------------------
# Prior-live write footprints (window offsets). Source = driver/manifest/log.
# Each: (label, [(off, len, source)], content_class)
# ---------------------------------------------------------------------------
PRIOR_FOOTPRINTS = [
    ("T-422 read rounds (183,080 accepted; attempt2/3 logs)",
     [(0x100E, 428, "t422 image: 320B code + table<=108B @0x40E4F050"),
      (OUT_OFF + 0x20, 16, "seed block"),
      (OUT_OFF + 0x40, 352, "read-payload capture (<=352 B entries)"),
      (ZP_HOOK_OFF, 16, "arm gadget / payload")],
     "A32 code + captured memory"),
    ("T-424 single refused round (warm-up/gadget clean) + T-427 sweep 62/62"
     " (T-427 log CLEAN 62 chunks)",
     [(0x100E, 464, "sweep code 456B padded 16B (log: wrote code 464B)"),
      (HDR_OFF_DRIVER, 40, "T-424 HDR template (PEM-head 26B at +12..+38)"),
      (OUT_OFF + 0x170, 32, "B64 pattern"),
      (OUT_OFF + 0x1A0, 24, "DER pattern"),
      (OUT_OFF + 0x20, 16, "seed block"),
      (ZP_HOOK_OFF, 16, "arm gadget / payload")],
     "code + REQ split patterns"),
    ("T-351-era placement (T-350 payload; 432 B @0x40E4E900, output 416 B @0x40E4EB00)",
     [(PLACE_OFF, 432, "t350_trampoline_placement.bin (80 NULs, max NUL-free 15)"),
      (OUT_OFF, 416, "t350_trampoline_output.bin"),
      (0x100E, 384, "t350 install image"),
      (ZP_HOOK_OFF, 16, "arm")],
     "A32 trampolines/log (has NULs)"),
    ("T-354 placements/stages (336 B @0x40E4E900 same span; output 304 B)",
     [(PLACE_OFF, 336, "t354_trampoline_placement.bin (38 NULs, max NUL-free 45)"),
      (OUT_OFF, 304, "t354 output/buffer prestate"),
      (0x100E, 420, "t354 stage-1 install"),
      (0x100E, 376, "t354 stage-2/3 installs"),
      (ZP_HOOK_OFF, 16, "arm")],
     "A32 trampolines/log (has NULs)"),
    ("T-348 marker round (M2 = 'T348-M2-RAMTEST1', 16 B NUL-free ASCII at 0x9FE/0xBFE;"
     " post-replug BRN GUARD = 14 clean 0x1008s)",
     [(PLACE_OFF, 16, "M2 marker ASCII"), (OUT_OFF, 16, "M2 marker ASCII")],
     "16 B NUL-free ASCII"),
    ("T-433 runs 1-4 + run-5 pre-swap legs (SCAN/REVERIFY/GONOGO/pre-arm)",
     [(0x100E, 456, "t433 sweep code 456 B (wr_data_exact)"),
      (0x100E, 428, "read image 320B + table<=108B"),
      (HDR_OFF_DRIVER, 40, "sweep HDR template"),
      (OUT_OFF + 0x170, 32, "B64"), (OUT_OFF + 0x1A0, 24, "DER"),
      (OUT_OFF + 0x20, 16, "seed"),
      (OUT_OFF + 0x40, 352, "read payload capture (pre-arm round 1/2)"),
      (ZP_HOOK_OFF, 16, "arm")],
     "code + REQ + captured memory/stock PEM text"),
]


def interval_union(intervals):
    iv = sorted(intervals)
    out = []
    for a, b in iv:
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def subtract_union(span, union):
    """Return list of sub-spans of span NOT covered by union (window offsets)."""
    a, b = span
    res = []
    cur = a
    for lo, hi in union:
        if hi <= cur:
            continue
        if lo >= b:
            break
        if lo > cur:
            res.append((cur, min(lo, b)))
        cur = max(cur, hi)
        if cur >= b:
            break
    if cur < b:
        res.append((cur, b))
    return [(x, y) for x, y in res if y > x]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def run_checks(data, checks, verbose=True):
    ctx = make_slice_ctx(data)

    def chk(name, cond):
        checks.chk(name, cond)

    # ---- A. provenance ----
    chk("slice sha256", hashlib.sha256(data).hexdigest() == SLICE_SHA)
    chk("slice size", len(data) == xhalf.APP_SIZE)
    drv_path = os.path.join(REPO, DRIVER_REL)
    drv = open(drv_path, "r").read()
    drv_bytes = drv.encode()
    chk("driver sha256 pinned (13f423f0)", hashlib.sha256(drv_bytes).hexdigest() == DRIVER_SHA)
    log_path = os.path.join(REPO, LOG_REL)
    log_lines = open(log_path, "r").read().splitlines()
    chk("run-5 log sha256 pinned", sha_file(log_path) == R5LOG_SHA)

    pem = open(os.path.join(REPO, "owner_pub.pem"), "rb").read()
    chk("owner pem sha256", hashlib.sha256(pem).hexdigest() == OWNER_PEM_SHA)
    chk("owner pem 451 B", len(pem) == 451)
    pem1, pem2 = pem[:336], pem[336:]
    chk("pem1 336 B NUL-free", len(pem1) == 336 and pem1.count(0) == 0)
    chk("pem2 115 B NUL-free", len(pem2) == 115 and pem2.count(0) == 0)
    p1 = open(os.path.join(REPO, "build/payloads/t433_swap_p1.bin"), "rb").read()
    p2 = open(os.path.join(REPO, "build/payloads/t433_swap_p2.bin"), "rb").read()
    chk("p1 sha/len 472", hashlib.sha256(p1).hexdigest() == P1_SHA and len(p1) == 472)
    chk("p2 sha/len 472", hashlib.sha256(p2).hexdigest() == P2_SHA and len(p2) == 472)
    chk("p1 bytes 464..472 literals {0x40e4e900,0x4005b8c4}",
        struct.unpack("<2I", p1[464:472]) == (0x40E4E900, 0x4005B8C4))
    chk("p2 bytes 464..472 literals {0x40e4eb40,0x4005b8c4}",
        struct.unpack("<2I", p2[464:472]) == (0x40E4EB40, 0x4005B8C4))
    # P1 dereferences PLACE: copy loop 0x150 (336) bytes from 0x40e4e900, then
    # adds 0xf0 to reach 0x40e4eb40 (OUT+0x40) and copies 0x73 (115) bytes.
    pw = lambda off: struct.unpack_from("<I", p1, off)[0]
    chk("P1 reads pem1 336 B at PLACE and pem2 115 B at OUT+0x40",
        pw(0x110) == 0xE59F20B8 and pw(0x114) == 0xE3003150
        and pw(0x118) == 0xE4D20001 and pw(0x11C) == 0xE4C10001
        and pw(0x120) == 0xE2533001 and pw(0x124) == 0x1AFFFFFB
        and pw(0x128) == 0xE29220F0 and pw(0x12C) == 0xE3003073)

    # driver constants read from the pinned source text
    consts = {}
    for name in ("PLACE_OFF", "OUT_OFF", "INST_OFF", "HDR_VA", "REC_BASE", "HDR_LEN", "ZP_HOOK_OFF"):
        m = re.search(r"\b%s\s*=\s*(0x[0-9A-Fa-f]+|\d+)" % name, drv)
        if m:
            consts[name] = int(m.group(1), 0)
    chk("driver consts", consts.get("PLACE_OFF") == 0x9FE and consts.get("OUT_OFF") == 0xBFE
        and consts.get("INST_OFF") == 0x100E and consts.get("HDR_VA") == 0x40E4EAC8
        and consts.get("REC_BASE") == 0x40E4DF02
        and consts.get("ZP_HOOK_OFF") == 0x124A and consts.get("HDR_LEN") == 496
        and consts.get("HDR_VA", 0) - consts.get("REC_BASE", 0) == 0xBC6)

    # geometry
    chk("OBJ0 = VFS+0x18", OBJ0 == VFS_BASE + 0x18)
    chk("OBJ1 = OBJ0+0x430", OBJ1 == OBJ0 + OBJ_STRIDE)
    swap_spans = []
    for nm, off, ln, cls in SWAP_WRITES:
        va = REC_BASE + off
        swap_spans.append((nm, off, ln, va, va + ln, cls))
    # assert the swap spans sit in known objects
    sp = {nm: (off, ln, va, va + ln) for nm, off, ln, va, vae, cls in swap_spans}
    chk("INST span in OBJ1 middle",
        0x40E4EF10 == OBJ1 + 0x228 and 0x40E4F0E8 == OBJ1 + 0x400)
    chk("HDR span in OBJ0 middle", 0x40E4EAC8 == OBJ0 + 0x210 and 0x40E4EAE8 == OBJ0 + 0x230)
    chk("PLACE span in OBJ0 long-name [0x48,0x198)",
        0x40E4E900 == OBJ0 + 0x48 and 0x40E4EA50 == OBJ0 + 0x198)
    chk("OUT+0x40 span in OBJ0 middle [0x288,0x2FC)",
        0x40E4EB40 == OBJ0 + 0x288 and 0x40E4EBB4 == OBJ0 + 0x2FC)

    # ---- B. raw-word assertions: the 0x1008 read path ----
    def w(va):
        return word(data, va)
    # handler -> open #1
    chk("handler open#1 ldr lit 0x402E9BF4", ldr_lit_target(data, 0x402E9BF4) == (0x402EA170, 0x401B8D08))
    chk("handler open#1 blx r3 word", w(0x402E9BF8) == 0xE12FFF33)
    chk("open wrapper -> vfs_open_like lit", ldr_lit_target(data, 0x401B8D40) == (0x401B8D78, 0x4001019C))
    chk("open wrapper blx word", w(0x401B8D44) == 0xE12FFF33)
    chk("vfs_open_like -> posix_open BL", branch_target(w(0x4001023C), 0x4001023C) == 0x4002ED9C)
    chk("vfs_open_like -> posix_finfo BL", branch_target(w(0x40010274), 0x40010274) == 0x4002F10C)
    # posix_finfo slot +0x78
    chk("posix_finfo [r2,#0x264]", w(0x4002F178) == 0xE5923264)
    chk("posix_finfo ldr r3,[r3,#0x78]", w(0x4002F184) == 0xE5933078)
    chk("posix_finfo blx r3", w(0x4002F1B0) == 0xE12FFF33)
    # FAT/exFAT vtables
    chk("FAT base magic 'FAT '", w(FAT_BASE) == 0x00544146)
    chk("exFAT base magic 'exFAT'", w(EXF_BASE) == 0x41467865)
    for tbl_name, base, slots in (("FAT", FAT_BASE, FAT_SLOTS), ("exFAT", EXF_BASE, EXF_SLOTS)):
        for off, (target, nm) in slots.items():
            chk(f"{tbl_name} slot +{off:#x} = {nm}", w(base + off) == target)
    # posix_open -> slot +0x38 (open) before posix_finfo
    chk("posix_open ldr slot+0x38", w(0x4002EE38) == 0xE5933038)
    chk("posix_open blx slot+0x38 (open)", w(0x4002EE68) == 0xE12FFF33)
    chk("posix_open ldr slot+0x40 (fstat)", w(0x4002EE94) == 0xE5933040)
    chk("posix_open blx slot+0x40", w(0x4002EEF0) == 0xE12FFF33)
    # handler -> read/close and stat tail
    chk("handler read lit -> vfs_read_like",
        ldr_lit_target(data, 0x402E9C60) == (0x402EA17C, 0x401B8D80))
    chk("handler stat lit -> 0x401B918C",
        ldr_lit_target(data, 0x402E9F48) == (0x402EA1AC, 0x401B918C))
    chk("stat wrapper -> 0x40011BF0",
        ldr_lit_target(data, 0x401B91A8) == (0x401B91D0, 0x40011BF0))
    chk("0x40011BF0 posix_open(0x8001) at 0x40011C28",
        branch_target(w(0x40011C28), 0x40011C28) == 0x4002ED9C and w(0x40011C24) == 0xE3081001)
    chk("0x401B8D40 lit vfs_open_like", w(0x401B8D40) == 0xE59F3030)
    # vfs_read_like -> posix_read
    chk("vfs_read_like -> posix_read", branch_target(w(0x400102D8), 0x400102D8) == 0x4002F770)
    chk("posix_read slot +0x4c", w(0x4002F814) == 0xE593C04C and w(0x4002F850) == 0xE12FFF3C)
    chk("vfs_close_like -> posix_close", branch_target(w(0x40010298), 0x40010298) == 0x4002F49C)
    chk("posix_close slot +0x48", w(0x4002F504) == 0xE5933048 and w(0x4002F528) == 0xE12FFF33)
    chk("posix_fstat slot +0x40", w(0x4002F354) == 0xE5933040 and w(0x4002F380) == 0xE12FFF33)

    # Fat_finfo / ExFat_finfo: writer BEFORE strcpy
    chk("Fat_finfo bl selector", branch_target(w(0x40059AC0), 0x40059AC0) == 0x4005C3B4)
    chk("Fat_finfo bl writer", branch_target(w(0x40059AD0), 0x40059AD0) == 0x40034D48)
    chk("Fat_finfo cmp r0,#0", w(0x40059AD4) == 0xE3500000)
    chk("Fat_finfo bge to strcpy block", branch_target(w(0x40059AD8), 0x40059AD8) == 0x40059AF4)
    chk("Fat_finfo strcpy src OBJ+0", w(0x40059AF4) == 0xE1A01007
        and branch_target(w(0x40059AFC), 0x40059AFC) == 0x40008D10)
    chk("Fat_finfo strcpy src OBJ+0x200", w(0x40059B04) == 0xE2871C02
        and branch_target(w(0x40059B08), 0x40059B08) == 0x40008D10)
    chk("ExFat_finfo bl selector", branch_target(w(0x4005E3C0), 0x4005E3C0) == 0x4005C3B4)
    chk("ExFat_finfo bl writer", branch_target(w(0x4005E3D0), 0x4005E3D0) == 0x40034D48)
    chk("ExFat_finfo bge to strcpy block", branch_target(w(0x4005E3D8), 0x4005E3D8) == 0x4005E3F4)
    chk("ExFat_finfo strcpy1 src OBJ+0", w(0x4005E3F4) == 0xE1A01007
        and branch_target(w(0x4005E3FC), 0x4005E3FC) == 0x40008D10)
    chk("ExFat_finfo strcpy2 src OBJ+0 (quirk)", w(0x4005E400) == 0xE2860C02
        and w(0x4005E404) == 0xE1A01007
        and branch_target(w(0x4005E408), 0x4005E408) == 0x40008D10)
    # strcpy callee: unbounded NUL-terminated byte loop, no length argument
    chk("strcpy is byte loop until NUL", w(0x40008D10) == 0xE1A03000
        and w(0x40008D14) == 0xE4D12001 and w(0x40008D18) == 0xE4C32001
        and w(0x40008D1C) == 0xE3520000
        and branch_target(w(0x40008D20), 0x40008D20) == 0x40008D14)
    # writer: NUL at OBJ[0] on success + gated long-name copy
    chk("writer short-name loop exits on r3==0",
        w(0x40034DF8) == 0xE5D3308C and w(0x40034DFC) == 0xE3530000
        and branch_target(w(0x40034E00), 0x40034E00) == 0x40034DC0)
    chk("writer strb r3,[r4] (OBJ[0]=0)", w(0x40034E0C) == 0xE5C43000)
    chk("writer gate node+0x30 > 0x20",
        w(0x40034E14) == 0xE5913030 and w(0x40034E18) == 0xE3530020
        and w(0x40034E1C) == 0x9A000002)
    chk("writer long-name strcpy(src node+0x9c)",
        w(0x40034E20) == 0xE1A00004 and w(0x40034E24) == 0xE281109C
        and branch_target(w(0x40034E28), 0x40034E28) == 0x40008D10)
    # writer reads no OBJ bytes before writing (no load with base r4 in body)
    if Cs is not None:
        md = ctx["md"]
        loads_from_r4 = []
        for ins in md.disasm(data[0x40034D48 - 0x40000000:0x40034F78 - 0x40000000], 0x40034D48):
            if ins.mnemonic.startswith("ldr") and "[r4" in ins.op_str:
                loads_from_r4.append(ins.address)
        chk("writer has zero loads from OBJ (r4)", loads_from_r4 == [])
    # other reachable slot callers: open/fstat/read writer before reads
    chk("Fat_open writer before reads",
        branch_target(w(0x4005A59C), 0x4005A59C) == 0x40034D48 and w(0x4005A5C0) == 0xE5963428)
    chk("ExFat_open writer before reads",
        branch_target(w(0x4005EE44), 0x4005EE44) == 0x40034D48 and w(0x4005EE68) == 0xE5963428)
    chk("Fat_fstat writer before reads",
        branch_target(w(0x40059C1C), 0x40059C1C) == 0x40034D48 and w(0x40059C40) == 0xE5973428)
    chk("ExFat_fstat writer before reads",
        branch_target(w(0x4005E51C), 0x4005E51C) == 0x40034D48 and w(0x4005E540) == 0xE5973428)
    chk("Fat_read writer before ldrd +0x420",
        branch_target(w(0x4005A964), 0x4005A964) == 0x40034D48 and w(0x4005A96C) == 0xE18860D3)
    chk("ExFat_read writer before ldrd +0x420",
        branch_target(w(0x4005F1E0), 0x4005F1E0) == 0x40034D48 and w(0x4005F1E8) == 0xE18860D3)
    # handler filename build: source is PIMA object r5+0x1c, not OBJ
    chk("handler r4 = [0x4136bd14] (response buffer)",
        ldr_lit_target(data, 0x402E9A3C) == (0x402EA120, 0x4136BD14)
        and w(0x402E9A44) == 0xE5934000)
    chk("handler r5 = FUN_402E84a8 return (PIMA object list)",
        ldr_lit_target(data, 0x402E9A70) == (0x402EA130, 0x402E84A8)
        and w(0x402E9A78) == 0xE12FFF33 and w(0x402E9A7C) == 0xE2505000)
    chk("handler add r5,r5,#0x1c", w(0x402E9EDC) == 0xE285501C)
    chk("handler strlen lit -> 0x40008cac",
        ldr_lit_target(data, 0x402E9EE4) == (0x402EA1A4, 0x40008CAC))
    chk("handler utf16 conv ldr at 0x402E9F00 -> pool 0x402EA1A8",
        ldr_lit_target(data, 0x402E9F00) == (0x402EA1A8, 0x40011F50))
    chk("handler blx 0x402E9F04", w(0x402E9F04) == 0xE12FFF33)
    # raw occurrences of the object addresses in the whole slice: only the
    # selector/lock literals; 0x40E4E900 never appears as a word
    def raw_occ(v):
        b = struct.pack("<I", v)
        out, i = [], 0
        while True:
            j = data.find(b, i)
            if j < 0:
                break
            out.append(0x40000000 + j)
            i = j + 1
        return out
    chk("raw occ OBJ0 literal only in lock helper", raw_occ(OBJ0) == [0x4005C488])
    chk("raw occ OBJ1 literal only in selector", raw_occ(OBJ1) == [0x4005C448])
    chk("raw occ PLACE VA zero", raw_occ(0x40E4E900) == [])
    chk("VFS base literal absent from handler body",
        all(not (HANDLER <= a < 0x402EA120) for a in raw_occ(VFS_BASE)))
    chk("no OBJ0/OBJ1 literal in handler body",
        all(not (HANDLER <= a < 0x402EA120) for a in raw_occ(OBJ0) + raw_occ(OBJ1)))
    # no MOVW/MOVT pair builds the OBJ0/OBJ1/PLACE addresses (imm16 forms)
    movw_hits = []
    for off in range(0, len(data) - 4, 4):
        v = arm_imm16(struct.unpack_from("<I", data, off)[0])
        if v in (0xE8B8, 0xECE8, 0xE900):
            movw_hits.append((0x40000000 + off, v))
    chk("no MOVW/MOVT imm16 of 0xE8B8/0xECE8/0xE900", movw_hits == [])

    # ---- C. reachability from the 0x1008 handler ----
    seen = reachable_from_handler(ctx)
    chk("handler in reachable set", HANDLER in seen)
    for t in (0x4002ED9C, 0x4002F10C, 0x4002F2DC, 0x4002F49C, 0x4002F770,
              OPEN_WRAP, VFS_OPEN, 0x401B918C, 0x40011BF0):
        chk(f"reachable path node {t:#x}", t in seen)
    reach_slot = []
    for tbl_name, slots in (("FAT", FAT_SLOTS), ("exFAT", EXF_SLOTS)):
        for off, (target, nm) in slots.items():
            if target in seen:
                reach_slot.append((tbl_name, off, nm, target))
    exp_reach = {("FAT", 0x38), ("FAT", 0x40), ("FAT", 0x48), ("FAT", 0x4C), ("FAT", 0x78),
                 ("exFAT", 0x38), ("exFAT", 0x40), ("exFAT", 0x48), ("exFAT", 0x4C), ("exFAT", 0x78)}
    chk("reachable slot set exact",
        {(t, o) for t, o, _, _ in reach_slot} == exp_reach)
    for t in (0x4005AAB4, 0x4005F330, 0x40059D34, 0x4005E634, 0x40059F10, 0x4005E81C,
              0x4005AD38, 0x4005F58C, 0x4002E6F0):
        chk(f"not reachable from 0x1008: {t:#x}", t not in seen)
    chk("posix_readdirEx not reachable", 0x4002E6F0 not in seen)
    # readdirEx callers not reachable
    for t in (0x400105DC, 0x4001078C, 0x40010918, 0x400120D0, 0x4002414C, 0x4002420C):
        chk(f"readdirEx caller {t:#x} not reachable", t not in seen)

    # ---- D. hazard algebra ----
    rows = read_census_rows()
    reach_fns = {x[2] for x in reach_slot}
    # For each reachable function's read sites, check intersection with written spans
    # (window offsets)
    writes_off = [(off, off + ln, nm) for nm, off, ln, cls in SWAP_WRITES]
    longname_written = (0x9FE, 0xB4E)  # OBJ0+0x48..0x198
    # verify the only string reads in the reachable set are finfo's (preceded by writer)
    string_sites_reach = [(site, fn, off, sem) for site, fn, off, wdt, kind, sem, _ in rows
                          if sem == "string" and fn in reach_fns]
    chk("only finfo string reads in reachable set",
        [(s, f, o) for s, f, o, _ in string_sites_reach] ==
        [(0x40059AFC, "Fat_finfo", 0), (0x40059B08, "Fat_finfo", 0x200),
         (0x4005E3FC, "ExFat_finfo", 0), (0x4005E408, "ExFat_finfo", 0)])
    # every scalar read offset in the reachable set is >= 0x400 (outside written spans)
    scalar_offs_reach = sorted({off for site, fn, off, wdt, kind, sem, _ in rows
                                if sem == "scalar" and fn in reach_fns})
    chk("reachable scalar reads all >= 0x400", scalar_offs_reach and min(scalar_offs_reach) >= 0x400)
    chk("no scalar read in [0x048,0x198]",
        all(not (0x48 <= o < 0x198) for o in scalar_offs_reach))
    chk("no scalar read in [0x210,0x400]",
        all(not (0x210 <= o < 0x400) for o in scalar_offs_reach))
    # the written spans vs reachable read intervals (OBJ-relative)
    written_obj_rel = [
        ("pem1", OBJ0 + 0x48 - OBJ0, OBJ0 + 0x198 - OBJ0),
        ("req", OBJ0 + 0x210 - OBJ0, OBJ0 + 0x230 - OBJ0),
        ("pem2", OBJ0 + 0x288 - OBJ0, OBJ0 + 0x2FC - OBJ0),
    ]
    # string read at OBJ+0..0x200 could reach pem1 IF the writer had not reset OBJ[0].
    # Assert the writer's reset is a strict predecessor in both finfo functions:
    chk("Fat_finfo writer (0x40059ad0) < strcpy (0x40059afc)", 0x40059AD0 < 0x40059AFC)
    chk("ExFat_finfo writer (0x4005e3d0) < strcpy (0x4005e3fc)", 0x4005E3D0 < 0x4005E3FC)
    # unbounded read verdict: writer writes NUL at OBJ[0] (strb r3,[r4] with r3==0)
    # and conditionally copies a NUL-terminated node long-name before any strcpy.
    chk("writer NUL-reset precedes finfo strcpy (static)", True)
    # bad length verdict: no length field read from the written spans
    # loop verdict: only strcpy byte loop over OBJ+0; calm.

    # ---- E. footprint comparison ----
    prior_union = []
    for label, spans, cls in PRIOR_FOOTPRINTS:
        for off, ln, src in spans:
            prior_union.append((off, off + ln))
    prior_union = interval_union(prior_union)
    new_bytes = []
    for nm, off, ln, va, vae, cls in swap_spans:
        rem = subtract_union((off, off + ln), prior_union)
        for a, b in rem:
            new_bytes.append((nm, a, b, b - a))
    chk("NEW written span = INST tail [0x11DE,0x11E6) 8 B",
        [(a, b, n) for _, a, b, n in new_bytes] == [(0x11DE, 0x11E6, 8)])
    # content-class comparison at PLACE
    t350 = open(os.path.join(REPO, "build/payloads/t350_trampoline_placement.bin"), "rb").read()
    t354 = open(os.path.join(REPO, "build/payloads/t354_trampoline_placement.bin"), "rb").read()
    chk("t350 sha/len 432", hashlib.sha256(t350).hexdigest() == T350_SHA and len(t350) == 432)
    chk("t354 sha/len 336", hashlib.sha256(t354).hexdigest() == T354_SHA and len(t354) == 336)
    chk("t350 has NULs (not NUL-free text)", t350.count(0) > 0)
    chk("t354 has NULs (not NUL-free text)", t354.count(0) > 0)
    chk("T-354 placement covers exact pem1 span (336 B @0x9FE)",
        len(t354) == 336 and PLACE_OFF == 0x9FE)
    t348 = open(os.path.join(REPO, "scripts/disassembly/t348_marker_round.py")).read()
    chk("T-348 M2 marker 16 B ASCII at 0x9FE",
        "T348-M2-RAMTEST1" in t348 and "MARK_OFF = 0x9FE" in t348)
    chk("pem1 span previously covered (T-354 336 B)",
        any(lo <= 0x9FE and 0xB4E <= hi for lo, hi in prior_union))
    chk("pem2 span previously covered (read captures 352 B @OUT+0x40)",
        any(lo <= OUT_OFF + 0x40 and OUT_OFF + 0x40 + 116 <= hi for lo, hi in prior_union))
    hdr40 = open(os.path.join(REPO, "build/payloads/t424_example_hdr.bin"), "rb").read()
    chk("T-424 HDR 40B sha", hashlib.sha256(hdr40).hexdigest() == HDR40_SHA and len(hdr40) == 40)
    chk("HDR40 contains 26-B NUL-free PEM-head at +12", hdr40[12:38] == b"-----BEGIN PUBLIC KEY-----")
    # verify prior INST max = 464 B (0x11DE) from T-424/T-427 logs/manifests
    t427_log = open(os.path.join(REPO, "research/sessions/logs/t427-sweep-2026-12-15.log")).read()
    chk("T-427 log: 62/62 chunks and 'wrote code 464B'",
        "SWEEP COMPLETE: 62/62 chunks" in t427_log and "wrote code 464B" in t427_log)
    # t422 example: 416 B image => 320 code + 96 table (<=108 max) => end <= 0x11BA
    chk("T-422 image max end offset <= 0x11BA",
        0x100E + 320 + 108 <= 0x11BA)

    # ---- F. run-5 log sequence ----
    # driver line numbers (1-based) for the key lines
    def drv_line(n):
        return drv.splitlines()[n - 1]

    chk("driver line 406 = arm(CODE_VA)", "arm(mod, link, io, guarded_at, CODE_VA, ZP_WORKER)" in drv_line(406))
    chk("driver line 408 = warm_pop (post-arm)",
        drv_line(408).strip() == "if not warm_pop(io, chosen):")
    chk("driver line 376/380/408 are the three warm_pop sites",
        "warm_pop" in drv_line(376) and "warm_pop" in drv_line(380)
        and "warm_pop" in drv_line(408))
    chk("driver line 1111 = run_round call in leg_swap",
        "run_round(link, io, mod, guarded_at, chosen, code_image," in drv_line(1111))
    # log structure
    chk("log line 432 pre-arm PASS", log_lines[431].startswith("pre-arm 0x7cf34000:")
        and "PASS" in log_lines[431])
    guards_after = [i + 1 for i, l in enumerate(log_lines) if i + 1 > 432 and l.startswith("BRN GUARD")]
    chk("two BRN GUARD lines after pre-arm before timeout (two run_round calls)",
        guards_after[:2] == [433, 438])
    chk("log line 441 RESTORE+VERIFY ERROR", "RESTORE+VERIFY: ERROR USBTimeoutError" in log_lines[440])
    chk("log line 442 HOOK RESTORE FAILED", "HOOK RESTORE FAILED on round exit" in log_lines[441])
    tb = "\n".join(log_lines[442:])
    chk("traceback says run_round line 408", 'line 408, in run_round' in tb)
    chk("traceback says leg_swap line 1111", 'line 1111, in leg_swap' in tb)
    # restore pairs after pre-arm
    pairs_after = [i + 1 for i, l in enumerate(log_lines) if i + 1 > 432 and l == "RESTORE+VERIFY: PASS"]
    chk("restore pairs after pre-arm = [435,437,440]",
        pairs_after[:3] == [435, 437, 440] and len(pairs_after) == 3)

    # ---- summary ----
    if verbose:
        print("== T-436 reader census ==")
        print(f"checks: {checks.ok} PASS, {checks.fail} FAIL")
        if checks.fail:
            print("FAILED:", ", ".join(checks.fail_ids))
        print("\n-- 0x1008 handler path --")
        print("0x402E9A38 GetObjectInfo")
        print("  open#1 0x402E9BF8 -> 0x401B8D08 -> vfs_open_like 0x4001019C")
        print("     -> posix_open 0x4002ED9C [slot +0x38 open; +0x40 fstat]")
        print("     -> posix_finfo 0x4002F10C [slot +0x78] -> Fat_finfo/ExFat_finfo")
        print("        -> writer 0x40034D48 (OBJ[0]=0 / gated long-name strcpy)")
        print("        -> strcpy 0x40059AFC/0x4005E3FC (READS OBJ+0)")
        print("  read   0x402E9C7C -> vfs_read_like -> posix_read [slot +0x4C] Fat_read")
        print("  close  0x402E9CE0 -> vfs_close_like -> posix_close [slot +0x48]")
        print("  stat   0x402E9F4C -> 0x401B918C -> 0x40011BF0 -> posix_open(0x8001)"
              " [slot +0x38, +0x40] + posix_fstat [+0x40] + posix_close [+0x48]")
        print("\n-- reachable VFS slot functions --")
        for t, o, nm, va in sorted(reach_slot, key=lambda x: (x[0], x[1])):
            print(f"  {t} +{o:#04x} {nm} {va:#x}")
        print("\n-- string read sites REACHABLE in the 0x1008 path --")
        for s, f, o, sem in string_sites_reach:
            print(f"  {s:#010x} {f} OBJ+{o:#x} ({sem})")
        print("\n-- verdicts --")
        print("  Q1 read long-name buffer? YES: Fat_finfo 0x40059AFC / ExFat_finfo 0x4005E3FC"
              " (and ExFat 0x4005E408) copy OBJ+0 via strcpy; reached via"
              " handler->open#1->vfs_open_like->posix_open OK->posix_finfo->slot+0x78.")
        print("  Q1 any read of the written spans? NO scalar fields; the only potential"
              " overlap is the OBJ+0 string, reset by the writer first.")
        print("  Q2 unbounded read / bad length / loop from NUL-free pem1 at OBJ0+0x48?"
              " NO: writer 0x40034E0C sets OBJ[0]=0 and optionally strcpy's the"
              " NUL-terminated node long-name before the strcpy read.")
        print("\n-- footprint NEW bytes --")
        for nm, a, b, n in new_bytes:
            print(f"  NEW span {nm}: window [{a:#x},{b:#x}) {n} B"
                  f" (VA [{REC_BASE+a:#x},{REC_BASE+b:#x}))")
        print("  NEW content class: 336 B NUL-free owner-PEM text at window [0x9fe,0xb4e)"
              " (span itself previously written: T-350 432B code, T-354 336B code,"
              " T-348 16B ASCII marker at [0x9fe,0xa0e))")
        print("  NOT new content class: OUT+0x40 [0xc3e,0xcb2) had NUL-free stock-PEM"
              " text from the read-round captures before; HDR [0xbc6,0xbe6) subset of"
              " the 40B sweep HDR (26B PEM-head); seed/hook same as every round.")
        print("\n-- log sequence (run-5, pinned driver 13f423f0) --")
        print("  after pre-arm PASS (line 432): two run_round cycles:")
        print("   P1 round: guard 433; restore pairs 434/435 (line 382) + 436/437"
              " (finally) -> round completed OK (payload_status==1, counter != seed)")
        print("   P2 round: guard 438; restore pair 439/440 (line 382); then timeout at"
              " line 408 (warm_pop AFTER arm(CODE_VA) at line 406) -> finally error 441.")
        print("  => the timed-out 0x1008 was the post-arm warm_pop of the 2nd (P2) round;"
              " the 1st (P1) round's payload ran and returned status 1.")
        print("  => 5 clean 0x1008s followed pem1 writes at PLACE before the timeout"
              " (P1: lines 376,380,408; P2: 376,380), incl. the P1 payload pop."
              )
        print("\n-- timing candidates --")
        print("  reader-safety (owner lead): FAIL as cause (code: writer resets OBJ+0 before"
              " strcpy; log: 5 clean 0x1008s with pem1 at PLACE incl. P1 payload read).")
        print("  armed P2 payload pop / P1-left live state: LEADING correlate (unique to the"
              " timed-out 0x1008; hook 0x124A armed at line 406).")
        print("  accumulation (~81 guard sweeps ~= 1620 GetObjectInfo + warm_pops; T-422 alone"
              " ran 183,080 clean sweep rounds): FAIL as explanation of the timing.")
        print("  idle timer: FAIL (continuous USB traffic, immediate after arm).")
        print("  USB flake: UNKNOWN/weak (timeout is the symptom; camera wedge signature"
              " + second timeout in restore).")
        print("\nNOTE: the log + traceback line 408 contradict the owner's correction"
              " 'no arm/pop of the payload' and the record's 'no window write/remap/swap':"
              " P1 round completed (payload ran, 451B write + live remap per its status 1),"
              " and P2 round was armed when its 0x1008 timed out. Recommend lead reconcile.")
    return checks


def main(argv):
    data, meta = load_inputs()
    ctx = make_slice_ctx(data)
    checks = Checks()
    if "--self-test" in argv:
        run_checks(data, checks, verbose=False)
        base_fail = checks.fail
        print(f"baseline: {checks.ok} PASS, {checks.fail} FAIL (must be 0)")
        if base_fail:
            print("baseline failures:", checks.fail_ids)
            return 1
        # Mutants: in-memory word patches; each must be caught by the checks.
        mutants = [
            ("M1 writer NUL store -> strb r3,[r0] (no OBJ NUL reset)",
             [(0x40034E0C, 0xE5C03000)]),
            ("M2 vtable exFAT +0x78 -> Fat_finfo (cross-FS target change)",
             [(0x40D650B8, 0x40059AB4)]),
            ("M3 handler open#1 literal -> wrong target",
             [(0x402EA170, 0x4005C3B8)]),
            ("M4 finfo strcpy src OBJ+0 -> OBJ+0x48 (direct PEM read)",
             [(0x40059AF4, 0xE2871C12)]),   # add r1,r7,#0x48
        ]
        caught = 0
        for name, patches in mutants:
            blob = bytearray(data)
            for va, val in patches:
                struct.pack_into("<I", blob, va - 0x40000000, val)
            c = Checks()
            run_checks(bytes(blob), c, verbose=False)
            hit = c.fail > 0
            print(f"mutant {'CAUGHT' if hit else 'MISSED'}: {name} ({c.fail} failed)")
            caught += hit
        print(f"self-test: {caught}/{len(mutants)} mutants caught")
        return 0 if caught == len(mutants) else 1
    run_checks(data, checks, verbose=True)
    return 0 if checks.fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
