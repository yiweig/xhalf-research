#!/usr/bin/env python3
"""T-479 Part B — independent validation of the T-472 re-sited C1 patch.

Fresh-code Unicorn 2.1.4 ARMv7 (A32) emulation of the patched APP slice AFTER the
native accept-tail `.bss` zeroing `0x40000684..0x400006C0`, covering:
  S1  boot zero-slide / flags guardrail + dispatcher-derived handover
  S2  stock-block 112-case NZCV invariance + 112 patched end-to-end runs
  S3  screen-ID / inactive-PB fallthrough
  S4  active 0x2050 lever-review paths (Mode A ABI isolation, Mode B native PB_Draw+converter)
  S5  refusals (with active-PB controls and read-log evidence)
  S6  address/base/offset, lr, marker and X127 mutants

Owner mandate (HOLD, 2026-12-31): all ARMv7 instruction execution is Unicorn 2.1.4.
Capstone 5.0.7 is used for static decode / mutant pinning only. There is NO Python
CPU instruction interpreter in this file. Python models only the documented external
stubs (logger skips; the Mode-A PB_Draw isolation stub), never cave/converter/stock
instruction semantics.

Run:  .venv/bin/python3 -B tests/t479-c1-unicorn.py
Exit: 0 iff all checks PASS; 2 on pin failure; 1 otherwise.
"""

import sys

sys.dont_write_bytecode = True

import hashlib
import os
import re
import struct
import time

import unicorn

assert unicorn.__version__ == "2.1.4", f"need Unicorn 2.1.4, got {unicorn.__version__}"
import capstone

assert capstone.__version__ == "5.0.7", f"need Capstone 5.0.7, got {capstone.__version__}"

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from unicorn import (
    Uc,
    UC_ARCH_ARM,
    UC_MODE_ARM,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_CPSR,
)

# --------------------------------------------------------------------------------------
# Paths and pinned inputs (fail closed, exit 2)
# --------------------------------------------------------------------------------------

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REL = {
    "app": "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
    "blob": "build/payloads/t472-c1-blob-212.bin",
    "resite": "build/payloads/t472-c1-resite-216.bin",
    "signed": "build/images/t461-c1-lever-fix-signed.dat",
    "log": "research/captures/2026-12-30-uart-boot1-3word-bss-crash.log",
    "t472script": "scripts/patches/t472_c1_resite.py",
}

PINS = {
    "app": "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    "blob": "fd06dacfd7959ae290cb2c4ef92d2acb591fabb4bca9897201eb8e8e0ab8cce2",
    "resite": "838fbb16024c5ac03e30b0d1bad15fe497c8c4a6c4654744b3d3e1cac5f7f421",
    "signed": "1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f",
    "log": "6fd98bd1ecb01099ce77a2317bd9b3a1520b262ca219daa84f0994ddca6153e8",
    "t472script": "4d91dbbe3c3328bac8dbf48d6cae7005f41eb748aaaaf95a60d97f85ad19fa8c",
}


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def load_pinned():
    raw = {}
    problems = []
    for key, rel in REL.items():
        path = os.path.join(ROOT, rel)
        try:
            with open(path, "rb") as fh:
                raw[key] = fh.read()
        except OSError as exc:
            problems.append(f"{rel}: {exc}")
            continue
        got = sha256_bytes(raw[key])
        if got != PINS[key]:
            problems.append(f"{rel}: SHA-256 {got} != pinned {PINS[key]}")
    if problems:
        print("PIN FAILURE (exit 2):")
        for p in problems:
            print("  " + p)
        sys.exit(2)
    return raw


RAW = load_pinned()
APP = RAW["app"]
BLOB = RAW["blob"]
RESITE = RAW["resite"]
SIGNED = RAW["signed"]
CRASH_LOG = RAW["log"].decode("utf-8", "replace")

APP_BASE = 0x40000000
APP_SIZE = len(APP)
assert APP_SIZE == 0xE38400, hex(APP_SIZE)
assert len(BLOB) == 212
assert len(RESITE) == 216

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)

# --------------------------------------------------------------------------------------
# Constants (byte-verified below against the pinned slice / blob / log)
# --------------------------------------------------------------------------------------

SITE = 0x4020F76C
SITE_STOCK = 0xEAFFE716
SITE_PATCHED = 0xEA1CB8EA

CAVE = 0x4093DB1C
CAVE_NWORDS = 53
CAVE_END = CAVE + 4 * CAVE_NWORDS  # 0x4093DBF0

STOCK_BLOCK = 0x402093CC
STOCK_BLOCK_STOP = (0x40209400, 0x40209404)

BSS_START = 0x40E37C00
BSS_END = 0x40E68880
OLD_CAVE = 0x40E38274
OLD_CAVE_END = 0x40E38348

ZERO_LOOP_START = 0x40000684
ZERO_LOOP_STOP = 0x400006C4
ZERO_LOOP_BAD = 0x40000724

SCREEN = 0x40E66958
CFG_SLOT = 0x40E0F514          # movw/movt r0 = 0x40E0F514; ldr r1,[r0] -> cfg pointer
PB_SLOT = 0x40E0F51C           # ldr r0,[r0,#8] -> 0x40E0F514+8 (CORRECTED from prompt's 0x...518)
DECOY_CFG_SLOT = 0x40E0F518    # only used by the PB-base mutant
S_SLOT = 0x40D65418            # dispatcher: ldr r3,[pc,#0x1c8] = 0x40D65418; ldr r3,[r3]

CFG = 0x41320000               # cfg struct; mode byte at CFG+0x886 (outside PB window)
PB = 0x41301000                # PB struct; fields <= PB+0x60
S_STRUCT = 0x41330000          # selector struct; byte S+6 = 5
SCRATCH = 0x41380000           # 1024-word zero code page (S1)
WILD = 0x41001000              # wild-section decoy pb (S5)

STACK_BASE = 0x41800000
STACK_SIZE = 0x00100000
ENTRY_SP = 0x41854068

ZERO_STATS = {"runs": 0, "ok": 0, "events": None, "bytes": None}

# Leaf/drawer tail targets decoded from PB_Draw bytes.
TAIL_FSIM = 0x402294D4
TAIL_NODRAW = 0x402298E0
TAIL_ALT = 0x4022A338
TAIL_MAIN = 0x40508FB0
PB_DRAW = 0x405621D4
PB_DRAW_LOGGER = 0x405621FC
PB_DRAW_RET_AFTER_LOGGER = 0x40562200
DISPATCHER = 0x4020F70C
DISPATCHER_LOGGER = 0x4020F728
DISPATCHER_RET_AFTER_LOGGER = 0x4020F72C

CAVE_BL_SITE = CAVE + 4 * 47            # 0x4093DBD8
CAVE_BL_RET = CAVE_BL_SITE + 4          # 0x4093DBDC (real return address after BL)
assert CAVE_BL_SITE == 0x4093DBD8 and CAVE_BL_RET == 0x4093DBDC

REG_ORDER = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
             "r8", "r9", "r10", "r11", "r12", "sp", "lr"]
UC_REG = {
    "r0": UC_ARM_REG_R0, "r1": UC_ARM_REG_R1, "r2": UC_ARM_REG_R2, "r3": UC_ARM_REG_R3,
    "r4": UC_ARM_REG_R4, "r5": UC_ARM_REG_R5, "r6": UC_ARM_REG_R6, "r7": UC_ARM_REG_R7,
    "r8": UC_ARM_REG_R8, "r9": UC_ARM_REG_R9, "r10": UC_ARM_REG_R10, "r11": UC_ARM_REG_R11,
    "r12": UC_ARM_REG_R12, "sp": UC_ARM_REG_SP, "lr": UC_ARM_REG_LR,
}

# --------------------------------------------------------------------------------------
# Check framework
# --------------------------------------------------------------------------------------

RESULTS = []  # (name, ok, detail)


def check(name, ok, detail=""):
    ok = bool(ok)
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + ("" if ok else f"   [{detail}]"))
    return ok


def info(msg):
    print(f"INFO {msg}")


def hx(v):
    return f"0x{v:08X}"


# --------------------------------------------------------------------------------------
# Decode helpers (Capstone + independent branch arithmetic = second decoder path)
# --------------------------------------------------------------------------------------


def decode_word(word, va):
    insns = list(MD.disasm(struct.pack("<I", word & 0xFFFFFFFF), va))
    if len(insns) != 1 or insns[0].size != 4:
        return None
    return insns[0]


def dec_str(word, va):
    ins = decode_word(word, va)
    return f"{ins.mnemonic} {ins.op_str}" if ins else "<UNDEF>"


def b_target_independent(word, va):
    """Independent A32 B/BL/Bcc target arithmetic (cond, 101 L imm24)."""
    if (word & 0x0E000000) != 0x0A000000:
        return None
    imm24 = word & 0xFFFFFF
    off = imm24 << 2
    if off & 0x02000000:
        off -= 0x04000000
    return (va + 8 + off) & 0xFFFFFFFF


def b_encoding_independent(target, va):
    off = target - (va + 8)
    assert off % 4 == 0, "branch target must be word aligned"
    assert -0x02000000 <= off < 0x02000000, "imm24 out of range"
    return 0xEA000000 | ((off >> 2) & 0xFFFFFF)


def rel32(va):
    return va - APP_BASE


def slice_u32(va):
    return struct.unpack_from("<I", APP, rel32(va))[0]


def slice_u16(va):
    return struct.unpack_from("<H", APP, rel32(va))[0]


def slice_u8(va):
    return APP[rel32(va)]


def blob_u32(i):
    return struct.unpack_from("<I", BLOB, 4 * i)[0]


# --------------------------------------------------------------------------------------
# Ground truth asserted from bytes (GT checks)
# --------------------------------------------------------------------------------------

GT_OK = {}


def ground_truth():
    # GT0: sizes and versions already enforced; record them.
    check("GT0 pinned inputs (6 files) hash-verified, sizes exact, Unicorn 2.1.4 / Capstone 5.0.7",
          True,
          f"app={APP_SIZE}B blob={len(BLOB)}B resite={len(RESITE)}B signed={len(SIGNED)}B")

    # GT1: resite = site word || blob; blob == resite[4:]
    site_word = struct.unpack_from("<I", RESITE, 0)[0]
    ok = (site_word == SITE_PATCHED and RESITE[4:] == BLOB
          and slice_u32(SITE) == SITE_STOCK)
    check("GT1 resite[0:4]=0xEA1CB8EA || blob; stock site word 0xEAFFE716", ok,
          f"resite_word={hx(site_word)} blob_eq={RESITE[4:] == BLOB}")
    GT_OK["GT1"] = ok

    # GT2: all 53 blob words exact.
    expected = [
        0xE92D4007, 0xE3050950, 0xE34400E6, 0xE3012008, 0xE19010B2,
        0xE3022050, 0xE1510002, 0x1A00002A,
        0xE30F0514, 0xE34400E0, 0xE5901000, 0xE5D11886, 0xE3510005, 0x1A000024,
        0xE5900008, 0xE3500000, 0x0A000021,
        0xE1A01000, 0xE1A01A21, 0xE3002413, 0xE1510002, 0x1A00001C,
        0xE1D010B6, 0xE3082000, 0xE1510002, 0x0A00000D, 0xE3510E31, 0x0A00000B,
        0xE3510C05, 0x0A000009, 0xE3002501, 0xE1510002, 0x0A000006,
        0xE2822001, 0xE1510002, 0x0A000003, 0xE2822001, 0xE1510002, 0x0A000000,
        0xEA00000A,
        0xE24DDF6A, 0xE3A01000, 0xE5CD10C0, 0xE3A01029, 0xE5CD11A0,
        0xE3A00001, 0xE1A0100D, 0xEBF0917D, 0xE28DDF6A, 0xE8BD4007,
        0xE12FFF1E, 0xE8BD4007, 0xEAE32DF6,
    ]
    got = [blob_u32(i) for i in range(CAVE_NWORDS)]
    diffs = [(i, expected[i], got[i]) for i in range(CAVE_NWORDS) if expected[i] != got[i]]
    check("GT2 53 blob words match pinned/expected words", not diffs, f"diffs={diffs}")

    # GT3: independent branch arithmetic == Capstone for every branch-class blob word.
    bad = []
    n_branch = 0
    for i, w in enumerate(got):
        va = CAVE + 4 * i
        t_ind = b_target_independent(w, va)
        ins = decode_word(w, va)
        if t_ind is not None:
            n_branch += 1
            ok_ins = ins is not None and (ins.mnemonic.startswith("b") or ins.mnemonic == "bl")
            if not ok_ins:
                bad.append((i, "capstone-not-branch"))
                continue
            # Capstone op_str is "#0x..." for branch targets.
            m = re.match(r"#(0x[0-9a-fA-F]+)$", ins.op_str)
            if not m or int(m.group(1), 16) != t_ind:
                bad.append((i, ins.op_str, hex(t_ind)))
    # Also exercise mutants of the formula: base -4 must change every resolved target.
    if n_branch:
        w = got[7]  # bne fallback
        t0 = b_target_independent(w, CAVE + 28)
        t1 = b_target_independent(w, CAVE + 24)
        formula_base_sensitive = (t0 != t1)
    else:
        formula_base_sensitive = False
    check("GT3 blob branch targets: independent imm24 arithmetic == Capstone; base mutant changes target",
          not bad and n_branch == 13 and formula_base_sensitive,
          f"n_branch={n_branch} bad={bad[:3]} base_sensitive={formula_base_sensitive}")

    # GT4: key blob disassembly strings (semantics the emulation depends on).
    key = [
        (0, "push {r0, r1, r2, lr}"),
        (1, "movw r0, #0x5950"),
        (2, "movt r0, #0x40e6"),
        (3, "movw r2, #0x1008"),
        (4, "ldrh r1, [r0, r2]"),
        (5, "movw r2, #0x2050"),
        (6, "cmp r1, r2"),
        (7, "bne #0x4093dbe8"),
        (8, "movw r0, #0xf514"),
        (9, "movt r0, #0x40e0"),
        (10, "ldr r1, [r0]"),
        (11, "ldrb r1, [r1, #0x886]"),
        (12, "cmp r1, #5"),
        (13, "bne #0x4093dbe8"),
        (14, "ldr r0, [r0, #8]"),
        (15, "cmp r0, #0"),
        (16, "beq #0x4093dbe8"),
        (17, "mov r1, r0"),
        (18, "lsr r1, r1, #0x14"),
        (19, "movw r2, #0x413"),
        (20, "cmp r1, r2"),
        (21, "bne #0x4093dbe8"),
        (22, "ldrh r1, [r0, #6]"),
        (23, "movw r2, #0x8000"),
        (24, "cmp r1, r2"),
        (25, "beq #0x4093dbbc"),
        (26, "cmp r1, #0x310"),
        (28, "cmp r1, #0x500"),
        (30, "movw r2, #0x501"),
        (33, "add r2, r2, #1"),
        (36, "add r2, r2, #1"),
        (39, "b #0x4093dbe8"),
        (40, "sub sp, sp, #0x1a8"),
        (41, "mov r1, #0"),
        (42, "strb r1, [sp, #0xc0]"),
        (43, "mov r1, #0x29"),
        (44, "strb r1, [sp, #0x1a0]"),
        (45, "mov r0, #1"),
        (46, "mov r1, sp"),
        (47, "bl #0x405621d4"),
        (48, "add sp, sp, #0x1a8"),
        (49, "pop {r0, r1, r2, lr}"),
        (50, "bx lr"),
        (51, "pop {r0, r1, r2, lr}"),
        (52, "b #0x402093cc"),
    ]
    bad = [(i, dec_str(got[i], CAVE + 4 * i), exp) for i, exp in key
           if dec_str(got[i], CAVE + 4 * i) != exp]
    check("GT4 key blob disassembly strings exact (gate/BL/fallback/ABI)", not bad, f"bad={bad[:4]}")

    # GT5: PB_Draw words + pools.
    pb_words = {
        0x405621D4: 0xE92D40F8, 0x405621FC: 0xEBEA8798, 0x40562200: 0xE3540000,
        0x40562214: 0xEBFFFF52, 0x4056221C: 0xE5D611A0, 0x40562230: 0xE3510028,
        0x40562234: 0x88BD80F8, 0x40562250: 0xE5D330FD, 0x40562254: 0xE3530000,
        0x40562268: 0xE8BD40F8, 0x4056226C: 0xEAF31C98, 0x40562284: 0xEAF31D95,
        0x4056228C: 0x08BD80F8, 0x4056229C: 0xEAF32025, 0x405622A4: 0xEAFE9B41,
    }
    bad = [(va, hx(slice_u32(va)), hx(w)) for va, w in pb_words.items() if slice_u32(va) != w]
    pb_pools_ok = (slice_u32(0x405622A8) == 0x40E0F514 and slice_u32(0x405622AC) == 0x40BD5984)
    bl_logger = b_target_independent(slice_u32(0x405621FC), 0x405621FC) == 0x40004064
    bl_conv = b_target_independent(slice_u32(0x40562214), 0x40562214) == 0x40561F64
    b_fsim = b_target_independent(slice_u32(0x4056226C), 0x4056226C) == TAIL_FSIM
    b_nodraw = b_target_independent(slice_u32(0x40562284), 0x40562284) == TAIL_NODRAW
    b_alt = b_target_independent(slice_u32(0x4056229C), 0x4056229C) == TAIL_ALT
    b_main = b_target_independent(slice_u32(0x405622A4), 0x405622A4) == TAIL_MAIN
    check("GT5 PB_Draw key words/pools + all five BL/B tail targets",
          not bad and pb_pools_ok and bl_logger and bl_conv and b_fsim and b_nodraw and b_alt and b_main,
          f"bad={bad[:3]} pools={pb_pools_ok} targets={[bl_logger, bl_conv, b_fsim, b_nodraw, b_alt, b_main]}")

    # GT6: converter words + pool + the true pb slot offset (+8 -> 0x40E0F51C).
    conv_words = {
        0x40561F64: 0xE5D031A0, 0x40561F68: 0xE3530029, 0x40561F6C: 0x112FFF1E,
        0x40561F70: 0xE59F3250, 0x40561F74: 0xE5932008, 0x40561F78: 0xE5D23048,
        0x40561F80: 0x1A000030, 0x40561F84: 0xE5D030C0, 0x40561F8C: 0xE1D230B6,
        0x40561F90: 0x1A000001, 0x40561FE4: 0xE3530902, 0x40561FF0: 0xE1D235BE,
        0x405621C0: 0xE5C031A0, 0x405621C4: 0xE12FFF1E,
    }
    bad = [(va, hx(slice_u32(va)), hx(w)) for va, w in conv_words.items() if slice_u32(va) != w]
    pool_ok = slice_u32(0x405621C8) == 0x40E0F514
    ldr_r3_pool = decode_word(slice_u32(0x40561F70), 0x40561F70)
    ldr_r2_slot = decode_word(slice_u32(0x40561F74), 0x40561F74)
    slot_ok = (ldr_r3_pool is not None and ldr_r3_pool.op_str == "r3, [pc, #0x250]"
               and ldr_r2_slot is not None and ldr_r2_slot.op_str == "r2, [r3, #8]")
    check("GT6 converter key words/pool; ldr r2,[r3,#8] => pb slot VA 0x40E0F51C",
          not bad and pool_ok and slot_ok,
          f"bad={bad[:3]} pool={pool_ok} slots={slot_ok}")

    # GT7: stock block 15 words + branch targets.
    sb = [
        0xE92D40F0, 0xE3510002, 0xE24DD014, 0xE1A05001, 0xE1A07002,
        0x0A000006, 0x8A000001, 0xE3510000, 0xEA000002, 0xE3510003,
        0x0A000002, 0xE3510010, 0x0A000000, 0xEB005D42, 0xE59F01CC,
    ]
    bad = [(i, hx(slice_u32(STOCK_BLOCK + 4 * i)), hx(w)) for i, w in enumerate(sb)
           if slice_u32(STOCK_BLOCK + 4 * i) != w]
    tgt = {
        5: 0x40209400, 6: 0x402093F0, 8: 0x402093FC, 10: 0x40209404,
        12: 0x40209404,
    }
    badt = [(i, hx(b_target_independent(sb[i], STOCK_BLOCK + 4 * i) or 0), hx(t))
            for i, t in tgt.items()
            if b_target_independent(sb[i], STOCK_BLOCK + 4 * i) != t]
    ins13 = decode_word(sb[13], STOCK_BLOCK + 52)
    bl13_ok = (ins13 is not None and ins13.mnemonic == "bl"
               and b_target_independent(sb[13], STOCK_BLOCK + 52) == 0x40220910)
    ins14 = decode_word(sb[14], STOCK_BLOCK + 56)
    ldr14_ok = ins14 is not None and ins14.op_str == "r0, [pc, #0x1cc]"
    check("GT7 stock block 15 words + branch targets + bl/ldr at 0x40209400/404",
          not bad and not badt and bl13_ok and ldr14_ok,
          f"bad={bad[:2]} badt={badt[:2]} bl={bl13_ok} ldr={ldr14_ok}")

    # GT8: zero loop words + bounds table words.
    zw = {
        0x40000684: 0xE59F210C, 0x40000688: 0xE592301C, 0x4000068C: 0xE592202C,
        0x40000690: 0xE282203F, 0x40000694: 0xE3C2203F, 0x40000698: 0xE1520003,
        0x4000069C: 0x9A000020, 0x400006A0: 0xE2821101, 0x400006A4: 0xE2833101,
        0x400006A8: 0xE3A02000, 0x400006AC: 0xE4832010, 0x400006B0: 0xE1530001,
        0x400006B4: 0xE503200C, 0x400006B8: 0xE5032008, 0x400006BC: 0xE5032004,
        0x400006C0: 0x1AFFFFF9, 0x400006C4: 0xEA000016,
    }
    bad = [(va, hx(slice_u32(va)), hx(w)) for va, w in zw.items() if slice_u32(va) != w]
    w7 = slice_u32(0x40000B1C)
    w11 = slice_u32(0x40000B2C)
    end = (w11 + 0x3F) & ~0x3F
    bounds_ok = (slice_u32(0x40000798) == 0x40000B00 and w7 == 0x00E37C00
                 and w11 == 0x00E68858 and end == 0x00E68880)
    t_bls = b_target_independent(zw[0x4000069C], 0x4000069C)
    t_loop = b_target_independent(zw[0x400006C0], 0x400006C0)
    check("GT8 zero loop words + bounds [0x40E37C00,0x40E68880) + branch targets",
          not bad and bounds_ok and t_bls == 0x40000724 and t_loop == 0x400006AC,
          f"bad={bad[:2]} bounds={bounds_ok} t_bls={hx(t_bls or 0)} t_loop={hx(t_loop or 0)}")

    # GT9: dispatcher words + pool.
    dw = {
        0x4020F70C: 0xE92D4038, 0x4020F710: 0xE1A05000, 0x4020F714: 0xE1A04001,
        0x4020F718: 0xE59F01EC, 0x4020F71C: 0xE59F11EC, 0x4020F720: 0xE1A02005,
        0x4020F724: 0xE1A03004, 0x4020F728: 0xEBF7D24D, 0x4020F72C: 0xE3550001,
        0x4020F730: 0x0A00000E, 0x4020F734: 0x3A000002, 0x4020F738: 0xE3550002,
        0x4020F73C: 0x18BD8038, 0x4020F740: 0xEA000063, 0x4020F744: 0xE59F31C8,
        0x4020F748: 0xE1A01004, 0x4020F74C: 0xE5933000, 0x4020F750: 0xE5D32006,
        0x4020F754: 0xE3520009, 0x4020F758: 0x83A02000, 0x4020F75C: 0x85C32006,
        0x4020F760: 0xE5D30006, 0x4020F764: 0xE3A02000, 0x4020F768: 0xE8BD4038,
        0x4020F76C: 0xEAFFE716,
    }
    bad = [(va, hx(slice_u32(va)), hx(w)) for va, w in dw.items() if slice_u32(va) != w]
    pool_ok = (slice_u32(0x4020F90C) == 0x40B1F6D2
               and slice_u32(0x4020F910) == 0x40B1DE42
               and slice_u32(0x4020F914) == 0x40D65418)
    bl_logger = b_target_independent(0xEBF7D24D, 0x4020F728) == 0x40004064
    t_beq = b_target_independent(0x0A00000E, 0x4020F730) == 0x4020F770
    t_blo = b_target_independent(0x3A000002, 0x4020F734) == 0x4020F744
    check("GT9 dispatcher words + pools + logger/blo targets", not bad and pool_ok and bl_logger and t_beq and t_blo,
          f"bad={bad[:2]} pool={pool_ok} bl={bl_logger} beq={t_beq} blo={t_blo}")

    # GT10: leaf table pattern (all 41 indices; expected classes derived from bytes).
    problems = []
    for idx in range(0x29):
        base = 0x40BD5984 + idx
        b30, b59, b82, bfd = slice_u8(base + 0x30), slice_u8(base + 0x59), slice_u8(base + 0x82), slice_u8(base + 0xFD)
        if idx <= 0x0C:
            if not (b30 == 0 and bfd == 1 and b82 == idx):
                problems.append((idx, b30, b59, b82, bfd))
        elif idx == 0x0D:
            if not (b30 == 1 and bfd == 0 and b82 == 0):
                problems.append((idx, b30, b59, b82, bfd))
        elif idx == 0x0E:
            if not (b30 == 1 and bfd == 0):
                problems.append((idx, b30, b59, b82, bfd))
    check("GT10 leaf table 0x40BD5984: idx 0..0xC b30=0/bfd=1/b82=idx; 0xD/E b30=1/bfd=0",
          not problems, f"problems={problems[:4]}")

    # GT11: crash log register fields parsed from text.
    pairs = re.findall(r"\(([A-Za-z0-9]{1,4})\s*\)\s*([0-9a-fA-F]{8})", CRASH_LOG)
    parsed = {}
    for k, v in pairs:
        parsed.setdefault(k.lower(), int(v, 16))
    need = {"epc", "sr", "lr", "sp"} | {f"r{i}" for i in range(13)}
    missing = sorted(need - set(parsed))
    expected_log = {
        "epc": 0x40E38584, "sr": 0x8000001F, "lr": 0x404BE9E4, "sp": 0x41854068,
        "r0": 5, "r1": 0xE, "r2": 0, "r3": 0x40E65930, "r4": 1, "r5": 1, "r6": 0,
        "r7": 0x40D65418, "r8": 0xBF1CA335, "r9": 0, "r10": 0x418531C0, "r11": 0,
        "r12": 0x00A0000E,
    }
    bad = [(k, hex(parsed.get(k, -1)), hex(v)) for k, v in expected_log.items() if parsed.get(k) != v]
    z = (parsed.get("sr", 0) >> 30) & 1
    check("GT11 crash log parse: all 17 fields exact + CPSR 0x8000001F with Z=0",
          not missing and not bad and z == 0,
          f"missing={missing} bad={bad[:3]} Z={z}")
    GT_OK["log"] = parsed

    # GT12: crash-log dump evidence substrings (zeroed .bss + fault word).
    subs = [
        "Program dead @[40e38584]4001fc78",
        "(epc)40e38584 (sr )8000001f",
        "40e38400 00000000 00000000-00000000 00000000",
        "40e38550 00000000 00000000-00000000 6000001f",
        "40e38580 2000001f 4001fc78",
    ]
    missing = [s for s in subs if s not in CRASH_LOG]
    check("GT12 crash log dump shows zeroed .bss rows and fault word 0x4001FC78 at 0x40E38584",
          not missing, f"missing={missing}")

    # GT13: Sitting-2 signed image inspection (old .bss cave present before zeroing).
    app_off = 0x08FE3D20

    def sit2(va, n):
        o = app_off + va - APP_BASE
        return SIGNED[o:o + n]

    sit_site = struct.unpack("<I", sit2(SITE, 4))[0]
    sit_site_target = b_target_independent(sit_site, SITE)
    old_first = struct.unpack("<I", sit2(OLD_CAVE, 4))[0]
    old_span = sit2(OLD_CAVE, OLD_CAVE_END - OLD_CAVE)          # 212 B old cave blob
    wide_span = sit2(OLD_CAVE, 0x40E38584 - OLD_CAVE)           # 784 B boot1 slide range
    nonzero_old = sum(1 for b in old_span if b)
    nonzero_wide = sum(1 for b in wide_span if b)
    new_cave_zero = (sit2(CAVE, 212) == bytes(212))
    ok13 = (sit_site_target == OLD_CAVE and old_first == 0xE92D4007
            and nonzero_old > 0 and new_cave_zero)
    check("GT13 Sitting-2 image: site -> 0x40E38274; old cave holds 0xE92D4007 push; new .text cave zero",
          ok13,
          f"site_target={hx(sit_site_target or 0)} old_first={hx(old_first)} nonzero={nonzero_old} "
          f"new_cave_zero={new_cave_zero}")
    info(f"Sitting-2 file bytes: [0x40E38274,0x40E38348) (212 B old cave) {nonzero_old} non-zero; "
         f"[0x40E38274,0x40E38584) (784 B slide range) {nonzero_wide} non-zero "
         f"(pre-zeroing file bytes; runtime accept-tail zeroing clears the whole .bss; see GT12)")


# --------------------------------------------------------------------------------------
# Memory templates, native zero loop, and the per-scenario memory pipeline
# --------------------------------------------------------------------------------------

STOCK16 = bytearray(0x01000000)
STOCK16[0:APP_SIZE] = APP
STOCK16 = bytes(STOCK16)

patched = bytearray(STOCK16)
struct.pack_into("<I", patched, rel32(SITE), SITE_PATCHED)
patched[rel32(CAVE):rel32(CAVE) + len(BLOB)] = BLOB
PATCHED16 = bytes(patched)
del patched

BSS_SENTINEL = b"\xff" * (BSS_END - BSS_START)
STACK_SENTINEL = b"\x5a" * STACK_SIZE
WILD_SENTINEL = b"\xa5" * 0x00100000
ZERO_413 = bytes(0x00100000)

assert len(BSS_SENTINEL) == 0x30C80 == 199808


class HarnessError(RuntimeError):
    pass


def u32_at(uc, va):
    return struct.unpack("<I", uc.mem_read(va, 4))[0]


def u16_at(uc, va):
    return struct.unpack("<H", uc.mem_read(va, 2))[0]


def u8_at(uc, va):
    return uc.mem_read(va, 1)[0]


def make_uc(patched_flag):
    """Fresh Uc + pinned template + 0xFF .bss sentinel + native accept-tail zero loop."""
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(0x40000000, 0x01000000)
    uc.mem_write(0x40000000, PATCHED16 if patched_flag else STOCK16)
    # Step 2: non-zero sentinel over .bss (file-backed + RAM) INCLUDING old cave/screen.
    uc.mem_write(BSS_START, BSS_SENTINEL)
    if u8_at(uc, OLD_CAVE) != 0xFF or u8_at(uc, SCREEN) != 0xFF:
        raise HarnessError("bss sentinel pre-fill did not take")
    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.mem_write(STACK_BASE, STACK_SENTINEL)
    uc.mem_map(0x41000000, 0x00100000)
    uc.mem_write(0x41000000, WILD_SENTINEL)
    uc.mem_map(0x41300000, 0x00100000)
    uc.mem_write(0x41300000, ZERO_413)

    # Step 4: native accept-tail zero loop.
    state = {"events": 0, "bytes": 0, "bad": []}
    covered = bytearray(BSS_END - BSS_START)

    def wh(uc_, access, addr, size, value, ud):
        state["events"] += 1
        state["bytes"] += size
        if BSS_START <= addr and addr + size <= BSS_END:
            off = addr - BSS_START
            covered[off:off + size] = b"\x01" * size
        else:
            state["bad"].append((addr, size))

    def ch(uc_, addr, size, ud):
        if addr == ZERO_LOOP_STOP:
            uc_.emu_stop()
        elif addr == ZERO_LOOP_BAD:
            state["bad"].append(("bad-pc", addr))
            uc_.emu_stop()

    hw = uc.hook_add(UC_HOOK_MEM_WRITE, wh)
    hc = uc.hook_add(UC_HOOK_CODE, ch, begin=ZERO_LOOP_STOP, end=ZERO_LOOP_STOP + 3)
    hb = uc.hook_add(UC_HOOK_CODE, ch, begin=ZERO_LOOP_BAD, end=ZERO_LOOP_BAD + 3)
    uc.reg_write(UC_ARM_REG_CPSR, 0x0000001F)  # CPSR first (mode banking)
    uc.emu_start(ZERO_LOOP_START, 0, count=200000)
    pc = uc.reg_read(UC_ARM_REG_PC)
    uc.hook_del(hw)
    uc.hook_del(hc)
    uc.hook_del(hb)

    ok = (pc == ZERO_LOOP_STOP
          and state["events"] == 49952
          and state["bytes"] == 199808
          and covered.count(1) == 199808
          and not state["bad"])
    if not ok:
        raise HarnessError(
            f"native zero loop failed: pc={hx(pc)} events={state['events']} "
            f"bytes={state['bytes']} covered={covered.count(1)} bad={state['bad'][:3]}")
    ZERO_STATS["runs"] += 1
    ZERO_STATS["ok"] += 1
    if ZERO_STATS["events"] is None:
        ZERO_STATS["events"] = state["events"]
        ZERO_STATS["bytes"] = state["bytes"]

    # Step 5: post-zero assertions.
    bss_now = bytes(uc.mem_read(BSS_START, BSS_END - BSS_START))
    if bss_now != bytes(BSS_END - BSS_START):
        raise HarnessError("bss not zero after native accept-tail loop")
    if patched_flag:
        if bytes(uc.mem_read(CAVE, len(BLOB))) != BLOB:
            raise HarnessError("blob did not survive .bss zeroing")
        if u32_at(uc, SITE) != SITE_PATCHED:
            raise HarnessError("patched site word did not survive zeroing")
    else:
        if bytes(uc.mem_read(CAVE, len(BLOB))) != bytes(len(BLOB)):
            raise HarnessError("stock cave range is not zero")
        if u32_at(uc, SITE) != SITE_STOCK:
            raise HarnessError("stock site word changed")
    if bytes(uc.mem_read(OLD_CAVE, OLD_CAVE_END - OLD_CAVE)) != bytes(OLD_CAVE_END - OLD_CAVE):
        raise HarnessError("old .bss cave is not all-zero after zeroing")
    return uc


# ------------------------------- runtime input helpers ----------------------------------


def set_screen(uc, val):
    uc.mem_write(SCREEN, struct.pack("<H", val & 0xFFFF))


def set_cfg_mode(uc, mode=5, cfg=CFG):
    uc.mem_write(CFG_SLOT, struct.pack("<I", cfg))
    uc.mem_write(cfg + 0x886, bytes([mode & 0xFF]))


def set_pb(uc, family=0x8000, p48=0, p4c=0, bf=0x800, pb=PB):
    uc.mem_write(PB_SLOT, struct.pack("<I", pb))
    uc.mem_write(pb + 0x06, struct.pack("<H", family & 0xFFFF))
    uc.mem_write(pb + 0x48, bytes([p48 & 0xFF]))
    uc.mem_write(pb + 0x4C, struct.pack("<I", p4c & 0xFFFFFFFF))
    uc.mem_write(pb + 0x5E, struct.pack("<H", bf & 0xFFFF))


def set_pb_slot(uc, pb):
    uc.mem_write(PB_SLOT, struct.pack("<I", pb & 0xFFFFFFFF))


def set_S(uc, val6=5, s=S_STRUCT):
    uc.mem_write(S_SLOT, struct.pack("<I", s))
    uc.mem_write(s + 6, bytes([val6 & 0xFF]))


def inputs_active(uc, screen=0x2050, mode=5, family=0x8000, bf=0x800, p48=0, p4c=0, pb=PB):
    set_screen(uc, screen)
    set_cfg_mode(uc, mode)
    set_pb(uc, family=family, p48=p48, p4c=p4c, bf=bf, pb=pb)


# ------------------------------- state read/write ---------------------------------------


def read_gprs(uc):
    return {k: int(uc.reg_read(reg)) & 0xFFFFFFFF for k, reg in UC_REG.items()}


def write_state(uc, regs, cpsr):
    """CPSR FIRST: writing CPSR switches banked SP/LR in Unicorn 2.1.4."""
    uc.reg_write(UC_ARM_REG_CPSR, cpsr & 0xFFFFFFFF)
    for k in REG_ORDER:
        uc.reg_write(UC_REG[k], regs[k] & 0xFFFFFFFF)
    got = read_gprs(uc)
    want = {k: regs[k] & 0xFFFFFFFF for k in REG_ORDER}
    if got != want:
        raise HarnessError(f"register write-back mismatch: got={got} want={want}")
    if int(uc.reg_read(UC_ARM_REG_CPSR)) != (cpsr & 0xFFFFFFFF):
        raise HarnessError("CPSR write-back mismatch")


# ------------------------------- scenario runner ----------------------------------------


class RunResult:
    def __init__(self):
        self.pc = None
        self.regs = None
        self.cpsr = None
        self.trace = []
        self.writes = []  # (addr, size, value)
        self.reads = []   # (addr, size)
        self.stop_hit = False
        self.stop_addr = None
        self.error = None
        self.stubs = {"dispatcher_logger": 0, "pbdraw_logger": 0, "pbdraw_stub": 0}
        self.probes = {}  # addr -> list of (cpsr, regs) snapshots at first visit


def do_run(uc, begin, stop_set, count_cap, entry_regs, cpsr,
           stub_dispatcher_logger=False, stub_pbdraw_logger=False,
           pbdraw_stub=None, pbdraw_probe=None, probe_addrs=()):
    write_state(uc, entry_regs, cpsr)
    res = RunResult()
    stops = set(stop_set)
    probe_set = set(probe_addrs)

    def code_hook(uc_, addr, size, ud):
        res.trace.append(addr)
        if addr in probe_set and addr not in res.probes:
            res.probes[addr] = (int(uc_.reg_read(UC_ARM_REG_CPSR)), read_gprs(uc_))
        if stub_dispatcher_logger and addr == DISPATCHER_LOGGER:
            res.stubs["dispatcher_logger"] += 1
            uc_.reg_write(UC_ARM_REG_PC, DISPATCHER_RET_AFTER_LOGGER)
            return
        if stub_pbdraw_logger and addr == PB_DRAW_LOGGER:
            res.stubs["pbdraw_logger"] += 1
            uc_.reg_write(UC_ARM_REG_R0, 0)
            uc_.reg_write(UC_ARM_REG_PC, PB_DRAW_RET_AFTER_LOGGER)
            return
        if pbdraw_stub is not None and addr == PB_DRAW:
            res.stubs["pbdraw_stub"] += 1
            pbdraw_stub(uc_, res)
            return
        if pbdraw_probe is not None and addr == PB_DRAW:
            pbdraw_probe(uc_, res)
        if addr in stops:
            res.stop_hit = True
            res.stop_addr = addr
            uc_.emu_stop()

    def wh(uc_, access, addr, size, value, ud):
        res.writes.append((addr, size, value))

    def rh(uc_, access, addr, size, value, ud):
        res.reads.append((addr, size))

    h1 = uc.hook_add(UC_HOOK_CODE, code_hook)
    h2 = uc.hook_add(UC_HOOK_MEM_WRITE, wh)
    h3 = uc.hook_add(UC_HOOK_MEM_READ, rh)
    try:
        uc.emu_start(begin, 0, count=count_cap)
    except UcError as exc:
        res.error = f"{exc} (pc={hx(int(uc.reg_read(UC_ARM_REG_PC)))})"
    res.pc = int(uc.reg_read(UC_ARM_REG_PC)) & 0xFFFFFFFF
    res.regs = read_gprs(uc)
    res.cpsr = int(uc.reg_read(UC_ARM_REG_CPSR)) & 0xFFFFFFFF
    res.n_instr = len(res.trace)
    uc.hook_del(h1)
    uc.hook_del(h2)
    uc.hook_del(h3)
    return res


def was_read(res, va, size=1):
    lo, hi = va, va + size
    return any(a < hi and (a + s) > lo for a, s in res.reads)


def reads_in(res, lo, hi):
    return [(a, s) for a, s in res.reads if a < hi and (a + s) > lo]


def write_byte_union(res):
    n = sum(s for _, s, _ in res.writes)
    return n


def push_events_ok(uc, res, sp, vals):
    """Exactly 4 size-4 stores at [sp-16,sp) with the given values, in order."""
    exp_addrs = [sp - 16, sp - 12, sp - 8, sp - 4]
    if len(res.writes) != 4:
        return False, f"events={len(res.writes)}"
    for (a, s, v), ea, ev in zip(res.writes, exp_addrs, vals):
        if a != ea or s != 4 or v != (ev & 0xFFFFFFFF):
            return False, f"got={[(hex(x), y, hex(z)) for x, y, z in res.writes]}"
    mem = bytes(uc.mem_read(sp - 16, 16))
    want = struct.pack("<IIII", *[v & 0xFFFFFFFF for v in vals])
    if mem != want:
        return False, f"mem={mem.hex()}"
    return True, "4x4B"


# --------------------------------------------------------------------------------------
# S1 — boot zero-slide / flags guardrail + dispatcher-derived handover
# --------------------------------------------------------------------------------------

BOOT_REGS = None
DISPATCH_ENTRY = None


def build_boot_regs():
    global BOOT_REGS, DISPATCH_ENTRY
    p = GT_OK["log"]
    BOOT_REGS = {
        "r0": p["r0"], "r1": p["r1"], "r2": p["r2"], "r3": p["r3"],
        "r4": p["r4"], "r5": p["r5"], "r6": p["r6"], "r7": p["r7"],
        "r8": p["r8"], "r9": p["r9"], "r10": p["r10"], "r11": p["r11"],
        "r12": p["r12"], "sp": p["sp"], "lr": p["lr"],
    }
    DISPATCH_ENTRY = dict(BOOT_REGS)
    DISPATCH_ENTRY["r0"] = 0  # entry selector: r0==0 takes the 0x4020F744 (site) path


def s1_checks():
    p = GT_OK["log"]
    boot_cpsr = p["sr"]
    z = (boot_cpsr >> 30) & 1
    if z != 0:
        check("S1.0 boot CPSR has Z=0", False, hex(boot_cpsr))
        return

    # S1.1a: zero-slide over 1024 andeq words with Z=0 CPSR values.
    z0_cpsrs = [
        ("N0Z0C0V0", 0x0000001F),
        ("N1Z0C0V0", 0x8000001F),
        ("N0Z0C1V0", 0x2000001F),
        ("N1Z0C1V0", 0xA000001F),
    ]
    all_ok = True
    details = []
    for name, cpsr in z0_cpsrs:
        try:
            uc = make_uc(patched_flag=True)
            uc.mem_write(SCRATCH, b"\x00\x00\x00\x00" * 1024)
            regs = {f"r{k}": 0x11110000 + 0x1000 * k + 0x37 for k in range(13)}
            regs["sp"] = 0x41850000
            regs["lr"] = 0x33334444
            assert len({regs[k] for k in REG_ORDER}) == 15
            write_state(uc, regs, cpsr)
            before_regs, before_cpsr = read_gprs(uc), uc.reg_read(UC_ARM_REG_CPSR)
            uc.emu_start(SCRATCH, 0, count=1024)
            after_regs, after_cpsr = read_gprs(uc), uc.reg_read(UC_ARM_REG_CPSR)
            pc = int(uc.reg_read(UC_ARM_REG_PC))
            ok = (pc == SCRATCH + 4096 and after_regs == before_regs
                  and after_cpsr == before_cpsr and before_regs == {k: regs[k] for k in REG_ORDER})
            all_ok &= ok
            details.append(f"{name}:pc={hx(pc)} regs_eq={after_regs == before_regs} cpsr_eq={after_cpsr == before_cpsr}")
        except HarnessError as exc:
            all_ok = False
            details.append(f"{name}:HARNESS {exc}")
    check("S1.1a 1024x 0x00000000 slide (CPSR Z=0, 4 NZCV combos): PC+4096, all 15 GPRs+CPSR unchanged",
          all_ok, "; ".join(details))

    # S1.1b: Z=1 controls (andeq executes; r0 &= r0 identity).
    all_ok = True
    details = []
    for name, cpsr in [("N0Z1C0V0", 0x4000001F), ("N1Z1C0V0", 0xC000001F)]:
        try:
            uc = make_uc(patched_flag=True)
            uc.mem_write(SCRATCH, b"\x00\x00\x00\x00" * 1024)
            regs = {f"r{k}": 0x11110000 + 0x1000 * k + 0x37 for k in range(13)}
            regs["sp"] = 0x41850000
            regs["lr"] = 0x33334444
            write_state(uc, regs, cpsr)
            before_regs, before_cpsr = read_gprs(uc), uc.reg_read(UC_ARM_REG_CPSR)
            uc.emu_start(SCRATCH, 0, count=1024)
            after_regs, after_cpsr = read_gprs(uc), uc.reg_read(UC_ARM_REG_CPSR)
            pc = int(uc.reg_read(UC_ARM_REG_PC))
            ok = (pc == SCRATCH + 4096 and after_regs == before_regs and after_cpsr == before_cpsr)
            all_ok &= ok
            details.append(f"{name}:pc={hx(pc)} regs_eq={after_regs == before_regs} cpsr_eq={after_cpsr == before_cpsr}")
        except HarnessError as exc:
            all_ok = False
            details.append(f"{name}:HARNESS {exc}")
    check("S1.1b Z=1 controls: andeq executes (r0&=r0 identity), PC+4096, all GPRs+CPSR unchanged",
          all_ok, "; ".join(details))

    # S1.2: exact boot1 slide range micro-test.
    try:
        uc = make_uc(patched_flag=True)
        zero = bytes(uc.mem_read(OLD_CAVE, 0x40E38584 - OLD_CAVE))
        pre_ok = (zero == bytes(0x310))
        uc.mem_write(0x40E38584, struct.pack("<I", 0xE7FFFFFF))
        write_state(uc, BOOT_REGS, boot_cpsr)
        before_regs, before_cpsr = read_gprs(uc), uc.reg_read(UC_ARM_REG_CPSR)
        trace = []

        def hook(uc_, addr, size, ud):
            trace.append(addr)
            if addr == 0x40E38584:
                uc_.emu_stop()

        h = uc.hook_add(UC_HOOK_CODE, hook)
        uc.emu_start(OLD_CAVE, 0, count=10000)
        uc.hook_del(h)
        pc = int(uc.reg_read(UC_ARM_REG_PC))
        after_regs, after_cpsr = read_gprs(uc), uc.reg_read(UC_ARM_REG_CPSR)
        seq = trace[:-1]
        ok = (pc == 0x40E38584 and pre_ok and len(seq) == 196
              and seq == list(range(OLD_CAVE, 0x40E38584, 4))
              and trace[-1] == 0x40E38584
              and after_regs == before_regs and after_cpsr == before_cpsr)
        check("S1.2 boot1 slide [0x40E38274,0x40E38584): 196 zero-words, stop AT 0x40E38584, "
              "all 15 GPRs+CPSR identical", ok,
              f"pc={hx(pc)} seq={len(seq)} zero_ok={pre_ok} regs_eq={after_regs == before_regs} "
              f"cpsr_eq={after_cpsr == before_cpsr}")
        info(f"CASE S1.2: stop={hx(pc)} zero_words={len(seq)} trace_len={len(trace)} "
             f"cpsr_before={hx(before_cpsr)} cpsr_after={hx(after_cpsr)}")
    except HarnessError as exc:
        check("S1.2 boot1 slide micro-test", False, f"HARNESS {exc}")

    # S1.3: dispatcher-derived handover to the site.
    try:
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x0000)  # non-2050 so the continuous run falls back
        set_S(uc, 5)
        res = do_run(uc, DISPATCHER, {SITE}, 2000, DISPATCH_ENTRY, 0x0000001F,
                     stub_dispatcher_logger=True, probe_addrs=(SITE,))
        expected_site = {k: BOOT_REGS[k] for k in REG_ORDER}
        # BOOT_REGS is the crash-site state (r0=5, ...) == dispatcher handover.
        hand_ok = (res.stop_hit and res.pc == SITE and res.stubs["dispatcher_logger"] == 1
                   and res.error is None and res.regs == expected_site
                   and res.cpsr == 0x8000001F)
        push_ok, push_detail = push_events_ok(
            uc, res, ENTRY_SP, [0x40E65930, 1, 1, 0x404BE9E4])
        read_ok = (was_read(res, S_SLOT, 4) and was_read(res, S_STRUCT + 6, 1))
        # strbhi at 0x4020F75C must not execute: 4 push stores only, none at [S+6].
        strbhi_ok = (len(res.writes) == 4 and not any(a == S_STRUCT + 6 for a, s, v in res.writes))
        check("S1.3a dispatcher 0x4020F70C -> site 0x4020F76C: boot1 crash regs incl ip, "
              "CPSR 0x8000001F, 1 logger stub, strbhi not executed", hand_ok and push_ok and read_ok and strbhi_ok,
              f"stop={res.stop_hit}/{hx(res.pc)} stubs={res.stubs} cpsr={hx(res.cpsr)} "
              f"regs_ok={res.regs == expected_site} push={push_detail} err={res.error}")
        info("S1.3a observed site regs: " + " ".join(f"{k}={hx(res.regs[k])}" for k in REG_ORDER)
             + f" cpsr={hx(res.cpsr)}")

        # Continuous runs: patched vs stock from the same dispatcher entry.
        def continuous(patched_flag, stop_set):
            u = make_uc(patched_flag=patched_flag)
            inputs_active(u, screen=0x0000)
            set_S(u, 5)
            r = do_run(u, DISPATCHER, stop_set, 5000, DISPATCH_ENTRY, 0x0000001F,
                       stub_dispatcher_logger=True, probe_addrs=(SITE, 0x402093CC))
            return u, r

        ucA, resA = continuous(True, {0x402093CC})
        ucB, resB = continuous(False, {0x402093CC})
        traceA = resA.trace
        land_ok = (resA.stop_hit and resA.pc == 0x402093CC
                   and SITE in traceA and CAVE in traceA and 0x4093DBEC in traceA
                   and resA.regs == BOOT_REGS and resA.cpsr == 0x8000001F)
        writes_ok = (len(resA.writes) == 8 and all(
            ENTRY_SP - 16 <= a < ENTRY_SP and s == 4 for a, s, v in resA.writes))
        compare_ok = (resB.stop_hit and resA.pc == resB.pc and resA.regs == resB.regs
                      and resA.cpsr == resB.cpsr)
        check("S1.3b continuous 0x4020F70C -> patched site -> cave fallback -> 0x402093CC: "
              "trace site+cave+fallback-b, crash regs, 32B stack writes only; stock identical",
              land_ok and writes_ok and compare_ok,
              f"A_stop={hx(resA.pc)} B_stop={hx(resB.pc)} land={land_ok} writes={len(resA.writes)} "
              f"compare={resA.regs == resB.regs} errA={resA.error} errB={resB.error}")

        ucC, resC = continuous(True, set(STOCK_BLOCK_STOP))
        ucD, resD = continuous(False, set(STOCK_BLOCK_STOP))
        cont_ok = (resC.stop_hit and resD.stop_hit and resC.pc == resD.pc
                   and resC.pc in STOCK_BLOCK_STOP and resC.regs == resD.regs
                   and resC.cpsr == resD.cpsr)
        check("S1.3c continuation to {0x40209400,0x40209404}: patched == stock stop PC, "
              "all 15 GPRs and CPSR identical", cont_ok,
              f"patched={hx(resC.pc)} stock={hx(resD.pc)} regs_eq={resC.regs == resD.regs} "
              f"cpsrA={hx(resC.cpsr)} cpsrB={hx(resD.cpsr)} errC={resC.error} errD={resD.error}")
        info("S1.3c stop regs: " + " ".join(f"{k}={hx(resC.regs[k])}" for k in REG_ORDER))
    except HarnessError as exc:
        check("S1.3 dispatcher handover block", False, f"HARNESS {exc}")


# --------------------------------------------------------------------------------------
# S2 — stock-block 112-case NZCV invariance + 112 patched end-to-end
# --------------------------------------------------------------------------------------

S2_R1 = [0, 1, 2, 3, 4, 0x10, 0x11]
S2_EXPECTED_STOP = {
    0: 0x40209404, 1: 0x40209400, 2: 0x40209400, 3: 0x40209404,
    4: 0x40209400, 0x10: 0x40209404, 0x11: 0x40209400,
}

S2_BASE_REGS = {
    "r0": 0x10000001, "r2": 0x22220002, "r3": 0x33330003, "r4": 0x44440004,
    "r5": 0x55550005, "r6": 0x66660006, "r7": 0x77770007, "r8": 0x88880008,
    "r9": 0x99990009, "r10": 0xAAAA000A, "r11": 0xBBBB000B, "r12": 0xCCCC000C,
    "sp": 0x41854000, "lr": 0x404BE9E4,
}


def nzcv_cpsr(n, z, c, v):
    return (n << 31) | (z << 30) | (c << 29) | (v << 28) | 0x1F


def s2_checks():
    direct = {}   # (r1, nzcv_index) -> (stop, regs)
    patched_res = {}
    direct_runs = 0
    patched_runs = 0
    detail_lines = []

    for r1 in S2_R1:
        tuple_set = set()
        per_ok = True
        for i in range(16):
            n, z, c, v = (i >> 3) & 1, (i >> 2) & 1, (i >> 1) & 1, i & 1
            cpsr = nzcv_cpsr(n, z, c, v)
            uc = make_uc(patched_flag=False)
            regs = dict(S2_BASE_REGS)
            regs["r1"] = r1
            res = do_run(uc, STOCK_BLOCK, set(STOCK_BLOCK_STOP), 1000, regs, cpsr)
            direct_runs += 1
            if res.error or not res.stop_hit or res.pc != S2_EXPECTED_STOP[r1]:
                per_ok = False
                detail_lines.append(f"r1={r1:#x} nzcv={i:04b} err={res.error} stop={hx(res.pc)}")
                continue
            tup = (res.pc, res.regs["r4"], res.regs["r5"], res.regs["r6"], res.regs["r7"],
                   res.regs["sp"], res.regs["lr"], res.regs["r2"], res.regs["r3"])
            tuple_set.add(tup)
            direct[(r1, i)] = (res.pc, dict(res.regs))
            # structural expectations of the stock block
            if not (res.regs["r5"] == r1 and res.regs["r7"] == S2_BASE_REGS["r2"]
                    and res.regs["sp"] == 0x41854000 - 40
                    and res.regs["r4"] == S2_BASE_REGS["r4"]
                    and res.regs["r6"] == S2_BASE_REGS["r6"]
                    and res.regs["lr"] == S2_BASE_REGS["lr"]
                    and res.regs["r2"] == S2_BASE_REGS["r2"]
                    and res.regs["r3"] == S2_BASE_REGS["r3"]):
                per_ok = False
                detail_lines.append(f"r1={r1:#x} nzcv={i:04b} structural mismatch")
        ok = per_ok and len(tuple_set) == 1
        check(f"S2.1 direct stock block r1={r1:#04x}: 16/16 NZCV runs stop at "
              f"{hx(S2_EXPECTED_STOP[r1])} with identical outcome tuple", ok,
              f"tuples={len(tuple_set)} detail={detail_lines[-2:]}")

    # Patched end-to-end (site -> cave fallback -> stock block), same entry CPSR.
    flag_changed = 0
    per_r1_patched = {}
    patched_counts = {}
    for r1 in S2_R1:
        match = True
        tuples = set()
        n_match = 0
        for i in range(16):
            n, z, c, v = (i >> 3) & 1, (i >> 2) & 1, (i >> 1) & 1, i & 1
            cpsr = nzcv_cpsr(n, z, c, v)
            uc = make_uc(patched_flag=True)
            inputs_active(uc, screen=0x0000)  # fallback: only screen != 0x2050
            regs = dict(S2_BASE_REGS)
            regs["r1"] = r1
            res = do_run(uc, SITE, set(STOCK_BLOCK_STOP), 5000, regs, cpsr,
                         probe_addrs=(0x402093CC,))
            patched_runs += 1
            if res.error or not res.stop_hit:
                match = False
                continue
            d_stop, d_regs = direct[(r1, i)]
            if res.pc != d_stop or res.regs != d_regs:
                match = False
                continue
            n_match += 1
            tup = (res.pc, res.regs["r4"], res.regs["r5"], res.regs["r6"], res.regs["r7"],
                   res.regs["sp"], res.regs["lr"], res.regs["r2"], res.regs["r3"])
            tuples.add(tup)
            arr = res.probes.get(0x402093CC)
            if arr is not None:
                if ((arr[0] >> 28) & 0xF) != ((cpsr >> 28) & 0xF):
                    flag_changed += 1
            else:
                match = False
        per_r1_patched[r1] = (match and n_match == 16 and len(tuples) == 1)
        patched_counts[r1] = n_match
        check(f"S2.3 patched end-to-end r1={r1:#04x}: 16/16 patched runs match direct stock entry "
              f"(stop PC + all 15 GPRs)", per_r1_patched[r1],
              f"matched={n_match}/16 tuples={len(tuples)}")

    check("S2.4 run counts: 112 direct stock-block runs + 112 patched end-to-end runs executed",
          direct_runs == 112 and patched_runs == 112,
          f"direct={direct_runs} patched={patched_runs}")
    # Non-tautology: cave arrival flags differ from entry flags on 15/16 NZCV combos.
    check("S2.5 non-tautology: cave arrival CPSR at 0x402093CC differs from entry flags on "
          "105/112 runs (15 of 16 NZCV combos)", flag_changed == 105, f"changed={flag_changed}")


# --------------------------------------------------------------------------------------
# S3 — boot / non-active / inactive-PB fallthrough
# --------------------------------------------------------------------------------------

S3_CASES = [
    ("screen_0000_activePB", dict(screen=0x0000)),
    ("screen_2010_activePB", dict(screen=0x2010)),
    ("screen_FFFF_activePB", dict(screen=0xFFFF)),
    ("screen_1234_activePB", dict(screen=0x1234)),
    ("screen_7FFF_activePB", dict(screen=0x7FFF)),
    ("screen_2051_activePB", dict(screen=0x2051)),
    ("screen_2050_pb_slot_zero", dict(screen=0x2050, pb_zero=True)),
    ("screen_2050_pb_allzero_family", dict(screen=0x2050, pb_allzero=True)),
]


def s3_checks():
    case_ok = 0
    cont_ok = 0
    read_ok = 0
    for name, kw in S3_CASES:
        try:
            uc = make_uc(patched_flag=True)
            if kw.get("pb_zero"):
                set_screen(uc, 0x2050)
                set_cfg_mode(uc, 5)
                set_pb_slot(uc, 0)
            elif kw.get("pb_allzero"):
                set_screen(uc, 0x2050)
                set_cfg_mode(uc, 5)
                set_pb_slot(uc, PB)  # PB block left all-zero: family 0
            else:
                inputs_active(uc, screen=kw["screen"])
            res = do_run(uc, SITE, {0x402093CC}, 5000, BOOT_REGS, 0x8000001F)
            stop_ok = (res.stop_hit and res.pc == 0x402093CC and res.error is None)
            no_bl = PB_DRAW not in res.trace
            regs_ok = (res.regs == BOOT_REGS)
            push_ok, push_detail = push_events_ok(uc, res, ENTRY_SP, [5, 0xE, 0, 0x404BE9E4])
            bss_hits = [a for a in res.trace if BSS_START <= a < BSS_END]
            old_zero = bytes(uc.mem_read(OLD_CAVE, OLD_CAVE_END - OLD_CAVE)) == bytes(OLD_CAVE_END - OLD_CAVE)
            ok = stop_ok and no_bl and regs_ok and push_ok and not bss_hits and old_zero
            case_ok += int(ok)
            check(f"S3 {name}: stop 0x402093CC, no PB_Draw BL, 15 GPRs restored, 16B push-frame "
                  f"values, no .bss execution", ok,
                  f"stop={hx(res.pc)} no_bl={no_bl} regs={regs_ok} push={push_detail} "
                  f"bss={len(bss_hits)} old_zero={old_zero} err={res.error}")
            info(f"CASE S3 {name}: stop={hx(res.pc)} writes={len(res.writes)} "
                 f"reads={len(res.reads)} cpsr={hx(res.cpsr)}")

            # Specific read-log evidence.
            if kw.get("pb_zero"):
                four = (was_read(res, SCREEN, 2) and was_read(res, CFG_SLOT, 4)
                        and was_read(res, CFG + 0x886, 1) and was_read(res, PB_SLOT, 4))
                pb_window = reads_in(res, 0x41300000, 0x41310000)
                okr = four and not pb_window
                read_ok += int(okr)
                check(f"S3 {name} read log: screen+cfg slot+mode+pb slot read, PB struct window never read",
                      okr, f"four={four} pb_window={pb_window[:3]}")
            elif kw.get("pb_allzero"):
                okr = was_read(res, PB + 6, 2) and not was_read(res, PB + 0x4C, 4)
                read_ok += int(okr)
                check(f"S3 {name} read log: family [pb+6] read, [pb+0x4C] not read", okr,
                      f"fam={was_read(res, PB + 6, 2)} p4c={was_read(res, PB + 0x4C, 4)}")
            else:
                okr = (was_read(res, SCREEN, 2) and not was_read(res, CFG_SLOT, 4)
                       and not was_read(res, PB_SLOT, 4))
                read_ok += int(okr)
                check(f"S3 {name} read log: screen read; cfg/pb slots not read (screen gate first)",
                      okr, f"screen={was_read(res, SCREEN, 2)} cfg={was_read(res, CFG_SLOT, 4)} "
                           f"pb={was_read(res, PB_SLOT, 4)}")

            # Patched continuation vs stock run from the same site/inputs.
            uc2 = make_uc(patched_flag=True)
            if kw.get("pb_zero"):
                set_screen(uc2, 0x2050); set_cfg_mode(uc2, 5); set_pb_slot(uc2, 0)
            elif kw.get("pb_allzero"):
                set_screen(uc2, 0x2050); set_cfg_mode(uc2, 5); set_pb_slot(uc2, PB)
            else:
                inputs_active(uc2, screen=kw["screen"])
            resA = do_run(uc2, SITE, set(STOCK_BLOCK_STOP), 5000, BOOT_REGS, 0x8000001F)
            uc3 = make_uc(patched_flag=False)
            if kw.get("pb_zero"):
                set_screen(uc3, 0x2050); set_cfg_mode(uc3, 5); set_pb_slot(uc3, 0)
            elif kw.get("pb_allzero"):
                set_screen(uc3, 0x2050); set_cfg_mode(uc3, 5); set_pb_slot(uc3, PB)
            else:
                inputs_active(uc3, screen=kw["screen"])
            resB = do_run(uc3, SITE, set(STOCK_BLOCK_STOP), 5000, BOOT_REGS, 0x8000001F)
            okc = (resA.stop_hit and resB.stop_hit and resA.pc == resB.pc
                   and resA.pc in STOCK_BLOCK_STOP and resA.regs == resB.regs)
            cont_ok += int(okc)
            check(f"S3 {name} continuation: patched == stock stop PC + all 15 GPRs", okc,
                  f"patched={hx(resA.pc)} stock={hx(resB.pc)} regs_eq={resA.regs == resB.regs} "
                  f"errA={resA.error} errB={resB.error}")
        except HarnessError as exc:
            check(f"S3 {name}", False, f"HARNESS {exc}")
    check("S3 counts: 8 cases, 8 stop/regs/writes checks, 8 read-log checks, 8 continuation checks",
          len(S3_CASES) == 8 and case_ok == 8 and read_ok == 8 and cont_ok == 8,
          f"case={case_ok} read={read_ok} cont={cont_ok}")


# --------------------------------------------------------------------------------------
# S4 — active 0x2050 lever-review paths
# --------------------------------------------------------------------------------------

ACTIVE_CASES = [
    # name, family, p48, p4c, bitfield, expected converter index
    ("fam8000_bf0800_owner", 0x8000, 0, 0, 0x0800, 5),
    ("fam8000_bf0120", 0x8000, 0, 0, 0x0120, 2),
    ("fam8000_bf0200", 0x8000, 0, 0, 0x0200, 1),
    ("fam8000_bf0600", 0x8000, 0, 0, 0x0600, 3),
    ("fam8000_bf0700", 0x8000, 0, 0, 0x0700, 7),
    ("fam8000_bf0a00", 0x8000, 0, 0, 0x0A00, 6),
    ("fam8000_bf0b00", 0x8000, 0, 0, 0x0B00, 4),
    ("fam8000_bf0999_unmatched", 0x8000, 0, 0, 0x0999, 0),
    ("fam0310", 0x0310, 0, 0, 0, 12),
    ("fam0500", 0x0500, 0, 0, 0, 8),
    ("fam0501", 0x0501, 0, 0, 0, 10),
    ("fam0502", 0x0502, 0, 0, 0, 9),
    ("fam0503", 0x0503, 0, 0, 0, 11),
    ("adv_p48_100000", 0x8000, 1, 0x100000, 0, 0x0D),
    ("adv_p48_110000", 0x8000, 1, 0x110000, 0, 0x0E),
]


def leaf_info(idx):
    """Derive leaf target and the r1 value PB_Draw hands to that leaf from table bytes.

    TAIL_FSIM (bfd path, 0x40562260): r1 = r4 = b82
    TAIL_NODRAW (b30 path, r1 not reloaded): r1 = ldrb r1,[r3,#0xab] = bab
    TAIL_ALT (b59 path, 0x40562294): r1 = ip = bd4
    """
    base = 0x40BD5984 + idx
    b30 = slice_u8(base + 0x30)
    b59 = slice_u8(base + 0x59)
    b82 = slice_u8(base + 0x82)
    bab = slice_u8(base + 0xAB)
    bd4 = slice_u8(base + 0xD4)
    bfd = slice_u8(base + 0xFD)
    if bfd:
        leaf, r1e = TAIL_FSIM, b82
    elif b30:
        leaf, r1e = TAIL_NODRAW, bab
    elif b59:
        leaf, r1e = TAIL_ALT, bd4
    else:
        leaf, r1e = None, None
    return leaf, r1e


def s4_mode_a():
    ok_count = 0
    for name, fam, p48, p4c, bf, idx in ACTIVE_CASES:
        try:
            uc = make_uc(patched_flag=True)
            inputs_active(uc, screen=0x2050, family=fam, bf=bf, p48=p48, p4c=p4c)
            snapshot = {}

            def stub(uc_, res):
                sp = int(uc_.reg_read(UC_ARM_REG_SP))
                snapshot["r0"] = int(uc_.reg_read(UC_ARM_REG_R0))
                snapshot["r1"] = int(uc_.reg_read(UC_ARM_REG_R1))
                snapshot["sp"] = sp
                snapshot["c0"] = u8_at(uc_, sp + 0xC0)
                snapshot["a0"] = u8_at(uc_, sp + 0x1A0)
                snapshot["r4r11"] = {k: int(uc_.reg_read(UC_REG[k])) for k in
                                     ("r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11")}
                # AAPCS-hostile callee: clobber caller-saved registers and lr.
                clob = {"r0": 0xDEAD0001, "r1": 0xDEAD0002, "r2": 0xDEAD0003,
                        "r3": 0xDEAD0004, "r12": 0xDEAD000C, "lr": 0xDEAD000E}
                for k, v in clob.items():
                    uc_.reg_write(UC_REG[k], v)
                uc_.reg_write(UC_ARM_REG_PC, CAVE_BL_RET)

            res = do_run(uc, SITE, {0x404BE9E4}, 5000, BOOT_REGS, 0x8000001F,
                         pbdraw_stub=stub)
            snap_ok = (snapshot.get("r0") == 1 and snapshot.get("sp") == ENTRY_SP - 440
                       and snapshot.get("r1") == ENTRY_SP - 440
                       and snapshot.get("c0") == 0 and snapshot.get("a0") == 0x29)
            exit_ok = (res.stop_hit and res.pc == 0x404BE9E4
                       and res.regs["r0"] == BOOT_REGS["r0"] and res.regs["r1"] == BOOT_REGS["r1"]
                       and res.regs["r2"] == BOOT_REGS["r2"] and res.regs["lr"] == 0x404BE9E4
                       and res.regs["sp"] == ENTRY_SP
                       and all(res.regs[k] == BOOT_REGS[k] for k in
                               ("r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"))
                       and res.regs["r3"] == 0xDEAD0004 and res.regs["r12"] == 0xDEAD000C)
            exp_writes = {ENTRY_SP - 16: (4, BOOT_REGS["r0"]),
                          ENTRY_SP - 12: (4, BOOT_REGS["r1"]),
                          ENTRY_SP - 8: (4, BOOT_REGS["r2"]),
                          ENTRY_SP - 4: (4, 0x404BE9E4),
                          ENTRY_SP - 440 + 0xC0: (1, 0),
                          ENTRY_SP - 440 + 0x1A0: (1, 0x29)}
            writes_ok = True
            for (a, s, v) in res.writes:
                exp = exp_writes.get(a)
                if exp is None or exp != (s, v & 0xFFFFFFFF):
                    writes_ok = False
            if sum(1 for _ in res.writes) != 6:
                writes_ok = False
            bss_hits = [a for a in res.trace if BSS_START <= a < BSS_END]
            ok = (snap_ok and exit_ok and writes_ok and not bss_hits and res.error is None
                  and res.stubs["pbdraw_stub"] == 1 and CAVE_BL_RET in res.trace
                  and res.regs.get("r12") == 0xDEAD000C)
            ok_count += int(ok)
            check(f"S4A {name}: BL args (r0=1,r1=sp=E-440,[+C0]=0,[+1A0]=0x29), hostile callee, "
                  f"exit PC/lr=0x404BE9E4, r0-r2/lr/sp restored, r4-r11 preserved, r3/ip=caller-saved",
                  ok,
                  f"snap={snapshot} stop={res.stop_hit}/{hx(res.pc)} regs_ok={exit_ok} "
                  f"writes={len(res.writes)}/{writes_ok} stubs={res.stubs} err={res.error}")
            info(f"CASE S4A {name}: call_r0={snapshot.get('r0')} call_sp={hx(snapshot.get('sp', 0))} "
                 f"call_r1={hx(snapshot.get('r1', 0))} [C0]={snapshot.get('c0')} [1A0]={snapshot.get('a0'):#x} "
                 f"exit_pc={hx(res.pc)} r0={hx(res.regs['r0'])} r1={hx(res.regs['r1'])} "
                 f"r2={hx(res.regs['r2'])} lr={hx(res.regs['lr'])} sp={hx(res.regs['sp'])} "
                 f"r3={hx(res.regs['r3'])} ip={hx(res.regs['r12'])} writes={len(res.writes)}")
        except HarnessError as exc:
            check(f"S4A {name}", False, f"HARNESS {exc}")

    # Two cases with a second arbitrary entry lr.
    try:
        second_ok = 0
        for name, fam, p48, p4c, bf, idx in (
                ("fam8000_bf0800_owner", 0x8000, 0, 0, 0x0800, 5),
                ("adv_p48_100000", 0x8000, 1, 0x100000, 0, 0x0D)):
            uc = make_uc(patched_flag=True)
            inputs_active(uc, screen=0x2050, family=fam, bf=bf, p48=p48, p4c=p4c)

            def stub2(uc_, res):
                for k, v in (("r0", 0xDEAD0001), ("r1", 0xDEAD0002), ("r2", 0xDEAD0003),
                             ("r3", 0xDEAD0004), ("r12", 0xDEAD000C), ("lr", 0xDEAD000E)):
                    uc_.reg_write(UC_REG[k], v)
                uc_.reg_write(UC_ARM_REG_PC, CAVE_BL_RET)

            entry = dict(BOOT_REGS)
            entry["lr"] = 0x4041CDD0
            res = do_run(uc, SITE, {0x4041CDD0}, 5000, entry, 0x8000001F, pbdraw_stub=stub2)
            ok = (res.stop_hit and res.pc == 0x4041CDD0 and res.regs["lr"] == 0x4041CDD0
                  and res.regs["sp"] == ENTRY_SP and res.error is None)
            second_ok += int(ok)
        check("S4A second entry lr 0x4041CDD0 (2 cases): cave restores and returns to arbitrary caller lr",
              second_ok == 2, f"ok={second_ok}/2")
        info(f"CASE S4A second-lr: 2/2 stop PC and restored lr == 0x4041CDD0, sp == {hx(ENTRY_SP)}")
    except HarnessError as exc:
        check("S4A second entry lr", False, f"HARNESS {exc}")

    # r3-only clobber variant (owner photo).
    try:
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050, family=0x8000, bf=0x800)

        def stub3(uc_, res):
            uc_.reg_write(UC_ARM_REG_R3, 0xDEAD0004)
            uc_.reg_write(UC_ARM_REG_PC, CAVE_BL_RET)

        res = do_run(uc, SITE, {0x404BE9E4}, 5000, BOOT_REGS, 0x8000001F, pbdraw_stub=stub3)
        ok = (res.stop_hit and res.pc == 0x404BE9E4 and res.regs["r3"] == 0xDEAD0004
              and res.regs["r0"] == BOOT_REGS["r0"] and res.regs["r1"] == BOOT_REGS["r1"]
              and res.regs["r2"] == BOOT_REGS["r2"] and res.regs["lr"] == 0x404BE9E4
              and res.regs["sp"] == ENTRY_SP and res.regs["r12"] == BOOT_REGS["r12"]
              and all(res.regs[k] == BOOT_REGS[k] for k in
                      ("r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11")))
        check("S4A r3-only clobber variant: r3 passed through caller-saved, ip untouched by stub, "
              "cave restores r0-r2/lr/sp, preserves r4-r11", ok,
              f"r3={hx(res.regs['r3'])} ip={hx(res.regs['r12'])} stop={hx(res.pc)}")
        info(f"CASE S4A r3-only: exit_pc={hx(res.pc)} r3={hx(res.regs['r3'])} ip={hx(res.regs['r12'])} "
             f"r0={hx(res.regs['r0'])} lr={hx(res.regs['lr'])} sp={hx(res.regs['sp'])}")
    except HarnessError as exc:
        check("S4A r3-only clobber variant", False, f"HARNESS {exc}")

    # Stub-writes-marker variant (stub writes 0x05 into [sp+0x1A0], unlike main Mode A).
    try:
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050, family=0x8000, bf=0x800)

        def stub4(uc_, res):
            sp = int(uc_.reg_read(UC_ARM_REG_SP))
            uc_.mem_write(sp + 0x1A0, b"\x05")
            for k, v in (("r0", 0xDEAD0001), ("r1", 0xDEAD0002), ("r2", 0xDEAD0003),
                         ("r3", 0xDEAD0004), ("r12", 0xDEAD000C), ("lr", 0xDEAD000E)):
                uc_.reg_write(UC_REG[k], v)
            uc_.reg_write(UC_ARM_REG_PC, CAVE_BL_RET)

        res = do_run(uc, SITE, {0x404BE9E4}, 5000, BOOT_REGS, 0x8000001F, pbdraw_stub=stub4)
        stack_after = u8_at(uc, ENTRY_SP - 440 + 0x1A0)
        # NOTE: the stub's host mem_write is not seen by UC_HOOK_MEM_WRITE; the write log
        # holds the cave's 6 stores only, and the byte at [sp+0x1A0] is the stub's 0x05.
        ok = (res.stop_hit and res.pc == 0x404BE9E4 and stack_after == 0x05
              and res.regs["sp"] == ENTRY_SP and res.regs["r0"] == BOOT_REGS["r0"]
              and len(res.writes) == 6)
        check("S4A stub-writes-marker variant: stub host write sets [sp+0x1A0]=0x05, cave ignores it "
              "on exit (6 cave write events), sp/lr/r0 restored", ok,
              f"stack1A0={stack_after:#x} writes={len(res.writes)} stop={hx(res.pc)}")
        info(f"CASE S4A stub-marker: exit_pc={hx(res.pc)} [1A0]={stack_after:#x} "
             f"cave_writes={len(res.writes)} sp={hx(res.regs['sp'])} lr={hx(res.regs['lr'])}")
    except HarnessError as exc:
        check("S4A stub-writes-marker variant", False, f"HARNESS {exc}")

    check("S4A counts: 15 active cases + 2 second-lr + r3-only + stub-marker = 19 Mode-A runs",
          ok_count == 15, f"main_ok={ok_count}/15")


def s4_mode_b():
    ok_count = 0
    for name, fam, p48, p4c, bf, idx in ACTIVE_CASES:
        try:
            exp_leaf, exp_r1 = leaf_info(idx)
            uc = make_uc(patched_flag=True)
            inputs_active(uc, screen=0x2050, family=fam, bf=bf, p48=p48, p4c=p4c)
            snap = {}

            def probe(uc_, res):
                sp = int(uc_.reg_read(UC_ARM_REG_SP))
                snap["sp"] = sp
                snap["a0"] = u8_at(uc_, sp + 0x1A0)
                snap["c0"] = u8_at(uc_, sp + 0xC0)
                snap["r0"] = int(uc_.reg_read(UC_ARM_REG_R0))
                snap["r1"] = int(uc_.reg_read(UC_ARM_REG_R1))

            stop_set = {TAIL_FSIM, TAIL_NODRAW, TAIL_ALT, TAIL_MAIN, 0x404BE9E4}
            res = do_run(uc, SITE, stop_set, 5000, BOOT_REGS, 0x8000001F,
                         stub_pbdraw_logger=True, pbdraw_probe=probe)
            stop_ok = (res.stop_hit and res.pc == exp_leaf) if exp_leaf is not None else False
            log_ok = (res.stubs["pbdraw_logger"] == 1
                      and CAVE_BL_SITE in res.trace and PB_DRAW in res.trace
                      and 0x40561F64 in res.trace and 0x405621C0 in res.trace)
            snap_ok = (snap.get("r0") == 1 and snap.get("sp") == ENTRY_SP - 440
                       and snap.get("a0") == 0x29 and snap.get("c0") == 0)
            leaf_state_ok = (res.regs["lr"] == CAVE_BL_RET and res.regs["sp"] == ENTRY_SP - 440
                             and res.regs["r0"] == 1 and res.regs["r1"] == exp_r1)
            marker_ok = (u8_at(uc, ENTRY_SP - 440 + 0x1A0) == idx
                         and u8_at(uc, ENTRY_SP - 440 + 0xC0) == 0)
            # bitfield-load milestone: only for the p48=0 0x8000 family (bf read).
            bf_read = (fam == 0x8000 and p48 == 0)
            trace_bf_ok = ((0x40561FF0 in res.trace) == bf_read)
            # tail-branch instruction milestone.
            tail_instr = {TAIL_FSIM: 0x4056226C, TAIL_NODRAW: 0x40562284,
                          TAIL_ALT: 0x4056229C, TAIL_MAIN: 0x405622A4}.get(exp_leaf)
            tail_ok = (tail_instr is None) or (tail_instr in res.trace)
            # expected write set (13 events, 43 bytes; converter strb index).
            exp_writes = {
                ENTRY_SP - 16: (4, BOOT_REGS["r0"]), ENTRY_SP - 12: (4, BOOT_REGS["r1"]),
                ENTRY_SP - 8: (4, BOOT_REGS["r2"]), ENTRY_SP - 4: (4, 0x404BE9E4),
                ENTRY_SP - 464: (4, BOOT_REGS["r3"]), ENTRY_SP - 460: (4, 1),
                ENTRY_SP - 456: (4, 1), ENTRY_SP - 452: (4, 0),
                ENTRY_SP - 448: (4, 0x40D65418), ENTRY_SP - 444: (4, CAVE_BL_RET),
                ENTRY_SP - 440 + 0xC0: (1, 0),
                ENTRY_SP - 440 + 0x1A0: (1, 0x29),
                ENTRY_SP - 440 + 0x1A0: (1, idx),
            }
            # note: [E-24] appears twice (0x29 then index); verify by event multiset
            got = [(a, s, v & 0xFFFFFFFF) for a, s, v in res.writes]
            want_base = [
                (ENTRY_SP - 16, 4, BOOT_REGS["r0"]), (ENTRY_SP - 12, 4, BOOT_REGS["r1"]),
                (ENTRY_SP - 8, 4, BOOT_REGS["r2"]), (ENTRY_SP - 4, 4, 0x404BE9E4),
                (ENTRY_SP - 440 + 0xC0, 1, 0), (ENTRY_SP - 440 + 0x1A0, 1, 0x29),
                (ENTRY_SP - 464, 4, BOOT_REGS["r3"]), (ENTRY_SP - 460, 4, 1),
                (ENTRY_SP - 456, 4, 1), (ENTRY_SP - 452, 4, 0),
                (ENTRY_SP - 448, 4, 0x40D65418), (ENTRY_SP - 444, 4, CAVE_BL_RET),
                (ENTRY_SP - 440 + 0x1A0, 1, idx),
            ]
            writes_ok = sorted(got) == sorted(want_base)
            bss_hits = [a for a in res.trace if BSS_START <= a < BSS_END]
            ok = (stop_ok and log_ok and snap_ok and leaf_state_ok and marker_ok
                  and trace_bf_ok and tail_ok and writes_ok and not bss_hits and res.error is None)
            ok_count += int(ok)
            check(f"S4B {name}: native PB_Draw+converter -> index {idx:#04x}, leaf "
                  f"{hx(exp_leaf) if exp_leaf else 'direct-return'}, table-derived r1={exp_r1}, "
                  f"lr/sp/r0, marker byte, write set, trace", ok,
                  f"stop={hx(res.pc)}/{hx(exp_leaf) if exp_leaf else None} log={log_ok} snap={snap_ok} "
                  f"leaf={leaf_state_ok} marker={marker_ok} bf_trace={trace_bf_ok} tail={tail_ok} "
                  f"writes={len(got)}/{writes_ok} err={res.error}")
            info(f"CASE S4B {name}: stop={hx(res.pc)} idx={idx:#x} r1={hx(res.regs['r1'])} "
                 f"lr={hx(res.regs['lr'])} sp={hx(res.regs['sp'])}")
        except HarnessError as exc:
            check(f"S4B {name}", False, f"HARNESS {exc}")
    check("S4B counts: 15 active cases executed in native PB_Draw+converter Mode B",
          ok_count == 15, f"ok={ok_count}/15")


# --------------------------------------------------------------------------------------
# S5 — refusals with active-PB controls
# --------------------------------------------------------------------------------------

S5_CASES = [
    ("refuse_screen_2010_activePB", dict(kind="screen", screen=0x2010)),
    ("refuse_screen_2051_activePB", dict(kind="screen", screen=0x2051)),
    ("refuse_screen_0000_activePB", dict(kind="screen", screen=0x0000)),
    ("refuse_pb_zero", dict(kind="pb_zero")),
    ("refuse_wild_pb_41001000", dict(kind="wild")),
    ("refuse_family_1234", dict(kind="family")),
    ("refuse_mode_0", dict(kind="mode", mode=0)),
    ("refuse_mode_6", dict(kind="mode", mode=6)),
]


def s5_checks():
    ok_count = 0
    read_checks = 0
    for name, kw in S5_CASES:
        try:
            uc = make_uc(patched_flag=True)
            kind = kw["kind"]
            if kind == "screen":
                inputs_active(uc, screen=kw["screen"])
            elif kind == "pb_zero":
                set_screen(uc, 0x2050)
                set_cfg_mode(uc, 5)
                set_pb_slot(uc, 0)
            elif kind == "wild":
                set_screen(uc, 0x2050)
                set_cfg_mode(uc, 5)
                set_pb_slot(uc, WILD)
            elif kind == "family":
                inputs_active(uc, screen=0x2050, family=0x1234, bf=0)
            elif kind == "mode":
                set_screen(uc, 0x2050)
                set_cfg_mode(uc, kw["mode"])
                set_pb(uc, family=0x8000, p48=0, p4c=0, bf=0x800)
            res = do_run(uc, SITE, {0x402093CC}, 5000, BOOT_REGS, 0x8000001F)
            stop_ok = (res.stop_hit and res.pc == 0x402093CC and res.error is None)
            no_bl = PB_DRAW not in res.trace
            regs_ok = res.regs == BOOT_REGS
            push_ok, push_detail = push_events_ok(uc, res, ENTRY_SP, [5, 0xE, 0, 0x404BE9E4])
            bss_hits = [a for a in res.trace if BSS_START <= a < BSS_END]
            ok = stop_ok and no_bl and regs_ok and push_ok and not bss_hits
            ok_count += int(ok)
            check(f"S5 {name}: stop 0x402093CC, no PB_Draw BL, 15 GPRs restored, 16B push frame",
                  ok, f"stop={hx(res.pc)} no_bl={no_bl} regs={regs_ok} push={push_detail} err={res.error}")
            info(f"CASE S5 {name}: stop={hx(res.pc)} writes={len(res.writes)} reads={len(res.reads)} "
                 f"cpsr={hx(res.cpsr)}")

            if kind == "screen":
                okr = (was_read(res, SCREEN, 2) and not was_read(res, CFG_SLOT, 4)
                       and not was_read(res, PB_SLOT, 4))
            elif kind == "pb_zero":
                okr = (was_read(res, SCREEN, 2) and was_read(res, CFG_SLOT, 4)
                       and was_read(res, CFG + 0x886, 1) and was_read(res, PB_SLOT, 4)
                       and not reads_in(res, 0x41300000, 0x41310000))
            elif kind == "wild":
                okr = (was_read(res, PB_SLOT, 4) and not reads_in(res, 0x41000000, 0x41100000)
                       and not was_read(res, WILD + 6, 2))
            elif kind == "family":
                okr = (was_read(res, PB + 6, 2) and not was_read(res, PB + 0x4C, 4))
            elif kind == "mode":
                okr = (was_read(res, CFG + 0x886, 1) and not was_read(res, PB_SLOT, 4))
            read_checks += int(okr)
            check(f"S5 {name} read-log evidence", okr,
                  f"screen={was_read(res, SCREEN, 2)} cfg={was_read(res, CFG_SLOT, 4)} "
                  f"slot={was_read(res, PB_SLOT, 4)} pb6={was_read(res, PB + 6, 2)} "
                  f"wild_reads={reads_in(res, 0x41000000, 0x41100000)[:2]}")
        except HarnessError as exc:
            check(f"S5 {name}", False, f"HARNESS {exc}")

    # Positive control 1: screen 0x2050 with the same otherwise-active PB -> Mode B leaf.
    try:
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050)
        res = do_run(uc, SITE, {TAIL_FSIM, TAIL_NODRAW, TAIL_ALT, TAIL_MAIN, 0x404BE9E4},
                     5000, BOOT_REGS, 0x8000001F, stub_pbdraw_logger=True)
        ok = (res.stop_hit and res.pc == TAIL_FSIM and res.stubs["pbdraw_logger"] == 1
              and PB_DRAW in res.trace)
        check("S5 positive control screen=0x2050 on the SAME active-PB setup reaches the FSIM leaf "
              "(inputs otherwise passing)", ok,
              f"stop={hx(res.pc)} logger={res.stubs['pbdraw_logger']} err={res.error}")
    except HarnessError as exc:
        check("S5 positive control screen", False, f"HARNESS {exc}")

    # Positive control 2: mode byte 5 on the same setup -> cave passes the mode gate (BL reached).
    try:
        uc = make_uc(patched_flag=True)
        set_screen(uc, 0x2050)
        set_cfg_mode(uc, 5)
        set_pb(uc, family=0x8000, p48=0, p4c=0, bf=0x800)
        res = do_run(uc, SITE, {PB_DRAW}, 5000, BOOT_REGS, 0x8000001F)
        ok = (res.stop_hit and res.pc == PB_DRAW and CAVE_BL_SITE in res.trace)
        check("S5 positive control mode=5 identical setup passes the mode gate (cave BL reaches "
              "PB_Draw entry)", ok, f"stop={hx(res.pc)} trace_has_bl={CAVE_BL_SITE in res.trace}")
    except HarnessError as exc:
        check("S5 positive control mode", False, f"HARNESS {exc}")

    check("S5 counts: 8 refusal cases + 2 positive controls; 8 stop/regs/write checks + 8 read-log checks",
          len(S5_CASES) == 8 and ok_count == 8 and read_checks == 8,
          f"ok={ok_count} read={read_checks}")


# --------------------------------------------------------------------------------------
# S6 — mutants (each starts from a verified passing baseline)
# --------------------------------------------------------------------------------------


def set_movw_imm(word, imm16):
    """Re-encode MOVW immediate (imm4 in bits[19:16], imm12 in bits[11:0])."""
    return (word & 0xFFF0F000) | ((imm16 & 0xF000) << 4) | (imm16 & 0x0FFF)


def set_dp_imm12(word, imm12):
    return (word & 0xFFFFF000) | (imm12 & 0xFFF)


def write_word(uc, va, word):
    uc.mem_write(va, struct.pack("<I", word & 0xFFFFFFFF))


def check_pinned_insn(uc, idx, want_hex, want_mnem, want_opsub):
    va = CAVE + 4 * idx
    before = u32_at(uc, va)
    ins = decode_word(before, va)
    ok = (before == want_hex and ins is not None and ins.mnemonic == want_mnem
          and want_opsub in ins.op_str)
    return ok, before, (f"{ins.mnemonic} {ins.op_str}" if ins else "<UNDEF>")


def apply_mutant(uc, idx, new_word, want_mnem, want_opsub):
    """Decode-before, write mutant, decode-after and assert the intended decode."""
    va = CAVE + 4 * idx
    before = u32_at(uc, va)
    ins_b = decode_word(before, va)
    write_word(uc, va, new_word)
    ins_a = decode_word(new_word, va)
    ok_b = ins_b is not None and ins_b.mnemonic == want_mnem
    ok_a = ins_a is not None and ins_a.mnemonic == want_mnem and want_opsub in ins_a.op_str
    after = u32_at(uc, va)
    return (ok_b and ok_a and after == (new_word & 0xFFFFFFFF),
            f"{hx(before)}='{ins_b.mnemonic + ' ' + ins_b.op_str if ins_b else 'UNDEF'}' -> "
            f"{hx(after)}='{ins_a.mnemonic + ' ' + ins_a.op_str if ins_a else 'UNDEF'}'")


def active_baseline_run(stop_set, screen=0x2050, fam=0x8000, bf=0x800, p48=0, p4c=0,
                        stub_pbdraw_logger=False, pbdraw_probe=None):
    uc = make_uc(patched_flag=True)
    inputs_active(uc, screen=screen, family=fam, bf=bf, p48=p48, p4c=p4c)
    return uc, do_run(uc, SITE, stop_set, 5000, BOOT_REGS, 0x8000001F,
                      stub_pbdraw_logger=stub_pbdraw_logger, pbdraw_probe=pbdraw_probe)


def fallback_asserts(uc, res):
    push_ok, push_detail = push_events_ok(uc, res, ENTRY_SP, [5, 0xE, 0, 0x404BE9E4])
    bss_hits = [a for a in res.trace if BSS_START <= a < BSS_END]
    return (res.stop_hit and res.pc == 0x402093CC and res.error is None
            and PB_DRAW not in res.trace and res.regs == BOOT_REGS
            and push_ok and not bss_hits), f"push={push_detail} bss={len(bss_hits)}"


def s6_mutants():
    mutant_ok = 0
    baseline_ok = 0

    # ---- 1. screen base 0x40E65950 -> 0x40E65954 (word 1 movw imm) ----------------
    try:
        uc, bres = active_baseline_run({PB_DRAW})
        base1 = bres.stop_hit and bres.pc == PB_DRAW and CAVE_BL_SITE in bres.trace
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050)
        set_screen(uc, 0x2050)                 # true 0x40E66958
        uc.mem_write(0x40E6695C, struct.pack("<H", 0x0000))  # shifted read address
        ins_ok, ins_detail = apply_mutant(uc, 1, set_movw_imm(0xE3050950, 0x5954),
                                          "movw", "#0x5954")
        res = do_run(uc, SITE, {0x402093CC}, 5000, BOOT_REGS, 0x8000001F)
        fb, fb_detail = fallback_asserts(uc, res)
        read_ok = was_read(res, 0x40E6695C, 2) and not was_read(res, 0x40E66958, 2)
        ok = base1 and ins_ok and fb and read_ok
        baseline_ok += int(base1)
        mutant_ok += int(ok)
        check("S6.1 mutant screen base 0x40E65950->0x40E65954: baseline active; mutant reads "
              "0x40E6695C not 0x40E66958 and falls back", ok,
              f"ins={ins_detail} fb={fb_detail} read={read_ok}")
        info(f"MUTANT S6.1 {ins_detail}")
    except HarnessError as exc:
        check("S6.1 screen base mutant", False, f"HARNESS {exc}")

    # ---- 2. screen offset 0x1008 -> 0x100A (word 3 movw imm) ----------------------
    try:
        uc, bres = active_baseline_run({PB_DRAW})
        base2 = bres.stop_hit and bres.pc == PB_DRAW
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050)
        set_screen(uc, 0x2050)                 # true 0x40E66958 = 0x2050
        uc.mem_write(0x40E6695A, struct.pack("<H", 0x0000))  # shifted read 0x40E6695A
        ins_ok, ins_detail = apply_mutant(uc, 3, set_movw_imm(0xE3012008, 0x100A),
                                          "movw", "#0x100a")
        res = do_run(uc, SITE, {0x402093CC}, 5000, BOOT_REGS, 0x8000001F)
        fb, fb_detail = fallback_asserts(uc, res)
        read_ok = was_read(res, 0x40E6695A, 2) and not was_read(res, 0x40E66958, 2)
        ok = base2 and ins_ok and fb and read_ok
        baseline_ok += int(base2)
        mutant_ok += int(ok)
        check("S6.2 mutant screen offset 0x1008->0x100A: baseline active; mutant reads 0x40E6695A "
              "not 0x40E66958 and falls back", ok,
              f"ins={ins_detail} fb={fb_detail} read={read_ok}")
        info(f"MUTANT S6.2 {ins_detail}")
    except HarnessError as exc:
        check("S6.2 screen offset mutant", False, f"HARNESS {exc}")

    # ---- 3. PB base 0x40E0F514 -> 0x40E0F518 (word 8 movw imm) --------------------
    try:
        uc, bres = active_baseline_run({PB_DRAW})
        base3 = bres.stop_hit and bres.pc == PB_DRAW
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050)
        # decoy cfg pointer for the shifted base: the PB block address, whose +0x886 byte is 0
        uc.mem_write(DECOY_CFG_SLOT, struct.pack("<I", PB))
        uc.mem_write(PB + 0x886, b"\x00")
        ins_ok, ins_detail = apply_mutant(uc, 8, set_movw_imm(0xE30F0514, 0xF518),
                                          "movw", "#0xf518")
        res = do_run(uc, SITE, {0x402093CC}, 5000, BOOT_REGS, 0x8000001F)
        fb, fb_detail = fallback_asserts(uc, res)
        read_ok = (was_read(res, DECOY_CFG_SLOT, 4) and was_read(res, PB + 0x886, 1)
                   and not was_read(res, CFG_SLOT, 4))
        ok = base3 and ins_ok and fb and read_ok
        baseline_ok += int(base3)
        mutant_ok += int(ok)
        check("S6.3 mutant PB base 0x40E0F514->0x40E0F518: decoy cfg at +4 (mode byte 0 at PB+0x886) "
              "read, real cfg slot not read, falls back", ok,
              f"ins={ins_detail} fb={fb_detail} read={read_ok}")
        info(f"MUTANT S6.3 {ins_detail}; decoy cfg=0x41301000 mode byte at 0x41301886")
    except HarnessError as exc:
        check("S6.3 PB base mutant", False, f"HARNESS {exc}")

    # ---- 4. slot offset +8 -> +0xC (word 14 ldr imm12) ----------------------------
    try:
        uc, bres = active_baseline_run({PB_DRAW})
        base4 = bres.stop_hit and bres.pc == PB_DRAW
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050)
        uc.mem_write(0x40E0F520, struct.pack("<I", 0))  # mutant reads +0xC instead of +8
        ins_ok, ins_detail = apply_mutant(uc, 14, set_dp_imm12(0xE5900008, 0xC),
                                          "ldr", "r0, [r0, #0xc]")
        res = do_run(uc, SITE, {0x402093CC}, 5000, BOOT_REGS, 0x8000001F)
        fb, fb_detail = fallback_asserts(uc, res)
        read_ok = was_read(res, 0x40E0F520, 4) and not was_read(res, PB_SLOT, 4)
        ok = base4 and ins_ok and fb and read_ok
        baseline_ok += int(base4)
        mutant_ok += int(ok)
        check("S6.4 mutant slot +8->+0xC (word 14): mutant loads pb=0 from 0x40E0F520 "
              "(not 0x40E0F51C), beq fallback", ok,
              f"ins={ins_detail} fb={fb_detail} read={read_ok}")
        info(f"MUTANT S6.4 {ins_detail}")
    except HarnessError as exc:
        check("S6.4 slot offset mutant", False, f"HARNESS {exc}")

    # ---- 5. mode offset 0x886 -> 0x887 (word 11 ldrb imm12) ----------------------
    try:
        uc, bres = active_baseline_run({PB_DRAW})
        base5 = bres.stop_hit and bres.pc == PB_DRAW
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050)       # writes cfg+0x886 = 5
        uc.mem_write(CFG + 0x887, b"\x00")     # adjacent decoy byte 0
        ins_ok, ins_detail = apply_mutant(uc, 11, set_dp_imm12(0xE5D11886, 0x887),
                                          "ldrb", "r1, [r1, #0x887]")
        res = do_run(uc, SITE, {0x402093CC}, 5000, BOOT_REGS, 0x8000001F)
        fb, fb_detail = fallback_asserts(uc, res)
        read_ok = was_read(res, CFG + 0x887, 1) and not was_read(res, CFG + 0x886, 1)
        ok = base5 and ins_ok and fb and read_ok
        baseline_ok += int(base5)
        mutant_ok += int(ok)
        check("S6.5 mutant mode offset 0x886->0x887 (word 11): reads cfg+0x887 (=0) not "
              "cfg+0x886 (=5), falls back", ok,
              f"ins={ins_detail} fb={fb_detail} read={read_ok}")
        info(f"MUTANT S6.5 {ins_detail}")
    except HarnessError as exc:
        check("S6.5 mode offset mutant", False, f"HARNESS {exc}")

    # ---- 6. family 0x8000 -> 0x8001 (word 23 movw imm) ---------------------------
    try:
        uc, bres = active_baseline_run({PB_DRAW})
        base6 = bres.stop_hit and bres.pc == PB_DRAW
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050, family=0x8000, bf=0x800)
        ins_ok, ins_detail = apply_mutant(uc, 23, set_movw_imm(0xE3082000, 0x8001),
                                          "movw", "#0x8001")
        res = do_run(uc, SITE, {0x402093CC}, 5000, BOOT_REGS, 0x8000001F)
        fb, fb_detail = fallback_asserts(uc, res)
        path_ok = (0x4093DBB8 in res.trace and 0x4093DBE8 in res.trace)
        ok = base6 and ins_ok and fb and path_ok
        baseline_ok += int(base6)
        mutant_ok += int(ok)
        check("S6.6 mutant family 0x8000->0x8001 (word 23): owner-photo inputs now fail the family "
              "gate (0x4093DBB8 -> 0x4093DBE8) and fall back", ok,
              f"ins={ins_detail} fb={fb_detail} path={path_ok}")
        info(f"MUTANT S6.6 {ins_detail}")
    except HarnessError as exc:
        check("S6.6 family mutant", False, f"HARNESS {exc}")

    # ---- 7. comparator #5 -> #6 (word 12) ---------------------------------------
    try:
        uc, bres = active_baseline_run({PB_DRAW})
        base7 = bres.stop_hit and bres.pc == PB_DRAW
        # mutant, mode byte 5 -> fallback at w13
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050, mode=5)
        ins_ok, ins_detail = apply_mutant(uc, 12, set_dp_imm12(0xE3510005, 0x6),
                                          "cmp", "#6")
        res5 = do_run(uc, SITE, {0x402093CC}, 5000, BOOT_REGS, 0x8000001F)
        fb, fb_detail = fallback_asserts(uc, res5)
        read5 = was_read(res5, CFG + 0x886, 1) and not was_read(res5, PB_SLOT, 4)
        # mutant, mode byte 6 -> passes comparator; PB_Draw mode check sends to main tail
        uc2 = make_uc(patched_flag=True)
        inputs_active(uc2, screen=0x2050, mode=6)
        # re-apply the same mutant word (fresh Uc has the pinned blob)
        ins_ok2, ins_detail2 = apply_mutant(uc2, 12, set_dp_imm12(0xE3510005, 0x6),
                                            "cmp", "#6")
        res6 = do_run(uc2, SITE, {TAIL_MAIN}, 5000, BOOT_REGS, 0x8000001F,
                      stub_pbdraw_logger=True)
        pass6 = (res6.stop_hit and res6.pc == TAIL_MAIN
                 and CAVE_BL_SITE in res6.trace and PB_DRAW in res6.trace
                 and res6.stubs["pbdraw_logger"] == 1)
        ok = base7 and ins_ok and ins_ok2 and fb and read5 and pass6
        baseline_ok += int(base7)
        mutant_ok += int(ok)
        check("S6.7 mutant comparator #5->#6 (word 12): mode 5 -> fallback; mode 6 -> cave passes, "
              "native PB_Draw mode-check tail 0x40508FB0", ok,
              f"ins={ins_detail} fb={fb_detail} read5={read5} mode6={pass6}")
        info(f"MUTANT S6.7 {ins_detail} / {ins_detail2}")
    except HarnessError as exc:
        check("S6.7 comparator mutant", False, f"HARNESS {exc}")

    # ---- 8. marker 0x29 -> 0x2A (word 43 mov imm) ------------------------------
    try:
        uc, bres = active_baseline_run({TAIL_FSIM, TAIL_NODRAW, TAIL_ALT, TAIL_MAIN, 0x404BE9E4},
                                       stub_pbdraw_logger=True)
        base8 = (bres.stop_hit and bres.pc == TAIL_FSIM
                 and u8_at(uc, ENTRY_SP - 440 + 0x1A0) == 5)
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050, family=0x8000, bf=0x800, p48=0)
        ins_ok, ins_detail = apply_mutant(uc, 43, set_dp_imm12(0xE3A01029, 0x2A),
                                          "mov", "#0x2a")
        res = do_run(uc, SITE, {0x404BE9E4, TAIL_FSIM, TAIL_NODRAW, TAIL_ALT, TAIL_MAIN},
                     5000, BOOT_REGS, 0x8000001F, stub_pbdraw_logger=True)
        stop_ok = (res.stop_hit and res.pc == 0x404BE9E4)
        conv_entered = 0x40561F64 in res.trace
        bf_skipped = 0x40561FF0 not in res.trace
        pophi = 0x40562234 in res.trace
        # after pophi at 0x40562234 the next executed PC must be cave 0x4093DBDC
        idx_pos = res.trace.index(0x40562234) if pophi else -1
        pophi_to_cave = (idx_pos >= 0 and idx_pos + 1 < len(res.trace)
                         and res.trace[idx_pos + 1] == CAVE_BL_RET)
        no_leaf = not any(t in res.trace for t in (TAIL_FSIM, TAIL_NODRAW, TAIL_ALT, TAIL_MAIN))
        marker_kept = u8_at(uc, ENTRY_SP - 440 + 0x1A0) == 0x2A
        lr_ok = res.regs["lr"] == 0x404BE9E4 and res.regs["sp"] == ENTRY_SP
        ok = (base8 and ins_ok and stop_ok and conv_entered and bf_skipped and pophi
              and pophi_to_cave and no_leaf and marker_kept and lr_ok)
        baseline_ok += int(base8)
        mutant_ok += int(ok)
        check("S6.8 mutant marker 0x29->0x2A (word 43): converter bxne (0x40561FF0 skipped), "
              "pophi 0x40562234 -> cave 0x4093DBDC -> entry lr, no leaf, frame byte 0x2A", ok,
              f"ins={ins_detail} stop={hx(res.pc)} conv={conv_entered} bf_skip={bf_skipped} "
              f"pophi={pophi} pophi2cave={pophi_to_cave} no_leaf={no_leaf} marker={marker_kept}")
        info(f"MUTANT S6.8 {ins_detail}")
    except HarnessError as exc:
        check("S6.8 marker mutant", False, f"HARNESS {exc}")

    # ---- 9. lr mutants ----------------------------------------------------------
    try:
        # Baseline: Mode A-like realistic stub returns via PC=lr (no clobber), cave exits entry lr.
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050, family=0x8000, bf=0x800)

        def ret_stub(uc_, res):
            uc_.reg_write(UC_ARM_REG_PC, CAVE_BL_RET)

        bres = do_run(uc, SITE, {0x404BE9E4}, 5000, BOOT_REGS, 0x8000001F, pbdraw_stub=ret_stub)
        base9 = (bres.stop_hit and bres.pc == 0x404BE9E4 and bres.regs["lr"] == 0x404BE9E4
                 and bres.regs["sp"] == ENTRY_SP)

        # 9a: push/pop without lr (w0, w49, w51) -> loop at 0x4093DBDC..E4, sp marching up.
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050, family=0x8000, bf=0x800)
        ok_words = True
        det = []
        for idx, old, new, mn, opsub in [
                (0, 0xE92D4007, 0xE92D0007, "push", "{r0, r1, r2}"),
                (49, 0xE8BD4007, 0xE8BD0007, "pop", "{r0, r1, r2}"),
                (51, 0xE8BD4007, 0xE8BD0007, "pop", "{r0, r1, r2}")]:
            wok, wdet = apply_mutant(uc, idx, new, mn, opsub)
            ok_words &= wok
            det.append(f"w{idx}:{wdet}")
        res9a = do_run(uc, SITE, {0x404BE9E4}, 2000, BOOT_REGS, 0x8000001F, pbdraw_stub=ret_stub)
        loop_pcs = {CAVE + 4 * 48, CAVE + 4 * 49, CAVE + 4 * 50}  # DC, E0, E4
        loop_hits = sum(1 for a in res9a.trace if a in loop_pcs)
        n_after = len([a for a in res9a.trace if a in loop_pcs])
        cap9a = (not res9a.stop_hit and len(res9a.trace) == 2000)
        no_entry = 0x404BE9E4 not in res9a.trace
        lr9a = res9a.regs["lr"] == CAVE_BL_RET
        loop_sig = loop_hits > 100 and n_after > 100
        sp9a = res9a.regs["sp"]
        ok9a = base9 and ok_words and cap9a and no_entry and lr9a and loop_sig and sp9a != ENTRY_SP
        baseline_ok += int(base9)
        mutant_ok += int(ok9a)
        check("S6.9a lr no-save mutant (push/pop without lr, w0/49/51): never exits to entry lr, "
              "l_r=0x4093DBDC, loop at 0x4093DBDC/E0/E4, sp!=entry_sp, cap 2000", ok9a,
              f"words={ok_words} cap={cap9a} no_entry={no_entry} lr={hx(res9a.regs['lr'])} "
              f"loop_hits={loop_hits} final_sp={hx(sp9a)}")
        info("MUTANT S6.9a " + " | ".join(det))
        info(f"CASE S6.9a: stop_hit={res9a.stop_hit} final_pc={hx(res9a.pc)} final_sp={hx(sp9a)} "
             f"lr={hx(res9a.regs['lr'])} n_instr={len(res9a.trace)} loop_hits={loop_hits} "
             f"entry_lr_seen={0x404BE9E4 in res9a.trace}")

        # 9b: pop without lr only (w49), push keeps lr.
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x2050, family=0x8000, bf=0x800)
        wok9b, wdet9b = apply_mutant(uc, 49, 0xE8BD0007, "pop", "{r0, r1, r2}")
        res9b = do_run(uc, SITE, {0x404BE9E4}, 2000, BOOT_REGS, 0x8000001F, pbdraw_stub=ret_stub)
        loop_hits_b = sum(1 for a in res9b.trace if a in loop_pcs)
        cap9b = (not res9b.stop_hit and len(res9b.trace) == 2000)
        no_entry_b = 0x404BE9E4 not in res9b.trace
        lr9b = res9b.regs["lr"] == CAVE_BL_RET
        sp9b = res9b.regs["sp"]
        # 9a pushed 12 B and 9b pushed 16 B; both pop 12 B and run the same cap/iteration count,
        # so the final sp must differ by exactly 4 (9a 4 bytes higher), both != entry_sp.
        ok9b = (base9 and wok9b and cap9b and no_entry_b and lr9b and loop_hits_b > 100
                and sp9b != ENTRY_SP and (sp9a - sp9b) == 4)
        mutant_ok += int(ok9b)
        check("S6.9b pop-without-lr mutant (w49): lr stays BL return 0x4093DBDC -> loop, entry lr "
              "never reached, sp != entry_sp; sp9a - sp9b == 4 (push lr 16 vs 12 bytes)", ok9b,
              f"word={wdet9b} cap={cap9b} no_entry={no_entry_b} lr={hx(res9b.regs['lr'])} "
              f"loop_hits={loop_hits_b} sp9b={hx(sp9b)} sp9a={hx(sp9a)} diff={sp9a - sp9b}")
        info(f"MUTANT S6.9b {wdet9b}")
        info(f"CASE S6.9b: stop_hit={res9b.stop_hit} final_pc={hx(res9b.pc)} final_sp={hx(sp9b)} "
             f"lr={hx(res9b.regs['lr'])} n_instr={len(res9b.trace)} loop_hits={loop_hits_b} "
             f"entry_lr_seen={0x404BE9E4 in res9b.trace} sp9a-sp9b={sp9a - sp9b}")
    except HarnessError as exc:
        check("S6.9 lr mutants", False, f"HARNESS {exc}")

    # ---- 10. X127 site mutant -> old .bss cave 0x40E38274 -----------------------
    try:
        # Baseline: pinned patch, screen 0 -> cave fallback to 0x402093CC.
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x0000)
        bres = do_run(uc, SITE, {0x402093CC}, 5000, BOOT_REGS, 0x8000001F)
        base10 = (bres.stop_hit and bres.pc == 0x402093CC and CAVE in bres.trace
                  and 0x4093DBEC in bres.trace)

        # Mechanically encode B from site to old cave; verify Capstone + independent arithmetic.
        mw = b_encoding_independent(OLD_CAVE, SITE)
        ins = decode_word(mw, SITE)
        dec_target = b_target_independent(mw, SITE)
        site_ok = (ins is not None and ins.mnemonic == "b" and dec_target == OLD_CAVE
                   and int(ins.op_str.replace("#", ""), 16) == OLD_CAVE)
        uc = make_uc(patched_flag=True)
        inputs_active(uc, screen=0x0000)
        write_word(uc, SITE, mw)
        site_now = u32_at(uc, SITE)
        ins_now = decode_word(site_now, SITE)
        mutant_site_ok = (site_now == mw and ins_now is not None
                          and ins_now.op_str == "#0x40e38274")
        res = do_run(uc, SITE, {0x40E38584}, 100000, BOOT_REGS, 0x8000001F)
        slide = res.trace[1:]
        slide_expect = list(range(OLD_CAVE, 0x40E38584, 4)) + [0x40E38584]
        blob_hits = [a for a in res.trace if CAVE <= a < CAVE_END]
        old_hits = [a for a in res.trace if OLD_CAVE <= a < 0x40E38584]
        ok = (base10 and site_ok and mutant_site_ok
              and res.stop_hit and res.pc == 0x40E38584
              and len(old_hits) == 196 and slide == slide_expect
              and not blob_hits and res.regs == BOOT_REGS and res.cpsr == 0x8000001F
              and len(res.writes) == 0)
        baseline_ok += int(base10)
        mutant_ok += int(ok)
        check("S6.10 X127 mutant site -> old .bss cave 0x40E38274 after zeroing: 196 zero-word slide "
              "to 0x40E38584, blob never executes, all regs+CPSR unchanged, 0 writes", ok,
              f"site={hx(mw)} old_hits={len(old_hits)} blob_hits={len(blob_hits)} "
              f"stop={hx(res.pc)} regs_eq={res.regs == BOOT_REGS} cpsr={hx(res.cpsr)} "
              f"writes={len(res.writes)}")
        info(f"MUTANT S6.10 site word {hx(SITE_PATCHED)} -> {hx(mw)} "
             f"'{ins_now.mnemonic} {ins_now.op_str}'")
        info(f"CASE S6.10: stop={hx(res.pc)} old_cave_insns={len(old_hits)} blob_insns={len(blob_hits)} "
             f"writes={len(res.writes)} trace_len={len(res.trace)} cpsr={hx(res.cpsr)}")
    except HarnessError as exc:
        check("S6.10 X127 mutant", False, f"HARNESS {exc}")

    # 11 mutant runs; lr mutants 9a and 9b share one re-run passing baseline -> 10 baseline runs.
    check("S6 counts: 11 mutant runs (8 address/base/offset + marker + lr 9a/9b + X127) each starting "
          "from a verified passing baseline (10 baseline runs; 9a/9b share the lr baseline)",
          mutant_ok == 11 and baseline_ok == 10,
          f"mutant_ok={mutant_ok}/11 baseline_ok={baseline_ok}/10")


# --------------------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------------------


def main():
    t0 = time.time()
    print("T-479 Part B — Unicorn 2.1.4 post-.bss-zeroing emulation validator")
    print(f"unicorn {unicorn.__version__}  capstone {capstone.__version__}")
    print(f"repo {ROOT}")
    ground_truth()
    build_boot_regs()
    s1_checks()
    s2_checks()
    s3_checks()
    s4_mode_a()
    s4_mode_b()
    s5_checks()
    s6_mutants()

    # Mandatory-order proof aggregate.
    check("MEMORY mandatory order: every scenario natively executed 0x40000684..0x400006C0 "
          "(49,952 stores, 199,808 unique bytes, 0x40000724 never executed), pre-0xFF .bss wiped, "
          "blob/site survived, old cave zero",
          ZERO_STATS["runs"] > 0 and ZERO_STATS["ok"] == ZERO_STATS["runs"],
          f"runs={ZERO_STATS['runs']} ok={ZERO_STATS['ok']}")
    info(f"zero-loop: {ZERO_STATS['runs']} native runs, first-run events={ZERO_STATS['events']}, "
         f"bytes={ZERO_STATS['bytes']}")

    elapsed = time.time() - t0
    npass = sum(1 for _, ok, _ in RESULTS if ok)
    nfail = len(RESULTS) - npass
    print(f"CHECKS: {len(RESULTS)} total")
    print(f"RUNTIME: {elapsed:.2f} s")
    print(f"SUMMARY: {npass} PASS, {nfail} FAIL")
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except HarnessError as exc:
        print(f"HARNESS FAILURE: {exc}")
        print("SUMMARY: 0 PASS, 1 FAIL")
        sys.exit(1)
    except Exception:
        traceback.print_exc()
        print("SUMMARY: 0 PASS, 1 FAIL (uncaught exception)")
        sys.exit(1)
