#!/usr/bin/env python3
"""T-476 Part A — fresh-code static/model verification of the 2.00 6-stage model.

Independent of scripts/images/t469_build_6stage.py, scripts/images/t396_*.py,
tests/t377_*.py and tests/t470-independent.py: those are never imported here.
scripts/images/flash_gate.py is imported ONLY in the explicit cross-check
check, as the mandatory comparison target (never as the derivation).

Read-only.  Prints one PASS/FAIL line per check.
Exit codes: 0 all checks PASS; 1 a check FAILED; 2 input hash/provenance or
tool-version mismatch (fail closed).

Address conventions used throughout (never mixed):
  * APP slice file offset: 0x000000..0xE38400 (VA = 0x40000000 + offset).
  * Container offset: 0x08FE3D20 + slice_offset for the APP part.
"""
import hashlib
import importlib.util
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = 0x40000000
APP_SIZE = 0xE38400
APP_CONTAINER_OFF = 0x08FE3D20
APP_CONTAINER_END = 0x09E1C120
UPD_CONTAINER_OFF = 0x00000200
UPD_CONTAINER_END = 0x000A2C00

STOCK_PATH = ROOT / "firmware/original/2.00/FPUPDATE.DAT"
APP_PATH = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_PATH = ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
SITTING2_PATH = ROOT / "build/images/t461-c1-lever-fix-signed.dat"

STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
SITTING2_SHA = "1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f"
STOCK_SIZE = 165_795_434
APP_SIZE_BYTES = 14_910_464
UPD_SIZE = 666_112

TABLE_VA = 0x40000B00
TABLE_OFF = TABLE_VA - BASE  # 0xB00
EXPECTED_VA = 0x40000B94
STAGES_EXPECTED = [9, 11, 23, 28, 29, 32]
STOCK_WORDS = [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757]
SITTING2_WORDS = [0xDA0E, 0xBDE6, 0xCD8F, 0xD2E6, 0x966B, 0xB757]
ENTRY_SECTORS_EXPECTED = [
    (0x100, 0x5CC), (0x56D1, 0x5770), (0x49ED, 0x4C59),
    (0x6AEB, 0x6B32), (0x71BD, 0x71BE), (0x71BE, 0x71C2),
]
ENTRY_BYTES_EXPECTED = [
    (0x20000, 0xB9800), (0xADA200, 0xAEE000), (0x93DA00, 0x98B200),
    (0xD5D600, 0xD66400), (0xE37A00, 0xE37C00), (0xE37C00, 0xE38400),
]
BSS_LO, BSS_HI = 0x40E37C00, 0x40E68880


class CheckFail(AssertionError):
    pass


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def blocked(msg):
    print(f"BLOCKED: {msg}")
    raise SystemExit(2)


# ---------------------------------------------------------------- provenance
def provenance():
    checks = [
        (STOCK_PATH, STOCK_SHA, STOCK_SIZE, "stock FPUPDATE.DAT"),
        (APP_PATH, APP_SHA, APP_SIZE_BYTES, "APP slice"),
        (UPD_PATH, UPD_SHA, UPD_SIZE, "UPD slice"),
        (SITTING2_PATH, SITTING2_SHA, STOCK_SIZE, "Sitting-2 signed image"),
    ]
    for path, sha, size, name in checks:
        if not path.is_file():
            blocked(f"missing {name}: {path}")
        st = path.stat()
        if st.st_size != size:
            blocked(f"{name} size {st.st_size} != expected {size}")
        got = sha256_file(path)
        if got != sha:
            blocked(f"{name} sha256 {got} != pinned {sha}")
        print(f"PASS input_identity {name}: sha256={got} size={size}")

    try:
        import capstone
    except Exception as exc:  # pragma: noqa
        blocked(f"capstone unavailable: {exc}")
    if capstone.__version__ != "5.0.7":
        blocked(f"capstone version {capstone.__version__} != pinned 5.0.7")

    stock = STOCK_PATH.read_bytes()
    app = APP_PATH.read_bytes()
    upd = UPD_PATH.read_bytes()
    sitting2 = SITTING2_PATH.read_bytes()
    if len(stock) != STOCK_SIZE or len(sitting2) != STOCK_SIZE:
        blocked("container sizes unexpected after hash gate")
    if stock[APP_CONTAINER_OFF:APP_CONTAINER_END] != app:
        blocked("APP slice != stock container [0x08FE3D20, 0x09E1C120)")
    if stock[UPD_CONTAINER_OFF:UPD_CONTAINER_END] != upd:
        blocked("UPD slice != stock container [0x200, 0xA2C00)")
    print("PASS provenance APP slice == stock container "
          "[0x08FE3D20,0x09E1C120) (0xE38400 bytes)")
    print("PASS provenance UPD slice == stock container [0x200,0xA2C00)")
    return stock, app, upd, sitting2


class Runner:
    def __init__(self):
        self.passed = 0
        self.failed = 0

    def check(self, name, fn):
        try:
            detail = fn()
        except Exception as exc:  # report every failing check, never hide
            self.failed += 1
            msg = f"{type(exc).__name__}: {exc}"
            msg = msg.replace("\n", " ")
            print(f"FAIL {name}: {msg[:600]}")
        else:
            self.passed += 1
            suffix = f": {detail}" if detail else ""
            print(f"PASS {name}{suffix}")


def main():
    stock, app, upd, sitting2 = provenance()

    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True

    def insn(va):
        if not (BASE <= va < BASE + len(app) - 3):
            raise CheckFail(f"VA {va:#x} outside APP slice")
        off = va - BASE
        got = list(md.disasm(app[off:off + 4], va))
        if len(got) != 1 or got[0].size != 4 or got[0].address != va:
            raise CheckFail(f"decode failed at {va:#x}")
        return got[0]

    def pin(va, mn, ops):
        i = insn(va)
        if (i.mnemonic, i.op_str) != (mn, ops):
            raise CheckFail(
                f"instruction pin {va:#010x}: got ({i.mnemonic!r},{i.op_str!r}) "
                f"want ({mn!r},{ops!r})")
        return i

    def pin_literal(va, want):
        slot = pc_literal_va(va)
        got = u32(app, slot - BASE)
        if got != want:
            raise CheckFail(
                f"literal [{slot:#x}] from {va:#010x} = {got:#010x}, want {want:#010x}")
        return slot, got

    def pc_literal_va(va):
        """Resolve an A32 PC-relative LDR literal, cross-checked two ways."""
        i = insn(va)
        w = u32(app, va - BASE)
        if i.mnemonic != "ldr" or len(i.operands) != 2:
            raise CheckFail(f"{va:#x} is not a 2-operand ldr ({i.mnemonic} {i.op_str})")
        if i.operands[0].type != ARM_OP_REG or i.operands[1].type != ARM_OP_MEM:
            raise CheckFail(f"{va:#x} operands unexpected")
        mem = i.operands[1].mem
        if mem.base != ARM_REG_PC or mem.index != 0:
            raise CheckFail(f"{va:#x} not PC-relative literal ({i.op_str})")
        # Literal pool encoding: P=1, L=1, U bit 23 selects add/sub.
        if ((w >> 24) & 1) != 1 or ((w >> 20) & 1) != 1:
            raise CheckFail(f"{va:#x} encoding is not ldr-immediate-literal ({w:#010x})")
        u_bit = (w >> 23) & 1
        imm12 = w & 0xFFF
        manual_off = imm12 if u_bit else -imm12
        if mem.disp != manual_off:
            raise CheckFail(
                f"{va:#x}: capstone disp {mem.disp:#x} != manual imm12 {manual_off:#x}")
        target = va + 8 + manual_off  # A32 PC = instruction VA + 8
        if not (BASE <= target < BASE + len(app)):
            raise CheckFail(f"{va:#x}: literal target {target:#x} outside slice")
        return target

    def branch_target(va):
        i = insn(va)
        w = u32(app, va - BASE)
        if i.operands[0].type != ARM_OP_IMM:
            raise CheckFail(f"{va:#x} not an immediate branch")
        imm24 = w & 0xFFFFFF
        off = imm24 if not (imm24 & 0x800000) else imm24 - (1 << 24)
        manual = (va + 8 + (off << 2)) & 0xFFFFFFFF
        if manual != i.operands[0].imm:
            raise CheckFail(
                f"{va:#x}: branch manual {manual:#x} != capstone {i.operands[0].imm:#x}")
        return manual

    def wva(va):
        return u32(app, va - BASE)

    def align64(x):
        return (x + 0x3F) & ~0x3F

    def sum16(app_bytes, lo, hi):
        return sum(app_bytes[lo:hi]) & 0xFFFF

    def sum16_loop(app_bytes, lo, hi):
        acc = 0
        for b in app_bytes[lo:hi]:
            acc = (acc + b) & 0xFFFF
        return acc

    def ranges_sum(app_bytes, ranges, fn):
        total = 0
        for lo, hi in ranges:
            if hi > lo:
                total = (total + fn(app_bytes, lo, hi)) & 0xFFFF
        return total

    # ------------------------------------------------------------- model build
    W = struct.unpack_from("<44I", app, TABLE_OFF)
    rows4 = [tuple(W[8 + 4 * k:12 + 4 * k]) for k in range(6)]
    rows3 = [r[:3] for r in rows4]

    def model():
        hole_lo_lit = wva(0x4000F378)
        hole_hi_lit = wva(0x4000F37C)
        hole_lo = hole_lo_lit // 0x200  # ARM sdiv truncates; both positive
        hole_hi = hole_hi_lit // 0x200
        hole_sectors = (hole_lo, hole_hi)
        hole_bytes = (hole_lo * 0x200, hole_hi * 0x200)
        # AD4 literal arithmetic in the entry verifier (0x400003B0..0x400003DC):
        # 0x3F000674 + 0x00E37DFF - 0x3F000000 + (0x3F00E000 - 0x3F00E000)
        ad4_num = 0x3F000674 + 0x00E37DFF - 0x3F000000 + (0x3F00E000 - 0x3F00E000)
        ad4 = ad4_num // 0x200
        entry_sectors = [
            (0x100, rows4[0][0]),
            (hole_hi, rows4[0][1]),
            (W[5], hole_lo),
            (W[6], rows4[0][2]),
            (W[2], W[3]),
            (W[3], ad4),
        ]
        entry_bytes = [(s * 0x200, e * 0x200) for s, e in entry_sectors]
        bands = []
        a_prev, b_prev, c_prev = rows4[0][0], rows4[0][1], rows4[0][2]
        d_prev = align64(rows4[0][3])
        for k in range(6):
            w0, w1, w2, w3 = rows4[k]
            bands.append({
                "stage": STAGES_EXPECTED[k],
                "A": (a_prev * 0x200, w0 * 0x200),
                "B": (b_prev * 0x200, w1 * 0x200),
                "C": (c_prev * 0x200, w2 * 0x200),
                "D": (d_prev, align64(w3)),
                "hole": hole_bytes if k == 1 else None,
            })
            a_prev, b_prev, c_prev, d_prev = w0, w1, w2, align64(w3)
        stage_ranges_sectors = [entry_sectors]
        for k in range(1, 6):
            prev = rows3[k - 1]
            cur = rows3[k]
            rng = [(prev[j], cur[j]) for j in range(3)]
            if k == 1:
                rng.append(hole_sectors)
            stage_ranges_sectors.append(rng)
        return {
            "hole_sectors": hole_sectors, "hole_bytes": hole_bytes,
            "hole_lits": (hole_lo_lit, hole_hi_lit), "ad4": ad4,
            "ad4_num": ad4_num, "entry_sectors": entry_sectors,
            "entry_bytes": entry_bytes, "bands": bands,
            "stage_ranges_sectors": stage_ranges_sectors,
            "rows4": rows4,
        }

    def bands_sums(img, bands, hole_override=None):
        out = []
        for k, b in enumerate(bands):
            rr = [b["A"], b["B"], b["C"]]
            if k == 1:
                rr.append(hole_override if hole_override is not None else b["hole"])
            out.append(ranges_sum(img, rr, sum16))
        return out

    def tiles_ok(pieces):
        ps = sorted(p for p in pieces if p[1] > p[0])
        pos = 0x20000
        for s, e in ps:
            if s != pos:
                return False
            pos = e
        return pos == APP_SIZE

    r = Runner()

    # ================================================================ checks
    def c_capstone():
        import capstone
        return f"capstone.__version__={capstone.__version__}"
    r.check("capstone_version", c_capstone)

    # --- T-470 defect 1: PC-relative LDR literal at 0x4000F0AC ------------
    def c_pc_rel():
        pin(0x4000F0AC, "ldr", "r2, [pc, #0x2c8]")
        target = pc_literal_va(0x4000F0AC)
        if target != 0x4000F37C:
            raise CheckFail(f"0x4000F0AC literal target {target:#x} != 0x4000F37C")
        manual_plus8 = (0x4000F0AC + 8) + 0x2C8
        if manual_plus8 != 0x4000F37C:
            raise CheckFail(f"manual (va+8)+imm12 = {manual_plus8:#x}")
        # negative control: omitting +8 lands one word early (0x4000F374 = 0x40000B00)
        minus8 = 0x4000F0AC + 0x2C8
        if minus8 != 0x4000F374 or wva(minus8) != 0x40000B00:
            raise CheckFail("negative control for missing +8 did not hit table-word literal")
        val = wva(target)
        if val != 0x00ADA280:
            raise CheckFail(f"[0x4000F37C] = {val:#010x} != 0x00ADA280")
        return (f"0x4000F0AC ldr r2,[pc,#0x2c8] -> (va+8)+0x2c8={manual_plus8:#x}; "
                f"[0x4000F37C]={val:#010x}; without +8 -> 0x4000F374={wva(0x4000F374):#010x}")

    r.check("pc_relative_literal_0x4000F0AC", c_pc_rel)

    # --- T-470 defect 2: file offsets vs VAs for F378/F37C -----------------
    def c_offset_classes():
        if 0x4000F37C - BASE != 0xF37C or 0x4000F378 - BASE != 0xF378:
            raise CheckFail("VA/offset arithmetic unexpected")
        lo_off = u32(app, 0xF378)
        hi_off = u32(app, 0xF37C)
        if (lo_off, hi_off) != (0x0098B3FF, 0x00ADA280):
            raise CheckFail(f"file-offset literals {lo_off:#x}/{hi_off:#x} unexpected")
        if wva(0x4000F378) != lo_off or wva(0x4000F37C) != hi_off:
            raise CheckFail("VA vs file-offset literal mismatch")
        pin_literal(0x4000F08C, 0x0098B3FF)
        pin_literal(0x4000F0AC, 0x00ADA280)
        return ("APP file offsets 0xF378/0xF37C == VAs 0x4000F378/0x4000F37C; "
                f"values {lo_off:#010x}/{hi_off:#010x}")

    r.check("hole_literals_offset_class", c_offset_classes)

    # --- table, mask, rows, expected words ---------------------------------
    def c_table():
        if len(W) != 44:
            raise CheckFail("table word count")
        if W[0] != 6 or W[1] != 0x98400500:
            raise CheckFail(f"w0={W[0]:#x} w1={W[1]:#x}")
        bits = [i for i in range(32) if (W[1] >> i) & 1]
        stages = [b + 1 for b in bits]
        if bits != [8, 10, 22, 27, 28, 31] or stages != STAGES_EXPECTED:
            raise CheckFail(f"bits {bits} stages {stages}")
        if list(W[37:43]) != STOCK_WORDS:
            raise CheckFail(f"w37..42 {[hex(x) for x in W[37:43]]}")
        exp_base = TABLE_OFF + W[0] * 5 * 4 + 0x1C
        if exp_base != 0xB94:
            raise CheckFail(f"expected base 0x{exp_base:x} != 0xB94")
        if not (0xB00 <= TABLE_OFF and TABLE_OFF + 44 * 4 <= 0xBB0 and 0xBC0 <= 0x20000):
            raise CheckFail("table region bounds")
        # rows of 4 words from w8: w8..w31 cover 6 rows; w32..w36 are not row data
        return (f"count=6 mask=0x98400500 bits={bits} stages={stages} "
                f"expected w37..w42={[hex(x) for x in STOCK_WORDS]} at "
                f"VA 0x40000B94..0x40000BA8")

    r.check("table_words_mask_expected", c_table)

    def c_mask_decode():
        pin(0x4000F0FC, "rbit", "r3, r4")
        pin(0x4000F100, "clz", "r3, r3")
        pin(0x4000F104, "str", "r3, [sp, #8]")
        pin(0x4000F114, "add", "r7, r3, #1")
        # recompute ctz+1 in python
        computed = []
        m = W[1]
        while m:
            tz = (m & -m).bit_length() - 1
            computed.append(tz + 1)
            m &= m - 1
        if computed != [9, 11, 23, 28, 29, 32]:
            raise CheckFail(f"ctz+1 sequence {computed}")
        return f"rbit/clz/add #1 -> {computed}"

    r.check("stage_mask_ctz_pins", c_mask_decode)

    def c_dispatch():
        # pins around the mask iteration and the two conditional branches
        pin(0x4000F110, "cmp", "r6, #0")
        pin(0x4000F118, "sub", "r3, r4, #1")
        pin(0x4000F11C, "and", "r4, r4, r3")
        pin(0x4000F120, "bne", "#0x4000f130")
        pin(0x4000F124, "cmp", "r7, #9")
        pin(0x4000F128, "movhi", "sl, #1")
        pin(0x4000F12C, "b", "#0x4000f2c0")
        pin(0x4000F130, "eor", "r3, sl, #1")
        pin(0x4000F134, "cmp", "r7, #9")
        pin(0x4000F138, "movls", "r3, #0")
        pin(0x4000F13C, "andhi", "r3, r3, #1")
        pin(0x4000F140, "cmp", "r3, #0")
        pin(0x4000F144, "beq", "#0x4000f168")
        pin(0x4000F2F4, "cmp", "r4, #0")
        pin(0x4000F2FC, "add", "r6, r6, #1")
        pin(0x4000F304, "add", "r5, r5, #0x10")
        pin(0x4000F308, "bne", "#0x4000f0fc")
        # Flag-setting checks: F114/F118/F11C/F2FC have S=0; F110/F2F4 are cmp (S=1).
        for va, want_s in ((0x4000F114, 0), (0x4000F118, 0), (0x4000F11C, 0),
                           (0x4000F110, 1), (0x4000F2FC, 0), (0x4000F2F4, 1)):
            s = (wva(va) >> 20) & 1
            if s != want_s:
                raise CheckFail(f"S bit at {va:#x} is {s}, want {want_s}")
        # Therefore bne at F120 depends on cmp r6,#0 (F110), and bne at F308 on cmp r4,#0 (F2F4).
        # Symbolically execute the mask loop dispatch (no CPU emulation; just flags/flow).
        r4 = W[1]
        r6 = 0
        sl = 0
        stages, skipped, processed, holes = [], [], [], []
        for _ in range(16):
            tz = (r4 & -r4).bit_length() - 1
            r7 = tz + 1
            stages.append(r7)
            r4 &= r4 - 1
            if r6 == 0:  # cmp r6,#0 -> Z=1 -> bne not taken -> F124/F2C0
                if r7 > 9:
                    sl = 1
                skipped.append(r7)
            else:  # Z=0 -> bne taken -> F130/F168 normal band path
                r3 = (sl ^ 1) & 1  # eor r3,sl,#1
                if not (r7 > 9):
                    r3 = 0
                if r3 != 0:
                    holes.append(r7)
                    sl = 1
                processed.append(r7)
            r6 += 1
            if r4 == 0:  # cmp r4,#0 -> Z=1 -> loop exits
                break
        if stages != [9, 11, 23, 28, 29, 32]:
            raise CheckFail(f"stages {stages}")
        if skipped != [9] or processed != [11, 23, 28, 29, 32] or holes != [11]:
            raise CheckFail(f"skipped={skipped} processed={processed} holes={holes}")
        return ("bne F120 tests cmp r6,#0 (S=0 on add/sub/and F114/F118/F11C): "
                "iter0 r6=0 skips stage 9 (logged only; empty bands), iters1..5 "
                "process stages 11,23,28,29,32 normally; hole fires once at stage 11; "
                "bne F308 tests cmp r4,#0 (exit)")

    r.check("thrmboot_dispatch_flags", c_dispatch)

    def c_thrmboot_pins():
        pins = [
            (0x4000F068, "ldr", "r3, [pc, #0x300]"),
            (0x4000F06C, "ldr", "r5, [pc, #0x300]"),
            (0x4000F07C, "ldr", "r4, [r5, #4]"),
            (0x4000F088, "ldr", "r3, [r5, #0x24]"),
            (0x4000F090, "str", "r3, [sp, #0x14]"),
            (0x4000F094, "ldr", "r3, [r5, #0x28]"),
            (0x4000F098, "ldr", "r8, [r5, #0x2c]"),
            (0x4000F09C, "str", "r3, [sp, #0x18]"),
            (0x4000F0A0, "mov", "r3, #0x200"),
            (0x4000F0A4, "sdiv", "r2, r2, r3"),
            (0x4000F0A8, "str", "r2, [sp, #0xc]"),
            (0x4000F0AC, "ldr", "r2, [pc, #0x2c8]"),
            (0x4000F0B4, "sdiv", "r2, r2, r3"),
            (0x4000F0B8, "ldr", "r3, [sp, #0xc]"),
            (0x4000F0BC, "ldr", "sb, [r5, #0x20]"),
            (0x4000F0C0, "rsb", "r3, r3, r2"),
            (0x4000F0C4, "str", "r3, [sp, #0x34]"),
            (0x4000F0C8, "ldr", "r3, [r5]"),
            (0x4000F0CC, "add", "r8, r8, #0x3f"),
            (0x4000F0D0, "add", "r3, r3, r3, lsl #2"),
            (0x4000F0D4, "add", "r5, r5, r3, lsl #2"),
            (0x4000F0DC, "str", "r5, [sp, #0x10]"),
            (0x4000F0E0, "bic", "r8, r8, #0x3f"),
            (0x4000F0E4, "str", "r2, [sp, #0x2c]"),
            (0x4000F0E8, "ldr", "r5, [pc, #0x284]"),
            (0x4000F0EC, "mov", "sl, r6"),
            (0x4000F148, "ldr", "r3, [sp, #0xc]"),
            (0x4000F14C, "ldr", "r1, [sp, #0x2c]"),
            (0x4000F150, "cmp", "r3, r1"),
            (0x4000F154, "bhs", "#0x4000f164"),
            (0x4000F158, "mov", "r0, r3"),
            (0x4000F15C, "ldr", "r1, [sp, #0x34]"),
            (0x4000F160, "bl", "#0x4000efe4"),
            (0x4000F164, "mov", "sl, #1"),
            (0x4000F168, "ldr", "r3, [r5, #0x20]"),
            (0x4000F16C, "ldr", "fp, [r5, #0x2c]"),
            (0x4000F170, "str", "r3, [sp, #0x20]"),
            (0x4000F174, "ldr", "r3, [r5, #0x24]"),
            (0x4000F178, "add", "fp, fp, #0x3f"),
            (0x4000F17C, "str", "r3, [sp, #0x24]"),
            (0x4000F180, "bic", "fp, fp, #0x3f"),
            (0x4000F184, "ldr", "r3, [r5, #0x28]"),
            (0x4000F18C, "str", "r3, [sp, #0x28]"),
            (0x4000F1C8, "ldr", "r1, [sp, #0x20]"),
            (0x4000F1CC, "mov", "r0, sb"),
            (0x4000F1D0, "rsb", "r2, sb, r1"),
            (0x4000F1E0, "bl", "#0x4000efe4"),
            (0x4000F1F8, "ldr", "r0, [sp, #0x14]"),
            (0x4000F1FC, "ldr", "r2, [sp, #0x24]"),
            (0x4000F204, "bl", "#0x4000efe4"),
            (0x4000F208, "ldr", "r0, [sp, #0x18]"),
            (0x4000F20C, "ldr", "r2, [sp, #0x28]"),
            (0x4000F214, "bl", "#0x4000efe4"),
            (0x4000F238, "ldr", "r3, [sp, #0x10]"),
            (0x4000F23C, "ldr", "r0, [r3, #0x1c]"),
            (0x4000F244, "ldr", "r3, [r3, #0xc]"),
            (0x4000F2A8, "ldr", "r3, [sp, #0x28]"),
            (0x4000F2AC, "ldr", "sb, [sp, #0x20]"),
            (0x4000F2B0, "str", "r3, [sp, #0x18]"),
            (0x4000F2B4, "ldr", "r3, [sp, #0x24]"),
            (0x4000F2B8, "mov", "r8, fp"),
            (0x4000F2BC, "str", "r3, [sp, #0x14]"),
            (0x4000F2F0, "ldr", "r3, [sp, #0x10]"),
            (0x4000F2F8, "add", "r3, r3, #4"),
            (0x4000F300, "str", "r3, [sp, #0x10]"),
            (0x4000F304, "add", "r5, r5, #0x10"),
        ]
        for va, mn, ops in pins:
            pin(va, mn, ops)
        pin_literal(0x4000F068, 0x40000BC0)
        pin_literal(0x4000F06C, 0x40000B00)
        pin_literal(0x4000F08C, 0x0098B3FF)
        pin_literal(0x4000F0AC, 0x00ADA280)
        pin_literal(0x4000F0E8, 0x40000B00)
        # hole sector arithmetic from the literals, sdiv 0x200
        if 0x0098B3FF // 0x200 != 0x4C59 or 0x0098B3FF % 0x200 != 0x1FF:
            raise CheckFail("hole lo truncation")
        if 0x00ADA280 // 0x200 != 0x56D1 or 0x00ADA280 % 0x200 != 0x80:
            raise CheckFail("hole hi truncation")
        return (f"{len(pins)} thrMboot instruction pins + 5 literal pins; "
                "hole literals /0x200 -> sectors 0x4C59/0x56D1 -> bytes "
                "[0x98B200,0xADA200) (raw hi 0xADA280 truncated by sdiv)")

    r.check("thrmboot_instruction_pins", c_thrmboot_pins)

    def c_bc_chain():
        # B start slot [sp,#0x14]: init 0x4000F090 <- w9; reload 0x4000F1F8;
        # chained 0x4000F2BC <- [sp,#0x24] (row B end, stored 0x4000F17C).
        # C start slot [sp,#0x18]: init 0x4000F09C <- w10; reload 0x4000F208;
        # chained 0x4000F2B0 <- [sp,#0x28] (row C end, stored 0x4000F18C).
        slots = {
            "A_end": (0x4000F170, "str", "r3, [sp, #0x20]"),
            "A_chain": (0x4000F2AC, "ldr", "sb, [sp, #0x20]"),
            "B_end": (0x4000F17C, "str", "r3, [sp, #0x24]"),
            "B_chain_ld": (0x4000F2B4, "ldr", "r3, [sp, #0x24]"),
            "B_chain_st": (0x4000F2BC, "str", "r3, [sp, #0x14]"),
            "B_use": (0x4000F1F8, "ldr", "r0, [sp, #0x14]"),
            "C_end": (0x4000F18C, "str", "r3, [sp, #0x28]"),
            "C_chain_ld": (0x4000F2A8, "ldr", "r3, [sp, #0x28]"),
            "C_chain_st": (0x4000F2B0, "str", "r3, [sp, #0x18]"),
            "C_use": (0x4000F208, "ldr", "r0, [sp, #0x18]"),
        }
        for name, (va, mn, ops) in slots.items():
            pin(va, mn, ops)
        # initial starts
        pin(0x4000F088, "ldr", "r3, [r5, #0x24]")  # w9
        pin(0x4000F090, "str", "r3, [sp, #0x14]")
        pin(0x4000F094, "ldr", "r3, [r5, #0x28]")  # w10
        pin(0x4000F09C, "str", "r3, [sp, #0x18]")
        # verify initial values decode to w9/w10
        if (rows4[0][1], rows4[0][2]) != (W[9], W[10]):
            raise CheckFail("row0 B/C starts mismatch w9/w10")
        if (W[9], W[10]) != (0x5770, 0x6B32):
            raise CheckFail(f"initial B/C starts {W[9]:#x}/{W[10]:#x}")
        return ("B slot [sp+0x14]: init=w9(0x5770) at F088/F090, used F1F8, "
                "chained F2B4/F2BC <- row B end [sp+0x24] (stored F17C). "
                "C slot [sp+0x18]: init=w10(0x6B32) at F094/F09C, used F208, "
                "chained F2A8/F2B0 <- row C end [sp+0x28] (stored F18C). "
                "A: sb init w8 F0BC, chained F2AC <- A end [sp+0x20]. "
                "D: r8 align64(w11) F0CC/F0E0, chained F2B8 <- fp.")

    r.check("bc_chaining_slots", c_bc_chain)

    def c_decode():
        m = model()
        if m["hole_sectors"] != (0x4C59, 0x56D1):
            raise CheckFail(f"hole sectors {m['hole_sectors']}")
        if m["hole_bytes"] != (0x98B200, 0xADA200):
            raise CheckFail(f"hole bytes {[hex(x) for x in m['hole_bytes']]}")
        if m["ad4"] != 0x71C2 or m["ad4"] * 0x200 != APP_SIZE:
            raise CheckFail(f"AD4 {m['ad4']:#x}")
        if ((APP_SIZE + 0x1FF) >> 9) != 0x71C2:
            raise CheckFail("AD4 formula from APP_SIZE")
        if m["entry_sectors"] != ENTRY_SECTORS_EXPECTED:
            raise CheckFail(f"entry sectors {[(hex(a),hex(b)) for a,b in m['entry_sectors']]}")
        if m["entry_bytes"] != ENTRY_BYTES_EXPECTED:
            raise CheckFail(f"entry bytes {[(hex(a),hex(b)) for a,b in m['entry_bytes']]}")
        # stage-9 row0 bands empty; all D bands beyond APP end
        b0 = m["bands"][0]
        for key in ("A", "B", "C", "D"):
            if b0[key][0] != b0[key][1]:
                raise CheckFail(f"stage-9 {key} band not empty: {b0[key]}")
        d_starts = [b["D"][0] for b in m["bands"]]
        if min(d_starts) != 0xE68880 or min(d_starts) <= APP_SIZE:
            raise CheckFail(f"D starts {[hex(x) for x in d_starts]}")
        if any(b["D"][0] < 0xE68880 or b["D"][0] < APP_SIZE for b in m["bands"]):
            raise CheckFail("D band start below 0xE68880/APP end")
        return (f"hole sectors 0x4C59/0x56D1 = bytes [0x98B200,0xADA200) "
                f"(raw 0x98B3FF/0xADA280; remainders 0x1FF/0x80); "
                f"AD4 literal arith 0x{m['ad4_num']:x}>>9=0x{m['ad4']:x}; "
                f"entry ranges {[(hex(a),hex(b)) for a,b in m['entry_bytes']]}; "
                f"stage-9 A/B/C/D empty; D starts={[hex(x) for x in d_starts]} "
                f"(all >=0xE68880 > APP end 0xE38400)")

    r.check("range_model_decode", c_decode)

    def c_tiling():
        m = model()
        pieces = list(m["entry_bytes"])
        for b in m["bands"]:
            for key in ("A", "B", "C"):
                s, e = b[key]
                if e > s:
                    pieces.append((s, e))
            if b["hole"]:
                pieces.append(b["hole"])
        ps = sorted(pieces)
        pos = 0x20000
        for i, (s, e) in enumerate(ps):
            if s != pos:
                raise CheckFail(f"gap/overlap at piece {i} start {s:#x}, expected {pos:#x}")
            pos = e
        if pos != APP_SIZE or len(ps) != 22:
            raise CheckFail(f"end {pos:#x} pieces {len(ps)}")
        # entry ranges alone are pairwise disjoint and their complement is exactly
        # the stage A/B/C bands + hole
        es = sorted(m["entry_bytes"])
        if any(es[i][1] > es[i + 1][0] for i in range(len(es) - 1)):
            raise CheckFail("entry ranges overlap")
        non_entry = sorted(p for p in pieces if p not in m["entry_bytes"])
        if len(non_entry) != 16:
            raise CheckFail(f"non-entry pieces {len(non_entry)}")
        return (f"{len(ps)} pieces (6 entry + 15 stage A/B/C + 1 hole) tile "
                "[0x20000,0xE38400) exactly once; no gap/overlap")

    r.check("entry_plus_bands_tiling", c_tiling)

    def c_entry_pins():
        pins = [
            (0x4000022C, "b", "#0x40000338"),
            (0x40000338, "ldr", "r6, [pc, #0x450]"),
            (0x40000340, "bl", "#0x4000081c"),
            (0x40000350, "ldr", "r5, [r6, #8]"),
            (0x40000354, "ldr", "r4, [pc, #0x438]"),
            (0x40000358, "lsl", "r7, r5, #9"),
            (0x4000035C, "cmp", "r4, r7"),
            (0x40000364, "ldr", "r3, [pc, #0x42c]"),
            (0x40000368, "ldr", "r2, [r3]"),
            (0x40000374, "ldr", "r3, [r3, #4]"),
            (0x40000378, "rsb", "r2, r3, #0"),
            (0x4000037C, "and", "r3, r2, r3"),
            (0x40000380, "cmp", "r3, #0x200"),
            (0x40000384, "movhs", "sb, #0"),
            (0x40000388, "movhs", "r6, sb"),
            (0x40000390, "ldr", "r6, [pc, #0x404]"),
            (0x40000394, "ldr", "sb, [pc, #0x404]"),
            (0x40000398, "mov", "r3, #0x200"),
            (0x4000039C, "sdiv", "r6, r6, r3"),
            (0x400003A0, "sdiv", "sb, sb, r3"),
            (0x400003A4, "cmp", "r6, sb"),
            (0x400003A8, "movhs", "r6, #0"),
            (0x400003B0, "ldr", "r1, [pc, #0x3ec]"),
            (0x400003B4, "ldr", "r3, [pc, #0x3ec]"),
            (0x400003B8, "ldr", "r2, [pc, #0x3ec]"),
            (0x400003BC, "add", "r3, r1, r3"),
            (0x400003C0, "rsb", "r3, r2, r3"),
            (0x400003C4, "ldr", "r1, [pc, #0x3e4]"),
            (0x400003C8, "ldr", "r2, [pc, #0x3e4]"),
            (0x400003D0, "rsb", "r2, r2, r1"),
            (0x400003D4, "add", "r2, r3, r2"),
            (0x400003D8, "mov", "r3, #0x200"),
            (0x400003DC, "sdiv", "r3, r2, r3"),
            (0x400003E0, "str", "r3, [sp, #0xc]"),
            (0x400003E4, "mov", "sl, #8"),
            (0x400003E8, "mov", "r4, #4"),
            (0x400003F4, "mov", "sl, #3"),
            (0x400003F8, "mov", "r4, #2"),
            (0x400003FC, "ldr", "r3, [pc, #0x394]"),
            (0x40000400, "subs", "r1, r4, #5"),
            (0x40000404, "ldr", "r0, [r3, r4, lsl #2]"),
            (0x40000408, "ldr", "r8, [r3, sl, lsl #2]"),
            (0x40000440, "mov", "r0, r8"),
            (0x40000444, "ldr", "r8, [sp, #0xc]"),
            (0x40000448, "mov", "r4, r3"),
            (0x4000045C, "cmp", "r0, #0xff"),
            (0x40000460, "movls", "r0, #0x100"),
            (0x40000464, "cmp", "r8, r5"),
            (0x40000468, "rsbhi", "r1, r0, r5"),
            (0x4000046C, "rsbls", "r1, r0, r8"),
            (0x40000470, "mov", "r3, #0"),
            (0x40000474, "lsl", "r0, r0, #9"),
            (0x40000478, "lsl", "r1, r1, #9"),
            (0x4000047C, "add", "r0, r0, #0x40000000"),
            (0x40000488, "ldrb", "ip, [r0, r3]"),
            (0x4000048C, "add", "r3, r3, #1"),
            (0x40000490, "add", "r2, r2, ip"),
            (0x40000494, "cmp", "r3, r1"),
            (0x40000498, "bne", "#0x40000488"),
            (0x4000049C, "add", "r7, r7, r2"),
            (0x400004A0, "mov", "r0, r5"),
            (0x400004A4, "rsb", "r3, r0, r8"),
            (0x40000534, "subs", "r2, r4, #5"),
            (0x40000538, "rsbs", "r3, r2, #0"),
            (0x4000053C, "adcs", "r3, r3, r2"),
            (0x4000054C, "bne", "#0x4000042c"),
            (0x40000550, "cmp", "r4, #0"),
            (0x40000554, "beq", "#0x40000574"),
            (0x40000558, "cmp", "r4, #2"),
            (0x4000055C, "beq", "#0x40000440"),
            (0x40000560, "cmp", "r4, #6"),
            (0x40000564, "beq", "#0x400003f4"),
            (0x40000568, "add", "r4, r4, #1"),
            (0x4000056C, "add", "sl, sl, #1"),
            (0x40000574, "ldr", "r3, [pc, #0x23c]"),
            (0x40000580, "ldr", "r3, [pc, #0x210]"),
            (0x40000584, "uxth", "r1, r7"),
            (0x40000588, "ldr", "r2, [r3]"),
            (0x4000058C, "add", "r2, r2, r2, lsl #2"),
            (0x40000590, "add", "r2, r2, #7"),
            (0x40000594, "ldr", "r2, [r3, r2, lsl #2]"),
            (0x40000598, "cmp", "r1, r2"),
            (0x4000059C, "beq", "#0x400005e8"),
            (0x40000848, "add", "r1, r1, #0x1fc"),
            (0x4000084C, "lsr", "r2, r2, #9"),
            (0x40000850, "add", "r1, r1, #3"),
            (0x40000858, "lsr", "r1, r1, #9"),
            (0x4000085C, "str", "r2, [r3, #8]"),
            (0x40000864, "str", "r0, [r3]"),
            (0x40000868, "str", "r1, [r3, #4]"),
            (0x4000086C, "str", "r2, [r3, #0xc]"),
        ]
        for va, mn, ops in pins:
            pin(va, mn, ops)
        # branch targets (manual imm24 math vs capstone)
        if branch_target(0x4000022C) != 0x40000338:
            raise CheckFail("0x4000022C branch target")
        if branch_target(0x40000340) != 0x4000081C:
            raise CheckFail("0x40000340 bl target")
        if branch_target(0x40000498) != 0x40000488:
            raise CheckFail("loop back-branch target")
        # literals
        pin_literal(0x40000338, 0x40000AD0)
        pin_literal(0x40000354, 0x00000BAC)
        pin_literal(0x40000364, 0x40000B00)
        pin_literal(0x40000390, 0x0098B3FF)
        pin_literal(0x40000394, 0x00ADA280)
        pin_literal(0x400003B0, 0x3F000674)
        pin_literal(0x400003B4, 0x00E37DFF)
        pin_literal(0x400003B8, 0x3F000000)
        pin_literal(0x400003C4, 0x3F00E000)
        pin_literal(0x400003C8, 0x3F00E000)
        pin_literal(0x40000574, 0x88888888)
        pin_literal(0x40000580, 0x40000B00)
        # AD4 literal arithmetic
        ad4_num = 0x3F000674 + 0x00E37DFF - 0x3F000000 + (0x3F00E000 - 0x3F00E000)
        if ad4_num // 0x200 != 0x71C2:
            raise CheckFail(f"AD4 literal arithmetic {ad4_num:#x}")
        return (f"{len(pins)} verifier instruction pins + 12 literal pins; "
                "0x4000022C b 0x40000338; range-1 clamp 0x4000045C/60; "
                "range-6 transition 0x40000440/44 (AD4=[sp+0xc]=0x71C2); "
                "uxth compare 0x40000584..598 vs table[count*5+7]=[0x40000B94]")

    r.check("entry_verifier_pins", c_entry_pins)

    def c_entry_ranges_check():
        m = model()
        # derive by the decoded loop endpoints (independent rewrite of the flow)
        w4, w5, w6 = W[4], W[5], W[6]
        w2, w3 = W[2], W[3]
        w8, w9, w10 = rows4[0][0], rows4[0][1], rows4[0][2]
        hlo, hhi = m["hole_sectors"]
        start1 = w4 if w4 > 0xFF else 0x100
        derived = [
            (start1, w8),        # r4=4,sl=8; clamp at 0x4000045C/60
            (hhi, w9),           # r4=5,sl=9 via sb
            (w5, hlo),           # r4=5 second range via fp/r6 (r6 reset)
            (w6, w10),           # r4=6,sl=10
            (w2, w3),            # r4=2,sl=3 (0x400003F4)
            (w3, m["ad4"]),      # r4=0 via 0x40000440/44
        ]
        if derived != ENTRY_SECTORS_EXPECTED:
            raise CheckFail(f"derived {[(hex(a),hex(b)) for a,b in derived]}")
        if [(s * 0x200, e * 0x200) for s, e in derived] != ENTRY_BYTES_EXPECTED:
            raise CheckFail("byte ranges mismatch")
        return ("six sector ranges [0x100,0x5CC) [0x56D1,0x5770) [0x49ED,0x4C59) "
                "[0x6AEB,0x6B32) [0x71BD,0x71BE) [0x71BE,0x71C2) -> bytes "
                "[0x20000,0xB9800) [0xADA200,0xAEE000) [0x93DA00,0x98B200) "
                "[0xD5D600,0xD66400) [0xE37A00,0xE37C00) [0xE37C00,0xE38400)")

    r.check("entry_six_ranges", c_entry_ranges_check)

    def c_stage9_model():
        m = model()
        b0 = m["bands"][0]
        for key in ("A", "B", "C", "D"):
            if b0[key][1] > b0[key][0]:
                raise CheckFail(f"stage-9 {key} nonempty {b0[key]}")
        in_file_partial = ranges_sum(app, [b0["A"], b0["B"], b0["C"]], sum16)
        entry_tot = ranges_sum(app, m["entry_bytes"], sum16)
        if in_file_partial != 0:
            raise CheckFail(f"stage-9 A/B/C partial {in_file_partial:#x} != 0")
        if entry_tot != W[37]:
            raise CheckFail(f"entry total {entry_tot:#x} != w37 {W[37]:#x}")
        if W[37] != 0x8E05:
            raise CheckFail(f"w37 {W[37]:#x}")
        return ("thrMboot stage-9 bands A/B/C/D all empty -> in-file partial 0x0000; "
                "stage-9 expected word w37=0x8E05 is the +0x200 entry verifier "
                "total over its six ranges = 0x8E05 (absolute, not a thrMboot band sum)")

    r.check("stage9_anchoring", c_stage9_model)

    def c_stock_sums():
        m = model()
        er = m["entry_bytes"]
        e_a = ranges_sum(app, er, sum16)
        e_b = ranges_sum(app, er, sum16_loop)
        if e_a != e_b:
            raise CheckFail(f"entry sum impls {e_a:#x}/{e_b:#x}")
        sums = [e_a]
        for k in range(1, 6):
            b = m["bands"][k]
            rr = [b["A"], b["B"], b["C"]] + ([b["hole"]] if k == 1 else [])
            sa = ranges_sum(app, rr, sum16)
            sb = ranges_sum(app, rr, sum16_loop)
            if sa != sb:
                raise CheckFail(f"stage {b['stage']} sum impls {sa:#x}/{sb:#x}")
            sums.append(sa)
        if sums != STOCK_WORDS:
            raise CheckFail(f"stock sums {[hex(x) for x in sums]} != {[hex(x) for x in STOCK_WORDS]}")
        return (f"both sum impls agree; [0x8E05,0xBDE6,0xCD8F,0xD350,0x9677,0xB757] "
                "== stock table w37..w42 exactly (stage 9 = entry total; "
                "stages 11/23/28/29/32 = chained A/B/C(+hole); D beyond file)")

    r.check("stock_six_stage_sums", c_stock_sums)

    def c_sitting2_sums():
        m = model()
        img = sitting2[APP_CONTAINER_OFF:APP_CONTAINER_END]
        if len(img) != APP_SIZE:
            raise CheckFail("sitting2 APP size")
        e_a = ranges_sum(img, m["entry_bytes"], sum16)
        e_b = ranges_sum(img, m["entry_bytes"], sum16_loop)
        if e_a != e_b:
            raise CheckFail("s2 entry impls")
        sums = [e_a]
        for k in range(1, 6):
            b = m["bands"][k]
            rr = [b["A"], b["B"], b["C"]] + ([b["hole"]] if k == 1 else [])
            sa = ranges_sum(img, rr, sum16)
            sb = ranges_sum(img, rr, sum16_loop)
            if sa != sb:
                raise CheckFail(f"s2 stage {b['stage']} impls")
            sums.append(sa)
        if sums != SITTING2_WORDS:
            raise CheckFail(f"s2 sums {[hex(x) for x in sums]} != {[hex(x) for x in SITTING2_WORDS]}")
        present = list(struct.unpack_from("<6I", img, 0xB94))
        if present != STOCK_WORDS:
            raise CheckFail(f"s2 present words {[hex(x) for x in present]} != stock words")
        bad = [i for i in range(6) if sums[i] != present[i]]
        if bad != [0, 3, 4]:
            raise CheckFail(f"s2 mismatch indices {bad} != [0,3,4]")
        return (f"both impls agree; recomputed [0xDA0E,0xBDE6,0xCD8F,0xD2E6,0x966B,0xB757]; "
                "present table words are stock [0x8E05,0xBDE6,0xCD8F,0xD350,0x9677,0xB757]; "
                "mismatches at stages 9/28/29")

    r.check("sitting2_six_stage_sums", c_sitting2_sums)

    def c_t468():
        m = model()
        fixed_exp = []
        chained_exp = []
        prefixes = []
        for k in range(1, 6):
            prev = rows4[k - 1]
            cur = rows4[k]
            a_start = prev[0]
            # fixed B/C starts always at w9/w10
            rr_fixed = [(a_start * 0x200, cur[0] * 0x200),
                        (W[9] * 0x200, cur[1] * 0x200),
                        (W[10] * 0x200, cur[2] * 0x200)]
            if k == 1:
                rr_fixed.append(m["hole_bytes"])
            fixed_exp.append(ranges_sum(app, rr_fixed, sum16))
            rr_chained = [(a_start * 0x200, cur[0] * 0x200),
                          (prev[1] * 0x200, cur[1] * 0x200),
                          (prev[2] * 0x200, cur[2] * 0x200)]
            if k == 1:
                rr_chained.append(m["hole_bytes"])
            chained_exp.append(ranges_sum(app, rr_chained, sum16))
            pref = (sum16(app, W[9] * 0x200, prev[1] * 0x200)
                    + sum16(app, W[10] * 0x200, prev[2] * 0x200)) & 0xFFFF
            prefixes.append(pref)
        want_fixed = [0xBDE6, 0x81C2, 0xBCCE, 0x8E2F, 0x10B1]
        want_pref = [0x0000, 0xB433, 0xE97E, 0xF7B8, 0x595A]
        want_diff = [0x0000, 0x4BCD, 0x1682, 0x0848, 0xA6A6]
        if fixed_exp != want_fixed:
            raise CheckFail(f"fixed sums {[hex(x) for x in fixed_exp]}")
        if prefixes != want_pref:
            raise CheckFail(f"prefixes {[hex(x) for x in prefixes]}")
        if chained_exp != STOCK_WORDS[1:]:
            raise CheckFail("chained mismatch")
        for i in range(5):
            if ((chained_exp[i] + prefixes[i]) & 0xFFFF) != fixed_exp[i]:
                raise CheckFail(f"fixed != chained+prefix at index {i}")
        diffs = [(STOCK_WORDS[k] - fixed_exp[k - 1]) & 0xFFFF for k in range(1, 6)]
        if diffs != want_diff:
            raise CheckFail(f"expected-fixed diffs {[hex(x) for x in diffs]}")
        if (0xD350 - 0xBCCE) != 0x1682 or (0xD350 - 0xBCCE) == 0x1282:
            raise CheckFail("0x1682 arithmetic")
        if ((0xBCCE + 0x1282) & 0xFFFF) == 0xD350:
            raise CheckFail("0x1282 typo would accidentally match")
        return ("T-468 fixed B/C starts -> [0xBDE6,0x81C2,0xBCCE,0x8E2F,0x10B1] "
                "(stages 11/23/28/29/32); double-counted prefixes "
                "[0x0,0xB433,0xE97E,0xF7B8,0x595A]; fixed=(chained+prefix) mod 2^16; "
                "expected-fixed [0x0,0x4BCD,0x1682,0x0848,0xA6A6]; "
                "0xD350-0xBCCE=0x1682, so T-468 §7 0x1282 is a typo")

    r.check("t468_fixed_start_correction", c_t468)

    # --- .bss accept tail ---------------------------------------------------
    def c_bss_pins():
        pins = [
            (0x40000684, "ldr", "r2, [pc, #0x10c]"),
            (0x40000688, "ldr", "r3, [r2, #0x1c]"),
            (0x4000068C, "ldr", "r2, [r2, #0x2c]"),
            (0x40000690, "add", "r2, r2, #0x3f"),
            (0x40000694, "bic", "r2, r2, #0x3f"),
            (0x40000698, "cmp", "r2, r3"),
            (0x4000069C, "bls", "#0x40000724"),
            (0x400006A0, "add", "r1, r2, #0x40000000"),
            (0x400006A4, "add", "r3, r3, #0x40000000"),
            (0x400006A8, "mov", "r2, #0"),
            (0x400006AC, "str", "r2, [r3], #0x10"),
            (0x400006B0, "cmp", "r3, r1"),
            (0x400006B4, "str", "r2, [r3, #-0xc]"),
            (0x400006B8, "str", "r2, [r3, #-8]"),
            (0x400006BC, "str", "r2, [r3, #-4]"),
            (0x400006C0, "bne", "#0x400006ac"),
        ]
        for va, mn, ops in pins:
            pin(va, mn, ops)
        slot, val = pin_literal(0x40000684, 0x40000B00)
        if slot != 0x40000798 or val != 0x40000B00:
            raise CheckFail(f"literal {slot:#x}={val:#x}")
        start_raw = W[7]
        end_raw = W[11]
        if (start_raw, end_raw) != (0xE37C00, 0xE68858):
            raise CheckFail(f"w7/w11 {start_raw:#x}/{end_raw:#x}")
        lo = BASE + start_raw
        hi = BASE + align64(end_raw)
        if (lo, hi) != (BSS_LO, BSS_HI):
            raise CheckFail(f"bounds {lo:#x}/{hi:#x}")
        return (f"{len(pins)} zero-loop instruction pins; [0x40000798]=0x40000B00; "
                "w7=0xE37C00 (start +0x1c), align64(w11=0xE68858)=0xE68880 "
                "(end +0x2c) -> .bss VA [0x40E37C00,0x40E68880)")

    r.check("bss_bounds_decode", c_bss_pins)

    def c_bss_coverage():
        lo, hi = BSS_LO, BSS_HI
        if (hi - lo) % 16 != 0:
            raise CheckFail("length not 16-aligned")
        # Simulate the loop exactly as decoded: str r2,[r3],#0x10 writes r3,
        # advances 16, then the three negative-offset stores write the other
        # three words even on the final iteration (cmp at 0x400006B0 precedes them).
        blocks = []
        r3, r1 = lo, hi
        if r1 <= r3:  # bls skip guard
            raise CheckFail("guard would skip for true bounds")
        while True:
            a = r3
            r3 += 16
            blocks.append((a, r3))
            if r3 == r1:
                break
            if len(blocks) > 100000:
                raise CheckFail("loop bound runaway")
        if blocks[0][0] != lo or blocks[-1][1] != hi:
            raise CheckFail("coverage ends")
        if any(blocks[i][1] != blocks[i + 1][0] for i in range(len(blocks) - 1)):
            raise CheckFail("coverage non-contiguous")
        if len(blocks) != (hi - lo) // 16:
            raise CheckFail("coverage block count")
        return (f"loop zeroes {len(blocks)} x 16 B = {len(blocks)*16} B contiguous "
                f"[{lo:#x},{hi:#x}); every byte covered exactly once (4 word stores/iter; "
                "final iteration stores the tail 12 B before the bne exit)")

    r.check("bss_zero_loop_coverage", c_bss_coverage)

    def bss_from_table_base(base_va):
        start_raw = u32(app, (base_va - BASE) + 0x1C)
        end_raw = u32(app, (base_va - BASE) + 0x2C)
        return BASE + start_raw, BASE + align64(end_raw)

    def c_bss_mutants():
        out = []
        for name, base_va, use_start, use_end in (
            ("both", TABLE_VA + 4, True, True),
            ("start_only", TABLE_VA + 4, True, False),
            ("end_only", TABLE_VA + 4, False, True),
        ):
            normal_lo, normal_hi = bss_from_table_base(TABLE_VA)
            mut_lo, mut_hi = bss_from_table_base(base_va)
            if not use_start:
                mut_lo = normal_lo
            if not use_end:
                mut_hi = normal_hi
            if (mut_lo, mut_hi) == (BSS_LO, BSS_HI):
                raise CheckFail(f"mutant {name} did not change bounds")
            skipped = mut_hi <= mut_lo
            if name == "both":
                want = (0x400005CC, 0x400006C0)
                if (mut_lo, mut_hi) != want:
                    raise CheckFail(f"both mutant bounds {mut_lo:#x}/{mut_hi:#x}")
            if name == "start_only":
                want = (0x400005CC, 0x40E68880)
                if (mut_lo, mut_hi) != want:
                    raise CheckFail(f"start_only mutant bounds {mut_lo:#x}/{mut_hi:#x}")
            if name == "end_only":
                want = (0x40E37C00, 0x400006C0)
                if (mut_lo, mut_hi) != want or not skipped:
                    raise CheckFail(f"end_only mutant bounds {mut_lo:#x}/{mut_hi:#x} skipped={skipped}")
            out.append(f"{name}->[{mut_lo:#x},{mut_hi:#x}){' (bls skip)' if skipped else ''}")
        return ("table-base +4 mutants: " + "; ".join(out) +
                " — all differ from true [0x40E37C00,0x40E68880)")

    r.check("bss_table_base_mutants", c_bss_mutants)

    # --- checksum1 / checksum2 ---------------------------------------------
    def c_checksum_values():
        c1s, c2s = sum16(app, 0, 0x40000), sum16(app, 0x40000, len(app))
        s2 = sitting2[APP_CONTAINER_OFF:APP_CONTAINER_END]
        c1c, c2c = sum16(s2, 0, 0x40000), sum16(s2, 0x40000, len(s2))
        if (c1s, c2s) != (0x3828, 0x3FA3):
            raise CheckFail(f"stock cksum {(c1s):#x}/{c2s:#x}")
        if (c1c, c2c) != (0x3829, 0x8B36):
            raise CheckFail(f"s2 cksum {c1c:#x}/{c2c:#x}")
        # independent loop impls (spot)
        if sum16_loop(app, 0, 0x40000) != c1s or sum16_loop(s2, 0x40000, len(s2)) != c2c:
            raise CheckFail("ck loop impl mismatch")
        # negative controls: 0x4000 and 0x8000 splits do NOT match
        for split in (0x4000, 0x8000):
            got = (sum16(app, 0, split), sum16(app, split, len(app)))
            if got == (0x3828, 0x3FA3):
                raise CheckFail(f"split {split:#x} accidentally matches stock")
        # the Sitting-2 V1 digit at 0x9A0 is +1 and moves cksum1 by +1 only
        if app[0x9A0] != 0x36 or s2[0x9A0] != 0x37:
            raise CheckFail("V1 digit")
        if ((c1c - c1s) & 0xFFFF) != 1:
            raise CheckFail("cksum1 delta")
        return (f"16-bit byte sums split at 0x40000: stock 0x{c1s:04x}/0x{c2s:04x}, "
                f"Sitting-2 0x{c1c:04x}/0x{c2c:04x}; split 0x4000/0x8000 negative "
                "controls differ; V1 0x9A0 0x36->0x37 moves cksum1 +1")

    r.check("checksum12_numeric", c_checksum_values)

    def c_ck_pins():
        pins = [
            (0x405EF5A0, "mov", "r0, #3"),
            (0x405EF5A4, "ldr", "r1, [sp, #0x20]"),
            (0x405EF5A8, "blx", "ip"),
            (0x405EF588, "ldr", "r2, [sp, #0x14]"),
            (0x405EF590, "str", "r2, [sp]"),
            (0x405EF598, "ldr", "r2, [sp, #0x18]"),
            (0x405EF59C, "mov", "r3, sl"),
            (0x405EF330, "ldr", "r2, [sp, #0x1c]"),
            (0x405EF334, "ldr", "r3, [sp, #0xc]"),
            (0x405EF338, "cmp", "r3, r2"),
            (0x405EF33C, "movhs", "r7, #0"),
            (0x405EF340, "bhs", "#0x405ef370"),
            (0x405EF344, "add", "r3, r6, r3"),
            (0x405EF348, "cmp", "r3, #0x8000"),
            (0x405EF34C, "ldrhs", "r3, [sp, #0xc]"),
            (0x405EF350, "movlo", "r7, r6"),
            (0x405EF354, "rsbhs", "r7, r3, r2"),
            (0x405EF358, "ldr", "r0, [sp, #0x10]"),
            (0x405EF35C, "mov", "r1, r7"),
            (0x405EF360, "ldr", "r3, [pc, #0x2b4]"),
            (0x405EF364, "blx", "r3"),
            (0x405EF368, "add", "sl, sl, r0"),
            (0x405EF370, "cmp", "r7, r6"),
            (0x405EF374, "bhs", "#0x405ef398"),
            (0x405EF378, "ldr", "r2, [sp, #0x10]"),
            (0x405EF37C, "ldr", "r3, [pc, #0x298]"),
            (0x405EF380, "add", "r0, r2, r7"),
            (0x405EF384, "rsb", "r1, r7, r6"),
            (0x405EF388, "blx", "r3"),
            (0x405EF38C, "ldr", "r3, [sp, #0x14]"),
            (0x405EF390, "add", "r3, r3, r0"),
            (0x405EF394, "str", "r3, [sp, #0x14]"),
            (0x405EF220, "movne", "r2, #0x4000"),
            (0x405EF224, "strne", "r2, [sp, #0x1c]"),
            (0x405EF230, "str", "r3, [sp, #0x1c]"),
            (0x405EF264, "lsl", "sl, sl, r0"),
            (0x405EF268, "str", "sl, [sp, #0x1c]"),
            (0x405EF3A8, "ldr", "ip, [r3, #0x60]"),
            (0x405EF3AC, "mov", "r0, #6"),
            (0x40057D40, "mov", "r3, #0"),
            (0x40057D4C, "ldrb", "ip, [r0, r3]"),
            (0x40057D50, "add", "r3, r3, #1"),
            (0x40057D54, "add", "r2, r2, ip"),
            (0x40057D58, "cmp", "r3, r1"),
            (0x40057D5C, "bne", "#0x40057d4c"),
            (0x40057D60, "uxth", "r0, r2"),
            (0x40057D64, "bx", "lr"),
            (0x40029E4C, "bl", "#0x40057d40"),
            (0x40029E50, "add", "r0, r0, r8"),
            (0x40029E54, "str", "r0, [r6]"),
            (0x4002A144, "add", "r1, fp, r1"),
            (0x4002A148, "add", "r3, fp, sb"),
            (0x4002A14C, "str", "r1, [r2]"),
            (0x4002A150, "str", "r3, [r2, #0x40]"),
            # hook+0xC stage compare and final whole-APP (+0x44) read
            (0x4002A174, "cmn", "r0, #1"),
            (0x4002A180, "bne", "#0x4002a1b4"),
            (0x4002A188, "ldr", "r3, [pc, #0x60]"),
            (0x4002A190, "movne", "r1, #0x24"),
            (0x4002A194, "moveq", "r1, #0x22"),
            (0x4002A198, "ldrb", "r2, [r3, r1, lsl #1]"),
            (0x4002A19C, "add", "r3, r3, r1, lsl #1"),
            (0x4002A1A0, "ldrb", "r3, [r3, #1]"),
            (0x4002A1A4, "orr", "r2, r2, r3, lsl #8"),
            (0x4002A1A8, "ldr", "r3, [pc, #0x44]"),
            (0x4002A1AC, "ldrh", "r1, [r3, #0x40]"),
            (0x4002A1B0, "b", "#0x4002a1c4"),
            (0x4002A1B4, "ldr", "r3, [pc, #0x38]"),
            (0x4002A1BC, "ldrh", "r1, [r3]"),
            (0x4002A1C0, "str", "r0, [r3]"),
            (0x4002A1C4, "cmp", "r1, r2"),
        ]
        for va, mn, ops in pins:
            pin(va, mn, ops)
        slot, val = pin_literal(0x405EF360, 0x40057D40)
        if slot != 0x405EF61C:
            raise CheckFail(f"helper literal slot {slot:#x}")
        pin_literal(0x405EF37C, 0x40057D40)
        pin_literal(0x4002A188, 0x40000C80)
        pin_literal(0x4002A1A8, 0x40000C00)
        # final-path read offset: r1=0x22 -> 0x22<<1 = 0x44 (r0&2==0 arm)
        if (0x22 << 1) != 0x44 or (0x24 << 1) != 0x48:
            raise CheckFail("final read offset math")
        # two helper call sites for sum1/sum2
        if pc_literal_va(0x405EF360) != 0x405EF61C or pc_literal_va(0x405EF37C) != 0x405EF61C:
            raise CheckFail("helper call literal targets")
        # Split value is [sp+0x1c], set from runtime storage mode (not a static
        # 0x40000 immediate); literal pointer 0x413e4684 is outside the APP slice.
        return (f"{len(pins)} instruction pins + 4 literal pins; helper 0x40057D40 "
                "(ldrb/add loop; 0x40057D60 uxth r0,r2; bx lr) pointer "
                "[0x405EF61C]=0x40057D40; checksum1 sl via 0x405EF368, checksum2 "
                "[sp+0x14] via 0x405EF394; split boundary = [sp+0x1c] (0x405EF330/334/338, "
                "set at 0x405EF220/224/230/264/268 from runtime storage mode; not a "
                "static 0x40000 constant — numerically pinned by the four ground-truth "
                "values); op-3 write r0=3 at 0x405EF5A0/blx ip 0x405EF5A8; consumer "
                "0x4002A174 final path reads 16-bit [0x40000C80+0x44] (r1=0x22<<1 when "
                "r0&2==0) and compares [0x40000C40] at 0x4002A1AC/1C4")

    r.check("checksum12_instruction_pins", c_ck_pins)

    def c_ck_op3_scope():
        # FW1Updater split selection (0x405EF204..0x405EF230) and the two
        # indirect op calls (op 6 at 0x405EF398/3BC; op 3 write at 0x405EF588/5AC).
        pins = [
            (0x405EF204, "cmp", "r3, #6"),
            (0x405EF208, "bhi", "#0x405ef22c"),
            (0x405EF220, "movne", "r2, #0x4000"),
            (0x405EF224, "strne", "r2, [sp, #0x1c]"),
            (0x405EF22C, "mov", "r3, #0"),
            (0x405EF230, "str", "r3, [sp, #0x1c]"),
            (0x405EF238, "ldr", "r3, [r6]"),
            (0x405EF240, "ldr", "r3, [r3, #0x60]"),
            (0x405EF244, "mov", "r0, #4"),
            (0x405EF248, "blx", "r3"),
            (0x405EF264, "lsl", "sl, sl, r0"),
            (0x405EF268, "str", "sl, [sp, #0x1c]"),
            (0x405EF398, "ldr", "r3, [pc, #0x270]"),
            (0x405EF3A0, "ldr", "r3, [r3]"),
            (0x405EF3A8, "ldr", "ip, [r3, #0x60]"),
            (0x405EF3AC, "mov", "r0, #6"),
            (0x405EF3BC, "blx", "ip"),
            (0x405EF588, "ldr", "r2, [sp, #0x14]"),
            (0x405EF594, "ldr", "ip, [r3, #0x60]"),
            (0x405EF598, "ldr", "r2, [sp, #0x18]"),
            (0x405EF59C, "mov", "r3, sl"),
            (0x405EF5A0, "mov", "r0, #3"),
            (0x405EF5A4, "ldr", "r1, [sp, #0x20]"),
            (0x405EF5A8, "blx", "ip"),
        ]
        for va, mn, ops in pins:
            pin(va, mn, ops)
        slot, val = pin_literal(0x405EF398, 0x413E4684)
        if slot != 0x405EF610:
            raise CheckFail(f"op-6/op-3 global literal slot {slot:#x}")
        if BASE <= val < BASE + APP_SIZE:
            raise CheckFail(f"0x413E4684 unexpectedly inside APP slice")
        # op-3 indirect target = [*(0x413E4684) + 0x60]: outside the APP slice,
        # resolved only at runtime; cannot be named statically from the slice.
        return ("FW1Updater split: mode r3=[r6+4] (cmp #6); r3&0x18 -> "
                "[sp+0x1c]=0x4000 (0x405EF220/224), r3&0x67 -> op-4 read pair "
                "(0x405EF238..268) sets [sp+0x1c]; fallthrough 0 (0x405EF230). "
                "op-6 call 0x405EF3AC..3BC passes [sp+0xc] and invokes "
                "ip=[*(0x405EF610=0x413E4684)+0x60] — literal 0x413E4684 lies "
                "OUTSIDE the APP slice, so the op-3 write target at "
                "0x405EF5A0/5A8 (mov r0,#3) is an out-of-slice runtime ops-table "
                "pointer and is NOT statically resolvable; only the op-3 call "
                "arguments (r0=3, r1=[sp+0x20], r2=[sp+0x18], r3=sl (cksum1 "
                "accumulator), stack arg [sp]=[sp+0x14] (cksum2 accumulator)) "
                "are decoded (AAPCS r0-r3 + stacked 5th arg; str r2,[sp] at "
                "0x405EF590 precedes the call)")

    r.check("checksum12_op3_dispatch_scope", c_ck_op3_scope)

    # --- flash_gate cross-check --------------------------------------------
    def run_cmd(args, timeout=180):
        return subprocess.run(args, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout)

    def c_fg_tests():
        res = run_cmd([sys.executable, str(ROOT / "tests/test_flash_gate.py")])
        out = res.stdout + res.stderr
        if res.returncode != 0:
            raise CheckFail(f"tests/test_flash_gate.py exit {res.returncode}: {out[-300:]}")
        m = re.search(r"Ran (\d+) tests?", out)
        if not m or "\nOK" not in out:
            raise CheckFail(f"unexpected unittest summary: {out[-200:]}")
        return f"exit 0; Ran {m.group(1)} tests ... OK"

    r.check("flash_gate_tests", c_fg_tests)

    def c_fg_stock():
        res = run_cmd([sys.executable, str(ROOT / "scripts/images/flash_gate.py"),
                       "firmware/original/2.00/FPUPDATE.DAT"])
        out = res.stdout
        if res.returncode != 0:
            raise CheckFail(f"exit {res.returncode}")
        for needle in ("VERDICT: PASS", "+0x42 0x3828", "+0x44 0x3fa3"):
            if needle not in out:
                raise CheckFail(f"missing {needle!r}")
        return ("exit 0 VERDICT: PASS; +0x42 0x3828; +0x44 0x3fa3; "
                "six stage sums PASS")

    r.check("flash_gate_cli_stock", c_fg_stock)

    def c_fg_c1():
        res = run_cmd([sys.executable, str(ROOT / "scripts/images/flash_gate.py"),
                       "build/images/t461-c1-lever-fix-signed.dat"])
        out = res.stdout
        if res.returncode != 1:
            raise CheckFail(f"exit {res.returncode}")
        for needle in ("VERDICT: FAIL", "+0x42 0x3829", "+0x44 0x8b36",
                       "FAIL          boot checksum, stage 9",
                       "FAIL          boot checksum, stage 28",
                       "FAIL          boot checksum, stage 29",
                       "FAIL          memory overwritten at startup"):
            if needle not in out:
                raise CheckFail(f"missing {needle!r}")
        return ("exit 1 VERDICT: FAIL; +0x42 0x3829; +0x44 0x8b36; fails stage 9 "
                "(sum 0xda0e vs 0x8e05), stage 28 (0xd2e6 vs 0xd350), stage 29 "
                "(0x966b vs 0x9677) and memory overwritten at startup (.bss)")

    r.check("flash_gate_cli_sitting2", c_fg_c1)

    def c_fg_agree():
        spec = importlib.util.spec_from_file_location(
            "t476_flash_gate_ref", ROOT / "scripts/images/flash_gate.py")
        g = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(g)
        m = model()
        stock_app = stock[APP_CONTAINER_OFF:APP_CONTAINER_END]
        s2_app = sitting2[APP_CONTAINER_OFF:APP_CONTAINER_END]
        ours_stock = [list(map(tuple, st)) for st in m["stage_ranges_sectors"]]
        fg_stock = g.stage_ranges(stock_app)
        fg_s2 = g.stage_ranges(s2_app)
        if ours_stock != fg_stock or ours_stock != fg_s2:
            raise CheckFail("stage_ranges mismatch")
        our_stock_sums = [ranges_sum(stock_app, m["entry_bytes"], sum16)] + [
            ranges_sum(stock_app, [m["bands"][k][j] for j in ("A", "B", "C")]
                       + ([m["bands"][k]["hole"]] if k == 1 else []), sum16)
            for k in range(1, 6)]
        our_s2_sums = [ranges_sum(s2_app, m["entry_bytes"], sum16)] + [
            ranges_sum(s2_app, [m["bands"][k][j] for j in ("A", "B", "C")]
                       + ([m["bands"][k]["hole"]] if k == 1 else []), sum16)
            for k in range(1, 6)]
        if g.stage_sums(stock_app, fg_stock) != our_stock_sums:
            raise CheckFail("stock stage_sums mismatch")
        if g.stage_sums(s2_app, fg_s2) != our_s2_sums:
            raise CheckFail("s2 stage_sums mismatch")
        return ("exact agreement on all 6 stages for stock & Sitting-2: ranges "
                f"{[len(st) for st in fg_stock]}; sums stock=[0x8E05,0xBDE6,0xCD8F,0xD350,0x9677,0xB757], "
                "s2=[0xDA0E,0xBDE6,0xCD8F,0xD2E6,0x966B,0xB757]")

    r.check("flash_gate_model_agreement", c_fg_agree)

    # --- mutants on our model ----------------------------------------------
    def expected_at(off):
        return list(struct.unpack_from("<6I", app, off))

    def c_mut_exp_minus4():
        sums = STOCK_WORDS
        shifted = expected_at(0xB94 - 4)
        if shifted == sums or any(a == b for a, b in zip(sums, shifted)):
            raise CheckFail(f"not all differ: {shifted}")
        if len([1 for a, b in zip(sums, shifted) if a != b]) != 6:
            raise CheckFail("not 6 mismatches")
        return f"expected read at 0xB90 -> {[hex(x) for x in shifted]} (all 6 differ)"

    r.check("mutant_expected_base_minus4", c_mut_exp_minus4)

    def c_mut_exp_plus4():
        sums = STOCK_WORDS
        shifted = expected_at(0xB94 + 4)
        if any(a == b for a, b in zip(sums, shifted)):
            raise CheckFail(f"not all differ: {shifted}")
        if len([1 for a, b in zip(sums, shifted) if a != b]) != 6:
            raise CheckFail("not 6 mismatches")
        return f"expected read at 0xB98 -> {[hex(x) for x in shifted]} (all 6 differ)"

    r.check("mutant_expected_base_plus4", c_mut_exp_plus4)

    def c_mut_stage28_addr():
        # stage 28 word is at 0xB94 + 4*3 = 0xBA0; shifted +4 -> 0xBA4
        val_shifted = u32(app, 0xBA4)
        val_true = u32(app, 0xBA0)
        if (val_true, val_shifted) != (0xD350, 0x9677):
            raise CheckFail(f"0xBA0={val_true:#x} 0xBA4={val_shifted:#x}")
        if STOCK_WORDS[3] == val_shifted:
            raise CheckFail("stage 28 mutated word equals true")
        return ("stage-28 word address 0x40000BA0 (+4) reads 0x40000BA4=0x9677 "
                "vs true 0xD350; sum=0xD350 != 0x9677 -> fails")

    r.check("mutant_stage28_expected_addr_plus4", c_mut_stage28_addr)

    def c_mut_hole_start():
        m = model()
        b = m["bands"][1]
        base = [b["A"], b["B"], b["C"]]
        res = {}
        for delta in (-1, 1):
            h = ((0x4C59 + delta) * 0x200, 0x56D1 * 0x200)
            s = ranges_sum(app, base + [h], sum16)
            if s == STOCK_WORDS[1]:
                raise CheckFail(f"start{delta:+d} did not change sum ({s:#x})")
            res[f"start{delta:+d}"] = s
        return (f"stage-11 hole start 0x4C59-1 -> 0x{res['start-1']:04x}, "
                f"+1 -> 0x{res['start+1']:04x} (both != 0xBDE6)")

    r.check("mutant_hole_start_boundary", c_mut_hole_start)

    def c_mut_hole_end_plus():
        m = model()
        b = m["bands"][1]
        base = [b["A"], b["B"], b["C"]]
        h = (0x4C59 * 0x200, 0x56D2 * 0x200)
        s = ranges_sum(app, base + [h], sum16)
        if s == STOCK_WORDS[1] or s != 0x527B:
            raise CheckFail(f"end+1 sum {s:#x}")
        return f"stage-11 hole end 0x56D1+1 (0x56D2) -> 0x{s:04x} != 0xBDE6"

    r.check("mutant_hole_end_plus1", c_mut_hole_end_plus)

    def c_mut_hole_end_probe():
        m = model()
        b = m["bands"][1]
        base = [b["A"], b["B"], b["C"]]
        s_end_minus = ranges_sum(app, base + [(0x4C59 * 0x200, 0x56D0 * 0x200)], sum16)
        s_untrunc = ranges_sum(app, base + [(0x4C59 * 0x200, 0xADA280)], sum16)
        seg512 = app[0xADA000:0xADA200]
        seg80 = app[0xADA200:0xADA280]
        if s_end_minus != STOCK_WORDS[1] or s_untrunc != STOCK_WORDS[1]:
            raise CheckFail(f"null probe unexpected: {s_end_minus:#x}/{s_untrunc:#x}")
        if any(seg512) or any(seg80):
            raise CheckFail("expected all-zero padding bytes")
        # tiling gate catches both
        pieces_base = list(m["entry_bytes"])
        for k, bb in enumerate(m["bands"]):
            for key in ("A", "B", "C"):
                s, e = bb[key]
                if e > s:
                    pieces_base.append((s, e))
        p_end_minus = pieces_base + [(0x98B200, 0xADA000)]
        p_untrunc = pieces_base + [(0x98B200, 0xADA280)]
        if tiles_ok(p_end_minus) or tiles_ok(p_untrunc):
            raise CheckFail("tiling did not reject hole boundary mutants")
        return ("hole end-1 (0x56D0) and untruncated 0xADA280 give the SAME 16-bit "
                "sum 0xBDE6 because [0xADA000,0xADA200) and [0xADA200,0xADA280) are all "
                "zero (0x200/0x80 B) — sum-insensitive; both are rejected by the "
                "tiling check (gap 0x200 B / overlap 0x80 B); 0x56D1 byte end 0xADA200 "
                "rests on the sdiv decode, not on the checksum")

    r.check("mutant_hole_end_minus1_and_untruncated_probe", c_mut_hole_end_probe)

    def c_mut_a_start():
        m = model()
        b = m["bands"][1]
        h = m["hole_bytes"]
        s_byte = ranges_sum(app, [(b["A"][0] + 1, b["A"][1]), b["B"], b["C"], h], sum16)
        s_sec = ranges_sum(app, [(b["A"][0] + 0x200, b["A"][1]), b["B"], b["C"], h], sum16)
        if s_byte != 0xBDB2 or s_sec != 0xEA7F:
            raise CheckFail(f"a-start mutants {s_byte:#x}/{s_sec:#x}")
        if s_byte == STOCK_WORDS[1] or s_sec == STOCK_WORDS[1]:
            raise CheckFail("a-start mutant did not bite")
        return (f"stage-11 A start +1 byte (0xB9801) -> 0x{s_byte:04x}; "
                f"+1 sector (0xB9A00) -> 0x{s_sec:04x}; both != 0xBDE6")

    r.check("mutant_stage11_a_start", c_mut_a_start)

    def c_mut_bc_start():
        m = model()
        # stage 23 (k=2): A row1[0] -> row2[0], B row1[1] -> row2[1], C row1[2] -> row2[2]
        b = m["bands"][2]
        A, B, C = b["A"], b["B"], b["C"]
        if b["stage"] != 23 or STOCK_WORDS[2] != 0xCD8F:
            raise CheckFail("stage-23 band/word mismatch")
        res = {
            "B+1b": ranges_sum(app, [A, (B[0] + 1, B[1]), C], sum16),
            "B+sec": ranges_sum(app, [A, (B[0] + 0x200, B[1]), C], sum16),
            "C+1b": ranges_sum(app, [A, B, (C[0] + 1, C[1])], sum16),
            "C+sec": ranges_sum(app, [A, B, (C[0] + 0x200, C[1])], sum16),
        }
        want = {"B+1b": 0xCD22, "B+sec": 0x244A, "C+1b": 0xCD5F, "C+sec": 0xBF1F}
        if res != want:
            raise CheckFail(f"stage-23 B/C start shifts {res}")
        if any(v == 0xCD8F for v in res.values()):
            raise CheckFail("stage-23 B/C shift did not bite")
        # stage 28 (k=3) C+1 byte is zero-masked (probe), C+1 sector bites
        b3 = m["bands"][3]
        A3, B3, C3 = b3["A"], b3["B"], b3["C"]
        if b3["stage"] != 28 or STOCK_WORDS[3] != 0xD350:
            raise CheckFail("stage-28 band/word mismatch")
        c_byte_null = ranges_sum(app, [A3, B3, (C3[0] + 1, C3[1])], sum16)
        c_sec = ranges_sum(app, [A3, B3, (C3[0] + 0x200, C3[1])], sum16)
        b_byte = ranges_sum(app, [A3, (B3[0] + 1, B3[1]), C3], sum16)
        if c_byte_null != 0xD350 or c_sec != 0x968A or b_byte != 0xD32B:
            raise CheckFail(f"stage-28 probe {c_byte_null:#x}/{c_sec:#x}/{b_byte:#x}")
        if app[C3[0]] != 0:
            raise CheckFail("stage-28 C start byte is not zero")
        return ("stage-23 B/C start +1 byte/+1 sector -> "
                f"B[0x{res['B+1b']:04x},0x{res['B+sec']:04x}] "
                f"C[0x{res['C+1b']:04x},0x{res['C+sec']:04x}] (all != 0xCD8F); "
                "stage-28 C-start +1 byte is zero-masked (0xD350, single 0x00 "
                "byte at 0x6BD6*0x200) but +1 sector -> 0x968A and B+1 byte "
                "-> 0xD32B; sector-granularity shifts all bite")

    r.check("mutant_bc_start_boundary", c_mut_bc_start)

    def c_mut_entry_narrow():
        m = model()
        s2 = sitting2[APP_CONTAINER_OFF:APP_CONTAINER_END]
        ent = m["entry_bytes"]
        narrow = ent[:-1] + [(0xE37C00, 0xE38274)]
        s_stock_n = ranges_sum(app, narrow, sum16)
        s_s2_n = ranges_sum(s2, narrow, sum16)
        if s_stock_n != 0x8E05:
            raise CheckFail(f"stock narrow {s_stock_n:#x}")
        if s_s2_n != 0x8E05 or s_s2_n == 0xDA0E:
            raise CheckFail(f"s2 narrow {s_s2_n:#x}")
        if app[0xE37C00:0xE38274] != s2[0xE37C00:0xE38274]:
            raise CheckFail("bytes below 0xE38274 differ")
        full_delta = (ranges_sum(s2, ent, sum16) - ranges_sum(app, ent, sum16)) & 0xFFFF
        if full_delta != 0x4C09:
            raise CheckFail(f"full delta {full_delta:#x}")
        cave_delta = (sum16(s2, 0xE38274, 0xE38400) - sum16(app, 0xE38274, 0xE38400)) & 0xFFFF
        if cave_delta != 0x4C09:
            raise CheckFail(f"cave delta {cave_delta:#x}")
        return ("entry range-6 end narrowed 0xE38400->0xE38274: stock 0x8E05; "
                "Sitting-2 narrowed 0x8E05 (matches stock expected 0x8E05) vs correct "
                "Sitting-2 0xDA0E — blind to the +0x4C09 delta from bytes "
                "[0xE38274,0xE38400) (cave [0xE38274,0xE38348)); bytes "
                "[0xE37C00,0xE38274) identical stock vs Sitting-2")

    r.check("mutant_entry_range6_narrow_sitting2_blind", c_mut_entry_narrow)

    def c_mut_entry_start():
        m = model()
        ent = m["entry_bytes"]
        mut = [(0x101 * 0x200, 0x5CC * 0x200)] + ent[1:]
        s = ranges_sum(app, mut, sum16)
        if s != 0xDA90 or s == 0x8E05:
            raise CheckFail(f"range1 start 0x101 sum {s:#x}")
        return f"entry range-1 start sector 0x100->0x101: stock entry total 0x{s:04x} != 0x8E05"

    r.check("mutant_entry_range1_start_101", c_mut_entry_start)

    print(f"\nSUMMARY: {r.passed} PASS, {r.failed} FAIL")
    if r.failed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
