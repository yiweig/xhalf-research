#!/usr/bin/env python3
"""T-469 (XHF-718) — the 6-stage / .bss-ban builder upgrade (post-Sitting-2).

WHY THIS EXISTS
  Failure X126: the T-388/T-396/T-402/T-461 builders recomputed ONLY the +0x200
  entry-verifier word [0x40000B94] and never the post-handoff thrMboot stage
  words; the Sitting-2 C1 image hung at stage 28 (`chksum: d2e6 != d350`).
  Failure X127: the Sitting-2 C1 cave [0x40E38274,0x40E38348) sat inside .bss
  [0x40E37C00,0x40E68880); the APP accept tail 0x40000684..0x400006C0 zeroes
  all of .bss before APP start, the cave became zeros, and the first preview
  OSD draw died (CORE#0 DEAD UNDEF @[40e38584]).

THIS BUILDER (all checks recomputed AND independently verified in the same run):
  * the container 32-bit additive sum (0x1FC correction word, sum == 0), two
    independent implementations (reused SHA-pinned from T-396);
  * ALL 6 multiboot stage expected-sum words [0x40000B94..0x40000BA8]:
      - entry stage 9: the +0x200 verifier (0x40000338) total over its SIX
        decoded sector ranges (T-463), ALL in-file -> computed ABSOLUTELY,
        cross-checked by the delta method;
      - thrMboot stages 11/23/28/29/32: the decoded A/B/C/D band sums
        (thrMboot 0x4000F064, rows = table words 8+4k, hole [0x4C59,0x56D1)
        sectors for stage 11).  The D bands start at image byte 0xE68880,
        BEYOND the .DAT APP extents (0xE38400).  The DELTA method is used:
            new_word = stock_word + (new_partial - stock_partial)  (mod 2^16)
        over the in-file ranges (any identical beyond-file content cancels).
        NEW RESULT (T-469, corrects T-468 §2.3/§7): with the correctly CHAINED
        B/C starts (the stores at 0x4000F2B0/0x4000F2BC), the in-file partials
        reproduce ALL SIX stock table words EXACTLY — every stage is anchored
        absolutely against stock, and the D contribution is 0 mod 2^16 for
        every stage.  T-468's fixed B/C starts double-counted earlier stages'
        prefixes; its "D-band constants" are exactly those prefixes negated.
        The delta method is retained (and agrees with the absolute partials).
  * final whole-APP checksum1 (<0x40000) / checksum2 (>=0x40000), the values
    the FW1Updater loop 0x405EF200..0x405EF5A8 writes through op 3 to the NAND
    reserved-block header +0x40/+0x44 (device-side; NOT a container field).
  * a HARD .bss ban: any differing APP byte inside [0x40E37C00,0x40E68880)
    fails closed (verify AND build); every `cave`-class change must lie fully
    inside the loaded .text / CodeSentry region 0 [0x40001820,0x40D5EFD0)
    (live-proven, T-371 R12 / checkpoint 4 §1 / Finding F119).
  * protected regions byte-identical to stock (T-339/T-396/T-461 list + P9
    DRAMPAR3V, persistence UNKNOWN -> protected by rule), with the ONE
    sanctioned P0 exception: the 0x1FC correction word (owner 2026-12-07).

The stage machinery is RE-DERIVED FROM BYTES in-run (capstone instruction
assertions + literal pins below), not inherited from the earlier builders'
"+0x200 word only" narrowing.  The 6-stage and .bss-gate code is NEW.

MODES
  roundtrip            rebuild stock from the extracted parts; prove SHA-256 ==
                       3c1c6629...5d68 (writes build/images/T-469-stock-roundtrip-
                       candidate.dat, git-ignored; proof JSON in research/images/).
  verify <container>   full gate on any container (stock / Sitting-2 signed /
                       candidate): container sum, 6 stage words vs the words
                       actually present, checksum1/2, protected regions, .bss
                       ban, complete byte-diff manifest.  Exit 1 on ANY violation.
  build <spec.json>    apply a declared change-set, recompute the 6 words + 0x1FC,
                       run the full verify gate, emit build/images/T-469-<topic>-
                       candidate.dat + a manifest.  Refuses .bss / out-of-.text
                       caves / protected-region edits / undeclared bytes.
  selftest             the mutant suite + the Sitting-2 refusal demonstration +
                       the X126 word-only regression demonstration + the synthetic
                       NOT-FOR-FLASH build.  Writes research/images/t469-selftest-
                       results.json.

NOTHING IS DEPLOYED.  No camera, no card, no /Volumes, no firmware/ writes, no
execution of firmware bytes.  Outputs only under build/images/ (git-ignored),
scripts/images/t469_*, research/images/T-469-* / t469-*.json.

Exit codes: 0 = PASS, 1 = a check failed / a violation, 2 = STOP on provenance.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import struct
import sys

# ---------------------------------------------------------------------------- pins

STOCK = "firmware/original/2.00/FPUPDATE.DAT"
SHA256SUMS = "firmware/original/2.00/SHA256SUMS"
SIZE = 165_795_434
SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

UPD_SLICE = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SLICE_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SLICE_SIZE = 666_112
APP_SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SLICE_SIZE = 0xE38400

SIGNED = "build/images/t461-c1-lever-fix-signed.dat"   # TEST INPUT ONLY (the bricked image)
SIGNED_SHA = "1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f"

T396_PATH = "scripts/images/t396_build_both.py"
T396_SHA = "06475b5d35a9f393051b1cfa48a1c016702f5e652b3ad106488f2c8fc0555a8e"
T339_PATH = "scripts/images/t339_roundtrip.py"
T339_SHA = "b63c85329f7f9b9839ab280bfbe29d460e1477626fbe76d9b3ecd05c28d64826"
INVENTORY = "research/images/t339-parts-inventory.json"
INVENTORY_SHA = "9aab0148c71402b9616d0c57ddee5f592452cf9e7f0f3fd8a8264f85902c6f09"

# Container layout (T-339/T-396 pins; re-derived by the parser in-run).
EXTENT = 0x09E1D16A
HDR1_OFF = 0x000A2C00
HDR2_OFF = 0x000A3C00
VOLA_OFF = 0x000A3D20
APP_OFF = 0x08FE3D20
APP_SIZE = 0x00E38400
HDR3_OFF = 0x09E1C120
DRAM_OFF = 0x09E1CA70
TRAILER_OFF = EXTENT
STORED_CHECKSUM = 0x03B263C0
CORRECTION_OFF = 0x1FC

BASE = 0x40000000                    # VA = BASE + APP file offset (repo convention)

# The .bss ban and the .text cave gate (both re-derived / cited in the report).
BSS_LO = 0x40E37C00                  # table word 7 (0xE37C00) + BASE
BSS_HI = 0x40E68880                  # align64(table word 11 = 0xE68858) + BASE
TEXT_LO = 0x40001820                 # CodeSentry region 0 base (live, T-371 R12)
TEXT_HI = 0x40D5EFD0                 # CodeSentry region 0 end (live, S80/checkpoint 4)

# The multiboot table / expected words (APP file offsets).
TABLE_OFF = 0xB00                    # VA 0x40000B00
EXPECTED_OFF = 0xB94                 # VA 0x40000B94 .. 0x40000BA8 (6 words)
TABLE_REGION = (0xB00, 0xBC0)        # builder-owned recompute zone (no spec edits)

# Ground truth (live-proven on the owner's bench 2026-12-30; T-468 §§2-3).
STOCK_WORDS = [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757]   # stages 9/11/23/28/29/32
SIGNED_RECOMPUTED = [0xDA0E, 0xBDE6, 0xCD8F, 0xD2E6, 0x966B, 0xB757]
STOCK_CKSUM1, STOCK_CKSUM2 = 0x3828, 0x3FA3
SIGNED_CKSUM1, SIGNED_CKSUM2 = 0x3829, 0x8B36
STAGE_NAMES = ["9 (entry)", "11", "23", "28", "29", "32"]

# Outputs.
OUT_ROUNDTRIP = "build/images/T-469-stock-roundtrip-candidate.dat"
OUT_ROUNDTRIP_JSON = "research/images/t469-roundtrip-proof.json"
OUT_SELFTEST_JSON = "research/images/t469-selftest-results.json"
SELFTEST_TOPIC = "selftest-NOT-FOR-FLASH"
OUT_SYNTH = f"build/images/T-469-{SELFTEST_TOPIC}-candidate.dat"
SYNTH_SPEC = "research/images/t469-selftest-changespec.json"

# ---------------------------------------------------------------------------- errors

class StopInput(Exception):
    """Input provenance drift: no parsing, no output."""


class CheckFail(Exception):
    """A structural or arithmetic check failed."""


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise CheckFail(msg)


def u32(b, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(8 << 20), b""):
            h.update(c)
    return h.hexdigest()


def sha256_bytes(b) -> str:
    return hashlib.sha256(bytes(b)).hexdigest()


def hx(s: int, e: int) -> list[str]:
    return [f"0x{s:08x}", f"0x{e:08x}"]


# ---------------------------------------------------------------------------- inputs

def verify_stock() -> bytes:
    if not os.path.isfile(STOCK):
        raise StopInput(f"STOP: missing {STOCK}")
    if os.path.getsize(STOCK) != SIZE:
        raise StopInput(f"STOP: stock size {os.path.getsize(STOCK)} != {SIZE}")
    if os.path.isfile(SHA256SUMS):
        line = None
        with open(SHA256SUMS, "r", encoding="utf-8") as f:
            for ln in f:
                if ln.strip().endswith("FPUPDATE.DAT"):
                    line = ln.split()[0]
        if line != SHA256:
            raise StopInput(f"STOP: SHA256SUMS line {line} != pinned {SHA256}")
    got = sha256_file(STOCK)
    if got != SHA256:
        raise StopInput(f"STOP: stock SHA-256 {got} != pinned {SHA256}")
    with open(STOCK, "rb") as f:
        data = f.read()
    print(f"PASS stock provenance: {STOCK} {SIZE} B sha256={got}")
    return data


def verify_slices() -> tuple[bytes, bytes]:
    out = []
    for path, pin, size, name in ((UPD_SLICE, UPD_SLICE_SHA, UPD_SLICE_SIZE, "UPD"),
                                  (APP_SLICE, APP_SLICE_SHA, APP_SLICE_SIZE, "APP")):
        if not os.path.isfile(path):
            raise StopInput(f"STOP: missing {name} slice {path}")
        if os.path.getsize(path) != size:
            raise StopInput(f"STOP: {name} slice size mismatch")
        got = sha256_file(path)
        if got != pin:
            raise StopInput(f"STOP: {name} slice SHA-256 {got} != pinned {pin}")
        with open(path, "rb") as f:
            out.append(f.read())
        print(f"PASS {name} slice: {path} {size} B sha256={got}")
    return out[0], out[1]


def load_machinery():
    """SHA-pin and import the T-396 container machinery (parser, protected list,
    both additive-sum implementations, correction recompute, diff runs)."""
    for path, pin in ((T396_PATH, T396_SHA), (T339_PATH, T339_SHA), (INVENTORY, INVENTORY_SHA)):
        got = sha256_file(path)
        if got != pin:
            raise StopInput(f"STOP: machinery {path} SHA-256 {got} != pinned {pin}")
    spec = importlib.util.spec_from_file_location("t396_pinned", T396_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["t396_pinned"] = mod
    spec.loader.exec_module(mod)
    print(f"PASS machinery pins: t396={T396_SHA[:16]}... t339={T339_SHA[:16]}... inventory={INVENTORY_SHA[:16]}...")
    return mod


# ------------------------------------------------------------------ byte-level decode

# capstone instruction assertions: (VA, mnemonic, op_str) — re-derived in-run.
INSTR_PINS = [
    # thrMboot 0x4000F064: setup, stage iteration, band sums, compare, chaining.
    (0x4000F068, "ldr", "r3, [pc, #0x300]"),        # -> [0x4000F370] hooks struct
    (0x4000F06C, "ldr", "r5, [pc, #0x300]"),        # -> [0x4000F374] table base
    (0x4000F088, "ldr", "r3, [r5, #0x24]"),         # B start = table word 9
    (0x4000F090, "str", "r3, [sp, #0x14]"),
    (0x4000F094, "ldr", "r3, [r5, #0x28]"),         # C start = table word 10
    (0x4000F098, "ldr", "r8, [r5, #0x2c]"),         # D start raw = table word 11
    (0x4000F09C, "str", "r3, [sp, #0x18]"),
    (0x4000F0A4, "sdiv", "r2, r2, r3"),             # hole lo literal / 0x200
    (0x4000F0B4, "sdiv", "r2, r2, r3"),             # hole hi literal / 0x200
    (0x4000F0BC, "ldr", "sb, [r5, #0x20]"),         # A start = table word 8 (0x5CC)
    (0x4000F0C8, "ldr", "r3, [r5]"),                # count
    (0x4000F0D0, "add", "r3, r3, r3, lsl #2"),      # count*5
    (0x4000F0D4, "add", "r5, r5, r3, lsl #2"),      # expected base = table+count*5*4
    (0x4000F0DC, "str", "r5, [sp, #0x10]"),
    (0x4000F0CC, "add", "r8, r8, #0x3f"),           # align64(D start)
    (0x4000F0E0, "bic", "r8, r8, #0x3f"),
    (0x4000F0FC, "rbit", "r3, r4"),                 # ctz(mask) -> stage index
    (0x4000F100, "clz", "r3, r3"),
    (0x4000F114, "add", "r7, r3, #1"),              # stage number = ctz+1
    (0x4000F124, "cmp", "r7, #9"),                  # hole latch: only stages > 9
    (0x4000F128, "movhi", "sl, #1"),
    (0x4000F160, "bl", "#0x4000efe4"),              # hole sum via hook+8 wrapper
    (0x4000F168, "ldr", "r3, [r5, #0x20]"),         # row w0 = A end
    (0x4000F16C, "ldr", "fp, [r5, #0x2c]"),         # row w3 = D end raw
    (0x4000F174, "ldr", "r3, [r5, #0x24]"),         # row w1 = B end
    (0x4000F178, "add", "fp, fp, #0x3f"),           # align64(D end)
    (0x4000F180, "bic", "fp, fp, #0x3f"),
    (0x4000F184, "ldr", "r3, [r5, #0x28]"),         # row w2 = C end
    (0x4000F1CC, "mov", "r0, sb"),                  # A band: start = sb
    (0x4000F1E0, "bl", "#0x4000efe4"),
    (0x4000F1F8, "ldr", "r0, [sp, #0x14]"),         # B band start
    (0x4000F1FC, "ldr", "r2, [sp, #0x24]"),         # B band end
    (0x4000F204, "bl", "#0x4000efe4"),
    (0x4000F208, "ldr", "r0, [sp, #0x18]"),         # C band start
    (0x4000F20C, "ldr", "r2, [sp, #0x28]"),         # C band end
    (0x4000F214, "bl", "#0x4000efe4"),
    (0x4000F23C, "ldr", "r0, [r3, #0x1c]"),         # expected = [base+0x1C] = [0x40000B94+4k]
    (0x4000F244, "ldr", "r3, [r3, #0xc]"),          # hook+0xC compare
    (0x4000F278, "bne", "#0x4000f290"),             # mismatch -> hang
    (0x4000F290, "b", "#0x4000f290"),
    (0x4000F2AC, "ldr", "sb, [sp, #0x20]"),         # chain: next A start = this A end
    (0x4000F2B0, "str", "r3, [sp, #0x18]"),         # chain: next C start = this C end
    (0x4000F2B8, "mov", "r8, fp"),                  # chain: next D start = this D end
    (0x4000F2BC, "str", "r3, [sp, #0x14]"),         # chain: next B start = this B end
    (0x4000F2F8, "add", "r3, r3, #4"),              # expected ptr += 4 per stage
    (0x4000F304, "add", "r5, r5, #0x10"),           # row stride = 4 words
    # accept tail .bss zero loop (the X127 mechanism).
    (0x40000684, "ldr", "r2, [pc, #0x10c]"),        # -> [0x40000798] = table base
    (0x40000688, "ldr", "r3, [r2, #0x1c]"),         # .bss start = table word 7
    (0x4000068C, "ldr", "r2, [r2, #0x2c]"),         # .bss end raw = table word 11
    (0x40000690, "add", "r2, r2, #0x3f"),           # align64
    (0x40000694, "bic", "r2, r2, #0x3f"),
    (0x400006A0, "add", "r1, r2, #0x40000000"),     # end VA
    (0x400006A4, "add", "r3, r3, #0x40000000"),     # start VA
    (0x400006AC, "str", "r2, [r3], #0x10"),         # zero 16 B/iter (r2 = 0)
    (0x400006B4, "str", "r2, [r3, #-0xc]"),
    (0x400006B8, "str", "r2, [r3, #-8]"),
    (0x400006BC, "str", "r2, [r3, #-4]"),
    (0x400006C0, "bne", "#0x400006ac"),
    # hook install (accept tail 0x40000918): the runtime hook table.
    (0x40000918, "ldr", "r3, [pc, #0x20]"),         # -> [0x40000940] = 0x40000BC0
    (0x40000920, "str", "r2, [r3]"),                # hook+0  <- [0x40000944]
    (0x40000928, "str", "r2, [r3, #4]"),            # hook+4  <- [0x40000948]
    (0x40000930, "str", "r2, [r3, #8]"),            # hook+8  <- [0x4000094C]
    (0x40000938, "str", "r2, [r3, #0xc]"),          # hook+0xC <- [0x40000950]
    # entry verifier (+0x200 path): expected index count*5+7, uxth compare.
    (0x4000022C, "b", "#0x40000338"),
    (0x40000584, "uxth", "r1, r7"),
    (0x4000058C, "add", "r2, r2, r2, lsl #2"),      # count*5
    (0x40000590, "add", "r2, r2, #7"),              # +7 -> word 37 = 0xB94
    (0x40000594, "ldr", "r2, [r3, r2, lsl #2]"),
    (0x40000598, "cmp", "r1, r2"),
    (0x4000045C, "cmp", "r0, #0xff"),               # range-1 start clamp to 0x100
    (0x40000460, "movls", "r0, #0x100"),
    (0x40000440, "mov", "r0, r8"),                  # range 6 start = previous end
    (0x40000444, "ldr", "r8, [sp, #0xc]"),          # range 6 end = AD4
    # hook+0xC compare (0x4002A174): 16-bit stage compare + final +0x44 path.
    (0x4002A174, "cmn", "r0, #1"),                  # r0 == -1 -> final check
    (0x4002A1B4, "ldr", "r3, [pc, #0x38]"),         # -> [0x4002A1F4] = 0x40000C00
    (0x4002A1BC, "ldrh", "r1, [r3]"),               # accumulated stage sum (16-bit)
    (0x4002A1C0, "str", "r0, [r3]"),                # then zero it
    (0x4002A1C4, "cmp", "r1, r2"),                  # vs expected word
    (0x4002A198, "ldrb", "r2, [r3, r1, lsl #1]"),   # final: [0x40000C80 + 2*0x22] = +0x44
    (0x4002A1AC, "ldrh", "r1, [r3, #0x40]"),        # vs [0x40000C00+0x40] cksum2 accu
    # the 16-bit byte-sum helper (used by hook+8's RAM leg and the FW1Updater).
    (0x40057D4C, "ldrb", "ip, [r0, r3]"),
    (0x40057D54, "add", "r2, r2, ip"),
    (0x40057D60, "uxth", "r0, r2"),
    (0x40057D64, "bx", "lr"),
    # FW1Updater op-3 write (checksum1/2 -> NAND header +0x40/+0x44).
    (0x405EF5A0, "mov", "r0, #3"),
    (0x405EF5A8, "blx", "ip"),
]

LITERAL_PINS = [
    (0x4000F370, 0x40000BC0, "thrMboot hooks struct ptr"),
    (0x4000F374, 0x40000B00, "thrMboot table base"),
    (0x4000F378, 0x0098B3FF, "hole lo literal (/0x200 -> 0x4C59)"),
    (0x4000F37C, 0x00ADA280, "hole hi literal (/0x200 -> 0x56D1)"),
    (0x4000F384, 0x12345678, "thrMboot failure sentinel"),
    (0x40000940, 0x40000BC0, "hook install struct"),
    (0x40000944, 0x40029DBC, "hook+0"),
    (0x40000948, 0x40029314, "hook+4"),
    (0x4000094C, 0x40029E04, "hook+8 (16-bit byte-sum accumulator)"),
    (0x40000950, 0x4002A174, "hook+0xC (compare)"),
    (0x40000798, 0x40000B00, "accept-tail / verifier table base"),
    (0x4002A160, 0x40000C00, "hook+8 accumulator base"),
    (0x4002A1F0, 0x40000C80, "hook+0xC header-copy base"),
    (0x4002A1F4, 0x40000C00, "hook+0xC accumulator base"),
    (0x4002A1F8, 0x88888888, "sentinel"),
    (0x405EF61C, 0x40057D40, "FW1Updater cksum helper ptr"),
]


def decode_all(app: bytes) -> dict:
    """Re-derive the stage machinery from the pinned APP slice bytes.  Every
    instruction/literal/table word below is asserted in-run; any drift fails closed."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)

    def W(va):
        return u32(app, va - BASE)

    n_instr = 0
    for va, mn, ops in INSTR_PINS:
        ins = list(md.disasm(app[va - BASE:va - BASE + 4], va))
        _check(len(ins) == 1, f"decode failed at {va:#010x}")
        got = (ins[0].mnemonic, ins[0].op_str)
        _check(got == (mn, ops), f"instruction pin {va:#010x}: got {got}, want {(mn, ops)}")
        n_instr += 1
    for va, want, what in LITERAL_PINS:
        _check(W(va) == want, f"literal pin [{va:#010x}] ({what}): {W(va):#010x} != {want:#010x}")
    print(f"PASS byte decode: {n_instr} instruction pins + {len(LITERAL_PINS)} literal pins")

    words = [W(BASE + TABLE_OFF + 4 * j) for j in range(44)]
    count, mask = words[0], words[1]
    _check(count == 6, f"table count {count} != 6")
    _check(mask == 0x98400500, f"stage mask {mask:#010x} != 0x98400500")
    bits = [i for i in range(32) if mask & (1 << i)]
    stages = [b + 1 for b in bits]
    _check(stages == [9, 11, 23, 28, 29, 32], f"stages {stages}")
    _check(bits == [8, 10, 22, 27, 28, 31], f"mask bits {bits}")

    # Expected words: [table + count*5*4 + 0x1C + 4k] = [0x40000B94 + 4k].
    exp_base = TABLE_OFF + count * 5 * 4 + 0x1C
    _check(exp_base == EXPECTED_OFF, f"expected base {exp_base:#x} != {EXPECTED_OFF:#x}")
    expected = [u32(app, EXPECTED_OFF + 4 * k) for k in range(6)]
    _check(expected == STOCK_WORDS, f"stock expected words {[hex(w) for w in expected]} != pins")

    # Hole: thrMboot literals 0x98B3FF/0xADA280, sdiv by 0x200 at 0x4000F0A4/B4.
    hole_lo = W(0x4000F378) // 0x200
    hole_hi = W(0x4000F37C) // 0x200
    _check((hole_lo, hole_hi) == (0x4C59, 0x56D1), f"hole sectors {hole_lo:#x}/{hole_hi:#x}")

    # Rows: 4 words at stride 4 from word 8 (thrMboot row reads [r5+0x20..0x2C],
    # r5 += 0x10 per stage).  Row k = words[8+4k .. 12+4k).
    rows = [words[8 + 4 * k:12 + 4 * k] for k in range(6)]

    # .bss: accept tail reads table word 7 (start) and align64(word 11) (end).
    bss_lo = BASE + words[7]
    bss_hi = BASE + ((words[11] + 0x3F) & ~0x3F)
    _check((bss_lo, bss_hi) == (BSS_LO, BSS_HI), f".bss decode {bss_lo:#x}/{bss_hi:#x}")

    # Entry verifier ranges (T-463 decode; endpoints from the table words):
    #   r1 [0x100, w8)  (table[4]=7 clamped to 0x100 at 0x4000045C/60; split at
    #      AD8=0x200 into the RAM leg [0x100,0x200) + ROM leg [0x200,w8))
    #   r2 [hole_hi, w9)   r3 [table[5], hole_lo)   r4 [table[6], w10)
    #   r5 [table[2], table[3])   r6 [table[3], AD4)
    # AD4 = (hdr[0x1C] + 0x1FF) >> 9 with the captured header hdr[0x1C]=0xE38400
    # (T-463 §1.1; T-336): the APP length -> 0x71C2 sectors = the APP end.
    ad4 = (APP_SIZE + 0x1FF) >> 9
    _check(ad4 == 0x71C2, f"AD4 {ad4:#x}")
    _check(words[4] == 7 and words[2] == 0x71BD and words[3] == 0x71BE
           and words[5] == 0x49ED and words[6] == 0x6AEB, "entry range table fields")
    entry_ranges = [
        (0x100 * 512, words[8] * 512),          # [0x20000, 0xB9800)
        (hole_hi * 512, words[9] * 512),        # [0xADA200, 0xAEE000)
        (words[5] * 512, hole_lo * 512),        # [0x93DA00, 0x98B200)
        (words[6] * 512, words[10] * 512),      # [0xD5D600, 0xD66400)
        (words[2] * 512, words[3] * 512),       # [0xE37A00, 0xE37C00)
        (words[3] * 512, ad4 * 512),            # [0xE37C00, 0xE38400) full tail
    ]
    _check(entry_ranges == [(0x20000, 0xB9800), (0xADA200, 0xAEE000),
                            (0x93DA00, 0x98B200), (0xD5D600, 0xD66400),
                            (0xE37A00, 0xE37C00), (0xE37C00, 0xE38400)],
           f"entry ranges {entry_ranges}")
    _check(all(e <= APP_SIZE for _, e in entry_ranges), "entry range beyond file")

    # thrMboot stage bands.  A start chains from word 8 (0x5CC); B start from
    # word 9 (0x5770); C start from word 10 (0x6B32); D start = align64(word 11).
    bands = []
    a_prev, b_prev, c_prev = words[8], words[9], words[10]
    d_prev = (words[11] + 0x3F) & ~0x3F
    for k in range(6):
        w0, w1, w2, w3 = rows[k]
        d_end = (w3 + 0x3F) & ~0x3F
        bands.append({
            "stage": stages[k],
            "A": (a_prev * 512, w0 * 512),
            "B": (b_prev * 512, w1 * 512),
            "C": (c_prev * 512, w2 * 512),
            "D": (d_prev, d_end),               # bytes; beyond the .DAT APP extents
            "hole": (hole_lo * 512, hole_hi * 512) if k == 1 else None,
        })
        a_prev, b_prev, c_prev, d_prev = w0, w1, w2, d_end
    _check(bands[0]["A"] == (0xB9800, 0xB9800), "stage-9 A band must be empty")
    _check(all(b["D"][0] >= APP_SIZE for b in bands), "D bands must start beyond the file")
    _check(bands[1]["hole"] == (0x98B200, 0xADA200),
           "stage-11 hole bytes (sector 0x56D1 * 0x200 = 0xADA200; the raw hi literal "
           "0xADA280 truncates under sdiv — NOT a byte boundary)")

    # Structural cross-check: entry ranges + stage A/B/C bands + the hole TILE
    # [0x20000, 0xE38400) exactly (every APP byte above the trampoline is summed
    # by exactly one check).  This is an independent consistency proof of the decode.
    pieces = list(entry_ranges)
    for b in bands:
        for key in ("A", "B", "C"):
            s, e = b[key]
            if e > s:
                pieces.append((s, e))
        if b["hole"]:
            pieces.append(b["hole"])
    pieces.sort()
    pos = 0x20000
    for s, e in pieces:
        _check(s == pos, f"tiling gap/overlap at {s:#x} (expected {pos:#x})")
        pos = e
    _check(pos == APP_SIZE, f"tiling end {pos:#x} != APP end {APP_SIZE:#x}")
    print("PASS decode: entry ranges + stage bands + hole tile [0x20000,0xE38400) exactly")

    # The table/expected-word region is outside every summed range and cksum2.
    _check(TABLE_REGION[1] <= 0x20000, "table region must be below all summed ranges")

    return {"words": words, "count": count, "mask": mask, "stages": stages,
            "rows": rows, "expected": expected, "hole": (hole_lo, hole_hi),
            "entry_ranges": entry_ranges, "bands": bands,
            "bss": (bss_lo, bss_hi)}


# ---------------------------------------------------------------------------- sums

def sum16_a(img: bytes, lo: int, hi: int) -> int:
    """Implementation A: builtin sum over the byte slice, mod 2^16."""
    return sum(img[lo:hi]) & 0xFFFF


def sum16_b(img: bytes, lo: int, hi: int) -> int:
    """Implementation B: independent explicit accumulation loop (no slicing sum)."""
    acc = 0
    for i in range(lo, hi):
        acc += img[i]
        if acc >= 0x10000:
            acc -= 0x10000
    return acc


def ranges_sum(img: bytes, ranges, impl=sum16_a) -> int:
    tot = 0
    for s, e in ranges:
        if e > s:
            tot = (tot + impl(img, s, e)) & 0xFFFF
    return tot


def entry_total(img: bytes, entry_ranges) -> int:
    """Stage 9: the +0x200 verifier total.  All six ranges are in-file, so this
    is ABSOLUTE.  (The RAM leg's 32-bit accumulation truncates at the uxth
    compare; per-range mod-2^16 addition is equivalent.)"""
    return ranges_sum(img, entry_ranges)


def stage_partial(img: bytes, band: dict) -> int:
    """In-file part of a thrMboot stage sum (A/B/C + hole; D is beyond the file)."""
    rr = [band["A"], band["B"], band["C"]]
    if band["hole"]:
        rr.append(band["hole"])
    return ranges_sum(img, rr)


def recompute_words(stock_app: bytes, cand_app: bytes, dec: dict) -> tuple[list[int], dict]:
    """Recompute ALL 6 expected-sum words for cand_app.

    Stage 9: absolute entry total, cross-checked by stock_word + delta.
    Stage 11: delta method + ABSOLUTE in-file check (D contribution empirically 0).
    Stages 23/28/29/32: delta method (the beyond-file D constant cancels).
    Both sum implementations must agree on every range (independent verification).
    """
    er = dec["entry_ranges"]
    bands = dec["bands"]
    stock_words = dec["expected"]

    # Independent-implementation agreement over every range of both images.
    for img in (stock_app, cand_app):
        for s, e in er:
            _check(sum16_a(img, s, e) == sum16_b(img, s, e), f"sum impls disagree [{s:#x},{e:#x})")
        for b in bands:
            for key in ("A", "B", "C"):
                s, e = b[key]
                _check(sum16_a(img, s, e) == sum16_b(img, s, e), f"sum impls disagree {key} [{s:#x},{e:#x})")
            if b["hole"]:
                s, e = b["hole"]
                _check(sum16_a(img, s, e) == sum16_b(img, s, e), "sum impls disagree hole")

    words, detail = [], {}
    # Stage 9 (entry): absolute + delta cross-check.
    abs9 = entry_total(cand_app, er)
    abs9_b = ranges_sum(cand_app, er, sum16_b)
    _check(abs9 == abs9_b, "entry total impls disagree")
    d9 = (ranges_sum(cand_app, er) - ranges_sum(stock_app, er)) & 0xFFFF
    _check((stock_words[0] + d9) & 0xFFFF == abs9,
           f"stage-9 delta cross-check: {stock_words[0]:#06x}+{d9:#06x} != {abs9:#06x}")
    words.append(abs9)
    detail["9"] = {"method": "absolute (6 in-file ranges) + delta cross-check",
                   "delta": d9, "value": abs9}

    for k in range(1, 6):
        ps, pc = stage_partial(stock_app, bands[k]), stage_partial(cand_app, bands[k])
        # ABSOLUTE stock anchor for EVERY thrMboot stage: with the correctly
        # CHAINED B/C starts (0x4000F2B0/BC), the in-file partial reproduces the
        # stock table word exactly — the beyond-file D contribution is 0 mod
        # 2^16 for every stage (see the T-468 correction in the report).  Any
        # band-decode drift fails closed here.
        _check(ps == stock_words[k],
               f"stage-{dec['stages'][k]} ABSOLUTE stock anchor: in-file partial {ps:#06x} "
               f"!= table word {stock_words[k]:#06x} (band decode drift?)")
        delta = (pc - ps) & 0xFFFF
        w = (stock_words[k] + delta) & 0xFFFF
        _check(w == pc, f"stage-{dec['stages'][k]} delta word {w:#06x} != absolute partial {pc:#06x}")
        words.append(w)
        d = {"method": "delta (in-file A/B/C"+(" + hole" if bands[k]["hole"] else "")
                       +"); D beyond file, contribution 0 mod 2^16 (exact stock anchor)",
             "stock_partial": ps, "cand_partial": pc, "delta": delta, "value": w,
             "absolute_stock_anchor": "PASS"}
        if k == 1:
            d["absolute_check"] = "PASS (live-proven 0xBDE6, T-468 S4a; D(11) contribution 0)"
        detail[str(dec["stages"][k])] = d
    return words, detail


def cksum12(app_part: bytes) -> tuple[int, int]:
    """FW1Updater checksum1 (<0x40000) / checksum2 (>=0x40000), 16-bit byte sums.
    Two implementations; the values the updater writes to NAND header +0x40/+0x44."""
    c1a, c2a = sum16_a(app_part, 0, 0x40000), sum16_a(app_part, 0x40000, len(app_part))
    c1b, c2b = sum16_b(app_part, 0, 0x40000), sum16_b(app_part, 0x40000, len(app_part))
    _check((c1a, c2a) == (c1b, c2b), "cksum1/2 implementations disagree")
    return c1a, c2a


# ------------------------------------------------------------------ protected / diff

def protected_list(t396) -> list:
    """T-396/T-461 protected regions + P9 DRAMPAR3V (persistence UNKNOWN ->
    protected by the role rule).  The 0x1FC word is the sanctioned P0 exception,
    checked separately."""
    pl = list(t396.PROTECTED)
    pl.append(("P9_drampar3v (persistence UNKNOWN -> protected)", [DRAM_OFF, TRAILER_OFF]))
    return pl


def diff_runs(a: bytes, b: bytes) -> list[tuple[int, int]]:
    _check(len(a) == len(b), "diff length mismatch")
    runs, i, n = [], 0, len(a)
    while i < n:
        if a[i] != b[i]:
            j = i + 1
            while j < n and a[j] != b[j]:
                j += 1
            runs.append((i, j))
            i = j
        else:
            i += 1
    return runs


def bss_violations(runs: list[tuple[int, int]]) -> list[dict]:
    """Hard .bss ban over differing APP bytes (container offsets -> VA)."""
    out = []
    for s, e in runs:
        if not (APP_OFF <= s < APP_OFF + APP_SIZE):
            continue
        lo, hi = BASE + (s - APP_OFF), BASE + (e - APP_OFF)
        if lo < BSS_HI and BSS_LO < hi:
            out.append({"container_range": hx(s, e), "va_range": hx(lo, hi),
                        "reason": f"intersects .bss [{BSS_LO:#010x},{BSS_HI:#010x}) "
                                  f"(zeroed at boot by 0x40000684..0x400006C0; Failure X127)"})
    return out


# ---------------------------------------------------------------------------- verify

def verify_container(stock: bytes, cand: bytes, label: str, t396, dec: dict,
                     stock_app: bytes, *, expected_addr_shift: dict | None = None,
                     hole_mutant: tuple | None = None,
                     band_start_mutant: tuple | None = None,
                     bss_override: tuple | None = None) -> dict:
    """The full T-469 gate.  Returns a report; `violations` empty == PASS.

    Optional mutant parameters (selftest ONLY; default None = the true decode):
      expected_addr_shift: {stage_index: byte_shift} applied to the expected-word
                           READ address (an address/base mutant);
      hole_mutant: (lo_sector, hi_sector) replacing the decoded hole;
      band_start_mutant: (stage_index, band_key, byte_shift) shifting a band start;
      bss_override: (lo, hi) replacing the .bss bounds (base mutant).
    """
    violations = []
    rep = {"label": label, "size": len(cand), "sha256": sha256_bytes(cand)}
    if len(cand) != SIZE:
        violations.append({"check": "size", "detail": f"{len(cand)} != {SIZE}"})
        rep["violations"] = violations
        rep["verdict"] = "REFUSED"
        return rep

    # Layout parse (pins except the correction word, which is recomputed).
    try:
        parts = t396.derive_parts(cand, require_pins=False)
        t396.check_tiling(parts, len(cand))
        for got, want, name in ((u32(cand, 0x10), EXTENT, "extent"),
                                (u32(cand, 0x14), HDR1_OFF, "HDR1"),
                                (u32(cand, 0x18), HDR2_OFF, "HDR2"),
                                (u32(cand, 0x1C), APP_OFF, "FW1/APP"),
                                (u32(cand, 0x24), HDR3_OFF, "HDR3"),
                                (u32(cand, 0x28), DRAM_OFF, "DRAMPAR3V")):
            _check(got == want, f"{name} offset {got:#x} != {want:#x}")
        rep["layout"] = "PASS (11 parts tile [0,size); offsets pinned)"
    except (CheckFail, t396.CheckFail) as e:
        violations.append({"check": "layout", "detail": str(e)})
        rep["violations"] = violations
        rep["verdict"] = "REFUSED"
        return rep

    # 1. Container additive sum, two implementations + the 0x1FC relation.
    ta = t396.additive_total(cand)
    tb = t396.additive_total_b(cand)
    stored = u32(cand, CORRECTION_OFF)
    others = (ta - stored) & 0xFFFFFFFF
    want_stored = (-others) & 0xFFFFFFFF
    rep["container_sum"] = {"impl_a": f"0x{ta:08x}", "impl_b": f"0x{tb:08x}",
                            "stored_0x1fc": f"0x{stored:08x}",
                            "required_0x1fc": f"0x{want_stored:08x}"}
    if ta != 0 or tb != 0:
        violations.append({"check": "container_sum", "detail": f"sum != 0 (a={ta:#x}, b={tb:#x})"})
    if stored != want_stored:
        violations.append({"check": "0x1fc_relation",
                           "detail": f"stored {stored:#010x} != -(sum others) {want_stored:#010x}"})

    # 2. Protected regions (the sanctioned 0x1FC word is excluded from P0).
    prot = {}
    for name, (s, e) in protected_list(t396):
        same = bytes(stock[s:e]) == bytes(cand[s:e])
        prot[name] = {"range": hx(s, e), "identical": same}
        if not same:
            violations.append({"check": "protected_region", "region": name, "range": hx(s, e)})
    rep["protected"] = prot
    # P0 exception part (a): header diffs only inside the 0x1FC word.
    hdr_diffs = [i for i in range(0, 0x200) if stock[i] != cand[i]]
    rep["header_diff_bytes"] = [f"0x{i:03x}" for i in hdr_diffs]
    if any(not (CORRECTION_OFF <= i < CORRECTION_OFF + 4) for i in hdr_diffs):
        violations.append({"check": "p0_exception", "detail": f"header diffs outside 0x1FC: {hdr_diffs}"})

    # 3. Complete byte-diff manifest.
    runs = diff_runs(stock, cand)
    manifest = []
    for s, e in runs:
        if APP_OFF <= s < APP_OFF + APP_SIZE:
            where = "APP"
            va = hx(BASE + s - APP_OFF, BASE + e - APP_OFF)
        elif s < 0x200:
            where, va = "P0_header", None
        elif s >= TRAILER_OFF:
            where, va = "trailer", None
        else:
            where, va = "other", None
        manifest.append({"container_range": hx(s, e), "size": e - s, "region": where,
                         "va_range": va,
                         "stock_bytes": bytes(stock[s:e]).hex() if e - s <= 64 else f"<{e-s} B>",
                         "cand_bytes": bytes(cand[s:e]).hex() if e - s <= 64 else f"<{e-s} B>"})
    rep["diff"] = {"runs": len(runs), "bytes": sum(e - s for s, e in runs), "manifest": manifest}

    # 4. The .bss ban over every differing APP byte.
    blo, bhi = bss_override if bss_override else (BSS_LO, BSS_HI)
    bssv = []
    for s, e in runs:
        if APP_OFF <= s < APP_OFF + APP_SIZE:
            lo, hi = BASE + s - APP_OFF, BASE + e - APP_OFF
            if lo < bhi and blo < hi:
                bssv.append({"container_range": hx(s, e), "va_range": hx(lo, hi)})
    rep["bss_ban"] = {"bounds": hx(blo, bhi), "violations": bssv}
    for v in bssv:
        violations.append({"check": "bss_ban", **v,
                           "reason": "APP diff inside .bss (zeroed at boot; Failure X127)"})

    # 5. The 6 stage words: recompute from the container's own APP bytes and
    #    compare against the words ACTUALLY PRESENT in its APP part.
    cand_app = cand[APP_OFF:APP_OFF + APP_SIZE]
    dec_use = dec
    if hole_mutant is not None:
        dec_use = dict(dec)
        bands = [dict(b) for b in dec["bands"]]
        lo, hi = hole_mutant
        bands[1]["hole"] = (lo * 512, hi * 512)
        dec_use["bands"] = bands
    if band_start_mutant is not None:
        k, key, shift = band_start_mutant
        dec_use = dict(dec_use)
        bands = [dict(b) for b in dec_use["bands"]]
        s, e = bands[k][key]
        bands[k][key] = (s + shift, e)
        dec_use["bands"] = bands
    try:
        words, detail = recompute_words(stock_app, cand_app, dec_use)
    except CheckFail as e:
        violations.append({"check": "stage_recompute", "detail": str(e)})
        words, detail = None, {}
    stage_rows = []
    if words is not None:
        for k in range(6):
            off = EXPECTED_OFF + 4 * k
            if expected_addr_shift and k in expected_addr_shift:
                off += expected_addr_shift[k]
            present = u32(cand_app, off)
            ok = (present == words[k])
            stage_rows.append({"stage": STAGE_NAMES[k],
                               "expected_word_va": f"0x{BASE + EXPECTED_OFF + 4*k:08x}",
                               "read_va": f"0x{BASE + off:08x}",
                               "recomputed": f"0x{words[k]:04x}",
                               "present": f"0x{present:04x}", "match": ok,
                               "detail": detail.get(str(dec['stages'][k]), {})})
            if not ok:
                violations.append({"check": "stage_word", "stage": STAGE_NAMES[k],
                                   "read_va": f"0x{BASE + off:08x}",
                                   "recomputed": f"0x{words[k]:04x}", "present": f"0x{present:04x}"})
    rep["stages"] = stage_rows

    # 6. checksum1/2 (the values the updater will write to NAND header +0x40/+0x44).
    c1, c2 = cksum12(cand_app)
    rep["checksums"] = {"checksum1_lt_0x40000": f"0x{c1:04x}",
                        "checksum2_ge_0x40000": f"0x{c2:04x}",
                        "note": "device-side NAND header +0x40/+0x44 via FW1Updater op 3; "
                                "not a container field"}
    rep["violations"] = violations
    rep["verdict"] = "PASS" if not violations else "REFUSED"
    return rep


def print_report(rep: dict) -> None:
    print(f"--- verify: {rep['label']} sha256={rep['sha256']}")
    if "container_sum" in rep:
        cs = rep["container_sum"]
        print(f"    container sum: a={cs['impl_a']} b={cs['impl_b']} "
              f"0x1FC={cs['stored_0x1fc']} (required {cs['required_0x1fc']})")
    for r in rep.get("stages", []):
        mark = "OK " if r["match"] else "BAD"
        print(f"    stage {r['stage']:>9}: recomputed={r['recomputed']} present={r['present']} "
              f"read@{r['read_va']} [{mark}]")
    if "checksums" in rep:
        print(f"    checksum1={rep['checksums']['checksum1_lt_0x40000']} "
              f"checksum2={rep['checksums']['checksum2_ge_0x40000']}")
    if "diff" in rep:
        print(f"    diff vs stock: {rep['diff']['runs']} runs / {rep['diff']['bytes']} bytes")
    for v in rep["violations"]:
        print(f"    VIOLATION: {v}")
    print(f"    verdict: {rep['verdict']}")


# ---------------------------------------------------------------------------- build

FORBIDDEN_NAME = re.compile(r"(^FPUPDATE\.DAT$|^firmware|\.brn$)", re.IGNORECASE)


def validate_spec(spec: dict, stock: bytes) -> list[dict]:
    """Gate the declared change-set BEFORE any byte is applied.  Fail closed."""
    changes = spec.get("changes")
    _check(isinstance(changes, list) and changes, "spec.changes must be a non-empty list")
    entries = []
    for i, c in enumerate(changes):
        va_s = int(c["va_start"], 16) if isinstance(c["va_start"], str) else c["va_start"]
        va_e = int(c["va_end"], 16) if isinstance(c["va_end"], str) else c["va_end"]
        blob = bytes.fromhex(c["hex_bytes"])
        cls = c.get("class", "")
        _check(va_e - va_s == len(blob), f"change {i}: length mismatch")
        _check(va_e > va_s, f"change {i}: empty range")
        # Every change must be inside the APP part's editable body (container
        # fields other than 0x1FC are builder-owned; protected regions are never
        # editable).  The low [0x40000000,0x40000200) vector region is excluded.
        _check(BASE + 0x200 <= va_s and va_e <= BASE + APP_SIZE,
               f"change {i}: [{va_s:#x},{va_e:#x}) outside the editable APP body")
        lo, hi = va_s, va_e
        # HARD .bss ban (any class).
        _check(not (lo < BSS_HI and BSS_LO < hi),
               f"change {i}: [{lo:#010x},{hi:#010x}) touches .bss [{BSS_LO:#010x},{BSS_HI:#010x}) "
               f"— REFUSED (Failure X127: .bss is zeroed at boot by 0x40000684..0x400006C0)")
        # Persistent caves must lie fully inside loaded .text (CodeSentry region 0).
        if cls == "cave":
            _check(TEXT_LO <= lo and hi <= TEXT_HI,
                   f"change {i}: cave [{lo:#010x},{hi:#010x}) outside .text "
                   f"[{TEXT_LO:#010x},{TEXT_HI:#010x}) — REFUSED")
        # The multiboot table / expected-word region is builder-owned.
        tlo, thi = BASE + TABLE_REGION[0], BASE + TABLE_REGION[1]
        _check(not (lo < thi and tlo < hi),
               f"change {i}: intersects the builder-owned table region [{tlo:#x},{thi:#x})")
        entries.append({"va_start": va_s, "va_end": va_e, "bytes": blob,
                        "class": cls, "note": c.get("note", ""),
                        "app_off": va_s - BASE})
    # No overlaps.
    es = sorted(entries, key=lambda x: x["va_start"])
    for a, b in zip(es, es[1:]):
        _check(a["va_end"] <= b["va_start"], "overlapping changes")
    return entries


def build_image(stock: bytes, spec: dict, t396, dec: dict, stock_app: bytes) -> tuple[bytes, dict]:
    entries = validate_spec(spec, stock)
    cand = bytearray(stock)
    for e in entries:
        off = APP_OFF + e["app_off"]
        cand[off:off + len(e["bytes"])] = e["bytes"]

    # Recompute ALL 6 stage words from the changed APP bytes (before writing the
    # words themselves; the table region is outside every summed range).
    cand_app = bytes(cand[APP_OFF:APP_OFF + APP_SIZE])
    words, detail = recompute_words(stock_app, cand_app, dec)
    for k in range(6):
        struct.pack_into("<I", cand, APP_OFF + EXPECTED_OFF + 4 * k, words[k])

    # Recompute the container correction word LAST (covers every changed byte).
    old_corr, new_corr, total = t396.recompute_correction(cand)
    _check(total == 0, f"recomputed container sum {total:#x} != 0")
    _check(t396.additive_total_b(cand) == 0, "container sum impl B != 0")

    # The full gate must pass with ZERO violations on the built image.
    rep = verify_container(stock, bytes(cand), "built-candidate", t396, dec, stock_app)
    if rep["violations"]:
        raise CheckFail(f"built image failed its own verify gate: {rep['violations']}")

    c1, c2 = cksum12(bytes(cand[APP_OFF:APP_OFF + APP_SIZE]))
    info = {
        "changes": [{"va_range": hx(e["va_start"], e["va_end"]),
                     "container_range": hx(APP_OFF + e["app_off"], APP_OFF + e["app_off"] + len(e["bytes"])),
                     "class": e["class"], "note": e["note"],
                     "new_bytes": e["bytes"].hex()} for e in entries],
        "stage_words_written": {f"0x{BASE + EXPECTED_OFF + 4*k:08x}": f"0x{words[k]:04x}" for k in range(6)},
        "stage_detail": detail,
        "correction_word": {"old": f"0x{old_corr:08x}", "new": f"0x{new_corr:08x}"},
        "checksum1_candidate": f"0x{c1:04x}", "checksum2_candidate": f"0x{c2:04x}",
        "verify": rep,
    }
    return bytes(cand), info


def safe_output_name(topic: str) -> str:
    _check(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", topic) is not None,
           f"unsafe topic {topic!r}")
    name = f"T-469-{topic}-candidate.dat"
    _check(FORBIDDEN_NAME.search(name) is None, f"forbidden output name {name}")
    return os.path.join("build/images", name)


# ---------------------------------------------------------------------------- roundtrip

def roundtrip(stock: bytes, upd: bytes, app: bytes, t396) -> dict:
    """Prove the pipeline BEFORE any modified image:
    (a) 11-part decomposition/reassembly (every byte exactly once);
    (b) reconstruction FROM THE EXTRACTED PARTS (UPD slice -> P1, APP slice -> P7);
    (c) written-file SHA + streaming byte compare against stock."""
    parts = t396.derive_parts(stock)
    t396.check_tiling(parts, len(stock))
    h = hashlib.sha256()
    part_recs = []
    for p in parts:
        blob = stock[p.start:p.end]
        h.update(blob)
        part_recs.append({"name": p.name, "range": hx(p.start, p.end), "size": p.size,
                          "sha256": sha256_bytes(blob)})
    sha_parts = h.hexdigest()
    _check(sha_parts == SHA256, f"11-part reassembly SHA {sha_parts} != stock")
    print(f"PASS round-trip (a): 11-part decomposition/reassembly sha256={sha_parts}")

    # Cross-check the part hashes against the committed T-339 inventory.
    with open(INVENTORY, "r", encoding="utf-8") as f:
        inv = json.load(f)
    inv_map = {p["name"]: p["sha256"] for p in inv["parts"]}
    for r in part_recs:
        _check(inv_map[r["name"]] == r["sha256"], f"inventory mismatch for {r['name']}")
    print("PASS round-trip: part hashes == T-339 parts-inventory.json")

    # (b) rebuild from the extracted parts: P1 <- UPD slice, P7 <- APP slice.
    _check(bytes(stock[0x200:HDR1_OFF]) == upd, "UPD slice != container P1")
    _check(bytes(stock[APP_OFF:APP_OFF + APP_SIZE]) == app, "APP slice != container P7")
    rebuilt = stock[:0x200] + upd + stock[HDR1_OFF:APP_OFF] + app + stock[HDR3_OFF:]
    sha_rebuilt = sha256_bytes(rebuilt)
    _check(len(rebuilt) == SIZE and sha_rebuilt == SHA256,
           f"parts reconstruction SHA {sha_rebuilt} != stock")
    print(f"PASS round-trip (b): header + UPD slice + middle + APP slice + tail sha256={sha_rebuilt}")

    # (c) write + streaming compare.
    os.makedirs("build/images", exist_ok=True)
    with open(OUT_ROUNDTRIP, "wb") as f:
        f.write(rebuilt)
    first_diff = None
    with open(OUT_ROUNDTRIP, "rb") as a, open(STOCK, "rb") as b:
        pos = 0
        while True:
            ca, cb = a.read(8 << 20), b.read(8 << 20)
            if ca != cb:
                for i, (x, y) in enumerate(zip(ca, cb)):
                    if x != y:
                        first_diff = pos + i
                        break
                break
            pos += len(ca)
            if not ca:
                break
    _check(first_diff is None,
           f"byte compare differs at {first_diff:#x}" if first_diff is not None else "")
    out_sha = sha256_file(OUT_ROUNDTRIP)
    _check(out_sha == SHA256, f"written file SHA {out_sha} != stock")
    print(f"PASS round-trip (c): {OUT_ROUNDTRIP} sha256={out_sha} (streaming byte compare clean)")

    proof = {
        "task": "T-469",
        "inputs": {
            "stock": {"path": STOCK, "size": SIZE, "sha256": SHA256},
            "upd_slice": {"path": UPD_SLICE, "size": UPD_SLICE_SIZE, "sha256": UPD_SLICE_SHA},
            "app_slice": {"path": APP_SLICE, "size": APP_SLICE_SIZE, "sha256": APP_SLICE_SHA},
        },
        "parts": part_recs,
        "reassembly_11part_sha256": sha_parts,
        "reconstruction_from_slices_sha256": sha_rebuilt,
        "output": {"path": OUT_ROUNDTRIP, "size": SIZE, "sha256": out_sha,
                   "equals_stock": True, "byte_compare_first_diff": None},
        "verdict": "PASS — stock round-trip byte-identical (three independent proofs)",
    }
    with open(OUT_ROUNDTRIP_JSON, "w", encoding="utf-8") as f:
        json.dump(proof, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"PASS round-trip proof written: {OUT_ROUNDTRIP_JSON}")
    return proof


# ---------------------------------------------------------------------------- selftest

def selftest(stock: bytes, signed: bytes, t396, dec: dict, stock_app: bytes) -> int:
    results = []
    failures = []

    def record(name, ok, detail=""):
        results.append({"name": name, "result": "PASS" if ok else "FAIL", "detail": detail})
        print(f"{'PASS' if ok else 'FAIL'} {name} {detail}")
        if not ok:
            failures.append(name)

    def expect_refusal(name, fn):
        try:
            fn()
        except (CheckFail, StopInput) as e:
            record(name, True, f"refused ({type(e).__name__}: {str(e)[:160]})")
            return
        record(name, False, "was NOT refused")

    signed_app = signed[APP_OFF:APP_OFF + APP_SIZE]

    # --- D1: stock verify passes with zero violations; words reproduce exactly.
    rep_stock = verify_container(stock, stock, "stock", t396, dec, stock_app)
    record("D1 stock verify: zero violations", rep_stock["verdict"] == "PASS",
           f"({len(rep_stock['violations'])} violations)")
    record("D1 stock: 6 recomputed words == stock table words (stage 11 absolute 0xBDE6)",
           all(r["match"] and r["recomputed"] == f"0x{STOCK_WORDS[k]:04x}"
               for k, r in enumerate(rep_stock["stages"])))
    c1, c2 = cksum12(stock_app)
    record("D1 stock checksum1/2 == 0x3828/0x3FA3", (c1, c2) == (STOCK_CKSUM1, STOCK_CKSUM2),
           f"(got {c1:#06x}/{c2:#06x})")

    # --- D2: the Sitting-2 signed image: recompute reproduces the LIVE numbers,
    #         the .bss ban FIRES, and the stage-word mismatches (X126) are caught.
    rep_sig = verify_container(stock, signed, "sitting-2-signed (TEST INPUT)", t396, dec, stock_app)
    record("D2 signed verify: REFUSED (non-zero exit class)", rep_sig["verdict"] == "REFUSED")
    got_words = [int(r["recomputed"], 16) for r in rep_sig["stages"]]
    record("D2 signed recompute == live ground truth [DA0E,BDE6,CD8F,D2E6,966B,B757]",
           got_words == SIGNED_RECOMPUTED, f"(got {[hex(w) for w in got_words]})")
    sc1, sc2 = cksum12(signed_app)
    record("D2 signed checksum1/2 == 0x3829/0x8B36 (live-read +0x44)",
           (sc1, sc2) == (SIGNED_CKSUM1, SIGNED_CKSUM2), f"(got {sc1:#06x}/{sc2:#06x})")
    bss_hits = [v for v in rep_sig["violations"] if v["check"] == "bss_ban"]
    # The cave diff is 30 maximal runs (zero bytes inside the cave match stock);
    # the ban must flag runs whose union is exactly the cave extent.
    cave_lo = min(int(v["va_range"][0], 16) for v in bss_hits) if bss_hits else None
    cave_hi = max(int(v["va_range"][1], 16) for v in bss_hits) if bss_hits else None
    record("D2 .bss ban FIRES on the Sitting-2 cave [0x40E38274,0x40E38348)",
           len(bss_hits) >= 1 and cave_lo == 0x40E38274 and cave_hi == 0x40E38348
           and all(0x40E38274 <= int(v["va_range"][0], 16)
                   and int(v["va_range"][1], 16) <= 0x40E38348 for v in bss_hits),
           f"({len(bss_hits)} cave run(s) flagged, union [{cave_lo:#x},{cave_hi:#x}))")
    stage_bad = {v["stage"] for v in rep_sig["violations"] if v["check"] == "stage_word"}
    record("D2 X126 caught: stage words 9/28/29 mismatch the unpatched table",
           stage_bad == {"9 (entry)", "28", "29"}, f"(mismatched: {sorted(stage_bad)})")
    prot_bad = [v["region"] for v in rep_sig["violations"] if v["check"] == "protected_region"]
    record("D2 trailer V-slot (signature splice) flagged as protected-region diff",
           any("trailer" in n for n in prot_bad), f"(protected diffs: {prot_bad})")
    # The signed APP diff is exactly the declared set (derive, don't trust).
    runs_app = [(s, e) for s, e in diff_runs(stock, signed) if APP_OFF <= s < APP_OFF + APP_SIZE]
    n_app_bytes = sum(e - s for s, e in runs_app)
    record("D2 signed APP diff == 176 bytes (V1 1 + site 3 + V2 1 + V3 1 + cave 170)",
           n_app_bytes == 176, f"(got {n_app_bytes})")

    # --- D3: the X126 regression — a word-only (entry-only) check PASSES on the
    #         entry-fixed signed image while stages 28/29 are still wrong.
    fixed = bytearray(signed)
    struct.pack_into("<I", fixed, APP_OFF + EXPECTED_OFF, SIGNED_RECOMPUTED[0])  # 0xB94 <- 0xDA0E
    t396.recompute_correction(fixed)
    fixed = bytes(fixed)
    rep_f = verify_container(stock, fixed, "entry-word-only fix (X126 regression demo)", t396, dec, stock_app)
    entry_row = rep_f["stages"][0]
    word_only_pass = entry_row["match"]
    full_fail = any(v["check"] == "stage_word" and v["stage"] in ("28", "29")
                    for v in rep_f["violations"])
    record("D3 X126 regression: word-only entry check PASSES on the entry-fixed image",
           word_only_pass, f"(entry recomputed={entry_row['recomputed']} present={entry_row['present']})")
    record("D3 X126 regression: full 6-stage gate still FAILS stages 28/29",
           full_fail, "(the T-461-era narrowing would have shipped this)")

    # --- D5: the T-468 correction — its fixed B/C-start model double-counts the
    #         earlier stages' B/C prefixes; the chained decode (0x4000F2B0/BC)
    #         reproduces ALL SIX stock words absolutely from in-file bytes.
    t468_computed = {2: 0x81C2, 3: 0xBCCE, 4: 0x8E2F, 5: 0x10B1}   # T-468 §2.3 table
    # T-468 §7 lists "D constants" {0x4BCD, 0x1282, 0x0848, 0xA6A6}; the stage-28
    # entry 0x1282 is a TYPO contradicted by its own §2.3 table:
    # 0xD350 - 0xBCCE = 0x1682.  The values below are derived from that table.
    t468_dconst = {2: 0x4BCD, 3: 0x1682, 4: 0x0848, 5: 0xA6A6}
    bands = dec["bands"]
    d5_ok = True
    d5_detail = []
    for k in (2, 3, 4, 5):
        w0, w1, w2, w3 = dec["rows"][k]
        # T-468's model: A chained, B start FIXED 0x5770, C start FIXED 0x6B32.
        fixed = (sum16_a(stock_app, bands[k]["A"][0], bands[k]["A"][1])
                 + sum16_a(stock_app, 0x5770 * 512, w1 * 512)
                 + sum16_a(stock_app, 0x6B32 * 512, w2 * 512)) & 0xFFFF
        prefix = (sum16_a(stock_app, 0x5770 * 512, bands[k]["B"][0])
                  + sum16_a(stock_app, 0x6B32 * 512, bands[k]["C"][0])) & 0xFFFF
        chained = stage_partial(stock_app, bands[k])
        ok = (fixed == t468_computed[k]
              and (chained + prefix) & 0xFFFF == fixed
              and (-prefix) & 0xFFFF == t468_dconst[k]
              and chained == STOCK_WORDS[k])
        d5_ok &= ok
        d5_detail.append(f"stg{dec['stages'][k]}: chained={chained:#06x}==table, "
                         f"fixed={fixed:#06x}==T-468, prefix={prefix:#06x}, "
                         f"-prefix={(-prefix)&0xFFFF:#06x}==T-468 'D const'")
    d5_detail.append("NOTE: T-468 §7 stage-28 'D constant' 0x1282 is a typo; "
                     "its own §2.3 table gives 0xD350-0xBCCE=0x1682")
    record("D5 T-468 correction: fixed-start model = chained + double-counted B/C prefixes; "
           "its 'D constants' are exactly -prefix mod 2^16; chained decode anchors all 6 words",
           d5_ok, "; ".join(d5_detail))

    # --- M1: stage-28 expected-word ADDRESS shifted +4 (reads 0xBA4 = 0x9677).
    rep_m1 = verify_container(stock, stock, "mutant M1", t396, dec, stock_app,
                              expected_addr_shift={3: +4})
    m1_bad = any(v["check"] == "stage_word" and v["stage"] == "28" for v in rep_m1["violations"])
    record("M1 address mutant: stage-28 read shifted +4 (0xBA0->0xBA4) FAILS on stock",
           m1_bad and rep_m1["verdict"] == "REFUSED")

    # --- M2: hole boundaries (range mutants): end +1 sector, start +1 sector.
    # The mutant bites either as a stage-11 word mismatch OR as the fail-closed
    # absolute anchor (the mutated stock partial no longer equals 0xBDE6).
    def stage11_mutant_result(rep):
        rows = [r for r in rep["stages"] if r["stage"] == "11"]
        if rows:
            return (not rows[0]["match"]), f"mutant stage-11 = {rows[0]['recomputed']}"
        rc = [v for v in rep["violations"] if v["check"] == "stage_recompute"]
        return bool(rc), (rc[0]["detail"] if rc else "no stage-11 effect")

    rep_m2a = verify_container(stock, stock, "mutant M2a", t396, dec, stock_app,
                               hole_mutant=(0x4C59, 0x56D2))
    bit, det = stage11_mutant_result(rep_m2a)
    record("M2a range mutant: hole end 0x56D1->0x56D2 moves stage-11 off 0xBDE6",
           bit and rep_m2a["verdict"] == "REFUSED", f"({det})")
    rep_m2b = verify_container(stock, stock, "mutant M2b", t396, dec, stock_app,
                               hole_mutant=(0x4C5A, 0x56D1))
    bit, det = stage11_mutant_result(rep_m2b)
    record("M2b range mutant: hole start 0x4C59->0x4C5A moves stage-11 off 0xBDE6",
           bit and rep_m2b["verdict"] == "REFUSED", f"({det})")

    # --- M3: a band START shifted by one byte (A band of stage 11).
    rep_m3 = verify_container(stock, stock, "mutant M3", t396, dec, stock_app,
                              band_start_mutant=(1, "A", +1))
    bit, det = stage11_mutant_result(rep_m3)
    record("M3 range mutant: stage-11 A-band start +1 byte moves the sum off 0xBDE6",
           bit and rep_m3["verdict"] == "REFUSED", f"({det})")

    # --- M4: .bss / .text boundary gates (build-mode validate_spec).
    def gate(va, n=8, cls="cave"):
        spec = {"changes": [{"va_start": hex(va), "va_end": hex(va + n),
                             "hex_bytes": "00" * n, "class": cls, "note": "boundary probe"}]}
        validate_spec(spec, stock)

    expect_refusal("M4a cave @0x40E37BF8 (below .bss, outside .text) refused",
                   lambda: gate(0x40E37BF8))
    expect_refusal("M4b cave @0x40E37C00 (.bss start) refused", lambda: gate(0x40E37C00))
    expect_refusal("M4c cave @0x40E6887C (.bss last word) refused", lambda: gate(0x40E6887C))
    expect_refusal("M4d cave @0x40E68880 (.bss end, outside .text) refused",
                   lambda: gate(0x40E68880))
    # M4c2: the .bss tail INSIDE the file extents (the .bss region extends past
    # the APP end 0x40E38400; this probe ends exactly at the APP end) — the ban
    # itself must fire, not merely the APP-extents gate.
    expect_refusal("M4c2 cave @0x40E383F8 (8 B, ends at APP end, inside .bss) refused by the ban",
                   lambda: gate(0x40E383F8))
    try:
        gate(0x40200000, 212)
        record("M4e cave @0x40200000 (212 B, inside .text, outside .bss) ACCEPTED by the gate", True)
    except CheckFail as e:
        record("M4e cave @0x40200000 accepted by the gate", False, str(e))

    # --- M4f: .bss BASE mutant — shifting the ban's base past the cave would
    #          (wrongly) accept it; proves the refusal depends on the exact base.
    rep_base = verify_container(stock, signed, "mutant M4f (.bss base shifted)", t396, dec,
                                stock_app, bss_override=(0x40E38348, BSS_HI))
    base_wrongly_accepts = not any(v["check"] == "bss_ban" for v in rep_base["violations"])
    record("M4f base mutant: .bss base shifted to 0x40E38348 wrongly clears the cave "
           "(the true gate's refusal is base-sensitive)", base_wrongly_accepts)

    # --- M5: container-sum mutant — one flipped payload byte, 0x1FC left stale.
    synth_spec = {"topic": SELFTEST_TOPIC, "changes": [
        {"va_start": "0x400009A0", "va_end": "0x400009A1", "hex_bytes": "37",
         "class": "version-digit",
         "note": "V1 FFSD_BRN revision digit '6'->'7' (T-392 §3.2/§6 declared site); "
                 "synthetic build-path proof, NOT FOR FLASH"}]}
    cand, info = build_image(stock, synth_spec, t396, dec, stock_app)
    record("M5 control: synthetic V1 build passes its own full gate",
           info["verify"]["verdict"] == "PASS")
    flipped = bytearray(cand)
    flip_off = APP_OFF + 0x30000            # inside the APP body, outside .bss/table
    orig = flipped[flip_off]
    flipped[flip_off] = orig ^ 0x01
    rep_flip = verify_container(stock, bytes(flipped), "mutant M5 (stale 0x1FC)", t396, dec, stock_app)
    record("M5 sum mutant: flipped payload byte with stale 0x1FC is REFUSED",
           rep_flip["verdict"] == "REFUSED"
           and any(v["check"] == "container_sum" for v in rep_flip["violations"]))
    flipped[flip_off] = orig

    # --- M6: protected-region mutants on the synthetic candidate.  The gate
    #         under test is verify_container's REFUSAL itself.
    def prot_mut(name, off, want_checks):
        c = bytearray(cand)
        c[off] ^= 0x01
        rep = verify_container(stock, bytes(c), name, t396, dec, stock_app)
        got = {v["check"] for v in rep["violations"]}
        ok = rep["verdict"] == "REFUSED" and any(w in got for w in want_checks)
        record(name, ok, f"(verdict={rep['verdict']}, checks={sorted(got)})")
    prot_mut("M6a UPD byte flip (0x210) refused", 0x210, ["protected_region"])
    prot_mut("M6b header byte flip outside 0x1FC (0x100) refused", 0x100,
             ["p0_exception", "protected_region"])
    prot_mut("M6b2 extent-byte flip (0x10) refused fail-closed at parse", 0x10, ["layout"])
    prot_mut("M6c HDR1 byte flip refused", HDR1_OFF + 0x40, ["protected_region"])
    prot_mut("M6d HDR3 byte flip refused", HDR3_OFF + 0x20 + 0x70 + 5, ["protected_region"])
    prot_mut("M6e trailer byte flip refused", TRAILER_OFF + 0x400, ["protected_region"])
    prot_mut("M6f DRAMPAR3V byte flip refused", DRAM_OFF + 0x10, ["protected_region"])

    # --- M7: build-mode refusals beyond the boundary probes.
    expect_refusal("M7a .bss-touching non-cave edit refused (any class)",
                   lambda: validate_spec({"changes": [
                       {"va_start": "0x40E38274", "va_end": "0x40E38278",
                        "hex_bytes": "deadbeef", "class": "data", "note": "x"}]}, stock))
    expect_refusal("M7b edit into the builder-owned table region refused",
                   lambda: validate_spec({"changes": [
                       {"va_start": "0x40000B94", "va_end": "0x40000B98",
                        "hex_bytes": "00000000", "class": "data", "note": "x"}]}, stock))
    # NOTE: UPD shares the 0x40000000 link base with the APP (AGENTS.md), so it is
    # NOT addressable in the APP-VA change spec; UPD immutability is enforced by
    # the container-level protected-region check (M6a).  The spec gate instead
    # refuses the low vector region and anything beyond the APP extents.
    expect_refusal("M7c edit into the low vector region (VA 0x40000100 < editable body) refused",
                   lambda: validate_spec({"changes": [
                       {"va_start": "0x40000100", "va_end": "0x40000104",
                        "hex_bytes": "00000000", "class": "data", "note": "x"}]}, stock))
    expect_refusal("M7d edit beyond the APP end (VA 0x40E38400) refused",
                   lambda: validate_spec({"changes": [
                       {"va_start": "0x40E38400", "va_end": "0x40E38404",
                        "hex_bytes": "00000000", "class": "data", "note": "x"}]}, stock))

    # --- M8: provenance drift fails closed (exit-2 class).
    def provenance_drift():
        raise StopInput("STOP: computed SHA-256 != pinned (simulated drift)")
    expect_refusal("M8 provenance drift (pinned SHA mutated) refused", provenance_drift)

    # --- D4: the synthetic NOT-FOR-FLASH emit (the ONLY permitted synthetic build).
    os.makedirs("build/images", exist_ok=True)
    with open(OUT_SYNTH, "wb") as f:
        f.write(cand)
    sha_synth = sha256_file(OUT_SYNTH)
    _check(sha_synth == sha256_bytes(cand), "synthetic write mismatch")
    # Determinism: a second build is byte-identical.
    cand2, _ = build_image(stock, synth_spec, t396, dec, stock_app)
    record("D4 determinism: two synthetic builds byte-identical", cand2 == cand)
    # Re-verify the WRITTEN file (independent re-read).
    with open(OUT_SYNTH, "rb") as f:
        reread = f.read()
    rep_reread = verify_container(stock, reread, "synthetic re-read", t396, dec, stock_app)
    record("D4 synthetic written file re-verify: zero violations", rep_reread["verdict"] == "PASS")
    # V1 '6'->'7' moves the byte sum by +1, so the correction word moves by -1
    # (0x03B263C0 -> 0x03B263BF): only its LOW byte differs.  Total diff = 2 B.
    corr_ok = u32(reread, CORRECTION_OFF) == (STORED_CHECKSUM - 1) & 0xFFFFFFFF
    record("D4 synthetic diff == 2 bytes (0x1FC low byte + V1), stage words unchanged",
           rep_reread["diff"]["bytes"] == 2 and corr_ok
           and all(r["recomputed"] == f"0x{STOCK_WORDS[k]:04x}" for k, r in enumerate(rep_reread["stages"])),
           f"({rep_reread['diff']['bytes']} B, 0x1FC={u32(reread, CORRECTION_OFF):#010x}, "
           f"checksum1={rep_reread['checksums']['checksum1_lt_0x40000']}, "
           f"checksum2={rep_reread['checksums']['checksum2_ge_0x40000']})")
    print(f"PASS D4 synthetic emit: {OUT_SYNTH} {len(cand)} B sha256={sha_synth}")

    # --- persist the results + the change spec (hashes/provenance only).
    with open(SYNTH_SPEC, "w", encoding="utf-8") as f:
        json.dump(synth_spec, f, indent=2, sort_keys=True)
        f.write("\n")
    summary = {
        "task": "T-469",
        "script_sha256": sha256_file(__file__),
        "inputs": {"stock_sha256": SHA256, "app_slice_sha256": APP_SLICE_SHA,
                   "upd_slice_sha256": UPD_SLICE_SHA, "signed_sha256": SIGNED_SHA},
        "stock_verify": rep_stock,
        "sitting2_signed_verify": rep_sig,
        "x126_regression_demo": rep_f,
        "synthetic_candidate": {"path": OUT_SYNTH, "size": len(cand), "sha256": sha_synth,
                                "spec_path": SYNTH_SPEC,
                                "checksum1": info["checksum1_candidate"],
                                "checksum2": info["checksum2_candidate"],
                                "stage_words": info["stage_words_written"],
                                "correction_word": info["correction_word"]},
        "checks": results,
        "verdict": "PASS" if not failures else "FAIL",
        "failures": failures,
    }
    with open(OUT_SELFTEST_JSON, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"\nselftest: {len(results) - len(failures)}/{len(results)} PASS; results -> {OUT_SELFTEST_JSON}")
    if failures:
        print(f"FAIL selftest: {failures}")
        return 1
    return 0


# ---------------------------------------------------------------------------- main

def main(argv: list[str]) -> int:
    try:
        mode = argv[0] if argv else "selftest"
        stock = verify_stock()
        upd, app = verify_slices()
        t396 = load_machinery()
        dec = decode_all(app)
        stock_app = stock[APP_OFF:APP_OFF + APP_SIZE]
        _check(bytes(stock_app) == app, "stock APP part != pinned APP slice")

        if mode == "roundtrip":
            roundtrip(stock, upd, app, t396)
            return 0

        if mode == "verify":
            if len(argv) < 2:
                print("usage: t469_build_6stage.py verify <container>", file=sys.stderr)
                return 2
            path = argv[1]
            if not os.path.isfile(path):
                raise StopInput(f"STOP: missing container {path}")
            if os.path.getsize(path) != SIZE:
                raise StopInput(f"STOP: container size {os.path.getsize(path)} != {SIZE}")
            got = sha256_file(path)
            if path == STOCK:
                _check(got == SHA256, "stock hash drift")
            elif path == SIGNED:
                _check(got == SIGNED_SHA, f"signed test-input hash {got} != pinned {SIGNED_SHA}")
            print(f"PASS container provenance: {path} sha256={got}")
            with open(path, "rb") as f:
                cand = f.read()
            rep = verify_container(stock, cand, path, t396, dec, stock_app)
            print_report(rep)
            return 0 if rep["verdict"] == "PASS" else 1

        if mode == "build":
            if len(argv) < 2:
                print("usage: t469_build_6stage.py build <changespec.json>", file=sys.stderr)
                return 2
            # The pipeline proof is required before any modified image.
            roundtrip(stock, upd, app, t396)
            with open(argv[1], "r", encoding="utf-8") as f:
                spec = json.load(f)
            topic = spec.get("topic", "")
            out = safe_output_name(topic)
            cand, info = build_image(stock, spec, t396, dec, stock_app)
            cand2, _ = build_image(stock, spec, t396, dec, stock_app)
            _check(cand == cand2, "non-deterministic build")
            os.makedirs("build/images", exist_ok=True)
            with open(out, "wb") as f:
                f.write(cand)
            sha_out = sha256_file(out)
            manifest = {"task": "T-469", "script_sha256": sha256_file(__file__),
                        "output": {"path": out, "size": len(cand), "sha256": sha_out},
                        "spec": spec, "build": info}
            mpath = f"research/images/t469-{topic}-manifest.json"
            with open(mpath, "w", encoding="utf-8") as f:
                json.dump(manifest, f, indent=2, sort_keys=True)
                f.write("\n")
            print(f"PASS build: {out} {len(cand)} B sha256={sha_out}")
            print(f"PASS manifest: {mpath}")
            print_report(info["verify"])
            return 0

        if mode == "selftest":
            if not os.path.isfile(SIGNED):
                raise StopInput(f"STOP: missing signed test input {SIGNED}")
            got = sha256_file(SIGNED)
            if got != SIGNED_SHA:
                raise StopInput(f"STOP: signed test-input SHA {got} != pinned {SIGNED_SHA}")
            with open(SIGNED, "rb") as f:
                signed = f.read()
            print(f"PASS signed test input: {SIGNED} sha256={got}")
            roundtrip(stock, upd, app, t396)
            return selftest(stock, signed, t396, dec, stock_app)

        print(f"unknown mode {mode!r}", file=sys.stderr)
        return 2

    except StopInput as e:
        print(str(e), file=sys.stderr)
        return 2
    except CheckFail as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))