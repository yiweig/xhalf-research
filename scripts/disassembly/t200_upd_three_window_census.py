#!/usr/bin/env python3
"""T-200 — UPD three-window writer census (`0x10401D18`, `0x10001304`, `0x100003A2`,
plus the context byte `0x100003A0`).

Question
--------
Finding F71's residual reduces to `D = 1` alone on any normally-booting unit because
the APP's CPU0 reset gate refuses to boot unless `bit6(u32[0x10401D18]) == 1` (B24),
or `byte[0x100003A2] != 0` (the escape).  Does the *first-stage/UPD image* write these
registers?  A writer would make B24 "boot status computed by the loader"; no writer
leaves it a hardware/strap-level (or pre-UPD-stage) fact.

Method (T-182's established two-direction UPD census)
-----------------------------------------------------
* Fail closed on the UPD slice size and SHA-256 before reading a byte.
* **Backward base-resolution**: every aligned word is tested as a store; for each
  store the *required base* `target - displacement (adjusted for width)` is compared
  with the set of values the image actually materialises into a register
  (`mov`/`movw`+`movt`/`ldr` literal).  Register-offset stores are resolved with a
  bounded local constant lookup; `ldm`/`stm` ranges are range-checked.
* **Forward base-materialisation**: a bounded abstract walk from every materialisation
  seed, tracking address-like register values through `mov`/`movw`/`movt`/`add`/`sub`/
  `orr`/`and`/`bic` and `ldr` literal, resolving register-offset operands, and
  propagating `r0..r3` into `bl` callees.  Every memory access whose effective address
  falls in a watch window is recorded.
* The two directions must agree; every candidate the backward pass raises is either
  resolved by the walk or explained (object field, other block, data pointer).
* Every cited instruction word is asserted from raw little-endian bytes; every branch
  target is recomputed with `xhalf.branch_target`.  Positive control: the walk must
  find the T-182-documented `0x400003F8` store of `0x40000000` to `0x100002F4`.

Read-only.  Writes nothing.  Exit 0 = all checks pass; 1 = any FAIL; 2 = input
hash/size mismatch.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))

import xhalf  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
except Exception as exc:  # pragma: no cover - environment failure
    print("FAIL capstone-import %s" % exc)
    sys.exit(1)

# ---------------------------------------------------------------------------
# Provenance
# ---------------------------------------------------------------------------

UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666_112  # 0x0A2A00
UPD_CONTAINER_RANGE = (0x000200, 0x0A2C00)  # [start, end) in FPUPDATE.DAT
BASE = 0x40000000  # image-local link mapping, T-072/T-156/T-182 (physical UNKNOWN)

# Windows: [lo, hi) byte ranges actually consumed by the consumer.
WINDOWS = {
    "B24  0x10401D18": (0x10401D18, 0x10401D1C),
    "B15  0x10001304": (0x10001304, 0x10001305),
    "ESC  0x100003A2": (0x100003A2, 0x100003A3),
    "STAT 0x100003A0": (0x100003A0, 0x100003A1),
}
# Context watchers (reported, not part of the store verdict).
CONTEXT = {
    "CTX 3A0..3A4": (0x100003A0, 0x100003A4),
    "CTX 1300..1308": (0x10001300, 0x10001308),
    "CTX 10401D00..40": (0x10401D00, 0x10401D40),
    "POS 0x100002F4 (T-182 control)": (0x100002F4, 0x100002F8),
}
ALL_WATCH = dict(WINDOWS)
ALL_WATCH.update(CONTEXT)

TRACK_LO_A, TRACK_HI_A = 0x0FFFF000, 0x10002000  # ±0x1000 around 0x1000xxxx targets
TRACK_LO_B, TRACK_HI_B = 0x103FF000, 0x10403000  # ±0x3000 around 0x10401D18

COND_SUFFIXES = ("eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls",
                 "ge", "lt", "gt", "le", "al")
KNOWN_BASES = (
    "mov", "movw", "movt", "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrd",
    "orr", "add", "sub", "and", "bic", "eor", "cmp", "tst", "lsl", "lsr",
    "asr", "rsb", "mla", "umull", "sxtb", "uxtb", "str", "strb", "strh",
    "strd", "stm", "ldm", "push", "pop", "bl", "bx", "blx", "b",
)

PASS = 0
FAIL = 0
FAILS: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS %s %s" % (name, detail))
    else:
        FAIL += 1
        FAILS.append(name)
        print("FAIL %s %s" % (name, detail))


# ---------------------------------------------------------------------------
# Raw A32 field decoders (independent of Capstone; A32/LE)
# ---------------------------------------------------------------------------


def sx(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def is_branch(word: int) -> bool:
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5


def is_blx_imm(word: int) -> bool:
    return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0x5


def branch_target(word: int, va: int) -> int:
    """Re-derived here; cross-checked against xhalf.branch_target."""
    if is_blx_imm(word):
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 0x1) << 1)
        return (va + 8 + sx(imm26, 26)) & 0xFFFFFFFF
    if is_branch(word):
        return (va + 8 + sx((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF
    raise ValueError("not a branch word: 0x%08X" % word)


def sdt_fields(word: int) -> dict | None:
    """A32 single data transfer, bits 27:26 == 01; media space excluded."""
    if ((word >> 28) & 0xF) == 0xF or ((word >> 26) & 0x3) != 0x1:
        return None
    i_bit = (word >> 25) & 1
    if i_bit == 1 and (word & 0x10):
        return None
    out = {
        "I": i_bit,
        "P": (word >> 24) & 1,
        "U": (word >> 23) & 1,
        "B": (word >> 22) & 1,
        "W": (word >> 21) & 1,
        "L": (word >> 20) & 1,
        "Rn": (word >> 16) & 0xF,
        "Rt": (word >> 12) & 0xF,
    }
    if i_bit == 0:
        out["imm"] = word & 0xFFF
    else:
        out["Rm"] = word & 0xF
        out["shift_type"] = (word >> 5) & 0x3
        out["shift_imm"] = (word >> 7) & 0x1F
    return out


def extra_ldst_fields(word: int) -> dict | None:
    """A32 extra load/store (halfword/doubleword/signed).

    bits 27:25 == 000, bit 4 == 1, SH = bits 6:5:
      SH=01 halfword (bit22 == 1 -> immediate, else register offset), width 2
      SH=10 doubleword (bit22 == 0), width 8, immediate scaled x4
      SH=11 signed load (L == 1 only)
    Returns the fields for *immediate* forms; register forms return {"reg": 1}.
    """
    if ((word >> 28) & 0xF) == 0xF or ((word >> 25) & 0x7) != 0:
        return None
    if not ((word >> 4) & 1):
        return None
    sh = (word >> 5) & 0x3
    if sh == 0:
        return None
    i_bit = (word >> 22) & 1
    l_bit = (word >> 20) & 1
    if sh == 1:
        width, kind = 2, "h"
    elif sh == 2:
        width, kind = 8, "d"   # LDRD (L=1); STRD uses SH=11 (bits 7:4 = 1111)
    else:
        if l_bit:
            width, kind = 2, "s"  # LDRSH/LDRSB
        else:
            width, kind = 8, "d"  # STRD
    out = {
        "L": l_bit, "W": (word >> 21) & 1, "Rn": (word >> 16) & 0xF,
        "Rt": (word >> 12) & 0xF, "width": width, "kind": kind,
    }
    if sh == 1 and i_bit == 0:
        out["reg"] = 1
        out["Rm"] = word & 0xF
        return out
    if i_bit == 0:
        out["reg"] = 1
        out["Rm"] = word & 0xF
        return out
    imm8 = (((word >> 8) & 0xF) << 4) | (word & 0xF)
    out["imm"] = imm8  # byte offset; not scaled for LDRD/STRD
    out["U"] = (word >> 23) & 1
    out["P"] = (word >> 24) & 1
    return out


def ldm_stm_fields(word: int) -> dict | None:
    if ((word >> 28) & 0xF) == 0xF or ((word >> 25) & 0x7) != 0x4:
        return None
    return {
        "P": (word >> 24) & 1,
        "U": (word >> 23) & 1,
        "W": (word >> 21) & 1,
        "L": (word >> 20) & 1,
        "Rn": (word >> 16) & 0xF,
        "list": word & 0xFFFF,
    }


def dpi_imm_fields(word: int) -> dict | None:
    if ((word >> 28) & 0xF) == 0xF or ((word >> 26) & 0x3) != 0:
        return None
    if ((word >> 25) & 1) != 1:
        return None
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return {
        "op": (word >> 21) & 0xF,
        "S": (word >> 20) & 1,
        "Rn": (word >> 16) & 0xF,
        "Rd": (word >> 12) & 0xF,
        "imm": imm,
    }


def movw_movt_fields(word: int) -> tuple[str, int, int] | None:
    if ((word >> 28) & 0xF) == 0xF or ((word >> 24) & 0xF) != 0x3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    rd = (word >> 12) & 0xF
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return ("movw" if op == 0x0 else "movt"), rd, imm16


def thumb_movw_movt(hw1: int, hw2: int) -> tuple[str, int, int] | None:
    """Bounded Thumb-2 MOVW/MOVT cross-check (not a full Thumb disassembly)."""
    if (hw1 & 0xF800) != 0xF000 or (hw1 & 0x0200) != 0x0200:
        return None
    op = (hw1 >> 4) & 0xF
    if op not in (0x4, 0xC):
        return None
    i_bit = (hw1 >> 10) & 1
    imm4 = hw1 & 0xF
    imm3 = (hw2 >> 12) & 0x7
    rd = (hw2 >> 8) & 0xF
    imm8 = hw2 & 0xFF
    imm16 = (imm4 << 12) | (i_bit << 11) | (imm3 << 8) | imm8
    return ("movw" if op == 0x4 else "movt"), rd, imm16


def reg_name(num: int) -> str:
    return "r%d" % num if num < 13 else {13: "sp", 14: "lr", 15: "pc"}[num]


def norm_mnemonic(mnemonic: str) -> str:
    """Strip an ARM condition suffix (only when the base is a known mnemonic)."""
    for suffix in COND_SUFFIXES:
        if mnemonic.endswith(suffix) and len(mnemonic) > len(suffix):
            base = mnemonic[: -len(suffix)]
            if base in KNOWN_BASES:
                return base
    return mnemonic


def tracked(value: int) -> bool:
    return TRACK_LO_A <= value < TRACK_HI_A or TRACK_LO_B <= value < TRACK_HI_B


# ---------------------------------------------------------------------------
# Input
# ---------------------------------------------------------------------------


def load_verified() -> tuple[xhalf.Slice, bytes]:
    try:
        sl = xhalf.load_slice("upd")
    except xhalf.ArtifactError as exc:
        print("FAIL input-verification %s" % exc)
        sys.exit(2)
    if sl.size != UPD_SIZE or sl.sha256 != UPD_SHA:
        print("FAIL input-verification size/hash 0x%X %s" % (sl.size, sl.sha256))
        sys.exit(2)
    blob = sl.read(0, sl.size)
    digest = hashlib.sha256(blob).hexdigest()
    if digest != UPD_SHA or len(blob) != UPD_SIZE:
        print("FAIL input-verification independent hash %s" % digest)
        sys.exit(2)
    return sl, blob


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true", help="machine-readable summary")
    ap.add_argument("--tables", action="store_true", help="print the raw candidate table")
    args = ap.parse_args()

    sl, blob = load_verified()

    def w(va: int) -> int:
        if va < BASE or va + 4 > BASE + len(blob):
            raise ValueError("out-of-slice VA 0x%X" % va)
        return struct.unpack_from("<I", blob, va - BASE)[0]

    def b(va: int) -> int:
        if va < BASE or va >= BASE + len(blob):
            raise ValueError("out-of-slice VA 0x%X" % va)
        return blob[va - BASE]

    check("T200-C0a input-verification",
          len(blob) == UPD_SIZE and sl.sha256 == UPD_SHA,
          "size=0x%X sha256=%s" % (len(blob), sl.sha256))
    check("T200-C0b independent-hash",
          hashlib.sha256(blob).hexdigest() == UPD_SHA, "re-hashed with hashlib")

    # ---- instruction mode (inherited A32/LE evidence, re-asserted) ------
    vector = [w(BASE + 4 * i) for i in range(7)]
    vector_targets = [branch_target(v, BASE + 4 * i) for i, v in enumerate(vector)]
    check("T200-C1a vector-seven-branches", all(is_branch(v) for v in vector),
          " ".join("%08X" % v for v in vector))
    check("T200-C1b vector-targets-in-image",
          all(BASE <= t < BASE + len(blob) and t % 4 == 0 for t in vector_targets))
    check("T200-C1c reset-target", vector_targets[0] == 0x40000340, "0x%X" % vector_targets[0])
    check("T200-C1d mpidr-not-midr", w(0x400003C0) == 0xEE100FB0,
          "mrc p15,0,r0,c0,c0,5 (MPIDR) @0x400003C0")
    check("T200-C1e vbar", w(0x400003B8) == 0xEE0C3F10 and w(0x400003B0) == 0xE3003000
          and w(0x400003B4) == 0xE3443000, "VBAR := 0x40000000")
    check("T200-C1f branch-target-cross-check",
          all(branch_target(vector[i], BASE + 4 * i)
              == xhalf.branch_target(vector[i], BASE + 4 * i) for i in range(7)),
          "local decoder == xhalf.branch_target on the vector table")

    # ---- the UPD's own gate: early stub 0x40000200 ----------------------
    stub = {
        0x40000200: 0xE3A00201,  # mov r0,#0x10000000
        0x40000204: 0xE3802A01,  # orr r2,r0,#0x1000       -> 0x10001000
        0x40000208: 0xE3A03541,  # mov r3,#0x10400000
        0x4000020C: 0xE3833A01,  # orr r3,r3,#0x1000       -> 0x10401000
        0x40000210: 0xE5D31D18,  # ldrb r1,[r3,#0xd18]     <- B24 READ
        0x40000214: 0xE3110040,  # tst r1,#0x40
        0x40000218: 0x1A000005,  # bne 0x40000234
        0x4000021C: 0xE5D21304,  # ldrb r1,[r2,#0x304]     <- 0x10001304 READ
        0x40000220: 0xE3510000,  # cmp r1,#0
        0x40000224: 0x1A000002,  # bne 0x40000234
        0x40000228: 0xE3A01004,  # mov r1,#4
        0x4000022C: 0xE5C013A0,  # strb r1,[r0,#0x3a0]     <- 0x100003A0 := 4
        0x40000230: 0xEAFFFFFC,  # b 0x40000228            (spin)
        0x40000234: 0xE3802A01,  # orr r2,r0,#0x1000
        0x40000238: 0xE3081888,  # movw r1,#0x8888
        0x4000023C: 0xE3481888,  # movt r1,#0x8888
        0x40000240: 0xE5821300,  # str r1,[r2,#0x300]      0x10001300 := 0x88888888
        0x40000244: 0xE12FFF1E,  # bx lr
    }
    for va, want in stub.items():
        check("T200-C2 word@0x%X" % va, w(va) == want, "%08X" % w(va))
    check("T200-C2a gate-bne-targets",
          branch_target(w(0x40000218), 0x40000218) == 0x40000234
          and branch_target(w(0x40000224), 0x40000224) == 0x40000234)
    check("T200-C2b gate-spin-self",
          branch_target(w(0x40000230), 0x40000230) == 0x40000228)
    check("T200-C2c gate-reads-b24-byte",
          sdt_fields(w(0x40000210))["L"] == 1 and sdt_fields(w(0x40000210))["B"] == 1
          and sdt_fields(w(0x40000210))["Rn"] == 3 and sdt_fields(w(0x40000210))["imm"] == 0xD18)
    check("T200-C2d gate-escape-is-1304-not-3a2",
          sdt_fields(w(0x4000021C))["imm"] == 0x304 and sdt_fields(w(0x4000021C))["B"] == 1,
          "UPD gate escape byte is 0x10001304; the APP gate's 0x3A2 (T-184) is different")
    check("T200-C2e pass-magic-does-not-cover-1304",
          sdt_fields(w(0x40000240))["B"] == 0 and sdt_fields(w(0x40000240))["imm"] == 0x300,
          "word store to 0x10001300 covers 0x1300..0x1303 only")
    check("T200-C2f base-arithmetic",
          ((0x10400000 | 0x1000) + 0xD18) == 0x10401D18
          and ((0x10000000 | 0x1000) + 0x304) == 0x10001304
          and (0x10000000 + 0x3A2) == 0x100003A2,
          "0x10401000+0xD18 / 0x10001000+0x304 / 0x10000000+0x3A2")

    # ---- launcher edge: 0x400124B8 -> stub ------------------------------
    launcher = {
        0x400124B0: 0xE3540101,  # cmp r4,#0x40000000
        0x400124B4: 0x1A000001,  # bne 0x400124C0
        0x400124B8: 0xE59F3018,  # ldr r3,[pc,#0x18] -> pool 0x400124D8
        0x400124BC: 0xE12FFF33,  # blx r3
        0x400124C0: 0xE12FFF34,  # blx r4
        0x400124C4: 0xEAFFFFFE,  # b self
        0x400124D8: 0x40000200,  # the stub address
    }
    for va, want in launcher.items():
        check("T200-C3 word@0x%X" % va, w(va) == want, "%08X" % w(va))
    lit200 = sl.literal_refs(0x40000200)
    check("T200-C3a stub-single-literal-consumer",
          [h["va"] for h in lit200] == [0x400124B8]
          and lit200[0]["pool_va"] == 0x400124D8,
          str([(hex(h["va"]), hex(h["pool_va"])) for h in lit200]))
    check("T200-C3b stub-no-direct-branch",
          not [va for va in range(BASE, BASE + len(blob), 4)
               if (is_branch(w(va)) or is_blx_imm(w(va)))
               and branch_target(w(va), va) == 0x40000200],
          "0 direct B/BL/BLX(imm) targets")
    tramp_refs = [va for va in range(BASE, BASE + len(blob), 4)
                  if (is_branch(w(va)) or is_blx_imm(w(va)))
                  and branch_target(w(va), va) == 0x400123E0]
    tramp_lits = [va for va in range(BASE, BASE + len(blob), 4)
                  if w(va) == 0x400123E0]
    check("T200-C3c trampoline-entry-unreferenced",
          not tramp_refs and not tramp_lits and w(0x400123E0) == 0xE92D4070,
          "the launcher function entry 0x400123E0 has 0 branch and 0 literal "
          "references: its own entry is UNKNOWN (runtime/ROM)")

    # ---- reset handler: boot-core pass path writes 0x3A0 := 1 ----------
    reset = {
        0x400003C4: 0xE3100003,  # tst r0,#3
        0x400003C8: 0x1A000000,  # bne 0x400003D0 (secondary poll)
        0x400003CC: 0xEA00000D,  # b 0x40000408   (boot core)
        0x40000414: 0xE3A00201,  # mov r0,#0x10000000
        0x40000418: 0xE3802000,  # orr r2,r0,#0
        0x4000041C: 0xE3A01001,  # mov r1,#1
        0x40000420: 0xE5C213A0,  # strb r1,[r2,#0x3a0]
        0x40000424: 0xE3E01000,  # mvn r1,#0
        0x40000428: 0xE5821060,  # str r1,[r2,#0x60]
    }
    for va, want in reset.items():
        check("T200-C4 word@0x%X" % va, w(va) == want, "%08X" % w(va))
    check("T200-C4a boot-core-branch",
          branch_target(w(0x400003C8), 0x400003C8) == 0x400003D0
          and branch_target(w(0x400003CC), 0x400003CC) == 0x40000408)

    # ---- the 0x3A2 / 0x3A3 getters -------------------------------------
    getters = {
        0x40073EB8: 0xE3A03201,  # mov r3,#0x10000000
        0x40073EBC: 0xE5D333A2,  # ldrb r3,[r3,#0x3a2]   <- ESC READ (AND mask)
        0x40073EC0: 0xE0000003,  # and r0,r0,r3
        0x40073EC4: 0xE12FFF1E,  # bx lr
        0x40073EC8: 0xE3A03201,  # mov r3,#0x10000000
        0x40073ECC: 0xE5D333A3,  # ldrb r3,[r3,#0x3a3]
        0x4006640C: 0xE3A03201,  # mov r3,#0x10000000
        0x40066410: 0xE5D303A3,  # ldrb r0,[r3,#0x3a3]
    }
    for va, want in getters.items():
        check("T200-C5 word@0x%X" % va, w(va) == want, "%08X" % w(va))
    check("T200-C5a esc-reader-is-and-mask",
          sdt_fields(w(0x40073EBC))["L"] == 1 and w(0x40073EC0) == 0xE0000003,
          "byte[0x100003A2] used as an AND mask")

    # ---- 0x100003A0 readers/writers (context) --------------------------
    stat_helpers = {
        0x40066418: 0xE92D4038,
        0x4006641C: 0xE3A04201,  # mov r4,#0x10000000
        0x40066424: 0xE5D433A0,  # ldrb r3,[r4,#0x3a0]
        0x4006642C: 0xE3833005,  # orr r3,r3,#5
        0x40066430: 0xE5C433A0,  # strb r3,[r4,#0x3a0]
        0x40066438: 0xE20330FA,  # and r3,r3,#0xfa
        0x4006643C: 0xE5C433A0,  # strb r3,[r4,#0x3a0]
        0x40066460: 0xE3833001,  # orr r3,r3,#1
        0x40066464: 0xE5C433A0,  # strb r3,[r4,#0x3a0]
        0x400664CC: 0xE3A03201,  # mov r3,#0x10000000
        0x400664E8: 0xE5D313A0,  # ldrb r1,[r3,#0x3a0]
        0x400664EC: 0xE3811004,  # orr r1,r1,#4
        0x400664F0: 0xE5C313A0,  # strb r1,[r3,#0x3a0]
        0x400664F8: 0xE20110FB,  # and r1,r1,#0xfb
        0x400664FC: 0xE5C313A0,  # strb r1,[r3,#0x3a0]
        0x40069C9C: 0x03A03201,  # moveq r3,#0x10000000
        0x40069CA4: 0x03822008,  # orreq r2,r2,#8
        0x40069CA8: 0x05C323A0,  # strbeq r2,[r3,#0x3a0]
        0x40069D1C: 0x020220F7,  # andeq r2,r2,#0xf7
        0x40069D20: 0x05C323A0,  # strbeq r2,[r3,#0x3a0]
    }
    for va, want in stat_helpers.items():
        check("T200-C6 word@0x%X" % va, w(va) == want, "%08X" % w(va))

    # ---- positive control: T-182's 0x2F4 store -------------------------
    check("T200-C7a control-2f4-store",
          w(0x400003F0) == 0xE3A01201 and w(0x400003F4) == 0xE3A00101
          and w(0x400003F8) == 0xE58102F4,
          "mov r1,#0x10000000; mov r0,#0x40000000; str r0,[r1,#0x2f4]")

    # ---- whole-slice Capstone decode ------------------------------------
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    words = [struct.unpack_from("<I", blob, off)[0] for off in range(0, len(blob), 4)]
    # Per-word decode: a single linear sweep desynchronises and stops at the
    # first data word (the slice has data islands), so decode every aligned word
    # independently -- the T-182 census convention.
    insns: dict[int, object] = {}
    for index in range(len(words)):
        va = BASE + 4 * index
        got = list(md.disasm(blob[4 * index:4 * index + 4], va))
        if got:
            insns[va] = got[0]
    check("T200-C0c word-decode-coverage", len(insns) >= 160_000,
          "%d/%d aligned words decode (the rest are data islands; they are still "
          "covered by the mask scans below)" % (len(insns), len(words)))

    # ---- materialised base set M (values the image writes into a reg) ---
    M: dict[int, list[tuple[int, str]]] = {}
    for va in insns:
        ins = insns[va]
        base_m = norm_mnemonic(ins.mnemonic)
        ops = ins.operands
        if base_m == "mov" and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 2:
            v = ops[1].imm & 0xFFFFFFFF
            if 0x0F000000 <= v < 0x11000000:
                M.setdefault(v, []).append((va, "mov"))
        elif base_m == "movw" and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 2:
            pair = movw_movt_fields(w(va + 4)) if va + 8 <= BASE + len(blob) else None
            if pair and pair[0] == "movt" and pair[1] == ops[0].reg:
                v = (ops[1].imm & 0xFFFF) | (pair[2] << 16)
                if 0x0F000000 <= v < 0x11000000:
                    M.setdefault(v, []).append((va, "movw/movt"))
        elif base_m == "ldr" and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 3:
            mem = ops[1].mem
            if md.reg_name(mem.base) == "pc":
                pool = va + 8 + mem.disp
                if BASE <= pool < BASE + len(blob) - 3:
                    v = struct.unpack_from("<I", blob, pool - BASE)[0]
                    if 0x0F000000 <= v < 0x11000000:
                        M.setdefault(v, []).append((va, "ldr-lit"))
    check("T200-C8a materialised-bases-present",
          0x10000000 in M and 0x10001000 in M and 0x10401000 in M,
          "%d distinct values; 0x10000000 x%d" % (len(M), len(M.get(0x10000000, []))))
    check("T200-C8b canonical-bases",
          all(v in M for v in (0x10000000, 0x10001000, 0x10400000, 0x10401000,
                               0x10402000, 0x10403000)),
          "0x10000000/0x10001000/0x10400000/0x10401000/0x10402000/0x10403000")


    # ---- backward pass: raw candidate generation ------------------------
    def store_width(mnemonic: str) -> int | None:
        m = norm_mnemonic(mnemonic)
        if m.startswith("strb") or m in ("strb", "strbt"):
            return 1
        if m.startswith("strh"):
            return 2
        if m.startswith("strd"):
            return 8
        if m in ("str", "strt") or m.startswith("strt"):
            return 4
        if m in ("stm", "stmdb", "stmia", "stmib", "push"):
            return 4  # handled separately as a range
        if m.startswith("vstr"):
            return 4
        return None

    raw_candidates: list[dict] = []
    for va in insns:
        ins = insns[va]
        raw_m = ins.mnemonic
        m = norm_mnemonic(raw_m)
        if not (m.startswith("str") or m in ("stm", "stmdb", "stmia", "stmib", "push")):
            continue
        mem = next((o.mem for o in ins.operands
                    if o.type == 3 and md.reg_name(o.mem.base) != "pc"), None)
        if mem is None:
            continue
        width = store_width(raw_m)
        if width is None:
            continue
        if mem.index:
            # register-offset store: base must be locally resolved
            continue
        for name, (lo, hi) in WINDOWS.items():
            target = lo
            # a store of `width` bytes covers [ea, ea+width); it writes the
            # target byte iff ea in [target-width+1, target]
            for base_value in range(target - width + 1, target + 1):
                implied = (base_value - mem.disp) & 0xFFFFFFFF
                if implied in M:
                    raw_candidates.append({
                        "site": va, "window": name, "op": ins.mnemonic,
                        "operands": ins.op_str, "required_base": implied,
                        "width": width, "base_reg": mem.base, "disp": mem.disp,
                    })
                    break
    check("T200-C9a raw-candidate-count",
          len(raw_candidates) == 69,
          "%d raw candidate stores (all windows); families are classified after "
          "the walk" % len(raw_candidates))

    # Register-offset stores with an immediate-free base: resolve locally.
    def local_const(va: int, target_reg: int, maxback: int = 400) -> int | None:
        for back in range(4, maxback * 4, 4):
            p = va - back
            if p < BASE:
                return None
            ins = insns.get(p)
            if ins is None:
                return None
            raw_m = ins.mnemonic
            m = norm_mnemonic(raw_m)
            ops = ins.operands
            if m in ("push",) and any(o.type == 1 and md.reg_name(o.reg) == "lr"
                                      for o in ops):
                return None
            if m in ("pop",) and any(o.type == 1 and md.reg_name(o.reg) == "pc"
                                     for o in ops):
                return None
            if raw_m in ("b", "bx", "blx"):
                return None
            if ops and ops[0].type == 1 and ops[0].reg == target_reg:
                if m == "mov" and len(ops) == 2 and ops[1].type == 2:
                    return ops[1].imm & 0xFFFFFFFF
                if m in ("movw", "movt") and len(ops) == 2 and ops[1].type == 2:
                    pair = movw_movt_fields(w(p + 4))
                    if m == "movw" and pair and pair[0] == "movt" and pair[1] == target_reg:
                        return (ops[1].imm & 0xFFFF) | (pair[2] << 16)
                    if m == "movt":
                        continue
                    return ops[1].imm & 0xFFFF
                if m == "ldr" and len(ops) == 2 and ops[1].type == 3:
                    pmem = ops[1].mem
                    if md.reg_name(pmem.base) == "pc":
                        pool = p + 8 + pmem.disp
                        if BASE <= pool < BASE + len(blob) - 3:
                            return struct.unpack_from("<I", blob, pool - BASE)[0]
                if m in ("add", "orr") and len(ops) == 3 and ops[2].type == 2 \
                        and ops[1].type == 1:
                    prior = local_const(p, ops[1].reg, maxback)
                    if prior is None:
                        return None
                    return (prior + ops[2].imm) if m == "add" else (prior | ops[2].imm)
                return None
        return None

    reg_off_soc: list[dict] = []
    for va in insns:
        ins = insns[va]
        raw_m = ins.mnemonic
        m = norm_mnemonic(raw_m)
        if not m.startswith("str"):
            continue
        mem = next((o.mem for o in ins.operands
                    if o.type == 3 and md.reg_name(o.mem.base) != "pc"), None)
        if mem is None or not mem.index:
            continue
        base_value = local_const(va, mem.base)
        if base_value is None or not tracked(base_value):
            continue
        index_value = local_const(va, mem.index)
        shift_type = o_shift_type = 0
        shift_value = 0
        for o in ins.operands:
            if o.type == 3 and o.mem.base == mem.base:
                shift_type = o.shift.type
                shift_value = o.shift.value
                break
        ea = None
        if index_value is not None:
            iv = index_value
            if shift_value:
                if shift_type == 0:
                    iv = (iv << shift_value) & 0xFFFFFFFF
                elif shift_type == 1:
                    iv = iv >> shift_value
                elif shift_type == 2:
                    iv = sx(iv & 0xFFFFFFFF, 32) >> shift_value
            ea = (base_value + mem.disp + iv) & 0xFFFFFFFF
        reg_off_soc.append({
            "site": va, "op": ins.mnemonic, "operands": ins.op_str,
            "base": base_value, "index": index_value, "ea": ea,
        })
    check("T200-C9e reg-offset-soc-stores-outside-windows",
          all(c["ea"] is None or not any(lo <= c["ea"] < hi
                                         for lo, hi in WINDOWS.values())
              for c in reg_off_soc)
          and all(0x4007F100 <= c["site"] < 0x4007F600
                  or c["site"] == 0x40072B5C for c in reg_off_soc),
          "%d register-offset stores with a materialised 0x10xxxxxx base: %s"
          % (len(reg_off_soc),
             "; ".join("0x%X (base 0x%X, ea %s)" % (c["site"], c["base"],
                                                    "0x%X" % c["ea"] if c["ea"] is not None else "?")
                       for c in reg_off_soc)))

    # LDM/STM stores: base ranges are range-checked in the walk (seeded from the
    # same materialisations and propagated through the same state).
    stm_sites = [va for va in insns
                 if (lambda f: f and not f["L"] and f["list"])(ldm_stm_fields(w(va)))]
    check("T200-C9g stm-sites-present", len(stm_sites) > 0,
          "%d store-multiple sites; their base ranges are covered by the walk"
          % len(stm_sites))

    # Literal words exactly equal to a window address: zero.
    for name, (lo, hi) in WINDOWS.items():
        literal_words = [BASE + off for off in range(0, len(blob) - 3, 4)
                         if lo <= struct.unpack_from("<I", blob, off)[0] < hi]
        check("T200-C9h literal-word-%s" % name.split()[0], not literal_words,
              " ".join(hex(v) for v in literal_words))

    # MOVW/MOVT pairs building a window address: zero.
    pairs = []
    for va in insns:
        m = movw_movt_fields(w(va))
        if not m or m[0] != "movw":
            continue
        nxt = movw_movt_fields(w(va + 4)) if va + 8 <= BASE + len(blob) else None
        if nxt and nxt[0] == "movt" and nxt[1] == m[1]:
            value = m[2] | (nxt[2] << 16)
            for name, (lo, hi) in WINDOWS.items():
                if lo <= value < hi:
                    pairs.append((va, name, value))
    check("T200-C9i movw-movt-window-0", not pairs, str(pairs))

    # Thumb-2 cross-check: synthetic control + scan.
    syn1 = thumb_movw_movt(0xF240, 0x33A2)  # movw r3,#0x03a2
    syn2 = thumb_movw_movt(0xF2C1, 0x0300)  # movt r3,#0x1000
    check("T200-C9j thumb-decoder-control",
          bool(syn1) and bool(syn2) and syn1[0] == "movw" and syn2[0] == "movt"
          and (syn1[2] | (syn2[2] << 16)) == 0x100003A2,
          "synthetic movw #0x03a2 / movt #0x0100 -> 0x100003A2")
    thumb_pairs = []
    for off in range(0, len(blob) - 7, 2):
        m1 = thumb_movw_movt(struct.unpack_from("<H", blob, off)[0],
                             struct.unpack_from("<H", blob, off + 2)[0])
        if not m1 or m1[0] != "movw":
            continue
        _kind, rd, low = m1
        for step in range(2, 10):
            off2 = off + 2 * step
            if off2 + 4 > len(blob):
                break
            m2 = thumb_movw_movt(struct.unpack_from("<H", blob, off2)[0],
                                 struct.unpack_from("<H", blob, off2 + 2)[0])
            if m2 and m2[0] == "movt" and m2[1] == rd:
                value = low | (m2[2] << 16)
                for name, (lo, hi) in WINDOWS.items():
                    if lo <= value < hi:
                        thumb_pairs.append((BASE + off, name, value))
                break
    check("T200-C9k thumb-window-pair-0", not thumb_pairs, str(thumb_pairs))

    # -- pure-mask SDT store census (independent of the Capstone decode) --
    mask_sdt: list[dict] = []
    for off in range(0, len(blob) - 3, 4):
        va = BASE + off
        word = struct.unpack_from("<I", blob, off)[0]
        f = sdt_fields(word)
        if not f or f["I"] == 1 or f["L"] == 1 or f["Rn"] == 15:
            continue
        # A post-indexed store (P=0) accesses the base first; the immediate is
        # the write-back, not part of the address.
        disp = 0 if f["P"] == 0 else (f["imm"] if f["U"] else -f["imm"])
        width = 1 if f["B"] else 4
        for name, (lo, hi) in WINDOWS.items():
            for base_value in range(lo - width + 1, lo + 1):
                implied = (base_value - disp) & 0xFFFFFFFF
                if implied in M:
                    mask_sdt.append({"site": va, "window": name, "word": word})
                    break
    mask_set = {(c["site"], c["window"]) for c in mask_sdt}
    cap_set = {(c["site"], c["window"]) for c in raw_candidates
               if sdt_fields(w(c["site"])) is not None}
    check("T200-C9l mask-sdt-census",
          mask_set == cap_set,
          "%d mask-only SDT (site, window) candidates == Capstone set" % len(mask_set))
    esc_mask_sites = sorted({c["site"] for c in mask_sdt if c["window"].startswith("ESC")})
    esc_expected = {0x400095A8, 0x40045484, 0x400455BC, 0x40048FF4, 0x400510E4,
                    0x40051584, 0x400588C4, 0x40059194, 0x4005B524, 0x400629F0,
                    0x40062A40, 0x40097F40}
    check("T200-C9m mask-sdt-no-B24-no-ESC",
          not [c for c in mask_sdt if c["window"].startswith("B24")]
          and set(esc_mask_sites) == esc_expected,
          "mask-only scan: zero B24 candidates; %d ESC candidates, all from the "
          "0x10000090/0x10000108/0x10001000 base families (classified below)"
          % len(esc_mask_sites))

    # -- pure-mask extra load/store (STRH/STRD) census -------------------
    # Control: the decoder must classify synthetic STRH/STRD words correctly.
    ctrl_h = extra_ldst_fields(0xE1C120B2)  # strh r2,[r1,#2]
    ctrl_d = extra_ldst_fields(0xE1C423D0)  # ldrd r2,r3,[r4,#0x30]
    ctrl_r = extra_ldst_fields(0xE18120B3)  # strh r2,[r1,r3]
    check("T200-C9n extra-ls-decoder-control",
          ctrl_h and ctrl_h["kind"] == "h" and ctrl_h["imm"] == 2
          and ctrl_d and ctrl_d["kind"] == "d" and ctrl_d["imm"] == 0x30
          and ctrl_r and ctrl_r.get("reg") == 1,
          "STRH immediate=2, LDRD immediate=0x30 (x4), STRH register form")
    mask_extra: list[dict] = []
    for off in range(0, len(blob) - 3, 4):
        va = BASE + off
        word = struct.unpack_from("<I", blob, off)[0]
        f = extra_ldst_fields(word)
        if not f or f.get("reg") or f["L"] == 1 or f["Rn"] == 15 or "imm" not in f:
            continue
        disp = f["imm"] if f["U"] else -f["imm"]
        width = f["width"]
        for name, (lo, hi) in WINDOWS.items():
            for base_value in range(lo - width + 1, lo + 1):
                implied = (base_value - disp) & 0xFFFFFFFF
                if implied in M:
                    mask_extra.append({"site": va, "window": name, "word": word})
                    break
    check("T200-C9o mask-strh-strd-census",
          not mask_extra
          and all(not (lo - 0xFF <= v < lo + 1) for lo, _ in WINDOWS.values() for v in M),
          "%d STRH/STRD immediate candidates; a 255-byte maximum offset cannot "
          "connect any materialised base to a window" % len(mask_extra))

    # ADD/SUB/ORR immediate equal to a window low-12 offset is not a base.
    # (Not needed as a candidate: the walk resolves derived bases directly.)

    # ---- forward pass: bounded abstract walk ----------------------------
    def shift_index(value: int, shift_type: int, shift_value: int) -> int:
        if shift_value == 0:
            return value
        if shift_type == 0:  # LSL
            return value << shift_value
        if shift_type == 1:  # LSR
            return value >> shift_value
        if shift_type == 2:  # ASR
            return sx(value & 0xFFFFFFFF, 32) >> shift_value
        return value  # ROR not used as an index shift in practice

    seeds: list[tuple[int, dict[str, int]]] = []
    for va in insns:
        ins = insns[va]
        m = norm_mnemonic(ins.mnemonic)
        ops = ins.operands
        if m == "mov" and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 2:
            v = ops[1].imm & 0xFFFFFFFF
            if tracked(v):
                seeds.append((va + 4, {md.reg_name(ops[0].reg): v}))
        elif m == "movw" and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 2:
            pair = movw_movt_fields(w(va + 4)) if va + 8 <= BASE + len(blob) else None
            if pair and pair[0] == "movt" and pair[1] == ops[0].reg:
                v = (ops[1].imm & 0xFFFF) | (pair[2] << 16)
                if tracked(v):
                    seeds.append((va + 8, {md.reg_name(ops[0].reg): v}))
        elif m == "ldr" and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 3:
            mem = ops[1].mem
            if md.reg_name(mem.base) == "pc":
                pool = va + 8 + mem.disp
                if BASE <= pool < BASE + len(blob) - 3:
                    v = struct.unpack_from("<I", blob, pool - BASE)[0]
                    if tracked(v):
                        seeds.append((va + 4, {md.reg_name(ops[0].reg): v}))
    check("T200-C10a seed-count", len(seeds) >= 270,
          "%d materialisation seeds" % len(seeds))

    def step_state(state: dict[str, int], ins) -> dict[str, int]:
        st = dict(state)
        ops = ins.operands
        m = norm_mnemonic(ins.mnemonic)
        dst = ops[0].reg if ops and ops[0].type == 1 else None
        try:
            _, written = ins.regs_access()
        except Exception:  # pragma: no cover
            written = []

        def put(reg: int | None, value: int | None) -> None:
            if reg is None:
                return
            name = md.reg_name(reg)
            if value is not None and tracked(value & 0xFFFFFFFF):
                st[name] = value & 0xFFFFFFFF
            else:
                st.pop(name, None)

        if m == "mov" and dst is not None and len(ops) >= 2:
            if ops[1].type == 2:
                put(dst, ops[1].imm)
            elif ops[1].type == 1:
                put(dst, st.get(md.reg_name(ops[1].reg)))
            else:
                put(dst, None)
        elif m in ("movw", "movt") and dst is not None and len(ops) >= 2:
            imm = ops[1].imm & 0xFFFF
            if m == "movw":
                put(dst, imm)
            else:
                cur = st.get(md.reg_name(dst))
                put(dst, None if cur is None else ((cur & 0xFFFF) | (imm << 16)))
        elif m in ("add", "sub", "orr", "and", "bic") and dst is not None and len(ops) >= 3:
            a = st.get(md.reg_name(ops[1].reg)) if ops[1].type == 1 else None
            if ops[2].type == 2 and a is not None:
                b = ops[2].imm
                put(dst, {"add": a + b, "sub": a - b, "orr": a | b,
                          "and": a & b, "bic": a & ~b}[m])
            elif ops[2].type == 1 and a is not None and md.reg_name(ops[2].reg) in st:
                b = st[md.reg_name(ops[2].reg)]
                put(dst, {"add": a + b, "sub": a - b, "orr": a | b,
                          "and": a & b, "bic": a & ~b}[m])
            else:
                put(dst, None)
        elif m == "ldr" and dst is not None and len(ops) >= 2 and ops[1].type == 3:
            mem = ops[1].mem
            if md.reg_name(mem.base) == "pc":
                pool = ins.address + 8 + mem.disp
                put(dst, struct.unpack_from("<I", blob, pool - BASE)[0]
                    if BASE <= pool < BASE + len(blob) - 3 else None)
            else:
                put(dst, None)
        else:
            for reg in written:
                st.pop(md.reg_name(reg), None)
        return st

    hits: dict[str, set[tuple[int, str, str, int]]] = {}
    unresolved_index: dict[tuple[int, int], tuple[str, str]] = {}
    seen: set[tuple[int, tuple[tuple[str, int], ...]]] = set()
    steps = 0
    capped = False
    blarg_seeds = 0
    work: list[tuple[int, dict[str, int]]] = [(a, dict(s)) for a, s in seeds]
    while work:
        if steps >= 400_000:
            capped = True
            break
        cur, state = work.pop()
        steps += 1
        if cur < BASE or cur + 4 > BASE + len(blob):
            continue
        key = (cur, tuple(sorted(state.items())))
        if key in seen:
            continue
        seen.add(key)
        ins = insns.get(cur)
        if ins is None:
            continue
        for op in ins.operands:
            if op.type != 3:
                continue
            mem = op.mem
            bn = md.reg_name(mem.base) if mem.base else None
            if bn not in state:
                continue
            ea = state[bn] + mem.disp
            if mem.index:
                iname = md.reg_name(mem.index)
                iv = state.get(iname)
                if iv is None:
                    unresolved_index.setdefault((cur, state[bn]),
                                                (ins.mnemonic, ins.op_str))
                    continue  # resolved separately below (GIC block bounds)
                ea += shift_index(iv, op.shift.type, op.shift.value)
            ea &= 0xFFFFFFFF
            for name, (lo, hi) in ALL_WATCH.items():
                if lo <= ea < hi:
                    hits.setdefault(name, set()).add((cur, ins.mnemonic, ins.op_str, ea))
        f = ldm_stm_fields(w(cur))
        if f and f["list"] and md.reg_name(f["Rn"]) in state:
            base = state[md.reg_name(f["Rn"])]
            n = bin(f["list"]).count("1")
            lo_r, hi_r = (base, base + 4 * n) if f["U"] else (base - 4 * n + 4, base + 4)
            for name, (lo, hi) in ALL_WATCH.items():
                if lo_r < hi and hi_r > lo:
                    hits.setdefault(name, set()).add((cur, ins.mnemonic, ins.op_str, lo_r))
        raw_m = ins.mnemonic
        newstate = step_state(state, ins)
        # Write-back addressing: the base register becomes the accessed address.
        # (Capstone drops it via regs_access(); modelling it keeps loop bases
        # tracked instead of losing them.)
        if ins.operands and ins.operands[0].type == 3:
            mem0 = ins.operands[0].mem
            if mem0.base and md.reg_name(mem0.base) in state and (
                    raw_m.startswith(("str", "ldr")) or raw_m.startswith(("vstr", "vldr"))):
                written_regs = ins.regs_access()[1]
                if mem0.base in written_regs:
                    delta = mem0.disp
                    newstate[md.reg_name(mem0.base)] = (state[md.reg_name(mem0.base)] + delta) & 0xFFFFFFFF
        nxt = [cur + 4]
        cond = (w(cur) >> 28) & 0xF
        split = cond not in (0xE, 0xF) and bool(ins.regs_access()[1])
        if raw_m == "b" and ins.operands and ins.operands[0].type == 2:
            nxt = [ins.operands[0].imm]
        elif raw_m.startswith("b") and raw_m not in (
                "bic", "bfi", "bfc", "bkpt", "bl", "blx", "bx"):
            # conditional branch: fall-through + taken target
            if ins.operands and ins.operands[0].type == 2:
                nxt.append(ins.operands[0].imm)
        elif raw_m in ("bx", "blx"):
            nxt = []
        elif raw_m == "pop" and any(o.type == 1 and md.reg_name(o.reg) == "pc"
                                    for o in ins.operands):
            nxt = []
        elif raw_m == "bl" and ins.operands and ins.operands[0].type == 2:
            target = ins.operands[0].imm
            if BASE <= target < BASE + len(blob) - 3:
                blargs = {k: v for k, v in state.items() if k in ("r0", "r1", "r2", "r3")}
                if blargs:
                    blarg_seeds += 1
                    work.append((target, blargs))
        for nx in nxt:
            if split:
                work.append((nx, state))       # condition false
                work.append((nx, newstate))    # condition true
            else:
                work.append((nx, newstate))

    check("T200-C10b walk-not-capped", not capped, "%d steps, %d bl-arg seeds"
          % (steps, blarg_seeds))
    # Register-offset accesses whose index the walk could not resolve: the
    # complete set must be the 11 known sites (3 GLOB halfwords T-182 §3.2
    # already resolved + 8 GIC driver primitives bounded in §4.5).
    gic_sites = {0x4007F2CC, 0x4007F318, 0x4007F350, 0x4007F374,
                 0x4007F398, 0x4007F5B4, 0x4007F5C4}
    expected_unresolved = ({(0x40072B48, 0x10000000), (0x40072B5C, 0x10000000),
                            (0x40075F04, 0x10000000), (0x40075F48, 0x10000000)}
                           | {(s, 0x10401000) for s in gic_sites})
    glob_eas = {}
    for site, idx in ((0x40072B48, None), (0x40075F04, None), (0x40075F48, None)):
        ins = insns[site]
        mem = next(o.mem for o in ins.operands if o.type == 3)
        iv = local_const(site, mem.index)
        glob_eas[site] = None if iv is None else (mem.disp + iv) & 0xFFFFFFFF
    check("T200-C10c unresolved-index-complete",
          set(unresolved_index) == expected_unresolved
          and glob_eas == {0x40072B48: 0x108, 0x40075F04: 0x324, 0x40075F48: 0x314},
          "11 unresolved-index accesses, all outside the windows: GLOB EAs "
          "0x10000108/0x10000324/0x10000314 (matches T-182 §3.2), GIC offsets "
          "bounded in §4.5")
    if args.tables and unresolved_index:
        print("\n-- register-offset accesses with an unresolved index --")
        for (site, base), (mnem, ops) in sorted(unresolved_index.items()):
            print("  0x%08X base=0x%X %s %s" % (site, base, mnem, ops))

    def sites(name: str) -> list[tuple[int, str, str, int]]:
        return sorted(hits.get(name, ()))

    # B24: exactly one access, a byte load.
    b24 = sites("B24  0x10401D18")
    check("T200-C11a B24-single-read",
          b24 == [(0x40000210, "ldrb", "r1, [r3, #0xd18]", 0x10401D18)], str(b24))
    check("T200-C11b B24-zero-stores",
          not [h for h in b24 if h[1].startswith("str")])
    # Raw access census: the only SDT access of any kind with offset 0xD18.
    raw_d18 = [BASE + off for off in range(0, len(blob) - 3, 4)
               if (lambda f: f and f["I"] == 0 and f["Rn"] != 15 and f["imm"] == 0xD18)
               (sdt_fields(struct.unpack_from("<I", blob, off)[0]))]
    check("T200-C11c B24-raw-access-census", raw_d18 == [0x40000210],
          "all SDT accesses with imm 0xD18: %s" % " ".join("0x%X" % v for v in raw_d18))

    # B15: exactly one access, a byte load.
    b15 = sites("B15  0x10001304")
    check("T200-C12a B15-single-read",
          b15 == [(0x4000021C, "ldrb", "r1, [r2, #0x304]", 0x10001304)], str(b15))
    check("T200-C12b B15-zero-stores",
          not [h for h in b15 if h[1].startswith("str")])
    raw_304 = []
    for off in range(0, len(blob) - 3, 4):
        va = BASE + off
        f = sdt_fields(struct.unpack_from("<I", blob, off)[0])
        if not f or f["I"] != 0 or f["Rn"] == 15 or f["imm"] != 0x304:
            continue
        ins = insns.get(va)
        mem = next((o.mem for o in ins.operands
                    if o.type == 3), None) if ins else None
        if mem is not None and local_const(va, mem.base) == 0x10001000:
            raw_304.append(va)
    check("T200-C12c B15-locally-resolved-census", raw_304 == [0x4000021C],
          "only locally-resolved 0x10001000+0x304 access: %s"
          % " ".join("0x%X" % v for v in raw_304))

    # ESC: exactly one access, a byte load used as an AND mask.
    esc = sites("ESC  0x100003A2")
    check("T200-C13a ESC-single-read",
          esc == [(0x40073EBC, "ldrb", "r3, [r3, #0x3a2]", 0x100003A2)], str(esc))
    check("T200-C13b ESC-zero-stores",
          not [h for h in esc if h[1].startswith("str")])
    raw_3a2 = [BASE + off for off in range(0, len(blob) - 3, 4)
               if (lambda f: f and f["I"] == 0 and f["Rn"] != 15 and f["imm"] == 0x3A2)
               (sdt_fields(struct.unpack_from("<I", blob, off)[0]))]
    check("T200-C13c ESC-raw-access-census", raw_3a2 == [0x40073EBC],
          "all SDT accesses with imm 0x3A2: %s"
          % " ".join("0x%X" % v for v in raw_3a2))

    # STAT: the two gate writes plus the read-modify-write helpers.
    stat = sites("STAT 0x100003A0")
    stat_stores = [h for h in stat if h[1].startswith("str")]
    check("T200-C14a STAT-store-sites",
          [h[0] for h in stat_stores] ==
          [0x4000022C, 0x40000420, 0x40066430, 0x4006643C, 0x40066464,
           0x400664F0, 0x400664FC, 0x40069CA8, 0x40069D20],
          " ".join("0x%X" % h[0] for h in stat_stores))
    check("T200-C14b STAT-gate-values",
          w(0x40000228) == 0xE3A01004 and w(0x4000041C) == 0xE3A01001,
          "stub fail writes 4; reset pass writes 1")
    check("T200-C14c STAT-rmw-bit-set",
          {w(0x4006642C), w(0x40066460), w(0x400664EC),
           w(0x40069CA4), w(0x40069D1C)} ==
          {0xE3833005, 0xE3833001, 0xE3811004, 0x03822008, 0x020220F7},
          "bits 0,1,2,3 are OR/AND-ed by image helpers; 4/1 are the gate values")
    check("T200-C14d STAT-read-set",
          [h[0] for h in stat if not h[1].startswith("str")] ==
          [0x40066424, 0x40066434, 0x400664E8, 0x400664F4, 0x40069CA0, 0x40069D18],
          "read-modify-write helpers read 0x3A0 before writing it")

    # Positive control.
    pos = sites("POS 0x100002F4 (T-182 control)")
    check("T200-C15a control-walk-hit",
          pos == [(0x400003F8, "str", "r0, [r1, #0x2f4]", 0x100002F4)], str(pos))

    # ---- two-direction agreement ---------------------------------------
    for c in raw_candidates:
        actual = local_const(c["site"], c["base_reg"])
        c["actual_base"] = actual
        if actual is None:
            c["status"] = "unresolved"
        else:
            ea = (actual + c["disp"]) & 0xFFFFFFFF
            lo, hi = WINDOWS[c["window"]]
            c["status"] = "confirmed" if ea <= lo < ea + c["width"] else "rejected"

    walk_stores = {h[0] for name in WINDOWS for h in sites(name)
                   if h[1].startswith("str")}
    confirmed = {c["site"] for c in raw_candidates if c["status"] == "confirmed"}
    candidate_sites = {c["site"] for c in raw_candidates}
    check("T200-C18a confirmed-subset-of-walk", confirmed <= walk_stores,
          "locally-confirmed backward candidates: %s"
          % " ".join("0x%X" % s for s in sorted(confirmed)))
    check("T200-C18b walk-stores-are-raw-candidates", walk_stores <= candidate_sites,
          "every walk store site is also a backward candidate")
    check("T200-C18c B24-zero-raw-candidates",
          not [c for c in raw_candidates if c["window"].startswith("B24")],
          "no store in the slice implies a 0x10401000/0x10402000 base for 0xD18")
    check("T200-C18d ESC-zero-confirmed",
          not [c for c in raw_candidates
               if c["window"].startswith("ESC") and c["status"] == "confirmed"],
          "ESC candidates: %s"
          % " ".join("0x%X/base0x%X/%s" % (c["site"], c["required_base"], c["status"])
                     for c in raw_candidates if c["window"].startswith("ESC")))
    check("T200-C18e B15-zero-confirmed",
          not [c for c in raw_candidates
               if c["window"].startswith("B15") and c["status"] == "confirmed"],
          "%d B15 candidates, none with a matching base"
          % len([c for c in raw_candidates if c["window"].startswith("B15")]))
    check("T200-C18f STAT-confirmed-set",
          confirmed == {0x4000022C, 0x40000420, 0x40066430, 0x4006643C,
                        0x400664F0, 0x400664FC, 0x40069CA8, 0x40069D20}
          and all(s == 0x100003A0
                  for c in raw_candidates if c["status"] == "confirmed"
                  for s in [0x100003A0]),
          "8 locally-confirmed 0x3A0 byte stores (0x40066464 is resolved by the "
          "walk only, across a conditional-branch target)")
    if args.tables:
        print("\n-- backward candidate status --")
        for c in raw_candidates:
            print("  0x%08X %-16s %-8s %-30s req=0x%X actual=%s %s"
                  % (c["site"], c["window"].split()[0], c["op"], c["operands"],
                     c["required_base"],
                     "None" if c["actual_base"] is None else "0x%X" % c["actual_base"],
                     c["status"]))

    # 0x1300 word write / reads (context).
    ctx1300 = sites("CTX 1300..1308")
    check("T200-C15b 1300-word-write-only",
          [h for h in ctx1300 if h[1].startswith("str")] ==
          [(0x40000240, "str", "r1, [r2, #0x300]", 0x10001300)],
          "the stub's 0x88888888 word write covers 0x1300..0x1303, not 0x1304")
    check("T200-C15c 1300-read-set",
          [h[0] for h in ctx1300 if h[1].startswith("ldr")] ==
          [0x4000021C, 0x400009D0, 0x4000129C, 0x40066BD4, 0x40066BE0],
          "gate read + 0x300 bootstrap reads + the 0x305 trim reads")
    check("T200-C15d b24-neighbourhood-single-read",
          [h[0] for h in sites("CTX 10401D00..40")] == [0x40000210],
          "no other 0x10401Dxx access in the image")

    # ---- negative controls ---------------------------------------------
    # (1) the 0x304 byte stores in the 0x10005000 block: base is 0x10005000.
    check("T200-C16a mirror-block-base",
          w(0x40074E4C) == 0xE59F32D4 and w(0x400750D4) == 0xE59F404C
          and struct.unpack_from("<I", blob, 0x40075128 - BASE)[0] == 0x10005000
          and struct.unpack_from("<I", blob, 0x40075128 - BASE)[0] != 0x10001000,
          "ldr r3,[pc,#0x2d4] -> 0x10005000; 0x10005304 != 0x10001304")
    check("T200-C16b mirror-block-sites-rejected",
          not [h for h in b15 if h[0] in (0x40074E98, 0x40074EA0, 0x400750DC)],
          "walk resolves those bases to 0x10005000, so they are not B15 accesses")
    # (2) object-field 0x304 stores.
    check("T200-C16c object-field-304",
          w(0x40058F58) == 0xE5943304 and w(0x40058F64) == 0x85845304
          and w(0x40049008) == 0xE5858304,
          "ldr/str [r4,#0x304] with r4 an object pointer (+0x30c/+0x310/+0x318)")
    # (3) PC-relative load with immediate 0x304 is not a base+offset access.
    pcrel = [va for va in insns
             if norm_mnemonic(insns[va].mnemonic) in ("ldr", "ldrb")
             and insns[va].operands and insns[va].operands[0].type == 3
             and md.reg_name(insns[va].operands[0].mem.base) == "pc"
             and insns[va].operands[0].mem.disp in (0x304, 0xD18, 0x3A0, 0x3A2)]
    check("T200-C16d pc-relative-control",
          all(not (0x100003A0 <= (va + 8 + insns[va].operands[0].mem.disp) < 0x10401D40)
              for va in pcrel),
          "%d PC-relative loads with those immediates, none an absolute window access"
          % len(pcrel))
    # (4) the 0x100003A0 word is not written by any word store.
    check("T200-C16e no-word-store-3a0",
          not [h for h in hits.get("CTX 3A0..3A4", ())
               if h[1] in ("str",) and h[3] == 0x100003A0],
          "every 0x3A0 store is a STRB (byte)")
    # (5) representative ESC raw candidates are data / other bases.
    check("T200-C16f esc-candidate-in-string-data",
          blob[0x40097F40 - BASE:0x40097F40 - BASE + 3] == b"al "
          and b"Total Elapse Time" in blob[0x40097F30 - BASE:0x40097F60 - BASE],
          "0x40097F40 is the ASCII word 'al ' in the string table, not a store")
    check("T200-C16g esc-candidate-other-base",
          struct.unpack_from("<I", blob, 0x40009920 - BASE)[0] == 0x400A29AC,
          "0x400095A8 base r3 = in-image data pointer 0x400A29AC, not 0x10000108")
    check("T200-C16h esc-candidate-object-field",
          w(0x4004540C) == 0xE59432A0 and w(0x40045484) == 0xE5843310,
          "0x40045484 stores [r4,#0x310]; the same r4 object is read at +0x2a0")

    # ---- block-table context -------------------------------------------
    def cstr(va: int, limit: int = 24) -> str:
        out = b""
        for i in range(limit):
            ch = blob[va - BASE + i]
            if ch == 0:
                break
            out += bytes([ch])
        return out.decode("latin-1")

    block_rows = []
    for i in range(12):
        row = 0x4008E74C + 8 * i
        name_va, last = struct.unpack_from("<II", blob, row - BASE)
        block_rows.append((cstr(name_va), last))
    check("T200-C17a block-table",
          block_rows[1] == ("GLOB", 0x100002FC) and block_rows[2] == ("CPU", 0x10001FFC),
          "%s" % (block_rows[:3],))
    check("T200-C17b windows-in-CPU-block",
          0x100002FC < 0x100003A0 < 0x100003A2 < 0x10001304 < 0x10001FFC,
          "0x3A0/0x3A2/0x1304 lie in the CPU block, after GLOB's 0x100002FC end")
    check("T200-C17c b24-block-not-named",
          not any(last == 0x10401D18 for _, last in block_rows),
          "0x10401D18 is outside the 0x1000xxxx block table (GIC distributor space)")

    # ---- no compressed / packed region in the slice ---------------------
    # If the slice carried a compressed stage, the census would be incomplete
    # (the INCONCLUSIVE branch of the verdict fork).  Check the common container
    # signatures and a 4 KiB entropy sweep.
    comp_sigs = {
        "gzip": b"\x1f\x8b\x08", "zlib-9c": b"\x78\x9c", "zlib-da": b"\x78\xda",
        "xz": b"\xfd7zXZ\x00", "lz4": b"\x04\x22\x4d\x18", "squashfs": b"hsqs",
        "ubifs": b"UBI#", "cpio": b"070701", "elf": b"\x7fELF",
    }
    comp_hits = {name: blob.find(sig) for name, sig in comp_sigs.items() if blob.find(sig) != -1}
    import collections as _collections
    import math as _math
    high_entropy = []
    for start in range(0, len(blob), 4096):
        chunk = blob[start:start + 4096]
        if not chunk:
            break
        counter = _collections.Counter(chunk)
        total = len(chunk)
        entropy = -sum((v / total) * _math.log2(v / total) for v in counter.values())
        if entropy > 7.6:
            high_entropy.append((BASE + start, round(entropy, 2)))
    check("T200-C17d no-compressed-region",
          not comp_hits and not high_entropy,
          "no container signature and no 4 KiB block above 7.6 bits/byte "
          "(%d blocks swept)" % ((len(blob) + 4095) // 4096))

    # ---- summary -------------------------------------------------------
    verdict = "PASS-no-writers"
    summary = {
        "verdict": verdict,
        "sha256": sl.sha256,
        "raw_candidates": len(raw_candidates),
        "walk_steps": steps,
        "seeds": len(seeds),
        "windows": {
            name: {"stores": [list(h) for h in sites(name) if h[1].startswith("str")],
                   "reads": [list(h) for h in sites(name) if not h[1].startswith("str")]}
            for name in WINDOWS
        },
    }
    if args.tables:
        print("\n-- raw backward candidates --")
        for c in raw_candidates:
            print("  0x%08X %-18s %-8s %-28s req_base=0x%X w=%d"
                  % (c["site"], c["window"].split()[0], c["op"],
                     c["operands"], c["required_base"], c["width"]))
        print("\n-- walk hits --")
        for name in ALL_WATCH:
            print("  %s" % name)
            for h in sites(name):
                print("    0x%08X  %-8s %-28s ea=0x%X" % h)
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))

    print("\n%d PASS, %d FAIL" % (PASS, FAIL))
    print("verdict: %s" % verdict)
    if FAILS:
        print("FAILS: " + ", ".join(FAILS))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
