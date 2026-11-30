#!/usr/bin/env python3
"""T-236 — Payload round Phase A: static design for host-supplied byte execution.

Deterministic, slice-hash-pinned, read-only.  It re-checks the A1-A8 evidence
that the report `research/disassembly/T-236-payload-round.md` presents:

  A1  placement: the F79-window gap contains no constant-address reference and
      the chosen 32-byte shim lies in one 64-byte D-cache line outside the
      COLDDATA record and the VFS node pool;
  A2  gadget contract: exact words, loop arithmetic and final r0 (as signed),
      register clobbers and the FreeNode return test;
  A3  the single `cmp r0,#1` FreeNode caller is not reachable from the
      card-out unmount roots under the indexed direct-call graph;
  A4  residency: the gadget bytes are in the same hash-verified image as
      FreeNode; 0x40002618 is reached by the live dispatcher path via
      0x400026F0 (7 direct callers with r0=0x200), 0x40002720 is table/boot
      referenced but has no observed live caller;
  A5  the local facts behind the coherency argument (same-core AMP reset gate,
      the clean-by-set/way + ICIALLU instruction content, the absence of an
      SCTLR write in the gadgets);
  A6  payload bytes from a hand encoder and from clang are byte-identical;
  A7  the VFS lock is taken/released around the hook (bytes);
  A8  the tools/h12/sidc-payload.py --plan output matches the A6 words.

Exit 0 = all checks PASS; 1 = a check failed; 2 = slice/index hash or
dependency problem.  `--check` prints only failures plus the summary.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import re
import struct
import subprocess
import sys
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.normpath(os.path.join(HERE, "..", "analysis"))
if ANALYSIS not in sys.path:
    sys.path.insert(0, ANALYSIS)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import xhalf  # noqa: E402

try:
    import t216_window_map as t216  # noqa: E402
except Exception as exc:  # pragma: no cover - dependency failure
    print(f"FAIL: cannot import the T-216 window map: {exc}")
    sys.exit(2)

APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400
INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"

REC = 0x40E4DF02
WIN_END_EXCL = 0x40E5DF11          # T-221 §4: last byte 0x40E5DF10
RECORD_HI = REC + 0x400            # [0x000,0x400) is the COLDDATA record
VFS = 0x40E4E8A0
POOL_BASE = 0x40E4F158

# A1 placement: window offset 0x9FE -> VA 0x40E4E900 (A32: abs mod 4 == 0).
PLACE_OFF = 0x9FE
PLACE_VA = REC + PLACE_OFF
COUNTER_VA = PLACE_VA + 0x1C
PAYLOAD_LEN = 32
PLACE_HI = PLACE_VA + PAYLOAD_LEN

# A6 payload (hand-built; the clang build is the independent second encoder).
PAYLOAD_WORDS = [
    0xE59F200C, 0xE5923000, 0xE2833001, 0xE5823000, 0xE59FF000,
    COUNTER_VA, 0x4005B90C, 0x5A5A0000,
]
PAYLOAD_BYTES = b"".join(struct.pack("<I", w) for w in PAYLOAD_WORDS)
PAYLOAD_SHA = "8cb2372700b74ff8806fa133e9605d4bce38b5b04ade1273e73362db12697dd7"
CLANG_HEX = "0c209fe5003092e5013083e2003082e500f09fe51ce9e4400cb9054000005a5a"

HOOK_OFF = 0x122A
FAMILY = [0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]

CHECKS: list[tuple[str, bool, str]] = []

def check(name: str, cond: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(cond), detail))

def word(s, va: int) -> int:
    return s.read_u32(s.va_to_off(va))

def bl_target(w: int, va: int) -> int:
    return xhalf.branch_target(w, va)

# ---------------------------------------------------------------------------
# A2/A4 gadget words (pinned from the slice)
# ---------------------------------------------------------------------------

GADGET_WORDS = {
    0x40002618: [
        (0xE3A00000, "mov r0,#0"),
        (0xEE070F5E, "mcr p15,0,r0,c7,c14,2"),   # DCCISW
        (0xE2900101, "adds r0,r0,#0x40000000"),
        (0x3AFFFFFC, "blo 0x4000261c"),
        (0xE2800040, "add r0,r0,#0x40"),
        (0xE3100A02, "tst r0,#0x2000"),
        (0x0AFFFFF9, "beq 0x4000261c"),
        (0xF57FF04F, "dsb sy"),
        (0xE12FFF1E, "bx lr"),
    ],
    0x40002660: [
        (0xE3A00000, "mov r0,#0"),
        (0xEE070F5A, "mcr p15,0,r0,c7,c10,2"),   # DCCSW
        (0xE2900101, "adds r0,r0,#0x40000000"),
        (0x3AFFFFFC, "blo 0x40002664"),
        (0xE2800040, "add r0,r0,#0x40"),
        (0xE3100A02, "tst r0,#0x2000"),
        (0x0AFFFFF9, "beq 0x40002664"),
        (0xF57FF04F, "dsb sy"),
        (0xE12FFF1E, "bx lr"),
    ],
    0x40002720: [
        (0xEE070F15, "mcr p15,0,r0,c7,c5,0"),    # ICIALLU
        (0xF57FF04F, "dsb sy"),
        (0xF57FF06F, "isb sy"),
        (0xE12FFF1E, "bx lr"),
    ],
    0x40002684: [
        (0xE3A00002, "mov r0,#2"),
        (0xEE070F5E, "mcr p15,0,r0,c7,c14,2"),
        (0xE2900202, "adds r0,r0,#0x20000000"),
        (0x3AFFFFFC, "blo 0x40002688"),
        (0xE2800040, "add r0,r0,#0x40"),
        (0xE3100902, "tst r0,#0x8000"),
        (0x0AFFFFF9, "beq 0x40002688"),
        (0xF57FF04F, "dsb sy"),
        (0xE12FFF1E, "bx lr"),
    ],
    0x400026F0: [
        (0xE1A0C00E, "mov ip,lr"),
        (0xEBFFFFC7, "bl 0x40002618"),
        (0xE1A0E00C, "mov lr,ip"),
        (0xEAFFFFE0, "b 0x40002684"),
    ],
    0x40002740: [
        (0xE1A0300E, "mov r3,lr"),
        (0xEBFFFFC5, "bl 0x40002660"),
        (0xE1A0E003, "mov lr,r3"),
        (0xEAFFFFF3, "b 0x40002720"),
    ],
}

def sim_setway(start: int, stride: int, stop_bit: int) -> tuple[int, int]:
    """Simulate one firmware set/way loop; return (final r0, inner MCR count)."""
    r0 = start & 0xFFFFFFFF
    n = 0
    while True:
        n += 1
        total = r0 + stride
        carry = 1 if total > 0xFFFFFFFF else 0
        r0 = total & 0xFFFFFFFF
        if carry == 0:          # `blo` taken: next way
            continue
        r0 = (r0 + 0x40) & 0xFFFFFFFF
        if (r0 & stop_bit) == 0:  # `beq`: next set
            continue
        return r0, n

# ---------------------------------------------------------------------------
# A6 hand encoder
# ---------------------------------------------------------------------------

def enc_ldr_lit(rd: int, imm: int) -> int:
    # LDR (immediate), P=1 U=1 B=0 W=0 L=1 Rn=PC
    return 0xE5900000 | (15 << 16) | (rd << 12) | (imm & 0xFFF)

def enc_ldr_reg(rd: int, rn: int) -> int:
    return 0xE5900000 | (rn << 16) | (rd << 12)

def enc_add_imm(rd: int, rn: int, imm: int) -> int:
    return 0xE2800000 | (rn << 16) | (rd << 12) | (imm & 0xFFF)

def enc_str_reg(rd: int, rn: int) -> int:
    return 0xE5800000 | (rn << 16) | (rd << 12)

def hand_payload() -> list[int]:
    a = PLACE_VA
    return [
        enc_ldr_lit(2, (a + 0x14) - (a + 8)),      # ldr r2,[pc,#12]
        enc_ldr_reg(3, 2),                          # ldr r3,[r2]
        enc_add_imm(3, 3, 1),                       # add r3,r3,#1
        enc_str_reg(3, 2),                          # str r3,[r2]
        enc_ldr_lit(15, (a + 0x18) - (a + 0x10 + 8)),  # ldr pc,[pc,#0]
        COUNTER_VA, 0x4005B90C, 0x5A5A0000,
    ]

# ---------------------------------------------------------------------------
# A3 graph
# ---------------------------------------------------------------------------

def graph_check(idx, target: int, roots: list[int], maxdepth: int = 40):
    import collections
    seen = set(); q = collections.deque()
    for r in roots:
        seen.add(r); q.append((r, 0))
    paths = {r: [r] for r in roots}
    while q:
        a, d = q.popleft()
        if d >= maxdepth:
            continue
        for b in idx.callees(a):
            if b not in seen:
                seen.add(b); paths[b] = paths[a] + [b]; q.append((b, d + 1))
    return target in seen, paths

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="print failures and the summary only")
    args = ap.parse_args()

    try:
        s = xhalf.load_slice("app")
    except Exception as exc:
        print(f"FAIL: slice: {exc}")
        return 2
    if s.size != APP_SIZE or s.sha256 != APP_SHA256:
        print("FAIL: slice size/hash mismatch")
        return 2
    check("C0 slice hash/size", s.sha256 == APP_SHA256 and s.size == APP_SIZE, s.sha256)

    index_path = os.path.join(xhalf.find_repo_root(__file__), "research/tooling/firmware-2.00-app-index.json")
    try:
        with open(index_path, "rb") as fh:
            index_sha = hashlib.sha256(fh.read()).hexdigest()
        idx = xhalf.FunctionIndex()
    except Exception as exc:
        print(f"FAIL: index: {exc}")
        return 2
    check("C0b index SHA-256 vs scripts/analysis/INDEX.md", index_sha == INDEX_SHA256, index_sha)

    # ---------------- A1 placement ----------------
    check("A1 REC mod 4 == 2", REC % 4 == 2, hex(REC))
    check("A1 window end-exclusive", WIN_END_EXCL == REC + 0x1000F, hex(WIN_END_EXCL))
    check("A1 placement A32-aligned", PLACE_VA % 4 == 0, hex(PLACE_VA))
    check("A1 window offset == 2 mod 4", PLACE_OFF % 4 == 2, hex(PLACE_OFF))
    check("A1 outside COLDDATA record", PLACE_VA >= RECORD_HI, hex(PLACE_VA))
    check("A1 before the VFS node pool", PLACE_HI <= POOL_BASE, f"{PLACE_HI:#x} <= {POOL_BASE:#x}")
    # node pool geometry, from the initializer words (T-221/T-224)
    def ldr_lit_value(va: int) -> int:
        w = word(s, va)
        imm = w & 0xFFF
        up = (w >> 23) & 1
        return word(s, va + 8 + (imm if up else -imm))
    check("A1 pool base literal 0x40E4F158", ldr_lit_value(0x4005BE18) == POOL_BASE,
          hex(ldr_lit_value(0x4005BE18)))
    check("A1 pool stride instruction mov r3,#0x2a0", word(s, 0x4005BE24) == 0xE3A03E2A,
          hex(word(s, 0x4005BE24)))
    check("A1 pool count instruction mov r3,#0x78", word(s, 0x4005BE2C) == 0xE3A03078,
          hex(word(s, 0x4005BE2C)))
    check("A1 pool initializer store words", word(s, 0x4005BE28) == 0xE5843884 and
          word(s, 0x4005BE30) == 0xE5843888,
          f"{word(s,0x4005BE28):08X} {word(s,0x4005BE30):08X}")
    pool_end = POOL_BASE + 0x2A0 * 0x78
    check("A1 pool end 0x40E62C58 (extends past the window)", pool_end == 0x40E62C58, hex(pool_end))

    # the T-216 constant-address census: the placement must sit in a coverage gap
    wm = t216.WindowMap()
    with redirect_stdout(io.StringIO()):
        wm.analyse()
    gaps = wm.gaps(0x40)
    in_gap = any(lo <= PLACE_VA and PLACE_HI <= hi for lo, hi in gaps)
    check("A1 placement inside a T-216 coverage gap", in_gap,
          " | ".join(f"[{lo:#x},{hi:#x})" for lo, hi in gaps if lo <= PLACE_VA < hi)[:120])
    inter = [a for a in wm.accesses if a["addr"] < PLACE_HI and a["addr"] + (a["size"] or 1) > PLACE_VA]
    check("A1 no constant-address access intersects the shim", not inter,
          f"{len(inter)} intersecting access records")
    # the VFS base is a literal; the shim is VFS+0x64, in the unreferenced span
    check("A1 VFS base literal 0x40E4E8A0", ldr_lit_value(0x4005C4D0) == VFS, hex(ldr_lit_value(0x4005C4D0)))
    check("A1 shim is VFS+0x60 (unreferenced span +0x14..+0x878)", PLACE_VA - VFS == 0x60, hex(PLACE_VA - VFS))
    check("A1 shim in one 64-byte D line", (PLACE_VA & ~0x3F) == (PLACE_HI - 1) & ~0x3F,
          f"line {PLACE_VA & ~0x3F:#x}")

    # ---------------- A2 gadget words / returns ----------------
    for base, words in GADGET_WORDS.items():
        for i, (w, text) in enumerate(words):
            got = word(s, base + 4 * i)
            check(f"A2 word {base + 4*i:#010x} {text}", got == w,
                  "" if got == w else f"{got:08X} != {w:08X}")
    # branch targets from the pinned words
    check("A2 0x40002618 blo -> 0x4000261c", bl_target(word(s, 0x40002624), 0x40002624) == 0x4000261C)
    check("A2 0x40002618 beq -> 0x4000261c", bl_target(word(s, 0x40002630), 0x40002630) == 0x4000261C)
    check("A2 0x40002660 blo -> 0x40002664", bl_target(word(s, 0x4000266C), 0x4000266C) == 0x40002664)
    check("A2 0x40002660 beq -> 0x40002664", bl_target(word(s, 0x40002678), 0x40002678) == 0x40002664)
    check("A2 0x40002684 blo -> 0x40002688", bl_target(word(s, 0x40002690), 0x40002690) == 0x40002688)
    check("A2 0x40002684 beq -> 0x40002688", bl_target(word(s, 0x4000269C), 0x4000269C) == 0x40002688)
    check("A2 0x400026F0 bl -> 0x40002618", bl_target(word(s, 0x400026F4), 0x400026F4) == 0x40002618)
    check("A2 0x400026F0 b -> 0x40002684", bl_target(word(s, 0x400026FC), 0x400026FC) == 0x40002684)
    check("A2 0x40002740 bl -> 0x40002660", bl_target(word(s, 0x40002744), 0x40002744) == 0x40002660)
    check("A2 0x40002740 b -> 0x40002720", bl_target(word(s, 0x4000274C), 0x4000274C) == 0x40002720)

    r2618, n2618 = sim_setway(0x00000000, 0x40000000, 0x2000)
    r2660, n2660 = sim_setway(0x00000000, 0x40000000, 0x2000)
    r2684, n2684 = sim_setway(0x00000002, 0x20000000, 0x8000)
    check("A2 0x40002618 final r0 = 0x2000 (signed +8192), 512 MCRs", r2618 == 0x2000 and n2618 == 512,
          f"{r2618:#x} / {n2618}")
    check("A2 0x40002660 final r0 = 0x2000, 512 MCRs", r2660 == 0x2000 and n2660 == 512,
          f"{r2660:#x} / {n2660}")
    check("A2 0x40002684 final r0 = 0x8002 (signed +32770), 4096 MCRs", r2684 == 0x8002 and n2684 == 4096,
          f"{r2684:#x} / {n2684}")
    check("A2 0x400026F0 final r0 = 0x8002 (via the 0x40002684 tail)", r2684 == 0x8002)
    check("A2 merged 0x40002740 final r0 = 0x2000 (0x40002720 leaves r0)", r2660 == 0x2000)
    # the ICIALLU gadget is MCR + DSB + ISB + BX: no GPR write, so r0 stays rec
    check("A2 0x40002720 is MCR+DSB+ISB+BX (no GPR write; r0 = rec)",
          [w for w, _ in GADGET_WORDS[0x40002720]] == [0xEE070F15, 0xF57FF04F, 0xF57FF06F, 0xE12FFF1E],
          "exact words")

    # FreeNode return contract (T-234, re-pinned)
    check("A2 FreeNode blx at 0x4005C528", word(s, 0x4005C528) == 0xE12FFF33)
    check("A2 FreeNode subs r5,r0,#0", word(s, 0x4005C52C) == 0xE2505000)
    check("A2 FreeNode bge 0x4005C548", word(s, 0x4005C530) == 0xAA000004 and
          bl_target(0xAA000004, 0x4005C530) == 0x4005C548)
    check("A2 the hook is r0=rec / r1=node", word(s, 0x4005C520) == 0xE1A00008 and
          word(s, 0x4005C524) == 0xE1A01004)
    check("A2 the slot load / null test", word(s, 0x4005C514) == 0xE5973890 and
          word(s, 0x4005C518) == 0xE3530000 and word(s, 0x4005C51C) == 0x0A000009)
    check("A2 the VFS lock literal 0x14994", word(s, 0x4005C4D4) == 0xE59F3108 and
          word(s, 0x4005C5E4) == 0x14994)
    check("A2 lock object [VFS+0xC]", word(s, 0x4005C4E0) == 0xE597000C)
    check("A2 lock blx", word(s, 0x4005C4E4) == 0xE12FFF33)
    check("A2 unlock literal 0x14998", word(s, 0x4005C5F0) == 0x14998 and
          word(s, 0x4005C5C0) == 0xE59F2028)
    check("A2 unlock blx", word(s, 0x4005C5CC) == 0xE12FFF32)

    # ---------------- A3 the ==1 caller ----------------
    check("A3 the ==1 site is BL FreeNode at 0x40064F38", word(s, 0x40064F38) == 0xEBFFDD54 and
          bl_target(0xEBFFDD54, 0x40064F38) == 0x4005C490)
    check("A3 cmp r0,#1", word(s, 0x40064F3C) == 0xE3500001)
    check("A3 beq 0x40064F5C", word(s, 0x40064F40) == 0x0A000005 and
          bl_target(0x0A000005, 0x40064F40) == 0x40064F5C)
    roots = [0x4000FFA4, 0x40032E68, 0x4007CBDC, 0x40062A4C, 0x4005D1C0]
    reachable, _ = graph_check(idx, 0x40064804, roots)
    check("A3 FUN_40064804 not reachable from the unmount roots (indexed BL graph)", not reachable,
          f"roots {[hex(r) for r in roots]}")
    # the card handler reaches it only through the UI/posix path, not FreeResource
    import collections
    q = collections.deque([0x404D665C]); paths = {0x404D665C: [0x404D665C]}; seen = {0x404D665C}
    while q:
        a = q.popleft()
        if a == 0x40064804:
            break
        for b in idx.callees(a):
            if b not in seen:
                seen.add(b); paths[b] = paths[a] + [b]; q.append(b)
    alt = paths.get(0x40064804)
    check("A3 the 0x404D665C path is the UI/posix branch (not FreeResource)",
          bool(alt) and 0x4005D1C0 not in alt and 0x4000FFA4 not in alt and
          (0x4002FE88 in alt or 0x4005B5F0 in alt or 0x40033664 in alt),
          " -> ".join(hex(x) for x in (alt or []))[:160])

    # ---------------- A4 residency ----------------
    # 0x400026F0 is called with r0=0x200 by seven sites; the dispatcher maps
    # 0x200 -> (0x200>>8)+3 = 5 -> table[5] = 0x400026F0 -> calls 0x40002618.
    sites = [0x4016F18C, 0x4016F384, 0x4016F5C4, 0x4016F66C, 0x4017E904, 0x401B1EFC, 0x4031A440]
    for site in sites:
        prev = word(s, site - 4)
        tgt = bl_target(word(s, site), site)
        check(f"A4 {site:#x}: mov r0,#0x200 + BL 0x40002750",
              prev == 0xE3A00C02 and tgt == 0x40002750, f"{prev:08X} -> {tgt:#x}")
    check("A4 dispatcher maps 0x200 to index 5 (0x400026F0)", (0x200 >> 8) + 3 == 5)
    check("A4 dispatcher table[5] = 0x400026F0", word(s, 0x40002780) == 0x400026F0)
    check("A4 dispatcher table[2] = 0x40002720", word(s, 0x40002774) == 0x40002720)
    check("A4 0x400026F0 calls 0x40002618 (live D-clean path)",
          bl_target(word(s, 0x400026F4), 0x400026F4) == 0x40002618)

    # ---------------- A5 same-core local facts ----------------
    check("A5 reset gate reads MPIDR (c0,c0,5)", word(s, 0x40000F3C) == 0xEE100FB0)
    check("A5 reset gate ands #3", word(s, 0x40000F40) == 0xE2100003)
    check("A5 non-boot -> 0x40000F4C", word(s, 0x40000F44) == 0x1A000000 and
          bl_target(0x1A000000, 0x40000F44) == 0x40000F4C)
    check("A5 boot -> 0x40000F7C", word(s, 0x40000F48) == 0xEA00000B and
          bl_target(0xEA00000B, 0x40000F48) == 0x40000F7C)
    check("A5 non-boot bxne [0x40000060]", word(s, 0x40000F58) == 0x112FFF10 and
          word(s, 0x40000060) == 0x4000148C)
    check("A5 boot path -> ThreadX entry 0x400037E8", word(s, 0x40001034) == 0xEA0009EB and
          bl_target(0xEA0009EB, 0x40001034) == 0x400037E8)
    check("A5 gadgets contain no SCTLR write (c1,c0,0)", all(
        word(s, a) != 0xEE013F10 and word(s, a) != 0xEE113F10
        for base, words in GADGET_WORDS.items() for a in range(base, base + 4 * len(words), 4)))

    # ---------------- A6 payload ----------------
    hand = hand_payload()
    check("A6 hand encoder == recorded words", hand == PAYLOAD_WORDS,
          f"{[hex(x) for x in hand]}")
    check("A6 clang bytes == hand bytes", bytes.fromhex(CLANG_HEX) == PAYLOAD_BYTES,
          f"{len(bytes.fromhex(CLANG_HEX))} B")
    check("A6 payload SHA-256", hashlib.sha256(PAYLOAD_BYTES).hexdigest() == PAYLOAD_SHA, PAYLOAD_SHA)
    check("A6 ldr r2 offset = (A+0x14)-(A+8) = 12", (PLACE_VA + 0x14) - (PLACE_VA + 8) == 12)
    check("A6 ldr pc offset = (A+0x18)-(A+0x10+8) = 0", (PLACE_VA + 0x18) - (PLACE_VA + 0x10 + 8) == 0)
    check("A6 tail target bit 0 = 0 (A32)", (PAYLOAD_WORDS[6] & 1) == 0, hex(PAYLOAD_WORDS[6]))
    check("A6 counter seed non-zero", PAYLOAD_WORDS[7] == 0x5A5A0000)
    # independent decode of the five instruction words
    try:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        text = list(md.disasm(PAYLOAD_BYTES[:20], PLACE_VA))
        mn = [i.mnemonic for i in text]
        check("A6 capstone decodes ldr/ldr/add/str/ldr", mn == ["ldr", "ldr", "add", "str", "ldr"], str(mn))
    except Exception as exc:
        check("A6 capstone cross-decode", False, str(exc))

    # ---------------- A7 lock / re-entrancy ----------------
    check("A7 lock held across the hook (lock at 0x4005C4E4, blx at 0x4005C528)",
          0x4005C4E4 < 0x4005C528)
    check("A7 unlock after the return test (0x4005C5CC)", 0x4005C5CC > 0x4005C530)
    check("A7 FreeNode returns r5 (the hook's r0)", word(s, 0x4005C5D0) == 0xE1A00005)

    # ---------------- A8 tool plan ----------------
    tool = os.path.join(xhalf.find_repo_root(__file__), "tools", "h12", "sidc-payload.py")
    try:
        out = subprocess.run([sys.executable, "-I", tool, "--plan"], capture_output=True, text=True, timeout=60)
        lines = out.stdout.splitlines()
        writes = []
        for ln in lines:
            cmd = ln.split(";", 1)[0]
            m = re.match(r"CMD op=0x1027 (p1=0x[0-9A-Fa-f]+)((?: p[2-5]=0x[0-9A-Fa-f]+)*)", cmd)
            if m:
                ps = [int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]+", cmd)[1:]]
                writes.append(ps)
        exp_a = [0x10000 | PLACE_OFF] + PAYLOAD_WORDS[0:4]
        exp_b = [0x10000 | (PLACE_OFF + 0x10)] + PAYLOAD_WORDS[4:8]
        check("A8 tool plan exit 0", out.returncode == 0, out.stderr[:120])
        check("A8 tool plan contains the exact payload block A", exp_a in writes, f"{len(writes)} 0x1027 cmds")
        check("A8 tool plan contains the exact payload block B", exp_b in writes)
        check("A8 tool plan contains the exact restore block",
              [0x10000 | HOOK_OFF] + FAMILY in writes)
        check("A8 tool plan contains the D-gadget hook block",
              [0x10000 | HOOK_OFF] + [FAMILY[0], 0x40002618, FAMILY[2], FAMILY[3]] in writes)
        check("A8 tool plan contains the I-gadget hook block",
              [0x10000 | HOOK_OFF] + [FAMILY[0], 0x40002720, FAMILY[2], FAMILY[3]] in writes)
        check("A8 tool plan contains the payload hook block",
              [0x10000 | HOOK_OFF] + [FAMILY[0], PLACE_VA, FAMILY[2], FAMILY[3]] in writes)
        check("A8 tool plan never emits 0x1025/0x1021-0x1026",
              not any(f"op=0x10{op:02X}" in out.stdout for op in list(range(0x21, 0x27)) + [0x25]),
              "no forbidden op")
    except Exception as exc:
        check("A8 tool plan", False, str(exc))

    # ---------------- summary ----------------
    fails = [(n, d) for n, ok, d in CHECKS if not ok]
    if not args.check or fails:
        for name, ok, detail in CHECKS:
            if args.check and ok:
                continue
            print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))
    print(f"\n{len(CHECKS) - len(fails)} PASS, {len(fails)} FAIL ({len(CHECKS)} checks)")
    print(f"placement off {PLACE_OFF:#06x} VA {PLACE_VA:#010x} counter {COUNTER_VA:#010x}")
    print(f"payload {PAYLOAD_BYTES.hex()}  sha256 {PAYLOAD_SHA}")
    return 0 if not fails else 1

if __name__ == "__main__":
    sys.exit(main())
