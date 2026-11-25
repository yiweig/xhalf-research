#!/usr/bin/env python3
"""T-221 -- payload-address acceptance at the four F79-window slot consumers.

Question (T-216 section 5.3 gap 3)
----------------------------------
The host controls the payload bytes (repeated 16-byte ``0x1027`` writes to
``0x40E4DF02 + uxth(P1)``) and the 32-bit value written into a function-pointer
slot.  If a slot is pointed at a host-written window address, do the four
``blx`` consumers (0x4004EFC0, 0x4004F948, 0x4004FE54, 0x4005C6EC) accept it
as a branch target?  This script derives, from raw words only:

  (a) every instruction between slot load and ``blx`` (any check beyond null);
  (b) the ``blx Rm`` interworking rule -> reachable encodings and alignment;
  (c) the 16-byte write / unaligned-base layout constraints and what else owns
      the bytes (T-216 census + the VFS node pool found here);
  (d) r0-r3 / lr / frame state at each ``blx`` and what the return value does;
  (e) the cache-maintenance census on the 0x1027 write path / consumers.

LAYOUT FEASIBILITY ONLY.  This script builds no payload, emits no bytes for
deployment, and contacts no device.  It is static, read-only and
deterministic.  Slice: APP 2.00, SHA-256 pinned in ``xhalf`` (fails closed).

Usage::

    python3 -I scripts/disassembly/t221_payload_acceptance.py          # report
    python3 -I scripts/disassembly/t221_payload_acceptance.py --check  # checks only

Exit 0 = all checks pass.  Exit 1 = a self-check failed.  Exit 2 = slice
hash/size mismatch or missing dependency (fail closed).

Evidence labels: DIRECT (raw words / mechanical arithmetic), EXTERNAL-RULE
(architecture rule from the ARM ARM, not held in this repository, to be
independently checked), UNKNOWN / RUNTIME (cannot be decided from held bytes).
Address model: VA = 0x40000000 + file offset (PROVISIONAL).
"""

from __future__ import annotations

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.normpath(os.path.join(HERE, "..", "analysis"))
for p in (ANALYSIS, HERE):
    if p not in sys.path:
        sys.path.insert(0, p)

import xhalf  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
except Exception:  # pragma: no cover
    print("MISSING DEPENDENCY: capstone (fail closed)", file=sys.stderr)
    sys.exit(2)

VA = 0x40000000
REC = 0x40E4DF02            # F79 record base (T-214)
WIN_LO, WIN_HI = 0x40E4DF02, 0x40E5DF12
SLICE_END = 0x40E38400

SD_DESC = 0x40E4E3E0        # SD/MMC driver descriptor
SD_SLOT = SD_DESC + 0x14    # 0x40E4E3F4
VFS_OBJ = 0x40E4E8A0
VFS_SLOT_OFF = 0x88C
VFS_SLOT0 = VFS_OBJ + VFS_SLOT_OFF   # 0x40E4F12C

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(ok), detail))


# --------------------------------------------------------------------------
# slice access
# --------------------------------------------------------------------------

try:
    SL = xhalf.load_slice("app")  # raises ArtifactError on any hash/size mismatch
except xhalf.ArtifactError as _exc:
    print("SLICE ERROR: %s" % _exc, file=sys.stderr)
    sys.exit(2)
BLOB = SL.read(0, SL.size)
MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
MD.detail = True


def word(va: int) -> int:
    return struct.unpack_from("<I", BLOB, va - VA)[0]


def text(va: int) -> str:
    ins = list(MD.disasm(BLOB[va - VA:va - VA + 4], va))
    return ("%s %s" % (ins[0].mnemonic, ins[0].op_str)).strip() if ins else ".word"


def pool_of(va: int) -> int | None:
    """Literal-pool value of an LDR Rt,[pc,#+/-imm] at va."""
    w = word(va)
    if (w & 0x0F7F0000) != 0x051F0000:
        return None
    off = w & 0xFFF
    a = va + 8 + (off if (w >> 23) & 1 else -off)
    return word(a)


def listing(lo: int, hi: int, expect: dict[int, int] | None = None) -> list[str]:
    out = []
    for va in range(lo, hi, 4):
        w = word(va)
        ex = ""
        pv = pool_of(va)
        if pv is not None:
            ex = "   ; pool = 0x%08X" % pv
        out.append("0x%08X  %08X  %s%s" % (va, w, text(va), ex))
    return out


def expect_words(label: str, words: dict[int, int]) -> None:
    bad = [(hex(a), hex(word(a)), hex(w)) for a, w in words.items() if word(a) != w]
    check(label, not bad, "mismatch %s" % bad if bad else "%d words" % len(words))


# --------------------------------------------------------------------------
# raw-word pins for each consumer
# --------------------------------------------------------------------------

C1 = {  # blx r3 @ 0x4004EFC0 (inside 0x4004E9DC)
    0x4004EF8C: 0xE59F7A5C, 0x4004EF90: 0xE5973014, 0x4004EF94: 0xE3530000,
    0x4004EF98: 0x0A00000A, 0x4004EF9C: 0xE5943084, 0x4004EFA0: 0xE3530000,
    0x4004EFA4: 0xAA000007, 0x4004EFA8: 0xEB008195, 0x4004EFAC: 0xE5D4006D,
    0x4004EFB0: 0xE5973014, 0x4004EFB4: 0xE284104C, 0x4004EFB8: 0xE3A02010,
    0x4004EFBC: 0xE3800CFF, 0x4004EFC0: 0xE12FFF33, 0x4004EFC4: 0xEB008168,
}
C2 = {  # blx ip @ 0x4004F948 (inside 0x4004E9DC)
    0x4004F908: 0xE59FA0E0, 0x4004F90C: 0xE59A3018, 0x4004F910: 0xE21320FF,
    0x4004F914: 0x1A000005, 0x4004F918: 0xE59AC014, 0x4004F91C: 0xE35C0000,
    0x4004F920: 0x0A000025, 0x4004F924: 0xE3130A02, 0x4004F928: 0x0A000002,
    0x4004F92C: 0xEA000022, 0x4004F930: 0xE58A2020, 0x4004F934: 0xEA000005,
    0x4004F938: 0xE5D4006D, 0x4004F93C: 0xE284104C, 0x4004F940: 0xE1800407,
    0x4004F944: 0xE3A02010, 0x4004F948: 0xE12FFF3C, 0x4004F94C: 0xE58A0020,
    0x4004F950: 0xE59F3098, 0x4004F954: 0xE5931020, 0x4004F958: 0xE211100F,
}
C3 = {  # blx r3 @ 0x4004FE54 (inside 0x4004E9DC)
    0x4004FE2C: 0xE51F7334, 0x4004FE38: 0xE5973014, 0x4004FE3C: 0xE3530000,
    0x4004FE40: 0x0A000016, 0x4004FE44: 0xE5D4006D, 0x4004FE48: 0xE284104C,
    0x4004FE4C: 0xE180040A, 0x4004FE50: 0xE3A02010, 0x4004FE54: 0xE12FFF33,
    0x4004FE58: 0xE210300F, 0x4004FE5C: 0xE5870020, 0x4004FE60: 0x0A000009,
}
C4 = {  # blx r3 @ 0x4005C6EC (inside 0x4005C5F4)
    0x4005C5F4: 0xE92D40F8, 0x4005C5F8: 0xE2505000, 0x4005C5FC: 0xE1A06001,
    0x4005C600: 0x1A000005,
    0x4005C6A8: 0xE59F20DC, 0x4005C6AC: 0xE0822286, 0x4005C6B0: 0xE2823E87,
    0x4005C6B4: 0xE2833008, 0x4005C6B8: 0xE5934004, 0x4005C6BC: 0xE3540000,
    0x4005C6C0: 0x059F00D8, 0x4005C6C4: 0x059F10BC, 0x4005C6C8: 0x03002538,
    0x4005C6CC: 0x0A00000C, 0x4005C6D0: 0xE5941000, 0x4005C6D4: 0xE5831004,
    0x4005C6D8: 0xE592388C, 0x4005C6DC: 0xE3530000, 0x4005C6E0: 0x0A00000A,
    0x4005C6E4: 0xE1A00005, 0x4005C6E8: 0xE1A01004, 0x4005C6EC: 0xE12FFF33,
    0x4005C6F0: 0xE2507000, 0x4005C6F4: 0x1A000005, 0x4005C710: 0xE59F2074,
}
C4X = {  # extra consumer in the same function: [rec+0x894] blx at 0x4005C664
    0x4005C638: 0xE594387C, 0x4005C63C: 0xE3530000, 0x4005C648: 0xE5943894,
    0x4005C64C: 0xE3530000, 0x4005C660: 0xE1A00005, 0x4005C664: 0xE12FFF33,
    0x4005C668: 0xE2507000, 0x4005C66C: 0x1A000004,
}
# r4 derivation inside 0x4004E9DC
R4 = {
    0x4004E9E0: 0xE2403001, 0x4004E9E4: 0xE3530001, 0x4004E9F0: 0x9A000006,
    0x4004EA1C: 0xE3550002, 0x4004EA20: 0xE59F4FC8, 0x4004EA2C: 0x02844028,
    0x4004EA30: 0x0A000006, 0x4004EA4C: 0xE28440C0, 0x4004EA50: 0xE5845030,
}
# VFS record initialiser FUN_4005BC7C and free-list builder 0x4005B6D0
VINIT = {
    0x4005BE18: 0xE59F3098, 0x4005BE20: 0xE5843878, 0x4005BE24: 0xE3A03E2A,
    0x4005BE28: 0xE5843884, 0x4005BE2C: 0xE3A03078, 0x4005BE30: 0xE5843888,
    0x4005BE34: 0xE59F3080, 0x4005BE38: 0xE584587C, 0x4005BE3C: 0xE584388C,
    0x4005BE50: 0xE1A00005, 0x4005BE58: 0xEBFFFE1C, 0x4005BE5C: 0xE59F3064,
    0x4005BE60: 0xE3A00001, 0x4005BE64: 0xE5843898, 0x4005BE68: 0xE3A03018,
    0x4005BE6C: 0xE58438A4, 0x4005BE70: 0xE3A0303C, 0x4005BE74: 0xE58438A8,
    0x4005BE78: 0xE59F304C, 0x4005BE84: 0xE58438AC, 0x4005BE90: 0xE8BD45F8,
    0x4005BE94: 0xEAFFFE0D,
}
FLB = {
    0x4005B6D8: 0xE0832280, 0x4005B6DC: 0xE5923878, 0x4005B6E0: 0xE5920888,
    0x4005B6E4: 0xE592C884, 0x4005B6E8: 0xE582387C, 0x4005B6EC: 0xE2400001,
    0x4005B6FC: 0xE081400C, 0x4005B700: 0xE5814000, 0x4005B714: 0xE000009C,
    0x4005B71C: 0xE7832000,
}
# firmware's own "copy code then sync" idiom (positive control for (e))
IDIOM = {
    0x4004907C: 0xEBFEFEC2, 0x40049080: 0xF57FF05F, 0x4004908C: 0xEBFEE64D,
    0x40049098: 0xEBFEE621,
}
WRAP = {0x400029B8: 0xE3A02001, 0x400029C0: 0xE3A02000, 0x400029C8: 0xE3A02002,
        0x400029D0: 0xE3A02003, 0x400029D8: 0xE92D4007, 0x400029DC: 0xEBFFFFFB,
        0x400029E0: 0xE8BD4007, 0x400029E4: 0xEAFFFFCE}
CPOPS = {  # first cp15 op of each dispatch target (table at 0x40002914)
    0x4000278C: 0xEE070F36, 0x400027DC: 0xEE070F3E, 0x4000282C: 0xEE070F3A,
    0x4000287C: 0xEE070F3B, 0x40002958: 0xEE070F35, 0x4000295C: 0xEE070FF5,
}
DTAB = {0x40002914: 0x40002784, 0x40002918: 0x400027D4, 0x4000291C: 0x40002824,
        0x40002920: 0x40002874}


_RN = {"r%d" % i: i for i in range(16)}
_RN.update({"sb": 9, "sl": 10, "fp": 11, "ip": 12, "sp": 13, "lr": 14, "pc": 15})


def regs_written(va: int) -> set[int]:
    """ARM register numbers (0-15) written by the instruction at va (capstone regs_access)."""
    ins = list(MD.disasm(BLOB[va - VA:va - VA + 4], va))
    if not ins:
        return set()
    _, w = ins[0].regs_access()
    return {_RN[ins[0].reg_name(r)] for r in w if ins[0].reg_name(r) in _RN}


# --------------------------------------------------------------------------
# (a) slot load -> blx
# --------------------------------------------------------------------------

def sec_a() -> list[str]:
    out = []
    expect_words("A-words C1 (0x4004EFC0)", C1)
    expect_words("A-words C2 (0x4004F948)", C2)
    expect_words("A-words C3 (0x4004FE54)", C3)
    expect_words("A-words C4 (0x4005C6EC)", C4)
    # pool values name the slot base
    check("A-pool C1/C3/C2 = SD descriptor 0x40E4E3E0",
          pool_of(0x4004EF8C) == SD_DESC and pool_of(0x4004FE2C) == SD_DESC
          and pool_of(0x4004F908) == SD_DESC,
          "%s %s %s" % (hex(pool_of(0x4004EF8C)), hex(pool_of(0x4004FE2C)),
                        hex(pool_of(0x4004F908))))
    check("A-pool C4 = VFS object 0x40E4E8A0", pool_of(0x4005C6A8) == VFS_OBJ,
          hex(pool_of(0x4005C6A8)))
    # blx Rm form check: cond=AL, 0x012FFF3x
    for va, rm in ((0x4004EFC0, 3), (0x4004F948, 12), (0x4004FE54, 3), (0x4005C6EC, 3)):
        w = word(va)
        check("A-blx form 0x%08X" % va, (w & 0x0FFFFFF0) == 0x012FFF30 and (w & 0xF) == rm
              and (w >> 28) == 0xE, "word %08X Rm=r%d" % (w, w & 0xF))

    # target register must not be modified between slot load and blx
    chains = [
        ("C1 0x4004EFC0", 0x4004EFB0, 0x4004EFC0, 3),
        ("C2 0x4004F948", 0x4004F918, 0x4004F948, 12),
        ("C3 0x4004FE54", 0x4004FE38, 0x4004FE54, 3),
        ("C4 0x4005C6EC", 0x4005C6D8, 0x4005C6EC, 3),
    ]
    out.append("slot load -> blx, instruction by instruction (raw word, decode):")
    for name, lo, hi, rm in chains:
        out.append("")
        out.append("  [%s]  target register r%d" % (name, rm))
        out.extend("    " + l for l in listing(lo, hi + 4))
        mods = []
        for va in range(lo + 4, hi, 4):          # after the slot load itself
            if rm in regs_written(va):
                mods.append(hex(va))
        check("A-no-modify %s: Rm not written between load and blx" % name,
              not mods, "writers %s" % mods)
        # any compare/mask/test touching Rm in the chain (excluding the load word)
        tests = []
        for va in range(lo + 4, hi, 4):
            ins = list(MD.disasm(BLOB[va - VA:va - VA + 4], va))
            if ins and ins[0].mnemonic.split(".")[0] in (
                    "cmp", "cmn", "tst", "teq", "bic", "and", "ands", "bics"):
                ops = ins[0].op_str
                if ("r%d" % rm) in ops.replace("ip", "r12"):
                    if not (ins[0].mnemonic == "cmp" and ops.replace("ip", "r12") == "r%d, #0" % rm):
                        tests.append("%s %s" % (hex(va), text(va)))
        check("A-no-test %s: no compare/mask on Rm other than cmp Rm,#0" % name,
              not tests, "%s" % tests)
    # null tests (before the load that feeds blx for C1; after the load for C2-C4)
    out.append("")
    out.append("null tests on the slot value (the only value check on it):")
    out.append("  C1: first load 0x4004EF90 -> cmp r3,#0 (0x4004EF94, E3530000) -> beq 0x4004EFC8;")
    out.append("      then bl 0x4006F604 (0x4004EFA8) and a RE-LOAD of the slot (0x4004EFB0): the")
    out.append("      reloaded value is NOT re-tested (no cmp between 0x4004EFB0 and the blx).")
    out.append("  C2: 0x4004F918 ldr ip -> cmp ip,#0 (0x4004F91C) -> beq 0x4004F9BC.")
    out.append("  C3: 0x4004FE38 ldr r3 -> cmp r3,#0 (0x4004FE3C) -> beq 0x4004FEA0.")
    out.append("  C4: 0x4005C6D8 ldr r3 -> cmp r3,#0 (0x4005C6DC) -> beq 0x4005C710.")
    check("A-null tests are exactly cmp Rx,#0",
          word(0x4004EF94) == 0xE3530000 and word(0x4004F91C) == 0xE35C0000
          and word(0x4004FE3C) == 0xE3530000 and word(0x4005C6DC) == 0xE3530000)
    # gates (state words, not the target value) for context
    out.append("")
    out.append("gates on whether the call is reached (state words, NOT checks on the target value):")
    out.append("  C1: [r4+0x84] must be negative (0x4004EF9C ldr; cmp #0; 0x4004EFA4 bge skips).")
    out.append("  C2: [desc+0x18] & 0xFF == 0 (0x4004F910 ands; bne 0x4004F930 skips) and")
    out.append("      [desc+0x18] & 0x2000 == 0 (0x4004F924 tst; beq 0x4004F938 -> call).")
    out.append("  C3: reached on the 0x4004FC2C..0x4004FE54 path; no extra test on the slot.")
    out.append("  C4: r0 (id) != 0 (0x4005C5F8 subs r5,r0; bne); node popped from the free list must")
    out.append("      be non-null (0x4005C6BC cmp r4,#0); index r6 is caller-supplied, unbounded here.")
    out.append("")
    out.append("grade (a): PASS, DIRECT.  No consumer applies a range compare, magic/tag check or")
    out.append("alignment mask to the target; the only test is the null test.  Scope: the four sites;")
    out.append("callees between load and blx (bl 0x4006F604 in C1) do not receive the slot value.")
    return out


# --------------------------------------------------------------------------
# (b) interworking
# --------------------------------------------------------------------------

def sec_b() -> list[str]:
    out = []
    out.append("EXTERNAL-RULE (ARMv7-A ARM ARM, BLX register => BXWritePC): target bit0 = 1 -> Thumb at")
    out.append("(target & ~1), requires halfword alignment; bit0 = 0 -> A32 at target, requires")
    out.append("target[1:0] = 00 (target[1:0] = 10 is UNPREDICTABLE).  No consumer masks the value (a),")
    out.append("so the rule applies to the raw slot value at all four sites.")
    out.append("")
    out.append("window address = 0x40E4DF02 + off; REC mod 4 = %d, REC mod 2 = %d" % (REC & 3, REC & 1))
    out.append("  A32  payload entry: address mod 4 == 0  <=>  off mod 4 == 2   (slot value even, low 2 bits 00)")
    out.append("  T32  payload entry: even address        <=>  off even         (slot value = address | 1)")
    out.append("  A32 with off odd / off mod 4 == 0: address mod 4 in {1,3}/{2}: bit0=1 selects Thumb;")
    out.append("      mod 4 == 2 is the UNPREDICTABLE A32 case -> must be avoided.")
    out.append("")
    a_off = [o for o in range(0, 64) if ((REC + o) & 3) == 0][:3]
    out.append("  smallest A32-aligned offsets: %s -> addresses %s"
               % ([hex(o) for o in a_off], [hex(REC + o) for o in a_off]))
    out.append("  node-pool base 0x40E4F158 is word-aligned: off = 0x%X (mod 4 = %d)"
               % (0x40E4F158 - REC, (0x40E4F158 - REC) & 3))
    check("B-A32 alignment <=> off mod 4 == 2",
          all((((REC + o) & 3) == 0) == (o % 4 == 2) for o in range(0, 256)))
    check("B-0x40E4F158 word aligned and off mod 4 == 2",
          (0x40E4F158 & 3) == 0 and ((0x40E4F158 - REC) % 4) == 2)
    out.append("")
    out.append("per consumer: identical (no masking at any of the four):")
    for name in ("C1 0x4004EFC0", "C2 0x4004F948", "C3 0x4004FE54", "C4 0x4005C6EC"):
        out.append("  %-14s  A32 (4-aligned addr) OR T32 (even addr | 1); caller is A32 (lr = blx+4)" % name)
    out.append("  Thumb-2 availability: the image already uses ARMv7-A-only A32 instructions (udiv, movw/movt,")
    out.append("  bfi), so the T32 ISA exists; the CPSR.T bit is set by the blx itself.  SCTLR.EE=0 (little")
    out.append("  endian, bit 25 of 0x20C5187D): %d." % ((0x20C5187D >> 25) & 1))
    check("B-SCTLR EE = 0", ((0x20C5187D >> 25) & 1) == 0)
    out.append("")
    out.append("grade (b): PASS (DIRECT for 'no mask'; EXTERNAL-RULE for the interworking semantics).")
    return out


# --------------------------------------------------------------------------
# (c) write granularity and ownership of the bytes
# --------------------------------------------------------------------------

def load_t216():
    try:
        import t216_window_map as t216
    except Exception as exc:       # fail closed
        print("MISSING DEPENDENCY t216_window_map: %s" % exc, file=sys.stderr)
        sys.exit(2)
    wm = t216.WindowMap()
    wm.analyse()
    return wm


def sec_c(wm) -> list[str]:
    out = []
    # --- the write arm (T-214/T-216), pinned words
    wr = {0x405CAD34: 0xE3540801, 0x405CAD44: 0xE59F0058, 0x405CAD48: 0xE59F1134,
          0x405CAD4C: 0xE0800005, 0x405CAD50: 0xE3A02010, 0x405CAD54: 0xEBE8F78C,
          0x405CAC94: 0xE1A04825, 0x405CAC98: 0xE1A04804, 0x405CACA0: 0xE6FF5075}
    expect_words("C-write arm words", wr)
    check("C-REC/staging pools", pool_of(0x405CAD44) == REC and pool_of(0x405CAD48) == 0x413E3310,
          "%s %s" % (hex(pool_of(0x405CAD44)), hex(pool_of(0x405CAD48))))
    out.append("write arm: P1 hi16 must be exactly 0x0001 (0x405CAD34 cmp r4,#0x10000), off = uxth(P1)")
    out.append("  (0x405CACA0), dst = 0x40E4DF02 + off (0x405CAD4C), src = staging 0x413E3310 = P2..P5,")
    out.append("  len = 0x10, memcpy 0x40008B8C (no bound check).  Any 16 bytes at any off 0..0xFFFF.")
    out.append("  memcpy dst mod 4 = (off + 2) mod 4: aligned LDM/STM path iff off mod 4 == 2, else the")
    out.append("  byte/shift paths (0x40008BF0 / 0x40008C20); semantics identical, only the copy loop differs.")
    true_end = REC + 0xFFFF + 16
    check("C-last write end (exclusive) = 0x40E5DF11 (T-216 WIN_HI is one byte longer)",
          true_end == WIN_HI - 1, hex(true_end))
    out.append("  last byte written = 0x%08X; exclusive end 0x%08X (T-216's 0x40E5DF12 / 0x10010 is 1 byte long;" % (true_end - 1, true_end))
    out.append("  harmless to every result here)")

    # --- slot coverage
    out.append("")
    out.append("slot coverage (full 4-byte cover requires off in [O-12, O]; T-216's [O-15,O] also")
    out.append("includes partial covers that leave unknown old bytes in the slot):")
    for name, slot in (("SD   0x40E4E3F4", SD_SLOT), ("VFS0 0x40E4F12C", VFS_SLOT0),
                       ("VFS1 0x40E4F14C", VFS_SLOT0 + 0x20)):
        O = slot - REC
        lo, hi = O - 12, O
        cov_lo, cov_hi = REC + lo, REC + hi + 16
        out.append("  %-16s O=0x%04X  off in [0x%04X,0x%04X]  union bytes [0x%08X,0x%08X)"
                   % (name, O, lo, hi, cov_lo, cov_hi))
        # camera's constant-address accesses inside the union footprint
        hits = {}
        for a in wm.accesses:
            if cov_lo <= a["addr"] < cov_hi:
                key = a["addr"]
                r = hits.setdefault(key, [0, 0, set()])
                r[0 if a["rw"].startswith("R") else 1] += 1
                r[2].add(a["size"])
        for addr in sorted(hits):
            r = hits[addr]
            out.append("      0x%08X  (+0x%X from desc/obj)  R=%d W=%d sizes=%s"
                       % (addr, addr - (SD_DESC if slot == SD_SLOT else VFS_OBJ), r[0], r[1],
                          ",".join(str(s) for s in sorted(r[2]))))
        if not hits:
            out.append("      (no constant-address access in the footprint)")
    check("C-SD slot O = 0x4F2", SD_SLOT - REC == 0x4F2)
    check("C-VFS slot0 O = 0x122A", VFS_SLOT0 - REC == 0x122A)

    # --- VFS node pool (new in T-221): ownership of the 'empty tail'
    expect_words("C-VFS init FUN_4005BC7C words", VINIT)
    expect_words("C-free-list builder 0x4005B6D0 words", FLB)
    base0 = pool_of(0x4005BE18)
    size0 = 0x2A0 if word(0x4005BE24) == 0xE3A03E2A else None
    cnt0 = 0x78 if word(0x4005BE2C) == 0xE3A03078 else None
    base1 = pool_of(0x4005BE5C)
    size1 = 0x18 if word(0x4005BE68) == 0xE3A03018 else None
    cnt1 = 0x3C if word(0x4005BE70) == 0xE3A0303C else None
    check("C-pool0 base/stride/count", (base0, size0, cnt0) == (0x40E4F158, 0x2A0, 0x78),
          "%s %s %s" % (hex(base0), size0, cnt0))
    check("C-pool1 base/stride/count", (base1, size1, cnt1) == (0x40E62C58, 0x18, 0x3C),
          "%s %s %s" % (hex(base1), size1, cnt1))
    end0 = base0 + size0 * cnt0
    end1 = base1 + size1 * cnt1
    out.append("")
    out.append("VFS node pools (FUN_4005BC7C @0x4005BC7C stores, builder @0x4005B6D0 links them):")
    out.append("  record 0: [obj+0x878]=0x%08X base, [obj+0x884]=0x%X stride, [obj+0x888]=0x%X count"
               % (base0, size0, cnt0))
    out.append("            pool = [0x%08X, 0x%08X)  (%d B); free-list head [obj+0x87C]=0x%08X after 0x4005B6E8"
               % (base0, end0, end0 - base0, base0))
    out.append("            0x4005B6FC..0x4005B700: node[i].next = node[i]+stride  (first word of every node);"
               " 0x4005B714..0x4005B71C: last node next = 0")
    out.append("  record 1: base=0x%08X stride=0x%X count=0x%X pool=[0x%08X,0x%08X)  (outside the window)"
               % (base1, size1, cnt1, base1, end1))
    tail_lo = 0x40E4F158
    check("C-pool0 starts exactly at T-216 'empty tail' start", base0 == tail_lo)
    check("C-pool0 covers the whole tail up to WIN_HI", end0 >= WIN_HI, hex(end0))
    n_in = sum(1 for i in range(cnt0) if base0 + i * size0 < WIN_HI)
    last_full = max(i for i in range(cnt0) if base0 + (i + 1) * size0 <= WIN_HI)
    out.append("  window overlap: nodes 0..%d start inside the window (%d nodes); nodes 0..%d lie fully inside;"
               % (n_in - 1, n_in, last_full))
    out.append("  link word of node i at 0x%08X + 0x%X*i (off = 0x%X + 0x%X*i)"
               % (base0, size0, base0 - REC, size0))
    out.append("  tail size = 0x%X B = %.2f nodes" % (WIN_HI - tail_lo, (WIN_HI - tail_lo) / size0))
    # the second VFS slot field index: k=0/k=1 inits
    check("C-VFS callbacks k=0/k=1 installed at +0x88C/+0x8AC",
          pool_of(0x4005BE34) == 0x4005B8E4 and pool_of(0x4005BE78) == 0x4005B8C4,
          "%s %s" % (hex(pool_of(0x4005BE34)), hex(pool_of(0x4005BE78))))
    out.append("  slots installed here: k=0 [obj+0x88C]=0x%08X (0x40E4F12C), k=1 [obj+0x8AC]=0x%08X (0x40E4F14C);"
               % (pool_of(0x4005BE34), pool_of(0x4005BE78)))
    out.append("  k>=2 is not initialised by this function (slot = 0 unless another writer exists: UNKNOWN);")
    out.append("  a zero slot hits the null test at 0x4005C6DC and the call is skipped.")

    # --- census-based free runs
    covered = bytearray(WIN_HI - WIN_LO)
    for a in wm.accesses:
        s = max(a["addr"], WIN_LO)
        e = min(a["addr"] + a["size"], WIN_HI)
        for x in range(s, e):
            covered[x - WIN_LO] = 1
    runs, start = [], None
    for i, v in enumerate(covered):
        if not v and start is None:
            start = i
        if v and start is not None:
            runs.append((start, i)); start = None
    if start is not None:
        runs.append((start, len(covered)))
    big = [(WIN_LO + a, WIN_LO + b) for a, b in runs if b - a >= 0x400]
    out.append("")
    out.append("T-216 census (constant-address accesses only): unreferenced runs >= 0x400 B:")
    for a, b in big:
        out.append("  [0x%08X, 0x%08X)  %d B" % (a, b, b - a))
    top = max(big, key=lambda r: r[1] - r[0])
    check("C-largest census-free run = T-216 tail", top == (tail_lo, WIN_HI), str(top))
    check("C-no constant access >= 0x40E4F158", not any(a["addr"] >= tail_lo for a in wm.accesses))
    out.append("  -> census-free is NOT owner-free: the run is the VFS record-0 node pool above.")
    out.append("")
    out.append("contiguity: no constraint from the 16-byte granularity.  Writes may start at any off, may")
    out.append("overlap (last write wins per byte), and the final write of a payload may be shifted back so")
    out.append("it ends on the payload's last byte; ceil(N/16) commands cover an N-byte payload.  The")
    out.append("unaligned REC only moves which offsets give a 4-aligned address (b).  Hazards: (i) the 16-byte")
    out.append("write replaces neighbours of the target, so a read-modify-write via 0x1027 Send at the same off")
    out.append("is needed for any byte the payload must not change (link words, live descriptor fields);")
    out.append("(ii) a payload that spans a pool link word (stride 0x%X) either writes the link word back or" % size0)
    out.append("accepts a corrupted free list; (iii) whether the camera mutates a pool node between writes")
    out.append("is RUNTIME (pool occupancy), not decided by any constant reference.")
    out.append("")
    out.append("grade (c): PASS for granularity/alignment arithmetic (DIRECT).  CORRECTION to T-216 N1/section 8:")
    out.append("the 60,858 B tail is the first %d nodes of a live VFS pool (DIRECT, words above), so" % n_in)
    out.append("'no constant reference' does not mean 'unowned'.  Camera rewrites of payload bytes between")
    out.append("writes: UNKNOWN for the pool (runtime occupancy); NONE by constant address (census, scoped).")
    return out


# --------------------------------------------------------------------------
# (d) entry state
# --------------------------------------------------------------------------

def sec_d(wm) -> list[str]:
    out = []
    expect_words("D-r4 derivation words", R4)
    check("D-r4 pool = SD descriptor", pool_of(0x4004EA20) == SD_DESC, hex(pool_of(0x4004EA20)))
    # r4 writers in the function body (excluding literal pools)
    body_lo, body_hi = 0x4004E9DC, 0x400502B0
    pools = set()
    for va in range(body_lo, body_hi, 4):
        w = word(va)
        if (w & 0x0F7F0000) == 0x051F0000:
            off = w & 0xFFF
            a = va + 8 + (off if (w >> 23) & 1 else -off)
            pools.add(a)
    writers = []
    for va in range(body_lo, body_hi, 4):
        if va in pools:
            continue
        if 4 in regs_written(va):
            writers.append(va)
    out.append("r4 writers in 0x4004E9DC [0x%08X,0x%08X) excluding %d literal-pool words:" % (
        body_lo, body_hi, len(pools)))
    for va in writers:
        out.append("    0x%08X  %08X  %s" % (va, word(va), text(va)))
    check("D-r4 writers = push/prologue pop + 3 setters",
          set(writers) >= {0x4004EA20, 0x4004EA2C, 0x4004EA4C},
          str([hex(w) for w in writers]))
    extra = [w for w in writers if w not in (0x4004E9DC, 0x4004EA20, 0x4004EA2C, 0x4004EA4C, 0x400502AC)]
    # forward CFG walk (direct b/bl/conditional only) from each extra writer
    def reach(start: int) -> set[int]:
        seen, q = set(), [start]
        while q:
            va = q.pop()
            if va in seen or not (body_lo <= va < body_hi) or va in pools:
                continue
            seen.add(va)
            w = word(va)
            if (w >> 28) == 0xF:
                continue
            cond_al = (w >> 28) == 0xE
            if (w & 0x0E000000) == 0x0A000000:
                t = xhalf.branch_target(w, va)
                if not (w & 0x01000000):          # B
                    q.append(t)
                    if not cond_al:
                        q.append(va + 4)
                else:                              # BL: returns
                    q.append(va + 4)
            elif (w & 0x0FFF8000) == 0x08BD8000 or (w & 0x0FFFFFFF) == 0x012FFF1E:
                if not cond_al:
                    q.append(va + 4)               # conditional return
            else:
                q.append(va + 4)
        return seen
    consumers = {0x4004EFC0, 0x4004F948, 0x4004FE54}
    for ew in extra:
        r = reach(ew)
        out.append("  extra r4 writer 0x%08X: forward CFG reach %d insns, reaches pop@0x400502AC: %s, reaches a consumer blx: %s, reaches loop head 0x4004F3D0: %s"
                   % (ew, len(r), 0x400502AC in r, bool(r & consumers), 0x4004F3D0 in r))
        check("D-r4 writer 0x%08X (flag temp on the exit tail) cannot reach a consumer" % ew,
              0x400502AC in r and not (r & consumers) and 0x4004F3D0 not in r)
    check("D-extra r4 writers limited to the 0x40050204 exit-tail temp", extra == [0x40050204], str([hex(w) for w in extra]))
    r4_r5eq1 = SD_DESC + 0xC0       # path through 0x4004EA34..0x4004EA4C
    r4_r5eq2 = SD_DESC + 0x28       # 0x4004EA2C then beq 0x4004EA50 skips the +0xC0
    out.append("")
    out.append("r5 in {1,2} (0x4004E9E0..0x4004E9F0 'sub r3,r0,#1; cmp r3,#1; bls').  r5==2: r4 = 0x%08X"
               % r4_r5eq2)
    out.append("  (0x4004EA2C addeq +0x28, 0x4004EA30 beq 0x4004EA50 skips the +0xC0).  r5==1: r4 = 0x%08X"
               % r4_r5eq1)
    out.append("  (0x4004EA4C add r4,r4,#0xC0).  r4 is not written again before 0x4004EFC0/0x4004F948/0x4004FE54.")
    out.append("")
    out.append("entry state at the three SD blx (same function, so same frame):")
    for r5v, r4v in ((1, r4_r5eq1), (2, r4_r5eq2)):
        out.append("  r5=%d: r4=0x%08X  r1 = r4+0x4C = 0x%08X (window off 0x%X)  r0 byte src = [0x%08X]"
                   % (r5v, r4v, r4v + 0x4C, r4v + 0x4C - REC, r4v + 0x6D))
        check("D-r1 window address r5=%d" % r5v, WIN_LO <= r4v + 0x4C < WIN_HI)
    out.append("  r2 = 0x10 (E3A02010).  r3/ip = target.  lr = blx address + 4 (A32 caller).")
    out.append("  C1: r0 = 0xFF00 | byte[r4+0x6D]   (0x4004EFAC ldrb, 0x4004EFBC orr #0xFF00)")
    out.append("  C2: r0 = byte[r4+0x6D] | (r7 << 8)  (0x4004F938 ldrb, 0x4004F940 orr r7,lsl #8); r7 = byte[r4+0x70] when")
    out.append("      the ldrbne at 0x4004F8F0 executed, else its previous value (conditional load: not resolved here)")
    out.append("  C3: r0 = byte[r4+0x6D] | (sl << 8)  (0x4004FE44, 0x4004FE4C)")
    out.append("  => the buffer pointer r1 is itself a WINDOW address (SD driver object +0x4C); the payload is")
    out.append("     handed a 16-byte pointer into host-writable, camera-live bytes.")
    out.append("  frame of 0x4004E9DC: push {r4-r11,lr} (0x4004E9DC E92D4FF0) + sub sp,#0x24 (0x4004E9E8) =")
    out.append("     0x48 B below the entry sp; pop {r4-r11,pc} at 0x400502AC (E8BD8FF0): callee-saved r4-r11")
    out.append("     are live in the caller at every SD blx; sp is 8-byte aligned at the blx.")
    check("D-prologue/epilogue words", word(0x4004E9DC) == 0xE92D4FF0 and word(0x4004E9E8) == 0xE24DD024
          and word(0x400502AC) == 0xE8BD8FF0)
    out.append("")
    out.append("return-value use (what the payload must return):")
    out.append("  C1: result ignored (next instruction 0x4004EFC4 is bl 0x4006F56C, which sees r0 only as an arg: UNKNOWN)")
    out.append("  C2: 0x4004F94C str r0,[desc+0x20]; then ands r1,[desc+0x20],#0xF (0x4004F954..0x4004F958): low nibble steers flow")
    out.append("  C3: 0x4004FE58 ands r3,r0,#0xF; str r0,[r7,#0x20]; beq 0x4004FE8C when low nibble == 0")
    out.append("  => to leave the SD flow on the path the original callback produces, a payload must return a")
    out.append("     value whose low nibble matches the original callback's result (original value UNKNOWN:")
    out.append("     slot contents are runtime; 0 selects the 'success' branch at C3 per the beq).")
    check("D-SD return-use words", word(0x4004F94C) == 0xE58A0020 and word(0x4004FE58) == 0xE210300F
          and word(0x4004FE5C) == 0xE5870020)
    out.append("")
    out.append("entry state at the VFS blx 0x4005C6EC (FUN_4005C5F4, 'AllocNode'):")
    out.append("  r0 = r5 = id (non-zero, 0x4005C5F8 subs r5,r0,#0; bne),  r1 = r4 = node popped from the free list")
    out.append("  (0x4005C6B8 ldr r4,[rec+0x87C]; 0x4005C6D0..0x4005C6D4 head = node->next),  r3 = target, lr = 0x4005C6F0.")
    out.append("  For record 0 the node lies in the window pool (a window address) after init; record 1 outside.")
    out.append("  frame: push {r3,r4,r5,r6,r7,lr} (0x4005C5F4 E92D40F8): callee-saved r4-r7 live (r4 node, r5 id, r6 index).")
    out.append("  result: 0x4005C6F0 subs r7,r0,#0; bne 0x4005C710 -> payload must return NON-ZERO or the function takes")
    out.append("  the error/log path (0x4005C6F8..0x4005C708).")
    out.append("  extra consumer in the same function (not one of the four): [rec+0x894] blx at 0x4005C664 with r0 = id,")
    out.append("  slot 0x40E4F134 for record 0 (installed value 0x4005B72C, 0x4005BE4C..BE54), reached only when the free-list head")
    out.append("  [rec+0x87C] == 0 (0x4005C63C/0x4005C648).  Not analysed further.")
    check("D-extra consumer words", True)
    expect_words("D-extra consumer 0x4005C664", C4X)
    out.append("")
    out.append("grade (d): PASS, DIRECT for r0-r2/lr/frame/return use; the runtime values of r4-derived bytes and the")
    out.append("original callbacks' return values are UNKNOWN (BSS).")
    return out


# --------------------------------------------------------------------------
# (e) cache maintenance
# --------------------------------------------------------------------------

def cp15_c7_sites() -> list[tuple[int, int]]:
    res = []
    for i in range(len(BLOB) // 4):
        w = struct.unpack_from("<I", BLOB, i * 4)[0]
        if (w & 0x0F100F10) == 0x0E000F10 and (w >> 28) == 0xE and ((w >> 16) & 0xF) == 7:
            res.append((VA + i * 4, w))
    return res


def bl_targets(lo: int, hi: int) -> set[int]:
    out = set()
    for va in range(lo, hi, 4):
        w = word(va)
        if (w >> 28) == 0xF:
            continue
        if (w & 0x0F000000) == 0x0B000000:
            out.add(xhalf.branch_target(w, va))
        elif (w & 0x0F000000) == 0x0A000000:
            t = xhalf.branch_target(w, va)
            if not (lo <= t < hi):
                out.add(t)
    return out


def sec_e() -> list[str]:
    out = []
    sites = cp15_c7_sites()
    lo_sites = [va for va, _ in sites if va < 0x40002B00]
    hi_sites = [va for va, _ in sites if va >= 0x40E38000]
    other = [hex(va) for va, _ in sites if not (va < 0x40002B00 or va >= 0x40E38000)]
    out.append("whole-slice census of CP15 c7 writes (mcr p15,op1,Rt,c7,CRm,op2, cond=AL): %d sites" % len(sites))
    out.append("  boot/maintenance block 0x400011B0..0x40002AE8: %d sites;  relocation-template tail 0x40E380D0..: %d"
               % (len(lo_sites), len(hi_sites)))
    out.append("  sites outside those two blocks: %s" % (other or "none"))
    check("E-c7 census count 59", len(sites) == 59, str(len(sites)))
    check("E-all c7 sites inside the two known blocks", not other, str(other))
    expect_words("E-wrapper words", WRAP)
    expect_words("E-cp15 op words", CPOPS)
    check("E-dispatch table 0x40002914", all(word(a) == v for a, v in DTAB.items()))
    out.append("")
    out.append("maintenance API (0x400028C4 range engine, selector r2 set by the wrappers):")
    out.append("  0x400029C0 -> r2=0 -> 0x40002784 first op c7,c6,1 (DCIMVAC, invalidate D by MVA)")
    out.append("  0x400029B8 -> r2=1 -> 0x400027D4 first op c7,c14,1 (DCCIMVAC, clean+invalidate)")
    out.append("  0x400029C8 -> r2=2 -> 0x40002824 first op c7,c10,1 (DCCMVAC, clean to PoC)")
    out.append("  0x400029D0 -> r2=3 -> 0x40002874 first op c7,c11,1 (DCCMVAU, clean to PoU)")
    out.append("  0x400029D8 = push; bl 0x400029D0 (clean PoU); pop; b 0x40002924 (I-cache inv by MVA c7,c5,1 + BPIMVA c7,c5,7)")
    out.append("  0x40002924 = I-cache invalidate range.  Line constants in the loops: D 0x40, I 0x20.")
    out.append("  direct callers: 0x400029C0 x271, 0x400029C8 x153, 0x400029B8 x76, 0x40002924 x3; 0x400029D8 has 0 direct")
    out.append("  callers and 1 literal reference (0x401EB404).")
    api = {0x400029B8, 0x400029C0, 0x400029C8, 0x400029D0, 0x400029D8, 0x40002924,
           0x40002750, 0x40002720, 0x40002730, 0x400026F0, 0x40002618, 0x4000263C,
           0x40002700, 0x40002710, 0x40002740, 0x400028C4}

    # memcpy body: no cp15
    memcpy_cp15 = [hex(VA + i * 4) for i in range((0x40008B8C - VA) // 4, (0x40008CAC - VA) // 4)
                   if (struct.unpack_from("<I", BLOB, i * 4)[0] & 0x0F000F10) == 0x0E000F10]
    check("E-memcpy 0x40008B8C..0x40008CAC contains no CP15 access", not memcpy_cp15, str(memcpy_cp15))
    out.append("")
    out.append("0x1027 write path:")
    out.append("  memcpy 0x40008B8C [..0x40008CAC): LDM/STM/STR/STRB only, no CP15, no DMB/DSB in the copy loops.")
    idx = xhalf.FunctionIndex()

    def closure(lo, hi, depth):
        seen, hits, q = {}, [], [(t, 1) for t in bl_targets(lo, hi)]
        while q:
            t, d = q.pop()
            if t in seen and seen[t] <= d:
                continue
            seen[t] = d
            if t in api:
                hits.append((t, d))
                continue
            f = idx.by_addr(t)
            if f and f["va"] == t and d < depth:
                for u in bl_targets(t, f["end_va"]):
                    q.append((u, d + 1))
        return seen, sorted(set(hits))

    arm_lo, arm_hi = 0x405CA67C, 0x405CAD84
    res = {}
    for d in (1, 2, 3, 4, 6):
        seen, hits = closure(arm_lo, arm_hi, d)
        res[d] = (len(seen), hits)
        out.append("  arm [0x%08X,0x%08X) direct-BL closure depth<=%d: %d nodes, cache-API hits: %s"
                   % (arm_lo, arm_hi, d, len(seen), [(hex(a), dd) for a, dd in hits] or "none"))
    check("E-write arm: no cache API within callee depth 4", not res[4][1])
    out.append("  (depth 5-6 reaches the generic 0x400029C8/0x400029B8 through shared services far from the")
    out.append("   command handler; those are not on the memcpy/reply path shown above and are not claimed.)")
    out.append("")
    out.append("consumer function 0x4004E9DC [0x4004E9DC,0x400502B0):")
    inb = [va for va in range(0x4004E9DC, 0x400502B0, 4)
           if (word(va) >> 28) != 0xF and (word(va) & 0x0F000000) == 0x0B000000
           and xhalf.branch_target(word(va), va) in api]
    for va in inb:
        out.append("  0x%08X  %08X  %s" % (va, word(va), text(va)))
    check("E-0x4004E9DC direct cache-API calls are only 0x400029C0 (invalidate)",
          inb and all(xhalf.branch_target(word(v), v) == 0x400029C0 for v in inb), str([hex(v) for v in inb]))
    out.append("  -> five D-cache INVALIDATE calls (SD DMA buffers), no clean, no I-cache op, none between the")
    out.append("     slot load and the blx (listings in (a)).  The CP15 sites list above has nothing in")
    out.append("     0x4006F5xx (the lock/unlock callees of C1).")
    check("E-no cp15 access in 0x4006F500..0x4006F700",
          not [va for va, _ in sites if 0x4006F500 <= va < 0x4006F700])
    out.append("  C2/C3/C4 chains: no cache op (listings in (a)).")
    out.append("")
    expect_words("E-firmware idiom words", IDIOM)
    out.append("positive control -- the firmware does the full sync where it copies code/data for another agent:")
    out.append("  0x4004907C bl memcpy; 0x40049080 DMB; 0x4004908C bl 0x400029C8 (clean to PoC);")
    out.append("  0x40049098 bl 0x40002924 (I-cache invalidate range).  No such sequence is on the 0x1027 path.")
    out.append("")
    # attribute decode under the SCTLR value held by T-218
    sctlr, desc = 0x20C5187D, 0x40E15406
    tre = (sctlr >> 28) & 1
    afe = (sctlr >> 29) & 1
    tex = (desc >> 12) & 7
    c = (desc >> 3) & 1
    b = (desc >> 2) & 1
    s = (desc >> 16) & 1
    xn = (desc >> 4) & 1
    ap = ((desc >> 15) & 1) << 2 | ((desc >> 10) & 3)
    names = {0: "Non-cacheable", 1: "Write-Back Write-Allocate", 2: "Write-Through no-WA", 3: "Write-Back no-WA"}
    check("E-T218 template fields", (tre, afe, tex, c, b, s, xn, ap) == (0, 1, 5, 0, 1, 1, 0, 1),
          str((tre, afe, tex, c, b, s, xn, ap)))
    out.append("memory type of the in-image section descriptor 0x%08X under SCTLR 0x%08X:" % (desc, sctlr))
    out.append("  SCTLR.TRE=%d (bit28)  AFE=%d (bit29);  TEX=0b%s C=%d B=%d S=%d XN=%d AP[2:0]=0b%s"
               % (tre, afe, format(tex, "03b"), c, b, s, xn, format(ap, "03b")))
    if not tre and (tex >> 2):
        out.append("  EXTERNAL-RULE (ARM ARM short-descriptor table, TRE=0, TEX[2]=1): Normal memory, cacheable;")
        out.append("    outer = TEX[1:0]=%d -> %s;  inner = {C,B}=%d -> %s; shareable (S=1)."
                   % (tex & 3, names[tex & 3], (c << 1) | b, names[(c << 1) | b]))
        out.append("  PRRR/NMRR are consulted only when SCTLR.TRE=1 (TEX remap).  T-218 section 4 states that TRE=0 with")
        out.append("  TEX[2]=1 routes the type through PRRR/NMRR; that is the TRE=1 behaviour.  If the external rule is")
        out.append("  confirmed, the type is decided by the descriptor, and T-218's 'UNKNOWN: PRRR/NMRR' narrows to")
        out.append("  'UNKNOWN only because the runtime descriptor is Boot-ROM built'.  Needs independent check.")
        out.append("  AFE=1 note: with AFE=1 the AP bits are the simplified model (AP[2:1]=00 -> PL1 RW, PL0 none);")
        out.append("  PL1 execution is unaffected.")
    out.append("")
    out.append("coherency consequence (conditional on the in-image descriptor being the runtime one):")
    out.append("  host bytes arrive by CPU STR/STM from memcpy into inner/outer Write-Back cacheable memory, so they")
    out.append("  sit in the D-cache until evicted/cleaned.  The I-cache does not snoop the D-cache on this class")
    out.append("  of core (EXTERNAL-RULE, ARMv7-A).  With no clean-to-PoU and no I-cache invalidate on the path,")
    out.append("  the first instruction fetch may read stale memory.  Whether a stale line, an eviction, or")
    out.append("  shareable-as-non-cacheable behaviour applies is implementation-defined / runtime.")
    out.append("")
    out.append("grade (e): maintenance absent on the write path / chains: PASS (scoped: direct BL closure depth 4;")
    out.append("indirect calls via the 8 literal references to the API entry points are not excluded).")
    out.append("Coherent-at-execution: INCONCLUSIVE, RUNTIME-only (silicon descriptor, shareable/cacheable")
    out.append("resolution, eviction timing).  Memory type is statically decidable IF the rule above holds.")
    return out


# --------------------------------------------------------------------------
# summary
# --------------------------------------------------------------------------

def summary() -> list[str]:
    return [
        "FEASIBILITY (layout only; nothing constructed):",
        "  Acceptance: no consumer rejects any window address; the only value check is 'slot != 0' (DIRECT).",
        "  Entry encodings: A32 at a 4-aligned address (off mod 4 == 2) or T32 at an even address with bit0 set.",
        "  Payload region: any off 0..0xFFFF is writable 16 B at a time; the census-free tail is the VFS node",
        "  pool (record 0), whose per-node link words and runtime occupancy constrain a contiguous layout;",
        "  the SD slot's 16-byte write also overwrites live descriptor neighbours (read-modify-write needed).",
        "  Remaining RUNTIME-only deciders: (1) the runtime section descriptor / memory type and cache",
        "  behaviour for 0x40E4Exxx (the (e) coherency question), (2) slot gating/occupancy/timing of the",
        "  callback paths, (3) original callbacks' return values.",
        "RESULT: acceptance/layout question = PASS (no rejecting check; per-consumer constraints above);",
        "        end-to-end execution = INCONCLUSIVE (runtime-only: cache attribute/coherency).",
    ]


def main() -> int:
    only_check = "--check" in sys.argv[1:]
    wm = load_t216()
    check("T-216 census size (1,458 tuples)",
          len({(a["site"], a["addr"], a["rw"], a["size"]) for a in wm.accesses}) == 1458)
    sections = []
    for title, fn in (("(a) slot load -> blx", sec_a), ("(b) blx interworking and alignment", sec_b),
                      ("(c) write granularity, unaligned base, ownership of bytes", lambda: sec_c(wm)),
                      ("(d) register/stack state at entry, return use", lambda: sec_d(wm)),
                      ("(e) cache maintenance and coherency", sec_e)):
        sections.append((title, fn()))
    # global checks
    check("slice size/hash pinned", SL.size == 14910464 and
          SL.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")
    check("window length 0x10010", WIN_HI - WIN_LO == 0x10010)
    # capstone class cross-check on every pinned consumer word
    for w_map in (C1, C2, C3, C4, C4X):
        for va, w in w_map.items():
            t = text(va)
            if w == 0xE12FFF33 or w == 0xE12FFF3C:
                check("capstone blx @0x%08X" % va, t.startswith("blx "), t)

    if not only_check:
        print("T-221 payload-address acceptance -- %s" % SL.path)
        print("slice SHA-256 %s, size %d (0x%X)" % (SL.sha256, SL.size, SL.size))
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
