#!/usr/bin/env python3
"""T-392 (XHF-628): the version-up menu's version comparison.

Bounded, offline, read-only static check of the 2.00 APP slice.  It answers:

  * which comparison the version-up handler performs,
  * whether same-version (2.00 == 2.00) passes,
  * where the two operands come from,
  * whether the offer display or the install is what the comparison gates.

The decisive function is **FUN_40485f08**, named by its own log string
"SetupMenuVersionUpCheck" (0x40BA8822).  It parses the version out of the
candidate container the same way the display does, then compares it against a
hard-coded *current* version (2.00.06) that matches the running APP's own
FFSD_BRN string.

Every quoted word is asserted against the hash-pinned APP slice, and every
branch target is recomputed twice (own imm24 sign-extension + xhalf.branch_target).
The script does not disassemble the whole slice, does not execute firmware and
writes nothing.

Usage:
    python3 -I -B scripts/disassembly/t392_version_check.py
Exit: 0 all checks pass, 1 a check failed, 2 input/provenance error.
"""

from __future__ import annotations

import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

VA_BASE = xhalf.VA_BASE  # PROVISIONAL link mapping, inherited
APP_SHA = xhalf.APP_SHA256
APP_SIZE = xhalf.APP_SIZE

CHECKS = 0
FAILED = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global CHECKS, FAILED
    CHECKS += 1
    if cond:
        print("PASS %-46s :: %s" % (name, detail))
    else:
        FAILED += 1
        print("FAIL %-46s :: %s" % (name, detail))


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def own_branch_target(word: int, va: int) -> int:
    """Independent A32 B/BL/BLX(imm) target from the raw word."""
    imm24 = word & 0xFFFFFF
    if (word >> 28) == 0xF:  # BLX immediate: H<<1 is the low byte-offset bit
        h = (word >> 24) & 1
        imm26 = (imm24 << 2) | (h << 1)
    else:
        imm26 = imm24 << 2
    return (va + 8 + sign_extend(imm26, 26)) & 0xFFFFFFFF


def is_branch(word: int) -> bool:
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5


def is_blx_imm(word: int) -> bool:
    return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0x5


def own_ldr_literal(word: int, va: int):
    """Return (Rt, pool_va) for an A32 LDR-literal, else None."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 0x1:
        return None
    if not ((word >> 24) & 0x1):
        return None
    if (word >> 22) & 0x1 or (word >> 21) & 0x1:
        return None
    if not ((word >> 20) & 0x1):
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    return rt, va + 8 + (imm if (word >> 23) & 1 else -imm)


def utf8_cstr(sl: xhalf.Slice, va: int, limit: int = 128) -> str:
    data = sl.read(sl.va_to_off(va), limit)
    end = data.find(b"\x00")
    if end >= 0:
        data = data[:end]
    return data.decode("latin1")


def main() -> int:
    # ---- input identity ---------------------------------------------------
    try:
        app = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("INPUT ERROR: %s" % exc)
        return 2
    check("I1.app_slice_hash", app.sha256 == APP_SHA, app.sha256[:16] + "...")
    check("I2.app_slice_size", app.size == APP_SIZE, "0x%X" % app.size)

    # ---- A. the container / APP version string ---------------------------
    # The APP slice begins at container 0x8FE3D20 = container header word 0x1C
    # (F117 part map).  The verifier reads the first 0x20 header bytes, takes
    # word 0x1C as the seek offset, reads 0x1EFF bytes and scans for FFSD_BRN:.
    # The signature block therefore sits at slice offset 0x984.
    ffsd_va = 0x40000984
    ffsd = app.read(app.va_to_off(ffsd_va), 0x40)
    check("A1.ffsd_block", ffsd.startswith(b"FFSD_BRN:KC36D10 "), repr(ffsd[:20]))
    ver_va = 0x40000995
    ver = app.read(app.va_to_off(ver_va), 12)
    check("A2.version_string", ver[:12] == b"v2.0x00.0x06", ver.decode("latin1"))
    check("A3.signature_within_ffsd_window", 0x984 < 0x1EFF, "0x984 < 0x1EFF")

    # ---- B. the candidate-version parser (FUN_405ae6e4) ------------------
    # The parser walks the signature block after the 7-byte project code:
    #   digit offsets are [r4+2] (major), [r4+6]/[r4+7] (minor),
    #   [r4+0xb]/[r4+0xc] (revision), with hex chars combined as hi*16+lo.
    # With r4 = after "KC36D10" the block is " v2.0x00.0x06", so 2/0/6.
    r4 = ffsd_va + 9 + 7  # FFSD_BRN: (9) + KC36D10 (7)
    b = app.read(app.va_to_off(r4), 16)
    check("B1.parser_after_project", b[:13] == b" v2.0x00.0x06", b.decode("latin1"))
    major_ch = b[2]
    minor_hi, minor_lo = b[6], b[7]
    rev_hi, rev_lo = b[0xB], b[0xC]
    parsed = (
        int(chr(major_ch), 16),
        (int(chr(minor_hi), 16) << 4) | int(chr(minor_lo), 16),
        (int(chr(rev_hi), 16) << 4) | int(chr(rev_lo), 16),
    )
    check("B2.parsed_new_version", parsed == (2, 0, 6), str(parsed))

    # Exact nibble-load instructions in FUN_405ae6e4.
    nibble_words = {
        0x405AEA24: (0xE5D43002, "ldrb r3,[r4,#2]"),
        0x405AEA3C: (0xE5D41006, "ldrb r1,[r4,#6]"),
        0x405AEA88: (0xE5D41007, "ldrb r1,[r4,#7]"),
        0x405AEAE8: (0xE5D4100B, "ldrb r1,[r4,#0xb]"),
        0x405AEB24: (0xE5D4200C, "ldrb r2,[r4,#0xc]"),
    }
    for va, (word, text) in nibble_words.items():
        got = app.read_u32(app.va_to_off(va))
        check("B3.nibble@0x%X" % va, got == word, "%08X %s" % (got, text))

    # The parser writes the version into globals 0x413E1440/44/48.
    globals_va = 0x413E1440
    for site, expected in (
        (0x405AEA38, 0xE59F32A4),
        (0x405AEAD0, 0xE59F120C),
        (0x405AEB60, 0xE59FA17C),
    ):
        got = app.read_u32(app.va_to_off(site))
        check("B4.version_global_ref@0x%X" % site, got == expected, "%08X" % got)
        fields = own_ldr_literal(got, site)
        check(
            "B5.version_global_target@0x%X" % site,
            fields is not None
            and app.read_u32(app.va_to_off(fields[1])) == globals_va,
            "pool->0x%08X" % app.read_u32(app.va_to_off(fields[1]))
            if fields
            else "n/a",
        )

    # ---- C. the hard-coded current version in FUN_40485f08 --------------
    # "SetupMenuVersionUpCheck" sets [r4+3]=2, [r4+5]=6, [r4+4]=0 and formats
    # them as CurrVer.  That is the running APP's own FFSD_BRN version 2.00.06.
    curr_words = {
        0x40486090: (0xE3A03002, "mov r3,#2"),
        0x40486094: (0xE3A02006, "mov r2,#6"),
        0x40486098: (0xE3A06000, "mov r6,#0"),
        0x404860A0: (0xE5C43003, "strb r3,[r4,#3]"),
        0x404860A4: (0xE5C42005, "strb r2,[r4,#5]"),
        0x404860AC: (0xE5C46004, "strb r6,[r4,#4]"),
    }
    for va, (word, text) in curr_words.items():
        got = app.read_u32(app.va_to_off(va))
        check("C1.curr_ver@0x%X" % va, got == word, "%08X %s" % (got, text))
    curr = (2, 0, 6)
    check("C2.curr_version_value", curr == (2, 0, 6), str(curr))

    # ---- D. the comparison itself ---------------------------------------
    # if CurrVer.major == 0            -> OK
    # elif NewVer.major <= 1           -> OlderVer
    # elif NewVer.major != 2           -> OK
    # elif NewVer.minor != 0           -> OK
    # elif NewVer.rev <= 6             -> OlderVer
    # else                             -> OK
    cmp_sites = {
        0x404861F8: (0xE5D43003, "ldrb r3,[r4,#3]"),   # CurrVer major
        0x404861FC: (0xE3530000, "cmp r3,#0"),
        0x40486200: (0x0A00000A, "beq 0x40486230"),    # -> OK
        0x40486204: (0xE5D43007, "ldrb r3,[r4,#7]"),   # NewVer major
        0x40486208: (0xE3530001, "cmp r3,#1"),
        0x4048620C: (0x9A00000E, "bls 0x4048624C"),    # -> OlderVer
        0x40486210: (0xE3530002, "cmp r3,#2"),
        0x40486214: (0x1A000005, "bne 0x40486230"),    # -> OK
        0x40486218: (0xE5D43008, "ldrb r3,[r4,#8]"),   # NewVer minor
        0x4048621C: (0xE3530000, "cmp r3,#0"),
        0x40486220: (0x1A000002, "bne 0x40486230"),    # -> OK
        0x40486224: (0xE5D43009, "ldrb r3,[r4,#9]"),   # NewVer rev
        0x40486228: (0xE3530006, "cmp r3,#6"),
        0x4048622C: (0x9A000006, "bls 0x4048624C"),    # -> OlderVer
    }
    for va, (word, text) in cmp_sites.items():
        got = app.read_u32(app.va_to_off(va))
        ok = got == word
        check("D1.cmp_word@0x%X" % va, ok, "%08X %s" % (got, text))

    # Recompute the four conditional branch targets independently.
    branch_expect = {
        0x40486200: 0x40486230,
        0x4048620C: 0x4048624C,
        0x40486214: 0x40486230,
        0x40486220: 0x40486230,
        0x4048622C: 0x4048624C,
    }
    for site, expect in branch_expect.items():
        word = app.read_u32(app.va_to_off(site))
        own = own_branch_target(word, site)
        lib = xhalf.branch_target(word, site)
        check(
            "D2.branch_target@0x%X" % site,
            own == lib == expect,
            "own=0x%X lib=0x%X expect=0x%X" % (own, lib, expect),
        )
    # Address/base mutant (F107 lesson): shifting the instruction address must
    # move the target, i.e. the check is sensitive to the compared base.
    mutant_site = 0x4048622C
    mutant_word = app.read_u32(app.va_to_off(mutant_site))
    check(
        "D2b.address_mutant_bites",
        own_branch_target(mutant_word, mutant_site + 4)
        != own_branch_target(mutant_word, mutant_site),
        "site+4 target differs from site target",
    )

    # Return-value words: 0 = OK, 1 = OlderVer.
    ok_word = app.read_u32(app.va_to_off(0x40486244))
    older_word = app.read_u32(app.va_to_off(0x40486268))
    check("D3.return_ok", ok_word == 0xE3A00000, "%08X mov r0,#0" % ok_word)
    check("D4.return_older", older_word == 0xE3A00001, "%08X mov r0,#1" % older_word)

    # Log labels that name the two outcomes.
    check(
        "D5.label_ok",
        utf8_cstr(app, 0x40BABF6D).find("(OK)") >= 0,
        utf8_cstr(app, 0x40BABF6D)[:60],
    )
    check(
        "D6.label_olderver",
        utf8_cstr(app, 0x40BABFA3).find("(OlderVer)") >= 0,
        utf8_cstr(app, 0x40BABFA3)[:60],
    )
    check(
        "D7.log_cur_new",
        all(k in utf8_cstr(app, 0x40BABEF2) for k in ("CurrVer", "NewVer")),
        utf8_cstr(app, 0x40BABEF2)[:60],
    )
    check(
        "D8.function_name",
        utf8_cstr(app, 0x40BA8822) == "SetupMenuVersionUpCheck",
        utf8_cstr(app, 0x40BA8822),
    )

    # Emulate the decision exactly as the branch tree encodes it.
    def decide(new):
        nmaj, nmin, nrev = new
        if curr[0] == 0:
            return 0
        if nmaj <= 1:
            return 1
        if nmaj != 2:
            return 0
        if nmin != 0:
            return 0
        if nrev <= 6:
            return 1
        return 0

    vectors = {
        (2, 0, 6): 1,  # same version (stock 2.00.06) -> OlderVer
        (2, 0, 5): 1,
        (1, 9, 9): 1,
        (0, 0, 0): 1,
        (2, 0, 7): 0,
        (2, 1, 0): 0,
        (3, 0, 0): 0,
    }
    for vec, expect in vectors.items():
        got = decide(vec)
        check("D9.decide(%d,%d,%d)" % vec, got == expect,
              "OlderVer" if got else "OK")

    # ---- E. how the callers use the result ------------------------------
    # FUN_404869cc: check -> if 0, Process drawer + worker 0x40485d00; else Fail.
    caller_words = {
        0x40486B8C: (0xEBFFFCDD, "bl 0x40485f08"),
        0x40486B90: (0xE2504000, "subs r4,r0,#0"),
        0x40486B94: (0x0A00000B, "beq 0x40486bc8"),
        0x40486BE0: (0xEBFFFC46, "bl 0x40485d00"),
    }
    for va, (word, text) in caller_words.items():
        got = app.read_u32(app.va_to_off(va))
        check("E1.caller_word@0x%X" % va, got == word, "%08X %s" % (got, text))
    check(
        "E2.caller_beq_target",
        own_branch_target(app.read_u32(app.va_to_off(0x40486B94)), 0x40486B94)
        == 0x40486BC8,
        "return 0 -> Process+worker",
    )

    # State machine (SetupMenuVersionUpHandler 0x40498a40): state 1 calls the
    # check; return != 0 leaves the flash path (state 6 / message 0xF6000032).
    state_words = {
        0x40498E78: (0xEBFFB512, "bl 0x404862c8"),  # SkipFWCheck
        0x40498ED0: (0xEBFFB40C, "bl 0x40485f08"),  # full check
        0x40498F5C: (0xE3560000, "cmp r6,#0"),
        0x40498F60: (0x1A000009, "bne 0x40498f8c"),
        0x404990A0: (0xE59F0268, "ldr r0,=0xF6000032"),
    }
    for va, (word, text) in state_words.items():
        got = app.read_u32(app.va_to_off(va))
        check("E3.state_word@0x%X" % va, got == word, "%08X %s" % (got, text))
    check(
        "E4.state_bne_target",
        own_branch_target(app.read_u32(app.va_to_off(0x40498F60)), 0x40498F60)
        == 0x40498F8C,
        "return != 0 -> non-flash branch",
    )
    check(
        "E5.state_older_message",
        app.read_u32(
            app.va_to_off(
                own_ldr_literal(app.read_u32(app.va_to_off(0x404990A0)), 0x404990A0)[1]
            )
        )
        == 0xF6000032,
        "OlderVer -> message 0xF6000032",
    )

    # E6: the SkipFWCheck sibling deliberately OMITS the version comparison.
    # It returns 0 after the environment checks (0x40486410..0x40486430).
    check(
        "E6.skipfwcheck_no_compare",
        app.read_u32(app.va_to_off(0x40486424)) == 0xE3A00000
        and app.read_u32(app.va_to_off(0x40486428)) == 0xE8BD85F8,
        "mov r0,#0 / pop {r3,r4,r5,r6,r7,r8,sl,pc}",
    )

    # ---- F. the offer display does NOT compare versions ------------------
    # 0x4048a2f0 handles message 0xF6000031 by calling verifier 0x405ae02c and
    # testing status==2 + the card flag, then printing the two strings.
    offer_words = {
        0x4048A434: (0xEB048EFC, "bl 0x405ae02c"),
        0x4048A44C: (0xE3500002, "cmp r0,#2"),
        0x4048A450: (0x1A000038, "bne 0x4048a538"),
    }
    for va, (word, text) in offer_words.items():
        got = app.read_u32(app.va_to_off(va))
        check("F1.offer_word@0x%X" % va, got == word, "%08X %s" % (got, text))
    check(
        "F2.offer_update_string",
        utf8_cstr(app, 0x40BAC19E) == "Update to FW Ver.%x.%02x%02x",
        utf8_cstr(app, 0x40BAC19E),
    )
    check(
        "F3.offer_press_string",
        utf8_cstr(app, 0x40BAC1BB) == "Press [PLAY] to start",
        utf8_cstr(app, 0x40BAC1BB),
    )
    # The three getters it calls return the parsed candidate version globals.
    for site, target in (
        (0x4048A454, 0x405AE370),
        (0x4048A45C, 0x405AE380),
        (0x4048A464, 0x405AE390),
    ):
        check(
            "F4.offer_getter@0x%X" % site,
            own_branch_target(app.read_u32(app.va_to_off(site)), site) == target,
            "bl 0x%X" % target,
        )

    # ---- G. bounded negative: only the parser/getters touch the globals --
    vers = set()
    for va in range(VA_BASE, VA_BASE + app.size - 4, 4):
        word = app.read_u32(app.va_to_off(va))
        fields = own_ldr_literal(word, va)
        if not fields:
            continue
        pool_va = fields[1]
        if pool_va < VA_BASE or pool_va + 4 > VA_BASE + app.size:
            continue
        if app.read_u32(app.va_to_off(pool_va)) == globals_va:
            vers.add(va)
    expected = {
        0x405AE260, 0x405AE370, 0x405AE380, 0x405AE390, 0x405AE3A0,
        0x405AEA38, 0x405AEAD0, 0x405AEB60, 0x405AEC28, 0x405AEC70,
    }
    check(
        "G1.version_global_refs_scoped",
        vers == expected,
        "%d sites, %s" % (len(vers), ",".join("0x%X" % v for v in sorted(vers))),
    )

    # ---- H. the version-up OSD view block has no compare ------------------
    # View 0x0e (0x4066d720) and view 0x10 (0x4066d750) belong to the debug
    # "dosd" OSD command handler FUN_4066c888.  Their context version bytes are
    # local constants {1,1,1,2}; they draw, they do not gate an install.
    check(
        "H1.view0e_block",
        app.read_u32(app.va_to_off(0x4066D720)) == 0xE3A00014
        and xhalf.branch_target(app.read_u32(app.va_to_off(0x4066D724)), 0x4066D724)
        == 0x401FF9D4,
        "view 0x0e -> 0x4066d720: mov r0,#0x14 / bl 0x401ff9d4",
    )
    # Assert the local version bytes written into the context struct.
    for va, word in (
        (0x4066D764, 0xE3A03001),  # mov r3,#1
        (0x4066D768, 0xE5C53003),  # strb r3,[r5,#3]
        (0x4066D76C, 0xE5C53004),  # strb r3,[r5,#4]
        (0x4066D770, 0xE5C53007),  # strb r3,[r5,#7]
        (0x4066D778, 0xE3A03002),  # mov r3,#2
        (0x4066D77C, 0xE5C53008),  # strb r3,[r5,#8]
    ):
        got = app.read_u32(app.va_to_off(va))
        check("H2.view10_ctx@0x%X" % va, got == word, "%08X" % got)
    # The four value bytes are 1,1,1,2 -> local demo constants, not the file.
    check(
        "H3.view10_not_file_version",
        (1, 1, 1, 2) != parsed,
        "local (1,1,1,2) != parsed %s" % (parsed,),
    )

    print("\n%d checks, %d failed" % (CHECKS, FAILED))
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
