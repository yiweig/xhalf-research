#!/usr/bin/env python3
"""T-395 (XHF-631): the CurrVer readers census for the version bump.

Bounded, offline, read-only static census of the 2.00 APP slice.  It answers:

  * the exact bytes of the three bumped sites (V1/V2/V3) and what the bump
    does to each;
  * every reference (literal, raw word, MOVW/MOVT, ADR, direct BL) to those
    sites and to the APP's embedded FFSD_BRN block;
  * the OTHER hard-coded copies of the (2,0,6) version triple that the bump
    does NOT touch, with the readers of each;
  * the effect of 2,0,7 / 2,0,8 on the install gate, the version-up display,
    the offer display, the Bluetooth/phone-app handshake, the PTP/USB path,
    and the metadata/log consumers.

The script asserts quoted instruction words and pool values against the
hash-pinned APP slice (``xhalf.load_slice``), recomputes branch targets and
LDR-literal pool addresses mechanically, and writes nothing.  It does not
execute firmware, and it does not claim that any on-screen label is rendered:
it identifies the strings the code builds and the fields it reads.

Usage:
    python3 -I -B scripts/disassembly/t395_currver_readers.py
    python3 -I -B scripts/disassembly/t395_currver_readers.py --scan
Exit: 0 all checks pass, 1 a check failed, 2 input/provenance error.

--scan additionally runs the broad MOV-immediate triple census (informational;
it is deliberately loose and produces many false positives; the report lists
the version-semantic subset).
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

VA_BASE = xhalf.VA_BASE
APP_SHA = xhalf.APP_SHA256

CHECKS = 0
FAILED = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global CHECKS, FAILED
    CHECKS += 1
    if cond:
        print("PASS %-52s :: %s" % (name, detail))
    else:
        FAILED += 1
        print("FAIL %-52s :: %s" % (name, detail))


def word(app: "xhalf.Slice", va: int) -> int:
    return app.read_u32(app.va_to_off(va))


def cstr(app: "xhalf.Slice", va: int, limit: int = 96) -> str:
    raw = app.read(app.va_to_off(va), limit)
    return raw.split(b"\0")[0].decode("ascii", "replace")


def ldr_target(app: "xhalf.Slice", va: int) -> int | None:
    """Return the pool word address of a PC-relative LDR, else None."""
    decoded = app.decode_word(va)
    if decoded.kind != "ldr_literal":
        return None
    return decoded.pool_va


def pool_value(app: "xhalf.Slice", ldr_va: int) -> int:
    decoded = app.decode_word(ldr_va)
    if decoded.kind != "ldr_literal":
        raise AssertionError("0x%X is not an LDR-literal" % ldr_va)
    if decoded.pool_value is None:
        raise AssertionError("0x%X pool word is outside the slice" % ldr_va)
    return decoded.pool_value


def mov_imm(app: "xhalf.Slice", va: int) -> tuple[int, int] | None:
    """MOV (immediate) -> (Rd, value), or None.  ARM condition AL only."""
    w = word(app, va)
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    imm = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    value = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
    return (w >> 12) & 0xF, value


def bl_calls(app: "xhalf.Slice", target: int) -> list[tuple[int, str]]:
    """Direct B/BL/BLX(imm) sites whose target is exactly ``target``."""
    blob = app.read(0, app.size)
    n = len(blob) & ~3
    out = []
    for off in range(0, n, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if (w >> 28) == 0xF:
            continue
        if ((w >> 25) & 7) != 0b101:
            continue
        va = VA_BASE + off
        if xhalf.branch_target(w, va) == target:
            out.append((va, "bl" if (w >> 24) & 1 else "b"))
    return out


def main() -> int:
    app = xhalf.load_slice("app")
    print(
        "slice %s size=%d (0x%X) sha256=%s"
        % (app.path if hasattr(app, "path") else "app", app.size, app.size, app.sha256)
    )

    # ---- A. provenance ---------------------------------------------------
    check("A1.slice_size", app.size == 0xE38400, "0x%X" % app.size)
    check("A2.slice_sha256", app.sha256 == APP_SHA, app.sha256)

    # ---- B. the three bumped sites --------------------------------------
    # V1: the APP's embedded FFSD_BRN revision digit, VA 0x400009A0.
    check(
        "B1.ffsd_block",
        app.read(app.va_to_off(0x40000984), 44).startswith(
            b"FFSD_BRN:KC36D10 v2.0x00.0x06@HW_KC36D10_B0"
        ),
        repr(cstr(app, 0x40000984, 48)),
    )
    v1 = app.read(app.va_to_off(0x400009A0), 1)[0]
    check("B2.V1_rev_digit", v1 == ord("6"), "0x%02X %r" % (v1, chr(v1)))

    # V2: mov r2,#6 stored to CurrVer.rev / used as the log argument.
    check("B3.V2_word", word(app, 0x40486094) == 0xE3A02006, "0x%08X" % word(app, 0x40486094))
    check("B4.V2_mov", mov_imm(app, 0x40486094) == (2, 6), str(mov_imm(app, 0x40486094)))

    # V3: cmp r3,#6 in the decision tree.
    check("B5.V3_word", word(app, 0x40486228) == 0xE3530006, "0x%08X" % word(app, 0x40486228))
    check(
        "B6.V3_branch",
        xhalf.branch_target(word(app, 0x4048622C), 0x4048622C) == 0x4048624C,
        "0x%X" % xhalf.branch_target(word(app, 0x4048622C), 0x4048622C),
    )

    # The check's struct stores: [r4+3]=major(2), [r4+5]=rev(6), [r4+4]=minor(0).
    check("B7.store_major", word(app, 0x404860A0) == 0xE5C43003, "strb r3,[r4,#3]")
    check("B8.store_rev", word(app, 0x404860A4) == 0xE5C42005, "strb r2,[r4,#5]")
    check("B9.store_minor", word(app, 0x404860AC) == 0xE5C46004, "strb r6,[r4,#4]")
    check("B10.major_imm", mov_imm(app, 0x40486090) == (3, 2), str(mov_imm(app, 0x40486090)))
    check("B11.minor_imm", mov_imm(app, 0x40486098) == (6, 0), str(mov_imm(app, 0x40486098)))

    # ---- C. reference census for the three sites and the FFSD block -----
    ffsd_addrs = (0x40000984, 0x40000995, 0x400009A0)
    code_addrs = (0x40486094, 0x40486228)
    for va in ffsd_addrs + code_addrs:
        hits = app.literal_refs(va)
        check("C1.literal_refs_0x%X" % va, len(hits) == 0, "%d sites" % len(hits))

    blob = app.read(0, app.size)
    n = len(blob) & ~3
    raw_hits = []
    movw_hits = []
    adr_hits = []
    targets = set(ffsd_addrs + code_addrs)
    for off in range(0, n, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if w in targets:
            raw_hits.append(VA_BASE + off)
        if (w & 0x0F7F0000) in (0x028F0000, 0x024F0000) and ((w >> 12) & 0xF) != 0xF:
            imm = w & 0xFFF
            rot = ((w >> 8) & 0xF) * 2
            imm = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
            pc = VA_BASE + off + 8
            t = (pc + imm) & 0xFFFFFFFF if (w & 0x00800000) else (pc - imm) & 0xFFFFFFFF
            if t in targets:
                adr_hits.append(VA_BASE + off)
    for off in range(0, n - 4, 4):
        w1 = struct.unpack_from("<I", blob, off)[0]
        w2 = struct.unpack_from("<I", blob, off + 4)[0]
        if (
            (w1 & 0x0FF00000) == 0x03000000
            and (w2 & 0x0FF00000) == 0x03400000
            and ((w1 >> 12) & 0xF) == ((w2 >> 12) & 0xF)
        ):
            low = ((w1 >> 4) & 0xF000) | (w1 & 0xFFF)
            high = ((w2 >> 4) & 0xF000) | (w2 & 0xFFF)
            if ((high << 16) | low) in targets:
                movw_hits.append(VA_BASE + off)
    check("C2.raw_ptr_words", not raw_hits, str([hex(v) for v in raw_hits]))
    check("C3.movw_movt", not movw_hits, str([hex(v) for v in movw_hits]))
    check("C4.adr", not adr_hits, str([hex(v) for v in adr_hits]))

    callers = bl_calls(app, 0x40485F08)
    check(
        "C5.gate_callers",
        callers
        == [
            (0x40486B8C, "bl"),
            (0x40498ED0, "bl"),
            (0x40499048, "bl"),
        ],
        str([(hex(v), k) for v, k in callers]),
    )

    # The FFSD block is read from the candidate FILE, not from its VA: the
    # parser/offer verifier read H:\FW_TEMP.DAT and scan for the signature.
    check(
        "C6.file_parser_sig",
        cstr(app, 0x40BE1056, 16) == "FFSD_BRN:",
        repr(cstr(app, 0x40BE1056, 16)),
    )
    check(
        "C7.file_parser_open",
        cstr(app, 0x40BAC252, 20) == "H:\\FW_TEMP.DAT",
        repr(cstr(app, 0x40BAC252, 20)),
    )

    # ---- D. the gate decision (already byte-validated in T-392/T-393) ----
    def decide(major: int, minor: int, rev: int) -> str:
        # Mirrors 0x404861F8..0x40486230 exactly.
        if major == 0:
            return "OK"
        if major <= 1:
            return "OlderVer"
        if major != 2:
            return "OK"
        if minor != 0:
            return "OK"
        if rev <= 6:
            return "OlderVer"
        return "OK"

    check("D1.decide(2,0,6)", decide(2, 0, 6) == "OlderVer", decide(2, 0, 6))
    check("D2.decide(2,0,7)", decide(2, 0, 7) == "OK", decide(2, 0, 7))
    check("D3.decide(2,0,8)", decide(2, 0, 8) == "OK", decide(2, 0, 8))

    # ---- E. copy 2: SetupMenuVersionUpCreator (0x4048680C) --------------
    check("E1.creator_name", cstr(app, 0x40BA887D, 28) == "SetupMenuVersionUpCreator",
          repr(cstr(app, 0x40BA887D, 28)))
    check("E2.creator_major", mov_imm(app, 0x4048683C) == (3, 2), str(mov_imm(app, 0x4048683C)))
    check("E3.creator_rev", mov_imm(app, 0x4048682C) == (2, 6), str(mov_imm(app, 0x4048682C)))
    check("E4.creator_minor", mov_imm(app, 0x40486828) == (5, 0), str(mov_imm(app, 0x40486828)))
    check("E5.creator_store_major", word(app, 0x40486854) == 0xE5C43048, "strb r3,[r4,#0x48]")
    check("E6.creator_store_minor", word(app, 0x4048685C) == 0xE5C45049, "strb r5,[r4,#0x49]")
    check("E7.creator_store_rev", word(app, 0x40486838) == 0xE5C4204A, "strb r2,[r4,#0x4a]")
    check(
        "E8.creator_format",
        pool_value(app, 0x40486850) == 0x40BABECE,
        repr(cstr(app, 0x40BABECE, 16)),
    )
    check(
        "E9.creator_log_string",
        "szCurrVer:%s" in cstr(app, 0x40BAC01B, 48),
        repr(cstr(app, 0x40BAC01B, 48)),
    )

    # ---- F. copy 3: BTInterface_SendInfoToAPP_DscFwVersion (0x404CD004) -
    check("F1.bt_name", cstr(app, 0x40BB6714, 40) == "BTInterface_SendInfoToAPP_DscFwVersion",
          repr(cstr(app, 0x40BB6714, 40)))
    check("F2.bt_major", mov_imm(app, 0x404CD034) == (3, 2), str(mov_imm(app, 0x404CD034)))
    check("F3.bt_rev", mov_imm(app, 0x404CD028) == (3, 6), str(mov_imm(app, 0x404CD028)))
    check("F4.bt_minor", mov_imm(app, 0x404CD024) == (5, 0), str(mov_imm(app, 0x404CD024)))
    check("F5.bt_arg_minor", word(app, 0x404CD030) == 0xE58D5000, "str r5,[sp]")
    check("F6.bt_arg_rev", word(app, 0x404CD02C) == 0xE58D3004, "str r3,[sp,#4]")
    check(
        "F7.bt_format",
        pool_value(app, 0x404CD040) == 0x40BB80BC,
        repr(cstr(app, 0x40BB80BC, 16)),
    )
    check(
        "F8.bt_log_field",
        cstr(app, 0x40BB80EF, 40) == "pDscFwVersion->FirmwareRevision=%s\n",
        repr(cstr(app, 0x40BB80EF, 40)),
    )
    check(
        "F9.bt_caller_is_tail_branch",
        bl_calls(app, 0x404CD004) == [(0x405B79D4, "b")],
        str([(hex(v), k) for v, k in bl_calls(app, 0x404CD004)]),
    )

    # ---- G. copy 4: the early HCE version log (0x400DE17C) --------------
    check("G1.early_major", mov_imm(app, 0x400DE1AC) == (2, 2), str(mov_imm(app, 0x400DE1AC)))
    check("G2.early_minor", mov_imm(app, 0x400DE1B0) == (3, 0), str(mov_imm(app, 0x400DE1B0)))
    check("G3.early_rev", mov_imm(app, 0x400DE19C) == (6, 6), str(mov_imm(app, 0x400DE19C)))
    check(
        "G4.early_format",
        pool_value(app, 0x400DE1B4) == 0x40AF6D1E,
        repr(cstr(app, 0x40AF6D1E, 40)),
    )

    # ---- H. the version getters (copy 5) --------------------------------
    for va, value in ((0x400DE164, 2), (0x400DE16C, 0), (0x400DE174, 6)):
        check(
            "H1.getter_0x%X" % va,
            word(app, va) == (0xE3A00000 | value),
            "mov r0,#%d" % value,
        )

    # ---- I. the version-up drawers read the gate's context --------------
    # The handler's r4 (the check's r4) is the message context at [msg+4];
    # the drawers load the same [msg+4] before reading +3/+4/+7/+8.
    check("I0.handler_msg_ptr", word(app, 0x40498A4C) == 0xE5932028, "ldr r2,[r3,#0x28]")
    check("I0.handler_ctx_load", word(app, 0x40498A54) == 0xE5924004, "ldr r4,[r2,#4]")
    check("I0.handler_passes_ctx", word(app, 0x40498EC8) == 0xE1A01004, "mov r1,r4")
    check("I0.init_ctx_load", word(app, 0x4058E3A8) == 0xE5965004, "ldr r5,[r6,#4]")
    check("I0.vermsg_ctx_load", word(app, 0x4058E6C4) == 0xE5964004, "ldr r4,[r6,#4]")
    check("I0.done_ctx_load", word(app, 0x4058EFF4) == 0xE5945004, "ldr r5,[r4,#4]")
    # Init drawer 0x4058E380: r5 = [msg+4]; ldrb [r5+3], [r5+4].
    check("I1.init_read_major", word(app, 0x4058E3C4) == 0xE5D53003, "ldrb r3,[r5,#3]")
    check("I2.init_read_minor", word(app, 0x4058E3C0) == 0xE5D52004, "ldrb r2,[r5,#4]")
    check(
        "I3.init_format",
        pool_value(app, 0x4058E3D4) == 0x40BDD4E2,
        repr(cstr(app, 0x40BDD4E2, 20)),
    )
    # VerMsg drawer 0x4058E69C: [r4+3],[r4+4] -> [r4+7],[r4+8].
    check("I4.vermsg_curr_major", word(app, 0x4058E6E0) == 0xE5D43003, "ldrb r3,[r4,#3]")
    check("I5.vermsg_curr_minor", word(app, 0x4058E6DC) == 0xE5D42004, "ldrb r2,[r4,#4]")
    check("I6.vermsg_new_major", word(app, 0x4058E6E8) == 0xE5D42007, "ldrb r2,[r4,#7]")
    check("I7.vermsg_new_minor", word(app, 0x4058E6F4) == 0xE5D42008, "ldrb r2,[r4,#8]")
    check(
        "I8.vermsg_format",
        pool_value(app, 0x4058E700) == 0x40BDD503,
        repr(cstr(app, 0x40BDD503, 24)),
    )
    # Done drawer 0x4058EFCC: [r5+7],[r5+8].
    check("I9.done_new_major", word(app, 0x4058F010) == 0xE5D53007, "ldrb r3,[r5,#7]")
    check("I10.done_new_minor", word(app, 0x4058F00C) == 0xE5D52008, "ldrb r2,[r5,#8]")
    check(
        "I11.done_format",
        pool_value(app, 0x4058F020) == 0x40BDD4E4,
        repr(cstr(app, 0x40BDD4E4, 16)),
    )
    # None of the version-up drawers reads the rev bytes (+5, +9) or the
    # CurrVer/NewVer strings (+0xb, +0x13).
    drawer_rev_reads = []
    for lo, hi in (
        (0x4058E380, 0x4058E69C),
        (0x4058E69C, 0x4058E990),
        (0x4058E990, 0x4058EBD0),
        (0x4058EBD0, 0x4058EFCC),
        (0x4058EFCC, 0x4058F254),
        (0x4058F254, 0x4058F9FC),
        (0x4058F9FC, 0x40590200),
    ):
        for va in range(lo, hi, 4):
            w = word(app, va)
            if (w & 0xFFF00000) in (0xE5D00000, 0xE5900000):
                if (w & 0xFFF) in (0x5, 0x9, 0xB, 0x13):
                    drawer_rev_reads.append((va, w & 0xFFF))
    check("I12.no_rev_or_string_reads", not drawer_rev_reads, str([(hex(v), o) for v, o in drawer_rev_reads]))

    # ---- J. the offer display reads the candidate FILE version ----------
    check(
        "J1.offer_string",
        cstr(app, 0x40BAC19E, 40) == "Update to FW Ver.%x.%02x%02x",
        repr(cstr(app, 0x40BAC19E, 40)),
    )
    for site, target in (
        (0x4048A454, 0x405AE370),
        (0x4048A45C, 0x405AE380),
        (0x4048A464, 0x405AE390),
    ):
        check(
            "J2.offer_getter_0x%X" % site,
            bl_calls(app, target) and site in [v for v, _ in bl_calls(app, target)],
            "bl 0x%X" % target,
        )

    # ---- K. the consumers of the getter copy ----------------------------
    consumers = [
        # (label, format string VA, expected text, getter call sites)
        ("K1.exif_view", 0x40B9CB62, "Digital Camera %s Ver%x.%02x", [0x4044170C, 0x40441718, 0x40441730]),
        ("K2.xmp_firmversion", 0x40BD1EF7, "%02x.%02x", [0x4054E4FC, 0x4054E514, 0x4054E51C, 0x4054E538, 0x4054E540]),
        ("K3.movie_header", 0x40BD55BB, "%sV%x.%01x0", [0x4055FA30, 0x4055FA3C, 0x4055FA44, 0x4055FA58]),
        ("K4.sd_log_fwver", 0x40BABED1, "%02X%02X", [0x4051674C, 0x40516754]),
        ("K5.clbt_record", 0x40BC579F, "FW:%x.%04x, BarCode:%s ", [0x40518B68, 0x40518B70]),
        ("K6.clbt_osd", 0x40BDC03B, "Ver:%x.%02x%02x MODE:%x", [0x405861A0, 0x405861A8, 0x405861B0]),
        ("K7.clbt_hce_lib", 0x40C0823E, "Ver:%x.%02x%02x", [0x405F6D78, 0x405F6D80, 0x405F6D88]),
        ("K8.device_info_log", 0x40B01114, "Version = %x.%04x\n", [0x40126ACC, 0x40126AD4, 0x40126ADC]),
        ("K9.setup_format_osd_1", 0x40BDD45D, "%s Ver.%x.%01x", [0x4058D3E8, 0x4058D3F4, 0x4058D3FC]),
        ("K10.setup_format_osd_2", 0x40BDD46C, "%s Ver.%x.%2.2x", [0x4058D410, 0x4058D418]),
    ]
    for label, fmt_va, expected, sites in consumers:
        check(label, cstr(app, fmt_va, 64).split("\0")[0] == expected, repr(cstr(app, fmt_va, 64)))
        for site in sites:
            decoded = app.decode_word(site)
            check(
                "%s.call_0x%X" % (label, site),
                decoded.kind == "bl" and decoded.target in (0x400DE164, 0x400DE16C, 0x400DE174, 0x400DE29C),
                "target 0x%X" % (decoded.target or 0),
            )

    # ---- L. the persisted COLDDATA copy ---------------------------------
    for va, rn, off in (
        (0x40518C14, 0, 4),
        (0x40518C1C, 1, 6),
        (0x40518C20, 2, 8),
    ):
        check(
            "L1.colddata_store_%d" % off,
            word(app, va) == (0xE1C000B0 | (3 << 16) | (rn << 12) | off),
            "strh r%d,[r3,#%d]" % (rn, off),
        )
    check(
        "L2.colddata_path",
        cstr(app, 0x40C0366E, 32) == "A:\\RO_RES\\COLDDATA.BIN",
        repr(cstr(app, 0x40C0366E, 32)),
    )
    for site, target in ((0x405DAD24, 0x400DE164), (0x405DAD2C, 0x400DE16C), (0x405DAD34, 0x400DE174)):
        decoded = app.decode_word(site)
        check(
            "L3.colddata_getter_0x%X" % site,
            decoded.kind == "bl" and decoded.target == target,
            "target 0x%X" % (decoded.target or 0),
        )

    # ---- M. PTP/USB strings come from files, not the APP version --------
    check(
        "M1.ptpip_file",
        cstr(app, 0x40D736DF, 40) == "A:\\RO_RES\\PTPIPSTR.TXT",
        repr(cstr(app, 0x40D736DF, 40)),
    )
    check(
        "M2.usbstr_file",
        cstr(app, 0x40D7369C, 40) == "A:\\RO_RES\\USBSTR.TXT",
        repr(cstr(app, 0x40D7369C, 40)),
    )
    check(
        "M3.ptpip_loader",
        len(app.literal_refs(0x40D736DF)) == 2,
        str([hex(h["va"]) for h in app.literal_refs(0x40D736DF)]),
    )
    # The USB descriptor path copies FUJIFILM / X-HF1 and no version.
    check(
        "M4.usb_descriptor_model",
        cstr(app, 0x40AEF17F, 8) == "X-HF1",
        repr(cstr(app, 0x40AEF17F, 8)),
    )

    # ---- N. bounded negatives -------------------------------------------
    # No in-APP reader compares the getters/creator/BT copies with the gate.
    # The only direct callers of the getters are the consumer sites above;
    # the only direct caller of the gate is the menu state machine.
    getter_callers = set()
    for target in (0x400DE164, 0x400DE16C, 0x400DE174):
        for site, _ in bl_calls(app, target):
            getter_callers.add(site)
    check(
        "N1.getter_caller_count",
        len(getter_callers) == 64,
        "%d direct call sites" % len(getter_callers),
    )
    # No direct BL to the creator: it is registered indirectly (raw pointer).
    check("N2.creator_no_direct_call", not bl_calls(app, 0x4048680C), str(bl_calls(app, 0x4048680C)))
    check(
        "N3.creator_registration_word",
        struct.unpack_from("<I", app.read(app.va_to_off(0x4048B098), 4))[0] == 0x4048680C,
        "raw word @0x4048B098",
    )

    # The FFSD_BRN string "2.0x00.0x06" is not present as a standalone string
    # anywhere else; the only occurrence is the embedded block.
    hits = [h["va"] for h in app.find_strings("v2.0x00.0x06")]
    check("N4.ffsd_version_string_unique", hits == [0x40000984], str([hex(v) for v in hits]))

    if "--scan" in sys.argv[1:]:
        print("\n--- informational MOV-immediate triple census (loose) ---")
        movs = []
        for off in range(0, n, 4):
            w = struct.unpack_from("<I", blob, off)[0]
            if (w & 0x0FE00000) != 0x03A00000:
                continue
            imm = w & 0xFF
            rot = ((w >> 8) & 0xF) * 2
            value = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
            if value in (0, 2, 6):
                movs.append((VA_BASE + off, value))
        clusters = 0
        for i, (va, value) in enumerate(movs):
            if value != 2:
                continue
            window = [v for v, x in movs if abs(v - va) <= 40]
            if {0, 2, 6} <= {x for v, x in movs if abs(v - va) <= 40} and len(window) >= 3:
                clusters += 1
        print("mov-immediate 0/2/6 count: %d; loose 10-insn clusters: %d" % (len(movs), clusters))
        print("version-semantic copies asserted above: 0x40486090, 0x4048683C, 0x404CD034, 0x400DE19C, getters")

    print("\n%d checks, %d failed" % (CHECKS, FAILED))
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (xhalf.ArtifactError, xhalf.SliceBoundsError) as exc:
        print("INPUT/PROVENANCE ERROR: %s" % exc, file=sys.stderr)
        sys.exit(2)
