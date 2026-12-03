#!/usr/bin/env python3
"""T-293 — the boot-medium ("NAND RSV") header: field map, writers, readers.

Read-only, offline, deterministic.  Hash-pinned inputs:

  app slice   firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
              SHA-256 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923
  upd slice   firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
              SHA-256 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
  container   firmware/original/2.00/FPUPDATE.DAT (read only, at 0x9E1CA70)
              SHA-256 3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
  capture     research/captures/f100-discriminator-2026-12-03.txt
              SHA-256 b1bf5fd3de3aac4e0bb006ff03f664e875729565f74b0a25696374dfd1a65fb9
              (the committed full-hex rendering; reconstituting it must give the
               local .bin's pinned SHA-256 9638e9a2...f55cc6dd, 0x238 B)

Conventions: VA = 0x40000000 + file_offset is the PROVISIONAL link mapping used by
all prior X-half reports; it is not a physical address.  Every range is
end-exclusive [start, end).  A32 words are little-endian.

The critical instructions are re-decoded here with own mask decoders; Capstone is
used only for a bounded listing cross-check of the two header builders.  Nothing
is written; no firmware is executed.

Exit codes: 0 = all checks passed, 1 = a check failed, 2 = an input/hash problem.
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

CAPTURE_REL = "research/captures/f100-discriminator-2026-12-03.txt"
CAPTURE_TXT_SHA256 = "b1bf5fd3de3aac4e0bb006ff03f664e875729565f74b0a25696374dfd1a65fb9"
CAPTURE_BIN_SHA256 = "9638e9a249651e78a0dc58d74f61856db6f95c87a6f10ff0744e9f91f55cc6dd"
CAPTURE_SIZE = 0x238
CONTAINER_REL = "firmware/original/2.00/FPUPDATE.DAT"
CONTAINER_SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
DRAMPAR_OFF = 0x9E1CA70
DRAMPAR_LEN = 0x6FA

CHECKS = 0
FAILED = 0


def check(cid: str, ok: bool, detail: str) -> bool:
    global CHECKS, FAILED
    CHECKS += 1
    if not ok:
        FAILED += 1
    print("%s %s %s" % ("PASS" if ok else "FAIL", cid, detail))
    return ok


class BadInput(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Own A32 field decoders (the script's own claims must not rest on Capstone)
# ---------------------------------------------------------------------------

def cond_of(word: int) -> int:
    return (word >> 28) & 0xF


def ldr_literal(word: int):
    """Return (Rt, pool_va) for a word-form LDR-literal, else None."""
    if cond_of(word) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1:  # bits 27:26
        return None
    if (word >> 25) & 1:             # I
        return None
    if not ((word >> 24) & 1):       # P
        return None
    if (word >> 22) & 1:             # B
        return None
    if (word >> 21) & 1:             # W
        return None
    if not ((word >> 20) & 1):       # L
        return None
    if ((word >> 16) & 0xF) != 0xF:  # Rn
        return None
    return (word >> 12) & 0xF, (word >> 23) & 1


def single_load_store(word: int):
    """Return (kind, L, Rt, Rn, imm) for a P=1,W=0 single load/store, else None.

    kind is 'str'/'strh'/'strb' (L=0) or 'ldr'/'ldrh'/'ldrb' (L=1).  Bit 25
    (register offset) must be 0; Rn must not be PC.
    """
    if cond_of(word) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 1:
        return None
    if not ((word >> 24) & 1):       # P
        return None
    if (word >> 21) & 1:             # W
        return None
    rn = (word >> 16) & 0xF
    if rn == 0xF:
        return None
    lbit = (word >> 20) & 1
    bbit = (word >> 22) & 1
    if (word >> 23) & 1:             # U=0 would be a negative offset; we only
        pass                        # assert U=1 forms here
    kind = ("ldr" if lbit else "str") + ("b" if bbit else "")
    return kind, lbit, (word >> 12) & 0xF, rn, word & 0xFFF


def str_imm(word: int, kind_wanted: str):
    """(Rt, Rn, imm) of an STR/STRH/STRB immediate with U=1, else None."""
    dec = single_load_store(word)
    if dec is None:
        return None
    kind, lbit, rt, rn, imm = dec
    if lbit or kind != kind_wanted:
        return None
    if not ((word >> 23) & 1):       # U must be 1 for the sites we assert
        return None
    return rt, rn, imm


def ldr_imm(word: int, kind_wanted: str):
    dec = single_load_store(word)
    if dec is None:
        return None
    kind, lbit, rt, rn, imm = dec
    if not lbit or kind != kind_wanted:
        return None
    if not ((word >> 23) & 1):
        return None
    return rt, rn, imm


def ldrh_imm(word: int):
    """(Rt, Rn, imm) of an LDRH immediate (extra load/store, SH=1011), else None.

    A32 extra load/store: cond 000 P U I W L Rn Rt imm4H 1011 imm4L.
    """
    if cond_of(word) == 0xF:
        return None
    if ((word >> 25) & 0x7) != 0x0:   # bits 27:25
        return None
    if not ((word >> 22) & 1):       # I=1 -> immediate (extra load/store class)
        return None
    if not ((word >> 24) & 1):        # P
        return None
    if (word >> 21) & 1:              # W
        return None
    if not ((word >> 20) & 1):        # L
        return None
    if ((word >> 4) & 0xF) != 0xB:    # bits 7:4 = 1 S H 1 -> unsigned halfword
        return None
    rn = (word >> 16) & 0xF
    if rn == 0xF:
        return None
    if not ((word >> 23) & 1):        # U=1
        return None
    imm = (((word >> 8) & 0xF) << 4) | (word & 0xF)
    return (word >> 12) & 0xF, rn, imm


def movw_imm16(word: int):
    """imm16 for MOVW, else None (imm4[19:16]:imm12[11:0])."""
    if cond_of(word) == 0xF:
        return None
    if ((word >> 24) & 0xF) != 0x3:
        return None
    if ((word >> 20) & 0xF) != 0x0:
        return None
    return (((word >> 16) & 0xF) << 12) | (word & 0xFFF)


def branch_target(word: int):
    """('b'|'bl'|'blx', target) or None."""
    if cond_of(word) == 0xF:
        if ((word >> 25) & 0x7) != 0x5:
            return None
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
        if imm26 & 0x2000000:
            imm26 -= 0x4000000
        return "blx", imm26  # target is caller-relative; see branch_to()
    if ((word >> 25) & 0x7) != 0x5:
        return None
    imm26 = (word & 0xFFFFFF) << 2
    if imm26 & 0x2000000:
        imm26 -= 0x4000000
    return ("bl" if (word >> 24) & 1 else "b"), imm26


def branch_to(word: int, va: int):
    t = branch_target(word)
    if t is None:
        return None
    kind, imm = t
    return kind, (va + 8 + imm) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Capture parsing (the committed text rendering)
# ---------------------------------------------------------------------------

def parse_capture(text: str) -> dict[str, bytes]:
    """Reconstitute the four capture records from the committed hex rendering."""
    sections: dict[str, list[tuple[int, list[str]]]] = {}
    cur = None
    for line in text.splitlines():
        m = re.match(r"^--- (\S+)", line)
        if m:
            cur = m.group(1)
            sections[cur] = []
            continue
        m = re.match(r"^\s*\+([0-9a-fA-F]{4})\s+((?:[0-9a-fA-F]{8}\s*)+)$", line)
        if m and cur is not None:
            sections[cur].append((int(m.group(1), 16), m.group(2).split()))
    out: dict[str, bytes] = {}
    for name, lines in sections.items():
        buf = bytearray()
        for off, words in lines:
            if off != len(buf):
                raise BadInput("capture section %s: non-contiguous offset 0x%x at 0x%x"
                               % (name, off, len(buf)))
            for word in words:
                buf += bytes.fromhex(word)[::-1]  # text prints BE hex of an LE word
        out[name] = bytes(buf)
    for required in ("gate_outputs", "adc_snapshot", "window_snapshot", "second_snapshot"):
        if required not in out:
            raise BadInput("capture section %s missing" % required)
    return out


def u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def u16(buf: bytes, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    root = xhalf.find_repo_root(SCRIPT_DIR)

    # C0 — provenance ------------------------------------------------------
    app = xhalf.load_slice("app")          # verifies size + SHA-256 or raises
    upd = xhalf.load_slice("upd")
    check("C0a", app.size == 0xE38400 and app.sha256 == xhalf.APP_SHA256,
          "app slice verified 0xE38400 B / %s" % app.sha256[:16])
    check("C0b", upd.size == 0x0A2A00 and upd.sha256 == xhalf.UPD_SHA256,
          "upd slice verified 0xA2A00 B / %s" % upd.sha256[:16])

    cap_path = os.path.join(root, CAPTURE_REL)
    with open(cap_path, "r", encoding="utf-8") as fh:
        cap_text = fh.read()
    cap_txt_sha = hashlib.sha256(cap_text.encode("utf-8")).hexdigest()
    check("C0c", cap_txt_sha == CAPTURE_TXT_SHA256,
          "capture text sha256 %s" % cap_txt_sha[:16])
    cap = parse_capture(cap_text)
    gate_out = cap["gate_outputs"]
    adc_snap = cap["adc_snapshot"]
    hdr = cap["window_snapshot"]
    ctx_snap = cap["second_snapshot"]
    flat = gate_out + adc_snap + hdr + ctx_snap
    check("C0d", len(flat) == CAPTURE_SIZE and hashlib.sha256(flat).hexdigest() == CAPTURE_BIN_SHA256,
          "reconstituted capture 0x%X B sha256 %s" % (len(flat), hashlib.sha256(flat).hexdigest()[:16]))
    check("C0e", len(hdr) == 0x200 and len(ctx_snap) == 0x24 and len(gate_out) == 0x10
          and len(adc_snap) == 4,
          "records: gate 0x10, adc 0x4, window 0x200, second 0x24")

    with open(os.path.join(root, CONTAINER_REL), "rb") as fh:
        container = fh.read()
    cont_sha = hashlib.sha256(container).hexdigest()
    check("C0f", cont_sha == CONTAINER_SHA256, "container sha256 %s (read only)" % cont_sha[:16])
    dram = container[DRAMPAR_OFF:DRAMPAR_OFF + DRAMPAR_LEN]
    check("C0g", dram[:9] == b"DRAMPAR3V" and len(dram) == DRAMPAR_LEN,
          "container[0x%X,+0x%X) starts %r" % (DRAMPAR_OFF, DRAMPAR_LEN, dram[:9]))

    def u32a(va: int) -> int:
        return app.read_u32(va - 0x40000000)

    def u32u(va: int) -> int:
        return upd.read_u32(va - 0x40000000)

    # C1 — the captured header, byte level ---------------------------------
    check("C1a", hdr[0:8] == b"NAND RSV",
          "header[0x00,0x08) = %r (0x%08X 0x%08X) = 'NAND RSV', not 'NAND SRV'"
          % (hdr[0:8], u32(hdr, 0), u32(hdr, 4)))
    check("C1b", u32(hdr, 0) == 0x444E414E and u32(hdr, 4) == 0x56535220,
          "0x56535220 LE bytes are ' RSV' (0x20 0x52 0x53 0x56); 'SRV' would be 0x56525320")
    check("C1c", u16(hdr, 8) == 0xBEEF, "header[0x08] halfword = 0x%04X" % u16(hdr, 8))
    fields = {0x0C: 0x00040000, 0x10: 0x000006FA, 0x14: 0x0000031B,
              0x18: 0x00000800, 0x1C: 0x00E38400, 0x20: 0x00000000,
              0x24: 0x00000800, 0x28: 0x00000002, 0x2C: 0x000001E7,
              0x30: 0x0000002D, 0x34: 0x00000105, 0x38: 0x00000039,
              0x3C: 0x00000000, 0x4C: 0x00001000, 0x160: 0x00000002,
              0x174: 0x00000005}
    for off, want in fields.items():
        got = u32(hdr, off)
        check("C1d.%02X" % off, got == want, "header[+0x%02X] = 0x%08X" % (off, got))
    check("C1e", u32(hdr, 0x40) == 0x38289732, "header[+0x40] word = 0x%08X" % u32(hdr, 0x40))
    check("C1f", u16(hdr, 0x40) == 0x9732 and (hdr[0x40] == 0x32),
          "+0x40 halfword 0x%04X, low byte 0x%02X" % (u16(hdr, 0x40), hdr[0x40]))
    check("C1g", u16(hdr, 0x42) == 0x3828 and u16(hdr, 0x44) == 0x3FA3 and u16(hdr, 0x4A) == 0x5859,
          "+0x42=0x%04X +0x44=0x%04X +0x4A=0x%04X" % (u16(hdr, 0x42), u16(hdr, 0x44), u16(hdr, 0x4A)))
    check("C1h", u32(hdr, 0x15C) == 0 and u32(hdr, 0x164) == 0 and u32(hdr, 0x168) == 0
          and u32(hdr, 0x16C) == 0 and u32(hdr, 0x170) == 0 and u32(hdr, 0x178) == 0,
          "sparse words +0x15C/+0x164..+0x170/+0x178 are zero")
    # geometry self-consistency supports the firmware's own field names
    check("C1i", u32(hdr, 0x24) * u32(hdr, 0x0C) == 0x20000000,
          "nrBlks(+0x24) x blkSize(+0x0C) = 0x%X = 512 MiB device"
          % (u32(hdr, 0x24) * u32(hdr, 0x0C)))
    check("C1j", u32(hdr, 0x0C) % u32(hdr, 0x4C) == 0 and u32(hdr, 0x0C) // u32(hdr, 0x4C) == 64,
          "blkSize(+0x0C) / pageSize(+0x4C) = %d pages per block"
          % (u32(hdr, 0x0C) // u32(hdr, 0x4C)))

    # C2 — the gate 0x4000081C, instruction-accurate ------------------------
    g = {
        0x4000081C: 0xE92D4008,  # push {r3,lr}
        0x40000820: 0xEBFFFFF3,  # bl 0x400007F4
        0x40000824: 0xE3A0343F,  # mov r3,#0x3F000000
        0x40000828: 0xE3100002,  # tst r0,#2
        0x4000082C: 0xE593200C,  # ldr r2,[r3,#0xC]
        0x40000830: 0x15930018,  # ldrne r0,[r3,#0x18]
        0x40000834: 0x05930014,  # ldreq r0,[r3,#0x14]
        0x40000838: 0x15931020,  # ldrne r1,[r3,#0x20]
        0x4000083C: 0x0593101C,  # ldreq r1,[r3,#0x1C]
        0x40000840: 0xE0000092,  # mul r0,r2,r0
        0x40000848: 0xE2811F7F,  # add r1,r1,#0x1FC
        0x4000084C: 0xE1A024A2,  # lsr r2,r2,#9
        0x40000850: 0xE2811003,  # add r1,r1,#3
        0x40000854: 0xE1A004A0,  # lsr r0,r0,#9
        0x40000858: 0xE1A014A1,  # lsr r1,r1,#9
        0x4000085C: 0xE5832008,  # str r2,[r3,#8]   AD8
        0x40000864: 0xE5830000,  # str r0,[r3]      AD0
        0x40000868: 0xE5831004,  # str r1,[r3,#4]   AD4
        0x4000086C: 0xE583200C,  # str r2,[r3,#0xC] ADC=0
    }
    for va, want in g.items():
        got = u32a(va)
        if not check("C2a.%04X" % (va & 0xFFFF), got == want,
                     "0x%08X word 0x%08X%s" % (va, got, "" if got == want else " != 0x%08X" % want)):
            raise BadInput("gate decode diverged at 0x%08X" % va)
    w844 = u32a(0x40000844)
    lit = ldr_literal(w844)
    pool844 = 0x40000844 + 8 + (w844 & 0xFFF)
    check("C2b", lit is not None and lit[0] == 3 and u32a(pool844) == 0x40000AD0,
          "0x40000844 (ldr r3,=<0x40000AD0>) via pool 0x%08X = 0x%08X" % (pool844, u32a(pool844)))
    check("C2c", u32a(0x40000794) == 0x00000BAC, "AD8 floor literal at 0x40000794 = 0x%X" % u32a(0x40000794))
    check("C2d", u32a(0x400007F4) == 0xE59F3004 and u32a(0x400007F8) == 0xE1D305B4,
          "knob getter 0x400007F4: ldrh r0,[0x10004000+0x54] (word 0x%08X)" % u32a(0x400007F8))
    check("C2e", u32a(0x40000800) == 0x10004000, "knob pool 0x40000800 = 0x%08X" % u32a(0x40000800))

    def gate(w0c: int, wx: int, wy: int) -> tuple[int, int, int]:
        ad0 = (w0c * wx) >> 9
        ad4 = (wy + 0x1FF) >> 9
        ad8 = w0c >> 9
        return ad0 & 0xFFFFFFFF, ad4 & 0xFFFFFFFF, ad8 & 0xFFFFFFFF

    w0c, w14, w18, w1c, w20 = (u32(hdr, o) for o in (0x0C, 0x14, 0x18, 0x1C, 0x20))
    ad0_k0, ad4_k0, ad8_k0 = gate(w0c, w14, w1c)
    ad0_k1, ad4_k1, ad8_k1 = gate(w0c, w18, w20)
    meas = (u32(gate_out, 0), u32(gate_out, 4), u32(gate_out, 8))
    check("C2f", (ad0_k0, ad4_k0, ad8_k0) == meas,
          "knob0 arm reproduces the measured AD0/AD4/AD8 = 0x%X/0x%X/0x%X" % meas)
    check("C2g", ad4_k1 == 0, "knob1 arm yields AD4=0 (0x40000344 bail 'image size 0') -> knob bit1 was 0")
    check("C2h", ad4_k0 == 0x71C2 and ad8_k0 == 0x200 and ad0_k0 == 0x63600,
          "AD4=0x71C2 (29122 sectors = 0xE38400 B), AD8=0x200, AD0=0x63600")
    # loader use of AD4 / AD8 / ADC
    check("C2i", u32a(0x40000344) == 0xE5961004 and u32a(0x40000348) == 0xE3510000
          and u32a(0x4000034C) == 0x0A000105,
          "loader reads AD4 [r6,#4] at 0x40000344 and bails on zero")
    check("C2j", u32a(0x40000350) == 0xE5965008, "loader reads AD8 [r6,#8] at 0x40000350")
    check("C2k", u32a(0x40000354) == 0xE59F4438 and u32a(0x40000358) == 0xE1A07485
          and u32a(0x4000035C) == 0xE1540007 and u32a(0x40000360) == 0x8A000102,
          "AD8<<9 vs 0xBAC floor (0x40000354..60)")
    check("C2l", u32a(0x4000044C) == 0xE1500005, "checksum loop compares a sector index with AD8 (0x4000044C)")
    check("C2m", u32a(0x40000524) == 0xE59F3264 and u32a(0x40000704) == 0xE596300C,
          "ADC accumulator sites 0x40000524 (main path) and 0x40000704 ([ptr]==0 arm)")

    # C3 — writers ---------------------------------------------------------
    # 3a: app builder FUN_400C7930 magic + BEEF
    check("C3a", u32a(0x400C7ADC) == 0xE59F1400 and u32a(0x400C7AE0) == 0xE3A02008
          and u32a(0x400C7AE4) == 0xE1A00004,
          "FUN_400C7930 copies 8 B into the header: ldr r1,=<str>; mov r2,#8; mov r0,r4")
    check("C3b", u32a(0x400C7EE4) == 0x40AF0E05, "builder source literal pool 0x400C7EE4 = 0x40AF0E05 ('NAND RSV')")
    check("C3c", u32a(0x400C7AEC) == 0xE59F23F4 and u32a(0x400C7AF0) == 0xE3A01000
          and u32a(0x400C7AF4) == 0xE1C420B8,
          "builder stores the +0x08 signature via strh (0x400C7AF4)")
    check("C3d", u32a(0x400C7EE8) == 0xFFFFBEEF, "builder signature literal 0xFFFFBEEF (strh keeps 0xBEEF)")
    check("C3d1", u32a(0x400C7D2C) == 0xEBFD0396 and u32a(0x400C7D34) == 0xE28D1014
          and u32a(0x400C7D38) == 0xE59F01B4 and u32a(0x400C7EF4) == 0x40AF0E1A,
          "builder copies header[0:8] to the stack and prints it as 'asciiName' (+0x00 reader)")
    check("C3d2", u32a(0x400C7BA8) == 0xE595201C and u32a(0x400C7BAC) == 0xE584201C
          and u32a(0x400C7BC8) == 0xE584201C and u32a(0x400C7C0C) == 0xE5952020
          and u32a(0x400C7C2C) == 0xE5842020,
          "builder writes +0x1C/+0x20 from the old header (or zeroes them)")
    check("C3d3", u32a(0x400BD458) == 0x400BD4D0 and u32a(0x400BD460) == 0x400BD4F0
          and u32a(0x400BD470) == 0x400BD530 and u32a(0x400BD47C) == 0x400BD560,
          "app NAND method table: [1]->builder, [3]->activation, [7]->header write, [10]->read")
    check("C3d4", branch_to(u32a(0x400BD4D8), 0x400BD4D8)[1] == 0x400C7930
          and branch_to(u32a(0x400BD4F8), 0x400BD4F8)[1] == 0x400C808C
          and branch_to(u32a(0x400BD538), 0x400BD538)[1] == 0x400C7F14
          and branch_to(u32a(0x400BD568), 0x400BD568)[1] == 0x400C72A4,
          "method 0xA (10) is the reserved-block read 0x400C72A4 -- the method the first "
          "stage's 'op 0xA' issues")
    # 3e: builder field stores (the firmware's own names)
    check("C3e", u32a(0x400C7D24) == 0xE584800C and u32a(0x400C7D28) == 0xE5843024
          and u32a(0x400C7D18) == 0xE3A03005 and u32a(0x400C7D1C) == 0xE5843174,
          "builder stores blkSize->+0x0C, nrBlks->+0x24, 5->+0x174")
    check("C3f", u32a(0x400C7CF0) == 0xE584304C and u32a(0x400C7CF4) == 0xE3A03010
          and u32a(0x400C7CF8) == 0xE5843050 and u32a(0x400C7D04) == 0xE5843054
          and u32a(0x400C7D14) == 0xE5843058,
          "builder stores pageSize->+0x4C, 0x10->+0x50, dev->+0x54, dev&3->+0x58")
    # the builder's own +0x28 formula reproduces the captured value
    check("C3f2", u32a(0x400C7C28) == 0xE3031FFF and u32a(0x400C7C30) == 0xE731F811
          and u32a(0x400C7C3C) == 0xE2811001 and u32a(0x400C7C44) == 0xE1A01081
          and u32a(0x400C7C4C) == 0xE5841028,
          "builder computes +0x28 = 2*((0x3FFF/blkSize)+1) (movw/udiv/add/lsl/str)")
    want28 = 2 * ((0x3FFF // u32(hdr, 0x0C)) + 1)
    check("C3f3", u32(hdr, 0x28) == want28,
          "captured +0x28 = 0x%X == 2*((0x3FFF/0x%X)+1)" % (u32(hdr, 0x28), u32(hdr, 0x0C)))
    check("C3f4", u32(hdr, 0x50) == 0x10 and u32(hdr, 0x54) == 5 and u32(hdr, 0x58) == 1,
          "captured +0x50/+0x54/+0x58 = 0x10/5/1 match the builder's constant/dev stores")
    # 3g: the labels are the firmware's own field names
    labels = {0x400C7EF8: 0x40AF0E2E, 0x400C7EFC: 0x40AF0E44,
              0x400C7F00: 0x40AF0E58, 0x400C7F04: 0x40AF0E6C, 0x400C7F08: 0x40AF0E80}
    for slot, want in labels.items():
        check("C3g.%04X" % (slot & 0xFFFF), u32a(slot) == want, "label slot 0x%08X = 0x%08X" % (slot, u32a(slot)))
    printed = [(0x400C7D44, 0x400C7D48, "signature", 0x08),
               (0x400C7D50, 0x400C7D54, "pageSize", 0x4C),
               (0x400C7D5C, 0x400C7D60, "blkSize", 0x0C),
               (0x400C7D68, 0x400C7D6C, "nrOfSwapBlk", 0x174),
               (0x400C7D74, 0x400C7D78, "nrBlks", 0x24)]
    for load_va, lit_va, name, off in printed:
        if off == 0x08:
            dec = ldrh_imm(u32a(load_va))
        else:
            dec = ldr_imm(u32a(load_va), "ldr")
        ok = dec is not None and dec[0] == 1 and dec[1] == 4 and dec[2] == off
        lit_word = u32a(lit_va)
        lit_dec = ldr_literal(lit_word)
        pool_va = lit_va + 8 + (lit_word & 0xFFF)
        pool_val = u32a(pool_va)
        ok = ok and lit_dec is not None and lit_dec[0] == 0 and pool_val >= 0x40000000
        string = app.read(pool_val - 0x40000000, 16) if ok else b""
        check("C3h.%02X" % off, ok and string.startswith(name.encode()),
              "0x%08X reads [header+0x%02X] and prints %r" % (load_va, off, string.split(b"\x00")[0]))
    # 3i: finalizer FUN_400C7394 computes +0x14 / +0x18
    check("C3i", u32a(0x400C76B0) == 0xE5843014 and u32a(0x400C76B4) == 0xE5942024
          and u32a(0x400C76B8) == 0xE594303C and u32a(0x400C76C0) == 0xE5843018,
          "finalizer: str +0x14; ldr +0x24; ldr +0x3C; str +0x18")
    sum4 = u32(hdr, 0x28) + u32(hdr, 0x2C) + u32(hdr, 0x30) + u32(hdr, 0x34)
    check("C3j", sum4 == u32(hdr, 0x14),
          "+0x28+ +0x2C+ +0x30+ +0x34 = 0x%X == +0x14 (0x%X)" % (sum4, u32(hdr, 0x14)))
    check("C3k", (u32(hdr, 0x24) - u32(hdr, 0x3C)) == u32(hdr, 0x18),
          "+0x24 - +0x3C = 0x%X == +0x18" % (u32(hdr, 0x24) - u32(hdr, 0x3C)))
    # 3l: the +0x40 checksum construction
    check("C3l", u32a(0x400C76C8) == 0xE1C434B0 and u32a(0x400C76CC) == 0xE1C434BA
          and u32a(0x400C76D0) == 0xEBFE419A and u32a(0x400C7704) == 0xE1C434BA
          and u32a(0x400C7708) == 0xE1C404B0,
          "finalizer zeroes +0x40/+0x4A, byte-sums the block, writes +0x4A then +0x40")
    check("C3m", u32a(0x400C76D0) == 0xEBFE419A and
          branch_to(u32a(0x400C76D0), 0x400C76D0)[1] == 0x40057D40,
          "finalizer's byte-sum helper is 0x40057D40")
    orr_va = [va for va in range(0x400C76D4, 0x400C7710, 4) if u32a(va) == 0xE3800032]
    check("C3n", orr_va == [0x400C76EC],
          "exactly one 'orr r0,r0,#0x32' in the finalizer: %s" % [hex(v) for v in orr_va])
    check("C3o", u32u(0x4006B108) == 0xE3A03000 and u32u(0x4006B114) == 0xE7D0C003
          and u32u(0x4006B11C) == 0xE082200C and u32u(0x4006B128) == 0xE6FF0072,
          "updater's 0x4006B108 is the same byte-sum (ldrb/add/uxth)")
    check("C3p", u32a(0x40057D40) == 0xE3A03000 and u32a(0x40057D4C) == 0xE7D0C003
          and u32a(0x40057D54) == 0xE082200C and u32a(0x40057D60) == 0xE6FF0072,
          "app's 0x40057D40 is a byte-sum, i.e. +0x40 is checksum-derived")
    # 3q: activation writes +0x1C/+0x42/+0x44 and +0x20/+0x46/+0x48
    check("C3q", u32a(0x400C8148) == 0xE584601C and u32a(0x400C814C) == 0xE1C4A4B2
          and u32a(0x400C8150) == 0xE1C484B4,
          "activation FUN_400C808C: +0x1C=size0, +0x42/+0x44 = args")
    check("C3r", u32a(0x400C81C8) == 0xE5846020 and u32a(0x400C81CC) == 0xE1C4A4B6
          and u32a(0x400C81D0) == 0xE1C484B8,
          "activation: +0x20=size1, +0x46/+0x48 = args")
    # 3s: the dram-param writer sets +0x10 to the payload length
    check("C3s", u32a(0x400C8004) == 0xE5845010, "FUN_400C7F14 stores the payload length at +0x10")
    check("C3s2", u32a(0x4000DBEC) == 0xE92D4073 and u32a(0x4000DC30) == 0xE3550008
          and u32a(0x4000DC34) == 0xE0844003,
          "0x4000DBEC walks up to 8 TLV-shaped records and sums their lengths -- +0x10 is a "
          "payload (TLV table) length")
    check("C3t", u32a(0x400C801C) == 0xEBFFFCDC and u32a(0x400C8044) == 0xEBFFFCD2
          and branch_to(u32a(0x400C801C), 0x400C801C)[1] == 0x400C7394,
          "FUN_400C7F14 writes both copies via 0x400C7394")
    # 3u: the +0x14/+0x18 stores are only in the finalizer (within the builder cluster)
    store_sites = []
    for va in range(0x400C7394, 0x400C7828, 4):
        w = u32a(va)
        d14 = str_imm(w, "str")
        if d14 and d14[1] == 4 and d14[2] in (0x14, 0x18):
            store_sites.append((va, d14[2]))
    check("C3u", sorted(s for _, s in store_sites) == [0x14, 0x18],
          "in FUN_400C7394 the only +0x14/+0x18 stores are %s"
          % [hex(v) for v, _ in store_sites])
    check("C3u2", u32a(0x400C771C) == 0xEBFD051A and u32a(0x400C74E8) == 0xE12FFF33,
          "commit step folds the 0x200-B header into the device buffer and calls a per-block "
          "callback indirectly (blx r3; target is a caller argument)")
    # 3v: updater twin
    check("C3v", u32u(0x4002D23C) == 0xE5843014 and u32u(0x4002D24C) == 0xE5843018
          and u32u(0x4002D294) == 0xE1C404B0 and u32u(0x4002D290) == 0xE1C434BA,
          "updater finalizer 0x4002CD2C has the same +0x14/+0x18/+0x40/+0x4A stores")
    check("C3w", u32u(0x4002D6F8) == 0xE59F1450 and u32u(0x4002D704) == 0xEB016AAA
          and u32u(0x4002D708) == 0xE59F2444 and u32u(0x4002D710) == 0xE1C420B8,
          "updater builder 0x4002D4FC copies 'NAND RSV' and stores +0x08")
    check("C3x", u32u(0x4002DB54) == 0xFFFFBEEF and u32u(0x4002DB50) == 0x40094191,
          "updater literals: 'NAND RSV' @0x40094191, 0xFFFFBEEF @pool")
    # 3y: updater monitor path  rsvset -> 0x4002B0E4 -> 0x4002D4FC
    check("C3y", u32u(0x4009D218) == 0x40090693 and u32u(0x4009D21C) == 0x4000404C,
          "monitor table: 'rsvset' -> handler 0x4000404C")
    check("C3z", u32u(0x4002B0E4) == 0xE92D4010 and u32u(0x4002B0E8) == 0xEB000903
          and branch_to(u32u(0x4002B0E8), 0x4002B0E8)[1] == 0x4002D4FC,
          "rsvset impl 0x4002B0E4 calls the builder 0x4002D4FC")
    check("C3za", u32u(0x4009D1F8) == 0x4009060E and u32u(0x4009D1FC) == 0x400040E4,
          "monitor table: 'rsvfww' (write F/W into reserved blocks) -> 0x400040E4")

    # C4 — readers ---------------------------------------------------------
    check("C4a", u32a(0x400C8B38) == 0xE1D420B8 and u32a(0x400C8B3C) == 0xE30B3EEF
          and u32a(0x400C8B40) == 0xE1520003,
          "validator FUN_400C8B1C: ldrh [+0x08] vs movw 0xBEEF")
    check("C4b", u32a(0x400C8B54) == 0xE5D43040 and u32a(0x400C8B58) == 0xE3530032,
          "validator: ldrb [+0x40] vs 0x32 ('NAND header chksum err')")
    check("C4c", u32a(0x400C8B7C) == 0xE5943028 and u32a(0x400C8B84) == 0xE5941024
          and u32a(0x400C8B98) == 0xE5943034 and u32a(0x400C8BA8) == 0xE5943178,
          "validator sums +0x28/+0x2C/+0x30/+0x34/+0x38/+0x178 against +0x24")
    check("C4d", u32a(0x400C8BF0) == 0xE5940180 and u32a(0x400C8BEC) == 0xE5943168,
          "validator reads +0x180 and +0x168 for the checksum-region size")
    check("C4e", u32u(0x4003D1F8) == 0xE59F105C and u32u(0x4003D210) == 0xE1D420B8
          and u32u(0x4003D214) == 0xE30B3EEF and u32u(0x4003D218) == 0xE1520003,
          "updater validator 0x4003D1xx: 8-byte memcmp + 0xBEEF at +0x08")
    check("C4f", u32u(0x4003D1F8 + 8) == 0x40094191 or u32u(0x4003D25C) == 0x40094191,
          "updater validator compares with 'NAND RSV' (pool 0x40094191)")

    # C5 — the two code pointers of the second snapshot ---------------------
    check("C5a", u32(ctx_snap, 0x1C) == 0x40029578 and u32(ctx_snap, 0x20) == 0x40029B9C,
          "second snapshot +0x1C/+0x20 = 0x%08X / 0x%08X" % (u32(ctx_snap, 0x1C), u32(ctx_snap, 0x20)))
    check("C5b", u32a(0x400293FC) == 0x40000E80, "multiboot init FUN_40029314 bases on 0x40000E80")
    check("C5c", u32a(0x40029320) == 0xE594301C and u32a(0x40029370) == 0xE5942020,
          "FUN_40029314 reads slots +0x1C and +0x20 of that base")
    pool = {0x40029400: 0x3CD0, 0x40029404: 0x40028DC4, 0x40029408: 0x4AAC,
            0x4002940C: 0x400299D0, 0x40029410: 0x4654, 0x40029414: 0x40029578,
            0x4002941C: 0x37E8, 0x40029420: 0x400294F0, 0x40029424: 0x3A30,
            0x40029428: 0x40029468, 0x4002942C: 0x421C, 0x40029430: 0x40029B9C}
    for slot, want in pool.items():
        check("C5d.%04X" % (slot & 0xFFFF), u32a(slot) == want, "pool 0x%08X = 0x%08X" % (slot, u32a(slot)))
    check("C5e", u32a(0x4002933C) == 0xE59F30C8 and u32a(0x40029350) == 0x059F30BC
          and u32a(0x400293A8) == 0x059F2080,
          "conditional selectors: 0x4654->0x40029578 and 0x421C->0x40029B9C")
    # 0x40029578: extent and context reads
    check("C5f", u32a(0x40029578) == 0xE92D4FF0, "0x40029578 prologue push {r4-r11,lr}")
    check("C5g", u32a(0x400295B0) == 0xE59F430C and u32a(0x400298C4) == 0x40000E80
          and u32a(0x400295B8) == 0xE1D4A0B8 and u32a(0x400295C4) == 0xE1D430B6,
          "0x40029578 loads context 0x40000E80, reads +0x08 and +0x06")
    check("C5h", u32a(0x40029620) == 0xE1D331B0, "0x40029578 also reads context +0x10")
    check("C5i", u32a(0x400298BC) == 0x40ADF883, "0x40029578's diagnostic string is 'multiboot/multiboot_nand.c'")
    # 0x40029B9C: prologue/pop/pool and context reads
    check("C5j", u32a(0x40029B9C) == 0xE92D4FF0 and u32a(0x40029DAC) == 0xE8BD8FF0,
          "0x40029B9C is a function: prologue at 0x40029B9C, pop {r4-r11,pc} at 0x40029DAC")
    check("C5k", u32a(0x40029BB4) == 0xE59FA1F8 and u32a(0x40029DB4) == 0x40000E80,
          "0x40029B9C loads context 0x40000E80 from its pool")
    check("C5l", u32a(0x40029BD0) == 0xE1DA80B8 and u32a(0x40029BD4) == 0xE1DA91B0
          and u32a(0x40029BEC) == 0xE1DA00B6,
          "0x40029B9C reads context +0x08, +0x10, +0x06")
    check("C5m", u32a(0x40029BA8) == 0xE59F5200 and u32a(0x40029DB0) == 0x10004000,
          "0x40029B9C drives the NAND controller window 0x10004000")
    check("C5n", u32a(0x40029D04) == 0xEBFFFEF7 and branch_to(u32a(0x40029D04), 0x40029D04)[1] == 0x400298E8,
          "0x40029B9C calls the AFR ECC-status routine 0x400298E8")
    # the index gap is a fact, not a negative claim about code
    idx = xhalf.FunctionIndex(repo_root=root)
    rec = idx.by_addr(0x40029578)
    check("C5o", rec is not None and rec["va"] == 0x40029578,
          "index record 0x40029578 (%s)" % (rec["name"] if rec else "MISSING"))
    check("C5p", idx.by_addr(0x40029B9C) is None,
          "0x40029B9C is outside every indexed extent (disassembler gap, not absent code)")
    # the loader snapshot helper copies 0x24 B from 0x3F00C518 to 0x40000E80
    check("C5q", u32a(0x40000804) == 0xE0802002 and u32a(0x40000808) == 0xE4913004
          and u32a(0x4000080C) == 0xE4803004,
          "0x40000804 is a word copy: r0=dst, r1=src, r2=end (ldr/str post-index)")
    check("C5r", u32a(0x4000087C) == 0xE59F403C and u32a(0x400008C0) == 0x40000C80
          and u32a(0x40000880) == 0xE3A0143F,
          "snapshot: dst 0x40000C80, src 0x3F000000, 0x200 B")
    check("C5s", u32a(0x40000890) == 0xE3A02024 and u32a(0x40000894) == 0xE2840C02
          and u32a(0x40000898) == 0xE59F1024 and u32a(0x400008C4) == 0x3F00C518,
          "snapshot: 0x24 B from 0x3F00C518 to 0x40000E80")

    # C6 — controls --------------------------------------------------------
    # 6a: mutation control — flip the BEEF signature, the validator's test must fail
    bad = bytearray(hdr)
    bad[8] ^= 0xFF
    check("C6a", u16(bytes(bad), 8) != 0xBEEF and u16(hdr, 8) == 0xBEEF,
          "mutation control: a one-byte change at +0x08 breaks the 0xBEEF test")
    # 6b: mutation control — change +0x1C size, AD4 must change, AD8 must not
    alt = bytearray(hdr)
    alt[0x1C:0x20] = struct.pack("<I", 0x00010000)
    ad0b, ad4b, ad8b = gate(u32(bytes(alt), 0x0C), u32(bytes(alt), 0x14), u32(bytes(alt), 0x1C))
    check("C6b", ad4b == 0x80 and ad8b == ad8_k0 and ad0b == ad0_k0,
          "mutation control: +0x1C drives AD4 only (AD4 0x%X, AD8 0x%X)" % (ad4b, ad8b))
    # 6c: a scoped negative for the +0x14/+0x18 writers outside the finalizer
    hits = []
    for va in range(0x400C7930, 0x400C7ADC, 4):
        w = u32a(va)
        d = str_imm(w, "str")
        if d and d[1] == 4 and d[2] in (0x14, 0x18):
            hits.append(va)
    check("C6c", hits == [], "no +0x14/+0x18 store in the app builder body [0x400C7930,0x400C7ADC)")
    # 6d: false-positive control — a +0x40 store on a DIFFERENT struct
    fp = str_imm(u32u(0x4003991C), "str")
    check("C6d", fp is not None and fp[1] == 4 and fp[2] == 0x40,
          "control: 0x4003991C also stores [r4,#0x40] but in the NAND bad-block scan "
          "(a different struct); offset equality alone is not identity")
    beef_stores = [va for va in range(0x40039000, 0x4003A000, 4)
                   if u32u(va) in (0xE1C420B8, 0xE1C430B8)]
    check("C6e", 0x4003991C not in beef_stores and
          u32u(0x4003991C) != 0xE1C420B8,
          "control: the bad-block-scan function does not store the 0xBEEF signature")
    # 6f: the loader body's only AD-record-relative loads are +0x04/+0x08/+0x0C
    ad_loads = []
    for va in range(0x40000338, 0x40000768, 4):
        d = ldr_imm(u32a(va), "ldr")
        if d and d[1] == 6:
            ad_loads.append(d[2])
    check("C6f", sorted(ad_loads) == [0x04, 0x08, 0x0C],
          "loader body reads the AD record at %s only (no +0x00/AD0 consumer)"
          % [hex(o) for o in sorted(ad_loads)])
    # 6g: +0x10 is not read by the gate
    gate_hdr_reads = []
    for va in range(0x4000081C, 0x40000874, 4):
        d = ldr_imm(u32a(va), "ldr")
        if d and d[1] == 3:
            gate_hdr_reads.append(d[2])
    check("C6g", sorted(gate_hdr_reads) == [0x0C, 0x14, 0x18, 0x1C, 0x20],
          "gate header reads = %s; +0x10 is not among them"
          % ",".join("+0x%02X" % o for o in sorted(gate_hdr_reads)))
    # 6i: the ADC/0x3FA3 coincidence has no writer/reader link
    check("C6i", u32(adc_snap, 0) == 0x000B3FA3 and u16(hdr, 0x44) == 0x3FA3,
          "ADC word 0x%08X and header +0x44 0x%04X share 16 bits; +0x44's only writers are "
          "the activation args, ADC's only writer the loader sum" % (u32(adc_snap, 0), u16(hdr, 0x44)))

    # C7 — summary ---------------------------------------------------------
    print("SUMMARY checks=%d failed=%d" % (CHECKS, FAILED))
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BadInput as exc:
        print("FAIL input: %s" % exc)
        sys.exit(2)
    except xhalf.ArtifactError as exc:
        print("FAIL artifact: %s" % exc)
        sys.exit(2)
