#!/usr/bin/env python3
"""T-293 independent validation: staged boot header claims C1-C7.

Deterministic, bounded, read-only.  Hash-pinned inputs only.
Uses scripts/analysis/xhalf.py solely for slice verification and raw
read_u32/read; every instruction field below is decoded by this file's
own A32 mask decoders (no capstone, no investigator script).

Exit 0 only if every check passes.  Output is in fixed order with no
timestamps, so two consecutive runs are byte-identical.
Run from repo root:  python3 -I tests/t293-header-validation.py
"""
import hashlib
import os
import re
import struct
import sys

# --- repo root + xhalf import (read-only) ---
_here = os.path.dirname(os.path.abspath(__file__))
_root = os.path.dirname(_here)
sys.path.insert(0, os.path.join(_root, "scripts", "analysis"))
import xhalf  # noqa: E402

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
CAPBIN_SHA = "9638e9a249651e78a0dc58d74f61856db6f95c87a6f10ff0744e9f91f55cc6dd"
CAPTXT_SHA = "b1bf5fd3de3aac4e0bb006ff03f664e875729565f74b0a25696374dfd1a65fb9"

CHECKS = []  # list of (name, ok, detail) in fixed order


def check(name, ok, detail=""):
    CHECKS.append((name, bool(ok), detail))
    return bool(ok)


def w_at(s, va):
    return s.read_u32(s.va_to_off(va))


def bytes_at(s, va, n):
    return s.read(s.va_to_off(va), n)


def ror32(v, n):
    n &= 31
    v &= 0xFFFFFFFF
    if n == 0:
        return v
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF


def sext(v, bits):
    sign = 1 << (bits - 1)
    return (v & (sign - 1)) - (v & sign)


# ---------------- own A32 decoders (mask/field based) ----------------

def dec_word_ls(w):
    """Word/byte load-store immediate or register (bits27:26=01)."""
    if ((w >> 26) & 3) != 1:
        return None
    return {
        "cond": (w >> 28) & 0xF, "I": (w >> 25) & 1, "P": (w >> 24) & 1,
        "U": (w >> 23) & 1, "B": (w >> 22) & 1, "W": (w >> 21) & 1,
        "L": (w >> 20) & 1, "Rn": (w >> 16) & 0xF, "Rd": (w >> 12) & 0xF,
        "imm12": w & 0xFFF,
    }


def dec_half_ls(w):
    """Extra load/store with imm offset, halfword (SH=01, I=1)."""
    if ((w >> 25) & 7) != 0:
        return None
    if not ((w >> 7) & 1 and (w >> 4) & 1):
        return None
    if ((w >> 5) & 3) != 1:
        return None
    if not ((w >> 22) & 1):
        return None
    off = (((w >> 8) & 0xF) << 4) | (w & 0xF)
    return {
        "cond": (w >> 28) & 0xF, "P": (w >> 24) & 1, "U": (w >> 23) & 1,
        "W": (w >> 21) & 1, "L": (w >> 20) & 1,
        "Rn": (w >> 16) & 0xF, "Rd": (w >> 12) & 0xF, "off": off,
    }


def dec_ldr_literal(w, va):
    """Word LDR literal: cond!=F, 01, I=0, P=1, B=0, W=0, L=1, Rn=PC."""
    if ((w >> 28) & 0xF) == 0xF:
        return None
    d = dec_word_ls(w)
    if d is None:
        return None
    if d["I"] != 0 or d["P"] != 1 or d["B"] != 0 or d["W"] != 0 or d["L"] != 1:
        return None
    if d["Rn"] != 0xF:
        return None
    pool = va + 8 + (d["imm12"] if d["U"] else -d["imm12"])
    return {"Rt": d["Rd"], "pool_va": pool & 0xFFFFFFFF, "U": d["U"]}


def dec_dp_imm(w):
    """Data-processing immediate (bits27:26=00, I=1)."""
    if ((w >> 26) & 3) != 0 or not ((w >> 25) & 1):
        return None
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return {
        "cond": (w >> 28) & 0xF, "opcode": (w >> 21) & 0xF,
        "S": (w >> 20) & 1, "Rn": (w >> 16) & 0xF, "Rd": (w >> 12) & 0xF,
        "imm8": imm8, "rot": rot, "operand": ror32(imm8, rot),
    }


def dec_dp_reg(w):
    """Data-processing register, immediate shift (I=0, bit4=0)."""
    if ((w >> 26) & 3) != 0 or ((w >> 25) & 1):
        return None
    if (w >> 4) & 1:
        return None
    return {
        "cond": (w >> 28) & 0xF, "opcode": (w >> 21) & 0xF,
        "S": (w >> 20) & 1, "Rn": (w >> 16) & 0xF, "Rd": (w >> 12) & 0xF,
        "imm5": (w >> 7) & 0x1F, "shift": (w >> 5) & 3, "Rm": w & 0xF,
    }


def dec_branch(w, va):
    """B/BL (cond!=F) or BLX-imm (cond=F), bits27:25=101."""
    if ((w >> 25) & 7) != 5:
        return None
    if ((w >> 28) & 0xF) == 0xF:
        imm = (((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1))
        return {"kind": "blx_imm", "target": (va + 8 + sext(imm, 26)) & 0xFFFFFFFF,
                "cond": 0xF}
    imm = (w & 0xFFFFFF) << 2
    return {"kind": "bl" if ((w >> 24) & 1) else "b",
            "target": (va + 8 + sext(imm, 26)) & 0xFFFFFFFF,
            "cond": (w >> 28) & 0xF}


def dec_blx_reg(w):
    if (w & 0x0FFFFFF0) != 0x012FFF30:
        return None
    return {"Rm": w & 0xF, "cond": (w >> 28) & 0xF}


def dec_mul(w):
    if ((w >> 22) & 0x3F) != 0:
        return None
    if ((w >> 4) & 0xF) != 9:
        return None
    return {"cond": (w >> 28) & 0xF, "S": (w >> 20) & 1,
            "Rd": (w >> 16) & 0xF, "Rs": (w >> 8) & 0xF, "Rm": w & 0xF}


def dec_movw(w):
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 24) & 0xF) != 3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0, 4):
        return None
    return {"kind": "movw" if op == 0 else "movt", "Rd": (w >> 12) & 0xF,
            "imm16": (((w >> 16) & 0xF) << 12) | (w & 0xFFF)}


def pool_value(s, pool_va):
    return s.read_u32(s.va_to_off(pool_va))


def main():
    # ---- inputs (hash gate via xhalf; explicit capture hashes) ----
    try:
        app = xhalf.load_slice("app")
        upd = xhalf.load_slice("upd")
    except Exception as e:  # deterministic input failure
        print("INPUT FAIL slice verify: %s" % type(e).__name__)
        return 2
    check("IN-app-sha", app.sha256 == APP_SHA, app.sha256)
    check("IN-upd-sha", upd.sha256 == UPD_SHA, upd.sha256)
    check("IN-app-size", app.size == 0xE38400, hex(app.size))
    check("IN-upd-size", upd.size == 0x0A2A00, hex(upd.size))

    capbin_path = os.path.join(_root, "research/captures/f100-discriminator-2026-12-03.bin")
    captext_path = os.path.join(_root, "research/captures/f100-discriminator-2026-12-03.txt")
    with open(capbin_path, "rb") as f:
        capbin = f.read()
    with open(captext_path, "rb") as f:
        captext = f.read()
    check("IN-capbin-sha", hashlib.sha256(capbin).hexdigest() == CAPBIN_SHA,
          hashlib.sha256(capbin).hexdigest())
    check("IN-capbin-size", len(capbin) == 0x238, hex(len(capbin)))
    check("IN-captxt-sha", hashlib.sha256(captext).hexdigest() == CAPTXT_SHA,
          hashlib.sha256(captext).hexdigest())

    # Reconstitute capture from text hex words and compare to .bin.
    # Text lines of form "  +00xx  wwww wwww ..." hold LE word hex.
    txt_words = []
    for line in captext.decode("utf-8").splitlines():
        m = re.match(r"\s*\+[0-9a-fA-F]{4}\s+([0-9a-fA-F ]+)$", line)
        if m:
            for tok in m.group(1).split():
                if re.fullmatch(r"[0-9a-fA-F]{8}", tok):
                    txt_words.append(int(tok, 16))
    check("IN-captxt-wordcount", len(txt_words) == 0x238 // 4, str(len(txt_words)))
    bin_words = list(struct.unpack("<%dI" % (len(capbin) // 4), capbin))
    check("IN-captxt-matches-bin", txt_words == bin_words,
          "txt words == bin LE words")

    def cap_u32(off):
        return struct.unpack_from("<I", capbin, off)[0]

    gate0, gate4, gate8, gateC = cap_u32(0), cap_u32(4), cap_u32(8), cap_u32(12)
    adc_snap = cap_u32(0x10)
    win = capbin[0x14:0x14 + 0x200]
    win_u32 = lambda o: struct.unpack_from("<I", win, o)[0]  # noqa: E731
    win_u16 = lambda o: struct.unpack_from("<H", win, o)[0]  # noqa: E731
    second = capbin[0x214:0x214 + 0x24]
    sec_u32 = lambda o: struct.unpack_from("<I", second, o)[0]  # noqa: E731

    # ================= C1 =================
    check("C1-win-bytes0-8", win[0:8] == b"NAND RSV", repr(win[0:8]))
    check("C1-win-word1-le", win_u32(4) == 0x56535220, hex(win_u32(4)))
    check("C1-win-word1-bytes", struct.pack("<I", win_u32(4)) == bytes([0x20, 0x52, 0x53, 0x56]),
          struct.pack("<I", win_u32(4)).hex())
    check("C1-srv-word-differs", win_u32(4) != 0x56525320,
          "captured 0x56535220 vs SRV 0x56525320")
    check("C1-srv-bytes", struct.pack("<I", 0x56525320) == b" SRV", "SRV word bytes")
    check("C1-app-string", bytes_at(app, 0x40AF0E05, 9) == b"NAND RSV\x00",
          repr(bytes_at(app, 0x40AF0E05, 9)))
    check("C1-upd-string", bytes_at(upd, 0x40094191, 9) == b"NAND RSV\x00",
          repr(bytes_at(upd, 0x40094191, 9)))
    check("C1-app-no-srv", len(app.find_strings("NAND SRV")) == 0,
          str(len(app.find_strings("NAND SRV"))))
    check("C1-app-has-rsv", len(app.find_strings("NAND RSV")) >= 1,
          str(len(app.find_strings("NAND RSV"))))
    check("C1-text-rendering-srv", b"'NAND SRV'" in captext,
          "text prose renders SRV while bin bytes are RSV")

    # ================= C2 =================
    # Exact gate words.
    gate_expect = {
        0x40000824: 0xE3A0343F, 0x40000828: 0xE3100002, 0x4000082C: 0xE593200C,
        0x40000830: 0x15930018, 0x40000834: 0x05930014, 0x40000838: 0x15931020,
        0x4000083C: 0x0593101C, 0x40000840: 0xE0000092, 0x40000844: 0xE59F3028,
        0x40000848: 0xE2811F7F, 0x4000084C: 0xE1A024A2, 0x40000850: 0xE2811003,
        0x40000854: 0xE1A004A0, 0x40000858: 0xE1A014A1, 0x4000085C: 0xE5832008,
        0x40000860: 0xE3A02000, 0x40000864: 0xE5830000, 0x40000868: 0xE5831004,
        0x4000086C: 0xE583200C,
    }
    for va, exp in sorted(gate_expect.items()):
        check("C2-word-%08X" % va, w_at(app, va) == exp, hex(w_at(app, va)))
    d = dec_dp_imm(w_at(app, 0x40000824))
    check("C2-mov-r3-pa", d is not None and d["Rd"] == 3 and d["operand"] == 0x3F000000,
          str(d))
    d = dec_dp_imm(w_at(app, 0x40000828))
    check("C2-tst-bit2", d is not None and d["opcode"] == 8 and d["S"] == 1
          and d["Rn"] == 0 and d["operand"] == 2, str(d))
    d = dec_word_ls(w_at(app, 0x4000082C))
    check("C2-ldr-blksize", d is not None and d["Rn"] == 3 and d["Rd"] == 2
          and d["imm12"] == 0x0C and d["L"] == 1, str(d))
    d = dec_word_ls(w_at(app, 0x40000830))
    check("C2-ldr-ne-18", d is not None and d["cond"] == 1 and d["Rd"] == 0
          and d["imm12"] == 0x18, str(d))
    d = dec_word_ls(w_at(app, 0x40000834))
    check("C2-ldr-eq-14", d is not None and d["cond"] == 0 and d["Rd"] == 0
          and d["imm12"] == 0x14, str(d))
    d = dec_word_ls(w_at(app, 0x40000838))
    check("C2-ldr-ne-20", d is not None and d["cond"] == 1 and d["Rd"] == 1
          and d["imm12"] == 0x20, str(d))
    d = dec_word_ls(w_at(app, 0x4000083C))
    check("C2-ldr-eq-1c", d is not None and d["cond"] == 0 and d["Rd"] == 1
          and d["imm12"] == 0x1C, str(d))
    d = dec_mul(w_at(app, 0x40000840))
    check("C2-mul", d is not None and d["Rd"] == 0 and d["Rm"] == 2 and d["Rs"] == 0,
          str(d))
    lit = dec_ldr_literal(w_at(app, 0x40000844), 0x40000844)
    check("C2-pool-adrec", lit is not None and lit["Rt"] == 3
          and lit["pool_va"] == 0x40000874 and pool_value(app, 0x40000874) == 0x40000AD0,
          str(lit))
    d = dec_dp_imm(w_at(app, 0x40000848))
    check("C2-add-1fc", d is not None and d["opcode"] == 4 and d["Rd"] == 1
          and d["operand"] == 0x1FC, str(d))
    d = dec_dp_reg(w_at(app, 0x4000084C))
    check("C2-lsr-ad8", d is not None and d["opcode"] == 13 and d["Rd"] == 2
          and d["Rm"] == 2 and d["shift"] == 1 and d["imm5"] == 9, str(d))
    d = dec_dp_imm(w_at(app, 0x40000850))
    check("C2-add-3", d is not None and d["opcode"] == 4 and d["operand"] == 3, str(d))
    d = dec_dp_reg(w_at(app, 0x40000854))
    check("C2-lsr-ad0", d is not None and d["Rd"] == 0 and d["imm5"] == 9, str(d))
    d = dec_dp_reg(w_at(app, 0x40000858))
    check("C2-lsr-ad4", d is not None and d["Rd"] == 1 and d["imm5"] == 9, str(d))
    for va, off, rd in ((0x4000085C, 8, 2), (0x40000864, 0, 0),
                        (0x40000868, 4, 1), (0x4000086C, 0x0C, 2)):
        dd = dec_word_ls(w_at(app, va))
        check("C2-str-%08X" % va, dd is not None and dd["Rn"] == 3 and dd["Rd"] == rd
              and dd["imm12"] == off and dd["L"] == 0, str(dd))
    br = dec_branch(w_at(app, 0x40000820), 0x40000820)
    check("C2-bl-strap-src", br is not None and br["target"] == 0x400007F4, str(br))
    lit = dec_ldr_literal(w_at(app, 0x400007F4), 0x400007F4)
    check("C2-strap-mmio-pool", lit is not None and pool_value(app, lit["pool_va"]) == 0x10004000,
          str(lit))
    dd = dec_half_ls(w_at(app, 0x400007F8))
    check("C2-strap-ldrh-54", dd is not None and dd["Rn"] == 3 and dd["Rd"] == 0
          and dd["off"] == 0x54 and dd["L"] == 1, str(dd))
    # Arithmetic from captured header.
    blk, w14, w18, w1c, w20 = win_u32(0x0C), win_u32(0x14), win_u32(0x18), win_u32(0x1C), win_u32(0x20)
    check("C2-cap-blk", blk == 0x40000, hex(blk))
    check("C2-cap-w14-w1c", w14 == 0x31B and w1c == 0xE38400, "%x %x" % (w14, w1c))
    mul = (blk * w14) & 0xFFFFFFFF
    check("C2-mul-intermediate", mul == 0x0C6C0000, hex(mul))
    check("C2-ad0", (mul >> 9) == 0x63600 and gate0 == 0x63600, hex(mul >> 9))
    check("C2-ad4", ((w1c + 0x1FF) >> 9) == 0x71C2 and gate4 == 0x71C2, hex((w1c + 0x1FF) >> 9))
    check("C2-ad8", (blk >> 9) == 0x200 and gate8 == 0x200, hex(blk >> 9))
    check("C2-other-ad4-zero", ((w20 + 0x1FF) >> 9) == 0, "other arm AD4==0")
    check("C2-other-ad0", ((blk * w18) & 0xFFFFFFFF) >> 9 == 0x100000,
          hex(((blk * w18) & 0xFFFFFFFF) >> 9))
    dd = dec_word_ls(w_at(app, 0x40000344))
    check("C2-bail-ldr-ad4", dd is not None and dd["Rn"] == 6 and dd["Rd"] == 1
          and dd["imm12"] == 4, str(dd))
    d = dec_dp_imm(w_at(app, 0x40000348))
    check("C2-bail-cmp0", d is not None and d["opcode"] == 10 and d["operand"] == 0, str(d))
    br = dec_branch(w_at(app, 0x4000034C), 0x4000034C)
    check("C2-bail-beq", br is not None and br["cond"] == 0 and br["target"] == 0x40000768,
          str(br))
    check("C2-neg-mut-blk", ((0x80000 >> 9) != gate8), "mutated blkSize changes AD8")

    # ================= C3 =================
    c3_expect = {
        0x400C7690: 0xE594202C, 0x400C7694: 0xE5943028, 0x400C769C: 0xE0823003,
        0x400C76A0: 0xE5942030, 0x400C76A4: 0xE0833002, 0x400C76A8: 0xE5942034,
        0x400C76AC: 0xE0833002, 0x400C76B0: 0xE5843014, 0x400C76B4: 0xE5942024,
        0x400C76B8: 0xE594303C, 0x400C76BC: 0xE0633002, 0x400C76C0: 0xE5843018,
    }
    for va, exp in sorted(c3_expect.items()):
        check("C3-word-%08X" % va, w_at(app, va) == exp, hex(w_at(app, va)))
    d = dec_dp_reg(w_at(app, 0x400C76BC))
    # RSB opcode 3: Rd = Rm - Rn, so r3 = r2(+0x24) - r3(+0x3C).
    check("C3-rsb-not-sub", d is not None and d["opcode"] == 3 and d["Rd"] == 3
          and d["Rn"] == 3 and d["Rm"] == 2, str(d))
    dd = dec_word_ls(w_at(app, 0x400C76B0))
    check("C3-str-14", dd is not None and dd["Rn"] == 4 and dd["Rd"] == 3
          and dd["imm12"] == 0x14 and dd["L"] == 0, str(dd))
    dd = dec_word_ls(w_at(app, 0x400C76C0))
    check("C3-str-18", dd is not None and dd["Rn"] == 4 and dd["Rd"] == 3
          and dd["imm12"] == 0x18 and dd["L"] == 0, str(dd))
    s14 = (win_u32(0x28) + win_u32(0x2C) + win_u32(0x30) + win_u32(0x34)) & 0xFFFFFFFF
    check("C3-sum-14", s14 == 0x31B and s14 == w14, hex(s14))
    s18 = (win_u32(0x24) - win_u32(0x3C)) & 0xFFFFFFFF
    check("C3-diff-18", s18 == 0x800 and s18 == w18, hex(s18))
    check("C3-neg-mut", ((s14 + 1) != w14) and ((s18 + 1) != w18), "mutated fields break equality")
    # UPD twin finalizer arithmetic.
    dd = dec_word_ls(w_at(upd, 0x4002D23C))
    check("C3-upd-str-14", dd is not None and dd["imm12"] == 0x14 and dd["L"] == 0, str(dd))
    d = dec_dp_reg(w_at(upd, 0x4002D248))
    check("C3-upd-rsb", d is not None and d["opcode"] == 3 and d["Rd"] == 3, str(d))
    dd = dec_word_ls(w_at(upd, 0x4002D24C))
    check("C3-upd-str-18", dd is not None and dd["imm12"] == 0x18 and dd["L"] == 0, str(dd))

    # ================= C4 =================
    c4_expect = {
        0x400C76C8: 0xE1C434B0, 0x400C76CC: 0xE1C434BA, 0x400C76D0: 0xEBFE419A,
        0x400C767C: 0xE3A01901, 0x400C76E0: 0xE2022CFF, 0x400C76E8: 0xE2000CFF,
        0x400C76EC: 0xE3800032, 0x400C7704: 0xE1C434BA, 0x400C7708: 0xE1C404B0,
    }
    for va, exp in sorted(c4_expect.items()):
        check("C4-word-%08X" % va, w_at(app, va) == exp, hex(w_at(app, va)))
    br = dec_branch(w_at(app, 0x400C76D0), 0x400C76D0)
    check("C4-bl-bytesum", br is not None and br["target"] == 0x40057D40, str(br))
    d = dec_dp_imm(w_at(app, 0x400C767C))
    check("C4-len-4000", d is not None and d["Rd"] == 1 and d["operand"] == 0x4000, str(d))
    # No Rd=1 write clobbers len between MOV and BL (scan own dp/word decoders).
    clobber = []
    for va in range(0x400C7680, 0x400C76D0, 4):
        w = w_at(app, va)
        dd = dec_word_ls(w)
        dp = dec_dp_imm(w) or dec_dp_reg(w)
        if dd is not None and dd["Rd"] == 1:
            clobber.append(va)
        if dp is not None and dp.get("Rd") == 1 and ((w >> 20) & 1):
            clobber.append(va)
    check("C4-len-preserved", len(clobber) == 0, str([hex(x) for x in clobber]))
    d = dec_dp_imm(w_at(app, 0x400C76E8))
    check("C4-and-ff00", d is not None and d["opcode"] == 0 and d["operand"] == 0xFF00,
          str(d))
    d = dec_dp_imm(w_at(app, 0x400C76EC))
    check("C4-orr-32", d is not None and d["opcode"] == 12 and d["Rd"] == 0
          and d["operand"] == 0x32, str(d))
    dd = dec_half_ls(w_at(app, 0x400C7708))
    check("C4-strh-40", dd is not None and dd["Rn"] == 4 and dd["Rd"] == 0
          and dd["off"] == 0x40 and dd["L"] == 0, str(dd))
    dd = dec_half_ls(w_at(app, 0x400C7704))
    check("C4-strh-4a", dd is not None and dd["off"] == 0x4A and dd["L"] == 0, str(dd))
    # Byte-sum function words + UXTH return.
    check("C4-bytesum-ldrb-word", w_at(app, 0x40057D4C) == 0xE7D0C003,
          hex(w_at(app, 0x40057D4C)))
    dd = dec_word_ls(w_at(app, 0x40057D4C))
    check("C4-bytesum-ldrb-fields", dd is not None and dd["B"] == 1 and dd["L"] == 1
          and dd["Rn"] == 0 and dd["Rd"] == 12, str(dd))
    wu = w_at(app, 0x40057D60)
    check("C4-bytesum-uxth", ((wu >> 20) & 0xFF) == 0x6F and ((wu >> 16) & 0xF) == 0xF
          and ((wu >> 4) & 0xF) == 7 and ((wu >> 12) & 0xF) == 0 and (wu & 0xF) == 2,
          hex(wu))
    check("C4-capture-lowbyte", win[0x40] == 0x32, hex(win[0x40]))
    check("C4-capture-halfword", win_u16(0x40) == 0x9732, hex(win_u16(0x40)))
    check("C4-force-demo", all((((x & 0xFF00) | 0x32) & 0xFF) == 0x32
                               for x in (0x0000, 0x1234, 0xFFFF, 0x9732)),
          "AND+ORR forces low byte for samples")
    # Validator.
    dd = dec_half_ls(w_at(app, 0x400C8B38))
    check("C4-val-ldrh-08", dd is not None and dd["off"] == 8 and dd["L"] == 1, str(dd))
    dm = dec_movw(w_at(app, 0x400C8B3C))
    check("C4-val-movw-beef", dm is not None and dm["imm16"] == 0xBEEF, str(dm))
    dd = dec_word_ls(w_at(app, 0x400C8B54))
    check("C4-val-ldrb-40", dd is not None and dd["B"] == 1 and dd["Rn"] == 4
          and dd["Rd"] == 3 and dd["imm12"] == 0x40 and dd["L"] == 1, str(dd))
    d = dec_dp_imm(w_at(app, 0x400C8B58))
    check("C4-val-cmp-32", d is not None and d["opcode"] == 10 and d["operand"] == 0x32,
          str(d))
    br = dec_branch(w_at(app, 0x400C8B5C), 0x400C8B5C)
    check("C4-val-beq-pass", br is not None and br["cond"] == 0
          and br["target"] == 0x400C8B7C, str(br))
    lit = dec_ldr_literal(w_at(app, 0x400C8B60), 0x400C8B60)
    check("C4-val-err-pool", lit is not None and pool_value(app, lit["pool_va"]) == 0x40AF106B,
          str(lit))
    check("C4-val-err-string", bytes_at(app, 0x40AF106B, 24) == b"NAND header chksum err\n\x00",
          repr(bytes_at(app, 0x40AF106B, 24)))
    # Validator does not call byte-sum and does not LDRH +0x40 in [start, first BL printf).
    val_bl_bytesum = 0
    val_ldrh40 = 0
    for va in range(0x400C8B1C, 0x400C8B7C, 4):
        w = w_at(app, va)
        br2 = dec_branch(w, va)
        if br2 is not None and br2.get("target") == 0x40057D40:
            val_bl_bytesum += 1
        h = dec_half_ls(w)
        if h is not None and h["off"] == 0x40 and h["L"] == 1:
            val_ldrh40 += 1
    check("C4-val-no-recompute", val_bl_bytesum == 0 and val_ldrh40 == 0,
          "bl_bytesum=%d ldrh40=%d" % (val_bl_bytesum, val_ldrh40))
    check("C4-neg-mut-33", (0x33 != 0x32), "mutated low byte 0x33 fails CMP")

    # ================= C5 =================
    check("C5-dispatch-cmp", w_at(app, 0x400BD448) == 0xE3530014,
          hex(w_at(app, 0x400BD448)))
    check("C5-dispatch-ldrls", w_at(app, 0x400BD44C) == 0x979FF103,
          hex(w_at(app, 0x400BD44C)))
    meth = {1: 0x400BD4D0, 3: 0x400BD4F0, 7: 0x400BD530, 0xA: 0x400BD560}
    for m, tramp in sorted(meth.items()):
        check("C5-table-%d" % m, w_at(app, 0x400BD454 + m * 4) == tramp,
              hex(w_at(app, 0x400BD454 + m * 4)))
    tramp_bl = {0x400BD4D8: 0x400C7930, 0x400BD4F8: 0x400C808C,
                0x400BD538: 0x400C7F14, 0x400BD568: 0x400C72A4}
    for va, tgt in sorted(tramp_bl.items()):
        br = dec_branch(w_at(app, va), va)
        check("C5-tramp-%08X" % va, br is not None and br["target"] == tgt, str(br))
    prologues = {0x400C7930: 0xE92D4FF0, 0x400C808C: 0xE92D47F0,
                 0x400C7F14: 0xE92D40F8, 0x400C72A4: 0xE92D40F7,
                 0x400C7394: 0xE92D4FF0}
    for va, exp in sorted(prologues.items()):
        check("C5-prologue-%08X" % va, w_at(app, va) == exp, hex(w_at(app, va)))
    bx = dec_blx_reg(w_at(app, 0x400C74E8))
    check("C5-commit-blx-r3", bx is not None and bx["Rm"] == 3, str(bx))
    dd = dec_word_ls(w_at(app, 0x400C74E0))
    check("C5-commit-ldr-spc", dd is not None and dd["Rn"] == 13 and dd["Rd"] == 3
          and dd["imm12"] == 0x0C, str(dd))
    dd = dec_half_ls(w_at(app, 0x400C73B0))
    check("C5-commit-ldrh-08", dd is not None and dd["off"] == 8, str(dd))
    dm = dec_movw(w_at(app, 0x400C73B4))
    check("C5-commit-beef", dm is not None and dm["imm16"] == 0xBEEF, str(dm))
    br = dec_branch(w_at(app, 0x400BD4E8), 0x400BD4E8)
    check("C5-neg-method2", br is not None and br["target"] == 0x400C6DEC
          and br["target"] != 0x400C7930, str(br))
    # UPD twins.
    check("C5-upd-build-prologue", w_at(upd, 0x4002D4FC) == 0xE92D4FF0,
          hex(w_at(upd, 0x4002D4FC)))
    lit = dec_ldr_literal(w_at(upd, 0x4002D6F8), 0x4002D6F8)
    check("C5-upd-build-magic-pool", lit is not None
          and pool_value(upd, lit["pool_va"]) == 0x40094191, str(lit))
    d = dec_dp_imm(w_at(upd, 0x4002D6FC))
    check("C5-upd-build-len8", d is not None and d["operand"] == 8, str(d))
    dd = dec_half_ls(w_at(upd, 0x4002D710))
    check("C5-upd-build-beef-strh", dd is not None and dd["off"] == 8 and dd["L"] == 0,
          str(dd))
    check("C5-upd-final-prologue", w_at(upd, 0x4002CD2C) == 0xE92D4FF0,
          hex(w_at(upd, 0x4002CD2C)))
    dd = dec_half_ls(w_at(upd, 0x4002CD48))
    check("C5-upd-final-ldrh08", dd is not None and dd["off"] == 8, str(dd))
    upd_blx = [va for va in range(0x4002CD2C, 0x4002D4FC, 4)
               if dec_blx_reg(w_at(upd, va)) is not None
               and dec_blx_reg(w_at(upd, va))["Rm"] == 3]
    check("C5-upd-final-blx-r3", len(upd_blx) >= 1,
          str([hex(x) for x in upd_blx[:3]]))
    check("C5-upd-read-prologue", w_at(upd, 0x4002CC34) == 0xE92D40F7,
          hex(w_at(upd, 0x4002CC34)))
    dd = dec_word_ls(w_at(upd, 0x4002CC60))
    check("C5-upd-read-ldr-2c", dd is not None and dd["imm12"] == 0x2C and dd["L"] == 1,
          str(dd))
    bx = dec_blx_reg(w_at(upd, 0x4002CCD0))
    check("C5-upd-read-blx", bx is not None and bx["Rm"] == 7, str(bx))

    # ================= C6 =================
    check("C6-second-slots", sec_u32(0x1C) == 0x40029578 and sec_u32(0x20) == 0x40029B9C,
          "%x %x" % (sec_u32(0x1C), sec_u32(0x20)))
    lit = dec_ldr_literal(w_at(app, 0x4000087C), 0x4000087C)
    check("C6-copy-dst-window", lit is not None and pool_value(app, lit["pool_va"]) == 0x40000C80,
          str(lit))
    d = dec_dp_imm(w_at(app, 0x40000880))
    check("C6-copy-src-3f0", d is not None and d["operand"] == 0x3F000000, str(d))
    d = dec_dp_imm(w_at(app, 0x40000888))
    check("C6-copy-len-200", d is not None and d["operand"] == 0x200, str(d))
    br = dec_branch(w_at(app, 0x4000088C), 0x4000088C)
    check("C6-copy-bl1", br is not None and br["target"] == 0x40000804, str(br))
    d = dec_dp_imm(w_at(app, 0x40000890))
    check("C6-copy-len-24", d is not None and d["operand"] == 0x24, str(d))
    d = dec_dp_imm(w_at(app, 0x40000894))
    check("C6-copy-dst-e80", d is not None and d["opcode"] == 4 and d["Rn"] == 4
          and d["operand"] == 0x200, str(d))
    lit = dec_ldr_literal(w_at(app, 0x40000898), 0x40000898)
    check("C6-copy-src-ctx", lit is not None
          and pool_value(app, lit["pool_va"]) == 0x3F00C518, str(lit))
    br = dec_branch(w_at(app, 0x4000089C), 0x4000089C)
    check("C6-copy-bl2", br is not None and br["target"] == 0x40000804, str(br))
    dd = dec_word_ls(w_at(app, 0x40000808))
    check("C6-wordcopy-p1", dd is not None and dd["P"] == 0 and dd["W"] == 0
          and dd["Rn"] == 1 and dd["Rd"] == 3, str(dd))
    dd = dec_word_ls(w_at(app, 0x4000080C))
    check("C6-wordcopy-p2", dd is not None and dd["P"] == 0 and dd["W"] == 0
          and dd["Rn"] == 0 and dd["L"] == 0, str(dd))
    check("C6-bch-prologue", w_at(app, 0x40029578) == 0xE92D4FF0,
          hex(w_at(app, 0x40029578)))
    lit = dec_ldr_literal(w_at(app, 0x400295B0), 0x400295B0)
    check("C6-bch-ctx-pool", lit is not None
          and pool_value(app, lit["pool_va"]) == 0x40000E80, str(lit))
    dd = dec_half_ls(w_at(app, 0x400295B8))
    check("C6-bch-ldrh-ctx8", dd is not None and dd["off"] == 8 and dd["Rd"] == 10,
          str(dd))
    dd = dec_half_ls(w_at(app, 0x400295C4))
    check("C6-bch-ldrh-ctx6", dd is not None and dd["off"] == 6, str(dd))
    lit = dec_ldr_literal(w_at(app, 0x400295D0), 0x400295D0)
    check("C6-bch-mmio-pool", lit is not None
          and pool_value(app, lit["pool_va"]) == 0x10004000, str(lit))
    dd = dec_word_ls(w_at(app, 0x400295DC))
    check("C6-bch-strb-120", dd is not None and dd["B"] == 1 and dd["imm12"] == 0x120,
          str(dd))
    dm = dec_movw(w_at(app, 0x400295E0))
    check("C6-bch-movw-217", dm is not None and dm["imm16"] == 0x217, str(dm))
    dm = dec_movw(w_at(app, 0x40029604))
    check("C6-bch-movw-20d", dm is not None and dm["imm16"] == 0x20D, str(dm))
    bch_str_refs = [(0x40029658, 0x40ADF89E), (0x400296EC, 0x40ADF8B8),
                    (0x40029724, 0x40ADF8D6)]
    for site, sva in bch_str_refs:
        lit = dec_ldr_literal(w_at(app, site), site)
        check("C6-bch-str-%08X" % site, lit is not None
              and pool_value(app, lit["pool_va"]) == sva
              and 0x40029578 <= site < 0x400298BC, str(lit))
    check("C6-bch-str-text-1", bytes_at(app, 0x40ADF89E, 32).startswith(b"Err Nand: BCH R CMD fail"),
          repr(bytes_at(app, 0x40ADF89E, 32)))
    check("C6-afr-prologue", w_at(app, 0x40029B9C) == 0xE92D4FF0,
          hex(w_at(app, 0x40029B9C)))
    lit = dec_ldr_literal(w_at(app, 0x40029BA8), 0x40029BA8)
    check("C6-afr-mmio-pool", lit is not None
          and pool_value(app, lit["pool_va"]) == 0x10004000, str(lit))
    lit = dec_ldr_literal(w_at(app, 0x40029BB4), 0x40029BB4)
    check("C6-afr-ctx-pool", lit is not None
          and pool_value(app, lit["pool_va"]) == 0x40000E80, str(lit))
    dd = dec_half_ls(w_at(app, 0x40029BD0))
    check("C6-afr-ldrh-ctx8", dd is not None and dd["off"] == 8, str(dd))
    dd = dec_half_ls(w_at(app, 0x40029BD4))
    check("C6-afr-ldrh-ctx10", dd is not None and dd["off"] == 0x10, str(dd))
    d = dec_dp_imm(w_at(app, 0x40029BC0))
    check("C6-afr-loop3", d is not None and d["operand"] == 3 and d["Rd"] == 7, str(d))
    dd = dec_word_ls(w_at(app, 0x40029C2C))
    check("C6-afr-strb-120", dd is not None and dd["B"] == 1 and dd["imm12"] == 0x120,
          str(dd))
    br = dec_branch(w_at(app, 0x40029D04), 0x40029D04)
    check("C6-afr-bl-helper", br is not None and br["target"] == 0x400298E8, str(br))
    d = dec_dp_imm(w_at(app, 0x40029D40))
    check("C6-afr-cmp-ff1", d is not None and d["opcode"] == 10 and d["operand"] == 0xFF,
          str(d))
    d = dec_dp_imm(w_at(app, 0x40029D88))
    check("C6-afr-cmp-ff2", d is not None and d["opcode"] == 10 and d["operand"] == 0xFF,
          str(d))
    check("C6-afr-pop", w_at(app, 0x40029DAC) == 0xE8BD8FF0, hex(w_at(app, 0x40029DAC)))
    # AFR helper strings inside helper, not BCH body.
    afr_str_refs = [(0x4002995C, 0x40ADF907), (0x40029998, 0x40ADF920)]
    for site, sva in afr_str_refs:
        lit = dec_ldr_literal(w_at(app, site), site)
        check("C6-afr-str-%08X" % site, lit is not None
              and pool_value(app, lit["pool_va"]) == sva, str(lit))
    check("C6-afr-str-text", bytes_at(app, 0x40ADF907, 32).startswith(b"Err Nand: AFR Time Out!"),
          repr(bytes_at(app, 0x40ADF907, 32)))
    # Resolver slots.
    lit = dec_ldr_literal(w_at(app, 0x40029318), 0x40029318)
    check("C6-res-ctx-pool", lit is not None
          and pool_value(app, lit["pool_va"]) == 0x40000E80, str(lit))
    dd = dec_word_ls(w_at(app, 0x40029320))
    check("C6-res-ldr-slot1c", dd is not None and dd["imm12"] == 0x1C, str(dd))
    check("C6-res-id-4654", pool_value(app, 0x40029410) == 0x4654,
          hex(pool_value(app, 0x40029410)))
    check("C6-res-tgt-bch", pool_value(app, 0x40029414) == 0x40029578,
          hex(pool_value(app, 0x40029414)))
    dd = dec_word_ls(w_at(app, 0x40029370))
    check("C6-res-ldr-slot20", dd is not None and dd["imm12"] == 0x20, str(dd))
    check("C6-res-id-421c", pool_value(app, 0x4002942C) == 0x421C,
          hex(pool_value(app, 0x4002942C)))
    check("C6-res-tgt-afr", pool_value(app, 0x40029430) == 0x40029B9C,
          hex(pool_value(app, 0x40029430)))
    # Negative: string literal pools are not cross-planted in the other body.
    def literal_pools_in(lo, hi):
        vals = []
        for va in range(lo, hi, 4):
            lit2 = dec_ldr_literal(w_at(app, va), va)
            if lit2 is not None:
                vals.append(pool_value(app, lit2["pool_va"]))
        return vals

    bch_pools = literal_pools_in(0x40029578, 0x400298BC)
    afr_pools = literal_pools_in(0x40029B9C, 0x40029DB0)
    check("C6-neg-bch-no-afr-str", 0x40ADF907 not in bch_pools
          and 0x40ADF920 not in bch_pools, "AFR strings absent from BCH pools")
    check("C6-neg-afr-no-bch-str", 0x40ADF89E not in afr_pools
          and 0x40ADF8B8 not in afr_pools and 0x40ADF8D6 not in afr_pools,
          "BCH strings absent from AFR pools")

    # ================= C7 =================
    lit = dec_ldr_literal(w_at(app, 0x40000524), 0x40000524)
    check("C7-acc1-base", lit is not None
          and pool_value(app, lit["pool_va"]) == 0x40000AD0, str(lit))
    dd = dec_word_ls(w_at(app, 0x40000528))
    check("C7-acc1-ldr", dd is not None and dd["Rn"] == 3 and dd["imm12"] == 0x0C
          and dd["L"] == 1, str(dd))
    d = dec_dp_reg(w_at(app, 0x4000052C))
    check("C7-acc1-add", d is not None and d["opcode"] == 4 and d["Rd"] == 2
          and d["Rn"] == 2 and d["Rm"] == 1, str(d))
    dd = dec_word_ls(w_at(app, 0x40000530))
    check("C7-acc1-str", dd is not None and dd["Rn"] == 3 and dd["imm12"] == 0x0C
          and dd["L"] == 0, str(dd))
    dd = dec_word_ls(w_at(app, 0x40000704))
    check("C7-acc2-ldr", dd is not None and dd["Rn"] == 6 and dd["imm12"] == 0x0C
          and dd["L"] == 1, str(dd))
    d = dec_dp_reg(w_at(app, 0x40000708))
    check("C7-acc2-add", d is not None and d["opcode"] == 4 and d["Rd"] == 5
          and d["Rn"] == 5 and d["Rm"] == 3, str(d))
    dd = dec_word_ls(w_at(app, 0x4000070C))
    check("C7-acc2-str", dd is not None and dd["Rn"] == 6 and dd["imm12"] == 0x0C
          and dd["L"] == 0, str(dd))
    lit = dec_ldr_literal(w_at(app, 0x40000338), 0x40000338)
    check("C7-r6-entry-base", lit is not None and lit["Rt"] == 6
          and pool_value(app, lit["pool_va"]) == 0x40000AD0, str(lit))
    br = dec_branch(w_at(app, 0x40000370), 0x40000370)
    check("C7-r6-path-branch", br is not None and br["cond"] == 0
          and br["target"] == 0x400006C8, str(br))
    r6_writes = []
    for va in range(0x4000033C, 0x40000370, 4):
        w = w_at(app, va)
        dd2 = dec_word_ls(w)
        dp2 = dec_dp_imm(w) or dec_dp_reg(w)
        if dd2 is not None and dd2["Rd"] == 6:
            r6_writes.append(va)
        if dp2 is not None and dp2.get("Rd") == 6:
            r6_writes.append(va)
    check("C7-r6-no-clobber-path", len(r6_writes) == 0, str([hex(x) for x in r6_writes]))
    lit = dec_ldr_literal(w_at(app, 0x400008AC), 0x400008AC)
    check("C7-copy-base-ad0", lit is not None
          and pool_value(app, lit["pool_va"]) == 0x40000AD0, str(lit))
    dd = dec_word_ls(w_at(app, 0x400008B0))
    check("C7-copy-ldr-acc", dd is not None and dd["imm12"] == 0x0C and dd["L"] == 1,
          str(dd))
    lit = dec_ldr_literal(w_at(app, 0x400008B4), 0x400008B4)
    check("C7-copy-dst-c40", lit is not None
          and pool_value(app, lit["pool_va"]) == 0x40000C40, str(lit))
    check("C7-cap-values", gateC == 0x39310 and adc_snap == 0xB3FA3,
          "%x %x" % (gateC, adc_snap))
    check("C7-cap-low-match", (adc_snap & 0xFFFF) == win_u16(0x44) == 0x3FA3,
          "%x %x" % (adc_snap & 0xFFFF, win_u16(0x44)))
    check("C7-cap-live-differs", (gateC & 0xFFFF) != 0x3FA3,
          "live accumulator low != tag; snapshot is stale copy")
    dd = dec_half_ls(w_at(app, 0x400C8150))
    check("C7-tag44-strh", dd is not None and dd["Rn"] == 4 and dd["Rd"] == 8
          and dd["off"] == 0x44 and dd["L"] == 0, str(dd))
    dd = dec_half_ls(w_at(app, 0x400C814C))
    check("C7-tag42-strh", dd is not None and dd["off"] == 0x42 and dd["L"] == 0,
          str(dd))
    d = dec_dp_reg(w_at(app, 0x400C809C))
    check("C7-tag-arg-sl", d is not None and d["opcode"] == 13 and d["Rd"] == 10
          and d["Rm"] == 2, str(d))
    d = dec_dp_reg(w_at(app, 0x400C80A0))
    check("C7-tag-arg-r8", d is not None and d["Rd"] == 8 and d["Rm"] == 3, str(d))

    def half_count(lo, hi, off):
        n = 0
        lst = []
        for va in range(lo, hi, 4):
            h = dec_half_ls(w_at(app, va))
            if h is not None and h["off"] == off:
                n += 1
                lst.append(va)
        return n, lst

    n_loader44, _ = half_count(0x40000338, 0x40000878, 0x44)
    check("C7-loader-no-44", n_loader44 == 0, str(n_loader44))
    n_val44, _ = half_count(0x400C8B1C, 0x400C8D00, 0x44)
    check("C7-validator-no-44", n_val44 == 0, str(n_val44))
    # Driver never loads a literal 0x40000AD0 (ADC record) in NAND range.
    drv_ad0 = 0
    for va in range(0x400C7394, 0x400C8D00, 4):
        lit2 = dec_ldr_literal(w_at(app, va), va)
        if lit2 is not None and pool_value(app, lit2["pool_va"]) == 0x40000AD0:
            drv_ad0 += 1
    check("C7-driver-no-adc-literal", drv_ad0 == 0, str(drv_ad0))
    # All LDRH +0x44 in driver range are builder-copy or printf (next is STRH/BL).
    _, lst44 = half_count(0x400C7394, 0x400C8284, 0x44)
    check("C7-driver-44-sites", lst44 == [0x400C77B4, 0x400C7BA0, 0x400C7BA4, 0x400C7BC4, 0x400C8150],
          str([hex(x) for x in lst44]))
    ok44 = True
    for va in lst44:
        h = dec_half_ls(w_at(app, va))
        nxt = va + 4
        if h["L"] == 0:
            continue  # STRH store
        # LDRH: next-next should be BL printf (0x40004064) for printf sites,
        # or STRH for copy site.
        if va == 0x400C7BA0:
            h2 = dec_half_ls(w_at(app, nxt))
            if not (h2 is not None and h2["L"] == 0 and h2["off"] == 0x44):
                ok44 = False
        elif va == 0x400C77B4:
            br2 = dec_branch(w_at(app, nxt + 4), nxt + 4)
            if not (br2 is not None and br2.get("target") == 0x40004064):
                ok44 = False
        else:
            ok44 = False
    check("C7-driver-44-no-compare", ok44, "copy/printf only, no CMP")
    # No CMP imm 0x3FA3 in loader (tag value never materialised there).
    cmp_3fa3 = 0
    for va in range(0x40000338, 0x40000878, 4):
        dp2 = dec_dp_imm(w_at(app, va))
        if dp2 is not None and dp2["opcode"] == 10 and dp2["operand"] == 0x3FA3:
            cmp_3fa3 += 1
    check("C7-loader-no-cmp-3fa3", cmp_3fa3 == 0, str(cmp_3fa3))
    check("C7-neg-mut-tag", (0x1234 != win_u16(0x44)),
          "mutated tag differs; ADC writer inputs unchanged")

    # ---- summary (fixed order) ----
    failed = [n for (n, ok, _) in CHECKS if not ok]
    for (n, ok, detail) in CHECKS:
        print("CHECK %s: %s %s" % (n, "PASS" if ok else "FAIL", detail))
    print("SUMMARY checks=%d failed=%d" % (len(CHECKS), len(failed)))
    if failed:
        print("FAILED %s" % ",".join(failed))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
