#!/usr/bin/env python3
"""T-482 independent verifier for the UNSIGNED V1+V3 proving candidate.

Fresh, self-contained code: imports nothing from the T-469 builder or any
earlier harness. Pins stock + candidate SHA-256, then checks, in one run:

  * full-file byte diff vs stock is EXACTLY the sanctioned set:
      {0x1FC} (only LSB of the correction word actually differs),
      {0x08FE46C0} V1 0x36->0x37, {0x08FE48C4} stage-29 word LSB 0x77->0x71,
      {0x09469F48} V3 0x06->0x00   (4 bytes total; word top bytes unchanged)
    and explicitly: all six expected stage words by u32LE value, with the
    five unaffected words unchanged from stock;
  * protected regions byte-identical: header [0,0x1FC), UPD [0x200,0xA2C00),
    HDR1 [0xA2C00,0xA3C00), HDR2 [0xA3C00,0xA3D20), HDR3
    [0x09E1C120,0x09E1CA70), whole trailer [T,SIZE) incl. the unsigned
    V slot;
  * APP .bss [0xE37C00,0xE38400) byte-identical to stock (stock file bytes
    there are NOT zero -- 1417 nonzero bytes observed; the region is zeroed
    at boot, which is exactly why no cave byte may live there. Both facts
    are printed; identity is asserted, the zero observation is reported);
  * container additive sum over [0,T) == 0 (two implementations), T field
    unchanged (0x09E1D16A, T+0x500 == SIZE);
  * checksum1 = byte-sum APP[0,0x40000) & 0xFFFF == 0x3823 and
    checksum2 = byte-sum APP[0x40000,0xE38400) & 0xFFFF == 0x3F9D.
    NOTE on checksum1: stock 0x3828 -> candidate 0x3823 (-5), NOT 0x3829.
    The stage-29 expected-word LSB at APP 0xBA4 (0x77->0x71, -6) lies inside
    checksum1's <0x40000 range, so the net is V1(+1) + stage-word(-6) = -5.
    0x3829 would be the value only if the stage-word change were ignored.
    This script asserts the mathematically correct 0x3823 and prints the
    discrepancy explicitly.
  * all six multiboot stage sums recomputed fresh from the candidate APP
    (table at APP 0xB00, expected words at 0xB94, stage-11 hole
    [0x4C59,0x56D1) included) equal the candidate's expected words;
  * instruction words around V3: 0x40486224 == 0xE5D43009 unchanged,
    0x40486228 == 0xE3530000 (cmp r3,#0), 0x4048622C unchanged from stock.

Prints PASS/FAIL per check and a summary; exits non-zero on any failure.
Usage: .venv/bin/python3 -B scripts/images/t482_verify_unsigned.py
"""
import sys

sys.dont_write_bytecode = True

import hashlib
import struct
from array import array

STOCK_PATH = "firmware/original/2.00/FPUPDATE.DAT"
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
SIZE = 165_795_434
CAND_PATH = "build/images/T-469-v1v3-proving-t482-candidate.dat"
CAND_SHA = "f9d4cedf2ac24e3caeb35cbb5e9cfaffce9ae2543d4ad418f85162e5a2c76ba7"

APP_OFF = 0x08FE3D20
APP_SIZE = 0xE38400
T_EXPECT = 0x09E1D16A

V1_OFF = 0x08FE46C0          # APP 0x9A0, VA 0x400009A0
V3_OFF = 0x09469F48          # APP 0x486228, VA 0x40486228
STAGE29_WORD_OFF = 0x08FE48C4  # APP 0xBA4, VA 0x40000BA4
EXPECTED_WORDS_STOCK = [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757]
EXPECTED_WORDS_CAND = [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9671, 0xB757]
STAGES = (9, 11, 23, 28, 29, 32)

CHECKS = 0
FAILURES = []


def check(label, ok, detail=""):
    global CHECKS
    CHECKS += 1
    status = "PASS" if ok else "FAIL"
    if not ok:
        FAILURES.append(label)
    print(f"{status} [{CHECKS:02d}] {label}" + (f" -- {detail}" if detail else ""))
    return ok


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def container_sum_array(data, end):
    """32-bit LE word sum over [0,end), short last word zero-padded (impl A)."""
    words = array("I", data[:end] + bytes(-end % 4))
    if sys.byteorder == "big":
        words.byteswap()
    return sum(words) & 0xFFFFFFFF


def container_sum_struct(data, end):
    """Same sum via struct unpack in chunks (impl B, independent path)."""
    total = 0
    padded = data[:end] + bytes(-end % 4)
    for base in range(0, len(padded), 1 << 20):
        chunk = padded[base:base + (1 << 20)]
        total = (total + sum(struct.unpack(f"<{len(chunk)//4}I", chunk))) & 0xFFFFFFFF
    return total


def stage_ranges(app):
    """Sector ranges summed per stage, decoded fresh from the APP table."""
    table = struct.unpack_from("<32I", app, 0xB00)
    rows = [table[8 + 4 * k:11 + 4 * k] for k in range(6)]

    # Entry stage 9: six ranges, exactly as decoded in the pinned model:
    #   [0x100, row0[0]) [hole_hi, row0[1]) [t5, hole_lo) [t6, row0[2])
    #   [t2, t3) [t3, APP end)   (all in 0x200-byte sectors)
    # thrMboot stages: consecutive band pairs; stage 11 also sums the hole.
    out = [[(0x100, rows[0][0]), (0x56D1, rows[0][1]), (table[5], 0x4C59),
            (table[6], rows[0][2]), (table[2], table[3]),
            (table[3], APP_SIZE // 0x200)]]
    for k in range(1, 6):
        ranges = list(zip(rows[k - 1], rows[k]))
        if k == 1:
            ranges.append((0x4C59, 0x56D1))
        out.append(ranges)
    return out


def main():
    check("stock SHA-256 pin", sha256_file(STOCK_PATH) == STOCK_SHA, STOCK_SHA)
    check("candidate SHA-256 pin", sha256_file(CAND_PATH) == CAND_SHA, CAND_SHA)

    stock = open(STOCK_PATH, "rb").read()
    cand = open(CAND_PATH, "rb").read()
    check("stock size", len(stock) == SIZE, str(len(stock)))
    check("candidate size", len(cand) == SIZE, str(len(cand)))

    # ---- T field / sum domain -------------------------------------------
    t_stock = u32(stock, 0x10)
    t_cand = u32(cand, 0x10)
    check("T field == 0x09E1D16A (both)", t_stock == T_EXPECT and t_cand == T_EXPECT,
          f"stock={t_stock:#x} cand={t_cand:#x}")
    check("T + 0x500 == SIZE", T_EXPECT + 0x500 == SIZE, f"{T_EXPECT + 0x500} == {SIZE}")
    check("sum domain length field unchanged", t_stock == t_cand)

    # ---- container additive sum (two implementations) --------------------
    sa = container_sum_array(cand, t_cand)
    sb = container_sum_struct(cand, t_cand)
    check("container sum impl A == 0", sa == 0, f"{sa:#010x}")
    check("container sum impl B == 0", sb == 0, f"{sb:#010x}")
    check("container sum impl A == impl B", sa == sb)
    check("stock container sum == 0 (control)", container_sum_array(stock, t_stock) == 0)
    check("correction word 0x1FC cand == 0x03B263CB", u32(cand, 0x1FC) == 0x03B263CB,
          f"{u32(cand, 0x1FC):#010x}")
    check("correction word 0x1FC stock == 0x03B263C0", u32(stock, 0x1FC) == 0x03B263C0,
          f"{u32(stock, 0x1FC):#010x}")

    # ---- checksum1 / checksum2 -------------------------------------------
    def cksums(data):
        app = data[APP_OFF:APP_OFF + APP_SIZE]
        return (sum(app[:0x40000]) & 0xFFFF, sum(app[0x40000:]) & 0xFFFF)

    s_c1, s_c2 = cksums(stock)
    c_c1, c_c2 = cksums(cand)
    check("stock checksum1 == 0x3828", s_c1 == 0x3828, f"{s_c1:#06x}")
    check("stock checksum2 == 0x3FA3", s_c2 == 0x3FA3, f"{s_c2:#06x}")
    check("candidate checksum1 == 0x3823 (correct value; see header note)",
          c_c1 == 0x3823, f"{c_c1:#06x}")
    check("candidate checksum2 == 0x3F9D", c_c2 == 0x3F9D, f"{c_c2:#06x}")
    check("checksum1 delta == +1 (V1) -6 (stage29 LSB) == -5",
          (c_c1 - s_c1) & 0xFFFF == 0xFFFB, f"stock {s_c1:#06x} -> cand {c_c1:#06x}")
    check("checksum2 delta == -6 (V3)",
          (c_c2 - s_c2) & 0xFFFF == 0xFFFA, f"stock {s_c2:#06x} -> cand {c_c2:#06x}")
    print("NOTE checksum1: the task prompt stated candidate 0x3829 (+1 only). "
          "That overlooks the stage-29 word LSB at APP 0xBA4, which lies inside "
          "checksum1's [0,0x40000) range and drops by 6. Correct candidate "
          "value under the stated definition is 0x3823 (this verifier, the "
          "T-469 builder, and flash_gate all compute 0x3823).")

    # ---- six expected stage words ----------------------------------------
    got_stock = list(struct.unpack_from("<6I", stock, APP_OFF + 0xB94))
    got_cand = list(struct.unpack_from("<6I", cand, APP_OFF + 0xB94))
    check("stock six expected words", got_stock == EXPECTED_WORDS_STOCK,
          ", ".join(f"{w:#06x}" for w in got_stock))
    check("candidate six expected words", got_cand == EXPECTED_WORDS_CAND,
          ", ".join(f"{w:#06x}" for w in got_cand))
    for k, stage in enumerate(STAGES):
        check(f"stage {stage} expected word (u32LE @APP+{0xB94 + 4*k:#x})",
              got_cand[k] == EXPECTED_WORDS_CAND[k])

    # ---- recomputed stage sums (fresh decode) -----------------------------
    # Ranges decoded from the STOCK table (a changed table is not trusted).
    ranges = stage_ranges(stock[APP_OFF:APP_OFF + APP_SIZE])
    cand_app = cand[APP_OFF:APP_OFF + APP_SIZE]
    for k, stage in enumerate(STAGES):
        recomputed = sum(sum(cand_app[s * 0x200:e * 0x200]) for s, e in ranges[k]) & 0xFFFF
        check(f"stage {stage} recomputed sum == candidate word",
              recomputed == got_cand[k],
              f"recomputed {recomputed:#06x} vs word {got_cand[k]:#06x}")

    # ---- exact byte diff ---------------------------------------------------
    diffs = [i for i in range(SIZE) if stock[i] != cand[i]]
    allowed_exact = {0x1FC, V1_OFF, STAGE29_WORD_OFF, V3_OFF}
    check("exact differing byte offsets == {0x1FC, 0x08FE46C0, 0x08FE48C4, 0x09469F48}",
          set(diffs) == allowed_exact,
          ", ".join(f"{i:#x}" for i in diffs))
    check("diff count == 4", len(diffs) == 4, str(len(diffs)))
    check("V1 byte 0x36 -> 0x37 at 0x08FE46C0",
          stock[V1_OFF] == 0x36 and cand[V1_OFF] == 0x37,
          f"{stock[V1_OFF]:#04x} -> {cand[V1_OFF]:#04x}")
    check("V3 byte 0x06 -> 0x00 at 0x09469F48",
          stock[V3_OFF] == 0x06 and cand[V3_OFF] == 0x00,
          f"{stock[V3_OFF]:#04x} -> {cand[V3_OFF]:#04x}")
    check("stage29 word LSB 0x77 -> 0x71 at 0x08FE48C4",
          stock[STAGE29_WORD_OFF] == 0x77 and cand[STAGE29_WORD_OFF] == 0x71,
          f"{stock[STAGE29_WORD_OFF]:#04x} -> {cand[STAGE29_WORD_OFF]:#04x}")
    check("stage29 word bytes +1..+3 unchanged (96 00 00)",
          cand[STAGE29_WORD_OFF + 1:STAGE29_WORD_OFF + 4] == bytes([0x96, 0x00, 0x00])
          and stock[STAGE29_WORD_OFF + 1:STAGE29_WORD_OFF + 4] == bytes([0x96, 0x00, 0x00]))
    check("correction word bytes 0x1FD..0x1FF unchanged",
          cand[0x1FD:0x200] == stock[0x1FD:0x200],
          f"stock {stock[0x1FC:0x200].hex()} cand {cand[0x1FC:0x200].hex()}")
    sanctioned_union = set(range(0x1FC, 0x200)) | {V1_OFF, V3_OFF,
                                                   STAGE29_WORD_OFF, STAGE29_WORD_OFF + 1}
    check("all diffs inside sanctioned union (0x1FC word, V1, V3, stage29 +0/+1)",
          set(diffs) <= sanctioned_union)

    # ---- protected regions ---------------------------------------------------
    protected = [
        ("container header [0,0x1FC)", 0x0, 0x1FC),
        ("UPD [0x200,0xA2C00)", 0x200, 0xA2C00),
        ("HDR1 [0xA2C00,0xA3C00)", 0xA2C00, 0xA3C00),
        ("HDR2 [0xA3C00,0xA3D20)", 0xA3C00, 0xA3D20),
        ("HDR3 [0x09E1C120,0x09E1CA70)", 0x09E1C120, 0x09E1CA70),
        ("trailer [T,SIZE) incl. unsigned V slot", T_EXPECT, SIZE),
    ]
    for name, s, e in protected:
        check(f"protected identical: {name}", cand[s:e] == stock[s:e], f"[{s:#x},{e:#x})")
    check("trailer header [T+0x100,T+0x500) identical (signed-data tail)",
          cand[T_EXPECT + 0x100:T_EXPECT + 0x500] == stock[T_EXPECT + 0x100:T_EXPECT + 0x500])
    print(f"INFO trailer header first 32 bytes at [T+0x100,+0x120): "
          f"{cand[T_EXPECT + 0x100:T_EXPECT + 0x120].hex()}")

    # ---- .bss ------------------------------------------------------------------
    bss_off = APP_OFF + 0xE37C00
    bss_stock = stock[bss_off:APP_OFF + 0xE38400]
    bss_cand = cand[bss_off:APP_OFF + 0xE38400]
    check("APP .bss [0xE37C00,0xE38400) byte-identical to stock", bss_cand == bss_stock,
          f"{len(bss_stock)} bytes")
    stock_bss_zero = all(b == 0 for b in bss_stock)
    nz = sum(1 for b in bss_stock if b != 0)
    print(f"INFO stock .bss file bytes all-zero: {stock_bss_zero} "
          f"(nonzero bytes in stock file: {nz}/2048; region is zeroed at boot, "
          f"so file identity -- not file zeroness -- is the correct invariant)")

    # ---- V3 neighbourhood instructions -----------------------------------------
    def word(data, va):
        return u32(data, APP_OFF + (va - 0x40000000))

    check("VA 0x40486228 stock word == 0xE3530006 (cmp r3,#6)",
          word(stock, 0x40486228) == 0xE3530006, f"{word(stock, 0x40486228):#010x}")
    check("VA 0x40486228 candidate word == 0xE3530000 (cmp r3,#0)",
          word(cand, 0x40486228) == 0xE3530000, f"{word(cand, 0x40486228):#010x}")
    check("VA 0x40486224 unchanged == 0xE5D43009 (ldrb r3,[r4,#9])",
          word(stock, 0x40486224) == 0xE5D43009 and word(cand, 0x40486224) == 0xE5D43009,
          f"stock {word(stock, 0x40486224):#010x} cand {word(cand, 0x40486224):#010x}")
    check("VA 0x4048622C unchanged from stock (bls)",
          word(cand, 0x4048622C) == word(stock, 0x4048622C),
          f"stock {word(stock, 0x4048622C):#010x} cand {word(cand, 0x4048622C):#010x} "
          f"(target = PC+8+(imm24<<2) = {0x4048622C + 8 + ((word(stock, 0x4048622C) & 0xFFFFFF) << 2):#x})")

    print(f"\nSUMMARY: {CHECKS - len(FAILURES)}/{CHECKS} checks passed; "
          f"failures: {FAILURES if FAILURES else 'none'}")
    print("VERDICT: " + ("PASS" if not FAILURES else "FAIL"))
    return 0 if not FAILURES else 1


if __name__ == "__main__":
    sys.exit(main())
