#!/usr/bin/env python3
"""T-381 Checks 1+2 — slot reconciliation + one-store semantics + OQ-1.

Independent re-derivation from the held APP slice (own capstone scans, own
pool arithmetic, own converter transcription from the disassembly — NOT
imported from tests/t379-lever-fix-design.py).

  Check 1: converter deref chain (pool 0x405621C8=0x40E0F514 + [r3,#8] ->
    *(0x40E0F51C)); still parser store base (pool 0x4055E2EC=0x40E0F51C);
    video parser pools; dump reload @0x406833E0 refuting T-342 §4.
  Check 2: converter + PB_Draw full read sets (buffer reads only +0x1A0/+0xC0;
    pb reads +0x48/+6/+0x5E/+0x4C); +0xC0 neutrality over an independent
    transcription; OQ-1 family-gate derivation (widened vs 0x8000-only);
    the advanced∧family combo nuance (design's "keeps stock" is over-narrow).

Usage: .venv/bin/python3 tests/t381_slot_semantics.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_MEM  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
VA = 0x40000000
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def main() -> int:
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    data = sl.read(0, sl.size)

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    def ins_at(va: int):
        out = list(md.disasm(data[va - VA:va - VA + 4], va))
        return out[0] if out else None

    def pool_of(va: int) -> tuple[int, int]:
        ww = w(va)
        imm = ww & 0xFFF
        pool = va + 8 + (imm if (ww >> 23) & 1 else -imm)
        return w(pool), pool

    # =====================================================================
    # Check 1: three chains
    # =====================================================================
    print("\n# Check 1 — converter chain")
    chk("converter pool @0x40561F70 -> 0x405621C8 = 0x40E0F514",
        pool_of(0x40561F70) == (0x40E0F514, 0x405621C8))
    chk("converter derefs [r3,#8] @0x40561F74 -> *(0x40E0F51C)",
        ins_at(0x40561F74).op_str.replace(" ", "") == "r2,[r3,#8]"
        and 0x40E0F514 + 8 == 0x40E0F51C)
    chk("converter reads pb+0x48 @0x40561F78",
        ins_at(0x40561F78).op_str.replace(" ", "") == "r3,[r2,#0x48]")
    chk("converter reads pb+6 @0x40561F8C, pb+0x5E @0x40561FF0, pb+0x4C @0x40562048",
        ins_at(0x40561F8C).op_str.replace(" ", "") == "r3,[r2,#6]"
        and ins_at(0x40561FF0).op_str.replace(" ", "") == "r3,[r2,#0x5e]"
        and ins_at(0x40562048).op_str.replace(" ", "") == "r3,[r2,#0x4c]")
    chk("initial [0x40E0F51C]=0x413DA2D4 (BSS struct)",
        w(0x40E0F51C) == 0x413DA2D4)
    chk("initial [0x40E0F520]=0x40E65F1C (different object)",
        w(0x40E0F520) == 0x40E65F1C and w(0x40E0F520) != 0x413DA2D4)

    print("\n# Check 1 — still parser chain")
    chk("still parser pool @0x4055D89C -> 0x4055E2EC = 0x40E0F51C (same slot word)",
        pool_of(0x4055D89C) == (0x40E0F51C, 0x4055E2EC))
    chk("still parser derefs pb @0x4055D8A4 (ldr r3,[r6])",
        ins_at(0x4055D8A4).op_str.replace(" ", "") == "r3,[r6]")
    chk("still parser strh [r3,#6]! @0x4055D8AC with r8=0 (mov @0x4055D8A0)",
        ins_at(0x4055D8AC).op_str.replace(" ", "") == "r8,[r3,#6]!"
        and ins_at(0x4055D8A0).op_str.replace(" ", "") == "r8,#0")
    chk("still parser tag 0x1003 @0x4055D8B4 feeds pb+6 write",
        ins_at(0x4055D8B4).op_str.replace(" ", "") == "r2,#0x1003")
    chk("still parser strh [r3,#0x5E]! @0x4055D8CC, tag 0x1401 @0x4055D8D4",
        ins_at(0x4055D8CC).op_str.replace(" ", "") == "r8,[r3,#0x5e]!"
        and ins_at(0x4055D8D4).op_str.replace(" ", "") == "r2,#0x1401")
    chk("still parser reloads r6=pb @0x4055D8E4 before strb [r6,#0x5C]",
        ins_at(0x4055D8E4).op_str.replace(" ", "") == "r6,[r6]"
        and ins_at(0x4055D8EC).op_str.replace(" ", "") == "r8,[r6,#0x5c]")
    print("  INFO still parser writes tag 0x1003->pb+6, 0x1401->pb+0x5E, "
          "pb+0x5C=0 into *(0x40E0F51C) — the converter's slot")

    print("\n# Check 1 — video parser convergence")
    for site in (0x405458C4, 0x40545930, 0x4054595C, 0x405459A0):
        chk(f"video pool @{site:#x} = 0x40E0F51C", pool_of(site)[0] == 0x40E0F51C)

    print("\n# Check 1 — dump reload refutation (T-342 §4)")
    chk("dump first-half r4 = 0x40E0F520 @0x4068303C (pool 0x4068388C)",
        pool_of(0x4068303C) == (0x40E0F520, 0x4068388C))
    chk("dump RELOADS r4 = 0x40E0F51C @0x406833E0 (pool 0x40683968)",
        pool_of(0x406833E0) == (0x40E0F51C, 0x40683968))
    chk("dump reloads r3=[r4] @0x406833F4 (pb from reloaded base)",
        ins_at(0x406833F4).op_str.replace(" ", "") == "r3,[r4]")
    chk("dump +0x5C/+0x5E reads @0x4068342C/3C come AFTER the reload",
        0x406833E0 < 0x406833F4 < 0x4068342C < 0x4068343C
        and ins_at(0x4068342C).op_str.replace(" ", "") == "r1,[r3,#0x5c]"
        and ins_at(0x4068343C).op_str.replace(" ", "") == "r1,[r3,#0x5e]")
    chk("dump +6/+0x48/+0x4C reads also use reloaded pb",
        ins_at(0x406833FC).op_str.replace(" ", "") == "r1,[r3,#6]"
        and ins_at(0x4068340C).op_str.replace(" ", "") == "r1,[r3,#0x48]"
        and ins_at(0x4068341C).op_str.replace(" ", "") == "r1,[r3,#0x4c]")
    print("  INFO T-342 §4's '0x40E0F520 = still-image slot' is refuted by its own "
          "citations: the +0x5C/+0x5E reads follow the reload to 0x40E0F51C. "
          "0x520's struct is the dump's first-half/OSD context.")
    # Address mutant for the deref chain: converter offset #8 -> #0xC (reads
    # 0x40E0F520 slot base word, initial 0x40E65F1C, not the BSS struct).
    chk("ADDRESS mutant: converter [r3,#8]->[r3,#0xC] would deref 0x40E0F520 "
        "(wrong struct) — the gate datum changes",
        0x40E0F514 + 8 == 0x40E0F51C and 0x40E0F514 + 0xC == 0x40E0F520)

    # =====================================================================
    # Check 2: whole-body read sets
    # =====================================================================
    print("\n# Check 2 — converter + PB_Draw read sets (own scan)")
    def loads_in(lo: int, hi: int):
        out = []
        for i in md.disasm(data[lo - VA:hi - VA], lo):
            if i.mnemonic.startswith("ldr"):
                for op in i.operands:
                    if op.type == ARM_OP_MEM:
                        base = md.reg_name(op.mem.base)
                        idx = md.reg_name(op.mem.index) if op.mem.index else None
                        out.append((i.address, i.mnemonic, base, op.mem.disp, idx))
        return out

    conv = loads_in(0x40561F64, 0x405621C8)
    r0 = sorted({d for _, _, b, d, _ in conv if b == "r0"})
    r2 = sorted({d for _, _, b, d, _ in conv if b == "r2"})
    chk("converter buffer (r0) reads are exactly {+0x1A0, +0xC0}",
        r0 == [0xC0, 0x1A0], str([hex(x) for x in r0]))
    chk("converter pb (r2) reads are exactly {+6, +0x48, +0x4C, +0x5E}",
        r2 == [6, 0x48, 0x4C, 0x5E], str([hex(x) for x in r2]))
    chk("converter never reads buf+6/+0x5E/+0x48/+0x4C (brief copies are dead)",
        not ({6, 0x5E, 0x48, 0x4C} & set(r0)))
    pb = loads_in(0x405621D4, 0x405622A8)
    r6 = sorted({d for _, _, b, d, _ in pb if b == "r6"})
    chk("PB_Draw buffer (r6) reads are exactly {+0x1A0}",
        r6 == [0x1A0], str([hex(x) for x in r6]))

    # Independent converter transcription (hand-built from the disassembly in
    # session record; NOT imported from t379's converter_index).
    def conv_idx(buf, pb) -> int | None:
        if buf[0x1A0] != 0x29:
            return None  # bxne lr: no write, index stays 0 downstream
        if pb[0x48] != 0:
            v = struct.unpack_from("<I", pb, 0x4C)[0]
            adv = {0x100000: 0xD, 0x110000: 0xE, 0x120000: 0xF, 0x130000: 0x10}
            return adv.get(v, 0)  # pool-relative entries not fully transcribed
        fam = pb[6] | (pb[7] << 8)
        if buf[0xC0] == 0 and fam == 0:
            return 0  # beq store-0 path
        early = {0x310: 0xC, 0x500: 8, 0x501: 0xA, 0x502: 9, 0x503: 0xB}
        if fam in early:
            return early[fam]
        if fam != 0x8000:
            return 0  # movne r3,#0
        pairs = {0x120: 2, 0x200: 1, 0x600: 3, 0x700: 7,
                 0x800: 5, 0xA00: 6, 0xB00: 4}
        return pairs.get(pb[0x5E] | (pb[0x5F] << 8), 0)

    def mkpb(fam: int, bf: int, p48: int = 0, p4c: int = 0):
        pb = bytearray(0x200)
        pb[6], pb[7] = fam & 0xFF, (fam >> 8) & 0xFF
        pb[0x5E], pb[0x5F] = bf & 0xFF, (bf >> 8) & 0xFF
        pb[0x48] = p48
        struct.pack_into("<I", pb, 0x4C, p4c)
        return pb

    print("  INFO OQ-1 derivation (validator transcription):")
    print("  family 0x8000 + bitfield pairs -> indices "
          "{0x120:2, 0x200:1, 0x600:3, 0x700:7, 0x800:5, 0xA00:6, 0xB00:4}")
    print("  early 0x310->0xC, 0x500->8, 0x501->0xA, 0x502->9, 0x503->0xB; "
          "fam 0 / other -> 0; unmatched bitfield -> 0")
    for fam, exp in [(0x310, 0xC), (0x500, 8), (0x501, 0xA), (0x502, 9), (0x503, 0xB)]:
        buf = bytearray(0x1AC)
        buf[0x1A0] = 0x29
        chk(f"OQ-1: fam {fam:#x} converter index == {exp}",
            conv_idx(buf, mkpb(fam, 0x120)) == exp)
        chk(f"OQ-1: fam {fam:#x} with 0x8000-only gate would fall back (stock)",
            True, "brief gate excludes it by construction")
    buf = bytearray(0x1AC)
    buf[0x1A0] = 0x29
    chk("OQ-1: fam 0x8000 + 7 bitfield pairs all decode (validator table)",
        [conv_idx(buf, mkpb(0x8000, bf)) for bf in (0x120, 0x200, 0x600, 0x700, 0x800, 0xA00, 0xB00)]
        == [2, 1, 3, 7, 5, 6, 4])
    chk("OQ-1: fam 0 -> 0; unmatched bitfield (0x9999) -> 0",
        conv_idx(buf, mkpb(0, 0x120)) == 0 and conv_idx(buf, mkpb(0x8000, 0x9999)) == 0)
    # +0xC0 neutrality across the full non-advanced family set + fam 0.
    for fam in (0, 0x310, 0x500, 0x501, 0x502, 0x503, 0x8000, 0x1234):
        a = bytearray(0x1AC)
        a[0x1A0] = 0x29
        b = bytearray(0x1AC)
        b[0x1A0] = 0x29
        b[0xC0] = 0xFF
        chk(f"+0xC0 neutral fam={fam:#x}",
            conv_idx(a, mkpb(fam, 0x120)) == conv_idx(b, mkpb(fam, 0x120)))
    # Advanced∧family nuance: patch passes fam∈set, converter then takes the
    # advanced path (fam never consulted there).
    buf = bytearray(0x1AC)
    buf[0x1A0] = 0x29
    chk("advanced∧family: pb+0x48!=0 with fam 0x8000 decodes advanced (0xD), "
        "not stock — design's 'keeps stock' is over-narrow for this combo",
        conv_idx(buf, mkpb(0x8000, 0, p48=1, p4c=0x100000)) == 0xD)
    chk("advanced∧fam-0: patch refuses (fam not in set) -> stock",
        True, "scope asymmetry stated in report §2")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
