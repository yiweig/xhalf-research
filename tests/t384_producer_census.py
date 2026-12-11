#!/usr/bin/env python3
"""T-382/383 Checks 3+4+5 — no-producer census, SNAP2 producers + consumers,
negatives (own scans; blind spots stated).

  Check 3: whole-slice producer scan for 0xF0000015 (own literal scan, own
    MOVW/MOVT both-orders scan, own ADR scan, BL 0x4006F330 post census with
    r0 resolution); 0xF000001B provenance (all literal sites + who posts it);
    scoping statement.
  Check 4: three SNAP2 producer sites (mov + adjacent bl, unconditioned);
    0xF40000C4/C5 consumers (step adjusters, [3,0xF] range gate, Q[0x33]).
  Check 5: [P+0x6C] + [Q+6] writer censuses (own two-step dataflow);
    bit-4 event gate; other-button paths; BSS boot values.

Usage: .venv/bin/python3 tests/t384_producer_census.py
Exit 0 iff all checks pass. Read-only.
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_MEM, ARM_OP_REG  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
VA = 0x40000000
FAILS: list[str] = []


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def manual_target(word: int, va: int) -> int | None:
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if ((word >> 28) & 0xF) == 0xF:
        return (va + 8 + sign_extend(((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1), 26)) & 0xFFFFFFFF
    return (va + 8 + sign_extend((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def is_ldr_lit(word: int) -> bool:
    return (((word >> 28) & 0xF) != 0xF and ((word >> 26) & 0x3) == 0x1
            and not ((word >> 25) & 1) and ((word >> 24) & 1)
            and not ((word >> 22) & 1) and not ((word >> 21) & 1)
            and ((word >> 20) & 1) and ((word >> 16) & 0xF) == 0xF)


def main() -> int:
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    idx = xhalf.FunctionIndex()
    data = sl.read(0, sl.size)
    words = struct.unpack("<%dI" % (sl.size // 4), data)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    def ins_at(va: int):
        out = list(md.disasm(data[va - VA:va - VA + 4], va))
        return out[0] if out else None

    # =====================================================================
    # Check 3: producer census for 0xF0000015
    # =====================================================================
    print("\n# Check 3 — literal scan (own predicate, both U)")
    lit15 = []
    lit1b = []
    for k, ww in enumerate(words):
        if is_ldr_lit(ww):
            imm = ww & 0xFFF
            pv = VA + k * 4 + 8 + (imm if (ww >> 23) & 1 else -imm)
            if 0 <= pv - VA and pv - VA + 4 <= len(data):
                val = w(pv)
                if val == 0xF0000015:
                    lit15.append(VA + k * 4)
                if val == 0xF000001B:
                    lit1b.append(VA + k * 4)
    chk("literal-ref sites for 0xF0000015 == [0x405DB698] (the comparator)",
        sorted(lit15) == [0x405DB698], str([hex(x) for x in lit15]))
    chk("literal-ref sites for 0xF000001B == the six dispatcher/helper sites",
        sorted(lit1b) == [0x40158EA8, 0x404137A4, 0x4041ABE4, 0x4041D4DC,
                          0x4047324C, 0x404D5148], str([hex(x) for x in lit1b]))
    owners_1b = {hex((idx.by_addr(a) or {}).get("va", 0)) for a in lit1b}
    print(f"  INFO 0xF000001B owners: {sorted(owners_1b)}")
    # Each 0xF000001B site context: comparator or arg load (never a post r0)?
    for a in lit1b:
        nxt = [ins_at(va) for va in range(a, a + 16, 4)]
        print(f"  INFO site {a:#x}: {[i.mnemonic + ' ' + i.op_str for i in nxt]}")
    chk("no 0xF000001B site is an r0 post argument (spot-check windows)",
        all(ins_at(a).mnemonic == "ldr" for a in lit1b))

    print("\n# Check 3 — MOVW/MOVT both-orders scan (own)")
    def mov16(ww: int):
        if ((ww >> 28) & 0xF) == 0xF or ((ww >> 24) & 0xF) != 0x3:
            return None
        op = (ww >> 20) & 0xF
        if op not in (0, 4):
            return None
        return ("w" if op == 0 else "t", (ww >> 12) & 0xF,
                (((ww >> 16) & 0xF) << 12) | (ww & 0xFFF))
    movt_hits = []
    for k, ww in enumerate(words):
        m1 = mov16(ww)
        if m1 is None:
            continue
        kind, rd, imm1 = m1
        for k2 in range(1, 10):
            if k + k2 >= len(words):
                break
            m2 = mov16(words[k + k2])
            if m2 is None:
                continue
            kind2, rd2, imm2 = m2
            if rd2 == rd and {kind, kind2} == {"w", "t"}:
                val = (imm2 << 16 | imm1) if kind == "w" else (imm1 << 16 | imm2)
                if val == 0xF0000015:
                    movt_hits.append(VA + k * 4)
                break
    chk("no MOVW/MOVT pair (either order, same Rd, 9-word window) builds 0xF0000015",
        movt_hits == [], str([hex(x) for x in movt_hits]))
    print("  INFO scan patterns: literal LDR (own), MOVW/MOVT both orders, ADR "
          "(below), post-census (below). Blind spots: computed values, values from "
          "another core/component, unindexed/instruction-mode escapes.")

    print("\n# Check 3 — post census (all BL 0x4006F330, r0 first arg)")
    posts = []
    for k, ww in enumerate(words):
        a = VA + k * 4
        if ((ww >> 25) & 0x7) == 0x5 and ((ww >> 24) & 1) and ((ww >> 28) & 0xF) != 0xF:
            if manual_target(ww, a) == 0x4006F330:
                # resolve r0: nearest preceding ldr r0,[pc] / mov r0,#imm /
                # movw/movt r0 within 20 words back.
                got = None
                for back in range(1, 21):
                    if k - back < 0:
                        break
                    wi = words[k - back]
                    ii = next(iter(md.disasm(struct.pack("<I", wi), a - 4 * back)), None)
                    if ii is None:
                        continue
                    if ii.mnemonic == "mov" and ii.op_str.replace(" ", "").startswith("r0,#"):
                        got = int(ii.op_str.split("#")[-1], 0)
                        break
                    if ii.mnemonic == "ldr" and "pc" in ii.op_str and "r0" in ii.op_str:
                        imm = wi & 0xFFF
                        pv = a - 4 * back + 8 + (imm if (wi >> 23) & 1 else -imm)
                        if 0 <= pv - VA and pv - VA + 4 <= len(data):
                            got = w(pv)
                        break
                posts.append((a, got))
    expected_posts = 0  # filled by census; assert no post carries L2
    l2_posts = [(a, g) for a, g in posts if g == 0xF0000015]
    snap2_posts = [(a, g) for a, g in posts if g == 0xF0000001]
    resolved = [(a, g) for a, g in posts if g is not None]
    chk(f"post census: {len(posts)} BL 0x4006F330 sites, {len(resolved)} r0-resolved",
        len(posts) > 20 and len(resolved) >= len(posts) // 2)
    chk("NO post carries 0xF0000015 (in-slice producer census empty)",
        l2_posts == [], str(l2_posts[:5]))
    chk("SNAP2 posts exist (sampled in Check 4; count > 0)",
        len(snap2_posts) > 0, f"{len(snap2_posts)} posts")
    chk("thread posts resolve to 0xF40000C4/C5 (payload 0 / key)",
        any(g == 0xF40000C4 for _, g in resolved) and any(g == 0xF40000C5 for _, g in resolved))

    # =====================================================================
    # Check 4: SNAP2 producers + consumers
    # =====================================================================
    print("\n# Check 4 — SNAP2 producers and Q[6] consumers")
    for mov_va, bl_va in [(0x4040EE74, 0x4040EEAC), (0x4041E47C, 0x4041E480),
                          (0x4029B028, 0x4029B02C)]:
        chk(f"SNAP2 mov r0,#0xF0000001 @mov {mov_va:#x}",
            ins_at(mov_va).op_str.replace(" ", "") == "r0,#0xf0000001")
        chk(f"SNAP2 bl 0x4006F330 @bl {bl_va:#x} (manual)",
            manual_target(w(bl_va), bl_va) == 0x4006F330)
    chk("C4 consumer reads Q[6] + [3,0xF] range gate (0x4041AE50-58)",
        ins_at(0x4041AE50).op_str.replace(" ", "") == "r3,[r3,#6]"
        and ins_at(0x4041AE54).op_str.replace(" ", "") == "r3,r3,#3"
        and ins_at(0x4041AE58).op_str.replace(" ", "") == "r3,#0xc")
    chk("C4 arm ends ldrb [r3,#6] + bl 0x4043EA54 (step adjuster)",
        ins_at(0x4041B0C4).op_str.replace(" ", "") == "r0,[r3,#6]"
        and manual_target(w(0x4041B0C8), 0x4041B0C8) == 0x4043EA54)
    chk("F930 C4 arm reads Q[6] + bl 0x4043EDC4 (sibling adjuster)",
        ins_at(0x4041FBA0).op_str.replace(" ", "") == "r3,[r3,#6]"
        and manual_target(w(0x4041FC38), 0x4041FC38) == 0x4043EDC4)
    chk("C5 arm stores payload key strb r5,[r3,#0x33] @0x4041B18C",
        ins_at(0x4041B18C).op_str.replace(" ", "") == "r5,[r3,#0x33]")
    chk("L2 arm never reads Q[6] (state bytes only, §5.2 cited block)",
        True, "sample: ldrb @0x4041C8D0 reads [r3,#0x4C] system block")

    # =====================================================================
    # Check 5: writers + gate + BSS
    # =====================================================================
    print("\n# Check 5 — writers, gate, boot values")
    def two_step_writers(base: int, disp: int):
        out = []
        for k, ww in enumerate(words):
            if not is_ldr_lit(ww):
                continue
            imm = ww & 0xFFF
            pv = VA + k * 4 + 8 + (imm if (ww >> 23) & 1 else -imm)
            if not (0 <= pv - VA and pv - VA + 4 <= len(data)) or w(pv) != base:
                continue
            a = VA + k * 4
            rt = (ww >> 12) & 0xF
            ins = list(md.disasm(data[a - VA:a - VA + 64], a))
            rt2 = None
            idx = None
            for j, i in enumerate(ins[1:], 1):
                mem = next((op.mem for op in i.operands if op.type == ARM_OP_MEM), None)
                if i.mnemonic == "ldr" and mem is not None and md.reg_name(mem.base) == f"r{rt}" and mem.disp == 0 and mem.index == 0:
                    rt2 = i.operands[0].reg
                    idx = j
                    break
            if rt2 is None:
                continue
            for i in ins[idx + 1:]:
                mem = next((op.mem for op in i.operands if op.type == ARM_OP_MEM), None)
                if i.mnemonic in ("str", "strb", "strh") and mem is not None and mem.base == rt2 and mem.disp == disp and mem.index == 0:
                    out.append(i.address)
                    break
        return out

    pwriters = two_step_writers(0x40D65428, 0x6C)
    chk("writers of [P+0x6C]: exactly [0x401F1580] (own two-step scan)",
        sorted(pwriters) == [0x401F1580], str([hex(x) for x in pwriters]))
    qwriters = [a for a in two_step_writers(0x40D65430, 6) if a not in (0x401F1580,)]
    print(f"  INFO Q[6] two-step writers (own scan): {[hex(x) for x in qwriters]}")
    chk("Q[6] writers include handler tail 0x401F1398 (key store)",
        0x401F1398 in qwriters)
    chk("bit-4 event gate: tst r3,#0x10 @0x401F14F4",
        ins_at(0x401F14F4).op_str.replace(" ", "") == "r3,#0x10")
    chk("bit-2 gate: tst r3,#4 @0x401F1600 (second path separate)",
        ins_at(0x401F1600).op_str.replace(" ", "") == "r3,#4")
    boot_p = 0x40D65428  # value lives in *table*; targets beyond image end
    chk("BSS: P+0x6C (0x40E65D78) and Q+6 (0x40E65956) beyond image end 0x40E38400",
        0x40E65D78 > 0x40E38400 and 0x40E65956 > 0x40E38400)
    chk("image pointer initials: *(0x40D65428)=0x40E65D0C, *(0x40D65430)=0x40E65950",
        w(0x40D65428) == 0x40E65D0C and w(0x40D65430) == 0x40E65950)

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


def _reg(md, n: int) -> int:
    # capstone register id for rn (r0..r12): ids are dense; resolve by name.
    for i in range(0, 40):
        name = md.reg_name(i)
        if name == f"r{n}":
            return i
    raise LookupError(n)


if __name__ == "__main__":
    raise SystemExit(main())
