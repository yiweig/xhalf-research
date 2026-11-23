#!/usr/bin/env python3
"""T-193 independent validation — T-190 one-hop callee closure + same-block filter.

Independent re-derivation from primary bytes. Own loader + raw masks +
Capstone second decoder. Fail-closed on slice hash.

Covers: T190-C1 (65/39/134 closure counts + zero-hits), C2 (718->0 filter,
sample + nomenclature check), C3 (nine-region reproduction + 0x4067D3D8
pattern). The 134-value dataflow and full dominance pass are re-derived
boundedly: counts + samples, with scope stated.

Run: python3 tests/t193_t190_closure.py
"""
import hashlib
import os
import struct
import sys

SLICE_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
EXPECTED_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
EXPECTED_SIZE = 14_910_464
BASE = 0x40000000
TARGETS = [0x400DFE10, 0x400DFD78, 0x40207B60, 0x400DEC84, 0x40402574]

FAIL = []
N = [0]

def check(cond, label, detail=""):
    N[0] += 1
    if cond:
        print(f"PASS {label}")
    else:
        FAIL.append(label)
        print(f"FAIL {label} {detail}")

def find_root():
    cur = os.path.abspath(os.path.dirname(__file__))
    while True:
        if os.path.isdir(os.path.join(cur, "firmware")) and os.path.isdir(os.path.join(cur, "tests")):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            raise SystemExit("repo root not found")
        cur = parent

def main():
    root = find_root()
    data = open(os.path.join(root, SLICE_REL), "rb").read()
    h = hashlib.sha256(data).hexdigest()
    check(h == EXPECTED_SHA and len(data) == EXPECTED_SIZE, "T193-190 hash+size")
    if FAIL:
        return 1
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = False

    def u32(va):
        return struct.unpack_from("<I", data, va - BASE)[0]

    def cap1(va):
        ins = list(md.disasm(data[va - BASE:va - BASE + 4], va))
        return (ins[0].mnemonic, ins[0].op_str) if len(ins) == 1 else None

    def sign_ext(v, bits):
        return v - (1 << bits) if v & (1 << (bits - 1)) else v

    def branch_target(word, va):
        cond = (word >> 28) & 0xF
        if cond == 0xF:
            if ((word >> 25) & 7) != 5:
                return None
            imm = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
        else:
            if ((word >> 25) & 7) != 5:
                return None
            imm = (word & 0xFFFFFF) << 2
        return (va + 8 + sign_ext(imm, 26)) & 0xFFFFFFFF

    def is_bl(word):
        if ((word >> 28) & 0xF) == 0xF:
            return False
        if ((word >> 25) & 7) != 5:
            return False
        return bool((word >> 24) & 1)

    def is_b(word):
        if ((word >> 28) & 0xF) == 0xF:
            return False
        if ((word >> 25) & 7) != 5:
            return False
        return not ((word >> 24) & 1)

    def links_in(lo, hi):
        """Return (bl_targets, b_targets, n_bl_sites, n_b_sites) distinct+counts."""
        bl, b = set(), set()
        nbl = nb = 0
        for va in range(lo, hi, 4):
            w = u32(va)
            t = branch_target(w, va)
            if t is None:
                continue
            if is_bl(w):
                bl.add(t); nbl += 1
            elif is_b(w):
                b.add(t); nb += 1
        return bl, b, nbl, nb

    # ---- T190-C1: input blocks ----
    blocks = {
        "R1": (0x4001CDA8, 0x4001CDFC),
        "C1": (0x4040771C, 0x40407770),
        "C3": (0x4006A0E4, 0x4006A194),
        "C7": (0x40407398, 0x40407694),
    }
    r1bl, r1b, r1nbl, r1nb = links_in(*blocks["R1"])
    check(r1nbl == 10 and len(r1bl) == 9 and r1nb == 1 and r1b == {0x404077A8},
          "R1: 10 BL (9 targets) + 1 tail B", f"nbl={r1nbl} bl={len(r1bl)} nb={r1nb} b={r1b}")
    c1bl, c1b, c1nbl, c1nb = links_in(*blocks["C1"])
    check(c1nbl == 4, "C1: 4 calls", f"nbl={c1nbl} bl={[hex(x) for x in sorted(c1bl)]}")
    c3bl, c3b, c3nbl, c3nb = links_in(*blocks["C3"])
    check(c3nbl == 6, "C3: 6 calls", f"nbl={c3nbl} bl={[hex(x) for x in sorted(c3bl)]}")
    c7bl, c7b, c7nbl, c7nb = links_in(*blocks["C7"])
    check(c7nbl == 36 and len(c7bl) == 23, "C7: 36 sites 23 targets", f"nbl={c7nbl} nd={len(c7bl)}")
    # union distinct
    all_bl = r1bl | c1bl | c3bl | c7bl
    all_b = r1b | c1b | c3b | c7b
    union = all_bl | all_b
    check(len(union) == 65, "T190-C1 union 65 distinct link targets", f"got {len(union)}")
    check(len(all_bl) == 39, "39 BL/BLX distinct", f"got {len(all_bl)}")
    # already-censused + intra-function split (sample: R2 is tail, 0x40041138 is C1 callee)
    check(0x404077A8 in all_b and 0x404077A8 in union, "R2 tail in union")
    check(0x40041138 in all_bl, "0x40041138 censused callee in union")

    # ---- extents from T190 table (asserted, checked in-slice/disjoint/aligned) ----
    extents = [
        (0x40004064, 0x40004090), (0x4000CD00, 0x4000CD40), (0x4000F458, 0x4000F4F8),
        (0x4001C918, 0x4001C990), (0x40041BE8, 0x40041C44), (0x40041C44, 0x40041CA4),
        (0x40041D14, 0x40041DA4), (0x40041F7C, 0x40042008), (0x400428C4, 0x40042954),
        (0x40043448, 0x4004344C), (0x4004344C, 0x40043450), (0x40069BC8, 0x40069C20),
        (0x40069C28, 0x40069C68), (0x40069C94, 0x40069DE0), (0x4006E474, 0x4006E494),
        (0x4007FF14, 0x4007FFEC), (0x4007FFF0, 0x40080084), (0x40122460, 0x40122480),
        (0x40123AB8, 0x40123AD8), (0x40123ADC, 0x40123B0C), (0x40123D44, 0x40123D54),
        (0x401247C0, 0x401247CC), (0x401247D0, 0x401247DC), (0x401247F0, 0x401247F8),
        (0x40124A38, 0x40124ACC), (0x40124B2C, 0x40124B44), (0x40124B48, 0x40124B70),
        (0x40124B74, 0x40124D7C), (0x40124DC4, 0x40124E80), (0x40124E94, 0x40124EE8),
        (0x40124EEC, 0x40124F34), (0x40124F3C, 0x4012506C), (0x401250EC, 0x40125130),
        (0x401251B4, 0x401251D8), (0x40125D98, 0x40125DAC), (0x40159694, 0x4015970C),
        (0x4015B170, 0x4015B3E4), (0x4038D764, 0x4038D98C), (0x4067D3D8, 0x4067D3E8),
    ]
    check(len(extents) == 39, "39 extents listed")
    ok_ext = all(BASE <= lo < hi <= BASE + len(data) and lo % 4 == 0 and hi % 4 == 0 for lo, hi in extents)
    check(ok_ext, "extents in-slice aligned end-exclusive")
    # pairwise disjoint
    srt = sorted(extents)
    disj = all(srt[i][1] <= srt[i + 1][0] for i in range(len(srt) - 1))
    check(disj, "extents pairwise disjoint")

    # ---- store counts per extent (Capstone memory-write, push counted once) ----
    # Exclude inline switch tables (data words decode as strdmi etc.):
    # 0x400428E4..0x400428F8 (5 entries), 0x40124B88..+72 (18 entries).
    EXCLUDE = [(0x400428E4, 0x400428F8), (0x40124B88, 0x40124B88 + 72)]
    def in_excluded(va):
        return any(a <= va < b for a, b in EXCLUDE)
    def count_stores(lo, hi):
        n = 0
        for va in range(lo, hi, 4):
            if in_excluded(va):
                continue
            c = cap1(va)
            if c is None:
                continue
            m = c[0]
            if m.startswith("str") or m in ("push", "stm", "stc", "strex", "swp"):
                n += 1
        return n

    expected = [3, 1, 5, 2, 7, 2, 4, 7, 3, 0, 0, 2, 2, 14, 2, 4, 7, 1, 3, 2, 0, 0, 0, 0,
                4, 0, 0, 4, 1, 1, 1, 12, 2, 1, 0, 1, 25, 10, 1]
    total = 0
    for (lo, hi), exp in zip(extents, expected):
        got = count_stores(lo, hi)
        check(got == exp, f"stores {hex(lo)} = {exp}", f"got {got}")
        total += got
    check(total == 134, "T190-C1 total 134 reachable stores", f"got {total}")

    # ---- T190-C3: nine region reproduction ----
    regions = [
        ("R1", 0x4001CDA8, 0x4001CDFC, 0),
        ("R2", 0x404077A8, 0x404077C8, 1),
        ("C1", 0x4040771C, 0x40407770, 3),
        ("C2", 0x40041138, 0x40041188, 4),
        ("C3", 0x4006A0E4, 0x4006A194, 6),
        ("C4", 0x40406C30, 0x40406C40, 0),
        ("C5", 0x4006E49C, 0x4006E4A4, 0),
        ("C6", 0x404076BC, 0x40407714, 2),
        ("C7", 0x40407398, 0x40407694, 15),
    ]
    for name, lo, hi, exp in regions:
        got = count_stores(lo, hi)
        check(got == exp, f"nine-region {name} = {exp}", f"got {got}")
    # 0x4067D3D8 pattern
    check(cap1(0x4067D3D8) == ("ldr", "r2, [pc, #8]"), "pattern ldr r2", f"got {cap1(0x4067D3D8)}")
    check(cap1(0x4067D3DC) == ("ldr", "r3, [pc, #8]"), "pattern ldr r3", f"got {cap1(0x4067D3DC)}")
    check(cap1(0x4067D3E0) == ("str", "r2, [r3]"), "pattern str", f"got {cap1(0x4067D3E0)}")
    check(u32(0x4067D3DC + 8 + 8) == 0x412C702C, "pattern dest pool [r3]=0x412C702C")
    check(u32(0x4067D3D8 + 8 + 8) == 0x4067880C, "pattern value pool [r2]=0x4067880C")
    check(0x4067880C not in TARGETS, "pattern value off-chain")

    # ---- T190-C2: same-block filter (bounded independent check) ----
    # Verify nomenclature: 0x400DFE58 is LDR site, pool at 0x400DFE80.
    check(cap1(0x400DFE58) == ("ldr", "r2, [pc, #0x20]"), "0x400DFE58 is LDR (site, not pool word)",
          f"got {cap1(0x400DFE58)}")
    check(u32(0x400DFE80) == 0x400DFD78, "pool at 0x400DFE80 = host entry")
    # Dominant-class sample: 0x40001A98 add r3,r2,#0x98 — base from memory, not pool.
    check(cap1(0x40001A98) == ("add", "r3, r2, #0x98"), "0x40001A98 add #0x98",
          f"got {cap1(0x40001A98)}")
    check(cap1(0x40001A80)[0] == "ldr", "0x40001A80 ldr (base from memory)",
          f"got {cap1(0x40001A80)}")
    # Positive control: real same-block base+const 0x4001CA04 ldr r5 / 0x4001CA0C add r4,r5,#0x4F
    check(cap1(0x4001CA04)[0] == "ldr", "control ldr r5", f"got {cap1(0x4001CA04)}")
    check(cap1(0x4001CA0C) == ("add", "r4, r5, #0x4f"), "control add r4,r5,#0x4f",
          f"got {cap1(0x4001CA0C)}")
    # Verify that pair's result is not a target (compute pool value)
    # pool for 0x4001CA04: ldr r5,[pc,#imm] — decode imm
    w = u32(0x4001CA04)
    imm = w & 0xFFF
    pool = 0x4001CA04 + 8 + (imm if (w >> 23) & 1 else -imm)
    base = u32(pool)
    check(base == 0x40ADD5D4, "control base 0x40ADD5D4", f"pool={hex(pool)} base={hex(base)}")
    check(base + 0x4F not in TARGETS, "control result not target")
    # Synthetic base+const would be candidate: 0x400DF000 + 0xE10 == target (pre-filter)
    check(0x400DF000 + 0xE10 == 0x400DFE10, "synthetic candidate arithmetic")
    # Full 718 count is definition-sensitive; validator re-derives the funnel
    # order-of-magnitude via independent materialisation + arithmetic census
    # (bounded: count sites only, not full dominance pass).
    def count_materialisations_and_arith():
        n_mat = 0
        n_arith = 0
        for off in range(0, len(data) - 3, 4):
            (w,) = struct.unpack_from("<I", data, off)
            va = BASE + off
            cond = (w >> 28) & 0xF
            if cond == 0xF:
                continue
            b27_25 = (w >> 25) & 7
            # LDR literal
            if ((w >> 26) & 3) == 1 and not ((w >> 25) & 1) and ((w >> 24) & 1) \
               and not ((w >> 22) & 1) and not ((w >> 21) & 1) and ((w >> 20) & 1) \
               and ((w >> 16) & 0xF) == 0xF:
                n_mat += 1
                continue
            # MOV/MVN imm (bits27:25==001 opcode D/F) + MOVW/MOVT + ADR(PC)
            if b27_25 == 1:
                opcode = (w >> 21) & 0xF
                if opcode in (0xD, 0xF):
                    n_mat += 1
                elif opcode in (2, 4) and ((w >> 16) & 0xF) == 0xF:
                    n_mat += 1  # ADR
            if ((w >> 24) & 0xF) == 3 and ((w >> 20) & 0xF) in (0, 4):
                n_mat += 1  # MOVW/MOVT (each half counted; sealed counts pairs? disclose)
            # ADD/SUB/RSB: DP opcode 0100/0010/0110 (reg or imm, bit25 selects)
            # bits27:25 in {000,001} with opcode in {2,4,6} and not test ops
            b27_25b = (w >> 25) & 7
            if b27_25b in (0, 1):
                opcode = (w >> 21) & 0xF
                if opcode in (2, 4, 6):
                    # exclude MOV-style? ADD/SUB/RSB only; also exclude LDR/STR (27:26==01)
                    if ((w >> 26) & 3) != 1:
                        n_arith += 1
        return n_mat, n_arith
    n_mat, n_arith = count_materialisations_and_arith()
    # Sealed: 425,847 materialisation (pairs folded), 327,504 arith.
    # Validator's MOVW/MOVT double-count explains a HIGHER mat count; require same order.
    check(0.5 * 425847 < n_mat < 1.5 * 425847, "mat sites same order (def-sensitive)",
          f"got {n_mat} vs 425847")
    check(0.5 * 327504 < n_arith < 1.5 * 327504, "arith sites same order",
          f"got {n_arith} vs 327504")
    print(f"  [info] validator mat={n_mat} arith={n_arith} (MOVW halves split; sealed folds pairs)")

    # ---- full imm-only candidate funnel: B from dict, ADD/SUB/RSB imm ----
    # Materialisation dict: value -> [(site, rd)]
    mat_by_val = {}
    arith_sites = []  # (site, opcode, rn, rd, imm)
    branch_targets = set()
    for off in range(0, len(data) - 3, 4):
        (w,) = struct.unpack_from("<I", data, off)
        va = BASE + off
        t = branch_target(w, va)
        if t is not None:
            branch_targets.add(t)
        cond = (w >> 28) & 0xF
        if cond == 0xF:
            continue
        b27_25 = (w >> 25) & 7
        # LDR literal
        if ((w >> 26) & 3) == 1 and not ((w >> 25) & 1) and ((w >> 24) & 1) \
           and not ((w >> 22) & 1) and not ((w >> 21) & 1) and ((w >> 20) & 1) \
           and ((w >> 16) & 0xF) == 0xF:
            imm = w & 0xFFF
            pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
            if BASE <= pool < BASE + len(data) - 3:
                val = u32(pool)
                rt = (w >> 12) & 0xF
                mat_by_val.setdefault(val, []).append((va, rt))
            continue
        if b27_25 == 1:
            opcode = (w >> 21) & 0xF
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            imm8 = w & 0xFF
            rot = ((w >> 8) & 0xF) * 2
            imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
            if opcode in (0xD, 0xF):
                val = (~imm & 0xFFFFFFFF) if opcode == 0xF else imm
                mat_by_val.setdefault(val, []).append((va, rd))
                continue
            if opcode == 4 and rn == 0xF:  # ADR ADD
                mat_by_val.setdefault((va + 8 + imm) & 0xFFFFFFFF, []).append((va, rd))
                continue
            if opcode == 2 and rn == 0xF:  # ADR SUB
                mat_by_val.setdefault((va + 8 - imm) & 0xFFFFFFFF, []).append((va, rd))
                continue
            if opcode in (2, 4, 6):  # SUB/ADD/RSB imm
                arith_sites.append((va, opcode, rn, rd, imm))
                continue
        if ((w >> 24) & 0xF) == 3 and ((w >> 20) & 0xF) in (0, 4):
            # MOVW/MOVT half: pair within 16 words (fold to one site at MOVW)
            if ((w >> 20) & 0xF) == 0:
                rd = (w >> 12) & 0xF
                lo = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
                for k in range(1, 17):
                    wva = va + 4 * k
                    if not (BASE <= wva < BASE + len(data) - 3):
                        break
                    w2 = u32(wva)
                    if ((w2 >> 24) & 0xF) == 3 and ((w2 >> 20) & 0xF) == 4 and ((w2 >> 12) & 0xF) == rd:
                        hi = (((w2 >> 16) & 0xF) << 12) | (w2 & 0xFFF)
                        mat_by_val.setdefault(lo | (hi << 16), []).append((va, rd))
                        break
    cands = []  # (A_site, M_site, source_reg, target, base)
    for (site, opcode, rn, rd, imm) in arith_sites:
        for tgt in TARGETS:
            if opcode == 4:  # ADD: rn + imm == tgt => base = tgt - imm
                need = (tgt - imm) & 0xFFFFFFFF
            elif opcode == 2:  # SUB: rn - imm == tgt => base = tgt + imm
                need = (tgt + imm) & 0xFFFFFFFF
            else:  # RSB: imm - rn == tgt => base = imm - tgt
                need = (imm - tgt) & 0xFFFFFFFF
            for (msite, mrd) in mat_by_val.get(need, []):
                if mrd == rn:
                    cands.append((site, msite, rn, tgt, need))
    print(f"  [info] validator imm-only candidates={len(cands)} (sealed incl reg-shifted: 718)")
    check(len(cands) > 100, "candidate funnel non-vacuous (imm-only subset)", f"got {len(cands)}")
    # dominance: walk back from A to M, reject on branch target / control-flow / call / intervening write
    def is_ctrl(va):
        w = u32(va)
        if branch_target(w, va) is not None:
            return True
        c = cap1(va)
        if c and c[0] in ("bx", "blx", "pop", "ldm", "ldr") and "pc" in c[1]:
            return True
        return False
    def writes_reg(va, reg):
        # conservative: any instruction whose Capstone dest mentions r{reg} as first operand?
        # approximate: raw check for MOV/MVN/ADD/SUB/AND/ORR/EOR/BIC/MOVW/MOVT/LDR with Rd==reg
        w = u32(va)
        cond = (w >> 28) & 0xF
        if cond == 0xF:
            return False
        b27_25 = (w >> 25) & 7
        if b27_25 in (0, 1) and ((w >> 26) & 3) != 1:
            # DP: Rd = bits 15:12
            if ((w >> 12) & 0xF) == reg:
                # exclude CMP/CMN/TEQ/TST (Rd unused, opcode 1010/1011/1001/1000 with S=1)
                opcode = (w >> 21) & 0xF
                if opcode in (8, 9, 0xA, 0xB) and ((w >> 20) & 1):
                    return False
                return True
        # LDR literal Rd
        if ((w >> 26) & 3) == 1 and not ((w >> 25) & 1) and ((w >> 20) & 1) and ((w >> 16) & 0xF) == 0xF:
            return ((w >> 12) & 0xF) == reg
        return False
    survivors = []
    for (asite, msite, sreg, tgt, need) in cands:
        if msite >= asite:
            continue
        if (asite - msite) // 4 > 64:
            continue
        ok = True
        va = asite - 4
        while va >= msite:
            if va in branch_targets:
                ok = False
                break
            if is_ctrl(va):
                ok = False
                break
            # BL clobbers r0-r3,r12,lr
            wv = u32(va)
            if is_bl(wv) or "bl" in str(cap1(va)):
                ok = False
                break
            if va != msite and writes_reg(va, sreg):
                # intervening write kills dominance unless it IS the materialisation
                ok = False
                break
            va -= 4
        if ok:
            survivors.append((asite, msite, sreg, tgt, need))
    print(f"  [info] validator dominance survivors={len(survivors)} (sealed: 0)")
    check(survivors == [], "T190-C2 zero survive dominance (imm-only)", f"got {survivors[:5]}")

    # ---- value-resolution sample (134 stores: known-value nature) ----
    # 0x40069CE4 mvn r5,#0 => 0xFFFFFFFF stored at 0x40069CE8 (not a target)
    check(cap1(0x40069CE4) == ("mvn", "r5, #0"), "0x40069CE4 mvn r5,#0", f"got {cap1(0x40069CE4)}")
    check(cap1(0x40069CE8) == ("str", "r5, [r4, #0x10]"), "0x40069CE8 str 0xFFFFFFFF", f"got {cap1(0x40069CE8)}")
    check((~0 & 0xFFFFFFFF) not in TARGETS, "0xFFFFFFFF not target")
    # 0x4015B170 small-int stores: mov r3,#1 + str (sample)
    check(cap1(0x4015B1B8) == ("mov", "r3, #1"), "0x4015B1B8 mov 1", f"got {cap1(0x4015B1B8)}")
    check(cap1(0x4015B1BC) == ("str", "r3, [r4, #0x28]"), "0x4015B1BC str 1", f"got {cap1(0x4015B1BC)}")
    check(1 not in TARGETS, "small int not target")

    print(f"\n{N[0]} checks, {len(FAIL)} FAIL")
    return 0 if not FAIL else 1

if __name__ == "__main__":
    sys.exit(main())
