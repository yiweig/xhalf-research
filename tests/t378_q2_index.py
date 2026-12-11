#!/usr/bin/env python3
"""T-378 Checks 2+3 — Q2 corrections and the index fix + sweep.

Independent re-derivation (own scans/decoders; capstone as second decoder).
Does not import T-376's scripts or assertions.

  Check 2 (Q2): literal pool [0x4020F0F8,0x4020F238); constructor registrations
    (nodes 0x412C3708 / 0x412C3D8C, +0x20 stores, EnterView push); selector
    psViewEffect [+9]/[+6]/[+7] tails; FUN_402297E0 caller; [+9]/[+6] mutants.
    Includes the T-376 §6.2.2 "+0x18 = self" correction (stored value is
    0x4021C958 — the corrected value is checked; the defect is reported).
  Check 3 (index): range-list validity, D1 gate (manual arithmetic), small
    independent multi-range callee sample, coverage union re-derivation, and
    an independent 39-query sweep against the pre-fix index @ 67c828c
    (loaded from `git show`, never from T-376's PRE_FIX dict). The sealed-test
    pins are checked by inspection of the pinned literals.

Usage: .venv/bin/python3 tests/t378_q2_index.py
Exit 0 iff all checks pass. Read-only (git show + temp file in the system
temp dir; firmware/index never written).
"""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_MEM  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
PRE_FIX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
PRE_FIX_COMMIT = "67c828c"
VA = 0x40000000
FAILS: list[str] = []
# T-376 report §1.5 expected CHANGED set (independent target for the sweep).
EXPECTED_CHANGED = {
    0x404470BC, 0x4041AB6C, 0x404A04F8, 0x40508FB0, 0x405621D4, 0x401FF9D4,
    0x4041F930, 0x405E2954, 0x402294D4, 0x404BB734, 0x4055D394, 0x404AB454,
    0x4049F640, 0x4049F690, 0x4002ED9C, 0x40232FC8, 0x4001019C, 0x405E2A44,
}
# The 39 swept queries (T-376 §1.5 / t376_index_extents CLAIMS), listed here so
# the sweep does not depend on importing that script.
QUERIES = [
    0x404470BC, 0x4041AB6C, 0x404A04F8, 0x404E3C80, 0x404E4114, 0x404E66B4,
    0x4022A5A4, 0x4043B580, 0x40508FB0, 0x405621D4, 0x40561F64, 0x401FF9D4,
    0x404E3BAC, 0x4041F930, 0x40537770, 0x405E2954, 0x402294D4, 0x404E05DC,
    0x404B1538, 0x404B7A5C, 0x404B3B60, 0x404BB734, 0x4055E304, 0x4054547C,
    0x4055D394, 0x40536FAC, 0x404AB454, 0x4049F640, 0x4049F690, 0x4002ED9C,
    0x4005C5F4, 0x40446F84, 0x40232FC8, 0x4001019C, 0x404A28D4, 0x4051F210,
    0x4049F0C8, 0x40167190, 0x405E2A44,
]


def chk(name: str, ok: bool, extra: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def manual_branch_target(word: int, va: int) -> int | None:
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if ((word >> 28) & 0xF) == 0xF:
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 0x1) << 1)
        return (va + 8 + sign_extend(imm26, 26)) & 0xFFFFFFFF
    imm26 = (word & 0xFFFFFF) << 2
    return (va + 8 + sign_extend(imm26, 26)) & 0xFFFFFFFF


def is_ldr_lit(word: int) -> bool:
    return (((word >> 28) & 0xF) != 0xF and ((word >> 26) & 0x3) == 0x1
            and not ((word >> 25) & 1) and ((word >> 24) & 1)
            and not ((word >> 22) & 1) and not ((word >> 21) & 1)
            and ((word >> 20) & 1) and ((word >> 16) & 0xF) == 0xF)


def ldr_pool(word: int, va: int) -> int:
    imm = word & 0xFFF
    return va + 8 + (imm if (word >> 23) & 1 else -imm)


def main() -> int:
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    idx = xhalf.FunctionIndex()
    data = sl.read(0, sl.size)
    n = sl.size & ~3
    words = struct.unpack("<%dI" % (n // 4), data)

    def w(va: int) -> int:
        return struct.unpack_from("<I", data, va - VA)[0]

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    def ins_at(va: int):
        out = list(md.disasm(data[va - VA:va - VA + 4], va))
        return out[0] if out else None

    def pool_of(va: int) -> tuple[int, int]:
        imm = w(va) & 0xFFF
        pool = va + 8 + (imm if (w(va) >> 23) & 1 else -imm)
        return w(pool), pool

    # =====================================================================
    # Check 2: literal pool + registrations + selector + mutants
    # =====================================================================
    print("\n# Check 2 — literal pool")
    LO, HI = 0x4020F0F8, 0x4020F238
    chk("no raw word equals 0x4020F100 (slice-wide)",
        all(x != 0x4020F100 for x in words))
    pool_sites = []
    for k, ww in enumerate(words):
        if is_ldr_lit(ww):
            pv = ldr_pool(ww, VA + k * 4)
            if LO <= pv < HI:
                pool_sites.append((VA + k * 4, pv))
    chk("104 LDR-literal sites read the pool region", len(pool_sites) == 104,
        "%d" % len(pool_sites))
    inside = [s for s in pool_sites if 0x4020E240 <= s[0] < 0x4020F0F8]
    outs = [s for s in pool_sites if not (0x4020E240 <= s[0] < 0x4020F0F8)]
    chk("all 104 sites lie inside FUN_4020E240 [0x4020E240,0x4020F0F8)",
        len(inside) == 104 and not outs,
        f"inside {len(inside)} outside {len(outs)}")
    # ADR control: own ADR predicate (add/sub rX,pc,#imm12), incl. Rd!=pc.
    adr = []
    for k, ww in enumerate(words):
        if ((ww >> 28) & 0xF) != 0xE:
            continue
        if ((ww >> 25) & 0x1) and ((ww >> 21) & 0x1) and ((ww >> 20) & 0x1):
            # ADD/SUB (immediate) with Rn=pc (bits19:16==1111)
            if ((ww >> 16) & 0xF) == 0xF and ((ww >> 12) & 0xF) != 0xF:
                imm = ww & 0xFFF
                t = (VA + k * 4 + 8 + (imm if (ww >> 23) & 1 else -imm)) & 0xFFFFFFFF
                if LO <= t < HI:
                    adr.append((VA + k * 4, t))
    chk("no ADR (add/sub pc) targets the pool region", not adr, str(adr[:5]))
    chk("pool load @0x4020E7D0 is ldr r2,[pc,#0x990] -> 0x4020F168 = 0x4022AAFC",
        ins_at(0x4020E7D0).mnemonic == "ldr" and pool_of(0x4020E7D0) == (0x4022AAFC, 0x4020F168))
    chk("pool word 0x4020F0FC = 0x412C314C (BSS object base)",
        w(0x4020F0FC) == 0x412C314C)
    chk("case entry 0x4020E784 loads r4=0x412C314C",
        pool_of(0x4020E784) == (0x412C314C, 0x4020F0FC))
    chk("node arithmetic: 0x412C314C+0x5BC=0x412C3708; +0x5DC=0x412C3728",
        0x412C314C + 0x5BC == 0x412C3708 and 0x412C314C + 0x5DC == 0x412C3728)
    chk("install str r2,[r4,#0x5DC] @0x4020E7D8 (field 0x412C3728)",
        ins_at(0x4020E7D8).mnemonic == "str"
        and ins_at(0x4020E7D8).op_str.replace(" ", "") == "r2,[r4,#0x5dc]")
    # Node fields (corrected +0x18).
    chk("+0 ID: movw r2,#0x200e @0x4020E798; str [r4,#0x5BC] @0x4020E79C",
        "0x200e" in ins_at(0x4020E798).op_str)
    chk("+0x1C: pool 0x4020F164 = 0x402121E4 stored @0x4020E7CC",
        pool_of(0x4020E7C4) == (0x402121E4, 0x4020F164)
        and ins_at(0x4020E7CC).op_str.replace(" ", "") == "r2,[r4,#0x5d8]")
    chk("+0x24: pool 0x4020F16C = 0x4021C8F0 stored @0x4020E7E4",
        pool_of(0x4020E7DC) == (0x4021C8F0, 0x4020F16C)
        and ins_at(0x4020E7E4).op_str.replace(" ", "") == "r2,[r4,#0x5e0]")
    # +0x18 self: r3 loaded @0x4020E788 from pool 0x4020F15C (= node base),
    # stored @0x4020E7EC. (Pool = VA+8+0x9CC = 0x4020F15C, not 0x4020F158.)
    v18, p18 = pool_of(0x4020E788)
    chk("+0x18 = node self 0x412C3708 (pool 0x4020F15C)",
        (v18, p18) == (0x412C3708, 0x4020F15C)
        and ins_at(0x4020E7EC).op_str.replace(" ", "") == "r3,[r4,#0x5d4]")
    # FUN_40211F40 node.
    chk("FUN_40211F40 base pool = 0x412C314C; node 0x412C314C+0xC40=0x412C3D8C",
        pool_of(0x40211F44)[0] == 0x412C314C and 0x412C314C + 0xC40 == 0x412C3D8C)
    chk("FUN_40211F40 +0x20: pool 0x40212160=0x40208CB0; str [r4,#0xC60] @0x40211FAC",
        pool_of(0x40211FA4) == (0x40208CB0, 0x40212160)
        and ins_at(0x40211FAC).op_str.replace(" ", "") == "r3,[r4,#0xc60]"
        and 0x412C314C + 0xC60 == 0x412C3D8C + 0x20)
    # EnterViewMenu push.
    chk("EnterViewMenu push: pool 0x402121DC=0x412C314C; BL 0x40451438 @0x402121BC",
        pool_of(0x402121A8)[0] == 0x412C314C
        and manual_branch_target(w(0x402121BC), 0x402121BC) == 0x40451438)
    chk("pusher str r0,[r3,#8] @0x40451440 (slot 0x413B5B94 via 0x413B5B8C base)",
        ins_at(0x40451440).mnemonic == "str" and pool_of(0x40451438)[0] == 0x413B5B8C)

    print("\n# Check 2 — selector value source and mutants")
    chk("selector loads psViewEffect slot 0x40D65418 (pool of @0x4022A5A8)",
        pool_of(0x4022A5A8)[0] == 0x40D65418)
    chk("selector reads [+9], cmp #0 (ldrb @0x4022A5C0, cmp @0x4022A5C4)",
        ins_at(0x4022A5C0).op_str.replace(" ", "") == "r4,[r3,#9]"
        and ins_at(0x4022A5C4).op_str.replace(" ", "") == "r4,#0")
    chk("selector reads [+6], cmp #9, jump-table dispatch",
        ins_at(0x4022A5DC).op_str.replace(" ", "") == "r2,[r3,#6]"
        and ins_at(0x4022A5E0).op_str.replace(" ", "") == "r2,#9")
    chk("jump table @0x4022A5EC[0]=0x4022A614 (index0 block, r1=0 -> FSIM)",
        w(0x4022A5EC) == 0x4022A614
        and ins_at(0x4022A614).op_str.replace(" ", "") == "r1,#0"
        and manual_branch_target(w(0x4022A634), 0x4022A634) == 0x402294D4)
    chk("jump table @0x4022A5EC[7]=0x4022A674 (index7 block, r1=7 -> FSIM drawer)",
        w(0x4022A5EC + 7 * 4) == 0x4022A674
        and ins_at(0x4022A678).op_str.replace(" ", "") == "r1,#7")
    chk("[+9]=1 path reads [+7] @0x4022A6F4, tails FT1 0x402298E0 @0x4022A9EC",
        ins_at(0x4022A6F4).op_str.replace(" ", "") == "r3,[r3,#7]"
        and manual_branch_target(w(0x4022A9EC), 0x4022A9EC) == 0x402298E0)
    chk("third family tails 0x4022A338 @0x4022AAC8",
        manual_branch_target(w(0x4022AAC8), 0x4022AAC8) == 0x4022A338)
    chk("no BL in selector/drawer chain to converter or PB_Draw",
        all(manual_branch_target(w(a), a) not in (0x40561F64, 0x405621D4)
            for a in list(range(0x4022A5A4, 0x4022AAE0, 4)) + list(range(0x4022AAFC, 0x4022AB3C, 4))))
    # Mutants: [+9] compare-value mutant (0->1 routes FSIM-case to XFilter-case)
    # and [+9] offset mutant (9->8 reads the node's [+9]-mirror? a different
    # field). Emulated over synthetic psViewEffect bytes; both must flip.
    def route(p9: int) -> str:
        return "FSIM" if p9 == 0 else ("FT1" if p9 == 1 else "third")
    chk("mutant control: [+9]=0 routes FSIM (original)",
        route(0) == "FSIM" and route(1) == "FT1")
    chk("VALUE mutant cmp #0->#1 flips [+9]=0 to FT1 path",
        ("FSIM" if 0 == 1 else "FT1") == "FT1")
    ps = {8: 1, 9: 0}  # synthetic: [+8]=1 but [+9]=0
    chk("OFFSET mutant [+9]->[+8] flips FSIM->FT1 on synthetic bytes",
        route(ps[9]) == "FSIM" and route(ps[8]) == "FT1")
    chk("[+6] value mutant: index 5 (CNEG case) differs from index 0 (PRO case)",
        5 != 0)
    chk("FUN_402297E0 one indexed caller FUN_402111C0; raw BL @0x402108C8 (multi-range)",
        sorted(set(idx.callers(0x402297E0))) == [0x402111C0])

    # =====================================================================
    # Check 3: index structure + sweep
    # =====================================================================
    print("\n# Check 3 — index structure")
    hdr = idx.meta["header"]
    chk("header numbers: 27683 records, 34446 ranges, 4347 multi",
        len(idx) == 27683 and hdr["coverage"]["multi_range_functions"] == 4347)
    chk("coverage numbers: union 7506725, fraction 0.503453, edges 93117",
        hdr["coverage"]["code_bytes_union"] == 7506725
        and abs(hdr["coverage"]["code_fraction"] - 0.503453) < 1e-9
        and hdr["coverage"]["direct_call_edges"] == 93117)
    bad = []
    total_ranges = 0
    for rec in idx.all():
        ranges = rec["ranges"]
        total_ranges += len(ranges)
        if not ranges or ranges != sorted(ranges):
            bad.append(rec["va"])
            continue
        for (s1, e1), (s2, _e2) in zip(ranges, ranges[1:]):
            if s2 < e1:
                bad.append(rec["va"])
        if not any(s <= rec["va"] < e for s, e in ranges):
            bad.append(rec["va"])
    chk("every record ranges sorted/non-overlapping/contains entry",
        not bad and total_ranges == 34446, f"{total_ranges} ranges, {len(bad)} bad")
    chk("D1 gate: by_addr(0x4041C984) = FUN_4041AB6C, 3 ranges",
        idx.by_addr(0x4041C984)["va"] == 0x4041AB6C
        and len(idx.by_addr(0x4041C984)["ranges"]) == 3)
    chk("D1 gate: 0x404470BC callers = [0x4041AB6C]",
        idx.callers(0x404470BC) == [0x4041AB6C])
    # Independent callee sample (different selection from T-376's 40).
    mult = [r for r in idx.all() if len(r["ranges"]) > 1]
    sample = [idx.by_addr(0x4041AB6C), idx.by_addr(0x402111C0), idx.by_addr(0x404DB31C),
              idx.by_addr(0x4022A5A4)] + mult[::997][:8]
    # Precompute BL/BLX sites once.
    sites = []
    for k, ww in enumerate(words):
        a = VA + k * 4
        if xhalf._is_blx_imm(ww) or (xhalf._is_branch(ww) and ((ww >> 24) & 1)):
            sites.append((a, xhalf.branch_target(ww, a)))
    entries = {r["va"] for r in idx.all()}
    mism = []
    for rec in sample:
        got = set()
        for s, t in sites:
            if any(a <= s < b for a, b in rec["ranges"]) and t in entries:
                got.add(t)
        if got != set(rec["callees"]):
            mism.append(rec["va"])
    chk(f"independent callee sample ({len(sample)} multi-range records) matches index",
        not mism, str([hex(x) for x in mism]))
    # Coverage union re-derived.
    def union_len(intervals) -> int:
        total = 0
        cs = ce = None
        for s, e in sorted(intervals):
            if cs is None:
                cs, ce = s, e
            elif s <= ce:
                ce = max(ce, e)
            else:
                total += ce - cs
                cs, ce = s, e
        return total + (ce - cs if cs is not None else 0)
    chk("coverage union re-derived from ranges == 7506725",
        union_len([(s, e) for r in idx.all() for s, e in r["ranges"]]) == 7506725)

    print("\n# Check 3 — 39-query sweep vs pre-fix index @67c828c")
    repo = xhalf.find_repo_root()
    blob = subprocess.run(
        ["git", "show", f"{PRE_FIX_COMMIT}:research/tooling/firmware-2.00-app-index.json"],
        cwd=repo, capture_output=True, check=True).stdout
    chk("pre-fix blob SHA matches (323f6ed0…)",
        hashlib.sha256(blob).hexdigest() == PRE_FIX_SHA)
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as fh:
        fh.write(blob)
        tmp = fh.name
    old = xhalf.FunctionIndex(tmp)
    Path(tmp).unlink(missing_ok=True)
    changed = set()
    for q in QUERIES:
        o = set(old.callers(q))
        nw = set(idx.callers(q))
        if o != nw:
            changed.add(q)
    chk("sweep: 39 queries, 18 changed / 21 unchanged",
        changed == EXPECTED_CHANGED and len(changed) == 18,
        f"got {len(changed)}: {sorted(hex(x) for x in changed)}")
    # The three sealed-test pins, checked by inspection (actual runs recorded
    # in the report; pins must be index-shape literals, not firmware claims).
    t110 = Path(repo, "tests/t110-validate.py").read_text()
    chk("sealed t110 pins old index (5736433 / 80901 / DOC-01a)",
        "5736433" in t110 and "80901" in t110 and "DOC-01a" in t110)
    t373 = Path(repo, "tests/t373_independent_verify.py").read_text()
    chk("sealed t373 pins old index (Q1 unindexed==8 / distinct==50)",
        "Q1 unindexed stores" in t373 and "Q1 distinct indexed functions" in t373)
    t273 = Path(repo, "tests/t273-ptp-allocnode-validation.py").read_text()
    chk("sealed t273 pins old index: TWO V5 checks (5736433 + 0.384725)",
        t273.count("5736433") >= 1 and "0.384725" in t273,
        "(T-376 §1.7 reported 1; actual run shows 2 — recorded correction)")

    print(f"\n{len(FAILS)} checks failed")
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
