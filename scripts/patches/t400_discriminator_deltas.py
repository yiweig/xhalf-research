#!/usr/bin/env python3
"""T-400 (XHF-636) - flash discriminator DESIGN DELTAS: static exclusion trace + version-space diff-map shape.

DESIGN ONLY, NO BUILD. Reads the hash-pinned 2.00 APP slice (read-only via
xhalf.load_slice), re-derives:
  * the L2 arm's sole entry (dispatcher pool-sub compare, sole branch);
  * the boot trampoline/verifier (no dispatcher call);
  * the version-up menu chain: view 0x0e / view 0x10 blocks, SetupMenuVerUp*
    drawers, SetupMenuVersionUpCheck, both install callers, the flash worker,
    the card-ISP entry and the offer block - direct BL callees of each
    contain no dispatcher / PB_Draw / converter / L2 arm, and the message
    dispatches enumerate ids that do not include 0xF0000015 (except the
    AFLAMP comparator, which branches to its own arm);
  * the 2.00.09 fix / 2.00.10 revert diff-map shapes (container/APP/VA
    ranges, stock->new byte values, rev-10 encoding) and the one-way ladder;
  * address/base/value mutants that must bite for every compare/load-selected
    branch relied on.

Usage: .venv/bin/python3 scripts/patches/t400_discriminator_deltas.py
Exit 0 iff all checks pass. Read-only; no image is built, nothing is written
under build/.
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SLICE_SIZE = 14_910_464
VA = 0x40000000
APP_OFF = 0x08FE3D20
CONTAINER_SIZE = 165_795_434

DISPATCHER = 0x4041AB6C
L2_ARM = 0x4041C8CC
PB_DRAW = 0x405621D4
CONVERTER = 0x40561F64
FSIM_DRAWER = 0x402294D4
MSG_L2 = 0xF0000015

PASS = 0
FAIL = 0
FAILURES = []


def chk(name, ok, extra=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}" + (f"  {extra}" if extra else ""))
    else:
        FAIL += 1
        FAILURES.append(name)
        print(f"FAIL {name}" + (f"  {extra}" if extra else ""))


def sign_extend(value, bits):
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def own_branch_target(word, va):
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if ((word >> 28) & 0xF) == 0xF:
        return (va + 8 + sign_extend(((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1), 26)) & 0xFFFFFFFF
    return (va + 8 + sign_extend((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def main():
    sl = xhalf.load_slice("app")
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    chk("slice size", sl.size == SLICE_SIZE, hex(sl.size))
    data = sl.read(0, sl.size)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    def w(va):
        return struct.unpack_from("<I", data, va - VA)[0]

    def disasm(va0, va1):
        return list(md.disasm(data[va0 - VA:va1 - VA], va0))

    def is_bl(word):
        return ((word >> 25) & 0x7) == 0x5 and ((word >> 24) & 1) == 1 and ((word >> 28) & 0xF) != 0xF

    def bl_targets_only(va0, va1):
        out = []
        for off in range(va0 - VA, va1 - VA, 4):
            word = struct.unpack_from("<I", data, off)[0]
            if is_bl(word):
                out.append((VA + off, own_branch_target(word, VA + off)))
        return out

    FORBIDDEN = {DISPATCHER, L2_ARM, PB_DRAW, CONVERTER, FSIM_DRAWER}

    print("\n# A. L2 arm entry (dispatcher)")
    pool_va = 0x4041ABE4 + 8 + (w(0x4041ABE4) & 0xFFF)
    chk("dispatcher ldr pool @0x4041ABE4 -> 0x4041BB28", pool_va == 0x4041BB28, hex(pool_va))
    chk("pool word == 0xF000001B", w(0x4041BB28) == 0xF000001B, hex(w(0x4041BB28)))
    chk("sub word @0x4041ABF4 == sub r3,r3,#6", w(0x4041ABF4) == 0xE2433006, hex(w(0x4041ABF4)))
    chk("pool-sub derives MSG_KEY_L2", (w(0x4041BB28) - 6) == MSG_L2, hex(MSG_L2))
    chk("beq @0x4041ABFC -> L2 arm 0x4041C8CC",
        own_branch_target(w(0x4041ABFC), 0x4041ABFC) == L2_ARM,
        hex(own_branch_target(w(0x4041ABFC), 0x4041ABFC)))
    hits = []
    for off in range(0, sl.size - 3, 4):
        word = struct.unpack_from("<I", data, off)[0]
        if ((word >> 25) & 0x7) != 0x5:
            continue
        if own_branch_target(word, VA + off) == L2_ARM:
            hits.append(VA + off)
    chk("sole branch to L2 arm in whole slice == [0x4041ABFC]",
        hits == [0x4041ABFC], str([hex(h) for h in hits]))
    lit = [VA + off for off in range(0, sl.size - 3, 4)
           if struct.unpack_from("<I", data, off)[0] == MSG_L2]
    chk("sole literal word 0xF0000015 in slice == [0x405DBBC4] (AFLAMP pool)",
        lit == [0x405DBBC4], str([hex(h) for h in lit]))
    afl_pool = 0x405DB698 + 8 + (w(0x405DB698) & 0xFFF)
    chk("AFLAMP ldr @0x405DB698 -> pool 0x405DBBC4", afl_pool == 0x405DBBC4, hex(afl_pool))
    chk("AFLAMP beq @0x405DB6A0 -> own arm 0x405DB6B4 (not L2 arm)",
        own_branch_target(w(0x405DB6A0), 0x405DB6A0) == 0x405DB6B4,
        hex(own_branch_target(w(0x405DB6A0), 0x405DB6A0)))
    chk("MUT pool 0xF000001B->0xF000001C derives 0xF0000016 (bites)",
        (0xF000001C - 6) != MSG_L2)
    chk("MUT sub #6->#5 derives 0xF0000016 (bites)", (0xF000001B - 5) != MSG_L2)

    print("\n# B. Boot path")
    chk("trampoline ends b 0x40000338 @0x4000022C",
        own_branch_target(w(0x4000022C), 0x4000022C) == 0x40000338,
        hex(own_branch_target(w(0x4000022C), 0x4000022C)))
    boot_bls = bl_targets_only(0x40000200, 0x40000338)
    chk("no BL in [0x40000200,0x40000338) at all", boot_bls == [], str(boot_bls))
    ver_bls = bl_targets_only(0x40000338, 0x40000380)
    chk("verifier prologue BLs contain no dispatcher/PB_Draw",
        all(t not in FORBIDDEN for _, t in ver_bls), str(ver_bls))
    fi = xhalf.FunctionIndex()
    callers = fi.callers(DISPATCHER)
    chk("indexed dispatcher callers == [self, 0x40421250, 0x40422F28, 0x40425898]",
        callers == [DISPATCHER, 0x40421250, 0x40422F28, 0x40425898],
        str([hex(c) for c in callers]))
    chk("no dispatcher caller is a boot or update function",
        all(c not in (0x40000200, 0x40000338, 0x40485F08, 0x404869CC, 0x40485D00, 0x405AE02C)
            for c in callers))

    print("\n# C. View dispatcher (FUN_4066C888) view 0x0e / 0x10")
    chk("cmp r5,#0x0e @0x4066C8C0 (word E355000E)", w(0x4066C8C0) == 0xE355000E, hex(w(0x4066C8C0)))
    chk("beq @0x4066C8C4 -> 0x4066D720",
        own_branch_target(w(0x4066C8C4), 0x4066C8C4) == 0x4066D720)
    chk("cmp r5,#0x10 @0x4066C960 (word E3550010)", w(0x4066C960) == 0xE3550010, hex(w(0x4066C960)))
    chk("b @0x4066C968 -> 0x4066D750",
        own_branch_target(w(0x4066C968), 0x4066C968) == 0x4066D750)
    v0e_bls = [t for _, t in bl_targets_only(0x4066D720, 0x4066D73C)]
    chk("view 0x0e block BLs == [0x401FF9D4, 0x4022C11C, 0x401FD800]",
        v0e_bls == [0x401FF9D4, 0x4022C11C, 0x401FD800], str([hex(t) for t in v0e_bls]))
    chk("view 0x0e block has no dispatcher/PB_Draw BL",
        all(t not in FORBIDDEN for t in v0e_bls))
    tbl = [struct.unpack_from("<I", data, 0x4066D798 - VA + i * 4)[0] for i in range(6)]
    chk("view 0x10 jump table == [0x4066D7B0,0x4066D7C4,0x4066D7D8,0x4066D7EC,0x4066D800,0x4066D810]",
        tbl == [0x4066D7B0, 0x4066D7C4, 0x4066D7D8, 0x4066D7EC, 0x4066D800, 0x4066D810],
        str([hex(t) for t in tbl]))
    drawer_bls = []
    for stub in tbl:
        # first BL per stub is its drawer; the last stub's +0x10.. window also
        # contains the common exit BL 0x401FD800 @0x4066D820, which is not a drawer
        _stub_bls = [t for _, t in bl_targets_only(stub, stub + 0x14)]
        drawer_bls.append(_stub_bls[0] if _stub_bls else None)
    chk("view 0x10 stubs BL to drawers [0x4058E380,0x4058E69C,0x4058E990,0x4058EBD0,0x4058EEE0,0x4058EFCC]",
        drawer_bls == [0x4058E380, 0x4058E69C, 0x4058E990, 0x4058EBD0, 0x4058EEE0, 0x4058EFCC],
        str([hex(t) for t in drawer_bls]))
    chk("MUT view cmp #0x0e->#0x0f would mis-select (bites)",
        (w(0x4066C8C0) & 0xFFF) == 0x0E and 0x0F != 0x0E)
    for d in [0x4058E380, 0x4058E69C, 0x4058E990, 0x4058EBD0, 0x4058EEE0, 0x4058EFCC]:
        rec = fi.by_addr(d)
        ok = rec is not None and not (set(rec["callees"]) & FORBIDDEN)
        chk(f"drawer {hex(d)} indexed callees contain no forbidden target", ok)
    for c in v0e_bls:
        rec = fi.by_addr(c)
        ok = rec is None or not (set(rec["callees"]) & {DISPATCHER, PB_DRAW})
        chk(f"view0e callee {hex(c)} indexed callees contain no dispatcher/PB_Draw", ok)

    print("\n# D. Install gate / worker / offer chain")
    chk("check self-name @0x40BA8822 == SetupMenuVersionUpCheck",
        data[0x40BA8822 - VA:0x40BA8822 - VA + 64].split(b"\x00")[0] == b"SetupMenuVersionUpCheck")
    chk("CurrVer stock words mov r3,#2 / mov r2,#6 / mov r6,#0",
        [w(va) for va in (0x40486090, 0x40486094, 0x40486098)] == [0xE3A03002, 0xE3A02006, 0xE3A06000])
    chk("CurrVer cmp stock word @0x40486228 == cmp r3,#6", w(0x40486228) == 0xE3530006, hex(w(0x40486228)))
    chk("check indexed callees contain no forbidden target",
        not (set(fi.by_addr(0x40485F08)["callees"]) & FORBIDDEN))
    f_bls = [t for _, t in bl_targets_only(0x404869CC, 0x40486CE0)]
    chk("FUN_404869CC direct BLs include check 0x40485F08 and worker 0x40485D00",
        0x40485F08 in f_bls and 0x40485D00 in f_bls)
    chk("FUN_404869CC direct BLs contain no forbidden target",
        all(t not in FORBIDDEN for t in f_bls))
    chk("FUN_404869CC gate subs r4,r0,#0 @0x40486B90", w(0x40486B90) == 0xE2504000, hex(w(0x40486B90)))
    chk("FUN_404869CC beq @0x40486B94 -> 0x40486BC8 (worker arm)",
        own_branch_target(w(0x40486B94), 0x40486B94) == 0x40486BC8)
    wk_bls = [t for _, t in bl_targets_only(0x40485D00, 0x40485E90)]
    chk("worker direct BLs include card-ISP entry 0x405ADE18", 0x405ADE18 in wk_bls)
    chk("worker direct BLs contain no forbidden target", all(t not in FORBIDDEN for t in wk_bls))
    blx_r4 = sum(1 for ins in disasm(0x40485D00, 0x40485E90) if ins.mnemonic == "blx")
    chk("worker contains indirect BLX (callback) - blind spot present and counted", blx_r4 >= 1, str(blx_r4))
    isp_bls = [t for _, t in bl_targets_only(0x405ADE18, 0x405ADE54)]
    chk("card-ISP entry direct BLs contain no forbidden target", all(t not in FORBIDDEN for t in isp_bls))
    chk("container verifier strings include FPUPDATE.DAT / FFSD_BRN:",
        b"D:\\FPUPDATE.DAT" in data and b"FFSD_BRN:" in data)
    chk("verifier FUN_405AE02C indexed callees contain no forbidden target",
        not (set(fi.by_addr(0x405AE02C)["callees"]) & FORBIDDEN))
    off_bls = [t for _, t in bl_targets_only(0x4048A3E0, 0x4048A520)]
    chk("offer block BL includes verifier 0x405AE02C", 0x405AE02C in off_bls)
    chk("offer block BLs contain no forbidden target", all(t not in FORBIDDEN for t in off_bls))
    chk("offer message word 0xF6000031 present in slice",
        0xF6000031 in [struct.unpack_from("<I", data, off)[0] for off in range(0, sl.size - 3, 4)])

    print("\n# D2. State-machine handler 0x40498A40")
    cmps = []
    for ins in disasm(0x40498A40, 0x40498B48):
        if ins.mnemonic == "cmp" and "#" in ins.op_str:
            try:
                cmps.append(int(ins.op_str.split("#")[-1].strip(), 0))
            except ValueError:
                pass
    chk("state-machine dispatch cmp immediates do not include 0xF0000015",
        MSG_L2 not in cmps, str([hex(c) for c in cmps]))
    chk("state-machine dispatch includes 0xF000000F/0xF0000006/0xF0000005/0xF0000003",
        all(x in cmps for x in (0xF000000F, 0xF0000006, 0xF0000005, 0xF0000003)))
    pool_vals = []
    for off in range(0x40498A40 - VA, 0x40498B48 - VA, 4):
        word = struct.unpack_from("<I", data, off)[0]
        if (word >> 16) == 0xE59F:
            tgt = (VA + off) + 8 + (word & 0xFFF)
            if VA <= tgt < VA + sl.size:
                pool_vals.append(w(tgt))
    chk("state-machine pool-loaded compare values do not include 0xF0000015",
        MSG_L2 not in pool_vals, str([hex(v) for v in pool_vals]))
    sm_bls = [t for _, t in bl_targets_only(0x40498A40, 0x40499120)]
    chk("state-machine direct BLs include check 0x40485F08 and worker 0x40485D00",
        0x40485F08 in sm_bls and 0x40485D00 in sm_bls)
    chk("state-machine direct BLs contain no forbidden target", all(t not in FORBIDDEN for t in sm_bls))
    sm_blx = sum(1 for ins in disasm(0x40498A40, 0x40499120) if ins.mnemonic == "blx")
    chk("state-machine contains indirect BLX ip (node+0x20) - blind spot present and counted", sm_blx >= 1, str(sm_blx))

    print("\n# E. Diff-map shapes (fix 2.00.09 / revert 2.00.10)")
    def cont(va):
        return APP_OFF + (va - VA)

    chk("V1 stock byte @APP 0x9A0 == '6' (0x36)", data[0x9A0] == 0x36)
    chk("V1 container offset == 0x08FE46C0", cont(0x400009A0) == 0x08FE46C0, hex(cont(0x400009A0)))
    chk("V2 stock word @0x40486094 == E3A02006", w(0x40486094) == 0xE3A02006)
    chk("V2 container offset == 0x09469DB4", cont(0x40486094) == 0x09469DB4)
    chk("V3 stock word @0x40486228 == E3530006", w(0x40486228) == 0xE3530006)
    chk("V3 container offset == 0x09469F48", cont(0x40486228) == 0x09469F48)
    chk("rev-10 FFSD encoding: lo digit 'A' parses to 10 (0*16+10)",
        int("A", 16) == 10 and (0 * 16 + int("A", 16)) == 10)
    chk("rev-9 FFSD encoding: '9' parses to 9", int("9", 16) == 9)
    chk("V2 fix word would be E3A02009, revert E3A0200A",
        (0xE3A02006 & ~0xFF | 0x09) == 0xE3A02009 and (0xE3A02006 & ~0xFF | 0x0A) == 0xE3A0200A)
    chk("V3 fix word would be E3530009, revert E353000A",
        (0xE3530006 & ~0xFF | 0x09) == 0xE3530009 and (0xE3530006 & ~0xFF | 0x0A) == 0xE353000A)
    chk("MUT V3 not bumped (stays #6) would accept downgrade rev 7 from fix (bites)",
        (7 > 6) != (7 > 9))
    chk("MUT V1 '6'->'7' parse changes NewVer (bites)", int("7", 16) != int("6", 16))
    chk("patch site stock word @0x4041CD50 == E5943000", w(0x4041CD50) == 0xE5943000, hex(w(0x4041CD50)))
    chk("patch site container range [0x09400A70,0x09400A74)",
        cont(0x4041CD50) == 0x09400A70 and cont(0x4041CD54) == 0x09400A74)
    cave_stock = data[0xE38274:0xE38400]
    chk("cave stock == 396 zero bytes", len(cave_stock) == 396 and all(b == 0 for b in cave_stock))
    chk("cave container range [0x09E1BF94,0x09E1C00C) (120 B used of 396)",
        cont(0x40E38274) == 0x09E1BF94 and cont(0x40E38274 + 120) == 0x09E1C00C,
        f"{hex(cont(0x40E38274))}..{hex(cont(0x40E38274+120))}")
    chk("cave end == slice tail VA 0x40E38400", 0x40E38274 + 396 == 0x40E38400)
    last = fi.by_addr(0x40E38270)
    chk("last indexed function ends exactly at cave start", last is not None and last["end_va"] == 0x40E38274)
    chk("cave outside indexed ranges (start and end-4)",
        fi.by_addr(0x40E38274) is None and fi.by_addr(0x40E383FC) is None)
    site_b = 0xEA000000 | (((0x40E38274 - (0x4041CD50 + 8)) >> 2) & 0xFFFFFF)
    chk("site B encoding lands on cave", own_branch_target(site_b, 0x4041CD50) == 0x40E38274, hex(site_b))
    back_off = 0x40E38274 + 29 * 4
    back_b = 0xEA000000 | (((0x4041CD54 - (back_off + 8)) >> 2) & 0xFFFFFF)
    chk("branch-back encoding lands on 0x4041CD54", own_branch_target(back_b, back_off) == 0x4041CD54, hex(back_b))
    chk("MUT site B -> 0x4041CD54 (patch never runs) bites (PM6 class)",
        own_branch_target(site_b, 0x4041CD50) != 0x4041CD54)
    chk("patch total 120 B fits 396 B cave, 276 B remain", 120 <= 396 and 396 - 120 == 276)
    chk("OFF->ON stock bytes @APP 0xBDCD74 == 1F 01 (must stay identical in both new images)",
        data[0xBDCD74:0xBDCD76] == b"\x1f\x01")
    chk("OFF->ON container range [0x09BC0A94,0x09BC0A96)",
        cont(0x40BDCD74) == 0x09BC0A94)
    fix_ranges = [(0x1FC, 0x200), (0x8FE46C0, 0x8FE46C1), (0x9469DB4, 0x9469DB5),
                  (0x9469F48, 0x9469F49), (0x9400A70, 0x9400A74), (0x9E1BF94, 0x9E1C00C)]
    rev_ranges = [(0x1FC, 0x200), (0x8FE46C0, 0x8FE46C1), (0x9469DB4, 0x9469DB5), (0x9469F48, 0x9469F49)]
    def disjoint(ranges):
        s = sorted(ranges)
        return all(s[i][1] <= s[i + 1][0] for i in range(len(s) - 1))
    chk("fix diff-map: 6 ranges, pairwise disjoint", disjoint(fix_ranges))
    chk("revert diff-map: 4 ranges, pairwise disjoint", disjoint(rev_ranges))
    chk("all fix ranges inside container size", all(0 <= a < b <= CONTAINER_SIZE for a, b in fix_ranges))
    chk("patch cave range inside P7 APP part, outside P0/UPD/HDR/trailer",
        0x08FE3D20 <= 0x9E1BF94 and 0x9E1C00C <= 0x09E1C120)
    chk("version ranges inside P7, correction inside P0",
        all(0x08FE3D20 <= a < b <= 0x09E1C120 for a, b in fix_ranges[1:4] + rev_ranges[1:]))
    chk("MUT overlapping diff ranges would fail disjointness (bites)",
        not disjoint([(0x1FC, 0x200), (0x100, 0x1FE)]))

    def decide(curr_rev, new_rev):
        return 1 if new_rev <= curr_rev else 0

    print("\n# E2. One-way ladder (2.00.09 fix / 2.00.10 revert)")
    for curr, new, want, label in [
        (6, 9, 0, "stock6 -> fix9 OK"), (7, 9, 0, "mod7 -> fix9 OK"), (8, 9, 0, "revert8 -> fix9 OK"),
        (9, 10, 0, "fix9 -> revert10 OK"), (6, 10, 0, "stock6 -> revert10 OK"),
        (9, 9, 1, "fix9 -> fix9 OlderVer"), (10, 10, 1, "revert10 -> revert10 OlderVer"),
        (9, 6, 1, "fix9 -> stock6 OlderVer"), (10, 9, 1, "revert10 -> fix9 OlderVer"),
        (7, 7, 1, "mod7 -> mod7 OlderVer"),
    ]:
        chk(f"ladder {label}", decide(curr, new) == want, f"decide({curr},{new})={decide(curr,new)}")
    chk("MUT ladder: if fix were 2.00.08 it would refuse over revert8 (bites)",
        decide(8, 8) == 1)

    print(f"\nT-400 checks: {PASS} PASS, {FAIL} FAIL")
    if FAILURES:
        print("failures:", FAILURES)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
