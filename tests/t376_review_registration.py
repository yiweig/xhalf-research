#!/usr/bin/env python3
"""T-376 Step 2 — the review-view registration hunt, re-derived from the bytes.

Static, read-only, hash-pinned.  Asserts the Step 2 facts against the rebuilt
index and the raw slice:

  A. The L2 arm [0x4041C8CC, 0x4041D08C): the open orchestrator call at
     0x4041C984, the sub-LCD film-sim draw call at 0x4041CD7C
     (PB_DrawFilmSimuFilter 0x405621D4) with a freshly zeroed 0x1AC-byte
     local PB context, the [buf+0x1A0] == 0x29 gate in FUN_40561F64, and
     the index-0 (PRO/Provia) table selection.  NO store to 0x413B5B94, NO
     SnapOneHold_Create call.
  B. The 8 formerly-unindexed 0x413B5B94 store sites: new containment, the
     stored values (fixed nodes 0x413CAEAC / 0x413CAD20 / 0x413CB274, a
     table-selected node, and two link-advances), and that none installs a
     code pointer at a node's +0x20.
  C. SnapOneHold_Create (0x404A04F8): index + raw callers, and the negative
     that it stores no code pointer (T-344 reproduced over its full extent).
  D. The [node+0x20] installers that DO exist statically
     (0x405BE2DC's callback set and 0x404E3BAC's dispatch), with the
     one-level negative that none of the installed callbacks reaches
     PB_DrawFilmSimuFilter / FUN_40561F64 directly.

Usage: .venv/bin/python3 tests/t376_review_registration.py
"""
from __future__ import annotations

import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
VA = 0x40000000
FAILS = []


def chk(name, ok, extra=""):
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


def main():
    sl = xhalf.load_slice("app")
    idx = xhalf.FunctionIndex()
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    data = sl.read(0, sl.size)

    def w(va):
        return struct.unpack_from("<I", data, va - VA)[0]

    def dis(lo, hi):
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        md.detail = True
        return list(md.disasm(data[lo - VA:hi - VA], lo))

    def ins_at(va):
        return next(iter(dis(va, va + 4)), None)

    def rn(reg):
        name = md.reg_name(reg)
        fixed = {"sp": 13, "lr": 14, "pc": 15, "fp": 11, "ip": 12, "sl": 10, "sb": 9}
        if name in fixed:
            return fixed[name]
        return int(name[1:]) if name.startswith("r") and name[1:].isdigit() else -1

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    def target(va):
        """Any A32 direct branch target (B/BL/BLX/cond), via xhalf's decoder."""
        ww = w(va)
        try:
            return xhalf.branch_target(ww, va)
        except xhalf.DecodeError:
            return None

    def literal_value(va):
        ins = ins_at(va)
        if ins is None or ins.mnemonic != "ldr" or "pc" not in ins.op_str:
            return None
        mem = ins.operands[1].mem
        pool = ins.address + 8 + (mem.disp if (w(ins.address) >> 23) & 1 else -mem.disp)
        return w(pool), pool

    # =====================================================================
    # A. the L2 arm
    # =====================================================================
    print("\n# A. L2 arm [0x4041C8CC, 0x4041D08C)")
    arm_lo, arm_hi = 0x4041C8CC, 0x4041D08C
    chk("arm entry reached by beq 0x4041C8CC @0x4041ABFC",
        target(0x4041ABFC) == 0x4041C8CC, "0x%08X" % w(0x4041ABFC))
    chk("arm ends with b 0x4041F86C @0x4041D08C",
        target(0x4041D08C) == 0x4041F86C, "0x%08X" % w(0x4041D08C))
    chk("BL 0x404470BC @0x4041C984 (the D1 caller)",
        target(0x4041C984) == 0x404470BC, "0x%08X" % w(0x4041C984))
    chk("BL 0x405621D4 (PB_DrawFilmSimuFilter) @0x4041CD7C",
        target(0x4041CD7C) == 0x405621D4, "0x%08X" % w(0x4041CD7C))
    # the local PB context: memset(sp+0x14C, 0, 0x1AC) then memcpy
    seq = {ins.address: ins for ins in dis(0x4041CD28, 0x4041CD80)}
    chk("memset(sp+0x14C, 0, 0x1AC) via 0x4000CDF0 @0x4041CD34 "
        "(the zero comes from r6, set to 0 by `subs r6,r0,#0` @0x4041CD14 + beq)",
        target(0x4041CD34) == 0x4000CDF0
        and "r1, r6" in seq[0x4041CD28].op_str
        and "#0x1ac" in seq[0x4041CD2C].op_str
        and "sp, #0x14c" in seq[0x4041CD30].op_str
        and target(0x4041CD18) == 0x4041CD28)
    chk("memcpy(sp+0x22A, *(0x40D65424)+0xCA, 0x1E) @0x4041CD4C",
        target(0x4041CD4C) == 0x40008B8C and "#0x1e" in seq[0x4041CD48].op_str)
    # frame geometry: FUN_4041AB6C sub sp,#0x2F8 -> buf+0x1A0 = sp+0x2EC
    chk("FUN_4041AB6C entry prologue push {r4-r8,lr}", (w(0x4041AB6C) >> 16) == 0xE92D
        and (w(0x4041AB6C) & 0x4000) != 0, "0x%08X" % w(0x4041AB6C))
    sub_at = [a for a in range(0x4041AB6C, 0x4041ABC0, 4) if w(a) == 0xE24DDFBE]
    chk("FUN_4041AB6C sub sp,#0x2F8", bool(sub_at),
        str([hex(a) for a in sub_at]))
    chk("buffer +0x1A0 = sp+0x2EC stays inside the frame (0x2EC < 0x2F8)", 0x2EC < 0x2F8)
    # the converter gate
    chk("FUN_40561F64: ldrb r3,[r0,#0x1A0]", w(0x40561F64) == 0xE5D031A0,
        "0x%08X" % w(0x40561F64))
    chk("FUN_40561F64: cmp r3,#0x29", w(0x40561F68) == 0xE3530029,
        "0x%08X" % w(0x40561F68))
    chk("FUN_40561F64: bxne lr", w(0x40561F6C) == 0x112FFF1E,
        "0x%08X" % w(0x40561F6C))
    chk("converter source *(0x40E0F51C) via pool 0x405621C8 = 0x40E0F514",
        literal_value(0x40561F70) == (0x40E0F514, 0x405621C8),
        str(literal_value(0x40561F70)))
    # PB_DrawFilmSimuFilter flow
    chk("PB_DrawFilmSimuFilter: bl FUN_40561F64 @0x40562214",
        target(0x40562214) == 0x40561F64)
    chk("PB_DrawFilmSimuFilter: ldrb r1,[r6,#0x1A0] @0x4056221C", w(0x4056221C) == 0xE5D611A0,
        "0x%08X" % w(0x4056221C))
    chk("PB_DrawFilmSimuFilter: cmp r1,#0x28 @0x40562230", w(0x40562230) == 0xE3510028,
        "0x%08X" % w(0x40562230))
    chk("PB_DrawFilmSimuFilter: tail b 0x402294D4 (FSIM drawer) @0x4056226C",
        target(0x4056226C) == 0x402294D4)
    table = 0x40BD5984
    chk("table[0xFD+0] != 0 -> FSIM drawer branch", sl.read(table - VA + 0xFD, 1)[0] != 0,
        "%d" % sl.read(table - VA + 0xFD, 1)[0])
    chk("table[0x82+0] == 0 -> FSIM icon index 0 (PRO.PNG, T-370 §2.3)",
        sl.read(table - VA + 0x82, 1)[0] == 0)
    # no view-node / SnapOneHold involvement in the arm
    words = struct.unpack_from("<%dI" % ((arm_hi - arm_lo) // 4), data, arm_lo - VA)
    chk("no raw word == 0x413B5B94 in the L2 arm", 0x413B5B94 not in words)
    chk("no raw word == 0x404A04F8 (SnapOneHold_Create) in the L2 arm",
        0x404A04F8 not in words)
    arm_calls = [target(a) for a in range(arm_lo, arm_hi, 4) if target(a)]
    chk("no BL/BLX in the arm targets SnapOneHold_Create", 0x404A04F8 not in arm_calls)
    chk("no BL/BLX in the arm targets 0x404E3BAC ([node+0x20] dispatcher)",
        0x404E3BAC not in arm_calls)

    # =====================================================================
    # B. the 8 formerly-unindexed 0x413B5B94 store sites
    # =====================================================================
    print("\n# B. the 8 formerly-unindexed 0x413B5B94 store sites")
    sites = [0x40451514, 0x4046A5F0, 0x4046A63C, 0x405690C4,
             0x405BA8F0, 0x405BCE48, 0x405BD4C4, 0x405C387C]
    still_unindexed = []
    for s in sites:
        rec = idx.by_addr(s)
        if rec is None:
            still_unindexed.append(s)
            print("  site 0x%08X  unindexed (Ghidra created no function)  word 0x%08X"
                  % (s, w(s)))
        else:
            print("  site 0x%08X  %s @0x%08X  ranges=%d  word 0x%08X"
                  % (s, rec["name"], rec["va"], len(rec["ranges"]), w(s)))
    chk("7 of the 8 sites still lie outside every indexed record (coverage, not multi-range)",
        len(still_unindexed) == 7, str([hex(x) for x in still_unindexed]))
    chk("0x405690C4 is now contained by FUN_404db31c",
        idx.by_addr(0x405690C4) is not None
        and idx.by_addr(0x405690C4)["va"] == 0x404DB31C,
        idx.by_addr(0x405690C4)["name"] if idx.by_addr(0x405690C4) else "None")
    chk("0x405690C4 stores the fixed node 0x413CAEAC",
        literal_value(0x405690B8) == (0x413CAEAC, 0x40569170)
        and ins_at(0x405690C4).mnemonic == "str")
    chk("0x405C387C stores r6 = 0x413CAD20",
        literal_value(0x405C3828)[0] == 0x413CAD20
        and ins_at(0x405C387C).mnemonic == "str")
    for s in (0x405BCE48, 0x405BD4C4):
        loads = []
        for back in range(4, 16, 4):
            lv = literal_value(s - back)
            if lv:
                loads.append(lv[0])
        chk("0x%08X stores the default node 0x413CB274" % s,
            0x413CB274 in loads and ins_at(s).mnemonic == "str", str(loads))
    chk("0x4046A5F0 is *slot = (*slot)->[+0x14]",
        ins_at(0x4046A5EC).op_str.replace(" ", "") == "r2,[r2,#0x14]")
    chk("0x4046A63C is an advance with [new+8] = 1",
        ins_at(0x4046A634).op_str.replace(" ", "") == "r3,[r3,#0x14]"
        and ins_at(0x4046A638).op_str.replace(" ", "") == "r4,[r3,#8]")
    chk("0x40451514 stores a table-selected node at slot-8 (0x413B5B8C)",
        literal_value(0x4045150C) == (0x413B5B8C, 0x4045151C)
        and ins_at(0x40451514).mnemonic == "str")
    # no +0x20 code-pointer store at any of the 8 sites (the stores are at
    # offset 0 or +8 of the slot, never at a node's +0x20)
    disp = []
    for s in sites:
        ins = ins_at(s)
        mem = next((op.mem for op in ins.operands if op.type == ARM_OP_MEM), None)
        disp.append(mem.disp if mem is not None else None)
    chk("no store among the 8 targets a node's +0x20", 0x20 not in disp, str(disp))

    # =====================================================================
    # C. SnapOneHold_Create
    # =====================================================================
    print("\n# C. SnapOneHold_Create (0x404A04F8)")
    callers = idx.callers(0x404A04F8)
    chk("index callers == 4", len(callers) == 4, str([hex(x) for x in callers]))
    raw_sites = []
    for a in range(VA, VA + sl.size, 4):
        ww = w(a)
        if xhalf._is_blx_imm(ww) or (xhalf._is_branch(ww) and ((ww >> 24) & 1)):
            if xhalf.branch_target(ww, a) == 0x404A04F8:
                raw_sites.append(a)
    chk("raw BL/BLX sites == 4", len(raw_sites) == 4, str([hex(x) for x in raw_sites]))
    chk("the L2/SNAP2-BFS blind-spot caller 0x40421D14 is in FUN_40421250",
        idx.by_addr(0x40421D14) is not None
        and idx.by_addr(0x40421D14)["va"] == 0x40421250)
    # T-344: no code pointer stored anywhere in the constructor
    lo, hi = 0x404A04F8, 0x404A08B8
    stored_code = []
    for ins in dis(lo, hi):
        if ins.mnemonic not in ("str", "strh", "strb") or not ins.operands:
            continue
        val = ins.operands[0]
        if val.type != ARM_OP_REG:
            continue
        rt = rn(val.reg)
        for back in range(4, 60, 4):
            prev = ins_at(ins.address - back)
            if prev is None or not prev.operands or prev.operands[0].type != ARM_OP_REG:
                continue
            if rn(prev.operands[0].reg) != rt:
                continue
            if prev.mnemonic == "ldr" and "pc" in prev.op_str:
                lv = literal_value(prev.address)
                if lv and VA <= lv[0] < VA + sl.size:
                    stored_code.append((ins.address, lv[0]))
            break
    chk("SnapOneHold_Create stores no literal code pointer (T-344 reproduced)",
        not stored_code, str(stored_code[:6]))

    # =====================================================================
    # D. the [node+0x20] installers that do exist
    # =====================================================================
    print("\n# D. [node+0x20] installers that exist statically")
    chk("FUN_404E3BAC dispatch ldr r3,[r2,#0x20] @0x404E3BFC",
        w(0x404E3BFC) == 0xE5923020, "0x%08X" % w(0x404E3BFC))
    chk("FUN_404E3BAC blx r3 @0x404E3C08", w(0x404E3C08) == 0xE12FFF33,
        "0x%08X" % w(0x404E3C08))
    chk("0x405BE2DC stores a callback at [node+0x20] @0x405BE308",
        w(0x405BE308) == 0xE5832020, "0x%08X" % w(0x405BE308))
    chk("0x405BE2DC stores a callback at [node+0x20] @0x405BE364",
        w(0x405BE364) == 0xE5832020, "0x%08X" % w(0x405BE364))
    chk("0x405BE2DC dispatches [node+0x20] via blx @0x405BE39C",
        w(0x405BE398) == 0xE5933020 and w(0x405BE39C) == 0xE12FFF33)
    cbs = [0x4059F110, 0x405A5454, 0x405A5878, 0x405A7E98, 0x4059F178]
    fsim_cb = []
    for cb in cbs:
        for a in range(cb, cb + 0x400, 4):
            t = target(a)
            if t in (0x405621D4, 0x40561F64, 0x402294D4, 0x40508FB0):
                fsim_cb.append((cb, a, t))
    chk("none of the 5 [node+0x20] view callbacks reaches the FSIM draw/converter "
        "within one hop", not fsim_cb, str(fsim_cb))

    print("\n%d checks failed" % len(FAILS))
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
