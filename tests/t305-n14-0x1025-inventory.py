#!/usr/bin/env python3
"""T-305 N14 controls: the 0x1025 P1=1 side-effect inventory (T-232).

Sub-negatives under audit
 (a) "no other callee touches REC" (all 15 inspected; none loads a record literal)
 (b) "nothing writes the record after the save"
 (c) "no other caller of ResetUIDefaultSetting (one direct BL, zero pointer words)"
The committed script scripts/disassembly/t232_language_incident.py does NOT
implement (a)-(c): its C3/C4 checks pin the 15 BL sites and look for REC
literals only inside the case body [0x405CAB14,0x405CAD84); the caller census
for 0x404D95EC and the callee inspection are prose (report §2, §7 N1).

Own scanners (capstone 5.0.7 decode, own CFG), with planted controls:
 (c) any-condition B/BL/BLX(imm) to 0x404D95EC, aligned literal 0x404D95EC/ED,
     ADR and MOVW/MOVT formation, over the whole APP.
 (a,b) recursive-descent closure (direct B/BL, depth <= 3) from each of the
     15 call targets; every LDR-literal value in [REC-0x100, REC+0x400) and
     every BL to a known REC API (load/save/getters/boot getter) is listed.
Blind: blx/ldr-pc through registers, REC passed as an argument, a pointer to
REC loaded from another global, Thumb, closure depth > 3.
"""
import importlib.util
import os
import sys

import capstone
from capstone import arm_const as AC

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # never leave caches beside imported originals
spec = importlib.util.spec_from_file_location("t305c", os.path.join(HERE, "t305-common.py"))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
MD.detail = True

REC, REC_SIZE = 0x40E4DF02, 0x400
RESET_UI = 0x404D95EC
REC_API = {0x40125E4C: "COLDDATA_SAVE", 0x40125D94: "COLDDATA_LOAD", 0x40125D58: "get+0xC4",
           0x401252B8: "get+0xC0", 0x405219A0: "boot record getter"}
ARM_CALLS = [(0x405CAB48, 0x40125E4C), (0x405CAB50, 0x40041C44), (0x405CAB60, 0x40041BE8),
             (0x405CAB78, 0x40127D00), (0x405CAB84, 0x40127BFC), (0x405CAB90, 0x40127174),
             (0x405CABB4, 0x40535DE4), (0x405CABBC, 0x40535FBC), (0x405CABC8, 0x405AEE70),
             (0x405CABE4, 0x40535FBC), (0x405CABF0, 0x404D95EC), (0x405CABFC, 0x40041E5C),
             (0x405CAC08, 0x40041EB4), (0x405CAC14, 0x40041AB4), (0x405CAC1C, 0x405CA5DC)]


def dec(b, va):
    if not (C.VA <= va < C.VA + len(b) - 3):
        return None
    return next(MD.disasm(b[va - C.VA:va - C.VA + 4], va), None)


def closure(b, entry, depth=3, budget=20000):
    """Return (rec_literals, rec_api_calls, functions_visited, unresolved_indirect)."""
    lits, api, seen_f, indirect = [], [], set(), 0
    todo = [(entry, 0)]
    while todo and len(seen_f) < 3000:
        f, d = todo.pop()
        if f in seen_f:
            continue
        seen_f.add(f)
        if f in REC_API:
            api.append((hex(f), REC_API[f]))
            continue
        seen, work = set(), [f]
        while work and len(seen) < budget:
            va = work.pop()
            if va in seen:
                continue
            seen.add(va)
            i = dec(b, va)
            if i is None:
                continue
            cond = i.cc not in (AC.ARM_CC_AL, AC.ARM_CC_INVALID)
            if i.id == AC.ARM_INS_BL and i.operands[0].type == AC.ARM_OP_IMM:
                t = i.operands[0].imm
                if t in REC_API:
                    api.append((hex(va), REC_API[t]))
                elif d < depth:
                    todo.append((t, d + 1))
                work.append(va + 4)
                continue
            if i.id == AC.ARM_INS_B:
                work.append(i.operands[0].imm)
                if cond:
                    work.append(va + 4)
                continue
            if i.id == AC.ARM_INS_BLX and i.operands[0].type == AC.ARM_OP_REG:
                indirect += 1
                work.append(va + 4)
                continue
            if i.id == AC.ARM_INS_LDR and i.operands[1].type == AC.ARM_OP_MEM and i.operands[1].mem.base == AC.ARM_REG_PC:
                pool = va + 8 + i.operands[1].mem.disp
                if C.VA <= pool < C.VA + len(b) - 3:
                    v = C.w32(b, pool)
                    if REC - 0x100 <= v < REC + REC_SIZE:
                        lits.append((hex(va), hex(v)))
            _, wr = i.regs_access()
            if AC.ARM_REG_PC in wr or i.id == AC.ARM_INS_BX:
                if cond:
                    work.append(va + 4)
                continue
            work.append(va + 4)
    return lits, api, len(seen_f), indirect


def rec_stores(b, lits):
    out = []
    for site, _v in lits:
        va = int(site, 16)
        rt = dec(b, va).operands[0].reg
        for k in range(1, 33):
            i = dec(b, va + 4 * k)
            if i is None:
                break
            _, wr = i.regs_access()
            if i.mnemonic.startswith("str") and i.operands[-1].type == AC.ARM_OP_MEM and i.operands[-1].mem.base == rt:
                out.append((hex(i.address), i.mnemonic, i.op_str))
            if rt in wr or i.id in (AC.ARM_INS_BL, AC.ARM_INS_BX) or (AC.ARM_REG_PC in wr):
                break
    return out


def reset_refs(b):
    return (C.branch_sites(b, RESET_UI), C.lit_words(b, RESET_UI) + C.lit_words(b, RESET_UI + 1),
            [va for va, v in C.adr_values(b) if v in (RESET_UI, RESET_UI + 1)],
            [va for va, _, v in C.movw_movt_values(b) if v in (RESET_UI, RESET_UI + 1)])


def main():
    R = C.Report()
    app = C.load("app")
    R.check("arm BL sites/targets as pinned", all(C.btarget(C.w32(app, s), s) == t for s, t in ARM_CALLS))

    # (c) controls + census
    p = bytearray(app)
    C.put32(p, 0x40500000, 0x1B000000 | (((RESET_UI - 0x40500008) >> 2) & 0xFFFFFF))     # blne
    C.put32(p, 0x40500010, RESET_UI + 1)                                                  # thumb-bit literal
    br, lit, adr, mw = reset_refs(bytes(p))
    R.check("ctrl(c) planted conditional BL found", 0x40500000 in br, str([hex(x) for x in br]))
    R.check("ctrl(c) planted literal (+1) found", 0x40500010 in lit)
    br, lit, adr, mw = reset_refs(app)
    R.check("(c) ResetUIDefaultSetting: exactly one branch site 0x405CABF0; no literal/ADR/MOVW-MOVT",
            br == [0x405CABF0] and lit == [] and adr == [] and mw == [],
            "br=%s lit=%s adr=%s mw=%s" % ([hex(x) for x in br], lit, adr, mw))

    # (a,b) control: plant ldr r0,=REC in callee 6's entry area of a copy
    callee6 = 0x40127174
    p = bytearray(app)
    C.put32(p, callee6, 0xE59F0000)            # ldr r0,[pc,#0] -> pool at callee6+8
    C.put32(p, callee6 + 8, REC)
    lits, api, nf, ind = closure(bytes(p), callee6)
    R.check("ctrl(a) planted REC literal in a callee is found", any(v == hex(REC) for _, v in lits), str(lits))

    print("INFO per-callee closure (depth<=3): REC literals / REC-API calls / functions / indirect blx")
    others_clean = True
    for k, (site, tgt) in enumerate(ARM_CALLS, 1):
        lits, api, nf, ind = closure(app, tgt)
        print("INFO  #%2d 0x%08X: lits=%s api=%s funcs=%d blx_reg=%d" % (k, tgt, lits, api, nf, ind))
        if k not in (1, 11) and (lits or api):
            others_clean = False
    R.check("(a) no callee other than #1 (save) and #11 (reset) reaches a REC literal or REC API (depth<=3)",
            others_clean)
    # (b) inside #11's closure: is any REC-literal base used as a STORE base (straight line, 32 words)?
    lits, _, _, _ = closure(app, RESET_UI)
    p = bytearray(app)
    C.put32(p, 0x40125270, 0xE1C306B8)          # planted: strh r0,[r3,#0x68] after ldr r3,=REC
    planted = rec_stores(bytes(p), lits)
    R.check("ctrl(b) planted REC-based strh is found", ("0x40125270", "strh", "r0, [r3, #0x68]") in planted, str(planted))
    stores = rec_stores(app, lits)
    print("INFO (b) REC-based stores near #11-closure REC loads:", stores)
    R.check("(b) no straight-line REC-based store in #11's closure (reads only)", stores == [], str(stores))
    return R.finish()


if __name__ == "__main__":
    sys.exit(main())
