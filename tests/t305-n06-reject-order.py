#!/usr/bin/env python3
"""T-305 N6 control: "a rejected container returns before any write-shaped call".

T-302's evidence (V2 "No write before the guard") is a direct-BL census over
[0x4001831C, 0x40018420) -- it covers the CHECKSUM reject only.  The §1 row
generalises it to every reject.  This script tests the general form.

Method (own, capstone 5.0.7 decode + own CFG):
 * Recursive-descent CFG of the ISP engine from its entry 0x4001831C:
   B/Bcc edges, conditional fall-through, BL/BLX fall-through (callee assumed
   to return), the two `ldrls pc,[pc,r5,lsl #2]` jump tables, returns on any
   PC-writing pop/ldm/bx.
 * Device-op call sites: `blx Rx` where Rx was loaded from [Ry,#0x60] in the
   preceding 8 words and r0 was set by `mov r0,#k` there -> "op k".  Plus the
   direct FW worker call `bl 0x400176CC` (T-302 §3 stage 4).
 * For each reject site R the set of nodes on some entry->R path
   (reachable-from-entry AND reaches-R) is computed and the op calls on it
   listed.  Write-shaped ops per T-302 §3: op 1 (disk image write), op 2/3/6
   (FW image write / header), op 7 (DRAM parameters), worker 0x400176CC.
 * Controls: (a) a synthetic 6-instruction function with a planted op-3 call
   before its reject must be reported; (b) on the real engine the checksum
   reject must report NO write-shaped op (the scoped T-302 claim).
Path existence is an over-approximation (path feasibility is not modelled);
a write on an entry->reject path is evidence the general wording is unsafe,
not proof of a concrete execution.
"""
import importlib.util
import os
import struct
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

WRITE_OPS = {1, 2, 3, 6, 7}
WORKER = 0x400176CC


def dec(b, va):
    return next(MD.disasm(b[va - C.VA:va - C.VA + 4], va), None)


def cfg(b, entry, lo, hi):
    succ, todo = {}, [entry]
    while todo:
        va = todo.pop()
        if va in succ or not (lo <= va < hi):
            continue
        i = dec(b, va)
        if i is None:
            succ[va] = []
            continue
        cond = i.cc not in (AC.ARM_CC_AL, AC.ARM_CC_INVALID)
        s = []
        _, wr = i.regs_access()
        if i.id == AC.ARM_INS_B:
            s = [i.operands[0].imm] + ([va + 4] if cond else [])
        elif i.id in (AC.ARM_INS_BL, AC.ARM_INS_BLX):
            s = [va + 4]
        elif i.id == AC.ARM_INS_LDR and i.operands[0].reg == AC.ARM_REG_PC and "lsl #2" in i.op_str:
            prev = dec(b, va - 4)                       # cmp rX,#n bounds the table
            n = prev.operands[1].imm + 1
            s = [C.w32(b, va + 8 + 4 * k) for k in range(n)] + ([va + 4] if cond else [])
        elif AC.ARM_REG_PC in wr or i.id == AC.ARM_INS_BX:
            s = [va + 4] if cond else []                # return
        else:
            s = [va + 4]
        succ[va] = s
        todo.extend(s)
    return succ


def op_calls(b, succ):
    out = {}
    for va in succ:
        i = dec(b, va)
        if i is None:
            continue
        if i.id == AC.ARM_INS_BL and i.operands[0].imm == WORKER:
            out[va] = "worker"
        if i.id == AC.ARM_INS_BLX and i.operands[0].type == AC.ARM_OP_REG:
            rx = i.operands[0].reg
            via60, op, seen_rx, seen_r0 = False, None, False, False
            for k in range(1, 9):                       # nearest earlier writer decides
                p = dec(b, va - 4 * k)
                if p is None or p.id in (AC.ARM_INS_B, AC.ARM_INS_BL, AC.ARM_INS_BLX):
                    break
                _, pw = p.regs_access()
                if not seen_rx and rx in pw:
                    seen_rx = True
                    via60 = (p.id == AC.ARM_INS_LDR and p.operands[1].type == AC.ARM_OP_MEM
                             and p.operands[1].mem.base != AC.ARM_REG_PC and p.operands[1].mem.disp == 0x60)
                if not seen_r0 and AC.ARM_REG_R0 in pw:
                    seen_r0 = True
                    if p.id == AC.ARM_INS_MOV and p.operands[1].type == AC.ARM_OP_IMM:
                        op = p.operands[1].imm
            if via60 and op is not None:
                out[va] = op
    return out


def on_paths(succ, entry, target):
    pred = {}
    for a, ss in succ.items():
        for s in ss:
            pred.setdefault(s, set()).add(a)
    back, todo = set(), [target]
    while todo:
        v = todo.pop()
        if v in back:
            continue
        back.add(v)
        todo.extend(pred.get(v, ()))
    return back                                     # all are reachable from entry by construction


def main():
    R = C.Report()
    upd = C.load("upd")

    # Control (a): synthetic function, planted op-3 call before a reject.
    syn = bytearray(0x40)
    words = [0xE5912060,   # ldr r2,[r1,#0x60]
             0xE3A00003,   # mov r0,#3
             0xE12FFF32,   # blx r2          <- planted write-shaped op 3
             0xE3A05008,   # mov r5,#8       <- "reject"
             0xE8BD8000]   # pop {pc}
    for k, w in enumerate(words):
        struct.pack_into("<I", syn, 4 * k, w)
    syn = bytes(syn)
    s_syn = cfg(syn, C.VA, C.VA, C.VA + len(syn))
    calls = op_calls(syn, s_syn)
    hit = {v: o for v, o in calls.items() if v in on_paths(s_syn, C.VA, C.VA + 12)}
    R.check("ctrl(a) planted op-3 before reject is reported", hit == {C.VA + 8: 3}, str(hit))
    syn2 = bytearray(syn); struct.pack_into("<I", syn2, 4, 0xE3A00005)      # op 5 (read)
    calls2 = op_calls(bytes(syn2), s_syn)
    R.check("ctrl(a') read op 5 classified non-write", set(calls2.values()) == {5}, str(calls2))

    lo, hi, entry = 0x4001831C, 0x4001A20C, 0x4001831C
    succ = cfg(upd, entry, lo, hi)
    calls = op_calls(upd, succ)
    print("INFO engine CFG nodes=%d op-call sites=%d ops=%s" % (len(succ), len(calls),
          sorted({str(o) for o in calls.values()})))
    rejects = {"checksum rc9": 0x40018418, "storage-type rc0x14": 0x4001A180,
               "size-fit rc8 (FW)": 0x40018AC8, "DRAM magic rc0xF": 0x40019C88}
    for name, site in rejects.items():
        R.check("reject site reachable: " + name, site in succ, hex(site))
        nodes = on_paths(succ, entry, site)
        w = sorted((hex(v), o) for v, o in calls.items() if v in nodes and (o == "worker" or o in WRITE_OPS))
        print("INFO %-22s write-shaped calls on some entry->reject path: %s" % (name, w))
        if name == "checksum rc9":
            R.check("ctrl(b) checksum reject: no write-shaped call before it (T-302 scoped claim)", w == [], str(w))
        if name == "DRAM magic rc0xF":
            R.check("general N6 wording: DRAM reject has write-shaped calls on entry->reject paths",
                    len(w) > 0, "N6-as-worded FAILS if true")
    # Same question with the 3-attempt retry back edge (0x4001A0D4 -> 0x400186C8) removed,
    # i.e. first-attempt ordering only.
    s1 = {a: [t for t in ss if not (a == 0x4001A0D4 and t == 0x400186C8)] for a, ss in succ.items()}
    R.check("retry back edge present", 0x400186C8 in succ.get(0x4001A0D4, []))
    for name in ("size-fit rc8 (FW)", "DRAM magic rc0xF"):
        nodes = on_paths(s1, entry, rejects[name])
        w = sorted((hex(v), o) for v, o in calls.items() if v in nodes and (o == "worker" or o in WRITE_OPS))
        print("INFO first attempt only: %-18s write-shaped calls before reject: %s" % (name, w))
        if name.startswith("size-fit"):
            R.check("first attempt: no write before " + name, w == [], str(w))
        else:
            R.check("first attempt: write-shaped calls precede " + name, len(w) > 0, str(w))
    return R.finish()


if __name__ == "__main__":
    sys.exit(main())
