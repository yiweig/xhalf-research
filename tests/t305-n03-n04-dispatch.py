#!/usr/bin/env python3
"""T-305 N3 + N4 controls (T-302 V1b / V1d).

N3  "the media dispatch has no conditional after the boot attempt: all four
     arms `b 0x40000D04`, and no backward branch in [0x40000C70,0x40000D10)".
N4  "a bad NAND RSV header reaches the card path without any boot attempt:
     the automatic-boot blx (0x4001BE44) lies in the interval skipped by
     0x4001BD54".

Method
 * Re-invoke the ORIGINAL tests/t302-validation.py check_v1() (imported; its
   UPD global swapped for an in-memory copy) on the original bytes and on
   planted copies:
     P1 backward `b 0x40000C70` planted at 0x40000D00     -> must FAIL V1b (bites)
     P2 conditional `bne 0x40000C70` replacing the arm B   -> must FAIL V1a
     P3 `pop {pc}` (non-immediate PC write) at 0x40000D00 -> V1b BLIND (documents)
     P4 bad-RSV bne retargeted to 0x4001BE34 (before blx)  -> must FAIL V1d
 * Widened own scan (capstone 5.0.7 classes, not t302's decoder): every word
   in [0x40000C70,0x40000D10) is classified; any PC-writing instruction other
   than B/BL immediate, and any backward B/Bcc/BL, is a hit.  Controls P1/P3
   must be hit by it.
 * N4 path trace: the instruction sequence executed after the taken branch at
   0x4001BD54, following returns by their proven link sites, is listed and
   every call on it is classified.  Calls on the path must be only the log
   printf 0x4007AC04.
Read-only; planted copies live only in memory.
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
LO, HI = 0x40000C70, 0x40000D10


def enc_b(va, target, cond=0xE, link=0):
    off = ((target - (va + 8)) >> 2) & 0xFFFFFF
    return (cond << 28) | (0b101 << 25) | (link << 24) | off


def insn(b, va):
    return next(MD.disasm(b[va - C.VA:va - C.VA + 4], va))


def writes_pc(i):
    if i.id in (AC.ARM_INS_B, AC.ARM_INS_BL):
        return False                     # immediate branches handled separately
    if i.id in (AC.ARM_INS_BX, AC.ARM_INS_BLX, AC.ARM_INS_BXJ):
        return True
    _, wr = i.regs_access()
    return AC.ARM_REG_PC in wr or any(
        o.type == AC.ARM_OP_REG and o.reg == AC.ARM_REG_PC and o.access & capstone.CS_AC_WRITE
        for o in i.operands)


def widened(b):
    hits = []
    for va in range(LO, HI, 4):
        i = insn(b, va)
        if i.id in (AC.ARM_INS_B, AC.ARM_INS_BL):
            if i.operands[0].imm <= va:
                hits.append((va, "backward " + i.mnemonic))
        elif writes_pc(i):
            hits.append((va, "pc-write " + i.mnemonic + " " + i.op_str))
    return hits


def main():
    R = C.Report()
    upd = C.load("upd")

    f0 = C.t302_run(upd, ["check_v1"])
    R.check("t302.V1 on original", f0 == [], str(f0))

    p1 = bytearray(upd); C.put32(p1, 0x40000D00, enc_b(0x40000D00, 0x40000C70))
    f1 = C.t302_run(bytes(p1), ["check_v1"])
    R.check("P1 backward b planted -> V1b bites", any(x.startswith("V1b") for x in f1), str(f1))

    p2 = bytearray(upd); C.put32(p2, 0x40000CDC, enc_b(0x40000CDC, 0x40000D04, cond=0x1))
    f2 = C.t302_run(bytes(p2), ["check_v1"])
    R.check("P2 conditional arm planted -> V1a bites", any(x.startswith("V1a.cond") for x in f2), str(f2))

    p3 = bytearray(upd); C.put32(p3, 0x40000D00, 0xE8BD8000)       # pop {pc}
    f3 = C.t302_run(bytes(p3), ["check_v1"])
    R.check("P3 pop{pc} planted -> V1b BLIND (expected)", not any(x.startswith("V1b") for x in f3),
            "t302 V1b failures=%s (non-immediate PC writes are outside its predicate)" %
            [x for x in f3 if x.startswith("V1b")])

    p4 = bytearray(upd); C.put32(p4, 0x4001BD54, enc_b(0x4001BD54, 0x4001BE34, cond=0x1))
    f4 = C.t302_run(bytes(p4), ["check_v1"])
    R.check("P4 bad-RSV bne retargeted before blx -> V1d bites", any(x.startswith("V1d") for x in f4), str(f4))

    # Widened own scan
    R.check("widen: original range clean", widened(upd) == [], str(widened(upd)))
    R.check("widen: P1 detected", any("backward" in h for _, h in widened(bytes(p1))), str(widened(bytes(p1))))
    R.check("widen: P3 detected", any("pc-write" in h for _, h in widened(bytes(p3))), str(widened(bytes(p3))))
    arms = [(va, insn(upd, va)) for va in (0x40000CDC, 0x40000CE4, 0x40000CEC, 0x40000CF4)]
    R.check("N3 arms: unconditional b 0x40000D04",
            all(i.mnemonic == "b" and i.operands[0].imm == 0x40000D04 for _, i in arms))
    # conditionals between each arm's B target and the card path: D04..D0C
    seq = [insn(upd, va) for va in (0x40000D04, 0x40000D08, 0x40000D0C)]
    R.check("N3 D04..D0C straight-line, only printf call",
            [s.mnemonic for s in seq] == ["ldr", "bl", "mov"] and seq[1].operands[0].imm == 0x4007AC04,
            " | ".join("%s %s" % (s.mnemonic, s.op_str) for s in seq))

    # N4 path trace after the taken bne at 0x4001BD54 (return edges via proven BL sites:
    # 0x4001BF08 bl 0x4001BD44 -> resumes 0x4001BF0C; 0x40000CD8 bl 0x4001BE6C -> 0x40000CDC)
    path = [0x4001BE58, 0x4001BE5C, 0x4001BF0C, 0x4001BF10, 0x4001BF14,
            0x40000CDC, 0x40000D04, 0x40000D08, 0x40000D0C]
    calls = []
    for va in path:
        i = insn(upd, va)
        if i.id in (AC.ARM_INS_BL, AC.ARM_INS_BLX):
            calls.append((va, i.op_str))
    R.check("N4 link sites", insn(upd, 0x4001BF08).operands[0].imm == 0x4001BD44
            and insn(upd, 0x40000CD8).operands[0].imm == 0x4001BE6C)
    R.check("N4 bne 0x4001BD54 -> 0x4001BE58", insn(upd, 0x4001BD54).operands[0].imm == 0x4001BE58
            and insn(upd, 0x4001BD54).cc == AC.ARM_CC_NE)
    R.check("N4 only printf on the bad-RSV path", calls == [(0x40000D08, "#0x4007ac04")], str(calls))
    R.check("N4 blx r0 inside skipped interval", 0x4001BD58 <= 0x4001BE44 < 0x4001BE58
            and insn(upd, 0x4001BE44).mnemonic == "blx" and insn(upd, 0x4001BE44).op_str == "r0")
    # Calls made BEFORE the gate on the NAND arm (not part of the claim; listed for scope)
    pre = [(hex(va), insn(upd, va).op_str) for va in (0x40000C74, 0x40000C78, 0x40000C7C, 0x40000CD4, 0x4001BF00, 0x4001BD4C)]
    print("INFO calls before the RSV gate on the NAND arm:", pre)
    return R.finish()


if __name__ == "__main__":
    sys.exit(main())
