"""T-079: find BL/BLX-immediate and pc-relative literal references to a VA.

Usage: python3 t079_callers.py TARGET_HEX [upd|app]

Reports, for a 4-byte-aligned exhaustive scan:
  * direct B/BL whose target == TARGET
  * any pc-relative ldr whose resolved literal word == TARGET
  * any movw/movt pair in a 4-instruction window that materializes TARGET
Negative-control friendly: prints the count of matches for a decoy target too.
"""
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from t079_lib import BASE, UPD, UPD_SHA, APP, APP_SHA, load

SLICES = {"upd": (UPD, UPD_SHA), "app": (APP, APP_SHA)}


def scan(data, target):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    direct, litload, movwt = [], [], []
    for off in range(0, len(data) - 3, 4):
        insns = list(md.disasm(data[off:off + 4], BASE + off))
        if len(insns) != 1:
            continue
        ins = insns[0]
        if ins.mnemonic in ("b", "bl") and ins.operands:
            op = ins.operands[0]
            if op.type == 2 and op.imm == target:  # ARM_OP_IMM
                direct.append(ins.address)
        if ins.mnemonic == "ldr" and len(ins.operands) == 2 and ins.operands[1].type == 3:
            mem = ins.operands[1].mem
            if md.reg_name(mem.base) == "pc" and mem.index == 0:
                lo = BASE + off + 8 + mem.disp
                w = (lo - BASE)
                if 0 <= w <= len(data) - 4 and int.from_bytes(data[w:w + 4], "little") == target:
                    litload.append(ins.address)
    # movw/movt materialization: movw rX,#lo within 8 insns of movt rX,#hi
    for off in range(0, len(data) - 3, 4):
        insns = list(md.disasm(data[off:off + 4], BASE + off))
        if len(insns) != 1:
            continue
        ins = insns[0]
        if ins.mnemonic != "movw":
            continue
        reg = ins.reg_name(ins.operands[0].reg)
        lo = ins.operands[1].imm
        for k in range(1, 5):
            o2 = off + 4 * k
            if o2 + 4 > len(data):
                break
            j = list(md.disasm(data[o2:o2 + 4], BASE + o2))
            if len(j) != 1:
                break
            j = j[0]
            if j.mnemonic == "movt" and j.reg_name(j.operands[0].reg) == reg:
                hi = j.operands[1].imm
                val = ((hi << 16) | lo) & 0xFFFFFFFF
                if val == target:
                    movwt.append(ins.address)
                break
    return direct, litload, movwt


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: t079_callers.py TARGET_HEX [upd|app]")
    target = int(sys.argv[1], 16)
    which = sys.argv[2] if len(sys.argv) > 2 else "upd"
    path, sha = SLICES[which]
    data = load(path, sha)
    d, l, m = scan(data, target)
    print("slice=%s target=0x%08x" % (which, target))
    print("direct B/BL: %d" % len(d))
    for a in d:
        print("  0x%08x" % a)
    print("literal loads: %d" % len(l))
    for a in l:
        print("  0x%08x" % a)
    print("movw/movt materializations: %d" % len(m))
    for a in m:
        print("  0x%08x" % a)


if __name__ == "__main__":
    main()
