"""T-079: find literal-pool references to a target VA and classify adjacent uses.

Deterministic, read-only, offline. Usage:
  python3 t079_xref.py TARGET_HEX [--slice upd|app] [--ctx N]

Step 1: locate every 4-byte-aligned word equal to TARGET.
Step 2: at every 4-byte-aligned address, try to decode one ARM instruction; if it is
        `ldr Rt, [pc, #disp]` and (addr+8+disp) is one of the located words, report.
        (Per-address decode avoids capstone's stop-at-first-invalid behaviour.)
Step 3: print N instructions of context around each user and flag STR/STRB/BLX in it.
"""
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from t079_lib import BASE, UPD, UPD_SHA, APP, APP_SHA, load

SLICES = {"upd": (UPD, UPD_SHA), "app": (APP, APP_SHA)}


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit("usage: t079_xref.py TARGET_HEX [upd|app] [ctx]")
    target = int(args[0], 16)
    which = args[1] if len(args) > 1 else "upd"
    ctx = int(args[2]) if len(args) > 2 else 0
    path, sha = SLICES[which]
    data = load(path, sha)
    w = target.to_bytes(4, "little")

    hits = [off for off in range(0, len(data) - 3, 4) if data[off:off + 4] == w]
    print("literal occurrences of 0x%08x in %s: %d" % (target, which, len(hits)))
    for o in hits:
        print("   pool word at 0x%08x (file 0x%x)" % (BASE + o, o))
    hit_vas = {BASE + o for o in hits}

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    users = []
    for off in range(0, len(data) - 3, 4):
        chunk = data[off:off + 4]
        insns = list(md.disasm(chunk, BASE + off))
        if len(insns) != 1:
            continue
        ins = insns[0]
        if ins.mnemonic != "ldr" or len(ins.operands) != 2:
            continue
        if ins.operands[1].type != 3:
            continue
        mem = ins.operands[1].mem
        if md.reg_name(mem.base) != "pc" or mem.index != 0:
            continue
        tgt = (ins.address + 8 + mem.disp) & 0xFFFFFFFF
        if tgt in hit_vas:
            users.append(ins.address)

    print("pc-relative loads of those literals: %d" % len(users))
    for a in users:
        print("  0x%08x loads [one of the pool words]" % a)
    if ctx:
        for a in users:
            start = max(BASE, a - 4 * ctx)
            print("--- context around 0x%08x ---" % a)
            for ins in md.disasm(data[start - BASE:start - BASE + 4 * (2 * ctx + 1)], start):
                mark = ""
                if ins.mnemonic in ("str", "strb", "strh", "blx", "bl", "bx"):
                    mark = "   <== side-effect/call"
                print("  0x%08x  %-8s %s%s" % (ins.address, ins.mnemonic, ins.op_str, mark))
    return users


if __name__ == "__main__":
    main()
