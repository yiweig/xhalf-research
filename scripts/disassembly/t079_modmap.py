"""T-079: map module file-name strings to the code that references them.

Usage: python3 t079_modmap.py [upd|app]

Finds printable '*.c' strings, then finds every pc-relative literal load whose
pool word equals that string VA, printing the referencing code addresses.
Deterministic, read-only.
"""
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from t079_lib import BASE, UPD, UPD_SHA, APP, APP_SHA, load, u32

SLICES = {"upd": (UPD, UPD_SHA), "app": (APP, APP_SHA)}


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "upd"
    path, sha = SLICES[which]
    data = load(path, sha)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True

    str_vas = {}
    for m in re.finditer(rb"[ -~]{4,}\.c\b", data):
        str_vas[BASE + m.start()] = m.group().decode()

    # index all pc-relative literal loads once
    loads = {}  # literal target VA -> [code addrs]
    for off in range(0, len(data) - 3, 4):
        insns = list(md.disasm(data[off:off + 4], BASE + off))
        if len(insns) != 1:
            continue
        ins = insns[0]
        if ins.mnemonic != "ldr" or len(ins.operands) != 2 or ins.operands[1].type != 3:
            continue
        mem = ins.operands[1].mem
        if md.reg_name(mem.base) != "pc" or mem.index != 0:
            continue
        lit = ins.address + 8 + mem.disp
        val = u32(data, lit)
        if val is not None:
            loads.setdefault(val, []).append(ins.address)

    for sva in sorted(str_vas):
        users = loads.get(sva, [])
        if users:
            print("0x%08x %-32s <- %s" % (
                sva, str_vas[sva],
                ", ".join("0x%08x" % u for u in sorted(users)[:12])))


if __name__ == "__main__":
    main()
