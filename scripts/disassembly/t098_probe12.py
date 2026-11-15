#!/usr/bin/env python3
"""T-098 probe 12: negative controls + caller arguments for the endpoint helpers.
Establishes that r0 in 0x400560A0 / 0x40056164 / 0x40056220 is an ENDPOINT NUMBER."""
import sys
sys.path.insert(0, "scripts/disassembly")
from t098_lib import (load, w, dis, check, FAIL, APP_BASE, scan_code_refs,
                      scan_literal_refs, mov_imm)

buf = load()


def arg_before(site, reg=0, back=6):
    for k in range(1, back + 1):
        va = site - 4 * k
        mi = mov_imm(w(buf, va))
        if mi and mi[0] == reg:
            return va, mi[1]
    return None, None


for fn in (0x400560A0, 0x40056164, 0x40056220, 0x4005626C, 0x400562D4, 0x40055E04):
    print("\n=== 0x%08X ===" % fn)
    print("  direct:", ["%08X" % s for s in scan_code_refs(buf, fn)])
    print("  literal:", ["%08X" % s for s, sl in scan_literal_refs(buf, fn)])
    for s in scan_code_refs(buf, fn):
        v, val = arg_before(s)
        print("     %08X r0 <- %s" % (s, ("#0x%X @%08X" % (val, v)) if v else "not immediate"))

print("\n%d failure(s)" % FAIL)
sys.exit(1 if FAIL else 0)
