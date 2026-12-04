#!/usr/bin/env python3
"""T-305 N1 control: ":DEF_FW1 is never tried automatically; its only literal
references are the token table and three BootInfo string compares".

Scanner under audit: tests/t297-validation.py lit_refs() (aligned whole-word
equality over the UPD) asserted == [0x4000FC00, 0x4001BE64, 0x4001D010,
0x4001DBE0] (check DE.fw1refs).  Re-invoked unchanged on planted copies:
  P1 extra aligned literal 0x4009372B          -> must bite
  P2 movw/movt r0,#0x4009372B                  -> BLIND (expected)
  P3 add r0,pc,#imm (ADR) yielding 0x4009372B  -> BLIND (expected)
then an own widened scan (MOVW/MOVT pairs, ADR, any-alignment byte search,
and the same for :DEF_FW2) is run on the original UPD.
"""
import importlib.util
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # never leave caches beside imported originals
spec = importlib.util.spec_from_file_location("t305c", os.path.join(HERE, "t305-common.py"))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
T = C.import_test("t297-validation.py", "t297n1")
FW1, FW2 = 0x4009372B, 0x4008F044
BASE = [0x4000FC00, 0x4001BE64, 0x4001D010, 0x4001DBE0]


def main():
    R = C.Report()
    upd = C.load("upd")
    R.check("t297 lit_refs on original", T.lit_refs(C.MemSlice(upd), FW1) == BASE)
    p = bytearray(upd); C.put32(p, 0x40050000, FW1)
    R.check("P1 planted literal -> lit_refs bites", T.lit_refs(C.MemSlice(bytes(p)), FW1) != BASE)
    p = bytearray(upd); C.put32(p, 0x40050000, 0xE303072B); C.put32(p, 0x40050004, 0xE3440009)
    R.check("P2 planted movw/movt -> lit_refs BLIND", T.lit_refs(C.MemSlice(bytes(p)), FW1) == BASE)
    R.check("P2 own movw/movt scan bites", [va for va, _, v in C.movw_movt_values(bytes(p)) if v == FW1] == [0x40050004])
    adr_va = (FW1 - 8 - 7) & 0xFFFFFFFC                # ADR with a small rot-0 immediate
    imm = FW1 - (adr_va + 8)
    p = bytearray(upd); C.put32(p, adr_va, 0xE28F0000 | imm)
    R.check("P3 planted ADR -> lit_refs BLIND", T.lit_refs(C.MemSlice(bytes(p)), FW1) == BASE, "adr at 0x%08X imm %d" % (adr_va, imm))
    R.check("P3 own ADR scan bites", [va for va, v in C.adr_values(bytes(p), adr_va, adr_va + 4) if v == FW1] == [adr_va])
    for name, v in ((":DEF_FW1", FW1), (":DEF_FW2", FW2)):
        mw = [hex(va) for va, _, x in C.movw_movt_values(upd) if x == v]
        adr = [hex(va) for va, x in C.adr_values(upd) if x == v]
        pk = struct.pack("<I", v)
        anyal = [hex(C.VA + i) for i in range(len(upd) - 3) if upd[i:i + 4] == pk]
        R.check("widened %s: no MOVW/MOVT, no ADR, literals only at aligned sites" % name,
                mw == [] and adr == [] and all(int(x, 16) % 4 == 0 for x in anyal),
                "movw/movt=%s adr=%s any-align=%s" % (mw, adr, anyal))
    return R.finish()


if __name__ == "__main__":
    sys.exit(main())
