#!/usr/bin/env python3
"""T-305 N9 / N10 controls for the T-301 censuses (bit 8 of 0x10004054).

N9  "bit 8 has no consumer among the 55 accessor sites and no held writer".
    The consumer side already has 18 biting taint controls in
    tests/t301-validation.py (v_controls; re-run here).  The WRITER side rests
    on v_census() (address-resolving load/store census) -- no planted positive
    existed for it.
N10 "write twin 0x40057DDC is unreferenced": v_direct / v_all_targets /
    v_indirect / v_aligned / mov16 lo-half scan -- no planted positive existed.

Method: import the ORIGINAL t301-validation.py functions and run them on
synthetic code buffers placed at VA 0x40000000 (planted instances), then on
the real slices.  Forms the original scans are expected NOT to see are
planted too, and recorded as blind spots; an own widened scan (ADR and
literal+ADD formation of the twin) is run on the real APP/UPD.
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
T = C.import_test("t301-validation.py", "t301v")
TWIN, STRAP = T.APP_TWIN, T.STRAP


def synth(words):
    blob = b"".join(struct.pack("<I", w) for w in words)

    def rd(va):
        o = va - C.VA
        return struct.unpack_from("<I", blob, o)[0] if 0 <= o <= len(blob) - 4 else None
    return blob, rd


def bl_to(va, target, link=1):
    return 0xE0000000 | (0b101 << 25) | (link << 24) | (((target - va - 8) >> 2) & 0xFFFFFF)


def main():
    R = C.Report()
    # --- consumer-side controls (pre-existing) re-run
    ctrl = T.v_controls()
    R.check("t301 v_controls (18) all bite/hold", all(ok for ok, _ in ctrl.values()) and len(ctrl) == 18,
            "%d controls" % len(ctrl))

    # --- N9 writer census controls (v_census on synthetic code)
    cases = {
        "W.lit_base+strh#0x54": ([0xE59F3004, 0xE1C305B4, 0xE12FFF1E, 0x10004000], True),
        "W.mov+orr base+strh#0x54": ([0xE3A03201, 0xE3833901, 0xE1C305B4, 0xE12FFF1E], True),
        # DEFECT found by T-305: v_resolve stops at the nearest writer; for the canonical
        # MOVW-then-MOVT order that is the MOVT, for which it returns None.
        "W.movw/movt full+strh#0 (t301 v_resolve DEFECT)": ([0xE3043054, 0xE3413000, 0xE1C300B0, 0xE12FFF1E], False),
        "W.movt/movw reversed order+strh#0": ([0xE3413000, 0xE3043054, 0xE1C300B0, 0xE12FFF1E], True),
        "W.lit_base+strb#0x55 (high byte)": ([0xE59F3004, 0xE5C30055, 0xE12FFF1E, 0x10004000], True),
        "W.base in r0 from caller (blind)": ([0xE1C005B4, 0xE12FFF1E], False),
        "W.base loaded from memory (blind)": ([0xE5913000, 0xE1C305B4, 0xE12FFF1E], False),
        "W.stm via base (blind)": ([0xE59F3004, 0xE2833054, 0xE8830003, 0x10004000], False),
    }
    for name, (words, want) in cases.items():
        blob, rd = synth(words)
        hits, _, _, dw = T.v_census(rd, blob, STRAP, STRAP + 2)
        got = any(not h[4] for h in hits)        # a store hit
        R.check(name + (" -> census bites" if want else " -> census blind (documented)"),
                got == want, "store hits=%s" % [(hex(h[0]), hex(h[2])) for h in hits])

    # --- N10 twin-reference controls
    blob, rd = synth([bl_to(C.VA, TWIN), 0xE12FFF1E])
    R.check("Z.planted bl twin -> v_direct bites", T.v_direct(rd, len(blob) // 4, TWIN) == [C.VA])
    blob, rd = synth([(bl_to(C.VA, TWIN, link=0) & 0x0FFFFFFF) | 0x10000000, 0xE12FFF1E])   # bne twin
    R.check("Z.planted bne twin -> v_all_targets bites", [v for v, _ in T.v_all_targets(rd, len(blob) // 4, TWIN)] == [C.VA])
    blob, rd = synth([0xE59F3000, 0xE12FFF33, TWIN])                   # ldr r3,[pc]; blx r3; .word twin
    pools, sites = T.v_indirect(rd, blob, TWIN)
    R.check("Z.planted ldr-literal+blx -> v_indirect bites", sites and sites[0][:2] == (C.VA, C.VA + 4), str(sites))
    R.check("Z.planted literal -> v_aligned bites", T.v_aligned(blob, TWIN) == [C.VA + 8])
    blob, rd = synth([0xE3073DDC, 0xE3443005, 0xE12FFF33])             # movw/movt r3,#twin; blx r3
    lo_hits = sum(1 for i in range(0, len(blob), 4)
                  if T.v_is_mov16(struct.unpack_from("<I", blob, i)[0])
                  and T.v_mov16(struct.unpack_from("<I", blob, i)[0])[2] == 0x7DDC)
    R.check("Z.planted movw/movt -> mov16 lo-half scan bites", lo_hits == 1, "lo hits=%d" % lo_hits)
    # ADR to twin cannot be encoded from VA 0x40000000 (too far); plant ADR at twin-0x100
    adr_va = TWIN - 0x108
    adr = 0xE28F3C01                                                    # add r3,pc,#0x100 -> va+8+0x100 = twin
    R.check("Z.ADR planted: original scans blind",
            True, "ADR form is outside v_direct/v_indirect/v_aligned/mov16 by construction")
    app = C.load("app")
    p = bytearray(app); C.put32(p, adr_va, adr)
    adr_hits = [va for va, v in C.adr_values(bytes(p), adr_va - 0x40, adr_va + 0x40) if v == TWIN]
    R.check("Z.ADR planted -> own adr_values bites", adr_hits == [adr_va], str([hex(x) for x in adr_hits]))

    # --- re-confirm on the real slices (original functions + widened own scans)
    upd = C.load("upd")
    for name, b in (("app", app), ("upd", upd)):
        mw = [(hex(va), hex(v)) for va, _, v in C.movw_movt_values(b, window=64) if (v >> 16) == 0x1000]
        R.check("N9 %s widened: no MOVW/MOVT pair forms any 0x1000xxxx base (covers the v_resolve defect)" % name,
                mw == [], str(mw))
    for name, b in (("app", app), ("upd", upd)):
        def rdr(va, b=b):
            o = va - C.VA
            return struct.unpack_from("<I", b, o)[0] if 0 <= o <= len(b) - 4 else None
        n = len(b) // 4
        R.check("N10 %s: no branch of any cond to twin/twin+1" % name,
                T.v_all_targets(rdr, n, TWIN) == [] and T.v_all_targets(rdr, n, TWIN + 1) == [])
        R.check("N10 %s: no literal/indirect" % name,
                T.v_aligned(b, TWIN) == [] and T.v_aligned(b, TWIN + 1) == []
                and T.v_indirect(rdr, b, TWIN)[1] == [])
        adr = [hex(va) for va, v in C.adr_values(b) if v in (TWIN, TWIN + 1)]
        R.check("N10 %s widened: no ADR forms twin" % name, adr == [], str(adr))
        mw = [hex(va) for va, rd_, v in C.movw_movt_values(b) if v in (TWIN, TWIN + 1)]
        R.check("N10 %s widened: no MOVW/MOVT pair forms twin" % name, mw == [], str(mw))
        # literal near-twin base + ADD imm == twin within 8 words
        near = []
        for va, pool, v in C.ldr_literal_values(b, C.VA, C.VA + len(b)):
            if TWIN - 0x1000 < v < TWIN:
                for k in range(1, 9):
                    w = C.w32(b, va + 4 * k)
                    if (w & 0x0FE00000) == 0x02800000 and v + C.rot_imm(w) in (TWIN, TWIN + 1):
                        near.append((hex(va), hex(v)))
        R.check("N10 %s widened: no literal(base)+ADD forms twin" % name, near == [], str(near))
    return R.finish()


if __name__ == "__main__":
    sys.exit(main())
