#!/usr/bin/env python3
"""T-042 independent census checks (read-only, deterministic).

Covers the load-bearing negative censuses:
  A. strict A32 vector signature, whole 2.00 file, with sensitivity variants
     (target window, 8th-word requirement, scan stride / tail coverage)
  B. direct B / BL / BLX-immediate transfer census for the two T-040 targets
  C. literal-pool reference census for the same targets
  D. containment of the two card-update BL sites inside FUN_405EFDDC

Exit 0 iff the asserted expectations hold.
"""
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORIG = ROOT / "firmware/original/2.00/FPUPDATE.DAT"
APP = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"

D = ORIG.read_bytes()
A = APP.read_bytes()
BASE = 0x40000000
N = len(D)

fails = []
checks = 0


def ck(c, m):
    global checks
    checks += 1
    if not c:
        fails.append(m)
        print("FAIL", m)


def is_b(w):
    return (w >> 28) != 0xF and ((w >> 24) & 0xF) == 0xA


def is_bl(w):
    return (w >> 28) != 0xF and ((w >> 24) & 0xF) == 0xB


def is_blx_imm(w):
    return (w >> 28) == 0xF and ((w >> 25) & 7) == 5


def btarget(w, relpc):
    imm = w & 0xFFFFFF
    imm = imm - 0x1000000 if imm & 0x800000 else imm
    return relpc + imm * 4


def vector_sig(fiq=True, lo=0, hi=0x100000, stride=4, tail=0):
    hits = []
    stop = ((N - 32) // 4) * 4 + 1 if tail else N - 32
    for off in range(0, stop, stride):
        ws = struct.unpack_from("<8I", D, off)
        if fiq and ws[7] != 0xE24EE004:
            continue
        rel = []
        ok = True
        for i in range(7):
            if not is_b(ws[i]):
                ok = False
                break
            rel.append(btarget(ws[i], 4 * i + 8))
        if ok and all(lo <= r < hi for r in rel):
            hits.append(off)
    return hits


def direct_census(target, va_lo, va_hi):
    out = {"B": [], "BL": [], "BLXimm": []}
    for off in range(va_lo - BASE, va_hi - BASE, 4):
        w = struct.unpack_from("<I", A, off)[0]
        va = BASE + off
        if is_b(w):
            if btarget(w, va + 8) == target:
                out["B"].append(va)
        if is_bl(w):
            if btarget(w, va + 8) == target:
                out["BL"].append(va)
        if is_blx_imm(w):
            # BLX(imm): align(PC,4) + sext(imm24:H:00), H = bit24
            imm = w & 0xFFFFFF
            imm = imm - 0x1000000 if imm & 0x800000 else imm
            H = (w >> 24) & 1
            if ((va + 8) & ~3) + imm * 4 + 2 * H == target:
                out["BLXimm"].append(va)
    return out


def literal_census(target):
    p = struct.pack("<I", target)
    slots = [i for i in range(0, len(A) - 3, 4) if A[i:i + 4] == p]
    users = []
    for off in range(0, len(A) - 3, 4):
        w = struct.unpack_from("<I", A, off)[0]
        if (w & 0x0F7F0000) != 0x051F0000:
            continue
        t = (BASE + off + 8 + (w & 0xFFF)) & 0xFFFFFFFF
        lf = t - BASE
        if 0 <= lf <= len(A) - 4 and struct.unpack_from("<I", A, lf)[0] == target:
            users.append(BASE + off)
    return slots, users


def main():
    # ---- A. vector signature ----
    strict = vector_sig()
    ck(strict == [0x200, 0x8FE3D20], f"strict signature {[hex(x) for x in strict]}")
    wide = vector_sig(lo=-0x2000000, hi=0x2000000)
    ck(wide == strict, f"full +/-32MiB target window {[hex(x) for x in wide]}")
    no_tail = vector_sig(tail=1)
    ck(no_tail == strict, f"scan including final 32 bytes {[hex(x) for x in no_tail]}")
    # sensitivity: dropping the FIQ word requirement explodes -> shows the FIQ word
    # is the discriminating feature, not the 1MiB target window.
    loose = vector_sig(fiq=False)
    ck(len(loose) > 1000, f"loose 7xB census is non-discriminating ({len(loose)} hits)")
    # a second, structural criterion: exactly two VBAR=0x40000000 writes
    vbar = [i for i in range(0, N - 3, 4)
            if (struct.unpack_from("<I", D, i)[0] & 0x0FFFFFF0) == 0x0E0C3F10]
    ck(vbar == [0x5B8, 0x8FE4C54], f"VBAR writes {[hex(x) for x in vbar]}")

    # ---- B. direct transfer censuses ----
    hal_ptp = direct_census(0x40056798, 0x40500000, 0x40630000)
    ck(all(not v for v in hal_ptp.values()),
       f"direct B/BL/BLXimm to halusbBulkDataRx in PTP window {hal_ptp}")
    hal_all = direct_census(0x40056798, BASE, BASE + len(A))
    ck(all(not v for v in hal_all.values()),
       f"no direct B/BL/BLXimm to halusbBulkDataRx anywhere {hal_all}")
    slots, users = literal_census(0x40056798)
    ck(len(users) == 6, f"LDR-literal users of halusbBulkDataRx == 6 (got {len(users)})")
    ck(all(not (0x40500000 <= u < 0x40630000) for u in users),
       f"none of the 6 users is in the PTP window {[hex(u) for u in users]}")

    card = direct_census(0x405EF18C, 0x40500000, 0x40630000)
    ck(card["BL"] == [0x405F03E4, 0x405F0434], f"card-update BL sites {card['BL']}")
    ck(not card["B"] and not card["BLXimm"], f"no B/BLXimm to card-update {card}")
    cslots, _cusers = literal_census(0x405EF18C)
    ck(cslots == [], f"card-update has no literal-pool slot {[hex(x) for x in cslots]}")

    # ---- C. containment ----
    # FUN_405EFDDC prologue at 0x405EFDDC; epilogue pop {...,pc} at 0x405F19DC
    ck(struct.unpack_from("<I", A, 0x405EFDDC - BASE)[0] == 0xE92D4FF0,
       "0x405EFDDC push {r4-r11,lr}")
    ck(struct.unpack_from("<I", A, 0x405F19DC - BASE)[0] == 0xE8BD8FF0,
       "0x405F19DC pop {r4-r11,pc}")
    for s in (0x405F03E4, 0x405F0434):
        ck(0x405EFDDC <= s < 0x405F19E0, f"0x{s:08X} inside FUN_405EFDDC")

    print(f"\n{checks - len(fails)}/{checks} checks passed")
    if fails:
        print("RESULT FAIL")
        return 1
    print("RESULT PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
