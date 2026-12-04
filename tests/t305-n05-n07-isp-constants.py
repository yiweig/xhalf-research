#!/usr/bin/env python3
"""T-305 N5 (no crypto consumer on the ISP path) and N7 (no ISP write sourced
from the loader region) controls.

N5 evidence under audit: tests/t302-validation.py check_v4() -- a literal-pool
census of the four ISP ranges, asserting five APP-image crypto entry VAs
(0x405B5C38...) are absent.  Those are APP addresses; the UPD runs alone at
0x40000000 (PROVISIONAL mapping) and its own slice ends at 0x400A2C00, so a
UPD pool can only ever hold them as coincidental data.  This script shows:
  P5a  planted APP-crypto VA in an ISP pool slot -> check_v4 bites (mechanics)
  P5b  planted UPD-native MD5 constant in the same slot -> check_v4 is BLIND
  own scanner: algorithm constants (aligned words, MOVW/MOVT pairs, byte
  tables) over the WHOLE UPD; planted instances of each form must be hit,
  then the original UPD is scanned.
N7 evidence under audit: check_v5() -- whole-word / pool-value scans for
{0xA2C00, 0x200, 0x40000200, 0x400A2C00} plus an "imm12 == 0x200" scan.
  P7a  planted pool value 0x000A2C00 -> check_v5 bites
  P7b  planted `add r0,r1,#0x200` (DP rotated immediate, imm12=0xC02) -> BLIND
  P7c  planted movw/movt r0,#0x000A2C00 -> BLIND
  own widened scan: rotated immediates and MOVW/MOVT values in the ISP ranges.
Read-only; planted copies are in memory only.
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

ISP_RANGES = ((0x40016758, 0x40016C4C), (0x40016F3C, 0x400173DC),
              (0x400173DC, 0x4001831C), (0x4001831C, 0x4001A1E0))
LOADER = {0x000A2C00, 0x00000200, 0x40000200, 0x400A2C00}

WORD_CONSTS = {
    "md5.A": 0x67452301, "md5.B": 0xEFCDAB89, "md5.C": 0x98BADCFE, "md5.T1": 0xD76AA478,
    "sha1.K1": 0x5A827999, "sha1.H4": 0xC3D2E1F0, "sha256.K0": 0x428A2F98,
    "sha256.H0": 0x6A09E667, "sha256.H1": 0xBB67AE85, "crc32.reflected": 0xEDB88320,
    "crc32.normal": 0x04C11DB7, "crc32.tab[1]": 0x77073096, "aes.Te0[0]": 0xC66363A5,
}
BYTE_SIGS = {
    "aes.sbox": bytes.fromhex("637c777bf26b6fc5"),
    "aes.inv_sbox": bytes.fromhex("52096ad53036a538"),
    "sha256.K.be": bytes.fromhex("428a2f9871374491"),
    "sha256.K.le": bytes.fromhex("982f8a4291443771"),
    "md5.T.le": bytes.fromhex("78a46ad756b7c7e8"),
    "crc32.tab.le": bytes.fromhex("0000000096300777"),
    "crc16ccitt.tab.le": bytes.fromhex("0000211042206330"),
}


def crypto_scan(b, lo=None, hi=None):
    lo = C.VA if lo is None else lo
    hi = C.VA + len(b) if hi is None else hi
    hits = []
    vals = {v: k for k, v in WORD_CONSTS.items()}
    for va in range(lo, hi - 3, 4):
        if C.w32(b, va) in vals:
            hits.append(("word", vals[C.w32(b, va)], va))
    for va, rd, v in C.movw_movt_values(b, lo, hi):
        if v in vals:
            hits.append(("movw/movt", vals[v], va))
    seg = b[lo - C.VA:hi - C.VA]
    for k, sig in BYTE_SIGS.items():
        i = seg.find(sig)
        while i >= 0:
            hits.append(("bytes", k, lo + i))
            i = seg.find(sig, i + 1)
    return hits


def main():
    R = C.Report()
    upd = C.load("upd")
    base = C.t302_run(upd, ["check_v4", "check_v5"])
    R.check("t302 V4+V5 on original", base == [], str(base))

    # pick a pool slot referenced by an LDR in ISP range: 0x400167C4 -> slot
    lits = list(C.ldr_literal_values(upd, 0x400167C4, 0x400167C8))
    slot = lits[0][1]
    R.check("pool slot for planting", slot == 0x40016BFC, hex(slot))

    def planted(slot_value):
        p = bytearray(upd); C.put32(p, slot, slot_value); return bytes(p)

    f = C.t302_run(planted(0x405B5C38), ["check_v4"])
    R.check("P5a APP-crypto VA planted -> V4 bites", any("no_crypto" in x for x in f), str(f))
    f = C.t302_run(planted(0x67452301), ["check_v4"])
    R.check("P5b UPD-native MD5 constant planted -> V4 no_crypto BLIND",
            not any("no_crypto" in x for x in f), "V4 failures=%s" % f)

    # own scanner controls (each form planted into a copy of an ISP slice region)
    p = bytearray(upd)
    C.put32(p, 0x40016C00, 0x67452301)                                   # word
    C.put32(p, 0x40017000, 0xE3020301); C.put32(p, 0x40017004, 0xE3460745)  # movw/movt r0,#0x67452301
    p[0x4001A000 - C.VA:0x4001A008 - C.VA] = BYTE_SIGS["aes.sbox"]        # byte table
    h = crypto_scan(bytes(p))
    kinds = {(k, n) for k, n, _ in h}
    R.check("own scanner bites: word", ("word", "md5.A") in kinds)
    R.check("own scanner bites: movw/movt", ("movw/movt", "md5.A") in kinds)
    R.check("own scanner bites: byte table", ("bytes", "aes.sbox") in kinds)
    h0 = crypto_scan(upd)
    R.check("N5 widened: whole UPD has no algorithm constants", h0 == [], str(h0))
    app = C.load("app")
    ha = crypto_scan(app)
    R.check("positive reference: APP scan finds MD5/CRC constants", len(ha) > 0,
            "%d hits, e.g. %s" % (len(ha), [(k, n, hex(v)) for k, n, v in ha[:4]]))

    # N7
    f = C.t302_run(planted(0x000A2C00), ["check_v5"])
    R.check("P7a loader constant in pool -> V5 bites", any(x.startswith("V5.pool_hits") for x in f), str(f))
    p = bytearray(upd); C.put32(p, 0x40017000, 0xE2810C02)                # add r0,r1,#0x200
    f = C.t302_run(bytes(p), ["check_v5"])
    R.check("P7b DP immediate #0x200 planted -> V5 BLIND", f == [], "V5 failures=%s" % f)
    p = bytearray(upd); C.put32(p, 0x40017000, 0xE3020C00); C.put32(p, 0x40017004, 0xE340000A)
    f = C.t302_run(bytes(p), ["check_v5"])
    R.check("P7c movw/movt #0x000A2C00 planted -> V5 BLIND", f == [], "V5 failures=%s" % f)

    def widened(b):
        out = []
        for lo, hi in ISP_RANGES:
            for va in range(lo, hi, 4):
                w = C.w32(b, va)
                # DP-immediate only; exclude the S=0 opcode 10xx space (MOVW/MOVT/MSR --
                # the Failure F106 class: a MOVW read as TST)
                if (w >> 28) != 0xF and (w & 0x0E000000) == 0x02000000 \
                        and (w & 0x01900000) != 0x01000000 and C.rot_imm(w) in LOADER:
                    out.append(("rot-imm", va, C.rot_imm(w)))
            for va, rd, v in C.movw_movt_values(b, lo, hi):
                if v in LOADER:
                    out.append(("movw/movt", va, v))
        return out
    pb = bytearray(upd); C.put32(pb, 0x40017000, 0xE2810C02)
    R.check("own widened bites P7b", ("rot-imm", 0x40017000, 0x200) in widened(bytes(pb)))
    pc = bytearray(upd); C.put32(pc, 0x40017000, 0xE3020C00); C.put32(pc, 0x40017004, 0xE340000A)
    R.check("own widened bites P7c", ("movw/movt", 0x40017004, 0xA2C00) in widened(bytes(pc)))
    pd = bytearray(upd); C.put32(pd, 0x40017000, 0xE3002C02)                # movw r2,#0xC02 (rot_imm would read 0x200)
    R.check("own widened: MOVW #0xC02 NOT misread as DP #0x200 (F106 class)",
            not any(va == 0x40017000 and k == "rot-imm" for k, va, _ in widened(bytes(pd))))
    w0 = widened(upd)
    expected = [0x400167B0, 0x40016810, 0x40017410, 0x40017480, 0x40017988, 0x40018CF8,
                0x40018D00, 0x40019130, 0x40019138, 0x40019998, 0x40019D50]
    R.check("N7 widened: only the 11 classified #0x200 immediates, no movw/movt, no other loader value",
            [va for _, va, _ in w0] == expected and all(k == "rot-imm" and v == 0x200 for k, _, v in w0),
            str([(k, hex(va), hex(v)) for k, va, v in w0]))
    return R.finish()


if __name__ == "__main__":
    sys.exit(main())
