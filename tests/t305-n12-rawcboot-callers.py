#!/usr/bin/env python3
"""T-305 N12: "no RAM-resident copy of the 0x1000-byte RawCBoot record area".

The T-299 evidence (tests/t299-validation.py VF.a-e) is a fixed-site word
trace of RawCBootGet 0x4001C78C, the NAND registrant (0x4001BD84) and the
0x4000F270 caller -- there is no scanner and no census of RawCBootGet's
callers.  This script adds that census with a biting control and records the
buffer disposition at every caller (decoded with capstone 5.0.7):

  0x4000E0EC  record lister: malloc(0x2A0) at 0x4000E0AC, loop over 6 slots
  0x4000EF9C  ioctl-style API: malloc(0x2A0) -> memcpy(0x3C bytes) to a
              CALLER-SUPPLIED pointer r5 -> free  (a 0x3C-byte prefix leaves)
  0x4000F564  0x4000F270 boot: record into r6 (freed on the error arm)
  0x4001BD84  NAND registrant: malloc/free before the boot blx (T-299)
  0x4001CF14  area builder: records written into r6+0x40+i*0x2A0 (a full
              0x1000-shaped image is assembled, then summed at 0x4001CF44)
  0x4001DB00  SPI-class registrant: malloc(0x2A0) ... free at 0x4001DBAC
              before the getter/blx at 0x4001DBB0 (same shape as NAND)
Physical residency of freed heap bytes at APP runtime is NOT decided here
(free() does not scrub; the UPD heap base is unknown -- T-299 validation
already graded that leg INCONCLUSIVE).
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # never leave caches beside imported originals
spec = importlib.util.spec_from_file_location("t305c", os.path.join(HERE, "t305-common.py"))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
GET = 0x4001C78C
MALLOC, FREE, MEMCPY = 0x4007F6DC, 0x4007F830, 0x400881B4


def census(b):
    return (C.branch_sites(b, GET), C.lit_words(b, GET) + C.lit_words(b, GET + 1),
            [va for va, v in C.adr_values(b) if v == GET],
            [va for va, _, v in C.movw_movt_values(b) if v == GET])


def main():
    R = C.Report()
    upd = C.load("upd")
    p = bytearray(upd)
    C.put32(p, 0x40050000, 0xEB000000 | (((GET - 0x40050008) >> 2) & 0xFFFFFF))     # planted bl
    C.put32(p, 0x40050010, GET)                                                     # planted literal
    br, lit, _, _ = census(bytes(p))
    R.check("ctrl planted bl found", 0x40050000 in br)
    R.check("ctrl planted literal found", 0x40050010 in lit)
    br, lit, adr, mw = census(upd)
    R.check("census: 6 direct branch sites (all BL)", br == [0x4000E0EC, 0x4000EF9C, 0x4000F564,
                                                           0x4001BD84, 0x4001CF14, 0x4001DB00],
            str([hex(x) for x in br]))
    R.check("census: no literal / ADR / MOVW-MOVT reference", lit == [] and adr == [] and mw == [])
    tgt = lambda va: C.btarget(C.w32(upd, va), va)
    R.check("0x4000EF9C: malloc 0x2A0, memcpy 0x3C to caller r5, free",
            tgt(0x4000EF88) == MALLOC and C.w32(upd, 0x4000EFB0) == 0xE3A0203C
            and tgt(0x4000EFB4) == MEMCPY and C.w32(upd, 0x4000EFA8) == 0xE1A00005 and tgt(0x4000EFBC) == FREE)
    R.check("0x4001CF14: records into r6+0x40+i*0x2A0, sum over 0x1000",
            C.w32(upd, 0x4001CF04) == 0xE2855040 and C.w32(upd, 0x4001CF3C) == 0xE3A01A01
            and tgt(0x4001CF44) == 0x4006B130)
    R.check("0x4001DB00: malloc ... free 0x4001DBAC before getter 0x4001DBB0",
            tgt(0x4001DAE8) == MALLOC and tgt(0x4001DBAC) == FREE and tgt(0x4001DBB0) == 0x4001C77C)
    R.check("0x4000E0EC: buffer from malloc(0x2A0) at 0x4000E0AC",
            tgt(0x4000E0AC) == MALLOC and C.w32(upd, 0x4000E0A4) == 0xE3A00E2A)
    return R.finish()


if __name__ == "__main__":
    sys.exit(main())
