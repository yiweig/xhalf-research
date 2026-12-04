#!/usr/bin/env python3
"""Derive the DRAM strap F (owner item 3, 2026-12-04; lead-executed).

Question: T-315/T-317 parameterise the plain-file loader's heap fit on the 5-bit
DRAM strap F at 0x10015872; the remaining heap residue (the small-pool/vfs spill
bound) only matters if F = 1. Derive F from the held evidence BEFORE any
enumeration; if F >= 2 is established the residue is moot and the enumeration
must NOT run.

Inputs (immutable):
  research/captures/l1-map-complete.json -- the runtime L1 map captured live on
  this unit (T-272, commit 5a3c12b; annotated T-285; Finding F99's capture),
  SHA-256 a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae.

Semantics (NOT re-derived here; validated by T-317 @ 7ad9e8b):
  - The APP reads the strap byte at 0x10015000+0x872, masks &0x1F, shifts
    <<26  => F * 64 MiB of DRAM (no >>1).
  - The UPD reads the same byte with an extra >>1 => F * 32 MiB (the
    deliberate halving; the first stage's heap free_top).
The captured map is the RUNNING APP's map, so its DRAM extent equals the APP's
reading: extent = F * 64 MiB  =>  F = extent / 64 MiB.

Corroboration (not load-bearing for the arithmetic): the FCC internal
photographs show a 1 GiB DDR3L part (README "The camera"; model-level link
PROVISIONAL).

Read-only; deterministic; exit 0 on a coherent derivation, 1 on any failed
self-check; fails closed on a missing/size/SHA-mismatched capture.
Run: python3 -I scripts/analysis/dram_size_from_l1map.py
"""
import hashlib, json, os, sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MAP = os.path.join(REPO, "research/captures/l1-map-complete.json")
MAP_SHA = "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"
N = 0
FAILS = []


def ck(ok, label, detail=""):
    global N
    N += 1
    print(("ok   " if ok else "FAIL ") + label + (f" [{detail}]" if detail else ""))
    if not ok:
        FAILS.append(label)


def main() -> int:
    raw = open(MAP, "rb").read()
    ck(hashlib.sha256(raw).hexdigest() == MAP_SHA, "M0 capture SHA a3a49196")
    d = json.loads(raw)
    # The DRAM identity run: L1 indices 0x400..0x7ff (VA 0x40000000..0x80000000).
    run = []
    i = 0x400
    while ("0x%x" % i) in d:
        run.append((i, d["0x%x" % i] & 0xFFFFFFFF))
        i += 1
    ck(len(run) == 1024, "M1 exactly 1024 contiguous L1 entries from 0x400 (no holes)", f"count={len(run)}")
    ck(("0x%x" % i) not in d, "M2 the run ends at 0x800 (nothing mapped above in the capture)")
    ck(all((v & 3) == 2 for _, v in run), "M3 every entry is a 1-MiB section descriptor (type 2)")
    ck(all((v & 0xFFF00000) == (idx << 20) for idx, v in run),
       "M4 every section is IDENTITY (PA == VA; the T-272 zero-non-identity record)")
    # Sanity control (a planted non-identity entry must break M4):
    planted = [(0x400, 0x40115406)] + run[1:]
    ck(not all((v & 0xFFF00000) == (idx << 20) for idx, v in planted),
       "M5 control: a planted non-identity first entry FAILS the identity check")
    extent_bytes = len(run) << 20
    ck(extent_bytes == 0x40000000, "M6 DRAM extent = 0x40000000 (1 GiB)", hex(extent_bytes))
    # The APP strap reading: extent = F * 64 MiB  =>  F = extent >> 26
    F = extent_bytes >> 26
    ck(1 <= F <= 31, "M7 F in [1,31] (5-bit strap; 0x15872 & 0x1F)", f"F={F}")
    ck((F << 26) == extent_bytes, "M8 F*64 MiB reproduces the extent exactly (no remainder)")
    # The UPD's halved reading and the loader's numbers (validated by T-317):
    upd_pool = (F << 25) - 0x12D0C0           # F*32 MiB - 0x12D0C0
    demand = 0x1B5ED80                        # the 0xE38400 APP slice (T-315/T-317)
    ck(upd_pool > demand, "M9 the UPD pool exceeds the plain-file demand", f"pool={upd_pool:#x} demand={demand:#x}")
    ck(F >= 2, "M10 F >= 2 ESTABLISHED -- the spill-bound residue is MOOT for this unit", f"F={F}")
    print()
    print(f"DRAM strap F = {F}  (extent {extent_bytes:#x} = F*64 MiB, APP reading; live L1 map, this unit)")
    print(f"UPD pool = F*32 MiB - 0x12D0C0 = {upd_pool:#x} ({upd_pool/2**20:.1f} MiB) vs demand {demand:#x} ({demand/2**20:.1f} MiB)")
    print(f"max raw file at F={F}: 0x{(0xFFF3A00):X} (T-317's exact maxima table)" if F == 16 else "max raw file: see T-317's table")
    print(f"VERDICT: F >= 2 -- the small-pool/vfs spill residue is MOOT for this unit; the enumeration is NOT run (owner item 3).")
    print(f"checks={N} failed={len(FAILS)}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
