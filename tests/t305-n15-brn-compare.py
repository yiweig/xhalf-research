#!/usr/bin/env python3
"""T-305 N15 calibration control: the UPD card-name build + `.brn` compare.

Negative under audit (T-297 validation, CLAIM C): "with a blank strap name
the default D:\\firmware.brn routes to the card ISP, never to the volatile
branch".  Falsified by T-304 / Failure F107.

What this script does
 1. Executes UPD [0x40000F0C, 0x4000107C] with an independent tiny A32
    interpreter (tests/t305-common.py Emu; capstone 5.0.7 decodes, own
    semantics) under four strap fixtures, and records which exit is reached:
      0x4000103C  .brn  -> monitor create + card ISP (bl 0x4000FC70)
      0x4000107C  non-.brn -> generic loader 0x4000F270 (volatile)
      0x40001094  file absent -> reboot block
 2. Planted mutant: an in-memory copy of UPD with the compare base made
    FIXED (0x40001008 `add r4,r3,r4` -> `add r4,r3,#8`, i.e. the model T-297
    assumed).  The emulator must then send the blank-strap case to the ISP
    (the control bites: it distinguishes the two models).
 3. Re-invokes the ORIGINAL tests/t297-validation.py main() (imported, with
    xhalf.load_slice redirected to an in-memory slice) on the original bytes
    and on the mutant, and shows its CLAIM-C checks (C1..C16) give identical
    results on both: the T-297 scanner could not have caught F107.

Read-only; the mutant exists only in memory.  Exit 0 iff every expectation
below holds.
"""
import contextlib
import importlib.util
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True  # never leave caches beside imported originals
spec = importlib.util.spec_from_file_location("t305c", os.path.join(HERE, "t305-common.py"))
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)

STRAP_BASE = 0x10004000
SP = 0x20000000
EXIT_ISP, EXIT_VOL, EXIT_ABSENT = 0x4000103C, 0x4000107C, 0x40001094


def run(code, name8: bytes, ext3: bytes, exists=True):
    strap = bytearray(0x200)
    strap[0xB9:0xB9 + 8] = name8.ljust(8, b"\0")
    strap[0xC1:0xC1 + 3] = ext3.ljust(3, b"\0")
    e = C.Emu(code, {STRAP_BASE: bytes(strap)})
    e.r[13] = SP
    # buffer sp+0x18 holds the default name copied at 0x40000D10 (len 0x10)
    default = bytes(e.rb(0x4008F105 + i) for i in range(0x10))
    for i, ch in enumerate(default):
        e.wb(SP + 0x18 + i, ch)
    stubs = {0x4007AC04: lambda m: None,                       # log printf
             0x40041728: lambda m: m.r.__setitem__(0, 0 if exists else 1)}
    stop = e.run(0x40000F0C, {EXIT_ISP, EXIT_VOL, EXIT_ABSENT}, stubs)
    buf = bytes(e.rb(SP + 0x18 + i) for i in range(16)).split(b"\0")[0]
    return stop, buf, e.r[4]


def t297_claim_c(upd_bytes):
    """Run the original T-297 validator main() against an in-memory UPD."""
    mod = C.import_test("t297-validation.py", "t297v_%d" % id(upd_bytes))
    real_load = mod.xhalf.load_slice
    app_real = real_load("app")

    def fake(name, **kw):
        return C.MemSlice(upd_bytes) if name == "upd" else app_real
    mod.xhalf.load_slice = fake
    argv = sys.argv
    sys.argv = ["t297-validation.py"]
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            mod.main()
    finally:
        sys.argv = argv
        mod.xhalf.load_slice = real_load
    return {cid: ok for cid, ok, _ in mod.RESULTS if cid.startswith("C")}, \
        [cid for cid, ok, _ in mod.RESULTS if not ok]


def main():
    R = C.Report()
    upd = C.load("upd")
    R.check("pre.0x40001008", C.w32(upd, 0x40001008) == 0xE0834004, "add r4, r3, r4 (compare base r4-relative)")
    R.check("pre.default", upd[0x4008F105 - C.VA:0x4008F105 - C.VA + 15] == b"D:\\firmware.brn", "default name")

    cases = [
        ("blank strap",            b"",          b"",    EXIT_VOL),   # F107
        ("name UPDATE, ext blank", b"UPDATE",    b"",    EXIT_ISP),
        ("name ABCDEFGH ext bin",  b"ABCDEFGH",  b"bin", EXIT_VOL),
        ("name ABCDEFGH ext brn",  b"ABCDEFGH",  b"brn", EXIT_ISP),
        ("name X ext blank",       b"X",         b"",    EXIT_ISP),
    ]
    for label, n, x, want in cases:
        stop, buf, r4 = run(upd, n, x)
        R.check("orig:" + label, stop == want, "exit 0x%08X buf=%r name_len(r4-sp-0x28)=%d" % (stop, buf, r4 - SP - 0x28))
    stop, buf, _ = run(upd, b"", b"", exists=False)
    R.check("orig:blank strap, file absent", stop == EXIT_ABSENT, "exit 0x%08X" % stop)

    # Planted mutant: fixed buffer+11 compare (the model the T-297 prose assumed).
    mut = bytearray(upd)
    C.put32(mut, 0x40001008, 0xE2834008)       # add r4, r3, #8
    mut = bytes(mut)
    stop, buf, _ = run(mut, b"", b"")
    R.check("mutant:blank strap -> ISP (control bites)", stop == EXIT_ISP, "exit 0x%08X buf=%r" % (stop, buf))
    stop, _, _ = run(mut, b"UPDATE", b"")
    R.check("mutant:name UPDATE -> volatile", stop == EXIT_VOL,
            "exit 0x%08X (fixed-offset model misroutes short names)" % stop)

    # The original T-297 CLAIM-C checks on original vs mutant.
    c_orig, fail_orig = t297_claim_c(upd)
    c_mut, fail_mut = t297_claim_c(mut)
    R.check("t297.C-group passes on original", all(c_orig.values()) and len(c_orig) == 16,
            "%d C checks, failures=%s" % (len(c_orig), fail_orig))
    R.check("t297.C-group passes on mutant too (insensitive)", c_orig == c_mut,
            "mutant failures=%s (only hash-pin checks expected)" % fail_mut)
    R.check("t297.only hash pin differs", fail_mut == ["I1"], str(fail_mut))
    return R.finish()


if __name__ == "__main__":
    sys.exit(main())
