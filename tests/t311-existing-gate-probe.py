#!/usr/bin/env python3
"""T-311 (Linear XHF-527) -- do the EXISTING validation tests satisfy the
address/base mutant gate?

Plants one address/base mutant at a time into an in-memory copy of the UPD
slice and runs the unmodified existing test against it:

  * tests/t297-validation.py  (imported; xhalf.load_slice redirected)
  * tests/t302-validation.py  (imported; its own Slice class redirected)
  * tests/t300-validation.py  (cannot run at HEAD -- it crashes before its
    decode section; its D7/D8 decode predicates are extracted verbatim from
    the file and evaluated against an in-memory mutated copy of the driver)

The hash gates of the probed tests are neutralised ONLY for the mutated UPD
bytes (the fake slice reports the pinned digest); every other input stays on
its real file and real gate.  A control run with unmodified bytes must give
0 failures, and a positive control (a mutant of a word the test pins) must be
caught, before any "vacuous" verdict is believed.

No existing file is modified.  Read-only, offline, deterministic.
Usage: python3 -I tests/t311-existing-gate-probe.py      (about 3 minutes)
Exit:  0 all expectations met, 1 otherwise, 2 input pin failure.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import os
import struct
import sys

sys.dont_write_bytecode = True     # leave no __pycache__ behind (read-only task)
import types

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VA = 0x40000000
UPD_REL = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
PROBED = {
    "tests/t297-validation.py": "95ec52b1a7737480a46370543858e9b53876629648a5f306bd5c80ceb0d2f363",
    "tests/t302-validation.py": "1072929e83ae64ac7a5d1e6bb5d8a593e8eb65ad1d3e90eebc1447e579f940f1",
    "tests/t300-validation.py": "939f8a65bdeed5b42dc91023bad092c3fac9c9ccdd79acf788147432e42a3ccd",  # T-315 bookkeeping re-pin (2026-12-04): 46 stale-image checks marked XFAIL in-file; 4075da87 -> 939f8a65
    "scripts/disassembly/t300_strap_read_session.py":
        "976495baaee80a3f082ace835887f11fba2ccef705ebd23030db70719431fb3f",
    UPD_REL: UPD_SHA,
    APP_REL: APP_SHA,
}

RESULTS: list[tuple[str, bool, str]] = []


def check(cid, ok, detail=""):
    RESULTS.append((cid, bool(ok), detail))
    print("%-58s %s  %s" % (cid, "PASS" if ok else "FAIL", detail))


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 22), b""):
            h.update(b)
    return h.hexdigest()


def patched(base, patches):
    b = bytearray(base)
    for va, old, new in patches:
        cur = struct.unpack_from("<I", b, va - VA)[0]
        if cur != old:
            raise SystemExit("precondition %08x: %08x != %08x" % (va, cur, old))
        struct.pack_into("<I", b, va - VA, new)
    return bytes(b)


def load_module(rel, name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO, rel))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    with contextlib.redirect_stdout(io.StringIO()):
        spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# t297-validation.py
# ---------------------------------------------------------------------------

class _XSlice:
    def __init__(self, data, digest):
        self._d, self.sha256, self.size = data, digest, len(data)

    def read(self, off, n):
        if off < 0 or off + n > len(self._d):
            raise ValueError("oob")
        return self._d[off:off + n]


def probe_t297(upd_bytes, app_bytes):
    mod = load_module("tests/t297-validation.py", "t311_t297")
    real = mod.xhalf.load_slice
    mod.xhalf.load_slice = lambda n: _XSlice(upd_bytes, UPD_SHA) if n == "upd" \
        else _XSlice(app_bytes, APP_SHA)
    argv = sys.argv
    sys.argv = ["t297"]
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            mod.main()
    finally:
        sys.argv = argv
        mod.xhalf.load_slice = real
    return [cid for cid, ok, _ in mod.RESULTS if not ok]


# ---------------------------------------------------------------------------
# t302-validation.py
# ---------------------------------------------------------------------------

def probe_t302(upd_bytes, app_bytes):
    mod = load_module("tests/t302-validation.py", "t311_t302")
    data = {mod.UPD_SHA: upd_bytes, mod.APP_SHA: app_bytes}

    class FakeSlice:
        def __init__(self, relpath, digest, size, name):
            self.expected_sha, self.expected_size, self.name = digest, size, name

        def verify(self):
            if self.expected_sha not in data:          # keeps the bogus-hash control live
                raise mod.ArtifactError("sha256 mismatch (probe)")
            self._d = data[self.expected_sha]
            return self

        def read(self, off, length):
            if off < 0 or length < 0 or off + length > self.expected_size:
                raise mod.ArtifactError("out of bounds")
            return self._d[off:off + length]

        def word_at_va(self, va):
            return struct.unpack("<I", self.read(va - mod.VA_BASE, 4))[0]

        def word_at_off(self, off):
            return struct.unpack("<I", self.read(off, 4))[0]

        def string_at_va(self, va, limit=128):
            return self.read(va - mod.VA_BASE, limit).split(b"\x00")[0].decode("ascii", "replace")

    mod.Slice = FakeSlice
    with contextlib.redirect_stdout(io.StringIO()):
        rc = mod.main([])
    return [f.split(":")[0] for f in mod.S.failures], rc


# ---------------------------------------------------------------------------
# t300-validation.py: decode predicates D7/D8 against a mutated driver
# ---------------------------------------------------------------------------

def probe_t300_decode(mutation):
    src = open(os.path.join(REPO, "scripts/disassembly/t300_strap_read_session.py")).read()
    if mutation:
        old, new = mutation
        assert src.count(old) == 1, old
        src = src.replace(old, new)
    drv = types.ModuleType("t311_drv")
    exec(compile(src, "t300_strap_read_session(mutant)", "exec"), drv.__dict__)
    tsrc = open(os.path.join(REPO, "tests/t300-validation.py")).read().splitlines()
    # the verbatim D7/D8 lines (located by content, not by line number)
    lines = [ln for ln in tsrc if ln.startswith("caps = {0x10004054")
             or ln.startswith("txt = drv._decode(caps)")
             or ln.startswith("raw16 = bytes([1, 2, 3, 4, 5])")
             or ln.startswith("txt2 = drv._decode(caps2)")]
    assert len(lines) == 4, lines
    got = []
    ns = {"drv": drv, "ck": lambda ok, label, detail="": got.append((label.split(" ")[0], ok))}
    for ln in lines:
        exec(ln, ns)
    return [lab for lab, ok in got if not ok]


def main():
    for rel, want in PROBED.items():
        if sha(os.path.join(REPO, rel)) != want:
            print("INPUT ERROR %s" % rel)
            return 2
    upd = open(os.path.join(REPO, UPD_REL), "rb").read()
    app = open(os.path.join(REPO, APP_REL), "rb").read()

    # (claim, mutant name, patches, expectation 'caught'/'vacuous')
    T297 = [
        ("control", "unmodified", [], "clean"),
        ("1a gate", "pool 0x10001000->0x10001004", [(0x400010EC, 0x10001000, 0x10001004)], "vacuous"),
        ("1a gate", "ldr disp 0x300->0x304", [(0x400009D0, 0xE5933300, 0xE5933304)], "vacuous"),
        ("1b bit7", "accessor ldrh 0x54->0x56", [(0x4006B198, 0xE1D305B4, 0xE1D305B6)], "vacuous"),
        ("1b bit7", "accessor pool +2", [(0x4006B1A0, 0x10004000, 0x10004002)], "vacuous"),
        ("1c B4", "ldrb 0xB4->0xB5 (positive control)", [(0x400009EC, 0xE5D310B4, 0xE5D310B5)], "caught"),
        ("1c B4", "pool 0x10004000->0x10004001", [(0x400010F0, 0x10004000, 0x10004001)], "vacuous"),
        ("1d keyloop", "polarity slot sp+0x18->0x1c", [(0x40000BAC, 0xE59D3018, 0xE59D301C)], "vacuous"),
        ("1e F107", "add r4,r3,r4->#8 (FIXED buf+11)", [(0x40001008, 0xE0834004, 0xE2834008)], "vacuous"),
        ("1e F107", "index literal 0xEFFFBF47->4F", [(0x40001120, 0xEFFFBF47, 0xEFFFBF4F)], "vacuous"),
        ("1e F107", "4x ldrb disp +8", [(0x4000100C, 0xE554300D, 0xE5543005),
                                         (0x40001018, 0xE554300C, 0xE5543004),
                                         (0x40001024, 0xE554300B, 0xE5543003),
                                         (0x40001030, 0xE554300A, 0xE5543002)], "vacuous"),
        ("1e F107", "name pool 0x100040B9->BA", [(0x40001118, 0x100040B9, 0x100040BA)], "caught"),
        ("1f tokens", "pool RAWCBOOT1->RAWCBOOT2 str", [(0x4000FBEC, 0x400936F4, 0x400936FF)], "caught"),
        ("1f tokens", "ldr r1 disp 0x930->0x934", [(0x4000F2B4, 0xE59F1930, 0xE59F1934)], "vacuous"),
        ("1f noboot", "pool :NO_BOOT->'A:' (0x4000FC30)", [(0x4000FC30, 0x4008F027, 0x4008F030)], "vacuous"),
        ("1f index", "lsr #28->#27", [(0x4000F550, 0xE1A05E2B, 0xE1A05DAB)], "caught"),
        ("1g chain", "pool :NO_BOOT->'A:' (0x400009A8)", [(0x400009A8, 0x4008F027, 0x4008F030)], "caught"),
        ("1g chain", "digit index len-1->len-2", [(0x40000964, 0xE2400001, 0xE2400002)], "vacuous"),
        ("1h rawc", "magic pool ->'disk_cmd_rawc.c'", [(0x4001C944, 0x4009534B, 0x4009533B)], "vacuous"),
        ("1h rawc", "stride 0x2A0->0x2A4", [(0x4001C8C4, 0xE3A00E2A, 0xE3A00FA9)], "caught"),
        ("1h rawc", "valid disp 0x64->0x60", [(0x4001C8D0, 0xE5933064, 0xE5933060)], "vacuous"),
        ("1h rawc", "copy src +0x40->+0x44", [(0x4001C910, 0xE2811040, 0xE2811044)], "vacuous"),
        ("1i rsv", "sig ldrh disp 8->0xA", [(0x4002F854, 0xE1D420B8, 0xE1D420BA)], "caught"),
        ("1i rsv", "hdr nrBlks disp 0x24->0x28", [(0x4002F88C, 0xE5942024, 0xE5942028)], "vacuous"),
        ("1i rsv", "ctx nrBlks disp 0x80->0x84", [(0x4002F888, 0xE5961080, 0xE5961084)], "vacuous"),
    ]
    for claim, name, pts, expect in T297:
        f = probe_t297(patched(upd, pts), app)
        verdict = "clean" if not f and not pts else ("caught" if f else "vacuous")
        check("t297[%s] %s" % (claim, name), verdict == expect,
              "%s (failed checks: %s)" % (verdict, ",".join(f) or "-"))

    T302 = [
        ("control", "unmodified", [], "clean"),
        ("B2 parser", "HDR1 field disp 0x14->0x18 (positive control)",
         [(0x400167D8, 0xE5945014, 0xE5945018)], "caught"),
        ("B2 parser", "HDR1 compare base add r5,r6,r5->r4", [(0x40016814, 0xE0865005, 0xE0845005)], "vacuous"),
        ("B2 parser", "HDR2 compare base add r5,r6,r5->r4", [(0x40016898, 0xE0865005, 0xE0845005)], "vacuous"),
        ("B2 checksum", "length field disp 0x10->0x14", [(0x40018330, 0xE5917010, 0xE5917014)], "vacuous"),
        ("B2 checksum", "start offset 0->4", [(0x40018320, 0xE3A05000, 0xE3A05004)], "vacuous"),
        ("B2 checksum", "guard flag source adds->add", [(0x400183C8, 0xE0988000, 0xE0888000)], "vacuous"),
        ("B2 storage", "handle+0x214 copy stride +0x10->+0x20", [(0x40016870, 0xE2855010, 0xE2855020)], "vacuous"),
        ("B2 storage", "field disp 0x214->0x21C", [(0x40018464, 0xE5945214, 0xE594521C)], "caught"),
        ("B2 sizefit", "op0 args src +0x74->+0x78", [(0x40016844, 0xE2851074, 0xE2851078)], "vacuous"),
        ("B1 media", "ldrh disp 0x58->0x5A", [(0x40000C84, 0xE1D315B8, 0xE1D315BA)], "vacuous"),
        ("B1 rsv", "hdr nrBlks disp 0x24->0x28", [(0x4002F88C, 0xE5942024, 0xE5942028)], "vacuous"),
        ("B1 gate", "ldr disp 0x300->0x304 (0x400009D0)", [(0x400009D0, 0xE5933300, 0xE5933304)], "vacuous"),
        ("B1 card", "add r4,r3,r4->#8 (F107 site)", [(0x40001008, 0xE0834004, 0xE2834008)], "vacuous"),
    ]
    for claim, name, pts, expect in T302:
        f, rc = probe_t302(patched(upd, pts), app)
        verdict = "clean" if not f and not pts else ("caught" if f else "vacuous")
        check("t302[%s] %s" % (claim, name), verdict == expect,
              "%s rc=%s (failed: %s)" % (verdict, rc, ",".join(f[:6]) or "-"))

    T300 = [
        ("control", None, "clean"),
        ("decode desc slice raw[0:5]->raw[1:6]", ("desc = raw[0:5]", "desc = raw[1:6]"), "vacuous"),
        ("decode name slice raw[5:16]->raw[4:15]", ("name = raw[5:16]", "name = raw[4:15]"), "vacuous"),
        ("decode name slice raw[5:16]->raw[6:16] (+1 shift: caught by D8)",
         ("name = raw[5:16]", "name = raw[6:16]"), "caught"),
    ]
    for name, mut, expect in T300:
        f = probe_t300_decode(mut)
        verdict = "clean" if not f and not mut else ("caught" if f else "vacuous")
        check("t300[D7/D8] %s" % name, verdict == expect, "%s (failed: %s)" % (verdict, f or "-"))

    bad = [r for r in RESULTS if not r[1]]
    print("t311-existing-gate-probe: checks=%d failed=%d" % (len(RESULTS), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
