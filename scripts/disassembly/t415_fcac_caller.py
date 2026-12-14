#!/usr/bin/env python3
"""T-415 — trace the caller of the first-stage in-memory/IPC engine entry 0x4000FCAC.

Question: is there a held function-pointer / relative-table / IPC-table caller of the
UPD wrapper 0x4000FCAC (or the APP memory wrapper 0x405ADE98), or is the caller outside
the held bytes (dead code / externally driven)?

Scope: UPD + APP slices, offline, read-only, descriptive only.  No design, no build, no
live work.  The task's tooling index is APP-only; this script uses raw-word table/data
work on both slices.  Byte-level mutants are in `--self-test`.

Run:
    .venv/bin/python3 scripts/disassembly/t415_fcac_caller.py
    .venv/bin/python3 scripts/disassembly/t415_fcac_caller.py --self-test
"""

import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "analysis"))

import xhalf  # noqa: E402

REPO = os.path.abspath(os.path.join(HERE, "..", ".."))

UPD_PATH = os.path.join(REPO, "firmware/extracted/2.00/"
                              "updater_0x000200-0x0A2C00.bin")
UPD_SHA256 = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666112

APP_PATH = os.path.join(REPO, "firmware/extracted/2.00/"
                              "main-app_0x8FE3D20-0x9E1C120.bin")
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14910464

T412_REPORT = os.path.join(REPO, "research/disassembly/"
                                 "T-412-isp-reachability-map.md")

# The in-memory entry itself (the caller question).
TARGETS = (0x4000FCAC, 0x4000FCAD)

# Known direct edges around the wrappers (cards/monitor/inside the wrapper), not
# callers of the in-memory entry.  Expected sites are asserted, not counted as callers.
KNOWN_EDGES = {
    0x4000FC70: (0x40001048, 0x40009E64),   # card-file wrapper: card path + UART isp
    0x40016E20: (0x4000FCE8,),             # inside the in-memory wrapper
    0x40016CAC: (0x40016ED4,),             # inside 0x40016E20
}
ALL_WRAPPER = (0x4000FCAC, 0x4000FC70, 0x4000FCE8, 0x40016E20, 0x40016CAC)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_inputs():
    for path, size, sha, name in (
        (UPD_PATH, UPD_SIZE, UPD_SHA256, "UPD slice"),
        (APP_PATH, APP_SIZE, APP_SHA256, "APP slice"),
    ):
        if not os.path.exists(path):
            raise SystemExit("FATAL: missing %s" % name)
        if os.path.getsize(path) != size:
            raise SystemExit("FATAL: %s size mismatch" % name)
        if sha256_file(path) != sha:
            raise SystemExit("FATAL: %s SHA-256 mismatch" % name)
    if not os.path.exists(T412_REPORT):
        raise SystemExit("FATAL: missing T-412 report")
    xhalf.load_slice("upd").verify()
    xhalf.load_slice("app").verify()


class View:
    def __init__(self, data, base):
        self.data = data
        self.base = base

    def u32(self, va):
        return struct.unpack_from("<I", self.data, va - self.base)[0]

    def u16(self, va):
        return struct.unpack_from("<H", self.data, va - self.base)[0]

    def cstr(self, va, n=120):
        o = va - self.base
        return self.data[o:o + n].split(b"\x00")[0]

    def lit(self, va):
        w = self.u32(va)
        if (w & 0x0F7F0000) != 0x051F0000:
            return None
        imm = w & 0xFFF
        if not ((w >> 23) & 1):
            imm = -imm
        return va + 8 + imm

    def bl(self, va):
        w = self.u32(va)
        if (w >> 28) == 0xF or ((w >> 25) & 7) != 5 or ((w >> 24) & 1) != 1:
            return None
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 1 << 24
        return va + 8 + (imm << 2)


def movw_imm(w):
    if (w & 0x0FF00000) != 0x03000000:
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def movt_imm(w):
    if (w & 0x0FF00000) != 0x03400000:
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


RESULTS = []


def rec(key, label, ok, detail=""):
    RESULTS.append((key, label, bool(ok), detail))
    return bool(ok)


def _eq(v, va, exp):
    return v.u32(va) == exp


# --------------------------------------------------------------------------- #
#  Direct-reference censuses
# --------------------------------------------------------------------------- #
def c_p1(upd, app):
    ok = (os.path.getsize(UPD_PATH) == UPD_SIZE and
          sha256_file(UPD_PATH) == UPD_SHA256 and
          os.path.getsize(APP_PATH) == APP_SIZE and
          sha256_file(APP_PATH) == APP_SHA256)
    return ok, "UPD + APP hashes pinned; T-412 report present"


def c_d1(upd, app):
    # B/BL/BLX(imm) targets to the wrapper path in the UPD.
    hits = []
    for va in range(0x40000000, 0x40000000 + UPD_SIZE, 4):
        w = upd.u32(va)
        if (w >> 28) == 0xF and ((w >> 25) & 7) == 5:
            # BLX(imm)
            h = (w >> 24) & 1
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            t = ((va + 8) & ~3) + (imm << 2) + (h << 1)
            if t in TARGETS:
                hits.append((va, t, "BLX"))
        elif (w >> 28) != 0xF and ((w >> 25) & 7) == 5:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            t = va + 8 + (imm << 2)
            if t in TARGETS:
                hits.append((va, t, "BL" if (w >> 24) & 1 else "B"))
    return (not hits), "UPD B/BL/BLX(imm) to 0x4000FCAC/AD: %d" % len(hits)


def c_d1b(upd, app):
    # The known direct edges are exactly the expected sites; no extra caller.
    got = {}
    for va in range(0x40000000, 0x40000000 + UPD_SIZE, 4):
        w = upd.u32(va)
        if (w >> 28) == 0xF and ((w >> 25) & 7) == 5:
            h = (w >> 24) & 1
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            t = ((va + 8) & ~3) + (imm << 2) + (h << 1)
        elif (w >> 28) != 0xF and ((w >> 25) & 7) == 5:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            t = va + 8 + (imm << 2)
        else:
            continue
        if t in KNOWN_EDGES:
            got.setdefault(t, []).append(va)
    ok = all(tuple(got.get(t, ())) == tuple(sites) for t, sites in KNOWN_EDGES.items())
    return ok, ("known direct edges: 0x4000FC70<-0x40001048/0x40009E64, "
                "0x40016E20<-0x4000FCE8, 0x40016CAC<-0x40016ED4; extra: %s"
                % {hex(t): [hex(v) for v in got.get(t, [])] for t in KNOWN_EDGES})


def c_d2(upd, app):
    hits = []
    for va in range(0x40000000, 0x40000000 + UPD_SIZE, 4):
        if upd.u32(va) in TARGETS:
            hits.append(va)
    return (not hits), "UPD aligned literal words to the wrapper path: %d" % len(hits)


def c_d3(upd, app):
    last = {}
    hits = []
    for va in range(0x40000000, 0x40000000 + UPD_SIZE, 4):
        w = upd.u32(va)
        if (w & 0x0FF00000) == 0x03000000:
            rd = (w >> 12) & 0xF
            last[rd] = (va, movw_imm(w))
        elif (w & 0x0FF00000) == 0x03400000:
            rd = (w >> 12) & 0xF
            if rd in last and 0 < va - last[rd][0] <= 32:
                v = (movt_imm(w) << 16) | last[rd][1]
                if v in TARGETS:
                    hits.append((last[rd][0], va, v))
    return (not hits), "UPD MOVW/MOVT pairs to the wrapper path: %d" % len(hits)


def c_d4(upd, app):
    hits = []
    for va in range(0x40000000, 0x40000000 + UPD_SIZE, 4):
        w = upd.u32(va)
        # ADD/SUB Rd,PC,#imm  (ADR-shaped)
        if (w & 0x0FE00000) in (0x02800000, 0x02400000) and ((w >> 16) & 0xF) == 0xF:
            imm = w & 0xFFF
            if not ((w >> 23) & 1):
                imm = -imm
            t = ((va + 8) & ~3) + imm
            if t in TARGETS:
                hits.append((va, t))
    return (not hits), "UPD ADR/PC-relative add/sub to the wrapper path: %d" % len(hits)


def c_d5(upd, app):
    hits = []
    for va in range(0x40000000, 0x40000000 + APP_SIZE, 4):
        if app.u32(va) in (0x405ADE98, 0x405ADE99):
            hits.append(va)
    return (not hits), "APP aligned literal words to 0x405ADE98: %d" % len(hits)


def c_d6(upd, app):
    hits = []
    for va in range(0x40000000, 0x40000000 + APP_SIZE, 4):
        w = app.u32(va)
        if (w >> 28) == 0xF and ((w >> 25) & 7) == 5:
            h = (w >> 24) & 1
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            t = ((va + 8) & ~3) + (imm << 2) + (h << 1)
            if t in (0x405ADE98, 0x405ADE99):
                hits.append((va, t, "BLX"))
        elif (w >> 28) != 0xF and ((w >> 25) & 7) == 5:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            t = va + 8 + (imm << 2)
            if t in (0x405ADE98, 0x405ADE99):
                hits.append((va, t, "BL"))
    return (not hits), "APP B/BL/BLX(imm) to 0x405ADE98: %d" % len(hits)


# --------------------------------------------------------------------------- #
#  Table inventory
# --------------------------------------------------------------------------- #
def pointer_runs(v, lo, hi):
    """Contiguous aligned words that point into [lo,hi), gap <= 2 words."""
    hits = []
    for va in range(lo, hi, 4):
        if lo <= v.u32(va) < hi:
            hits.append(va)
    runs = []
    cur = []
    for va in hits:
        if cur and va - cur[-1] > 8:
            runs.append(cur)
            cur = []
        cur.append(va)
    if cur:
        runs.append(cur)
    return runs


def c_t1(upd, app):
    runs = pointer_runs(upd, 0x40000000, 0x40000000 + UPD_SIZE)
    entries = []
    for r in runs:
        for va in r:
            entries.append((va, upd.u32(va)))
    bad = [(va, t) for va, t in entries if t in TARGETS]
    ok = bool(runs) and not bad
    return ok, "UPD pointer-run tables: %d runs, %d entries; wrapper entries: %d" % (
        len(runs), len(entries), len(bad))


def c_t2(upd, app):
    # The monitor command table: 0x4009D6C0..0x4009D790, 8-byte rows.
    rows = []
    for va in range(0x4009D6C0, 0x4009D790, 8):
        rows.append((va, upd.u32(va), upd.u32(va + 4)))
    isp = [r for r in rows if r[0] == 0x4009D708]
    bad = [r for r in rows if r[2] in TARGETS or r[1] in TARGETS]
    ok = (len(isp) == 1 and isp[0][1] == 0x40091B0A and isp[0][2] == 0x40009DE4 and
          not bad)
    return ok, ("monitor command table 0x4009D6C0..0x4009D790: %d rows; "
                "isp row 0x4009D708 -> 0x40009DE4; wrapper entries: %d" % (len(rows), len(bad)))


def c_t3(upd, app):
    words = [0x400124C8, 0x400124CC, 0x400124D0, 0x400124D4, 0x400124D8]
    vals = [upd.u32(a) for a in words]
    ok = (vals == [0x3F00D000, 0x4007E840, 0x4007E8CC, 0x10003000, 0x40000200] and
          all(v not in TARGETS for v in vals))
    return ok, ("0x400124C8..0x400124D8 is a boot parameter/literal block, not a "
                "function-pointer table: %s" % (" ".join("0x%X" % v for v in vals)))


def c_t4(upd, app):
    # The first stage has no IPC/mailbox dispatch vocabulary.  (The 0xF1000000
    # word is a map_desc MMIO base, not an IPC dispatcher; T-321/T-201.)
    bad = []
    for s in (b"ipc", b"IPC", b"dualos", b"Dualos", b"mailbox", b"Mailbox"):
        if s in upd.data:
            bad.append(s)
    return (not bad), "UPD IPC/mailbox vocabulary: %s" % (bad if bad else "none")


def c_t5(upd, app):
    # APP IPC/PTP table entries do not reference the memory wrapper.
    # PTP command table at 0x40C0DE48 (T-144) and the DualosIpc dispatch strings.
    table = [app.u32(a) for a in range(0x40C0DE48, 0x40C0DE48 + 0x40, 4)]
    bad = [v for v in table if v in (0x405ADE98, 0x405ADE99)]
    return (not bad), "APP PTP command table 0x40C0DE48 entries: %d; wrapper refs: %d" % (
        len(table), len(bad))


def c_t6(upd, app):
    # False lead: the APP's 0x4000FC5C is a bitfield unpacker, not the UPD wrapper.
    ok = (_eq(app, 0x4000FC5C, 0xE92D4008) and
          _eq(app, 0x4000FC60, 0xE1A03CA0) and
          _eq(app, 0x4000FC64, 0xE2833050) and
          _eq(app, 0x4000FCAC, 0xE1A03FA1) and
          _eq(app, 0x4000FCB0, 0xE0900003))
    return ok, ("APP 0x4000FC5C is a bitfield unpacker (lsr/ubfx), not the UPD "
                "0x4000FCAC wrapper; the tooling index's callers are APP-only")


def c_c1(upd, app):
    # The wrapper's prologue and its tail branch are the anchor.
    ok = (_eq(upd, 0x4000FCAC, 0xE92D40F8) and
          _eq(upd, 0x4000FCE8, 0xEA001C4C))
    return ok, ("UPD 0x4000FCAC is the in-memory wrapper; no held direct/table/IPC "
                "caller -> outside the held bytes")


CHECKS = [
    ("P1", "provenance: UPD + APP + T-412 report", c_p1),
    ("D1", "UPD B/BL/BLX(imm) to the wrapper path", c_d1),
    ("D1b", "known direct edges are exactly the expected sites", c_d1b),
    ("D2", "UPD aligned literal words to the wrapper path", c_d2),
    ("D3", "UPD MOVW/MOVT to the wrapper path", c_d3),
    ("D4", "UPD ADR/PC-relative to the wrapper path", c_d4),
    ("D5", "APP literal words to 0x405ADE98", c_d5),
    ("D6", "APP B/BL/BLX(imm) to 0x405ADE98", c_d6),
    ("T1", "UPD function-pointer runs; no wrapper entry", c_t1),
    ("T2", "monitor command table; no wrapper entry", c_t2),
    ("T3", "0x400124D8 block is parameters, not a table", c_t3),
    ("T4", "UPD has no IPC/mailbox dispatch", c_t4),
    ("T5", "APP PTP command table; no memory-wrapper ref", c_t5),
    ("T6", "APP 0x4000FC5C false lead", c_t6),
    ("C1", "scoped negative: caller outside the held bytes", c_c1),
]


def run(upd, app, only=None):
    out = []
    for k, label, fn in CHECKS:
        if only is not None and k not in only:
            continue
        try:
            ok, detail = fn(upd, app)
        except Exception as e:
            ok, detail = False, "exception: %s" % e
        out.append((k, label, ok, detail))
    return out


def main_views():
    return (View(open(UPD_PATH, "rb").read(), 0x40000000),
            View(open(APP_PATH, "rb").read(), 0x40000000))


def mutate(data, va, newbytes):
    b = bytearray(data)
    o = va - 0x40000000
    b[o:o + len(newbytes)] = newbytes
    return bytes(b)


def le32(w):
    return struct.pack("<I", w)


def self_test(upd, app):
    tests = [
        ("D2", "upd", 0x4008A000, le32(0x4000FCAC)),      # plant a literal
        ("D1", "upd", 0x4000F800, le32(0xEB000129)),      # BL 0x4000FCAC
        ("D3", "upd", 0x4008A100,
         le32(0xE30F0CAC) + le32(0xE3440000)),            # movw/movt r0
        ("T3", "upd", 0x400124D8, le32(0x4000FCAC)),      # block word
        ("D5", "app", 0x40C20000, le32(0x405ADE98)),      # plant APP literal
        ("T6", "app", 0x4000FC60, le32(0xE1A03CA1)),      # APP false lead
        ("T2", "upd", 0x4009D6C0, le32(0x4000FCAC)),      # monitor table entry
        ("T4", "upd", 0x4008A200, b"ipc"),                # plant IPC string
        ("T5", "app", 0x40C0DE48, le32(0x405ADE98)),      # PTP table entry
        ("C1", "upd", 0x4000FCAC, le32(0xE92D40F9)),      # wrapper prologue
    ]
    ok = 0
    fail = []
    for key, kind, va, new in tests:
        if kind == "upd":
            v = View(mutate(upd.data, va, new), 0x40000000)
            res = run(v, app, only={key})
        else:
            v = View(mutate(app.data, va, new), 0x40000000)
            res = run(upd, v, only={key})
        hit = [r for r in res if r[0] == key]
        if hit and not hit[0][2]:
            ok += 1
        else:
            fail.append((key, va, hit[0][2] if hit else None))
    print("\nSelf-test: %d/%d mutants caught" % (ok, ok + len(fail)))
    for k, va, passed in fail:
        print("  MISS  %s  %s  check_passed=%s" % (k, va, passed))
    return not fail


def main():
    verify_inputs()
    upd, app = main_views()
    if "--self-test" in sys.argv:
        ok = self_test(upd, app)
        raise SystemExit(0 if ok else 1)
    results = run(upd, app)
    npass = sum(1 for _k, _l, ok, _d in results if ok)
    for k, label, ok, detail in results:
        print("%-3s %s  %s%s" % (k, "PASS" if ok else "FAIL", label,
                                 ("  | " + detail) if detail else ""))
    print("\n%d/%d checks PASS" % (npass, len(results)))
    raise SystemExit(0 if npass == len(results) else 1)


if __name__ == "__main__":
    main()
