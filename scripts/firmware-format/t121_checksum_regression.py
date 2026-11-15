#!/usr/bin/env python3
"""t121_checksum_regression.py -- read-only regression for the FPUPDATE.DAT
additive container checksum (T-121).

What this verifies
------------------
For each owner-supplied original image, the little-endian u32 word at file
offset 0x1FC is an *additive correction word* such that

    sum of little-endian u32 words over [0, extent)  ==  0  (mod 2**32)
    extent = u32 little-endian at file offset 0x10
    the final partial word is zero-padded on the right to 4 bytes
    the stored word at 0x1FC is inside the summed range
    the 0x500-byte trailer (present in 1.20/1.30/2.00, absent in 1.01)
    is outside the summed range

Because 0x1FC is inside the summed range, the relation is equivalent to
    stored_word == -(sum of all other words) mod 2**32.

Design constraints (project AGENTS.md)
--------------------------------------
* Read-only. Originals are opened "rb" only. No file is written, renamed,
  deleted, extracted or executed. Synthetic corruption exists only inside
  bytearray/BytesIO copies and is never materialised on disk.
* Fail-closed: pinned sizes and SHA-256 values are checked before any
  arithmetic; a mismatch stops with exit code 2.
* Full-file SHA-256 is recomputed after all work and compared with the
  before value; any change is a FAIL.
* DETECTION vs VERIFICATION: this tool verifies an arithmetic integrity
  relation. It does NOT establish cryptographic authentication, a signature,
  a producer identity, or that any updater enforces this field.

Usage
-----
    python3 scripts/firmware-format/t121_checksum_regression.py
        Full regression: self-test, provenance, all four checksums, trailer
        layout rule, in-memory corruption controls, algorithm discriminants,
        and before/after hashes. Exit 0 iff every check passes.

    python3 scripts/firmware-format/t121_checksum_regression.py --self-test
        Synthetic in-memory self-test only. No firmware file is opened.
        Useful to check the arithmetic and fail-closed paths in isolation.

Exit codes: 0 all checks pass, 1 one or more checks failed,
            2 STOP on input provenance (missing file, size or SHA-256 drift).

Tested with CPython 3.14.6 on macOS 26.6.2. No third-party dependencies.
"""

from __future__ import annotations

import argparse
import array
import hashlib
import io
import os
import struct
import sys

# ---------------------------------------------------------------------------
# Pinned provenance and expected values
# ---------------------------------------------------------------------------

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ORIG = os.path.join(REPO, "firmware", "original")

ORDER = ("1.01", "1.20", "1.30", "2.00")
MASK32 = 0xFFFFFFFF
CHUNK = 1 << 20                 # multiple of 4; words never straddle chunks
HEADER = 0x200                  # container header read for fields
LENGTH_FIELD = 0x10             # u32 LE: checksummed content length ("T")
CHECKSUM_FIELD = 0x1FC          # u32 LE: additive correction word
TRAILER_LEN = 0x500             # 1.20/1.30/2.00 only; outside [0, T)

# Pinned inputs: research/firmware-format/container-map.md §1 and
# findings/confirmed.md item 15. `extent` and `stored` are separately pinned
# so a drift in the header field itself fails rather than silently redefining
# the checksummed range.
PINNED = {
    "1.01": dict(
        size=0x9ABCE8A, extent=0x9ABCE8A, trailer=0,
        sha256="a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d",
        stored=0x17A50ADE,
    ),
    "1.20": dict(
        size=0x9C2478A, extent=0x9C2428A, trailer=TRAILER_LEN,
        sha256="a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9",
        stored=0xBD97FB5C,
    ),
    "1.30": dict(
        size=0x9C0CE6A, extent=0x9C0C96A, trailer=TRAILER_LEN,
        sha256="72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b",
        stored=0x7D95B06C,
    ),
    "2.00": dict(
        size=0x9E1D66A, extent=0x9E1D16A, trailer=TRAILER_LEN,
        sha256="3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
        stored=0x03B263C0,
    ),
}

# Documented values of competing interpretations. Pinned as regressions from
# T-013 §5 (BE column) and T-117 §5 (scope table):
#   be_pad        BE u32 words, final partial word zero-extended on the right
#                 (the coherent same-convention BE reading used by T-013)
#   be_complete   BE u32 words over complete words only, partial word dropped
#                 (this is the convention behind T-117 §5's "BE words" column)
#   le_drop_tail  declared LE form but final partial word dropped
#   le_whole      declared LE form over [0, file_size), i.e. trailer included
EXPECTED = {
    "1.01": dict(be_pad=0xDE5AE8C8, be_complete=0xDE5BE8C8,
                 le_drop_tail=0xFFFF0001, le_whole=0x00000000),
    "1.20": dict(be_pad=0x39C1BE3E, be_complete=0x39C2BE3E,
                 le_drop_tail=0xFFFF0001, le_whole=0x0BBEB062),
    "1.30": dict(be_pad=0xF30872D0, be_complete=0xF30972D0,
                 le_drop_tail=0xFFFF0001, le_whole=0x2215EA88),
    "2.00": dict(be_pad=0x46BA21FA, be_complete=0x46BB21FA,
                 le_drop_tail=0xFFFF0001, le_whole=0x9CE73B94),
}

DISCLAIMER = (
    "checksum valid != cryptographically signed/authentic: this verifies one "
    "additive integrity relation only; it says nothing about a signature, a "
    "key, a producer identity, or whether any updater enforces the field."
)


# ---------------------------------------------------------------------------
# Reporting and errors
# ---------------------------------------------------------------------------

class ShortBuffer(Exception):
    """Declared extent exceeds the bytes actually available."""


class Report:
    def __init__(self) -> None:
        self.total = 0
        self.failed = 0

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.total += 1
        if not ok:
            self.failed += 1
        line = "%-4s %-72s %s" % ("PASS" if ok else "FAIL", name, detail)
        print(line.rstrip())
        return ok

    def summary(self) -> int:
        print()
        if self.failed:
            print("RESULT: FAIL -- %d of %d checks failed" % (self.failed, self.total))
            print("NOTE: " + DISCLAIMER)
            return 1
        print("RESULT: PASS -- %d of %d checks passed" % (self.total, self.total))
        print("NOTE: " + DISCLAIMER)
        return 0


# ---------------------------------------------------------------------------
# Primitives
# ---------------------------------------------------------------------------

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def read_at(fh, offset: int, length: int) -> bytes:
    fh.seek(offset)
    data = fh.read(length)
    if len(data) != length:
        raise ShortBuffer(
            "short read at 0x%X: wanted %d, got %d" % (offset, length, len(data))
        )
    return data


def u32_at(fh, offset: int) -> int:
    return int.from_bytes(read_at(fh, offset, 4), "little")


def byte_delta_word(offset: int, old: int, new: int) -> int:
    """Change mod 2**32 in the containing u32 when one byte changes OLD -> NEW.

    A decrease borrows, so the subtraction must be taken mod 2**32 before the
    shift rather than only mod 256 (e.g. 0x89 -> 0x76 is -0x13, not +0xED).
    """
    shift = 8 * (offset % 4)
    return ((new - old) << shift) & MASK32


def layout_ok(file_size: int, extent: int, has_trailer: bool) -> bool:
    """Strict size rule: extent + optional trailer accounts for the whole file."""
    return file_size == extent + (TRAILER_LEN if has_trailer else 0)


def sum_words(stream, extent: int, *, byteorder: str = "little",
              drop_tail: bool = False, patches: dict[int, bytes] | None = None
              ) -> int:
    """Additive u32 sum over [0, extent); final partial word zero-padded.

    The stream must support seek/tell/read. Nothing is written. `patches`
    maps absolute offsets to replacement byte strings; they are applied only
    to per-chunk copies, which is how synthetic corruption stays in memory.
    The final partial word is zero-extended on the right in both byte orders,
    so only the word interpretation changes for the BE discriminant.
    """
    if patches:
        for off, val in patches.items():
            if off < 0 or off + len(val) > extent:
                raise ValueError("patch at 0x%X outside [0,0x%X)" % (off, extent))
    stream.seek(0, os.SEEK_END)
    available = stream.tell()
    stream.seek(0)
    if extent > available:
        raise ShortBuffer(
            "declared extent 0x%X exceeds available 0x%X" % (extent, available)
        )

    if array.array("I").itemsize != 4:
        raise RuntimeError("this platform's array('I') is not 32-bit")
    swap = (byteorder == "little") != (sys.byteorder == "little")
    total = 0
    done = 0
    body = extent - (extent % 4)
    while done < body:
        n = min(CHUNK, body - done)
        raw = stream.read(n)
        if len(raw) != n:
            raise ShortBuffer("short read in word body at 0x%X" % done)
        if patches:
            hit = any(done < off + len(val) and off < done + n
                      for off, val in patches.items())
            if hit:
                buf = bytearray(raw)
                for off, val in patches.items():
                    for i, b in enumerate(val):
                        j = off + i - done
                        if 0 <= j < n:
                            buf[j] = b
                raw = buf
        words = array.array("I")
        words.frombytes(raw)
        if swap:
            words.byteswap()
        total = (total + sum(words)) & MASK32
        done += n

    rem = extent - body
    if rem and not drop_tail:
        tail = stream.read(rem)
        if len(tail) != rem:
            raise ShortBuffer("short read in final partial word")
        if patches:
            tbuf = bytearray(tail)
            for off, val in patches.items():
                for i, b in enumerate(val):
                    j = off + i - body
                    if 0 <= j < rem:
                        tbuf[j] = b
            tail = tbuf
        total = (total + int.from_bytes(tail + b"\x00" * (4 - rem), byteorder)) & MASK32
    return total


def correction_word(blob: bytes, extent: int) -> int:
    """Value that must sit at 0x1FC for the declared LE sum to be zero."""
    tmp = bytearray(blob[:extent])
    tmp[CHECKSUM_FIELD:CHECKSUM_FIELD + 4] = b"\x00" * 4
    total = sum_words(io.BytesIO(tmp), extent)
    return (-total) & MASK32


# ---------------------------------------------------------------------------
# Synthetic self-test (no firmware access)
# ---------------------------------------------------------------------------

def build_fixture(extent: int = 0x1000, trailer: int = 0) -> bytes:
    body = bytearray(extent)
    for i in range(extent):
        body[i] = (i * 37 + 11) & 0xFF
    body[0:4] = b"TEST"
    body[LENGTH_FIELD:LENGTH_FIELD + 4] = extent.to_bytes(4, "little")
    body[CHECKSUM_FIELD:CHECKSUM_FIELD + 4] = b"\x00" * 4
    corr = correction_word(bytes(body), extent)
    body[CHECKSUM_FIELD:CHECKSUM_FIELD + 4] = corr.to_bytes(4, "little")
    if trailer:
        body += b"\x5A" * trailer
    return bytes(body)


def run_self_test(report: Report, *, standalone: bool) -> None:
    print("== self-test: synthetic in-memory fixture (no firmware opened) ==")
    # extent % 4 == 2 mirrors all four real images, so the final partial word
    # and the drop-tail discriminant are actually exercised.
    extent = 0x1002
    trailer = TRAILER_LEN
    fx = build_fixture(extent, trailer)

    report.check("fixture: declared LE form sums to zero",
                 sum_words(io.BytesIO(fx), extent) == 0,
                 "extent=0x%X, tail=%d B" % (extent, extent % 4))

    # Fail-closed truncation: declared extent larger than the available bytes.
    try:
        sum_words(io.BytesIO(fx[:0x800]), extent)
        truncated = False
    except ShortBuffer:
        truncated = True
    report.check("fixture: truncated buffer raises ShortBuffer (no false PASS)",
                 truncated)

    # Mis-sized layouts must be rejected by the structural rule.
    report.check("layout: extent + 0x500 == file size accepted",
                 layout_ok(extent + trailer, extent, True))
    report.check("layout: missing trailer rejected",
                 not layout_ok(extent, extent, True))
    report.check("layout: unexpected trailer rejected",
                 not layout_ok(extent + trailer, extent, False))

    # Data-byte control: exact additive delta, in memory only.
    off = 0x400
    old = fx[off]
    new = old ^ 0xFF
    delta = byte_delta_word(off, old, new)
    t = sum_words(io.BytesIO(fx), extent, patches={off: bytes([new])})
    report.check("fixture: data byte change yields exact delta",
                 t == delta and t != 0,
                 "0x%X 0x%02X->0x%02X delta=0x%08X total=0x%08X"
                 % (off, old, new, delta, t))

    # A fresh correction word must restore zero under the same patch.
    stored = int.from_bytes(fx[CHECKSUM_FIELD:CHECKSUM_FIELD + 4], "little")
    fixed = (stored - delta) & MASK32
    t2 = sum_words(io.BytesIO(fx), extent,
                   patches={off: bytes([new]),
                            CHECKSUM_FIELD: fixed.to_bytes(4, "little")})
    report.check("fixture: recomputed correction word restores zero",
                 t2 == 0 and fixed != stored,
                 "new stored=0x%08X" % fixed)

    # Correction-field byte control: validity changes by exactly the delta.
    cold = fx[CHECKSUM_FIELD]
    cnew = cold ^ 0xFF
    cdelta = byte_delta_word(CHECKSUM_FIELD, cold, cnew)
    t3 = sum_words(io.BytesIO(fx), extent,
                   patches={CHECKSUM_FIELD: bytes([cnew])})
    report.check("fixture: correction-field byte change yields exact delta",
                 t3 == cdelta and t3 != 0,
                 "0x%02X->0x%02X total=0x%08X" % (cold, cnew, t3))

    # Discriminants must not accidentally reproduce zero.
    drop = sum_words(io.BytesIO(fx), extent, drop_tail=True)
    be = sum_words(io.BytesIO(fx), extent, byteorder="big")
    whole = sum_words(io.BytesIO(fx), extent + trailer)
    report.check("fixture: dropping final partial word is nonzero", drop != 0,
                 "total=0x%08X" % drop)
    report.check("fixture: big-endian words are nonzero", be != 0,
                 "total=0x%08X" % be)
    report.check("fixture: including trailer is nonzero", whole != 0,
                 "total=0x%08X" % whole)

    # The fixture itself is immutable (BytesIO only).
    report.check("fixture: source bytes unchanged after in-memory controls",
                 fx[off] == old and fx[CHECKSUM_FIELD] == cold)
    if standalone:
        print()


# ---------------------------------------------------------------------------
# Full regression over the four originals
# ---------------------------------------------------------------------------

def run_full(report: Report) -> int:
    run_self_test(report, standalone=False)

    print("\n== provenance: pinned size and SHA-256 (fail-closed) ==")
    before: dict[str, str] = {}
    paths: dict[str, str] = {}
    stop = False
    for label in ORDER:
        path = os.path.join(ORIG, label, "FPUPDATE.DAT")
        paths[label] = path
        if not os.path.isfile(path):
            print("STOP %-72s %s" % ("%s: input missing" % label, path))
            stop = True
            continue
        size = os.path.getsize(path)
        digest = sha256_file(path)
        before[label] = digest
        ok_size = report.check("%s: size 0x%X (%s B)" % (label, size, format(size, ",")),
                               size == PINNED[label]["size"],
                               "pinned 0x%X" % PINNED[label]["size"])
        ok_hash = report.check("%s: SHA-256 %s" % (label, digest),
                               digest == PINNED[label]["sha256"])
        stop = stop or not (ok_size and ok_hash)
    if stop:
        print("\nSTOP: input provenance does not match the pinned values; "
              "no checksum arithmetic was attempted.")
        print("NOTE: " + DISCLAIMER)
        return 2

    print("\n== checksum and trailer layout ==")
    totals: dict[str, int] = {}
    for label in ORDER:
        pin = PINNED[label]
        path = paths[label]
        with open(path, "rb") as fh:
            hdr = read_at(fh, 0, HEADER)
            extent = int.from_bytes(hdr[LENGTH_FIELD:LENGTH_FIELD + 4], "little")
            stored = int.from_bytes(hdr[CHECKSUM_FIELD:CHECKSUM_FIELD + 4], "little")
            report.check("%s: extent field == pinned value" % label,
                         extent == pin["extent"],
                         "0x%X (%s B)" % (extent, format(extent, ",")))
            report.check("%s: stored word at 0x1FC == pinned value" % label,
                         stored == pin["stored"], "0x%08X" % stored)
            report.check("%s: layout rule (%s)" % (
                label,
                "extent + 0x500 == size" if pin["trailer"] else "extent == size"),
                layout_ok(pin["size"], extent, bool(pin["trailer"])),
                "extent=0x%X size=0x%X" % (extent, pin["size"]))
            total = sum_words(fh, extent)
            totals[label] = total
            report.check("%s: sum LE u32 over [0,0x%X) == 0 mod 2**32"
                         % (label, extent),
                         total == 0, "total=0x%08X" % total)

    print("\n== algorithm discriminants (must NOT reproduce zero) ==")
    for label in ORDER:
        pin = PINNED[label]
        exp = EXPECTED[label]
        with open(paths[label], "rb") as fh:
            extent = pin["extent"]
            be_pad = sum_words(fh, extent, byteorder="big")
            be_complete = sum_words(fh, extent, byteorder="big", drop_tail=True)
            drop_tail = sum_words(fh, extent, drop_tail=True)
            whole = sum_words(fh, pin["size"])
        report.check("%s: BE words, zero-extended tail (T-013 convention)"
                     % label, be_pad == exp["be_pad"] and be_pad != 0,
                     "0x%08X" % be_pad)
        report.check("%s: BE complete words only (T-117 BE column)"
                     % label, be_complete == exp["be_complete"] and be_complete != 0,
                     "0x%08X" % be_complete)
        report.check("%s: LE final partial word dropped" % label,
                     drop_tail == exp["le_drop_tail"] and drop_tail != 0,
                     "0x%08X" % drop_tail)
        note = "0x%08X" % whole
        if not pin["trailer"]:
            note += " (same range as extent: 1.01 has no trailer)"
        report.check("%s: LE over [0, file size), trailer included" % label,
                     whole == exp["le_whole"]
                     and (whole != 0 if pin["trailer"] else True),
                     note)
        report.check("%s: declared LE sum differs from every non-declared form"
                     % label,
                     totals[label] == 0 and 0 not in (be_pad, be_complete,
                                                      drop_tail)
                     and (whole != 0 or not pin["trailer"]))

    print("\n== in-memory corruption controls (nothing written) ==")
    data_off = 0x100000  # well inside every extent, away from the header
    for label in ORDER:
        pin = PINNED[label]
        extent = pin["extent"]
        with open(paths[label], "rb") as fh:
            old = read_at(fh, data_off, 1)[0]
            new = old ^ 0xFF
            delta = byte_delta_word(data_off, old, new)
            t = sum_words(fh, extent, patches={data_off: bytes([new])})
            report.check("%s: data byte 0x%X 0x%02X->0x%02X yields exact delta"
                         % (label, data_off, old, new),
                         t == delta and t != 0,
                         "delta=0x%08X total=0x%08X" % (delta, t))

            stored = pin["stored"]
            fixed = (stored - delta) & MASK32
            t2 = sum_words(fh, extent,
                           patches={data_off: bytes([new]),
                                    CHECKSUM_FIELD: fixed.to_bytes(4, "little")})
            report.check("%s: recomputed 0x1FC restores zero under same data change"
                         % label, t2 == 0 and fixed != stored,
                         "new stored=0x%08X" % fixed)

            cold = read_at(fh, CHECKSUM_FIELD, 1)[0]
            cnew = cold ^ 0xFF
            cdelta = byte_delta_word(CHECKSUM_FIELD, cold, cnew)
            t3 = sum_words(fh, extent, patches={CHECKSUM_FIELD: bytes([cnew])})
            report.check("%s: correction-field byte 0x%02X->0x%02X yields exact delta"
                         % (label, cold, cnew),
                         t3 == cdelta and t3 != 0,
                         "delta=0x%08X total=0x%08X" % (cdelta, t3))

            report.check("%s: control bytes re-read from disk are unchanged" % label,
                         read_at(fh, data_off, 1)[0] == old
                         and read_at(fh, CHECKSUM_FIELD, 1)[0] == cold)

    print("\n== post-run integrity: full-file SHA-256 unchanged ==")
    for label in ORDER:
        after = sha256_file(paths[label])
        report.check("%s: SHA-256 before == after" % label,
                     after == before[label], after)

    return report.summary()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Read-only FPUPDATE.DAT additive-checksum regression (T-121). "
                    "Verifies integrity arithmetic only, never authenticity.")
    ap.add_argument("--self-test", action="store_true",
                    help="run only the synthetic in-memory self-test; no firmware opened")
    args = ap.parse_args(argv)

    print("T-121 additive container checksum regression (read-only)")
    print("python %d.%d.%d" % sys.version_info[:3])
    print("root: %s" % REPO)
    print("algorithm: sum LE u32 over [0, u32@0x10), stored word @0x1FC included,")
    print("           final partial word zero-padded, 0x500 trailer excluded; expect 0")
    print()

    report = Report()
    if args.self_test:
        run_self_test(report, standalone=False)
        return report.summary()
    return run_full(report)


if __name__ == "__main__":
    sys.exit(main())
