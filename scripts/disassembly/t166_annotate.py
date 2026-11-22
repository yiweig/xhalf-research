#!/usr/bin/env python3
"""T-166: hash-pinned, read-only A32 annotating disassembler (exploration aid).

Not an assertion tool.  It exists so that manual reading of the two candidate
``usbModeSet(1)`` sites resolves every ``ldr rX, =value`` pool word mechanically
(``xhalf.Slice.decode_word``) instead of by hand arithmetic, and prints the
string when the value points into the verified slice.

Usage::

    python3 scripts/disassembly/t166_annotate.py STARTVA ENDVA [--raw]

* Refuses to run unless ``xhalf.load_slice("app")`` verifies size + SHA-256
  (exit 2 on any artifact/hash failure).
* Writes nothing, opens the slice O_RDONLY, never executes firmware.
* ``STARTVA``/``ENDVA`` are hex or decimal; the range is end-exclusive
  ``[STARTVA, ENDVA)`` and must be 4-byte aligned and inside the slice.
* Capstone 5.0.7 is used **for mnemonics only**; every literal-pool value shown
  is recomputed by ``xhalf.decode_word`` (independent of Capstone).
"""
from __future__ import annotations

import os
import re
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))

import xhalf  # noqa: E402

try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
except ImportError:  # pragma: no cover
    Cs = None


def _int(text: str) -> int:
    return int(text, 0)


def _printable(blob: bytes, needle: bytes, back: int = 24, fwd: int = 60) -> str | None:
    """Return a short printable run around ``needle`` if it looks like a C string."""
    i = blob.find(needle)
    if i < 0:
        return None
    start = i
    while start > 0 and 32 <= blob[start - 1] < 127:
        start -= 1
        if i - start > back:
            break
    end = i
    while end < len(blob) and 32 <= blob[end] < 127 and end - i < fwd:
        end += 1
    run = blob[start:end]
    if len(run) < 4:
        return None
    return run.decode("latin1")


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: t166_annotate.py STARTVA ENDVA [--raw]", file=sys.stderr)
        return 2
    start, end = _int(argv[1]), _int(argv[2])
    if start & 3 or end & 3 or end <= start:
        print("range must be 4-byte aligned and non-empty", file=sys.stderr)
        return 2

    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("ARTIFACT FAILURE: %s" % exc, file=sys.stderr)
        return 2

    try:
        off = sl.va_to_off(start)
        sl.va_to_off(end - 4)
    except xhalf.SliceBoundsError as exc:
        print("RANGE FAILURE: %s" % exc, file=sys.stderr)
        return 2

    blob = sl.read(0, sl.size)
    length = end - start
    code = sl.read(off, length)

    md = None
    if Cs is not None:
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)

    print("# slice app %s  %d B  sha256 %s VERIFIED" % (sl.path, sl.size, sl.sha256))
    print("# VA = 0x%08X + file_offset (PROVISIONAL); range [0x%08X,0x%08X) end-exclusive"
          % (sl.va_base, start, end))
    print("# capstone %s (mnemonics only); literal values from xhalf.decode_word"
          % (getattr(__import__("capstone"), "__version__", "?") if md else "absent"))

    for va in range(start, end, 4):
        word = struct.unpack_from("<I", blob, va - sl.va_base)[0]
        try:
            d = sl.decode_word(va)
        except Exception:  # pragma: no cover - decoder should not fail on aligned words
            d = None

        text = ""
        if md is not None:
            ins = list(md.disasm(blob[va - sl.va_base: va - sl.va_base + 4], va))
            text = ("%-8s %s" % (ins[0].mnemonic, ins[0].op_str)) if ins else "<undecoded>"
        else:
            text = "<no-capstone>"

        note = ""
        if d is not None and d.kind == "ldr_literal" and d.pool_value is not None:
            v = d.pool_value
            s = _printable(blob, struct.pack("<I", v)) if 0x40000000 <= v < 0x40E38400 else None
            note = "  ; =0x%08X pool@0x%08X" % (v, d.pool_va)
            if s:
                note += ' "%s"' % s.replace("\x1b", "\\e")
            elif 0x40000000 <= v < 0x40E38400:
                note += " (in-image off 0x%X)" % (v - sl.va_base)
        elif d is not None and d.kind in ("b", "bl", "blx_imm"):
            note = "  ; -> 0x%08X" % d.target
        elif d is not None and d.kind in ("movw", "movt") and d.pair_value is not None:
            note = "  ; pair=0x%08X" % d.pair_value

        print("0x%08X  %08X  %-32s%s" % (va, word, text, note))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
