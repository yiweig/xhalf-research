#!/usr/bin/env python3
"""T-171 reading aid: bounded A32 listing / word dump over the hash-pinned APP slice.

Read-only, offline.  No assertion in the T-171 report depends on this script; it
exists so a reader (or validator) can re-read the exact words the report cites.
The load-bearing evidence is re-derived from raw masks in ``t171_usb_dpc.py``.

Usage::

    python3 scripts/disassembly/t171_dump.py 0x40055D50 0x40055E00
    python3 scripts/disassembly/t171_dump.py 0x40055D50 0x40055E00 --words
    python3 scripts/disassembly/t171_dump.py 0x40055D50 0x40055E00 --callers

Address model (PROVISIONAL): VA = 0x40000000 + slice offset.
Exit codes: 0 ok, 2 artifact/hash failure, 3 usage/bounds error.
"""

from __future__ import annotations

import argparse
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.join(os.path.dirname(SCRIPT_DIR), "analysis")
if ANALYSIS not in sys.path:
    sys.path.insert(0, ANALYSIS)

import xhalf  # noqa: E402

try:
    import capstone  # noqa: E402
except ImportError:  # pragma: no cover
    capstone = None


def _parse_addr(text: str) -> int:
    return int(text, 0)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("start", type=_parse_addr)
    ap.add_argument("end", type=_parse_addr)
    ap.add_argument("--words", action="store_true", help="raw word dump instead of listing")
    ap.add_argument("--callers", action="store_true", help="list direct branch referrers of each word in range")
    args = ap.parse_args(argv)

    try:
        sl = xhalf.load_slice("app")  # verifies size + SHA-256 on first access
        if args.end <= args.start:
            print("end must be > start", file=sys.stderr)
            return 3
        off0 = sl.va_to_off(args.start)
        off1 = sl.va_to_off(args.end - 4)
        blob = sl.read(off0, off1 - off0 + 4)
    except (xhalf.ArtifactError, xhalf.SliceBoundsError) as exc:
        print("ARTIFACT FAILURE: %s" % exc, file=sys.stderr)
        return 2

    print("# slice sha256 = %s" % sl.sha256)
    if args.words:
        for i in range(0, len(blob), 4):
            w = int.from_bytes(blob[i : i + 4], "little")
            print("0x%08X  %08X" % (args.start + i, w))
        return 0

    if capstone is None:
        print("capstone not installed", file=sys.stderr)
        return 3
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    for insn in md.disasm(blob, args.start):
        print("0x%08X  %08X  %-8s %s" % (insn.address, int.from_bytes(insn.bytes, "little"),
                                         insn.mnemonic, insn.op_str))

    if args.callers:
        print("\n# direct branch referrers (whole slice, aligned words)")
        words = sl.read(0, sl.size)
        for target in range(args.start, args.end, 4):
            hits = []
            for i in range(0, len(words) - 3, 4):
                w = int.from_bytes(words[i : i + 4], "little")
                if not xhalf._is_branch(w):
                    continue
                if xhalf.branch_target(w, 0x40000000 + i) == target:
                    hits.append(0x40000000 + i)
            print("0x%08X  %s" % (target, " ".join("0x%08X" % h for h in hits) or "-"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
