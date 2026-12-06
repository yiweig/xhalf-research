#!/usr/bin/env python3
"""T-340 — targeted disassembler / literal-xref helper for the film-lever bug.

Read-only.  Verifies the 2.00 APP slice through ``xhalf.load_slice()`` (fails
closed on a size/SHA-256 mismatch) and disassembles A32 little-endian with
capstone.  No firmware bytes are written anywhere; nothing is executed.

Usage (repo venv)::

    .venv/bin/python3 -u scripts/disassembly/t340_dis.py dis 0x4022A5A4 0x4022AA00
    .venv/bin/python3 -u scripts/disassembly/t340_dis.py dis 0x4043B580 0x4043B6D0 --raw
    .venv/bin/python3 -u scripts/disassembly/t340_dis.py refs 0x40B23AD8
    .venv/bin/python3 -u scripts/disassembly/t340_dis.py word 0x4022A6E8 4
    .venv/bin/python3 -u scripts/disassembly/t340_dis.py str 0x40B23AD8

The VA mapping ``va = 0x40000000 + file_offset`` is the repository's
PROVISIONAL link mapping; it is not a physical address claim.
"""

from __future__ import annotations

import argparse
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "analysis"))
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

try:
    import capstone  # noqa: E402
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs
except ImportError as exc:  # pragma: no cover
    raise SystemExit("capstone is required (repo venv .venv/bin/python3): %s" % exc)


def _slice() -> "xhalf.Slice":
    # load_slice() verifies size + SHA-256 and raises ArtifactError on mismatch.
    return xhalf.load_slice("app")


def _parse_int(text: str) -> int:
    raw = text.strip()
    value = int(raw, 16) if raw.lower().startswith("0x") else int(raw, 10)
    if not 0 <= value <= 0xFFFFFFFF:
        raise argparse.ArgumentTypeError("value does not fit in 32 bits: %r" % text)
    return value


def _md() -> "capstone.Cs":
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    return md


def cmd_dis(args: argparse.Namespace) -> int:
    sl = _slice()
    start, end = args.start, args.end
    if end <= start:
        raise SystemExit("end must be greater than start")
    off = sl.va_to_off(start)
    length = end - start
    data = sl.read(off, length)
    md = _md()
    print("# capstone %s  A32 LE  VA=0x40000000+off (PROVISIONAL)" % capstone.__version__)
    print("# range [0x%08X, 0x%08X)  file [0x%06X, 0x%06X)" % (start, end, off, off + length))
    for insn in md.disasm(data, start):
        raw = " ".join("%02x" % b for b in insn.bytes)
        comment = ""
        if insn.mnemonic in ("bl", "b", "blx") and insn.operands and insn.operands[0].type == 1:
            target = insn.operands[0].imm
            comment = "  ; -> 0x%08X" % (target & 0xFFFFFFFF)
        elif insn.mnemonic == "ldr" and insn.operands:
            for operand in insn.operands:
                if operand.type == 3:  # ARM_OP_MEM
                    mem = operand.mem
                    if mem.base == 15:  # pc
                        target = (insn.address + 8 + mem.disp) & 0xFFFFFFFF
                        try:
                            value = sl.read_u32(sl.va_to_off(target))
                        except xhalf.ArtifactError:
                            value = None
                        comment = "  ; [pc,#%d] -> 0x%08X = 0x%08X" % (
                            mem.disp, target, value if value is not None else 0)
        print("  0x%08X: %-10s %-7s %-32s %s%s" % (
            insn.address, raw[:16], insn.mnemonic, insn.op_str, "#", comment))
    return 0


def cmd_refs(args: argparse.Namespace) -> int:
    sl = _slice()
    hits = sl.literal_refs(args.value)
    print("# literal-pool references to 0x%08X (LDR-literal, both U directions)" % args.value)
    if not hits:
        print("# none (MOVW/MOVT and computed addresses are not covered)")
        return 0
    for hit in hits:
        print("  0x%08X off=0x%06X rt=r%d pool=0x%08X" % (
            hit["va"], hit["file_offset"], hit["rt"], hit["pool_va"]))
    return 0


def cmd_word(args: argparse.Namespace) -> int:
    sl = _slice()
    off = sl.va_to_off(args.va)
    for i in range(args.count):
        value = sl.read_u32(off + 4 * i)
        print("0x%08X off=0x%06X = 0x%08X (%d)" % (
            args.va + 4 * i, off + 4 * i, value, value))
    return 0


def cmd_str(args: argparse.Namespace) -> int:
    sl = _slice()
    for off, text in sl.strings(4):
        va = sl.va_base + off
        if args.va <= va < args.va + args.window:
            print("0x%08X off=0x%06X %r" % (va, off, text))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    dis = sub.add_parser("dis", help="disassemble an image-local VA range")
    dis.add_argument("start", type=_parse_int)
    dis.add_argument("end", type=_parse_int)
    dis.add_argument("--raw", action="store_true", help="accepted, no behavioural change")
    dis.set_defaults(func=cmd_dis)

    refs = sub.add_parser("refs", help="literal-pool xrefs for a 32-bit value")
    refs.add_argument("value", type=_parse_int)
    refs.set_defaults(func=cmd_refs)

    word = sub.add_parser("word", help="read N little-endian words")
    word.add_argument("va", type=_parse_int)
    word.add_argument("count", type=int, nargs="?", default=1)
    word.set_defaults(func=cmd_word)

    string = sub.add_parser("str", help="print strings in a VA window")
    string.add_argument("va", type=_parse_int)
    string.add_argument("window", type=_parse_int, nargs="?", default=0x100)
    string.set_defaults(func=cmd_str)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except xhalf.ArtifactError as exc:
        print("t340_dis.py: artifact error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
