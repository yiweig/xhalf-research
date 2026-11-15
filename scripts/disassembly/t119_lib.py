"""T-119 read-only helpers: annotated A32 disassembly, basic blocks, call scans.

Offline / read-only.  No firmware execution, emulation, extraction or device
action.  Slice access is delegated to the shared, hash-pinned
``scripts/analysis/xhalf.py`` loader (``import xhalf``); this module adds only
task-local views that the shared CLI cannot answer (instruction semantics,
basic-block successors, store scans).

VA = 0x40000000 + file_offset is the PROVISIONAL working link hypothesis
inherited from T-033/T-034/T-108.  It is not a physical mapping.

Nothing here is a proof of function boundaries: ranges are caller-supplied and
end-exclusive.
"""

from __future__ import annotations

import os
import re
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))

import xhalf  # noqa: E402

from capstone import (  # noqa: E402
    Cs,
    CS_ARCH_ARM,
    CS_MODE_ARM,
    CS_MODE_LITTLE_ENDIAN,
)
from capstone.arm import ARM_OP_MEM, ARM_OP_IMM, ARM_REG_PC  # noqa: E402

BASE = 0x40000000


def md():
    d = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    d.detail = True
    return d


def open_slice(name="upd"):
    """Return a verified Slice.  ``name`` is 'upd' or 'app'."""
    s = xhalf.get_slice(name)
    s.verify()
    return s


def ascii_at(sl, va, maxlen=96):
    off = va - sl.va_base
    if off < 0 or off >= sl.size:
        return None
    blob = sl._blob()
    end = off
    lim = min(off + maxlen, sl.size)
    while end < lim and 0x20 <= blob[end] < 0x7F:
        end += 1
    if end - off < 4:
        return None
    return blob[off:end].decode("ascii", "replace")


def _decode_one(d, blob, va):
    """Decode exactly one aligned A32 word; returns (mnemonic, op_str) or None.

    A linear ``disasm()`` over a range stops at the first undecodable word, which
    silently truncates data-bearing regions.  Decoding word-by-word makes the
    truncation visible as ``.word 0x........`` instead of ending the listing.
    """
    for ins in d.disasm(blob, va):
        return (ins.mnemonic, ins.op_str, ins)
    return None


def dis(sl, start, end, annotate=True):
    """Return [(va, size, mnemonic, op_str, text, comment)] for [start,end)."""
    blob = sl.read(start - BASE, end - start)
    d = md()
    pool = {}
    out = []
    instrs = []
    for i in range(0, len(blob) - 3, 4):
        va = start + i
        r = _decode_one(d, blob[i:i + 4], va)
        if r is None:
            instrs.append((va, 4, ".word", "0x%08X" % struct.unpack_from("<I", blob, i)[0], None))
        else:
            instrs.append((va, 4, r[0], r[1], r[2]))
    for va, size, mnem, ops, ins in instrs:
        if ins is None:
            out.append((va, size, mnem, ops, "%s %s" % (mnem, ops), "(undecodable)"))
            continue
        comment = ""
        if annotate:
            m = ins.mnemonic
            if m in ("bl", "blx") and ins.operands and ins.operands[0].type == ARM_OP_IMM:
                tgt = ins.operands[0].imm
                comment = "-> 0x%08X" % tgt
                s = ascii_at(sl, tgt)
                if s:
                    comment += ' "%s"' % s
            elif m.startswith("b") and ins.operands and ins.operands[0].type == ARM_OP_IMM:
                comment = "-> 0x%08X" % ins.operands[0].imm
            elif m.startswith("ldr") and len(ins.operands) >= 2:
                op = ins.operands[1]
                if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:  # PC-relative literal
                    tgt = op.mem.disp + va + 8
                    if tgt in pool:
                        val = pool[tgt]
                    else:
                        off = tgt - BASE
                        val = struct.unpack_from("<I", sl._blob(), off)[0] if 0 <= off <= sl.size - 4 else None
                        pool[tgt] = val
                    if val is not None:
                        comment = "[0x%08X]=0x%08X" % (tgt, val)
                        s = ascii_at(sl, val)
                        if s:
                            comment += ' "%s"' % s
        out.append((va, ins.size, ins.mnemonic, ins.op_str, "%s %s" % (ins.mnemonic, ins.op_str), comment))
    return out


PRINT = True


def show(rows, compact=False):
    for va, size, mnem, ops, text, comment in rows:
        if compact and not comment:
            continue
        line = "f=0x%05X 0x%08X  %-28s" % (va - BASE, va, text)
        if comment:
            line += "   ; " + comment
        print(line)


def text_of(word):
    d = md()
    for ins in d.disasm(struct.pack("<I", word), 0):
        return "%s %s" % (ins.mnemonic, ins.op_str)
    return "?"


def bl_targets(sl, start, end):
    """Direct BL/BLX-immediate targets in [start,end)."""
    out = []
    for va, size, mnem, ops, text, comment in dis(sl, start, end, annotate=False):
        if mnem in ("bl", "blx"):
            out.append((va, comment or ops))
    return out


def call_sites(sl, target):
    """Aligned-word scan for B/BL/BLX-imm to ``target`` and literal words == target."""
    hits = []
    blob = sl._blob()
    for off in range(0, sl.size - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        va = BASE + off
        dec = sl.decode_word(va)
        if dec.kind in ("b", "bl", "blx_imm") and dec.target == target:
            hits.append((va, dec.kind, "imm"))
        elif w == target:
            hits.append((va, "literal", "data"))
    return hits


def blocks(sl, start, end):
    """Conservative basic blocks over a linear decode of [start,end)."""
    rows = dis(sl, start, end, annotate=False)
    addr = [r[0] for r in rows]
    index = {a: i for i, a in enumerate(addr)}
    leaders = {start}
    for i, (va, size, mnem, ops, text, comment) in enumerate(rows):
        if mnem in ("b", "bl", "bx", "blx") or mnem.startswith("b") and mnem != "bic":
            dec = sl.decode_word(va) if va % 4 == 0 else None
            if dec is not None and dec.kind in ("b", "bl", "blx_imm"):
                if dec.target in index:
                    leaders.add(dec.target)
                if i + 1 < len(rows):
                    leaders.add(rows[i + 1][0])
            else:
                # conditional/other branch: fallthrough is a leader
                if i + 1 < len(rows):
                    leaders.add(rows[i + 1][0])
        if mnem.startswith("ldm") or mnem == "pop" or (mnem.startswith("ldr") and ops.startswith("pc")):
            if i + 1 < len(rows):
                leaders.add(rows[i + 1][0])
    starts = sorted(a for a in leaders if a in index)
    out = []
    for n, s in enumerate(starts):
        e = starts[n + 1] if n + 1 < len(starts) else end
        seg = [r for r in rows if s <= r[0] < e]
        succ = []
        if seg:
            va, size, mnem, ops, text, comment = seg[-1]
            dec = sl.decode_word(va) if va % 4 == 0 else None
            if mnem == "b" and dec is not None and dec.kind == "b":
                succ.append(dec.target)
            elif mnem.startswith("b") and mnem not in ("bic", "bl", "blx", "bx") and dec is not None and dec.kind == "b":
                succ.append(dec.target)
                succ.append(e)
            elif mnem in ("bl", "blx", "bx"):
                succ.append(e)
            elif mnem in ("pop",) or mnem.startswith("ldm"):
                pass
            else:
                succ.append(e)
        out.append((s, e, succ))
    return out
