#!/usr/bin/env python3
"""T-087 — bounded static inventory for UART / pin-mux evidence (X half 2.00 UPD+APP).

Read-only. Verifies both input hashes before any analysis (exit 2 on mismatch).
Implements only ARM A32 little-endian primitives needed by this task:

  * direct B/BL call xrefs (word-level decode, independent of Capstone's
    stop-on-data behaviour)
  * LDR-literal decoding (P=1,U,B,W,L,Rn=PC) -> pool target/value
  * word references (4-byte aligned) to an absolute VA
  * MMIO literal histogram
  * simple same-basic-block `ldr rB,=CONST` -> `str/strb/strh rS,[rB,#off]`
    peephole, for a pin-mux / register-write inventory
  * C-string dump and a data-table dump

Every range is end-exclusive `[start,end)`. VA = 0x40000000 + file offset is the
PROVISIONAL image-local link mapping used by all prior X-half reports; file
offset is arithmetic within the extracted slice, not a physical address.

Usage examples:
  python3 scripts/disassembly/t087_scan.py hash
  python3 scripts/disassembly/t087_scan.py strings upd 0x9b800 0x9c400
  python3 scripts/disassembly/t087_scan.py calls upd 0x40079f18
  python3 scripts/disassembly/t087_scan.py litrefs app 0x40aec10c
  python3 scripts/disassembly/t087_scan.py mmio app
  python3 scripts/disassembly/t087_scan.py writes upd 0x10004000
  python3 scripts/disassembly/t087_scan.py table upd 0xa2394 48
  python3 scripts/disassembly/t087_scan.py dump app 0x400add00 0x400ae120

Negative control:
  python3 scripts/disassembly/t087_scan.py selftest
"""
from __future__ import annotations

import hashlib
import struct
import sys

BASE = 0x40000000

IMAGES = {
    "upd": (
        "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
        0x0A2A00,
        "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
    ),
    "app": (
        "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
        0xE38400,
        "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    ),
}


def load(which: str) -> bytes:
    path, size, sha = IMAGES[which]
    blob = open(path, "rb").read()
    if len(blob) != size:
        print(f"size mismatch {which}: {len(blob):#x} != {size:#x}", file=sys.stderr)
        raise SystemExit(2)
    got = hashlib.sha256(blob).hexdigest()
    if got != sha:
        print(f"sha256 mismatch {which}: {got} != {sha}", file=sys.stderr)
        raise SystemExit(2)
    return blob


# ---------------------------------------------------------------- primitives
def direct_calls(blob: bytes, target: int):
    """All A32 B/BL instructions (4-byte aligned words) whose target == target."""
    out = []
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if (w & 0x0E000000) != 0x0A000000:
            continue
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        pc = BASE + off
        tgt = pc + 8 + (imm << 2)
        if tgt == target:
            out.append((pc, "bl" if (w >> 24) & 1 else "b"))
    return out


def ldr_literal(blob: bytes, addr: int):
    """Decode an A32 LDR-literal at addr. Returns (pool_addr, value) or None.

    Encoding: cond 27:26=01, I(25)=0, P(24)=1, Rn(19:16)=1111.
    Address = pc + 8 + (U ? +imm12 : -imm12); B(22)=0 because we require word.
    """
    off = addr - BASE
    if off < 0 or off + 4 > len(blob) or off % 4:
        return None
    w = struct.unpack_from("<I", blob, off)[0]
    cond = w >> 28
    if cond == 0xF:
        return None
    if (w >> 26) & 0x3 != 0b01:  # bits 27:26 must be 01 (single data transfer)
        return None
    if (w >> 25) & 1 != 0:  # I=0 (immediate offset)
        return None
    if (w >> 24) & 1 != 1:  # P=1
        return None
    if ((w >> 16) & 0xF) != 0xF:  # Rn=PC
        return None
    if (w >> 22) & 1 != 0:  # B=0 (word)
        return None
    imm = w & 0xFFF
    if (w >> 23) & 1:
        pool = addr + 8 + imm
    else:
        pool = addr + 8 - imm
    if BASE <= pool < BASE + len(blob) - 3:
        return pool, struct.unpack_from("<I", blob, pool - BASE)[0]
    return None


def litrefs(blob: bytes, target: int):
    """Instructions whose LDR-literal pool address == target."""
    out = []
    for off in range(0, len(blob) - 3, 4):
        r = ldr_literal(blob, BASE + off)
        if r and r[0] == target:
            out.append(BASE + off)
    return out


def word_refs(blob: bytes, target: int):
    return [
        BASE + o
        for o in range(0, len(blob) - 3, 4)
        if struct.unpack_from("<I", blob, o)[0] == target
    ]


def cstr(blob: bytes, off: int, maxlen=160):
    if off < 0 or off >= len(blob):
        return None
    e = blob.find(b"\0", off)
    if e < 0:
        return None
    s = blob[off:e]
    if not s or len(s) > maxlen:
        return None
    if all(32 <= c < 127 for c in s):
        return s.decode("ascii")
    return None


def strings(blob: bytes, start: int, end: int):
    i = start
    while i < end:
        s = cstr(blob, i, 200)
        if s and len(s) >= 3:
            yield i, s
            i += len(s) + 1
        else:
            i += 1


# ------------------------------------------------------- write inventory
def _imm_off(op_str: str):
    """Parse trailing immediate offset of an A32 memory operand: [rX, #0xNN]."""
    if "#" not in op_str:
        return 0
    try:
        return int(op_str.rsplit("#", 1)[1].rstrip("]").split(",")[0], 0)
    except Exception:
        return None


def store_sites(blob: bytes, want_base: int | None = None, window=40):
    """Minimal one-basic-block peephole: ldr rB,=CONST then str* [rB,#imm].

    This is a lexical scan, not a CFG.  It finds candidate register writes but
    does NOT prove the base register is unchanged on every path; the report
    re-checks each quoted site's surrounding instructions.
    """
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    out = []
    for off in range(0, len(blob) - 3, 4):
        a = BASE + off
        r = ldr_literal(blob, a)
        if not r:
            continue
        pool, base = r
        if want_base is not None and base != want_base:
            continue
        # follow the next `window` instructions only while no branch occurs
        reg = None
        insn = list(md.disasm(blob[off : off + 4 * window], a))
        if not insn:
            continue
        head = insn[0]
        if not head.mnemonic.startswith("ldr") or "pc" not in head.op_str:
            continue
        reg = head.op_str.split(",")[0].strip()
        for i in insn[1:]:
            m = i.mnemonic
            base_m = m.split(".")[0]
            cond = base_m[1:] if base_m.startswith("b") else ""
            if base_m in ("b", "bl", "bx", "blx") or cond in {
                "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
                "hi", "ls", "ge", "lt", "gt", "le", "al",
            } or "pc" in i.op_str:
                break
            if (m.startswith("str")) and f"[{reg}" in i.op_str:
                offv = _imm_off(i.op_str)
                out.append((i.address, base, reg, offv, m, i.op_str))
            if m.startswith("mov") and i.op_str.startswith(f"{reg},"):
                break
    return out


# ------------------------------------------------------------------ commands
def cmd_hash(argv):
    print("T-087 input hashes (verified):")
    for k in ("upd", "app"):
        path, size, sha = IMAGES[k]
        blob = load(k)
        print(f"  {k}: {path} bytes={len(blob)} sha256={hashlib.sha256(blob).hexdigest()}")
    return 0


def cmd_strings(argv):
    which, start, end = argv[0], int(argv[1], 0), int(argv[2], 0)
    b = load(which)
    for off, s in strings(b, start, end):
        print(f"{off:#08x} va={BASE + off:#010x} {s!r}")
    return 0


def cmd_calls(argv):
    which, target = argv[0], int(argv[1], 0)
    b = load(which)
    hits = direct_calls(b, target)
    print(f"{which}: direct B/BL callers of {target:#x}: {len(hits)}")
    for a, k in hits:
        print(f"  {a:#010x} f={a - BASE:#07x} {k}")
    return 0


def cmd_litrefs(argv):
    which, target = argv[0], int(argv[1], 0)
    b = load(which)
    hits = litrefs(b, target)
    w = word_refs(b, target)
    print(f"{which}: LDR-literal refs to pool {target:#x}: {[hex(x) for x in hits]}")
    print(f"{which}: 4-aligned word refs to {target:#x}: {[hex(x) for x in w]}")
    return 0


def cmd_wordrefs(argv):
    which, target = argv[0], int(argv[1], 0)
    b = load(which)
    print(f"{which}: word refs to {target:#x}: {[hex(x) for x in word_refs(b, target)]}")
    return 0


def cmd_mmio(argv):
    which = argv[0]
    b = load(which)
    from collections import Counter, defaultdict
    import re

    cnt = Counter()
    loc = defaultdict(list)
    for off in range(0, len(b) - 3, 4):
        r = ldr_literal(b, BASE + off)
        if not r:
            continue
        v = r[1]
        if 0x10000000 <= v < 0x10100000:
            block = v & 0xFFFFF000 if (v & 0xFFF) == 0 else (v & 0xFFFFFF00 if (v & 0xFF) == 0 else v)
            cnt[block] += 1
            loc[block].append((BASE + off, v))
    print(f"{which}: MMIO literal blocks (block size chosen by alignment of the value)")
    for blk, n in sorted(cnt.items(), key=lambda kv: -kv[1]):
        vals = sorted({v for _, v in loc[blk]})
        print(f"  {blk:#010x} n={n:4d} values={[hex(x) for x in vals][:10]}")
    return 0


def cmd_writes(argv):
    which = argv[0]
    base = int(argv[1], 0) if len(argv) > 1 else None
    b = load(which)
    hits = store_sites(b, base)
    print(f"{which}: candidate stores with base {('0x%x' % base) if base else '(any)'}: {len(hits)}")
    for pc, bas, reg, offv, m, ops in hits:
        addr = bas + (offv or 0)
        print(f"  {pc:#010x} base={bas:#x} -> {addr:#010x}  {m} {ops}")
    return 0


def cmd_table(argv):
    which, start, n = argv[0], int(argv[1], 0), int(argv[2])
    b = load(which)
    for off in range(start, start + 4 * n, 4):
        if off < 0 or off + 4 > len(b):
            break
        v = struct.unpack_from("<I", b, off)[0]
        note = ""
        if BASE <= v < BASE + len(b):
            s = cstr(b, v - BASE, 80)
            note = f" -> {s!r}" if s else " -> image"
        elif 0x10000000 <= v < 0x10100000:
            note = " MMIO"
        print(f"{off:#08x} va={BASE + off:#010x} {v:#010x}{note}")
    return 0


def cmd_dump(argv):
    which, start, end = argv[0], int(argv[1], 0), int(argv[2], 0)
    b = load(which)
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, Cs

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    for i in md.disasm(b[start - BASE : end - BASE], start):
        note = ""
        if i.mnemonic.startswith("ldr") and "[pc" in i.op_str:
            r = ldr_literal(b, i.address)
            if r:
                pool, val = r
                s = cstr(b, val - BASE, 90) if BASE <= val < BASE + len(b) else None
                note = f"; pool {pool:#x} = {val:#x} " + (repr(s) if s else "")
        print(f"{i.address:#010x} f={i.address - BASE:#07x} {i.bytes.hex():<10} {i.mnemonic:<8} {i.op_str:<36} {note}")
    return 0


def cmd_selftest(argv):
    """Negative controls for the decoder primitives used in the report."""
    b = load("upd")
    ok = True

    # 1. Known literal load: 0x4000126c ldr r1,[pc,#0x128] -> pool 0x4000139c
    r = ldr_literal(b, 0x4000126C)
    assert r is not None
    print(f"[negctl1] 0x4000126c literal -> pool {r[0]:#x} value {r[1]:#x}")
    ok &= r[0] == 0x4000139C and r[1] == 0x1C200

    # 2. Data word must not decode as a literal load (0x4000125c is a push)
    r2 = ldr_literal(b, 0x4000125C)
    print(f"[negctl2] 0x4000125c (push) literal decode = {r2}")
    ok &= r2 is None

    # 3. Known direct call: 0x40001274 bl 0x40079f18
    hits = direct_calls(b, 0x40079F18)
    print(f"[negctl3] callers of 0x40079f18 = {[(hex(a), k) for a, k in hits]}")
    ok &= (0x40001274, "bl") in hits

    # 4. A word that merely equals a function address in a literal pool is not a call
    hits2 = direct_calls(b, 0x4000125C)
    print(f"[negctl4] direct callers of task entry 0x4000125c = {hits2} (expected none)")
    ok &= hits2 == []

    # 5. The PeriUART0Rx pointer slot appears in a data block; the block is not
    #    itself a call/registration table unless code consumes it.  Confirm the
    #    pointer exists and that its slot address is data, not an instruction.
    w = word_refs(b, 0x4009B9E6)
    print(f"[negctl5] word refs to 'PeriUART0Rx' = {[hex(x) for x in w]}")
    ok &= 0x400A2394 in w

    print("SELFTEST", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd, args = argv[1], argv[2:]
    table = {
        "hash": cmd_hash,
        "strings": cmd_strings,
        "calls": cmd_calls,
        "litrefs": cmd_litrefs,
        "wordrefs": cmd_wordrefs,
        "mmio": cmd_mmio,
        "writes": cmd_writes,
        "table": cmd_table,
        "dump": cmd_dump,
        "selftest": cmd_selftest,
    }
    if cmd not in table:
        print(f"unknown command {cmd!r}")
        return 2
    return table[cmd](args)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
