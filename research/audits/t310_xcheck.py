#!/usr/bin/env python3
"""T-310 section 4: cross-decode the audited regions with LLVM objdump.

Builds a throw-away ELF32 wrapper for each region in the approved temp root
and compares the system objdump's decode with Capstone 5.0.7.  This is a
decoder check only; it adds no behavioural assumption.

Read-only against the firmware.  Writes only to the approved temp root.
Runs: python3 -I -B research/audits/t310_xcheck.py
"""
import hashlib
import os
import re
import struct
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
UPD = os.path.join(REPO, "firmware", "extracted", "2.00",
                   "updater_0x000200-0x0A2C00.bin")
UPD_SHA256 = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666112
BASE = 0x40000000
TMP = "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode"

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def load():
    with open(UPD, "rb") as f:
        d = f.read()
    assert len(d) == UPD_SIZE
    assert hashlib.sha256(d).hexdigest() == UPD_SHA256
    return d


def make_elf(d, start, end, path):
    blk = d[start - BASE:end - BASE]
    eh = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01" + b"\0" * 9,
        2, 40, 1, start, 52, 0, 0x05000002, 52, 32, 1, 0, 0, 0)
    ph = struct.pack("<IIIIIIII", 1, 0x1000, start, start,
                     len(blk), len(blk), 5, 0x1000)
    pad = bytes(0x1000 - 52 - 32)
    with open(path, "wb") as f:
        f.write(eh + ph + pad + blk)


def objdump(path):
    out = subprocess.run(["/usr/bin/objdump", "-d", path],
                         capture_output=True, text=True, check=True).stdout
    ins = {}
    for line in out.splitlines():
        m = re.match(r"^([0-9a-f]{8}):\s+([0-9a-f ]+?)\s{2,}(.*)$", line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        raw = m.group(2).replace(" ", "")
        rest = m.group(3).split("@")[0].strip()
        if not rest:
            continue
        parts = rest.split(None, 1)
        mn = parts[0]
        ops = parts[1] if len(parts) > 1 else ""
        ins[addr] = (raw, mn, ops)
    return ins


def capstone(d, start, end):
    ins = {}
    for i in MD.disasm(d[start - BASE:end - BASE], start):
        ins[i.address] = (i.bytes.hex(), i.mnemonic, i.op_str)
    return ins


def num(tok):
    tok = tok.strip().rstrip(",")
    if tok.startswith("#"):
        tok = tok[1:]
    try:
        return int(tok, 0)
    except ValueError:
        return None


BRANCH_MN = {"b", "bl", "blx", "beq", "bne", "bcs", "bhs", "bcc", "blo",
             "bmi", "bpl", "bvs", "bvc", "bhi", "bls", "bge", "blt",
             "bgt", "ble"}


def branch_target(mn, ops):
    if mn in BRANCH_MN:
        m = re.search(r"0x([0-9a-f]+)", ops)
        if m:
            return int(m.group(1), 16)
    return None


def norm_mn(mn):
    # objdump and capstone agree on these; keep the aliases explicit.
    return {"hs": "cs", "lo": "cc"}.get(mn, mn)


def compare(d, start, end):
    path = os.path.join(TMP, "xhf-t310-xcheck.elf")
    make_elf(d, start, end, path)
    o = objdump(path)
    c = capstone(d, start, end)
    addrs = sorted(set(o) | set(c))
    mism = []
    gaps = []
    compared = 0
    for a in addrs:
        if a not in o or a not in c:
            gaps.append((a, "missing in " + ("objdump" if a not in o else "capstone")))
            continue
        oraw, omn, oops = o[a]
        craw, cmn, cops = c[a]
        # objdump prints the 32-bit word in textual big-endian order; capstone
        # prints the bytes in memory order.  Normalise to memory order.
        oraw_mem = bytes.fromhex(oraw)[::-1].hex() if len(oraw) % 2 == 0 else oraw
        if oraw_mem != craw:
            mism.append((a, "bytes", oraw, craw))
            continue
        if omn == "<unknown>":
            gaps.append((a, "objdump unknown: " + cmn + " " + cops))
            continue
        compared += 1
        if norm_mn(omn) != norm_mn(cmn):
            mism.append((a, "mnemonic", omn, cmn))
            continue
        ot = branch_target(omn, oops)
        ct = branch_target(cmn, cops)
        if ot is not None or ct is not None:
            if ot != ct:
                mism.append((a, "branch", oops, cops))
    try:
        os.unlink(path)
    except OSError:
        pass
    return {"start": start, "end": end, "n": len(addrs),
            "compared": compared, "mismatches": mism, "gaps": gaps}


def main():
    print("T-310 section 4: LLVM objdump cross-decode")
    print("=" * 72)
    d = load()
    print(f"input sha256 {UPD_SHA256}  size {len(d)}")
    print()
    regions = [
        (0x40000D0C, 0x40001094, "card path and extension test"),
        (0x4000F270, 0x4000FBE8, "generic loader 0x4000F270"),
        (0x4000FC70, 0x4000FCAC, "ISP entry 0x4000FC70"),
        (0x400172AC, 0x400172CC, "ISP tail 0x400172AC"),
    ]
    all_ok = True
    for start, end, label in regions:
        r = compare(d, start, end)
        print(f"{label} [0x{start:08X}, 0x{end:08X}):")
        print(f"  instructions: {r['n']}  compared: {r['compared']}  "
              f"mismatches: {len(r['mismatches'])}  gaps: {len(r['gaps'])}")
        for a, kind, x, y in r["mismatches"][:10]:
            print(f"    MISMATCH 0x{a:08X} {kind}: {x!r} vs {y!r}")
        for a, why in r["gaps"][:5]:
            print(f"    gap 0x{a:08X}: {why}")
        if r["mismatches"]:
            all_ok = False
        print()

    # Planted mutation control: flip bne at 0x40001014 to beq.
    planted = bytearray(d)
    off = 0x1014
    w = struct.unpack_from("<I", planted, off)[0]
    planted[off:off + 4] = struct.pack("<I", (w & ~0xF0000000) | 0x00000000)
    path = os.path.join(TMP, "xhf-t310-xcheck-mut.elf")
    make_elf(bytes(planted), 0x40001004, 0x40001094, path)
    o = objdump(path)
    mn = o[0x40001014][1]
    print(f"Planted mutation at 0x40001014: objdump decodes {mn!r} "
          f"({'DETECTED' if mn == 'beq' else 'MISSED'})")
    try:
        os.unlink(path)
    except OSError:
        pass
    print()
    print("RESULT:", "PASS" if all_ok else "FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
