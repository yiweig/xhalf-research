#!/usr/bin/env python3
"""T-310 third independent audit of the H13 / F107 C3b claim.

Section 1: input identity and load address, re-derived from the bytes only.
Read-only.  No prior audit/task script is imported.
Runs: python3 -I -B research/audits/t310_inputs.py
"""
import hashlib
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

UPD = os.path.join(REPO, "firmware", "extracted", "2.00",
                   "updater_0x000200-0x0A2C00.bin")
CONTAINER = os.path.join(REPO, "firmware", "original", "2.00", "FPUPDATE.DAT")

UPD_SIZE = 666112
UPD_SHA256 = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
CONTAINER_SIZE = 165795434
CONTAINER_SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
SLICE_START = 0x200
SLICE_END = 0xA2C00
BASE = 0x40000000

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
MD.detail = True


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def read_only(path):
    with open(path, "rb") as f:
        return f.read()


def check(name, got, want):
    ok = got == want
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {got!r}"
          + ("" if ok else f" != expected {want!r}"))
    return ok


def load():
    ok = True
    upd = read_only(UPD)
    ok &= check("UPD size", len(upd), UPD_SIZE)
    ok &= check("UPD SHA-256", sha256_bytes(upd), UPD_SHA256)
    con = read_only(CONTAINER)
    ok &= check("container size", len(con), CONTAINER_SIZE)
    ok &= check("container SHA-256", sha256_bytes(con), CONTAINER_SHA256)

    # The extracted slice must be exactly the container range, byte for byte.
    sl = con[SLICE_START:SLICE_END]
    ok &= check("container slice size", len(sl), UPD_SIZE)
    ok &= check("container slice SHA-256", sha256_bytes(sl), UPD_SHA256)
    same = sl == upd
    print(f"[{'PASS' if same else 'FAIL'}] extracted UPD == container "
          f"[0x{SLICE_START:X}, 0x{SLICE_END:X})")
    ok &= same
    return ok, upd


def w32(d, va):
    return struct.unpack_from("<I", d, va - BASE)[0]


def cstr(d, va, maxlen=256):
    o = va - BASE
    e = d.index(b"\x00", o)
    return d[o:min(e, o + maxlen)]


def signed24(v):
    v &= 0xFFFFFF
    return v - 0x1000000 if v & 0x800000 else v


def arm_branch_target(word, addr):
    """Return (kind, target) for an A32 B/BL/BLX(imm), else None."""
    if (word & 0x0E000000) != 0x0A000000:
        return None
    cond = (word >> 28) & 0xF
    if cond == 0xF:
        # BLX(imm): cond=1111, 101x, H bit at 24.  Not expected here.
        return None
    kind = "bl" if (word & 0x01000000) else "b"
    return kind, addr + 8 + (signed24(word) << 2)


def main():
    print("T-310 section 1: inputs and load address")
    print("=" * 72)
    ok, d = load()
    print()

    # --- vector table: all eight entries must branch, and reset must reach the
    # --- code that writes VBAR.
    print("Vector table words at 0x40000000:")
    for i in range(8):
        w = w32(d, BASE + 4 * i)
        br = arm_branch_target(w, BASE + 4 * i)
        shown = (br[0], f"0x{br[1]:08X}") if br else None
        print(f"  0x{BASE + 4*i:08X}: {w:08X} -> {shown}")
    print()

    # --- the reset handler's VBAR write.  This is the load-address anchor:
    # --- the vector table is installed at whatever VA the code writes to VBAR.
    print("Instructions in the reset path naming CP15 c12 c0 0 (VBAR):")
    hits = []
    for ins in MD.disasm(d[0x340:0x440], BASE + 0x340):
        if ins.mnemonic == "mcr" and "c12" in ins.op_str and "c0" in ins.op_str:
            hits.append(ins)
            print(f"  0x{ins.address:08X}: {ins.bytes.hex()}  {ins.mnemonic} {ins.op_str}")
    print(f"  count={len(hits)}")
    print()

    # Show the movw/movt pair that builds the VBAR operand near the write.
    print("MOVW/MOVT around the reset handler:")
    for ins in MD.disasm(d[0x340:0x440], BASE + 0x340):
        if ins.mnemonic in ("movw", "movt"):
            print(f"  0x{ins.address:08X}: {ins.bytes.hex()}  {ins.mnemonic} {ins.op_str}")
    print()

    # --- independent string-pointer score for candidate 64 KiB bases.
    # Every NUL-terminated printable string of length >= 6 is a candidate.
    print("String-pointer scoring (aligned literal word == base+string offset):")
    strings = []
    i = 0
    n = len(d)
    while i < n:
        if 0x20 <= d[i] < 0x7F:
            j = i
            while j < n and 0x20 <= d[j] < 0x7F:
                j += 1
            if j < n and d[j] == 0 and (j - i) >= 6:
                strings.append(i)
            i = j + 1
        else:
            i += 1
    aligned_words = [struct.unpack_from("<I", d, o)[0]
                     for o in range(0, n - 3, 4)]
    wordset = set(aligned_words)
    candidates = [BASE + k * 0x10000 for k in range(-16, 17)]
    scores = []
    for b in candidates:
        score = sum(1 for s in strings if (b + s) in wordset)
        scores.append((score, b))
    scores.sort(reverse=True)
    for score, b in scores[:5]:
        print(f"  base 0x{b:08X}: {score} of {len(strings)} strings are literal targets")
    print()

    # --- default name literal and its copy site.
    name = cstr(d, 0x4008F105)
    print(f"Default name literal at 0x4008F105: {name!r} ({len(name)} bytes)")
    print(f"  literal pool word at 0x4000110C = 0x{w32(d, 0x4000110C):08X}")
    print("  copy site:")
    for ins in MD.disasm(d[0xD0C:0xD1C], BASE + 0xD0C):
        print(f"    0x{ins.address:08X}: {ins.bytes.hex()}  {ins.mnemonic} {ins.op_str}")
    print()

    # --- the strap-name block and its two literals.
    print("Strap-name block literals:")
    for a in (0x40001118, 0x4000111C, 0x40001120, 0x40001124,
              0x40001128, 0x4000112C, 0x40001130, 0x4000113C):
        print(f"  0x{a:08X}: 0x{w32(d, a):08X}")
    print()

    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
