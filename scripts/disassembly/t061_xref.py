#!/usr/bin/env python3
"""T-061: scoped cross-reference scan of the 2.00 main app (A32-LE, read-only).

Finds, for each target VA:
  1. direct BL (cond=AL) whose recomputed target == VA
  2. direct B  (any cond) whose recomputed target == VA
  3. BLX imm targets (state-switch; reported separately)
  4. aligned 32-bit literal words equal to VA (possible function pointers)

Scope limits (printed in output): only exact direct branch encodings and literal
words; misses computed/register targets, ARM/Thumb interworking via register,
and any code outside this image.
"""
import sys, struct, hashlib

BIN = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000

TARGETS = [
    0x405DD4F0,  # entry routine candidate
    0x405DAA2C,  # initializer
    0x40518C10,  # save wrapper
    0x40125E4C,  # checksum + write
    0x40125D98,  # load wrapper
    0x4051D918,  # gate called from init and scheduler
    0x405DA930,  # selector
    0x40518C38,  # adjacent function (init-from-file?)
]


def load():
    with open(BIN, "rb") as fh:
        d = fh.read()
    h = hashlib.sha256(d).hexdigest()
    if h != SHA:
        print(f"FATAL hash {h}", file=sys.stderr)
        sys.exit(2)
    return d


def btarget(va, w):
    imm = w & 0x00FFFFFF
    if imm & 0x00800000:
        imm -= 1 << 24
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def scan(data):
    hits = {t: {"BL": [], "B": [], "BLX": [], "ptr": []} for t in TARGETS}
    n = len(data)
    for off in range(0, n - 3, 4):
        va = BASE + off
        w = struct.unpack_from("<I", data, off)[0]
        top8 = w >> 24
        cond = (w >> 28) & 0xF
        # BLX imm first: 1111 101H ....
        if (w & 0xFE000000) == 0xFA000000:
            imm = w & 0x00FFFFFF
            hbit = (w >> 24) & 1
            if imm & 0x00800000:
                imm -= 1 << 24
            t = (va + 8 + (imm << 2) + (hbit << 1)) & 0xFFFFFFFF
            if t in hits:
                hits[t]["BLX"].append(va)
        # BL: cond=1110, bits 27-24 = 1011
        elif top8 == 0xEB:
            t = btarget(va, w)
            if t in hits:
                hits[t]["BL"].append(va)
        # B: bits 27-25 == 101 and cond != 1111
        elif (w & 0x0E000000) == 0x0A000000 and cond != 0xF:
            t = btarget(va, w)
            if t in hits:
                hits[t]["B"].append(va)
        if w in hits:
            hits[w]["ptr"].append(va)
    return hits


def main():
    data = load()
    print(f"# {BIN}")
    print(f"# sha256={SHA} size={len(data)} BASE={BASE:#x} PROVISIONAL")
    print("# scan scope: exact direct B/BL/BLX-imm targets + aligned literal words")
    hits = scan(data)
    for t in TARGETS:
        h = hits[t]
        print(f"\ntarget {t:#x}")
        for k in ("BL", "B", "BLX", "ptr"):
            vs = h[k]
            print(f"  {k:<4} {len(vs):>3}: " + (", ".join(f"{v:#x}" for v in vs[:20]) + (" ..." if len(vs) > 20 else "")))
    # negative control: a VA that should have no direct caller in this image
    ctrl = 0x40100000
    c = 0
    for off in range(0, len(data) - 3, 4):
        va = BASE + off
        w = struct.unpack_from("<I", data, off)[0]
        if (w >> 24) == 0xEB and btarget(va, w) == ctrl:
            c += 1
    print(f"\nnegative control {ctrl:#x}: {c} direct BL (expected 0)")
    sys.exit(0 if c == 0 else 1)


if __name__ == "__main__":
    main()
