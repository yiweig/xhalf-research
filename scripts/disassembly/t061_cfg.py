#!/usr/bin/env python3
"""T-061: proof-by-inventory that no branch skips the save or the initializer.

Read-only. A32-LE.

Claims tested
  C1. In InitClbtData [0x405daa2c,0x405dad90): every *intra-function* transfer
      (B / conditional B) is a forward merge and none targets the region at or
      after the save call (>= 0x405dad44) from before it.
  C2. There is exactly one BL to the save wrapper 0x40518c10, at 0x405dad44.
  C3. In the entry prefix [0x405dd4f0,0x405dd724): every intra-function transfer
      targets a known label; none targets post-init code [0x405dd728,0x405dd7a0).
  C4. There is exactly one BL to 0x405daa2c, at 0x405dd724.
Plus a negative control that shifts a conditional branch and gets a different target.
BL is excluded from the "skip" analysis because its architectural return address
is the next instruction (return assumed; documented in the report).
"""
import sys, struct, hashlib

BIN = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000

INIT = (0x405DAA2C, 0x405DAD90)
ENTRY = (0x405DD4F0, 0x405DD728)  # end-exclusive: includes the BL at 0x405dd724


def load():
    d = open(BIN, "rb").read()
    h = hashlib.sha256(d).hexdigest()
    if h != SHA:
        print("FATAL hash", file=sys.stderr)
        sys.exit(2)
    return d


def btarget(va, w):
    imm = w & 0x00FFFFFF
    if imm & 0x00800000:
        imm -= 1 << 24
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def transfers(d, lo, hi):
    out = []
    for va in range(lo, hi, 4):
        w = struct.unpack_from("<I", d, va - BASE)[0]
        cond = (w >> 28) & 0xF
        if (w & 0xFE000000) == 0xFA000000:
            out.append((va, "BLX", btarget(va, w), w))
        elif w >> 24 == 0xEB:
            out.append((va, "BL", btarget(va, w), w))
        elif (w & 0x0E000000) == 0x0A000000 and cond != 0xF:
            out.append((va, "B" if cond == 0xE else f"B/cond{cond:x}", btarget(va, w), w))
    return out


def main():
    d = load()
    bad = 0

    print("== C1/C2 InitClbtData ==")
    it = transfers(d, *INIT)
    intra = [x for x in it if not x[1].startswith("BL")]
    for va, kind, tgt, w in intra:
        inside = INIT[0] <= tgt < INIT[1]
        pre_save = va < 0x405DAD44
        skips = pre_save and tgt >= 0x405DAD44
        print(f"  {va:#x} {w:08x} {kind:<8} -> {tgt:#x} inside={inside} pre_save={pre_save} skips={skips}")
        if (not inside and pre_save) or skips:
            bad += 1
    target_set = {t for _, k, t, _ in intra if k != "B"}
    # only forward-merge conditionals matter; accept the epilogue tail B separately
    expected = {0x405DAADC, 0x405DAAF4, 0x405DACEC, 0x405DACF8}
    got_cond = {t for _, k, t, _ in intra if k != "B"}
    print(f"  conditional target set {sorted(hex(x) for x in got_cond)} expected {sorted(hex(x) for x in expected)}")
    if got_cond != expected:
        bad += 1
    bl = [x for x in it if x[1] == "BL" and x[2] == 0x40518C10]
    print(f"  BL -> 0x40518c10: {[(hex(v)) for v, _, _, _ in bl]} (expect exactly ['0x405dad44'])")
    if [v for v, _, _, _ in bl] != [0x405DAD44]:
        bad += 1
    tail = [x for x in intra if x[1] == "B"]
    print(f"  unconditional B (epilogue tails): {[(hex(v), hex(t)) for v, _, t, _ in tail]}")

    print("\n== C3/C4 entry prefix ==")
    et = transfers(d, *ENTRY)
    eintra = [x for x in et if not x[1].startswith("BL")]
    for va, kind, tgt, w in eintra:
        post_init = 0x405DD728 <= tgt < 0x405DD7A0
        known = tgt in {0x405DD5A0, 0x405DD684, 0x405DD6C0, 0x405DD6DC, 0x405DD718, 0x4006F330}
        print(f"  {va:#x} {w:08x} {kind:<8} -> {tgt:#x} known={known} post_init={post_init}")
        if post_init or not known:
            bad += 1
    bl2 = [x for x in et if x[1] == "BL" and x[2] == 0x405DAA2C]
    print(f"  BL -> 0x405daa2c: {[(hex(v)) for v, _, _, _ in bl2]} (expect exactly ['0x405dd724'])")
    if [v for v, _, _, _ in bl2] != [0x405DD724]:
        bad += 1
    # exactly one early exit, and it is the event-post tail branch
    exits = [x for x in eintra if x[1] == "B" and not (ENTRY[0] <= x[2] < ENTRY[1])]
    print(f"  unconditional B leaving the window: {[(hex(v), hex(t)) for v, _, t, _ in exits]} (expect ['0x405dd680' -> '0x4006f330'])")
    if [(v, t) for v, _, t, _ in exits] != [(0x405DD680, 0x4006F330)]:
        bad += 1

    # negative control
    real = btarget(0x405DD668, 0x0A000005)
    shifted = btarget(0x405DD66C, 0x0A000005)
    ok = real == 0x405DD684 and shifted == 0x405DD688
    print(f"\nnegative control: real={real:#x} shifted={shifted:#x} -> {'PASS' if ok else 'FAIL'}")
    if not ok:
        bad += 1

    print(f"\nproblems={bad}")
    sys.exit(0 if bad == 0 else 1)


if __name__ == "__main__":
    main()
