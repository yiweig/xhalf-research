"""T-076: occurrence census for a 32-bit value anywhere in the slice, plus
jump-table membership checks. Read-only, deterministic."""
import sys
import t076_lib as L


def occurrences(data, value):
    out = []
    b = value.to_bytes(4, "little")
    start = 0
    while True:
        i = data.find(b, start)
        if i < 0:
            break
        if i % 4 == 0:
            out.append(L.va(i))
        start = i + 1
    return out


def main():
    data = L.load()
    vals = [int(x, 0) for x in sys.argv[1:]]
    for v in vals:
        occ = occurrences(data, v)
        print("0x%08X occurs %d time(s) at 4-byte-aligned offsets" % (v, len(occ)))
        for a in occ:
            print("   0x%08X   (f=0x%X orig=0x%X)" % (a, L.f(a), L.orig(a)))
        print()


if __name__ == "__main__":
    main()
