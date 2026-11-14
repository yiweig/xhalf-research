"""T-079: decode an ARM `ldrls pc,[pc,Rn,lsl#2]` jump table.

Usage: python3 t079_jumptable.py LOADER_ADDR N [upd|app]

LOADER_ADDR is the address of the `ldrls pc,[pc,rN,lsl#2]` instruction; the table
starts at LOADER_ADDR+8. Prints op -> target for op in [0,N).
"""
import sys

from t079_lib import BASE, UPD, UPD_SHA, APP, APP_SHA, load, u32

SLICES = {"upd": (UPD, UPD_SHA), "app": (APP, APP_SHA)}


def main():
    if len(sys.argv) < 3:
        sys.exit("usage: t079_jumptable.py LOADER_ADDR N [upd|app]")
    loader = int(sys.argv[1], 16)
    n = int(sys.argv[2])
    which = sys.argv[3] if len(sys.argv) > 3 else "upd"
    path, sha = SLICES[which]
    data = load(path, sha)
    base = loader + 8
    print("table base 0x%08x, %d entries" % (base, n))
    for i in range(n):
        tgt = u32(data, base + 4 * i)
        print("  op 0x%02x (%2d) -> 0x%08x" % (i, i, tgt))


if __name__ == "__main__":
    main()
