"""T-079: dump printable C strings that overlap or sit near a VA.

Usage: python3 t079_strings.py VA [upd|app] [WINDOW]
Prints every run of >=6 printable bytes that intersects [VA-WINDOW, VA+WINDOW],
with its VA. Read-only.
"""
import sys

from t079_lib import BASE, UPD, UPD_SHA, APP, APP_SHA, load

SLICES = {"upd": (UPD, UPD_SHA), "app": (APP, APP_SHA)}


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: t079_strings.py VA [upd|app] [window]")
    va = int(sys.argv[1], 16)
    which = sys.argv[2] if len(sys.argv) > 2 else "upd"
    win = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x200
    path, sha = SLICES[which]
    data = load(path, sha)
    lo = max(0, va - BASE - win)
    hi = min(len(data), va - BASE + win)
    i = lo
    while i < hi:
        if 0x20 <= data[i] < 0x7f:
            j = i
            while j < hi and 0x20 <= data[j] < 0x7f:
                j += 1
            if j - i >= 6:
                print("0x%08x  %r" % (BASE + i, data[i:j].decode("ascii")))
            i = j
        else:
            i += 1


if __name__ == "__main__":
    main()
