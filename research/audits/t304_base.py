"""T-304: establish load base of a slice by string-pointer scoring (read-only).
Score(base) = number of aligned 32-bit words w in the slice such that w-base is the start of a
printable NUL-terminated string (len>=4) that is preceded by a NUL byte or 4-aligned.
Candidates: all 64 KiB-aligned bases in [0, 0xFFFF0000]. Prints top 5."""
import sys, re, collections
sys.path.insert(0, "/Users/yiweigao/Code/scratch/xhalf-research/research/audits")
from t304_common import *
which = sys.argv[1]
b = load(UPD, UPD_SHA) if which == "upd" else load(APP, APP_SHA)
starts = set(m.start() for m in re.finditer(rb"[\x20-\x7e\t\r\n]{4,}\x00", b))
starts = {s for s in starts if s == 0 or b[s-1] == 0 or s % 4 == 0}
words = struct.unpack_from("<%dI" % (len(b)//4), b)
score = collections.Counter()
# base must be 64K aligned, so s == w (mod 64K); bucket starts by low 16 bits
by_low = collections.defaultdict(list)
for s in starts: by_low[s & 0xFFFF].append(s)
for w in set(words):
    for s in by_low.get(w & 0xFFFF, ()):
        base = (w - s) & 0xFFFFFFFF
        score[base] += 1
print("strings:", len(starts), "distinct words:", len(set(words)))
for base, c in score.most_common(6): print(hex(base), c)
