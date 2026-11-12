#!/usr/bin/env python3
"""T-020 bounded scan: AUTXFER.MRK / PAR3DRAM tail block.

Read-only, deterministic, single pass over the image; all output is capped.
Supersedes the earlier exploratory version whose section 6 rescanned the whole
image once per payload word (O(n^2)) and whose section 4 printed every BLX-reg.
Do not reintroduce per-word whole-image searches.

Inputs (hash-gated):
  B = firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
  A = firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
VA convention (PROVISIONAL): VA = max(0x40000000, 0x40000000 + file offset) for B.
"""
import hashlib, struct, sys

B_PATH = 'firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin'
A_PATH = 'firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin'
B_SHA = '80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923'
A_SHA = '4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976'
BASE = 0x40000000
FLO, FHI = 0xE37BE0, 0xE38400          # file offsets
RLO, RHI = BASE + FLO, BASE + FHI      # VAs

B = open(B_PATH, 'rb').read()
A = open(A_PATH, 'rb').read()
for name, data, sha in (('B', B, B_SHA), ('A', A, A_SHA)):
    ok = hashlib.sha256(data).hexdigest() == sha
    print('HASH %s %d %s' % (name, len(data), 'OK' if ok else 'MISMATCH'))
    if not ok:
        sys.exit(2)

# ---- 1. markers (single find, no full scan) ---------------------------------
print('\n1. markers')
for s in (b'AUTXFER.MRK', b'PAR3DRAM'):
    print('   B %-12r %s' % (s, [hex(x) for x in ([B.find(s)] if B.find(s) >= 0 else [])]))
    print('   A %-12r %s' % (s, 'none' if A.find(s) < 0 else hex(A.find(s))))

# ---- 2. one pass: literal words pointing into the region --------------------
refs = []
for off in range(0, len(B) - 3, 4):
    v = struct.unpack_from('<I', B, off)[0]
    if RLO <= v < RHI:
        refs.append((off, v))
print('\n2. literal refs into region: %d' % len(refs))
by = {}
for off, v in refs:
    by.setdefault(v, []).append(off)
for v in sorted(by):
    print('   %08x  n=%-2d  pool offsets: %s%s' % (
        v, len(by[v]), ' '.join('%05x' % o for o in by[v][:8]),
        ' ...' if len(by[v]) > 8 else ''))

# ---- 3. A: no references (single pass) --------------------------------------
nA = sum(1 for o in range(0, len(A) - 3, 4) if RLO <= struct.unpack_from('<I', A, o)[0] < RHI)
print('\n3. A literal refs into region: %d' % nA)

# ---- 4. apparent direct B/BL into region, with data-site sanity note -------
print('\n4. apparent B/BL targets into region (whole-word scan, may include data)')
zfill_lo, zfill_hi = 0xE38274, 0xE38400
for off in range(0, len(B) - 3, 4):
    w = struct.unpack_from('<I', B, off)[0]
    if (w >> 25) & 7 == 5:
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        tgt = BASE + off + 8 + (imm << 2)
        if RLO <= tgt < RHI:
            note = 'TARGET IN ZERO FILL -> data word' if zfill_lo <= tgt - BASE < zfill_hi else ''
            print('   %s @%08x -> %08x %s' % ('BL' if w & 0x1000000 else 'B', BASE + off, tgt, note))

# ---- 5. movw/movt low/high halves that could build region addresses -------
print('\n5. movw/movt immediates of interest')
for off in range(0, len(B) - 3, 4):
    w = struct.unpack_from('<I', B, off)[0]
    if (w & 0x0FF00000) in (0x03000000, 0x03400000):
        imm = ((w >> 16) & 0xF) << 12 | (w & 0xFFF)
        if imm in (0x7BE0, 0x7BEC, 0x7C00, 0x7C30, 0x7C34, 0x7C38, 0x7C5C,
                   0x8084, 0x808C, 0x8274, 0x40E3):
            print('   %s @%08x imm=0x%X' % ('movw' if (w & 0x0FF00000) == 0x03000000 else 'movt',
                                            BASE + off, imm))

# ---- 6. bounded duplication check: fixed 16-byte anchors only --------------
print('\n6. 16-byte anchor duplication (bounded; not a full-window scan)')
def lcp(a, b, limit=256):
    n = 0
    while n < limit and a + n < len(B) and b + n < len(B) and B[a + n] == B[b + n]:
        n += 1
    return n
for anchor in (0xE37C00, 0xE37C34, 0xE37C5C, 0xE3808C, 0xE381C0, 0xE38230):
    win = B[anchor:anchor + 16]
    if win.count(0) >= 12:
        print('   %08x mostly-zero anchor' % (BASE + anchor)); continue
    pos, best = 0, (0, None)
    while True:
        pos = B.find(win, pos)
        if pos < 0:
            break
        if not (FLO <= pos < FHI):
            n = lcp(anchor, pos)
            if n > best[0]:
                best = (n, pos)
        pos += 1
    print('   %08x longest identical run %3d B at %s' % (
        BASE + anchor, best[0], '%08x' % (BASE + best[1]) if best[1] is not None else 'none'))

print('\nDONE')
