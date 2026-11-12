#!/usr/bin/env python3
"""T-024 bounded scan v4: named camera functions via message-string pool words.

Read-only, deterministic.  One string sweep + one word pass over a curated set.
For each selected debug string, report pool sites and the enclosing function
(candidate entry = nearest preceding push{...,lr} before the loading instruction).
"""
import hashlib, re, struct, sys

B_PATH = 'firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin'
B_SHA = '80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923'
BASE = 0x40000000
B = open(B_PATH, 'rb').read()
ok = hashlib.sha256(B).hexdigest() == B_SHA
print('HASH', len(B), ok)
if not ok:
    sys.exit(2)

seen, uniq = set(), []
i, n = 0, len(B)
while i < n:
    if 32 <= B[i] < 127:
        j = i
        while j < n and 32 <= B[j] < 127:
            j += 1
        if 4 <= j - i <= 120:
            s = B[i:j].decode('latin1')
            if s not in seen:
                seen.add(s); uniq.append((i, s))
        i = j
    else:
        i += 1

SEL = re.compile(r'(sensorDoFunc|sensor_cmdport|sonyimx283|cdsp_init|hal_cdsp|'
                 r'JPG|JPEG|jpeg|jpg|MJPG|CDSPGPU|vfs_api|fs_fif|fs_fic|EXPOSURE|'
                 r'Capability|sp5k_cdsp|jpeg_enc|jpg_enc|Enc|enc_|still|Still|snap|Snap)')
IDENT = re.compile(r'[A-Za-z0-9_./%-]{6,90}')
targets = [(o, s) for o, s in uniq if SEL.search(s) and IDENT.fullmatch(s)][:90]
tset = {BASE + o: s for o, s in targets}
print('selected strings:', len(tset))

refs = {}
for o in range(0, n - 3, 4):
    v = struct.unpack_from('<I', B, o)[0]
    if v in tset:
        refs.setdefault(v, []).append(o)

def push_before(site, limit=0x800):
    for o in range(site & ~3, max(0, site - limit), -4):
        w = struct.unpack_from('<I', B, o)[0]
        if (w & 0xFFFF0000) == 0xE92D0000 and (w & 0x4000):
            return o
    return None

print('\nstring -> pool sites -> func~entry  (cap 90 lines)')
lines = 0
for va in sorted(refs):
    print('  %08x "%s"' % (va, tset[va][:70]))
    for p in refs[va][:3]:
        print('     pool %08x  func~%s' % (
            BASE + p, ('%08x' % (BASE + push_before(p))) if push_before(p) else '?'))
        lines += 1
        if lines >= 90:
            break
    if lines >= 90:
        break
print('\nDONE')
