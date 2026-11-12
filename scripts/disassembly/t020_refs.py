#!/usr/bin/env python3
"""T-020 bounded reference classifier (one pass over the image, small target set).

For every word in B whose value lies in [0x40E37BE0,0x40E38400):
  locate the nearest preceding `ldr Rt,[pc,#imm]` that produces that literal,
  decode 8 instructions from there, classify the use of Rt as
  STORE (str/stm/strb/strd), CALL (blx/bx), READ (ldr/ldm/ldrb), or OTHER.
Read-only, deterministic, capped output.  No per-word whole-image rescans.
"""
import hashlib, struct, sys, capstone

B_PATH = 'firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin'
B_SHA = '80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923'
BASE = 0x40000000
FLO, FHI = 0xE37BE0, 0xE38400
RLO, RHI = BASE + FLO, BASE + FHI

B = open(B_PATH, 'rb').read()
assert len(B) == 0xE38400 and hashlib.sha256(B).hexdigest() == B_SHA

# one pass: collect literal words pointing into the region
refs = []
for off in range(0, len(B) - 3, 4):
    v = struct.unpack_from('<I', B, off)[0]
    if RLO <= v < RHI:
        refs.append((off, v))
print('literal refs into region:', len(refs))

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)

def find_loader(pool_off):
    """Find ldr Rt,[pc,#imm] in the 1020 bytes before pool_off whose target == pool_off."""
    start = max(0, pool_off - 1020) & ~3
    for o in range(start, pool_off, 4):
        w = struct.unpack_from('<I', B, o)[0]
        if (w & 0x0F7F0000) == 0x051F0000:          # ldr Rt,[pc,#imm12] (U=1)
            imm = w & 0xFFF
            if BASE + o + 8 + imm == BASE + pool_off:
                return o, (w >> 12) & 0xF
        if (w & 0x0F7F0000) == 0x050F0000:          # ldr Rt,[pc,#-imm12]
            imm = w & 0xFFF
            if BASE + o + 8 - imm == BASE + pool_off:
                return o, (w >> 12) & 0xF
    return None, None

CN = {0:'r0',1:'r1',2:'r2',3:'r3',4:'r4',5:'r5',6:'r6',7:'r7',
      8:'r8',9:'r9',10:'r10',11:'r11',12:'r12',13:'sp',14:'lr',15:'pc'}

def classify(load_off, reg):
    rn = CN[reg]
    cls, ev = 'OTHER', ''
    for i in md.disasm(B[load_off:load_off + 40], BASE + load_off):
        op, s = i.mnemonic, i.op_str
        if i.address == BASE + load_off:
            continue
        first = s.split(',')[0].strip()
        if op.startswith('str') or op.startswith('stm'):
            # store: destination is first operand (str) or base register list (stm)
            if op.startswith('str') and rn in s:
                return 'STORE', '%08x %s %s' % (i.address, op, s)
            if op.startswith('stm') and first == rn:
                return 'STORE', '%08x %s %s' % (i.address, op, s)
        if op in ('blx', 'bx') and rn in s:
            return 'CALL', '%08x %s %s' % (i.address, op, s)
        if (op.startswith('ldr') or op.startswith('ldm')) and rn in s:
            return 'READ', '%08x %s %s' % (i.address, op, s)
        if op in ('add','sub','mov','cmp','tst','and','orr','bic') and rn in s:
            ev = ev or '%08x %s %s' % (i.address, op, s)
    return cls, ev

by_target = {}
for pool_off, val in refs:
    load_off, reg = find_loader(pool_off)
    if load_off is None:
        by_target.setdefault(val, []).append(('NOLOADER', '%08x pool' % pool_off))
        continue
    cls, ev = classify(load_off, reg)
    by_target.setdefault(val, []).append((cls, ev))

print('\n%-10s %5s  %s' % ('target', 'n', 'classes / first evidence'))
for val in sorted(by_target):
    items = by_target[val]
    cls_count = {}
    for c, _ in items:
        cls_count[c] = cls_count.get(c, 0) + 1
    ev = next((e for _, e in items if e), '')
    print('%08x %5d  %s  %s' % (val, len(items), cls_count, ev))

print('\nnon-STORE refs with detail (cap 30):')
n = 0
for val in sorted(by_target):
    for c, e in by_target[val]:
        if c != 'STORE':
            print('  %08x %-8s %s' % (val, c, e)); n += 1
            if n >= 30: break
    if n >= 30: break

# direct B/BL into region, one pass
print('\ndirect B/BL targets into region:')
any_b = False
for off in range(0, len(B) - 3, 4):
    w = struct.unpack_from('<I', B, off)[0]
    if (w >> 25) & 7 == 5:
        imm = w & 0xFFFFFF
        if imm & 0x800000: imm -= 0x1000000
        t = BASE + off + 8 + (imm << 2)
        if RLO <= t < RHI:
            print('  %s @%08x -> %08x' % ('BL' if w & 0x1000000 else 'B', BASE + off, t)); any_b = True
if not any_b:
    print('  none')
