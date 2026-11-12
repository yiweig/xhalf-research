#!/usr/bin/env python3
"""T-027 verification: JPEG dispatch table has no consumer; writer buffer linkage.

Read-only, deterministic.  Exit 0 = all structural assertions pass.
"""
import hashlib, struct, sys

P = 'firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin'
SHA = '80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923'
BASE = 0x40000000
B = open(P, 'rb').read()
ok = hashlib.sha256(B).hexdigest() == SHA
print('hash', len(B), ok)
assert ok

def w(va):
    return struct.unpack_from('<I', B, va - BASE)[0]

def blt(va):
    x = w(va)
    if (x >> 25) & 7 == 5 and (x & 0x1000000):
        imm = x & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return (va + 8 + (imm << 2)) & 0xFFFFFFFF
    return None

checks = []
def ck(name, cond, detail=''):
    checks.append((name, bool(cond), detail))
    print(('PASS ' if cond else 'FAIL ') + name + ('  ' + detail if detail else ''))

# --- table words, read directly --------------------------------------------
words = [w(0x40D73350 + 4 * i) for i in range(28)]
ck('table[0:4] = 300,380,fn,301', words[0:4] == [0x300, 0x380, 0x4016CC70, 0x301])
ck('0xFFFFFFFE at table+0x4C', w(0x40D7339C) == 0xFFFFFFFE)
ck('record at +0x50 = 305,385,fn', [w(0x40D733A0), w(0x40D733A4), w(0x40D733A8)] == [0x305, 0x385, 0x4016D110])
ck('record at +0x5C = 306,306,386,fn', [w(0x40D733AC), w(0x40D733B0), w(0x40D733B4), w(0x40D733B8)] == [0x306, 0x306, 0x386, 0x4016CA44])

# --- handler words exist only in the table ---------------------------------
handlers = {0x4016CC70: 0x40D73358, 0x4016CD78: 0x40D73368, 0x4016CB44: 0x40D73378,
            0x4016D940: 0x40D73388, 0x4016CADC: 0x40D73398, 0x4016D110: 0x40D733A8,
            0x4016CA44: 0x40D733B8}
for h, slot in handlers.items():
    refs = [BASE + o for o in range(0, len(B) - 3, 4) if w(BASE + o) == h]
    ck('word %08x only at %08x' % (h, slot), refs == [slot], str([hex(r) for r in refs]))

# --- only four literal uses of the block base ------------------------------
refs = [BASE + o for o in range(0, len(B) - 3, 4) if w(BASE + o) == 0x40D73350]
ck('0x40D73350 literal sites', refs == [0x4016CFF4, 0x4016E478, 0x4016E494, 0x4016EC50],
   str([hex(r) for r in refs]))

# --- block reads are +0xB0/+0xB4 only --------------------------------------
ck('setter +0xB0', (w(0x4016E468), w(0x4016E46C)) == (0xE59F3008, 0xE58300B0))
ck('setter +0xB4', (w(0x4016E47C), w(0x4016E488)) == (0xE59F3010, 0xE58300B4))
ck('reader +0xB0', w(0x4016E5F4) == 0xE59390B0)
ck('reader +0xB4', w(0x4016E600) == 0xE59330B4)

# --- no reader of [OBJ+0xD4]; init store only ------------------------------
OBJ = 0x40F2B7BC
ck('init stores table at [OBJ+0xD4]', (w(0x4016CFA0), w(0x4016CFA4)) == (0xE59F304C, 0xE58430D4))
# functions that load OBJ and touch +0xD4 with a load
loads = []
for o in range(0, len(B) - 3, 4):
    x = w(BASE + o)
    if (x & 0x0F7F0000) in (0x051F0000, 0x050F0000):
        imm = x & 0xFFF
        pool = (BASE + o + 8 + imm) if (x & 0x00800000) else (BASE + o + 8 - imm)
        if 0 <= pool - BASE < len(B) - 3 and w(pool) == OBJ:
            loads.append(o)
readers = []
for o in range(0, len(B) - 3, 4):
    x = w(BASE + o)
    if (x & 0x0C000000) == 0x04000000 and (x & 0xFFF) == 0xD4 and (x >> 20) & 1 and ((x >> 16) & 0xF) != 15:
        if any(0 <= o - p < 0x1000 for p in loads):
            readers.append(BASE + o)
ck('no ldr [.., #0xD4] in an OBJ-loading function', readers == [], str([hex(r) for r in readers]))

# --- 0x4016D110 has no caller ----------------------------------------------
callers = []
for o in range(0, len(B) - 3, 4):
    if blt(BASE + o) == 0x4016D110:
        callers.append(BASE + o)
ck('0x4016D110 has 0 BL callers', callers == [], str([hex(c) for c in callers]))
# BLX-imm is not used to reach it either
blx = []
for o in range(0, len(B) - 3, 4):
    x = w(BASE + o)
    if (x & 0xFE000000) == 0xFA000000:
        imm = x & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        t = (BASE + o + 8 + (imm << 2) + (2 if (x & 0x1000000) else 0)) & 0xFFFFFFFF
        if t == 0x4016D110:
            blx.append(BASE + o)
ck('0x4016D110 has 0 BLX-imm callers', blx == [])

# --- encoder wrapper reads runtime function pointer ------------------------
ck('0x40199F84 reads [0x40F8203C]', (w(0x40199F84), w(0x4019A028)) == (0xE92D4070, 0x40F8203C) or w(0x4019A028) == 0x40F8203C)
ck('0x4019A0AC reads [0x40F8203C+8]', w(0x4019A140) == 0x40F8203C)

# --- writer: no indirect branch, no call to 0x4016D110 ---------------------
ind = []
for o in range(0x169F14, 0x16B078, 4):
    x = w(BASE + o)
    if x in (0xE12FFF3C, 0xE12FFF13, 0xE12FFF33, 0xE12FFF32, 0xE12FFF31, 0xE12FFF30):
        ind.append(BASE + o)
ck('writer has no BLX/BX-reg', not ind, str([hex(i) for i in ind]))
ck('writer does not call 0x4016D110', 0x4016D110 not in [blt(BASE + o) for o in range(0x169F14, 0x16B078, 4) if blt(BASE + o)])

# --- writer buffer calls: teardown (0,0,0) and setup (1,..) ----------------
ck('writer teardown call args', (w(0x4016B004), w(0x4016B008), w(0x4016B00C), blt(0x4016B010)) ==
   (0xE3A00000, 0xE1A01000, 0xE1A02000, 0x401A0C98))
ck('writer setup call args', (w(0x4016B0A4), w(0x4016B0A8), blt(0x4016B0AC)) ==
   (0xE3A00001, 0xE59D2080, 0x401A0C98))
ck('FUN_401A0C98 sets [+0xC8]', w(0x401A0E00) == 0xE58400C8)
ck('FUN_401A0C98 sets [+0xC4]=0', w(0x401A0E38) == 0xE58320C4)
ck('FUN_401A096C updates [+0xC4]', w(0x401A09E8) == 0xE58580C4)

# --- getters are single-deref ----------------------------------------------
ck('getter buf = [0x40F82094+0xC8]', (w(0x401A0EB4), w(0x401A0EB8), w(0x401A0EC0)) ==
   (0xE59F3004, 0xE59300C8, 0x40F82094))
ck('getter len = [0x40F82094+0xC4]', (w(0x401A0EC4), w(0x401A0EC8), w(0x401A0ED0)) ==
   (0xE59F3004, 0xE59300C4, 0x40F82094))

bad = [n for n, v, _ in checks if not v]
print('\n%d/%d passed' % (len(checks) - len(bad), len(checks)))
sys.exit(1 if bad else 0)
