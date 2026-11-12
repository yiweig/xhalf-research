#!/usr/bin/env python3
"""T-026 verification: snapshot request/writer -> file open/write/close edges.

Read-only, deterministic.  Re-checks the exact words, branch targets and global
values quoted in research/disassembly/T-026-snapshot-output.md.
Exit 0 = all assertions pass.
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

def bl_target(va):
    x = w(va)
    assert (x >> 25) & 7 == 5 and (x & 0x1000000), hex(x)
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF

checks = []
def ck(name, cond, detail=''):
    checks.append((name, bool(cond), detail))
    print(('PASS ' if cond else 'FAIL ') + name + ('  ' + detail if detail else ''))

# --- request -> writer -------------------------------------------------------
ck('0x4016B1DC BL 0x40169F14', w(0x4016B1DC) == 0xEBFFFB4C and bl_target(0x4016B1DC) == 0x40169F14)
ck('request entry word E92D45F0', w(0x4016B0C4) == 0xE92D45F0)

# --- writer -> open / write / close -----------------------------------------
ck('0x40169F74 BL 0x4001019C', w(0x40169F74) == 0xEBFA9888 and bl_target(0x40169F74) == 0x4001019C)
ck('open args: r0=r8, r1=4', w(0x40169F6C) == 0xE1A00008 and w(0x40169F70) == 0xE3A01004)
ck('0x4016AF18 BL 0x40010330', w(0x4016AF18) == 0xEBFA9504 and bl_target(0x4016AF18) == 0x40010330)
ck('0x4016AF24 BL 0x40010294', w(0x4016AF24) == 0xEBFA94DA and bl_target(0x4016AF24) == 0x40010294)
ck('write fd load [sp,#0x24]', w(0x4016AF14) == 0xE59D0024)
ck('len getter 0x401A0EC4', bl_target(0x4016AF00) == 0x401A0EC4)
ck('buf getter 0x401A0EB4', bl_target(0x4016AF08) == 0x401A0EB4)
ck('mode helper 0x401980A4', bl_target(0x40169F38) == 0x401980A4)

# --- callers ----------------------------------------------------------------
ck('0x4015D230 BL 0x4016B0C4', w(0x4015D230) == 0xEB0037A3 and bl_target(0x4015D230) == 0x4016B0C4)
ck('0x4030A100 BL 0x4016B0C4', w(0x4030A100) == 0xEBF983EF and bl_target(0x4030A100) == 0x4016B0C4)
ck('0x4053E9E4 BL 0x4016B0C4', w(0x4053E9E4) == 0xEBF0B1B6 and bl_target(0x4053E9E4) == 0x4016B0C4)
ck('callerA prologue/epilogue', w(0x4015D1B0) == 0xE92D4030 and w(0x4015D240) == 0xE8BD8030)
ck('callerB prologue/epilogue', w(0x4030A0C0) == 0xE92D4073 and w(0x4030A138) == 0xE8BD807C)

# --- callback object / setter ----------------------------------------------
ck('table ptr @0x4012C7D4 = 0x40B02154', w(0x4012C7D4) == 0x40B02154)
ck('table[0] = 0x40E817F4', w(0x40B02154) == 0x40E817F4)
ck('callback slot = 0x40E81970', (0x40E817F4 + 0x17C) == 0x40E81970)
ck('setter index12 store E580417C', w(0x401ADA54) == 0xE580417C)
ck('setter prologue E92D4038', w(0x401AD970) == 0xE92D4038)
ck('unrelated r8 store E588417C', w(0x40164538) == 0xE588417C)

# --- buffer/length globals --------------------------------------------------
ck('DAT_401A0EC0 = 0x40F82094', w(0x401A0EC0) == 0x40F82094)
ck('DAT_401A0ED0 = 0x40F82094', w(0x401A0ED0) == 0x40F82094)
ck('default-name ptr @0x4016B280 = 0x40F2B558', w(0x4016B280) == 0x40F2B558)

# --- BL caller census for the setter (bounded) ------------------------------
callers = 0
for o in range(0, len(B) - 3, 4):
    x = struct.unpack_from('<I', B, o)[0]
    if (x >> 25) & 7 == 5 and (x & 0x1000000):
        imm = x & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        if ((BASE + o + 8 + (imm << 2)) & 0xFFFFFFFF) == 0x401AD970:
            callers += 1
ck('setter 0x401AD970 has 0 direct BL callers', callers == 0, 'n=%d' % callers)

bad = [n for n, v, _ in checks if not v]
print('\n%d/%d passed' % (len(checks) - len(bad), len(checks)))
sys.exit(1 if bad else 0)
