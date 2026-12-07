#!/usr/bin/env python3
"""T-358 independent validation (read-only, offline).

Independently re-derives the T-356/T-357a consequential claims from primary
bytes using code paths distinct from t356_census.py / t357_gates.py where
practical (capstone traversal for branches, KMP-free scan for aligned words,
byte-level pool reads). Does NOT assert the review's conclusions; it tests
them. Expected outcome on the sealed 54d64de tree: all PASS except the
decode guard (T-358 D1), which FAILS and demonstrates the bug.
"""
import hashlib, json, struct, sys, os
sys.path.insert(0, 'scripts/analysis')
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
PASS = FAIL = 0
def ck(ok, msg):
    global PASS, FAIL
    print(('PASS ' if ok else 'FAIL ') + msg)
    PASS += bool(ok); FAIL += (not bool(ok))

sl = xhalf.load_slice('app')
ck(sl.sha256 == '80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923', 'slice SHA pinned')
blob = sl._blob()
def sw(va): return sl.read_u32(sl.va_to_off(va))
ck(sw(0x4043B580) == 0xE92D4070, 'sink0 first word E92D4070')

# ---- span geometry (first-principles arithmetic) ----
VFS, OBJ0, OBJ1, STRIDE = 0x40E4E8A0, 0x40E4E8B8, 0x40E4ECE8, 0x430
ck(OBJ1 - OBJ0 == STRIDE, 'OBJ stride 0x430')
spans = [(0x40E4E900, 0x40E4EAB0), (0x40E4EB00, 0x40E4ECA0), (0x40E4EF10, 0x40E4F088)]
ck(spans[0][1]-spans[0][0] == 432 and spans[1][1]-spans[1][0] == 416, 'span lengths 432/416')
ck(spans[0][0] >= OBJ0 and spans[0][1] <= OBJ0+0x200, 'stubs inside OBJ0 long-name [0x40E4E8B8,0x40E4EAB8)')
ck(not (spans[1][0] < OBJ0+0x200 and spans[1][1] > OBJ0), 'output outside long-name')
ck(spans[0][0]-OBJ0 == 0x48 and spans[0][1]-OBJ0 == 0x1F8, 'stubs OBJ0+0x48..+0x1F8')

# ---- independent aligned-word scan (memoryview striding) ----
hits = 0
for off in range(0, len(blob)-3, 4):
    v = struct.unpack_from('<I', blob, off)[0]
    for a, b in spans + [(0x40E4EF10, 0x40E4F0C0)]:
        if a <= v < b:
            hits += 1
ck(hits == 0, f'aligned span constants == 0 (got {hits})')

# ---- independent branch scan via capstone single-word decode (second decoder) ----
md = Cs(CS_ARCH_ARM, CS_MODE_ARM); md.detail = True
single = list(md.disasm(struct.pack('<I', sw(0x4066D060)), 0x4066D060))
ck(len(single) == 1 and single[0].mnemonic == 'bl' and '#0x4043b580' in single[0].op_str, 'capstone single-word: bl #0x4043b580 @0x4066D060')
direct = []
for off in range(0, len(blob)-3, 4):
    w = struct.unpack_from('<I', blob, off)[0]
    if ((w >> 25) & 7) == 5 and ((w >> 28) & 0xF) != 0xF:
        imm = w & 0xFFFFFF
        if imm & 0x800000: imm -= 0x1000000
        va = 0x40000000 + off
        if va + 8 + (imm << 2) == 0x4043B580:
            direct.append(va)
ck(direct == [0x4066D060], f'manual direct BL/B to #0 == [0x4066D060] (got {[hex(x) for x in direct]})')
ck(sw(0x4066D060) == 0xEBF73946, 'BL word at 0x4066D060 == EBF73946')
w = sw(0x4066D060); imm = w & 0xFFFFFF
if imm & 0x800000: imm -= 0x1000000
ck(0x4066D060+8+(imm << 2) == 0x4043B580, 'BL target recomputed == #0')

# ---- dosd chain anchors (byte reads, not census helpers) ----
ck(sw(0x40E17E24+8) == 0x4066C888, 'entry72 handler == FUN_4066C888')
def cstr(va):
    off = sl.va_to_off(va); d = blob[off:off+32]; z = d.find(b'\x00')
    return d[:z].decode()
ck(cstr(sw(0x40E17E24)) == 'dosd' and cstr(sw(0x40E17E24+4)) == 'osd command', 'entry72 strings dosd/osd command')
ck(sw(0x4067963C) == 0x40E17AC4, 'dispatcher ldr sl pool == 0x40E17AC4')
ck(sw(0x4067D3E8) == 0x4067880C and sw(0x4067D3EC) == 0x412C702C, 'register stub pools == dispatcher + slot')
ck(sw(0x402969F8) == 0x412C702C, 'shell slot pool == 0x412C702C')

# ---- handler bytes: mrrc, count literal, claim-before-mrrc order ----
PLACE = bytes(open('build/payloads/t354_trampoline_placement.bin','rb').read())
man = json.loads(open('build/payloads/t354_manifest.json').read())
handler_off = 160
code = PLACE[handler_off:handler_off+man['handler_code_end_off']]
words = list(struct.unpack_from(f'<{len(code)//4}I', code, 0))
ck(0xEC532F0E in words and words.index(0xEC532F0E) == 19, 'handler mrrc EC532F0E at handler+76 (idx19)')
ck(struct.unpack_from('<I', PLACE, 0x148)[0] == 0x40E4EB04, 'placement pool @0x148 == 0x40E4EB04 (BUF+4)')
ck(PLACE.find(struct.pack('<I', 0x40E4EB74)) < 0, '0x40E4EB74 absent from placement (Part A citation stale)')
# claim store (str r1,[ip] E58C1000) precedes mrrc; W0 store (E5812000) precedes mrrc; stm after
ck(words.index(0xE58C1000) < words.index(0xEC532F0E), 'count store before mrrc')
ck(words.index(0xE5812000) < words.index(0xEC532F0E), 'record W0 store before mrrc')
ck(words.index(0xE8A1500C) > words.index(0xEC532F0E), 'stm W1/W2 after mrrc (H4 partial signature order)')
ck(sw(0x4000CD18) == 0xEC515F0E, 'firmware own CNTPCT EC515F0E @0x4000CD18')

# ---- 357a identical-word build (disassembly, not gate emulation) ----
inst = bytes(open('build/payloads/t357_install_357a.bin','rb').read())
ck(len(inst) == 408 and hashlib.sha256(inst).hexdigest() == '0008fb05d708cdbb998db1bac26d0e55734727a91f2c047cb3be356564148f92', '357a SHA/len')
mda = Cs(CS_ARCH_ARM, CS_MODE_ARM); mda.detail = False
dis = list(mda.disasm(inst[:320], 0x40E4EF10))
txt = {(i.address, i.mnemonic + ' ' + i.op_str) for i in dis}
ck((0x40E4EFC4, 'ldr r1, [r2, #8]') in txt, '357a patch loop ldr r1,[r2,#8] @0x40E4EFC4')
ck((0x40E4EFC8, 'str r1, [ip]') in txt, '357a patch loop str r1,[ip] @0x40E4EFC8')
pw = list(struct.unpack(f'<{320//4}I', inst[:320]))
ck(0xE38114EA not in pw, '357a has no orr #0xEA000000 B-computation word')
ck(0xEE07CF3B in pw, '357a DCCMVAU present (EE07CF3B MCR p15,0,ip,c7,c11,1)')
# verify/report/cache/hook/tail anchors
ck((0x40E4EF68, 'ldr r1, [ip]') in txt, '357a verify loop present')
ck((0x40E4EFA0, 'str r1, [r2], #0x18') in txt, '357a report loop str [r2],#0x18')
ck((0x40E4EFE8, 'isb sy') in txt and (0x40E4EFE4, 'dsb sy') in txt, '357a DSB+ISB after ICIALLU')
s2 = bytes(open('build/payloads/t354_install_stage2.bin','rb').read())
ck(0xE38114EA in list(struct.unpack(f'<{288//4}I', s2[:288])), 'stage2 DOES have B-computation word (contrast)')

# ---- driver decode (T-358 D1) ----
import importlib.util
spec = importlib.util.spec_from_file_location('t357', 'scripts/disassembly/t357_telemetry.py')
t357 = importlib.util.module_from_spec(spec); spec.loader.exec_module(t357)
SENT, SEED = t357.SENTINEL, t357.COUNTER_SEED
ck(t357.decode_record([SEED+1, SENT, SENT, SENT, SENT, SENT]) is None, 'D1: pre-fire rec0 (SEED+1 + sentinel) decodes as unwritten')
ck(t357.decode_record([0, SENT, SENT, SENT, SENT, SENT]) is not None, 'H4 partial (W0 written, rest sentinel) decodes as hit')
ck(t357.classify_poll('b', [t357.MAGIC, 0, 12, 1], [[SENT]*6]*12, True) == 'LIVE', 'all-sentinel poll classifies LIVE')

print(f'T-358 independent: PASS={PASS} FAIL={FAIL}')
sys.exit(1 if FAIL else 0)
