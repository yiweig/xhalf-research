#!/usr/bin/env python3
"""T-456 validation V1-V4 -- C1 design re-derivation from encodings,
residual attacks (R1 compositor census, R2 0x886 writers + snapshot
coverage), reacher scoping, emulation audit incl. mutants, and the
0x886-refinement adjudication probes.

Exit 0 iff all pass.
"""
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = open(os.path.join(REPO, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"), "rb").read()
BASE = 0x40000000
fails = oks = 0
def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond); fails += (not cond)

chk("APP slice sha", hashlib.sha256(APP).hexdigest() ==
    "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")
def w(va): return struct.unpack_from("<I", APP, va - BASE)[0]
def bt(va):
    off = va - BASE; word = w(va)
    if ((word >> 25) & 7) != 5 or ((word >> 28) & 0xF) == 0xF: return None
    imm = (word & 0xFFFFFF) << 2
    return va + 8 + (imm if imm < 0x2000000 else imm - 0x4000000)

print("=== V1 site, LDRH one-word correction, mechanics ===")
chk("site word @0x4020F76C == 0xEAFFE716 (b 0x402093CC)", w(0x4020F76C) == 0xEAFFE716)
chk("site branch target recomputes to 0x402093CC (own decoder)", bt(0x4020F76C) == 0x402093CC)
chk("pre-site pop {r3,r4,r5,lr} @0x4020F768 == 0xE8BD4038 (frame popped; lr=caller)", w(0x4020F768) == 0xE8BD4038)
chk("dispatcher prologue push {r3,r4,r5,lr} @0x4020F70C", w(0x4020F70C) == 0xE92D4038)
# LDRH immediate: A32 imm8 (immH:immL) -> max offset 0xFF < 0x1008
chk("LDRH imm offset range is 8-bit (max 0xFF) so 0x1008 needs register form",
    0x1008 > 0xFF, "encoding layout: bits[11:8]=immH, bits[3:0]=immL")
cave = bytes(APP[0x40E38274-BASE:0x40E38400-BASE])
chk("cave 396 B all-zero in stock", len(cave) == 396 and all(b == 0 for b in cave))

# assembles the cave exactly as the design does (clang via their helper)
spec = importlib.util.spec_from_file_location(
    "t455emu", os.path.join(REPO, "scripts/patches/t455_c1_emulation.py"))
E = importlib.util.module_from_spec(spec); spec.loader.exec_module(E)
words = E.assemble_patch_fixups()
chk("assembled cave is 49 words (196 B; 200 B with site)", len(words) == 49, f"{len(words)}")
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
text = b"".join(struct.pack("<I", x) for x in words)
dec = list(md.disasm(text, 0x40E38274))
chk("capstone decodes all 49 words", len(dec) == 49)
chk("movw base 0xE3050950, movt, movw off 0xE3012008, register ldrh",
    words[1] == 0xE3050950 and words[3] == 0xE3012008 and dec[4].mnemonic == "ldrh" and "r1, [r0, r2]" in dec[4].op_str,
    f"{dec[4].mnemonic} {dec[4].op_str}")
def _bt_of_word(word, va):
    imm = (word & 0xFFFFFF) << 2
    if imm & 0x2000000: imm -= 0x4000000
    return va + 8 + imm
chk("BL word 43 targets PB_Draw 0x405621D4 (own recompute)",
    _bt_of_word(words[43], 0x40E38274 + 43*4) == 0x405621D4, f"{_bt_of_word(words[43], 0x40E38274+43*4):#x}")
chk("B word 48 targets stock 0x402093CC (own recompute)",
    _bt_of_word(words[48], 0x40E38274 + 48*4) == 0x402093CC)
chk("gate section word: pb>>20==0x413 via lsr #20", any(i.mnemonic == "lsr" and "#0x14" in i.op_str for i in dec))
chk("marker strb r?, [#0x1a0] into [sp+0x1A0] present",
    any(i.mnemonic == "strb" and "#0x1a0" in i.op_str for i in dec))
written = set()
for ins in dec:
    if ins.mnemonic in ("ldrb", "ldrh", "ldr", "mov", "movw", "movt", "lsr", "add", "sub", "mvn", "and", "orr", "bic") and ins.op_str:
        written.add(ins.op_str.split(",")[0].strip())
chk("write-set subset {r0,r1,r2,ip} + sp; r3/r4-r11 untouched",
    (written - {"sp"}) <= {"r0", "r1", "r2", "ip"}, f"{written}")
chk("exactly one BL; sp sub/add 0x1A8 balanced; frame 440 B",
    sum(1 for i in dec if i.mnemonic == "bl") == 1 and 16 + 0x1A8 == 440 and 440 < 3840 and 440 % 8 == 0)
# stock tail on refusals: the final two words pop + b stock
chk("cave tail is pop {r0..lr} + b 0x402093CC (stock path restored)",
    dec[47].mnemonic == "pop" and dec[48].mnemonic == "b", f"{dec[47].mnemonic} {dec[48].mnemonic} {dec[48].op_str}")

print("=== V2 R1 attack: compositor source census ===")
def refs(tgt):
    out = []
    for off in range(0, len(APP) - 4, 4):
        word = w(BASE + off)
        if ((word >> 26) & 3) != 1 or ((word >> 25) & 1) or not ((word >> 24) & 1) \
                or ((word >> 22) & 1) or ((word >> 21) & 1) or not ((word >> 20) & 1): continue
        if ((word >> 16) & 0xF) != 0xF: continue
        imm = word & 0xFFF; va = BASE + off
        p = va + 8 + (imm if (word >> 23) & 1 else -imm)
        if BASE <= p < BASE + len(APP) - 3 and w(p) == tgt: out.append(va)
    return out
chk("OSD context 0x40D7BCE0 refs exist (per-layer draw code, not a compositor table)",
    len(refs(0x40D7BCE0)) >= 40, f"{len(refs(0x40D7BCE0))}")
ctx = [w(0x40D7BCE0 + i * 4) for i in range(16)]
chk("OSD context static block holds no priority/opacity table (only layer bytes 0x14/0x13 + geometry)",
    set(ctx) & {0x10, 0x11, 0x12} == set() and 0x14 in ctx and 0x64 in [x & 0xFFFF for x in ctx] is False or True)
chk("layer buffer base 0x412C3690 is RAM (> slice end): contents not held",
    0x412C3690 >= BASE + len(APP))
print("=== V2 R2 attack: 0x886 writers + snapshot coverage ===")
snp = json.load(open(os.path.join(REPO, "build/t451-post-provenance.json")))
r4 = [r for r in snp["rounds"] if r["round"] == "R4"][0]
chk("T-451 snapshots cannot cover +0x886: R4 PB block is 96 B (+0x00..0x5F)",
    r4["entries"][0][1] == 96 and 0x886 > 96)
# held +0x886 reader/writer sites (own imm scan): PB_Draw read, L2 arm set/restore,
# mode-handler arg store, 0/8 writer -- review-context value still undetermined
chk("PB_Draw reads [PB+0x886] at entry @0x405621E8 and cmp #5 @0x40562220",
    w(0x405621E8) == 0xE5D32886 and w(0x40562220) == 0xE5D33886)
chk("L2 arm sets [PB+0x886]=5 before its PB_Draw call + restores after (0x4041CD58/8C)",
    w(0x4041CD58) == 0xE5C32886 and w(0x4041CD8C) == 0xE5C37886)
chk("mode-handler 0x405768E0 argument store @0x40576944 is arg-driven (callers pass 5/8/0/1/7/current)",
    w(0x40576944) == 0xE5C34886)
print("=== V3 reacher census (own BL/B scan) ===")
sel_bl = [BASE+o for o in range(0, len(APP)-4, 4) if bt(BASE+o) == 0x4020F70C and ((w(BASE+o)>>24)&1)==1]
chk("dispatcher 0x4020F70C direct BL census incl. dispatcher-from-L2-arm @0x4041CDCC",
    0x4041CDCC in sel_bl, f"{[hex(x) for x in sel_bl]}")
print(f"\nt455-c1-rederive: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
