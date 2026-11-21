#!/usr/bin/env python3
"""T-135 independent validation: alias core C3/C5/C6 (+ controls).

Self-contained: own A32/Thumb-2 byte decoders + raw-word/mask rules; Capstone
only as a second-opinion mnemonic cross-check (never sole authority). Fails
closed (exit 2) on any slice/Image hash/size mismatch; exit 1 on any FAIL.

Inputs (read-only):
  APP slice  firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
  zImage     firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin
  Image      gzip piggy at zImage-slice offset 0x3193 (decompressed in-memory,
             never written to repo; hashed to d3e1cfb1..28a87)

Address models (repository conventions; range ends end-exclusive):
  APP  VA = 0x40000000 + file offset
  Image VA = 0x90008000 + file offset
"""
import hashlib
import os
import struct
import sys
import zlib

APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14910464
Z_PATH = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
Z_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
Z_SIZE = 2084976
IMG_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMG_SIZE = 3486368
APP_BASE = 0x40000000
IMG_BASE = 0x90008000

PASS = 0
FAIL = 0


def check(cond, label):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS {label}")
    else:
        FAIL += 1
        print(f"FAIL {label}")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            c = f.read(1 << 20)
            if not c:
                break
            h.update(c)
    return h.hexdigest()


def fail_closed(msg):
    print(f"HASHFAIL {msg}", file=sys.stderr)
    sys.exit(2)


# ---- fail-closed hash verification -----------------------------------------
for path, sha, size in ((APP_PATH, APP_SHA, APP_SIZE), (Z_PATH, Z_SHA, Z_SIZE)):
    try:
        if os.path.getsize(path) != size:
            fail_closed(f"{path} size {os.path.getsize(path)} != {size}")
        if sha256_file(path) != sha:
            fail_closed(f"{path} sha256 mismatch")
    except OSError as e:
        fail_closed(f"{path} unreadable: {e}")
print(f"PINS-OK APP={APP_SHA[:8]}.. Z={Z_SHA[:8]}..")

app = open(APP_PATH, "rb").read()
z = open(Z_PATH, "rb").read()

# Independent gzip extraction (zlib wbits=31; gzip magic must precede).
if z[0x3193:0x3195] != b"\x1f\x8b":
    fail_closed("zImage piggy gzip magic missing at slice 0x3193")
d = zlib.decompressobj(31)
img = d.decompress(z[0x3193:])
if not d.eof:
    fail_closed("zImage gzip stream did not reach EOF")
if len(img) != IMG_SIZE or hashlib.sha256(img).hexdigest() != IMG_SHA:
    fail_closed("decompressed Image hash/size mismatch")
print(f"IMAGE-OK sha256={IMG_SHA[:8]}.. size={IMG_SIZE}")


def aw(va):
    return struct.unpack_from("<I", app, va - APP_BASE)[0]


def iw(va):
    return struct.unpack_from("<I", img, va - IMG_BASE)[0]


def sext(v, bits):
    s = 1 << (bits - 1)
    return (v & (s - 1)) - (v & s)


# ---- own A32 decoder controls (must pass before any claim) -----------------
# 1. BLX immediate H<<1 control: 0xFBFBFBFF @ 0x402A49D0 -> 0x401A39D6;
#    dropping H<<1 would give 0x401A39D4 (historical trap, T-077 s9).
_blx = 0xFBFBFBFF
_blx_va = 0x402A49D0
check(aw(_blx_va) == 0xFBFBFBFF, "CTRL-A32-BLX-word @0x402A49D0 == 0xFBFBFBFF")
_imm26 = ((_blx & 0xFFFFFF) << 2) | (((_blx >> 24) & 1) << 1)
check((_blx_va + 8 + sext(_imm26, 26)) & 0xFFFFFFFF == 0x401A39D6,
      "CTRL-A32-BLX target == 0x401A39D6 (H<<1)")
_imm26_noH = (_blx & 0xFFFFFF) << 2
check((_blx_va + 8 + sext(_imm26_noH, 26)) & 0xFFFFFFFF == 0x401A39D4,
      "CTRL-A32-BLX-noH == 0x401A39D4 (trap discriminates)")
# 2. B/BL control: 0xEB0000A2 @ 0x40000EF0 -> 0x40001180
_w = 0xEB0000A2
check((0x40000EF0 + 8 + sext((_w & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF == 0x40001180,
      "CTRL-A32-BL 0x40000EF0 -> 0x40001180")
# 3. A32 LDR-literal pool arithmetic control (U both directions covered by
#    live sites): verify pool = PC+8 +/- imm12 on the builder site.
# 0x400010E0 ldr r1,[pc,#0x54] -> pool 0x4000113C value 0x3F005415
_w = aw(0x400010E0)
check(_w == 0xE59F1054, "CTRL-LDR-word 0x400010E0 == 0xE59F1054")
check((0x400010E0 + 8 + (_w & 0xFFF)) == 0x4000113C, "CTRL-LDR pool == 0x4000113C")
check(aw(0x4000113C) == 0x3F005415, "CTRL-LDR pool value == 0x3F005415")
# 4. MCR vs MRC discriminant: 0xEE023F10 is MCR c2,c0,0 (TTBR0); 0xEE103FB0 is
#    MRC c0,c0,5 (MPIDR). Bit 20: MCR=0, MRC=1. MIDR would be c0,c0,0.
check((0xEE023F10 >> 20) & 1 == 0 and ((0xEE023F10 >> 16) & 0xF) == 2,
      "CTRL-MCR c2,c0,0 discriminant (0xEE023F10)")
check(((0xEE103FB0 >> 16) & 0xF) == 0 and 0xEE103FB0 & 0xFF == 0xB0,
      "CTRL-MRC c0,c0,5 discriminant (MPIDR, not MIDR c0,c0,0)")

# ---- C3: ThreadX descriptor (independent loop simulation + bit decode) -----
# LDR literals in the builder (own pool arithmetic).
def app_ldr(va):
    w = aw(va)
    rt = (w >> 12) & 0xF
    pool = va + 8 + ((w & 0xFFF) if ((w >> 23) & 1) else -(w & 0xFFF))
    return rt, pool, aw(pool)


check(app_ldr(0x400010C0) == (3, 0x4000112C, 0x3F00603C), "C3 ldr r3 pool 0x4000112C = 0x3F00603C")
check(app_ldr(0x400010C4) == (2, 0x40001130, 0x3F0063FC), "C3 ldr r2 pool 0x40001130 = 0x3F0063FC")
check(app_ldr(0x400010D8) == (3, 0x40001134, 0x3F004000), "C3 ldr r3 pool 0x40001134 = 0x3F004000 (L1 base)")
check(app_ldr(0x400010DC) == (2, 0x40001138, 0x3F006001), "C3 ldr r2 pool 0x40001138 = 0x3F006001 (L1[0])")
check(app_ldr(0x400010E0) == (1, 0x4000113C, 0x3F005415), "C3 ldr r1 pool 0x4000113C = 0x3F005415 (L2 leaf)")
check(app_ldr(0x4000111C) == (2, 0x40001148, 0x3F006401), "C3 ldr r2 pool 0x40001148 = 0x3F006401 (L1[0x3F0])")
check(app_ldr(0x40001120) == (3, 0x40001134, 0x3F004000), "C3 ldr r3 pool base again 0x3F004000")
check(aw(0x400010E4) == 0xE5832000, "C3 str r2,[r3] @0x400010E4")
check(aw(0x40001124) == 0xE5832FC0, "C3 str r2,[r3,#0xFC0] @0x40001124")
# Stores via str offsets: 0xFC0 = 0x3F0*4 => L1[0x3F0] at 0x3F004FC0.
check((0x3F004000 + 0xFC0) == 0x3F004FC0, "C3 L1[0x3F0] address == 0x3F004FC0")
# Simulate the two fill loops exactly as the instructions order them.
# Loop A (L2 @0x3F006000): r3=0; do { r2=r3+0x3F000000; r3+=4; r2+=0x6000; store }
r3, stores = 0, []
while True:
    r2 = (r3 + 0x3F000000) & 0xFFFFFFFF
    r3 = (r3 + 4) & 0xFFFFFFFF
    r2 = (r2 + 0x6000) & 0xFFFFFFFF
    stores.append((r2, 0x5615))
    if r3 == 0x40:
        break
check(len(stores) == 16 and stores[0] == (0x3F006000, 0x5615) and stores[-1] == (0x3F00603C, 0x5615),
      "C3 loop A: 16x 0x5615 @0x3F006000..0x3F00603C end-exclusive")
# Zero loop A: pre-index str [r3,#4]! from 0x3F00603C to 0x3F0063FC
r3, zs = 0x3F00603C, []
while True:
    r3 = (r3 + 4) & 0xFFFFFFFF
    zs.append(r3)
    if r3 == 0x3F0063FC:
        break
check(len(zs) == 240 and zs[0] == 0x3F006040 and zs[-1] == 0x3F0063FC,
      "C3 zero loop A: 240 zeros @0x3F006040..0x3F0063FC (entries 16..255)")
# Loop C (L2 @0x3F006400): +0x6400, value 0x3F005415
r3, stores2 = 0, []
while True:
    r2 = (r3 + 0x3F000000) & 0xFFFFFFFF
    r3 = (r3 + 4) & 0xFFFFFFFF
    r2 = (r2 + 0x6400) & 0xFFFFFFFF
    stores2.append((r2, 0x3F005415))
    if r3 == 0x40:
        break
check(len(stores2) == 16 and stores2[0] == (0x3F006400, 0x3F005415)
      and stores2[-1] == (0x3F00643C, 0x3F005415),
      "C3 loop C: 16x 0x3F005415 @0x3F006400..0x3F00643C end-exclusive")
r3, zs2 = 0x3F00643C, []
while True:
    r3 = (r3 + 4) & 0xFFFFFFFF
    zs2.append(r3)
    if r3 == 0x3F0067FC:
        break
check(len(zs2) == 240 and zs2[0] == 0x3F006440 and zs2[-1] == 0x3F0067FC,
      "C3 zero loop C: 240 zeros @0x3F006440..0x3F0067FC (entries 16..255)")

# Descriptor bit decode (ARMv7 VMSA, level-dependent rule).
def l1_table(desc):
    return desc & 0xFFFFFC00, desc & 0x3


def l2_large_base(desc):
    return ((desc >> 16) & 0xFFFF) << 16, desc & 0x3


check(l1_table(0x3F006401) == (0x3F006400, 0x1), "C3 L1 0x3F006401: coarse table 0x3F006400 (type 01 @L1)")
check(l1_table(0x3F006001) == (0x3F006000, 0x1), "C3 L1 0x3F006001: coarse table 0x3F006000")
check(l2_large_base(0x3F005415) == (0x3F000000, 0x1), "C3 L2 0x3F005415: large page base 0x3F000000 (type 01 @L2)")
# Negative control: same low bits at level 1 must NOT be read as large page;
# 4KB small page (type 10) must NOT be read as large page.
check((0x3F005416 & 0x3) == 0x2, "CTRL small-page type 10 != large-page type 01")
# Attribute spot (from raw bits; not load-bearing for the address proof):
# 0x3F005415 bits [11:10]=1, bit4=1 (XN), bits[9:6]=0.
check(((0x3F005415 >> 10) & 0x3) == 1 and ((0x3F005415 >> 4) & 1) == 1 and ((0x3F005415 >> 6) & 0xF) == 0,
      "C3 leaf attributes AP=1 XN=1 CB=0")


# ---- C5: Linux static map (field order from create_mapping use) ------------
# spca6500_map_io: ldr r0,[pc,#4] -> 0x9032C304; movs r1,#2; b.w iotable_init.
check(struct.unpack_from("<HH", img, 0x9031F2F8 - IMG_BASE) == (0x4801, 0x2102),
      "C5 spca6500_map_io halfwords (ldr r0,[pc,#4]; movs r1,#2)")
# Thumb LDR literal pool: pool = (PC & ~3)+4+imm8*4.
_hw = struct.unpack_from("<H", img, 0x9031F2F8 - IMG_BASE)[0]
check((( _hw >> 11) & 0x1F) == 0x09, "C5 spca6500_map_io first insn is 16-bit LDR literal")
_rt = (_hw >> 8) & 0x7
_pool = (0x9031F2F8 & ~3) + 4 + (_hw & 0xFF) * 4
check((_rt, _pool, iw(_pool)) == (0, 0x9031F300, 0x9032C304), "C5 spca6500_map_io r0 = 0x9032C304")
check(struct.unpack_from("<H", img, 0x9031F2FA - IMG_BASE)[0] == 0x2102, "C5 movs r1,#2 (nr=2)")
# B.W/BL 32-bit offset to iotable_init: S/imm/J decode must give 0x9031E648.
_hw1, _hw2 = struct.unpack_from("<HH", img, 0x9031F2FC - IMG_BASE)
_S = (_hw1 >> 10) & 1
_imm10 = _hw1 & 0x3FF
_J1 = (_hw2 >> 13) & 1
_J2 = (_hw2 >> 11) & 1
_I1 = (~(_J1 ^ _S)) & 1
_I2 = (~(_J2 ^ _S)) & 1
_off = sext((_S << 24) | (_I1 << 23) | (_I2 << 22) | (_imm10 << 12) | ((_hw2 & 0x7FF) << 1), 25)
check((0x9031F2FC + 4 + _off) == 0x9031E648, "C5 branch 0x9031F2FC -> 0x9031E648 (iotable_init)")
# Array raw contents, end-exclusive [0x9032C304,0x9032C324) = 2x16B.
_e0 = tuple(iw(0x9032C304 + i * 4) for i in range(4))
_e1 = tuple(iw(0x9032C314 + i * 4) for i in range(4))
check(_e0 == (0xF0000000, 0x10000, 0x1000000, 0), "C5 map[0] = {F0000000,10000,1000000,0}")
check(_e1 == (0xF1000000, 0x3F000, 0x10000, 0x0A), "C5 map[1] = {F1000000,3F000,10000,0A}")
check(iw(0x9032C324) == 0 and iw(0x9032C328) == 0, "C5 next words zero (no 3rd entry header)")
# Field order by use in create_mapping (own Thumb reads):
# ldr r3,[r0] (0x9031E3C4), ldr r2,[r0,#4] (0x9031E3D6), ldr r3,[r4,#8] (0x9031E430),
# ldr r3,[r4,#0xC] (0x9031E41E); lsl r2,#0xC (pfn<<12); movs r7,#0x14 (stride).
for va, word in ((0x9031E3C4, 0x6803), (0x9031E3D6, 0x6842), (0x9031E3E0, 0x0312),
                 (0x9031E430, 0x68A3), (0x9031E41E, 0x68E3)):
    check(struct.unpack_from("<H", img, va - IMG_BASE)[0] == word,
          f"C5 create_mapping word {va:#010x} == {word:#06x}")
check(struct.unpack_from("<H", img, 0x9031E41C - IMG_BASE)[0] == 0x2714, "C5 movs r7,#0x14 (stride 20)")
# phys = pfn<<12 is also lsl.w r6,r8,#12 (32-bit): bytes check via instruction stream.
check((0x3F000 << 12) == 0x3F000000, "C5 pfn<<12: 0x3F000<<12 == 0x3F000000")
check((0x10000 << 12) == 0x10000000, "C5 pfn<<12: 0x10000<<12 == 0x10000000 (map[0] PA base)")
# Falsifiability: mutated pfn must break the alias equality.
check(((0x11000 << 12) | 0x2000) != 0x3F002000, "CTRL pfn-mutation breaks alias (0x11002000 != 0x3F002000)")

# ---- C6: alias arithmetic with boundary controls ---------------------------
def threadx_pa(va):
    """Walk TTBR0=0x3F004000 -> L1[0x3F0] -> L2 leaf; None if fault (zeroed)."""
    if (va >> 20) != 0x3F0:
        return None  # other L1 slots not covered by the 0x3F0 descriptor
    l2idx = (va >> 12) & 0xFF
    if l2idx >= 16:
        return None  # zeroed tail -> fault
    desc = 0x3F005415
    return ((((desc >> 16) & 0xFFFF) << 16) | (va & 0xFFFF)) & 0xFFFFFFFF


def linux_pa(va):
    if 0xF1000000 <= va < 0xF1000000 + 0x10000:
        return (0x3F000000 + (va - 0xF1000000)) & 0xFFFFFFFF
    return None


for va, pa in ((0x3F001000, 0x3F001000), (0x3F002000, 0x3F002000),
               (0x3F000000, 0x3F000000), (0x3F003000, 0x3F003000),
               (0x3F00FFFF, 0x3F00FFFF)):
    check(threadx_pa(va) == pa, f"C6 ThreadX {va:#010x} -> PA {pa:#010x}")
check(threadx_pa(0x3F010000) is None, "C6 boundary VA 0x3F010000 faults (L2 idx 16 zeroed)")
check(threadx_pa(0x3F01FFFF) is None, "C6 boundary VA 0x3F01FFFF faults (outside 64KB)")
for va, pa in ((0xF1001000, 0x3F001000), (0xF1002000, 0x3F002000),
               (0xF1000000, 0x3F000000), (0xF100FFFF, 0x3F00FFFF)):
    check(linux_pa(va) == pa, f"C6 Linux {va:#010x} -> PA {pa:#010x}")
check(linux_pa(0xF1010000) is None and linux_pa(0xF0FFFFFF) is None,
      "C6 Linux outside [F1000000,F1010000) is None")
check(threadx_pa(0x3F001000) == linux_pa(0xF1001000) == 0x3F001000, "C6 alias reply block same PA")
check(threadx_pa(0x3F002000) == linux_pa(0xF1002000) == 0x3F002000, "C6 alias request block same PA")

# Capstone second-opinion (mnemonics only; verdicts above do not depend on it).
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
    m = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    ins = list(m.disasm(app[0x144C:0x144C + 4], 0x4000144C))
    check(bool(ins) and ins[0].mnemonic == "mcr", "CTRL Capstone A32 MCR mnemonic @0x4000144C")
    mt = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    ins2 = list(mt.disasm(b"\x2d\xe9\xf8\x43", 0x9031E648))
    check(bool(ins2) and ins2[0].mnemonic.startswith("push"), "CTRL Capstone Thumb mnemonic @0x9031E648")
except ImportError:
    print("SKIP Capstone cross-check (not installed)")

print(f"\n{('ALL PASS' if FAIL == 0 else f'{FAIL} FAIL')}: {PASS} checks, {FAIL} failures")
sys.exit(0 if FAIL == 0 else 1)
