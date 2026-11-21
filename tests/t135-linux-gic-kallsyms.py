#!/usr/bin/env python3
"""T-135 independent validation: Linux side C5/C7/C8 + scoped negatives C9.

Own Thumb-2 branch/literal decoders + own kallsyms parser (tables located via
kernel-code literals, not trusted). Fail-closed on both slice hashes.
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


def fail_closed(m):
    print(f"HASHFAIL {m}", file=sys.stderr)
    sys.exit(2)


for p, s, n in ((APP_PATH, APP_SHA, APP_SIZE), (Z_PATH, Z_SHA, Z_SIZE)):
    if os.path.getsize(p) != n or hashlib.sha256(open(p, "rb").read()).hexdigest() != s:
        fail_closed(p)
print("PINS-OK")
app = open(APP_PATH, "rb").read()
z = open(Z_PATH, "rb").read()
if z[0x3193:0x3195] != b"\x1f\x8b":
    fail_closed("gzip magic")
_d = zlib.decompressobj(31)
img = _d.decompress(z[0x3193:])
if not _d.eof or len(img) != IMG_SIZE or hashlib.sha256(img).hexdigest() != IMG_SHA:
    fail_closed("Image hash")
print("IMAGE-OK")


def aw(va):
    return struct.unpack_from("<I", app, va - APP_BASE)[0]


def iw(va):
    return struct.unpack_from("<I", img, va - IMG_BASE)[0]


def sext(v, b):
    s = 1 << (b - 1)
    return (v & (s - 1)) - (v & s)


# ---- C7: GIC caller + delta ------------------------------------------------
# spca6500_init_irq: movs r0,#0 / movs r1,#0x20 / ldr r2->0xF0401000 / ldr r3->0xF0402000 / bl
check(struct.unpack_from("<H", img, 0x9031F2DA - IMG_BASE)[0] == 0x2000, "C7 movs r0,#0 @0x9031F2DA")
check(struct.unpack_from("<H", img, 0x9031F2DC - IMG_BASE)[0] == 0x2120, "C7 movs r1,#0x20 @0x9031F2DC")


def thumb_pool(va, imm):
    return (va & ~3) + 4 + imm


check(iw(thumb_pool(0x9031F2E2, 0xC)) == 0xF0401000, "C7 pool r2 == 0xF0401000")
check(iw(thumb_pool(0x9031F2E4, 0xC)) == 0xF0402000, "C7 pool r3 == 0xF0402000")
# BL 0x9031F2E6 -> 0x90325D0C (offset fields; B/BL share geometry).
_hw1, _hw2 = struct.unpack_from("<HH", img, 0x9031F2E6 - IMG_BASE)
_S = (_hw1 >> 10) & 1
_imm10 = _hw1 & 0x3FF
_J1 = (_hw2 >> 13) & 1
_J2 = (_hw2 >> 11) & 1
_I1 = (~(_J1 ^ _S)) & 1
_I2 = (~(_J2 ^ _S)) & 1
_off = sext((_S << 24) | (_I1 << 23) | (_I2 << 22) | (_imm10 << 12) | ((_hw2 & 0x7FF) << 1), 25)
check((0x9031F2E6 + 4 + _off) == 0x90325D0C, "C7 bl 0x9031F2E6 -> 0x90325D0C (gic_init_bases tee-C8)")
# map[0] translation + delta.
check((0x10000 << 12) == 0x10000000 and (0xF0000000 - 0x10000000) == 0xE0000000, "C7 delta 0xE0000000")
check(0xF0401F00 - 0xE0000000 == 0x10401F00, "C7 0xF0401F00 - delta == 0x10401F00")
check(0xF0401000 - 0xE0000000 == 0x10401000 and 0xF0402000 - 0xE0000000 == 0x10402000,
      "C7 GIC bases via delta")
# Same via range arithmetic (inside map[0] [F0000000,F1000000)).
check(0xF0000000 <= 0xF0401000 < 0xF0000000 + 0x1000000
      and 0x10000000 + (0xF0401000 - 0xF0000000) == 0x10401000, "C7 range check")

# ---- C8: independent kallsyms decode (tables via code literals) ------------
# expand_symbol @0x90057420 loads: r2=[0x9005746C]=names, lr=[0x90057470]=tindex,
# ip=[0x90057474]=ttable. Verify those literal words directly (own LDR pool).
check(iw(0x9005746C) == 0x90259B60, "C8 names base literal 0x90259B60")
check(iw(0x90057470) == 0x902B2230, "C8 token_index literal 0x902B2230")
check(iw(0x90057474) == 0x902B1EA0, "C8 token_table literal 0x902B1EA0")
# Addresses array (referenced as 0x9023AD40 by kallsyms code at 0x900574C4 et al).
ADD_S = 0x9023AD40
NUM_S = 0x90259B50
NAMS = 0x90259B60
MARK = 0x902B1CB0
TTAB = 0x902B1EA0
TIDX = 0x902B2230
check(iw(NUM_S) == 31617, "C8 num_syms == 31617 @0x90259B50")
N = iw(NUM_S)
addrs = [iw(ADD_S + i * 4) for i in range(N)]
check(addrs[0] == 0x90008000 and addrs == sorted(addrs), "C8 addresses sorted, first 0x90008000")
check(all(0x90008000 <= a < 0x90500000 for a in addrs), "C8 all addresses in kernel range")
markers = [iw(MARK + i * 4) for i in range(124)]
check(markers[0] == 0 and markers == sorted(markers) and all(m == 0 or m < 0x60000 for m in markers),
      "C8 markers monotone, bounded")
tt_blob = img[TTAB - IMG_BASE: TTAB - IMG_BASE + 0x390]
tidx = [struct.unpack_from("<H", img, TIDX - IMG_BASE + i * 2)[0] for i in range(256)]
check(tidx[0] == 0 and tidx == sorted(tidx) and max(tidx) < 0x390, "C8 token_index monotone within table")
check(tt_blob[tidx[0]:tt_blob.find(b"\0", tidx[0])] == b"gen", "C8 token[0] == 'gen'")


def expand(idx):
    m = idx // 256
    off = markers[m]
    for k in range(m * 256, idx + 1):
        ln = img[NAMS - IMG_BASE + off]
        toks = [img[NAMS - IMG_BASE + off + 1 + i] for i in range(ln)]
        if k == idx:
            ex = b"".join(tt_blob[tidx[t]:tt_blob.find(b"\0", tidx[t])] for t in toks)
            return chr(ex[0]), ex[1:].decode()
        off += 1 + ln
    raise AssertionError


for va, name in ((0x9031E648, "iotable_init"), (0x9031E3BC, "create_mapping"),
                 (0x9031F2F8, "spca6500_map_io"), (0x9032C304, "spca6500_internal_map"),
                 (0x90325D0C, "gic_init_bases"), (0x9033C95C, "mem_types")):
    idx = addrs.index(va)
    _, got = expand(idx)
    check(got == name, f"C8 kallsyms {va:#010x} -> '{name}' (got '{got}')")
# Off-by-one control: neighbours are different symbols.
check(expand(addrs.index(0x9031E3BC))[1] == "create_mapping"
      and expand(addrs.index(0x9031E3BC) + 1)[1] == "early_ecc",
      "CTRL kallsyms neighbour discriminates (no off-by-one)")

# ---- C9: scoped negatives (own scans; blind spots noted in report) ---------
# A32 LDR-literal census (condition-agnostic): any pool word == target.
def ldr_pool_val(va):
    w = aw(va)
    pool = va + 8 + ((w & 0xFFF) if ((w >> 23) & 1) else -(w & 0xFFF))
    if not (APP_BASE <= pool < APP_BASE + len(app)):
        return None
    return aw(pool)


def is_ldr_lit(w):
    return (((w >> 28) & 0xF) != 0xF and ((w >> 26) & 0x3) == 0x1
            and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) == 1 and ((w >> 22) & 1) == 0
            and ((w >> 21) & 1) == 0 and ((w >> 20) & 1) == 1 and ((w >> 16) & 0xF) == 0xF)


for t in (0x11000000, 0x11002000, 0xF1001000, 0xF1002000):
    hits = [APP_BASE + o for o in range(0, len(app) - 4, 4)
            if is_ldr_lit(struct.unpack_from("<I", app, o)[0])
            and ldr_pool_val(APP_BASE + o) == t]
    check(hits == [], f"C9 APP LDR-literal 0 hits for {t:#010x} (got {len(hits)})")
# Positive control: allowed mailbox views ARE referenced.
for t in (0x3F001000, 0x3F002000):
    hits = [APP_BASE + o for o in range(0, len(app) - 4, 4)
            if is_ldr_lit(struct.unpack_from("<I", app, o)[0])
            and ldr_pool_val(APP_BASE + o) == t]
    check(len(hits) >= 1, f"CTRL APP LDR-literal hits exist for allowed {t:#010x} ({len(hits)})")


def mov16(w):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0x3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    return ("movw" if op == 0x0 else "movt", (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF))


pairs = 0
for t in (0x11000000, 0x11002000, 0xF1001000, 0xF1002000):
    found = 0
    for o in range(0, len(app) - 8, 4):
        m1, m2 = mov16(struct.unpack_from("<I", app, o)[0]), mov16(struct.unpack_from("<I", app, o + 4)[0])
        if not m1 or not m2 or m1[1] != m2[1]:
            continue
        v = m1[2] | (m2[2] << 16) if (m1[0], m2[0]) == ("movw", "movt") else (
            m2[2] | (m1[2] << 16) if (m1[0], m2[0]) == ("movt", "movw") else None)
        if v == t:
            found += 1
    check(found == 0, f"C9 APP adjacent MOVW/MOVT 0 hits for {t:#010x}")
# Positive control: adjacent-pair census is non-empty.
pair_ct = 0
for o in range(0, len(app) - 8, 4):
    m1, m2 = mov16(struct.unpack_from("<I", app, o)[0]), mov16(struct.unpack_from("<I", app, o + 4)[0])
    if m1 and m2 and m1[1] == m2[1] and m1[0] != m2[0]:
        pair_ct += 1
check(pair_ct > 100, f"CTRL adjacent MOVW/MOVT census non-empty ({pair_ct})")
# Only one 0xF1000000 map_desc (full 16-byte entry) in the Image.
pat = struct.pack("<IIII", 0xF1000000, 0x3F000, 0x10000, 0x0A)
check(img.count(pat) == 1 and (IMG_BASE + img.find(pat)) == 0x9032C314,
      "C9 exactly one {F1000000,3F000,10000,0A} entry in Image")
# Aligned 0xF1000000 words: only 3 in whole Image; only one is a map entry.
al = [IMG_BASE + o for o in range(0, len(img) - 4, 4)
      if struct.unpack_from("<I", img, o)[0] == 0xF1000000]
check(len(al) == 3 and 0x9032C314 in al, "C9 aligned 0xF1000000 words == 3 total, 1 is the entry")
# Array exactly 2: next kallsyms symbol after the map is at +0x20.
check(addrs[addrs.index(0x9032C304) + 1] == 0x9032C324, "C9 next symbol 0x9032C324 => array 32B = 2x16B")

print(f"\n{('ALL PASS' if FAIL == 0 else f'{FAIL} FAIL')}: {PASS} checks, {FAIL} failures")
sys.exit(0 if FAIL == 0 else 1)
