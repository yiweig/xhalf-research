#!/usr/bin/env python3
"""T-170 independent validation of T-165 (APP strap-dispatch negative).

Own decoders (raw-word masks, no investigator script reuse). Fail-closed on
slice hashes. Prints PASS/FAIL per check; exit 0 iff all pass, 1 on any FAIL,
2 on hash/environment failure.
"""
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
UPD = os.path.join(ROOT, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
VA_BASE = 0x40000000
READERS = [0x40003AF0, 0x40042A3C, 0x400466F0, 0x4006C0CC, 0x4006FDC0, 0x40070AA0, 0x40073FA4]

fails = []
def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + str(detail)) if detail else ""))
    if not cond:
        fails.append(name)

def load(path, sha):
    with open(path, "rb") as fh:
        blob = fh.read()
    if hashlib.sha256(blob).hexdigest() != sha:
        print("hash mismatch: " + path)
        sys.exit(2)
    return blob, [t[0] for t in struct.iter_unpack("<I", blob)]

try:
    blob, W = load(APP, APP_SHA)
    ublob, UW = load(UPD, UPD_SHA)
except FileNotFoundError as exc:
    print("missing slice:", exc)
    sys.exit(2)

def va(i):
    return VA_BASE + i * 4

def sext(v, b):
    return v - (1 << b) if v & (1 << (b - 1)) else v

def rot_imm(w):
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return (((imm8 >> rot) | ((imm8 << ((32 - rot) & 31)) & 0xFFFFFFFF)) & 0xFFFFFFFF) if rot else imm8

def mov_mat_rd(w):
    """Rd if w is MOV Rd,#0x10000000 (any cond, S=0), else None."""
    if (w & 0x0FF00000) != 0x03A00000:
        return None
    if ((w >> 16) & 0xF) != 0:
        return None
    return (w >> 12) & 0xF if rot_imm(w) == 0x10000000 else None

def is_ldrh_imm(w, off):
    return ((w >> 28) & 0xF) != 0xF and (w & 0x0FF000F0) == 0x01D000B0 and ((((w >> 8) & 0xF) << 4) | (w & 0xF)) == off

def is_strh_imm(w, off):
    return ((w >> 28) & 0xF) != 0xF and (w & 0x0FF000F0) == 0x01C000B0 and ((((w >> 8) & 0xF) << 4) | (w & 0xF)) == off

def and_imm(w):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 25) & 7) != 1 or ((w >> 21) & 0xF) != 0:
        return None
    return ((w >> 16) & 0xF, (w >> 12) & 0xF, rot_imm(w))

# ---------- C2 census ----------
# Form A: every imm-offset single/extra transfer with eff==0x58, backward
# provenance to MOV #0x10000000 within 16 words, no intervening write to Rn.
def writes_rn(w, rn):
    if ((w >> 28) & 0xF) == 0xF:
        return False
    if ((w >> 26) & 3) == 0 and ((w >> 25) & 7) != 0:
        if ((w >> 21) & 0xF) not in (8, 9, 10, 11) and ((w >> 12) & 0xF) == rn:
            return True
    if ((w >> 26) & 3) == 0 and ((w >> 25) & 7) == 0:
        if ((w >> 20) & 1) == 1 and ((w >> 12) & 0xF) == rn:
            return True
    if ((w >> 26) & 3) == 1 and ((w >> 20) & 1) == 1 and ((w >> 12) & 0xF) == rn:
        return True
    if ((w >> 24) & 0xF) == 3 and ((w >> 12) & 0xF) == rn:
        return True
    return False

lexical, proven = [], []
for i, w in enumerate(W):
    if ((w >> 28) & 0xF) == 0xF:
        continue
    eff = None
    if ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0:
        imm = w & 0xFFF
        eff = imm if ((w >> 23) & 1) else -imm
    elif ((w >> 25) & 7) == 0 and ((w >> 7) & 1) and ((w >> 4) & 1) and ((w >> 22) & 1):
        imm = (((w >> 8) & 0xF) << 4) | (w & 0xF)
        eff = imm if ((w >> 23) & 1) else -imm
    if eff != 0x58:
        continue
    lexical.append(va(i))
    rn = (w >> 16) & 0xF
    for back in range(1, 17):
        if i - back < 0:
            break
        w2 = W[i - back]
        if mov_mat_rd(w2) == rn:
            proven.append(va(i))
            break
        if writes_rn(w2, rn):
            break

check("C2 lexical eff==0x58 transfers (any base)", len(lexical) == 4623, len(lexical))
check("C2 provenanced == claimed seven", sorted(proven) == sorted(READERS), [hex(x) for x in proven])
for r in READERS:
    w = W[(r - VA_BASE) // 4]
    check("C2 reader word %s is ldrh" % hex(r), is_ldrh_imm(w, 0x58) and (w >> 20) & 1 == 1, hex(w))
    check("C2 reader predecessor is mov-mat %s" % hex(r), mov_mat_rd(W[(r - VA_BASE) // 4 - 1]) is not None, "")

ldrh_all = [va(i) for i, w in enumerate(W) if is_ldrh_imm(w, 0x58)]
strh_all = [va(i) for i, w in enumerate(W) if is_strh_imm(w, 0x58)]
check("C2 control: exact LDRH #0x58 encoding census", len(ldrh_all) == 51, len(ldrh_all))
check("C2 control: exact STRH #0x58 encoding census", len(strh_all) == 41, len(strh_all))
check("C2 no STRH has mov-mat provenance",
      not any(mov_mat_rd(W[(v - VA_BASE) // 4 - 1]) is not None for v in strh_all), "")

# Literal / MOVW-MOVT / LDM-STM / reg-offset forms
lit_total = lit58 = lit00 = 0
for i, w in enumerate(W):
    v = va(i)
    if ((w >> 28) & 0xF) != 0xF and ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) \
            and not ((w >> 22) & 1) and not ((w >> 21) & 1) and ((w >> 20) & 1) and ((w >> 16) & 0xF) == 0xF:
        lit_total += 1
        imm = w & 0xFFF
        pool = v + 8 + (imm if ((w >> 23) & 1) else -imm)
        off = pool - VA_BASE
        if 0 <= off < len(blob) - 4:
            val = struct.unpack_from("<I", blob, off)[0]
            lit58 += val == 0x10000058
            lit00 += val == 0x10000000
check("C2 literal form: pool==0x10000058", lit58 == 0, lit58)
check("C2 literal form: pool==0x10000000", lit00 == 0, lit00)
check("C2 control: LDR-literal census size", lit_total == 184945, lit_total)

def mov16(w):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 3:
        return None
    op = (w >> 20) & 0xF
    return ("movw" if op == 0 else "movt", (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF)) if op in (0, 4) else None

pairs = 0
for i in range(len(W) - 1):
    a, b = mov16(W[i]), mov16(W[i + 1])
    if a and b and a[1] == b[1] and a[0] != b[0]:
        val = (a[2] | (b[2] << 16)) if a[0] == "movw" else (b[2] | (a[2] << 16))
        pairs += val in (0x10000058, 0x10000000)
check("C2 MOVW/MOVT adjacent pairs for strap addrs", pairs == 0, pairs)

ldm = reg = 0
for i, w in enumerate(W):
    rd = mov_mat_rd(w)
    if rd is None:
        continue
    for d in (1, 2, 3):
        if i + d >= len(W):
            continue
        w2 = W[i + d]
        if ((w2 >> 28) & 0xF) == 0xF:
            continue
        if ((w2 >> 25) & 7) == 4 and ((w2 >> 16) & 0xF) == rd:
            ldm += 1
        if ((w2 >> 26) & 3) == 1 and ((w2 >> 25) & 1) == 1 and ((w2 >> 16) & 0xF) == rd:
            reg += 1
check("C2 LDM/STM with mat Rn within 3", ldm == 0, ldm)
check("C2 reg-offset transfers with mat Rn within 3", reg == 0, reg)

# Control: MOV-mat census + AND #0xE0 lexical (decoder sensitivity)
check("C2 control: MOV #0x10000000 census", sum(1 for w in W if mov_mat_rd(w) is not None) == 658, "")
check("C2 control: AND-imm #0xE0 lexical", sum(1 for w in W if (a := and_imm(w)) and a[2] == 0xE0) == 28, "")

# Capstone cross-check on the seven (independent decoder)
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    ok = all(next(md.disasm(blob[r - VA_BASE:r - VA_BASE + 4], r)).mnemonic == "ldrh" for r in READERS)
    check("C2 Capstone cross-check (7x ldrh)", ok, "")
except ImportError:
    check("C2 Capstone cross-check (7x ldrh)", False, "capstone missing")

# ---------- C3 field decode + triple ----------
expect_mask = {0x40003AF0: 0x3, 0x40042A3C: 0x3, 0x400466F0: 0x8, 0x40070AA0: 0x8,
               0x4006FDC0: 0x60, 0x40073FA4: 0x4}
for r, mask in expect_mask.items():
    # find first AND-imm on Rt within 3 insns after the reader
    w = W[(r - VA_BASE) // 4]
    rt = (w >> 12) & 0xF
    got = None
    for k in (1, 2, 3):
        a = and_imm(W[(r - VA_BASE) // 4 + k])
        if a and a[0] == rt and a[1] == rt:
            got = a[2]
            break
    check("C3 mask after %s" % hex(r), got == mask, hex(got) if got is not None else None)
w = W[(0x4006C0CC - VA_BASE) // 4]
check("C3 whole-halfword ==2 at 0x4006C0CC", W[(0x4006C0CC - VA_BASE) // 4 + 2] & 0x0FF00000 == 0x03500000
      and (W[(0x4006C0CC - VA_BASE) // 4 + 2] & 0xFFF) == 2, "")

def triples(words):
    n = 0
    for i in range(len(words) - 2):
        rd = mov_mat_rd(words[i])
        if rd is None or not is_ldrh_imm(words[i + 1], 0x58):
            continue
        w2 = words[i + 1]
        if ((w2 >> 16) & 0xF) != rd:
            continue
        rt = (w2 >> 12) & 0xF
        a = and_imm(words[i + 2])
        if a and a[0] == rt and a[1] == rt and a[2] == 0xE0:
            n += 1
    return n

check("C3 UPD-shaped triple in APP == 0", triples(W) == 0, triples(W))
check("C3 control: UPD-shaped triple in UPD == 1", triples(UW) == 1, triples(UW))

# ---------- C7 mount path ----------
def bl_tgt(v):
    w = W[(v - VA_BASE) // 4]
    assert ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 5 and ((w >> 24) & 1)
    return (v + 8 + (sext(w & 0xFFFFFF, 24) << 2)) & 0xFFFFFFFF

check("C7 mountDevice(1) call", bl_tgt(0x400BD5D0) == 0x400C84BC, "")
check("C7 mountVolume(0) call", bl_tgt(0x400BD5F4) == 0x400C8D80, "")
check("C7 mountVolume(7) call", bl_tgt(0x400BD5FC) == 0x400C8D80, "")
for a, b in ((0x400BD5C8, 0x400BD608), (0x400C84BC, 0x400C900C)):
    i0, i1 = (a - VA_BASE) // 4, (b - VA_BASE) // 4
    check("C7 no mov-mat in [%s,%s)" % (hex(a), hex(b)),
          not any(mov_mat_rd(W[i]) is not None for i in range(i0, i1)), "")
    check("C7 no reader in [%s,%s)" % (hex(a), hex(b)),
          not any(va(i) in set(READERS) for i in range(i0, i1)), "")
# direct branch census: no B/BL/BLX in mount windows targets a reader entry
reader_entries = {0x400466EC, 0x4006FDBC, 0x40070A9C, 0x40073F74}
direct = 0
for a, b in ((0x400BD5C8, 0x400BD608), (0x400C84BC, 0x400C900C)):
    for v in range(a, b, 4):
        w = W[(v - VA_BASE) // 4]
        if ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 5:
            if ((v + 8 + (sext(w & 0xFFFFFF, 24) << 2)) & 0xFFFFFFFF) in reader_entries:
                direct += 1
        elif ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 7) == 5:
            imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
            if ((v + 8 + sext(imm26, 26)) & 0xFFFFFFFF) in reader_entries:
                direct += 1
check("C7 no direct branch in mount windows to a reader entry", direct == 0, direct)

# readers do not branch to storage builders within 16 insns
builders = {0x400C84BC, 0x400C8D80, 0x400C7930, 0x400C808C, 0x400C8918, 0x400BD5C8, 0x400BD608, 0x4008B478}
bad = []
for r in READERS:
    for k in range(1, 17):
        v = r + k * 4
        w = W[(v - VA_BASE) // 4]
        if ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 5:
            if ((v + 8 + (sext(w & 0xFFFFFF, 24) << 2)) & 0xFFFFFFFF) in builders:
                bad.append(v)
check("C7/C5 readers branch to no storage builder in next 16", bad == [], bad)

# ---------- C8 dead builder ----------
T = 0x4008B478
branches = lits = 0
for i, w in enumerate(W):
    v = va(i)
    if ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 5:
        branches += ((v + 8 + (sext(w & 0xFFFFFF, 24) << 2)) & 0xFFFFFFFF) == T
    elif ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 7) == 5:
        imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        branches += ((v + 8 + sext(imm26, 26)) & 0xFFFFFFFF) == T
    if ((w >> 28) & 0xF) != 0xF and ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) \
            and not ((w >> 22) & 1) and not ((w >> 21) & 1) and ((w >> 20) & 1) and ((w >> 16) & 0xF) == 0xF:
        imm = w & 0xFFF
        pool = v + 8 + (imm if ((w >> 23) & 1) else -imm)
        off = pool - VA_BASE
        if 0 <= off < len(blob) - 4 and struct.unpack_from("<I", blob, off)[0] == T:
            lits += 1
check("C8 branches to eSD builder == 0", branches == 0, branches)
check("C8 literal refs to eSD builder == 0", lits == 0, lits)
check("C8 raw pointer words == builder", blob.count(struct.pack("<I", T)) == 0, "")
check("C8 IOtrap absent (APP)", b"IOtrap" not in blob, "")
check("C8 control: IOtrap present (UPD)", b"IOtrap %x unknown media" in ublob, "")
floopy_sites = []
for i, w in enumerate(W):
    v = va(i)
    if ((w >> 28) & 0xF) != 0xF and ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) \
            and not ((w >> 22) & 1) and not ((w >> 21) & 1) and ((w >> 20) & 1) and ((w >> 16) & 0xF) == 0xF:
        imm = w & 0xFFF
        pool = v + 8 + (imm if ((w >> 23) & 1) else -imm)
        off = pool - VA_BASE
        if 0 <= off < len(blob) - 4 and struct.unpack_from("<I", blob, off)[0] in (0x40D65456, 0x40D6545F):
            floopy_sites.append(v)
check("C8 FLOOPY literal sites == mountVolume + dead builder only",
      sorted(floopy_sites) == sorted([0x400C8DE0, 0x400C8E00, 0x4008B4A8, 0x4008B4E0]),
      [hex(x) for x in floopy_sites])

print("\n%d FAILURES" % len(fails))
sys.exit(1 if fails else 0)
