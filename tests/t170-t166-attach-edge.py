#!/usr/bin/env python3
"""T-170 independent validation of T-166 (attach -> usbModeSet edge).

Own decoders (raw-word masks, branch-target recomputation, literal census).
Fail-closed on the APP slice hash. Exit 0 iff all checks pass.
"""
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
VA_BASE = 0x40000000

fails = []
def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + str(detail)) if detail else ""))
    if not cond:
        fails.append(name)

try:
    with open(APP, "rb") as fh:
        blob = fh.read()
except FileNotFoundError as exc:
    print("missing slice:", exc)
    sys.exit(2)
if hashlib.sha256(blob).hexdigest() != APP_SHA:
    print("hash mismatch")
    sys.exit(2)
W = [t[0] for t in struct.iter_unpack("<I", blob)]

def va(i):
    return VA_BASE + i * 4

def sext(v, b):
    return v - (1 << b) if v & (1 << (b - 1)) else v

def branch_tgt(v, w):
    if ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 5:
        return (v + 8 + (sext(w & 0xFFFFFF, 24) << 2)) & 0xFFFFFFFF
    if ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 7) == 5:
        imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return (v + 8 + sext(imm26, 26)) & 0xFFFFFFFF
    return None

def rot_imm(w):
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return (((imm8 >> rot) | ((imm8 << ((32 - rot) & 31)) & 0xFFFFFFFF)) & 0xFFFFFFFF) if rot else imm8

def mov_imm_r0(w):
    if (w & 0x0FF00000) != 0x03A00000 or ((w >> 16) & 0xF) != 0 or ((w >> 12) & 0xF) != 0:
        return None
    return rot_imm(w)

branch_callers = {}
for i, w in enumerate(W):
    t = branch_tgt(va(i), w)
    if t is not None:
        branch_callers.setdefault(t, []).append((va(i), bool((w >> 24) & 1)))

def pool_val(site):
    w = W[(site - VA_BASE) // 4]
    imm = w & 0xFFF
    pool = site + 8 + (imm if ((w >> 23) & 1) else -imm)
    return pool, struct.unpack_from("<I", blob, pool - VA_BASE)[0]

# ---------- C5 queue-creation polarity ----------
creates = branch_callers.get(0x40069844, [])
check("C5 create call sites == 21", len(creates) == 21, len(creates))
create_sites = sorted(v for v, link in creates if link)
ids = {}
for v in create_sites:
    idx = (v - VA_BASE) // 4
    got = None
    for back in range(1, 7):
        got = mov_imm_r0(W[idx - back])
        if got is not None:
            break
    ids[v] = got
lit1 = [v for v, x in ids.items() if x == 1]
lit_other = sorted(x for x in ids.values() if x is not None and x != 1)
dynamic = [v for v, x in ids.items() if x is None]
check("C5 only literal id=1 create is 0x400DFE2C", lit1 == [0x400DFE2C], lit1)
check("C5 other literal ids", lit_other == [0xE, 0x18, 0x19, 0x1A, 0x1E, 0x25], lit_other)
check("C5 dynamic-id create sites == 14", len(dynamic) == 14, len(dynamic))
check("C5 initializer callers == [0x4001CE9C]",
      [v for v, _ in branch_callers.get(0x400DFE10, [])] == [0x4001CE9C], "")
check("C5 polarity base pool == 0x40E4AE50", pool_val(0x4001CD58)[1] == 0x40E4AE50, "")
check("C5 gating beq site", branch_tgt(0x4001CDA4, W[(0x4001CDA4 - VA_BASE) // 4]) == 0x4001CDFC, "")
into_block = []
for i, w in enumerate(W):
    t = branch_tgt(va(i), w)
    if t is not None and 0x4001CDFC <= t <= 0x4001CEB4:
        into_block.append(va(i))
check("C5 branches into init block == [0x4001CDA4, 0x4001CE28]",
      sorted(into_block) == [0x4001CDA4, 0x4001CE28], [hex(x) for x in into_block])

# tick: no chain branches except sp5k(0); guard byte; r5=0 dataflow spot check
chain = {0x4006F34C, 0x40402574, 0x40400D50, 0x405E2A44, 0x4006F330}
tick_hits = []
for v in range(0x40407398, 0x404076BC, 4):
    t = branch_tgt(v, W[(v - VA_BASE) // 4])
    if t in chain:
        tick_hits.append(v)
check("C5 tick has no branch to receive/pump/dispatcher/router/post", tick_hits == [], tick_hits)
sp5k_tick = [v for v in range(0x40407398, 0x404076BC, 4)
             if branch_tgt(v, W[(v - VA_BASE) // 4]) == 0x4038D764]
check("C5 tick usbModeSet sites == [0x404074B8]", sp5k_tick == [0x404074B8], sp5k_tick)
check("C5 tick guard byte pool == 0x40E4AE93", pool_val(0x404074A8)[1] == 0x40E4AE93, "")
check("C5 tick r5=0 before site (0x40407478 mov r5,#0)", W[(0x40407478 - VA_BASE) // 4] == 0xE3A05000, "")
check("C5 receive wrapper pins queue 1", W[(0x4006F35C - VA_BASE) // 4] == 0xE3A00001, "")

# ---------- C2 message path ----------
check("C2 candidate callers == [0x404024A4]",
      [v for v, _ in branch_callers.get(0x405E2A44, [])] == [0x404024A4], "")
check("C2 branches into 0x40402498 == [0x40400F28]",
      [v for v, _ in branch_callers.get(0x40402498, [])] == [0x40400F28], "")
check("C2 dispatcher pool == 0xF1000013", pool_val(0x40400F00)[1] == 0xF1000013, "")
check("C2 word0 arithmetic 0xF1000013-7+3 == 0xF100000F", 0xF1000013 - 7 + 3 == 0xF100000F, "")
check("C2 pump passes word1 (ldr r1,[r4,#4])", W[(0x404025EC - VA_BASE) // 4] == 0xE5941004, "")
check("C2 dispatcher saves word1 (mov r5,r1)", W[(0x40400D64 - VA_BASE) // 4] == 0xE1A05001, "")
check("C2 thunk passes sub-id (mov r0,r5)", W[(0x404024A0 - VA_BASE) // 4] == 0xE1A00005, "")
check("C2 0x10E6 beq target", branch_tgt(0x405E2A98, W[(0x405E2A98 - VA_BASE) // 4]) == 0x405E2C74, "")
check("C2 0x10E7 fallthrough b target", branch_tgt(0x405E2B90, W[(0x405E2B90 - VA_BASE) // 4]) == 0x405E2DAC, "")
check("C2 gate base pool == 0x40F12590", pool_val(0x405E2C98)[1] == 0x40F12590, "")
_gw = W[(0x405E2D04 - VA_BASE) // 4]
check("C2 gate cmp r4,#5 present", (_gw & 0x0FF00000) == 0x03500000 and (( _gw >> 16) & 0xF) == 4
      and (_gw & 0xFFF) == 5, hex(_gw))
for site in (0x405E2D94, 0x405E2E3C):
    check("C2 sp5k(1) site %s" % hex(site),
          branch_tgt(site, W[(site - VA_BASE) // 4]) == 0x4038D764
          and W[(site - VA_BASE) // 4 - 1] == 0xE3A00001, "")

# ---------- C3 producers ----------
lit_refs = []
for i, w in enumerate(W):
    v = va(i)
    if ((w >> 28) & 0xF) != 0xF and ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) \
            and not ((w >> 22) & 1) and not ((w >> 21) & 1) and ((w >> 20) & 1) and ((w >> 16) & 0xF) == 0xF:
        imm = w & 0xFFF
        pool = v + 8 + (imm if ((w >> 23) & 1) else -imm)
        off = pool - VA_BASE
        if 0 <= off < len(blob) - 4 and struct.unpack_from("<I", blob, off)[0] == 0xF100000F:
            lit_refs.append((v, (w >> 12) & 0xF))
check("C3 envelope word0 literal sites == 10", sorted(v for v, _ in lit_refs) ==
      [0x405224BC, 0x405226A4, 0x405DF7F8, 0x405E2C58, 0x405E2EBC, 0x405E2F38, 0x405E2F7C,
       0x40613EDC, 0x40614048, 0x40614708], [hex(v) for v, _ in lit_refs])
check("C3 all envelope loads into r0", all(rt == 0 for _, rt in lit_refs), "")
fixed = {0x405224BC: 0x10E7, 0x405226A4: 0x100F, 0x405E2C58: 0x10E0, 0x405E2EBC: 0x10E7,
         0x405E2F38: 0x10E7, 0x405E2F7C: 0x10E7, 0x40613EDC: 0x10E5, 0x40614708: 0x10E0}
for site, exp in fixed.items():
    # movw r1,#id within +-4 insns of the post site (3 sites set r1 after the ldr)
    idx = (site - VA_BASE) // 4
    got = None
    for d in (0, -1, -2, -3, -4, 1, 2, 3):
        w = W[idx + d]
        if ((w >> 24) & 0xF) == 3 and ((w >> 20) & 0xF) == 0 and ((w >> 12) & 0xF) == 1:
            got = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
            break
    check("C3 fixed sub-id at %s" % hex(site), got == exp, hex(got) if got is not None else None)
check("C3 dm post pool == 0xF100000F", pool_val(0x405DF7F8)[1] == 0xF100000F, "")
check("C3 dm post BLs 0x4006F330", branch_tgt(0x405DF800, W[(0x405DF800 - VA_BASE) // 4]) == 0x4006F330, "")
check("C3 dm tail-call B 0x406732EC->0x405DF684",
      branch_tgt(0x406732EC, W[(0x406732EC - VA_BASE) // 4]) == 0x405DF684, "")
reg = struct.unpack_from("<IIII", blob, 0x40E1801C - VA_BASE)
check("C3 registry entry handler == 0x4067322C", reg[2] == 0x4067322C, hex(reg[2]))
recipes = [m for m in (b"dm 0xC2 0x10E6 0x1", b"dm 0xC2 0x10E6 0x2", b"dm 0xC2 0x10E6 0x3",
                       b"dm 0xC2 0x10E6 0x4", b"dm 0xC2 0x10E6 0x5", b"dm 0xC2 0x10E8 0x0",
                       b"dm 0xC2 0x10E9 0x0", b"dm 0xC2 0x10EA 0x0", b"dm 0xC2 0x10EA 0x1")]
check("C3 firmware dm recipes present", all(r in blob for r in recipes), "")

# No P read feeds a poster/consumer
P_SITES = [0x4001D140, 0x4001D154, 0x4002C84C, 0x4005642C, 0x40056520, 0x40056914, 0x40056C54,
           0x40056DBC, 0x40056F20, 0x40122CD8, 0x40123010, 0x40123900, 0x40123D48, 0x40328E14,
           0x40328E24, 0x40329624]
extents = [(0x405DF684, 0x405DF810), (0x405E2A44, 0x405E5A00), (0x40400D50, 0x40402574),
           (0x40402574, 0x40402600), (0x4006F34C, 0x4006F3E0), (0x40522400, 0x40522600),
           (0x40613F8C, 0x40614068)]
check("C3 P sites outside poster/consumer extents",
      not any(a <= p < b for p in P_SITES for a, b in extents), "")
lex = 0
for a, b in extents:
    for v in range(a, b, 4):
        w = W[(v - VA_BASE) // 4]
        if ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 22) & 1) and (w & 0xFFF) == 0x17A:
            lex += 1
check("C3 lexical [Rn,#0x17A] in extents == 0", lex == 0, lex)
check("C3 control: getter word at 0x40056F20", W[(0x40056F20 - VA_BASE) // 4] == 0xE5D3017A, "")

# ---------- C6 second candidate ----------
def mov16(w):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 3:
        return None
    op = (w >> 20) & 0xF
    return ("movw" if op == 0 else "movt", (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF)) if op in (0, 4) else None

for T in (0x405C8918, 0x405C887C, 0x405C87BC):
    lit = raw = pairs = adr = 0
    for i, w in enumerate(W):
        v = va(i)
        t = branch_tgt(v, w)
        if t == T:
            lit += 0  # branches counted separately below
        if ((w >> 28) & 0xF) != 0xF and ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) \
                and not ((w >> 22) & 1) and not ((w >> 21) & 1) and ((w >> 20) & 1) and ((w >> 16) & 0xF) == 0xF:
            imm = w & 0xFFF
            pool = v + 8 + (imm if ((w >> 23) & 1) else -imm)
            off = pool - VA_BASE
            if 0 <= off < len(blob) - 4 and struct.unpack_from("<I", blob, off)[0] == T:
                lit += 1
        if w == T:
            raw += 1
    for i in range(len(W) - 1):
        a, b = mov16(W[i]), mov16(W[i + 1])
        if a and b and a[1] == b[1] and a[0] != b[0]:
            val = (a[2] | (b[2] << 16)) if a[0] == "movw" else (b[2] | (a[2] << 16))
            pairs += val == T
    for i, w in enumerate(W):
        v = va(i)
        if ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 7) == 2 and ((w >> 16) & 0xF) == 0xF and ((w >> 21) & 0xF) in (4, 2):
            imm = rot_imm(w)
            tgt = (v + 8 + imm) & 0xFFFFFFFF if ((w >> 21) & 0xF) == 4 else (v + 8 - imm) & 0xFFFFFFFF
            adr += tgt == T
    check("C6 %s unreferenced (branch/lit/raw/movw/adr)" % hex(T),
          not branch_callers.get(T) and lit == 0 and raw == 0 and pairs == 0 and adr == 0,
          (branch_callers.get(T), lit, raw, pairs, adr))
check("C6 poster word0 pool == 0xFB000001", pool_val(0x405C8878)[1] == 0xFB000001, "")
check("C6 candidate sp5k(1) site", branch_tgt(0x405C89B8, W[(0x405C89B8 - VA_BASE) // 4]) == 0x4038D764
      and W[(0x405C89B8 - VA_BASE) // 4 - 1] == 0xE3A00001, "")

print("\n%d FAILURES" % len(fails))
sys.exit(1 if fails else 0)
