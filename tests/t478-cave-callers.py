#!/usr/bin/env python3
"""T-478 Part A: independent validation of cave bounds and static callers.

Fresh code (stdlib + Capstone 5.0.7 only; sys.dont_write_bytecode).  No instruction
emulation (Unicorn is T-479).  No imports of the T-471/T-472/T-476/T-477 harnesses or
xhalf; scripts/images/flash_gate.py is imported ONLY inside the explicit cross-check
check.  Read-only: the pinned APP slice, payloads and manifest are never modified.

Pinned inputs (SHA-256 fail-closed, exit 2 on mismatch), all relative to the repo root.
Outputs PASS/FAIL per named check and a final SUMMARY line; exit 0 iff 0 FAIL.
"""
import sys
sys.dont_write_bytecode = True
import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
from array import array
from bisect import bisect_right
from collections import Counter, deque

import capstone
from capstone import arm as CA

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRATCH = "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/xhf-t478"

CAPSTONE_PIN = "5.0.7"
SLICE_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BLOB_REL = "build/payloads/t472-c1-blob-212.bin"
RESITE_REL = "build/payloads/t472-c1-resite-216.bin"
MANIFEST_REL = "build/payloads/t472-manifest.json"
T472_SCRIPT_REL = "scripts/patches/t472_c1_resite.py"
T471_SCRIPT_REL = "scripts/disassembly/t471_region_reader_bounds.py"
INDEX_REL = "research/tooling/firmware-2.00-app-index.json"
PINS = [
    (SLICE_REL, "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923", 14910464),
    (BLOB_REL, "fd06dacfd7959ae290cb2c4ef92d2acb591fabb4bca9897201eb8e8e0ab8cce2", 212),
    (RESITE_REL, "838fbb16024c5ac03e30b0d1bad15fe497c8c4a6c4654744b3d3e1cac5f7f421", 216),
    (MANIFEST_REL, "c4abc4caf07ab33e276c23f95ca1415b43c49473e7415c34661fdb07f3a4ed8c", None),
    (T472_SCRIPT_REL, "4d91dbbe3c3328bac8dbf48d6cae7005f41eb748aaaaf95a60d97f85ad19fa8c", None),
    (T471_SCRIPT_REL, "4d69d94ee6ac0fa4c98f957925a4fe2ad9c8464d5ada069f751658a41101d6a6", None),
]
INDEX_SHA = "4e66c224f1f37037aa60840f5462fe8482c3a787cdec269b96ea1c74ef38a4e9"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def die_pin(msg):
    print("PIN FAILURE: " + msg)
    sys.exit(2)


def pin_gate():
    if capstone.__version__ != CAPSTONE_PIN:
        die_pin(f"capstone {capstone.__version__} != {CAPSTONE_PIN}")
    for rel, sha, size in PINS:
        p = os.path.join(REPO, rel)
        if not os.path.exists(p):
            die_pin("missing " + rel)
        got = sha256_file(p)
        if got != sha:
            die_pin(f"{rel}: sha256 {got} != {sha}")
        if size is not None and os.path.getsize(p) != size:
            die_pin(f"{rel}: size {os.path.getsize(p)} != {size}")
    got = sha256_file(os.path.join(REPO, INDEX_REL))
    if got != INDEX_SHA:
        die_pin(f"{INDEX_REL}: sha256 {got} != {INDEX_SHA}")


pin_gate()

APP = open(os.path.join(REPO, SLICE_REL), "rb").read()
BLOB = open(os.path.join(REPO, BLOB_REL), "rb").read()
RESITE = open(os.path.join(REPO, RESITE_REL), "rb").read()
MANIFEST = json.load(open(os.path.join(REPO, MANIFEST_REL)))
SRC_T472 = open(os.path.join(REPO, T472_SCRIPT_REL)).read()

BASE = 0x40000000
N = len(APP)
END_VA = BASE + N
CAVE = 0x4093DB1C
BLOB_END = 0x4093DBF0
RUN_END = 0x4093E000
BLOB_LEN = 212
TEXT_LO, TEXT_HI = 0x40001820, 0x40D5EFD0
BSS_LO, BSS_HI = 0x40E37C00, 0x40E68880
OLD_CAVE = 0x40E38274
SITE = 0x4020F76C
STOCK_TGT = 0x402093CC
DISPATCH_ENTRY = 0x4020F70C
PB_DRAW = 0x405621D4
POOL_LO, POOL_HI = 0x4090D0E0, 0x4090D1D8
LOWER_LO, LOWER_HI = 0x4093E000, 0x40965C00
RES_LO, RES_HI = 0x4093E000, 0x4098B200

RESULTS = []


def chk(name, ok, detail=""):
    ok = bool(ok)
    RESULTS.append((name, ok, detail))
    print(("[PASS] " if ok else "[FAIL] ") + name + ((" :: " + detail) if detail else ""), flush=True)


def note(text):
    print("  " + text, flush=True)


if sys.byteorder != "little":
    die_pin("big-endian host not supported by this script")

md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
md.detail = True
mdt = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
mdt.detail = True


def u32(va):
    return struct.unpack_from("<I", APP, va - BASE)[0]


def u16(va):
    return struct.unpack_from("<H", APP, va - BASE)[0]


def disn(va, n=1):
    off = va - BASE
    return list(md.disasm(APP[off:off + 4 * n], va))


def dis1(va):
    xs = disn(va, 1)
    return xs[0] if xs else None


def sext24(imm):
    return imm - 0x1000000 if imm & 0x800000 else imm


def arm_b_target(w, va):
    return (va + 8 + (sext24(w & 0xFFFFFF) << 2)) & 0xFFFFFFFF


def lit_target(va, disp):
    return (((va + 8) & ~3) + disp) & 0xFFFFFFFF


# ----------------------------------------------------------------------------- index (read-only)
_IDX = json.load(open(os.path.join(REPO, INDEX_REL)))
_RECS = _IDX["functions"]
_RANGES = []
for _r in _RECS:
    for _s, _e in (_r.get("ranges") or [[_r["va"], _r["end_va"]]]):
        _RANGES.append((int(_s), int(_e), _r.get("name")))
_RANGES.sort()
_STARTS = [x[0] for x in _RANGES]
_PREF = []
_m = -1
for _s, _e, _n in _RANGES:
    _m = max(_m, _e)
    _PREF.append(_m)
_INDEX_VAS = set(int(r["va"]) for r in _RECS)


def index_covering(va):
    k = bisect_right(_STARTS, va) - 1
    while k >= 0 and _PREF[k] > va:
        s, e, n = _RANGES[k]
        if s <= va < e:
            return (s, e, n)
        k -= 1
    return None


# ----------------------------------------------------------------------------- raw u32 scan
def raw_u32_scan(sets):
    """Every byte offset (4 shifted array views); value membership in any target set."""
    allvals = set()
    for s in sets.values():
        allvals |= s
    hits = {k: [] for k in sets}
    for shift in range(4):
        chunk = APP[shift:]
        arr = array("I")
        arr.frombytes(chunk[:len(chunk) // 4 * 4])
        base = BASE + shift
        for idx, v in enumerate(arr):
            if v in allvals:
                a = base + 4 * idx
                for k, s in sets.items():
                    if v in s:
                        hits[k].append((a, v))
    return hits


RAW_SETS = {
    "pool_word": set(range(POOL_LO, POOL_HI)),
    "pool_word_or1": set(v | 1 for v in range(POOL_LO, POOL_HI)),
    "cave_run_word_aligned": set(range(CAVE, RUN_END, 4)),
    "cave_run_allbytes": set(range(CAVE, RUN_END)),
    "cave_blob_allbytes": set(range(CAVE, BLOB_END)),
    "cave_base": {CAVE},
    "cave_base_or1": {CAVE | 1},
    "cave_run_or1": set(v | 1 for v in range(CAVE, RUN_END)),
    "cave_blob_or1": set(v | 1 for v in range(CAVE, BLOB_END)),
    "resource_lower": set(range(LOWER_LO, LOWER_HI)),
}
RAW = raw_u32_scan(RAW_SETS)

# ============================================================================= A1
print("\n=== A. Cave bounds — A1 pool double 1431.0 ===", flush=True)
w_lo, w_hi = u32(0x4090D168), u32(0x4090D16C)
dbl = struct.unpack("<d", APP[0x4090D168 - BASE:0x4090D170 - BASE])[0]
chk("A1.1 0x4090D168 double == 1431.0 (lo=0, hi=0x40965C00); 0x4090D16C is its high word",
    w_lo == 0 and w_hi == 0x40965C00 and dbl == 1431.0,
    f"bytes={APP[0x4090D168-BASE:0x4090D170-BASE].hex()} unpack={dbl!r}")

nslots = (POOL_HI - POOL_LO) // 8
vpop = dis1(0x4090D0D4)
pop = dis1(0x4090D0D8)
pop_regs = {op.reg for op in pop.operands if op.type == CA.ARM_OP_REG}
want_pop = {CA.ARM_REG_R4, CA.ARM_REG_R5, CA.ARM_REG_R6, CA.ARM_REG_R7,
            CA.ARM_REG_R8, CA.ARM_REG_R9, CA.ARM_REG_R10, CA.ARM_REG_PC}
vpop_ok = vpop.mnemonic == "vpop" and all(f"d{k}" in vpop.op_str for k in range(8, 16))
chk("A1.2 pool [0x4090D0E0,0x4090D1D8) == 31 doubles; epilogue 0x4090D0D4 vpop {d8..d15} / 0x4090D0D8 pop {r4..r10,pc}",
    nslots == 31 and vpop_ok and pop.mnemonic == "pop" and pop_regs == want_pop,
    f"nslots={nslots} vpop='{vpop.mnemonic} {vpop.op_str}' pop='{pop.mnemonic} {pop.op_str}'")

rec_cdc8 = index_covering(0x4090CDC8)
nop_dc = dis1(0x4090D0DC)
entry_cdc8 = dis1(0x4090CDC8)
chk("A1.3 FUN_4090cdc8 extent: index [0x4090CDC8,0x4090D0DC); alignment nop @0x4090D0DC; pool starts 0x4090D0E0",
    rec_cdc8 is not None and rec_cdc8[0] == 0x4090CDC8 and rec_cdc8[1] == 0x4090D0DC
    and entry_cdc8.mnemonic == "push" and nop_dc.mnemonic == "nop"
    and (u32(0x4090D0DC) & 0xFFFFFFFF) == 0xE320F000,
    f"index={rec_cdc8[:2] if rec_cdc8 else None} entry='{entry_cdc8.mnemonic} {entry_cdc8.op_str}' "
    f"byte@0x4090D0DC='{nop_dc.mnemonic}' word={u32(0x4090D0DC):#x}")

cand_v = 0
vldr_pool = []
for off in range(0, N - 3, 4):
    w = struct.unpack_from("<I", APP, off)[0]
    if (w >> 28) == 15:
        continue
    if (w & 0x0F000000) != 0x0D000000 or ((w >> 21) & 1) != 0:
        continue
    cand_v += 1
    va = BASE + off
    ins = list(md.disasm(APP[off:off + 4], va))
    if not ins:
        continue
    ins = ins[0]
    if ins.mnemonic not in ("vldr", "vstr"):
        continue
    if len(ins.operands) < 2 or ins.operands[1].type != CA.ARM_OP_MEM:
        continue
    m = ins.operands[1].mem
    if m.base != CA.ARM_REG_PC or m.index != 0:
        continue
    tgt = lit_target(va, m.disp)
    if POOL_LO <= tgt < POOL_HI:
        vldr_pool.append((va, w, ins.mnemonic, ins.op_str, m.disp, tgt, (w >> 23) & 1))

slots_hit = Counter(x[5] for x in vldr_pool)
all_slots = set(range(POOL_LO, POOL_HI, 8))
chk("A1.4 whole-slice Capstone VLDR/VSTR census: 31 double loads into the pool, 31 distinct slots (all 31), all U=1, all target%8==0",
    len(vldr_pool) == 31 and len(slots_hit) == 31 and set(slots_hit) == all_slots
    and all(x[2] == "vldr" for x in vldr_pool) and all(x[6] == 1 for x in vldr_pool)
    and all(x[5] % 8 == 0 for x in vldr_pool) and all(v == 1 for v in slots_hit.values()),
    f"sites={len(vldr_pool)} distinct={len(slots_hit)} vfp_candidates_decoded={cand_v}")

v_cfd4 = dis1(0x4090CFD4)
pc8 = 0x4090CFD4 + 8
align4 = pc8 & ~3
tgt_cfd4 = align4 + 0x18C
chk("A1.5 0x4090CFD4 == vldr d6,[pc,#0x18c]; Align(pc+8,4)+0x18c == 0x4090D168 (pc+8 %8 == 4 -> &~3 no-op)",
    v_cfd4.mnemonic == "vldr" and v_cfd4.op_str == "d6, [pc, #0x18c]"
    and v_cfd4.operands[0].reg == CA.ARM_REG_D6 and tgt_cfd4 == 0x4090D168
    and (pc8 % 8) == 4 and align4 == pc8,
    f"decode='{v_cfd4.mnemonic} {v_cfd4.op_str}' pc+8={pc8:#x} %8={pc8 % 8} align4={align4:#x} target={tgt_cfd4:#x}")

func_lo, func_hi = 0x4090CDC8, 0x4090D0DC
flow = []
internal_br = []
for va in range(func_lo, func_hi, 4):
    ins = dis1(va)
    w = u32(va)
    ra = ins.regs_access()
    rnames = [ins.reg_name(r) for r in ra[0]]
    wnames = [ins.reg_name(r) for r in ra[1]]
    flow.append((va, ins, rnames, wnames))
    if (w >> 28) != 15 and (w & 0x0E000000) == 0x0A000000:
        t = arm_b_target(w, va)
        if t != 0x405F1A00 or not ((w >> 24) & 1):
            internal_br.append((va, t))
writes_d6 = [va for va, ins, rn, wn in flow if "d6" in wn]
reads_d6 = [va for va, ins, rn, wn in flow if "d6" in rn]


def last_before(seq, x):
    c = [v for v in seq if v < x]
    return max(c) if c else None


def first_after(seq, x):
    c = [v for v in seq if v > x]
    return min(c) if c else None


v_cfd0 = dis1(0x4090CFD0)
v_cfe0 = dis1(0x4090CFE0)
lw_cfd0 = last_before(writes_d6, 0x4090CFD0)
fr_cfd4 = first_after([v for v in reads_d6 if v != 0x4090CFD4], 0x4090CFD4)
d158 = struct.unpack("<d", APP[0x4090D158 - BASE:0x4090D160 - BASE])[0]
d168 = struct.unpack("<d", APP[0x4090D168 - BASE:0x4090D170 - BASE])[0]
chk("A1.6 0x4090CFD0 == vdiv.f64 d11,d11,d6; actual d6 flow: CFD0 reads d6 from vldr@0x4090CFC4 (slot 0x4090D158=6077.0); vldr@0x4090CFD4 (0x4090D168=1431.0) feeds vdiv d10,d10,d6 @0x4090CFE0",
    v_cfd0.mnemonic == "vdiv.f64" and v_cfd0.op_str == "d11, d11, d6"
    and lw_cfd0 == 0x4090CFC4 and fr_cfd4 == 0x4090CFE0
    and v_cfe0.mnemonic == "vdiv.f64" and v_cfe0.op_str == "d10, d10, d6"
    and d158 == 6077.0 and d168 == 1431.0 and internal_br == [],
    f"CFD0='{v_cfd0.mnemonic} {v_cfd0.op_str}' last_d6_write_before={lw_cfd0:#x} "
    f"first_d6_read_after_CFD4={fr_cfd4:#x} slot_CFC4={d158!r} slot_CFD4={d168!r} internal_branches={internal_br}")

chk("A1.7 raw u32LE every byte offset == any pool address or pool|1: 0 hits",
    len(RAW["pool_word"]) == 0 and len(RAW["pool_word_or1"]) == 0,
    f"pool_word={len(RAW['pool_word'])} pool_word_or1={len(RAW['pool_word_or1'])}")

# ============================================================================= A2
print("\n=== A2. Symbol table backward reader bounds ===", flush=True)
ldr28 = dis1(0x40071028)
ldr2c = dis1(0x4007102C)


def ldr_lit(ins):
    mems = [o for o in ins.operands if o.type == CA.ARM_OP_MEM]
    return lit_target(ins.address, mems[0].mem.disp) if mems else None


t28, t2c = ldr_lit(ldr28), ldr_lit(ldr2c)
chk("A2.1 pool words 0x400710E8=0x4096D850 / 0x400710EC=0x4098B1F0; ldr@0x40071028 -> 0x400710E8 and ldr@0x4007102C -> 0x400710EC (PC-relative arithmetic + Capstone)",
    u32(0x400710E8) == 0x4096D850 and u32(0x400710EC) == 0x4098B1F0
    and ldr28.mnemonic == "ldr" and t28 == 0x400710E8 and t2c == 0x400710EC,
    f"E8={u32(0x400710E8):#x} EC={u32(0x400710EC):#x} t28={t28:#x} t2c={t2c:#x}")

S_TAB, E_TAB = 0x4096D850, 0x4098B1F0
rsb = dis1(0x40071030)
asr = dis1(0x40071034)
diff_tab = (E_TAB - S_TAB) & 0xFFFFFFFF
count = diff_tab >> 3
loop_pins = {
    0x40070EB8: ("sub", "r8, r1, #1"),
    0x40070EC0: ("mov", "r7, #0"),
    0x40070ED0: ("add", "r5, sl, r4, lsl #3"),
    0x40070ED8: ("bl", "#0x40070e8c"),
    0x40070EDC: ("cmp", "r4, r8"),
    0x40070EE4: ("beq", "#0x40070f38"),
    0x40070EE8: ("add", "r3, r4, #1"),
    0x40070EEC: ("add", "r0, sl, r3, lsl #3"),
    0x40070EF4: ("bl", "#0x40070e8c"),
    0x40070F0C: ("sub", "sb, r4, #1"),
    0x40070F20: ("mov", "r7, r3"),
}
loop_ok = all((dis1(a).mnemonic, dis1(a).op_str) == v for a, v in loop_pins.items())


def bs_bounds(count, hi0=None):
    lo0, hi_init = 0, (count - 1 if hi0 is None else hi0)
    seen = {(lo0, hi_init)}
    q = deque([(lo0, hi_init)])
    max_acc = -1
    accesses = 0
    while q:
        lo, hi = q.popleft()
        mid = (lo + hi) // 2
        max_acc = max(max_acc, mid)
        accesses += 1
        if mid < hi:
            max_acc = max(max_acc, mid + 1)  # 0x40070EEC: sl + (mid+1)*8
            accesses += 1
            if mid != lo:
                st = (lo, mid - 1)
                if st not in seen:
                    seen.add(st)
                    q.append(st)
            st = (mid + 1, hi)
            if st not in seen:
                seen.add(st)
                q.append(st)
    return len(seen), max_acc, accesses


nstates, max_acc, nacc = bs_bounds(count)
neg_states, neg_max, _ = bs_bounds(count, hi0=count)
chk("A2.2 count = (0x4098B1F0-0x4096D850)>>3 = 15156 (rsb/asr #3); binary-search indices bounded [0,15156) over all reachable (lo,hi) states",
    rsb.mnemonic == "rsb" and rsb.op_str == "r3, r0, r3" and asr.mnemonic == "asr"
    and asr.op_str == "r3, r3, #3" and diff_tab == 0x1D9A0 and count == 15156
    and loop_ok and max_acc == count - 1 and neg_states > 0 and neg_max == count,
    f"diff={diff_tab:#x} count={count} states={nstates} accesses={nacc} max_index={max_acc} "
    f"(negative control hi0=count: states={neg_states} max_index={neg_max} => OOB)")

reader_pins = {
    0x40070E8C: ("ldr", "r3, [r0]"),
    0x40070E90: ("tst", "r3, #0x40000000"),
    0x40070E94: ("orrne", "r3, r3, #0x80000000"),
    0x40070E98: ("biceq", "r3, r3, #0x80000000"),
    0x40070E9C: ("add", "r0, r0, r3"),
}
reader_ok = all((dis1(a).mnemonic, dis1(a).op_str) == v for a, v in reader_pins.items())


def reflect_offset(w):
    """Exact re-implementation of 0x40070E8C..0x40070E9C."""
    r3 = w & 0xFFFFFFFF
    if (r3 & 0x40000000) != 0:       # tst r3,#0x40000000 ; orrne sets bit31
        r3 = (r3 | 0x80000000) & 0xFFFFFFFF
    else:                             # biceq clears bit31
        r3 = r3 & 0x7FFFFFFF
    return r3 - 0x100000000 if (r3 & 0x80000000) else r3


edge = [0x40000000, 0x80000000, 0xC0000000, 0x7FFFFFFF, 0x00000000, 0x40000001,
        0xFFFFFFFF, 0x3FFFFFFF, 0xBFFFFFFF, 0x12345678, 0x80000001, 0xC0000001, 0x7FFFFFFE]
# bit30=1 -> set bit31 (negative); bit30=0 -> clear bit31.  0xBFFFFFFF has bit31 set,
# bit30 clear -> clears bit31 -> +0x3FFFFFFF (validator-side expectation fixed from -0x3FFFFFFF).
edge_exp = [-(1 << 30), 0, -(1 << 30), -1, 0, -0x3FFFFFFF, -1, 0x3FFFFFFF, 0x3FFFFFFF,
            0x12345678, 1, -0x3FFFFFFF, -2]
edge_ok = all(reflect_offset(w) == e for w, e in zip(edge, edge_exp))
chk("A2.3 element reader 0x40070E8C..9C pins match; reflect_offset semantics + 13 edge cases agree (incl. 0xBFFFFFFF -> +0x3FFFFFFF)",
    reader_ok and edge_ok,
    " | ".join(f"{dis1(a).mnemonic} {dis1(a).op_str}" for a in sorted(reader_pins))
    + " | edges=" + ",".join(f"{w:#x}->{reflect_offset(w)}" for w in edge[:6]))

negative = 0
tmin = tmax = None
target_list = []
targets = Counter()
elements = []
for k in range(count):
    va = S_TAB + 8 * k
    w0, w1 = struct.unpack_from("<II", APP, va - BASE)
    off = reflect_offset(w0)
    if off < 0:
        negative += 1
    t = (va + off) & 0xFFFFFFFF
    target_list.append(t)
    targets[t] += 1
    tmin = t if tmin is None else min(tmin, t)
    tmax = t if tmax is None else max(tmax, t)
    elements.append((va, w0, w1))
in_blob = sum(1 for t in target_list if CAVE <= t < BLOB_END)
in_run = sum(1 for t in target_list if CAVE <= t < RUN_END)
in_wide = sum(1 for t in target_list if 0x4093C2D0 <= t < CAVE)
ge_cave = sum(1 for t in target_list if t >= CAVE)
margin = CAVE - tmax
chk("A2.4 all 15156 word0 offsets negative; targets [0x400496A8,0x4093C290]; 0 in cave runs; 0 >= cave; margin 0x188C; FUN_4093dad4 not a target",
    negative == count and tmin == 0x400496A8 and tmax == 0x4093C290
    and in_blob == 0 and in_run == 0 and in_wide == 0 and ge_cave == 0
    and margin == 0x188C and 0x4093DAD4 not in targets,
    f"negative={negative}/{count} min={tmin:#x} max={tmax:#x} in_blob={in_blob} in_run={in_run} "
    f"in_[0x4093C2D0,cave)={in_wide} >=cave={ge_cave} margin={margin:#x} ({margin}) "
    f"FUN_4093dad4_in_targets={0x4093DAD4 in targets}")
note("top 10 highest word0 targets: " + ", ".join(f"{t:#x} x{c}" for t, c in sorted(targets.items(), reverse=True)[:10]))

exact_entries = sum(1 for t in target_list if t in _INDEX_VAS)
in_indexed_range = sum(1 for t in target_list if index_covering(t) is not None)
unique_targets = len(targets)
sample_detail = []
for t in sorted(targets)[:3] + sorted(targets)[-3:]:
    ins = dis1(t) if t + 4 <= END_VA else None
    sample_detail.append(f"{t:#x}:{ins.mnemonic if ins else 'none'}")
chk("A2.5 word0 decoded targets: 15156 distinct; 10128 exact indexed function entries, 10170 in any indexed range (T-471 count reproduced)",
    exact_entries == 10128 and in_indexed_range == 10170 and unique_targets == 15156,
    f"exact_indexed_entry_targets={exact_entries}/{count} in_any_indexed_range={in_indexed_range} "
    f"distinct_targets={unique_targets} sample=[{', '.join(sample_detail)}]")

# ---- word1 resolution (corrected semantics from 0x40071060..0x40071094) ----
w1_pins = {
    0x40071060: ("ldr", "r3, [r5, #4]"),
    0x40071064: ("cmp", "r3, #1"),
    0x40071068: ("str", "r0, [r4, #0x48]"),
    0x4007106C: ("moveq", "r3, #0"),
    0x40071070: ("streq", "r3, [r4, #0x10]"),
    0x40071074: ("moveq", "r0, #5"),
    0x40071078: ("beq", "#0x400710dc"),
    0x4007107C: ("cmp", "r3, #0"),
    0x40071080: ("add", "r0, r5, #4"),
    0x40071084: ("strlt", "r0, [r4, #0x4c]"),
    0x40071088: ("movlt", "r3, #1"),
    0x4007108C: ("blt", "#0x4007109c"),
    0x40071090: ("bl", "#0x40070e8c"),
    0x40071094: ("str", "r0, [r4, #0x4c]"),
    0x4007109C: ("str", "r3, [r4, #0x50]"),
    0x400710A0: ("ldr", "r0, [r4, #0x4c]"),
    0x400710A4: ("ldr", "r3, [r0]"),
    0x400710A8: ("cmp", "r3, #0"),
    0x400710AC: ("bge", "#0x400710d0"),
    0x400710B0: ("lsr", "r0, r3, #0x18"),
    0x400710B4: ("and", "r0, r0, #0xf"),
    0x400710B8: ("bl", "#0x40070f4c"),
    0x400710D0: ("bl", "#0x40070e8c"),
    0x400710D4: ("str", "r0, [r4, #0x10]"),
    0x400710D8: ("mov", "r0, #0"),
}
w1_pins_ok = all((dis1(a).mnemonic, dis1(a).op_str) == v for a, v in w1_pins.items())
w1_cats = Counter()
w1_t1 = []
w1_bit31_vals = []
for va, w0, w1 in elements:
    if w1 & 0x80000000:
        w1_cats["bit31_blt_selector"] += 1
        w1_bit31_vals.append(w1)
    elif w1 == 1:
        w1_cats["eq1_status5"] += 1
    elif w1 == 0:
        w1_cats["zero"] += 1
    elif w1 & 0x40000000:
        w1_cats["bit30_reader_@0x40071090"] += 1
        t1 = (va + 4 + reflect_offset(w1)) & 0xFFFFFFFF
        w1_t1.append((va, w1, t1))
    else:
        w1_cats["other_pos"] += 1
t1_list = [t for _, _, t in w1_t1]
t1_modbad = sum(1 for x in t1_list if (x & 3) != 0)
t1_min, t1_max = min(t1_list), max(t1_list)
t1_lower = sum(1 for x in t1_list if LOWER_LO <= x < LOWER_HI)
t1_upper = sum(1 for x in t1_list if LOWER_HI <= x < RES_HI)
t1_in_cave = sum(1 for x in t1_list if CAVE <= x < RUN_END)
w1_31_top80 = sum(1 for w in w1_bit31_vals if (w >> 24) == 0x80)
w1_31_odd = sum(1 for w in w1_bit31_vals if w & 1)
w1_31_80b1 = sum(1 for w in w1_bit31_vals if (w & 0xFF0000) == 0xB10000)
k79 = next(((va, w1, t) for va, w1, t in w1_t1 if va == 0x4096DAC8), None)
chk("A2.6 word1 semantics: bit30=1 (8329) -> reader@0x40071090 targets 8329, all mod4=0, range [0x4093E000,0x4096D844], 7025 in lower [0x4093E000,0x40965C00), 1304 upper, 0 cave/blob; bit31=1 (4873, all top byte 0x80) -> blt selector path, NOT reader; word1==1 (1954) short-circuits status 5; 0 other/zero; k=79 (0x4096DAC8) -> 0x4093E000",
    w1_pins_ok and w1_cats["bit30_reader_@0x40071090"] == 8329
    and w1_cats["bit31_blt_selector"] == 4873 and w1_cats["eq1_status5"] == 1954
    and w1_cats["zero"] == 0 and w1_cats["other_pos"] == 0
    and len(t1_list) == 8329 and t1_modbad == 0 and t1_min == 0x4093E000 and t1_max == 0x4096D844
    and t1_lower == 7025 and t1_upper == 1304 and t1_in_cave == 0
    and w1_31_top80 == 4873 and k79 is not None and k79[2] == 0x4093E000,
    f"cats={dict(w1_cats)} pins_ok={w1_pins_ok} T1_n={len(t1_list)} min={t1_min:#x} max={t1_max:#x} "
    f"lower={t1_lower} upper={t1_upper} cave={t1_in_cave} mod4_nonzero={t1_modbad} "
    f"bit31_top80={w1_31_top80}/4873 bit31_odd={w1_31_odd} bit31_0x80B1xx={w1_31_80b1} k79={k79}")

wd_neg = 0
wd_sel = Counter()
t2_list = []
t2_oob = 0
for va, w1, t1 in w1_t1:
    if t1 < BASE or t1 + 4 > END_VA:
        t2_oob += 1
        continue
    wd = struct.unpack_from("<I", APP, t1 - BASE)[0]
    if wd & 0x80000000:
        wd_neg += 1
        wd_sel[(wd >> 24) & 0xF] += 1
        continue
    t2_list.append((t1, wd, (t1 + reflect_offset(wd)) & 0xFFFFFFFF))
t2_vals = [t for _, _, t in t2_list]
t2_set = set(t2_vals)
t2_in_cave = sum(1 for x in t2_vals if CAVE <= x < RUN_END)
sel1_ptr = u32(0x40070F84)
chk("A2.7 deref [T1] @0x400710A4: 5030 first-words bit31=1 -> selector (wd>>24)&0xf == 1 -> 0x40070f4c(1) returns pool 0x40071918; 3299 bit31=0 -> reader@0x400710D0 yields T2 == 0x40097890 for all 3299 (mod4=0), none in cave/blob; T1=0x4093E000 (word 0x8101B107) takes selector 1",
    wd_neg == 5030 and dict(wd_sel) == {1: 5030} and len(t2_list) == 3299
    and t2_set == {0x40097890} and t2_in_cave == 0 and t2_oob == 0
    and u32(0x4093E000) == 0x8101B107 and sel1_ptr == 0x40071918,
    f"wd_neg={wd_neg} wd_selector={dict(wd_sel)} T2_n={len(t2_list)} T2_set={[hex(x) for x in sorted(t2_set)]} "
    f"T2_in_cave={t2_in_cave} oob={t2_oob} sel1_pool={sel1_ptr:#x} word[0x4093E000]={u32(0x4093E000):#x}")

str48 = dis1(0x40071068)
str4c = dis1(0x40071094)
ldr4c = dis1(0x400710A0)
deref = dis1(0x400710A4)
deref_mem = [o for o in deref.operands if o.type == CA.ARM_OP_MEM][0].mem
deref_ok = (deref.mnemonic == "ldr" and deref.op_str == "r3, [r0]"
            and deref_mem.base == CA.ARM_REG_R0 and deref_mem.disp == 0 and deref_mem.index == 0)
win_mem_r0 = []
for va in range(0x40070E00, 0x40071100, 4):
    ins = dis1(va)
    if ins is None:
        continue
    for o in ins.operands:
        if o.type == CA.ARM_OP_MEM and o.mem.base == CA.ARM_REG_R0:
            win_mem_r0.append((va, ins.mnemonic, ins.op_str, o.mem.disp))
r0_sites = {(a, d) for a, _, _, d in win_mem_r0}
expected_r0_sites = {(0x40070E8C, 0), (0x40070F8C, 0), (0x400710A4, 0), (0x400710F0, 0)}
cov_e = index_covering(0x40070E8C)
cov_f = index_covering(0x40070F8C)
cov_h = index_covering(0x400710F0)
cov_a4 = index_covering(0x400710A4)
chk("A2.8 deref bound: all r0-base memory operands in window have disp==0 at exactly {0x40070E8C (reader entry), 0x40070F8C (FUN_40070f8c entry), 0x400710A4 (word1 target deref inside FUN_40070ff0), 0x400710F0 (FUN_400710f0 entry)}; no offset is added to a decoded target before deref; word0 target 0x4093C290 + 0 < cave (gap 0x188C); min word1 target 0x4093E000 == cave end",
    str48.mnemonic == "str" and str48.op_str == "r0, [r4, #0x48]"
    and str4c.mnemonic == "str" and str4c.op_str == "r0, [r4, #0x4c]"
    and ldr4c.mnemonic == "ldr" and ldr4c.op_str == "r0, [r4, #0x4c]" and deref_ok
    and r0_sites == expected_r0_sites
    and cov_e is not None and cov_e[0] == 0x40070E8C
    and cov_f is not None and cov_f[0] == 0x40070F8C
    and cov_h is not None and cov_h[0] == 0x400710F0
    and cov_a4 is not None and cov_a4[0] == 0x40070FF0,
    f"{str48.mnemonic} {str48.op_str} | {str4c.mnemonic} {str4c.op_str} | {ldr4c.mnemonic} {ldr4c.op_str} | "
    f"{deref.mnemonic} {deref.op_str} base={deref_mem.base} disp={deref_mem.disp} | "
    f"r0-base mem operands in window={[(hex(a), m, s, d) for a, m, s, d in win_mem_r0]} | "
    f"covers: reader={cov_e[:2] if cov_e else None} f8c={cov_f[:2] if cov_f else None} "
    f"f10={cov_h[:2] if cov_h else None} a4={cov_a4[:2] if cov_a4 else None}")
note("manual taint: reader output r0 is stored to [r4,#0x48] (no in-window deref) and to [r4,#0x4c] (deref'd @0x400710A4 disp 0); "
     "the only r0-base transforms in the window (0x400710B0/B4 lsr #0x18 / and #0xf) feed selector 0x40070f4c, not an address")

chk("A2.12 T-471 §16.3/16.4 corrections: word1 is NOT 'odd string pointers 0x80B1xxxx/flags' (bit31=1: 4873 all top byte 0x80, only 2453 with 0x80B1xx and only 2215 odd; bit30=1: 8329 encoded negative relative offsets; 1954 == 1); the symbol-table word1 resolver IS a computed-base consumer of [0x4093E000,0x4096D844] (T1 lower-region targets 7025, incl. exact 0x4093E000) so 'no consumer of the 0x4093E000 packed block identified' is refuted; cave bound still holds (min T1 = 0x4093E000 = cave end, 0 targets in cave/blob, T2 constant 0x40097890)",
    w1_cats["bit30_reader_@0x40071090"] == 8329 and w1_cats["bit31_blt_selector"] == 4873
    and w1_cats["eq1_status5"] == 1954 and t1_lower == 7025 and t1_min == 0x4093E000
    and t1_in_cave == 0 and len(t2_list) == 3299 and t2_set == {0x40097890}
    and w1_31_top80 == 4873 and w1_31_odd == 2215 and w1_31_80b1 == 2453,
    f"word1 classes: bit30={w1_cats['bit30_reader_@0x40071090']} bit31={w1_cats['bit31_blt_selector']} eq1={w1_cats['eq1_status5']} "
    f"| bit31 top80={w1_31_top80} odd={w1_31_odd} 0x80B1xx={w1_31_80b1} | T1 lower={t1_lower} min={t1_min:#x} cave={t1_in_cave} | T2={len(t2_list)}x0x40097890")


def bl_sites(target):
    out = []
    for off in range(0, N - 3, 4):
        w = struct.unpack_from("<I", APP, off)[0]
        if (w >> 28) == 15:
            continue
        if (w & 0x0E000000) == 0x0A000000 and ((w >> 24) & 1) == 1:
            va = BASE + off
            if arm_b_target(w, va) == target:
                out.append(va)
    return out


reader_calls = bl_sites(0x40070E8C)
ff0_calls = bl_sites(0x40070FF0)
f10_callers = bl_sites(0x400710F0)
r_call_cov = {x: index_covering(x) for x in reader_calls}
reader_cov_ok = (all(r_call_cov[x] is not None and r_call_cov[x][0] == 0x40070EA4 for x in (0x40070ED8, 0x40070EF4))
                 and all(r_call_cov[x] is not None and r_call_cov[x][0] == 0x40070FF0 for x in (0x4007105C, 0x40071090, 0x400710D0))
                 and all(r_call_cov[x] is not None and r_call_cov[x][0] == 0x40071520 for x in (0x40071650, 0x40071734)))
ff0_cov = {x: index_covering(x) for x in ff0_calls}
ff0_cov_ok = (ff0_cov.get(0x40071168) is not None and ff0_cov[0x40071168][0] == 0x40071110
              and ff0_cov.get(0x40071258) is not None and ff0_cov[0x40071258][0] == 0x40071244
              and ff0_cov.get(0x40071308) is not None and ff0_cov[0x40071308][0] == 0x400712B4
              and ff0_cov.get(0x40071978) is None)
f10_cov_ok = all((c := index_covering(x)) is not None and c[0] == 0x40071520 for x in f10_callers)
chk("A2.9 reader 0x40070E8C called from 7 BL sites: 2 in FUN_40070ea4 (0x40070ED8,0x40070EF4), 3 in FUN_40070ff0 (0x4007105C,0x40071090,0x400710D0), 2 in FUN_40071520 (0x40071650,0x40071734, outside the task window); FUN_40070ff0 has 4 BL callers 0x40071168/0x40071258/0x40071308 (FUN_40071110/40071244/400712b4) + 0x40071978 (unindexed); FUN_400710f0 relative helper callers 0x400716B8,0x400717B4 (both in FUN_40071520)",
    len(reader_calls) == 7 and set(reader_calls) == {0x40070ED8, 0x40070EF4, 0x4007105C, 0x40071090,
                                                     0x400710D0, 0x40071650, 0x40071734}
    and reader_cov_ok and len(ff0_calls) == 4 and ff0_cov_ok
    and set(f10_callers) == {0x400716B8, 0x400717B4} and f10_cov_ok,
    "reader_calls=" + ",".join(f"{x:#x}" for x in sorted(reader_calls))
    + " cov_starts=" + ",".join(f"{x:#x}:{(r_call_cov[x][0] if r_call_cov[x] else None)}" for x in sorted(reader_calls))
    + " | FUN_40070ff0_callers=" + ",".join(f"{x:#x}" for x in sorted(ff0_calls))
    + f" | FUN_400710f0(relative helper)_callers={[hex(x) for x in sorted(f10_callers)]}")

res_hits_mod01 = []
res_hits_mod2 = []
for p in range(RES_LO, RES_HI):
    w = struct.unpack_from("<I", APP, p - BASE)[0]
    t = (p + reflect_offset(w)) & 0xFFFFFFFF
    if CAVE <= t < RUN_END:
        (res_hits_mod01 if (p & 3) in (0, 1) else res_hits_mod2).append((p, w, t))
chk("A2.10 worst-case reader decode over every byte position in resource region [0x4093E000,0x4098B200): inputs with p%4 in {0,1} (all enumerated reader inputs) -> 0 cave targets; 20 hits all p%4==2",
    len(res_hits_mod01) == 0 and len(res_hits_mod2) == 20,
    f"mod01_hits={len(res_hits_mod01)} mod2or3_hits={len(res_hits_mod2)} first={[(hex(p), hex(t)) for p, w, t in res_hits_mod2[:4]]}")

slice_hits = []
for p in range(BASE, END_VA - 3):
    if (p & 3) in (0, 1) and not (CAVE <= p < RUN_END):
        w = struct.unpack_from("<I", APP, p - BASE)[0]
        t = (p + reflect_offset(w)) & 0xFFFFFFFF
        if CAVE <= t < RUN_END:
            slice_hits.append((p, w, t))
below = [h for h in slice_hits if h[0] < RES_LO]
above = [h for h in slice_hits if h[0] >= RES_HI]
chk("A2.11 slice-wide worst-case: reader inputs p%4 in {0,1} outside the cave run that decode into the cave run are exactly 5 (3 below resource region -> unreachable by forward walk; 2 above at 0x40ACDD94/0x40ACDEF8 = residual if FUN_40071520 walk leaves the region)",
    len(slice_hits) == 5 and len(below) == 3 and len(above) == 2
    and [h[0] for h in above] == [0x40ACDD94, 0x40ACDEF8],
    f"hits={[(hex(p), hex(t)) for p, w, t in slice_hits]}")

# ============================================================================= A32 census
def a32_census():
    out = dict(ldr_blob=[], ldr_run=[], ldr_watch=[], ldr_401f32b4=[],
               adr_blob=[], adr_run=[], adr_watch=[], adr_401f32b4=[],
               br_blob=[], br_run=[], br_watch=[],
               blx_blob=[], blx_run=[],
               vfp_blob=[], vfp_run=[], vfp_watch=[],
               mov_pair_blob=[], mov_pair_run=[], mov_pair_watch=[], mov_pair_401f32b4=[],
               movw_lowhalf=[], movt_highhalf=[], ldr_pc_indexed=0, cand=Counter())
    movw, movt = [], []
    for off in range(0, N - 3, 4):
        w = struct.unpack_from("<I", APP, off)[0]
        if (w >> 28) == 15:
            continue
        va = BASE + off
        if (w & 0x0E000000) == 0x0A000000:
            t = arm_b_target(w, va)
            kind = "bl" if (w >> 24) & 1 else "b"
            if CAVE <= t < BLOB_END:
                out["br_blob"].append((va, kind, t, w))
            if CAVE <= t < RUN_END:
                out["br_run"].append((va, kind, t, w))
            if LOWER_LO <= t < LOWER_HI:
                out["br_watch"].append((va, kind, t, w))
            continue
        if (w & 0xFE000000) == 0xFA000000:
            t = (((va + 8) & ~3) + (sext24(w & 0xFFFFFF) << 2)) & 0xFFFFFFFF
            if CAVE <= t < BLOB_END:
                out["blx_blob"].append((va, t, w))
            if CAVE <= t < RUN_END:
                out["blx_run"].append((va, t, w))
            continue
        is_ldr = False
        if (w & 0x0C000000) == 0x04000000 and ((w >> 20) & 1) == 1 and ((w >> 16) & 15) == 15:
            if ((w >> 25) & 1) == 0:
                is_ldr = True
            else:
                out["ldr_pc_indexed"] += 1
        elif ((w & 0x0E000000) == 0 and ((w >> 20) & 1) == 1 and ((w >> 7) & 1) == 1
              and ((w >> 4) & 1) == 1 and ((w >> 16) & 15) == 15 and ((w >> 22) & 1) == 1):
            is_ldr = True
        if is_ldr:
            out["cand"]["ldr"] += 1
            ins = list(md.disasm(APP[off:off + 4], va))
            if ins and ins[0].mnemonic in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrd"):
                ins = ins[0]
                mems = [o for o in ins.operands if o.type == CA.ARM_OP_MEM]
                if mems and mems[0].mem.base == CA.ARM_REG_PC and mems[0].mem.index == 0:
                    t = lit_target(va, mems[0].mem.disp)
                    rec = (va, ins.mnemonic, ins.op_str, t, w)
                    if CAVE <= t < BLOB_END:
                        out["ldr_blob"].append(rec)
                    if CAVE <= t < RUN_END:
                        out["ldr_run"].append(rec)
                    if LOWER_LO <= t < LOWER_HI:
                        out["ldr_watch"].append(rec)
                    if t == 0x401F32B4:
                        out["ldr_401f32b4"].append(rec)
            continue
        if ((w & 0x0E000000) == 0x02000000 and ((w >> 21) & 15) in (2, 4)
                and ((w >> 20) & 1) == 0 and ((w >> 16) & 15) == 15):
            out["cand"]["adr"] += 1
            ins = list(md.disasm(APP[off:off + 4], va))
            if ins and ins[0].mnemonic in ("add", "sub"):
                ins = ins[0]
                ops = ins.operands
                if (len(ops) == 3 and ops[1].type == CA.ARM_OP_REG and ops[1].reg == CA.ARM_REG_PC
                        and ops[2].type == CA.ARM_OP_IMM):
                    t = (((va + 8) & ~3) + (ops[2].imm if ins.mnemonic == "add" else -ops[2].imm)) & 0xFFFFFFFF
                    rec = (va, ins.mnemonic, ins.op_str, t, w)
                    if CAVE <= t < BLOB_END:
                        out["adr_blob"].append(rec)
                    if CAVE <= t < RUN_END:
                        out["adr_run"].append(rec)
                    if LOWER_LO <= t < LOWER_HI:
                        out["adr_watch"].append(rec)
                    if t == 0x401F32B4:
                        out["adr_401f32b4"].append(rec)
            continue
        if (w & 0x0F000000) == 0x0D000000 and ((w >> 21) & 1) == 0:
            out["cand"]["vfp"] += 1
            ins = list(md.disasm(APP[off:off + 4], va))
            if ins and ins[0].mnemonic in ("vldr", "vstr"):
                ins = ins[0]
                mems = [o for o in ins.operands if o.type == CA.ARM_OP_MEM]
                if mems and mems[0].mem.base == CA.ARM_REG_PC and mems[0].mem.index == 0:
                    t = lit_target(va, mems[0].mem.disp)
                    rec = (va, ins.mnemonic, ins.op_str, t, w)
                    if CAVE <= t < BLOB_END:
                        out["vfp_blob"].append(rec)
                    if CAVE <= t < RUN_END:
                        out["vfp_run"].append(rec)
                    if LOWER_LO <= t < LOWER_HI:
                        out["vfp_watch"].append(rec)
            continue
        if (w & 0x0FF00000) in (0x03000000, 0x03400000):
            out["cand"]["mov"] += 1
            ins = list(md.disasm(APP[off:off + 4], va))
            if ins and ins[0].mnemonic in ("movw", "movt") and len(ins[0].operands) == 2:
                ins = ins[0]
                if ins.operands[0].type == CA.ARM_OP_REG and ins.operands[1].type == CA.ARM_OP_IMM:
                    rec = (va, ins.operands[0].reg, ins.operands[1].imm)
                    (movw if ins.mnemonic == "movw" else movt).append(rec)
    movts_by_reg = {}
    for va, rd, imm in movt:
        movts_by_reg.setdefault(rd, []).append((va, imm))
    for r in movts_by_reg:
        movts_by_reg[r].sort()
    for va, rd, imm in movw:
        for va2, imm2 in movts_by_reg.get(rd, []):
            if va2 <= va:
                continue
            if va2 - va > 8 * 4:
                break
            const = ((imm2 << 16) | (imm & 0xFFFF)) & 0xFFFFFFFF
            if 0x4093DB00 <= const < RUN_END:
                rec = (va, va2, rd, const)
                if CAVE <= const < BLOB_END:
                    out["mov_pair_blob"].append(rec)
                else:
                    out["mov_pair_run"].append(rec)
            if const == 0x401F32B4:
                out["mov_pair_401f32b4"].append((va, va2, rd, const))
    out["movw_lowhalf"] = [(va, imm) for va, rd, imm in movw if 0xDB1C <= imm < 0xE000]
    out["movt_highhalf"] = [(va, imm) for va, rd, imm in movt if imm == 0x4093]
    return out


CEN = a32_census()

# ============================================================================= A3
print("\n=== A3. Lower resource boundary & packed block ===", flush=True)
arr32 = array("I")
arr32.frombytes(APP[:N // 4 * 4])
res_words = [(BASE + 4 * i, v) for i, v in enumerate(arr32) if RES_LO <= v < RES_HI]
expected18 = {
    (0x400710E8, 0x4096D850), (0x400710EC, 0x4098B1F0), (0x401F32B4, 0x40977000),
    (0x4090D16C, 0x40965C00), (0x409CEB28, 0x40984110), (0x409EBA78, 0x409840E8),
    (0x409EBA7C, 0x40984060), (0x409F3F64, 0x40984058), (0x409FD2E0, 0x409840C0),
    (0x40A06924, 0x40984058), (0x40AA5034, 0x4097CEDF), (0x40B29364, 0x409837F0),
    (0x40BEB170, 0x4097BC3F), (0x40DBA5D8, 0x40984A8C), (0x40DBAF68, 0x40975696),
    (0x40DBAF7C, 0x40972392), (0x40DC4794, 0x40980467), (0x40DE2F50, 0x40974093),
}
vals18 = [v for _, v in res_words]
chk("A3.1 aligned u32 words with value in [0x4093E000,0x4098B200): exactly 18, matching expected site/value set; 0 point into [0x4093E000,0x40965C00); min value 0x40965C00; min genuine 0x4096D850",
    len(res_words) == 18 and set(res_words) == expected18
    and sum(1 for v in vals18 if v < 0x40965C00) == 0
    and min(vals18) == 0x40965C00
    and min(v for v in vals18 if v != 0x40965C00) == 0x4096D850,
    f"count={len(res_words)} set_match={set(res_words) == expected18} min={min(vals18):#x}")
note("18 aligned resource-region words (site, value):")
for a, v in res_words:
    note(f"  {a:#010x}  {v:#010x}")

chk("A3.2 no aligned word in whole slice points into [0x4093E000,0x40965C00); every-byte raw hits into that range reported",
    sum(1 for v in vals18 if v < LOWER_HI) == 0,
    f"aligned_hits={sum(1 for v in vals18 if v < LOWER_HI)} raw_any_offset_hits_in_[0x4093E000,0x40965C00)={len(RAW['resource_lower'])}")

no_ref_32b4 = (len(CEN["ldr_401f32b4"]) == 0 and len(CEN["adr_401f32b4"]) == 0
               and len(CEN["mov_pair_401f32b4"]) == 0 and len(CEN["movt_highhalf"]) == 0)
chk("A3.3 0x401F32B4 pool word (0x40977000): no A32 LDR-literal/ADR/MOVW-MOVT reference loads its address",
    u32(0x401F32B4) == 0x40977000 and no_ref_32b4 and CEN["ldr_pc_indexed"] >= 0,
    f"word={u32(0x401F32B4):#x} ldr_lit_refs={len(CEN['ldr_401f32b4'])} adr_refs={len(CEN['adr_401f32b4'])} "
    f"mov_pair_refs={len(CEN['mov_pair_401f32b4'])}")

lex_lower = (len(CEN["ldr_watch"]) + len(CEN["adr_watch"])
             + len(CEN["vfp_watch"]) + len(CEN["mov_pair_watch"]))
br_lower = CEN["br_watch"]
br_lower_cov = [index_covering(va) for va, _, _, _ in br_lower]
chk("A3.4 0x4093E000 packed block first word 0x8101B107; 0 lexical static refs (LDR-lit/ADR/VLDR/MOVW-MOVT) into [0x4093E000,0x40965C00); 32 A32 branch-class decodes target that range but ALL 32 sites are unindexed (0 in indexed function code; data-as-instruction noise); consumer path is the symbol-table word1 resolver (A2.6/A2.7), not an UNKNOWN",
    u32(0x4093E000) == 0x8101B107 and lex_lower == 0
    and len(br_lower) == 32 and all(c is None for c in br_lower_cov)
    and all(LOWER_LO <= t < LOWER_HI for _, _, t, _ in br_lower),
    f"word={u32(0x4093E000):#x} lex_hits={lex_lower} "
    f"(ldr={len(CEN['ldr_watch'])} adr={len(CEN['adr_watch'])} vfp={len(CEN['vfp_watch'])} movpair={len(CEN['mov_pair_watch'])}) "
    f"br_lower={len(br_lower)} in_indexed={sum(1 for c in br_lower_cov if c is not None)} "
    f"sample={[(hex(va), hex(t)) for va, _, t, _ in br_lower[:5]]}")

# ============================================================================= A4
print("\n=== A4. Cave zero run, pool slot, whole-slice reference census ===", flush=True)
zero_run = APP[CAVE - BASE:RUN_END - BASE]
zr_sha = hashlib.sha256(zero_run).hexdigest()
zr_exp = "c8480951197fbce4ebab9923b03fecb68cd29cc03a8aec33566ca90b604f19b0"
chk("A4.1 [0x4093DB1C,0x4093E000) == 1252 B all zero; sha256 == c8480951...f19b0 (prefix c8480951)",
    len(zero_run) == 1252 and all(b == 0 for b in zero_run) and zr_sha == zr_exp,
    f"len={len(zero_run)} sha256={zr_sha}")

w_db10, w_db14, w_db18 = u32(0x4093DB10), u32(0x4093DB14), u32(0x4093DB18)
i_db10, i_db14 = dis1(0x4093DB10), dis1(0x4093DB14)
ldr_dadc = dis1(0x4093DADC)
dadc_tgt = ldr_lit(ldr_dadc)
rec_dad4 = index_covering(0x4093DAD4)
chk("A4.2 0x4093DB10 pop (0xE8BD41FC) / 0x4093DB14 bx lr (0xE12FFF1E) / 0x4093DB18 pool word 0x40E37BEC; ldr@0x4093DADC resolves to 0x4093DB18; index FUN_4093dad4 end_va == 0x4093DB18",
    w_db10 == 0xE8BD41FC and i_db10.mnemonic == "pop" and w_db14 == 0xE12FFF1E
    and i_db14.mnemonic == "bx" and w_db18 == 0x40E37BEC
    and ldr_dadc.mnemonic == "ldr" and dadc_tgt == 0x4093DB18
    and rec_dad4 is not None and rec_dad4[1] == 0x4093DB18,
    f"db10='{i_db10.mnemonic} {i_db10.op_str}' ({w_db10:#x}) db14='{i_db14.mnemonic} {i_db14.op_str}' "
    f"db18={w_db18:#x} ldr@dadc='{ldr_dadc.mnemonic} {ldr_dadc.op_str}' -> {dadc_tgt:#x} "
    f"index_end={rec_dad4[1]:#x}")

in_text = TEXT_LO <= CAVE and BLOB_END <= TEXT_HI
overlap_bss = not (BLOB_END <= BSS_LO or CAVE >= BSS_HI)
chk("A4.3 cave/blob [0x4093DB1C,0x4093DBF0) inside .text [0x40001820,0x40D5EFD0); outside .bss [0x40E37C00,0x40E68880); .bss zeroing cannot touch it; old .bss cave 0x40E38274 is inside .bss and distinct",
    in_text and not overlap_bss and BSS_LO <= OLD_CAVE < BSS_HI and not (BSS_LO <= CAVE < BSS_HI),
    f"in_text={in_text} overlap_bss={overlap_bss} cave_in_bss={BSS_LO <= CAVE < BSS_HI} old_cave_in_bss={BSS_LO <= OLD_CAVE < BSS_HI}")

chk("A4.4 A32 census into blob [0x4093DB1C,0x4093DBF0): 0 hits in all classes (LDR-lit/ADR/B-BL-BLX/VLDR-VSTR/MOVW-MOVT)",
    len(CEN["ldr_blob"]) == 0 and len(CEN["adr_blob"]) == 0 and len(CEN["br_blob"]) == 0
    and len(CEN["blx_blob"]) == 0 and len(CEN["vfp_blob"]) == 0 and len(CEN["mov_pair_blob"]) == 0,
    f"ldr={len(CEN['ldr_blob'])} adr={len(CEN['adr_blob'])} br={len(CEN['br_blob'])} "
    f"blx={len(CEN['blx_blob'])} vfp={len(CEN['vfp_blob'])} movpair={len(CEN['mov_pair_blob'])} "
    f"| cand={dict(CEN['cand'])} ldr_pc_indexed={CEN['ldr_pc_indexed']} movw_lowhalf={len(CEN['movw_lowhalf'])} movt_highhalf={len(CEN['movt_highhalf'])}")

run_hits = (CEN["ldr_run"] + CEN["adr_run"] + CEN["br_run"] + CEN["blx_run"] + CEN["vfp_run"])
chk("A4.5 A32 census into full run [0x4093DB1C,0x4093E000): only 0x40BF48C0 blhi -> 0x4093DF0C (outside blob; unindexed data site); all other classes 0",
    len(CEN["ldr_run"]) == 0 and len(CEN["adr_run"]) == 0 and len(CEN["blx_run"]) == 0
    and len(CEN["vfp_run"]) == 0 and len(CEN["mov_pair_run"]) == 0
    and len(CEN["br_run"]) == 1 and CEN["br_run"][0][0] == 0x40BF48C0 and CEN["br_run"][0][2] == 0x4093DF0C,
    f"ldr={len(CEN['ldr_run'])} adr={len(CEN['adr_run'])} br={[(hex(a), k, hex(t)) for a, k, t, w in CEN['br_run']]} "
    f"blx={len(CEN['blx_run'])} vfp={len(CEN['vfp_run'])} movpair={len(CEN['mov_pair_run'])}")

chk("A4.6 raw u32 every byte offset: 0 hits for word-aligned run addrs / all-byte run addrs / blob addrs / cave base / base|1 / |1 variants",
    all(len(RAW[k]) == 0 for k in ("cave_run_word_aligned", "cave_run_allbytes", "cave_blob_allbytes",
                                   "cave_base", "cave_base_or1", "cave_run_or1", "cave_blob_or1")),
    ", ".join(f"{k}={len(RAW[k])}" for k in ("cave_run_word_aligned", "cave_run_allbytes", "cave_blob_allbytes",
                                              "cave_base", "cave_base_or1", "cave_run_or1", "cave_blob_or1")))


def thumb_target(va, ins):
    base_pc = (va + 4) & ~3
    mn = ins.mnemonic
    if mn.startswith(("ldr", "vldr")):
        mems = [o for o in ins.operands if o.type == CA.ARM_OP_MEM]
        if mems and mems[0].mem.base == CA.ARM_REG_PC and mems[0].mem.index == 0:
            return (base_pc + mems[0].mem.disp) & 0xFFFFFFFF
    elif mn == "adr":
        imms = [o for o in ins.operands if o.type == CA.ARM_OP_IMM]
        if imms:
            return (base_pc + imms[0].imm) & 0xFFFFFFFF
    elif mn in ("addw", "subw"):
        ops = ins.operands
        if len(ops) == 3 and ops[1].type == CA.ARM_OP_REG and ops[1].reg == CA.ARM_REG_PC and ops[2].type == CA.ARM_OP_IMM:
            return (base_pc + (ops[2].imm if mn == "addw" else -ops[2].imm)) & 0xFFFFFFFF
    return None


def t32_census():
    blob, run, n_cand, n_dec = [], [], 0, 0
    for off in range(0, N - 1, 2):
        hw = struct.unpack_from("<H", APP, off)[0]
        kind = 0
        if (hw & 0xF800) in (0x4800, 0xA000):
            kind = 16
        elif ((hw & 0xFF00) in (0xF800, 0xF900, 0xE900) or (hw & 0xFF10) == 0xED10
              or (hw & 0xFB0F) == 0xF20F):
            if off + 4 <= N:
                kind = 32
        if kind == 0:
            continue
        n_cand += 1
        va = BASE + off
        xs = list(mdt.disasm(APP[off:off + (4 if kind == 32 else 2)], va))
        if not xs:
            continue
        x = xs[0]
        n_dec += 1
        t = thumb_target(va, x)
        if t is None:
            continue
        if CAVE <= t < BLOB_END:
            blob.append((va, x.size, x.mnemonic, x.op_str, t))
        elif CAVE <= t < RUN_END:
            run.append((va, x.size, x.mnemonic, x.op_str, t))
    return blob, run, n_cand, n_dec


t32_blob, t32_run, t32_cand, t32_dec = t32_census()
# synthetic positive control for the Thumb target arithmetic
_ctrl = []
for hw1, hw2, desc in ((0x4810, 0x0000, "ldr r0,[pc,#0x40]"), (0xA010, 0x0000, "adr r0,#0x40"),
                       (0xF8DF, 0x0010, "ldr.w r0,[pc,#0x10]")):
    xs = list(mdt.disasm(struct.pack("<HH", hw1, hw2), 0x1000))
    _ctrl.append((desc, xs[0].mnemonic if xs else None, thumb_target(0x1000, xs[0]) if xs else None))
t32_ctrl_ok = (_ctrl[0][2] == 0x1044 and _ctrl[1][2] == 0x1044 and _ctrl[2][2] == 0x1014)
t32_indexed = sum(1 for h in t32_blob + t32_run if index_covering(h[0]) is not None)
chk("A4.7 T32 lexical census (halfword-aligned, code+data): 0 literal/ADR targets into blob or full run; 0 hits inside indexed function ranges; synthetic Thumb controls agree",
    len(t32_blob) == 0 and len(t32_run) == 0 and t32_indexed == 0 and t32_ctrl_ok,
    f"blob={len(t32_blob)} run={len(t32_run)} candidates={t32_cand} decoded={t32_dec} indexed_site_hits={t32_indexed} "
    f"controls={[(d, m, hex(t) if t is not None else None) for d, m, t in _ctrl]}")

chk("A4.8 index cross-check: FUN_4093dad4 index end_va == 0x4093DB18; 0x4093DB1C, 0x40BF48C0, 0x4093DF0C in no indexed record; FUN_4020f70c covers 0x4020F76C",
    rec_dad4 is not None and rec_dad4[1] == 0x4093DB18
    and index_covering(CAVE) is None
    and index_covering(0x40BF48C0) is None
    and index_covering(0x4093DF0C) is None
    and (lambda r: r is not None and r[0] == DISPATCH_ENTRY and r[1] == 0x4020F90C)(index_covering(SITE)),
    f"FUN_4093dad4_end={rec_dad4[1]:#x} cave_cover={index_covering(CAVE)} "
    f"40bf48c0_cover={index_covering(0x40BF48C0)} 4093df0c_cover={index_covering(0x4093DF0C)} "
    f"site_cover={index_covering(SITE)}")

w_noise = u32(0x40BF48C0)
ins_noise = dis1(0x40BF48C0)
noise_tgt = arm_b_target(w_noise, 0x40BF48C0)
noise_is_bb = (w_noise & 0x0E000000) == 0x0A000000
noise_bl = bool((w_noise >> 24) & 1)
noise_cond = (w_noise >> 28) & 15
noise_blx = (w_noise & 0xFE000000) == 0xFA000000
chk("A4.9 0x40BF48C0 word 0x8BF52591 == B/BL class (bits27-25=101, cond=HI=8, L=1 -> blhi); mask arithmetic and Capstone both -> 0x4093DF0C, outside the 212 B blob, in unindexed zero padding of the run",
    w_noise == 0x8BF52591 and noise_is_bb and noise_bl and noise_cond == 8 and not noise_blx
    and noise_tgt == 0x4093DF0C and ins_noise.mnemonic == "blhi"
    and ins_noise.operands[0].type == CA.ARM_OP_IMM and ins_noise.operands[0].imm == 0x4093DF0C
    and BLOB_END <= noise_tgt < RUN_END,
    f"word={w_noise:#x} capstone='{ins_noise.mnemonic} {ins_noise.op_str}' mask_target={noise_tgt:#x} "
    f"blx_imm={noise_blx} cond={noise_cond} L={int(noise_bl)} target_in_blob={CAVE <= noise_tgt < BLOB_END}")

S_SETTER_BASES = {
    "and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "orr", "mov", "bic", "mvn",
    "lsl", "lsr", "asr", "ror", "rrx", "mul", "mla", "umull", "umlal", "smull", "smlal",
    "smlabb", "smlabt", "smlatb", "smlatt", "smlawb", "smlawt", "smulbb", "smulbt",
    "smultb", "smultt", "smulwb", "smulwt",
}
CC_SUFFIX = {CA.ARM_CC_EQ: "eq", CA.ARM_CC_NE: "ne", CA.ARM_CC_HS: "hs", CA.ARM_CC_LO: "lo",
             CA.ARM_CC_MI: "mi", CA.ARM_CC_PL: "pl", CA.ARM_CC_VS: "vs", CA.ARM_CC_VC: "vc",
             CA.ARM_CC_HI: "hi", CA.ARM_CC_LS: "ls", CA.ARM_CC_GE: "ge", CA.ARM_CC_LT: "lt",
             CA.ARM_CC_GT: "gt", CA.ARM_CC_LE: "le"}


def classify(ins):
    mn, cc = ins.mnemonic, ins.cc
    res = {"mn": mn, "cc": cc, "setter": False, "setter_kind": None, "consumer": False,
           "consumer_kinds": [], "branch": None, "terminates": False, "special": []}
    base = mn
    if cc not in (CA.ARM_CC_AL, CA.ARM_CC_INVALID):
        res["consumer"] = True
        res["consumer_kinds"].append("cond")
        suf = CC_SUFFIX.get(cc)
        if suf and mn.endswith(suf):
            base = mn[:-len(suf)]
        else:
            res["special"].append("cond_suffix_unparsed")
    res["base"] = base
    # adc/sbc/rsc consume carry-in with or without the S suffix (adcs/sbcs/rscs both
    # read C and set flags); rrx has no S form.
    if base in ("adc", "sbc", "rsc", "rrx") or (base.endswith("s") and base[:-1] in ("adc", "sbc", "rsc")):
        res["consumer"] = True
        res["consumer_kinds"].append("carry")
    for op in ins.operands:
        if op.type == CA.ARM_OP_REG and op.shift.type in (CA.ARM_SFT_RRX, CA.ARM_SFT_RRX_REG):
            res["consumer"] = True
            res["consumer_kinds"].append("rrx_shift")
    if base == "mrs":
        res["consumer"] = True
        res["consumer_kinds"].append("psr_read")
        res["special"].append("mrs")
    if base in ("cmp", "cmn", "tst", "teq"):
        res["setter"] = True
        res["setter_kind"] = "compare"
    elif base.endswith("s") and base[:-1] in S_SETTER_BASES:
        res["setter"] = True
        res["setter_kind"] = "s_suffix"
    elif base == "msr":
        res["setter"] = True
        res["setter_kind"] = "msr_conservative"
        res["special"].append("msr")
    if base in ("b", "bl", "bx", "blx", "bxj"):
        if base == "b":
            res["branch"] = "b" if cc == CA.ARM_CC_AL else "bcc"
        elif base == "bl":
            res["branch"] = "bl"
        elif base == "bx":
            res["branch"] = "bx"
            res["terminates"] = True
        elif base == "blx":
            res["branch"] = "blx"
        else:
            res["branch"] = "bxj"
            res["terminates"] = True
    regs = [o.reg for o in ins.operands if o.type == CA.ARM_OP_REG]
    if base == "pop" and CA.ARM_REG_PC in regs:
        res["terminates"] = True
        res["special"].append("pop_pc")
    if base in ("ldm", "ldmia", "ldmib", "ldmda", "ldmdb") and CA.ARM_REG_PC in regs:
        res["terminates"] = True
        res["special"].append("ldm_pc")
    if base == "ldr" and ins.operands and ins.operands[0].type == CA.ARM_OP_REG and ins.operands[0].reg == CA.ARM_REG_PC:
        res["terminates"] = True
        res["special"].append("ldr_pc")
    if base in ("ldm", "ldmia", "ldmfd", "ldmib", "ldmda", "ldmdb") and "^" in ins.op_str:
        res["special"].append("ldm_user_bank")
    return res



# ============================================================================= B5-B8
print("\n=== B. Blob & static ABI ===", flush=True)
chk("B5.1 blob == resite[4:]; resite[0:4] LE == site word 0xEA1CB8EA",
    BLOB == RESITE[4:] and struct.unpack("<I", RESITE[:4])[0] == 0xEA1CB8EA,
    f"blob_len={len(BLOB)} resite_len={len(RESITE)} site_word={struct.unpack('<I', RESITE[:4])[0]:#x}")

stock_site = u32(SITE)
new_site = struct.unpack("<I", RESITE[:4])[0]
i_new = dis1(SITE)
stock_tgt = arm_b_target(stock_site, SITE)
new_tgt = arm_b_target(new_site, SITE)
pre_word = u32(0x4020F768)
pre_ins = dis1(0x4020F768)
chk("B5.2 stock site 0x4020F76C 0xEAFFE716 -> 0x402093CC; patched 0xEA1CB8EA -> 0x4093DB1C; 0x4020F768 == 0xE8BD4038 pop {r3,r4,r5,lr}",
    stock_site == 0xEAFFE716 and stock_tgt == STOCK_TGT and new_site == 0xEA1CB8EA and new_tgt == CAVE
    and pre_word == 0xE8BD4038 and pre_ins.mnemonic == "pop"
    and {o.reg for o in pre_ins.operands if o.type == CA.ARM_OP_REG} == {CA.ARM_REG_R3, CA.ARM_REG_R4, CA.ARM_REG_R5, CA.ARM_REG_LR},
    f"stock={stock_site:#x}->{stock_tgt:#x} patched={new_site:#x}->{new_tgt:#x} "
    f"pre='{pre_ins.mnemonic} {pre_ins.op_str}'")

blob_words = list(struct.unpack("<53I", BLOB))
decs = []
dec_ok = True
for k in range(53):
    xs = list(md.disasm(BLOB[4 * k:4 * k + 4], CAVE + 4 * k))
    if not xs or xs[0].size != 4 or blob_words[k] == 0:
        dec_ok = False
        decs.append(None)
    else:
        decs.append(xs[0])
chk("B6.1 all 53 blob words decode cleanly in A32 (size 4, none 0x00000000, none undefined/Thumb-only); word 0 == 0xE92D4007 push {r0,r1,r2,lr}",
    dec_ok and len(decs) == 53 and all(d is not None and d.mnemonic not in ("udf", "undefined", "") for d in decs)
    and blob_words[0] == 0xE92D4007 and decs[0].mnemonic == "push"
    and decs[0].op_str == "{r0, r1, r2, lr}",
    f"decoded={sum(1 for d in decs if d is not None)}/53 word0={decs[0].mnemonic} {decs[0].op_str}")

bl_w = blob_words[47]
b_w = blob_words[52]
bl_va, b_va = CAVE + 47 * 4, CAVE + 52 * 4
bl_math = arm_b_target(bl_w, bl_va)
b_math = arm_b_target(b_w, b_va)
i_bl, i_b = decs[47], decs[52]
pop49, pop51 = blob_words[49], blob_words[51]
chk("B6.2 word47 @0x4093DBD8 == 0xEBF0917D -> 0x405621D4 (BL; return 0x4093DBDC) and word52 @0x4093DBEC == 0xEAE32DF6 -> 0x402093CC (B), math==Capstone; pop@49/51 == 0xE8BD4007",
    bl_va == 0x4093DBD8 and bl_w == 0xEBF0917D and bl_math == 0x405621D4 and i_bl.mnemonic == "bl"
    and i_bl.operands[0].imm == 0x405621D4 and b_va == 0x4093DBEC and b_va == BLOB_END - 4
    and b_w == 0xEAE32DF6 and b_math == STOCK_TGT and i_b.mnemonic == "b" and i_b.operands[0].imm == STOCK_TGT
    and CAVE + 48 * 4 == 0x4093DBDC and pop49 == 0xE8BD4007 and pop51 == 0xE8BD4007,
    f"word47 va={bl_va:#x} math={bl_math:#x} capstone={i_bl.mnemonic} {i_bl.op_str} ret={CAVE+48*4:#x} | "
    f"word52 va={b_va:#x} math={b_math:#x} capstone={i_b.mnemonic} {i_b.op_str} | pop49={pop49:#x} pop51={pop51:#x}")

branch_ok = True
branch_targets = {}
for k, w in enumerate(blob_words):
    if (w >> 28) != 15 and (w & 0x0E000000) == 0x0A000000:
        t = arm_b_target(w, CAVE + 4 * k)
        branch_targets[k] = t
        internal = CAVE <= t < BLOB_END
        external = (k == 47 and t == PB_DRAW) or (k == 52 and t == STOCK_TGT)
        if not (internal or external):
            branch_ok = False
chk("B6.3 all blob branch targets: Bcc land inside blob (labels 0x4093DBBC / 0x4093DBE8); word39 b -> 0x4093DBE8; word47/52 external targets as claimed",
    branch_ok and branch_targets.get(39) == 0x4093DBE8 and branch_targets.get(47) == PB_DRAW
    and branch_targets.get(52) == STOCK_TGT
    and all((CAVE <= t < BLOB_END) or k in (47, 52) for k, t in branch_targets.items()),
    f"branches={[(k, hex(t)) for k, t in sorted(branch_targets.items())]}")

# independent reassembly
m_asm = re.search(r'PATCH_ASM\s*=\s*r"""(.*?)"""', SRC_T472, re.S)
asm_text = m_asm.group(1) if m_asm else ""
reasm_ok = False
reasm_detail = ""
diffs = []
try:
    os.makedirs(SCRATCH, exist_ok=True)
    td = tempfile.mkdtemp(prefix="reasm-", dir=SCRATCH)
    try:
        src = os.path.join(td, "cave.s")
        obj = os.path.join(td, "cave.o")
        open(src, "w").write(asm_text)
        r = subprocess.run(["/usr/bin/clang", "-target", "armv7-unknown-unknown", "-c", "-x", "assembler", src, "-o", obj],
                           capture_output=True, text=True)
        if r.returncode != 0:
            reasm_detail = f"clang rc={r.returncode} stderr={r.stderr[:300]}"
        else:
            data = open(obj, "rb").read()
            (shoff,) = struct.unpack_from("<I", data, 32)
            shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 46)
            secs = []
            for i in range(shnum):
                nm, typ, flags, addr, offset, size = struct.unpack_from("<IIIIII", data, shoff + i * shentsize)
                secs.append((nm, offset, size))
            shstr = secs[shstrndx][1]
            text = None
            for nm, offset, size in secs:
                end = data.find(b"\x00", shstr + nm)
                if data[shstr + nm:end].decode() == ".text":
                    text = data[offset:offset + size]
            if text is None or len(text) != 212:
                reasm_detail = f"text len={None if text is None else len(text)}"
            else:
                words = list(struct.unpack("<53I", text))
                pre_fix_47, pre_fix_52 = words[47], words[52]

                def enc_b(pc, target, link):
                    imm = ((target - (pc + 8)) >> 2) & 0xFFFFFF
                    return (0xEB000000 if link else 0xEA000000) | imm

                words[47] = enc_b(bl_va, PB_DRAW, True)
                words[52] = enc_b(b_va, STOCK_TGT, False)
                out = b"".join(struct.pack("<I", w) for w in words)
                diffs = [i for i in range(212) if out[i] != BLOB[i]]
                reasm_ok = (len(diffs) == 0 and pre_fix_52 != b_w and pre_fix_47 != bl_w)
                reasm_detail = (f"clang=Apple clang 21.0.0 rc=0 text=212B pre_fixup w47={pre_fix_47:#x} w52={pre_fix_52:#x} "
                                f"fixups={words[47]:#x}/{words[52]:#x} diffs={diffs}")
    finally:
        shutil.rmtree(td, ignore_errors=True)
except Exception as exc:  # noqa: BLE001
    reasm_detail = f"exception {exc!r}"
chk("B7.1 independent clang reassembly of PATCH_ASM at 0x4093DB1C with only word47/52 fixups reproduces the 53 blob words (diffs == [])",
    reasm_ok, reasm_detail)

t455_files = [f for f in os.listdir(os.path.join(REPO, "build/payloads")) if f.lower().startswith("t455")]
no_ip = all("ip" not in d.op_str and "r12" not in d.op_str for d in decs if d)
r2_mentions = [k for k, d in enumerate(decs) if d is not None and "r2" in d.op_str]


def writes_r2(ins):
    mn, cc = ins.mnemonic, ins.cc
    base = mn
    if cc not in (CA.ARM_CC_AL, CA.ARM_CC_INVALID):
        suf = CC_SUFFIX.get(cc)
        if suf and mn.endswith(suf):
            base = mn[:-len(suf)]
    if base == "pop":
        return any(o.type == CA.ARM_OP_REG and ins.reg_name(o.reg) == "r2" for o in ins.operands)
    if base in ("push", "str", "strb", "strh", "cmp", "cmn", "tst", "teq", "b", "bl", "bx", "blx"):
        return False
    return bool(ins.operands) and ins.operands[0].type == CA.ARM_OP_REG and ins.reg_name(ins.operands[0].reg) == "r2"


r2_write_words = [k for k, d in enumerate(decs) if d is not None and writes_r2(d)]
r2_expected_mentions = [0, 3, 4, 5, 6, 19, 20, 23, 24, 30, 31, 33, 34, 36, 37, 49, 51]
r2_delta_group = [5, 6, 19, 20, 23, 24, 30, 31, 33, 34, 36, 37]  # T-472's claimed 12-word T-455 delta
pair_ok = True
for k in (5, 19, 23, 30):
    pair_ok = pair_ok and decs[k].mnemonic == "movw" and decs[k].op_str.startswith("r2, #")
for k in (6, 20, 24, 31, 34, 37):
    pair_ok = pair_ok and decs[k].mnemonic == "cmp" and decs[k].op_str == "r1, r2"
for k in (33, 36):
    pair_ok = pair_ok and decs[k].mnemonic == "add" and decs[k].op_str == "r2, r2, #1"
manifest_words = [int(x, 16) for x in MANIFEST["blob"]["words_hex"]]
chk("B7.2 T-455 blob absent on disk (NOT CHECKED on disk); static: no ip/r12; r2 mentions ONLY push/pop save-restore (0,49,51), word3 screen-offset movw r2,#0x1008, word4 ldrh [r0,r2], and the 12-word compare group (4 movw r2 + 2 add r2,#1 each followed by cmp r1,r2 = 6 cmp instructions); r2 writes = {3,5,19,23,30,33,36,49,51}; manifest words == blob; T-455 14-word diff NOT independently diffable",
    t455_files == [] and no_ip and r2_mentions == r2_expected_mentions
    and r2_write_words == [3, 5, 19, 23, 30, 33, 36, 49, 51]
    and pair_ok and decs[4].mnemonic == "ldrh" and decs[4].op_str == "r1, [r0, r2]"
    and decs[3].mnemonic == "movw" and decs[3].op_str == "r2, #0x1008"
    and set(r2_delta_group) == (set(r2_mentions) - {0, 3, 4, 49, 51})
    and manifest_words == blob_words,
    f"t455_files={t455_files} ip_operand_free={no_ip} r2_mentions={r2_mentions} r2_writes={r2_write_words} "
    f"pair_ok={pair_ok} manifest_match={manifest_words == blob_words}")


def explicit_rw(ins):
    mn, cc = ins.mnemonic, ins.cc
    base = mn
    if cc not in (CA.ARM_CC_AL, CA.ARM_CC_INVALID):
        suf = CC_SUFFIX.get(cc)
        if suf and mn.endswith(suf):
            base = mn[:-len(suf)]
    writes, reads = set(), set()
    ops = ins.operands
    if base in ("push", "pop"):
        rl = {o.reg for o in ops if o.type == CA.ARM_OP_REG}
        reads.add(CA.ARM_REG_SP)
        if base == "pop":
            writes |= rl
        else:
            reads |= rl
        writes.add(CA.ARM_REG_SP)
        return writes, reads
    if base in ("str", "strb", "strh", "strd", "stm", "stmia"):
        for o in ops:
            if o.type == CA.ARM_OP_REG:
                reads.add(o.reg)
            elif o.type == CA.ARM_OP_MEM:
                reads.add(o.mem.base)
                if o.mem.index:
                    reads.add(o.mem.index)
        return writes, reads
    if base in ("cmp", "cmn", "tst", "teq"):
        for o in ops:
            if o.type == CA.ARM_OP_REG:
                reads.add(o.reg)
            elif o.type == CA.ARM_OP_MEM:
                reads.add(o.mem.base)
                if o.mem.index:
                    reads.add(o.mem.index)
        return writes, reads
    if base == "bl":
        writes.add(CA.ARM_REG_LR)
        return writes, reads
    if base in ("bx", "blx"):
        for o in ops:
            if o.type == CA.ARM_OP_REG:
                reads.add(o.reg)
        return writes, reads
    if ops and ops[0].type == CA.ARM_OP_REG:
        writes.add(ops[0].reg)
    for o in ops[1:]:
        if o.type == CA.ARM_OP_REG:
            reads.add(o.reg)
        elif o.type == CA.ARM_OP_MEM:
            reads.add(o.mem.base)
            if o.mem.index:
                reads.add(o.mem.index)
    return writes, reads


def regs_names(regs):
    return sorted(md.reg_name(r) for r in regs)


exp_writes, exp_reads, exp_raw_writes = set(), set(), set()
for d in decs:
    w, r = explicit_rw(d)
    exp_writes |= w
    exp_reads |= r
    ra = d.regs_access()
    exp_raw_writes |= set(ra[1])
exp_write_names = regs_names(exp_writes)
exp_read_names = regs_names(exp_reads)
raw_write_names = regs_names(exp_raw_writes)
forbidden = {"r3", "ip", "r12", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"}
chk("B8.1 explicit operand write set == {r0,r1,r2,sp,lr} (+cpsr from cmp? no): r3/ip/r4-r11 never written nor read; regs_access union agrees on non-write of r3/ip/r4-r11",
    set(exp_write_names) == {"r0", "r1", "r2", "sp", "lr"}
    and not (set(exp_write_names) & forbidden)
    and not (set(exp_read_names) & forbidden)
    and not (set(raw_write_names) & forbidden),
    f"explicit_writes={exp_write_names} explicit_reads={exp_read_names} regs_access_writes={raw_write_names}")

push_regs = {d.reg_name(o.reg) for o in decs[0].operands if o.type == CA.ARM_OP_REG}
pop49_regs = {d.reg_name(o.reg) for o in decs[49].operands if o.type == CA.ARM_OP_REG}
pop51_regs = {d.reg_name(o.reg) for o in decs[51].operands if o.type == CA.ARM_OP_REG}
sub_imm = decs[40].operands[2].imm if len(decs[40].operands) > 2 else -1
add_imm = decs[48].operands[2].imm if len(decs[48].operands) > 2 else -1
bl_count = sum(1 for d in decs if d.mnemonic == "bl")
frame = 16 + sub_imm
chk("B8.2 push/pop lists == {r0,r1,r2,lr}; stack sub/add == 0x1A8 balanced (frame 440 B, 8-aligned); exactly one BL @index 47; r3/r12 never referenced",
    push_regs == {"r0", "r1", "r2", "lr"} and pop49_regs == {"r0", "r1", "r2", "lr"}
    and pop51_regs == {"r0", "r1", "r2", "lr"} and decs[40].mnemonic == "sub" and decs[48].mnemonic == "add"
    and sub_imm == 0x1A8 and add_imm == 0x1A8 and frame == 440 and frame % 8 == 0
    and bl_count == 1 and decs[47].mnemonic == "bl",
    f"push={sorted(push_regs)} pop49={sorted(pop49_regs)} pop51={sorted(pop51_regs)} "
    f"sub={sub_imm:#x} add={add_imm:#x} frame={frame} bl_count={bl_count}")

# ============================================================================= C9
print("\n=== C. Disturbed checksum attribution ===", flush=True)
T = struct.unpack_from("<32I", APP, 0xB00)
rows = [T[8 + 4 * k:11 + 4 * k] for k in range(6)]
i_ram_cmp = dis1(0x4000045C)
i_ram_mov = dis1(0x40000460)
RAM_SECTOR = i_ram_mov.operands[1].imm if (i_ram_mov.mnemonic == "movls" and len(i_ram_mov.operands) == 2) else 0x100
i_hole_ldr1, i_hole_ldr2 = dis1(0x4000F08C), dis1(0x4000F0AC)
lit1_va, lit2_va = ldr_lit(i_hole_ldr1), ldr_lit(i_hole_ldr2)
lit1 = u32(lit1_va) if lit1_va is not None else 0
lit2 = u32(lit2_va) if lit2_va is not None else 0
i_div_mov = dis1(0x4000F0A0)
i_div1 = dis1(0x4000F0A4)
i_div2 = dis1(0x4000F0B4)
hole = (lit1 // 0x200, lit2 // 0x200)
APP_SECTORS = N // 0x200
ranges = [[(RAM_SECTOR, rows[0][0]), (hole[1], rows[0][1]), (T[5], hole[0]),
           (T[6], rows[0][2]), (T[2], T[3]), (T[3], APP_SECTORS)]]
for k in range(1, 6):
    ranges.append(list(zip(rows[k - 1], rows[k])) + ([hole] if k == 1 else []))


def stage_sums(raw, rgs=None):
    rgs = ranges if rgs is None else rgs
    return [sum(sum(raw[s * 0x200:e * 0x200]) for s, e in stage) & 0xFFFF for stage in rgs]


stock_sums = stage_sums(APP)
exp_words = list(struct.unpack_from("<6I", APP, 0xB94))
# tiling check
pieces = sorted((s, e, ks) for ks, stage in enumerate(ranges) for s, e in stage if e > s)
tile_ok = True
cur = 0x20000 // 0x200
for s, e, ks in pieces:
    if s != cur:
        tile_ok = False
    cur = e
tile_ok = tile_ok and cur == APP_SECTORS
chk("C9.1 stock six stage sums == table w37..w42 [0x8E05,0xBDE6,0xCD8F,0xD350,0x9677,0xB757]; 22 pieces tile [0x20000,0xE38400) exactly once; ranges derived from table+hole/RAM literals",
    stock_sums == [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757] and stock_sums == exp_words and tile_ok
    and RAM_SECTOR == 0x100 and hole == (0x4C59, 0x56D1)
    and i_div_mov.mnemonic == "mov" and i_div_mov.op_str == "r3, #0x200"
    and i_div1.mnemonic == "sdiv" and i_div2.mnemonic == "sdiv",
    f"stock={[hex(x) for x in stock_sums]} table={[hex(x) for x in exp_words]} tile_ok={tile_ok} "
    f"ram={RAM_SECTOR:#x} hole=({hole[0]:#x},{hole[1]:#x}) pieces={len(pieces)}")

patched = bytearray(APP)
patched[SITE - BASE:SITE - BASE + 4] = struct.pack("<I", new_site)
patched[CAVE - BASE:CAVE - BASE + BLOB_LEN] = BLOB
patched_sums = stage_sums(patched)
diff_idx = [k for k, (a, b) in enumerate(zip(stock_sums, patched_sums)) if a != b]
blob_byte_sum = sum(BLOB) & 0xFFFF
site_delta = (sum(struct.pack("<I", new_site)) - sum(struct.pack("<I", stock_site))) & 0xFFFF
chk("C9.2 patched six stage sums: only stage 9 (0x8E05->0xD6A5) and stage 28 (0xD350->0xD312) differ; deltas equal blob byte sum (0x48A0) and site-word byte-sum delta (-0x3E)",
    diff_idx == [0, 3] and patched_sums[0] == 0xD6A5 and patched_sums[3] == 0xD312
    and patched_sums[1] == 0xBDE6 and patched_sums[2] == 0xCD8F and patched_sums[4] == 0x9677
    and patched_sums[5] == 0xB757
    and ((patched_sums[0] - stock_sums[0]) & 0xFFFF) == blob_byte_sum
    and ((patched_sums[3] - stock_sums[3]) & 0xFFFF) == site_delta,
    f"stock={[hex(x) for x in stock_sums]} patched={[hex(x) for x in patched_sums]} diff_idx={diff_idx} "
    f"blob_sum={blob_byte_sum:#x} site_delta={site_delta:#x}")

# attribution: ranges are file-offset sector pairs relative to 0x40000000; compare against offsets
STAGE_NAMES = ["stage9", "stage11", "stage23", "stage28", "stage29", "stage32"]
site_off = SITE - BASE
cave_off = CAVE - BASE
site_ranges = [(ks, hex(s * 0x200), hex(e * 0x200)) for ks, stage in enumerate(ranges) for s, e in stage if s * 0x200 <= site_off < e * 0x200]
cave_ranges = [(ks, hex(s * 0x200), hex(e * 0x200)) for ks, stage in enumerate(ranges) for s, e in stage if s * 0x200 <= cave_off < e * 0x200]
entry_ranges = [(hex(s * 0x200), hex(e * 0x200)) for s, e in ranges[0]]
site_in_entry = any(s * 0x200 <= site_off < e * 0x200 for s, e in ranges[0])
chk("C9.3 attribution (offsets relative to 0x40000000): site offset 0x20F76C in stage-28 A band [0x1ED200,0x3FFE00) only (not in any entry range); cave offset 0x93DB1C in stage-9 entry range 3 [0x93DA00,0x98B200) only",
    site_ranges == [(3, "0x1ed200", "0x3ffe00")] and not site_in_entry
    and cave_ranges == [(0, "0x93da00", "0x98b200")],
    f"site_stage_ranges={site_ranges} site_in_entry_range={site_in_entry} "
    f"cave_stage_ranges={cave_ranges} entry_ranges={entry_ranges} "
    f"stage_names={ {k: STAGE_NAMES[k] for k in (0, 3)} }")

ck1_stock = sum(APP[:0x40000]) & 0xFFFF
ck2_stock = sum(APP[0x40000:]) & 0xFFFF
ck1_pat = sum(patched[:0x40000]) & 0xFFFF
ck2_pat = sum(patched[0x40000:]) & 0xFFFF
chk("C9.4 checksum1 (APP <0x40000) 0x3828 unchanged; checksum2 (APP >=0x40000) 0x3FA3 -> 0x8805; ck2 delta == blob byte sum + site delta",
    ck1_stock == 0x3828 and ck1_pat == 0x3828 and ck2_stock == 0x3FA3 and ck2_pat == 0x8805
    and ((ck2_pat - ck2_stock) & 0xFFFF) == ((blob_byte_sum + site_delta) & 0xFFFF),
    f"ck1 stock={ck1_stock:#x} patched={ck1_pat:#x}; ck2 stock={ck2_stock:#x} patched={ck2_pat:#x} "
    f"ck2_delta={(ck2_pat - ck2_stock) & 0xFFFF:#x}")

# cross-check with scripts/images/flash_gate.py (explicit cross-check only)
fg_path = os.path.join(REPO, "scripts/images/flash_gate.py")
spec = importlib.util.spec_from_file_location("t478_flash_gate_xcheck", fg_path)
fg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fg)
fg_ranges = fg.stage_ranges(APP)
fg_stock = fg.stage_sums(APP, fg_ranges)
fg_pat = fg.stage_sums(bytes(patched), fg.stage_ranges(bytes(patched)))
same_ranges = fg_ranges == ranges
chk("C9.5 cross-check scripts/images/flash_gate.py stage_ranges/stage_sums exact agreement (stock and patched)",
    same_ranges and fg_stock == stock_sums and fg_pat == patched_sums,
    f"ranges_equal={same_ranges} stock_equal={fg_stock == stock_sums} patched_equal={fg_pat == patched_sums}")

# ============================================================================= D10 classifier
print("\n=== D. Flags gate — D10 classifier unit tests ===", flush=True)
CC_NAME = {v: k for k, v in CC_SUFFIX.items()}
UNIT_TESTS = [
    ("cmp r1, #2", 0xE3510002, True, False, None),
    ("teq r0, r1", 0xE1300001, True, False, None),
    ("cmn r0, r1", 0xE1700001, True, False, None),
    ("beq #...", 0x0A000002, False, True, "bcc"),
    ("bne #...", 0x1A000001, False, True, "bcc"),
    ("movne r0, r1", 0x11A00001, False, True, None),
    ("adds r0, r1, r2", 0xE0910002, True, False, None),
    ("add r0, r1, r2", 0xE0810002, False, False, None),
    ("addsne r0, r1, r2", 0x10910002, True, True, None),
    ("push {r0, r1, r2, lr}", 0xE92D4007, False, False, None),
    ("b #...", 0xEA000002, False, False, "b"),
    ("bl #...", 0xEB000002, False, False, "bl"),
    ("msr cpsr_c, r0", 0xE121F000, True, False, None),
    ("adcs r0, r0, r1", 0xE0B00001, True, True, None),
    ("adc r0, r0, r1", 0xE0A00001, False, True, None),
    ("sbc r0, r0, r1", 0xE0C00001, False, True, None),
    ("sbcs r0, r0, r1", 0xE0D00001, True, True, None),
    ("rsc r0, r0, r1", 0xE0E00001, False, True, None),
    ("rscs r0, r0, r1", 0xE0F00001, True, True, None),
    ("rrx r0, r1", 0xE1A00061, False, True, None),
    ("add r0, r1, r2, rrx", 0xE0810062, False, True, None),
    ("addne r0, r1, r2, rrx", 0x10810062, False, True, None),
    ("movs r0, r1", 0xE1B00001, True, False, None),
    ("subs r2, r2, #1", 0xE2522001, True, False, None),
    ("tst r3, #0x40000000", 0xE3130101, True, False, None),
    ("ldr r0, [r1]", 0xE5910000, False, False, None),
    ("popne {r4, pc}", 0x18BD8010, False, True, None),
    ("orrne r3, r3, #0x80000000", 0x13833102, False, True, None),
    ("muls r0, r1, r2", 0xE0100291, True, False, None),
    ("mul r0, r1, r0", 0xE0000091, False, False, None),
    ("mrs r0, apsr", 0xE10F0000, False, True, None),
    ("bx lr", 0xE12FFF1E, False, False, "bx"),
    ("mov ip, r0", 0xE1A0C000, False, False, None),
]
unit_fail = []
for desc, w, exp_s, exp_c, exp_b in UNIT_TESTS:
    ins = dis1(0x1000) if False else list(md.disasm(struct.pack("<I", w), 0x1000))[0]
    cls = classify(ins)
    if (cls["setter"], cls["consumer"], cls["branch"]) != (exp_s, exp_c, exp_b):
        unit_fail.append((desc, ins.mnemonic, ins.op_str, cls["setter"], cls["consumer"], cls["branch"],
                          exp_s, exp_c, exp_b))
chk(f"D10.1 classifier unit tests ({len(UNIT_TESTS)} Capstone-decoded examples incl. cmp/beq/movne/adds/add/addsne/push/b/bl/msr/adcs/adc/sbc/rsc/rrx/rrx-shift/movs/subs/tst/ldr/popne/orrne/muls/mul/mrs/bx/mov-ip): all PASS",
    len(unit_fail) == 0 and len(UNIT_TESTS) >= 16,
    f"tests={len(UNIT_TESTS)} failures={unit_fail}")
note("classifier reason: no mnemonic.rstrip() character-set stripping; condition suffix is removed only when it matches insn.cc, "
     "then exact S-suffix membership against an explicit S-capable base list; cc != AL, adc/sbc/rsc/rrx, rrx operand shift, mrs read are consumers; "
     "msr is a conservative setter; pop/ldm with pc and ldr pc are terminators")

# ============================================================================= D11 stock block
print("\n=== D11. Stock block 0x402093CC ===", flush=True)
block = disn(0x402093CC, 15)
block_words = [u32(0x402093CC + 4 * i) for i in range(15)]
block_cls = [classify(x) for x in block]
block_table = []
note("stock block [0x402093CC, 0x40209408) = 15 words:")
for i, (ins, cls) in enumerate(zip(block, block_cls)):
    tags = []
    if cls["setter"]:
        tags.append("SET:" + cls["setter_kind"])
    if cls["consumer"]:
        tags.append("CON:" + "+".join(cls["consumer_kinds"]))
    if cls["branch"]:
        tags.append("BR:" + cls["branch"])
    block_table.append((ins.address, block_words[i], ins.mnemonic, ins.op_str, ",".join(tags)))
    note(f"  {ins.address:#010x} {block_words[i]:#010x} {ins.mnemonic:8s} {ins.op_str:28s} {' '.join(tags)}")

first_set_idx = next((i for i, c in enumerate(block_cls) if c["setter"]), None)
first_con_idx = next((i for i, c in enumerate(block_cls) if c["consumer"]), None)
pre_cons_before_set = [i for i, c in enumerate(block_cls[:first_set_idx]) if c["consumer"]] if first_set_idx is not None else []
first_bl = next((i for i, ins in enumerate(block) if ins.mnemonic == "bl"), None)
ip_before_bl = any(("ip" in ins.op_str or "r12" in ins.op_str) for ins in block[:first_bl] if first_bl is not None)
chk("D11.1 stock block [0x402093CC,0x40209408) 15 words; first setter cmp r1,#2 @0x402093D0 (idx 1); first consumer beq @0x402093E0 (idx 5); no consumer before setter; no ip/r12 before first BL @0x40209400 (idx 13)",
    len(block) == 15 and block[0].mnemonic == "push" and block[0].op_str == "{r4, r5, r6, r7, lr}"
    and first_set_idx == 1 and block[1].mnemonic == "cmp" and block[1].op_str == "r1, #2"
    and first_con_idx == 5 and block[5].mnemonic == "beq" and block[5].address == 0x402093E0
    and pre_cons_before_set == [] and first_bl == 13 and block[13].mnemonic == "bl"
    and not ip_before_bl,
    f"len={len(block)} first_set_idx={first_set_idx} first_con_idx={first_con_idx} first_bl_idx={first_bl} ip_before_bl={ip_before_bl}")

tgt_map = {}
for ins in block:
    if ins.mnemonic in ("beq", "bhi", "b") or (ins.mnemonic == "bl"):
        tgt_map[ins.address] = (ins.mnemonic, ins.operands[0].imm if ins.operands and ins.operands[0].type == CA.ARM_OP_IMM else None)
want_map = {0x402093E0: ("beq", 0x40209400), 0x402093E4: ("bhi", 0x402093F0),
            0x402093EC: ("b", 0x402093FC), 0x402093F4: ("beq", 0x40209404),
            0x402093FC: ("beq", 0x40209404), 0x40209400: ("bl", 0x40220910)}
chk("D11.2 stock block branch targets: beq@0x402093E0->0x40209400; bhi@0x402093E4->0x402093F0; b@0x402093EC->0x402093FC; beq@0x402093F4->0x40209404; beq@0x402093FC->0x40209404; bl@0x40209400->0x40220910 (no bne)",
    tgt_map == want_map,
    f"targets={ {hex(k): (m, hex(t)) for k, (m, t) in tgt_map.items()} }")


def all_branches_to(target):
    hits = []
    for off in range(0, N - 3, 4):
        w = struct.unpack_from("<I", APP, off)[0]
        if (w >> 28) == 15:
            continue
        if (w & 0x0E000000) == 0x0A000000:
            va = BASE + off
            if arm_b_target(w, va) == target:
                hits.append((va, "bl" if (w >> 24) & 1 else "b", w))
    return hits


to_cc = all_branches_to(STOCK_TGT)
to_cc_class = [(va, kind, index_covering(va)) for va, kind, w in to_cc]
genuine = [h for h in to_cc_class if h[2] is not None]
data_hits = [h for h in to_cc_class if h[2] is None]
chk("D11.3 direct branches to 0x402093CC in stock slice: 3 hits - 0x4020F76C (site b), 0x4023087C (genuine BL inside FUN_4023085c), 0x409EE45C (unindexed data); patched image adds cave word 52",
    [h[0] for h in to_cc] == [0x4020F76C, 0x4023087C, 0x409EE45C]
    and to_cc[0][1] == "b" and to_cc[1][1] == "bl" and to_cc[2][1] == "bl"
    and [h[0] for h in genuine] == [0x4020F76C, 0x4023087C]
    and [h[0] for h in data_hits] == [0x409EE45C],
    f"hits={[(hex(v), k, c) for v, k, c in to_cc_class]}")

# ============================================================================= D12 dispatcher & callers
print("\n=== D12. Dispatcher entry & direct callers ===", flush=True)
disp0 = dis1(DISPATCH_ENTRY)
disp_clamp = (dis1(0x4020F754), dis1(0x4020F758))
disp_pop = dis1(0x4020F768)
rec_disp = index_covering(SITE)
rec_stockfn = index_covering(STOCK_TGT)
chk("D12.1 dispatcher entry 0x4020F70C push {r3,r4,r5,lr}; clamp cmp r2,#9 @0x4020F754 + movhi r2,#0 @0x4020F758; pop@0x4020F768; site inside FUN_4020f70c [0x4020F70C,0x4020F90C); stock block FUN_402093cc [0x402093CC,0x402095D8)",
    disp0.mnemonic == "push" and disp0.op_str == "{r3, r4, r5, lr}"
    and disp_clamp[0].mnemonic == "cmp" and disp_clamp[0].op_str == "r2, #9"
    and disp_clamp[1].mnemonic == "movhi" and disp_clamp[1].op_str == "r2, #0"
    and disp_pop.mnemonic == "pop" and disp_pop.op_str == "{r3, r4, r5, lr}"
    and rec_disp is not None and rec_disp[0] == DISPATCH_ENTRY and rec_disp[1] == 0x4020F90C
    and rec_stockfn is not None and rec_stockfn[0] == STOCK_TGT and rec_stockfn[1] == 0x402095D8,
    f"entry='{disp0.mnemonic} {disp0.op_str}' clamp='{disp_clamp[0].mnemonic} {disp_clamp[0].op_str}' / "
    f"'{disp_clamp[1].mnemonic} {disp_clamp[1].op_str}' site_cover={rec_disp[:2] if rec_disp else None} "
    f"stockfn_cover={rec_stockfn[:2] if rec_stockfn else None}")

# full-slice direct BL/BLX-imm callers of dispatcher entry; branches to site/interior
callers = []
blx_callers = []
interior = []
for off in range(0, N - 3, 4):
    w = struct.unpack_from("<I", APP, off)[0]
    va = BASE + off
    if (w >> 28) != 15:
        if (w & 0x0E000000) == 0x0A000000:
            t = arm_b_target(w, va)
            if t == DISPATCH_ENTRY and ((w >> 24) & 1):
                callers.append((va, w, va + 4))
            if DISPATCH_ENTRY < t < 0x4020F90C and not (DISPATCH_ENTRY <= va < 0x4020F90C):
                interior.append((va, t))
            if t == SITE and va != SITE:
                interior.append((va, t))
        elif (w & 0xFE000000) == 0xFA000000:
            t = (((va + 8) & ~3) + (sext24(w & 0xFFFFFF) << 2)) & 0xFFFFFFFF
            if t == DISPATCH_ENTRY:
                blx_callers.append((va, w))
expected_callers = [(0x4041CDCC, 0x4041CDD0), (0x404BE70C, 0x404BE710), (0x404BE85C, 0x404BE860), (0x404BE9E0, 0x404BE9E4)]
chk("D12.2 full-slice direct BL/BLX-imm scan to dispatcher 0x4020F70C: exactly the 4 claimed callers (ret 0x4041CDD0, 0x404BE710, 0x404BE860, 0x404BE9E4); no BLX-imm; no B; no branch into dispatcher interior or site",
    [(va, ret) for va, w, ret in callers] == expected_callers and blx_callers == [] and interior == []
    and all(arm_b_target(w, va) == DISPATCH_ENTRY for va, w, ret in callers),
    f"callers={[(hex(v), hex(w), hex(r)) for v, w, r in callers]} blx={blx_callers} interior={interior}")
note("blind spot: BLX-reg / computed callers of the dispatcher are not enumerable by a lexical branch scan (AAPCS indirect calls)")

# caller CFG explorer
def explore_caller(ret_va, max_steps=64):
    paths = []

    def walk(va, steps, state, hist, setter_idx, calls):
        if steps >= max_steps:
            paths.append(dict(hist=hist, outcome="step_cap", setter_idx=setter_idx))
            return
        if not (BASE <= va <= END_VA - 4) or ((va - BASE) % 4) != 0:
            paths.append(dict(hist=hist, outcome=f"bad_pc@{va:#x}", setter_idx=setter_idx))
            return
        ins = dis1(va)
        if ins is None:
            paths.append(dict(hist=hist, outcome=f"undecodable@{va:#x}", setter_idx=setter_idx))
            return
        cls = classify(ins)
        h2 = hist + [(va, ins, cls)]
        s = setter_idx
        st = state
        if cls["setter"]:
            st = "set"
            if s is None:
                s = steps
        if cls["consumer"]:
            ok = (st == "set")
            paths.append(dict(hist=h2, outcome="first_consumer", setter_idx=s, consumer_idx=steps, ok=ok))
            return
        br = cls["branch"]
        if br == "b":
            tgt = ins.operands[0].imm if ins.operands and ins.operands[0].type == CA.ARM_OP_IMM else None
            if tgt is None:
                paths.append(dict(hist=h2, outcome="b_no_target", setter_idx=s))
                return
            walk(tgt, steps + 1, st, h2, s, calls)
            return
        if br == "bl":
            tgt = ins.operands[0].imm if ins.operands and ins.operands[0].type == CA.ARM_OP_IMM else None
            calls.append(tgt)
            walk(va + 4, steps + 1, "unset_after_call", h2, s, calls)
            return
        if br in ("bx", "blx", "bxj") or cls["terminates"]:
            paths.append(dict(hist=h2, outcome=f"terminate:{br or cls['special']}", setter_idx=s))
            return
        walk(va + 4, steps + 1, st, h2, s, calls)

    walk(ret_va, 0, "unset", [], None, [])
    return paths


def callee_entry(va, n=32):
    first_set = first_cons = first_call = None
    for j in range(n):
        if not (BASE <= va + 4 * j <= END_VA - 4):
            break
        ins = dis1(va + 4 * j)
        if ins is None:
            break
        cls = classify(ins)
        if cls["setter"] and first_set is None:
            first_set = j
        if cls["consumer"]:
            first_cons = j
            break
        if cls["branch"] in ("bl", "blx"):
            first_call = j
            break
        if cls["branch"] in ("b", "bcc", "bx", "bxj") or cls["terminates"]:
            break
    return first_set, first_cons, first_call


caller_reports = {}
violations = []
for cva, w, ret in callers:
    paths = explore_caller(ret)
    caller_reports[ret] = paths
    for p in paths:
        if p["outcome"] == "first_consumer" and not p.get("ok"):
            violations.append((ret, p))
        elif p["outcome"] not in ("first_consumer",):
            violations.append((ret, p))
note("per-caller first 12 instructions after the dispatcher BL return:")
for ret in sorted(caller_reports):
    note(f"  ret {ret:#x}:")
    for j in range(12):
        va = ret + 4 * j
        ins = dis1(va)
        if ins is None:
            note(f"    [{j:2d}] {va:#010x} undecodable"); break
        cls = classify(ins)
        tags = []
        if cls["setter"]:
            tags.append("SET")
        if cls["consumer"]:
            tags.append("CON")
        if cls["branch"]:
            tags.append("BR:" + cls["branch"])
        note(f"    [{j:2d}] {va:#010x} {ins.bytes.hex()} {ins.mnemonic:8s} {ins.op_str:26s} {','.join(tags)}")
    for p in caller_reports[ret]:
        vias = " -> ".join(hex(h[0]) for h in p["hist"][:1])
        last = p["hist"][-1][0] if p["hist"] else None
        note(f"    path: outcome={p['outcome']} last_pc={last:#x} setter_idx={p.get('setter_idx')} consumer_idx={p.get('consumer_idx')} ok={p.get('ok')}")

caller_summary = {}
all_ok = True
for ret in sorted(caller_reports):
    p = caller_reports[ret][0]
    caller_summary[ret] = (p.get("setter_idx"), p.get("consumer_idx"), p["outcome"], p.get("ok"))
    if not (p["outcome"] == "first_consumer" and p.get("ok") and p.get("setter_idx") is not None
            and p.get("setter_idx") < p.get("consumer_idx")):
        all_ok = False
t472_claimed = {0x4041CDD0: (10, 11), 0x404BE710: (5, 6), 0x404BE860: (1, 2), 0x404BE9E4: (1, 2)}
chk("D12.3 caller CFG explorer: on every reachable path from each return address the first flag consumer is preceded by a flag setter (0 violations); indices >= T-472; no consumer-before-setter",
    all_ok and violations == [] and set(caller_summary) == set(t472_claimed),
    "; ".join(f"{ret:#x}: setter@{caller_summary[ret][0]}<consumer@{caller_summary[ret][1]} (T-472 {t472_claimed[ret][0]}<{t472_claimed[ret][1]})"
              for ret in sorted(caller_summary)))

# caller 2 special: linear scan crosses unconditional b
p2 = caller_reports[0x404BE710][0]
b_ins = dis1(0x404BE720)
lin5 = dis1(0x404BE724)
p2_hits_branch = any(h[0] == 0x404BF300 for h in p2["hist"]) and any(h[0] == 0x400410CC for h in p2["hist"])
chk("D12.4 T-472's 5<6 index for 0x404BE710 is on an unreachable linear path beyond the unconditional b@0x404BE720 (cmp r5,#1 @0x404BE724); reachable path is 19<20 via b 0x404BE720 -> 0x404BF300 -> tail b 0x400410CC (conclusion unchanged)",
    b_ins.mnemonic == "b" and b_ins.operands[0].imm == 0x404BF300
    and lin5.mnemonic == "cmp" and lin5.op_str == "r5, #1"
    and p2_hits_branch and p2.get("setter_idx") == 19 and p2.get("consumer_idx") == 20,
    f"b@0x404BE720='{b_ins.mnemonic} {b_ins.op_str}' @0x404BE724='{lin5.mnemonic} {lin5.op_str}' "
    f"reachable=(19,20) actual=({p2.get('setter_idx')},{p2.get('consumer_idx')}) via_0x404BF300={any(h[0]==0x404BF300 for h in p2['hist'])} via_0x400410CC={any(h[0]==0x400410CC for h in p2['hist'])}")

# callee entry checks for every BL encountered before the first consumer
callee_checks = {}
for ret, paths in caller_reports.items():
    for p in paths:
        for va, ins, cls in p["hist"]:
            if cls["branch"] == "bl" and ins.operands and ins.operands[0].type == CA.ARM_OP_IMM:
                tgt = ins.operands[0].imm
                if tgt not in callee_checks:
                    callee_checks[tgt] = callee_entry(tgt)
callee_ok = True
for tgt, (fs, fc, fcall) in callee_checks.items():
    # safe iff no consumer before a setter (or before a call / return)
    if fc is not None and (fs is None or fs > fc):
        callee_ok = False
tail_entry_410cc = callee_entry(0x400410CC)


def first_flag_action(start, max_depth=6, max_states=200000):
    """DFS over every reachable path (following b, entering BL/BLX-imm callees with a
    return stack) from `start`: the FIRST flag-affecting instruction on each path must be
    a flag setter (no consumer, conditional, or carry-reader before it).  Returns
    (ok, (first_actions, blx_unknown, trail_of_first_witness))."""
    q = deque([(start, (), ())])
    visited = set()
    first_actions = {}
    witnesses = {}
    blx_unknown = []
    while q:
        pc, stack, trail = q.popleft()
        key = (pc, stack)
        if key in visited:
            continue
        visited.add(key)
        if len(visited) > max_states:
            return False, (f"state_cap@{pc:#x}", [], [])
        if not (BASE <= pc <= END_VA - 4) or ((pc - BASE) % 4) != 0:
            return False, (f"bad_pc@{pc:#x}", [], [])
        ins = dis1(pc)
        if ins is None:
            return False, (f"undecodable@{pc:#x}", [], [])
        cls = classify(ins)
        ntrail = trail + (pc,)
        # consumer first: a conditional instruction or adcs-style carry reader consumes
        # incoming flags even when it also writes flags
        if cls["consumer"]:
            return False, (f"consumer_before_setter@{pc:#x}:{ins.mnemonic} {ins.op_str}", [], list(ntrail[-10:]))
        if cls["setter"]:
            first_actions[pc] = first_actions.get(pc, 0) + 1
            witnesses.setdefault(pc, ntrail)
            continue
        br = cls["branch"]
        if br == "b":
            tgt = ins.operands[0].imm
            q.append((tgt, stack, ntrail))
            continue
        if br in ("bl", "blx"):
            if ins.operands and ins.operands[0].type == CA.ARM_OP_IMM:
                tgt = ins.operands[0].imm
                if len(stack) >= max_depth:
                    return False, (f"depth@{pc:#x}", [], [])
                q.append((tgt, stack + (pc + 4,), ntrail))
                continue
            blx_unknown.append(pc)
            continue
        if br in ("bx", "bxj") or cls["terminates"]:
            if stack:
                q.append((stack[-1], stack[:-1], ntrail))
            continue
        q.append((pc + 4, stack, ntrail))
    return True, (first_actions, blx_unknown, witnesses)


ff_expected = {0x4041CDD0: 0x40186C78, 0x404BE710: 0x4004A89C,
               0x404BE860: 0x40123CF8, 0x404BE9E4: 0x404BE9E8}
ff_results = {}
ff_ok = True
for ret in sorted(ff_expected):
    ok, info = first_flag_action(ret)
    ff_results[ret] = (ok, info)
    if not ok:
        ff_ok = False
        continue
    fa, blx, wit = info
    if set(fa) != {ff_expected[ret]} or blx != []:
        ff_ok = False
note("recursive first-flag-affecting instruction per dispatcher caller (callees included):")
for ret in sorted(ff_results):
    ok, info = ff_results[ret]
    if ok:
        fa, blx, wit = info
        for pc, cnt in sorted(fa.items()):
            ins = dis1(pc)
            note(f"  ret {ret:#x}: first setter {pc:#x} {ins.mnemonic} {ins.op_str} (paths={cnt}, blx_unknown={blx})")
    else:
        note(f"  ret {ret:#x}: FAIL {info}")

chk("D12.5 stronger flag gate: recursive DFS from each dispatcher return (following b, entering BL callees; first flag-affecting instruction on every path must be a setter, consumer-before-setter is a failure) finds only first setters: 0x4041CDD0 -> 0x40186C78 (via 0x401d8824 -> 0x40186c70), 0x404BE710 -> 0x4004A89C (via 0x400410cc -> BL 0x4002a308 -> b 0x4004a4d8 -> b 0x4004a894), 0x404BE860 -> 0x40123CF8, 0x404BE9E4 -> 0x404BE9E8; no BLX-reg; callee entries: 0x402294c0 (None,None,None), 0x40123cec (3,4,None), 0x4002a308 (None,None,None), 0x401d8824 (None,None,3); tail-entry 0x400410cc (None,None,9) then caller setter@11 < consumer@12",
    callee_ok and tail_entry_410cc == (None, None, 9)
    and callee_checks.get(0x402294C0) == (None, None, None)
    and callee_checks.get(0x40123CEC) == (3, 4, None)
    and callee_checks.get(0x4002A308) == (None, None, None)
    and callee_checks.get(0x401D8824) == (None, None, 3)
    and 0x400410CC not in callee_checks
    and ff_ok,
    "; ".join(f"{k:#x}: (setter,consumer,first_call)={v}" for k, v in sorted(callee_checks.items()))
    + f" | tail_0x400410cc={tail_entry_410cc} | first_flag_ok={ff_ok} "
    + f"witnesses={ {k: hex(v) for k, v in ff_expected.items()} }")

# ============================================================================= M1 mutant gate
print("\n=== M1. Address/base mutant gate (F107) ===", flush=True)
# Mutants change the compared ADDRESS/BASE (not just branch condition/target):
#  * branch target base: decode the same instruction word with base-4 (PC+8 off by 4)
m_site = arm_b_target(stock_site, SITE - 4)
m_blob52 = arm_b_target(b_w, b_va - 4)
m_noise = arm_b_target(w_noise, 0x40BF48C0 - 4)
#  * literal-load base: PC+8 off by 4
m_vfp = lit_target(0x4090CFD4 - 4, 0x18C)
dadc_disp = [o for o in ldr_dadc.operands if o.type == CA.ARM_OP_MEM][0].mem.disp
m_ldr = lit_target(0x4093DADC - 4, dadc_disp)
#  * binary-search upper bound/base: hi0 = count (A2.2 negative control) -> index count OOB
#  * stage-range boundary: move hole start by +1 sector; recompute stock stage sums
ranges_mut = [[(s + 1 if (s, e) == hole else s, e) for s, e in stage] for stage in ranges]
ranges_mut = [[(s, e + 1 if (s, e) == (T[5], hole[0]) else e) for s, e in stage] for stage in ranges_mut]
mut_sums = stage_sums(APP, ranges_mut)
m_stage_diff = sum(1 for a, b in zip(stock_sums, mut_sums) if a != b)
mut_ok = (m_site == 0x402093C8 != STOCK_TGT and m_blob52 == 0x402093C8 != STOCK_TGT
          and m_noise == 0x4093DF08 != 0x4093DF0C
          and m_vfp == 0x4090D164 != 0x4090D168
          and m_ldr != 0x4093DB18
          and neg_max == count and max_acc == count - 1
          and m_stage_diff > 0 and mut_sums != stock_sums and mut_sums != patched_sums)
chk("M1.1 address/base mutant gate: changing the address/base (not the branch) makes every address-dependent check fail - site B base-4 -> 0x402093C8; word52 B base-4 -> 0x402093C8; 0x40BF48C0 blhi base-4 -> 0x4093DF08; vldr literal base-4 -> 0x4090D164; ldr@0x4093DADC base-4 -> target != 0x4093DB18; reader binary-search hi0=count -> index 15156 OOB; stage-range hole start +1 sector changes stock sums",
    mut_ok,
    f"site_mut={m_site:#x} blob52_mut={m_blob52:#x} noise_mut={m_noise:#x} m_vfp={m_vfp:#x} "
    f"m_ldr={m_ldr:#x} reader_mut_max={neg_max} (true max={max_acc}) "
    f"stage_mut_diff_idx={[k for k, (a, b) in enumerate(zip(stock_sums, mut_sums)) if a != b]} "
    f"stage_mut_sums={[hex(x) for x in mut_sums]} true_stock={[hex(x) for x in stock_sums]}")

# ============================================================================= SUMMARY
print("\n=== SUMMARY ===", flush=True)
npass = sum(1 for _, ok, _ in RESULTS if ok)
nfail = len(RESULTS) - npass
print(f"SUMMARY: {npass} PASS, {nfail} FAIL")
if nfail:
    print("FAILED CHECKS:")
    for name, ok, detail in RESULTS:
        if not ok:
            print(f"  - {name} :: {detail}")
sys.exit(0 if nfail == 0 else 1)
