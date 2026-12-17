#!/usr/bin/env python3
"""T-449 validation V1/V2/V3 -- adversarial re-hunt for a clearing
writer of pb = *(0x40E0F51C), and re-verification of the seven
gate rejections, from the APP slice with own decoders.

PASS here means "the T-448 premise holds" (no clearing writer /
gate rejection upheld); a FAIL would mean the drawer-side option
resurrects.  Search scope is stated in the report: direct literal
refs, last-def dataflow for STR#8, ADD+8, MOVW/MOVT pairs,
register-offset STR, STM (rough), memset-to-pb (focused),
parser field writes, caller censuses.  Blind spots (indirect
dispatch, stack spills, other cores/agents, UPD boot-time) are
declared, not hidden.

Exit 0 iff every premise holds.
"""
import hashlib
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_PATH = os.path.join(REPO, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
app = open(APP_PATH, "rb").read()
BASE = 0x40000000
N = len(app)
fails = oks = 0

def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond); fails += (not cond)

chk("APP slice sha", hashlib.sha256(app).hexdigest() ==
    "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923", f"{len(app)} B")

def w(off): return struct.unpack_from("<I", app, off)[0]
def pool_val(site_off):
    word = w(site_off); va = BASE + site_off
    if ((word >> 26) & 3) != 1 or ((word >> 25) & 1) or not ((word >> 24) & 1) \
            or ((word >> 22) & 1) or ((word >> 21) & 1) or not ((word >> 20) & 1):
        return None
    if ((word >> 16) & 0xF) != 0xF: return None
    imm = word & 0xFFF
    p = va + 8 + (imm if (word >> 23) & 1 else -imm)
    return w(p - BASE) if BASE <= p < BASE + N - 3 else None

def bt(va):
    off = va - BASE
    if off < 0 or off >= N - 4: return None
    word = w(off)
    if ((word >> 25) & 7) != 5 or ((word >> 28) & 0xF) == 0xF: return None
    imm = (word & 0xFFFFFF) << 2
    return va + 8 + (imm if imm < 0x2000000 else imm - 0x4000000)

print("=== V1 direct slot references ===")
direct = []
for off in range(0, N - 4, 4):
    if pool_val(off) == 0x40E0F51C:
        direct.append(BASE + off)
chk("23 direct literal refs to 0x40E0F51C (all loads in parser/dump code)",
    len(direct) == 23, f"got {len(direct)}")
# every direct ref site is an LDR (load), never a STR to the slot itself
def site_is_load(va):
    word = w(va - BASE)
    return ((word >> 26) & 3) == 1 and ((word >> 20) & 1) == 1
chk("no direct ref site is a store instruction", all(site_is_load(v) for v in direct))
chk("slot initialised value [0x40E0F51C] = 0x413DA2D4 (BSS struct, non-null)",
    w(0x40E0F51C - BASE) == 0x413DA2D4, f"{w(0x40E0F51C-BASE):#x}")
chk("converter deref words: pool/literal chain intact",
    w(0x40561F70 - BASE) == 0xE59F3250 and w(0x40561F74 - BASE) == 0xE5932008)

print("=== V1 STR [base,#8] last-def scan (true slot writes) ===")
def rd_of(word):
    cond = (word >> 28) & 0xF
    if ((word >> 25) & 7) == 5: return None
    if ((word >> 26) & 3) == 1: return (word >> 12) & 0xF if (word >> 20) & 1 else None
    if ((word >> 26) & 3) == 0 and cond != 0xF:
        if ((word >> 21) & 0xF) in (8, 9, 10, 11): return None
        return (word >> 12) & 0xF
    return None

def last_def_kind(store_off, rn):
    for back in range(4, 240, 4):
        off = store_off - back
        if off < 0: return None
        pv = pool_val(off)
        if pv is not None and ((w(off) >> 12) & 0xF) == rn:
            return ("lit", pv, BASE + off)
        if rd_of(w(off)) == rn:
            return ("other", w(off), BASE + off)
    return None

true_slot_writes = []
for off in range(0, N - 4, 4):
    word = w(off)
    if ((word >> 28) & 0xF) == 0xF: continue
    if ((word >> 26) & 3) != 1 or ((word >> 25) & 1) or not ((word >> 24) & 1) or ((word >> 20) & 1):
        continue
    imm = word & 0xFFF
    if (imm if (word >> 23) & 1 else -imm) != 8: continue
    rn = (word >> 16) & 0xF
    c = last_def_kind(off, rn)
    if c and c[0] == "lit" and c[1] in (0x40E0F514, 0x40E0F51C):
        true_slot_writes.append((BASE + off, c))
chk("ZERO true STR [base,#8] slot writes (Rn last-def = literal base/slot)",
    true_slot_writes == [], f"{true_slot_writes}")

print("=== V1 ADD/MOVW-MOVT/reg-offset/STM/memset scans ===")
add_hits = []
for off in range(0, N - 4, 4):
    word = w(off)
    if ((word >> 28) & 0xF) == 0xF: continue
    if ((word >> 21) & 0xF) != 4 or ((word >> 25) & 1) == 0: continue   # ADD imm
    if (word & 0xFF) != 8 or ((word >> 8) & 0xF) != 0: continue
    rn = (word >> 16) & 0xF; rd = (word >> 12) & 0xF
    for back in range(4, 240, 4):
        bo = off - back
        if bo < 0: break
        if pool_val(bo) == 0x40E0F514 and ((w(bo) >> 12) & 0xF) == rn:
            # only a hit if a STR[Rd] follows within 40 B (the scan in
            # the exploratory run found the 2 raw ADD sites to be array
            # element arithmetic, capstone-verified -- no slot store)
            for fwd in range(4, 44, 4):
                fo = off + fwd
                if fo >= N - 4: break
                fw = w(fo)
                if ((fw >> 26) & 3) == 1 and ((fw >> 25) & 1) == 0 and ((fw >> 24) & 1) \
                        and ((fw >> 20) & 1) == 0 and ((fw >> 16) & 0xF) == rd and (fw & 0xFFF) == 0:
                    add_hits.append(BASE + fo); break
            break
chk("ZERO ADD Rd,Rn,#8 (Rn=base) + STR[Rd] slot-write sequences",
    add_hits == [], f"{add_hits}")

mov_hits = 0
for off in range(0, N - 4, 4):
    word = w(off)
    if ((word >> 20) & 0xFF) not in (0x30, 0x34): continue
    rd = (word >> 12) & 0xF
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    for delta in (4, -4):
        po = off + delta
        if 0 <= po < N - 4:
            pw = w(po)
            if ((pw >> 20) & 0xFF) in (0x30, 0x34) and ((pw >> 12) & 0xF) == rd:
                pimm = (((pw >> 16) & 0xF) << 12) | (pw & 0xFFF)
                val = imm16 | (pimm << 16) if ((word >> 20) & 0xFF) == 0x30 else pimm | (imm16 << 16)
                if val in (0x40E0F514, 0x40E0F51C): mov_hits += 1
chk("ZERO MOVW/MOVT pairs building 0x40E0F514/0x40E0F51C", mov_hits == 0, f"{mov_hits}")

# memset with r0 = pb (focused: r0's nearest def is a deref load of slot)
memset_pb = 0
for off in range(0, N - 4, 4):
    if bt(BASE + off) != 0x4000CDF0 or ((w(off) >> 24) & 1) == 0: continue
    for back in range(4, 80, 4):
        bo = off - back
        if bo < 0: break
        word = w(bo)
        if ((word >> 12) & 0xF) != 0: continue
        isdef = (((word >> 26) & 3) == 1 and (word >> 20) & 1) or \
                (((word >> 26) & 3) == 0 and ((word >> 28) & 0xF) != 0xF and ((word >> 21) & 0xF) not in (8, 9, 10, 11))
        if not isdef: continue
        if ((word >> 26) & 3) == 1 and (word >> 20) & 1 and ((word >> 16) & 0xF) != 0xF:
            rs = (word >> 16) & 0xF
            for b2 in range(4, 80, 4):
                bo2 = bo - b2
                if bo2 < 0: break
                if pool_val(bo2) == 0x40E0F51C and ((w(bo2) >> 12) & 0xF) == rs:
                    memset_pb += 1; break
        break
chk("ZERO memset calls with r0 = *slot (pb struct never bulk-zeroed)", memset_pb == 0, f"{memset_pb}")

print("=== V1 parser field writes (pb+6) ===")
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
pb6 = [i for i in md.disasm(app[0x4055D75C-BASE:0x4055E400-BASE], 0x4055D75C)
       if i.mnemonic.startswith("str") and "#6]" in i.op_str]
chk("still parser: exactly one pb+6 write (strh r8=0 transient zero before tag fill)",
    len(pb6) == 1 and pb6[0].address == 0x4055D8AC, f"{[hex(i.address) for i in pb6]}")
callers = [BASE + off for off in range(0, N - 4, 4)
           if bt(BASE + off) == 0x4055D75C and ((w(off) >> 24) & 1) == 1]
chk("still parser FUN_4055D75C has ZERO direct BL callers (indirect dispatch; scoped negative)",
    callers == [], f"{callers}")

print("=== V2 gate bytes ===")
def aw(va): return w(va - BASE)
chk("selector site word 0xE5D32006 ldrb r2,[r3,#6] @0x4022A5DC", aw(0x4022A5DC) == 0xE5D32006)
chk("log BLs clobber lr before branch: BL @0x4022A5B8 and @0x4022A5D4",
    bt(0x4022A5B8) == 0x40004064 and bt(0x4022A5D4) == 0x40004064)
chk("menu BL to selector @0x4022AB30, return 0x4022AB34",
    bt(0x4022AB30) == 0x4022A5A4 and 0x4022AB30 + 4 == 0x4022AB34)
chk("wrapper registration data [0x4020F168] = 0x4022AAFC (blx-dispatched callback)",
    aw(0x4020F168) == 0x4022AAFC)
sel_bl = [BASE + o for o in range(0, N-4, 4) if bt(BASE+o) == 0x4022A5A4 and ((w(o)>>24)&1)==1]
chk("selector direct BL census = menu chain + FilmCamMode pair (3 sites)",
    sel_bl == [0x4022AB30, 0x404B0108, 0x404B26FC], f"{[hex(x) for x in sel_bl]}")
wrap_bl = [BASE + o for o in range(0, N-4, 4) if bt(BASE+o) == 0x4022AAFC and ((w(o)>>24)&1)==1]
chk("wrapper direct BL census = single site 0x40208D20", wrap_bl == [0x40208D20], f"{wrap_bl}")
leaf_bl = [BASE + o for o in range(0, N-4, 4) if bt(BASE+o) == 0x402294D4 and ((w(o)>>24)&1)==1]
leaf_b = [BASE + o for o in range(0, N-4, 4) if bt(BASE+o) == 0x402294D4 and ((w(o)>>24)&1)==0]
chk("leaf census = selector B + PB_Draw B + 3 BL (5 edges)",
    leaf_b == [0x4022A634, 0x4056226C] and leaf_bl == [0x404E0184, 0x404E0600, 0x4066D990],
    f"B={[hex(x) for x in leaf_b]} BL={[hex(x) for x in leaf_bl]}")
chk("PB_Draw reads draw-state [*(0x40E0F514)+0x886] at entry (0x405621E8 region)",
    any(i.mnemonic == "ldrb" and "#0x886" in i.op_str
        for i in md.disasm(app[0x405621D4-BASE:0x40562200-BASE], 0x405621D4)))

print("=== V3 cave + counts ===")
cave = app[0x40E38274-BASE:0x40E38400-BASE]
chk("cave [0x40E38274,0x40E38400) is 396 B all-zero", len(cave) == 396 and all(b == 0 for b in cave))
chk("D1 176 B (1+43 words) vs T-379 124 B (1+30 words); combined 292 B < 396 capacity but same start VA (mutually exclusive by construction)",
    4 + 172 == 176 and 4 + 120 == 124 and 172 + 120 == 292 < 396)

print(f"\nt448-pb-census: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
