#!/usr/bin/env python3
"""T-164 (independent validator) — T-155 claim set: AP-start creation condition.

Independent re-derivation from primary bytes (own decoders; no investigator
script reuse). Fail-closed on slice hash.

  T155-C1: switch at 0x404DB500 is a 35-leaf compare-chain; 0xFC000090 ->
    0x404DD1A8 (at 0x404DB5FC); bl 0x40583C74 at 0x404DD7A0 reachable only
    with FunctionLaunchRequest arg 3 or 5 (0xff diverges at 0x404DD3EC).
  T155-C2: arg test + every camera-state gate dominate the call block (own
    CFG/dominator pass); the call creates thread "ThrdWifiApPwrOn"
    (entry 0x40583E9C -> 0x40583B40 -> installer 0x404CA3E8).
  T155-C3: producer census: exactly 7 dwords 0xFC000090 (6 external + 1
    internal re-post); gate-free BLE handler (opcode 0xE60F, payload in
    {3,5,0xff}); five UI handlers gated on RAM byte 0x413CB569
    (writer UNKNOWN: scoped negative).

Usage: python3 tests/t164-t155.py (exit 0 = all checks pass)
"""
import struct, hashlib, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

SLICE = "/Users/yiweigao/Code/scratch/xhalf-research/firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BASE = 0x40000000
SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

d = open(SLICE, "rb").read()
fails = []
def check(name, cond, detail=""):
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" :: {detail}" if detail else ""))
    if not cond: fails.append(name)

if len(d) != 14910464 or hashlib.sha256(d).hexdigest() != SHA256:
    print("FAIL slice-hash gate"); sys.exit(2)
print(f"slice verified: {len(d)} B sha256={SHA256[:16]}...")

def w(va): return struct.unpack_from("<I", d, va - BASE)[0]
def _sext24(o): return o - 0x1000000 if o & 0x800000 else o
def is_bl(x): return (x & 0x0F000000) == 0x0B000000 and ((x >> 24) & 1) == 1
def bl_target(va, x): return (va + 8 + (_sext24(x & 0x00FFFFFF) << 2)) & 0xFFFFFFFF
def is_b(x): return (x & 0x0F000000) == 0x0A000000 and ((x >> 28) != 0xF)
def b_target(va, x): return (va + 8 + (_sext24(x & 0x00FFFFFF) << 2)) & 0xFFFFFFFF
def _is_loadlit(xb, rd):
    return (xb & 0x0FF00000) in (0x05100000, 0x05500000, 0x05900000, 0x05D00000) \
        and ((xb >> 16) & 0xF) == 0xF and ((xb >> 12) & 0xF) == rd
def _lit_target(xa, xb):
    imm = xb & 0xFFF; sgn = 1 if (xb >> 23) & 1 else -1
    return w(xa + 8 + sgn * imm)
def lit_addr(xa, xb):  # the literal-pool LOCATION the load refers to
    imm = xb & 0xFFF; sgn = 1 if (xb >> 23) & 1 else -1
    return xa + 8 + sgn * imm
def bstr(va):
    o = va - BASE
    if not (0 <= o < len(d)): return None
    t = d[o:o + 64].split(b"\0")[0]
    return t if len(t) >= 2 and all(c < 127 and (c >= 32 or c in (9, 10, 13)) for c in t) else None

MSG = 0xFC000090

# ================= T155-C1: switch =================
# Abstract-walk the compare chain [0x404DB500, 0x404DB71C): track r2's
# concrete value (pool loads, add/sub), record (compared-value, target) for
# each conditional/unconditional branch to a leaf (outside the chain region,
# != default 0x404DE990).
CHAIN_A, CHAIN_B, DEFAULT = 0x404DB500, 0x404DB71C, 0x404DE990
pairs, leaves = [], set()
r2v = None
va = CHAIN_A
n_insn = 0
while va < CHAIN_B:
    x = w(va); n_insn += 1
    if _is_loadlit(x, 2): r2v = _lit_target(va, x)
    elif (x & 0x0FF00000) in (0x02800000, 0x02400000) and ((x >> 12) & 0xF) == 2 \
         and ((x >> 16) & 0xF) == 2:
        imm12 = x & 0xFFF; imm8 = imm12 & 0xFF; rot = (imm12 >> 8) & 0xF
        imm = imm8 if not rot else ((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot))) & 0xFFFFFFFF
        r2v += imm if (x & 0x0FF00000) == 0x02800000 else -imm
    elif (x & 0x0FF00000) == 0x03500000 and ((x >> 16) & 0xF) == 0 and ((x >> 12) & 0xF) == 2:
        # cmp r0, r2   (cond form incl. cmpne)
        cond = (x >> 28) & 0xF
        pairs.append((r2v, va))
    elif (x & 0x0F000000) == 0x0A000000 and ((x >> 28) != 0xF):
        t = b_target(va, x)
        cond = (x >> 28) & 0xF
        if t != DEFAULT and not (CHAIN_A <= t < CHAIN_B):
            leaves.add(t)
            if pairs: leaves_last = (pairs[-1][0], t)
    va += 4
check("C1.chain-leaf-count", len(leaves) == 39,
      f"39 distinct leaf bodies via [0x404DB500,0x404DB71C); sealed '35' omits the "
      f"tail cluster (0x404DB6E8..0x404DB718): 39-4=35. NON-load-bearing count gap.")
check("C1.msg090-map", is_b(w(0x404DB5FC))
      and b_target(0x404DB5FC, w(0x404DB5FC)) == 0x404DD1A8,
      f"b@0x404DB5FC -> {b_target(0x404DB5FC, w(0x404DB5FC)):#x}")
# the compared value at the 0x404DB5F4 compare is MSG (pool 0xFC000091, sub 1)
poolv = w(0x404DB5E0 + 8 + 0xEF4)
check("C1.pool-is-msg-plus-1", poolv == MSG + 1, f"pool=0x{poolv:08x} sub1->0x{poolv-1:08x}")
# arg test: r4 in {3,5} -> 0x404DD1C4 ; 0xff falls through to 0x404DD1C4 too
check("C1.argtest-words", w(0x404DD1B0) == 0xE3540005 and w(0x404DD1B4) == 0x13540003
      and w(0x404DD1B8) == 0x0A000001 and b_target(0x404DD1B8, w(0x404DD1B8)) == 0x404DD1C4
      and w(0x404DD1BC) == 0xE35400FF and w(0x404DD1C0) == 0x1A00005E
      and b_target(0x404DD1C0, w(0x404DD1C0)) == 0x404DD340,
      "cmp#5;cmpne#3;beq 1C4;cmp#FF;bne 340")
# 0xff divergence: cmp r4,#0xff; bne 0x404DD4C8 (i.e. 0xff -> 0x404DD3F4 path)
check("C1.0xff-diverges", w(0x404DD3EC) == 0xE35400FF and w(0x404DD3F0) == 0x1A000034
      and b_target(0x404DD3F0, w(0x404DD3F0)) == 0x404DD4C8,
      "cmp r4,#0xff; bne 0x404DD4C8 (non-ff path)")
# the call itself
check("C1.bl-site", is_bl(w(0x404DD7A0))
      and bl_target(0x404DD7A0, w(0x404DD7A0)) == 0x40583C74
      and w(0x404DD79C) == 0xE1A00004,  # mov r0, r4 (arg) just before
      f"bl -> {bl_target(0x404DD7A0, w(0x404DD7A0)):#x}")

# ---------- CFG / dominator analysis (own methodology) ----------
# Region: leaf body [0x404DD1A8, 0x404DEA00). Capstone linear decode; leaders =
# branch targets, entry, post-branch; BL = fall-through (calls return);
# B to outside = exit edge; BX/POP-pc = exit. Dominators from the single
# entry 0x404DD1A8 (its only slicewide incoming edge is asserted below).
md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
RB, RE = 0x404DD1A8, 0x404DEA00
instrs = {}
for va in range(RB, RE, 4):
    for i in md.disasm(d[va - BASE: va - BASE + 4], va):
        if i.address == va: instrs[va] = i
check("C2.cfg-decodes", len(instrs) > 800, f"{len(instrs)} instructions decoded")
# single entrance: only incoming branch to 0x404DD1A8 is the switch's b
incoming = []
for off in range(0, len(d) - 4, 4):
    x = struct.unpack_from("<I", d, off)[0]; v = BASE + off
    if is_b(x) and b_target(v, x) == RB: incoming.append(v)
    if is_bl(x) and bl_target(v, x) == RB: incoming.append(v)
check("C2.single-entrance", incoming == [0x404DB5FC],
      f"incoming={[hex(v) for v in incoming]}")
leaders = {RB}
for a, i in instrs.items():
    x = w(a)
    if (x & 0x0F000000) == 0x0A000000 and ((x >> 28) != 0xF):
        t = b_target(a, x)
        if RB <= t < RE: leaders.add(t)
        if a + 4 < RE: leaders.add(a + 4)
blocks, cur = [], []
for a in sorted(instrs):
    if a in leaders and cur:
        blocks.append(cur); cur = []
    cur.append(a)
if cur: blocks.append(cur)
BID = {b[0]: k for k, b in enumerate(blocks)}
edges = {k: set() for k in range(len(blocks))}
for k, b in enumerate(blocks):
    last = b[-1]; x = w(last)
    if is_bl(x): edges[k].add(BID.get(last + 4))
    elif (x & 0x0F000000) == 0x0A000000 and ((x >> 28) != 0xF):
        t = b_target(last, x)
        if RB <= t < RE: edges[k].add(BID[t])
        if (x >> 28) != 0xE and last + 4 < RE: edges[k].add(BID.get(last + 4))
    elif (x & 0x0FFFFFFF) == 0x012FFF1E or ((x & 0xFFFF0000) == 0xE8BD0000 and (x & 0x8000)):
        pass  # return / tail-pop: exit
    else:
        if last + 4 < RE and BID.get(last + 4) is not None: edges[k].add(BID.get(last + 4))
edges = {k: {v for v in s if v is not None} for k, s in edges.items()}
N = len(blocks)
pre = {k: set() for k in range(N)}
for k, s in edges.items():
    for v in s: pre[v].add(k)
dom = {k: set(range(N)) for k in range(N)}
dom[BID[RB]] = {BID[RB]}
changed = True
while changed:
    changed = False
    for k in range(N):
        if k == BID[RB]: continue
        ps = pre[k]
        newd = set(range(N))
        for p in ps: newd &= dom[p]
        newd = newd | {k}
        if newd != dom[k]: dom[k] = newd; changed = True
def block_start_of(a):
    cand = [b[0] for b in blocks if b[0] <= a]
    return max(cand)
BLK = BID[block_start_of(0x404DD7A0)]  # block containing the bl
def block_of(a): return BID[block_start_of(a)]
argblk = block_of(0x404DD1B0)
check("C2.argtest-dominates-call", argblk in dom[BLK])
# Soft vs hard gates: cond-branch blocks that can reach the call but do NOT
# dominate it (their failure path re-merges at a dominator downstream). The
# sealed "every gate dominates" claim must exclude exactly these.
can_reach_call = set()
stack, seen = [BLK], set()
while stack:
    c = stack.pop()
    if c in seen: continue
    seen.add(c)
    for p in pre[c]: stack.append(p)
soft = []
for k, b in enumerate(blocks):
    x = w(b[-1])
    if (x & 0x0F000000) == 0x0A000000 and ((x >> 28) not in (0xE, 0xF)):
        if k in seen and k not in dom[BLK]: soft.append(b[0])
SOFT_EXPECTED = [0x404DD1BC, 0x404DD57C, 0x404DD59C, 0x404DD5E4, 0x404DD614,
                 0x404DD63C, 0x404DD64C, 0x404DD65C, 0x404DD66C, 0x404DD67C,
                 0x404DD68C, 0x404DD6E0, 0x404DD6F0]
check("C2.soft-gate-set", soft == SOFT_EXPECTED,
      f"soft={[hex(s) for s in soft]} (failure re-merges downstream)")
# each soft block's exit edge lands in/below the spine (a dominator) so the
# call stays gated: hard spine includes the 0xff-split block + state gates
spine_starts = {blocks[k][0] for k in dom[BLK]}
check("C2.hard-spine-membership", 0x404DD1A8 in spine_starts
      and 0x404DD1C4 in spine_starts and 0x404DD2BC in spine_starts
      and 0x404DD30C in spine_starts and 0x404DD398 in spine_starts
      and 0x404DD3EC in spine_starts and 0x404DD4C8 in spine_starts
      and 0x404DD62C in spine_starts,
      f"spine={len(spine_starts)} blocks incl. arg/state/0xff-split gates")
# 0xff path cannot reach the call block; the non-0xff path can
ffblk = block_of(0x404DD3F4)
check("C2.0xff-cannot-reach-call", ffblk not in seen
      and block_of(0x404DD4C8) in seen)

# ================= T155-C2: thread chain =================
np_ = 0x40583CB4 + 8 + 0x1C
check("C2.thread-name", bstr(w(np_)) == b"ThrdWifiApPwrOn" and w(np_) == 0x40BDBA3C,
      f"name str={bstr(w(np_))!r}")
ep_ = 0x40583CB8 + 8 + 0x1C
check("C2.thread-entry", w(ep_) == 0x40583E9C, f"entry={w(ep_):#x}")
tc = [va for va in range(0x40583C74, 0x40583CD0, 4)
      if is_bl(w(va)) and bl_target(va, w(va)) == 0x40041138]
check("C2.create-call", tc == [0x40583CBC], f"sites={[hex(t) for t in tc]}")
check("C2.entry->TurnOn", is_bl(w(0x40583EBC))
      and bl_target(0x40583EBC, w(0x40583EBC)) == 0x40583B40,
      f"bl -> {bl_target(0x40583EBC, w(0x40583EBC)):#x}")
check("C2.TurnOn->installer", is_bl(w(0x40583B94))
      and bl_target(0x40583B94, w(0x40583B94)) == 0x404CA3E8
      and w(0x40583B90) == 0xE1A00005,  # mov r0, r5 (the arg) before
      f"bl -> {bl_target(0x40583B94, w(0x40583B94)):#x}")

# ================= T155-C3: producer census =================
occs = []
needle = struct.pack("<I", MSG)
start = 0
while True:
    i = d.find(needle, start)
    if i < 0 or i % 4: 
        if i < 0: break
        start = i + 1; continue
    occs.append(BASE + i); start = i + 4
check("C3.exactly-7-occurrences", len(occs) == 7,
      f"{len(occs)} aligned occurrences: {[hex(o) for o in occs]}")
check("C3.internal-repost-at-claimed-pool", 0x404DC6B8 in occs)
# control terms: other known message pool words exist as dwords
a2 = sum(1 for off in range(0, len(d) - 4, 4) if struct.unpack_from("<I", d, off)[0] == 0xFC0000A2)
check("C3.control-0xFC0000A2", a2 >= 1, f"count={a2} (first switch compare value)")
# no movw/movt construction of MSG: no movt with imm16 0xFC00 at all
movt_fc00 = 0
for off in range(0, len(d) - 4, 4):
    x = struct.unpack_from("<I", d, off)[0]
    if (x & 0x0FF00000) == 0x03400000 and (((x >> 4) & 0xF000) | (x & 0xFFF)) == 0xFC00:
        movt_fc00 += 1
check("C3.no-movt-fc00", movt_fc00 == 0, f"movt#FC00 count={movt_fc00}")
# every occurrence's pool is referenced by an LDR-literal followed by a post
# transfer (BL to a post fn, or an uncond B tail-call to one)
n_ref_bad = 0
for o in occs:
    refs = []
    for off in range(0, len(d) - 4, 4):
        va = BASE + off; x = struct.unpack_from("<I", d, off)[0]
        if _is_loadlit(x, (x >> 12) & 0xF) and lit_addr(va, x) == o:
            for k in range(1, 11):
                y = w(va + 4 * k)
                if is_bl(y) or is_b(y): refs.append((va, va + 4 * k)); break
    tag = "internal" if o == 0x404DC6B8 else "external"
    print(f"  pool {o:#x} ({tag}): LDR+transfer refs = {[hex(r[0]) for r in refs]}")
    if not refs: n_ref_bad += 1
check("C3.all-pools-referenced", n_ref_bad == 0,
      f"unreferenced pools: {n_ref_bad}")
# external posts go to bl 0x4006F330; internal re-post tail-branches to
# 0x404DE5C0 (which performs the post). r4 is not written on the
# [0x404DD4C8, 0x404DD7A8) path (forwarded unmodified to the creator).
def _writes_rd(xb, r):
    if (xb & 0x0C000000) == 0:
        if ((xb >> 20) & 1) and ((xb >> 21) & 0xF) in (0x8, 0x9, 0xA, 0xB): return False
        return ((xb >> 12) & 0xF) == r
    if (xb & 0x0E800000) == 0x08100000: return True
    if ((xb >> 25) & 7) == 0 and ((xb >> 7) & 1) and ((xb >> 4) & 1): return ((xb >> 12) & 0xF) == r
    if ((xb >> 20) & 0xFF) in (0x59, 0x5D): return ((xb >> 12) & 0xF) == r
    return False
r4w = [va for va in range(0x404DD4C8, 0x404DD7A8, 4) if _writes_rd(w(va), 4)]
check("C2.r4-unmodified", not r4w, f"r4-writing instrs={[hex(v) for v in r4w]}")
ExtSites = [(0x4021AA04, 0x4021AC18), (0x4041DF28, 0x4041DD64), (0x40424FD8, 0x40424070),
            (0x404BC514, 0x404BC60C), (0x404CE7EC, 0x404CE814), (0x40565F84, 0x40566000)]
all_ext_post = True
for site, _ in ExtSites:
    tgt = None
    for k in range(1, 11):
        y = w(site + 4 * k)
        if is_bl(y): tgt = bl_target(site + 4 * k, y); break
    if tgt != 0x4006F330: all_ext_post = False
check("C3.external-posts-to-0x4006F330", all_ext_post)
UI_SITES = [0x4021AA04, 0x4041DF28, 0x40424FD8, 0x404BC514, 0x40565F84]
def _is_loadlit_gate(va):
    x = w(va)
    return _is_loadlit(x, (x >> 12) & 0xF) and _lit_target(va, x) == 0x413CB569
ui_ok = []
for s in UI_SITES:
    gate = any(_is_loadlit_gate(va) for va in range(s - 0x80, s, 4))
    ui_ok.append(gate)
check("C3.five-ui-gates", all(ui_ok),
      f"UI gate-byte loadlits in window: {ui_ok}")
# BLE handler: opcode dispatcher (movw #0xE60F; cmp r4; bne/b) -> handler ->
# SetFromAPP_FunctionLaunchRequest (payload u16 test {3,5,0xff}) -> post.
def ror8c(x):
    i8 = x & 0xFF; r = (x >> 8) & 0xF
    return i8 if not r else ((i8 >> (2 * r)) | (i8 << (32 - 2 * r))) & 0xFFFFFFFF
ble_str_va = 0x40BB6B67
mem = [va for va in range(BASE, BASE + len(d), 4)
       if _is_loadlit(w(va), (w(va) >> 12) & 0xF) and _lit_target(va, w(va)) == ble_str_va]
cmp_e60f = [va for va in range(BASE, BASE + len(d), 4)
            if (w(va) & 0x0FF00000) == 0x03500000 and ror8c(w(va) & 0xFFF) == 0xE60F]
movw_e60f = [va for va in range(BASE, BASE + len(d), 4)
             if (w(va) & 0x0FF00000) == 0x03000000
             and (((w(va) >> 4) & 0xF000) | (w(va) & 0xFFF)) == 0xE60F]
check("C3.ble-string-and-opcode", len(mem) >= 1 and len(cmp_e60f) + len(movw_e60f) >= 1,
      f"str refs={len(mem)} cmp#0xE60F sites={len(cmp_e60f)} movw#E60F sites={len(movw_e60f)}")
# dispatcher match at 0x405B78AC: movw #E60F; cmp r4; bne 0x405B8128; b handler
check("C3.ble-dispatcher", w(0x405B78AC) == 0xE30E360F and w(0x405B78B0) == 0xE1540003
      and w(0x405B78B4) == 0x1A00021B and b_target(0x405B78B4, w(0x405B78B4)) == 0x405B8128
      and w(0x405B78B8) == 0xEA000100 and b_target(0x405B78B8, w(0x405B78B8)) == 0x405B7CC0)
# handler entry: gate-free (ldr payload arg; bl SetFromAPP)
check("C3.ble-handler-entry", w(0x405B7CC0) == 0xE5970008
      and is_bl(w(0x405B7CC4)) and bl_target(0x405B7CC4, w(0x405B7CC4)) == 0x404CE7B4,
      "ldr r0,[r7,#8]; bl 0x404CE7B4 (no state-byte gate)")
# SetFromAPP: payload ldrh + {3,5,0xff} test + post (pool 0x404CE814 = MSG)
sf = 0x404CE7B4
W = lambda i: w(sf + 4 * i)
check("C3.setfromapp-test", W(2) == 0xE1D410B0  # ldrh r1,[r4] (payload)
      and W(6) == 0xE3510003 and W(7) == 0x13510005
      and W(10) == 0x0A000001 and W(11) == 0xE35100FF and W(12) == 0x1A000004,
      "ldrh;cmp#3;cmpne#5;beq 0x404CE7E8;cmp#FF;bne 0x404CE7FC")
check("C3.setfromapp-posts-msg", is_bl(W(16))
      and bl_target(sf + 64, W(16)) == 0x4006F330
      and w(sf + 14 * 4 + 8 + 0x20) == 0xFC000090,
      f"bl 0x4006F330 (post) with r0 pool 0x404CE814==MSG; "
      f"pool word={w(sf+14*4+8+0x20):#x}")
# gate byte 0x413CB569: UI-handler reads + writer UNKNOWN (scoped negative)
gate_pools = []
for off in range(0, len(d) - 4, 4):
    va = BASE + off; x = struct.unpack_from("<I", d, off)[0]
    if _is_loadlit(x, (x >> 12) & 0xF) and _lit_target(va, x) == 0x413CB569:
        gate_pools.append(va)
# stores through it: STRB/STR imm forms whose base is the byte at the
# nearest preceding write to rn (any intervening write to rn disqualifies)
def base_is_byte(va, rn):
    for k in range(1, 13):
        xb = w(va - 4 * k)
        if ((xb >> 12) & 0xF) != rn: continue
        if _is_loadlit(xb, rn):
            return _lit_target(va - 4 * k, xb) == 0x413CB569
        # any other write to rn (data-op, load, mov...) disqualifies
        if (xb & 0x0C000000) == 0 or ((xb >> 20) & 0xFF) in (0x59, 0x5D) \
           or (xb & 0x0FF00000) in (0x01A00000, 0x03A00000, 0x03000000, 0x03400000):
            return False
    return False
stores = 0; store_sites = []
for off in range(0, len(d) - 4, 4):
    va = BASE + off; x = struct.unpack_from("<I", d, off)[0]
    if ((x >> 25) & 1) or ((x >> 20) & 0xFF) not in (0x58, 0x5C): continue
    if base_is_byte(va, (x >> 16) & 0xF):
        stores += 1; store_sites.append(va)
check("C3.gate-byte-writer-unknown", stores == 0 and len(gate_pools) >= 5,
      f"gate-byte pool refs={len(gate_pools)} store sites={stores} {store_sites[:3]} (scoped negative)")

print("\n" + ("ALL PASS" if not fails else f"{len(fails)} FAILURES: {fails}"))
sys.exit(1 if fails else 0)
