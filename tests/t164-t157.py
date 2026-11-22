#!/usr/bin/env python3
"""T-164 (independent validator) — T-157 claim set: boot-mode selector.

Independent re-derivation from primary bytes. Does NOT reuse any investigator
script. Fail-closed on slice hash; every check prints observed evidence.

Claim cards tested:
  T157-C1 (correction): appInit single caller 0x40003700 via beq 0x4000361C
    (byte==0 arm); appInit-internal cmdTaskInit call at 0x400F8758 with no
    conditional branch; byte!=0 arm calls cmdTaskInit directly at 0x4000360C;
    both install the same "Cmd" thread; shell-enable-word sole writer in the
    task's reachable code.
  T157-C2 (source formula): boot byte sole writer 0x400039BC = bit0(return of
    0x4001D0DC); gate formula model re-derived instruction-by-instruction and
    checked exhaustively against the stated formula (all 64 input combos).
  T157-C3 (P census): own census of 0x1000517A reads/stores (direct sites).

Usage: python3 tests/t164-t157.py   (exit 0 = all checks pass)
"""
import struct, hashlib, sys

SLICE = "/Users/yiweigao/Code/scratch/xhalf-research/firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
BASE = 0x40000000
SIZE = 14910464
SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

d = open(SLICE, "rb").read()
fails = []
def check(name, cond, detail=""):
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" :: {detail}" if detail else ""))
    if not cond: fails.append(name)

# ---------- fail-closed slice verification ----------
if len(d) != SIZE or hashlib.sha256(d).hexdigest() != SHA256:
    print("FAIL slice-hash gate"); sys.exit(2)
print(f"slice verified: {len(d)} B sha256={SHA256[:16]}...")

def w(va):  # raw word at VA
    return struct.unpack_from("<I", d, va - BASE)[0]

def pool_of(va):  # for LDR literal at va: addr = va+8+imm (sign applied by caller)
    return va + 8

# A32 branch-decode helpers (raw masks, independent of any investigator code)
def is_bl(x): return (x & 0x0F000000) == 0x0B000000 and ((x >> 24) & 1) == 1
def _sext24(o): return o - 0x1000000 if o & 0x800000 else o
def bl_target(va, x):
    o = _sext24(x & 0x00FFFFFF)
    return (va + 8 + (o << 2)) & 0xFFFFFFFF
def is_b(x):  return (x & 0x0F000000) == 0x0A000000 and ((x >> 24) & 1) == 0
def b_target(va, x):
    ove = _sext24(x & 0x00FFFFFF)
    return (va + 8 + (ove << 2)) & 0xFFFFFFFF
def is_blx_imm(x): return (x & 0x0F000000) == 0x0A000000 and ((x >> 24) & 1) == 1
def blx_imm_target(va, x):
    o = _sext24(x & 0x00FFFFFF)
    h = (x >> 24) & 1
    return (va + 8 + (o << 2) + (h << 1)) & 0xFFFFFFFF

def bl_callers(target):
    """All direct BL/BLX(imm) sites in the slice whose target == `target`."""
    out = []
    for off in range(0, len(d) - 4, 4):
        x = struct.unpack_from("<I", d, off)[0]
        va = BASE + off
        if is_bl(x) and bl_target(va, x) == target: out.append(va)
        elif is_blx_imm(x) and blx_imm_target(va, x) == target: out.append(va)
    return out

# ============ T157-C1: the correction ============
# byte load + beq at 0x40003608; pool must point at 0x40E38074
check("C1.beq-pool", w(0x4000374C) == 0x40E38074, f"pool@0x4000374C={w(0x4000374C):#x}")
# both arms call the same target
t_direct = bl_target(0x4000360C, w(0x4000360C))
t_app    = bl_target(0x400F8758, w(0x400F8758))
check("C1.direct-bl-is-0x401EFC90", t_direct == 0x401EFC90, f"target={t_direct:#x}")
check("C1.appinit-bl-same-target", t_app == 0x401EFC90, f"target={t_app:#x}")
# beq direction: 0x40003608 beq -> 0x4000361C (taken when byte==0)
check("C1.beq-target", b_target(0x40003608, w(0x40003608)) == 0x4000361C
      and (w(0x40003608) >> 28) == 0x0,
      f"word={w(0x40003608):#x} target={b_target(0x40003608, w(0x40003608)):#x}")
# appInit single caller
ac = bl_callers(0x400F86F4)
check("C1.appInit-single-caller", ac == [0x40003700], f"callers={[hex(c) for c in ac]}")
cc = bl_callers(0x401EFC90)
check("C1.cmdTaskInit-two-callers", cc == [0x4000360C, 0x400F8758],
      f"callers={[hex(c) for c in cc]}")
# caller is inside the beq-taken arm: 0x40003700 > 0x4000361C and the only
# entry into [0x4000361C..0x40003740) from below is the beq (fall-through at
# 0x40003610-0x40003618 jumps to 0x40003740, skipping the arm)
xfall = w(0x40003618)
check("C1.notaken-skips-arm", is_b(xfall) and b_target(0x40003618, xfall) == 0x40003740,
      f"b@0x40003618 -> {b_target(0x40003618, xfall):#x}")
# no CONDITIONAL branch in [0x400F86F4, 0x400F8758] (BL calls return and are
# excluded; only conditional B / conditional BLX(imm) can skip the cmdcall).
bad = []
for va in range(0x400F86F4, 0x400F8758, 4):
    x = w(va)
    if (x & 0x0F000000) == 0x0A000000 and (x >> 28) not in (0xE, 0xF):
        bad.append(va)
check("C1.appInit-no-cond-branch-before-cmdcall", not bad,
      f"condbranchwords={[hex(b) for b in bad]}")
# cmdTaskInit creates "Cmd" thread: resolve its creation args
# 0x401EFC90 body: entry = w(pool@0x401EFD48), name_ptr = w(pool@0x401EFD4C)
e_pool = 0x401EFCCC + 8 + 0x74   # ldr r2,[pc,#0x74] at 0x401EFCCC
check("C1.cmd-entry-pool-resolves", w(e_pool) == 0x401EFC38, f"entry={w(e_pool):#x}")
n_pool = 0x401EFCD4 + 8 + 0x70   # ldr r0,[pc,#0x70] at 0x401EFCD4
name_va = w(n_pool)
nom = d[name_va - BASE: name_va - BASE + 4]
check("C1.cmd-name-is-Cmd", name_va == 0x40B311BA and nom == b"Cmd\x00",
      f"name_ptr={name_va:#x} bytes={nom!r}")
# thread-create call inside cmdTaskInit
tc = [va for va in range(0x401EFC90, 0x401EFD34, 4)
      if is_bl(w(va)) and bl_target(va, w(va)) == 0x4000C420]
check("C1.cmd-thread-create-call", tc == [0x401EFCE4], f"sites={[hex(t) for t in tc]}")
# shell-enable-word writer: str r0,[r3,#0x2AC] with r3=pool 0x40FD1210 at 0x401EFC74
p = 0x401EFC70 + 8 + 4
check("C1.enableword-base", w(p) == 0x40FD1210, f"base={w(p):#x} -> word addr {w(p)+0x2AC:#x}")
check("C1.enableword-str", w(0x401EFC74) == 0xE58302AC, f"word={w(0x401EFC74):#x}")
# sole-writer census for 0x40FD14BC: every STR/STRB (immediate) whose address
# resolves to the word: [Rn,#0x2AC] with Rn pool-loaded 0x40FD1210, or
# [Rn,#0] with Rn pool-loaded 0x40FD14BC. A1-imm masks (bits27-20, cond ignored):
# STR=0x58, STRB=0x5C; LDR literal=0x59, LDRB literal=0x5D (Rn=15).
def _is_loadlit(xb, rd):
    """xb is LDR/LDRB literal (Rn=15) writing register rd."""
    return (xb & 0x0FF00000) in (0x05100000, 0x05500000, 0x05900000, 0x05D00000) \
        and ((xb >> 16) & 0xF) == 0xF and ((xb >> 12) & 0xF) == rd
def _lit_target(xa, xb):
    imm = xb & 0xFFF; sgn = 1 if (xb >> 23) & 1 else -1
    return w(xa + 8 + sgn * imm)
writers = []
for off in range(0, len(d) - 4, 4):
    va = BASE + off; x = struct.unpack_from("<I", d, off)[0]
    b27_20 = (x >> 20) & 0xFF
    if b27_20 not in (0x58, 0x5C) or ((x >> 25) & 1): continue  # STR/STRB imm only
    rn = (x >> 16) & 0xF; imm = x & 0xFFF
    for k in range(1, 17):
        xa = va - 4 * k; xb = w(xa)
        if _is_loadlit(xb, rn):
            pv = _lit_target(xa, xb)
            if pv == 0x40FD1210 and imm == 0x2AC: writers.append(va)
            elif pv == 0x40FD14BC and imm == 0: writers.append(va)
            break
check("C1.enableword-sole-writer", writers == [0x401EFC74],
      f"writers={[hex(v) for v in writers]}")
# enable setter reachability from the task body: direct-BL census is empty, so
# check the tail-call path instead: entry(0x401EFC38) -bl-> 0x40295888 -b-> setter
sb = []
for off in range(0, len(d) - 4, 4):
    va = BASE + off; x = struct.unpack_from("<I", d, off)[0]
    if (x & 0x0F000000) == 0x0A000000 and (x >> 28) != 0xF:
        if b_target(va, x) == 0x401EFC70: sb.append(va)
check("C1.enable-setter-tailcall", sb == [0x402958F8], f"tail-calls={[hex(s) for s in sb]}")
ec = [va for va in range(0x401EFC38, 0x401EFC60, 4)
      if is_bl(w(va)) and bl_target(va, w(va)) == 0x40295888]
check("C1.entry-calls-setter-fn", ec == [0x401EFC44], f"entry->fn sites={[hex(e) for e in ec]}")

# ============ T157-C2: source formula ============
# boot-byte sole writer 0x400039BC: strb r0,[r3] with r3 pool=0x40E38074
bw = []
for off in range(0, len(d) - 4, 4):
    va = BASE + off; x = struct.unpack_from("<I", d, off)[0]
    b27_20 = (x >> 20) & 0xFF
    if b27_20 not in (0x58, 0x5C) or ((x >> 25) & 1) or (x & 0xFFF) != 0: continue
    rn = (x >> 16) & 0xF
    for k in range(1, 9):
        xa = va - 4 * k; xb = w(xa)
        if _is_loadlit(xb, rn) and _lit_target(xa, xb) == 0x40E38074:
            bw.append(va); break
check("C2.bootbyte-sole-writer", bw == [0x400039BC], f"writers={[hex(v) for v in bw]}")
# writer value = bit0(bl 0x4001D0DC): and r0,r0,#1 immediately before; BL present
check("C2.writer-bit0-and", w(0x400039B4) == 0xE2000001, f"word={w(0x400039B4):#x}")
check("C2.writer-calls-0x4001D0DC", is_bl(w(0x400039AC))
      and bl_target(0x400039AC, w(0x400039AC)) == 0x4001D0DC,
      f"target={bl_target(0x400039AC, w(0x400039AC)):#x}")
# ---- gate formula: re-derive from the code at 0x4001D0DC and check the model
# Code facts (each asserted against raw words):
#  r5 = w(pool@0x4001D1B4) = 0x40E4AE50 (RAM struct; C=[+0x14], D/E=[+0x15])
check("C2.r5-base", w(0x4001D0E0 + 8 + 0xCC) == 0x40E4AE50,
      f"r5base={w(0x4001D0E0 + 8 + 0xCC):#x}")
#  B24: ands r2,r3,#0x1000000 @0x4001D10C ; beq-skip @0x4001D110
check("C2.B24-test", w(0x4001D10C) == 0xE2132401 and w(0x4001D110) == 0x0A000009)
#  C: ldrb r1,[r5,#0x14]; and #3; sub #1; cmp #1; bls->return0
check("C2.C-extract", w(0x4001D114) == 0xE5D51014 and w(0x4001D118) == 0xE2011003
      and w(0x4001D11C) == 0xE2411001 and w(0x4001D120) == 0xE3510001
      and w(0x4001D124) == 0x9A000020, "bls = return0 iff (C-1)<=1u iff C in {1,2}")
#  D: ldrb r1,[r5,#0x15]; and #8; cmp r1,r4(0); bne->return0
check("C2.D-extract", w(0x4001D128) == 0xE5D51015 and w(0x4001D12C) == 0xE2011008
      and w(0x4001D134) == 0xE1510004 and w(0x4001D138) == 0x1A00001B)
#  P pool = 0x10005000 (ldr r1,[pc,#0x74] @0x4001D13C) ; ldrb [r1,#0x17A]
check("C2.P-pool", w(0x4001D13C + 8 + 0x74) == 0x10005000)
check("C2.P-reads", w(0x4001D140) == 0xE5D1017A and w(0x4001D154) == 0xE5D1017A)
#  B15: tst r3,#0x8000; beq -> E-test (skip B24/C==3)
check("C2.B15-test", w(0x4001D14C) == 0xE3130902 and w(0x4001D150) == 0x0A000009)
#  P necessity: ands r0,r0,#1 @0x4001D158; beq -> return (r0=0 @0x4001D1B0 exits)
check("C2.P-necessary", w(0x4001D158) == 0xE2100001 and w(0x4001D15C) == 0x0A000013)
#  B24 required in second half: cmp r2,#0; beq->return0
check("C2.B24-required2", w(0x4001D160) == 0xE3520000 and w(0x4001D164) == 0x0A000010)
#  C==3 required: ldrb [pool+0x14]&3 ; cmp #3 ; bne->return0
check("C2.C3-required", w(0x4001D16C) == 0xE5D33014 and w(0x4001D170) == 0xE2033003
      and w(0x4001D174) == 0xE3530003 and w(0x4001D178) == 0x1A00000B)
#  E: ldrb [pool+0x15] tst #0x60 ; bne->return0   (pool=0x40E4AE50 -> 0x40E4AE65)
check("C2.E-pool", w(0x4001D17C + 8 + 0x30) == 0x40E4AE50)
check("C2.E-extract", w(0x4001D180) == 0xE5D32015 and w(0x4001D184) == 0xE3120060
      and w(0x4001D188) == 0x1A000007)
#  success: mov r0,#1 @0x4001D18C ; failure: mov r0,#0 @0x4001D1AC
check("C2.result-words", w(0x4001D18C) == 0xE3A00001 and w(0x4001D1AC) == 0xE3A00000)
# Exhaustive model check: implement the code-path semantics from the trace
# above and compare against the claimed formula for all 64 combos.
def code_model(P, B15, B24, C, D, E):
    # block 1 (only if B24): reject C in {1,2}; reject D
    if B24:
        if C in (1, 2): return 0
        if D: return 0
    # P test / B15
    if P and not B15:        # tst r3,#0x8000 beq -> E test
        pass
    else:
        if not P: return 0
        if not B24: return 0
        if C != 3: return 0
    return 0 if E else 1
def claimed(P, B15, B24, C, D, E):
    return int(P and (not E) and ((not B15) or (B24 and C == 3))
               and ((not B24) or ((C != 1) and (C != 2) and (not D))))
badn = 0
for P in (0, 1):
    for B15 in (0, 1):
        for B24 in (0, 1):
            for C in range(4):
                for D in (0, 1):
                    for E in (0, 1):
                        if code_model(P, B15, B24, C, D, E) != claimed(P, B15, B24, C, D, E):
                            badn += 1
check("C2.formula-64-combos", badn == 0, f"mismatches={badn} of 64")

# ============ T157-C3: P census (own masks) ============
# Enumerate direct byte/word accesses whose address resolves to 0x1000517A:
#  (a) [Rn,#0x17A] with Rn pool-loaded 0x10005000 (20-instr backward window)
#  (b) [Rn,#0]    with Rn pool-loaded 0x1000517A
#  (c) [Rn,#imm]  with Rn built by movw/movt to 0x1000517A (window 20)
# Register-indexed forms and bases loaded via ADD-to-pool are blind spots.
def pool_base(xa):
    xb = w(xa)
    if _is_loadlit(xb, (xb >> 12) & 0xF):
        return _lit_target(xa, xb), (xb >> 12) & 0xF
    return None, None

def _ror8(imm12):
    imm8 = imm12 & 0xFF; rot = (imm12 >> 8) & 0xF
    return imm8 if not rot else ((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot))) & 0xFFFFFFFF
CALLEE_SAVED = set(range(4, 12))  # r4..r11 preserved across BL
def resolve_base(va, rn):
    """Backward scan for where rn's value at va came from.
    Returns (kind, value): 'pool'(concrete value, from pool or mov-imm) /
    'movw'(va of movw/movt) / 'gone'.
    Random writes, call-clobbers (non-spilled caller-saved), and function
    boundaries (push-with-lr / pop...pc / bx lr) stop the scan."""
    cur = rn; curva = va; spilled = False; delta = 0
    for _ in range(80):
        curva -= 4
        xb = w(curva)
        rd = (xb >> 12) & 0xF; b27_20 = (xb >> 20) & 0xFF
        # function boundaries (going backward = leaving the function)
        if (xb & 0xFFFF4000) == 0xE92D4000: return "gone", None      # push{..,lr}
        if (xb & 0xFFFF0000) == 0xE8BD0000 and (xb & 0x8000): return "gone", None  # pop{..,pc}
        if (xb & 0x0FFFFFFF) == 0x012FFF1E: return "gone", None       # bx lr
        if is_bl(xb):
            if spilled or cur in CALLEE_SAVED: continue
            return "gone", None
        if b27_20 in (0x59, 0x5D) and rd == cur:        # LDR/LDRB
            if ((xb >> 16) & 0xF) == 13:
                spilled = True; continue                # spill reload
            val, _ = pool_base(curva)
            if val is not None: return "pool", val + delta
            return "gone", None
        if (xb & 0x0FB00000) == 0x01A00000 and rd == cur:  # mov/movs rd, rm
            cur = xb & 0xF; continue
        if (xb & 0x0FB00000) == 0x03A00000 and rd == cur:  # mov/movs rd, #imm (rot)
            return "pool", (_ror8(xb & 0xFFF)) + delta
        if (xb & 0x0FF00000) in (0x02800000, 0x02400000) and rd == cur:  # add/sub rd, rm, #imm
            imm = _ror8(xb & 0xFFF)
            delta += imm if (xb & 0x0FF00000) == 0x02800000 else -imm
            cur = (xb >> 16) & 0xF; continue
        if (xb & 0x0FF00000) in (0x03000000, 0x03400000) and rd == cur:
            return "movw", curva
        if (x_writes_rd(xb) and rd == cur):
            return "gone", None
    return "gone", None
def x_writes_rd(xb):
    """Cheap 'may write rd' classifier for unhandled encodings."""
    if (xb & 0x0C000000) == 0:
        if ((xb >> 20) & 1) and ((xb >> 21) & 0xF) in (0x8, 0x9, 0xA, 0xB):
            return False  # TST/TEQ/CMP/CMN: no register write
        return True            # data-processing / multiply
    if (xb & 0x0E800000) == 0x08100000: return True   # LDM
    if ((xb >> 25) & 7) == 0 and ((xb >> 7) & 1) and ((xb >> 4) & 1): return True  # halfword
    return False

def addr_class(x):
    """(class, imm) for an immediate load/store; class None if not."""
    b27_20 = (x >> 20) & 0xFF
    if ((x >> 25) & 1) == 0 and b27_20 in (0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F):
        return "pre", x & 0xFFF                      # [rn,#imm] incl. writeback
    if ((x >> 25) & 1) == 0 and b27_20 in (0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F):
        return "post", x & 0xFFF                     # [rn],#imm (use = rn value)
    if ((x >> 25) & 7) == 0 and ((x >> 7) & 1) and ((x >> 4) & 1):
        return "half", (((x >> 4) & 0xF0) | (x & 0xF))  # LDRH/STRH/LDRSB/LDRSH imm
    return None, None

reads, stores, unresolved = [], [], []
for off in range(0, len(d) - 4, 4):
    va = BASE + off; x = struct.unpack_from("<I", d, off)[0]
    cls, imm = addr_class(x)
    if cls is None: continue
    L = (x >> 20) & 1; rn = (x >> 16) & 0xF
    if rn == 0xF: continue  # literal loads handled via pool words below
    kind, val = resolve_base(va, rn)
    base = None
    if kind == "pool":
        base = val
    elif kind == "movw":
        xb = w(val); rd = (xb >> 12) & 0xF; full = 0
        amt = 0 if (xb & 0x0FF00000) == 0x03000000 else 16
        full |= (((xb >> 4) & 0xF000) | (xb & 0xFFF)) << amt
        for j in range(1, 9):
            xc = w(val - 4 * j)
            if (xc & 0x0FF00000) in (0x03000000, 0x03400000) and ((xc >> 12) & 0xF) == rd:
                amt = 0 if (xc & 0x0FF00000) == 0x03000000 else 16
                full |= (((xc >> 4) & 0xF000) | (xc & 0xFFF)) << amt
                break
        base = full
    addr = None if base is None else (base + imm if cls in ("pre", "half") else base)
    if addr == 0x1000517A:
        (reads if L else stores).append(va)
    elif imm == 0x17A and base is not None and base not in (0x10005000,):
        pass  # other-object +0x17A access (e.g. stack objects) - not P
    elif imm == 0x17A:
        unresolved.append(va)
print(f"  census: {len(reads)} reads, {len(stores)} stores, {len(unresolved)} unresolved-imm0x17A: {[hex(u) for u in unresolved]}")
check("C3.census-16r-0s", len(reads) == 16 and len(stores) == 0,
      f"reads={[hex(r) for r in reads]} stores={[hex(s) for s in stores]}")
check("C3.site-0x40056C54", 0x40056C54 in reads)
check("C3.alias-0x40328E24", 0x40328E24 in reads)

print("\n" + ("ALL PASS" if not fails else f"{len(fails)} FAILURES: {fails}"))
sys.exit(1 if fails else 0)
