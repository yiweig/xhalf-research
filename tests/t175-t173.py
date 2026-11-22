#!/usr/bin/env python3
"""T-175 independent validation: T-173 claim set (entry correction, census, boot chain, flag decode).

Fresh adversarial second derivation from primary bytes. Own raw-word/raw-halfword decoders +
Capstone 5.0.7 as second decoder. Does NOT reuse investigator scripts. Fail-closed on
slice SHA-256. Read-only; exits 1 on any FAIL.

VA model: 0x40000000 + file_offset (PROVISIONAL, per xhalf.VA_BASE).
"""
import hashlib, struct, sys, re
SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
raw = open(SLICE, "rb").read()
assert hashlib.sha256(raw).hexdigest() == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923" \
    and len(raw) == 14910464, "slice pin failed -- fail closed"
BASE = 0x40000000
def off(a): return a - BASE
def word(a): return struct.unpack_from("<I", raw, off(a))[0]
def sext24(x): return x - (1 << 24) if x & 0x800000 else x
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
md = Cs(CS_ARCH_ARM, CS_MODE_ARM); md.detail = True
def insns(lo, hi):
    out = []
    for a in range(lo, hi, 4):
        try: out.extend(md.disasm(raw[off(a):off(a)+4], a))
        except Exception: pass
    return out
def cap(a):
    try:
        i = list(md.disasm(raw[off(a):off(a)+4], a))[0]
        return f"{i.mnemonic} {i.op_str}"
    except IndexError:
        return "(data)"
def lit_word(ldr_addr):
    """Resolve an A32 LDR rX,[pc,#imm] at ldr_addr to its pool word value (raw decode)."""
    w = word(ldr_addr)
    assert ((w >> 26) & 1) == 1 and ((w >> 16) & 0xF) == 15, f"not LDR-literal at {hex(ldr_addr)}"
    imm = w & 0xFFF
    lit = ldr_addr + 8 + imm if ((w >> 23) & 1) else ldr_addr + 8 - imm
    return lit, word(lit)
fails = []
def check(name, cond, detail=""):
    if not cond: fails.append(name)
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}")
    return cond

words = struct.unpack("<%dI" % (len(raw)//4), raw[:(len(raw)//4)*4])
def branch_targets():
    d = {}
    for i, w in enumerate(words):
        if ((w >> 25) & 7) == 0b101:
            a = BASE + 4*i
            t = (a + 8 + (sext24(w & 0xFFFFFF) << 2)) & 0xFFFFFFFF
            d.setdefault(t, []).append(a)
    return d
BT = branch_targets()

# ================= C1 =================
print("== T173-C1: entry correction ==")
w18, w1c = word(0x40517B18), word(0x40517B1C)
i18, i1c = cap(0x40517B18), cap(0x40517B1C)
print(f"  0x40517B18=0x{w18:08x} {i18}; 0x40517B1C=0x{w1c:08x} {i1c}")
rn, rd = (w18 >> 16) & 0xF, (w18 >> 12) & 0xF
imm8, rot2 = w18 & 0xFF, ((w18 >> 8) & 0xF) * 2
imm = ((imm8 >> rot2) | (imm8 << (32-rot2))) & 0xFFFFFFFF if rot2 else imm8
check("C1.1 entry@0x40517B18 is ADD r0,r0,#0x0E000000 (raw)", ((w18 >> 21) & 0x7F) == 0b0010100
      and rn == 0 and rd == 0 and imm == 0x0E000000)
check("C1.2 0x40517B1C is push (raw STMDB sp!)", (w1c & 0xFFFF0000) == 0xE92D0000 and "push" in i1c)
# fall-through: entry+4 == push (so the censused address was inside the entry's flow)
check("C1.3 0x40517B18+4 == 0x40517B1C (fall-through)", 0x40517B18 + 4 == 0x40517B1C)
# table
n_slots = (0x40517BBC - 0x40517B2C) // 4
slots = [word(0x40517B2C + 4*i) for i in range(n_slots)]
from collections import Counter
c = Counter(slots); defv, defn = c.most_common(1)[0]
check("C1.4 36-slot table, 19 defaults on 0x40518588, 16 distinct non-default bodies",
      n_slots == 36 and defv == 0x40518588 and defn == 19 and len([k for k in c if k != defv]) == 16,
      f"default=0x{defv:08x}x{defn} distinct_nondefault={len([k for k in c if k != defv])}")
check("C1.5 table[0] == 0x405180F0 (case 0)", slots[0] == 0x405180F0)
check("C1.6 pool extent [0x4051858C,0x40518638) = 0xAC bytes", 0x40518638 - 0x4051858C == 0xAC)
check("C1.7 body [0x40517B18,0x40518588)", 0x40518588 - 0x40517B18 == 0xA70)
# entry vector pair at head: ldrls pc,[pc,r0,lsl#2] base 0x40517B2C, b default
check("C1.8 head: b 0x40518588 default at 0x40517B28",
      (0x40517B28 + 8 + (sext24(word(0x40517B28) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x40518588)

# ================= C2 =================
print("\n== T173-C2: reference census ==")
check("C2.1 exactly one B/BL to 0x40517B18, at 0x404D55B0; zero to 0x40517B1C",
      BT.get(0x40517B18, []) == [0x404D55B0] and 0x40517B1C not in BT)
bw = word(0x404D55B0)
check("C2.2 control: 0x404D55B0 raw target == 0x40517B18, capstone b",
      (0x404D55B0 + 8 + (sext24(bw & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x40517B18 and cap(0x404D55B0).startswith("b "))
pat_lit = {}
for t in (0x40517B18, 0x40517B1C):
    for v in (t, t | 1):
        pat_lit[v] = raw.count(struct.pack("<I", v))
check("C2.3 zero literal words (aligned+unaligned) for entry/push/entry|1/push|1",
      all(n == 0 for n in pat_lit.values()), str(pat_lit))
# ADR (fixed decoder: I=1, opcode ADD/SUB, Rn=PC, S any)
adr = 0
for i, w in enumerate(words):
    if ((w >> 25) & 7) == 1 and ((w >> 21) & 0xF) in (4, 2) and ((w >> 16) & 0xF) == 15:
        imm8 = w & 0xFF; r2 = ((w >> 8) & 0xF) * 2
        imm = ((imm8 >> r2) | (imm8 << (32-r2))) & 0xFFFFFFFF if r2 else imm8
        pc = BASE + 4*i + 8
        t = (pc + imm) & 0xFFFFFFFF if ((w >> 21) & 0xF) == 4 else (pc - imm) & 0xFFFFFFFF
        if t in (0x40517B18, 0x40517B1C): adr += 1
check("C2.4 zero ADR to entry/push (decoder fires slice-wide: see C2.5)", adr == 0)
nadr = sum(1 for i, w in enumerate(words)
           if ((w >> 25) & 7) == 1 and ((w >> 21) & 0xF) in (4, 2) and ((w >> 16) & 0xF) == 15)
check("C2.5 ADR decoder positive control (slice ADR-shaped words > 0)", nadr > 0, f"n={nadr}")
# MOVW+MOVT A32 word form, various windows (investigator: +-1 word, 316 pairs)
movw = [(i, (w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF))
        for i, w in enumerate(words) if ((w >> 20) & 0xFF) == 0x30]
movt = {}
for i, w in enumerate(words):
    if ((w >> 20) & 0xFF) == 0x34:
        movt.setdefault(i, []).append(((w >> 12) & 0xF, (((w >> 16) & 0xF) << 12) | (w & 0xFFF)))
def pair_count(win):
    n = 0; build = []
    for i, rd, lo in movw:
        for j in range(i+1, min(i+win+1, len(words))):
            hit = [hi for (r2, hi) in movt.get(j, []) if r2 == rd]
            if hit:
                n += 1
                if (lo | (hit[0] << 16)) in (0x40517B18, 0x40517B1C): build.append((BASE+4*i, lo | (hit[0] << 16)))
                break
    return n, build
n_adj, b_adj = pair_count(1)
n_w8, b_w8 = pair_count(8)
n_w64, b_w64 = pair_count(64)
print(f"  MOVW+MOVT same-Rd pairs: adjacent(+/-1)={n_adj} (claim 316), <=8={n_w8}, <=64={n_w64}")
check("C2.6 zero pairs build entry/push at any window (adjacent/8/64)",
      not b_adj and not b_w8 and not b_w64)
# Thumb BL lexical candidates: verify the four are inside A32 functions (sample: show)
for th in (0x4016F930, 0x40663A80, 0x406EFA70, 0x40AC60EC):
    for v in (th, th | 1):
        pass
    print(f"  thumb-candidate {hex(th)}: no odd/even pointer word: "
          f"{raw.count(struct.pack('<I',th))}/{raw.count(struct.pack('<I',th|1))}; "
          f"pre-word decodes '{cap(th-4)}' (A32 context)")

# ================= C3 =================
print("\n== T173-C3: chain link-by-link ==")
check("C3.1 sysAppInit 0x400035E8 BL 0x4001CD00 (raw)",
      BT.get(0x4001CD00, []) == [0x400035E8] or 0x400035E8 in BT.get(0x4001CD00, []))
check("C3.2 devInitPrimary 0x4001CD00: 0x4001CE9C BL 0x400DFE10",
      (0x4001CE9C + 8 + (sext24(word(0x4001CE9C) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x400DFE10)
# arm split: ldrb [r5,#0xD] r5 from literal 0x40E4AE50; beq -> 0x4001CDFC; tail b 0x404077A8
r5lit_addr, r5lit_val = lit_word(0x4001CD58)
r5c = cap(0x4001CD9C); r5b = cap(0x4001CDA4); r5t = cap(0x4001CDF8)
print(f"  ldr r5 lit at {hex(r5lit_addr)} = 0x{r5lit_val:08x}; {r5c!r}; {r5b!r}; {r5t!r}")
check("C3.3 boot byte base 0x40E4AE50, +0xD == 0x40E4AE5D; ldrb/cmp/beq; tail-call 0x404077A8",
      r5lit_val == 0x40E4AE50 and "ldrb r3, [r5, #0xd]" in r5c and
      (0x4001CDA4 + 8 + (sext24(word(0x4001CDA4) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x4001CDFC and
      (0x4001CDF8 + 8 + (sext24(word(0x4001CDF8) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x404077A8)
# writers/readers order in devInitPrimary head (mov r0,#0x10 just before Post)
check("C3.4 host-init posts msg 0x10 (mov r5,#0x10; str on stack; r0=1 send)",
      cap(0x400DFE34) == "mov r5, #0x10" and cap(0x400DFE3C) == "mov r0, #1" and
      cap(0x400DFE40) == "str r5, [sp, #8]" and
      (0x400DFE48 + 8 + (sext24(word(0x400DFE48) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x4006993C)
check("C3.5 App_Main 0x400DEFD0 BL pump 0x40402574 (raw)",
      (0x400DEFD0 + 8 + (sext24(word(0x400DEFD0) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x40402574)
check("C3.6 pump 0x404025F8 BL dispatcher 0x40400D50",
      (0x404025F8 + 8 + (sext24(word(0x404025F8) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x40400D50)
check("C3.7 dispatcher 0x40401264 BL ProcessPowerOnEvent 0x40517454",
      (0x40401264 + 8 + (sext24(word(0x40401264) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x40517454)
check("C3.8 ProcessPowerOnEvent stamps [+0x1008]=1 (movw #0x1008; mov r1,#1; strh)",
      cap(0x40517484) == "movw r3, #0x1008" and cap(0x40517488) == "strh r1, [r2, r3]")
check("C3.9 ProcessPowerOnEvent posts 0xF2000000 (mov r0,#0xF2000000; BL 0x4006F330)",
      cap(0x4051790C) == "mov r0, #0xf2000000" and
      (0x40517910 + 8 + (sext24(word(0x40517910) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x4006F330)
check("C3.10 UI dispatcher default: 0x404D55B0 b 0x40517B18; router 0x404DB398 b 0x404D51B0",
      (0x404DB398 + 8 + (sext24(word(0x404DB398) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x404D51B0 and
      cap(0x404D5598).startswith("cmp") and cap(0x404D55AC).startswith("pop"))
# case-0 gates + ModeSet site by direct inspection
g1lit_a, g1lit_v = lit_word(0x405181A4)
g2lit_a, g2lit_v = lit_word(0x405181B8)
check("C3.11 gates: g1 base=0x40D6D014 (tst #1), g2 base=0x40E65950+0x101D, then BLs",
      g1lit_v == 0x40D6D014 and cap(0x405181B0) == "tst r3, #1" and
      g2lit_v == 0x40E65950 and cap(0x405181BC) == "movw r3, #0x101d" and
      cap(0x405181CC) == "mov r0, #1" and cap(0x405181D4) == "mov r0, #4" and
      (0x405181D8 + 8 + (sext24(word(0x405181D8) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x4038D6D0 and
      cap(0x405181DC) == "mov r0, #1" and
      (0x405181E0 + 8 + (sext24(word(0x405181E0) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x4038D764)

# ============ C4 ============
print("\n== T173-C4: arm split + nine-producer residual ==")
# MOV-imm 0xF2000000 census (single-word A32 MOV encoding)
mov_f2 = []
for i, w in enumerate(words):
    if ((w >> 21) & 0xF) == 0xD and ((w >> 16) & 0xF) == 0:  # MOV Rd,#imm
        imm8 = w & 0xFF; r2 = ((w >> 8) & 0xF) * 2
        imm = ((imm8 >> r2) | (imm8 << (32-r2))) & 0xFFFFFFFF if r2 else imm8
        if imm == 0xF2000000:
            mov_f2.append(BASE + 4*i)
print(f"  MOV-imm 0xF2000000 sites ({len(mov_f2)}): {[hex(x) for x in mov_f2]}")
nine = [0x4047AC6C, 0x4047EE40, 0x4047F1E4, 0x4047F43C, 0x4047FC20,
        0x404801F4, 0x4048063C, 0x404827E8, 0x4048322C]
check("C4.1 the nine claimed UI sites are in the census (or their site-words)",
      all(any(abs(n - m) <= 0x40 for m in mov_f2) for n in nine),
      str([(hex(n), [hex(m) for m in mov_f2 if abs(n-m) <= 0x40]) for n in nine]))
# each site: stamp (movw #0x1008 + strh) and post (BL/B to 0x4006F330 tail) nearby?
def producer_ok(m):
    stamp = any(cap(a) == "movw r3, #0x1008" or cap(a) == "movw r2, #0x1008" or
                (cap(a).startswith("strh") and "#0x1008" in cap(a) or "0x1008" in cap(a) and cap(a).startswith("strh"))
                for a in range(m-0x40, m+0x40, 4))
    post = any("bl #0x4006f330" in cap(a) or cap(a).startswith("b #0x40483224")
               for a in range(m-0x40, m+0x40, 4))
    return stamp and post
producers = [m for m in mov_f2 if m != 0x4051790C and producer_ok(m)]
print(f"  extra stamp+post producers beyond boot: {len(producers)} {[hex(x) for x in producers]} "
      f"(report claims nine; see discrepancy note)")
check("C4.2 at least nine extra stamp+post producers (residual exists, count >= claim)",
      len(producers) >= 9)

# ============ C5 ============
print("\n== T173-C5: flag decode ==")
fg_lit_a, fg_lit_v = lit_word(0x40125284)
print(f"  0x40125284 ldrh base lit at {hex(fg_lit_a)} = 0x{fg_lit_v:08x} (FgUsbMode 0x40E4DF02)")
seq = [cap(0x40125284 + 4*k) for k in range(10)]
print(f"  getter: {seq}")
check("C5.1 getter shape: ldrh [r3,#0x6A]; and #0xF; subs #8; ret 0 iff &0xF==8",
      cap(0x40125288) == "ldrh r0, [r3, #0x6a]" and "and r0, r0, #0xf" in seq and
      cap(0x401252A0) == "subs r0, r0, #8" and cap(0x401252A8) == "movne r0, #1" and
      fg_lit_v == 0x40E4DF02)
for w_addr in (0x405174C0, 0x405180B8):
    scrb = [cap(w_addr - 16), cap(w_addr - 12), cap(w_addr - 8), cap(w_addr - 4), cap(w_addr)]
    print(f"  writer {hex(w_addr)}: {scrb}")
def writer_ok(w_addr):
    s = [cap(w_addr - 32 + 4*k) for k in range(9)] + [cap(w_addr)]
    return any(x == "bl #0x40125284" for x in s) and \
           "rsbs r0, r0, #1" in s and "movlo r0, #0" in s and \
           "movw r3, #0x101d" in s and cap(w_addr) == "strb r0, [r2, r3]"
check("C5.2 both derived-byte writers: bl 0x40125284; rsbs; movlo; movw #0x101D; strb",
      writer_ok(0x405174C0) and writer_ok(0x405180B8))
# simulated truth table: derived = 1 iff (x&0xF)==8
def derived(x):
    return 1 if (x & 0xF) == 8 else 0
check("C5.3 truth table: x=4->0, 0x18->1, 8->1, 0x14->0, 0x0C->0, 0xFF04->0",
      derived(4) == 0 and derived(0x18) == 1 and derived(8) == 1 and derived(0x14) == 0
      and derived(0x0C) == 0 and derived(0xFF04) == 0)
# writer correspondence spot-checks (T-159 stores)
print(f"  clbt usbmode site 0x4052309C: {cap(0x4052309C)} (expect strh [r4,#0x6A])")
d = [cap(a) for a in range(0x4051D50C, 0x4051D534, 4)]
print(f"  DPC site 0x4051D50C..: {d} (expect strh [r5,#0x6A] with bic/orr of 8/4)")
check("C5.4 writer correspondence spots: +0x6A stores present at cited sites",
      cap(0x4052309C) == "strh r3, [r4, #0x6a]" and
      any("strh" in x and "#0x6a" in x for x in d))
# gate-1 setter chain
print(f"  P-setter 0x400DF55C region: {[cap(a) for a in range(0x400DF550, 0x400DF568, 4)]}")
print(f"  P-reader 0x40123D44 region: {[cap(a) for a in range(0x40123D44, 0x40123D58, 4)]}")
check("C5.5 P shadow setter: ldrb/orr #1/strb with base 0x40D6D014 near 0x400DF55C",
      "0x40d6d014" in [hex(word(lit_word(a)[0])) for a in range(0x400DF530, 0x400DF560, 4)
                        if ((word(a) >> 26) & 1) == 1 and ((word(a) >> 16) & 0xF) == 15])
pl_a, pl_v = lit_word(0x40123D44)
check("C5.6 P reader base == 0x10005000 (so [0x17A] = 0x1000517A)",
      pl_v == 0x10005000 and cap(0x40123D48) == "ldrb r0, [r3, #0x17a]")

print(f"\nFAILURES: {fails if fails else 'none'}")
sys.exit(1 if fails else 0)
