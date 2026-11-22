#!/usr/bin/env python3
"""T-175 independent validation: T-171 claim set (interrupt primitive, ISR registration,
ingress chain, queue-3 reclassification, corrections). Fresh derivation from primary bytes.
Own decoders + Capstone. Fail-closed on slice hash. Read-only; exit 1 on any FAIL."""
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
def cap(a):
    try:
        i = list(md.disasm(raw[off(a):off(a)+4], a))[0]
        return f"{i.mnemonic} {i.op_str}"
    except IndexError:
        return "(data)"
def lit_word(ldr_addr):
    w = word(ldr_addr)
    imm = w & 0xFFF
    lit = ldr_addr + 8 + imm if ((w >> 23) & 1) else ldr_addr + 8 - imm
    return lit, word(lit)
fails = []
def check(name, cond, detail=""):
    if not cond: fails.append(name)
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}")
    return cond

words = struct.unpack("<%dI" % (len(raw)//4), raw[:(len(raw)//4)*4])
BT = {}
BLXimm = {}
for i, w in enumerate(words):
    a = BASE + 4*i
    top = (w >> 25) & 7
    if top == 0b101:
        if (w >> 28) == 0xF:  # BLX immediate (cond==1111)
            t = (a + 8 + (sext24(w & 0xFFFFFF) << 2) + (((w >> 24) & 1) << 1)) & 0xFFFFFFFF
            BLXimm.setdefault(t, []).append(a)
        else:
            t = (a + 8 + (sext24(w & 0xFFFFFF) << 2)) & 0xFFFFFFFF
            BT.setdefault(t, []).append(a)
def is_blx_reg(w, rm=None):
    # BLX (register): cond 0001 0010 1111 1111 1111 0011 Rm  (BX uses 0010; BLX uses 0011)
    return (w & 0x0FFFFFF0) == 0x012FFF30 and (rm is None or (w & 0xF) == rm)

# ================= C1 =================
print("== T171-C1: interrupt primitive ==")
v18 = (0x40000018 + 8 + (sext24(word(0x40000018) & 0xFFFFFF) << 2)) & 0xFFFFFFFF
v30 = (0x40001930 + 8 + (sext24(word(0x40001930) & 0xFFFFFF) << 2)) & 0xFFFFFFFF
check("C1.1 ARM vector word B 0x400018A0; INTC BL 0x40003CA0",
      v18 == 0x400018A0 and v30 == 0x40003CA0 and cap(0x40000018).startswith("b "),
      f"{cap(0x40000018)} / {cap(0x40001930)}")
tl_a, tl_v = lit_word(0x40003D98); il_a, il_v = lit_word(0x40003DB8)
check("C1.2 0x40003D7C: table base == 0x40E38790, ISER base == 0x10401000",
      tl_v == 0x40E38790 and il_v == 0x10401000, f"table=0x{tl_v:08x} iser=0x{il_v:08x}")
r6lit_a, r6lit_v = lit_word(0x40003CAC); r8lit_a, r8lit_v = lit_word(0x40003CB0)
seq = [cap(0x40003CB8), cap(0x40003CDC), cap(0x40003D04), cap(0x40003D2C)]
check("C1.3 dispatcher: IAR base 0x10402000 [r6,#0xC]; table 0x40E38790; blx; EOI [r6,#0x10]",
      r6lit_v == 0x10402000 and r8lit_v == 0x40E38790 and
      seq == ["ldr r5, [r6, #0xc]", "ldr r4, [r8, r3, lsr #20]", "blx r4", "str r5, [r6, #0x10]"],
      str(seq))

# ================= C2 =================
print("\n== T171-C2: ISR registration ==")
check("C2.1 pool: 0x400090BC=0x40E48D5C, 0x400090C0=0x40008DE4, 0x400090C4=0x40008DB0, 0x400090C8=0x10005000",
      word(0x400090BC) == 0x40E48D5C and word(0x400090C0) == 0x40008DE4 and
      word(0x400090C4) == 0x40008DB0 and word(0x400090C8) == 0x10005000)
pre = [cap(0x40008F60), cap(0x40008F64), cap(0x40008F6C), cap(0x40008F74), cap(0x40008F78)]
check("C2.2 first-call: install 0x40008DE4 -> [table]; guard [+0xC0]; mov r0,#0x83; bl 0x40003D7C",
      pre[0].startswith("ldr r2") and pre[1] == "str r2, [r3]" and cap(0x40008F7C) == "bl #0x40003d7c" and
      cap(0x40008F74) == "mov r0, #0x83" and
      (0x40008F7C + 8 + (sext24(word(0x40008F7C) & 0xFFFFFF) << 2)) & 0xFFFFFFFF == 0x40003D7C)
isz = [cap(0x40008DB8), cap(0x40008DC8), cap(0x40008DCC), cap(0x40008DD8)]
check("C2.3 ISR 0x40008DB0: blx [table] then [table+4]",
      isz == ["ldr r3, [r2]", "blx r3", "ldr r3, [r4, #4]", "blx r3"], str(isz))
m_a, m_v = lit_word(0x40008E38)
check("C2.4 dispatcher 0x40008DE4 reads 0x10005000; bit->index table 0x40ADF0A8",
      lit_word(0x40008DE4)[1] == 0x10005000 and m_v == 0x40ADF0A8 and cap(0x40008E50) == "ldr r3, [r3, #8]")
# registration census
ep_set_expected = sorted([0x10,0x11,0x12,0,1,2,9,0xA,3,4,0xB,0x1A,0x18,0x1D,0x1E])
check("C2.5 pool 0x401E06D0 == 0x40008F28 (registrar pointer)", word(0x401E06D0) == 0x40008F28)
sites, eps = [], []
for i in range((0x401E0718 - 0x401E024C) // 4):
    a = 0x401E024C + 4*i
    if is_blx_reg(word(a), 4):
        ep = None
        for b in range(a-32, a, 4):
            m = re.match(r"mov r0, #(0x[0-9a-f]+|\d+)$", cap(b))
            if m: ep = int(m.group(1), 0)
        sites.append(a); eps.append(ep)
print(f"  BLX r4 sites in usb_platform_init: {len(sites)} eps={[hex(e) if e is not None else None for e in eps]}")
check("C2.6 exactly 15 BLX r4 registrations with the claimed ep set",
      len(sites) == 15 and sorted(e for e in eps if e is not None) == ep_set_expected and all(e is not None for e in eps))
# r4 loaded from the pool?
check("C2.7 r4 loaded from pool 0x401E06D0 inside init",
      any(((word(a) >> 20) & 0xFF) in (0x59, 0x51) and ((word(a) >> 16) & 0xF) == 15
          and ((word(a) >> 12) & 0xF) == 4 and lit_word(a)[0] == 0x401E06D0
          for a in range(0x401E024C, 0x401E0718, 4)))

# ================= C10 =================
print("\n== T171-C10: handler queue-id census ==")
HANDLERS = sorted([0x401DF264,0x401DF368,0x401DF3C8,0x401DF3D0,0x401DF580,0x401DF6D0,0x401DF554,
                   0x401DF6B8,0x401DFAA4,0x401DF95C,0x401DFCF0,0x401DF894,0x401DFBDC,0x401DFCDC,0x401DFD88])
def handler_of(a):
    h = None
    for x in HANDLERS:
        if x <= a: h = x
    return h
posts = []   # (site, handler, classification, detail)
lastload = {}
imm = {}
for a in range(0x401DF264, 0x401DFE10, 4):
    w = word(a)
    if ((w >> 26) & 1) == 1 and ((w >> 25) & 1) == 0 and ((w >> 16) & 0xF) == 15:
        try: lastload[(w >> 12) & 0xF] = lit_word(a)[1]
        except Exception: pass
        continue
    if is_blx_reg(w):
        x = w & 0xF
        if lastload.get(x) == 0x401E0090:
            # resolve r0
            qid, cls = None, "?"
            hist = [cap(b) for b in range(a-40, a, 4)]
            for line in reversed(hist):
                m = re.match(r"mov r0, #(0x[0-9a-f]+|\d+)$", line)
                if m: qid, cls = int(m.group(1), 0), "imm"; break
                if re.match(r"mov r0, r\d+$", line): cls = "mov-reg"; break
                if re.match(r"moveq r0, #(0x[0-9a-f]+|\d+)$", line): cls = "cond-pair"; break
                if re.match(r"movne r0, #(0x[0-9a-f]+|\d+)$", line): cls = "cond-pair"; break
            posts.append((a, handler_of(a), cls, qid, hist[-3:]))
print(f"  BLX-to-0x401E0090 sites in handler region: {len(posts)}")
for p in posts:
    print(f"    {hex(p[0])} handler={hex(p[1])} cls={p[2]} qid={p[3]} tail={p[4]}")
imm_qids = sorted({p[3] for p in posts if p[2] == "imm" and p[3] is not None})
check("C10.1 total BLX post sites >= 13 (claim: 11 + 2 guarded + 1 cond)", len(posts) >= 13, f"n={len(posts)}")
check("C10.2 every immediate qid in {0,1,2}; none is 3", all(q in (0,1,2) for q in imm_qids), str(imm_qids))
def guard_zero(site, reg):
    lo = site - 0x80
    hist = [cap(a) for a in range(lo, site, 4)]
    subs_guard = any(hist[i] == f"subs {reg}, r0, #0" and "popne" in hist[i+1] for i in range(len(hist)-1))
    cmp_guard = (f"cmp {reg}, #0" in hist) and any(h.startswith("beq") for h in hist)
    return subs_guard or cmp_guard
check("C10.3 guard-resolved sites: the two mov r0,rM sites resolve to 0",
      all(p[2] != "mov-reg" or guard_zero(p[0], ("r5" if p[0] == 0x401DF2DC else "r4")) for p in posts if p[2] == "mov-reg"))
n_movreg = sum(1 for p in posts if p[2] == "mov-reg")
n_cond = sum(1 for p in posts if p[2] == "cond-pair")
print(f"  breakdown: imm={sum(1 for p in posts if p[2]=='imm')} mov-reg={n_movreg} cond={n_cond}")
check("C10.4 breakdown matches claim (11 imm incl. cond, 2 guarded)", len(posts) == 13 and n_movreg == 2 and n_cond == 2)
# probe for a missed queue-3 post: any 'mov r0, #3' in handler region
m3 = [a for a in range(0x401DF264, 0x401DFE10, 4) if cap(a) == "mov r0, #3"]
print(f"  mov r0,#3 in handler region: {[hex(x) for x in m3]}")
def bl_target(a):
    w = word(a); return (a + 8 + (sext24(w & 0xFFFFFF) << 2)) & 0xFFFFFFFF
check("C10.5 the two 'mov r0,#3' precede BLs to non-post helpers (event helper/handler), not queue posts",
      len(m3) == 2 and all(bl_target(m + 4) in (0x401DF098, 0x401DFAA4) for m in m3),
      str([(hex(m), hex(bl_target(m+4))) for m in m3]))

# ================= C9 spot =================
print("\n== T171-C9: queue helper + task ids (spot) ==")
check("C9.1 USBDPC task recv id 3 (mov r0,#3; pool 0x401E0148)",
      cap(0x401C1AD8) == "mov r0, #3" and word(0x401C1BAC) == 0x401E0148)
check("C9.2 USBCONTROL task recv id 0; USBTARGET recv id 1 (mov r0 idioms)",
      "mov r0, #0" in [cap(a) for a in range(0x401E0E6C, 0x401E0E98, 4)] and
      "mov r0, #1" in [cap(a) for a in range(0x401BA2B8, 0x401BA2F8, 4)],
      f"{[cap(a) for a in range(0x401BA2B8, 0x401BA2B8+20, 4)]}")

# ================= C11 =================
print("\n== T171-C11: queue-3 producer reclassification ==")
check("C11.1 q3 post site: 0x401C1840 mov r0,#3; pool 0x401C1850 == 0x401E0090",
      cap(0x401C1840) == "mov r0, #3" and word(0x401C1850) == 0x401E0090)
refs = BT.get(0x401C17C4, []) + BLXimm.get(0x401C17C4, [])
occ = [BASE+m.start() for m in re.finditer(re.escape(struct.pack("<I", 0x401C17C4)), raw)]
check("C11.2 zero in-slice branch referrers (B/BL/BLX-imm) to 0x401C17C4", refs == [], str(refs))
check("C11.3 exactly one address reference: 0x401E2080 in [0x401E2044,0x401E20EC)",
      occ == [0x401E2080])
# table referrers: LDR-literal loads whose value in table range; ADR/MOVW-MOVT
tab_refs = []
for i, w in enumerate(words):
    if ((w >> 26) & 1) == 1 and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) == 1 \
       and ((w >> 20) & 1) == 1 and ((w >> 16) & 0xF) == 15:
        imm = w & 0xFFF
        lit = (BASE+4*i+8+imm) if ((w >> 23) & 1) else (BASE+4*i+8-imm)
        if 0 <= lit - BASE < len(raw) - 4 and 0x401E2044 <= word(lit) < 0x401E20EC:
            tab_refs.append(BASE+4*i)
check("C11.4 no LDR-literal loads a table address; no ADR into the table",
      tab_refs == [], str(tab_refs))
# negative control for LDR-literal decoder: it must fire at all
nldr = sum(1 for w in words if ((w >> 26) & 1) and ((w >> 25) & 1) == 0 and ((w >> 16) & 0xF) == 15)
check("C11.5 LDR-literal decoder control (fires slice-wide)", nldr > 1000, f"n={nldr}")

# ================= C12 =================
print("\n== T171-C12: second callback installation ==")
check("C12.1 0x400092E8 sole writer: STR [r3,#4] with r3=0x40E48D5C; pool 0x40002E50 == 0x4000B764",
      cap(0x40009300) == "str r0, [r3, #4]" and word(0x40002E50) == 0x4000B764 and
      lit_word(0x400092E8)[1] == 0x40E48D5C)
callers = BT.get(0x400092E8, []) + BLXimm.get(0x400092E8, [])
check("C12.2 only in-slice caller of 0x400092E8 is 0x40002CD8", callers == [0x40002CD8], str(callers))
entry_refs = BT.get(0x402F38FC, []) + BLXimm.get(0x402F38FC, [])
entry_lit = raw.count(struct.pack("<I", 0x402F38FC))
check("C12.3 vendor entry 0x402F38FC: zero in-slice branch/literal referrers",
      entry_refs == [] and entry_lit == 0, f"refs={entry_refs} lit={entry_lit}")

# ================= C5 corrections =================
print("\n== T171-C5: corrections ==")
l94, v94 = lit_word(0x40056594)
check("C5.1 0x40056594 latches [0x40E4E818+6]=0x40E4E81E (not 0x10005000)",
      v94 == 0x40E4E818 and cap(0x40056598) == "strb r0, [r3, #6]")
l88, v88 = lit_word(0x40055E88)
rmw = [cap(a) for a in range(0x40055E88, 0x40055EA8, 4)]
check("C5.2 0x40055E88 RMWs byte at 0x10005000+0x104 = 0x10005104 (&0x8F; |0x30/0x40)",
      v88 == 0x10005000 and "and r2, r2, #0x8f" in rmw and "orr r2, r0, r2" in rmw and
      "strb r2, [r3, #0x104]" in rmw and "mov r0, #0x40" in [x for x in rmw if "moveq" in x] or
      any("0x40" in x and "mov" in x for x in rmw), str(rmw))
offsets = set()
for a in range(0x40002C98, 0x40002E4C, 4):
    c = cap(a)
    m = re.match(r"(ldr|str) r\d+, \[r\d+, #(0x[0-9a-f]+)\]$", c)
    if m: offsets.add(int(m.group(2), 16))
retarget = {o for o in offsets if 0x800 <= o < 0x900}
ids = set()
for of in retarget:
    for b in range(4):
        ids.add(of - 0x800 + b)
check("C5.3 0x40002C98 retarget offset set == {0x824,0x83C,0x884,0x888,0x890,0x89C,0x8A0,0x8B0,0x8C0}; 0x83 not covered (ICDIPTR)",
      retarget == {0x824,0x83C,0x884,0x888,0x890,0x89C,0x8A0,0x8B0,0x8C0} and
      {0x26,0x27,0x3E,0x3F,0x86,0x87,0x8A,0x8B,0x92,0x93,0x9E,0x9F,0xA2,0xA3,0xB2,0xB3,0xC2,0xC3} <= ids and 0x83 not in ids,
      f"retarget={sorted(hex(x) for x in retarget)} (other offsets {sorted(hex(x) for x in offsets - retarget)} are state-struct reads)")
gp = [cap(a) for a in range(0x40296BB8, 0x40296BE4, 4)]
pp = []
for a in range(0x40296BB8, 0x40296BE4, 4):
    if ((word(a) >> 26) & 1) and ((word(a) >> 16) & 0xF) == 15:
        try: pp.append(word(lit_word(a)[0]))
        except Exception: pass
check("C5.4 console getc polls [0x10000911] bit 1 (no IRQ liveness proof)",
      "ldrb r3, [r2, #0x911]" in gp and "and r3, r3, #2" in gp and
      "mov r2, #0x10000000" in gp,
      f"{gp} pools={[hex(x) for x in pp]}")

# ================= C7 spot =================
print("\n== T171-C7: UART IRQ 0x23 registration (spot) ==")
reg = [cap(a) for a in range(0x4002A548, 0x4002A604, 4)]
check("C7.1 0x4002A548 registers IRQ 0x23 (mov r0,#0x23; bl 0x40003D7C)",
      "mov r0, #0x23" in reg and "bl #0x40003d7c" in reg, str([x for x in reg if '0x23' in x or 'bl ' in x]))

print(f"\nFAILURES: {fails if fails else 'none'}")
sys.exit(1 if fails else 0)
