#!/usr/bin/env python3
"""T-300 independent validation (validator-owned). Re-derives A-G from primary
inputs with the validator's own decoder/interpreter; no builder/gate code copied
as validation. Read-only on the repo except stdout. Run: python3 -I tests/t300-validation.py

T-315 bookkeeping (owner direction 2026-12-04, lead-executed): the 46 stale-image
checks (3 V0 + 27 A + 16 B -- the T-311-era 126-word/0x200/32-block image epoch,
pinned against the current 128-word/0x1B0/27-block image) are EXPECTED FAILURES.
They still run, stay visible as `xfail` lines, the exit status ignores them, and
if one ever passes again (xpass: a re-epoch back to the old image) the suite
goes red until the expectation is re-decided. Nothing outside the exact label
set is masked; any other FAIL is plainly red.
"""
import hashlib, importlib.util, os, struct, subprocess, sys, tempfile, types
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
N = 0; FAILS = []; XF = 0
# T-315 bookkeeping (owner direction 2026-12-04, lead-executed): the exact 46
# stale-image labels below (3 V0 + 27 A + 16 B) are the deliberately-preserved
# recorded evidence of the T-311 retrofit era -- the tool SHA 37f1b8e3... and
# the 126-word / 0x200-span / 32-block / image-SHA 2c48c2b5 epoch of the m2s
# read gadget -- superseded at HEAD by the 128-word / 0x1B0-span / 27-block /
# 40837405 image re-pinned by T-313/T-314 (33ab233/34e9246; validator 452aa4b:
# "the 46 FAILs are EXACTLY the recorded stale-image set"). Marked EXPECTED
# FAILURES, not retired: they keep running, stay visible as xfail lines, and an
# xpass (a check unexpectedly passing again -- a re-epoch back to the old
# image) goes red so the epoch expectation must be re-decided, not silently rot.
XFAIL = {
    # -- V0: the pinned epoch markers themselves (3) --
    "V0 tool SHA 37f1b8e3",
    "V0 lengths 126/107",
    "V0 image SHA 2c48c2b5",
    # -- A: the old-epoch image structure checks (27) --
    "A0 tail/pool adjacency, pool=115",
    "A3 head == m2w verbatim except computed fixups",
    "A4 head branches decode to SUCC/CONV/E1",
    "A5 head literals decode to pool[1..4]",
    "A8 table == (base,padded,shift=log2 width,actual) derivation",
    "A10 middle table literal -> table VA 0x40E4F03C",
    "A11 table load M+9 Rn=r0 (register-field class)",
    "A11 table load M+10 Rn=r0 (register-field class)",
    "A12 base/len miss branches -> common MISS 69",
    "A14 dispatch CMP immediate-form #2 at M+14",
    "A14 branch -> loop 57",
    "A14 dispatch CMP immediate-form #1 at M+16",
    "A14 branch -> loop 63",
    "A15 byte loop LDRB/STRB post-incr imm1",
    "A16 word loop LDR/STR post-incr imm4",
    "A17 half loop LDRH/STRH post-incr imm2",
    "A18 all loops exit -> WB 91",
    "A19 loop back-branches",
    "A20 MISS +16, count loop, exhausted -> E1",
    "A21 WB w96 present",
    "A22 WB w96 = mov r3,r3,lsr r4",
    "A23 WB literals -> OUT base / READ magic",
    "A24 E1 mov + converge + hop + SUCC -> tail",
    "A25 tail loads saved r0/r1, ldr pc, nop",
    "A26 pool exact (incl 4 dead inherited words 121-124)",
    "A28 all 7 literal loads stay in pool",
    "A31 capstone agrees width loops + lsr",
    # -- B: the old-epoch image behavioural checks (16) --
    "B 0x10004054: own-interpreter exit",
    "B 0x100040b4: own-interpreter exit",
    "B 0x10001300: own-interpreter exit",
    "B 0x10001304: own-interpreter exit",
    "B non-match wrong counter: silent return, STATE untouched",
    "B non-match wrong mode: silent return, STATE untouched",
    "B out-of-whitelist (0x10004058,4): E1 TERMINATED",
    "B out-of-whitelist (0x10004000,4): E1 TERMINATED",
    "B out-of-whitelist (0x10001308,4): E1 TERMINATED",
    "B out-of-whitelist (0x10004054,8): E1 TERMINATED",
    "B out-of-whitelist (0x10004054,16): E1 TERMINATED",
    "B unaligned base: silent return",
    "B unaligned len: silent return",
    "B planted padding over-read is DETECTED by own load census",
    "B planted padding plant changes COUNT to 4",
    "B planted shift defect changes COUNT/SUM",
}
def ck(ok, label, detail=""):
    global N, XF; N += 1
    if label in XFAIL:
        if ok:
            FAILS.append(label); print(f"XPASS {label} [stale-image expectation now wrong -- re-decide the epoch]")
        else:
            XF += 1; print(f"xfail {label} [stale-image, expected]")
        return
    if not ok: FAILS.append(label); print(f"FAIL {label} [{detail}]")
    else: print(f"ok   {label}")
def hx(v): return "None" if v is None else f"{v:#x}"
def load_tool(path=None):
    p = path or os.path.join(REPO, "tools/h12/sidc-payload.py")
    spec = importlib.util.spec_from_file_location("sidc_v", p); m = importlib.util.module_from_spec(spec); sys.modules["sidc_v"] = m; spec.loader.exec_module(m); return m
tool = load_tool()
tool.use_memread_layout_b(); tool.use_m2s_image(); W = list(tool.MR2S_IMAGE_WORDS)
tool.use_m2w_image(); M2W = list(tool.MR2W_IMAGE_WORDS)
tool.use_memread_layout_b(); tool.use_m2s_image()
ck(hashlib.sha256(open(os.path.join(REPO, "tools/h12/sidc-payload.py"), "rb").read()).hexdigest() == "37f1b8e3576fa36a56a4b72af680b3e90da8f20efdc60b22a9c237ef77ac4177", "V0 tool SHA 37f1b8e3")
ck(len(W) == 126 and len(M2W) == 107, "V0 lengths 126/107", f"{len(W)}/{len(M2W)}")
blob = b"".join(struct.pack("<I", w) for w in W)
ck(hashlib.sha256(blob).hexdigest() == "2c48c2b53b6e0668279b3251d2c6d871fdc0f69e81bd51a50c21db24722b49ec" == tool.MR2S_IMAGE_SHA256, "V0 image SHA 2c48c2b5")
ck(tool.MR_A_VA == 0x40E4EF10 and tool.MR_A_OFF == 0x100E and tool.MR_IMAGE_SPAN == 0x200 and tool.MR_IMAGE_BLOCKS == 32, "V0 layout-B placement + span")
end_off = tool.MR_A_OFF + tool.MR_IMAGE_SPAN
ck(end_off == 0x120E and 0x1216 - end_off == 8, "V0 gap spare is 8 B to 0x1216 (NOT 0x106 as commit/tool comment state)", f"end {end_off:#x}")
ck(tool.MR2S_ENTRIES == ((0x10004054, 4, 2, 2), (0x100040B4, 16, 1, 16), (0x10001300, 4, 4, 4), (0x10001304, 4, 1, 1)), "V0 entries (base,padded,width,actual)")
def sx(v, b):
    s = 1 << (b - 1); return (v & (s - 1)) - (v & s)
def is_br(w): return ((w >> 28) & 15) != 15 and ((w >> 25) & 7) == 5
def br_tgt(i, w): return i + 2 + sx(w & 0xFFFFFF, 24)
def is_lit(w): return ((w >> 26) & 3) == 1 and ((w >> 25) & 1) == 0 and ((w >> 24) & 1) == 1 and ((w >> 22) & 1) == 0 and ((w >> 20) & 1) == 1 and ((w >> 16) & 15) == 15
def lit_tgt(i, w): return i + 2 + (w & 0xFFF) // 4
POOL = 115
ck(W.count(0x4005B90C) == 1 and W.index(0x4005B90C) == POOL and W[POOL - 2] == 0xE59FF000 and W[POOL - 1] == 0xE320F000, "A0 tail/pool adjacency, pool=115")
def lit_word(rd, pool_off, idx): return 0xE59F0000 | (rd << 12) | ((pool_off - idx - 2) * 4)
def br_word(cond, tgt, idx): return (cond << 28) | 0x0A000000 | ((tgt - idx - 2) & 0xFFFFFF)
old_lit = {i: lit_tgt(i, M2W[i]) for i in (0, 6, 10, 22)}
ck(old_lit == {0: 97, 6: 98, 10: 99, 22: 100}, "A1 m2w head lit targets are pool offsets 1..4", str(old_lit))
head_fix = {0: lit_word(12, 116, 0), 6: lit_word(2, 117, 6), 10: lit_word(2, 118, 10), 22: lit_word(0, 119, 22), 8: br_word(1, 110, 8), 12: br_word(1, 106, 12), 15: br_word(1, 106, 15), 26: br_word(1, 106, 26), 28: br_word(1, 106, 28), 30: br_word(1, 106, 30), 32: br_word(8, 107, 32)}
ck(len(head_fix) == 11, "A2 exactly 11 head fixups computed")
exp_head = list(M2W[:33])
for i, w in head_fix.items(): exp_head[i] = w
ck(W[:33] == exp_head, "A3 head == m2w verbatim except computed fixups")
ck(all(br_tgt(i, W[i]) in (106, 107, 110) for i in (8, 12, 15, 26, 28, 30, 32)), "A4 head branches decode to SUCC/CONV/E1")
ck(all(lit_tgt(i, W[i]) == POOL + k for i, k in zip((0, 6, 10, 22), (1, 2, 3, 4))), "A5 head literals decode to pool[1..4]")
old_br = {i: br_tgt(i, M2W[i]) for i in (8, 12, 15, 26, 28, 30, 32)}
ck(old_br == {8: 91, 12: 82, 15: 82, 26: 82, 28: 84, 30: 84, 32: 84}, "A6 m2w old branch targets: w8->91 CONV hop, w12/15/26->82 SUCC, w28/30/32->84 E0-store (m2s retargets 28/30 to silent SUCC 106 and 32 to E1 107)", str(old_br))
exp_tbl = []
for b, p, w, a in tool.MR2S_ENTRIES:
    ck(p % 4 == 0 and a <= p and (w & (w - 1)) == 0, "A7 entry padded-aligned, width power-of-two", f"{b:#x}")
    exp_tbl += [b, p, {4: 2, 2: 1, 1: 0}[w], a]
ck(W[75:91] == exp_tbl and W[75:91] == tool.MR2S_TABLE_WORDS, "A8 table == (base,padded,shift=log2 width,actual) derivation")
ck([(b, b + a) for b, p, w, a in tool.MR2S_ENTRIES] == [(0x10004054, 0x10004056), (0x100040B4, 0x100040C4), (0x10001300, 0x10001304), (0x10001304, 0x10001305)], "A9 actual ranges exact; padding excluded")
M = 33
def ls_fields(w): return dict(L=(w >> 20) & 1, B=(w >> 22) & 1, P=(w >> 24) & 1, U=(w >> 23) & 1, rn=(w >> 16) & 15, rd=(w >> 12) & 15, imm=w & 0xFFF)
ck(lit_tgt(M, W[M]) == 120 and W[120] == 0x40E4F03C == tool.MR_A_VA + 75 * 4, "A10 middle table literal -> table VA 0x40E4F03C")
for off in (3, 6, 9, 10):
    f = ls_fields(W[M + off]); ck(f['rn'] == 0 and f['rd'] == (3 if off < 9 else (4 if off == 9 else 5)) and f['L'] == 1 and f['B'] == 0, f"A11 table load M+{off} Rn=r0 (register-field class)", str(f))
ck(br_tgt(M + 5, W[M + 5]) == 69 and br_tgt(M + 8, W[M + 8]) == 69, "A12 base/len miss branches -> common MISS 69")
ck(W[M + 1] == 0xE3A03004 and W[M + 2] == 0xE58C3038, "A13 count=4 stored to [ip,#0x38]")
for off, imm, loop in ((14, 2, 57), (16, 1, 63)):
    w = W[M + off]; ck(((w >> 25) & 1) == 1 and ((w >> 21) & 15) == 10 and (w & 0xFF) == imm, f"A14 dispatch CMP immediate-form #{imm} at M+{off}", f"{w:08x}")
    ck(br_tgt(M + off + 1, W[M + off + 1]) == loop, f"A14 branch -> loop {loop}")
ck(W[M + 20] == 0xE4D13001 and W[M + 21] == 0xE4C03001, "A15 byte loop LDRB/STRB post-incr imm1")
ck(W[M + 26] == 0xE4913004 and W[M + 27] == 0xE4803004, "A16 word loop LDR/STR post-incr imm4")
ck(W[M + 32] == 0xE0D130B2 and W[M + 33] == 0xE0C030B2, "A17 half loop LDRH/STRH post-incr imm2")
ck(br_tgt(M + 19, W[M + 19]) == 91 and br_tgt(M + 25, W[M + 25]) == 91 and br_tgt(M + 31, W[M + 31]) == 91, "A18 all loops exit -> WB 91")
ck(br_tgt(M + 23, W[M + 23]) == 51 and br_tgt(M + 29, W[M + 29]) == 57 and br_tgt(M + 35, W[M + 35]) == 63, "A19 loop back-branches")
ck(W[M + 36] == 0xE2800010 and br_tgt(M + 40, W[M + 40]) == 36 and br_tgt(M + 41, W[M + 41]) == 107, "A20 MISS +16, count loop, exhausted -> E1")
ck(W[96] == 0xE1A03433, "A21 WB w96 present")
w = W[96]; ck(((w >> 21) & 15) == 13 and ((w >> 5) & 3) == 1 and ((w >> 8) & 15) == 4 and (w & 15) == 3 and ((w >> 12) & 15) == 3, "A22 WB w96 = mov r3,r3,lsr r4", f"{w:08x}")
ck(lit_tgt(92, W[92]) == 116 and lit_tgt(102, W[102]) == 125 and W[125] == 0x52454144, "A23 WB literals -> OUT base / READ magic")
ck(W[107] == 0xE3A020E1 and br_tgt(108, W[108]) == 109 and W[109] == 0xE58C2024 and br_tgt(110, W[110]) == 111 and br_tgt(106, W[106]) == 111, "A24 E1 mov + converge + hop + SUCC -> tail")
ck(W[111] == 0xE59C0018 and W[112] == 0xE59C101C and W[113] == 0xE59FF000 and W[114] == 0xE320F000, "A25 tail loads saved r0/r1, ldr pc, nop")
ck(W[115:] == [0x4005B90C, 0x40E4EB00, 0x5A5A0001, 0x52455100, 0x5A5A5A5A, 0x40E4F03C, 0xFFFFE000, 0x3F004000, 0xFFFF0033, 0x3F000011, 0x52454144], "A26 pool exact (incl 4 dead inherited words 121-124)")
brs = [i for i, w in enumerate(W[:115]) if is_br(w)]; lits = [i for i, w in enumerate(W[:115]) if is_lit(w)]
ck(all(0 <= br_tgt(i, W[i]) < 115 for i in brs), f"A27 all {len(brs)} code branches stay in code region")
ck(all(115 <= lit_tgt(i, W[i]) < 126 for i in lits), f"A28 all {len(lits)} literal loads stay in pool")
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM); dec = {}
    for i, w in enumerate(W[:115]):
        ins = list(md.disasm(struct.pack("<I", w), tool.MR_A_VA + 4 * i)); ck(len(ins) == 1, f"A30 capstone decodes w{i}", f"{w:08x}")
        if ins: dec[i] = ins[0].mnemonic
    ck([dec[i] for i in (53, 54, 59, 60, 65, 66, 96)] == ["ldrb", "strb", "ldr", "str", "ldrh", "strh", "lsr"], "A31 capstone agrees width loops + lsr", str([dec[i] for i in (53, 54, 59, 60, 65, 66, 96)]))
except ImportError:
    print("note capstone absent")
OUT = tool.MR_OUT_VA; A_VA = tool.MR_A_VA
SRC = {0x10004054: 0xCD, 0x10004055: 0xAB, 0x10004056: 0x77, 0x10004057: 0x66, 0x10001300: 0xEF, 0x10001301: 0xBE, 0x10001302: 0xAD, 0x10001303: 0xDE, 0x10001304: 0xA5, 0x10001305: 0x11, 0x10001306: 0x22, 0x10001307: 0x33}
for i in range(16): SRC[0x100040B4 + i] = 0x10 + i
def run(src, ln, words=None, mode=2, counter=None, steps_max=20000):
    words = list(W if words is None else words); mem = {}
    req = {0x00: tool.MR_REQ_MAGIC, 0x04: mode, 0x08: src, 0x0C: ln, 0x10: 0, 0x14: tool.mr_request_check(mode, src, ln), 0x20: (tool.MR_SEED if counter is None else counter), 0x24: 0}
    for off, v in req.items(): mem[OUT + off] = v
    def rd_word(a):
        if a in mem: return mem[a]
        if OUT <= a < OUT + tool.MR_OUT_LEN: return 0
        if A_VA <= a < A_VA + len(words) * 4: return words[(a - A_VA) // 4]
        if a in SRC and all(a + i in SRC for i in range(4)): return int.from_bytes(bytes(SRC[a + i] for i in range(4)), 'little')
        return None
    def rd_byte(a):
        if a in SRC: return SRC[a]
        if OUT <= a < OUT + tool.MR_OUT_LEN: return (mem.get(a & ~3, 0) >> (8 * (a & 3))) & 0xFF
        if A_VA <= a < A_VA + len(words) * 4: return (words[(a - A_VA) // 4] >> (8 * (a & 3))) & 0xFF
        return None
    def wr_word(a, v):
        if OUT <= a < OUT + tool.MR_OUT_LEN: mem[a] = v & 0xFFFFFFFF; return True
        return False
    def wr_byte(a, v):
        if OUT <= a < OUT + tool.MR_OUT_LEN:
            lo = a & ~3; mem[lo] = (mem.get(lo, 0) & ~(0xFF << (8 * (a & 3)))) | ((v & 0xFF) << (8 * (a & 3))); return True
        return False
    r = {i: 0 for i in range(16)}; r[0] = 0x4185B700; r[1] = src; r[2] = ln; r[12] = OUT
    Z = C = False; pc = 0; steps = 0; loads = []; stores = []
    while pc < 115 and steps < steps_max:
        steps += 1; w = words[pc]
        if is_br(w):
            cond = (w >> 28) & 15; take = {14: True, 0: Z, 1: not Z, 2: C, 3: not C, 8: C and not Z}.get(cond)
            if take is None: return ("fault", f"cond {cond} w{pc}", mem, loads, stores)
            pc = br_tgt(pc, w) if take else pc + 1; continue
        if ((w >> 12) & 15) == 15: return ("exit", pc, mem, loads, stores)
        if ((w >> 25) & 7) == 0 and ((w >> 7) & 1) and ((w >> 4) & 1) and ((w >> 22) & 1) == 1:
            L = (w >> 20) & 1; P = (w >> 24) & 1; U = (w >> 23) & 1; rn = (w >> 16) & 15; rd = (w >> 12) & 15; off = (((w >> 4) & 0xF0) | (w & 15))
            a = (r[rn] + (off if U else -off)) & 0xFFFFFFFF if P else r[rn]
            if L:
                lo, hi = rd_byte(a), rd_byte(a + 1)
                if lo is None or hi is None: return ("fault", f"LDRH {a:#x} w{pc}", mem, loads, stores)
                r[rd] = lo | (hi << 8); loads.append(("ldrh", a))
            else:
                if not wr_byte(a, r[rd] & 0xFF) or not wr_byte(a + 1, (r[rd] >> 8) & 0xFF): return ("fault", f"STRH out w{pc}", mem, loads, stores)
                stores.append((a, r[rd] & 0xFFFF, 2))
            if not P: r[rn] = (r[rn] + (off if U else -off)) & 0xFFFFFFFF
            pc += 1; continue
        if ((w >> 26) & 3) == 1:
            L = (w >> 20) & 1; B = (w >> 22) & 1; P = (w >> 24) & 1; U = (w >> 23) & 1; rn = (w >> 16) & 15; rd = (w >> 12) & 15; imm = w & 0xFFF
            base = (A_VA + 4 * pc + 8) if rn == 15 else r[rn]; a = (base + (imm if U else -imm)) & 0xFFFFFFFF if P else base
            if L:
                if B:
                    v = rd_byte(a)
                    if v is None: return ("fault", f"LDRB {a:#x} w{pc}", mem, loads, stores)
                    r[rd] = v; loads.append(("ldrb", a))
                else:
                    v = rd_word(a)
                    if v is None: return ("fault", f"LDR {a:#x} w{pc}", mem, loads, stores)
                    r[rd] = v; loads.append(("ldr", a))
            else:
                if B:
                    if not wr_byte(a, r[rd]): return ("fault", f"STRB out w{pc}", mem, loads, stores)
                    stores.append((a, r[rd] & 0xFF, 1))
                else:
                    if not wr_word(a, r[rd]): return ("fault", f"STR out w{pc}", mem, loads, stores)
                    stores.append((a, r[rd], 4))
            if not P and rn != 15: r[rn] = (r[rn] + (imm if U else -imm)) & 0xFFFFFFFF
            pc += 1; continue
        if ((w >> 26) & 3) == 0:
            I = (w >> 25) & 1; opc = (w >> 21) & 15; S = (w >> 20) & 1; rn = (w >> 16) & 15; rd = (w >> 12) & 15
            if I:
                rot, imm8 = (w >> 8) & 15, w & 0xFF; op2 = ((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot))) & 0xFFFFFFFF if rot else imm8
            elif ((w >> 4) & 1) and not ((w >> 7) & 1):
                rs = (w >> 8) & 15; sh = (w >> 5) & 3; rm = w & 15; amt = r[rs] & 0xFF
                if sh != 1: return ("fault", f"regshift w{pc}", mem, loads, stores)
                op2 = ((r[rm] >> amt) & 0xFFFFFFFF) if amt else r[rm]
            else:
                sh = (w >> 5) & 3; amt = (w >> 7) & 31; rm = w & 15; op2 = r[rm]
                if sh == 0 and amt: op2 = (op2 << amt) & 0xFFFFFFFF
                elif sh == 1: op2 = (op2 >> amt) if amt else op2
                elif sh != 0 or amt: return ("fault", f"shift w{pc}", mem, loads, stores)
            a = r[rn]
            if opc == 10: Z = ((a - op2) & 0xFFFFFFFF) == 0; C = (a >= op2); pc += 1; continue
            if opc == 8: Z = (a & op2) == 0; pc += 1; continue
            res = {0: a & op2, 1: a ^ op2, 2: (a - op2) & 0xFFFFFFFF, 3: (op2 - a) & 0xFFFFFFFF, 4: (a + op2) & 0xFFFFFFFF, 12: a | op2, 13: op2, 14: a & ~op2 & 0xFFFFFFFF}.get(opc)
            if res is None: return ("fault", f"dp opc {opc} w{pc}", mem, loads, stores)
            if S:
                Z = (res == 0)
                if opc == 2: C = (a >= op2)
                elif opc == 4: C = ((a + op2) > 0xFFFFFFFF)
                elif opc == 3: C = (op2 >= a)
                else: return ("fault", f"S dp opc {opc} w{pc}", mem, loads, stores)
            r[rd] = res & 0xFFFFFFFF; pc += 1; continue
        return ("fault", f"unmodelled {w:08x} w{pc}", mem, loads, stores)
    return ("runoff", pc, mem, loads, stores)
EXPECT = {0x10004054: (4, "ldrh", 2, 1, 0xABCD), 0x100040B4: (16, "ldrb", 16, 16, sum(range(0x10, 0x20))), 0x10001300: (4, "ldr", 4, 1, 0xDEADBEEF), 0x10001304: (4, "ldrb", 1, 1, 0xA5)}
for src, (pln, wcls, aln, units, sm) in EXPECT.items():
    kind, info, mem, loads, stores = run(src, pln)
    ck(kind == "exit", f"B {src:#x}: own-interpreter exit", str(info))
    data_loads = [(c, a) for c, a in loads if src <= a < src + aln]
    pad_loads = [(c, a) for c, a in loads if src + aln <= a < src + pln]
    other_src = [(c, a) for c, a in loads if any(lo <= a < lo + aa for lo, pp, ww, aa in tool.MR2S_ENTRIES) and not (src <= a < src + aln)]
    ck(len(data_loads) == units and all(c == wcls for c, a in data_loads), f"B {src:#x}: {units} x {wcls} over ACTUAL", str(data_loads))
    ck(not pad_loads and not other_src, f"B {src:#x}: padding NEVER read (own load census)", f"pad={pad_loads} other={other_src}")
    dat = [mem.get(OUT + 0x40 + 4 * i, 0) for i in range((aln + 3) // 4)]; raw = b"".join(struct.pack("<I", x) for x in dat)[:aln]; want = bytes(SRC[src + i] for i in range(aln))
    ck(raw == want, f"B {src:#x}: data bytes match modelled source", raw.hex())
    ck(mem.get(OUT + 0x24) == 1 and mem.get(OUT + 0x28) == units and mem.get(OUT + 0x2C) == sm and mem.get(OUT + 0x30) == tool.MR_RES_MAGIC, f"B {src:#x}: STATE/COUNT/SUM/MAGIC", f"{mem.get(OUT+0x24)} {mem.get(OUT+0x28)} {mem.get(OUT+0x2C)}")
    ck(mem.get(OUT + 0x34) == src and mem.get(OUT + 0x38) == pln and mem.get(OUT + 0x20) == tool.MR_SEED + 1, f"B {src:#x}: echoes + counter", "")
    ck(all(OUT <= a < OUT + tool.MR_OUT_LEN for a, _, _ in stores), f"B {src:#x}: every store inside OUT", "")
for label, kw in [("wrong counter", dict(counter=tool.MR_SEED + 5)), ("wrong mode", dict(mode=3))]:
    kind, info, mem, loads, stores = run(0x10004054, 4, **kw); ck(kind == "exit" and mem.get(OUT + 0x24, 0) == 0, f"B non-match {label}: silent return, STATE untouched", kind)
for src, ln in [(0x10004058, 4), (0x10004000, 4), (0x10001308, 4), (0x10004054, 8), (0x10004054, 16)]:
    kind, info, mem, loads, stores = run(src, ln); ck(kind == "exit" and mem.get(OUT + 0x24) == 0xE1, f"B out-of-whitelist ({src:#x},{ln}): E1 TERMINATED", f"{kind}/{mem.get(OUT+0x24)}")
for src, ln, label in [(0x10004056, 4, "unaligned base"), (0x10004054, 2, "unaligned len")]:
    kind, info, mem, loads, stores = run(src, ln); ck(kind == "exit" and mem.get(OUT + 0x24, 0) == 0, f"B {label}: silent return", kind)
bad = list(W); bad[33 + 38] = 0xE1A03003; kind, _, _, _, _ = run(0x10004058, 4, words=bad); ck(kind in ("runoff", "fault"), "B planted no-decrement bites", kind)
bad2 = list(W); bad2[33 + 9] = 0xE59CC008; kind, _, _, _, _ = run(0x100040B4, 16, words=bad2); ck(kind == "fault", "B planted wrong-register (Rn=ip) bites", kind)
bad3 = list(W); bad3[90] = 4; kind, info, mem, loads, stores = run(0x10001304, 4, words=bad3); pad = [a for c, a in loads if 0x10001305 <= a < 0x10001308]
ck(len(pad) > 0, "B planted padding over-read is DETECTED by own load census", str(loads)); ck(mem.get(OUT + 0x28) == 4, "B planted padding plant changes COUNT to 4", str(mem.get(OUT + 0x28)))
bad4 = list(W); bad4[77] = 0; kind, info, mem, loads, stores = run(0x10004054, 4, words=bad4); ck(mem.get(OUT + 0x28) == 2 and mem.get(OUT + 0x2C) == (0xCD + 0xAB), "B planted shift defect changes COUNT/SUM", f"{mem.get(OUT+0x28)}/{hx(mem.get(OUT+0x2C))}")
def synth(entry, state=1, count=None, total=None, echo=True, counter_n=1, corrupt_data=False):
    b, p, w, a = entry; units = a // w; unit_val = int.from_bytes(b"\x2A" * w, 'little')
    if count is None: count = units
    if total is None: total = (unit_val * units) & 0xFFFFFFFF
    flat = [0] * (tool.MR_OUT_LEN // 4); flat[0] = tool.MR_REQ_MAGIC; flat[1] = 2; flat[2] = b; flat[3] = p; flat[5] = tool.mr_request_check(2, b, p); flat[6] = 0x4185B700; flat[7] = 0x40E62C70; flat[8] = tool.MR_SEED + counter_n; flat[9] = state
    flat[0x28 // 4] = count; flat[0x2C // 4] = total; flat[0x30 // 4] = tool.MR_RES_MAGIC; flat[0x34 // 4] = b if echo else b + 1; flat[0x38 // 4] = p if echo else p + 1
    data = bytearray(b"\x2A" * (units * w))
    if corrupt_data: data[0] ^= 0xFF
    while len(data) % 4: data += b"\x00"
    for i in range(0, len(data), 4): flat[0x40 // 4 + i // 4] = int.from_bytes(data[i:i + 4], 'little')
    blocks = [[flat[4 * i + j] for j in range(4)] for i in range(tool.MR_OUT_BLOCKS)]
    return (flat[6], flat[7], flat[8], flat[9]), blocks
for ent in tool.MR2S_ENTRIES:
    st, bl = synth(ent); sw = tool.memread_sweep(st, bl, 1, 2, ent[0], ent[1]); ck(sw["label"] == "PASS", f"C sweep PASS synthetic {ent[0]:#x}", sw["label"] + str(sw["hard_failed"]))
    st, bl = synth(ent, state=0xE1); sw = tool.memread_sweep(st, bl, 1, 2, ent[0], ent[1]); ck(sw["label"] == "REFUSED", f"C sweep REFUSED E1 {ent[0]:#x}", sw["label"])
    st, bl = synth(ent, corrupt_data=True); sw = tool.memread_sweep(st, bl, 1, 2, ent[0], ent[1]); ck(sw["label"] == "ANOMALY", f"C sweep ANOMALY corrupt data {ent[0]:#x}", sw["label"])
    st, bl = synth(ent, count=99); sw = tool.memread_sweep(st, bl, 1, 2, ent[0], ent[1]); ck(sw["label"] == "ANOMALY", f"C sweep ANOMALY corrupt count {ent[0]:#x}", sw["label"])
    st, bl = synth(ent, total=12345); sw = tool.memread_sweep(st, bl, 1, 2, ent[0], ent[1]); ck(sw["label"] == "ANOMALY", f"C sweep ANOMALY corrupt sum {ent[0]:#x}", sw["label"])
    st, bl = synth(ent, echo=False); sw = tool.memread_sweep(st, bl, 1, 2, ent[0], ent[1]); ck(sw["label"] == "ANOMALY", f"C sweep ANOMALY corrupt echo {ent[0]:#x}", sw["label"])
    st, bl = synth(ent, counter_n=7); sw = tool.memread_sweep(st, bl, 1, 2, ent[0], ent[1]); ck(sw["label"] == "ANOMALY", f"C sweep ANOMALY corrupt counter {ent[0]:#x}", sw["label"])
st, bl = synth(tool.MR2S_ENTRIES[0]); sw = tool.memread_sweep(st, bl, 1, 2, 0x10004058, 4); ck(sw["label"] == "ANOMALY" and any("m2s whitelist" in c["name"] for c in sw["checks"] if not c["ok"]), "C sweep out-of-whitelist -> ANOMALY entry check", sw["label"])
st, bl = synth(tool.MR2S_ENTRIES[0], state=0xE1, count=99); sw = tool.memread_sweep(st, bl, 1, 2, 0x10004054, 4); ck(sw["label"] == "REFUSED", "C sweep precedence: E1+corrupt count still REFUSED (documented precedence)", sw["label"])
sw = tool.memread_sweep(None, None, 1, 2, 0x10004054, 4); ck(sw["label"] == "INCONCLUSIVE", "C sweep None capture -> INCONCLUSIVE", sw["label"])
driver_path = os.path.join(REPO, "scripts/disassembly/t300_strap_read_session.py"); dsrc = open(driver_path).read()
spec = importlib.util.spec_from_file_location("t300drv", driver_path); drv = importlib.util.module_from_spec(spec); sys.modules["t300drv"] = drv; spec.loader.exec_module(drv)
ck(tuple((s, p, a) for s, p, a, n in drv.ENTRIES) == tuple((b, p, a) for b, p, w, a in tool.MR2S_ENTRIES), "D1 driver ENTRIES == tool MR2S_ENTRIES (padded form)")
ck(all(p % 4 == 0 for s, p, a, n in drv.ENTRIES), "D2 driver padded lens 4-aligned")
ck("sys.executable" in dsrc and "tests/t300-m2s-image-audit.py" in dsrc and "tests/t300-m2s-emulation.py" in dsrc and "tests/t300-m2s-build-validation.py" in dsrc, "D3 preflight via sys.executable, three t300 suites")
# T-314 (XHF-530): the preflight print was rewritten by the T-300/T-313 work
# and no longer carries the old "(24)" count; the check now names the current
# print text (the build validation + the ABI gates (13)).
ck("the build validation" in dsrc and "the ABI gates (13)" in dsrc, "D4 driver preflight print names the build validation + ABI gates (13)")
ck("flat[mod.MR_DATA_OFF // 4: mod.MR_DATA_OFF // 4 + ln // 4]" in dsrc, "D6 readback window = padded words (contains ACTUAL bytes first)")
caps = {0x10004054: [0x00AB], 0x100040B4: [0, 0, 0, 0], 0x10001300: [0x88888888], 0x10001304: [0]}
txt = drv._decode(caps); ck("all NUL" in txt and "NOT live" in txt and "no key gate" in txt and "UPD's gate ran" in txt, "D7 decode: NUL filename, zero descriptor, UPD gate")
raw16 = bytes([1, 2, 3, 4, 5]) + b"HELLO.TXT\x00\x00"; caps2 = {0x10004054: [0xFFFF], 0x100040B4: [int.from_bytes(raw16[i:i + 4], 'little') for i in range(0, 16, 4)], 0x10001300: [0x12345678], 0x10001304: [0x7F]}
txt2 = drv._decode(caps2); ck("STRAP NAME IS LIVE" in txt2 and "HELLO.TXT" in txt2 and "key gate is ARMED" in txt2 and "APP's own gate" in txt2 and "auth arm 2" in txt2, "D8 decode: string filename, armed gate, APP gate, auth nonzero")
caps3 = dict(caps); caps3[0x10001300] = [0]; ck("NO gate ever wrote" in drv._decode(caps3), "D9 decode: zero gate word -> anomaly wording")
caps4 = dict(caps); caps4[0x10001300] = [0xDEADBEEF]; ck("ANY OTHER VALUE" in drv._decode(caps4), "D10 decode: other gate word -> record/STOP wording")
# T-314 (XHF-530): the firmware reads the key gate at 0x100040B4 ONLY and the
# strap name at 0x100040B9 ONLY (single LDRBs; T-311 claim set 2). These two
# checks pin the corrected byte-only decisions on MIXED descriptors that the
# old any(slice) tests decoded wrongly.
caps5 = dict(caps); caps5[0x100040B4] = [0x00000100, 0, 0, 0]   # B4=0, B5=1
txt5 = drv._decode(caps5)
ck("no key gate" in txt5 and "the key gate is ARMED" not in txt5, "D7b byte-only: B4=0, B5!=0 -> NO key gate (single LDRB at B4)")
caps6 = dict(caps); caps6[0x100040B4] = [0, 0x00010000, 0, 0]   # B9=0, B10=1
txt6 = drv._decode(caps6)
ck("all NUL" in txt6 and "STRAP NAME IS LIVE" not in txt6, "D8b byte-only: B9=0, B10!=0 -> blank name/default (single LDRB at B9)")
ck((0x70 | 0x82 | 0x0C | 0x04) == 0xFE, "D12 plan RMW mask union = 0xFE, unmasked low = bit0 only; driver uses &~0xF0 (keeps masked bits 1,2,3) -- decode divergence")
# T-314 (XHF-530): the T-300-era omission this check recorded was fixed at
# fcbb6d3; the decode now CARRIES the masks/accessor bits, so the check asserts
# presence (a mutant that drops a mask string must flip it -- see D-mutant D13).
ck(all(x in dsrc for x in ("0x82", "0x0C", "0x04", "union 0xFE", "0/1/2/9")),
   "D13 driver decode carries plan 0x82/0x0C/0x04 masks (union 0xFE) + accessor bits 0/1/2/9")
ck("if c != 0x2001 or not odata:" in dsrc and "continue" in dsrc, "D14 brn guard: per-handle 0x1008 failure is `continue` (skip), NOT fail-closed -- blind spot")
ck("if code != 0x2001:" in dsrc and "if not handles:" in dsrc, "D15 brn guard: handles failure/empty -> REFUSING")
ck(dsrc.index("if not preflight(mod)") < dsrc.index("link.reconnect") < dsrc.index("if not _brn_guard(mod, io)") < dsrc.index('if _round(mod, io, "re-pin"'), "D16 order: preflight -> link -> brn guard -> round0")
ck("if not _brn_guard(mod, io):" in dsrc, "D17 guard refusal returns before any round")
for argv, label in [(["--plan"], "plan"), ([], "default")]:
    r = subprocess.run([sys.executable, "-I", driver_path] + argv, capture_output=True, text=True, timeout=60); ck(r.returncode == 0 and "T-300 --plan" in r.stdout, f"D18 driver {label} prints plan, sends nothing (rc0)", f"rc{r.returncode}")
r = subprocess.run([sys.executable, "-I", driver_path, "--run"], capture_output=True, text=True, timeout=60); ck(r.returncode == 2 and "REFUSED" in r.stdout, "D19 --run without owner flag -> rc2 REFUSED, no preflight/USB", f"rc{r.returncode} {r.stdout[:80]}")
# ---- T-314 (XHF-530): the F107 address/base mutant gate -------------------
# Every D-section check that reads the capture data, the driver source or the
# driver output must FAIL when WHAT IS READ is changed -- the capture KEY/base,
# a byte offset inside it, or the source/output text the check scans -- not
# merely when a branch is flipped. Mutants are in-memory / temp-file variants;
# the on-disk driver is never edited and nothing here sends to a camera.
# D12 is a pure constant-arithmetic check (no load/compare): the read-mutant
# gate does not apply to it; it is retained as the plan's mask-union record.
def _variant(src, name="t300drv_mut"):
    m = types.ModuleType(name)
    exec(compile(src, name, "exec"), m.__dict__)
    return m
def _mut(mutations):
    if isinstance(mutations, tuple): mutations = [mutations]
    src = dsrc
    for old, new in mutations:
        assert src.count(old) == 1, (old, src.count(old))
        src = src.replace(old, new)
    return src
def _real_passed(lab):
    assert not any(f.startswith(lab + " ") for f in FAILS), f"real {lab} did not pass; mutant bite is meaningless"
W1300 = "w1300 = captures[0x10001300][0] if captures.get(0x10001300) else None"
DEC_CASES = [
    ("D7", (W1300, "w1300 = captures[0x10001304][0] if captures.get(0x10001304) else None"),
     lambda t: "all NUL" in t and "NOT live" in t and "no key gate" in t and "UPD's gate ran" in t,
     caps, "gate word read from 0x10001304 (the auth block, not 0x10001300)"),
    ("D8", ("name = raw[5:16]", "name = raw[6:16]"),
     lambda t: "STRAP NAME IS LIVE" in t and "HELLO.TXT" in t and "key gate is ARMED" in t and "APP's own gate" in t and "auth arm 2" in t,
     caps2, "name display read +1 byte (raw[6:16])"),
    ("D9", (W1300, "w1300 = captures[0x10004054][0] if captures.get(0x10004054) else None"),
     lambda t: "NO gate ever wrote" in t, caps3, "gate word read from 0x10004054 (0x00ab)"),
    ("D10", (W1300, "w1300 = captures[0x100040B4][0] if captures.get(0x100040B4) else None"),
     lambda t: "ANY OTHER VALUE" in t, caps4, "gate word read from 0x100040B4 (zeros)"),
    ("D7b", ("key_byte = raw[0:1]", "key_byte = raw[1:2]"),
     lambda t: "no key gate" in t and "the key gate is ARMED" not in t, caps5, "key gate read +1 byte (B5)"),
    ("D8b", ("name_byte = raw[5:6]", "name_byte = raw[6:7]"),
     lambda t: "all NUL" in t and "STRAP NAME IS LIVE" not in t, caps6, "strap name read +1 byte (B10)"),
]
for lab, mutation, pred, capin, note in DEC_CASES:
    _real_passed(lab)
    mtxt = _variant(_mut(mutation))._decode(capin)
    ck(not pred(mtxt), f"D-mutant {lab} bites when the {note}", mtxt.replace("\n", " | ")[:150])
SRC_CASES = [
    ("D1", ('(0x10004054, 4, 2, "1a")', '(0x10004054, 8, 2, "1a")'),
     lambda md, ms: tuple((a, b, c) for a, b, c, _ in md.ENTRIES) ==
                    tuple((a, b, c) for a, b, c, _ in tool.MR2S_ENTRIES)),
    ("D2", [('(0x10004054, 4, 2, "1a")', '(0x10004054, 6, 2, "1a")'),
            ("assert all(p % 4 == 0 for _, p, _, _ in ENTRIES)",
             "assert True  # T-314 mutant: bypass the import guard")],
     lambda md, ms: all(p % 4 == 0 for _, p, _, _ in md.ENTRIES)),
    ("D3", ('"tests/t300-m2s-image-audit.py"', '"tests/t300-m2s-image-audit-x.py"'),
     lambda md, ms: all(x in ms for x in ("sys.executable", "tests/t300-m2s-image-audit.py",
                                         "tests/t300-m2s-emulation.py", "tests/t300-m2s-build-validation.py"))),
    ("D4", ("the build validation", "the build-validat"),
     lambda md, ms: "the build validation" in ms and "the ABI gates (13)" in ms),
    ("D6", ("flat[mod.MR_DATA_OFF // 4: mod.MR_DATA_OFF // 4 + ln // 4]",
            "flat[mod.MR_DATA_OFF // 4: mod.MR_DATA_OFF // 4 + ln // 8]"),
     lambda md, ms: "flat[mod.MR_DATA_OFF // 4: mod.MR_DATA_OFF // 4 + ln // 4]" in ms),
    ("D13", ("masks 0x70/0x82/0x0C/0x04", "masks 0x70/0x02/0x0C/0x04"),
     lambda md, ms: all(x in ms for x in ("0x82", "0x0C", "0x04", "union 0xFE", "0/1/2/9"))),
    ("D14", ("if c != 0x2001 or not odata:", "if c != 0x2001 or odata:"),
     lambda md, ms: "if c != 0x2001 or not odata:" in ms and "continue" in ms),
    ("D15", ("if not handles:", "if handles:"),
     lambda md, ms: "if code != 0x2001:" in ms and "if not handles:" in ms),
    ("D17", ("if not _brn_guard(mod, io):", "if _brn_guard(mod, io):"),
     lambda md, ms: "if not _brn_guard(mod, io):" in ms),
]
for lab, mutation, pred in SRC_CASES:
    _real_passed(lab)
    ms = _mut(mutation)
    ck(not pred(_variant(ms), ms), f"D-mutant {lab} bites when the driver text read changes ({mutation[-1][1] if isinstance(mutation, list) else mutation[1]})", "")
_real_passed("D16")
ms16 = _mut(("if not preflight(mod)", "if not preflite(mod)"))
try:
    ok16 = (ms16.index("if not preflight(mod)") < ms16.index("link.reconnect") <
            ms16.index("if not _brn_guard(mod, io)") < ms16.index('if _round(mod, io, "re-pin"'))
except ValueError:
    ok16 = False
ck(not ok16, "D-mutant D16 bites when the preflight text read changes (preflight->preflite)", "")
def _run_mut_driver(mutations, argv):
    td = tempfile.mkdtemp(prefix="t314-mut-")
    try:
        p = os.path.join(td, "t300_mut.py"); open(p, "w").write(_mut(mutations))
        return subprocess.run([sys.executable, "-I", p] + argv, capture_output=True,
                              text=True, timeout=60)
    finally:
        try: os.remove(p)
        except OSError: pass
        try: os.rmdir(td)
        except OSError: pass
_real_passed("D18")
r18 = _run_mut_driver(('print("# T-300 --plan', 'print("# T-301 --plan'), ["--plan"])
ck(not (r18.returncode == 0 and "T-300 --plan" in r18.stdout), "D-mutant D18 bites when the plan output read changes (T-300->T-301)", f"rc{r18.returncode}")
_real_passed("D19")
r19 = _run_mut_driver(('print("T300 REFUSED: --run requires', 'print("T300 DECLINED: --run requires'), ["--run"])
ck(not (r19.returncode == 2 and "REFUSED" in r19.stdout), "D-mutant D19 bites when the refusal output read changes (REFUSED->DECLINED)", f"rc{r19.returncode}")
# T-314 (XHF-530): this file itself carries the old SHA as this search needle,
# which made F1 self-fail; a needle is not a pin -- exclude this file.
old = "fef478a8694102e19d5b3361afef80f7e90bebbd8a689c3f244e96751999b662"; r = subprocess.run(["git", "grep", "-l", old, "HEAD", "--", ".", ":(exclude)tests/t300-validation.py"], cwd=REPO, capture_output=True, text=True); ck(r.stdout.strip() == "", "F1 no tracked file at HEAD pins old tool SHA fef478a8 (this file excluded)", r.stdout[:200])
pins = ["scripts/disassembly/t280_zeropop_trigger.py", "scripts/disassembly/t283_jpg_open_count.py", "scripts/disassembly/t289_cprime_evidence.py", "scripts/disassembly/t289_cprime_image.py", "tests/t276-usb-getobject-stub.py", "tests/t278-usb-getobject-validation.py", "tests/t281-zeropop-validation.py", "tests/t286-jpg-open-count-validation.py", "tests/t294-m4i-build-validation.py"]
# T-314 (XHF-530): T-313 re-pinned the tool lineage to 5cc2c9b5...; the old
# 37f1b8e3... expectation was the leftover 5 in the T-313 report (condition C3).
ck(all("5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3" in open(os.path.join(REPO, p)).read() for p in pins), "F2 all 9 pin files (+t294 x2 =10 pins) carry the current tool SHA 5cc2c9b5")
ck(open(os.path.join(REPO, "tests/t294-m4i-build-validation.py")).read().count("5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3") == 2, "F3 t294 TOOL_SHA moved in both docstring+code (5cc2c9b5)")
tmp = tempfile.mkdtemp(); pre = subprocess.run(["git", "show", "ab296ac^:tools/h12/sidc-payload.py"], cwd=REPO, capture_output=True, text=True).stdout; open(os.path.join(tmp, "pre.py"), "w").write(pre); pretool = load_tool(os.path.join(tmp, "pre.py"))
pretool.use_m4i_image(); ck(pretool.M4IREAD == True, "G1 pre-build: use_m4i sets M4IREAD"); pretool.use_s1s_image(); ck(pretool.M4IREAD == True and pretool.S1SREAD == True, "G2 pre-build: use_s1s leaves M4IREAD set (quirk predates m2s)")
tool.use_m4i_image(); tool.use_s1s_image(); ck(tool.M4IREAD == True and tool.S1SREAD == True and tool.M2SREAD == False, "G3 HEAD: identical m4i->s1s sequence, same quirk; m2s correctly reset")
tool.use_s1s_image(); tool.use_l1_image(); ck(tool.S1SREAD == True, "G4 related: use_l1 leaves S1SREAD set (pre-existing pattern, not in task scope)")
print(); print(f"{N} checks, {len(FAILS)} FAIL, {XF} xfail (stale-image, expected)")
if FAILS: print("FAILED: " + "; ".join(FAILS))
sys.exit(1 if FAILS else 0)
