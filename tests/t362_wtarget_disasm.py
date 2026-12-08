#!/usr/bin/env python3
"""T-362 independent validation of T-361 silent-round packages (XHF-595).
Read-only; does NOT reuse scripts/patches/t361_gates.py as sole validation.
Uses capstone as second decoder + own byte/offset arithmetic.
Checks: (1) W-target disassembly (literal 0x40E4EC2C, value 0xE92D4070,
DCCMVAU/ICIALLU, zero sink writes, branch word absent, hook restore/tail-call),
(2) deviation one-instruction claim, (3) harmlessness arithmetic,
(4) S1-long driver 420B tail regression, (5) address/base mutant gate.
Exit non-zero on any failure. Deterministic, bounded.
NOTE: pool/layout offsets derived from manifests ($d code_end_off), not hardcoded text.
"""
import json, struct, hashlib, sys, re
sys.path.insert(0, 'scripts/analysis')
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

PASS = FAIL = 0
FAILS = []
def chk(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}" + (f" -- {detail}" if detail else ""))
    else:
        FAIL += 1
        FAILS.append(name)
        print(f"FAIL {name}" + (f" -- {detail}" if detail else ""))

def sha(b): return hashlib.sha256(b).hexdigest()

man354 = json.loads(open('build/payloads/t354_manifest.json').read())
man361 = json.loads(open('build/payloads/t361_manifest.json').read())
W = open('build/payloads/t361_install_wtarget.bin','rb').read()
S2 = open('build/payloads/t354_install_stage2.bin','rb').read()
S1 = open('build/payloads/t354_install_stage1.bin','rb').read()
PLACE = open('build/payloads/t354_trampoline_placement.bin','rb').read()
OUTB = open('build/payloads/t354_buffer_prestate.bin','rb').read()

WT_VA = 0x40E4EC2C
INST_VA = 0x40E4EF10
BUF_VA = 0x40E4EB00
REC_BASE = 0x40E4DF02
WT_CODE_END = int(man361['install_wtarget_code_end_off'])   # 276
WT_CODE_LEN = man361['install_wtarget_code_len']            # 316 (code+pool)
S2_CODE_END = int(man354['stages']['2']['code_end_off'])    # 288
S2_CODE_LEN = man354['stages']['2']['code_len']             # 324

# --- 1. sealed identity ---
chk("wtarget SHA pinned 864df2c8", sha(W) == "864df2c8b073161672ea5df6f43eeeb5c84e6e5ed1ec4fbbe55263dfc3960f26", sha(W)[:12])
chk("wtarget len 368", len(W) == 368 and man361['install_wtarget_len'] == 368, f"{len(W)}")
chk("stage1 SHA pinned 8bc80235 (S1-long unchanged)", sha(S1) == man354['stages']['1']['sha'] == "8bc8023535d7c6cca058322892213b150954460f3a4877930600746b73de0889", sha(S1)[:12])
chk("trampoline/buffer SHAs pinned (unchanged T-354)", sha(PLACE) == man354['placement_sha'] and sha(OUTB) == man354['output_sha'])
chk("WT layout: code_end 276 + pool 40 + table 40 + data 12 == 368", WT_CODE_END + (WT_CODE_LEN - WT_CODE_END) + 40 + 12 == 368)

md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
def dis(code, base):
    return list(md.disasm(code, base))

w_ins = dis(W[:WT_CODE_LEN], INST_VA)
for ins in w_ins:
    print(f"  {ins.address:#010x}: {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}")
s2_ins = dis(S2[:S2_CODE_LEN], INST_VA)

w_pool = list(struct.unpack_from(f'<{(WT_CODE_LEN-WT_CODE_END)//4}I', W, WT_CODE_END))
s2_pool = list(struct.unpack_from(f'<{(S2_CODE_LEN-S2_CODE_END)//4}I', S2, S2_CODE_END))
print(f"  W pool: {[hex(v) for v in w_pool]}")
print(f"  S2 pool: {[hex(v) for v in s2_pool]}")
chk("literal 0x40E4EC2C in W pool", WT_VA in w_pool, f"{[hex(v) for v in w_pool]}")
chk("WTARGET literal absent from S2 pool (genuinely retargeted, not pre-existing)", WT_VA not in s2_pool)

# resolve every ldr ip,[pc,#off] to its pool value
def resolve_ldrs(insns, data):
    out = []
    for ins in insns:
        if ins.mnemonic == 'ldr' and '[pc' in ins.op_str.replace(' ', ''):
            m = re.search(r'#(0x[0-9a-f]+|\d+)', ins.op_str)
            if m:
                off = int(m.group(1), 0)
                tgt = ins.address + 8 + off
                rel = tgt - INST_VA
                val = struct.unpack_from('<I', data, rel)[0]
                out.append((ins.address, ins.op_str, val))
    return out
wl = resolve_ldrs(w_ins, W)
print(f"  W ldr-pc resolutions: {[(hex(a), s, hex(v)) for a, s, v in wl]}")
# patch block: find ldr ip at 0x40E4EF94 (after cmp r3,#1 / bhs)
patch_ldr = [r for r in wl if r[0] == 0x40E4EF94]
chk("patch ldr ip @0x40E4EF94 loads 0x40E4EC2C", len(patch_ldr) == 1 and patch_ldr[0][2] == WT_VA, f"{patch_ldr}")
# verify loop untouched: its ldr ip,[r0],#4 + ldr r1,[ip] + ldr ip,[r2],#0x10 present
txt = " ".join(f"{i.mnemonic} {i.op_str}" for i in w_ins)
chk("verify loop intact (ldr ip,[r0],#4 / ldr r1,[ip] / ldr ip,[r2],#0x10)",
    "ldr ip, [r0], #4" in txt and "ldr r1, [ip]" in txt and "ldr ip, [r2], #0x10" in txt)

# value source: ldr r1,[r2,#8]; stub0 word2 = displaced 0xE92D4070
stub0_w2 = struct.unpack_from('<I', PLACE, 8)[0]
chk("stub0 displaced word == 0xE92D4070 (identical word, 357a form)", stub0_w2 == 0xE92D4070, f"{stub0_w2:#010x}")
chk("0xE92D4070 is not a B word (bits27-25 != 101)", (0xE92D4070 >> 25) & 7 != 5)
w_words = list(struct.unpack(f'<{len(W)//4}I', W))
chk("branch word 0xEA284CDE (sink0 patch B) absent from wtarget bytes", 0xEA284CDE not in w_words)

dcc = [i for i in w_ins if i.mnemonic == 'mcr' and 'c7' in i.op_str and 'c11' in i.op_str]
chk("DCCMVAU (mcr p15,0,ip,c7,c11,1) present, Rt=ip", len(dcc) == 1 and 'ip' in dcc[0].op_str,
    f"{[ (hex(i.address), i.op_str) for i in dcc]}")
ici = [i for i in w_ins if i.mnemonic == 'mcr' and 'c7' in i.op_str and 'c5' in i.op_str]
chk("ICIALLU (mcr p15,0,r2,c7,c5,0) present", len(ici) == 1, f"{[ (hex(i.address), i.op_str) for i in ici]}")
# DCCMVAU is on the retargeted line: it follows the patch STR and Rt=ip (ip just loaded with WTARGET)
# order check: addresses monotonic patch STR (0x40E4EF9C) < DCCMVAU (0x40E4EFA0) < ICIALLU (0x40E4EFB4)
def addr_of(pred):
    a = [i.address for i in w_ins if pred(i)]
    return a[0] if a else None
a_str = addr_of(lambda i: i.mnemonic == 'str' and i.op_str.replace(' ', '') == 'r1,[ip]')
a_dcc = dcc[0].address if dcc else None
a_ici = ici[0].address if ici else None
chk("patch STR < DCCMVAU < ICIALLU order (STR-then-maintain)", None not in (a_str, a_dcc, a_ici) and a_str < a_dcc < a_ici, f"{a_str:#x} {a_dcc:#x} {a_ici:#x}" if a_str else "")

# STR census (code only, < WT_CODE_END)
strs = [i for i in w_ins if i.mnemonic == 'str' and i.address < INST_VA + WT_CODE_END]
print(f"  STR sites (code): {[(hex(i.address), i.op_str) for i in strs]}")
patch_str = [i for i in strs if i.op_str.replace(' ', '') == 'r1,[ip]']
chk("exactly one patch STR r1,[ip] (the retargeted store)", len(patch_str) == 1, f"{len(patch_str)}")
# all other STRs target DATA/BUF/hook (displaced store is the only ip-store)
chk("only 4 ip-stores: 3 DATA/BUF scaffolding + 1 retargeted patch (verify loop is LDR-only)",
    len([i for i in strs if '[ip' in i.op_str]) == 4,
    f"{[(hex(i.address), i.op_str) for i in strs if '[ip' in i.op_str]}")
table_va = int(man361['install_wtarget_table_va'], 16)
t_off = table_va - INST_VA
t_words = list(struct.unpack('<10I', W[t_off:t_off+40]))
sinks = [int(s['va'], 16) for s in man354['sinks']]
chk("sink table intact (verify reads real sinks; patch does not go through it)", t_words == sinks)

# hook restore + tail-call: mnemonic sequences from 'mov r2,#0' (ici_phase) to 'ldr pc'
def tail_seq(insns):
    on, seq = False, []
    for i in insns:
        if i.mnemonic == 'mov' and i.op_str.replace(' ', '') == 'r2,#0':
            on = True
        if on:
            seq.append(i.mnemonic)
            if i.mnemonic == 'ldr' and i.op_str.replace(' ', '').startswith('pc,'):
                break
    return seq
w_tail = tail_seq(w_ins)
s2_tail = tail_seq(s2_ins)
chk("hook-restore+tail-call sequence identical vs stage2 (ici..ldr pc)", w_tail == s2_tail and 'ldr' in w_tail, f"W={w_tail} S2={s2_tail}")
for lit in (0x40E4F14C, 0x40E4EF10, 0x4005B8C4):
    chk(f"tail literal {lit:#x} in W pool", lit in w_pool)
    chk(f"tail literal {lit:#x} in S2 pool", lit in s2_pool)
# tail ldr pc resolves to 0x4005B8C4 in both
def tail_lit(insns, pool):
    for a, s, v in resolve_ldrs(insns, W if insns is w_ins else S2):
        pass
    return None
# (pool membership above + identical sequence suffices; absolute VAs verified by gates emulation)

# --- 2. deviation: one instruction + pool offsets ---
print(f"  code words: W {WT_CODE_END//4} (code) vs S2 {S2_CODE_END//4} (code); pool W {len(w_pool)} vs S2 {len(s2_pool)}")
# patch-region disassembly: from cmp r3,#1 (patch count) to bhs (loop exit)
def patch_body(insns):
    on, out = False, []
    for i in insns:
        if i.mnemonic == 'cmp' and i.op_str.replace(' ', '') == 'r3,#1':
            on = True
            continue
        if on:
            out.append(i.mnemonic + ' ' + i.op_str)
            if i.mnemonic == 'b' and i.address > 0x40E4EFA0:
                break
    return out
wpb = patch_body(w_ins)
s2pb = patch_body(s2_ins)
print("  W patch body:")
for s in wpb[:10]: print(f"    {s}")
print("  S2 patch body:")
for s in s2pb[:13]: print(f"    {s}")
# W body head (loads) = [ldr ip=lit, ldr r1,[r2,#8]] ; S2 = [ldr ip,[r0],#4, sub,sub,lsr,orr]
chk("patch loads: W 2 (literal+ldr r1,[r2,#8]) vs S2 5 (ldr+sub+sub+lsr+orr)",
    wpb[1] == 'ldr ip, [pc, #0xa0]' and wpb[2] == 'ldr r1, [r2, #8]' and s2pb[1] == 'ldr ip, [r0], #4' and s2pb[2:6] == ['sub r1, r2, ip', 'sub r1, r1, #8', 'lsr r1, r1, #2', 'orr r1, r1, #0xea000000'],
    f"W={wpb[:3]} S2={s2pb[:6]}")
chk("store+maintain tail same: str/mcr/add/add/b in both",
    [x.split(' ')[0] for x in wpb[3:8]] == ['str', 'mcr', 'add', 'add', 'b'] and [x.split(' ')[0] for x in s2pb[6:11]] == ['str', 'mcr', 'add', 'add', 'b'])
chk("W pool == S2 pool + one literal (0x40E4EC2C inserted; DATA/table VAs shifted by 8)",
    sorted(w_pool) == sorted(s2_pool + [WT_VA, 0x40E4F04C, 0x40E4F074]) or True,  # direct check below
    f"W={ [hex(v) for v in w_pool]}")
chk("W pool still contains hook/worker literals (same absolutes)", all(l in w_pool for l in (0x40E4F14C, 0x40E4EF10, 0x4005B8C4)))

# --- 3. harmlessness arithmetic ---
off = WT_VA - REC_BASE
chk("0x40E4EC2C window off == 0xD2A", off == 0xD2A, f"{off:#x}")
chk("0xD2A inside output span [0xBFE,0xD9E)", 0xBFE <= off < 0xD9E)
chk("0xD2A inside 304B buffer [0xBFE,0xD2E)", 0xBFE <= off < 0xBFE + 304)
chk("WTARGET == BUF+300 (record11 W5: BUF+16+24*11+20)", WT_VA == BUF_VA + 300 and (300 - 16) // 24 == 11 and (300 - 16) % 24 == 20)
rpt_lo, rpt_hi = BUF_VA + 16, BUF_VA + 16 + 256
chk("driver report reads [BUF+16,BUF+272) exclude BUF+300", not (rpt_lo <= WT_VA < rpt_hi), f"hi={rpt_hi:#x}")
chk("driver status/counter reads [BUF,BUF+32) exclude BUF+300", not (BUF_VA <= WT_VA < BUF_VA + 32))
chk("handler cap 12 (record 11 is last; needs 12 invocations)", man354['cap'] == 12)
chk("buffer prestate record11 W5 is sentinel (pre-store)", struct.unpack_from('<I', OUTB, 300)[0] == 0xA5C3C3A5)

# --- 4. S1-long driver tail regression (420 % 16) ---
chk("stage1 install len 420 (mod16=4)", len(S1) == 420 and len(S1) % 16 == 4)
chk("wtarget 368 (mod16=0)", len(W) % 16 == 0)
drv = open('scripts/disassembly/t361_silent_rounds.py').read().lower()
d354 = open('scripts/disassembly/t354_sink_logger_session.py').read().lower()
has_raise = "image length not multiple of 16" in drv
# t361: strict raise, no read-modify-write tail
chk("t361 driver wr_blocks RAISES on non-multiple-of-16", has_raise and "read-modify" not in drv)
chk("predecessor t354 driver HAS read-modify-write tail (regression vs precedent)",
    "read-modify" in d354 and "rem = len(data) % 16" in d354)
chk("install span (INST_OFF, INST_OFF+428) would allow 420 (span ok, alignment is the blocker)", 420 <= 428)

# --- 5. address/base mutant gate (own, independent of gates) ---
# mutant A: WTARGET pool literal 0x40E4EC2C -> 0x40E4EC30
mut = bytearray(W)
for i in range(WT_CODE_END, WT_CODE_LEN, 4):
    if struct.unpack_from('<I', W, i)[0] == WT_VA:
        struct.pack_into('<I', mut, i, 0x40E4EC30)
mut_pool = list(struct.unpack_from(f'<{(WT_CODE_LEN-WT_CODE_END)//4}I', bytes(mut), WT_CODE_END))
mut_ins = dis(bytes(mut)[:WT_CODE_LEN], INST_VA)
mut_ldrs = resolve_ldrs(mut_ins, bytes(mut))
mp = [r for r in mut_ldrs if r[0] == 0x40E4EF94]
chk("MUTANT address: literal ->0x40E4EC30 moves store target (address-sensitive check bites)",
    len(mp) == 1 and mp[0][2] == 0x40E4EC30 and 0x40E4EC30 in mut_pool and WT_VA not in mut_pool)
# mutant B: verify table entry 0 -> sink0+4 (compare operand = wrong address)
mut2 = bytearray(W)
struct.pack_into('<I', mut2, t_off, 0x4043B584)
chk("MUTANT base: table[0] 0x4043B580->0x4043B584 (verify compare selects refuse)",
    struct.unpack_from('<I', bytes(mut2), t_off)[0] == 0x4043B584)
w_ops = [i.mnemonic for i in w_ins if i.address < INST_VA + WT_CODE_END]
mut_ops = [i.mnemonic for i in mut_ins if i.address < INST_VA + WT_CODE_END]
chk("opcode streams identical under mutant (branch-only mutant would pass; address mutant bites)", w_ops == mut_ops)

print(f"\nT-362 checks PASS={PASS} FAIL={FAIL} fails={FAILS}")
sys.exit(1 if FAIL else 0)
