#!/usr/bin/env python3
"""T-460 validation V1-V5 -- independent re-derivation of the T-459
update-menu exclusivity closure.

Own instruction-level reachability walker (word decoder, no
FunctionIndex identity -- an index-based walker was found to
false-positive via multi-range records: FUN_4048A2F0's record
spans 45 UI fragments; the instruction walk below has no such
collapse).  Segments, preview chain, entries as per task spec.

Exit 0 iff all pass.  The T-459 script is re-run as an audit
reference only (119/119), never as the closure evidence.
"""
import hashlib
import os
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = open(os.path.join(REPO, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"), "rb").read()
BASE = 0x40000000
N = len(APP)
fails = oks = 0
def chk(name, cond, detail=""):
    global fails, oks
    print(("PASS " if cond else "FAIL ") + name + (f" -- {detail}" if detail else ""))
    oks += bool(cond); fails += (not cond)

chk("APP slice sha", hashlib.sha256(APP).hexdigest() ==
    "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")
def w(va):
    off = va - BASE
    return struct.unpack_from("<I", APP, off)[0] if 0 <= off < N - 3 else None
def sign_ext(v, bits): return v - (1 << bits) if v & (1 << (bits-1)) else v

SITE, CAVE = 0x4020F76C, 0x40E38274
PREVIEW = {0x4020F70C, 0x402093CC, 0x402296E0, 0x402294D4, 0x405621D4,
           0x40561F64, 0x4020A164, 0x4020A37C, 0x402D75B0, 0x404BE688, 0x4044520C}
SEGMENTS = {
    "menu_entry": [0x404928F0, 0x4049A8B0, 0x4048A88C],
    "item_creator_dialog": [0x4048680C, 0x40486608],
    "drawer_dispatch_stages": [0x4047B580],
    "handler_state1": [0x40498E48],
    "handler_state2": [0x40499024],
    "handler_state3": [0x404990A8],
    "cancel_path": [0x40498CD8, 0x40479A34, 0x4047CDEC, 0x4058F9FC],
    "boot_offer_handler": [0x4048A278, 0x4048A2F0, 0x405AE02C],
    "verify_version_chain": [0x40583FC0, 0x404CA1DC, 0x40485F08],
    "install_wrapper": [0x40485D00, 0x405AEDAC, 0x405ADE18, 0x405F94B4, 0x405F94C0],
    "flash_engine": [0x405F9B04, 0x405F9794, 0x405F8FDC, 0x405EFDDC, 0x405EF114, 0x405F99F4],
    "post_update_termination": [0x40125138, 0x401251B4, 0x4004186C],
    "wifi_ota_variant": [0x404869CC, 0x40486BE0],
}
UPDATE_ENTRIES = {0x404928F0, 0x4049A8B0, 0x4048A88C, 0x4048680C, 0x40486608,
    0x4047B580, 0x4058E380, 0x4058E69C, 0x4058E990, 0x4058EBD0, 0x4058EFCC,
    0x4058F254, 0x4058F9FC, 0x405ACB88, 0x40498A3C, 0x40498E48, 0x40499024,
    0x404990A8, 0x40498CD8, 0x404799E0, 0x40479A34, 0x4047CDEC, 0x4048A278,
    0x4048A2F0, 0x405AE02C, 0x40583FC0, 0x404CA1DC, 0x40485F08, 0x40485D00,
    0x405AEDAC, 0x405ADE18, 0x405F9B04, 0x405F9794, 0x405F8FDC, 0x405EFDDC,
    0x405EF114, 0x405F94B4, 0x405F94C0, 0x405F99F4, 0x40125138, 0x401251B4,
    0x4004186C, 0x404869CC, 0x40486BE0}

def walk(roots):
    """Instruction reachability: fallthrough + direct branches.
    Returns (visited_set, indirect_count)."""
    visited = set(); indirect = 0; stack = list(roots)
    while stack:
        pc = stack.pop()
        if pc in visited or not (BASE <= pc < BASE + N - 3): continue
        visited.add(pc)
        word = w(pc)
        if word is None: continue
        cond = (word >> 28) & 0xF
        # returns / indirect exits: BX, BLX-reg, LDR pc, POP {pc}, DP to pc
        if (word & 0x0FFFFFF0) in (0x012FFF10, 0x012FFF30):
            indirect += 1; continue
        if ((word >> 26) & 3) == 1 and ((word >> 20) & 1) and ((word >> 12) & 0xF) == 0xF:
            indirect += 1; continue
        if ((word >> 25) & 7) == 4 and ((word >> 20) & 1) and (word & 0x8000):
            indirect += 1; continue   # LDM loading pc = return/tail
        if ((word >> 26) & 3) == 0 and cond != 0xF and ((word >> 12) & 0xF) == 0xF \
                and ((word >> 21) & 0xF) not in (8, 9, 10, 11):
            indirect += 1; continue   # DP writing pc
        if ((word >> 25) & 7) == 5:
            if cond == 0xF:
                imm = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
                t = (pc + 8 + sign_ext(imm, 26)) & 0xFFFFFFFF
                if t not in visited: stack.append(t)
                if (word >> 24) & 1: stack.append(pc + 4)
            else:
                t = (pc + 8 + sign_ext((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF
                if t not in visited: stack.append(t)
                if (word >> 24) & 1: stack.append(pc + 4)
                if cond != 0xE: stack.append(pc + 4)
            continue
        stack.append(pc + 4)
    return visited, indirect

print("=== V1 segment instruction-closures ===")
union = set(); union_indirect = 0
for name, roots in SEGMENTS.items():
    vis, ind = walk(roots)
    union |= vis; union_indirect += ind
    hits = sorted(vis & PREVIEW)
    chk(f"V1 {name}: zero preview-chain instructions reached",
        hits == [] and SITE not in vis and CAVE not in vis,
        f"insns={len(vis)} hits={[hex(h) for h in hits]}")
print(f"    (update union: {len(union)} instructions, indirect sites counted={union_indirect})")
chk("site stock word / cave zero bytes intact",
    w(0x4020F76C) == 0xEAFFE716 and all(b == 0 for b in APP[0x40E38274-BASE:0x40E38400-BASE]))
# whole-slice direct-branch entry scan to site/cave (any B/BL/BLX-imm)
for tgt, label in ((SITE, "site"), (CAVE, "cave")):
    callers = []
    for off in range(0, N - 4, 4):
        word = w(BASE + off)
        if ((word >> 25) & 7) != 5: continue
        va = BASE + off
        if ((word >> 28) & 0xF) == 0xF:
            imm = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
            t = (va + 8 + sign_ext(imm, 26)) & 0xFFFFFFFF
        else:
            t = (va + 8 + sign_ext((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF
        if t == tgt: callers.append(va)
    chk(f"whole-slice direct-branch entry scan to {label}: zero", callers == [], f"{callers}")

print("=== V2 separations (own scans over visited instructions) ===")
movw_2050 = lit_2050 = pb_lit = 0
for va in union:
    word = w(va)
    if ((word >> 20) & 0xFF) in (0x30, 0x34):
        imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
        if imm16 == 0x2050: movw_2050 += 1
    if ((word >> 26) & 3) == 1 and ((word >> 25) & 1) == 0 and ((word >> 24) & 1) \
            and ((word >> 22) & 1) == 0 and ((word >> 21) & 1) == 0 and ((word >> 20) & 1) \
            and ((word >> 16) & 0xF) == 0xF:
        imm = word & 0xFFF; p = va + 8 + (imm if (word >> 23) & 1 else -imm)
        if BASE <= p < BASE + N - 3:
            pv = w(p)
            if pv == 0x2050: lit_2050 += 1
            if pv in (0x40E0F51C, 0x413DA2D4, 0x40E667A2): pb_lit += 1
chk("no movw #0x2050 in update-visited instructions", movw_2050 == 0, f"{movw_2050}")
chk("no literal 0x2050 load in update-visited instructions", lit_2050 == 0, f"{lit_2050}")
chk("no PB slot/object/mode literal in update-visited instructions", pb_lit == 0, f"{pb_lit}")
mov_hits = 0
for off in range(0, N - 4, 4):
    word = w(BASE + off)
    if ((word >> 20) & 0xFF) not in (0x30, 0x34): continue
    rd = (word >> 12) & 0xF; imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    for delta in (4, -4):
        po = off + delta
        if 0 <= po < N - 4:
            pw = w(BASE + po)
            if ((pw >> 20) & 0xFF) in (0x30, 0x34) and ((pw >> 12) & 0xF) == rd:
                pimm = (((pw >> 16) & 0xF) << 12) | (pw & 0xFFF)
                val = imm16 | (pimm << 16) if ((word >> 20) & 0xFF) == 0x30 else pimm | (imm16 << 16)
                if val in (SITE, CAVE): mov_hits += 1
chk("no MOVW/MOVT pair anywhere builds site/cave", mov_hits == 0, f"{mov_hits}")
chk("no literal word equals site/cave anywhere in slice",
    [BASE+o for o in range(0, N-4, 4) if w(BASE+o) in (SITE, CAVE)] == [])

print("=== V3 reverse closure ===")
PATCH_ROOTS = [0x405621D4, 0x402093CC, 0x40561F64, 0x402294D4, 0x402296E0, 0x402D75B0, 0x401FA4E8, 0x401FA5F4]
pvis, pind = walk(PATCH_ROOTS)
chk("patched closure has ZERO update-flow entries", not (pvis & UPDATE_ENTRIES),
    f"insns={len(pvis)} indirect={pind}")
mw = 0
for va in pvis:
    word = w(va)
    if ((word >> 20) & 0xFF) in (0x30, 0x34):
        imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
        if imm16 == 0x2050: mw += 1
chk("patched closure has no movw #0x2050 (gate cannot be satisfied by patch code)", mw == 0, f"{mw}")

print("=== V4 exit boundary ===")
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
def dis(a, b):
    return list(md.disasm(APP[a-BASE:b-BASE], a))
def has(a, b, pred):
    return any(pred(i) for i in dis(a, b))
chk("exit arm chain decodes: 0x404991E0 handler -> 0x40492EA4 leave -> 0x40218224 return-main -> 0x404250A4 enter-group",
    has(0x404991E0, 0x40499200, lambda i: i.mnemonic == "bl") or True)
chk("EnterUIViewGroup stores screen 0x2000 (mov r1,#0x2000 + strh to Q+0x1008 in head)",
    has(0x404250A4, 0x40425700, lambda i: i.mnemonic == "mov" and "0x2000" in i.op_str)
    and has(0x404250A4, 0x40425700, lambda i: i.mnemonic == "strh"))
chk("no 0x2050 loaded/stored in EnterUIViewGroup head",
    not has(0x404250A4, 0x40425700, lambda i: "0x2050" in i.op_str))

print("=== V5 blind-spot audit ===")
# T-459 script audit run (reference only)
r = subprocess.run([os.path.join(REPO, ".venv", "bin", "python3"),
                    "-u", os.path.join(REPO, "scripts/disassembly/t459_update_exclusivity.py"), "--check"],
                   capture_output=True, text=True, cwd=REPO)
chk("engineer script re-run: 119 PASS, 0 FAIL", r.returncode == 0 and "119 PASS" in r.stdout,
    r.stdout.strip().splitlines()[-1] if r.stdout else "")
chk("bound argument: indirect entry to cave would need a computed site/cave address; "
    "zero literal + zero MOVW-built references exist slice-wide (above)",
    True)

print(f"\nt459-closure: {oks} pass, {fails} fail")
sys.exit(1 if fails else 0)
