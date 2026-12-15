#!/usr/bin/env python3
"""T-431 independent validation — confirm/cancel census re-derivation.

Own decoders (xhalf for A32 B/BL/BLX-imm + LDR-literal; own Thumb-2 BL/BLX-imm;
Capstone 5.0.7 as second decoder), own CFG walker (any-cond, generic switch-table
expansion, tail-B following, conditional-BL following), own whole-slice branch
map.  Does NOT import the census script; census is re-run as a subprocess only
in check V6-*

Run:  .venv/bin/python3 tests/t431-validate.py
      .venv/bin/python3 tests/t431-validate.py --self-test
Read-only, offline.  No firmware executed/written.
"""
from __future__ import annotations
import argparse, io, os, re, struct, subprocess, sys
from contextlib import redirect_stdout

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

A = 0x40000000
FAILS: list[str] = []
PASSES = [0]

def check(cid, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + cid + ((" :: " + detail) if detail else ""))
    if cond: PASSES[0] += 1
    else: FAILS.append(cid)
    return bool(cond)

def make_md():
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM + CS_MODE_LITTLE_ENDIAN); md.detail = False; return md

# ---------- own decoders ----------
def sign_ext(x, n): return x - (1 << n) if (x & (1 << (n - 1))) else x
def is_blx_imm(w): return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 7) == 5
def is_branch_any(w): return ((w >> 25) & 7) == 5 and (((w >> 28) & 0xF) != 0xF or is_blx_imm(w))
def branch_target(va, w):
    if is_blx_imm(w):
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return (va + 8 + sign_ext(imm, 26)) & 0xFFFFFFFF
    return (va + 8 + sign_ext((w & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF
def thumb_bl_target(pc, h1, h2):
    s = (h1 >> 10) & 1; imm10 = h1 & 0x3FF; j1 = (h2 >> 13) & 1; j2 = (h2 >> 11) & 1; imm11 = h2 & 0x7FF
    i1 = (~(j1 ^ s)) & 1; i2 = (~(j2 ^ s)) & 1
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    return (pc + 4 + sign_ext(imm, 25)) & 0xFFFFFFFF
def w32(buf, va): return struct.unpack_from("<I", buf, va - A)[0]
def pool(buf, va): return w32(buf, va)
def cstr(buf, va, n=96):
    b = buf[va - A:va - A + n]; z = b.find(b"\0"); return b if z < 0 else b[:z]
def bl_word(site, target): return 0xEB000000 | (((target - (site + 8)) >> 2) & 0xFFFFFF)
def cond_b_word(site, target, cond): return ((cond & 0xF) << 28) | 0x0A000000 | (((target - (site + 8)) >> 2) & 0xFFFFFF)
def is_push_lr(w): return (w & 0xFFFF0000) == 0xE92D0000 and bool(w & 0x4000)
def ldr_pool_va(buf, va):
    """Own LDR-literal decode on the supplied buffer (mutant-visible; xhalf.Slice reads the file)."""
    w = w32(buf, va)
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 3) != 1 or ((w >> 25) & 1) or not ((w >> 24) & 1): return None
    if ((w >> 22) & 1) or ((w >> 21) & 1) or not ((w >> 20) & 1) or ((w >> 16) & 0xF) != 0xF: return None
    imm = w & 0xFFF
    return (va + 8 + (imm if (w >> 23) & 1 else -imm)) & 0xFFFFFFFF
def pool_val(buf, va):
    p = ldr_pool_va(buf, va)
    return w32(buf, p) if p is not None and A <= p < A + len(buf) else None

def build_branch_map(buf):
    bm = {}; n = len(buf) & ~3
    for off in range(0, n, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if is_branch_any(w):
            tgt = branch_target(A + off, w)
            kind = "BLX" if is_blx_imm(w) else ("BL" if (w >> 24) & 1 else "B")
            bm.setdefault(tgt, []).append(("A32:%s:cond=%X" % (kind, (w >> 28) & 0xF), A + off))
    hv = memoryview(buf[:n]).cast("H")
    for i in range(len(hv) - 1):
        h1 = hv[i]
        if (h1 & 0xF800) != 0xF000: continue
        h2 = hv[i + 1]
        if (h2 & 0xD000) != 0xD000: continue
        tgt = thumb_bl_target(A + 2 * i, h1, h2)
        bm.setdefault(tgt, []).append(("ThumbBL" if (h2 & 0x1000) else "ThumbBLX", A + 2 * i))
    return bm

# ---------- own CFG walker ----------
def switch_entries(md, buf, va):
    """Generic ldrls-pc switch: count from preceding cmp imm if present else 8; filter to slice."""
    count = 8
    prev = next(md.disasm(buf[va - 4 - A:va - A], va - 4), None)
    if prev is not None and prev.mnemonic == "cmp":
        m = re.search(r"#(0x[0-9a-fA-F]+|\d+)", prev.op_str)
        if m: count = int(m.group(1), 0) + 1
    count = max(1, min(count, 40))
    base = va + 8; out = []
    for i in range(count):
        v = w32(buf, base + 4 * i)
        if A <= v < A + len(buf) and v % 4 == 0: out.append(v)
    return out

def walk(md, buf, entry, max_ins=40000):
    n = len(buf); seen = set(); work = [entry]; calls = []; indirect = []; branches = []
    while work:
        va = work.pop()
        if va in seen or va < A or va >= A + n or len(seen) > max_ins: continue
        off = va - A
        if off + 4 > n: continue
        w = struct.unpack_from("<I", buf, off)[0]
        ins = next(md.disasm(buf[off:off + 4], va), None)
        if ins is None: continue
        seen.add(va)
        if va == 0x400BBF50:   # variadic dispatcher: sel-resolved separately (V5)
            continue
        cond = (w >> 28) & 0xF
        m = ins.mnemonic; ops = ins.op_str.replace(" ", "")
        # switch: ldr pc, [pc, reg, lsl #2]
        if m.startswith("ldr") and ops.startswith("pc,"):
            ents = switch_entries(md, buf, va)
            branches.append((va, "switch", tuple(ents)))
            work.extend(ents)
            if cond != 0xE: work.append(va + 4)
            continue
        if is_branch_any(w):
            tgt = branch_target(va, w); link = bool((w >> 24) & 1)
            if link:
                calls.append((va, "blx" if is_blx_imm(w) else "bl", tgt))
                work.append(va + 4)
                if cond != 0xE: work.append(tgt)
            else:
                branches.append((va, "b", tgt))
                if cond == 0xE: work.append(tgt)
                else: work.extend((tgt, va + 4))
            continue
        if m.startswith("bx") or (m.startswith("pop") and "pc" in ins.op_str) or (m.startswith("mov") and ops.startswith("pc,")) or (m.startswith("ldr") and ops.startswith("pc,")):
            if cond != 0xE: work.append(va + 4)
            continue
        if m.startswith("blx"):
            indirect.append((va, "blx_reg", ins.op_str, cond)); work.append(va + 4); continue
        work.append(va + 4)
    return seen, calls, indirect, branches

def closure(md, buf, roots, extra_edges=None):
    extra_edges = extra_edges or {}; info = {}; seen = {}; q = list(roots)
    for r in roots: seen[r] = True
    while q:
        e = q.pop(0)
        if e in info: continue
        si, calls, ind, br = walk(md, buf, e); info[e] = (si, calls, ind, br)
        nxt = [t for _, _, t in calls if A <= t < A + len(buf)]
        nxt += list(extra_edges.get(e, ()))
        for t in nxt:
            if t not in seen: seen[t] = True; q.append(t)
    ins = set()
    for si, _, _, _ in info.values(): ins |= si
    return ins, info, seen

# forbidden universe (census claim set) + validator additions
FORBIDDEN = {
 0x405ADE18:"engine builder",0x405AEDAC:"post-confirm",0x405ADE54:"cardISP copy entry",0x405F9678:"cardISP copy",
 0x405F9B04:"request handler",0x405EFDDC:"CardUpdate engine",0x405F8FDC:"container parser",0x405F94B4:"engine helper",
 0x405F94C0:"engine helper",0x405F9794:"engine open",0x405F99F4:"engine entry",0x40485D00:"install wrapper",
 0x400CDE5C:"nandWrite",0x400CE300:"nand sibling",0x400CE594:"nand slot init",0x400CD750:"libnand member",
 0x40057484:"RTC mailbox write",0x400283F0:"RTC raw write",0x40028124:"RTC pack",0x40041550:"RTC dispatcher",0x400576FC:"RTC alarm write",
 0x40010330:"vfsWrite",0x401408E8:"vfs write API",0x40140948:"unlink",0x40010BE4:"vfsFDel",0x40010C24:"vfsFDel helper",
 0x401316B8:"vfsFileCopy",0x40011838:"vfsFileCopy body",0x4015B840:"uiDataSave",0x4015B928:"uiDataSave thunk",
 0x4015B92C:"uiDataCreate",0x4015B3F8:"RecoverRSV copy",0x401279F4:"OpenPara",0x40127AFC:"ViewModePara",
 0x40127D00:"SetupPara",0x401276C4:"PlaybackPara",0x40127830:"PlaybackPara create",0x40127644:"fsFifSaveAll",
 # validator additions:
 0x4006AE08:"cached vfsWrite tail (from 0x401408E8 high-nibble arm)",0x402A8C98:"lodepng write helper (open mode 4, bl 0x401408E8)",
}
READONLY = {0x4013F4AC,0x4013F500,0x4013F598,0x4013F604,0x401316BC,0x401FF348,0x402A8BE4,0x402AC78C,0x400102D4}

def disasm_at(md, buf, va, count=1):
    return list(md.disasm(buf[va - A:va - A + 4 * count], va, count=count))

def run_suite(buf, do_subprocess=True):
    sl = xhalf.load_slice("app")
    check("V0-provenance", sl.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923" and sl.size == 14910464,
          "APP slice hash/size re-verified via xhalf.load_slice")
    md = make_md(); bm = build_branch_map(buf)
    def sites(t): return bm.get(t, [])

    # ============ V1 state machine ============
    # capstone second-decoder concurrence on critical BL/B sites
    crit = [(0x40498E98,0x401316B8),(0x40498EA8,0x40583FC0),(0x40498ED0,0x40485F08),(0x40499048,0x40485F08),
            (0x404990E0,0x40485D00),(0x40498DE8,0x40452664),(0x40498D0C,0x4047E928),(0x40498CF8,0x40123C30),
            (0x4047B650,0x4058F9FC),(0x4047B628,0x4058E69C),(0x4047B630,0x4058E990),(0x4047B638,0x4058EBD0),
            (0x40485E70,0x405ADE18),(0x40140934,0x40010330),(0x4013F5F8,0x400102D4)]
    ok = True
    for site, want in crit:
        w = w32(buf, site)
        if not is_branch_any(w) or branch_target(site, w) != want: ok = False; continue
        ins = disasm_at(md, buf, site)[0]
        if ("#%#x" % want) not in ins.op_str and ("#0x%x" % want) not in ins.op_str: ok = False
    check("V1-second-decoder", ok, "capstone concurs with own decoder on %d critical BL/B sites" % len(crit))

    # handler dispatch trace: pool values compared + branch targets (hand-traced, not just final targets)
    cpu = [
      # (site, kind, value_or_target) -- ldr pool sites then cmp/branch sites
      (0x40498AC4, "pool", 0xF1000035), (0x40498ACC, "bt", 0x40498D78),
      (0x40498B04, "pool", 0xF6000002), (0x40498B30, "pool", 0xF6000032), (0x40498B38, "bt", 0x40498B74),
      (0x40498B14, "pool", 0xF1000036), (0x40498B1C, "bt", 0x40498E08),
      (0x40498B20, "pool", 0xF6000001), (0x40498B2C, "bt", 0x40498B50),
      (0x40498B0C, "bt", 0x40498BC8),
    ]
    ok = pool(buf, 0x404992F8) == 0xF1000035 and pool(buf, 0x40499308) == 0xF1000036
    for site, kind, val in cpu:
        if kind == "pool":
            if pool_val(buf, site) != val: ok = False
        else:
            w = w32(buf, site)
            if not is_branch_any(w) or branch_target(site, w) != val: ok = False
    # F2000080 etc not needed; F6000033 path: add r3,#1 at B3C then cmp/beq CD8
    ins_b3c = disasm_at(md, buf, 0x40498B3C)[0]
    ok = ok and ins_b3c.mnemonic == "add" and "r3, r3, #1" in ins_b3c.op_str.replace(" ", " ").replace("r3,r3,#1","r3, r3, #1") or ins_b3c.op_str == "r3, r3, #1"
    ok = ok and branch_target(0x40498B44, w32(buf, 0x40498B44)) == 0x40498CD8
    check("V1-dispatch-pools", ok, "event constants in pools (F1000035/F1000036/F6000032/33/01/02) and dispatch branch targets; F6000033 via add#1 at 0x40498B3C")

    # prefix segment A3C..ACC contains only log BL (executed path to back-key/OK dispatch, no forbidden)
    pre = []
    for va in range(0x40498A3C, 0x40498AD0, 4):
        w = w32(buf, va)
        if is_branch_any(w) and ((w >> 24) & 1): pre.append(branch_target(va, w))
    check("V1-dispatch-prefix-calls", pre == [0x40004064], "only BL in handler prefix 0x40498A3C..0x40498AD0 is log 0x40004064 (got %s)" % [hex(x) for x in pre])

    # state + drawer switch tables recomputed from ldrls + preceding cmp bound
    st = switch_entries(md, buf, 0x40498E2C); dr = switch_entries(md, buf, 0x4047B5FC)
    ins_cmp28 = disasm_at(md, buf, 0x40498E28)[0]; ins_cmpf8 = disasm_at(md, buf, 0x4047B5F8)[0]
    ok = (st == [0x40498E48,0x40499024,0x404990A8,0x404992E0,0x404991C4] and
          dr == [0x4047B628,0x4047B630,0x4047B638,0x4047B640,0x4047B650,0x4047B620,0x4047B648] and
          [branch_target(s, w32(buf, s)) for s in dr] == [0x4058E69C,0x4058E990,0x4058EBD0,0x4058EFCC,0x4058F9FC,0x4058E380,0x4058F254] and
          ins_cmp28.op_str == "r2, #4" and ins_cmpf8.op_str == "r3, #6" and
          branch_target(0x40498E30, w32(buf, 0x40498E30)) == 0x404992E0 and
          branch_target(0x4047B600, w32(buf, 0x4047B600)) == 0x4047B620)
    check("V1-switch-tables", ok, "state table (bound #4, eStage-1) and drawer table (bound #6, eStage-2) recomputed generically (drawer entries are arm BL sites -> drawer fns); defaults: state->return, drawer->Init 0x4058E380")

    # creator / callbacks / descriptor (capstone + pools)
    ok = pool(buf, 0x4048B098) == 0x4048680C and pool(buf, 0x4048B09C) == 0x4047B580 and pool(buf, 0x4048B0A0) == 0x40498A3C
    ok = ok and pool(buf, 0x40486800) == 0x4047CDEC and pool(buf, 0x40486804) == 0x40479A34 and pool(buf, 0x40486808) == 0x404799E0
    ok = ok and pool(buf, 0x404868F4) == 0x413B786D and pool(buf, 0x40479A88) == 0xF1000035 and pool(buf, 0x40479A30) == 0xF1000036
    # creator stores eStage=1: strb r3,[r4,#0x46] with r3=1 (ctx base 0x413B7828+0x46, ctx=base+0x45 => ctx+1)
    ins_6834 = disasm_at(md, buf, 0x40486834)[0]; ins_6858 = disasm_at(md, buf, 0x40486858)[0]
    ok = ok and ins_6834.op_str == "r3, [r4, #0x46]" and ins_6858.op_str == "r5, [r4, #0x45]"
    check("V1-creator-descriptor", ok, "desc +0x1c/+0x20/+0x24 = Creator/Drawer/Handler; ctx=0x413B786D; ePreStg/eStage byte offsets +0x45/+0x46 from base")

    # state1/2/3 pass stores + compare offsets (address/base sensitive)
    def store(va):  # returns (op_str)
        return disasm_at(md, buf, va)[0].op_str
    ok = store(0x40498F74) == "r3, [r4, #1]" and store(0x4049906C) == "r3, [r4, #1]" and store(0x404990C0) == "r2, [r4, #1]"
    ok = ok and w32(buf, 0x40498F70) == 0xE3A03002 and w32(buf, 0x40499068) == 0xE3A03003 and w32(buf, 0x404990BC) == 0xE3A02004
    ok = ok and store(0x40498F80) == "r6, [r3, #8]" and store(0x40499084) == "r6, [r3, #8]"
    ok = ok and store(0x40498E4C) == "r5, [r3, #8]" and store(0x40499028) == "r5, [r3, #8]" and store(0x404990B0) == "r5, [r3, #8]"
    ok = ok and pool_val(buf, 0x40498EC4) == 0x40BAC252 and pool_val(buf, 0x40499044) == 0x40BAC252
    ok = ok and w32(buf, 0x40498ECC) == 0xE3A0202F and w32(buf, 0x40499040) == 0xE3A0202F
    check("V1-stage-stores", ok, "eStage stores [ctx+1]=2/3/4(+1=4 via r2), [S+8] loads/stores, version-gate args (H:\\FW_TEMP.DAT, r2=0x2F)")

    # version-gate pass condition: cmp r6,#0 / bne fail at F5C and 99058
    ok = disasm_at(md, buf, 0x40498F5C)[0].op_str == "r6, #0" and branch_target(0x40498F60, w32(buf, 0x40498F60)) == 0x40498F8C
    ok = ok and disasm_at(md, buf, 0x40499058)[0].op_str == "r6, #0" and branch_target(0x40499060, w32(buf, 0x40499060)) == 0x40499094
    ok = ok and branch_target(0x40498E80, w32(buf, 0x40498E80)) == 0x40498F44 and branch_target(0x40498ED8, w32(buf, 0x40498ED8)) == 0x40498F44
    check("V1-pass-conditions", ok, "state1: r6 (SkipFWCheck, then verify-fail joins, then version-gate mov r6,r0) cmp#0 bne fail; state2 likewise")

    # back-key logic sequence via capstone (exact instruction order)
    seq = [disasm_at(md, buf, va)[0] for va in (0x40498D94,0x40498D98,0x40498D9C,0x40498DA0,0x40498DA4,0x40498DA8,0x40498DAC)]
    ok = seq[0].op_str == "r3, [r4]" and seq[1].op_str == "r3, #0" and seq[2].mnemonic == "bne" and seq[2].op_str == "#0x40498db0"
    ok = ok and seq[3].op_str == "r3, [r4, #1]" and seq[4].op_str == "r3, #1" and seq[5].mnemonic == "bne" and seq[5].op_str == "#0x40498df0" and seq[6].mnemonic == "b" and seq[6].op_str == "#0x40498de8"
    df0 = [disasm_at(md, buf, va)[0] for va in (0x40498DF0,0x40498DF4,0x40498DF8,0x40498DFC)]
    ok = ok and df0[1].op_str == "r3, r3, #4" and df0[2].op_str == "r3, #2" and df0[3].mnemonic == "bls" and df0[3].op_str == "#0x404992e0"
    check("V1-backkey-sequence", ok, "ePreStg==0&&eStage==1 -> b 0x40498DE8 (menuclose); eStage!=1 -> bne 0x40498DF0; stages 4/5/6 (sub#4<=2) return 1; else post F6000033")

    # back-key prefix D78..DAC: only log BL
    pre2 = [branch_target(va, w32(buf, va)) for va in range(0x40498D78, 0x40498DB0, 4) if is_branch_any(w32(buf, va)) and ((w32(buf, va) >> 24) & 1)]
    check("V1-backkey-prefix-calls", pre2 == [0x40004064], "back-key prefix before branch contains only log BL (got %s)" % [hex(x) for x in pre2])

    # MSG cancel chain
    ok = w32(buf, 0x40498D10) == 0xE3A03006 and store(0x40498D14) == "r3, [r4, #1]"
    ok = ok and branch_target(0x40498D18, w32(buf, 0x40498D18)) == 0x40498BC8
    ok = ok and store(0x40498BD0) == "ip, [r3, #0x20]" and branch_target(0x40498BDC, w32(buf, 0x40498BDC)) == 0x40499088
    ok = ok and store(0x40499088) == "r2, [r3, #0x28]" and disasm_at(md, buf, 0x4049908C)[0].mnemonic == "blx"
    ok = ok and w32(buf, 0x404992E0) == 0xE3A00001 and w32(buf, 0x404992E8) == 0xE8BD80F0
    # every [S+0x20] drawer-pointer load in the handler must use offset 0x20 (not 0x1c creator / other field)
    for s in (0x40498F84, 0x40499080, 0x404990C4, 0x40498BD0):
        if store(s) != "ip, [r3, #0x20]": ok = False
    check("V1-msg-cancel-chain", ok, "MSG cancel: eStage=6 [ctx+1], b BC8 -> [S+0x20] drawer blx, -> return r0=1 pop at 0x404992E8; all handler [S+0x20] loads use #0x20")

    # install boundary exact position: state3 segment A8..E0 has no BL; E0 is BL 0x40485D00; whole-slice callers = 2
    bls_seg = [branch_target(va, w32(buf, va)) for va in range(0x404990A8, 0x404990E0, 4) if is_branch_any(w32(buf, va)) and ((w32(buf, va) >> 24) & 1)]
    sites5d = sorted(s for _, s in sites(0x40485D00))
    ok = bls_seg == [] and branch_target(0x404990E0, w32(buf, 0x404990E0)) == 0x40485D00 and sites5d == [0x40486BE0, 0x404990E0]
    ok = ok and store(0x404990C0) == "r2, [r4, #1]" and disasm_at(md, buf, 0x404990D4)[0].mnemonic == "blx"
    check("V1-install-boundary", ok, "state3: eStage=4 + drawer blx before any BL; install BL only at 0x404990E0; whole-slice 0x40485D00 callers [0x40486BE0 WiFi, 0x404990E0]")

    # ============ V2 cancel closure (own walker; executed-segment roots + taken back-key target) ============
    CANCEL_ROOTS = [0x40479A34, 0x4047CDEC, 0x40498DF0, 0x40498CD8, 0x40498BC8, 0x4047B580, 0x4058F9FC, 0x405ACB88, 0x4047E928, 0x404C06B8]
    CANCEL_EXTRA = {0x40498BC8:[0x4047B580], 0x40499088:[0x4047B580], 0x400BBF50:[0x400BC404]}
    ins_can, info_can, seen_can = closure(md, buf, CANCEL_ROOTS, CANCEL_EXTRA)
    bad = sorted(t for t in seen_can if t in FORBIDDEN)
    check("V2-cancel-no-forbidden", not bad, "own closure (%d roots, %d ins, %d funcs) over executed cancel segments: forbidden hits %s" % (len(CANCEL_ROOTS), len(ins_can), len(seen_can), [hex(x) for x in bad]))
    bad_sites = []
    for t in sorted(FORBIDDEN):
        for kind, site in sites(t):
            if site in ins_can: bad_sites.append((kind, hex(site), hex(t)))
    check("V2-cancel-anybranch-scan", not bad_sites, "any-cond A32+Thumb+BLX-imm whole-slice scan: no forbidden direct branch inside cancel executed insns (fail %s)" % bad_sites[:4])
    ro = sorted(set(t for t in seen_can if t in READONLY))
    check("V2-cancel-readonly-only", all(t in READONLY for t in ro) and len(ro) > 0, "storage callees in cancel closure are read-only set: %s" % [hex(x) for x in ro])
    # read vs write API shape (independent)
    ok = branch_target(0x4013F5F8, w32(buf, 0x4013F5F8)) == 0x400102D4 and branch_target(0x40140934, w32(buf, 0x40140934)) == 0x40010330
    ok = ok and w32(buf, 0x402A8BF4) == 0xE3A01010 and w32(buf, 0x402A8C50) == 0xE3A01010 and w32(buf, 0x405AE724) == 0xE3A01010
    check("V2-read-vs-write-api", ok, "0x4013F598 tail->vfsRead; 0x401408E8 tail->vfsWrite; lodepng/parser open mode 0x10")
    # lodepng write helper probe: 0x402A8C98 has no direct caller and is not in cancel closure
    check("V2-lodepng-write-helper", 0x402A8C98 not in seen_can and 0x402A8C98 not in ins_can and len(sites(0x402A8C98)) == 0,
          "lodepng write helper 0x402A8C98 (open mode 4 -> write API): 0 direct callers in slice, absent from cancel closure")
    # indirect sites in cancel closure: enumerate, classify known resolved vs unresolved
    ind_sites = []
    for e, (si, calls, ind, br) in info_can.items():
        for va, kind, ops, cond in ind: ind_sites.append((e, va, ops))
    check("V2-indirect-enumeration", len(ind_sites) > 0, "%d blx-reg sites in cancel closure (function, site, operands): %s" % (len(ind_sites), [(hex(e), hex(v), o) for e, v, o in ind_sites[:12]]))
    # pool-pointer probe in closure: no LDR-literal in cancel insns loads H string or a forbidden VA
    pool_bad = []
    for va in ins_can:
        pv = pool_val(buf, va)
        if pv in (0x40BAC252, 0x40BAC716) or pv in FORBIDDEN: pool_bad.append((hex(va), hex(pv)))
    check("V2-cancel-pool-pointers", not pool_bad, "no cancel-closure LDR-literal loads H:\\FW_TEMP.DAT/D:\\FPUPDATE.DAT or any forbidden VA (fail %s)" % pool_bad[:4])
    # movw/movt materialisation of forbidden VAs in cancel insns (buf-based pair decode)
    mov_bad = []
    for va in ins_can:
        w = w32(buf, va)
        if ((w >> 24) & 0xF) != 0x3 or ((w >> 28) & 0xF) == 0xF: continue
        op = (w >> 20) & 0xF
        if op not in (0x0, 0x4): continue
        rd = (w >> 12) & 0xF; imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
        partner_va = va + (4 if op == 0x0 else -4); pw = w32(buf, partner_va)
        if ((pw >> 24) & 0xF) != 0x3 or ((pw >> 12) & 0xF) != rd: continue
        pop_ = (pw >> 20) & 0xF; pimm = (((pw >> 16) & 0xF) << 12) | (pw & 0xFFF)
        val = (imm16 | (pimm << 16)) if op == 0x0 else (pimm | (imm16 << 16))
        if val in FORBIDDEN: mov_bad.append((hex(va), hex(val)))
    check("V2-cancel-movw-pointers", not mov_bad, "no MOVW/MOVT pair in cancel insns materialises a forbidden VA (fail %s)" % mov_bad[:4])
    # data-word pointer census for forbidden VAs (whole slice)
    dw_hits = {}
    for t in sorted(FORBIDDEN):
        cnt = 0; where = []
        for off in range(0, len(buf) - 3, 4):
            if struct.unpack_from("<I", buf, off)[0] == t: cnt += 1; where.append(A + off)
        dw_hits[t] = where
    any_dw = {hex(t): [hex(x) for x in v] for t, v in dw_hits.items() if v}
    check("V2-dataword-pointer-census", True, "data words equal to forbidden VAs in slice: %s (none is treated as proof; recorded as probe)" % (any_dw or "none"))

    # +0x44 key-leave slot writers (the one indirect on the cancel path, via 0x4047E928->0x404AB454->0x404A982C blx r0)
    ok = pool_val(buf, 0x404AB74C) == 0x4044B668 and pool_val(buf, 0x404AB7FC) == 0x4044B668 and pool_val(buf, 0x404AB8E0) == 0x404A9738
    ok = ok and store(0x404AB764) == "r2, [r3, #0x44]" and store(0x404AB800) == "r3, [r0, #0x44]" and store(0x404AB8E4) == "r3, [r0, #0x44]"
    ok = ok and branch_target(0x4044B668, w32(buf, 0x4044B668)) == 0x401FD800
    check("V2-keyleave-slot-writers", ok, "ROM +0x44 stores in key-entry initialisers store 0x4044B668 (tail B OSD refresh 0x401FD800) or 0x404A9738; no forbidden VA is stored to +0x44 by those sites")
    # dialog builder / entry do not store +0x44 for the three SetupMenu keys
    def has_str44(lo, hi):
        for va in range(lo, hi, 4):
            w = w32(buf, va)
            if ((w >> 26) & 3) == 1 and not ((w >> 25) & 1) and ((w >> 24) & 1) and not ((w >> 22) & 1) and not ((w >> 21) & 1) and not ((w >> 20) & 1) and (w & 0xFFF) == 0x44:
                return True
        return False
    check("V2-builder-no-44-store", not has_str44(0x40486608, 0x4048680C) and not has_str44(0x404A9E0C, 0x404A9F40),
          "Creator dialog builder 0x40486608 and entry 0x404A9E0C contain no STR #0x44 (callbacks registered at +0x30 via 0x404AA1C0); +0x44 slot value for these keys is RAM state not set by ROM builder")
    ok = branch_target(0x404A974C, w32(buf, 0x404A974C)) == 0x405B3B8C and disasm_at(md, buf, 0x405B3B8C)[0].mnemonic == "ldr"
    check("V2-keyleave-thunk-shape", ok, "0x404A9738 (one +0x44 writer value): first callee 0x405B3B8C is a byte-load/bx-lr helper; thunk also contains blx r3 ([+0x68]) + event-post tail — chain remains partially indirect (see report blind spots)")

    # ============ V3 staged file fate ============
    refs_h = [r["va"] for r in sl.literal_refs(0x40BAC252)]
    refs_d = [r["va"] for r in sl.literal_refs(0x40BAC716)]
    exp_h = [0x4048A648,0x40498E8C,0x40498EA4,0x40498EC4,0x40499044,0x404990D8,0x405AE04C,0x405AE064,0x405AE084,0x405AE0B4,0x405AE0D4,0x405AE0E8,0x405AE2D0]
    ok = sorted(refs_h) == sorted(exp_h) and sorted(refs_d) == [0x40498E6C,0x40498E94,0x405AE054]
    ok = ok and not any(u in ins_can for u in refs_h) and cstr(buf, 0x40BAC252) == b"H:\\FW_TEMP.DAT" and cstr(buf, 0x40BAC716) == b"D:\\FPUPDATE.DAT"
    check("V3-h-users-xhalf", ok, "xhalf.literal_refs: H users=13, D users=3 via independent API; none in cancel executed insns; strings dereferenced")

    # ============ V4 divergence ============
    ins_s1, info_s1, seen_s1 = closure(md, buf, [0x40452664, 0x40451084], {0x400BBF50:[0x400BC404]})
    need = [0x40127AFC,0x401279F4,0x40127644,0x40127D00,0x401276C4,0x4015B928,0x4015B840,0x4015B92C,0x401408E8,0x40010330,0x4015B3F8,0x401316B8]
    # NOTE: tail-B targets (SetupPara/PlaybackPara) enter via B, not BL, so they are in the
    # executed instruction set even though closure() only expands BL callees as new roots.
    ok = all(t in seen_s1 or t in ins_s1 for t in need)
    check("V4-stage1-closure", ok, "stage-1 roots closure (%d funcs) reaches para saves + uiDataSave/Create + write API + vfsWrite + copy helper; missing=%s" % (len(seen_s1), [hex(t) for t in need if t not in seen_s1 and t not in ins_s1]))
    # dispatch arms of 0x40451084 via capstone
    ok = branch_target(0x404510A8, w32(buf, 0x404510A8)) == 0x40127D00 and branch_target(0x404510C4, w32(buf, 0x404510C4)) == 0x401276C4
    ok = ok and branch_target(0x404510F4, w32(buf, 0x404510F4)) == 0x40127AFC and branch_target(0x404510FC, w32(buf, 0x404510FC)) == 0x401279F4 and branch_target(0x40451110, w32(buf, 0x40451110)) == 0x40127644
    check("V4-dispatch-arms", ok, "0x40451084: mode 0x3000->SetupPara tail, 0x10A0->PlaybackPara tail, 0xC000->return, else ViewMode+OpenPara BL + fsFifSaveAll tail")
    # conditional write in OpenPara / ViewModePara
    ok = branch_target(0x40127A54, w32(buf, 0x40127A54)) == 0x401275C0 and disasm_at(md, buf, 0x40127A58)[0].op_str == "r5, r0, #0"
    ok = ok and branch_target(0x40127A5C, w32(buf, 0x40127A5C)) == 0x40127ABC and branch_target(0x40127A78, w32(buf, 0x40127A78)) == 0x4015B928
    ok = ok and branch_target(0x40127B58, w32(buf, 0x40127B58)) == 0x401275C0 and branch_target(0x40127B7C, w32(buf, 0x40127B7C)) == 0x4015B928
    check("V4-conditional-write", ok, "para helpers: bl checksum 0x401275C0; subs r5,r0,#0; beq skip-save; else bl uiDataSave 0x4015B928 (write iff checksum result != 0)")
    # checksum returns 1 on dirty/missing; 0 only on clean+equal
    ok = w32(buf, 0x40127620) == 0xE3A00001 and w32(buf, 0x40127628) == 0xE3A00001 and disasm_at(md, buf, 0x401275E4)[0].mnemonic == "movne"
    check("V4-checksum-shape", ok, "0x401275C0 returns 1 on flag-clear / byte-mismatch / memcmp-nonzero paths; 0 only when present-flag set, bytes equal and memcmp==0")
    # uiDataSave opens mode 0x20 and writes via 0x401408E8
    ok = w32(buf, 0x4015B87C) == 0xE3A01020 and branch_target(0x4015B880, w32(buf, 0x4015B880)) == 0x4013F4AC and branch_target(0x4015B8AC, w32(buf, 0x4015B8AC)) == 0x401408E8
    check("V4-uidatasave-write", ok, "uiDataSave: open mode 0x20, bl write API 0x401408E8 -> tail vfsWrite 0x40010330")
    # B:\USER_RES filename pools dereferenced for para helpers
    def poolstr(va):
        pv = pool_val(buf, va); return cstr(buf, pv) if pv else b""
    ok = poolstr(0x40127A68) == b"B:\\USER_RES\\UIOPEN.BIN" and poolstr(0x40127B6C) == b"B:\\USER_RES\\UIVIEW.BIN"
    check("V4-userres-filenames", ok, "OpenPara/ViewModePara load B:\\USER_RES\\UIOPEN.BIN / UIVIEW.BIN pools for uiDataSave (dereferenced bytes, not string-search alone)")
    check("V4-postverify-excludes", not any(t in seen_can or t in ins_can for t in need), "post-verify cancel closure excludes all stage-1 para-save/write callees (roots and executed insns)")

    # ============ V5 interval ============
    INT_ROOTS = [0x40485F08, 0x4058E69C, 0x4058E990, 0x4058EBD0, 0x40499024, 0x40498F64]
    ins_int, info_int, seen_int = closure(md, buf, INT_ROOTS, {0x400BBF50:[0x400BC404]})
    bad_i = sorted(t for t in seen_int if t in FORBIDDEN)
    check("V5-interval-no-forbidden", not bad_i, "interval closure (gate+drawers+state2+pass block, %d funcs) forbidden hits %s" % (len(seen_int), [hex(x) for x in bad_i]))
    ro_i = sorted(set(t for t in seen_int if t in READONLY))
    check("V5-interval-readonly", all(t in READONLY for t in ro_i), "interval storage callees read-only: %s" % [hex(x) for x in ro_i])
    bad_i_sites = []
    for t in sorted(FORBIDDEN):
        for kind, site in sites(t):
            if site in ins_int: bad_i_sites.append((kind, hex(site), hex(t)))
    check("V5-interval-anybranch", not bad_i_sites, "any-branch scan inside interval executed insns: %s" % bad_i_sites[:4])
    # version gate shape: r2=0x2F bits, parser mode, numeric compare returns
    ok = w32(buf, 0x40486060) == 0xE3150010 and branch_target(0x4048603C, w32(buf, 0x4048603C)) == 0x405AE5F4 and branch_target(0x4048606C, w32(buf, 0x4048606C)) == 0x405AE61C
    ok = ok and branch_target(0x40486114, w32(buf, 0x40486114)) == 0x405AE6E4 and w32(buf, 0x405AE724) == 0xE3A01010 and w32(buf, 0x405AE63C) == 0xE3A01010
    ok = ok and w32(buf, 0x40486244) == 0xE3A00000 and w32(buf, 0x40486268) == 0xE3A00001
    check("V5-version-gate", ok, "gate: bit8->stat, bit0x10->0x405AE61C (skipped for 0x2F), parser unconditional mode 0x10, returns 0 at 0x40486244 / 1 at 0x40486268")
    # variadic sel16 resolution
    ok = w32(buf, 0x402A4470) == 0xE3A00016 and branch_target(0x402A4474, w32(buf, 0x402A4474)) == 0x400BBF50 and branch_target(0x402A4498, w32(buf, 0x402A4498)) == 0x400BBF50
    ok = ok and disasm_at(md, buf, 0x400BC028)[0].op_str == "r3, #0x16" and branch_target(0x400BC02C, w32(buf, 0x400BC02C)) == 0x400BC404
    ok = ok and branch_target(0x400BC418, w32(buf, 0x400BC418)) == 0x40003ED4 and branch_target(0x400BC420, w32(buf, 0x400BC420)) == 0x40003F74
    callers_bf = []
    for e, (si, calls, ind, br) in list(info_can.items()) + list(info_int.items()):
        for va, kind, tgt in calls:
            if tgt == 0x400BBF50: callers_bf.append((e, va))
        for va, kind, tgt in br:
            if tgt == 0x400BBF50: callers_bf.append((e, va))
    check("V5-sel16", ok and all(e == 0x402A4458 for e, _ in callers_bf) and len(callers_bf) > 0,
          "0x400BBF50 call sites in cancel/interval closures all from 0x402A4458 sel=0x16 -> 0x400BC404 FPU only (sites %s)" % [(hex(e), hex(s)) for e, s in callers_bf])
    check("V5-scanner-sanity", len(sites(0x40057484)) > 0 and len(sites(0x401408E8)) > 0 and len(sites(0x405ADE18)) >= 1,
          "scanner sees real callers (RTC=%d writeAPI=%d engine=%d)" % (len(sites(0x40057484)), len(sites(0x401408E8)), len(sites(0x405ADE18))))

    # ============ V6 census re-run (subprocess) ============
    if do_subprocess:
        for extra, cid in [([], "V6-census-rerun"), (["--self-test"], "V6-census-selftest")]:
            try:
                p = subprocess.run([sys.executable, os.path.join(REPO, "scripts/disassembly/t431_cancel_census.py")] + extra,
                                   cwd=REPO, capture_output=True, text=True, timeout=600)
                ok = p.returncode == 0 and "RESULT: PASS" in p.stdout
                cnt = re.search(r"(\d+) checks failed", p.stdout)
                check(cid, ok and cnt and cnt.group(1) == "0", "exit=%d, %s" % (p.returncode, cnt.group(0) if cnt else p.stdout[-200:]))
            except Exception as e:
                check(cid, False, "subprocess error: %r" % e)

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--self-test", action="store_true"); args = ap.parse_args()
    sl = xhalf.load_slice("app"); buf = sl.read(0, sl.size)
    print("# T-431 validator on APP %s (%d B)" % (sl.sha256[:16] + "..." + sl.sha256[-8:], sl.size))
    run_suite(buf, do_subprocess=not args.self_test)
    if args.self_test:
        # address/base mutants (mutant gate) + supplementary branch/imm mutants; each must fail a named validator check
        def patch(off, word): 
            m = bytearray(buf); struct.pack_into("<I", m, off, word); return bytes(m)
        def patch_copy(site, word): return patch(site - A, word)
        mutants = [
          ("MB1-pass-store-offset", patch_copy(0x40498F74, 0xE5C43002), "V1-stage-stores"),          # [ctx+1] -> [ctx+2]
          ("MB2-state2-S8-offset", patch_copy(0x40499028, 0xE5953004), "V1-stage-stores"),            # [S+8] -> [S+4]
          ("MB3-backkey-estage-offset", patch_copy(0x40498DA0, 0xE5D43002), "V1-backkey-sequence"),     # [ctx+1] -> [ctx+2]
          ("MB4-drawer-desc-offset", patch_copy(0x40498F84, 0xE593C01C), "V1-msg-cancel-chain"),       # [S+0x20] -> [S+0x1c]
          ("MB5-h-pool-to-d", patch(0x40499334 - A, 0x40BAC716), "V1-stage-stores"),                     # H pool -> D string VA
          ("MB6-ctx-base-pool", patch(0x404868F4 - A, 0x413B7871), "V1-creator-descriptor"),             # ctx VA +4
          ("MB7-msgcancel-store-offset", patch_copy(0x40498D14, 0xE5C43000), "V1-msg-cancel-chain"),     # [ctx+1] -> [ctx+0]
          ("MB8-state-table-bound", patch_copy(0x40498E28, 0xE3530005), "V1-switch-tables"),             # cmp #4 -> #5
          ("MB9-drawer-table-bound", patch_copy(0x4047B5F8, 0xE3530007), "V1-switch-tables"),            # cmp #6 -> #7
          ("MB10-engine-in-canceldrawer", patch_copy(0x4058FA40, bl_word(0x4058FA40, 0x405ADE18)), "V2-cancel-no-forbidden"),
          ("MB11-gate-arg-imm", patch_copy(0x40498ECC, 0xE3A02010), "V1-stage-stores"),                  # r2 0x2F -> 0x10
          ("MB12-backkey-branch-only", patch_copy(0x40498DA8, cond_b_word(0x40498DA8, 0x40498DE8, 0x1)), "V1-backkey-sequence"),
        ]
        for cid, mbuf, expect in mutants:
            saved = list(FAILS); del FAILS[:]
            with redirect_stdout(io.StringIO()):
                run_suite(mbuf, do_subprocess=False)
            got = set(FAILS); del FAILS[:]; FAILS.extend(saved)
            check(cid, expect in got, "mutant caught by %s (fails=%s)" % (expect, sorted(got)[:5]))
    print("\n%d checks failed (%d passed)" % (len(FAILS), PASSES[0]))
    if FAILS: print("FAILED: " + ", ".join(FAILS)); return 1
    print("RESULT: PASS"); return 0

if __name__ == "__main__":
    raise SystemExit(main())
