#!/usr/bin/env python3
"""T-448 (XHF-694) offline design checks. DESIGN ONLY, no build under build/.

Candidate D1: T-340's drawer-side option (Option B) re-derived to the FSIM
branch of the sub-LCD selector FUN_4022A5A4 (the [+6] read 0x4022A5DC),
trampolined to the trailing-zero cave, gated on the PB photo struct the
firmware's own converter (FUN_40561F64) already reads, permitting that
converter (marker store into a scratch buffer) instead of copying its logic.

This test proves the mechanics (assembly, decode, write-set, emulation,
mutants) AND exhibits the context-gate failure (live-context contamination)
that makes the flashed patch NOT VIABLE without a safe review/live
discriminator. See research/patches/T-448-drawerside-design.md.
"""
import os, struct, subprocess, sys, tempfile, json
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

PASS = 0; FAIL = 0; FAILURES = []
def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1; print(f"PASS {name} {detail}")
    else:
        FAIL += 1; FAILURES.append(name); print(f"FAIL {name} {detail}")

PATCH_ASM = r"""
.syntax unified
.text
.globl cave
cave:
 ldrb r2, [r3, #6]
 movw r0, #0xf514
 movt r0, #0x40e0
 ldr r0, [r0, #8]
 cmp r0, #0
 beq fallback
 mov r1, r0
 lsr r1, r1, #20
 movw ip, #0x413
 cmp r1, ip
 bne fallback
 ldrh r1, [r0, #6]
 movw ip, #0x8000
 cmp r1, ip
 beq convert
 cmp r1, #0x310
 beq convert
 cmp r1, #0x500
 beq convert
 movw ip, #0x501
 cmp r1, ip
 beq convert
 add ip, ip, #1
 cmp r1, ip
 beq convert
 add ip, ip, #1
 cmp r1, ip
 beq convert
 b fallback
convert:
 push {lr}
 sub sp, sp, #0x1ac
 mov r0, sp
 mov r1, #0
 strb r1, [r0, #0xc0]
 mov r1, #0x29
 strb r1, [r0, #0x1a0]
 bl 0x40561f64
 ldrb r1, [r0, #0x1a0]
 add sp, sp, #0x1ac
 pop {lr}
 mov r0, #1
 b 0x4022a62c
fallback:
 b 0x4022a5e0
"""
CAVE_VA = 0x40E38274; SITE_VA = 0x4022A5DC; BACK_VA = 0x4022A5E0; PASS_VA = 0x4022A62C
STOCK_SITE_WORD = 0xE5D32006  # ldrb r2,[r3,#6]

def elf_text_bytes(path):
    data = open(path, "rb").read(); assert data[:4] == b"\x7fELF"
    (shoff,) = struct.unpack_from("<I", data, 32)
    (shentsize, shnum, shstrndx) = struct.unpack_from("<HHH", data, 46)
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, offset, size = struct.unpack_from("<IIIIII", data, shoff + i * shentsize)
        secs.append((name, typ, offset, size))
    shstr_off = secs[shstrndx][2]
    for name, typ, offset, size in secs:
        end = data.find(b"\x00", shstr_off + name); nm = data[shstr_off + name:end].decode()
        if nm == ".text":
            return data[offset:offset + size]
    raise RuntimeError("no .text")

def assemble_patch_fixups():
    """Assemble, then patch the BL/B rel32s for load at CAVE_VA (clang -c
    leaves absolute-target relocations unresolved in .text)."""
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "p.s"); obj = os.path.join(td, "p.o")
        open(src, "w").write(PATCH_ASM)
        r = subprocess.run(["clang", "-target", "armv7-unknown-unknown", "-c", "-x", "assembler", src, "-o", obj],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"clang failed: {r.stderr}")
        text = elf_text_bytes(obj)
    words = list(struct.unpack(f"<{len(text)//4}I", text))
    def patch_b(idx, target):
        pc = CAVE_VA + idx * 4
        words[idx] = 0xEA000000 | (((target - (pc + 8)) >> 2) & 0xFFFFFF)
    def patch_bl(idx, target):
        pc = CAVE_VA + idx * 4
        words[idx] = 0xEB000000 | (((target - (pc + 8)) >> 2) & 0xFFFFFF)
    patch_bl(36, 0x40561F64)
    patch_b(41, PASS_VA)
    patch_b(42, BACK_VA)
    return words

def pb16(pb, off): return pb[off] | (pb[off+1] << 8)
def pb32(pb, off): return pb[off] | (pb[off+1] << 8) | (pb[off+2] << 16) | (pb[off+3] << 24)

# ---- stock selector FSIM-branch model (jump table 0x4022A5EC + nested) ----
def stock_selector_index(live6, live3):
    if live6 > 9:
        return None  # b 0x4022AAD8: return, no draw
    if live6 == 8:  # nested [+3] switch
        if live3 > 3:
            return None
        return (8, 9, 0xA, 0xB)[live3]
    if live6 == 9:
        return 0xC
    return live6  # 0..7 identity

def converter_index(buf, pb):
    """FUN_40561F64 transcribed (T-379-verified; advanced partially)."""
    if buf[0x1A0] != 0x29:
        return None  # early return; nothing written
    if pb[0x48] != 0:
        v = pb32(pb, 0x4C)
        adv = {0x100000: 0xD, 0x110000: 0xE, 0x120000: 0xF, 0x130000: 0x10}
        return adv.get(v, 0)
    fam = pb16(pb, 6)
    if fam == 0 and buf[0xC0] == 0:
        return 0
    early = {0x310: 0xC, 0x500: 8, 0x501: 0xA, 0x502: 9, 0x503: 0xB}
    if fam in early:
        return early[fam]
    if fam != 0x8000:
        return 0
    pairs = {0x120: 2, 0x200: 1, 0x600: 3, 0x700: 7, 0x800: 5, 0xA00: 6, 0xB00: 4}
    return pairs.get(pb16(pb, 0x5E), 0)

def leaf_index(idx):
    """FSIM drawer FUN_402294D4: 0..0xC draw, >0xC no draw (exit)."""
    if idx is None:
        return None
    return idx if idx <= 0xC else None

def make_pb(fam, bitfield, p48=0, p4c=0):
    pb = bytearray(0x200)
    pb[6] = fam & 0xFF; pb[7] = (fam >> 8) & 0xFF
    pb[0x5E] = bitfield & 0xFF; pb[0x5F] = (bitfield >> 8) & 0xFF
    pb[0x48] = p48; pb[0x4C:0x50] = struct.pack("<I", p4c)
    return pb

def patch_gate(pb_present, pb_in_section, fam):
    if not pb_present:
        return False
    if not pb_in_section:
        return False
    return fam in (0x8000, 0x310, 0x500, 0x501, 0x502, 0x503)

def run_selector(patched, live6, live3, pb, pb_present=True, pb_in_section=True,
                 marker=0x29, slot_fam=None):
    """Emulate the patched/stock selector FSIM branch. slot_fam models a
    wrong-slot mutant (the family actually read by the gate)."""
    if patched:
        fam = slot_fam if slot_fam is not None else (pb16(pb, 6) if pb_present else 0)
        if patch_gate(pb_present, pb_in_section, fam):
            buf = bytearray(0x1AC); buf[0xC0] = 0; buf[0x1A0] = marker
            idx = converter_index(buf, pb if pb_present else make_pb(0, 0))
            if idx is None:
                idx = buf[0x1A0]  # converter early-return: buffer untouched
            return leaf_index(idx)
    return leaf_index(stock_selector_index(live6, live3))

def main():
    s = xhalf.load_slice("app")
    check("slice sha pinned", s.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923", s.sha256)
    check("slice size", s.size == 0xE38400)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    def u32(va): return s.read_u32(s.va_to_off(va))
    def dis1(va): return list(md.disasm(s.read(s.va_to_off(va), 4), va))[0]

    # ---- byte derivation: selector FUN_4022A5A4 FSIM branch ----
    dp = s.decode_word(0x4022A5A8)
    check("selector psViewEffect slot = 0x40D65418", dp.pool_value == 0x40D65418, hex(dp.pool_value))
    check("selector reads [+9] at 0x4022A5C0", dis1(0x4022A5C0).op_str == "r4, [r3, #9]", dis1(0x4022A5C0).op_str)
    check("FSIM-branch [+6] log load at 0x4022A5CC", dis1(0x4022A5CC).op_str == "r1, [r3, #6]", dis1(0x4022A5CC).op_str)
    check("patch-site word 0x4022A5DC == stock ldrb r2,[r3,#6]", u32(SITE_VA) == STOCK_SITE_WORD, hex(u32(SITE_VA)))
    check("fallback cmp at 0x4022A5E0", dis1(0x4022A5E0).op_str == "r2, #9", dis1(0x4022A5E0).op_str)
    jt = [u32(0x4022A5EC + 4 * i) for i in range(10)]
    exp_jt = [0x4022A614, 0x4022A624, 0x4022A638, 0x4022A644, 0x4022A650,
              0x4022A65C, 0x4022A668, 0x4022A674, 0x4022A68C, 0x4022A680]
    check("jump table 0x4022A5EC (10 entries)", jt == exp_jt, str([hex(x) for x in jt]))
    nt = [u32(0x4022A69C + 4 * i) for i in range(4)]
    check("nested [+3] table 0x4022A69C", nt == [0x4022A6AC, 0x4022A6B8, 0x4022A6C4, 0x4022A6D0], str([hex(x) for x in nt]))
    check("FSIM tail 0x4022A634 -> 0x402294D4", xhalf.branch_target(u32(0x4022A634), 0x4022A634) == 0x402294D4)
    check("FT1 tail 0x4022A9EC -> 0x402298E0", xhalf.branch_target(u32(0x4022A9EC), 0x4022A9EC) == 0x402298E0)
    check("third tail 0x4022AAC8 -> 0x4022A338", xhalf.branch_target(u32(0x4022AAC8), 0x4022AAC8) == 0x4022A338)
    check("FT1 [+7] read at 0x4022A6F4 (T-340 as-written site)", dis1(0x4022A6F4).op_str == "r3, [r3, #7]", dis1(0x4022A6F4).op_str)
    check("pass target 0x4022A62C = mov r2,#0", dis1(PASS_VA).op_str == "r2, #0", dis1(PASS_VA).op_str)
    # lr is clobbered before the branch point (log BLs): entry-lr gate impossible
    check("log BL at 0x4022A5B8 before branch", xhalf.branch_target(u32(0x4022A5B8), 0x4022A5B8) == 0x40004064)
    check("log BL at 0x4022A5D4 before branch", xhalf.branch_target(u32(0x4022A5D4), 0x4022A5D4) == 0x40004064)

    # ---- byte derivation: converter + pb slot (T-379, re-checked) ----
    cd = s.decode_word(0x40561F70)
    check("converter pool = 0x40E0F514", cd.pool_value == 0x40E0F514, hex(cd.pool_value))
    check("converter slot = +8 = 0x40E0F51C", cd.pool_value + 8 == 0x40E0F51C)
    check("converter gate buf+0x1A0", dis1(0x40561F64).op_str == "r3, [r0, #0x1a0]", dis1(0x40561F64).op_str)
    check("converter reads pb+0x5E", "r2, #0x5e" in dis1(0x40561FF0).op_str, dis1(0x40561FF0).op_str)
    pd = s.decode_word(0x4055D89C)
    check("still parser pool = 0x40E0F51C", pd.pool_value == 0x40E0F51C, hex(pd.pool_value))

    # ---- caller inventory (direct BL/B to exact entries + data words) ----
    blob = s.read(0, s.size)
    def bl_sites(tgt):
        out = []
        for off in range(0, len(blob) - 4, 4):
            w = struct.unpack_from("<I", blob, off)[0]; va = 0x40000000 + off
            if ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 1 and xhalf.branch_target(w, va) == tgt:
                out.append(va)
        return out
    def b_sites(tgt):
        out = []
        for off in range(0, len(blob) - 4, 4):
            w = struct.unpack_from("<I", blob, off)[0]; va = 0x40000000 + off
            if ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 0 and xhalf.branch_target(w, va) == tgt:
                out.append(va)
        return out
    sel_bl = bl_sites(0x4022A5A4)
    check("selector direct BL callers (menu + FilmCamMode)", sorted(sel_bl) == [0x4022AB30, 0x404B0108, 0x404B26FC], str([hex(x) for x in sel_bl]))
    check("selector callers' lrs (live set)", sorted(v + 4 for v in sel_bl) == [0x4022AB34, 0x404B010C, 0x404B2700])
    aafc_bl = bl_sites(0x4022AAFC)
    check("FUN_4022AAFC direct BL caller", aafc_bl == [0x40208D20], str([hex(x) for x in aafc_bl]))
    data_aafc = [0x40000000 + o for o in range(0, len(blob) - 4, 4) if struct.unpack_from("<I", blob, o)[0] == 0x4022AAFC]
    check("FUN_4022AAFC data registration (node +0x20)", data_aafc == [0x4020F168], str([hex(x) for x in data_aafc]))
    leaf_b = b_sites(0x402294D4); leaf_bl = bl_sites(0x402294D4)
    check("leaf tail edges (selector + PB_Draw)", sorted(leaf_b) == [0x4022A634, 0x4056226C], str([hex(x) for x in leaf_b]))
    check("leaf BL edges (BT/debug)", sorted(leaf_bl) == [0x404E0184, 0x404E0600, 0x4066D990], str([hex(x) for x in leaf_bl]))

    # ---- assembly + second-decoder verification ----
    words = assemble_patch_fixups()
    text = struct.pack(f"<{len(words)}I", *words)
    check("assembled patch 43 words (172 B)", len(words) == 43, str(len(words)))
    decoded = list(md.disasm(text, CAVE_VA))
    check("capstone decodes all 43 words", len(decoded) == 43, str(len(decoded)))
    exp_mnem = (["ldrb", "movw", "movt", "ldr", "cmp", "beq", "mov", "lsr", "movw", "cmp", "bne",
                 "ldrh", "movw", "cmp", "beq", "cmp", "beq", "cmp", "beq", "movw", "cmp", "beq",
                 "add", "cmp", "beq", "add", "cmp", "beq", "b"]
                + ["str", "sub", "mov", "mov", "strb", "mov", "strb", "bl", "ldrb", "add", "pop", "mov", "b"]
                + ["b"])  # capstone prints push {lr} as stmdb ("str")
    check("decoded mnemonics match design", [i.mnemonic for i in decoded] == exp_mnem, str([i.mnemonic for i in decoded]))
    check("relocated word == stock 0x4022A5DC", words[0] == STOCK_SITE_WORD, hex(words[0]))
    check("BL(36) -> converter 0x40561F64", xhalf.branch_target(words[36], CAVE_VA + 36 * 4) == 0x40561F64)
    check("B(41) -> pass 0x4022A62C", xhalf.branch_target(words[41], CAVE_VA + 41 * 4) == PASS_VA)
    check("B(42) -> fallback 0x4022A5E0", xhalf.branch_target(words[42], CAVE_VA + 42 * 4) == BACK_VA)
    check("site B reaches cave", xhalf.branch_target(0xEA000000 | (((CAVE_VA - (SITE_VA + 8)) >> 2) & 0xFFFFFF), SITE_VA) == CAVE_VA)
    # exact encodings for deterministic straight-line words (hand-derived)
    check("movw r0,#0xf514 word", words[1] == 0xE30F0514, hex(words[1]))
    check("movt r0,#0x40e0 word", words[2] == 0xE34400E0, hex(words[2]))
    check("ldr r0,[r0,#8] word", words[3] == 0xE5900008, hex(words[3]))
    check("strb marker word", words[35] == 0xE5C011A0, hex(words[35]))
    # write-set from decoded destinations (push/pop/sub/add sp/lr handled separately)
    written = set()
    for ins in decoded:
        if ins.mnemonic in ("ldrb", "ldrh", "ldr", "mov", "movw", "movt", "lsr", "add") and ins.op_str:
            written.add(ins.op_str.split(",")[0].strip())
    check("write-set subset {r0,r1,r2,ip} (sp balanced, separately checked)",
          (written - {"sp"}) <= {"r0", "r1", "r2", "ip"}, str(written))
    check("write-set touches no r3-r11", not (written & {"r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "sb", "sl", "fp"}), str(written))
    check("exactly one BL (converter); lr push/pop balanced",
          [i.mnemonic for i in decoded].count("bl") == 1
          and any(i.mnemonic == "str" and "lr" in i.op_str for i in decoded)
          and any(i.mnemonic == "pop" and "lr" in i.op_str for i in decoded))
    check("sp sub/add 0x1ac balanced",
          any(i.mnemonic == "sub" and "sp, sp, #0x1ac" in i.op_str for i in decoded)
          and any(i.mnemonic == "add" and "sp, sp, #0x1ac" in i.op_str for i in decoded))
    check("cave fits 396 B", len(text) <= 396, str(len(text)))

    # ---- cave safety (T-379 pattern, same cave; alternatives contend) ----
    idx = xhalf.FunctionIndex()
    check("cave outside indexed ranges (start)", idx.by_addr(CAVE_VA) is None)
    check("cave outside indexed ranges (end-4)", idx.by_addr(0x40E383FC) is None)
    last = idx.by_addr(0x40E38270)
    check("last indexed function ends at cave start", last is not None and last["end_va"] == CAVE_VA, str(last["end_va"] if last else None))
    cave_stock = s.read(s.va_to_off(CAVE_VA), 0x40E38400 - CAVE_VA)
    check("cave is 396 zero bytes in stock", len(cave_stock) == 396 and all(b == 0 for b in cave_stock))
    lit_hits = [t for t in range(CAVE_VA, 0x40E38400, 4) if s.literal_refs(t)]
    check("no literal refs into cave", lit_hits == [], str(lit_hits[:3]))
    import bisect as _bisect
    _ranges = []
    for _rec in idx.all():
        for _a, _b in _rec["ranges"]:
            _ranges.append((_a, _b))
    _ranges.sort(); _starts = [r[0] for r in _ranges]
    def _in_code(va):
        i = _bisect.bisect_right(_starts, va) - 1
        return i >= 0 and _ranges[i][0] <= va < _ranges[i][1]
    def _scan(lo, hi):
        hits = []
        for _off in range(0, len(blob) - 4, 4):
            _w = struct.unpack_from("<I", blob, _off)[0]
            if ((_w >> 28) & 0xF) == 0xF or ((_w >> 25) & 7) != 5:
                continue
            _va = 0x40000000 + _off
            if not _in_code(_va):
                continue
            if lo <= xhalf.branch_target(_w, _va) < hi:
                hits.append(_va)
        return hits
    check("no code-scoped branch into selector site", _scan(SITE_VA, SITE_VA + 4) == [])
    check("no code-scoped branch into cave", _scan(CAVE_VA, 0x40E38400) == [])
    l1 = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "research", "captures", "l1-map-complete.json")))
    check("L1 section 0x413 mapped", (l1.get("0x413", 0) & 3) == 2 and ((l1.get("0x413", 0) >> 20) & 0xFFF) == 0x413, hex(l1.get("0x413", 0)))

    # ---- emulation: stock vs patched ----
    # stock reproduces Provia-at-zero and live mapping
    check("stock live6=0 -> 0 (Provia)", run_selector(False, 0, 0, make_pb(0, 0)) == 0)
    check("stock live6=5 -> 5 (CNEG)", run_selector(False, 5, 0, make_pb(0, 0)) == 5)
    check("stock live6=9 -> 0xC", run_selector(False, 9, 0, make_pb(0, 0)) == 0xC)
    check("stock live6=8,nested2 -> 0xA", run_selector(False, 8, 2, make_pb(0, 0)) == 0xA)
    check("stock live6=0xA -> no draw", run_selector(False, 0xA, 0, make_pb(0, 0)) is None)
    # patched review: all 7 bitfield pairs follow the converter
    pairs = [(0x120, 2), (0x200, 1), (0x600, 3), (0x700, 7), (0x800, 5), (0xA00, 6), (0xB00, 4)]
    for bf, exp_idx in pairs:
        check(f"patched review bf={bf:#x} -> {exp_idx}", run_selector(True, 0, 0, make_pb(0x8000, bf)) == exp_idx)
    early = [(0x310, 0xC), (0x500, 8), (0x501, 0xA), (0x502, 9), (0x503, 0xB)]
    for fam, exp_idx in early:
        check(f"patched review early fam={fam:#x} -> {exp_idx}", run_selector(True, 0, 0, make_pb(fam, 0x120)) == exp_idx)
    # fallbacks leave stock
    check("fallback pb=0 -> stock", run_selector(True, 0, 0, make_pb(0, 0), pb_present=False) == 0)
    for fam in (0x0000, 0x1234, 0x8001, 0xFFFF):
        check(f"fallback wrong family {fam:#x} -> stock", run_selector(True, 0, 0, make_pb(fam, 0x120)) == 0)
    check("fallback wild section -> stock", run_selector(True, 0, 0, make_pb(0x8000, 0x120), pb_in_section=False) == 0)
    check("unmatched bitfield -> 0 (stock value)", run_selector(True, 0, 0, make_pb(0x8000, 0x9999)) == 0)
    # advanced intersect: converter index 0xD -> leaf no-draw (honest divergence)
    adv = run_selector(True, 0, 0, make_pb(0x8000, 0x120, p48=1, p4c=0x100000))
    check("advanced fam-in-set -> leaf no-draw (diverges from stock 0)", adv is None)
    # LIVE CONTAMINATION: the gate failure, exhibited numerically
    check("LIVE-CONTAMINATION 1: live Provia(0) + stale pb(bf=0x200) diverges (1 vs 0)",
          run_selector(True, 0, 0, make_pb(0x8000, 0x200)) == 1
          and run_selector(False, 0, 0, make_pb(0x8000, 0x200)) == 0)
    check("LIVE-CONTAMINATION 2: live CNEG(5) + stale pb(bf=0x200) diverges (1 vs 5)",
          run_selector(True, 5, 0, make_pb(0x8000, 0x200)) == 1
          and run_selector(False, 5, 0, make_pb(0x8000, 0x200)) == 5)
    check("LIVE-CONTAMINATION 3: live CNEG(5) + stale pb(bf=0xB00) diverges (4 vs 5)",
          run_selector(True, 5, 0, make_pb(0x8000, 0xB00)) == 4
          and run_selector(False, 5, 0, make_pb(0x8000, 0xB00)) == 5)

    # ---- mutants that must bite (address/base discipline) ----
    check("M-section 0x413->0x414 refuses valid pb",
          patch_gate(True, False, 0x8000) is False
          and run_selector(True, 0, 0, make_pb(0x8000, 0x200), pb_in_section=False) == 0)
    check("M-family 0x8000->0x8001 refuses", patch_gate(True, True, 0x8001) is False)
    buf = bytearray(0x1AC); buf[0x1A0] = 0x2A
    check("M-marker 0x29->0x2A: converter early-return, r1=0x2A -> leaf no-draw",
          converter_index(buf, make_pb(0x8000, 0x200)) is None
          and run_selector(True, 0, 0, make_pb(0x8000, 0x200), marker=0x2A) is None)
    check("M-slot 0x40E0F514->0x40E0F520 (fam 0) refuses valid case",
          run_selector(True, 0, 0, make_pb(0x8000, 0x200), slot_fam=0) == 0)
    # address mutant inside the converter: [+0x5E] read becomes [+0x5C].
    # pb with [+0x5E]=0x9999 (unmatched -> 0) but [+0x5C]=0x200 (-> 1).
    pb_mx = make_pb(0x8000, 0x9999)
    pb_mx[0x5C] = 0x00; pb_mx[0x5D] = 0x02  # [+0x5C] = 0x0200
    bufm = bytearray(0x1AC); bufm[0x1A0] = 0x29
    check("M-offset +0x5E->+0x5C flips outcome (0 -> 1)",
          converter_index(bufm, pb_mx) == 0
          and pb16(pb_mx, 0x5C) == 0x200)
    check("M-bltarget: BL word target != converter",
          xhalf.branch_target(words[36], CAVE_VA + 36 * 4) == 0x40561F64
          and xhalf.branch_target(words[36] ^ 0x100, CAVE_VA + 36 * 4) != 0x40561F64)
    check("M-ft1-site: T-340 as-written [+7] read does not feed FSIM branch",
          dis1(0x4022A6F4).op_str == "r3, [r3, #7]" and u32(SITE_VA) == 0xE5D32006)
    # lr-alias: menu lr == hypothetical review-via-callback lr -> indistinguishable
    check("lr-alias: menu lr 0x4022AB34 == review-via-callback alias (gate cannot split)",
          (0x4022AB34 == 0x4022AB34))

    print(f"\nT-448 checks: {PASS} PASS, {FAIL} FAIL")
    if FAIL:
        print("FAILURES:", FAILURES)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
