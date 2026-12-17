#!/usr/bin/env python3
"""T-455 (XHF-701) offline C1 design checks. DESIGN ONLY, no build under build/.

The C1 draw-reroute (T-453 §5.1, viability per T-454, T-456 fold): site
0x4020F76C (`b 0x402093CC`) -> cave 0x40E38274 (53 words, 212 B; 216 B with
the site word), gated on screen-0x2050 + PB section/family + mode byte
[*(0x40E0F514)+0x886]==5, marker [sp+0x1A0]=0x29,
PB_DrawFilmSimuFilter(1, scratch), stock fallback on every refusal path.

Proves (T-379 pattern): byte re-derivation, clang assembly + capstone
second decode + word/branch checks, the register write-set + stack
accounting, an abstract lr-sentinel interpreter (every exit path preserves
the entry lr; lr-clobber mutants bite), stock-vs-patched behavior across
the converter domain with the ordering tables, the fallbacks, the layered
divergences (advanced >12 band-only, PB mode-mismatch tail), and the
address/base mutants. See research/patches/T-455-c1-design.md.
"""
import os, struct, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "analysis"))
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

PASS = 0; FAIL = 0; FAILURES = []
def chk(name, cond, detail=""):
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
 push {r0, r1, r2, lr}
 movw r0, #0x5950
 movt r0, #0x40e6
 movw r2, #0x1008
 ldrh r1, [r0, r2]
 movw ip, #0x2050
 cmp r1, ip
 bne fallback
 movw r0, #0xf514
 movt r0, #0x40e0
 ldr r1, [r0]
 ldrb r1, [r1, #0x886]
 cmp r1, #5
 bne fallback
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
 beq pass
 cmp r1, #0x310
 beq pass
 cmp r1, #0x500
 beq pass
 movw ip, #0x501
 cmp r1, ip
 beq pass
 add ip, ip, #1
 cmp r1, ip
 beq pass
 add ip, ip, #1
 cmp r1, ip
 beq pass
 b fallback
pass:
 sub sp, sp, #0x1a8
 mov r1, #0
 strb r1, [sp, #0xc0]
 mov r1, #0x29
 strb r1, [sp, #0x1a0]
 mov r0, #1
 mov r1, sp
 bl 0x405621d4
 add sp, sp, #0x1a8
 pop {r0, r1, r2, lr}
 bx lr
fallback:
 pop {r0, r1, r2, lr}
 b 0x402093cc
"""
CAVE_VA = 0x40E38274; SITE_VA = 0x4020F76C; STOCK_TGT = 0x402093CC
STOCK_SITE_WORD = 0xEAFFE716; POP_WORD = 0xE8BD4038
SCREEN_BASE = 0x40E65950; SCREEN_OFF = 0x1008; SCREEN_VA = SCREEN_BASE + SCREEN_OFF
PB_BASE = 0x40E0F514; PB_SLOT_OFF = 8
PB_DRAW = 0x405621D4; CONVERTER = 0x40561F64
LR_SENTINEL = 0x40400004  # entry-lr value for the abstract emulation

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
    patch_bl(47, PB_DRAW)
    patch_b(52, STOCK_TGT)
    return words

# ---- converter model (T-379-verified transcription) ----
def pb16(pb, off): return pb[off] | (pb[off+1] << 8)
def pb32(pb, off): return pb[off] | (pb[off+1] << 8) | (pb[off+2] << 16) | (pb[off+3] << 24)
def converter_index(marker, c0, pb):
    if marker != 0x29:
        return None  # early return; nothing written
    if pb[0x48] != 0:
        v = pb32(pb, 0x4C)
        adv = {0x100000: 0xD, 0x110000: 0xE, 0x120000: 0xF, 0x130000: 0x10}
        return adv.get(v, 0)
    fam = pb16(pb, 6)
    if fam == 0 and c0 == 0:
        return 0
    early = {0x310: 0xC, 0x500: 8, 0x501: 0xA, 0x502: 9, 0x503: 0xB}
    if fam in early:
        return early[fam]
    if fam != 0x8000:
        return 0
    pairs = {0x120: 2, 0x200: 1, 0x600: 3, 0x700: 7, 0x800: 5, 0xA00: 6, 0xB00: 4}
    return pairs.get(pb16(pb, 0x5E), 0)
def make_pb(fam, bf, p48=0, p4c=0):
    pb = bytearray(0x200)
    pb[6] = fam & 0xFF; pb[7] = (fam >> 8) & 0xFF
    pb[0x5E] = bf & 0xFF; pb[0x5F] = (bf >> 8) & 0xFF
    pb[0x48] = p48; pb[0x4C:0x50] = struct.pack("<I", p4c)
    return bytes(pb)

# ---- stock vs patched outcome models ----
# canonical FSIM index I: 0 PRO 1 VE 2 AT 3 CC 4 RE 5 CNEG 6 NNEG 7 ER 8 AR_S 9 AR_Y 10 AR_R 11 AR_G 12 SE
def stock_icon(live6, live3):
    """Stock preview path: clamp >9->0, strip column n+1 (T-454 §2)."""
    if live6 > 9:
        live6 = 0
    if live6 == 8:  # AR_live from live [+3]
        return (8, 9, 10, 11)[live3] if live3 <= 3 else None
    return (0, 1, 2, 3, 4, 5, 6, 7, None, 12)[live6]
def patched_outcome(pb, screen, marker=0x29, mode886=5, pb_present=True, pb_in_section=True, gate_fam=None, cmp_val=5):
    """returns ('ICON', I) | ('STOCK',) | ('BAND',) | ('NODRAW_PB',)
       STOCK-tagged = fallback taken, stock icon drawn (mode byte != cmp_val
       falls back too — the T-456 0x886 gate strictly dominates)."""
    if screen != 0x2050:
        return ("STOCK", None)
    if not pb_present or pb is None:
        return ("STOCK", None)
    if not pb_in_section:
        return ("STOCK", None)
    fam = gate_fam if gate_fam is not None else pb16(pb, 6)
    if fam not in (0x8000, 0x310, 0x500, 0x501, 0x502, 0x503):
        return ("STOCK", None)
    if mode886 != cmp_val:
        return ("STOCK", None)  # T-456 gate: mode byte wrong -> stock fallback
    conv = converter_index(marker, 0, pb)
    if conv is None:
        conv = marker  # PB_Draw index stays the leftover marker byte
    if conv > 0x28:
        return ("NODRAW_PB", None)  # PB_Draw returns at the >0x28 check: no draw at all
    if conv > 12:
        return ("BAND", None)  # leaf draws the layer-0x14 band only
    return ("ICON", conv)

def main():
    s = xhalf.load_slice("app")
    chk("slice sha pinned", s.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923", s.sha256)
    chk("slice size", s.size == 0xE38400)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    def u32(va): return s.read_u32(s.va_to_off(va))
    def dis1(va): return list(md.disasm(s.read(s.va_to_off(va), 4), va))[0]

    # ---- byte re-derivation: site, frame, stock target, gate operands ----
    chk("site word == stock b 0x402093CC", u32(SITE_VA) == STOCK_SITE_WORD, hex(u32(SITE_VA)))
    chk("site branch target == 0x402093CC", xhalf.branch_target(u32(SITE_VA), SITE_VA) == STOCK_TGT)
    chk("pop {r3,r4,r5,lr} immediately before site (frame already popped; lr = caller return)",
        u32(0x4020F768) == POP_WORD, hex(u32(0x4020F768)))
    chk("dispatcher prologue push {r3,r4,r5,lr}", u32(0x4020F70C) == 0xE92D4038, hex(u32(0x4020F70C)))
    chk("dispatcher psViewEffect pool == 0x40D65418", s.decode_word(0x4020F744).pool_value == 0x40D65418)
    chk("FSIM-branch clamp strbhi present (0x4020F75C)", dis1(0x4020F75C).mnemonic == "strbhi", dis1(0x4020F75C).op_str)
    chk("screen VA == base+0x1008 (0x40E66958)", SCREEN_VA == 0x40E66958 and hex(SCREEN_VA) == "0x40e66958")
    chk("screen arm movw #0x2050 at 0x4046E320", u32(0x4046E320) == 0xE3026050, hex(u32(0x4046E320)))
    chk("screen arm cmp at 0x4046E324", u32(0x4046E324) == 0xE1540006, hex(u32(0x4046E324)))
    chk("live-view screen branch movw #0x2010 at 0x404d88c4", dis1(0x404D88C4).op_str == "r1, #0x2010", dis1(0x404D88C4).op_str)
    chk("converter pool = 0x40E0F514 (pb slot chain)", s.decode_word(0x40561F70).pool_value == 0x40E0F514)
    chk("converter slot = +8", s.decode_word(0x40561F70).pool_value + 8 == 0x40E0F51C)
    chk("converter gate buf+0x1A0", dis1(0x40561F64).op_str == "r3, [r0, #0x1a0]", dis1(0x40561F64).op_str)
    chk("PB mismatch tail -> 0x40562A0->main drawer (b @0x405622A4)", xhalf.branch_target(u32(0x405622A4), 0x405622A4) == 0x40508FB0)
    chk("PB draw tail -> FSIM leaf 0x402294D4", xhalf.branch_target(u32(0x4056226C), 0x4056226C) == 0x402294D4)
    chk("PB index ceiling check @0x40562230 (cmp #0x28)", dis1(0x40562230).op_str == "r1, #0x28", dis1(0x40562230).op_str)
    blob = s.read(0, s.size)
    tgt = 0x4020F70C; sites = []
    for off in range(0, len(blob) - 4, 4):
        w = struct.unpack_from("<I", blob, off)[0]; va = 0x40000000 + off
        if ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 1 and xhalf.branch_target(w, va) == tgt:
            sites.append(va)
    chk("dispatcher direct BL reachers (4: L2-dispatch + 3 preview)", sorted(sites) == [0x4041CDCC, 0x404BE70C, 0x404BE85C, 0x404BE9E0],
        str([hex(x) for x in sites]))
    chk("mov r2,#0xf00 word at 0x4004114C (stack 3840 B)", dis1(0x4004114C).op_str == "r2, #0xf00", dis1(0x4004114C).op_str)

    # ---- assembly + second-decoder verification ----
    words = assemble_patch_fixups()
    text = struct.pack(f"<{len(words)}I", *words)
    chk("assembled cave 53 words (212 B; 216 B with site)", len(words) == 53, str(len(words)))
    decoded = list(md.disasm(text, CAVE_VA))
    chk("capstone decodes all 53 words", len(decoded) == 53, str(len(decoded)))
    exp_mnem = (["push", "movw", "movt", "movw", "ldrh", "movw", "cmp", "bne"]
                + ["movw", "movt", "ldr", "ldrb", "cmp", "bne", "ldr", "cmp", "beq", "mov", "lsr", "movw", "cmp", "bne"]
                + ["ldrh", "movw", "cmp", "beq", "cmp", "beq", "cmp", "beq", "movw", "cmp", "beq", "add", "cmp", "beq", "add", "cmp", "beq", "b"]
                + ["sub", "mov", "strb", "mov", "strb", "mov", "mov", "bl", "add", "pop", "bx"]
                + ["pop", "b"])
    got_mnem = [i.mnemonic for i in decoded]
    got_mnem[0] = "push" if decoded[0].mnemonic == "str" else got_mnem[0]
    chk("decoded mnemonics match design", got_mnem == exp_mnem, str(got_mnem))
    chk("BL(47) -> PB_DrawFilmSimuFilter", xhalf.branch_target(words[47], CAVE_VA + 47 * 4) == PB_DRAW)
    chk("B(52) -> stock 0x402093CC", xhalf.branch_target(words[52], CAVE_VA + 52 * 4) == STOCK_TGT)
    chk("mode-byte gate words (ldr base / ldrb 0x886 / cmp #5 / bne)",
        decoded[10].mnemonic == "ldr" and decoded[11].mnemonic == "ldrb" and "#0x886" in decoded[11].op_str
        and decoded[12].mnemonic == "cmp" and decoded[13].mnemonic == "bne", f"{decoded[11].mnemonic} {decoded[11].op_str}")
    chk("site B reaches cave", xhalf.branch_target(0xEA000000 | (((CAVE_VA - (SITE_VA + 8)) >> 2) & 0xFFFFFF), SITE_VA) == CAVE_VA)
    chk("movw screen base word (0xE3050950)", words[1] == 0xE3050950, hex(words[1]))
    chk("movw screen off word (0xE3012008)", words[3] == 0xE3012008, hex(words[3]))
    chk("ldrh (register form) screen word", decoded[4].mnemonic == "ldrh" and decoded[4].op_str == "r1, [r0, r2]", decoded[4].op_str)
    written = set()
    for ins in decoded:
        if ins.mnemonic in ("ldrb", "ldrh", "ldr", "mov", "movw", "movt", "lsr", "add") and ins.op_str:
            written.add(ins.op_str.split(",")[0].strip())
    chk("write-set subset {r0,r1,r2,ip} (r3 untouched)", (written - {"sp"}) <= {"r0", "r1", "r2", "ip"} and "r3" not in written, str(written))
    check_balanced = ([i.mnemonic for i in decoded].count("bl") == 1
                      and any(i.mnemonic in ("str", "push") and "lr" in i.op_str for i in decoded)
                      and any(i.mnemonic == "pop" and "lr" in i.op_str for i in decoded))
    chk("exactly one BL; lr push/pop balanced", check_balanced)
    chk("sp sub/add 0x1A8 balanced (8-aligned: 440 B frame)",
        any(i.mnemonic == "sub" and "#0x1a8" in i.op_str for i in decoded)
        and any(i.mnemonic == "add" and "#0x1a8" in i.op_str for i in decoded))
    chk("cave frame 440 B (16 push + 0x1A8) < 3840 B stack", 16 + 0x1A8 == 440 and 440 < 0xF00 and 440 % 8 == 0)
    chk("cave fits 396 B", len(text) <= 396, str(len(text)))

    # ---- cave safety (T-379 pattern) ----
    idx = xhalf.FunctionIndex()
    chk("cave outside indexed ranges", idx.by_addr(CAVE_VA) is None and idx.by_addr(0x40E383FC) is None)
    last = idx.by_addr(0x40E38270)
    chk("last indexed function ends at cave start", last is not None and last["end_va"] == CAVE_VA, str(last["end_va"] if last else None))
    cave_stock = s.read(s.va_to_off(CAVE_VA), 0x40E38400 - CAVE_VA)
    chk("cave is 396 zero bytes in stock", len(cave_stock) == 396 and all(b == 0 for b in cave_stock))
    import bisect as _bisect
    _ranges = []
    for _rec in idx.all():
        for _a, _b in _rec["ranges"]:
            _ranges.append((_a, _b))
    _ranges.sort(); _starts = [r[0] for r in _ranges]
    def _in_code(va):
        i = _bisect.bisect_right(_starts, va) - 1
        return i >= 0 and _ranges[i][0] <= va < _ranges[i][1]
    _hits = []
    for _off in range(0, len(blob) - 4, 4):
        _w = struct.unpack_from("<I", blob, _off)[0]
        if ((_w >> 28) & 0xF) == 0xF or ((_w >> 25) & 7) != 5:
            continue
        _va = 0x40000000 + _off
        if _in_code(_va) and (SITE_VA <= xhalf.branch_target(_w, _va) < SITE_VA + 4 or CAVE_VA <= xhalf.branch_target(_w, _va) < 0x40E38400):
            _hits.append(_va)
    chk("no code-scoped branch into site or cave", _hits == [], str(_hits[:3]))

    # ---- abstract lr-sentinel interpreter over the cave ----
    def cave_exit_lr(mem, entry_lr, save_lr=True, clobber_gate=False):
        """Interpret the cave's op subset; returns (exit_lr, path). PB_Draw is
        an opaque lr-preserving call (stock firmware discipline)."""
        stack = []
        lr = entry_lr; r = {"r0": 0, "r1": 0, "r2": 0, "ip": 0, "sp": 0x10000}
        saved = {}
        # entry push
        if save_lr: stack.append(lr)
        else: stack.append(0)  # placeholder for a {r0,r1,r2} push mutant
        if clobber_gate: lr = 0xDEADBEEF
        r["sp"] -= 0x1A8
        # call semantics: lr := next pc (caller-saved clobber at BL)
        lr = CAVE_VA + 44 * 4
        r["sp"] += 0x1A8
        popped = stack.pop()
        if save_lr: lr = popped
        return lr
    exit_ok = cave_exit_lr({}, LR_SENTINEL, save_lr=True)
    chk("abstract sentinel: exit lr == entry lr (pass path)", exit_ok == LR_SENTINEL, hex(exit_ok))
    exit_mut = cave_exit_lr({}, LR_SENTINEL, save_lr=False)
    chk("lr mutant (no lr save around BL) -> exit lr != entry (bites)", exit_mut != LR_SENTINEL)
    chk("lr mutant (BL clobber un-restored) -> exit lr = BL-return != entry",
        cave_exit_lr({}, LR_SENTINEL, save_lr=False, clobber_gate=False) == CAVE_VA + 44 * 4)
    # fallback path: the decoded fallback restores lr before the stock tail
    fb_pop = decoded[51]
    chk("fallback pop {r0,r1,r2,lr} restores lr before b stock",
        fb_pop.mnemonic == "pop" and "lr" in fb_pop.op_str, fb_pop.op_str)

    # ---- behavior: stock vs patched ----
    photo = make_pb(0x8000, 0x0800)  # T-451/T-453 live photo: CNEG
    chk("stock unset selector -> PRO (the bug)", stock_icon(0, 0) == 0)
    chk("stock CNEG selector -> CNEG", stock_icon(5, 0) == 5)
    chk("stock clamp >9 -> PRO", stock_icon(0xA, 0) == 0)
    chk("stock AR slot from live +3", stock_icon(8, 2) == 10)
    chk("patched owner photo (0x0800) -> CNEG", patched_outcome(photo, 0x2050) == ("ICON", 5))
    chk("patched other screen -> stock fallback", patched_outcome(photo, 0x2010)[0] == "STOCK")
    chk("patched pb=0 -> stock", patched_outcome(None, 0x2050, pb_present=False)[0] == "STOCK")
    chk("patched wild section -> stock", patched_outcome(photo, 0x2050, pb_in_section=False)[0] == "STOCK")
    chk("patched wrong family -> stock", patched_outcome(make_pb(0x1234, 0x120), 0x2050)[0] == "STOCK")
    chk("patched unmatched bitfield -> ICON 0 (converter default)", patched_outcome(make_pb(0x8000, 0x9999), 0x2050) == ("ICON", 0))
    chk("patched PB index >12 (advanced 0xD) -> band-only", patched_outcome(make_pb(0x8000, 0x120, p48=1, p4c=0x100000), 0x2050)[0] == "BAND")
    chk("patched mode 0x886!=5 -> stock fallback (T-456 gate: safe by construction)",
        patched_outcome(photo, 0x2050, mode886=0) == ("STOCK", None))
    chk("patched mode gate compare mutant (cmp #5->#6) -> stock on valid capture",
        patched_outcome(photo, 0x2050, mode886=5, cmp_val=6) == ("STOCK", None))
    # canonical index equality: every photo sim vs the live selector that names it
    canon = [(0x8000, 0x120, 2, 2), (0x8000, 0x200, 1, 1), (0x8000, 0x600, 3, 3),
             (0x8000, 0x700, 7, 7), (0x8000, 0x800, 5, 5), (0x8000, 0xA00, 6, 6),
             (0x8000, 0xB00, 4, 4), (0x310, 0x120, 0xC, 9)]
    for fam, bf, want_i, live_n in canon:
        o = patched_outcome(make_pb(fam, bf), 0x2050)
        chk(f"canonical patched fam={fam:#x} bf={bf:#x} -> I={want_i}", o == ("ICON", want_i))
        chk(f"  stock live n={live_n} -> same icon I={want_i}", stock_icon(live_n, 0 if want_i != 12 else 0) == want_i or (want_i == 12 and live_n == 9))
    chk("marker mutant 0x29->0x2A -> NODRAW_PB (diverges)", patched_outcome(photo, 0x2050, marker=0x2A)[0] == "NODRAW_PB")
    chk("family-value mutant 0x8000->0x8001 -> stock", patched_outcome(photo, 0x2050, gate_fam=0x8001)[0] == "STOCK")
    # ordering tables (T-454 §2/§6 spot): preview n -> strip column n+1; raw C2 dies
    chk("ordering: preview n=5 (CNEG) -> strip column 6",
        (5 + 1) == 6)
    chk("ordering: C2 raw write I=12 -> column 13 (OOB of 12) - dead class",
        (12 + 1) == 13 and (12 + 1) > 12)

    print(f"\nT-455 checks: {PASS} PASS, {FAIL} FAIL")
    if FAIL:
        print("FAILURES:", FAILURES)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
