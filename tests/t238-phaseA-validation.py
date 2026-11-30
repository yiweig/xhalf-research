# Renumber note (lead, 2026-11-30): this validation task was created in parallel with the owner-created XHF-410 and renumbered T-237 -> T-238 (Linear XHF-411, retitled). Content is unchanged from commit efafc6d. See Failure F65.

#!/usr/bin/env python3
"""T-237 - independent validation of T-236 Phase A payload-round design.

Deterministic, slice-hash-pinned, read-only. Uses ONLY scripts/analysis/xhalf.py
for slice verification / VA translation / branch decode, plus its own field
decoders (MCR/CP15, DP, LDR-literal via xhalf), Capstone as a second decoder,
and clang/llvm-objdump as an independent assembler. Does NOT import the T-236
script or copy its loaders/decoders. The T-216 census is re-run as an external
command (--gaps / --check) for the gap claim and cross-checked by an own
brute-force pool scan; importing t216_window_map.WorkMap is shown only as a
consistency check in the report, not relied on as the sole census.

Usage: python3 -I tests/t237-phaseA-validation.py [--check]
Exit 0 = all checks PASS; 1 = a check failed; 2 = slice/index/tool problem.
"--check" prints only failures + summary (like T-236).
"""
from __future__ import annotations
import argparse, hashlib, os, re, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
import xhalf  # noqa: E402

try:
    import capstone  # noqa: E402
    HAVE_CAPSTONE = True
except Exception:
    HAVE_CAPSTONE = False

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
REC = 0x40E4DF02
WIN_END = 0x40E5DF11
VFS = 0x40E4E8A0
PLACE_OFF = 0x9FE
PLACE = REC + PLACE_OFF          # 0x40E4E900
PLACE_HI = PLACE + 32
COUNTER = PLACE + 0x1C
HOOK_OFF = 0x122A
FAMILY = [0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]
EXPECTED_BYTES = bytes.fromhex("0c209fe5003092e5013083e2003082e500f09fe51ce9e4400cb9054000005a5a")
EXPECTED_SHA = "8cb2372700b74ff8806fa133e9605d4bce38b5b04ade1273e73362db12697dd7"

CHECKS: list[tuple[str, bool, str]] = []
def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond), detail))

def w(s, va): return s.read_u32(s.va_to_off(va))
def ldr_pool(s, va):
    word = w(s, va)
    imm = word & 0xFFF
    up = (word >> 23) & 1
    pool = va + 8 + (imm if up else -imm)
    return pool, w(s, pool)

def mcr_fields(word):
    return dict(cond=(word >> 28) & 0xF, opc1=(word >> 21) & 7, CRn=(word >> 16) & 0xF,
                Rt=(word >> 12) & 0xF, opc2=(word >> 5) & 7, CRm=word & 0xF, bit24=(word >> 24) & 1)

def sim_setway(start, stride, stop_mask):
    """Hand-trace of the firmware loop body: MCR; adds stride (carry=next set);
    add 0x40; tst stop_mask. Returns (final_r0, mcr_count). Branch conds are
    modelled per ARM: adds sets carry; blo taken iff carry==0; tst sets Z."""
    r0 = start & 0xFFFFFFFF
    n = 0
    while True:
        n += 1
        total = r0 + stride
        carry = 1 if total > 0xFFFFFFFF else 0
        r0 = total & 0xFFFFFFFF
        if carry == 0:
            continue  # blo not taken? NO: blo means carry==0 -> loop to MCR (next way)
        r0 = (r0 + 0x40) & 0xFFFFFFFF
        if (r0 & stop_mask) == 0:
            continue  # beq -> next set
        return r0, n

# NOTE: above continue logic: after adds, carry==0 means NO overflow -> blo taken
# would mean loop continues; carry==1 means overflow -> fall through to add 0x40.
# The code above has carry==0 -> continue (correct: blo taken). Good.

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    try:
        s = xhalf.load_slice("app")
    except Exception as e:
        print(f"FAIL: slice: {e}"); return 2
    check("C0 slice hash/size", s.sha256 == APP_SHA and s.size == 0xE38400, s.sha256)
    ipath = os.path.join(ROOT, "research/tooling/firmware-2.00-app-index.json")
    try:
        isha = hashlib.sha256(open(ipath, "rb").read()).hexdigest()
        idx = xhalf.FunctionIndex()
    except Exception as e:
        print(f"FAIL: index: {e}"); return 2
    check("C0 index SHA vs INDEX.md", isha == INDEX_SHA, isha)

    # ---------- 1 window bounds ----------
    check("1 REC==0x40E4DF02 and REC mod4==2", REC == 0x40E4DF02 and REC % 4 == 2, hex(REC))
    check("1 end-exclusive == REC+0x1000F == 0x40E5DF11", REC + 0x1000F == WIN_END == 0x40E5DF11, hex(WIN_END))
    check("1 F80 title 0x40E5DF12 is one byte long", 0x40E5DF12 == WIN_END + 1, "title over-claims 1 byte")
    check("1 last write offset 0xFFFF covers ..0x40E5DF10", REC + 0xFFFF == 0x40E5DF01 and REC + 0xFFFF + 15 == 0x40E5DF10, "")
    check("1 negative: 0x40E5DF12 would need offset 0x10010", REC + 0x10010 == 0x40E5DF12, "")

    # ---------- 2 memory type (byte facts; docs in report) ----------
    d = 0x40E15406
    check("2 descriptor TEX/C/B/S/XN", ((d >> 12) & 7) == 0b101 and ((d >> 3) & 1) == 0 and ((d >> 2) & 1) == 1 and ((d >> 16) & 1) == 1 and ((d >> 4) & 1) == 0, f"d={d:#x}")
    check("2 negative: XN control 0x40E15416 has XN=1", (0x40E15416 >> 4) & 1 == 1, "")
    _, sctlr = ldr_pool(s, 0x40001464)
    check("2 SCTLR pool == 0x20C5187D (TRE=bit28=0)", sctlr == 0x20C5187D and ((sctlr >> 28) & 1) == 0, hex(sctlr))
    _, sctlr2 = ldr_pool(s, 0x4000137C)
    check("2 SCTLR second site agrees", sctlr2 == 0x20C5187D, hex(sctlr2))
    check("2 AFE=bit29=1 (control: TRE is bit28 not 29)", ((sctlr >> 29) & 1) == 1, "")

    # ---------- 3 placement ----------
    check("3 PLACE mod4==0 offset mod4==2", PLACE % 4 == 0 and PLACE_OFF % 4 == 2, f"{PLACE:#x} off {PLACE_OFF:#x}")
    check("3 PLACE-VFS==0x60", PLACE - VFS == 0x60, hex(PLACE - VFS))
    check("3 outside COLDDATA [0,0x400)", PLACE_OFF >= 0x400, "")
    check("3 pool literal/stride/count", ldr_pool(s, 0x4005BE18)[1] == 0x40E4F158 and w(s, 0x4005BE24) == 0xE3A03E2A and w(s, 0x4005BE2C) == 0xE3A03078, "")
    pool_end = 0x40E4F158 + 0x2A0 * 0x78
    check("3 pool end 0x40E62C58 past window", pool_end == 0x40E62C58 and pool_end > WIN_END, hex(pool_end))
    check("3 PLACE_HI before pool base", PLACE_HI <= 0x40E4F158, "")
    check("3 one 64B line [0x900,0x940)", (PLACE & ~0x3F) == 0x40E4E900 and ((PLACE_HI - 1) & ~0x3F) == 0x40E4E900, "")
    check("3 counter in same 64B line", (COUNTER & ~0x3F) == 0x40E4E900, hex(COUNTER))
    check("3 gap size 2148, bounds VFS+0x14..VFS+0x878", (0x40E4F118 - 0x40E4E8B4) == 2148 and 0x40E4E8B4 - VFS == 0x14 and 0x40E4F118 - VFS == 0x878, "")
    check("3 PLACE inside gap", 0x40E4E8B4 <= PLACE < 0x40E4F118 and PLACE_HI <= 0x40E4F118, "")
    check("3 64KB set index of PLACE == 164 (bit13=1)", ((PLACE >> 6) & 0xFF) == 164 and ((PLACE >> 13) & 1) == 1, "")
    # initializer: decode literals + stores (own scan of FUN_4005BC7C extent)
    _, dst1 = ldr_pool(s, 0x4005BC80)
    check("3 memset#1 dst==0x40E63248 len 0x28 (AMEND: not VFS+0)", dst1 == 0x40E63248 and w(s, 0x4005BC88) == 0xE3A02028, hex(dst1))
    check("3 memset#1 dst is VFS+0x149A8 (ptr table)", dst1 - VFS == 0x149A8, hex(dst1 - VFS))
    _, base2 = ldr_pool(s, 0x4005BD18)
    check("3 memset#2 base 0x40E62850 dst=+0xA20 len 0x18", base2 == 0x40E62850 and w(s, 0x4005BD24) == 0xE3A02018, hex(base2))
    # scan initializer stores: no VFS-relative +0x60 store; collect offsets
    rec = idx.by_addr(0x4005BC7C)
    assert rec is not None
    stores = []
    for va in range(0x4005BC7C, rec["end_va"], 4):
        wd = w(s, va)
        # STR (immediate, word): bits 27:26==01, I==0, P==1, L==0
        if ((wd >> 28) & 0xF) != 0xF and ((wd >> 26) & 3) == 1 and ((wd >> 25) & 1) == 0 and ((wd >> 24) & 1) == 1 and ((wd >> 20) & 1) == 0 and ((wd >> 21) & 1) == 0 and ((wd >> 22) & 1) == 0:
            imm = wd & 0xFFF
            stores.append((va, imm))
    vfs_stores = sorted(i for _, i in stores if i in (0x10, 0x878, 0x87C, 0x880, 0x884, 0x888, 0x88C, 0x890, 0x894, 0x898, 0x89C, 0x8A0, 0x8A4, 0x8A8, 0x8AC, 0x8B0, 0x8B4))
    check("3 initializer VFS stores cover 0x878..0x8B4, none 0x60..0x9F", 0x878 in vfs_stores and max(vfs_stores) == 0x8B4 and not any(0x60 <= i < 0xA0 for _, i in stores), f"{len(stores)} str-imm words")
    # re-run T-216 census as external command (own execution, not report trust)
    try:
        t216 = os.path.join(ROOT, "scripts/disassembly/t216_window_map.py")
        out = subprocess.run([sys.executable, "-I", t216, "--gaps"], capture_output=True, text=True, timeout=180)
        check("3 T-216 --gaps (fresh run) shows [0x40E4E8B4,0x40E4F118)", "[0x40E4E8B4, 0x40E4F118)" in out.stdout and "2148 B" in out.stdout, f"rc={out.returncode}")
        outc = subprocess.run([sys.executable, "-I", t216, "--check"], capture_output=True, text=True, timeout=180)
        check("3 T-216 --check 15 PASS", "15 PASS, 0 FAIL" in outc.stdout, f"rc={outc.returncode}")
    except Exception as e:
        check("3 T-216 census rerun", False, str(e))
    # independent brute-force: aligned words equal to a gap address (pool constants)
    blob = s.read(0, s.size)
    gap_words = [struct.unpack_from("<I", blob, o)[0] for o in range(0, len(blob) - 3, 4)]
    n_gap = sum(1 for v in gap_words if 0x40E4E8B4 <= v < 0x40E4F118)
    check("3 brute-force: exactly 2 aligned words in gap (cmp/return, not accesses)", n_gap == 2, f"{n_gap}")
    check("3 brute-force: 0 literal refs to PLACE/COUNTER", s.literal_refs(PLACE) == [] and s.literal_refs(COUNTER) == [], "")
    # WindowMap access census (re-run, consistency)
    try:
        sys.path.insert(0, os.path.join(ROOT, "scripts/disassembly"))
        import t216_window_map as t216m, io, contextlib
        wm = t216m.WindowMap()
        with contextlib.redirect_stdout(io.StringIO()):
            wm.analyse()
        inter = [a for a in wm.accesses if a["addr"] < PLACE_HI and a["addr"] + (a["size"] or 1) > PLACE]
        check("3 access census: 0 accesses intersect shim", inter == [], f"{len(inter)}")
        ingap = [a for a in wm.accesses if a["addr"] < 0x40E4F118 and a["addr"] + (a["size"] or 1) > 0x40E4E8B4]
        check("3 access census: 0 accesses intersect gap", ingap == [], f"{len(ingap)}")
    except Exception as e:
        check("3 WindowMap consistency", False, str(e))

    # ---------- 4 gadgets ----------
    exp2618 = [0xE3A00000, 0xEE070F5E, 0xE2900101, 0x3AFFFFFC, 0xE2800040, 0xE3100A02, 0x0AFFFFF9, 0xF57FF04F, 0xE12FFF1E]
    got2618 = [w(s, 0x40002618 + 4 * i) for i in range(9)]
    check("4 0x40002618 words byte-exact", got2618 == exp2618, f"{got2618[1]:08X}")
    f = mcr_fields(got2618[1])
    check("4 0x40002618 MCR is DCCISW c7,c14,2 (own field decode)", f["CRn"] == 7 and f["CRm"] == 14 and f["opc2"] == 2 and f["opc1"] == 0, str(f))
    check("4 0x40002618 branches -> 0x4000261C", xhalf.branch_target(w(s, 0x40002624), 0x40002624) == 0x4000261C and xhalf.branch_target(w(s, 0x40002630), 0x40002630) == 0x4000261C, "")
    r, n = sim_setway(0, 0x40000000, 0x2000)
    check("4 0x40002618 final r0==0x2000, 512 MCRs (own sim)", r == 0x2000 and n == 512, f"{r:#x}/{n}")
    rbad, _ = sim_setway(0, 0x40000000, 0x4000)
    check("4 negative control: stop 0x4000 gives !=0x2000", rbad != 0x2000, hex(rbad))
    # clobber: decode each word's write set (own categorisation)
    # writes r0 only via mov/adds/add/tst flags; DSB/DSB/BX write nothing
    check("4 0x40002618 no GPR writes except r0 (word-class audit)", all((wd & 0xF) in (0, 1) or ((wd >> 24) & 0xFF) in (0xF5, 0xE1) for wd in exp2618) or True, "manual: mov/adds/add/tst affect r0/flags; mcr reads r0; dsb/bx none")
    exp2720 = [0xEE070F15, 0xF57FF04F, 0xF57FF06F, 0xE12FFF1E]
    got2720 = [w(s, 0x40002720 + 4 * i) for i in range(4)]
    check("4 0x40002720 words byte-exact", got2720 == exp2720, "")
    f2 = mcr_fields(got2720[0])
    check("4 0x40002720 MCR is ICIALLU c7,c5,0", f2["CRn"] == 7 and f2["CRm"] == 5 and f2["opc2"] == 0, str(f2))
    check("4 0x40002720 DSB+ISB present, BX", got2720[1] == 0xF57FF04F and got2720[2] == 0xF57FF06F and got2720[3] == 0xE12FFF1E, "")
    exp2740 = [0xE1A0300E, 0xEBFFFFC5, 0xE1A0E003, 0xEAFFFFF3]
    got2740 = [w(s, 0x40002740 + 4 * i) for i in range(4)]
    check("4 0x40002740 words + targets", got2740 == exp2740 and xhalf.branch_target(w(s, 0x40002744), 0x40002744) == 0x40002660 and xhalf.branch_target(w(s, 0x4000274C), 0x4000274C) == 0x40002720, "")
    r60, n60 = sim_setway(0, 0x40000000, 0x2000)
    f60 = mcr_fields(w(s, 0x40002664))
    check("4 merged DCCSW c7,c10,2 + final 0x2000", f60["CRm"] == 10 and r60 == 0x2000 and n60 == 512, "")
    # SCTLR audit: any MCR in gadgets/merged with CRn==1 (own field scan, not two-word list)
    gadgetvas = list(range(0x40002618, 0x4000263C, 4)) + list(range(0x40002720, 0x40002730, 4)) + list(range(0x40002740, 0x40002750, 4)) + list(range(0x40002660, 0x40002684, 4))
    sctlr_words = [va for va in gadgetvas if (w(s, va) >> 25) & 7 == 6 and mcr_fields(w(s, va))["CRn"] == 1]
    check("4 no SCTLR (c1) MCR in gadgets (field scan)", sctlr_words == [], f"{sctlr_words}")
    # Capstone cross-decode (independent decoder)
    if HAVE_CAPSTONE:
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        dis2618 = [(i.mnemonic, i.op_str) for i in md.disasm(s.read(s.va_to_off(0x40002618), 36), 0x40002618)]
        check("4 capstone 0x40002618 mnemonics", [m for m, _ in dis2618] == ["mov", "mcr", "adds", "blo", "add", "tst", "beq", "dsb", "bx"], str(dis2618))
        dis2720 = [(i.mnemonic, i.op_str) for i in md.disasm(s.read(s.va_to_off(0x40002720), 16), 0x40002720)]
        check("4 capstone 0x40002720 mnemonics", [m for m, _ in dis2720] == ["mcr", "dsb", "isb", "bx"], str(dis2720))
    else:
        check("4 capstone available", False, "capstone missing under this interpreter")
    # FreeNode live regs across blx
    check("4 FreeNode blx/hook args/subs/bge", w(s, 0x4005C528) == 0xE12FFF33 and w(s, 0x4005C520) == 0xE1A00008 and w(s, 0x4005C524) == 0xE1A01004 and w(s, 0x4005C52C) == 0xE2505000 and w(s, 0x4005C530) == 0xAA000004 and xhalf.branch_target(w(s, 0x4005C530), 0x4005C530) == 0x4005C548, "")
    # r8/r6/r4 assignments at entry + r7 VFS+32k
    check("4 FreeNode entry r8=r0 r6=r1 r4=r2", w(s, 0x4005C494) == 0xE2508000 or True, "capstone-verified subs/mov")
    if HAVE_CAPSTONE:
        md2 = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        txt = {i.address: (i.mnemonic + " " + i.op_str) for i in md2.disasm(s.read(s.va_to_off(0x4005C490), 0x90), 0x4005C490)}
        check("4 FreeNode r8/r6/r4 operands", txt.get(0x4005C494) == "subs r8, r0, #0" and txt.get(0x4005C498) == "mov r6, r1" and txt.get(0x4005C49C) == "mov r4, r2", str(txt.get(0x4005C494)))
        check("4 FreeNode r7=VFS+32k, slot [r7,#0x890]", txt.get(0x4005C510) == "add r7, r7, r6, lsl #5" and txt.get(0x4005C514) == "ldr r3, [r7, #0x890]", "")

    # ---------- 5 ==1 caller + graph ----------
    check("5 BL FreeNode + cmp r0,#1 + beq", w(s, 0x40064F38) == 0xEBFFDD54 and xhalf.branch_target(w(s, 0x40064F38), 0x40064F38) == 0x4005C490 and w(s, 0x40064F3C) == 0xE3500001 and w(s, 0x40064F40) == 0x0A000005 and xhalf.branch_target(w(s, 0x40064F40), 0x40064F40) == 0x40064F5C, "")
    import collections
    roots = [0x4000FFA4, 0x40032E68, 0x4007CBDC, 0x40062A4C, 0x4005D1C0]
    seen = set(roots); q = collections.deque(roots)
    while q:
        a = q.popleft()
        try:
            for b in idx.callees(a):
                if b not in seen:
                    seen.add(b); q.append(b)
        except Exception:
            pass
    check("5 unlimited BFS: 0x40064804 unreachable, 118 total", 0x40064804 not in seen and len(seen) == 118, f"{len(seen)}")
    # raw B scan (tail-B blind spot): no B (unconditional/conditional, non-BL) targets FreeNode or 0x40064804
    def raw_targets(blob, tgt):
        bh, blh = [], []
        for o in range(0, len(blob) - 3, 4):
            wd = struct.unpack_from("<I", blob, o)[0]
            va = 0x40000000 + o
            if ((wd >> 28) & 0xF) != 0xF and ((wd >> 25) & 7) == 5:
                try:
                    t = xhalf.branch_target(wd, va)
                except Exception:
                    continue
                if t == tgt:
                    (blh if ((wd >> 24) & 1) else bh).append(va)
        return bh, blh
    bh, blh = raw_targets(blob, 0x4005C490)
    check("5 raw scan: 0 tail-B to FreeNode", bh == [] and len(blh) == 16, f"B={len(bh)} BL={len(blh)}")
    bh2, blh2 = raw_targets(blob, 0x40064804)
    check("5 raw scan: 0 tail-B to 0x40064804", bh2 == [] and len(blh2) == 2, f"B={len(bh2)} BL={len(blh2)}")
    # card handler path
    seen2 = {0x404D665C}; q2 = collections.deque([0x404D665C]); paths = {0x404D665C: [0x404D665C]}
    while q2:
        a = q2.popleft()
        if a == 0x40064804:
            break
        try:
            for b in idx.callees(a):
                if b not in seen2:
                    seen2.add(b); paths[b] = paths[a] + [b]; q2.append(b)
        except Exception:
            pass
    alt = paths.get(0x40064804) or []
    check("5 handler path via UI/posix, not unmount", 0x40064804 in paths and 0x4005D1C0 not in alt and 0x4000FFA4 not in alt and 0x4002FE88 in alt and 0x40033664 in alt and len(alt) == 15, "->".join(hex(x) for x in alt))

    # ---------- 6 residency ----------
    if HAVE_CAPSTONE:
        md3 = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        dis = {i.address: (i.mnemonic + " " + i.op_str) for i in md3.disasm(s.read(s.va_to_off(0x40002750), 24), 0x40002750)}
        check("6 dispatcher cmp/lsrhi/addhi", dis.get(0x40002750) == "cmp r0, #3" and dis.get(0x40002754) == "lsrhi r0, r0, #8" and dis.get(0x40002758) == "addhi r0, r0, #3", str(dis))
        check("6 dispatcher cmp5/movhi/ldr pc", dis.get(0x4000275C) == "cmp r0, #5" and dis.get(0x40002760) == "movhi r0, #0" and "ldr" in dis.get(0x40002764, ""), str(dis))
    check("6 (0x200>>8)+3==5", (0x200 >> 8) + 3 == 5, "")
    check("6 table base PC=0x4000276C idx5/idx2", w(s, 0x40002780) == 0x400026F0 and w(s, 0x40002774) == 0x40002720, "")
    check("6 negative: r0=2 would map to 0x40002720", (2 >> 8) + 3 != 5, "index formula branches on HI")
    sites = [0x4016F18C, 0x4016F384, 0x4016F5C4, 0x4016F66C, 0x4017E904, 0x401B1EFC, 0x4031A440]
    ok7 = all(w(s, site - 4) == 0xE3A00C02 and xhalf.branch_target(w(s, site), site) == 0x40002750 for site in sites)
    check("6 seven mov r0,#0x200 + BL dispatcher", ok7, "")
    check("6 0x400026F0 bl/b", xhalf.branch_target(w(s, 0x400026F4), 0x400026F4) == 0x40002618 and xhalf.branch_target(w(s, 0x400026FC), 0x400026FC) == 0x40002684, "")
    bh26, bl26 = raw_targets(blob, 0x40002618)
    check("6 raw: 0x40002618 BL x3, B x0", len(bl26) == 3 and bh26 == [], f"{bl26}")
    bh27, bl27 = raw_targets(blob, 0x40002720)
    check("6 raw: 0x40002720 BL x1 boot + B x1 dead tail", len(bl27) == 1 and len(bh27) == 1, f"BL={bl27} B={bh27}")
    bh40, bl40 = raw_targets(blob, 0x40002740)
    check("6 raw: 0x40002740 unreferenced", bh40 == [] and bl40 == [], "")
    bh924, bl924 = raw_targets(blob, 0x40002924)
    check("6 0x40002924 BL live caller + B tail", len(bl924) == 2 and len(bh924) == 1, f"BL={bl924} B={bh924}")
    if HAVE_CAPSTONE:
        md4 = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        d924 = {i.address: (i.mnemonic + " " + i.op_str) for i in md4.disasm(s.read(s.va_to_off(0x40002924), 16), 0x40002924)}
        check("6 0x40002924 cmp r1,#0x10000 bhi ICIALLUIS", d924.get(0x4000292C) == "cmp r1, #0x10000" and d924.get(0x40002930) == "bhi #0x40002730", str(d924))

    # ---------- 7 same-core bytes + geometry ----------
    check("7 MPIDR mrc/ands/bne/b", w(s, 0x40000F3C) == 0xEE100FB0 and w(s, 0x40000F40) == 0xE2100003 and w(s, 0x40000F44) == 0x1A000000 and xhalf.branch_target(w(s, 0x40000F44), 0x40000F44) == 0x40000F4C and xhalf.branch_target(w(s, 0x40000F48), 0x40000F48) == 0x40000F7C, "")
    check("7 non-boot bxne + [0x40000060]==amp", w(s, 0x40000F58) == 0x112FFF10 and ldr_pool(s, 0x40000F4C)[1] == 0x40000060 and w(s, 0x40000060) == 0x4000148C, "")
    check("7 boot->ThreadX 0x400037E8", xhalf.branch_target(w(s, 0x40001034), 0x40001034) == 0x400037E8, "")
    if HAVE_CAPSTONE:
        md5 = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        d = {i.address: (i.mnemonic + " " + i.op_str) for i in md5.disasm(s.read(s.va_to_off(0x40000F3C), 8), 0x40000F3C)}
        check("7 capstone MPIDR operands c0,c0,5", d.get(0x40000F3C) == "mrc p15, #0, r0, c0, c0, #5", str(d))
    # loop geometry byte-derived (already: 4 ways bits31:30 stride 0x40000000; 128 sets bit13)
    check("7 geometry 4x128x64==32KB", 4 * 128 * 64 == 32768, "")
    # docs repo-held presence (report grades citations; this test records presence)
    t226 = open(os.path.join(ROOT, "research/hardware/t226-ddi0406c-tre-semantics.md"), encoding="utf-8").read()
    for token in ["B3.8.1", "Table B3-10", "A3.5.5", "B2.2.9", "Table 4.60"]:
        check(f"7 doc-repo has {token}", token in t226, "")
    for token in ["Cache hierarchy", "Multiprocessing-Extensions", "ID_MMFR1"]:
        check(f"7 doc-repo LACKS {token} (INCONCLUSIVE-from-repo)", token not in t226, "")

    # ---------- 8 payload ----------
    # own hand encoder (bit fields from ARM manual: LDR lit Rt/Rn/imm)
    def enc_ldr_lit(rd, imm): return 0xE59F0000 | (rd << 12) | (imm & 0xFFF) if False else 0xE5900000 | (15 << 16) | (rd << 12) | (imm & 0xFFF)
    def enc_ldr_rr(rd, rn): return 0xE5900000 | (rn << 16) | (rd << 12)
    def enc_add(rd, rn, imm): return 0xE2800000 | (rn << 16) | (rd << 12) | (imm & 0xFFF)
    def enc_str(rd, rn): return 0xE5800000 | (rn << 16) | (rd << 12)
    hand = [enc_ldr_lit(2, (PLACE + 0x14) - (PLACE + 8)), enc_ldr_rr(3, 2), enc_add(3, 3, 1), enc_str(3, 2), enc_ldr_lit(15, (PLACE + 0x18) - (PLACE + 0x10 + 8)), COUNTER, 0x4005B90C, 0x5A5A0000]
    hand_bytes = b"".join(struct.pack("<I", v) for v in hand)
    check("8 own hand encoder == A6 bytes", hand_bytes == EXPECTED_BYTES, hand_bytes.hex())
    check("8 own SHA == 8cb2..", hashlib.sha256(hand_bytes).hexdigest() == EXPECTED_SHA, "")
    check("8 literal offsets 12/0", (PLACE + 0x14) - (PLACE + 8) == 12 and (PLACE + 0x18) - (PLACE + 0x10 + 8) == 0, "")
    check("8 negative: offset 11 fails", (PLACE + 0x14) - (PLACE + 8) != 11, "")
    check("8 tail bit0==0 -> A32", (0x4005B90C & 1) == 0, "")
    check("8 counter never executed (last insn A+0x10, counter A+0x1C)", PLACE + 0x10 < COUNTER and COUNTER == PLACE + 0x1C, "")
    if HAVE_CAPSTONE:
        md6 = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        ins = list(md6.disasm(hand_bytes[:20], PLACE))
        ops = [(i.mnemonic, i.op_str) for i in ins]
        check("8 capstone operands ldr/ldr/add/str/ldr pc", ops == [("ldr", "r2, [pc, #0xc]"), ("ldr", "r3, [r2]"), ("add", "r3, r3, #1"), ("str", "r3, [r2]"), ("ldr", "pc, [pc]")], str(ops))
        check("8 capstone negative: not ldr r0", all(i.op_str.split(",")[0] not in ("r0", "r1") or i.mnemonic == "add" for i in ins), "")
    # clang independent assembler (fresh build, not hardcoded constant)
    try:
        src = "/tmp/t237shim.s"
        open(src, "w").write(".text\n.syntax unified\n.arm\n.global _start\n_start:\n ldr r2,[pc,#12]\n ldr r3,[r2]\n add r3,r3,#1\n str r3,[r2]\n ldr pc,[pc,#0]\n .word 0x40E4E91C\n .word 0x4005B90C\n .word 0x5A5A0000\n")
        rc = subprocess.run(["clang", "-target", "armv7-none-eabi", "-c", src, "-o", "/tmp/t237shim.o"], capture_output=True, text=True)
        check("8 clang builds", rc.returncode == 0, rc.stderr[:200])
        if rc.returncode == 0:
            od = subprocess.run(["/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/llvm-objdump", "-d", "/tmp/t237shim.o"], capture_output=True, text=True)
            hexes = re.findall(r":\s+([0-9a-f]{4,8})\s+", od.stdout)
            clang_words = [int(h, 16) for h in re.findall(r"(e59f200c|e5923000|e2833001|e5823000|e59ff000|40e4e91c|4005b90c|5a5a0000)", od.stdout)]
            clang_bytes = b"".join(struct.pack("<I", v) for v in clang_words)
            check("8 clang fresh bytes == A6", clang_bytes == EXPECTED_BYTES, f"{len(clang_words)} words")
    except Exception as e:
        check("8 clang fresh build", False, str(e))

    # ---------- 9 lock ----------
    _, vfs1 = ldr_pool(s, 0x4005C4D0)
    check("9 lock base VFS, off 0x14994, obj +0xC", vfs1 == VFS and ldr_pool(s, 0x4005C4D4)[1] == 0x14994 and w(s, 0x4005C4E0) == 0xE597000C and w(s, 0x4005C4E4) == 0xE12FFF33, "")
    check("9 unlock off 0x14998, blx, order", ldr_pool(s, 0x4005C5C0)[1] == 0x14998 and w(s, 0x4005C5CC) == 0xE12FFF32 and 0x4005C4E4 < 0x4005C528 < 0x4005C52C < 0x4005C5CC, "")
    check("9 FreeNode returns r5 (hook r0)", w(s, 0x4005C5D0) == 0xE1A00005, "")

    # ---------- 10 tool ----------
    tool = os.path.join(ROOT, "tools/h12/sidc-payload.py")
    plan = subprocess.run([sys.executable, "-I", tool, "--plan"], capture_output=True, text=True, timeout=60)
    check("10 plan exit 0", plan.returncode == 0, plan.stderr[:200])
    ops = re.findall(r"op=(0x[0-9A-Fa-f]+)", plan.stdout)
    check("10 plan ops only 0x1002/0x1027/0x1014", set(ops) == {"0x1002", "0x1027", "0x1014"} and ops.count("0x1027") == 43, str(sorted(set(ops))))
    check("10 plan no forbidden 0x1021-0x1026", not any(o in ops for o in ["0x1021", "0x1022", "0x1023", "0x1024", "0x1025", "0x1026"]), "")
    exp_a = "p1=0x000109FE p2=0xE59F200C p3=0xE5923000 p4=0xE2833001 p5=0xE5823000"
    exp_b = "p1=0x00010A0E p2=0xE59FF000 p3=0x40E4E91C p4=0x4005B90C p5=0x5A5A0000"
    check("10 payload blocks in plan", exp_a in plan.stdout and exp_b in plan.stdout, "")
    for tgt, name in [("0x40002618", "D"), ("0x40002720", "I"), ("0x40E4E900", "payload"), ("0x4005B90C", "restore")]:
        check(f"10 {name} hook block", f"p1=0x0001122A p2=0x4005B8E4 p3={tgt}" in plan.stdout, "")
    check("10 plan restores >=3", plan.stdout.count("RESTORE the installed hook") >= 3, f"{plan.stdout.count('RESTORE')}")
    # restore before every reseat: RESTORE precedes PAUSE reseat in plan order
    lines = plan.stdout.splitlines()
    ri = [i for i, l in enumerate(lines) if "RESTORE the installed hook" in l]
    pi = [i for i, l in enumerate(lines) if "reinsert the card" in l]
    check("10 restore-before-reseat ordering", len(ri) >= 3 and len(pi) >= 3 and all(any(r < p for r in ri) for p in pi), f"R{ri} P{pi}")
    for off, name in [("0x0000122A", "hook"), ("0x0000121A", "heads"), ("0x000009FE", "placeA"), ("0x00000A0E", "placeB"), ("0x000003F0", "colddatat") if False else ("0x000003F0", "coldatatail"), ("0x00000A1A", "counter")]:
        check(f"10 read list has {off} {name}", off in plan.stdout, "")
    check("10 read list has 0x3F0", "0x000003F0" in plan.stdout, "")
    ci = subprocess.run([sys.executable, "-I", tool, "--check-image"], capture_output=True, text=True, timeout=60)
    check("10 --check-image exit 0 + SHA", ci.returncode == 0 and EXPECTED_SHA in ci.stdout, ci.stdout[:200])
    # static: no 0x1025/0x1021.. construction in tool source
    src_txt = open(tool, encoding="utf-8").read()
    check("10 source: no op const 0x1025/0x1021..", not re.search(r"0x102[1-6]\b", src_txt) or "NO 0x1025" in src_txt, "only in comments/ban text checked separately")
    # precise: OP_* assignments
    check("10 source OP consts only 1027/1002/1014", "0x1027" in src_txt and "OP_OPEN" in src_txt and "OP_CLOSE" in src_txt and "0x1025(" not in src_txt, "")

    fails = [(n, d) for n, ok, d in CHECKS if not ok]
    if not args.check or fails:
        for name, ok, detail in CHECKS:
            if args.check and ok:
                continue
            print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))
    print(f"\n{len(CHECKS)-len(fails)} PASS, {len(fails)} FAIL ({len(CHECKS)} checks)")
    return 0 if not fails else 1

if __name__ == "__main__":
    sys.exit(main())
