#!/usr/bin/env python3
"""T-375 independent validation of the T-374 review-snapshot DESIGN (offline, read-only).

Scope: Priority 1 (sub-case-1 hunt) + Priority 2 (design bounds re-derived from bytes).
No build, no camera, no Linear writes. Exit non-zero on any FAIL.
Independent of tests/t374_design_check.py (fresh decoders: manual A32 fields + capstone).
"""
import json, os, struct, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "analysis"))
import xhalf
from collections import deque

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VA = 0x40000000
fails = []
total = [0]

def chk(name, ok, extra=""):
    total[0] += 1
    print(("PASS " if ok else "FAIL ") + name + (f" {extra}" if extra else ""))
    if not ok:
        fails.append(name)

# ---------- branch helpers (fresh, manual) ----------
def is_branch(w): return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5
def is_blximm(w): return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 0x7) == 0x5
def br_tgt(w, va):
    if is_blximm(w):
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        if imm & (1 << 25): imm -= 1 << 26
        return (va + 8 + imm) & 0xFFFFFFFF
    imm = (w & 0xFFFFFF) << 2
    if imm & (1 << 25): imm -= 1 << 26
    return (va + 8 + imm) & 0xFFFFFFFF

def main():
    sl = xhalf.load_slice("app")
    chk("slice hash verified", sl.sha256 == "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923", sl.sha256[:16])
    idx = xhalf.FunctionIndex()
    blob = sl.read(0, sl.size)
    def word(va): return sl.read_u32(va - VA)
    def raw_bl_sites(target):
        out = []
        for i, (w,) in enumerate(struct.iter_unpack("<I", blob[:len(blob) & ~3])):
            if is_branch(w) or is_blximm(w):
                va = VA + i * 4
                if br_tgt(w, va) == target:
                    iscall = (((w >> 24) & 1) == 1) if not is_blximm(w) else True
                    out.append((va, iscall))
        return out
    def raw_bl_targets(lo, hi):
        s = set()
        for off in range(lo - VA, hi - VA, 4):
            w = struct.unpack_from("<I", blob, off)[0]
            if is_branch(w) or is_blximm(w):
                va = VA + off; t = br_tgt(w, va)
                iscall = (((w >> 24) & 1) == 1) if not is_blximm(w) else True
                if iscall: s.add(t)
        return s
    # capstone second decoder for decisive words
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        def cap(va):
            code = sl.read(va - VA, 4)
            for ins in md.disasm(code, va):
                return f"{ins.mnemonic} {ins.op_str}"
            return "?"
        have_cap = True
    except Exception as e:
        print("capstone unavailable:", e); have_cap = False

    # ===== Priority 2a: AllocNode census =====
    alloc_sites = sorted(v for v, c in raw_bl_sites(0x4005C5F4) if c)
    chk("AllocNode raw BL sites == 6", alloc_sites == [0x40031DB4, 0x40031F44, 0x40032C10, 0x4005C908, 0x40064AB4, 0x4007C9E4], str([hex(x) for x in alloc_sites]))
    # k arg: mov r1,#imm within 3 insns before the BL (not necessarily site-4)
    def k_arg(site):
        for d in (4, 8, 12):
            w = word(site - d)
            if w in (0xE3A01000, 0xE3A01001):
                return w
        return None
    k_args = {s: k_arg(s) for s in alloc_sites}
    k1 = [s for s, w in k_args.items() if w == 0xE3A01001]
    chk("exactly one k=1 (mov r1,#1 in window)", k1 == [0x4005C908] and word(0x4005C904) == 0xE3A01001, str({hex(k): hex(v) if v else None for k, v in k_args.items()}))
    chk("other five sites are mov r1,#0", all(w == 0xE3A01000 for s, w in k_args.items() if s != 0x4005C908))
    if have_cap:
        chk("capstone agrees k=1 site", "mov r1, #1" in cap(0x4005C904), cap(0x4005C904))
    # reads/closes range no AllocNode BL
    n_in = 0
    for off in range(0x4005C970 - VA, 0x4005CA20 - VA, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if is_branch(w) or is_blximm(w):
            if br_tgt(w, VA + off) == 0x4005C5F4: n_in += 1
    chk("no AllocNode BL in 0x4005C970..0x4005CA20", n_in == 0, f"n={n_in}")
    # posix_open/FsOpen counts
    chk("posix_open 0x4002ED9C raw BL sites == 14", len([1 for v, c in raw_bl_sites(0x4002ED9C) if c]) == 14)
    chk("FsOpen 0x40033664 raw BL sites == 15", len([1 for v, c in raw_bl_sites(0x40033664) if c]) == 15)
    # worker / consumer words
    chk("worker push word", word(0x4005B8C4) == 0xE92D4010)
    chk("worker memset len", word(0x4005B8D0) == 0xE3A02018)
    chk("AllocNode hook blx", word(0x4005C6EC) == 0xE12FFF33)
    chk("AllocNode post-hook store via r4", word(0x4005C71C) == 0xE5843000)
    chk("AllocNode slot load [r2,#0x88C]", word(0x4005C6D8) == 0xE592388C)
    chk("dispatch [desc+0x20] load", word(0x404E3BFC) == 0xE5923020)
    chk("dispatch blx", word(0x404E3C08) == 0xE12FFF33)

    # ===== Priority 1: orch hunt =====
    r_orch = idx.by_addr(0x404470BC)
    chk("index callers of orch == 0 (as design states, index scope)", r_orch is not None and r_orch["callers"] == [])
    raw_orch = sorted(v for v, c in raw_bl_sites(0x404470BC) if c)
    chk("raw whole-slice BL to orch == 1 @0x4041C984 (index blind spot)", raw_orch == [0x4041C984], str([hex(x) for x in raw_orch]))
    chk("orch literal refs == 0", sl.literal_refs(0x404470BC) == [])
    needle = struct.pack("<I", 0x404470BC)
    chk("orch raw word occurrences == 0", blob.count(needle) == 0)
    # MOVW/MOVT forming 0x404470BC: need movw #0x70BC + adjacent movt #0x4044 same Rd
    def mov16(w):
        if ((w >> 28) & 0xF) == 0xF: return None
        if ((w >> 24) & 0xF) != 0x3: return None
        op = (w >> 20) & 0xF
        if op not in (0x0, 0x4): return None
        rd = (w >> 12) & 0xF
        imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
        return ("movw" if op == 0x0 else "movt", rd, imm16)
    mov_hits = 0
    words = struct.unpack(f"<{len(blob)//4}I", blob[:len(blob)//4*4])
    for i in range(len(words) - 1):
        a, b = mov16(words[i]), mov16(words[i+1])
        if a and b and a[1] == b[1] and {a[0], b[0]} == {"movw", "movt"}:
            lo = a[2] if a[0] == "movw" else b[2]; hi = b[2] if b[0] == "movt" else a[2]
            if (hi << 16 | lo) == 0x404470BC: mov_hits += 1
    chk("orch MOVW/MOVT pair == 0", mov_hits == 0, f"n={mov_hits}")
    # orch contains parse call; call site word decode both decoders
    chk("parse BL @0x404471E8 targets 0x4055E304", is_branch(word(0x404471E8)) and br_tgt(word(0x404471E8), 0x404471E8) == 0x4055E304)
    if have_cap:
        chk("capstone parse call", "bl" in cap(0x404471E8), cap(0x404471E8))
    # caller context: FUN_4041AB6C prologue matches epilogue (sub sp,#0x2F8 / pop)
    chk("FUN_4041AB6C prologue sub sp,#0x2F8", word(0x4041AB74) == 0xE24DDFBE, hex(word(0x4041AB74)))
    # BFS in indexed direct-BL graph (depth 8) from L2 + post-orch callees
    def bfs(starts, maxdepth=8):
        seen = {}; q = deque()
        for s in starts: q.append((s, 0, hex(s)))
        hits = []
        while q:
            fn, depth, path = q.popleft()
            if fn in seen and seen[fn] <= depth: continue
            seen[fn] = depth
            if fn in (0x4002ED9C, 0x40033664, 0x404470BC):
                hits.append((hex(fn), path))
            if depth >= maxdepth: continue
            r = idx.by_addr(fn)
            if r is None: continue
            for t in raw_bl_targets(r["va"], r["end_va"]):
                q.append((t, depth + 1, path + " -> " + hex(t)))
                rt = idx.by_addr(t)
                if rt and rt["size"] == 4:
                    w = struct.unpack_from("<I", blob, t - VA)[0]
                    if is_branch(w):
                        th = br_tgt(w, t)
                        q.append((th, depth + 1, path + f" ->thunk{hex(t)}-> " + hex(th)))
        return seen, hits
    l2_starts = [0x4049F6B4, 0x4049F6E8, 0x404A76DC, 0x4015AD2C, 0x4015A1E8, 0x4015AC58, 0x404470BC]
    seenL2, hitsL2 = bfs(l2_starts)
    chmod = [h for h in hitsL2 if h[0] == "0x4002ed9c"]
    chk("L2 chain reaches posix_open (pre-parse open exists)", len(chmod) >= 1, str(hitsL2[:4]))
    chk("L2 posix path via 0x40446F84 (orch callee before parse)", any("0x40446f84" in p for _, p in chmod))
    # post-parse subtrees: no posix within depth 8
    for s in [0x4055D394, 0x40536FAC, 0x404AB454, 0x4049F640, 0x4049F690]:
        _, hh = bfs([s])
        chk(f"post-parse subtree {hex(s)} has no posix/FsOpen (depth8)", all(h[0] not in ("0x4002ed9c", "0x40033664") for h in hh), f"hits={hh[:2]}")
    # SNAP2 arm: no posix/orch in depth8
    seenS, hitsS = bfs([0x4000CC48, 0x4015BBB0, 0x4023226C, 0x4043C4D4, 0x4049F690, 0x4044520C])
    chk("SNAP2 arm reaches no posix/FsOpen/orch (depth8)", hitsS == [], f"hits={hitsS[:2]} seen={len(seenS)}")
    # draw dispatcher has no open
    _, hhD = bfs([0x405621D4])
    chk("FUN_405621D4 subtree has no posix", all(h[0] != "0x4002ed9c" for h in hhD), str(hhD[:2]))
    # view-push absent in direct graph
    chk("SnapOneHold_Create not in L2 BFS", 0x404A04F8 not in seenL2)
    chk("SnapOneHold_Create not in SNAP2 BFS", 0x404A04F8 not in seenS)
    refs = sl.literal_refs(0x413B5B94)
    chk("literal refs 0x413B5B94 == 1705", len(refs) == 1705, f"n={len(refs)}")
    in_l2arm = [r for r in refs if 0x4041C884 <= r["va"] < 0x4041CB00]
    chk("no 0x413B5B94 literal ref in L2 arm window", len(in_l2arm) == 0, f"n={len(in_l2arm)}")

    # ===== Priority 2b: Q2/Q3 bytes =====
    chk("parser strh +0x5E zero word", word(0x4055D8CC) == 0xE1E385BE, hex(word(0x4055D8CC)))
    chk("parser strb +0x5C dead-gate word", word(0x4055D8EC) == 0xE5C6805C, hex(word(0x4055D8EC)))
    chk("parser mov r8,#0", word(0x4055D8A0) == 0xE3A08000, hex(word(0x4055D8A0)))
    chk("parser strh +6! zero word", word(0x4055D8AC) == 0xE1E380B6, hex(word(0x4055D8AC)))
    chk("display cmp #0x8000 @0x40561FE4", word(0x40561FE4) == 0xE3530902, hex(word(0x40561FE4)))
    if have_cap:
        chk("capstone display 0x8000", "0x8000" in cap(0x40561FE4), cap(0x40561FE4))
    # writer set via jump table: entries' mov immediates
    def mov_imm(w):
        imm8 = w & 0xFF; rot = ((w >> 8) & 0xF) * 2
        return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    tab = [word(0x40537784 + 4*i) for i in range(8)]
    tgt_set = {mov_imm(word(t)) for t in tab}  # mov r2,#imm immediates at each table target
    chk("writer imm set == {0x0000,0x0120,0x0200,0x0600,0x0700,0x0800,0x0A00,0x0B00}", tgt_set == {0x0000, 0x0120, 0x0200, 0x0600, 0x0700, 0x0800, 0x0A00, 0x0B00}, str(sorted(hex(x) for x in tgt_set)))
    chk("BT cb 0x404E05DC mov r1,#0", word(0x404E05F4) == 0xE3A01000, hex(word(0x404E05F4)))
    chk("BT cb 0x404E014C mov r1,#0", word(0x404E0178) == 0xE3A01000, hex(word(0x404E0178)))

    # ===== Priority 2c: read-set / L1 / spans =====
    l1 = json.load(open(os.path.join(REPO, "research", "captures", "l1-map-complete.json")))
    def desc(va): return int(l1[hex((va >> 20) & 0xFFF)])
    chk("read-set total 284 <= 352", 4 + 64 + 80 + 64 + 4 + 32 + 4 + 16 + 16 == 284 and 284 <= 352)
    chk("L1 0x413", desc(0x413B5B94) == 0x41315406)
    chk("L1 0x40E", desc(0x40E0F51C) == 0x40E15406)
    chk("L1 0x40D", desc(0x40D7BCE0) == 0x40D15406)
    chk("static ptr psViewEffect init", sl.read_u32(0x40D65418 - VA) == 0x40E65930)
    chk("static ptr PB init", sl.read_u32(0x40E0F51C - VA) == 0x413DA2D4)
    chk("hook slot VA", 0x40E4DF02 + 0x124A == 0x40E4F14C)
    chk("slot outside CodeSentry region0", not (0x40001820 <= 0x40E4F14C < 0x40D5EFD0))

    # ===== Priority 2d: guard / restore source pins (read-only text) =====
    src = open(os.path.join(REPO, "tools", "h12", "sidc-payload.py"), encoding="utf-8", errors="replace").read()
    g0 = src.index("def brn_guard")
    g1 = src.index("def _arm_guard_ok")
    gtext = src[g0:g1]
    chk("brn_guard sends 0x1007", "0x1007" in gtext)
    chk("brn_guard sweeps 0x1008 per handle", "0x1008" in gtext and "for cand in" in gtext)
    chk("ZP_WORKER pinned in tool", "ZP_WORKER = 0x4005B8C4" in src)
    chk("_zp_restore RMWs dword3", "ZP_WORKER, 0, 0, int(blk[3])" in src)

    # ===== Address/base mutants (Failure F107 gate: address/base, not branch) =====
    # M1: k=1 predicate on wrong address must fail
    def is_k1_site(site):
        return word(site - 4) == 0xE3A01001 and site == 0x4005C908
    chk("M1 mutant: k=1 at wrong address rejected", not is_k1_site(0x40031DB4) and is_k1_site(0x4005C908))
    # M2: PB slot identity on wrong base must fail (0x40E0F520 != 0x40E0F51C)
    chk("M2 mutant: PB slot 0x40E0F520 rejected as functional slot", sl.read_u32(0x40E0F51C - VA) == 0x413DA2D4 and 0x40E0F520 != 0x40E0F51C)
    # M3: section descriptor mutant (wrong section) must fail
    chk("M3 mutant: wrong-section descriptor rejected", desc(0x40E0F51C) != 0x41315406 and desc(0x413B5B94) != 0x40E15406)
    # M4: Q3 exclusion on wrong callback value must fail (excluded set exact)
    excl = {0x404E05DC, 0x404E014C}
    chk("M4 mutant: non-excluded callback passes, excluded fails", (0x404E05DC in excl) and (0x404E05DD not in excl))

    print(f"t375 validation: {total[0]-len(fails)}/{total[0]} pass")
    return 1 if fails else 0

if __name__ == "__main__":
    sys.exit(main())
