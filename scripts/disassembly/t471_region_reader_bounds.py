#!/usr/bin/env python3
"""T-471 addendum — resource-region reader census and bounds (XHF-720 residual).

Question: can any reader of the resource region at/above 0x4093E000 read
BELOW 0x4093E000, in particular into the primary cave
[0x4093DB1C, 0x4093DBF0)?  And is the "pointer table" entry 0x40965C00 at
0x4090D16C really a pointer (it is the high word of the double 1431.0 in a
VFP constant pool — proven here from the consumer's instruction words)?

Read-only, hash-gated (slice + index SHA-256 pinned; fail-closed).

Census classes over the WHOLE slice, for a target address window:
  R  raw 32-bit LE word at EVERY byte offset equal to a window address
     (or to such an address |1, Thumb bit);
  A  A32 LDR-literal / LDRD-literal / ADR(ADD/SUB Rd,pc,#imm) sites whose
     resolved address lands in the window;
  M  A32 MOVW/MOVT adjacent pairs (both orders) building a window value;
  T  T32 LDR-literal / ADR sites resolving into the window;
  N  T32 MOVW/MOVT adjacent pairs (both orders) building a window value.

Windows:
  resource  [0x4093E000, 0x4098B200)   (the packed-record region)
  dblpool   [0x4090D0E0, 0x4090D1D8)   (the double array containing 0x4090D16C)
  cave      [0x4093DB1C, 0x4093DBF0)   (the 212 B blob — must stay 0)

Usage:
  .venv/bin/python3 scripts/disassembly/t471_region_reader_bounds.py [--json]
  .venv/bin/python3 scripts/disassembly/t471_region_reader_bounds.py --selftest
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "analysis"))
import xhalf  # noqa: E402

INDEX_SHA256 = "4e66c224f1f37037aa60840f5462fe8482c3a787cdec269b96ea1c74ef38a4e9"
VA = xhalf.VA_BASE
RESOURCE = (0x4093E000, 0x4098B200)
DBLPOOL = (0x4090D0E0, 0x4090D1D8)
CAVE = (0x4093DB1C, 0x4093DBF0)


def off(va):
    return va - VA


def fail(m):
    print("FATAL: " + m, file=sys.stderr)
    sys.exit(1)


# ---- A32 helpers (shared with the main scan; re-derived here) --------------
def rot_imm(w):
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8


def a32_adr(w, va):
    if (w >> 28) == 0xF or (w >> 26) & 3 or not (w >> 25) & 1:
        return None
    op = (w >> 21) & 0xF
    if op not in (0x4, 0x2) or ((w >> 16) & 0xF) != 0xF:
        return None
    v = rot_imm(w)
    return (va + 8 + (v if op == 4 else -v)) & 0xFFFFFFFF


def a32_ldrd_pool(w, va):
    if (w >> 28) == 0xF:
        return None
    if (w & 0x0F7F00F0) not in (0x015F00D0, 0x014F00D0):
        return None
    imm8 = ((w >> 4) & 0xF0) | (w & 0xF)
    return va + 8 + (imm8 if (w >> 23) & 1 else -imm8)


def a32_mov16(w):
    if (w >> 28) == 0xF or ((w >> 24) & 0xF) != 3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0, 4):
        return None
    return ("movw" if op == 0 else "movt", (w >> 12) & 0xF,
            (((w >> 16) & 0xF) << 12) | (w & 0xFFF))


# ---- T32 helpers -----------------------------------------------------------
def t32_mov16(hw1, hw2):
    """T32 MOVW/MOVT: hw1 & 0xFBF0 in {0xFA40 (MOVW), 0xFAC0 (MOVT)},
    hw2 bit15 == 0.  imm16 = imm4:i:imm3:imm8."""
    m = hw1 & 0xFBF0
    if m not in (0xFA40, 0xFAC0) or (hw2 & 0x8000):
        return None
    kind = "movw" if m == 0xFA40 else "movt"
    imm4 = hw1 & 0xF
    i = (hw1 >> 10) & 1
    imm3 = (hw2 >> 12) & 7
    rd = (hw2 >> 8) & 0xF
    imm8 = hw2 & 0xFF
    imm16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8
    return (kind, rd, imm16)


def t32_ldr_lit(hw, va):
    """T32 LDR Rt,[pc,#imm8]: 01001 Rt imm8; pc = (va+4)&~3."""
    if (hw & 0xF800) != 0x4800:
        return None
    rt = (hw >> 8) & 7
    imm8 = hw & 0xFF
    return rt, ((va + 4) & ~3) + imm8 * 4


def t32_adr(hw, va):
    """T32 ADR: ADD Rd,pc,#imm8 (10100) / SUB (10101)."""
    top = hw & 0xF800
    if top not in (0xA000, 0xA800):
        return None
    rd = (hw >> 8) & 7
    imm8 = hw & 0xFF
    base = (va + 4) & ~3
    return rd, (base + imm8 * 4) if top == 0xA000 else (base - imm8 * 4)


def in_win(a, win):
    return win[0] <= a < win[1]


# ---- A32 VLDR (immediate, PC-relative, double) -----------------------------
def a32_vldr_dbl(w, va):
    """VLDR dX,[pc,#imm8]: cond 1101 U D 01 1111 Vd 1011 imm8.
    Returns (U, pool) for the double form, else None."""
    if (w & 0x0F3F0F00) != 0x0D1F0B00:
        return None
    u = (w >> 23) & 1
    imm8 = w & 0xFF
    base = (va + 8) & ~3
    return u, (base + imm8 * 4) if u else (base - imm8 * 4)


def vldr_census(blob, windows):
    n = len(blob) // 4
    words = struct.unpack_from("<%dI" % n, blob, 0)
    hits = {name: [] for name in windows}
    for i in range(n):
        w = words[i]
        if (w & 0x0F3F0F00) != 0x0D1F0B00:
            continue
        va = VA + 4 * i
        u, pool = a32_vldr_dbl(w, va)
        for name, win in windows.items():
            if in_win(pool, win):
                hits[name].append({"site": va, "word": w, "U": u, "pool": pool,
                                   "dbl_aligned": pool % 8 == 0})
    return hits


# ---- relative-offset symbol table at [0x4096D850, 0x4098B1F0) --------------
SYM_BASE, SYM_LIMIT = 0x4096D850, 0x4098B1F0


def sym_offset(ea, w):
    """Element reader 0x40070E8C: bit31 := bit30, keep bits 0..30, signed."""
    r3 = (w & 0x7FFFFFFF) | ((w & 0x40000000) << 1)
    if r3 & 0x80000000:
        r3 -= 0x100000000
    return (ea + r3) & 0xFFFFFFFF, r3


def symbol_table_analysis(s, idx):
    blob = s.read(0, s.size)
    n = (SYM_LIMIT - SYM_BASE) // 8
    targets = []
    for k in range(n):
        ea = SYM_BASE + 8 * k
        w0 = struct.unpack_from("<I", blob, off(ea))[0]
        t, o = sym_offset(ea, w0)
        targets.append((t, ea, w0, o))
    tmin = min(targets, key=lambda x: x[0])
    tmax = max(targets, key=lambda x: x[0])
    in_cave = [t for t in targets if CAVE[0] <= t[0] < CAVE[1]]
    below_text = [t for t in targets if t[0] < RESOURCE[0]]
    entry_hits = sum(1 for t in targets
                     if (r := idx.by_addr(t[0])) is not None and r["va"] == t[0])
    return {
        "base": SYM_BASE, "limit": SYM_LIMIT, "elements": n,
        "count_expr": "(0x4098B1F0-0x4096D850)>>3",
        "min_target": tmin[0], "max_target": tmax[0],
        "all_offsets_negative": all(t[3] < 0 for t in targets),
        "targets_below_0x4093E000": len(below_text),
        "targets_in_cave": len(in_cave),
        "targets_at_indexed_entries": entry_hits,
        "max_target_function": (lambda r: None if r is None else r["name"])(
            idx.by_addr(tmax[0])),
        "cave_start_minus_max_target": CAVE[0] - tmax[0],
        "fun_4093dad4_is_target": any(t[0] == 0x4093DAD4 for t in targets),
    }


def census(blob, windows):
    size = len(blob)
    n = size // 4
    words = struct.unpack_from("<%dI" % n, blob, 0)
    hits = {name: {k: [] for k in ("R", "A", "M", "T", "N")}
            for name in windows}

    def add(name, cls, rec):
        hits[name][cls].append(rec)

    # --- R: raw words at every byte offset (fast reject, then classify) ---
    unpack = struct.unpack_from
    lo_all = min(w[0] for w in windows.values())
    hi_all = max(w[1] for w in windows.values())
    for pos in range(0, size - 3):
        v = unpack("<I", blob, pos)[0]
        if not (lo_all <= v < hi_all + 1):
            continue
        for name, win in windows.items():
            if in_win(v, win):
                add(name, "R", {"at": VA + pos, "value": v, "thumb": False})
            elif v & 1 and in_win(v & ~1, win):
                add(name, "R", {"at": VA + pos, "value": v, "thumb": True})

    # --- A32 aligned word census ---
    prev_mov = None
    for i in range(n):
        w = words[i]
        va = VA + 4 * i
        f = xhalf._ldr_literal_fields(w, va)
        if f is not None:
            rt, pool = f
            for name, win in windows.items():
                if in_win(pool, win):
                    add(name, "A", {"site": va, "kind": "ldr_lit", "rt": rt,
                                    "pool": pool, "word": w})
        p = a32_ldrd_pool(w, va)
        if p is not None:
            for name, win in windows.items():
                if in_win(p, win) or in_win(p + 4, win):
                    add(name, "A", {"site": va, "kind": "ldrd_lit", "pool": p,
                                    "word": w})
        v = a32_adr(w, va)
        if v is not None:
            for name, win in windows.items():
                if in_win(v, win):
                    add(name, "A", {"site": va, "kind": "adr", "value": v,
                                    "word": w})
        m = a32_mov16(w)
        if m is not None:
            kind, rd, imm16 = m
            if prev_mov is not None:
                pk, prd, pimm, pva = prev_mov
                if prd == rd and pk != kind and pva == va - 4:
                    val = (pimm | (imm16 << 16)) if kind == "movt" \
                        else (imm16 | (pimm << 16))
                    for name, win in windows.items():
                        if in_win(val, win):
                            add(name, "M", {"site": pva, "value": val, "rd": rd})
            prev_mov = (kind, rd, imm16, va)
        else:
            prev_mov = None

    # --- T32 halfword census (every 2-byte offset) ---
    nh = size // 2
    hws = struct.unpack_from("<%dH" % nh, blob, 0)
    prev_t = None
    for j in range(nh - 1):
        hw = hws[j]
        va = VA + 2 * j
        f = t32_ldr_lit(hw, va)
        if f is not None:
            rt, pool = f
            for name, win in windows.items():
                if in_win(pool, win):
                    add(name, "T", {"site": va, "kind": "ldr_lit", "rt": rt,
                                    "pool": pool, "hw": hw})
        a = t32_adr(hw, va)
        if a is not None:
            rd, val = a
            for name, win in windows.items():
                if in_win(val, win):
                    add(name, "T", {"site": va, "kind": "adr", "rd": rd,
                                    "value": val, "hw": hw})
        # T32 MOVW/MOVT pair: hw at j, hw2 at j+1
        m = t32_mov16(hw, hws[j + 1])
        if m is not None:
            kind, rd, imm16 = m
            if prev_t is not None:
                pk, prd, pimm, pva = prev_t
                if prd == rd and pk != kind and pva == va - 2:
                    val = (pimm | (imm16 << 16)) if kind == "movt" \
                        else (imm16 | (pimm << 16))
                    for name, win in windows.items():
                        if in_win(val, win):
                            add(name, "N", {"site": pva, "value": val, "rd": rd})
            prev_t = (kind, rd, imm16, va)
        else:
            prev_t = None
    return hits


# ---- pinned consumer / structure facts (decoded for the addendum) ----------
def pins(s):
    def u32(va):
        return s.read_u32(off(va))

    def expect(va, want, label):
        got = u32(va)
        if got != want:
            fail("pin %s at 0x%08X: want 0x%08X got 0x%08X" % (label, va, want, got))

    out = {}
    # double pool: element 0x4090D168 = {lo=0, hi=0x40965C00} = 1431.0
    expect(0x4090D168, 0x00000000, "dbl 1431.0 low word")
    expect(0x4090D16C, 0x40965C00, "dbl 1431.0 high word (= the 'pointer')")
    d = struct.unpack("<d", s.read(0x90D168, 8))[0]
    if d != 1431.0:
        fail("double at 0x4090D168 is %r, not 1431.0" % d)
    out["dbl_1431"] = {"element": 0x4090D168, "high_word_va": 0x4090D16C,
                       "value": 1431.0}
    # VFP epilogue immediately before the pool (function uses VFP doubles)
    expect(0x4090D0D4, 0xECBD8B10, "vpop {d8-d15}")
    expect(0x4090D0D8, 0xE8BD87F0, "pop {r4-r10,pc}")
    out["vfp_epilogue_before_pool"] = [0x4090D0D4, 0x4090D0DC]
    # binary-search consumer of the upper resource table (from the main scan)
    expect(0x400710E8, 0x4096D850, "bsearch base pool")
    expect(0x400710EC, 0x4098B1F0, "bsearch limit pool")
    expect(0x40071030, 0xE0603003, "rsb r3,r0,r3 (limit-base)")
    expect(0x40071034, 0xE1A031C3, "asr r3,r3,#3 (>>3 element count)")
    out["bsearch"] = {"base": 0x4096D850, "limit": 0x4098B1F0,
                      "count_expr": "(limit-base)>>3",
                      "consumer": 0x40070FF0}
    # element reader: signed relative-offset decode (bit30 -> bit31)
    expect(0x40070E8C, 0xE5903000, "ldr r3,[r0]")
    expect(0x40070E90, 0xE3130101, "tst r3,#0x40000000")
    expect(0x40070E94, 0x13833102, "orrne r3,r3,#0x80000000")
    expect(0x40070E98, 0x03C33102, "biceq r3,r3,#0x80000000")
    expect(0x40070E9C, 0xE0800003, "add r0,r0,r3 (signed relative target)")
    # forward, bounded search index: base + mid*8
    expect(0x40070ED0, 0xE08A5184, "add r5,sl,r4,lsl#3")
    # the decoded target IS dereferenced (reads a code word)
    expect(0x400710A0, 0xE594004C, "ldr r0,[r4,#0x4c]")
    expect(0x400710A4, 0xE5903000, "ldr r3,[r0] (deref decoded target)")
    out["element_reader"] = 0x40070E8C
    out["deref_site"] = 0x400710A4
    # the 1431.0 double is loaded by a VFP vldr (U=1, double) and used as divisor
    expect(0x4090CFD4, 0xED9F6B63, "vldr d6,[pc,#0x18c] -> 0x4090D168 (1431.0)")
    u, pool = a32_vldr_dbl(0xED9F6B63, 0x4090CFD4)
    if (u, pool) != (1, 0x4090D168):
        fail("1431.0 vldr decode: %r" % ((u, pool),))
    out["dbl_1431_load"] = {"site": 0x4090CFD4, "U": 1, "pool": 0x4090D168}
    return out


def selftest(s):
    checks = 0

    def eq(g, w, l):
        nonlocal checks
        checks += 1
        if g != w:
            fail("selftest %s: %r != %r" % (l, g, w))

    # T32 MOVW/MOVT controls: movw r0,#0x1234 ; movt r0,#0x5678
    # movw r0,#0x1234: hw1=0xF241? compute: imm16=0x1234 -> imm4=1,i=0,imm3=2,imm8=0x34
    # hw1 = 0xFA40 | (i<<10) | imm4 = 0xFA40|0x1 = 0xFA41 ; hw2 = (imm3<<12)|(rd<<8)|imm8 = 0x2034
    eq(t32_mov16(0xFA41, 0x2034), ("movw", 0, 0x1234), "T32 movw split")
    # movt r0,#0x5678: imm4=5,i=0,imm3=6,imm8=0x78 ; hw1=0xFAC0|5=0xFAC5 ; hw2=0x6078
    eq(t32_mov16(0xFAC5, 0x6078), ("movt", 0, 0x5678), "T32 movt split")
    eq(t32_mov16(0xFA41, 0xA034), None, "T32 hw2 bit15 set rejected")
    # T32 LDR literal: ldr r0,[pc,#0] at 0x40000000 -> pool 0x40000004
    eq(t32_ldr_lit(0x4800, 0x40000000), (0, 0x40000004), "T32 ldr-lit")
    # T32 ADR: add r0,pc,#0 -> (0x40000000+4)&~3 = 0x40000004
    eq(t32_adr(0xA000, 0x40000000), (0, 0x40000004), "T32 adr add")
    eq(t32_adr(0xA800, 0x40000000), (0, 0x40000004), "T32 adr sub")
    # A32 controls reused
    eq(xhalf.branch_target(0xEAFFE716, 0x4020F76C), 0x402093CC, "A32 B")
    eq(a32_adr(0xE28F0C01, 0x40000000), 0x40000108, "A32 adr")
    # double decode control
    eq(struct.unpack("<d", struct.pack("<II", 0, 0x40965C00))[0], 1431.0,
       "double 1431.0")
    # window containment end-exclusive
    eq(in_win(0x4098B200, RESOURCE), False, "resource end exclusive")
    eq(in_win(0x4093E000, RESOURCE), True, "resource start inclusive")
    # relative-offset decode controls (bit30 -> bit31 sign extension)
    eq(sym_offset(0x4096D850, 0x7F6DBE58), (0x400496A8, -9585064), "sym neg offset")
    eq(sym_offset(0x40000000, 0x00000008), (0x40000008, 8), "sym pos offset")
    eq(sym_offset(0x40000000, 0x40000000), (0x00000000, -0x40000000), "sym bit30 sign")
    # VLDR double PC-relative control
    eq(a32_vldr_dbl(0xED9F6B63, 0x4090CFD4), (1, 0x4090D168), "vldr 1431.0")
    eq(a32_vldr_dbl(0xED9F5B55, 0x4090D04C), (1, 0x4090D1A8), "vldr 166.0")
    eq(a32_vldr_dbl(0xE59F315C, 0x40000674), None, "A32 LDR not vldr")
    pins(s)
    idx = xhalf.FunctionIndex()
    sym = symbol_table_analysis(s, idx)
    eq(sym["elements"], 15156, "symbol element count")
    eq(sym["max_target"], 0x4093C290, "symbol max target")
    eq(sym["targets_in_cave"], 0, "no symbol target in cave")
    eq(sym["all_offsets_negative"], True, "all symbol offsets negative")
    eq(sym["fun_4093dad4_is_target"], False, "FUN_4093dad4 not a target")
    print("selftest: %d checks PASS" % checks)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    s = xhalf.load_slice("app")
    idx_path = ROOT / xhalf.INDEX_RELPATH
    if hashlib.sha256(idx_path.read_bytes()).hexdigest() != INDEX_SHA256:
        fail("index SHA-256 mismatch")
    if args.selftest:
        selftest(s)
        return
    blob = s.read(0, s.size)
    windows = {"resource": RESOURCE, "dblpool": DBLPOOL, "cave": CAVE}
    hits = census(blob, windows)
    vl = vldr_census(blob, windows)
    idx = xhalf.FunctionIndex()
    sym = symbol_table_analysis(s, idx)
    p = pins(s)
    # fail-closed assertions on the resolved bounds
    if sym["targets_in_cave"] != 0:
        fail("symbol table reaches the cave: %d targets" % sym["targets_in_cave"])
    if sym["max_target"] >= CAVE[0]:
        fail("symbol max target 0x%08X >= cave start" % sym["max_target"])
    if not sym["all_offsets_negative"]:
        fail("symbol offsets not all negative (interpretation changed)")
    if any(v["U"] != 1 or not v["dbl_aligned"] for v in vl["dblpool"]):
        fail("double pool has a non-forward or misaligned vldr")
    summary = {
        "artifact": {"path": xhalf.APP_RELPATH, "sha256": s.sha256, "size": s.size},
        "windows": {k: list(v) for k, v in windows.items()},
        "pins": p,
        "counts": {name: {k: len(v) for k, v in cls.items()}
                   for name, cls in hits.items()},
        "vldr_counts": {name: len(v) for name, v in vl.items()},
        "vldr_hits": vl,
        "symbol_table": sym,
        "hits": hits,
    }
    if args.json:
        print(json.dumps(summary, indent=1, sort_keys=True))
        return
    print("# T-471 region reader census — slice %s VERIFIED" % s.sha256[:12])
    print("# symbol table: %d elements, targets [0x%08X,0x%08X], in-cave %d, "
          "max-target fn %s, cave_start-max=0x%X"
          % (sym["elements"], sym["min_target"], sym["max_target"],
             sym["targets_in_cave"], sym["max_target_function"],
             sym["cave_start_minus_max_target"]))
    print("# double-pool vldr loads: %d (all U=1, 8-aligned)" % len(vl["dblpool"]))
    for name, cls in hits.items():
        al = [r for r in cls["R"] if r["at"] % 4 == 0]
        print("== window %s %s ==  R aligned %d / unaligned %d ; A %d M %d N %d T %d"
              % (name, [hex(x) for x in windows[name]], len(al),
                 len(cls["R"]) - len(al), len(cls["A"]), len(cls["M"]),
                 len(cls["N"]), len(cls["T"])))
        for r in al:
            print("    R-aligned at 0x%08X value 0x%08X" % (r["at"], r["value"]))


if __name__ == "__main__":
    main()