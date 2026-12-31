#!/usr/bin/env python3
"""T-471 — deterministic .text code-cave scan over the 2.00 APP slice.

Question: find a >=256 B padding-like run strictly inside the loaded code
region [0x40001820, 0x40D5EFD0) (CodeSentry region 0 / the owner's ".text"
constraint) that is unreferenced by any PC-relative access, pointer word,
or direct branch, is outside every indexed function, survives the boot
accept-tail zero/copy loops, and is within ARM B reach of the C1 site
0x4020F76C and of 0x402093CC / 0x405621D4.

Read-only, fail-closed:
  * slice loaded through xhalf.load_slice("app") (size + SHA-256 pinned);
  * function index SHA-256 verified against scripts/analysis/INDEX.md;
  * every boot-lifetime constant below is re-read from the slice and
    asserted against the instruction words actually decoded for T-471
    (a mismatch aborts; nothing is inherited silently).

Census scope (all aligned A32 word positions of the WHOLE slice, plus a
raw 32-bit LE word scan at EVERY byte offset):
  1. B / BL / BLX(imm) targets landing inside a candidate;
  2. LDR-literal (word form, P=1, W=0, B=0, I=0, Rn=PC, both U) pool slots;
  3. LDRD/STRD-literal (P=1, W=0, I=1, Rn=PC, bits 7:4 = 1SH1) pool slots
     (both words of the pair);
  4. ADR / ADD Rd,pc,#imm / SUB Rd,pc,#imm resolved values;
  5. MOVW/MOVT adjacent pairs (both orders) and near-pairs (complementary
     half within 4 words, same Rd, NO clobber check — weak class);
  6. raw 32-bit LE words equal to any byte address inside a candidate, or
     to such an address |1 (Thumb bit), aligned AND unaligned positions;
  7. function-index callees (direct BL/BLX edges) landing inside.

Known blind spots (stated, not hidden): Thumb instruction decoding is NOT
performed (the region is working-interpreted A32; a Thumb-mode reader or
branch is invisible to classes 1-5, partially covered by class 6's |1);
register-offset PC-relative forms, computed addresses (base+index), non-
adjacent MOVW/MOVT beyond the 4-word window, indirect stores, DMA and
other boot stages / other cores are not covered.  "0 hits" is scoped to
this census, never "never referenced".

Usage:
  .venv/bin/python3 scripts/disassembly/t471_text_cave_scan.py [--json]
  .venv/bin/python3 scripts/disassembly/t471_text_cave_scan.py --selftest
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "analysis"))
import xhalf  # noqa: E402

# --------------------------------------------------------------------------
# Pins and constraints (T-471 task statement; INDEX.md)
# --------------------------------------------------------------------------
INDEX_SHA256 = "4e66c224f1f37037aa60840f5462fe8482c3a787cdec269b96ea1c74ef38a4e9"
TEXT_START = 0x40001820          # inclusive (CodeSentry region 0 base, F119)
TEXT_END = 0x40D5EFD0            # exclusive (region 0 limit, live-corrected)
MIN_RUN_WORDS = 16               # 64 B inventory floor
NEED_BYTES = 212                 # C1 cave (53 A32 words, T-455 rev)
WANT_BYTES = 256                 # task target
PAD_WORDS = {0x00000000, 0xE1A00000, 0xE320F000}  # zero / ARM NOP / NOP hint
SITE_VA = 0x4020F76C             # C1 trampoline site
STOCK_TAIL_VA = 0x402093CC       # stock fallback target
PB_DRAW_VA = 0x405621D4          # PB_DrawFilmSimuFilter
BSS_START = 0x40E37C00           # re-derived below from t[7]
BSS_END = 0x40E68880             # re-derived below from align64(t[11])

VA = xhalf.VA_BASE


def off(va: int) -> int:
    return va - VA


def fail(msg: str) -> None:
    print("FATAL: " + msg, file=sys.stderr)
    sys.exit(1)


# --------------------------------------------------------------------------
# Decoder helpers (pure; cross-checked in --selftest)
# --------------------------------------------------------------------------
def rot_imm(word: int) -> int:
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8


def adr_value(word: int, va: int) -> int | None:
    """ADD/SUB Rd,PC,#imm (ADR).  cond!=F, 27:26=00, I=1, op in {ADD,SUB}."""
    if (word >> 28) == 0xF:
        return None
    if (word >> 26) & 3:
        return None
    if not (word >> 25) & 1:
        return None
    op = (word >> 21) & 0xF
    if op not in (0x4, 0x2):          # ADD / SUB
        return None
    if ((word >> 16) & 0xF) != 0xF:   # Rn != PC
        return None
    v = rot_imm(word)
    return (va + 8 + (v if op == 0x4 else -v)) & 0xFFFFFFFF


def ldrd_literal_pool(word: int, va: int) -> int | None:
    """LDRD/STRD literal: cond!=F, 27:25=000, P=1, I=1, W=0, Rn=PC,
    bits 7:4 = 1101 (S=1, H=0 — the doubleword class; 1011 is LDRH/STRH,
    1111 is LDRSB/LDRSH).  L=1 (LDRD) or L=0 (STRD).  Returns pool base."""
    if (word >> 28) == 0xF:
        return None
    if (word & 0x0F7F00F0) not in (0x015F00D0, 0x014F00D0):
        return None
    imm8 = ((word >> 4) & 0xF0) | (word & 0xF)
    return va + 8 + (imm8 if (word >> 23) & 1 else -imm8)


def mov16(word: int) -> tuple[str, int, int] | None:
    if (word >> 28) == 0xF:
        return None
    if (word >> 24) & 0xF != 0x3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    return ("movw" if op == 0 else "movt", (word >> 12) & 0xF,
            (((word >> 16) & 0xF) << 12) | (word & 0xFFF))


def in_runs(addr: int, starts: list[int], ends: list[int]) -> int:
    """Index of the run containing addr, else -1."""
    i = bisect.bisect_right(starts, addr) - 1
    if i >= 0 and addr < ends[i]:
        return i
    return -1


# --------------------------------------------------------------------------
# Step 1 — candidate inventory
# --------------------------------------------------------------------------
def inventory(blob: bytes) -> list[dict]:
    lo, hi = off(TEXT_START), off(TEXT_END)
    n = (hi - lo) // 4
    words = struct.unpack_from("<%dI" % n, blob, lo)
    runs = []
    i = 0
    while i < n:
        w = words[i]
        if w in PAD_WORDS:
            j = i
            while j < n and words[j] in PAD_WORDS:
                j += 1
            if j - i >= MIN_RUN_WORDS:
                hist = {}
                for k in range(i, j):
                    hist[words[k]] = hist.get(words[k], 0) + 1
                runs.append({
                    "start": VA + lo + 4 * i, "end": VA + lo + 4 * j,
                    "kind": "padmix",
                    "fill": {("0x%08X" % v): c for v, c in sorted(hist.items())},
                })
            i = j
        else:
            j = i
            while j < n and words[j] == w:
                j += 1
            if j - i >= MIN_RUN_WORDS:
                runs.append({
                    "start": VA + lo + 4 * i, "end": VA + lo + 4 * j,
                    "kind": "const", "fill": {"0x%08X" % w: j - i},
                })
            i = j if j > i + 1 else i + 1
    runs.sort(key=lambda r: r["start"])
    return runs


# --------------------------------------------------------------------------
# Step 2 — full-slice reference census
# --------------------------------------------------------------------------
def census(blob: bytes, runs: list[dict]) -> dict:
    size = len(blob)
    starts = [r["start"] for r in runs]
    ends = [r["end"] for r in runs]
    # byte-address set incl. Thumb bit, for the raw pointer scan
    addrset = set()
    for r in runs:
        for a in range(r["start"], r["end"]):
            addrset.add(a)
            addrset.add(a | 1)

    per = [{k: [] for k in ("branch", "ldr_lit", "ldrd_lit", "adr",
                            "mov_pair", "mov_near", "ptr_aligned",
                            "ptr_unaligned", "index_callee")} for r in runs]
    ldr_sites = []          # (site_va, pool_va) for pool-end computation
    counts = {"words_scanned": 0, "branch_sites": 0, "ldr_lit_sites": 0,
              "ldrd_lit_sites": 0, "adr_sites": 0, "movw": 0, "movt": 0}

    n = size // 4
    words = struct.unpack_from("<%dI" % n, blob, 0)
    prev_mov = None         # (kind, rd, imm16, va) of previous word
    recent_movw = {}        # rd -> (imm16, va) within last 4 words (weak)
    for i in range(n):
        w = words[i]
        va = VA + 4 * i
        counts["words_scanned"] += 1

        # --- branches (B/BL/BLX imm) ---
        if ((w >> 25) & 7) == 5:
            counts["branch_sites"] += 1
            t = xhalf.branch_target(w, va)
            k = in_runs(t, starts, ends)
            if k >= 0:
                per[k]["branch"].append({"site": va, "word": w, "target": t})

        # --- LDR literal ---
        f = xhalf._ldr_literal_fields(w, va)
        if f is not None:
            counts["ldr_lit_sites"] += 1
            rt, pool = f
            ldr_sites.append((va, pool))
            k = in_runs(pool, starts, ends)
            if k >= 0:
                per[k]["ldr_lit"].append({"site": va, "rt": rt, "pool": pool})

        # --- LDRD/STRD literal ---
        p = ldrd_literal_pool(w, va)
        if p is not None:
            counts["ldrd_lit_sites"] += 1
            for slot in (p, p + 4):
                k = in_runs(slot, starts, ends)
                if k >= 0:
                    per[k]["ldrd_lit"].append({"site": va, "pool": p, "slot": slot})

        # --- ADR / ADD/SUB Rd,pc,#imm ---
        v = adr_value(w, va)
        if v is not None:
            counts["adr_sites"] += 1
            k = in_runs(v, starts, ends)
            if k >= 0:
                per[k]["adr"].append({"site": va, "word": w, "value": v})

        # --- MOVW/MOVT pairs ---
        m = mov16(w)
        if m is not None:
            kind, rd, imm16 = m
            counts[kind] += 1
            if prev_mov is not None:
                pk, prd, pimm, pva = prev_mov
                if prd == rd and pk != kind and pva == va - 4:
                    val = (pimm | (imm16 << 16)) if kind == "movt" else (imm16 | (pimm << 16))
                    k = in_runs(val, starts, ends)
                    if k >= 0:
                        per[k]["mov_pair"].append({"site": pva, "value": val, "rd": rd})
            # weak near-pair: complementary half within previous 4 words
            if kind == "movt":
                ent = recent_movw.get(rd)
                if ent is not None and ent[1] != va - 4 and va - ent[1] <= 16:
                    val = ent[0] | (imm16 << 16)
                    k = in_runs(val, starts, ends)
                    if k >= 0:
                        per[k]["mov_near"].append({"movw": ent[1], "movt": va, "value": val})
            recent_movw = {r2: e for r2, e in recent_movw.items() if va - e[1] <= 16}
            if kind == "movw":
                recent_movw[rd] = (imm16, va)
            prev_mov = (kind, rd, imm16, va)
        else:
            prev_mov = None

        # --- raw pointer word (aligned) ---
        if w in addrset:
            k = in_runs(w, starts, ends)
            if k < 0:
                k = in_runs(w & ~1, starts, ends)
            if k >= 0:
                per[k]["ptr_aligned"].append({"at": va, "value": w})

    # --- raw pointer words at unaligned byte offsets ---
    unpack = struct.unpack_from
    for pos in range(0, size - 3):
        if pos % 4 == 0:
            continue
        v = unpack("<I", blob, pos)[0]
        if v in addrset:
            base = v & ~1
            k = in_runs(base, starts, ends)
            if k < 0:
                k = in_runs(v, starts, ends)
            if k >= 0:
                per[k]["ptr_unaligned"].append({"at": VA + pos, "value": v})

    return {"per": per, "ldr_sites": ldr_sites, "counts": counts}


# --------------------------------------------------------------------------
# Step 3 — function-index coverage
# --------------------------------------------------------------------------
def index_coverage(idx: xhalf.FunctionIndex, runs: list[dict],
                   ldr_sites: list[tuple[int, int]]) -> list[dict]:
    recs = idx.all()
    ranges = []
    for r in recs:
        for s, e in r["ranges"]:
            ranges.append((s, e, r))
    ranges.sort(key=lambda t: t[0])
    rstarts = [t[0] for t in ranges]
    out = []
    for r in runs:
        a, b = r["start"], r["end"]
        overlap = []
        prev = None
        foll = None
        for s, e, rec in ranges:
            if s < b and e > a:
                overlap.append(rec)
            if e <= a and (prev is None or e > prev[1]):
                prev = (rec, e)
            if s >= b and (foll is None or s < foll[1]):
                foll = (rec, s)
        # preceding function's literal-pool end: max pool slot referenced
        # from inside any of its ranges (LDR-literal census sites)
        pool_end = None
        if prev is not None:
            pr = prev[0]
            for site, pool in ldr_sites:
                if any(s <= site < e for s, e in pr["ranges"]):
                    if pool_end is None or pool + 4 > pool_end:
                        pool_end = pool + 4
        callees_in = []
        for rec in recs:
            for c in rec["callees"]:
                if a <= c < b:
                    callees_in.append({"from": rec["va"], "target": c})
        out.append({
            "overlap_count": len(overlap),
            "overlap_names": sorted({x["name"] for x in overlap})[:8],
            "prev_name": prev[0]["name"] if prev else None,
            "prev_va": prev[0]["va"] if prev else None,
            "prev_end": prev[1] if prev else None,
            "prev_pool_end": pool_end,
            "next_name": foll[0]["name"] if foll else None,
            "next_va": foll[1] if foll else None,
            "index_callees_inside": callees_in,
        })
    return out


# --------------------------------------------------------------------------
# Step 4 — boot-time lifetime census (accept tail), re-derived from bytes
# --------------------------------------------------------------------------
def boot_lifetime(s: xhalf.Slice) -> dict:
    """Decode-assert the accept tail and compute every copy/zero range.

    Word pins below were decoded for T-471 from the hash-verified slice;
    each is re-read here and a mismatch aborts (fail-closed, not inherited).
    """
    def u32(va):
        return s.read_u32(off(va))

    pins = {
        # loop 1 setup (0x400005F0..0x400005FC) and body
        0x400005F0: 0xE3A03000, 0x400005F4: 0xE59F11B0, 0x400005F8: 0xE59F21A4,
        0x400005FC: 0xE59FE1CC,
        0x40000600: 0xEA000002, 0x40000604: 0xE79E0003, 0x40000608: 0xE7830001,
        0x4000060C: 0xE2833004, 0x40000610: 0xE083C001, 0x40000614: 0xE15C0002,
        0x4000061C: 0x1AFFFFF8,
        # loop 2
        0x40000640: 0xE3A03000, 0x40000644: 0xE59F1168, 0x40000648: 0xE59F0160,
        0x40000650: 0xE7942003, 0x40000654: 0xE7832001, 0x40000658: 0xE2833004,
        0x4000065C: 0xE0832001, 0x40000660: 0xE1520000, 0x40000664: 0x1AFFFFF9,
        # loop 3 (zero fill)
        0x40000668: 0xEA000001, 0x4000066C: 0xE4821004, 0x40000670: 0xEA000001,
        0x40000674: 0xE59F315C, 0x40000678: 0xE3A01000, 0x4000067C: 0xE1520003,
        0x40000680: 0x1AFFFFF9,
        # loop 4 (.bss zeroing)
        0x40000684: 0xE59F210C, 0x40000688: 0xE592301C, 0x4000068C: 0xE592202C,
        0x40000690: 0xE282203F, 0x40000694: 0xE3C2203F, 0x40000698: 0xE1520003,
        0x4000069C: 0x9A000020, 0x400006A0: 0xE2821101, 0x400006A4: 0xE2833101,
        0x400006A8: 0xE3A02000, 0x400006AC: 0xE4832010, 0x400006B0: 0xE1530001,
        0x400006B4: 0xE503200C, 0x400006B8: 0xE5032008, 0x400006BC: 0xE5032004,
        0x400006C0: 0x1AFFFFF9, 0x400006C4: 0xEA000016,
        # handoff
        0x40000760: 0xE3A03101, 0x40000764: 0xEA000008, 0x4000078C: 0xE12FFF33,
    }
    for va, want in pins.items():
        got = u32(va)
        if got != want:
            fail("accept-tail word pin mismatch at 0x%08X: want 0x%08X got 0x%08X"
                 % (va, want, got))

    # literal pools feeding the loops (re-read)
    pool = {va: u32(va) for va in (
        0x40000798, 0x400007A4, 0x400007A8, 0x400007AC, 0x400007B0,
        0x400007B4, 0x400007D0, 0x400007D4, 0x400007D8, 0x400007E8)}
    want_pool = {
        0x40000798: 0x40000B00, 0x400007A4: 0x3F000674, 0x400007A8: 0x00E37DFF,
        0x400007AC: 0x3F000000, 0x400007B0: 0x3F00E000, 0x400007B4: 0x3F00E000,
        0x400007D0: 0x40E37C00, 0x400007D4: 0x00000B34, 0x400007D8: 0x3F00E700,
        0x400007E8: 0x00000788}
    for va, want in want_pool.items():
        if pool[va] != want:
            fail("accept-tail pool mismatch at 0x%08X: want 0x%08X got 0x%08X"
                 % (va, want, pool[va]))

    tbase = pool[0x40000798]
    t7 = s.read_u32(off(tbase) + 0x1C)
    t11 = s.read_u32(off(tbase) + 0x2C)
    bss_start = VA + t7
    bss_end = VA + ((t11 + 0x3F) & ~0x3F)
    if (bss_start, bss_end) != (BSS_START, BSS_END):
        fail("bss bounds re-derivation mismatch: [0x%08X,0x%08X)" % (bss_start, bss_end))

    # loop 1: src = lr + r3 = 0x40E37C00 + r3 ; dst = r1 + r3 = 0x3F000000 + r3
    # until dst == r2 = 0x3F000674  (the "0x674 B bootstrap copy")
    l1_src = (pool[0x400007D0], pool[0x400007D0] + (pool[0x400007A4] - pool[0x400007AC]))
    l1_dst = (pool[0x400007AC], pool[0x400007A4])
    # loop 2: src = r4 = 0x40E37C00 + ((0x3F000674-0x3F000000)&~3) = 0x40E38274
    # dst = r1 = 0x3F00E000 until dst == r0 = 0x3F00E000  -> ZERO length in stock
    l2_src_base = pool[0x400007D0] + ((pool[0x400007A4] - pool[0x400007AC]) & ~3)
    l2_dst = (pool[0x400007B4], pool[0x400007B0])
    # loop 3: zero from r2 (= loop-2 dst end) to [0x400007D8]
    l3_dst = (pool[0x400007B0], pool[0x400007D8])
    # loop 4: .bss
    l4_dst = (bss_start, bss_end)

    loops = [
        {"name": "bootstrap copy (0x674 B)", "src": l1_src, "dst": l1_dst,
         "writes_image_region": False},
        {"name": "second copy (zero-length in stock)", "src": (l2_src_base, l2_src_base),
         "dst": l2_dst, "writes_image_region": False},
        {"name": "zero fill 0x3F00E000..0x3F00E700", "src": None, "dst": l3_dst,
         "writes_image_region": False},
        {"name": ".bss zeroing", "src": None, "dst": l4_dst,
         "writes_image_region": True},
    ]
    for lp in loops:
        d0, d1 = lp["dst"]
        if d0 < VA + s.size and d1 > VA:      # intersects the loaded APP VA span?
            lp["intersects_loaded_span"] = True
        else:
            lp["intersects_loaded_span"] = False
    return {"loops": loops, "bss": [bss_start, bss_end],
            "bootstrap_copy_end_src": l1_src[1],
            "handoff": "0x4000078C blx r3 (r3=0x40000000); ROM 0x788 flush precedes"}


# --------------------------------------------------------------------------
# Step 5 — stage-sum coverage (thrMboot table consumption, re-derived)
# --------------------------------------------------------------------------
def stage_coverage(s: xhalf.Slice) -> dict:
    def u32(va):
        return s.read_u32(off(va))

    # pins: thrMboot reads rows with a 4-word stride from r5 (table base),
    # fields +0x20/+0x24/+0x28/+0x2C; expected pointer starts at
    # table + t[0]*5 words and advances 1 word per stage; r5 += 0x10/iter.
    pins = {
        0x4000F06C: 0xE59F5300,   # ldr r5,[pc,#0x300] -> 0x40000B00
        0x4000F0D0: 0xE0833103,   # add r3,r3,r3,lsl#2  (t[0]*5)
        0x4000F0D4: 0xE0855103,   # add r5,r5,r3,lsl#2  (expected ptr base)
        0x4000F168: 0xE5953020,   # ldr r3,[r5,#0x20]   A end
        0x4000F16C: 0xE595B02C,   # ldr fp,[r5,#0x2c]   D end raw
        0x4000F174: 0xE5953024,   # ldr r3,[r5,#0x24]   B end
        0x4000F184: 0xE5953028,   # ldr r3,[r5,#0x28]   C end
        0x4000F23C: 0xE593001C,   # ldr r0,[r3,#0x1c]   expected word
        0x4000F2F8: 0xE2833004,   # add r3,r3,#4        expected ptr += 1 word
        0x4000F304: 0xE2855010,   # add r5,r5,#0x10     row stride 4 words
        0x4000F0A0: 0xE3A03C02,   # mov r3,#0x200       sector size
        0x4000F0A4: 0xE712F312,   # sdiv r2,r2,r3       hole start /0x200
    }
    for va, want in pins.items():
        got = u32(va)
        if got != want:
            fail("thrMboot word pin mismatch at 0x%08X: want 0x%08X got 0x%08X"
                 % (va, want, got))
    if u32(0x4000F374) != 0x40000B00:
        fail("thrMboot table-base pool changed")

    t = [u32(0x40000B00 + 4 * k) for k in range(43)]
    if t[0] != 6 or t[1] != 0x98400500:
        fail("stage table header changed: count=%d mask=0x%08X" % (t[0], t[1]))
    bits = [b for b in range(32) if t[1] >> b & 1]
    stages = [b + 1 for b in bits]
    if stages != [9, 11, 23, 28, 29, 32]:
        fail("stage set changed: %r" % stages)

    hole_start = (u32(0x4000F378) // 0x200) * 0x200
    hole_end = (u32(0x4000F37C) // 0x200) * 0x200

    a_start, b_start, c_start = t[8] * 0x200, t[9] * 0x200, t[10] * 0x200
    d_start = (t[11] + 0x3F) & ~0x3F
    rows = []
    for k in range(6):
        # iteration k reads words 8+4k .. 11+4k (stage 9: t[8..11], all
        # equal to the chained starts -> empty ranges; entry sum is the
        # loader's, compared against t[37]).
        a_end = t[8 + 4 * k] * 0x200
        b_end = t[9 + 4 * k] * 0x200
        c_end = t[10 + 4 * k] * 0x200
        d_end = (t[11 + 4 * k] + 0x3F) & ~0x3F
        rows.append({
            "stage": stages[k], "expected_word_va": 0x40000B94 + 4 * k,
            "expected": t[37 + k],
            "A": [a_start, a_end], "B": [b_start, b_end],
            "C": [c_start, c_end], "D": [d_start, d_end],
            "hole": [hole_start, hole_end] if stages[k] == 11 else None,
        })
        a_start, b_start, c_start, d_start = a_end, b_end, c_end, d_end

    # spot re-derivation: stage-11 byte-add over the in-slice ranges must
    # equal the table word 0xBDE6.  A/B/C are SECTOR ranges (x0x200) — the
    # B/C arguments go through the same sector-based hook+8 as A; the hole
    # is byte-based; the D band lies beyond the slice (contributes 0 mod
    # 2^16, consistent with T-468's exact absolute reproduction).
    r11 = rows[1]
    total = 0
    for rng in (r11["A"], r11["B"], r11["C"], r11["hole"]):
        a, b = rng
        if b > s.size:
            fail("stage-11 in-slice range exceeds slice: [0x%X,0x%X)" % (a, b))
        total += sum(s.read(a, b - a))
    spot = total & 0xFFFF
    if spot != r11["expected"]:
        fail("stage-11 spot sum 0x%04X != table 0x%04X — range derivation wrong"
             % (spot, r11["expected"]))
    return {"stages": rows, "hole": [hole_start, hole_end],
            "stage11_spot_sum": spot,
            "note_D": "D bands start at image 0x%X (beyond slice 0x%X); their "
                      "content is not in the pinned artifact" % (rows[0]["D"][0], s.size)}


def coverage_of(rng_list: list, a: int, b: int) -> list[str]:
    hits = []
    for row in rng_list:
        for name in ("A", "B", "C", "D"):
            x, y = row[name]
            if x < b and y > a:
                hits.append("stage%d.%s" % (row["stage"], name))
        if row["hole"]:
            x, y = row["hole"]
            if x < b and y > a:
                hits.append("stage11.hole")
    return hits


# --------------------------------------------------------------------------
# Step 6 — reachability
# --------------------------------------------------------------------------
def reach(site: int, target: int) -> dict:
    delta = target - (site + 8)
    return {"from": site, "to": target, "delta": delta,
            "ok": -0x2000000 <= delta <= 0x1FFFFFC}


# --------------------------------------------------------------------------
# Selftest: decoder controls + address/base mutants (must bite)
# --------------------------------------------------------------------------
def selftest(s: xhalf.Slice) -> None:
    checks = 0

    def eq(got, want, label):
        nonlocal checks
        checks += 1
        if got != want:
            fail("selftest %s: got %r want %r" % (label, got, want))

    # known words from the validated record
    eq(xhalf.branch_target(0xEAFFE716, 0x4020F76C), 0x402093CC, "stock site B")
    eq(xhalf.branch_target(0xEA30A2C0, 0x4020F76C), 0x40E38274, "old trampoline B")
    eq(xhalf.branch_target(0xFA000001, 0x40000000), 0x4000000C, "BLX H=1")
    eq(xhalf._ldr_literal_fields(0xE59F315C, 0x40000674)[1], 0x400007D8, "LDR-lit pool")
    # LDRD-literal control: ldrd r0,r1,[pc,#-0x54] = 0xE15F05D4
    w = 0xE15F05D4
    imm8 = ((w >> 4) & 0xF0) | (w & 0xF)
    eq(imm8, 0x54, "ldrd imm8 split")
    eq(ldrd_literal_pool(w, 0x400007F8), 0x400007AC, "ldrd pool U=0")
    eq(ldrd_literal_pool(0xE1D305B4, 0x400007F8), None, "Rn=r3 is not literal")
    eq(ldrd_literal_pool(0xE1D300B0, 0x40000000), None, "LDRH class excluded")
    # ADR control: add r0, pc, #0x100 at 0x40000000
    eq(adr_value(0xE28F0C01, 0x40000000), 0x40000108, "ADD r0,pc,#0x100")
    eq(adr_value(0xE24F0C01, 0x40000000), 0x3FFFFF08, "SUB r0,pc,#0x100")
    # mov16 control
    eq(mov16(0xE3082274), ("movw", 2, 0x8274), "movw split")
    eq(mov16(0xE34420E3), ("movt", 2, 0x40E3), "movt split")

    # address/base mutant gate: the boot-lifetime and stage checks must FAIL
    # when the compared ADDRESS/BASE is mutated (not only a branch).
    blob = s.read(0, s.size)
    runs = inventory(blob)
    if not runs:
        fail("selftest: no runs found")
    # mutant 1: shift the .bss end table word by +0x40 -> bounds re-derivation
    # must disagree with the pinned constants (check the arithmetic directly)
    t11 = s.read_u32(0xB2C)
    mut_end = VA + ((t11 + 0x40 + 0x3F) & ~0x3F)
    eq(mut_end != BSS_END, True, "bss-end address mutant bites")
    # mutant 2: shift a stage row's A-end sector by +1 -> stage-11 spot sum
    # must move off 0xBDE6 (B/C sector-based, hole byte-based)
    a_end_mut = (s.read_u32(0xB30) + 1) * 0x200
    tot = sum(s.read(0x5CC * 0x200, a_end_mut - 0x5CC * 0x200))
    tot += sum(s.read(0x5770 * 0x200, (0x5791 - 0x5770) * 0x200))
    tot += sum(s.read(0x6B32 * 0x200, (0x6B65 - 0x6B32) * 0x200))
    tot += sum(s.read(0x98B200, 0xADA200 - 0x98B200))
    eq(tot & 0xFFFF != 0xBDE6, True, "stage-11 A-end address mutant bites")
    # mutant 3: census run containment — an address 4 bytes past a run end
    # must NOT be contained (end-exclusive boundary check)
    starts = [r["start"] for r in runs]
    ends = [r["end"] for r in runs]
    eq(in_runs(ends[0], starts, ends), -1, "end-exclusive boundary")
    eq(in_runs(ends[0] - 4, starts, ends), 0, "last word contained")

    # ledger + stage coverage, and mutants on them
    idx = xhalf.FunctionIndex()
    cen = census(blob, runs)
    stages = stage_coverage(s)
    led = ledger(s, idx, runs, cen)
    eq(led["wav1"]["data"], [0x40AD1AEC, 0x40ADA26E], "WAV1 data range")
    eq(led["wav2"]["data"], [0x40AB232C, 0x40AB2A20], "WAV2 data range")
    # lead correction 2026-12-30: raw literal 0xADA280 truncates under sdiv
    eq(stages["hole"], [0x98B200, 0xADA200], "hole end truncation (0x56D1<<9)")
    # mutant 4 (address/base): WAV data size +4 moves the data end — the
    # containment verdict for an interior run must change
    mut_end = 0x40AD1AEC + (s.read_u32(0xAD1AE8) + 4)
    eq(mut_end != led["wav1"]["data"][1], True, "WAV size mutant bites")
    # mutant 5 (address/base): stage coverage must be computed on image
    # OFFSETS, not VAs — the VA form misses the hole (the T-471 first-pass bug)
    cov_off = coverage_of(stages["stages"], 0xAD2768, 0xAD3CD8)
    cov_va = coverage_of(stages["stages"], 0x40AD2768, 0x40AD3CD8)
    eq("stage11.hole" in cov_off, True, "offset-form coverage finds hole")
    eq(cov_va, [], "VA-form coverage mutant misses hole (translation matters)")
    # mutant 6: descriptor signature absent -> run not classified
    eq(0x40C6621C in led["descriptor_240B"]["runs"], True, "descriptor pin")
    print("selftest: %d checks PASS" % checks)


# --------------------------------------------------------------------------
# Step 7 — container / noise ledger (T-471 interpretation, pinned to bytes)
#
# The lexical census alone is NOT sufficient: a padding-like run can be
# read as data through its container's base (WAV chunk, descriptor table,
# zero entries of a live record table) without any pointer into the run.
# Every disqualification below is re-derived from asserted bytes.
# --------------------------------------------------------------------------
def ledger(s: xhalf.Slice, idx: xhalf.FunctionIndex, runs: list[dict],
           cen: dict) -> dict:
    def u32(va):
        return s.read_u32(off(va))

    def expect(va, want, label):
        got = u32(va)
        if got != want:
            fail("ledger pin %s at 0x%08X: want 0x%08X got 0x%08X"
                 % (label, va, want, got))

    out = {}

    # --- WAV 1: the AD "records" are ONE embedded RIFF WAVE file ----------
    expect(0x40AD1AC0, 0x46464952, "RIFF tag")          # "RIFF"
    expect(0x40AD1AC8, 0x45564157, "WAVE tag")          # "WAVE"
    expect(0x40AD1ACC, 0x20746D66, "fmt  tag")          # "fmt "
    expect(0x40AD1AD0, 0x00000010, "fmt chunk size 16")
    expect(0x40AD1AD4, 0x00010001, "PCM mono")
    expect(0x40AD1AD8, 0x0000BB80, "48000 Hz")
    expect(0x40AD1ADC, 0x00017700, "96000 B/s")
    expect(0x40AD1AE0, 0x00100002, "align 2 / 16-bit")
    expect(0x40AD1AE4, 0x61746164, "data tag")          # "data"
    riff_sz = u32(0x40AD1AC4)
    data_sz = u32(0x40AD1AE8)
    wav1_data = (0x40AD1AEC, 0x40AD1AEC + data_sz)
    if riff_sz != 0x87A6 or data_sz != 0x8782:
        fail("WAV1 sizes changed: riff 0x%X data 0x%X" % (riff_sz, data_sz))
    if wav1_data[1] != 0x40ADA26E:
        fail("WAV1 data end moved: 0x%08X" % wav1_data[1])
    out["wav1"] = {"header": 0x40AD1AC0, "data": list(wav1_data),
                   "format": "PCM mono 48 kHz 16-bit",
                   "disqualifies": "padmix runs inside the data chunk are "
                                   "audio silence, read end-to-end on playback"}

    # --- WAV 2 at 0x40AB2300 (after the AB zero-entry table) --------------
    expect(0x40AB2300, 0x46464952, "WAV2 RIFF")
    expect(0x40AB2308, 0x45564157, "WAV2 WAVE")
    expect(0x40AB2324, 0x61746164, "WAV2 data tag")
    expect(0x40AB2328, 0x000006F4, "WAV2 data size")
    wav2_data = (0x40AB232C, 0x40AB232C + u32(0x40AB2328))
    out["wav2"] = {"header": 0x40AB2300, "data": list(wav2_data)}

    # --- descriptor entries around the three 240 B runs --------------------
    # shared signature {base, handler1, handler2, arg} within 32 B before
    sig = struct.pack("<4I", 0x40C661B0, 0x407AE6B0, 0x407AE83C, 0x400ACB44)
    desc_runs = []
    for r in runs:
        if r["kind"] == "padmix" and r["end"] - r["start"] == 240:
            win = s.read(off(r["start"]) - 32, 32)
            if sig in win:
                desc_runs.append(r["start"])
    if sorted(desc_runs) != [0x40C6621C, 0x40C67644, 0x40C6888C]:
        fail("descriptor-signature runs changed: %r" % desc_runs)
    out["descriptor_240B"] = {
        "runs": desc_runs,
        "disqualifies": "zero reserved fields of fixed-size message/command "
                        "descriptors sharing base 0x40C661B0 and handlers "
                        "0x407AE6B0/0x407AE83C; read via table+index"}

    # --- AB runs are zero entries of a live 24-byte record table -----------
    rec = struct.pack("<6I", 0xEFED0000, 0xDFD9E428, 0xEFEDE428,
                      0x10130000, 0x20271BD8, 0x10131BD8)
    ab_runs = []
    for r in runs:
        if r["kind"] == "padmix" and r["start"] in (0x40AB0668, 0x40AB1868):
            before = s.read(off(r["start"]) - 24, 24)
            if before == rec:
                ab_runs.append(r["start"])
    if sorted(ab_runs) != [0x40AB0668, 0x40AB1868]:
        fail("AB record-table pattern changed: %r" % ab_runs)
    # run 0x40AB0668 ends mid-record: the next 3 words are the record tail
    expect(0x40AB10F4, 0x10130000, "AB tail w4")
    expect(0x40AB10F8, 0x20271BD8, "AB tail w5")
    expect(0x40AB10FC, 0x10131BD8, "AB tail w6")
    out["ab_zero_entries"] = {
        "runs": ab_runs, "record_bytes": 24,
        "disqualifies": "all-zero entries (and partial entries) of a live "
                        "fixed-record table; read via base+index"}

    # --- tail run 0x40D5DDA0: multiply-referenced buffer area --------------
    tail_vals = sorted({h["value"] for h in cen["per"][
        next(i for i, r in enumerate(runs) if r["start"] == 0x40D5DDA0)
    ]["ptr_aligned"]})
    if len(tail_vals) < 3:
        fail("tail-run pointer diversity changed: %r" % tail_vals)
    out["tail_run"] = {"start": 0x40D5DDA0, "referenced_values": tail_vals,
                       "disqualifies": "several distinct addresses inside the "
                                       "run are loaded from literal pools "
                                       "(0x4000DCBC/0x4000DD54/0x4000DDE4/...)"}

    # --- noise classification for the two surviving candidates -------------
    # cand1 0x4093DB1C: single branch-mask hit sits in unindexed data
    n1 = idx.by_addr(0x40BF48C0)
    if n1 is not None:
        fail("cand1 noise site became indexed: %s" % n1["name"])
    # cand2 0x40C1147C: branch-mask hit in unindexed data; the unaligned
    # pointer hit is a straddle of two real instructions
    n2 = idx.by_addr(0x40BF29CC)
    if n2 is not None:
        fail("cand2 noise site became indexed: %s" % n2["name"])
    expect(0x400478D0, 0x16EF4074, "straddle word A (uxtbne r4,r4)")
    expect(0x400478D4, 0x15C340C1, "straddle word B (strbne r4,[r3,#0xc1])")
    straddle = struct.unpack("<I", s.read(0x478D2, 4))[0]
    if straddle != 0x40C116EF:
        fail("straddle value changed: 0x%08X" % straddle)
    out["noise"] = {
        "cand1_branch_hit": {"site": 0x40BF48C0, "word": 0x8BF52591,
                             "class": "data-context lexical mask match"},
        "cand2_branch_hit": {"site": 0x40BF29CC, "word": 0xCA007AC6,
                             "class": "data-context lexical mask match"},
        "cand2_unaligned_hit": {"at": 0x400478D2, "value": 0x40C116EF,
                                "class": "straddle of two instruction words"},
    }

    # --- neighbourhood reference census for the survivors ------------------
    li = s._literal_index_build()
    win1 = [v for v in li if 0x4093D000 <= v < 0x40941000]
    if win1:
        fail("cand1 neighbourhood gained literal refs: %r" % win1[:8])
    win2 = [v for v in li if 0x40C1147C <= v < 0x40C118E0]
    if win2:
        fail("cand2 gap gained literal refs: %r" % win2[:8])
    if len(li.get(0x40C11440, [])) != 3 or len(li.get(0x40C118E0, [])) != 1:
        fail("cand2 boundary-string ref counts changed")
    out["survivor_negatives"] = {
        "cand1": "0 literal pool values in [0x4093D000,0x40941000) anywhere "
                 "in the slice; run is 1252 zero bytes after FUN_4093dad4's "
                 "epilogue (pop {r2-r8,lr}; bx lr) and last pool word "
                 "0x4093DB18 (=0x40E37BEC); ends at the 4 KiB boundary "
                 "0x4093E000 where a data table starts",
        "cand2": "0 literal pool values inside the gap; boundary strings "
                 "0x40C11440 (3 sites) and 0x40C118E0 (1 site) are "
                 "individually referenced; 281 zero words",
    }

    # --- entry-verifier sector budget = whole slice (mechanical pin) -------
    total = ((u32(0x400007A4) + u32(0x400007A8)) - u32(0x400007AC)) \
        + (u32(0x400007B0) - u32(0x400007B4))
    sectors = total // 0x200
    if sectors * 0x200 != s.size:
        fail("entry-verifier sector budget 0x%X != slice 0x%X"
             % (sectors * 0x200, s.size))
    out["entry_verifier_budget"] = {
        "total_bytes_expr": "([0x400007A4]+[0x400007A8]-[0x400007AC]) + "
                            "([0x400007B0]-[0x400007B4])",
        "sectors": sectors, "bytes": sectors * 0x200,
        "first_pair_sectors": [u32(0x40000B10), u32(0x40000B20)],
        "note": "pair-walk semantics per T-466/T-468 (verified there); the "
                "budget covers the whole loaded slice, so every in-slice "
                "cave is inside the entry sum's coverage; builder recomputes"}
    return out


def run_verdict(r: dict, led: dict) -> tuple[str, str]:
    """Final verdict combining census, container ledger and noise class."""
    a = r["start"]
    if r["kind"] != "padmix":
        return ("DATA-TABLE", "constant-fill structured data; presumed read "
                              "via base+index even with 0 direct refs")
    w1 = led["wav1"]["data"]
    w2 = led["wav2"]["data"]
    if w1[0] <= a < w1[1] or w2[0] <= a < w2[1]:
        return ("DISQUALIFIED", "inside an embedded RIFF WAVE data chunk "
                                "(audio silence; read end-to-end on playback)")
    if a in led["descriptor_240B"]["runs"]:
        return ("DISQUALIFIED", led["descriptor_240B"]["disqualifies"])
    if a in led["ab_zero_entries"]["runs"]:
        return ("DISQUALIFIED", led["ab_zero_entries"]["disqualifies"])
    if a == led["tail_run"]["start"]:
        return ("DISQUALIFIED", led["tail_run"]["disqualifies"])
    if r["bytes"] < NEED_BYTES:
        return ("TOO-SMALL", "<212 B; container analysis not performed; "
                           "census hits: %d" % sum(r["hits"].values()))
    hits = r["hits"]
    total = sum(hits.values())
    if total == 0:
        return ("CANDIDATE", "census-clean")
    if a == 0x4093DB1C and hits.get("branch", 0) == 1 and total == 1:
        return ("CANDIDATE", "single branch-mask hit is data-context noise "
                             "(ledger.noise.cand1_branch_hit)")
    if a == 0x40C1147C and hits.get("branch", 0) == 1 \
            and hits.get("ptr_unaligned", 0) == 1 and total == 2:
        return ("CANDIDATE", "both hits are provable noise "
                             "(ledger.noise.cand2_*)")
    return ("DISQUALIFIED", "unresolved census hits: %r" % hits)


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--max-examples", type=int, default=12)
    args = ap.parse_args()

    s = xhalf.load_slice("app")
    idx_path = ROOT / xhalf.INDEX_RELPATH
    idx_sha = hashlib.sha256(idx_path.read_bytes()).hexdigest()
    if idx_sha != INDEX_SHA256:
        fail("index SHA-256 mismatch: %s != %s" % (idx_sha, INDEX_SHA256))
    idx = xhalf.FunctionIndex()

    if args.selftest:
        selftest(s)
        return

    blob = s.read(0, s.size)
    runs = inventory(blob)
    cen = census(blob, runs)
    cov = index_coverage(idx, runs, cen["ldr_sites"])
    boot = boot_lifetime(s)
    stages = stage_coverage(s)
    led = ledger(s, idx, runs, cen)

    # attach census + coverage + ranking
    results = []
    for i, r in enumerate(runs):
        a, b = r["start"], r["end"]
        p = cen["per"][i]
        c = cov[i]
        hitcounts = {k: len(v) for k, v in p.items()}
        total_hits = sum(hitcounts.values()) + len(c["index_callees_inside"])
        census_clean = (total_hits == 0 and c["overlap_count"] == 0
                        and (c["prev_pool_end"] is None or c["prev_pool_end"] <= a))
        results.append({
            **r, "bytes": b - a,
            "slice_offsets": [off(a), off(b)],
            "hits": hitcounts,
            "hit_examples": {k: v[:args.max_examples] for k, v in p.items() if v},
            "index": c,
            "stage_coverage": coverage_of(stages["stages"], off(a), off(b)),
            "census_clean": census_clean,
            "fits_212": b - a >= NEED_BYTES,
            "fits_256": b - a >= WANT_BYTES,
            "reach_site_to_cave": reach(SITE_VA, a),
            "reach_cave_to_stock": reach(b - 4, STOCK_TAIL_VA),
            "reach_cave_to_pb": reach(b - 4, PB_DRAW_VA),
        })
    for r in results:
        v, why = run_verdict(r, led)
        r["verdict"], r["verdict_reason"] = v, why
        if v == "CANDIDATE" and r["index"]["overlap_count"] == 0 \
                and (r["index"]["prev_pool_end"] is None
                     or r["index"]["prev_pool_end"] <= r["start"]):
            r["final_clean"] = True
        else:
            r["final_clean"] = False

    # rank: final-clean padmix first, larger first, lower VA first
    ranked = sorted(results, key=lambda r: (
        not r["final_clean"], r["kind"] != "padmix", -r["bytes"], r["start"]))
    primary = next((r for r in ranked if r["final_clean"] and r["fits_256"]), None)
    if primary is None:
        primary = next((r for r in ranked if r["final_clean"] and r["fits_212"]), None)
    alternates = [r for r in ranked if r["final_clean"] and r is not primary
                  and r["fits_212"]][:5]

    # stock-bytes hashes
    primary_sha = None
    primary_blob_sha = None
    if primary is not None:
        primary_sha = hashlib.sha256(
            blob[off(primary["start"]):off(primary["end"])]).hexdigest()
        primary_blob_sha = hashlib.sha256(
            blob[off(primary["start"]):off(primary["start"]) + NEED_BYTES]).hexdigest()

    summary = {
        "artifact": {"path": xhalf.APP_RELPATH, "sha256": s.sha256, "size": s.size},
        "index_sha256": idx_sha,
        "text_range": [TEXT_START, TEXT_END],
        "address_convention": "va = 0x40000000 + file_offset (PROVISIONAL, strong)",
        "census_counts": cen["counts"],
        "runs_total": len(runs),
        "runs_ge_256": sum(1 for r in results if r["fits_256"]),
        "runs_census_clean": sum(1 for r in results if r["census_clean"]),
        "runs_final_clean": sum(1 for r in results if r["final_clean"]),
        "runs_final_clean_ge_256": sum(1 for r in results
                                       if r["final_clean"] and r["fits_256"]),
        "boot_lifetime": boot,
        "stage_table": stages,
        "ledger": led,
        "primary": None if primary is None else {
            "start": primary["start"], "end": primary["end"],
            "slice_offsets": primary["slice_offsets"], "bytes": primary["bytes"],
            "stock_sha256_full_run": primary_sha,
            "stock_sha256_212B_blob": primary_blob_sha,
            "blob_range": [primary["start"], primary["start"] + NEED_BYTES],
            "fill": primary["fill"],
            "stage_coverage": primary["stage_coverage"],
            "verdict_reason": primary["verdict_reason"],
        },
        "alternates": [{"start": r["start"], "end": r["end"], "bytes": r["bytes"],
                        "verdict_reason": r["verdict_reason"],
                        "stage_coverage": r["stage_coverage"]} for r in alternates],
        "results": results,
    }

    if args.json:
        print(json.dumps(summary, indent=1, sort_keys=True))
        return

    print("# T-471 .text cave scan — slice %s VERIFIED, index %s VERIFIED"
          % (s.sha256[:12], idx_sha[:12]))
    print("# .text [0x%08X,0x%08X)  runs>=%dB: %d  (>=256B: %d, census-clean: %d, final-clean: %d, final-clean>=256B: %d)"
          % (TEXT_START, TEXT_END, MIN_RUN_WORDS * 4, len(runs),
             summary["runs_ge_256"], summary["runs_census_clean"],
             summary["runs_final_clean"], summary["runs_final_clean_ge_256"]))
    print("# census: %d words, %d branch-shaped, %d LDR-lit, %d LDRD-lit, %d ADR, %d MOVW/%d MOVT"
          % (cen["counts"]["words_scanned"], cen["counts"]["branch_sites"],
             cen["counts"]["ldr_lit_sites"], cen["counts"]["ldrd_lit_sites"],
             cen["counts"]["adr_sites"], cen["counts"]["movw"], cen["counts"]["movt"]))
    print("# boot loops (dst ranges):")
    for lp in boot["loops"]:
        print("#   %-38s dst [0x%08X,0x%08X)  src %s"
              % (lp["name"], lp["dst"][0], lp["dst"][1],
                 "none" if lp["src"] is None else "[0x%08X,0x%08X)" % tuple(lp["src"])))
    print("# stage-11 spot sum = 0x%04X (table 0x%04X) — range derivation verified"
          % (stages["stage11_spot_sum"], stages["stages"][1]["expected"]))
    print("# WAV1 data [0x%08X,0x%08X)  WAV2 data [0x%08X,0x%08X)"
          % (tuple(led["wav1"]["data"]) + tuple(led["wav2"]["data"])))
    print()
    for r in ranked:
        if r["bytes"] < NEED_BYTES and r["verdict"] != "CANDIDATE":
            continue
        if r["verdict"] == "DATA-TABLE" and r["bytes"] < WANT_BYTES:
            continue
        tag = "%s (%s)" % (r["verdict"], r["verdict_reason"])
        print("[0x%08X,0x%08X) off [0x%X,0x%X) %5dB %-7s %s"
              % (r["start"], r["end"], r["slice_offsets"][0], r["slice_offsets"][1],
                 r["bytes"], r["kind"], tag))
        hh = ",".join("%s:%d" % (k, v) for k, v in r["hits"].items() if v)
        if hh:
            print("    hits: %s" % hh)
        if r["verdict"] == "CANDIDATE":
            print("    prev %s ends 0x%08X pool_end %s | next %s @ 0x%08X | stages: %s"
                  % (r["index"]["prev_name"], r["index"]["prev_end"] or 0,
                     "0x%08X" % r["index"]["prev_pool_end"] if r["index"]["prev_pool_end"] else "none",
                     r["index"]["next_name"], r["index"]["next_va"] or 0,
                     ",".join(r["stage_coverage"]) or "NONE"))
    print()
    if primary is None:
        print("RESULT: INCONCLUSIVE — no final-clean >=256 B padmix run inside .text")
    else:
        print("PRIMARY: [0x%08X,0x%08X)  %d B  stock SHA-256 %s"
              % (primary["start"], primary["end"], primary["bytes"], primary_sha))
        print("  212B blob at [0x%08X,0x%08X) stock SHA-256 %s"
              % (primary["start"], primary["start"] + NEED_BYTES, primary_blob_sha))
        print("  site->cave delta %d (ok=%s); cave->stock ok=%s; cave->PB ok=%s"
              % (primary["reach_site_to_cave"]["delta"],
                 primary["reach_site_to_cave"]["ok"],
                 primary["reach_cave_to_stock"]["ok"], primary["reach_cave_to_pb"]["ok"]))
        print("  stage coverage: %s" % (",".join(primary["stage_coverage"]) or "NONE"))
        for r in alternates:
            print("  ALTERNATE: [0x%08X,0x%08X) %d B (%s)"
                  % (r["start"], r["end"], r["bytes"], r["verdict_reason"]))


if __name__ == "__main__":
    main()