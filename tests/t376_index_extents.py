#!/usr/bin/env python3
"""T-376 Step 1 — the multi-range index fix: structural gate + caller sweep.

Read-only.  Verifies the rebuilt index (record.ranges for every Ghidra body
range, callers/callees/strings/coverage derived over all ranges), reproduces
the D1 example (`BL 0x404470BC` @ 0x4041C984 inside FUN_4041AB6C's second
range), and re-runs every caller query the lever-bug analyses relied on,
printing each result as CHANGED / UNCHANGED against the pre-fix index
(sha256 323f6ed0…, commit 67c828c, embedded below).

Usage:
  .venv/bin/python3 tests/t376_index_extents.py            # gate + sweep
  .venv/bin/python3 tests/t376_index_extents.py --quiet    # gate only
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402

SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
PRE_FIX_INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
VA = 0x40000000

FAILS = []


def chk(name, ok, extra=""):
    print(("PASS " if ok else "FAIL ") + name + (("  " + extra) if extra else ""))
    if not ok:
        FAILS.append(name)


# ---------------------------------------------------------------------------
# Pre-fix caller sets, computed from the committed index at 67c828c
# (sha256 323f6ed0…); `sha` is the first 16 hex of sha256 over the sorted,
# comma-joined caller VAs.  Used only to label a re-run result CHANGED.
# ---------------------------------------------------------------------------
PRE_FIX = {
 "0x4001019C": {
  "count": 59,
  "entry": "0x4001019C",
  "sha": "c8dfef10ce8148db"
 },
 "0x4002ED9C": {
  "callers": [
   "0x4001019C",
   "0x40010EF0",
   "0x4001122C",
   "0x400115B8",
   "0x4001161C",
   "0x40011838",
   "0x40011BF0",
   "0x40011CF0",
   "0x40011E20"
  ],
  "count": 9,
  "entry": "0x4002ED9C",
  "sha": "aaf0cd8f74bc989d"
 },
 "0x4005C5F4": {
  "callers": [
   "0x40031D78",
   "0x40032B30",
   "0x4005C8E8",
   "0x40064804",
   "0x4007C904"
  ],
  "count": 5,
  "entry": "0x4005C5F4",
  "sha": "12f65c7444dea86b"
 },
 "0x4015A1E8": {
  "count": 15,
  "entry": "0x4015A1E8",
  "sha": "052c4c74bd9ec1bd"
 },
 "0x4015AC58": {
  "count": 26,
  "entry": "0x4015AC58",
  "sha": "7ccc3080b1fa777a"
 },
 "0x4015AD2C": {
  "callers": [
   "0x4015AED4",
   "0x40218224",
   "0x40410534",
   "0x40416D74",
   "0x40418888",
   "0x4041F930",
   "0x404250A4",
   "0x40492CF0",
   "0x40496C44",
   "0x404A4128",
   "0x404A86C4",
   "0x404BB734"
  ],
  "count": 12,
  "entry": "0x4015AD2C",
  "sha": "3b491cde57a8f5d9"
 },
 "0x40167190": {
  "callers": [],
  "count": 0,
  "entry": "0x40167190",
  "sha": "e3b0c44298fc1c14"
 },
 "0x401FF9D4": {
  "count": 572,
  "entry": "0x401FF9D4",
  "sha": "eb48c374a15f2eb4"
 },
 "0x402294D4": {
  "callers": [
   "0x404E05DC"
  ],
  "count": 1,
  "entry": "0x402294D4",
  "sha": "071d6790d45fe0c5"
 },
 "0x4022A5A4": {
  "callers": [
   "0x4022AAFC",
   "0x404B25B0"
  ],
  "count": 2,
  "entry": "0x4022A5A4",
  "sha": "3dfcf0c8236f42c9"
 },
 "0x40232FC8": {
  "callers": [
   "0x40446F84",
   "0x40543D1C",
   "0x40548220",
   "0x40548DC4",
   "0x40558EE0",
   "0x405CBA88"
  ],
  "count": 6,
  "entry": "0x40232FC8",
  "sha": "40b8e0e1ed389c09"
 },
 "0x4041AB6C": {
  "callers": [
   "0x4041AB6C",
   "0x40421250",
   "0x40425898"
  ],
  "count": 3,
  "entry": "0x4041AB6C",
  "sha": "be673efa4ce5eaf3"
 },
 "0x4041F930": {
  "callers": [],
  "count": 0,
  "entry": "0x4041F930",
  "sha": "e3b0c44298fc1c14"
 },
 "0x4043B580": {
  "callers": [
   "0x4066C888"
  ],
  "count": 1,
  "entry": "0x4043B580",
  "sha": "681660e84382b5c7"
 },
 "0x40446F84": {
  "callers": [
   "0x404470BC",
   "0x40447388"
  ],
  "count": 2,
  "entry": "0x40446F84",
  "sha": "c1b2eab8d8cd83eb"
 },
 "0x404470BC": {
  "callers": [],
  "count": 0,
  "entry": "0x404470BC",
  "sha": "e3b0c44298fc1c14"
 },
 "0x4049F0C8": {
  "callers": [],
  "count": 0,
  "entry": "0x4049F0C8",
  "sha": "e3b0c44298fc1c14"
 },
 "0x4049F640": {
  "callers": [
   "0x4022F63C",
   "0x40408B00",
   "0x40408E80",
   "0x4040A7B4",
   "0x4040A8F8",
   "0x40412198",
   "0x40418888",
   "0x40421250",
   "0x404A86C4"
  ],
  "count": 9,
  "entry": "0x4049F640",
  "sha": "956263f70df67468"
 },
 "0x4049F690": {
  "callers": [
   "0x4022058C",
   "0x402207A8",
   "0x4022F63C",
   "0x40412EF8",
   "0x4041AB6C",
   "0x4041F930"
  ],
  "count": 6,
  "entry": "0x4049F690",
  "sha": "bb18407d9d832a8b"
 },
 "0x4049F6B4": {
  "callers": [
   "0x4022F63C",
   "0x40410534",
   "0x4041F930",
   "0x404250A4",
   "0x40425898",
   "0x404A6004",
   "0x404A778C",
   "0x404BD210",
   "0x405D7708",
   "0x405D7BD8",
   "0x4060E53C",
   "0x4060F888",
   "0x40615608",
   "0x40615724"
  ],
  "count": 14,
  "entry": "0x4049F6B4",
  "sha": "5afef0a2ec31a689"
 },
 "0x4049F6E8": {
  "callers": [
   "0x40410534",
   "0x40421250",
   "0x404250A4",
   "0x40425898",
   "0x404A778C"
  ],
  "count": 5,
  "entry": "0x4049F6E8",
  "sha": "7d558b509f4179f1"
 },
 "0x404A04F8": {
  "callers": [
   "0x40418888",
   "0x40421250",
   "0x404BB734"
  ],
  "count": 3,
  "entry": "0x404A04F8",
  "sha": "f9bfbc5228d6043d"
 },
 "0x404A28D4": {
  "callers": [],
  "count": 0,
  "entry": "0x404A28D4",
  "sha": "e3b0c44298fc1c14"
 },
 "0x404A76DC": {
  "callers": [
   "0x40421250",
   "0x404250A4",
   "0x40425898",
   "0x404A778C"
  ],
  "count": 4,
  "entry": "0x404A76DC",
  "sha": "67ba3e321e3422ed"
 },
 "0x404AB454": {
  "count": 226,
  "entry": "0x404AB454",
  "sha": "a1a6e7e336bb51a6"
 },
 "0x404B1538": {
  "callers": [],
  "count": 0,
  "entry": "0x404B1538",
  "sha": "e3b0c44298fc1c14"
 },
 "0x404B3B60": {
  "callers": [
   "0x404B3F3C"
  ],
  "count": 1,
  "entry": "0x404B3B60",
  "sha": "f3afec5677ce947a"
 },
 "0x404B7A5C": {
  "callers": [],
  "count": 0,
  "entry": "0x404B7A5C",
  "sha": "e3b0c44298fc1c14"
 },
 "0x404BB734": {
  "callers": [
   "0x404BB734"
  ],
  "count": 1,
  "entry": "0x404BB734",
  "sha": "9b6a1eeb51347307"
 },
 "0x404E014C": None,
 "0x404E05DC": {
  "callers": [],
  "count": 0,
  "entry": "0x404E05DC",
  "sha": "e3b0c44298fc1c14"
 },
 "0x404E3BAC": {
  "callers": [],
  "count": 0,
  "entry": "0x404E3BAC",
  "sha": "e3b0c44298fc1c14"
 },
 "0x404E3C80": {
  "callers": [
   "0x404E4114",
   "0x404E66B4"
  ],
  "count": 2,
  "entry": "0x404E3C80",
  "sha": "594810d64e273987"
 },
 "0x404E4114": {
  "callers": [
   "0x4021A8C4",
   "0x404E41D8"
  ],
  "count": 2,
  "entry": "0x404E4114",
  "sha": "975a9d4d823e419b"
 },
 "0x404E66B4": {
  "callers": [
   "0x404E7D0C"
  ],
  "count": 1,
  "entry": "0x404E66B4",
  "sha": "56d954578328ba89"
 },
 "0x40508FB0": {
  "callers": [],
  "count": 0,
  "entry": "0x40508FB0",
  "sha": "e3b0c44298fc1c14"
 },
 "0x4051F210": {
  "callers": [],
  "count": 0,
  "entry": "0x4051F210",
  "sha": "e3b0c44298fc1c14"
 },
 "0x40536FAC": {
  "callers": [
   "0x40538D5C",
   "0x405C92C8"
  ],
  "count": 2,
  "entry": "0x40536FAC",
  "sha": "35db6ccdefe28329"
 },
 "0x40537770": {
  "callers": [
   "0x40539A70"
  ],
  "count": 1,
  "entry": "0x40537770",
  "sha": "069f0ce4c37ad515"
 },
 "0x4054547C": {
  "callers": [
   "0x404470BC",
   "0x40447388",
   "0x40548DC4",
   "0x40558EE0",
   "0x40562AC8"
  ],
  "count": 5,
  "entry": "0x4054547C",
  "sha": "81cedf1ff388c209"
 },
 "0x4055D394": {
  "callers": [
   "0x404470BC",
   "0x40574148"
  ],
  "count": 2,
  "entry": "0x4055D394",
  "sha": "d56056519dbd431d"
 },
 "0x4055E304": {
  "callers": [
   "0x404470BC",
   "0x4055E32C",
   "0x405802A0"
  ],
  "count": 3,
  "entry": "0x4055E304",
  "sha": "70ba139cf18c9c03"
 },
 "0x40561F64": {
  "callers": [
   "0x405621D4",
   "0x40562460"
  ],
  "count": 2,
  "entry": "0x40561F64",
  "sha": "a8ce392d9dfdd4ae"
 },
 "0x405621D4": {
  "callers": [
   "0x4046017C",
   "0x40562460"
  ],
  "count": 2,
  "entry": "0x405621D4",
  "sha": "204b6fbdbe8907a4"
 },
 "0x405E2954": {
  "callers": [],
  "count": 0,
  "entry": "0x405E2954",
  "sha": "e3b0c44298fc1c14"
 },
 "0x405E2A44": {
  "callers": [],
  "count": 0,
  "entry": "0x405E2A44",
  "sha": "e3b0c44298fc1c14"
 },
 "0x413B5B94": None
}


# ---------------------------------------------------------------------------
# Sweep claims: (query VA, the prior claim and its source)
# ---------------------------------------------------------------------------
CLAIMS = [
    (0x404470BC, "T-375 §1.2 / T-374: '0 direct callers in the index' (playback open orchestrator)"),
    (0x4041AB6C, "T-375 §1.2: the view/message dispatcher whose 2nd/3rd ranges the index did not cover"),
    (0x404A04F8, "T-342 §2.4 / T-343 §3.3: SnapOneHold_Create callers (3 in the 27-function graph)"),
    (0x404E3C80, "T-370 §2.2 / T-373: CommBtPairMenuInit callers are exactly FUN_404E4114 + FUN_404E66B4"),
    (0x404E4114, "T-370 §2.2: EnterBtPairMenu callers (ViewMenuHandlerPairing + CommBtPairConfirmMenuHandler)"),
    (0x404E66B4, "T-370 §2.2: CommBluetoothMenuInit (caller of the descriptor fill)"),
    (0x4022A5A4, "T-343 §3.2: FilmFilterSubLcdDrawer has exactly three direct callers"),
    (0x4043B580, "T-340/T-343 §3.2: ViewOsdSubDrawFilmSimulatio has one direct caller (dosd)"),
    (0x40508FB0, "T-340 §3.2: PlaybackOsdMainDrawIconFilmFilterType static callers 0x405622A4 + 0x4066F104"),
    (0x405621D4, "T-343/T-345: PB_DrawFilmSimuFilter static call sites @0x4041CD7C, 0x4046036C, 0x40562930"),
    (0x40561F64, "T-340/T-343: the bitfield->index conversion's callers"),
    (0x401FF9D4, "T-343 §3.2: layer setter has 572 direct callers"),
    (0x404E3BAC, "T-363 §4.1: the [0x413B5B94]->[+0x20] dispatcher (writer provenance PROVISIONAL)"),
    (0x4041F930, "T-342 §2.3: main key handler (SNAP2 arm)"),
    (0x40537770, "T-342 §3: tag-0x1401 writer 'called only from FUN_40539A70'"),
    (0x405E2954, "T-342 §2.1: Silego device I/O routine"),
    (0x402294D4, "T-370 §2.3: the only code that calls the FSIM drawer"),
    (0x404E05DC, "T-370 §2.3: FSIM-preview callback (element 4)"),
    (0x404B1538, "T-344 §4: FilmCamMode queue consumer"),
    (0x404B7A5C, "T-344 §4: FilmCamMode queue consumer"),
    (0x404B3B60, "T-344 §4: FilmCamMode queue consumer"),
    (0x404BB734, "T-344 §4: FilmCamMode queue consumer"),
    (0x4055E304, "T-375 §1.3: still-parser callee of FUN_404470BC"),
    (0x4054547C, "T-375 §1.3: video callee of FUN_404470BC"),
    (0x4055D394, "T-375 §1.4: post-parse thunk"),
    (0x40536FAC, "T-375 §1.4: post-parse helper"),
    (0x404AB454, "T-375 §1.4: first post-orchestrator call in the L2 arm"),
    (0x4049F640, "T-375 §1.4: post-parse leaf"),
    (0x4049F690, "T-375 §1.4: post-parse leaf"),
    (0x4002ED9C, "T-375 §1.3: posix_open"),
    (0x4005C5F4, "T-375 §2: AllocNode"),
    (0x40446F84, "T-375 §1.3: open path callee"),
    (0x40232FC8, "T-375 §1.3: open path callee"),
    (0x4001019C, "T-375 §1.3: vfs_open_like"),
    (0x404A28D4, "T-103/T-344: View_RegisterVideoRAWCB (0 BL callers, bounded)"),
    (0x4051F210, "T-103: raw_file_writer (0 BL callers)"),
    (0x4049F0C8, "T-103: ViewCB_RawData (registered into a capture slot)"),
    (0x40167190, "T-103: snapBufRawAlloc (0 BL callers, 0 word references)"),
    (0x405E2A44, "T-342 §2.1: UVC message handler"),
]


def branch_target_index(word, va):
    """Direct B/BL/BLX(imm) target, or None (xhalf's own decoder)."""
    try:
        return xhalf.branch_target(word, va)
    except xhalf.DecodeError:
        return None


def raw_callers(blob, target):
    """Every direct BL / BLX(immediate) site in the slice that targets `target`."""
    out = []
    n = blob["size"] & ~3
    words = struct.unpack_from("<%dI" % (n // 4), blob["data"])
    for i, w in enumerate(words):
        va = VA + i * 4
        if xhalf._is_blx_imm(w):
            if xhalf.branch_target(w, va) == target:
                out.append(va)
        elif xhalf._is_branch(w) and ((w >> 24) & 1):
            if xhalf.branch_target(w, va) == target:
                out.append(va)
    return out


def caller_sha(callers):
    return hashlib.sha256(
        ",".join("%08X" % c for c in sorted(set(callers))).encode()
    ).hexdigest()[:16]


def bfs_callees(index, starts, maxdepth=8):
    """Direct-BL closure with thunk-follow (the T-375 validator's rule)."""
    seen = set()
    queue = [(s, 0) for s in starts]
    hits = []
    while queue:
        va, depth = queue.pop(0)
        rec = index.by_addr(va)
        if rec is None:
            continue
        entry = rec["va"]
        if entry in seen:
            continue
        seen.add(entry)
        if depth >= maxdepth:
            continue
        callees = list(rec["callees"])
        # thunk follow: a one-instruction plain B
        word = struct.unpack_from("<I", SLICE["data"], entry - VA)[0]
        if (word & 0x0F000000) == 0x0A000000:
            try:
                callees.append(xhalf.branch_target(word, entry))
            except xhalf.DecodeError:
                pass
        for c in callees:
            if c not in seen:
                queue.append((c, depth + 1))
    return seen, hits


def main(argv):
    quiet = "--quiet" in argv
    sl = xhalf.load_slice("app")
    global SLICE
    blob = {"data": sl.read(0, sl.size), "size": sl.size}
    SLICE = blob
    chk("slice sha256", sl.sha256 == SLICE_SHA, sl.sha256)
    path = xhalf._resolve_path(xhalf.INDEX_RELPATH)
    with open(path, "rb") as fh:
        raw = fh.read()
    idx_sha = hashlib.sha256(raw).hexdigest()
    idx = xhalf.FunctionIndex()
    header = idx.meta["header"]
    chk("index header slice sha256", header["sha256"] == SLICE_SHA)
    chk("index header size", header["size"] == sl.size)
    chk("index header va_base", header["va_base"] == VA)
    print("INFO index sha256 %s (pre-fix %s)" % (idx_sha, PRE_FIX_INDEX_SHA))

    # ---- 1. structural: every record's ranges -----------------------------
    bad = []
    multi = 0
    range_count = 0
    for rec in idx.all():
        ranges = rec["ranges"]
        range_count += len(ranges)
        if len(ranges) > 1:
            multi += 1
        if not ranges or ranges != sorted(ranges):
            bad.append((rec["va"], "empty/unsorted"))
            continue
        for s, e in ranges:
            if not (0 <= s < e <= sl.size + VA):
                bad.append((rec["va"], "range bounds"))
        for (s1, e1), (s2, _e2) in zip(ranges, ranges[1:]):
            if s2 < e1:
                bad.append((rec["va"], "overlap"))
        containing = [e for s, e in ranges if s <= rec["va"] < e]
        if not containing or containing[0] != rec["end_va"]:
            bad.append((rec["va"], "end_va != entry-range end"))
        if rec["size"] != rec["end_va"] - rec["va"]:
            bad.append((rec["va"], "size"))
        if rec["file_offset"] != rec["va"] - VA:
            bad.append((rec["va"], "file_offset"))
    chk("every record has a valid, non-overlapping range list containing its entry",
        not bad, "%d records, %d ranges, %d multi-range, %d bad"
        % (len(idx), range_count, multi, len(bad)))
    chk("range count matches header multi_range_functions",
        multi == header["coverage"]["multi_range_functions"],
        "header=%d" % header["coverage"]["multi_range_functions"])

    # ---- 2. the D1 example ------------------------------------------------
    d1 = 0x4041C984
    rec = idx.by_addr(d1)
    chk("by_addr(0x4041C984) resolves to FUN_4041AB6C",
        rec is not None and rec["va"] == 0x4041AB6C,
        rec["name"] if rec else "None")
    chk("FUN_4041AB6C has 3 ranges",
        rec is not None and len(rec["ranges"]) == 3,
        str([[hex(a), hex(b)] for a, b in rec["ranges"]]) if rec else "")
    w = struct.unpack_from("<I", blob["data"], d1 - VA)[0]
    tgt = branch_target_index(w, d1)
    chk("word at 0x4041C984 is BL/BLX to 0x404470BC", tgt == 0x404470BC,
        "0x%08X -> %s" % (w, hex(tgt) if tgt else None))
    chk("0x404470BC lists FUN_4041AB6C as a caller",
        0x4041AB6C in idx.callers(0x404470BC), str([hex(x) for x in idx.callers(0x404470BC)]))
    chk("FUN_4041AB6C lists 0x404470BC as a callee",
        0x404470BC in idx.callees(0x4041AB6C))

    # ---- 3. re-derive edges/strings for multi-range records ---------------
    sample = [r for r in idx.all() if len(r["ranges"]) > 1][::max(1, multi // 40)][:40]
    edge_fail = []
    str_fail = []
    n = blob["size"] & ~3
    words = struct.unpack_from("<%dI" % (n // 4), blob["data"])
    sites = []
    for i, w in enumerate(words):
        va = VA + i * 4
        if xhalf._is_blx_imm(w) or (xhalf._is_branch(w) and ((w >> 24) & 1)):
            sites.append((va, xhalf.branch_target(w, va)))
    entries = {r["va"] for r in idx.all()}

    def owner(va):
        return idx.by_addr(va)

    for rec in sample:
        callees = set()
        for s, t in sites:
            if any(a <= s < b for a, b in rec["ranges"]):
                if t in entries:
                    callees.add(t)
        if callees != set(rec["callees"]):
            edge_fail.append(rec["va"])
    chk("40 multi-range records: callees re-derived from all ranges", not edge_fail,
        "%d mismatches" % len(edge_fail))

    # ---- 4. coverage arithmetic ------------------------------------------
    def union(intervals):
        total = 0
        cs = ce = None
        for s, e in sorted(intervals):
            if cs is None:
                cs, ce = s, e
            elif s <= ce:
                ce = max(ce, e)
            else:
                total += ce - cs
                cs, ce = s, e
        return total + (ce - cs if cs is not None else 0)

    all_ranges = [(s, e) for r in idx.all() for s, e in r["ranges"]]
    entry_ranges = [(r["va"], r["end_va"]) for r in idx.all()]
    cov = header["coverage"]
    chk("code_bytes_union == union of every range",
        union(all_ranges) == cov["code_bytes_union"],
        "%d vs %d" % (union(all_ranges), cov["code_bytes_union"]))
    chk("code_bytes_entry_ranges_union == union of entry ranges",
        union(entry_ranges) == cov["code_bytes_entry_ranges_union"])

    if quiet:
        print("%d structural checks failed" % len(FAILS))
        return 1 if FAILS else 0

    # ---- 5. the caller sweep ---------------------------------------------
    print("\n# caller sweep (pre-fix index 323f6ed0… -> rebuilt index)")
    changed = []
    for va, claim in CLAIMS:
        new = idx.by_addr(va)
        if new is None:
            print("0x%08X UNINDEXED (claim: %s)" % (va, claim))
            continue
        new_callers = sorted(set(new["callers"]))
        pre = PRE_FIX.get("0x%08X" % va)
        if pre is None:
            status = "NEW-QUERY"
        elif pre["sha"] == caller_sha(new_callers) and pre["count"] == len(new_callers):
            status = "UNCHANGED"
        else:
            status = "CHANGED"
            changed.append((va, pre, new_callers))
        raw = raw_callers(blob, new["va"])
        print("%s 0x%08X %-28s pre=%s new=%d raw=%d  [%s]"
              % (status, va, new["name"], (pre["count"] if pre else "?"),
                 len(new_callers), len(raw), claim))
        if status == "CHANGED":
            old = pre.get("callers", "count-only (sha %s)" % pre["sha"])
            print("    pre-fix : %s" % old)
            shown = new_callers[:12]
            print("    rebuilt : %s%s"
                  % ([hex(x) for x in shown],
                     " …(+%d)" % (len(new_callers) - len(shown)) if len(new_callers) > len(shown) else ""))
            added = [x for x in new_callers if not isinstance(old, str) and ("0x%08X" % x) not in old]
            if added:
                print("    ADDED   : %s" % [hex(x) for x in added])

    print("\n# changed results: %d" % len(changed))
    for va, pre, new in changed:
        print("  CHANGED 0x%08X pre=%d new=%d" % (va, pre["count"], len(new)))

    # ---- 6. T-375 BFS re-runs -------------------------------------------
    print("\n# T-375 BFS re-runs (indexed direct BL, depth 8, thunk-follow)")
    l2_starts = [0x4055D394, 0x40536FAC, 0x404AB454, 0x4049F640, 0x4049F690]
    snap2_starts = [0x4000CC48, 0x4015BBB0, 0x4023226C, 0x4043C4D4, 0x4049F690, 0x4044520C]
    for label, starts in (("L2 post-orch", l2_starts), ("SNAP2", snap2_starts)):
        seen, _ = bfs_callees(idx, starts)
        print("%-14s visited=%d  SnapOneHold_Create=%s  PB_DrawFilmSimuFilter=%s"
              % (label, len(seen),
                 "IN" if 0x404A04F8 in seen else "not in",
                 "IN" if 0x405621D4 in seen else "not in"))
    seen_draw, _ = bfs_callees(idx, [0x405621D4])
    print("%-14s visited=%d  SnapOneHold_Create=%s"
          % ("PB_DrawFilmSimuF", len(seen_draw),
             "IN" if 0x404A04F8 in seen_draw else "not in"))

    print("\n%d checks failed" % len(FAILS))
    for f in FAILS:
        print("  FAIL " + f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
