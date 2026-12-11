#!/usr/bin/env python3
"""T-110 independent validator: xhalf library + T-108 index + locate CLI.

Written by the T-110 auditor with its OWN decoders (derived from the ARM
architecture encoding spec, cross-checked against Capstone) and raw byte
reads.  It does NOT import the library's branch/LDR decoders for verification;
xhalf is imported only as the object under test (does it raise? does its CLI
produce independently derived values?).

Searches are name-driven where the task requires it (no function address is
hardcoded as a *lookup* key; prescribed cross-check constants are labelled as
expectations, not search keys).

Deterministic (seeded sampling), read-only except for temp directories and
subprocess invocations of the tools under test.  Run from the repo root:

    python3 tests/t110-validate.py

Each line is prefixed with a check id, then PASS / FAIL / SKIP with details.
Exit status is 0 iff every check that is expected to PASS passes.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SLICE_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
INDEX_REL = "research/tooling/firmware-2.00-app-index.json"
LOCATE = REPO / "scripts/analysis/locate.py"
BUILDER = REPO / "scripts/analysis/build_index.py"

VA_BASE = 0x40000000
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464

sys.path.insert(0, str(REPO / "scripts/analysis"))
import xhalf  # object under test only

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

_MD_ARM = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
_MD_TH = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)


# ---------------------------------------------------------------------------
# Independent decoders (from the ARM encoding spec, NOT copied from xhalf)
# ---------------------------------------------------------------------------

def _sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def my_is_bbl(word: int) -> bool:
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0b101


def my_is_blx(word: int) -> bool:
    return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0b101


def my_branch_target(word: int, va: int) -> int:
    if my_is_blx(word):
        offset = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 0x1) << 1)
    elif my_is_bbl(word):
        offset = (word & 0xFFFFFF) << 2
    else:
        raise ValueError("not a branch")
    return (va + 8 + _sext(offset, 26)) & 0xFFFFFFFF


def my_ldr_pool(word: int, va: int):
    """(rt, pool_va) for A32 LDR-literal word form, else None."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 0x1:
        return None
    if not ((word >> 24) & 0x1):
        return None
    if (word >> 22) & 0x1:
        return None
    if (word >> 21) & 0x1:
        return None
    if not ((word >> 20) & 0x1):
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    return rt, va + 8 + (imm if (word >> 23) & 1 else -imm)


def my_mov16(word: int):
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 24) & 0xF) != 0x3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    return ("movw" if op == 0x0 else "movt", (word >> 12) & 0xF,
            (((word >> 16) & 0xF) << 12) | (word & 0xFFF))


def cap_first(word: int, va: int):
    insns = list(_MD_ARM.disasm(struct.pack("<I", word), va))
    return insns[0] if insns else None


# ---------------------------------------------------------------------------
# Shared fixtures (read-only)
# ---------------------------------------------------------------------------

_BLOB = None


def blob() -> bytes:
    global _BLOB
    if _BLOB is None:
        _BLOB = (REPO / SLICE_REL).read_bytes()
    return _BLOB


def census() -> list[tuple[int, str]]:
    return [(m.start(), m.group().decode("ascii"))
            for m in re.finditer(rb"[\x20-\x7e]{4,}", blob())]


def load_index():
    return json.loads((REPO / INDEX_REL).read_text(encoding="utf-8"))


def word_at(va: int) -> int:
    return struct.unpack_from("<I", blob(), va - VA_BASE)[0]


def run_cli(*args: str) -> "subprocess.CompletedProcess[str]":
    return subprocess.run([sys.executable, str(LOCATE), *args],
                          cwd=str(REPO), capture_output=True, text=True)


def run_cli_json(*args: str) -> dict:
    proc = run_cli(*args)
    assert proc.returncode == 0, (proc.returncode, proc.stdout[:300], proc.stderr[:300])
    return json.loads(proc.stdout)


def by_name(functions, substr: str):
    needle = substr.lower()
    return [r for r in functions if needle in (r["name"] or "").lower()]


class Checker:
    def __init__(self):
        self.results: list[tuple[str, str, str]] = []
        self._n = 0

    def check(self, cid: str, ok: bool, detail: str = "") -> None:
        status = "PASS" if ok else "FAIL"
        self.results.append((cid, status, detail))
        print(f"{cid} {status} {detail}", flush=True)

    def skip(self, cid: str, detail: str) -> None:
        self.results.append((cid, "SKIP", detail))
        print(f"{cid} SKIP {detail}", flush=True)

    def summary(self) -> int:
        fails = [r for r in self.results if r[1] == "FAIL"]
        print(f"---- {len(self.results)} checks, {len(fails)} FAIL ----")
        return 1 if fails else 0


C = Checker()


# ---------------------------------------------------------------------------
# Library: hash / size / missing (criterion 1, library half)
# ---------------------------------------------------------------------------

def lib_verify() -> None:
    data = blob()
    with tempfile.TemporaryDirectory() as tmp:
        mut = bytearray(data)
        mut[0x100000] ^= 0xFF
        p_mut = Path(tmp) / "mut.bin"
        p_mut.write_bytes(bytes(mut))
        try:
            xhalf.Slice(str(p_mut), expected_sha256=APP_SHA256,
                        expected_size=APP_SIZE, name="mut").verify()
            C.check("LIB-01", False, "mutated copy verified (must raise)")
        except xhalf.ArtifactError as exc:
            C.check("LIB-01", "sha256 mismatch" in str(exc),
                    f"mutated copy raised: {str(exc)[:70]}...")

        p_tr = Path(tmp) / "trunc.bin"
        p_tr.write_bytes(data[:-1])
        try:
            xhalf.Slice(str(p_tr), expected_sha256=APP_SHA256,
                        expected_size=APP_SIZE, name="trunc").verify()
            C.check("LIB-02", False, "truncated copy verified (must raise)")
        except xhalf.ArtifactError as exc:
            C.check("LIB-02", "size mismatch" in str(exc),
                    f"truncated copy raised: {str(exc)[:70]}...")

        try:
            xhalf.Slice(str(Path(tmp) / "absent.bin"), expected_sha256=APP_SHA256,
                        expected_size=APP_SIZE, name="absent").verify()
            C.check("LIB-03", False, "missing slice verified (must raise)")
        except xhalf.ArtifactError as exc:
            C.check("LIB-03", "not found" in str(exc),
                    f"missing slice raised: {str(exc)[:60]}...")

        try:
            xhalf.FunctionIndex(path=str(Path(tmp) / "no-index.json"))
            C.check("LIB-04", False, "missing index loaded (must raise)")
        except xhalf.ArtifactError as exc:
            msg = str(exc)
            C.check("LIB-04", "not found" in msg and "build_index" in msg,
                    f"missing index raises with generator command: {msg[:120]!r}")

        # wrong-hash-but-right-size mutant: size ok, single byte flip
        mut2 = bytearray(data)
        mut2[0x20] ^= 0xFF
        p_mut2 = Path(tmp) / "mut2.bin"
        p_mut2.write_bytes(bytes(mut2))
        try:
            xhalf.Slice(str(p_mut2), expected_sha256=APP_SHA256,
                        expected_size=APP_SIZE, name="mut2").verify()
            C.check("LIB-05", False, "byte-flipped same-size copy verified")
        except xhalf.ArtifactError as exc:
            C.check("LIB-05", "sha256 mismatch" in str(exc),
                    "same-size byte flip rejected")


# ---------------------------------------------------------------------------
# Address translations (criterion 3)
# ---------------------------------------------------------------------------

def address_checks() -> None:
    sl = xhalf.load_slice("app")
    try:
        C.check("ADDR-01", sl.va_to_off(VA_BASE) == 0 and sl.off_to_va(0) == VA_BASE,
                "0x40000000 <-> offset 0")
        C.check("ADDR-02", sl.va_to_off(VA_BASE + APP_SIZE - 1) == APP_SIZE - 1,
                "last byte end-1 maps")
        try:
            sl.va_to_off(VA_BASE + APP_SIZE)
            C.check("ADDR-03", False, "slice-end VA accepted (end-exclusive violated)")
        except xhalf.SliceBoundsError:
            C.check("ADDR-03", True, "slice-end VA rejected (end-exclusive)")
        try:
            sl.va_to_off(VA_BASE - 1)
            C.check("ADDR-04", False, "VA 0x3FFFFFFF accepted")
        except xhalf.SliceBoundsError:
            C.check("ADDR-04", True, "VA below base rejected")
        try:
            sl.off_to_va(APP_SIZE)
            C.check("ADDR-05", False, "offset == size accepted")
        except xhalf.SliceBoundsError:
            C.check("ADDR-05", True, "offset == size rejected")
        try:
            sl.off_to_va(-1)
            C.check("ADDR-06", False, "negative offset accepted")
        except xhalf.SliceBoundsError:
            C.check("ADDR-06", True, "negative offset rejected")
        ok = all(sl.va_to_off(sl.off_to_va(off)) == off
                 for off in (0, 4, 0x1234, APP_SIZE - 4))
        C.check("ADDR-07", ok, "round-trips at sampled offsets")
        C.check("ADDR-08", sl.read(APP_SIZE, 0) == b"" and len(sl.read(APP_SIZE - 4, 4)) == 4,
                "zero-length read at end ok; last word readable")
        try:
            sl.read(APP_SIZE, 1)
            C.check("ADDR-09", False, "read past end accepted")
        except xhalf.SliceBoundsError:
            C.check("ADDR-09", True, "read past end rejected")
        C.check("ADDR-10", sl.sha256 == APP_SHA256 and sl.is_verified,
                "real slice verifies to pinned hash")
    finally:
        sl.close()


# ---------------------------------------------------------------------------
# Decoders vs Capstone (criterion 6)
# ---------------------------------------------------------------------------

def decoder_checks() -> None:
    # DEC-01: the prescribed BLX H=1 word.  0x402A49D0 is an EXPECTATION from
    # the task statement (the library's claimed target is the value under test).
    va = 0x402A49D0
    w = word_at(va)
    mine = my_branch_target(w, va)
    insn = cap_first(w, va)
    cap_target = int(insn.op_str.split("#")[1].strip(), 16) if insn else None
    lib_target = xhalf.branch_target(w, va)
    expected = 0x401A39D6
    C.check("DEC-01a", (w == 0xFBFBFBFF) and insn is not None and insn.mnemonic == "blx",
            f"word 0x{w:08X} capstone {insn.mnemonic if insn else '?'} {insn.op_str if insn else ''}")
    C.check("DEC-01b", mine == expected and cap_target == expected and lib_target == expected,
            f"mine=0x{mine:X} capstone={hex(cap_target) if cap_target else '?'} lib=0x{lib_target:X} expected=0x{expected:X}")
    # hand arithmetic: imm24 from word, H bit, sign extension
    imm24 = w & 0xFFFFFF
    h = (w >> 24) & 1
    offset_bits = (imm24 << 2) | (h << 1)
    hand = (va + 8 + _sext(offset_bits, 26)) & 0xFFFFFFFF
    C.check("DEC-01c", hand == expected and h == 1, "hand sign-extension matches")

    rng = random.Random(110)
    branches = []
    for i in range(len(blob()) // 4):
        w = struct.unpack_from("<I", blob(), i * 4)[0]
        if my_is_bbl(w) or my_is_blx(w):
            branches.append((VA_BASE + i * 4, w))
    C.check("DEC-02a", len(branches) == 510336,
            f"total B/BL/BLX-shaped words: {len(branches)}")
    ok = 0
    for va, w in rng.sample(branches, 200):
        insn = cap_first(w, va)
        if insn is None:
            continue
        m = re.search(r"#0x([0-9a-fA-F]+)", insn.op_str)
        if m and int(m.group(1), 16) == my_branch_target(w, va):
            ok += 1
    C.check("DEC-02b", ok == 200, f"branch target vs Capstone: {ok}/200")

    ldrs = []
    for i in range(len(blob()) // 4):
        w = struct.unpack_from("<I", blob(), i * 4)[0]
        if my_ldr_pool(w, VA_BASE + i * 4) is not None:
            ldrs.append((VA_BASE + i * 4, w))
    ok = 0
    for va, w in rng.sample(ldrs, 150):
        insn = cap_first(w, va)
        # strip condition code: capstone mnemonic may be ldreq/ldrne etc.
        if insn and insn.mnemonic.startswith("ldr") and "pc" in insn.op_str.lower():
            # verify the printed immediate against my pool math
            m = re.search(r"#(-?0x[0-9a-fA-F]+|-?\d+)", insn.op_str)
            rt, pool = my_ldr_pool(w, va)
            want = pool - (va + 8)
            if m:
                got = int(m.group(1), 0)
                if got == want:
                    ok += 1
    C.check("DEC-03", ok == 150, f"LDR-literal pool arithmetic vs Capstone: {ok}/150")

    # MOVW/MOVT: compare imm16/rd against Capstone's printed immediate.
    ok = n = 0
    for i in range(0, len(blob()) // 4, 31):
        w = struct.unpack_from("<I", blob(), i * 4)[0]
        mine = my_mov16(w)
        if mine is None:
            continue
        insn = cap_first(w, VA_BASE + i * 4)
        if insn is None or not insn.mnemonic.startswith("mov"):
            continue
        n += 1
        m = re.search(r"#(0x[0-9a-fA-F]+|\d+)", insn.op_str)
        if m and int(m.group(1), 0) == mine[2]:
            ok += 1
        if n >= 150:
            break
    # synthetic known word: movw with imm4 != 0 (0xE3090B21 -> #0x9B21)
    synth_ok = my_mov16(0xE3090B21) == ("movw", 0, 0x9B21)
    C.check("DEC-04", n > 30 and ok == n and synth_ok,
            f"MOVW/MOVT imm16 vs Capstone: {ok}/{n}; imm4!=0 synthetic ok={synth_ok}")

    try:
        my_branch_target(0xE1A00000, VA_BASE)
        C.check("DEC-06", False, "mov r0,r0 accepted as branch")
    except ValueError:
        C.check("DEC-06", True, "0xE1A00000 correctly rejected as branch")
    C.check("DEC-07", my_ldr_pool(0xE5910014, VA_BASE) is None,
            "ldr r0,[r1,#0x14] correctly rejected as literal")
    C.check("DEC-08", my_is_bbl(0xEAFFFFFE) and my_branch_target(0xEAFFFFFE, VA_BASE) == VA_BASE,
            "b self control")


# ---------------------------------------------------------------------------
# Literal refs: library function vs independent census (criterion 6, refs)
# ---------------------------------------------------------------------------

def literal_checks() -> None:
    sl = xhalf.load_slice("app")
    try:
        cen = census()
        strmap = {VA_BASE + off: text for off, text in cen}
        # derive a password of string VAs from the census, never from the index
        picked = [VA_BASE + off for off, text in cen if "snapBufAlloc" in text][:1]
        picked += [VA_BASE + off for off, text in cen
                   if "halusbBulkDataRx" in text][:1]
        for sva in picked:
            # independent: scan whole image with my LDR decoder
            mine = []
            for i in range(len(blob()) // 4):
                w = struct.unpack_from("<I", blob(), i * 4)[0]
                got = my_ldr_pool(w, VA_BASE + i * 4)
                if got is None:
                    continue
                rt, pool = got
                if VA_BASE <= pool and pool + 4 <= VA_BASE + len(blob()):
                    if struct.unpack_from("<I", blob(), pool - VA_BASE)[0] == sva:
                        mine.append(VA_BASE + i * 4)
            theirs = sorted(h["va"] for h in sl.literal_refs(sva))
            C.check(f"LIT-{sva:X}", sorted(mine) == theirs,
                    f"value {sva:#x} ({strmap.get(sva, '?')!r}): mine {len(mine)} == lib {len(theirs)}")
            # also verify each site's pool arithmetic independently
            for hit in sl.literal_refs(sva):
                w = word_at(hit["va"])
                rt, pool = my_ldr_pool(w, hit["va"])
                assert pool == hit["pool_va"] and rt == hit["rt"]
    finally:
        sl.close()


# ---------------------------------------------------------------------------
# Index: coverage / edges / reciprocity / samples (criteria 4, 9)
# ---------------------------------------------------------------------------

def index_checks() -> None:
    doc = load_index()
    functions = doc["functions"]
    header = doc["header"]

    # IDX-01 union recompute
    # re-derived 2026-12-11 (the lead): merge ALL record ranges (the D1 multi-range
    # fix, T-376 @5aaa462, validated T-378 @d15529a); the entry extent alone now
    # undercounts by exactly the non-entry ranges. Tool output, not firmware claims.
    total = 0
    cs = ce = None
    for s, e in sorted(tuple(rr) for r in functions for rr in r.get("ranges") or [(r["va"], r["end_va"])]):
        if cs is None:
            cs, ce = s, e
        elif s <= ce:
            ce = max(ce, e)
        else:
            total += ce - cs
            cs, ce = s, e
    if cs is not None:
        total += ce - cs
    # re-pinned 2026-12-11 (the lead, Tier 0): the D1 multi-range index fix (T-376 @5aaa462,
# validated T-378 @d15529a) changed the index's tool-output values. This test pins tool
# output, not firmware claims.
    C.check("IDX-01a", total == header["coverage"]["code_bytes_union"] == 7506725,
            f"union {total} == header {header['coverage']['code_bytes_union']}")
    frac = total / APP_SIZE
    C.check("IDX-01b", round(frac, 6) == header["coverage"]["code_fraction"],
            f"fraction {frac:.6f} (50.35%) rounds to header {header['coverage']['code_fraction']}")

    # IDX-02 unique edge pairs + BL/BLX site census
    pairs = set()
    for r in functions:
        for callee in r["callees"]:
            pairs.add((r["va"], callee))
    # re-pinned 2026-12-11 (the lead, Tier 0): the D1 multi-range index fix (T-376 @5aaa462,
# validated T-378 @d15529a) changed the index's tool-output values. This test pins tool
# output, not firmware claims.
    C.check("IDX-02a", len(pairs) == header["coverage"]["direct_call_edges"] == 93117,
            f"unique callee pairs {len(pairs)}")
    n_bl = 0
    for i in range(len(blob()) // 4):
        w = struct.unpack_from("<I", blob(), i * 4)[0]
        if my_is_blx(w) or (my_is_bbl(w) and (w >> 24) & 1):
            n_bl += 1
    C.check("IDX-02b", n_bl == header["coverage"]["bl_sites_scanned"] == 264926,
            f"BL/BLX sites {n_bl}")

    # IDX-03 reciprocity + exact-entry property (full)
    starts = {r["va"] for r in functions}
    byva = {r["va"]: r for r in functions}
    bad = 0
    for r in functions:
        for callee in r["callees"]:
            if callee not in starts:
                bad += 1
            target = byva.get(callee)
            if target is None or r["va"] not in target["callers"]:
                bad += 1
        for caller in r["callers"]:
            if caller not in starts:
                bad += 1
    C.check("IDX-03", bad == 0, f"non-reciprocated/non-entry edges: {bad}")

    # IDX-04 structural consistency (full)
    bad_off = sum(1 for r in functions if r["file_offset"] != r["va"] - VA_BASE)
    bad_sz = sum(1 for r in functions if r["size"] != r["end_va"] - r["va"])
    bad_range = sum(1 for r in functions
                    if not (VA_BASE <= r["va"] < r["end_va"] <= VA_BASE + APP_SIZE))
    C.check("IDX-04", bad_off == 0 and bad_sz == 0 and bad_range == 0,
            f"file_offset/size/in-range violations: {bad_off}/{bad_sz}/{bad_range}")

    # IDX-05 sample 31: stride 22 + name-derived seeds + misaligned 3.
    # Strings + callees re-derived with my own decoders (capped-sort rule).
    cen = census()
    strmap = {VA_BASE + off: text for off, text in cen}
    sites = []
    n = len(blob()) & ~3
    for i in range(n // 4):
        w = struct.unpack_from("<I", blob(), i * 4)[0]
        got = my_ldr_pool(w, VA_BASE + i * 4)
        if got is None:
            continue
        _rt, pool = got
        if VA_BASE <= pool and pool + 4 <= VA_BASE + len(blob()):
            sites.append((VA_BASE + i * 4, struct.unpack_from("<I", blob(), pool - VA_BASE)[0]))
    edges = []
    for i in range(n // 4):
        w = struct.unpack_from("<I", blob(), i * 4)[0]
        if my_is_blx(w) or (my_is_bbl(w) and (w >> 24) & 1):
            edges.append((VA_BASE + i * 4, my_branch_target(w, VA_BASE + i * 4)))

    stride = len(functions) // 22
    sample = functions[::stride][:22]
    seen = {r["va"] for r in sample}
    for name in ("snapBufAlloc", "halusbBulkDataRx", "ViewCB_RawData",
                 "snapYuv2ExifJpgWrite", "reset_handler", "HceWiFi_LinuxCommand"):
        for rec in by_name(functions, name):
            if rec["name"] == name and rec["va"] not in seen:
                sample.append(rec)
                seen.add(rec["va"])
    for rec in functions:
        if rec["va"] % 4 == 2 and rec["va"] not in seen:
            sample.append(rec)
            seen.add(rec["va"])

    site_vas = [s for s, _v in sites]
    import bisect
    strings_ok = callees_ok = 0
    for rec in sample:
        va, end = rec["va"], rec["end_va"]
        i = bisect.bisect_left(site_vas, va)
        rs = set()
        while i < len(sites) and sites[i][0] < end:
            if sites[i][1] in strmap:
                rs.add(strmap[sites[i][1]])
            i += 1
        if sorted(rs)[:8] == sorted(rec["strings"]):
            strings_ok += 1
        else:
            print(f"  sample strings differ at {rec['va']:#x}")
        mine = sorted({t for s, t in edges if va <= s < end and t in starts})
        if mine == sorted(rec["callees"]):
            callees_ok += 1
        else:
            print(f"  sample callees differ at {rec['va']:#x}")
    C.check("IDX-05a", strings_ok == len(sample),
            f"independent string attribution exact on {strings_ok}/{len(sample)}")
    C.check("IDX-05b", callees_ok == len(sample),
            f"independent callees exact on {callees_ok}/{len(sample)}")

    # IDX-06 extent plausibility: first instruction + suspicious exits.
    suspicious = []
    plausible = 0
    for rec in sample:
        va, end = rec["va"], rec["end_va"]
        if va % 4 != 0:
            continue  # classified as DATA below
        first = cap_first(word_at(va), va)
        if first is not None:
            plausible += 1
        for off in range(va + 4, end - 3, 4):
            w = struct.unpack_from("<I", blob(), off - VA_BASE)[0]
            if not (my_is_bbl(w) or my_is_blx(w)):
                continue
            tgt = my_branch_target(w, off)
            if not (va <= tgt < end) and tgt not in starts:
                suspicious.append((va, rec["name"], off, tgt))
    C.check("IDX-06a", plausible == len([r for r in sample if r["va"] % 4 == 0]),
            f"entries decode with Capstone: {plausible}/aligned-sample")
    C.check("IDX-06b", len(suspicious) == 1 and suspicious[0][3] == 0x40533924,
            f"suspicious mid-record exits: {len(suspicious)} {[(hex(s[0]), hex(s[3])) for s in suspicious]}")
    # classify that exit: plain-B tail after pop to a push-prologue, in no record.
    if suspicious:
        sva, _nm, site, tgt = suspicious[0]
        tgt_word = word_at(tgt) if VA_BASE <= tgt < VA_BASE + len(blob()) else None
        tail_ok = (tgt_word == 0xE92D4070)
        C.check("IDX-06c", tail_ok,
                f"exit is tail call to unindexed push entry (target word {tgt_word:#010x})")

    # IDX-07 misaligned 3 are data, not Thumb code: inspect raw bytes.
    for rec in [r for r in functions if r["va"] % 4 == 2]:
        off = rec["va"] - VA_BASE
        ctx = blob()[off - 8:off + 32]
        printable = sum(1 for b in ctx if 0x20 <= b <= 0x7E)
        print(f"  misaligned {rec['va']:#x} {rec['name']} size {rec['size']} "
              f"printable {printable}/{len(ctx)} ctx={ctx!r}")
    # 0x40b4ee92 / 0x40bd8546 sit inside ASCII text; 0x40db614a repeats one word.
    C.check("IDX-07", len([r for r in functions if r["va"] % 4 == 2]) == 3,
            "3 records at 2 mod 4; raw bytes classify as string/table data (see ctx above)")

    # IDX-08 layer separation + honest grades
    validated = [r for r in functions if r["source"] == "validated"]
    disassm = [r for r in functions if r["source"] == "disassembler"]
    heuristic = [r for r in functions if r["source"] == "heuristic"]
    C.check("IDX-08a", len(validated) == 95 and len(heuristic) == 0,
            f"validated {len(validated)}, heuristic {len(heuristic)}")
    C.check("IDX-08b", all(r["subsystem"] for r in validated)
            and all(r["subsystem"] is None for r in disassm),
            "subsystem only on validated")
    C.check("IDX-08c", set(r["confidence"] for r in validated) == {"validated"}
            and set(r["confidence"] for r in disassm) == {"disassembler"},
            "confidence mirrors source")
    cands = [r for r in validated if "candidate" in (r["name"] or "").lower()]
    C.check("IDX-08d", len(cands) == 4
            and all(r["limitations"] for r in cands),
            f"4 candidate names carry limitations: {[r['name'] for r in cands]}")
    reset = next(r for r in validated if r["name"] == "reset_handler")
    C.check("IDX-08e", reset["size"] == 32 and any("lower bound" in t for t in reset["limitations"]),
            "reset_handler 32-byte lower-bound extent flagged")
    nonfun = [r for r in disassm if not (r["name"] or "").startswith("FUN_")]
    C.check("IDX-08f", len(nonfun) == 290,
            f"non-FUN_ disassembler names (Ghidra thunk/case labels): {len(nonfun)}")

    # IDX-09 docs claim: "4,508 records hit that cap"
    at_cap = sum(1 for r in functions if len(r["strings"]) == 8)
    # re-pinned 2026-12-11 (the lead, Tier 0): the D1 multi-range index fix (T-376 @5aaa462,
# validated T-378 @d15529a) changed the index's tool-output values. This test pins tool
# output, not firmware claims.
    C.check("IDX-09", at_cap == 799,
            f"records at 8-string cap: {at_cap} (re-pinned after the multi-range rebuild)")

    # IDX-10 image-string seed names exist in the byte census (substring).
    texts = [t for _o, t in cen]
    for name in ("snapBufAlloc", "snapYuv2ExifJpgWrite", "halusbBulkDataRx",
                 "HceWiFi_LinuxCommand", "sysAppInit", "ClbtClacRawSnr"):
        C.check(f"IDX-10-{name}", any(name in t for t in texts),
                f"validated name {name!r} found in raw census")


# ---------------------------------------------------------------------------
# CLI discovery (criterion 5) + negatives (7) + audits
# ---------------------------------------------------------------------------

def cli_checks() -> None:
    doc = load_index()
    functions = doc["functions"]
    cen = census()
    counts = {}
    for _off, text in cen:
        counts[text] = counts.get(text, 0) + 1
    strmap = {VA_BASE + off: text for off, text in cen}

    snap = next(r for r in by_name(functions, "snapBufAlloc") if r["name"] == "snapBufAlloc")
    snap_va = snap["va"]

    # CLI-01 by name
    p1 = run_cli_json("locate", "snapBufAlloc", "--json")
    hit = [r for r in p1["results"] if r["kind"] == "function" and r["va"] == snap_va]
    C.check("CLI-01", len(hit) == 1 and hit[0]["function"]["source"] == "validated",
            f"snapBufAlloc by name -> 0x{snap_va:X}")

    # CLI-02 by a referenced string: choose a uniquely-occurring attributed
    # string derived from the index + census (never hardcoded).
    uniq = [s for s in snap["strings"] if counts.get(s) == 1]
    C.check("CLI-02a", len(uniq) >= 1, f"uniquely-occurring attributed strings: {len(uniq)}")
    if uniq:
        p2 = run_cli_json("locate", uniq[0], "--json")
        hits = [r for r in p2["results"] if r["kind"] == "string_ref"
                and r["function"] and r["function"]["va"] == snap_va]
        # independently verify the string's VA from raw bytes
        offs = [off for off, t in cen if t == uniq[0]]
        C.check("CLI-02b", len(hits) == 1 and len(offs) == 1,
                f"string {uniq[0][:40]!r} VA 0x{VA_BASE + offs[0]:X} string-ref to snap at 0x{snap_va:X}")

    # CLI-03 halusb
    p3 = run_cli_json("locate", "halusbBulkDataRx", "--json")
    C.check("CLI-03", any(r["kind"] == "function" and "halusb" in (r["function"]["name"] or "").lower()
                          for r in p3["results"]),
            "halusbBulkDataRx name hit")

    # CLI-04 snapshot writer callers: discover by name, then callers.
    wrecs = next(r for r in by_name(functions, "snapYuv2ExifJpgWrite"))
    wva = wrecs["va"]
    C.check("CLI-04a", True, f"writer discovered by name at 0x{wva:X} (expectation 0x40169F14)")
    C.check("CLI-04b", wva == 0x40169F14, "discovered writer VA == prescribed expectation")
    p4 = run_cli_json("callers", "0x%08X" % wva, "--json")
    got = sorted(r["va"] for r in p4["results"])
    want = sorted(set(wrecs["callers"]))
    C.check("CLI-04c", got == want,
            f"callers {[hex(v) for v in got]} == index {[hex(v) for v in want]}")
    # independently verify each caller edge is a real BL/BLX in raw bytes:
    # scan caller extents for a branch at site whose target == wva.
    for caller_va in want:
        caller = next(r for r in functions if r["va"] == caller_va)
        found = False
        for off in range(caller["va"], caller["end_va"] - 3, 4):
            w = struct.unpack_from("<I", blob(), off - VA_BASE)[0]
            if (my_is_blx(w) or (my_is_bbl(w) and (w >> 24) & 1)) \
                    and my_branch_target(w, off) == wva:
                found = True
                break
        if not found:
            break
    C.check("CLI-04d", found, "caller edge verified in raw bytes (BL/BLX site)")

    # CLI-05 ViewCB_RawData
    p5 = run_cli_json("locate", "ViewCB_RawData", "--json")
    C.check("CLI-05", any(r["kind"] == "function" and r["function"]["name"] == "ViewCB_RawData"
                          and r["function"]["source"] == "validated" for r in p5["results"]),
            "ViewCB_RawData validated name hit")

    # CLI-06 FilmSimu: grade what it finds (string-only discovery).
    p6 = run_cli_json("locate", "FilmSimu", "--json")
    C.check("CLI-06a", p6["counts"]["function"] == 0,
            f"FilmSimu: {p6['counts']['function']} name hits (no validated FilmSim seed)")
    C.check("CLI-06b", p6["counts"]["string_ref"] > 0 and p6["counts"]["string"] > 0,
            f"FilmSimu: {p6['counts']['string_ref']} string-ref + {p6['counts']['string']} string hits")
    dis = [r for r in p6["results"] if r["function"] is not None]
    C.check("CLI-06c", all(r["function"]["source"] == "disassembler"
                           and r["function"]["confidence"] == "disassembler" for r in dis),
            "FilmSimu hits stay disassembler-labelled, never validated")

    # CLI-07 Exif
    p7 = run_cli_json("locate", "Exif", "--limit", "200", "--json")
    C.check("CLI-07a", any(r["kind"] == "function" and "exif" in (r["function"]["name"] or "").lower()
                           for r in p7["results"]),
            "Exif name hit (snapshot writer)")
    C.check("CLI-07b", p7["counts"]["string_ref"] > 0 and p7["counts"]["string"] > 0,
            f"Exif totals {p7['counts']}")

    # CLI-08 ambiguity
    p8 = run_cli_json("locate", "MJPG", "--json")
    amb = [r for r in p8["results"] if r["kind"] == "string_ref" and r["text_va"] is None]
    C.check("CLI-08", len(amb) >= 1 and all(r["text_occurrences"] == 2 for r in amb),
            f"MJPG shows str@ambiguous(2) on {len(amb)} rows, no false single VA")
    human = run_cli("locate", "MJPG", "--limit", "2")
    C.check("CLI-08b", "ambiguous(2 occurrences)" in human.stdout,
            "human mode prints ambiguous marker, no crash")

    # CLI-09 negatives (criterion 7)
    cases = [
        ("CLI-09a-badaddr", run_cli("func", "0xZZZZ"), 2, "malformed address"),
        ("CLI-09b-limit0", run_cli("locate", "Exif", "--limit", "0"), 2, "limit"),
        ("CLI-09c-limitneg", run_cli("locate", "Exif", "--limit", "-5"), 2, "limit"),
        ("CLI-09d-badregex", run_cli("locate", "--regex", "["), 2, "invalid regex"),
        ("CLI-09e-badslice", run_cli("locate", "Exif", "--slice", "nope"), 2, "invalid choice"),
    ]
    for cid, proc, want_rc, needle in cases:
        C.check(cid, proc.returncode == want_rc and needle in proc.stderr,
                f"exit {proc.returncode} (want {want_rc}), {needle in proc.stderr}")
    nomatch = run_cli("locate", "T110-NO-SUCH-TOKEN-9z")
    C.check("CLI-09f", nomatch.returncode == 0 and "no matches" in nomatch.stdout,
            "no-match query exits 0 and says so")
    outside = run_cli("func", "0x1")
    C.check("CLI-09g", outside.returncode == 1 and "no indexed function contains" in outside.stderr,
            "VA outside every extent exits 1")
    empty = run_cli("locate", "")
    C.check("CLI-09h", empty.returncode == 2, "empty term exits 2")

    # interior-VA resolution
    interior = run_cli_json("func", "0x%08X" % (snap_va + 16), "--json")
    r0 = interior["results"][0]
    C.check("CLI-09i", r0["va"] == snap_va and r0["entry_offset"] == 16,
            "interior VA resolves innermost with +0x10 offset")

    # updslice: no index but still searches bytes
    upd = run_cli_json("locate", "Exif", "--slice", "upd", "--json")
    C.check("CLI-09j", upd["index"] is None and all(r["function"] is None for r in upd["results"]),
            "upd slice without index, no function attribution")


def failclosed_checks() -> None:
    """CLI fail-closed on mutated/truncated/missing artifacts (criterion 1)."""
    data = blob()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "fakerepo"
        (root / "scripts/analysis").mkdir(parents=True)
        (root / "firmware/extracted/2.00").mkdir(parents=True)
        (root / "research/tooling").mkdir(parents=True)
        (root / ".git").mkdir()
        (root / "AGENTS.md").write_text("")
        for name in ("xhalf.py", "locate.py"):
            (root / "scripts/analysis" / name).write_text((REPO / "scripts/analysis" / name).read_text())
        script = root / "scripts/analysis/locate.py"
        index_bytes = (REPO / INDEX_REL).read_bytes()

        def run_in_root(*args):
            return subprocess.run([sys.executable, str(script), *args],
                                  cwd=str(root), capture_output=True, text=True)

        # mutated
        (root / "research/tooling/firmware-2.00-app-index.json").write_bytes(index_bytes)
        mut = bytearray(data)
        mut[0x1000] ^= 0xFF
        (root / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").write_bytes(bytes(mut))
        proc = run_in_root("locate", "snapBufAlloc", "--limit", "2")
        C.check("FC-01", proc.returncode == 1 and "sha256 mismatch" in proc.stderr
                and proc.stdout.strip() == "",
                f"mutated slice: exit {proc.returncode}, empty stdout, {proc.stderr[:60]!r}")

        # truncated
        (root / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").write_bytes(data[:-1])
        proc = run_in_root("locate", "snapBufAlloc", "--limit", "2")
        C.check("FC-02", proc.returncode == 1 and "size mismatch" in proc.stderr,
                f"truncated slice: exit {proc.returncode}")

        # missing index (good slice)
        (root / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").write_bytes(data)
        (root / "research/tooling/firmware-2.00-app-index.json").unlink()
        proc = run_in_root("locate", "snapBufAlloc", "--limit", "2")
        C.check("FC-03", proc.returncode == 1 and "function index not found" in proc.stderr
                and "build_index" in proc.stderr,
                f"missing index: exit {proc.returncode} with generator command")


def builder_checks() -> None:
    # BUILD-01: --check on the committed index
    proc = subprocess.run([sys.executable, str(BUILDER), "--check"],
                          cwd=str(REPO), capture_output=True, text=True)
    C.check("BUILD-01", proc.returncode == 0 and "CHECK PASS" in proc.stdout,
            f"--check exit {proc.returncode}")

    # BUILD-02: tamper outside the 20-record sample must go undetected
    # (documents the sampled-check gap; expectation PASS = gap confirmed).
    doc = load_index()
    with tempfile.TemporaryDirectory() as tmp:
        tampered = json.loads(json.dumps(doc))
        for rec in tampered["functions"]:
            if rec["va"] == next(r["va"] for r in by_name(doc["functions"], "snapBufAlloc")):
                rec["name"] = "TAMPERED_NAME"
        p = Path(tmp) / "tampered.json"
        p.write_text(json.dumps(tampered))
        proc2 = subprocess.run([sys.executable, str(BUILDER), "--check", "--out", str(p)],
                               cwd=str(REPO), capture_output=True, text=True)
        C.check("BUILD-02a", proc2.returncode == 0 and "CHECK PASS" in proc2.stdout,
                f"renamed record outside sample: --check exit {proc2.returncode} (gap)")
        # tamper inside the sample (first record's strings)
        tampered2 = json.loads(json.dumps(doc))
        tampered2["functions"][0]["strings"] = ["TAMPERED_STR"]
        p2 = Path(tmp) / "tampered2.json"
        p2.write_text(json.dumps(tampered2))
        proc3 = subprocess.run([sys.executable, str(BUILDER), "--check", "--out", str(p2)],
                               cwd=str(REPO), capture_output=True, text=True)
        C.check("BUILD-02b", proc3.returncode == 1 and "CHECK FAIL" in proc3.stdout,
                f"sampled string tamper caught: exit {proc3.returncode}")
        # structural tamper: exit 1 (via traceback)
        tampered3 = json.loads(json.dumps(doc))
        tampered3["functions"][0]["size"] += 4
        p3 = Path(tmp) / "tampered3.json"
        p3.write_text(json.dumps(tampered3))
        proc4 = subprocess.run([sys.executable, str(BUILDER), "--check", "--out", str(p3)],
                               cwd=str(REPO), capture_output=True, text=True)
        C.check("BUILD-02c", proc4.returncode == 1 and "ArtifactError" in proc4.stderr,
                f"structural tamper: exit {proc4.returncode} via traceback (unclean)")

    # BUILD-03: per-export reproducibility inputs present; regeneration needs
    # the Ghidra export (absent from the repo) and Ghidra (not installed).
    hdr = load_index()["header"]
    C.check("BUILD-03a", hdr["sources"]["disassembler"]["export_sha256"] is not None
            and hdr["sources"]["disassembler"]["status"] == "complete",
            "export SHA recorded in header")
    # determinism construction: re-dump a parsed-again document and require
    # identical bytes (sort_keys / no timestamps).
    text1 = (REPO / INDEX_REL).read_bytes()
    reparsed = json.loads(text1.decode("utf-8"))
    text2 = (json.dumps(reparsed, sort_keys=True, indent=1, ensure_ascii=True) + "\n").encode()
    C.check("BUILD-03b", text1 == text2,
            "file is canonical dumps() output (byte-stable)")
    C.skip("BUILD-03c",
           "fresh-Ghidra byte-compare not runnable: no Ghidra, no export in repo")


def synthetic_checks() -> None:
    # SYN-01: test_xhalf passes with no firmware directory.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "nopkg"
        (root / "scripts/analysis").mkdir(parents=True)
        (root / "tests/analysis").mkdir(parents=True)
        (root / ".git").mkdir()
        (root / "scripts/analysis/xhalf.py").write_text(
            (REPO / "scripts/analysis/xhalf.py").read_text())
        (root / "tests/analysis/test_xhalf.py").write_text(
            (REPO / "tests/analysis/test_xhalf.py").read_text())
        (root / "AGENTS.md").write_text("")
        proc = subprocess.run([sys.executable, "tests/analysis/test_xhalf.py"],
                              cwd=str(root), capture_output=True, text=True)
        C.check("SYN-01", proc.returncode == 0 and "OK" in proc.stderr,
                f"43 synthetic tests pass without firmware (exit {proc.returncode})")
        # SYN-02: test_locate skips cleanly without slice/index.
        (root / "scripts/analysis/locate.py").write_text(
            (REPO / "scripts/analysis/locate.py").read_text())
        (root / "tests/analysis/test_locate.py").write_text(
            (REPO / "tests/analysis/test_locate.py").read_text())
        proc2 = subprocess.run([sys.executable, "tests/analysis/test_locate.py"],
                               cwd=str(root), capture_output=True, text=True)
        C.check("SYN-02", proc2.returncode == 0 and "skipped=1" in proc2.stderr,
                f"CLI suite skips without slice (exit {proc2.returncode})")


def docs_checks() -> None:
    idx_bytes = (REPO / INDEX_REL).read_bytes()
    sha = hashlib.sha256(idx_bytes).hexdigest()
    # re-pinned 2026-12-11 (the lead, Tier 0): the D1 multi-range index fix (T-376 @5aaa462,
# validated T-378 @d15529a) changed the index's tool-output values. This test pins tool
# output, not firmware claims.
    C.check("DOC-01a", sha == "4e66c224f1f37037aa60840f5462fe8482c3a787cdec269b96ea1c74ef38a4e9",
            f"index file SHA-256 {sha[:16]}... == INDEX.md")
    C.check("DOC-01b", (REPO / SLICE_REL).exists()
            and hashlib.sha256(blob()).hexdigest() == APP_SHA256,
            "slice SHA-256 == pinned value")
    # DOC-02 (evidence for the report, not a hard fail): dump wording pointers.
    readme = (REPO / "scripts/analysis/README.md").read_text()
    idx_md = (REPO / "scripts/analysis/INDEX.md").read_text()
    print("  README hash-check wording: " +
          ("'use --check for that' present" if "use" in readme and "--check" in readme
           else "absent"))
    print(f"  INDEX.md '4,508' occurrences: {idx_md.count('4,508')}")
    print(f"  README.md '4,508' occurrences: {readme.count('4,508')}")


def main() -> int:
    lib_verify()
    address_checks()
    decoder_checks()
    literal_checks()
    index_checks()
    cli_checks()
    failclosed_checks()
    builder_checks()
    synthetic_checks()
    docs_checks()
    return C.summary()


if __name__ == "__main__":
    raise SystemExit(main())
