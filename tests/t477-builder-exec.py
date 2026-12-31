#!/usr/bin/env python3
"""T-477 (XHF-729) — independent validation, Part B: execution & mutants.

Fresh verification code for `scripts/images/t469_build_6stage.py` (builder under
test) and `scripts/images/flash_gate.py` (PR #12 floor cross-check).

Design rules:
  * Expected values (stage words, container sum, 0x1FC, checksum1/2, diffs,
    protected regions, .bss/.text bounds) are computed by the fresh code in this
    file.  The builder's own sum/model functions are NEVER used to derive an
    expected value; the builder module is imported ONLY to invoke its functions
    as the object under test (in-memory mutants/refusal probes).
  * All inputs are hash-pinned before anything runs; a provenance mismatch
    exits 2 (fail closed) before any builder mode or write.
  * No firmware/ write, no signing, no C1 image, no camera/card access.
    Synthetic builds use benign single-byte / small non-C1 edits only.
  * Temp specs and flash_gate synthetic file go under
    /private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/xhf-t477
    and are deleted.  Any t477tmp emitted candidate/manifest is deleted.

Exit codes: 0 all checks PASS; 1 a check FAILED; 2 hash/provenance failure.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
VENV_PY = str(ROOT / ".venv" / "bin" / "python3")
TMP_BASE = Path(
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/xhf-t477"
)

# --------------------------------------------------------------------------- pins
STOCK_REL = "firmware/original/2.00/FPUPDATE.DAT"
APP_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_REL = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
SIGNED_REL = "build/images/t461-c1-lever-fix-signed.dat"
BUILDER_REL = "scripts/images/t469_build_6stage.py"
FLASH_GATE_REL = "scripts/images/flash_gate.py"
SELFTEST_CAND_REL = "build/images/T-469-selftest-NOT-FOR-FLASH-candidate.dat"
ROUNDTRIP_CAND_REL = "build/images/T-469-stock-roundtrip-candidate.dat"
SELFTEST_SPEC_REL = "research/images/t469-selftest-changespec.json"
SELFTEST_MANIFEST_REL = "research/images/t469-selftest-NOT-FOR-FLASH-manifest.json"
ROUNDTRIP_PROOF_REL = "research/images/t469-roundtrip-proof.json"
SELFTEST_RESULTS_REL = "research/images/t469-selftest-results.json"

STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
SIGNED_SHA = "1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f"
BUILDER_SHA = "d302571214af6c307895dfd186d1d293fef35e119ff4dbacfe73fb68827cd349"
FLASH_GATE_SHA = "57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0"
SELFTEST_CAND_SHA = "c672e9c1073f4cdaf5aa655371fef41a9c0ddf9068c39fdae3f293d1955a623d"
ROUNDTRIP_CAND_SHA = STOCK_SHA
TRACKED_PINS = {
    ROUNDTRIP_PROOF_REL: "dde23a9d3de58b840ed18cf6b9c60498b12cc6df522b4b029911b266e08edd92",
    SELFTEST_RESULTS_REL: "1e4d6f8a669c720ab3c23af0916256618ce0c289336981049517249850bb7528",
    SELFTEST_SPEC_REL: "9525b49a41ad82645905a3f70ba853f4bd3ae934fc40ba2f2681b60c0ffd459e",
    SELFTEST_MANIFEST_REL: "43cdd849607aaf68afc0622b6708a818f6ba9bea33991e325fd65ae6aceb40ca",
}
SIZE = 165_795_434
APP_SIZE = 0xE38400
UPD_SIZE = 666_112

# --------------------------------------------------------------------------- layout
BASE = 0x40000000
APP_OFF = 0x08FE3D20
HDR1_OFF = 0x000A2C00
HDR2_OFF = 0x000A3C00
VOLA_OFF = 0x000A3D20
HDR3_OFF = 0x09E1C120
DRAM_OFF = 0x09E1CA70
EXTENT = 0x09E1D16A
CORRECTION_OFF = 0x1FC
TABLE_OFF = 0xB00
EXPECTED_OFF = 0xB94
TABLE_REGION = (0xB00, 0xBC0)
BSS_LO = 0x40E37C00
BSS_HI = 0x40E68880
TEXT_LO = 0x40001820
TEXT_HI = 0x40D5EFD0
STAGES = [9, 11, 23, 28, 29, 32]
STOCK_WORDS = [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757]
SIGNED_WORDS = [0xDA0E, 0xBDE6, 0xCD8F, 0xD2E6, 0x966B, 0xB757]
ENTRY_BYTES_EXPECTED = [
    (0x20000, 0xB9800),
    (0xADA200, 0xAEE000),
    (0x93DA00, 0x98B200),
    (0xD5D600, 0xD66400),
    (0xE37A00, 0xE37C00),
    (0xE37C00, 0xE38400),
]
PROTECTED_OWN = [
    ("P0_header_except_correction_word", 0x000000, CORRECTION_OFF),
    ("P1_updater_code_UPD", 0x000200, HDR1_OFF),
    ("P2_hdr1", HDR1_OFF, HDR2_OFF),
    ("P3_hdr2", HDR2_OFF, VOLA_OFF),
    ("P8_hdr3", HDR3_OFF, DRAM_OFF),
    ("P9_drampar3v", DRAM_OFF, EXTENT),
    ("P10_trailer", EXTENT, SIZE),
]

ENV = os.environ.copy()
ENV["PYTHONDONTWRITEBYTECODE"] = "1"

CREATED: list[str] = []  # relative paths created by this run and to be deleted
TEMP_FILES: list[Path] = []


# --------------------------------------------------------------------------- helpers
def sha256_bytes(b) -> str:
    return hashlib.sha256(bytes(b)).hexdigest()


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def u32(buf, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def align64(x: int) -> int:
    return (x + 0x3F) & ~0x3F


def hx_range(s: int, e: int) -> list[str]:
    return [f"0x{s:08x}", f"0x{e:08x}"]


def run_cmd(args, timeout: int = 900):
    return subprocess.run(
        args, cwd=str(ROOT), env=ENV, capture_output=True, text=True, timeout=timeout
    )


def provenance_fail(msg: str):
    print(f"PROVENANCE FAIL: {msg}")
    raise SystemExit(2)


def git_status_lines() -> list[str]:
    r = run_cmd(["git", "status", "--porcelain"], timeout=60)
    if r.returncode != 0:
        provenance_fail(f"git status failed: {r.stderr.strip()}")
    return [ln for ln in r.stdout.splitlines() if ln.strip()]


def pyc_snapshot() -> set[str]:
    out = set()
    for d in ("scripts/images/__pycache__", "tests/__pycache__"):
        p = ROOT / d
        if p.is_dir():
            for f in p.iterdir():
                if f.suffix == ".pyc":
                    out.add(str(f.relative_to(ROOT)))
    return out


def check_provenance():
    """Hash-pin every input; exit 2 on any drift. Returns detail string."""
    items = [
        (STOCK_REL, SIZE, STOCK_SHA, "stock"),
        (APP_REL, APP_SIZE, APP_SHA, "APP slice"),
        (UPD_REL, UPD_SIZE, UPD_SHA, "UPD slice"),
        (SIGNED_REL, SIZE, SIGNED_SHA, "Sitting-2 signed"),
        (BUILDER_REL, None, BUILDER_SHA, "builder"),
        (FLASH_GATE_REL, None, FLASH_GATE_SHA, "flash_gate"),
        (SELFTEST_CAND_REL, SIZE, SELFTEST_CAND_SHA, "T-469 selftest candidate"),
        (ROUNDTRIP_CAND_REL, SIZE, ROUNDTRIP_CAND_SHA, "T-469 roundtrip candidate"),
    ]
    for rel, size, sha, label in items:
        p = ROOT / rel
        if not p.is_file():
            provenance_fail(f"missing {label}: {rel}")
        if size is not None and p.stat().st_size != size:
            provenance_fail(f"{label} size {p.stat().st_size} != {size}")
        got = sha256_file(p)
        if got != sha:
            provenance_fail(f"{label} sha256 {got} != pinned {sha}")
    for rel, sha in TRACKED_PINS.items():
        p = ROOT / rel
        if not p.is_file():
            provenance_fail(f"missing tracked output {rel}")
        got = sha256_file(p)
        if got != sha:
            provenance_fail(f"tracked output {rel} sha256 {got} != pinned {sha}")
    if not Path(VENV_PY).is_file():
        provenance_fail(f"missing interpreter {VENV_PY}")
    r = run_cmd([VENV_PY, "-c", "import capstone; print(capstone.__version__)"], timeout=60)
    if r.returncode != 0 or r.stdout.strip() != "5.0.7":
        provenance_fail(f"venv python/capstone check failed: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
    return (
        "8 pinned inputs + 4 tracked outputs hash-verified; "
        "venv python capstone=5.0.7"
    )


# --------------------------------------------------------------------------- fresh model
def sum16(img, lo: int, hi: int) -> int:
    """Fresh implementation 1: builtin sum over a byte slice, mod 2^16."""
    return sum(img[lo:hi]) & 0xFFFF


def sum16_hist(img, lo: int, hi: int) -> int:
    """Fresh implementation 2: histogram via bytes.count over values 1..255."""
    seg = img[lo:hi]
    return sum(v * seg.count(v) for v in range(1, 256)) & 0xFFFF


def ranges_sum16(img, ranges) -> int:
    tot = 0
    for s, e in ranges:
        if e > s:
            tot = (tot + sum16(img, s, e)) & 0xFFFF
    return tot


def derive_model(app: bytes) -> dict:
    W = struct.unpack_from("<44I", app, TABLE_OFF)
    if W[0] != 6 or W[1] != 0x98400500:
        raise AssertionError(f"table header w0={W[0]} w1={W[1]:#x}")
    bits = [i for i in range(32) if (W[1] >> i) & 1]
    stages = [b + 1 for b in bits]
    if stages != STAGES:
        raise AssertionError(f"stages {stages}")
    rows = [tuple(W[8 + 4 * k : 12 + 4 * k]) for k in range(6)]
    hole_lo_lit, hole_hi_lit = u32(app, 0xF378), u32(app, 0xF37C)
    if (hole_lo_lit, hole_hi_lit) != (0x0098B3FF, 0x00ADA280):
        raise AssertionError("hole literal mismatch")
    hole_lo, hole_hi = hole_lo_lit // 0x200, hole_hi_lit // 0x200
    if (hole_lo, hole_hi) != (0x4C59, 0x56D1):
        raise AssertionError(f"hole sectors {hole_lo:#x}/{hole_hi:#x}")
    ad4 = (APP_SIZE + 0x1FF) >> 9
    if ad4 != 0x71C2:
        raise AssertionError(f"AD4 {ad4:#x}")
    entry_sectors = [
        (0x100, rows[0][0]),
        (hole_hi, rows[0][1]),
        (W[5], hole_lo),
        (W[6], rows[0][2]),
        (W[2], W[3]),
        (W[3], ad4),
    ]
    entry_bytes = [(s * 0x200, e * 0x200) for s, e in entry_sectors]
    if entry_bytes != ENTRY_BYTES_EXPECTED:
        raise AssertionError(f"entry bytes {[(hex(a), hex(b)) for a, b in entry_bytes]}")
    bands = []
    a_prev, b_prev, c_prev = rows[0][0], rows[0][1], rows[0][2]
    d_prev = align64(rows[0][3])
    for k in range(6):
        w0, w1, w2, w3 = rows[k]
        bands.append(
            {
                "stage": STAGES[k],
                "A": (a_prev * 0x200, w0 * 0x200),
                "B": (b_prev * 0x200, w1 * 0x200),
                "C": (c_prev * 0x200, w2 * 0x200),
                "D": (d_prev, align64(w3)),
                "hole": (hole_lo * 0x200, hole_hi * 0x200) if k == 1 else None,
            }
        )
        a_prev, b_prev, c_prev, d_prev = w0, w1, w2, align64(w3)
    for key in ("A", "B", "C", "D"):
        if bands[0][key][1] > bands[0][key][0]:
            raise AssertionError(f"stage-9 {key} band nonempty")
    if any(b["D"][0] < 0xE68880 or b["D"][0] < APP_SIZE for b in bands):
        raise AssertionError("D band starts inside APP")
    pieces = list(entry_bytes)
    for b in bands:
        for key in ("A", "B", "C"):
            s, e = b[key]
            if e > s:
                pieces.append((s, e))
        if b["hole"]:
            pieces.append(b["hole"])
    pieces.sort()
    pos = 0x20000
    for s, e in pieces:
        if s != pos:
            raise AssertionError(f"tiling gap/overlap at {s:#x}, expected {pos:#x}")
        pos = e
    if pos != APP_SIZE or len(pieces) != 22:
        raise AssertionError(f"tiling end {pos:#x}, pieces {len(pieces)}")
    if W[7] != 0xE37C00 or align64(W[11]) != 0xE68880:
        raise AssertionError(f".bss table words {W[7]:#x}/{W[11]:#x}")
    present = [u32(app, EXPECTED_OFF + 4 * k) for k in range(6)]
    if present != STOCK_WORDS:
        raise AssertionError(f"stock table words {[hex(x) for x in present]}")
    return {
        "W": W,
        "rows": rows,
        "entry_sectors": entry_sectors,
        "entry_bytes": entry_bytes,
        "bands": bands,
        "hole_sectors": (hole_lo, hole_hi),
        "hole_bytes": (hole_lo * 0x200, hole_hi * 0x200),
        "ad4": ad4,
        "present": present,
    }


def stage_words(app_img: bytes, model: dict) -> list[int]:
    words = [ranges_sum16(app_img, model["entry_bytes"])]
    for k in range(1, 6):
        b = model["bands"][k]
        rr = [b["A"], b["B"], b["C"]]
        if b["hole"]:
            rr.append(b["hole"])
        words.append(ranges_sum16(app_img, rr))
    return words


def alt_stage_words(app_img: bytes, model: dict) -> list[int]:
    words = [ranges_sum16_alt(app_img, model["entry_bytes"])]
    for k in range(1, 6):
        b = model["bands"][k]
        rr = [b["A"], b["B"], b["C"]]
        if b["hole"]:
            rr.append(b["hole"])
        words.append(ranges_sum16_alt(app_img, rr))
    return words


def ranges_sum16_alt(img, ranges) -> int:
    tot = 0
    for s, e in ranges:
        if e > s:
            tot = (tot + sum16_hist(img, s, e)) & 0xFFFF
    return tot


def checksum12_own(app_img: bytes) -> tuple[int, int]:
    return (
        sum16(app_img, 0, 0x40000),
        sum16(app_img, 0x40000, len(app_img)),
    )


def container_sum(img) -> int:
    """Fresh 32-bit LE additive sum over [0, EXTENT), short last word zero-padded."""
    data = img[:EXTENT]
    rem = len(data) % 4
    if rem:
        data = data + b"\x00" * (4 - rem)
    total = 0
    step = 1 << 20
    for off in range(0, len(data), step):
        chunk = data[off : off + step]
        n = len(chunk) // 4
        total = (total + sum(struct.unpack("<%dI" % n, chunk))) & 0xFFFFFFFF
    return total


def required_correction(img) -> int:
    """Fresh computation of the 0x1FC word: -(sum of all other words) mod 2^32."""
    total = container_sum(img)
    stored = u32(img, CORRECTION_OFF)
    others = (total - stored) & 0xFFFFFFFF
    return (-others) & 0xFFFFFFFF


def diff_runs_fast(a, b, block: int = 1 << 20):
    if len(a) != len(b):
        raise AssertionError("diff length mismatch")
    runs = []
    n = len(a)
    base = 0
    while base < n:
        x = a[base : base + block]
        y = b[base : base + block]
        if x != y:
            m = len(x)
            i = 0
            while i < m:
                if x[i] != y[i]:
                    j = i + 1
                    while j < m and x[j] != y[j]:
                        j += 1
                    s, e = base + i, base + j
                    if runs and runs[-1][1] == s:
                        runs[-1] = (runs[-1][0], e)
                    else:
                        runs.append((s, e))
                    i = j
                else:
                    i += 1
        base += block
    return runs


def protected_report(stock: bytes, cand: bytes) -> dict:
    out = {}
    for name, s, e in PROTECTED_OWN:
        out[name] = stock[s:e] == cand[s:e]
    return out


def header_diff_bytes(stock: bytes, cand: bytes) -> list[int]:
    return [i for i in range(0x200) if stock[i] != cand[i]]


def my_build(stock: bytes, changes: list[tuple[int, bytes]], model: dict):
    """Apply APP-offset changes, recompute 6 stage words + 0x1FC fresh."""
    cand = bytearray(stock)
    for app_off, blob in changes:
        c = APP_OFF + app_off
        cand[c : c + len(blob)] = blob
    cand_app = bytes(cand[APP_OFF : APP_OFF + APP_SIZE])
    words = stage_words(cand_app, model)
    for k, w in enumerate(words):
        struct.pack_into("<I", cand, APP_OFF + EXPECTED_OFF + 4 * k, w)
    corr = required_correction(cand)
    struct.pack_into("<I", cand, CORRECTION_OFF, corr)
    if container_sum(cand) != 0:
        raise AssertionError("my_build container sum != 0")
    return bytes(cand), words, corr


def spec_changes(spec: dict) -> list[tuple[int, bytes, dict]]:
    out = []
    for c in spec["changes"]:
        vs = int(c["va_start"], 16) if isinstance(c["va_start"], str) else c["va_start"]
        ve = int(c["va_end"], 16) if isinstance(c["va_end"], str) else c["va_end"]
        blob = bytes.fromhex(c["hex_bytes"])
        if ve - vs != len(blob):
            raise AssertionError(f"change length mismatch {c}")
        out.append((vs - BASE, blob, c))
    return out


def manifest_diff_runs(manifest: dict):
    runs = []
    for item in manifest["build"]["verify"]["diff"]["manifest"]:
        runs.append(
            (
                int(item["container_range"][0], 16),
                int(item["container_range"][1], 16),
            )
        )
    return runs


def parse_hex_int(s: str) -> int:
    return int(str(s), 16)


# --------------------------------------------------------------------------- runner
class Runner:
    def __init__(self):
        self.passed = 0
        self.failed = 0

    def check(self, name: str, fn):
        try:
            detail = fn()
        except Exception as exc:  # report every failure
            self.failed += 1
            msg = f"{type(exc).__name__}: {exc}".replace("\n", " ")
            print(f"FAIL {name}: {msg[:800]}")
            return
        self.passed += 1
        suffix = f": {detail}" if detail else ""
        print(f"PASS {name}{suffix}")


def cleanup_created():
    for rel in list(CREATED):
        p = ROOT / rel
        try:
            if p.exists():
                p.unlink()
        except OSError as exc:
            print(f"WARN cleanup failed {p}: {exc}")
    for p in list(TEMP_FILES):
        try:
            if p.exists():
                p.unlink()
        except OSError as exc:
            print(f"WARN cleanup failed {p}: {exc}")
    # remove temp dir only if empty and it is our fixed dir
    try:
        if TMP_BASE.is_dir() and not any(TMP_BASE.iterdir()):
            TMP_BASE.rmdir()
    except OSError:
        pass


# --------------------------------------------------------------------------- main
def main() -> int:
    os.chdir(ROOT)
    provenance_detail = check_provenance()

    # Snapshot housekeeping state BEFORE any builder run.
    pre_status = git_status_lines()
    pre_pyc = pyc_snapshot()
    pre_build_listing = set(os.listdir(ROOT / "build" / "images"))
    pre_research_listing = set(os.listdir(ROOT / "research" / "images"))
    pre_tracked = {rel: sha256_file(ROOT / rel) for rel in TRACKED_PINS}

    stock = (ROOT / STOCK_REL).read_bytes()
    signed = (ROOT / SIGNED_REL).read_bytes()
    app_slice = (ROOT / APP_REL).read_bytes()
    upd_slice = (ROOT / UPD_REL).read_bytes()
    stock_app = stock[APP_OFF : APP_OFF + APP_SIZE]
    signed_app = signed[APP_OFF : APP_OFF + APP_SIZE]

    r = Runner()

    # ============================================================ A. provenance & fresh model
    r.check("provenance_inputs", lambda: provenance_detail)

    def c_provenance_slices():
        if len(stock) != SIZE or len(signed) != SIZE:
            raise AssertionError("container size")
        if stock_app != app_slice:
            raise AssertionError("APP slice != stock APP part")
        if stock[0x200:HDR1_OFF] != upd_slice:
            raise AssertionError("UPD slice != stock UPD part")
        if len(app_slice) != APP_SIZE or len(upd_slice) != UPD_SIZE:
            raise AssertionError("slice sizes")
        if (u32(stock, 0x10), u32(stock, 0x14), u32(stock, 0x18), u32(stock, 0x1C),
                u32(stock, 0x24), u32(stock, 0x28)) != (
                EXTENT, HDR1_OFF, HDR2_OFF, APP_OFF, HDR3_OFF, DRAM_OFF):
            raise AssertionError("header offsets")
        return "APP slice == stock [0x08FE3D20,0x09E1C120); UPD slice == stock [0x200,0xA2C00); header offsets pinned"

    r.check("provenance_slices_match_stock", c_provenance_slices)

    def c_provenance_housekeeping_pre():
        if pre_tracked != TRACKED_PINS:
            raise AssertionError("tracked hashes != pins")
        if any(not ln.startswith("?? ") for ln in pre_status):
            raise AssertionError(f"pre-existing modified tracked files: {pre_status}")
        return (
            f"4 tracked t469 outputs match pins; git status untracked-only: "
            f"{len(pre_status)} line(s); build/images={len(pre_build_listing)} entries"
        )

    r.check("provenance_housekeeping_pre", c_provenance_housekeeping_pre)

    model = derive_model(app_slice)

    def c_fresh_model():
        words = stage_words(stock_app, model)
        if words != STOCK_WORDS:
            raise AssertionError(f"fresh stock words {[hex(x) for x in words]}")
        alt = alt_stage_words(stock_app, model)
        if alt != words:
            raise AssertionError("sum impls disagree on stock")
        if model["present"] != words:
            raise AssertionError("stock present words != computed")
        sw = alt_stage_words(signed_app, model)
        if sw != SIGNED_WORDS:
            raise AssertionError(f"fresh signed words {[hex(x) for x in sw]}")
        if stage_words(signed_app, model) != sw:
            raise AssertionError("sum impls disagree on signed")
        return (
            "22 pieces tile [0x20000,0xE38400); 6 stock words [0x8e05,0xbde6,0xcd8f,"
            "0xd350,0x9677,0xb757] via 2 fresh impls; signed [0xda0e,0xbde6,0xcd8f,0xd2e6,0x966b,0xb757]"
        )

    r.check("fresh_model_decode_and_stock_words", c_fresh_model)

    def c_fresh_stock_checksums():
        if container_sum(stock) != 0:
            raise AssertionError(f"stock container sum {container_sum(stock):#x}")
        stored = u32(stock, CORRECTION_OFF)
        req = required_correction(stock)
        if stored != req or stored != 0x03B263C0:
            raise AssertionError(f"stock 0x1FC {stored:#x} required {req:#x}")
        c1, c2 = checksum12_own(stock_app)
        alt1 = sum16_hist(stock_app, 0, 0x40000)
        alt2 = sum16_hist(stock_app, 0x40000, APP_SIZE)
        if (c1, c2) != (0x3828, 0x3FA3) or (alt1, alt2) != (c1, c2):
            raise AssertionError(f"stock checksums {c1:#x}/{c2:#x} alt {alt1:#x}/{alt2:#x}")
        sc1, sc2 = checksum12_own(signed_app)
        if (sc1, sc2) != (0x3829, 0x8B36):
            raise AssertionError(f"signed checksums {sc1:#x}/{sc2:#x}")
        if (sum16_hist(signed_app, 0, 0x40000), sum16_hist(signed_app, 0x40000, APP_SIZE)) != (sc1, sc2):
            raise AssertionError("signed checksum alt impl disagree")
        if container_sum(signed) != 0:
            raise AssertionError(f"signed container sum {container_sum(signed):#x}")
        if u32(signed, CORRECTION_OFF) != required_correction(signed):
            raise AssertionError("signed 0x1FC != required")
        return (
            f"stock sum=0 0x1FC=0x{stored:08x}; cksum 0x3828/0x3fa3; "
            f"signed sum=0 0x1FC=0x{u32(signed, CORRECTION_OFF):08x}; cksum 0x3829/0x8b36"
        )

    r.check("fresh_stock_container_checksums", c_fresh_stock_checksums)

    def c_independent_reconstruct():
        pieces = [
            stock[:0x200],
            upd_slice,
            stock[HDR1_OFF:APP_OFF],
            app_slice,
            stock[HDR3_OFF:],
        ]
        rebuilt = b"".join(pieces)
        if len(rebuilt) != SIZE:
            raise AssertionError(f"rebuilt size {len(rebuilt)}")
        if rebuilt != stock:
            raise AssertionError("rebuilt bytes != stock")
        sh = sha256_bytes(rebuilt)
        if sh != STOCK_SHA:
            raise AssertionError(f"rebuilt SHA {sh}")
        return (
            f"stock[:0x200] + UPD slice + stock[0xA2C00:0x8FE3D20] + APP slice + "
            f"stock[0x9E1C120:] == stock ({SIZE} B) sha256={sh}"
        )

    r.check("independent_stock_reconstruction", c_independent_reconstruct)

    # ============================================================ B. CLI modes
    def c_cli_roundtrip():
        res = run_cmd([VENV_PY, BUILDER_REL, "roundtrip"], timeout=300)
        if res.returncode != 0:
            raise AssertionError(f"exit {res.returncode}: {res.stderr[:400]}")
        if "PASS round-trip (c)" not in res.stdout:
            raise AssertionError("missing round-trip (c) line")
        lines = [ln for ln in res.stdout.splitlines() if "round-trip" in ln]
        return f"exit 0; " + " | ".join(lines[-2:])

    r.check("cli_roundtrip_exit0", c_cli_roundtrip)

    def c_roundtrip_bytes():
        p = ROOT / ROUNDTRIP_CAND_REL
        if not p.is_file():
            raise AssertionError("roundtrip candidate missing")
        if p.stat().st_size != SIZE:
            raise AssertionError("roundtrip size mismatch")
        sha = sha256_file(p)
        if sha != STOCK_SHA:
            raise AssertionError(f"roundtrip SHA {sha}")
        if p.read_bytes() != stock:
            raise AssertionError("roundtrip bytes != stock")
        return f"byte-identical to stock ({SIZE} B) sha256={sha}"

    r.check("roundtrip_output_byte_identical", c_roundtrip_bytes)

    def c_tracked_after_roundtrip():
        got = {rel: sha256_file(ROOT / rel) for rel in TRACKED_PINS}
        bad = {k: v for k, v in got.items() if v != TRACKED_PINS[k]}
        if bad:
            raise AssertionError(f"tracked outputs changed: {bad}")
        return "4 tracked t469 outputs unchanged"

    r.check("tracked_outputs_unchanged_after_roundtrip", c_tracked_after_roundtrip)

    selftest_stdout = {}

    def c_cli_selftest():
        res = run_cmd([VENV_PY, BUILDER_REL, "selftest"], timeout=900)
        selftest_stdout["text"] = res.stdout
        selftest_stdout["rc"] = res.returncode
        if res.returncode != 0:
            raise AssertionError(f"exit {res.returncode}: {res.stderr[:400]}")
        if "selftest: 41/41 PASS" not in res.stdout:
            raise AssertionError("missing 'selftest: 41/41 PASS'")
        rec = []
        for ln in res.stdout.splitlines():
            # "PASS D4 synthetic emit: ..." is an informational print, not a record line
            if "synthetic emit:" in ln:
                continue
            m = re.match(r"^(PASS|FAIL) ((?:D\d|M\d)[A-Za-z0-9]*) ", ln)
            if m:
                rec.append((m.group(1), m.group(2), ln))
        if len(rec) != 41:
            raise AssertionError(f"parsed {len(rec)} selftest record lines, expected 41")
        fails = [x for x in rec if x[0] != "PASS"]
        if fails:
            raise AssertionError(f"FAIL record lines: {[x[2][:80] for x in fails]}")
        # Cross-check every record name from the results JSON appears as a PASS line.
        jdata = json.loads((ROOT / SELFTEST_RESULTS_REL).read_text())
        missing = [c["name"] for c in jdata.get("checks", [])
                   if f"PASS {c['name']}" not in res.stdout]
        if missing:
            raise AssertionError(f"record lines missing from stdout: {missing[:3]}")
        selftest_stdout["records"] = rec
        mutants = [x[1] for x in rec if x[1].startswith("M")]
        return (
            f"exit 0; 41/41 PASS record lines (informational 'PASS D4 synthetic emit' "
            f"line excluded; all 41 results-JSON names matched); mutant ids: {','.join(mutants)}"
        )

    r.check("cli_selftest_exit0_41", c_cli_selftest)

    def c_selftest_json():
        data = json.loads((ROOT / SELFTEST_RESULTS_REL).read_text())
        checks = data.get("checks", [])
        if len(checks) != 41 or data.get("verdict") != "PASS" or data.get("failures"):
            raise AssertionError(f"results json checks={len(checks)} verdict={data.get('verdict')} failures={data.get('failures')}")
        if any(c.get("result") != "PASS" for c in checks):
            raise AssertionError("non-PASS check in results json")
        if data.get("script_sha256") != BUILDER_SHA:
            raise AssertionError("results json script_sha256 != builder pin")
        names = " | ".join(c["name"] for c in checks)
        for token in ("M1 address mutant", "M2a range mutant", "M2b range mutant",
                      "M3 range mutant", "M4f base mutant", "M5 sum mutant",
                      "M6a", "M6b2", "M7a", "M8 provenance drift", "D4 determinism"):
            if token not in names:
                raise AssertionError(f"results json missing token {token!r}")
        return "41 checks all PASS; verdict PASS; failures []; script_sha256 matches builder pin"

    r.check("selftest_results_json_41", c_selftest_json)

    def c_selftest_source_audit():
        src = (ROOT / BUILDER_REL).read_text()
        # The generic refusal helper must fail when no exception occurs.
        if "except (CheckFail, StopInput) as e:" not in src:
            raise AssertionError("expect_refusal catch clause not found")
        if 'record(name, False, "was NOT refused")' not in src:
            raise AssertionError("expect_refusal 'was NOT refused' branch missing")
        # stage11 mutant helper accepts direct mismatch OR fail-closed anchor.
        if "def stage11_mutant_result(rep):" not in src:
            raise AssertionError("stage11_mutant_result missing")
        if 'return (not rows[0]["match"])' not in src or "return bool(rc)" not in src:
            raise AssertionError("stage11_mutant_result acceptance branches missing")
        # M1 must require the specific stage_word stage-28 violation.
        if 'm1_bad = any(v["check"] == "stage_word" and v["stage"] == "28"' not in src:
            raise AssertionError("M1 condition missing")
        # M4f must check that the shifted base clears bss_ban violations.
        if 'base_wrongly_accepts = not any(v["check"] == "bss_ban"' not in src:
            raise AssertionError("M4f condition missing")
        # M5 must require container_sum violation.
        if 'any(v["check"] == "container_sum" for v in rep_flip["violations"])' not in src:
            raise AssertionError("M5 condition missing")
        # Report the audit observation: expect_refusal does not pin messages.
        return (
            "41 records mapped to report §8; expect_refusal is message-agnostic "
            "(catches CheckFail/StopInput only; no reason pin); stage11_mutant_result "
            "accepts stage-11 mismatch OR fail-closed stage_recompute anchor (intended); "
            "M1/M4f/M5 conditions pinned; see T-477 report audit notes"
        )

    r.check("selftest_source_audit", c_selftest_source_audit)

    r.check("tracked_outputs_unchanged_after_selftest", c_tracked_after_roundtrip)

    def c_cli_verify_stock():
        res = run_cmd([VENV_PY, BUILDER_REL, "verify", STOCK_REL], timeout=300)
        if res.returncode != 0:
            raise AssertionError(f"exit {res.returncode}: {res.stderr[:300]}")
        if "verdict: PASS" not in res.stdout or "VIOLATION:" in res.stdout:
            raise AssertionError("verdict not PASS / violation present")
        if res.stdout.count("[OK ]") != 6:
            raise AssertionError(f"stage OK count {res.stdout.count('[OK ]')}")
        if "diff vs stock: 0 runs / 0 bytes" not in res.stdout:
            raise AssertionError("diff line unexpected")
        return "exit 0; verdict PASS; 6/6 stages OK; 0 violations; diff 0 runs/0 bytes"

    r.check("cli_verify_stock_exit0", c_cli_verify_stock)

    def c_cli_verify_signed():
        res = run_cmd([VENV_PY, BUILDER_REL, "verify", SIGNED_REL], timeout=300)
        if res.returncode != 1:
            raise AssertionError(f"exit {res.returncode}, expected 1")
        out = res.stdout
        if "verdict: REFUSED" not in out:
            raise AssertionError("verdict not REFUSED")
        nviol = out.count("VIOLATION:")
        if nviol != 34:
            raise AssertionError(f"VIOLATION count {nviol}, expected 34 (30 bss + 3 stage + 1 trailer)")
        for token in ("'check': 'bss_ban'", "'stage': '9 (entry)'", "'stage': '28'",
                      "'stage': '29'", "0xda0e", "0xd2e6", "0x966b", "P10_trailer",
                      "0x8e05", "0xd350", "0x9677"):
            if token not in out:
                raise AssertionError(f"missing token {token!r} in verify output")
        bss_count = out.count("'check': 'bss_ban'")
        if bss_count != 30:
            raise AssertionError(f"bss_ban violation count {bss_count}")
        return (
            f"exit 1; verdict REFUSED; {nviol} violations = 30 bss_ban + 3 stage_word "
            "(9/28/29: 0xda0e/0xd2e6/0x966b vs 0x8e05/0xd350/0x9677) + P10_trailer"
        )

    r.check("cli_verify_signed_exit1_refused", c_cli_verify_signed)

    signed_runs = diff_runs_fast(stock, signed)

    def c_signed_diff_bss():
        app_runs = [(s, e) for s, e in signed_runs if APP_OFF <= s < APP_OFF + APP_SIZE]
        bss_hits = [
            (s - APP_OFF, e - APP_OFF)
            for s, e in app_runs
            if s - APP_OFF < 0xE68880 and 0xE37C00 < e - APP_OFF
        ]
        if len(bss_hits) != 30:
            raise AssertionError(f"bss runs {len(bss_hits)}, expected 30")
        span = (min(s for s, e in bss_hits), max(e for s, e in bss_hits))
        if span != (0xE38274, 0xE38348):
            raise AssertionError(f"bss span {span} != cave")
        if sum(e - s for s, e in bss_hits) != 170:
            raise AssertionError(f"bss differing bytes {sum(e-s for s,e in bss_hits)} != 170")
        if not all(0xE38274 <= s and e <= 0xE38348 for s, e in bss_hits):
            raise AssertionError("bss run outside cave")
        app_bytes = sum(e - s for s, e in app_runs)
        if len(app_runs) != 34 or app_bytes != 176:
            raise AssertionError(f"APP runs {len(app_runs)}/{app_bytes}, expected 34/176")
        non_app = [(s, e) for s, e in signed_runs if not (APP_OFF <= s < APP_OFF + APP_SIZE)]
        hdr = [(s, e) for s, e in non_app if s < 0x200]
        trl = [(s, e) for s, e in non_app if s >= EXTENT]
        other = [x for x in non_app if x not in hdr and x not in trl]
        if other:
            raise AssertionError(f"unexpected non-APP runs {other}")
        if hdr != [(0x1FC, 0x200)]:
            raise AssertionError(f"header runs {hdr}")
        if trl != [(0x9E1D16A, 0x9E1D26A)]:
            raise AssertionError(f"trailer runs {trl}")
        return (
            "36 runs/436 B: 34 APP runs/176 B (V1 1 + site 3 + V2 1 + V3 1 + cave 30 runs/170 B "
            "span [0x40E38274,0x40E38348)); header [0x1FC,0x200) 4 B; trailer V-slot 256 B"
        )

    r.check("signed_independent_diff_and_bss", c_signed_diff_bss)

    def c_signed_stage_sums():
        words = stage_words(signed_app, model)
        if words != SIGNED_WORDS:
            raise AssertionError(f"signed sums {[hex(x) for x in words]}")
        if alt_stage_words(signed_app, model) != words:
            raise AssertionError("sum impls disagree on signed")
        present = [u32(signed_app, EXPECTED_OFF + 4 * k) for k in range(6)]
        if present != STOCK_WORDS:
            raise AssertionError("signed present words not stock")
        mism = [k for k in range(6) if words[k] != present[k]]
        if mism != [0, 3, 4]:
            raise AssertionError(f"mismatch idx {mism}")
        return (
            "signed sums [0xda0e,0xbde6,0xcd8f,0xd2e6,0x966b,0xb757]; present stock; "
            "mismatch stages 9(0xda0e!=0x8e05), 28(0xd2e6!=0xd350), 29(0x966b!=0x9677)"
        )

    r.check("signed_independent_stage_sums", c_signed_stage_sums)

    def c_signed_summary():
        if container_sum(signed) != 0:
            raise AssertionError("signed sum != 0")
        if u32(signed, CORRECTION_OFF) != required_correction(signed):
            raise AssertionError("signed 0x1FC != required")
        if checksum12_own(signed_app) != (0x3829, 0x8B36):
            raise AssertionError("signed checksums")
        pr = protected_report(stock, signed)
        # only trailer differs; P0 excludes 0x1FC
        for name, ok in pr.items():
            if name == "P10_trailer":
                if ok:
                    raise AssertionError("trailer not flagged")
            elif not ok:
                raise AssertionError(f"protected {name} differs")
        hdr = header_diff_bytes(stock, signed)
        if any(not (CORRECTION_OFF <= i < CORRECTION_OFF + 4) for i in hdr):
            raise AssertionError(f"header diffs outside 0x1FC: {hdr}")
        return (
            f"container sum 0, 0x1FC=0x{u32(signed, CORRECTION_OFF):08x} == required; "
            "cksum 0x3829/0x8b36; only P10_trailer differs; header diffs only 0x1FC..0x200"
        )

    r.check("signed_independent_container_checksums_protected", c_signed_summary)

    # ============================================================ C. builds via CLI
    def load_spec(rel):
        return json.loads((ROOT / rel).read_text())

    def analyze_candidate(tag, cand_rel, manifest_rel, spec):
        """Return (own_detail, manifest_detail, sha, c1, c2, runs, hdr) from fresh code."""
        changes = spec_changes(spec)
        my_cand, my_words, my_corr = my_build(
            stock, [(off, blob) for off, blob, _c in changes], model
        )
        cand_path = ROOT / cand_rel
        cand = cand_path.read_bytes()
        if len(cand) != SIZE:
            raise AssertionError(f"{tag}: candidate size {len(cand)}")
        if cand != my_cand:
            raise AssertionError(f"{tag}: emitted bytes != my independent build")
        sha = sha256_bytes(cand)
        runs = diff_runs_fast(stock, cand)
        app = cand[APP_OFF : APP_OFF + APP_SIZE]
        # fresh own checks
        csum = container_sum(cand)
        stored = u32(cand, CORRECTION_OFF)
        req = required_correction(cand)
        if csum != 0 or stored != req or stored != my_corr:
            raise AssertionError(f"{tag}: container sum {csum:#x} stored {stored:#x} req {req:#x} my {my_corr:#x}")
        if stage_words(app, model) != my_words:
            raise AssertionError(f"{tag}: fresh stage sums differ")
        present = [u32(cand[APP_OFF : APP_OFF + APP_SIZE], EXPECTED_OFF + 4 * k) for k in range(6)]
        if present != my_words:
            raise AssertionError(f"{tag}: present words != fresh words")
        c1, c2 = checksum12_own(app)
        pr = protected_report(stock, cand)
        if not all(pr.values()):
            raise AssertionError(f"{tag}: protected differs {pr}")
        hdr = header_diff_bytes(stock, cand)
        if any(not (CORRECTION_OFF <= i < CORRECTION_OFF + 4) for i in hdr):
            raise AssertionError(f"{tag}: header diffs outside 0x1FC: {hdr}")
        # manifest agreement
        man = json.loads((ROOT / manifest_rel).read_text())
        if man.get("task") != "T-469" or man.get("script_sha256") != BUILDER_SHA:
            raise AssertionError(f"{tag}: manifest task/script_sha mismatch")
        if man["output"]["path"] != cand_rel or man["output"]["size"] != SIZE or man["output"]["sha256"] != sha:
            raise AssertionError(f"{tag}: manifest output mismatch")
        if man.get("spec") != spec:
            raise AssertionError(f"{tag}: manifest spec != input spec")
        mruns = manifest_diff_runs(man)
        if mruns != runs:
            raise AssertionError(f"{tag}: manifest diff runs {mruns} != my runs {runs}")
        # every diff byte accounted by declared changes, stage words, 0x1FC
        allowed = []
        change_spans = []
        for app_off, blob, _c in changes:
            s, e = APP_OFF + app_off, APP_OFF + app_off + len(blob)
            change_spans.append((s, e))
            if cand[s:e] == stock[s:e]:
                raise AssertionError(f"{tag}: declared change at {hex(app_off)} did not differ")
        allowed.extend(change_spans)
        stock_words = [u32(stock_app, EXPECTED_OFF + 4 * k) for k in range(6)]
        for k in range(6):
            if my_words[k] != stock_words[k]:
                allowed.append((APP_OFF + EXPECTED_OFF + 4 * k, APP_OFF + EXPECTED_OFF + 4 * k + 4))
        if hdr:
            allowed.append((CORRECTION_OFF, CORRECTION_OFF + 4))
        for s, e in runs:
            if not any(s >= a and e <= b for a, b in allowed):
                raise AssertionError(f"{tag}: unexplained diff run [{s:#x},{e:#x})")
        expected_bytes = sum(e - s for s, e in runs)
        # count actual differing bytes inside expected spans
        accounted = 0
        for s, e in change_spans:
            accounted += sum(1 for i in range(s, e) if cand[i] != stock[i])
        for k in range(6):
            base = APP_OFF + EXPECTED_OFF + 4 * k
            accounted += sum(1 for i in range(4) if cand[base + i] != stock[base + i])
        accounted += len(hdr)
        if expected_bytes != accounted:
            raise AssertionError(f"{tag}: diff bytes {expected_bytes} != accounted {accounted}")
        # manifest build details
        b = man["build"]
        if len(b["changes"]) != len(spec["changes"]):
            raise AssertionError(f"{tag}: manifest build.changes count")
        for mc, (app_off, blob, sc) in zip(b["changes"], changes):
            if int(mc["va_range"][0], 16) != BASE + app_off or int(mc["va_range"][1], 16) != BASE + app_off + len(blob):
                raise AssertionError(f"{tag}: manifest change va_range mismatch")
            if int(mc["container_range"][0], 16) != APP_OFF + app_off or int(mc["container_range"][1], 16) != APP_OFF + app_off + len(blob):
                raise AssertionError(f"{tag}: manifest change container_range mismatch")
            if mc["new_bytes"] != blob.hex() or mc["class"] != sc.get("class", "") or mc["note"] != sc.get("note", ""):
                raise AssertionError(f"{tag}: manifest change fields mismatch")
        sw = b["stage_words_written"]
        for k in range(6):
            key = f"0x{BASE + EXPECTED_OFF + 4 * k:08x}"
            if parse_hex_int(sw.get(key, "0x0")) != my_words[k]:
                raise AssertionError(f"{tag}: manifest stage word {key} != {my_words[k]:#x}")
        if parse_hex_int(b["correction_word"]["old"]) != u32(stock, CORRECTION_OFF):
            raise AssertionError(f"{tag}: manifest old correction")
        if parse_hex_int(b["correction_word"]["new"]) != my_corr:
            raise AssertionError(f"{tag}: manifest new correction")
        if parse_hex_int(b["checksum1_candidate"]) != c1 or parse_hex_int(b["checksum2_candidate"]) != c2:
            raise AssertionError(f"{tag}: manifest checksums")
        rep = b["verify"]
        if rep["verdict"] != "PASS" or rep["violations"]:
            raise AssertionError(f"{tag}: manifest verify not PASS/0")
        if rep["diff"]["runs"] != len(runs) or rep["diff"]["bytes"] != expected_bytes:
            raise AssertionError(f"{tag}: manifest verify diff summary")
        if rep["bss_ban"]["violations"]:
            raise AssertionError(f"{tag}: manifest bss_ban violations")
        if not all(v["identical"] for v in rep["protected"].values()):
            raise AssertionError(f"{tag}: manifest protected report")
        for k, row in enumerate(rep["stages"]):
            if not row["match"] or parse_hex_int(row["recomputed"]) != my_words[k] or parse_hex_int(row["present"]) != my_words[k]:
                raise AssertionError(f"{tag}: manifest verify stage {k} row mismatch")
        if parse_hex_int(rep["container_sum"]["stored_0x1fc"]) != my_corr or parse_hex_int(rep["container_sum"]["required_0x1fc"]) != my_corr:
            raise AssertionError(f"{tag}: manifest verify 0x1FC")
        if rep["checksums"]["checksum1_lt_0x40000"] != f"0x{c1:04x}" or rep["checksums"]["checksum2_ge_0x40000"] != f"0x{c2:04x}":
            raise AssertionError(f"{tag}: manifest verify checksums")
        own_detail = (
            f"bytes==my_build; sha={sha[:16]}..; own sums={[hex(x) for x in my_words]} "
            f"0x1FC=0x{my_corr:08x} cksum={c1:#06x}/{c2:#06x}; diff {len(runs)} runs/{expected_bytes} B; "
            f"protected 7/7 identical; hdr_diffs={[f'0x{i:03x}' for i in hdr]}"
        )
        manifest_detail = (
            f"manifest diff == my {len(runs)} runs/{expected_bytes} B; every diff byte in "
            f"declared changes/stage words/0x1FC; verify PASS 0 violations; stage_words/correction/checksums match"
        )
        return own_detail, manifest_detail, sha, c1, c2, runs, hdr

    def cli_verify_pass(cand_rel, tag):
        res = run_cmd([VENV_PY, BUILDER_REL, "verify", cand_rel], timeout=300)
        if res.returncode != 0 or "verdict: PASS" not in res.stdout or "VIOLATION:" in res.stdout:
            raise AssertionError(f"{tag}: verify exit {res.returncode} out={res.stdout[-400:]}")
        if res.stdout.count("[OK ]") != 6:
            raise AssertionError(f"{tag}: verify stage OK count {res.stdout.count('[OK ]')}")
        return f"exit 0; verdict PASS; 6/6 stages OK; 0 violations"

    # --- selftest candidate via CLI build
    def c_build_selftest_spec():
        spec = load_spec(SELFTEST_SPEC_REL)
        pre_c = sha256_file(ROOT / SELFTEST_CAND_REL)
        pre_m = sha256_file(ROOT / SELFTEST_MANIFEST_REL)
        pre_s = sha256_file(ROOT / SELFTEST_SPEC_REL)
        res = run_cmd([VENV_PY, BUILDER_REL, "build", SELFTEST_SPEC_REL], timeout=600)
        if res.returncode != 0:
            raise AssertionError(f"exit {res.returncode}: {res.stderr[:400]}")
        if "PASS build:" not in res.stdout or "PASS manifest:" not in res.stdout:
            raise AssertionError("missing PASS build/manifest lines")
        post_c = sha256_file(ROOT / SELFTEST_CAND_REL)
        post_m = sha256_file(ROOT / SELFTEST_MANIFEST_REL)
        post_s = sha256_file(ROOT / SELFTEST_SPEC_REL)
        if (pre_c, pre_m, pre_s) != (post_c, post_m, post_s):
            raise AssertionError(f"selftest outputs changed: {pre_c[:8]}->{post_c[:8]} {pre_m[:8]}->{post_m[:8]} {pre_s[:8]}->{post_s[:8]}")
        if post_c != SELFTEST_CAND_SHA or post_m != TRACKED_PINS[SELFTEST_MANIFEST_REL]:
            raise AssertionError("selftest candidate/manifest hash != pins")
        selftest_stdout["spec"] = spec
        return f"exit 0; candidate sha={post_c[:16]}.. (unchanged); manifest unchanged; spec unchanged"

    r.check("cli_build_selftest_spec", c_build_selftest_spec)

    selftest_spec = load_spec(SELFTEST_SPEC_REL)

    def c_selftest_candidate_analysis():
        own, man, sha, c1, c2, runs, hdr = analyze_candidate(
            "selftest", SELFTEST_CAND_REL, SELFTEST_MANIFEST_REL, selftest_spec)
        if sha != SELFTEST_CAND_SHA:
            raise AssertionError("selftest candidate sha != pin")
        if runs != [(0x1FC, 0x1FD), (APP_OFF + 0x9A0, APP_OFF + 0x9A1)]:
            raise AssertionError(f"selftest diff runs {runs}")
        if hdr != [0x1FC]:
            raise AssertionError(f"selftest header diffs {hdr}")
        if stage_words((ROOT / SELFTEST_CAND_REL).read_bytes()[APP_OFF:APP_OFF + APP_SIZE], model) != STOCK_WORDS:
            raise AssertionError("V1 changed a stage word")
        selftest_stdout["analysis"] = (own, man)
        return own

    r.check("selftest_candidate_manifest_analysis", c_selftest_candidate_analysis)

    def c_selftest_candidate_verify_fg():
        v = cli_verify_pass(SELFTEST_CAND_REL, "selftest")
        # flash_gate CLI + check_image
        res = run_cmd([VENV_PY, FLASH_GATE_REL, SELFTEST_CAND_REL, "--stock", STOCK_REL], timeout=120)
        if res.returncode != 0 or "VERDICT: PASS" not in res.stdout:
            raise AssertionError(f"flash_gate exit {res.returncode}: {res.stdout[-300:]}")
        fg = load_flash_gate()
        fgres = fg.check_image((ROOT / SELFTEST_CAND_REL).read_bytes(), stock)
        bad = [x for x in fgres if x[0] != "PASS"]
        if bad:
            raise AssertionError(f"flash_gate check_image non-PASS: {bad}")
        if fg.verdict(fgres) != "PASS":
            raise AssertionError("flash_gate verdict != PASS")
        return f"builder verify: {v}; flash_gate CLI exit 0 VERDICT PASS; check_image {len(fgres)} checks all PASS"

    r.check("selftest_candidate_verify_and_flash_gate", c_selftest_candidate_verify_fg)

    r.check("tracked_outputs_unchanged_after_build_selftest", c_tracked_after_roundtrip)

    # --- fresh custom synthetic specs (benign non-C1 edits)
    def write_spec(topic, changes_spec):
        TMP_BASE.mkdir(parents=True, exist_ok=True)
        p = TMP_BASE / f"spec-{topic}.json"
        spec = {"topic": topic, "changes": changes_spec}
        p.write_text(json.dumps(spec, indent=2, sort_keys=True) + "\n")
        TEMP_FILES.append(p)
        return p, spec

    def change_entry(off, new_blob: bytes, cls: str, note: str, prefix: str = "0x40000000"):
        va_s = 0x40000000 + off
        va_e = va_s + len(new_blob)
        return {
            "va_start": hex(va_s),
            "va_end": hex(va_e),
            "hex_bytes": new_blob.hex(),
            "class": cls,
            "note": note,
        }

    # Spec A: non-cave data edit at APP 0x30003 (entry range 1 -> stage 9; high byte of 0x1FC word)
    off_a = 0x30003
    new_a = bytes([stock_app[off_a] ^ 0x01])
    spec_a_entries = [change_entry(off_a, new_a, "data", "T-477 synthetic non-cave edit at APP 0x30003 (NOT FOR FLASH)")]
    path_a, spec_a = write_spec("t477tmp-data30003", spec_a_entries)
    cand_rel_a = "build/images/T-469-t477tmp-data30003-candidate.dat"
    man_rel_a = "research/images/t469-t477tmp-data30003-manifest.json"
    CREATED.extend([cand_rel_a, man_rel_a])
    # Spec B: cave-class edit inside .text at APP 0x200000 (stage 28 A band; NOT C1/T-472)
    off_b = 0x200000
    new_b = bytes([stock_app[off_b + i] ^ 0xA5 for i in range(8)])
    spec_b_entries = [change_entry(off_b, new_b, "cave", "T-477 synthetic .text cave-class edit at 0x40200000 (NOT FOR FLASH)")]
    path_b, spec_b = write_spec("t477tmp-cave200000", spec_b_entries)
    cand_rel_b = "build/images/T-469-t477tmp-cave200000-candidate.dat"
    man_rel_b = "research/images/t469-t477tmp-cave200000-manifest.json"
    CREATED.extend([cand_rel_b, man_rel_b])

    # Spec C: multi-change: cave-class at APP 0x400000 + non-cave data at APP 0x3000
    off_c1 = 0x400000
    new_c1 = bytes([stock_app[off_c1 + i] ^ 0x5A for i in range(8)])
    off_c2 = 0x3000
    new_c2 = bytes([stock_app[off_c2] ^ 0x01])
    spec_c_entries = [
        change_entry(off_c2, new_c2, "data", "T-477 synthetic non-cave edit at APP 0x3000 (NOT FOR FLASH)"),
        change_entry(off_c1, new_c1, "cave", "T-477 synthetic .text cave-class edit at 0x40400000 (NOT FOR FLASH)"),
    ]
    path_c, spec_c = write_spec("t477tmp-multi", spec_c_entries)
    cand_rel_c = "build/images/T-469-t477tmp-multi-candidate.dat"
    man_rel_c = "research/images/t469-t477tmp-multi-manifest.json"
    CREATED.extend([cand_rel_c, man_rel_c])
    changes_a = [(off_a, new_a)]
    changes_c = [(off_c2, new_c2), (off_c1, new_c1)]

    def run_custom_build(tag, path, cand_rel):
        res = run_cmd([VENV_PY, BUILDER_REL, "build", str(path)], timeout=600)
        if res.returncode != 0:
            raise AssertionError(f"{tag}: exit {res.returncode}: {res.stderr[:400]}")
        if f"PASS build: {cand_rel}" not in res.stdout:
            raise AssertionError(f"{tag}: missing PASS build line")
        if not (ROOT / cand_rel).is_file():
            raise AssertionError(f"{tag}: candidate not written")
        sha = sha256_file(ROOT / cand_rel)
        return res, sha

    def make_custom_build_check(tag, path, cand_rel):
        def fn():
            res, sha = run_custom_build(tag, path, cand_rel)
            return f"exit 0; {cand_rel} sha256={sha}"
        return fn

    r.check("custom_A_cli_build_exit0", make_custom_build_check("A", path_a, cand_rel_a))

    def c_custom_A_determinism():
        sha1 = sha256_file(ROOT / cand_rel_a)
        msha1 = sha256_file(ROOT / man_rel_a)
        res2, sha2 = run_custom_build("A2", path_a, cand_rel_a)
        msha2 = sha256_file(ROOT / man_rel_a)
        if sha1 != sha2 or msha1 != msha2:
            raise AssertionError(f"non-deterministic CLI build: {sha1[:12]} vs {sha2[:12]}; manifest {msha1[:12]} vs {msha2[:12]}")
        my_cand_a, _, _ = my_build(stock, changes_a, model)
        if sha1 != sha256_bytes(my_cand_a):
            raise AssertionError("determinism sha != my_build sha")
        del my_cand_a
        return f"two CLI builds identical: candidate sha={sha1[:16]}..; manifest sha={msha1[:16]}.."

    r.check("custom_A_determinism_two_cli_runs", c_custom_A_determinism)

    r.check("custom_B_cli_build_exit0", make_custom_build_check("B", path_b, cand_rel_b))
    r.check("custom_C_cli_build_exit0", make_custom_build_check("C", path_c, cand_rel_c))

    def make_custom_analysis_check(tag, cand_rel, man_rel, spec):
        def fn():
            own, man, sha, c1, c2, runs, hdr = analyze_candidate(
                tag, cand_rel, man_rel, spec)
            # custom checks: expected flash_gate PASS for all three (changes in nonzero stock words)
            fg = load_flash_gate()
            candBytes = (ROOT / cand_rel).read_bytes()
            fgres = fg.check_image(candBytes, stock)
            bad = [x for x in fgres if x[0] != "PASS"]
            if bad:
                raise AssertionError(f"{tag}: flash_gate check_image non-PASS: {bad}")
            fgcli = run_cmd([VENV_PY, FLASH_GATE_REL, cand_rel, "--stock", STOCK_REL], timeout=120)
            if fgcli.returncode != 0 or "VERDICT: PASS" not in fgcli.stdout:
                raise AssertionError(f"{tag}: flash_gate CLI exit {fgcli.returncode} out={fgcli.stdout[-300:]}")
            return f"{own} | {man} | flash_gate exit 0 VERDICT PASS"
        return fn

    r.check("custom_A_own_manifest_analysis", make_custom_analysis_check(
        "A", cand_rel_a, man_rel_a, spec_a))

    def c_custom_A_header_bounds():
        # custom A is designed to change correction byte 0x1FF (upper edge of sanctioned word)
        cand = (ROOT / cand_rel_a).read_bytes()
        hdr = header_diff_bytes(stock, cand)
        if not hdr or any(not (0x1FC <= i < 0x200) for i in hdr):
            raise AssertionError(f"header diffs outside exception: {hdr}")
        if 0x1FF not in hdr:
            raise AssertionError(f"expected 0x1FF in header diffs, got {hdr}")
        if 0x1FB in hdr:
            raise AssertionError("unexpected 0x1FB diff")
        return f"sanctioned [0x1FC,0x200) upper edge accepted: header diffs={[f'0x{i:03x}' for i in hdr]}"

    r.check("custom_A_sanctioned_header_upper_bound", c_custom_A_header_bounds)

    r.check("custom_B_own_manifest_analysis", make_custom_analysis_check(
        "B", cand_rel_b, man_rel_b, spec_b))
    r.check("custom_C_own_manifest_analysis", make_custom_analysis_check(
        "C", cand_rel_c, man_rel_c, spec_c))

    def make_verify_cli_check(cand_rel, tag):
        def fn():
            return cli_verify_pass(cand_rel, tag)
        return fn

    r.check("custom_A_verify_cli_exit0", make_verify_cli_check(cand_rel_a, "A"))
    r.check("custom_B_verify_cli_exit0", make_verify_cli_check(cand_rel_b, "B"))
    r.check("custom_C_verify_cli_exit0", make_verify_cli_check(cand_rel_c, "C"))

    # ============================================================ D. in-memory builder mutants
    with contextlib.redirect_stdout(io.StringIO()):
        builder = load_builder_module()
        t396 = builder.load_machinery()
        dec = builder.decode_all(app_slice)

    def c_dec_matches_my_model():
        if dec["stages"] != STAGES or dec["expected"] != [u32(stock_app, EXPECTED_OFF + 4 * k) for k in range(6)]:
            raise AssertionError("builder dec stages/expected mismatch")
        if dec["entry_ranges"] != model["entry_bytes"]:
            raise AssertionError("builder entry_ranges != my model")
        if dec["bss"] != (BSS_LO, BSS_HI):
            raise AssertionError("builder bss bounds != my model")
        for k in range(6):
            for key in ("stage", "A", "B", "C", "D", "hole"):
                if dec["bands"][k][key] != model["bands"][k][key]:
                    raise AssertionError(f"builder band k={k} {key} mismatch")
        return "builder decode_all result matches my fresh model (ranges, bands, expected, .bss)"

    r.check("builder_decode_matches_my_model", c_dec_matches_my_model)

    def vc(cand, stock_bytes=stock, dec_use=dec, **kw):
        return builder.verify_container(stock, cand, kw.pop("label", "t477 mutant"),
                                        t396, dec_use, stock_app, **kw)

    # M1: stage-28 expected word read address +4 via builder parameter
    def c_M1_addr_shift():
        rep = vc(stock, expected_addr_shift={3: +4}, label="M1 stage28 +4")
        if rep["verdict"] != "REFUSED":
            raise AssertionError("not REFUSED")
        hits = [v for v in rep["violations"] if v["check"] == "stage_word"]
        if len(hits) != 1 or hits[0].get("stage") != "28" or hits[0].get("read_va") != "0x40000ba4":
            raise AssertionError(f"unexpected stage_word violations {hits}")
        if parse_hex_int(hits[0]["recomputed"]) != 0xD350 or parse_hex_int(hits[0]["present"]) != 0x9677:
            raise AssertionError(f"values {hits[0]}")
        if u32(stock_app, 0xBA4) != 0x9677 or stage_words(stock_app, model)[3] != 0xD350:
            raise AssertionError("independent value check failed")
        return f"REFUSED; stage_word 28 read@0x40000ba4 recomputed 0xd350 present 0x9677 (true word at 0xBA0 0xd350; shifted read 0xBA4=0x9677)"

    r.check("mutant_M1_stage28_addr_plus4", c_M1_addr_shift)

    def c_M1_dec_shift():
        import copy
        dec_bad = copy.deepcopy(dec)
        shifted_word = u32(stock_app, EXPECTED_OFF + 4 * 3 + 4)
        dec_bad["expected"][3] = shifted_word
        rep = vc(stock, dec_use=dec_bad, label="M1 dec expected word shifted")
        if rep["verdict"] != "REFUSED":
            raise AssertionError("not REFUSED")
        hits = [v for v in rep["violations"] if v["check"] == "stage_recompute"]
        if not hits:
            raise AssertionError(f"no stage_recompute violation: {rep['violations']}")
        det = hits[0]["detail"]
        if "0xd350" not in det or "0x9677" not in det or "stage-28" not in det:
            raise AssertionError(f"detail {det[:200]}")
        return f"REFUSED; stage_recompute: {det[:160]}"

    r.check("mutant_M1_dec_expected_word_shift", c_M1_dec_shift)

    def c_M4f_base_shift():
        rep = vc(signed, bss_override=(0x40E38348, BSS_HI), label="M4f bss base shifted")
        bss_hits = [v for v in rep["violations"] if v["check"] == "bss_ban"]
        if bss_hits:
            raise AssertionError(f"shifted base still flags {len(bss_hits)} bss runs")
        if rep["bss_ban"]["bounds"] != ["0x40e38348", "0x40e68880"]:
            raise AssertionError(f"bounds {rep['bss_ban']['bounds']}")
        if rep["verdict"] != "REFUSED":
            raise AssertionError("expected other violations to remain")
        true_hits = [v for v in vc(signed, label="M4f true")["violations"] if v["check"] == "bss_ban"]
        if len(true_hits) != 30:
            raise AssertionError(f"true gate bss hits {len(true_hits)}")
        return (
            "true base: 30 bss_ban violations; shifted base [0x40E38348,0x40E68880): 0 bss_ban "
            "violations (cave wrongly cleared); overall verdict remains REFUSED on stage/trailer"
        )

    r.check("mutant_M4f_bss_base_shift", c_M4f_base_shift)

    def c_M3_band_shift():
        # Stage-11 A band start sector 0x5CC -> 0x5CD (+0x200 bytes).
        rep = vc(stock, band_start_mutant=(1, "A", +0x200), label="M3 stage11 A start +1 sector")
        if rep["verdict"] != "REFUSED":
            raise AssertionError("not REFUSED")
        bands = [dict(b) for b in model["bands"]]
        bands[1]["A"] = (bands[1]["A"][0] + 0x200, bands[1]["A"][1])
        b1 = bands[1]
        my_val = ranges_sum16(stock_app, [b1["A"], b1["B"], b1["C"], b1["hole"]])
        if my_val == 0xBDE6:
            raise AssertionError("my mutant did not bite")
        hits = [v for v in rep["violations"] if v["check"] == "stage_recompute"]
        if not hits:
            raise AssertionError(f"no stage_recompute: {rep['violations']}")
        det = hits[0]["detail"]
        if f"{my_val:#06x}" not in det or "0xbde6" not in det:
            raise AssertionError(f"detail {det[:200]} != my {my_val:#x}")
        return f"REFUSED; stage-11 A start 0xb9800->0xb9a00 partial {my_val:#06x} != 0xbde6 (anchor): {det[:140]}"

    r.check("mutant_M3_band_start_sector_shift", c_M3_band_shift)

    def c_M2a_hole_end():
        rep = vc(stock, hole_mutant=(0x4C59, 0x56D2), label="M2a hole end +1")
        bands = [dict(b) for b in model["bands"]]
        bands[1]["hole"] = (0x4C59 * 0x200, 0x56D2 * 0x200)
        b1 = bands[1]
        my_val = ranges_sum16(stock_app, [b1["A"], b1["B"], b1["C"], b1["hole"]])
        if rep["verdict"] != "REFUSED":
            raise AssertionError("not REFUSED")
        hits = [v for v in rep["violations"] if v["check"] == "stage_recompute"]
        if not hits:
            raise AssertionError(f"no stage_recompute: {rep['violations']}")
        det = hits[0]["detail"]
        if f"{my_val:#06x}" not in det or "0xbde6" not in det:
            raise AssertionError(f"detail {det[:200]} vs my {my_val:#x}")
        return f"REFUSED; hole end 0x56D1->0x56D2 stage-11 partial {my_val:#06x} != 0xbde6: {det[:140]}"

    r.check("mutant_M2a_hole_end_plus1", c_M2a_hole_end)

    def c_M2b_hole_start():
        rep = vc(stock, hole_mutant=(0x4C5A, 0x56D1), label="M2b hole start +1")
        bands = [dict(b) for b in model["bands"]]
        bands[1]["hole"] = (0x4C5A * 0x200, 0x56D1 * 0x200)
        b1 = bands[1]
        my_val = ranges_sum16(stock_app, [b1["A"], b1["B"], b1["C"], b1["hole"]])
        if rep["verdict"] != "REFUSED":
            raise AssertionError("not REFUSED")
        hits = [v for v in rep["violations"] if v["check"] == "stage_recompute"]
        if not hits:
            raise AssertionError(f"no stage_recompute: {rep['violations']}")
        det = hits[0]["detail"]
        if f"{my_val:#06x}" not in det or "0xbde6" not in det:
            raise AssertionError(f"detail {det[:200]} vs my {my_val:#x}")
        return f"REFUSED; hole start 0x4C59->0x4C5A stage-11 partial {my_val:#06x} != 0xbde6: {det[:140]}"

    r.check("mutant_M2b_hole_start_plus1", c_M2b_hole_start)

    def c_range6_narrow():
        import copy
        dec_bad = copy.deepcopy(dec)
        dec_bad["entry_ranges"] = list(dec["entry_ranges"])
        dec_bad["entry_ranges"][5] = (0xE37C00, 0xE38274)
        # my own sums: full vs narrowed on stock and signed
        full_signed = stage_words(signed_app, model)
        m_bad = copy.deepcopy(model)
        m_bad["entry_bytes"] = list(model["entry_bytes"])
        m_bad["entry_bytes"][5] = (0xE37C00, 0xE38274)
        narrow_signed = stage_words(signed_app, m_bad)
        if full_signed[0] != 0xDA0E or narrow_signed[0] != 0x8E05:
            raise AssertionError(f"my sums full={full_signed[0]:#x} narrow={narrow_signed[0]:#x}")
        rep = vc(signed, dec_use=dec_bad, label="range-6 end narrowed 0xE38274")
        if rep["verdict"] != "REFUSED":
            raise AssertionError("not REFUSED")
        sw9 = [v for v in rep["violations"] if v["check"] == "stage_word" and v.get("stage") == "9 (entry)"]
        if sw9:
            raise AssertionError(f"narrowed range still flagged stage 9: {sw9}")
        row9 = rep["stages"][0]
        if not row9["match"]:
            raise AssertionError(f"stage 9 row not blinded: {row9}")
        sw_stages = {v["stage"] for v in rep["violations"] if v["check"] == "stage_word"}
        if sw_stages != {"28", "29"}:
            raise AssertionError(f"stage_word violations {sw_stages}")
        return (
            f"my full range-6 signed stage9=0x{full_signed[0]:04x}, narrowed=0x{narrow_signed[0]:04x}; "
            f"builder with narrowed dec: stage 9 BLINDED (0x8e05 matches present), stage_word set "
            f"{sorted(sw_stages)}; still REFUSED via .bss/stage/trailer"
        )

    r.check("mutant_range6_narrowed_signed", c_range6_narrow)

    # --- .bss/.text boundary probes via validate_spec
    def probe_gate(va, n, cls):
        spec = {"changes": [{"va_start": hex(va), "va_end": hex(va + n),
                             "hex_bytes": "00" * n, "class": cls, "note": "t477 probe"}]}
        try:
            builder.validate_spec(spec, stock)
            return "ACCEPTED", ""
        except builder.CheckFail as e:
            return "REFUSED", str(e)

    def c_probe_1B_cave_below_bss():
        status, msg = probe_gate(0x40E37BFF, 1, "cave")
        if status != "REFUSED" or "outside .text" not in msg or ".bss" in msg.lower():
            raise AssertionError(f"{status}: {msg}")
        return f"REFUSED (cave .text gate, not .bss): {msg[:140]}"

    r.check("probe_cave_40E37BFF_1B_touching_bss_start", c_probe_1B_cave_below_bss)

    def c_probe_straddle_bss():
        status, msg = probe_gate(0x40E37BFF, 2, "data")
        if status != "REFUSED" or ".bss" not in msg.lower():
            raise AssertionError(f"{status}: {msg}")
        return f"REFUSED (.bss ban): {msg[:160]}"

    r.check("probe_40E37BFF_straddle_bss", c_probe_straddle_bss)

    def c_probe_bss_start():
        status, msg = probe_gate(0x40E37C00, 8, "cave")
        if status != "REFUSED" or ".bss" not in msg.lower():
            raise AssertionError(f"{status}: {msg}")
        return f"REFUSED (.bss ban): {msg[:160]}"

    r.check("probe_cave_40E37C00_bss_start", c_probe_bss_start)

    def c_probe_inside_bss_filebacked():
        status, msg = probe_gate(0x40E383F8, 8, "data")
        if status != "REFUSED" or ".bss" not in msg.lower() or "editable APP body" in msg:
            raise AssertionError(f"{status}: {msg}")
        return f"REFUSED by .bss ban itself (non-cave data class): {msg[:160]}"

    r.check("probe_40E383F8_inside_bss_filebacked", c_probe_inside_bss_filebacked)

    def c_probe_beyond_app():
        out = []
        for va in (0x40E6887C, 0x40E68880):
            status, msg = probe_gate(va, 8, "data")
            if status != "REFUSED" or "editable APP body" not in msg:
                raise AssertionError(f"{va:#x}: {status}: {msg}")
            out.append(f"{va:#x} REFUSED ({msg[:80]})")
        return "; ".join(out)

    r.check("probe_40E6887C_40E68880_extents", c_probe_beyond_app)

    def c_probe_positive_cave():
        status, msg = probe_gate(0x40200000, 8, "cave")
        if status != "ACCEPTED":
            raise AssertionError(f"{status}: {msg}")
        return "ACCEPTED (cave in .text [0x40001820,0x40D5EFD0), outside .bss)"

    r.check("probe_40200000_cave_positive_control", c_probe_positive_cave)

    def c_probe_table_low_vector():
        out = []
        for va, n, cls, token in ((0x40000B94, 4, "data", "table region"),
                                   (0x40000100, 4, "data", "editable APP body"),
                                   (0x40E38274, 4, "data", ".bss"),
                                   (0x40E38400, 4, "data", "editable APP body")):
            status, msg = probe_gate(va, n, cls)
            if status != "REFUSED" or token.lower() not in msg.lower():
                raise AssertionError(f"{va:#x}: {status}: {msg}")
            out.append(f"{va:#x} {token}")
        return "REFUSED: " + "; ".join(out)

    r.check("probe_table_region_low_vector_and_data_bss", c_probe_table_low_vector)

    # --- M5 stale 0x1FC and base valid candidate from build_image in memory
    v1_spec_mem = {
        "changed": False,
        "changes": [{"va_start": "0x400009A0", "va_end": "0x400009A1", "hex_bytes": "37",
                     "class": "version-digit", "note": "T-477 in-memory base"}],
    }
    with contextlib.redirect_stdout(io.StringIO()):
        base_cand, base_info = builder.build_image(stock, v1_spec_mem, t396, dec, stock_app)

    def c_base_build():
        if sha256_bytes(base_cand) != SELFTEST_CAND_SHA:
            raise AssertionError(f"build_image base sha {sha256_bytes(base_cand)} != pin")
        if base_info["verify"]["verdict"] != "PASS" or base_info["verify"]["violations"]:
            raise AssertionError("base build verify not PASS")
        hdr = base_info["verify"]["header_diff_bytes"]
        if any(int(x, 16) < 0x1FC or int(x, 16) >= 0x200 for x in hdr):
            raise AssertionError(f"base header diffs {hdr}")
        return f"build_image(V1) reproduces pinned c672e9c1..; verify PASS; header_diff={hdr}"

    r.check("mutant_M5_base_build_image_reproduces_pinned", c_base_build)

    def flip_byte(img, off):
        c = bytearray(img)
        c[off] ^= 0x01
        return c

    def c_M5_stale_30000():
        off = APP_OFF + 0x30000
        c = flip_byte(base_cand, off)
        rep = vc(bytes(c), label="M5 stale 0x1FC @APP 0x30000")
        got = sorted({v["check"] for v in rep["violations"]})
        if rep["verdict"] != "REFUSED" or "container_sum" not in got:
            raise AssertionError(f"verdict {rep['verdict']} checks {got}")
        sw = [v for v in rep["violations"] if v["check"] == "stage_word"]
        my_words_flip = stage_words(bytes(c[APP_OFF : APP_OFF + APP_SIZE]), model)
        if len(sw) != 1 or sw[0]["stage"] != "9 (entry)":
            raise AssertionError(f"stage_word {sw}")
        if parse_hex_int(sw[0]["recomputed"]) != my_words_flip[0]:
            raise AssertionError(f"recomputed {sw[0]['recomputed']} != my {my_words_flip[0]:#x}")
        return f"REFUSED; violation checks={got}; stage 9 recomputed {sw[0]['recomputed']} vs present 0x8e05 (my sum {my_words_flip[0]:#06x})"

    r.check("mutant_M5_stale_1fc_30000", c_M5_stale_30000)

    def c_M5_fixed_30000():
        off = APP_OFF + 0x30000
        c = flip_byte(base_cand, off)
        corr = required_correction(bytes(c))
        struct.pack_into("<I", c, CORRECTION_OFF, corr)
        cb = bytes(c)
        if container_sum(cb) != 0:
            raise AssertionError("my correction did not zero sum")
        rep = vc(cb, label="M5 0x1FC fixed @APP 0x30000")
        got = sorted({v["check"] for v in rep["violations"]})
        if rep["verdict"] != "REFUSED" or got != ["stage_word"]:
            raise AssertionError(f"verdict {rep['verdict']} checks {got}")
        sw = [v for v in rep["violations"] if v["check"] == "stage_word"]
        myw = stage_words(cb[APP_OFF : APP_OFF + APP_SIZE], model)
        if sw[0]["stage"] != "9 (entry)" or parse_hex_int(sw[0]["recomputed"]) != myw[0] or parse_hex_int(sw[0]["present"]) != 0x8E05:
            raise AssertionError(f"stage row {sw}")
        if myw[0] == 0x8E05:
            raise AssertionError("my stage 9 unchanged")
        return f"REFUSED only stage_word stage 9 (recomputed {sw[0]['recomputed']} != present 0x8e05); container sum fixed to 0 with my 0x1FC=0x{corr:08x}"

    r.check("mutant_M5_fixed_1fc_30000_stage_gate", c_M5_fixed_30000)

    def c_M5_stale_1000():
        off = APP_OFF + 0x1000
        c = flip_byte(base_cand, off)
        rep = vc(bytes(c), label="M5 stale 0x1FC @APP 0x1000")
        got = sorted({v["check"] for v in rep["violations"]})
        if rep["verdict"] != "REFUSED" or got != ["0x1fc_relation", "container_sum"]:
            raise AssertionError(f"verdict {rep['verdict']} checks {got}")
        return f"REFUSED; violation checks={got}; no stage_word (APP 0x1000 below all summed ranges)"

    r.check("mutant_M5_stale_1fc_1000_below_ranges", c_M5_stale_1000)

    def c_M5_fixed_1000():
        off = APP_OFF + 0x1000
        c = flip_byte(base_cand, off)
        struct.pack_into("<I", c, CORRECTION_OFF, required_correction(bytes(c)))
        cb = bytes(c)
        rep = vc(cb, label="M5 0x1FC fixed @APP 0x1000")
        if rep["verdict"] != "PASS" or rep["violations"]:
            raise AssertionError(f"verdict {rep['verdict']} violations {rep['violations'][:2]}")
        if stage_words(cb[APP_OFF : APP_OFF + APP_SIZE], model) != STOCK_WORDS:
            raise AssertionError("stage words changed for below-range edit")
        return "verdict PASS 0 violations after my 0x1FC fix; 6 stage words unchanged (below-range edit)"

    r.check("mutant_M5_fixed_1fc_1000_accepts", c_M5_fixed_1000)

    # --- protected-region single-byte flips (on the valid V1 base candidate)
    def flip_and_verify(off, label):
        c = flip_byte(base_cand, off)
        return vc(bytes(c), label=label), c

    def checks_of(rep):
        return sorted({v["check"] for v in rep["violations"]})

    def regions_of(rep):
        return [v.get("region", "") for v in rep["violations"] if v["check"] == "protected_region"]

    def c_UPD_flip():
        out = []
        for off in (0x200, 0x210):
            rep, _ = flip_and_verify(off, f"M6 UPD flip {off:#x}")
            regs = regions_of(rep)
            if rep["verdict"] != "REFUSED" or not any("P1_updater" in x for x in regs):
                raise AssertionError(f"{off:#x}: verdict {rep['verdict']} checks {checks_of(rep)} regs {regs}")
            out.append(f"{off:#x}: REFUSED {checks_of(rep)} {regs}")
        return "; ".join(out)

    r.check("mutant_protected_UPD_200_210", c_UPD_flip)

    def c_header_100():
        rep, _ = flip_and_verify(0x100, "M6 header 0x100")
        got = checks_of(rep)
        regs = regions_of(rep)
        if rep["verdict"] != "REFUSED" or "p0_exception" not in got or not any("P0_header" in x for x in regs):
            raise AssertionError(f"verdict {rep['verdict']} checks {got} regs {regs}")
        return f"REFUSED; checks={got}; regions={regs}"

    r.check("mutant_protected_header_0x100", c_header_100)

    def c_extent_10():
        rep, _ = flip_and_verify(0x10, "M6 extent 0x10")
        got = checks_of(rep)
        if rep["verdict"] != "REFUSED" or got != ["layout"]:
            raise AssertionError(f"verdict {rep['verdict']} checks {got} viol {rep['violations'][:1]}")
        return f"REFUSED fail-closed at parse: layout violation ({rep['violations'][0]['detail'][:120]})"

    r.check("mutant_protected_header_extent_0x10", c_extent_10)

    def c_hdr1():
        rep, _ = flip_and_verify(0xA2C10, "M6 HDR1")
        if rep["verdict"] != "REFUSED" or not any("P2_hdr1" in x for x in regions_of(rep)):
            raise AssertionError(f"verdict {rep['verdict']} checks {checks_of(rep)} regs {regions_of(rep)}")
        return f"REFUSED; checks={checks_of(rep)}; regions={regions_of(rep)}"

    r.check("mutant_protected_HDR1_0xA2C10", c_hdr1)

    def c_hdr3():
        out = []
        # mid-record printable path byte (parser passes; protected P8 fires)
        rep, _ = flip_and_verify(HDR3_OFF + 0x20 + 0x70 + 5, "M6 HDR3 mid-record")
        if rep["verdict"] != "REFUSED" or not any("P8_hdr3" in x for x in regions_of(rep)):
            raise AssertionError(f"mid: verdict {rep['verdict']} checks {checks_of(rep)} regs {regions_of(rep)}")
        out.append(f"mid 0x{HDR3_OFF+0x95:x}: checks={checks_of(rep)} regions={regions_of(rep)}")
        # record start magic byte -> parser layout refusal (still REFUSED)
        rep2, _ = flip_and_verify(HDR3_OFF, "M6 HDR3 start")
        out.append(f"start 0x{HDR3_OFF:x}: checks={checks_of(rep2)}")
        if rep2["verdict"] != "REFUSED":
            raise AssertionError("start not refused")
        return "; ".join(out)

    r.check("mutant_protected_HDR3_mid_and_start", c_hdr3)

    def c_trailer():
        off = EXTENT + 0x100
        rep, c = flip_and_verify(off, "M6 trailer")
        got = checks_of(rep)
        regs = regions_of(rep)
        if rep["verdict"] != "REFUSED" or got != ["protected_region"] or not any("P10_trailer" in x for x in regs):
            raise AssertionError(f"verdict {rep['verdict']} checks {got} regs {regs}")
        csum = container_sum(bytes(c))
        if csum != 0:
            raise AssertionError(f"trailer flip changed container sum to {csum:#x}")
        return f"REFUSED only protected_region P10_trailer; container sum unchanged 0 (trailer outside [0,0x9E1D16A))"

    r.check("mutant_protected_trailer_0x9E1D26A", c_trailer)

    def c_dram():
        out = []
        rep, _ = flip_and_verify(DRAM_OFF + 0x10, "M6 DRAMPAR3V +0x10")
        if rep["verdict"] != "REFUSED" or not any("P9_drampar3v" in x for x in regions_of(rep)):
            raise AssertionError(f"+0x10: verdict {rep['verdict']} checks {checks_of(rep)} regs {regions_of(rep)}")
        out.append(f"DRAM+0x10: checks={checks_of(rep)} regions={regions_of(rep)}")
        rep2, _ = flip_and_verify(DRAM_OFF, "M6 DRAMPAR3V start")
        out.append(f"DRAM_OFF 0x9E1CA70: checks={checks_of(rep2)}")
        if rep2["verdict"] != "REFUSED":
            raise AssertionError("DRAM start not refused")
        return "; ".join(out)

    r.check("mutant_protected_DRAMPAR3V", c_dram)

    def c_exception_boundaries():
        # lower edge accepted: V1 base candidate header diff only 0x1FC (inspect builder report)
        rep_base_hdr = base_info["verify"]["header_diff_bytes"]
        if not rep_base_hdr or any(not (0x1FC <= int(x, 16) < 0x200) for x in rep_base_hdr):
            raise AssertionError(f"base header diffs {rep_base_hdr}")
        # negative boundary 0x1FB: flip, fix 0x1FC sum, verify REFUSED p0_exception + P0 protected
        c = flip_byte(base_cand, 0x1FB)
        struct.pack_into("<I", c, CORRECTION_OFF, required_correction(bytes(c)))
        cb = bytes(c)
        if container_sum(cb) != 0:
            raise AssertionError("sum not fixed")
        rep = vc(cb, label="M6 0x1FB outside exception")
        got = checks_of(rep)
        regs = regions_of(rep)
        if rep["verdict"] != "REFUSED" or "p0_exception" not in got or not any("P0_header" in x for x in regs) or "container_sum" in got:
            raise AssertionError(f"0x1FB: verdict {rep['verdict']} checks {got} regs {regs}")
        return (
            f"accepted V1 header_diff={rep_base_hdr} (inside [0x1FC,0x200)); custom A has 0x1FF; "
            f"0x1FB boundary REFUSED checks={got} regions={regs} with container sum 0"
        )

    r.check("mutant_sanctioned_exception_boundaries", c_exception_boundaries)

    # --- X126 regression demo (independent fresh check + builder verify)
    def c_x126_demo():
        fixed = bytearray(signed)
        struct.pack_into("<I", fixed, APP_OFF + EXPECTED_OFF, 0xDA0E)
        struct.pack_into("<I", fixed, CORRECTION_OFF, required_correction(bytes(fixed)))
        fb = bytes(fixed)
        if container_sum(fb) != 0:
            raise AssertionError("demo sum != 0")
        app = fb[APP_OFF : APP_OFF + APP_SIZE]
        myw = stage_words(app, model)
        present = [u32(app, EXPECTED_OFF + 4 * k) for k in range(6)]
        if myw != SIGNED_WORDS:
            raise AssertionError(f"my sums {[hex(x) for x in myw]}")
        if present != [0xDA0E, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757]:
            raise AssertionError(f"present {[hex(x) for x in present]}")
        mism = [STAGES[k] for k in range(6) if myw[k] != present[k]]
        if mism != [28, 29]:
            raise AssertionError(f"mismatch {mism}")
        word_only_ok = myw[0] == present[0] == 0xDA0E
        rep = vc(fb, label="X126 regression demo")
        sw_stages = {v["stage"] for v in rep["violations"] if v["check"] == "stage_word"}
        if rep["verdict"] != "REFUSED" or sw_stages != {"28", "29"}:
            raise AssertionError(f"builder verdict {rep['verdict']} stage_word {sw_stages}")
        if not rep["stages"][0]["match"]:
            raise AssertionError("builder stage 9 row not match after patch")
        return (
            f"my sums {[hex(x) for x in myw]} vs present {[hex(x) for x in present]}: "
            f"stage9 word-only PASS; stages 28/29 still wrong (0xd2e6!=0xd350, 0x966b!=0x9677); "
            f"builder verify REFUSED stage_word {sorted(sw_stages)}"
        )

    r.check("mutant_X126_regression_demo", c_x126_demo)
    base_cand = b""  # release the 165 MB valid base candidate before flash_gate checks

    # ============================================================ E. flash_gate.py cross-check
    fg_mod = load_flash_gate()

    def c_fg_model_agreement():
        ranges = fg_mod.stage_ranges(stock_app)
        if [len(x) for x in ranges] != [6, 4, 3, 3, 3, 3]:
            raise AssertionError(f"range counts {[len(x) for x in ranges]}")
        # stage 9 sectors
        if list(ranges[0]) != model["entry_sectors"]:
            raise AssertionError(f"stage 9 ranges differ: {ranges[0]} vs {model['entry_sectors']}")
        for k in range(1, 6):
            b = model["bands"][k]
            exp = [(b["A"][0] // 0x200, b["A"][1] // 0x200),
                   (b["B"][0] // 0x200, b["B"][1] // 0x200),
                   (b["C"][0] // 0x200, b["C"][1] // 0x200)]
            if k == 1:
                exp.append((0x4C59, 0x56D1))
            if list(ranges[k]) != exp:
                raise AssertionError(f"stage {STAGES[k]} ranges differ {ranges[k]} vs {exp}")
        got_stock = fg_mod.stage_sums(stock_app, ranges)
        got_signed = fg_mod.stage_sums(signed_app, ranges)
        if got_stock != STOCK_WORDS or got_signed != SIGNED_WORDS:
            raise AssertionError(f"stage_sums differ {got_stock} {got_signed}")
        if fg_mod.expected_sums(stock_app) != STOCK_WORDS:
            raise AssertionError("expected_sums stock")
        return "stage_ranges exact match (counts [6,4,3,3,3,3]); stage_sums stock/signed exact; expected_sums exact"

    r.check("flash_gate_model_matches_my_model", c_fg_model_agreement)

    def c_fg_cli_stock():
        res = run_cmd([VENV_PY, FLASH_GATE_REL, STOCK_REL, "--stock", STOCK_REL], timeout=120)
        if res.returncode != 0 or "VERDICT: PASS" not in res.stdout:
            raise AssertionError(f"exit {res.returncode} out={res.stdout[-300:]}")
        if "+0x42 0x3828" not in res.stdout or "+0x44 0x3fa3" not in res.stdout:
            raise AssertionError("checksum lines missing")
        res_list = fg_mod.check_image(stock, stock)
        if any(s != "PASS" for s, _, _ in res_list) or fg_mod.verdict(res_list) != "PASS":
            raise AssertionError(f"check_image: {res_list}")
        return f"exit 0; VERDICT PASS; +0x42 0x3828 / +0x44 0x3fa3; {len(res_list)} checks all PASS"

    r.check("flash_gate_cli_stock_exit0", c_fg_cli_stock)

    def c_fg_cli_signed():
        res = run_cmd([VENV_PY, FLASH_GATE_REL, SIGNED_REL, "--stock", STOCK_REL], timeout=120)
        if res.returncode != 1 or "VERDICT: FAIL" not in res.stdout:
            raise AssertionError(f"exit {res.returncode} out={res.stdout[-300:]}")
        if "+0x42 0x3829" not in res.stdout or "+0x44 0x8b36" not in res.stdout:
            raise AssertionError("signed checksum lines missing")
        rl = fg_mod.check_image(signed, stock)
        fails = {name for status, name, _ in rl if status == "FAIL"}
        want = {"boot checksum, stage 9", "boot checksum, stage 28",
                "boot checksum, stage 29", "memory overwritten at startup"}
        if fails != want:
            raise AssertionError(f"FAIL set {sorted(fails)} != {sorted(want)}")
        if any(status == "INCONCLUSIVE" for status, _, _ in rl):
            raise AssertionError("unexpected INCONCLUSIVE")
        details = {name: det for status, name, det in rl if status == "FAIL"}
        for name, val in (("boot checksum, stage 9", "0xda0e"),
                          ("boot checksum, stage 28", "0xd2e6"),
                          ("boot checksum, stage 29", "0x966b")):
            if f"sum {val}" not in details[name]:
                raise AssertionError(f"{name}: {details[name]}")
        if fg_mod.verdict(rl) != "FAIL":
            raise AssertionError("verdict != FAIL")
        return (
            f"exit 1; VERDICT FAIL; +0x42 0x3829/+0x44 0x8b36; FAIL set == {sorted(want)}; "
            "stage sums 0xda0e/0xd2e6/0x966b"
        )

    r.check("flash_gate_cli_signed_exit1_failset", c_fg_cli_signed)

    def c_fg_synthetic_zero_cave():
        # Zero window in the stock APP, 4-aligned, inside a summed range (hole),
        # far from C1/T-472 sites, 16 bytes all-zero.
        off = 0x98C054
        if stock_app[off : off + 16] != bytes(16):
            raise AssertionError("chosen zero window not zero")
        blob = bytes(range(0x11, 0x21))
        synth, myw, mycorr = my_build(stock, [(off, blob)], model)
        # my own sanity
        if container_sum(synth) != 0 or stage_words(synth[APP_OFF:APP_OFF+APP_SIZE], model) != myw:
            raise AssertionError("synthetic build failed own checks")
        if protected_report(stock, synth) != {k: True for k, _s, _e in PROTECTED_OWN}:
            raise AssertionError("synthetic touched protected")
        tmp = TMP_BASE / "t477-synthetic-zero-cave.dat"
        TMP_BASE.mkdir(parents=True, exist_ok=True)
        tmp.write_bytes(synth)
        TEMP_FILES.append(tmp)
        try:
            res = run_cmd([VENV_PY, FLASH_GATE_REL, str(tmp), "--stock", STOCK_REL], timeout=120)
            if res.returncode != 3 or "VERDICT: INCONCLUSIVE (do not flash)" not in res.stdout:
                raise AssertionError(f"exit {res.returncode} out={res.stdout[-400:]}")
            rl = fg_mod.check_image(synth, stock)
            statuses = {}
            for status, name, _ in rl:
                statuses.setdefault(status, []).append(name)
            if set(statuses) != {"PASS", "INCONCLUSIVE"}:
                raise AssertionError(f"statuses {statuses}")
            incc = [n for s, n, _ in rl if s == "INCONCLUSIVE"]
            if incc != ["new content in blank space"]:
                raise AssertionError(f"inconclusive names {incc}")
            if fg_mod.verdict(rl) != "INCONCLUSIVE":
                raise AssertionError("verdict not INCONCLUSIVE")
            if sum(1 for s, n, _ in rl if s == "PASS" and n.startswith("boot checksum, stage ")) != 6:
                raise AssertionError("not all six stage checks PASS")
            # all six stage checks PASS in CLI text
            if res.stdout.count("boot checksum, stage ") < 6:
                raise AssertionError("CLI missing stage lines")
            if "new content in blank space" not in res.stdout:
                raise AssertionError("CLI missing blank-space line")
            detail = next(d for s, n, d in rl if n == "new content in blank space")
            return (
                f"APP 0x{off:06x} (VA 0x{BASE+off:08x}) 16 nonzero B; my 6 words={[hex(x) for x in myw]} "
                f"0x1FC=0x{mycorr:08x}; flash_gate CLI exit 3 VERDICT INCONCLUSIVE; "
                f"check_image PASS={len(statuses['PASS'])} INCONCLUSIVE=[new content in blank space] "
                f"({detail[:90]})"
            )
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass

    r.check("flash_gate_synthetic_zero_cave_exit3", c_fg_synthetic_zero_cave)

    # ============================================================ F. cleanup & final housekeeping
    cleanup_created()
    TEMP_FILES.clear()

    def c_final_tracked():
        got = {rel: sha256_file(ROOT / rel) for rel in TRACKED_PINS}
        if got != pre_tracked or got != TRACKED_PINS:
            bad = {k: (pre_tracked.get(k), got.get(k)) for k in TRACKED_PINS if got.get(k) != TRACKED_PINS.get(k)}
            raise AssertionError(f"tracked outputs changed: {bad}")
        return "4 tracked t469 outputs == pre-run == pins after all CLI runs"

    r.check("tracked_outputs_unchanged_final", c_final_tracked)

    def c_final_cleanup_status():
        leftovers = [rel for rel in CREATED if (ROOT / rel).exists()]
        if leftovers:
            raise AssertionError(f"t477tmp leftovers: {leftovers}")
        if TMP_BASE.exists() and any(TMP_BASE.iterdir()):
            raise AssertionError(f"temp dir not empty: {list(TMP_BASE.iterdir())}")
        post_status = git_status_lines()
        # allow exactly the same untracked snapshot as pre-run; no modified tracked files
        if post_status != pre_status:
            raise AssertionError(f"git status changed: pre={pre_status} post={post_status}")
        post_build = set(os.listdir(ROOT / "build" / "images"))
        post_res = set(os.listdir(ROOT / "research" / "images"))
        if post_build != pre_build_listing:
            raise AssertionError(f"build/images listing changed: {sorted(post_build ^ pre_build_listing)}")
        if post_res != pre_research_listing:
            raise AssertionError(f"research/images listing changed: {sorted(post_res ^ pre_research_listing)}")
        if any("__pycache__" in ln or ".pyc" in ln for ln in post_status):
            raise AssertionError("pycache in git status")
        return (
            f"t477tmp files + temp specs/synthetic deleted; git status unchanged ({len(post_status)} untracked pre-existing); "
            f"build/images/{len(post_build)} and research/images/{len(post_res)} listings unchanged"
        )

    r.check("cleanup_and_git_status_unchanged", c_final_cleanup_status)

    def c_final_pyc():
        if pyc_snapshot() != pre_pyc:
            raise AssertionError(f"pycache changed: {sorted(pyc_snapshot() ^ pre_pyc)}")
        return "no new .pyc files in scripts/images/__pycache__ or tests/__pycache__"

    r.check("no_new_pycache_written", c_final_pyc)

    print(f"\nSUMMARY: {r.passed} PASS, {r.failed} FAIL")
    return 0 if r.failed == 0 else 1


# --------------------------------------------------------------------------- imports under test
def load_builder_module():
    spec = importlib.util.spec_from_file_location("t469_builder_under_test", ROOT / BUILDER_REL)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["t469_builder_under_test"] = mod
    spec.loader.exec_module(mod)
    return mod


def load_flash_gate():
    spec = importlib.util.spec_from_file_location("flash_gate_under_test", ROOT / FLASH_GATE_REL)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["flash_gate_under_test"] = mod
    spec.loader.exec_module(mod)
    return mod


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        cleanup_created()
    sys.exit(rc)
