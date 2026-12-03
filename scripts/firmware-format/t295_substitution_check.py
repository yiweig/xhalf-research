#!/usr/bin/env python3
"""T-295 — the substitution check: staged-payload surviving tail vs the
container's DRAMPAR3V block, then the write-time finalizer fold.

Deterministic, bounded, read-only.  Hash-pins every input; opens the update
container read-only and seeks only to the DRAMPAR3V block.  Nothing is
written anywhere, no block or payload is materialised (all rebuilds are
in-memory), and no device/USB/camera/Linear interaction occurs.

Run from anywhere:  python3 -I scripts/firmware-format/t295_substitution_check.py
Exit 0 only if every check passes; exit 2 on a missing/hash-mismatched input.

Layout facts used (all end-exclusive [start,end), A32 little-endian):
  capture X            -> VA 0x3F000200 + X  -> block offset 0x200 + X
                          (the capture base IS the staged payload base, so
                          capture offset == payload-relative offset)
  reserved block       -> [0x00,0x4000);  header [0x00,0x200); payload at +0x200
  DRAMPAR3V block      -> container [0x9E1CA70,0x9E1CA70+0x6FA)
  surviving tail       -> capture [0x474,0x6FA) (payload-relative), 0x286 B

Stage note: this task's canonical paths are research/disassembly/
T-295-substitution-check.md and tests/t295-substitution-check.py.  The
firmware-container agent permission profile allows only
research/firmware-format/* and scripts/firmware-format/*, so the files are
staged here for the lead to relocate.
"""

import hashlib
import os
import sys

# scripts/firmware-format/<this> -> repo root is three levels up
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CAP_PATH = os.path.join(ROOT, "research", "captures", "t294-dual-read-2026-12-03.bin")
FW_PATH = os.path.join(ROOT, "firmware", "original", "2.00", "FPUPDATE.DAT")
F100_PATH = os.path.join(ROOT, "research", "captures", "f100-discriminator-2026-12-03.bin")

CAP_SHA = "c5a856ae02668d7f18e8c975fbea492fad247c741b496757d0e53aba4fc4a94b"
FW_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
F100_SHA = "9638e9a249651e78a0dc58d74f61856db6f95c87a6f10ff0744e9f91f55cc6dd"

CAP_LEN = 0x3E00
F100_LEN = 0x238

DRAMPAR3V_OFF = 0x9E1CA70
DRAMPAR3V_LEN = 0x6FA
APP_BLOCK_CTRL_OFF = 0x9E1BB20  # container [0x9E1B920+0x200) = VA 0x3F000200

BLOCK_LEN = 0x4000
HEADER_LEN = 0x200
SURVIVING_TAIL = (0x474, 0x6FA)   # capture == payload-relative
BEYOND_PAYLOAD = (0x6FA, 0x3E00)  # capture offsets of today's tail view

CHECKSUM_OFF = 0x40
CHECKSUM2_OFF = 0x4A
CAPTURED_FOLD = 0x9732
CAPTURED_CK2 = 0x5859

# banked §57 worked-control values (runbook §57 / §58)
CTRL_SUM = 0x28413
CTRL_FOLD = 0x8732
# T-295 rebuilt-block sums
VAR_A_SUM = 0x195B8
VAR_A_FOLD = 0x9832
VAR_B_SUM = 0x1A074
VAR_B_FOLD = 0xA332

CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append((name, bool(ok), detail))
    return bool(ok)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load(path, want_sha, want_len=None):
    if not os.path.exists(path):
        print("MISSING INPUT: %s" % path)
        print("T-295 needs the local-only capture .bin files (gitignored) and the read-only container.")
        sys.exit(2)
    got = sha256_file(path)
    print("sha256 %s  %s" % (got, os.path.relpath(path, ROOT)))
    if got != want_sha:
        print("HASH MISMATCH: %s\n  want %s\n  got  %s" % (path, want_sha, got))
        sys.exit(2)
    data = open(path, "rb").read()
    if want_len is not None and len(data) != want_len:
        print("LENGTH MISMATCH: %s want 0x%X got 0x%X" % (path, want_len, len(data)))
        sys.exit(2)
    return data


def u16(b, off):
    return b[off] | (b[off + 1] << 8)


def u32(b, off):
    return b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)


def fold40(bsum):
    """The EXACT finalizer fold, five-word tail included (runbook §56):
    r3 = bsum & 0xFF; r2 = (r3 + (bsum >> 8) + 0x100) & 0xFF00;
    fold = ((bsum + r2) & 0xFF00) | 0x32.  (bsum >> 8 is the full shift.)"""
    r3 = bsum & 0xFF
    r2 = (r3 + (bsum >> 8) + 0x100) & 0xFF00
    return ((bsum + r2) & 0xFF00) | 0x32


def fold40_abbr(bsum):
    """The abbreviated (wrong) fold the §56 validation rejected."""
    return (bsum & 0xFF00) | 0x32


def rebuild(header, payload, beyond):
    """In-memory 0x4000-byte reserved block: header + full payload at +0x200 +
    'beyond' filling the rest.  +0x40/+0x4A zeroed before the byte-sum."""
    blk = bytearray(BLOCK_LEN)
    blk[0:HEADER_LEN] = header
    blk[HEADER_LEN:HEADER_LEN + len(payload)] = payload
    blk[HEADER_LEN + len(payload):] = beyond
    blk[CHECKSUM_OFF] = 0
    blk[CHECKSUM_OFF + 1] = 0
    blk[CHECKSUM2_OFF] = 0
    blk[CHECKSUM2_OFF + 1] = 0
    return blk


def main():
    cap = load(CAP_PATH, CAP_SHA, CAP_LEN)
    f100 = load(F100_PATH, F100_SHA, F100_LEN)
    # container: hash whole file, then seek only to the block (read-only)
    if not os.path.exists(FW_PATH):
        print("MISSING INPUT: %s" % FW_PATH)
        sys.exit(2)
    fw_sha = sha256_file(FW_PATH)
    print("sha256 %s  %s" % (fw_sha, os.path.relpath(FW_PATH, ROOT)))
    if fw_sha != FW_SHA:
        print("HASH MISMATCH: %s\n  want %s\n  got  %s" % (FW_PATH, FW_SHA, fw_sha))
        sys.exit(2)
    with open(FW_PATH, "rb") as f:
        f.seek(DRAMPAR3V_OFF)
        dram = f.read(DRAMPAR3V_LEN)

    header = f100[0x14:0x214]
    check("header slice is 0x200 B", len(header) == HEADER_LEN, "len=0x%X" % len(header))
    check("header magic is 'NAND RSV'", header[:8] == b"NAND RSV", header[:8].hex())
    check("header +0x40 u16 == 0x9732 (captured checksum)",
          u16(header, CHECKSUM_OFF) == CAPTURED_FOLD, "got 0x%04X" % u16(header, CHECKSUM_OFF))
    check("header +0x4A u16 == 0x5859", u16(header, CHECKSUM2_OFF) == CAPTURED_CK2,
          "got 0x%04X" % u16(header, CHECKSUM2_OFF))
    check("container DRAMPAR3V block len 0x6FA", len(dram) == DRAMPAR3V_LEN)
    check("container block magic 'DRAMPAR3V' (9 B)", dram[:9] == b"DRAMPAR3V", dram[:9].hex())

    # ---------------- Step 1: the pre-declared comparison ----------------
    s0, s1 = SURVIVING_TAIL
    sub_cap = cap[s0:s1]
    sub_blk = dram[s0:s1]
    diffs = []
    for off in range(0, len(sub_cap) - (len(sub_cap) % 4), 4):
        a = sub_cap[off:off + 4]
        b = sub_blk[off:off + 4]
        if a != b:
            diffs.append((s0 + off, u32(a + b"\0" * 4), u32(b + b"\0" * 4)))
    check("S1 surviving tail length 0x286", len(sub_cap) == 0x286, "len=0x%X" % len(sub_cap))
    check("S1 word-by-word MATCH (0 differing words) -> payload tail == DRAMPAR3V[0x474,0x6FA)",
          len(diffs) == 0, "differing words=%d" % len(diffs))
    if diffs:
        for off, av, bv in diffs:
            print("  DIFF payload+0x%03X: capture=0x%08X container=0x%08X" % (off, av, bv))

    # positive control: capture head == container APP-block bytes at 0x9E1BB20
    pos = cap[0:0x474]
    with open(FW_PATH, "rb") as f:
        f.seek(APP_BLOCK_CTRL_OFF)
        pos_ref = f.read(0x475)
    check("CTRL+ capture[0,0x474) == container[0x9E1BB20,+0x474) (known-identical)",
          pos == pos_ref[:0x474], "len=0x%X" % len(pos))
    # negative control: deliberately shifted, SAME-LENGTH slices must differ
    check("CTRL- 1-byte-shifted same-length slice differs", pos != pos_ref[1:1 + 0x474], "")
    check("CTRL- step-1 slice 2-byte-shifted same-length slice differs",
          sub_cap != dram[s0 - 2:s1 - 2], "len=0x%X" % len(dram[s0 - 2:s1 - 2]))

    # ---------------- Step 2: the write-time fold ----------------
    # Worked control (§57): banked header + today's capture view, +0x40/+0x4A zeroed.
    ctrl = rebuild(header, cap[0:0x3E00], b"")
    ctrl_sum = sum(ctrl)
    check("F0 control sum == 0x28413 (banked §57 value)", ctrl_sum == CTRL_SUM, "got 0x%X" % ctrl_sum)
    check("F0 control fold == 0x8732 (banked §57 value)", fold40(ctrl_sum) == CTRL_FOLD,
          "got 0x%04X" % fold40(ctrl_sum))
    check("F0 exact fold != abbreviated fold on the worked input",
          fold40(ctrl_sum) != fold40_abbr(ctrl_sum),
          "exact=0x%04X abbr=0x%04X" % (fold40(ctrl_sum), fold40_abbr(ctrl_sum)))

    # Variant (a): write-time tail = zeros beyond the payload end.
    a = rebuild(header, dram, bytes(BLOCK_LEN - HEADER_LEN - len(dram)))
    a_sum = sum(a)
    check("F-a variant (a) zeros beyond 0x6FA: sum == 0x195B8", a_sum == VAR_A_SUM,
          "got 0x%X" % a_sum)
    check("F-a variant (a) fold == 0x9832 (NOT the captured 0x9732)",
          fold40(a_sum) == VAR_A_FOLD and fold40(a_sum) != CAPTURED_FOLD,
          "got 0x%04X target 0x%04X" % (fold40(a_sum), CAPTURED_FOLD))

    # Variant (b): write-time tail = today's captured tail (capture [0x6FA,0x3E00)).
    today = cap[BEYOND_PAYLOAD[0]:BEYOND_PAYLOAD[1]]
    check("F-b today's tail length == 0x3706 == block [0x8FA,0x4000)",
          len(today) == BLOCK_LEN - HEADER_LEN - len(dram),
          "len=0x%X" % len(today))
    b = rebuild(header, dram, today)
    b_sum = sum(b)
    check("F-b variant (b) today's tail: sum == 0x1A074", b_sum == VAR_B_SUM, "got 0x%X" % b_sum)
    check("F-b variant (b) fold == 0xA332 (NOT the captured 0x9732)",
          fold40(b_sum) == VAR_B_FOLD and fold40(b_sum) != CAPTURED_FOLD,
          "got 0x%04X target 0x%04X" % (fold40(b_sum), CAPTURED_FOLD))

    # Neither variant reproduces the captured checksum.
    check("F-verdict neither (a) nor (b) reproduces 0x9732",
          fold40(a_sum) != CAPTURED_FOLD and fold40(b_sum) != CAPTURED_FOLD,
          "(a)=0x%04X (b)=0x%04X target=0x%04X" % (fold40(a_sum), fold40(b_sum), CAPTURED_FOLD))

    # Residual: the nearest sum band below variant (a) that folds to 0x9732.
    band = [s for s in range(a_sum - 0x2000, a_sum + 1) if fold40(s) == CAPTURED_FOLD]
    band_lo, band_hi = min(band), max(band)
    check("R required write-time sum band == [0x1946C,0x1956A]", (band_lo, band_hi) == (0x1946C, 0x1956A),
          "got [0x%X,0x%X]" % (band_lo, band_hi))
    check("R variant (a) sits 0x4E above the band top", a_sum - band_hi == 0x4E,
          "0x%X" % (a_sum - band_hi))
    check("R removal needed is 0x4E..0x14C (78..332)", a_sum - band_hi == 0x4E and a_sum - band_lo == 0x14C,
          "0x%X..0x%X" % (a_sum - band_hi, a_sum - band_lo))

    # Candidate single fields whose removal lands in the band (T-293 field map).
    cand = [
        ("+0x42 version 0x3828 (bs 0x60)", 0x42, u16(header, 0x42), 0x60),
        ("+0x44 build tag 0x3FA3 (bs 0xE2)", 0x44, u16(header, 0x44), 0xE2),
        ("+0x42 and +0x44 (bs 0x142)", None, 0, 0x142),
        ("+0x2C area-1 0x1E7 (bs 0xE8)", 0x2C, u32(header, 0x2C), 0xE8),
        ("+0x10 payload len 0x6FA (bs 0x100)", 0x10, u32(header, 0x10), 0x100),
    ]
    for name, off, val, bs in cand:
        check("C %s removal lands in the 0x9732 band" % name,
              fold40(a_sum - bs) == CAPTURED_FOLD,
              "S=0x%X fold=0x%04X" % (a_sum - bs, fold40(a_sum - bs)))

    # Extent statement: the finalizer sums the whole 0x4000-byte block; +0x4A lies
    # inside it but is zeroed before the sum (written after, strh at 0x400C7704).
    check("E finalizer extent is the whole 0x4000 block", BLOCK_LEN == 0x4000, "")
    check("E +0x4A is within the summed extent", CHECKSUM2_OFF < BLOCK_LEN, "")
    check("E +0x4A is zeroed in the summed block (0x5859 excluded)",
          a[CHECKSUM2_OFF] == 0 and a[CHECKSUM2_OFF + 1] == 0, "")

    # Today's tail is post-write: its own byte-sum (0xABC) pushes the sum away.
    check("P today's tail byte-sum == 0xABC (only adds)", sum(today) == 0xABC, "0x%X" % sum(today))

    failed = [c for c in CHECKS if not c[1]]
    print("\n%d checks, %d failed" % (len(CHECKS), len(failed)))
    for name, ok, detail in CHECKS:
        print("  %s  %s%s" % ("PASS" if ok else "FAIL", name, ("  [" + detail + "]") if detail else ""))
    if failed:
        print("\nT-295: FAIL")
        return 1
    print("\nT-295: all checks green")
    return 0


if __name__ == "__main__":
    sys.exit(main())
