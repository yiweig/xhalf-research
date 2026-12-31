#!/usr/bin/env python3
"""Flash gate: a fixed, read-only check of a built X half 2.00 update image.

    python3 scripts/images/flash_gate.py IMAGE [--stock FPUPDATE.DAT]

Exit codes: 0 PASS, 1 FAIL, 2 BLOCKED (bad input), 3 INCONCLUSIVE.
Only exit 0 clears the gate, and only for the SHA-256 it prints. PASS is necessary, not
sufficient: see NOT_COVERED, which every run prints.

Why it exists: the Sitting-2 image (1ae11809...) passed review with two boot faults, namely
stale boot checksums and a code cave in memory that startup zeroes. This checks both directly.
It imports no builder or earlier harness on purpose.

Boot checksum model, decoded from the pinned 2.00 APP slice (APP offsets; sectors of 0x200):
  * Table at 0xB00. Rows of four words start at 0xB20: end sectors of bands A, B, C, then a
    RAM end address. Expected sums are the six words at 0xB94.
  * Entry verifier 0x40000338 (stage 9) sums six ranges, the last ending at the APP's end.
  * thrMboot 0x4000F064 (stages 11, 23, 28, 29, 32) sums, per stage, [previous end, this end)
    of each band; the first of them also sums the hole [0x4C59, 0x56D1). The previous ends are
    carried forward at 0x4000F2A8..0x4000F2BC. The fourth word only sizes a zero-fill
    (0x4000F198..0x4000F1B8); it is not summed.
  * The ranges tile [0x20000, 0xE38400) exactly once, and all six stock sums match the table.
Overwritten at startup: 0x400005F4..0x400006C0 zeroes [0xE37C00, 0xE68880) after copying a
0x674-byte blob out of it; 0x40000878, 0x40000918 and 0x4000081C write the low scratch areas.
"""
import argparse
import hashlib
import struct
import sys
from array import array
from pathlib import Path

STOCK_SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
SIZE = 165_795_434
APP, APP_SIZE = 0x08FE3D20, 0xE38400
SUM_END = 0x09E1D16A  # container sum domain [0, SUM_END); the trailer follows

# Container ranges a mod may change outside the APP.
SANCTIONED = [(0x1FC, 0x200), (SUM_END, SUM_END + 0x100)]  # correction word, signature
PROTECTED = [  # everything else in these must equal stock
    ("container header", 0x0, 0x200),
    ("first stage (UPD)", 0x200, 0xA2C00),
    ("HDR1", 0xA2C00, 0xA3C00),
    ("HDR2", 0xA3C00, 0xA3D20),
    ("HDR3", 0x09E1C120, 0x09E1CA70),
    ("trailer", SUM_END, SIZE),
]

TABLE, EXPECTED = 0xB00, 0xB94
STAGES = (9, 11, 23, 28, 29, 32)
HOLE = (0x4C59, 0x56D1)
RAM_SECTOR = 0x100  # the entry verifier skips sectors below this

# The code and table the model above was decoded from.
MODEL_BASIS = [(0x0, 0x954), (0xB00, 0xB94), (0xBAC, 0xBC0), (0xEFE4, 0xF384), (0x29314, 0x2A200)]
OVERWRITTEN = [
    ("zeroed at startup (.bss and thread stacks)", 0xE37C00, APP_SIZE),
    ("verifier scratch", 0xAD0, 0xAE0),
    ("boot hook table", 0xBC0, 0xBD0),
    ("boot sum accumulators", 0xC00, 0xC44),
    ("NAND header copy", 0xC80, 0xEA4),
]
NOT_COVERED = (
    "whether the patched code is correct",
    "whether an unused-looking area is really unused while the camera runs",
    "whether the updater accepts the signature and version",
    "anything that depends on the hardware",
)

PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
EXIT = {PASS: 0, FAIL: 1, INCONCLUSIVE: 3}


def diff_runs(a, b, block=4096):
    """Maximal [start, end) runs where equal-length a and b differ."""
    runs = []
    for base in range(0, len(a), block):
        x, y = a[base:base + block], b[base:base + block]
        if x == y:
            continue
        for i, (p, q) in enumerate(zip(x, y), base):
            if p != q:
                if runs and runs[-1][1] == i:
                    runs[-1][1] = i + 1
                else:
                    runs.append([i, i + 1])
    return [tuple(r) for r in runs]


def overlap(runs, start, end):
    return [(max(s, start), min(e, end)) for s, e in runs if s < end and start < e]


def outside(runs, holes):
    """The parts of runs not covered by holes."""
    for hs, he in holes:
        runs = [p for s, e in runs for p in ((s, min(e, hs)), (max(s, he), e)) if p[0] < p[1]]
    return runs


def show(runs, base=0):
    text = ", ".join(f"[{s + base:#x},{e + base:#x})" for s, e in runs[:6])
    return text + (f" and {len(runs) - 6} more" if len(runs) > 6 else "")


def container_sum(image):
    """32-bit sum of little-endian words over [0, SUM_END), short last word zero-padded."""
    data = image[:SUM_END] + bytes(-SUM_END % 4)
    words = array("I", data)
    if sys.byteorder == "big":
        words.byteswap()
    return sum(words) & 0xFFFFFFFF


def stage_ranges(app):
    """Sector ranges summed by each of the six stages, from the APP's own table."""
    t = struct.unpack_from("<32I", app, TABLE)
    row = [t[8 + 4 * k:11 + 4 * k] for k in range(6)]
    out = [[(RAM_SECTOR, row[0][0]), (HOLE[1], row[0][1]), (t[5], HOLE[0]),
            (t[6], row[0][2]), (t[2], t[3]), (t[3], APP_SIZE // 0x200)]]
    for k in range(1, 6):
        out.append(list(zip(row[k - 1], row[k])) + ([HOLE] if k == 1 else []))
    return out


def stage_sums(app, ranges):
    return [sum(sum(app[s * 0x200:e * 0x200]) for s, e in stage) & 0xFFFF for stage in ranges]


def expected_sums(app, at=EXPECTED):
    return list(struct.unpack_from("<6I", app, at))


def check_image(image, stock):
    """Return [(status, check, detail)] for equal-length image and stock bytes."""
    results = []

    def add(status, name, detail=""):
        results.append((status, name, detail))

    app, stock_app = image[APP:APP + APP_SIZE], stock[APP:APP + APP_SIZE]
    runs = diff_runs(image, stock)
    app_runs = [(s - APP, e - APP) for s, e in overlap(runs, APP, APP + APP_SIZE)]

    total = container_sum(image)
    add(PASS if total == 0 else FAIL, "container sum", f"{total:#010x}, must be 0")

    other = outside(runs, SANCTIONED + [(APP, APP + APP_SIZE)])
    bad = [(name, hit) for name, s, e in PROTECTED if (hit := overlap(other, s, e))]
    for name, hit in bad:
        add(FAIL, "protected regions", f"{name} changed at {show(hit)}")
    if not bad:
        add(PASS, "protected regions", "identical to stock")
    unmodelled = outside(other, [(s, e) for _, s, e in PROTECTED])
    if unmodelled:
        add(INCONCLUSIVE, "changes outside the APP", f"not modelled: {show(unmodelled)}")

    basis = [r for s, e in MODEL_BASIS for r in overlap(app_runs, s, e)]
    if basis:
        add(INCONCLUSIVE, "boot-check code",
            f"changed at {show(basis, 0x40000000)}; the checksum model may not apply")
    else:
        add(PASS, "boot-check code", "identical to stock")

    # Ranges come from stock: a changed table is reported above, not trusted here.
    got = stage_sums(app, stage_ranges(stock_app))
    for k, (stage, have, want) in enumerate(zip(STAGES, got, expected_sums(app))):
        add(PASS if have == want else FAIL, f"boot checksum, stage {stage}",
            f"sum {have:#06x}, word at {0x40000000 + EXPECTED + 4 * k:#x} is {want:#06x}")

    hit = False
    for name, s, e in OVERWRITTEN:
        if where := overlap(app_runs, s, e):
            hit = True
            add(FAIL, "memory overwritten at startup", f"{name}: {show(where, 0x40000000)}")
    if not hit:
        add(PASS, "memory overwritten at startup", "no changes there")

    words = sorted({i & ~3 for s, e in app_runs for i in range(s, e)})
    fresh = outside([(w, w + 4) for w in words if stock_app[w:w + 4] == bytes(4)],
                    [(s, e) for _, s, e in OVERWRITTEN])
    merged = []
    for s, e in fresh:
        if merged and merged[-1][1] == s:
            merged[-1] = (merged[-1][0], e)
        else:
            merged.append((s, e))
    if merged:
        add(INCONCLUSIVE, "new content in blank space",
            f"{show(merged, 0x40000000)} was zero in stock; needs separate proof that "
            "nothing else uses it at runtime")
    return results


def verdict(results):
    found = {status for status, _, _ in results}
    return FAIL if FAIL in found else INCONCLUSIVE if INCONCLUSIVE in found else PASS


def main(argv=None):
    root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description="Check a built X half 2.00 image before any flash.")
    ap.add_argument("image", type=Path)
    ap.add_argument("--stock", type=Path, default=root / "firmware/original/2.00/FPUPDATE.DAT")
    args = ap.parse_args(argv)
    try:
        stock, image = args.stock.read_bytes(), args.image.read_bytes()
    except OSError as err:
        print(f"BLOCKED: {err}")
        return 2
    if hashlib.sha256(stock).hexdigest() != STOCK_SHA256:
        print(f"BLOCKED: {args.stock} is not the genuine 2.00 image")
        return 2
    print(f"image  {args.image}\nsha256 {hashlib.sha256(image).hexdigest()}\n")
    if len(image) != SIZE:
        print(f"BLOCKED: size is {len(image)}, expected {SIZE}")
        return 2

    results = check_image(image, stock)
    for status, name, detail in results:
        print(f"{status:<13} {name}: {detail}")
    split = APP + 0x40000
    checksum1 = sum(image[APP:split]) & 0xFFFF
    checksum2 = sum(image[split:APP + APP_SIZE]) & 0xFFFF
    print("\nNot in the image: the updater must write these to the NAND header:")
    print(f"  +0x42 {checksum1:#06x} (APP below 0x40000)\n  +0x44 {checksum2:#06x} (the rest)")
    print("Not covered by this gate:")
    for item in NOT_COVERED:
        print(f"  - {item}")
    result = verdict(results)
    print(f"\nVERDICT: {result}" + ("" if result == PASS else " (do not flash)"))
    return EXIT[result]


if __name__ == "__main__":
    sys.exit(main())
