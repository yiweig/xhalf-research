#!/usr/bin/env python3
"""Tests for scripts/images/flash_gate.py. Read-only; needs the local firmware files.

    python3 tests/test_flash_gate.py [--root CHECKOUT_WITH_FIRMWARE]

--root is for running from a worktree, which has no git-ignored firmware. A missing or
wrong input is an error, never a skip.
"""
import argparse
import contextlib
import hashlib
import io
import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts/images"))
import flash_gate as g  # noqa: E402

C1_SHA256 = "1ae11809052901062c949379aa352154ccc4f003347b744e7f1830a7adaf782f"
ROOT = REPO


def load(rel, sha):
    data = (ROOT / rel).read_bytes()
    if hashlib.sha256(data).hexdigest() != sha:
        raise SystemExit(f"BLOCKED: {rel} has the wrong SHA-256")
    return data


def fix_container(img):
    struct.pack_into("<I", img, 0x1FC, 0)
    struct.pack_into("<I", img, 0x1FC, -g.container_sum(bytes(img)) & 0xFFFFFFFF)
    return bytes(img)


def fix_all(img):
    """Repair every checksum, so only the fault under test is left."""
    app = bytes(img[g.APP:g.APP + g.APP_SIZE])
    struct.pack_into("<6I", img, g.APP + g.EXPECTED, *g.stage_sums(app, g.stage_ranges(STOCK_APP)))
    return fix_container(img)


class FlashGate(unittest.TestCase):
    def run_gate(self, img):
        results = g.check_image(img, STOCK)
        return g.verdict(results), {n for s, n, _ in results if s == g.FAIL}, results

    def edit(self, app_off, data):
        img = bytearray(STOCK)
        img[g.APP + app_off:g.APP + app_off + len(data)] = data
        return img

    def test_stock_passes(self):
        self.assertEqual(self.run_gate(STOCK)[0], g.PASS)

    def test_ranges_tile_the_checked_area_once(self):
        r = sorted(x for stage in g.stage_ranges(STOCK_APP) for x in stage)
        self.assertEqual((r[0][0] * 512, r[-1][1] * 512), (0x20000, g.APP_SIZE))
        self.assertTrue(all(a[1] == b[0] for a, b in zip(r, r[1:])))

    def test_c1_fails_for_both_known_faults(self):
        verdict, fails, results = self.run_gate(C1)
        self.assertEqual(verdict, g.FAIL)
        self.assertEqual(fails, {"boot checksum, stage 9", "boot checksum, stage 28",
                                 "boot checksum, stage 29", "memory overwritten at startup"})
        # These three sums were read back live or derived in T-468.
        text = " ".join(d for _, _, d in results)
        for value in ("0xda0e", "0xd2e6", "0x966b"):
            self.assertIn(f"sum {value}", text)

    def test_c1_with_checksums_repaired_still_fails(self):
        """The three-word rescue: checksums pass, then the wiped cave crashes."""
        verdict, fails, _ = self.run_gate(fix_all(bytearray(C1)))
        self.assertEqual((verdict, fails), (g.FAIL, {"memory overwritten at startup"}))

    def test_one_byte_in_each_stage_is_caught(self):
        for k, stage in enumerate(g.stage_ranges(STOCK_APP)):
            for start, end in stage:
                for off in (start * 512, end * 512 - 1):
                    img = self.edit(off, bytes([STOCK_APP[off] ^ 1]))
                    app = bytes(img[g.APP:g.APP + g.APP_SIZE])
                    got = g.stage_sums(app, g.stage_ranges(STOCK_APP))
                    bad = [i for i in range(6) if got[i] != g.expected_sums(app)[i]]
                    self.assertEqual(bad, [k], hex(off))

    def test_repaired_edit_to_existing_code_passes(self):
        off = 0x486094  # nonzero stock word in stage 29
        verdict, _, results = self.run_gate(fix_all(self.edit(off, b"\x00")))
        self.assertEqual(verdict, g.PASS, results)

    def test_stale_container_sum_fails(self):
        img = bytearray(STOCK)
        img[0x1FC] ^= 1
        self.assertEqual(self.run_gate(bytes(img))[1], {"container sum"})

    def test_protected_byte_fails(self):
        for off in (0x10, 0x200, 0xA2BFF, 0xA2C10, 0xA3C10, 0x09E1C120, g.SUM_END + 0x100):
            img = bytearray(STOCK)
            img[off] ^= 1
            self.assertIn("protected regions", self.run_gate(bytes(img))[1], hex(off))

    def test_overwritten_range_boundaries(self):
        for off, fails in ((0xE37BFF, False), (0xE37C00, True), (0xE383FF, True), (0xC80, True)):
            img = fix_all(self.edit(off, bytes([STOCK_APP[off] ^ 1])))
            self.assertEqual("memory overwritten at startup" in self.run_gate(img)[1], fails, hex(off))

    def test_unproven_cases_are_inconclusive(self):
        blank = STOCK_APP.index(bytes(64), 0x40000) + 3 & ~3
        cases = {"new content in blank space": self.edit(blank, b"\x01\x02\x03\x04"),
                 "boot-check code": self.edit(0x598, b"\x00")}
        volume = bytearray(STOCK)
        volume[0x1000000] ^= 1
        cases["changes outside the APP"] = volume
        for name, img in cases.items():
            verdict, _, results = self.run_gate(fix_all(img))
            self.assertEqual(verdict, g.INCONCLUSIVE, name)
            self.assertIn((g.INCONCLUSIVE, name), [(s, n) for s, n, _ in results])

    def test_model_mutants_break_on_stock(self):
        """AGENTS.md address/base mutant gate: a wrong address must not match stock."""
        ranges = g.stage_ranges(STOCK_APP)
        sums = g.stage_sums(STOCK_APP, ranges)
        self.assertEqual(sums, g.expected_sums(STOCK_APP))
        for at in (g.EXPECTED - 4, g.EXPECTED + 4):
            self.assertTrue(all(a != b for a, b in zip(sums, g.expected_sums(STOCK_APP, at))))
        shifted = [[(s + 1, e + 1) for s, e in stage] for stage in ranges]
        shifted[0][-1] = ranges[0][-1]
        self.assertTrue(all(a != b for a, b in zip(sums, g.stage_sums(STOCK_APP, shifted))))
        # The narrowing that hid the C1 cave: stopping range 6 at 0xE38274.
        app = C1[g.APP:g.APP + g.APP_SIZE]
        self.assertEqual(sum(app[0xE37C00:0xE38274]), sum(STOCK_APP[0xE37C00:0xE38274]))
        self.assertNotEqual(sum(app[0xE37C00:0xE38400]), sum(STOCK_APP[0xE37C00:0xE38400]))

    def test_prints_nand_header_sums(self):
        """Stock must give the values captured from the camera's header (T-293)."""
        stock = str(ROOT / "firmware/original/2.00/FPUPDATE.DAT")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            g.main([stock, "--stock", stock])
        self.assertIn("+0x42 0x3828", out.getvalue())
        self.assertIn("+0x44 0x3fa3", out.getvalue())

    def test_exit_codes(self):
        stock = ROOT / "firmware/original/2.00/FPUPDATE.DAT"
        c1 = ROOT / "build/images/t461-c1-lever-fix-signed.dat"
        with tempfile.NamedTemporaryFile() as short:
            for image, ref, code in ((stock, stock, 0), (c1, stock, 1), (c1, c1, 2),
                                     (Path(short.name), stock, 2), (Path("/no/such"), stock, 2)):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(g.main([str(image), "--stock", str(ref)]), code)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=REPO)
    args, rest = ap.parse_known_args()
    ROOT = args.root
    STOCK = load("firmware/original/2.00/FPUPDATE.DAT", g.STOCK_SHA256)
    C1 = load("build/images/t461-c1-lever-fix-signed.dat", C1_SHA256)
    STOCK_APP = STOCK[g.APP:g.APP + g.APP_SIZE]
    unittest.main(argv=[sys.argv[0], *rest])
