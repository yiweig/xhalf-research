#!/usr/bin/env python3
"""T-109 tests for ``scripts/analysis/locate.py`` against the real artifacts.

Run from the repository root::

    python3 tests/analysis/test_locate.py -v

The CLI is exercised as a subprocess so exit codes, stderr and the exact text
contract are tested, not an in-process shortcut.  Expected values are derived
from the T-108 index and the verified slice at test time; no function address
is hardcoded.  The suite skips (with a reason) when the extracted slice or the
index is absent, because the CLI is intentionally useless without them.

What is asserted:

* rediscovery of ``snapBufAlloc`` by name and by a string the index attributes
  to it, plus that record's identity/counts;
* ``--limit`` truncation, JSON parsing, stable envelope keys and the
  PROVISIONAL address-convention metadata;
* caller/callee resolution and literal-reference attribution for a string VA
  derived from the census;
* the failure contract: malformed address, missing term, bad limit, bad slice
  and a regex error exit 2; a clean "no matches" exits 0; a VA outside every
  indexed extent exits 1 rather than pretending to be empty success.
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts" / "analysis"
LOCATE = SCRIPTS / "locate.py"
SLICE = REPO_ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
INDEX = REPO_ROOT / "research/tooling/firmware-2.00-app-index.json"

sys.path.insert(0, str(SCRIPTS))
import xhalf  # noqa: E402

SKIP_REASON = (
    "missing %s; the CLI needs the extracted 2.00 slice and the T-108 index "
    "(see scripts/analysis/INDEX.md, build_index.py)"
)


def run_cli(*args: str) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(
        [sys.executable, str(LOCATE), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )


class LocateCliTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        missing = [str(p) for p in (SLICE, INDEX) if not p.is_file()]
        if missing:
            raise unittest.SkipTest(SKIP_REASON % ", ".join(missing))
        if not LOCATE.is_file():
            raise unittest.SkipTest("scripts/analysis/locate.py is absent")

        cls.index = xhalf.FunctionIndex()
        named = [rec for rec in cls.index.by_name("snapBufAlloc") if rec["name"] == "snapBufAlloc"]
        if not named:
            raise unittest.SkipTest(
                "index has no record named snapBufAlloc; the T-108 index changed"
            )
        cls.snap = named[0]
        cls.snap_hex = "0x%08X" % cls.snap["va"]

        # A string the index attributes to snapBufAlloc, preferring one that
        # occurs exactly once in the census so its VA is unambiguous.
        cls.slice = xhalf.load_slice("app")
        cls.addClassCleanup(cls.slice.close)
        census = cls.slice.strings(4)
        cls.census_counts = Counter(text for _off, text in census)
        cls.census_off = {text: off for off, text in census}
        cls.snap_string = next(
            (s for s in cls.snap["strings"] if cls.census_counts.get(s) == 1),
            None,
        )
        if cls.snap_string is None:
            raise unittest.SkipTest(
                "no uniquely occurring string is attributed to snapBufAlloc in this index"
            )

    # -- helpers -----------------------------------------------------------
    def run_json(self, *args: str) -> dict:
        proc = run_cli(*args)
        self.assertEqual(proc.returncode, 0, "stderr: %s" % proc.stderr)
        self.assertEqual(proc.stderr, "", "success must not write to stderr")
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as exc:  # pragma: no cover - failure path
            self.fail("stdout is not JSON (%s): %r" % (exc, proc.stdout[:400]))

    def assert_error(self, expected_rc: int, *args: str) -> "subprocess.CompletedProcess[str]":
        proc = run_cli(*args)
        self.assertEqual(
            proc.returncode,
            expected_rc,
            "expected exit %d, got %d; stdout=%r stderr=%r"
            % (expected_rc, proc.returncode, proc.stdout[:200], proc.stderr[:300]),
        )
        return proc

    # -- locate ------------------------------------------------------------
    def test_locate_finds_function_by_name(self) -> None:
        payload = self.run_json("locate", "snapBufAlloc", "--json")
        name_hits = [r for r in payload["results"] if r["kind"] == "function"]
        self.assertIn(
            self.snap["va"],
            [r["va"] for r in name_hits],
            "locate must find snapBufAlloc by name at the index's VA",
        )
        self.assertGreaterEqual(payload["counts"]["function"], 1)
        self.assertEqual(payload["address_convention"]["va_base"], xhalf.VA_BASE)
        self.assertEqual(payload["address_convention"]["status"], "PROVISIONAL")
        self.assertEqual(payload["artifact"]["sha256"], xhalf.APP_SHA256)
        self.assertTrue(payload["artifact"]["hash_verified"])
        self.assertEqual(payload["index"]["records"], len(self.index))

    def test_locate_finds_function_by_referenced_string(self) -> None:
        payload = self.run_json("locate", self.snap_string, "--json")
        hits = [
            r
            for r in payload["results"]
            if r["kind"] == "string_ref"
            and r["function"] is not None
            and r["function"]["va"] == self.snap["va"]
        ]
        self.assertTrue(
            hits,
            "string %r is attributed to snapBufAlloc in the index but locate "
            "did not report that string-ref hit" % self.snap_string,
        )
        self.assertIn(self.snap_string, hits[0]["matched_strings"])
        # The census hit for the same text must also be present.
        self.assertTrue(any(r["kind"] == "string" for r in payload["results"]))

    def test_locate_human_header_states_address_convention(self) -> None:
        proc = run_cli("locate", "snapBufAlloc")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("PROVISIONAL", proc.stdout)
        self.assertIn("VA = 0x%08X + file_offset" % xhalf.VA_BASE, proc.stdout)
        self.assertIn("sha256", proc.stdout)

    def test_locate_limit_is_respected(self) -> None:
        payload = self.run_json("locate", "Exif", "--json", "--limit", "3")
        self.assertEqual(payload["shown"], 3)
        self.assertEqual(len(payload["results"]), 3)
        self.assertGreater(payload["total"], 3)
        self.assertTrue(payload["truncated"])
        self.assertEqual(payload["options"]["limit"], 3)

    def test_locate_no_matches_exits_zero_and_says_so(self) -> None:
        proc = run_cli("locate", "T109-NO-SUCH-TOKEN-4f2a")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("no matches", proc.stdout)
        payload = self.run_json("locate", "T109-NO-SUCH-TOKEN-4f2a", "--json")
        self.assertEqual(payload["total"], 0)
        self.assertEqual(payload["results"], [])

    def test_locate_regex(self) -> None:
        payload = self.run_json("locate", r"FilmSim.*Drawer", "--regex", "--json")
        self.assertTrue(payload["options"]["regex"])
        self.assertTrue(
            any(r["kind"] == "string_ref" for r in payload["results"]),
            "expected at least one FilmSim*Drawer string-ref hit",
        )

    def test_locate_upd_slice_has_no_index_but_still_searches_bytes(self) -> None:
        payload = self.run_json("locate", "Exif", "--slice", "upd", "--json")
        self.assertEqual(payload["artifact"]["slice"], "upd")
        self.assertIsNone(payload["index"])
        self.assertTrue(any("no function index" in note for note in payload["notes"]))
        self.assertTrue(
            all(r["function"] is None for r in payload["results"]),
            "upd results must not claim function attribution without an index",
        )

    # -- func --------------------------------------------------------------
    def test_func_by_address_matches_index_record(self) -> None:
        payload = self.run_json("func", self.snap_hex, "--json")
        self.assertEqual(payload["shown"], 1)
        record = payload["results"][0]
        self.assertEqual(record["va"], self.snap["va"])
        self.assertEqual(record["name"], "snapBufAlloc")
        self.assertEqual(record["size"], self.snap["size"])
        self.assertEqual(record["end_va"], self.snap["end_va"])
        self.assertEqual(record["caller_count"], len(self.snap["callers"]))
        self.assertEqual(record["callee_count"], len(self.snap["callees"]))
        self.assertEqual(record["entry_offset"], 0)

    def test_func_by_name_matches_index_record(self) -> None:
        payload = self.run_json("func", "snapBufAlloc", "--json")
        self.assertTrue(
            any(r["va"] == self.snap["va"] for r in payload["results"]),
            "func by name must return the index's snapBufAlloc record",
        )
        self.assertEqual(payload["options"]["resolved_as"], "name")

    def test_func_malformed_address_exits_two(self) -> None:
        proc = self.assert_error(2, "func", "0xZZZZ")
        self.assertIn("malformed address", proc.stderr)

    def test_func_outside_coverage_exits_one(self) -> None:
        # 0x1 is inside the 32-bit space but outside slice app.
        proc = self.assert_error(1, "func", "0x1")
        self.assertIn("no indexed function contains", proc.stderr)

    # -- callers / callees -------------------------------------------------
    def test_callers_are_resolved_function_records(self) -> None:
        payload = self.run_json("callers", self.snap_hex, "--json")
        expected = sorted(set(self.snap["callers"]))
        self.assertEqual(payload["total"], len(expected))
        self.assertEqual([r["va"] for r in payload["results"]], expected)
        for item in payload["results"]:
            self.assertIsNotNone(
                item["function"], "every recorded caller is an exact indexed entry"
            )

    def test_callees_counts_match_index(self) -> None:
        payload = self.run_json("callees", self.snap_hex, "--json")
        self.assertEqual(payload["total"], len(set(self.snap["callees"])))
        self.assertGreater(payload["total"], 0)

    # -- refs --------------------------------------------------------------
    def test_refs_attributes_a_string_va_to_its_indexed_function_by_string(self) -> None:
        off = self.census_off[self.snap_string]
        string_va = xhalf.VA_BASE + off
        payload = self.run_json("refs", "0x%08X" % string_va, "--json")
        self.assertEqual(payload["value"], string_va)
        self.assertTrue(payload["value_in_slice"])
        attributed = [
            r
            for r in payload["results"]
            if r["function"] is not None and r["function"]["va"] == self.snap["va"]
        ]
        self.assertTrue(
            attributed,
            "the index attributes %r to snapBufAlloc, so a literal pool word in "
            "its extent must equal the string VA" % self.snap_string,
        )
        self.assertEqual(attributed[0]["pool_value"], string_va)
        self.assertIn(attributed[0]["rt"], range(16))

    # -- usage / error contract -------------------------------------------
    def test_missing_term_exits_two(self) -> None:
        self.assert_error(2, "locate")

    def test_bad_limit_exits_two(self) -> None:
        self.assert_error(2, "locate", "Exif", "--limit", "0")
        self.assert_error(2, "locate", "Exif", "--limit", "not-a-number")

    def test_bad_slice_exits_two(self) -> None:
        self.assert_error(2, "locate", "Exif", "--slice", "nope")

    def test_bad_regex_exits_two(self) -> None:
        proc = self.assert_error(2, "locate", "--regex", "[")
        self.assertIn("invalid regex", proc.stderr)

    def test_unknown_command_exits_two(self) -> None:
        self.assert_error(2, "frobnicate", "Exif")


if __name__ == "__main__":
    unittest.main(verbosity=2)
