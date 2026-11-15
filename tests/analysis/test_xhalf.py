#!/usr/bin/env python3
"""T-107 tests for ``scripts/analysis/xhalf.py`` — no firmware required.

Run directly from the repository root::

    python3 tests/analysis/test_xhalf.py -v

The suite builds tiny synthetic slices in a temporary directory, so it runs on
a checkout without ``firmware/extracted`` and fails if importing the library
performs any firmware I/O.

Negative mutants / controls (deliberately included so a decoder regression is
observable, not merely "green"):

1. The H=1 BLX word must decode to ``+0x42``; the historical H-dropped
   arithmetic yields ``+0x40`` and the test asserts the two differ.
2. A hash-mismatched and a truncated copy of an otherwise valid fixture must
   be rejected; a "mutant" file with the original hash is refused.
3. A non-PC-base LDR word (``ldr r0,[r1,#0x14]``) must not enter the
   LDR-literal census.
4. MOVW with ``imm4 != 0`` (``movw r0,#0x9B21``) must decode; this would fail
   under the defective T-081 predicate that required ``imm4 == 0`` (T-082 §8).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from scripts.analysis import xhalf  # noqa: E402

VA = 0x40000000
FIXTURE_LEN = 0xA0


def _build_fixture() -> bytes:
    """Build the deterministic synthetic slice used by every test."""
    data = bytearray(FIXTURE_LEN)
    words = {
        0x00: 0xEAFFFFFE,  # b .                  (target = VA + 0)
        0x04: 0xE59F1014,  # ldr r1,[pc,#0x14]    (pool VA+0x20, U=1)
        0x08: 0xEB000009,  # bl  VA+0x34
        0x0C: 0xFB000010,  # blx VA+0x56          (H=1; offset = 0x40 | 0x02)
        0x20: 0xDEADBEEF,  # literal pool word
        0x24: 0xCAFEBABE,  # literal pool word
        0x30: 0xE51F1014,  # ldr r1,[pc,#-0x14]   (pool VA+0x24, U=0)
        0x40: 0xE300320B,  # movw r3,#0x20B
        0x44: 0xE34430D7,  # movt r3,#0x40D7
        0x48: 0xFA000010,  # blx VA+0x90          (H=0)
        0x4C: 0xE1A00000,  # mov r0,r0            (not a branch)
        0x50: 0xE5910014,  # ldr r0,[r1,#0x14]    (not PC-based)
        0x58: 0xE3090B21,  # movw r0,#0x9B21      (imm4 != 0)
        0x5C: 0xE34400D7,  # movt r0,#0x40D7
    }
    for off, word in words.items():
        struct.pack_into("<I", data, off, word)
    data[0x10:0x1C] = b"MAGIC_STRING"  # NUL at 0x1C (already zero)
    data[0x28:0x2F] = b"SECOND\x00"
    return bytes(data)


FIXTURE = _build_fixture()


def _write(tmpdir: str, data: bytes = FIXTURE, name: str = "fixture.bin") -> tuple[str, str, int]:
    path = os.path.join(tmpdir, name)
    with open(path, "wb") as handle:
        handle.write(data)
    return path, hashlib.sha256(data).hexdigest(), len(data)


class _FixtureBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        tmpdir = self._tmp.name
        self.path, self.sha, self.size = _write(tmpdir)
        self.sl = xhalf.Slice(
            self.path,
            expected_sha256=self.sha,
            expected_size=self.size,
            name="fixture",
        )


class RegistryAndLazinessTests(unittest.TestCase):
    def test_registry_is_repo_relative_and_pinned(self) -> None:
        self.assertEqual(set(xhalf.SLICES), {"app", "upd"})
        app = xhalf.SLICES["app"]
        upd = xhalf.SLICES["upd"]
        self.assertEqual(app.size, 14_910_464)
        self.assertEqual(upd.size, 666_112)
        self.assertEqual(
            app.sha256,
            "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
        )
        self.assertEqual(
            upd.sha256,
            "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
        )
        user_prefix = os.sep + "Users" + os.sep
        for spec in (app, upd):
            self.assertFalse(os.path.isabs(spec.relpath))
            self.assertNotIn(user_prefix, spec.relpath)

    def test_construction_does_not_open_or_verify(self) -> None:
        missing = os.path.join(tempfile.gettempdir(), "xhalf-t107-does-not-exist.bin")
        self.assertFalse(os.path.exists(missing))
        # Construction must succeed without touching the filesystem.
        sl = xhalf.Slice(
            missing,
            expected_sha256="00" * 32,
            expected_size=4,
            name="missing",
        )
        self.assertFalse(sl.is_verified)
        self.assertEqual(sl.size, 4)
        with self.assertRaises(xhalf.ArtifactError):
            sl.verify()

    def test_slice_spec_make_slice_is_lazy(self) -> None:
        sl = xhalf.SLICES["app"].make_slice()
        self.assertFalse(sl.is_verified)
        self.assertEqual(sl.name, "app")
        self.assertIn("firmware/extracted/2.00", sl.path)

    def test_unknown_slice_name_is_actionable(self) -> None:
        with self.assertRaises(xhalf.ArtifactError) as ctx:
            xhalf.get_slice("nope")
        self.assertIn("known slices", str(ctx.exception))
        self.assertIn("app", str(ctx.exception))


class VerificationTests(_FixtureBase):
    def test_missing_file(self) -> None:
        missing = os.path.join(self._tmp.name, "absent.bin")
        sl = xhalf.Slice(
            missing, expected_sha256=self.sha, expected_size=self.size, name="absent"
        )
        with self.assertRaises(xhalf.ArtifactError) as ctx:
            sl.verify()
        self.assertIn("not found", str(ctx.exception))
        self.assertIn("absent.bin", str(ctx.exception))

    def test_hash_mismatch_mutant(self) -> None:
        sl = xhalf.Slice(
            self.path,
            expected_sha256="00" * 32,
            expected_size=self.size,
            name="mutant-hash",
        )
        with self.assertRaises(xhalf.ArtifactError) as ctx:
            sl.verify()
        message = str(ctx.exception)
        self.assertIn("sha256 mismatch", message)
        self.assertIn("refusing to analyse", message)
        self.assertFalse(sl.is_verified)

    def test_size_mismatch_mutant(self) -> None:
        sl = xhalf.Slice(
            self.path,
            expected_sha256=self.sha,
            expected_size=self.size + 4,
            name="mutant-size",
        )
        with self.assertRaises(xhalf.ArtifactError) as ctx:
            sl.verify()
        self.assertIn("size mismatch", str(ctx.exception))
        self.assertFalse(sl.is_verified)

    def test_truncated_file_mutant(self) -> None:
        truncated = FIXTURE[:-4]
        path, _, _ = _write(self._tmp.name, truncated, name="truncated.bin")
        sl = xhalf.Slice(
            path, expected_sha256=self.sha, expected_size=self.size, name="truncated"
        )
        with self.assertRaises(xhalf.ArtifactError) as ctx:
            sl.verify()
        self.assertIn("size mismatch", str(ctx.exception))

    def test_mutated_byte_with_original_hash_is_refused(self) -> None:
        mutated = bytearray(FIXTURE)
        mutated[0x20] ^= 0xFF
        path, _, size = _write(self._tmp.name, bytes(mutated), name="mutated.bin")
        sl = xhalf.Slice(
            path, expected_sha256=self.sha, expected_size=size, name="mutated"
        )
        with self.assertRaises(xhalf.ArtifactError) as ctx:
            sl.verify()
        self.assertIn("sha256 mismatch", str(ctx.exception))

    def test_valid_fixture_verifies_and_is_idempotent(self) -> None:
        returned = self.sl.verify()
        self.assertIs(returned, self.sl)
        self.assertTrue(self.sl.is_verified)
        self.assertEqual(self.sl.sha256, self.sha)
        self.assertEqual(self.sl.size, self.size)
        self.assertIs(self.sl.verify(), self.sl)

    def test_close_then_reopen_reverifies(self) -> None:
        self.sl.verify()
        self.sl.close()
        self.assertFalse(self.sl.is_verified)
        self.sl.verify()
        self.assertTrue(self.sl.is_verified)
        self.assertEqual(self.sl.strings(4)[0], (0x10, "MAGIC_STRING"))


class BoundsAndMappingTests(_FixtureBase):
    def test_invalid_constructor_pins(self) -> None:
        with self.assertRaises(ValueError):
            xhalf.Slice(self.path, expected_sha256="not-a-hash", expected_size=1)
        with self.assertRaises(ValueError):
            xhalf.Slice(
                self.path,
                expected_sha256=self.sha,
                expected_size=True,  # bool is not a size
            )

    def test_va_offset_round_trip(self) -> None:
        for off in (0, 4, 0x20, self.size - 4):
            va = self.sl.off_to_va(off)
            self.assertEqual(va, VA + off)
            self.assertEqual(self.sl.va_to_off(va), off)

    def test_out_of_range_mapping_errors(self) -> None:
        for va in (VA - 4, VA + self.size):
            with self.assertRaises(xhalf.SliceBoundsError):
                self.sl.va_to_off(va)
        for off in (-1, self.size):
            with self.assertRaises(xhalf.SliceBoundsError):
                self.sl.off_to_va(off)
        self.assertTrue(issubclass(xhalf.SliceBoundsError, xhalf.ArtifactError))

    def test_bounds_checked_reads(self) -> None:
        self.assertEqual(len(self.sl.read(0, 4)), 4)
        self.assertEqual(len(self.sl.read(self.size - 4, 4)), 4)
        self.assertEqual(self.sl.read(self.size, 0), b"")
        with self.assertRaises(xhalf.SliceBoundsError):
            self.sl.read(self.size, 1)
        with self.assertRaises(xhalf.SliceBoundsError):
            self.sl.read(-1, 1)
        with self.assertRaises(TypeError):
            self.sl.read(0, True)

    def test_read_u32(self) -> None:
        self.assertEqual(self.sl.read_u32(0x00), 0xEAFFFFFE)
        self.assertEqual(self.sl.read_u32(0x20), 0xDEADBEEF)
        with self.assertRaises(xhalf.SliceBoundsError):
            self.sl.read_u32(self.size - 2)


class StringTests(_FixtureBase):
    def test_census(self) -> None:
        hits = self.sl.strings(4)
        self.assertIn((0x10, "MAGIC_STRING"), hits)
        self.assertIn((0x28, "SECOND"), hits)
        self.assertEqual(len(hits), 2)

    def test_min_length_changes_census(self) -> None:
        self.assertNotIn((0x28, "SECOND"), self.sl.strings(8))
        self.assertIn((0x10, "MAGIC_STRING"), self.sl.strings(8))

    def test_census_is_cached_but_copy_returned(self) -> None:
        first = self.sl.strings(4)
        second = self.sl.strings(4)
        self.assertEqual(first, second)
        first.clear()
        self.assertEqual(len(self.sl.strings(4)), 2)

    def test_find_substring(self) -> None:
        hits = self.sl.find_strings("MAGIC")
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit["artifact"], "fixture")
        self.assertEqual(hit["file_offset"], 0x10)
        self.assertEqual(hit["va"], VA + 0x10)
        self.assertEqual(hit["confidence"], "observed")

    def test_find_regex(self) -> None:
        hits = self.sl.find_strings(r"^SECOND$", regex=True)
        self.assertEqual([h["text"] for h in hits], ["SECOND"])

    def test_find_is_case_sensitive(self) -> None:
        self.assertEqual(self.sl.find_strings("magic"), [])

    def test_empty_or_invalid_pattern_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.sl.find_strings("")
        with self.assertRaises(re.error):
            self.sl.find_strings("[", regex=True)


class LiteralRefTests(_FixtureBase):
    def test_u_plus_pool_ref(self) -> None:
        refs = self.sl.literal_refs(va=0xDEADBEEF)
        self.assertEqual(len(refs), 1)
        ref = refs[0]
        self.assertEqual(ref["va"], VA + 0x04)
        self.assertEqual(ref["file_offset"], 0x04)
        self.assertEqual(ref["rt"], 1)
        self.assertEqual(ref["pool_va"], VA + 0x20)
        self.assertEqual(ref["pool_file_offset"], 0x20)
        self.assertEqual(ref["pool_value"], 0xDEADBEEF)

    def test_u_minus_pool_ref(self) -> None:
        refs = self.sl.literal_refs(0xCAFEBABE)
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0]["va"], VA + 0x30)
        self.assertEqual(refs[0]["pool_va"], VA + 0x24)

    def test_absent_value_is_empty(self) -> None:
        self.assertEqual(self.sl.literal_refs(0x12345678), [])

    def test_non_pc_base_ldr_is_not_a_literal(self) -> None:
        # Negative control: 0xE5910014 is `ldr r0,[r1,#0x14]`, not PC-based.
        self.assertEqual(self.sl.decode_word(VA + 0x50).kind, "unknown")
        self.assertEqual(len(self.sl.literal_refs(0xDEADBEEF)), 1)


class BranchDecodeTests(_FixtureBase):
    def test_b_self(self) -> None:
        decoded = self.sl.decode_word(VA + 0x00)
        self.assertEqual(decoded.kind, "b")
        self.assertEqual(decoded.mnemonic, "b")
        self.assertEqual(decoded.target, VA)
        self.assertEqual(decoded.pc_relative, -8)
        self.assertFalse(decoded.link)

    def test_bl_forward(self) -> None:
        decoded = self.sl.decode_word(VA + 0x08)
        self.assertEqual(decoded.kind, "bl")
        self.assertEqual(decoded.target, VA + 0x34)
        self.assertTrue(decoded.link)

    def test_blx_h1_target_uses_h_shift_one(self) -> None:
        decoded = self.sl.decode_word(VA + 0x0C)
        self.assertEqual(decoded.kind, "blx_imm")
        self.assertEqual(decoded.h, 1)
        self.assertEqual(decoded.target, VA + 0x56)
        self.assertEqual(decoded.pc_relative, 0x42)
        # The historical trap: dropping H<<1 (or adding H) gives VA+0x54.
        naive_dropped = VA + 0x0C + 8 + (0x10 << 2)
        self.assertEqual(naive_dropped, VA + 0x54)
        self.assertNotEqual(decoded.target, naive_dropped)
        self.assertEqual(xhalf.branch_target(0xFB000010, VA + 0x0C), VA + 0x56)

    def test_blx_h0_target(self) -> None:
        decoded = self.sl.decode_word(VA + 0x48)
        self.assertEqual(decoded.kind, "blx_imm")
        self.assertEqual(decoded.h, 0)
        self.assertEqual(decoded.target, VA + 0x90)

    def test_non_branch_is_rejected(self) -> None:
        with self.assertRaises(xhalf.DecodeError):
            xhalf.branch_target(0xE1A00000, VA + 0x4C)
        self.assertEqual(self.sl.decode_word(VA + 0x4C).kind, "unknown")

    def test_unaligned_decode_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.sl.decode_word(VA + 0x02)


class MovPairTests(_FixtureBase):
    def test_movw_movt_pair(self) -> None:
        low = self.sl.decode_word(VA + 0x40)
        high = self.sl.decode_word(VA + 0x44)
        self.assertEqual((low.kind, low.rd, low.imm16), ("movw", 3, 0x20B))
        self.assertEqual((high.kind, high.rd, high.imm16), ("movt", 3, 0x40D7))
        self.assertEqual(low.pair_va, VA + 0x44)
        self.assertEqual(low.pair_value, 0x40D7020B)
        self.assertEqual(high.pair_va, VA + 0x40)
        self.assertEqual(high.pair_value, 0x40D7020B)

    def test_movw_with_nonzero_imm4_is_decoded(self) -> None:
        # T-082 §8: the old T-081 predicate required imm4 == 0 and missed this.
        decoded = self.sl.decode_word(VA + 0x58)
        self.assertEqual(decoded.kind, "movw")
        self.assertEqual(decoded.rd, 0)
        self.assertEqual(decoded.imm16, 0x9B21)
        self.assertGreaterEqual(decoded.imm16, 0x1000)
        self.assertEqual(decoded.pair_value, 0x40D79B21)


class FunctionIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = self._tmp.name

    def _index(self, document) -> xhalf.FunctionIndex:
        path = os.path.join(self.tmpdir, "index.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle)
        return xhalf.FunctionIndex(path=path)

    def test_absent_index_names_generator(self) -> None:
        missing = os.path.join(self.tmpdir, "missing-index.json")
        with self.assertRaises(xhalf.ArtifactError) as ctx:
            xhalf.FunctionIndex(path=missing)
        message = str(ctx.exception)
        self.assertIn("function index not found", message)
        self.assertIn(missing, message)
        self.assertIn("build_index", message)

    def test_default_path_is_repo_relative(self) -> None:
        self.assertFalse(os.path.isabs(xhalf.INDEX_RELPATH))
        self.assertIn("research/tooling", xhalf.INDEX_RELPATH)
        self.assertIn("firmware-2.00-app-index.json", xhalf.INDEX_RELPATH)

    def _document(self, **overrides):
        base = {
            "artifact": "app-synthetic",
            "functions": [
                {
                    "va": "0x40001000",
                    "file_offset": "0x1000",
                    "end_va": "0x40002000",
                    "size": "0x1000",
                    "name": "alpha",
                    "name_source": "test",
                    "strings": ["ALPHA"],
                    "callers": ["0x40000800"],
                    "callees": ["0x40003000"],
                    "subsystem": "test",
                    "source": "synthetic",
                    "confidence": "observed",
                    "limitations": [],
                },
                {
                    "va": 0x40001100,
                    "file_offset": 0x1100,
                    "end_va": 0x40001200,
                    "size": 0x100,
                    "name": "beta",
                    "name_source": "test",
                    "strings": [],
                    "callers": [{"va": 0x40000900}],
                    "callees": [],
                    "subsystem": "test",
                    "source": "synthetic",
                    "confidence": "derived",
                    "limitations": ["nested"],
                },
                {
                    "va": 0x40003000,
                    "end_va": 0x40003040,
                    "size": 0x40,
                    "name": "gamma",
                    "name_source": "test",
                    "strings": [],
                    "callers": [],
                    "callees": [],
                    "subsystem": "test",
                    "source": "synthetic",
                    "confidence": "observed",
                    "limitations": [],
                },
            ],
        }
        base.update(overrides)
        return base

    def test_queries(self) -> None:
        index = self._index(self._document())
        self.assertEqual(len(index), 3)
        self.assertEqual(index.by_addr(0x40001150)["name"], "beta")
        self.assertEqual(index.by_addr(0x40001500)["name"], "alpha")
        self.assertIsNone(index.by_addr(0x40002000))
        self.assertIsNone(index.by_addr(0x40002500))
        self.assertEqual(index.by_addr(0x40003020)["name"], "gamma")
        self.assertEqual([r["name"] for r in index.by_name(substr="alp")], ["alpha"])
        self.assertEqual(index.by_name("zzz"), [])
        self.assertEqual(index.callers(0x40001000), [0x40000800])
        self.assertEqual(index.callees(0x40001000), [0x40003000])
        self.assertEqual(index.callers(0x40001100), [0x40000900])
        self.assertEqual(index.by_addr(0x40003000)["file_offset"], 0x3000)
        with self.assertRaises(xhalf.FunctionNotFound):
            index.callers(0x40004000)

    def test_bare_list_and_derived_file_offset(self) -> None:
        index = self._index(
            [
                {
                    "va": 0x40000000,
                    "end_va": 0x40000010,
                    "name": "root",
                    "callers": [],
                    "callees": [],
                }
            ]
        )
        self.assertEqual(len(index), 1)
        record = index.by_addr(0x40000004)
        self.assertEqual(record["file_offset"], 0)
        self.assertEqual(record["artifact"], "app")
        self.assertEqual(record["confidence"], "unknown")

    def test_missing_functions_key(self) -> None:
        with self.assertRaises(xhalf.ArtifactError) as ctx:
            self._index({"artifact": "x", "records": []})
        self.assertIn("no 'functions' key", str(ctx.exception))

    def test_empty_index_is_rejected(self) -> None:
        with self.assertRaises(xhalf.ArtifactError) as ctx:
            self._index({"artifact": "x", "functions": []})
        self.assertIn("zero functions", str(ctx.exception))

    def test_inconsistent_size_and_end_rejected(self) -> None:
        doc = self._document()
        doc["functions"][0]["size"] = "0x800"
        with self.assertRaises(xhalf.ArtifactError) as ctx:
            self._index(doc)
        self.assertIn("disagrees", str(ctx.exception))

    def test_duplicate_va_rejected(self) -> None:
        doc = self._document()
        doc["functions"][1]["va"] = 0x40001000
        doc["functions"][1]["end_va"] = 0x40001100
        doc["functions"][1]["size"] = 0x100
        with self.assertRaises(xhalf.ArtifactError) as ctx:
            self._index(doc)
        self.assertIn("duplicate", str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
