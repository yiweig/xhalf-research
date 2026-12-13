#!/usr/bin/env python3
"""T-402 (XHF-638) — the mod rebuild under the owner's NEW version scheme (2026-12-13).

THE OWNER'S NEW SCHEME (2026-12-13), which supersedes the T-396 2.00.07/2.00.08 pair:

  * the mod's CONTAINER (candidate) version is **2.00.07** — so it installs over the
    running stock 2.00.06 (the validated install gate accepts only NewVer strictly
    greater than the running APP's CurrVer; T-392/T-393);
  * its APP **CurrVer is 2.00.00** — LOWER than stock — so once the mod runs, the
    GENUINE STOCK (2.00.06 > 2.00.00) installs again: a true byte-identical rollback
    (the new "revert" is not a build; it is the stock file itself, SHA-256
    `3c1c6629…5d68`).

  The deliberate inconsistency (candidate says 2.00.07; the running APP reports
  2.00.00) is safe because no held consumer compares the two copies — the T-395
  CurrVer-readers census (CONFIRMED, bounded).

THE MOD IMAGE = the stock container + exactly these changes:

  V1  container FFSD_BRN revision digit, file offset 0x08FE46C0 (VA 0x400009A0):
      `0x36 '6'` -> `0x37 '7'` (the candidate version the install gate parses).
  V2  the running APP's CurrVer struct/rev immediate, file offset 0x09469DB4
      (VA 0x40486094): `0xE3A02006` (`mov r2,#6`) -> `0xE3A02000` (`mov r2,#0`).
  V3  the running APP's CurrVer compare immediate, file offset 0x09469F48
      (VA 0x40486228): `0xE3530006` (`cmp r3,#6`) -> `0xE3530000` (`cmp r3,#0`).
      **V2/V3 go to 00, NOT 07** (the critical difference from the retired build).
  E   the AUTO POWER OFF ID edit, file offset 0x09BC0A94 (VA 0x40BDCD74),
      container range [0x9BC0A94,0x9BC0A96): `1f 01` (ID 287 "OFF") ->
      `69 03` (ID 873 "ON").
  C   the recomputed 0x1FC correction word: the 32-bit additive sum over
      [0, u32LE@0x10) must be exactly 0 with the new word in place.

THE MACHINERY is the proven T-396 builder (`scripts/images/t396_build_both.py`,
pinned by SHA-256 below and re-verified in-run): its F117 round-trip, container
parser, protected-region assertion, diff-run map, both additive-sum
implementations, correction-word recompute, FFSD_BRN parser (string + the code's
own nibble indices), CurrVer instruction decoder and the gate emulator are reused
unchanged.  Only the scheme parameters (V2/V3 -> 0, one image instead of two)
differ; the T-396 build functions are NOT reused.

THE PROTECTED-REGION RULE: every region the updater writes to the first stage
(UPD) or to the NAND reserved-block header, and every region whose destination
is UNKNOWN (the 0x500 trailer), is byte-identical to stock.  The one sanctioned
P0 exception (owner, 2026-12-07) is the 4-byte correction word at 0x1FC, which
must equal the recomputed additive checksum.  The builder refuses to emit an
image that differs from stock anywhere else in a protected region.

WHY THIS BUILDS ONE IMAGE: the rollback is the genuine stock file, not a built
image.  The T-396 mod (`55528d6f…`, 2.00.07 with CurrVer 2.00.07) and its bumped
revert (`2e6e6d6c…`, 2.00.08) are RETIRED by the scheme change; their files stay
in the git-ignored tree, untouched, and the manifest/report record the
supersession.

The builder, in order:
  1. verifies the stock container size + SHA-256 and the extracted UPD/APP slices
     (exit 2 on any drift, before parsing or writing);
  2. loads and re-hashes the pinned T-396 machinery (exit 2 on drift);
  3. re-runs the F117 stock round-trip: decomposes the container into its 11
     parts (every byte exactly once), asserts the tiling, reassembles, and proves
     SHA-256(reassembled) == SHA-256(stock), plus a fresh subprocess re-run of
     the committed T-339 script (exit 1 on any mismatch);
  4. verifies every stock edit site holds its pinned bytes before editing;
  5. builds the image in memory twice (determinism) with ONLY the declared edits;
  6. recomputes the 0x1FC correction word so the additive sum over
     [0, u32@0x10) is exactly 0 (two independent implementations);
  7. re-opens the written image and re-parses BOTH version fields: the FFSD_BRN
     nibble parse (2,0,7) and the CurrVer instruction immediates (2,0,0), asserting
     the words are exactly 0xE3A02000 / 0xE3530000;
  8. asserts every protected region is byte-identical to stock (0x1FC excepted,
     checked separately as the recomputed word), that the header's only differing
     bytes lie in the sanctioned correction word, and that the diff map is EXACTLY
     7 bytes / 5 maximal runs;
  9. evaluates the gate matrix on the actual bytes (stock gate × stock candidate =
     refuse; stock gate × mod candidate = install; mod gate × stock candidate =
     install; mod gate × mod candidate = install);
 10. writes the image into the git-ignored build/images/ tree and a hashes-only
     manifest into research/images/.

No bytes under firmware/ are written; nothing is executed; no removable medium is
touched.  The output name deliberately cannot be deployed by accident.

Usage:
    python3 scripts/images/t402_build_mod.py             # build + prove
    python3 scripts/images/t402_build_mod.py --self-test # mutant gates only

Exit codes: 0 = PASS, 1 = a check failed, 2 = STOP on input provenance.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import struct
import sys

# ---------------------------------------------------------------------------- pins

STOCK = "firmware/original/2.00/FPUPDATE.DAT"
SHA256SUMS = "firmware/original/2.00/SHA256SUMS"
SIZE = 165_795_434
SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

UPD_SLICE = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SLICE_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

# The T-396 build machinery (reused proved helpers; pinned and re-verified in-run).
T396_PATH = "scripts/images/t396_build_both.py"
T396_SHA256 = "06475b5d35a9f393051b1cfa48a1c016702f5e652b3ad106488f2c8fc0555a8e"
F117_SCRIPT = "scripts/images/t339_roundtrip.py"

# Container layout (same pins as T-396/T-339).
EXTENT = 0x09E1D16A
HDR1_OFF = 0x000A2C00
HDR3_OFF = 0x09E1C120
APP_OFF = 0x08FE3D20
APP_SIZE = 0x00E38400
DRAM_OFF = 0x09E1CA70
TRAILER_OFF = EXTENT
STORED_CHECKSUM = 0x03B263C0
VOLA_OFF = 0x000A3D20
VOLB_OFF = 0x078A3D20
FIRSTBURN_OFF = 0x082A3D20

# --- the T-388 AUTO POWER OFF edit (part P7).
EDIT_APP_OFF = 0x00BDCD74          # VA 0x40BDCD74, array element 5
EDIT_OLD = b"\x1f\x01"             # u16 LE 287 ("OFF")
EDIT_NEW = b"\x69\x03"             # u16 LE 873 ("ON")
EDIT_CONTAINER_OFF = APP_OFF + EDIT_APP_OFF        # 0x09BC0A94
EDIT_CONTAINER_END = EDIT_CONTAINER_OFF + len(EDIT_NEW)

# --- V1: the container/candidate FFSD_BRN revision digit (part P7).
FFSD_BLOCK_CONTAINER = APP_OFF + 0x984             # 0x08FE46A4
FFSD_STRING_CONTAINER = FFSD_BLOCK_CONTAINER + 0x11  # 0x08FE46B5 "v2.0x00.0x06"
FFSD_STRING_LEN = 12
FFSD_REV_CONTAINER = FFSD_BLOCK_CONTAINER + 0x1C   # 0x08FE46C0
FFSD_REV_APP_OFF = 0x9A0
FFSD_REV_VA = 0x400009A0
FFSD_STOCK_CHAR = ord("6")
FFSD_TARGET_CHAR = ord("7")        # candidate version 2.00.07

# --- V2/V3: the running APP's CurrVer immediates.  The owner's new scheme sets
#     the RUNNING version to 2.00.00 (NOT 2.00.07): the genuine stock then installs
#     over it.  Stock words pinned; both target immediates are 0.
CURRVER_STRUCT_VA = 0x40486094
CURRVER_STRUCT_APP_OFF = 0x486094
CURRVER_STRUCT_CONTAINER = APP_OFF + CURRVER_STRUCT_APP_OFF    # 0x09469DB4
CURRVER_STRUCT_MASK = 0xE3A02000
CURRVER_STRUCT_STOCK_WORD = 0xE3A02006
CURRVER_STRUCT_TARGET_WORD = 0xE3A02000
CURRVER_MAJOR_VA = 0x40486090      # mov r3,#2 (unchanged)
CURRVER_MAJOR_WORD = 0xE3A03002
CURRVER_MINOR_VA = 0x40486098      # mov r6,#0 (unchanged)
CURRVER_MINOR_WORD = 0xE3A06000
CURRVER_CMP_VA = 0x40486228
CURRVER_CMP_APP_OFF = 0x486228
CURRVER_CMP_CONTAINER = APP_OFF + CURRVER_CMP_APP_OFF          # 0x09469F48
CURRVER_CMP_MASK = 0xE3530000
CURRVER_CMP_STOCK_WORD = 0xE3530006
CURRVER_CMP_TARGET_WORD = 0xE3530000
CURRVER_RUNNING_REV = 0            # the running APP reports 2.00.00

# --- the container correction word (the sanctioned P0 exception).
CORRECTION_OFF = 0x1FC
CORRECTION_END = 0x200

# Outputs (git-ignored) + manifest (committed; hashes/provenance only).
OUT_IMAGE = "build/images/t402-auto-power-off-on-candidate.dat"
OUT_MANIFEST = "research/images/t402-build-manifest.json"

# The retired images (left in place, superseded -- not touched by this build).
RETIRED = {
    "t396_mod_2.00.07": {
        "path": "build/images/t396-auto-power-off-on-v207-candidate.dat",
        "sha256": "55528d6ff1acd4625d14ba7a471b7430d3decd5f0dc74b17c661b23683e98bca",
        "scheme": "container 2.00.07 / running APP CurrVer 2.00.07 (V2/V3=7)",
        "superseded_by": "this build (V2/V3=0; the true stock rollback)",
    },
    "t396_revert_2.00.08": {
        "path": "build/images/t396-revert-stock-v208-candidate.dat",
        "sha256": "2e6e6d6cabd95537de7306659b840d2d162cc8e8ef95300f4c3347621499f469",
        "scheme": "a BUILT revert at 2.00.08 (stock content + version bumps)",
        "superseded_by": "the genuine stock file itself (no build): firmware/original/2.00/FPUPDATE.DAT, SHA-256 " + SHA256,
    },
    "t388_first_candidate": {
        "path": "build/images/T-388-auto-power-off-on-candidate.dat",
        "sha256": "4f99be999d861cbad15020d79832c06233d72bd52a57c817580e6189bce71907",
        "scheme": "the OFF->ON edit only, no version change",
        "superseded_by": "this build",
    },
}

# ---------------------------------------------------------------------------- machinery


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_machinery(path: str = T396_PATH, pin: str = T396_SHA256):
    """Load the pinned T-396 helper module; STOP on absence or hash drift."""
    if not os.path.isfile(path):
        raise SystemExit(f"STOP: machinery absent: {path}")
    got = _sha256_file(path)
    if got != pin:
        raise SystemExit(f"STOP: machinery {path} sha256 {got} != pinned {pin}")
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("t396_machinery", path)
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolve their module through sys.modules; register it first.
    sys.modules["t396_machinery"] = module
    spec.loader.exec_module(module)
    return module


M = _load_machinery()
StopInput = M.StopInput
CheckFail = M.CheckFail
_check = M._check
u16 = M.u16
u32 = M.u32
sha256_file = M.sha256_file
sha256_bytes = M.sha256_bytes
hexrange = M.hexrange


# ---------------------------------------------------------------------------- input


def verify_stock() -> None:
    M.verify_stock(STOCK, SHA256, SIZE)


def verify_slices() -> dict:
    notes = {}
    for path, pin, name in ((UPD_SLICE, UPD_SLICE_SHA, "upd"), (APP_SLICE, APP_SLICE_SHA, "app")):
        if os.path.isfile(path):
            got = sha256_file(path)
            _check(got == pin, f"{name} slice hash {got} != pinned {pin}")
            notes[name] = {"path": path, "size": os.path.getsize(path), "sha256": got,
                           "pinned": pin, "status": "present, matches pin"}
            print(f"PASS {name} slice: {path} {os.path.getsize(path)} B {got}")
        else:
            notes[name] = {"path": path, "status": "absent (skipped)"}
            print(f"WARN {name} slice absent (skipped): {path}")
    return notes


# ---------------------------------------------------------------------------- build


def declared_classes(corr_old: int, corr_new: int) -> list:
    """The five declared change classes; the diff map must be EXACTLY this set."""
    return [
        M.ChangeClass("container correction word (P0 sanctioned exception; 0x1FC field)",
                      CORRECTION_OFF, CORRECTION_END,
                      struct.pack("<I", corr_old), struct.pack("<I", corr_new)),
        M.ChangeClass("container FFSD_BRN candidate-version revision digit (APP part P7; VA 0x400009A0)",
                      FFSD_REV_CONTAINER, FFSD_REV_CONTAINER + 1,
                      bytes([FFSD_STOCK_CHAR]), bytes([FFSD_TARGET_CHAR])),
        M.ChangeClass("APP running CurrVer build constant, struct/rev immediate (VA 0x40486094)",
                      CURRVER_STRUCT_CONTAINER, CURRVER_STRUCT_CONTAINER + 1,
                      b"\x06", bytes([CURRVER_RUNNING_REV])),
        M.ChangeClass("APP running CurrVer build constant, compare immediate (VA 0x40486228)",
                      CURRVER_CMP_CONTAINER, CURRVER_CMP_CONTAINER + 1,
                      b"\x06", bytes([CURRVER_RUNNING_REV])),
        M.ChangeClass("the AUTO POWER OFF ID edit (APP part P7; VA 0x40BDCD74)",
                      EDIT_CONTAINER_OFF, EDIT_CONTAINER_END, EDIT_OLD, EDIT_NEW),
    ]


def verify_stock_sites(stock: bytes) -> None:
    """Every edit site must hold its pinned stock bytes before anything is edited."""
    _check(len(stock) == SIZE, f"stock length {len(stock)} != {SIZE}")
    _check(bytes(stock[FFSD_STRING_CONTAINER:FFSD_STRING_CONTAINER + FFSD_STRING_LEN])
           == b"v2.0x00.0x06", "stock FFSD version string mismatch")
    _check(stock[FFSD_REV_CONTAINER] == FFSD_STOCK_CHAR,
           f"stock FFSD rev digit {stock[FFSD_REV_CONTAINER]:#x} != '6'")
    _check(u32(stock, CURRVER_STRUCT_CONTAINER) == CURRVER_STRUCT_STOCK_WORD,
           f"stock CurrVer struct word {u32(stock, CURRVER_STRUCT_CONTAINER):#010x} "
           f"!= {CURRVER_STRUCT_STOCK_WORD:#010x}")
    _check(u32(stock, CURRVER_CMP_CONTAINER) == CURRVER_CMP_STOCK_WORD,
           f"stock CurrVer compare word {u32(stock, CURRVER_CMP_CONTAINER):#010x} "
           f"!= {CURRVER_CMP_STOCK_WORD:#010x}")
    _check(u32(stock, APP_OFF + (CURRVER_MAJOR_VA - 0x40000000)) == CURRVER_MAJOR_WORD,
           "stock CurrVer major word mismatch")
    _check(u32(stock, APP_OFF + (CURRVER_MINOR_VA - 0x40000000)) == CURRVER_MINOR_WORD,
           "stock CurrVer minor word mismatch")
    _check(bytes(stock[EDIT_CONTAINER_OFF:EDIT_CONTAINER_END]) == EDIT_OLD,
           f"edit site {EDIT_CONTAINER_OFF:#x} does not hold the expected old bytes {EDIT_OLD.hex()}")


def build_image(stock: bytes) -> tuple[bytearray, dict]:
    """Build the mod image: V1 -> '7', V2/V3 -> 0, the OFF->ON edit, 0x1FC recomputed."""
    verify_stock_sites(stock)

    # The declared sites must lie outside the in-image verifier sum regions.
    sites = [
        (FFSD_REV_APP_OFF, FFSD_REV_APP_OFF + 1, "V1 FFSD_BRN candidate revision digit"),
        (CURRVER_STRUCT_APP_OFF, CURRVER_STRUCT_APP_OFF + 1, "V2 running CurrVer struct immediate"),
        (CURRVER_CMP_APP_OFF, CURRVER_CMP_APP_OFF + 1, "V3 running CurrVer compare immediate"),
        (EDIT_APP_OFF, EDIT_APP_OFF + len(EDIT_NEW), "T-388 OFF->ON edit"),
    ]
    M.check_sites_outside_summed(sites)

    cand = bytearray(stock)
    # V1: the candidate's FFSD_BRN revision digit (2.00.06 -> 2.00.07).
    cand[FFSD_REV_CONTAINER] = FFSD_TARGET_CHAR
    # V2: the running APP's stored/logged CurrVer.rev (6 -> 0; CurrVer = 2.00.00).
    struct.pack_into("<I", cand, CURRVER_STRUCT_CONTAINER, CURRVER_STRUCT_TARGET_WORD)
    # V3: the compared CurrVer.rev in the decision tree (6 -> 0).
    struct.pack_into("<I", cand, CURRVER_CMP_CONTAINER, CURRVER_CMP_TARGET_WORD)
    # The T-388 OFF->ON edit.
    cand[EDIT_CONTAINER_OFF:EDIT_CONTAINER_END] = EDIT_NEW
    # The recomputed correction word.
    old_corr, new_corr, total = M.recompute_correction(cand)
    _check(total == 0, f"recomputed additive sum over [0,{EXTENT:#x}) = {total:#x} != 0")
    total_b = M.additive_total_b(cand)
    _check(total_b == 0, f"additive sum (impl B) = {total_b:#x} != 0")

    info = {
        "version_sites": {
            "V1_candidate_ffsd_brn_version": {
                "role": "the candidate container's FFSD_BRN revision digit the install gate "
                        "parses (= the APP's embedded FFSD_BRN; APP part P7, not the P0 header)",
                "container_range": hexrange(FFSD_REV_CONTAINER, FFSD_REV_CONTAINER + 1),
                "app_file_offset": f"0x{FFSD_REV_APP_OFF:08x}",
                "va": f"0x{FFSD_REV_VA:08x}",
                "old_byte": "0x36 ('6')",
                "new_byte": "0x37 ('7')",
                "effect": "candidate version 2.00.06 -> 2.00.07",
                "citation": "T-392 §3.2/§6; T-393 §1; T-395 §2",
            },
            "V2_running_currver_struct_rev": {
                "role": "the running APP's hard-coded CurrVer.rev stored to the version "
                        "struct / log argument",
                "container_range": hexrange(CURRVER_STRUCT_CONTAINER, CURRVER_STRUCT_CONTAINER + 4),
                "changed_byte": hexrange(CURRVER_STRUCT_CONTAINER, CURRVER_STRUCT_CONTAINER + 1),
                "app_file_offset": f"0x{CURRVER_STRUCT_APP_OFF:08x}",
                "va": f"0x{CURRVER_STRUCT_VA:08x}",
                "old_word": "0xE3A02006 (mov r2,#6)",
                "new_word": "0xE3A02000 (mov r2,#0)",
                "effect": "running CurrVer.rev 6 -> 0 (2.00.00)",
                "citation": "T-392 §3.1; T-393 §1 (words at 0x40486090/94/98); T-395 §2",
            },
            "V3_running_currver_compare_rev": {
                "role": "the compared CurrVer.rev datum in SetupMenuVersionUpCheck's branch tree",
                "container_range": hexrange(CURRVER_CMP_CONTAINER, CURRVER_CMP_CONTAINER + 4),
                "changed_byte": hexrange(CURRVER_CMP_CONTAINER, CURRVER_CMP_CONTAINER + 1),
                "app_file_offset": f"0x{CURRVER_CMP_APP_OFF:08x}",
                "va": f"0x{CURRVER_CMP_VA:08x}",
                "old_word": "0xE3530006 (cmp r3,#6)",
                "new_word": "0xE3530000 (cmp r3,#0)",
                "effect": "the compared CurrVer.rev 6 -> 0",
                "citation": "T-392 §3.3; T-393 §2 (the value mutant site); T-395 §2",
            },
        },
        "edit": {
            "app_file_offset": f"0x{EDIT_APP_OFF:08x}",
            "app_va": f"0x{0x40000000 + EDIT_APP_OFF:08x}",
            "container_range": hexrange(EDIT_CONTAINER_OFF, EDIT_CONTAINER_END),
            "old_bytes": EDIT_OLD.hex(),
            "new_bytes": EDIT_NEW.hex(),
            "old_u16": u16(EDIT_OLD, 0),
            "new_u16": u16(EDIT_NEW, 0),
            "citation": "T-377 §12 (validated census); T-388; T-396 §3",
        },
        "correction_word": {
            "range": hexrange(CORRECTION_OFF, CORRECTION_END),
            "old_value": f"0x{old_corr:08x}",
            "new_value": f"0x{new_corr:08x}",
            "sum_after_recompute_impl_a": f"0x{total:08x}",
            "sum_after_recompute_impl_b": f"0x{total_b:08x}",
        },
        "checksum_site_guard": {
            "status": "PASS: every declared site lies outside the in-image verifier sum regions",
            "sites_checked": [{"label": lbl, "app_range": hexrange(s, e)} for s, e, lbl in sites],
            "regions": [{"name": n, "app_range": hexrange(s, e), "citation": c}
                        for n, s, e, c in M.APP_VERIFIER_SUMMED],
        },
    }
    return cand, info


# ---------------------------------------------------------------------------- read-back


def assert_header_exception(stock: bytes, cand: bytearray, corr_new: int) -> dict:
    """(a) no header byte outside the sanctioned 0x1FC word differs; (b) the word is
    exactly the recomputed correction (the owner's P0 exception, 2026-12-07)."""
    changed = [i for i in range(CORRECTION_END) if stock[i] != cand[i]]
    outside = [i for i in changed if not (CORRECTION_OFF <= i < CORRECTION_END)]
    _check(not outside,
           "header byte(s) outside the sanctioned 0x1FC word differ: "
           + ", ".join(f"0x{i:03x}" for i in outside))
    _check(u32(cand, CORRECTION_OFF) == corr_new,
           f"0x1FC word {u32(cand, CORRECTION_OFF):#010x} != recomputed {corr_new:#010x}")
    _check(M.additive_total(cand) == 0 and M.additive_total_b(cand) == 0,
           "the recomputed additive sum is not 0")
    return {"changed_header_bytes": [f"0x{i:03x}" for i in changed],
            "all_inside_0x1fc_word": True,
            "correction_word": f"0x{u32(cand, CORRECTION_OFF):08x}",
            "additive_sum": "0x00000000 (impl A and impl B)"}


def read_back_version_fields(data: bytes | bytearray) -> dict:
    """Parse the candidate's FFSD_BRN version (string + code nibble indices) and decode
    the running APP's CurrVer instruction words; assert the new scheme exactly."""
    ffsd = M.parse_ffsd_version(data)
    currver = M.decode_currver(data)
    _check((ffsd["major"], ffsd["minor"], ffsd["rev"]) == (2, 0, 7),
           f"FFSD_BRN parse {(ffsd['major'], ffsd['minor'], ffsd['rev'])} != (2,0,7)")
    _check(ffsd["string"] == "v2.0x00.0x07",
           f"FFSD_BRN string {ffsd['string']!r} != 'v2.0x00.0x07'")
    # THE CRITICAL ASSERTION of the new scheme: the running APP reports 2.00.00.
    _check((currver["major"], currver["minor"], currver["rev"]) == (2, 0, 0),
           f"CurrVer decode {(currver['major'], currver['minor'], currver['rev'])} != (2,0,0)")
    _check(u32(data, CURRVER_STRUCT_CONTAINER) == CURRVER_STRUCT_TARGET_WORD,
           f"CurrVer struct word {u32(data, CURRVER_STRUCT_CONTAINER):#010x} "
           f"!= {CURRVER_STRUCT_TARGET_WORD:#010x}")
    _check(u32(data, CURRVER_CMP_CONTAINER) == CURRVER_CMP_TARGET_WORD,
           f"CurrVer compare word {u32(data, CURRVER_CMP_CONTAINER):#010x} "
           f"!= {CURRVER_CMP_TARGET_WORD:#010x}")
    return {"ffsd_brn": ffsd, "running_app_currver": currver}


def gate_matrix(stock: bytes, cand: bytearray) -> list[dict]:
    """The four required rows, each evaluated from the actual instruction words and the
    actual FFSD_BRN bytes (never from the report's prose).  The mod's own gate decodes
    CurrVer (2,0,0); the stock gate decodes (2,0,6)."""
    stock_cv = M.decode_currver(stock)["version"]
    mod_cv = M.decode_currver(cand)["version"]
    _check(stock_cv == "2.00.06", f"stock installed CurrVer {stock_cv} != 2.00.06")
    _check(mod_cv == "2.00.00", f"mod installed CurrVer {mod_cv} != 2.00.00")
    stock_v = M.parse_ffsd_version(stock)["version"]
    mod_v = M.parse_ffsd_version(cand)["version"]
    _check(stock_v == "2.00.06", f"stock candidate FFSD version {stock_v} != 2.00.06")
    _check(mod_v == "2.00.07", f"mod candidate FFSD version {mod_v} != 2.00.07")

    def ver(v: str) -> tuple[int, int, int]:
        a, b, c = v.split(".")
        return int(a), int(b), int(c)

    rows = [
        ("stock running (CurrVer 2.00.06)", stock, "stock candidate 2.00.06", stock, "OlderVer",
         "equal -> refuse (the live-observed case)"),
        ("stock running (CurrVer 2.00.06)", stock, "mod candidate 2.00.07", cand, "OK",
         "2.00.07 > 2.00.06 -> install the mod"),
        ("mod running (CurrVer 2.00.00)", cand, "stock candidate 2.00.06", stock, "OK",
         "2.00.06 > 2.00.00 -> install the genuine stock (the true rollback)"),
        ("mod running (CurrVer 2.00.00)", cand, "mod candidate 2.00.07", cand, "OK",
         "2.00.07 > 2.00.00 -> reinstall the mod"),
    ]
    out = []
    for installed_label, installed, cand_label, cdata, expected, note in rows:
        cv = M.parse_ffsd_version(cdata)
        decision = M.emulate_gate(installed, (cv["major"], cv["minor"], cv["rev"]))
        _check(decision == expected,
               f"gate matrix {installed_label} x {cand_label}: {decision} != {expected}")
        out.append({"installed_app": installed_label,
                    "installed_currver": M.decode_currver(installed)["version"],
                    "candidate": cand_label,
                    "candidate_ffsd_version": cv["version"],
                    "decision": decision,
                    "expected": expected,
                    "note": note})
    return out


# ---------------------------------------------------------------------------- self-test


def self_test(data: bytes) -> int:
    """Seventeen gates: fifteen fail-closed mutants, a clean-build control and a
    determinism control.  The new-scheme gates are 12 (wrong candidate digit) and
    14 (the retired V2/V3 = 07 scheme must be rejected)."""
    failures = []

    def expect_fail(label, fn, exc=(CheckFail, StopInput)):
        try:
            fn()
        except exc as e:
            print(f"PASS mutant gate: {label} -> rejected ({type(e).__name__}: {e})")
            return
        failures.append(label)
        print(f"FAIL mutant gate: {label} -> was NOT rejected")

    # 1. provenance drift
    expect_fail("stock SHA drift", lambda: M.verify_stock(expected_sha="00" * 32))

    # 2. the edit site not holding the pinned old bytes
    def bad_edit():
        c = bytearray(data)
        c[EDIT_CONTAINER_OFF] ^= 0xFF
        build_image(bytes(c))
    expect_fail("mod edit site mismatch", bad_edit)

    # 3. clean build passes the diff map, the protected regions and the read-backs.
    mod, info = build_image(data)
    corr_new = int(info["correction_word"]["new_value"], 16)
    classes = declared_classes(u32(data, CORRECTION_OFF), corr_new)
    M.assert_protected(data, mod)
    M.assert_expected_diff(data, mod, classes)
    fields = read_back_version_fields(mod)
    assert_header_exception(data, mod, corr_new)
    gate_matrix(data, mod)

    def clean_control():
        diffs = M.diff_runs(data, mod)
        _check(len(diffs) == 5, f"{len(diffs)} runs != 5")
        _check(sum(e - s for s, e in diffs) == 7, "changed bytes != 7")
        _check(fields["ffsd_brn"]["rev"] == 7, "FFSD rev != 7")
        _check(fields["running_app_currver"]["rev"] == 0, "CurrVer rev != 0")
    clean_control()
    print("PASS mutant gate control: clean build passes diff map (7 B / 5 runs), "
          "protected regions, FFSD (2,0,7), CurrVer (2,0,0) and the gate matrix")

    # 4. an extra byte change outside the declared set is rejected
    def extra_change():
        c = bytearray(mod)
        c[0x100000] ^= 0x01
        M.assert_expected_diff(data, c, classes)
    expect_fail("extra changed byte", extra_change)

    # 5. a protected UPD byte change is rejected
    def protected_change():
        c = bytearray(mod)
        c[0x210] ^= 0x01
        M.assert_protected(data, c)
    expect_fail("UPD byte change", protected_change)

    # 6. a protected header byte (outside 0x1FC) is rejected
    def header_change():
        c = bytearray(mod)
        c[0x10] ^= 0x01
        M.assert_protected(data, c)
    expect_fail("header byte change", header_change)

    # 7. a stale (non-recomputed) correction word fails the sum
    def stale_correction():
        c = bytearray(mod)
        struct.pack_into("<I", c, CORRECTION_OFF, u32(c, CORRECTION_OFF) ^ 0x01)
        _check(M.additive_total(c) == 0, "sum non-zero")
    expect_fail("stale 0x1FC", stale_correction)

    # 8. a data-byte flip with the correction word left stale fails the sum
    def data_flip():
        c = bytearray(data)
        _check(u32(c, CORRECTION_OFF) == STORED_CHECKSUM, "0x1FC pin")
        c[0x100000] ^= 0x01
        _check(M.additive_total(c) == 0, f"sum {M.additive_total(c):#x} != 0")
    expect_fail("stale sum after data flip", data_flip)

    # 9. tiling mutation
    parts = M.derive_parts(data)
    bad = list(parts)
    bad[4] = M.Part(bad[4].name, bad[4].start + 4, bad[4].end, bad[4].role)
    expect_fail("part tiling gap", lambda: M.check_tiling(bad, len(data)))

    # 10. the FFSD rev digit site not holding '6' is refused
    def bad_ffsd():
        c = bytearray(data)
        c[FFSD_REV_CONTAINER] = ord("5")
        build_image(bytes(c))
    expect_fail("FFSD version digit mismatch", bad_ffsd)

    # 11. the CurrVer words not holding their pinned stock values are refused
    def bad_currver():
        c = bytearray(data)
        struct.pack_into("<I", c, CURRVER_CMP_CONTAINER, 0xE3530007)
        build_image(bytes(c))
    expect_fail("CurrVer compare word mismatch", bad_currver)

    # 12. wrong CANDIDATE version (V1 = '8') is rejected by the exact read-back
    def wrong_candidate_version():
        c = bytearray(mod)
        c[FFSD_REV_CONTAINER] = ord("8")
        read_back_version_fields(c)
    expect_fail("wrong candidate version ('8')", wrong_candidate_version)

    # 13. a build WITHOUT the OFF->ON edit is rejected (required class absent)
    def missing_edit():
        c = bytearray(mod)
        c[EDIT_CONTAINER_OFF:EDIT_CONTAINER_END] = EDIT_OLD
        M.assert_expected_diff(data, c, classes)
    expect_fail("mod missing the OFF->ON edit", missing_edit)

    # 14. THE NEW-SCHEME GATE: the retired V2/V3 = 07 scheme must fail the ==0 assertion.
    def retired_scheme():
        c = bytearray(mod)
        struct.pack_into("<I", c, CURRVER_STRUCT_CONTAINER, 0xE3A02007)
        struct.pack_into("<I", c, CURRVER_CMP_CONTAINER, 0xE3530007)
        M.recompute_correction(c)
        read_back_version_fields(c)
    expect_fail("retired scheme V2/V3 = 07 (must decode 00)", retired_scheme)

    # 15. a version site intersecting the in-image verifier summed blob is refused
    def summed_site():
        M.check_sites_outside_summed([(0x0E37D00, 0x0E37D01, "mutant in the 0x674 blob")])
    expect_fail("version site inside the summed blob", summed_site)

    # 16. a version site inside the [0x1F0,0x200) entry padding is refused
    def padding_site():
        M.check_sites_outside_summed([(0x1F4, 0x1F5, "mutant in entry padding")])
    expect_fail("version site inside the entry padding", padding_site)

    # 17. determinism: two in-memory builds are byte-identical
    def determinism():
        a, _ = build_image(data)
        b, _ = build_image(data)
        _check(bytes(a) == bytes(b), "two builds differ")
    try:
        determinism()
        print("PASS mutant gate: determinism (two in-memory builds byte-identical)")
    except CheckFail as e:
        failures.append("determinism")
        print(f"FAIL mutant gate: determinism -> {e}")

    if failures:
        print(f"FAIL self-test: {len(failures)} gate(s) did not bite: {failures}")
        return 1
    print("PASS self-test: all mutant gates rejected")
    return 0


# ---------------------------------------------------------------------------- verifier notes

VERIFIER = {
    "entry_point": "0x40000338",
    "entry_point_note": (
        "The APP's in-slice 'backdoor image' verifier, entered on every handoff from the "
        "+0x200 trampoline at 0x4000022C (checkpoint 3 §3.5; T-336 §3.2)."
    ),
    "gate": "0x4000081C",
    "gate_note": (
        "Derives AD0/AD4/AD8/ADC from the NAND reserved-header words at 0x3F00000C/0x14/0x1C "
        "(bit 1 of [0x10004054] selects the +0x14/+0x1C vs +0x18/+0x20 pair) and stores them "
        "to RUNTIME RAM 0x40000AD0..0x40000ADC. These are not image bytes."
    ),
    "in_image_sum_regions": [
        "[0x40E37C00,0x40E38274) (the 0x674-byte bootstrap blob; T-336/T-338; T-388 §7)",
        "[0x1F0,0x200) (entry padding; T-336 §2; T-340 §5.0)",
        "the [0x10004054,0x10004056) register (not image bytes)",
    ],
    "coverage_note": (
        "Every changed byte in this image (0x1FC; APP file 0x9A0, 0x486094, 0x486228, "
        "0xBDCD74) lies outside both fixed in-image sum regions and outside the executed "
        "loop's read range (the T-396 flash-readiness review's finding). The validator must "
        "re-drive the actual check at 0x40000338 over this exact hash and a negative control."
    ),
    "container_checksum": "the 32-bit additive sum over [0, u32@0x10), correction word 0x1FC (recomputed here)",
    "installed_image_checksum": (
        "the updater computes a per-chunk 16-bit sum and stores checksum/metadata in the NAND "
        "reserved-block header at flash time (op 3; T-339 §4.1). Device-side, recomputed by the "
        "updater, not a container-image field."
    ),
    "first_stage_load_sum": (
        "the :DEF_FW2 arm's 16-bit sum over the loaded APP vs the op-4-supplied expected value "
        "(checkpoint 3 §3.5); device-side, not a container-image field."
    ),
    "consequence_for_this_edit": (
        "No image-side verifier field is recomputed. The only recomputed container field is "
        "0x1FC. The validator must drive the ACTUAL check at 0x40000338 over stock and this "
        "candidate (with the captured header state and a byte-flip negative control inside a "
        "summed region) and confirm the edit yields the same verdict as stock."
    ),
}


# ---------------------------------------------------------------------------- main


def git_ignored(path: str) -> bool:
    return M.git_ignored(path)


def main(argv: list[str]) -> int:
    try:
        verify_stock()
        print(f"PASS machinery: {T396_PATH} sha256={T396_SHA256} (pinned, re-verified at load)")
        with open(STOCK, "rb") as f:
            data = f.read()
        if "--self-test" in argv:
            M.derive_parts(data)
            return self_test(data)

        slices = verify_slices()

        # 1. the F117 stock round-trip, required before any modified image.
        roundtrip = M.f117_roundtrip(data)
        f117 = M.rerun_f117_subprocess()

        # 2. stock version fields (the baseline the changes start from).
        stock_ffsd = M.parse_ffsd_version(data)
        stock_currver = M.decode_currver(data)
        _check(stock_ffsd["version"] == "2.00.06", f"stock FFSD version {stock_ffsd['version']}")
        _check(stock_currver["version"] == "2.00.06", f"stock CurrVer {stock_currver['version']}")

        # 3. build in memory twice (determinism), then verify the in-memory bytes.
        cand, info = build_image(data)
        again, _ = build_image(data)
        _check(bytes(cand) == bytes(again), "two builds differ (non-deterministic)")
        corr_new = int(info["correction_word"]["new_value"], 16)
        classes = declared_classes(u32(data, CORRECTION_OFF), corr_new)
        protected = M.assert_protected(data, cand)
        diffs = M.assert_expected_diff(data, cand, classes)
        _check(len(diffs) == 5, f"diff map has {len(diffs)} runs, expected exactly 5")
        _check(sum(r["size"] for r in diffs) == 7, "diff map changes != exactly 7 bytes")
        header_check = assert_header_exception(data, cand, corr_new)
        inmem_fields = read_back_version_fields(cand)
        _check(M.emulate_gate(cand, (2, 0, 0)) == "OlderVer",
               "the mod's gate must refuse a hypothetical equal 2.00.00 candidate")

        # the APP slice must equal the container's P7 range (stock and candidate differ
        # only at the declared APP offsets).
        app_slice_ok = True
        if os.path.isfile(APP_SLICE):
            with open(APP_SLICE, "rb") as f:
                app = f.read()
            app_slice_ok = (len(app) == APP_SIZE
                            and bytes(data[APP_OFF:APP_OFF + APP_SIZE]) == app)
            _check(app_slice_ok, "container P7 does not equal the pinned APP slice")

        # 4. the gate matrix on the actual bytes.
        matrix = gate_matrix(data, cand)
        print("PASS gate matrix: stock x stock=refuse (equal); stock x mod=install; "
              "mod x stock=install (true rollback); mod x mod=install")

        # 5. write the image (git-ignored) and re-read it for the on-disk read-back.
        _check(OUT_IMAGE.startswith("build/images/"), f"output outside build/images/: {OUT_IMAGE}")
        _check(not os.path.basename(OUT_IMAGE).startswith(("FPUPDATE", "firmware"))
               and not OUT_IMAGE.endswith(".brn"), f"deployable-looking output name: {OUT_IMAGE}")
        _check(git_ignored(OUT_IMAGE), f"output path is not git-ignored: {OUT_IMAGE}")
        os.makedirs(os.path.dirname(OUT_IMAGE), exist_ok=True)
        with open(OUT_IMAGE, "wb") as f:
            f.write(cand)
        out_size = os.path.getsize(OUT_IMAGE)
        out_sha = sha256_file(OUT_IMAGE)
        _check(out_size == SIZE, f"output size {out_size} != {SIZE}")
        _check(out_sha != SHA256, "output equals stock (edits did not apply?)")
        with open(OUT_IMAGE, "rb") as f:
            disk = f.read()
        _check(disk == bytes(cand), "on-disk bytes differ from built bytes")
        ondisk_fields = read_back_version_fields(disk)
        _check(M.additive_total(disk) == 0 and M.additive_total_b(disk) == 0,
               "on-disk additive sum != 0")
        print(f"PASS image: {OUT_IMAGE} size={out_size} sha256={out_sha} "
              f"(candidate FFSD {ondisk_fields['ffsd_brn']['version']}, "
              f"running CurrVer {ondisk_fields['running_app_currver']['version']})")

        # 6. final provenance re-hash: firmware/original unchanged by the run.
        _check(sha256_file(STOCK) == SHA256, "stock container changed during the run")

        # 7. manifest (hashes/provenance only; no image bytes).
        script_sha = sha256_file(__file__) if os.path.isfile(__file__) else "unknown"
        manifest = {
            "task": "T-402",
            "linear": "XHF-638",
            "date": "2026-12-13",
            "title": "mod rebuild under the owner's NEW version scheme (2026-12-13): "
                     "candidate 2.00.07, running APP CurrVer 2.00.00, OFF->ON, recomputed 0x1FC",
            "builder": {"path": "scripts/images/t402_build_mod.py", "sha256": script_sha,
                        "machinery": {"path": T396_PATH, "pinned_sha256": T396_SHA256,
                                      "status": "present, hash matches pin, loaded in-run"}},
            "input_container": {"path": STOCK, "size": SIZE, "sha256": SHA256,
                                "sha256sums": "firmware/original/2.00/SHA256SUMS (line verified)",
                                "rehashed_after_run": True},
            "input_slices": slices,
            "f117_roundtrip": {"in_memory": roundtrip, "fresh_subprocess": f117},
            "stock_version_fields": {"ffsd_brn": stock_ffsd, "currver": stock_currver},
            "scheme": {
                "owner_decision": "2026-12-13",
                "candidate_container_version": "2.00.07 (the install gate parses this)",
                "running_app_currver": "2.00.00 (V2/V3 immediates = 0; deliberately LOWER than stock)",
                "why": "the mod installs over the running stock 2.00.06 (2.00.07 > 2.00.06); "
                       "once running, the genuine stock 2.00.06 installs over the mod "
                       "(2.00.06 > 2.00.00) -- the true byte-identical rollback",
                "inconsistency_is_safe": "no held consumer compares the candidate version with "
                                         "the running APP's CurrVer (T-395 census, CONFIRMED bounded)",
                "gate": "SetupMenuVersionUpCheck (0x40485F08) accepts only NewVer strictly "
                        "greater than the running APP's CurrVer (T-392/T-393)",
                "citations": ["research/disassembly/T-392-version-comparison.md",
                              "research/validation/T-393.md",
                              "research/disassembly/T-395-currver-readers.md"],
            },
            "supersession": {
                "reason": "the owner's 2026-12-13 scheme change (2.00.07 with a 2.00.08 built "
                          "revert -> 2.00.07 with a 2.00.00 running APP and the genuine stock "
                          "as the revert)",
                "retired_images_left_in_place_untouched": RETIRED,
                "new_revert": {
                    "is_a_build": False,
                    "path": STOCK,
                    "sha256": SHA256,
                    "reason": "the genuine stock file itself is the byte-identical rollback; "
                              "no image is built for it",
                },
            },
            "image": {
                "version_sites": info["version_sites"],
                "edit": info["edit"],
                "correction_word": info["correction_word"],
                "checksum_site_guard": info["checksum_site_guard"],
                "header_exception_check": header_check,
                "protected_regions": protected,
                "diff_map": diffs,
                "readback_inmemory": inmem_fields,
                "app_slice_equals_container_p7": app_slice_ok,
            },
            "gate_matrix": matrix,
            "verifier": VERIFIER,
            "output": {"path": OUT_IMAGE, "size": out_size, "sha256": out_sha,
                       "git_ignored": True, "deployable_name": False,
                       "readback_ondisk": ondisk_fields,
                       "additive_sum_ondisk": "0x00000000 (impl A and impl B)"},
            "verdict": "PASS — one image built; the diff map is exactly the 5-class / 7-byte set; "
                       "the candidate FFSD_BRN reads (2,0,7) and the running CurrVer (2,0,0)",
        }
        os.makedirs(os.path.dirname(OUT_MANIFEST), exist_ok=True)
        with open(OUT_MANIFEST, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"PASS manifest: {OUT_MANIFEST}")

        print(f"RETURN image: {OUT_IMAGE} sha256={out_sha}")
        return 0
    except StopInput as e:
        print(str(e), file=sys.stderr)
        return 2
    except CheckFail as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
