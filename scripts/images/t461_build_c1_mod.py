#!/usr/bin/env python3
"""T-461 (XHF-708) — the Tier-1 C1 mod image build on the T-402 two-file scheme.

NOTHING DEPLOYED.  This builder emits an UNSIGNED mod candidate + its signed-data
blob and stops at the owner's signing command; the splice, the signed hash, the
flash-readiness review and the Tier-3 go all await his signature.

THE IMAGE = the genuine stock 2.00 container (SHA-256 3c1c6629…5d68) + exactly:

  C1  the validated 216 B patch blob (SHA-256 981bc750…1591) re-derived from the
      signed-off design's emulation (scripts/patches/t455_c1_emulation.py,
      pinned) — NEVER retyped:
        · site word  [0x4020F76C, 0x4020F770) VA  = container [0x091F348C, 0x091F3490)
          0xEAFFE716 (b 0x402093CC) -> 0xEA30A2C0 (b 0x40E38274)
        · cave       [0x40E38274, 0x40E38348) VA  = container [0x09E1BF94, 0x09E1C068)
          53 words (212 B) into the stock-zero 396 B pad after the 0x674 B
          bootstrap blob
  V1  the candidate container's FFSD_BRN revision digit (APP part P7,
      VA 0x400009A0 / container 0x08FE46C0): '6' -> '7'  (candidate 2.00.07)
  V2  the running APP's hard-coded CurrVer struct/rev immediate
      (VA 0x40486094 / container 0x09469DB4): 0xE3A02006 (mov r2,#6) ->
      0xE3A02000 (mov r2,#0)
  V3  the running APP's CurrVer compare immediate
      (VA 0x40486228 / container 0x09469F48): 0xE3530006 (cmp r3,#6) ->
      0xE3530000 (cmp r3,#0)
      (V2/V3 -> 00, the owner's two-file scheme: the running APP reports
      2.00.00, so the genuine stock 2.00.06 is the byte-identical revert)
  C   the recomputed container correction word at 0x1FC: the 32-bit additive
      sum over [0, u32LE@0x10 = 0x09E1D16A) must be exactly 0 with the new word.

THE MACHINERY is the proven T-396 builder (scripts/images/t396_build_both.py,
SHA-256 pinned below and re-verified in-run): its F117 round-trip, container
parser, protected-region assertion, diff-run map, both additive-sum
implementations, correction-word recompute, FFSD_BRN parser (string + the code's
own nibble indices), CurrVer instruction decoder and the gate emulator are reused
unchanged.

THE PROTECTED-REGION RULE: every region the updater writes to the first stage
(UPD) or to the NAND reserved-block header, and every region whose destination is
UNKNOWN (the 0x500 trailer), is byte-identical to stock.  The one sanctioned P0
exception (owner, 2026-12-07) is the 4-byte correction word at 0x1FC, which must
equal the recomputed additive checksum.  The builder refuses to emit an image
that differs from stock anywhere else in a protected region, and refuses any
changed byte outside the declared classes.

THE VERIFIER CHECKS (in-run; fail closed):
  * container 32-bit additive sum (two implementations) == 0;
  * the APP backdoor verifier's executed byte-sum loop over [0x40020000,
    0x40040000) (r7 = 0xDEFAF5) — recomputed over the built image, identical to
    stock, because every changed byte lies outside the loop range;
  * the 0x674 B bootstrap copy source [0x40E37C00, 0x40E38274) — byte-identical
    to stock (the cave starts exactly at its end, 0x40E38274);
  * the entry padding [0x400001F0, 0x40000200) — unchanged (zero);
  * the first-stage load sum (the :DEF_FW2 arm's 16-bit byte sum over the loaded
    image, 0x4000FAE0..FAFC, vs the device op-4 expected value — device-side,
    updater-maintained, not a container field) — recorded for stock and built;
  * the executed verifier 0x40000338 emulated over the built APP with the
    captured NAND-header state (tests/t377_verifier_emulation.py, pinned):
    identical on every image-driven leg vs stock, with the in-range flipped-byte
    control (VA 0x40030000) diverging and biting (the T-402 evidence pattern).

THE STOP POINT: build/image outputs go only to the git-ignored build/images/ tree
under names that cannot be deployed by accident; the manifest (hashes/provenance
only) goes to research/images/.  The owner's exact signing command is printed and
recorded; this builder never signs, splices or verifies a signature.

Usage:
    python3 scripts/images/t461_build_c1_mod.py             # build + prove
    python3 scripts/images/t461_build_c1_mod.py --self-test # mutant gates only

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

# Pinned machinery / sources.
T396_PATH = "scripts/images/t396_build_both.py"
T396_SHA256 = "06475b5d35a9f393051b1cfa48a1c016702f5e652b3ad106488f2c8fc0555a8e"
F117_SCRIPT = "scripts/images/t339_roundtrip.py"
F117_SHA256 = "b63c85329f7f9b9839ab280bfbe29d460e1477626fbe76d9b3ecd05c28d64826"
EMU_PATH = "scripts/patches/t455_c1_emulation.py"
EMU_SHA256 = "f18d4e22dc2d92161d9ce8cfccd452e7652f127d51742f1034b531afbfe7f158"
T377_PATH = "tests/t377_verifier_emulation.py"
T377_SHA256 = "6254cfb4f95e3bb70b1a325b96a4bfa856e67bc8d50130d998f158c780f97836"
XHALF_PATH = "scripts/analysis/xhalf.py"
XHALF_SHA256 = "aace83714471dea11c6872cfe0b6923eeb512ef1557758f53ba9eaa3f957d885"

# Container layout (same pins as T-396/T-402).
EXTENT = 0x09E1D16A
HDR1_OFF = 0x000A2C00
HDR3_OFF = 0x09E1C120
APP_OFF = 0x08FE3D20
APP_SIZE = 0x00E38400
DRAM_OFF = 0x09E1CA70
TRAILER_OFF = EXTENT
STORED_CHECKSUM = 0x03B263C0
FFSD_STOCK_CHAR = ord("6")
FFSD_TARGET_CHAR = ord("7")

FFSD_BLOCK_CONTAINER = APP_OFF + 0x984             # 0x08FE46A4
FFSD_STRING_CONTAINER = FFSD_BLOCK_CONTAINER + 0x11  # 0x08FE46B5
FFSD_STRING_LEN = 12
FFSD_REV_CONTAINER = FFSD_BLOCK_CONTAINER + 0x1C   # 0x08FE46C0

CURRVER_STRUCT_VA = 0x40486094
CURRVER_STRUCT_APP_OFF = 0x486094
CURRVER_STRUCT_CONTAINER = APP_OFF + CURRVER_STRUCT_APP_OFF   # 0x09469DB4
CURRVER_STRUCT_STOCK_WORD = 0xE3A02006
CURRVER_STRUCT_TARGET_WORD = 0xE3A02000
CURRVER_MAJOR_VA = 0x40486090
CURRVER_MAJOR_WORD = 0xE3A03002
CURRVER_MINOR_VA = 0x40486098
CURRVER_MINOR_WORD = 0xE3A06000
CURRVER_CMP_VA = 0x40486228
CURRVER_CMP_APP_OFF = 0x486228
CURRVER_CMP_CONTAINER = APP_OFF + CURRVER_CMP_APP_OFF         # 0x09469F48
CURRVER_CMP_STOCK_WORD = 0xE3530006
CURRVER_CMP_TARGET_WORD = 0xE3530000
CURRVER_RUNNING_REV = 0

# --- the C1 patch blob (validated T-455 design / T-457 manifest).
SITE_VA = 0x4020F76C
CAVE_VA = 0x40E38274
SITE_APP_OFF = SITE_VA - 0x40000000                # 0x0020F76C
CAVE_APP_OFF = CAVE_VA - 0x40000000                # 0x00E38274
SITE_CONTAINER = APP_OFF + SITE_APP_OFF            # 0x091F348C
CAVE_CONTAINER = APP_OFF + CAVE_APP_OFF            # 0x09E1BF94
CAVE_LEN = 212                                     # 53 words
CAVE_WORDS = 53
BLOB_LEN = 216
BLOB_SHA256 = "981bc750e8b2174b751ad79602655c8ef50ab884bf5d98d7a4c2af9a35da1591"
SITE_WORD_PIN = 0xEA30A2C0
STOCK_SITE_WORD = 0xEAFFE716
STOCK_SITE_TARGET = 0x402093CC
PB_DRAW_VA = 0x405621D4
PAD_START_APP_OFF = 0x00E38274
PAD_END_APP_OFF = 0x00E38400                       # end of the APP slice
PAD_LEN = PAD_END_APP_OFF - PAD_START_APP_OFF      # 396 B (cave fits here)
STOCK_CAVE_OLD = b"\x00" * CAVE_LEN
SITE_OLD = struct.pack("<I", STOCK_SITE_WORD)

# --- the verifier's exact image-driven regions (APP file offsets, end-exclusive).
# The T-396 APP_VERIFIER_SUMMED list carries a CONSERVATIVE widening of the blob
# to the whole 0x800 tail ("bootstrap copy window" [0xE37C00,0xE38400)); the
# actual copy loop is 0x674 bytes ([0xE37C00,0xE38274), derived below from the
# image's own pool words) and the C1 cave starts exactly at 0xE38274 (the
# designed 396 B pad; T-455/T-456/T-459/T-460).  We check the exact ranges.
VERIFIER_SUMMED_EXACT = [
    ("bootstrap blob copy/sum source [0x40E37C00,0x40E38274)",
     0x0E37C00, 0x0E38274, "T-336 §3.4; T-267; T-340 §5.0; T-388 §7"),
    ("entry padding [0x400001F0,0x40000200)",
     0x1F0, 0x200, "T-336 §2; T-340 §5.0"),
    ("executed byte-sum loop [0x40020000,0x40040000)",
     0x20000, 0x40000, "T-377 §1.2; T-396 §2; T-402 §2"),
]
LOOP_START_APP_OFF = 0x20000
LOOP_END_APP_OFF = 0x40000
LOOP_SUM_STOCK = 0xDEFAF5
LOOP_FLIP_APP_OFF = 0x30000                 # VA 0x40030000, inside the loop range
BLOB_FLIP_APP_OFF = 0x0E37C10               # inside the 0x674 blob (outside loop)
BLOB_SUM_STOCK = 0x2B64F
BOOTSTRAP_BLOB_LEN = 0x674

# Container correction word (the sanctioned P0 exception).
CORRECTION_OFF = 0x1FC
CORRECTION_END = 0x200

# Outputs.  Image bytes: git-ignored build/images/ only; manifest: hashes only.
OUT_IMAGE = "build/images/t461-c1-lever-fix-candidate.dat"
OUT_SIGNED_DATA = "build/images/t461-signed-data.bin"
OUT_V = "build/images/t461-V.bin"          # NOT written here: the owner's -out target
OUT_MANIFEST = "research/images/t461-build-manifest.json"

OWNER_SIGN_COMMAND = (
    f"openssl dgst -sha256 -sign owner_priv.pem -out {OUT_V} {OUT_SIGNED_DATA}"
)
OWNER_SIGN_NOTE = (
    "Run offline on the owner's machine with his private key; assert V is 256 B "
    "(e.g. `python3 -c \"import os,sys; sys.exit(0 if os.path.getsize('" + OUT_V
    + "') == 256 else 1)\"`). The splice of V into the trailer [T, T+0x100) "
    "(T = 0x09E1D16A), the signed-image hash, the flash-readiness review and the "
    "Tier-3 go all await this signature and are OUT of T-461."
)

# Failure X125 harness checklist carried verbatim into the report/manifest
# (the four blind spots + the primary CodeSentry contradiction, dispositioned).
X125_CHECKLIST = [
    {
        "item": "primary defect — C1 site 0x4020F76C inside CodeSentry Region 0 "
                "[0x40001820, 0x40D5EFD0)",
        "x125_evidence": "F119/T-371 live-confirmed w=0x7FFF; a CPU0 RAM write to the "
                         "site would trip CodeSentry and wedge the camera",
        "disposition": "N/A on the image route — no CPU0 RAM write to guarded RAM; "
                       "per F119/T-364 the bootloader copies the flashed APP image "
                       "BEFORE CodeSentry is programmed, and the APP boots with cold "
                       "caches; the C1 bytes are part of the loaded image",
    },
    {
        "item": "prearm descriptor class (t457_session_driver.py:243 desc_of(pa) "
                "instead of desc_of(slot_va))",
        "x125_evidence": "the RAM-test driver's pre-arm descriptor bug; read payload "
                         "refused 0xE0 on its first round",
        "disposition": "N/A — the image route has no driver, no pre-arm descriptor "
                       "table, no live payload rounds; this builder instead pins the "
                       "exact stock container bytes at the site/cave/version offsets "
                       "and refuses on any mismatch",
    },
    {
        "item": "live-slot RO question (live_slot_invariant always False; "
                "l1_word_for required Linux-RO descriptor 0x1D406 while APP sections "
                "0x40E/0x402 are RW 0x15406)",
        "x125_evidence": "t457_session_driver.py:260-261 -> D443.live_slot_invariant "
                         "-> l1_word_for: guaranteed PATCH_LIVE_SLOT_FAIL on both legs",
        "disposition": "N/A — no L1 descriptor/live-slot logic and no runtime remap "
                       "in the image route; the APP bytes are written in the "
                       "container image and relocated by the bootloader",
    },
    {
        "item": "missing ARMv7 I-cache invalidation (t457_patch.s:149-155: no "
                "ICIMVAU c7,c5,1 / ICIALLU c7,c5,0; only DCCIMVAC + DSB/ISB)",
        "x125_evidence": "the Cortex-A7 Harvard L1 I-cache stale on patched RAM code",
        "disposition": "N/A — the flashed image is copied by the bootloader before "
                       "the APP executes and boots with cold caches (F119/T-364); no "
                       "live code is modified, so no runtime I-cache maintenance is "
                       "needed",
    },
    {
        "item": "unpinned wrapper imports (t457_live_wrapper.py:36-41: "
                "t443_session_driver.py, t437_session_driver.py, "
                "t455_c1_emulation.py unpinned)",
        "x125_evidence": "the RAM-test wrapper imported modules without hash pins",
        "disposition": "CLOSED by construction in this builder — every imported "
                       "module is SHA-256 pinned and re-verified at load: the T-396 "
                       f"machinery ({T396_SHA256[:12]}…), the T-455 emulation "
                       f"({EMU_SHA256[:12]}…), the T-339 round-trip "
                       f"({F117_SHA256[:12]}…), the t377 verifier harness "
                       f"({T377_SHA256[:12]}…), xhalf ({XHALF_SHA256[:12]}…); any "
                       "drift exits 2 before building",
    },
]

# ---------------------------------------------------------------------------- machinery


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_LOADED: dict[str, object] = {}


def _load_pinned(path: str, pin: str, name: str):
    """Load a pinned Python module; STOP on absence or hash drift."""
    if not os.path.isfile(path):
        raise SystemExit(f"STOP: required module absent: {path}")
    got = _sha256_file(path)
    if got != pin:
        raise SystemExit(f"STOP: module {path} sha256 {got} != pinned {pin}")
    if name in _LOADED:
        return _LOADED[name]
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    _LOADED[name] = module
    return module


def _branch_target(word: int, pc: int) -> int:
    """Own A32 B/BL immediate target decode (signed 24-bit << 2 + pc + 8)."""
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (pc + 8 + (imm << 2)) & 0xFFFFFFFF


# Load the pinned T-396 machinery first (its helpers are used throughout).
M = _load_pinned(T396_PATH, T396_SHA256, "t396_machinery")
StopInput = M.StopInput
CheckFail = M.CheckFail
_check = M._check
u16 = M.u16
u32 = M.u32
sha256_file = M.sha256_file
sha256_bytes = M.sha256_bytes
hexrange = M.hexrange


# ---------------------------------------------------------------------------- inputs


def verify_stock() -> None:
    M.verify_stock(STOCK, SHA256, SIZE)


def verify_pinned_sources() -> dict:
    """Pin every imported source (the X125 unpinned-imports disposition)."""
    notes = {}
    for path, pin, label in (
        (T396_PATH, T396_SHA256, "t396_machinery"),
        (F117_SCRIPT, F117_SHA256, "t339_roundtrip"),
        (EMU_PATH, EMU_SHA256, "t455_c1_emulation"),
        (T377_PATH, T377_SHA256, "t377_verifier_harness"),
        (XHALF_PATH, XHALF_SHA256, "xhalf"),
    ):
        got = _sha256_file(path)
        _check(got == pin, f"{label} sha256 {got} != pinned {pin}")
        notes[label] = {"path": path, "sha256": got, "pinned": pin, "status": "matches pin"}
    print(f"PASS pins: {len(notes)}/{len(notes)} imported sources match their SHA-256 pins")
    return notes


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


def derive_blob() -> tuple[bytes, int, dict]:
    """Re-derive the 216 B C1 patch blob from the signed-off T-455 emulation
    (single byte source, never retyped); fail closed on any drift."""
    emu = _load_pinned(EMU_PATH, EMU_SHA256, "t455_c1_emulation")
    words_a = emu.assemble_patch_fixups()
    words_b = emu.assemble_patch_fixups()
    _check(words_a == words_b, "T-455 emulation assembly non-deterministic")
    words = words_a
    _check(len(words) == CAVE_WORDS, f"cave is {len(words)} words, expected {CAVE_WORDS}")
    cave = struct.pack(f"<{len(words)}I", *words)
    _check(len(cave) == CAVE_LEN, f"cave {len(cave)} B != {CAVE_LEN}")
    site_word = 0xEA000000 | (((CAVE_VA - (SITE_VA + 8)) >> 2) & 0xFFFFFF)
    _check(site_word == SITE_WORD_PIN,
           f"site word {site_word:#010x} != pinned {SITE_WORD_PIN:#010x}")
    _check(_branch_target(site_word, SITE_VA) == CAVE_VA,
           "site word does not branch to CAVE_VA")
    blob = struct.pack("<I", site_word) + cave
    info = verify_blob(blob)
    info["words"] = len(words)
    info["assembly_sha256"] = EMU_SHA256
    return blob, site_word, info


def verify_blob(blob: bytes) -> dict:
    """Pin the blob length/SHA-256/site word/cave size and the two branch words."""
    _check(len(blob) == BLOB_LEN, f"patch blob {len(blob)} B != {BLOB_LEN}")
    got = sha256_bytes(blob)
    _check(got == BLOB_SHA256, f"patch blob sha256 {got} != pinned {BLOB_SHA256}")
    site_word = u32(blob, 0)
    _check(site_word == SITE_WORD_PIN,
           f"blob site word {site_word:#010x} != pinned {SITE_WORD_PIN:#010x}")
    _check(_branch_target(site_word, SITE_VA) == CAVE_VA,
           "blob site word target != CAVE_VA")
    cave = blob[4:]
    _check(len(cave) == CAVE_LEN, f"blob cave {len(cave)} B != {CAVE_LEN}")
    bl_word = u32(cave, 47 * 4)
    _check((bl_word >> 24) == 0xEB and _branch_target(bl_word, CAVE_VA + 47 * 4) == PB_DRAW_VA,
           "cave word 47 is not BL -> PB_DrawFilmSimuFilter")
    b_word = u32(cave, 52 * 4)
    _check((b_word >> 24) == 0xEA and _branch_target(b_word, CAVE_VA + 52 * 4) == STOCK_SITE_TARGET,
           "cave word 52 is not B -> stock 0x402093CC")
    return {"len": len(blob), "sha256": got, "site_word": f"0x{site_word:08x}",
            "cave_len": CAVE_LEN, "cave_words": CAVE_WORDS,
            "site_target": f"0x{_branch_target(site_word, SITE_VA):08x}",
            "cave_bl_47_target": f"0x{_branch_target(bl_word, CAVE_VA + 47 * 4):08x}",
            "cave_b_52_target": f"0x{_branch_target(b_word, CAVE_VA + 52 * 4):08x}"}


# ---------------------------------------------------------------------------- checks


def verify_stock_sites(stock: bytes, blob: bytes | None = None) -> None:
    """Every edit site holds its pinned stock bytes before anything is edited."""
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
    # C1 sites.
    _check(u32(stock, SITE_CONTAINER) == STOCK_SITE_WORD,
           f"stock C1 site word {u32(stock, SITE_CONTAINER):#010x} != {STOCK_SITE_WORD:#010x}")
    _check(_branch_target(STOCK_SITE_WORD, SITE_VA) == STOCK_SITE_TARGET,
           "stock site word does not target 0x402093CC")
    _check(bytes(stock[CAVE_CONTAINER:CAVE_CONTAINER + CAVE_LEN]) == STOCK_CAVE_OLD,
           "stock C1 cave region [0x40E38274,0x40E38348) is not all zero")
    _check(bytes(stock[APP_OFF + PAD_START_APP_OFF:APP_OFF + PAD_END_APP_OFF]) == b"\x00" * PAD_LEN,
           "stock 396 B pad [0x40E38274,0x40E38400) is not all zero")
    if blob is not None:
        _check(len(blob) == BLOB_LEN, "blob length mismatch in stock-site check")


def check_c1_verifier_boundary(stock: bytes, sites: list) -> dict:
    """The exact verifier-region guard: every declared APP-file site must lie
    outside the verifier's summed/copied/loop regions, and the C1 cave must sit
    in the stock-zero 396 B pad after the 0x674 B bootstrap blob.  The copy
    bounds are derived from the image's own pool words (T-336 §3.4; T-267)."""
    app = bytes(stock[APP_OFF:APP_OFF + APP_SIZE])
    # Derive the bootstrap copy geometry from the copy loop's pool words.
    p_dest_base = u32(app, 0x400007AC - 0x40000000)
    p_dest_end = u32(app, 0x400007A4 - 0x40000000)
    p_src = u32(app, 0x400007D0 - 0x40000000)
    _check(p_dest_base == 0x3F000000, f"copy dest base {p_dest_base:#x} != 0x3F000000")
    _check(p_src == 0x40E37C00, f"copy source {p_src:#x} != 0x40E37C00")
    _check(p_dest_end - p_dest_base == BOOTSTRAP_BLOB_LEN,
           f"copy length {p_dest_end - p_dest_base:#x} != 0x674")
    src_start = p_src - 0x40000000
    src_end = src_start + BOOTSTRAP_BLOB_LEN
    _check(src_end == PAD_START_APP_OFF,
           f"copy source end {src_end:#x} != cave start {PAD_START_APP_OFF:#x}")
    regions = list(VERIFIER_SUMMED_EXACT)
    # Refuse any site intersecting any exact region.
    for rname, rs, re_, citation in regions:
        for s, e, label in sites:
            if s < re_ and rs < e:
                raise CheckFail(
                    f"STOP: C1/version site '{label}' [{s:#x},{e:#x}) intersects the "
                    f"in-image verifier region {rname} [{rs:#x},{re_:#x}) ({citation}); "
                    f"refusing to build")
    # Cave containment in the sanctioned 396 B pad (derived boundary).
    cave_site = [s for s in sites if s[2].startswith("C1 cave")]
    _check(len(cave_site) == 1, "C1 cave site not declared")
    cs, ce, _ = cave_site[0]
    _check(0 <= cs < ce <= src_end + PAD_LEN,
           "C1 cave outside the APP pad")
    _check(cs >= src_end and ce <= PAD_END_APP_OFF and ce - cs <= PAD_LEN,
           f"C1 cave [{cs:#x},{ce:#x}) is not inside the 396 B pad "
           f"[{PAD_START_APP_OFF:#x},{PAD_END_APP_OFF:#x})")
    _check(ce <= src_end + PAD_LEN, "C1 cave exceeds the slice end")
    return {
        "status": "PASS: every declared site lies outside the exact verifier regions; "
                  "the cave sits in the 396 B zero pad after the 0x674 B copy source",
        "sites_checked": [{"label": lbl, "app_range": hexrange(s, e)} for s, e, lbl in sites],
        "regions": [{"name": n, "app_range": hexrange(s, e), "citation": c}
                    for n, s, e, c in regions],
        "bootstrap_copy_derivation": {
            "pool_dest_base_0x400007AC": f"0x{p_dest_base:08x}",
            "pool_dest_end_0x400007A4": f"0x{p_dest_end:08x}",
            "pool_source_0x400007D0": f"0x{p_src:08x}",
            "copy_len": f"0x{BOOTSTRAP_BLOB_LEN:x}",
            "copy_source_app_range": hexrange(src_start, src_end),
            "cave_app_range": hexrange(cs, ce),
            "pad_after_blob": f"[0x{src_end:08x},0x{PAD_END_APP_OFF:08x}) = {PAD_LEN} B "
                              f"(stock-zero; cave 212 B, 184 B pad remains)",
            "t396_conservative_window_note": (
                "T-396 APP_VERIFIER_SUMMED's second entry widens the copy to the whole "
                "0x800 tail [0xE37C00,0xE38400) while naming it 'the 0x674-byte copy "
                "source'; the image's own copy pool words give 0x674 B ending at "
                "0x40E38274, exactly the cave start (the T-455/T-456 designed pad)."
            ),
        },
    }


# ---------------------------------------------------------------------------- build


def declared_classes(corr_old: int, corr_new: int, blob: bytes) -> list:
    """The six declared change classes; the diff map must be EXACTLY this set."""
    return [
        M.ChangeClass("container correction word (P0 sanctioned exception; 0x1FC field)",
                      CORRECTION_OFF, CORRECTION_END,
                      struct.pack("<I", corr_old), struct.pack("<I", corr_new)),
        M.ChangeClass("V1 container FFSD_BRN candidate-version revision digit "
                      "(APP part P7; VA 0x400009A0)",
                      FFSD_REV_CONTAINER, FFSD_REV_CONTAINER + 1,
                      bytes([FFSD_STOCK_CHAR]), bytes([FFSD_TARGET_CHAR])),
        M.ChangeClass("V2 APP running CurrVer build constant, struct/rev immediate "
                      "(VA 0x40486094)",
                      CURRVER_STRUCT_CONTAINER, CURRVER_STRUCT_CONTAINER + 4,
                      struct.pack("<I", CURRVER_STRUCT_STOCK_WORD),
                      struct.pack("<I", CURRVER_STRUCT_TARGET_WORD)),
        M.ChangeClass("V3 APP running CurrVer build constant, compare immediate "
                      "(VA 0x40486228)",
                      CURRVER_CMP_CONTAINER, CURRVER_CMP_CONTAINER + 4,
                      struct.pack("<I", CURRVER_CMP_STOCK_WORD),
                      struct.pack("<I", CURRVER_CMP_TARGET_WORD)),
        M.ChangeClass("C1 site word (site VA 0x4020F76C -> cave 0x40E38274; "
                      "216 B patch blob [0,4))",
                      SITE_CONTAINER, SITE_CONTAINER + 4, SITE_OLD, blob[:4]),
        M.ChangeClass("C1 cave (53 words / 212 B at VA 0x40E38274; 216 B patch blob "
                      "[4,216))",
                      CAVE_CONTAINER, CAVE_CONTAINER + CAVE_LEN,
                      STOCK_CAVE_OLD, blob[4:]),
    ]


def build_image(stock: bytes, blob: bytes) -> tuple[bytearray, dict]:
    """Build the C1 mod image: V1 -> '7', V2/V3 -> 0, the C1 blob, 0x1FC recomputed."""
    verify_stock_sites(stock, blob)

    sites = [
        (FFSD_REV_CONTAINER - APP_OFF, FFSD_REV_CONTAINER - APP_OFF + 1,
         "V1 FFSD_BRN candidate revision digit"),
        (CURRVER_STRUCT_APP_OFF, CURRVER_STRUCT_APP_OFF + 1,
         "V2 running CurrVer struct immediate"),
        (CURRVER_CMP_APP_OFF, CURRVER_CMP_APP_OFF + 1,
         "V3 running CurrVer compare immediate"),
        (SITE_APP_OFF, SITE_APP_OFF + 4, "C1 site word (VA 0x4020F76C)"),
        (CAVE_APP_OFF, CAVE_APP_OFF + CAVE_LEN, "C1 cave (VA 0x40E38274, 212 B)"),
    ]
    boundary = check_c1_verifier_boundary(stock, sites)

    cand = bytearray(stock)
    # V1: the candidate's FFSD_BRN revision digit (2.00.06 -> 2.00.07).
    cand[FFSD_REV_CONTAINER] = FFSD_TARGET_CHAR
    # V2: the running APP's stored/logged CurrVer.rev (6 -> 0; CurrVer = 2.00.00).
    struct.pack_into("<I", cand, CURRVER_STRUCT_CONTAINER, CURRVER_STRUCT_TARGET_WORD)
    # V3: the compared CurrVer.rev in the decision tree (6 -> 0).
    struct.pack_into("<I", cand, CURRVER_CMP_CONTAINER, CURRVER_CMP_TARGET_WORD)
    # The C1 patch: site word + cave, from the re-derived 216 B blob.
    cand[SITE_CONTAINER:SITE_CONTAINER + 4] = blob[:4]
    cand[CAVE_CONTAINER:CAVE_CONTAINER + CAVE_LEN] = blob[4:]
    # The recomputed correction word.
    old_corr, new_corr, total = M.recompute_correction(cand)
    _check(total == 0, f"recomputed additive sum over [0,{EXTENT:#x}) = {total:#x} != 0")
    total_b = M.additive_total_b(cand)
    _check(total_b == 0, f"additive sum (impl B) = {total_b:#x} != 0")

    info = {
        "version_sites": {
            "V1_candidate_ffsd_brn_version": {
                "role": "the candidate container's FFSD_BRN revision digit the install "
                        "gate parses (= the APP's embedded FFSD_BRN; APP part P7, not "
                        "the P0 header)",
                "container_range": hexrange(FFSD_REV_CONTAINER, FFSD_REV_CONTAINER + 1),
                "app_file_offset": "0x000009a0",
                "va": "0x400009a0",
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
                "app_file_offset": "0x00486094",
                "va": "0x40486094",
                "old_word": "0xE3A02006 (mov r2,#6)",
                "new_word": "0xE3A02000 (mov r2,#0)",
                "effect": "running CurrVer.rev 6 -> 0 (2.00.00)",
                "citation": "T-392 §3.1; T-393 §1 (words at 0x40486090/94/98); T-395 §2",
            },
            "V3_running_currver_compare_rev": {
                "role": "the compared CurrVer.rev datum in SetupMenuVersionUpCheck's "
                        "branch tree",
                "container_range": hexrange(CURRVER_CMP_CONTAINER, CURRVER_CMP_CONTAINER + 4),
                "changed_byte": hexrange(CURRVER_CMP_CONTAINER, CURRVER_CMP_CONTAINER + 1),
                "app_file_offset": "0x00486228",
                "va": "0x40486228",
                "old_word": "0xE3530006 (cmp r3,#6)",
                "new_word": "0xE3530000 (cmp r3,#0)",
                "effect": "the compared CurrVer.rev 6 -> 0",
                "citation": "T-392 §3.3; T-393 §2; T-395 §2",
            },
        },
        "c1_patch": {
            "source": "scripts/patches/t455_c1_emulation.py (T-455 design @ d9b91c0; "
                      "T-456 validation @ 5427a01/bc5ff82; T-457 manifest)",
            "source_sha256": EMU_SHA256,
            "blob_sha256": sha256_bytes(blob),
            "blob_len": len(blob),
            "site": {
                "va": f"0x{SITE_VA:08x}",
                "container_range": hexrange(SITE_CONTAINER, SITE_CONTAINER + 4),
                "app_file_offset": f"0x{SITE_APP_OFF:08x}",
                "old_word": f"0x{STOCK_SITE_WORD:08x} (b 0x{STOCK_SITE_TARGET:08x})",
                "new_word": f"0x{u32(blob, 0):08x} (b 0x{CAVE_VA:08x})",
            },
            "cave": {
                "va": f"0x{CAVE_VA:08x}",
                "container_range": hexrange(CAVE_CONTAINER, CAVE_CONTAINER + CAVE_LEN),
                "app_file_offset": f"0x{CAVE_APP_OFF:08x}",
                "words": CAVE_WORDS,
                "len": CAVE_LEN,
                "stock_state": "all zero (396 B pad in stock; 212 B cave, 184 B pad remains)",
            },
            "mapping": "VA = 0x40000000 + APP file offset; container = APP_OFF + APP file offset",
        },
        "correction_word": {
            "range": hexrange(CORRECTION_OFF, CORRECTION_END),
            "old_value": f"0x{old_corr:08x}",
            "new_value": f"0x{new_corr:08x}",
            "sum_after_recompute_impl_a": f"0x{total:08x}",
            "sum_after_recompute_impl_b": f"0x{total_b:08x}",
        },
        "verifier_region_guard": boundary,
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
    # THE CRITICAL ASSERTION of the two-file scheme: the running APP reports 2.00.00.
    _check((currver["major"], currver["minor"], currver["rev"]) == (2, 0, 0),
           f"CurrVer decode {(currver['major'], currver['minor'], currver['rev'])} != (2,0,0)")
    _check(u32(data, CURRVER_STRUCT_CONTAINER) == CURRVER_STRUCT_TARGET_WORD,
           f"CurrVer struct word {u32(data, CURRVER_STRUCT_CONTAINER):#010x} "
           f"!= {CURRVER_STRUCT_TARGET_WORD:#010x}")
    _check(u32(data, CURRVER_CMP_CONTAINER) == CURRVER_CMP_TARGET_WORD,
           f"CurrVer compare word {u32(data, CURRVER_CMP_CONTAINER):#010x} "
           f"!= {CURRVER_CMP_TARGET_WORD:#010x}")
    return {"ffsd_brn": ffsd, "running_app_currver": currver}


def read_back_c1_blob(data: bytes | bytearray, blob: bytes) -> dict:
    """Re-read the built container's site/cave bytes and prove they are exactly the
    re-derived blob; the rest of the 396 B pad stays zero."""
    site = bytes(data[SITE_CONTAINER:SITE_CONTAINER + 4])
    cave = bytes(data[CAVE_CONTAINER:CAVE_CONTAINER + CAVE_LEN])
    _check(site + cave == blob, "built C1 site+cave bytes != re-derived 216 B blob")
    _check(u32(data, SITE_CONTAINER) == SITE_WORD_PIN,
           "built site word != pinned 0xEA30A2C0")
    _check(_branch_target(u32(data, SITE_CONTAINER), SITE_VA) == CAVE_VA,
           "built site word does not target 0x40E38274")
    pad_tail = bytes(data[CAVE_CONTAINER + CAVE_LEN:APP_OFF + PAD_END_APP_OFF])
    _check(len(pad_tail) == PAD_LEN - CAVE_LEN and all(b == 0 for b in pad_tail),
           "the remaining 184 B pad after the cave is not zero")
    return {"site_word": f"0x{u32(data, SITE_CONTAINER):08x}",
            "site_target": f"0x{_branch_target(u32(data, SITE_CONTAINER), SITE_VA):08x}",
            "cave_len": len(cave),
            "cave_sha256": sha256_bytes(cave),
            "blob_sha256": sha256_bytes(site + cave),
            "site_cave_equals_blob": True,
            "pad_tail_zero_bytes": len(pad_tail)}


def gate_matrix(stock: bytes, cand: bytearray) -> list[dict]:
    """The four required rows, each evaluated from the actual instruction words and the
    actual FFSD_BRN bytes (never from the report's prose)."""
    stock_cv = M.decode_currver(stock)["version"]
    mod_cv = M.decode_currver(cand)["version"]
    _check(stock_cv == "2.00.06", f"stock installed CurrVer {stock_cv} != 2.00.06")
    _check(mod_cv == "2.00.00", f"mod installed CurrVer {mod_cv} != 2.00.00")
    stock_v = M.parse_ffsd_version(stock)["version"]
    mod_v = M.parse_ffsd_version(cand)["version"]
    _check(stock_v == "2.00.06", f"stock candidate FFSD version {stock_v} != 2.00.06")
    _check(mod_v == "2.00.07", f"mod candidate FFSD version {mod_v} != 2.00.07")

    rows = [
        ("stock running (CurrVer 2.00.06)", stock, "stock candidate 2.00.06", stock,
         "OlderVer", "equal -> refuse (the live-observed case)"),
        ("stock running (CurrVer 2.00.06)", stock, "mod candidate 2.00.07", cand,
         "OK", "2.00.07 > 2.00.06 -> install the mod"),
        ("mod running (CurrVer 2.00.00)", cand, "stock candidate 2.00.06", stock,
         "OK", "2.00.06 > 2.00.00 -> install the genuine stock (the true rollback)"),
        ("mod running (CurrVer 2.00.00)", cand, "mod candidate 2.00.07", cand,
         "OK", "2.00.07 > 2.00.00 -> reinstall the mod (reflash)"),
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
    # The mod's own gate must refuse a hypothetical equal 2.00.00 candidate.
    _check(M.emulate_gate(cand, (2, 0, 0)) == "OlderVer",
           "the mod's gate must refuse a hypothetical equal 2.00.00 candidate")
    return out


# ---------------------------------------------------------------------------- verifier


def _byte_sum16(b: bytes | bytearray) -> int:
    return sum(b) & 0xFFFF


def _sum8_range(app: bytes | bytearray, s: int, e: int) -> int:
    return sum(app[s:e]) & 0xFFFFFFFF


def recompute_backdoor_sums(stock: bytes, cand: bytearray) -> dict:
    """Recompute over the built image the sums the APP backdoor verifier / first
    stage consume (no stored image field changes; values recorded)."""
    stock_app = bytes(stock[APP_OFF:APP_OFF + APP_SIZE])
    cand_app = bytes(cand[APP_OFF:APP_OFF + APP_SIZE])
    stock_loop = _sum8_range(stock_app, LOOP_START_APP_OFF, LOOP_END_APP_OFF)
    cand_loop = _sum8_range(cand_app, LOOP_START_APP_OFF, LOOP_END_APP_OFF)
    _check(stock_loop == LOOP_SUM_STOCK,
           f"stock verifier loop sum {stock_loop:#x} != recorded {LOOP_SUM_STOCK:#x}")
    _check(cand_loop == stock_loop,
           f"built verifier loop sum {cand_loop:#x} != stock {stock_loop:#x}")
    stock_blob = _sum8_range(stock_app, 0x0E37C00, 0x0E38274)
    cand_blob = _sum8_range(cand_app, 0x0E37C00, 0x0E38274)
    _check(stock_blob == BLOB_SUM_STOCK,
           f"stock 0x674 blob sum {stock_blob:#x} != recorded {BLOB_SUM_STOCK:#x}")
    _check(cand_blob == stock_blob,
           f"built 0x674 blob sum {cand_blob:#x} != stock {stock_blob:#x}")
    _check(bytes(stock_app[0x1F0:0x200]) == b"\x00" * 0x10
           and bytes(cand_app[0x1F0:0x200]) == b"\x00" * 0x10,
           "entry padding [0x1F0,0x200) is not stock-zero in both images")
    stock_sum16 = _byte_sum16(stock_app)
    cand_sum16 = _byte_sum16(cand_app)
    return {
        "container_additive_sum_32": "0x00000000 (impl A and impl B; recomputed above)",
        "verifier_executed_loop_sum8_0x40020000_0x40040000": {
            "stock": f"0x{stock_loop:08x}", "candidate": f"0x{cand_loop:08x}",
            "identical": True,
            "note": "the APP verifier 0x40000338's direct byte-sum loop over APP file "
                    "[0x20000,0x40000); every changed byte is outside it",
        },
        "bootstrap_blob_0x674_sum8": {
            "range_app": hexrange(0x0E37C00, 0x0E38274),
            "stock": f"0x{stock_blob:08x}", "candidate": f"0x{cand_blob:08x}",
            "identical": True,
            "note": "copy/sum source of the 0x674 B bootstrap blob; the cave starts at "
                    "0xE38274 (outside)",
        },
        "entry_padding_0x1F0_0x200": "all zero in stock and candidate",
        "first_stage_load_sum16_whole_app": {
            "semantics": ":DEF_FW2 arm 0x4000FAE0..FAFC sum16([loaded image], size) "
                         "vs the device op-4 sub-code 0xE/0xF expected value (T-308 §Q2; "
                         "checkpoint 3 §3.5); device-side, updater-maintained (op 3 at "
                         "flash time; T-339 §4.1), not a container field; the file/card "
                         "arm skips the sum",
            "stock": f"0x{stock_sum16:04x}", "candidate": f"0x{cand_sum16:04x}",
            "changed_by_patch_bytes": True,
            "disposition": "recomputed by the updater into the NAND reserved-block header "
                           "at flash time; the container carries no such field, so no "
                           "container byte is recomputed for it",
        },
    }


def run_executed_verifier(stock: bytes, cand: bytearray) -> dict:
    """Drive the APP verifier's own instructions (tests/t377_verifier_emulation.py,
    pinned) over the stock and built APP parts plus the negative controls."""
    _load_pinned(XHALF_PATH, XHALF_SHA256, "xhalf")
    emu = _load_pinned(T377_PATH, T377_SHA256, "t377_verifier_emulation")
    stock_app = bytearray(stock[APP_OFF:APP_OFF + APP_SIZE])
    cand_app = bytearray(cand[APP_OFF:APP_OFF + APP_SIZE])

    def one(img: bytearray, label: str) -> dict:
        verdict, log, visited = emu.run(img, label)
        return {"verdict": verdict, "log": list(log), "visited_len": len(visited),
                "visited": tuple(visited)}

    stock_r = one(bytearray(stock_app), "stock")
    mod_r = one(bytearray(cand_app), "mod")
    # controls: flip one byte each (in loop range; in the blob; in the cave; at the site)
    def control(base: bytearray, off: int, label: str) -> dict:
        m = bytearray(base)
        m[off] ^= 0xFF
        v, log, visited = emu.run(m, label)
        return {"verdict": v, "log": list(log), "visited_len": len(visited)}

    ctl_loop = control(cand_app, LOOP_FLIP_APP_OFF, "mut-loop")
    ctl_blob = control(cand_app, BLOB_FLIP_APP_OFF, "mut-blob")
    ctl_cave = control(cand_app, CAVE_APP_OFF, "mut-cave")
    ctl_site = control(cand_app, SITE_APP_OFF, "mut-site")

    _check(stock_r["verdict"] == mod_r["verdict"]
           and stock_r["log"] == mod_r["log"]
           and stock_r["visited"] == mod_r["visited"],
           "executed verifier: stock and mod differ on an image-driven leg")
    _check(mod_r["log"] == [f"rom-entry r7=0x{LOOP_SUM_STOCK:X}"],
           f"unexpected mod ROM-entry log: {mod_r['log']}")
    _check(ctl_loop["log"] != mod_r["log"] and ctl_loop["log"] == ["rom-entry r7=0xDEFBA2"],
           f"in-range negative control did not bite: {ctl_loop['log']}")
    _check(ctl_blob["log"] == mod_r["log"],
           f"blob-region flip moved the accumulator: {ctl_blob['log']}")
    _check(ctl_cave["log"] == mod_r["log"],
           f"cave flip moved the accumulator: {ctl_cave['log']}")
    _check(ctl_site["log"] == mod_r["log"],
           f"site flip moved the accumulator: {ctl_site['log']}")
    return {
        "harness": {"path": T377_PATH, "sha256": T377_SHA256,
                    "xhalf_sha256": XHALF_SHA256,
                    "mode": "executes the APP slice's own A32 instructions at "
                            "0x40000338 with the captured NAND-header state "
                            "(0x10004054 bit1=0; +0x0C=0x40000, +0x14=0x31B, "
                            "+0x1C=0xE38400 -> AD8=0x200)"},
        "stock": {"verdict": stock_r["verdict"][:120], "log": stock_r["log"],
                  "visited_len": stock_r["visited_len"]},
        "mod": {"verdict": mod_r["verdict"][:120], "log": mod_r["log"],
                "visited_len": mod_r["visited_len"]},
        "stock_equals_mod": True,
        "negative_controls": {
            "in_loop_range_flip_VA_0x40030000": {
                "flip_app_offset": f"0x{LOOP_FLIP_APP_OFF:08x}",
                "log": ctl_loop["log"], "diverges_and_bites": True,
                "expected": "r7 0xDEFAF5 -> 0xDEFBA2"},
            "blob_range_flip_VA_0x40E37C10": {
                "flip_app_offset": f"0x{BLOB_FLIP_APP_OFF:08x}",
                "log": ctl_blob["log"], "holds": True,
                "note": "outside the executed loop range; copied only after the ROM leg"},
            "cave_flip_VA_0x40E38274": {
                "flip_app_offset": f"0x{CAVE_APP_OFF:08x}",
                "log": ctl_cave["log"], "holds": True,
                "note": "the cave lies outside every executed leg"},
            "site_flip_VA_0x4020F76C": {
                "flip_app_offset": f"0x{SITE_APP_OFF:08x}",
                "log": ctl_site["log"], "holds": True,
                "note": "the site lies outside the executed loop range"},
        },
        "rom_leg_bound": "carried as the owner-accepted residual (T-391/T-399/T-401; "
                         "T-402 flash-readiness §2): the final accept uses ROM "
                         "services reading device flash; the executed image-driven "
                         "legs are identical and the in-range control bites",
    }


# ---------------------------------------------------------------------------- trailer / signed data


def trailer_T(img: bytes | bytearray) -> int:
    """T = u32LE@header[+0x34] from the header [T+0x100,T+0x500) (the §6.2 flow)."""
    size = len(img)
    hdr_base = size - 0x400
    T = u32(img, hdr_base + 0x34)
    data_off = u32(img, hdr_base + 0x30)
    sig_off = u32(img, hdr_base + 0x50)
    sig_len = u32(img, hdr_base + 0x54)
    hash_type = u32(img, hdr_base + 0x58)
    crypto_type = u32(img, hdr_base + 0x5C)
    _check(data_off == 0, f"data_off {data_off} != 0")
    _check(sig_off == T, f"sig_off {sig_off:#x} != T {T:#x}")
    _check(sig_len == 0x100, f"sig_len {sig_len:#x} != 0x100")
    _check(hash_type == 1 and crypto_type == 1, f"hash/crypto ({hash_type},{crypto_type}) != (1,1)")
    _check(size - T == 0x500, f"size-T {size - T:#x} != 0x500")
    _check(T == EXTENT, f"T {T:#x} != EXTENT {EXTENT:#x}")
    return T


def signed_data(img: bytes | bytearray) -> tuple[bytes, int]:
    T = trailer_T(img)
    return bytes(img[0:T]) + bytes(img[T + 0x100:T + 0x500]), T


# ---------------------------------------------------------------------------- self-test


def self_test(data: bytes, blob: bytes) -> int:
    """Fail-closed mutant gates + a clean-build control + determinism + the
    executed-verifier control."""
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

    # 2. C1 site stock word mismatch
    def bad_site():
        c = bytearray(data)
        struct.pack_into("<I", c, SITE_CONTAINER, 0xEAFFE717)
        build_image(bytes(c), blob)
    expect_fail("C1 site stock word mismatch", bad_site)

    # 3. cave not all zero in stock
    def bad_cave():
        c = bytearray(data)
        c[CAVE_CONTAINER + 10] = 0x01
        build_image(bytes(c), blob)
    expect_fail("stock cave non-zero", bad_cave)

    # 4. FFSD rev digit not '6'
    def bad_ffsd():
        c = bytearray(data)
        c[FFSD_REV_CONTAINER] = ord("5")
        build_image(bytes(c), blob)
    expect_fail("FFSD version digit mismatch", bad_ffsd)

    # 5. CurrVer compare word mismatch
    def bad_currver():
        c = bytearray(data)
        struct.pack_into("<I", c, CURRVER_CMP_CONTAINER, 0xE3530007)
        build_image(bytes(c), blob)
    expect_fail("CurrVer compare word mismatch", bad_currver)

    # 6. blob pin: one mutated byte must fail verify_blob
    def bad_blob():
        b = bytearray(blob)
        b[100] ^= 0xFF
        verify_blob(bytes(b))
    expect_fail("blob SHA drift (one mutated byte)", bad_blob)

    # 7. clean build control
    mod, info = build_image(data, blob)
    corr_new = int(info["correction_word"]["new_value"], 16)
    classes = declared_classes(u32(data, CORRECTION_OFF), corr_new, blob)
    M.assert_protected(data, mod)
    diffs = M.assert_expected_diff(data, mod, classes)
    fields = read_back_version_fields(mod)
    assert_header_exception(data, mod, corr_new)
    gate_matrix(data, mod)
    read_back_c1_blob(mod, blob)
    _check(len(diffs) == 35, f"{len(diffs)} diff runs != 35")
    _check(sum(r["size"] for r in diffs) == 180, "changed bytes != 180")

    def clean_control():
        _check(len(diffs) == 35 and sum(r["size"] for r in diffs) == 180,
               "clean build diff map shape wrong")
        _check(fields["ffsd_brn"]["rev"] == 7, "FFSD rev != 7")
        _check(fields["running_app_currver"]["rev"] == 0, "CurrVer rev != 0")
    clean_control()
    print("PASS mutant gate control: clean build passes diff map (35 runs / 180 B), "
          "protected regions, C1 blob read-back, FFSD (2,0,7), CurrVer (2,0,0) and "
          "the gate matrix")

    # 8. an extra byte change outside the declared set is rejected
    def extra_change():
        c = bytearray(mod)
        c[0x100000] ^= 0x01
        M.assert_expected_diff(data, c, classes)
    expect_fail("extra changed byte", extra_change)

    # 9. protected UPD byte change
    def protected_change():
        c = bytearray(mod)
        c[0x210] ^= 0x01
        M.assert_protected(data, c)
    expect_fail("UPD byte change", protected_change)

    # 10. protected header byte outside 0x1FC
    def header_change():
        c = bytearray(mod)
        c[0x10] ^= 0x01
        M.assert_protected(data, c)
    expect_fail("header byte change (outside 0x1FC)", header_change)

    # 11. stale correction word
    def stale_correction():
        c = bytearray(mod)
        struct.pack_into("<I", c, CORRECTION_OFF, u32(c, CORRECTION_OFF) ^ 0x01)
        _check(M.additive_total(c) == 0, "sum non-zero")
    expect_fail("stale 0x1FC", stale_correction)

    # 12. data flip with stale sum
    def data_flip():
        c = bytearray(data)
        _check(u32(c, CORRECTION_OFF) == STORED_CHECKSUM, "0x1FC pin")
        c[0x100000] ^= 0x01
        _check(M.additive_total(c) == 0, f"sum {M.additive_total(c):#x} != 0")
    expect_fail("stale sum after data flip", data_flip)

    # 13. wrong candidate version V1='8'
    def wrong_candidate_version():
        c = bytearray(mod)
        c[FFSD_REV_CONTAINER] = ord("8")
        read_back_version_fields(c)
    expect_fail("wrong candidate version ('8')", wrong_candidate_version)

    # 14. retired V2/V3 = 07 scheme
    def retired_scheme():
        c = bytearray(mod)
        struct.pack_into("<I", c, CURRVER_STRUCT_CONTAINER, 0xE3A02007)
        struct.pack_into("<I", c, CURRVER_CMP_CONTAINER, 0xE3530007)
        M.recompute_correction(c)
        read_back_version_fields(c)
    expect_fail("retired scheme V2/V3 = 07 (must decode 00)", retired_scheme)

    # 15. a build without the C1 cave patch is rejected
    def missing_cave():
        c = bytearray(mod)
        c[CAVE_CONTAINER:CAVE_CONTAINER + CAVE_LEN] = STOCK_CAVE_OLD
        M.assert_expected_diff(data, c, classes)
    expect_fail("C1 cave patch missing", missing_cave)

    # 16. mutated site word in the built image fails the blob read-back
    def bad_built_site():
        c = bytearray(mod)
        struct.pack_into("<I", c, SITE_CONTAINER, 0xEAFFE716)
        read_back_c1_blob(c, blob)
    expect_fail("built site word reverted", bad_built_site)

    # 17. a site inside the 0x674 blob region is refused
    def summed_site():
        check_c1_verifier_boundary(data, [(0x0E37D00, 0x0E37D01, "mutant in the blob"),
                                          (CAVE_APP_OFF, CAVE_APP_OFF + CAVE_LEN,
                                           "C1 cave")])
    expect_fail("site inside the 0x674 blob", summed_site)

    # 18. a cave overlapping the copy source end is refused
    def cave_overlap():
        check_c1_verifier_boundary(data, [(0x0E38273, 0x0E38273 + CAVE_LEN,
                                           "C1 cave (mutant shifted)")])
    expect_fail("cave overlapping the 0x674 copy source", cave_overlap)

    # 19. a site inside the executed loop range is refused
    def loop_site():
        check_c1_verifier_boundary(data, [(0x20000, 0x20001, "mutant in the loop"),
                                          (CAVE_APP_OFF, CAVE_APP_OFF + CAVE_LEN,
                                           "C1 cave")])
    expect_fail("site inside the executed loop range", loop_site)

    # 20. part tiling gap
    parts = M.derive_parts(data)
    bad = list(parts)
    bad[4] = M.Part(bad[4].name, bad[4].start + 4, bad[4].end, bad[4].role)
    expect_fail("part tiling gap", lambda: M.check_tiling(bad, len(data)))

    # 21. determinism
    try:
        a, _ = build_image(data, blob)
        b, _ = build_image(data, blob)
        _check(bytes(a) == bytes(b), "two builds differ")
        print("PASS mutant gate: determinism (two in-memory builds byte-identical)")
    except CheckFail as e:
        failures.append("determinism")
        print(f"FAIL mutant gate: determinism -> {e}")

    # 22. executed-verifier negative control bites; stock == mod
    try:
        ev = run_executed_verifier(data, mod)
        _check(ev["stock_equals_mod"], "executed verifier stock != mod")
        _check(ev["negative_controls"]["in_loop_range_flip_VA_0x40030000"]["diverges_and_bites"],
               "executed verifier in-range control did not bite")
        print("PASS mutant gate: executed verifier stock==mod and in-range control bites")
    except CheckFail as e:
        failures.append("executed-verifier")
        print(f"FAIL mutant gate: executed verifier -> {e}")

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
        "[0x40020000,0x40040000) (the executed direct byte-sum loop; T-377 §1.2; T-396 §2)",
        "the [0x10004054,0x10004056) register (not image bytes)",
        "the NAND reserved-block header / first-stage load sum (device-side; not container fields)",
    ],
    "coverage_note": (
        "Every changed byte in this image (0x1FC; APP file 0x9A0, 0x486094, 0x486228; C1 "
        "site 0x20F76C; C1 cave 0xE38274..0xE38348) lies outside the 0x674-byte blob "
        "[0xE37C00,0xE38274), the entry padding [0x1F0,0x200), and the executed loop "
        "[0x20000,0x40000). The cave starts exactly at the blob's end (0xE38274) inside "
        "the stock-zero 396 B pad. The executed verifier is emulated over the built APP "
        "with the captured header state and the in-range flipped-byte control bites."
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
        "0x1FC. The validator must re-drive the actual check at 0x40000338 over stock and "
        "this candidate (with the captured header state and an in-range flipped-byte "
        "negative control) and confirm (a) stock == mod on every image-driven leg and "
        "(b) the control diverges."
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
        pins = verify_pinned_sources()
        blob, site_word, blob_info = derive_blob()
        print(f"PASS blob: {len(blob)} B sha256={blob_info['sha256']} site_word=0x{site_word:08x} "
              f"cave {blob_info['cave_words']} words ({blob_info['cave_len']} B) "
              f"(re-derived from {EMU_PATH} @ {EMU_SHA256[:12]}…)")
        if "--self-test" in argv:
            M.derive_parts(data)
            return self_test(data, blob)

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
        cand, info = build_image(data, blob)
        again, _ = build_image(data, blob)
        _check(bytes(cand) == bytes(again), "two builds differ (non-deterministic)")
        corr_new = int(info["correction_word"]["new_value"], 16)
        classes = declared_classes(u32(data, CORRECTION_OFF), corr_new, blob)
        protected = M.assert_protected(data, cand)
        diffs = M.assert_expected_diff(data, cand, classes)
        _check(len(diffs) == 35, f"diff map has {len(diffs)} runs, expected exactly 35")
        _check(sum(r["size"] for r in diffs) == 180, "diff map changes != exactly 180 bytes")
        header_check = assert_header_exception(data, cand, corr_new)
        inmem_fields = read_back_version_fields(cand)
        c1_readback_inmem = read_back_c1_blob(cand, blob)
        _check(M.emulate_gate(cand, (2, 0, 0)) == "OlderVer",
               "the mod's gate must refuse a hypothetical equal 2.00.00 candidate")

        # the stock APP slice must equal the container's P7 range.
        app_slice_ok = True
        if os.path.isfile(APP_SLICE):
            with open(APP_SLICE, "rb") as f:
                app = f.read()
            app_slice_ok = (len(app) == APP_SIZE
                            and bytes(data[APP_OFF:APP_OFF + APP_SIZE]) == app)
            _check(app_slice_ok, "stock container P7 does not equal the pinned APP slice")

        # 4. the gate matrix on the actual bytes.
        matrix = gate_matrix(data, cand)
        print("PASS gate matrix: stock x stock=refuse (equal); stock x mod=install; "
              "mod x stock=install (true rollback); mod x mod=install (reflash)")

        # 5. the backdoor verifier sums recomputed over the built image + the
        #    executed-verifier emulation.
        sums = recompute_backdoor_sums(data, cand)
        ev = run_executed_verifier(data, cand)
        print("PASS backdoor sums: container sum 0; loop sum 0xDEFAF5 (stock==mod); "
              "0x674 blob sum identical; entry pad zero; first-stage sum16 recorded")
        print("PASS executed verifier: stock == mod (verdict/log/visited); "
              "in-loop flip diverges (r7 0xDEFAF5 -> 0xDEFBA2); blob/cave/site flips hold")

        # 6. the signed-data blob (§6.2 flow: [0,T) || [T+0x100,T+0x500)).
        sd, T = signed_data(cand)
        _check(len(sd) == T + 0x400, f"signed-data length {len(sd)} != T+0x400")
        _check(T == EXTENT, f"T {T:#x} != {EXTENT:#x}")
        sd_sha = sha256_bytes(sd)

        # 7. write the image + signed-data blob (git-ignored) and re-read them.
        for p in (OUT_IMAGE, OUT_SIGNED_DATA, OUT_V):
            _check(p.startswith("build/images/"), f"output outside build/images/: {p}")
            _check(not os.path.basename(p).startswith(("FPUPDATE", "firmware"))
                   and not p.endswith(".brn"), f"deployable-looking output name: {p}")
            _check(git_ignored(p), f"output path is not git-ignored: {p}")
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
        ondisk_c1 = read_back_c1_blob(disk, blob)
        _check(M.additive_total(disk) == 0 and M.additive_total_b(disk) == 0,
               "on-disk additive sum != 0")
        with open(OUT_SIGNED_DATA, "wb") as f:
            f.write(sd)
        sd_size = os.path.getsize(OUT_SIGNED_DATA)
        _check(sd_size == len(sd), "signed-data on-disk size mismatch")
        _check(sha256_file(OUT_SIGNED_DATA) == sd_sha, "signed-data on-disk sha mismatch")
        print(f"PASS image: {OUT_IMAGE} size={out_size} sha256={out_sha} "
              f"(FFSD {ondisk_fields['ffsd_brn']['version']}, "
              f"CurrVer {ondisk_fields['running_app_currver']['version']})")
        print(f"PASS signed-data: {OUT_SIGNED_DATA} size={sd_size} sha256={sd_sha} (T=0x{T:x})")
        print(f"OWNER SIGNING COMMAND (offline; his key): {OWNER_SIGN_COMMAND}")
        print(f"NOTES: {OWNER_SIGN_NOTE}")

        # 8. final provenance re-hash: firmware/original unchanged by the run.
        _check(sha256_file(STOCK) == SHA256, "stock container changed during the run")

        # 9. manifest (hashes/provenance only; no image bytes).
        script_sha = sha256_file(__file__) if os.path.isfile(__file__) else "unknown"
        manifest = {
            "task": "T-461",
            "linear": "XHF-708",
            "date": "2026-12-17",
            "title": "Tier-1 C1 mod image build on the T-402 two-file scheme: "
                     "candidate 2.00.07 / running CurrVer 2.00.00, C1 216 B blob, "
                     "recomputed 0x1FC; UNSIGNED — stops at the owner's signing command",
            "builder": {"path": "scripts/images/t461_build_c1_mod.py", "sha256": script_sha,
                        "machinery": {"path": T396_PATH, "pinned_sha256": T396_SHA256,
                                      "status": "present, hash matches pin, loaded in-run"},
                        "pins": pins},
            "input_container": {"path": STOCK, "size": SIZE, "sha256": SHA256,
                                "sha256sums": "firmware/original/2.00/SHA256SUMS (line verified)",
                                "rehashed_after_run": True},
            "input_slices": slices,
            "f117_roundtrip": {"in_memory": roundtrip, "fresh_subprocess": f117},
            "stock_version_fields": {"ffsd_brn": stock_ffsd, "currver": stock_currver},
            "c1_blob": {
                "source": "scripts/patches/t455_c1_emulation.py (T-455 design @ d9b91c0; "
                          "T-456 validation; T-457 manifest patch_blob)",
                "source_sha256": EMU_SHA256,
                "len": len(blob),
                "sha256": blob_info["sha256"],
                "site_word": blob_info["site_word"],
                "cave_words": blob_info["cave_words"],
                "cave_len": blob_info["cave_len"],
                "site_target": blob_info["site_target"],
                "cave_bl_47_target": blob_info["cave_bl_47_target"],
                "cave_b_52_target": blob_info["cave_b_52_target"],
                "derivation": "re-derived in-run from the pinned T-455 emulation "
                              "(assemble_patch_fixups; single byte source, never retyped); "
                              "SHA/size/site-word/branch words asserted",
            },
            "scheme": {
                "owner_decision": "2026-12-13 (two-file scheme, T-402 Rev 4)",
                "candidate_container_version": "2.00.07 (the install gate parses this)",
                "running_app_currver": "2.00.00 (V2/V3 immediates = 0; deliberately LOWER than stock)",
                "why": "the mod installs over the running stock 2.00.06 (2.00.07 > 2.00.06); "
                       "once running, the genuine stock 2.00.06 installs over the mod "
                       "(2.00.06 > 2.00.00) -- the true byte-identical rollback",
                "revert": {"is_a_build": False, "path": STOCK, "sha256": SHA256,
                           "reason": "the genuine stock file itself is the byte-identical rollback"},
                "gate": "SetupMenuVersionUpCheck (0x40485F08) accepts only NewVer strictly "
                        "greater than the running APP's CurrVer (T-392/T-393)",
            },
            "image": {
                "version_sites": info["version_sites"],
                "c1_patch": info["c1_patch"],
                "correction_word": info["correction_word"],
                "verifier_region_guard": info["verifier_region_guard"],
                "header_exception_check": header_check,
                "protected_regions": protected,
                "diff_map": diffs,
                "diff_summary": {
                    "maximal_runs": len(diffs),
                    "changed_bytes": sum(r["size"] for r in diffs),
                    "by_class": {
                        "correction_word_0x1fc": {"changed_bytes": 4, "runs": 1},
                        "V1_ffsd_rev_digit": {"changed_bytes": 1, "runs": 1},
                        "V2_currver_struct_immediate": {"changed_bytes": 1, "runs": 1},
                        "V3_currver_compare_immediate": {"changed_bytes": 1, "runs": 1},
                        "C1_site_word": {"changed_bytes": 3, "runs": 1,
                                         "declared": "4 B site word; byte 3 unchanged (0xEA)"},
                        "C1_cave": {"changed_bytes": 170, "runs": 30,
                                    "declared": "212 B cave; 42 zero bytes coincide with stock"},
                    },
                    "total_changed_bytes": 180,
                    "note": "the 216 B C1 patch blob covers the site+cave values; 173 of "
                            "those 216 bytes differ from stock (site 3/4, cave 170/212); "
                            "with V1/V2/V3 (3 B) and the 0x1FC correction word (4 B) the "
                            "full-file diff is 180 changed bytes in 35 maximal runs",
                },
                "readback_inmemory": inmem_fields,
                "c1_readback_inmemory": c1_readback_inmem,
                "app_slice_equals_container_p7": app_slice_ok,
            },
            "gate_matrix": matrix,
            "backdoor_verifier": sums,
            "executed_verifier": ev,
            "verifier": VERIFIER,
            "t402_pattern": "T-402 flash-readiness @ 21504b3 (executed verifier stock==mod, "
                            "in-range control bites, blob-region flip inert, boundary documented)",
            "x125_checklist": X125_CHECKLIST,
            "owner_signing": {
                "command": OWNER_SIGN_COMMAND,
                "private_key": "owner_priv.pem (the owner's, offline; never committed)",
                "output": OUT_V,
                "assert_len": 256,
                "signed_data": {"path": OUT_SIGNED_DATA, "size": sd_size, "sha256": sd_sha,
                                "form": "[0,T) || [T+0x100,T+0x500)", "T": f"0x{T:x}"},
                "unsigned_image": {"path": OUT_IMAGE, "size": out_size, "sha256": out_sha},
                "note": OWNER_SIGN_NOTE,
                "not_done_here": ["sign", "splice", "signed-image hash",
                                  "flash-readiness review", "independent validation",
                                  "sitting-2 plan", "Tier-3 go"],
            },
            "output": {"path": OUT_IMAGE, "size": out_size, "sha256": out_sha,
                       "signed_data_path": OUT_SIGNED_DATA, "signed_data_size": sd_size,
                       "signed_data_sha256": sd_sha,
                       "git_ignored": True, "deployable_name": False,
                       "readback_ondisk": ondisk_fields,
                       "c1_readback_ondisk": ondisk_c1,
                       "additive_sum_ondisk": "0x00000000 (impl A and impl B)"},
            "verdict": "PASS — unsigned C1 mod candidate built; diff map exactly the "
                       "6-class set (35 runs / 180 B); protected regions identical; "
                       "FFSD (2,0,7) / CurrVer (2,0,0); executed verifier stock==mod "
                       "with the in-range control biting; STOPS at the owner's signing command",
        }
        os.makedirs(os.path.dirname(OUT_MANIFEST), exist_ok=True)
        with open(OUT_MANIFEST, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"PASS manifest: {OUT_MANIFEST}")

        print(f"RETURN image: {OUT_IMAGE} sha256={out_sha}")
        print(f"RETURN signed_data: {OUT_SIGNED_DATA} sha256={sd_sha}")
        return 0
    except StopInput as e:
        print(str(e), file=sys.stderr)
        return 2
    except CheckFail as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
