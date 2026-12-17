#!/usr/bin/env python3
"""T-457 patch-payload emulator (importable; read-only; decode-only).

Thin scenario layer over the T-443 sentinel-lr interpreter
(t443_emulator.Machine): entry lr is the non-zero sentinel 0x4005C6F0
(the `blx r3` at 0x4005C6EC installs it) — NEVER 0 (the X124 blind
spot); the descriptor-aware section model from T-443 is reused
(a store to a section lands only while L1[section] holds the remap
word; the APP sections here are outside the Linux window and are
permitted by construction, matching the payload's remap semantics).
The architectural hint barriers are traced; `bl maint` / `bx lr`
execute. Never runs the structural census — the gates do.

  python3 scripts/patches/t457_emulator.py   # self-check
"""
import os, struct, sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "patches"))

import t443_emulator as E

SENTINEL_LR = 0x4005C6F0
CODE_VA = 0x40E4EF10
REQ_VA = 0x40E4EAC8
OUT_VA = 0x40E4EB00
PATCH_VA = 0x40E4EB40
SITE_VA = 0x4020F76C
CAVE_VA = 0x40E38274
STOCK_SITE_WORD = 0xEAFFE716
STOCK_CAVE_DESC = 0x40E15406
STOCK_SITE_DESC = 0x40215406
PATCH_LEN = 216
SEED = 0x5A5A0000

SITE_VA_P = SITE_VA
CAVE_VA_P = CAVE_VA


def _slot_va(pa):
    return 0x3F004000 + 4 * ((pa >> 20) & 0xFFF)


def make_req(pa, stock_word, off, length, src_va):
    req = bytearray(32)
    struct.pack_into("<I", req, 0, 0x53573433)
    struct.pack_into("<I", req, 4, pa)
    struct.pack_into("<I", req, 8, stock_word)
    struct.pack_into("<I", req, 12, PATCH_LEN)
    struct.pack_into("<I", req, 16, off)
    struct.pack_into("<I", req, 20, length)
    struct.pack_into("<I", req, 24, src_va)
    struct.pack_into("<I", req, 28, 0)
    return bytes(req)


def base_ram(req, patch_blob, counter=SEED):
    ram = {}
    def w32(a, v):
        for k in range(4):
            ram[a + k] = (v >> (8 * k)) & 0xFF
    # L1 slots hold the stock words for both sections
    w32(_slot_va(SITE_VA), STOCK_SITE_DESC)
    w32(_slot_va(CAVE_VA), STOCK_CAVE_DESC)
    # stock section bytes: site word at SITE_VA, zeros at the cave
    w32(SITE_VA, STOCK_SITE_WORD)
    for k in range(212):
        ram[CAVE_VA + k] = 0
    # REQ + patch blob
    for k, b in enumerate(req):
        ram[REQ_VA + k] = b
    for k, b in enumerate(patch_blob):
        ram[PATCH_VA + k] = b
    # OUT window: counter at +0x20; status (+0x24) pre-zeroed
    w32(OUT_VA + 0x20, counter)
    return ram


def rd32(ram, a):
    return ram.get(a, 0) | ram.get(a + 1, 0) << 8 | ram.get(a + 2, 0) << 16 | ram.get(a + 3, 0) << 24


def status(ram):
    return rd32(ram, OUT_VA + 0x24)


def run(code, ram, drop_span=False, corrupt_restore=False):
    m = E.emulate(code, ram, drop_span=drop_span, corrupt_restore=corrupt_restore)
    return m


def patch_blob():
    """The 216 B patch blob, re-derived from the signed-off T-455
    emulation (single source; never re-typed): site word + 53 cave words."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "t455emu", os.path.join(REPO, "scripts/patches/t455_c1_emulation.py"))
    E2 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(E2)
    words = E2.assemble_patch_fixups()
    assert len(words) == 53, f"cave words {len(words)} != 53"
    site_word = 0xEA000000 | (((CAVE_VA - (SITE_VA + 8)) >> 2) & 0xFFFFFF)
    return struct.pack(f"<{1 + len(words)}I", site_word, *words)


def self_check():
    print("emulator: helpers only (scenarios live in t457_gates.py)")
    return 0


if __name__ == "__main__":
    sys.exit(self_check())
