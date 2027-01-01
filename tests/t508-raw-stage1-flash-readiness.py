#!/usr/bin/env python3
"""T-508 (Linear XHF-766): Independent fresh-code flash-readiness validation suite.

Target under test:
  - Phase-1 unsigned Stage-1 single-shot .RAW+.JPG candidate (T-506 / XHF-764):
    build/images/T-469-raw-stage1-t506-candidate.dat
  - Signed-data blob & Phase-2 splicer:
    build/images/t506-raw-stage1-signed-data.bin, scripts/images/t506_splice_signed.py
  - Offline Mac .RAW -> .DNG converter (T-507 / XHF-765):
    scripts/firmware-format/raw12_to_dng.py

Fresh-code rule:
  This script imports ZERO builder, earlier-validator, or task scripts. It uses
  only Python stdlib, Capstone, and Unicorn 2.1.4, reading candidate/stock bytes
  directly from disk and running mandatory external tools strictly as subprocesses.

Pure Tier-0 offline validation:
  Reads pinned files read-only; writes temp test files strictly inside
  tempfile.TemporaryDirectory(); performs NO camera/USB/SD-card/flash actions.

Run:
  PYTHONDONTWRITEBYTECODE=1 .venv/bin/python3 -B tests/t508-raw-stage1-flash-readiness.py
"""

from __future__ import annotations

import array
import base64
import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import unicorn
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_SP,
)

REPO = Path(__file__).resolve().parents[1]

# ---------------------------------------------------------------------------
# Pinned artifacts (fail-closed)
# ---------------------------------------------------------------------------

PINS = {
    "stock": (
        REPO / "firmware/original/2.00/FPUPDATE.DAT",
        165_795_434,
        "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
    ),
    "candidate": (
        REPO / "build/images/T-469-raw-stage1-t506-candidate.dat",
        165_795_434,
        "2e1827638f3bf89f0c186e0629756bfa842fc6ab9a529be22af8dd916640a1d2",
    ),
    "signed_data": (
        REPO / "build/images/t506-raw-stage1-signed-data.bin",
        165_795_178,
        "e4277c668d865d93ab97eb3bc0d68406c572ad9d01fc9865eb79f55fdcbb4851",
    ),
    "splicer": (
        REPO / "scripts/images/t506_splice_signed.py",
        None,
        "090ee1c6904742791224b09a32cf1fb476c2259a677eb313773982f343955a2c",
    ),
    "owner_pub": (
        REPO / "owner_pub.pem",
        451,
        "14a06c8310712d48f7fb1d01ec760a0bae1d8d206cba5d59e84cfd568cc4b608",
    ),
    "flash_gate": (
        REPO / "scripts/images/flash_gate.py",
        None,
        "57d24270ef35711951d3ec5bade4aed558d7e4c257dc15c7a1297d8c609d53b0",
    ),
    "build_report": (
        REPO / "research/images/T-506-raw-stage1-build.md",
        None,
        "e2f4d995472a91a646134bd8a7f434f8a551e497bd1f3e0bf2c94a297977d699",
    ),
    "build_manifest": (
        REPO / "research/images/t469-raw-stage1-t506-manifest.json",
        None,
        "a84f0622fbb3b1cef5383aa21ef18eb81fe477b64bfd6a8961bde13a1f0e69ba",
    ),
    "raw12_to_dng": (
        REPO / "scripts/firmware-format/raw12_to_dng.py",
        None,
        "9909797d8b87d1fd4352f9254c5d96999151379061a07cdcb417622fba061e3f",
    ),
    "t507_test": (
        REPO / "tests/t507-raw12-to-dng-test.py",
        None,
        "4339a341860bee141328d2318b5467c87ec3f7fb8e0e83fc244498bb36270faa",
    ),
}

CONTAINER_SIZE = 165_795_434
T_OFF = 0x09E1D16A
APP_OFF = 0x08FE3D20
APP_SIZE = 0x00E38400
APP_BASE_VA = 0x40000000
BSS_START_VA = 0x40E37C00
BSS_END_VA = 0x40E68880

PASS = 0
FAIL = 0


def check(cond: bool, name: str, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS: {name}" + (f" [{detail}]" if detail else ""))
    else:
        FAIL += 1
        print(f"FAIL: {name}" + (f" [{detail}]" if detail else ""))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Independent container & multiboot checksum routines (fresh-code)
# ---------------------------------------------------------------------------

def container_sum_impl_a(buf: bytes | bytearray, end: int) -> int:
    """Method A: array('I') over [0, end) zero-padded to 4-byte boundary."""
    rem = (-end) & 3
    padded = bytes(buf[:end]) + (b"\x00" * rem)
    arr = array.array("I")
    arr.frombytes(padded)
    if sys.byteorder == "big":
        arr.byteswap()
    return sum(arr) & 0xFFFFFFFF


def container_sum_impl_b(buf: bytes | bytearray, end: int) -> int:
    """Method B: streaming struct.iter_unpack('<I') + explicit trailing short word."""
    aligned = end & ~3
    acc = 0
    step = 1 << 20
    mv = memoryview(buf)
    for pos in range(0, aligned, step):
        hi = min(pos + step, aligned)
        for (w,) in struct.iter_unpack("<I", mv[pos:hi]):
            acc += w
    if aligned < end:
        tail = bytes(mv[aligned:end]) + b"\x00" * (4 - (end - aligned))
        acc += struct.unpack("<I", tail)[0]
    return acc & 0xFFFFFFFF


def decode_multiboot_from_app(app: bytes | bytearray, hole_override: tuple[int, int] | None = None):
    """Independently decode multiboot table at APP 0xB00 and hole bounds from literal pool."""
    # Table at APP 0xB00: 32 uint32 words
    tbl = struct.unpack_from("<32I", app, 0xB00)
    n_stages = tbl[0]
    if n_stages != 6:
        raise ValueError(f"unexpected stage count {n_stages}")

    # Decode Stage-11 hole bounds directly from entry verifier literal pool (0x4000079C, 0x400007A0)
    # Referenced by 0x40000390 (ldr r6,[pc,#0x404]) and 0x40000394 (ldr sb,[pc,#0x404]), sdiv by 0x200
    ins_390, ins_394 = struct.unpack_from("<II", app, 0x390)
    if ins_390 != 0xE59F6404 or ins_394 != 0xE59F9404:
        raise ValueError(f"unexpected hole loader instructions {ins_390:#x}, {ins_394:#x}")
    lit_hole_start = struct.unpack_from("<I", app, 0x390 + 8 + 0x404)[0]
    lit_hole_end = struct.unpack_from("<I", app, 0x394 + 8 + 0x404)[0]
    hole = (lit_hole_start // 0x200, lit_hole_end // 0x200)
    if hole_override is not None:
        hole = hole_override

    # Six rows at 0xB20 + 0x10*k: (end_A, end_B, end_C, ram_end)
    rows = [tbl[8 + 4 * k : 11 + 4 * k] for k in range(6)]
    ram_start_sec = 0x100  # 0x20000 / 0x200
    app_end_sec = len(app) // 0x200  # 0x71C2

    # Stage 9 (entry verifier 0x40000338): 6 sector ranges
    stage_ranges = [
        [
            (ram_start_sec, rows[0][0]),
            (hole[1], rows[0][1]),
            (tbl[5], hole[0]),
            (tbl[6], rows[0][2]),
            (tbl[2], tbl[3]),
            (tbl[3], app_end_sec),
        ]
    ]
    # Stages 11, 23, 28, 29, 32 (thrMboot 0x4000F064): chained [prev_end, this_end) per band + hole in stage 11
    for k in range(1, 6):
        segs = [(rows[k - 1][b], rows[k][b]) for b in range(3)]
        if k == 1:
            segs.append(hole)
        stage_ranges.append(segs)

    expected_words = list(struct.unpack_from("<6I", app, 0xB94))
    return hole, stage_ranges, expected_words


def compute_stage_sums(app: bytes | bytearray, stage_ranges: list[list[tuple[int, int]]]) -> list[int]:
    out = []
    for segs in stage_ranges:
        s = 0
        for sec_lo, sec_hi in segs:
            s += sum(app[sec_lo * 0x200 : sec_hi * 0x200])
        out.append(s & 0xFFFF)
    return out


# ---------------------------------------------------------------------------
# Independent ASN.1 DER SPKI parser (for owner_pub.pem cross-check)
# ---------------------------------------------------------------------------

def _der_tlv(buf: bytes, pos: int) -> tuple[int, bytes, int]:
    tag = buf[pos]
    pos += 1
    ln = buf[pos]
    pos += 1
    if ln & 0x80:
        nlen = ln & 0x7F
        ln = int.from_bytes(buf[pos : pos + nlen], "big")
        pos += nlen
    return tag, buf[pos : pos + ln], pos + ln


def parse_pem_rsa_spki(pem_path: Path) -> dict:
    lines = [ln.strip() for ln in pem_path.read_text("ascii").splitlines() if ln.strip() and not ln.startswith("-----")]
    der = base64.b64decode("".join(lines), validate=True)
    t, seq, end = _der_tlv(der, 0)
    assert t == 0x30 and end == len(der)
    t, alg, i = _der_tlv(seq, 0)
    assert t == 0x30
    t, oid, _ = _der_tlv(alg, 0)
    assert t == 0x06 and oid == bytes.fromhex("2a864886f70d010101")
    t, bs, _ = _der_tlv(seq, i)
    assert t == 0x03 and bs[0] == 0
    t, rseq, rend = _der_tlv(bs, 1)
    assert t == 0x30 and rend == len(bs)
    t, n_raw, j = _der_tlv(rseq, 0)
    assert t == 0x02
    t, e_raw, _ = _der_tlv(rseq, j)
    assert t == 0x02
    n_bytes = n_raw[1:] if n_raw[:1] == b"\x00" else n_raw
    return {
        "der_len": len(der),
        "der_sha256": hashlib.sha256(der).hexdigest(),
        "mod_len": len(n_bytes),
        "mod_sha256": hashlib.sha256(n_bytes).hexdigest(),
        "e": int.from_bytes(e_raw, "big"),
    }


# ---------------------------------------------------------------------------
# Independent from-scratch TIFF/DNG parser for T-507 audit
# ---------------------------------------------------------------------------

TIFF_TSIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8}


def fresh_parse_dng(data: bytes) -> dict:
    assert len(data) >= 8 and data[:2] == b"II" and struct.unpack_from("<H", data, 2)[0] == 42
    off0 = struct.unpack_from("<I", data, 4)[0]
    cnt0 = struct.unpack_from("<H", data, off0)[0]
    tags = {}
    order = []
    for idx in range(cnt0):
        p = off0 + 2 + 12 * idx
        tag, typ, cnt = struct.unpack_from("<HHI", data, p)
        order.append(tag)
        sz = TIFF_TSIZE[typ] * cnt
        if sz <= 4:
            raw = data[p + 8 : p + 8 + sz]
        else:
            voff = struct.unpack_from("<I", data, p + 8)[0]
            raw = data[voff : voff + sz]
        if typ == 2:
            val = raw.rstrip(b"\x00").decode("ascii")
        elif typ in (1, 7):
            val = list(raw)
        elif typ == 3:
            val = list(struct.unpack(f"<{cnt}H", raw))
        elif typ == 4:
            val = list(struct.unpack(f"<{cnt}I", raw))
        elif typ in (5, 10):
            ch = "I" if typ == 5 else "i"
            nums = struct.unpack(f"<{2 * cnt}{ch}", raw)
            val = [(nums[k], nums[k + 1]) for k in range(0, 2 * cnt, 2)]
        else:
            val = raw
        tags[tag] = {"type": typ, "count": cnt, "value": val}
    next_ifd = struct.unpack_from("<I", data, off0 + 2 + 12 * cnt0)[0]
    return {"order": order, "tags": tags, "next_ifd": next_ifd}


# ---------------------------------------------------------------------------
# Unicorn 2.1.4 Emulation Helpers (built directly on candidate APP bytes)
# ---------------------------------------------------------------------------

RAM_BASE = 0x40000000
RAM_SIZE = 0x01600000  # 22 MB: 0x40000000..0x41600000 (covers APP + .bss + globals)
STACK_BASE = 0x41800000
STACK_SIZE = 0x00100000
RAW_BUF_VA = 0x42000000
SCRATCH_VA = 0x41700000
SENTINEL_LR = 0x417F0000

CALLEE_SAVED_REGS = (
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
)
CALLEE_CANARIES = {reg: 0xC0000000 + i * 0x111111 for i, reg in enumerate(CALLEE_SAVED_REGS, 1)}


def read_cstr_uc(uc: Uc, addr: int, max_len: int = 256) -> str:
    raw = bytes(uc.mem_read(addr, max_len))
    nul = raw.find(b"\x00")
    if nul != -1:
        raw = raw[:nul]
    return raw.decode("ascii", errors="replace")


def make_post_bss_ram(cand_app: bytes) -> tuple[bytes, bool, int]:
    """Load candidate APP into Unicorn at 0x40000000, fill .bss with 0xFF,
    natively run accept-tail zero-loop [0x40000684, 0x400006C4), and return RAM snapshot."""
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(RAM_BASE, RAM_SIZE)
    uc.mem_write(RAM_BASE, cand_app)
    bss_len = BSS_END_VA - BSS_START_VA
    uc.mem_write(BSS_START_VA, b"\xFF" * bss_len)
    # Run the candidate's own accept-tail .bss zero loop natively
    uc.emu_start(0x40000684, 0x400006C4)
    bss_after = bytes(uc.mem_read(BSS_START_VA, bss_len))
    all_zero = all(b == 0 for b in bss_after)
    ram_snapshot = bytes(uc.mem_read(RAM_BASE, RAM_SIZE))
    return ram_snapshot, all_zero, bss_len


def run_v3_gate(ram_snapshot: bytes, new_rev: int, *, patch_back_stock: bool = False) -> tuple[int, int]:
    """Emulate V3 menu revert gate [0x404861F8..0x4048626C] from candidate RAM."""
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(RAM_BASE, RAM_SIZE)
    uc.mem_map(SCRATCH_VA, 0x100000)
    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.mem_write(RAM_BASE, ram_snapshot)
    if patch_back_stock:
        # Mutant: restore stock byte 0x06 at 0x40486228 (cmp r3, #6)
        uc.mem_write(0x40486228, b"\x06")

    # Build r4 struct: [r4+3]=1 (check enabled), [r4+7]=2 (major), [r4+8]=0 (minor), [r4+9]=new_rev
    struct_va = SCRATCH_VA + 0x100
    buf = bytearray(0x20)
    buf[3] = 1
    buf[7] = 2
    buf[8] = 0
    buf[9] = new_rev
    uc.mem_write(struct_va, bytes(buf))

    # Stub printf 0x40004064 -> return immediately
    uc.mem_write(0x40004064, struct.pack("<I", 0xE12FFF1E))  # bx lr

    sp_init = STACK_BASE + STACK_SIZE - 0x200
    uc.reg_write(UC_ARM_REG_R4, struct_va)
    uc.reg_write(UC_ARM_REG_SP, sp_init)
    uc.reg_write(UC_ARM_REG_LR, SENTINEL_LR)

    branch_hit = {"pc": 0}

    def hook_code(u, address, size, user_data):
        if address in (0x40486230, 0x4048624C):
            branch_hit["pc"] = address
        if address == 0x4048626C:
            u.emu_stop()

    uc.hook_add(UC_HOOK_CODE, hook_code, begin=0x404861F8, end=0x40486270)
    uc.emu_start(0x404861F8, 0x4048626C)
    return uc.reg_read(UC_ARM_REG_R0), branch_hit["pc"]


def run_raw_path_scenario(
    ram_snapshot: bytes,
    *,
    entry_va: int,
    calib_ret: int = 0,
    vfs_open_ret: int = 0x1234,
    colddata_mode: int = 0,
    force_16b: int = 0,
    width: int = 4000,
    height: int = 3000,
    bitmode: int = 2,
    first_pix_byte: int = 1,
    mode3_ob_ret: int = 1,
    ram_patches: dict[int, bytes] | None = None,
) -> dict:
    """Emulate ViewCB_RawData (0x4049F0C8), View_RawDPCProcess (0x4049FAA8), or
    0x4051F210 directly on the post-.bss-zeroed candidate RAM."""
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(RAM_BASE, RAM_SIZE)
    uc.mem_map(SCRATCH_VA, 0x100000)
    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.mem_write(RAM_BASE, ram_snapshot)

    if ram_patches:
        for va, patch_bytes in ram_patches.items():
            uc.mem_write(va, patch_bytes)

    # Set COLDDATA+0x74 at 0x40E4DF02 + 0x74 = 0x40E4DF76
    uc.mem_write(0x40E4DF02 + 0x74, struct.pack("<H", colddata_mode))
    # Set force_16b flag at 0x413D36C4 + 0x258
    uc.mem_write(0x413D36C4 + 0x258, bytes([force_16b]))

    # Populate DCF globals (folder 100, suffix "_FUJI", prefix "DSCF", drive flag 1)
    uc.mem_write(0x40E65950 + 0xF94, struct.pack("<H", 100))
    uc.mem_write(0x40E65950 + 0xF8C, b"\x01")
    uc.mem_write(0x40E66901, b"_FUJI\x00")
    uc.mem_write(0x40E66907, b"DSCF\x00")

    # Note: ViewCB_RawData reads [0x40E6592C + 2] and [0x413AD268] (both zeroed by .bss/zero RAM)
    # Build info struct passed in r3 to ViewCB_RawData / View_RawDPCProcess
    info_va = SCRATCH_VA + 0x200
    info = bytearray(0x20)
    struct.pack_into("<II", info, 0, width, height)
    info[0x13] = first_pix_byte
    uc.mem_write(info_va, bytes(info))

    # For direct entry to 0x4051F210, build raw_desc struct at SCRATCH_VA + 0x300
    desc_va = SCRATCH_VA + 0x300
    stride = width if bitmode == 0 else (width * 2 if bitmode == 4 else (width * 3) // 2)
    desc = bytearray(0x20)
    struct.pack_into("<IIIII", desc, 0, width, height, stride, RAW_BUF_VA, 0)
    # Note: desc+0x14 (Mode-3 OB pointer) intentionally left 0 (NULL) to detect NULL deref!
    uc.mem_write(desc_va, bytes(desc))

    events = {
        "opens": [],
        "writes": [],
        "closes": [],
        "mkdirs": [],
        "calls": [],
        "hit_0x4051F648": False,
        "hit_0x4051F210": False,
        "hit_0x4051F76C": False,
        "unmapped_fault": None,
    }

    # Stub addresses: each stub executes `bx lr` after the hook records/returns values
    BX_LR = struct.pack("<I", 0xE12FFF1E)
    STUB_ADDRS = [
        0x4000CD00,  # get_tick
        0x40004064,  # printf
        0x400410CC,  # trace log
        0x400410BC,  # trace log
        0x4051B340,  # calib check
        0x40534998,  # dcf_get_file_num
        0x40535430,  # dcf_mkdir
        0x4013F4AC,  # vfsOpen
        0x401408E8,  # vfsWrite
        0x4013F604,  # vfsClose
        0x400BBF50,  # VFP/clock toggle (FORBIDDEN)
        0x4051E3A8,  # ClbtClacRawSnr (FORBIDDEN)
        0x4006F450,  # malloc (FORBIDDEN)
        0x4006F454,  # free (FORBIDDEN)
        0x402B390C,  # Mode-3 OB check (FORBIDDEN)
        0x402CE16C,  # post-save callback 1 (REQUIRED)
        0x405B3528,  # post-save callback 2 (REQUIRED)
        0x40126930,  # tail notify
        0x4006A074,  # sleep/notify
    ]
    for sa in STUB_ADDRS:
        uc.mem_write(sa, BX_LR)

    # Note: 0x4000CDF0 (memset), 0x4000CEB0 (sprintf), 0x400595B8 (strcat),
    # 0x4051892C (get_colddata_raw_mode), 0x4051F76C (wrapper) execute NATIVELY!

    def hook_stubs(u: Uc, addr: int, size: int, user_data):
        if addr == 0x4051F210:
            events["hit_0x4051F210"] = True
        elif addr == 0x4051F76C:
            events["hit_0x4051F76C"] = True
        elif addr == 0x4051F648:
            events["hit_0x4051F648"] = True
            u.emu_stop()
            return
        elif addr == 0x4000CD00:
            u.reg_write(UC_ARM_REG_R0, 1234)
        elif addr in (0x40004064, 0x400410CC, 0x400410BC, 0x40126930, 0x4006A074):
            u.reg_write(UC_ARM_REG_R0, 0)
        elif addr == 0x4051B340:
            events["calls"].append(addr)
            u.reg_write(UC_ARM_REG_R0, calib_ret)
        elif addr == 0x40534998:
            events["calls"].append(addr)
            r1 = u.reg_read(UC_ARM_REG_R1)
            # Store 41 so r7+1 == 42 -> DSCF0042.RAW
            u.mem_write(r1, struct.pack("<I", 41))
            u.reg_write(UC_ARM_REG_R0, 0)
        elif addr == 0x40535430:
            events["calls"].append(addr)
            path = read_cstr_uc(u, u.reg_read(UC_ARM_REG_R1))
            events["mkdirs"].append((u.reg_read(UC_ARM_REG_R0), path))
            u.reg_write(UC_ARM_REG_R0, 0)
        elif addr == 0x4013F4AC:
            events["calls"].append(addr)
            path = read_cstr_uc(u, u.reg_read(UC_ARM_REG_R0))
            flags = u.reg_read(UC_ARM_REG_R1)
            events["opens"].append((path, flags))
            u.reg_write(UC_ARM_REG_R0, vfs_open_ret)
        elif addr == 0x401408E8:
            events["calls"].append(addr)
            fd = u.reg_read(UC_ARM_REG_R0)
            buf = u.reg_read(UC_ARM_REG_R1)
            ln = u.reg_read(UC_ARM_REG_R2)
            events["writes"].append((fd, buf, ln))
            u.reg_write(UC_ARM_REG_R0, ln)
        elif addr == 0x4013F604:
            events["calls"].append(addr)
            fd = u.reg_read(UC_ARM_REG_R0)
            events["closes"].append(fd)
            u.reg_write(UC_ARM_REG_R0, 0)
        elif addr in (0x400BBF50, 0x4051E3A8, 0x4006F450, 0x4006F454, 0x402CE16C, 0x405B3528):
            events["calls"].append(addr)
            u.reg_write(UC_ARM_REG_R0, 0)
        elif addr == 0x402B390C:
            events["calls"].append(addr)
            u.reg_write(UC_ARM_REG_R0, mode3_ob_ret)

    # Hook exact target addresses via individual bounded hooks (fast!)
    watched = set(STUB_ADDRS) | {0x4051F210, 0x4051F76C, 0x4051F648}
    for wa in watched:
        uc.hook_add(UC_HOOK_CODE, hook_stubs, begin=wa, end=wa)

    sp_init = STACK_BASE + STACK_SIZE - 0x400
    # Zero stack slot [sp+0x30] for View_RawDPCProcess stack arg check
    uc.mem_write(sp_init, b"\x00" * 0x100)
    uc.reg_write(UC_ARM_REG_SP, sp_init)
    uc.reg_write(UC_ARM_REG_LR, SENTINEL_LR)
    for reg, val in CALLEE_CANARIES.items():
        uc.reg_write(reg, val)

    if entry_va == 0x4051F210:
        uc.reg_write(UC_ARM_REG_R0, desc_va)
    else:
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_R1, RAW_BUF_VA)
        uc.reg_write(UC_ARM_REG_R2, bitmode)
        uc.reg_write(UC_ARM_REG_R3, info_va)

    try:
        uc.emu_start(entry_va, SENTINEL_LR, count=200_000)
    except unicorn.UcError as exc:
        events["unmapped_fault"] = f"{exc} at PC={uc.reg_read(UC_ARM_REG_PC):#x}"

    events["ret_r0"] = uc.reg_read(UC_ARM_REG_R0)
    events["end_pc"] = uc.reg_read(UC_ARM_REG_PC)
    events["sp_ok"] = uc.reg_read(UC_ARM_REG_SP) == sp_init
    events["callee_saved_ok"] = all(uc.reg_read(reg) == val for reg, val in CALLEE_CANARIES.items())
    return events


# ---------------------------------------------------------------------------
# Main verification driver
# ---------------------------------------------------------------------------

def main() -> int:
    print(f"T-508 Fresh-Code Flash-Readiness Suite (Capstone {capstone.__version__}, Unicorn {unicorn.__version__})")
    print("=" * 78)

    # =========================================================================
    # 0. Pinned artifact verification (fail-closed)
    # =========================================================================
    for label, (path, want_size, want_sha) in PINS.items():
        if not path.is_file():
            check(False, f"0-pin-{label}-exists", f"missing {path}")
            return 2
        got_size = path.stat().st_size
        got_sha = sha256_file(path)
        size_ok = (want_size is None) or (got_size == want_size)
        sha_ok = got_sha == want_sha
        check(size_ok and sha_ok, f"0-pin-{label}", f"size={got_size} sha256={got_sha[:16]}...")
        if not (size_ok and sha_ok):
            print("STOP: pinned artifact mismatch — aborting fail-closed")
            return 2

    stock = PINS["stock"][0].read_bytes()
    cand = PINS["candidate"][0].read_bytes()

    # =========================================================================
    # 1. Full-file byte diff, protected regions, .bss/blank-space, Capstone decode
    # =========================================================================
    runs = []
    total_diff_bytes = 0
    block = 1 << 20
    for base in range(0, CONTAINER_SIZE, block):
        sx = stock[base : base + block]
        cx = cand[base : base + block]
        if sx == cx:
            continue
        for i in range(base, base + len(sx)):
            if stock[i] != cand[i]:
                total_diff_bytes += 1
                if runs and runs[-1][1] == i:
                    runs[-1][1] = i + 1
                else:
                    runs.append([i, i + 1])

    expected_runs = [
        (0x000001FC, 0x00000200, "c063b203", "da6ebafa", "0x1FC correction"),
        (0x08FE46C0, 0x08FE46C1, "36", "37", "V1"),
        (0x08FE48C4, 0x08FE48C6, "7796", "e991", "Stage-29 expected word"),
        (0x09469F48, 0x09469F49, "06", "00", "V3"),
        (0x09482EF8, 0x09482EFC, "d3e501eb", "010000ea", "RAW-1"),
        (0x09482F08, 0x09482F0A, "5f01", "0800", "RAW-2 low 2B"),
        (0x09502F74, 0x09502F78, "b437d3e1", "0230a0e3", "RAW-3"),
        (0x09503170, 0x09503174, "0110a0e3", "070000ea", "RAW-4"),
        (0x09503324, 0x09503328, "b437d3e1", "0230a0e3", "RAW-5"),
    ]
    got_run_tuples = [(s, e) for s, e in runs]
    want_run_tuples = [(s, e) for s, e, _, _, _ in expected_runs]
    check(
        total_diff_bytes == 26 and got_run_tuples == want_run_tuples,
        "1-full-diff-exact-26B-9runs",
        f"bytes={total_diff_bytes}, runs={len(runs)}",
    )
    for s, e, ws, wc, lbl in expected_runs:
        sb = stock[s:e].hex()
        cb = cand[s:e].hex()
        check(sb == ws and cb == wc, f"1-run-{lbl}", f"[{s:#x},{e:#x}) {sb} -> {cb}")

    protected_regions = [
        ("header[0,0x1FC)", 0x0, 0x1FC),
        ("UPD[0x200,0xA2C00)", 0x200, 0xA2C00),
        ("HDR1[0xA2C00,0xA3C00)", 0xA2C00, 0xA3C00),
        ("HDR2[0xA3C00,0xA3D20)", 0xA3C00, 0xA3D20),
        ("VolA[0xA3D20,0x08FE3D20)", 0xA3D20, 0x08FE3D20),
        ("HDR3[0x09E1C120,0x09E1CA70)", 0x09E1C120, 0x09E1CA70),
        ("DRAMPar3v[0x09E1CA70,0x09E1D16A)", 0x09E1CA70, 0x09E1D16A),
        ("Trailer[0x09E1D16A,0x09E1D66A)", 0x09E1D16A, 0x09E1D66A),
    ]
    for name, s, e in protected_regions:
        check(stock[s:e] == cand[s:e], f"1-protected-{name}", f"{e - s:,} B identical")

    stock_app = stock[APP_OFF : APP_OFF + APP_SIZE]
    cand_app = cand[APP_OFF : APP_OFF + APP_SIZE]
    check(
        stock_app[0xE37C00:0xE38400] == cand_app[0xE37C00:0xE38400],
        "1-app-bss-slice-identical",
        "APP [0xE37C00,0xE38400) identical to stock",
    )

    # Zero-word blank-space check across all changed APP words
    app_diff_words = sorted({(pos - APP_OFF) & ~3 for s, e in runs if s >= APP_OFF for pos in range(s, e)})
    blank_hits = [w for w in app_diff_words if stock_app[w : w + 4] == b"\x00\x00\x00\x00"]
    check(len(blank_hits) == 0, "1-no-stock-zero-cave-edits", f"blank_hits={blank_hits}")

    # Capstone 5.0.7 disassembly of every patched instruction word + immediate neighbors
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    code_edits = [
        ("V3", 0x40486228, ("cmp", "r3, #6"), ("cmp", "r3, #0")),
        ("RAW-1", 0x4049F1D8, ("bl", "#0x4051892c"), ("b", "#0x4049f1e4")),
        ("RAW-2", 0x4049F1E8, ("bl", "#0x4051f76c"), ("bl", "#0x4051f210")),
        ("RAW-3", 0x4051F254, ("ldrh", "r3, [r3, #0x74]"), ("mov", "r3, #2")),
        ("RAW-4", 0x4051F450, ("mov", "r1, #1"), ("b", "#0x4051f474")),
        ("RAW-5", 0x4051F604, ("ldrh", "r3, [r3, #0x74]"), ("mov", "r3, #2")),
    ]
    for lbl, va, want_s, want_c in code_edits:
        off = va - APP_BASE_VA
        s_ins = list(cs.disasm(stock_app[off - 4 : off + 8], va - 4))
        c_ins = list(cs.disasm(cand_app[off - 4 : off + 8], va - 4))
        ok = (
            len(s_ins) == 3
            and len(c_ins) == 3
            and s_ins[0].bytes == c_ins[0].bytes
            and s_ins[2].bytes == c_ins[2].bytes
            and (s_ins[1].mnemonic, s_ins[1].op_str) == want_s
            and (c_ins[1].mnemonic, c_ins[1].op_str) == want_c
        )
        detail = (
            f"prev='{c_ins[0].mnemonic} {c_ins[0].op_str}' | "
            f"'{s_ins[1].mnemonic} {s_ins[1].op_str}' -> '{c_ins[1].mnemonic} {c_ins[1].op_str}' | "
            f"next='{c_ins[2].mnemonic} {c_ins[2].op_str}'"
        )
        check(ok, f"1-capstone-{lbl}-and-neighbors", detail)

    # =========================================================================
    # 2. Fresh-code integrity checksums + mutants
    # =========================================================================
    t_hdr = struct.unpack_from("<I", cand, 0x10)[0]
    check(t_hdr == T_OFF, "2-header-T-field", f"T={t_hdr:#010x}")

    csum_a = container_sum_impl_a(cand, T_OFF)
    csum_b = container_sum_impl_b(cand, T_OFF)
    corr_cand = struct.unpack_from("<I", cand, 0x1FC)[0]
    corr_stock = struct.unpack_from("<I", stock, 0x1FC)[0]
    check(
        csum_a == 0 and csum_b == 0 and corr_cand == 0xFABA6EDA and corr_stock == 0x03B263C0,
        "2-container-sum-dual-impl",
        f"impl_a={csum_a:#010x} impl_b={csum_b:#010x} 0x1FC={corr_cand:#010x}",
    )

    # Multiboot table & 6-stage sums independently decoded from candidate APP
    check(stock_app[0xB00:0xB94] == cand_app[0xB00:0xB94], "2-multiboot-table-unchanged")
    hole, stage_ranges, cand_expected = decode_multiboot_from_app(cand_app)
    check(hole == (0x4C59, 0x56D1), "2-stage11-hole-decoded-from-litpool", f"sectors=[{hole[0]:#x},{hole[1]:#x})")

    # Prove the decoded ranges tile [0x20000, 0xE38400) with zero gaps and zero overlaps
    all_byte_spans = sorted((lo * 0x200, hi * 0x200) for segs in stage_ranges for lo, hi in segs if lo < hi)
    tiled_ok = all_byte_spans[0][0] == 0x20000 and all_byte_spans[-1][1] == APP_SIZE
    for i in range(1, len(all_byte_spans)):
        if all_byte_spans[i - 1][1] != all_byte_spans[i][0]:
            tiled_ok = False
    check(tiled_ok, "2-multiboot-ranges-exact-tiling", f"{len(all_byte_spans)} spans tile [0x20000,0xE38400)")

    stage_ids = (9, 11, 23, 28, 29, 32)
    want_cand_sums = [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x91E9, 0xB757]
    want_stock_sums = [0x8E05, 0xBDE6, 0xCD8F, 0xD350, 0x9677, 0xB757]
    got_cand_sums = compute_stage_sums(cand_app, stage_ranges)
    got_stock_sums = compute_stage_sums(stock_app, stage_ranges)
    _, _, stock_expected = decode_multiboot_from_app(stock_app)

    for idx, st in enumerate(stage_ids):
        ok = (
            got_cand_sums[idx] == cand_expected[idx] == want_cand_sums[idx]
            and got_stock_sums[idx] == stock_expected[idx] == want_stock_sums[idx]
        )
        check(
            ok,
            f"2-stage-{st}-sum",
            f"cand={got_cand_sums[idx]:#06x} stored={cand_expected[idx]:#06x} (stock={got_stock_sums[idx]:#06x})",
        )

    # checksum1 & checksum2 + delta math vs stock
    c1_cand = sum(cand_app[0:0x40000]) & 0xFFFF
    c2_cand = sum(cand_app[0x40000:APP_SIZE]) & 0xFFFF
    c1_stock = sum(stock_app[0:0x40000]) & 0xFFFF
    c2_stock = sum(stock_app[0x40000:APP_SIZE]) & 0xFFFF
    d1 = (c1_cand - c1_stock) & 0xFFFF
    d2 = (c2_cand - c2_stock) & 0xFFFF
    check(
        c1_cand == 0x3896 and c1_stock == 0x3828 and d1 == 0x006E,
        "2-checksum1-and-delta",
        f"cand={c1_cand:#06x} stock={c1_stock:#06x} delta=+{d1:#06x}",
    )
    check(
        c2_cand == 0x3B15 and c2_stock == 0x3FA3 and d2 == ((-0x48E) & 0xFFFF),
        "2-checksum2-and-delta",
        f"cand={c2_cand:#06x} stock={c2_stock:#06x} delta=-0x48e ({d2:#06x})",
    )

    # Checksum & address/base mutants (all in-memory)
    # Mutant M1: flip 1 byte in Stage 29 (RAW-1) -> Stage-29 sum must fail
    m1_app = bytearray(cand_app)
    m1_app[0x49F1D8] ^= 0x01
    m1_sums = compute_stage_sums(m1_app, stage_ranges)
    check(m1_sums[4] != cand_expected[4], "2-mutant-M1-stage29-byte-flip", f"got={m1_sums[4]:#06x} != {cand_expected[4]:#06x}")

    # Mutant M2 (address/base mutant): shift Stage-11 hole start by +1 sector (0x4C5A)
    _, m2_ranges, _ = decode_multiboot_from_app(cand_app, hole_override=(0x4C5A, 0x56D1))
    m2_sums = compute_stage_sums(cand_app, m2_ranges)
    check(
        m2_sums[0] != cand_expected[0] and m2_sums[1] != cand_expected[1],
        "2-mutant-M2-stage11-hole-shift",
        f"stage9={m2_sums[0]:#06x} (want {cand_expected[0]:#06x}), stage11={m2_sums[1]:#06x} (want {cand_expected[1]:#06x})",
    )

    # Mutant M3: flip 1 byte in [0, T) -> container sum Impl A & B must both fail
    m3_cand = bytearray(cand)
    m3_cand[0x500000] ^= 0x01
    m3_a = container_sum_impl_a(m3_cand, T_OFF)
    m3_b = container_sum_impl_b(m3_cand, T_OFF)
    check(m3_a != 0 and m3_b != 0 and m3_a == m3_b, "2-mutant-M3-container-byte-flip", f"sum={m3_a:#010x}")

    # Mutant M4: revert Stage-29 expected word at 0x40000BA4 to stock 0x9677
    m4_app = bytearray(cand_app)
    struct.pack_into("<I", m4_app, 0xBA4, 0x9677)
    _, _, m4_exp = decode_multiboot_from_app(m4_app)
    check(got_cand_sums[4] != m4_exp[4], "2-mutant-M4-stale-stage29-word", f"sum={got_cand_sums[4]:#06x} != stale {m4_exp[4]:#06x}")

    # =========================================================================
    # 3. Mandatory flash_gate.py floor subprocess check
    # =========================================================================
    fg = subprocess.run(
        [sys.executable, "-B", str(PINS["flash_gate"][0]), str(PINS["candidate"][0])],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    check(
        fg.returncode == 0 and "VERDICT: PASS" in fg.stdout,
        "3-flash-gate-subprocess-exit0",
        f"rc={fg.returncode}",
    )

    # =========================================================================
    # 4. Unicorn 2.1.4 Emulation DIRECTLY on Candidate APP after native .bss zero-loop
    # =========================================================================
    ram_post_bss, bss_all_zero, bss_len = make_post_bss_ram(cand_app)
    check(bss_all_zero and bss_len == 199_808, "4-native-bss-zero-loop", f"wiped {bss_len:,} B [0x40E37C00,0x40E68880) -> 0x00")

    # Verify all 7 patched locations + Stage-29 expected word survived .bss zeroing intact
    intact_checks = [
        ("V1", 0x400009A0, bytes.fromhex("37")),
        ("Stage29-word", 0x40000BA4, bytes.fromhex("e9910000")),
        ("V3", 0x40486228, bytes.fromhex("00")),
        ("RAW-1", 0x4049F1D8, bytes.fromhex("010000ea")),
        ("RAW-2", 0x4049F1E8, bytes.fromhex("080002eb")),
        ("RAW-3", 0x4051F254, bytes.fromhex("0230a0e3")),
        ("RAW-4", 0x4051F450, bytes.fromhex("070000ea")),
        ("RAW-5", 0x4051F604, bytes.fromhex("0230a0e3")),
    ]
    all_intact = all(
        ram_post_bss[va - RAM_BASE : va - RAM_BASE + len(want)] == want for _, va, want in intact_checks
    )
    check(all_intact, "4-all-patches-intact-after-bss-zeroing", f"{len(intact_checks)}/8 verified in Unicorn RAM")

    # 4a: V1 version string from post-.bss-zeroed Unicorn RAM
    v1_slice = ram_post_bss[0x984:0x9B0]
    v1_byte = ram_post_bss[0x9A0]
    check(
        b"FFSD_BRN:KC36D10 v2.0x00.0x07@HW_KC36D10_B0" in v1_slice and v1_byte == ord("7"),
        "4a-V1-version-string-2.00.07",
        f"byte@0x400009A0={chr(v1_byte)!r}",
    )

    # 4b: V3 menu revert gate at 0x40486228
    r0_cand_rev6, pc_cand_rev6 = run_v3_gate(ram_post_bss, new_rev=6, patch_back_stock=False)
    check(
        r0_cand_rev6 == 0 and pc_cand_rev6 == 0x40486230,
        "4b-V3-candidate-accepts-stock-rev6",
        f"r0={r0_cand_rev6}, branch={pc_cand_rev6:#x}",
    )
    r0_cand_rev0, pc_cand_rev0 = run_v3_gate(ram_post_bss, new_rev=0, patch_back_stock=False)
    check(
        r0_cand_rev0 == 1 and pc_cand_rev0 == 0x4048624C,
        "4b-V3-candidate-rejects-rev0",
        f"r0={r0_cand_rev0}, branch={pc_cand_rev0:#x}",
    )
    r0_stock_rev6, pc_stock_rev6 = run_v3_gate(ram_post_bss, new_rev=6, patch_back_stock=True)
    check(
        r0_stock_rev6 == 1 and pc_stock_rev6 == 0x4048624C,
        "4b-V3-stock-mutant-rejects-rev6",
        f"r0={r0_stock_rev6}, branch={pc_stock_rev6:#x}",
    )

    # 4c Case A: Normal shot (0x4051B340 == 0, 4000x3000 bitmode 2 -> 18,000,000 B)
    ev_a = run_raw_path_scenario(ram_post_bss, entry_va=0x4049F0C8, calib_ret=0, vfs_open_ret=0x1234, colddata_mode=0)
    forbidden = {0x4051E3A8, 0x400BBF50, 0x4006F450, 0x4006F454, 0x402B390C}
    check(
        ev_a["unmapped_fault"] is None
        and ev_a["ret_r0"] == 0
        and ev_a["sp_ok"]
        and ev_a["callee_saved_ok"]
        and ev_a["opens"] == [("D:\\DCIM\\100_FUJI\\DSCF0042.RAW", 0x25)]
        and ev_a["writes"] == [(0x1234, RAW_BUF_VA, 18_000_000)]
        and ev_a["closes"] == [0x1234]
        and not (forbidden & set(ev_a["calls"]))
        and not ev_a["hit_0x4051F648"]
        and 0x402CE16C in ev_a["calls"]
        and 0x405B3528 in ev_a["calls"],
        "4c-CaseA-normal-shot-RAW-save",
        f"opens={ev_a['opens']} writes={ev_a['writes']} closes={ev_a['closes']}",
    )

    # 4c Case B: Calibration active (0x4051B340 == 1)
    ev_b = run_raw_path_scenario(ram_post_bss, entry_va=0x4049F0C8, calib_ret=1, vfs_open_ret=0x1234, colddata_mode=0)
    check(
        ev_b["unmapped_fault"] is None
        and ev_b["ret_r0"] == 0
        and ev_b["sp_ok"]
        and ev_b["callee_saved_ok"]
        and not ev_b["hit_0x4051F210"]
        and len(ev_b["opens"]) == 0
        and len(ev_b["writes"]) == 0
        and len(ev_b["closes"]) == 0,
        "4c-CaseB-calib-aborts-cleanly",
        f"opens={len(ev_b['opens'])} writes={len(ev_b['writes'])} ret={ev_b['ret_r0']}",
    )

    # 4c Case C: vfsOpen == 0 failure
    ev_c = run_raw_path_scenario(ram_post_bss, entry_va=0x4049F0C8, calib_ret=0, vfs_open_ret=0, colddata_mode=0)
    check(
        ev_c["unmapped_fault"] is None
        and ev_c["ret_r0"] == 0
        and ev_c["sp_ok"]
        and ev_c["callee_saved_ok"]
        and ev_c["opens"] == [("D:\\DCIM\\100_FUJI\\DSCF0042.RAW", 0x25)]
        and len(ev_c["writes"]) == 0
        and len(ev_c["closes"]) == 0
        and 0x402CE16C in ev_c["calls"]
        and 0x405B3528 in ev_c["calls"],
        "4c-CaseC-vfsOpen-fail-safe-fallback",
        f"opens={len(ev_c['opens'])} writes={len(ev_c['writes'])} closes={len(ev_c['closes'])}",
    )

    # 4c Case D: View_RawDPCProcess (0x4049FAA8) with COLDDATA+0x74 == 0 -> never calls 0x4051F210
    ev_d = run_raw_path_scenario(ram_post_bss, entry_va=0x4049FAA8, calib_ret=0, vfs_open_ret=0x1234, colddata_mode=0)
    check(
        ev_d["unmapped_fault"] is None
        and ev_d["sp_ok"]
        and ev_d["callee_saved_ok"]
        and not ev_d["hit_0x4051F210"]
        and not ev_d["hit_0x4051F76C"]
        and len(ev_d["opens"]) == 0
        and len(ev_d["writes"]) == 0
        and len(ev_d["closes"]) == 0,
        "4c-CaseD-View_RawDPCProcess-untouched-0-IO",
        f"hit_F210={ev_d['hit_0x4051F210']} hit_F76C={ev_d['hit_0x4051F76C']} opens={len(ev_d['opens'])}",
    )

    # 4c Case E: Defensive COLDDATA+0x74 == 3 -> Mode-3 footer & NULL deref @ 0x4051F648 NEVER reached!
    ev_e_cb = run_raw_path_scenario(ram_post_bss, entry_va=0x4049F0C8, calib_ret=0, vfs_open_ret=0x1234, colddata_mode=3)
    ev_e_dir = run_raw_path_scenario(ram_post_bss, entry_va=0x4051F210, calib_ret=0, vfs_open_ret=0x1234, colddata_mode=3)
    check(
        ev_e_cb["unmapped_fault"] is None
        and ev_e_dir["unmapped_fault"] is None
        and not ev_e_cb["hit_0x4051F648"]
        and not ev_e_dir["hit_0x4051F648"]
        and 0x402B390C not in ev_e_cb["calls"]
        and 0x402B390C not in ev_e_dir["calls"]
        and ev_e_dir["writes"] == [(0x1234, RAW_BUF_VA, 18_000_000)],
        "4c-CaseE-COLDDATA-3-blocks-Mode3-NULL-deref",
        f"hit_F648_cb={ev_e_cb['hit_0x4051F648']} hit_F648_dir={ev_e_dir['hit_0x4051F648']} writes_dir={len(ev_e_dir['writes'])}",
    )

    # 4c Unicorn Mutants: prove every RAW patch actually bites when reverted!
    # Mutant U1: revert RAW-4 (0x4051F450) to stock `mov r1, #1` -> hits VFP toggle + ClbtClacRawSnr
    ev_u1 = run_raw_path_scenario(
        ram_post_bss,
        entry_va=0x4049F0C8,
        ram_patches={0x4051F450: bytes.fromhex("0110a0e3")},
    )
    check(
        0x400BBF50 in ev_u1["calls"] and 0x4051E3A8 in ev_u1["calls"],
        "4c-mutant-U1-revert-RAW4-hits-ClbtClacRawSnr",
        f"VFP_hit={0x400BBF50 in ev_u1['calls']} Clbt_hit={0x4051E3A8 in ev_u1['calls']}",
    )

    # Mutant U2: revert RAW-3 (0x4051F254) to stock `ldrh r3, [r3, #0x74]` -> skips write when COLDDATA==0
    ev_u2 = run_raw_path_scenario(
        ram_post_bss,
        entry_va=0x4049F0C8,
        colddata_mode=0,
        ram_patches={0x4051F254: bytes.fromhex("b437d3e1")},
    )
    check(
        len(ev_u2["opens"]) == 0 and len(ev_u2["writes"]) == 0,
        "4c-mutant-U2-revert-RAW3-skips-write",
        f"opens={len(ev_u2['opens'])} writes={len(ev_u2['writes'])}",
    )

    # Mutant U3: revert RAW-5 (0x4051F604) to stock `ldrh r3, [r3, #0x74]` with COLDDATA==3 -> hits 0x402B390C & 0x4051F648
    ev_u3 = run_raw_path_scenario(
        ram_post_bss,
        entry_va=0x4051F210,
        colddata_mode=3,
        ram_patches={0x4051F604: bytes.fromhex("b437d3e1")},
    )
    check(
        0x402B390C in ev_u3["calls"] and ev_u3["hit_0x4051F648"],
        "4c-mutant-U3-revert-RAW5-hits-Mode3-NULL-deref",
        f"0x402B390C_hit={0x402B390C in ev_u3['calls']} hit_0x4051F648={ev_u3['hit_0x4051F648']}",
    )

    # =========================================================================
    # 5. Signed-data blob, t506_splice_signed.py, and T-507 raw12_to_dng.py
    # =========================================================================
    sd_disk = PINS["signed_data"][0].read_bytes()
    sd_rebuilt = cand[:T_OFF] + cand[T_OFF + 0x100 : T_OFF + 0x500]
    check(
        len(sd_rebuilt) == 165_795_178
        and sd_disk == sd_rebuilt
        and hashlib.sha256(sd_rebuilt).hexdigest() == PINS["signed_data"][2],
        "5-signed-data-exact-match",
        f"size={len(sd_rebuilt)} B sha256={hashlib.sha256(sd_rebuilt).hexdigest()[:16]}...",
    )

    # Independently verify owner_pub.pem SPKI DER/modulus & cross-check splicer source pins
    pub_info = parse_pem_rsa_spki(PINS["owner_pub"][0])
    splicer_src = PINS["splicer"][0].read_text("utf-8")
    pin_checks = [
        ("STOCK_SHA", PINS["stock"][2]),
        ("UNSIGNED_SHA", PINS["candidate"][2]),
        ("SIGNED_DATA_SHA", PINS["signed_data"][2]),
        ("OWNER_PUB_SHA", PINS["owner_pub"][2]),
        ("SPKI_DER_SHA", pub_info["der_sha256"]),
        ("MODULUS_SHA", pub_info["mod_sha256"]),
    ]
    pins_ok = all(re.search(rf'{k}\s*=\s*"{v}"', splicer_src) is not None for k, v in pin_checks)
    pins_ok = pins_ok and (pub_info["der_len"] == 294 and pub_info["mod_len"] == 256 and pub_info["e"] == 65537)
    check(pins_ok, "5-splicer-pins-match-fresh-der-and-hashes", f"e={pub_info['e']} mod={pub_info['mod_len']}B")

    # Run t506_splice_signed.py --self-test as subprocess
    sp = subprocess.run(
        [sys.executable, "-B", str(PINS["splicer"][0]), "--self-test"],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    check(
        sp.returncode == 0 and "VERDICT: PASS self-test" in sp.stdout,
        "5-splicer-self-test-subprocess",
        f"rc={sp.returncode}",
    )

    # Run raw12_to_dng.py selftest as subprocess
    st = subprocess.run(
        [sys.executable, "-B", str(PINS["raw12_to_dng"][0]), "selftest"],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    check(
        st.returncode == 0 and "PASS selftest" in st.stdout,
        "5-raw12-to-dng-selftest-subprocess",
        f"rc={st.returncode}",
    )

    # Run tests/t507-raw12-to-dng-test.py as subprocess
    t507 = subprocess.run(
        [sys.executable, "-B", str(PINS["t507_test"][0])],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    check(
        t507.returncode == 0 and "0 FAIL" in t507.stdout,
        "5-t507-test-suite-subprocess",
        f"rc={t507.returncode}",
    )

    # Independent fresh-code CLI audit of raw12_to_dng.py (temp dir only)
    with tempfile.TemporaryDirectory(prefix="t508_r2d_audit_") as td_s:
        td = Path(td_s)
        # Fresh-code 12-bit packer (independent of raw12_to_dng.py) matching 0x405B2F7C
        w, h = 32, 24
        pix = [(i * 37 + 11) & 0xFFF for i in range(w * h)]
        packed = bytearray((3 * w // 2) * h)
        for idx in range(0, len(pix), 2):
            p0, p1 = pix[idx], pix[idx + 1]
            o = (idx // 2) * 3
            packed[o] = p0 & 0xFF
            packed[o + 1] = ((p0 >> 8) & 0x0F) | ((p1 & 0x0F) << 4)
            packed[o + 2] = (p1 >> 4) & 0xFF
        raw_p = td / "audit.RAW"
        dng_p = td / "audit.dng"
        raw_p.write_bytes(bytes(packed))

        r_conv = subprocess.run(
            [
                sys.executable, "-B", str(PINS["raw12_to_dng"][0]),
                "convert", str(raw_p), "-o", str(dng_p),
                "--width", str(w), "--height", str(h), "--bits", "12", "--cfa", "RGGB",
            ],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        dng_raw = dng_p.read_bytes()
        parsed = fresh_parse_dng(dng_raw)
        tg = parsed["tags"]
        strip_off, strip_len = tg[273]["value"][0], tg[279]["value"][0]
        rec = list(struct.unpack(f"<{w * h}H", dng_raw[strip_off : strip_off + strip_len]))
        tags_ok = (
            r_conv.returncode == 0
            and parsed["order"] == sorted(parsed["order"])
            and parsed["next_ifd"] == 0
            and tg[33421]["type"] == 3 and tg[33421]["value"] == [2, 2]
            and tg[33422]["type"] == 1 and tg[33422]["value"] == [0, 1, 1, 2]
            and tg[50710]["type"] == 1 and tg[50710]["value"] == [0, 1, 2]
            and tg[50711]["type"] == 3 and tg[50711]["value"] == [1]
            and tg[50714]["type"] == 5
            and tg[50717]["type"] == 4 and tg[50717]["value"] == [4095]
            and tg[50719]["type"] == 5 and tg[50720]["type"] == 5
            and tg[50721]["type"] == 10 and tg[50721]["count"] == 9
            and tg[50728]["type"] == 5 and tg[50728]["count"] == 3
            and tg[50829]["type"] == 4 and tg[50829]["value"] == [0, 0, h, w]
            and strip_off + strip_len == len(dng_raw)
            and rec == pix
        )
        check(tags_ok, "5-r2d-fresh-dng-tags-and-pixels", f"size={len(dng_raw)} B, {w}x{h} exact")

        # Overwrite refusal without --force
        r_ov = subprocess.run(
            [
                sys.executable, "-B", str(PINS["raw12_to_dng"][0]),
                "convert", str(raw_p), "-o", str(dng_p),
                "--width", str(w), "--height", str(h),
            ],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        check(r_ov.returncode != 0, "5-r2d-refuses-overwrite-without-force", f"rc={r_ov.returncode}")

        # 18,000,000 B (4000x3000 12-bit) inspect candidate ranking check
        raw18_p = td / "shot_18mb.RAW"
        raw18_p.write_bytes(b"\x00" * 18_000_000)
        r_ins18 = subprocess.run(
            [sys.executable, "-B", str(PINS["raw12_to_dng"][0]), "inspect", str(raw18_p)],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        check(
            r_ins18.returncode == 0 and "1. 4000x3000  stride=6000  aspect=4:3 exact" in r_ins18.stdout,
            "5-r2d-inspect-18MB-ranks-4000x3000-first",
        )

    print("=" * 78)
    print(f"SUMMARY: {PASS} PASS, {FAIL} FAIL")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
