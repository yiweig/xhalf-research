#!/usr/bin/env python3
"""T-275 - does any held APP loader copy the APP image's trailing block to 0x3F000000?

Read-only, offline.  Verifies every pinned input (hash + size) before decoding a
word.  Writes nothing.  Deterministic: two runs produce byte-identical output.

Question (falsifiable)
----------------------
Does the held first stage / updater (`updater_0x000200-0x0A2C00.bin`) - or any
other held loader - contain code that copies a region at or near the APP image's
end (or a header-described section) to `0x3F000000`?  Or does the APP's
container/header carry a section descriptor naming that block?

Checks
------
C1  updater materialisations of `0x3F00xxxx`, and every writer/copy into
    `[0x3F000000, 0x3F010000)` with source and length resolved.
C2  the updater's image-load path: where it places an image and what it does
    after the load and before the jump.
C3  the APP container/component header: any field describing a trailing
    section, its size (`0x674`/`0x800`) or a destination.
C4  version consistency of the `-0x800` / `-0x780` block placement.

Conventions
-----------
`VA = 0x40000000 + slice_offset` is the PROVISIONAL link mapping (not a
physical address).  Container offsets are absolute file offsets.  Every range
is end-exclusive `[start, end)`.

Usage
-----
    python3 -I scripts/disassembly/t275_loader_copy.py
    python3 -I scripts/disassembly/t275_loader_copy.py --summary
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys
from collections import deque

# ---------------------------------------------------------------------------
# IMPORTANT: `python3 -I` removes the script directory from sys.path.  Resolve
# the repository root from __file__ and import the shared library explicitly.
# ---------------------------------------------------------------------------

def _find_repo_root(start: str) -> str:
    cur = os.path.abspath(start)
    while True:
        if (
            os.path.isfile(os.path.join(cur, "AGENTS.md"))
            and os.path.isfile(os.path.join(cur, "scripts", "analysis", "xhalf.py"))
        ):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            raise SystemExit("cannot locate the repository root from %r" % start)
        cur = parent


REPO_ROOT = _find_repo_root(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts", "analysis"))

import xhalf  # noqa: E402

import capstone  # noqa: E402
from capstone import (  # noqa: E402
    CS_ARCH_ARM,
    CS_MODE_ARM,
    CS_MODE_LITTLE_ENDIAN,
    Cs,
)
from capstone.arm import (  # noqa: E402
    ARM_CC_AL,
    ARM_CC_INVALID,
    ARM_INS_ADD,
    ARM_INS_AND,
    ARM_INS_B,
    ARM_INS_BIC,
    ARM_INS_BL,
    ARM_INS_BLX,
    ARM_INS_BX,
    ARM_INS_LDM,
    ARM_INS_LDR,
    ARM_INS_LDRB,
    ARM_INS_LDRD,
    ARM_INS_LDRH,
    ARM_INS_MOV,
    ARM_INS_MOVT,
    ARM_INS_MOVW,
    ARM_INS_MVN,
    ARM_INS_ORR,
    ARM_INS_POP,
    ARM_INS_RSB,
    ARM_INS_STM,
    ARM_INS_STR,
    ARM_INS_STRB,
    ARM_INS_STRD,
    ARM_INS_STRH,
    ARM_INS_SUB,
    ARM_OP_IMM,
    ARM_OP_MEM,
    ARM_OP_REG,
    ARM_REG_PC,
    ARM_REG_R0,
)

# ---------------------------------------------------------------------------
# Provenance pins
# ---------------------------------------------------------------------------

BASE = xhalf.VA_BASE  # 0x40000000, PROVISIONAL link mapping
SLICE_BYTES = b""  # set in main() after the hash gate; read-only in-memory view
UPD_SIZE_EXPECTED = 666112

UPD_RELPATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SHA256 = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_RELPATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400

# version -> (path, file size, sha256, expected block offset in component)
CONTAINERS = {
    "1.01": (
        "firmware/original/1.01/FPUPDATE.DAT",
        0x9ABCE8A,
        "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d",
        0xD77A00,
    ),
    "1.20": (
        "firmware/original/1.20/FPUPDATE.DAT",
        0x9C2478A,
        "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9",
        0xD7EE80,
    ),
    "1.30": (
        "firmware/original/1.30/FPUPDATE.DAT",
        0x9C0CE6A,
        "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b",
        0xD87400,
    ),
    "2.00": (
        "firmware/original/2.00/FPUPDATE.DAT",
        0x9E1D66A,
        "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
        0xE37C00,
    ),
}

BLOCK_SIZE = 0x674
BLOCK_SHA256 = "d84750d2654065b9908e6d7651af2bc1aa9ac517e7561b563e5cb97008b79a6b"

ZIMAGE_RANGE = (0x82C3D20, 0x84C0D90)
ZIMAGE_SHA256 = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMAGE_GZIP_AT = 0x3193  # gzip member offset inside the zImage (T-013/T-104)
SQUASHFS_RANGE = (0x86C3D20, 0x8FD2820)
SQUASHFS_SHA256 = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"

WINDOW_LO, WINDOW_HI = 0x3F000000, 0x3F010000
CONTENT_LO, CONTENT_HI = 0x3F000000, 0x3F004000  # 0x200 header + 0x3E00 payload

HELPER_MEMCPY = 0x400881B4
HELPER_MEMSET = 0x40088230
HELPER_DMA = 0x40068ED0
HELPERS = {HELPER_MEMCPY: "memcpy", HELPER_MEMSET: "memset", HELPER_DMA: "dma_memop"}

# ---------------------------------------------------------------------------
# Check harness
# ---------------------------------------------------------------------------

RESULTS: list[tuple[str, str, bool, str]] = []


def check(cid: str, desc: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((cid, desc, bool(ok), detail))
    return bool(ok)


def _hex(value: int) -> str:
    return "0x%08X" % (value & 0xFFFFFFFF)


# ---------------------------------------------------------------------------
# Raw-word decoders (independent of capstone; capstone is the second decoder)
# ---------------------------------------------------------------------------


def rotated_immediate(word: int):
    """A32 data-processing immediate (bits 27:26 == 00, I == 1).

    MOVW/MOVT share bits 27:26 == 00 / I == 1 (bit 24 is the DPI opcode's high
    bit, so it is *not* a discriminator); they are excluded by their exact
    bits 27:20 pattern and decoded by :func:`mov16`.
    """
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x0:
        return None
    if ((word >> 25) & 0x1) != 0x1:
        return None
    # MOVW/MOVT occupy bits 27:20 = 0011_0000 / 0011_0100 and must not be
    # decoded as a rotated data-processing immediate.
    if ((word >> 24) & 0xF) == 0x3 and ((word >> 20) & 0xF) in (0x0, 0x4):
        return None
    imm8 = word & 0xFF
    rot = (word >> 8) & 0xF
    if rot == 0:
        return imm8
    value = (imm8 >> (2 * rot)) | ((imm8 << (32 - 2 * rot)) & 0xFFFFFFFF)
    return value & 0xFFFFFFFF


def mov16(word: int):
    """MOVW/MOVT -> (kind, Rd, imm16), else None."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 24) & 0xF) != 0x3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    rd = (word >> 12) & 0xF
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return ("movw" if op == 0x0 else "movt", rd, imm16)


def ldr_literal(word: int, va: int, size: int):
    """LDR-literal (word form, P=1 W=0 L=1 Rn=PC, both U) -> (Rt, pool_va)."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0x1:
        return None
    if (word >> 25) & 0x1:
        return None
    if not ((word >> 24) & 0x1):
        return None
    if (word >> 22) & 0x1:
        return None
    if (word >> 21) & 0x1:
        return None
    if not ((word >> 20) & 0x1):
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    pool = va + 8 + (imm if (word >> 23) & 0x1 else -imm)
    if not (BASE <= pool <= BASE + size - 4):
        return None
    return rt, pool


def reg_index(reg) -> int | None:
    idx = reg - ARM_REG_R0
    return idx if 0 <= idx < 16 else None


# ---------------------------------------------------------------------------
# Container helpers
# ---------------------------------------------------------------------------


def read_u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def container_scan(version: str, block: bytes) -> dict:
    path, expect_size, expect_sha, _ = CONTAINERS[version]
    with open(os.path.join(REPO_ROOT, path), "rb") as handle:
        data = handle.read()
    info = {
        "version": version,
        "size": len(data),
        "sha256": sha256(data),
        "size_ok": len(data) == expect_size,
        "sha_ok": sha256(data) == expect_sha,
        "upd_window_sha": sha256(data[0x200:0xA2C00]),
    }
    if not (info["size_ok"] and info["sha_ok"]):
        return info

    app_start = read_u32(data, 0x1C)
    hdr3 = read_u32(data, 0x24)
    dram = read_u32(data, 0x28)
    end = read_u32(data, 0x10)
    info.update(
        {
            "app_start": app_start,
            "hdr3": hdr3,
            "drampar": dram,
            "content_end": end,
            "fields": [read_u32(data, o) for o in (0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28, 0x1FC)],
            "block_count": data.count(block),
            "block_in_hdr3": data.count(block, app_start, hdr3),
        }
    )
    idx = data.find(block)
    info["block_off"] = idx
    if idx >= 0 and app_start <= idx < hdr3:
        info["block_delta_start"] = idx - app_start
        info["hdr3_minus_block"] = hdr3 - idx
    # APP-side words needed for C2/C4 (read in place; nothing extracted)
    def words(off: int, n: int):
        return [read_u32(data, app_start + off + 4 * i) for i in range(n)]

    info["app_words"] = {
        "0x200": words(0x200, 12),
        "0x338": words(0x338, 5),
        "0x3B4": words(0x3B4, 1),
        "0x5F0": words(0x5F0, 20),
        "0x7A4": words(0x7A4, 13),
    }
    info["header_pad_zero"] = all(
        data[o] == 0 for o in range(0x2C, 0x1FC)
    )
    # HDR3 structure
    count = read_u32(data, hdr3 + 0x10)
    info["hdr3_count"] = count
    anomalies = []
    for i in range(count):
        rec = data[hdr3 + 0x20 + i * 0x70 : hdr3 + 0x20 + (i + 1) * 0x70]
        zero = rec.find(b"\0")
        if zero < 0:
            anomalies.append((i, [("no-nul", 0)]))
        else:
            nonzero_tail = [(o, rec[o]) for o in range(zero + 1, 0x70) if rec[o]]
            if nonzero_tail:
                anomalies.append((i, nonzero_tail))
    info["hdr3_anomalies"] = anomalies
    # region scan for "descriptor-like" values
    regions = {
        "header": (0x000, 0x200),
        "hdr1": (0xA2C00, 0xA3C00),
        "hdr2": (0xA3C00, 0xA3D20),
        "hdr3": (hdr3, dram),
        "drampar": (dram, end),
        "trailer": (end, len(data)),
    }
    watch = [
        0x674,
        0x800,
        0x780,
        0xE37C00,
        0x40E37C00,
        0xE38400,
        0x40E38400,
        0x3F000674,
        0x3F000000,
    ]
    hits = {}
    for name, (a, b) in regions.items():
        for value in watch:
            found = [
                a + o
                for o in range(0, (b - a) - 3, 4)
                if read_u32(data, a + o) == value
            ]
            if found:
                hits.setdefault(value, []).extend((name, off) for off in found)
    info["descriptor_hits"] = hits
    info["drampar_block"] = data[dram:end]
    info["trailer"] = data[end:]
    info["app_tail_nonblock"] = data[app_start + idx + BLOCK_SIZE : hdr3] if idx >= 0 else b""
    del data
    return info


# ---------------------------------------------------------------------------
# Capstone instruction map
# ---------------------------------------------------------------------------


def build_ins_map(blob: bytes):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    ins = {}
    for off in range(0, len(blob) - 3, 4):
        for item in md.disasm(blob[off : off + 4], BASE + off):
            if item.size == 4:
                ins[item.address] = item
    return ins


def dest_reg(item) -> int | None:
    if not item.operands:
        return None
    op = item.operands[0]
    if op.type != ARM_OP_REG:
        return None
    return reg_index(op.reg)


BAND_LO = WINDOW_LO - 0x2000
BAND_HI = WINDOW_HI + 0x2000
OPAQUE = -1  # tracked but provably outside the interesting band


def _normalise(value):
    if value is None:
        return None
    value &= 0xFFFFFFFF
    return value if BAND_LO <= value < BAND_HI else OPAQUE


def mem_ea(item, regs):
    """Yield (index, effective address) for each memory operand with a tracked base."""
    for index, op in enumerate(item.operands):
        if op.type != ARM_OP_MEM:
            continue
        base = reg_index(op.mem.base)
        if base is None or regs[base] is None or regs[base] == OPAQUE:
            continue
        value = regs[base]
        if op.mem.index != 0:
            # register-offset forms are reported as unresolved (blind spot)
            continue
        yield index, (value + op.mem.disp) & 0xFFFFFFFF


STORE_IDS = {
    ARM_INS_STR,
    ARM_INS_STRB,
    ARM_INS_STRH,
    ARM_INS_STRD,
    ARM_INS_STM,
}


def thumb_mov16(blob: bytes, off: int):
    """Thumb-2 MOVW/MOVT (T3/T1) at a halfword-aligned offset -> (kind,Rd,imm16)."""
    if off + 4 > len(blob):
        return None
    h1, h2 = struct.unpack_from("<HH", blob, off)
    if (h1 & 0xFB00) != 0xF200:
        return None
    op = (h1 >> 4) & 0xF
    if op not in (0x4, 0xC):
        return None
    if h2 & 0x8000:
        return None
    i = (h1 >> 10) & 0x1
    imm4 = h1 & 0xF
    imm3 = (h2 >> 12) & 0x7
    rd = (h2 >> 8) & 0xF
    imm8 = h2 & 0xFF
    return ("movw" if op == 0x4 else "movt", rd, (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8)


def thumb_window_pairs(blob: bytes, span: int = 0x20):
    """Thumb-2 MOVW/MOVT pairs (same Rd, opposite kind, within `span` bytes)."""
    sites = []
    for off in range(0, len(blob) - 3, 2):
        m16 = thumb_mov16(blob, off)
        if m16 is not None and m16[1] != 15:
            sites.append((BASE + off, m16[0], m16[1], m16[2]))
    pairs = set()
    for index, first in enumerate(sites):
        for second in sites[index + 1 :]:
            if second[0] - first[0] > span:
                break
            if first[1] == second[1] or first[2] != second[2]:
                continue
            if first[1] == "movw":
                value = first[3] | (second[3] << 16)
                site = first[0]
            else:
                value = second[3] | (first[3] << 16)
                site = second[0]
            if WINDOW_LO <= value < WINDOW_HI:
                pairs.add((site, first[2], value))
    return sorted(pairs), len(sites)


def window_materialisations(blob: bytes):
    """Enumerate A32 immediate / MOVW-MOVT / LDR-literal materialisations.

    A MOVW/MOVT pair is accepted when both halves have the same Rd, opposite
    kinds and lie within 0x40 bytes of each other (compilers may interleave one
    unrelated instruction between the halves).  The reported site is the MOVW
    half.  A bounded Thumb-2 pair scan is a separate cross-check.
    """
    dpi = []
    m16_sites = []
    literals = {}
    size = len(blob)
    for off in range(0, size - 3, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        va = BASE + off
        m16 = mov16(word)
        if m16 is not None:
            if m16[1] != 15:
                m16_sites.append((va, m16[0], m16[1], m16[2]))
            continue
        value = rotated_immediate(word)
        if value is not None and WINDOW_LO <= value < WINDOW_HI:
            rd = (word >> 12) & 0xF
            if rd != 15:
                dpi.append((va, rd, value, (word >> 21) & 0xF))
        lit = ldr_literal(word, va, size)
        if lit is not None:
            rt, pool = lit
            pool_value = struct.unpack_from("<I", blob, pool - BASE)[0]
            if WINDOW_LO <= pool_value < WINDOW_HI:
                literals.setdefault(pool_value, []).append((va, rt, pool))
    pairs = set()
    for index, first in enumerate(m16_sites):
        for second in m16_sites[index + 1 :]:
            if second[0] - first[0] > 0x40:
                break
            if first[1] == second[1] or first[2] != second[2]:
                continue
            if first[1] == "movw":
                value = first[3] | (second[3] << 16)
                site = first[0]
            else:
                value = second[3] | (first[3] << 16)
                site = second[0]
            if WINDOW_LO <= value < WINDOW_HI:
                pairs.add((site, first[2], value))
    return dpi, sorted(pairs), {k: sorted(v) for k, v in sorted(literals.items())}, len(m16_sites)


def materialised_forms(blob: bytes, value: int):
    """Every immediate/pair/literal/raw-word encoding of `value` in the slice."""
    forms = []
    size = len(blob)
    for off in range(0, size - 3, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        va = BASE + off
        m16 = mov16(word)
        if m16 is not None and m16[2] == (value & 0xFFFF):
            forms.append(("mov16:" + m16[0], va))
        if rotated_immediate(word) == value:
            forms.append(("dpi-imm", va))
        lit = ldr_literal(word, va, size)
        if lit is not None:
            pool_value = struct.unpack_from("<I", blob, lit[1] - BASE)[0]
            if pool_value == value:
                forms.append(("ldr-lit", va))
        if word == value:
            forms.append(("raw-word", va))
    return forms


def walk_window(ins, seeds):
    """Bounded forward walk from each seed; return (accesses, steps, states).

    Registers are tracked as exact 32-bit values where an instruction writes a
    known value (mov/movw/movt/mvn, ldr-literal, add/sub/orr/and/bic/rsb with
    immediate).  Conditional instructions update the destination
    unconditionally (over-approximation) and branch both ways.  Stops at
    bx/blx, ldm/pop pc.  Values outside a window-sized band collapse to OPAQUE
    and loop back-edges are not followed, which makes the state finite; both
    are documented limitations of the census.
    """
    queue = deque()
    seen = set()
    dropped_backedges = 0
    for va, rd, value in seeds:
        state = [None] * 16
        state[rd] = _normalise(value)
        key = (va, tuple(state))
        queue.append(key)
        seen.add(key)
    accesses = set()
    steps = 0
    while queue and steps < 200000:
        va, state_tuple = queue.popleft()
        steps += 1
        item = ins.get(va)
        if item is None:
            continue
        regs = list(state_tuple)
        for _index, ea in mem_ea(item, regs):
            if WINDOW_LO <= ea < WINDOW_HI:
                accesses.add((va, item.mnemonic, item.op_str, ea))
        rd = dest_reg(item)
        if rd is not None:
            value = None
            mnemonic = item.mnemonic
            base_id = item.id
            if base_id in (ARM_INS_MOV, ARM_INS_MOVW) and len(item.operands) > 1:
                op = item.operands[1]
                if op.type == ARM_OP_IMM:
                    value = op.imm & 0xFFFFFFFF
            elif base_id == ARM_INS_MVN and len(item.operands) > 1:
                op = item.operands[1]
                if op.type == ARM_OP_IMM:
                    value = (~op.imm) & 0xFFFFFFFF
            elif base_id == ARM_INS_MOVT and len(item.operands) > 1:
                op = item.operands[1]
                if op.type == ARM_OP_IMM and regs[rd] is not None:
                    value = (regs[rd] & 0xFFFF) | ((op.imm & 0xFFFF) << 16)
            elif base_id in (ARM_INS_LDR, ARM_INS_LDRB, ARM_INS_LDRH, ARM_INS_LDRD):
                if (
                    len(item.operands) > 1
                    and item.operands[1].type == ARM_OP_MEM
                    and item.operands[1].mem.base == ARM_REG_PC
                ):
                    pool = va + 8 + item.operands[1].mem.disp
                    if BASE <= pool <= BASE + len(SLICE_BYTES) - 4:
                        value = struct.unpack_from("<I", SLICE_BYTES, pool - BASE)[0]
            elif base_id in (ARM_INS_ADD, ARM_INS_SUB, ARM_INS_ORR, ARM_INS_AND, ARM_INS_BIC, ARM_INS_RSB):
                if len(item.operands) > 2:
                    src, imm = item.operands[1], item.operands[2]
                    if src.type == ARM_OP_REG and reg_index(src.reg) is not None and imm.type == ARM_OP_IMM:
                        a = regs[reg_index(src.reg)]
                        if a == OPAQUE:
                            value = OPAQUE
                        elif a is not None:
                            b = imm.imm
                            if base_id == ARM_INS_ADD:
                                value = a + b
                            elif base_id == ARM_INS_SUB:
                                value = a - b
                            elif base_id == ARM_INS_ORR:
                                value = a | b
                            elif base_id == ARM_INS_AND:
                                value = a & b
                            elif base_id == ARM_INS_BIC:
                                value = a & (~b & 0xFFFFFFFF)
                            else:
                                value = b - a
                            value &= 0xFFFFFFFF
            regs[rd] = _normalise(value)
        successors = []
        target = None
        if item.operands and item.operands[0].type == ARM_OP_IMM and item.id in (ARM_INS_B, ARM_INS_BL):
            target = item.operands[0].imm
        if item.id in (ARM_INS_BX, ARM_INS_BLX) or (
            item.id in (ARM_INS_LDM, ARM_INS_POP) and "pc" in item.op_str
        ):
            successors = []
        elif item.id == ARM_INS_B:
            successors = [target] if target is not None else []
        elif item.id == ARM_INS_BL:
            successors = [va + 4] + ([target] if target is not None else [])
        else:
            successors = [va + 4]
            if item.cc not in (ARM_CC_AL, ARM_CC_INVALID) and target is not None:
                successors.append(target)
        for nxt in successors:
            if nxt is None or nxt not in ins:
                continue
            if nxt <= va:
                # Loop back-edge: traversed once from the entry side only.
                # Documented limitation (see report); dropping the back-edge is
                # what keeps the abstract state finite.
                dropped_backedges += 1
                continue
            key = (nxt, tuple(regs))
            if key not in seen:
                seen.add(key)
                queue.append(key)
    return accesses, steps, len(seen), dropped_backedges


def resolve_reg_before(ins, va: int, reg: int, back: int = 24):
    """Best-effort static value of `reg` immediately before `va`.

    Returns (value_or_None, how, site).  Stops at an intervening BL/BLX (the
    callee clobbers r0-r3) so an unrelated call's result is never reported as a
    resolved argument.
    """
    for step in range(1, back + 1):
        site = va - 4 * step
        item = ins.get(site)
        if item is None:
            continue
        if item.id in (ARM_INS_BL, ARM_INS_BLX):
            return None, "call-boundary", site
        rd = dest_reg(item)
        if rd != reg:
            continue
        base_id = item.id
        ops = item.operands
        if base_id in (ARM_INS_MOV, ARM_INS_MOVW) and len(ops) > 1:
            if ops[1].type == ARM_OP_IMM:
                return ops[1].imm & 0xFFFFFFFF, item.mnemonic, site
            return None, item.mnemonic + "-reg", site
        if base_id == ARM_INS_MVN and len(ops) > 1 and ops[1].type == ARM_OP_IMM:
            return (~ops[1].imm) & 0xFFFFFFFF, "mvn", site
        if base_id in (ARM_INS_LDR, ARM_INS_LDRB, ARM_INS_LDRH) and len(ops) > 1:
            if ops[1].type == ARM_OP_MEM and ops[1].mem.base == ARM_REG_PC:
                pool = site + 8 + ops[1].mem.disp
                if BASE <= pool <= BASE + len(SLICE_BYTES) - 4:
                    return struct.unpack_from("<I", SLICE_BYTES, pool - BASE)[0], "ldr-lit", site
            return None, "ldr", site
        if base_id in (ARM_INS_ADD, ARM_INS_SUB, ARM_INS_ORR, ARM_INS_AND, ARM_INS_BIC, ARM_INS_RSB):
            if len(ops) > 2 and ops[1].type == ARM_OP_REG and ops[2].type == ARM_OP_IMM:
                src = reg_index(ops[1].reg)
                if src is not None:
                    value, how, srcsite = resolve_reg_before(ins, site, src, back)
                    if value is not None:
                        b = ops[2].imm
                        if base_id == ARM_INS_ADD:
                            value = value + b
                        elif base_id == ARM_INS_SUB:
                            value = value - b
                        elif base_id == ARM_INS_ORR:
                            value = value | b
                        elif base_id == ARM_INS_AND:
                            value = value & b
                        elif base_id == ARM_INS_BIC:
                            value = value & (~b & 0xFFFFFFFF)
                        else:
                            value = b - value
                        return value & 0xFFFFFFFF, "%s(%s)" % (item.mnemonic, how), site
            return None, item.mnemonic, site
        return None, item.mnemonic, site
    return None, "none", None


def helper_call_census(ins):
    """All calls that land on a known copy helper, with r0 resolved when possible."""
    rows = []
    for va in sorted(ins):
        item = ins[va]
        if item.id not in (ARM_INS_BL, ARM_INS_BLX, ARM_INS_B):
            continue
        if not item.operands:
            continue
        helper = None
        how_call = ""
        op = item.operands[0]
        if op.type == ARM_OP_IMM and op.imm in HELPERS:
            helper = op.imm
            how_call = "direct"
        elif op.type == ARM_OP_REG and item.id in (ARM_INS_BL, ARM_INS_BLX):
            call_reg = reg_index(op.reg)
            value, how, site = (
                resolve_reg_before(ins, va, call_reg, back=12)
                if call_reg is not None
                else (None, "no-reg", None)
            )
            if value in HELPERS:
                helper = value
                how_call = "indirect(%s)" % how
        if helper is None:
            continue
        dest, how_dest, site_dest = resolve_reg_before(ins, va, 0)
        rows.append(
            {
                "site": va,
                "helper": HELPERS[helper],
                "how_call": how_call,
                "dest": dest,
                "how_dest": how_dest,
                "dest_site": site_dest,
                "mnemonic": item.mnemonic,
                "op_str": item.op_str,
            }
        )
    return rows


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    global ins_bytes
    summary = "--summary" in argv
    print("T-275 loader-copy census")
    print("address convention: VA = 0x%08X + slice_offset (PROVISIONAL link mapping)" % BASE)
    print("every range is end-exclusive [start, end)")

    # -- inputs ------------------------------------------------------------
    print("\n== inputs ==")
    app = xhalf.load_slice("app")
    upd = xhalf.load_slice("upd")
    app_blob = app._blob()
    upd_blob = upd._blob()
    global SLICE_BYTES
    SLICE_BYTES = upd_blob
    def w(off: int) -> int:
        return struct.unpack_from("<I", upd_blob, off)[0]
    check("C0a", "APP slice hash/size verified", app.is_verified,
          "%s %d B %s" % (APP_RELPATH, app.size, app.sha256))
    check("C0b", "UPD slice hash/size verified", upd.is_verified,
          "%s %d B %s" % (UPD_RELPATH, upd.size, upd.sha256))
    check("C0c", "capstone is the second decoder (raw masks first)",
          True, "capstone %s" % capstone.__version__)

    # fail-closed control: a wrong pin must raise before analysis
    try:
        xhalf.Slice(
            os.path.join(REPO_ROOT, UPD_RELPATH),
            expected_sha256="0" * 64,
            expected_size=UPD_SIZE_EXPECTED,
        ).verify()
        fail_closed = False
    except xhalf.ArtifactError:
        fail_closed = True
    check("C0d", "fail-closed gate rejects a wrong slice hash", fail_closed)

    # -- instruction mode / entry -----------------------------------------
    vec = [struct.unpack_from("<I", upd_blob, 4 * i)[0] for i in range(8)]
    check(
        "C0e",
        "UPD exception vector is an A32/LE branch table (7 B words + FIQ stub)",
        vec[:7]
        == [
            0xEA0000CE,
            0xEA00008F,
            0xEA000092,
            0xEA000099,
            0xEA00009C,
            0xEA0000A0,
            0xEA0000B9,
        ]
        and vec[7] == 0xE24EE004,
        " ".join("%08X" % w for w in vec),
    )
    check(
        "C0f",
        "vector word 0 branches to 0x40000340 (xhalf.branch_target)",
        xhalf.branch_target(vec[0], BASE) == 0x40000340,
        "target " + _hex(xhalf.branch_target(vec[0], BASE)),
    )
    check(
        "C0g",
        "reset handler reads MPIDR (mrc p15,0,r1,c0,c0,5) and sets VBAR=0x40000000",
        struct.unpack_from("<I", upd_blob, 0x3C0)[0] == 0xEE100FB0
        and struct.unpack_from("<I", upd_blob, 0x3B0)[0] == 0xE3003000
        and struct.unpack_from("<I", upd_blob, 0x3B4)[0] == 0xE3443000
        and struct.unpack_from("<I", upd_blob, 0x3B8)[0] == 0xEE0C3F10,
        "words 0x400003B0..BC and 0x400003C0 re-read",
    )

    # The updater window is byte-identical in all four containers, so the 2.00
    # updater slice covers every held first stage (re-verified here, not cited).
    windows = {}
    for version in CONTAINERS:
        path = os.path.join(REPO_ROOT, CONTAINERS[version][0])
        with open(path, "rb") as handle:
            handle.seek(0x200)
            windows[version] = sha256(handle.read(0xA2C00 - 0x200))
    check(
        "C0h",
        "the updater window [0x200,0xA2C00) is byte-identical in all four containers (= the pinned 2.00 slice)",
        set(windows.values()) == {UPD_SHA256},
        " ".join("%s:%s" % (v, windows[v][:8]) for v in CONTAINERS),
    )

    ins = build_ins_map(upd_blob)

    # -- C1: materialisations ---------------------------------------------
    print("\n== C1: updater materialisations and writers into the window ==")
    dpi, pairs, literals, m16_count = window_materialisations(upd_blob)
    dpi_sites = [row[0] for row in dpi]
    expected_dpi = [
        0x40001348,
        0x4000F1F4,
        0x4000F21C,
        0x4000F228,
        0x4006DEC8,
        0x40070CA0,
        0x40071DB8,
        0x4007EBDC,
        0x4007EBE0,
        0x40081968,
        0x40081F00,
        0x40081F70,
    ]
    check(
        "C1a",
        "exactly 12 rotated-immediate materialisations in [0x3F000000,0x3F010000)",
        dpi_sites == expected_dpi,
        "sites " + " ".join(_hex(v) for v in dpi_sites),
    )
    dpi_detail = {va: (rd, value, op) for va, rd, value, op in dpi}
    expected_ops = {
        0x40001348: 4,   # add r0,r4,#0x3F000000
        0x4000F1F4: 0xD,  # mov r0,#0x3F000000
        0x4000F21C: 0xD,  # movlt r3,#0x3F000000
        0x4000F228: 0xD,  # mov r3,#0x3F000000
        0x4006DEC8: 0xD,  # moveq r4,#0x3F000000
        0x40070CA0: 0xD,  # mov r1,#0x3F000000
        0x40071DB8: 0xD,  # mov r2,#0x3F000000
        0x4007EBDC: 0xA,  # cmp r5,#0x3F000000
        0x4007EBE0: 0xD,  # movlo r5,#0x3F000000
        0x40081968: 0x3,  # rsb r1,r5,#0x3F000000
        0x40081F00: 0xA,  # cmp r0,#0x3F000000
        0x40081F70: 0xA,  # cmp r0,#0x3F000000
    }
    check(
        "C1b",
        "each 0x3F000000 materialisation has the expected ALU opcode (three are write bases, the rest are compares/clamps)",
        {va: dpi_detail[va][2] for va in dpi_detail} == expected_ops,
        "opcodes " + " ".join("%s:%X" % (_hex(v), dpi_detail[v][2]) for v in expected_dpi),
    )
    expected_dpi_words = {
        0x40001348: 0xE284043F,
        0x4000F1F4: 0xE3A0043F,
        0x4000F21C: 0xB3A0343F,
        0x4000F228: 0xE3A0343F,
        0x4006DEC8: 0x03A0443F,
        0x40070CA0: 0xE3A0143F,
        0x40071DB8: 0xE3A0243F,
        0x4007EBDC: 0xE355043F,
        0x4007EBE0: 0x33A0543F,
        0x40081968: 0xE265143F,
        0x40081F00: 0xE350043F,
        0x40081F70: 0xE350043F,
    }
    check(
        "C1a2",
        "the exact raw word at each of the 12 window materialisations",
        {va: struct.unpack_from("<I", upd_blob, va - BASE)[0] for va in expected_dpi}
        == expected_dpi_words,
        " ".join("%s:%08X" % (_hex(va), w(va - BASE)) for va in sorted(expected_dpi)),
    )
    check(
        "C1b2",
        "the three non-write materialisations are clock-register masks (not addresses)",
        w(0x07348C) == 0xE0045005   # and r5,r4,r5
        and w(0x07349C) == 0xE5834048  # str r4,[r3,#0x48]
        and w(0x073488) == 0xE59F3018
        and w(0x073488 + 8 + 0x18) == 0x10004000
        and w(0x073750) == 0xE3A04201  # mov r4,#0x10000000
        and w(0x073768) == 0xE1C33006  # bic r3,r3,r6
        and w(0x073770) == 0xE5846180,  # str r6,[r4,#0x180]
        "0x40073488..9C and 0x40073750..70 re-read",
    )
    check(
        "C1c",
        "zero A32 MOVW/MOVT pairs (within 0x40 bytes, same Rd) build a value in the window",
        pairs == [],
        "%d mov16 site(s), %d window pair(s)" % (m16_count, len(pairs)),
    )
    # positive control for the pair matcher
    control = b"".join(
        struct.pack("<I", w) for w in (0xE3000000, 0xE3430F00)  # movw r0,#0; movt r0,#0x3F00
    )
    c_dpi, c_pairs, c_lits, _c16 = window_materialisations(control)
    check(
        "C1c2",
        "pair-matcher positive control detects a synthetic movw/movt 0x3F000000",
        c_pairs == [(BASE, 0, 0x3F000000)],
        "control pairs %s" % c_pairs,
    )
    thumb_pairs, thumb_sites = thumb_window_pairs(upd_blob)
    ctrl = b"\x40\xf2\x00\x00\xc3\xf6\x00\x70"  # movw r0,#0 ; movt r0,#0x3F00 (Thumb)
    check(
        "C1c3",
        "bounded Thumb-2 MOVW/MOVT pair scan finds no window value (synthetic pair detected)",
        thumb_pairs == []
        and thumb_mov16(ctrl, 0) == ("movw", 0, 0)
        and thumb_mov16(ctrl, 4) == ("movt", 0, 0x3F00),
        "%d halfword mov16 site(s); %d window pair(s)" % (thumb_sites, len(thumb_pairs)),
    )
    check(
        "C1d",
        "literal-pool values in the window: 0x3F000000 has 0 refs, 0x3F000200 has 20, 0x3F00D000 has 3",
        sorted(literals)
        == [
            0x3F000200,
            0x3F004000,
            0x3F00404A,
            0x3F0043FC,
            0x3F004410,
            0x3F004FBC,
            0x3F004FFC,
            0x3F00D000,
            0x3F00F800,
            0x3F00FC10,
            0x3F00FC1F,
        ]
        and len(literals.get(0x3F000200, [])) == 20
        and len(literals.get(0x3F00D000, [])) == 3
        and 0x3F000000 not in literals,
        "; ".join("%s:%d" % (_hex(k), len(v)) for k, v in literals.items()),
    )
    absent_values = [
        0x674,
        0xE37C00,
        0xE38400,
        0x40E37C00,
        0x40E38400,
        0x8FE3D20,
        0x9E1C120,
        0x9E1D16A,
        0x9E1CA70,
    ]
    # Materialisation census uses only the three self-consistent A32 encodings
    # plus an aligned raw-word scan.  Capstone's linear decode of data islands
    # is deliberately NOT used as a materialisation source (a data word can
    # decode as `mov rX,#0x674` without being code).
    absent_hits = {}
    for value in absent_values:
        forms = materialised_forms(upd_blob, value)
        if forms:
            absent_hits[value] = forms
    check(
        "C1e",
        "no A32 immediate/pair/literal/raw-word encoding in the UPD equals 0x674 / 0xE37C00 / 0xE38400 / APP container offsets",
        absent_hits == {},
        "hits %s" % (absent_hits or "none"),
    )
    check(
        "C1e2",
        "the 0x674 block length is nowhere in the UPD (no mov16 half, no literal, no raw word)",
        materialised_forms(upd_blob, 0x674) == []
        and upd.literal_refs(0x674) == [],
        "literal refs to 0x674: %d" % len(upd.literal_refs(0x674)),
    )

    # forward walk from every window materialisation
    seeds = [(va, rd, value) for va, rd, value, _op in dpi]
    for _value, sites in literals.items():
        for va, rd, _pool in sites:
            seeds.append((va, rd, _value))
    seeds.extend(pairs)
    seeds = sorted(set(seeds))
    accesses, steps, states, dropped_backedges = walk_window(ins, seeds)
    stores = sorted(
        a for a in accesses if a[1].startswith("str") or a[1].startswith("stm")
    )
    store_sites = sorted({row[0] for row in stores})
    expected_stores = [
        0x400005E8,
        0x400005F4,
        0x40000634,
        0x4000064C,
        0x40000658,
        0x400007CC,
        0x4000F220,
        0x4000F22C,
        0x4001233C,
        0x40012340,
        0x40012344,
        0x40012348,
        0x40012354,
    ]
    check(
        "C1f",
        "forward walk from %d materialisations finds only page-table/handoff/metadata stores in the window" % len(seeds),
        store_sites == expected_stores,
        "stores " + " ".join(_hex(v) for v in store_sites)
        + "; %d steps, %d states, %d loop back-edges not followed" % (steps, states, dropped_backedges),
    )
    expected_store_pairs = [
        (0x400005E8, 0x3F004000),
        (0x400005F4, 0x3F004004),
        (0x40000634, 0x3F004414),
        (0x4000064C, 0x3F004FC0),
        (0x40000658, 0x3F004FC4),
        (0x400007CC, 0x3F004000),
        (0x4000F220, 0x3F0001FC),
        (0x4000F22C, 0x3F0001F8),
        (0x4001233C, 0x3F00D000),
        (0x40012340, 0x3F00D004),
        (0x40012344, 0x3F00D008),
        (0x40012348, 0x3F00D00C),
        (0x40012354, 0x3F00D010),
    ]
    check(
        "C1f2",
        "exact (site, effective address) for every window store: page table, handoff, two metadata words",
        sorted((row[0], row[3]) for row in stores) == expected_store_pairs,
        " ".join("%s@%s" % (_hex(a), _hex(b)) for a, b in sorted((r[0], r[3]) for r in stores)),
    )
    payload_stores = [
        row for row in stores if CONTENT_LO <= row[3] < 0x3F0001F8 or 0x3F000200 <= row[3] < CONTENT_HI
    ]
    check(
        "C1g",
        "no store in the walk writes the payload area [0x3F000000,0x3F0001F8) or [0x3F000200,0x3F004000)",
        payload_stores == [],
        "payload stores %s" % (payload_stores or "none"),
    )

    rows = helper_call_census(ins)
    resolved_window = [
        row for row in rows if row["dest"] is not None and WINDOW_LO <= row["dest"] < WINDOW_HI
    ]
    window_sig = [(row["site"], row["helper"], row["dest"]) for row in resolved_window]
    expected_window_calls = [
        (0x40001344, "memcpy", 0x3F000200),
        (0x4000B6A8, "memset", 0x3F000200),
        (0x4000F200, "memcpy", 0x3F000000),
        (0x40011D88, "memset", 0x3F000200),
        (0x40011D9C, "memcpy", 0x3F000200),
        (0x40013850, "memset", 0x3F000200),
        (0x40013864, "memcpy", 0x3F000200),
    ]
    check(
        "C1h",
        "every copy/memset call with a statically resolved destination in the window",
        window_sig == expected_window_calls,
        "calls %s; %d helper call(s) inspected, %d unresolved dest(s)"
        % (
            " ".join("%s->%s:%s" % (_hex(a), b, _hex(c)) for a, b, c in window_sig),
            len(rows),
            sum(1 for row in rows if row["dest"] is None),
        ),
    )
    check(
        "C1i",
        "exactly one copy/memset call has destination exactly 0x3F000000",
        [row for row in resolved_window if row["dest"] == 0x3F000000]
        == [row for row in resolved_window if row["site"] == 0x4000F200],
        "sites " + " ".join(_hex(row["site"]) for row in resolved_window if row["dest"] == 0x3F000000),
    )

    # the single 0x3F000000 copier: source and length
    check(
        "C1j",
        "0x4000F200 is memcpy(0x3F000000, [0x400A2CB8+4]+0x800, 0x4000)",
        w(0x0F1F0) == 0xE5941004
        and w(0x0F1F4) == 0xE3A0043F
        and w(0x0F1F8) == 0xE2811B02
        and w(0x0F1FC) == 0xE3A02901
        and w(0x0F200) == 0xEB01E3EB
        and xhalf.branch_target(w(0x0F200), 0x4000F200) == HELPER_MEMCPY
        and w(0x0F1BC) == 0xE59F40A8
        and w(0x0F1BC + 8 + 0xA8) == 0x400A2CB8,
        "words 0x4000F1F0..0x4000F200 re-read; struct = 0x400A2CB8",
    )
    check(
        "C1k",
        "the copier's source register is a malloc'd 0x10000 work buffer, later filled at +0x800 by a device read",
        w(0x0F614) == 0xE3A00801
        and w(0x0F678) == 0xE5810004  # str r0,[r1,#4] ; r1 = 0x400A2CB8
        and w(0x0F670) == 0xE59F15C4
        and w(0x0F670 + 8 + 0x5C4) == 0x400A2CB8
        and w(0x0FB40) == 0xE5961004
        and w(0x0FB44) == 0xE5983060
        and w(0x0FB48) == 0xE3A0000A
        and w(0x0FB4C) == 0xE2811B02
        and w(0x0FB50) == 0xE3E02000
        and w(0x0FB54) == 0xE12FFF33,
        "0x4000F614/678 (malloc) and 0x4000FB40..54 (device op 0xa into buf+0x800) re-read",
    )
    check(
        "C1l",
        "the 0x3F000000 staging also writes metadata words at +0x1F8/+0x1FC (not the 0x674 block)",
        w(0x0F21C) == 0xB3A0343F  # movlt r3,#0x3F000000
        and w(0x0F220) == 0xB58321FC  # strlt r2,[r3,#0x1fc]
        and w(0x0F228) == 0xE3A0343F
        and w(0x0F22C) == 0xE58321F8,  # str r2,[r3,#0x1f8]
        "words 0x4000F21C..0x4000F22C re-read",
    )
    # DRAMPAR3 restore
    check(
        "C1m",
        "DRAMPAR3 restore copies to 0x3F000200 from a runtime pointer with length <= 0x3E00 (not 0x3F000000)",
        w(0x01340) == 0xE59F0068
        and w(0x01340 + 8 + 0x68) == 0x3F000200
        and w(0x01344) == 0xEB021B9A
        and xhalf.branch_target(w(0x01344), 0x40001344) == HELPER_MEMCPY
        and w(0x012A8) == 0xE59F0100
        and w(0x012A8 + 8 + 0x100) == 0x3F000200
        and w(0x012C0) == 0xE59F30F0
        and w(0x012C8) == 0xE593500C
        and w(0x012CC) == 0xE5934010
        and w(0x012E8) == 0xE3540C3E  # cmp r4,#0x3e00 (length cap)
        and w(0x01324) == 0xEB021B93
        and xhalf.branch_target(w(0x01324), 0x40001324) == 0x40088178
        and w(0x01348) == 0xE284043F
        and w(0x01350) == 0xE2800C02
        and w(0x01354) == 0xE2642C3E
        and w(0x01358) == 0xEB021BB4
        and xhalf.branch_target(w(0x01358), 0x40001358) == HELPER_MEMSET,
        "0x400012C0..0x40001358 re-read (handoff +0xC/+0x10 -> memcpy, len<=0x3E00; tail memset)",
    )
    # other staging writers to 0x3F000200
    check(
        "C1n",
        "two further staging paths zero 0x3F000200 (0x3E00) and memcpy a runtime buffer/length into it",
        w(0x11D80) == 0xE59F32F0
        and w(0x11D84) == 0xE59F0330
        and w(0x11D88) == 0xE12FFF33
        and w(0x11D8C) == 0xE5951024
        and w(0x11D90) == 0xE5952028
        and w(0x11D94) == 0xE59F3324
        and w(0x11D98) == 0xE59F031C
        and w(0x11D9C) == 0xE12FFF33
        and w(0x13848) == 0xE59F30E8
        and w(0x1384C) == 0xE59F0150
        and w(0x13850) == 0xE12FFF33
        and w(0x13858) == 0xE59F0144
        and w(0x13864) == 0xE12FFF33,
        "USB vendor (0x40011D80..9C) and ISP (0x40013848..64) re-read",
    )
    check(
        "C1n2",
        "a 0x200-byte file header is read into 0x3F000200 (vfsRead), not into 0x3F000000",
        w(0x0B69C) == 0xE3A01000
        and w(0x0B6A0) == 0xE3A02C02
        and w(0x0B6A4) == 0xE59F01D8
        and w(0x0B6A8) == 0xEB01F2E0
        and w(0x0B6B0) == 0xE59F11CC
        and w(0x0B6B4) == 0xE3A02C02
        and w(0x0B6B8) == 0xEB00D41F
        and xhalf.branch_target(w(0x0B6B8), 0x4000B6B8) == 0x4004073C,
        "words 0x4000B69C..0x4000B6B8 re-read",
    )
    check(
        "C1o",
        "computed-destination control: 0x40001358 memset dest = 0x3F000200+len (unknown base), never 0x3F000000",
        w(0x01348) == 0xE284043F
        and w(0x01350) == 0xE2800C02
        and w(0x01354) == 0xE2642C3E
        and w(0x01358) == 0xEB021BB4
        and xhalf.branch_target(w(0x01358), 0x40001358) == HELPER_MEMSET
        and not any(row["site"] == 0x40001358 and row["dest"] is not None for row in rows),
        "resolver correctly reports no static destination at 0x40001358",
    )
    # sensitivity controls (in-memory mutations only)
    mutated = bytearray(upd_blob)
    struct.pack_into("<I", mutated, 0x0F1F4, 0xE3A0043E)  # mov r0,#0x3E000000 (out of window)
    m_dpi, _m_pairs, _m_lits, _m16 = window_materialisations(bytes(mutated))
    mutated2 = bytearray(upd_blob)
    struct.pack_into("<I", mutated2, 0x0F200, 0xE1A00000)  # nop over the memcpy call
    m_ins = build_ins_map(bytes(mutated2))
    m_rows = helper_call_census(m_ins)
    check(
        "C1p",
        "census is sensitive: mutating the 0x3F000000 immediate or the memcpy call removes the hit",
        0x4000F1F4 not in [row[0] for row in m_dpi]
        and not any(row["site"] == 0x4000F200 for row in m_rows),
        "mutated imm -> %d window imms; mutated call -> %d helper calls at 0x4000F200"
        % (len(m_dpi), sum(1 for row in m_rows if row["site"] == 0x4000F200)),
    )

    # -- C2: the load path ------------------------------------------------
    print("\n== C2: updater image-load path ==")
    check(
        "C2a",
        "monitor `boot` handler defaults the load/entry address to 0x40000000",
        w(0x09D94) == 0x1A000001
        and w(0x09D98) == 0xE3A04101
        and w(0x0F274) == 0xE3510000
        and w(0x0F278) == 0x03A01101,
        "words 0x40009D94..9D9C and 0x4000F274/78 re-read",
    )
    check(
        "C2b",
        "the plain-file path reads the whole file: size -> [0x400A2CB8+0xC], malloc(0x10000) stub buffer, size-bounded image buffer",
        w(0x0F5FC) == 0xE59F3638
        and w(0x0F5FC + 8 + 0x638) == 0x400A2CB8
        and w(0x0F60C) == 0xE583500C
        and w(0x0F614) == 0xE3A00801
        and w(0x0F6F4) == 0xE2859F7F
        and w(0x0F6FC) == 0xE3C99F7F
        and w(0x0F704) == 0xE1A00009
        and w(0x0F714) == 0xE5830010
        and w(0x0FA64) == 0xE5961010
        and w(0x0FA68) == 0xEB00C333
        and xhalf.branch_target(w(0x0FA68), 0x4000FA68) == 0x4004073C,
        "0x4000F5FC..0x4000FA68 re-read; vfsRead length = size (r5)",
    )
    check(
        "C2c",
        "the task hands (image, stub area, length, address) to 0x4001219C, which publishes {image,len,addr} at 0x3F00D000",
        w(0x0F1BC) == 0xE59F40A8
        and w(0x0F234) == 0xE5941004
        and w(0x0F238) == 0xE5942014
        and w(0x0F240) == 0xE5940010
        and w(0x0F244) == 0xE5943018
        and w(0x0F248) == 0xEB000BD3
        and xhalf.branch_target(w(0x0F248), 0x4000F248) == 0x4001219C
        and w(0x1233C) == 0xE5828000
        and w(0x12340) == 0xE5825004
        and w(0x12344) == 0xE5827008
        and w(0x12348) == 0xE582300C
        and w(0x12354) == 0xE5823010
        and w(0x1232C) == 0xE59F20A0
        and w(0x1232C + 8 + 0xA0) == 0x3F00D000
        and w(0x0F23C) == 0xE58D3000,
        "0x4000F234..0x4000F248 and 0x4001232C..44 re-read",
    )
    check(
        "C2d",
        "the stub DMAs [image] to [entry] with length [len], calls 0xB34, then (entry==0x40000000) calls 0x40000200 before blx entry",
        w(0x123DC) == 0xE59F30E4
        and w(0x123E4) == 0xE5935004
        and w(0x123E8) == 0xE5934008
        and w(0x123EC) == 0xE5930000
        and w(0x12454) == 0xE5826048
        and w(0x12458) == 0xE582004C
        and w(0x1245C) == 0xE582E050
        and w(0x1249C) == 0xE3003B34
        and w(0x124B0) == 0xE3540101
        and w(0x124B4) == 0x1A000001
        and w(0x124B8) == 0xE59F3018
        and w(0x124D8) == 0x40000200
        and w(0x124BC) == 0xE12FFF33
        and w(0x124C0) == 0xE12FFF34,
        "0x400123DC..0x400124C0 re-read",
    )
    check(
        "C2e",
        "the updater has no reference to the APP container offsets, APP size, or the block size/VA",
        absent_hits == {},
        "same census as C1e",
    )
    check(
        "C2f",
        "the updater's special-case entry (loaded_image+0x200) lands on code that branches to +0x338 in all four APP builds",
        struct.unpack_from("<I", app_blob, 0x22C)[0] == 0xEA000041
        and xhalf.branch_target(struct.unpack_from("<I", app_blob, 0x22C)[0], 0x4000022C)
        == 0x40000338,
        "2.00 APP 0x4000022C = EA000041 -> 0x40000338 (all four builds verified in C4)",
    )

    # -- C3: container/header ---------------------------------------------
    print("\n== C3: APP container / component header ==")
    scan200 = container_scan("2.00", app_blob[APP_SIZE - 0x800 : APP_SIZE - 0x800 + BLOCK_SIZE])
    fields = scan200["fields"]
    check(
        "C3a",
        "2.00 header fields: 0x1C = APP start, 0x24 = HDR3, 0x28 = DRAMPAR3V, 0x10 = content end (no size field)",
        scan200["size_ok"]
        and scan200["sha_ok"]
        and fields
        == [0x9E1D16A, 0xA2C00, 0xA3C00, 0x8FE3D20, 0x82A3D20, 0x9E1C120, 0x9E1CA70, 0x3B263C0],
        "fields " + " ".join(_hex(v) for v in fields),
    )
    check(
        "C3b",
        "header [0x2C,0x1FC) is zero padding (no hidden per-component size/address table)",
        scan200["header_pad_zero"],
        "464 bytes checked",
    )
    check(
        "C3c",
        "HDR3 is a 21-record name list; every record is path + zeros except the documented BPCAP 'IN' artefact",
        scan200["hdr3_count"] == 21
        and scan200["hdr3_anomalies"] == [(3, [(0x14, 0x49), (0x15, 0x4E)])],
        "anomalies %s" % (scan200["hdr3_anomalies"],),
    )
    check(
        "C3d",
        "no u32 in header/HDR1/HDR2/HDR3/DRAMPAR3V/trailer equals 0x674, 0x800, 0x780, 0xE37C00, 0xE38400, 0x3F000674 or 0x3F000000",
        scan200["descriptor_hits"] == {},
        "hits %s" % (scan200["descriptor_hits"] or "none"),
    )
    trailer = scan200["trailer"]
    trailer_start = scan200["content_end"]
    check(
        "C3d2",
        "the trailer records the content end at +0x134/+0x150 and a 256-byte blob length at +0x154; no block descriptor",
        read_u32(trailer, 0x134) == trailer_start
        and read_u32(trailer, 0x150) == trailer_start
        and read_u32(trailer, 0x154) == 0x100
        and trailer[0x120:0x129] == b"0.001.000",
        "T=0x%X at +0x134/+0x150; blob length 0x100; format string %r"
        % (trailer_start, trailer[0x120:0x129]),
    )
    check(
        "C3e",
        "the APP image itself has no component header: its first 8 words are the exception vector table + FIQ stub",
        [struct.unpack_from("<I", app_blob, 4 * i)[0] for i in range(8)]
        == [
            0xEA0003AE,
            0xEA000089,
            0xEA000090,
            0xEA00009B,
            0xEA0000A6,
            0xEA0000B2,
            0xEA000620,
            0xE24EE004,
        ],
        "APP words 0x00..0x1C",
    )
    check(
        "C3f",
        "the container DRAMPAR3V block is not the 0x674 block and carries no descriptor for it",
        sha256(scan200["drampar_block"]) != BLOCK_SHA256
        and len(scan200["drampar_block"]) == 0x6FA
        and struct.unpack_from("<I", scan200["drampar_block"], 8)[0] == 0x6F8B0356
        and b"DRAMPAR3V" == scan200["drampar_block"][:9]
        and scan200["descriptor_hits"] == {},
        "len 0x%X, header %s" % (len(scan200["drampar_block"]), scan200["drampar_block"][:12].hex()),
    )

    # -- C4: version consistency ------------------------------------------
    print("\n== C4: version consistency ==")
    version_info = {}
    for version in CONTAINERS:
        info = container_scan(version, app_blob[APP_SIZE - 0x800 : APP_SIZE - 0x800 + BLOCK_SIZE])
        version_info[version] = info
    expected_delta = {v: CONTAINERS[v][3] for v in CONTAINERS}
    check(
        "C4a",
        "the 0x674 block occurs exactly once per APP component, at the expected version-specific offset",
        all(
            version_info[v]["size_ok"]
            and version_info[v]["sha_ok"]
            and version_info[v]["block_count"] == 1
            and version_info[v]["block_delta_start"] == expected_delta[v]
            for v in CONTAINERS
        ),
        " ".join(
            "%s:%s" % (v, _hex(version_info[v].get("block_delta_start", -1))) for v in CONTAINERS
        ),
    )
    check(
        "C4b",
        "block-to-component-end distance is 0x800 in 1.01/1.30/2.00 and 0x780 in 1.20",
        {v: version_info[v]["hdr3_minus_block"] for v in CONTAINERS}
        == {"1.01": 0x800, "1.20": 0x780, "1.30": 0x800, "2.00": 0x800},
        " ".join("%s:%s" % (v, _hex(version_info[v]["hdr3_minus_block"])) for v in CONTAINERS),
    )
    pools = {v: version_info[v]["app_words"]["0x7A4"] for v in CONTAINERS}
    expected_pools = {
        "1.01": [0x3F000674, 0x0D77BFF, 0x3F000000, 0x3F00E000, 0x3F00E000, 0x88888888,
                 0xB24, 0x40000A14, 0x2700, 0x40000A29, 0x40000A31, 0x40D77A00, 0xB34],
        "1.20": [0x3F000674, 0x0D7F07F, 0x3F000000, 0x3F00E000, 0x3F00E000, 0x88888888,
                 0xB24, 0x40000A14, 0x2700, 0x40000A29, 0x40000A31, 0x40D7EE80, 0xB34],
        "1.30": [0x3F000674, 0x0D875FF, 0x3F000000, 0x3F00E000, 0x3F00E000, 0x88888888,
                 0xB24, 0x40000A14, 0x2700, 0x40000A29, 0x40000A31, 0x40D87400, 0xB34],
        "2.00": [0x3F000674, 0x0E37DFF, 0x3F000000, 0x3F00E000, 0x3F00E000, 0x88888888,
                 0xB24, 0x40000A14, 0x2700, 0x40000A29, 0x40000A31, 0x40E37C00, 0xB34],
    }
    check(
        "C4c",
        "the in-image copier's source literal (APP+0x7D0) follows the block per build; dest/len/0xB34 pools are constant",
        pools == expected_pools,
        " ".join("%s:%s" % (v, _hex(pools[v][11])) for v in CONTAINERS),
    )
    check(
        "C4c2",
        "the +0x7A8 word is loaded at APP+0x3B4 and equals the block component offset + 0x1FF in every build",
        all(
            version_info[v]["app_words"]["0x7A4"][1] == (version_info[v]["app_words"]["0x7A4"][11] - BASE) + 0x1FF
            and version_info[v]["app_words"]["0x3B4"] == [0xE59F33EC]
            for v in CONTAINERS
        ),
        " ".join(
            "%s:%s=%s(off)+0x1FF" % (v, _hex(version_info[v]["app_words"]["0x7A4"][1]), _hex(version_info[v]["app_words"]["0x7A4"][11] - BASE))
            for v in CONTAINERS
        ),
    )
    check(
        "C4d",
        "the copy loop and loader entry are byte-identical in all four builds (only the source literal varies)",
        len({tuple(version_info[v]["app_words"]["0x5F0"]) for v in CONTAINERS}) == 1
        and len({tuple(version_info[v]["app_words"]["0x338"]) for v in CONTAINERS}) == 1
        and len({tuple(version_info[v]["app_words"]["0x200"]) for v in CONTAINERS}) == 1,
        "0x5F0/0x338/0x200 word groups identical across versions",
    )
    check(
        "C4e",
        "the block VA implied by each build (0x40000000+delta) is per-build: 0x40D77A00/0x40D7EE80/0x40D87400/0x40E37C00",
        {v: BASE + expected_delta[v] for v in CONTAINERS}
        == {
            "1.01": 0x40D77A00,
            "1.20": 0x40D7EE80,
            "1.30": 0x40D87400,
            "2.00": 0x40E37C00,
        }
        and {v: version_info[v]["app_words"]["0x7A4"][11] for v in CONTAINERS}
        == {v: BASE + expected_delta[v] for v in CONTAINERS},
        "source literal == block VA in every build",
    )

    check(
        "C2d2",
        "stub pools: cache-clean 0x4007E840, PA translation 0x4007E8CC, DMA base 0x10003000, special case 0x40000200",
        w(0x124CC) == 0x4007E840
        and w(0x124D0) == 0x4007E8CC
        and w(0x124D4) == 0x10003000
        and w(0x124D8) == 0x40000200,
        "pool words 0x400124CC..D8 re-read",
    )
    check(
        "C2h",
        "DMA direction: the engine's descriptor programmer maps desc+4 to [src] and desc+0 to [dst]; the stub writes image to src and entry to dst",
        w(0x0685B0) == 0x05820048  # streq r0,[r2,#0x48] with r0=[r6,#4]
        and w(0x0685BC) == 0x0582004C  # streq r0,[r2,#0x4c] with r0=[r6]
        and w(0x0685AC) == 0x05960004
        and w(0x0685B8) == 0x05960000
        and w(0x12454) == 0xE5826048
        and w(0x12458) == 0xE582004C,
        "desc programmer 0x400685AC..BC vs stub 0x40012454/58",
    )
    check(
        "C2f2",
        "0x40000200 has exactly one reference in the updater: the stub's post-load special case",
        [hit["va"] for hit in upd.literal_refs(0x40000200)] == [0x400124B8]
        and materialised_forms(upd_blob, 0x40000200)
        == [("ldr-lit", 0x400124B8), ("raw-word", 0x400124D8)],
        "refs %s" % ([_hex(h["va"]) for h in upd.literal_refs(0x40000200)],),
    )

    expected_stub_200 = [
        0xE3A00201,
        0xE3802A01,
        0xE3803C51,
        0xE3A01030,
        0xE5C31004,
        0xE3A0101F,
        0xE5C01020,
        0xE5C01021,
        0xE3051678,
        0xE3411234,
        0xE5821300,
        0xEA000041,
    ]
    check(
        "C2g",
        "the updater's special-case call runs the loaded image's build-stable +0x200 stub (identical 12 words in all four APP builds)",
        all(
            version_info[v]["app_words"]["0x200"] == expected_stub_200 for v in CONTAINERS
        )
        and version_info["2.00"]["app_words"]["0x200"] == expected_stub_200,
        "2.00 words " + " ".join("%08X" % w for w in expected_stub_200),
    )

    # -- zImage / SquashFS scope ------------------------------------------
    print("\n== held non-ThreadX components (scope only) ==")
    with open(os.path.join(REPO_ROOT, CONTAINERS["2.00"][0]), "rb") as handle:
        handle.seek(ZIMAGE_RANGE[0])
        zimage = handle.read(ZIMAGE_RANGE[1] - ZIMAGE_RANGE[0])
        handle.seek(SQUASHFS_RANGE[0])
        squash = handle.read(SQUASHFS_RANGE[1] - SQUASHFS_RANGE[0])
    check(
        "C5a",
        "zImage hash/magic/gzip-member verified; its pre-gzip head has no window/block constant",
        sha256(zimage) == ZIMAGE_SHA256
        and read_u32(zimage, 0x24) == 0x016F2818
        and zimage[ZIMAGE_GZIP_AT : ZIMAGE_GZIP_AT + 2] == b"\x1f\x8b"
        and not any(
            read_u32(zimage, off) in (0x3F000000, 0x674, 0xE37C00)
            for off in range(0, ZIMAGE_GZIP_AT - 3, 4)
        ),
        "%d B; gzip at +0x%X; head scanned [0,0x%X)" % (len(zimage), ZIMAGE_GZIP_AT, ZIMAGE_GZIP_AT),
    )
    check(
        "C5b",
        "SquashFS hash/magic verified; compressed payload is not searchable for copy code",
        sha256(squash) == SQUASHFS_SHA256 and squash[:4] == b"hsqs",
        "%d B; 'hsqs' at 0" % len(squash),
    )

    # -- summary -----------------------------------------------------------
    failed = [row for row in RESULTS if not row[2]]
    if summary:
        for cid, desc, ok, detail in RESULTS:
            print("%s %s %s" % (cid, "PASS" if ok else "FAIL", desc))
    else:
        print("\n== check detail ==")
        for cid, desc, ok, detail in RESULTS:
            print("%s %s  %s" % (cid, "PASS" if ok else "FAIL", desc))
            if detail:
                print("      %s" % detail)
    print("\n%d checks, %d failed" % (len(RESULTS), len(failed)))
    if failed:
        for cid, desc, _ok, _detail in failed:
            print("  FAILED %s %s" % (cid, desc))
        return 1
    print("RESULT: PASS (scoped negatives stated in the T-275 report)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
