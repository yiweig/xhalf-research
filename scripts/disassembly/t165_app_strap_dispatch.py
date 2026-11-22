#!/usr/bin/env python3
"""T-165 — does the 2.00 APP dispatch on the media strap [0x10000058] & 0xE0?

Read-only, offline, deterministic, fail-closed on the APP slice SHA-256.
Nothing is written; firmware/ is opened O_RDONLY through scripts/analysis/xhalf.py.

What this script proves (and what it does not)
----------------------------------------------
* It is a *census*, not an execution proof.  It finds every memory operand in the
  APP slice whose statically-computed effective address is exactly 0x10000058,
  using a block-local constant-propagation abstract interpreter (register
  immediates, MOVW/MOVT, LDR-literal, ADD/SUB/logical/shift, register index).
* It then asserts, from raw instruction words, which bits of that halfword each
  reader consumes.
* It scans callee-carried forms (a call passing 0x10000000/0x10000058 in
  r0-r3 and a callee reading +0x58) and LDM/STM block coverage.
* It includes synthetic positive controls on hand-written words, so a green run
  demonstrates that the detector *can* find the UPD-shaped dispatch.
* Blind spots are stated in the report (computed/table bases, Thumb/other modes,
  stack-passed arguments, other boot stages).  "0 hits" is never "no code
  anywhere".

Usage
-----
    python3 scripts/disassembly/t165_app_strap_dispatch.py
    python3 scripts/disassembly/t165_app_strap_dispatch.py -v    # per-check
    python3 scripts/disassembly/t165_app_strap_dispatch.py dis 0x40003ac0 0x40003b20

Exit codes: 0 all PASS; 1 a FAIL; 2 input/hash/provenance mismatch.
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.join(os.path.dirname(SCRIPT_DIR), "analysis")
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

try:
    from capstone import (
        Cs,
        CS_ARCH_ARM,
        CS_GRP_CALL,
        CS_GRP_IRET,
        CS_GRP_JUMP,
        CS_GRP_RET,
        CS_MODE_ARM,
        CS_MODE_LITTLE_ENDIAN,
    )
    from capstone.arm import (
        ARM_OP_IMM,
        ARM_OP_MEM,
        ARM_OP_REG,
        ARM_REG_PC,
        ARM_REG_R0,
        ARM_REG_R1,
        ARM_REG_R2,
        ARM_REG_R3,
    )
except Exception as exc:  # pragma: no cover - environment failure
    print("FATAL: Capstone (ARM) is required for this analysis: %s" % exc)
    raise SystemExit(2)

APP = xhalf.load_slice("app")
INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
STRAP = 0x10000058
VA_BASE = xhalf.VA_BASE

CHECKS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str) -> None:
    CHECKS.append((cid, bool(ok), detail))


def u32(va: int) -> int:
    return struct.unpack("<I", APP.read(va - VA_BASE, 4))[0]


def blob_string(va: int, maxlen: int = 96) -> bytes:
    data = APP.read(va - VA_BASE, maxlen)
    end = data.find(b"\x00")
    return data[: end if end >= 0 else maxlen]


# ---------------------------------------------------------------------------
# Disassembly helpers
# ---------------------------------------------------------------------------


def decode_all(code: bytes, base: int):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = True
    return list(md.disasm(code, base))


def _is_barrier(ins) -> bool:
    if ins.id == 0:
        return True
    return bool(
        ins.group(CS_GRP_JUMP)
        or ins.group(CS_GRP_CALL)
        or ins.group(CS_GRP_RET)
        or ins.group(CS_GRP_IRET)
    )


def _pool_word(code: bytes, base: int, va: int):
    off = va - base
    if 0 <= off and off + 4 <= len(code):
        return struct.unpack_from("<I", code, off)[0]
    return None


def _transfer(ins, st: dict, code: bytes, base: int):
    """Advance the abstract state one instruction; return memory accesses."""
    accesses = []
    if ins.id == 0:
        return accesses
    _, writes = ins.regs_access()
    for op in ins.operands:
        if op.type != ARM_OP_MEM:
            continue
        b = op.mem.base
        i = op.mem.index
        d = op.mem.disp or 0
        if b == ARM_REG_PC:
            continue
        bv = st.get(b)
        iv = 0 if i == 0 else st.get(i)
        if bv is not None and iv is not None:
            accesses.append(((bv + d + iv) & 0xFFFFFFFF, ins))
    mnem = ins.mnemonic
    ops = ins.operands
    dst = ops[0].reg if ops and ops[0].type == ARM_OP_REG else None
    val = None
    if mnem in ("mov", "movw", "movt", "mvn") and len(ops) == 2 and ops[1].type == ARM_OP_IMM:
        if mnem == "movw":
            val = ops[1].imm & 0xFFFF
        elif mnem == "movt":
            if st.get(dst) is not None:
                val = (st[dst] & 0xFFFF) | ((ops[1].imm & 0xFFFF) << 16)
        elif mnem == "mvn":
            val = (~ops[1].imm) & 0xFFFFFFFF
        else:
            val = ops[1].imm & 0xFFFFFFFF
    elif mnem == "mov" and len(ops) == 2 and ops[1].type == ARM_OP_REG:
        val = st.get(ops[1].reg)
    elif mnem in ("add", "sub", "and", "orr", "eor", "lsl", "lsr", "asr"):
        if len(ops) == 3:
            a = (
                st.get(ops[1].reg)
                if ops[1].type == ARM_OP_REG
                else (ops[1].imm if ops[1].type == ARM_OP_IMM else None)
            )
            b = (
                st.get(ops[2].reg)
                if ops[2].type == ARM_OP_REG
                else (ops[2].imm if ops[2].type == ARM_OP_IMM else None)
            )
            if a is not None and b is not None:
                if mnem == "add":
                    val = (a + b) & 0xFFFFFFFF
                elif mnem == "sub":
                    val = (a - b) & 0xFFFFFFFF
                elif mnem == "and":
                    val = a & b
                elif mnem == "orr":
                    val = a | b
                elif mnem == "eor":
                    val = a ^ b
                elif mnem == "lsl":
                    val = (a << b) & 0xFFFFFFFF
                elif mnem == "lsr":
                    val = (a >> b) & 0xFFFFFFFF
                elif mnem == "asr":
                    val = (a >> b) & 0xFFFFFFFF
    elif mnem in ("ldr", "ldrh", "ldrb", "ldrsb", "ldrsh"):
        if len(ops) == 2 and ops[1].type == ARM_OP_MEM and ops[1].mem.base == ARM_REG_PC:
            val = _pool_word(code, base, ins.address + 8 + (ops[1].mem.disp or 0))
    for r in writes:
        st[r] = None
    if dst is not None and val is not None:
        st[dst] = val
    return accesses


def blocks_of(insns):
    targets = set()
    for ins in insns:
        if ins.id and (ins.group(CS_GRP_JUMP) or ins.group(CS_GRP_CALL)):
            for op in ins.operands:
                if op.type == ARM_OP_IMM:
                    targets.add(op.imm)
    blocks: list[list[int]] = []
    cur: list[int] = []
    for k, ins in enumerate(insns):
        if k > 0 and ins.address in targets:
            blocks.append(cur)
            cur = []
        cur.append(k)
        if _is_barrier(ins):
            blocks.append(cur)
            cur = []
    if cur:
        blocks.append(cur)
    return blocks


def census_from_insns(insns, code: bytes, base: int, target: int):
    """Return [(addr, insn)] for every memory operand with EA == target."""
    hits = []
    for blk in blocks_of(insns):
        st: dict[int, int | None] = {}
        for k in blk:
            ins = insns[k]
            for ea, access_ins in _transfer(ins, st, code, base):
                if ea == target:
                    hits.append((access_ins.address, access_ins))
    return sorted(hits, key=lambda h: h[0])


def census(code: bytes, base: int, target: int):
    return census_from_insns(decode_all(code, base), code, base, target)


def resolve_reg(insns, idx: int, reg: int, max_back: int = 60, depth: int = 0):
    """Backward same-block constant resolution for a call-site argument."""
    if depth > 2:
        return None
    for j in range(idx - 1, max(-1, idx - max_back), -1):
        ins = insns[j]
        if ins.id == 0:
            return None
        if _is_barrier(ins):
            return None
        _, writes = ins.regs_access()
        if reg not in writes:
            continue
        ops = ins.operands
        m = ins.mnemonic
        if m in ("mov", "movw", "movt", "mvn") and len(ops) == 2 and ops[1].type == ARM_OP_IMM:
            if m == "movw":
                return ops[1].imm & 0xFFFF
            if m == "movt":
                lo = resolve_reg(insns, j, reg, max_back, depth + 1)
                if lo is None:
                    return None
                return (lo & 0xFFFF) | ((ops[1].imm & 0xFFFF) << 16)
            if m == "mvn":
                return (~ops[1].imm) & 0xFFFFFFFF
            return ops[1].imm & 0xFFFFFFFF
        if m == "mov" and len(ops) == 2 and ops[1].type == ARM_OP_REG:
            return resolve_reg(insns, j, ops[1].reg, max_back, depth + 1)
        if m in ("add", "sub") and len(ops) == 3:
            a = (
                resolve_reg(insns, j, ops[1].reg, max_back, depth + 1)
                if ops[1].type == ARM_OP_REG
                else (ops[1].imm if ops[1].type == ARM_OP_IMM else None)
            )
            b = (
                resolve_reg(insns, j, ops[2].reg, max_back, depth + 1)
                if ops[2].type == ARM_OP_REG
                else (ops[2].imm if ops[2].type == ARM_OP_IMM else None)
            )
            if a is not None and b is not None:
                return ((a + b) if m == "add" else (a - b)) & 0xFFFFFFFF
        return None
    return None


# ---------------------------------------------------------------------------
# Optional exploration subcommand (APP slice only)
# ---------------------------------------------------------------------------

if len(sys.argv) > 1 and sys.argv[1] == "dis":
    if len(sys.argv) != 4:
        print("usage: %s dis START END" % sys.argv[0])
        raise SystemExit(2)
    start, end = int(sys.argv[2], 0), int(sys.argv[3], 0)
    if not (VA_BASE <= start < end <= VA_BASE + APP.size):
        print("range outside the verified APP slice")
        raise SystemExit(2)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    for ins in md.disasm(APP.read(start - VA_BASE, end - start), start):
        print("0x%08X  %08X  %-8s %s" % (ins.address, u32(ins.address), ins.mnemonic, ins.op_str))
    raise SystemExit(0)

# ---------------------------------------------------------------------------
# 0. Provenance
# ---------------------------------------------------------------------------

print("T-165 APP strap-dispatch census")
print("  slice:", os.path.relpath(APP.path, xhalf.find_repo_root()))
print("  size: %d (0x%X)  sha256: %s" % (APP.size, APP.size, APP.sha256))
print("  Capstone:", __import__("capstone").__version__)

with open(os.path.join(xhalf.find_repo_root(), xhalf.INDEX_RELPATH), "rb") as fh:
    index_sha = hashlib.sha256(fh.read()).hexdigest()
check("C1a", APP.size == 14_910_464 and APP.sha256 == xhalf.APP_SHA256, "APP slice size/SHA-256 pinned")
check("C1b", index_sha == INDEX_SHA256, "function index SHA-256 pinned (%s)" % index_sha[:12])
check(
    "C1c",
    ((u32(VA_BASE) >> 25) & 0x7) == 0x5 and ((u32(VA_BASE) >> 28) & 0xF) != 0xF,
    "word0 0x%08X is an A32 B/BL (vector table)" % u32(VA_BASE),
)

# ---------------------------------------------------------------------------
# 1. Direct census (one full decode, reused)
# ---------------------------------------------------------------------------

code = APP.read(0, APP.size)
insns_all = decode_all(code, VA_BASE)
hits = census_from_insns(insns_all, code, VA_BASE, STRAP)
site_addrs = [a for a, _ in hits]
expected_sites = [
    0x40003AF0,
    0x40042A3C,
    0x400466F0,
    0x4006C0CC,
    0x4006FDC0,
    0x40070AA0,
    0x40073FA4,
]
check("C2a", site_addrs == expected_sites, "census finds exactly the 7 expected readers: %s" % [hex(a) for a in site_addrs])
check("C2b", all(i.mnemonic == "ldrh" for _, i in hits), "every reader is LDRH (no word/byte access, no store)")
check(
    "C2c",
    all(u32(a) in (0xE1D335B8, 0xE1D305B8, 0xE1D325B8) for a in site_addrs),
    "raw words are E1D3?5B8 (ldrh Rt,[r3,#0x58])",
)

check("C2d", APP.literal_refs(STRAP) == [], "no LDR-literal site loads 0x10000058")
check("C2e", APP.literal_refs(0x10000000) == [], "no LDR-literal site loads 0x10000000 (base is MOV-immediate)")
flat = struct.unpack("<%dI" % (len(code) // 4), code[: (len(code) // 4) * 4])
check("C2f", all(w != STRAP for w in flat), "no aligned data/instruction word equals 0x10000058")
check(
    "C2g",
    sum(1 for w in flat if w == 0x10000000) == 63,
    "63 aligned words equal 0x10000000 (never an LDR-literal base; see C2e)",
)

# 1c. LDM/STM blocks covering +0x58 around 0x10000000.
ldm_cov = []
for k, ins in enumerate(insns_all):
    if ins.id == 0:
        continue
    m = ins.mnemonic
    if not (m.startswith("ldm") or m.startswith("stm")):
        continue
    if not ins.operands or ins.operands[0].type != ARM_OP_REG:
        continue
    base_val = resolve_reg(insns_all, k, ins.operands[0].reg)
    if base_val is None:
        continue
    for n in range(len(ins.operands) - 1):
        if (base_val + 4 * n) & 0xFFFFFFFF == STRAP:
            ldm_cov.append((ins.address, m, ins.op_str))
check("C2h", ldm_cov == [], "no LDM/STM block with base 0x10000000 covers +0x58")

# 1d. Callee-carried form.
arg_calls = []
for k, ins in enumerate(insns_all):
    if ins.id == 0 or ins.mnemonic not in ("bl", "blx"):
        continue
    if not ins.operands or ins.operands[0].type != ARM_OP_IMM:
        continue
    args = {}
    for reg in (ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R3):
        v = resolve_reg(insns_all, k, reg)
        if v is not None:
            args[reg] = v
    if any(v in (0x10000000, STRAP) for v in args.values()):
        arg_calls.append((ins.address, ins.operands[0].imm, args))

idx_by_addr = {ins.address: k for k, ins in enumerate(insns_all)}
carried = []
for call_addr, tgt, args in arg_calls:
    k0 = idx_by_addr.get(tgt)
    if k0 is None:
        continue
    overwritten = set()
    for ins in insns_all[k0 : k0 + 64]:
        if ins.id == 0 or (ins.address != tgt and _is_barrier(ins)):
            break
        if ins.address != tgt:
            for op in ins.operands:
                if op.type == ARM_OP_MEM and (op.mem.disp or 0) == 0x58:
                    if op.mem.base in args and op.mem.base not in overwritten:
                        carried.append((call_addr, tgt, ins.address, ins.mnemonic, ins.op_str))
        _, writes = ins.regs_access()
        overwritten.update(writes)
check("C2i", len(arg_calls) > 0, "callee-carried scan ran over %d calls passing 0x10000000/0x10000058" % len(arg_calls))
check("C2j", carried == [], "no callee carries a strap-base pointer into a +0x58 read: %s" % carried)

# ---------------------------------------------------------------------------
# 2. Field decode at each reader (raw words, independent of the census)
# ---------------------------------------------------------------------------

FIELDS = {
    # site: (mask_addr, mask_word, cmp_addr, cmp_word, description)
    0x40003AF0: (0x40003AF8, "E2033003", 0x40003AFC, "E3530002", "bits[1:0]; compare ==2"),
    0x40042A3C: (0x40042A40, "E2033003", 0x40042A44, "E3530002", "bits[1:0]; compare ==2"),
    0x400466F0: (0x400466F4, "E2033008", 0x400466FC, "E3530000", "bit 3 (B3) as boolean"),
    0x4006C0CC: (None, None, 0x4006C0D4, "E3530002", "whole halfword compare ==2"),
    0x4006FDC0: (0x4006FDC4, "E2000060", 0x4006FDC8, "E3500020", "bits[6:5] (0x60): 0x20->0, 0x40->2, else 1"),
    0x40070AA0: (0x40070AA4, "E2022008", 0x40070AAC, "E3520000", "bit 3 (B3) as boolean"),
    0x40073FA4: (0x40073FA8, "E2033004", 0x40073FB0, "E3530000", "bit 2 (B2) as boolean"),
}
for site, (mask_addr, mask_word, cmp_addr, cmp_word, desc) in FIELDS.items():
    ok = u32(site) in (0xE1D335B8, 0xE1D305B8, 0xE1D325B8)
    if mask_addr is not None:
        ok = ok and ("%08X" % u32(mask_addr) == mask_word)
    ok = ok and ("%08X" % u32(cmp_addr) == cmp_word)
    check("C3-%X" % site, ok, "%s: %s" % (hex(site), desc))

check(
    "C3b",
    blob_string(0x40AE74B4).startswith(b"EJTAG mode, watchpoint no initial!"),
    "site-4's strap==2 arm logs the EJTAG string: %r" % blob_string(0x40AE74B4),
)
check(
    "C3c",
    u32(0x4006C1A0) == 0xC5ACCE55,
    "site-4's body carries the CoreSight DBGDSCRext unlock key 0xC5ACCE55",
)


def extracts_bits_7_5(ins) -> bool:
    if ins.id == 0:
        return False
    if ins.mnemonic == "and" and len(ins.operands) == 3:
        if ins.operands[2].type == ARM_OP_IMM and (ins.operands[2].imm & 0xFFFFFFFF) == 0xE0:
            return True
    if ins.mnemonic == "ubfx" and len(ins.operands) == 4:
        if ins.operands[2].type == ARM_OP_IMM and ins.operands[2].imm == 5:
            if ins.operands[3].type == ARM_OP_IMM and ins.operands[3].imm == 3:
                return True
    return False


by_addr = {ins.address: (k, ins) for k, ins in enumerate(insns_all)}
bad = []
for site in expected_sites:
    k, _ = by_addr[site]
    for ins in insns_all[k + 1 : k + 9]:
        if extracts_bits_7_5(ins):
            bad.append((site, ins.address, ins.mnemonic, ins.op_str))
check("C4a", bad == [], "no reader is followed within 8 instructions by an [7:5] extraction (and #0xE0 / ubfx #5,#3): %s" % bad)

bit7 = []
for site in expected_sites:
    k, _ = by_addr[site]
    for ins in insns_all[k + 1 : k + 9]:
        if ins.id == 0:
            continue
        if ins.mnemonic in ("and", "tst") and len(ins.operands) == 2:
            op = ins.operands[1]
            if op.type == ARM_OP_IMM and (op.imm & 0xFFFFFFFF) == 0x80:
                bit7.append((site, ins.address, ins.mnemonic, ins.op_str))
check("C4b", bit7 == [], "no reader tests bit 7 (0x80) in its next 8 instructions: %s" % bit7)

# The one strap-derived value that escapes its reader: [6:5] -> nandBchEnSet.
check("C4c", u32(0x400CDCC0) == 0xEBFE883D, "0x400CDCC0 bl 0x4006FDBC (bits[6:5] getter)")
check("C4d", u32(0x400CDCC4) == 0xEBFFE194, "0x400CDCC4 bl 0x400C631C (nandBchEnSet)")
check(
    "C4e",
    u32(0x400C634C) == 0x40AF0963 and u32(0x400C6350) == 0x40AF0948,
    "nandBchEnSet logs %r / %r (NAND ECC config, not a backend selector)"
    % (blob_string(0x40AF0963), blob_string(0x40AF0948)),
)

# The UPD-shaped triple anywhere in the APP: mov 0x10000000; ldrh [r3,#0x58]; and Rd,Rn,#0xE0
triples = []
for k in range(len(insns_all) - 2):
    a, b, c = insns_all[k], insns_all[k + 1], insns_all[k + 2]
    if a.id == 0 or b.id == 0 or c.id == 0:
        continue
    if a.mnemonic != "mov" or b.mnemonic != "ldrh" or c.mnemonic != "and":
        continue
    if a.address + 4 != b.address or b.address + 4 != c.address:
        continue
    if u32(a.address) != 0xE3A03201 or u32(b.address) not in (0xE1D315B8, 0xE1D335B8):
        continue
    for op in c.operands:
        if op.type == ARM_OP_IMM and (op.imm & 0xFFFFFFFF) == 0xE0:
            triples.append((a.address, b.address, c.address))
check("C5a", triples == [], "the UPD-shaped (mov 0x10000000 / ldrh / and #0xE0) triple occurs nowhere in the APP")

# No strap reader branches into any known storage-builder/init function.
storage_set = {
    0x400C84BC,  # mountDevice
    0x400C8D80,  # mountVolume (libnand)
    0x400C7930,  # libnand init helper
    0x400C808C,  # libnand record/instance setup
    0x400C8918,  # libnand volume/cache setup
    0x400BD5C8,  # mountDevice(1) + mountVolume(0/7)
    0x400BD608,  # disk-record / mount wrapper
    0x4008B478,  # eSD volume builder
}
branch_to_storage = []
for site in expected_sites:
    k, _ = by_addr[site]
    for ins in insns_all[k + 1 : k + 17]:
        if ins.id and ins.mnemonic in ("b", "bl", "blx"):
            if ins.operands and ins.operands[0].type == ARM_OP_IMM and ins.operands[0].imm in storage_set:
                branch_to_storage.append((site, ins.address, hex(ins.operands[0].imm)))
check("C5b", branch_to_storage == [], "no reader branches to a storage builder/init: %s" % branch_to_storage)

# ---------------------------------------------------------------------------
# 3. Backend inventory
# ---------------------------------------------------------------------------

floopy_a = [r["va"] for r in APP.literal_refs(0x40D6545F)]
floopy_b = [r["va"] for r in APP.literal_refs(0x40D65456)]
check("C6a", floopy_a == [0x4008B4A8, 0x400C8DE0], "FLOOPY-A refs: %s" % [hex(v) for v in floopy_a])
check("C6b", floopy_b == [0x4008B4E0, 0x400C8E00], "FLOOPY-B refs: %s" % [hex(v) for v in floopy_b])


def direct_callers(target: int):
    out = []
    for ins in insns_all:
        if ins.id == 0 or ins.mnemonic not in ("b", "bl", "blx"):
            continue
        if ins.operands and ins.operands[0].type == ARM_OP_IMM and ins.operands[0].imm == target:
            out.append(ins.address)
    return out


raw_hits = []
needle = struct.pack("<I", 0x4008B478)
i = code.find(needle)
while i != -1:
    raw_hits.append(VA_BASE + i)
    i = code.find(needle, i + 1)
check(
    "C6c",
    direct_callers(0x4008B478) == [] and raw_hits == [] and APP.literal_refs(0x4008B478) == [],
    "eSD volume builder 0x4008B478 is unreachable: 0 branches, 0 pointer words, 0 literals",
)
check(
    "C6d",
    blob_string(0x40AEB6EE)[:16] == b"eSD %s %d MB, %d",
    "0x4008B478 references the eSD builder log string: %r" % blob_string(0x40AEB6EE),
)

check(
    "C6e",
    APP.find_strings("IOtrap") == [] and APP.find_strings("unknown media") == [],
    "the UPD's 'IOtrap %x unknown media' dispatch does not exist in the APP",
)

# The APP mount path is hard-wired to libnand instance(1).
check("C7a", u32(0x400BD5D0) == 0xEB002BB9, "0x400BD5D0 bl 0x400C84BC (mountDevice(1))")
check("C7b", u32(0x400BD5F4) == 0xEB002DE1, "0x400BD5F4 bl 0x400C8D80 (mountVolume(0))")
check("C7c", u32(0x400BD5FC) == 0xEB002DDF, "0x400BD5FC bl 0x400C8D80 (mountVolume(7))")
mount_windows = [(0x400BD5C8, 0x400BD608), (0x400C84BC, 0x400C900C), (0x400C808C, 0x400C8218)]
inside = [hex(s) for s in expected_sites if any(lo <= s < hi for lo, hi in mount_windows)]
check("C7d", inside == [], "no strap reader lies inside the libnand mount/volume-builder bodies")
mov_imm_in_mount = []
for lo, hi in mount_windows:
    for a in range(lo, hi, 4):
        if u32(a) == 0xE3A03201:
            mov_imm_in_mount.append(hex(a))
check("C7e", mov_imm_in_mount == [], "no mov #0x10000000 in the libnand mount bodies: %s" % mov_imm_in_mount)
mount_calls_to_reader = []
for lo, hi in mount_windows:
    for a in range(lo, hi, 4):
        w = u32(a)
        if (w >> 28) != 0xF and ((w >> 25) & 0x7) == 0x5:
            # Recompute the B/BL target mechanically instead of trusting a decoder.
            imm26 = (w & 0xFFFFFF) << 2
            if imm26 & 0x2000000:
                imm26 -= 0x4000000
            tgt = (a + 8 + imm26) & 0xFFFFFFFF
            if tgt in expected_sites:
                mount_calls_to_reader.append((hex(a), hex(tgt)))
check("C7f", mount_calls_to_reader == [], "no branch in the mount bodies targets a strap reader: %s" % mount_calls_to_reader)

# ---------------------------------------------------------------------------
# 4. Synthetic controls: the detector can see the UPD shape
# ---------------------------------------------------------------------------

synthetic = struct.pack(
    "<4I",
    0xE3A03201,  # mov r3,#0x10000000
    0xE1D315B8,  # ldrh r1,[r3,#0x58]
    0xE20130E0,  # and r3,r1,#0xE0
    0xE3530040,  # cmp r3,#0x40
)
check("C8a", [a for a, _ in census(synthetic, 0x40000000, STRAP)] == [0x40000004],
      "positive control: UPD-shaped mov/ldrh/and #0xE0 found at +4")

synthetic2 = struct.pack(
    "<5I",
    0xE3A03201,  # mov r3,#0x10000000
    0xE2833040,  # add r3,r3,#0x40          -> 0x10000040
    0xE1D311B8,  # ldrh r1,[r3,#0x18]       -> 0x10000058
    0xE20130E0,  # and r3,r1,#0xE0
    0xE3530040,  # cmp r3,#0x40
)
check("C8b", [a for a, _ in census(synthetic2, 0x40000000, STRAP)] == [0x40000008],
      "positive control: ADD-base + offset form found")

synthetic3 = struct.pack(
    "<4I",
    0xE3A03201,  # mov r3,#0x10000000
    0xE3A02058,  # mov r2,#0x58
    0xE7931002,  # ldr r1,[r3,r2]           -> 0x10000058
    0xE1A00000,  # nop
)
check("C8c", [a for a, _ in census(synthetic3, 0x40000000, STRAP)] == [0x40000008],
      "positive control: register-index form found")

synthetic_neg = struct.pack(
    "<4I",
    0xE3A03201,  # mov r3,#0x10000000
    0xE1D315B0,  # ldrh r1,[r3,#0x50]
    0xE1D315BC,  # ldrh r1,[r3,#0x5c]
    0xE1A00000,
)
check("C8d", census(synthetic_neg, 0x40000000, STRAP) == [], "negative control: +0x50/+0x5c are not reported")

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

verbose = "-v" in sys.argv[1:]
fails = 0
for cid, ok, detail in CHECKS:
    if not ok:
        fails += 1
    if verbose or not ok:
        print("%s %-9s %s" % ("PASS" if ok else "FAIL", cid, detail))
print("\n%d PASS, %d FAIL" % (len(CHECKS) - fails, fails))
if fails:
    sys.exit(1)
sys.exit(0)
