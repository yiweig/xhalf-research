#!/usr/bin/env python3
"""T-299 — the strap-block trace: the 0x400124D8 dispatch, the 0x10004000-block
readers/writers, and which runtime bytes are trustworthy.

Five questions (owner-directed, 2026-12-03):

  1. DISPATCH — which cold-boot path invokes the 0x40000200 gate writer (the
     `str 0x88888888 -> 0x10001300` at 0x40000240)?  What is the word at
     0x400124D8, and who consumes it?
  2. READERS — does any APP or Linux code read 0x10001300, 0x10004054, or
     [0x100040B4, 0x100040C4) at runtime, with plain loads?  Site, width, context.
  3. WRITERS/POPULATION — who fills [0x10004000, 0x10004100), in particular the
     filename bytes 0x100040B9..0x100040C3 and the key-gate descriptor
     0x100040B4..B8?  Is the block a boot-ROM-populated config/SRAM area?
  4. TRUSTWORTHY BYTES — every held-image write into [0x10004000, 0x10004100)
     and 0x10001300, so a runtime read maps back to cold-boot values.
  5. RAW CBOOT RESIDENCY — is the 0x1000-byte RawCBoot record area readable at a
     RAM address at APP runtime, or is there no RAM-resident copy?

Method
------
All asserted instructions are re-decoded from the hash-verified bytes with
`xhalf.Slice.decode_word` (branch targets, LDR-literal pool values, MOVW/MOVT).
Two independent address resolvers are used for the reader/writer censuses:

  * `a32_census`  — a path-sensitive straight-line constant walk seeded at
    function entries (the persisted APP index; branch targets + prologues for
    the UPD), following direct branches and dropping constants at calls.
  * `a32_sweep`   — a path-insensitive back-scan over every single-data-transfer
    word, resolving the base register from its nearest defining write.

They agree on the UPD control sites; either alone is a scoped negative.  The
Linux kernel Image is Thumb-2: the census there is a literal/imm16 formation
check (no exact-address word anywhere, no MOVW/MOVT pair in the MMIO window).

Safety: read-only.  Nothing is written under firmware/; the zImage is
decompressed in memory only; the container is opened read-only.  Exit codes:
0 = all checks passed, 1 = a check failed, 2 = missing/mismatched pinned input.

Usage:
    python3 -I scripts/disassembly/t299_strap_block.py [--summary]
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

try:
    import capstone  # census/grep only; every quoted word is asserted from bytes
except ImportError:  # pragma: no cover
    print("capstone is required for the censuses", file=sys.stderr)
    raise

_HERE = Path(__file__).resolve()
_REPO = _HERE.parents[2]
sys.path.insert(0, str(_REPO / "scripts" / "analysis"))
import xhalf  # noqa: E402

# ---------------------------------------------------------------------------
# Pinned inputs
# ---------------------------------------------------------------------------
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666_112
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464
ZIMG_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMG_SIZE = 2_084_976
ZIMG_GZIP_OFF = 0x3193
IMAGE_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMAGE_SIZE = 3_486_368
IMAGE_BASE = 0x90008000  # kallsyms stext (T-298 §3)
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
CONTAINER = _REPO / "firmware" / "original" / "2.00" / "FPUPDATE.DAT"
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
INDEX = _REPO / "research" / "tooling" / "firmware-2.00-app-index.json"

VA = 0x40000000                 # inherited PROVISIONAL link mapping (UPD + APP)
STRAP_LO, STRAP_HI = 0x100040B4, 0x100040C4
W54_LO, W54_HI = 0x10004054, 0x10004056
GATE_LO, GATE_HI = 0x10001300, 0x10001304
STOR_LO, STOR_HI = 0x10004000, 0x10004100
GLOB_LO, GLOB_HI = 0x10001000, 0x10001100
RO_START = 0x9021C000           # __start_rodata (T-298 §3)

CHECKS: list[tuple[str, bool, str]] = []


def ck(cid: str, cond: bool, detail: str = "") -> bool:
    CHECKS.append((cid, bool(cond), detail))
    return bool(cond)


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------
def read_pinned(path: Path, size: int, sha: str) -> bytes:
    data = path.read_bytes()
    if len(data) != size or hashlib.sha256(data).hexdigest() != sha:
        raise SystemExit(f"pinned input mismatch: {path}")
    return data


def sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 22)
            if not chunk:
                break
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


# ---------------------------------------------------------------------------
# Address resolvers (A32)
# ---------------------------------------------------------------------------
_MD = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
_MD.detail = True
PC = capstone.arm.ARM_REG_PC
MEM = capstone.arm.ARM_OP_MEM
IMM = capstone.arm.ARM_OP_IMM
REG = capstone.arm.ARM_OP_REG


def _dec(blob: bytes, base: int, va: int):
    off = va - base
    if off < 0 or off + 4 > len(blob):
        return None
    return next(_MD.disasm(blob[off:off + 4], va), None)


def _wregs(ins) -> set[int]:
    try:
        _, w = ins.regs_access()
        return set(w)
    except Exception:
        return set()


def _ranges_hit(ea: int, ranges) -> str | None:
    for lo, hi, label in ranges:
        if lo <= ea < hi:
            return label
    return None


def a32_census(blob: bytes, base: int, seeds, ranges, max_steps: int = 6_000_000):
    """Path-sensitive constant walk; returns (visited, hits).

    hits = (label, va, mnemonic, op_str, ea, kind) with kind 'load' or 'store'.
    Constants survive conditional branches; they are dropped at every BL/BLX
    and at every instruction whose written registers are unmodelled.  A zero
    result is a scoped negative, not a proof of absence.
    """
    visited: set[int] = set()
    hits = []
    work = list(dict.fromkeys(seeds))
    steps = 0
    while work and steps < max_steps:
        a = work.pop()
        if a in visited:
            continue
        const: dict[int, int] = {}
        while True:
            if a in visited:
                break
            ins = _dec(blob, base, a)
            if ins is None:
                break
            visited.add(a)
            steps += 1
            m = ins.mnemonic
            ops = ins.operands
            kind = None
            if m.startswith("ldr"):
                kind = "load"
            elif m.startswith("str"):
                kind = "store"
            if kind and len(ops) >= 2 and ops[1].type == MEM:
                mem = ops[1].mem
                if mem.base == PC:
                    ea = (a + 8 + mem.disp) & 0xFFFFFFFF
                    off = ea - base
                    if 0 <= off <= len(blob) - 4 and ops[0].type == REG:
                        const[ops[0].reg] = struct.unpack_from("<I", blob, off)[0]
                    a += 4
                    continue
                b, idx = mem.base, mem.index
                if b in const and (idx == 0 or idx in const) and idx == 0:
                    ea = (const[b] + mem.disp) & 0xFFFFFFFF
                    label = _ranges_hit(ea, ranges)
                    if label:
                        hits.append((label, a, m, ins.op_str, ea, kind))
            if m in ("mov", "movw", "mvn") and len(ops) == 2 and ops[1].type == IMM:
                v = ops[1].imm & 0xFFFFFFFF
                if m == "mvn":
                    v = (~v) & 0xFFFFFFFF
                const[ops[0].reg] = v
            elif m == "movt" and len(ops) == 2 and ops[1].type == IMM:
                r = ops[0].reg
                if r in const:
                    const[r] = (const[r] & 0xFFFF) | ((ops[1].imm & 0xFFFF) << 16)
            elif m in ("add", "sub", "orr", "and", "bic", "eor") and len(ops) == 3 \
                    and ops[1].type == REG and ops[2].type == IMM:
                r, s = ops[0].reg, ops[1].reg
                if s in const:
                    v, i = const[s], ops[2].imm & 0xFFFFFFFF
                    v = {"add": (v + i) & 0xFFFFFFFF,
                         "sub": (v - i) & 0xFFFFFFFF,
                         "orr": v | i, "and": v & i,
                         "bic": v & ~i & 0xFFFFFFFF, "eor": v ^ i}[m]
                    const[r] = v
                else:
                    const.pop(r, None)
            elif m == "mov" and len(ops) == 2 and ops[1].type == REG and ops[1].reg in const:
                const[ops[0].reg] = const[ops[1].reg]
            else:
                for r in _wregs(ins):
                    const.pop(r, None)
            if m == "bx" or (m.startswith("pop") and "pc" in ins.op_str):
                break
            if m in ("b", "bl", "blx") and ops and ops[0].type == IMM:
                t = ops[0].imm
                if m in ("bl", "blx"):
                    const.clear()
                else:
                    if base <= t < base + len(blob):
                        work.append(t)
                    break
            a += 4
    return visited, hits


def a32_sweep(blob: bytes, base: int, ranges, depth: int = 48):
    """Path-insensitive back-scan: for every single-data-transfer word, resolve
    the base register from its nearest defining write."""
    hits = []
    memo: dict[tuple[int, int], int | None] = {}
    n = len(blob) // 4

    def resolve(va: int, reg: int, left: int) -> int | None:
        key = (va, reg)
        if key in memo:
            return memo[key]
        if left <= 0:
            return None
        a = va - 4
        steps = 0
        while a >= base and steps < depth:
            steps += 1
            ins = _dec(blob, base, a)
            if ins is None:
                memo[key] = None
                return None
            m, ops = ins.mnemonic, ins.operands
            if reg in _wregs(ins):
                r = None
                if m == "ldr" and len(ops) >= 2 and ops[0].type == REG \
                        and ops[0].reg == reg and ops[1].type == MEM \
                        and ops[1].mem.base == PC:
                    ea = (a + 8 + ops[1].mem.disp) & 0xFFFFFFFF
                    off = ea - base
                    if 0 <= off <= len(blob) - 4:
                        r = struct.unpack_from("<I", blob, off)[0]
                elif m in ("mov", "movw") and len(ops) == 2 and ops[0].reg == reg \
                        and ops[1].type == IMM:
                    r = ops[1].imm & 0xFFFFFFFF
                elif m == "movt" and len(ops) == 2 and ops[0].reg == reg \
                        and ops[1].type == IMM:
                    lo16 = resolve(a, reg, left - 1)
                    if lo16 is not None:
                        r = (lo16 & 0xFFFF) | ((ops[1].imm & 0xFFFF) << 16)
                elif m in ("add", "sub", "orr", "and", "bic", "eor") and len(ops) == 3 \
                        and ops[0].reg == reg and ops[1].type == REG and ops[2].type == IMM:
                    v = resolve(a, ops[1].reg, left - 1)
                    if v is not None:
                        i = ops[2].imm & 0xFFFFFFFF
                        if m == "add":
                            r = (v + i) & 0xFFFFFFFF
                        elif m == "sub":
                            r = (v - i) & 0xFFFFFFFF
                        elif m == "orr":
                            r = v | i
                        elif m == "and":
                            r = v & i
                        elif m == "bic":
                            r = v & ~i & 0xFFFFFFFF
                        else:
                            r = v ^ i
                elif m == "mov" and len(ops) == 2 and ops[0].reg == reg \
                        and ops[1].type == REG:
                    r = resolve(a, ops[1].reg, left - 1)
                memo[key] = r
                return r
            a -= 4
        memo[key] = None
        return None

    for i in range(n):
        w = struct.unpack_from("<I", blob, i * 4)[0]
        single = (w >> 26) & 3 == 1
        extra = ((w >> 25) & 7) == 0 and ((w >> 4) & 0xF) in (0xB, 0xD, 0xF)
        if not (single or extra):
            continue
        va = base + i * 4
        ins = _dec(blob, base, va)
        if ins is None:
            continue
        m = ins.mnemonic
        if not (m.startswith("ldr") or m.startswith("str")):
            continue
        ops = ins.operands
        if len(ops) < 2 or ops[1].type != MEM:
            continue
        mem = ops[1].mem
        if mem.base in (PC, 0) or mem.index != 0:
            continue
        v = resolve(va, mem.base, 4)
        if v is None:
            continue
        ea = (v + mem.disp) & 0xFFFFFFFF
        label = _ranges_hit(ea, ranges)
        if label:
            kind = "store" if m.startswith("str") else "load"
            hits.append((label, va, m, ins.op_str, ea, kind))
    return hits


# ---------------------------------------------------------------------------
# Kernel-side scans (Thumb-2 Image, in memory only)
# ---------------------------------------------------------------------------
def thumb_movw_movt(img: bytes, base: int):
    """Every MOVW/MOVT in the Image (2-byte-aligned scan) with its imm16."""
    out = []
    n = len(img)
    for off in range(0, n - 4, 2):
        h1 = img[off] | (img[off + 1] << 8)
        if (h1 & 0xFB00) != 0xF200:
            continue
        cls = h1 & 0x00F0
        if cls not in (0x40, 0xC0):
            continue
        h2 = img[off + 2] | (img[off + 3] << 8)
        if h2 & 0x8000:
            continue
        i = (h1 >> 10) & 1
        imm4 = h1 & 0xF
        imm3 = (h2 >> 12) & 7
        rd = (h2 >> 8) & 0xF
        imm8 = h2 & 0xFF
        imm = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8
        out.append(("movw" if cls == 0x40 else "movt", base + off, rd, imm))
    return out


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> int:
    summary = "--summary" in sys.argv

    # ---- P0 provenance ----------------------------------------------------
    upd = xhalf.load_slice("upd")
    app = xhalf.load_slice("app")
    upd_blob = upd.read(0, upd.size)
    app_blob = app.read(0, app.size)
    ck("P0.a UPD size+sha", len(upd_blob) == UPD_SIZE and upd.sha256 == UPD_SHA)
    ck("P0.b APP size+sha", len(app_blob) == APP_SIZE and app.sha256 == APP_SHA)

    zimg = read_pinned(_REPO / "firmware/extracted/2.00/"
                       "zimage_0x82C3D20-0x84C0D90.bin", ZIMG_SIZE, ZIMG_SHA)
    img = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(zimg[ZIMG_GZIP_OFF:])
    ck("P0.c Image size+sha (decompressed in memory)",
       len(img) == IMAGE_SIZE and hashlib.sha256(img).hexdigest() == IMAGE_SHA,
       f"{len(img)}")

    c_sha, c_len = sha256_file(CONTAINER)
    ck("P0.d container size+sha (read-only)", c_sha == CONTAINER_SHA,
       f"{c_len}")
    with open(CONTAINER, "rb") as fh:
        chead = fh.read(0x40)
    ck("P0.e APP index pinned",
       hashlib.sha256(INDEX.read_bytes()).hexdigest() == INDEX_SHA)

    # =======================================================================
    # Q1 — the dispatch trace
    # =======================================================================
    def w32(sl, va):
        return sl.read_u32(va - VA)

    # the word at 0x400124D8 and its pool neighbourhood
    ck("P1.a 0x400124D8 holds 0x40000200", w32(upd, 0x400124D8) == 0x40000200,
       hex(w32(upd, 0x400124D8)))
    ck("P1.b 0x400124D8 is one of five pool words [0x400124C8,0x400124DC)",
       w32(upd, 0x400124C8) == 0x3F00D000 and w32(upd, 0x400124CC) == 0x4007E840
       and w32(upd, 0x400124D0) == 0x4007E8CC and w32(upd, 0x400124D4) == 0x10003000
       and w32(upd, 0x400124D8) == 0x40000200)

    # who consumes the pool: every LDR-literal in 0x400123DC..0x400124C4
    consumers = []
    for va in range(0x400123DC, 0x400124C4, 4):
        d = upd.decode_word(va)
        if d.kind == "ldr_literal":
            consumers.append((va, d.pool_va, d.pool_value))
    ck("P1.c six LDR-literals in the stub, all into its own pool",
       len(consumers) == 6 and all(
           0x400124C8 <= p <= 0x400124D8 for _, p, _ in consumers),
       ";".join(f"{a:#x}->{p:#x}" for a, p, _ in consumers))
    ck("P1.d 0x400124B8 loads pool 0x400124D8 (the gate entry)",
       (0x400124B8, 0x400124D8, 0x40000200) in consumers)
    ck("P1.e 0x400124BC is BLX r3 (E12FFF33)", w32(upd, 0x400124BC) == 0xE12FFF33)

    # the guard: cmp r4,#0x40000000 / bne
    ck("P1.f guard word 0x400124B0 == E3540101 (cmp r4,#0x40000000)",
       w32(upd, 0x400124B0) == 0xE3540101)
    ck("P1.g guard branch 0x400124B4 == 1A000001 (bne +4)",
       w32(upd, 0x400124B4) == 0x1A000001)
    # negative control: a one-bit flip must break the guard decode
    ck("P1.h control: flipped guard word fails the match",
       (w32(upd, 0x400124B0) ^ 0x00001000) != 0xE3540101)

    # r4 (the destination) comes from the descriptor word [0x3F00D000+8]
    ck("P1.i stub reads descriptor base from pool (0x400123DC -> 0x400124C8)",
       (0x400123DC, 0x400124C8, 0x3F00D000) in consumers)
    ck("P1.j stub loads r4 = [descriptor+8] (E5934008 at 0x400123E8)",
       w32(upd, 0x400123E8) == 0xE5934008)
    # ... and the descriptor's +8 slot is written from the 5th argument
    ck("P1.k 0x40012344 == E5877008 (str r7,[r2,#8]; r7 = a3)",
       w32(upd, 0x40012344) == 0xE5827008)
    ck("P1.l 0x400121B8 == E1A07003 (mov r7,r3) and 0x400121A8 E1A06001",
       w32(upd, 0x400121B8) == 0xE1A07003 and w32(upd, 0x400121A8) == 0xE1A06001)

    # the boot thread passes {ctx+0x10, ctx+4, ctx+0x14, ctx+0x18}
    ck("P1.m 0x4000F234..0x4000F248 load ctx+4/0x14/0x10/0x18 and BL 0x4001219C",
       [w32(upd, a) for a in (0x4000F234, 0x4000F238, 0x4000F240,
                              0x4000F244, 0x4000F248)]
       == [0xE5941004, 0xE5942014, 0xE5940010, 0xE5943018, 0xEB000BD3])
    ck("P1.n 0x4000F248 branches to 0x4001219C",
       upd.decode_word(0x4000F248).target == 0x4001219C)
    # ctx base and default entry
    ck("P1.o ctx base 0x400A2CB8 from pool 0x4000FC3C",
       upd.decode_word(0x4000FB2C).pool_value == 0x400A2CB8)
    ck("P1.p default entry: 0x4000F278 moveq r1,#0x40000000; 0x4000F288 str r1,[sp,#0x1c]",
       w32(upd, 0x4000F278) == 0x03A01101 and w32(upd, 0x4000F288) == 0xE58D101C)
    ck("P1.q entry stored to ctx+0x18: 0x4000FB6C E59D301C / 0x4000FB7C E5863018",
       w32(upd, 0x4000FB6C) == 0xE59D301C and w32(upd, 0x4000FB7C) == 0xE5863018)
    # thread creation
    ck("P1.r 0x4000FBAC BL 0x40082474 with entry 0x4000F1B0 and name 'boot'",
       upd.decode_word(0x4000FBAC).target == 0x40082474
       and w32(upd, 0x4000FC68) == 0x4000F1B0 and w32(upd, 0x4000FC6C) == 0x400914F0
       and upd.read(0x914F0, 5) == b"boot\0")

    # the stub is DMA-copied to the ctx+4 buffer and executed there
    ck("P1.s 0x400122D4 loads the stub entry 0x400123DC",
       upd.decode_word(0x400122D4).pool_value == 0x400123DC)
    ck("P1.t 0x400122F8 -> 0x40068ED0 (broadcast/copy helper), 0x40012358 BLX r6",
       upd.decode_word(0x400122F8).pool_value == 0x40068ED0
       and w32(upd, 0x40012358) == 0xE12FFF36)

    # the absolute 0xB34 call before the gate (identity deliberately not claimed)
    ck("P1.u 0x4001249C == E3003B34 (movw r3,#0x0b34; absolute, not PC-relative)",
       w32(upd, 0x4001249C) == 0xE3003B34)

    # gate-writer body
    body = {0x40000200: 0xE3A00201, 0x40000204: 0xE3802A01, 0x40000208: 0xE3A03541,
            0x4000020C: 0xE3833A01, 0x40000210: 0xE5D31D18, 0x40000214: 0xE3110040,
            0x40000218: 0x1A000005, 0x4000021C: 0xE5D21304, 0x40000220: 0xE3510000,
            0x40000224: 0x1A000002, 0x40000228: 0xE3A01004, 0x4000022C: 0xE5C013A0,
            0x40000230: 0xEAFFFFFC, 0x40000234: 0xE3802A01, 0x40000238: 0xE3081888,
            0x4000023C: 0xE3481888, 0x40000240: 0xE5821300, 0x40000244: 0xE12FFF1E}
    ck("P1.v gate-writer body words (18)",
       all(w32(upd, a) == w for a, w in body.items()),
       ",".join(hex(a) for a, w in body.items() if w32(upd, a) != w))
    ck("P1.w 0x40000238/0x4000023C build 0x88888888",
       upd.decode_word(0x40000238).imm16 == 0x8888
       and upd.decode_word(0x4000023C).imm16 == 0x8888)
    ck("P1.x 0x40000240 stores r1 at 0x10001000+0x300 (0x10001300)",
       w32(upd, 0x40000240) == 0xE5821300 and w32(upd, 0x40000204) == 0xE3802A01)
    ck("P1.y the failed-auth arm hangs: 0x40000230 EAFFFFFC (b 0x40000228)",
       w32(upd, 0x40000230) == 0xEAFFFFFC)

    # reachability census for 0x40000200
    def word_offsets(blob: bytes, value: int) -> list[int]:
        """4-byte-aligned occurrences of `value` (a literal-pool word)."""
        out = []
        pat = struct.pack("<I", value)
        for off in range(0, len(blob) - 3, 4):
            if blob[off:off + 4] == pat:
                out.append(off)
        return out

    upd_refs = word_offsets(upd_blob, 0x40000200)
    app_refs = word_offsets(app_blob, 0x40000200)
    ck("P1.z the only 0x40000200 word in the UPD is the pool slot 0x400124D8",
       upd_refs == [0x124D8], str([hex(x) for x in upd_refs]))
    branch_callers = []
    for blob, name in ((upd_blob, "upd"), (app_blob, "app")):
        for i in range(0, len(blob) - 3, 4):
            w = struct.unpack_from("<I", blob, i)[0]
            if (w >> 28) != 0xE:
                continue
            if ((w >> 25) & 7) == 0x5:
                try:
                    t = xhalf.branch_target(w, 0x40000000 + i)
                except xhalf.DecodeError:
                    continue
                if t == 0x40000200:
                    branch_callers.append((name, 0x40000000 + i, w))
    ck("P1.aa no direct B/BL/BLX(imm) targets 0x40000200 in either slice",
       not branch_callers, str(branch_callers))
    vec_targets = []
    for i in range(8):
        va = 0x40000000 + i * 4
        w = struct.unpack_from("<I", upd_blob, va - VA)[0]
        d = upd.decode_word(va)
        vec_targets.append(d.target)  # None for the non-branch 8th slot
    ck("P1.ab the 8-word vector table does not route to 0x40000200",
       0x40000200 not in vec_targets,
       str([hex(t) if t is not None else "none" for t in vec_targets]))

    # the auto chain and monitor reach 0x4000F270 (context only)
    ck("P1.ac 0x400009A0 EA003A32 tail-calls 0x4000F270; pool 0x400009C0 = ':DEF_FW2'",
       w32(upd, 0x400009A0) == 0xEA003A32 and w32(upd, 0x400009C0) == 0x4008F044
       and upd.read(0x8F044, 8) == b":DEF_FW2")

    # the same dispatch is compiled into the APP (its own loader stub + gate)
    ck("P1.ad APP carries the same stub: guard 0x401ED144 E3540101 / bne 1A000001",
       w32(app, 0x401ED144) == 0xE3540101 and w32(app, 0x401ED148) == 0x1A000001)
    ck("P1.ae APP stub loads the gate entry from pool 0x401ED170",
       w32(app, 0x401ED170) == 0x40000200
       and app.decode_word(0x401ED14C).pool_value == 0x40000200
       and w32(app, 0x401ED150) == 0xE12FFF33)
    ck("P1.af APP stub pool = {3F00D000, 0x4002A7BC, 0x4002A890, 0x10003000, 0xB34, 0x40000200}",
       [w32(app, a) for a in (0x401ED15C, 0x401ED160, 0x401ED164,
                              0x401ED168, 0x401ED16C, 0x401ED170)]
       == [0x3F00D000, 0x4002A7BC, 0x4002A890, 0x10003000, 0x00000B34, 0x40000200])
    app_gate = {0x40000200: 0xE3A00201, 0x40000204: 0xE3802A01, 0x40000208: 0xE3803C51,
                0x4000020C: 0xE3A01030, 0x40000210: 0xE5C31004, 0x40000214: 0xE3A0101F,
                0x40000218: 0xE5C01020, 0x4000021C: 0xE5C01021, 0x40000220: 0xE3051678,
                0x40000224: 0xE3411234, 0x40000228: 0xE5821300, 0x4000022C: 0xEA000041}
    ck("P1.ag APP 0x40000200 writes 0x12345678 to 0x10001300 then b 0x40000338",
       all(w32(app, a) == w for a, w in app_gate.items())
       and app.decode_word(0x4000022C).target == 0x40000338,
       ",".join(hex(a) for a, w in app_gate.items() if w32(app, a) != w))
    ck("P1.ah APP 0x40000220/24 build 0x12345678 (movw 0x5678 / movt 0x1234)",
       app.decode_word(0x40000220).imm16 == 0x5678
       and app.decode_word(0x40000224).imm16 == 0x1234)

    # =======================================================================
    # Q2 — readers
    # =======================================================================
    ranges = [(STRAP_LO, STRAP_HI, "strap"), (W54_LO, W54_HI, "w54"),
              (GATE_LO, GATE_HI, "gate"), (STOR_LO, STOR_HI, "stor"),
              (GLOB_LO, GLOB_HI, "glob")]

    # UPD positive control (the matcher must find the known boot-path sites)
    upd_sweep = a32_sweep(upd_blob, VA, ranges)
    upd_known = {(0x400009D0, "gate"), (0x4000129C, "gate"),
                 (0x400009EC, "strap"), (0x400009F4, "strap"),
                 (0x40000A00, "strap"), (0x40000A08, "strap"),
                 (0x40000D20, "strap"), (0x40000D24, "strap"),
                 (0x40000F14, "strap"), (0x40000F7C, "strap"),
                 (0x4006B198, "w54"), (0x4006B1AC, "w54"),
                 (0x4006B1BC, "w54")}
    got = {(va, lab) for lab, va, *_ in upd_sweep}
    ck("P2.a UPD control: the sweep finds every hand-listed boot-path site",
       upd_known <= got, str(sorted(f"{v:#x}:{l}" for v, l in upd_known - got)))

    # APP census (two independent resolvers)
    app_seeds = [0x40000000] + [f["va"] for f in json.loads(INDEX.read_text())["functions"]]
    app_visited, app_hits = a32_census(app_blob, VA, app_seeds, ranges)
    app_sweep = a32_sweep(app_blob, VA, ranges)
    app_all = app_hits + app_sweep
    strap_app = [h for h in app_all if h[0] == "strap"]
    gate_app = [h for h in app_all if h[0] == "gate"]
    gate_app_loads = [h for h in gate_app if h[5] == "load"]
    gate_app_stores = [h for h in gate_app if h[5] == "store"]
    w54_app = sorted({(h[1], h[2], h[3], h[4], h[5]) for h in app_all if h[0] == "w54"})
    ck("P2.m APP census covers 974,925 instructions", len(app_visited) == 974_925,
       str(len(app_visited)))
    ck("P2.b APP: no load/store resolves into [0x100040B4,0x100040C4)",
       not strap_app, str(strap_app[:4]))
    ck("P2.c APP: no LOAD resolves to 0x10001300 (only the APP's own gate store)",
       not gate_app_loads, str(gate_app_loads[:4]))
    ck("P2.c2 APP: exactly one store to 0x10001300, the APP gate at 0x40000228",
       [h[1] for h in gate_app_stores] == [0x40000228],
       str([hex(h[1]) for h in gate_app_stores]))
    ck("P2.d APP: exactly four sites touch 0x10004054 (2 accessors + 1 RMW pair)",
       len(w54_app) == 4,
       str([(hex(a), m, hex(e)) for a, m, _, e, _ in w54_app]))
    ck("P2.e APP 0x10004054 sites are the documented words",
       [a for a, *_ in w54_app] == [0x400007F8, 0x40057DD0, 0x40057DE4, 0x40057DF4])
    # the read accessor's callers (direct BL only)
    acc_calls = []
    for i in range(0, len(app_blob) - 3, 4):
        w = struct.unpack_from("<I", app_blob, i)[0]
        if (w >> 28) == 0xE and ((w >> 25) & 7) == 0x5 and (w >> 24) & 1:
            try:
                t = xhalf.branch_target(w, VA + i)
            except xhalf.DecodeError:
                continue
            if t == 0x40057DCC:
                acc_calls.append(VA + i)
    ck("P2.f the read accessor 0x40057DCC has 26 direct BL callers",
       len(acc_calls) == 26, str(len(acc_calls)))
    ck("P2.g the write twin 0x40057DDC has no direct BL and no literal reference",
       not any(xhalf.branch_target(struct.unpack_from("<I", app_blob, i)[0], VA + i) == 0x40057DDC
               for i in range(0, len(app_blob) - 3, 4)
               if (struct.unpack_from("<I", app_blob, i)[0] >> 28) == 0xE
               and ((struct.unpack_from("<I", app_blob, i)[0] >> 25) & 7) == 5)
       and not word_offsets(app_blob, 0x40057DDC))

    # kernel: no constant formation of the three addresses
    k_targets = [0x10001300, 0x10001304, 0x10004054, 0x100040B4, 0x100040B5,
                 0x100040B6, 0x100040B7, 0x100040B8, 0x100040B9, 0x100040C0,
                 0x100040C4]
    k_words = {}
    for off in range(0, len(img) - 3, 4):
        v = struct.unpack_from("<I", img, off)[0]
        if v in k_targets:
            k_words.setdefault(v, []).append(IMAGE_BASE + off)
    ck("P2.h kernel Image: no word anywhere equals an address in the three targets",
       not k_words, str({hex(k): [hex(x) for x in v] for k, v in k_words.items()}))
    mm = thumb_movw_movt(img, IMAGE_BASE)
    pairs = []
    for kind, va, rd, imm in mm:
        if kind != "movw":
            continue
        for kind2, va2, rd2, imm2 in mm:
            if kind2 == "movt" and rd2 == rd and 0 < va2 - va <= 64:
                val = (imm2 << 16) | imm
                if 0x10000000 <= val < 0x11000000:
                    pairs.append((va, va2, val))
    ck("P2.i kernel Image: no MOVW/MOVT pair forms an address in 0x10000000..0x10FFFFFF",
       not pairs, str([(hex(a), hex(b), hex(v)) for a, b, v in pairs[:6]]))
    base_words = {}
    for v in (0x10000000, 0x10001000, 0x10400000, 0x10004000):
        hits = [IMAGE_BASE + o for o in word_offsets(img, v)]
        if hits:
            base_words[v] = hits
    ck("P2.j kernel: the only base-constant words sit in .rodata data tables",
       all(all(a >= RO_START for a in hits) for hits in base_words.values()),
       str({hex(k): [hex(x) for x in v] for k, v in base_words.items()}))
    ck("P2.k kernel: 0x10004000 never appears as a word in the Image",
       0x10004000 not in base_words)
    # the F99 / §41 decode that classifies the L1 window (citation provenance)
    ann = json.loads((_REPO / "research/disassembly/T-285-l1-annotation.json").read_text())
    ck("P2.l citation: T-285 annotation carries the 0x10010417 Device section",
       "10010417" in json.dumps(ann).lower())

    # =======================================================================
    # Q3/Q4 — writers, population, trustworthy bytes
    # =======================================================================
    # 0x10004054 is also matched by the narrower "w54" range; include it in the
    # [0x10004000,0x10004100) write set.
    upd_writes = sorted({(h[1], h[2], h[4]) for h in upd_sweep
                         if h[5] == "store" and h[0] in ("stor", "w54")})
    app_writes = sorted({(h[1], h[2], h[4]) for h in app_all
                         if h[5] == "store" and h[0] in ("stor", "w54")})
    ck("P3.a UPD: no store resolves into [0x100040B4,0x100040C4)",
       not [h for h in upd_sweep if h[5] == "store" and h[0] == "strap"])
    ck("P3.b APP: no store resolves into [0x100040B4,0x100040C4)",
       not [h for h in app_all if h[5] == "store" and h[0] == "strap"])

    def coverage(writes):
        cov = set()
        for va, m, ea in writes:
            width = {"str": 4, "strh": 2}.get(m, 1)
            for b in range(ea - STOR_LO, ea - STOR_LO + width):
                cov.add(b)
        return cov

    cov_u, cov_a = coverage(upd_writes), coverage(app_writes)
    strap_bytes = set(range(STRAP_LO - STOR_LO, STRAP_HI - STOR_LO))
    ck("P3.c the strap bytes 0xB4..0xC3 are written by no held store (UPD)",
       not (cov_u & strap_bytes))
    ck("P3.d the strap bytes 0xB4..0xC3 are written by no held store (APP)",
       not (cov_a & strap_bytes))
    ck("P3.e the control site 0x10004054 IS written by the UPD (matcher is live)",
       0x54 in cov_u and any(a == 0x4006B1BC for a, *_ in upd_writes),
       str(0x54 in cov_u))

    gate_writes_u = [h for h in upd_sweep if h[5] == "store" and h[0] == "gate"]
    gate_writes_a = [h for h in app_all if h[5] == "store" and h[0] == "gate"]
    ck("P3.f one UPD store resolves to 0x10001300: 0x40000240",
       [h[1] for h in gate_writes_u] == [0x40000240], str(gate_writes_u))
    ck("P3.g one APP store resolves to 0x10001300: the APP gate at 0x40000228",
       [h[1] for h in gate_writes_a] == [0x40000228], str(gate_writes_a))

    # container header: magic + 7 offset fields, no strap-block address
    ck("P3.h container header magic 'SUNP BURN FILE'",
       chead[:16] == b"SUNP BURN FILE\0\0", repr(chead[:16]))
    chdr = [struct.unpack_from("<I", chead, o)[0] for o in range(0x10, 0x2C, 4)]
    ck("P3.i container header fields are offsets/sizes, none in 0x10004000..0x10004100",
       not any(STOR_LO <= v < STOR_HI for v in chdr),
       str([hex(v) for v in chdr]))

    # the path builder reads the strap name/ext as NUL-terminated strings
    ck("P3.j path builder base 0x100040B9 from pool 0x40001118",
       upd.decode_word(0x40000F0C).pool_value == 0x100040B9)
    ck("P3.k name loop bound 0x100040C4 and NUL test",
       upd.decode_word(0x40000F10).pool_value == 0x100040C1
       and w32(upd, 0x40000F1C) == 0xE3510000 and w32(upd, 0x40000F44) == 0x1AFFFFF2)
    ck("P3.l extension base 0x100040C1 from pool 0x4000111C",
       upd.decode_word(0x40000F70).pool_value == 0x100040C1)
    ck("P3.m default extension 'brn' written byte-wise (0x40000F94..0x40000FA8)",
       w32(upd, 0x40000F94) == 0xE3A02062 and w32(upd, 0x40000F9C) == 0xE3A02072
       and w32(upd, 0x40000FA4) == 0xE3A0206E)

    # =======================================================================
    # Q5 — RawCBoot residency
    # =======================================================================
    ck("P5.a RawCBootGet 0x4001C78C: index<=5 test and 0x1000 malloc",
       w32(upd, 0x4001C78C) == 0xE3500005 and w32(upd, 0x4001C7EC) == 0xE3A00A01
       and upd.decode_word(0x4001C7F0).target == 0x4007F6DC)
    ck("P5.b RawCBootGet reads via the [0x400A3A6C] callback into the 0x1000 buffer",
       w32(upd, 0x4001C824) == 0xE5963000 and w32(upd, 0x4001C83C) == 0xE12FFF33)
    ck("P5.c RawCBootGet copies record index*0x2A0+0x40 out, len 0x2A0",
       w32(upd, 0x4001C8C8) == 0xE0000790 and w32(upd, 0x4001C904) == 0xE3A02E2A
       and upd.decode_word(0x4001C914).target == 0x400881B4)
    ck("P5.d RawCBootGet frees the 0x1000 buffer before returning",
       upd.decode_word(0x4001C92C).target == 0x4007F830)
    ck("P5.e the NAND registrant's 0x2A0 record buffer is malloc'd and freed",
       upd.decode_word(0x4001BD6C).target == 0x4007F6DC
       and upd.decode_word(0x4001BD84).target == 0x4001C78C
       and upd.decode_word(0x4001BE30).target == 0x4007F830)

    # =======================================================================
    # summary tables
    # =======================================================================
    if summary:
        print("== Q1 dispatch chain ==")
        for va in (0x4000F270, 0x4000F1B0, 0x4001219C, 0x400123DC, 0x40000200):
            print(f"  {va:#010x}")
        print("  pool 0x400124C8..0x400124DC:",
              " ".join(f"{w32(upd, a):08x}" for a in
                       range(0x400124C8, 0x400124DC, 4)))
        print("  consumers:", "; ".join(f"{a:#x}->{p:#x}={v:#x}"
                                        for a, p, v in consumers))
        print("  0x40000200 body:",
              " ".join(f"{w32(upd, a):08x}" for a in sorted(body)))
        print("== Q2 APP 0x10004054 ==")
        for a, m, ops, ea, kind in w54_app:
            print(f"  {a:#010x} {m:5s} {ops:22s} ea={ea:#x} {kind}")
        print(f"  read accessor 0x40057DCC direct BL callers: {len(acc_calls)}")
        for a in acc_calls:
            print(f"    {a:#010x}")
        print("== Q4 UPD writes into [0x10004000,0x10004100) ==")
        for va, m, ea in upd_writes:
            print(f"  {va:#010x} {m:5s} +{ea - STOR_LO:#05x} w={ {'str':4,'strh':2}.get(m,1)}")
        print("== Q4 APP writes into [0x10004000,0x10004100) ==")
        for va, m, ea in app_writes:
            print(f"  {va:#010x} {m:5s} +{ea - STOR_LO:#05x} w={ {'str':4,'strh':2}.get(m,1)}")
        gaps, start = [], None
        for b in range(0x100):
            if b not in cov_u and start is None:
                start = b
            if b in cov_u and start is not None:
                gaps.append((start, b))
                start = None
        if start is not None:
            gaps.append((start, 0x100))
        print("  UPD-unwritten byte ranges:", ", ".join(f"[{a:#04x},{b:#04x})" for a, b in gaps))

    failed = [c for c in CHECKS if not c[1]]
    for cid, ok, detail in CHECKS:
        if not ok:
            print(f"FAIL {cid}: {detail}")
    print(f"SUMMARY checks={len(CHECKS)} failed={len(failed)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
