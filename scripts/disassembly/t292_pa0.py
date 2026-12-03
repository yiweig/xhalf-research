#!/usr/bin/env python3
"""T-292 — what happened to PA 0 / the `0xB34` service? (static, read-only)

Question: the C' read of PA 0 (T-289c/F102) shows a real ARMv7 vector table at
0x0..0x2C and zeros through 0xC60, while two `blx 0xB34` callers expect code at
PA 0xB34 (T-161/T-291).  Which of H-a (volatile RAM written then cleared),
H-b (ROM/SRAM whose visibility is switched), H-c (stale cache) or H-d (dead
callers) explains it?

This script asserts only facts reproducible from hash-pinned inputs:

  P0  provenance of the four held components and the three C' captures.
  P1  writers of [0, 0x10000): a conservative constant-address store census
      over APP / UPD / zImage, with positive and negative controls; the only
      in-APP low store is a cold-path null-pointer write; the UPD and zImage
      have none.  The APP reset builder and map helper contain no low store
      and no MMIO store.
  P2  low-window / remap controls: the UPD boot path installs L1[0] =
      0x0001D406 (VA [0,1 MiB) -> PA 0) before the handoff; the APP map helper
      writes the same descriptor; no held code writes 0x10000100 and no held
      name table labels a low-window remap register; the early-path MMIO
      writes are enumerated with roles UNKNOWN.
  P3  cache coherency of the C' read: the payload's 106 words are embedded and
      censused — it cleans only the translation-table line (2 x DCCMVAU) and
      invalidates the TLB (2 x TLBIMVA); it performs no data-cache invalidate
      over the target range.  The descriptor is Normal WB-WA (cacheable).
  P4  reachability: the first stage maps VA 0 -> PA 0 (0x4000F778 -> 0x400007C0)
      and calls `blx 0xB34` at 0x400124A0 immediately before calling the loaded
      image's 0x40000200; the APP backdoor's `blx 0xB34` at 0x4000063C follows
      the gate at 0x40000340 whose outputs F100 measured on four boots.
  P5  the vector table is not a byte copy of any held image; the only held
      table of the same shape is the UPD's own at file 0, with a *different*
      handler layout.

Own mask decoders are used for every asserted instruction word; Capstone 5.0.7
is used only for the bounded constant-propagation store census.  All ranges are
end-exclusive.  No file is written; firmware is opened read-only through xhalf.

Exit codes: 0 = all checks passed; 1 = a check failed; 2 = input/tool failure.
"""

from __future__ import annotations

import hashlib
import re
import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "analysis"))

try:
    import xhalf
except Exception as exc:  # pragma: no cover - environment failure
    print("FATAL: cannot import scripts/analysis/xhalf.py: %s" % exc)
    raise SystemExit(2)

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    from capstone.arm import ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM
except Exception as exc:  # pragma: no cover - environment failure
    print("FATAL: capstone is required for the bounded census: %s" % exc)
    raise SystemExit(2)

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 0x0A2A00
ZIMAGE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMAGE_SIZE = 0x1FD070
SQFS_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SQFS_SIZE = 0x90EB00

CAP_ROUND1 = REPO / "research/captures/cprime-round1-capture-2026-12-02.txt"
CAP_CONT = REPO / "research/captures/cprime-continuation-capture-2026-12-02.txt"
CAP_SVC = REPO / "research/captures/cprime-service-region-2026-12-02.txt"
CAP_ROUND1_SHA = "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd"
CAP_CONT_SHA = "013ab71402e0e76d20f87535e69a2d0916d61c813247a515b68e64d900e9d74a"
CAP_SVC_SHA = "2e4ac05dcff4af2df5400ff6b4a70a09948c88bc143bb8a7223d5529fae27906"

# The PA-0 vector words captured by T-289 round 1 (PA 0x00..0x28).
PA0_VEC = {
    0x00: 0xEA00007E, 0x04: 0xEA0000CD, 0x08: 0xEA0000D0,
    0x0C: 0xEA0000D7, 0x10: 0xEA0000DA, 0x14: 0xEA0000DD,
    0x18: 0xEA0000DD, 0x1C: 0xE24EE004, 0x20: 0xE88D4009,
    0x24: 0xE3A00007, 0x28: 0xEA0000E1,
}

# The T-289 C' payload, 106 words (report §5.1, image SHA 2f583e99…).
CPRIME = [
    0xE59FC184, 0xE58C0018, 0xE58C101C, 0xE59C3020, 0xE2833001, 0xE58C3020,
    0xE59F2170, 0xE1530002, 0x1A000054, 0xE10F2000, 0xE58C2038, 0xF10C00C0,
    0xE59C0004, 0xE59C1008, 0xE59C200C, 0xE3500004, 0x13A020E0, 0x1A000048,
    0xE3510000, 0x13A020E0, 0x1A000045, 0xE3520E16, 0x13A020E0, 0x1A000042,
    0xEE122F10, 0xE59F3128, 0xE1520003, 0x13A020E2, 0x1A00003D, 0xEE122F50,
    0xE3520021, 0x13A020E2, 0x1A000039, 0xEE132F10, 0xE3520001, 0x13A020E2,
    0x1A000035, 0xE59F1108, 0xE3052615, 0xE3A00010, 0xE4913004, 0xE1530002,
    0x13A020E4, 0x1A00002E, 0xE2500001, 0x1AFFFFF9, 0xE59F30D8, 0xE5932000,
    0xE58C2034, 0xE3520000, 0x13A020E3, 0x1A000026, 0xE59F20C4, 0xE5832000,
    0xEE073F3B, 0xF57FF04F, 0xE3A00000, 0xEE080F37, 0xF57FF04F, 0xF57FF06F,
    0xE28C0040, 0xE3A01000, 0xE3A0C000, 0xE3510E16, 0x2A000003, 0xE4912004,
    0xE4802004, 0xE08CC002, 0xEAFFFFF9, 0xE1A0200C, 0xE59FC06C, 0xE58C202C,
    0xE3A00058, 0xE58C0028, 0xE59F2070, 0xE58C2030, 0xE3A02001, 0xE58C2024,
    0xE3A02000, 0xE5832000, 0xEE073F3B, 0xF57FF04F, 0xE3A00000, 0xEE080F37,
    0xF57FF04F, 0xF57FF06F, 0xE5932000, 0xE58C203C, 0xE3520000, 0x13A020E5,
    0x0A000000, 0xE58C2024, 0xE59C2038, 0xE121F002, 0xE59C0018, 0xE59C101C,
    0xE59FF000, 0xE320F000, 0x4005B90C, 0x40E4EB00, 0x5A5A0001, 0x3F00404A,
    0x3F004000, 0x3F006001, 0x52454144, 0x3F006000,
]

CHECKS: list[tuple[str, bool, str]] = []


def ck(cid: str, cond: bool, detail: str) -> None:
    CHECKS.append((cid, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + cid + "  " + detail)


# ---------------------------------------------------------------------------
# small instruction decoders (own masks; A32 little-endian)
# ---------------------------------------------------------------------------

def cond(w: int) -> int:
    return (w >> 28) & 0xF


def is_b_bl(w: int) -> bool:
    return cond(w) != 0xF and ((w >> 25) & 0x7) == 0x5


def is_blx_imm(w: int) -> bool:
    return cond(w) == 0xF and ((w >> 25) & 0x7) == 0x5


def branch_target(w: int, va: int) -> int:
    """A32 B/BL/BLX(imm) target, bit-exact (BLX H is added at bit 1)."""
    if is_blx_imm(w):
        imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
    else:
        imm26 = (w & 0xFFFFFF) << 2
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    return (va + 8 + imm26) & 0xFFFFFFFF


def is_ldr_lit(w: int) -> bool:
    return (
        cond(w) != 0xF
        and ((w >> 26) & 0x3) == 0x1
        and ((w >> 25) & 0x1) == 0
        and ((w >> 24) & 0x1) == 1
        and ((w >> 22) & 0x1) == 0
        and ((w >> 21) & 0x1) == 0
        and ((w >> 20) & 0x1) == 1
        and ((w >> 16) & 0xF) == 0xF
    )


def ldr_lit_pool(w: int, va: int) -> int:
    imm = w & 0xFFF
    return (va + 8 + (imm if (w >> 23) & 1 else -imm)) & 0xFFFFFFFF


def is_cp15_write(w: int) -> bool:
    """MCR p15: cond!=1111, bits[27:24]=1110, bit4=1, bits[11:8]=1111, L=0."""
    return (
        cond(w) != 0xF
        and ((w >> 24) & 0xF) == 0xE
        and ((w >> 4) & 0x1) == 1
        and ((w >> 8) & 0xF) == 0xF
        and ((w >> 20) & 0x1) == 0
    )


def cp15_fields(w: int) -> tuple[int, int, int]:
    """(CRn, CRm, opc2) of an MCR/MRC word."""
    return (w >> 16) & 0xF, w & 0xF, (w >> 5) & 0x7


def is_str_imm(w: int) -> bool:
    return (
        cond(w) != 0xF
        and ((w >> 26) & 0x3) == 0x1
        and ((w >> 25) & 0x1) == 0
        and ((w >> 24) & 0x1) == 1
        and ((w >> 23) & 0x1) == 1
        and ((w >> 22) & 0x1) == 0
        and ((w >> 21) & 0x1) == 0
        and ((w >> 20) & 0x1) == 0
    )


# ---------------------------------------------------------------------------
# bounded constant-address store census
# ---------------------------------------------------------------------------

_MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
_MD.detail = True
_BRANCHY = {
    "b", "bl", "blx", "bx", "cbz", "cbnz", "tbb", "tbh",
    "push", "pop", "ldm", "ldmia", "ldmdb", "ldmib",
    "stm", "stmia", "stmdb", "stmib", "svc", "bkpt",
}


def low_store_census(blob: bytes, base: int, low: int = 0,
                     high: int = 0x10000,
                     limit: int | None = None) -> list[tuple[int, str, str, int]]:
    """Conservative straight-line constant propagation + store census.

    Tracks only MOV/MOVW/MOVT/ADD/SUB/ORR-immediate and LDR-literal values.
    Constants are dropped at every branch, at push/pop/LDM/STM, and at any
    instruction whose written registers are not explicitly modelled.  A store
    is reported when its base (and index, if any) are known constants and the
    effective address is in [0, low).

    This is deliberately under-approximate: it cannot follow a value across a
    branch or through memory, so a zero result is a scoped negative, not proof
    of no writer.
    """
    n = len(blob) // 4
    if limit is not None:
        n = min(n, limit)
    const: dict[int, int] = {}
    hits: list[tuple[int, str, str, int]] = []
    for i in range(n):
        off = i * 4
        va = base + off
        ins = next(_MD.disasm(blob[off:off + 4], va), None)
        if ins is None:
            const = {}
            continue
        m = ins.mnemonic
        ops = ins.operands
        if m in _BRANCHY:
            const = {}
            continue

        wr: int | None = None
        val: int | None = None
        if m in ("mov", "movs") and len(ops) >= 2 and ops[0].type == ARM_OP_REG:
            wr = ops[0].reg
            if ops[1].type == ARM_OP_IMM:
                val = ops[1].imm & 0xFFFFFFFF
        elif m == "movw" and len(ops) >= 2 and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_IMM:
            wr = ops[0].reg
            val = ops[1].imm & 0xFFFF
        elif m == "movt" and len(ops) >= 2 and ops[0].type == ARM_OP_REG and ops[1].type == ARM_OP_IMM:
            wr = ops[0].reg
            hi = (ops[1].imm & 0xFFFF) << 16
            if wr in const and const[wr] <= 0xFFFF:
                val = hi | const[wr]
        elif m in ("add", "adds", "sub", "subs") and len(ops) >= 3:
            wr = ops[0].reg if ops[0].type == ARM_OP_REG else None
            if (ops[1].type == ARM_OP_REG and ops[2].type == ARM_OP_IMM
                    and ops[1].reg in const):
                c = const[ops[1].reg]
                val = ((c + ops[2].imm) if m.startswith("add") else (c - ops[2].imm)) & 0xFFFFFFFF
        elif m in ("orr", "orrs") and len(ops) >= 3:
            wr = ops[0].reg if ops[0].type == ARM_OP_REG else None
            if (ops[1].type == ARM_OP_REG and ops[2].type == ARM_OP_IMM
                    and ops[1].reg in const):
                val = (const[ops[1].reg] | ops[2].imm) & 0xFFFFFFFF
        elif m == "ldr" and len(ops) >= 2 and ops[0].type == ARM_OP_REG:
            mem = ops[1]
            if (mem.type == ARM_OP_MEM and mem.mem.base == 15
                    and mem.mem.index == 0 and is_ldr_lit(
                        struct.unpack_from("<I", blob, off)[0])):
                wr = ops[0].reg
                pool = ldr_lit_pool(struct.unpack_from("<I", blob, off)[0], va)
                if 0 <= pool - base and pool - base + 4 <= len(blob):
                    val = struct.unpack_from("<I", blob, pool - base)[0]

        if m in ("str", "strb", "strh", "strd") and len(ops) >= 2 and ops[1].type == ARM_OP_MEM:
            mem = ops[1]
            b = mem.mem.base
            idx = mem.mem.index
            if b in const and (idx == 0 or idx in const):
                ea = const[b] + mem.mem.disp
                if idx != 0:
                    ea += const[idx]
                ea &= 0xFFFFFFFF
                if low <= ea < high:
                    hits.append((va, m, ins.op_str, ea))

        if m in ("str", "strb", "strh", "strd"):
            continue
        if wr is not None:
            if val is not None:
                const[wr] = val
            else:
                const.pop(wr, None)
        elif (ops and ops[0].type == ARM_OP_REG
              and not m.startswith(("cmp", "tst", "teq", "cmn", "str", "stm", "push"))):
            # conservative: a register-writing instruction we did not model
            # invalidates the destination constant.
            const.pop(ops[0].reg, None)
    return hits


def mmio_store_census(blob: bytes, base: int, lo: int, hi: int) -> list[tuple[int, str, str, int]]:
    """Constant-address store census restricted to [lo, hi)."""
    return low_store_census(blob, base, low=lo, high=hi)


# ---------------------------------------------------------------------------
# capture parsers
# ---------------------------------------------------------------------------

def parse_pa_capture(path: Path) -> dict[int, int]:
    words: dict[int, int] = {}
    for line in path.read_text(encoding="ascii", errors="strict").splitlines():
        for addr, val in re.findall(r"([0-9a-fA-F]{3,6}):([0-9a-fA-F]{8})", line):
            words[int(addr, 16)] = int(val, 16)
    return words


def parse_block_words(path: Path) -> dict[int, int]:
    """Parse the round-1 output-block capture into {output VA: word}."""
    words: dict[int, int] = {}
    for line in path.read_text(encoding="ascii", errors="strict").splitlines():
        m = re.match(r"^0x([0-9a-fA-F]+)\s+((?:[0-9a-fA-F]{8}\s*)+)$", line.strip())
        if not m:
            continue
        b = int(m.group(1), 16)
        vals = [int(x, 16) for x in m.group(2).split()]
        for i, v in enumerate(vals):
            words[b + 4 * i] = v
    return words


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    app = xhalf.load_slice("app")
    upd = xhalf.load_slice("upd")
    try:
        app.verify()
        upd.verify()
    except Exception as exc:
        print("FATAL: slice verification failed: %s" % exc)
        return 2

    app_blob = app.read(0, app.size)
    upd_blob = upd.read(0, upd.size)

    zimage_path = REPO / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
    sqfs_path = REPO / "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
    zimage_blob = zimage_path.read_bytes()
    sqfs_blob = sqfs_path.read_bytes()

    # ---- P0 provenance ---------------------------------------------------
    ck("P0a", app.size == APP_SIZE and app.sha256 == APP_SHA,
       "APP slice 0x%X B, SHA-256 %s (pinned)" % (app.size, app.sha256[:16] + "…"))
    ck("P0b", upd.size == UPD_SIZE and upd.sha256 == UPD_SHA,
       "UPD slice 0x%X B, SHA-256 %s (pinned)" % (upd.size, upd.sha256[:16] + "…"))
    ck("P0c", len(zimage_blob) == ZIMAGE_SIZE and sha256_file(zimage_path) == ZIMAGE_SHA,
       "zImage 0x%X B, SHA-256 %s (pinned)" % (len(zimage_blob), ZIMAGE_SHA[:16] + "…"))
    ck("P0d", len(sqfs_blob) == SQFS_SIZE and sha256_file(sqfs_path) == SQFS_SHA,
       "SquashFS 0x%X B, SHA-256 %s (pinned; not executable input)" % (len(sqfs_blob), SQFS_SHA[:16] + "…"))
    ck("P0e", sha256_file(CAP_ROUND1) == CAP_ROUND1_SHA, "round-1 capture SHA-256 pinned")
    ck("P0f", sha256_file(CAP_CONT) == CAP_CONT_SHA, "continuation capture SHA-256 pinned")
    ck("P0g", sha256_file(CAP_SVC) == CAP_SVC_SHA, "service-region capture SHA-256 pinned")

    out_words = parse_block_words(CAP_ROUND1)
    out_base = 0x40E4EB00
    pa0 = {va - (out_base + 0x40): w for va, w in out_words.items()
           if va >= out_base + 0x40}
    pa0.update(parse_pa_capture(CAP_CONT))
    pa0.update(parse_pa_capture(CAP_SVC))
    out = {va - out_base: w for va, w in out_words.items()}

    # ---- P1 writers of [0, 0x10000) --------------------------------------
    app_low = low_store_census(app_blob, 0x40000000)
    upd_low = low_store_census(upd_blob, 0x40000000)
    # The zImage is a compressed kernel: only the pre-gzip decompressor stub
    # [0, 0x3193) is executable input; the gzip member at +0x3193 is data.
    zim_low = low_store_census(zimage_blob[:0x3193], 0x40000000)

    # positive control: movw r0,#0x200 ; mov r1,#7 ; str r1,[r0]
    ctl = struct.pack("<4I", 0xE3000200, 0xE3A01007, 0xE5801000, 0xE1A00000)
    ctl_hits = low_store_census(ctl, 0x40000000)
    ck("P1a", len(ctl_hits) == 1 and ctl_hits[0][3] == 0x200,
       "positive control: synthetic movw r0,#0x200 / str r1,[r0] is detected (%d hit)" % len(ctl_hits))

    # negative control: movw r0,#0x200 ; mov r1,#0x40000000 ; str r2,[r1]
    ctl2 = struct.pack("<4I", 0xE3000200, 0xE3A01101, 0xE5812000, 0xE1A00000)
    ck("P1b", low_store_census(ctl2, 0x40000000) == [],
       "negative control: a high-base store is not reported")

    ck("P1c", len(app_low) == 8 and
       [h[3] for h in app_low] == [0x0, 0x4, 0xC, 0x10, 0x8, 0xC, 0x10, 0x144],
       "APP: exactly 8 low-store sites, all cold-path null writes (0x0..0x10, 0xC, 0x10, 0x144)")
    ck("P1d", [h[0] for h in app_low] == [0x40081B60, 0x40081B64, 0x40081B6C,
       0x40081B70, 0x40081B74, 0x40081C6C, 0x40081D08, 0x401D5978],
       "APP low stores: 5 in the 0x40081B58 block, 1 each at 0x40081C6C/0x40081D08/0x401D5978")
    ck("P1e", upd_low == [], "UPD: no constant-address store into [0,0x10000) in the A32 census")
    ck("P1f", zim_low == [], "zImage pre-gzip stub [0,0x3193): no constant-address low store")

    # the null path: normal path loads r1 = 0x10006200; cold path mov r1,#0
    ck("P1g", struct.unpack_from("<I", app_blob, 0x81B2C)[0] == 0xE59F10B4
       and struct.unpack_from("<I", app_blob, 0x81B2C + 8 + 0xB4)[0] == 0x10006200,
       "0x40081B2C loads r1 = 0x10006200 (normal MMIO base), not 0")
    ck("P1h", struct.unpack_from("<I", app_blob, 0x81A8C)[0] == 0xE3540001
       and struct.unpack_from("<I", app_blob, 0x81A90)[0] == 0x1A000029
       and struct.unpack_from("<I", app_blob, 0x81B3C)[0] == 0x9A000005
       and struct.unpack_from("<I", app_blob, 0x81B58)[0] == 0xE3A01000,
       "the cold path is cmp r4,#1 / bne / bls / mov r1,#0 (reachable when r4 != 1)")
    ck("P1m", struct.unpack_from("<I", app_blob, 0x81C64)[0] == 0xE3A03000
       and struct.unpack_from("<I", app_blob, 0x81D00)[0] == 0xE3A03000
       and struct.unpack_from("<I", app_blob, 0x1D5950)[0] == 0xE3A05000,
       "the other three cold blocks zero their base register (r3,r3,r5) before the store")

    # the APP reset builder and map helper contain no low store and no MMIO store
    builder = app_blob[0x10A0:0x1140]
    map_helper = app_blob[0x186C:0x1898]
    ck("P1i", low_store_census(builder, 0x400010A0) == [],
       "APP reset builder [0x400010A0,0x40001140): no constant low store")
    ck("P1j", mmio_store_census(builder, 0x400010A0, 0x10000000, 0x10500000) == [],
       "APP reset builder: no MMIO store in [0x10000000,0x10500000)")
    ck("P1k", low_store_census(map_helper, 0x4000186C) == [],
       "APP map helper [0x4000186C,0x40001898): no store at all into low memory")
    ck("P1l", mmio_store_census(map_helper, 0x4000186C, 0x10000000, 0x10500000) == [],
       "APP map helper: no MMIO store")

    # ---- P2 low-window / remap controls ----------------------------------
    # UPD reset -> MMU-enable helper; UPD boot path -> map helper
    w = struct.unpack_from("<I", upd_blob, 0x390)[0]
    ck("P2a", w == 0xEB0000D7 and branch_target(w, 0x40000390) == 0x400006F4,
       "UPD 0x40000390 = BL 0x400006F4 (MMU-enable helper); target recomputed")
    ck("P2b", struct.unpack_from("<I", upd_blob, 0x6F4)[0] == 0xE3A00001
       and struct.unpack_from("<I", upd_blob, 0x6F8)[0] == 0xEAFFFFED,
       "UPD 0x400006F4: mov r0,#1 ; b 0x400006B4")
    ck("P2c", struct.unpack_from("<I", upd_blob, 0x6C0)[0] == 0xE59F3024
       and struct.unpack_from("<I", upd_blob, 0x6EC)[0] == 0x3F00404A,
       "UPD MMU-enable helper loads TTBR0 = 0x3F00404A")
    w = struct.unpack_from("<I", upd_blob, 0xF778)[0]
    ck("P2d", w == 0xEBFFC410 and branch_target(w, 0x4000F778) == 0x400007C0,
       "UPD 0x4000F778 = BL 0x400007C0 (the boot path's PA-0 map helper); target recomputed")
    ck("P2e", struct.unpack_from("<I", upd_blob, 0x7C0)[0] == 0xF57FF05F
       and struct.unpack_from("<I", upd_blob, 0x7CC)[0] == 0xE5832000
       and struct.unpack_from("<I", upd_blob, 0x7EC)[0] == 0x0001D406
       and struct.unpack_from("<I", upd_blob, 0x7F0)[0] == 0x3F004000,
       "UPD map helper 0x400007C0: DMB ; STR r2,[r3] with r2=0x0001D406, r3=0x3F004000")
    ck("P2f", struct.unpack_from("<I", upd_blob, 0x7D8)[0] == 0xEE083F37
       and struct.unpack_from("<I", upd_blob, 0x7DC)[0] == 0xEE073FD5,
       "UPD map helper: TLBIMVA(0) then BPIALL")
    ck("P2g", struct.unpack_from("<I", app_blob, 0x1878)[0] == 0xE5832000
       and struct.unpack_from("<I", app_blob, 0x1898)[0] == 0x0001D406,
       "APP map helper 0x4000186C writes the same descriptor 0x0001D406")
    upd_map = upd_blob[0x7C0:0x7E8]
    ck("P2o", mmio_store_census(upd_map, 0x400007C0, 0x10000000, 0x10500000) == [],
       "UPD map helper [0x400007C0,0x400007E8): no MMIO store")
    w = struct.unpack_from("<I", app_blob, 0x10E4)[0]
    ck("P2m", w == 0xE5832000 and struct.unpack_from("<I", app_blob, 0x10A4)[0] == 0xE3051615
       and struct.unpack_from("<I", app_blob, 0x1134)[0] == 0x3F004000
       and struct.unpack_from("<I", app_blob, 0x1138)[0] == 0x3F006001,
       "APP reset builder 0x400010A0: L2 fill 0x5615, L1[0] = 0x3F006001 (VA0 -> L2@0x3F006000 -> PA0)")
    ck("P2n", struct.unpack_from("<I", app_blob, 0x1184)[0] == 0xE3A03201
       and struct.unpack_from("<I", app_blob, 0x1188)[0] == 0xE5D33100
       and struct.unpack_from("<I", app_blob, 0x1190)[0] == 0x18BD8010
       and struct.unpack_from("<I", app_blob, 0x1198)[0] == 0xEBFFFFC0,
       "the builder is gated by byte[0x10000100]==0 (0x40001188/90) and called at 0x40001198")

    # no write to 0x10000100 anywhere in the held images
    def writes_to(blob: bytes, base: int, target: int) -> list[int]:
        # the census only folds a handful of forms; a zero result is a scoped
        # negative, not a proof that no computed write exists.
        return [h[0] for h in low_store_census(blob, base, low=target, high=target + 1)]

    ck("P2h", writes_to(app_blob, 0x40000000, 0x10000100) == [],
       "APP: no constant-address store to 0x10000100 (chip-revision byte)")
    ck("P2i", writes_to(upd_blob, 0x40000000, 0x10000100) == [],
       "UPD: no constant-address store to 0x10000100")
    ck("P2j", writes_to(zimage_blob, 0x40000000, 0x10000100) == [],
       "zImage: no constant-address store to 0x10000100")

    # early-path MMIO writes (raw words, role UNKNOWN)
    ck("P2k", struct.unpack_from("<I", app_blob, 0xFA4)[0] == 0xE3A01004
       and struct.unpack_from("<I", app_blob, 0xFA8)[0] == 0xE5C013A0
       and struct.unpack_from("<I", app_blob, 0xFB0)[0] == 0xE3A01001
       and struct.unpack_from("<I", app_blob, 0xFB4)[0] == 0xE5C013A0
       and struct.unpack_from("<I", app_blob, 0xFB8)[0] == 0xE3A01002
       and struct.unpack_from("<I", app_blob, 0xFBC)[0] == 0xE5C01060,
       "APP reset path: strb 4/1 -> 0x100003A0, strb 2 -> 0x10000060 (roles UNKNOWN)")
    ck("P2l", struct.unpack_from("<I", app_blob, 0xFC8)[0] == 0xE3A01001
       and struct.unpack_from("<I", app_blob, 0xFCC)[0] == 0xE5C01111,
       "APP reset path begins the 0x10000110.. block (roles UNKNOWN)")

    # ---- P3 cache coherency of the C' read ------------------------------
    ck("P3a", len(CPRIME) == 106, "the embedded T-289 C' payload is 106 words")
    ck("P3b", CPRIME[53] == 0xE5832000 and CPRIME[54] == 0xEE073F3B
       and CPRIME[55] == 0xF57FF04F and CPRIME[57] == 0xEE080F37
       and CPRIME[58] == 0xF57FF04F and CPRIME[59] == 0xF57FF06F,
       "words 53..59 = map store, DCCMVAU, DSB, TLBIMVA, DSB, ISB")
    ck("P3c", CPRIME[63] == 0xE3510E16 and CPRIME[64] == 0x2A000003
       and CPRIME[65] == 0xE4912004 and CPRIME[66] == 0xE4802004
       and CPRIME[67] == 0xE08CC002 and CPRIME[68] == 0xEAFFFFF9,
       "words 63..68 = the fixed PA-0 read loop (CMP/BHS/LDR/STR/ADD/B)")
    cp15 = [i for i, w in enumerate(CPRIME) if is_cp15_write(w)]
    fields = [cp15_fields(CPRIME[i]) for i in cp15]
    ck("P3d", cp15 == [54, 57, 80, 83],
       "the payload has exactly four CP15 writes at words %s" % cp15)
    ck("P3e", fields.count((7, 11, 1)) == 2 and fields.count((8, 7, 1)) == 2,
       "they are 2 x DCCMVAU (c7,c11,1) and 2 x TLBIMVA (c8,c7,1)")
    ck("P3f", not any(f[0] == 7 and f[1] in (6, 14, 5) for f in fields),
       "the payload has NO DCIMVAC / DCCIMVAC / I-cache op over the target range")
    ck("P3g", not any(59 < i < 63 for i in cp15),
       "no CP15 write sits between the map sequence and the read loop")

    # descriptor attributes (raw bits)
    ck("P3h", (0x5615 & 0x3) == 0x1 and (0x5615 >> 16) == 0x0,
       "0x00005615 = 64 KB large page, base[31:16] = 0 (PA 0)")
    ck("P3i", ((0x5615 >> 12) & 0x7) == 0x5 and ((0x5615 >> 2) & 1) == 1
       and ((0x5615 >> 3) & 1) == 0 and ((0x5615 >> 10) & 1) == 1
       and ((0x5615 >> 15) & 1) == 0,
       "0x5615 TEX=101, B=1, C=0, S=1, XN=0 (Normal WB-WA, executable)")
    ck("P3j", (0x3F006001 & 0x3) == 0x1 and (0x3F006001 & ~0x3FF) == 0x3F006000,
       "0x3F006001 = coarse table pointer at 0x3F006000")
    ck("P3u", CPRIME[103] == 0x3F006001,
       "C' word 103 installs the reset builder's own L1[0] = 0x3F006001")
    ck("P3k", (0x0001D406 & 0x3) == 0x2 and (0x0001D406 >> 20) == 0,
       "0x0001D406 = section descriptor, base[31:20] = 0 (PA 0)")
    ck("P3l", (0x84448003 >> 16) & 0xF == 4,
       "measured CTR 0x84448003 -> DminLine = 4 (2^4 words = 64 B cache line)")

    # observed capture shape
    ck("P3m", all(pa0.get(a) == v for a, v in PA0_VEC.items()),
       "PA 0x00..0x28 = the captured vector words")
    tgts = [branch_target(PA0_VEC[a], a) for a in (0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18)]
    ck("P3n", tgts == [0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394]
       and branch_target(PA0_VEC[0x28], 0x28) == 0x3B4,
       "vector targets = 0x200/0x340/0x350/0x370/0x380/0x390/0x394, FIQ -> 0x3B4")
    ck("P3o", all(pa0.get(a) == 0 for a in range(0x2C, 0x160, 4)),
       "PA [0x2C,0x160) all zero")
    ck("P3p", all(pa0.get(a) == 0 for a in range(0x160, 0xC60, 4)),
       "PA [0x160,0xC60) all zero (handler targets and the service pair)")
    ck("P3q", pa0.get(0xB24) == 0 and pa0.get(0xB34) == 0,
       "PA 0xB24 = 0x00000000 and PA 0xB34 = 0x00000000")
    # 64-byte-line view: line 0 is non-zero, every later line is zero
    ck("P3r", any(pa0.get(a) for a in range(0x00, 0x40, 4))
       and all(pa0.get(a) == 0 for a in range(0x40, 0xC60, 4)),
       "the non-zero words are all inside the first 64-B line; every later line is zero")
    # status words from round 1
    ck("P3s", out.get(0x34) == 0 and out.get(0x38) == 0x6000001F and out.get(0x3C) == 0,
       "round-1 RES_OBS_L1=0, RES_CPSR=0x6000001F, RES_L1_POST=0")
    ck("P3t", out.get(0x24) == 1 and out.get(0x28) == 0x58 and out.get(0x30) == 0x52454144,
       "round-1 RES_STATE=1, RES_COUNT=88, RES_MAGIC='READ'")

    # ---- P4 reachability of the 0xB34 calls ------------------------------
    # UPD boot task -> stub loader -> stub -> map (already asserted) -> 0xB34
    w = struct.unpack_from("<I", upd_blob, 0xF248)[0]
    ck("P4a", w == 0xEB000BD3 and branch_target(w, 0x4000F248) == 0x4001219C,
       "UPD boot task 0x4000F1B0 calls 0x4001219C at 0x4000F248; target recomputed")
    ck("P4b", struct.unpack_from("<I", upd_blob, 0x12358)[0] == 0xE12FFF36,
       "UPD 0x40012358 = BLX r6 (enter the copied stub in bufA)")
    ck("P4c", struct.unpack_from("<I", upd_blob, 0x1249C)[0] == 0xE3003B34
       and struct.unpack_from("<I", upd_blob, 0x124A0)[0] == 0xE12FFF33,
       "UPD stub: movw r3,#0xB34 ; blx r3 at 0x4001249C/0x400124A0")
    ck("P4d", struct.unpack_from("<I", upd_blob, 0x124B0)[0] == 0xE3540101
       and struct.unpack_from("<I", upd_blob, 0x124BC)[0] == 0xE12FFF33
       and struct.unpack_from("<I", upd_blob, 0x124D8)[0] == 0x40000200,
       "UPD stub: cmp r4,#0x40000000 ; blx r3 with literal 0x40000200")
    ck("P4e", struct.unpack_from("<I", app_blob, 0x200)[0] == 0xE3A00201
       and struct.unpack_from("<I", app_blob, 0x22C)[0] == 0xEA000041,
       "APP 0x40000200 entry: mov r0,#0x10000000 ; b 0x40000338")
    w = struct.unpack_from("<I", app_blob, 0x340)[0]
    ck("P4f", w == 0xEB000135 and branch_target(w, 0x40000340) == 0x4000081C,
       "APP backdoor body 0x40000338: BL 0x4000081C (the gate) at 0x40000340; target recomputed")
    ck("P4g", struct.unpack_from("<I", app_blob, 0x874)[0] == 0x40000AD0,
       "gate 0x4000081C writes its outputs at 0x40000AD0.. (literal at 0x40000874)")
    w = struct.unpack_from("<I", app_blob, 0x5E8)[0]
    ck("P4h", w == 0xEB0000A2 and branch_target(w, 0x400005E8) == 0x40000878,
       "APP 0x400005E8 = BL 0x40000878 (the window snapshot); target recomputed")
    ck("P4i", struct.unpack_from("<I", app_blob, 0x63C)[0] == 0xE12FFF33
       and struct.unpack_from("<I", app_blob, 0x7D4)[0] == 0x00000B34,
       "APP 0x4000063C = BLX r3 with literal 0x00000B34")
    # static inbounds
    def refs(blob: bytes, base: int, target: int) -> tuple[list[int], list[int]]:
        direct, lit = [], []
        n = len(blob) // 4
        for i in range(n):
            w = struct.unpack_from("<I", blob, i * 4)[0]
            va = base + i * 4
            if (is_b_bl(w) or is_blx_imm(w)) and branch_target(w, va) == target:
                direct.append(va)
            if is_ldr_lit(w) and ldr_lit_pool(w, va) - base + 4 <= len(blob):
                pool = ldr_lit_pool(w, va)
                if 0 <= pool - base and struct.unpack_from("<I", blob, pool - base)[0] == target:
                    lit.append(va)
        return direct, lit

    d_app_gate, l_app_gate = refs(app_blob, 0x40000000, 0x4000081C)
    ck("P4j", d_app_gate == [0x40000340] and l_app_gate == [],
       "the gate 0x4000081C has exactly one direct caller: 0x40000340")
    d_app_snap, l_app_snap = refs(app_blob, 0x40000000, 0x40000878)
    ck("P4k", d_app_snap == [0x400005E8] and l_app_snap == [],
       "the snapshot 0x40000878 has exactly one direct caller: 0x400005E8")
    d_app_bd, l_app_bd = refs(app_blob, 0x40000000, 0x40000200)
    ck("P4l", d_app_bd == [] and l_app_bd == [0x401ED14C],
       "the APP's only reference to 0x40000200 is the state-6 stub literal 0x401ED14C")
    d_upd_bd, l_upd_bd = refs(upd_blob, 0x40000000, 0x40000200)
    ck("P4m", l_upd_bd == [0x400124B8] and d_upd_bd == [],
       "the UPD's only reference to 0x40000200 is the handoff literal 0x400124B8")
    # the state-6 path did not run in the C' boots (L1[0] observed 0)
    ck("P4n", pa0.get(0x34) == 0 and pa0.get(0x3C) == 0,
       "C' boots: L1[0] = 0 before and after the read (the state-6 map never ran)")

    # ---- P5 the vector table itself --------------------------------------
    seq11 = b"".join(struct.pack("<I", PA0_VEC[a]) for a in sorted(PA0_VEC))
    hits = []
    for name, blob in (("APP", app_blob), ("UPD", upd_blob),
                       ("zImage", zimage_blob), ("SquashFS", sqfs_blob)):
        where = blob.find(seq11)
        hits.append(where)
        ck("P5a_%s" % name, where < 0, "%s: exact 11-word PA-0 vector sequence not present" % name)

    tgt8 = [0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394, 0x3B4]
    seq8 = b"".join(struct.pack("<I", v) for v in tgt8)
    ck("P5b", all(blob.find(seq8) < 0 for blob in (app_blob, upd_blob, zimage_blob, sqfs_blob)),
       "no held image stores the eight absolute PA-0 targets as a table")

    # find every vector-shaped table: 7 B words + E24EE004/E88D4009/E3A00007 + B
    def tables(blob: bytes, base: int) -> list[tuple[int, list[int], int]]:
        n = len(blob) // 4
        out = []
        for t in range(n - 11):
            w = [struct.unpack_from("<I", blob, (t + j) * 4)[0] for j in range(11)]
            if w[7] != 0xE24EE004 or w[8] != 0xE88D4009 or w[9] != 0xE3A00007:
                continue
            if not all(is_b_bl(x) and ((x >> 24) & 1) == 0 for x in w[0:7]):
                continue
            if not (is_b_bl(w[10]) and ((w[10] >> 24) & 1) == 0):
                continue
            rel = [branch_target(w[j], 4 * j) for j in range(7)]
            out.append((t * 4, rel, branch_target(w[10], 4 * 10)))
        return out

    app_tabs = tables(app_blob, 0x40000000)
    upd_tabs = tables(upd_blob, 0x40000000)
    ck("P5c", app_tabs == [], "APP: no 7-branch + inline-FIQ table")
    ck("P5d", len(upd_tabs) == 1 and upd_tabs[0][0] == 0x0
       and upd_tabs[0][1] == [0x340, 0x248, 0x258, 0x278, 0x288, 0x29C, 0x304]
       and upd_tabs[0][2] == 0x2A0,
       "UPD file 0x0: same table shape, but targets 0x340/0x248/0x258/0x278/0x288/0x29C/0x304 (FIQ 0x2A0)")
    ck("P5e", upd_tabs[0][1] != [0x200, 0x340, 0x350, 0x370, 0x380, 0x390, 0x394],
       "the UPD table's layout differs from the captured PA-0 layout")
    ck("P5f", tables(zimage_blob, 0x40000000) == [] and tables(sqfs_blob, 0x40000000) == [],
       "zImage and SquashFS: no such table shape")
    ck("P5g", struct.unpack_from("<I", app_blob, 0x0)[0] == 0xEA0003AE
       and branch_target(0xEA0003AE, 0x40000000) == 0x40000EC0
       and struct.unpack_from("<I", app_blob, 0x20)[0] == 0xE58D0010,
       "APP vector table: RESET -> 0x40000EC0, FIQ body E58D0010 (not the PA-0 shape)")
    ck("P5h", struct.unpack_from("<I", upd_blob, 0x0)[0] == 0xEA0000CE
       and branch_target(0xEA0000CE, 0x40000000) == 0x40000340,
       "UPD vector table: RESET -> 0x40000340 (not the PA-0 table's 0x200)")

    # ---- summary ---------------------------------------------------------
    failures = [cid for cid, ok, _ in CHECKS if not ok]
    print()
    print("T-292 checks: %d run, %d failed" % (len(CHECKS), len(failures)))
    if failures:
        print("FAILED: " + ", ".join(failures))
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
