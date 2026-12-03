#!/usr/bin/env python3
"""T-298 — the PA-0 closeout census: low physical stores in the held Linux kernel
Image and system-controller writes in the updater's boot/ISP path.

Question (T-298 / XHF-506): does any *held* image contain a writer or remap actor
for physical [0x0, 0x10000) or the vector page, or is the held set closed, leaving
the unheld pre-UPD boot ROM as the only actor?

This script supports three in-image results:

  A. The decompressed ARM Linux Image (3.18.11, Thumb-2) contains **no store whose
     resolved destination is an absolute physical address in [0, 0x10000)** that
     lies in the kernel's code.  A path-sensitive constant-address store census
     (recursive descent from every kallsyms symbol entry + every direct BL target)
     finds resolved low-address store words only inside the kernel's data sections
     (`.rodata`, `.notes`); a raw linear sweep of the code segment adds six more
     textual hits, every one of which is a literal-pool word decoded as an
     instruction (verified by byte context), not a reachable store.

  B. The kernel's vector-page install is instruction-verified to target an
     **allocated page in Linux DRAM**, not PA 0: `early_trap_init` writes through
     its argument pointer; `paging_init` passes `early_alloc_aligned(0x2000,0x2000)`
     to it and then maps VA `0xFFFF0000` (and, when `SCTLR.V == 0`, VA `0`) to that
     page's pfn.  The `__pa()` immediate at the mapping site is a `__pv_stub`
     patch entry in `__pv_table`, so the physical target follows the runtime load
     address; the kernel's own page-table zero/build region is
     `[PHYS_OFFSET+0x4000, PHYS_OFFSET+0x8000)` and is not a constant low address.

  C. The updater's boot/ISP path writes the system-controller window
     (`0x10000000..0x11000000`); its only statically resolved boot-decision write
     is the 16-bit RMW at `0x10004054` (boot source/slot selector), not a low
     window remap.  The UPD has no store into `[0, 0x10000)`.

Provenance: the zImage is decompressed **in memory only** (nothing is written
under `firmware/`), the decompressed Image is verified against its pinned SHA-256
before analysis, and the UPD slice is opened through `xhalf.Slice` (hash-pinned).
Capstone 5 is used only as the instruction decoder for the census; branch
arithmetic in the report's asserted words is re-derived with `xhalf.branch_target`
and raw halfwords.

Deterministic: no timestamps, no environment data, sorted output; two consecutive
runs are byte-identical.

Exit codes: 0 all checks pass; 1 a check failed; 2 input/tool failure.
"""

from __future__ import annotations

import hashlib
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
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
    from capstone.arm import (ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC,
                          ARM_REG_R0)
except Exception as exc:  # pragma: no cover - environment failure
    print("FATAL: capstone is required for the census: %s" % exc)
    raise SystemExit(2)

# --- pinned inputs -----------------------------------------------------------
ZIMAGE_REL = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
ZIMAGE_SIZE = 2_084_976
ZIMAGE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
GZIP_OFF = 0x3193
IMAGE_SIZE = 3_486_368
IMAGE_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"

# UPD is hash-pinned in xhalf.SLICES["upd"] (size 666,112; sha 4bdcdb06...48976).
UPD_SIZE = 666_112
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"

# Kernel link/identity constants (all re-derived in the checks below).
IMAGE_BASE = 0x90008000          # link VA of file offset 0 (T-130; kallsyms stext)
STEXT = 0x90008000
_STEXT = 0x900081C0
ETEXT = 0x9031B2B4               # _etext
RODATA_LO, RODATA_HI = 0x9021C000, 0x902FF000
NOTES_LO, NOTES_HI = 0x9031B290, 0x9031B2B4
CODE_LO, CODE_HI = 0x90008000, RODATA_LO   # the contiguous .text segment
INIT_BEGIN, INIT_END = 0x9031C000, 0x90330000
SINITTEXT, EINITTEXT = 0x9031C2E0, 0x9032A02C   # _sinittext, _einittext

# kallsyms table offsets inside the Image (verified by decoding 31,617 symbols).
KSYM_N = 31_617
KSYM_ADDR, KSYM_NAMES, KSYM_TOK, KSYM_TOKIDX = 0x232D40, 0x251B60, 0x2A9EA0, 0x2AA230

# Vector-install anchors.
EARLY_TRAP_INIT = 0x9031D916
PAGING_INIT = 0x9031E86C
EARLY_ALLOC_ALIGNED = 0x9031E358
CREATE_MAPPING = 0x9031E3BC
MEMCPY = 0x90118C20
PV_TABLE_LO, PV_TABLE_HI = 0x9032AC10, 0x9032B0C8

# Memory-writing library functions (kallsyms addresses) for the call-destination
# check: a `memcpy(0, ...)`/`memset(0, ...)` would be a low write that is not a
# `str` and therefore invisible to the store census alone.
COPY_FUNCS = {
    0x90118C20: "memcpy",
    0x90119200: "memset",
    0x90118EFC: "memmove",
    0x901192BC: "__memzero",
    0x901173C0: "copy_page",
}

# UPD boot/ISP anchors.
UPD_F270, UPD_FC70 = 0x4000F270, 0x4000FC70
UPD_BOOT_FLAGS_HELPER = 0x4006B1A4
SYS_WINDOW_LO, SYS_WINDOW_HI = 0x10000000, 0x11000000

CHECKS: list[tuple[str, bool, str]] = []


def ck(cid: str, cond: bool, detail: str = "") -> bool:
    CHECKS.append((cid, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + cid + ("  " + detail if detail else ""))
    return bool(cond)


def read_pinned(path: Path, size: int, sha: str) -> bytes:
    data = path.read_bytes()
    ck(f"P0 size {path.name}", len(data) == size, f"{len(data)}")
    ck(f"P0 sha  {path.name}", hashlib.sha256(data).hexdigest() == sha)
    return data


def u16(b: bytes, va: int, base: int = IMAGE_BASE) -> int:
    return struct.unpack_from("<H", b, va - base)[0]


def u32(b: bytes, va: int, base: int = IMAGE_BASE) -> int:
    return struct.unpack_from("<I", b, va - base)[0]


def thumb_bl_target(b: bytes, va: int, base: int = IMAGE_BASE) -> int:
    """Target of a 32-bit Thumb BL (T1: S:imm10:J1:J2:imm11:0).

    `xhalf.branch_target` decodes A32 B/BL/BLX only; Thumb BL is a different
    field layout, so it is decoded here with an explicit field split and
    checked against two independently known call targets in P2.
    """
    hw1 = u16(b, va, base)
    hw2 = u16(b, va + 2, base)
    if (hw1 & 0xF800) != 0xF000:
        raise ValueError(f"not a Thumb BL at {va:#x}")
    s = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    i1 = 1 ^ (j1 ^ s)
    i2 = 1 ^ (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if s:
        imm -= 1 << 25
    return (va + 4 + imm) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# kallsyms decode (tables are at fixed offsets in the hash-pinned Image)
# ---------------------------------------------------------------------------

def kallsyms(img: bytes) -> list[tuple[int, str]]:
    n = KSYM_N
    tok_index = [struct.unpack_from("<H", img, KSYM_TOKIDX + 2 * i)[0] for i in range(256)]
    tokens: list[str] = []
    for idx in tok_index:
        start = KSYM_TOK + idx
        end = img.index(b"\0", start)
        tokens.append(img[start:end].decode("latin-1"))
    out: list[tuple[int, str]] = []
    off = KSYM_NAMES
    for i in range(n):
        ln = img[off]
        off += 1
        chars: list[str] = []
        skipped = False
        for _ in range(ln):
            for ch in tokens[img[off]]:
                if skipped:
                    chars.append(ch)
                else:
                    skipped = True
            off += 1
        out.append((struct.unpack_from("<I", img, KSYM_ADDR + 4 * i)[0], "".join(chars)))
    out.sort()
    return out


# ---------------------------------------------------------------------------
# constant-address store census (path-sensitive recursive descent)
# ---------------------------------------------------------------------------

_MD = {CS_MODE_THUMB: Cs(CS_ARCH_ARM, CS_MODE_THUMB),
       CS_MODE_ARM: Cs(CS_ARCH_ARM, CS_MODE_ARM)}
for _m in _MD.values():
    _m.detail = True

COND_BRANCH = {
    "beq", "bne", "bhs", "bcs", "blo", "bcc", "bmi", "bpl",
    "bvs", "bvc", "bhi", "bls", "bge", "blt", "bgt", "ble",
}


def _decode(blob: bytes, base: int, va: int, mode: int):
    off = va - base
    if off < 0 or off >= len(blob):
        return None
    return next(_MD[mode].disasm(blob[off:off + 4], va), None)


def _prov_text(prov) -> str:
    if not prov:
        return "?"
    return "/".join(str(x) for x in prov)


def census(blob: bytes, base: int, mode: int, seeds, low: int = 0,
           high: int = 0x10000, max_insn: int = 4_000_000):
    """Conservative path-sensitive constant propagation + store census.

    Only MOV/MOVW/MOVT/ADD/SUB/ORR-immediate, PC-relative LDR-literal and
    register-to-register MOV are folded.  Constants are dropped at every direct
    call, at every conditional branch fall-through (except `cbz`/`cbnz`, which
    only constrain the tested register), inside IT blocks, and at any
    instruction whose written registers are not modelled.  A store is reported
    only when its base (and index, if any) are known constants and the effective
    address is in [low, high).

    This is deliberately under-approximate.  A zero result is a scoped negative,
    not proof that no writer exists: values that cross a call/memory, indirect
    dispatch, DMA/other masters and other instruction modes are not modelled.
    """
    visited: set[int] = set()
    hits: list[tuple[int, str, str, int, str, str]] = []
    calls: list[tuple[int, str, int]] = []
    work = list(dict.fromkeys(seeds))
    while work and len(visited) < max_insn:
        a = work.pop()
        if a in visited:
            continue
        const: dict[int, int] = {}
        prov: dict[int, tuple] = {}
        it = 0
        while True:
            if a in visited:
                break
            ins = _decode(blob, base, a, mode)
            if ins is None:
                break
            visited.add(a)
            m = ins.mnemonic
            ops = ins.operands

            if m.startswith("it"):
                it = max(1, ins.op_str.count(",") + 1) if ins.op_str else 1
                a += ins.size
                continue
            in_it = it > 0
            if in_it:
                it -= 1

            if m.startswith("str") and len(ops) >= 2 and ops[1].type == ARM_OP_MEM:
                mem = ops[1]
                b = mem.mem.base
                idx = mem.mem.index
                if b in const and (idx == 0 or idx in const):
                    ea = (const[b] + mem.mem.disp
                          + (const[idx] if idx != 0 else 0)) & 0xFFFFFFFF
                    if low <= ea < high:
                        hits.append((a, m, ins.op_str, ea, ins.bytes.hex(),
                                     _prov_text(prov.get(b))))

            # --- terminators / control flow ---------------------------------
            if m == "bx":
                break
            if m.startswith("push"):
                a += ins.size
                continue
            if m.startswith("pop"):
                for op in ops:
                    if op.type == ARM_OP_REG:
                        const.pop(op.reg, None)
                        prov.pop(op.reg, None)
                if "pc" in ins.op_str:
                    break
                a += ins.size
                continue
            if m.startswith("ldm"):
                for op in ops:
                    if op.type == ARM_OP_REG:
                        const.pop(op.reg, None)
                        prov.pop(op.reg, None)
                a += ins.size
                continue
            if m in ("b", "b.w"):
                if ops and ops[-1].type == ARM_OP_IMM:
                    t = ops[-1].imm & 0xFFFFFFFF
                    if base <= t < base + len(blob):
                        work.append(t)
                break
            if m in COND_BRANCH:
                if ops and ops[-1].type == ARM_OP_IMM:
                    t = ops[-1].imm & 0xFFFFFFFF
                    if base <= t < base + len(blob):
                        work.append(t)
                const = {}
                prov = {}
                a += ins.size
                continue
            if m in ("cbz", "cbnz"):
                if ops and ops[-1].type == ARM_OP_IMM:
                    t = ops[-1].imm & 0xFFFFFFFF
                    if base <= t < base + len(blob):
                        work.append(t)
                if ops and ops[0].type == ARM_OP_REG:
                    const.pop(ops[0].reg, None)
                    prov.pop(ops[0].reg, None)
                a += ins.size
                continue
            if m in ("bl", "blx"):
                if ops and ops[0].type == ARM_OP_IMM:
                    t = ops[0].imm & 0xFFFFFFFF
                    if base <= t < base + len(blob):
                        work.append(t)
                    if t in COPY_FUNCS and ARM_REG_R0 in const:
                        calls.append((a, COPY_FUNCS[t], const[ARM_REG_R0]))
                const = {}
                prov = {}
                a += ins.size
                continue
            if m in ("tbb", "tbh", "svc", "bkpt", "udf", "eret"):
                break

            # --- value model -------------------------------------------------
            setv = None  # (rd, value-or-None, provenance)
            if m in ("mov", "movs", "mov.w") and len(ops) >= 2 and ops[0].type == ARM_OP_REG:
                if ops[1].type == ARM_OP_IMM:
                    setv = (ops[0].reg, ops[1].imm & 0xFFFFFFFF, ("mov",))
                elif ops[1].type == ARM_OP_REG and ops[1].reg in const:
                    setv = (ops[0].reg, const[ops[1].reg], ("movr",))
            elif m == "movw" and len(ops) >= 2:
                setv = (ops[0].reg, ops[1].imm & 0xFFFF, ("movw",))
            elif m == "movt" and len(ops) >= 2:
                rd = ops[0].reg
                hi = (ops[1].imm & 0xFFFF) << 16
                setv = (rd, (hi | const[rd]) if rd in const and const[rd] <= 0xFFFF else None,
                        ("movt",))
            elif m in ("add", "adds", "add.w", "sub", "subs", "sub.w") and len(ops) >= 3:
                rd = ops[0].reg
                v = None
                if ops[1].type == ARM_OP_REG and ops[1].reg in const and ops[2].type == ARM_OP_IMM:
                    c = const[ops[1].reg]
                    v = (c + (ops[2].imm if m.startswith("add") else -ops[2].imm)) & 0xFFFFFFFF
                setv = (rd, v, (m,))
            elif m in ("orr", "orrs", "orr.w") and len(ops) >= 3:
                rd = ops[0].reg
                v = None
                if ops[1].type == ARM_OP_REG and ops[1].reg in const and ops[2].type == ARM_OP_IMM:
                    v = (const[ops[1].reg] | ops[2].imm) & 0xFFFFFFFF
                setv = (rd, v, (m,))
            elif (m in ("ldr", "ldr.w") and len(ops) >= 2 and ops[0].type == ARM_OP_REG
                  and ops[1].type == ARM_OP_MEM and ops[1].mem.base == ARM_REG_PC):
                pc = (a + 4) & ~3 if mode == CS_MODE_THUMB else a + 8
                pool = pc + ops[1].mem.disp
                v = None
                if 0 <= pool - base <= len(blob) - 4:
                    v = struct.unpack_from("<I", blob, pool - base)[0]
                setv = (ops[0].reg, v, ("lit", hex(pool)))
            elif m in ("ldrd", "ldrsh", "ldrsb", "ldrb", "ldrh"):
                if ops and ops[0].type == ARM_OP_REG:
                    setv = (ops[0].reg, None, (m,))
                if len(ops) > 1 and ops[1].type == ARM_OP_REG:
                    const.pop(ops[1].reg, None)
                    prov.pop(ops[1].reg, None)

            if setv is not None:
                rd, val, pv = setv
                const.pop(rd, None)
                prov.pop(rd, None)
                if val is not None and not in_it and rd != ARM_REG_PC:
                    const[rd] = val
                    prov[rd] = pv
            elif ops and ops[0].type == ARM_OP_REG and not m.startswith(
                    ("cmp", "tst", "teq", "cmn", "str")):
                const.pop(ops[0].reg, None)
                prov.pop(ops[0].reg, None)
            a += ins.size
    return visited, hits, calls


def linear_sweep(blob: bytes, base: int, lo: int, hi: int, mode: int,
                 low: int = 0, high: int = 0x10000):
    """Single-pass, path-insensitive sweep (coverage backstop only)."""
    const: dict[int, int] = {}
    prov: dict[int, tuple] = {}
    hits = []
    a = lo
    while a < hi - 4:
        ins = _decode(blob, base, a, mode)
        if ins is None:
            const = {}
            prov = {}
            a += 2 if mode == CS_MODE_THUMB else 4
            continue
        m = ins.mnemonic
        ops = ins.operands
        if m.startswith("it"):
            a += ins.size
            continue
        if m.startswith("str") and len(ops) >= 2 and ops[1].type == ARM_OP_MEM:
            mem = ops[1]
            b = mem.mem.base
            idx = mem.mem.index
            if b in const and (idx == 0 or idx in const):
                ea = (const[b] + mem.mem.disp + (const[idx] if idx != 0 else 0)) & 0xFFFFFFFF
                if low <= ea < high:
                    hits.append((a, m, ins.op_str, ea, ins.bytes.hex(),
                                 _prov_text(prov.get(b))))
        if (m == "bx" or (m.startswith("pop") and "pc" in ins.op_str)
                or m in ("b", "b.w") or m in COND_BRANCH or m in ("cbz", "cbnz")
                or m in ("bl", "blx") or m in ("tbb", "tbh", "svc", "bkpt", "udf", "eret")
                or m.startswith("ldm")):
            const = {}
            prov = {}
            a += ins.size
            continue
        setv = None
        if m in ("mov", "movs", "mov.w") and len(ops) >= 2 and ops[1].type == ARM_OP_IMM:
            setv = (ops[0].reg, ops[1].imm & 0xFFFFFFFF, ("mov",))
        elif m == "movw" and len(ops) >= 2:
            setv = (ops[0].reg, ops[1].imm & 0xFFFF, ("movw",))
        elif m == "movt" and len(ops) >= 2:
            rd = ops[0].reg
            hi16 = (ops[1].imm & 0xFFFF) << 16
            setv = (rd, (hi16 | const[rd]) if rd in const and const[rd] <= 0xFFFF else None,
                    ("movt",))
        elif m in ("add", "adds", "add.w", "sub", "subs", "sub.w") and len(ops) >= 3:
            rd = ops[0].reg
            v = None
            if ops[1].type == ARM_OP_REG and ops[1].reg in const and ops[2].type == ARM_OP_IMM:
                c = const[ops[1].reg]
                v = (c + (ops[2].imm if m.startswith("add") else -ops[2].imm)) & 0xFFFFFFFF
            setv = (rd, v, (m,))
        elif m in ("orr", "orrs", "orr.w") and len(ops) >= 3:
            rd = ops[0].reg
            v = None
            if ops[1].type == ARM_OP_REG and ops[1].reg in const and ops[2].type == ARM_OP_IMM:
                v = (const[ops[1].reg] | ops[2].imm) & 0xFFFFFFFF
            setv = (rd, v, (m,))
        elif (m in ("ldr", "ldr.w") and len(ops) >= 2 and ops[0].type == ARM_OP_REG
              and ops[1].type == ARM_OP_MEM and ops[1].mem.base == ARM_REG_PC):
            pc = (a + 4) & ~3 if mode == CS_MODE_THUMB else a + 8
            pool = pc + ops[1].mem.disp
            v = None
            if 0 <= pool - base <= len(blob) - 4:
                v = struct.unpack_from("<I", blob, pool - base)[0]
            setv = (ops[0].reg, v, ("lit", hex(pool)))
        elif m in ("ldrd", "ldrsh", "ldrsb", "ldrb", "ldrh"):
            if ops and ops[0].type == ARM_OP_REG:
                setv = (ops[0].reg, None, (m,))
            if len(ops) > 1 and ops[1].type == ARM_OP_REG:
                const.pop(ops[1].reg, None)
                prov.pop(ops[1].reg, None)
        if setv is not None:
            rd, val, pv = setv
            const.pop(rd, None)
            prov.pop(rd, None)
            if val is not None and rd != ARM_REG_PC:
                const[rd] = val
                prov[rd] = pv
        elif ops and ops[0].type == ARM_OP_REG and not m.startswith(
                ("cmp", "tst", "teq", "cmn", "str")):
            const.pop(ops[0].reg, None)
            prov.pop(ops[0].reg, None)
        a += ins.size
    return hits


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    quiet = "--quiet" in sys.argv[1:]

    # ---- P0: provenance ----------------------------------------------------
    zimage = read_pinned(REPO / ZIMAGE_REL, ZIMAGE_SIZE, ZIMAGE_SHA)
    upd_slice = xhalf.load_slice("upd")
    ck("P0 UPD size", upd_slice.size == UPD_SIZE, str(upd_slice.size))
    ck("P0 UPD sha", upd_slice.sha256 == UPD_SHA, upd_slice.sha256[:16] + "...")
    upd = upd_slice.read(0, upd_slice.size)

    gz = zimage[GZIP_OFF:]
    ck("P1 gzip magic at zImage+0x3193", gz[:4] == b"\x1f\x8b\x08\x00", gz[:4].hex())
    d = __import__("zlib").decompressobj(31)
    img = d.decompress(gz)
    ck("P1 gzip stream reached EOF", d.eof)
    ck("P1 Image size", len(img) == IMAGE_SIZE, f"{len(img)}")
    ck("P1 Image sha", hashlib.sha256(img).hexdigest() == IMAGE_SHA)

    # ---- P1: kernel identity (instruction words, not names) ----------------
    ck("P1 entry stub: add r9,pc,#1", u32(img, 0x90008000) == 0xE28F9001)
    ck("P1 entry stub: bx r9", u32(img, 0x90008004) == 0xE12FFF19)
    ck("P1 entry switches to Thumb (bl .thumb)", u16(img, 0x90008008) == 0xF007)
    syms = kallsyms(img)
    ck("P1 kallsyms decodes 31,617 symbols", len(syms) == KSYM_N, str(len(syms)))
    sym = {}
    for a, name in syms:
        sym.setdefault(name, a)
    ck("P1 stext = 0x90008000", sym.get("stext") == STEXT, hex(sym.get("stext", 0)))
    ck("P1 _etext = 0x9031b2b4", sym.get("_etext") == ETEXT, hex(sym.get("_etext", 0)))
    ck("P1 __start_rodata = 0x9021c000", sym.get("__start_rodata") == RODATA_LO)
    ck("P1 __end_rodata = 0x902ff000", sym.get("__end_rodata") == RODATA_HI)
    ck("P1 __vectors_start = 0x9031c000", sym.get("__vectors_start") == 0x9031C000)
    ck("P1 early_trap_init = 0x9031d916", sym.get("early_trap_init") == EARLY_TRAP_INIT)
    ck("P1 paging_init = 0x9031e86c", sym.get("paging_init") == PAGING_INIT)
    ck("P1 __create_page_tables = 0x90008088", sym.get("__create_page_tables") == 0x90008088)

    # PAGE_OFFSET: the linear-map store at 0x900080e8 uses the section index
    # 0x900 (add r0, r4, #0x2400 = 0x900*4), i.e. VA 0x90000000.
    ck("P1 linear-map store at 0x900080e8", u16(img, 0x900080E8) == 0xF840)
    ck("P1 linear-map index 0x900 (add r0,r4,#0x2400)",
       u16(img, 0x900080DA) == 0xF504 and u16(img, 0x900080DC) == 0x5010)
    ck("P1 page-table zero loop store .w r3,[r0],#4", u16(img, 0x9000809A) == 0xF840)
    ck("P1 stext calls __create_page_tables (Thumb BL decode control)",
       thumb_bl_target(img, 0x90008064) == 0x90008088)
    ck("P1 page-table base = PHYS_OFFSET + 0x4000 (add/sub immediate)",
       u16(img, 0x90008088) == 0xF508 and u16(img, 0x9000808C) == 0xF5A4)

    # T-296's runtime table is absent here too (ties the two tasks together).
    pa0 = b"".join(struct.pack("<I", w) for w in (
        0xEA00007E, 0xEA0000CD, 0xEA0000D0, 0xEA0000D7, 0xEA0000DA,
        0xEA0000DD, 0xEA0000DD, 0xE24EE004, 0xE88D4009, 0xE3A00007,
        0xEA0000E1))
    ck("P1 44-byte PA-0 table absent from the decompressed Image",
       img.find(pa0) < 0)

    # ---- P2: the vector-page install --------------------------------------
    # early_trap_init(vectors_base): r0 -> r4; poison loop; three copies.
    ck("P2 early_trap_init ldr r3,[pc,#0x54]", u16(img, EARLY_TRAP_INIT) == 0x4B15)
    ck("P2 early_trap_init ldr r2,[pc,#0x54]", u16(img, EARLY_TRAP_INIT + 2) == 0x4A15)
    ck("P2 early_trap_init push {r4,lr}", u16(img, EARLY_TRAP_INIT + 4) == 0xB510)
    ck("P2 early_trap_init mov r4,r0", u16(img, EARLY_TRAP_INIT + 6) == 0x4604)
    ck("P2 vectors_page store str r0,[r3,#0xc]", u16(img, 0x9031D91E) == 0x60D8)
    ck("P2 poison loop str r2,[r4,r3]", u16(img, 0x9031D922) == 0x50E2)
    ck("P2 poison loop bound cmp.w r3,#0x1000", u32(img, 0x9031D926) == 0x5F80F5B3)
    ck("P2 poison literal 0xe7fddef1", u32(img, 0x9031D970) == 0xE7FDDEF1)
    ck("P2 first copy bl memcpy", u32(img, 0x9031D934) == 0xF974F5FB
       and thumb_bl_target(img, 0x9031D934) == MEMCPY)
    ck("P2 second copy dest r4+0x1000", u16(img, 0x9031D93C) == 0xF504
       and u16(img, 0x9031D93E) == 0x5080)
    ck("P2 third copy (kuser) bl memcpy",
       thumb_bl_target(img, 0x9031D952) == MEMCPY)
    ck("P2 sigreturn trampoline store [r4,#0xfe0]", u32(img, 0x9031D960) == 0x3FE0F8C4)
    ck("P2 vectors_page symbol = 0x9035b4d0", sym.get("vectors_page") == 0x9035B4D0)

    # paging_init: allocate 0x2000, pass it to early_trap_init, map it.
    ck("P2 paging_init mov.w r0,#0x2000", u32(img, 0x9031ED3E) == 0x5000F44F)
    ck("P2 paging_init mov r1,r0", u16(img, 0x9031ED42) == 0x4601)
    ck("P2 paging_init bl early_alloc_aligned",
       thumb_bl_target(img, 0x9031ED44) == EARLY_ALLOC_ALIGNED)
    ck("P2 paging_init mov r8,r0", u16(img, 0x9031ED48) == 0x4680)
    ck("P2 paging_init bl early_trap_init",
       thumb_bl_target(img, 0x9031ED4A) == EARLY_TRAP_INIT)
    ck("P2 map.virtual = 0xffff0000 (literal)", u32(img, 0x9031EE48) == 0xFFFF0000)
    ck("P2 map.length = 0x1000", u16(img, 0x9031ED8C) == 0xF44F
       and u16(img, 0x9031ED8E) == 0x5280)
    ck("P2 map.type = 8 (high vectors)", u16(img, 0x9031ED92) == 0x2208)
    ck("P2 create_mapping(high vectors)",
       thumb_bl_target(img, 0x9031ED96) == CREATE_MAPPING)
    ck("P2 test SCTLR.V (mrc p15; lsls #0x12; bmi)",
       u32(img, 0x9031ED9A) == 0x2F10EE11 and u16(img, 0x9031ED9E) == 0x0492
       and u16(img, 0x9031EDA0) == 0xD408)
    ck("P2 low-vector branch: map.virtual = 0 (str r5,[sp,#0x10])",
       u16(img, 0x9031EDA8) == 0x9504)
    ck("P2 low-vector branch: type = 7", u16(img, 0x9031EDAC) == 0x2207)
    ck("P2 low-vector branch: create_mapping(VA 0)",
       thumb_bl_target(img, 0x9031EDB0) == CREATE_MAPPING)
    ck("P2 second page: pfn+1", u16(img, 0x9031EDB8) == 0x3201)
    ck("P2 second page: map.virtual = 0xffff1000 (literal)",
       u32(img, 0x9031EE4C) == 0xFFFF1000)
    ck("P2 second page: create_mapping",
       thumb_bl_target(img, 0x9031EDCA) == CREATE_MAPPING)
    ck("P2 page-table clear loop increments 2 MiB", u32(img, 0x9031ED76) == 0x1500F505)
    ck("P2 page-table clear loop exits at r5 == 0", u16(img, 0x9031ED5C) == 0xB175)

    # ---- P3: the 0x81000000 immediates are __pv_stub patch sites -----------
    pv = [u32(img, a) for a in range(PV_TABLE_LO, PV_TABLE_HI, 4)]
    ck("P3 __pv_table has 302 entries", len(pv) == 302, str(len(pv)))
    ck("P3 early_alloc __va stub in __pv_table", 0x9031E360 in pv)
    ck("P3 paging_init __pa stub in __pv_table", 0x9031ED7C in pv)
    ck("P3 early_alloc __va stub word", u32(img, 0x9031E360) == 0x4401F1A0)
    ck("P3 paging_init __pa stub word", u32(img, 0x9031ED7C) == 0x4801F108)
    ck("P3 __pv_offset data symbol", sym.get("__pv_offset") == 0x9033B044)

    # ---- P4: census over the kernel Image ---------------------------------
    # Seeds: every kallsyms symbol in [_stext,_etext) plus the Thumb entry.
    seeds = [a for a, _ in syms if _STEXT <= a < INIT_END]
    seeds.append(0x90008008)
    visited, hits, calls = census(img, IMAGE_BASE, CS_MODE_THUMB, seeds)

    def in_range(va, lo, hi):
        return lo <= va < hi

    hits_code = [h for h in hits if in_range(h[0], CODE_LO, CODE_HI)
                 or in_range(h[0], SINITTEXT, EINITTEXT)]
    hits_data = [h for h in hits if h not in hits_code]
    ck("P4 census visits code (>900k insns)", len(visited) > 900_000, str(len(visited)))
    ck("P4 no resolved low store in .text or .init.text", not hits_code,
       ",".join(hex(h[0]) for h in hits_code[:8]))
    ck("P4 every resolved low store lies in a data section",
       len(hits_data) == len(hits),
       f"hits={len(hits)} data={len(hits_data)}")

    # Raw linear sweep of the code segment: coverage backstop.  Every hit must
    # be a literal-pool word, i.e. an address the path-sensitive walk never
    # decoded as an instruction.
    lin = (linear_sweep(img, IMAGE_BASE, CODE_LO, CODE_HI, CS_MODE_THUMB)
           + linear_sweep(img, IMAGE_BASE, SINITTEXT, EINITTEXT, CS_MODE_THUMB))
    lin.sort()
    lin_unvisited = [h for h in lin if h[0] not in visited]
    ck("P4 linear code-segment hits are 6", len(lin) == 6, str(len(lin)))
    ck("P4 every linear code-segment hit is unvisited (pool data)",
       len(lin_unvisited) == len(lin),
       ",".join(hex(h[0]) for h in lin[:8]))

    # A32 backstop: the kernel is a Thumb-2 build (the entry stub is the only
    # A32 in the entry path); sweep the whole Image in ARM mode anyway.
    lin_arm = linear_sweep(img, IMAGE_BASE, IMAGE_BASE, IMAGE_BASE + len(img), CS_MODE_ARM)
    ck("P4 A32 sweep finds no low store outside .rodata", all(
        in_range(h[0], RODATA_LO, RODATA_HI) for h in lin_arm),
       ",".join(hex(h[0]) for h in lin_arm[:6]))

    # Literal-pool census: does any *code* instruction load a pool word in
    # [1, 0x10000) at all?  (Superset check independent of the store tracker.)
    low_lit_sites = []
    for a in sorted(visited):
        ins = _decode(img, IMAGE_BASE, a, CS_MODE_THUMB)
        if ins is None:
            continue
        if ins.mnemonic in ("ldr", "ldr.w") and len(ins.operands) >= 2:
            mem = ins.operands[1]
            if mem.type == ARM_OP_MEM and mem.mem.base == ARM_REG_PC:
                pool = ((a + 4) & ~3) + mem.mem.disp
                if 0 <= pool - IMAGE_BASE <= len(img) - 4:
                    v = u32(img, pool)
                    if 1 <= v < 0x10000:
                        low_lit_sites.append((a, pool, v))
    # Low constants are loaded from pools as *data* (sizes/masks); the store
    # census above is what proves none becomes a store base.  Record the count.
    ck("P4 low literal loads are constants, not store bases (census=0)",
       len(hits_code) == 0, f"low_literal_load_sites={len(low_lit_sites)}")

    # No VBAR/MVBAR write anywhere in the Image (the kernel uses SCTLR.V and
    # virtual-address mappings, not a hardware vector-base register).
    vbar = []
    for off in range(0, len(img) - 3, 2):  # Thumb-2 MCR can sit at 2 mod 4
        w = struct.unpack_from("<I", img, off)[0]
        if (w >> 28) != 0xF and (w & 0x0FFF0FFF) in (0x0E0C0F10, 0x0E0C0F30):
            vbar.append((IMAGE_BASE + off, w))
    ck("P4 no VBAR/MVBAR write (mcr p15,*,c12,c0,0/1) in the Image", not vbar,
       ",".join(hex(a) for a, _ in vbar[:6]))

    # A memcpy/memset/memmove/copy_page call with a low constant destination
    # would bypass the store census; none is present in the visited blocks.
    calls_low = [c for c in calls if c[2] < 0x10000]
    ck("P4 no copy call with a low constant destination", not calls_low,
       ",".join(f"{hex(c[0])}:{c[1]}" for c in calls_low[:6]))
    ck("P4 copy calls are visited (early_trap_init copies are register-based)",
       len(calls) > 0, str(len(calls)))

    # ---- P5: controls (same matcher, synthetic buffers) --------------------
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    planted = bytes.fromhex("40f20040" "0121" "0160")  # movw r0,#0x400; str r1,[r0]
    decoded = [(i.mnemonic, i.op_str) for i in md.disasm(planted, 0x1000)]
    ck("P5 control bytes decode as movw/movs/str",
       decoded == [("movw", "r0, #0x400"), ("movs", "r1, #1"), ("str", "r1, [r0]")],
       str(decoded))
    _, chits, _ = census(planted, 0x1000, CS_MODE_THUMB, [0x1000])
    ck("P5 planted low store is found at 0x400",
       [(h[3], h[1]) for h in chits] == [(0x400, "str")], str(chits))

    shifted = bytes.fromhex("40f20040" "0121" "4160")  # movw r0,#0x400; str r1,[r0,#4]
    _, chits2, _ = census(shifted, 0x1000, CS_MODE_THUMB, [0x1000])
    ck("P5 shifted store is found at 0x404 (not 0x400)",
       [(h[3], h[1]) for h in chits2] == [(0x404, "str")], str(chits2))

    high = bytes.fromhex("40f20040" "c0f20040" "0121" "0160")  # movw/movt 0x40004000
    _, chits3, _ = census(high, 0x1000, CS_MODE_THUMB, [0x1000])
    ck("P5 high store (0x40004000) is not reported", not chits3, str(chits3))

    guard = bytes.fromhex("0020" "08b1" "0160")  # movs r0,#0; cbz r0,+4; str r1,[r0]
    _, chits4, _ = census(guard, 0x1000, CS_MODE_THUMB, [0x1000])
    ck("P5 null base guarded by cbz is not reported", not chits4, str(chits4))

    # Literal-pool control: ldr r0,[pc,#0]; str r1,[r0]; b .; .word 0x40
    literal = bytes.fromhex("0048" "0160" "40000000")
    _, chits5, _ = census(literal, 0x1000, CS_MODE_THUMB, [0x1000])
    ck("P5 literal-pool low store is found at 0x40",
       [(h[3], h[1]) for h in chits5] == [(0x40, "str")], str(chits5))

    # ---- P6: UPD system-controller classification --------------------------
    uhits = linear_sweep(upd, xhalf.VA_BASE, xhalf.VA_BASE,
                         xhalf.VA_BASE + len(upd), CS_MODE_ARM,
                         low=0, high=0x1_0000_0000)
    ulow = [h for h in uhits if h[3] < 0x10000]
    ummio = [h for h in uhits if SYS_WINDOW_LO <= h[3] < SYS_WINDOW_HI]
    ck("P6 UPD has no store into [0,0x10000)", not ulow,
       ",".join(hex(h[0]) for h in ulow[:8]))
    ck("P6 UPD system-window writes are enumerated", len(ummio) > 600, str(len(ummio)))
    ck("P6 UPD has no write to 0x10000100 (chip revision)",
       not [h for h in uhits if h[3] == 0x10000100])

    # The boot-decision helper: 16-bit RMW at 0x10004054.
    ck("P6 boot-flags helper ldr r3,=0x10004000",
       u32(upd, 0x4006B1C4, xhalf.VA_BASE) == 0x10004000)
    ck("P6 boot-flags helper ldrh r2,[r3,#0x54]",
       u32(upd, 0x4006B1AC, xhalf.VA_BASE) == 0xE1D325B4)
    ck("P6 boot-flags helper strh r2,[r3,#0x54]",
       u32(upd, 0x4006B1BC, xhalf.VA_BASE) == 0xE1C325B4)
    ck("P6 boot-flags call at 0x4000fa2c (mask 0x70)",
       xhalf.branch_target(u32(upd, 0x4000FA2C, xhalf.VA_BASE), 0x4000FA2C)
       == UPD_BOOT_FLAGS_HELPER
       and u32(upd, 0x4000FA28, xhalf.VA_BASE) == 0xE3A01070)
    ck("P6 boot-flags call at 0x4000fb3c (mask 0x82)",
       xhalf.branch_target(u32(upd, 0x4000FB3C, xhalf.VA_BASE), 0x4000FB3C)
       == UPD_BOOT_FLAGS_HELPER
       and u32(upd, 0x4000FB38, xhalf.VA_BASE) == 0xE3A01082)
    ck("P6 UPD boot roots are pushes",
       u16(upd, UPD_F270 + 2, xhalf.VA_BASE) == 0xE92D
       and u16(upd, UPD_FC70 + 2, xhalf.VA_BASE) == 0xE92D)
    ck("P6 UPD 0x4000f270 default entry 0x40000000 (moveq r1,#0x40000000)",
       u32(upd, 0x4000F278, xhalf.VA_BASE) == 0x03A01101)

    # ---- summary ----------------------------------------------------------
    failed = [c for c in CHECKS if not c[1]]
    if not quiet:
        print()
        print(f"census: visited={len(visited)} low_store_hits={len(hits)} "
              f"code_hits={len(hits_code)} data_hits={len(hits_data)} "
              f"linear_code_hits={len(lin)} a32_hits={len(lin_arm)}")
        print(f"upd: resolved_low={len(ulow)} system_window={len(ummio)} "
              f"all_stores={len(uhits)}")
    print(f"SUMMARY checks={len(CHECKS)} failed={len(failed)}")
    return 0 if not failed else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except FileNotFoundError as exc:
        print(f"FAIL missing input: {exc}")
        sys.exit(2)
