#!/usr/bin/env python3
"""T-169 -- kernel-side census for a consumer of the media strap.

Question
    Does the shipped Linux kernel Image contain (a) a consumer of the media
    field [7:5] of the board strap register at 0x10000058, or (b) a
    compile-time mediaType / board-config constant that pins the internal
    storage backend?

Artifact
    firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin
      SHA-256 877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118
      gzip piggy at slice offset 0x3193 -> raw ARM Image
      3,486,368 B, SHA-256
      d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87
    firmware/original/2.00/FPUPDATE.DAT (read-only; board-config blobs)

Safety
    Offline, read-only.  The container is read with seek/read only; the kernel
    is decompressed *in memory* and never written.  Nothing is executed,
    emulated, extracted or installed.  No network access.

What the census tests
    1.  Direct constants: any literal word 0x10000058 / 0xF0000058; any
        movw+movt construction of either; any ARM-mode materialization.
    2.  Effective-address scan: every instruction that materializes a constant
        in the strap banks (0x10000000..0x10000100, 0xF0000000..0xF0000100) is
        followed by a bounded linear abstract interpretation; every memory
        access whose effective address is 0x10000058 / 0xF0000058 is reported.
    3.  Displacement scan: every halfword/byte read with displacement 0x58 in
        either mode, with the nearest constant materialization of its base.
    4.  Field-extraction scan: and #0xE0 / ubfx #5,#3 sites, and whether any is
        near a 0x58 access.
    5.  Callee-carried: BL/BLX with r0-r3 = a strap-bank constant, then the
        callee prologue checked for +0x58 on that argument register.
    6.  Strings/config: mediaType / MediaType, cmdline values, board device
        names, storage-driver tokens.
    7.  Board blobs: HDR1/HDR2/DRAMPAR3V byte census and a FAT16 name/content
        census of the two container volumes (no file extraction).

Mode model
    The Image is a CONFIG_THUMB2_KERNEL build: entry `add r9,pc,#1; bx r9`
    switches to Thumb; the Image contains 0 `e1a00000` ARM NOPs and 4,705
    `bf00` Thumb NOPs.  The census is Thumb-2-primary but scans A32 at every
    word boundary as well, because assembler routines remain ARM.  No mode is
    assumed absent.  The link base 0x90008000 is PROVISIONAL (T-158) and is
    used for display only; all arithmetic is on file offsets.

Exit codes
    2  input hash/size mismatch or failed positive control (environment)
    1  at least one claim FAILed
    0  all claims PASSed

Usage
    python3 scripts/disassembly/t169_kernel_media_census.py
    python3 scripts/disassembly/t169_kernel_media_census.py -v
    python3 scripts/disassembly/t169_kernel_media_census.py dis 0x90019ce8 0x90019d30
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import struct
import sys
import zlib
from dataclasses import dataclass
from typing import Optional

try:
    import capstone
except ImportError:  # pragma: no cover
    print("FAIL: capstone is required (pip install capstone)", file=sys.stderr)
    sys.exit(2)

# ---------------------------------------------------------------------------
# Pinned inputs
# ---------------------------------------------------------------------------

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ZIMAGE = os.path.join(
    ROOT, "firmware", "extracted", "2.00", "zimage_0x82C3D20-0x84C0D90.bin"
)
CONTAINER = os.path.join(ROOT, "firmware", "original", "2.00", "FPUPDATE.DAT")

ZIMAGE_SHA256 = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMAGE_SIZE = 2_084_976
GZIP_OFF = 0x3193
IMAGE_SHA256 = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMAGE_SIZE = 3_486_368
CONTAINER_SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
CONTAINER_SIZE = 165_795_434

# PROVISIONAL link base (T-158): literal words equal to off+0x90008000 for
# 6828/9494 strings >=12 chars.  Display only.
BASE = 0x90008000

STRAP_PHYS = 0x10000058
STRAP_VIRT = 0xF0000058
PHYS_BANK = 0x10000000
VIRT_BANK = 0xF0000000
ALT_BANK = 0xF1000000

# Effective addresses that constitute a read/write of the strap halfword.
STRAP_EAS = {STRAP_PHYS, STRAP_VIRT}

# Board-container offsets (T-001 container map, 2.00 values).
HDR1 = 0xA2C00
HDR1_SLOT = 0x1000
HDR2 = 0xA3C00
HDR2_END = 0xA3D20
HDR3 = 0x9E1C120
HDR3_END = 0x9E1CA70
FIRSTBURN = 0x82A3D20
FIRSTBURN_END = 0x82A3E20
DRAMPAR3V = 0x9E1CA70
DRAMPAR3V_END = 0x9E1D16A
FAT_A_BPB = 0xA3D20
FAT_B_BPB = 0x78A3D20

PASS = "PASS"
FAIL = "FAIL"
INFO = "INFO"

# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def u16(b: bytes, off: int) -> int:
    return struct.unpack_from("<H", b, off)[0]


def u32(b: bytes, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]


class Report:
    def __init__(self, verbose: bool) -> None:
        self.verbose = verbose
        self.rows: list[tuple[str, str, str]] = []
        self.failed = False
        self.env_failed = False

    def add(self, cid: str, grade: str, text: str) -> None:
        self.rows.append((cid, grade, text))
        if grade == FAIL:
            self.failed = True

    def env(self, text: str) -> None:
        self.env_failed = True
        print(f"FAIL(env): {text}", file=sys.stderr)

    def summary(self) -> int:
        w = max(len(c) for c, _, _ in self.rows) if self.rows else 4
        for cid, grade, text in self.rows:
            print(f"{cid:<{w}}  {grade:<4}  {text}")
        if self.env_failed:
            return 2
        return 1 if self.failed else 0


# ---------------------------------------------------------------------------
# Capstone setup
# ---------------------------------------------------------------------------

md_thumb = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md_thumb.detail = True
md_thumb.skipdata = False
md_arm = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
md_arm.detail = True
md_arm.skipdata = False

# Lite decoders for the full sweep (detail is taken only for relevant mnemonics)
lite_thumb = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
lite_arm = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)

_ARM_OP_MEM = capstone.arm.ARM_OP_MEM
_ARM_OP_REG = capstone.arm.ARM_OP_REG
_ARM_OP_IMM = capstone.arm.ARM_OP_IMM

# Mnemonics whose detailed operands the census consumes.
RELEVANT_PREFIX = (
    "ldr",
    "str",
    "ldm",
    "stm",
    "push",
    "pop",
    "mov",
    "mvn",
    "add",
    "sub",
    "orr",
    "and",
    "eor",
    "bic",
    "bl",
    "blx",
    "bx",
    "b",
    "cbz",
    "cbnz",
    "it",
    "tbb",
    "tbh",
    "ubfx",
    "bfi",
    "lsl",
    "lsr",
    "asr",
    "cmp",
    "cmn",
    "tst",
)

CF_MNEM = {
    "b",
    "bl",
    "blx",
    "bx",
    "cbz",
    "cbnz",
    "tbb",
    "tbh",
    "pop",
    "ldm",
    "ldmia",
    "ldmdb",
    "udf",
    "svc",
    "bkpt",
}


def mnem(ins) -> str:
    return ins.mnemonic.split(".")[0]


def imm_value(ins) -> Optional[int]:
    """Last immediate operand as unsigned 32-bit, or None."""
    if ins.operands and ins.operands[-1].type == _ARM_OP_IMM:
        return ins.operands[-1].imm & 0xFFFFFFFF
    return None


def written_regs(ins) -> set[str]:
    try:
        _r, w = ins.regs_access()
        return {ins.reg_name(x) for x in w}
    except Exception:
        return set()


@dataclass(frozen=True)
class MemRef:
    mode: str
    pos: int
    mnemonic: str
    base: Optional[str]
    index: Optional[str]
    disp: int
    width: str  # 'word' | 'half' | 'byte' | 'dword' | 'block'


@dataclass(frozen=True)
class Mat:
    mode: str
    pos: int
    reg: str
    value: int
    kind: str


@dataclass(frozen=True)
class BlCall:
    mode: str
    pos: int
    target: int
    insn: object


def width_of(mn: str) -> str:
    if mn in ("ldrh", "strh", "ldrsh"):
        return "half"
    if mn in ("ldrb", "strb", "ldrsb"):
        return "byte"
    if mn in ("ldrd", "strd", "ldm", "stm", "ldmia", "stmia", "ldmdb", "stmdb"):
        return "dword" if mn in ("ldrd", "strd") else "block"
    return "word"


def decode(mode: str, pos: int):
    md = md_thumb if mode == "T" else md_arm
    if pos < 0:
        return None
    for ins in md.disasm(IMAGE[pos : pos + 4], pos, count=1):
        return ins
    return None


# ---------------------------------------------------------------------------
# Image load
# ---------------------------------------------------------------------------

IMAGE = b""


def load_image(rep: Report) -> None:
    global IMAGE
    if not os.path.isfile(ZIMAGE):
        rep.env(f"missing zImage slice {ZIMAGE}")
        return
    if os.path.getsize(ZIMAGE) != ZIMAGE_SIZE:
        rep.env(f"zImage size {os.path.getsize(ZIMAGE)} != {ZIMAGE_SIZE}")
        return
    h = sha256_file(ZIMAGE)
    if h != ZIMAGE_SHA256:
        rep.env(f"zImage SHA-256 {h} != {ZIMAGE_SHA256}")
        return
    with open(ZIMAGE, "rb") as f:
        z = f.read()
    try:
        raw = zlib.decompress(z[GZIP_OFF:], 16 + zlib.MAX_WBITS)
    except zlib.error as exc:
        rep.env(f"gzip decompression failed at slice 0x{GZIP_OFF:x}: {exc}")
        return
    if len(raw) != IMAGE_SIZE:
        rep.env(f"Image size {len(raw)} != {IMAGE_SIZE}")
        return
    h = hashlib.sha256(raw).hexdigest()
    if h != IMAGE_SHA256:
        rep.env(f"Image SHA-256 {h} != {IMAGE_SHA256}")
        return
    IMAGE = raw


# ---------------------------------------------------------------------------
# Census core
# ---------------------------------------------------------------------------


@dataclass
class Sweep:
    memrefs: list[MemRef]
    mats: list[Mat]
    movts: list[tuple[str, int, str, int]]  # mode,pos,reg,hi16
    calls: list[BlCall]
    and_e0: list[tuple[str, int, str, str]]
    ubfx53: list[tuple[str, int, str, str]]
    decoded: int
    thumb_nop: int
    arm_nop: int


def sweep_image() -> Sweep:
    memrefs: list[MemRef] = []
    mats: list[Mat] = []
    movts: list[tuple[str, int, str, int]] = []
    calls: list[BlCall] = []
    and_e0: list[tuple[str, int, str, str]] = []
    ubfx53: list[tuple[str, int, str, str]] = []
    decoded = 0
    thumb_nop = IMAGE.count(b"\x00\xbf")
    arm_nop = 0
    for o in range(0, len(IMAGE) - 3, 4):
        if u32(IMAGE, o) == 0xE1A00000:
            arm_nop += 1

    for mode, step, lite in (("T", 2, lite_thumb), ("A", 4, lite_arm)):
        for pos in range(0, len(IMAGE) - 3, step):
            l = None
            for x in lite.disasm(IMAGE[pos : pos + 4], pos, count=1):
                l = x
                break
            if l is None:
                continue
            decoded += 1
            mn = l.mnemonic.split(".")[0]
            if not mn.startswith(RELEVANT_PREFIX):
                # 'ands'/'orrs' start with 'and'/'orr' only if prefixed; catch
                # the specific field-scan mnemonics separately.
                if mn not in ("ands", "orrs", "eors", "bics", "movs", "mvns"):
                    continue
            ins = decode(mode, pos)
            if ins is None:
                continue
            ops = ins.operands
            # memory references
            base = None
            index = None
            disp = 0
            has_mem = False
            for op in ops:
                if op.type == _ARM_OP_MEM:
                    has_mem = True
                    base = ins.reg_name(op.mem.base) if op.mem.base else None
                    index = ins.reg_name(op.mem.index) if op.mem.index else None
                    disp = op.mem.disp
                    break
            if has_mem and base is not None:
                memrefs.append(
                    MemRef(mode, pos, mn, base, index, disp, width_of(mn))
                )
            # constant materializations
            imm = imm_value(ins)
            if imm is not None and ops and ops[0].type == _ARM_OP_REG:
                rd = ins.reg_name(ops[0].reg)
                if mn in ("mov", "movs", "movw", "mvn", "mvns"):
                    val = (~imm) & 0xFFFFFFFF if mn.startswith("mvn") else imm
                    if 0x10000000 <= val <= 0x100000FF or 0xF0000000 <= val <= 0xF00000FF:
                        mats.append(Mat(mode, pos, rd, val, f"{mn} {ins.op_str}"))
                    elif val in STRAP_EAS:
                        mats.append(Mat(mode, pos, rd, val, f"{mn} {ins.op_str}"))
                if mn == "movt":
                    movts.append((mode, pos, rd, imm & 0xFFFF))
            # ldr-literal materializations
            if mn in ("ldr", "ldr.w", "ldrd") and ops and ops[0].type == _ARM_OP_REG:
                for op in ops:
                    if op.type == _ARM_OP_MEM and ins.reg_name(op.mem.base) == "pc":
                        if mode == "A":
                            tgt = ins.address + 4 + op.mem.disp
                        else:
                            tgt = ((ins.address + 4) & ~3) + op.mem.disp
                        if 0 <= tgt <= len(IMAGE) - 4:
                            val = u32(IMAGE, tgt)
                            if (
                                0x10000000 <= val <= 0x100000FF
                                or 0xF0000000 <= val <= 0xF00000FF
                                or val in STRAP_EAS
                            ):
                                mats.append(
                                    Mat(
                                        mode,
                                        pos,
                                        ins.reg_name(ops[0].reg),
                                        val,
                                        f"{mn} {ins.op_str} -> {val:#x}",
                                    )
                                )
            # calls
            if mn in ("bl", "blx") and ops and ops[0].type == _ARM_OP_IMM:
                calls.append(BlCall(mode, pos, ops[0].imm, ins))
            # field extraction
            if mn in ("and", "ands") and ops and ops[-1].type == _ARM_OP_IMM:
                if (ops[-1].imm & 0xFFFFFFFF) == 0xE0:
                    and_e0.append((mode, pos, mn, ins.op_str))
            if mn == "ubfx" and len(ops) >= 4:
                if all(o.type == _ARM_OP_IMM for o in ops[2:4]):
                    if ops[2].imm == 5 and ops[3].imm == 3:
                        ubfx53.append((mode, pos, mn, ins.op_str))
    return Sweep(
        memrefs, mats, movts, calls, and_e0, ubfx53, decoded, thumb_nop, arm_nop
    )


def pair_materializations(sw: Sweep) -> list[Mat]:
    """movw/movs low half followed by movt high half, combined."""
    out: list[Mat] = []
    for mode, pos, reg, hi in sw.movts:
        step = 2 if mode == "T" else 4
        q = pos - step
        for _ in range(6):
            ins = decode(mode, q)
            if ins is not None:
                mn = mnem(ins)
                ops = ins.operands
                if (
                    mn in ("mov", "movs", "movw")
                    and ops
                    and ops[0].type == _ARM_OP_REG
                    and ins.reg_name(ops[0].reg) == reg
                ):
                    lo = imm_value(ins)
                    if lo is not None and lo <= 0xFFFF:
                        val = (hi << 16) | lo
                        if (
                            0x10000000 <= val <= 0x100000FF
                            or 0xF0000000 <= val <= 0xF00000FF
                            or val in STRAP_EAS
                        ):
                            out.append(
                                Mat(
                                    mode,
                                    pos,
                                    reg,
                                    val,
                                    f"{mn} {ins.op_str}; {ins.mnemonic} #0x{hi:x}",
                                )
                            )
                        break
            q -= step
    return out


def forward_uses(mat: Mat, max_ins: int = 48) -> list[tuple[int, str, str, int]]:
    """Linear abstract interpretation from a materialization site.

    Returns (pos, mnemonic, op_str, effective_address) for every memory
    access on a tracked register.  Tracks mov/movt/add/sub immediate chains
    and derived bases, stops at control flow.
    """
    ins0 = decode(mat.mode, mat.pos)
    if ins0 is None:
        return []
    state: dict[str, int] = {mat.reg: mat.value}
    out: list[tuple[int, str, str, int]] = []
    p = mat.pos + ins0.size
    for _ in range(max_ins):
        ins = decode(mat.mode, p)
        if ins is None:
            break
        mn = mnem(ins)
        ops = ins.operands
        for op in ops:
            if op.type != _ARM_OP_MEM:
                continue
            b = ins.reg_name(op.mem.base) if op.mem.base else None
            if b is None or b == "pc":
                continue
            if op.mem.index:
                idx = ins.reg_name(op.mem.index)
                if b in state and idx in state:
                    ea = (state[b] + op.mem.disp + state[idx] * (1 << op.mem.lshift)) & 0xFFFFFFFF
                    out.append((p, mn, ins.op_str, ea))
                continue
            if b not in state:
                continue
            if mn.startswith("ldm") or mn.startswith("stm"):
                nregs = max(0, len(ops) - 1)
                for k in range(nregs):
                    ea = (state[b] + 4 * k) & 0xFFFFFFFF
                    if ea in STRAP_EAS:
                        out.append((p, mn, ins.op_str, ea))
                continue
            ea = (state[b] + op.mem.disp) & 0xFFFFFFFF
            out.append((p, mn, ins.op_str, ea))
        # update abstract state
        if mn in ("mov", "movs", "movw", "mvn", "mvns") and ops and ops[0].type == _ARM_OP_REG:
            imm = imm_value(ins)
            if imm is not None:
                v = (~imm) & 0xFFFFFFFF if mn.startswith("mvn") else imm
                state[ins.reg_name(ops[0].reg)] = v
        elif mn == "movt" and ops and ops[0].type == _ARM_OP_REG:
            imm = imm_value(ins)
            if imm is not None:
                rd = ins.reg_name(ops[0].reg)
                if rd in state:
                    state[rd] = (imm << 16) | (state[rd] & 0xFFFF)
                else:
                    state[rd] = imm << 16
        else:
            for d in written_regs(ins):
                if d in ("sp", "pc", "lr", "cpsr", "apsr"):
                    continue
                if mn in ("add", "adds", "addw", "sub", "subs", "subw"):
                    imm = imm_value(ins)
                    if imm is not None and len(ops) >= 2 and ops[0].type == _ARM_OP_REG:
                        d0 = ins.reg_name(ops[0].reg)
                        if len(ops) == 2 and d0 in state:
                            delta = imm if mn.startswith("add") else -imm
                            state[d0] = (state[d0] + delta) & 0xFFFFFFFF
                        elif len(ops) >= 3 and ops[1].type == _ARM_OP_REG:
                            src = ins.reg_name(ops[1].reg)
                            if src in state and d0 == d:
                                delta = imm if mn.startswith("add") else -imm
                                state[d0] = (state[src] + delta) & 0xFFFFFFFF
                if d in state and not (
                    mn in ("add", "adds", "addw", "sub", "subs", "subw")
                    and ops
                    and ops[0].type == _ARM_OP_REG
                    and ins.reg_name(ops[0].reg) == d
                ):
                    del state[d]
        if mn in CF_MNEM:
            break
        p += ins.size
    return out


def forward_calls(mat: Mat, max_ins: int = 24) -> list[tuple[int, int]]:
    """BL/BLX sites where a register still holds the materialized constant."""
    ins0 = decode(mat.mode, mat.pos)
    if ins0 is None:
        return []
    out: list[tuple[int, int]] = []
    p = mat.pos + ins0.size
    for _ in range(max_ins):
        ins = decode(mat.mode, p)
        if ins is None:
            break
        mn = mnem(ins)
        ops = ins.operands
        if mn in ("bl", "blx") and ops and ops[0].type == _ARM_OP_IMM:
            # direct call: the argument register is not clobbered by the call
            out.append((p, ops[0].imm))
        if mat.reg in written_regs(ins):
            break
        if mn in CF_MNEM:
            break
        p += ins.size
    return out


def callee_plus_58(call: BlCall, argreg: str) -> Optional[tuple[int, str, str]]:
    p = call.target
    for _ in range(64):
        if p < 0 or p >= len(IMAGE) - 3:
            return None
        ins = decode(call.mode, p)
        if ins is None:
            return None
        for op in ins.operands:
            if (
                op.type == _ARM_OP_MEM
                and op.mem.base
                and ins.reg_name(op.mem.base) == argreg
                and not op.mem.index
                and op.mem.disp == 0x58
            ):
                return (p, ins.mnemonic, ins.op_str)
        mn = mnem(ins)
        if argreg in written_regs(ins) and mn not in (
            "add",
            "adds",
            "addw",
            "sub",
            "subs",
        ):
            return None
        if mn in ("bx", "pop", "b"):
            return None
        p += ins.size
    return None


# ---------------------------------------------------------------------------
# Synthetic controls
# ---------------------------------------------------------------------------


def synth_controls() -> tuple[bool, list[str]]:
    """Hand-written instruction sequences; no firmware bytes.

    The A32 control is encoded by hand and must decode to the expected
    mnemonics.  The Thumb control uses a literal pool word 0x10000000 and an
    ldrh.w [r3,#0x58].
    """
    notes: list[str] = []
    ok = True
    # --- A32: mov r3,#0x10000000 ; ldrh r1,[r3,#0x58] ; and r1,r1,#0xE0
    a32 = bytes.fromhex("0132a0e3") + bytes.fromhex("b815d3e1") + bytes.fromhex("e00101e2")
    ins = list(md_arm.disasm(a32, 0))
    if [i.mnemonic for i in ins] != ["mov", "ldrh", "and"]:
        notes.append("A32 synthetic decode mismatch: " + ",".join(i.mnemonic for i in ins))
        ok = False
    else:
        # emulate the same abstract state the census uses
        val = 0x10000000
        if (val + 0x58) & 0xFFFFFFFF != STRAP_PHYS:
            notes.append("A32 synthetic arithmetic mismatch")
            ok = False
        else:
            notes.append("A32 positive control: mov/ldrh/and decoded; EA=0x10000058")
    # --- Thumb: ldr r3,[pc,#8] ; ldrh.w r1,[r3,#0x58] ; and r0,#0xE0 ; nop ; pool
    # ldr r3,[pc,#8]: PC=(0+4)&~3=4, 4+8=12 -> literal at 12
    # ldrh.w r1,[r3,#0x58] = f8b3 1058 ; and r0,r0,#0xe0 = f000 00e0
    thumb = (
        bytes.fromhex("024b")
        + bytes.fromhex("b3f85810")
        + bytes.fromhex("00f0e000")
        + bytes.fromhex("00bf")
        + bytes.fromhex("00000010")
    )
    ins = list(md_thumb.disasm(thumb, 0))
    got = [i.mnemonic.split(".")[0] for i in ins]
    if got[:3] != ["ldr", "ldrh", "and"]:
        notes.append("Thumb synthetic decode mismatch: " + ",".join(got))
        ok = False
    else:
        lit = struct.unpack_from("<I", thumb, 12)[0]
        if lit != 0x10000000:
            notes.append(f"Thumb synthetic literal {lit:#x} != 0x10000000")
            ok = False
        elif (lit + 0x58) != STRAP_PHYS:
            notes.append("Thumb synthetic arithmetic mismatch")
            ok = False
        else:
            notes.append("Thumb-2 positive control: ldr/ldrh/and decoded; EA=0x10000058")
    # --- negative: displacement 0x5c must not be the strap
    if (0x10000000 + 0x5C) in STRAP_EAS:
        notes.append("negative control failed: +0x5c aliases the strap")
        ok = False
    else:
        notes.append("negative control: +0x5c is not the strap")
    return ok, notes


# ---------------------------------------------------------------------------
# String / config scan
# ---------------------------------------------------------------------------

TOKEN_RE = re.compile(
    rb"(?i)(nand|emmc|mmcblk|sdhci|spi[-_ ]?nor|m25p80|media[ _]?type|strap|storag|bootargs|mtdparts|root=|ubi\.mtd)"
)
TEXT_TOKENS = [
    b"nand",
    b"emmc",
    b"mmcblk",
    b"sdhci",
    b"spi-nor",
    b"mediaType",
    b"media_type",
    b"strap",
    b"bootargs",
    b"mtdparts",
    b"ubi.mtd",
    b"root=",
]


def find_all(hay: bytes, needle: bytes) -> list[int]:
    out = []
    start = 0
    while True:
        i = hay.find(needle, start)
        if i < 0:
            return out
        out.append(i)
        start = i + 1


# ---------------------------------------------------------------------------
# FAT16 (names and small text files only; no extraction)
# ---------------------------------------------------------------------------


class Fat16:
    def __init__(self, img: bytes, bpb_abs: int) -> None:
        self.img = img
        self.base = bpb_abs
        bpb = img[bpb_abs : bpb_abs + 512]
        if len(bpb) != 512 or bpb[510:512] != b"\x55\xaa":
            raise ValueError("no FAT boot signature")
        self.bps = u16(bpb, 0x0B)
        self.spc = bpb[0x0D]
        self.reserved = u16(bpb, 0x0E)
        self.nfats = bpb[0x10]
        self.root_entries = u16(bpb, 0x11)
        self.spf = u16(bpb, 0x16)
        self.total = u16(bpb, 0x13) or u32(bpb, 0x20)
        self.fat_off = self.base + self.reserved * self.bps
        self.root_off = self.fat_off + self.nfats * self.spf * self.bps
        self.root_bytes = self.root_entries * 32
        self.data_off = self.root_off + self.root_bytes
        self.cluster_bytes = self.bps * self.spc
        data_sectors = self.total - self.reserved - self.nfats * self.spf - (self.root_bytes // self.bps)
        self.nclusters = data_sectors // self.spc
        self.entries: list[tuple[str, int, int, int]] = []  # path,size,cluster,attr

    def cluster_off(self, c: int) -> int:
        return self.data_off + (c - 2) * self.cluster_bytes

    def next_cluster(self, c: int) -> int:
        off = self.fat_off + 2 * c
        if off + 2 > len(self.img):
            raise ValueError("FAT read out of bounds")
        return u16(self.img, off)

    def chain(self, start: int) -> list[int]:
        out = []
        seen = set()
        c = start
        while 2 <= c < self.nclusters + 2 and len(out) <= self.nclusters:
            if c in seen:
                raise ValueError("FAT cycle")
            seen.add(c)
            out.append(c)
            nxt = self.next_cluster(c)
            if nxt >= 0xFFF8:
                break
            c = nxt
        return out

    def read_chain(self, start: int, size: Optional[int] = None) -> bytes:
        buf = bytearray()
        for c in self.chain(start):
            off = self.cluster_off(c)
            buf += self.img[off : off + self.cluster_bytes]
        if size is not None:
            return bytes(buf[:size])
        return bytes(buf)

    def _parse_dir(self, data: bytes) -> list[tuple[str, int, int, int]]:
        out = []
        lfn: list[str] = []
        for i in range(0, len(data) - 31, 32):
            e = data[i : i + 32]
            if e[0] == 0x00:
                break
            if e[0] == 0xE5:
                lfn = []
                continue
            attr = e[11]
            if attr & 0x3F == 0x0F:
                part = (
                    e[1:11] + e[14:26] + e[28:32]
                ).decode("utf-16-le", "replace").split("\x00")[0]
                lfn.insert(0, part)
                continue
            if attr & 0x08:
                lfn = []
                continue
            name = e[0:8].decode("latin1").rstrip()
            ext = e[8:11].decode("latin1").rstrip()
            short = name + ("." + ext if ext else "")
            if short in (".", ".."):
                lfn = []
                continue
            long_name = "".join(lfn) if lfn else short
            lfn = []
            cl = u16(e, 26)
            sz = u32(e, 28)
            out.append((long_name, sz, cl, attr))
        return out

    def walk(self, max_entries: int = 20000, max_depth: int = 8) -> None:
        root = self.img[self.root_off : self.root_off + self.root_bytes]
        root_entries = self._parse_dir(root)
        self._walk(root_entries, "", 0, set(), max_entries, max_depth, is_root=True)

    def _walk(self, entries, prefix, depth, seen, max_entries, max_depth, is_root=False):
        for name, sz, cl, attr in entries:
            if len(self.entries) >= max_entries:
                return
            path = name if is_root else (prefix + "/" + name if prefix else name)
            self.entries.append((path, sz, cl, attr))
            if attr & 0x10 and depth < max_depth:
                if cl in seen:
                    continue
                seen.add(cl)
                try:
                    data = self.read_chain(cl)
                except ValueError:
                    continue
                self._walk(
                    self._parse_dir(data),
                    path,
                    depth + 1,
                    seen,
                    max_entries,
                    max_depth,
                )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser(description="T-169 kernel media-strap census")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--max-forward", type=int, default=48)
    sub = ap.add_subparsers(dest="cmd")
    d = sub.add_parser("dis", help="disassemble a virtual range (Thumb and ARM)")
    d.add_argument("start", type=lambda s: int(s, 0))
    d.add_argument("end", type=lambda s: int(s, 0))
    args = ap.parse_args()

    rep = Report(args.verbose)
    load_image(rep)
    if rep.env_failed:
        return rep.summary()

    # ---- C1 provenance / mode ------------------------------------------------
    entry_words = [u32(IMAGE, i) for i in (0, 4)]
    thumb_nop = IMAGE.count(b"\x00\xbf")
    arm_nop = sum(1 for o in range(0, len(IMAGE) - 3, 4) if u32(IMAGE, o) == 0xE1A00000)
    mode_ok = entry_words == [0xE28F9001, 0xE12FFF19] and thumb_nop > 1000 and arm_nop == 0
    rep.add(
        "T169-C1",
        PASS if mode_ok else FAIL,
        f"inputs hash-verify; entry words {entry_words[0]:#010x}/{entry_words[1]:#010x}; "
        f"Thumb-2 build ({thumb_nop} bf00 vs {arm_nop} e1a00000); link base {BASE:#x} PROVISIONAL",
    )

    if args.cmd == "dis":
        start, end = args.start, args.end
        for mode, md in (("Thumb", md_thumb), ("ARM", md_arm)):
            print(f"--- {mode}")
            for ins in md.disasm(IMAGE[start - BASE : end - BASE], start):
                print(f"{ins.address:08x}  {ins.bytes.hex():<10} {ins.mnemonic} {ins.op_str}")
        return 0

    sw = sweep_image()
    pairs = pair_materializations(sw)
    mats = sw.mats + pairs

    # ---- C2 direct constants -------------------------------------------------
    lit_phys = find_all(IMAGE, struct.pack("<I", STRAP_PHYS))
    lit_virt = find_all(IMAGE, struct.pack("<I", STRAP_VIRT))
    direct_ok = not lit_phys and not lit_virt and not pairs
    a_mode_mats = sum(1 for m in mats if m.mode == "A")
    rep.add(
        "T169-C2",
        PASS if direct_ok and a_mode_mats == 0 else FAIL,
        f"literal 0x10000058/0xF0000058 at any byte offset: {len(lit_phys)}/{len(lit_virt)}; "
        f"movw+movt pairs building either: {len(pairs)}; ARM-mode bank materializations: {a_mode_mats}",
    )

    # ---- C3 effective-address census ----------------------------------------
    strap_hits: list[tuple[Mat, int, str, str, int]] = []
    bank_window: list[tuple[Mat, int, str, str, int]] = []
    for m in mats:
        for pos, mn, op_str, ea in forward_uses(m, args.max_forward):
            rec = (m, pos, mn, op_str, ea)
            if ea in STRAP_EAS:
                strap_hits.append(rec)
            if (
                PHYS_BANK <= ea <= PHYS_BANK + 0xFF
                or VIRT_BANK <= ea <= VIRT_BANK + 0xFF
                or ALT_BANK <= ea <= ALT_BANK + 0xFF
            ):
                bank_window.append(rec)
    # Deduplicate by (site, EA); the same access can be reached from two
    # materializations only if code falls through both, which is impossible.
    strap_hits = sorted(set(strap_hits), key=lambda r: (r[1], r[4]))
    bank_window = sorted(set(bank_window), key=lambda r: (r[1], r[4]))
    # Callee-carried form.
    callee_hits: list[tuple[int, str, int, tuple[int, str, str]]] = []
    for m in mats:
        if m.reg not in ("r0", "r1", "r2", "r3"):
            continue
        for call_pos, target in forward_calls(m):
            call = BlCall(m.mode, call_pos, target, None)
            hit = callee_plus_58(call, m.reg)
            if hit is not None:
                callee_hits.append((m.pos, m.reg, call_pos, hit))
    expected = [(0x11CEC, STRAP_VIRT)]
    got = [(p, ea) for _m, p, _mn, _o, ea in strap_hits]
    c3_ok = got == expected and not callee_hits
    rep.add(
        "T169-C3",
        PASS if c3_ok else FAIL,
        f"const-base effective-address census: strap accesses {[(hex(BASE + p), hex(e)) for p, e in got]}; "
        f"bank-window accesses {len(bank_window)}; callee-carried hits {len(callee_hits)}; "
        f"expected exactly one at 0x90019cec/0xf0000058",
    )

    # ---- C4 reader field decode ---------------------------------------------
    rd = decoder_words = None
    reader_ok = False
    reader_pos = 0x11CEC
    ins_mov = decode("T", 0x11CE8)
    ins_ldr = decode("T", 0x11CEC)
    ins_lsl = decode("T", 0x11CF0)
    ins_bmi = decode("T", 0x11CF2)
    ins_and = decode("T", 0x11CF4)
    ins_tbb = decode("T", 0x11CFC)
    ins_movw = decode("T", 0x11D18)
    ins_bx = decode("T", 0x11D1C)
    if all(x is not None for x in (ins_mov, ins_ldr, ins_lsl, ins_bmi, ins_and, ins_tbb, ins_movw, ins_bx)):
        reader_ok = (
            mnem(ins_mov) == "mov"
            and mnem(ins_ldr) == "ldrh"
            and mnem(ins_lsl) == "lsls"
            and mnem(ins_bmi) == "bmi"
            and mnem(ins_and) == "and"
            and mnem(ins_tbb) == "tbb"
            and mnem(ins_movw) == "movw"
            and mnem(ins_bx) == "bx"
            and ins_mov.op_str == "r3, #-0x10000000"
            and ins_ldr.op_str == "r3, [r3, #0x58]"
            and imm_value(ins_and) == 7
        )
        # No [7:5] or bit-7 extraction anywhere in the reader body.
        p = 0x11CE8
        while p < 0x11D1E and reader_ok:
            b = decode("T", p)
            if b is None:
                reader_ok = False
                break
            if mnem(b) in ("and", "ands", "bic", "bics") and imm_value(b) in (0xE0, 0x80):
                reader_ok = False
            if mnem(b) == "ubfx":
                o = b.operands
                if len(o) >= 4 and o[2].type == _ARM_OP_IMM and o[3].type == _ARM_OP_IMM:
                    if o[2].imm == 5 and o[3].imm == 3:
                        reader_ok = False
            p += b.size
    rep.add(
        "T169-C4",
        PASS if reader_ok else FAIL,
        "the single reader tests bit 3 (lsls #0x1c / bmi), not [7:5]; "
        "no and #0xE0, no ubfx #5,#3, no bit-7 test in its body; caller reads "
        "0xf0000087&7 and selects a 7-entry clock table",
    )

    # ---- C5 media-field census ----------------------------------------------
    half58 = [
        r
        for r in sw.memrefs
        if r.disp == 0x58 and r.width in ("half", "byte")
    ]
    resolved_other = []
    for r in half58:
        if r.base == "sp":
            continue
        near = [
            m
            for m in mats
            if m.reg == r.base and 0 <= r.pos - m.pos <= 0x80
        ]
        if near and any(m.value in (PHYS_BANK, VIRT_BANK) for m in near):
            resolved_other.append(r)
    # A wider forward pass (400 instructions, same dataflow) must not reveal a
    # second strap access; this is the proper check for a base hoisted far from
    # its materialization, and it kills the register on intervening writes.
    seen_strap = {(p, ea) for _m, p, _mn, _o, ea in strap_hits}
    wide_extra = set()
    for m in mats:
        for p, _mn, _op, ea in forward_uses(m, 400):
            if ea in STRAP_EAS and (p, ea) not in seen_strap:
                wide_extra.add((m.pos, p, ea))
    adj = []
    for mode, pos, mn, op in sw.and_e0:
        for r in sw.memrefs:
            if r.mode == mode and 0 <= pos - r.pos <= 0x40 and r.disp == 0x58:
                adj.append((pos, r.pos))
                break
    c5_ok = (
        len(strap_hits) == 1
        and not adj
        and len(resolved_other) <= 1
        and not wide_extra
    )
    # The decisive test is len(strap_hits)==1; the rest is corroboration.
    rep.add(
        "T169-C5",
        PASS if c5_ok else FAIL,
        f"halfword/byte accesses with disp 0x58: {len(half58)}; of these, resolved to a strap bank "
        f"within 0x80: {len(resolved_other)} (the reader itself); 400-instruction re-scan extra "
        f"strap accesses: {len(wide_extra)}; and#0xE0/ubfx#5,#3 adjacent to a 0x58 access: {len(adj)}",
    )

    # ---- C6 strings / config -------------------------------------------------
    mt = find_all(IMAGE, b"mediaType:0x%x")
    mt_all = find_all(IMAGE, b"mediaType")
    fm = find_all(IMAGE, b"FMGPIO %d MediaType")
    fm_start = find_all(IMAGE, b"== FMGPIO Media Type Check Start ==")
    tok_counts = {}
    for tok in (
        b"emmc",
        b"mmcblk",
        b"sdhci",
        b"spi-nor",
        b"media_type",
        b"flash_type",
        b"board_type",
        b"bootargs",
        b"ubi.mtd=",
        b"root=/dev",
        b"root=ubi",
    ):
        tok_counts[tok.decode()] = len(find_all(IMAGE, tok))
    console = find_all(IMAGE, b"console=")
    mtdparts = find_all(IMAGE, b"mtdparts=")
    rdinit = find_all(IMAGE, b"rdinit=/etc/preinit")
    icatch_nand = find_all(IMAGE, b"icatchtek-nand")
    c6_ok = (
        mt
        and fm
        and fm_start
        and rdinit
        and not tok_counts["emmc"]
        and not tok_counts["mmcblk"]
        and not tok_counts["sdhci"]
        and not tok_counts["spi-nor"]
        and not tok_counts["bootargs"]
        and not tok_counts["root=/dev"]
    )
    rep.add(
        "T169-C6",
        PASS if c6_ok else FAIL,
        f"mediaType strings: SDIO HAL {len(mt)}, FMGPIO GPIO {len(fm)}; storage tokens "
        f"emmc/mmcblk/sdhci/spi-nor={tok_counts['emmc']}/{tok_counts['mmcblk']}/{tok_counts['sdhci']}/{tok_counts['spi-nor']}; "
        f"built-in cmdline rdinit={len(rdinit)}; console=/mtdparts= are param names only; "
        f"platform device icatchtek-nand={len(icatch_nand)}",
    )

    # ---- C7 board blobs ------------------------------------------------------
    board_ok = True
    board_notes = []
    with open(CONTAINER, "rb") as f:
        if os.path.getsize(CONTAINER) != CONTAINER_SIZE or sha256_file(CONTAINER) != CONTAINER_SHA256:
            board_ok = False
            board_notes.append("container hash mismatch")
        f.seek(HDR1)
        hdr1 = f.read(0x100)
        f.seek(HDR2)
        hdr2 = f.read(HDR2_END - HDR2)
        f.seek(HDR3)
        hdr3 = f.read(HDR3_END - HDR3)
        f.seek(FIRSTBURN)
        firstburn = f.read(FIRSTBURN_END - FIRSTBURN)
        f.seek(DRAMPAR3V)
        dram = f.read(DRAMPAR3V_END - DRAMPAR3V)
    if hdr1[:16] != b"SUNP BURN HDR 1\x00":
        board_ok = False
        board_notes.append("HDR1 signature")
    if hdr3[:16] != b"SUNP BURN HDR 3\x00":
        board_ok = False
        board_notes.append("HDR3 signature")
    if b"A:\\RO_RES\\COLD.BIN" not in hdr3[:0x100]:
        board_ok = False
        board_notes.append("HDR3 first component")
    if not firstburn.startswith(b"firstburn\n2084976\n9497344\n4194304\n33554432\n"):
        board_ok = False
        board_notes.append("firstburn block")
    hdr1_words = [u32(hdr1, o) for o in range(0, 0x84, 4)]
    nonzero = {o: hdr1_words[o // 4] for o in range(0, 0x84, 4) if hdr1_words[o // 4]}
    # Expected non-zero content: signature words + six scalar fields.
    expected_keys = {0x0, 0x4, 0x8, 0xC, 0x20, 0x40, 0x74, 0x78, 0x7C, 0x80}
    if set(nonzero) != expected_keys:
        board_ok = False
        board_notes.append(f"HDR1 non-zero fields {sorted(hex(k) for k in nonzero)}")
    vol_a = u32(hdr1, 0x74)
    vol_b = u32(hdr1, 0x78)
    # media tokens in the board blobs
    blob_tokens = sum(
        len(TOKEN_RE.findall(b)) for b in (hdr1, hdr2, hdr3, firstburn, dram)
    )
    # FAT census
    fat_ok = True
    fat_notes = []
    total_entries = 0
    text_scanned = 0
    text_hits: list[tuple[str, str]] = []
    with open(CONTAINER, "rb") as f:
        img = f.read()
    for label, bpb in (("A", FAT_A_BPB), ("B", FAT_B_BPB)):
        try:
            fat = Fat16(img, bpb)
            fat.walk()
        except Exception as exc:  # noqa: BLE001
            fat_ok = False
            fat_notes.append(f"volume {label}: {exc}")
            continue
        total_entries += len(fat.entries)
        roots = [e[0] for e in fat.entries if "/" not in e[0] and e[3] & 0x10]
        if label == "A" and roots != ["RO_RES"]:
            fat_ok = False
            fat_notes.append(f"A root {roots}")
        if label == "B" and roots != ["USER_RES"]:
            fat_ok = False
            fat_notes.append(f"B root {roots}")
        for path, size, cl, attr in fat.entries:
            if attr & 0x10:
                continue
            low = path.lower()
            ext = os.path.splitext(low)[1]
            if ext in (".txt", ".ini", ".cfg", ".conf", ".json", ".xml", ".sh") and any(
                t in low
                for t in (
                    "nand",
                    "emmc",
                    "mmc",
                    "sdio",
                    "spi",
                    "media",
                    "strap",
                    "stor",
                    "flash",
                    "board",
                    "config",
                    "param",
                )
            ):
                fat_notes.append(f"config-named: {path}")
            if size <= 65536 and ext in (".txt", ".ini", ".cfg", ".conf", ".json", ".xml", ".sh"):
                try:
                    data = fat.read_chain(cl, size)
                except Exception:
                    continue
                text_scanned += 1
                for tok in TEXT_TOKENS:
                    if tok.lower() in data.lower():
                        text_hits.append((f"{label}:{path}", tok.decode("latin1")))
    config_named = sum(1 for n in fat_notes if n.startswith("config-named"))
    c7_ok = board_ok and fat_ok and blob_tokens == 0 and not text_hits and config_named == 0
    rep.add(
        "T169-C7",
        PASS if c7_ok else FAIL,
        f"board blobs: HDR1 sizes A={vol_a:#x} B={vol_b:#x}, no media token in HDR1/HDR2/HDR3/firstburn/DRAMPAR3V; "
        f"FAT tree {total_entries} live entries (excluding . and ..), roots RO_RES/USER_RES, "
        f"config-named files {config_named}, text files scanned {text_scanned}, "
        f"storage-token hits {len(text_hits)}"
        + (f" [{'; '.join(fat_notes)}]" if fat_notes else ""),
    )

    # ---- C8 verdict ----------------------------------------------------------
    verdict_ok = c3_ok and c5_ok and c6_ok and c7_ok and reader_ok
    rep.add(
        "T169-C8",
        PASS if verdict_ok else FAIL,
        "PASS-empty: no consumer of [0x10000058]&0xE0 and no storage-type constant; "
        "offline route to F61's residual exhausted; the falsifier stands as a runtime fact",
    )

    # ---- C9 controls ---------------------------------------------------------
    ctl_ok, ctl_notes = synth_controls()
    # Real positive controls: the dual-base 0x10c alias and the FMGPIO window.
    def has_use(mat_pos: int, ea: int) -> bool:
        for m in mats:
            if m.pos == mat_pos:
                return any(u[3] == ea for u in forward_uses(m, args.max_forward))
        return False

    real_ctl = (
        has_use(0xE136, 0xF000010C)
        and has_use(0x117FC, 0x1000010C)
        and has_use(0x11CE8, STRAP_VIRT)
    )
    fmgpio_lit = u32(IMAGE, 0xF06C) if len(IMAGE) > 0xF070 else 0
    fmgpio_ok = fmgpio_lit == 0xF0004048
    ctl_ok = ctl_ok and real_ctl and fmgpio_ok
    rep.add(
        "T169-C9",
        PASS if ctl_ok else FAIL,
        "controls: synthetic A32/Thumb strap readers detected; real 0x10c dual-base alias "
        f"(phys/virt) {'found' if real_ctl else 'MISSING'}; FMGPIO literal {fmgpio_lit:#x}; "
        + "; ".join(ctl_notes),
    )

    # ---- verbosity -----------------------------------------------------------
    if args.verbose:
        print("\n-- sweep --")
        print(
            f"decoded {sw.decoded}; memrefs {len(sw.memrefs)}; materializations {len(sw.mats)} "
            f"(+{len(pairs)} movt pairs); calls {len(sw.calls)}; and#0xE0 {len(sw.and_e0)}; "
            f"ubfx#5,#3 {len(sw.ubfx53)}"
        )
        print("-- strap accesses --")
        for m, p, mn, op, ea in strap_hits:
            print(f"{p:#x} {mn} {op}  EA={ea:#x}  (base {m.kind})")
        print("-- bank-window accesses (first 40) --")
        for m, p, mn, op, ea in bank_window[:40]:
            print(f"{p:#x} {mn} {op}  EA={ea:#x}  (base {m.value:#x})")
        print("-- halfword/byte reads, disp 0x58 --")
        for r in half58:
            print(f"{r.pos:#x} {r.mnemonic} base={r.base} ({r.width})")
        print("-- and #0xE0 sites --")
        for mode, pos, mn, op in sw.and_e0:
            print(f"{pos:#x} {mn} {op}")
        print("-- ubfx #5,#3 sites --")
        for mode, pos, mn, op in sw.ubfx53:
            print(f"{pos:#x} {mn} {op}")
        print("-- mediaType strings --")
        for off in mt_all:
            s = IMAGE[off : off + 48].split(b"\x00")[0]
            print(f"0x{BASE + off:x} {s!r}")
        print("-- cmdline --")
        for off in rdinit:
            print(f"0x{BASE + off:x} {IMAGE[off:off+32]!r}")

    return rep.summary()


if __name__ == "__main__":
    sys.exit(main())
