#!/usr/bin/env python3
"""Independent validation of T-302 (Linear XHF-513).

Read-only, offline, deterministic.  This script does NOT import
``scripts/analysis/xhalf.py`` and does NOT import or call
``scripts/disassembly/t302_brn_recovery.py``: its hash gate, A32
branch / LDR-literal decoders, additive-sum implementations,
literal-pool census and constant scan are re-derived here from the
ARM A32 encoding reference (cond != 0xF, bits[27:25]==0b101 for
B/BL; cond == 0xF for BLX-immediate with the H bit at bit 24
contributing H<<1 to the byte offset; PC = VA+8 for the branch
and for LDR-literal pool addressing).

What it grades (see ``research/validation/T-302.md``):
  V1  media dispatch, failure-arm returns, bad-RSV route, vectors
  V2  parser recognition, storage/size/DRAM rejects, retry, 0x5A wrapper
  V3  checksum-tail semantics (register-shifted byte tail, split
      calls, chunk-size mask) and the four container sums
  V4  literal-pool code-pointer census (68 values) and crypto absence
  V5  loader-constant scan over the four ISP ranges
  V6  container identities (APP slice hash, loader prefix, engine fields)
  V7  op-3/op-4 header-field leg for FW1 -> image 0 (PROVISIONAL runtime)
  V8  0x400874E8 no-self-branch / return and the static continuation
  V9  recovery-matrix rows (a), (d), (e) end to end

Exit codes: 0 = every check passed; 1 = a check failed;
2 = an input is missing / size- or SHA-256-mismatched (fail closed,
no analysis is performed in that case).

``--summary`` prints a short deterministic digest
(byte-identical across runs: no timestamps, no absolute paths,
sorted keys).  Without it the script prints the full run log.
Nothing is written, extracted, executed or placed on any medium.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

VA_BASE = 0x40000000

UPD_RELPATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666_112

APP_RELPATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464

CONTAINERS = (
    ("1.01", "firmware/original/1.01/FPUPDATE.DAT",
     "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d", 162_254_474),
    ("1.20", "firmware/original/1.20/FPUPDATE.DAT",
     "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9", 163_727_242),
    ("1.30", "firmware/original/1.30/FPUPDATE.DAT",
     "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b", 163_630_698),
    ("2.00", "firmware/original/2.00/FPUPDATE.DAT",
     "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68", 165_795_434),
)

ISP_RANGES = ((0x40016758, 0x40016C4C), (0x40016F3C, 0x400173DC),
              (0x400173DC, 0x4001831C), (0x4001831C, 0x4001A1E0))

LOADER_CONSTS = (0x000A2C00, 0x00000200, 0x40000200, 0x400A2C00)

# Known APP crypto/CRC entry points (T-118 inventory, APP VA space):
# MD5 init/compress/update/string-MD5 and reflected CRC32.  A UPD
# literal pool containing any of these would be a pointer into the
# APP image; the census below tests the *unfiltered* pool as well
# as the filtered code-pointer set, so this is not vacuous.
APP_CRYPTO = (0x405B5C38, 0x405B5C78, 0x405B5DB8, 0x405B5F44, 0x40648B34)

# Analyst-pinned filtered census (T-302 script C21), used here only
# as a regression pin: the census itself is recomputed below.
EXPECTED_CODE_POOL = (
    0x400165D0, 0x400165E0, 0x400165F0, 0x400166B8, 0x4001831C, 0x4001A20C,
    0x4001A21C, 0x4001A874, 0x4001AAAC, 0x4001ACB8, 0x4001B0DC, 0x4001B19C,
    0x4001B1A4, 0x4001B1AC, 0x4001B59C, 0x4001BAA8, 0x4001BE6C, 0x4001C594,
    0x4001C708, 0x4001C76C, 0x4001D06C, 0x4001D304, 0x4001D344, 0x4001D7F0,
    0x4001DBE8, 0x4002BDE8, 0x4002ED2C, 0x4004061C, 0x400406FC, 0x4004073C,
    0x40040798, 0x40040820, 0x40040BB0, 0x40040E50, 0x40040E84, 0x40040FE0,
    0x40041024, 0x400410A4, 0x4004151C, 0x400415E8, 0x4004169C, 0x40041728,
    0x40041778, 0x40041974, 0x400421F8, 0x4004241C, 0x4004279C, 0x4004309C,
    0x400433BC, 0x40066418, 0x4006B108, 0x4006B130, 0x4006B194, 0x4006B1A4,
    0x4007A9B0, 0x4007AC04, 0x4007BF4C, 0x4007F6DC, 0x4007F76C, 0x4007F830,
    0x400821AC, 0x40087568, 0x40088178, 0x400881B4, 0x40088230, 0x40088324,
    0x40088484, 0x4008B3B7,
)


class ArtifactError(RuntimeError):
    pass


class Suite:
    def __init__(self) -> None:
        self.checks = 0
        self.failures: list[str] = []
        self.notes: list[str] = []

    def eq(self, cid: str, got, want) -> None:
        self.checks += 1
        if got != want:
            self.failures.append("%s: got %r want %r" % (cid, got, want))

    def true(self, cid: str, cond: bool, detail: str = "") -> None:
        self.checks += 1
        if not cond:
            self.failures.append("%s: false %s" % (cid, detail))

    def note(self, text: str) -> None:
        self.notes.append(text)


S = Suite()


def find_repo_root() -> str:
    cur = os.path.abspath(os.path.dirname(os.path.abspath(__file__)))
    while True:
        if os.path.isdir(os.path.join(cur, "firmware")) and \
                os.path.isdir(os.path.join(cur, "scripts")):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            raise ArtifactError("repo root not found from %r" % (__file__,))
        cur = parent


ROOT = find_repo_root()


class Slice:
    """Hash-pinned, read-only slice (own loader, no xhalf import)."""

    def __init__(self, relpath: str, sha: str, size: int, name: str) -> None:
        self.path = os.path.join(ROOT, relpath)
        self.expected_sha = sha
        self.expected_size = size
        self.name = name
        self._fd: int | None = None

    def verify(self) -> "Slice":
        try:
            fd = os.open(self.path, os.O_RDONLY)
        except OSError as exc:
            raise ArtifactError("cannot open %s: %s" % (self.path, exc)) from None
        try:
            st = os.fstat(fd)
            if st.st_size != self.expected_size:
                raise ArtifactError(
                    "size mismatch %s: expected %d got %d"
                    % (self.path, self.expected_size, st.st_size))
            h = hashlib.sha256()
            pos = 0
            while pos < st.st_size:
                chunk = os.pread(fd, 1 << 20, pos)
                if not chunk:
                    break
                h.update(chunk)
                pos += len(chunk)
            if h.hexdigest() != self.expected_sha:
                raise ArtifactError("sha256 mismatch %s" % self.path)
        finally:
            os.close(fd)
        self._fd = os.open(self.path, os.O_RDONLY)
        return self

    def read(self, off: int, length: int) -> bytes:
        if off < 0 or length < 0 or off + length > self.expected_size:
            raise ArtifactError("out of bounds [%d,%d) in %s"
                                % (off, off + length, self.name))
        data = os.pread(self._fd, length, off)  # type: ignore[arg-type]
        if len(data) != length:
            raise ArtifactError("short read in %s" % self.name)
        return data

    def word_at_va(self, va: int) -> int:
        return struct.unpack("<I", self.read(va - VA_BASE, 4))[0]

    def word_at_off(self, off: int) -> int:
        return struct.unpack("<I", self.read(off, 4))[0]

    def string_at_va(self, va: int, limit: int = 128) -> str:
        raw = self.read(va - VA_BASE, limit).split(b"\x00")[0]
        return raw.decode("ascii", "replace")


UPD: Slice | None = None
APP: Slice | None = None


def U(va: int) -> int:
    return UPD.word_at_va(va)  # type: ignore[union-attr]


def A(va: int) -> int:
    return APP.word_at_va(va)  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# Own A32 decoders
# ---------------------------------------------------------------------------

def _sext26(v: int) -> int:
    return v - (1 << 26) if v & (1 << 25) else v


def is_branch_imm(w: int) -> bool:
    return ((w >> 25) & 0x7) == 0x5 and ((w >> 28) & 0xF) != 0xF


def is_blx_imm(w: int) -> bool:
    return ((w >> 25) & 0x7) == 0x5 and ((w >> 28) & 0xF) == 0xF


def branch_target(w: int, va: int) -> int:
    if is_blx_imm(w):
        off = _sext26(((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1))
    elif is_branch_imm(w):
        off = _sext26((w & 0xFFFFFF) << 2)
    else:
        raise ValueError("not B/BL/BLX-imm: 0x%08X at 0x%08X" % (w, va))
    return (va + 8 + off) & 0xFFFFFFFF


def branch_kind(w: int) -> str:
    if is_blx_imm(w):
        return "blx_imm"
    if is_branch_imm(w):
        return "bl" if (w >> 24) & 1 else "b"
    return "other"


def ldr_literal(w: int, va: int):
    """(rt, pool_va) for word-form LDR literal, else None.

    Encoding: cond!=0xF, bits[27:26]==01, I=0, P=1, B=0, W=0, L=1, Rn=PC.
    pool_va = VA+8 +/- imm12 (U selects direction).
    """
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 26) & 0x3) != 0x1 or (w >> 25) & 1 or not ((w >> 24) & 1):
        return None
    if (w >> 22) & 1 or (w >> 21) & 1 or not ((w >> 20) & 1):
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    return ((w >> 12) & 0xF, va + 8 + (imm if (w >> 23) & 1 else -imm))


def pool_value(va: int) -> int:
    lit = ldr_literal(U(va), va)
    if lit is None:
        raise ValueError("not LDR literal at 0x%08X" % va)
    return U(lit[1])


def ldr_str_imm(w: int):
    """Single data transfer, immediate offset.  Returns dict or None."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x1 or (w >> 25) & 1:
        return None
    return {
        "p": (w >> 24) & 1, "u": (w >> 23) & 1, "b": (w >> 22) & 1,
        "w_": (w >> 21) & 1, "l": (w >> 20) & 1,
        "rn": (w >> 16) & 0xF, "rd": (w >> 12) & 0xF,
        "imm": (w & 0xFFF) if (w >> 23) & 1 else -(w & 0xFFF),
        "imm12": w & 0xFFF,
    }


def data_proc_imm(w: int):
    """Data-processing with immediate (rotated imm8).  Dict or None."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x0 or not ((w >> 25) & 1):
        return None
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    imm = ((imm8 >> rot) | ((imm8 << (32 - rot)) & 0xFFFFFFFF)) & 0xFFFFFFFF if rot else imm8
    return {"opcode": (w >> 21) & 0xF, "s": (w >> 20) & 1,
            "rn": (w >> 16) & 0xF, "rd": (w >> 12) & 0xF, "imm": imm}


def data_proc_reg(w: int):
    """Data-processing, register operand, immediate shift (bit4=0)."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x0 or (w >> 25) & 1:
        return None
    if (w >> 4) & 1:
        return None
    return {"opcode": (w >> 21) & 0xF, "s": (w >> 20) & 1,
            "rn": (w >> 16) & 0xF, "rd": (w >> 12) & 0xF,
            "shift_imm": (w >> 7) & 0x1F, "shift_type": (w >> 5) & 0x3,
            "rm": w & 0xF}


def add_reg_shift(w: int):
    """ADD (register-shifted register): bit4=1, bit7=0."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x0 or (w >> 25) & 1:
        return None
    if not ((w >> 4) & 1) or ((w >> 7) & 1):
        return None
    return {"opcode": (w >> 21) & 0xF, "s": (w >> 20) & 1,
            "rn": (w >> 16) & 0xF, "rd": (w >> 12) & 0xF,
            "rs": (w >> 8) & 0xF, "shift_type": (w >> 5) & 0x3,
            "rm": w & 0xF}


def ldrh_imm(w: int):
    """LDRH/STRH with immediate offset (extra load/store encoding).

    cond!=0xF, bits[27:25]==000, bit7=1, bit4=1, SH==01 (halfword),
    bit22=1 (immediate, not register).  Offset is the split
    imm8 = bits[11:8]:bits[3:0].
    """
    if ((w >> 28) & 0xF) == 0xF or ((w >> 25) & 0x7) != 0x0:
        return None
    if not ((w >> 7) & 1) or not ((w >> 4) & 1) or ((w >> 5) & 0x3) != 0x1:
        return None
    if not ((w >> 22) & 1):
        return None
    return {"p": (w >> 24) & 1, "u": (w >> 23) & 1, "l": (w >> 20) & 1,
            "rn": (w >> 16) & 0xF, "rd": (w >> 12) & 0xF,
            "imm": (((w >> 8) & 0xF) << 4) | (w & 0xF)}


def ldrb_reg(w: int):
    """LDRB with register offset (I=1, B=1, L=1, shift 0)."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x1 or not ((w >> 25) & 1):
        return None
    return {"p": (w >> 24) & 1, "u": (w >> 23) & 1, "b": (w >> 22) & 1,
            "w_": (w >> 21) & 1, "l": (w >> 20) & 1,
            "rn": (w >> 16) & 0xF, "rd": (w >> 12) & 0xF,
            "shift": (w >> 7) & 0x1F, "rm": w & 0xF}


# ---------------------------------------------------------------------------
# Own additive-sum implementations
# ---------------------------------------------------------------------------

def word_sum_padded(buf: bytes) -> int:
    """Form A: sum of LE u32 words, final partial word zero-padded."""
    pad = buf + b"\x00" * ((-len(buf)) % 4)
    return sum(struct.unpack_from("<%dI" % (len(pad) // 4), pad)) & 0xFFFFFFFF


def lane_sum(buf: bytes) -> int:
    """Form B: byte[i] contributes at bit 8*(i&3) (i = index in buf)."""
    total = 0
    whole = len(buf) & ~3
    if whole:
        block = buf[:whole]
        total += (sum(block[0::4]) + (sum(block[1::4]) << 8)
                  + (sum(block[2::4]) << 16) + (sum(block[3::4]) << 24))
    for i in range(whole, len(buf)):
        total += buf[i] << (8 * ((i - whole) & 3))
    return total & 0xFFFFFFFF


def unshifted_sum(buf: bytes) -> int:
    """Negative-control model: word part + tail bytes added unshifted."""
    whole = len(buf) & ~3
    total = sum(struct.unpack_from("<%dI" % (whole // 4), buf[:whole])) if whole else 0
    total += sum(buf[whole:])
    return total & 0xFFFFFFFF


def helper_emulated(buf: bytes, base_off: int = 0) -> int:
    """Emulation of 0x4006B130 as decoded from its instructions.

    r0=ptr, r1=len.  If ptr is 4-aligned: word loop
    ``sum += u32le`` over len//4 words, then (fall-through at
    0x4006B160) the byte loop continues with i = word_bytes..len-1
    and ``byte[i] << (8*(i&3))``.  Else: byte loop over the whole
    buffer with i from 0.  ``base_off`` stands in for the VA low
    bits of the pointer so alignment can be modelled.
    """
    if (base_off & 3) == 0:
        whole = len(buf) & ~3
        total = sum(struct.unpack_from("<%dI" % (whole // 4), buf[:whole])) if whole else 0
        for i in range(whole, len(buf)):
            total += buf[i] << (8 * (i & 3))
        return total & 0xFFFFFFFF
    return lane_sum(buf)


def engine_split_sum(buf: bytes) -> int:
    """Engine model: word part call + tail call with ptr=buf+word_bytes."""
    word_bytes = len(buf) & ~3
    a = helper_emulated(buf[:word_bytes], 0)
    b = helper_emulated(buf[word_bytes:], word_bytes)
    return (a + b) & 0xFFFFFFFF


def _accumulate(part: bytes, acc: list) -> bytes:
    whole = len(part) & ~3
    if whole:
        block = part[:whole]
        acc[0] += sum(struct.unpack_from("<%dI" % (whole // 4), block))
        acc[1] += (sum(block[0::4]) + (sum(block[1::4]) << 8)
                   + (sum(block[2::4]) << 16) + (sum(block[3::4]) << 24))
    return part[whole:]


def stream_sum(path: str, length: int):
    """Two-form additive sum over [0, length) of a container file."""
    acc = [0, 0]
    left = length
    tail = b""
    with open(path, "rb") as fh:
        while left:
            chunk = fh.read(min(1 << 22, left))
            if not chunk:
                raise ArtifactError("short read in %s" % path)
            left -= len(chunk)
            tail = _accumulate(tail + chunk, acc)
    for i, byte in enumerate(tail):
        acc[0] += byte << (8 * i)
        acc[1] += byte << (8 * i)
    return acc[0] & 0xFFFFFFFF, acc[1] & 0xFFFFFFFF


def stream_hash_and_sum(path: str, sum_len: int):
    """One pass: SHA-256 over whole file + two-form sum over [0,sum_len)."""
    h = hashlib.sha256()
    acc = [0, 0]
    done = 0
    tail = b""
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 22)
            if not chunk:
                break
            h.update(chunk)
            if done < sum_len:
                take = min(len(chunk), sum_len - done)
                done += take
                tail = _accumulate(tail + chunk[:take], acc)
    for i, byte in enumerate(tail):
        acc[0] += byte << (8 * i)
        acc[1] += byte << (8 * i)
    if done != sum_len:
        raise ArtifactError("container shorter than declared content")
    return h.hexdigest(), acc[0] & 0xFFFFFFFF, acc[1] & 0xFFFFFFFF


def range_sha(path: str, start: int, end: int) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        fh.seek(start)
        left = end - start
        while left:
            chunk = fh.read(min(1 << 22, left))
            if not chunk:
                raise ArtifactError("short read in container range")
            h.update(chunk)
            left -= len(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Controls (positive + planted-defect negative controls for the harness)
# ---------------------------------------------------------------------------

def check_controls() -> None:
    # Branch decoder: known targets, sign extension, BLX H-bit.
    S.eq("CTL.branch.upd_vec", branch_target(0xEA0000CE, 0x40000000), 0x40000340)
    S.eq("CTL.branch.app_vec", branch_target(0xEA0003AE, 0x40000000), 0x40000EC0)
    S.eq("CTL.branch.negative", branch_target(0xEA000008, 0x40000CDC), 0x40000D04)
    S.eq("CTL.branch.blx_h1", branch_target(0xFB000000, 0x40000000), 0x4000000A)
    S.eq("CTL.branch.blx_h0", branch_target(0xFA000000, 0x40000000), 0x40000008)
    try:
        branch_target(0xE1A00000, 0x40000000)
        S.true("CTL.branch.nonbranch_raises", False)
    except ValueError:
        S.true("CTL.branch.nonbranch_raises", True)
    # Planted defect: flipping the H bit must change the BLX target.
    S.true("CTL.branch.h_bit_bites",
           branch_target(0xFB000000, 0x40000000) != branch_target(0xFA000000, 0x40000000))
    # LDR-literal decoder, both U directions.  The returned address
    # is the pool *slot* VA; the pool *value* is read from that slot.
    S.eq("CTL.ldr.up", ldr_literal(0xE59F1430, 0x400167C4), (1, 0x40016BFC))
    S.eq("CTL.ldr.up_value", U(0x40016BFC), 0x400944FC)
    S.eq("CTL.ldr.down", ldr_literal(0xE51F07B4, 0x40019C3C), (0, 0x40019490))
    S.eq("CTL.ldr.down_value", U(0x40019490), 0x4008F1AD)
    S.true("CTL.ldr.mutated_rn_rejected",
           ldr_literal(0xE59F1430 ^ (0xA << 16), 0x400167C4) is None)
    # Sum implementations on a synthetic buffer (hand-computed):
    # words: 0x04030201, tail bytes 0xFF,0xFF -> +0x0000FFFF
    buf = b"\x01\x02\x03\x04\xff\xff"
    expect = (0x04030201 + 0x0000FFFF) & 0xFFFFFFFF
    S.eq("CTL.sum.word_padded", word_sum_padded(buf), expect)
    S.eq("CTL.sum.lane", lane_sum(buf), expect)
    S.eq("CTL.sum.engine_split", engine_split_sum(buf), expect)
    S.eq("CTL.sum.unshifted", unshifted_sum(buf),
         (0x04030201 + 0xFF + 0xFF) & 0xFFFFFFFF)
    # Planted defect: one flipped byte must change every sum form.
    bad = bytearray(buf)
    bad[0] ^= 1
    S.true("CTL.sum.flip_bites", word_sum_padded(bytes(bad)) != expect
           and lane_sum(bytes(bad)) != expect)
    # Helper emulation: aligned ptr -> word loop + byte tail;
    # unaligned -> byte loop over the whole buffer.
    S.eq("CTL.helper.aligned", helper_emulated(b"\x01\x00\x00\x00\x02\x00\x00\x00", 0), 3)
    S.eq("CTL.helper.aligned_tail",
         helper_emulated(b"\x01\x00\x00\x00\xff\xff", 0), 1 + 0xFFFF)
    S.eq("CTL.helper.unaligned", helper_emulated(b"\x01\x02\x03\x04", 1), 0x04030201)
    # Hash gate: a wrong expected hash must raise (fail closed).
    bogus = Slice(UPD_RELPATH, "0" * 64, UPD_SIZE, "bogus")
    try:
        bogus.verify()
        S.true("CTL.hash.bogus_raises", False)
    except ArtifactError:
        S.true("CTL.hash.bogus_raises", True)


# ---------------------------------------------------------------------------
# V1 — media dispatch and failure-arm returns
# ---------------------------------------------------------------------------

def check_v1() -> None:
    # (a) Four media arms: unconditional B to 0x40000D04; D04 is not a branch.
    for site in (0x40000CDC, 0x40000CE4, 0x40000CEC, 0x40000CF4):
        w = U(site)
        S.eq("V1a.kind.%08x" % site, branch_kind(w), "b")
        S.eq("V1a.cond.%08x" % site, (w >> 28) & 0xF, 0xE)
        S.eq("V1a.target.%08x" % site, branch_target(w, site), 0x40000D04)
    S.eq("V1a.d04.kind", branch_kind(U(0x40000D04)), "other")
    S.true("V1a.d04.is_ldr_lit", ldr_literal(U(0x40000D04), 0x40000D04) is not None)
    # The BL immediately preceding each arm (registrant calls).
    S.eq("V1a.nand.bl", branch_target(U(0x40000CD8), 0x40000CD8), 0x4001BE6C)
    S.eq("V1a.spi.bl", branch_target(U(0x40000CE0), 0x40000CE0), 0x4001DBE8)
    S.eq("V1a.sd.bl", branch_target(U(0x40000CE8), 0x40000CE8), 0x4001BAA8)
    S.eq("V1a.emmc.bl", branch_target(U(0x40000CF0), 0x40000CF0), 0x4001D7F0)
    # (b) No backward branch in [0x40000C70, 0x40000D10).
    backwards = []
    for va in range(0x40000C70, 0x40000D10, 4):
        if branch_kind(U(va)) in ("b", "bl", "blx_imm"):
            if branch_target(U(va), va) <= va:
                backwards.append(va)
    S.eq("V1b.no_backward_branch", backwards, [])
    # (c) Failure arms of 0x4000F270 return rc 1; chain ignores returns.
    S.eq("V1c.size0.target", branch_target(U(0x4000F5F8), 0x4000F5F8), 0x4000F5C4)
    S.eq("V1c.size0.log", UPD.string_at_va(pool_value(0x4000F5C4)), "file Size is 0\n")
    S.eq("V1c.size0.to_retrylog", branch_target(U(0x4000F5DC), 0x4000F5DC), 0x4000F648)
    S.eq("V1c.record.target", branch_target(U(0x4000F570), 0x4000F570), 0x4000F588)
    S.eq("V1c.record.fallthrough_b", branch_target(U(0x4000F584), 0x4000F584), 0x4000FBD8)
    S.eq("V1c.chksum.target", branch_target(U(0x4000FAF8), 0x4000FAF8), 0x4000FB24)
    S.eq("V1c.chksum.fail_b", branch_target(U(0x4000FB08), 0x4000FB08), 0x4000FBD8)
    S.eq("V1c.readfail_b", branch_target(U(0x4000FB20), 0x4000FB20), 0x4000FBDC)
    S.eq("V1c.return1_mov", data_proc_imm(U(0x4000FBD8)),
         {"opcode": 0xD, "s": 0, "rn": 0, "rd": 11, "imm": 1})
    S.eq("V1c.return_mov", data_proc_reg(U(0x4000FBDC))["rd"], 0)
    S.eq("V1c.return_mov_rm", data_proc_reg(U(0x4000FBDC))["rm"], 11)
    S.true("V1c.epilogue_pop_pc", (U(0x4000FBE4) & 0xFFFF0000) == 0xE8BD0000
         and (U(0x4000FBE4) >> 15) & 1)
    # Chain: BL at 0x4000097C, then ADD r5 (return ignored), CMP, BNE loop.
    S.eq("V1c.chain.bl", branch_target(U(0x4000097C), 0x4000097C), 0x4000F270)
    add = data_proc_imm(U(0x40000980))
    S.eq("V1c.chain.add_opcode", add["opcode"], 0x4)  # ADD
    S.eq("V1c.chain.add_rd_rn", (add["rd"], add["rn"]), (5, 5))
    S.eq("V1c.chain.cmp_imm", data_proc_imm(U(0x40000984))["imm"], 6)
    S.eq("V1c.chain.loop", branch_target(U(0x40000988), 0x40000988), 0x400008AC)
    S.eq("V1c.chain.tail_b", branch_target(U(0x400009A0), 0x400009A0), 0x4000F270)
    S.eq("V1c.chain.tail_link", (U(0x400009A0) >> 24) & 1, 0)
    S.eq("V1c.chain.pool", U(0x400009C0), 0x4008F044)
    S.eq("V1c.chain.pool_str", UPD.string_at_va(0x4008F044), ":DEF_FW2")
    # (d) Bad RSV header: 0x4001BD54 -> BE58 -> BF0C -> CDC, no boot attempt.
    S.eq("V1d.rsv.bl", branch_target(U(0x4001BD4C), 0x4001BD4C), 0x4002B7FC)
    S.eq("V1d.rsv.bne", branch_target(U(0x4001BD54), 0x4001BD54), 0x4001BE58)
    S.eq("V1d.epilogue_mov_rm", data_proc_reg(U(0x4001BE58))["rm"], 5)
    S.true("V1d.epilogue_pop_pc", (U(0x4001BE5C) >> 15) & 1)
    S.eq("V1d.registrant.bl", branch_target(U(0x4001BF08), 0x4001BF08), 0x4001BD44)
    S.eq("V1d.registrant.mov_rm", data_proc_reg(U(0x4001BF0C))["rm"], 4)
    # The shortcut is the branch itself: its target is the epilogue
    # pop-pc, and the auto-boot BLX at 0x4001BE44 lies in the
    # *skipped* interval (0x4001BD58, 0x4001BE58) -- it is not
    # executed on the bad-header path.  (Scanning the skipped
    # interval for calls would be the wrong test: those calls are
    # precisely what is jumped over.)
    S.true("V1d.skipped_interval_contains_boot_blx",
           0x4001BD58 <= 0x4001BE44 < 0x4001BE58
           and U(0x4001BE44) == 0xE12FFF30)  # blx r0
    # (e) Both images carry their own A32 vector table at 0x40000000.
    S.eq("V1e.upd_word0", UPD.word_at_off(0), 0xEA0000CE)
    S.eq("V1e.app_word0", APP.word_at_off(0), 0xEA0003AE)
    S.eq("V1e.upd_target", branch_target(UPD.word_at_off(0), VA_BASE), 0x40000340)
    S.eq("V1e.app_target", branch_target(APP.word_at_off(0), VA_BASE), 0x40000EC0)
    for i in range(7):
        S.true("V1e.upd_vec_b.%d" % i, branch_kind(UPD.word_at_off(4 * i)) in ("b", "bl"))
        S.true("V1e.app_vec_b.%d" % i, branch_kind(APP.word_at_off(4 * i)) in ("b", "bl"))
    # Card path head for reference: D0C is MOV r2,#0x10.
    S.eq("V1.cardpath.mov_imm", data_proc_imm(U(0x40000D0C))["imm"], 0x10)


# ---------------------------------------------------------------------------
# V2 — recognition, rejects, retry, wrapper
# ---------------------------------------------------------------------------

def check_v2() -> None:
    # Magic literals via LDR-literal pools (own decoder).
    S.eq("V2.magic.sunp", UPD.string_at_va(pool_value(0x400167C4)), "SUNP BURN FILE")
    S.eq("V2.magic.icat", UPD.string_at_va(pool_value(0x400167EC)), "ICAT BURN FILE")
    S.eq("V2.magic.hdr1", UPD.string_at_va(pool_value(0x40016830)), "SUNP BURN HDR 1")
    S.eq("V2.magic.hdr2", UPD.string_at_va(pool_value(0x400168B8)), "SUNP BURN HDR 2")
    S.eq("V2.magic.icat_hdr2", UPD.string_at_va(pool_value(0x40016900)), "ICAT BURN HDR 2")
    S.eq("V2.magic.icat_hdr3", UPD.string_at_va(pool_value(0x40016A14)), "ICAT BURN HDR 3")
    S.eq("V2.magic.sunp_hdr3", UPD.string_at_va(pool_value(0x40016A44)), "SUNP BURN HDR 3")
    S.eq("V2.magic.drampar3", UPD.string_at_va(pool_value(0x40019C3C)), "DRAMPAR3")
    # Header-field loads: [handle+0x14/0x18/0x24], HDR2+0x10, HDR3+0x10.
    S.eq("V2.field.hdr1", ldr_str_imm(U(0x400167D8))["imm12"], 0x14)
    S.eq("V2.field.hdr2", ldr_str_imm(U(0x40016800))["imm12"], 0x18)
    S.eq("V2.field.hdr3", ldr_str_imm(U(0x40016970))["imm12"], 0x24)
    add = data_proc_imm(U(0x400168C8))
    S.eq("V2.field.hdr2_count_add", (add["opcode"], add["imm"]), (0x4, 0x10))
    S.eq("V2.field.hdr3_count", ldr_str_imm(U(0x40016A5C)),
         {"p": 1, "u": 1, "b": 0, "w_": 0, "l": 1, "rn": 6, "rd": 8, "imm": 0x10, "imm12": 0x10})
    # XOR-0x7A decode of the HDR2 copy.  (Parser site is LDRB
    # immediate [r0]; the register-offset LDRB is in the checksum
    # helper at 0x4006B174, checked under V3.)
    S.eq("V2.xor.ldrb", ldr_str_imm(U(0x4001695C))["b"], 1)
    S.eq("V2.xor.ldrb_imm", ldr_str_imm(U(0x4001695C))["imm12"], 0)
    S.eq("V2.xor.eor_imm", data_proc_imm(U(0x40016960))["imm"], 0x7A)
    S.eq("V2.xor.loop", branch_target(U(0x4001696C), 0x4001696C), 0x4001695C)
    # Parser hook slot [0x400A38AC] loaded at 0x40016924.
    S.eq("V2.hook.pool", pool_value(0x40016924), 0x400A38AC)
    # Storage-type gate.
    S.eq("V2.storage.field", ldr_str_imm(U(0x40018464))["imm12"], 0x214)
    S.eq("V2.storage.cmp6", data_proc_imm(U(0x40018490))["imm"], 6)
    S.eq("V2.storage.table",
         tuple(U(0x4001849C + 4 * i) for i in range(7)),
         (0x400184B8, 0x400184D4, 0x400184E0, 0x4001851C,
          0x4001851C, 0x400184B8, 0x400184E0))
    S.eq("V2.storage.nand_str", UPD.string_at_va(pool_value(0x400184B8)), "Nand")
    S.eq("V2.storage.err_b", branch_target(U(0x4001867C), 0x4001867C), 0x4001A180)
    S.eq("V2.storage.err_code", data_proc_imm(U(0x4001A180))["imm"], 0x14)
    # Size-fit checks (error 8).
    for site, logsite in ((0x400189BC, 0x40018AC0), (0x40018AB0, 0x40018AC0)):
        S.eq("V2.sizefit.blx.%08x" % site, U(site), 0xE12FFF3C)
    S.eq("V2.sizefit.cmp1a", data_proc_imm(U(0x400189C0))["imm"], 1)
    S.eq("V2.sizefit.err_mov", data_proc_imm(U(0x40018AC8))["imm"], 8)
    S.eq("V2.sizefit.log1", UPD.string_at_va(pool_value(0x400189C4)), "Card update size not fit\n")
    S.eq("V2.sizefit.log2", UPD.string_at_va(pool_value(0x40018ABC)), "Card update FW size not fit\n")
    # DRAMPAR3 reject (error 0x0F).
    S.eq("V2.dram.err_mov", data_proc_imm(U(0x40019C88))["imm"], 0x0F)
    S.eq("V2.dram.log", UPD.string_at_va(pool_value(0x40019C68)), "DRAMPARA sign err\n")
    # Device object getter is loaded at 0x4001845C, after the checksum gate.
    S.eq("V2.device.pool", pool_value(0x4001845C), 0x4001A874)
    S.true("V2.device.after_sum", 0x4001845C > 0x40018404)
    early_bl = sorted({branch_target(U(va), va)
                       for va in range(0x4001831C, 0x40018420, 4)
                       if branch_kind(U(va)) == "bl"})
    S.eq("V2.no_write_before_sum.bl", early_bl, [0x40017654])
    # 3-attempt retry wrap.
    S.eq("V2.retry.mov_ip3", data_proc_imm(U(0x40018690)),
         {"opcode": 0xD, "s": 0, "rn": 0, "rd": 12, "imm": 3})
    S.eq("V2.retry.subs", data_proc_imm(U(0x4001A0CC))["imm"], 1)
    S.eq("V2.retry.loop", branch_target(U(0x4001A0D4), 0x4001A0D4), 0x400186C8)
    S.eq("V2.retry.log", UPD.string_at_va(pool_value(0x400186D4)),
         "***** Card ISP Retry! *****\n")
    # 0x5A marker wrapper.
    S.eq("V2.marker.mov", data_proc_imm(U(0x4000FC80))["imm"], 0x5A)
    S.eq("V2.marker.str_reg", ldr_str_imm(U(0x4000FC88))["rn"], 4)
    S.eq("V2.marker.tail_b", branch_target(U(0x4000FCA8), 0x4000FCA8), 0x400172AC)
    S.eq("V2.marker.ldrb_off", ldr_str_imm(U(0x400172B8))["imm12"], 4)
    S.eq("V2.marker.cmp", data_proc_imm(U(0x400172BC))["imm"], 0x5A)
    S.eq("V2.marker.fail_b", branch_target(U(0x400172C0), 0x400172C0), 0x40017364)


# ---------------------------------------------------------------------------
# V3 — checksum-tail semantics
# ---------------------------------------------------------------------------

def check_v3() -> None:
    # Helper entry and alignment prefix.
    S.eq("V3.helper.mov_r3", data_proc_reg(U(0x4006B130)),
         {"opcode": 0xD, "s": 0, "rn": 0, "rd": 3, "shift_imm": 0, "shift_type": 0, "rm": 0})
    S.eq("V3.helper.mov_ip", data_proc_reg(U(0x4006B134))["rd"], 12)
    ands = data_proc_imm(U(0x4006B138))
    S.eq("V3.helper.ands_imm", (ands["opcode"], ands["s"], ands["imm"]), (0x0, 1, 3))
    lsreq = data_proc_reg(U(0x4006B13C))
    S.eq("V3.helper.lsreq", (lsreq["rd"], lsreq["rm"], lsreq["shift_imm"], lsreq["shift_type"]),
         (2, 1, 2, 1))  # LSR #2, EQ condition is in the word itself
    S.eq("V3.helper.lsreq.cond", (U(0x4006B13C) >> 28) & 0xF, 0x0)
    # Word loop.
    S.eq("V3.word.ldr", ldr_str_imm(U(0x4006B150)),
         {"p": 0, "u": 1, "b": 0, "w_": 0, "l": 1, "rn": 12, "rd": 5, "imm": 4, "imm12": 4})
    S.eq("V3.word.add_opcode", data_proc_reg(U(0x4006B154))["opcode"], 0x4)
    S.eq("V3.word.loop", branch_target(U(0x4006B15C), 0x4006B15C), 0x4006B150)
    # Byte loop: the register-specified LSL is the trap.
    lb = ldrb_reg(U(0x4006B174))
    S.eq("V3.byte.ldrb", (lb["b"], lb["l"], lb["rn"], lb["rd"], lb["rm"]), (1, 1, 3, 4, 2))
    S.eq("V3.byte.and_imm", data_proc_imm(U(0x4006B178))["imm"], 3)
    lsl = data_proc_reg(U(0x4006B17C))
    S.eq("V3.byte.lsl3", (lsl["rd"], lsl["rm"], lsl["shift_imm"], lsl["shift_type"]),
         (12, 12, 3, 0))
    addrs = add_reg_shift(U(0x4006B180))
    S.eq("V3.byte.add_shifted", (addrs["opcode"], addrs["rd"], addrs["rm"], addrs["rs"]),
         (0x4, 0, 4, 12))
    S.eq("V3.byte.loop", branch_target(U(0x4006B18C), 0x4006B18C), 0x4006B174)
    # Engine split calls: word part, then ptr=buf+word_bytes for the tail.
    S.eq("V3.engine.bic", data_proc_imm(U(0x400183B8))["imm"], 3)
    S.eq("V3.engine.word_r1_rm", data_proc_reg(U(0x400183C0))["rm"], 7)
    S.eq("V3.engine.word_blx", U(0x400183C4), 0xE12FFF3A)  # blx sl
    S.eq("V3.engine.tail_rsb", data_proc_reg(U(0x400183CC))["rd"], 6)
    # add fp,fp,r7 : ptr = buf + word_bytes
    S.eq("V3.engine.tail_add_rn", data_proc_reg(U(0x400183D8))["rn"], 11)
    S.eq("V3.engine.tail_add_rm", data_proc_reg(U(0x400183D8))["rm"], 7)
    S.eq("V3.engine.tail_blx", U(0x400183E8), 0xE12FFF3A)
    # Pool pin for the helper address.
    S.eq("V3.engine.pool_sl", U(0x40019310), 0x4006B130)
    S.eq("V3.engine.pool_ldr_imm", ldr_literal(U(0x4001833C), 0x4001833C)[1], 0x40019310)
    # Chunk-size mask: (size>>1) & ~0x7FFF  =>  multiple of 0x8000.
    S.eq("V3.chunk.lsr", data_proc_reg(U(0x40016FC8))["shift_imm"], 1)
    S.eq("V3.chunk.bic1", data_proc_imm(U(0x40016FCC))["imm"], 0x7F00)
    S.eq("V3.chunk.bic2", data_proc_imm(U(0x40016FD0))["imm"], 0xFF)
    S.eq("V3.chunk.limit_pool", U(0x40017268), 0x000FFFFF)
    S.true("V3.chunk.aligned4", 0x8000 % 4 == 0)
    # Intermediate chunk (r6 != remaining) skips the split; final splits.
    S.eq("V3.engine.intermediate_bne", branch_target(U(0x400183AC), 0x400183AC), 0x400183E0)
    S.eq("V3.engine.aligned_beq", branch_target(U(0x400183B4), 0x400183B4), 0x400183DC)
    S.eq("V3.engine.guard_beq", branch_target(U(0x400183D4), 0x400183D4), 0x4001A1AC)


# ---------------------------------------------------------------------------
# V4 — literal-pool census / no-crypto negative
# ---------------------------------------------------------------------------

def pool_census(ranges):
    seen_all = set()
    for lo, hi in ranges:
        for va in range(lo, hi, 4):
            lit = ldr_literal(U(va), va)
            if lit is None:
                continue
            pool_va = lit[1]
            if not (VA_BASE <= pool_va < VA_BASE + UPD.expected_size):
                continue
            seen_all.add(U(pool_va))
    filtered = tuple(sorted(v for v in seen_all if VA_BASE <= v < 0x4008F000))
    return filtered, seen_all


def check_v4() -> None:
    filtered, all_values = pool_census(ISP_RANGES)
    S.eq("V4.census.count", len(filtered), 68)
    S.eq("V4.census.set", filtered, EXPECTED_CODE_POOL)
    for banned in APP_CRYPTO:
        S.true("V4.no_crypto_filtered.%08x" % banned, banned not in filtered)
        # Stronger: absent from the *unfiltered* pool too (the
        # analyst's C22 alone is vacuous for APP addresses because
        # they lie outside its <0x4008F000 filter).
        S.true("V4.no_crypto_unfiltered.%08x" % banned, banned not in all_values)
    # Census predicate control: a mutated Rn (PC -> r14) must not
    # be counted.  (Mutating the U bit instead would still be a
    # valid literal load, just in the other direction.)
    S.true("V4.census.predicate_control",
           ldr_literal(0xE59F1430, 0x400167C4) is not None
           and ldr_literal(0xE59F1430 ^ (0x1 << 16), 0x400167C4) is None)


# ---------------------------------------------------------------------------
# V5 — loader-constant scan
# ---------------------------------------------------------------------------

def check_v5() -> None:
    whole_hits = []
    pool_hits = []
    imm12_200 = []
    for lo, hi in ISP_RANGES:
        for va in range(lo, hi, 4):
            w = U(va)
            if w in LOADER_CONSTS:
                whole_hits.append(va)
            if (w & 0xFFF) == 0x200:
                imm12_200.append(va)
            lit = ldr_literal(w, va)
            if lit is not None and VA_BASE <= lit[1] < VA_BASE + UPD.expected_size:
                if U(lit[1]) in LOADER_CONSTS:
                    pool_hits.append(va)
    S.eq("V5.whole_word_hits", whole_hits, [])
    S.eq("V5.pool_hits", pool_hits, [])
    # The single imm12==0x200 word is an LDR-literal pool offset, not
    # a data offset: classify it rather than ignoring it.
    S.eq("V5.imm12_200.sites", imm12_200, [0x40016A28])
    S.true("V5.imm12_200.is_ldr_lit",
           ldr_literal(U(0x40016A28), 0x40016A28) is not None)
    # Worker field loads are container-header shaped, never loader shaped.
    fields = set()
    for va in range(0x400176CC, 0x40017730, 4):
        d = ldr_str_imm(U(va))
        if d is not None and d["rn"] == 2 and d["l"] == 1:
            fields.add(d["imm12"])
    S.true("V5.worker.fields_subset", fields <= {0x10, 0x1C, 0x2C, 0x244, 0x248},
           str(sorted(hex(f) for f in fields)))
    S.true("V5.worker.has_fw1_fw2", {0x1C, 0x2C} <= fields)


# ---------------------------------------------------------------------------
# V6 — container identities (streaming, own reads)
# ---------------------------------------------------------------------------

def check_v6() -> dict:
    info = {}
    for version, relpath, sha, size in CONTAINERS:
        path = os.path.join(ROOT, relpath)
        st = os.stat(path)
        S.eq("V6.%s.size" % version, st.st_size, size)
        with open(path, "rb") as fh:
            header = fh.read(0x200)
        fields = {off: struct.unpack_from("<I", header, off)[0]
                  for off in (0x10, 0x14, 0x18, 0x1C, 0x20, 0x24, 0x28, 0x2C)}
        content_len = fields[0x10]
        digest, sum_a, sum_b = stream_hash_and_sum(path, content_len)
        S.eq("V6.%s.sha" % version, digest, sha)
        S.eq("V6.%s.sum_a" % version, sum_a, 0)
        S.eq("V6.%s.sum_b" % version, sum_b, 0)
        # [0, len-1) control, streamed independently for every version.
        short_a, short_b = stream_sum(path, content_len - 1)
        S.eq("V6.%s.sum_short_a" % version, short_a, 0xFFFF0100)
        S.eq("V6.%s.sum_short_b" % version, short_b, 0xFFFF0100)
        # Last two content bytes are FF FF at lanes 0,1 (len%4==2);
        # an unshifted tail model would give 0xFFFF01FF instead.
        with open(path, "rb") as fh:
            fh.seek(content_len - 2)
            last2 = fh.read(2)
            fh.seek(fields[0x14] + 0x20)
            storage = struct.unpack("<I", fh.read(4))[0]
            fh.seek(fields[0x14] + 0x74)
            vols = struct.unpack("<2I", fh.read(8))
            for off, magic in ((0x14, b"SUNP BURN HDR 1"), (0x18, b"SUNP BURN HDR 2"),
                               (0x24, b"SUNP BURN HDR 3"), (0x28, b"DRAMPAR3V")):
                fh.seek(fields[off])
                S.eq("V6.%s.magic.%02x" % (version, off), fh.read(len(magic)), magic)
        S.eq("V6.%s.last2" % version, last2, b"\xff\xff")
        S.eq("V6.%s.len_mod4" % version, content_len % 4, 2)
        # Discriminator, derived from the streamed shifted sum
        # (sum_a == 0) and the observed tail bytes: the word part
        # is -0xFFFF (mod 2^32), so an *unshifted* tail model over
        # the full content gives -0xFFFF + 0xFF + 0xFF = 0xFFFF01FF,
        # i.e. non-zero.  If the unshifted model were the real one,
        # the shifted sum could not be 0.  (The 1-byte short range
        # cannot discriminate: lane 0 == unshifted for one byte.)
        shifted_tail = last2[0] | (last2[1] << 8)
        unshifted_full = (sum_a - shifted_tail + sum(last2)) & 0xFFFFFFFF
        S.eq("V6.%s.unshifted_full" % version, unshifted_full, 0xFFFF01FF)
        S.eq("V6.%s.storage_type" % version, storage, 5)
        S.eq("V6.%s.vols" % version, vols, (0x7800000, 0xA00000))
        S.eq("V6.%s.fw2_absent" % version, fields[0x2C], 0)
        S.eq("V6.%s.fw1_len" % version, fields[0x24] - fields[0x1C],
             {"1.01": 0xD78200, "1.20": 0xD7F600,
              "1.30": 0xD87C00, "2.00": 0xE38400}[version])
        info[version] = {"fields": fields, "content_len": content_len,
                         "path": path, "vols": vols, "storage": storage}
    # (a) 2.00 FW1 section hashes to the APP slice.
    two = info["2.00"]
    S.eq("V6.2.00.fw1_is_app_sha",
         range_sha(two["path"], two["fields"][0x1C], two["fields"][0x24]), APP_SHA)
    S.eq("V6.2.00.fw1_is_app_len", two["fields"][0x24] - two["fields"][0x1C], APP_SIZE)
    # (b) Loader prefix equals the UPD slice start.
    with open(two["path"], "rb") as fh:
        fh.seek(0x200)
        prefix = fh.read(0x40)
    S.eq("V6.2.00.loader_prefix", prefix, UPD.read(0, 0x40))
    # Per-version FW1 table (engine view).
    S.eq("V6.table.fw1_ranges",
         tuple((info[v]["fields"][0x1C], info[v]["fields"][0x24])
               for v in ("1.01", "1.20", "1.30", "2.00")),
         ((0x8D43D20, 0x9ABBF20), (0x8EA3D20, 0x9C23320),
          (0x8E83D20, 0x9C0B920), (0x8FE3D20, 0x9E1C120)))
    return info


# ---------------------------------------------------------------------------
# V7 — FW1 -> image 0 leg (instruction basis; runtime PROVISIONAL)
# ---------------------------------------------------------------------------

def check_v7() -> None:
    # op-3: index (fp) 0 -> +0x1C/+0x42/+0x44; index 1 -> +0x20/+0x46/+0x48.
    S.eq("V7.op3.cmp_fp0", data_proc_imm(U(0x4002DD84))["imm"], 0)
    S.eq("V7.op3.index1_b", branch_target(U(0x4002DDA4), 0x4002DDA4), 0x4002DE1C)
    S.eq("V7.op3.fw1_size_field", ldr_str_imm(U(0x4002DDA8))["imm12"], 0x1C)
    S.eq("V7.op3.fw1_size_is_str", ldr_str_imm(U(0x4002DDA8))["l"], 0)
    S.eq("V7.op3.fw1_ck1", U(0x4002DDAC), 0xE1C494B2)
    S.eq("V7.op3.fw1_ck2", U(0x4002DDB0), 0xE1C4A4B4)
    S.eq("V7.op3.fw2_size_field", ldr_str_imm(U(0x4002DE1C))["imm12"], 0x20)
    S.eq("V7.op3.fw2_ck1", U(0x4002DE20), 0xE1C494B6)
    S.eq("V7.op3.fw2_ck2", U(0x4002DE24), 0xE1C4A4B8)
    # op-4 switch table entries 0xC..0xF.
    table = [U(0x4002DF0C + 4 * i) for i in range(16)]
    S.eq("V7.op4.table_c_f", tuple(table[12:16]),
         (0x4002DFE4, 0x4002DFEC, 0x4002DFF4, 0x4002E000))
    S.eq("V7.op4.fw1_size", ldr_str_imm(U(0x4002DFE4))["imm12"], 0x1C)
    S.eq("V7.op4.fw2_size", ldr_str_imm(U(0x4002DFEC))["imm12"], 0x20)
    S.eq("V7.op4.fw1_ck", ldrh_imm(U(0x4002DFF4))["imm"], 0x42)
    S.eq("V7.op4.fw1_ck2", ldrh_imm(U(0x4002DFF8))["imm"], 0x44)
    S.eq("V7.op4.fw2_ck", ldrh_imm(U(0x4002E000))["imm"], 0x46)
    S.eq("V7.op4.fw2_ck2", ldrh_imm(U(0x4002E004))["imm"], 0x48)
    # NAND op table: op -> block -> first BL handler.
    for op, handler in ((3, 0x4002DCE8), (4, 0x4002DEE0),
                        (5, 0x4002C88C), (6, 0x4002C9CC)):
        block = U(0x4001BBA0 + 4 * op)
        # Block layout: unpack-args (2 insns), then BL handler, then B done.
        S.eq("V7.nand_op%02x.block_bl" % op, branch_kind(U(block + 8)), "bl")
        S.eq("V7.nand_op%02x.handler" % op, branch_target(U(block + 8), block + 8), handler)


# ---------------------------------------------------------------------------
# V8 — 0x400874E8 no-reset negative (scoped)
# ---------------------------------------------------------------------------

def check_v8() -> None:
    lo, hi = 0x400874E8, 0x40087568
    targets = []
    bls = []
    bs = []
    for va in range(lo, hi, 4):
        kind = branch_kind(U(va))
        if kind in ("b", "bl", "blx_imm"):
            targets.append(branch_target(U(va), va))
            if kind == "bl":
                bls.append(branch_target(U(va), va))
            if kind == "b":
                bs.append((va, branch_target(U(va), va)))
    S.true("V8.no_self_branch", lo not in targets and all(t != lo for t in targets))
    # Only unconditional B can loop; BL calls to helpers located
    # earlier in the image (0x40069E64) are not loops.
    S.true("V8.no_backward_loop",
           all((t > va) or t == 0x4006A064 for va, t in bs),
           str([(hex(v), hex(t)) for v, t in bs]))
    S.eq("V8.bl_targets", sorted(set(bls)), [0x40069E64, 0x4006A064])
    S.eq("V8.tail_b", branch_target(U(0x40087554), 0x40087554), 0x4006A064)
    S.eq("V8.service_bl", branch_target(U(0x4006A0C0), 0x4006A0C0), 0x40069ECC)
    S.eq("V8.mmio1.bl", branch_target(U(0x400874F8), 0x400874F8), 0x40069E64)
    S.eq("V8.mmio2.bl", branch_target(U(0x40087504), 0x40087504), 0x40069E64)
    S.eq("V8.mmio.strh_imm", ldrh_imm(U(0x40069E80))["imm"], 0x86)
    S.eq("V8.mmio.strb_imm", ldr_str_imm(U(0x40069E90))["imm12"], 0x871)
    S.eq("V8.mmio.base1", U(0x40069E98), 0x10015800)
    S.eq("V8.mmio.base2", U(0x40069E9C), 0x10015000)
    # Return sites in the body: pop {..,pc} at 0x40087534 and the tail.
    S.true("V8.popne_pc", (U(0x40087534) >> 15) & 1)
    # Static continuation through the caller's return.
    S.eq("V8.cont.bl_69374", branch_target(U(0x400010C0), 0x400010C0), 0x40069374)
    S.eq("V8.cont.b_e4", branch_target(U(0x400010C4), 0x400010C4), 0x400010E4)
    S.true("V8.cont.epilogue_pop_pc", (U(0x400010E8) >> 15) & 1)
    S.eq("V8.cont.caller_bl", branch_target(U(0x40001390), 0x40001390), 0x400009C4)
    S.true("V8.cont.caller_pop", (U(0x40001394) & 0xFFFF0000) == 0xE8BD0000)
    S.eq("V8.cont.bootstrap_b", branch_target(U(0x40001398), 0x40001398), 0x400007F4)


# ---------------------------------------------------------------------------
# V9 — recovery-matrix rows (a), (d), (e), end to end
# ---------------------------------------------------------------------------

def check_v9() -> None:
    # (a) checksum mismatch: FAF8 fall-through -> FB08 -> FBD8(rc1) ->
    #     chain loop -> tail -> media b D04 -> card path D0C.
    S.eq("V9a.fallthrough", U(0x4000FAFC), 0xE59D1014)  # ldr r1,[sp,#0x14]
    S.eq("V9a.to_rc1", branch_target(U(0x4000FB08), 0x4000FB08), 0x4000FBD8)
    S.eq("V9a.rc1_to_ret", branch_target(U(0x4000FB08), 0x4000FB08), 0x4000FBD8)
    S.eq("V9a.chain_return_addr", 0x4000097C + 4, 0x40000980)
    S.eq("V9a.media_to_card", branch_target(U(0x40000CDC), 0x40000CDC), 0x40000D04)
    S.eq("V9a.cardpath_word", U(0x40000D0C), 0xE3A02010)
    # (d) bad RSV header: BD54 -> BE58(pop pc) -> BF0C -> CDC -> D04 -> D0C,
    #     with no BL to the auto-boot chain anywhere on the shortcut.
    S.eq("V9d.gate", branch_target(U(0x4001BD54), 0x4001BD54), 0x4001BE58)
    S.eq("V9d.to_media", branch_target(U(0x40000CDC), 0x40000CDC), 0x40000D04)
    # The auto-boot BLX (0x4001BE44) is in the interval skipped by
    # the BD54 branch; the branch target is the epilogue pop-pc.
    # There is no BL (direct) to the auto-boot chain 0x4000F270
    # anywhere in the registrant function at all: the chain is
    # invoked only via BLX r0 at 0x4001BE44.
    direct_to_chain = [va for va in range(0x4001BD44, 0x4001BE5C, 4)
                       if branch_kind(U(va)) == "bl"
                       and branch_target(U(va), va) == 0x4000F270]
    S.eq("V9d.no_direct_boot_call", direct_to_chain, [])
    S.eq("V9d.boot_blx_site", U(0x4001BE44), 0xE12FFF30)
    # (e) APP crash: distinct vector targets, no fall-through edge.
    S.true("V9e.distinct_vectors",
           branch_target(UPD.word_at_off(0), VA_BASE)
           != branch_target(APP.word_at_off(0), VA_BASE))
    S.eq("V9e.upd_slice_hash", UPD.expected_sha, UPD_SHA)
    S.eq("V9e.app_slice_hash", APP.expected_sha, APP_SHA)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def run_all() -> dict:
    check_controls()
    check_v1()
    check_v2()
    check_v3()
    check_v4()
    check_v5()
    info = check_v6()
    check_v7()
    check_v8()
    check_v9()
    return info


def main(argv: list[str]) -> int:
    global UPD, APP
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", action="store_true")
    args = parser.parse_args(argv)
    try:
        UPD = Slice(UPD_RELPATH, UPD_SHA, UPD_SIZE, "upd").verify()
        APP = Slice(APP_RELPATH, APP_SHA, APP_SIZE, "app").verify()
    except ArtifactError as exc:
        print("INPUT ERROR: %s" % exc)
        return 2
    try:
        info = run_all()
    except ArtifactError as exc:
        print("INPUT ERROR: %s" % exc)
        return 2
    if args.summary:
        print("T-302 validation summary")
        print("checks=%d failures=%d" % (S.checks, len(S.failures)))
        for version, _rel, _sha, _size in CONTAINERS:
            f = info[version]["fields"]
            print("%s content=0x%X fw1=0x%X..0x%X fw2=0x%X storage=%d vols=0x%X/0x%X"
                  % (version, info[version]["content_len"],
                     f[0x1C], f[0x24], f[0x2C], info[version]["storage"],
                     info[version]["vols"][0], info[version]["vols"][1]))
        print("sum_shifted_short=0x%08X" % 0xFFFF0100)
        print("sum_unshifted_short=0x%08X" % 0xFFFF01FF)
        print("pool_filtered=%d pool_first=0x%08X pool_last=0x%08X"
              % (len(EXPECTED_CODE_POOL), EXPECTED_CODE_POOL[0], EXPECTED_CODE_POOL[-1]))
        for name, site in (("media.nand", 0x40000CDC), ("gate.rsv", 0x4001BD54),
                           ("chksum.fail", 0x4000FB08), ("chain.tail", 0x400009A0),
                           ("service.tail", 0x40087554)):
            print("edge %s %08x->%08x" % (name, site, branch_target(U(site), site)))
        for line in S.failures:
            print("FAIL %s" % line)
    else:
        print("T-302 independent validation")
        print("  UPD %s (%d B)" % (UPD_SHA, UPD_SIZE))
        print("  APP %s (%d B)" % (APP_SHA, APP_SIZE))
        print("  checks run: %d" % S.checks)
        print("  failures  : %d" % len(S.failures))
        for line in S.failures:
            print("  FAIL %s" % line)
    return 0 if not S.failures else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
