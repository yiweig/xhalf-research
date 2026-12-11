#!/usr/bin/env python3
"""T-394 — H2 computed-constant scan of the held P6 Linux part.

Owner-approved scope (2026-12-11, Tier 0; the same input and discipline as
T-387): decompress P6 = container ``[0x082A3D20, 0x08FE3D20)`` of the
hash-verified stock 2.00 update **in memory**, then search the decompressed
content for the *computed* forms of the L2 wire word ``0xF0000015``:

1. ARM ``movw rX,#0x0015`` + ``movt rX,#0xF000`` pairs (both orders), and the
   Thumb-2 equivalents, same register, within a small window.
2. The ``sub #6`` form: a construction of ``0xF000001B`` (``movw``/``movt`` or
   an ``ldr`` literal-pool word) followed by ``sub rX,#6`` before a call.
3. ``/dev/ipc_send`` ioctl ``0x8201`` sites and any target constant in a
   bounded window around them (the route is marked UNPROVEN; the report scopes
   it honestly).

**Nothing is persisted.**  A persist guard refuses write-mode ``open`` /
``os.open`` and the usual mutating ``os`` calls, self-tests itself, and the run
asserts afterwards that the only path opened for reading was the container.
Decompressed bytes live in local objects only; stdout carries offsets and
bounded context excerpts.

Nothing is executed; the input is never modified.  This script is read-only.

The SquashFS parser, block walk and coverage arithmetic are the T-387/T-389
machinery (``scripts/disassembly/t387_p6_decompression_scan.py``), extended
with the instruction-pattern classes above and a classification harness.

Usage::

    python3 scripts/disassembly/t394_h2_computed_constant_scan.py
    python3 scripts/disassembly/t394_h2_computed_constant_scan.py --check

Exit codes: 0 success; 1 a ``--check`` assertion failed; 2 input gate failed.
"""

from __future__ import annotations

import argparse
import builtins
import hashlib
import io
import os
import struct
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CONTAINER = os.path.join(ROOT, "firmware", "original", "2.00", "FPUPDATE.DAT")
CONTAINER_SIZE = 165_795_434
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

# F117 part P6 (T-339/XHF-571): firstburn geometry + zImage + SquashFS.
P6_START = 0x082A3D20
P6_END = 0x08FE3D20
P6_LEN = P6_END - P6_START

SQ_IN_P6 = 0x420000
ZIMAGE_IN_P6 = 0x0020000
ZIMAGE_LEN = 0x1FD070
ZIMAGE_GZIP_OFF = 0x3193
IMAGE_SIZE = 3_486_368
IMAGE_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"

SQ_MAGIC = 0x73717368
SQ_COMP_GZIP = 1
SQ_BLOCK_SIZE = 0x20000
SQ_METADATA_MAX = 8192

WORD_15 = 0xF0000015
WORD_1B = 0xF000001B
IOCTL_8201 = 0x8201
STORED_15 = struct.pack("<I", WORD_15)   # 15 00 00 f0
STORED_1B = struct.pack("<I", WORD_1B)   # 1b 00 00 f0

SCAN_CHUNK = 1 << 20
ZIMAGE_CHUNK = 1 << 18

# Pattern windows (bytes).  Deliberately small: a compiler emits a movw/movt
# pair adjacent or within a handful of instructions; the report states the
# values so a reader can judge the false-negative risk.
ARM_PAIR_WINDOW = 32
THUMB_PAIR_WINDOW = 16
SUB_WINDOW = 64
CALL_WINDOW = 64
IOCTL_WINDOW = 512
LIT_BACK_WINDOW = 4096

# Pinned from the first full run (2026-12-11); --check asserts these.
EXPECTED_STORED15 = 30
EXPECTED_SQ_DATA_OUT = 19_115_993
EXPECTED_SQ_FRAG_OUT = 2_949_478
EXPECTED_SQ_METADATA_BLOCKS = 10
EXPECTED_FILES = 594
EXPECTED_FILE_BYTES = 22_584_848
EXPECTED_PATTERN_HITS = 4
EXPECTED_COUNTS = {
    "arm_mov_0x15": 282,
    "arm_mov_0x1b": 177,
    "arm_movw_0x15": 14,
    "arm_movw_0x1b": 9,
    "arm_movt_0xf000": 23,
    "thumb_mov_0x15": 949,
    "thumb_mov_0x1b": 358,
}


# ---------------------------------------------------------------------------
# Persist guard: refuse every write path this process could take.
# ---------------------------------------------------------------------------

class PersistGuard:
    def __init__(self):
        self.reads = []
        self.blocked = 0
        self._builtin_open = builtins.open
        self._os_open = os.open
        self._installed = False

    def install(self):
        if self._installed:
            return self
        g = self

        def guarded_open(file, mode="r", *args, **kwargs):
            if any(c in mode for c in "wax+"):
                g.blocked += 1
                raise PermissionError(
                    "T-394 persist guard: refused write-mode open(%r)" % (mode,))
            g.reads.append(os.path.abspath(os.fspath(file)))
            return g._builtin_open(file, mode, *args, **kwargs)

        def guarded_os_open(path, flags, *args, **kwargs):
            if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC
                        | os.O_APPEND):
                g.blocked += 1
                raise PermissionError(
                    "T-394 persist guard: refused os.open write flags 0x%x" % flags)
            g.reads.append(os.path.abspath(os.fspath(path)))
            return g._os_open(path, flags, *args, **kwargs)

        builtins.open = guarded_open
        io.open = guarded_open
        os.open = guarded_os_open

        def blocker(name):
            def refuse(*_a, **_k):
                g.blocked += 1
                raise PermissionError("T-394 persist guard: refused os.%s" % name)
            return refuse

        for name in ("remove", "unlink", "rename", "replace", "mkdir", "rmdir",
                     "truncate", "symlink", "link"):
            if hasattr(os, name):
                setattr(os, name, blocker(name))
        self._installed = True
        return self

    def self_test(self):
        probe = os.path.join(ROOT, "build", "t394-must-not-exist.bin")
        try:
            open(probe, "wb")
        except PermissionError:
            return True
        raise SystemExit("T-394 persist guard FAILED: write-mode open was allowed")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

class ScanError(RuntimeError):
    pass


def inflate(raw: bytes) -> tuple[bytes, int]:
    """Inflate a SquashFS block: gzip/zlib header first, then raw deflate."""
    last = None
    for wbits in (15 + 32, 15, -15):
        try:
            return zlib.decompress(raw, wbits), wbits
        except zlib.error as exc:
            last = exc
    raise ScanError("block does not inflate (gzip/zlib/raw): %s" % last)


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def ascii_of(b: bytes) -> str:
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


def hexs(b: bytes) -> str:
    return " ".join("%02x" % c for c in b)


# ---------------------------------------------------------------------------
# Minimal ARM / Thumb decoders (ARM Architecture Reference Manual layouts,
# independently re-derived; capstone is used only for interpretation in the
# report, never by this script).
# ---------------------------------------------------------------------------

def arm_cond(w):
    return (w >> 28) & 0xF


def arm_is_branch(w):
    return ((w >> 25) & 7) == 5


def arm_branch(w, off):
    """Return ('B'|'BL'|'BLX', target_file_offset) or None."""
    if not arm_is_branch(w):
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    pc = off + 8
    if arm_cond(w) == 0xF:
        h = (w >> 24) & 1
        return ("BLX", pc + (imm << 2) + (h << 1))
    return ("BL" if (w >> 24) & 1 else "B", pc + (imm << 2))


def arm_mov_imm16(w):
    """Return (kind, rd, imm16, cond) for A32 MOVW/MOVT, else None."""
    c = arm_cond(w)
    if c == 0xF:
        return None
    if ((w >> 24) & 0xF) != 0x3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    rd = (w >> 12) & 0xF
    imm16 = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    return ("MOVW" if op == 0 else "MOVT", rd, imm16, c)


def arm_mov_imm8(w):
    """Return (rd, imm12, s) for A32 MOV/MOVS (immediate), else None.

    Data-processing immediate, opcode MOV (1101), Rn=0.  The S bit is
    returned but is not filtered: a producer may use either form.
    """
    c = arm_cond(w)
    if c == 0xF:
        return None
    if ((w >> 26) & 3) != 0 or ((w >> 25) & 1) != 1:
        return None
    if ((w >> 21) & 0xF) != 0xD:
        return None
    if ((w >> 16) & 0xF) != 0:
        return None
    return (w >> 12) & 0xF, w & 0xFFF, (w >> 20) & 1


def arm_sub_imm(w):
    """Return (rd, rn, imm12, cond) for A32 SUB (immediate), else None."""
    c = arm_cond(w)
    if c == 0xF:
        return None
    # Data-processing immediate: bits 27:26 = 00 and I (bit 25) = 1.
    if ((w >> 26) & 3) != 0:
        return None
    if ((w >> 25) & 1) != 1:
        return None
    if ((w >> 21) & 0xF) != 0x2:
        return None
    rd = (w >> 12) & 0xF
    rn = (w >> 16) & 0xF
    return rd, rn, w & 0xFFF, c


def arm_ldr_literal(w, off):
    """Return (rt, literal_file_offset, u) for A32 LDR Rt,[pc,#imm], else None."""
    if ((w >> 26) & 3) != 1:
        return None
    if ((w >> 25) & 1) != 0:
        return None
    if ((w >> 24) & 1) != 1:
        return None
    if ((w >> 22) & 1) != 0:
        return None
    if ((w >> 21) & 1) != 0:
        return None
    if ((w >> 20) & 1) != 1:
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    rt = (w >> 12) & 0xF
    imm = w & 0xFFF
    u = (w >> 23) & 1
    return rt, off + 8 + (imm if u else -imm), u


def thumb_mov_imm16(h1, h2):
    """Return (kind, rd, imm16) for Thumb-2 MOVW/MOVT, else None."""
    # MOVW T3: 11110 i 10 0100 imm4 | 0 imm3 Rd imm8
    # MOVT T1: 11110 i 10 1100 imm4 | 0 imm3 Rd imm8
    if (h1 & 0xFBF0) == 0xF240:
        kind = "MOVW"
    elif (h1 & 0xFBF0) == 0xF2C0:
        kind = "MOVT"
    else:
        return None
    if (h2 & 0x8000) != 0:
        return None
    imm4 = h1 & 0xF
    i = (h1 >> 10) & 1
    imm3 = (h2 >> 12) & 7
    rd = (h2 >> 8) & 0xF
    imm8 = h2 & 0xFF
    return kind, rd, (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8


def thumb_movs_imm8(h):
    """Return (rd, imm8) for 16-bit MOVS Rd,#imm8, else None."""
    if (h & 0xF800) != 0x2000:
        return None
    return (h >> 8) & 7, h & 0xFF


def thumb_movw_imm(h1, h2):
    """Return (rd, imm8) for Thumb-2 MOV.W/MOVS.W #imm (imm3=0, i=0), else None."""
    if h1 not in (0xF04F, 0xF05F):
        return None
    if (h2 & 0xF000) != 0:
        return None
    return (h2 >> 8) & 0xF, h2 & 0xFF


def thumb_sub_imm16(h):
    """Return (rd, imm8) for 16-bit SUBS Rd,#imm8, else None."""
    if (h & 0xF800) != 0x3800:
        return None
    return (h >> 8) & 7, h & 0xFF


def thumb_sub_imm32(h1, h2):
    """Return (rd, rn, imm12) for Thumb-2 SUB (imm) T3, else None."""
    if (h1 & 0xFBE0) != 0xF1A0:
        return None
    if (h2 & 0x8000) != 0:
        return None
    i = (h1 >> 10) & 1
    rn = h1 & 0xF
    imm3 = (h2 >> 12) & 7
    rd = (h2 >> 8) & 0xF
    imm8 = h2 & 0xFF
    return rd, rn, (i << 11) | (imm3 << 8) | imm8


def thumb_ldr_literal16(h, off):
    """Return (rt, literal_file_offset) for 16-bit LDR Rt,[pc,#imm8], else None."""
    if (h & 0xF800) != 0x4800:
        return None
    rt = (h >> 8) & 7
    target = ((off + 4) & ~3) + (h & 0xFF) * 4
    return rt, target


def thumb_ldr_literal32(h1, h2, off):
    """Return (rt, literal_file_offset) for Thumb-2 LDR.W (literal), else None."""
    if (h1 & 0xFF7F) != 0xF85F:
        return None
    u = (h1 >> 7) & 1
    rt = (h2 >> 12) & 0xF
    imm12 = h2 & 0xFFF
    target = ((off + 4) & ~3) + (imm12 if u else -imm12)
    return rt, target


def thumb_bl(h1, h2, off):
    """Return ('BL', target_file_offset) for a 32-bit Thumb BL, else None."""
    if (h1 & 0xF800) != 0xF000:
        return None
    if (h2 & 0xD000) != 0xD000:
        return None
    s = (h1 >> 10) & 1
    j1 = (h2 >> 13) & 1
    j2 = (h2 >> 11) & 1
    i1 = 1 - (j1 ^ s)
    i2 = 1 - (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
    if s:
        imm -= 1 << 25
    return "BL", (off + 4) + imm


# ---------------------------------------------------------------------------
# Container access (read-only, bounds-checked)
# ---------------------------------------------------------------------------

class Container:
    def __init__(self, path):
        self.path = path
        self.f = open(path, "rb")
        st = os.fstat(self.f.fileno())
        self.size = st.st_size

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > self.size:
            raise ScanError("read outside container: [0x%x,+0x%x) size 0x%x"
                            % (off, n, self.size))
        self.f.seek(off)
        data = self.f.read(n)
        if len(data) != n:
            raise ScanError("short read at 0x%x: %d != %d" % (off, len(data), n))
        return data

    def sha256(self) -> str:
        h = hashlib.sha256()
        off = 0
        while off < self.size:
            chunk = self.read(off, min(SCAN_CHUNK, self.size - off))
            h.update(chunk)
            off += len(chunk)
        return h.hexdigest()


# ---------------------------------------------------------------------------
# Hit collection
# ---------------------------------------------------------------------------

class Scanner:
    def __init__(self):
        self.stored15 = []
        self.be15 = 0
        self.bytes_covered = 0
        self.bytes_searched = 0
        self.pattern_hits = []
        self.counts = {}
        self.code_bytes = 0
        self.files_scanned = 0
        self._cur_buf = b""

    # -- T-387 stored-word baseline ---------------------------------------
    def search_stored15(self, buf: bytes, where: str, unit_off: int = 0,
                        owners=None, unique=None):
        n = buf.find(STORED_15)
        while n >= 0:
            ctx0 = max(0, n - 32)
            ctx1 = min(len(buf), n + 36)
            rec_owners = []
            if owners:
                for path, b0, b1, base in owners:
                    if b0 <= n < b1:
                        rec_owners.append((path, base + n - b0))
            self.stored15.append({
                "where": where,
                "unit_off": unit_off + n,
                "context_hex": hexs(buf[ctx0:ctx1]),
                "context_ascii": ascii_of(buf[ctx0:ctx1]),
                "owners": rec_owners,
            })
            n = buf.find(STORED_15, n + 1)
        self.be15 += buf.count(struct.pack(">I", WORD_15))
        self.bytes_searched += len(buf)
        self.bytes_covered += len(buf) if unique is None else unique

    def scan_stream_stored15(self, c: Container, start: int, length: int, where: str):
        done = 0
        carry = b""
        while done < length:
            take = min(SCAN_CHUNK, length - done)
            buf = c.read(start + done, take)
            done += take
            self.search_stored15(carry + buf, where, unit_off=done - take - len(carry),
                                 unique=take)
            carry = (carry + buf)[-3:]

    # -- computed-constant patterns --------------------------------------
    def add_hit(self, kind, path, off, context_pre, context_post, detail):
        ctx0 = max(0, off - context_pre)
        ctx1 = min(len(self._cur_buf), off + context_post)
        self.pattern_hits.append({
            "kind": kind,
            "path": path,
            "file_offset": off,
            "context_hex": hexs(self._cur_buf[ctx0:ctx1]),
            "context_ascii": ascii_of(self._cur_buf[ctx0:ctx1]),
            "context_pre": off - ctx0,
            "detail": detail,
        })

    def scan_buffer(self, buf: bytes, path: str, section_of=None):
        """Scan one logical file (or the kernel Image) for the three classes."""
        self._cur_buf = buf
        self.code_bytes += len(buf)
        self.files_scanned += 1
        self._scan_arm(buf, path, section_of)
        self._scan_thumb(buf, path, section_of)
        self._scan_literal_1b(buf, path, section_of)
        self._scan_ioctl(buf, path, section_of)

    # ARM ---------------------------------------------------------------
    def _scan_arm(self, buf, path, section_of):
        movw15, movt15, movw1b, movt1b = [], [], [], []
        mov15, mov1b = [], []
        for off in range(0, len(buf) - 3, 4):
            w = u32(buf, off)
            d = arm_mov_imm16(w)
            if d:
                kind, rd, imm, cond = d
                rec = (off, rd)
                if kind == "MOVW":
                    if imm == 0x0015:
                        movw15.append(rec)
                        self.counts["arm_movw_0x15"] = self.counts.get("arm_movw_0x15", 0) + 1
                    elif imm == 0x001B:
                        movw1b.append(rec)
                        self.counts["arm_movw_0x1b"] = self.counts.get("arm_movw_0x1b", 0) + 1
                elif kind == "MOVT" and imm == 0xF000:
                    movt15.append(rec)
                    movt1b.append(rec)
                    self.counts["arm_movt_0xf000"] = self.counts.get("arm_movt_0xf000", 0) + 1
            m = arm_mov_imm8(w)
            if m:
                rd, imm, _s = m
                if imm == 0x15:
                    mov15.append((off, rd))
                    self.counts["arm_mov_0x15"] = self.counts.get("arm_mov_0x15", 0) + 1
                elif imm == 0x1B:
                    mov1b.append((off, rd))
                    self.counts["arm_mov_0x1b"] = self.counts.get("arm_mov_0x1b", 0) + 1
        self._pair_and_record(buf, path, section_of, "arm", movw15, movt15,
                              "arm_pair_0x15", ARM_PAIR_WINDOW)
        self._pair_and_record(buf, path, section_of, "arm", movw1b, movt1b,
                              "arm_pair_0x1b", ARM_PAIR_WINDOW)
        self._pair_and_record(buf, path, section_of, "arm", mov15, movt15,
                              "arm_movpair_0x15", ARM_PAIR_WINDOW)
        self._pair_and_record(buf, path, section_of, "arm", mov1b, movt1b,
                              "arm_movpair_0x1b", ARM_PAIR_WINDOW)

    # Thumb -------------------------------------------------------------
    def _scan_thumb(self, buf, path, section_of):
        movw15, movt15, movw1b, movt1b = [], [], [], []
        mov15, mov1b = [], []
        for off in range(0, len(buf) - 3, 2):
            h1 = u16(buf, off)
            h2 = u16(buf, off + 2)
            d = thumb_mov_imm16(h1, h2)
            if d:
                kind, rd, imm = d
                rec = (off, rd)
                if kind == "MOVW":
                    if imm == 0x0015:
                        movw15.append(rec)
                        self.counts["thumb_movw_0x15"] = self.counts.get("thumb_movw_0x15", 0) + 1
                    elif imm == 0x001B:
                        movw1b.append(rec)
                        self.counts["thumb_movw_0x1b"] = self.counts.get("thumb_movw_0x1b", 0) + 1
                elif kind == "MOVT" and imm == 0xF000:
                    movt15.append(rec)
                    movt1b.append(rec)
                    self.counts["thumb_movt_0xf000"] = self.counts.get("thumb_movt_0xf000", 0) + 1
            m = thumb_movw_imm(h1, h2)
            if m:
                rd, imm = m
                if imm == 0x15:
                    mov15.append((off, rd))
                    self.counts["thumb_mov_0x15"] = self.counts.get("thumb_mov_0x15", 0) + 1
                elif imm == 0x1B:
                    mov1b.append((off, rd))
                    self.counts["thumb_mov_0x1b"] = self.counts.get("thumb_mov_0x1b", 0) + 1
            else:
                m16 = thumb_movs_imm8(h1)
                if m16:
                    rd, imm = m16
                    if imm == 0x15:
                        mov15.append((off, rd))
                        self.counts["thumb_mov_0x15"] = self.counts.get("thumb_mov_0x15", 0) + 1
                    elif imm == 0x1B:
                        mov1b.append((off, rd))
                        self.counts["thumb_mov_0x1b"] = self.counts.get("thumb_mov_0x1b", 0) + 1
        self._pair_and_record(buf, path, section_of, "thumb", movw15, movt15,
                              "thumb_pair_0x15", THUMB_PAIR_WINDOW)
        self._pair_and_record(buf, path, section_of, "thumb", movw1b, movt1b,
                              "thumb_pair_0x1b", THUMB_PAIR_WINDOW)
        self._pair_and_record(buf, path, section_of, "thumb", mov15, movt15,
                              "thumb_movpair_0x15", THUMB_PAIR_WINDOW)
        self._pair_and_record(buf, path, section_of, "thumb", mov1b, movt1b,
                              "thumb_movpair_0x1b", THUMB_PAIR_WINDOW)

    def _pair_and_record(self, buf, path, section_of, iset, movws, movts, kind,
                         window):
        seen = set()
        for w_off, w_rd in movws:
            for t_off, t_rd in movts:
                if w_rd != t_rd or w_off == t_off:
                    continue
                if abs(w_off - t_off) > window:
                    continue
                lo, hi = min(w_off, t_off), max(w_off, t_off)
                key = (lo, hi, w_rd)
                if key in seen:
                    continue
                seen.add(key)
                order = "movw_first" if w_off < t_off else "movt_first"
                detail = {
                    "set": iset,
                    "rd": w_rd,
                    "rd_is_arg": w_rd in (0, 1, 2, 3),
                    "distance": hi - lo,
                    "order": order,
                    "section": section_of(lo) if section_of else "?",
                    "first": lo,
                    "second": hi,
                    "call": self._nearest_call(buf, hi + 4, CALL_WINDOW),
                }
                self.add_hit(kind, path, lo, 24, 40, detail)
                if kind.endswith("0x1b"):
                    self._note_sub6_after_pair(buf, path, section_of, iset,
                                               w_rd, hi)

    def _note_sub6_after_pair(self, buf, path, section_of, iset, rd, after):
        start = after + 4
        if iset == "arm":
            start = (start + 3) & ~3
        end = min(len(buf), after + SUB_WINDOW)
        for off in range(start, end - 3, 4 if iset == "arm" else 2):
            if iset == "arm":
                d = arm_sub_imm(u32(buf, off))
                if d and d[0] == rd and d[1] == rd and d[2] == 6:
                    self.add_hit("arm_1b_pair_sub6", path, off, 32, 32, {
                        "set": "arm", "pair_at": after, "rd": rd,
                        "sub_at": off,
                        "rd_is_arg": rd in (0, 1, 2, 3),
                        "section": section_of(off) if section_of else "?",
                        "call": self._nearest_call(buf, off + 4, CALL_WINDOW),
                    })
                    return
            else:
                h1 = u16(buf, off)
                h2 = u16(buf, off + 2) if off + 3 < len(buf) else 0
                d16 = thumb_sub_imm16(h1)
                d32 = thumb_sub_imm32(h1, h2)
                if d16 and d16[0] == rd and d16[1] == 6:
                    self.add_hit("thumb_1b_pair_sub6", path, off, 32, 32, {
                        "set": "thumb", "pair_at": after, "rd": rd,
                        "sub_at": off, "sub_form": "16-bit",
                        "rd_is_arg": rd in (0, 1, 2, 3),
                        "section": section_of(off) if section_of else "?",
                        "call": self._nearest_call(buf, off + 2, CALL_WINDOW),
                    })
                    return
                if d32 and d32[0] == rd and d32[1] == rd and d32[2] == 6:
                    self.add_hit("thumb_1b_pair_sub6", path, off, 32, 32, {
                        "set": "thumb", "pair_at": after, "rd": rd,
                        "sub_at": off, "sub_form": "32-bit",
                        "rd_is_arg": rd in (0, 1, 2, 3),
                        "section": section_of(off) if section_of else "?",
                        "call": self._nearest_call(buf, off + 4, CALL_WINDOW),
                    })
                    return

    # literal 0xF000001B + sub #6 ---------------------------------------
    def _scan_literal_1b(self, buf, path, section_of):
        p = buf.find(STORED_1B)
        while p >= 0:
            self._find_ldr_to_pool(buf, path, section_of, p)
            p = buf.find(STORED_1B, p + 1)

    def _find_ldr_to_pool(self, buf, path, section_of, pool):
        lo = max(0, pool - LIT_BACK_WINDOW)
        for off in range((lo + 3) & ~3, pool, 4):
            d = arm_ldr_literal(u32(buf, off), off)
            if d and d[1] == pool:
                self._note_ldr_sub6(buf, path, section_of, pool, off, d[0],
                                    "arm", 4)
        for off in range(lo & ~1, pool, 2):
            h1 = u16(buf, off)
            d16 = thumb_ldr_literal16(h1, off)
            if d16 and d16[1] == pool:
                self._note_ldr_sub6(buf, path, section_of, pool, off, d16[0],
                                    "thumb", 2)
            if off + 3 < len(buf):
                d32 = thumb_ldr_literal32(h1, u16(buf, off + 2), off)
                if d32 and d32[1] == pool:
                    self._note_ldr_sub6(buf, path, section_of, pool, off,
                                        d32[0], "thumb", 4)

    def _note_ldr_sub6(self, buf, path, section_of, pool, ldr_off, rt, iset,
                       width):
        start = ldr_off + width
        if iset == "arm":
            start = (start + 3) & ~3
        end = min(len(buf), ldr_off + SUB_WINDOW)
        for off in range(start, end - 3, 4 if iset == "arm" else 2):
            if iset == "arm":
                d = arm_sub_imm(u32(buf, off))
                if d and d[0] == rt and d[1] == rt and d[2] == 6:
                    self.add_hit("arm_ldr1b_sub6", path, off, 32, 32, {
                        "set": "arm", "pool_at": pool, "ldr_at": ldr_off,
                        "rt": rt, "sub_at": off,
                        "rd_is_arg": rt in (0, 1, 2, 3),
                        "section": section_of(off) if section_of else "?",
                        "call": self._nearest_call(buf, off + 4, CALL_WINDOW),
                    })
                    return
            else:
                h1 = u16(buf, off)
                h2 = u16(buf, off + 2) if off + 3 < len(buf) else 0
                d16 = thumb_sub_imm16(h1)
                d32 = thumb_sub_imm32(h1, h2)
                if d16 and d16[0] == rt and d16[1] == 6:
                    self.add_hit("thumb_ldr1b_sub6", path, off, 32, 32, {
                        "set": "thumb", "pool_at": pool, "ldr_at": ldr_off,
                        "rt": rt, "sub_at": off, "sub_form": "16-bit",
                        "rd_is_arg": rt in (0, 1, 2, 3),
                        "section": section_of(off) if section_of else "?",
                        "call": self._nearest_call(buf, off + 2, CALL_WINDOW),
                    })
                    return
                if d32 and d32[0] == rt and d32[1] == rt and d32[2] == 6:
                    self.add_hit("thumb_ldr1b_sub6", path, off, 32, 32, {
                        "set": "thumb", "pool_at": pool, "ldr_at": ldr_off,
                        "rt": rt, "sub_at": off, "sub_form": "32-bit",
                        "rd_is_arg": rt in (0, 1, 2, 3),
                        "section": section_of(off) if section_of else "?",
                        "call": self._nearest_call(buf, off + 4, CALL_WINDOW),
                    })
                    return

    # /dev/ipc_send ioctl 0x8201 ----------------------------------------
    def _scan_ioctl(self, buf, path, section_of):
        sites = []
        for off in range(0, len(buf) - 3, 4):
            d = arm_mov_imm16(u32(buf, off))
            if d and d[0] == "MOVW" and d[2] == IOCTL_8201:
                sites.append(("arm", off, d[1]))
        for off in range(0, len(buf) - 3, 2):
            d = thumb_mov_imm16(u16(buf, off), u16(buf, off + 2))
            if d and d[0] == "MOVW" and d[2] == IOCTL_8201:
                sites.append(("thumb", off, d[1]))
        for iset, off, rd in sites:
            lo = max(0, off - IOCTL_WINDOW)
            hi = min(len(buf), off + IOCTL_WINDOW)
            near = []
            for target, pat in (("0x15", STORED_15), ("0x1b", STORED_1B)):
                q = buf.find(pat, lo, hi)
                while q >= 0:
                    near.append({"what": "stored_" + target, "at": q})
                    q = buf.find(pat, q + 1, hi)
            for hit in self.pattern_hits:
                if hit["path"] != path:
                    continue
                if lo <= hit["file_offset"] < hi:
                    near.append({"what": hit["kind"], "at": hit["file_offset"]})
            self.add_hit("ioctl_8201_site", path, off, 24, 40, {
                "set": iset, "rd": rd, "nearby": near[:8],
                "nearby_count": len(near),
                "call": self._nearest_call(buf, off + 4, CALL_WINDOW),
                "section": section_of(off) if section_of else "?",
            })

    # nearest call after a site -----------------------------------------
    def _nearest_call(self, buf, start, window):
        end = min(len(buf), start + window)
        for off in range((start + 3) & ~3, end - 3, 4):
            d = arm_branch(u32(buf, off), off)
            if d and d[0] in ("BL", "BLX"):
                return {"at": off, "kind": d[0], "target": d[1], "set": "arm"}
        for off in range(start & ~1, end - 3, 2):
            d = thumb_bl(u16(buf, off), u16(buf, off + 2), off)
            if d:
                return {"at": off, "kind": d[0], "target": d[1], "set": "thumb"}
        return None


# ---------------------------------------------------------------------------
# SquashFS v4 parser (read-only, in memory), extended with a block cache
# ---------------------------------------------------------------------------

class SquashFS:
    def __init__(self, c, base, scanner):
        self.c = c
        self.base = base
        self.s = scanner
        self.meta_in = self.meta_out = self.meta_blocks = 0
        self.meta_methods = {}
        self.data_in = self.data_out = self.data_blocks = 0
        self.frag_in = self.frag_out = self.frag_blocks = 0
        self.uncompressed_meta = self.uncompressed_data = 0
        self.uncompressed_frag = 0
        self.failures = []
        self.first_bytes = {}
        self.block_cache = {}
        self.block_meta = {}
        self.frag_cache = {}
        self.frag_meta = {}

        sb = c.read(base, 96)
        if u32(sb, 0) != SQ_MAGIC:
            raise ScanError("SquashFS magic missing at container 0x%x: %s"
                            % (base, hexs(sb[:4])))
        (self.inode_count, self.mtime, self.block_size, self.frag_count,
         self.comp_id, self.block_log, self.flags, self.id_count,
         self.ver_major, self.ver_minor) = struct.unpack_from("<IIIIHHHHHH", sb, 4)
        (self.root_ref, self.bytes_used, self.id_table_start,
         self.xattr_table_start, self.inode_table_start,
         self.dir_table_start, self.frag_table_start,
         self.lookup_table_start) = struct.unpack_from("<QQQQQQQQ", sb, 0x20)
        if self.comp_id != SQ_COMP_GZIP:
            raise ScanError("compression id %d != gzip(1)" % self.comp_id)
        if (self.ver_major, self.ver_minor) != (4, 0):
            raise ScanError("SquashFS version %d.%d"
                            % (self.ver_major, self.ver_minor))
        if self.block_size != SQ_BLOCK_SIZE or self.block_log != 17:
            raise ScanError("unexpected block size %d / log %d"
                            % (self.block_size, self.block_log))
        if self.bytes_used < 96 or self.bytes_used > 0x1000000:
            raise ScanError("bytes_used 0x%x implausible" % self.bytes_used)

        if self.id_table_start + 8 > self.bytes_used:
            raise ScanError("id table index outside bytes_used")
        self.id_index = u64(c.read(base + self.id_table_start, 8), 0)
        if self.lookup_table_start + 8 > self.bytes_used:
            raise ScanError("lookup index outside bytes_used")
        self.lookup_index = u64(c.read(base + self.lookup_table_start, 8), 0)
        if self.frag_table_start + 8 > self.lookup_table_start:
            raise ScanError("fragment index overlaps the lookup table")
        self.frag_index = u64(c.read(base + self.frag_table_start, 8), 0)

        self.frag_entries = self.frag_index
        self.lookup_entries = self.lookup_index
        self.id_entries = self.id_index
        self.dir_end = self.frag_entries
        self._frame_regions()

    def meta(self, rel, count=False):
        off = self.base + rel
        hdr = u16(self.c.read(off, 2), 0)
        size = hdr & 0x7FFF
        if size == 0 or size > SQ_METADATA_MAX:
            raise ScanError("implausible metadata block at +0x%x (hdr 0x%04x)"
                            % (rel, hdr))
        raw = self.c.read(off + 2, size)
        if hdr & 0x8000:
            data, method = raw, "store"
        else:
            data, wbits = inflate(raw)
            method = "wbits%d" % wbits
            if len(data) > SQ_METADATA_MAX:
                raise ScanError("metadata block +0x%x inflates to %d"
                                % (rel, len(data)))
        if count:
            self.meta_blocks += 1
            self.meta_in += 2 + size
            self.meta_out += len(data)
            self.meta_methods[method] = self.meta_methods.get(method, 0) + 1
            if method == "store":
                self.uncompressed_meta += 1
        return data, 2 + size

    def read_meta(self, rel, off, n):
        return self.read_meta_pos(rel, off, n)[0]

    def read_meta_pos(self, rel, off, n):
        out = b""
        for _ in range(64):
            data, dsz = self.meta(rel)
            if off > len(data):
                raise ScanError("offset 0x%x beyond block +0x%x" % (off, rel))
            take = min(n, len(data) - off)
            out += data[off:off + take]
            n -= take
            off += take
            if n == 0:
                if off == len(data):
                    rel += dsz
                    off = 0
                return out, rel, off
            rel += dsz
            off = 0
        raise ScanError("metadata read crossed 64 blocks")

    def region_blocks(self, name, start, end):
        rel = start
        n = 0
        while rel < end:
            data, dsz = self.meta(rel, count=True)
            self.s.search_stored15(
                data, "squashfs/%s metadata block +0x%x" % (name, rel))
            n += 1
            rel += dsz
        if rel != end:
            raise ScanError("%s region 0x%x..0x%x ended at 0x%x"
                            % (name, start, end, rel))
        return n

    def _frame_regions(self):
        for name, start, end in self.regions_to_check():
            rel = start
            while rel < end:
                _data, dsz = self.meta(rel)
                rel += dsz
            if rel != end:
                raise ScanError("%s region 0x%x..0x%x ends at 0x%x"
                                % (name, start, end, rel))

    def regions_to_check(self):
        return [
            ("inode", self.inode_table_start, self.dir_table_start),
            ("dir", self.dir_table_start, self.dir_end),
            ("frag-entries", self.frag_entries, self.frag_table_start),
            ("lookup-entries", self.lookup_entries, self.lookup_table_start),
            ("id-entries", self.id_entries, self.id_table_start),
        ]

    def scan_metadata(self):
        for name, start, end in self.regions_to_check():
            self.region_blocks(name, start, end)
        for name, start in (("fragment index", self.frag_table_start),
                            ("lookup index", self.lookup_table_start),
                            ("id index", self.id_table_start)):
            raw = self.c.read(self.base + start, 8)
            self.s.search_stored15(raw, "squashfs/%s" % name)

    def inode(self, ref):
        brel, boff = ref >> 16, ref & 0xFFFF
        hdr, nrel, noff = self.read_meta_pos(self.inode_table_start + brel,
                                             boff, 16)
        return u16(hdr, 0), hdr, nrel, noff

    def walk(self):
        self.dirs = []
        self.files = []
        self.symlinks = []
        self.others = []
        self.paths = {}
        seen = set()
        stack = [(self.root_ref, "")]
        while stack:
            ref, path = stack.pop()
            if ref in seen:
                continue
            seen.add(ref)
            typ, hdr, rel, boff = self.inode(ref)
            self.paths[ref] = path or "/"
            if typ in (1, 8):
                if typ == 1:
                    body, rel, boff = self.read_meta_pos(rel, boff, 16)
                    start, nlink, fsize, off, parent = struct.unpack("<IIHHI", body)
                else:
                    body, rel, boff = self.read_meta_pos(rel, boff, 24)
                    nlink, fsize, start, parent = struct.unpack("<IIII", body)
                    off = u16(body, 18)
                self.dirs.append({"ref": ref, "path": path or "/", "start": start,
                                  "size": fsize, "offset": off, "nlink": nlink})
                listing = self.read_meta(self.dir_table_start + start, off, fsize)
                pos = 0
                while pos + 12 <= len(listing):
                    count = u32(listing, pos)
                    blk = u32(listing, pos + 4)
                    pos += 12
                    for _ in range(count + 1):
                        if pos + 8 > len(listing):
                            raise ScanError("truncated dir entry in %s"
                                            % (path or "/"))
                        eoff, _delta, _etype, nsize = struct.unpack_from(
                            "<HhHH", listing, pos)
                        pos += 8
                        if pos + nsize + 1 > len(listing):
                            raise ScanError("truncated dir name in %s"
                                            % (path or "/"))
                        name = listing[pos:pos + nsize + 1].decode("utf-8", "replace")
                        pos += nsize + 1
                        child = (blk << 16) | eoff
                        stack.append((child, (path + "/" + name) if path else name))
            elif typ in (2, 9):
                if typ == 2:
                    body, rel, boff = self.read_meta_pos(rel, boff, 16)
                    start, frag, foff, fsize = struct.unpack("<IIII", body)
                else:
                    body, rel, boff = self.read_meta_pos(rel, boff, 40)
                    start, fsize, _sparse, _nlink, frag, foff = struct.unpack(
                        "<QQQIII", body)
                if frag == 0xFFFFFFFF:
                    nblk = (fsize + self.block_size - 1) // self.block_size
                else:
                    nblk = fsize // self.block_size
                sizes_raw = self.read_meta(rel, boff, nblk * 4)
                blocks = []
                for i in range(nblk):
                    word = u32(sizes_raw, i * 4)
                    csize = word & 0x00FFFFFF
                    blocks.append({"logical": i * self.block_size,
                                   "csize": csize,
                                   "uncompressed": bool(word & 0x01000000),
                                   "sparse": csize == 0})
                self.files.append({"ref": ref, "path": path or "/", "size": fsize,
                                   "start": start, "fragment": frag,
                                   "frag_off": foff, "nblk": nblk,
                                   "blocks": blocks})
            elif typ in (3, 10):
                self.symlinks.append({"ref": ref, "path": path or "/", "type": typ})
            else:
                self.others.append({"ref": ref, "path": path or "/", "type": typ})
        if len(seen) != self.inode_count:
            raise ScanError("walk reached %d inodes, superblock says %d"
                            % (len(seen), self.inode_count))
        self.files_with_fragments = sum(1 for f in self.files
                                        if f["fragment"] != 0xFFFFFFFF)

    def coverage(self):
        spans = {}
        sparse_blocks = 0
        for f in self.files:
            pos = f["start"]
            for b in f["blocks"]:
                if b["sparse"]:
                    sparse_blocks += 1
                    continue
                key = (pos, b["csize"], b["uncompressed"])
                spans.setdefault(key, []).append((f["path"], b["logical"]))
                pos += b["csize"]

        data_start, data_end = 96, self.inode_table_start
        for (pos, csize, _u) in spans:
            if not (data_start <= pos and pos + csize <= data_end):
                raise ScanError("data block at 0x%x+0x%x outside data region"
                                % (pos, csize))

        for (pos, csize, uncompressed) in sorted(spans):
            raw = self.c.read(self.base + pos, csize)
            try:
                data = raw if uncompressed else inflate(raw)[0]
            except ScanError as exc:
                self.failures.append("data block 0x%x: %s" % (pos, exc))
                continue
            self.data_blocks += 1
            self.data_in += csize
            self.data_out += len(data)
            if uncompressed:
                self.uncompressed_data += 1
            self.block_cache[pos] = data
            self.block_meta[pos] = (csize, uncompressed)
            owners = [(path, 0, len(data), logical)
                      for path, logical in spans[(pos, csize, uncompressed)]]
            for path, logical in spans[(pos, csize, uncompressed)]:
                if logical == 0:
                    self.first_bytes[path] = data[:6]
            self.s.search_stored15(
                data, "squashfs/data block +0x%x" % pos, owners=owners)

        used = {}
        for f in self.files:
            if f["fragment"] != 0xFFFFFFFF:
                used.setdefault(f["fragment"] & 0x0FFFFFFF, []).append(f)
        frag_raw = (self.read_meta(self.frag_entries, 0, self.frag_count * 16)
                    if self.frag_count else b"")
        for idx in sorted(used):
            start, size, _unused = struct.unpack_from("<QII", frag_raw, idx * 16)
            csize = size & 0x00FFFFFF
            uncompressed = bool(size & 0x01000000)
            if not (data_start <= start and start + csize <= data_end):
                raise ScanError("fragment block %d at 0x%x+0x%x outside data"
                                % (idx, start, csize))
            raw = self.c.read(self.base + start, csize)
            try:
                data = raw if uncompressed else inflate(raw)[0]
            except ScanError as exc:
                self.failures.append("fragment %d: %s" % (idx, exc))
                continue
            self.frag_blocks += 1
            self.frag_in += csize
            self.frag_out += len(data)
            if uncompressed:
                self.uncompressed_frag += 1
            self.frag_cache[idx] = data
            self.frag_meta[idx] = (start, csize, uncompressed)
            owners = []
            for f in used[idx]:
                tail = f["size"] - f["nblk"] * self.block_size
                owners.append((f["path"], f["frag_off"],
                               f["frag_off"] + tail,
                               f["nblk"] * self.block_size))
                if f["nblk"] == 0:
                    self.first_bytes[f["path"]] = data[
                        f["frag_off"]:f["frag_off"] + 6]
            self.s.search_stored15(
                data, "squashfs/fragment block %d +0x%x" % (idx, start),
                owners=owners)

        iv = sorted((pos, pos + csize) for (pos, csize, _u) in spans)
        iv += sorted((m[0], m[0] + m[1]) for m in self.frag_meta.values())
        iv.sort()
        merged = []
        for a, b in iv:
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        covered = sum(b - a for a, b in merged)
        gaps = []
        cur = data_start
        for a, b in merged:
            if a > cur:
                gaps.append((cur, a))
            cur = max(cur, b)
        if cur < data_end:
            gaps.append((cur, data_end))
        self.data_region = (data_start, data_end)
        self.data_covered = covered
        self.data_gaps = gaps
        self.sparse_blocks = sparse_blocks
        self.data_unique_spans = len(spans)
        self.frag_unique = len(self.frag_meta)
        self.files_with_fragments = sum(1 for f in self.files
                                        if f["fragment"] != 0xFFFFFFFF)

    # -- per-file content and pattern scan --------------------------------
    def file_bytes(self, f):
        parts = []
        pos = f["start"]
        for b in f["blocks"]:
            if b["sparse"]:
                parts.append(b"\x00" * min(self.block_size,
                                           f["size"] - b["logical"]))
                continue
            data = self.block_cache[pos]
            take = min(len(data), f["size"] - b["logical"])
            parts.append(data[:take])
            pos += b["csize"]
        if f["fragment"] != 0xFFFFFFFF:
            idx = f["fragment"] & 0x0FFFFFFF
            tail = f["size"] - f["nblk"] * self.block_size
            if tail > 0:
                parts.append(self.frag_cache[idx][f["frag_off"]:
                                                  f["frag_off"] + tail])
        return b"".join(parts)

    def scan_files(self):
        for f in self.files:
            data = self.file_bytes(f)
            if len(data) != f["size"]:
                raise ScanError("%s rebuilt %d bytes, inode says %d"
                                % (f["path"], len(data), f["size"]))
            self.s.scan_buffer(data, f["path"], SectionMap(data, f["path"]).section_of)


# ---------------------------------------------------------------------------
# ELF / ar / raw section mapping (classification only)
# ---------------------------------------------------------------------------

class SectionMap:
    def __init__(self, data, path):
        self.path = path
        self.sections = []
        self.members = []
        self.kind = "raw"
        if data[:4] == b"\x7fELF":
            self.kind = "elf"
            self._parse_elf(data, 0, "")
        elif data[:8] == b"!<arch>\n":
            self.kind = "ar"
            self._parse_ar(data)
        elif path == "zImage/decompressed Image":
            self.kind = "image"

    def _parse_elf(self, data, base, prefix):
        if len(data) < base + 52 or data[base + 4] != 1 or data[base + 5] != 1:
            return
        e_shoff = base + u32(data, base + 0x20)
        e_shentsize = u16(data, base + 0x2E)
        e_shnum = u16(data, base + 0x30)
        e_shstrndx = u16(data, base + 0x32)
        if e_shoff == base or e_shnum == 0 or e_shentsize < 40:
            return
        if e_shoff + e_shnum * e_shentsize > len(data):
            return
        shstr = None
        if e_shstrndx < e_shnum:
            shstr_off = base + u32(data, e_shoff + e_shstrndx * e_shentsize + 0x10)
            shstr_size = u32(data, e_shoff + e_shstrndx * e_shentsize + 0x14)
            if shstr_off + shstr_size <= len(data):
                shstr = data[shstr_off:shstr_off + shstr_size]
        for i in range(e_shnum):
            o = e_shoff + i * e_shentsize
            sh_name = u32(data, o)
            sh_offset = base + u32(data, o + 0x10)
            sh_size = u32(data, o + 0x14)
            if sh_size == 0:
                continue
            name = ""
            if shstr and sh_name < len(shstr):
                end = shstr.find(b"\x00", sh_name)
                if end < 0:
                    end = len(shstr)
                name = shstr[sh_name:end].decode("ascii", "replace")
            if prefix:
                name = prefix + name
            if sh_offset + sh_size <= len(data):
                self.sections.append((name, sh_offset, sh_offset + sh_size))

    def _parse_ar(self, data):
        pos = 8
        while pos + 60 <= len(data):
            hdr = data[pos:pos + 60]
            if hdr[58:60] != b"`\n":
                return
            name = hdr[0:16].decode("ascii", "replace").strip()
            try:
                size = int(hdr[48:58].decode("ascii").strip())
            except ValueError:
                return
            start = pos + 60
            end = start + size
            if end > len(data):
                return
            self.members.append((name, start, end))
            if data[start:start + 4] == b"\x7fELF":
                self._parse_elf(data, start, name + ":")
            pos = end + (size & 1)

    def section_of(self, off):
        for name, a, b in self.sections:
            if a <= off < b:
                return name
        if self.kind == "image":
            return "Image"
        if self.kind == "raw":
            return "raw"
        for name, a, b in self.members:
            if a <= off < b:
                return name + ":?"
        return "?"


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

def classify(scanner):
    for h in scanner.pattern_hits:
        d = h["detail"]
        sec = d.get("section", "?")
        is_text = ".text" in sec or sec == "Image"
        d["in_text"] = is_text
        if h["kind"] == "ioctl_8201_site":
            if d.get("nearby_count", 0):
                verdict = "candidate (target constant near 0x8201)"
            else:
                verdict = "no target constant near 0x8201"
        elif h["kind"].startswith(("arm_", "thumb_")):
            call = d.get("call")
            if not is_text:
                verdict = "coincidence (non-code section)"
            elif call is None:
                verdict = "weak (code pair; no call within 64 B)"
            elif d.get("rd_is_arg"):
                verdict = "candidate (code pair + call; constant in arg register)"
            else:
                verdict = "weak (code pair + call; constant not in r0-r3)"
        else:
            verdict = "?"
        d["verdict"] = verdict


# ---------------------------------------------------------------------------
# Positive / negative controls
# ---------------------------------------------------------------------------

def controls(scanner):
    checks = []

    def check(label, cond):
        checks.append((label, bool(cond)))

    # ARM pair, movw first.
    buf = b"\x00" * 16 + struct.pack("<II", 0xE3000015, 0xE34F0000) + b"\x00" * 32
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(buf, "<control-arm-pair>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "arm_pair_0x15"]
    check("control ARM movw/movt 0x15 pair detected", len(got) >= 1)
    check("control ARM pair has rd=0, order movw_first",
          got and got[0]["detail"]["rd"] == 0 and got[0]["detail"]["order"] == "movw_first")

    # ARM pair, reverse order.
    buf = b"\x00" * 16 + struct.pack("<II", 0xE34F0000, 0xE3000015) + b"\x00" * 32
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(buf, "<control-arm-rev>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "arm_pair_0x15"]
    check("control ARM reverse-order pair detected", len(got) >= 1)
    check("control ARM reverse order flagged",
          got and got[0]["detail"]["order"] == "movt_first")

    # Thumb pair.
    buf = (b"\x00" * 16 + struct.pack("<HHHH", 0xF240, 0x0015, 0xF2CF, 0x0000)
           + b"\x00" * 32)
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(buf, "<control-thumb-pair>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "thumb_pair_0x15"]
    check("control Thumb-2 movw/movt 0x15 pair detected", len(got) >= 1)

    # Supplementary low-half form: mov/movs #0x15 + movt #0xF000.
    buf = b"\x00" * 16 + struct.pack("<II", 0xE3A00015, 0xE34F0000) + b"\x00" * 32
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(buf, "<control-arm-movpair>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "arm_movpair_0x15"]
    check("control ARM mov #0x15 + movt #0xF000 detected", len(got) >= 1)

    buf = (b"\x00" * 16 + struct.pack("<HH", 0x2015, 0x0000)
           + struct.pack("<HH", 0xF2CF, 0x0000) + b"\x00" * 32)
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(buf, "<control-thumb-movpair>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "thumb_movpair_0x15"]
    check("control Thumb movs #0x15 + movt #0xF000 detected", len(got) >= 1)

    # ARM 0x1B pair + sub #6.
    buf = (b"\x00" * 16 + struct.pack("<III", 0xE300301B, 0xE34F3000, 0xE2433006)
           + b"\x00" * 32)
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(buf, "<control-arm-sub6>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "arm_1b_pair_sub6"]
    check("control ARM 0x1B pair + sub #6 detected", len(got) >= 1)

    # Thumb 0x1B pair + sub #6.
    buf = (b"\x00" * 16 + struct.pack("<HHHH", 0xF240, 0x031B, 0xF2CF, 0x0300)
           + struct.pack("<HH", 0xF1A3, 0x0306) + b"\x00" * 32)
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(buf, "<control-thumb-sub6>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "thumb_1b_pair_sub6"]
    check("control Thumb-2 0x1B pair + sub #6 detected", len(got) >= 1)

    # ARM literal 0x1B + sub #6: ldr r3,[pc,#8] at 0; pool at 0x10; sub at 0x14.
    arm = bytearray(b"\x00" * 64)
    struct.pack_into("<I", arm, 0, 0xE59F3008)
    struct.pack_into("<I", arm, 0x10, WORD_1B)
    struct.pack_into("<I", arm, 0x14, 0xE2433006)
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(bytes(arm), "<control-arm-lit>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "arm_ldr1b_sub6"]
    check("control ARM literal 0x1B + sub #6 detected", len(got) >= 1)

    # 0x8201 site + nearby pair.
    buf = (b"\x00" * 16 + struct.pack("<II", 0xE3000015, 0xE34F0000)
           + b"\x00" * 16 + struct.pack("<I", 0xE3081201) + b"\x00" * 32)
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(buf, "<control-ioctl>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "ioctl_8201_site"]
    check("control ioctl 0x8201 site detected", len(got) >= 1)
    check("control ioctl site sees the nearby 0x15 pair",
          got and got[0]["detail"]["nearby_count"] >= 1)

    # Negative controls: mismatched Rd, movw only, sub #5.
    buf = b"\x00" * 16 + struct.pack("<II", 0xE3000015, 0xE34F1000) + b"\x00" * 32
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(buf, "<control-neg-rd>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "arm_pair_0x15"]
    check("negative control mismatched Rd rejected", not got)

    buf = b"\x00" * 16 + struct.pack("<I", 0xE3000015) + b"\x00" * 32
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(buf, "<control-neg-single>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "arm_pair_0x15"]
    check("negative control lone movw rejected", not got)

    buf = b"\x00" * 16 + struct.pack("<II", 0xE3A00015, 0xE34F1000) + b"\x00" * 32
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(buf, "<control-neg-movpair>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "arm_movpair_0x15"]
    check("negative control mov/movt mismatched Rd rejected", not got)

    buf = (b"\x00" * 16 + struct.pack("<III", 0xE300301B, 0xE34F3000, 0xE2433005)
           + b"\x00" * 32)
    before = len(scanner.pattern_hits)
    scanner.scan_buffer(buf, "<control-neg-sub>", lambda o: ".text")
    got = [h for h in scanner.pattern_hits[before:] if h["kind"] == "arm_1b_pair_sub6"]
    check("negative control sub #5 rejected", not got)

    ok = sum(1 for _l, c in checks if c)
    for label, c in checks:
        print("%s %s" % ("PASS" if c else "FAIL", label))
    scanner.pattern_hits = [h for h in scanner.pattern_hits
                            if not h["path"].startswith("<control-")]
    return ok, len(checks) - ok


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true",
                    help="assert the pinned structural facts and control checks")
    args = ap.parse_args(argv)

    guard = PersistGuard().install()
    guard.self_test()

    print("T-394 H2 computed-constant scan (in-memory only)")
    print("persist guard: installed; self-test write refused; blocked=%d"
          % guard.blocked)

    c = Container(CONTAINER)
    sha = c.sha256()
    print("input: %s size=%d (0x%x)" % (CONTAINER, c.size, c.size))
    print("input sha256: %s" % sha)
    if c.size != CONTAINER_SIZE or sha != CONTAINER_SHA:
        print("FAIL input gate: size/sha mismatch (expected %d / %s)"
              % (CONTAINER_SIZE, CONTAINER_SHA))
        return 2
    print("P6: [0x%08X, 0x%08X) %d bytes"
          % (P6_START, P6_END, P6_LEN))

    scanner = Scanner()
    ctrl_bytes = scanner.code_bytes
    ctrl_files = scanner.files_scanned
    ctrl_ok, ctrl_fail = controls(scanner)
    scanner.code_bytes = ctrl_bytes
    scanner.files_scanned = ctrl_files
    scanner.counts = {}
    print("controls: %d/%d PASS" % (ctrl_ok, ctrl_ok + ctrl_fail))

    # 0) Plaintext baseline over the whole part (stored word only).
    before = len(scanner.stored15)
    scanner.scan_stream_stored15(c, P6_START, P6_LEN, "P6 plaintext")
    print("P6 plaintext scan: %d bytes, all alignments, stored-0x15 hits=%d"
          % (P6_LEN, len(scanner.stored15) - before))

    # 1) SquashFS.
    sq_base = P6_START + SQ_IN_P6
    if u32(c.read(sq_base, 4), 0) != SQ_MAGIC:
        print("FAIL no SquashFS superblock at expected 0x%08X" % sq_base)
        return 2
    sq = SquashFS(c, sq_base, scanner)
    print("SQUASHFS at container 0x%08X (P6+0x%X): v%d.%d comp=%d block=%d "
          "inodes=%d fragments=%d ids=%d flags=0x%x"
          % (sq_base, SQ_IN_P6, sq.ver_major, sq.ver_minor, sq.comp_id,
             sq.block_size, sq.inode_count, sq.frag_count, sq.id_count, sq.flags))
    print("SQUASHFS tables: inode=0x%x dir=0x%x..0x%x frag-entries=0x%x "
          "frag-index=0x%x lookup-entries=0x%x lookup-index=0x%x id-entries=0x%x "
          "id-index=0x%x bytes_used=0x%x"
          % (sq.inode_table_start, sq.dir_table_start, sq.dir_end,
             sq.frag_entries, sq.frag_table_start, sq.lookup_entries,
             sq.lookup_table_start, sq.id_entries, sq.id_table_start,
             sq.bytes_used))

    sq.walk()
    print("SQUASHFS walk: dirs=%d files=%d symlinks=%d other=%d (inodes=%d)"
          % (len(sq.dirs), len(sq.files), len(sq.symlinks), len(sq.others),
             len(sq.dirs) + len(sq.files) + len(sq.symlinks) + len(sq.others)))
    print("SQUASHFS files using a fragment tail: %d" % sq.files_with_fragments)

    before = len(scanner.stored15)
    sq.scan_metadata()
    print("SQUASHFS metadata: blocks=%d in=%d out=%d methods=%s uncompressed=%d "
          "stored-0x15 hits=%d"
          % (sq.meta_blocks, sq.meta_in, sq.meta_out, sq.meta_methods,
             sq.uncompressed_meta, len(scanner.stored15) - before))
    before = len(scanner.stored15)
    sq.coverage()
    print("SQUASHFS data: unique_spans=%d blocks=%d in=%d out=%d uncompressed=%d "
          "sparse_blocks=%d fragments=%d frag_in=%d frag_out=%d "
          "uncompressed_frag=%d stored-0x15 hits=%d"
          % (sq.data_unique_spans, sq.data_blocks, sq.data_in, sq.data_out,
             sq.uncompressed_data, sq.sparse_blocks, sq.frag_blocks,
             sq.frag_in, sq.frag_out, sq.uncompressed_frag,
             len(scanner.stored15) - before))
    print("SQUASHFS data region [0x%x,0x%x): covered=%d of %d; gaps=%s"
          % (sq.data_region[0], sq.data_region[1], sq.data_covered,
             sq.data_region[1] - sq.data_region[0],
             ["[0x%x,0x%x)" % g for g in sq.data_gaps]))
    if sq.failures:
        print("SQUASHFS decompression failures: %d %s"
              % (len(sq.failures), sq.failures[:5]))

    # 2) zImage -> Image, full in memory for the pattern pass.
    zimg_base = P6_START + ZIMAGE_IN_P6
    zimg = c.read(zimg_base, ZIMAGE_LEN)
    if u32(zimg, 0x24) != 0x016F2818:
        print("FAIL zImage header magic at +0x24")
        return 2
    if u32(zimg, 0x2C) != ZIMAGE_LEN:
        print("FAIL zImage end field +0x2C = 0x%x" % u32(zimg, 0x2C))
        return 2
    gz = zimg.find(b"\x1f\x8b\x08", 0x100)
    if gz != ZIMAGE_GZIP_OFF:
        print("FAIL gzip magic at +0x%x, expected +0x%x" % (gz, ZIMAGE_GZIP_OFF))
        return 2
    dec = zlib.decompressobj(15 + 32)
    image = bytearray()
    pos = gz
    while pos < len(zimg) and not dec.eof:
        take = min(ZIMAGE_CHUNK, len(zimg) - pos)
        out = dec.decompress(zimg[pos:pos + take])
        image += out
        pos += take
    stream_end = pos - len(dec.unused_data)
    image = bytes(image)
    image_sha = hashlib.sha256(image).hexdigest()
    print("ZIMAGE: slice [0x%08X,+0x%X) gzip at +0x%x ends at +0x%x "
          "(container 0x%08X); trailing=%d; Image=%d bytes sha256=%s eof=%s"
          % (zimg_base, ZIMAGE_LEN, gz, stream_end,
             zimg_base + stream_end, len(zimg) - stream_end, len(image),
             image_sha, dec.eof))
    if len(image) != IMAGE_SIZE or image_sha != IMAGE_SHA:
        print("FAIL zImage decompression does not match the pinned Image")
        return 2
    before = len(scanner.stored15)
    scanner.search_stored15(image, "zImage/decompressed Image")
    print("Image stored-0x15 hits=%d" % (len(scanner.stored15) - before))
    del zimg

    # 3) Per-file pattern pass over the reconstructed SquashFS contents.
    print("pattern pass: reconstructing %d regular files in memory..." % len(sq.files))
    sq.scan_files()
    scanner.scan_buffer(image, "zImage/decompressed Image",
                         SectionMap(image, "zImage/decompressed Image").section_of)
    print("pattern pass: files=%d bytes=%d (+ Image %d)"
          % (len(sq.files), scanner.code_bytes - IMAGE_SIZE, IMAGE_SIZE))

    classify(scanner)

    print("pattern intermediates: %s" % scanner.counts)

    # 4) Result.
    print("TOTAL: unique stored-word coverage=%d; pattern buffers=%d bytes; "
          "stored-0x15 hits=%d (BE=%d); computed-pattern hits=%d"
          % (scanner.bytes_covered, scanner.code_bytes, len(scanner.stored15),
             scanner.be15, len(scanner.pattern_hits)))
    if scanner.pattern_hits:
        for i, h in enumerate(scanner.pattern_hits):
            d = h["detail"]
            print("PHIT %d: %s %s at file offset 0x%x (%d) section=%s"
                  % (i, h["kind"], h["path"], h["file_offset"],
                     h["file_offset"], d.get("section", "?")))
            print("   detail: %s" % {k: d[k] for k in d
                                     if k not in ("section",)})
            print("   verdict: %s" % d.get("verdict"))
            print("   context: %s" % h["context_hex"])
            print("   ascii  : %s" % h["context_ascii"])
    else:
        print("RESULT: no computed-constant hit in the searched classes")

    # 5) Nothing-persisted discipline.
    only = {os.path.abspath(CONTAINER)}
    unexpected = sorted(set(guard.reads) - only)
    if unexpected:
        print("FAIL persist discipline: unexpected reads %s" % unexpected)
        return 2
    if guard.blocked != 1:
        print("FAIL persist discipline: %d blocked writes (expected 1 "
              "self-test)" % guard.blocked)
        return 2
    print("persist discipline: only opened path is the container; "
          "write attempts refused=%d" % guard.blocked)
    if "tempfile" in sys.modules:
        print("FAIL persist discipline: tempfile imported")
        return 2
    print("persist discipline: tempfile not imported")

    if args.check:
        ok = True
        checks = [
            (sha == CONTAINER_SHA, "container sha256"),
            (sq.bytes_used == 0x90EB00, "squashfs bytes_used"),
            (len(sq.dirs) + len(sq.files) + len(sq.symlinks) + len(sq.others)
             == sq.inode_count, "inode count reachable"),
            (not sq.failures, "no squashfs decompression failures"),
            (len(scanner.stored15) == EXPECTED_STORED15,
             "stored-0x15 hit count == %d" % EXPECTED_STORED15),
            (sq.data_out == EXPECTED_SQ_DATA_OUT,
             "squashfs data decompressed == %d" % EXPECTED_SQ_DATA_OUT),
            (sq.frag_out == EXPECTED_SQ_FRAG_OUT,
             "squashfs fragments decompressed == %d" % EXPECTED_SQ_FRAG_OUT),
            (sq.meta_blocks == EXPECTED_SQ_METADATA_BLOCKS,
             "squashfs metadata blocks == %d" % EXPECTED_SQ_METADATA_BLOCKS),
            (not sq.data_gaps, "squashfs data region fully covered"),
            (len(sq.files) == EXPECTED_FILES,
             "regular file count == %d" % EXPECTED_FILES),
            (scanner.code_bytes - IMAGE_SIZE == EXPECTED_FILE_BYTES,
             "reconstructed file bytes == %d" % EXPECTED_FILE_BYTES),
            (ctrl_fail == 0, "pattern positive/negative controls"),
            (scanner.counts == EXPECTED_COUNTS,
             "pattern intermediate counts == pinned"),
            (len(scanner.pattern_hits) == EXPECTED_PATTERN_HITS,
             "pattern hit count == %d" % EXPECTED_PATTERN_HITS),
            (not [h for h in scanner.pattern_hits
                  if h["kind"].startswith(("arm_pair", "thumb_pair",
                                           "arm_movpair", "thumb_movpair",
                                           "arm_1b", "thumb_1b",
                                           "arm_ldr1b", "thumb_ldr1b"))],
             "no computed pair/sub/literal hit"),
            (len([h for h in scanner.pattern_hits
                  if h["kind"] == "ioctl_8201_site"]) == 4,
             "ioctl 0x8201 site count == 4"),
            (any(h["path"] == "lib/libipc_core.so"
                 and h["kind"] == "ioctl_8201_site"
                 and h["file_offset"] == 0x1080
                 and h["detail"]["nearby_count"] == 0
                 for h in scanner.pattern_hits),
             "libipc_core ipcMsgSend 0x8201 site, no target constant nearby"),
        ]
        for good, label in checks:
            print("%s %s" % ("PASS" if good else "FAIL", label))
            ok = ok and good
        print("CHECK: %s" % ("PASS" if ok else "FAIL"))
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
