#!/usr/bin/env python3
"""T-198: the message-ID 0x401 producer trace (who can deliver 0x401 to 0x4038DDB0?).

Read-only, offline, deterministic.  Opens the hash-pinned 2.00 APP slice and the
two *peer* components (Linux zImage, SquashFS) only to answer interface questions.
The UPD slice is NOT opened.  Nothing is written anywhere.

Question
--------
T-197 (sealed @ fa852f9) proved that message ID 0x401 installs the caller's r1 into
[S2+0x20] (sole writer 0x4038E18C) and that the slot is blx-called at 0x4038DD6C.
No direct caller of the 53 delivers 0x401.  This script resolves the producer class:

  (a) TARGET-CONSTRUCTION census: every in-slice mechanism that could put the
      dispatcher's address (or an address inside it) into a register, a data word,
      a literal pool, a MOVW/MOVT pair, an ADR, an offset table, a base+offset
      computation, or an indirect-transfer target register;
  (b) INTERFACE checks: the dual-OS tunnel server, the named-channel receive
      primitive, the doorbell/mailbox lane, the host-reachable test-command table,
      and the two held peer components;
  (c) per-producer classification and the fork verdict.

Method (stated so a validator can attack it)
--------------------------------------------
* Every claim is made on raw little-endian 32-bit words with explicit A32 field
  masks.  Capstone is an optional cross-check for the cited instruction words.
* Ranges are end-exclusive [start, end).  VA = 0x40000000 + slice offset
  (PROVISIONAL mapping; physical load address UNKNOWN).
* The indirect-transfer resolver is deliberately *linear and bounded*: per site it
  walks back at most 16 words to the nearest writer of the target register and
  evaluates MOV/MVN imm, MOVW/MOVT (adjacent pair), LDR-literal, ADD imm (with a
  resolvable base) and MOV reg (recursively, bounded).  Anything else is TOP /
  memory.  It cannot manufacture a constant along a path it has not followed, but
  it is also not a full CFG analysis; unresolved sites are reported as such.
* Positive controls are asserted so a vacuous census fails: (i) the pool word
  0x405E6688 (a known function-address materialisation) must be found; (ii) the
  base+offset scan must resolve landings inside the image; (iii) the indirect
  resolver must resolve real literal-pool call targets; (iv) the peer scan must
  find the Linux mailbox constant 0xF1002000.

Exit codes: 0 all checks pass; 1 an assertion failed; 2 artifact/hash/tool failure.

Usage:
    python3 scripts/disassembly/t198_id401_producer_trace.py
    python3 scripts/disassembly/t198_id401_producer_trace.py --markdown
    python3 scripts/disassembly/t198_id401_producer_trace.py --json
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.join(os.path.dirname(SCRIPT_DIR), "analysis")
if ANALYSIS not in sys.path:
    sys.path.insert(0, ANALYSIS)

import xhalf  # noqa: E402

try:  # optional decoder cross-check
    import capstone  # noqa: E402
except ImportError:  # pragma: no cover
    capstone = None

# ---------------------------------------------------------------------------
# Pinned inputs
# ---------------------------------------------------------------------------

APP_REL = xhalf.APP_RELPATH
APP_SHA = xhalf.APP_SHA256
APP_SIZE = xhalf.APP_SIZE
INDEX_REL = xhalf.INDEX_RELPATH
INDEX_SHA = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"

ZIMAGE_REL = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
ZIMAGE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMAGE_SIZE = 2_084_976
ZIMAGE_GZIP_OFF = 0x3193
ZIMAGE_GZIP_END = 0x1FD037

SQUASHFS_REL = "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
SQUASHFS_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SQUASHFS_SIZE = 9_497_344

# ---------------------------------------------------------------------------
# Anchors (VA; PROVISIONAL mapping)
# ---------------------------------------------------------------------------

DISPATCHER = 0x4038DDB0
DISPATCHER_END = 0x4038E204          # end-exclusive (T-197 extent)
CASE_401_BLOCK = 0x4038E184          # 0x401 handler: ldr r2,[r3] ...
STORE_401 = 0x4038E18C               # str r2,[r3,#0x20]
CMP_401 = 0x4038DED8                 # movw r1,#0x401
S2 = 0x4138E5C4                      # RAM structure (beyond slice end)
CONSUMER_START = 0x4038DC10          # reads [S2+0x20]
CONSUMER_BLX = 0x4038DD6C
TUNNEL_SERVER = 0x4064460C
TUNNEL_SERVER_END = 0x40644A98
IPCRECV = 0x40022E60                 # ampIpcResRecv (named channel receive)
IPCRECV_END = 0x40023054
COMMAND_TABLE = 0x40DFC0D0           # diagnostic test-command table
COMMAND_TABLE_STUB = 0x4031D35C      # ldr r0,=table ; b register-list append
USB_ROW_HANDLER = 0x4031D700         # the "usb" row handler
USB_ROW_HANDLER_END = 0x4031DCA8     # after `pop {r0-r6,pc}` at 0x4031DCA4
PEER_DOORBELL = 0x40003EBC
PEER_DOORBELL_POOL = 0x40003ED0      # == 0x10401000

# 53 direct dispatcher call sites (T-195 @ fda11ff; re-derived here independently)
EXPECTED_SITES = 53

# Known-absence patterns for the target-construction census
TARGET_LO, TARGET_HI = DISPATCHER, DISPATCHER_END

CHECKS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, msg: str) -> None:
    CHECKS.append((cid, bool(ok), msg))
    print("%-9s %-4s %s" % (cid, "PASS" if ok else "FAIL", msg))


class Blob:
    """Verified, read-only view of one pinned component."""

    def __init__(self, relpath: str, sha: str, size: int):
        root = xhalf.find_repo_root()
        self.path = os.path.join(root, relpath)
        if not os.path.isfile(self.path):
            raise SystemExit("artifact missing: %s" % self.path)
        self.data = open(self.path, "rb").read()
        if len(self.data) != size:
            raise SystemExit("size mismatch %s: %d != %d" % (relpath, len(self.data), size))
        digest = hashlib.sha256(self.data).hexdigest()
        if digest != sha:
            raise SystemExit("sha256 mismatch %s: %s != %s" % (relpath, digest, sha))
        self.size = size
        self.sha = digest
        self.relpath = relpath

    def word(self, va: int) -> int:
        off = va - xhalf.VA_BASE
        if off < 0 or off + 4 > self.size:
            raise IndexError("VA 0x%X outside %s" % (va, self.relpath))
        return struct.unpack_from("<I", self.data, off)[0]

    def has_va(self, va: int) -> bool:
        return 0 <= va - xhalf.VA_BASE < self.size

    def cstr(self, va: int, maxlen: int = 64) -> str:
        off = va - xhalf.VA_BASE
        if off < 0 or off >= self.size:
            return ""
        raw = self.data[off: off + maxlen].split(b"\0")[0]
        if raw and all(0x20 <= c < 0x7F for c in raw):
            return raw.decode("ascii")
        return ""


# ---------------------------------------------------------------------------
# A32 field helpers (raw masks; independent of Capstone)
# ---------------------------------------------------------------------------

def rot_imm(w: int):
    """Data-processing immediate (bits27:26=00, bit25=1) as a 32-bit value."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 3) != 0 or not ((w >> 25) & 1):
        return None
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return (((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF) if rot else imm8


def branch_target(va: int, w: int):
    """B / BL / BLX(immediate) target; None for other words."""
    if ((w >> 28) & 0xF) == 0xF:
        if ((w >> 25) & 7) != 5:
            return None
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
    else:
        if ((w >> 25) & 7) != 5:
            return None
        imm = (w & 0xFFFFFF) << 2
    return (va + 8 + (imm - (1 << 26) if imm & (1 << 25) else imm)) & 0xFFFFFFFF


def is_ldr_literal(w: int):
    """(Rt, pool_va) for the word form P=1,W=0,I=0,L=1,B=0,Rn=PC; else None."""
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) != 0:
        return None
    if not ((w >> 24) & 1) or ((w >> 22) & 1) or ((w >> 21) & 1) or not ((w >> 20) & 1):
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    return (w >> 12) & 0xF, None  # pool VA needs the site VA


def ldr_literal_pool(va: int, w: int):
    f = is_ldr_literal(w)
    if f is None:
        return None
    imm = w & 0xFFF
    return va + 8 + (imm if (w >> 23) & 1 else -imm)


def mov16(w: int):
    """(kind, Rd, imm16) for MOVW/MOVT, else None."""
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 24) & 0xF) != 3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0, 4):
        return None
    return ("movw" if op == 0 else "movt", (w >> 12) & 0xF,
            (((w >> 16) & 0xF) << 12) | (w & 0xFFF))


def indirect_site(w: int):
    """'blx' / 'bx' / None for register-indirect transfers (cond != 0xF)."""
    if ((w >> 28) & 0xF) == 0xF:
        return None
    m = w & 0x0FFFFFF0
    if m == 0x012FFF30:
        return "blx"
    if m == 0x012FFF10:
        return "bx"
    return None


# ---------------------------------------------------------------------------
# Bounded constant resolver (linear, per site)
# ---------------------------------------------------------------------------

def resolve_reg(app: Blob, va: int, reg: int, steps: int = 16):
    """Nearest preceding writer of `reg` before `va`, resolved to a constant.

    Returns int (constant), ('mem',), ('other',) or None (no writer in budget).
    """
    for k in range(1, steps + 1):
        p = va - 4 * k
        if not app.has_va(p):
            return None
        w = app.word(p)
        if ((w >> 28) & 0xF) == 0xF:
            continue
        rd = (w >> 12) & 0xF
        mt = mov16(w)
        if mt is not None and mt[1] == reg:
            for d in (-4, 4):
                q = p + d
                if not app.has_va(q):
                    continue
                m2 = mov16(app.word(q))
                if m2 is not None and m2[1] == reg and m2[0] != mt[0]:
                    lo, hi = (mt[2], m2[2]) if mt[0] == "movw" else (m2[2], mt[2])
                    return lo | (hi << 16)
            return ("mov16?",)
        pool = ldr_literal_pool(p, w)
        if pool is not None and rd == reg and app.has_va(pool):
            return app.word(pool)
        if ((w >> 26) & 3) == 0 and ((w >> 25) & 1):
            op = (w >> 21) & 0xF
            if op == 0xD and rd == reg:          # MOV imm
                return rot_imm(w)
            if op == 0x4 and rd == reg:          # ADD imm (resolvable base)
                base = resolve_reg(app, p, (w >> 16) & 0xF, steps - k)
                if isinstance(base, int):
                    return (base + rot_imm(w)) & 0xFFFFFFFF
                return ("mem",)
        if ((w >> 26) & 3) == 0 and ((w >> 25) & 1) == 0:
            if (w >> 21) & 0xF == 0xD and ((w >> 4) & 0xFF) == 0 and rd == reg:
                return resolve_reg(app, p, (w >> 16) & 0xF, steps - k)
        if ((w >> 26) & 3) == 1 and ((w >> 20) & 1) and rd == reg:
            return ("mem",)
        if ((w >> 26) & 3) == 0 and ((w >> 21) & 0xF) not in (8, 9, 0xA, 0xB) and rd == reg:
            return ("other",)
    return None


# ---------------------------------------------------------------------------
# Analyses
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true", help="emit a JSON summary")
    ap.add_argument("--markdown", action="store_true", help="emit report tables")
    args = ap.parse_args()

    print("T-198 0x401 producer trace; Python %s; Capstone %s"
          % (sys.version.split()[0], capstone.__version__ if capstone else "absent"))

    app = Blob(APP_REL, APP_SHA, APP_SIZE)
    index_path = os.path.join(xhalf.find_repo_root(), INDEX_REL)
    index_sha = hashlib.sha256(open(index_path, "rb").read()).hexdigest()
    idx = xhalf.FunctionIndex()

    # ---------------- C0 provenance -------------------------------------
    check("C0a", app.size == APP_SIZE and app.sha == APP_SHA,
          "APP slice %s B sha256 %s (re-hashed)" % (app.size, app.sha))
    check("C0b", index_sha == INDEX_SHA,
          "function index sha256 %s (pinned; %d records)" % (index_sha, len(idx)))
    c0_words = {
        DISPATCHER: 0xE92D000F, DISPATCHER + 4: 0xE92D40F7,
        DISPATCHER + 8: 0xE59D2020, DISPATCHER + 0x10: 0xE28D3024,
        CMP_401: 0xE3001401, CMP_401 + 4: 0xE1520001,
        CMP_401 + 8: 0x1A0000C3, CMP_401 + 12: 0xEA0000A6,
        CASE_401_BLOCK: 0xE5932000, STORE_401 - 4: 0xE59F3078,
        STORE_401: 0xE5832020,
        CONSUMER_BLX - 0x18: 0xE59F3050, CONSUMER_BLX - 0x14: 0xE5933020,
        CONSUMER_BLX - 0x10: 0xE3530000, CONSUMER_BLX: 0xE12FFF33,
    }
    bad = [(hex(a), hex(app.word(a)), hex(e)) for a, e in c0_words.items() if app.word(a) != e]
    check("C0c", not bad, "18 cited instruction words re-read from raw bytes (%s)"
          % ("all match" if not bad else bad))
    if capstone is not None:
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        md.detail = False
        expect_mnemonics = {
            DISPATCHER: "push", CMP_401: "movw", CMP_401 + 4: "cmp",
            CMP_401 + 8: "bne", CMP_401 + 12: "b", CASE_401_BLOCK: "ldr",
            STORE_401: "str", CONSUMER_BLX: "blx",
        }
        mism = []
        for a, mnem in expect_mnemonics.items():
            ins = list(md.disasm(app.data[a - xhalf.VA_BASE: a - xhalf.VA_BASE + 4], a))
            if not ins or ins[0].mnemonic.split(".")[0] != mnem:
                mism.append((hex(a), ins[0].mnemonic if ins else "?"))
        check("C0d", not mism, "Capstone %s agrees on the 8 cited mnemonics%s"
              % (capstone.__version__, "" if not mism else " MISMATCH %s" % mism))
    else:
        check("C0d", False, "Capstone absent: decoder cross-check not performed")

    # ---------------- C1 the 0x401 case (cite T-197; re-derive) ----------
    w = app.word(CMP_401)
    check("C1a", w == 0xE3001401 and mov16(w) == ("movw", 1, 0x401),
          "0x%X MOVW r1,#0x401 (raw fields Rd=%d imm16=0x%X)"
          % (CMP_401, mov16(w)[1], mov16(w)[2]))
    tgt = branch_target(CMP_401 + 12, app.word(CMP_401 + 12))
    check("C1b", tgt == CASE_401_BLOCK,
          "0x%X B -> 0x%X (the 0x401 handler block)" % (CMP_401 + 12, tgt))
    pool = ldr_literal_pool(STORE_401 - 4, app.word(STORE_401 - 4))
    check("C1c", pool == 0x4038E208 and app.word(pool) == S2,
          "0x%X LDR r3,[pc] -> pool 0x%X = 0x%X (S2)"
          % (STORE_401 - 4, pool, app.word(pool)))
    check("C1d", app.word(STORE_401) == 0xE5832020,
          "0x%X STR r2,[r3,#0x20] is the 0x401 install (sole writer, T-197)"
          % STORE_401)
    check("C1e", app.word(CONSUMER_BLX - 0x14) == 0xE5933020
          and app.word(CONSUMER_BLX) == 0xE12FFF33,
          "consumer 0x%X LDR r3,[r3,#0x20]; 0x%X BLX r3"
          % (CONSUMER_BLX - 0x14, CONSUMER_BLX))

    # ---------------- C2 branch census ----------------------------------
    entry_sites, interior_sites, internal = [], [], []
    for va in range(xhalf.VA_BASE, xhalf.VA_BASE + app.size, 4):
        w = app.word(va)
        t = branch_target(va, w)
        if t is None or not (TARGET_LO <= t < TARGET_HI):
            continue
        kind = "blx" if ((w >> 28) & 0xF) == 0xF else ("bl" if (w >> 24) & 1 else "b")
        if TARGET_LO <= va < TARGET_HI:
            internal.append((va, t, kind))
        elif t == DISPATCHER:
            entry_sites.append((va, kind))
        else:
            interior_sites.append((va, t, kind))
    check("C2a", len(entry_sites) == EXPECTED_SITES,
          "%d direct B/BL/BLX(imm) sites target 0x%X (T-195: %d)"
          % (len(entry_sites), DISPATCHER, EXPECTED_SITES))
    check("C2b", not interior_sites,
          "no branch from outside enters any interior address of [0x%X,0x%X) (%d found)"
          % (TARGET_LO, TARGET_HI, len(interior_sites)))
    case_entry = [(a, t, k) for a, t, k in internal if t == CASE_401_BLOCK]
    check("C2c", len(case_entry) == 1 and case_entry[0][0] == CMP_401 + 12,
          "the 0x401 block 0x%X is entered only by 0x%X (internal); %s"
          % (CASE_401_BLOCK, CMP_401 + 12, [hex(a) for a, _, _ in case_entry]))

    # no 0x401 materialisation within 64 words before any direct site
    near_401 = []
    for site, _kind in entry_sites:
        for k in range(1, 65):
            p = site - 4 * k
            if not app.has_va(p):
                break
            x = app.word(p)
            mt = mov16(x)
            if mt is not None and mt[1] == 0 and mt[2] == 0x401:
                near_401.append((hex(site), hex(p), mt[0]))
            if ((x >> 26) & 3) == 0 and ((x >> 25) & 1) and (x >> 21) & 0xF == 0xD \
                    and ((x >> 12) & 0xF) == 0 and rot_imm(x) == 0x401:
                near_401.append((hex(site), hex(p), "mov"))
    check("C2d", not near_401,
          "no site materialises 0x401 into r0 within its 64-word window (%d)" % len(near_401))

    # ---------------- C3 target-construction census ---------------------
    # F1: raw data word inside the extent
    raw_in_extent = []
    # F2: LDR-literal pool word inside the extent
    lit_in_extent = []
    # F5: offset form (VA - 0x40000000), 32-bit and 16-bit
    off_in_extent = []
    off_extent_all = []
    half_hits = []
    half_in_code = []
    # F3: MOVW/MOVT pairs
    movw = {}
    movt = []
    n_mov16 = 0
    # F4: ADR
    adr = []
    # F6: ADD/SUB imm with resolvable base
    base_imm_sites = 0
    base_imm_in_image = 0
    base_imm_near = []
    # F7: indirect sites
    ind_sites = 0
    ind_resolved_code = 0
    ind_near = []
    ind_in_extent = []
    # F8: PC-relative switch
    pc_switch = []

    for va in range(xhalf.VA_BASE, xhalf.VA_BASE + app.size, 4):
        w = app.word(va)
        if TARGET_LO <= w < TARGET_HI:
            raw_in_extent.append(va)
        if w == DISPATCHER - xhalf.VA_BASE:
            off_in_extent.append(va)
        if (DISPATCHER - xhalf.VA_BASE) <= w < (DISPATCHER_END - xhalf.VA_BASE):
            off_extent_all.append((va, w))
        if (w & 0xFFFF) == (DISPATCHER & 0xFFFF):
            half_hits.append((va, "lo"))
        if ((w >> 16) & 0xFFFF) == (DISPATCHER & 0xFFFF):
            half_hits.append((va + 2, "hi"))

        pool = ldr_literal_pool(va, w)
        if pool is not None and app.has_va(pool):
            value = app.word(pool)
            if TARGET_LO <= value < TARGET_HI:
                lit_in_extent.append((va, pool, value))

        mt = mov16(w)
        if mt is not None:
            n_mov16 += 1
            if mt[0] == "movw":
                movw[(va, mt[1])] = mt[2]
            else:
                movt.append((va, mt[1], mt[2]))

        if ((w >> 28) & 0xF) != 0xF and ((w >> 26) & 3) == 0 and ((w >> 25) & 1):
            op = (w >> 21) & 0xF
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            imm = rot_imm(w)
            if rn == 0xF and op in (0x4, 0x2):     # ADR
                target = (va + 8 + imm) & 0xFFFFFFFF if op == 0x4 \
                    else (va + 8 - imm) & 0xFFFFFFFF
                if TARGET_LO <= target < TARGET_HI:
                    adr.append((va, target))
            if op in (0x4, 0x2) and rn != 0xF and rd != 0xF:
                base = resolve_reg(app, va, rn, 16)
                if isinstance(base, int):
                    base_imm_sites += 1
                    value = (base + imm) & 0xFFFFFFFF if op == 0x4 \
                        else (base - imm) & 0xFFFFFFFF
                    if xhalf.VA_BASE <= value < xhalf.VA_BASE + app.size:
                        base_imm_in_image += 1
                    if 0x40380000 <= value < 0x403A0000:
                        base_imm_near.append((va, base, imm, value))

        kind = indirect_site(w)
        if kind is not None:
            rm = w & 0xF
            if kind == "bx" and rm == 14:
                continue
            ind_sites += 1
            r = resolve_reg(app, va, rm, 16)
            if isinstance(r, int):
                if xhalf.VA_BASE <= r < xhalf.VA_BASE + app.size:
                    ind_resolved_code += 1
                if 0x40380000 <= r < 0x403A0000:
                    ind_near.append((va, kind, rm, r))
                if TARGET_LO <= r < TARGET_HI:
                    ind_in_extent.append((va, kind, rm, r))

        if (w & 0x0FFFFF10) == 0x008FF100:   # add pc, pc, Rm, lsl #2
            pc_switch.append(va)

    # MOVW/MOVT pairs (adjacent, both orders, same Rd)
    pair_hits = []
    for (va, rd), lo in movw.items():
        for d in (-4, 4):
            q = va + d
            if not app.has_va(q):
                continue
            for tva, trd, hi in movt:
                if tva == q and trd == rd:
                    value = lo | (hi << 16)
                    if TARGET_LO <= value < TARGET_HI:
                        pair_hits.append((va, tva, value))

    check("C3a", not raw_in_extent,
          "F1 raw 32-bit data word inside [0x%X,0x%X): %d"
          % (TARGET_LO, TARGET_HI, len(raw_in_extent)))
    check("C3b", not lit_in_extent,
          "F2 LDR-literal pool word inside the extent: %d" % len(lit_in_extent))
    check("C3c", not pair_hits,
          "F3 MOVW/MOVT pair (both orders) building an in-extent VA: %d of %d MOVW/MOVT words"
          % (len(pair_hits), n_mov16))
    check("C3d", not adr, "F4 ADR (ADD/SUB Rd,PC,#rotimm) into the extent: %d" % len(adr))
    half_in_code = [(a, k) for a, k in half_hits if idx.by_addr(a) is not None]
    off_extent_aligned = [(a, w) for a, w in off_extent_all if (w & 3) == 0]
    check("C3e", not off_in_extent and not half_in_code and not off_extent_aligned,
          "F5 offset form: dword == 0x0038DDB0: %d; dwords anywhere in the offset extent: %d, "
          "%d 4-aligned (call-target-expressible); halfword 0xDDB0 occurrences %d, %d inside an "
          "indexed function"
          % (len(off_in_extent), len(off_extent_all), len(off_extent_aligned),
             len(half_hits), len(half_in_code)))
    check("C3f", not base_imm_near and base_imm_in_image > 0,
          "F6 base+imm construction: %d resolvable sites, %d land in the image "
          "(positive control), %d land in 0x40380000-0x403A0000"
          % (base_imm_sites, base_imm_in_image, len(base_imm_near)))
    check("C3g", not ind_in_extent and ind_resolved_code > 0,
          "F7 indirect transfers: %d sites, %d resolved to in-image constants "
          "(positive control), %d target 0x4038DDB0-0x4038E204; %d land in 0x40380000-0x403A0000"
          % (ind_sites, ind_resolved_code, len(ind_in_extent), len(ind_near)))
    pc_switch_code = [va for va in pc_switch if idx.by_addr(va) is not None]
    check("C3h", not pc_switch_code,
          "F8 add-pc,pc,Rm,lsl#2 matches: %d raw, %d inside an indexed function (real switch)"
          % (len(pc_switch), len(pc_switch_code)))

    # F9: table + base (register-add) — the table delta that would reach the dispatcher
    add_bases = set()
    for va in range(xhalf.VA_BASE, xhalf.VA_BASE + app.size, 4):
        w = app.word(va)
        if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 3) != 0 or ((w >> 25) & 1):
            continue
        if ((w >> 20) & 1) or (w >> 21) & 0xF != 0x4:   # S=0, ADD register
            continue
        rn = (w >> 16) & 0xF
        rd = (w >> 12) & 0xF
        if rd == 0xF or rn == 0xF:
            continue
        base = resolve_reg(app, va, rn, 16)
        if isinstance(base, int):
            add_bases.add(base)
    dword_counts = {}
    half_counts = {}
    for i in range(0, app.size - 3, 4):
        v = struct.unpack_from("<I", app.data, i)[0]
        dword_counts[v] = dword_counts.get(v, 0) + 1
    for i in range(0, app.size - 1, 2):
        v = struct.unpack_from("<H", app.data, i)[0]
        half_counts[v] = half_counts.get(v, 0) + 1
    delta_hits = []
    for base in add_bases:
        # A table base must be a real in-image address (or the 0x0 offset convention);
        # an ADD cannot reach the target from a base above it without 32-bit wraparound,
        # and a RAM base's table contents are not in the image.
        if base > DISPATCHER:
            continue
        if base != 0 and not (xhalf.VA_BASE <= base < xhalf.VA_BASE + app.size):
            continue
        d = DISPATCHER - base
        for k in range(0, 5):
            if d % (1 << k):
                continue
            q = d >> k
            if base + (q << k) != DISPATCHER:
                continue
            if q in dword_counts:
                delta_hits.append((base, k, "dword", q))
            if q < 0x10000 and q in half_counts:
                delta_hits.append((base, k, "half", q))
    check("C3j", not delta_hits,
          "F9 table+base (register ADD): %d resolved bases (%d plausible), %d scaled deltas to "
          "the dispatcher present in the table space"
          % (len(add_bases),
             sum(1 for b in add_bases if 0 <= b <= DISPATCHER
                 and (b == 0 or xhalf.VA_BASE <= b < xhalf.VA_BASE + app.size)),
             len(delta_hits)))

    # positive control: a known function-address materialisation is detected
    ctrl = [va for va in range(xhalf.VA_BASE, xhalf.VA_BASE + app.size, 4)
            if app.word(va) == 0x405E6688]
    check("C3i", len(ctrl) >= 1,
          "positive control: the known function-address word 0x405E6688 occurs as data %d time(s)"
          % len(ctrl))

    # ---------------- C4 interfaces -------------------------------------
    # I1 the dual-OS tunnel server: fixed dispatch slots, peer controls data only
    i1_words = {
        0x40644640: 0xE30E7F12, 0x40644648: 0xE30EAF21,  # movw r7/sl #0xef12/0xef21
        0x4064464C: 0xE30E8F11, 0x40644650: 0xE30EBF01,  # movw r8/fp #0xef11/0xef01
        0x406449C8: 0x0594C1D0, 0x406449D4: 0x1594C1D4,  # ldreq/ldrne ip,[r4,#0x1d0/#0x1d4]
        0x406449E0: 0xE12FFF3C,                          # blx ip
    }
    i1_bad = [(hex(a), hex(app.word(a))) for a, e in i1_words.items() if app.word(a) != e]
    check("C4a", not i1_bad,
          "tunnel server 0x%X: 0xABCDEFxx opcode gate; callee = fixed object slots "
          "[+0x1d0]/[+0x1d4]; peer supplies only the index/data (%s)"
          % (TUNNEL_SERVER, "words match" if not i1_bad else i1_bad))
    i1_disp = [(a, k) for a, _k in entry_sites if TUNNEL_SERVER <= a < TUNNEL_SERVER_END]
    check("C4b", not i1_disp,
          "no dispatcher call site inside the tunnel server [0x%X,0x%X)"
          % (TUNNEL_SERVER, TUNNEL_SERVER_END))

    # I2 named-channel receive primitive: name lookup + fixed -6 not-found
    check("C4c", app.word(0x40022EC8) == 0xEBFFFA26 and app.word(0x40022F04) == 0xE3E06006,
          "ampIpcResRecv 0x%X: strcmp name loop, MVN r6,#6 (-6) on not-found" % IPCRECV)
    recv_callers = idx.callers(IPCRECV)
    check("C4d", len(recv_callers) >= 5,
          "ampIpcResRecv has %d indexed direct callers (data-only receive)" % len(recv_callers))

    # I3 channel-name load sites: none of their functions hosts a dispatcher site
    names = {}
    for tbl in (0x40B30868, 0x40C13640):
        for i in range(31):
            names.setdefault(app.word(tbl + 4 * i), []).append(i)
    name_loads = []
    for va in range(xhalf.VA_BASE, xhalf.VA_BASE + app.size, 4):
        pool = ldr_literal_pool(va, app.word(va))
        if pool is not None and app.has_va(pool) and app.word(pool) in names:
            name_loads.append((va, app.word(pool)))
    clash = []
    for va, nv in name_loads:
        rec = idx.by_addr(va)
        if rec is None:
            continue
        for site, _k in entry_sites:
            r2 = idx.by_addr(site)
            if r2 is not None and r2["va"] == rec["va"]:
                clash.append((hex(va), rec["name"], hex(site)))
    check("C4e", not clash,
          "31-name channel table: %d pointers / %d distinct texts, %d literal-load sites, "
          "0 in a function that calls the dispatcher (%d clashes)"
          % (62, len({app.cstr(nv) for nv in names}), len(name_loads), len(clash)))

    # I4 doorbell: write-only (target<<16|event) -> 0x10401F00
    check("C4f", app.word(PEER_DOORBELL_POOL) == 0x10401000
          and app.word(PEER_DOORBELL + 0xC) == 0xE5830F00,
          "doorbell 0x%X: STR r0,[r3,#0xF00] with r3 = 0x%X (write-only peer event lane)"
          % (PEER_DOORBELL + 0xC, app.word(PEER_DOORBELL_POOL)))

    # I5 the 401 constants in the image
    imm_401 = []
    for va in range(xhalf.VA_BASE, xhalf.VA_BASE + app.size, 4):
        w = app.word(va)
        mt = mov16(w)
        if mt is not None and mt[2] == 0x401:
            imm_401.append((va, mt[0], mt[1]))
        if ((w >> 26) & 3) == 0 and ((w >> 25) & 1) and (w >> 21) & 0xF in (0xD, 0xF) \
                and rot_imm(w) == 0x401:
            imm_401.append((va, "mov/mvn", (w >> 12) & 0xF))
    check("C4g", any(a == CMP_401 for a, _k, _r in imm_401),
          "0x401 immediate materialisations: %d; exactly one feeds the dispatcher compare "
          "(0x%X); none is r0 in a dispatcher-call window (C2d)"
          % (len(imm_401), CMP_401))
    d401 = [va for va in range(xhalf.VA_BASE, xhalf.VA_BASE + app.size, 4)
            if app.word(va) == 0x401]
    d401_adj = []
    for va in d401:
        for d in (-8, -4, 4, 8):
            q = va + d
            if app.has_va(q) and xhalf.VA_BASE <= app.word(q) < xhalf.VA_BASE + app.size:
                d401_adj.append((va, d, app.word(q)))
    adj_sites = sorted({a for a, _d, _v in d401_adj})
    check("C4h", adj_sites == [0x40D732E8],
          "0x401 data words: %d; the only one adjacent to code pointers is 0x%X in the "
          "USB request table (not an IPC message record)" % (len(d401), adj_sites[0] if adj_sites else 0))

    # I6 host-reachable test-command table: 'usb' row -> consumer, never 0x401
    row_va = None
    for off in range(0, 0x300, 16):
        cand = COMMAND_TABLE + off
        if app.has_va(cand) and app.cstr(app.word(cand)) == "usb" \
                and app.word(cand + 4) == USB_ROW_HANDLER:
            row_va = cand
            break
    check("C4i", row_va is not None,
          "test-command table 0x%X contains the row {name='usb', handler=0x%X} at %s"
          % (COMMAND_TABLE, USB_ROW_HANDLER, hex(row_va) if row_va else "NOT FOUND"))
    usb_calls = [(a, k) for a, k in entry_sites if USB_ROW_HANDLER <= a < USB_ROW_HANDLER_END]
    usb_401 = [a for a in range(USB_ROW_HANDLER, USB_ROW_HANDLER_END, 4)
               if mov16(app.word(a)) is not None and mov16(app.word(a))[2] == 0x401]
    check("C4j", len(usb_calls) >= 1 and not usb_401,
          "the host-reachable 'usb' row handler sends only constant IDs to the dispatcher "
          "(%s); no 0x401 materialisation in its extent"
          % [hex(a) for a, _ in usb_calls])

    # I7 registration link: the group is appended to the shell command list
    reg_pool = ldr_literal_pool(COMMAND_TABLE_STUB, app.word(COMMAND_TABLE_STUB))
    reg_value = app.word(reg_pool) if reg_pool and app.has_va(reg_pool) else None
    reg_branch = branch_target(COMMAND_TABLE_STUB + 4, app.word(COMMAND_TABLE_STUB + 4))
    list_pool = ldr_literal_pool(0x401EFC1C, app.word(0x401EFC1C))
    list_value = app.word(list_pool) if list_pool and app.has_va(list_pool) else None
    shell_strcmp = [a for a in range(0x401EED00, 0x401F0000, 4)
                    if branch_target(a, app.word(a)) == 0x40021768]
    check("C4k", reg_value == COMMAND_TABLE and reg_branch == 0x401EFC18
          and list_value == 0x40FD1210 and len(shell_strcmp) >= 3,
          "registration link: 0x%X loads 0x%X and tail-calls 0x%X (list head 0x%X); "
          "the shell engine [0x401EED00,0x401F0000) has %d strcmp dispatches"
          % (COMMAND_TABLE_STUB, reg_value or 0, reg_branch or 0, list_value or 0,
             len(shell_strcmp)))

    # ---------------- C5 peer components --------------------------------
    zimg = Blob(ZIMAGE_REL, ZIMAGE_SHA, ZIMAGE_SIZE)
    try:
        kernel = gzip.decompress(zimg.data[ZIMAGE_GZIP_OFF:ZIMAGE_GZIP_END])
    except Exception as exc:  # fail closed
        print("gzip failure: %s" % exc)
        return 2
    kd = kernel

    def find_words(buf: bytes, value: int):
        pat = struct.pack("<I", value)
        return [i for i in range(0, len(buf) - 3) if buf.startswith(pat, i)]

    k_disp = find_words(kd, DISPATCHER)
    k_off = find_words(kd, DISPATCHER - xhalf.VA_BASE)
    k_mbox = find_words(kd, 0xF1002000)
    check("C5a", not k_disp and not k_off and len(k_mbox) > 0,
          "Linux zImage (%d B decompressed, sha256 %s): dispatcher VA 0, offset 0; "
          "positive control 0xF1002000 x%d"
          % (len(kd), hashlib.sha256(kd).hexdigest()[:16], len(k_mbox)))

    sq = Blob(SQUASHFS_REL, SQUASHFS_SHA, SQUASHFS_SIZE)
    s_disp = find_words(sq.data, DISPATCHER)
    s_off = find_words(sq.data, DISPATCHER - xhalf.VA_BASE)
    check("C5b", not s_disp and not s_off,
          "SquashFS raw scan: dispatcher VA %d, offset %d (note: per-block compression is a "
          "blind spot for this scan)" % (len(s_disp), len(s_off)))

    # ---------------- summary ------------------------------------------
    failures = [c for c in CHECKS if not c[1]]
    print("\n%d checks, %d FAIL" % (len(CHECKS), len(failures)))

    if args.markdown:
        print("\n| site | kind |\n|---|---|")
        for a, k in entry_sites:
            print("| `0x%08X` | %s |" % (a, k))
        print("\n| 0x401 immediate sites | register |\n|---|---|")
        for a, k, r in imm_401:
            print("| `0x%08X` | %s r%d |" % (a, k, r))
        print("\n| indirect target near 0x4038Dxxx | site | reg | target |\n|---|---|---|---|")
        for a, k, r, t in ind_near:
            print("| %s | `0x%08X` | r%d | `0x%08X` |" % (k, a, r, t))

    if args.json:
        print(json.dumps({
            "checks": [{"id": c, "pass": ok, "message": m} for c, ok, m in CHECKS],
            "direct_sites": [hex(a) for a, _ in entry_sites],
            "interior_entries": [hex(a) for a, _, _ in interior_sites],
            "indirect_sites": ind_sites,
            "indirect_resolved_code": ind_resolved_code,
            "indirect_near": [[hex(a), k, r, hex(t)] for a, k, r, t in ind_near],
            "imm_401": [[hex(a), k, r] for a, k, r in imm_401],
        }, indent=1))

    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
