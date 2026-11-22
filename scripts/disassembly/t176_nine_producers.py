#!/usr/bin/env python3
"""T-176: arm membership of the non-boot 0xF2000000 stamp+post producers.

Read-only, deterministic, bounded.  Imports the shared slice/decoder library
(``scripts/analysis/xhalf.py``); it carries no firmware loader and no copy of
the A32 decoder.  ``xhalf.load_slice`` verifies the slice SHA-256 on load; a
mismatch aborts (exit 1), never an empty success.

Question checked here (report: research/disassembly/T-176-nine-producers-arm.md):

  C1  census      every aligned MOV/MVN-immediate that puts 0xF2000000 in r0,
                  and the queue-1 post it reaches (direct BL or a tail branch
                  into a block that BLs 0x4006F330).  Expect 12 = 1 boot +
                  11 non-boot (T-175's corrected count).
  C2  shape       per producer: the [+0x1008]=1 stamp (base 0x40E65950), the
                  first post (0xF00000A3 for the SetupMenu family), the
                  0xF2000000 post and the trailing 0x404741E4 call.
  C3  entry       per SetupMenu producer: containing handler, its single
                  static reference (the constructor's LDR-literal), the
                  constructor, the descriptor slot and base 0x413B7828.
                  FUN_405AEED8 has zero references of any form.
  C4  queue       the post helper pins queue 1; the queue layer fails closed on
                  a null handle; queue 1 is created only at 0x400DFE2C, whose
                  only caller is inside devInitPrimary's byte==0 branch.
  C5  consumer    pump 0x40402574 receives queue 1 and calls 0x40400D50; the
                  pump's only caller is the App_Main loop launched by the
                  byte==0-only "host" thread; the COLDDATA entry has exactly
                  one static reference and it is behind that chain.
  C6  arms        the byte==1 path leaves devInitPrimary before the host-init
                  block; its only added worker (the IsrCallback tick) has no
                  edge to the post helper, the pump, the dispatcher or the
                  producer handlers.
  C7  T-160       the byte==1 init set (T-160 @ 1d934af) contains none of the
                  producer/consumer nodes; appInit (sole byte==0 caller) alone
                  starts the OSD/UI thread.

Usage::

    python3 scripts/disassembly/t176_nine_producers.py
    python3 scripts/disassembly/t176_nine_producers.py --json

Address convention: ``va = 0x40000000 + file_offset`` (``xhalf.VA_BASE``,
PROVISIONAL; the physical load address is UNKNOWN).  Ranges are end-exclusive.
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ANALYSIS_DIR = os.path.join(os.path.dirname(SCRIPT_DIR), "analysis")
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402

# --------------------------------------------------------------------------- #
# Anchors
# --------------------------------------------------------------------------- #
MSG_START_MAIN = 0xF2000000     # the COLDDATA mode-set trigger message
MSG_UI_A3 = 0xF00000A3          # the UI transition message posted first
STATE_BASE = 0x40E65950         # +0x1008 state word
STATE_OFF = 0x1008
QUEUE_SEND = 0x4006993C         # low-level post
POST_HELPER = 0x4006F330        # pins queue 1 then calls QUEUE_SEND
RECV_HELPER = 0x4006F34C        # pins queue 1 then calls 0x40069A48
QUEUE_TABLE = 0x40E632C4        # [QUEUE_TABLE + 4*id + 0x4C] = handle
QUEUE1_HANDLE = QUEUE_TABLE + 4 * 1 + 0x4C
QUEUE_CREATE = 0x40069844
QUEUE1_CREATE_SITE = 0x400DFE2C
HOST_INIT = 0x400DFE10
DEVINIT = 0x4001CD00
DEVINIT_BYTE0_TARGET = 0x4001CDFC
PUMP = 0x40402574
CENTRAL_DISPATCH = 0x40400D50
SOURCE_ROUTER = 0x404DB31C
UI_DISPATCH = 0x404D51B0
COLDDATA_ENTRY = 0x40517B18
COLDDATA_REF = 0x404D55B0
STATUS_CALL = 0x404741E4        # post-transition UI helper
OSD_CREATOR = 0x400F8624
APP_INIT = 0x400F86F4
MENU_DESC_BASE = 0x413B7828     # RAM menu-descriptor array (beyond the slice)
MOUNT_TICK_LO, MOUNT_TICK_HI = 0x40407398, 0x404076BC
T160_BYTE1_SET = {              # T-160 @ 1d934af, byte==1 arm additions
    0x4001C918: "disk enumeration", 0x4067D3D8: "debug-command registry",
    0x40124A38: "power/charger", 0x40124B74: "power/charger (arg 0x10)",
    0x404077A8: "IsrCallback thread + 100 ms timer", 0x401EFC90: "cmdTaskInit",
}
T160_BOTH_ARMS = {              # T-160 common pre-block / both-arm services
    0x4000E2E8: "console uartInit", 0x4000FD40: "VFS init + /RAM mount",
    0x4001CD00: "devInitPrimary", 0x40022778: "ampIpcInit",
}

RESULT: list[dict] = []


def record(claim: str, ok: bool, detail: str) -> None:
    RESULT.append({"claim": claim, "status": "PASS" if ok else "FAIL", "detail": detail})
    print("[%s] %-10s %s" % ("PASS" if ok else "FAIL", claim, detail))


# --------------------------------------------------------------------------- #
# Independent A32 decoders (raw masks; every one has a positive control in C0)
# --------------------------------------------------------------------------- #
def sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def branch_target(word: int, va: int) -> int | None:
    """A32 B/BL/BLX(immediate) target, else None."""
    cond = (word >> 28) & 0xF
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if cond == 0xF:
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 0x1) << 1)
    else:
        imm26 = (word & 0xFFFFFF) << 2
    return (va + 8 + sext(imm26, 26)) & 0xFFFFFFFF


def is_control_branch(word: int) -> bool:
    """Conditional/unconditional B (link bit clear); BL/BLX are calls."""
    cond = (word >> 28) & 0xF
    return cond != 0xF and ((word >> 25) & 0x7) == 0x5 and ((word >> 24) & 0x1) == 0


def mov_imm_value(word: int) -> tuple[int, int] | None:
    """(opcode, value) for A32 MOV/MVN immediate, else None. opcode 13=MOV, 15=MVN."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0:
        return None
    if ((word >> 25) & 0x1) != 1:
        return None
    op = (word >> 21) & 0xF
    if op not in (0xD, 0xF):
        return None
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    value = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    if op == 0xF:
        value ^= 0xFFFFFFFF
    return op, value


def mov_imm_rd(word: int) -> int:
    return (word >> 12) & 0xF


def strh_reg_fields(word: int) -> tuple[int, int, int] | None:
    """(Rt, Rn, Rm) for A32 STRH (register offset), else None."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 25) & 0x7) != 0:
        return None
    if ((word >> 22) & 0x1) != 0:       # I: register offset only (I=0)
        return None
    if ((word >> 24) & 0x1) != 1:       # P
        return None
    if ((word >> 21) & 0x1) != 0:       # W
        return None
    if ((word >> 20) & 0x1) != 0:       # L (store only)
        return None
    if ((word >> 8) & 0xF) != 0:        # imm4H must be 0 for the register form
        return None
    rm = word & 0xF
    if rm == 0xF:
        return None
    return (word >> 12) & 0xF, (word >> 16) & 0xF, rm


class S:
    def __init__(self) -> None:
        self.slice = xhalf.load_slice("app")
        self.blob = self.slice.read(0, self.slice.size)
        self.nwords = len(self.blob) // 4
        self.words = struct.unpack_from("<%dI" % self.nwords, self.blob)
        self.index = xhalf.FunctionIndex()

    def w(self, va: int) -> int:
        return self.words[(va - 0x40000000) // 4]

    def func_of(self, va: int) -> dict | None:
        return self.index.by_addr(va)

    def branches_to(self, target: int) -> list[int]:
        out = []
        for i, word in enumerate(self.words):
            if branch_target(word, 0x40000000 + i * 4) == target:
                out.append(0x40000000 + i * 4)
        return out

    def raw_sites(self, value: int) -> list[int]:
        needle = struct.pack("<I", value)
        out, pos = [], -1
        while True:
            pos = self.blob.find(needle, pos + 1)
            if pos < 0:
                return out
            out.append(0x40000000 + pos)

    def ldr_literal(self, va: int) -> tuple[int, int, int] | None:
        """(Rt, pool_va, pool_value) for an LDR-literal word, else None."""
        word = self.w(va)
        if ((word >> 28) & 0xF) == 0xF or ((word >> 26) & 0x3) != 1:
            return None
        if (word >> 25) & 1 or (word >> 22) & 1 or (word >> 21) & 1:
            return None
        if not ((word >> 24) & 1) or not ((word >> 20) & 1) or ((word >> 16) & 0xF) != 0xF:
            return None
        imm = word & 0xFFF
        pool = va + 8 + (imm if (word >> 23) & 1 else -imm)
        off = pool - 0x40000000
        if not (0 <= off + 4 <= self.slice.size):
            return None
        return (word >> 12) & 0xF, pool, struct.unpack_from("<I", self.blob, off)[0]

    def str_at(self, va: int, width: int = 48) -> str:
        off = va - 0x40000000
        if not (0 <= off < self.slice.size):
            return ""
        chunk = self.blob[off:off + width].split(b"\0")[0]
        if len(chunk) >= 4 and all(32 <= c < 127 or c in (9, 10, 13) for c in chunk):
            return chunk.decode("latin1")
        return ""

    def ldr_literal_refs_local(self, value: int) -> list[dict]:
        """LDR-literal sites whose pool word equals ``value`` (site/pool/rt)."""
        out = []
        for i, word in enumerate(self.words):
            va = 0x40000000 + i * 4
            lit = self.ldr_literal(va)
            if lit and lit[2] == value:
                out.append({"site": va, "pool": lit[1], "rt": lit[0]})
        return out

    def movw_imm16(self, va: int) -> tuple[int, int] | None:
        d = self.slice.decode_word(va)
        if d.kind in ("movw", "movt") and d.imm16 is not None:
            return d.kind, d.imm16
        return None


# --------------------------------------------------------------------------- #
# C0 — provenance and decoder controls
# --------------------------------------------------------------------------- #
def check_controls(s: S) -> None:
    ctrl = branch_target(s.w(0x40401264), 0x40401264)
    xh = s.slice.decode_word(0x40401264)
    record("T176-C0a", ctrl == 0x40517454 and xh.kind == "bl" and xh.target == ctrl,
           "branch-decoder control 0x40401264 -> 0x%08X (mask) / 0x%08X (xhalf)"
           % (ctrl or 0, xh.target))

    m = mov_imm_value(s.w(0x4047AC5C))
    record("T176-C0b", m == (0xD, MSG_START_MAIN),
           "MOV-imm decoder control 0x4047AC5C word 0x%08X -> %s"
           % (s.w(0x4047AC5C), hex(m[1]) if m else None))

    st = strh_reg_fields(0xE18250B3)   # strh r5,[r2,r3] at 0x4047AC44
    record("T176-C0c", st == (5, 2, 3),
           "STRH(register) decoder control 0xE18250B3 -> (Rt,Rn,Rm)=%s" % (st,))

    hashed = s.slice.sha256 == \
        "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
    record("T176-C0d", hashed and s.slice.is_verified,
           "slice sha256 %s verified=%s size=%d"
           % (s.slice.sha256, s.slice.is_verified, s.slice.size))


# --------------------------------------------------------------------------- #
# C1 — producer census
# --------------------------------------------------------------------------- #
def producer_census(s: S) -> list[dict]:
    """Every aligned MOV/MVN-imm r0 == 0xF2000000, with its resolved post."""
    sites = []
    for i, word in enumerate(s.words):
        va = 0x40000000 + i * 4
        m = mov_imm_value(word)
        if m is None or m[1] != MSG_START_MAIN or mov_imm_rd(word) != 0:
            continue
        post = None
        for k in range(1, 10):
            site = va + 4 * k
            t = branch_target(s.w(site), site)
            if t == POST_HELPER:
                post = (site, "direct BL", None)
                break
            if t is not None and 0x40000000 <= t < 0x40000000 + s.slice.size:
                for j in range(0, 10):
                    if branch_target(s.w(t + 4 * j), t + 4 * j) == POST_HELPER:
                        post = (t + 4 * j, "tail branch 0x%08X" % t, t)
                        break
            if post:
                break
        sites.append({"va": va, "cond": (word >> 28) & 0xF,
                      "post": post[0] if post else None,
                      "via": post[1] if post else None,
                      "func": (_f := s.func_of(va)) and _f["va"],
                      "strings": (_f or {}).get("strings") or []})
    return sites


def check_census(s: S) -> list[dict]:
    sites = producer_census(s)
    va_set = sorted(x["va"] for x in sites)
    expected = [0x4047AC5C, 0x4047EE30, 0x4047F1D4, 0x4047F42C, 0x4047FC10,
                0x404801E4, 0x4048062C, 0x404827D8, 0x4048321C, 0x4048337C,
                0x4051790C, 0x405AF0B4]
    record("T176-C1a", va_set == sorted(expected),
           "MOV-imm 0xF2000000 r0 sites: %d -> %s"
           % (len(va_set), [hex(x) for x in va_set]))
    all_post = all(x["post"] is not None for x in sites)
    record("T176-C1b", all_post,
           "every site's 0xF2000000 reaches BL 0x%08X: %s"
           % (POST_HELPER, "yes" if all_post else
              [hex(x["va"]) for x in sites if not x["post"]]))

    boot = [x for x in sites if x["va"] == 0x4051790C]
    nonboot = [x for x in sites if x["va"] != 0x4051790C]
    record("T176-C1c", len(boot) == 1 and s.func_of(0x4051790C)["va"] == 0x40517454,
           "boot-chain producer 0x4051790C is inside ProcessPowerOnEvent "
           "[0x40517454,0x40517998) (as %s); 1 site"
           % ("direct BL" if boot else "missing"))
    record("T176-C1d", len(nonboot) == 11,
           "non-boot producers: %d (10 pre-stamp SetupMenu + 1 post-stamp media "
           "handler expected)" % len(nonboot))
    for x in nonboot:
        print("        %08X cond=%X func=%08X post=%08X via=%s %r"
              % (x["va"], x["cond"], x["func"] or 0, x["post"] or 0, x["via"],
                 (x["strings"] or [""])[0][:60]))
    return sites


# --------------------------------------------------------------------------- #
# C2 — per-producer shape
# --------------------------------------------------------------------------- #
def head_event_constants(s: S, func: int | None, window: int = 0x80) -> set[int]:
    """Constants compared against the event register in a handler's head.

    A light symbolic walk keeps the set of registers known to hold the incoming
    event id (r0, plus a plain ``mov rX,r0`` copy) and records every CMP whose
    left operand is one of them.  A register overwritten by a ``sub``/``add``/
    ``ldr`` stops being an event register, so derived-index range tests such as
    ``sub r4,r0,#0xF0000001 ; cmp r4,#8`` are not reported as event ids.
    """
    out: set[int] = set()
    if func is None:
        return out
    event_regs = {0}
    for va in range(func, func + window, 4):
        w = s.w(va)
        dp = ((w >> 28) & 0xF) != 0xF and ((w >> 26) & 0x3) == 0
        op = (w >> 21) & 0xF
        rn = (w >> 16) & 0xF
        rd = (w >> 12) & 0xF
        rm = w & 0xF
        if dp and op == 0xA and rd == 0:
            # CMP (Rd field is 0 by encoding): left operand is Rn
            if rn in event_regs:
                if (w >> 25) & 1:                       # immediate
                    imm8 = w & 0xFF
                    rot = ((w >> 8) & 0xF) * 2
                    out.add(((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF
                            if rot else imm8)
                elif rm != 0xF:
                    lit = s.ldr_literal(va - 4)
                    if lit and lit[0] == rm:
                        out.add(lit[2])
            continue
        # event-register copy: mov rX,r0 (register form, no shift)
        if dp and op == 0xD and not ((w >> 25) & 1) and rn == 0 and rm == 0 \
                and ((w >> 4) & 0xFF) == 0:
            event_regs.add(rd)
            continue
        # any other write to a register kills its event status
        if dp and rd != 0xF and op not in (0x8, 0x9, 0xA, 0xB):
            event_regs.discard(rd)
        elif ((w >> 27) & 0x1F) in (0x0C, 0x0D, 0x1C, 0x1D) and ((w >> 20) & 1):
            event_regs.discard(rd)                      # LDR/LDRB/word
        elif ((w >> 24) & 0xF) == 0x3 and ((w >> 20) & 0xF) in (0, 4):
            event_regs.discard(rd)                      # MOVW/MOVT
    return out


def find_mov1(s: S, before: int, reg: int, span: int = 16) -> int | None:
    for k in range(1, span + 1):
        va = before - 4 * k
        m = mov_imm_value(s.w(va))
        if m and m[1] == 1 and mov_imm_rd(s.w(va)) == reg:
            return va
    return None


def find_base_ldr(s: S, before: int, reg: int, span: int = 24) -> tuple[int, int] | None:
    for k in range(1, span + 1):
        va = before - 4 * k
        lit = s.ldr_literal(va)
        if lit and lit[0] == reg:
            return va, lit[2]
    return None


def find_stamp(s: S, site: int) -> dict | None:
    """Locate the [+0x1008]=1 stamp near a producer and the 0xF00000A3 post."""
    for delta in range(-0x48, 0x44, 4):
        va = site + delta
        mw = s.movw_imm16(va)
        if not mw or mw[0] != "movw" or mw[1] != STATE_OFF:
            continue
        for k in range(1, 7):
            st_va = va + 4 * k
            fields = strh_reg_fields(s.w(st_va))
            if not fields:
                continue
            rt, rn, rm = fields
            mx = s.movw_imm16(va)
            if rm != (mx and s.slice.decode_word(va).rd):
                continue
            v1 = find_mov1(s, st_va, rt)
            base = find_base_ldr(s, st_va, rn)
            if v1 is None or base is None or base[1] != STATE_BASE:
                continue
            return {"stamp": st_va, "movw": va, "value_mov": v1,
                    "base_load": base[0], "before": st_va < site}
    return None


def find_first_post(s: S, site: int) -> dict | None:
    """The 0xF00000A3 post that precedes the 0xF2000000 post in the family."""
    for delta in range(-0x60, 0x8, 4):
        va = site + delta
        lit = s.ldr_literal(va)
        if not lit or lit[0] != 0 or lit[2] != MSG_UI_A3:
            continue
        for k in range(1, 7):
            t = branch_target(s.w(va + 4 * k), va + 4 * k)
            if t == POST_HELPER:
                return {"id_load": va, "post": va + 4 * k}
    return None


def check_shape(s: S, sites: list[dict]) -> None:
    for x in sites:
        if x["va"] == 0x4051790C:
            continue        # boot producer shape is T-173/T-175-validated
        stamp = find_stamp(s, x["va"])
        record("T176-C2a-%08X" % x["va"], stamp is not None,
               "0x%08X stamp: %s" % (x["va"], "none found" if not stamp else
               "%s at 0x%08X (movw 0x%08X, base 0x%08X) -> %s the mov"
               % (("strh #1,[0x%08X+0x1008]" % STATE_BASE), stamp["stamp"],
                  stamp["movw"], STATE_BASE,
                  "before" if stamp["before"] else "AFTER")))
        if x["va"] == 0x405AF0B4:
            continue        # conditional post-stamp site: shape checked below
        first = find_first_post(s, x["va"])
        record("T176-C2b-%08X" % x["va"], first is not None,
               "0x%08X first post 0xF00000A3: %s" % (x["va"],
               "none found" if not first else
               "ldr 0x%08X -> post 0x%08X" % (first["id_load"], first["post"])))

    # the shared Language tail: second path branches into the same post block
    tail = branch_target(s.w(0x40483384), 0x40483384)
    record("T176-C2c", tail == 0x40483224
           and branch_target(s.w(0x4048322C), 0x4048322C) == POST_HELPER,
           "0x4048337C mov r0,#0xF2000000 then b 0x%08X, whose block BLs the "
           "post helper at 0x4048322C" % (tail or 0))

    # the post-stamp site: moveq + post + stamp after
    m = mov_imm_value(s.w(0x405AF0B4))
    beq = s.w(0x405AF0B8)
    record("T176-C2d", m == (0xD, MSG_START_MAIN) and ((s.w(0x405AF0B4) >> 28) & 0xF) == 0
           and ((beq >> 28) & 0xF) == 0x0 and branch_target(beq, 0x405AF0B8) == 0x405AF0D0,
           "0x405AF0B4 moveq r0,#0xF2000000; 0x405AF0B8 beq 0x405AF0D0; the post "
           "is at 0x405AF0D8 and the stamp at 0x405AF0E8 follows it")
    record("T176-C2e", branch_target(s.w(0x405AF0D8), 0x405AF0D8) == POST_HELPER
           and s.w(0x405AF0E4) == 0xE3013008 and strh_reg_fields(s.w(0x405AF0E8)) is not None,
           "conditional site: BL 0x%08X at 0x405AF0D8; movw #0x1008 at 0x405AF0E4; "
           "strh at 0x405AF0E8 (post-then-stamp)" % POST_HELPER)

    # every producer handler dispatches on the high UI-message namespace
    for func in sorted({x["func"] for x in sites if x["va"] not in (0x4051790C,)}):
        consts = head_event_constants(s, func)
        record("T176-C2f-%08X" % func, bool(consts) and all(c >= 0xF0000000 for c in consts),
               "handler 0x%08X head compares r0 against %s (UI message/key "
               "namespace; all >= 0xF0000000)" % (func, [hex(c) for c in sorted(consts)]))


# --------------------------------------------------------------------------- #
# C3 — registration / entry references
# --------------------------------------------------------------------------- #
def check_registration(s: S, sites: list[dict]) -> None:
    handlers = {}
    for x in sites:
        if x["va"] == 0x4051790C or x["va"] == 0x405AF0B4:
            continue
        handlers.setdefault(x["func"], []).append(x["va"])

    for func, va_list in sorted(handlers.items()):
        refs = s.ldr_literal_refs_local(func)
        record("T176-C3a-%08X" % func, len(refs) == 1,
               "handler 0x%08X (%r) LDR-literal references: %s"
               % (func, (s.func_of(func) or {}).get("strings", [""])[:1],
                  [(hex(r["site"]), hex(r["pool"])) for r in refs]))
        if len(refs) == 1:
            site = refs[0]["site"]
            ctor = s.func_of(site)
            slot = None
            for k in range(1, 5):
                w = s.w(site + 4 * k)
                # str r3,[r4,#imm]  (Rt=3, Rn=4)
                if ((w >> 26) & 0x3) == 1 and (w >> 20) & 1 == 0 and \
                        ((w >> 16) & 0xF) == 4 and ((w >> 12) & 0xF) == 3:
                    slot = w & 0xFFF
                    break
            base = None
            for k in range(1, 12):
                lit = s.ldr_literal(ctor["va"] + 4 * k) if ctor else None
                if lit and lit[0] == 4:
                    base = lit[2]
                    break
            record("T176-C3b-%08X" % func,
                   ctor is not None and slot is not None and base == MENU_DESC_BASE,
                   "0x%08X loaded once by 0x%08X in ctor 0x%08X %r; stored to "
                   "[0x%08X+0x%X]"
                   % (func, site, ctor["va"] if ctor else 0,
                      (ctor or {}).get("strings", [""])[:1],
                      base or 0, slot or 0))

    # no direct branch into any handler or the media handler
    bad = []
    for func in list(handlers) + [0x405AEED8]:
        for site in s.branches_to(func):
            bad.append((func, site))
    record("T176-C3c", bad == [],
           "direct B/BL/BLX(imm) callers of the 10 producer handlers: %s"
           % [hex(x[1]) for x in bad])

    # FUN_405AEED8 has no reference of any form
    media = 0x405AEED8
    raw = s.raw_sites(media) + s.raw_sites(media | 1)
    adr = 0
    pairs = 0
    for i, word in enumerate(s.words):
        va = 0x40000000 + i * 4
        if ((word >> 28) & 0xF) == 0xF:
            continue
        # ADR: add/sub Rd,pc,#imm
        if ((word >> 25) & 0x7) == 0x4 and ((word >> 16) & 0xF) == 0xF:
            imm = word & 0xFFF
            t = (va + 8 + (imm if (word >> 22) & 1 else -imm)) & 0xFFFFFFFF
            if t == media:
                adr += 1
        d = s.slice.decode_word(va)
        if d.kind in ("movw", "movt") and d.pair_value == media:
            pairs += 1
    record("T176-C3d", not s.branches_to(media) and raw == [] and adr == 0 and pairs == 0,
           "FUN_405AEED8 references: branches=%s raw=%s adr=%d movw/movt=%d "
           "(entry mechanism out of slice)"
           % ([hex(x) for x in s.branches_to(media)], [hex(x) for x in raw], adr, pairs))

    # constructors are entered from the SetupMenu module OR from the COLDDATA
    # dispatcher's own case bodies 19..26 (the registration path)
    ctors = {0x4047EB74, 0x4047EF58, 0x4047F950, 0x4047FF68, 0x4048035C,
             0x40482318, 0x40482D6C, 0x40484374}
    outside, in_menu, in_disp, shell = [], 0, [], []
    for c in ctors:
        for x in s.branches_to(c):
            if 0x4047A000 <= x < 0x4049A000:
                in_menu += 1
            elif 0x40517B18 <= x < 0x40518588:
                in_disp.append((c, x))
            else:
                shell.append((c, x))
    record("T176-C3f", [x for _, x in shell] == [0x4068243C] and len(in_disp) == 8,
           "constructor callers: %d inside the SetupMenu module, %d inside the "
           "COLDDATA dispatcher body, other=%s"
           % (in_menu, len(in_disp),
              [(hex(a), hex(b)) for a, b in shell]))

    # map each constructor to the dispatcher case (jump table slot) that calls it
    slots = [s.w(0x40517B2C + 4 * i) for i in range(36)]
    mapping = {}
    for c, site in in_disp:
        body = max(v for v in set(slots) if v <= site)
        idxs = [i for i, v in enumerate(slots) if v == body]
        mapping[c] = (idxs, site, body)
    idx_set = sorted(i for idxs, _, _ in mapping.values() for i in idxs)
    record("T176-C3g", idx_set == list(range(19, 27)) and len(mapping) == 8,
           "registration cases: %s -> messages %s"
           % (idx_set, [hex(MSG_START_MAIN + i) for i in idx_set]))
    for c, (idxs, site, body) in sorted(mapping.items(), key=lambda kv: kv[1][0]):
        print("        case %s (%s) body 0x%08X: BL 0x%08X ctor 0x%08X %r"
              % (idxs, [hex(MSG_START_MAIN + i) for i in idxs], body, site, c,
                 (s.func_of(c) or {}).get("strings", [""])[:1]))

    # each of the nine handlers appears exactly once as a 32-bit word
    single = all(len(s.raw_sites(f)) == 1 for f in handlers)
    record("T176-C3e", single,
           "each SetupMenu handler entry occurs exactly once as a 32-bit word "
           "(its constructor's pool slot): %s"
           % {hex(f): [hex(x) for x in s.raw_sites(f)] for f in sorted(handlers)})


# --------------------------------------------------------------------------- #
# C4 — queue semantics
# --------------------------------------------------------------------------- #
def check_queue(s: S) -> None:
    record("T176-C4a", s.w(0x4006F33C) == 0xE3A00001
           and branch_target(s.w(0x4006F340), 0x4006F340) == QUEUE_SEND,
           "post helper 0x%08X: 0x4006F33C mov r0,#1 (queue 1) then BL 0x%08X"
           % (POST_HELPER, QUEUE_SEND))

    # 0x4006993C: r7 = [table + 4*id + 0x4c]; cmp r1,#0 / cmpne r7,#0 ;
    # moveq r0,#1 ; beq error
    words = [s.w(0x40069940 + 4 * k) for k in range(12)]
    ok = (words[0] == 0xE59F30F4                       # ldr r3,=<table>
          and words[1] == 0xE24DD02C                   # sub sp,sp,#0x2c
          and words[2] == 0xE0832100                   # add r2,r3,r0,lsl #2
          and words[3] == 0xE592704C                   # ldr r7,[r2,#0x4c]
          and words[5] == 0xE3520024                   # cmp r2,#0x24
          and words[6] == 0xE1A06000                   # mov r6,r0
          and words[7] == 0xE1A04001                   # mov r4,r1
          and s.w(0x40069964) == 0xE3510000            # cmp r1,#0
          and s.w(0x40069968) == 0x13570000            # cmpne r7,#0
          and s.w(0x4006996C) == 0x13A00000            # movne r0,#0
          and s.w(0x40069970) == 0x03A00001            # moveq r0,#1
          and branch_target(s.w(0x40069974), 0x40069974) == 0x40069A2C)
    record("T176-C4b", ok,
           "queue layer 0x%08X: handle = [0x%08X + 4*id + 0x4C]; a null handle "
           "takes the error return at 0x40069A2C (no enqueue)"
           % (QUEUE_SEND, QUEUE_TABLE))

    record("T176-C4c", QUEUE1_HANDLE == 0x40E63314 and QUEUE1_HANDLE >= 0x40E38400,
           "queue-1 handle slot 0x%08X is beyond the image end 0x40E38400 (BSS, "
           "zero until created)" % QUEUE1_HANDLE)

    # queue create wrapper writes the handle slot
    ok_create = (s.w(0x400698E0) == 0xE0834104       # add r4,r3,r4,lsl #2
                 and s.w(0x400698E4) == 0xE584004C   # str r0,[r4,#0x4c]
                 and s.w(0x400698F0) == QUEUE_TABLE)
    record("T176-C4d", ok_create,
           "0x%08X stores the created handle to [0x%08X + 4*id + 0x4C]"
           % (QUEUE_CREATE, QUEUE_TABLE))

    sites = s.branches_to(QUEUE_CREATE)
    literal_ids = {}
    for site in sites:
        val = None
        for k in range(1, 9):
            w = s.w(site - 4 * k)
            m = mov_imm_value(w)
            if m and mov_imm_rd(w) == 0:
                val = m[1]
                break
        literal_ids[site] = val
    ones = [site for site, val in literal_ids.items() if val == 1]
    record("T176-C4e", ones == [QUEUE1_CREATE_SITE],
           "create-queue call sites with a literal r0==1: %s (of %d call sites; "
           "the rest pass 14/24/25/26/30/37 or a memory value)"
           % ([hex(x) for x in ones], len(sites)))

    callers = s.branches_to(HOST_INIT)
    record("T176-C4f", callers == [0x4001CE9C],
           "host-init 0x%08X (creates queue 1 at 0x400DFE2C, posts msg 0x10, "
           "creates the \"host\" thread) has callers %s"
           % (HOST_INIT, [hex(x) for x in callers]))


# --------------------------------------------------------------------------- #
# C5 — consumer chain
# --------------------------------------------------------------------------- #
def check_consumer(s: S) -> None:
    record("T176-C5a", branch_target(s.w(0x4040259C), 0x4040259C) == RECV_HELPER
           and branch_target(s.w(0x404025F8), 0x404025F8) == CENTRAL_DISPATCH,
           "pump 0x%08X receives queue 1 (0x4040259C -> 0x%08X) and calls the "
           "central dispatcher (0x404025F8 -> 0x%08X)"
           % (PUMP, RECV_HELPER, CENTRAL_DISPATCH))

    entry = s.ldr_literal(0x400DFE58)     # r2 = thread entry
    name = s.ldr_literal(0x400DFE60)      # r0 = task name
    entry_refs = s.raw_sites(0x400DFD78)
    record("T176-C5b", entry is not None and entry[2] == 0x400DFD78
           and name is not None and s.str_at(name[2]).startswith("host")
           and branch_target(s.w(0x400DFE64), 0x400DFE64) == 0x4000C420
           and entry_refs == [0x400DFE80],
           "host-init 0x400DFE60 creates a thread: name %r (0x%08X), entry "
           "0x400DFD78 (0x400DFE58, the only word reference in the slice), args "
           "on the stack" % (s.str_at(name[2]) if name else "",
                             name[2] if name else 0))

    pump_callers = s.branches_to(PUMP)
    record("T176-C5c", pump_callers == [0x400DEFD0],
           "pump callers: %s (the App_Main loop)" % [hex(x) for x in pump_callers])

    record("T176-C5d", branch_target(s.w(0x400DFDAC), 0x400DFDAC) == 0x40207B60
           and branch_target(s.w(0x40207B68), 0x40207B68) == 0x400DEC84,
           "launcher 0x400DFD78 -> 0x40207B60 -> App_Main 0x400DEC84")

    # central dispatcher callers: all except the pump pass a fixed non-trigger id
    callers = s.branches_to(CENTRAL_DISPATCH)
    others = [c for c in callers if c != 0x404025F8]
    resolved = {}
    for site in others:
        val = None
        for k in range(1, 8):
            lit = s.ldr_literal(site - 4 * k)
            if lit and lit[0] == 0:
                val = lit[2]
                break
        resolved[site] = val
    record("T176-C5e", others and all(v is not None and v != MSG_START_MAIN
                                      for v in resolved.values()),
           "central-dispatcher 0x%08X callers: pump + %s (none passes 0x%08X)"
           % (CENTRAL_DISPATCH,
              {hex(k): (hex(v) if v else None) for k, v in resolved.items()},
              MSG_START_MAIN))

    router_callers = s.branches_to(SOURCE_ROUTER)
    ui_callers = s.branches_to(UI_DISPATCH)
    col_refs = s.branches_to(COLDDATA_ENTRY)
    record("T176-C5f", router_callers == [0x404024E0, 0x404024F0]
           and ui_callers == [0x404DB398] and col_refs == [COLDDATA_REF],
           "router callers %s (both in the dispatcher default path); UI "
           "dispatcher caller %s; COLDDATA entry reference %s"
           % ([hex(x) for x in router_callers], [hex(x) for x in ui_callers],
              [hex(x) for x in col_refs]))


# --------------------------------------------------------------------------- #
# C6 — arm split and the mount arm's worker
# --------------------------------------------------------------------------- #
def check_arms(s: S) -> None:
    branch = branch_target(s.w(0x4001CDA4), 0x4001CDA4)
    record("T176-C6a", branch == DEVINIT_BYTE0_TARGET,
           "devInitPrimary 0x4001CDA4 beq 0x%08X (byte[0x40E4AE5D]==0 -> the "
           "host-init block)" % (branch or 0))

    bypass = []
    for va in range(DEVINIT, 0x4001CEB8, 4):
        t = branch_target(s.w(va), va)
        if t is not None and va < 0x4001CE9C < t < 0x4001CEB8:
            bypass.append((va, t))
    record("T176-C6b", bypass == [],
           "no branch inside devInitPrimary jumps over the host-init call at "
           "0x4001CE9C: %s" % [hex(a) for a, _ in bypass])

    tail = branch_target(s.w(0x4001CDF8), 0x4001CDF8)
    record("T176-C6c", tail == 0x404077A8,
           "byte!=0 path tail-calls 0x%08X at 0x4001CDF8, leaving "
           "devInitPrimary before the host-init block" % (tail or 0))

    targets = set()
    for va in range(MOUNT_TICK_LO, MOUNT_TICK_HI, 4):
        t = branch_target(s.w(va), va)
        if t is not None:
            targets.add(t)
    forbidden = {POST_HELPER, RECV_HELPER, PUMP, CENTRAL_DISPATCH,
                 SOURCE_ROUTER, UI_DISPATCH, COLDDATA_ENTRY, QUEUE_SEND}
    hits = sorted(targets & forbidden)
    record("T176-C6d", hits == [],
           "mount-arm worker [0x%08X,0x%08X): %d branch targets, none to the "
           "post/receive helper, pump, dispatcher, router, UI dispatcher or "
           "COLDDATA: %s" % (MOUNT_TICK_LO, MOUNT_TICK_HI, len(targets),
                             [hex(x) for x in hits]))


# --------------------------------------------------------------------------- #
# C7 — T-160 byte==1 intersection
# --------------------------------------------------------------------------- #
def check_t160(s: S) -> None:
    app_callers = s.branches_to(APP_INIT)
    record("T176-C7a", app_callers == [0x40003700]
           and 0x4000361C <= 0x40003700 < 0x40003740,
           "appInit 0x%08X sole caller %s, inside the byte==0 block "
           "[0x4000361C,0x40003740)" % (APP_INIT, [hex(x) for x in app_callers]))

    osd_callers = s.branches_to(OSD_CREATOR)
    record("T176-C7b", osd_callers == [0x400F8710],
           "OSD/UI thread creator 0x%08X (entry 0x400F83C0, name "
           "\"__gogoOsd\"/\"GoGoOsd_Thr\") is called only from inside appInit "
           "at %s" % (OSD_CREATOR, [hex(x) for x in osd_callers]))

    # no byte==1 service is a producer handler / constructor / consumer node
    producers = {0x4047AA98, 0x4047EC4C, 0x4047F038, 0x4047F278, 0x4047FAAC,
                 0x4048004C, 0x4048043C, 0x4048259C, 0x40483048, 0x405AEED8,
                 0x400DFE10, PUMP, CENTRAL_DISPATCH, SOURCE_ROUTER, UI_DISPATCH,
                 COLDDATA_ENTRY, POST_HELPER, RECV_HELPER, QUEUE_CREATE}
    overlap = sorted(set(T160_BYTE1_SET) & producers)
    record("T176-C7c", overlap == [],
           "T-160 byte==1 init set %s contains no producer/consumer node: %s"
           % ({hex(k): v for k, v in T160_BYTE1_SET.items()}, [hex(x) for x in overlap]))

    # lexical censuses over the two byte==1 code paths this task must exclude
    forbidden = producers | {0x4047EB74, 0x4047EF58, 0x4047F950, 0x4047FF68,
                             0x4048035C, 0x40482318, 0x40482D6C, 0x40484374}
    bad = []
    for va in range(0x4001CDA8, 0x4001CDFC, 4):
        t = branch_target(s.w(va), va)
        if t in forbidden:
            bad.append((va, t))
    record("T176-C7d", bad == [],
           "the byte==1 devInitPrimary tail block [0x4001CDA8,0x4001CDFC) has "
           "no edge to a producer handler/constructor/post/pump/dispatcher: %s"
           % [hex(x[1]) for x in bad])
    record("T176-C7e", not (set(T160_BYTE1_SET) | set(T160_BOTH_ARMS)) & forbidden,
           "T-160's byte==1 and both-arm service entries are disjoint from all "
           "eleven producer nodes and the consumer chain")


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    s = S()
    header = {"artifact": s.slice.name, "sha256": s.slice.sha256,
              "size": s.slice.size, "verified": s.slice.is_verified}
    print("# slice %s  %d B  sha256 %s  verified=%s"
          % (s.slice.name, s.slice.size, s.slice.sha256, s.slice.is_verified))

    check_controls(s)
    sites = check_census(s)
    check_shape(s, sites)
    check_registration(s, sites)
    check_queue(s)
    check_consumer(s)
    check_arms(s)
    check_t160(s)

    failed = [r for r in RESULT if r["status"] == "FAIL"]
    print("\n%d checks, %d FAIL" % (len(RESULT), len(failed)))
    if args.json:
        print(json.dumps({"header": header, "results": RESULT}, indent=1))
    s.slice.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
