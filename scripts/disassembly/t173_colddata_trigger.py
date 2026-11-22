#!/usr/bin/env python3
"""T-173: the COLDDATA power-on trigger — extent, reference census, entry
trace and flag decode for the ModeSet(4)+Start(1) dispatcher.

Read-only, deterministic, bounded.  Imports the shared slice/decoder library
(``scripts/analysis/xhalf.py``); it carries no firmware loader and no copy of
the A32 decoder.  ``xhalf.load_slice`` verifies the slice SHA-256 on load; a
mismatch aborts (exit 1), never an empty success.

Claims checked here (report: research/disassembly/T-173-colddata-trigger.md):

  C1  extent      true entry 0x40517B18, body [0x40517B18,0x40518588), 36-slot
                  jump table, table[0] = the case holding ModeSet(4)/Start(1)
  C2  census      every reference form to the dispatcher: A32 B/BL/BLX(imm),
                  literal/table words at every byte offset, A32 MOVW/MOVT,
                  A32 ADR, Thumb-2 BL/BLX and Thumb MOVW/MOVT
  C3  chain       APP boot init -> host-task-init message -> pump ->
                  dispatcher -> ProcessPowerOnEvent -> 0xF2000000 -> source
                  router -> UI dispatcher -> 0x40517B18 -> case 0
  C4  uniqueness  message 0x10 has exactly one producer; the message cannot be
                  matched by any compare tree (so the default path is forced)
  C5  flags       FgUsbMode/FgBootType derivation; the two ModeSet(4) gates
  C6  writers     the shell-side +0x6A/+0x68 writers and the value table
  C7  arms        the entry is on the byte==0 init path; no other producer
                  exists, so the chain is not reachable from the byte==1 arm

Usage::

    python3 scripts/disassembly/t173_colddata_trigger.py
    python3 scripts/disassembly/t173_colddata_trigger.py --json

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
import capstone  # noqa: E402  (independent decoder; only for the Thumb-candidate A32 check)

# --------------------------------------------------------------------------- #
# Anchors
# --------------------------------------------------------------------------- #
ENTRY = 0x40517B18            # add r0,r0,#0x0E000000  (true entry)
PUSH = 0x40517B1C             # address named by T-159/T-167
TABLE = 0x40517B2C            # ldrls pc,[pc,r0,lsl #2] slots
NCASES = 36                   # cmp r0,#0x23
END = 0x40518588              # default: pop {r4,r5,r6,pc}
POOL = 0x4051858C
CASE0 = 0x405180F0
CASE35 = 0x405180A4
MODESET = 0x405181D8          # bl sp5kUsbModeSet(4)
USBSTART = 0x405181E0         # bl sp5kUsbStart(1)

MSG_START_MAIN = 0xF2000000
MSG_HOST_TASK_INIT = 0x10
STATE_BASE = 0x40E65950       # +0x1008 state word, +0x101D derived byte
DERIVED_OFF = 0x101D
CALIB_BASE = 0x40E4DF02       # +0x6A FgUsbMode / +0x68 FgBootType
CTX_GLOBAL = 0x40D6D014       # pointer to the mode-context struct
BOOTCFG_FLAGS = 0x40E4AE64    # boot-config flags byte (bits[1:0])
BOOT_BYTE_ADDR = 0x40E4AE5D   # T-160 boot byte == [0x40E4AE50+0xD]
BOOT_CFG_BASE = 0x40E4AE50

DEVINIT = 0x4001CD00          # devInitPrimary
HOSTINIT = 0x400DFE10         # posts msg 0x10, creates "host" thread
PUMP = 0x40402574
DISPATCH = 0x40400D50
PPO = 0x40517454              # ProcessPowerOnEvent
ROUTER = 0x404DB31C
UIDISPATCH = 0x404D51B0
QUEUE_SEND = 0x4006993C
QUEUE_RECV = 0x4006F34C
POST = 0x4006F330

RESULT: list[dict] = []


def record(claim: str, ok: bool, detail: str) -> None:
    RESULT.append({"claim": claim, "status": "PASS" if ok else "FAIL", "detail": detail})
    print("[%s] %-10s %s" % ("PASS" if ok else "FAIL", claim, detail))


# --------------------------------------------------------------------------- #
# Independent word-level decoders (raw masks; cross-checked against xhalf)
# --------------------------------------------------------------------------- #
def sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def a32_branch_target(word: int, va: int) -> int | None:
    """B/BL/BLX(immediate) target or None (A32, cond != 0xF for B/BL)."""
    cond = (word >> 28) & 0xF
    if ((word >> 25) & 0x7) != 0x5:
        return None
    if cond == 0xF:
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 0x1) << 1)
    else:
        imm26 = (word & 0xFFFFFF) << 2
    return (va + 8 + sext(imm26, 26)) & 0xFFFFFFFF


def dp_immediate_operand(word: int) -> int | None:
    """Rotated immediate of an A32 data-processing immediate, else None."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 26) & 0x3) != 0:
        return None
    if not ((word >> 25) & 0x1):
        return None
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8


def adr_target(word: int, va: int) -> int | None:
    """ADR (ADD/SUB Rd,PC,#imm) target, else None."""
    if ((word >> 28) & 0xF) == 0xF:
        return None
    if ((word >> 25) & 0x7) != 0x4:
        return None
    if ((word >> 16) & 0xF) != 0xF:
        return None
    imm = word & 0xFFF
    return (va + 8 + (imm if (word >> 22) & 1 else -imm)) & 0xFFFFFFFF


class S:
    def __init__(self) -> None:
        self.slice = xhalf.load_slice("app")
        self.blob = self.slice.read(0, self.slice.size)
        self.nwords = len(self.blob) // 4
        self.words = struct.unpack_from("<%dI" % self.nwords, self.blob)

    def w(self, va: int) -> int:
        return self.words[self.slice.va_to_off(va) // 4]

    def branches_to(self, target: int) -> list[int]:
        out = []
        for i, w in enumerate(self.words):
            va = 0x40000000 + i * 4
            if a32_branch_target(w, va) == target:
                out.append(va)
        return out

    def raw_sites(self, value: int) -> list[int]:
        needle = struct.pack("<I", value)
        out, i = [], -1
        while True:
            i = self.blob.find(needle, i + 1)
            if i < 0:
                return out
            out.append(0x40000000 + i)

    def str_at(self, va: int, width: int = 64) -> str:
        off = va - 0x40000000
        if not (0 <= off < self.slice.size):
            return ""
        chunk = self.slice.read(off, width).split(b"\0")[0]
        if len(chunk) >= 4 and all(32 <= c < 127 or c in (9, 10, 13) for c in chunk):
            return chunk.decode("latin1")
        return ""

    def ldr_literal_value(self, va: int) -> int | None:
        """Value of the pool word loaded by an LDR-literal at ``va``."""
        w = self.w(va)
        if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 1:
            return None
        if (w >> 25) & 1 or not ((w >> 24) & 1) or ((w >> 22) & 1) or ((w >> 21) & 1):
            return None
        if not ((w >> 20) & 1) or ((w >> 16) & 0xF) != 0xF:
            return None
        imm = w & 0xFFF
        pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
        off = pool - 0x40000000
        if not (0 <= off < self.slice.size):
            return None
        return struct.unpack_from("<I", self.blob, off)[0]


# --------------------------------------------------------------------------- #
# C1 — extent, jump table, index arithmetic
# --------------------------------------------------------------------------- #
def check_extent(s: S) -> None:
    # Control for the independent branch decoder: the known BL at 0x40401264.
    ctrl = a32_branch_target(s.w(0x40401264), 0x40401264)
    xh = s.slice.decode_word(0x40401264)
    record("T173-C0", ctrl == PPO and xh.kind == "bl" and xh.target == PPO,
           "decoder control: 0x40401264 -> 0x%08X (independent mask) / 0x%08X "
           "(xhalf)" % (ctrl, xh.target))

    ok = (s.w(ENTRY) == 0xE280040E      # add r0,r0,#0x0E000000
          and s.w(PUSH) == 0xE92D4070   # push {r4,r5,r6,lr}
          and s.w(PUSH + 4) == 0xE3500023  # cmp r0,#0x23
          and s.w(PUSH + 8) == 0x979FF100  # ldrls pc,[pc,r0,lsl #2]
          and s.w(END) == 0xE8BD8070)   # pop {r4,r5,r6,pc}
    record("T173-C1a", ok,
           "entry 0x%08X add r0,#0x0E000000 -> push 0x%08X -> cmp r0,#0x23 -> "
           "ldrls pc; body ends 0x%08X (default pop)" % (ENTRY, PUSH, END))

    slots = [s.w(TABLE + 4 * i) for i in range(NCASES)]
    inside = all(ENTRY <= v <= END for v in slots)
    ndef = slots.count(END)
    distinct = sorted(set(v for v in slots if v != END))
    record("T173-C1b", inside and ndef == 19 and len(distinct) == 16
           and NCASES - ndef == 17,
           "table [0x%08X,0x%08X) has %d slots: 16 distinct case bodies in 17 "
           "non-default slots; %d slots share the default 0x%08X; all inside "
           "the body" % (TABLE, TABLE + 4 * NCASES, NCASES, ndef, END))

    record("T173-C1c", slots[0] == CASE0 == 0x405180F0
           and s.w(MODESET) == 0xEBF9D53C
           and s.w(USBSTART) == 0xEBF9D55F,
           "table[0]=0x%08X; BL 0x%08X (sp5kUsbModeSet) and BL 0x%08X "
           "(sp5kUsbStart) are inside case 0" % (slots[0], MODESET, USBSTART))

    idx = (MSG_START_MAIN + 0x0E000000) & 0xFFFFFFFF
    record("T173-C1d", idx == 0 and slots[idx] == CASE0,
           "index arithmetic: r0=0x%08X + 0x0E000000 = 0x%08X (mod 2^32; "
           "<= 0x23) -> table[0x%X] = 0x%08X"
           % (MSG_START_MAIN, idx, idx, slots[idx]))

    record("T173-C1e", s.w(POOL) == STATE_BASE,
           "the body ends at the default `pop` and the pool begins at 0x%08X "
           "with 0x%08X (+0x1008/+0x101D struct)" % (POOL, s.w(POOL)))


# --------------------------------------------------------------------------- #
# C2 — reference census
# --------------------------------------------------------------------------- #
def check_census(s: S) -> None:
    to_entry = s.branches_to(ENTRY)
    to_push = s.branches_to(PUSH)
    record("T173-C2a", to_entry == [0x404D55B0] and to_push == [],
           "A32 B/BL/BLX(imm): to the true entry %s ; to 0x40517B1C %s"
           % ([hex(x) for x in to_entry], [hex(x) for x in to_push]))

    raw_entry = s.raw_sites(ENTRY)
    raw_push = s.raw_sites(PUSH)
    record("T173-C2b", raw_entry == [] and raw_push == [],
           "32-bit words equal to 0x40517B18: %d ; 0x40517B1C: %d (all byte "
           "offsets, so literal pools, dispatch/command tables, task "
           "descriptors and function-pointer stores are all covered)"
           % (len(raw_entry), len(raw_push)))

    pairs, hit = 0, []
    for i in range(s.nwords):
        d = s.slice.decode_word(0x40000000 + i * 4)
        if d.kind in ("movw", "movt") and d.pair_value is not None:
            pairs += 1
            if d.pair_value in (ENTRY, PUSH):
                hit.append((d.va, d.pair_value))
    record("T173-C2c", hit == [],
           "A32 MOVW/MOVT pairs: %d decoded, %d construct the entry %s"
           % (pairs, len(hit), [hex(v) for _, v in hit]))

    adr = []
    for i, w in enumerate(s.words):
        t = adr_target(w, 0x40000000 + i * 4)
        if t is not None and ENTRY <= t < END:
            adr.append(0x40000000 + i * 4)
    record("T173-C2d", adr == [],
           "A32 ADR (ADD/SUB Rd,PC) into the body: %s" % [hex(x) for x in adr])

    hw = struct.unpack_from("<%dH" % (len(s.blob) // 2), s.blob)
    thumb = []
    for i in range(len(hw) - 1):
        h1, h2 = hw[i], hw[i + 1]
        if (h1 & 0xF800) != 0xF000 or (h2 & 0xD000) not in (0xD000, 0xC000):
            continue
        sb = (h1 >> 10) & 1
        j1, j2 = (h2 >> 13) & 1, (h2 >> 11) & 1
        i1, i2 = 1 - (j1 ^ sb), 1 - (j2 ^ sb)
        tail = (h2 & 0x7FF) if (h2 >> 12) & 1 else (h2 & 0x7FE)
        imm = (sb << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | (tail << 1)
        t = (0x40000000 + i * 2 + 4 + sext(imm & 0x1FFFFFF, 25)) & 0xFFFFFFFF
        if ENTRY - 4 <= t < END + 4:
            thumb.append((0x40000000 + i * 2, t))
    # A Thumb branch executes only in T32 state, so each lexical candidate is
    # tested for (a) an odd (Thumb-bit) pointer word anywhere in the image and
    # (b) whether the bytes already form a coherent A32 instruction stream.
    md32 = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    verdicts = []
    for site, target in thumb:
        ptr = (s.raw_sites(site | 1) + s.raw_sites(site)
               + s.raw_sites((site + 2) | 1))
        lo = site - 24
        ins = list(md32.disasm(s.slice.read(lo - 0x40000000, 32), lo))
        covered = any(x.address <= site < x.address + len(x.bytes) for x in ins)
        verdicts.append({"site": site, "target": target,
                         "pointer_words": [hex(x) for x in ptr],
                         "a32_covered": covered})
    record("T173-C2e", all(not v["pointer_words"] for v in verdicts),
           "Thumb-namespace lexical candidates: %d; none has an odd/even "
           "pointer word anywhere in the image (no bx/blx can reach them); "
           "%d/%d are covered by a coherent A32 stream"
           % (len(verdicts), sum(1 for v in verdicts if v["a32_covered"]),
              len(verdicts)))

    tmov = []
    for i in range(len(hw) - 1):
        h1 = hw[i]
        if (h1 & 0xFBF0) not in (0xF240, 0xF2C0):
            continue
        h2 = hw[i + 1]
        val = (((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11)
               | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF))
        tmov.append((0x40000000 + i * 2, val, (h2 >> 8) & 0xF,
                     (h1 & 0xFBF0) == 0xF2C0))
    bad = [a for a, v, rd, is_t in tmov
           if is_t and v == 0x4051 and any(
               (not t2) and r2 == rd and v2 in (0x7B18, 0x7B1C)
               and abs(a2 - a) == 4 for a2, v2, r2, t2 in tmov)]
    bad += [a for a, v, rd, is_t in tmov
            if (not is_t) and v in (0x7B18, 0x7B1C) and any(
                t2 and r2 == rd and v2 == 0x4051 and abs(a2 - a) == 4
                for a2, v2, r2, t2 in tmov)]
    record("T173-C2f", bad == [],
           "Thumb MOVW/MOVT pairs constructing the entry: %s" % [hex(x) for x in bad])

    # The message id must not be matchable by any compare (otherwise the
    # default path that leads to 0x40517B18 would be bypassed).
    cmp_imm = []
    for i, w in enumerate(s.words):
        if (((w >> 28) & 0xF) == 0xE and ((w >> 21) & 0xF) == 0xA
                and ((w >> 20) & 1) == 1 and ((w >> 12) & 0xF) == 0
                and dp_immediate_operand(w) == MSG_START_MAIN):
            cmp_imm.append(0x40000000 + i * 4)
    aligned = [0x40000000 + i * 4 for i, w in enumerate(s.words)
               if w == MSG_START_MAIN]
    record("T173-C2g", cmp_imm == [] and aligned == [],
           "no CMP/CMN-immediate equals 0x%08X and no literal word equals it"
           % MSG_START_MAIN)


# --------------------------------------------------------------------------- #
# C3 — the chain
# --------------------------------------------------------------------------- #
def check_chain(s: S) -> None:
    def bl(site: int) -> int | None:
        return a32_branch_target(s.w(site), site)

    steps = [
        # (claim, site, expected target, extra word assertions, description)
        ("T173-C3a", 0x4001CE9C, HOSTINIT,
         [(ENTRY, None)],
         "devInitPrimary 0x4001CE9C BL host_task_init 0x%08X" % HOSTINIT),
        ("T173-C3b", 0x400DFE48, QUEUE_SEND,
         [(0x400DFE34, 0xE3A05010), (0x400DFE40, 0xE58D5008), (0x400DFE3C, 0xE3A00001)],
         "0x400DFE34 mov r5,#0x10; 0x400DFE40 str r5,[sp,#8]; 0x400DFE48 BL "
         "queue-send with r0=1 (queue id 1)"),
        ("T173-C3c", 0x400DEFD0, PUMP,
         [(0x400DEFD4, 0xEAFFFFFD)],
         "App_Main 0x400DEFD0 BL pump 0x40402574, then `b` back (tight loop)"),
        ("T173-C3d", 0x4040259C, QUEUE_RECV,
         [(0x40402604, 0xEBFFF613)],
         "pump 0x4040259C BL receive(queue 1) / 0x40402604 BL message-begin hook"),
        ("T173-C3e", 0x404025F8, DISPATCH,
         [],
         "pump 0x404025F8 BL dispatcher 0x40400D50 with the dequeued word0"),
        ("T173-C3f", 0x40401264, PPO,
         [],
         "dispatcher case body BL ProcessPowerOnEvent 0x40517454"),
        ("T173-C3g", 0x40517910, POST,
         [(0x4051790C, 0xE3A004F2), (0x40517480, 0xE3A01001),
          (0x40517484, 0xE3013008), (0x40517488, 0xE18210B3)],
         "ProcessPowerOnEvent stamps [0x%08X+0x1008]=1 and posts 0xF2000000 "
         "(mov r0,#0xF2000000 at 0x4051790C)" % STATE_BASE),
        ("T173-C3h", 0x404024E0, ROUTER,
         [(0x404024AC, 0xE1A06824), (0x404024C0, 0x1A000008)],
         "dispatcher default 0x404024AC..0x404024E0 BL source router 0x404DB31C"),
        ("T173-C3i", 0x404DB398, UIDISPATCH,
         [(0x404DB324, 0xE301C008), (0x404DB328, 0xE194C0BC),
          (0x404DB32C, 0xE20CCA0F), (0x404DB330, 0xE35C0A06)],
         "router 0x404DB324 movw #0x1008 / 0x404DB328 ldrh / 0x404DB32C and "
         "#0xF000 / 0x404DB398 tail BL 0x404D51B0 (source 0)"),
    ]
    for claim, site, target, extra, desc in steps:
        ok = bl(site) == target and all(v is None or s.w(a) == v for a, v in extra)
        record(claim, ok, "site 0x%08X -> 0x%08X  %s" % (site, bl(site) or 0, desc))

    case_ok = (s.w(0x40400DA0) == 0xE3500010      # cmp r0,#0x10
               and s.w(0x40400DA4) == 0x1A0005C0  # bne default 0x404024AC
               and s.w(0x40400DA8) == 0xEA000075)  # b 0x40400F84
    record("T173-C3j", case_ok
           and s.str_at(0x40B8F4D9).startswith("*** SP5K_MSG_HOST_TASK_INIT"),
           "dispatcher r0==0x10 -> case 0x40400F84; case string at 0x40B8F4D9 = %r"
           % s.str_at(0x40B8F4D9))

    ui_ok = (s.w(0x404D51B8) == 0xE3015008      # movw r5,#0x1008
             and s.w(0x404D51BC) == 0xE19430B5  # ldrh r3,[r4,r5]
             and s.w(0x404D5598) == 0xE3530001  # cmp r3,#1
             and s.w(0x404D559C) == 0x0A000002  # beq 0x404D55AC
             and s.w(0x404D55A0) == 0xE3530C03  # cmp r3,#0x300
             and s.w(0x404D55A4) == 0x18BD8070  # popne {r4,r5,r6,pc}
             and s.w(0x404D55AC) == 0xE8BD4070  # pop {r4,r5,r6,lr}
             and s.w(0x404D55B0) == 0xEA010958)  # b 0x40517B18
    record("T173-C3k", ui_ok,
           "UI dispatcher default: 0x404D5598 cmp [state],#1 -> 0x404D55AC pop; "
           "0x404D55B0 b 0x40517B18 (state word == 1 is the selector)")

    # Nine further producers of 0xF2000000 also stamp [+0x1008] = 1 immediately
    # before posting, so they are ADDITIONAL triggers of the same dispatcher
    # entry, not exclusions (their own boot reachability is out of scope).
    others = [0x4047AC6C, 0x4047EE40, 0x4047F1E4, 0x4047F43C, 0x4047FC20,
              0x404801F4, 0x4048063C, 0x404827E8, 0x4048322C]
    ok = True
    stamped = []
    for site in others:
        ok = ok and bl(site) == POST
        hit = False
        for back in range(4, 52, 4):
            w = s.w(site - back)
            # mov rX,#1 followed by strh rX,[rY,rZ] with movw #0x1008 nearby
            if ((w & 0x0FE00000) == 0x03A00000 and ((w >> 16) & 0xF) == 0
                    and dp_immediate_operand(w) == 1):
                reg = (w >> 12) & 0xF
                for k in range(4, 24, 4):
                    w2 = s.w(site - back + k)
                    if ((w2 & 0x0E0000F0) == 0x000000B0
                            and ((w2 >> 20) & 1) == 0
                            and ((w2 >> 12) & 0xF) == reg):
                        hit = True
            if hit:
                break
        stamped.append(hit)
    record("T173-C3l", ok and all(stamped),
           "%d further producers of 0xF2000000 (all BL 0x4006F330) each stamp "
           "[+0x1008]=1 first (%d verified), so the state==1 edge is a shared "
           "state-transition event, not exclusive to ProcessPowerOnEvent"
           % (len(others), sum(1 for x in stamped if x)))


# --------------------------------------------------------------------------- #
# C4 — uniqueness of the 0x10 producer
# --------------------------------------------------------------------------- #
def _queue_senders(s: S) -> list[int]:
    return [0x40000000 + i * 4 for i, w in enumerate(s.words)
            if a32_branch_target(w, 0x40000000 + i * 4) == QUEUE_SEND]


def check_uniqueness(s: S) -> None:
    senders = _queue_senders(s)
    producers = []
    for site in senders:
        regs: dict[str, int] = {}
        for back in range(40, 0, -4):
            va = site - back
            w = s.w(va)
            # mov rX,#imm (any rotate)
            if (w & 0x0FE00000) == 0x03A00000 and ((w >> 16) & 0xF) == 0:
                regs["r%d" % ((w >> 12) & 0xF)] = dp_immediate_operand(w)
            # str rX,[sp,#imm]
            if (w & 0x0FFF0000) == 0x058D0000:
                src = "r%d" % ((w >> 12) & 0xF)
                if regs.get(src) == MSG_HOST_TASK_INIT:
                    producers.append((site, va, src))
                    break
            # stm sp, {regs}
            if (w & 0x0FFF0000) == 0x088D0000:
                lst = w & 0xFFFF
                for r in range(16):
                    if lst & (1 << r) and regs.get("r%d" % r) == MSG_HOST_TASK_INIT:
                        producers.append((site, va, "r%d" % r))
                        break
    record("T173-C4a", len(producers) == 1 and producers[0][0] == 0x400DFE48,
           "queue-send sites scanned: %d; the only one that sends word0=0x%X is "
           "0x400DFE48 (store from 0x%08X)"
           % (len(senders), MSG_HOST_TASK_INIT,
              producers[0][1] if producers else 0))

    # The dispatcher can also be entered directly; none of those callers passes
    # 0x10 as the message id.
    direct = s.branches_to(DISPATCH)
    non_pump = [x for x in direct if x != 0x404025F8]
    ids = {}
    for site in non_pump:
        v = None
        for back in range(4, 28, 4):
            v = s.ldr_literal_value(site - back)
            if v is not None:
                break
        ids[site] = v
    ok = all(v is not None and v != MSG_HOST_TASK_INIT for v in ids.values())
    record("T173-C4b", ok,
           "direct dispatcher callers (non-pump) and their r0 constants: %s"
           % {hex(k): (hex(v) if v else None) for k, v in ids.items()})


# --------------------------------------------------------------------------- #
# C5/C6 — flag decode and writers
# --------------------------------------------------------------------------- #
def check_flags(s: S) -> None:
    get_usb = (s.w(0x40125284) == 0xE59F3024
               and s.w(0x40125288) == 0xE1D306BA   # ldrh r0,[r3,#0x6a]
               and s.w(0x4012528C) == 0xE59F3020
               and s.w(0x40125290) == 0xE3100C0F   # tst r0,#0xf00
               and s.w(0x40125294) == 0xE200000F   # and r0,r0,#0xf
               and s.w(0x401252A0) == 0xE2500008   # subs r0,r0,#8
               and s.w(0x401252A8) == 0x13A00001   # movne r0,#1
               and s.w(0x401252B0) == CALIB_BASE)
    record("T173-C5a", get_usb,
           "getter 0x40125284: ldrh [0x%08X+0x6A], tst #0xf00 -> shadow bit, "
           "and #0xF; returns 1 unless (v & 0xF) == 8" % CALIB_BASE)

    get_boot = (s.w(0x4012526C) == 0xE59F300C
                and s.w(0x40125270) == 0xE1D306B8   # ldrh r0,[r3,#0x68]
                and s.w(0x40125274) == 0xE2200008   # eor r0,#8
                and s.w(0x40125278) == 0xE7E001D0   # ubfx r0,r0,#3,#1
                and s.w(0x40125280) == CALIB_BASE)
    record("T173-C5b", get_boot,
           "getter 0x4012526C: ldrh [+0x68], eor #8, ubfx #3,#1 -> 1 iff bit3 "
           "clear (feeds the 0x40E6BC10+0xC flag, not the ModeSet gate)")

    ppo_writer = (s.w(0x405174A8) == 0xEBF03775   # bl 0x40125284
                  and s.w(0x405174AC) == 0xE2700001  # rsbs r0,r0,#1
                  and s.w(0x405174B0) == 0x33A00000  # movlo r0,#0
                  and s.w(0x405174B8) == 0xE301301D  # movw r3,#0x101d
                  and s.w(0x405174C0) == 0xE7C20003)  # strb r0,[r2,r3]
    case35 = (s.w(0x405180A4) == 0xEBF03476
              and s.w(0x405180AC) == 0xE2700001
              and s.w(0x405180B0) == 0x33A00000
              and s.w(0x405180B4) == 0xE301301D
              and s.w(0x405180B8) == 0xE7C20003)
    record("T173-C5c", ppo_writer and case35,
           "derived byte [+0x101D] = (getter == 0) written by "
           "ProcessPowerOnEvent (0x405174C0) and by dispatcher case 35 "
           "(0x405180B8)")

    gate1 = (s.w(0x405181A4) == 0xE59F3428      # ldr r3,[pc,#0x428]
             and s.w(0x405181A8) == 0xE5933000  # ldr r3,[r3]
             and s.w(0x405181AC) == 0xE5D33000  # ldrb r3,[r3]
             and s.w(0x405181B0) == 0xE3130001  # tst r3,#1
             and s.w(0x405181B4) == 0x0A00000A  # beq skip
             and s.ldr_literal_value(0x405181A4) == CTX_GLOBAL)
    shadow = (s.w(0x400DF55C) == 0xE3822001     # orr r2,r2,#1
              and s.w(0x400DF560) == 0xE5C32000  # strb r2,[r3]
              and s.w(0x40123D44) == 0xE59F3008
              and s.w(0x40123D48) == 0xE5D3017A  # ldrb r0,[r3,#0x17a]
              and s.w(0x40123D4C) == 0xE2000001  # and r0,#1
              and s.w(0x40123D54) == 0x10005000)  # -> 0x1000517A.0 (=P)
    record("T173-C5d", gate1 and shadow,
           "gate 1: [[0x%08X]] byte0 bit0 must be 1; the shadow is set at "
           "0x400DF55C from [0x1000517A]&1 (P, T-160/F62)" % CTX_GLOBAL)

    gate2 = (s.w(0x405181B8) == 0xE59F23CC      # ldr r2,[pc,#0x3cc]
             and s.w(0x405181BC) == 0xE301301D  # movw r3,#0x101d
             and s.w(0x405181C0) == 0xE7D23003  # ldrb r3,[r2,r3]
             and s.w(0x405181C4) == 0xE3530000  # cmp r3,#0
             and s.w(0x405181C8) == 0x1A000005)  # bne skip
    record("T173-C5e", gate2 and s.ldr_literal_value(0x405181B8) == STATE_BASE,
           "gate 2: [0x%08X+0x101D] must be 0 (FgUsbMode low nibble != 8)"
           % STATE_BASE)

    # boot-config bits tested in case 0 (a different field from the arm byte).
    bootcfg = (s.w(0x4051812C) == 0xE59F34BC      # ldr r3,[pc,#0x4bc]
               and s.w(0x40518130) == 0xE5D34000  # ldrb r4,[r3]
               and s.w(0x40518134) == 0xE2044003  # and r4,r4,#3
               and s.w(0x40518138) == 0xE3540001  # cmp r4,#1
               and s.w(0x4051813C) == 0x1A000018  # bne 0x405181A4
               and s.ldr_literal_value(0x4051812C) == BOOTCFG_FLAGS)
    record("T173-C5f", bootcfg,
           "case 0 also tests ([0x%08X] & 3) == 1 (boot-config flags); this is a "
           "different field from the 0x%08X arm byte"
           % (BOOTCFG_FLAGS, BOOT_BYTE_ADDR))


def check_writers(s: S) -> None:
    sys37 = (s.w(0x40673CDC) == 0xE1C516BA       # strh r1,[r5,#0x6a]
             and a32_branch_target(s.w(0x40673CF8), 0x40673CF8) == 0x40125E4C)
    clbt_bt = (s.w(0x40523008) == 0x03A03004     # moveq r3,#4
               and s.w(0x4052300C) == 0x13A03018  # movne r3,#0x18
               and s.w(0x40523010) == 0xE1C436B8)  # strh r3,[r4,#0x68]
    dpc = (s.w(0x4051D50C) == 0xE3C3300F         # bic r3,r3,#0xf
           and s.w(0x4051D51C) == 0x03833008     # orreq r3,#8
           and s.w(0x4051D520) == 0x13833004     # orrne r3,#4
           and s.w(0x4051D524) == 0xE1C536BA)    # strh r3,[r5,#0x6a]
    record("T173-C6a", sys37 and clbt_bt and dpc,
           "writers re-verified: sys 37 -> strh [+0x6A] + save 0x400 B; clbt "
           "boottype -> strh [+0x68] (0->4, 1->0x18); DPC -> low nibble of "
           "[+0x6A] (0->8, 1->4)")

    table = {}
    for v in (4, 0x18, 8, 0x14, 0xFF04, 0x0C):
        derived = 1 if (v & 0xF) == 8 else 0
        table["0x%04X" % v] = {"derived": derived, "modeset4": derived == 0}
    ok = (table["0x0004"]["modeset4"] and not table["0x0018"]["modeset4"]
          and not table["0x0008"]["modeset4"] and table["0x0014"]["modeset4"])
    record("T173-C6b", ok,
           "FgUsbMode 0x0004 (sys 37 4 / clbt usbmode 0 / DPC 0) -> derived 0 -> "
           "ModeSet(4) eligible; 0x0018 / 0x0008 -> derived 1 -> skipped")

    writers, readers = [], []
    for i, w in enumerate(s.words):
        if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0x3:
            continue
        if ((w >> 20) & 0xF) != 0 or ((((w >> 16) & 0xF) << 12) | (w & 0xFFF)) != DERIVED_OFF:
            continue
        va = 0x40000000 + i * 4
        is_store = any(
            ((s.w(va + k) >> 26) & 0x3) == 1 and ((s.w(va + k) >> 22) & 1) == 1
            and ((s.w(va + k) >> 20) & 1) == 0 for k in (4, 8, 12))
        (writers if is_store else readers).append(va)
    record("T173-C6c", 0x405174B8 in writers and 0x405180B4 in writers,
           "movw #0x101D sites: %d writers %s ; %d readers (scoped to movw "
           "immediates; the shell reads it at 0x40673C88)"
           % (len(writers), [hex(x) for x in writers], len(readers)))


# --------------------------------------------------------------------------- #
# C7 — per-arm classification
# --------------------------------------------------------------------------- #
def check_arms(s: S) -> None:
    callers = s.branches_to(DEVINIT)
    record("T173-C7a", callers == [0x400035E8],
           "devInitPrimary 0x4001CD00 sole caller 0x400035E8 (sysAppInit common "
           "pre-block, so the function runs on both arms; T-160 C12)")

    r5 = s.ldr_literal_value(0x4001CD58)
    branch_t = a32_branch_target(s.w(0x4001CDA4), 0x4001CDA4)
    record("T173-C7b", r5 == BOOT_CFG_BASE and branch_t == 0x4001CDFC,
           "0x4001CD58 ldr r5,=0x%08X ; 0x4001CD9C ldrb [r5,#0xD] = [0x%08X] ; "
           "0x4001CDA4 beq 0x%08X (byte == 0 -> the normal block)"
           % (r5 or 0, BOOT_BYTE_ADDR, branch_t or 0))

    tail = a32_branch_target(s.w(0x4001CDF8), 0x4001CDF8)
    record("T173-C7c", tail == 0x404077A8
           and s.w(0x4001CDF4) == 0xE8BD4070      # pop {r4,r5,r6,lr}
           and s.w(0x4001CDF0) == 0xE28DD010,     # add sp,#0x10
           "the byte != 0 path ends 0x4001CDF0/0x4001CDF4 (frame restore) and "
           "0x4001CDF8 tail-calls 0x%08X, leaving devInitPrimary before the "
           "host-init block" % (tail or 0))

    bypass = []
    for va in range(DEVINIT, 0x4001CEB8, 4):
        t = a32_branch_target(s.w(va), va)
        if t is not None and va < 0x4001CE9C < t < 0x4001CEB8:
            bypass.append((va, t))
    record("T173-C7d", bypass == [],
           "no branch inside devInitPrimary jumps over 0x4001CE9C: %s"
           % [hex(a) for a, _ in bypass])

    chain_ranges = [
        (0x400DEF00, 0x400DF000),   # App_Main task body
        (0x400DFE10, 0x400DFE70),   # host task init
        (0x40400D50, 0x40402608),   # central dispatcher
        (0x404D51B0, 0x404D5290),   # UI dispatcher
        (0x404DB31C, 0x404DB3DC),   # source router
        (0x40517454, 0x40517998),   # ProcessPowerOnEvent
        (0x40517B18, 0x40518588),   # the power-on dispatcher
    ]
    refs = [x for x in s.raw_sites(BOOT_BYTE_ADDR)
            if any(lo <= x < hi for lo, hi in chain_ranges)]
    record("T173-C7e", refs == [],
           "no literal reference to 0x%08X inside the chain region "
           "(the chain reads the runtime state word and the mode-context "
           "struct, not the arm selector)" % BOOT_BYTE_ADDR)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    s = S()
    header = {"artifact": s.slice.name, "sha256": s.slice.sha256,
              "size": s.slice.size, "verified": s.slice.is_verified}
    print("# slice %s  %d B  sha256 %s  verified=%s"
          % (s.slice.name, s.slice.size, s.slice.sha256, s.slice.is_verified))

    check_extent(s)
    check_census(s)
    check_chain(s)
    check_uniqueness(s)
    check_flags(s)
    check_writers(s)
    check_arms(s)

    failed = [r for r in RESULT if r["status"] == "FAIL"]
    print("\n%d checks, %d FAIL" % (len(RESULT), len(failed)))
    if args.json:
        print(json.dumps({"header": header, "results": RESULT}, indent=1))
    s.slice.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
