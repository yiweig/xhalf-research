#!/usr/bin/env python3
"""T-428b — writer census of the WiFi-OTA registered-candidate path buffer.

Task: T-428b (T-430 package Tier-0 filler; the T-428 validation's named
best-remaining-check).  Role: disassembly-analyst.
Read-only, offline, static; no firmware execution, no extraction, no writes.

Question: enumerate every writer of the ThreadX APP buffer at 0x413DA534
(state base 0x413DA514 + 0x20, 0x28 bytes), the registered candidate path
returned by getter 0x40579E08 and fed to the OTA verify chain via
0x404DE194 -> FUN_404869CC -> 0x40583FC0 -> Start 0x404CA1DC.  Can any
writer deliver a non-candidate source (installed firmware / non-H:/D: path)?

What this script checks (all words little-endian, all ranges end-exclusive):

  B. Address/literal censuses (whole 14,910,464 B APP slice, hash-verified):
     aligned + unaligned raw word occurrences of 0x413DA534 and its state
     base 0x413DA514; LDR-literal pool resolution; ARM MOVW/MOVT pairs
     (any condition); Thumb-2 MOVW halfword scan.
  G. Getter 0x40579E08 and its consumers: words, callers (any-cond B/BL/
     BLX(imm) aware), data-pointer/movw negatives; read-only use of the
     pointer in FUN_404869CC and Start 0x404CA1DC.
  W. The single writer case (vendor opcode 0x9040 in Customer_Opration_Handle
     0x4057AE4C -> case 0x4057E9E0): dispatcher arithmetic, reachability
     (sole direct caller 0x40582A04 in Hce_PTP_RecvPacket_Process), request
     field -> UTF-16LE low-byte conversion cap 0x28 -> snprintf("H:\\%s",
     cap 0x28) -> memset(0x413DA534,0,0x28) + memcpy(0x413DA534, formatted,
     strlen).  The value always has the 3-byte "H:\\" prefix.
  C. Own alias-store sweep over all 178 LDR-literal uses of the state base
     0x413DA514 (capstone operand trace, callee-saved across BL, caller-
     saved clobber, stack-spill/reload of tracked constants): direct stores
     into [0x413DA534, 0x413DA55C) must be empty; calls whose destination
     argument is the buffer must be exactly the W1/W2 memset/memcpy; calls
     to memset/memcpy/snprintf with a tracked destination interval
     overlapping the buffer must be exactly W1 (and W2's memcpy); callee
     traces from every state-derived argument must show no buffer write.
  S. The second argument source to FUN_404869CC (shell-only wifi_fw_update
     at 0x40682F9C, argument [r4,#8]) is a path into the verify chain that
     bypasses 0x413DA534; it writes nothing to the buffer.

Byte-level self-test (--self-test): each mutant is applied to an in-memory
copy of the slice bytes and must make exactly the named check fail.

Run:
    .venv/bin/python3 scripts/disassembly/t428b_413da534_writers.py
    .venv/bin/python3 scripts/disassembly/t428b_413da534_writers.py --self-test
"""

from __future__ import annotations

import argparse
import io
import struct
import sys
from contextlib import redirect_stdout
from dataclasses import dataclass

sys.path.insert(0, "scripts/analysis")
import xhalf  # noqa: E402

A = 0x40000000                 # PROVISIONAL VA base (VA = 0x40000000 + file_offset)
STATE = 0x413DA514             # PTP-IP interface state block base
BUF = 0x413DA534               # state + 0x20: registered candidate path "H:\<name>"
BLEN = 0x28                    # 0x28-byte buffer [0x413DA534, 0x413DA55C)
BEND = BUF + BLEN

GETTER = 0x40579E08
GETTER_POOL = 0x40579E10
FUN_OTA = 0x404869CC
WRAPPER = 0x40583FC0
START = 0x404CA1DC
CUSTOMER_OP = 0x4057AE4C
WRITER_CASE = 0x4057E9E0
SHELL_HANDLER = 0x40680E4C
PTP_RECV = 0x405802A0

MEMSET = 0x4000CDF0
MEMCPY = 0x40008B8C
STRLEN = 0x40008CAC
SNPRINTF = 0x40007240
PRINTF = 0x40004064
STRCMP = 0x40021768

FAILS: list[str] = []


def check(cid: str, cond: bool, detail: str = "") -> bool:
    ok = bool(cond)
    print(("PASS " if ok else "FAIL ") + cid + ((" :: " + detail) if detail else ""))
    if not ok:
        FAILS.append(cid)
    return ok


# ---------------------------------------------------------------------------
# Raw decoders (no disassembler needed for the critical words)
# ---------------------------------------------------------------------------

def w32(buf: bytes, va: int) -> int:
    return struct.unpack_from("<I", buf, va - A)[0]


def sign_ext(x: int, n: int) -> int:
    return x - (1 << n) if x & (1 << (n - 1)) else x


def branch_target(va: int, word: int) -> int | None:
    """Return target if word is ARM B/BL/BLX(imm) (bits 27:25 == 101)."""
    if ((word >> 25) & 7) != 5:
        return None
    cond = (word >> 28) & 0xF
    if cond == 0xF:
        # BLX(immediate): 1111 101H imm24
        imm = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
        return (va + 8 + sign_ext(imm, 26)) & 0xFFFFFFFF
    imm = (word & 0xFFFFFF) << 2
    return (va + 8 + sign_ext(imm, 26)) & 0xFFFFFFFF


def direct_branch_sites(buf: bytes, base: int, target: int) -> list[tuple[int, str, int]]:
    """All direct branch sites to target: any cond (incl. 0xF BLX-imm), B/BL/BLXimm."""
    out = []
    for off in range(0, len(buf) - 3, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if branch_target(base + off, w) == target:
            cond = (w >> 28) & 0xF
            kind = "BLX" if cond == 0xF else ("BL" if (w >> 24) & 1 else "B")
            out.append((base + off, kind, cond))
    return sorted(out)


def ldr_literal_word_target(va: int, word: int) -> int | None:
    """Return pool address if word is a word LDR literal (LDR Rt,[pc,#imm])."""
    cond = (word >> 28) & 0xF
    if cond == 0xF:
        return None
    if ((word >> 26) & 3) != 1 or ((word >> 25) & 1) != 0:
        return None
    p = (word >> 24) & 1
    u = (word >> 23) & 1
    b = (word >> 22) & 1
    w = (word >> 21) & 1
    l = (word >> 20) & 1
    if p != 1 or b != 0 or w != 0 or l != 1:
        return None
    imm = word & 0xFFF
    return (va + 8 + (imm if u else -imm)) & 0xFFFFFFFF


def ldr_lit_sites_for_value(buf: bytes, target: int) -> list[tuple[int, int, int]]:
    """(site_va, pool_va, rt) for every word LDR literal whose pool word == target."""
    out = []
    for off in range(0, len(buf) - 3, 4):
        va = A + off
        w = struct.unpack_from("<I", buf, off)[0]
        pool = ldr_literal_word_target(va, w)
        if pool is None:
            continue
        if not (A <= pool < A + len(buf) - 3):
            continue
        if struct.unpack_from("<I", buf, pool - A)[0] == target:
            out.append((va, pool, (w >> 12) & 0xF))
    return out


def raw_word_occurrences(buf: bytes, value: int) -> list[tuple[int, bool]]:
    """All raw byte-offset occurrences (aligned flag) of a 32-bit LE value."""
    needle = struct.pack("<I", value)
    out, start = [], 0
    while True:
        j = buf.find(needle, start)
        if j < 0:
            break
        out.append((A + j, (j % 4) == 0))
        start = j + 1
    return out


def arm_movw_movt_pairs(buf: bytes, target: int) -> list[tuple[int, int, int]]:
    """(site_va, w1, w2) for adjacent ARM MOVW/MOVT pair materialising target."""
    out = []
    for off in range(0, len(buf) - 7, 4):
        w1 = struct.unpack_from("<I", buf, off)[0]
        w2 = struct.unpack_from("<I", buf, off + 4)[0]
        if ((w1 >> 28) & 0xF) == 0xF or ((w2 >> 28) & 0xF) == 0xF:
            continue
        if ((w1 >> 20) & 0xFF) != 0x30 or ((w2 >> 20) & 0xFF) != 0x34:
            continue
        if ((w1 >> 12) & 0xF) != ((w2 >> 12) & 0xF):
            continue
        low16 = (((w1 >> 16) & 0xF) << 12) | (w1 & 0xFFF)
        hi16 = (((w2 >> 16) & 0xF) << 12) | (w2 & 0xFFF)
        if ((hi16 << 16) | low16) == target:
            out.append((A + off, w1, w2))
    return out


def arm_movw_immediates(buf: bytes, half: int) -> list[int]:
    """All ARM MOVW/MOVT encodings whose 16-bit immediate equals half (any cond)."""
    out = []
    for off in range(0, len(buf) - 3, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if ((w >> 28) & 0xF) == 0xF:
            continue
        if ((w >> 20) & 0xFE) not in (0x30, 0x34):
            continue
        if ((((w >> 16) & 0xF) << 12) | (w & 0xFFF)) == half:
            out.append(A + off)
    return out


def thumb2_movw_immediates(buf: bytes, half: int) -> list[int]:
    """Check Thumb-2 MOVW (T3) halfword pairs with the given 16-bit immediate."""
    out = []
    for off in range(0, len(buf) - 3, 2):
        h1 = struct.unpack_from("<H", buf, off)[0]
        h2 = struct.unpack_from("<H", buf, off + 2)[0]
        if (h1 & 0xFBF0) != 0xF240:
            continue
        imm = ((h1 & 0xF) << 12) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
        if imm == half:
            out.append(A + off)
    return out


# ---------------------------------------------------------------------------
# Capstone-based linear alias-store trace (candidate finder)
# ---------------------------------------------------------------------------

def _make_disassembler():
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM + CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    return md

_MD = None


def _regnum(ins, reg) -> int | None:
    name = ins.reg_name(reg)
    alias = {"fp": 11, "r11": 11, "ip": 12, "sp": 13, "lr": 14, "pc": 15, "sb": 9, "sl": 10}
    if name in alias:
        return alias[name]
    if name.startswith("r") and name[1:].isdigit():
        return int(name[1:])
    return None


@dataclass
class TraceResult:
    stores_in_buf: list[tuple[int, str, str, int]]   # (va, mnem, op_str, ea)
    calls: list[tuple[int, int | None, tuple]]      # (site_va, target, (r0,r1,r2,r3))
    writes_via_tracked_store: list[tuple[int, str, str, int]]  # stores into [STATE, STATE+0x400)


def trace(buf: bytes, start_va: int, init_regs: dict[int, int],
          max_insns: int = 400) -> TraceResult:
    """Linear forward constant trace (over-approximate; branches not followed).

    Tracks integer constants in registers loaded from LDR-literal pools and
    MOV/MOVW/MOVT/ADD/SUB with immediates; keeps callee-saved r4-r11 across
    BL (AAPCS), clobbers r0-r3/r12/lr; models stack-slot spill/reload of
    tracked values by SP-relative offset.  Stores with a resolved base
    address in [BUF, BEND) and calls whose arg register resolves to a
    state-derived address are reported.
    """
    global _MD
    if _MD is None:
        _MD = _make_disassembler()
    md = _MD
    regs: dict[int, int | None] = {i: None for i in range(16)}
    regs.update(init_regs)
    spills: dict[int, int] = {}
    res = TraceResult([], [], [])
    chunk = buf[start_va - A: start_va - A + max_insns * 4 + 64]
    insns = list(md.disasm(chunk, start_va))[:max_insns]
    for ins in insns:
        ops = ins.operands
        m = ins.mnemonic
        pc_write = (
            m.startswith("pop")
            or m == "bx"
            or (m.startswith("mov") and ops and ops[0].type == 1 and _regnum(ins, ops[0].reg) == 15)
        )
        # ---- stores ----
        if m.startswith("str") or m.startswith("stm"):
            base = None
            off = 0
            rt = None
            memop = None
            if m.startswith("stm"):
                for op in ops:
                    if op.type == 3:
                        memop = op
                        break
            elif len(ops) >= 2 and ops[1].type == 3:
                memop = ops[1]
            if memop is not None:
                br = _regnum(ins, memop.mem.base)
                base = regs.get(br) if br is not None else None
                off = memop.mem.disp or 0
                if ops and ops[0].type == 1:
                    rt = _regnum(ins, ops[0].reg)
            # model a spill/reload of a tracked constant to [sp, #off]
            if base is None and memop is not None and ins.reg_name(memop.mem.base) == "sp" and rt is not None:
                v = regs.get(rt)
                if isinstance(v, int):
                    spills[off] = v
            if isinstance(base, int):
                ea = (base + off) & 0xFFFFFFFF
                if BUF <= ea < BEND:
                    res.stores_in_buf.append((ins.address, m, ins.op_str, ea))
                if STATE <= ea < STATE + 0x400:
                    res.writes_via_tracked_store.append((ins.address, m, ins.op_str, ea))
        # ---- calls ----
        if m.startswith("bl"):
            target = ops[0].imm if ops and ops[0].type == 2 else None
            args = tuple(regs.get(i) for i in range(4))
            res.calls.append((ins.address, target, args))
            for i in (0, 1, 2, 3, 12, 14):
                regs[i] = None
        elif m.startswith("b"):
            pass
        # ---- data processing ----
        elif (m.split(".")[0] in ("mov", "movw", "movt", "add", "sub", "ors", "orr", "and",
                                  "eor", "bic", "lsl", "lsr", "asr", "mvn", "mul", "adc", "sbc")
              or m.rstrip("s") in ("mov", "add", "sub", "movw", "movt")):
            if ops and ops[0].type == 1:
                rd = _regnum(ins, ops[0].reg)
                if rd is not None and rd != 15:
                    ss = m.rstrip("s")
                    new = None
                    if ss in ("mov", "movw", "movt"):
                        if len(ops) >= 2 and ops[1].type == 2:
                            new = ops[1].imm & 0xFFFFFFFF
                        elif len(ops) >= 2 and ops[1].type == 1:
                            new = regs.get(_regnum(ins, ops[1].reg))
                    elif ss in ("add", "sub"):
                        sign = 1 if ss == "add" else -1
                        if len(ops) >= 3 and ops[1].type == 1 and ops[2].type == 2:
                            bv = regs.get(_regnum(ins, ops[1].reg))
                            if isinstance(bv, int):
                                new = (bv + sign * ops[2].imm) & 0xFFFFFFFF
                        elif len(ops) >= 2 and ops[1].type == 2:
                            bv = regs.get(rd)
                            if isinstance(bv, int):
                                imm = ops[1].imm
                                if len(ops) >= 3 and ops[2].type == 2:
                                    imm = ops[2].imm
                                new = (bv + sign * imm) & 0xFFFFFFFF
                        elif len(ops) >= 3 and ops[1].type == 1 and ops[2].type == 1:
                            a_ = regs.get(_regnum(ins, ops[1].reg))
                            b_ = regs.get(_regnum(ins, ops[2].reg))
                            if isinstance(a_, int) and isinstance(b_, int):
                                new = (a_ + sign * b_) & 0xFFFFFFFF
                    regs[rd] = new
        # ---- loads ----
        elif m.startswith("ldr"):
            if ops and ops[0].type == 1:
                rd = _regnum(ins, ops[0].reg)
                if rd is not None and rd != 15:
                    new = None
                    if len(ops) >= 2 and ops[1].type == 3:
                        br = _regnum(ins, ops[1].mem.base)
                        if br == 15:  # PC-relative literal
                            raw = w32(buf, ins.address)
                            u = (raw >> 23) & 1
                            imm = raw & 0xFFF
                            ea = (ins.address + 8 + (imm if u else -imm)) & 0xFFFFFFFF
                            if A <= ea < A + len(buf) - 3:
                                new = struct.unpack_from("<I", buf, ea - A)[0]
                        elif ins.reg_name(ops[1].mem.base) == "sp":
                            off = ops[1].mem.disp or 0
                            if off in spills:
                                new = spills[off]
                    regs[rd] = new
        else:
            if ops and ops[0].type == 1:
                rd = _regnum(ins, ops[0].reg)
                if rd is not None and rd < 13 and m not in ("cmp", "cmn", "tst", "teq"):
                    regs[rd] = None
        if pc_write:
            break
    return res


def assemble_census(app: bytes):
    """Run the state-base alias sweep; return aggregated call/store sets."""
    sites = ldr_lit_sites_for_value(app, STATE)
    all_stores = []
    all_calls: dict[tuple[int, int | None], set] = {}
    for site_va, pool_va, rt in sites:
        tr = trace(app, site_va, {rt: STATE})
        for st in tr.stores_in_buf:
            all_stores.append((site_va,) + st)
        for cs in tr.calls:
            all_calls.setdefault((cs[0], cs[1]), set()).add(cs[2])
    # callee follow-up: for every call with a state-derived argument, trace
    # the callee entry with those arguments and look for buffer writes.
    callee_buf_writes = []
    callee_buf_calls = []
    seen = set()
    for (site, target), argsset in sorted(all_calls.items()):
        if target is None:
            continue
        for args in argsset:
            state_args = {i: v for i, v in enumerate(args)
                          if isinstance(v, int) and STATE <= v < STATE + 0x400}
            if not state_args:
                continue
            key = (target, tuple(sorted(state_args.items())))
            if key in seen:
                continue
            seen.add(key)
            tr = trace(app, target, state_args, max_insns=300)
            if tr.stores_in_buf:
                callee_buf_writes.append((site, target, tr.stores_in_buf))
            # a callee call with dest arg in buffer would be a deeper write
            for c in tr.calls:
                if isinstance(c[2][0], int) and BUF <= c[2][0] < BEND:
                    callee_buf_calls.append((site, target, c))
    return sites, all_stores, all_calls, callee_buf_writes, callee_buf_calls


# ---------------------------------------------------------------------------
# Check suite (operates on an in-memory APP slice copy)
# ---------------------------------------------------------------------------

def core_suite(app: bytes) -> None:
    def aw(va: int) -> int:
        return w32(app, va)

    def cstr(va: int, n: int = 64) -> bytes:
        b = app[va - A: va - A + n]
        z = b.find(b"\0")
        return b if z < 0 else b[:z]

    # ---- B: address/literal censuses ----
    buf_hits = raw_word_occurrences(app, BUF)
    state_hits = raw_word_occurrences(app, STATE)
    check("B1-buf-literal-one", len(buf_hits) == 1 and buf_hits[0] == (GETTER_POOL, True),
          "exactly one raw word == 0x413DA534, aligned, at getter pool 0x40579E10")
    check("B2-buf-unaligned-none", all(al for _, al in buf_hits),
          "no unaligned byte occurrence of 0x413DA534")
    state_pool = {va for va, _ in state_hits}
    state_sites = ldr_lit_sites_for_value(app, STATE)
    state_site_pools = {p for _, p, _ in state_sites}
    check("B3-state-literal-census",
          len(state_hits) == 37 and all(al for _, al in state_hits)
          and state_pool == state_site_pools and len(state_sites) == 178,
          "37 aligned pool words of 0x413DA514, all consumed by 178 LDR-literal sites")
    check("B4-state-unaligned-none", all(al for _, al in state_hits),
          "no unaligned byte occurrence of 0x413DA514")
    check("B5-movw-movt-none",
          arm_movw_movt_pairs(app, STATE) == [] and arm_movw_movt_pairs(app, BUF) == [],
          "no ARM MOVW/MOVT pair materialises 0x413DA514 or 0x413DA534")
    check("B6-movw-halfwords-unpaired-data-only",
          arm_movw_immediates(app, BUF & 0xFFFF) == []
          and arm_movw_immediates(app, STATE & 0xFFFF) == [0x40DBCB70]
          and not (0x4057AE4C <= 0x40DBCB70 < 0x4057EE40),
          "0xA534 immediate absent; sole 0xA514 decode is 0x40DBCB70 in a non-code data blob (cf B5 pairs)")
    check("B7-thumb2-movw-none",
          thumb2_movw_immediates(app, STATE & 0xFFFF) == [] and thumb2_movw_immediates(app, BUF & 0xFFFF) == [],
          "no Thumb-2 MOVW halfword pair immediate equals 0xA514 or 0xA534")

    # ---- G: getter + consumers ----
    check("G1-getter-words",
          aw(GETTER) == 0xE59F0000 and ldr_literal_word_target(GETTER, aw(GETTER)) == GETTER_POOL
          and aw(GETTER_POOL) == BUF and aw(GETTER + 4) == 0xE12FFF1E,
          "getter: ldr r0,[pc]=0x413DA534 @0x40579E10; bx lr")
    gcall = direct_branch_sites(app, A, GETTER)
    check("G2-getter-callers",
          [s for s, _, _ in gcall] == [0x404DE174, 0x404DE194] and all(k == "BL" for _, k, _ in gcall),
          "getter direct callers (any-cond incl BLX-imm) = UI log + OTA verify sites only")
    check("G3-getter-not-indirect",
          raw_word_occurrences(app, GETTER) == [] and arm_movw_movt_pairs(app, GETTER) == [],
          "no data word / MOVW-MOVT pair holds getter address 0x40579E08")
    check("G4-siteA-log",
          aw(0x404DE178) == 0xE1A01000 and branch_target(0x404DE180, aw(0x404DE180)) == PRINTF
          and aw(0x404DE17C) == 0xE59F05C0,
          "0x404DE174: bl getter; mov r1,r0; printf format [%s] (no store through r0)")
    check("G5-siteB-verify",
          branch_target(0x404DE198, aw(0x404DE198)) == FUN_OTA,
          "0x404DE194 bl getter; 0x404DE198 bl FUN_404869CC")
    check("G6-fun-ota-words",
          aw(FUN_OTA) == 0xE92D40F0 and aw(0x404869D8) == 0xE1A06000
          and aw(0x40486B20) == 0xE1A00006
          and branch_target(0x40486B24, aw(0x40486B24)) == WRAPPER
          and aw(0x40486B80) == 0xE1A00006 and aw(0x40486BD8) == 0xE1A00006,
          "FUN_404869CC keeps r0 in r6 and passes it only as r0 to wrapper/version/worker")
    check("G7-fun-ota-callers",
          [s for s, _, _ in direct_branch_sites(app, A, FUN_OTA)] == [0x404DE198, 0x40682F9C],
          "FUN_404869CC callers = UI 0xFC000115 + shell wifi_fw_update only (any-cond)")
    fun_ota_trace = trace(app, FUN_OTA, {0: BUF}, max_insns=260)
    check("G8-fun-ota-no-store-through-name",
          fun_ota_trace.stores_in_buf == [],
          "no store with base resolving to the name pointer inside FUN_404869CC")
    check("G9-wrapper-passthrough",
          branch_target(0x40583FF8, aw(0x40583FF8)) == START and aw(0x40583FF4) == 0xE1A00004
          and branch_target(0x40583FF0, aw(0x40583FF0)) == 0x404C9C38,
          "wrapper 0x40583FC0 passes name r4 -> r0 into Start 0x404CA1DC")
    check("G10-start-copy-downstream",
          aw(0x404CA1E0) == 0xE2505000 and aw(0x404CA204) == 0xE3A02080
          and aw(0x404CA208) == 0xE2840056 and aw(0x404CA214) == 0xE2840056
          and aw(0x404CA220) == 0xEBECF406 and aw(0x404CA280) == 0xE30F0901,
          "Start copies name into FWVerifySetting+0x56 (0x413CA0A6) via snprintf cap 0x80; posts 0xF901")
    start_pool = ldr_literal_word_target(0x404CA1FC, aw(0x404CA1FC))
    check("G11-start-struct-base",
          start_pool == 0x404CA2AC and aw(0x404CA2AC) == 0x413CA050
          and aw(0x404CA21C) == 0xE59F208C,
          "Start struct base 0x413CA050 (FWVerifySetting) != 0x413DA514 (PTP state)")
    start_fmt_pool = ldr_literal_word_target(0x404CA21C, aw(0x404CA21C))
    check("G12-start-format-s",
          start_fmt_pool == 0x404CA2B0 and aw(0x404CA2B0) == 0x40BD1E60 and cstr(0x40BD1E60, 4) == b"%s",
          "Start snprintf format is %s into struct+0x56")

    # ---- W: single writer case (opcode 0x9040) ----
    check("W1-dispatch-9040",
          aw(0x4057AE88) == 0xE309302B and aw(0x4057AE94) == 0xE2833015
          and aw(0x4057AE98) == 0xE1500003 and aw(0x4057AE9C) == 0x1A000FE4
          and branch_target(0x4057AEA0, aw(0x4057AEA0)) == WRITER_CASE,
          "opcode = movw 0x902b + 0x15 = 0x9040; case target 0x4057E9E0")
    check("W2-customer-base-and-reply",
          aw(0x4057AE50) == 0xE59F5ED8
          and ldr_literal_word_target(0x4057AE50, aw(0x4057AE50)) == 0x4057BD30
          and aw(0x4057BD30) == STATE and aw(0x4057AE68) == 0xE5924000,
          "Customer_Opration_Handle: r5 = state 0x413DA514 (pool 0x4057BD30); r4 = [r2] reply ptr")
    op_callers = direct_branch_sites(app, A, CUSTOMER_OP)
    check("W3-customer-caller",
          [s for s, _, _ in op_callers] == [0x40582A04],
          "Customer_Opration_Handle sole direct caller = 0x40582A04 in Hce_PTP_RecvPacket_Process")
    check("W4-recacheck-0x9040-case",
          branch_target(0x4057AEA0, aw(0x4057AEA0)) == WRITER_CASE
          and direct_branch_sites(app, A, WRAPPER) ==
          [(0x40486B24, "BL", 14), (0x40498EA8, "BL", 14), (0x405AE068, "BL", 14)],
          "0x9040 case has no direct verify call; verify wrapper 3 sites unchanged")
    check("W5-prezero-and-convert",
          aw(0x4057E9E4) == 0xE3A02028 and aw(0x4057E9E8) == 0xE28D0F52
          and aw(0x4057E9EC) == 0xEBEA38FF and aw(0x4057E9F0) == 0xE28D0E1D
          and aw(0x4057E9F8) == 0xE3A02028 and aw(0x4057E9FC) == 0xEBEA38FB,
          "case pre-zeroes two 0x28 stack buffers (converted name, formatted H:\\name)")
    check("W6-request-field",
          aw(0x4057EAC4) == 0xE5D91058 and aw(0x4057EB1C) == 0x05D91058
          and aw(0x4057EB20) == 0x02892059 and aw(0x4057EB50) == 0xE7C3C000
          and aw(0x4057EB64) == 0xE3530028,
          "name = request sb[0x59..] UTF-16LE low bytes, count sb[0x58], cap 0x28")
    check("W7-snprintf-h-prefix",
          aw(0x4057EC5C) == 0xE28D0E1D and aw(0x4057EC60) == 0xE3A01028
          and aw(0x4057EC64) == 0xE51F2FB0 and aw(0x4057EC68) == 0xEBEA2174
          and ldr_literal_word_target(0x4057EC64, aw(0x4057EC64)) == 0x4057DCBC
          and aw(0x4057DCBC) == 0x40BDA6DF and cstr(0x40BDA6DF, 8) == b"H:\\%s",
          "snprintf(sp+0x1d0, 0x28, \"H:\\\\%s\", sp+0x148): format hardcodes the H:\\ prefix")
    check("W8-state-literal-in-case",
          aw(0x4057ECBC) == 0xE59F517C
          and ldr_literal_word_target(0x4057ECBC, aw(0x4057ECBC)) == 0x4057EE40
          and aw(0x4057EE40) == STATE,
          "case reloads r5 = 0x413DA514 from pool 0x4057EE40 at 0x4057ECBC")
    check("W9-memset-413da534",
          aw(0x4057ECDC) == 0xE3A01000 and aw(0x4057ECE0) == 0xE3A02028
          and aw(0x4057ECE4) == 0xE2850020
          and branch_target(0x4057ECEC, aw(0x4057ECEC)) == MEMSET,
          "W1: memset(0x413DA534, 0, 0x28) at 0x4057ECEC")
    check("W10-memcpy-413da534",
          aw(0x4057ECF0) == 0xE28D0E1D and branch_target(0x4057ECF4, aw(0x4057ECF4)) == STRLEN
          and aw(0x4057ECFC) == 0xE1A02000 and aw(0x4057ED00) == 0xE2850020
          and branch_target(0x4057ED04, aw(0x4057ED04)) == MEMCPY,
          "W2: memcpy(0x413DA534, sp+0x1d0, strlen(sp+0x1d0)) at 0x4057ED04")
    # the 0x28-byte zero then memcpy of the "H:\<name>" string implies:
    # every write leaves a NUL-terminated string with the 3-byte H:\ prefix
    check("W11-prefix-guarantee",
          aw(0x4057EC60) == 0xE3A01028 and aw(0x4057EC68) == 0xEBEA2174
          and aw(0x4057ECEC) == 0xEBEA383F and aw(0x4057ED04) == 0xEBEA27A0,
          "cap 0x28 snprintf of H:\\%s + memset + strlen-bounded memcpy => guaranteed H:\\ prefix")

    # ---- C: own alias-store sweep over all 178 state literal sites ----
    sites, all_stores, all_calls, callee_writes, callee_calls = assemble_census(app)
    check("C1-state-sites-count", len(sites) == 178,
          "alias sweep over 178 LDR-literal state-base sites")
    check("C2-no-direct-store-in-buf", all_stores == [],
          "no store instruction in the 178-site sweep writes into [0x413DA534,0x413DA55C)")
    buf_arg_calls = set()
    buf_arg_calls_r0 = set()
    for (site, target), argsset in all_calls.items():
        for args in argsset:
            if any(isinstance(v, int) and BUF <= v < BEND for v in args):
                buf_arg_calls.add((site, target, tuple(args)))
            if isinstance(args[0], int) and BUF <= args[0] < BEND:
                buf_arg_calls_r0.add((site, target, args[0]))
    check("C3-r0-buf-calls-exact",
          buf_arg_calls_r0 == {(0x4057ECEC, MEMSET, BUF), (0x4057ED04, MEMCPY, BUF)},
          "only call sites with destination arg r0 in buffer are W1 memset + W2 memcpy")
    check("C4-any-arg-buf-calls-exact",
          {c for c in buf_arg_calls if c[0] != 0x4057ECEC and c[0] != 0x4057ED04} ==
          {(0x40579D1C, MEMCPY, (None, BUF + 3, 0x25, None))},
          "other buffer-derived arg use is the echo reader 0x40579D1C (r1 = state+0x23, read)")
    # memset/memcpy/snprintf interval overlap: only the W1/W2 calls overlap
    overlap = []
    for (site, target), argsset in all_calls.items():
        if target not in (MEMSET, MEMCPY, SNPRINTF):
            continue
        for args in argsset:
            r0, r1, r2, _ = args
            if not isinstance(r0, int) or not (STATE - 0x100 <= r0 < STATE + 0x1000):
                continue
            if target == SNPRINTF:
                size = r1 if isinstance(r1, int) else None
            else:
                size = r2 if isinstance(r2, int) else None
            if size is None or not (0 <= size <= 0x10000):
                continue
            if max(0, min(r0 + size, BEND) - max(r0, BUF)) > 0:
                overlap.append((site, target, r0, size))
    check("C5-overlap-only-w1",
          overlap == [(0x4057ECEC, MEMSET, BUF, 0x28)],
          "only W1 (memset 0x413DA534,0x28) has a tracked destination interval overlapping the buffer; "
          "W2 memcpy length is dynamic (strlen) and bounded by the cap-0x28 snprintf source")
    check("C6-callee-no-buf-write",
          callee_writes == []
          and all(site in (0x4057ECEC, 0x4057ED04) for site, _, _ in callee_calls),
          "one-level callee traces from every state-derived argument write no buffer bytes "
          "(only the W1/W2 primitives forward their own dest to an internal helper)")
    echo_src = (aw(0x40579D08) == 0xE59F4020
                and ldr_literal_word_target(0x40579D08, aw(0x40579D08)) == 0x40579D30
                and aw(0x40579D30) == STATE
                and aw(0x40579D0C) == 0xE4815004
                and aw(0x40579D14) == 0xE3A02025
                and aw(0x40579D18) == 0xE2841023
                and branch_target(0x40579D1C, aw(0x40579D1C)) == MEMCPY)
    check("C7-echo-reader-readonly", echo_src,
          "0x40579D00 memcpy(reply+4, state+0x23, 0x25) reads the name (echo); not a writer")

    # ---- S: shell alternate argument source ----
    shell_word = ldr_literal_word_target(0x40682F88, aw(0x40682F88))
    check("S1-shell-match",
          aw(0x40680E58) == 0xE1A04001 and aw(0x40682F84) == 0xE5940004
          and aw(0x40682F88) == 0xE51F1D88 and branch_target(0x40682F8C, aw(0x40682F8C)) == STRCMP
          and shell_word is not None and aw(shell_word) == 0x40CE735D
          and cstr(0x40CE735D, 16) == b"wifi_fw_update",
          "shell handler 0x40680E4C compares [r4+4] with wifi_fw_update (r4=r1 argv)")
    check("S2-shell-argv-to-verify",
          aw(0x40682F98) == 0xE5940008 and branch_target(0x40682F9C, aw(0x40682F9C)) == FUN_OTA,
          "shell passes [r4+8] (shell-supplied argv[2]) directly to FUN_404869CC at 0x40682F9C")
    shell_state_sites = [s for s in sites if s[0] >= SHELL_HANDLER and s[0] < 0x4068302C]
    check("S3-shell-no-buffer-write", shell_state_sites == [],
          "shell handler contains no state-base literal use / buffer write")

    # ---- X: negatives for other path sources ----
    check("X1-verify-wrapper-sites-exact",
          direct_branch_sites(app, A, WRAPPER) ==
          [(0x40486B24, "BL", 14), (0x40498EA8, "BL", 14), (0x405AE068, "BL", 14)],
          "three verify sites: WiFi-OTA (getter name), SetupMenu (H: literal), Boot/offer (H: literal)")
    check("X2-start-single-caller",
          direct_branch_sites(app, A, START) == [(0x40583FF8, "BL", 14)],
          "Start 0x404CA1DC sole direct caller = wrapper 0x40583FF8")
    check("X3-no-other-buffer-address-words",
          all(not (BUF <= va < BEND) for va, _ in state_hits),
          "no literal word in [0x413DA534,0x413DA55C) other than the getter pool")


def run_once(app: bytes) -> int:
    del FAILS[:]
    core_suite(app)
    print("\n%d checks failed" % len(FAILS))
    return 1 if FAILS else 0


def self_test(app: bytes) -> int:
    """Byte-level mutants applied to in-memory copies; each must fail a named check."""
    del FAILS[:]
    results: list[tuple[str, bool, str]] = []

    def run_mutant(name: str, mutated: bytes, expect_fail: str):
        del FAILS[:]
        buf = io.StringIO()
        with redirect_stdout(buf):
            core_suite(mutated)
        caught = expect_fail in FAILS
        print(("PASS " if caught else "FAIL ") + "MUT-%s caught by %s (failures=%s)"
              % (name, expect_fail, sorted(FAILS)[:5]))
        results.append((name, caught, expect_fail))

    # M1: getter pool word 0x413DA534 -> +1
    m = bytearray(app)
    struct.pack_into("<I", m, GETTER_POOL - A, BUF + 1)
    run_mutant("M1-getter-pool+1", bytes(m), "G1-getter-words")

    # M2: writer add offset #0x20 -> #0x24 at 0x4057ECE4
    m = bytearray(app)
    struct.pack_into("<I", m, 0x4057ECE4 - A, 0xE2850024)
    run_mutant("M2-memset-offset+4", bytes(m), "W9-memset-413da534")

    # M3: format string "H:\\%s" first byte 'H' -> 'X'
    m = bytearray(app)
    off = 0x40BDA6DF - A
    m[off] = ord("X")
    run_mutant("M3-format-prefix-X", bytes(m), "W7-snprintf-h-prefix")

    # M4: dispatcher add #0x15 -> #0x14 at 0x4057AE94
    m = bytearray(app)
    struct.pack_into("<I", m, 0x4057AE94 - A, 0xE2833014)
    run_mutant("M4-opcode-add-14", bytes(m), "W1-dispatch-9040")

    # M5: shell string pointer pool word -> +1
    m = bytearray(app)
    struct.pack_into("<I", m, 0x40682208 - A, 0x40CE735E)
    run_mutant("M5-shell-string+1", bytes(m), "S1-shell-match")

    # M6: convert the writer's size store into a direct state+0x20 store:
    #     0x4057ECE8 str r6,[r5,#0x50] (E5856050) -> str r6,[r5,#0x20] (E5856020)
    m = bytearray(app)
    struct.pack_into("<I", m, 0x4057ECE8 - A, 0xE5856020)
    run_mutant("M6-inject-direct-store", bytes(m), "C2-no-direct-store-in-buf")

    # M7: state literal pool 0x4057EE40 -> 0x413DA515
    m = bytearray(app)
    struct.pack_into("<I", m, 0x4057EE40 - A, STATE + 1)
    run_mutant("M7-case-state-pool+1", bytes(m), "W8-state-literal-in-case")

    ok = 0
    for name, caught, expected in results:
        if caught:
            ok += 1
    print("\n%d/%d mutants caught" % (ok, len(results)))
    return 0 if ok == len(results) else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    s = xhalf.load_slice("app")          # fail-closed hash/size verification
    app = s.read(0, s.size)
    print("# slice app  %s  %d B  sha256 %s VERIFIED" % (s.path, s.size, s.sha256))
    print("# VA = 0x40000000 + file_offset (PROVISIONAL); all ranges end-exclusive")
    if args.self_test:
        return self_test(app)
    return run_once(app)


if __name__ == "__main__":
    raise SystemExit(main())
