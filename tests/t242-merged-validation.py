#!/usr/bin/env python3
"""T-242 — independent validation of the T-241 merged-gadget (two-pop) variant.

Validator's own deterministic, slice-hash-pinned checks (no USB, no device,
no stdin).  Deliberately separate from tests/t241-merged-round.py: this file
re-derives the verdict from the bytes and the tool outputs with its own
scanners/decoders (importing scripts/analysis/xhalf.py for verification and
branch recomputation — never copying its loader), plus dead-scanner controls
and a synthetic positive control so a zero is not vacuous.

Covers T-242 claims 1, 3, 4, 6 (3/4 are the six-probe negative and the
DCCSW-caller/dispatcher facts; 1 is the plan encoding + identity hashes;
6 is the contract re-derivation).  Stub-suite non-vacuity (claim 2) and the
DCCSW reasoning (claim 5) are graded in research/validation/T-242.md by
source inspection, not by re-running the t241 stub (repeated interpretation
is not validation).

Usage: python3 -I tests/t242-merged-validation.py [--check]
Exit 0 = every check PASS; 1 = a check failed; 2 = a tool/slice could not be loaded.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.normpath(os.path.join(HERE, "..", "tools", "h12", "sidc-payload.py"))
ANALYSIS_DIR = os.path.normpath(os.path.join(HERE, "..", "scripts", "analysis"))
INDEX_PATH = os.path.normpath(
    os.path.join(HERE, "..", "research", "tooling", "firmware-2.00-app-index.json")
)

#: Pinned provenance (INDEX.md / xhalf.py / T-240 contract).
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"
PLAN_SHA256 = "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300"
CHECK_IMAGE_SHA256 = "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157"
MERGED_PLAN_SHA256 = "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a"

MERGED = 0x40002740
DCCISW = 0x40002618
ICIALLU = 0x40002720
DCCSW = 0x40002660
DISPATCH = 0x40002750
TRAMP_DCCISW = 0x400026F0
TRAMP_DCCSW = 0x40002710

sys.path.insert(0, ANALYSIS_DIR)
import xhalf  # noqa: E402


def _u32(slice_, va):
    return slice_.read_u32(slice_.va_to_off(va))


def _sign26(v):
    return v - (1 << 26) if (v & (1 << 25)) else v


def _my_target(word, va):
    """Own A32 B/BL/BLX(imm) target recomputation (independent of xhalf)."""
    if ((word >> 28) & 0xF) == 0xF:  # BLX(imm): H << 1
        imm = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 1) << 1)
        return (va + 8 + _sign26(imm)) & 0xFFFFFFFF
    imm = (word & 0xFFFFFF) << 2
    return (va + 8 + _sign26(imm)) & 0xFFFFFFFF


def _is_branch(word):
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5


def _is_blx(word):
    return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0x5


def _mcr_fields(word):
    return (
        (word >> 8) & 0xF,  # coproc
        (word >> 21) & 0x7,  # opc1
        (word >> 12) & 0xF,  # Rt
        (word >> 16) & 0xF,  # CRn
        word & 0xF,  # CRm
        (word >> 5) & 0x7,  # opc2
    )


def _load_tool():
    spec = importlib.util.spec_from_file_location("sidc_payload_t242", TOOL)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {TOOL}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _capture(fn):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = fn()
    return out.getvalue(), rc


class Checker:
    def __init__(self, quiet):
        self.quiet = quiet
        self.n = 0
        self.fails = []

    def check(self, name, fn):
        self.n += 1
        try:
            detail = fn()
        except Exception as exc:  # noqa: BLE001
            self.fails.append((name, exc))
            print(f"FAIL  {name}: {type(exc).__name__}: {exc}")
            return
        if not self.quiet:
            print(f"PASS  {name}" + (f"  ({detail})" if detail else ""))

    def summary(self):
        ok = self.n - len(self.fails)
        print(f"\nT-242 merged-validation: {ok}/{self.n} checks PASS"
              + ("" if not self.fails else f" — {len(self.fails)} FAILED"))
        return 0 if not self.fails else 1


# --- shared scan (whole slice, run once) ------------------------------------

class Scan:
    """One whole-slice pass for B/BL, BLX(imm) and whole-word equality."""

    def __init__(self, slice_):
        self.slice = slice_
        blob = slice_.read(0, slice_.size)
        self.nwords = slice_.size // 4
        self.words = struct.unpack(f"<{self.nwords}I", blob[: self.nwords * 4])
        targets = {MERGED, DCCISW, ICIALLU, DCCSW, TRAMP_DCCSW, DISPATCH}
        self.b = {t: [] for t in targets}
        self.bl = {t: [] for t in targets}
        self.blx = {t: [] for t in targets}
        self.lit = {t: [] for t in targets}
        for i, w in enumerate(self.words):
            va = 0x40000000 + i * 4
            if w in targets:
                self.lit[w].append(va)
            if _is_branch(w) or _is_blx(w):
                t = _my_target(w, va)
                if t in targets:
                    if _is_blx(w):
                        self.blx[t].append(va)
                    elif (w >> 24) & 1:
                        self.bl[t].append(va)
                    else:
                        self.b[t].append(va)


def main(argv):
    quiet = "--check" in argv
    try:
        slice_ = xhalf.load_slice("app")
        mod = _load_tool()
        index = xhalf.FunctionIndex()
    except Exception as exc:  # noqa: BLE001
        print(f"BLOCKED: cannot load slice/tool/index: {exc}")
        return 2
    scan = Scan(slice_)
    c = Checker(quiet)

    c.check("slice SHA-256 pinned (xhalf verification)", lambda: _slice_pin(slice_))
    c.check("index SHA-256 pinned (INDEX.md)", lambda: _index_pin())
    c.check("merged contract words [0x40002740,0x40002750)",
            lambda: _contract_words(slice_))
    c.check("branch arithmetic (raw imm24 == xhalf.branch_target)",
            lambda: _branch_arith(slice_))
    c.check("MCR field decodes (DCCSW / DCCISW / ICIALLU)",
            lambda: _mcr_decodes(slice_))
    c.check("DCCSW loop: 512 ops, final r0 = 0x2000",
            lambda: _loop_trace(slice_))
    c.check("merged entry: 0 B/BL, 0 BLX(imm), 0 literal words",
            lambda: _merged_zero(scan))
    c.check("dead-scanner control: neighbours' references recovered",
            lambda: _controls(scan))
    c.check("synthetic positive control: scanner finds a planted BL",
            lambda: _positive_control(slice_))
    c.check("dispatcher table: seven words, no merged slot",
            lambda: _dispatcher_table(slice_))
    c.check("function index: merged absent, neighbours present",
            lambda: _index_probe(slice_, index))
    c.check("fall-through: word at 0x4000273C is bx lr",
            lambda: _fallthrough(slice_))
    c.check("DCCSW callers: exactly 2 BL (0x40002714, 0x40002744)",
            lambda: _dccsw_callers(scan))
    c.check("seven BL 0x40002750 sites, mov r0 #0x200 -> entry 5 -> DCCISW",
            lambda: _dispatcher_mapping(slice_, scan))
    c.check("plan identities: default / check-image / merged hashes",
            lambda: _plan_hashes(mod))
    c.check("merged plan encoding: order, hook blocks, exactly two pops",
            lambda: _plan_encoding(mod))

    return c.summary()


def _slice_pin(slice_):
    if slice_.sha256 != APP_SHA256:
        raise AssertionError(f"slice sha {slice_.sha256} != pinned {APP_SHA256}")
    if slice_.size != 14_910_464:
        raise AssertionError(f"slice size {slice_.size} != 14910464")
    return f"{APP_SHA256[:16]}…, 14,910,464 B, 3,727,616 words"


def _index_pin():
    h = hashlib.sha256(open(INDEX_PATH, "rb").read()).hexdigest()
    if h != INDEX_SHA256:
        raise AssertionError(f"index sha {h} != pinned {INDEX_SHA256}")
    return f"{INDEX_SHA256[:16]}…"


def _contract_words(slice_):
    got = [_u32(slice_, va) for va in (0x40002740, 0x40002744, 0x40002748, 0x4000274C)]
    want = [0xE1A0300E, 0xEBFFFFC5, 0xE1A0E003, 0xEAFFFFF3]
    if got != want:
        raise AssertionError(f"got {[hex(x) for x in got]} want {[hex(x) for x in want]}")
    return ", ".join(f"{x:08X}" for x in got)


def _branch_arith(slice_):
    for va, want in ((0x40002744, 0x40002660), (0x4000274C, 0x40002720)):
        w = _u32(slice_, va)
        mine = _my_target(w, va)
        theirs = xhalf.branch_target(w, va)
        if mine != want or theirs != want:
            raise AssertionError(f"{va:#x}: mine {mine:#x} xhalf {theirs:#x} want {want:#x}")
    return "0x40002744->0x40002660, 0x4000274C->0x40002720 (both decoders agree)"


def _mcr_decodes(slice_):
    cases = [
        (0x40002664, (15, 0, 0, 7, 10, 2)),  # DCCSW c7,c10,2
        (0x4000261C, (15, 0, 0, 7, 14, 2)),  # DCCISW c7,c14,2
        (0x40002720, (15, 0, 0, 7, 5, 0)),  # ICIALLU c7,c5,0
    ]
    for va, want in cases:
        got = _mcr_fields(_u32(slice_, va))
        if got != want:
            raise AssertionError(f"{va:#x}: {got} != {want}")
    return "DCCSW p15,0,r0,c7,c10,2; DCCISW c7,c14,2; ICIALLU c7,c5,0"


def _loop_trace(slice_):
    # words of the DCCSW loop (guards the simulation inputs are the bytes).
    got = [_u32(slice_, va) for va in range(0x40002660, 0x40002684, 4)]
    want = [0xE3A00000, 0xEE070F5A, 0xE2900101, 0x3AFFFFFC, 0xE2800040,
            0xE3100A02, 0x0AFFFFF9, 0xF57FF04F, 0xE12FFF1E]
    if got != want:
        raise AssertionError(f"loop words drifted: {[hex(x) for x in got]}")
    r0 = 0
    ops = 0
    for _ in range(1000):
        for _way in range(4):
            ops += 1
            nxt = (r0 + 0x40000000) & 0xFFFFFFFF
            carry = 1 if nxt < r0 else 0  # adds carry; blo taken iff C==0
            r0 = nxt
            if carry:
                break
        r0 = (r0 + 0x40) & 0xFFFFFFFF
        if r0 & 0x2000:
            break
    if ops != 512 or r0 != 0x2000:
        raise AssertionError(f"ops={ops} r0={r0:#x}, want 512 / 0x2000")
    return "512 MCRs, r0=0x2000 (4 ways x 128 sets)"


def _merged_zero(scan):
    if scan.b[MERGED] or scan.bl[MERGED] or scan.blx[MERGED] or scan.lit[MERGED]:
        raise AssertionError(
            f"B={scan.b[MERGED]} BL={scan.bl[MERGED]} "
            f"BLX={scan.blx[MERGED]} lit={scan.lit[MERGED]}")
    return "0 / 0 / 0 / 0 over 3,727,616 aligned words"


def _controls(scan):
    want_bl_dccisw = [0x4000116C, 0x40001224, 0x400026F4]
    want_bl_iall = [0x40001168]
    want_b_iall = [0x4000274C]
    want_lit_iall = [0x40002774]
    if scan.bl[DCCISW] != want_bl_dccisw:
        raise AssertionError(f"DCCISW BL {scan.bl[DCCISW]} != {want_bl_dccisw}")
    if scan.bl[ICIALLU] != want_bl_iall or scan.b[ICIALLU] != want_b_iall:
        raise AssertionError(f"ICIALLU refs {scan.bl[ICIALLU]} / {scan.b[ICIALLU]}")
    if scan.lit[ICIALLU] != want_lit_iall:
        raise AssertionError(f"ICIALLU lit {scan.lit[ICIALLU]} != {want_lit_iall}")
    return "DCCISW 3 BL; ICIALLU 1 BL + 1 B + 1 table word (all as reported)"


def _positive_control(slice_):
    # Encode BL 0x40010000 -> 0x40002740 (imm24 = (target-(pc+8))>>2) and prove
    # the target recomputation recovers MERGED; likewise a BLX(imm) with H=1.
    va = 0x40010000
    imm = ((MERGED - (va + 8)) >> 2) & 0xFFFFFF
    bl_word = 0xEB000000 | imm
    if _my_target(bl_word, va) != MERGED:
        raise AssertionError("synthetic BL not recovered")
    if xhalf.branch_target(bl_word, va) != MERGED:
        raise AssertionError("xhalf disagrees on synthetic BL")
    # BLX(imm) H=1 to a 2-aligned (Thumb) entry: the H<<1 bit must be honoured.
    thumb = 0x40002742
    imm26 = (thumb - (va + 8)) & 0xFFFFFFFF
    h = (imm26 >> 1) & 1
    imm24 = (imm26 >> 2) & 0xFFFFFF
    blx_word = 0xFA000000 | (h << 24) | imm24
    if _my_target(blx_word, va) != thumb:
        raise AssertionError("synthetic BLX(H=1) not recovered")
    # Negative control: the same encoding one word later must NOT target MERGED.
    if _my_target(bl_word, va + 4) == MERGED:
        raise AssertionError("shifted-offset control failed")
    return "planted BL + BLX(H=1) recovered; shifted-offset control negative"


def _dispatcher_table(slice_):
    got = [_u32(slice_, va) for va in range(0x40002768, 0x40002784, 4)]
    want = [0xE320F000, 0xE320F000, 0x40002700, 0x40002720, 0, 0x40002710, 0x400026F0]
    if got != want:
        raise AssertionError(f"table {[hex(x) for x in got]} != {[hex(x) for x in want]}")
    if MERGED in got:
        raise AssertionError("merged slot present")
    return "0x40002768..0x40002780: nop,nop,0x40002700,0x40002720,0,0x40002710,0x400026F0"


def _index_probe(slice_, index):
    if index.by_addr(MERGED) is not None or index.by_addr(0x40002744) is not None:
        raise AssertionError("index unexpectedly contains the merged entry")
    if any(r["va"] == MERGED for r in index.all()):
        raise AssertionError("exact index entry unexpectedly present")
    rec_d = index.by_addr(DCCISW)
    rec_i = index.by_addr(ICIALLU)
    if rec_d is None or rec_i is None:
        raise AssertionError("index lost a neighbour (control failed)")
    if len(index) != 27_683:
        raise AssertionError(f"index record count {len(index)} != 27683")
    return "by_addr(0x40002740)=None; neighbours indexed; 27,683 records"


def _fallthrough(slice_):
    w = _u32(slice_, 0x4000273C)
    if w != 0xE12FFF1E:
        raise AssertionError(f"word @0x4000273C = {w:08X}, want E12FFF1E (bx lr)")
    return "E12FFF1E (bx lr) — no fall-through entry"


def _dccsw_callers(scan):
    if scan.bl[DCCSW] != [0x40002714, 0x40002744]:
        raise AssertionError(f"DCCSW BL {scan.bl[DCCSW]} != [0x40002714, 0x40002744]")
    if scan.b[DCCSW] or scan.blx[DCCSW] or scan.lit[DCCSW]:
        raise AssertionError("unexpected B/BLX/literal reach to 0x40002660")
    return "exactly 0x40002714 (entry 0x40002710) + 0x40002744 (merged entry)"


def _dispatcher_mapping(slice_, scan):
    sites = scan.bl[DISPATCH]
    want_sites = [0x4016F18C, 0x4016F384, 0x4016F5C4, 0x4016F66C,
                  0x4017E904, 0x401B1EFC, 0x4031A440]
    if sites != want_sites:
        raise AssertionError(f"dispatcher BL sites {sites} != {want_sites}")
    for va in sites:
        prev = _u32(slice_, va - 4)
        if prev != 0xE3A00C02:
            raise AssertionError(f"{va:#x}: prev {prev:08X} != E3A00C02 (mov r0,#0x200)")
    # (0x200 >> 8) + 3 = 5; effective base is pc+8 = 0x4000276C.
    idx = (0x200 >> 8) + 3
    slot_va = 0x4000276C + idx * 4
    if slot_va != 0x40002780 or _u32(slice_, slot_va) != TRAMP_DCCISW:
        raise AssertionError("entry 5 does not land on 0x400026F0")
    tramp_bl = _my_target(_u32(slice_, TRAMP_DCCISW + 4), TRAMP_DCCISW + 4)
    if tramp_bl != DCCISW:
        raise AssertionError(f"0x400026F4 BL -> {tramp_bl:#x}, want 0x40002618")
    # Entry 4 needs (orig >> 8) + 3 == 4, i.e. orig in 0x100..0x1FF.  Every
    # observed site loads 0x200 (entry 5), so no observed site reaches entry 4.
    for va in sites:
        if (0x200 >> 8) + 3 == 4:
            raise AssertionError(f"{va:#x} maps to entry 4 (unexpected)")
    if idx == 4:
        raise AssertionError("entry index unexpectedly 4")
    return "7 sites all mov 0x200; idx 5 -> 0x400026F0 -> bl 0x40002618; entry 4 unreached"


def _plan_hashes(mod):
    default, rc1 = _capture(mod.plan)
    if rc1 != 0 or hashlib.sha256(default.encode()).hexdigest() != PLAN_SHA256:
        raise AssertionError("default --plan hash drifted")
    check, rc2 = _capture(mod._check_image)
    if rc2 != 0 or hashlib.sha256(check.encode()).hexdigest() != CHECK_IMAGE_SHA256:
        raise AssertionError("default --check-image hash drifted")
    merged, rc3 = _capture(mod.plan_merged)
    if rc3 != 0 or hashlib.sha256(merged.encode()).hexdigest() != MERGED_PLAN_SHA256:
        raise AssertionError("merged --plan hash drifted")
    return "649ba660…300 / a375d2e7…0157 / b7cea08b…c3a"


def _plan_encoding(mod):
    text, _ = _capture(mod.plan_merged)
    lines = text.splitlines()

    def at(needle):
        for i, line in enumerate(lines):
            if needle in line:
                return i
        raise AssertionError(f"plan text missing: {needle!r}")

    family = list(mod.FAMILY)
    if family != [0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]:
        raise AssertionError(f"FAMILY drifted: {family}")
    i_merge = at("install merged gadget 0x40002740")
    i_post = at("post-merged-pop heads")
    i_restore_m = at("RESTORE the installed hook family BEFORE the reseat")
    i_payload = at("install the host payload 0x40e4e900")
    i_counter = at("COUNTER read (+0xA1A")
    i_heads_p = at("post-payload heads")
    i_tail = at("post-payload COLDDATA tail")
    i_final = at("final COUNTER read")
    # Two RESTOREs; the first must be the merged one, before the card-IN pause.
    pauses = [i for i, line in enumerate(lines) if line.startswith("# PAUSE")]
    if len(pauses) != 4:
        raise AssertionError(f"pause count {len(pauses)} != 4 (want exactly two pops)")
    if not (i_merge < i_post < i_restore_m < pauses[1] < i_payload
            < i_counter < i_heads_p < i_tail < i_final):
        raise AssertionError("merged plan ordering violated")
    # Hook-block payloads: merged install carries 0x40002740, payload carries
    # 0x40E4E900, restores carry the family word 0x4005B90C, neighbours intact.
    if "p3=0x40002740" not in lines[i_merge]:
        raise AssertionError("merged install block wrong")
    if "p3=0x40E4E900" not in lines[i_payload]:
        raise AssertionError("payload install block wrong")
    for line in lines:
        if "RESTORE" in line and "p3=0x4005B90C" not in line:
            raise AssertionError("restore block wrong")
        if "install merged" in line or "install the host payload" in line:
            for nb in ("p2=0x4005B8E4", "p4=0x4005B72C", "p5=0x40E62C58"):
                if nb not in line:
                    raise AssertionError(f"neighbour dropped: {nb}")
    if f"{mod.GADGET_D:#010x}" in text or f"{mod.GADGET_I:#010x}" in text:
        raise AssertionError("merged plan still installs a referenced gadget")
    return "install->reads->RESTORE->reseat at both pops; 4 pauses; neighbours intact"


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
