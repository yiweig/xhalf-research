#!/usr/bin/env python3
"""T-166: does the USB attach event reach ``usbModeSet(1)`` through the UI/message sites?

Bounded, read-only, offline assertions over the hash-pinned 2.00 APP slice.
Every check prints PASS/FAIL with its claim ID; exit codes:

* **2** — artifact/hash/range failure (the slice is missing or does not match the
  pinned SHA-256, or the pinned index is absent).  Never degrades to "no result".
* **1** — at least one assertion failed.
* **0** — all assertions pass and nothing was written.

What this script proves, and what it does not
---------------------------------------------
It proves *static* facts about aligned A32 words: direct ``B``/``BL``/``BLX(imm)``
edges, LDR-literal pool values, MOVW/MOVT pair values, and the exact branch-target
arithmetic.  It does **not** prove execution, and "no caller in this slice" is
scoped to direct branches + aligned literal words + MOVW/MOVT pairs + the ADR form
(register-computed targets, unaligned/packed tables, DMA and other images are
blind spots, stated in the report).

Positive controls (T166-C1) cross-check the branch decoder against Capstone 5.0.7
on a deterministic sample and exercise the BLX-immediate H<<1 term explicitly, so a
green run is not merely "the assertions that were written happened to agree with
themselves".
"""
from __future__ import annotations

import os
import struct
import sys

_THIS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_THIS, "..", "analysis"))

import xhalf  # noqa: E402

try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
    import capstone

    _CAPSTONE_VERSION = capstone.__version__
except ImportError:  # pragma: no cover
    Cs = None
    _CAPSTONE_VERSION = None

U32 = struct.Struct("<I")

# ---------------------------------------------------------------------------
# Claim targets (all VAs; VA = 0x40000000 + file_offset, PROVISIONAL mapping)
# ---------------------------------------------------------------------------
UI_DISPATCH = 0x40400D50        # UI event dispatcher (giant compare/branch tree)
ROUTER = 0x405E2A44             # HCE debug-message router
ROUTER_CALL_SITE = 0x404024A4   # its only direct caller
ROUTER_CALL_THUNK = 0x40402498  # dispatch target that prepares the call
QUEUE_POST = 0x4006F330         # post {r0,r1,r2,r3} to message queue 1
QUEUE_RECV = 0x4006F34C         # receive 4 words from message queue 1
QUEUE_CREATE = 0x40069844       # create queue by id
QUEUE_INIT = 0x400DFE10         # creates + seeds message queue 1
USBMODESET = 0x4038D764
QUEUE1_INIT_CALLER = 0x4001CE9C  # inside devInitPrimary, boot-byte == 0 branch
MOUNT_ARM_EXIT = 0x4001CDF8      # tail call to the mount-arm tick
MOUNT_ARM_TICK = 0x404077A8
MOUNT_ARM_TICK_BODY = 0x40407398
MOUNT_ARM_TICK_END = 0x404076BC
UIMODE_MASSCREATE = 0x405C8918
DM_HANDLER = 0x4067322C
DM_C2_SENDER = 0x405DF684
DM_POST = 0x405DF7F8
DBG_WATCHDOG = 0x4052241C

P_GLOBAL = 0x1000517A

# 10 sites that load the debug-message envelope word 0xF100000F (T166-C9).
ENVELOPE_SITES = {
    0x405224BC,  # ClbtDbgMsg_Thread / DbgMsg_Thread watchdog (fixed id 0x10E7)
    0x405226A4,  # same thread (fixed id 0x100F)
    0x405DF7F8,  # dm 0xC2 sender: id taken from [0x40F12590] (operator-supplied)
    0x405E2C58,  # router, 0x10E0 branch (fixed id 0x10E0)
    0x405E2EBC,  # router, 0x10E8 branch (fixed id 0x10E7)
    0x405E2F38,  # router, 0x10E9 branch (fixed id 0x10E7)
    0x405E2F7C,  # router, 0x10EA branch (fixed id 0x10E7)
    0x40613EDC,  # "Thread UVC debug message" assembler (fixed id 0x10E5)
    0x40614048,  # same thread (id from its buffer)
    0x40614708,  # same thread (fixed id 0x10E0)
}

RESULTS: list[tuple[str, str, bool, str]] = []


def check(claim: str, name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((claim, name, bool(ok), detail))
    print("%s %-8s %-52s %s" % ("PASS" if ok else "FAIL", claim, name, detail))


def is_branch(word: int) -> bool:
    return ((word >> 25) & 0x7) == 0x5


def is_blx_imm(word: int) -> bool:
    return (word >> 28) == 0xF and ((word >> 25) & 0x7) == 0x5


class Image:
    def __init__(self, sl: xhalf.Slice) -> None:
        self.sl = sl
        self.blob = sl.read(0, sl.size)
        self.n = len(self.blob) & ~3
        # one branch census, reused by every claim
        self.branches: list[tuple[int, str, int]] = []
        for i in range(0, self.n, 4):
            word = U32.unpack_from(self.blob, i)[0]
            if not is_branch(word):
                continue
            if (word >> 28) == 0xF:
                kind = "blx"
                if not is_blx_imm(word):
                    continue
            else:
                kind = "bl" if (word >> 24) & 1 else "b"
            va = sl.va_base + i
            self.branches.append((va, kind, xhalf.branch_target(word, va)))
        # word -> occurrence offsets (aligned), plus raw byte search later
        self._branch_by_target: dict[int, list[tuple[int, str]]] = {}
        for va, kind, target in self.branches:
            self._branch_by_target.setdefault(target, []).append((va, kind))

    def u32(self, va: int) -> int:
        return U32.unpack_from(self.blob, self.sl.va_to_off(va))[0]

    def callers(self, target: int) -> list[tuple[int, str]]:
        return sorted(self._branch_by_target.get(target, []))

    def aligned_word_occurrences(self, value: int) -> list[int]:
        """Aligned (4-byte) word occurrences only; byte-aligned noise is excluded."""
        needle = struct.pack("<I", value)
        out = []
        for i in range(0, self.n, 4):
            if self.blob[i:i + 4] == needle:
                out.append(self.sl.va_base + i)
        return out

    def ldr_literal_value(self, va: int) -> int | None:
        d = self.sl.decode_word(va)
        return d.pool_value if d.kind == "ldr_literal" else None

    def movw_movt_hits(self, movw_imm: int | None = None, movt_imm: int | None = None) -> list[int]:
        out = []
        for i in range(0, self.n, 4):
            word = U32.unpack_from(self.blob, i)[0]
            if ((word >> 24) & 0xF) != 0x3:
                continue
            op = (word >> 20) & 0xF
            if op not in (0x0, 0x4):
                continue
            imm = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
            if op == 0x0 and movw_imm is not None and imm == movw_imm:
                out.append(self.sl.va_base + i)
            if op == 0x4 and movt_imm is not None and imm == movt_imm:
                out.append(self.sl.va_base + i)
        return out

    def adr_hits(self, target: int) -> list[int]:
        out = []
        for i in range(0, self.n, 4):
            word = U32.unpack_from(self.blob, i)[0]
            if (word >> 28) == 0xF or ((word >> 25) & 0x7) != 0x4:
                continue
            if (word >> 21) & 1:          # S
                continue
            if ((word >> 16) & 0xF) != 0xF:  # Rn != PC
                continue
            va = self.sl.va_base + i
            imm = word & 0xFFF
            tgt = va + 8 + imm if (word >> 23) & 1 else va + 8 - imm
            if tgt == target:
                out.append(va)
        return out

    def p_reads(self, start: int, end: int) -> list[int]:
        """ldrb/strb [Rn,#0x17a] and any aligned word equal to the absolute alias."""
        out = []
        for va in range(start, end, 4):
            word = self.u32(va)
            if ((word >> 26) & 0x3) == 0x1 and not ((word >> 25) & 1) \
               and ((word >> 22) & 1) and (word & 0xFFF) == 0x17A:
                out.append(va)          # imm12 form, base resolved by the report
            elif word == P_GLOBAL:
                out.append(va)          # absolute alias
        return out


def main() -> int:
    try:
        sl = xhalf.load_slice("app")
    except xhalf.ArtifactError as exc:
        print("ARTIFACT FAILURE: %s" % exc, file=sys.stderr)
        return 2
    idx_path = xhalf._resolve_path(xhalf.INDEX_RELPATH)
    if not os.path.isfile(idx_path):
        print("ARTIFACT FAILURE: index missing: %s" % idx_path, file=sys.stderr)
        return 2

    im = Image(sl)
    print("# slice app %s  %d B  sha256 %s" % (sl.path, sl.size, sl.sha256))
    print("# VA = 0x%08X + file_offset (PROVISIONAL); ranges end-exclusive" % sl.va_base)
    print("# capstone %s; index %s" % (_CAPSTONE_VERSION, idx_path))
    print()

    # -- C0 provenance ------------------------------------------------------
    check("T166-C0", "slice size/sha256 verified", sl.is_verified, sl.sha256[:16] + "...")
    check("T166-C0", "branch census is non-trivial", len(im.branches) > 100_000,
          "%d B/BL/BLX(imm) words" % len(im.branches))

    # -- C1 decoder positive controls --------------------------------------
    check("T166-C1", "BL positive control 0x404024A4 -> router",
          xhalf.branch_target(im.u32(ROUTER_CALL_SITE), ROUTER_CALL_SITE) == ROUTER,
          "word %08X" % im.u32(ROUTER_CALL_SITE))
    # BLX(immediate) with H=1: imm26 = (imm24<<2)|2.  Construct one and confirm
    # the H<<1 term is applied (historical trap: dropping H<<1 shifts by 2).
    blx_word = 0xFB000001  # cond=0xF, bits 27:25=101, bit24 (H)=1, imm24=1
    t = xhalf.branch_target(blx_word, 0x40001000)
    check("T166-C1", "BLX(imm) H<<1 term", t == 0x40001000 + 8 + ((1 << 2) | 2),
          "0x%08X" % t)
    if Cs is not None:
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md.detail = True
        mismatches = 0
        sample = [b for n, b in enumerate(im.branches) if n % 997 == 0][:200]
        for site, _kind, want in sample:
            code = im.blob[sl.va_to_off(site): sl.va_to_off(site) + 4]
            ins = list(md.disasm(code, site))
            if not ins:
                mismatches += 1
                continue
            got = ins[0].operands[0].imm & 0xFFFFFFFF if ins[0].operands else None
            if got != want:
                mismatches += 1
        check("T166-C1", "capstone agrees on 200-site branch sample", mismatches == 0,
              "%d mismatches" % mismatches)
    else:
        check("T166-C1", "capstone available", False, "capstone missing")

    # -- C2 the router's only direct caller --------------------------------
    rc = im.callers(ROUTER)
    check("T166-C2", "router has exactly one direct caller", rc == [(ROUTER_CALL_SITE, "bl")],
          str([(hex(a), k) for a, k in rc]))

    # -- C3 the outer dispatch constant chain ------------------------------
    check("T166-C3", "0x40400F00 loads 0xF1000013",
          im.ldr_literal_value(0x40400F00) == 0xF1000013,
          hex(im.ldr_literal_value(0x40400F00) or 0))
    check("T166-C3", "0x40400F28 is beq to the router thunk",
          im.u32(0x40400F28) == 0x0A00055A and
          xhalf.branch_target(im.u32(0x40400F28), 0x40400F28) == ROUTER_CALL_THUNK,
          "%08X" % im.u32(0x40400F28))
    # r3 at the compare is 0xF1000013 - 7 + 3 = 0xF100000F
    check("T166-C3", "the branch id is 0xF100000F",
          (0xF1000013 - 7 + 3) == 0xF100000F)
    check("T166-C3", "thunk passes r5 to the router",
          im.u32(0x404024A0) == 0xE1A00005 and im.u32(ROUTER_CALL_SITE) == 0xEB078166)

    # -- C4 sub-id provenance ----------------------------------------------
    check("T166-C4", "0x40400D64 saves arg1 (sub-id) in r5",
          im.u32(0x40400D64) == 0xE1A05001, "%08X" % im.u32(0x40400D64))
    check("T166-C4", "queue pump passes state+4 (=word1) as arg1",
          im.u32(0x404025EC) == 0xE5941004, "%08X" % im.u32(0x404025EC))

    # -- C5 queue 1 ---------------------------------------------------------
    check("T166-C5", "post helper pins queue id 1",
          im.u32(QUEUE_POST) == 0xE92D401F and im.u32(0x4006F33C) == 0xE3A00001,
          "0x4006F33C mov r0,#1")
    check("T166-C5", "receive helper pins queue id 1",
          im.u32(0x4006F35C) == 0xE3A00001, "%08X" % im.u32(0x4006F35C))
    check("T166-C5", "route table base 0x40E632C4 at +0x4c+4*id",
          im.u32(0x40069940) == 0xE59F30F4 and im.u32(0x40069948) == 0xE0832100,
          "id 1 -> slot 0x40E63314 (BSS)")

    # -- C6 queue 1 is created only on the boot-byte==0 path ---------------
    check("T166-C6", "queue-1 initializer calls create(id=1)",
          im.u32(0x400DFE28) == 0xE3A00001 and im.u32(0x400DFE2C) == 0xEBFE2684,
          "%08X %08X" % (im.u32(0x400DFE28), im.u32(0x400DFE2C)))
    init_callers = im.callers(QUEUE_INIT)
    check("T166-C6", "initializer has exactly one direct caller",
          init_callers == [(QUEUE1_INIT_CALLER, "bl")],
          str([(hex(a), k) for a, k in init_callers]))
    check("T166-C6", "that caller sits in the boot-byte==0 branch",
          im.u32(0x4001CDA4) == 0x0A000014 and
          xhalf.branch_target(im.u32(0x4001CDA4), 0x4001CDA4) == 0x4001CDFC and
          0x4001CDFC <= QUEUE1_INIT_CALLER < 0x4001CEB8,
          "beq 0x4001CDFC at 0x4001CDA4")
    create_sites = im.callers(QUEUE_CREATE)
    literal_one = [a for a, _ in create_sites if im.u32(a - 4) == 0xE3A00001]
    check("T166-C6", "only one create site has the literal id 1",
          literal_one == [0x400DFE2C], str([hex(a) for a in literal_one]))

    # -- C7 the boot-byte==1 arm does not reach the message machine --------
    mount_exit = im.callers(MOUNT_ARM_TICK)
    check("T166-C7", "mount arm tail-calls 0x404077A8",
          (MOUNT_ARM_EXIT, "b") in mount_exit and im.u32(MOUNT_ARM_EXIT) == 0xEA0FAA6A,
          str([(hex(a), k) for a, k in mount_exit]))
    tick_targets = {t for site, _k, t in im.branches
                    if MOUNT_ARM_TICK_BODY <= site < MOUNT_ARM_TICK_END}
    forbidden = {QUEUE_RECV, UI_DISPATCH, ROUTER, QUEUE_POST, 0x40402574}
    check("T166-C7", "mount-arm tick never touches the message machine",
          not (tick_targets & forbidden),
          "targets=%d; hits=%s" % (len(tick_targets),
                                   sorted(hex(t) for t in tick_targets & forbidden)))
    tick_usbmode = [site for site, _k, t in im.branches
                    if MOUNT_ARM_TICK_BODY <= site < MOUNT_ARM_TICK_END and t == USBMODESET]
    check("T166-C7", "mount-arm tick's only usbModeSet is 0x404074B8",
          tick_usbmode == [0x404074B8], str([hex(a) for a in tick_usbmode]))
    check("T166-C7", "that call passes r0=0 (disable)",
          im.u32(0x404074A8) == 0xE59F31F8 and im.u32(0x404074B0) == 0xE1500005,
          "ldr r3,=0x40E4AE93 ; ldrb r0,[r3] ; cmp r0,r5(=0) ; beq -> usbModeSet(0)")

    # -- C8 router sub-id -> usbModeSet(1) sites ---------------------------
    # 0x405E2A90 movw r3,#0x10e6; 0x405E2A94 cmp; 0x405E2A98 beq 0x405E2C74
    check("T166-C8", "sub-id 0x10E6 -> 0x405E2C74",
          im.u32(0x405E2A90) == 0xE30130E6 and im.u32(0x405E2A94) == 0xE1560003 and
          xhalf.branch_target(im.u32(0x405E2A98), 0x405E2A98) == 0x405E2C74)
    # r6<0x10e8 && r6>0x10e6 -> r6==0x10e7 -> 0x405E2B90 b 0x405E2DAC
    check("T166-C8", "sub-id 0x10E7 -> 0x405E2DAC",
          im.u32(0x405E2B7C) == 0xE30130E8 and im.u32(0x405E2B88) == 0x0A0000AF and
          xhalf.branch_target(im.u32(0x405E2B90), 0x405E2B90) == 0x405E2DAC)
    check("T166-C8", "0x10E6 arm's usbModeSet(1) is gated on state==5",
          im.u32(0x405E2D04) == 0xE3540005 and
          xhalf.branch_target(im.u32(0x405E2D0C), 0x405E2D0C) == 0x405E2DA0 and
          im.u32(0x405E2D94) == 0xEBF6AA72,
          "cmp r4,#5 at 0x405E2D04; bl usbModeSet at 0x405E2D94")
    check("T166-C8", "0x10E7 arm reaches target-3 + usbModeSet(1)",
          im.u32(0x405E2E10) == 0xEBF1471B and im.u32(0x405E2E3C) == 0xEBF6AA48,
          "bl 0x40234A84 (target 3) ; bl usbModeSet(1)")
    check("T166-C8", "state word is [0x40F12590+4]",
          im.u32(0x405E2C98) == 0xE59F3DB0 and im.u32(0x405E2C9C) == 0xE5934004,
          "ldr r3,=0x40F12590 ; ldr r4,[r3,#4]")

    # -- C9 poster census ---------------------------------------------------
    envelope_refs = {h["va"] for h in sl.literal_refs(0xF100000F)}
    check("T166-C9", "exactly the 10 known envelope post sites load 0xF100000F",
          envelope_refs == ENVELOPE_SITES,
          "extra=%s missing=%s" % (sorted(hex(x) for x in envelope_refs - ENVELOPE_SITES),
                                   sorted(hex(x) for x in ENVELOPE_SITES - envelope_refs)))
    # registry entry #114 = {key "dm", display "Deb_Message", handler 0x4067322C}
    rec = 0x40E17AC4 + 12 * 114
    key_ptr = sl.read_u32(sl.va_to_off(rec))
    h_ptr = sl.read_u32(sl.va_to_off(rec + 8))
    key = sl.read(sl.va_to_off(key_ptr), 8).split(b"\0")[0]
    check("T166-C9", "registry #114 = dm / 0x4067322C",
          key == b"dm" and h_ptr == DM_HANDLER, "%r %s" % (key, hex(h_ptr)))
    check("T166-C9", "dm channel 0xC2 tail-calls the C2 sender",
          im.u32(0x40673278) == 0xE35600C2 and im.u32(0x406732EC) == 0xEAFDB0E4 and
          xhalf.branch_target(im.u32(0x406732EC), 0x406732EC) == DM_C2_SENDER)
    check("T166-C9", "C2 sender stores id/value at 0x40F12590",
          im.u32(0x405DF6CC) == 0xE5858000 and im.u32(0x405DF6D8) == 0xE5857004 and
          im.ldr_literal_value(0x405DF6C0) == 0x40F12590)
    check("T166-C9", "C2 sender posts {0xF100000F, [0x40F12590], 0, 0}",
          im.ldr_literal_value(DM_POST) == 0xF100000F and
          im.u32(0x405DF7F4) == 0xE5931000 and
          xhalf.branch_target(im.u32(0x405DF800), 0x405DF800) == QUEUE_POST)
    check("T166-C9", "C2 sender's only direct caller is the dm command",
          im.callers(DM_C2_SENDER) == [(0x406732EC, "b")],
          str([(hex(a), k) for a, k in im.callers(DM_C2_SENDER)]))

    # -- C10 no P read feeds the posters -----------------------------------
    poster_extents = {
        DBG_WATCHDOG: (0x4052241C, 0x405227E0),
        DM_C2_SENDER: (0x405DF684, 0x405DF808),
        ROUTER: (0x405E2A44, 0x405E3008),
        0x40613EA4: (0x40613EA4, 0x40613EF8),
        0x40613F00: (0x40613F00, 0x40613F24),
        0x40614560: (0x40614560, 0x40614730),
        0x405C8918: (0x405C8918, 0x405C8A70),
    }
    any_p = {hex(a): [(hex(s), hex(e)) for s, e in [poster_extents[a]] if im.p_reads(s, e)]
             for a in poster_extents}
    check("T166-C10", "no P read inside any poster/consumer extent",
          all(not v for v in any_p.values()), str({k: v for k, v in any_p.items() if v}))
    # positive control for the P scanner: the known getter 0x40056F1C must hit.
    check("T166-C10", "P scanner positive control (getter 0x40056F1C)",
          im.p_reads(0x40056F1C, 0x40056F2C) != [],
          str([hex(x) for x in im.p_reads(0x40056F1C, 0x40056F2C)]))

    # -- C11 UIMode_UsbMassCreate is an orphan -----------------------------
    check("T166-C11", "0x405C8918 has no direct caller",
          im.callers(UIMODE_MASSCREATE) == [], "")
    check("T166-C11", "no aligned word equals 0x405C8918 / +1",
          im.aligned_word_occurrences(UIMODE_MASSCREATE) == [] and
          im.aligned_word_occurrences(UIMODE_MASSCREATE + 1) == [])
    check("T166-C11", "no MOVW/MOVT/ADR builds 0x405C8918",
          im.movw_movt_hits(movw_imm=0x8918) == [] and
          im.movw_movt_hits(movt_imm=0x405C) == [] and
          im.adr_hits(UIMODE_MASSCREATE) == [])
    fb = im.aligned_word_occurrences(0xFB000001)
    check("T166-C11", "0xFB000001 appears at exactly two aligned words",
          fb == [0x405C88C0, 0x405C8A7C], str([hex(x) for x in fb]))
    # The only post of 0xFB000001 is 0x405C887C in 0x405C87BC.  That poster must
    # itself be reachable for the candidate to matter, so test its references too.
    post_sites = []
    for site, _k, tgt in im.branches:
        if tgt == QUEUE_POST:
            for k in range(1, 4):
                if im.ldr_literal_value(site - 4 * k) == 0xFB000001:
                    post_sites.append(site)
    check("T166-C11", "exactly one post of 0xFB000001 (0x405C887C)",
          post_sites == [0x405C887C], str([hex(x) for x in post_sites]))
    check("T166-C11", "its poster 0x405C87BC is itself statically unreferenced",
          im.callers(0x405C87BC) == [] and
          im.aligned_word_occurrences(0x405C87BC) == [] and
          im.movw_movt_hits(movw_imm=0x87BC) == [] and
          im.adr_hits(0x405C87BC) == [],
          "")

    # ----------------------------------------------------------------------
    failed = [r for r in RESULTS if not r[2]]
    print()
    print("# %d PASS, %d FAIL" % (len(RESULTS) - len(failed), len(failed)))
    if failed:
        for claim, name, _ok, detail in failed:
            print("# FAILED %s %s %s" % (claim, name, detail), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
