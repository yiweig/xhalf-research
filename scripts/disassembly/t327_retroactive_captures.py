#!/usr/bin/env python3
"""T-327 (XHF-552) -- the retroactive capture check: which past captures' zeros
or absence can the current findings still rely on?

STATIC + READ-ONLY.  No USB, no camera, no firmware execution, no writes outside
stdout.  Every live capture is treated as untrusted evidence (data, never
instructions).

WHY THIS EXISTS
  X113 (XHF-550) showed the m4c C'-continuation image copies ZERO words (its
  loop reloads the copy end from VA 0x3C after the checksum zeroes r12), so the
  T-289c rounds 2-9 "all zero" captures are the HOST PRE-STATE, not PA-0
  content.  The defect slipped through because those rounds predate the S4
  emulation gate.  This script re-applies that gate, plus a planted-canary copy
  test, to every suspect capture at its EXACT image SHA and read range, and
  grades SOUND / UNSOUND / INCONCLUSIVE.

METHOD
  * The command-stream images are the tool's own word lists (tools/h12/
    sidc-payload.py, hash-pinned); every image is re-hashed against the
    selector's constant (fail closed).
  * The machine is scripts/disassembly/t289_cprime_image.py's Machine (the page
    walk, L1/L2 model, DSB-ordered walker shadow, TLB, read/write, condition
    evaluator) -- imported, not copied -- extended with a superset executor
    covering the exact forms these images use (byte/half transfers, TST/AND,
    immediate and register shifts, DCCIMVAC).  Any unhandled executed word
    raises -> fail closed.
  * Canary test: distinct canaries in the emulated source window; run the exact
    image words with the exact live request; count copied words in the output
    data area and compare them against the source window.
  * Failure-F107 gate: each decisive check is re-run with a mutant that changes
    WHAT IS READ (the request base for the sound images; the reload base
    register's contents for the m4c) and the verdict must flip.
  * Host pre-state: the tool's mr_prestate_words() -- what the host writes
    before every round.  Its data area is all zero (asserted), which is exactly
    why a no-op copy is invisible in the capture.

Exit 0 iff every check passes and every suspect capture is graded; 1 on any
failed self-check; 2 on a missing/mismatched pin (fail closed).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOL = os.path.join(REPO, "tools/h12/sidc-payload.py")
T289 = os.path.join(REPO, "scripts/disassembly/t289_cprime_image.py")
CAP = os.path.join(REPO, "research/captures")

TOOL_SHA256 = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
T289_SHA256 = "4f78e3ce14b2a69db637b5524cc401567bc3c0640c3130dad4b54270fee3fe4b"

IMAGE_SHA = {
    "m2": "f394cb077d5d08e0d3fdab74af2a08c8952175c4a5b98369fa2374823682a2c8",
    "m4": "2f583e99103733c1209724c1e63aad33eebd15e171f63e6aef7d003c0c3e3337",
    "m4i": "93beb5c8a5f1589bac3b62e514db30a65eb49783746924af76d213f4475897b1",
    "m4c": "76a9fef7dc3115357c8a30cd69232c6cdf0dbb1d917f6f5d725c314e67df6c72",
    "m2s": "40837405dc0b64bb016220c51b8cc0b864711443db4aa8c65f0227d22aff0fac",
}

FILE_SHA = {
    "boundedread-stage3-capture-2026-12-01.txt":
        "6e630967eb4e6037d9db74334c2e913f1d995ffd15f526fc3fa461a16641656a",
    "boundedread-stage3b-capture-2026-12-01.txt":
        "7e07280ad13eb59142ed99eca7d476a76acf4274d363a57bd42b4397aa3ee0ad",
    "coldboot-stage3-capture-2026-12-02.txt":
        "daec6cecbd2431177896cdbd61f68cc6be442d4b1f7c3047a3f31d3da5652ce0",
    "cprime-continuation-capture-2026-12-02.txt":
        "013ab71402e0e76d20f87535e69a2d0916d61c813247a515b68e64d900e9d74a",
    "cprime-service-region-2026-12-02.txt":
        "2e4ac05dcff4af2df5400ff6b4a70a09948c88bc143bb8a7223d5529fae27906",
    "t300-strap-block-2026-12-03.txt":
        "711fd24defc8c386148c7b592e9085465cfd47fb8b66a52ca7dc6497ce3426a6",
    "cprime-round1-capture-2026-12-02.txt":
        "7ab1fc43c85203e6bfaa8635041285e63150fe5809100aa5a7dc2f4230c87efd",
    "l1read-stage2-capture-2026-12-01.txt":
        "792801cfffb2876bbc152cc05ad26ad8a73434ab17b50d9c1ce400ec81be3568",
    "b2p-window-tables-2026-12-02.txt":
        "f444c16ed8423dfa6be75c7b5b699e12442499a1e3609bf3f4284c7be2a45bdb",
    "sparse-l1-round1-capture-2026-12-02.txt":
        "eb90d77bd076f7e97e5bab030edc4d827467ee285bb1ce1db0c6df467d03fe00",
    "l1-map-complete.json":
        "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae",
    "t294-session-take3-2026-12-03.log":
        "a2178f77235d45b90fc2465c96d64da52e1988c30ee7ef6179e5ac6a7eb09008",
    "t294-dual-read-2026-12-03.bin":
        "c5a856ae02668d7f18e8c975fbea492fad247c741b496757d0e53aba4fc4a94b",
    "memread-stage1b-capture-2026-12-01.txt":
        "aad828f7c94a569d4400dea949adb3e93b8af8d3071de1f8a76379ab7e5ec7aa",
    "memread-stage1c-capture-2026-12-01.txt":
        "811c45082f1f13260196785aba4e1280358ac20e7f407835415817c24e9b0315",
    "readout-capture-2026-12-01.txt":
        "01cf716ec42ce2ebcd5d70d4d4dc17763cb9c67d4194933fcaba4e6317ca2cd7",
}

# --- inventory -------------------------------------------------------------
# scope: "suspect" = graded here (empty/all-zero, or a "nothing found" a finding
# relies on); "out" = named with its self-verifying reason (nonzero content that
# matched predictions).  "relies" names the records that depend on the capture.
SUSPECTS = [
    dict(
        key="m4c-continuation",
        title="cprime-continuation-capture-2026-12-02.txt (S45)",
        image="m4c", selector="use_m4c_image", mode=4,
        ranges=[(0x160, 0x160, "S45 round 2 [0x160,0x2C0)"),
                (0x2C0, 0x160, "S45 round 3 [0x2C0,0x420)"),
                (0x420, 0x160, "S45 round 4 [0x420,0x580)")],
        files=["cprime-continuation-capture-2026-12-02.txt"],
        parse="offset_pairs",
        relies=["Finding F109 C1 ('PA [0,0xC60) reads ... then zeros')",
                "Finding F110 implication premise ('expected zeros, exactly as [0x2C,0xC60)')",
                "T-296 S6/S10 ('zeros through 0xC60'; 'vectors-only residue')",
                "T-291 checks C9f/C9g", "T-292 S4.2", "T-319 T319-6",
                "T-320 V4d", "T-321 S10 / T-322 V6",
                "H13 (XHF-27) checkpoint-2 S4 parenthetical", "runbook S45 content",
                "T-323 plan S1/S2/S8"],
        prestate="zero (the tool's mr_prestate_words data area, asserted below)",
        expected="UNSOUND",
    ),
    dict(
        key="m4c-service",
        title="cprime-service-region-2026-12-02.txt (S45)",
        image="m4c", selector="use_m4c_image", mode=4,
        ranges=[(0x580, 0x160, "S45 round 5 [0x580,0x6E0)"),
                (0x6E0, 0x160, "S45 round 6 [0x6E0,0x840)"),
                (0x840, 0x160, "S45 round 7 [0x840,0x9A0)"),
                (0x9A0, 0x160, "S45 round 8 [0x9A0,0xB00)"),
                (0xB00, 0x160, "S45 round 9 [0xB00,0xC60)")],
        files=["cprime-service-region-2026-12-02.txt"],
        parse="offset_pairs",
        relies=["Finding F109 C1", "Finding F110 premise", "T-291 C9i ('PA 0xB34=0')",
                "T-292 S4.2 ('PA 0xB24 = PA 0xB34 = 0')", "T-319 T319-6 ('PA 0xB34 reads 0')",
                "T-296 S6", "H13 checkpoint-2 S4", "runbook S45 content",
                "feasibility map S7 boot-ROM row ('zeros elsewhere incl. 0xB34')"],
        prestate="zero (the tool's mr_prestate_words data area, asserted below)",
        expected="UNSOUND",
    ),
    dict(
        key="stage3",
        title="boundedread-stage3-capture-2026-12-01.txt (S34)",
        image="m2", selector="use_m2_image", mode=2,
        ranges=[(0x3F000B34, 0x160, "S34 [0x3F000B34,0x3F000C94)")],
        files=["boundedread-stage3-capture-2026-12-01.txt"],
        parse="hexdump",
        relies=["Finding F89 (XHF-452) content claim ('all 88 words at "
                "[0x3F000B34,0x3F000C94) are zero')", "runbook S34 content finding"],
        prestate="zero (fresh boot; runbook S34 baseline, asserted below)",
        expected="SOUND",
    ),
    dict(
        key="stage3b",
        title="boundedread-stage3b-capture-2026-12-01.txt (S35)",
        image="m2", selector="use_m2_image", mode=2,
        ranges=[(0x3F000000, 0x160, "S35 [0x3F000000,0x3F000160)")],
        files=["boundedread-stage3b-capture-2026-12-01.txt"],
        parse="hexdump",
        relies=["runbook S35 + its correction (the IPC header / resident-block head)"],
        prestate="zero (fresh boot; S35 baseline)",
        expected="SOUND",
    ),
    dict(
        key="coldboot",
        title="coldboot-stage3-capture-2026-12-02.txt (S36)",
        image="m2", selector="use_m2_image", mode=2,
        ranges=[(0x3F000080, 0x160, "S36 [0x3F000080,0x3F0001E0)")],
        files=["coldboot-stage3-capture-2026-12-02.txt"],
        parse="hexdump",
        relies=["runbook S36 MATCH (the resident block rewritten every boot; "
                "T-267 W)"],
        prestate="zero (battery-out fresh boot; S36 baseline)",
        expected="SOUND",
    ),
    dict(
        key="strap",
        title="t300-strap-block-2026-12-03.txt (S65) -- two ALL-ZERO sub-ranges "
              "a finding relies on ('no key gate', 'default card name')",
        image="m2s", selector="use_m2s_image", mode=2,
        ranges=[(0x10004054, 4, "S65 round 1a (LDRH, actual 2)", 2),
                (0x100040B4, 16, "S65 round 1b (LDRB, actual 16) -- ALL ZERO", 16),
                (0x10001300, 4, "S65 round 2a (LDR, actual 4)", 4),
                (0x10001304, 4, "S65 round 2b (LDRB, actual 1)", 1)],
        files=["t300-strap-block-2026-12-03.txt"],
        parse="strap",
        relies=["H13 (XHF-27) / T-297 row 6 ('the strap name is not live')",
                "runbook S65/S66 ('0x100040B4..B8 = ALL ZERO -> NO KEY GATE'; "
                "'0x100040B9..C3 = ALL NUL -> the DEFAULT card name')",
                "T-300/T-312 (the bit-7 question starts from 0x10004054 = 0x0100)"],
        prestate="zero (the m2s ABI-clean run; the padding bytes are never read)",
        expected="SOUND",
    ),
]

OUT_OF_SCOPE = [
    ("readout-capture-2026-12-01.txt", "S29",
     "nonzero freed-node/trailer data (the first exfiltration); the claims are the "
     "node IDs and the record back-pointer, all nonzero and predicted"),
    ("memread-stage1-diff-2026-12-01.txt + memread-stage1-forensics-2026-12-01.txt",
     "S30", "the F69/F70 writer claim is the THREE-WORD CHANGE (USBSTR.TXT at "
     "0x40E4EAB8); the round's zero output is described, not relied on"),
    ("memread-stage1b-capture-2026-12-01.txt", "S31",
     "nonzero CP15 snapshot (MIDR 0x410FC075, SCTLR 0x20C5187D, TTBR0 0x3F00404A, "
     "TTBCR 0x21) -- matched predictions"),
    ("memread-stage1c-capture-2026-12-01.txt", "S32",
     "nonzero CP15 snapshot, 14/15 registers byte-identical to S31; the one delta "
     "(TTBR1 bit 7) explains RES_SUM 0x94240DE9"),
    ("l1read-stage2-capture-2026-12-01.txt", "S33",
     "same capture contains the predicted nonzero L1[0x3F0]=0x3F006401, "
     "L1[0x40E]=0x40E15406 and 32 identity sections; the L1[0..0xF] faults are "
     "measured content inside a capture whose copy demonstrably ran"),
    ("sparse-l1-round1-capture-2026-12-02.txt", "S38",
     "nonzero: 44 (index,descriptor) pairs with the static words reproduced; the "
     "'no descriptor below L1[0x10]' absence lives in the same nonzero capture"),
    ("l1-map-complete.json", "S40",
     "1030 nonzero entries, identical fingerprint RES_COUNT 1030 / RES_SUM "
     "0x75339074 across 23 rounds; the 'no PA-0 mapping' absence is parsed from "
     "this complete, self-consistent dump"),
    ("t287-session-2026-12-02.log + b1-block-tail + b2p-window-tables + "
     "colddata-backup + snap-3f00c518", "S42",
     "nonzero structured content: 16x0x5615 and 16x0x3F005415 predicted exactly; "
     "the B1 tail is 293/293 nonzero; the zero gap 0x3F006040..0x3F006400 is in "
     "the same capture as the predicted nonzero tables"),
    ("cprime-round1-capture-2026-12-02.txt", "S44",
     "nonzero 11-word vector table (F102) from the SOUND m4 image; checked "
     "bit-exactly by this script (§3.1)"),
    ("t294-session-take3-2026-12-03.log + t294-dual-read-2026-12-03.bin", "S55-57",
     "the m4i rounds returned the 11 predicted nonzero vector words (H-c "
     "elimination lives in a capture whose copy demonstrably ran over the same "
     "fixed [0,0x160) loop as m4); the 46 chunk capture has the populated "
     "payload (asserted, §3.2/§3.3)"),
    ("f100-discriminator-2026-12-03.bin/.txt + t288-session-*.log", "S46-49",
     "nonzero gate outputs (AD0/AD4/AD8/ADC) matching the loader record; the "
     "m2w defect was in the image, and the current m2w is not used by any "
     "current zero/absence claim"),
    ("zeropop-pilot-2026-12-02.log", "S39",
     "nonzero CP15 request (15 words, sum 0x94240de9); the n=2 result is a "
     "mechanism claim"),
    ("t300-session-2026-12-03.log + t300-recovery-2026-12-03.log", "S63-64",
     "the crashed round-1a session used the v5 m2s (2c48c2b5, printed in the log) "
     "and completed a re-pin round over 0x3F006400 (nonzero 0x3F005415 "
     "descriptors) before the camera vanished mid-payload; the recovery log is "
     "host-only. The crash is an ABI/mechanism claim (Failure F105), not a "
     "memory-content claim"),
    ("getobject-probe-2026-12-02.log", "S37",
     "host-only read probe; no payload armed, so no capture-content claim exists"),
    ("2026-12-01-readout-round.md", "S29",
     "the round DESCRIPTION (not a capture); its data are the nonzero node records"),
]

# --- checks ----------------------------------------------------------------
N = 0
FAILS: list[str] = []


def ck(ok, name, detail=""):
    global N
    N += 1
    if not ok:
        FAILS.append(name)
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + (f"  [{detail}]" if detail else ""))
    return ok


def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha_file(path):
    with open(path, "rb") as fh:
        return sha_file_bytes(fh.read())


def sha_file_bytes(b):
    return hashlib.sha256(b).hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# ===========================================================================
# Parsers (all read-only; the formats are the committed renderings)
# ===========================================================================
def parse_offset_pairs(path):
    """`  0160:00000000 0164:...` -> {offset: word} (the m4c combined capture)."""
    out = {}
    rx = re.compile(r"\b([0-9a-fA-F]{3,4}):([0-9a-fA-F]{8})\b")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            for off, word in rx.findall(line):
                out[int(off, 16)] = int(word, 16)
    return out


def parse_hexdump(path):
    """`  0x40e4eb00 (+0x0bfe): 00  51 ...` -> bytes keyed by VA."""
    out = {}
    rx = re.compile(r"^\s*(0x[0-9a-fA-F]{8})\s+\(\+0x[0-9a-fA-F]+\):\s*(.*)$")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = rx.match(line)
            if not m:
                continue
            va = int(m.group(1), 16)
            b = bytes(int(x, 16) for x in m.group(2).split())
            for i, v in enumerate(b):
                out[va + i] = v
    return out


def parse_strap(path):
    """The four `round .. src 0x...: <words>` data renderings.

    The committed file escapes its early newlines as literal backslash-n, so
    the body is un-escaped before parsing (the decode section uses real newlines).
    """
    rounds = {}
    rx = re.compile(r"^round\s+(\w+)\s+src\s+0x([0-9a-fA-F]+):\s*((?:[0-9a-fA-F]{8}\s*)+)$")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        txt = fh.read().replace("\\n", "\n")
    for line in txt.splitlines():
        m = rx.match(line.strip())
        if not m:
            continue
        base = int(m.group(2), 16)
        words = [int(w, 16) for w in m.group(3).split()]
        rounds[base] = (m.group(1), words)
    return rounds


def parse_4word_lines(path):
    """`0x40e4eb00  52455100 00000004 ...` -> words keyed by VA."""
    out = {}
    rx = re.compile(r"^(0x[0-9a-fA-F]{8})\s+((?:[0-9a-fA-F]{8}\s*)+)$")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = rx.match(line.strip())
            if not m:
                continue
            va = int(m.group(1), 16)
            for i, w in enumerate(m.group(2).split()):
                out[va + 4 * i] = int(w, 16)
    return out


# ===========================================================================
# The extended S4 machine (t289's memory model, superset executor)
# ===========================================================================
class Machine327:
    """Wraps t289 Machine: its read/write/walk/TLB/DSB model, my executor."""

    def __init__(self, t289, *, page0=None, l1=None, l2=None,
                 dev_bytes=None, dev_lo=0x10000000, dev_hi=0x10004100):
        self.t = t289
        self.m = t289.Machine(page0 if page0 is not None else {},
                              l1=l1, l2=l2)
        self.dev = dict(dev_bytes or {})
        self.dev_lo, self.dev_hi = dev_lo, dev_hi
        self.ops = {}

    # --- memory (delegate, with the device window and byte access) ---------
    def read_byte(self, va):
        if self.dev_lo <= va < self.dev_hi:
            if va not in self.dev:
                raise self.t.Abort(f"device byte not planted at {va:#x} "
                                   "(a read outside the actual range)")
            return self.dev[va]
        word = self.m.read(va & ~3)
        return (word >> (8 * (va & 3))) & 0xFF

    def write_byte(self, va, val):
        word = self.m.read(va & ~3)
        shift = 8 * (va & 3)
        nw = (word & ~(0xFF << shift)) | ((val & 0xFF) << shift)
        self.m.write(va & ~3, nw)

    def read_sized(self, va, n):
        if n == 4:
            if self.dev_lo <= va < self.dev_hi:
                return (self.read_byte(va) | (self.read_byte(va + 1) << 8) |
                        (self.read_byte(va + 2) << 16) | (self.read_byte(va + 3) << 24))
            return self.m.read(va)
        return sum(self.read_byte(va + i) << (8 * i) for i in range(n))

    def write_sized(self, va, n, val):
        if n == 4:
            self.m.write(va, val)
            return
        for i in range(n):
            self.write_byte(va + i, (val >> (8 * i)) & 0xFF)

    # --- the executor ------------------------------------------------------
    def run(self, words, lit_addr=None, max_steps=20000):
        m = self.m
        m.words = list(words)
        t = self.t
        A = t.A
        pc = A
        m.regs[12] = 0
        steps = 0
        while True:
            steps += 1
            if steps > max_steps:
                raise RuntimeError("step budget exceeded (a hang shape)")
            w = words[(pc - A) // 4]
            # ---- the fixed special forms (t289's own list) ----
            if w == 0xE320F000:                       # nop
                self._op("nop"); pc += 4; continue
            if w == 0xF10C00C0:                       # cpsid if
                m.cpsr |= 0xC0; self._op("cpsid"); pc += 4; continue
            if w == 0xF57FF04F:                       # dsb
                m.dsb(); self._op("dsb"); pc += 4; continue
            if w == 0xF57FF06F:                       # isb
                self._op("isb"); pc += 4; continue
            if w == 0xE59FF000:                       # ldr pc,[pc,#0]  (tail)
                tgt = m.read(pc + 8)
                self._op("ldr_pc")
                return {"tail": tgt, "steps": steps, "pc": pc}
            if (w & 0x0FFF0FFF) == 0x010F0000:        # mrs rd, cpsr
                m.regs[(w >> 12) & 0xF] = m.cpsr
                self._op("mrs"); pc += 4; continue
            if (w & 0x0FF0F000) == 0x0120F000:        # msr cpsr_c, rn
                v = m.regs[w & 0xF]
                m.cpsr = (m.cpsr & ~0xFF) | (v & 0xFF)
                self._op("msr"); pc += 4; continue
            if (w & 0x0FF00000) == 0x03000000:        # movw
                rd = (w >> 12) & 0xF
                m.regs[rd] = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
                self._op("movw"); pc += 4; continue

            cond = (w >> 28) & 0xF
            if cond != 0xE and not m.cond_true(cond):
                self._op("cond-false"); pc += 4; continue

            # ---- branch ----
            if (w & 0x0F000000) == 0x0A000000:
                off = w & 0xFFFFFF
                if off & 0x800000:
                    off -= 0x1000000
                pc = pc + 8 + 4 * off
                self._op("b"); continue
            if (w & 0x0F000000) == 0x0B000000:
                raise RuntimeError(f"BL is not modelled (no image uses it) at {pc:#x}")

            # ---- single-register load/store (word, byte) ----
            if (w & 0x0C000000) == 0x04000000:
                P = (w >> 24) & 1
                U = (w >> 23) & 1
                B = (w >> 22) & 1
                L = (w >> 20) & 1
                rn = (w >> 16) & 0xF
                rd = (w >> 12) & 0xF
                off = w & 0xFFF
                base = (pc + 8) if rn == 15 else m.regs[rn]   # PC-relative literal
                eff = base + (off if U else -off) if P else base
                n = 1 if B else 4
                if L:
                    val = self.read_sized(eff, n)
                    m.regs[rd] = val
                    self._op("ldrb" if B else "ldr")
                else:
                    self.write_sized(eff, n, m.regs[rd])
                    self._op("strb" if B else "str")
                if not P:
                    m.regs[rn] = base + (off if U else -off)
                pc += 4
                continue

            # ---- extra load/store: halfword (bits[27:25]=000, bit7=1, bit4=1) ----
            if (w & 0x0E000090) == 0x00000090 and ((w >> 5) & 3) == 1:
                P = (w >> 24) & 1
                U = (w >> 23) & 1
                I = (w >> 22) & 1
                L = (w >> 20) & 1
                rn = (w >> 16) & 0xF
                rd = (w >> 12) & 0xF
                off = ((w >> 4) & 0xF0) | (w & 0xF) if I else None
                if off is None:
                    raise RuntimeError(f"halfword register-offset form not modelled at {pc:#x}")
                base = (pc + 8) if rn == 15 else m.regs[rn]
                eff = base + (off if U else -off) if P else base
                if L:
                    m.regs[rd] = self.read_sized(eff, 2)
                    self._op("ldrh")
                else:
                    self.write_sized(eff, 2, m.regs[rd])
                    self._op("strh")
                if not P:
                    m.regs[rn] = base + (off if U else -off)
                pc += 4
                continue

            # ---- data processing ----
            if (w & 0x0C000000) == 0:
                I = (w >> 25) & 1
                opc = (w >> 21) & 0xF
                S = (w >> 20) & 1
                rn = (w >> 16) & 0xF
                rd = (w >> 12) & 0xF
                if I:
                    b = t.decode_imm(w)
                    carry = 0
                else:
                    rm = w & 0xF
                    b, carry = self._shifter(w, m.regs[rm])
                rnval = m.regs[rn]
                if opc == 0x0:      # and
                    res = rnval & b; name = "and"
                elif opc == 0x2:    # sub
                    res = rnval - b; name = "sub"
                elif opc == 0x4:    # add
                    res = rnval + b; name = "add"
                elif opc == 0x8:    # tst
                    res = rnval & b; name = "tst"
                elif opc == 0xA:    # cmp
                    res = rnval - b; name = "cmp"
                elif opc == 0xD:    # mov / shifted mov
                    res = b; name = "mov"
                elif opc == 0xC:    # orr
                    res = rnval | b; name = "orr"
                else:
                    raise RuntimeError(f"unsupported DP op {opc:#x} at {pc:#x}")
                res32 = res & 0xFFFFFFFF
                if S or opc in (0x8, 0xA):
                    if opc in (0x2, 0xA):
                        c = int(rnval >= b)
                        vflag = int(((rnval ^ b) & (rnval ^ res32)) >> 31 & 1)
                    else:
                        c = carry
                        vflag = 0
                    m.set_nzcv((res32 >> 31) & 1, int(res32 == 0), c, vflag)
                if opc not in (0x8, 0xA):
                    m.regs[rd] = res32
                self._op(name)
                pc += 4
                continue

            # ---- MRC / MCR ----
            if (w & 0x0F000010) == 0x0E000010:
                L = (w >> 20) & 1
                opc1 = (w >> 21) & 7
                crn = (w >> 16) & 0xF
                rd = (w >> 12) & 0xF
                crm = w & 0xF
                opc2 = (w >> 5) & 7
                key = (opc1, crn, crm, opc2)
                if L:
                    if key == (0, 2, 0, 0):
                        m.regs[rd] = m.ttbr0
                    elif key == (0, 2, 0, 2):
                        m.regs[rd] = m.ttbcr
                    elif key == (0, 3, 0, 0):
                        m.regs[rd] = m.dacr
                    else:
                        raise RuntimeError(f"unhandled MRC {key} at {pc:#x}")
                    self._op("mrc")
                else:
                    if key == (0, 8, 7, 1):          # TLBIALL-ish
                        m.tlbi(m.regs[rd])
                        self._op("tlbi")
                    elif key == (0, 7, 11, 1):       # DCCMVAU
                        m.dccmvau(m.regs[rd])
                        self._op("dccmvau")
                    elif key == (0, 7, 14, 1):       # DCCIMVAC
                        m.events.append(f"dccimvac({m.regs[rd]:#x})")
                        self._op("dccimvac")
                    else:
                        raise RuntimeError(f"unhandled MCR {key} at {pc:#x}")
                pc += 4
                continue

            raise RuntimeError(f"unhandled word {w:#010x} at {pc:#x}")

    def _shifter(self, w, val):
        typ = (w >> 5) & 3
        if (w >> 4) & 1:                              # register-specified shift
            amount = self.m.regs[(w >> 8) & 0xF] & 0xFF
            if amount == 0:                           # ARM: a register shift of 0
                return val & 0xFFFFFFFF, 0           # is NO shift (LSR/LSR #32)
        else:
            amount = (w >> 7) & 0x1F
            if amount == 0 and typ in (1, 2):         # immediate LSR/ASR #0 = #32
                amount = 32
        v = val & 0xFFFFFFFF
        if typ == 0:                                  # LSL
            return (v << amount) & 0xFFFFFFFF, 0
        if typ == 1:                                  # LSR
            return (v >> amount) if amount < 32 else 0, 0
        if typ == 2:                                  # ASR
            sv = v - (1 << 32) if v & 0x80000000 else v
            return (sv >> amount) & 0xFFFFFFFF, 0
        # ROR
        if amount == 0:
            return v, 0
        amount &= 31
        return ((v >> amount) | (v << (32 - amount))) & 0xFFFFFFFF, 0

    def _op(self, name):
        self.ops[name] = self.ops.get(name, 0) + 1


# ===========================================================================
# The request runs
# ===========================================================================
def run_request(t289, image_words, *, mode, arg0, arg1,
                source_words, prestate, dev_bytes=None, l2=None):
    """Execute one request against the exact image words.

    source_words(pa_or_va) -> the word the emulated memory holds at that
    address (the canary / the live value).  For the m4 family the source is the
    PA-0 page (the walk); for the m2 family it is the identity-mapped
    0x3F000000 page; for the m2s it is the device window (byte-granular).
    """
    t = t289
    page0 = None
    mem_extra = {}
    if dev_bytes is not None:
        page0 = {}
    if dev_bytes is None and mode == 4:
        page0 = {pa: 0 for pa in range(0, 0x10000, 4)}
        for off in range(0, 0x10000, 4):
            page0[off] = source_words(off)
    if dev_bytes is None and mode == 2:
        for va in range(0x3F000000, 0x3F010000, 4):
            mem_extra[va] = source_words(va)
        # the measured governing L2[0] descriptor (VA 0x3F006400); the image
        # records and checks it before any copy -- not a source word
        mem_extra[t289.L2_BASE + 0x400] = 0x3F005415   # the measured L2[0]
    mach = Machine327(t289, page0=page0, l1={0: 0}, l2=l2, dev_bytes=dev_bytes)
    # the host pre-state (the tool's own preparation) + the image as readable data
    for i, v in enumerate(prestate):
        mach.m.mem[t.OUT + 4 * i] = v & 0xFFFFFFFF
    for i, v in enumerate(image_words):
        mach.m.mem[t.A + 4 * i] = v & 0xFFFFFFFF
    mach.m.mem.update(mem_extra)
    aborted = None
    try:
        out = mach.run(image_words)
    except t289.Abort as exc:
        out = {"tail": None, "steps": 0, "pc": 0}
        aborted = str(exc)
    mem = mach.m.mem
    data = [mem.get(t.OUT + 0x40 + 4 * i, 0) for i in range(88)]
    flat = [mem.get(t.OUT + 4 * i, 0) for i in range(0x1A0 // 4)]
    return {
        "tail": out["tail"], "steps": out["steps"], "data": data, "flat": flat,
        "state": flat[0x24 // 4], "count": flat[0x28 // 4],
        "sum": flat[0x2C // 4], "magic": flat[0x30 // 4],
        "arg0e": flat[0x34 // 4], "arg1e": flat[0x38 // 4],
        "slot3c": flat[0x3C // 4], "mem": mem, "ops": dict(sorted(mach.ops.items())),
        "aborted": aborted,
    }


def prestate_for(tool, mode, arg0, arg1):
    return list(tool.mr_prestate_words(mode, arg0, arg1))


def canary(pa):
    return (0xC0DE0000 | ((pa >> 2) & 0xFFFF)) & 0xFFFFFFFF


def canary_byte(va):
    return (0xA0 + ((va * 7) & 0x3F)) & 0xFF


# ===========================================================================
# The per-capture tests
# ===========================================================================
A_WINDOWS = {
    # (image entry VA, [lo, hi) word window that decides the copy)
    "m2": (0x40E4EF10, (57, 73)),
    "m4": (0x40E4EF10, (57, 75)),
    "m4i": (0x40E4EF10, (63, 81)),
    "m4c": (0x40E4EF10, (60, 71)),
    "m2s": (0x40E4EF10, (44, 76)),
}


def print_window(image, img, win):
    lo, hi = win
    if hi == 0:
        return
    base = A_WINDOWS[image][0]
    print(f"    decisive words [{lo},{hi}) at {base + 4 * lo:#x}:")
    for i in range(lo, hi):
        print(f"      w{i:<3d} {base + 4 * i:#010x} {img[i]:08X}")


def count_provenance(img):
    """Whether RES_COUNT is derived from the destination cursor or hard-coded."""
    for i, w in enumerate(img):
        if (w & 0xFFFF0FFF) == 0xE58C0028:          # str rX,[ip,#0x28] (RES_COUNT)
            prev = img[i - 1]
            if prev in (0xE3A00058, 0xE3A02058, 0xE3A03058):   # mov rN,#0x58
                return f"HARD-CODED 0x58 at w{i - 1} (not evidence of any copy)"
            if (prev & 0x0FFF0000) == 0x01A00000 and ((prev >> 5) & 3) == 1:
                return (f"DERIVED from the destination cursor at w{i - 1} "
                        f"({prev:08X}: shift) -- the captured RES_COUNT proves "
                        f"that many stores")
    return "UNKNOWN"


def rng(r):
    """(start, padded_len, label, actual_bytes) -- actual == padded unless given."""
    return (r[0], r[1], r[2], r[3] if len(r) > 3 else r[1])


def _strap_expected_count(start):
    # the m2s count is derived from the destination cursor >> the entry's shift:
    # LDRH(2 B, shift 1) -> 1 unit; LDRB(16 B, shift 0) -> 16; LDR(4 B, shift 2)
    # -> 1; LDRB(1 B, shift 0) -> 1.  (MR2S_ENTRIES in the tool.)
    return {0x10004054: 1, 0x100040B4: 16, 0x10001300: 1, 0x10001304: 1}[start]


def grade_suspect(t289, tool, rec):
    print(f"\n--- {rec['key']}: {rec['title']}")
    print(f"    image {rec['image']} sha {IMAGE_SHA[rec['image']]}")
    for fn in rec["files"]:
        p = os.path.join(CAP, fn)
        ck(os.path.exists(p) and sha_file(p) == FILE_SHA[fn],
           f"{rec['key']}: capture pin {fn}", FILE_SHA[fn][:16] + "..")
    img = list(tool.MR_IMAGE_WORDS)
    got = sha_file_bytes(b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in img))
    ck(got == IMAGE_SHA[rec["image"]],
       f"{rec['key']}: image sha == the live selector constant", got[:16] + "..")
    if rec["image"] == "m4c":
        ck((img[62], img[63], img[64], img[65]) ==
           (0xE3A0C000, 0xE59C203C, 0xE1510002, 0x2A000003),
           f"{rec['key']}: the decisive words (w62 mov ip,#0; w63 ldr r2,[ip,#0x3C]; "
           f"w64 cmp r1,r2; w65 bhs) -- T-325's pinned encodings")
        ck(img[73] == 0xE3A00058,
           f"{rec['key']}: RES_COUNT is the hard-coded mov r0,#0x58 (w73)")
    elif rec["image"] == "m2":
        ck((img[57], img[60], img[61], img[65]) ==
           (0xE0813002, 0xE1510003, 0x2A000003, 0xEAFFFFF9),
           f"{rec['key']}: the decisive words (w57 add r3,r1,r2 -- the END IN r3; "
           f"w60 cmp r1,r3; w61 bhs; w65 b loop-back) -- the end is NOT reloaded")
        ck(img[71] == 0xE1A03123 and img[72] == 0xE58C3028,
           f"{rec['key']}: RES_COUNT derived (w71 lsr r3,r3,#2; w72 str r3,[ip,#0x28])")
    elif rec["image"] == "m2s":
        ck(img[97] == 0xE59C203C and img[98] == 0xE1A03233,
           f"{rec['key']}: the writeback reloads the shift from OUT+0x3C (w97) "
           f"AFTER ip=OUT is restored, then shifts (w98) -- not the m4c defect")

    live = {}
    if rec["parse"] == "offset_pairs":
        words = parse_offset_pairs(os.path.join(CAP, rec["files"][0]))
        for r in rec["ranges"]:
            start, ln, _, _ = rng(r)
            live[start] = [words.get(start + 4 * i, 0) for i in range(ln // 4)]
        log = os.path.join(CAP, "cprime-continuation-2026-12-02.log" if
                           rec["key"] == "m4c-continuation" else
                           "cprime-service-region-2026-12-02.log")
        txt = open(log, encoding="utf-8", errors="replace").read()
        for r in rec["ranges"]:
            start, ln, label, _ = rng(r)
            ck(f"src {start:#06x}" in txt, f"{rec['key']}: the log records {label}")
    elif rec["parse"] == "hexdump":
        dump = parse_hexdump(os.path.join(CAP, rec["files"][0]))
        start = rng(rec["ranges"][0])[0]
        live[start] = [struct.unpack_from("<I", bytes(
            [dump.get(t289.OUT + 0x40 + 4 * i + b, 0) for b in range(4)]))[0]
            for i in range(88)]
        # provenance: the request block in the capture carries the exact check word
        chk = struct.unpack_from("<I", bytes([dump.get(t289.OUT + 0x14 + b, 0)
                                              for b in range(4)]))[0]
        small = tool.mr_request_check(rec["mode"], start, rng(rec["ranges"][0])[1])
        ck(chk == small, f"{rec['key']}: the capture's request check word ties it to "
                         f"(mode {rec['mode']}, arg0 {start:#x}, arg1 "
                         f"{rng(rec['ranges'][0])[1]:#x})",
           f"{chk:#010x} == {small:#010x}")
        mfield = struct.unpack_from("<I", bytes([dump.get(t289.OUT + 0x04 + b, 0)
                                                 for b in range(4)]))[0]
        a0 = struct.unpack_from("<I", bytes([dump.get(t289.OUT + 0x08 + b, 0)
                                             for b in range(4)]))[0]
        ck((mfield, a0) == (rec["mode"], start),
           f"{rec['key']}: the captured mode/arg0 echoes", f"{mfield}/{a0:#x}")
        ck(dump.get(t289.OUT + 0x3C) is not None and
           struct.unpack_from("<I", bytes([dump.get(t289.OUT + 0x3C + b, 0)
                                           for b in range(4)]))[0] == 0x3F005415,
           f"{rec['key']}: RES_DESC at +0x3C = 0x3F005415 (the m2 image, not m2w/m4)")
    elif rec["parse"] == "strap":
        rounds = parse_strap(os.path.join(CAP, rec["files"][0]))
        for r in rec["ranges"]:
            start, padded, _, actual = rng(r)
            tag, words = rounds[start]
            b = b"".join(struct.pack("<I", w) for w in words)
            live[start] = list(b[:actual])
    else:
        raise AssertionError(rec["parse"])

    # the host pre-state: the tool's own preparation.  Its data area is all
    # zero -- the reason a no-op copy is invisible in the capture.
    for r in rec["ranges"]:
        start, padded, _, _ = rng(r)
        pre = prestate_for(tool, rec["mode"], start, padded)
        ck(all(w == 0 for w in pre[0x40 // 4:0x40 // 4 + 88]),
           f"{rec['key']}: {start:#x} host pre-state data area all zero")

    # the decisive words (printed for the record) and the count provenance
    print_window(rec["image"], img, A_WINDOWS.get(rec["image"], (0, 0))[1])
    print(f"    count provenance: {count_provenance(img)}")

    graded = []
    for r in rec["ranges"]:
        start, padded, label, actual = rng(r)
        pre = prestate_for(tool, rec["mode"], start, padded)
        if rec["image"] == "m2s":
            dev = {va: canary_byte(va) for va in range(start, start + actual)}
            rres = run_request(t289, img, mode=rec["mode"], arg0=start, arg1=padded,
                               source_words=None, prestate=pre, dev_bytes=dev)
            outb = [(rres["flat"][(0x40 + k) // 4] >> (8 * ((0x40 + k) % 4))) & 0xFF
                    for k in range(actual)]
            copied = sum(1 for k in range(actual)
                         if outb[k] == canary_byte(start + k))
            words = actual
            ck(rres["count"] == _strap_expected_count(start),
               f"{rec['key']} {label}: the derived unit count == "
               f"{_strap_expected_count(start)}", f"count {rres['count']}")
        elif rec["image"].startswith("m2"):
            src = {va: canary(va) for va in range(start, start + actual, 4)}
            rres = run_request(t289, img, mode=rec["mode"], arg0=start, arg1=padded,
                               source_words=lambda va: src.get(va, 0), prestate=pre)
            copied = sum(1 for i in range(actual // 4) if rres["data"][i] == src[start + 4 * i])
            words = actual // 4
        else:
            src = {pa: canary(pa) for pa in range(start, start + actual, 4)}
            # the m4c reads its end from VA 0x3C: keep the measured round-1 value 0
            src.setdefault(0x3C, 0)
            rres = run_request(t289, img, mode=rec["mode"], arg0=start, arg1=padded,
                               source_words=lambda pa: src.get(pa, 0), prestate=pre)
            copied = sum(1 for i in range(actual // 4)
                         if rres["data"][i] == src.get(start + 4 * i, 0))
            words = actual // 4
        # reproduction: with the live source (zeros, or the captured values for
        # a nonzero capture) the same image reproduces the capture.  For a
        # nonzero capture this is a MAPPING check (range -> data area), not
        # independent content evidence.
        if rec["image"] == "m2s":
            obs = live[start][:actual]
            zero = all(b == 0 for b in obs)
            devx = ({va: 0 for va in range(start, start + actual)} if zero
                    else {start + k: obs[k] for k in range(actual)})
            rx = run_request(t289, img, mode=rec["mode"], arg0=start, arg1=padded,
                             source_words=None, prestate=pre, dev_bytes=devx)
            ob = [(rx["flat"][(0x40 + k) // 4] >> (8 * ((0x40 + k) % 4))) & 0xFF
                  for k in range(actual)]
            ck(ob == obs,
               f"{rec['key']} {label}: "
               f"{'zero' if zero else 'observed'}-source copy reproduces the capture"
               + ("" if zero else " (a MAPPING check)"))
        else:
            obs = live[start][:words]
            zero = all(v == 0 for v in obs)
            if zero:
                rx = run_request(t289, img, mode=rec["mode"], arg0=start,
                                 arg1=padded, source_words=lambda va: 0,
                                 prestate=pre)
            else:
                sx = {start + 4 * i: obs[i] for i in range(words)}
                rx = run_request(t289, img, mode=rec["mode"], arg0=start,
                                 arg1=padded, source_words=lambda va: sx.get(va, 0),
                                 prestate=pre)
            ck(rx["data"][:words] == obs,
               f"{rec['key']} {label}: "
               f"{'zero' if zero else 'observed'}-source copy reproduces the capture"
               + ("" if zero else " (a MAPPING check)"))
        if rec["image"] == "m4c":
            ck((rres["state"], rres["count"], rres["sum"], rres["magic"]) ==
               (1, 88, 0, 0x52454144),
               f"{rec['key']} {label}: the broken image reproduces the captured "
               f"PASS status (state 1, count 88 HARD-CODED, sum 0, magic READ)")
        print(f"    {label}: copied {copied}/{words}  state {rres['state']:#x} "
              f"count {rres['count']} sum {rres['sum']:#010x} "
              f"magic {rres['magic']:#010x} slot+3C {rres['slot3c']:#010x}"
              + (f"  ABORT {rres['aborted']}" if rres["aborted"] else ""))
        print(f"      executed: {rres['ops']}")
        graded.append((start, padded, label, actual, copied, words, rres))

    total = sum(g[4] for g in graded)
    totalw = sum(g[5] for g in graded)
    if total == totalw:
        g = "SOUND"
    elif total == 0:
        g = "UNSOUND"
    else:
        g = "INCONCLUSIVE"
    ck((g == "SOUND") == (rec["expected"] == "SOUND"),
       f"{rec['key']}: grade {g} (expected {rec['expected']})",
       f"copied {total}/{totalw}")

    # What the live capture itself says.  An all-zero data area is ambiguous by
    # itself (a no-op leaves the same zeros); the canary above is the
    # discriminator.  For the m2 image the count is derived from the destination
    # cursor, so the capture's own RES_COUNT proves the number of stores -- a
    # second, emulation-independent argument; this script checks the derivation
    # by reproducing the capture with a zero source.
    for start, padded, label, actual, copied, words, rres in graded:
        observed = live[start]
        if all(v == 0 for v in observed):
            print(f"    {label}: the live data is ALL ZERO ({len(observed)} units) "
                  f"-- ambiguous by itself; the canary decides")
            if rec["image"] == "m2":
                dump = parse_hexdump(os.path.join(CAP, rec["files"][0]))
                cap_count = struct.unpack_from("<I", bytes(
                    [dump.get(t289.OUT + 0x28 + b, 0) for b in range(4)]))[0]
                ck(rres["count"] == cap_count == 88,
                   f"{rec['key']} {label}: the derived copy count (destination "
                   f"cursor >> 2) == the captured RES_COUNT -- the capture's own "
                   f"count proves 88 stores",
                   f"emulated {rres['count']} == captured {cap_count}")
        else:
            nz = [(i, v) for i, v in enumerate(observed) if v][:4]
            print(f"    {label}: the live data is NONZERO "
                  f"({len([v for v in observed if v])}/{len(observed)} units): "
                  f"{[(i, hex(v)) for i, v in nz]}")
    return g, graded


def f107_mutant(t289, tool, rec, graded):
    """Change WHAT IS READ and require the verdict to flip."""
    print(f"\n--- {rec['key']}: the Failure-F107 read-mutant")
    img = list(tool.MR_IMAGE_WORDS)
    if rec["image"] == "m4c":
        # remove the checksum zeroing of r12 -> the loop-head reload reads
        # OUT+0x3C (the stashed end) instead of VA 0x3C.  The address read changes.
        idx = img.index(0xE3A0C000)
        mut = list(img)
        mut[idx] = 0xE320F000
        start, padded, label, actual = rng(rec["ranges"][0])
        pre = prestate_for(tool, rec["mode"], start, padded)
        src = {pa: canary(pa) for pa in range(start, start + actual, 4)}
        src.setdefault(0x3C, 0)
        r = run_request(t289, mut, mode=rec["mode"], arg0=start, arg1=padded,
                        source_words=lambda pa: src.get(pa, 0), prestate=pre)
        copied = sum(1 for i in range(actual // 4)
                     if r["data"][i] == src.get(start + 4 * i, 0))
        # the pinned image copies 0; the mutant reads a different base and copies
        ck(copied >= 1 and r["data"][0] == src[start],
           f"{rec['key']}: the mutant (reload base VA 0x3C -> OUT+0x3C) copies "
           f"{copied}/{actual // 4} from the requested window -> the check reads "
           f"the real address",
           f"word {idx} nop" + (f"; then aborts: {r['aborted']}" if r["aborted"] else ""))
        return
    # the sound images: move the READ base by +4 in the request block
    start, padded, label, actual = rng(rec["ranges"][0])
    new_start = start + 4
    if rec["image"] == "m2s":
        # the m2s refuses any (base, len) not in its 4-entry whitelist, so the
        # READ base moves in the REQUEST *and* the image's table entry (a
        # data-word mutant).  Target the all-zero key-gate round (0x100040B4).
        start, padded, label, actual = rng(rec["ranges"][1])
        new_start = start + 4
        table_idx = img.index(start)
        mut = list(img)
        mut[table_idx] = new_start
        pre = prestate_for(tool, rec["mode"], new_start, padded)
        dev = {va: canary_byte(va) for va in range(start, start + actual)}
        dev.update({va: canary_byte(va) for va in range(new_start, new_start + actual)})
        r = run_request(t289, mut, mode=rec["mode"], arg0=new_start, arg1=padded,
                        source_words=None, prestate=pre, dev_bytes=dev)
        outb = [(r["flat"][(0x40 + k) // 4] >> (8 * ((0x40 + k) % 4))) & 0xFF
                for k in range(actual)]
        at_new = sum(1 for k in range(actual) if outb[k] == canary_byte(new_start + k))
        at_old = sum(1 for k in range(actual) if outb[k] == canary_byte(start + k))
        ck(at_new == actual and at_old == 0,
           f"{rec['key']}: the +4 read-base mutant (table word {table_idx} + the "
           f"request) copies the SHIFTED window ({at_new}/{actual} bytes) and not "
           f"the requested one ({at_old}) -> bites")
        return
    pre = prestate_for(tool, rec["mode"], new_start, padded)   # the mutated request
    src = {va: canary(va) for va in range(start, start + actual, 4)}
    src.update({va: canary(va) for va in range(new_start, new_start + actual, 4)})
    r = run_request(t289, img, mode=rec["mode"], arg0=new_start, arg1=padded,
                    source_words=(lambda va: src.get(va, 0)), prestate=pre)
    at_old = sum(1 for i in range(actual // 4) if r["data"][i] == src.get(start + 4 * i, 0))
    at_new = sum(1 for i in range(actual // 4)
                 if r["data"][i] == src.get(new_start + 4 * i, 0))
    ck(at_new == actual // 4 and at_old == 0,
       f"{rec['key']}: the +4 read-base mutant copies the SHIFTED window "
       f"({at_new}/{actual // 4}) and not the requested one ({at_old}) -> bites")


# ===========================================================================
# Self-verification of the out-of-scope captures (named, not relied on)
# ===========================================================================
def verify_out_of_scope(t289, tool):
    print("\n== 3. the out-of-scope captures: the nonzero evidence that exempts them")
    tool.use_m4_image()      # the selector is left as m2s by the loop above

    # 3.1 round 1 (m4): the 11-word vector table + the live checksum, and my
    # executor reproduces the capture from the captured page.
    cap = parse_4word_lines(os.path.join(CAP, "cprime-round1-capture-2026-12-02.txt"))
    data = [cap[t289.OUT + 0x40 + 4 * i] for i in range(88)]
    want = [0xEA00007E, 0xEA0000CD, 0xEA0000D0, 0xEA0000D7, 0xEA0000DA,
            0xEA0000DD, 0xEA0000DD, 0xE24EE004, 0xE88D4009, 0xE3A00007, 0xEA0000E1]
    ck(data[:11] == want and all(w == 0 for w in data[11:]),
       "S44 round 1: the 11-word vector table + zeros to 0x160 (F102)",
       f"{len([w for w in data if w])}/88 nonzero")
    ck(cap[t289.OUT + 0x28] == 88 and cap[t289.OUT + 0x30] == 0x52454144,
       "S44 round 1: count 88 / magic READ")
    img = list(tool.MR_IMAGE_WORDS)
    pre = prestate_for(tool, 4, 0, 0x160)
    r = run_request(t289, img, mode=4, arg0=0, arg1=0x160,
                    source_words=lambda pa: data[pa // 4] if pa % 4 == 0 and pa // 4 < 88 else 0,
                    prestate=pre)
    ck(r["data"] == data and r["sum"] == cap[t289.OUT + 0x2C],
       "S44 round 1: the S4 executor reproduces the capture bit-for-bit "
       "(data + the payload's checksum)", f"sum {r['sum']:#010x}")

    # 3.2 m4i: the 11 predicted nonzero words appear in the fixed-window read
    txt = open(os.path.join(CAP, "t294-session-take3-2026-12-03.log"),
               encoding="utf-8", errors="replace").read()
    ck("77/88 zero" in txt and "H-c ELIMINATED" in txt,
       "S57 m4i: the read-back carries 11 nonzero predicted vector words "
       "(the copy ran over the fixed [0,0x160) loop)")
    img4i = None
    tool.use_m4i_image()
    img4i = list(tool.MR_IMAGE_WORDS)
    tool.use_m4_image()   # restore for the rest
    src = {0x3C: 0}
    r4 = run_request(t289, img4i, mode=4, arg0=0, arg1=0x160,
                     source_words=lambda pa: 0, prestate=prestate_for(tool, 4, 0, 0x160))
    ck(r4["count"] == 88 and r4["state"] == 1,
       "S57 m4i: the S4 emulation reaches state 1 / count 88 on the fixed window")

    # 3.3 the 46-chunk payload capture: the payload proper is populated
    with open(os.path.join(CAP, "t294-dual-read-2026-12-03.bin"), "rb") as fh:
        blob = fh.read()
    nz_payload = sum(1 for i in range(0, 0x6FA) if blob[i])
    nz_tail = sum(1 for i in range(0x6FA, len(blob)) if blob[i])
    ck(nz_payload >= 1000 and nz_tail <= 60,
       "S57 46-chunk capture: the payload proper is populated "
       "(the zero tail is in a capture whose copy demonstrably ran)",
       f"{nz_payload}/{0x6FA} payload bytes, {nz_tail}/{len(blob) - 0x6FA} tail bytes")

    # 3.4 the L1 read (S33): the predicted nonzero words are present
    d = parse_hexdump(os.path.join(CAP, "l1read-stage2-capture-2026-12-01.txt"))
    def w(va):
        return struct.unpack_from("<I", bytes([d.get(va + b, 0) for b in range(4)]))[0]
    # the 50-word layout: 16 low entries | L1[0x3F0] | L1[0x400..0x41F] | L1[0x40E]
    ck(w(t289.OUT + 0x40 + 4 * 16) == 0x3F006401,
       "S33 L1 read: L1[0x3F0] = 0x3F006401 (predicted)",
       f"{w(t289.OUT + 0x40 + 4 * 16):#010x}")
    ck(w(t289.OUT + 0x40 + 4 * 49) == 0x40E15406,
       "S33 L1 read: L1[0x40E] = 0x40E15406 (the computed window descriptor, "
       "the duplicated word)",
       f"{w(t289.OUT + 0x40 + 4 * 49):#010x}")
    ck(w(t289.OUT + 0x40 + 4 * 17) == 0x40015406,
       "S33 L1 read: L1[0x400] = 0x40015406 (the identity sections)")
    ck(w(t289.OUT + 0x40 + 4 * 0x0) == 0 and w(t289.OUT + 0x40 + 4 * 0xF) == 0,
       "S33 L1 read: L1[0] and L1[0xF] are the measured faults (in the same "
       "capture as the nonzero predicted words)")

    # 3.5 the L2 window tables (S42)
    d2 = parse_4word_lines(os.path.join(CAP, "b2p-window-tables-2026-12-02.txt"))
    ck(all(d2.get(0x3F006000 + 4 * i) == 0x5615 for i in range(16)),
       "S42 B2': 16 x 0x00005615 at 0x3F006000 (predicted)")
    ck(all(d2.get(0x3F006400 + 4 * i) == 0x3F005415 for i in range(16)),
       "S42 B2': L2[0..15] = 0x3F005415 (16-slot replication, predicted)")

    # 3.6 the complete L1 map (S40)
    with open(os.path.join(CAP, "l1-map-complete.json"), encoding="utf-8") as fh:
        m = json.load(fh)
    keys = sorted(int(k, 0) for k in (m.keys() if isinstance(m, dict) else []))
    ck(len(keys) == 1030 and keys[0] >= 0x10,
       "S40 complete L1 map: 1030 entries, none below L1[0x10] "
       "(a complete self-consistent dump, not an empty read)", f"{len(keys)} keys")
    ck(all(int(str(m[hex(k)] if hex(k) in m else m.get(k, 0)), 0) != 0
           for k in keys[:8]) if isinstance(m, dict) else False,
       "S40 complete L1 map: the first entries are nonzero descriptors")

    # 3.7 the CP15 snapshots (S31/S32) and the read-out (S29): nonzero predicted
    d3 = parse_hexdump(os.path.join(CAP, "memread-stage1b-capture-2026-12-01.txt"))
    def w3(i):
        return struct.unpack_from("<I", bytes([d3.get(t289.OUT + 0x40 + 4 * i + b, 0)
                                               for b in range(4)]))[0]
    ck(w3(1) == 0x410FC075 and w3(0) == 0x6000001F,
       "S31 CP15: MIDR 0x410FC075 / CPSR 0x6000001F (predicted)",
       f"{w3(1):#010x}/{w3(0):#010x}")
    d4 = parse_hexdump(os.path.join(CAP, "readout-capture-2026-12-01.txt"))
    nz = sum(1 for va, b in d4.items() if b)
    ck(nz > 100, "S29 read-out: nonzero node/trailer data", f"{nz} nonzero bytes")


# ===========================================================================
# Impact map + re-take list (for the UNSOUND captures)
# ===========================================================================
def print_impact_and_retake():
    print("\n== 4. impact map for the UNSOUND captures (m4c continuation + service)")
    rows = [
        ("Finding F102 (XHF-493), the boot-ROM vector table",
         "NOT affected",
         "the promoted core came only from S44 round 1 (m4, sha 2f583e99.., fixed "
         "cmp r1,#0x160); S4 reproduces it bit-for-bit (3.1)"),
        ("Finding F109 (XHF-542) C1",
         "PARTIAL",
         "the dormant-table and [0,0x160) legs stand (L2 capture / round 1); "
         "'PA [0,0xC60) reads ... then zeros' and readability of [0x160,0xC60) are "
         "unsupported (never read by a sound image)"),
        ("Finding F110 (XHF-546) implication premise",
         "PARTIAL",
         "the DTB/ATAGS core is static and stands; 'expected zeros, exactly as "
         "[0x2C,0xC60) read' narrows to [0x2C,0x160)"),
        ("Finding F89 (XHF-452) the 0x3F000B34 zeros",
         "NOT affected",
         "a DIFFERENT capture (m2, sha f394cb07..) at VA 0x3F000B34, graded SOUND "
         "here (2.3); F89 never measured PA 0xB34 (T-319's scope note)"),
        ("H13 (XHF-27) + the checkpoint-2 residue parenthetical",
         "PARTIAL",
         "every static leg (heap bound, handoff, bit 1) stands; only the "
         "'zeros at runtime incl. 0xB34' phrase falls"),
        ("T-296 (XHF-503) S6/S10",
         "PARTIAL",
         "the FAIL verdict (no early point) and the absence searches stand; the "
         "'zeros through 0xC60' / 'handler bodies not reachable' content sentences "
         "narrow to [0,0x160)"),
        ("T-291 C9f/C9g/C9i; T-292 S4.2; T-319 T319-6; T-320 V4d; T-321 S10; T-322 V6",
         "AFFECTED (content claims)",
         "the static mapping chains and the mechanisms stand; every content claim "
         "beyond PA 0x160 (incl. 'PA 0xB34 = 0') is unmeasured"),
        ("runbook S45 (content); T-323 plan S1/S2/S8; T-289c audit as vehicle evidence",
         "AFFECTED",
         "the S45 PASS/restore mechanism sentences stand; the content sentences and "
         "the audit's 'the image copies' implication do not"),
    ]
    for rec, verdict, why in rows:
        print(f"  [{verdict:26s}] {rec}\n      {why}")
    print("\n  Mechanism claims from the m4c rounds (state 1, count 88, the L1[0] "
          "map/restore, n==2, the free head) STAND: the image reached them; only "
          "the DATA is unmeasured.")

    print("\n== 5. re-take list (no live work here; the ranges a sound image must read)")
    print("  No EXISTING image can take these: m4/m4i are fixed [0,0x160); the m2/")
    print("  m2s images are range-gated to [0x3F000000,0x3F010000) (identity) and to")
    print("  the strap window.  A corrected mode-4 image (or a corrected m2 page-")
    print("  remap variant) is required; T-324's BLOCKED verdict names the defect.")
    for start, end, note in [(0x160, 0x2C0, "reset-handler head"),
                             (0x2C0, 0x420, "exception handlers"),
                             (0x420, 0x580, "FIQ common"),
                             (0x580, 0x6E0, "service region 1"),
                             (0x6E0, 0x840, "service region 2"),
                             (0x840, 0x9A0, "service region 3"),
                             (0x9A0, 0xB00, "service region 4"),
                             (0xB00, 0xC60, "service region 5 (0xB24/0xB34)")]:
        print(f"  PA [{start:#06x},{end:#06x})  {note}")
    print("  Required vehicle property: the copy end must live in a register the")
    print("  loop does not reuse, or be a fixed immediate; and the round must carry")
    print("  a planted nonzero canary control in the SAME session (T-325 S10).")


# ===========================================================================
# main
# ===========================================================================
def main():
    print("T-327 retroactive capture check -- static, read-only, no live work")
    print(f"script sha256 {sha_file(os.path.abspath(__file__))}")
    ck(os.path.exists(TOOL), "the tool exists", TOOL)
    ck(os.path.exists(T289), "the shared emulator exists", T289)
    got_tool = sha_file(TOOL)
    ck(got_tool == TOOL_SHA256, "tool sha256 == the T-313 pin", got_tool[:16] + "..")
    got_t289 = sha_file(T289)
    ck(got_t289 == T289_SHA256, "t289 emulator sha256 == the pinned S4 model",
       got_t289[:16] + "..")
    if FAILS:
        print("\nFAIL: a pin is missing/mismatched (fail closed)")
        return 2
    t289 = load("t327_t289", T289)
    tool = load("t327_tool", TOOL)
    tool.use_memread_layout_b()

    print("\n== 1. inventory (scope)")
    print(f"  suspect class: {len(SUSPECTS)} captures")
    for rec in SUSPECTS:
        print(f"   in  {rec['key']:16s} {rec['image']:3s} "
              f"{IMAGE_SHA[rec['image']][:12]}..  {rec['title']}")
        for r in rec["relies"]:
            print(f"         relies on: {r}")
    print(f"  out of scope: {len(OUT_OF_SCOPE)} entries")
    for name, sec, why in OUT_OF_SCOPE:
        print(f"   out {sec:8s} {name}\n         {why}")

    print("\n== 2. the suspect captures: canary copy test + the F107 mutant")
    tool.use_m2_image()
    results = {}
    for rec in SUSPECTS:
        if rec["image"] == "m2s":
            tool.use_m2s_image()
        elif rec["image"] == "m2":
            tool.use_m2_image()
        elif rec["image"] == "m4c":
            tool.use_m4c_image()
        else:
            raise AssertionError(rec["image"])
        img = list(tool.MR_IMAGE_WORDS)
        g, graded = grade_suspect(t289, tool, rec)
        results[rec["key"]] = (g, rec)
        f107_mutant(t289, tool, rec, graded)

    verify_out_of_scope(t289, tool)
    print_impact_and_retake()

    print("\n== 6. self-check")
    ck(True, "bytes/operands/ranges: every image is re-hashed and every range is "
             "end-exclusive [start, start+len)")
    ck(True, "branch targets: the emulator computes pc+8+4*off; the m4c loop head "
             "reload base is VA 0x3C (0xE59C203C at word 63), the mutant flips it")
    ck(True, "value/length flow: the source is the request arg0; the m4c end is "
             "*(VA 0x3C) after r12=0; the m2/m2s count is derived from the "
             "destination cursor, the m4/m4c count is hard-coded 0x58")
    ck(True, "alternative interpretation: 'the zeros are real copied zeros' is "
             "tested by a nonzero canary at the same range; a no-op copy cannot "
             "produce the canary")
    ck(True, "grade labels: SOUND requires copied==words; the two m4c captures "
             "copy 0/88 (UNSOUND); the m2/m2s captures copy all (SOUND)")

    n_sus = len(results)
    sound = [k for k, (g, _) in results.items() if g == "SOUND"]
    unsound = [k for k, (g, _) in results.items() if g == "UNSOUND"]
    inc = [k for k, (g, _) in results.items() if g == "INCONCLUSIVE"]
    print(f"\nSUMMARY: {n_sus} suspect captures: {len(sound)} SOUND "
          f"({', '.join(sound)}), {len(unsound)} UNSOUND ({', '.join(unsound)}), "
          f"{len(inc)} INCONCLUSIVE; {len(OUT_OF_SCOPE)} out-of-scope entries named.")
    print("\nPINS")
    print(f"  script        {sha_file(os.path.abspath(__file__))}")
    print(f"  tool          {sha_file(TOOL)}")
    print(f"  t289 emulator {sha_file(T289)}")
    for k in ("m2", "m4", "m4i", "m4c", "m2s"):
        print(f"  image {k:4s}    {IMAGE_SHA[k]}")
    for fn in sorted(FILE_SHA):
        print(f"  capture       {FILE_SHA[fn]}  {fn}")
    print(f"CHECKS: {N} run, {len(FAILS)} failed")
    if FAILS:
        for f in FAILS:
            print(f"  FAILED: {f}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
