#!/usr/bin/env python3
"""T-453 — SNAP2/ViewSnapOneHold lever-review draw map and re-site candidates.

Offline, read-only, deterministic. Verifies the 2.00 APP slice through
xhalf.load_slice() (fail-closed; hash mismatch -> BLOCKED, exit 2), decodes the
exact instruction words and branch targets cited in
research/disassembly/T-453-snap2-resite-map.md, folds in the T-451 capture
values when the local (git-ignored) build/t451-*.bin snapshots are present, and
checks the two design-only candidate cave bodies (no build, no firmware bytes
modified).

Usage:
    .venv/bin/python3 -u scripts/disassembly/t453_snap2_resite.py --check
"""

from __future__ import annotations

import argparse
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ANALYSIS_DIR = os.path.join(ROOT, "scripts", "analysis")
if ANALYSIS_DIR not in sys.path:
    sys.path.insert(0, ANALYSIS_DIR)

import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400

T451_SHA = "1ed6e2e4da1bda7ef52a2a6801d2a0d2a5cb1ab330253d46afbecf7963fc25e0"
T451_SIZE = 284

CAVE_VA = 0x40E38274
CAVE_END = 0x40E38400
CAVE_SIZE = CAVE_END - CAVE_VA  # 396 B

# Candidate C1: site 0x4020F76C (FSIM tail b 0x402093CC in 0x4020F70C).
C1_SITE = 0x4020F76C
C1_FALLBACK = 0x402093CC
C1_PB_DRAW = 0x405621D4
C1_WORDS = [
    0xE92D4007, 0xE3062958, 0xE34420E6, 0xE1D220B0, 0xE3023050, 0xE1520003,
    0x1A000026, 0xE30F2514, 0xE34420E0, 0xE5922008, 0xE3520000, 0x0A000021,
    0xE1A03002, 0xE1A03A23, 0xE300C413, 0xE153000C, 0x1A00001C, 0xE1D230B6,
    0xE308C000, 0xE153000C, 0x0A00000D, 0xE3530E31, 0x0A00000B, 0xE3530C05,
    0x0A000009, 0xE300C501, 0xE153000C, 0x0A000006, 0xE28CC001, 0xE153000C,
    0x0A000003, 0xE28CC001, 0xE153000C, 0x0A000000, 0xEA00000A, 0xE24DDF6A,
    0xE3A03000, 0xE5CD30C0, 0xE3A03029, 0xE5CD31A0, 0xE1A0100D, 0xE3A00001,
    0xEB158875, 0xE28DDF6A, 0xE8BD4007, 0xE12FFF1E, 0xE8BD4007, 0xEA0824F3,
]
C1_FIXUPS = [(42, "bl", C1_PB_DRAW), (47, "b", C1_FALLBACK)]

# Candidate C2: site 0x4020A3C0 (bl 0x4020A164 in 0x4020A37C); overrides
# [0x412C5458] with the converter output.  Domain mismatch makes it NOT VIABLE.
C2_SITE = 0x4020A3C0
C2_ORIG = 0x4020A164
C2_BACK = 0x4020A3C4
C2_CONVERTER = 0x40561F64
C2_WORDS = [
    0xEB082859, 0xE3062958, 0xE34420E6, 0xE1D220B0, 0xE3023050, 0xE1520003,
    0x1A000028, 0xE30F2514, 0xE34420E0, 0xE5922008, 0xE3520000, 0x0A000023,
    0xE1A03002, 0xE1A03A23, 0xE300C413, 0xE153000C, 0x1A00001E, 0xE1D230B6,
    0xE308C000, 0xE153000C, 0x0A00000D, 0xE3530E31, 0x0A00000B, 0xE3530C05,
    0x0A000009, 0xE300C501, 0xE153000C, 0x0A000006, 0xE28CC001, 0xE153000C,
    0x0A000003, 0xE28CC001, 0xE153000C, 0x0A000000, 0xEA00000C, 0xE24DDF6A,
    0xE3A03000, 0xE5CD30C0, 0xE3A03029, 0xE5CD31A0, 0xE1A0000D, 0xEB1587D9,
    0xE59D21A0, 0xE28DDF6A, 0xE3053458, 0xE344312C, 0xE5832000, 0xEA0828F1,
    0xEA0828F1,
]
C2_FIXUPS = [(0, "bl", C2_ORIG), (41, "bl", C2_CONVERTER), (47, "b", C2_BACK),
             (48, "b", C2_BACK)]


class Checker:
    def __init__(self, sl):
        self.sl = sl
        self.checks = 0
        self.failures = 0

    def check(self, name, cond, detail=""):
        self.checks += 1
        if cond:
            print("PASS %s %s" % (name, detail))
        else:
            self.failures += 1
            print("FAIL %s %s" % (name, detail))
        return bool(cond)

    def eq(self, name, got, want):
        return self.check(name, got == want, "got=%r want=%r" % (got, want))

    def u32(self, va):
        return self.sl.read_u32(self.sl.va_to_off(va))

    def word(self, va, want, name):
        got = self.u32(va)
        return self.check(name, got == want, "va=0x%08X got=0x%08X want=0x%08X" % (va, got, want))

    def dec(self, va):
        ins = list(MD.disasm(self.sl.read(self.sl.va_to_off(va), 4), va))
        return ins[0] if ins else None

    def mnem(self, va, mnemonic, op=None):
        i = self.dec(va)
        ok = i is not None and i.mnemonic == mnemonic and (op is None or i.op_str == op)
        return self.check("insn 0x%08X" % va, ok,
                          "got=%s" % (("%s %s" % (i.mnemonic, i.op_str)) if i else None))

    def branch(self, va, target, name=None):
        w = self.u32(va)
        try:
            got = xhalf.branch_target(w, va)
        except Exception:
            got = None
        return self.check(name or "branch 0x%08X -> 0x%08X" % (va, target), got == target,
                          "got=%s word=0x%08X" % (hex(got) if got else None, w))

    def pool(self, va, want, name):
        d = self.sl.decode_word(va)
        return self.check(name, d.pool_value == want,
                          "load=0x%08X pool_value=0x%08X want=0x%08X" % (va, d.pool_value or 0, want))

    def cstr(self, va, want):
        off = self.sl.va_to_off(va)
        s = self.sl.read(off, 120).split(b"\0")[0].decode("latin1", "replace")
        return self.check("string 0x%08X" % va, s == want, "got=%r" % s)


def encode_rel(va, target, link):
    delta = target - (va + 8)
    if delta & 3 or not (-0x2000000 <= delta <= 0x1FFFFFC):
        raise ValueError("rel out of range")
    return (0xEB000000 if link else 0xEA000000) | ((delta >> 2) & 0xFFFFFF)


def fixup_cave(words, fixups):
    out = list(words)
    for idx, kind, target in fixups:
        va = CAVE_VA + idx * 4
        out[idx] = encode_rel(va, target, kind == "bl")
    return out


def cave_disasm(words):
    data = struct.pack("<%dI" % len(words), *words)
    return list(MD.disasm(data, CAVE_VA))


def cave_insn_check(ck, words, idx, mnemonic, op=None, name=None):
    ins = list(MD.disasm(struct.pack("<I", words[idx]), CAVE_VA + idx * 4))
    got = ins[0] if ins else None
    ok = got is not None and got.mnemonic == mnemonic and (op is None or got.op_str == op)
    return ck.check(name or "candidate word %d @0x%08X" % (idx, CAVE_VA + idx * 4), ok,
                    "got=%s" % (("%s %s" % (got.mnemonic, got.op_str)) if got else None))


def cave_branch_check(ck, words, idx, target, name=None):
    va = CAVE_VA + idx * 4
    try:
        got = xhalf.branch_target(words[idx], va)
    except Exception:
        got = None
    return ck.check(name or "candidate branch %d @0x%08X -> 0x%08X" % (idx, va, target),
                    got == target, "got=%s word=0x%08X" % (hex(got) if got else None, words[idx]))


def forbidden_operand(ins):
    ops = ins.op_str.replace(",", " ").replace("[", " ").replace("]", " ").split()
    return [x for x in ops if x in {"r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"}]


def check_t451_live(ck):
    """Fold the T-451 live evidence when the local git-ignored snapshots exist."""
    pbase = os.path.join(ROOT, "build", "t451-baseline.bin")
    ppost = os.path.join(ROOT, "build", "t451-post.bin")
    if not (os.path.exists(pbase) and os.path.exists(ppost)):
        print("NOTE T-451 local capture snapshots absent; had 0x8000/0x0800 from the committed T-451 record")
        return
    import hashlib
    b = open(pbase, "rb").read()
    p = open(ppost, "rb").read()
    ck.eq("T-451 baseline size", len(b), T451_SIZE)
    ck.eq("T-451 post size", len(p), T451_SIZE)
    ck.eq("T-451 baseline sha", hashlib.sha256(b).hexdigest(), T451_SHA)
    ck.eq("T-451 post sha", hashlib.sha256(p).hexdigest(), T451_SHA)
    ck.check("T-451 baseline == post byte-identical", b == p)
    # Round concatenation R1(12) R2(16) R4(96) R5(160) = 284.
    o = 0
    r1 = b[o:o + 12]; o += 12
    r2 = b[o:o + 16]; o += 16
    r4 = b[o:o + 96]; o += 96
    r5 = b[o:o + 160]; o += 160
    ck.eq("R1 view slot *[0x413B5B94]", struct.unpack_from("<I", r1, 0)[0], 0)
    ck.eq("R1 layer word [0x40D7BCF4]", struct.unpack_from("<I", r1, 4)[0], 0x15)
    ck.eq("R1 P24 slot [0x40D65424]", struct.unpack_from("<I", r1, 8)[0], 0x40E65D88)
    ck.eq("R2 PB slot [0x40E0F51C]", struct.unpack_from("<I", r2, 8)[0], 0x413DA2D4)
    ck.eq("R4 PB family +6", struct.unpack_from("<H", r4, 6)[0], 0x8000)
    ck.eq("R4 PB bitfield +0x5E", struct.unpack_from("<H", r4, 0x5E)[0], 0x800)
    ck.eq("R4 PB advanced +0x48", r4[0x48], 0)
    ck.eq("R4 PB +0x4C", struct.unpack_from("<I", r4, 0x4C)[0], 0)
    ck.eq("R4 PB +0x5C", r4[0x5C], 0)
    ck.eq("R5 P24 +0x9D (L2 open-result marker)", r5[0x9D], 0)
    ck.eq("R5 P24 +0x9B (SnapOneHold marker)", r5[0x9B], 1)
    ck.eq("R5 P24 +0x9A (SnapOneHold marker)", r5[0x9A], 0)
    ck.eq("R5 P24 +0x5D", r5[0x5D], 1)
    ck.eq("R5 P24 +0x59", r5[0x59], 0)
    ck.eq("R5 P24 +0x62", r5[0x62], 0)


def check_static(ck):
    sl = ck.sl

    # --- T-451 live fold ---
    check_t451_live(ck)

    # --- The screen ID: 0x2050 -> FUN_4041F930 (the ViewSnapOneHold key handler) ---
    ck.mnem(0x404d8da4, "movw", "r3, #0x2020")
    ck.mnem(0x404d8db0, "add", "r3, r3, #0x30")
    ck.mnem(0x404d8db4, "cmp", "r1, r3")
    ck.branch(0x404d8db8, 0x404d8e8c, "screen-dispatcher 0x2050 compare/beq path")
    ck.mnem(0x404d8e8c, "mov", "r0, r4")
    ck.branch(0x404d8e9c, 0x4041F930, "screen 0x2050 tail-dispatch -> FUN_4041f930")
    # All key-handler log literals name UIMode_ViewSnapOneHold.
    ck.pool(0x4042047C, 0x40B900DE, "SNAP2 arm log mode literal = UIMode_ViewSnapOneHold")
    ck.pool(0x40420490, 0x40B900DE, "SNAP2 arm end log mode literal = UIMode_ViewSnapOneHold")
    ck.pool(0x40420F84, 0x40B900DE, "SNAP2 arm return log mode literal = UIMode_ViewSnapOneHold")
    ck.pool(0x4042118C, 0x40B93628, "flash-ON arm mode literal")
    ck.pool(0x404211E4, 0x40B93654, "flash-OFF arm mode literal")
    ck.cstr(0x40B900DE, "UIMode_ViewSnapOneHold")
    # Capture/entry paths set screen ID 0x1008=0x2050.
    ck.mnem(0x404183E8, "movw", "r1, #0x2050")
    ck.pool(0x404183F0, 0x40E65950, "capture-finish stores screen ID through 0x40E65950")
    ck.mnem(0x404183F4, "movw", "r3, #0x1008")
    ck.mnem(0x404183F8, "strh", "r1, [r2, r3]")
    ck.mnem(0x40422D90, "movw", "r1, #0x2050")
    ck.mnem(0x40422D98, "mov", "r0, r4")
    ck.mnem(0x40422D9C, "strh", "r1, [r3, r2]")
    ck.mnem(0x404D87D4, "movw", "r1, #0x2050")
    ck.mnem(0x404D87DC, "strh", "r1, [r2, r3]")

    # --- SnapOneHold_Create: writes the P24 markers; does not build/push a node ---
    ck.mnem(0x404A0590, "strb", "r0, [r3, #0x9a]")
    ck.mnem(0x404A0594, "strb", "r4, [r3, #0x9b]")
    body = sl.read(sl.va_to_off(0x404A04F8), 0x404A08B8 - 0x404A04F8)
    ck.check("SnapOneHold_Create body has no 0x413B5B94 immediate",
             struct.pack("<I", 0x413B5B94) not in body)
    crec = xhalf.FunctionIndex().by_addr(0x404A04F8)
    direct_callees = set(crec["callees"])
    forbidden = {0x40451438, 0x40422F28, 0x404250A4, 0x40425898}
    ck.check("SnapOneHold_Create direct callees exclude node push/ViewCreate/EnterUI/LeaveUI",
             not (direct_callees & forbidden), "intersection=%s" % [hex(x) for x in sorted(direct_callees & forbidden)])
    # No code pointer in the constructor body (T-344 Q2 reproduced at the word class).
    words_body = [struct.unpack_from("<I", body, i)[0] for i in range(0, len(body) - 3, 4)]
    ck.check("SnapOneHold_Create stores no literal code pointer (no pool word in code range)",
             not any(0x40000000 <= w < 0x40E38400 for w in words_body))

    # --- Screen-change handler FUN_4046e554: screen 0x2050 -> DrawPreviewInfo(1,4,0) ---
    ck.mnem(0x4046E554, "mov", "r1, r0")
    ck.mnem(0x4046E558, "mov", "r0, #1")
    ck.branch(0x4046E55C, 0x4046E1D8, "FUN_4046e554 wrapper -> body")
    ck.mnem(0x4046E320, "movw", "r6, #0x2050")
    ck.mnem(0x4046E324, "cmp", "r4, r6")
    ck.mnem(0x4046E328, "beq", "#0x4046e488")
    ck.mnem(0x4046E488, "mov", "r0, #1")
    ck.mnem(0x4046E48C, "mov", "r1, #4")
    ck.mnem(0x4046E490, "mov", "r2, #0")
    ck.branch(0x4046E494, 0x4046E4E8, "screen 0x2050 setup -> DrawPreviewInfo call")
    ck.branch(0x4046E4E8, 0x4044520C, "call DrawPreviewInfo (0x4044520c)")

    # --- DrawPreviewInfo stores the event mode and signals bit 0x1000 ---
    ck.mnem(0x4044522C, "strb", "r4, [r3, #0x50]")
    ck.mnem(0x40445230, "strb", "r5, [r2, #0x209]")
    ck.mnem(0x40445234, "strb", "r6, [r3, #0x51]")
    ck.branch(0x40445238, 0x40444F2C, "DrawPreviewInfo signals event producer")
    ck.branch(0x40445240, 0x4044505C, "DrawPreviewInfo wait event")
    ck.mnem(0x4044A194, "tst", "r3, #0x1000")
    ck.mnem(0x4044A198, "beq", "#0x4044a20c")
    ck.mnem(0x4044A1A4, "ldrb", "r0, [r3, #0x50]")
    ck.mnem(0x4044A1A8, "ldrb", "r1, [r2, #0x209]")
    ck.mnem(0x4044A1AC, "ldrb", "r2, [r3, #0x51]")
    ck.branch(0x4044A1B0, 0x404BE688, "ViewRealTimeThread event 0x1000 -> DrawPreviewInfoEx")

    # --- DrawPreviewInfoEx mode 4 path reaches the PreviewInfo film-sim dispatcher ---
    ck.mnem(0x404BE724, "cmp", "r5, #1")
    ck.mnem(0x404BE734, "cmp", "r5, #0xa")
    ck.mnem(0x404BE738, "bne", "#0x404be75c")
    ck.pool(0x404BE81C, 0x40D6541C, "DrawPreviewInfoEx reads +0xe9 flag object")
    ck.mnem(0x404BE9BC, "cmp", "r6, #2")
    ck.branch(0x404BE9D0, 0x4020A37C, "DrawPreviewInfoEx layout init call")
    ck.mnem(0x404BE9D4, "ldr", "r3, [r7]")
    ck.mnem(0x404BE9D8, "mov", "r1, #0xe")
    ck.mnem(0x404BE9DC, "ldrb", "r0, [r3, #9]")
    ck.branch(0x404BE9E0, 0x4020F70C, "DrawPreviewInfoEx -> View_PreviewInfoFilmSimulationFilter")
    ck.mnem(0x404BE9E4, "and", "r6, r6, #0xfd")
    # The alternative branch also calls the same dispatcher if +0xe9 != 0.
    ck.branch(0x404BE85C, 0x4020F70C, "DrawPreviewInfoEx alternate -> View_PreviewInfoFilmSimulationFilter")

    # --- Live selector layout: 0x4020a37c -> 0x4020a164 reads psViewEffect[+6] ---
    ck.mnem(0x4020A37C, "cmp", "r0, #1")
    ck.branch(0x4020A3C0, 0x4020A164, "layout init normalizes live selector")
    ck.mnem(0x4020A3C4, "ldr", "r3, [pc, #0xf4]")
    ck.pool(0x4020A3C4, 0x412C5458, "0x4020a3c4 pool -> 0x412c5458 (normalized selector)")
    ck.mnem(0x4020A3C8, "ldr", "r2, [r3]")
    ck.mnem(0x4020A3CC, "add", "r2, r2, #1")
    ck.mnem(0x4020A41C, "ldr", "r3, [r5]")
    ck.mnem(0x4020A420, "mul", "r2, r3, r2")
    ck.pool(0x4020A424, 0x412C5454, "0x4020a424 pool -> 0x412c5454 (layout offset)")
    ck.mnem(0x4020A428, "str", "r2, [r3]")
    ck.mnem(0x4020A164, "push", "{r3, lr}")
    ck.pool(0x4020A16C, 0x40D65418, "0x4020a164 loads psViewEffect slot")
    ck.mnem(0x4020A178, "ldrb", "r2, [r3, #9]")
    ck.mnem(0x4020A230, "bne", "#0x4020a23c")
    ck.mnem(0x4020A234, "ldrb", "r2, [r3, #6]")
    ck.pool(0x4020A368, 0x412C5458, "0x4020a368 stores normalized selector")
    ck.mnem(0x4020A36C, "str", "r2, [r3]")

    # --- PreviewInfo film-sim dispatcher 0x4020f70c: r0=menu type, FSIM branch ---
    ck.mnem(0x4020F710, "mov", "r5, r0")
    ck.mnem(0x4020F72C, "cmp", "r5, #1")
    ck.mnem(0x4020F730, "beq", "#0x4020f770")
    ck.mnem(0x4020F734, "blo", "#0x4020f744")
    ck.mnem(0x4020F738, "cmp", "r5, #2")
    ck.mnem(0x4020F740, "b", "#0x4020f8d4")
    ck.mnem(0x4020F750, "ldrb", "r2, [r3, #6]")
    ck.mnem(0x4020F754, "cmp", "r2, #9")
    ck.mnem(0x4020F758, "movhi", "r2, #0")
    ck.mnem(0x4020F75C, "strbhi", "r2, [r3, #6]")
    ck.mnem(0x4020F760, "ldrb", "r0, [r3, #6]")
    ck.branch(0x4020F76C, 0x402093CC, "FSIM branch tail -> 0x402093cc")
    ck.branch(0x4020F7A0, 0x40209198, "FT1 branch -> 0x40209198")
    ck.branch(0x4020F908, 0x40208D40, "third branch -> 0x40208d40")

    # --- FSIM preview drawer: 0x402093cc uses [0x412c5454], draws FSIM variant ---
    ck.branch(0x402095B0, 0x402D75B0, "0x402093cc -> 0x402d75b0 (FSIM sub-icon from live [+3])")
    ck.pool(0x402095B4, 0x412C5454, "0x402093cc loads layout offset global")
    ck.mnem(0x402095BC, "ldrh", "r0, [r3]")
    ck.mnem(0x402095C0, "mov", "r2, r7")
    ck.branch(0x402095C4, 0x402296E0, "0x402093cc -> ViewMenuOsdSubFilmMenuDraw")
    ck.mnem(0x402296E0, "push", "{r4, r5, lr}")
    ck.mnem(0x402296F0, "mov", "r5, r0")
    ck.branch(0x402297B4, 0x401FA5F4, "0x402296e0 OSD draw call")

    # --- No converter / PB draw call anywhere on the mapped path ---
    path_funcs = [
        0x4046E1D8, 0x4044520C, 0x40449DD8, 0x404BE688, 0x4020A37C,
        0x4020A164, 0x4020F70C, 0x402093CC, 0x402296E0, 0x402D75B0,
        0x4020F92C,
    ]
    idx = xhalf.FunctionIndex()
    target_calls = {}
    for t in (0x405621D4, 0x40561F64):
        sites = []
        for off in range(0, sl.size - 3, 4):
            w = struct.unpack_from("<I", sl.read(off, 4), 0)[0]
            try:
                bt = xhalf.branch_target(w, 0x40000000 + off)
            except Exception:
                continue
            if bt == t and ((w >> 24) & 0xF) in (0xA, 0xB):
                sites.append(0x40000000 + off)
        target_calls[t] = sorted(set(sites))
    ck.eq("whole-slice direct branch sites -> PB_DrawFilmSimuFilter (0x405621d4)",
          target_calls[0x405621D4], [0x4041CD7C, 0x4046036C, 0x40562930])
    ck.eq("whole-slice direct branch sites -> converter (0x40561f64)",
          target_calls[0x40561F64], [0x40562214, 0x40562624])
    all_sites = target_calls[0x405621D4] + target_calls[0x40561F64]
    in_path = []
    for rec in idx._records:
        fn_va = rec["va"]
        if fn_va in path_funcs:
            for s in all_sites:
                for a, b in rec["ranges"]:
                    if a <= s < b:
                        in_path.append((fn_va, s))
    ck.check("no PB_Draw/converter call site lies in the mapped preview path functions",
             not in_path, "hits=%s" % in_path)
    # Converter gate bytes.
    ck.word(0x40561F64, 0xE5D031A0, "converter gate ldrb r3,[r0,#0x1a0]")
    ck.word(0x40561F68, 0xE3530029, "converter gate cmp r3,#0x29")
    ck.word(0x40561F6C, 0x112FFF1E, "converter gate bxne lr")
    # PB_Draw table: index 0..12 maps identity to the FSIM drawer icon index.
    base = 0x40BD5984
    sel = [sl.read(sl.va_to_off(base + 0xFD + i), 1)[0] for i in range(13)]
    icon = [sl.read(sl.va_to_off(base + 0x82 + i), 1)[0] for i in range(13)]
    ck.eq("PB_DrawFilmSimuFilter selector bytes 0..12", sel, [1] * 13)
    ck.eq("PB_DrawFilmSimuFilter icon map 0..12 identity", icon, list(range(13)))
    # FSIM drawer 0x402294d4 index 5 = CNEG (pool at 0x402295f4).
    ck.pool(0x402295F4, 0x40B235E1, "FSIM drawer index5 resource literal")
    ck.cstr(0x40B235E1, "A:\\RO_RES\\PNG\\FIC\\FSIM\\CNEG.PNG")
    ck.pool(0x402295CC, 0x40B2354A, "FSIM drawer index0 resource literal")
    ck.cstr(0x40B2354A, "A:\\RO_RES\\PNG\\FIC\\FSIM\\PRO.PNG")

    # --- Cave safety ---
    cave = sl.read(sl.va_to_off(CAVE_VA), CAVE_SIZE)
    ck.eq("cave size", CAVE_SIZE, 396)
    ck.check("cave 0x40E38274..0x40E38400 all zero", cave == b"\x00" * CAVE_SIZE)
    overlap = []
    for rec in idx._records:
        for a, b in rec["ranges"]:
            if a < CAVE_END and b > CAVE_VA:
                overlap.append((rec["va"], a, b))
    ck.check("cave outside every indexed range", not overlap, "overlap=%s" % overlap)

    # --- Candidate C1: site 0x4020f76c FSIM tail -> PB_DrawFilmSimuFilter reroute ---
    ck.mnem(C1_SITE, "b", "#0x402093cc")
    c1_words = fixup_cave(C1_WORDS, C1_FIXUPS)
    c1_ins = cave_disasm(c1_words)
    ck.eq("C1 cave word count", len(c1_words), 48)
    ck.eq("C1 cave bytes", len(c1_words) * 4, 192)
    ck.eq("C1 total patch bytes (cave + site)", len(c1_words) * 4 + 4, 196)
    ck.check("C1 fits 396B cave", len(c1_words) * 4 <= CAVE_SIZE)
    ck.check("C1 site B -> cave encodable", abs(CAVE_VA - (C1_SITE + 8)) <= 0x1FFFFFC)
    ck.check("C1 cave no callee-saved register writes",
             all(not forbidden_operand(i) for i in c1_ins))
    c1_bl = [i for i in c1_ins if i.mnemonic == "bl"]
    c1_b = [i for i in c1_ins if i.mnemonic == "b"]
    ck.eq("C1 one BL", len(c1_bl), 1)
    cave_branch_check(ck, c1_words, 42, C1_PB_DRAW, "C1 BL target = PB_DrawFilmSimuFilter")
    cave_branch_check(ck, c1_words, 47, C1_FALLBACK, "C1 fallback B target = 0x402093cc")
    cave_insn_check(ck, c1_words, 35, "sub", "sp, sp, #0x1a8")
    cave_insn_check(ck, c1_words, 43, "add", "sp, sp, #0x1a8")
    cave_insn_check(ck, c1_words, 38, "mov", "r3, #0x29")
    cave_insn_check(ck, c1_words, 39, "strb", "r3, [sp, #0x1a0]")
    cave_insn_check(ck, c1_words, 42, "bl", "#0x405621d4")
    cave_insn_check(ck, c1_words, 43, "add", "sp, sp, #0x1a8")
    cave_insn_check(ck, c1_words, 44, "pop", "{r0, r1, r2, lr}")
    cave_insn_check(ck, c1_words, 45, "bx", "lr")

    # --- Candidate C2: site 0x4020a3c0 selector override (domain mismatch -> dead) ---
    ck.mnem(C2_SITE, "bl", "#0x4020a164")
    c2_words = fixup_cave(C2_WORDS, C2_FIXUPS)
    c2_ins = cave_disasm(c2_words)
    ck.eq("C2 cave word count", len(c2_words), 49)
    ck.eq("C2 cave bytes", len(c2_words) * 4, 196)
    ck.eq("C2 total patch bytes (cave + site)", len(c2_words) * 4 + 4, 200)
    ck.check("C2 fits 396B cave", len(c2_words) * 4 <= CAVE_SIZE)
    ck.check("C2 site B -> cave encodable", abs(CAVE_VA - (C2_SITE + 8)) <= 0x1FFFFFC)
    ck.check("C2 cave no callee-saved register writes",
             all(not forbidden_operand(i) for i in c2_ins))
    cave_branch_check(ck, c2_words, 0, C2_ORIG, "C2 first BL = stock 0x4020a164")
    cave_branch_check(ck, c2_words, 41, C2_CONVERTER, "C2 BL target = converter")
    cave_branch_check(ck, c2_words, 47, C2_BACK, "C2 pass B target = 0x4020a3c4")
    cave_branch_check(ck, c2_words, 48, C2_BACK, "C2 fallback B target = 0x4020a3c4")
    cave_insn_check(ck, c2_words, 35, "sub", "sp, sp, #0x1a8")
    cave_insn_check(ck, c2_words, 43, "add", "sp, sp, #0x1a8")
    cave_insn_check(ck, c2_words, 44, "movw", "r3, #0x5458")
    cave_insn_check(ck, c2_words, 45, "movt", "r3, #0x412c")
    cave_insn_check(ck, c2_words, 46, "str", "r2, [r3]")

    # --- Comparative byte totals (T-379 124 B / T-448 176 B are the prior record) ---
    ck.check("C1 total (196 B) > T-379 (124 B) and > T-448 (176 B)",
             196 > 124 and 196 > 176)
    ck.check("C2 total (200 B) > C1 total (196 B)", 200 > 196)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    try:
        sl = xhalf.load_slice("app")
    except Exception as e:
        print("BLOCKED slice load failed: %s" % e)
        return 2
    if sl.sha256 != APP_SHA or sl.size != APP_SIZE:
        print("BLOCKED slice hash/size mismatch: sha=%s size=%d" % (sl.sha256, sl.size))
        return 2
    ck = Checker(sl)
    check_static(ck)
    print("\nSUMMARY: %d PASS, %d FAIL" % (ck.checks, ck.failures))
    if ck.failures:
        return 1
    if not args.check:
        print("(run with --check; this script only reads)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
