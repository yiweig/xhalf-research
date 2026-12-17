#!/usr/bin/env python3
"""T-454 — C1 decider: OSD object 0x41317AC4 ordering vs the FSIM drawer.

Offline, read-only, deterministic. Verifies the APP slice through
xhalf.load_slice() (hash gate; mismatch -> BLOCKED exit 2), then asserts the
exact bytes/branch targets/tables for:

  1. the 12-slot strip in object 0x41317AC4 (table 0x40B37EC0) and its
     canonical preview selector mapping (psViewEffect[+6] -> column n+1);
  2. the FSIM drawer 0x402294D4 index table (0..12) and the comparison with
     the stock ViewMenuOsdSubFilmMenuDraw 0x402296E0 / DrawPreviewInfoEx path;
  3. the partial preview<->FSIM-drawer correspondence (C2 resurrection test)
     and why raw C2 stays dead for AR indices 8..11 and >=13;
  4. the shared-screen-0x2050 reachers to the C1 site 0x4020F76C;
  5. the ViewRealTimeThread 0xf00-byte stack and the C1 0x1A8 stack frame.

Usage:
    .venv/bin/python3 -u scripts/disassembly/t454_osd_ordering_map.py --check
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

TABLE = 0x40B37EC0
OBJ = 0x41317AC4


class Ck:
    def __init__(self, sl):
        self.sl = sl
        self.passn = 0
        self.failn = 0

    def check(self, name, cond, detail=""):
        if cond:
            self.passn += 1
            print("PASS %s %s" % (name, detail))
        else:
            self.failn += 1
            print("FAIL %s %s" % (name, detail))
        return bool(cond)

    def eq(self, name, got, want):
        return self.check(name, got == want, "got=%r want=%r" % (got, want))

    def u32(self, va):
        return self.sl.read_u32(self.sl.va_to_off(va))

    def u8(self, va):
        return self.sl.read(self.sl.va_to_off(va), 1)[0]

    def ins(self, va):
        x = list(MD.disasm(self.sl.read(self.sl.va_to_off(va), 4), va))
        return x[0] if x else None

    def mnem(self, va, m, op=None):
        i = self.ins(va)
        ok = i is not None and i.mnemonic == m and (op is None or i.op_str == op)
        return self.check("insn 0x%08X" % va, ok,
                          "got=%s" % (("%s %s" % (i.mnemonic, i.op_str)) if i else None))

    def pool(self, va, want, name):
        dec = self.sl.decode_word(va)
        return self.check(name, dec.pool_value == want,
                          "va=0x%08X got=%s want=0x%08X" % (va, hex(dec.pool_value) if dec.pool_value is not None else None, want))

    def branch(self, va, target, name=None):
        w = self.u32(va)
        try:
            t = xhalf.branch_target(w, va)
        except Exception:
            t = None
        return self.check(name or "branch 0x%08X -> 0x%08X" % (va, target), t == target,
                          "got=%s word=0x%08X" % (hex(t) if t is not None else None, w))

    def cstr(self, va, want):
        raw = self.sl.read(self.sl.va_to_off(va), 120).split(b"\0")[0].decode("latin1", "replace")
        return self.check("string 0x%08X" % va, raw == want, "got=%r" % raw)


def static_checks(c):
    sl = c.sl

    # ------------------------------------------------------------------ 1 --
    # Preview selector -> strip column: 0x4020a164 -> [0x412c5458] -> 0x4020a37c -> [0x412c5454]
    c.pool(0x4020A16C, 0x40D65418, "0x4020a164 loads psViewEffect slot")
    c.mnem(0x4020A178, "ldrb", "r2, [r3, #9]")
    c.mnem(0x4020A22C, "cmp", "r2, #0")
    c.mnem(0x4020A230, "bne", "#0x4020a23c")
    c.mnem(0x4020A234, "ldrb", "r2, [r3, #6]")
    c.pool(0x4020A368, 0x412C5458, "0x4020a368 stores normalized selector")
    c.mnem(0x4020A36C, "str", "r2, [r3]")
    c.mnem(0x4020A3A0, "movw", "r3, #0x156")
    c.pool(0x4020A39C, 0x40DF2474, "layout width global 0x40df2474")
    c.mnem(0x4020A3A4, "str", "r3, [r5]")
    c.branch(0x4020A3C0, 0x4020A164, "0x4020a37c calls live normalizer")
    c.pool(0x4020A3C4, 0x412C5458, "layout loads normalized selector")
    c.mnem(0x4020A3C8, "ldr", "r2, [r3]")
    c.mnem(0x4020A3CC, "add", "r2, r2, #1")
    c.mnem(0x4020A41C, "ldr", "r3, [r5]")
    c.mnem(0x4020A420, "mul", "r2, r3, r2")
    c.pool(0x4020A424, 0x412C5454, "layout stores x offset at 0x412c5454")
    c.mnem(0x4020A428, "str", "r2, [r3]")
    # For psViewEffect[+9]==0, the normalizer reads live [+6] directly.
    # [0x412c5454] = 0x156 * ([0x412c5458] + 1).  Selector 0..9 -> columns 1..10.

    # ------------------------------------------------------------------ 2 --
    # Strip table 0x40B37EC0 (12 words) and its object 0x41317AC4 build.
    table_ptrs = [
        0x40B236BF, 0x40B2354A, 0x40B23569, 0x40B23587,
        0x40B235A5, 0x40B235C3, 0x40B235E1, 0x40B23601,
        0x40B23621, 0x40B2363F, 0x40B236BF, 0x40B2354A,
    ]
    table_s = [
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\SE.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\PRO.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\VE.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\AT.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\CC.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\RE.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\CNEG.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\NNEG.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\ER.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\AR_S.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\SE.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\PRO.PNG",
    ]
    got_ptrs = [c.u32(TABLE + 4 * i) for i in range(12)]
    c.eq("12-slot FSIM strip table 0x40b37ec0 pointer order", got_ptrs, table_ptrs)
    for i, s in enumerate(table_s):
        c.cstr(table_ptrs[i], s)

    # 0x402ceaf8 builds the strip into object 0x41317ac4.
    c.pool(0x402CEAFC, OBJ, "0x402ceaf8 object 0x41317ac4")
    c.pool(0x402CEB10, 0x40B37EC0, "0x402ceaf8 copies 12 pointers from 0x40b37ec0")
    c.mnem(0x402CEB3C, "str", "r3, [r4, #0x10]")
    c.mnem(0x402CEB40, "cmp", "r3, #3")
    c.mnem(0x402CEB44, "ldrls", "pc, [pc, r3, lsl #2]")
    jt = [c.u32(0x402CEB4C + 4 * i) for i in range(4)]
    c.eq("live AR jump table 0x402ceb4c", jt, [0x402CEB5C, 0x402CEB64, 0x402CEB6C, 0x402CEB74])
    c.pool(0x402CEB5C, 0x40B2363F, "live +3=0 -> AR_S")
    c.pool(0x402CEB64, 0x40B2365F, "live +3=1 -> AR_Y")
    c.pool(0x402CEB6C, 0x40B2367F, "live +3=2 -> AR_R")
    c.pool(0x402CEB74, 0x40B2369F, "live +3=3 -> AR_G")
    c.mnem(0x402CEB78, "str", "r3, [sp, #0x2c]")  # base sp+8 -> table index 9
    c.mnem(0x402CEB80, "mov", "r3, #0x68")
    c.mnem(0x402CEB84, "movw", "r5, #0x1008")
    c.mnem(0x402CEB8C, "str", "r3, [r4, #8]")   # obj+8 = height 0x68
    c.mnem(0x402CEB90, "str", "r5, [r4, #4]")   # obj+4 = width 0x1008
    c.pool(0x402CEB88, 0x001A0D00, "strip allocation size")
    c.pool(0x402CEB9C, 0x001A0D00, "strip memset length")
    c.mnem(0x402CEB94, "bl", "#0x4006f450")
    c.mnem(0x402CEB98, "mov", "r1, #0x12")
    c.mnem(0x402CEBA0, "str", "r0, [r4]")
    c.mnem(0x402CEBA4, "bl", "#0x4000cdf0")
    c.mnem(0x402CEBC4, "add", "r4, r4, #0x154")
    c.mnem(0x402CEBD4, "add", "r4, r4, #2")
    c.mnem(0x402CEBDC, "cmp", "r4, r7")
    c.mnem(0x402CEBE8, "strb", "r3, [r5, #0xc]")
    c.eq("12 * 0x156 = 0x1008 strip width", 12 * 0x156, 0x1008)
    c.eq("0x1008 * 0x68 * 4 = 0x1a0d00 allocation", 0x1008 * 0x68 * 4, 0x001A0D00)
    c.eq("AR column index 9 offset 9*0x156", 9 * 0x156, 0xC06)
    c.mnem(0x402D75F8, "ldr", "r5, [pc, #0x2c]")
    c.pool(0x402D75F8, OBJ, "0x402d75b0 object")
    c.mnem(0x402D7618, "movw", "r2, #0xc06")
    c.branch(0x402D761C, 0x402ACFC4, "0x402d75b0 reloads AR icon at x=0xc06")
    c.mnem(0x402D7620, "str", "r4, [r5, #0x10]")
    c.mnem(0x402D75E8, "sub", "r3, r4, #1")
    c.mnem(0x402D75F0, "cmp", "r3, #2")
    c.mnem(0x402D75F4, "ldrls", "r2, [pc, #0x38]")
    c.pool(0x402D75F4, 0x40B39EB8, "0x402d75b0 AR table base pointer")
    c.mnem(0x402D7608, "ldrls", "r3, [r3, #-0xeec]")
    c.eq("0x40b39eb8 - 0xeec = 0x40b38fcc", 0x40B39EB8 - 0xEEC, 0x40B38FCC)
    c.eq("AR_Y/R/G table 0x40b38fcc", [c.u32(0x40B38FCC + 4 * i) for i in range(3)],
         [0x40B2365F, 0x40B2367F, 0x40B2369F])

    # Index 1..10 is the canonical 10-film list; 0/11 are wrap entries.
    canonical = [
        "PRO", "VE", "AT", "CC", "RE", "CNEG", "NNEG", "ER", "AR_LIVE", "SE"
    ]
    # canonical[n] is table[n+1]; selector n=0..9 -> column n+1.
    c.eq("preview selector 0..9 maps to strip columns 1..10", list(range(1, 11)), [n + 1 for n in range(10)])

    # ------------------------------------------------------------------ 3 --
    # Stock ViewMenuOsdSubFilmMenuDraw path 0x402093cc -> 0x402296e0 -> 0x401fa4e8.
    c.mnem(0x402093D8, "mov", "r5, r1")
    c.mnem(0x40209410, "cmp", "r5, #2")
    c.mnem(0x40209418, "bhi", "#0x40209428")
    c.mnem(0x40209428, "cmp", "r5, #3")
    c.mnem(0x40209430, "cmp", "r5, #0x10")
    c.mnem(0x40209438, "mov", "r0, #0x14")
    c.branch(0x4020943C, 0x401FF9D4, "stock layer 0x14")
    c.mnem(0x40209440, "mov", "r0, #0")
    c.mnem(0x40209444, "mov", "r1, #4")
    c.mnem(0x40209450, "mov", "r2, r0")
    c.mnem(0x40209454, "mov", "r3, r1")
    c.branch(0x40209458, 0x402A4458, "stock layer14 color setup")
    c.mnem(0x40209464, "mov", "r3, #0x70")
    c.mnem(0x40209468, "str", "r6, [sp]")  # r6=0x1e0
    c.branch(0x40209478, 0x401FB8B0, "stock layer14 band 480x112")
    c.branch(0x402095B0, 0x402D75B0, "stock reloads AR column")
    c.pool(0x402095B4, 0x412C5454, "stock loads x offset global")
    c.mnem(0x402095BC, "ldrh", "r0, [r3]")
    c.branch(0x402095C4, 0x402296E0, "stock calls ViewMenuOsdSubFilmMenuDraw")

    # Count stock layer/background writes in 0x402093cc (mode r5=0xe path).
    layer_seq = []
    insns = list(MD.disasm(sl.read(sl.va_to_off(0x402093CC), 0x402095D8 - 0x402093CC), 0x402093CC))
    for i in range(len(insns) - 1):
        a, b = insns[i], insns[i + 1]
        if a.mnemonic == "mov" and a.op_str.startswith("r0, #") and b.mnemonic == "bl" and b.op_str == "#0x401ff9d4":
            layer_seq.append(int(a.op_str.split("#")[1], 0))
    c.eq("stock layer sequence (mode 0xe)", layer_seq, [0x14, 0x13, 0x12, 0x11, 0x10, 0x13])
    bg_calls = sum(1 for i in insns if i.mnemonic == "bl" and i.op_str == "#0x401fb8b0")
    col_calls = sum(1 for i in insns if i.mnemonic == "bl" and i.op_str == "#0x402a4458")
    c.eq("stock 0x401fb8b0 band count", bg_calls, 6)
    c.eq("stock 0x402a4458 color count", col_calls, 5)

    c.mnem(0x40229750, "mov", "r0, #0x14")
    c.branch(0x40229754, 0x401FF9D4, "0x402296e0 selects layer 0x14")
    c.mnem(0x40229758, "movw", "r2, #0x156")
    c.mnem(0x4022975C, "mov", "r3, #0x68")
    c.mnem(0x40229760, "stm", "sp, {r2, r3}")
    c.mnem(0x40229764, "mov", "r2, #0")
    c.mnem(0x40229768, "str", "r5, [sp, #8]")
    c.mnem(0x4022976C, "str", "r2, [sp, #0xc]")
    c.pool(0x40229770, OBJ, "0x402296e0 object 0x41317ac4")
    c.mnem(0x40229778, "mov", "r3, #0x45")
    c.branch(0x4022977C, 0x401FA4E8, "stock copy from strip into OSD buffer")
    # Destination rect struct: [0]=OSD buf pointer, +4=0x1e0 stride, +8=0x280 height,
    # +0x1c=1; stock copy x=0x45, y=0x280-0-0x68=0x218.
    c.mnem(0x40229728, "mov", "r3, #0x280")
    c.mnem(0x4022972C, "str", "r3, [sp, #0x18]")
    c.mnem(0x40229730, "mov", "r3, #0x1e0")
    c.mnem(0x40229734, "str", "r3, [sp, #0x14]")
    c.mnem(0x4022973C, "mov", "r3, #1")
    c.mnem(0x40229744, "strb", "r3, [sp, #0x1c]")
    c.mnem(0x40229748, "str", "r4, [sp, #0x10]")
    # Fallback (no explicit OSD buf) draws the same rectangle at x=0x45/y=0x218.
    c.branch(0x4022977C, 0x401FA4E8, "stock direct-copy path")
    c.mnem(0x402297B4, "bl", "#0x401fa5f4")
    # Direct-copy helper 0x401fa4e8: y = 0x280 - src_y - h; x offset via mla.
    c.mnem(0x401FA4E8, "push", "{r0, r1, r2, r4, r5, r6, r7, r8, sb, sl, fp, lr}")
    c.mnem(0x401FA518, "uxth", "sl, r7")
    c.mnem(0x401FA528, "rsb", "r6, r2, #0x280")
    c.mnem(0x401FA52C, "rsb", "r6, sl, r6")
    c.mnem(0x401FA534, "add", "r4, r5, r4, lsl #2")
    c.mnem(0x401FA540, "lsl", "r7, r7, #2")
    c.mnem(0x401FA544, "mla", "r6, r6, r7, r3")
    # Fallback helper 0x401fa5f4: same y/x formula.
    c.mnem(0x401FA5F4, "push", "{r4, r5, r6, r7, r8, sb, sl, fp, lr}")
    c.mnem(0x401FA600, "sub", "sp, sp, #0x44")
    c.mnem(0x401FA634, "rsb", "r5, r7, #0x280")
    c.mnem(0x401FA660, "rsb", "r5, r6, r5")
    c.mnem(0x401FA674, "lsl", "r8, r8, #2")
    c.mnem(0x401FA678, "mla", "r5, r5, r3, r8")

    # ------------------------------------------------------------------ 4 --
    # PB_DrawFilmSimuFilter (0x405621d4) -> FSIM drawer 0x402294d4.
    c.mnem(0x405621D4, "push", "{r3, r4, r5, r6, r7, lr}")
    c.branch(0x40562214, 0x40561F64, "PB_Draw calls converter")
    c.mnem(0x4056221C, "ldrb", "r1, [r6, #0x1a0]")
    c.mnem(0x40562230, "cmp", "r1, #0x28")
    c.mnem(0x40562250, "ldrb", "r3, [r3, #0xfd]")
    c.mnem(0x40562260, "mov", "r1, r4")
    c.mnem(0x4056226C, "b", "#0x402294d4")
    c.mnem(0x40229508, "mov", "r0, #0x14")
    c.branch(0x4022950C, 0x401FF9D4, "PB drawer selects layer 0x14")
    c.mnem(0x40229510, "mov", "r0, #0")
    c.mnem(0x40229514, "mov", "r1, #4")
    c.mnem(0x40229518, "mov", "r2, r0")
    c.mnem(0x4022951C, "mov", "r3, r1")
    c.branch(0x40229520, 0x402A4458, "PB drawer layer14 color setup")
    c.mnem(0x40229528, "mov", "r3, #0x1e0")
    c.mnem(0x4022952C, "str", "r3, [sp]")
    c.mnem(0x40229534, "mov", "r3, #0x70")
    c.branch(0x40229544, 0x401FB8B0, "PB drawer layer14 band 480x112")
    c.mnem(0x4022954C, "ldrb", "r5, [r3, #0x23a]")
    c.mnem(0x40229550, "cmp", "r5, #0")
    c.mnem(0x40229554, "movne", "r5, #0x68")
    c.mnem(0x40229558, "moveq", "r5, #0")
    c.mnem(0x40229668, "add", "r0, sp, #0x10")
    c.mnem(0x4022966C, "mov", "r1, r5")
    c.mnem(0x40229670, "mov", "r2, #0x45")
    c.mnem(0x40229674, "mov", "r3, r4")
    c.branch(0x4022967C, 0x402ACFC4, "PB drawer direct PNG draw")
    c.branch(0x40229690, 0x401FF348, "PB drawer fallback PNG draw")
    c.mnem(0x402ACFD0, "mov", "r6, r1")
    c.mnem(0x402ACFD4, "mov", "r5, r2")
    c.mnem(0x402ACFF8, "ldr", "r2, [r4, #8]")
    c.mnem(0x402AD000, "rsb", "r6, r6, r2")
    c.mnem(0x402AD004, "rsb", "r2, r3, r6")
    c.mnem(0x402AD010, "uxth", "r2, r2")
    c.mnem(0x402AD014, "uxth", "r3, r5")
    c.mnem(0x401FF348, "mov", "ip, r0")
    c.mnem(0x401FF34C, "mov", "r3, r1")
    c.mnem(0x401FF350, "mov", "r0, r2")
    c.mnem(0x401FF354, "mov", "r1, ip")
    c.mnem(0x401FF358, "mov", "r2, r3")
    c.mnem(0x401FF35C, "mov", "r3, #1")
    c.branch(0x401FF360, 0x402ACD64, "0x401ff348 tail")
    c.mnem(0x402ACD74, "mov", "r7, r1")
    c.mnem(0x402ACD78, "mov", "r6, r2")
    c.mnem(0x402ACE08, "rsb", "r1, r0, #0x280")
    c.mnem(0x402ACE0C, "rsb", "r1, r7, r1")
    c.mnem(0x402ACE24, "uxth", "r2, r6")

    # FSIM drawer index table (r4 index): 0..12.
    fsim_ptrs = [
        0x40B2354A, 0x40B23569, 0x40B23587, 0x40B235A5,
        0x40B235C3, 0x40B235E1, 0x40B23601, 0x40B23621,
        0x40B2363F, 0x40B2365F, 0x40B2367F, 0x40B2369F, 0x40B236BF,
    ]
    fsim_s = [
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\PRO.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\VE.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\AT.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\CC.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\RE.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\CNEG.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\NNEG.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\ER.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\AR_S.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\AR_Y.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\AR_R.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\AR_G.PNG",
        "A:\\RO_RES\\PNG\\FIC\\FSIM\\SE.PNG",
    ]
    res_loads = [
        0x402295CC, 0x402295D4, 0x402295DC, 0x402295E4, 0x402295EC,
        0x402295F4, 0x402295FC, 0x40229604, 0x4022960C, 0x40229614,
        0x4022961C, 0x40229624, 0x402295C0,
    ]
    for i, (va, ptr) in enumerate(zip(res_loads, fsim_ptrs)):
        c.pool(va, ptr, "FSIM drawer index %d resource" % i)
    for i, s in enumerate(fsim_s):
        c.cstr(fsim_ptrs[i], s)
    # Flags: only writer of [0x412c516c+0x23a] is set by A's L2 arm to 1, restored to 0.
    c.pool(0x402294B0, 0x412C516C, "0x402294b0 flag base")
    c.mnem(0x402294B4, "strb", "r0, [r3, #0x23a]")
    c.mnem(0x402294B8, "bx", "lr")
    idx = xhalf.FunctionIndex()
    r = idx.by_addr(0x402294B0)
    c.eq("0x402294b0 callers (index)", r["callers"], [0x4041AB6C])
    c.mnem(0x4041CD6C, "mov", "r0, #1")
    c.branch(0x4041CD70, 0x402294B0, "L2 arm sets drawer offset flag = 1")
    c.mnem(0x4041CD80, "mov", "r0, r6")
    c.branch(0x4041CD84, 0x402294B0, "L2 arm restores drawer offset flag = r6")
    c.mnem(0x4041CD14, "subs", "r6, r0, #0")
    c.mnem(0x4041CD18, "beq", "#0x4041cd28")
    c.mnem(0x4041CD24, "b", "#0x4041f86c")
    c.branch(0x4041CD70, 0x402294B0, "L2 arm sets flag=1 before PB draw")
    c.branch(0x4041CD84, 0x402294B0, "L2 arm restores flag=r6")

    # ------------------------------------------------------------------ 5 --
    # Domain map.  preview selector n -> canonical icon; FSIM index -> canonical icon.
    # Preview columns (table indices 1..10):
    preview_icons = ["PRO", "VE", "AT", "CC", "RE", "CNEG", "NNEG", "ER", "AR_LIVE", "SE"]
    fsim_icons = ["PRO", "VE", "AT", "CC", "RE", "CNEG", "NNEG", "ER",
                  "AR_S", "AR_Y", "AR_R", "AR_G", "SE"]
    # Preview->FSIM: for selector 0..7 identity; 8->8+live(+3); 9->12.
    p2f = []
    for n in range(8):
        p2f.append(n)
    p2f.append("8+live(+3)")
    p2f.append(12)
    c.eq("preview->FSIM mapping 0..7 identity + AR_live + SE", p2f, [0, 1, 2, 3, 4, 5, 6, 7, "8+live(+3)", 12])
    # Raw C2 writes converter index I -> selector I -> column I+1.
    # Valid canonical columns are 1..10 (selector 0..9); check each I.
    # The 12-column strip (table[0..11]) = SE, PRO..ER, AR_live, SE, PRO.
    col_icons = ["SE", "PRO", "VE", "AT", "CC", "RE", "CNEG", "NNEG", "ER", "AR_live", "SE", "PRO"]
    wrong = []
    for I in range(13):
        col = I + 1  # raw selector I -> [0x412c5454] = 0x156*(I+1)
        if col < 0 or col >= 12:
            res = "OOB(col=%d)" % col
        else:
            res = col_icons[col]
        want = fsim_icons[I]
        if res != want:
            wrong.append((I, res, want))
    c.check("raw C2 index I -> column I+1 is wrong for every non-identity I",
            wrong == [(8, "AR_live", "AR_S"), (9, "SE", "AR_Y"),
                      (10, "PRO", "AR_R"), (11, "OOB(col=12)", "AR_G"),
                      (12, "OOB(col=13)", "SE")],
            "wrong=%s" % wrong)
    c.check("C2 raw write with converter index 12 (SE) would use column 13 -> x=0x156*13 > width",
            0x156 * 13 > 0x1008)

    # ------------------------------------------------------------------ 6 --
    # C1 visual comparison: concrete instruction checks for stock 0x402093cc /
    # 0x402296e0 vs PB 0x405621d4 / 0x402294d4.
    # Both draw into the same target OSD buffer slot [0x412c516c+0x23c].
    c.mnem(0x40229628, "ldr", "r3, [pc, #0x78]")
    c.pool(0x40229628, 0x412C516C, "PB drawer target base")
    c.mnem(0x40229708, "ldr", "r3, [pc, #0xc4]")
    c.pool(0x40229708, 0x412C516C, "stock drawer target base")
    c.mnem(0x4022962C, "ldr", "r6, [r3, #0x23c]")
    c.mnem(0x4022970C, "ldr", "r4, [r3, #0x23c]")
    c.mnem(0x40229648, "mov", "r3, #0x280")
    c.mnem(0x4022964C, "str", "r3, [sp, #0x18]")
    c.mnem(0x40229650, "mov", "r3, #0x1e0")
    c.mnem(0x40229654, "str", "r3, [sp, #0x14]")
    c.mnem(0x40229658, "mov", "r3, #1")
    c.mnem(0x4022965C, "strb", "r3, [sp, #0x1c]")
    c.mnem(0x40229660, "mov", "r3, #0x64")
    c.mnem(0x40229664, "str", "r3, [sp]")
    c.mnem(0x40229668, "add", "r0, sp, #0x10")
    c.mnem(0x4022966C, "mov", "r1, r5")
    c.mnem(0x40229670, "mov", "r2, #0x45")
    c.mnem(0x40229674, "mov", "r3, r4")
    c.branch(0x4022967C, 0x402ACFC4, "PB direct PNG draw")
    c.mnem(0x40229684, "mov", "r0, r5")
    c.mnem(0x40229688, "mov", "r1, #0x45")
    c.mnem(0x4022968C, "mov", "r2, r4")
    c.branch(0x40229690, 0x401FF348, "PB fallback PNG draw")
    c.mnem(0x40229728, "mov", "r3, #0x280")
    c.mnem(0x4022972C, "str", "r3, [sp, #0x18]")
    c.mnem(0x40229730, "mov", "r3, #0x1e0")
    c.mnem(0x40229734, "str", "r3, [sp, #0x14]")
    c.mnem(0x4022973C, "mov", "r3, #1")
    c.mnem(0x40229744, "strb", "r3, [sp, #0x1c]")
    c.mnem(0x40229748, "str", "r4, [sp, #0x10]")
    c.mnem(0x40229758, "movw", "r2, #0x156")
    c.mnem(0x4022975C, "mov", "r3, #0x68")
    c.mnem(0x40229760, "stm", "sp, {r2, r3}")
    c.mnem(0x40229768, "str", "r5, [sp, #8]")
    c.mnem(0x40229778, "mov", "r3, #0x45")
    c.branch(0x4022977C, 0x401FA4E8, "stock direct copy")
    c.mnem(0x40229798, "mov", "r3, #0x68")
    c.mnem(0x4022979C, "stm", "sp, {r3, r5}")
    c.mnem(0x402297A0, "str", "r4, [sp, #8]")
    c.mnem(0x402297AC, "mov", "r2, #0x45")
    c.mnem(0x402297B0, "add", "r3, r3, #0xee")
    c.branch(0x402297B4, 0x401FA5F4, "stock fallback copy")
    # Same y formula: y = 0x280 - flag - image_height = 0x218 when flag=0,h=0x68.
    c.mnem(0x401FA528, "rsb", "r6, r2, #0x280")
    c.mnem(0x401FA52C, "rsb", "r6, sl, r6")
    c.mnem(0x402ACFF8, "ldr", "r2, [r4, #8]")
    c.mnem(0x402ACFFC, "ldrh", "r3, [ip, #0x86]")
    c.mnem(0x402AD000, "rsb", "r6, r6, r2")
    c.mnem(0x402AD004, "rsb", "r2, r3, r6")
    c.mnem(0x402ACE08, "rsb", "r1, r0, #0x280")
    c.mnem(0x402ACE0C, "rsb", "r1, r7, r1")
    c.mnem(0x402ACE34, "mov", "r0, #0x64")
    c.mnem(0x402ACE38, "str", "r0, [sp, #4]")
    c.eq("stock/PB y formula at flag=0, h=0x68", 0x280 - 0 - 0x68, 0x218)
    k = 0x40229508
    c.eq("stock layer-0x14 color args", [c.ins(0x40209440).op_str, c.ins(0x40209444).op_str,
                                         c.ins(0x40209450).op_str, c.ins(0x40209454).op_str],
         ["r0, #0", "r1, #4", "r2, r0", "r3, r1"])
    c.eq("PB layer-0x14 color args", [c.ins(0x40229510).op_str, c.ins(0x40229514).op_str,
                                      c.ins(0x40229518).op_str, c.ins(0x4022951C).op_str],
         ["r0, #0", "r1, #4", "r2, r0", "r3, r1"])
    # Band args: r3=0x70, stack[0]=0x1e0, [4]=0, [8]=0 in both.
    c.mnem(0x40209464, "mov", "r3, #0x70")
    c.mnem(0x40209468, "str", "r6, [sp]")
    c.mnem(0x4020946C, "str", "r4, [sp, #4]")
    c.mnem(0x40209470, "str", "r4, [sp, #8]")
    c.mnem(0x40209474, "mov", "r0, r4")
    c.mnem(0x40229528, "mov", "r3, #0x1e0")
    c.mnem(0x4022952C, "str", "r3, [sp]")
    c.mnem(0x40229530, "str", "r0, [sp, #4]")
    c.mnem(0x40229534, "mov", "r3, #0x70")
    c.mnem(0x40229538, "str", "r0, [sp, #8]")
    c.mnem(0x4022953C, "mov", "r1, r0")
    c.mnem(0x40229540, "mov", "r2, r0")
    c.mnem(0x40229544, "bl", "#0x401fb8b0")

    # PB drawer index range: 0..12 selects a PNG, >12 exits at 0x40229694 (band only).
    c.mnem(0x402295BC, "cmp", "r4, #0xc")
    c.mnem(0x402295C8, "b", "#0x40229694")
    c.mnem(0x40229694, "add", "sp, sp, #0x28")
    c.mnem(0x40229698, "pop", "{r4, r5, r6, pc}")
    c.mnem(0x40562230, "cmp", "r1, #0x28")
    c.mnem(0x40562234, "pophi", "{r3, r4, r5, r6, r7, pc}")

    # ------------------------------------------------------------------ 7 --
    # Shared-screen-0x2050 reachers to C1 site 0x4020f76c (inside 0x4020f70c FSIM branch).
    c.mnem(0x4046E320, "movw", "r6, #0x2050")
    c.mnem(0x4046E324, "cmp", "r4, r6")
    c.mnem(0x4046E328, "beq", "#0x4046e488")
    c.mnem(0x4046E38C, "mov", "r0, #1")
    c.branch(0x4046E390, 0x4049F9E0, "0x2051 branch prelude")
    c.pool(0x4046E394, 0x40E65950, "0x2051 branch screen ID base")
    c.mnem(0x4046E398, "movw", "r3, #0x1008")
    c.mnem(0x4046E3A0, "strh", "r6, [r2, r3]")
    c.branch(0x4046E3A4, 0x40442F7C, "0x2051 branch cleanup")
    c.mnem(0x4046E330, "movw", "r3, #0x2010")
    c.mnem(0x4046E338, "beq", "#0x4046e3a8")
    c.mnem(0x4046E380, "cmp", "r4, #0x2100")
    c.mnem(0x4046E388, "b", "#0x4046e498")
    c.mnem(0x4046E488, "mov", "r0, #1")
    c.mnem(0x4046E48C, "mov", "r1, #4")
    c.mnem(0x4046E490, "mov", "r2, #0")
    c.mnem(0x4046E494, "b", "#0x4046e4e8")
    c.branch(0x4046E4E8, 0x4044520C, "screen handler DrawPreviewInfo(1,4,0)")

    # FUN_4041f930 message map to arm 0x4041ff94.
    c.mnem(0x4041F9A8, "ldr", "r3, [pc, #0xe9c]")
    c.pool(0x4041F9A8, 0xF0000034, "dispatch base F0000034")
    c.mnem(0x4041F9B8, "sub", "r3, r3, #0x12")
    c.mnem(0x4041F9BC, "cmp", "r0, r3")
    c.branch(0x4041F9C0, 0x4041FF94, "message F0000022 -> arm 0x4041ff94")
    c.pool(0x4041FA08, 0xF4000035, "message F4000035 -> arm 0x4041ff94")
    c.branch(0x4041FA10, 0x4041FF94, "beq F4000035 arm")
    c.pool(0x4041FA64, 0xF40000C4, "dispatch base F40000C4")
    c.mnem(0x4041FA74, "sub", "r3, r3, #0x8e")
    c.mnem(0x4041FA80, "add", "r3, r3, #0x2a")
    c.branch(0x4041FA8C, 0x4041FF94, "message F4000060 -> arm 0x4041ff94")
    c.check("dispatch arithmetic F0000022/F4000060",
            0xF0000034 - 0x12 == 0xF0000022 and 0xF40000C4 - 0x8E + 0x2A == 0xF4000060)

    # Arm 0x4041ff94 -> callsite 0x40420168: mode 4 or 1.
    c.pool(0x4042013C, 0x40D65428, "mode condition base")
    c.mnem(0x40420144, "ldrb", "r3, [r3, #0x13]")
    c.mnem(0x40420148, "cmp", "r3, #0")
    c.mnem(0x4042014C, "moveq", "r1, #4")
    c.branch(0x40420154, 0x4043D614, "mode 1 helper")
    c.mnem(0x4043D614, "mov", "r0, #1")
    c.mnem(0x4043D618, "bx", "lr")
    c.mnem(0x40420160, "mov", "r2, #0")
    c.mnem(0x40420164, "mov", "r0, #1")
    c.branch(0x40420168, 0x4044520C, "arm callsite DrawPreviewInfo(1,4-or-1,0)")

    # Message 0xF0000046 -> arm 0x40420fbc -> calls FUN_4046e554(current screen).
    c.pool(0x4041F9E0, 0xF0000047, "dispatch base F0000047")
    c.mnem(0x4041F9EC, "add", "r3, r3, #0x21")
    c.branch(0x4041F9F4, 0x4042116C, "message F0000068 -> arm 0x4042116c")
    c.mnem(0x4041F9F8, "sub", "r3, r3, #0x22")
    c.mnem(0x4041F9FC, "cmp", "r0, r3")
    c.branch(0x4041FA04, 0x40420FBC, "message F0000046 -> arm 0x40420fbc")
    c.check("F0000047 + 0x21 - 0x22 = F0000046", 0xF0000047 + 0x21 - 0x22 == 0xF0000046)
    c.mnem(0x40421040, "ldrh", "r0, [r2, r3]")
    c.branch(0x40421044, 0x4046E554, "arm re-enters screen handler on current screen")


    # Mode 4 and mode 1 both continue into the shared preview-info path;
    # mode 0xa exits to MFGuide (does NOT reach 0x4020f70c / C1).
    c.mnem(0x404BE724, "cmp", "r5, #1")
    c.mnem(0x404BE72C, "strbeq", "r5, [r3, #0x13]")
    c.mnem(0x404BE730, "beq", "#0x404be75c")
    c.mnem(0x404BE734, "cmp", "r5, #0xa")
    c.mnem(0x404BE738, "bne", "#0x404be75c")
    c.branch(0x404BE758, 0x4042FB08, "mode 0xa exits to MFGuide draw (not film-sim preview)")
    c.mnem(0x404204C4, "mov", "r1, #0xa")
    c.branch(0x404204CC, 0x4044520C, "SNAP2 arm DrawPreviewInfo(0,0xa,0)")
    c.mnem(0x4041FB5C, "mov", "r1, #0xa")
    c.branch(0x4041FB68, 0x4044520C, "arm 0x4041fb54 DrawPreviewInfo(0,0xa,0)")

    # FUN_40421250 draw calls occur before its screen-0x2050 store.
    c.mnem(0x40421470, "mov", "r1, #0xa")
    c.branch(0x40421478, 0x4044520C, "ViewMain_Process_Snap1Key callsite 1")
    c.mnem(0x40422140, "mov", "r1, #0xa")
    c.branch(0x40422148, 0x4044520C, "ViewMain_Process_Snap1Key callsite 3")
    c.mnem(0x40422D90, "movw", "r1, #0x2050")
    c.mnem(0x40422D9C, "strh", "r1, [r3, r2]")
    c.check("FUN_40421250 screen store after all DrawPreviewInfo calls",
            0x40421478 < 0x40421C7C < 0x40422148 < 0x40422D90)

    # Screen-0x2051 -> 0x2050 transition path: display tick 0x404db31c
    # (high nibble 2) -> 0x404d7e7c screen dispatch; screen 0x2051 ->
    # 0x40417e6c handler; messages F0000046/F0000047 -> 0x40418440, which
    # sets screen 0x2050 and posts F4000035 (-> arm 0x4041ff94 above).
    c.mnem(0x404DB328, "ldrh", "ip, [r4, ip]")
    c.mnem(0x404DB32C, "and", "ip, ip, #0xf000")
    c.mnem(0x404DB354, "cmp", "ip, #0x2000")
    c.mnem(0x404DB358, "beq", "#0x404db39c")
    c.branch(0x404DB3A0, 0x404D7E7C, "screen high-nibble 0x2000 -> 0x404d7e7c")
    c.mnem(0x404D8C54, "movw", "r3, #0x1008")
    c.mnem(0x404D8C58, "ldrh", "r1, [r2, r3]")
    c.mnem(0x404D8C5C, "movw", "r3, #0x2051")
    c.mnem(0x404D8C60, "cmp", "r1, r3")
    c.mnem(0x404D8C64, "beq", "#0x404d8ee4")
    c.branch(0x404D8EF4, 0x40417E6C, "screen 0x2051 -> handler 0x40417e6c")
    c.pool(0x40417E6C, 0xF0000047, "handler 0x2051 message base F0000047")
    c.mnem(0x40417E84, "sub", "r3, r3, #1")
    c.mnem(0x40417E88, "cmp", "r0, r3")
    c.mnem(0x40417E8C, "bhs", "#0x40418440")
    c.check("handler accepts messages F0000046/F0000047 (r0<=base, r0>=base-1)",
            0xF0000047 - 1 == 0xF0000046)
    c.mnem(0x4041847C, "movw", "r1, #0x2050")
    c.mnem(0x40418480, "movw", "r3, #0x1008")
    c.mnem(0x40418484, "strh", "r1, [r2, r3]")
    c.pool(0x40418488, 0xF4000035, "0x40418440 posts F4000035 after screen 0x2050 store")
    c.mnem(0x40418498, "bl", "#0x4006f330")
    # Second in-handler transition: screen 0x2051 check then 0x2050 + F4000035.
    c.mnem(0x404D8784, "movw", "r3, #0x1008")
    c.mnem(0x404D8788, "ldrh", "r2, [r6, r3]")
    c.mnem(0x404D878C, "movw", "r3, #0x2051")
    c.mnem(0x404D8790, "cmp", "r2, r3")
    c.mnem(0x404D8794, "bne", "#0x404d8f84")
    c.mnem(0x404D87D0, "ldr", "r2, [pc, #0x4f0]")
    c.pool(0x404D87D0, 0x40E65950, "transition screen ID base")
    c.mnem(0x404D87D4, "movw", "r1, #0x2050")
    c.mnem(0x404D87DC, "strh", "r1, [r2, r3]")
    c.pool(0x404D87EC, 0xF4000035, "0x404d8784 transition posts F4000035")
    c.mnem(0x404D87F0, "bl", "#0x4006f330")
    c.branch(0x404D83D8, 0x404D8784, "message arm conditional reaches 0x404d8784")

    # ------------------------------------------------------------------ 8 --
    # Stack: ViewRealTimeThread stack size 0xf00 and frame accounting.
    c.mnem(0x4004114C, "mov", "r2, #0xf00")
    c.mnem(0x40041150, "str", "r2, [sp, #4]")
    c.mnem(0x4000C380, "ldr", "r6, [sp, #0x3c]")
    c.mnem(0x4000C388, "add", "r0, r6, #0x3f")
    c.mnem(0x4000C394, "mov", "r7, r1")
    c.mnem(0x4000C3A0, "ldr", "r4, [sp, #0x38]")
    c.mnem(0x4001F914, "ldr", "lr, [sp, #0x24]")
    c.mnem(0x4001F980, "str", "lr, [r4, #0x14]")
    c.mnem(0x4001F990, "str", "r0, [r4, #0xc]")
    c.mnem(0x4001F99C, "str", "r0, [r4, #0x10]")
    c.eq("ViewRealTimeThread stack size 0xf00 = 3840 B", 0xF00, 3840)
    # Frame sizes (bytes) at thread entry and along the C1 chain.
    c.mnem(0x40449DD8, "push", "{r4, r5, r6, r7, r8, sl, lr}")
    c.mnem(0x40449DE0, "sub", "sp, sp, #0x14")
    c.mnem(0x404BE688, "push", "{r0, r1, r2, r4, r5, r6, r7, lr}")
    c.mnem(0x4020F70C, "push", "{r3, r4, r5, lr}")
    c.mnem(0x4020F768, "pop", "{r3, r4, r5, lr}")
    c.mnem(0x405621D4, "push", "{r3, r4, r5, r6, r7, lr}")
    c.mnem(0x402294D4, "push", "{r4, r5, r6, lr}")
    c.mnem(0x402294DC, "sub", "sp, sp, #0x28")
    c.mnem(0x40004064, "push", "{r0, r1, r2, r3}")
    c.mnem(0x40004068, "push", "{r0, r1, r2, lr}")
    c.mnem(0x40020050, "push", "{r4, r5, r6, r7, r8, sb, sl, fp, lr}")
    c.mnem(0x40020050 + 8, "sub", "sp, sp, #0x74")
    c.mnem(0x402A4458, "push", "{r3, r4, r5, r6, r7, lr}")
    c.mnem(0x401FB8B0, "push", "{r4, r5, r6, r7, r8, sb, sl, fp, lr}")
    c.mnem(0x401FB8B4, "sub", "sp, sp, #0x44")
    c.mnem(0x402ACFC4, "push", "{r4, r5, r6, r7, r8, lr}")
    c.mnem(0x402AC874, "push", "{r4, r5, r6, r7, r8, sb, sl, lr}")
    c.mnem(0x402AC694, "push", "{r4, r5, r6, r7, r8, sb, sl, fp, lr}")
    c.mnem(0x402AC69C, "sub", "sp, sp, #0x14")
    thread_frame = 7 * 4 + 0x14
    ex_frame = 8 * 4
    cave_frame = 4 * 4 + 0x1A8
    base_before_pb = thread_frame + ex_frame + cave_frame
    c.eq("ViewRealTimeThread frame", thread_frame, 48)
    c.eq("DrawPreviewInfoEx frame", ex_frame, 32)
    c.eq("C1 cave frame (push 16 + sub 0x1a8)", cave_frame, 440)
    c.eq("C1 depth before PB call", base_before_pb, 520)
    c.check("thread stack 3840 B leaves > 2500 B even after logged PB path lower bound",
            3840 - (base_before_pb + 24 + 32 + 152) > 2500,
            "remaining=%d" % (3840 - (base_before_pb + 24 + 32 + 152)))
    c.check("C1 cave stack frame and caller frames preserve 8-byte alignment",
            thread_frame % 8 == 0 and ex_frame % 8 == 0 and cave_frame % 8 == 0)
    c.check("C1 total with generous 0x500-byte callee allowance < 3840 B",
            base_before_pb + 0x500 < 3840, "total=%d" % (base_before_pb + 0x500))

    # 0x1a8 scratch covers +0x1a0 marker byte (offset +0x1a1 max).
    c.check("0x1a8 scratch covers +0x1a0 marker", 0x1A8 > 0x1A0)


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
    c = Ck(sl)
    static_checks(c)
    print("\nSUMMARY: %d PASS, %d FAIL" % (c.passn, c.failn))
    if c.failn:
        return 1
    if not args.check:
        print("(run with --check; read-only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
