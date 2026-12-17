#!/usr/bin/env python3
"""T-459 (XHF-706) — update-menu exclusivity closure for the C1 site/cave.

Offline, read-only, deterministic, hash-gated on the 2.00 APP slice
`firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin`
(SHA-256 80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923).

Question: does any path in the firmware-update flow (menu entry, staging,
verify, version compare, confirm/cancel screens, flash engine, post-update
termination) enter the C1 site 0x4020F76C or the cave 0x40E38274, or satisfy
the C1 gate (screen 0x2050 + PB section/family + mode byte == 5)? And can
the patched code's own calls reach/interfere with the update flow?

The update-flow action segments' direct-call closures (all conditional
branches, switch tables resolved, known indirect callback edges added) are
checked against the preview chain, the screen-0x2050 writer class and the
update state. The handler's menu-close/reset arm is checked separately as
the exit-to-normal-UI boundary.

Usage:
    .venv/bin/python3 -u scripts/disassembly/t459_update_exclusivity.py --check
(exit 0 = all checks pass; exit 1 = a check failed; exit 2 = BLOCKED slice hash/size mismatch)
"""

from __future__ import annotations

import argparse
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))

import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

A = 0x40000000
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400

SITE_VA = 0x4020F76C
CAVE_VA = 0x40E38274
STOCK_TGT = 0x402093CC
STOCK_SITE_WORD = 0xEAFFE716
SCREEN_BASE = 0x40E65950
SCREEN_OFF = 0x1008
SCREEN_VA = SCREEN_BASE + SCREEN_OFF
PB_BASE = 0x40E0F514
PB_SLOT = 0x40E0F51C
PB_OBJ = 0x413DA2D4
PB_MODE_VA = 0x40E667A2  # *(0x40E0F514)=0x40E65F1C; +0x886
STOCK_SCREEN_2050 = 0x2050

PREVIEW_CHAIN = {
    0x4020F70C,   # FSIM dispatcher (site is its fallthrough tail)
    0x402093CC,   # stock FSIM tail drawer
    0x402296E0,   # ViewMenuOsdSubFilmMenuDraw
    0x402294D4,   # FSIM leaf drawer
    0x405621D4,   # PB_DrawFilmSimuFilter
    0x40561F64,   # PB converter
    0x4020A164,   # selector normalizer
    0x4020A37C,   # layout offset
    0x402D75B0,   # AR slot refresh
    0x404BE688,   # DrawPreviewInfoEx (mode 4/1)
    0x4044520C,   # DrawPreviewInfo entry
}

UPDATE_ENTRIES = {
    0x404928F0, 0x4049A8B0, 0x4048A88C, 0x4048680C, 0x40486608,
    0x4047B580, 0x4058E380, 0x4058E69C, 0x4058E990, 0x4058EBD0,
    0x4058EFCC, 0x4058F254, 0x4058F9FC, 0x405ACB88,
    0x40498A3C, 0x40498E48, 0x40499024, 0x404990A8, 0x40498CD8,
    0x404799E0, 0x40479A34, 0x4047CDEC, 0x4048A278, 0x4048A2F0,
    0x405AE02C, 0x40583FC0, 0x404CA1DC, 0x40485F08, 0x40485D00,
    0x405AEDAC, 0x405ADE18, 0x405F9B04, 0x405F9794, 0x405F8FDC,
    0x405EFDDC, 0x405EF114, 0x405F94B4, 0x405F94C0, 0x405F99F4,
    0x40125138, 0x401251B4, 0x4004186C, 0x404869CC, 0x40486BE0,
}

SWITCH_MAP = {
    0x40498E2C: [0x40498E48, 0x40499024, 0x404990A8, 0x404992E0, 0x404991C4],
    0x4047B5FC: [0x4047B628, 0x4047B630, 0x4047B638, 0x4047B640,
                 0x4047B650, 0x4047B620, 0x4047B648],
}
EXTRA_EDGES = {
    0x40498CD8: [0x4047B580],
    0x404C06B8: [0x404C04D4],
    0x404C04D4: [0x4058E314],
    0x400BBF50: [0x400BC404],  # sel=0x16 (T-431)
}

# Update-flow action segments (excludes the menu-close/reset arm, checked separately)
SEGMENTS = {
    "menu_entry": [0x404928F0, 0x4049A8B0, 0x4048A88C],
    "item_creator_dialog": [0x4048680C, 0x40486608],
    "drawer_dispatch_stages": [0x4047B580],
    "handler_state1_verify_compare": [0x40498E48],
    "handler_state2_confirm": [0x40499024],
    "handler_state3_install_post": [0x404990A8],
    "cancel_path": [0x40498CD8, 0x40479A34, 0x4047CDEC, 0x4058F9FC],
    "boot_offer_handler": [0x4048A278, 0x4048A2F0, 0x405AE02C],
    "verify_version_chain": [0x40583FC0, 0x404CA1DC, 0x40485F08],
    "install_wrapper": [0x40485D00, 0x405AEDAC, 0x405ADE18, 0x405F94B4, 0x405F94C0],
    "flash_engine": [0x405F9B04, 0x405F9794, 0x405F8FDC, 0x405EFDDC, 0x405EF114, 0x405F99F4],
    "post_update_termination": [0x40125138, 0x401251B4, 0x4004186C],
    "wifi_ota_variant": [0x404869CC, 0x40486BE0],
}
EXIT_RESET_ROOTS = [0x404991E0, 0x40492EA4, 0x40492CF0, 0x40218224, 0x404250A4]
PATCH_ROOTS = [0x405621D4, 0x402093CC, 0x40561F64, 0x402294D4,
               0x402296E0, 0x402D75B0, 0x401FA4E8, 0x401FA5F4]

UPDATE_SCREEN_VALUES = {0x3000, 0x3140, 0x3002, 0x8000, 0x2000, 0x1006}


class Ck:
    def __init__(self, sl):
        self.sl = sl
        self.buf = sl.read(0, sl.size)
        self.md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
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
        return struct.unpack_from("<I", self.buf, va - A)[0]

    def ins(self, va):
        x = list(self.md.disasm(self.buf[va - A:va - A + 4], va))
        return x[0] if x else None

    def mnem(self, va, m, op=None):
        i = self.ins(va)
        ok = i is not None and i.mnemonic == m and (op is None or i.op_str == op)
        return self.check("insn 0x%08X" % va, ok,
                          "got=%s" % (("%s %s" % (i.mnemonic, i.op_str)) if i else None))

    def pool(self, va, want, name):
        dec = self.sl.decode_word(va)
        return self.check(name, dec.pool_value == want,
                          "va=0x%08X got=%s want=0x%08X" %
                          (va, hex(dec.pool_value) if dec.pool_value is not None else None, want))

    def branch(self, va, target, name=None):
        w = self.u32(va)
        try:
            t = xhalf.branch_target(w, va)
        except Exception:
            t = None
        return self.check(name or "branch 0x%08X -> 0x%08X" % (va, target), t == target,
                          "got=%s word=0x%08X" % (hex(t) if t is not None else None, w))


def sign_ext(x, n):
    return x - (1 << n) if (x & (1 << (n - 1))) else x


def is_blx_imm(w):
    return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 7) == 5


def is_branch_any(w):
    return ((w >> 25) & 7) == 5 and (((w >> 28) & 0xF) != 0xF or is_blx_imm(w))


def bt(va, w):
    if is_blx_imm(w):
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return (va + 8 + sign_ext(imm, 26)) & 0xFFFFFFFF
    return (va + 8 + sign_ext((w & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def thumb_bl_target(pc, h1, h2):
    s = (h1 >> 10) & 1
    imm10 = h1 & 0x3FF
    j1 = (h2 >> 13) & 1
    j2 = (h2 >> 11) & 1
    imm11 = h2 & 0x7FF
    i1 = (~(j1 ^ s)) & 1
    i2 = (~(j2 ^ s)) & 1
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    return (pc + 4 + sign_ext(imm, 25)) & 0xFFFFFFFF


def direct_branch_sites(buf, target):
    """All A32 any-cond B/BL/BLX-imm (4-aligned) + Thumb-2 BL/BLX (2-aligned) sites."""
    hits = []
    for off in range(0, len(buf) - 3, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if is_branch_any(w) and bt(A + off, w) == target:
            hits.append(A + off)
    for off in range(0, len(buf) - 3, 2):
        h1, h2 = struct.unpack_from("<HH", buf, off)
        if (h1 & 0xF800) == 0xF000 and (h2 & 0xD000) == 0xD000 and thumb_bl_target(A + off, h1, h2) == target:
            hits.append(A + off)
    return hits


def literal_word_sites(buf, value):
    return [A + off for off in range(0, len(buf) - 3, 4)
            if struct.unpack_from("<I", buf, off)[0] == value]


def ldr_literal_addr(va, w):
    """Decode A32 LDR (immediate) literal; return pool VA or None."""
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) or not ((w >> 24) & 1):
        return None
    if ((w >> 22) & 1) or ((w >> 21) & 1) or not ((w >> 20) & 1):
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    off = imm if (w >> 23) & 1 else -imm
    return (va + 8 + off) & 0xFFFFFFFF


class Graph:
    def __init__(self, buf, md):
        self.buf = buf
        self.md = md
        self.walk_cache = {}

    def walk(self, entry, max_ins=25000):
        if entry in self.walk_cache:
            return self.walk_cache[entry]
        buf, md, n = self.buf, self.md, len(self.buf)
        seen = set()
        calls = []
        indirect = []
        work = [entry]
        while work:
            va = work.pop()
            if va in seen or va < A or va >= A + n or len(seen) > max_ins:
                continue
            off = va - A
            if off + 4 > n:
                continue
            w = struct.unpack_from("<I", buf, off)[0]
            ins = next(md.disasm(buf[off:off + 4], va), None)
            if ins is None:
                continue
            seen.add(va)
            cond = (w >> 28) & 0xF
            if va == 0x400BBF50:
                continue
            if va in SWITCH_MAP:
                work.extend(SWITCH_MAP[va])
                continue
            if is_blx_imm(w):
                calls.append((va, "blx", bt(va, w)))
                work.append(va + 4)
                continue
            if is_branch_any(w):
                tgt = bt(va, w)
                link = bool((w >> 24) & 1)
                if link:
                    calls.append((va, "bl", tgt))
                    work.append(va + 4)
                    if cond != 0xE:
                        work.append(tgt)
                else:
                    if cond == 0xE:
                        work.append(tgt)
                    else:
                        work.extend((tgt, va + 4))
                continue
            m = ins.mnemonic
            if m.startswith("bx"):
                if cond != 0xE:
                    work.append(va + 4)
                continue
            if m.startswith("blx"):
                indirect.append((va, ins.op_str))
                work.append(va + 4)
                continue
            if (m.startswith("pop") or m.startswith("ldm")) and "pc" in ins.op_str:
                if cond != 0xE:
                    work.append(va + 4)
                continue
            if m.startswith("ldr") and ins.op_str.replace(" ", "").startswith("pc,"):
                indirect.append((va, ins.op_str))
                if cond != 0xE:
                    work.append(va + 4)
                continue
            work.append(va + 4)
        res = {"ins": seen, "calls": calls, "indirect": indirect}
        self.walk_cache[entry] = res
        return res

    def closure(self, roots):
        buf, n = self.buf, len(self.buf)
        fset = set(roots)
        allins = set()
        indirect = []
        callsites = []
        q = list(roots)
        info = {}
        while q:
            e = q.pop()
            w = self.walk(e)
            info[e] = w
            allins |= w["ins"]
            indirect.extend((e, va, txt) for va, txt in w["indirect"])
            for va, kind, tgt in w["calls"]:
                callsites.append((e, va, kind, tgt))
                if A <= tgt < A + n and tgt not in fset:
                    fset.add(tgt)
                    q.append(tgt)
            for tgt in EXTRA_EDGES.get(e, ()):
                if tgt not in fset:
                    fset.add(tgt)
                    q.append(tgt)
        return {"fset": fset, "ins": allins, "indirect": indirect,
                "calls": callsites, "info": info}


def loaded_literals(graph, ins_set):
    """Return [(site, pool_value)] for LDR-literal instructions in ins_set."""
    out = []
    buf = graph.buf
    for va in sorted(ins_set):
        off = va - A
        if off + 4 > len(buf):
            continue
        w = struct.unpack_from("<I", buf, off)[0]
        pa = ldr_literal_addr(va, w)
        if pa is None:
            continue
        if A <= pa <= A + len(buf) - 4:
            out.append((va, struct.unpack_from("<I", buf, pa - A)[0]))
    return out


def movw_const_sites(graph, ins_set, value):
    out = []
    buf = graph.buf
    for va in sorted(ins_set):
        off = va - A
        if off + 4 > len(buf):
            continue
        w = struct.unpack_from("<I", buf, off)[0]
        if (w & 0x0FF00000) != 0x03000000:
            continue
        ins = next(graph.md.disasm(buf[off:off + 4], va), None)
        if ins and ins.mnemonic == "movw" and ins.op_str.endswith("#%s" % hex(value)):
            out.append(va)
    return out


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
    buf = c.buf
    md = c.md
    graph = Graph(buf, md)

    # ------------------------------------------------------------------ A
    # Site / cave stock facts and the only entry edges.
    c.eq("site stock word == b 0x402093CC", c.u32(SITE_VA), STOCK_SITE_WORD)
    c.eq("site branch target", xhalf.branch_target(STOCK_SITE_WORD, SITE_VA), STOCK_TGT)
    c.eq("pop {r3,r4,r5,lr} immediately before site", c.u32(0x4020F768), 0xE8BD4038)
    c.eq("dispatcher prologue push {r3,r4,r5,lr}", c.u32(0x4020F70C), 0xE92D4038)
    c.check("cave stock bytes [0x40E38274,0x40E38400) are all zero",
            all(b == 0 for b in buf[CAVE_VA - A:0x40E38400 - A]) and
            len(buf[CAVE_VA - A:0x40E38400 - A]) == 396)
    idx = xhalf.FunctionIndex()
    c.check("cave outside indexed function ranges", idx.by_addr(CAVE_VA) is None)
    last = idx.by_addr(0x40E38270)
    c.check("last indexed function ends at cave start",
            last is not None and last.get("end_va") == CAVE_VA)
    c.eq("no direct branch into site", direct_branch_sites(buf, SITE_VA), [])
    c.eq("no direct branch into cave", direct_branch_sites(buf, CAVE_VA), [])
    c.eq("no literal word == site VA", literal_word_sites(buf, SITE_VA), [])
    c.eq("no literal word == cave VA", literal_word_sites(buf, CAVE_VA), [])
    c.eq("direct BL/BL/BLX-imm callers of FSIM dispatcher 0x4020F70C",
         sorted(direct_branch_sites(buf, 0x4020F70C)),
         [0x4041CDCC, 0x404BE70C, 0x404BE85C, 0x404BE9E0])
    c.eq("direct BL/BL/BLX-imm callers of DrawPreviewInfoEx 0x404BE688",
         sorted(direct_branch_sites(buf, 0x404BE688)), [0x4044A1B0])
    c.eq("screen-ID slot VA", SCREEN_VA, 0x40E66958)
    c.mnem(0x404DB320, "ldr", "r4, [pc, #0xb4]")
    c.pool(0x404DB320, SCREEN_BASE, "screen base literal used by router")
    c.mnem(0x404DB324, "movw", "ip, #0x1008")
    c.mnem(0x404DB328, "ldrh", "ip, [r4, ip]")
    c.mnem(0x4046E320, "movw", "r6, #0x2050")
    c.mnem(0x4046E324, "cmp", "r4, r6")
    c.mnem(0x405621D8, "ldr", "r7, [pc, #0xc8]")
    c.pool(0x405621D8, PB_BASE, "PB_Draw PB base literal")
    c.eq("PB slot initialisers", [c.u32(PB_BASE), c.u32(PB_BASE + 4), c.u32(PB_BASE + 8)],
         [0x40E65F1C, 1, PB_OBJ])
    c.mnem(0x40562218, "ldr", "r3, [r7]")
    c.mnem(0x40562220, "ldrb", "r3, [r3, #0x886]")
    c.mnem(0x40562224, "cmp", "r3, #5")
    c.mnem(0x40562228, "movne", "r0, #1")
    c.eq("PB mode byte VA", 0x40E65F1C + 0x886, PB_MODE_VA)
    c.branch(0x40562214, 0x40561F64, "PB_Draw calls converter 0x40561F64")
    c.branch(0x4056226C, 0x402294D4, "PB_Draw tail to FSIM leaf 0x402294D4")

    # ------------------------------------------------------------------ B
    # Update-flow action segments: closures, preview exclusion, screen/PB state.
    seg_closures = {}
    for name, roots in SEGMENTS.items():
        seg_closures[name] = graph.closure(roots)
        res = seg_closures[name]
        hits = sorted((res["fset"] | res["ins"]) & PREVIEW_CHAIN)
        c.eq("segment %s: no preview-chain entry/instruction" % name, [hex(x) for x in hits], [])
        c.check("segment %s: closure non-trivial" % name,
                bool(res["fset"]) and bool(res["ins"]),
                "funcs=%d ins=%d indirect=%d" %
                (len(res["fset"]), len(res["ins"]), len(res["indirect"])))

    # verify the switch tables used by the walker against the bytes
    c.eq("state-body switch table 0x40498E34",
         [c.u32(0x40498E34 + 4 * i) for i in range(5)],
         [0x40498E48, 0x40499024, 0x404990A8, 0x404992E0, 0x404991C4])
    c.eq("drawer switch table 0x4047B604",
         [c.u32(0x4047B604 + 4 * i) for i in range(7)],
         [0x4047B628, 0x4047B630, 0x4047B638, 0x4047B640,
          0x4047B650, 0x4047B620, 0x4047B648])
    c.branch(0x4049A8B0, 0x404928F0, "SetupMenu enter wrapper -> SetupMainMenu_Enter")
    c.mnem(0x4048A274, "bx", "lr")
    c.branch(0x404991B8, 0x40125138, "state3 success calls 0x40125138")
    c.branch(0x404991BC, 0x401251B4, "state3 success calls 0x401251B4")

    # sanity: expected update functions are present in their segments
    c.check("state1 closure contains verify 0x40583FC0 and version gate 0x40485F08",
            0x40583FC0 in seg_closures["handler_state1_verify_compare"]["fset"] and
            0x40485F08 in seg_closures["handler_state1_verify_compare"]["fset"])
    c.check("state3 closure contains install wrapper 0x40485D00",
            0x40485D00 in seg_closures["handler_state3_install_post"]["fset"])
    c.check("install wrapper closure contains request builder 0x405ADE18",
            0x405ADE18 in seg_closures["install_wrapper"]["fset"])
    c.check("boot_offer closure contains staging 0x405AE02C",
            0x405AE02C in seg_closures["boot_offer_handler"]["fset"])
    c.check("drawer closure contains all seven stage drawers",
            {0x4058E380, 0x4058E69C, 0x4058E990, 0x4058EBD0,
             0x4058EFCC, 0x4058F254, 0x4058F9FC}.issubset(
                seg_closures["drawer_dispatch_stages"]["fset"]))

    core_fset = set()
    core_ins = set()
    core_indirect = []
    for res in seg_closures.values():
        core_fset |= res["fset"]
        core_ins |= res["ins"]
        core_indirect.extend(res["indirect"])

    # No update-action closure contains the known screen-0x2050 writer class
    c.eq("no screen-0x2050 store instruction in update-action closures",
         sorted(core_ins & {0x404183F8, 0x40418484, 0x40422D9C}), [])
    c.eq("no screen-0x2050 writer function in update-action closures",
         sorted(core_fset & {0x40417E6C, 0x40421250}), [])
    m2050 = movw_const_sites(graph, core_ins, STOCK_SCREEN_2050)
    c.eq("no movw #0x2050 instruction in update-action closures", [hex(x) for x in m2050], [])
    lits = loaded_literals(graph, core_ins)
    lit_2050 = [(hex(v), hex(val)) for v, val in lits if val == STOCK_SCREEN_2050]
    c.eq("no literal pool word 0x2050 loaded in update-action closures", lit_2050, [])

    # Update screen-entry values / transitions != 0x2050
    c.mnem(0x40492920, "ldr", "r3, [pc, #0x5c]")
    c.pool(0x40492920, SCREEN_BASE, "SetupMainMenu_Enter screen base")
    c.mnem(0x4049292C, "mov", "r1, #0x3000")
    c.mnem(0x40492930, "movw", "r2, #0x1008")
    c.mnem(0x40492934, "strh", "r1, [r3, r2]")
    c.mnem(0x4048A2B0, "ldr", "r2, [pc, #0x30]")
    c.pool(0x4048A2B0, SCREEN_BASE, "BootFwUpdate screen base")
    c.mnem(0x4048A2B4, "mov", "r1, #0x3140")
    c.mnem(0x4048A2B8, "movw", "r3, #0x1008")
    c.mnem(0x4048A2BC, "strh", "r1, [r2, r3]")
    c.mnem(0x404D7D08, "ldr", "r2, [pc, #0x94]")
    c.pool(0x404D7D08, SCREEN_BASE, "update router screen base")
    c.mnem(0x404D7D0C, "movw", "r3, #0x1008")
    c.mnem(0x404D7D10, "ldrh", "r3, [r2, r3]")
    c.mnem(0x404D7D14, "movw", "r2, #0x3002")
    c.mnem(0x404D7D18, "cmp", "r3, r2")
    c.mnem(0x404D7D1C, "beq", "#0x404d7d3c")
    c.mnem(0x404D7D20, "cmp", "r3, #0x3140")
    c.mnem(0x404D7D24, "beq", "#0x404d7d48")
    c.mnem(0x404D7D28, "cmp", "r3, #0x3000")
    c.mnem(0x404D7D2C, "bne", "#0x404d7d7c")
    c.branch(0x404D7D38, 0x4049A2C8, "0x3000 -> SetupMenu handler")
    c.branch(0x404D7D44, 0x4048A274, "0x3002 handler")
    c.branch(0x404D7D50, 0x4048A2F0, "0x3140 -> BootFwUpdate handler")
    c.mnem(0x405C9C2C, "mov", "r1, #0x8000")
    c.mnem(0x405C9C38, "strh", "r1, [r2, r3]")
    c.mnem(0x40425620, "mov", "r1, #0x2000")
    c.mnem(0x40425628, "strh", "r1, [r2, r3]")
    c.mnem(0x40576930, "movw", "r1, #0x1006")
    c.mnem(0x40576938, "strh", "r1, [r2, r3]")
    c.check("all update-flow screen values != 0x2050",
            all(v != STOCK_SCREEN_2050 for v in UPDATE_SCREEN_VALUES),
            str(sorted(hex(v) for v in UPDATE_SCREEN_VALUES)))

    # PB state: update closure does not touch the PB block slot/mode byte.
    pb_watch = {PB_SLOT, PB_OBJ, PB_MODE_VA}
    lits_core = loaded_literals(graph, core_ins)
    pb_hits = [(hex(v), hex(val)) for v, val in lits_core if val in pb_watch]
    c.eq("update-action closures reference no PB block slot / PB object / mode byte literal",
         pb_hits, [])
    base_reads = sorted(v for v, val in lits_core if val == PB_BASE)
    c.eq("only PB base read in update-action closures is UI-para dispatch 0x404510B8",
         base_reads, [0x404510B8])
    c.mnem(0x404510B8, "ldr", "r3, [pc, #0x5c]")
    c.pool(0x404510B8, PB_BASE, "UI-para dispatch PB base pool")

    # ------------------------------------------------------------------ C
    # Menu-close/reset arm = exit-to-normal-UI boundary, not an update action.
    c.branch(0x404992B8, 0x40492EA4, "handler reset arm calls 0x40492EA4")
    c.branch(0x40492EC4, 0x40218224, "0x40492EA4 tails ViewMenuReturnToMain")
    c.branch(0x402188E0, 0x404250A4, "ViewMenuReturnToMain calls EnterUIViewGroup")
    c.check("EnterUIViewGroup stores 0x2000 before ViewCreate call",
            0x40425628 < 0x404256A4)
    c.branch(0x404256A4, 0x40422F28, "EnterUIViewGroup calls ViewCreate at 0x404256A4")
    exit_res = graph.closure(EXIT_RESET_ROOTS)
    exit_hits = sorted((exit_res["fset"] | exit_res["ins"]) & PREVIEW_CHAIN)
    c.check("exit/reset boundary closure reaches normal-UI preview chain (documented boundary)",
            bool(exit_hits), "hits=%s" % [hex(x) for x in exit_hits])
    c.check("exit/reset closure contains EnterUIViewGroup 0x404250A4",
            0x404250A4 in exit_res["fset"])

    # ------------------------------------------------------------------ D
    # Reverse check: patched code's own calls cannot reach update-flow entries/state.
    patch_res = graph.closure(PATCH_ROOTS)
    c.check("patched closure non-trivial",
            bool(patch_res["fset"]) and bool(patch_res["ins"]),
            "funcs=%d ins=%d indirect=%d" %
            (len(patch_res["fset"]), len(patch_res["ins"]), len(patch_res["indirect"])))
    p_hits = sorted((patch_res["fset"] | patch_res["ins"]) & UPDATE_ENTRIES)
    c.eq("patched closure contains no update-flow entry/instruction",
         [hex(x) for x in p_hits], [])
    p_lits = loaded_literals(graph, patch_res["ins"])
    p_watch = {SCREEN_BASE, SCREEN_VA, 0x40E6696F, 0x413B7828, 0x413B874C,
               0x413E1440, 0x413E4AC0, PB_SLOT, PB_OBJ, PB_MODE_VA}
    p_watch_hits = [(hex(v), hex(val)) for v, val in p_lits if val in p_watch]
    c.eq("patched closure loads no update-state / screen-slot / PB-gate state literal",
         p_watch_hits, [])
    c.eq("no screen-0x2050 store instruction in patched closure",
         sorted(patch_res["ins"] & {0x404183F8, 0x40418484, 0x40422D9C}), [])
    c.eq("no movw #0x2050 in patched closure",
         [hex(x) for x in movw_const_sites(graph, patch_res["ins"], STOCK_SCREEN_2050)], [])
    # gate logic: screen 0x2050 is the first condition; update values cannot pass it
    c.check("update screen values fail the cave's screen==0x2050 gate even if PB family/mode match",
            all(s != STOCK_SCREEN_2050 for s in UPDATE_SCREEN_VALUES))

    print("\nSCOPED NOTE: unresolved indirect-call sites in update-action closures = %d (scoped blind spot)" % len(core_indirect))
    print("\nSUMMARY: %d PASS, %d FAIL" % (c.passn, c.failn))
    if c.failn:
        return 1
    if not args.check:
        print("(run with --check; read-only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
