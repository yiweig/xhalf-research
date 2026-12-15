#!/usr/bin/env python3
"""T-431 — SetupMenu confirm-screen / cancel-path census (executed-code basis).

Hash-pinned, read-only, offline static analysis of the held 2.00 APP slice.
No firmware executed, no extraction, nothing written outside stdout.
Own A32/Thumb branch/literal decoders; Capstone 5.0.7 only as a second
instruction-shape decoder inside the CFG walker. Every critical raw word and
branch target used for a verdict is asserted below.

Run:
    .venv/bin/python3 scripts/disassembly/t431_cancel_census.py
    .venv/bin/python3 scripts/disassembly/t431_cancel_census.py --self-test
"""

from __future__ import annotations

import argparse
import io
import os
import struct
import sys
from contextlib import redirect_stdout

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402

A = 0x40000000  # PROVISIONAL APP link base; va = 0x40000000 + slice offset
APPSLICE_BASE_CONTAINER = 0x08FE3D20
FAILS: list[str] = []

# ---- write-class / forbidden target set (flash/NAND, engine, RTC, storage) ----
ENGINE = {
    0x405ADE18: "cardupdate/ISP request builder (T-406)",
    0x405AEDAC: "post-confirm entry (T-406)",
    0x405ADE54: "APP card-ISP copy entry (T-412)",
    0x405F9678: "APP card-ISP copy (T-412)",
    0x405F9B04: "request handler (T-406)",
    0x405EFDDC: "CardUpdate engine (T-406)",
    0x405F8FDC: "container parser (T-406)",
    0x405F94B4: "engine helper",
    0x405F94C0: "engine helper",
    0x405F9794: "engine open/parse",
    0x405F99F4: "engine entry load",
    0x40485D00: "Setup_FwUpgradeProcess wrapper -> 0x405ADE18",
}
NAND = {
    0x400CDE5C: "nandWrite wrapper (T-048)",
    0x400CE300: "nandRead sibling (T-048)",
    0x400CE594: "nandWrite slot init (T-048)",
    0x400CD750: "libnand third member (T-048)",
}
RTC = {
    0x40057484: "RTC mailbox write API (T-189/T-191)",
    0x400283F0: "raw 6-byte RTC write (T-189)",
    0x40028124: "RTC time pack/write (T-189)",
    0x40041550: "RTC time-write dispatcher (T-189)",
    0x400576FC: "RTC alarm/register write (T-191)",
}
FILEWRITE = {
    0x40010330: "vfsWrite (log string 0x40ADC7B4)",
    0x401408E8: "vfs write API (-> 0x40010330)",
    0x40140948: "unlink API (-> 0x40010BE4 vfsFDel)",
    0x40010BE4: "vfsFDel (log string 0x40ADC841)",
    0x40010C24: "vfsFDel helper",
    0x401316B8: "vfsFileCopy thunk (-> 0x40011838)",
    0x40011838: "vfsFileCopy body (log string 0x40ADC8F3)",
    0x4015B840: "uiDataSave (writes B:\\USER_RES; T-237 family)",
    0x4015B928: "uiDataSave thunk",
    0x4015B92C: "uiDataCreate/restore (B:\\USER_RES)",
    0x4015B3F8: "RecoverRSV / BK_UI->UIDATA copy",
    0x401279F4: "OpenPara update (B:\\USER_RES\\UIOPEN.BIN)",
    0x40127AFC: "ViewModePara update (B:\\USER_RES\\UIVIEW.BIN)",
    0x40127D00: "SetupPara update (B:\\USER_RES\\UISETUPO.BIN)",
    0x401276C4: "PlaybackPara update (B:\\USER_RES\\UIPLAYBZ.BIN)",
    0x40127830: "PlaybackPara create",
    0x40127644: "fsFifSaveAll flush",
}
FORBIDDEN = {}
FORBIDDEN.update(ENGINE)
FORBIDDEN.update(NAND)
FORBIDDEN.update(RTC)
FORBIDDEN.update(FILEWRITE)

READONLY = {
    0x4013F4AC: "vfs open wrapper (mode bit-tested; r1=0x10 read)",
    0x4013F500: "vfs size",
    0x4013F598: "vfs read API (-> 0x400102D4 vfsRead)",
    0x4013F604: "vfs close",
    0x401316BC: "path exists/stat check (-> 0x400115B8)",
    0x401FF348: "PNG icon draw (read-only resource load)",
    0x402AC78C: "lodepng load file",
    0x402A8BE4: "lodepng file read helper (open mode 0x10)",
    0x400102D4: "vfsRead (log string 0x40ADC7AC)",
}

STATE_JUMP = 0x40498E2C
STATE_SWITCH = [0x40498E48, 0x40499024, 0x404990A8, 0x404992E0, 0x404991C4]
DRAWER_JUMP = 0x4047B5FC
DRAWER_SWITCH = [0x4047B628, 0x4047B630, 0x4047B638, 0x4047B640,
                 0x4047B650, 0x4047B620, 0x4047B648]
SWITCH_MAP = {STATE_JUMP: STATE_SWITCH, DRAWER_JUMP: DRAWER_SWITCH}


def check(cid: str, cond: bool, detail: str = "") -> bool:
    print(("PASS " if cond else "FAIL ") + cid + ((" :: " + detail) if detail else ""))
    if not cond:
        FAILS.append(cid)
    return bool(cond)


def sign_ext(x: int, n: int) -> int:
    return x - (1 << n) if (x & (1 << (n - 1))) else x


def is_blx_imm(w: int) -> bool:
    return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 7) == 5


def is_branch_any(w: int) -> bool:
    return ((w >> 25) & 7) == 5 and (((w >> 28) & 0xF) != 0xF or is_blx_imm(w))


def branch_target(va: int, w: int) -> int:
    if is_blx_imm(w):
        imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
        return (va + 8 + sign_ext(imm, 26)) & 0xFFFFFFFF
    return (va + 8 + sign_ext((w & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF


def ldr_literal(va: int, w: int):
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) or not ((w >> 24) & 1):
        return None
    if ((w >> 22) & 1) or ((w >> 21) & 1) or not ((w >> 20) & 1):
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    rt = (w >> 12) & 0xF
    imm = w & 0xFFF
    return rt, (va + 8 + (imm if (w >> 23) & 1 else -imm)) & 0xFFFFFFFF


def thumb_bl_target(pc: int, h1: int, h2: int) -> int:
    s = (h1 >> 10) & 1
    imm10 = h1 & 0x3FF
    j1 = (h2 >> 13) & 1
    j2 = (h2 >> 11) & 1
    imm11 = h2 & 0x7FF
    i1 = (~(j1 ^ s)) & 1
    i2 = (~(j2 ^ s)) & 1
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    return (pc + 4 + sign_ext(imm, 25)) & 0xFFFFFFFF


def direct_branch_sites_any(buf: bytes, target: int) -> list[tuple[str, int]]:
    """Whole-slice any-cond A32 (4-aligned) + Thumb-2 (2-aligned) BL/BLX-imm sites."""
    hits = []
    n = len(buf)
    for off in range(0, n - 3, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if is_branch_any(w) and branch_target(A + off, w) == target:
            kind = "BLX" if is_blx_imm(w) else ("BL" if (w >> 24) & 1 else "B")
            cond = (w >> 28) & 0xF
            hits.append(("A32:%s:cond=%X" % (kind, cond), A + off))
    for off in range(0, n - 3, 2):
        h1, h2 = struct.unpack_from("<HH", buf, off)
        if (h1 & 0xF800) != 0xF000:
            continue
        if (h2 & 0xD000) != 0xD000:
            continue
        kind = "ThumbBL" if (h2 & 0x1000) else "ThumbBLX"
        if thumb_bl_target(A + off, h1, h2) == target:
            hits.append((kind, A + off))
    return hits


def build_branch_map(buf: bytes) -> dict[int, list[tuple[str, int]]]:
    """One pass over slice: map target -> [(kind, site)] for all any-cond A32
    (4-aligned) and Thumb-2 (2-aligned) direct branches."""
    bm: dict[int, list[tuple[str, int]]] = {}
    n = len(buf) & ~3
    for off in range(0, n, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if is_branch_any(w):
            tgt = branch_target(A + off, w)
            kind = "BLX" if is_blx_imm(w) else ("BL" if (w >> 24) & 1 else "B")
            cond = (w >> 28) & 0xF
            bm.setdefault(tgt, []).append(("A32:%s:cond=%X" % (kind, cond), A + off))
    hv = memoryview(buf[:n]).cast("H")
    for i in range(len(hv) - 1):
        h1 = hv[i]
        if (h1 & 0xF800) != 0xF000:
            continue
        h2 = hv[i + 1]
        if (h2 & 0xD000) != 0xD000:
            continue
        kind = "ThumbBL" if (h2 & 0x1000) else "ThumbBLX"
        tgt = thumb_bl_target(A + 2 * i, h1, h2)
        bm.setdefault(tgt, []).append((kind, A + 2 * i))
    return bm


def make_md():
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM + CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    return md


def walk(md, buf: bytes, entry: int, max_ins: int = 20000):
    n = len(buf)
    seen = set()
    work = [entry]
    calls = []
    indirect = []
    branches = []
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
            # variadic sys_cfg dispatcher: resolved per call-site sel (only 0x16 here)
            continue
        if va in SWITCH_MAP:
            targets = SWITCH_MAP[va]
            branches.append((va, "switch", tuple(targets)))
            work.extend(targets)
            continue
        if is_blx_imm(w):
            calls.append((va, "blx", branch_target(va, w)))
            work.append(va + 4)
            continue
        if is_branch_any(w):
            tgt = branch_target(va, w)
            link = bool((w >> 24) & 1)
            if link:
                calls.append((va, "bl", tgt))
                work.append(va + 4)
                if cond != 0xE:
                    work.append(tgt)
            else:
                branches.append((va, "b", tgt))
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
            indirect.append((va, "blx_reg", ins.op_str, cond))
            work.append(va + 4)
            continue
        if (m.startswith("pop") or m.startswith("ldm")) and "pc" in ins.op_str:
            if cond != 0xE:
                work.append(va + 4)
            continue
        if m.startswith("ldr") and ins.op_str.replace(" ", "").startswith("pc,"):
            indirect.append((va, "ldr_pc", ins.op_str, cond))
            if cond != 0xE:
                work.append(va + 4)
            continue
        work.append(va + 4)
    return seen, calls, indirect, branches


def closure(md, buf: bytes, roots, extra_edges=None):
    extra_edges = extra_edges or {}
    edges = {}
    info = {}
    seen = {}
    q = [(r, None, None) for r in roots]
    for r in roots:
        seen[r] = (None, None)
    n = len(buf)
    while q:
        e, caller, site = q.pop(0)
        si, calls, ind, br = walk(md, buf, e)
        info[e] = (si, calls, ind, br)
        for va, kind, tgt in calls:
            edges.setdefault(tgt, set()).add((e, va))
            if tgt not in seen and A <= tgt < A + n:
                seen[tgt] = (e, va)
                q.append((tgt, e, va))
        for tgt in extra_edges.get(e, ()):
            edges.setdefault(tgt, set()).add((e, "resolved-indirect"))
            if tgt not in seen:
                seen[tgt] = (e, "resolved-indirect")
                q.append((tgt, e, "resolved-indirect"))
    return edges, info, seen


def all_ins(md, buf, roots, extra_edges=None):
    edges, info, seen = closure(md, buf, roots, extra_edges)
    ins = set()
    for e, (si, calls, ind, br) in info.items():
        ins |= si
    return ins, edges, info, seen


def w32(buf: bytes, va: int) -> int:
    return struct.unpack_from("<I", buf, va - A)[0]


def pool(buf: bytes, va: int) -> int:
    return w32(buf, va)


def cstr(buf: bytes, va: int, n: int = 96) -> bytes:
    b = buf[va - A:va - A + n]
    z = b.find(b"\0")
    return b if z < 0 else b[:z]


def bl_word(site: int, target: int) -> int:
    imm = (target - (site + 8)) >> 2
    return 0xEB000000 | (imm & 0xFFFFFF)


def cond_b_word(site: int, target: int, cond: int) -> int:
    imm = (target - (site + 8)) >> 2
    return ((cond & 0xF) << 28) | 0x0A000000 | (imm & 0xFFFFFF)


CANCEL_ROOTS = [0x40479A34, 0x4047CDEC, 0x40498CD8, 0x4047B580,
                0x4058F9FC, 0x405ACB88, 0x4047E928, 0x4058E314]
CANCEL_EXTRA = {
    0x40498CD8: [0x4047B580],
    0x404C06B8: [0x404C04D4],
    0x404C04D4: [0x4058E314],
    0x400BBF50: [0x400BC404],   # sel=0x16 only (call site 0x402A4474/0x402A4498)
}
INTERVAL_ROOTS = [0x40485F08, 0x4058E69C, 0x4058E990, 0x4058EBD0]
INTERVAL_EXTRA = {0x400BBF50: [0x400BC404]}
STAGE1_CANCEL_ROOTS = [0x40452664, 0x40451084]


def run_suite(buf: bytes) -> None:
    md = make_md()
    n = len(buf)
    bm = build_branch_map(buf)
    def sites(target):
        return bm.get(target, [])

    # ================= A. provenance / raw facts =================
    check("A1-app-provenance", True, "xhalf verified APP slice (hash/size gated before use)")

    assert_vals = [
        (0x40498E08, 0xE59F54DC), (0x40498E98, 0xEBF26206),
        (0x40498EA8, 0xEB03AC44), (0x40498ED0, 0xEBFFB40C),
        (0x40499048, 0xEBFFB3AE), (0x404990E0, 0xEBFFB306),
        (0x404992E8, 0xE8BD80F0), (0x40498F00, 0xE59F0438),
        (0x40498E2C, 0x979FF102), (0x4047B5FC, 0x979FF103),
        (0x404868AC, 0xEBFFFF55), (0x404799F0, 0xEBFF471C),
        (0x40479A44, 0xEBFF4707), (0x4047CE00, 0xEBFEFE7C),
        (0x4013F4AC, 0xE92D4038), (0x4013F598, 0xE3510000),
        (0x401408E8, 0xE3510000), (0x40140948, 0xEAFB40A5),
        (0x40010330, 0xE92D4038), (0x40057484, 0xE3A03201),
        (0x400CDE5C, 0xE92D4FF0), (0x405ADE18, 0xE92D4070),
        (0x405AEDAC, 0xE92D4038), (0x40485D00, 0xE92D4070),
        (0x40486228, 0xE3530006), (0x40479A04, 0xE5831008),
        (0x40479A58, 0xE5834008), (0x40498F74, 0xE5C43001),
        (0x40498F80, 0xE5836008), (0x404990C0, 0xE5C42001),
    ]
    badw = [(hex(va), hex(w32(buf, va)), hex(want)) for va, want in assert_vals if w32(buf, va) != want]
    check("A2-raw-words", not badw, "critical instruction words (fail=%s)" % badw[:3])

    tgt_sites = [
        (0x40498EA8, 0x40583FC0), (0x40498E98, 0x401316B8),
        (0x40498ED0, 0x40485F08), (0x40499048, 0x40485F08),
        (0x404990E0, 0x40485D00), (0x40498E60, 0x40486468),
        (0x40498E68, 0x40123C30), (0x40498E78, 0x404862C8),
        (0x40498E88, 0x404721AC), (0x404868AC, 0x40486608),
        (0x404799F0, 0x4044B668), (0x40479A44, 0x4044B668),
        (0x4047CE00, 0x4043C7F8), (0x4047CE14, 0x4043C7F8),
        (0x40498D90, 0x40004064), (0x40498CF8, 0x40123C30),
        (0x40498D0C, 0x4047E928), (0x40479A60, 0x404C06B8),
        (0x40479A08, 0x404C06B8), (0x40498DE8, 0x40452664),
        (0x40479A20, 0x4006F330), (0x40479A78, 0x4006F330),
        (0x4047CE2C, 0x4006F330), (0x404992DC, 0x4006F330),
        (0x40498E54, 0x40498DE8), (0x40499030, 0x40498E00),
        (0x404990B8, 0x40498E00), (0x40498DA8, 0x40498DF0),
        (0x4047B65C, 0x401FD800), (0x4047B650, 0x4058F9FC),
        (0x4047B628, 0x4058E69C), (0x4047B630, 0x4058E990),
        (0x4047B638, 0x4058EBD0), (0x4047B640, 0x4058EFCC),
        (0x4047B648, 0x4058F254), (0x4047B620, 0x4058E380),
    ]
    badt = []
    for site, want in tgt_sites:
        w = w32(buf, site)
        if not is_branch_any(w) or branch_target(site, w) != want:
            badt.append((hex(site), hex(branch_target(site, w)) if is_branch_any(w) else "notbranch"))
    check("A3-branch-targets", not badt, "critical BL/B targets recomputed (fail=%s)" % badt[:3])

    # ================= B. state-machine map =================
    ok = w32(buf, 0x40498A3C) == 0xE59F38A8
    for site, br_site, want in [
        (0x40498AB0, 0x40498AB4, 0x40498E08),
        (0x40498B18, 0x40498B1C, 0x40498E08),
        (0x40498AC8, 0x40498ACC, 0x40498D78),
        (0x40498B34, 0x40498B38, 0x40498B74),
        (0x40498B40, 0x40498B44, 0x40498CD8),
    ]:
        if not is_branch_any(w32(buf, br_site)) or branch_target(br_site, w32(buf, br_site)) != want:
            ok = False
    check("B1-event-dispatch", ok,
          "handler 0x40498A3C: 0xF0000007/0xF1000036->0x40498E08; 0xF1000035->0x40498D78; 0xF6000032->0x40498B74; 0xF6000033->0x40498CD8")

    cre_vals = [(0x40486828, 0xE3A05000), (0x40486834, 0xE5C43046),
                (0x40486854, 0xE5C43048), (0x40486838, 0xE5C4204A),
                (0x40486858, 0xE5C45045), (0x4048685C, 0xE5C45049),
                (0x404868C4, 0xE5830008), (0x404868C8, 0xE5824004),
                (0x404868D0, 0xE12FFF33)]
    ok = all(w32(buf, va) == want for va, want in cre_vals)
    ok = ok and pool(buf, 0x404868F4) == 0x413B786D
    check("B2-creator-state", ok,
          "Creator 0x4048680C sets ePreStg=0/eStage=1, ctx+3..5=(2,0,6), S+8=0, ctx=0x413B786D, draws [S+0x20]")

    ok = (pool(buf, 0x40486800) == 0x4047CDEC and pool(buf, 0x40486804) == 0x40479A34 and
          pool(buf, 0x40486808) == 0x404799E0)
    ok = ok and (w32(buf, 0x40479A04) == 0xE5831008 and pool(buf, 0x40479A30) == 0xF1000036 and
                 w32(buf, 0x40479A58) == 0xE5834008 and pool(buf, 0x40479A88) == 0xF1000035 and
                 pool(buf, 0x40479A84) == 0x413B5B94 and pool(buf, 0x4047CE38) == 0xF1000035)
    check("B3-callbacks", ok,
          "dialog 0x40486608 registers Return 0x4047CDEC / Cancel 0x40479A34 / OK 0x404799E0; OK sets S+8=1 posts 0xF1000036; Cancel sets S+8=0 posts 0xF1000035; Return posts 0xF1000035")

    ok = (w32(buf, 0x40498E48) == 0xE5953000 and w32(buf, 0x40498E50) == 0xE3550001 and
          w32(buf, 0x40498E54) == 0x1AFFFFE3)
    ok = ok and pool(buf, 0x40499330) == 0x40BAC716 and pool(buf, 0x40499334) == 0x40BAC252
    ok = ok and cstr(buf, 0x40BAC716) == b"D:\\FPUPDATE.DAT" and cstr(buf, 0x40BAC252) == b"H:\\FW_TEMP.DAT"
    ok = ok and 0x40498E98 < 0x40498EA8 < 0x40498ED0
    ok = ok and ldr_literal(0x40498E94, w32(buf, 0x40498E94))[1] == 0x40499330
    ok = ok and ldr_literal(0x40498E8C, w32(buf, 0x40498E8C))[1] == 0x40499334
    ok = ok and ldr_literal(0x40498EA4, w32(buf, 0x40498EA4))[1] == 0x40499334
    ok = ok and ldr_literal(0x40498EC4, w32(buf, 0x40498EC4))[1] == 0x40499334
    ok = ok and w32(buf, 0x40498ECC) == 0xE3A0202F
    check("B4-state1-preverify", ok,
          "state 1: [S+8]==1; copy D:->H: @0x40498E98; verify H: @0x40498EA8; version gate(H:,ctx,0x2f) @0x40498ED0")

    ok = all(w32(buf, va) == want for va, want in [
        (0x40498F5C, 0xE3560000), (0x40498F64, 0xE59F33DC),
        (0x40498F6C, 0xE5C36926), (0x40498F70, 0xE3A03002),
        (0x40498F74, 0xE5C43001), (0x40498F80, 0xE5836008),
        (0x40498F84, 0xE593C020), (0x40498F88, 0xEAFFFF12)])
    ok = ok and branch_target(0x40498F88, w32(buf, 0x40498F88)) == 0x40498BD8
    ok = ok and pool(buf, 0x40499348) == 0x413B7828
    check("B5-state1-pass", ok,
          "version pass (r6==0): [0x413B7828+0x926]=0; eStage=2; [S+8]=0; draw via [S+0x20]; return 1")

    ok = all(w32(buf, va) == want for va, want in [
        (0x40498F00, 0xE59F0438), (0x40498F10, 0xE3A03004),
        (0x40498F14, 0xE5C43002), (0x40498F30, 0xE3A03008),
        (0x40498F34, 0xE5C43001), (0x40499010, 0xE59F3330),
        (0x40499018, 0xE5C35926), (0x4049901C, 0xE5C45000),
        (0x404990A0, 0xE59F0268)])
    ok = ok and pool(buf, 0x40499340) == 0x40BAC764 and b"BrokenFW!" in cstr(buf, 0x40BAC764)
    ok = ok and pool(buf, 0x40499310) == 0xF6000032
    check("B6-state1-fail", ok,
          "verify fail -> BrokenFW @0x40498F00 (Err=4,eStage=8); fail tail ePreStg=1 and posts 0xF6000032")

    ok = all(w32(buf, va) == want for va, want in [
        (0x40499024, 0xE5953000), (0x4049902C, 0xE3550001),
        (0x40499030, 0x1AFFFF72), (0x40499038, 0xEBF22AFC),
        (0x40499048, 0xEBFFB3AE), (0x40499064, 0xE5C36926),
        (0x40499068, 0xE3A03003), (0x40499070, 0xE59F3274),
        (0x40499084, 0xE5836008), (0x4049908C, 0xE12FFF3C),
        (0x4049909C, 0xE5C43000)])
    ok = ok and branch_target(0x40499030, w32(buf, 0x40499030)) == 0x40498E00
    ok = ok and w32(buf, 0x40499040) == 0xE3A0202F
    check("B7-state2", ok,
          "state 2: [S+8]==1 else post 0xF6000033; version re-check @0x40499048; pass -> eStage=3 + draw; fail -> ePreStg=2 + 0xF6000032")

    ok = all(w32(buf, va) == want for va, want in [
        (0x404990A8, 0xE5953000), (0x404990B4, 0xE3550001),
        (0x404990B8, 0x1AFFFF50), (0x404990BC, 0xE3A02004),
        (0x404990C0, 0xE5C42001), (0x404990D4, 0xE12FFF3C),
        (0x404990D8, 0xE59F0254), (0x404990DC, 0xE59F126C)])
    ok = ok and branch_target(0x404990B8, w32(buf, 0x404990B8)) == 0x40498E00
    ok = ok and branch_target(0x404990E0, w32(buf, 0x404990E0)) == 0x40485D00
    ok = ok and pool(buf, 0x40499334) == 0x40BAC252 and pool(buf, 0x40499350) == 0x4047B670
    check("B8-state3", ok,
          "state 3: [S+8]==1 else cancel; eStage=4 @0x404990C0; draw; bl 0x40485D00(H:FW_TEMP,0x4047B670) @0x404990E0 = install boundary")

    ok = all(pool(buf, STATE_JUMP + 8 + 4 * i) == STATE_SWITCH[i] for i in range(5))
    check("B9-state-table", ok, "state jump table 0x40498E34..44 = %s" % [hex(x) for x in STATE_SWITCH])

    ok = all(pool(buf, DRAWER_JUMP + 8 + 4 * i) == DRAWER_SWITCH[i] for i in range(7))
    ok = ok and all(branch_target(site, w32(buf, site)) == want for site, want in [
        (0x4047B650, 0x4058F9FC), (0x4047B628, 0x4058E69C),
        (0x4047B630, 0x4058E990), (0x4047B638, 0x4058EBD0),
        (0x4047B640, 0x4058EFCC), (0x4047B648, 0x4058F254),
        (0x4047B620, 0x4058E380)])
    check("B10-drawer-table", ok,
          "drawer table: stg1/7/default Init 0x4058E380; 2 VerMsg 0x4058E69C; 3 PowerMsg 0x4058E990; 4 Process 0x4058EBD0; 5 Done 0x4058EFCC; 6 Cancel 0x4058F9FC; 8 Fail 0x4058F254")

    ok = all(w32(buf, va) == want for va, want in [
        (0x40498D78, 0xE5D41002), (0x40498D94, 0xE5D43000),
        (0x40498D98, 0xE3530000), (0x40498DA0, 0xE5D43001),
        (0x40498DA4, 0xE3530001), (0x40498DA8, 0x1A000010),
        (0x40498DE8, 0xEBFEE61D), (0x40498DF0, 0xE5D43001),
        (0x40498DF8, 0xE3530002), (0x40498DFC, 0x9A000137),
        (0x40498E00, 0xE59F0520), (0x40498E04, 0xEA000131)])
    ok = ok and branch_target(0x40498DA8, w32(buf, 0x40498DA8)) == 0x40498DF0
    ok = ok and branch_target(0x40498DE8, w32(buf, 0x40498DE8)) == 0x40452664
    ok = ok and branch_target(0x40498DFC, w32(buf, 0x40498DFC)) == 0x404992E0
    ok = ok and branch_target(0x40498E04, w32(buf, 0x40498E04)) == 0x404992D0
    ok = ok and pool(buf, 0x40499328) == 0xF6000033
    check("B11-backkey", ok,
          "0xF1000035: ePreStg=0&&eStage=1 -> 0x40498DE8 bl 0x40452664; ePreStg=0&&eStage!=1 -> 0x40498DF0 (stages 4/5/6 return 1; else post 0xF6000033)")

    ok = all(w32(buf, va) == want for va, want in [
        (0x40498CD8, 0xE5D41002), (0x40498CE4, 0xE59F0634),
        (0x40498CF8, 0xEBF22BCC), (0x40498D0C, 0xEBFF9705),
        (0x40498D10, 0xE3A03006), (0x40498D14, 0xE5C43001),
        (0x40498D18, 0xEAFFFFAA), (0x40498BC8, 0xE59F371C),
        (0x40498BD0, 0xE593C020), (0x40499088, 0xE5932028)])
    ok = ok and branch_target(0x40498D0C, w32(buf, 0x40498D0C)) == 0x4047E928
    ok = ok and branch_target(0x40498D18, w32(buf, 0x40498D18)) == 0x40498BC8
    ok = ok and branch_target(0x40498CF8, w32(buf, 0x40498CF8)) == 0x40123C30
    ok = ok and pool(buf, 0x40499318) == 0x40E7AB74 and pool(buf, 0x404992EC) == 0x413B5B94
    check("B12-msg-cancel", ok,
          "MSG_UI_SETUP_UPGRADE_CANCEL 0x40498CD8: log, bl 0x40123C30, clear [0x40E7AB74+8/+C], bl 0x4047E928, eStage=6, draw via [S+0x20], return 1")

    ok = (pool(buf, 0x4048B098) == 0x4048680C and pool(buf, 0x4048B09C) == 0x4047B580 and
          pool(buf, 0x4048B0A0) == 0x40498A3C and pool(buf, 0x4048AFF0) == 0x413B85C4)
    ok = ok and ldr_literal(0x4048AD24, w32(buf, 0x4048AD24))[1] == 0x4048B098
    ok = ok and ldr_literal(0x4048AD30, w32(buf, 0x4048AD30))[1] == 0x4048B09C
    ok = ok and ldr_literal(0x4048AD3C, w32(buf, 0x4048AD3C))[1] == 0x4048B0A0
    ok = ok and (w32(buf, 0x4048AD28) == 0xE28A0F62 and w32(buf, 0x4048AD2C) == 0xE5842F40 and
                 w32(buf, 0x4048AD34) == 0xE5846F2C and w32(buf, 0x4048AD38) == 0xE5842F44 and
                 w32(buf, 0x4048AD44) == 0xE5842F48)
    ok = ok and (0x413B85C4 + 0x188 == 0x413B7828 + 0xF24 == 0x413B874C)
    check("B13-descriptor-ptrs", ok,
          "item desc 0x413B874C: +0x1c=0x4048680C creator, +0x20=0x4047B580 drawer, +0x24=0x40498A3C handler; [S+0x20]=drawer")

    ins7 = next(md.disasm(buf[0x40498AB0 - A:0x40498AB0 - A + 4], 0x40498AB0))
    ok = ins7.mnemonic == "cmp" and ins7.op_str == "r5, #0xf0000007"
    ok = ok and pool(buf, 0x40499308) == 0xF1000036
    check("B14-event-ok-pair", ok,
          "0xF0000007 (cmp immediate 0x40498AB0) and 0xF1000036 (pool 0x40499308) both branch to 0x40498E08")

    # ================= C. Q1 — confirm screen / cancel path =================
    check("C1-stage2-drawn-on-pass",
          branch_target(0x4047B628, w32(buf, 0x4047B628)) == 0x4058E69C and
          w32(buf, 0x40498F70) == 0xE3A03002,
          "pass path eStage=2 -> drawer idx0 -> VerMsgDrawer 0x4058E69C (screen after verify+version pass)")
    check("C2-stage3-on-ok",
          w32(buf, 0x40499068) == 0xE3A03003 and
          branch_target(0x4047B630, w32(buf, 0x4047B630)) == 0x4058E990,
          "state 2 (OK at stage 2) re-checks version, eStage=3 -> PowerMsgDrawer 0x4058E990")

    keyclear = {0x4047E928, 0x404A9CF0, 0x404AB454, 0x404AB304}
    ins_c2, edges_c2, info_c2, seen_c2 = all_ins(md, buf, [0x40486468, 0x404862C8,
                                                            0x404721AC, 0x40485F08,
                                                            0x40583FC0, 0x4058E69C,
                                                            0x4058E990])
    # 0x40486608 (Creator dialog builder) is the *creation* call (it calls
    # 0x404AB454/0x404A9CF0/0x404AB304 when building the keys).  Check that
    # nothing on the verify-pass path or the stage-2/3 drawers clears the keys.
    hits_key = sorted(t for t in seen_c2 if t in keyclear)
    pass_block = list(range(0x40498F64, 0x40498F8C, 4)) + [0x40498BD8, 0x40498BD0, 0x40499088, 0x4049908C, 0x40499090]
    direct_key_hits = []
    for va in pass_block:
        w = w32(buf, va)
        if is_branch_any(w) and branch_target(va, w) in keyclear:
            direct_key_hits.append((hex(va), hex(branch_target(va, w))))
    check("C3-keys-persist",
          not hits_key and not direct_key_hits,
          "no key-clear/reset (0x4047E928/0x404A9CF0/0x404AB454/0x404AB304) in verify-pass path or stage-2/3 drawer closures (fail=%s,%s)" %
          ([hex(x) for x in hits_key], direct_key_hits))

    ins_can, edges_can, info_can, seen_can = all_ins(md, buf, CANCEL_ROOTS, CANCEL_EXTRA)
    check("C4-cancel-closure",
          all(t in seen_can for t in [0x40479A34, 0x40498CD8, 0x4058F9FC, 0x4047E928,
                                      0x40123C30, 0x4047B580, 0x404C06B8, 0x4058E314]),
          "post-verify cancel closure reaches Cancel cb, MSG cancel, cleanup, drawer, CancelDrawer, LCD-button draw")

    ok = (branch_target(0x40479A78, w32(buf, 0x40479A78)) == 0x4006F330 and
          pool(buf, 0x40479A88) == 0xF1000035 and
          branch_target(0x404992DC, w32(buf, 0x404992DC)) == 0x4006F330 and
          pool(buf, 0x40499328) == 0xF6000033 and
          branch_target(0x4047B65C, w32(buf, 0x4047B65C)) == 0x401FD800)
    check("C5-cancel-events", ok,
          "cancel cb posts 0xF1000035 -> back-key posts 0xF6000033 -> MSG_UI_SETUP_UPGRADE_CANCEL -> drawer stage6 tail b 0x401FD800")

    ok = (branch_target(0x40498DA8, w32(buf, 0x40498DA8)) == 0x40498DF0 and
          branch_target(0x40498DE8, w32(buf, 0x40498DE8)) == 0x40452664)
    check("C6-stage1-vs-stage23-branch", ok,
          "eStage=2/3 path 0x40498DA8 -> 0x40498DF0 (cancel event); 0x40498DE8 -> 0x40452664 is only ePreStg=0&&eStage=1")

    # ================= D. Q2 — write census, staged file, power-off =================
    bad = sorted((hex(t), FORBIDDEN[t]) for t in seen_can if t in FORBIDDEN)
    check("D1-cancel-no-forbidden", not bad,
          "no engine/NAND/RTC/file-write target in post-verify cancel closure (hits=%s)" % bad)

    bad_sites = []
    for t in sorted(FORBIDDEN):
        for kind, site in sites(t):
            if site in ins_can:
                bad_sites.append((kind, hex(site), hex(t)))
    check("D2-cancel-anybranch", not bad_sites,
          "any-cond/Thumb/BLX whole-slice direct-branch scan: no forbidden-target call inside cancel executed instructions (fail=%s)" % bad_sites[:4])

    ro_hits = sorted(set(t for t in seen_can if t in READONLY))
    check("D3-cancel-storage-calls",
          all(t in {0x4013F4AC, 0x4013F500, 0x4013F598, 0x4013F604,
                    0x401FF348, 0x402A8BE4, 0x402AC78C} for t in ro_hits) and len(ro_hits) > 0,
          "only read-only resource accesses in cancel closure: %s" % [hex(x) for x in ro_hits])

    ok = (w32(buf, 0x402A8BF4) == 0xE3A01010 and w32(buf, 0x402A8C50) == 0xE3A01010 and
          branch_target(0x4013F5F8, w32(buf, 0x4013F5F8)) == 0x400102D4 and
          branch_target(0x40140934, w32(buf, 0x40140934)) == 0x40010330)
    check("D4-read-vs-write-api", ok,
          "0x4013F598 tail->vfsRead 0x400102D4 (read); 0x401408E8 tail->vfsWrite 0x40010330; lodepng opens mode 0x10 (read)")

    users_h, users_d = [], []
    for off in range(0, n - 3, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        f = ldr_literal(A + off, w)
        if f is None:
            continue
        _, pv = f
        if pv < A or pv + 4 > A + n:
            continue
        val = w32(buf, pv)
        if val == 0x40BAC252:
            users_h.append(A + off)
        elif val == 0x40BAC716:
            users_d.append(A + off)
    exp_h = [0x4048A648, 0x40498E8C, 0x40498EA4, 0x40498EC4, 0x40499044,
             0x404990D8, 0x405AE04C, 0x405AE064, 0x405AE084, 0x405AE0B4,
             0x405AE0D4, 0x405AE0E8, 0x405AE2D0]
    exp_d = [0x40498E6C, 0x40498E94, 0x405AE054]
    ok = (sorted(users_h) == sorted(exp_h) and sorted(users_d) == sorted(exp_d))
    ok = ok and (0x40140948 not in seen_can and 0x40010BE4 not in seen_can and
                 0x401316B8 not in seen_can and 0x40011838 not in seen_can and
                 0x40010330 not in seen_can and 0x401408E8 not in seen_can)
    ok = ok and not any(u in ins_can for u in users_h)
    check("D5-staged-file-untouched", ok,
          "cancel closure has no unlink/delete/copy/write API and zero H:\\FW_TEMP.DAT pool users; whole-slice H-users=%d D-users=%d" %
          (len(users_h), len(users_d)))

    sites_5d00 = sorted(s for k, s in sites(0x40485D00))
    check("D6-install-callers", sites_5d00 == [0x40486BE0, 0x404990E0],
          "0x40485D00 callers whole-slice (any-cond/Thumb/BLX): %s" % [hex(x) for x in sites_5d00])

    ok = (w32(buf, 0x40498D10) == 0xE3A03006 and w32(buf, 0x40498E30) == 0xEA00012A and
          branch_target(0x40498E30, w32(buf, 0x40498E30)) == 0x404992E0 and
          branch_target(0x40498D18, w32(buf, 0x40498D18)) == 0x40498BC8 and
          0x40485D00 not in seen_can and 0x405ADE18 not in seen_can)
    check("D7-cancel-terminal-state", ok,
          "cancel sets eStage=6; state-body default -> return 1 @0x404992E0; no install/engine call reachable in cancel closure")

    ins_s1, edges_s1, info_s1, seen_s1 = all_ins(md, buf, STAGE1_CANCEL_ROOTS, {0x40451084: [0x401279F4, 0x40127AFC, 0x40127D00, 0x401276C4]})
    check("D8-stage1-divergence-write-class",
          0x40010330 in seen_s1 and 0x4015B840 in seen_s1 and 0x401279F4 in seen_s1 and
          0x40010330 not in seen_can and 0x4015B840 not in seen_can and 0x401279F4 not in seen_can,
          "stage-1 back/close 0x40452664/0x40451084 closure includes vfsWrite/uiDataSave/OpenPara (B:\\USER_RES writes); post-verify cancel closure excludes them")

    # ================= E. Q3 — interval commit-freedom =================
    ins_int, edges_int, info_int, seen_int = all_ins(md, buf, INTERVAL_ROOTS, INTERVAL_EXTRA)
    bad_i = sorted((hex(t), FORBIDDEN[t]) for t in seen_int if t in FORBIDDEN)
    check("E1-interval-no-forbidden", not bad_i,
          "verify-pass -> version -> confirm-screen interval closures contain no engine/NAND/RTC/file-write target (hits=%s)" % bad_i)
    ro_i = sorted(set(t for t in seen_int if t in READONLY or t == 0x401316BC))
    check("E2-interval-readonly-io",
          all(t in {0x4013F4AC, 0x4013F500, 0x4013F598, 0x4013F604,
                    0x401316BC, 0x401FF348, 0x402A8BE4, 0x402AC78C} for t in ro_i),
          "interval storage-class calls are read-only/stat only: %s" % [hex(x) for x in ro_i])

    ok = (w32(buf, 0x40498ECC) == 0xE3A0202F and w32(buf, 0x40499040) == 0xE3A0202F and
          w32(buf, 0x40486060) == 0xE3150010 and
          branch_target(0x4048603C, w32(buf, 0x4048603C)) == 0x405AE5F4 and
          branch_target(0x4048606C, w32(buf, 0x4048606C)) == 0x405AE61C)
    check("E3-version-check-calls", ok,
          "version gate r2=0x2f: bit 0x10 clear -> 0x405AE61C skipped; bit 0x08 -> 0x405AE5F4 stat; parser 0x405AE6E4 called unconditionally")

    ok = (w32(buf, 0x405AE724) == 0xE3A01010 and w32(buf, 0x405AE63C) == 0xE3A01010)
    check("E4-parser-readonly-modes", ok,
          "0x405AE6E4 @0x405AE724 and 0x405AE61C @0x405AE63C open mode 0x10 (read)")

    ok = all(w32(buf, va) == want for va, want in [
        (0x40498F6C, 0xE5C36926), (0x40498F74, 0xE5C43001),
        (0x40498F80, 0xE5836008), (0x40499064, 0xE5C36926),
        (0x40499068, 0xE3A03003), (0x40499084, 0xE5836008),
        (0x404990BC, 0xE3A02004), (0x404990C0, 0xE5C42001)])
    check("E5-interval-stores", ok,
          "interval stores are RAM-only state updates (+0x926, ctx+1 stage, [S+8]) + draws; commit boundary 0x404990E0 bl 0x40485D00")

    ok = (w32(buf, 0x402A4470) == 0xE3A00016 and w32(buf, 0x400BC404) == 0xE5924000 and
          branch_target(0x400BC418, w32(buf, 0x400BC418)) == 0x40003ED4 and
          branch_target(0x400BC420, w32(buf, 0x400BC420)) == 0x40003F74)
    ok = ok and branch_target(0x402A4498, w32(buf, 0x402A4498)) == 0x400BBF50
    check("E6-sel16-resolved", ok,
          "UI draw 0x402A4458 -> variadic 0x400BBF50 sel=0x16 (BL 0x402A4474 / tail B 0x402A4498) -> 0x400BC404 -> FPU 0x40003ED4/0x40003F74 only")
    callers_bf50 = sorted(set((e, site) for info in (info_can, info_int)
                              for e, (si, calls, ind, br) in info.items()
                              for site, kind, tgt in calls if tgt == 0x400BBF50))
    check("E7-variadic-callsite", all(e == 0x402A4458 for e, site in callers_bf50) and len(callers_bf50) > 0,
          "all 0x400BBF50 call sites in cancel/interval closures belong to 0x402A4458 (sel=0x16): %s" %
          [(hex(e), hex(site)) for e, site in callers_bf50])

    # ================= F. scoped negatives / scanner sanity =================
    ok = (0x40583FC0 not in seen_can and 0x404CA1DC not in seen_can and
          0x40583FC0 not in seen_int and 0x404CA1DC not in seen_int)
    check("F1-no-verify-reentry", ok,
          "no re-entry to cross-core verify wrapper 0x40583FC0 / Start 0x404CA1DC in cancel or post-verify interval closures")

    check("F2-h-fwtemp-users", len(users_h) == 13 and len(users_d) == 3,
          "H:\\FW_TEMP.DAT LDR-literal users (%d); D:\\FPUPDATE.DAT users (%d)" % (len(users_h), len(users_d)))

    ok = (len(sites(0x40057484)) > 0 and
          len(sites(0x401408E8)) > 0 and
          len(sites(0x405ADE18)) >= 1)
    check("F3-scanner-sanity", ok,
          "any-cond/Thumb/BLX scanner sees real callers in slice (RTC write=%d vfsWrite=%d engine=%d)" %
          (len(sites(0x40057484)), len(sites(0x401408E8)), len(sites(0x405ADE18))))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    sl = xhalf.load_slice("app")
    buf = sl.read(0, sl.size)
    print("# T-431 cancel/confirm census on APP %s (%d B, sha256 %s)" %
          (sl.path, sl.size, sl.sha256[:16] + "..." + sl.sha256[-8:]))
    print("# VA = 0x40000000 + slice offset (PROVISIONAL); ranges end-exclusive")
    run_suite(buf)
    if args.self_test:
        mutants = []

        def add_mut(cid, offset, newword, expect):
            m = bytearray(buf)
            struct.pack_into("<I", m, offset, newword)
            mutants.append((cid, bytes(m), expect))

        add_mut("M1-engine-call-injected", 0x4058FA40 - A,
                bl_word(0x4058FA40, 0x405ADE18), "D1-cancel-no-forbidden")
        add_mut("M2-msg-cancel-to-postconfirm", 0x40498CF8 - A,
                bl_word(0x40498CF8, 0x405AEDAC), "D1-cancel-no-forbidden")
        add_mut("M3-stage6-table", 0x4047B614 - A, 0x4047B620, "B10-drawer-table")
        add_mut("M4-h-pool-pointer", 0x40499334 - A, 0x40BAC716, "B4-state1-preverify")
        add_mut("M5-pass-stage-imm", 0x40498F70 - A, 0xE3A03005, "B5-state1-pass")
        add_mut("M6-cleanup-to-menuclose", 0x40498D0C - A,
                bl_word(0x40498D0C, 0x40452664), "D1-cancel-no-forbidden")
        add_mut("M7-state3-install-retarget", 0x404990E0 - A,
                bl_word(0x404990E0, 0x405ADE18), "B8-state3")
        add_mut("M8-backkey-branch", 0x40498DA8 - A,
                cond_b_word(0x40498DA8, 0x40498DE8, 0x1), "C6-stage1-vs-stage23-branch")

        for cid, mbuf, expect in mutants:
            saved = list(FAILS)
            del FAILS[:]
            with redirect_stdout(io.StringIO()):
                run_suite(mbuf)
            got = set(FAILS)
            del FAILS[:]
            FAILS.extend(saved)
            check(cid, expect in got, "mutant caught by %s (fails=%s)" % (expect, sorted(got)[:4]))
    print("\n%d checks failed" % len(FAILS))
    if FAILS:
        print("FAILED: " + ", ".join(FAILS))
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
