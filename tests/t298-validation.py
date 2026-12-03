#!/usr/bin/env python3
"""T-298 independent validation (validator's own reproduction).

Re-derives the load-bearing T-298 claims from the pinned bytes with its OWN
decoders and sweep trackers (shares only Capstone as decoder library with
scripts/disassembly/t298_kernel_low_census.py; does NOT import that script).

Method (deliberately different from the analyst's):
  * kernel code-band census = exhaustive LINEAR sweep at instruction steps
    over .text + .init.text (100% of bytes textually), forward constant
    tracker that drops ALL constants at ANY branch/call/cbz (stricter reset
    than the analyst's path-sensitive census), STM-family INCLUDED (the
    analyst's census omits stm*), 2-operand ADD/SUB folded (analyst folds 3-op
    only). Zero code hits must hold under this independent tracker.
  * A32 backstop = whole-Image ARM-mode linear sweep.
  * copy-call check = forward tracker recording memcpy/memset/memmove/
    __memzero/copy_page BL sites with constant r0 (own BL decoder).
  * VBAR check = raw word scan for the MCR p15 c12 encoding (own mask).
  * UPD check = A32 linear sweep over the UPD slice (own tracker),
    incl. block distinct-register counts and the 0x4006B1A4 RMW decode.
  * timing = direct word checks against the APP slice bytes.

Read-only, hash-pinned, in-memory decompression only. Deterministic output.
Exit 0 iff every check passes; 1 on check failure; 2 on input/tool failure.
"""
from __future__ import annotations

import hashlib
import struct
import sys
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
    from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC, ARM_REG_R0
except Exception as exc:  # pragma: no cover
    print("FATAL: capstone required: %s" % exc)
    raise SystemExit(2)

# ---- pinned inputs (validator re-verifies every hash itself) -------------
ZIMAGE_REL = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
ZIMAGE_SIZE = 2_084_976
ZIMAGE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
IMAGE_SIZE = 3_486_368
IMAGE_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
UPD_REL = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SIZE = 666_112
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SIZE = 14_910_464
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

BASE = 0x90008000
UPD_VA = 0x40000000
TEXT_LO, TEXT_HI = 0x90008000, 0x9021C000
INIT_LO, INIT_HI = 0x9031C2E0, 0x9032A02C
RODATA_LO, RODATA_HI = 0x9021C000, 0x902FF000
KSYM_N, KSYM_ADDR, KSYM_NAMES, KSYM_TOK, KSYM_TOKIDX = 31617, 0x232D40, 0x251B60, 0x2A9EA0, 0x2AA230
MEMCPY = 0x90118C20
COPY_FUNCS = {0x90118C20: "memcpy", 0x90119200: "memset", 0x90118EFC: "memmove",
              0x901192BC: "__memzero", 0x901173C0: "copy_page"}

CHECKS: list[tuple[str, bool, str]] = []


def ck(cid: str, cond: bool, detail: str = "") -> bool:
    CHECKS.append((cid, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + cid + ("  " + detail if detail else ""))
    return bool(cond)


def u16(blob: bytes, va: int, base: int) -> int:
    return struct.unpack_from("<H", blob, va - base)[0]


def u32(blob: bytes, va: int, base: int) -> int:
    return struct.unpack_from("<I", blob, va - base)[0]


def thumb_bl_target(blob: bytes, va: int, base: int) -> int:
    """Own Thumb BL (T1) decoder; cross-checked against Capstone below."""
    hw1, hw2 = u16(blob, va, base), u16(blob, va + 2, base)
    if (hw1 & 0xF800) != 0xF000:
        raise ValueError("not a Thumb BL")
    s = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    i1 = 1 ^ (j1 ^ s)
    i2 = 1 ^ (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if s:
        imm -= 1 << 25
    return (va + 4 + imm) & 0xFFFFFFFF


def kallsyms_dec(img: bytes) -> list[tuple[int, str]]:
    tok_index = [struct.unpack_from("<H", img, KSYM_TOKIDX + 2 * i)[0] for i in range(256)]
    tokens = []
    for idx in tok_index:
        start = KSYM_TOK + idx
        end = img.index(b"\0", start)
        tokens.append(img[start:end].decode("latin-1"))
    out = []
    off = KSYM_NAMES
    for i in range(KSYM_N):
        ln = img[off]
        off += 1
        chars = []
        skipped = False
        for _ in range(ln):
            for ch in tokens[img[off]]:
                if skipped:
                    chars.append(ch)
                else:
                    skipped = True
            off += 1
        out.append((struct.unpack_from("<I", img, KSYM_ADDR + 4 * i)[0], "".join(chars)))
    out.sort()
    return out


_MD = {CS_MODE_THUMB: Cs(CS_ARCH_ARM, CS_MODE_THUMB), CS_MODE_ARM: Cs(CS_ARCH_ARM, CS_MODE_ARM)}
for _m in _MD.values():
    _m.detail = True

# condition-code SUFFIXES (A32/Thumb cond branches appear as b<cond>/bl<cond>)
COND_SUF = {"eq", "ne", "hs", "cs", "lo", "cc", "mi", "pl",
            "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le"}


def sweep(blob, base, lo, hi, mode):
    """Linear constant tracker over [lo,hi). Returns (hits, calls).

    hits: stores (str*/stm* incl.) with ANY constant EA (caller filters;
    e.g. low [0,0x10000) for the kernel, system window for the UPD).
    calls: (site, funcname, r0) for BL to COPY_FUNCS with constant r0.
    All constants dropped at any branch/call/cbz/cbnz/ldm/pop-pc.
    """
    hits: list[tuple[int, str, str, int]] = []
    calls: list[tuple[int, str, int]] = []
    const: dict[int, int] = {}
    a = lo
    while a < hi:
        off = a - base
        if off < 0 or off >= len(blob):
            a += 2 if mode == CS_MODE_THUMB else 4
            const = {}
            continue
        ins = next(_MD[mode].disasm(blob[off:off + 4], a), None)
        if ins is None:
            const = {}
            a += 2 if mode == CS_MODE_THUMB else 4
            continue
        m = ins.mnemonic
        ops = ins.operands
        if (m.startswith("str") or m.startswith("stm")) and len(ops) >= 2 and ops[1].type == ARM_OP_MEM:
            mem = ops[1]
            b = mem.mem.base
            idx = mem.mem.index
            if b in const and (idx == 0 or idx in const):
                ea = (const[b] + mem.mem.disp + (const[idx] if idx else 0)) & 0xFFFFFFFF
                hits.append((a, m, ins.op_str, ea))
        # Any branch/call resets constants. In A32 mode Capstone emits
        # conditional branches as b<cond>/bl<cond> (e.g. bne/blne); cover
        # those explicitly so stale constants never survive them (this is
        # what made an earlier draft overcount UPD hits by 52).
        _is_branch = (m in ("b", "b.w", "bl", "bl.w", "blx", "bx", "cbz", "cbnz",
                            "tbb", "tbh", "svc", "bkpt", "udf", "eret")
                      or (m.startswith("b") and m[1:] in COND_SUF)
                      or (m.startswith("bl") and m[2:] in COND_SUF))
        if _is_branch:
            if m in ("bl", "bl.w") and ops and ops[0].type == ARM_OP_IMM:
                t = ops[0].imm & 0xFFFFFFFF
                if t in COPY_FUNCS and ARM_REG_R0 in const:
                    calls.append((a, COPY_FUNCS[t], const[ARM_REG_R0]))
            const = {}
            a += ins.size
            continue
        if m.startswith("ldm") or (m.startswith("pop") and "pc" in ins.op_str):
            const = {}
            a += ins.size
            continue
        setv = None
        modeled = False
        if m in ("mov", "movs", "mov.w") and len(ops) >= 2 and ops[0].type == ARM_OP_REG:
            modeled = True
            if ops[1].type == ARM_OP_IMM:
                setv = (ops[0].reg, ops[1].imm & 0xFFFFFFFF)
            elif ops[1].type == ARM_OP_REG and ops[1].reg in const:
                setv = (ops[0].reg, const[ops[1].reg])
            else:
                setv = (ops[0].reg, None)
        elif m == "movw" and len(ops) >= 2:
            modeled = True
            setv = (ops[0].reg, ops[1].imm & 0xFFFF)
        elif m == "movt" and len(ops) >= 2:
            modeled = True
            rd = ops[0].reg
            setv = (rd, ((ops[1].imm << 16) | (const[rd] & 0xFFFF))
                    if rd in const and const[rd] <= 0xFFFF else None)
        elif m in ("add", "adds", "add.w", "sub", "subs", "sub.w") and ops and ops[0].type == ARM_OP_REG:
            modeled = True
            rd = ops[0].reg
            v = None
            if len(ops) >= 3 and ops[1].type == ARM_OP_REG and ops[1].reg in const and ops[2].type == ARM_OP_IMM:
                v = (const[ops[1].reg] + (ops[2].imm if m.startswith("add") else -ops[2].imm)) & 0xFFFFFFFF
            elif len(ops) == 2 and ops[1].type == ARM_OP_IMM and const.get(rd) is not None:
                v = (const[rd] + (ops[1].imm if m.startswith("add") else -ops[1].imm)) & 0xFFFFFFFF
            setv = (rd, v)
        elif m in ("orr", "orrs", "orr.w") and len(ops) >= 3 and ops[0].type == ARM_OP_REG:
            modeled = True
            v = None
            if ops[1].type == ARM_OP_REG and ops[1].reg in const and ops[2].type == ARM_OP_IMM:
                v = (const[ops[1].reg] | ops[2].imm) & 0xFFFFFFFF
            setv = (ops[0].reg, v)
        elif m in ("ldr", "ldr.w") and len(ops) >= 2 and ops[0].type == ARM_OP_REG \
                and ops[1].type == ARM_OP_MEM and ops[1].mem.base == ARM_REG_PC:
            modeled = True
            pool = (((a + 4) & ~3) if mode == CS_MODE_THUMB else (a + 8)) + ops[1].mem.disp
            v = struct.unpack_from("<I", blob, pool - base)[0] if 0 <= pool - base <= len(blob) - 4 else None
            setv = (ops[0].reg, v)
        if modeled and setv is not None:
            rd, val = setv
            const.pop(rd, None)
            if val is not None:
                const[rd] = val
        elif ops and ops[0].type == ARM_OP_REG and not m.startswith(
                ("cmp", "tst", "teq", "cmn", "str", "stm", "push")):
            const.pop(ops[0].reg, None)
        a += ins.size
    return hits, calls


def main() -> int:
    # ---- V0: provenance ----------------------------------------------------
    zimage = (REPO / ZIMAGE_REL).read_bytes()
    ck("V0 zImage size", len(zimage) == ZIMAGE_SIZE, str(len(zimage)))
    ck("V0 zImage sha", hashlib.sha256(zimage).hexdigest() == ZIMAGE_SHA)
    upd = (REPO / UPD_REL).read_bytes()
    ck("V0 UPD size", len(upd) == UPD_SIZE, str(len(upd)))
    ck("V0 UPD sha", hashlib.sha256(upd).hexdigest() == UPD_SHA)
    app = (REPO / APP_REL).read_bytes()
    ck("V0 APP size", len(app) == APP_SIZE, str(len(app)))
    ck("V0 APP sha", hashlib.sha256(app).hexdigest() == APP_SHA)

    ck("V0 gzip magic at +0x3193", zimage[0x3193:0x3197] == b"\x1f\x8b\x08\x00")
    d = zlib.decompressobj(31)
    img = d.decompress(zimage[0x3193:])
    ck("V0 gzip EOF", d.eof)
    ck("V0 Image size", len(img) == IMAGE_SIZE, str(len(img)))
    ck("V0 Image sha", hashlib.sha256(img).hexdigest() == IMAGE_SHA)

    # ---- V1: identity / entry ----------------------------------------------
    ck("V1 entry E28F9001", u32(img, 0x90008000, BASE) == 0xE28F9001)
    ck("V1 entry E12FFF19", u32(img, 0x90008004, BASE) == 0xE12FFF19)
    ck("V1 thumb hw F007", u16(img, 0x90008008, BASE) == 0xF007)
    ck("V1 BL 0x90008064->0x90008088 (own decoder)",
       thumb_bl_target(img, 0x90008064, BASE) == 0x90008088)
    syms = kallsyms_dec(img)
    ck("V1 kallsyms 31617", len(syms) == KSYM_N, str(len(syms)))
    sym = {}
    for a, n in syms:
        sym.setdefault(n, a)
    ck("V1 stext", sym.get("stext") == 0x90008000)
    ck("V1 _etext", sym.get("_etext") == 0x9031B2B4, hex(sym.get("_etext", 0)))
    ck("V1 __create_page_tables", sym.get("__create_page_tables") == 0x90008088)
    ck("V1 vectors_page", sym.get("vectors_page") == 0x9035B4D0)
    ck("V1 copy-func addrs match kallsyms",
       sym.get("memcpy") == 0x90118C20 and sym.get("memset") == 0x90119200
       and sym.get("memmove") == 0x90118EFC and sym.get("__memzero") == 0x901192BC
       and sym.get("copy_page") == 0x901173C0)
    pa0 = b"".join(struct.pack("<I", w) for w in (
        0xEA00007E, 0xEA0000CD, 0xEA0000D0, 0xEA0000D7, 0xEA0000DA,
        0xEA0000DD, 0xEA0000DD, 0xE24EE004, 0xE88D4009, 0xE3A00007, 0xEA0000E1))
    ck("V1 44B PA-0 table absent", img.find(pa0) < 0)
    # __create_page_tables: r4=PHYS+0x4000; linear index 0x2400 (section 0x900)
    ck("V1 pg-table base words",
       u16(img, 0x90008088, BASE) == 0xF508 and u16(img, 0x9000808C, BASE) == 0xF5A4)
    ck("V1 linear-map index 0x2400",
       u16(img, 0x900080DA, BASE) == 0xF504 and u16(img, 0x900080DC, BASE) == 0x5010)

    # ---- V2: vector-install chain ------------------------------------------
    # early_trap_init: r4=r0; poison via r4; 3x memcpy to r4/r4+0x1000/r4+0xf60.
    ck("V2 etl ldr r3 pool", u16(img, 0x9031D916, BASE) == 0x4B15
       and u32(img, 0x9031D96C, BASE) == 0x9035B4C4)
    ck("V2 etl poison literal", u32(img, 0x9031D970, BASE) == 0xE7FDDEF1)
    ck("V2 etl mov r4,r0", u16(img, 0x9031D91C, BASE) == 0x4604)
    ck("V2 etl poison str r2,[r4,r3]", u16(img, 0x9031D922, BASE) == 0x50E2)
    ck("V2 etl memcpy BLs", thumb_bl_target(img, 0x9031D934, BASE) == MEMCPY
       and thumb_bl_target(img, 0x9031D942, BASE) == MEMCPY
       and thumb_bl_target(img, 0x9031D952, BASE) == MEMCPY)
    ck("V2 etl 2nd dest r4+0x1000",
       u16(img, 0x9031D93C, BASE) == 0xF504 and u16(img, 0x9031D93E, BASE) == 0x5080)
    ck("V2 etl trampoline [r4,#0xfe0]", u32(img, 0x9031D960, BASE) == 0x3FE0F8C4)
    # kuser copy: src 0x9031db40 len 0xa0 -> dest r4+0xf60 (inside [r4,r4+0x2000))
    ck("V2 etl kuser src/len",
       u32(img, 0x9031D984, BASE) == 0x9031DB40 and u32(img, 0x9031D988, BASE) == 0x9031DBE0)
    # paging_init: alloc 0x2000 -> early_trap_init -> map FFFF0000 / VA0 remap
    ck("V2 pg mov.w r0,#0x2000", u32(img, 0x9031ED3E, BASE) == 0x5000F44F)
    ck("V2 pg bl early_alloc_aligned",
       thumb_bl_target(img, 0x9031ED44, BASE) == 0x9031E358)
    ck("V2 pg bl early_trap_init", thumb_bl_target(img, 0x9031ED4A, BASE) == 0x9031D916)
    ck("V2 pg map FFFF0000 literal", u32(img, 0x9031EE48, BASE) == 0xFFFF0000)
    ck("V2 pg map FFFF1000 literal", u32(img, 0x9031EE4C, BASE) == 0xFFFF1000)
    ck("V2 pg create_mapping BLs",
       thumb_bl_target(img, 0x9031ED96, BASE) == 0x9031E3BC
       and thumb_bl_target(img, 0x9031EDB0, BASE) == 0x9031E3BC
       and thumb_bl_target(img, 0x9031EDCA, BASE) == 0x9031E3BC)
    ck("V2 pg SCTLR.V test (mrc; lsls #0x12; bmi)",
       u32(img, 0x9031ED9A, BASE) == 0x2F10EE11
       and u16(img, 0x9031ED9E, BASE) == 0x0492
       and u16(img, 0x9031EDA0, BASE) == 0xD408)
    ck("V2 pg low branch virtual=0/type=7/len=0x2000",
       u16(img, 0x9031EDA8, BASE) == 0x9504 and u16(img, 0x9031EDAC, BASE) == 0x2207
       and u32(img, 0x9031EDA4, BASE) == 0x5200F44F)
    ck("V2 pg pfn+1 second page", u16(img, 0x9031EDB8, BASE) == 0x3201)
    # early_alloc_aligned: __va via pv stub; __memzero call; returns VA ptr
    ck("V2 alloc __memzero call", thumb_bl_target(img, 0x9031E36A, BASE) == 0x901192BC)
    ck("V2 alloc moves r0=r4 before call",
       u16(img, 0x9031E366, BASE) == 0x4620)
    # __pv_table
    pv = [u32(img, a, BASE) for a in range(0x9032AC10, 0x9032B0C8, 4)]
    ck("V2 __pv_table 302 entries", len(pv) == 302, str(len(pv)))
    ck("V2 __pv_table has both stubs", 0x9031E360 in pv and 0x9031ED7C in pv)
    ck("V2 stub words",
       u32(img, 0x9031E360, BASE) == 0x4401F1A0 and u32(img, 0x9031ED7C, BASE) == 0x4801F108)
    ck("V2 stub mnemonics",
       next(_MD[CS_MODE_THUMB].disasm(img[0x9031E360 - BASE:0x9031E360 - BASE + 4], 0x9031E360)).mnemonic == "sub.w"
       and next(_MD[CS_MODE_THUMB].disasm(img[0x9031ED7C - BASE:0x9031ED7C - BASE + 4], 0x9031ED7C)).mnemonic == "add.w")

    # ---- V3: kernel census (own linear tracker) -----------------------------
    _t_all, t_calls = sweep(img, BASE, TEXT_LO, TEXT_HI, CS_MODE_THUMB)
    _i_all, i_calls = sweep(img, BASE, INIT_LO, INIT_HI, CS_MODE_THUMB)
    t_hits = [h for h in _t_all if h[3] < 0x10000]
    i_hits = [h for h in _i_all if h[3] < 0x10000]
    ck("V3 .text linear hits == 6 known pools",
       sorted(h[0] for h in t_hits) == [0x9001E76A, 0x900C81EC, 0x900D9EE0,
                                        0x900DBBAC, 0x900DD2BC, 0x90100B72],
       ",".join(hex(h[0]) for h in t_hits))
    ck("V3 .init.text linear hits == 0", not i_hits, str(len(i_hits)))
    ck("V3 no STM low hits (stm-inclusive sweep)", all(not h[1].startswith("stm") for h in t_hits + i_hits))
    low_calls = [c for c in (t_calls + i_calls) if c[2] < 0x10000]
    ck("V3 copy calls recorded (r0 const)", len(t_calls + i_calls) > 0, str(len(t_calls + i_calls)))
    ck("V3 no copy call with low constant dest", not low_calls,
       ",".join(f"{hex(c[0])}:{c[1]}:{hex(c[2])}" for c in low_calls[:6]))
    _a_all, _ = sweep(img, BASE, BASE, BASE + len(img), CS_MODE_ARM)
    a_hits = [h for h in _a_all if h[3] < 0x10000]
    ck("V3 A32 whole-Image low hits == 1 in .rodata",
       len(a_hits) == 1 and a_hits[0][0] == 0x9022AF34
       and RODATA_LO <= a_hits[0][0] < RODATA_HI,
       ",".join(hex(h[0]) for h in a_hits))
    vbar = []
    for off in range(0, len(img) - 3, 2):
        w = struct.unpack_from("<I", img, off)[0]
        if (w >> 28) != 0xF and (w & 0x0FFF0FFF) in (0x0E0C0F10, 0x0E0C0F30):
            vbar.append(BASE + off)
    ck("V3 no VBAR/MVBAR write in Image", not vbar, ",".join(hex(a) for a in vbar[:5]))

    # ---- V4: UPD census + RMW -----------------------------------------------
    u_hits, _ = sweep(upd, UPD_VA, UPD_VA, UPD_VA + len(upd), CS_MODE_ARM)
    u_low = [h for h in u_hits if h[3] < 0x10000]
    u_sys_sites = [h for h in u_hits if 0x10000000 <= h[3] < 0x11000000]
    u_sys_regs = set(h[3] for h in u_sys_sites)
    ck("V4 UPD 0 low stores", not u_low, ",".join(hex(h[0]) for h in u_low[:5]))
    ck("V4 UPD system-window sites == 765", len(u_sys_sites) == 765, str(len(u_sys_sites)))
    ck("V4 UPD distinct registers == 432", len(u_sys_regs) == 432, str(len(u_sys_regs)))
    ck("V4 UPD no write to 0x10000100",
       not [h for h in u_hits if h[3] == 0x10000100])
    def ndist(lo, hi):
        return len([e for e in u_sys_regs if lo <= e < hi])
    ck("V4 UPD block distinct counts",
       ndist(0x10000000, 0x10000400) == 95 and ndist(0x10004000, 0x10004800) == 116
       and ndist(0x10401000, 0x10402000) == 97,
       f"glob={ndist(0x10000000, 0x10000400)} storage={ndist(0x10004000, 0x10004800)}")
    # RMW at 0x4006B1A4 (own decode)
    ck("V4 RMW literal 0x10004000", u32(upd, 0x4006B1C4, UPD_VA) == 0x10004000)
    ck("V4 RMW ldrh/strh words",
       u32(upd, 0x4006B1AC, UPD_VA) == 0xE1D325B4 and u32(upd, 0x4006B1BC, UPD_VA) == 0xE1C325B4)
    ck("V4 RMW and/bic/orr words (validator-read)",
       u32(upd, 0x4006B1B0, UPD_VA) == 0xE0010000 and u32(upd, 0x4006B1B4, UPD_VA) == 0xE1C22001
       and u32(upd, 0x4006B1B8, UPD_VA) == 0xE1822000)
    def bl_arm_target(w, va):
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return (va + 8 + (imm << 2)) & 0xFFFFFFFF
    ck("V4 RMW callers + masks",
       bl_arm_target(u32(upd, 0x4000FA2C, UPD_VA), 0x4000FA2C) == 0x4006B1A4
       and u32(upd, 0x4000FA28, UPD_VA) == 0xE3A01070
       and bl_arm_target(u32(upd, 0x4000FB3C, UPD_VA), 0x4000FB3C) == 0x4006B1A4
       and u32(upd, 0x4000FB38, UPD_VA) == 0xE3A01082)
    ck("V4 boot roots",
       u32(upd, 0x4000F270, UPD_VA) == 0xE92D4FF0 and u32(upd, 0x4000FC70, UPD_VA) == 0xE92D4070
       and u32(upd, 0x4000F278, UPD_VA) == 0x03A01101)

    # ---- V5: timing anchors (APP bytes) --------------------------------------
    ck("V5 T5 clear bl 0x40003B34->0x40001840",
       bl_arm_target(u32(app, 0x40003B34, UPD_VA), 0x40003B34) == 0x40001840)
    ck("V5 clear helper literal 0x3F004000", u32(app, 0x40001868, UPD_VA) == 0x3F004000)
    ck("V5 scheduler handoff b 0x40003B48->0x4001F8CC",
       bl_arm_target(u32(app, 0x40003B48, UPD_VA), 0x40003B48) == 0x4001F8CC)
    ck("V5 veneer b 0x4001F8D4->0x40049D88",
       bl_arm_target(u32(app, 0x4001F8D4, UPD_VA), 0x4001F8D4) == 0x40049D88)
    ck("V5 builder movw 0x5615", u32(app, 0x400010A4, UPD_VA) == 0xE3051615)
    ck("V5 CPU1 entry push", u32(app, 0x4000148C, UPD_VA) == 0xE92D45F0)
    ck("V5 CPU1 blx r6", u32(app, 0x40001758, UPD_VA) == 0xE12FFF36)
    ck("V5 CPU1 base+0x8000", u32(app, 0x400016C8, UPD_VA) == 0xE2866902)

    # ---- V6: controls (proving the validator's own checks can fire) -----------
    # (a) planted Thumb low store must be found by sweep()
    planted = bytes.fromhex("40f20040" "0121" "0160")  # movw r0,#0x400; str r1,[r0]
    _ph_all, _ = sweep(planted, 0x1000, 0x1000, 0x1000 + len(planted), CS_MODE_THUMB)
    ph = [h for h in _ph_all if h[3] < 0x10000]
    ck("V6 control: planted low store found",
       [(h[3], h[1]) for h in ph] == [(0x400, "str")], str(ph))
    # (b) planted copy call with low dest must be recorded.
    # The synthetic buffer sits NEAR memcpy (Thumb BL reaches only +-16MB,
    # so a buffer at 0x1000 cannot call 0x90118C20): movw r0,#0x400 ;
    # bl <memcpy> ; bx lr at base 0x90118000.
    cbase = 0x90118000
    bl_at = cbase + 4
    boff = MEMCPY - (bl_at + 4)
    # Thumb BL encode: offset must be even, in [-2^24, 2^24)
    s = (boff >> 24) & 1
    imm = boff & 0x1FFFFFF
    imm11 = (imm >> 1) & 0x7FF
    imm10 = (imm >> 12) & 0x3FF
    j1 = 1 ^ (s ^ ((imm >> 23) & 1))
    j2 = 1 ^ (s ^ ((imm >> 22) & 1))
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | imm11
    ctrl = bytes.fromhex("40f20040") + struct.pack("<HH", hw1, hw2) + bytes.fromhex("7047")
    # encoder sanity: own decoder must invert the encoding on the synthetic buffer
    ck("V6 control: planted BL encoding decodes to memcpy",
       thumb_bl_target(ctrl, cbase + 4, cbase) == MEMCPY)
    _, cc = sweep(ctrl, cbase, cbase, cbase + len(ctrl), CS_MODE_THUMB)
    ck("V6 control: planted low copy dest recorded",
       any(c[2] == 0x400 for c in cc), str(cc))
    # (c) VBAR mask control: planted word 0xEE0C0F10 must match the mask
    ck("V6 control: VBAR mask fires on control word",
       (0xEE0C0F10 & 0x0FFF0FFF) in (0x0E0C0F10, 0x0E0C0F30))
    # (d) high store must NOT be reported as low (movw/movt 0x40004000)
    high = bytes.fromhex("40f20040" "c0f20040" "0121" "0160")
    _hh_all, _ = sweep(high, 0x1000, 0x1000, 0x1000 + len(high), CS_MODE_THUMB)
    ck("V6 control: high store not reported as low",
       not [h for h in _hh_all if h[3] < 0x10000], str(_hh_all))

    failed = [c for c in CHECKS if not c[1]]
    print()
    print(f"SUMMARY checks={len(CHECKS)} failed={len(failed)}")
    return 0 if not failed else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except FileNotFoundError as exc:
        print(f"FAIL missing input: {exc}")
        sys.exit(2)
