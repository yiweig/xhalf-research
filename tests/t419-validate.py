#!/usr/bin/env python3
"""T-419 independent validation — own decoders, no import of the author's script.

Validates T-419 (disassembly-analyst, commit de3a56d) claims B1..B7 from the
held bytes.  Read-only, deterministic; exits non-zero on any failed check.

  python3 tests/t419-validate.py              # baseline checks
  python3 tests/t419-validate.py --self-test  # baseline + address/base mutants
  python3 tests/t419-validate.py --author-mutant-audit
"""
from __future__ import annotations

import bisect
import hashlib
import json
import re
import struct
import sys
import zlib
from array import array
from collections import Counter
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

ROOT = Path(__file__).resolve().parents[1]
P_APP = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
P_UPD = ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
P_PA0 = ROOT / "firmware/extracted/pa0-page-composed-2026-12-05.bin"
P_ZIMAGE = ROOT / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
P_ROOTFS = ROOT / "firmware/extracted/2.00/linux-rootfs.unpacked"
P_L1MAP = ROOT / "research/captures/l1-map-complete.json"

SHA_APP = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
SIZE_APP = 14910464
SHA_UPD = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
SIZE_UPD = 666112
SHA_PA0 = "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"
SIZE_PA0 = 65536
SHA_ZIMAGE = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
SIZE_ZIMAGE = 2084976
GZIP_OFF = 0x3193
SHA_IMAGE = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
SIZE_IMAGE = 3486368
IMG_BASE = 0x90008000
SHA_L1MAP = "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"

APP_BASE = 0x40000000
TARGET_RANGES = ((0x10400000, 0x10400100), (0xF0400000, 0xF0400100))


def sha256(d: bytes) -> str:
    return hashlib.sha256(d).hexdigest()


def u32(d, off: int) -> int:
    return struct.unpack_from("<I", d, off)[0]


def u16(d, off: int) -> int:
    return struct.unpack_from("<H", d, off)[0]


def in_target(v: int) -> bool:
    return any(lo <= v < hi for lo, hi in TARGET_RANGES)


# ---- own A32 decoders (independent of t419 script; cross-checked vs Capstone) ----
def branch_target(word: int, va: int) -> int:
    imm24 = word & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    return (va + 8 + (imm24 << 2)) & 0xFFFFFFFF


def rot_imm(word: int) -> int:
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    if rot == 0:
        return imm8
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF


def dp_imm(word: int):
    if (word >> 28) == 0xF or ((word >> 25) & 7) != 1:
        return None
    op = (word >> 21) & 0xF
    return op, (word >> 16) & 0xF, (word >> 12) & 0xF, rot_imm(word)


def mem_imm(word: int):
    # P=1, W=0 single data transfer
    if (word >> 28) == 0xF or ((word >> 26) & 3) != 1 or ((word >> 25) & 1):
        return None
    p, u, b, w, l = (word >> 24) & 1, (word >> 23) & 1, (word >> 22) & 1, (word >> 21) & 1, (word >> 20) & 1
    if not p or w:
        return None
    imm = word & 0xFFF
    if not u:
        imm = -imm
    return (word >> 16) & 0xF, (word >> 12) & 0xF, imm, l, b


def ldr_lit(word: int, va: int):
    if (word >> 28) == 0xF or ((word >> 26) & 3) != 1:
        return None
    if (word >> 25) & 1 or not ((word >> 24) & 1) or ((word >> 22) & 1):
        return None
    if (word >> 21) & 1 or not ((word >> 20) & 1) or ((word >> 16) & 0xF) != 0xF:
        return None
    imm = word & 0xFFF
    return (word >> 12) & 0xF, va + 8 + (imm if (word >> 23) & 1 else -imm)


def mov16(word: int):
    if (word >> 28) == 0xF or ((word >> 24) & 0xF) != 0x3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return ("movw" if op == 0 else "movt"), (word >> 12) & 0xF, imm16


def thumb_mov16(hw0: int, hw1: int):
    """Thumb-2 MOVW/MOVT T3/T4: hw0=11110 i 10 0X00 imm4, hw1=0 imm3 Rd imm8.
    MOVW: X=0 (0100); MOVT: X=1 (1100). imm16 = imm4:i:imm3:imm8."""
    if (hw0 >> 11) != 0x1E:  # 11110
        return None
    if (hw1 >> 15) != 0:
        return None
    if ((hw0 >> 8) & 3) != 0b10:
        return None
    sub = (hw0 >> 4) & 0xF
    if sub not in (0b0100, 0b1100):
        return None
    imm16 = (((hw0 & 0xF) << 12) | (((hw0 >> 10) & 1) << 11)
             | (((hw1 >> 12) & 7) << 8) | (hw1 & 0xFF))
    return ("movw" if sub == 0b0100 else "movt"), (hw1 >> 8) & 0xF, imm16


def u32_array(data):
    a = array("I")
    n = len(data) - (len(data) % 4)
    a.frombytes(bytes(data[:n]))
    if sys.byteorder != "little":
        a.byteswap()
    return a


# ---- checks harness ----
class Checks:
    def __init__(self):
        self.results = {}
        self.logs = []

    def check(self, cid: str, ok: bool, detail: str = ""):
        prev = self.results.get(cid)
        if prev is None:
            self.results[cid] = (bool(ok), detail)
        elif not ok:
            self.results[cid] = (False, (prev[1] + "; " if prev[1] else "") + detail)

    def eq(self, cid, got, want, detail: str = ""):
        ok = got == want
        self.check(cid, ok, detail if ok else f"{detail} got={got!r} want={want!r}".strip())

    def true(self, cid, ok: bool, detail: str = ""):
        self.check(cid, bool(ok), detail)

    def note(self, cid, detail: str):
        self.logs.append((cid, detail))


class Inputs:
    def __init__(self):
        self.app = bytearray(P_APP.read_bytes())
        self.upd = bytearray(P_UPD.read_bytes())
        self.pa0 = bytearray(P_PA0.read_bytes())
        zd = P_ZIMAGE.read_bytes()
        img = zlib.decompressobj(31).decompress(zd[GZIP_OFF:])
        self.image = bytearray(img)
        self.zd = zd
        self.l1 = json.loads(P_L1MAP.read_text())
        self.rootfs_map = None
        self.rootfs = None

    def copy_core(self):
        n = object.__new__(Inputs)
        n.app = bytearray(self.app)
        n.upd = bytearray(self.upd)
        n.pa0 = bytearray(self.pa0)
        n.image = bytearray(self.image)
        n.zd = self.zd
        n.l1 = dict(self.l1)
        n.rootfs_map = self.rootfs_map
        n.rootfs = self.rootfs
        return n


def w_app(inp: Inputs, va: int) -> int:
    return u32(inp.app, va - APP_BASE)


def capstone_a32(app: bytes, lo: int, hi: int):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    return list(md.disasm(app[lo - APP_BASE:hi - APP_BASE], lo))


# ---- rootfs helpers (own ELF parser) ----
def parse_elf_sections(data: bytes, start: int):
    if data[start:start + 4] != b"\x7fELF" or data[start + 4] != 1 or data[start + 5] != 1:
        return None
    if start + 52 > len(data):
        return None
    e_shoff = u32(data, start + 0x20)
    e_shentsize = u16(data, start + 0x2E)
    e_shnum = u16(data, start + 0x30)
    e_shstrndx = u16(data, start + 0x32)
    if not e_shoff or not e_shnum or e_shentsize < 40:
        return None
    shstr_pos = start + e_shoff + e_shstrndx * e_shentsize
    if shstr_pos + 40 > len(data):
        return None
    shstr = u32(data, shstr_pos + 0x10)
    if shstr >= len(data):
        return None
    out = []
    for i in range(e_shnum):
        sh = start + e_shoff + i * e_shentsize
        if sh + 40 > len(data):
            continue
        nm, typ, flags, addr, off, size = struct.unpack_from("<IIIIII", data, sh)
        if off + size > len(data) or typ == 8 or size == 0:
            continue
        end = data.find(b"\x00", shstr + nm)
        if end < 0:
            end = min(len(data), shstr + nm + 32)
        name = data[shstr + nm:end].decode("latin1", "replace")
        out.append((name, typ, flags, addr, off, size))
    return out


def rootfs_scan(file_bytes_map):
    files = sorted(file_bytes_map, key=lambda k: k)
    total_bytes = sum(len(file_bytes_map[k]) for k in files)
    man = hashlib.sha256()
    for rel in files:
        d = file_bytes_map[rel]
        man.update(f"{rel}\t{len(d)}\t{sha256(d)}\n".encode())
    n_elf0 = sum(1 for d in file_bytes_map.values() if d[:4] == b"\x7fELF")
    n_elf_any = sum(1 for d in file_bytes_map.values() if b"\x7fELF" in d)
    elf_headers = 0
    exec_sections = 0
    exec_bytes = 0
    raw_hits = []
    a32_pairs = []
    thumb_pairs = []
    for rel in files:
        d = file_bytes_map[rel]
        secs = []
        for m in re.finditer(b"\x7fELF", d):
            s = m.start()
            parsed = parse_elf_sections(d, s)
            if parsed is not None:
                elf_headers += 1
                for name, typ, flags, addr, off, size in parsed:
                    secs.append((off, off + size, name, flags, addr))
                    if flags & 4:
                        exec_sections += 1
                        exec_bytes += size
        for j in range(0, len(d) - 3, 4):
            w = u32(d, j)
            if not in_target(w):
                continue
            holders = [x for x in secs if x[0] <= j < x[1]]
            if not holders:
                cat = "outside_parsed_sections"
            elif any(x[3] & 4 for x in holders):
                cat = "exec_section"
            else:
                cat = "data_section"
            raw_hits.append((rel, j, w, cat, tuple((x[2], x[3]) for x in holders)))
        for off, end, name, flags, addr in secs:
            if not (flags & 4):
                continue
            low = {}
            for j in range(off, end - 3, 4):
                mv = mov16(u32(d, j))
                if mv and mv[0] == "movw" and (0 <= mv[2] <= 0xFF or mv[2] == 0x8C2C):
                    low.setdefault(mv[1], []).append((addr + (j - off), mv[2]))
                elif mv and mv[0] == "movt" and (mv[2] in (0x1040, 0xF040) or mv[2] == 0x40E4):
                    for wa, lw in low.get(mv[1], []):
                        if abs(wa - (addr + (j - off))) <= 16:
                            val = (mv[2] << 16) | lw
                            if in_target(val) or val == 0x40E48C2C:
                                a32_pairs.append((rel, name, hex(wa), hex(addr + (j - off)), hex(val)))
            # Thumb-2 MOVW/MOVT pairs in exec sections (validator's extension)
            tlow = {}
            for j in range(off, end - 3, 2):
                mv = thumb_mov16(u16(d, j), u16(d, j + 2))
                if mv and mv[0] == "movw" and (0 <= mv[2] <= 0xFF or mv[2] == 0x8C2C):
                    tlow.setdefault(mv[1], []).append((addr + (j - off), mv[2]))
                elif mv and mv[0] == "movt" and (mv[2] in (0x1040, 0xF040) or mv[2] == 0x40E4):
                    for wa, lw in tlow.get(mv[1], []):
                        if abs(wa - (addr + (j - off))) <= 16:
                            val = (mv[2] << 16) | lw
                            if in_target(val) or val == 0x40E48C2C:
                                thumb_pairs.append((rel, name, hex(wa), hex(addr + (j - off)), hex(val)))
    literal_hits = {}
    for val in (0x40E48C2C, 0x40E48D20, 0x5FC041B0):
        pat = struct.pack("<I", val)
        literal_hits[hex(val)] = sum(file_bytes_map[rel].count(pat) for rel in files)
    return {
        "files": len(files), "bytes": total_bytes, "manifest_sha": man.hexdigest(),
        "gate_hits": literal_hits["0x40e48c2c"], "literal_hits": literal_hits,
        "n_elf0": n_elf0, "n_elf_any": n_elf_any, "elf_headers": elf_headers,
        "exec_sections": exec_sections, "exec_bytes": exec_bytes,
        "raw_hits": raw_hits, "a32_pairs": a32_pairs, "thumb_pairs": thumb_pairs,
    }


def load_rootfs_map():
    files = sorted([p for p in P_ROOTFS.rglob("*") if p.is_file() and not p.is_symlink()],
                   key=lambda p: str(p.relative_to(P_ROOTFS)))
    return {str(p.relative_to(P_ROOTFS)): p.read_bytes() for p in files}


# ---- kallsyms (own parser) ----
KSYM_N = 31617
KSYM_ADDR, KSYM_NAMES, KSYM_TOK, KSYM_TOKIDX = 0x232D40, 0x251B60, 0x2A9EA0, 0x2AA230


def decode_kallsyms(img):
    tokidx = [u16(img, KSYM_TOKIDX + 2 * i) for i in range(256)]
    toks = []
    for idx in tokidx:
        s = KSYM_TOK + idx
        toks.append(img[s:img.index(b"\x00", s)].decode("latin1"))
    syms = []
    off = KSYM_NAMES
    for i in range(KSYM_N):
        ln = img[off]
        off += 1
        chars = []
        skipped = False
        for _ in range(ln):
            for ch in toks[img[off]]:
                if skipped:
                    chars.append(ch)
                else:
                    skipped = True
            off += 1
        syms.append((u32(img, KSYM_ADDR + 4 * i), "".join(chars)))
    syms.sort()
    return syms


def kernel_thumb_pairs(img):
    """Hand Thumb-2 MOVW/MOVT pair scan over the whole Image at every 2-byte offset."""
    pairs = []
    low = {}
    n = len(img)
    for j in range(0, n - 3, 2):
        mv = thumb_mov16(u16(img, j), u16(img, j + 2))
        if not mv:
            continue
        va = IMG_BASE + j
        if mv[0] == "movw" and (0 <= mv[2] <= 0xFF or mv[2] == 0x8C2C):
            low.setdefault(mv[1], []).append((va, mv[2]))
        elif mv[0] == "movt" and (mv[2] in (0x1040, 0xF040) or mv[2] == 0x40E4):
            for wa, lw in low.get(mv[1], []):
                if abs(wa - va) <= 32:
                    val = (mv[2] << 16) | lw
                    if in_target(val) or val == 0x40E48C2C:
                        pairs.append((hex(wa), hex(va), hex(val)))
    return pairs


def kernel_scan(img, syms):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    end = IMG_BASE + len(img)
    addrs = [s[0] for s in syms]
    raw_hits = []
    for off in range(0, len(img) - 3, 4):
        w = u32(img, off)
        if in_target(w):
            raw_hits.append((IMG_BASE + off, w))
    classified = []
    for va, w in raw_hits:
        i = bisect.bisect_right(addrs, va) - 1
        sva, name = syms[i]
        start = sva & ~1
        stop = min(va - start + 16, 0x8000)
        ins = list(md.disasm(bytes(img[start - IMG_BASE:start - IMG_BASE + stop]), start))
        covered = any(x.address < va + 4 and x.address + x.size > va for x in ins)
        if name == "pc2":
            classified.append((va, w, "data_table_symbol_pc2", name))
        elif covered:
            classified.append((va, w, "instruction_byte_overlap", name))
        else:
            classified.append((va, w, "UNCLASSIFIED", name))
    imm_hits = []
    lit_hits = []
    for idx, (addr, name) in enumerate(syms):
        if not (IMG_BASE <= addr < end):
            continue
        start = addr & ~1
        stop = (syms[idx + 1][0] & ~1) if idx + 1 < len(syms) else end
        if stop <= start:
            stop = start + 0x200
        stop = min(stop, end, start + 0x8000)
        for ins in md.disasm(bytes(img[start - IMG_BASE:stop - IMG_BASE]), start):
            if ins.address < start or ins.address >= stop:
                continue
            for tok in ins.op_str.replace(",", " ").split():
                if tok.startswith("#0x"):
                    try:
                        val = int(tok[1:], 16)
                    except ValueError:
                        continue
                    if in_target(val):
                        imm_hits.append((ins.address, name, ins.mnemonic, ins.op_str))
                elif tok.startswith("#-0x"):
                    try:
                        val = int(tok[1:], 16) & 0xFFFFFFFF
                    except ValueError:
                        continue
                    if in_target(val):
                        imm_hits.append((ins.address, name, ins.mnemonic, ins.op_str))
            if ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
                m = re.search(r"#(0x[0-9a-f]+)", ins.op_str)
                if m:
                    tgt = ((ins.address + 4) & ~3) + int(m.group(1), 16)
                    if IMG_BASE <= tgt <= IMG_BASE + len(img) - 4:
                        w = u32(img, tgt - IMG_BASE)
                        if in_target(w):
                            lit_hits.append((ins.address, name, ins.op_str, w))
    return {"raw": raw_hits, "classified": classified, "imm_hits": imm_hits, "lit_hits": lit_hits}


# ---- A32 census helpers ----
def scan_a32_chain(data, base):
    """Own DP-imm chain scanner: MOV-immediate target base + ORR + mem access."""
    cands, win, other = [], [], []
    for off in range(0, len(data) - 3, 4):
        w = u32(data, off)
        d = dp_imm(w)
        if not d:
            continue
        op, rn, rd, imm = d
        if op not in (13, 12, 4, 2) or not in_target(imm):
            continue
        va = base + off
        cur = imm if (op == 13 and rn == 0) else None
        cands.append((va, op, rn, rd, imm))
        for k in range(1, 4):
            o2 = off + 4 * k
            if o2 + 4 > len(data):
                break
            w2 = u32(data, o2)
            m = mem_imm(w2)
            if m:
                brn, rt, immoff, l, b = m
                if brn == rd and cur is not None:
                    eff = (cur + immoff) & 0xFFFFFFFF
                    rec = (va, cur, base + o2, "load" if l else "store", eff, b)
                    if in_target(eff):
                        win.append(rec)
                    else:
                        other.append(rec)
            d2 = dp_imm(w2)
            if d2:
                op2, rn2, rd2, imm2 = d2
                if rd2 == rd:
                    if op2 == 12 and rn2 == rd and cur is not None:
                        cur |= imm2
                    else:
                        cur = None
            elif ((w2 >> 12) & 0xF) == rd and (w2 >> 28) != 0xF:
                cur = None
    return cands, win, other


def scan_mov16_pairs(data, base, label):
    """All A32 MOVW/MOVT pairs (same Rd, <=4 words apart) building a target/gate value."""
    pairs = []
    low = {}
    arr = u32_array(data)
    for i, w in enumerate(arr):
        mv = mov16(w)
        if mv and mv[0] == "movw" and (0 <= mv[2] <= 0xFF or mv[2] == 0x8C2C):
            low.setdefault(mv[1], []).append((i, mv[2]))
    for i, w in enumerate(arr):
        mv = mov16(w)
        if mv and mv[0] == "movt" and (mv[2] in (0x1040, 0xF040) or mv[2] == 0x40E4):
            for j, lw in low.get(mv[1], []):
                if abs(i - j) <= 4:
                    val = (mv[2] << 16) | lw
                    if in_target(val) or val == 0x40E48C2C:
                        pairs.append((label, hex(base + 4 * j), hex(base + 4 * i), hex(val)))
    return pairs


def all_direct_callers(data, base):
    out = {}
    arr = u32_array(data)
    for i, x in enumerate(arr):
        if ((x >> 24) & 0xF) in (0xA, 0xB) and ((x >> 28) & 0xF) != 0xF:
            out.setdefault(branch_target(x, base + 4 * i), []).append(base + 4 * i)
    return out


def l1_decode_section(desc):
    if (desc & 3) not in (2, 3):
        return None
    base = desc & 0xFFF00000
    ap = ((desc >> 15) & 1) << 2 | ((desc >> 10) & 3)
    ap2_1 = (((desc >> 15) & 1) << 1) | ((desc >> 11) & 1)  # AFE=1 AP[2:1] = {bit15, bit11}
    ap0 = (desc >> 10) & 1  # access flag under AFE=1
    return {
        "base": base, "ap": ap, "ap2_1": ap2_1, "ap0": ap0,
        "xn": (desc >> 4) & 1, "pxn": desc & 1 if (desc & 3) == 3 else 0,
        "domain": (desc >> 5) & 0xF, "tex": (desc >> 12) & 7,
        "c": (desc >> 3) & 1, "b": (desc >> 2) & 1, "s": (desc >> 16) & 1,
        "type": desc & 3,
    }


# ============================================================ B1
def checks_b1(inp: Inputs, chk: Checks):
    chk.eq("B1-01", (len(inp.app), sha256(inp.app)), (SIZE_APP, SHA_APP), "APP provenance")
    chk.eq("B1-01", (len(inp.upd), sha256(inp.upd)), (SIZE_UPD, SHA_UPD), "UPD provenance")
    chk.eq("B1-01", (len(inp.pa0), sha256(inp.pa0)), (SIZE_PA0, SHA_PA0), "PA0 provenance")
    chk.eq("B1-01", (len(inp.zd), sha256(inp.zd)), (SIZE_ZIMAGE, SHA_ZIMAGE), "zImage provenance")
    chk.eq("B1-01", (len(inp.image), sha256(inp.image)), (SIZE_IMAGE, SHA_IMAGE), "Image provenance")
    chk.eq("B1-01", sha256(P_L1MAP.read_bytes()), SHA_L1MAP, "L1 map provenance")

    for name, data in (("APP", inp.app), ("UPD", inp.upd), ("PA0", inp.pa0)):
        hits = [(i, w) for i, w in enumerate(u32_array(data)) if in_target(w)]
        chk.eq("B1-02", len(hits), 0, f"{name} aligned target-range words")

    app_c, app_win, app_other = scan_a32_chain(inp.app, APP_BASE)
    chk.eq("B1-03", w_app(inp, 0x40000F84), 0xE3A03541, "APP mov r3,#0x10400000")
    chk.eq("B1-03", w_app(inp, 0x40000F88), 0xE3833A01, "APP orr r3,#0x1000")
    chk.eq("B1-03", w_app(inp, 0x40000F8C), 0xE5D31D18, "APP ldrb [r3,#0xd18]")
    chk.eq("B1-03", len(app_win), 0, f"APP window accesses {app_win}")
    chk.true("B1-03", any(r[1] == 0x10401000 and r[3] == "load" and r[4] == 0x10401D18 for r in app_other),
             f"APP GIC read 0x10401D18 {app_other}")
    chk.note("B1-03", f"APP DP-imm candidates={len(app_c)} other={app_other}")

    upd_c, upd_win, upd_other = scan_a32_chain(inp.upd, APP_BASE)
    chk.eq("B1-03", u32(inp.upd, 0x208), 0xE3A03541, "UPD mov r3,#0x10400000")
    chk.eq("B1-03", u32(inp.upd, 0x20C), 0xE3833A01, "UPD orr r3,#0x1000")
    chk.eq("B1-03", u32(inp.upd, 0x210), 0xE5D31D18, "UPD ldrb [r3,#0xd18]")
    chk.eq("B1-03", len(upd_win), 0, f"UPD window accesses {upd_win}")
    chk.true("B1-03", any(r[1] == 0x10401000 and r[3] == "load" and r[4] == 0x10401D18 for r in upd_other),
             f"UPD GIC read 0x10401D18 {upd_other}")
    chk.eq("B1-03", len(scan_a32_chain(inp.pa0, 0)[1]), 0, "PA0 window accesses")

    # Validator's addition: A32 MOVW/MOVT pairs building a window/gate value (author did not scan APP/UPD/PA0 for these).
    pairs = []
    pairs += scan_mov16_pairs(inp.app, APP_BASE, "APP")
    pairs += scan_mov16_pairs(inp.upd, APP_BASE, "UPD")
    pairs += scan_mov16_pairs(inp.pa0, 0, "PA0")
    pairs += scan_mov16_pairs(inp.image, IMG_BASE, "Image")
    chk.eq("B1-04", pairs, [], "A32 MOVW/MOVT pairs constructing SCU-window/gate in APP/UPD/PA0/Image")

    syms = decode_kallsyms(inp.image)
    chk.eq("B1-05", len(syms), KSYM_N, "kallsyms symbol count")
    k = kernel_scan(inp.image, syms)
    expected = [
        (0x900FD6B4, 0xF0400001), (0x901071E8, 0xF0400001), (0x90107414, 0xF0400001),
        (0x9010DBF8, 0xF04000CF), (0x9010F4C4, 0xF0400003), (0x90206148, 0xF0400031),
        (0x90228A18, 0x10400000), (0x90228E18, 0x10400002), (0x90328010, 0xF0400058),
    ]
    chk.eq("B1-05", k["raw"], expected, "Image aligned raw hits")
    cls = {(va, w): cat for va, w, cat, _ in k["classified"]}
    chk.eq("B1-05", cls[(0x90228A18, 0x10400000)], "data_table_symbol_pc2", "pc2 hit")
    chk.eq("B1-05", cls[(0x90228E18, 0x10400002)], "data_table_symbol_pc2", "pc2 hit2")
    chk.true("B1-05", all(cat == "instruction_byte_overlap" for (va, w, cat, _) in k["classified"]
                          if va not in (0x90228A18, 0x90228E18)), f"kernel other hits {k['classified']}")
    chk.eq("B1-05", k["imm_hits"], [], "kernel symbol-stream immediate hits")
    chk.eq("B1-05", k["lit_hits"], [], "kernel symbol-stream literal hits")
    # Validator's addition: whole-Image Thumb MOVW/MOVT pair scan at every 2-byte offset.
    tp = kernel_thumb_pairs(inp.image)
    chk.eq("B1-06", tp, [], "whole-Image Thumb MOVW/MOVT pairs constructing window/gate")
    chk.note("B1-06", f"thumb pairs={tp}")

    rs = inp.rootfs
    chk.eq("B1-07", (rs["files"], rs["bytes"]), (594, 22584848), "rootfs files/bytes")
    chk.eq("B1-07", rs["manifest_sha"], "5ab10356a5a844aa4faebb4670ebcb3d061007b6c08e0767659cb34ac4818f46",
           "rootfs manifest")
    exec_hits = [h for h in rs["raw_hits"] if h[3] == "exec_section"]
    chk.eq("B1-07", len(exec_hits), 2, "rootfs exec hits")
    chk.true("B1-07", all(h[0].endswith("bcmdhd.ko") and h[1] in (0x42E88, 0x4FB9C) for h in exec_hits), f"{exec_hits}")
    cats = Counter(h[3] for h in rs["raw_hits"])
    chk.eq("B1-07", (len(rs["raw_hits"]), cats["exec_section"], cats["data_section"], cats["outside_parsed_sections"]),
           (37, 2, 17, 18), "rootfs hit classification")
    chk.eq("B1-08", rs["a32_pairs"], [], "rootfs A32 MOVW/MOVT pairs")
    chk.eq("B1-08", rs["thumb_pairs"], [], "rootfs Thumb MOVW/MOVT pairs (validator extension)")
    chk.note("B1-08", f"thumb_pairs={rs['thumb_pairs']}")
    # Known-positive control for the Thumb decoder + pair finder (synthetic, in memory).
    # MOVW r1,#0x0000: hw0=11110 0 10 0100 0000, hw1=0 000 0001 00000000
    hw0_movw = 0xF240
    hw1_movw = 0x0100
    # MOVT r1,#0x1040: imm4=0001,i=0,imm3=000,imm8=0x40 -> hw0=11110 0 10 1100 0001, hw1=0 000 0001 01000000
    hw0_movt = 0xF2C1
    hw1_movt = 0x0140
    chk.eq("B1-09", thumb_mov16(hw0_movw, hw1_movw), ("movw", 1, 0x0000), "thumb movw known-answer")
    chk.eq("B1-09", thumb_mov16(hw0_movt, hw1_movt), ("movt", 1, 0x1040), "thumb movt known-answer")
    synth = struct.pack("<HH", hw0_movw, hw1_movw) + struct.pack("<HH", hw0_movt, hw1_movt)
    chk.eq("B1-09", thumb_mov16(u16(synth, 0), u16(synth, 2)), ("movw", 1, 0x0000), "synth movw")
    chk.eq("B1-09", thumb_mov16(u16(synth, 4), u16(synth, 6)), ("movt", 1, 0x1040), "synth movt")


# ============================================================ B2+B3+B4
def checks_g2(inp: Inputs, chk: Checks):
    # --- B2 gate ---
    chk.eq("B2-01", w_app(inp, 0x40007478), 0x40E48C0C, "gate base literal")
    chk.eq("B2-01", ldr_lit(w_app(inp, 0x40007314), 0x40007314), (4, 0x40007478), "ldr r4 base")
    chk.eq("B2-01", w_app(inp, 0x400073B0), 0xE5943020, "ldr r3,[r4,#0x20]")
    chk.eq("B2-01", 0x40E48C0C + 0x20, 0x40E48C2C, "gate addr")
    chk.eq("B2-01", w_app(inp, 0x400073E0), 0xE5953020, "ldr r3,[r5,#0x20]")
    chk.eq("B2-01", ldr_lit(w_app(inp, 0x4000770C), 0x4000770C), (3, 0x40007750), "cmdline base")
    chk.eq("B2-01", w_app(inp, 0x40007710), 0xE5932020, "cmdline ldr +0x20")
    # Capstone agreement on the gate block
    ins = {i.address: i for i in capstone_a32(bytes(inp.app), 0x400073B0, 0x400073E4)}
    chk.eq("B2-02", ins[0x400073B0].op_str, "r3, [r4, #0x20]", "capstone gate ldr")
    chk.eq("B2-02", ins[0x400073B8].op_str, "r3, #0", "capstone cmp")
    chk.eq("B2-02", ins[0x400073B8].mnemonic, "cmp", "capstone cmp mnem")
    chk.eq("B2-02", ins[0x400073C0].op_str, "#0x400073d8", "capstone beq target")
    chk.eq("B2-02", ins[0x400073C4].op_str, "#0x40007d80", "capstone bl target")

    chk.eq("B2-02", w_app(inp, 0x400073B8), 0xE3530000, "cmp r3,#0")
    chk.eq("B2-02", w_app(inp, 0x400073C0), 0x0A000004, "beq word")
    chk.eq("B2-02", branch_target(w_app(inp, 0x400073C0), 0x400073C0), 0x400073D8, "beq target (own)")
    chk.eq("B2-02", w_app(inp, 0x400073C4), 0xEB00026D, "bl word")
    chk.eq("B2-02", branch_target(w_app(inp, 0x400073C4), 0x400073C4), 0x40007D80, "bl target (own)")
    chk.eq("B2-02", w_app(inp, 0x400073E8), 0xE3530000, "second cmp")
    chk.eq("B2-02", branch_target(w_app(inp, 0x400073EC), 0x400073EC), 0x40007428, "second skip")
    chk.eq("B2-02", branch_target(w_app(inp, 0x40007718), 0x40007718), 0x40007738, "cmdline skip")

    # --- B3 result ---
    chk.eq("B3-01", w_app(inp, 0x40003424), 0x40E48C30, "result literal")
    chk.eq("B3-01", 0x40E48C0C + 0x24, 0x40E48C30, "result addr")
    chk.eq("B3-01", w_app(inp, 0x400073C8), 0xE3500000, "cmp r0,#0")
    chk.eq("B3-01", w_app(inp, 0x400073CC), 0x03A03001, "moveq r3,#1")
    chk.eq("B3-01", w_app(inp, 0x400073D0), 0x05843024, "streq +0x24")
    chk.eq("B3-01", branch_target(w_app(inp, 0x400073D4), 0x400073D4), 0x40007470, "return-success target")
    chk.eq("B3-01", w_app(inp, 0x400073D8), 0xE3A03000, "mov r3,#0")
    chk.eq("B3-01", w_app(inp, 0x400073DC), 0xE5853024, "str +0x24 (0)")
    chk.eq("B3-01", w_app(inp, 0x4000777C), 0xE5932024, "G reads +0x24")
    chk.eq("B3-01", w_app(inp, 0x400032CC), 0xE59F3150, "bootm ldr literal")
    chk.eq("B3-01", ldr_lit(w_app(inp, 0x400032CC), 0x400032CC), (3, 0x40003424), "bootm lit target")
    chk.eq("B3-01", w_app(inp, 0x400032D0), 0xE5933000, "bootm ldr [literal]")
    # Trace consequence: gate==0 -> beq to 0x400073D8 writes 0 (no call); gate!=0 -> call, then
    # r0==0 writes 1 via moveq/streq, r0!=0 falls to write 0. Assert fall-through adjacency.
    chk.eq("B3-01", 0x400073D4 + 4, 0x400073D8, "fail fall-through to write-0")

    # --- B3 release function ---
    chk.eq("B3-02", w_app(inp, 0x40007D84), 0xEBFFFED7, "bl loader word")
    chk.eq("B3-02", branch_target(w_app(inp, 0x40007D84), 0x40007D84), 0x400078E8, "loader target")
    chk.eq("B3-02", w_app(inp, 0x40007D88), 0xE2504000, "subs r4,r0,#0")
    chk.eq("B3-02", branch_target(w_app(inp, 0x40007D8C), 0x40007D8C), 0x40007E44, "loader-fail branch")
    chk.eq("B3-02", w_app(inp, 0x40007E44), 0xE3A00001, "return 1")
    chk.eq("B3-02", w_app(inp, 0x40007D90), 0xE59F30B4, "ldr r3,blob base")
    chk.eq("B3-02", w_app(inp, 0x40007D94), 0xE5933010, "ldr r3,[r3,#0x10]")
    chk.eq("B3-02", branch_target(w_app(inp, 0x40007D9C), 0x40007D9C), 0x40007DB8, "entry-nonzero branch")
    chk.eq("B3-02", w_app(inp, 0x40007DB0), 0xE3E00000, "mvn r0,#0 (-1)")
    chk.eq("B3-02", w_app(inp, 0x40007DB8), 0xEBFFEA4C, "bl 0x400026F0")
    chk.eq("B3-02", branch_target(w_app(inp, 0x40007DB8), 0x40007DB8), 0x400026F0, "cache-maint target")
    chk.eq("B3-02", w_app(inp, 0x40007DC4), 0xE58322F4, "str 0x40000000 to [0x100002F4]")
    chk.eq("B3-02", w_app(inp, 0x40007DEC), 0xE300320B, "movw r3,#0x20B")
    chk.eq("B3-02", w_app(inp, 0x40007DF0), 0xE5853000, "post 0x20B")
    chk.eq("B3-02", w_app(inp, 0x40007DF4), 0xE300430B, "movw r4,#0x30B")
    chk.eq("B3-02", w_app(inp, 0x40007E30), 0xE5953000, "poll ldr")
    chk.eq("B3-02", w_app(inp, 0x40007E34), 0xE1530004, "cmp ack")
    chk.eq("B3-02", branch_target(w_app(inp, 0x40007E38), 0x40007E38), 0x40007DFC, "poll loop target")
    chk.eq("B3-02", w_app(inp, 0x40007E3C), 0xE3A00000, "return 0")
    # No-timeout: the loop body [0x40007DFC, 0x40007E3C] contains no counter decrement/compare
    # against a limit and no branch that exits except the ack-match fall-through.
    loop_words = [w_app(inp, a) for a in range(0x40007DFC, 0x40007E3C, 4)]
    chk.eq("B3-02", [hex(x) for x in loop_words],
           ["0xf57ff04f", "0xe320f004", "0xe3a0000a", "0xeb001190", "0xe3a00000", "0xebffeb48",
            "0xe1a05000", "0xe3a00000", "0xebffeb51", "0xe0800005", "0xe1a05a00", "0xe2855101",
            "0xe2855901", "0xe5953000", "0xe1530004", "0x1affffef"],
           "poll-loop word census (no timeout counter)")
    # Loader is before mailbox post in program order; entry check precedes post.
    chk.true("B3-02", 0x40007D84 < 0x40007D90 < 0x40007DEC, "loader/entry before mailbox post")

    # --- B3 restore A ---
    callers = all_direct_callers(inp.app, APP_BASE)
    chk.eq("B3-03", callers.get(0x40007D80, []), [0x400073C4], "release sole caller")
    chk.eq("B3-03", callers.get(0x400078E8, []), [0x40007D84], "loader sole caller")
    chk.eq("B3-03", callers.get(0x40007E58, []), [0x400014E0], "restore A sole caller")
    chk.eq("B3-03", callers.get(0x4000826C, []), [0x400014FC], "restore B sole caller")
    chk.eq("B3-03", w_app(inp, 0x40007E60), 0xE5934010, "restore A entry ldr +0x10")
    chk.eq("B3-03", w_app(inp, 0x40007E64), 0xE3540000, "restore A entry cmp")
    chk.eq("B3-03", branch_target(w_app(inp, 0x40007E68), 0x40007E68), 0x40007F90, "entry-zero failure branch")
    chk.eq("B3-03", w_app(inp, 0x40007EA8), 0xE300330B, "restore A movw 0x30B")
    chk.eq("B3-03", w_app(inp, 0x40007EAC), 0xE5853000, "restore A ack store")
    chk.eq("B3-03", w_app(inp, 0x40007F60), 0xE59330C0, "restore A ACTLR ldr +0xC0")
    chk.eq("B3-03", w_app(inp, 0x40007F64), 0xEE013F30, "restore A mcr ACTLR")
    chk.true("B3-03", 0x40007EAC < 0x40007ED4 < 0x40007F64, "ack store precedes CP15 restore block")
    # CP15 decode: 0xEE013F30 = mcr p15,0,Rt,c1,c0,1 (ACTLR): opc1=bits[23:21]=0, CRn=bits[19:16]=1,
    # Rt=bits[15:12], coproc=bits[11:8]=15, opc2=bits[7:5]=1, CRm=bits[3:0]=0.
    _ee = 0xEE013F30
    chk.eq("B3-03", ((_ee >> 21) & 7, (_ee >> 16) & 0xF, (_ee >> 8) & 0xF, (_ee >> 5) & 7, _ee & 0xF),
           (0, 1, 15, 1, 0), "mcr ACTLR field decode (opc1=0,CRn=1,coproc=15,opc2=1,CRm=0)")
    chk.eq("B3-03", w_app(inp, 0x40007F88), 0xE12FFF14, "bx r4 to blob entry")
    chk.eq("B3-03", w_app(inp, 0x40007F70), 0xEE013F10, "mcr SCTLR")
    chk.eq("B3-03", w_app(inp, 0x40007F6C), 0xE59330BC, "ldr SCTLR +0xBC")

    # --- B2 writer negative (validator-strengthened) ---
    pat = struct.pack("<I", 0x40E48C2C)
    counts = []
    for nm, data in (("APP", inp.app), ("UPD", inp.upd), ("PA0", inp.pa0), ("Image", inp.image)):
        counts.append((nm, bytes(data[:len(data) - (len(data) % 4)]).count(pat)))
    counts.append(("rootfs", inp.rootfs["gate_hits"]))
    chk.eq("B2-03", counts, [("APP", 0), ("UPD", 0), ("PA0", 0), ("Image", 0), ("rootfs", 0)],
           "no literal 0x40E48C2C")
    # 17 slots / 21 refs (own decode)
    arr = u32_array(inp.app)
    slots = [APP_BASE + 4 * i for i, w in enumerate(arr) if w == 0x40E48C0C]
    slot_set = set(slots)
    refs = []
    for i, w in enumerate(arr):
        va = APP_BASE + 4 * i
        lit = ldr_lit(w, va)
        if lit and lit[1] in slot_set:
            refs.append((va, lit[0]))
    chk.eq("B2-03", len(slots), 17, "base slots")
    chk.eq("B2-03", len(refs), 21, "base refs")
    # Full-APP str [Rn,#0x20] census: every store with offset 0x20; none may use a gate-base reg
    # within 64 words after a gate-base LDR literal. (Stated scope: direct A32 imm-offset stores.)
    gate_ref_by_reg = {}
    for va, rt in refs:
        gate_ref_by_reg.setdefault(va, rt)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    gate_stores = []
    # Disassemble each 0x200-byte window after every ref (covers author's 4 windows + all refs).
    for va, rt in refs:
        lo, hi = va, min(va + 0x200, APP_BASE + len(inp.app))
        for ins in md.disasm(bytes(inp.app[lo - APP_BASE:hi - APP_BASE]), lo):
            if ins.mnemonic.startswith("str") and f"[r{int(rt)}, #0x20]" in ins.op_str:
                gate_stores.append((ins.address, ins.mnemonic, ins.op_str))
    chk.eq("B2-03", gate_stores, [], "no store [base,#0x20] in any ref window")
    # MOVW/MOVT pair negative already in B1-04; here assert gate-specific pairs = [] (same scan, gate value).
    chk.eq("B2-03", scan_mov16_pairs(inp.app, APP_BASE, "APP") + scan_mov16_pairs(inp.upd, APP_BASE, "UPD")
           + scan_mov16_pairs(inp.pa0, 0, "PA0") + scan_mov16_pairs(inp.image, IMG_BASE, "Image"),
           [], "no MOVW/MOVT pair for gate")
    chk.true("B2-03", 0x40E37C00 <= 0x40E48C2C < 0x40E68880, "gate in BSS clear range")
    chk.eq("B2-03", w_app(inp, 0x40000B1C), 0x00E37C00, "BSS start literal")
    chk.eq("B2-03", w_app(inp, 0x40000B2C), 0x00E68858, "BSS end literal")
    chk.true("B2-03", 0x40E48C2C >= APP_BASE + len(inp.app), "gate beyond APP file end (BSS)")

    # --- B4 blob A ---
    chk.eq("B4-01", [w_app(inp, a) for a in (0x40007D48, 0x40007E4C, 0x40007FA8)],
           [0x40E48C60, 0x40E48C60, 0x40E48C60], "blob A base literals")
    chk.eq("B4-01", w_app(inp, 0x40007998), 0xE3A020F4, "memcpy len 0xF4")
    chk.eq("B4-01", w_app(inp, 0x4000799C), 0xE1A00006, "memcpy dst r6")
    chk.eq("B4-01", w_app(inp, 0x400079A0), 0xEB000479, "memcpy call word")
    chk.eq("B4-01", branch_target(w_app(inp, 0x400079A0), 0x400079A0), 0x40008B8C, "memcpy target")
    chk.eq("B4-01", ldr_lit(w_app(inp, 0x40007F5C), 0x40007F5C), (3, 0x40007FA8), "reload base")
    chk.eq("B4-01", 0x40E48C60 + 0xC0, 0x40E48D20, "blob A ACTLR addr")
    for val in (0x40E48D20, 0x5FC041B0):
        pat2 = struct.pack("<I", val)
        c = []
        for nm, data in (("APP", inp.app), ("UPD", inp.upd), ("PA0", inp.pa0), ("Image", inp.image)):
            c.append((nm, bytes(data[:len(data) - (len(data) % 4)]).count(pat2)))
        c.append(("rootfs", inp.rootfs["literal_hits"][hex(val)]))
        chk.true("B4-01" if val == 0x40E48D20 else "B4-02", all(x == 0 for _, x in c), f"literal {hex(val)} absent {c}")

    # --- B4 blob B ---
    chk.eq("B4-02", [w_app(inp, 0x40D5DC40), w_app(inp, 0x40D5DC44)], [0xFC, 0x100], "DRAM globals")
    chk.eq("B4-02", [w_app(inp, a) for a in (0x40002B38, 0x40002B48, 0x40002B4C, 0x40002B50,
                                            0x40002B68, 0x40002B78, 0x40002B7C, 0x40002B80)],
           [0xE59F3010, 0xE5930000, 0xE12FFF1E, 0x40D5DC40, 0xE59F3010, 0xE5930004, 0xE12FFF1E, 0x40D5DC40],
           "getter helpers")
    chk.eq("B4-02", ldr_lit(w_app(inp, 0x40002B38), 0x40002B38), (3, 0x40002B50), "getter1 lit")
    chk.eq("B4-02", ldr_lit(w_app(inp, 0x40002B68), 0x40002B68), (3, 0x40002B80), "getter2 lit")
    mailbox = (((0xFC + 0x100) << 20) + 0x40000000 + 0x4000) & 0xFFFFFFFF
    bp = (((0xFC + 0x100) << 20) + 0x40000000 + 0x4100) & 0xFFFFFFFF
    chk.eq("B4-02", (mailbox, bp), (0x5FC04000, 0x5FC04100), "mailbox/blob-B arithmetic")
    chk.eq("B4-02", [w_app(inp, a) for a in (0x40008288, 0x4000828C, 0x40008290, 0x40008294)],
           [0xE1A04A00, 0xE2844101, 0xE2844C41, 0xE5945000], "restore B base seq")
    chk.eq("B4-02", w_app(inp, 0x400082DC), 0xE3A03FC2, "mov r3,#0x308")
    chk.eq("B4-02", w_app(inp, 0x400082E0), 0xE5863000, "store ack 0x308")
    chk.eq("B4-02", w_app(inp, 0x4000835C), 0xE59430B0, "ldr ACTLR +0xB0")
    chk.eq("B4-02", w_app(inp, 0x40008360), 0xEE013F30, "mcr ACTLR (B)")
    chk.eq("B4-02", bp + 0xB0, 0x5FC041B0, "blob B ACTLR addr")
    chk.eq("B4-02", w_app(inp, 0x40008364), 0xE59430AC, "ldr SCTLR +0xAC")
    chk.eq("B4-02", w_app(inp, 0x40008368), 0xEE013F10, "mcr SCTLR (B)")
    # restore B entry-value check precedes ack (ldr [r4], cmp #0, beq fail):
    chk.eq("B4-02", w_app(inp, 0x40008294), 0xE5945000, "restore B entry ldr [r4]")
    chk.eq("B4-02", w_app(inp, 0x40008298), 0xE3550000, "restore B entry cmp #0")
    chk.eq("B4-02", branch_target(w_app(inp, 0x4000829C), 0x4000829C), 0x40008388, "entry-zero fail branch")

    # --- B4 trigger/dispatch ---
    chk.eq("B4-03", w_app(inp, 0x400014E0), 0xEB001A5C, "amp bl restore A word")
    chk.eq("B4-03", branch_target(w_app(inp, 0x400014E0), 0x400014E0), 0x40007E58, "amp->restore A target")
    chk.eq("B4-03", w_app(inp, 0x400014FC), 0xEB001B5A, "amp bl restore B word")
    chk.eq("B4-03", branch_target(w_app(inp, 0x400014FC), 0x400014FC), 0x4000826C, "amp->restore B target")
    chk.eq("B4-03", w_app(inp, 0x400014D8), 0xE1520006, "cmp mailbox,0x20B")
    chk.eq("B4-03", w_app(inp, 0x400014F4), 0xE3520F82, "cmp mailbox,#0x208")
    chk.eq("B4-03", w_app(inp, 0x400085C4), 0x40E48D58, "state literal")
    chk.eq("B4-03", w_app(inp, 0x400083B8), 0xE59F3204, "state ldr literal")
    chk.eq("B4-03", ldr_lit(w_app(inp, 0x400083B8), 0x400083B8), (3, 0x400085C4), "state lit target")
    chk.eq("B4-03", w_app(inp, 0x400083C0), 0xE5D32000, "state ldrb")
    chk.eq("B4-03", w_app(inp, 0x400083C4), 0xE3520007, "cmp state,#7")
    table = [w_app(inp, a) for a in range(0x400083D0, 0x400083F0, 4)]
    chk.eq("B4-03", table, [0x400083F0, 0x400085B0, 0x40008418, 0x40008420,
                            0x4000849C, 0x400085B0, 0x400085B0, 0x40008528], "state table")
    chk.eq("B4-03", table[4], 0x4000849C, "state4 handler")
    chk.eq("B4-03", [w_app(inp, a) for a in (0x4000849C, 0x400084A0, 0x400084A4)],
           [0xE3A02101, 0xE3A03201, 0xE58322F4], "state4 publish")
    chk.eq("B4-03", w_app(inp, 0x400084D4), 0xE3A03F82, "state4 mov 0x208")
    chk.eq("B4-03", w_app(inp, 0x400084D8), 0xE5843000, "state4 post 0x208")
    chk.eq("B4-03", w_app(inp, 0x40008518), 0xE5943000, "state4 poll ldr")
    chk.eq("B4-03", w_app(inp, 0x4000851C), 0xE3530FC2, "state4 cmp 0x308")
    chk.eq("B4-03", branch_target(w_app(inp, 0x40008520), 0x40008520), 0x400084E4, "state4 poll loop")
    chk.eq("B4-03", [w_app(inp, a) for a in (0x4000859C, 0x400085A0, 0x400085A4)],
           [0xE59F3020, 0xE3A02001, 0xE5C32000], "state=1 write")
    chk.eq("B4-03", ldr_lit(w_app(inp, 0x4000859C), 0x4000859C), (3, 0x400085C4), "state=1 lit target")
    # Gate independence: neither restore B [0x4000826C,0x40008390) nor state-4 handler
    # [0x4000849C,0x40008524) references the gate base (own LDR-lit scan + literal scan).
    for lo, hi, nm in ((0x4000826C, 0x40008390, "restore B"), (0x4000849C, 0x40008524, "state4")):
        bad = []
        for va in range(lo, hi, 4):
            lit = ldr_lit(w_app(inp, va), va)
            if lit and lit[1] in slot_set:
                bad.append((hex(va), hex(lit[1])))
            if w_app(inp, va) in (0x40E48C0C, 0x40E48C2C):
                bad.append((hex(va), "direct literal"))
        chk.eq("B4-03", bad, [], f"gate refs in {nm} range")

    # --- B5 mappings ---
    chk.eq("B5-01", (len(inp.l1), sum(inp.l1.values()) & 0xFFFFFFFF), (1030, 0x75339074), "L1 fingerprint")
    d40e, d5fc = inp.l1.get("0x40e"), inp.l1.get("0x5fc")
    s40e, s5fc = l1_decode_section(d40e), l1_decode_section(d5fc)
    chk.eq("B5-01", d40e, 0x40E15406, "L1[0x40e]")
    chk.eq("B5-01", d5fc, 0x5FC15406, "L1[0x5fc]")
    for idx, s, desc in ((0x40E, s40e, d40e), (0x5FC, s5fc, d5fc)):
        chk.eq("B5-01", (s["base"], s["ap"], s["xn"], s["domain"], s["tex"], s["c"], s["b"], s["s"], s["type"]),
               (idx << 20, 0b001, 0, 0, 0b101, 0, 1, 1, 2), f"L1[0x{idx:X}] decode")
    for addr in (0x40E48C2C, 0x40E48C30, 0x40E48D20, 0x40E48D58):
        chk.true("B5-01", s40e["base"] <= addr < s40e["base"] + 0x100000, f"{hex(addr)} contained")
    for addr in (0x5FC04000, 0x5FC041B0):
        chk.true("B5-01", s5fc["base"] <= addr < s5fc["base"] + 0x100000, f"{hex(addr)} contained")
    # AFE=1 semantics (SCTLR=0x20C5187D held literal + measured captures per T-290):
    sctlr = w_app(inp, 0x40001478)
    chk.eq("B5-02", sctlr, 0x20C5187D, "SCTLR literal")
    chk.eq("B5-02", ((sctlr >> 29) & 1, (sctlr >> 28) & 1), (1, 0), "AFE=1, TRE=0")
    # Under AFE=1 the section AP[2:1] = {bit15, bit11} and bit10 is the access flag
    # (DDI0406 B3.7.1/3.7.4; T-290/T-416). For 0x..15406: bit15=0, bit11=0 -> 00,
    # AF=bit10=1. T-419's "PL1 RW / PL0 RW" gloss is refuted in its PL0 half.
    for s in (s40e, s5fc):
        chk.eq("B5-02", (s["ap2_1"], s["ap0"]), (0, 1), "AP[2:1]=00 (PL1 RW), AF=1")
    chk.true("B5-02", s40e["ap2_1"] == 0 and s5fc["ap2_1"] == 0,
             "PL1 RW under AFE=1 (both sections); PL0 no-access, not PL0 RW")
    chk.true("B5-02", s40e["ap"] == 0b001 and s5fc["ap"] == 0b001, "AP[2:0]=001 raw bits")
    # Region containment
    chk.true("B5-03", 0x400 <= 0x5FC <= 0x77F, "0x5FC in iCatos span")
    chk.true("B5-03", not (0x780 <= 0x5FC <= 0x7FB), "0x5FC not in Linux RO window")
    chk.true("B5-03", not (0x7FC <= 0x5FC <= 0x7FF), "0x5FC not in sharemem window")
    chk.eq("B5-03", (0x5FC04000 - 0x5FC00000, 0x5FC041B0 - 0x5FC04100), (0x4000, 0xB0), "mailbox/blob offsets")

    # --- B6 normal-path helper + state-space audit ---
    chk.eq("B6-01", w_app(inp, 0x4000143C), 0xE3063040, "movw r3,#0x6040 word")
    chk.eq("B6-01", w_app(inp, 0x40001440), 0xEE013F30, "helper mcr ACTLR (0x6040)")
    # movw #0x6040 encoding: E3003604? verify via capstone instead of guessing:
    h = {i.address: i for i in capstone_a32(bytes(inp.app), 0x4000143C, 0x40001448)}
    chk.eq("B6-01", h[0x4000143C].op_str, "r3, #0x6040", "capstone movw 0x6040")

    # --- B7 arithmetic ---
    actlr = 0x6040
    chk.eq("B7-01", (actlr & 0x3F, (actlr >> 6) & 1, (actlr >> 13) & 3), (0, 1, 3), "0x6040 bits")
    chk.eq("B7-01", actlr, (1 << 6) | (1 << 13) | (1 << 14), "0x6040 == bits 6,13,14 only")
    chk.eq("B7-01", actlr & ~((1 << 6) | (1 << 13) | (1 << 14)), 0, "no other bits set")

    # --- B3-04 ack attribution (validator's addition; T-419 does not census 0x30B/0x308 writers) ---
    arr4 = u32_array(inp.app)
    movw_30b = []
    movw_308 = []
    mov_308 = []
    for i, w in enumerate(arr4):
        mv = mov16(w)
        if mv and mv[0] == "movw" and mv[2] == 0x30B:
            movw_30b.append(APP_BASE + 4 * i)
        if mv and mv[0] == "movw" and mv[2] == 0x308:
            movw_308.append(APP_BASE + 4 * i)
        if w == 0xE3A03FC2:  # mov r3,#0x308
            mov_308.append(APP_BASE + 4 * i)
    chk.eq("B3-04", movw_30b, [0x40007DF4, 0x40007EA8, 0x4016CDFC, 0x401A0C58, 0x4027CAFC, 0x4032AC5C],
           "all movw #0x30B sites in APP")
    # Exactly one is immediately followed by `str r3,[r5]` (mailbox store): restore A.
    str_after = [va for va in movw_30b if w_app(inp, va + 4) == 0xE5853000]
    chk.eq("B3-04", str_after, [0x40007EA8], "only restore A stores 0x30B to the mailbox base")
    chk.eq("B3-04", mov_308, [0x400082DC], "sole mov #0x308 in APP (restore B)")
    chk.eq("B3-04", movw_308, [], "no movw #0x308 in APP")

    # --- B6-02 interpretation-table state-space audit ---
    def classify(gate_nz: bool, result: int, mailbox: int) -> str:
        # Table §3.6 with row-5 precedence (both markers -> ambiguous).
        # gate=0/result=1 is impossible per B2/B3 (result=1 requires gate!=0 at
        # write time): if observed, treat as stale/corrupt/race, not a clean A.
        if result == 1 and not gate_nz:
            return "AMBIG"
        if result == 1 and mailbox == 0x308:
            return "AMBIG"
        if result == 1:
            return "A"
        if mailbox == 0x308:
            return "B"
        if not gate_nz and result == 0:
            return "NORMAL"
        if gate_nz and result == 0:
            return "A_FAILED"
        return "AMBIG"  # result not in {0,1}

    combos = [(g, r, m) for g in (False, True) for r in (0, 1, 2) for m in (0x308, 0x30B, 0x200)]
    chk.eq("B6-02", len(combos), 18, "state space size")
    chk.eq("B6-02", classify(True, 1, 0x200), "A", "row1")
    chk.eq("B6-02", classify(True, 1, 0x308), "AMBIG", "row5 precedence over rows1+4")
    chk.eq("B6-02", classify(False, 0, 0x200), "NORMAL", "row2")
    chk.eq("B6-02", classify(False, 0, 0x308), "B", "row4 over row2")
    chk.eq("B6-02", classify(True, 0, 0x200), "A_FAILED", "row3")
    chk.eq("B6-02", classify(True, 0, 0x308), "B", "row4 with failed A")
    chk.eq("B6-02", classify(False, 1, 0x200), "AMBIG", "gate=0/result=1 impossible -> ambiguous")
    chk.eq("B6-02", classify(True, 2, 0x200), "AMBIG", "result not in {0,1} -> ambiguous")
    chk.true("B6-02", all(classify(g, r, m) in ("A", "B", "NORMAL", "A_FAILED", "AMBIG") for g, r, m in combos),
             "every state maps to a verdict (no unmapped state)")
    chk.note("B6-02", "table soundness audited in report §B6; rows overlap without precedence — row5 must win")


# ============================================================ mutants
def set32(data: bytearray, off: int, value: int):
    struct.pack_into("<I", data, off, value)


def run_self_test(inp: Inputs):
    mutants = []

    def add(name, target, mutate, group="g2"):
        mutants.append((name, target, mutate, group))

    def aw(i, va, val):
        set32(i.app, va - APP_BASE, val)

    # B1 address/base mutants
    add("APP GIC mov imm 0x10400000->0x10400001", "B1-03", lambda i: aw(i, 0x40000F84, 0xE3A03541) if w_app(i, 0x40000F84) == 0xE3A03541 else None, "b1")
    # (above is a no-op guard replaced below by real mutants)
    mutants.pop()
    add("APP GIC materialization imm changed (base address)", "B1-03", lambda i: aw(i, 0x40000F84, 0xE3A03341), "b1")
    add("UPD GIC materialization imm changed (base address)", "B1-03", lambda i: set32(i.upd, 0x208, 0xE3A03341), "b1")
    add("APP raw window word injected", "B1-02", lambda i: set32(i.app, 0xE38000, 0x10400000), "b1")
    # B2/B3 address/base mutants (compare-driven claims)
    add("gate base literal +4", "B2-01", lambda i: aw(i, 0x40007478, 0x40E48C10), "g2")
    add("gate load offset +0x20->+0x24", "B2-01", lambda i: aw(i, 0x400073B0, 0xE5943024), "g2")
    add("gate beq target +4 (branch)", "B2-02", lambda i: aw(i, 0x400073C0, 0x0A000005), "g2")
    add("release BL target -4", "B2-02", lambda i: aw(i, 0x400073C4, 0xEB00026C), "g2")
    add("result literal +4", "B3-01", lambda i: aw(i, 0x40003424, 0x40E48C34), "g2")
    add("result store offset +0x24->+0x20", "B3-01", lambda i: aw(i, 0x400073D0, 0x05843020), "g2")
    add("G result read offset +0x24->+0x20", "B3-01", lambda i: aw(i, 0x4000777C, 0xE5932020), "g2")
    add("release ack 0x30B literal changed", "B3-02", lambda i: aw(i, 0x40007DF4, 0xE300430C), "g2")
    add("release poll cmp 0x30B->0x30C", "B3-02", lambda i: aw(i, 0x40007E34, 0xE153000C), "g2")
    add("release entry offset +0x10->+0x14", "B3-02", lambda i: aw(i, 0x40007D94, 0xE5933014), "g2")
    add("loader BL target +4", "B3-02", lambda i: aw(i, 0x40007D84, 0xEBFFFED8), "g2")
    add("restore A ack store -> load (write removed)", "B3-03", lambda i: aw(i, 0x40007EAC, 0xE5953000), "g2")
    add("restore A caller BL target +4", "B3-03", lambda i: aw(i, 0x400014E0, 0xEB001A5D), "g2")
    add("gate literal injected", "B2-03", lambda i: set32(i.app, 0xE38004, 0x40E48C2C), "g2")
    add("gate-window store +0x20 injected", "B2-03", lambda i: aw(i, 0x400073B0, 0xE5843020), "g2")
    add("blob A base +4", "B4-01", lambda i: aw(i, 0x40007FA8, 0x40E48C64), "g2")
    # The 0xC0/0xB0 ACTLR load/mcr words are checked under B3-03 (restore-A chain); target there.
    add("blob A ACTLR offset +0xC0->+0xC4", "B3-03", lambda i: aw(i, 0x40007F60, 0xE59330C4), "g2")
    add("blob A mcr ACTLR->SCTLR", "B3-03", lambda i: aw(i, 0x40007F64, 0xEE013F10), "g2")
    add("DRAM global 0xFC->0xFD", "B4-02", lambda i: aw(i, 0x40D5DC40, 0xFD), "g2")
    add("blob B ACTLR offset +0xB0->+0xB4", "B4-02", lambda i: aw(i, 0x4000835C, 0xE59430B4), "g2")
    add("blob B ack 0x308->0x309", "B4-02", lambda i: aw(i, 0x400082DC, 0xE3A03FC3), "g2")
    add("state literal +4", "B4-03", lambda i: aw(i, 0x400085C4, 0x40E48D5C), "g2")
    add("state table[4] +4", "B4-03", lambda i: aw(i, 0x400083E0, 0x400084A0), "g2")
    add("state4 post 0x208->0x209", "B4-03", lambda i: aw(i, 0x400084D4, 0xE3A03F83), "g2")
    add("L1 0x5fc AP cleared", "B5-01", lambda i: i.l1.__setitem__("0x5fc", 0x5FC15006), "g2")
    add("L1 0x40e base ->0x40D", "B5-01", lambda i: i.l1.__setitem__("0x40e", 0x40D15406), "g2")
    add("L1 fingerprint word changed", "B5-01", lambda i: i.l1.__setitem__("0x3f0", 0x3F006401 ^ 0x100), "g2")
    add("ACTLR 0x6040 -> 0x6000 (helper)", "B6-01", lambda i: aw(i, 0x4000143C, 0xE3003600), "g2")

    passed = 0
    print("T-419 validator self-test mutants (each must bite its named check)")
    for name, target, mutate, group in mutants:
        mi = inp.copy_core()
        mutate(mi)
        chk = Checks()
        # run the relevant checker group in isolation on the mutant copy
        if group == "b1":
            # B1 group needs rootfs; reuse baseline rootfs (mutants are APP/UPD only)
            checks_b1(mi, chk)
        else:
            # minimal: run full g2 (B1 not needed for these targets)
            checks_g2(mi, chk)
        ok = (target in chk.results and not chk.results[target][0])
        if ok:
            passed += 1
            print(f"  [BITE] {target}: {name}")
        else:
            print(f"  [MISS] {target}: {name} (result={chk.results.get(target)})")
    print(f"TOTAL {passed}/{len(mutants)} mutants bit their target check")
    return passed == len(mutants), len(mutants)


def author_mutant_audit():
    """Confirm each of the author's 24 self-test mutants actually changes the held word."""
    app = P_APP.read_bytes()
    upd = P_UPD.read_bytes()
    # (VA, dict-file, mutant word) transcribed from t419 script run_self_test set32 calls
    # plus the restore-A caller BL word (author mutates 0x400014E0 to 0xEB001A5B).
    cases = [
        (0x40000F84, app, 0xE3A03501), (0x40000208, upd, 0xE3A03501),
        (0x40E38000, app, 0x10400000), (0x40007478, app, 0x40E48C10),
        (0x400073B0, app, 0xE5943024), (0x400073C4, app, 0xEB00026C),
        (0x40003424, app, 0x40E48C34), (0x400073D0, app, 0x05843020),
        (0x4000777C, app, 0xE5932020), (0x400014E0, app, 0xEB001A5B),
        (0x40E38004, app, 0x40E48C2C), (0x400073B0, app, 0xE5843020),
        (0x40007FA8, app, 0x40E48C64), (0x40007F60, app, 0xE59330C4),
        (0x40007F64, app, 0xEE013F10), (0x40D5DC40, app, 0xFD),
        (0x4000835C, app, 0xE59430B4), (0x400082DC, app, 0xE3A03FC3),
        (0x400085C4, app, 0x40E48D5C), (0x400083E0, app, 0x400084A0),
        (0x400084D4, app, 0xE3A03F83),
    ]
    ok = 0
    for va, data, mut in cases:
        orig = u32(data, va - APP_BASE)
        mutates = (orig != mut)
        print(f"  {'MUTATES' if mutates else 'NO-OP!!'} VA={hex(va)} orig={hex(orig)} mutant={hex(mut)}")
        if mutates:
            ok += 1
    # L1 mutants: values differ from held descriptors (3 of the 24)
    l1 = json.loads(P_L1MAP.read_text())
    l1_cases = [("0x5fc", 0x5FC15006), ("0x40e", 0x40D15406), ("0x3f0", 0x3F006401 ^ 0x100)]
    for k, mut in l1_cases:
        print(f"  {'MUTATES' if l1[k] != mut else 'NO-OP!!'} L1[{k}] orig={hex(l1[k])} mutant={hex(mut)}")
        if l1[k] != mut:
            ok += 1
    print(f"author-mutant byte-mutation audit: {ok}/24 mutate")
    return ok == 24


def run_baseline():
    inp = Inputs()
    inp.rootfs_map = load_rootfs_map()
    inp.rootfs = rootfs_scan(inp.rootfs_map)
    chk = Checks()
    checks_b1(inp, chk)
    checks_g2(inp, chk)
    print("T-419 validator baseline checks")
    for cid in sorted(chk.results):
        ok, detail = chk.results[cid]
        print(f"  [{'PASS' if ok else 'FAIL'}] {cid} {detail}")
    for cid, detail in chk.logs:
        print(f"  [NOTE] {cid} {detail}")
    print(f"TOTAL {len(chk.results)} unique checks, "
          f"{sum(1 for v in chk.results.values() if v[0])} passed, "
          f"{sum(1 for v in chk.results.values() if not v[0])} failed")
    return inp, chk


def main():
    inp, base = run_baseline()
    all_ok = all(v[0] for v in base.results.values())
    if "--author-mutant-audit" in sys.argv:
        all_ok = author_mutant_audit() and all_ok
    if "--self-test" in sys.argv:
        ok, _ = run_self_test(inp)
        all_ok = ok and all_ok
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
