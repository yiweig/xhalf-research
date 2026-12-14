#!/usr/bin/env python3
"""T-419 — SCU-window consistency census + CPU0-readable fastboot branch evidence.

Offline, read-only, deterministic.  Inputs are hash-pinned; no file is written.

The redirect from the T-418 validation (commit 44da578) folds the task to:
  G1  quick consistency census: any A9-style SCU-window MMIO store in the held
      images?  (The Cortex-A7 has no software SCU register block; expected 0.)
  G2  load-bearing: semantics and CPU0 readability of the gate word
      [0x40E48C2C], the blob-A ACTLR field [0x40E48D20] and the blob-B ACTLR
      field [0x5FC041B0], plus the restore-A/B selector/handshake facts and
      the exact CPU0-only read set that distinguishes the branches.
  Added: ACTLR.SMP=1 arithmetic/citation context for Cortex-A7 coherence.

--self-test applies byte/word-level address/base/operand mutants in memory and
requires each to bite its named check (hash verification is bypassed for the
mutant copies so the semantic check itself must fail).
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

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "analysis"))
import xhalf  # noqa: E402

# ---------------------------------------------------------------- provenance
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
L1_COUNT = 1030
L1_SUM = 0x75339074
ROOTFS_FILES = 594
ROOTFS_BYTES = 22584848
ROOTFS_MANIFEST_SHA = "5ab10356a5a844aa4faebb4670ebcb3d061007b6c08e0767659cb34ac4818f46"
ROOTFS_EXEC_SECTIONS = 751
ROOTFS_EXEC_BYTES = 11284698

APP_BASE = 0x40000000
UPD_BASE = 0x40000000
TARGET_RANGES = ((0x10400000, 0x10400100), (0xF0400000, 0xF0400100))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def u32(data: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def u16(data: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def u32_array(data):
    a = array("I")
    n = len(data) - (len(data) % 4)
    a.frombytes(bytes(data[:n]))
    if sys.byteorder != "little":
        a.byteswap()
    return a


def btarget(word: int, va: int) -> int:
    return xhalf.branch_target(word, va)


def rot_imm(word: int) -> int:
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    if rot == 0:
        return imm8
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF


def decode_dp_imm(word: int):
    if (word >> 28) == 0xF or ((word >> 25) & 7) != 1:
        return None
    op = (word >> 21) & 0xF
    rn = (word >> 16) & 0xF
    rd = (word >> 12) & 0xF
    return op, rn, rd, rot_imm(word)


def decode_mem_imm(word: int):
    if (word >> 28) == 0xF or ((word >> 26) & 3) != 1 or ((word >> 25) & 1):
        return None
    p = (word >> 24) & 1
    u = (word >> 23) & 1
    b = (word >> 22) & 1
    w = (word >> 21) & 1
    l = (word >> 20) & 1
    if not p or w:
        return None
    rn = (word >> 16) & 0xF
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    if not u:
        imm = -imm
    return rn, rt, imm, l, b


def mov16_fields(word: int):
    if (word >> 28) == 0xF or ((word >> 24) & 0xF) != 0x3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    rd = (word >> 12) & 0xF
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return ("movw" if op == 0 else "movt"), rd, imm16


def ldc_literal(word: int, va: int):
    """Return (rt, pool_va) for A32 LDR literal word, else None."""
    if (word >> 28) == 0xF or ((word >> 26) & 3) != 1:
        return None
    if (word >> 25) & 1 or not ((word >> 24) & 1) or ((word >> 22) & 1):
        return None
    if (word >> 21) & 1 or not ((word >> 20) & 1) or ((word >> 16) & 0xF) != 0xF:
        return None
    rt = (word >> 12) & 0xF
    imm = word & 0xFFF
    return rt, va + 8 + (imm if (word >> 23) & 1 else -imm)


def in_target(word: int) -> bool:
    return any(lo <= word < hi for lo, hi in TARGET_RANGES)


# ---------------------------------------------------------------- inputs
class Inputs:
    def __init__(self):
        # Hash-pinned APP/UPD through the shared library; keep mutable copies
        # only for the in-memory mutant self-test.
        app_slice = xhalf.load_slice("app")
        upd_slice = xhalf.load_slice("upd")
        self.app = bytearray(app_slice.read(0, SIZE_APP))
        self.upd = bytearray(upd_slice.read(0, SIZE_UPD))

        self.pa0 = bytearray(P_PA0.read_bytes())
        if len(self.pa0) != SIZE_PA0 or sha256(self.pa0) != SHA_PA0:
            raise SystemExit("PA0 hash/size mismatch")
        zd = P_ZIMAGE.read_bytes()
        if len(zd) != SIZE_ZIMAGE or sha256(zd) != SHA_ZIMAGE:
            raise SystemExit("zImage hash/size mismatch")
        img = zlib.decompressobj(31).decompress(zd[GZIP_OFF:])
        if len(img) != SIZE_IMAGE or sha256(img) != SHA_IMAGE:
            raise SystemExit("Image hash/size mismatch")
        self.image = bytearray(img)

        l1_raw = P_L1MAP.read_bytes()
        if sha256(l1_raw) != SHA_L1MAP:
            raise SystemExit("L1 map hash mismatch")
        self.l1 = json.loads(l1_raw.decode())
        self.rootfs = None  # computed once in baseline

    def copy_core(self):
        """Cheap copy of mutable core inputs for a mutant run."""
        n = object.__new__(Inputs)
        n.app = bytearray(self.app)
        n.upd = bytearray(self.upd)
        n.pa0 = bytearray(self.pa0)
        n.image = bytearray(self.image)
        n.l1 = dict(self.l1)
        n.rootfs = self.rootfs
        n.rootfs_map = getattr(self, 'rootfs_map', None)
        return n


class Checks:
    def __init__(self):
        self.results = {}

    def check(self, cid: str, ok: bool, detail: str = ""):
        prev = self.results.get(cid)
        if prev is None:
            self.results[cid] = (bool(ok), detail)
        else:
            if not ok:
                self.results[cid] = (False, (prev[1] + "; " if prev[1] else "") + detail)
            elif not prev[0]:
                self.results[cid] = prev

    def eq(self, cid: str, got, want, detail: str = ""):
        ok = got == want
        msg = detail if ok else f"{detail} got={got!r} want={want!r}".strip()
        self.check(cid, ok, msg)

    def true(self, cid: str, ok: bool, detail: str = ""):
        self.check(cid, bool(ok), detail)


# ---------------------------------------------------------------- rootfs scan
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
    mov_pairs = []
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
        # A32 MOVW/MOVT pair scan over executable sections (both SCU-window
        # MMIO addresses and the gate address 0x40E48C2C)
        for off, end, name, flags, addr in secs:
            if not (flags & 4):
                continue
            low_words = {}
            for j in range(off, end - 3, 4):
                w = u32(d, j)
                mv = mov16_fields(w)
                if mv and mv[0] == "movw" and (0 <= mv[2] <= 0xFF or mv[2] == 0x8C2C):
                    low_words.setdefault(mv[1], []).append((addr + (j - off), mv[2]))
                elif mv and mv[0] == "movt" and (mv[2] in (0x1040, 0xF040) or mv[2] == 0x40E4):
                    rd = mv[1]
                    va2 = addr + (j - off)
                    for wa, low in low_words.get(rd, []):
                        if abs(wa - va2) <= 16:
                            val = (mv[2] << 16) | low
                            if in_target(val) or val == 0x40E48C2C:
                                mov_pairs.append((rel, name, hex(wa), hex(va2), hex(val)))
    literal_hits = {}
    for val in (0x40E48C2C, 0x40E48D20, 0x5FC041B0):
        pat = struct.pack("<I", val)
        literal_hits[hex(val)] = sum(file_bytes_map[rel].count(pat) for rel in files)
    return {
        "files": len(files), "bytes": total_bytes, "manifest_sha": man.hexdigest(),
        "gate_hits": literal_hits["0x40e48c2c"],
        "literal_hits": literal_hits,
        "n_elf0": n_elf0, "n_elf_any": n_elf_any, "elf_headers": elf_headers,
        "exec_sections": exec_sections, "exec_bytes": exec_bytes,
        "raw_hits": raw_hits, "mov_pairs": mov_pairs,
    }


def load_rootfs_map():
    files = sorted([p for p in P_ROOTFS.rglob("*") if p.is_file() and not p.is_symlink()],
                   key=lambda p: str(p.relative_to(P_ROOTFS)))
    return {str(p.relative_to(P_ROOTFS)): p.read_bytes() for p in files}


# ---------------------------------------------------------------- kallsyms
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


def kernel_scan(img, syms):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    end = IMG_BASE + len(img)
    addrs = [s[0] for s in syms]
    raw_hits = []
    for off in range(0, len(img) - 3, 4):
        w = u32(img, off)
        if in_target(w):
            raw_hits.append((IMG_BASE + off, w))
    # classify raw hits by nearest symbol; code-byte overlaps vs pc2 table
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
    # immediate/literal scan in symbol-delimited function stream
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


# ---------------------------------------------------------------- A32 scan
def scan_a32_materializations(data, base):
    """Pattern census (A32 immediate materializations + immediate-offset memory
    op chain) for the SCU window.  Returns (candidates, window_accesses,
    other_accesses)."""
    tl, th = TARGET_RANGES[0]
    al, ah = TARGET_RANGES[1]
    cands = []
    win_acc = []
    other_acc = []
    for off in range(0, len(data) - 3, 4):
        w = u32(data, off)
        dp = decode_dp_imm(w)
        if not dp:
            continue
        op, rn, rd, imm = dp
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
            mem = decode_mem_imm(w2)
            if mem:
                brn, rt, immoff, l, b = mem
                if brn == rd and cur is not None:
                    eff = (cur + immoff) & 0xFFFFFFFF
                    rec = (va, cur, base + o2, "load" if l else "store", eff, b)
                    if tl <= eff < th or al <= eff < ah:
                        win_acc.append(rec)
                    else:
                        other_acc.append(rec)
            dp2 = decode_dp_imm(w2)
            if dp2:
                op2, rn2, rd2, imm2 = dp2
                if rd2 == rd:
                    if op2 == 12 and rn2 == rd and cur is not None:
                        cur |= imm2
                    else:
                        cur = None
            else:
                if ((w2 >> 12) & 0xF) == rd and (w2 >> 28) != 0xF:
                    cur = None
    return cands, win_acc, other_acc


def scan_gate_stores(app):
    """Return gate-struct base literal slots, code LDR-literal references, and
    any store [base,#0x20] in the reference windows.  Scope: direct A32
    LDR-literal base references and immediate-offset stores; computed or
    indirect stores are outside this bounded negative."""
    base = APP_BASE
    arr = u32_array(app)
    slots = [base + 4 * i for i, w in enumerate(arr) if w == 0x40E48C0C]
    slot_set = set(slots)
    refs = []
    for i, w in enumerate(arr):
        va = base + 4 * i
        lit = ldc_literal(w, va)
        if lit and lit[1] in slot_set:
            refs.append((va, lit[0]))
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    windows = [(0x40007264, 0x40007760), (0x40022010, 0x40022340),
               (0x40338E10, 0x40338E34), (0x4039FE30, 0x403A0050)]
    store20 = []
    for lo, hi in windows:
        for ins in md.disasm(bytes(app[lo - base:hi - base]), lo):
            if (ins.mnemonic.startswith("str") or ins.mnemonic.startswith("stm")) and "#0x20" in ins.op_str:
                store20.append((ins.address, ins.mnemonic, ins.op_str))
    return slots, refs, store20


def all_direct_callers(app):
    base = APP_BASE
    arr = u32_array(app)
    out = {}
    for i, x in enumerate(arr):
        if ((x >> 24) & 0xF) in (0xA, 0xB) and ((x >> 28) & 0xF) != 0xF:
            t = btarget(x, base + 4 * i)
            out.setdefault(t, []).append(base + 4 * i)
    return out


# ---------------------------------------------------------------- check groups
def checks_g1_app(inp: Inputs, chk: Checks):
    for name, data in (("APP", inp.app), ("UPD", inp.upd), ("PA0", inp.pa0)):
        hits = [(li, w) for li, w in enumerate(u32_array(data)) if in_target(w)]
        chk.eq("G1-01", len(hits), 0, f"{name} raw aligned target-range words")

    # known GIC-base materialization + read sites (code-backed)
    app_cands, app_win, app_other = scan_a32_materializations(inp.app, APP_BASE)
    chk.eq("G1-02", u32(inp.app, 0x40000F84 - APP_BASE), 0xE3A03541, "APP 0x40000F84 mov r3,#0x10400000")
    chk.eq("G1-02", u32(inp.app, 0x40000F88 - APP_BASE), 0xE3833A01, "APP 0x40000F88 orr r3,#0x1000")
    chk.eq("G1-02", u32(inp.app, 0x40000F8C - APP_BASE), 0xE5D31D18, "APP 0x40000F8C ldrb [r3,#0xd18]")
    chk.eq("G1-02", len(app_win), 0, f"APP chained accesses inside target window: {app_win}")
    chk.true("G1-02", any(r[1] == 0x10401000 and r[3] == "load" and r[4] == 0x10401D18 for r in app_other),
             f"APP GIC-base read at 0x10401D18 expected: {app_other}")

    upd_cands, upd_win, upd_other = scan_a32_materializations(inp.upd, UPD_BASE)
    chk.eq("G1-03", u32(inp.upd, 0x40000208 - UPD_BASE), 0xE3A03541, "UPD 0x40000208 mov r3,#0x10400000")
    chk.eq("G1-03", u32(inp.upd, 0x4000020C - UPD_BASE), 0xE3833A01, "UPD 0x4000020C orr r3,#0x1000")
    chk.eq("G1-03", u32(inp.upd, 0x40000210 - UPD_BASE), 0xE5D31D18, "UPD 0x40000210 ldrb [r3,#0xd18]")
    chk.eq("G1-03", len(upd_win), 0, f"UPD chained accesses inside target window: {upd_win}")
    chk.true("G1-03", any(r[1] == 0x10401000 and r[3] == "load" and r[4] == 0x10401D18 for r in upd_other),
             f"UPD GIC-base read at 0x10401D18 expected: {upd_other}")
    chk.eq("G1-03", len(scan_a32_materializations(inp.pa0, 0)[1]), 0, "PA0 chained accesses inside target window")
    # report candidate counts as informational only (data patterns excluded by chain)


def checks_g1_kernel(inp: Inputs, chk: Checks):
    syms = decode_kallsyms(inp.image)
    k = kernel_scan(inp.image, syms)
    expected = [
        (0x900FD6B4, 0xF0400001), (0x901071E8, 0xF0400001), (0x90107414, 0xF0400001),
        (0x9010DBF8, 0xF04000CF), (0x9010F4C4, 0xF0400003), (0x90206148, 0xF0400031),
        (0x90228A18, 0x10400000), (0x90228E18, 0x10400002), (0x90328010, 0xF0400058),
    ]
    chk.eq("G1-04", k["raw"], expected, "Image raw aligned target-range hits")
    cls = {(va, w): cat for va, w, cat, _ in k["classified"]}
    chk.eq("G1-04", cls[(0x90228A18, 0x10400000)], "data_table_symbol_pc2", "pc2 table hit")
    chk.eq("G1-04", cls[(0x90228E18, 0x10400002)], "data_table_symbol_pc2", "pc2 table hit2")
    chk.true("G1-04", all(cat == "instruction_byte_overlap" for (va, w, cat, _) in k["classified"]
                          if va not in (0x90228A18, 0x90228E18)),
             f"all other kernel hits are Thumb instruction-byte overlaps: {k['classified']}")
    chk.eq("G1-04", k["imm_hits"], [], "kernel function-stream immediate target hits")
    chk.eq("G1-04", k["lit_hits"], [], "kernel function-stream literal-load target hits")


def checks_g1_rootfs(inp: Inputs, chk: Checks):
    rs = inp.rootfs
    chk.eq("G1-05", (rs["files"], rs["bytes"], rs["manifest_sha"]),
           (ROOTFS_FILES, ROOTFS_BYTES, ROOTFS_MANIFEST_SHA), "rootfs manifest")
    chk.eq("G1-05", (rs["n_elf0"], rs["n_elf_any"], rs["elf_headers"]),
           (126, 129, 255), "rootfs ELF header counts")
    chk.eq("G1-05", (rs["exec_sections"], rs["exec_bytes"]),
           (ROOTFS_EXEC_SECTIONS, ROOTFS_EXEC_BYTES), "rootfs exec sections")
    exec_hits = [h for h in rs["raw_hits"] if h[3] == "exec_section"]
    chk.eq("G1-06", len(exec_hits), 2, "rootfs exec-section aligned target-range hits")
    chk.true("G1-06", all(h[0].endswith("bcmdhd.ko") and h[1] in (0x42E88, 0x4FB9C) for h in exec_hits),
             f"both exec hits in bcmdhd.ko .text at file offsets 0x42e88/0x4fb9c: {exec_hits}")
    cats = Counter(h[3] for h in rs["raw_hits"])
    chk.eq("G1-07", (len(rs["raw_hits"]), cats["exec_section"], cats["data_section"], cats["outside_parsed_sections"]),
           (37, 2, 17, 18), "rootfs raw hit classification")
    # no A32 MOVW/MOVT pair constructing a target-range address or the gate
    chk.eq("G1-08", rs["mov_pairs"], [], "rootfs A32 MOVW/MOVT pairs constructing target/gate addresses")


# ---------------------------------------------------------------- G2 helpers
def l1_decode_section(desc):
    if (desc & 3) not in (2, 3):
        return None
    base = desc & 0xFFF00000
    ap = ((desc >> 15) & 1) << 2 | ((desc >> 10) & 3)
    xn = (desc >> 4) & 1
    pxn = desc & 1 if (desc & 3) == 3 else 0
    domain = (desc >> 5) & 0xF
    tex = (desc >> 12) & 7
    c = (desc >> 3) & 1
    b = (desc >> 2) & 1
    s = (desc >> 16) & 1
    return {"base": base, "ap": ap, "xn": xn, "pxn": pxn, "domain": domain,
            "tex": tex, "c": c, "b": b, "s": s, "type": desc & 3}


def checks_g2(inp: Inputs, chk: Checks):
    app = inp.app
    # --- gate address/branch facts
    chk.eq("G2-01", u32(app, 0x40007478 - APP_BASE), 0x40E48C0C, "gate base literal slot 0x40007478")
    w0 = u32(app, 0x40007314 - APP_BASE)
    chk.eq("G2-01", ldc_literal(w0, 0x40007314), (4, 0x40007478), "0x40007314 ldr r4,=0x40E48C0C")
    chk.eq("G2-01", u32(app, 0x400073B0 - APP_BASE), 0xE5943020, "0x400073B0 ldr r3,[r4,#0x20]")
    chk.eq("G2-01", (0x40E48C0C + 0x20), 0x40E48C2C, "gate address arithmetic")
    chk.eq("G2-01", u32(app, 0x400073E0 - APP_BASE), 0xE5953020, "0x400073E0 ldr r3,[r5,#0x20]")
    w = u32(app, 0x4000770C - APP_BASE)
    chk.eq("G2-01", ldc_literal(w, 0x4000770C), (3, 0x40007750), "0x4000770C ldr r3,=0x40E48C0C")
    chk.eq("G2-01", u32(app, 0x40007710 - APP_BASE), 0xE5932020, "0x40007710 ldr r2,[r3,#0x20]")

    chk.eq("G2-02", u32(app, 0x400073B8 - APP_BASE), 0xE3530000, "cmp r3,#0 at 0x400073B8")
    chk.eq("G2-02", u32(app, 0x400073C0 - APP_BASE), 0x0A000004, "beq at 0x400073C0")
    chk.eq("G2-02", btarget(u32(app, 0x400073C0 - APP_BASE), 0x400073C0), 0x400073D8, "beq target")
    chk.eq("G2-02", u32(app, 0x400073C4 - APP_BASE), 0xEB00026D, "bl at 0x400073C4")
    chk.eq("G2-02", btarget(u32(app, 0x400073C4 - APP_BASE), 0x400073C4), 0x40007D80, "bl release target")
    chk.eq("G2-02", u32(app, 0x400073E8 - APP_BASE), 0xE3530000, "second gate cmp")
    chk.eq("G2-02", btarget(u32(app, 0x400073EC - APP_BASE), 0x400073EC), 0x40007428, "second gate skip target")
    chk.eq("G2-02", btarget(u32(app, 0x40007718 - APP_BASE), 0x40007718), 0x40007738, "cmdline gate skip target")

    # --- result word
    chk.eq("G2-03", u32(app, 0x40003424 - APP_BASE), 0x40E48C30, "result literal 0x40003424")
    chk.eq("G2-03", 0x40E48C0C + 0x24, 0x40E48C30, "result address = base+0x24")
    chk.eq("G2-03", u32(app, 0x400073C8 - APP_BASE), 0xE3500000, "cmp r0,#0 after release")
    chk.eq("G2-03", u32(app, 0x400073D0 - APP_BASE), 0x05843024, "streq r3,[r4,#0x24] writes 1")
    chk.eq("G2-03", u32(app, 0x400073DC - APP_BASE), 0xE5853024, "str r3,[r5,#0x24] writes 0")
    chk.eq("G2-03", u32(app, 0x4000777C - APP_BASE), 0xE5932024, "G reads result +0x24")
    chk.eq("G2-03", u32(app, 0x400032CC - APP_BASE), 0xE59F3150, "bootm loads result literal")
    chk.eq("G2-03", ldc_literal(u32(app, 0x400032CC - APP_BASE), 0x400032CC), (3, 0x40003424),
           "bootm literal target")
    chk.eq("G2-03", u32(app, 0x400032D0 - APP_BASE), 0xE5933000, "bootm reads [0x40E48C30]")
    chk.eq("G2-03", btarget(u32(app, 0x400073D4 - APP_BASE), 0x400073D4), 0x40007470,
           "result=1 path returns via 0x40007470")
    chk.eq("G2-03", u32(app, 0x400073CC - APP_BASE), 0x03A03001, "moveq r3,#1 before streq")
    chk.eq("G2-03", u32(app, 0x400073D8 - APP_BASE), 0xE3A03000, "mov r3,#0 before str")

    # --- release initiator / restore A handshake
    # sole direct callers in APP (single branch scan)
    callers = all_direct_callers(app)

    def direct_callers(tgt):
        return callers.get(tgt, [])

    chk.eq("G2-04", direct_callers(0x40007D80), [0x400073C4], "release initiator sole direct caller")
    chk.eq("G2-04", direct_callers(0x400078E8), [0x40007D84], "loader sole direct caller")
    chk.eq("G2-04", direct_callers(0x40007E58), [0x400014E0], "restore A sole direct caller")
    chk.eq("G2-04", direct_callers(0x4000826C), [0x400014FC], "restore B sole direct caller")
    chk.eq("G2-04", u32(app, 0x40007DEC - APP_BASE), 0xE300320B, "release movw r3,#0x20b")
    chk.eq("G2-04", u32(app, 0x40007DF0 - APP_BASE), 0xE5853000, "release posts 0x20b to mailbox")
    chk.eq("G2-04", u32(app, 0x40007DF4 - APP_BASE), 0xE300430B, "release movw r4,#0x30b")
    chk.eq("G2-04", u32(app, 0x40007E30 - APP_BASE), 0xE5953000, "release polls mailbox")
    chk.eq("G2-04", u32(app, 0x40007E34 - APP_BASE), 0xE1530004, "release cmp ack 0x30b")
    chk.eq("G2-04", btarget(u32(app, 0x40007E38 - APP_BASE), 0x40007E38), 0x40007DFC, "release poll loop")
    chk.eq("G2-04", u32(app, 0x40007E3C - APP_BASE), 0xE3A00000, "release success returns 0")
    chk.eq("G2-04", u32(app, 0x40007E44 - APP_BASE), 0xE3A00001, "release loader-fail returns 1")
    chk.eq("G2-04", u32(app, 0x40007EA8 - APP_BASE), 0xE300330B, "restore A movw r3,#0x30b")
    chk.eq("G2-04", u32(app, 0x40007EAC - APP_BASE), 0xE5853000, "restore A writes ack 0x30b")
    chk.eq("G2-04", u32(app, 0x40007E60 - APP_BASE), 0xE5934010, "restore A reads blob entry +0x10")
    chk.eq("G2-04", u32(app, 0x40007E64 - APP_BASE), 0xE3540000, "restore A checks entry != 0")
    chk.eq("G2-04", btarget(u32(app, 0x40007E68 - APP_BASE), 0x40007E68), 0x40007F90, "bad-PC branch")

    # --- gate writer search
    all_gate_lits = []
    pat_gate = struct.pack("<I", 0x40E48C2C)
    for nm, data in (("APP", app), ("UPD", inp.upd), ("PA0", inp.pa0), ("Image", inp.image)):
        all_gate_lits.append((nm, bytes(data[:len(data) - (len(data) % 4)]).count(pat_gate)))
    if inp.rootfs is not None:
        all_gate_lits.append(("rootfs", inp.rootfs["gate_hits"]))
    chk.eq("G2-05", all_gate_lits, [("APP", 0), ("UPD", 0), ("PA0", 0), ("Image", 0), ("rootfs", 0)],
           "no literal word 0x40E48C2C in held images")
    slots, refs, store20 = scan_gate_stores(app)
    chk.eq("G2-05", len(slots), 17, "struct base 0x40E48C0C literal slots")
    chk.eq("G2-05", len(refs), 21, "code LDR-literal references to struct base")
    chk.eq("G2-05", store20, [], "no A32 store [base,#0x20] in gate-struct reference windows")
    # gate inside loader BSS-clear range [0x40E37C00,0x40E68880) (T-285, host-gated)
    chk.true("G2-05", 0x40E37C00 <= 0x40E48C2C < 0x40E68880, "gate in BSS clear range")
    chk.eq("G2-05", u32(app, 0x40000B1C - APP_BASE), 0x00E37C00, "BSS clear start literal")
    chk.eq("G2-05", u32(app, 0x40000B2C - APP_BASE), 0x00E68858, "BSS clear end literal")

    # --- blob A
    chk.eq("G2-06", [u32(app, a - APP_BASE) for a in (0x40007D48, 0x40007E4C, 0x40007FA8)],
           [0x40E48C60, 0x40E48C60, 0x40E48C60], "blob A base literals")
    chk.eq("G2-06", u32(app, 0x40007998 - APP_BASE), 0xE3A020F4, "memcpy length 0xF4")
    chk.eq("G2-06", u32(app, 0x4000799C - APP_BASE), 0xE1A00006, "memcpy dst r6=0x40E48C60")
    chk.eq("G2-06", u32(app, 0x400079A0 - APP_BASE), 0xEB000479, "memcpy call")
    chk.eq("G2-06", btarget(u32(app, 0x400079A0 - APP_BASE), 0x400079A0), 0x40008B8C, "memcpy target")
    chk.eq("G2-06", ldc_literal(u32(app, 0x40007F5C - APP_BASE), 0x40007F5C), (3, 0x40007FA8), "restore A reloads base")
    chk.eq("G2-06", u32(app, 0x40007F60 - APP_BASE), 0xE59330C0, "ldr r3,[r3,#0xc0]")
    chk.eq("G2-06", u32(app, 0x40007F64 - APP_BASE), 0xEE013F30, "mcr ACTLR")
    chk.eq("G2-06", 0x40E48C60 + 0xC0, 0x40E48D20, "blob A ACTLR address")
    chk.eq("G2-06", u32(app, 0x40007F68 - APP_BASE), 0xE59F3038, "SCTLR base reload")
    chk.eq("G2-06", u32(app, 0x40007F6C - APP_BASE), 0xE59330BC, "ldr SCTLR +0xbc")
    chk.eq("G2-06", u32(app, 0x40007F70 - APP_BASE), 0xEE013F10, "mcr SCTLR")

    # --- blob B
    chk.eq("G2-07", [u32(app, a - APP_BASE) for a in (0x40D5DC40, 0x40D5DC44)], [0xFC, 0x100],
           "DRAM size global pair [0xFC,0x100]")
    chk.eq("G2-07", [u32(app, a - APP_BASE) for a in
                     (0x40002B38, 0x40002B48, 0x40002B4C, 0x40002B50,
                      0x40002B68, 0x40002B78, 0x40002B7C, 0x40002B80)],
           [0xE59F3010, 0xE5930000, 0xE12FFF1E, 0x40D5DC40,
            0xE59F3010, 0xE5930004, 0xE12FFF1E, 0x40D5DC40],
           "2b38/2b68 getter helpers load globals 0x40D5DC40/+4")
    chk.eq("G2-07", ldc_literal(u32(app, 0x40002B38 - APP_BASE), 0x40002B38), (3, 0x40002B50),
           "0x40002B38 literal target 0x40002B50")
    chk.eq("G2-07", ldc_literal(u32(app, 0x40002B68 - APP_BASE), 0x40002B68), (3, 0x40002B80),
           "0x40002B68 literal target 0x40002B80")
    mailbox = (((0xFC + 0x100) << 20) + 0x40000000 + 0x4000) & 0xFFFFFFFF
    bp = (((0xFC + 0x100) << 20) + 0x40000000 + 0x4100) & 0xFFFFFFFF
    chk.eq("G2-07", mailbox, 0x5FC04000, "mailbox arithmetic")
    chk.eq("G2-07", bp, 0x5FC04100, "blob B base arithmetic")
    chk.eq("G2-07", [u32(app, a - APP_BASE) for a in (0x40008288, 0x4000828C, 0x40008290, 0x40008294)],
           [0xE1A04A00, 0xE2844101, 0xE2844C41, 0xE5945000], "restore B base computation instructions")
    chk.eq("G2-07", u32(app, 0x400082DC - APP_BASE), 0xE3A03FC2, "mov r3,#0x308")
    chk.eq("G2-07", u32(app, 0x400082E0 - APP_BASE), 0xE5863000, "restore B writes ack 0x308")
    chk.eq("G2-07", u32(app, 0x4000835C - APP_BASE), 0xE59430B0, "ldr r3,[r4,#0xb0]")
    chk.eq("G2-07", u32(app, 0x40008360 - APP_BASE), 0xEE013F30, "restore B mcr ACTLR")
    chk.eq("G2-07", bp + 0xB0, 0x5FC041B0, "blob B ACTLR address")
    chk.eq("G2-07", u32(app, 0x40008364 - APP_BASE), 0xE59430AC, "ldr SCTLR +0xac")
    chk.eq("G2-07", u32(app, 0x40008368 - APP_BASE), 0xEE013F10, "restore B mcr SCTLR")

    # --- state dispatch / restore B trigger
    chk.eq("G2-08", u32(app, 0x400085C4 - APP_BASE), 0x40E48D58, "state byte literal")
    chk.eq("G2-08", u32(app, 0x400083B8 - APP_BASE), 0xE59F3204, "state dispatch loads state literal")
    chk.eq("G2-08", ldc_literal(u32(app, 0x400083B8 - APP_BASE), 0x400083B8), (3, 0x400085C4),
           "state dispatch literal target")
    chk.eq("G2-08", u32(app, 0x400083C0 - APP_BASE), 0xE5D32000, "ldrb r2,[r3] state")
    chk.eq("G2-08", u32(app, 0x400083C4 - APP_BASE), 0xE3520007, "cmp state,#7")
    chk.eq("G2-08", u32(app, 0x400083C8 - APP_BASE), 0x979FF102, "ldrls pc,[pc,r2,lsl#2]")
    table = [u32(app, a - APP_BASE) for a in range(0x400083D0, 0x400083F0, 4)]
    chk.eq("G2-08", table, [0x400083F0, 0x400085B0, 0x40008418, 0x40008420,
                            0x4000849C, 0x400085B0, 0x400085B0, 0x40008528], "state table")
    chk.eq("G2-08", table[4], 0x4000849C, "state 4 handler")
    chk.eq("G2-08", [u32(app, a - APP_BASE) for a in (0x4000849C, 0x400084A0, 0x400084A4)],
           [0xE3A02101, 0xE3A03201, 0xE58322F4], "state4 writes 0x100002F4=0x40000000")
    chk.eq("G2-08", u32(app, 0x400084D4 - APP_BASE), 0xE3A03F82, "state4 mov r3,#0x208")
    chk.eq("G2-08", u32(app, 0x400084D8 - APP_BASE), 0xE5843000, "state4 posts 0x208")
    chk.eq("G2-08", u32(app, 0x40008518 - APP_BASE), 0xE5943000, "state4 polls mailbox")
    chk.eq("G2-08", u32(app, 0x4000851C - APP_BASE), 0xE3530FC2, "state4 cmp 0x308")
    chk.eq("G2-08", btarget(u32(app, 0x40008520 - APP_BASE), 0x40008520), 0x400084E4, "state4 poll loop")
    chk.eq("G2-08", [u32(app, a - APP_BASE) for a in (0x4000859C, 0x400085A0, 0x400085A4)],
           [0xE59F3020, 0xE3A02001, 0xE5C32000], "state4 sets state byte=1 after 0x308")
    chk.eq("G2-08", ldc_literal(u32(app, 0x4000859C - APP_BASE), 0x4000859C), (3, 0x400085C4),
           "state=1 write literal target")
    chk.eq("G2-08", u32(app, 0x4000824C - APP_BASE), 0xE59F3004, "state getter loads literal")
    chk.eq("G2-08", ldc_literal(u32(app, 0x4000824C - APP_BASE), 0x4000824C), (3, 0x40008258),
           "state getter literal target")
    chk.eq("G2-08", u32(app, 0x40008258 - APP_BASE), 0x40E48D58, "state getter literal")
    chk.eq("G2-08", u32(app, 0x4000825C - APP_BASE), 0xE59F3004, "state setter loads literal")
    chk.eq("G2-08", u32(app, 0x40008268 - APP_BASE), 0x40E48D58, "state setter literal")

    # --- live CPU0 L1 readability
    l1 = inp.l1
    chk.eq("G2-09", (len(l1), sum(l1.values()) & 0xFFFFFFFF), (L1_COUNT, L1_SUM), "L1 map count/sum")
    d40e = l1.get("0x40e")
    d5fc = l1.get("0x5fc")
    s40e = l1_decode_section(d40e)
    s5fc = l1_decode_section(d5fc)
    chk.true("G2-09", s40e is not None and s5fc is not None, "both sections decode")
    if s40e is None or s5fc is None:
        return
    chk.eq("G2-09", d40e, 0x40E15406, "L1[0x40e]")
    chk.eq("G2-09", d5fc, 0x5FC15406, "L1[0x5fc]")
    for idx, s, desc in ((0x40E, s40e, d40e), (0x5FC, s5fc, d5fc)):
        chk.eq("G2-09", (s["base"], s["ap"], s["xn"], s["domain"], s["tex"], s["c"], s["b"], s["s"]),
               (idx << 20, 0b001, 0, 0, 0b101, 0, 1, 1), f"L1[0x{idx:X}] decode")
        chk.true("G2-09", s["ap"] == 0b001, f"L1[0x{idx:X}] PL1 RW/PL0 RW readable")
    for addr in (0x40E48C2C, 0x40E48C30, 0x40E48D20, 0x40E48D58):
        chk.true("G2-09", (s40e["base"] <= addr < s40e["base"] + 0x100000), f"{hex(addr)} in 0x40E section")
    for addr in (0x5FC04000, 0x5FC041B0):
        chk.true("G2-09", (s5fc["base"] <= addr < s5fc["base"] + 0x100000), f"{hex(addr)} in 0x5FC section")
    # 0x5FC region identity: inside 0x400..0x77F iCatos 896 MiB identity span; not 0x780..0x7FB RO Linux mem
    chk.true("G2-10", 0x400 <= 0x5FC <= 0x77F, "0x5FC in 0x400..0x77F iCatos span")
    chk.eq("G2-10", mailbox, 0x5FC04000, "mailbox = shared AMP mailbox")
    chk.eq("G2-10", bp, 0x5FC04100, "blob B = mailbox+0x100")
    chk.eq("G2-10", 0x5FC041B0 - bp, 0xB0, "ACTLR offset in blob B")

    # --- ACTLR.SMP arithmetic/citation context
    actlr = 0x6040
    chk.eq("G2-11", (actlr & 0x3F, (actlr >> 6) & 1, (actlr >> 13) & 3),
           (0, 1, 3), "0x6040 decode: bits[5:0]=0, bit6 SMP=1, bits[14:13]=11")
    chk.eq("G2-11", actlr, (1 << 6) | (1 << 13) | (1 << 14),
           "0x6040 == bit6|bit13|bit14 (only bits 6,13,14 set)")


def checks_g2_extra(inp: Inputs, chk: Checks):
    """Bounded extra negative: A32 MOVW/MOVT pairs constructing the gate or
    direct-field addresses in the held images (also fixed no-literal checks)."""
    targets = [0x40E48C2C]
    pairs = []
    for nm, data in (("APP", inp.app), ("UPD", inp.upd), ("PA0", inp.pa0), ("Image", inp.image)):
        arr = u32_array(data)
        low_words = {}
        # build movw lows for target low16
        for i, w in enumerate(arr):
            mv = mov16_fields(w)
            if mv and mv[0] == "movw" and mv[2] in (0x8C2C,):
                low_words.setdefault(mv[1], []).append((i, mv[2]))
        for i, w in enumerate(arr):
            mv = mov16_fields(w)
            if mv and mv[0] == "movt" and mv[2] == 0x40E4:
                for j, low in low_words.get(mv[1], []):
                    if abs(i - j) <= 4:
                        val = (mv[2] << 16) | low
                        if val in targets:
                            pairs.append((nm, hex(APP_BASE + 4 * j), hex(APP_BASE + 4 * i), hex(val)))
    chk.eq("G2-05", pairs, [], "A32 MOVW/MOVT pair constructing gate in APP/UPD/PA0/Image")
    for val in (0x40E48D20, 0x5FC041B0, 0x40E48C2C):
        pat = struct.pack("<I", val)
        counts = []
        for nm, data in (("APP", inp.app), ("UPD", inp.upd), ("PA0", inp.pa0), ("Image", inp.image)):
            counts.append((nm, bytes(data[:len(data) - (len(data) % 4)]).count(pat)))
        if inp.rootfs is not None:
            counts.append(("rootfs", inp.rootfs["literal_hits"][hex(val)]))
        chk.true("G2-06" if val == 0x40E48D20 else ("G2-07" if val == 0x5FC041B0 else "G2-05"),
                 all(c == 0 for _, c in counts),
                 "exact literal %#x absent in held images: %s" % (val, counts))


# ---------------------------------------------------------------- driver
def run_baseline():
    inp = Inputs()
    inp.rootfs_map = load_rootfs_map()
    inp.rootfs = rootfs_scan(inp.rootfs_map)
    chk = Checks()
    checks_g1_app(inp, chk)
    checks_g1_kernel(inp, chk)
    checks_g1_rootfs(inp, chk)
    checks_g2(inp, chk)
    checks_g2_extra(inp, chk)
    print("T-419 baseline checks")
    for cid in sorted(chk.results):
        ok, detail = chk.results[cid]
        print(f"  [{'PASS' if ok else 'FAIL'}] {cid} {detail}")
    print(f"TOTAL {len(chk.results)} unique checks, "
          f"{sum(1 for v in chk.results.values() if v[0])} passed, "
          f"{sum(1 for v in chk.results.values() if not v[0])} failed")
    return inp, chk


def set32(data: bytearray, off: int, value: int):
    struct.pack_into("<I", data, off, value)


def run_self_test(inp: Inputs, base_results):
    """Each mutant changes a byte/word (address/base/operand) in a copy and
    must make its named check fail."""
    mutants = []

    def add(name, target, mutate, group):
        mutants.append((name, target, mutate, group))

    # G1 APP
    def app_w(i, va, val):
        set32(i.app, va - APP_BASE, val)

    add("APP GIC materialization word 0x40000F84 altered", "G1-02",
        lambda i: app_w(i, 0x40000F84, 0xE3A03501), "g1_app")
    add("UPD GIC materialization word 0x40000208 altered", "G1-03",
        lambda i: set32(i.upd, 0x208, 0xE3A03501), "g1_app")
    add("APP raw target word 0x10400000 injected at 0x40E38000", "G1-01",
        lambda i: set32(i.app, 0xE38000, 0x10400000), "g1_app")
    # G2 gate base/address/load/branch operands
    add("gate base literal 0x40E48C0C -> 0x40E48C10", "G2-01",
        lambda i: app_w(i, 0x40007478, 0x40E48C10), "g2")
    add("gate load offset +0x20 -> +0x24", "G2-01",
        lambda i: app_w(i, 0x400073B0, 0xE5943024), "g2")
    add("release BL target consumed by gate changed", "G2-02",
        lambda i: app_w(i, 0x400073C4, 0xEB00026C), "g2")
    add("result literal 0x40E48C30 -> 0x40E48C34", "G2-03",
        lambda i: app_w(i, 0x40003424, 0x40E48C34), "g2")
    add("result store offset +0x24 -> +0x20", "G2-03",
        lambda i: app_w(i, 0x400073D0, 0x05843020), "g2")
    add("G result read offset +0x24 -> +0x20", "G2-03",
        lambda i: app_w(i, 0x4000777C, 0xE5932020), "g2")
    add("restore A caller address changed", "G2-04",
        lambda i: app_w(i, 0x400014E0, 0xEB001A5B), "g2")
    add("literal 0x40E48C2C injected into APP", "G2-05",
        lambda i: set32(i.app, 0xE38004, 0x40E48C2C), "g2")
    add("gate reference-window load changed to store +0x20", "G2-05",
        lambda i: app_w(i, 0x400073B0, 0xE5843020), "g2")
    # blob A
    add("blob A base literal 0x40E48C60 -> 0x40E48C64", "G2-06",
        lambda i: app_w(i, 0x40007FA8, 0x40E48C64), "g2")
    add("blob A ACTLR offset +0xC0 -> +0xC4", "G2-06",
        lambda i: app_w(i, 0x40007F60, 0xE59330C4), "g2")
    add("blob A mcr ACTLR changed to SCTLR", "G2-06",
        lambda i: app_w(i, 0x40007F64, 0xEE013F10), "g2")
    # blob B
    add("DRAM global 0xFC -> 0xFD (base arithmetic)", "G2-07",
        lambda i: app_w(i, 0x40D5DC40, 0xFD), "g2")
    add("blob B ACTLR offset +0xB0 -> +0xB4", "G2-07",
        lambda i: app_w(i, 0x4000835C, 0xE59430B4), "g2")
    add("blob B ack 0x308 literal changed", "G2-07",
        lambda i: app_w(i, 0x400082DC, 0xE3A03FC3), "g2")
    # state dispatch / state byte
    add("state byte literal 0x40E48D58 -> 0x40E48D5C", "G2-08",
        lambda i: app_w(i, 0x400085C4, 0x40E48D5C), "g2")
    add("state table entry 4 -> 0x400084A0", "G2-08",
        lambda i: app_w(i, 0x400083E0, 0x400084A0), "g2")
    add("state4 mailbox 0x208 literal changed", "G2-08",
        lambda i: app_w(i, 0x400084D4, 0xE3A03F83), "g2")
    # L1 map readability / identity
    add("L1[0x5fc] AP bits cleared (readability)", "G2-09",
        lambda i: i.l1.__setitem__("0x5fc", 0x5FC15006), "g2")
    add("L1[0x40e] base changed to 0x40D", "G2-09",
        lambda i: i.l1.__setitem__("0x40e", 0x40D15406), "g2")
    add("L1[0x3f0] fingerprint changes (count/sum)", "G2-09",
        lambda i: i.l1.__setitem__("0x3f0", 0x3F006401 ^ 0x100), "g2")

    passed = 0
    print("T-419 self-test mutants (each must bite its named check)")
    for name, target, mutate, group in mutants:
        mi = inp.copy_core()
        mutate(mi)
        chk = Checks()
        if group == "g1_app":
            checks_g1_app(mi, chk)
        elif group == "g2":
            checks_g2(mi, chk)
        else:
            raise AssertionError(group)
        ok = (target in chk.results and not chk.results[target][0])
        if ok:
            passed += 1
            print(f"  [BITE] {target}: {name} -> {chk.results[target][1]}")
        else:
            print(f"  [MISS] {target}: {name} (result={chk.results.get(target)})")
    print(f"TOTAL {passed}/{len(mutants)} mutants bit their target check")
    return passed == len(mutants)


def main():
    inp, base = run_baseline()
    all_ok = all(v[0] for v in base.results.values())
    if "--self-test" in sys.argv:
        all_ok = run_self_test(inp, base.results) and all_ok
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
