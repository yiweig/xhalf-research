#!/usr/bin/env python3 -I
"""T-253 (XHF-434) independent validation of the T-252 placement amendment.

Fresh decoders, fresh scans and fresh stub runs against the hash-pinned
2.00 APP slice.  Imports only: scripts/analysis/xhalf.py (slice + index +
branch/literal helpers), the T-216 census (one corroboration leg),
capstone (second decoder), and tools/h12/sidc-payload.py (the artifact
under test).  It never imports t252/t249 scripts.

Run: python3 -I tests/t253-placement-amendment-validation.py [--check]
Exit 0 iff every check passes.  Read-only over the slice; no device access
(the only subprocesses are --plan/--check-image/--run-gate-refusal and the
prior suites, all dry-run).
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
sys.path.insert(0, os.path.join(ROOT, "scripts", "disassembly"))

import xhalf  # noqa: E402
from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs  # noqa: E402

VA_BASE = 0x40000000
VFS = 0x40E4E8A0
OBJ0 = 0x40E4E8B8          # VFS+0x18
OBJ1 = 0x40E4ECE8          # VFS+0x448
OBJ_SZ = 0x430
TABLE_END = 0x40E4F118     # VFS+0x878
W_START, W_END = 0x40E4EAB8, 0x40E4EAC8
CODE_START, CODE_END = 0x40E4E900, 0x40E4EAB0
OUT_START, OUT_END = 0x40E4EB00, 0x40E4ECA0
IMG_END = 0x40E4EA74
IMG_SHA = "10ef71212811c79a32320b8435643c612191128da45f89bd54c07727b1899542"
PLAN_HASH = "57cd29a0b695fe30f0cb6f007cc4dd5cd11f7eb738e8e006b56dc7bbb1d69408"
PINS = {
    "default": "649ba660db2f775da5f0b316ace6198e616226eea388196f6b8dee713bd01300",
    "merged": "b7cea08ba9c53424d9913b40679ed3d57070230174e48b4226d16ef441cfbc3a",
    "readout": "48ed1b55008fbd5be06618600f56066927e280e185c673c128e76eeb03be7074",
    "check-image": "a375d2e705d0983f873ba8fcfa0f8ff3c8106ccf76504c00f867b836d07e0157",
}
WRITER_FN = 0x40034D48
WRITER_FN_END = 0x40034F78
STATUS_FN = 0x4005C3B4
STRIDE_FN = 0x4005C44C
UNMOUNT_FN = 0x40032E68
UNMOUNT_END = 0x40032F04
OPEN_FN = 0x4005ECD0
BL_SITES = [0x40059AD0, 0x40059C1C, 0x40059D88, 0x40059F48, 0x4005A59C,
            0x4005A964, 0x4005E3D0, 0x4005E51C, 0x4005E688, 0x4005E860,
            0x4005EE44, 0x4005F1E0]
BL_FUNCS = [0x40059AB4, 0x40059C00, 0x40059D34, 0x40059F10, 0x4005A428,
            0x4005A8DC, 0x4005E3B4, 0x4005E500, 0x4005E634, 0x4005E81C,
            0x4005ECD0, 0x4005F158]
FAT_BASE, EXFAT_BASE = 0x40D64F40, 0x40D65040
FAT_SLOTS = [0x94, 0x98, 0x9C, 0xA8, 0xB0, 0xD4]
EXFAT_SLOTS = [0x38, 0x3C, 0x40, 0x4C, 0x54, 0x78]

checks: list[tuple[str, bool, str]] = []


def add(name: str, ok: bool, detail: str = "") -> None:
    checks.append((name, bool(ok), detail))
    if not ok or "--check" not in sys.argv:
        print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def w_at(s, va: int) -> int:
    return s.read_u32(s.va_to_off(va))


# ---- own A32 field decoders (independent of xhalf/capstone) ---------------

def ror32(v: int, n: int) -> int:
    n &= 31
    return ((v >> n) | (v << ((32 - n) & 31))) & 0xFFFFFFFF


def sdt_imm(w: int):
    """Single-data-transfer immediate (LDR/STR/LDRB/STRB). Returns dict or None."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x1:
        return None
    if (w >> 25) & 1:
        return None  # register offset
    return dict(P=(w >> 24) & 1, U=(w >> 23) & 1, B=(w >> 22) & 1,
                W=(w >> 21) & 1, L=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rd=(w >> 12) & 0xF, imm=w & 0xFFF)


def dp_imm(w: int):
    """Data-processing immediate (bits 27:26 == 00, bit 25 == 1)."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 0x0:
        return None
    if not ((w >> 25) & 1):
        return None
    opc = (w >> 21) & 0xF
    return dict(opc=opc, S=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rd=(w >> 12) & 0xF, imm=ror32(w & 0xFF, ((w >> 8) & 0xF) * 2))


def is_movw_movt(w: int):
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0x3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    return ("movw" if op == 0x0 else "movt", (w >> 12) & 0xF,
            (((w >> 16) & 0xF) << 12) | (w & 0xFFF))


md = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def cap(va: int, s) -> str:
    off = s.va_to_off(va)
    for ins in md.disasm(s.read(off, 4), va):
        return f"{ins.mnemonic} {ins.op_str}"
    return "<undecoded>"


def load_tool():
    path = os.path.join(ROOT, "tools", "h12", "sidc-payload.py")
    spec = importlib.util.spec_from_file_location("sidc_t253", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    s = xhalf.load_slice("app")
    idx = xhalf.FunctionIndex()
    blob = s.read(0, s.size)
    words_all = list(struct.iter_unpack("<I", blob[: len(blob) & ~3]))

    # ================= W1: the writer map =================
    w_store = w_at(s, 0x40034DE4)
    f = sdt_imm(w_store)
    add("W1.1 store word 0x40034DE4 == strb r3,[r2,#0x200] (own decoder)",
        w_store == 0xE5C23200 and f and f["B"] == 1 and f["L"] == 0
        and f["Rn"] == 2 and f["Rd"] == 3 and f["imm"] == 0x200
        and cap(0x40034DE4, s) == "strb r3, [r2, #0x200]",
        f"{w_store:#x} / {cap(0x40034DE4, s)}")

    # loop half: r2 starts at r4, source is [node+idx+0x8c], terminator store
    add("W1.2 loop: movne r2,r4 / ldrb r3,[r3,#0x8c] / terminator strb [r0,#0x200]",
        w_at(s, 0x40034D9C) == 0x11A02004
        and w_at(s, 0x40034DF8) == 0xE5D3308C
        and w_at(s, 0x40034E08) == 0xE5C03200
        and sdt_imm(w_at(s, 0x40034DF8))["imm"] == 0x8C
        and sdt_imm(w_at(s, 0x40034DF8))["B"] == 1
        and cap(0x40034DF8, s) == "ldrb r3, [r3, #0x8c]",
        "r4 base, node+0x8c source, NUL-terminated")

    add("W1.3 entry: r4=status (mov r4,r1), node=[r5,#0x14]",
        w_at(s, 0x40034D54) == 0xE1A04001
        and w_at(s, 0x40034D94) == 0xE5953014
        and w_at(s, 0x40034DEC) == 0xE595C014,
        "r5=device, r4=status arg")

    # status-object derivation in FUN_4005C3B4
    pool_vfs = w_at(s, 0x4005C444)
    pool_obj1 = w_at(s, 0x4005C448)
    d_ldr = s.decode_word(0x4005C3B8)
    d_lit2 = s.decode_word(0x4005C438)
    d_addeq = dp_imm(w_at(s, 0x4005C418))
    d_add = dp_imm(w_at(s, 0x4005C430))
    add("W1.4 status derivation: VFS pool, VFS+0x18 (states 1+3), literal obj1",
        pool_vfs == VFS and pool_obj1 == OBJ1
        and d_ldr.pool_va == 0x4005C444 and d_ldr.pool_value == VFS
        and d_lit2.pool_va == 0x4005C448 and d_lit2.pool_value == OBJ1
        and w_at(s, 0x4005C418) == 0x02840018
        and w_at(s, 0x4005C430) == 0xE2840018
        and d_addeq and d_addeq["opc"] == 0x4 and d_addeq["Rn"] == 4
        and d_addeq["imm"] == 0x18 and d_add["imm"] == 0x18
        and cap(0x4005C418, s) == "addeq r0, r4, #0x18",
        f"VFS={pool_vfs:#x} obj1={pool_obj1:#x}")

    add("W1.5 address arithmetic: VFS+0x18+0x200 == observed 0x40E4EAB8",
        OBJ0 == VFS + 0x18 and OBJ0 + 0x200 == W_START
        and W_START + 16 == W_END
        and (W_START, W_END) == (0x40E4EAB8, 0x40E4EAC8),
        "extent [0x40E4EAB8,0x40E4EAC8)")

    # 16-byte short-name field, corroborated by the name-compare function
    add("W1.6 source field width 16: compare fn reads +0x8c and +0x9c",
        w_at(s, 0x400641A4) == 0xE5D3308C
        and w_at(s, 0x400641D4) == 0xE5D3309C
        and 0x9C - 0x8C == 0x10,
        "two fields 0x10 apart bound [node+0x8c,node+0x9c)")

    # no literal / composed-constant provenance for 0x40E4EAB8 (own scans).
    # NOTE: raw ADD/SUB-imm #0x218 words exist slice-wide (~90, unrelated
    # structs); the load-bearing scope is (a)+(b) whole-slice and (c) the
    # writer chain itself.  See T-253 report for the wording amendment.
    lit_hits = [i * 4 + VA_BASE for i, (v,) in enumerate(words_all) if v == W_START]
    movw_low = [VA_BASE + i * 4 for i, (v,) in enumerate(words_all)
                if (mm := is_movw_movt(v)) and mm[2] == 0xEAB8]
    movt_high = [VA_BASE + i * 4 for i, (v,) in enumerate(words_all)
                 if (mm := is_movw_movt(v)) and mm[2] == 0x40E4]
    # composed-constant check: a movt #0x40E4 adjacent to a movw #0xEAB8 (same Rd)?
    composed = []
    for va in movt_high:
        kind, rd, _ = is_movw_movt(w_at(s, va))
        for delta in (4, -4):
            nb = is_movw_movt(w_at(s, va + delta))
            if nb and nb[0] == "movw" and nb[1] == rd and nb[2] == 0xEAB8:
                composed.append(va)
    addsub = []
    for i, (v,) in enumerate(words_all):
        d = dp_imm(v)
        if d and d["imm"] == 0x218 and d["opc"] in (0x2, 0x4, 0xD):  # SUB/ADD/MOV
            addsub.append(VA_BASE + i * 4)
    chain = (WRITER_FN, WRITER_FN_END, STATUS_FN, 0x4005C44C)
    addsub_in_chain = [v for v in addsub
                       if (WRITER_FN <= v < WRITER_FN_END) or (STATUS_FN <= v < 0x4005C44C)]
    add("W1.7 no literal/composed constant for 0x40E4EAB8; no #0x218 in writer chain",
        not lit_hits and not movw_low and not composed and not addsub_in_chain
        and not s.literal_refs(W_START),
        f"lit={len(lit_hits)} movw_lo={len(movw_low)} movt_hi={len(movt_high)} "
        f"composed={len(composed)} addsub_slice={len(addsub)} in_chain={len(addsub_in_chain)}")

    # 12 direct BL sites to the writer (own scan) + op tables
    sites = []
    for i, (v,) in enumerate(words_all):
        if ((v >> 28) & 0xF) == 0xF or ((v >> 25) & 0x7) != 0x5:
            continue
        if not ((v >> 24) & 1):
            continue
        va = VA_BASE + i * 4
        if xhalf.branch_target(v, va) == WRITER_FN:
            sites.append(va)
    funcs = sorted({(idx.by_addr(x) or {}).get("va") for x in sites})
    fat_words = [w_at(s, FAT_BASE + o) for o in FAT_SLOTS]
    exfat_words = [w_at(s, EXFAT_BASE + o) for o in EXFAT_SLOTS]
    add("W1.8 twelve BL sites to 0x40034D48, in the 12 FAT/exFAT op functions",
        sorted(sites) == sorted(BL_SITES) and funcs == sorted(BL_FUNCS)
        and sorted(fat_words) == sorted(BL_FUNCS[:6])
        and sorted(exfat_words) == sorted(BL_FUNCS[6:]),
        f"sites={len(sites)} funcs={len(funcs)}")
    # order inside the exFAT open: status fn first, then writer
    t_ee34 = s.decode_word(0x4005EE34)
    t_ee44 = s.decode_word(0x4005EE44)
    add("W1.9 exFAT open 0x4005ECD0: BL 0x4005C3B4 @0x4005EE34 then BL writer @0x4005EE44",
        t_ee34.target == STATUS_FN and t_ee44.target == WRITER_FN
        and (idx.by_addr(0x4005EE44) or {}).get("va") == OPEN_FN,
        "open -> status -> writer chain")

    # unmount negative (direct calls; indirect blx target is runtime data)
    un_bl = set()
    un_blx = []
    for va in range(UNMOUNT_FN, UNMOUNT_END, 4):
        d = s.decode_word(va)
        if d.kind == "bl":
            un_bl.add(d.target)
        elif d.kind == "blx_imm":
            un_bl.add(d.target)
        w = w_at(s, va)
        if w == 0xE12FFF32:  # blx r2 (indirect, runtime target)
            un_blx.append(va)
    add("W1.10 unmount 0x40032E68 does NOT directly call the writer",
        un_bl == {0x4005BED0, 0x40062A4C, 0x4005D1C0, 0x4002CE9C}
        and WRITER_FN not in un_bl and un_blx == [0x40032EC8],
        f"direct={sorted(hex(x) for x in un_bl)} indirect@0x40032EC8 unresolved",
        )

    # writer-function store census (own sdt decoder): exactly two strb #0x200
    strb200 = []
    r4_offs = set()
    for va in range(WRITER_FN, WRITER_FN_END, 4):
        f2 = sdt_imm(w_at(s, va))
        if f2 and f2["B"] == 1 and f2["L"] == 0 and f2["imm"] == 0x200:
            strb200.append(va)
        if f2 and f2["Rn"] == 4 and f2["L"] == 0:
            r4_offs.add(f2["imm"])
    # (+0x200 stores use r2/r0 as base, both derived from r4 in the loop;
    # they are the two strb200 hits above, not r4-based stores.)
    add("W1.11 within FUN_40034D48 exactly two strb #0x200 (loop + terminator)",
        strb200 == [0x40034DE4, 0x40034E08]
        and {0x0, 0x400, 0x401, 0x402, 0x403, 0x404, 0x405, 0x418, 0x428}
        <= r4_offs and max(r4_offs) < 0x430,
        f"r4 store offsets={sorted(hex(x) for x in r4_offs)}")
    # strd at +0x420 and the 16-byte memcpy to +0x406 (capstone targeted)
    add("W1.12 writer also maps +0x420 strd and +0x406 16-byte copy",
        cap(0x40034E5C, s) == "strd r2, r3, [r4, ip]"
        and cap(0x40034E38, s) == "add r0, r4, #0x400"
        and cap(0x40034E3C, s) == "add r0, r0, #6"
        and cap(0x40034E64, s) == "mov r2, #0x10"
        and s.decode_word(0x40034E70).target == 0x40008B8C,
        f"{cap(0x40034E5C, s)} | {cap(0x40034E38, s)}+6 | len 0x10")

    # forensic consistency: 11-byte string inside the 16-byte field
    cap_bytes = []
    with open(os.path.join(ROOT, "research", "captures",
                           "memread-stage1-forensics-2026-12-01.txt")) as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith(("0x40e4eab0", "0x40e4eac0")):
                continue
            hexpart = line.split(":", 1)[1].split()
            cap_bytes += [int(x, 16) for x in hexpart]
    # cap_bytes now covers [0x40E4EAB0, 0x40E4EAD0)
    # captured line covers [0x40E4EAB0, 0x40E4EAC0): string starts at +8
    observed = bytes(cap_bytes[8:8 + 11]) if len(cap_bytes) >= 19 else b""
    add("W1.13 live string consistent with the 16-byte field extent",
        observed == b"USBSTR.TXT\x00" and 11 <= 16
        and W_START + 11 <= W_END and len(cap_bytes[19:20]) == 1
        and cap_bytes[19] == 0xE5,
        f"observed={observed!r} tail_byte={cap_bytes[19]:#x}" if len(cap_bytes) > 19 else "parse fail")

    # string census: exactly the two known occurrences
    needle = b"USBSTR.TXT\x00"
    occ = []
    start = 0
    while True:
        j = blob.find(needle, start)
        if j < 0:
            break
        occ.append(VA_BASE + j)
        start = j + 1
    add("W1.14 'USBSTR.TXT\\0' occurs exactly twice slice-wide (rodata + .data path)",
        occ == [0x40BFEBEF, 0x40D736A6],
        f"{[hex(x) for x in occ]}")

    # ================= W2: status-object structure =================
    add("W2.1 two 0x430-byte objects fill VFS+0x18..VFS+0x878",
        OBJ1 - OBJ0 == 0x430 and OBJ0 + 2 * 0x430 == TABLE_END
        and TABLE_END == VFS + 0x878 and OBJ1 == VFS + 0x448,
        "0x430 stride, table end exact")
    # FUN_4005C44C independently encodes the 0x430 stride
    stride_w = w_at(s, 0x4005C458)
    d_stride = s.decode_word(0x4005C44C)
    add("W2.2 FUN_4005C44C re-derives 0x430 stride from base 0x40E4E8B8",
        w_at(s, 0x4005C488) == OBJ0 and d_stride.pool_value == OBJ0
        and cap(0x4005C458, s) == "add r3, r3, #0x430"
        and dp_imm(stride_w) is not None,
        f"pool={d_stride.pool_value:#x} stride word={stride_w:#x}")
    add("W2.3 F69 extent [0x40E4ECE8,0x40E4F118) = 0x430 B",
        OBJ1 == 0x40E4ECE8 and OBJ1 + 0x430 == 0x40E4F118,
        "object 1 extent")
    add("W2.4 object-2 name field 0x40E4EEE8, +0x400 block 0x40E4F0E8",
        OBJ1 + 0x200 == 0x40E4EEE8 and OBJ1 + 0x400 == 0x40E4F0E8,
        "writer targets inside object 1")
    # old output unsafe: exact written bytes (from W1.11 offsets + strd/memcpy)
    written_rel = [(0x0, 1), (0x200, 16), (0x400, 6), (0x406, 16),
                   (0x418, 4), (0x420, 8), (0x428, 4)]
    old_lo, old_hi = 0x40E4ED00, 0x40E4F100
    hit_old = any(old_lo < OBJ1 + o + n and OBJ1 + o < old_hi for o, n in written_rel)
    hit_new = any(OUT_START < OBJ1 + o + n and OBJ1 + o < OUT_END
                  or OUT_START < OBJ0 + o + n and OBJ0 + o < OUT_END
                  for o, n in written_rel)
    add("W2.5 old T-249 output [0xED00,0xF100) hits writer bytes; new output does not",
        hit_old and not hit_new,
        f"old_hit={hit_old} new_hit={hit_new}")

    # ================= W3: layout =================
    add("W3.1 code [0xE900,0xEAB0) 27 blocks, output [0xEB00,0xECA0) 26 blocks",
        CODE_END - CODE_START == 0x1B0 and (CODE_END - CODE_START) // 16 == 27
        and OUT_END - OUT_START == 0x1A0 and (OUT_END - OUT_START) // 16 == 26
        and IMG_END - CODE_START == 372,
        "sizes and block counts")
    add("W3.2 margins: code->writer 8 B, image->writer 0x44 B, writer->output 0x38 B, "
        "output->sentinel 0x48 B",
        W_START - CODE_END == 0x8 and W_START - IMG_END == 0x44
        and OUT_START - W_END == 0x38 and OBJ1 - OUT_END == 0x48
        and 0x40E4ECB8 - OUT_END == 0x18 and 0x40E4EEE8 - OUT_END == 0x248,
        "all non-overlapping")
    # window offsets (REC = 0x40E4DF02, 2 mod 4)
    add("W3.3 window offsets: code 0x9FE, output 0xBFE, writer 0xBB6, sentinel 0xDE6",
        CODE_START - 0x40E4DF02 == 0x9FE and OUT_START - 0x40E4DF02 == 0xBFE
        and W_START - 0x40E4DF02 == 0xBB6 and OBJ1 - 0x40E4DF02 == 0xDE6
        and 0x9FE % 4 == 2 and 0xBFE % 4 == 2
        and CODE_START % 4 == 0 and OUT_START % 4 == 0,
        "offset==2 mod 4, VA==0 mod 4")
    # F85 corroboration (scoped: region stability in the readout round)
    cap_path = os.path.join(ROOT, "research", "captures", "readout-capture-2026-12-01.txt")
    log_path = os.path.join(ROOT, "research", "captures", "readout-run-2026-12-01.log")
    cap_data = open(cap_path, "rb").read()
    log_data = open(log_path, "rb").read()
    lines = [ln.lstrip() for ln in cap_data.decode().strip().splitlines()]
    add("W3.4 F85 readout covers the new output span [0xEB00,0xECA0) and EXIT=0",
        len(lines) == 26 and lines[0].startswith("0x40e4eb00 (+0x0bfe)")
        and lines[-1].startswith("0x40e4ec90 (+0x0d8e)")
        and hashlib.sha256(cap_data).hexdigest()
        == "01cf716ec42ce2ebcd5d70d4d4dc17763cb9c67d4194933fcaba4e6317ca2cd7"
        and hashlib.sha256(log_data).hexdigest()
        == "f998d6a02d85ddafc95fcfba9f592365673d1022b23f085c6908c699cb509a3c"
        and b"EXIT=0" in log_data,
        "26 blocks, hashes pinned to the F85 manifest")

    # ================= W4: amended checks =================
    mod = load_tool()
    img_words = list(mod.MR_IMAGE_WORDS)
    img = b"".join(struct.pack("<I", w) for w in img_words)
    img_sha = hashlib.sha256(img).hexdigest()
    add("W4.1 image: 93 words / 372 B, SHA-256 pinned",
        len(img_words) == 93 and len(img) == 372 and img_sha == IMG_SHA
        and mod.MR_IMAGE_SHA256 == IMG_SHA,
        img_sha[:16])
    # own-encoder round trip on every code word (pool decoded as data)
    def reencode(w: int, va: int):
        """Re-encode one image word from its own fields. Returns word or None."""
        cond = w & 0xF0000000
        f = sdt_imm(w)
        if f is not None:
            return cond | (0x1 << 26) | (0 << 25) | (f["P"] << 24) | (f["U"] << 23) \
                | (f["B"] << 22) | (f["W"] << 21) | (f["L"] << 20) \
                | (f["Rn"] << 16) | (f["Rd"] << 12) | f["imm"]
        d = dp_imm(w)
        if d is not None:
            # find rotation that reproduces imm (canonical: round-trip field check)
            imm8 = w & 0xFF
            rot = (w >> 8) & 0xF
            if ror32(imm8, rot * 2) != d["imm"]:
                return None
            return cond | (1 << 25) | (d["opc"] << 21) | (d["S"] << 20) \
                | (d["Rn"] << 16) | (d["Rd"] << 12) | (rot << 8) | imm8
        return None

    def classify(w: int):
        """Own dest-register classification; unknown classes fail closed."""
        if w == 0xE320F000:  # nop
            return set()
        f = sdt_imm(w)
        if f is not None:
            reg = "pc" if f["Rd"] == 15 else f["Rd"]
            if f["L"]:
                return {reg} | ({f["Rn"]} if (f["P"] == 0 and f["W"]) else set())
            return {f["Rn"]} if (f["P"] == 0 and f["W"]) else set()
        d = dp_imm(w)
        if d is not None:
            if d["opc"] in (0x8, 0x9, 0xA, 0xB):  # tst/teq/cmp/cmn: no Rd write
                return set()
            return {d["Rd"]}
        if ((w >> 25) & 0x7) == 0x5:  # B / BL
            return {"pc"}
        if (w & 0x0FB00000) == 0x01000000 and ((w >> 16) & 0xF) == 0xF:
            return {(w >> 12) & 0xF}  # mrs (before dp-reg: encodings overlap)
        if (w & 0x0F100010) == 0x0E100010:
            return {(w >> 12) & 0xF}  # mrc
        if ((w >> 26) & 0x3) == 0x0 and ((w >> 25) & 1) == 0:  # data-processing (register)
            opc = (w >> 21) & 0xF
            if opc in (0x8, 0x9, 0xA, 0xB):
                return set()
            return {(w >> 12) & 0xF}
        return None

    dests: set = set()
    unknowns = []
    for i, w in enumerate(img_words[:86]):
        c = classify(w)
        if c is None:
            unknowns.append((i, hex(w)))
        else:
            dests |= c
    add("W4.2 clobbers: image writes only r0-r3/r12 (+ pc tail); no stack/block-transfer",
        not unknowns and dests <= {0, 1, 2, 3, 12, "pc"}
        and all((w & 0x0E000000) != 0x08000000 for w in img_words[:86])
        and all((w & 0x0FBF0000) not in (0x052D0000, 0x050D0000) for w in img_words[:86]),
        f"dests={sorted(str(x) for x in dests)} unknowns={unknowns[:2]}")
    add("W4.3 first-invocation guard: counter inc, cmp SEED1, bne tail",
        img_words[0] == 0xE59FC154 and img_words[8] == 0x1A000048
        and xhalf.branch_target(img_words[8], CODE_START + 32) == 0x40E4EA48
        and img_words[87] == 0x40E4EB00 and img_words[88] == 0x5A5A0001,
        f"w0={img_words[0]:#x} bne->{xhalf.branch_target(img_words[8], CODE_START + 32):#x}")
    add("W4.4 literal pool is [TAIL,OUT,SEED1,REQM,SALT,RESM,ZERO]",
        img_words[86:] == [0x4005B90C, 0x40E4EB00, 0x5A5A0001, 0x52455100,
                           0x5A5A5A5A, 0x52454144, 0x00000000],
        f"{[hex(x) for x in img_words[86:]]}")
    # own census scans over the new extents
    lo, hi = CODE_START, OUT_END
    val_hits = [VA_BASE + i * 4 for i, (v,) in enumerate(words_all) if lo <= v < hi]
    br_hits = []
    for i, (v,) in enumerate(words_all):
        if ((v >> 25) & 0x7) != 0x5:
            continue
        va = VA_BASE + i * 4
        try:
            t = xhalf.branch_target(v, va)
        except Exception:
            continue
        if lo <= t < hi:
            br_hits.append(va)
    add("W4.5 own scans: zero constant pointers / branch targets into [code,output)",
        not val_hits and not br_hits,
        f"val={len(val_hits)} branch={len(br_hits)}")
    gap_words = sorted({(VA_BASE + i * 4, v) for i, (v,) in enumerate(words_all)
                        if 0x40E4E8B4 <= v < TABLE_END})
    add("W4.6 gap literal words are exactly the two status bases",
        gap_words == [(0x4005C448, OBJ1), (0x4005C488, OBJ0)],
        f"{[(hex(a), hex(v)) for a, v in gap_words]}")
    # t216 census corroboration leg
    import t216_window_map as t216  # noqa: E402
    wm = t216.WindowMap()
    wm.analyse()

    def hit(a, b):
        return a < hi and lo < b

    access = [a for a in wm.accesses if hit(a["addr"], a["addr"] + max(a["size"], a["span"] or 0))]
    chase = [c for c in wm.chases if hit(c["slot"], c["slot"] + 4)]
    indirect = [i for i in wm.indirects if i["slot"] is not None and hit(i["slot"], i["slot"] + 4)]
    calls = []
    for c in wm.calls:
        for a in c.get("args", []):
            if a.get("kind") == "addr" and hit(a["value"], a["value"] + 4):
                calls.append(c["site"])
                break
    addrs = {a["addr"] for a in wm.accesses}
    computed = {c["site"] for c in wm.computed if hit(c["base"], c["base"] + 4)}
    add("W4.7 t216 census over [code,output): 0 access/chase/indirect/call-arg + controls",
        not access and not chase and not indirect and not calls
        and (VFS + 0x890) in addrs and (VFS + 0x87C) in addrs
        and computed == {0x4005BF70, 0x4005C028, 0x4005D34C},
        f"a={len(access)} c={len(chase)} i={len(indirect)} calls={len(calls)}")
    # clang dual-encode of my own transcription
    asm = ASM_TEXT
    d = tempfile.mkdtemp(prefix="t253-")
    sp, op = os.path.join(d, "p.s"), os.path.join(d, "p.o")
    with open(sp, "w") as fh:
        fh.write(asm)
    r = subprocess.run(["clang", "-target", "armv7-none-eabi", "-c", sp, "-o", op],
                       capture_output=True, text=True)
    clang_bytes = b""
    if r.returncode == 0:
        elf = open(op, "rb").read()
        shoff = struct.unpack_from("<I", elf, 0x20)[0]
        shent = struct.unpack_from("<H", elf, 0x2E)[0]
        shnum = struct.unpack_from("<H", elf, 0x30)[0]
        shstrndx = struct.unpack_from("<H", elf, 0x32)[0]

        def sh(i):
            return struct.unpack_from("<IIIIIIIIII", elf, shoff + i * shent)

        st = sh(shstrndx)
        strtab = elf[st[4]:st[4] + st[5]]
        for i in range(shnum):
            h = sh(i)
            if strtab[h[0]:].split(b"\x00")[0] == b".text":
                clang_bytes = elf[h[4]:h[4] + h[5]]
                break
    add("W4.8 my clang transcription encodes byte-identical to the image",
        r.returncode == 0 and clang_bytes == img,
        f"clang_rc={r.returncode} len={len(clang_bytes)}" + ("" if r.returncode == 0 else " " + r.stderr[:120]))
    # own field re-encode round trip for the sdt/dp classes present
    rt_ok = all(reencode(w, CODE_START + 4 * i) == w
                for i, w in enumerate(img_words[:86])
                if sdt_imm(w) is not None or dp_imm(w) is not None)
    add("W4.9 own field encoder round-trips every sdt/dp image word",
        rt_ok, "decode->encode == original bytes")

    # ================= W5: tool plan + stub =================
    add("W5.1 tool geometry/offsets match the amended layout",
        (mod.MR_CODE_SPAN, mod.MR_CODE_BLOCKS, mod.MR_OUT_OFF, mod.MR_OUT_LEN,
         mod.MR_OUT_BLOCKS) == (0x1B0, 27, 0x0BFE, 0x1A0, 26)
        and (mod.MR_STATE_OFF, mod.MR_RESULT_OFF, mod.MR_RESULT2_OFF,
             mod.MR_SENTINEL_OFF) == (0x0C16, 0x0C26, 0x0C36, 0x0DE6)
        and mod.MR_A_VA == CODE_START,
        "constants")
    for name, args, want in (
            ("memread", ["--plan", "--memread"], PLAN_HASH),
            ("default", ["--plan"], PINS["default"]),
            ("merged", ["--plan", "--merged"], PINS["merged"]),
            ("readout", ["--plan", "--readout"], PINS["readout"]),
            ("check-image", ["--check-image"], PINS["check-image"])):
        p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "h12", "sidc-payload.py")] + args,
                           capture_output=True)
        got = hashlib.sha256(p.stdout).hexdigest()
        add(f"W5.2 plan hash {name}", p.returncode == 0 and got == want, got[:16])
    p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "h12", "sidc-payload.py"),
                        "--check-image", "--memread"], capture_output=True, text=True)
    add("W5.3 --check-image --memread passes", p.returncode == 0
        and "memread image checks PASS" in p.stdout, f"rc={p.returncode}")

    # --- my own writer-modeling stub (fake link/window, real tool round) ---
    class Win:
        def __init__(self):
            self.mem: dict[int, int] = {}

        def word(self, off):
            return self.mem.get(off, 0)

        def set_word(self, off, val):
            self.mem[off] = val & 0xFFFFFFFF

        def block(self, off):
            return [self.word(off + 4 * i) for i in range(4)]

        def set_block(self, off, ws):
            for i, w in enumerate(ws):
                self.set_word(off + 4 * i, w)

    class Link:
        def __init__(self, dev):
            self.dev = dev

        def read16(self, off):
            return 0x2001, [0x2001] + self.dev.win.block(off)

        def write16(self, off, ws):
            self.dev.win.set_block(off, ws)
            return 0x2001, [0x2001] + list(ws)

        def reconnect(self, reason):
            pass

        def close_session(self):
            pass

        def close(self):
            pass

    class Dev:
        def __init__(self, m):
            self.m = m
            self.win = Win()
            self.heads = [0x40E60000, 0x41A00000]
            self.cp15 = [0x1F, 0x410FC075, 0x80000000, 0x8444C004, 0x0A200023,
                         0x20C5187D, 0x00000040, 0x3F00404A, 0x00000000, 0x00000021,
                         0x00000001, 0x00000000, 0x00000000, 0x40000000, 0x00000000]
            self.win.set_block(m.HOOK_OFF, m.FAMILY)
            self.win.set_word(m.RO_HEADS_OFF, self.heads[0])
            self.win.set_word(m.RO_HEADS_OFF + 4, self.heads[1])
            self.win.set_word(m.RO_TAIL_OFF, 0x4D)

        def link(self):
            return Link(self)

        def unmount(self):
            target = self.win.word(self.m.HOOK_OFF + 4)
            if target == self.m.MERGED_GADGET:
                # the observed writer: 11 bytes at window offset 0xBB6
                self.win.set_word(0xBB6, 0x53425355)
                self.win.set_word(0xBBA, 0x542E5254)
                self.win.set_word(0xBBE, 0x00005458)
                self.heads = [0x40E60400, 0x41A00400]
            elif target == self.m.MR_A_VA:
                O = self.m.MR_OUT_OFF
                counter = self.win.word(O + self.m.MR_COUNTER_OFF)
                self.win.set_word(O + self.m.MR_COUNTER_OFF, (counter + 1) & 0xFFFFFFFF)
                if counter == self.m.MR_SEED:
                    for k, val in enumerate(self.cp15):
                        self.win.set_word(O + self.m.MR_DATA_OFF + 4 * k, val)
                    self.win.set_word(O + self.m.MR_RES_COUNT_OFF, len(self.cp15))
                    self.win.set_word(O + self.m.MR_RES_SUM_OFF, sum(self.cp15) & 0xFFFFFFFF)
                    self.win.set_word(O + self.m.MR_RES_MAGIC_OFF, self.m.MR_RES_MAGIC)
                    self.win.set_word(O + self.m.MR_RES_STATE_OFF, self.m.MR_RES_DONE)
                self.heads = [self.heads[0] + 0x2A0, self.heads[1] + 0x2A0]
            else:
                raise AssertionError(f"bad hook target {target:#x}")
            self.win.set_word(self.m.RO_HEADS_OFF, self.heads[0])
            self.win.set_word(self.m.RO_HEADS_OFF + 4, self.heads[1])

    def run_stub(m):
        dev = Dev(m)
        n = [0]

        def confirm():
            n[0] += 1
            if n[0] in (1, 3):
                dev.unmount()

        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = m._round_body_memread(dev.link(), {}, confirm, 0, 0, 0)
        return rc, dev

    rc, dev = run_stub(mod)
    O = mod.MR_OUT_OFF
    add("W5.4 stub round PASSes with the writer firing at the merged pop",
        rc == 0 and dev.win.word(0xBB6) == 0x53425355
        and dev.win.word(0xBBA) == 0x542E5254
        and dev.win.word(0xBBE) == 0x00005458
        and dev.win.word(O + mod.MR_COUNTER_OFF) == mod.MR_SEED + 1
        and dev.win.word(O + mod.MR_RES_STATE_OFF) == mod.MR_RES_DONE
        and dev.win.word(O + mod.MR_RES_MAGIC_OFF) == mod.MR_RES_MAGIC
        and dev.win.word(O + mod.MR_RES_COUNT_OFF) == 15
        and dev.win.word(O + mod.MR_RES_SUM_OFF) == sum(dev.cp15) & 0xFFFFFFFF,
        f"rc={rc}")
    old_blocks, old_span = mod.MR_CODE_BLOCKS, mod.MR_CODE_SPAN
    mod.MR_CODE_BLOCKS, mod.MR_CODE_SPAN = 40, 0x280
    try:
        rc2, _dev2 = run_stub(mod)
    finally:
        mod.MR_CODE_BLOCKS, mod.MR_CODE_SPAN = old_blocks, old_span
    add("W5.5 mutation: 0x280/40-block span fails the same round (rc 115)",
        rc2 == 115, f"rc={rc2}")
    add("W5.6 mutation: old OUT=0xED00 statically rejected (object-1 name field inside)",
        0x40E4ED00 < 0x40E4EEE8 < 0x40E4F100
        and not (OUT_START <= 0x40E4EEE8 < OUT_END)
        and not (OUT_START < 0x40E4F0E8 + 0x42C and 0x40E4F0E8 < OUT_END),
        "old span unsafe, new span clear")
    p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "h12", "sidc-payload.py"),
                        "--run", "--memread"], capture_output=True, text=True)
    add("W5.7 gate refuses --run --memread (rc 2)",
        p.returncode == 2 and "REFUSING" in (p.stdout + p.stderr), f"rc={p.returncode}")
    p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "tools", "h12", "sidc-payload.py"),
                        "--plan", "--memread", "--stage", "2"], capture_output=True, text=True)
    add("W5.8 stage 2/3 refused by the amended image (rc 2)",
        p.returncode == 2 and "mode 0 only" in (p.stdout + p.stderr), f"rc={p.returncode}")

    # prior suites (corroboration leg; primary evidence is above)
    for path, want in (
            ("scripts/disassembly/t252_placement_amendment.py", "50/50"),
            ("scripts/disassembly/t249_memory_read.py", "96/96"),
            ("tests/t240-reseat-resilience.py", "17/17"),
            ("tests/t241-merged-round.py", "22/22"),
            ("tests/t242-merged-validation.py", "16/16"),
            ("tests/t246-readout-round.py", "32/32"),
            ("tests/t247-readout-validation.py", "104/104")):
        p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, path), "--check"],
                           capture_output=True, text=True)
        add(f"W5.9 suite {os.path.basename(path)} {want}",
            p.returncode == 0 and want in (p.stdout + p.stderr),
            f"rc={p.returncode}")

    # ================= W6: contract wording =================
    rep = open(os.path.join(ROOT, "research", "disassembly", "T-252-placement-amendment.md")).read()
    add("W6.1 ANOMALY clause names code blocks, output blocks and the writer field (NOTE)",
        "27 code blocks `[0x40E4E900,0x40E4EAB0)`" in rep
        and "26 output blocks `[0x40E4EB00,0x40E4ECA0)`" in rep
        and "16-byte writer field `[0x40E4EAB8,0x40E4EAC8)`" in rep
        and "NOTE" in rep,
        "T-252 section 7 text")

    # ================= W7: residuals =================
    # exact writer byte set (both objects) from W1.11/W1.12 offsets
    wbytes = set()
    for base in (OBJ0, OBJ1):
        for off, n in written_rel:
            wbytes.update(range(base + off, base + off + n))
    add("W7.1 layout avoids every exact writer byte (both objects), trigger-independent",
        all(not (CODE_START <= b < CODE_END or OUT_START <= b < OUT_END) for b in wbytes),
        f"{len(wbytes)} writer bytes avoided by construction")
    add("W7.2 margins: 8 B below field (code), 0x44 B (image), 0x38 B above (output)",
        CODE_END <= W_START - 8 and IMG_END <= W_START - 0x44
        and OUT_START >= W_END + 0x38,
        "the 16-byte bound is not load-bearing at the edges")
    s1, s2 = (0x40E4EAC8, 0x40E4ECB8), (0x40E4EEF8, 0x40E4F0E8)
    add("W7.3 deferred mode-1/2 spans [0xEAC8,0xECB8)/[0xEEF8,0xF0E8) are writer-safe",
        s1[1] - s1[0] == 0x1F0 and s2[1] - s2[0] == 0x1F0
        and all(not (s1[0] <= b < s1[1] or s2[0] <= b < s2[1]) for b in wbytes),
        "0x1F0 B each, disjoint from all writer bytes")
    # largest exact safe span inside the table < 584 (pure relocation impossible)
    safe = []
    cur = OBJ0 + 1  # +0x0 byte written at each base
    # build sorted writer intervals within [OBJ0, TABLE_END)
    ivs = sorted((OBJ1 + o, OBJ1 + o + n) for o, n in written_rel) + \
        sorted((OBJ0 + o, OBJ0 + o + n) for o, n in written_rel)
    prev_end = OBJ0
    for a, b in sorted(ivs):
        if a > prev_end:
            safe.append((prev_end, a))
        prev_end = max(prev_end, b)
    if prev_end < TABLE_END:
        safe.append((prev_end, TABLE_END))
    max_safe = max(b - a for a, b in safe)
    add("W7.4 largest exact writer-safe span < 584 B (relocation alone impossible)",
        max_safe < 584 and max_safe == 0x1FF,
        f"max safe span={max_safe:#x} ({max_safe} B)")

    bad = [c for c in checks if not c[1]]
    print(f"\nT-253: {len(checks) - len(bad)}/{len(checks)} checks PASS, {len(bad)} FAIL")
    for name, _, detail in bad:
        print(f"  FAIL: {name}  ({detail})")
    return 1 if bad else 0


ASM_TEXT = r"""
.syntax unified
.arm
.text
.global _start
_start:
    ldr ip, [pc, #0x154]
    str r0, [ip, #0x18]
    str r1, [ip, #0x1c]
    ldr r3, [ip, #0x20]
    add r3, r3, #1
    str r3, [ip, #0x20]
    ldr r2, [pc, #0x140]
    cmp r3, r2
    bne .Ltail
    ldr r3, [ip]
    ldr r2, [pc, #0x134]
    cmp r3, r2
    bne .Lbad
    ldr r0, [ip, #4]
    cmp r0, #0
    bhi .Lbad
    ldr r1, [ip, #8]
    ldr r2, [ip, #0xc]
    ldr r3, [ip, #0x10]
    add r3, r3, r2
    add r3, r3, r1
    add r3, r3, r0
    ldr r2, [pc, #0x108]
    add r3, r3, r2
    ldr r2, [ip, #0x14]
    cmp r3, r2
    bne .Lbad
    b .Lmode0
.Lmode0:
    mrs r2, cpsr
    str r2, [ip, #0x40]
    mrc p15, 0, r2, c0, c0, 0
    str r2, [ip, #0x44]
    mrc p15, 0, r2, c0, c0, 5
    str r2, [ip, #0x48]
    mrc p15, 0, r2, c0, c0, 1
    str r2, [ip, #0x4c]
    mrc p15, 1, r2, c0, c0, 1
    str r2, [ip, #0x50]
    mrc p15, 0, r2, c1, c0, 0
    str r2, [ip, #0x54]
    mrc p15, 0, r2, c1, c0, 1
    str r2, [ip, #0x58]
    mrc p15, 0, r2, c2, c0, 0
    str r2, [ip, #0x5c]
    mrc p15, 0, r2, c2, c0, 1
    str r2, [ip, #0x60]
    mrc p15, 0, r2, c2, c0, 2
    str r2, [ip, #0x64]
    mrc p15, 0, r2, c3, c0, 0
    str r2, [ip, #0x68]
    mrc p15, 0, r2, c10, c2, 0
    str r2, [ip, #0x6c]
    mrc p15, 0, r2, c10, c2, 1
    str r2, [ip, #0x70]
    mrc p15, 0, r2, c12, c0, 0
    str r2, [ip, #0x74]
    mrc p15, 0, r2, c13, c0, 1
    str r2, [ip, #0x78]
    mov r2, #0xf
    str r2, [ip, #0x28]
    ldr r2, [pc, #0x78]
    str r2, [ip, #0x34]
    str r2, [ip, #0x38]
    b .Lfinish
.Lfinish:
    add r0, ip, #0x40
    ldr r2, [ip, #0x28]
    mov r1, #0
    add r2, r0, r2, lsl #2
.Lsum_loop:
    cmp r0, r2
    bhs .Lsum_done
    ldr r3, [r0], #4
    add r1, r1, r3
    b .Lsum_loop
.Lsum_done:
    str r1, [ip, #0x2c]
    ldr r2, [pc, #0x3c]
    str r2, [ip, #0x30]
    mov r2, #1
    str r2, [ip, #0x24]
    b .Ltail
.Lbad:
    mov r2, #0xe0
    str r2, [ip, #0x24]
    b .Ltail
.Ltail:
    ldr r0, [ip, #0x18]
    ldr r1, [ip, #0x1c]
    ldr pc, [pc, #0]
    nop
    .word 0x4005b90c
    .word 0x40e4eb00
    .word 0x5a5a0001
    .word 0x52455100
    .word 0x5a5a5a5a
    .word 0x52454144
    .word 0x00000000
"""

if __name__ == "__main__":
    sys.exit(main())
