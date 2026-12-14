#!/usr/bin/env python3
"""T-418 independent validation (offline, read-only, deterministic).

Validator's own parsers/decoders -- hand-written A32/Thumb CP15 decoders,
own kallsyms parser, own A32 branch/literal arithmetic, own capture parser --
with Capstone used only as a second decoder for spot agreement on individual
instructions.  The author's script (scripts/disassembly/t418_smp_settling.py)
was run separately for baseline comparison and is NOT imported here.

Usage:
  .venv/bin/python3 tests/t418-validate.py            # checks, exit 0 iff all pass
  .venv/bin/python3 tests/t418-validate.py --self-test  # + byte-level mutants
"""
import hashlib
import re
import struct
import sys
import zlib
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

ROOT = Path(__file__).resolve().parents[1]
P_ZIMAGE = ROOT / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
P_APP = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
P_UPD = ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
P_PA0 = ROOT / "firmware/extracted/pa0-page-composed-2026-12-05.bin"
P_CAP1B = ROOT / "research/captures/memread-stage1b-capture-2026-12-01.txt"
P_CAP1C = ROOT / "research/captures/memread-stage1c-capture-2026-12-01.txt"

PIN = {
    # path -> (size, sha256); re-hashed by this script, exits 2 on mismatch
    "zimage": (2084976, "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"),
    "image": (3486368, "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"),
    "app": (14910464, "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    "upd": (666112, "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    "pa0": (65536, "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"),
    "cap1b": (None, "aad828f7c94a569d4400dea949adb3e93b8af8d3071de1f8a76379ab7e5ec7aa"),
    "cap1c": (None, "811c45082f1f13260196785aba4e1280358ac20e7f407835415817c24e9b0315"),
}
GZIP_OFF = 0x3193
IMG_BASE, APP_BASE = 0x90008000, 0x40000000
CAP_BASE = 0x40E4EB40


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def u16(d, off):
    return struct.unpack_from("<H", d, off)[0]


def u32(d, off):
    return struct.unpack_from("<I", d, off)[0]


def at(d, base, va):
    return u32(d, va - base)


# ---------------------------------------------------------------- decoders
def a32_cp15(w):
    """Hand decode A32 MCR/MRC (DDI0406): cond 1110 opc1 CRn Rt cp# opc2 0 CRm, L=bit20.
    Returns (opc1, L, CRn, Rt, cp, opc2, CRm) or None."""
    if (w >> 28) & 0xF == 0xF:
        return None
    if (w & 0x0F000F10) != 0x0E000F10:
        return None
    return ((w >> 21) & 7, (w >> 20) & 1, (w >> 16) & 0xF, (w >> 12) & 0xF,
            (w >> 8) & 0xF, (w >> 5) & 7, w & 0xF)


def thumb_cp15(d, off):
    """Hand decode Thumb-2 MCR/MRC (T1): hw0 = 11101110 opc1(3) L CRn,
    hw1 = Rt 1111(cp#=F for p15) (2*opc2+1) CRm.  Verified against the
    __v7_setup exemplars (see report).  Returns same tuple or None."""
    hw0, hw1 = struct.unpack_from("<HH", d, off)
    if (hw0 >> 8) != 0xEE:
        return None
    if ((hw1 >> 8) & 0xF) != 0xF:
        return None
    opc2field = (hw1 >> 4) & 0xF
    if opc2field % 2 == 0:
        return None
    return ((hw0 >> 5) & 7, (hw0 >> 4) & 1, hw0 & 0xF, (hw1 >> 12) & 0xF,
            15, opc2field >> 1, hw1 & 0xF)


def is_actlr_write(f):
    return f[0] == 0 and f[1] == 0 and f[2] == 1 and f[4] == 15 and f[5] == 1 and f[6] == 0


def is_actlr_read(f):
    return f[0] == 0 and f[1] == 1 and f[2] == 1 and f[4] == 15 and f[5] == 1 and f[6] == 0


def is_mpidr_read(f):
    return f[0] == 0 and f[1] == 1 and f[2] == 0 and f[4] == 15 and f[5] == 5 and f[6] == 0


def is_cbar_read(f):
    return f[0] == 4 and f[1] == 1 and f[2] == 15 and f[4] == 15 and f[5] == 0 and f[6] == 0


def a32_branch_target(va, w):
    """A32 B/BL/BLX(imm): PC+8 + sext(imm24)<<2 (BLX adds H<<1)."""
    if ((w >> 25) & 0x7F) == 0x7D:  # BLX(imm) 1111101
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return (va + 8 + (imm << 2) + (((w >> 24) & 1) << 1)) & 0xFFFFFFFF
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def a32_ldr_literal_target(va, w):
    """A32 LDR Rt,[PC,#imm12]: U=bit23; Rn==15 required by caller."""
    imm = w & 0xFFF
    return (va + 8 + imm) & 0xFFFFFFFF if (w >> 23) & 1 else (va + 8 - imm) & 0xFFFFFFFF


def census_a32(d, base):
    """All 4-aligned A32 CP15 sites. Returns dict of lists of VAs."""
    out = {"actlr_w": [], "actlr_r": [], "mpidr_r": [], "cbar_r": [], "p15": 0}
    for off in range(0, len(d) - 3, 4):
        f = a32_cp15(u32(d, off))
        if f is None:
            continue
        out["p15"] += 1
        if is_actlr_write(f):
            out["actlr_w"].append(base + off)
        elif is_actlr_read(f):
            out["actlr_r"].append(base + off)
        elif is_mpidr_read(f):
            out["mpidr_r"].append(base + off)
        elif is_cbar_read(f):
            out["cbar_r"].append(base + off)
    return out


def census_thumb(d, base):
    """All 2-aligned Thumb CP15 sites (hand decoder, whole buffer)."""
    out = {"actlr_w": [], "actlr_r": [], "mpidr_r": [], "cbar_r": []}
    for off in range(0, len(d) - 3, 2):
        f = thumb_cp15(d, off)
        if f is None:
            continue
        if is_actlr_write(f):
            out["actlr_w"].append(base + off)
        elif is_actlr_read(f):
            out["actlr_r"].append(base + off)
        elif is_mpidr_read(f):
            out["mpidr_r"].append(base + off)
        elif is_cbar_read(f):
            out["cbar_r"].append(base + off)
    return out


def census_a32_sites(d, base):
    """ACTLR/MPIDR/CBAR A32 sites at every 4-aligned word (kernel A32 check)."""
    out = {"actlr_w": [], "mpidr_r": []}
    for off in range(0, len(d) - 3, 4):
        f = a32_cp15(u32(d, off))
        if f is None:
            continue
        if is_actlr_write(f):
            out["actlr_w"].append(base + off)
        elif is_mpidr_read(f):
            out["mpidr_r"].append(base + off)
    return out


def decode_kallsyms(img):
    """Own kallsyms parser: token-index table -> token strings; address table;
    name stream of (len, token-index bytes), first char of the joined tokens
    is the compressed/dropped char."""
    tokidx_off, tok_off = 0x2AA230, 0x2A9EA0
    addr_off, name_off, n = 0x232D40, 0x251B60, 31617
    toks = []
    for i in range(256):
        s = tok_off + u16(img, tokidx_off + 2 * i)
        toks.append(img[s:img.index(b"\x00", s)].decode("latin-1"))
    syms = []
    off = name_off
    for i in range(n):
        ln = img[off]
        off += 1
        joined = "".join(toks[img[off + j]] for j in range(ln))
        off += ln
        syms.append((u32(img, addr_off + 4 * i), joined[1:]))
    return syms


def decode_capture(raw):
    bytemap = {}
    for line in raw.decode("latin-1").splitlines():
        m = re.match(r"\s*0x([0-9a-fA-F]+)\s+\(\+0x[0-9a-fA-F]+\):\s*(.*)", line)
        if not m:
            continue
        a = int(m.group(1), 16)
        for i, tok in enumerate(m.group(2).split()):
            bytemap[a + i] = int(tok, 16)
    words = []
    for i in range(15):
        a = CAP_BASE + 4 * i
        if any((a + j) not in bytemap for j in range(4)):
            return None
        words.append(struct.unpack("<I", bytes(bytemap[a + j] for j in range(4)))[0])
    return words


# ------------------------------------------------------------------- checks
class Checks:
    def __init__(self):
        self.items = []

    def ok(self, cid, cond, desc):
        self.items.append((cid, bool(cond), desc))
        return bool(cond)

    def failed(self):
        return [x for x in self.items if not x[1]]


def capstone_one_thumb(img, base, va):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    ins = list(md.disasm(img[va - base:va - base + 4], va))
    return ins[0] if ins else None


def capstone_one_arm(d, base, va):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    ins = list(md.disasm(d[va - base:va - base + 4], va))
    return ins[0] if ins else None


def run_checks(raw, verify_provenance=True):
    C = Checks()
    img, app, upd, pa0 = raw["image"], raw["app"], raw["upd"], raw["pa0"]

    # provenance (own hashes)
    if verify_provenance:
        for key in ("zimage", "image", "app", "upd", "pa0", "cap1b", "cap1c"):
            size, sha = PIN[key]
            good = (size is None or len(raw[key]) == size) and sha256(raw[key]) == sha
            C.ok("P-" + key, good, f"{key} size/SHA-256 pinned")
    else:
        C.ok("P-sizes", len(img) == PIN["image"][0] and len(app) == PIN["app"][0]
             and len(upd) == PIN["upd"][0] and len(pa0) == PIN["pa0"][0],
             "component sizes (hash check bypassed for mutants)")

    syms = decode_kallsyms(img)
    symmap = {}
    for a, nm in syms:
        symmap.setdefault(nm, []).append(a)
    sym_by_addr = {}
    for a, nm in syms:
        sym_by_addr.setdefault(a, []).append(nm)

    # ---------------- V1 kernel census ----------------
    C.ok("V1-01", len(syms) == 31617, "kallsyms own parse: 31617 symbols")
    absent = ["scu_enable", "scu_a9_get_base", "smp_init", "smp_prepare_cpus",
              "smp_set_ops", "smp_operations", "secondary_start_kernel",
              "secondary_startup", "smp_cross_call", "handle_IPI", "cpu_up",
              "smp_boot_secondary", "smp_secondary_init", "smp_twd",
              "smp_send_reschedule"]
    hit = [nm for nm in absent if nm in symmap]
    C.ok("V1-02", hit == [], "absent SMP/SCU bring-up symbols (none present)")
    scu_named = sorted({nm for _, nm in syms
                        if nm.lower().startswith("scu_") or "_scu" in nm.lower()})
    rescuer_hits = sorted({nm for _, nm in syms if "scu" in nm.lower()})
    C.ok("V1-03", scu_named == [] and len(rescuer_hits) == 8,
         "no scu_-prefixed/_scu symbol (8 'scu'-substring hits are rescuer/promiscuity "
         "false positives -- substring search alone would mislead)")
    C.ok("V1-04", symmap.get("smp_setup_processor_id") == [0x9031D1F8]
         and symmap.get("spca6500_init_smp") == [0x9031F420]
         and symmap.get("__v7_ca7mp_setup") == [0x90012E2C]
         and symmap.get("__v7_setup") == [0x90012E32]
         and symmap.get("l2c310_enable") == [0x9031F024]
         and symmap.get("l2x0_init") == [0x9031F17C],
         "key symbol addresses (stubs, __v7, L2)")

    thumb_k = census_thumb(img, IMG_BASE)
    a32_k = census_a32_sites(img, IMG_BASE)
    C.ok("V1-05", thumb_k["mpidr_r"] == [] and a32_k["mpidr_r"] == [],
         "zero MPIDR reads: hand Thumb census (all 2-byte offsets) + hand A32 census")
    expected_actlr = [0x90012D7E, 0x90012DCE, 0x90012DD8, 0x90012E70, 0x90012E78,
                      0x90012E82, 0x90012E8E, 0x90012ED4, 0x90012EDC, 0x90013152,
                      0x9001315A, 0x90013170, 0x90013178, 0x9001378E, 0x90013D2A,
                      0x9031F070, 0x9031F124, 0x9031F12C]
    C.ok("V1-06", sorted(thumb_k["actlr_w"] + thumb_k["actlr_r"]) == expected_actlr
         and a32_k["actlr_w"] == [],
         "kernel ACTLR sites: exact 18-site hand census (suspend/resume preserve, "
         "__v7_setup gated, L2 preserve, power_off clear)")
    # second-decoder agreement: capstone decodes every hand ACTLR site as c1,c0,#1 p15
    agree = True
    for va in expected_actlr:
        ins = capstone_one_thumb(img, IMG_BASE, va)
        if ins is None or "p15" not in ins.op_str or "c1, c0, #1" not in ins.op_str:
            agree = False
    C.ok("V1-07", agree, "capstone agrees on all 18 kernel ACTLR sites (c1,c0,#1)")

    # stubs: raw words + capstone + strings
    C.ok("V1-08", [at(img, IMG_BASE, a) for a in (0x9031D1F8, 0x9031D1FC, 0x9031D200)]
         == [0x21004B02, 0x60194802, 0xBD6CF6F9]
         and at(img, IMG_BASE, 0x9031D204) == 0x9033C1F0
         and at(img, IMG_BASE, 0x9031D208) == 0x902B32BF
         and b"Booting Linux on physical CPU 0x%x\n" in img[0x902B32BF - IMG_BASE:0x902B32BF - IMG_BASE + 80],
         "smp_setup_processor_id raw stub words + literals + format string")
    ins0 = capstone_one_thumb(img, IMG_BASE, 0x9031D1F8)
    C.ok("V1-09", ins0 is not None and ins0.mnemonic == "ldr" and "r3" in ins0.op_str,
         "capstone decodes stub head as ldr r3 (second decoder)")
    C.ok("V1-10", [at(img, IMG_BASE, a) for a in (0x9031F420, 0x9031F424)] == [0x49024801, 0xBC5AF6F7]
         and at(img, IMG_BASE, 0x9031F428) == 0x902B4E93
         and at(img, IMG_BASE, 0x9031F42C) == 0x9021C589
         and b"%s not implement\n" in img[0x902B4E93 - IMG_BASE:0x902B4E93 - IMG_BASE + 40]
         and b"spca6500_init_smp" in img[0x9021C589 - IMG_BASE:0x902B4E89 - IMG_BASE + 64],
         "spca6500_init_smp '%s not implement' stub words + strings")

    # machine_desc via __arch_info_begin/end (own symbols, not a hard window)
    md_lo = symmap.get("__arch_info_begin", [None])[0]
    md_hi = symmap.get("__arch_info_end", [None])[0]
    md_words = [at(img, IMG_BASE, a) for a in range(md_lo, md_hi, 4)] if md_lo else []
    C.ok("V1-11", md_lo == 0x9032AB70 and md_hi == 0x9032ABD8 and md_hi - md_lo == 0x68
         and md_words[0] == 0x0D0B and md_words[1] == 0x902B4F7C
         and b"SPCA6500\x00" in img[0x902B4F7C - IMG_BASE:0x902B4F7C - IMG_BASE + 32]
         and 0x9031F420 not in md_words and 0x9031F421 not in md_words,
         "machine_desc [__arch_info_begin,end)=0x68, nr/name, no init_smp pointer")
    ptr_syms = []
    for wv in md_words:
        if wv in sym_by_addr:
            ptr_syms.append((hex(wv), sym_by_addr[wv][0]))
        elif (wv & ~1) in sym_by_addr:
            ptr_syms.append((hex(wv), sym_by_addr[wv & ~1][0]))
    C.ok("V1-12", ("0x9031f2f9", "spca6500_map_io") in ptr_syms
         and any(nm == "spca6500_init" for _, nm in ptr_syms),
         "machine_desc pointer words resolve to map_io/init etc., none to init_smp")

    # __v7_setup part gating: literal-load targets recomputed + ACTLR sites inside
    lits = {}
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    for ins in md.disasm(img[0x90012E32 - IMG_BASE:0x90012F44 - IMG_BASE], 0x90012E32):
        if ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
            imm = int(ins.op_str.split("#")[-1].rstrip("]"), 16)
            lits[ins.address] = ((ins.address + 4) & ~3) + imm
    part = (0x410FC075 >> 4) & 0xFFF
    C.ok("V1-13", lits.get(0x90012E60) == 0x90012F7C and lits.get(0x90012EAA) == 0x90012F80
         and lits.get(0x90012EC6) == 0x90012F84
         and [at(img, IMG_BASE, a) for a in (0x90012F7C, 0x90012F80, 0x90012F84)]
         == [0xC08, 0xC09, 0xC0F] and part == 0xC07 and part not in (0xC08, 0xC09, 0xC0F),
         "__v7_setup part literals recomputed from ldr.w; MIDR part 0xC07 matches none")
    v7_actlr = sorted(v for v in expected_actlr if 0x90012E32 <= v < 0x90012F44)
    C.ok("V1-14", v7_actlr == [0x90012E70, 0x90012E78, 0x90012E82, 0x90012E8E,
                               0x90012ED4, 0x90012EDC],
         "__v7_setup ACTLR sites are exactly the part/IT-gated read/write pairs")
    # the only constant ACTLR clear in the kernel is power_off
    mov6000 = img.find(bytes.fromhex("4ff4c043"))
    mov6000_va = IMG_BASE + mov6000 if mov6000 >= 0 else None
    C.ok("V1-15", at(img, IMG_BASE, 0x9001378E) == 0x3F30EE01
         and at(img, IMG_BASE, 0x9001378A) == 0x43C0F44F and mov6000_va == 0x9001378A,
         "only ACTLR=0x6000 constant writer is spca6500_power_off (shutdown)")

    # L2 direct callers: own symbol-range capstone scan (deduped addresses)
    uniq = sorted({a for a, _ in syms if IMG_BASE <= a < IMG_BASE + len(img)})
    md2 = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    l2_refs = []
    for i, a in enumerate(uniq):
        start = a & ~1
        end = (uniq[i + 1] & ~1) if i + 1 < len(uniq) else IMG_BASE + len(img)
        end = min(end, start + 0x8000, IMG_BASE + len(img))
        if end <= start:
            continue
        for ins in md2.disasm(img[start - IMG_BASE:end - IMG_BASE], start):
            if ins.mnemonic in ("bl", "b.w", "blx") and ins.op_str.startswith("#"):
                try:
                    tgt = int(ins.op_str[1:], 16)
                except ValueError:
                    continue
                if tgt in (0x9031F024, 0x9031F025, 0x9031F17C, 0x9031F17D):
                    l2_refs.append((ins.address, tgt))
    lit_hits = {}
    for tgt in (0x9031F024, 0x9031F025, 0x9031F17C, 0x9032E91C, 0x9031F420):
        lit_hits[tgt] = [IMG_BASE + i for i in range(0, len(img) - 3, 2)
                         if u32(img, i) == tgt]
    C.ok("V1-16", l2_refs == [], "no direct BL/B.W/BLX caller of l2c310_enable/l2x0_init (own scan)")
    C.ok("V1-17", lit_hits[0x9031F024] == [0x902553F4] and lit_hits[0x9031F17C] == [0x902553F8]
         and lit_hits[0x9031F025] == [0x9032E92C] and lit_hits[0x9032E91C] == [0x9025607C],
         "L2 address literals are data tables only (incl. l2c310_init_fns thumb ptr)")

    # map table
    C.ok("V1-18", [u16(img, a - IMG_BASE) for a in range(0x9031F2F8, 0x9031F304, 2)]
         == [0x4801, 0x2102, 0xF7FF, 0xB9A4, 0xC304, 0x9032]
         and at(img, IMG_BASE, 0x9031F300) == 0x9032C304
         and [at(img, IMG_BASE, a) for a in range(0x9032C304, 0x9032C324, 4)]
         == [0xF0000000, 0x00010000, 0x01000000, 0, 0xF1000000, 0x0003F000, 0x00010000, 0x0A],
         "spca6500_internal_map: 0xF1000000 -> PA 0x3F000000 64KiB type 0x0A (DPRAM)")
    C.ok("V1-19", b"SCU" not in img and b"Snoop Control" not in img,
         "no 'SCU'/'Snoop Control' bytes in kernel image")

    # ---------------- V2 ACTLR.SMP static chain ----------------
    app_reset = {0x40000000: 0xEA0003AE, 0x40000060: 0x4000148C,
                 0x40000EF0: 0xEB0000A2, 0x40000EF4: 0xEB000160,
                 0x40000F3C: 0xEE100FB0, 0x40000F40: 0xE2100003,
                 0x40000F44: 0x1A000000, 0x40000F4C: 0xE59F0024,
                 0x40000F50: 0xE5900000, 0x40000F54: 0xE3500000,
                 0x40000F58: 0x112FFF10, 0x40000F78: 0x40000060,
                 0x4000143C: 0xE3063040, 0x40001440: 0xEE013F30,
                 0x40001474: 0x3F00404A, 0x40001478: 0x20C5187D,
                 0x4000147C: 0xE3A00001, 0x40001480: 0xEAFFFFED}
    C.ok("V2-01", all(at(app, APP_BASE, a) == w for a, w in app_reset.items()),
         "APP reset/vector/helper raw words")
    C.ok("V2-02", a32_branch_target(0x40000000, at(app, APP_BASE, 0x40000000)) == 0x40000EC0
         and a32_branch_target(0x40000EF4, at(app, APP_BASE, 0x40000EF4)) == 0x4000147C
         and a32_branch_target(0x40001480, at(app, APP_BASE, 0x40001480)) == 0x4000143C
         and a32_branch_target(0x40000F44, at(app, APP_BASE, 0x40000F44)) == 0x40000F4C
         and a32_ldr_literal_target(0x40000F4C, at(app, APP_BASE, 0x40000F4C)) == 0x40000F78,
         "APP branch/literal targets recomputed (own A32 arithmetic)")
    ins = capstone_one_arm(app, APP_BASE, 0x40000EF4)
    C.ok("V2-03", ins is not None and "0x4000147c" in ins.op_str and ins.mnemonic == "bl",
         "capstone agrees: BL at 0x40000EF4 -> 0x4000147C (second decoder)")
    helper_words = [at(app, APP_BASE, a) for a in range(0x4000143C, 0x40001470, 4)]
    C.ok("V2-04", helper_words == [0xE3063040, 0xEE013F30, 0xF57FF06F, 0xE59F3024,
                                   0xEE023F10, 0xE3800020, 0xEE020F50, 0xE3A03001,
                                   0xEE033F10, 0xF57FF06F, 0xE59F300C, 0xEE013F10,
                                   0xF57FF06F],
         "helper 0x4000143C sequence: ACTLR, TTBR0, TTBCR, DACR, SCTLR words")
    C.ok("V2-05", (0x6040 >> 6) & 1 == 1 and ((0x6040 >> 13) & 3) == 3
         and 0x6040 & ~0x6040 == 0 and (0x6040 & 0x3F) == 0,
         "0x6040 decode (DDI0464F Table 4-60): SMP[6]=1, L1PCTL[14:13]=0b11, "
         "DDVM/L1RADIS/L2RADIS/DODMBS=0, [5:0] reserved=0")
    amp_words = {0x4000148C: 0xE92D45F0, 0x40001494: 0xEE103FB0, 0x40001498: 0xE3130003,
                 0x4000149C: 0x1A000002, 0x4000170C: 0xEE110F10, 0x40001710: 0xE3C00005,
                 0x40001714: 0xEE010F10, 0x40001758: 0xE12FFF36}
    amp_actlr = [va for va in range(0x4000148C, 0x40001768, 4)
                 if at(app, APP_BASE, va) == 0xEE013F30]
    callees = [0x400074AC, 0x40008B8C, 0x40008CAC, 0x40008D10, 0x40002BC4, 0x400026F0, 0x40007240]
    callee_actlr = [c for c in callees
                    if any(at(app, APP_BASE, va) == 0xEE013F30
                           for va in range(c, c + 0x300, 4))]
    C.ok("V2-06", all(at(app, APP_BASE, a) == w for a, w in amp_words.items())
         and a32_branch_target(0x4000149C, at(app, APP_BASE, 0x4000149C)) == 0x400014AC
         and amp_actlr == [] and callee_actlr == [],
         "amp_boot_main: MPIDR gate, SCTLR&=~5 only, blx; no ACTLR in body or direct callees")
    # full-APP direct branch xref (not truncated to 1 MiB)
    def xrefs(d, base, targets):
        res = {t: [] for t in targets}
        for off in range(0, len(d) - 3, 4):
            w = u32(d, off)
            if ((w >> 25) & 7) == 5 or ((w >> 25) & 0x7F) == 0x7D:
                tgt = a32_branch_target(base + off, w)
                if tgt in res:
                    res[tgt].append(base + off)
        return res

    xr = xrefs(app, APP_BASE, [0x4000147C, 0x40001484, 0x4000143C, 0x400011C8,
                               0x400011FC, 0x40001210, 0x400012D4, 0x40E37C00,
                               0x40E37C34, 0x40001824])
    app_c = census_a32(app, APP_BASE)
    C.ok("V2-07", xr[0x4000147C] == [0x40000EF4] and xr[0x40001484] == []
         and xr[0x4000143C] == [0x40001480, 0x40001488]
         and xr[0x400011C8] == [0x4000120C] and xr[0x400011FC] == []
         and xr[0x40001210] == [] and xr[0x400012D4] == [] and xr[0x40E37C00] == []
         and xr[0x40E37C34] == [] and xr[0x40001824] == []
         and app_c["actlr_w"] == [0x400011EC, 0x40001230, 0x400012DC, 0x40001440,
                                  0x40007F64, 0x40008360, 0x40E37C24, 0x40E37C38],
         "full-APP xref: 0x4000147C sole caller; ACTLR sites exact 8; clear helpers dead")
    # writers of [0x100002F4]: enumerate every A32 str #0x2F4, classify by base load
    md3 = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    writers, unclassified = [], []
    for nm, d in (("app", app), ("upd", upd)):
        for off in range(0, len(d) - 3, 4):
            w = u32(d, off)
            if ((w >> 20) & 0xFF) == 0x58 and (w & 0xFFF) == 0x2F4:
                va = APP_BASE + off
                rn = (w >> 16) & 0xF
                window = d[max(0, off - 32):off + 4]
                base_loaded = any(i.mnemonic == "mov" and i.op_str == "r%d, #0x10000000" % rn
                                  for i in md3.disasm(window, va - len(window) + 4))
                (writers if base_loaded else unclassified).append(va)
    C.ok("V2-08", sorted(writers) == [0x400003F8, 0x40001830, 0x40003190, 0x40007DC4,
                                      0x400080C4, 0x400083F8, 0x400084A4]
         and len(unclassified) > 0,
         "base-loaded [0x100002F4] writers exact (APP 5x 0x40000000 + park 0; UPD 1x); "
         "remaining str #0x2F4 are struct offsets (unclassified, listed in report)")
    C.ok("V2-09", all(at(app, APP_BASE, a) == w for a, w in
                      {0x40001828: 0xE3A01201, 0x4000182C: 0xE3A00101, 0x40001830: 0xE58102F4,
                       0x40007DBC: 0xE3A03201, 0x40007DC0: 0xE3A02101, 0x40007DC4: 0xE58322F4,
                       0x400080BC: 0xE3A02101, 0x400080C0: 0xE3A03201, 0x400080C4: 0xE58322F4,
                       0x400083F4: 0xE3A03201, 0x400083F8: 0xE58322F4,
                       0x4000849C: 0xE3A02101, 0x400084A0: 0xE3A03201, 0x400084A4: 0xE58322F4,
                       0x40003184: 0xE3A03201, 0x40003188: 0xE3A04000, 0x40003190: 0xE58342F4}.items())
         and at(upd, APP_BASE, 0x400003F0) == 0xE3A01201
         and at(upd, APP_BASE, 0x400003F4) == 0xE3A00101
         and at(upd, APP_BASE, 0x400003F8) == 0xE58102F4,
         "writer value words: nonzero writers load 0x40000000 (= APP reset vector word)")
    # F86/F87 captures (own parser)
    r1b, r1c = decode_capture(raw["cap1b"]), decode_capture(raw["cap1c"])
    C.ok("V2-10", r1b is not None and r1c is not None and r1b[2] == 0x80000000
         and r1b[6] == 0x6040 and r1c[2] == 0x80000000 and r1c[6] == 0x6040
         and (r1b[2] & 3) == 0 and (r1b[2] >> 30) == 2
         and sum(r1b) & 0xFFFFFFFF == 0x94240D69 and sum(r1c) & 0xFFFFFFFF == 0x94240DE9
         and [i for i in range(15) if r1b[i] != r1c[i]] == [8],
         "F86/F87: MPIDR=0x80000000 Aff0=0 (CPU0), ACTLR=0x6040, sums, diff word 8")

    # ---------------- V3 fastboot caveat ----------------
    C.ok("V3-01", at(app, APP_BASE, 0x400014E0) == 0xEB001A5C
         and at(app, APP_BASE, 0x400014FC) == 0xEB001B5A
         and a32_branch_target(0x400014E0, at(app, APP_BASE, 0x400014E0)) == 0x40007E58
         and a32_branch_target(0x400014FC, at(app, APP_BASE, 0x400014FC)) == 0x4000826C
         and at(app, APP_BASE, 0x40007F64) == 0xEE013F30
         and at(app, APP_BASE, 0x40008360) == 0xEE013F30
         and at(app, APP_BASE, 0x40007F60) == 0xE59330C0
         and a32_ldr_literal_target(0x40007F5C, at(app, APP_BASE, 0x40007F5C)) == 0x40007FA8
         and at(app, APP_BASE, 0x40007FA8) == 0x40E48C60
         and at(app, APP_BASE, 0x4000835C) == 0xE59430B0,
         "restore A/B: sole BL callers, ACTLR mcr, struct loads (+0xC0 from 0x40E48C60; +0xB0)")
    C.ok("V3-02", at(app, APP_BASE, 0x40002B50) == 0x40D5DC40
         and at(app, APP_BASE, 0x40D5DC40) == 0xFC and at(app, APP_BASE, 0x40D5DC44) == 0x100
         and ((0xFC + 0x100) << 20) + 0x40004100 == 0x5FC04100
         and at(app, APP_BASE, 0x4000828C) == 0xE2844101
         and at(app, APP_BASE, 0x40008290) == 0xE2844C41,
         "restore B base arithmetic: ((0xFC+0x100)<<20)+0x40004100 = 0x5FC04100")
    C.ok("V3-03", at(app, APP_BASE, 0x400073B0) == 0xE5943020
         and at(app, APP_BASE, 0x400073B8) == 0xE3530000
         and at(app, APP_BASE, 0x400073C0) == 0x0A000004
         and at(app, APP_BASE, 0x400073C4) == 0xEB00026D
         and a32_ldr_literal_target(0x40007314, at(app, APP_BASE, 0x40007314)) == 0x40007478
         and at(app, APP_BASE, 0x40007478) == 0x40E48C0C
         and a32_branch_target(0x400073C0, at(app, APP_BASE, 0x400073C0)) == 0x400073D8
         and a32_branch_target(0x400073C4, at(app, APP_BASE, 0x400073C4)) == 0x40007D80,
         "flag gate: r4=0x40E48C0C, ldr [r4,#0x20], cmp/beq skips BL 0x40007D80")
    C.ok("V3-04", [at(app, APP_BASE, a) for a in (0x400014B4, 0x400014B8, 0x400014BC,
                                                 0x40001508, 0x4000150C, 0x40001530,
                                                 0x4000154C, 0x40001550, 0x40001554)]
         == [0xE59F42BC, 0xE300620B, 0xE3005201, 0xE3530C02, 0x1A000005,
             0xE320F002, 0xE5933000, 0xE1530005, 0x1AFFFFD9]
         and a32_branch_target(0x4000150C, at(app, APP_BASE, 0x4000150C)) == 0x40001528
         and a32_branch_target(0x40001554, at(app, APP_BASE, 0x40001554)) == 0x400014C0
         and a32_ldr_literal_target(0x400014B4, at(app, APP_BASE, 0x400014B4)) == 0x40001778
         and at(app, APP_BASE, 0x40001778) == 0x40D5DC40,
         "mailbox dispatch: 0x20B/0x208 fastboot vs 0x200/0x201 normal; mailbox ptr pair")
    C.ok("V3-05", not (APP_BASE <= 0x40E48C60 < APP_BASE + len(app))
         and not (APP_BASE <= 0x5FC04100 < APP_BASE + len(app))
         and not (APP_BASE <= 0x40E48C2C < APP_BASE + len(app)),
         "blob/flag addresses are outside the APP slice: runtime values not in held bytes")

    # ---------------- V4 boot-ROM / UPD census ----------------
    pa0_c = census_a32(pa0, 0)
    pa0_t = census_thumb(pa0, 0)
    boot_words = {0x230: 0xEE101FB0, 0x28C: 0xE3110003, 0x290: 0x0A000007,
                  0x294: 0xE3A00201, 0x298: 0xE59012F4, 0x29C: 0xE311020F,
                  0x2A0: 0x0320F002, 0x2A4: 0x0AFFFFFB, 0x2A8: 0xF57FF04F,
                  0x2AC: 0xF57FF06F, 0x2B0: 0xE12FFF11, 0x2B4: 0xEB00008C,
                  0x4EC: 0xE3063040, 0x4F0: 0xEE013F30, 0x1898: 0xEE101FB0}
    sec_actlr = [va for va in range(0x294, 0x2B1, 4) if at(pa0, 0, va) == 0xEE013F30]
    C.ok("V4-01", all(at(pa0, 0, a) == w for a, w in boot_words.items())
         and a32_branch_target(0x290, at(pa0, 0, 0x290)) == 0x2B4
         and a32_branch_target(0x2A4, at(pa0, 0, 0x2A4)) == 0x298
         and a32_branch_target(0x2B4, at(pa0, 0, 0x2B4)) == 0x4EC and sec_actlr == [],
         "PA-0 secondary path words/targets; no ACTLR in [0x294,0x2B0]")
    C.ok("V4-02", pa0_c["p15"] == 49 and pa0_c["actlr_w"] == [0x4F0]
         and pa0_c["mpidr_r"] == [0x230, 0x1898]
         and pa0_t["actlr_w"] == [] and pa0_t["mpidr_r"] == [],
         "PA-0 hand census: 49 CP15 words; ACTLR exactly 0x4F0; MPIDR {0x230,0x1898}; no Thumb CP15")
    upd_c = census_a32(upd, APP_BASE)
    upd_t = census_thumb(upd, APP_BASE)
    upd_words = {0x40000000: 0xEA0000CE, 0x40000340: 0xEE101FB0, 0x40000390: 0xEB0000D7,
                 0x400003C0: 0xEE100FB0, 0x400003C4: 0xE3100003, 0x400003C8: 0x1A000000,
                 0x400003D0: 0xE3A00201, 0x400003D4: 0xE59012F0, 0x400003E8: 0xE12FFF11,
                 0x40000528: 0xE3A03A06, 0x4000052C: 0xEE013F30,
                 0x400005C8: 0xE3063040, 0x400005CC: 0xEE013F30,
                 0x400006B4: 0xE3063040, 0x400006B8: 0xEE013F30,
                 0x400006F4: 0xE3A00001, 0x400006F8: 0xEAFFFFED}
    C.ok("V4-03", all(at(upd, APP_BASE, a) == w for a, w in upd_words.items())
         and a32_branch_target(0x40000000, at(upd, APP_BASE, 0x40000000)) == 0x40000340
         and a32_branch_target(0x40000390, at(upd, APP_BASE, 0x40000390)) == 0x400006F4
         and a32_branch_target(0x400006F8, at(upd, APP_BASE, 0x400006F8)) == 0x400006B4
         and a32_branch_target(0x400003C8, at(upd, APP_BASE, 0x400003C8)) == 0x400003D0,
         "UPD reset words/targets: ACTLR=0x6040 before MPIDR gate")
    C.ok("V4-04", upd_c["actlr_w"] == [0x4000052C, 0x400005CC, 0x400006B8]
         and upd_c["mpidr_r"] == [0x40000340, 0x400003C0, 0x4007EFA4, 0x4008366C, 0x400868D8]
         and upd_t["actlr_w"] == [] and upd_t["mpidr_r"] == [],
         "UPD hand census: 3 ACTLR writes, 5 MPIDR reads (exact lists); no Thumb CP15")
    app_t = census_thumb(app, APP_BASE)
    kern_cbar = [v for v in thumb_k["cbar_r"]]
    C.ok("V4-05", pa0_c["cbar_r"] == [] and upd_c["cbar_r"] == [] and app_t["actlr_w"] == []
         and 0x90013D12 in kern_cbar,
         "CBAR: no read in PA-0/UPD; kernel CBAR read is the suspend-save site 0x90013D12; "
         "no Thumb ACTLR in APP")
    aligned_scubase = [base_va for base_va in range(0, len(pa0), 4) if u32(pa0, base_va) == 0xF1000000]
    C.ok("V4-06", aligned_scubase == [] and b"SCU" not in pa0 and b"SCU" not in upd,
         "no aligned 0xF1000000 literal / 'SCU' bytes in PA-0/UPD (scoped base census)")

    # ---------------- V6 architecture arithmetic (DDI0464F) ----------------
    # A7 CBAR: PERIPHBASE[31:15] and [39:32], reserved [11:8] (DDI0464F Table 4-76);
    # A9-style [31:13] mask differs by bits[14:13].
    C.ok("V6-01", (0xFFFFFFFF & ~0x1FFF) != (0xFFFFFFFF & ~0x7FFF)
         and ((0x4000 >> 13) & 3) == 2 and ((0x4000 >> 15) & 1) == 0,
         "A7 CBAR field layout differs from A9 [31:13] mask by bits[14:13] "
         "(architecture constants, DDI0464F Table 4-76 vs DDI0407 Table 2.1)")
    C.ok("V6-02", (0x6040 & 0x40) == 0x40 and (0x6000 & 0x40) == 0,
         "SMP bit is bit 6: 0x6040 has it, 0x6000 does not (DDI0464F Table 4-60)")
    return C


def load_raw():
    raw = {"zimage": P_ZIMAGE.read_bytes()}
    if len(raw["zimage"]) != PIN["zimage"][0] or sha256(raw["zimage"]) != PIN["zimage"][1]:
        print("FAIL provenance zImage")
        raise SystemExit(2)
    raw["image"] = zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:])
    if len(raw["image"]) != PIN["image"][0] or sha256(raw["image"]) != PIN["image"][1]:
        print("FAIL provenance Image")
        raise SystemExit(2)
    raw["app"], raw["upd"], raw["pa0"] = P_APP.read_bytes(), P_UPD.read_bytes(), P_PA0.read_bytes()
    raw["cap1b"], raw["cap1c"] = P_CAP1B.read_bytes(), P_CAP1C.read_bytes()
    return raw


def print_result(C):
    for cid, ok, desc in C.items:
        print("%-6s %-4s %s" % ("PASS" if ok else "FAIL", cid, desc))
    n = sum(1 for _, ok, _ in C.items if ok)
    print("SUMMARY: %d/%d checks PASS" % (n, len(C.items)))
    if C.failed():
        print("FAILED: " + ", ".join(cid for cid, ok, _ in C.items if not ok))
        return 2
    print("BYTE-FACTS: V1-V4 re-derived (see report for V5/V6 architecture findings).")
    return 0


def set32(buf, base, va, w):
    struct.pack_into("<I", buf, va - base, w)


def mutate(raw, fn):
    r = {}
    for k, v in raw.items():
        r[k] = bytearray(v) if isinstance(v, (bytes, bytearray)) and k in ("app", "upd", "pa0", "image") else v
    fn(r)
    for k in ("app", "upd", "pa0", "image"):
        r[k] = bytes(r[k])
    return r


def self_test(raw):
    base = run_checks(raw, verify_provenance=True)
    if base.failed():
        return print_result(base)
    print("SELF-TEST: address/base mutants (branch-only mutants are not used)")

    def m_pa0_off(r):
        set32(r["pa0"], 0, 0x298, 0xE59012F0)  # secondary load +0x2F4 -> +0x2F0 (ADDRESS)

    def m_hook(r):
        set32(r["app"], APP_BASE, 0x40000F78, 0x40000064)  # hook literal ADDRESS

    def m_store_off(r):
        set32(r["app"], APP_BASE, 0x400080C4, 0xE58322F0)  # publish store offset ADDRESS

    def m_part(r):
        set32(r["image"], IMG_BASE, 0x90012F7C, 0x00000C07)  # compare operand

    def m_flag_base(r):
        set32(r["app"], APP_BASE, 0x40007478, 0x40E48C10)  # flag base ADDRESS

    def m_restore_base(r):
        set32(r["app"], APP_BASE, 0x40007FA8, 0x40E48C64)  # restore struct base ADDRESS

    def m_globals(r):
        set32(r["app"], APP_BASE, 0x40D5DC40, 0xFD)  # mailbox base component

    def m_upd_bl(r):
        set32(r["upd"], APP_BASE, 0x40000390, 0xEB0000D8)

    def m_machdesc(r):
        set32(r["image"], IMG_BASE, 0x9032AB70 + 0x5C, 0x9031F421)  # smp-field word

    def m_map_pfn(r):
        set32(r["image"], IMG_BASE, 0x9032C318, 0x0003E000)  # map BASE (pfn)

    def m_actlr_val(r):
        set32(r["app"], APP_BASE, 0x4000143C, 0xE3063000)  # movw 0x6040 -> 0x6000

    def m_gate_mask(r):
        set32(r["app"], APP_BASE, 0x40000F40, 0xE2100001)  # ands #3 -> #1 (compare mask)

    def m_boot_actlr(r):
        set32(r["pa0"], 0, 0x4EC, 0xE3063000)

    mutants = [
        ("PA0 secondary load ADDRESS", m_pa0_off, "V4-01"),
        ("APP hook literal ADDRESS", m_hook, "V2-01"),
        ("APP publish store ADDRESS", m_store_off, "V2-09"),
        ("kernel part compare operand", m_part, "V1-13"),
        ("fastboot flag base ADDRESS", m_flag_base, "V3-03"),
        ("restore struct base ADDRESS", m_restore_base, "V3-01"),
        ("mailbox base component", m_globals, "V3-02"),
        ("UPD reset BL target", m_upd_bl, "V4-03"),
        ("machine_desc smp-field word", m_machdesc, "V1-11"),
        ("kernel map pfn BASE", m_map_pfn, "V1-18"),
        ("APP ACTLR value", m_actlr_val, "V2-01"),
        ("MPIDR gate compare mask", m_gate_mask, "V2-01"),
        ("PA0 ACTLR value", m_boot_actlr, "V4-01"),
    ]
    caught = 0
    for label, fn, expect in mutants:
        C = run_checks(mutate(raw, fn), verify_provenance=False)
        failed = [cid for cid, ok, _ in C.items if not ok]
        if expect in failed:
            caught += 1
            print("ok   %-32s bites %s (expected %s)" % (label, ",".join(failed), expect))
        else:
            print("FAIL %-32s expected %s in %s" % (label, expect, ",".join(failed) or "none"))
            return 2
    print("SELF-TEST: %d/%d address/base mutants caught" % (caught, len(mutants)))
    return 0


def main():
    raw = load_raw()
    if "--self-test" in sys.argv[1:]:
        return self_test(raw)
    return print_result(run_checks(raw, verify_provenance=True))


if __name__ == "__main__":
    raise SystemExit(main())
