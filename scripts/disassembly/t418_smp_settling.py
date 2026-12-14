#!/usr/bin/env python3
"""T-418 — SMP-on settling hunt (offline, read-only, deterministic).

Inputs (hash-pinned, never written):
  * 2.00 zImage slice (decompressed in memory; VA base 0x90008000)
  * 2.00 main-app slice (VA base 0x40000000)
  * 2.00 UPD first-stage slice (VA base 0x40000000)
  * PA-0 composed boot-ROM page [0,0x10000) (PA base 0)
  * F86/F87 CP15 captures (CPU0 ThreadX; 15 result words at 0x40E4EB40)

The script asserts raw little-endian instruction/literal words and mechanically
recomputed branch targets.  Run with --self-test to apply byte-level value /
address / base mutants in memory and require each to be caught by a semantic
check (the provenance hash check is bypassed for the mutant run so a mutant
must bite the claim check itself, not merely the hash).
"""
import hashlib
import json
import re
import struct
import sys
import zlib
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

ROOT = Path(__file__).resolve().parents[2]

P_ZIMAGE = ROOT / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
P_APP = ROOT / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
P_UPD = ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
P_PA0 = ROOT / "firmware/extracted/pa0-page-composed-2026-12-05.bin"
P_CAP1B = ROOT / "research/captures/memread-stage1b-capture-2026-12-01.txt"
P_CAP1C = ROOT / "research/captures/memread-stage1c-capture-2026-12-01.txt"

SIZE_ZIMAGE = 2084976
SHA_ZIMAGE = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
GZIP_OFF = 0x3193
SIZE_IMAGE = 3486368
SHA_IMAGE = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMG_BASE = 0x90008000

SIZE_APP = 14910464
SHA_APP = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_BASE = 0x40000000

SIZE_UPD = 666112
SHA_UPD = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_BASE = 0x40000000

SIZE_PA0 = 65536
SHA_PA0 = "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"

SHA_CAP1B = "aad828f7c94a569d4400dea949adb3e93b8af8d3071de1f8a76379ab7e5ec7aa"
SHA_CAP1C = "811c45082f1f13260196785aba4e1280358ac20e7f407835415817c24e9b0315"
CAP_BASE = 0x40E4EB40

KSYM_N = 31617
KSYM_ADDR, KSYM_NAMES = 0x232D40, 0x251B60
KSYM_TOK, KSYM_TOKIDX = 0x2A9EA0, 0x2AA230

ABSENT_KERNEL_SYMBOLS = [
    "scu_enable", "scu_a9_get_base", "smp_init", "smp_prepare_cpus",
    "smp_set_ops", "smp_operations", "secondary_start_kernel",
    "secondary_startup", "smp_cross_call", "handle_IPI", "cpu_up",
    "smp_boot_secondary", "smp_secondary_init", "smp_twd",
    "smp_send_reschedule",
]


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def u16(d, off):
    return struct.unpack_from("<H", d, off)[0]


def u32(d, off):
    return struct.unpack_from("<I", d, off)[0]


def u32_at(d, base, va):
    return u32(d, va - base)


def arm_branch_target(va, w):
    """A32 B/BL/BLX(imm): target = PC + 8 + sign_extend(imm24)<<2."""
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF


def decode_capture(text):
    bytemap = {}
    for line in text.splitlines():
        m = re.match(r"\s*0x([0-9a-fA-F]+)\s+\(\+0x[0-9a-fA-F]+\):\s*(.*)", line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        for i, tok in enumerate(m.group(2).split()):
            bytemap[addr + i] = int(tok, 16)
    regs = []
    for i in range(15):
        a = CAP_BASE + 4 * i
        if any((a + j) not in bytemap for j in range(4)):
            return None
        regs.append(struct.unpack("<I", bytes(bytemap[a + j] for j in range(4)))[0])
    return regs


def decode_kallsyms(img):
    tokidx = [u16(img, KSYM_TOKIDX + 2 * i) for i in range(256)]
    toks = []
    for idx in tokidx:
        s = KSYM_TOK + idx
        toks.append(img[s:img.index(b"\x00", s)].decode("latin-1"))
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
    """Disassemble each kallsyms function range (Thumb-2) and collect CP15 and
    selected branch facts.  Scope: symbol-delimited function stream only."""
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
    want_actlr = []
    want_mpidr = []
    l2c_targets = {0x9031F024, 0x9031F17C, 0x9032E91C}
    l2c_refs = []
    end_all = IMG_BASE + len(img)
    for idx, (addr, name) in enumerate(syms):
        if not (IMG_BASE <= addr < end_all):
            continue
        start = addr & ~1
        end = (syms[idx + 1][0] & ~1) if idx + 1 < len(syms) else end_all
        if end <= start:
            end = start + 0x200
        end = min(end, end_all, start + 0x8000)
        code = img[start - IMG_BASE:end - IMG_BASE]
        for ins in md.disasm(code, start):
            m = ins.mnemonic
            if m.startswith(("mcr", "mrc")) and "p15" in ins.op_str:
                if "c1, c0, #1" in ins.op_str:
                    want_actlr.append((ins.address, name, m, ins.op_str))
                if "c0, c0, #5" in ins.op_str:
                    want_mpidr.append((ins.address, name, m, ins.op_str))
            if m in ("bl", "b.w", "b", "blx") and ins.op_str.startswith("#"):
                try:
                    tgt = int(ins.op_str[1:], 16)
                except ValueError:
                    continue
                if tgt in l2c_targets:
                    l2c_refs.append((ins.address, name, m, tgt))
    return {
        "actlr": want_actlr,
        "mpidr": want_mpidr,
        "l2c_direct_refs": l2c_refs,
    }


class Checks:
    def __init__(self):
        self.items = []

    def ok(self, cid, cond, desc):
        self.items.append((cid, bool(cond), desc))
        return bool(cond)

    def failed(self):
        return [x for x in self.items if not x[1]]


def arm_xrefs(d, base, targets, max_len=None):
    n = len(d) if max_len is None else min(len(d), max_len)
    res = {t: {"branches": [], "literals": []} for t in targets}
    for off in range(0, n - 3, 4):
        w = struct.unpack_from("<I", d, off)[0]
        if ((w >> 25) & 7) == 5:
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            tgt = (base + off + 8 + (imm << 2)) & 0xFFFFFFFF
            if tgt in res:
                res[tgt]["branches"].append(base + off)
        if w in res:
            res[w]["literals"].append(base + off)
    return res


def cp15_census_arm(d, base, limit):
    """Raw A32 CP15 MCR/MRC census over 4-aligned words in [base, base+limit)."""
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    actlr = []
    mpidr = []
    allp15 = []
    for off in range(0, limit - 3, 4):
        w = struct.unpack_from("<I", d, off)[0]
        if (w & 0x0F000F10) != 0x0E000F10:
            continue
        ins = list(md.disasm(struct.pack("<I", w), base + off))
        if not ins:
            continue
        i = ins[0]
        m = i.mnemonic
        if not m.startswith(("mcr", "mrc")):
            continue
        op = i.op_str
        if "c1, c0, #1" in op and m.startswith("mcr"):
            actlr.append((i.address, m, w))
        if "c0, c0, #5" in op and m.startswith("mrc"):
            mpidr.append((i.address, m, w))
        allp15.append((i.address, m, op))
    return actlr, mpidr, allp15


def run_checks(raw, verify_provenance=True):
    C = Checks()
    img = raw["image"]
    app = raw["app"]
    upd = raw["upd"]
    pa0 = raw["pa0"]

    # ---------------- provenance ----------------
    if verify_provenance:
        C.ok("P1", len(raw["zimage"]) == SIZE_ZIMAGE and sha256(raw["zimage"]) == SHA_ZIMAGE,
             "zImage size/SHA-256")
        C.ok("P2", len(img) == SIZE_IMAGE and sha256(img) == SHA_IMAGE,
             "decompressed Image size/SHA-256")
        C.ok("P3", len(app) == SIZE_APP and sha256(app) == SHA_APP,
             "APP slice size/SHA-256")
        C.ok("P4", len(upd) == SIZE_UPD and sha256(upd) == SHA_UPD,
             "UPD slice size/SHA-256")
        C.ok("P5", len(pa0) == SIZE_PA0 and sha256(pa0) == SHA_PA0,
             "PA-0 composed page size/SHA-256")
        C.ok("P6", sha256(raw["cap1b"]) == SHA_CAP1B and sha256(raw["cap1c"]) == SHA_CAP1C,
             "F86/F87 capture SHA-256")
    else:
        # Same sizes are required by the offset math; hashes intentionally not checked.
        C.ok("P1", len(raw["zimage"]) == SIZE_ZIMAGE, "zImage size")
        C.ok("P2", len(img) == SIZE_IMAGE, "Image size")
        C.ok("P3", len(app) == SIZE_APP and len(upd) == SIZE_UPD and len(pa0) == SIZE_PA0,
             "component sizes")

    syms = decode_kallsyms(img)
    scan = kernel_scan(img, syms)
    symmap = {}
    for a, n in syms:
        symmap.setdefault(n, []).append(a)

    # ---------------- hunt 1: kernel CPU1/SCU bring-up ----------------
    C.ok("K1", len(syms) == KSYM_N, "kallsyms decoded: 31617 symbols")
    absent_hit = [n for n in ABSENT_KERNEL_SYMBOLS if n in symmap]
    C.ok("K2", absent_hit == [], "no SMP/SCU bring-up symbols (%s)" % ",".join(absent_hit or ["none"]))
    C.ok("K3", symmap.get("smp_setup_processor_id") == [0x9031D1F8],
         "smp_setup_processor_id at 0x9031d1f8")
    C.ok("K4", symmap.get("spca6500_init_smp") == [0x9031F420],
         "spca6500_init_smp at 0x9031f420")
    C.ok("K5", symmap.get("__v7_ca7mp_setup") == [0x90012E2C] and
         symmap.get("__v7_setup") == [0x90012E32],
         "__v7_ca7mp_setup / __v7_setup entries")
    C.ok("K6", symmap.get("l2c310_enable") == [0x9031F024] and
         symmap.get("l2x0_init") == [0x9031F17C],
         "l2c310_enable / l2x0_init exist (but see K14)")

    # mpis: MPIDR reads absent in symbol-delimited function stream
    C.ok("K7", len(scan["mpidr"]) == 0,
         "0 MPIDR (c0,c0,5) reads in kernel function stream")
    # smp_setup_processor_id stub: UP-style printk CPU0; literals 0x9033C1F0 / format
    w_smp = [u32_at(img, IMG_BASE, a) for a in (0x9031D1F8, 0x9031D1FC, 0x9031D200)]
    C.ok("K8", w_smp == [0x21004B02, 0x60194802, 0xBD6CF6F9] and
         u32_at(img, IMG_BASE, 0x9031D204) == 0x9033C1F0 and
         u32_at(img, IMG_BASE, 0x9031D208) == 0x902B32BF and
         b"Booting Linux on physical CPU 0x%x\n" in img[0x902B32BF - IMG_BASE:0x902B32BF - IMG_BASE + 80],
         "smp_setup_processor_id is an UP stub: store 0 to __cpu_logical_map, printk CPU 0, no MPIDR")
    # spca6500_init_smp stub
    string_not_impl = img[0x902B4E93 - IMG_BASE:0x902B4E93 - IMG_BASE + 40]
    string_stubname = img[0x9021C589 - IMG_BASE:0x9021C589 - IMG_BASE + 40]
    C.ok("K9", [u32_at(img, IMG_BASE, a) for a in (0x9031F420, 0x9031F424)] == [0x49024801, 0xBC5AF6F7] and
         u32_at(img, IMG_BASE, 0x9031F428) == 0x902B4E93 and
         u32_at(img, IMG_BASE, 0x9031F42C) == 0x9021C589 and
         b"%s not implement\n" in string_not_impl and
         b"spca6500_init_smp" in string_stubname,
         "spca6500_init_smp is a leaf printk('%s not implement') stub")
    # machine_desc no pointer to init_smp / no smp field
    md_words = [u32_at(img, IMG_BASE, a) for a in range(0x9032AB70, 0x9032ABD8, 4)]
    C.ok("K10", u32_at(img, IMG_BASE, 0x9032AB70) == 0x00000D0B and
         u32_at(img, IMG_BASE, 0x9032AB74) == 0x902B4F7C and
         b"SPCA6500\x00" in img[0x902B4F7C - IMG_BASE:0x902B4F7C - IMG_BASE + 32] and
         (0x9031F421 not in md_words) and (0x9031F420 not in md_words),
         "machine_desc SPCA6500 has no reference to spca6500_init_smp")
    # __v7_setup part-conditioned ACTLR writes; part C07 not in compared literals
    ks_lits = [u32_at(img, IMG_BASE, a) for a in (0x90012F7C, 0x90012F80, 0x90012F84)]
    midr = 0x410FC075
    part = (midr >> 4) & 0xFFF
    C.ok("K11", [u32_at(img, IMG_BASE, a) for a in (0x90012E2C, 0x90012E32)] == [0x0A00F04F, 0x1C14F20F] and
         ks_lits == [0x00000C08, 0x00000C09, 0x00000C0F] and
         part == 0xC07 and part not in ks_lits and
         all(u32_at(img, IMG_BASE, a) in (0xAF30EE11, 0xAF30EE01) for a in
             (0x90012E70, 0x90012E78, 0x90012E82, 0x90012E8E, 0x90012ED4, 0x90012EDC)),
         "__v7_setup: only part 0xC08/0xC09/0xC0F branches carry ACTLR writes; MIDR part 0xC07 matches none")
    # no direct branch caller to l2c310_enable / l2x0_init
    C.ok("K12", len(scan["l2c_direct_refs"]) == 0,
         "no direct BL/B.W caller of l2c310_enable / l2x0_init in kernel function stream")
    # 0xF1000000 internal map == PA 0x3F000000 DPRAM, not SCU
    map_io_lit = u32_at(img, IMG_BASE, 0x9031F300)
    C.ok("K13", [u16(img, a - IMG_BASE) for a in range(0x9031F2F8, 0x9031F304, 2)] ==
         [0x4801, 0x2102, 0xF7FF, 0xB9A4, 0xC304, 0x9032] and map_io_lit == 0x9032C304 and
         [u32_at(img, IMG_BASE, a) for a in range(0x9032C304, 0x9032C324, 4)] ==
         [0xF0000000, 0x00010000, 0x01000000, 0x00000000,
          0xF1000000, 0x0003F000, 0x00010000, 0x0000000A],
         "spca6500_internal_map: 0xF0000000->PA 0x10000000 16MiB type0; 0xF1000000->PA 0x3F000000 64KiB type 0x0A (DPRAM)")
    # kernel has no uppercase SCU string and no 'scu_' symbol group (scoped)
    C.ok("K14", b"SCU" not in img and b"Snoop Control" not in img,
         "no 'SCU'/'Snoop Control' string in decompressed kernel image")
    # kernel shutdown power-off ACTLR=0x6000 exists but is not boot path
    C.ok("K15", u32_at(img, IMG_BASE, 0x9001378E) == 0x3F30EE01 and
         u32_at(img, IMG_BASE, 0x9001378A) == 0x43C0F44F,
         "spca6500_power_off writes ACTLR=0x6000 only in shutdown path")

    # ---------------- hunt 2: ACTLR.SMP provenance ----------------
    # Boot ROM secondary path -> APP reset 0x40000000 -> reset helper 0x4000147C -> 0x4000143C
    app_reset = {
        0x40000000: 0xEA0003AE, 0x40000060: 0x4000148C,
        0x40000EF0: 0xEB0000A2, 0x40000EF4: 0xEB000160,
        0x40000F3C: 0xEE100FB0, 0x40000F40: 0xE2100003,
        0x40000F44: 0x1A000000, 0x40000F4C: 0xE59F0024,
        0x40000F50: 0xE5900000, 0x40000F54: 0xE3500000,
        0x40000F58: 0x112FFF10, 0x40000F78: 0x40000060,
        0x4000143C: 0xE3063040, 0x40001440: 0xEE013F30,
        0x40001474: 0x3F00404A, 0x40001478: 0x20C5187D,
        0x4000147C: 0xE3A00001, 0x40001480: 0xEAFFFFED,
    }
    C.ok("A1", all(u32_at(app, APP_BASE, a) == w for a, w in app_reset.items()),
         "APP reset/vector words: 0x40000000->0x40000EC0; 0x40000EF4->0x4000147C; 0x4000143C ACTLR=0x6040")
    C.ok("A2", arm_branch_target(0x40000000, u32_at(app, APP_BASE, 0x40000000)) == 0x40000EC0 and
         arm_branch_target(0x40000EF4, u32_at(app, APP_BASE, 0x40000EF4)) == 0x4000147C and
         arm_branch_target(0x40001480, u32_at(app, APP_BASE, 0x40001480)) == 0x4000143C and
         arm_branch_target(0x40000F44, u32_at(app, APP_BASE, 0x40000F44)) == 0x40000F4C and
         arm_branch_target(0x40000F48, u32_at(app, APP_BASE, 0x40000F48)) == 0x40000F7C,
         "APP reset branch targets recomputed (vector, bl helper, helper b, MPIDR gate)")
    # CPU1 MPIDR!=0 path -> hook [0x40000060]=0x4000148C -> amp_boot_main
    C.ok("A3", u32_at(app, APP_BASE, 0x4000148C) == 0xE92D45F0 and
         u32_at(app, APP_BASE, 0x40001494) == 0xEE103FB0 and
         u32_at(app, APP_BASE, 0x40001498) == 0xE3130003 and
         u32_at(app, APP_BASE, 0x4000149C) == 0x1A000002 and
         arm_branch_target(0x4000149C, u32_at(app, APP_BASE, 0x4000149C)) == 0x400014AC and
         u32_at(app, APP_BASE, 0x4000170C) == 0xEE110F10 and
         u32_at(app, APP_BASE, 0x40001710) == 0xE3C00005 and
         u32_at(app, APP_BASE, 0x40001714) == 0xEE010F10 and
         u32_at(app, APP_BASE, 0x40001758) == 0xE12FFF36,
         "AMP dispatcher/handoff: MPIDR!=0 gate, SCTLR &=~5 only, blx entry; no ACTLR write")
    # boot ROM full page: secondary path, exactly one ACTLR write, core0-only 0x4EC
    boot_expect = {
        0x230: 0xEE101FB0, 0x28C: 0xE3110003, 0x290: 0x0A000007,
        0x294: 0xE3A00201, 0x298: 0xE59012F4, 0x29C: 0xE311020F,
        0x2A0: 0x0320F002, 0x2A4: 0x0AFFFFFB, 0x2A8: 0xF57FF04F,
        0x2AC: 0xF57FF06F, 0x2B0: 0xE12FFF11, 0x2B4: 0xEB00008C,
        0x4EC: 0xE3063040, 0x4F0: 0xEE013F30, 0x1898: 0xEE101FB0,
    }
    pa0_act, pa0_mpidr, pa0_p15 = cp15_census_arm(pa0, 0, len(pa0))
    C.ok("B1", all(u32_at(pa0, 0, a) == w for a, w in boot_expect.items()) and
         arm_branch_target(0x290, u32_at(pa0, 0, 0x290)) == 0x2B4 and
         arm_branch_target(0x2A4, u32_at(pa0, 0, 0x2A4)) == 0x298 and
         arm_branch_target(0x2B4, u32_at(pa0, 0, 0x2B4)) == 0x4EC,
         "PA-0 boot ROM: secondary path polls [0x100002F4] then bx r1; core0 path bl 0x4EC")
    C.ok("B2", [(a, m) for a, m, _ in pa0_mpidr] == [(0x230, "mrc"), (0x1898, "mrc")] and
         [(a, m) for a, m, _ in pa0_act] == [(0x4F0, "mcr")] and
         u32_at(pa0, 0, 0x4EC) == 0xE3063040,
         "PA-0 full page CP15 census: MPIDR reads {0x230,0x1898}; ACTLR writes exactly one at 0x4F0=0x6040")
    # held writers of [0x100002F4], all nonzero = 0x40000000 (APP reset vector)
    app_sites = {
        0x40001828: 0xE3A01201, 0x4000182C: 0xE3A00101, 0x40001830: 0xE58102F4,
        0x40007DBC: 0xE3A03201, 0x40007DC0: 0xE3A02101, 0x40007DC4: 0xE58322F4,
        0x400080BC: 0xE3A02101, 0x400080C0: 0xE3A03201, 0x400080C4: 0xE58322F4,
        0x400083F4: 0xE3A03201, 0x400083F8: 0xE58322F4,
        0x4000849C: 0xE3A02101, 0x400084A0: 0xE3A03201, 0x400084A4: 0xE58322F4,
        0x40003190: 0xE58342F4,
    }
    C.ok("B3", all(u32_at(app, APP_BASE, a) == w for a, w in app_sites.items()) and
         u32_at(app, APP_BASE, 0x400080B4) == 0xE3003201 and
         u32_at(app, APP_BASE, 0x400080B8) == 0xE5853000,
         "APP [0x100002F4] writers: four reachable 0x40000000 stores (+one unreferenced 0x40001830), park 0 at 0x40003190")
    # APP ACTLR=0x6000 sites + xref scope; helper entry path not reached
    xr = arm_xrefs(app, APP_BASE, [0x400011C8, 0x400011FC, 0x40001210, 0x400012D4,
                                  0x4000143C, 0x4000147C, 0x40001484, 0x40001824,
                                  0x40E37C00, 0x40E37C34], 0x40000000 + 0x100000)
    app_clear = {
        0x400011E8: 0xE3A03A06, 0x400011EC: 0xEE013F30,
        0x4000122C: 0xE3A03A06, 0x40001230: 0xEE013F30,
        0x40E37C20: 0xE3A03A06, 0x40E37C24: 0xEE013F30,
        0x40E37C34: 0xE3063040, 0x40E37C38: 0xEE013F30,
    }
    C.ok("A4", all(u32_at(app, APP_BASE, a) == w for a, w in app_clear.items()) and
         xr[0x4000143C]["branches"] == [0x40001480, 0x40001488] and
         xr[0x4000147C]["branches"] == [0x40000EF4] and
         xr[0x40001484]["branches"] == [] and
         xr[0x40001824]["branches"] == [] and
         xr[0x40001210]["branches"] == [] and
         xr[0x400012D4]["branches"] == [] and
         xr[0x40E37C00]["branches"] == [] and xr[0x40E37C34]["branches"] == [],
         "APP ACTLR=0x6000 clear helpers exist off the reset path; 0x4000147C sole caller 0x40000EF4; unused helpers unreferenced")
    # fastboot restore A/B ACTLR sites and dispatch
    C.ok("A5", u32_at(app, APP_BASE, 0x400014E0) == 0xEB001A5C and
         u32_at(app, APP_BASE, 0x400014FC) == 0xEB001B5A and
         arm_branch_target(0x400014E0, u32_at(app, APP_BASE, 0x400014E0)) == 0x40007E58 and
         arm_branch_target(0x400014FC, u32_at(app, APP_BASE, 0x400014FC)) == 0x4000826C and
         u32_at(app, APP_BASE, 0x40007F64) == 0xEE013F30 and
         u32_at(app, APP_BASE, 0x40008360) == 0xEE013F30,
         "fastboot restore A/B: sole callers BL 0x40007E58/0x4000826C; ACTLR mcr at 0x40007F64/0x40008360")
    C.ok("A6", u32_at(app, APP_BASE, 0x400073B8) == 0xE3530000 and
         u32_at(app, APP_BASE, 0x400073C0) == 0x0A000004 and
         u32_at(app, APP_BASE, 0x400073C4) == 0xEB00026D and
         arm_branch_target(0x400073C0, u32_at(app, APP_BASE, 0x400073C0)) == 0x400073D8 and
         arm_branch_target(0x400073C4, u32_at(app, APP_BASE, 0x400073C4)) == 0x40007D80 and
         u32_at(app, APP_BASE, 0x400033AC) == 0xE3A02C02 and
         u32_at(app, APP_BASE, 0x400033BC) == 0xE5832000 and
         [u32_at(app, APP_BASE, a) for a in (0x400014B8, 0x400014BC, 0x40001508, 0x4000150C,
                                             0x40001530, 0x4000154C, 0x40001550, 0x40001554)] ==
         [0xE300620B, 0xE3005201, 0xE3530C02, 0x1A000005,
          0xE320F002, 0xE5933000, 0xE1530005, 0x1AFFFFD9] and
         arm_branch_target(0x4000150C, u32_at(app, APP_BASE, 0x4000150C)) == 0x40001528 and
         arm_branch_target(0x40001554, u32_at(app, APP_BASE, 0x40001554)) == 0x400014C0,
         "normal CPU1 branch: mailbox 0x200/0x201 path skips fastboot restore gate [0x40E48C0C+0x20]; 0x20B/0x208 take restore A/B")
    # UPD first stage: reset sets ACTLR=0x6040 before MPIDR gate; exact census 3 sites
    upd_expect = {
        0x40000000: 0xEA0000CE, 0x40000340: 0xEE101FB0, 0x40000390: 0xEB0000D7,
        0x400003C0: 0xEE100FB0, 0x400003C4: 0xE3100003, 0x400003C8: 0x1A000000,
        0x400003D0: 0xE3A00201, 0x400003D4: 0xE59012F0, 0x400003E8: 0xE12FFF11,
        0x400004EC: 0xE92D4010, 0x40000528: 0xE3A03A06, 0x4000052C: 0xEE013F30,
        0x400005C4: 0xE92D4008, 0x400005C8: 0xE3063040, 0x400005CC: 0xEE013F30,
        0x400006B4: 0xE3063040, 0x400006B8: 0xEE013F30,
        0x400006F4: 0xE3A00001, 0x400006F8: 0xEAFFFFED,
    }
    upd_act, upd_mpidr, _ = cp15_census_arm(upd, UPD_BASE, len(upd))
    upd_xr = arm_xrefs(upd, UPD_BASE, [0x400004EC, 0x400005C4, 0x400006B4, 0x400006F4, 0x400003EC])
    C.ok("U1", all(u32_at(upd, UPD_BASE, a) == w for a, w in upd_expect.items()) and
         arm_branch_target(0x40000000, u32_at(upd, UPD_BASE, 0x40000000)) == 0x40000340 and
         arm_branch_target(0x40000390, u32_at(upd, UPD_BASE, 0x40000390)) == 0x400006F4 and
         arm_branch_target(0x400006F8, u32_at(upd, UPD_BASE, 0x400006F8)) == 0x400006B4 and
         arm_branch_target(0x400003C8, u32_at(upd, UPD_BASE, 0x400003C8)) == 0x400003D0,
         "UPD reset 0x40000340 -> BL 0x400006F4 -> 0x400006B4 ACTLR=0x6040 before MPIDR gate; secondary polls 0x100002F0")
    C.ok("U2", [(a, w) for a, m, w in upd_act] ==
         [(0x4000052C, 0xEE013F30), (0x400005CC, 0xEE013F30), (0x400006B8, 0xEE013F30)] and
         len(upd_mpidr) == 5 and
         upd_xr[0x400004EC]["branches"] == [] and
         upd_xr[0x400005C4]["branches"] == [] and
         upd_xr[0x400003EC]["branches"] == [],
         "UPD full-slice CP15 census: 3 ACTLR writes, 5 MPIDR reads; clear/builder/publish helpers unreferenced by direct branch")
    # F86/F87 captures: CPU0-only ThreadX state, cannot constrain CPU1
    r1b = decode_capture(raw["cap1b"].decode("latin-1"))
    r1c = decode_capture(raw["cap1c"].decode("latin-1"))
    ok_cap = (r1b is not None and r1c is not None and len(r1b) == 15 and len(r1c) == 15)
    C.ok("C1", ok_cap and r1b[2] == 0x80000000 and r1b[6] == 0x00006040 and
         r1c[2] == 0x80000000 and r1c[6] == 0x00006040 and
         (r1b[2] & 3) == 0 and (r1b[2] & 0x40000000) == 0 and
         sum(r1b) & 0xFFFFFFFF == 0x94240D69 and sum(r1c) & 0xFFFFFFFF == 0x94240DE9 and
         [i for i in range(15) if r1b[i] != r1c[i]] == [8],
         "F86/F87 captures: MPIDR=0x80000000 (Aff0=0), ACTLR=0x6040; CPU0-only; only TTBR1 bit7 differs")
    # interpretive verdict checks (scoped negatives)
    C.ok("V1", len(pa0_act) == 1 and pa0_act[0][0] == 0x4F0 and
         len(upd_act) == 3 and len(scan["mpidr"]) == 0 and
         b"SCU" not in img and
         len(scan["l2c_direct_refs"]) == 0,
         "no held image programs SCU / enables CPU1 from kernel; verdict remains statically undecidable for SCU snoop")
    return C


def load_raw():
    raw = {}
    raw["zimage"] = P_ZIMAGE.read_bytes()
    if len(raw["zimage"]) != SIZE_ZIMAGE or sha256(raw["zimage"]) != SHA_ZIMAGE:
        print("FAIL provenance zImage")
        raise SystemExit(2)
    raw["image"] = zlib.decompressobj(31).decompress(raw["zimage"][GZIP_OFF:])
    if len(raw["image"]) != SIZE_IMAGE or sha256(raw["image"]) != SHA_IMAGE:
        print("FAIL provenance Image")
        raise SystemExit(2)
    raw["app"] = P_APP.read_bytes()
    raw["upd"] = P_UPD.read_bytes()
    raw["pa0"] = P_PA0.read_bytes()
    raw["cap1b"] = P_CAP1B.read_bytes()
    raw["cap1c"] = P_CAP1C.read_bytes()
    return raw


def print_result(C):
    for cid, ok, desc in C.items:
        print("%-4s %-4s %s" % ("PASS" if ok else "FAIL", cid, desc))
    npass = sum(1 for _, ok, _ in C.items if ok)
    print("SUMMARY: %d/%d checks PASS" % (npass, len(C.items)))
    if C.failed():
        print("FAILED: " + ", ".join(cid for cid, ok, _ in C.items if not ok))
        return 2
    print("VERDICT: STATICALLY UNDECIDABLE for full SMP-on coherence (CPU1 ACTLR.SMP=1 on held APP-reset/release path is PROVISIONAL; SCU/snoop enable not established; T-417 default-abort remains).")
    return 0


def set32(buf, base, va, w):
    off = va - base
    struct.pack_into("<I", buf, off, w)


def mutate(raw, fn):
    r = {}
    for k, v in raw.items():
        if isinstance(v, (bytes, bytearray)) and k in ("app", "upd", "pa0", "image", "cap1b", "cap1c"):
            r[k] = bytearray(v)
        else:
            r[k] = v
    fn(r)
    for k in ("app", "upd", "pa0", "image", "cap1b", "cap1c"):
        r[k] = bytes(r[k])
    return r


def self_test(raw):
    base_c = run_checks(raw, verify_provenance=True)
    if base_c.failed():
        print_result(base_c)
        return 2
    mutants = []

    def m_app_vec(r):
        set32(r["app"], APP_BASE, 0x40000000, 0xEA0003AF)

    def m_app_call(r):
        set32(r["app"], APP_BASE, 0x40000EF4, 0xEB000161)

    def m_app_hook(r):
        set32(r["app"], APP_BASE, 0x40000F78, 0x40000064)

    def m_app_actlr(r):
        set32(r["app"], APP_BASE, 0x4000143C, 0xE3063040 ^ 0x40)  # 0x6040 -> 0x6000 in movw imm? see below

    def m_app_ttbr_base(r):
        set32(r["app"], APP_BASE, 0x40001474, 0x3F004000)

    def m_app_store_off(r):
        set32(r["app"], APP_BASE, 0x400080C4, 0xE58322F0)  # +0x2f4 -> +0x2f0

    def m_app_store_val(r):
        set32(r["app"], APP_BASE, 0x400080BC, 0xE3A02100)

    def m_boot_off(r):
        set32(r["pa0"], 0, 0x298, 0xE59012F0)

    def m_boot_actlr(r):
        set32(r["pa0"], 0, 0x4EC, 0xE3063000)  # movw 0x6000

    def m_boot_bx(r):
        set32(r["pa0"], 0, 0x2B0, 0xE12FFF1E)

    def m_kern_part(r):
        set32(r["image"], IMG_BASE, 0x90012F7C, 0x00000C07)

    def m_kern_machine_smp(r):
        set32(r["image"], IMG_BASE, 0x9032ABC8, 0x9031F421)

    def m_kern_map_base(r):
        set32(r["image"], IMG_BASE, 0x9032C318, 0x0003E000)

    def m_kern_smp_lit(r):
        set32(r["image"], IMG_BASE, 0x9031D204, 0x9033C1F4)

    def m_kern_init_smp_str(r):
        set32(r["image"], IMG_BASE, 0x9031F428, 0x902B4E8E)

    def m_upd_actlr(r):
        set32(r["upd"], UPD_BASE, 0x400006B4, 0xE3063000)

    def m_upd_bl(r):
        set32(r["upd"], UPD_BASE, 0x40000390, 0xEB0000D8)

    def m_cap_mpidr(r):
        # change MPIDR result word bytes 00 00 00 80 -> 01 00 00 80 in capture line
        txt = r["cap1b"].decode("latin-1")
        old = "00  00  00  80"
        if old not in txt:
            raise RuntimeError("capture marker not found")
        r["cap1b"] = txt.replace(old, "01  00  00  80", 1).encode("latin-1")

    def m_cap_actlr(r):
        txt = r["cap1b"].decode("latin-1")
        old = "40  60  00  00"
        if old not in txt:
            raise RuntimeError("capture ACTLR marker not found")
        r["cap1b"] = txt.replace(old, "00  60  00  00", 1).encode("latin-1")

    mutants = [
        ("M01 APP vector branch target", m_app_vec),
        ("M02 APP reset BL helper target", m_app_call),
        ("M03 APP hook literal address", m_app_hook),
        ("M04 APP ACTLR=0x6040 literal", m_app_actlr),
        ("M05 APP TTBR0 base literal", m_app_ttbr_base),
        ("M06 APP publish store offset", m_app_store_off),
        ("M07 APP publish value", m_app_store_val),
        ("M08 PA0 secondary load offset", m_boot_off),
        ("M09 PA0 ACTLR=0x6040 literal", m_boot_actlr),
        ("M10 PA0 secondary bx r1", m_boot_bx),
        ("M11 kernel part literal 0xC08->0xC07", m_kern_part),
        ("M12 kernel machine_desc smp pointer", m_kern_machine_smp),
        ("M13 kernel map pfn base", m_kern_map_base),
        ("M14 kernel stmt literal pointer", m_kern_smp_lit),
        ("M15 kernel init_smp string pointer", m_kern_init_smp_str),
        ("M16 UPD reset ACTLR literal", m_upd_actlr),
        ("M17 UPD reset BL target", m_upd_bl),
        ("M18 capture MPIDR Aff0", m_cap_mpidr),
        ("M19 capture ACTLR value", m_cap_actlr),
    ]
    print("SELF-TEST: %d mutants; provenance hash check bypassed so mutants must bite semantic checks" % len(mutants))
    # sanity: M04 xor 0x40 changes movw encoding non-trivially but definitely fails A1; better use exact movw 0x6000 value?
    caught = 0
    for label, fn in mutants:
        mr = mutate(raw, fn)
        C = run_checks(mr, verify_provenance=False)
        failed = [cid for cid, ok, _ in C.items if not ok]
        if failed:
            caught += 1
            print("ok   %-38s bites: %s" % (label, ",".join(failed)))
        else:
            print("FAIL %-38s NOT CAUGHT" % label)
            return 2
    print("SELF-TEST: %d/%d mutants caught" % (caught, len(mutants)))
    return 0


def main():
    raw = load_raw()
    if "--self-test" in sys.argv[1:]:
        return self_test(raw)
    C = run_checks(raw, verify_provenance=True)
    return print_result(C)


if __name__ == "__main__":
    raise SystemExit(main())
