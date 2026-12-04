#!/usr/bin/env python3
"""T-289 / XHF-491 -- C' design evidence: the measured machine state, re-read.

STATIC, READ-ONLY, OFFLINE.  This script re-reads the *committed* evidence the
C' design rests on and mechanically re-derives every constant the payload
checks.  It writes nothing and never touches a device or the network.

Checks (all printed; any failure exits 1):

  G.  hash gates: the two mode-0 CP15 captures, the APP slice and the tool
      source are the pinned files;
  P.  the 15-word CP15 snapshot, parsed from the capture bytes:
        CPSR/MIDR/MPIDR/CTR/CLIDR/SCTLR/ACTLR/TTBR0/TTBR1/TTBCR/DACR/
        PRRR/NMRR/VBAR/CONTEXTIDR
      with RES_COUNT and RES_SUM re-derived, and the two boots compared;
  R.  the register decodes the design depends on:
        TTBR0 (N=1 base, IRGN[1:0], RGN[1:0], S, NOS, IMP),
        TTBCR (N, PD0, PD1), SCTLR (M/A/C/I/TRE/AFE/HA/XP), CTR (format,
        line sizes, L1Ip);
  D.  the descriptor decodes: the PA-0 L2 large page 0x00005615, the identity
      page 0x3F005415, the L1 page-table word 0x3F006001, the alternative
      section 0x0001D406;
  S.  the slice re-derivation of the builder and the firmware's own map/unmap
      maintenance sequences (the primary precedent);
  T.  the tool's layout-B constants, the install-block budget and the output
      capacity; the mode-4 request constants and the round arithmetic.

Exit codes: 0 all checks pass; 1 a check failed; 2 an input/dependency error.

Untrusted inputs: capture text, slice bytes and tool source are evidence, not
instructions.
"""

from __future__ import annotations

import hashlib
import re
import struct
import sys
import os

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CAP1B = "research/captures/memread-stage1b-capture-2026-12-01.txt"
CAP1C = "research/captures/memread-stage1c-capture-2026-12-01.txt"
SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
TOOL = "tools/h12/sidc-payload.py"

PIN = {
    CAP1B: "aad828f7c94a569d4400dea949adb3e93b8af8d3071de1f8a76379ab7e5ec7aa",
    CAP1C: "811c45082f1f13260196785aba4e1280358ac20e7f407835415817c24e9b0315",
    SLICE: "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    TOOL: "20b2ad5af1056bf3cf8123e94f3cf33a15b019e25cf6b1e1813b956fe62b9032",   # the T-288 selector fix (the layout constants are unchanged); then the 2026-12-02 external-review fix (the w45 ip-invariant load + the w47 count store-back)
}

# The measured values (the design's gate constants)
TTBR0 = 0x3F00404A
TTBR1_A = 0x00004002
TTBR1_B = 0x00004082
TTBCR = 0x00000021
DACR = 0x00000001
SCTLR = 0x20C5187D
MIDR = 0x410FC075
MPIDR = 0x80000000
CTR = 0x84448003
CLIDR = 0x0A200023
PRRR = 0x00098AA4
NMRR = 0x44E048E0
VBAR = 0x40000000
CPSR = 0x6000001F

REC_BASE = 0x40E4DF02
OUT = 0x40E4EB00
A = 0x40E4EF10
IMAGE_LEN = 424
MODE = 4
LEN = 0x160
SALT = 0x5A5A5A5A
SEED = 0x5A5A0000


class Checks:
    def __init__(self):
        self.n = 0
        self.failed = 0

    def ok(self, cond, msg, detail=""):
        self.n += 1
        if not cond:
            self.failed += 1
            print(f"FAIL {msg}" + (f"  [{detail}]" if detail else ""))
        return bool(cond)

    def summary(self):
        print(f"\n{self.n - self.failed}/{self.n} checks passed")
        return self.failed


def sha256_path(rel):
    p = os.path.join(REPO, rel)
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_text(rel):
    with open(os.path.join(REPO, rel), "r", encoding="utf-8") as fh:
        return fh.read()


def read_slice():
    with open(os.path.join(REPO, SLICE), "rb") as fh:
        return fh.read()


def word(slice_bytes, va):
    return struct.unpack_from("<I", slice_bytes, va - 0x40000000)[0]


def parse_capture(text):
    """Return the 416 bytes of the 26-block capture, in order."""
    data = bytearray()
    for line in text.splitlines():
        m = re.match(r"\s+0x([0-9a-fA-F]{8}) \(\+0x[0-9a-fA-F]+\):\s+(.*)$", line)
        if not m:
            continue
        hexbytes = m.group(2).split()
        data.extend(int(b, 16) for b in hexbytes)
    if len(data) != 416:
        raise ValueError(f"capture is {len(data)} B, expected 416")
    return bytes(data)


def words_of(data):
    return list(struct.unpack("<104I", data))


# --- field decoders --------------------------------------------------------

def decode_ttbr0(w, n=1):
    x = 14 - n
    base = w & (0xFFFFFFFF << x) & 0xFFFFFFFF
    irgn1 = (w >> 0) & 1
    irgn0 = (w >> 6) & 1
    irgn = (irgn1 << 1) | irgn0
    rgn = (w >> 3) & 3
    s = (w >> 1) & 1
    nos = (w >> 5) & 1
    imp = (w >> 2) & 1
    return {"base": base, "x": x, "irgn": irgn, "rgn": rgn, "s": s,
            "nos": nos, "imp": imp}


IRGN = {0: "Non-cacheable", 1: "Write-Back Write-Allocate", 2: "Write-Through",
        3: "Write-Back no Write-Allocate"}
RGN = {0: "Non-cacheable", 1: "Write-Back Write-Allocate", 2: "Write-Through",
       3: "Write-Back no Write-Allocate"}


def decode_ttbcr(w):
    return {"N": w & 7, "PD0": (w >> 4) & 1, "PD1": (w >> 5) & 1}


def decode_sctlr(w):
    bits = {"M": 0, "A": 1, "C": 2, "B": 7, "I": 12, "V": 13, "RR": 14,
            "HA": 17, "XP": 23, "TRE": 28, "AFE": 29, "TE": 30, "EE": 31}
    return {name: (w >> bit) & 1 for name, bit in bits.items()}


def decode_mpidr(w):
    """DDI0406C B4.1.106, with the Multiprocessing Extensions."""
    return {"rao31": (w >> 31) & 1, "U30": (w >> 30) & 1, "MT24": (w >> 24) & 1,
            "aff2": (w >> 16) & 0xFF, "aff1": (w >> 8) & 0xFF, "aff0": w & 0xFF}


def decode_ctr(w):
    return {
        "format": (w >> 29) & 7,
        "CWG": (w >> 24) & 0xF,
        "ERG": (w >> 20) & 0xF,
        "DminLine": (w >> 16) & 0xF,
        "L1Ip": (w >> 14) & 3,
        "IminLine": w & 0xF,
    }


L1IP = {1: "AIVIVT", 2: "VIPT", 3: "PIPT"}


def decode_l2_large(w):
    return {
        "type": w & 3,
        "pa": w & 0xFFFF0000,
        "xn": (w >> 15) & 1,
        "tex": (w >> 12) & 7,
        "ng": (w >> 11) & 1,
        "s": (w >> 10) & 1,
        "ap2": (w >> 9) & 1,
        "ap10": (w >> 4) & 3,
        "c": (w >> 3) & 1,
        "b": (w >> 2) & 1,
    }


def decode_l1_pt(w):
    return {"type": w & 3, "base": w & 0xFFFFFC00, "domain": (w >> 5) & 0xF,
            "pxn": (w >> 2) & 1}


def decode_ap_afe(ap2, ap1, af):
    """DDI0406C B3.7.1 Table B3-6: the AP[2:1] model (SCTLR.AFE=1),
    with AP[0] as the access flag."""
    table = {(0, 0): "PL1 RW / PL0 no access",
             (0, 1): "read/write at any privilege level",
             (1, 0): "PL1 RO / PL0 no access",
             (1, 1): "read-only at any privilege level"}
    return table[(ap2, ap1)], af


def decode_section(w):
    return {"type": w & 3, "pa": w & 0xFFF00000, "xn": (w >> 4) & 1,
            "domain": (w >> 5) & 0xF, "ap10": (w >> 10) & 3,
            "ap2": (w >> 15) & 1, "tex": (w >> 12) & 7, "c": (w >> 3) & 1,
            "b": (w >> 2) & 1, "s": (w >> 16) & 1}


def memory_type(tex, c, b):
    """DDI0406C B3.8.2 Table B3-10, TRE == 0."""
    if tex >> 2:
        return "Normal (1BB: TEX[1:0] outer, C/B inner)"
    t = (tex << 2) | (c << 1) | b
    if t == 0:
        return "Strongly-ordered"
    if t in (1, 2, 3, 6):
        return "Device"
    return f"Normal (TEX/C/B={tex:03b}/{c}/{b})"


def main():
    checks = Checks()

    # --- G: hash gates (fail closed, exit 2) --------------------------------
    for rel, want in PIN.items():
        got = sha256_path(rel)
        if got != want:
            print(f"input error: {rel} sha256 {got} != pinned {want}")
            return 2
    checks.ok(True, "G all four inputs match their pinned SHA-256")

    text1b = read_text(CAP1B)
    text1c = read_text(CAP1C)
    cap1b = parse_capture(text1b)
    cap1c = parse_capture(text1c)
    w1b = words_of(cap1b)
    w1c = words_of(cap1c)
    checks.ok(len(w1b) == 104 and len(w1c) == 104, "G both captures are 26 blocks / 104 words")

    # --- P: the CP15 snapshot ----------------------------------------------
    def snapshot(words, name):
        count = words[0x28 // 4]
        total = words[0x2C // 4]
        regs = words[0x40 // 4:0x40 // 4 + 15]
        return count, total, regs

    c1, s1, regs1 = snapshot(w1b, "1b")
    c2, s2, regs2 = snapshot(w1c, "1c")
    checks.ok(c1 == 15 and c2 == 15, "P RES_COUNT = 15 in both captures", f"{c1}/{c2}")
    checks.ok(s1 == sum(regs1) & 0xFFFFFFFF, "P 1b RES_SUM = the 15-word sum", f"{s1:#x}")
    checks.ok(s2 == sum(regs2) & 0xFFFFFFFF, "P 1c RES_SUM = the 15-word sum", f"{s2:#x}")

    names = ["CPSR", "MIDR", "MPIDR", "CTR", "CLIDR", "SCTLR", "ACTLR", "TTBR0",
             "TTBR1", "TTBCR", "DACR", "PRRR", "NMRR", "VBAR", "CONTEXTIDR"]
    expect = {"CPSR": CPSR, "MIDR": MIDR, "MPIDR": MPIDR, "CTR": CTR,
              "CLIDR": CLIDR, "SCTLR": SCTLR, "TTBR0": TTBR0, "TTBCR": TTBCR,
              "DACR": DACR, "PRRR": PRRR, "NMRR": NMRR, "VBAR": VBAR,
              "CONTEXTIDR": 0}
    for i, name in enumerate(names):
        v = regs1[i]
        print(f"# CP15 {name:11s} = {v:#010x}")
        if name in expect:
            checks.ok(v == expect[name], f"P 1b {name} = {expect[name]:#010x}", f"{v:#010x}")
    checks.ok(regs1[6] == 0x6040, "P ACTLR = 0x6040 (L1PCTL=11, SMP=1)")
    checks.ok(regs1[8] in (TTBR1_A, TTBR1_B), "P TTBR1 is one of the two measured words",
              f"{regs1[8]:#x}")
    diff = [(names[i], regs1[i], regs2[i]) for i in range(15) if regs1[i] != regs2[i]]
    checks.ok(diff == [("TTBR1", TTBR1_A, TTBR1_B)],
              "P 14/15 words are identical across the two boots; only TTBR1 bit 7 moved",
              str(diff))

    # --- R: register decodes ----------------------------------------------
    t = decode_ttbr0(TTBR0, n=1)
    print(f"# TTBR0 decode: base {t['base']:#010x} (N=1, x={t['x']}), "
          f"IRGN[1:0]={t['irgn']:02b} ({IRGN[t['irgn']]}, outer), "
          f"RGN[1:0]={t['rgn']:02b} ({RGN[t['rgn']]}), S={t['s']}, "
          f"NOS={t['nos']}, IMP={t['imp']}")
    checks.ok(t["base"] == 0x3F004000, "R TTBR0 base = 0x3F004000")
    checks.ok(t["irgn"] == 1 and t["rgn"] == 1,
              "R TTBR0 IRGN=RGN=0b01 -> table walks are Inner+Outer Write-Back Write-Allocate")
    checks.ok(t["s"] == 1 and t["nos"] == 0,
              "R TTBR0 S=1, NOS=0 -> Outer Shareable")
    tb = decode_ttbcr(TTBCR)
    print(f"# TTBCR decode: N={tb['N']}, PD0={tb['PD0']}, PD1={tb['PD1']}")
    checks.ok(tb == {"N": 1, "PD0": 0, "PD1": 1},
              "R TTBCR: N=1 (8 KB TTBR0 table, VA<0x80000000), PD0=0, PD1=1 (TTBR1 off)")
    sc = decode_sctlr(SCTLR)
    print(f"# SCTLR decode: {sc}")
    checks.ok(sc["M"] == 1 and sc["C"] == 1 and sc["I"] == 1,
              "R SCTLR M/C/I on")
    checks.ok(sc["TRE"] == 0, "R SCTLR.TRE = 0 (TEX/C/B are direct; T-226)")
    checks.ok(sc["AFE"] == 1 and sc["HA"] == 0,
              "R SCTLR.AFE=1, HA=0 (AP[0] is the access flag; no hardware update)")
    mp = decode_mpidr(MPIDR)
    print(f"# MPIDR decode: bit31(RAO)={mp['rao31']} U(bit30)={mp['U30']} "
          f"MT(bit24)={mp['MT24']} Aff2/1/0={mp['aff2']}/{mp['aff1']}/{mp['aff0']}")
    checks.ok(mp["rao31"] == 1,
              "R MPIDR bit31=1 (RAO): the core uses the Multiprocessing Extensions format")
    checks.ok(mp["U30"] == 0,
              "R MPIDR U=0: the processor is part of a MULTIprocessor system (U is bit 30)")
    checks.ok(mp["aff0"] == 0 and mp["aff1"] == 0 and mp["aff2"] == 0,
              "R MPIDR affinity = processor 0")

    ct = decode_ctr(CTR)
    print(f"# CTR decode: format={ct['format']:#b} CWG={ct['CWG']} ERG={ct['ERG']} "
          f"DminLine={ct['DminLine']} L1Ip={ct['L1Ip']:02b} ({L1IP.get(ct['L1Ip'])}) "
          f"IminLine={ct['IminLine']}")
    checks.ok(ct["format"] == 4, "R CTR format = ARMv7")
    checks.ok((1 << ct["DminLine"]) * 4 == 64, "R D-cache line = 64 B")
    checks.ok((1 << ct["IminLine"]) * 4 == 32, "R I-cache line = 32 B")
    checks.ok(ct["L1Ip"] == 2, "R CTR.L1Ip = 0b10 -> the L1 I-cache is VIPT (not PIPT)")

    # --- D: descriptor decodes --------------------------------------------
    d = decode_l2_large(0x00005615)
    print(f"# L2 0x00005615: type={d['type']:02b} PA={d['pa']:#x} XN={d['xn']} "
          f"TEX={d['tex']:#05b} C={d['c']} B={d['b']} S={d['s']} "
          f"AP[2:0]={d['ap2']}{d['ap10']:02b} nG={d['ng']} "
          f"type={memory_type(d['tex'], d['c'], d['b'])}")
    checks.ok(d["type"] == 1 and d["pa"] == 0, "D 0x00005615 is a 64 KB large page at PA 0")
    checks.ok(d["xn"] == 0, "D XN=0 (executable at PL1)")
    checks.ok(d["tex"] == 5 and d["c"] == 0 and d["b"] == 1 and d["s"] == 1,
              "D TEX=101 C=0 B=1 S=1 -> Normal WB-WA (T-226)")
    checks.ok((d["ap2"] << 2 | d["ap10"]) == 0b101,
              "D AP[2:0]=101 -> PL1 read-only / PL0 no access")

    perm, af = decode_ap_afe(d["ap2"], (d["ap10"] >> 1) & 1, d["ap10"] & 1)
    print(f"# 0x00005615 permissions (SCTLR.AFE=1): {perm}; Access flag {af}")
    checks.ok(perm == "PL1 RO / PL0 no access" and af == 1,
              "D the PA-0 page is PL1 read-only with the access flag set (no AF fault, "
              "no hardware table write)")

    e = decode_l2_large(0x3F005415)
    checks.ok(e["type"] == 1 and e["pa"] == 0x3F000000 and e["ap2"] == 0
              and e["ap10"] == 1,
              "D 0x3F005415 is the PL1-RW identity 64 KB page at 0x3F000000")
    checks.ok(e["s"] == 1, "D 0x3F005415 S=1 (bit[10]; the L2 large page does carry S)")
    perm2, af2 = decode_ap_afe(e["ap2"], (e["ap10"] >> 1) & 1, e["ap10"] & 1)
    print(f"# 0x3F005415 permissions (SCTLR.AFE=1): {perm2}; Access flag {af2}")
    checks.ok(perm2 == "PL1 RW / PL0 no access" and af2 == 1,
              "D the 0x3F0 identity page is PL1 read/write with the access flag set "
              "(the L1[0] store is permitted)")
    checks.ok((DACR & 3) == 1, "D DACR domain 0 = Client (permission checks apply)")

    p = decode_l1_pt(0x3F006001)
    print(f"# L1 0x3F006001: page table base {p['base']:#x} domain {p['domain']} PXN {p['pxn']}")
    checks.ok(p["type"] == 1 and p["base"] == 0x3F006000 and p["domain"] == 0,
              "D 0x3F006001 is a first-level page table at 0x3F006000, domain 0")

    s = decode_section(0x0001D406)
    print(f"# section 0x0001D406: PA={s['pa']:#x} AP[2:0]={s['ap2']}{s['ap10']:02b} "
          f"TEX={s['tex']:#05b} C={s['c']} B={s['b']} S={s['s']} XN={s['xn']}")
    checks.ok(s["pa"] == 0 and (s["ap2"] << 2 | s["ap10"]) == 0b101 and s["xn"] == 0,
              "D the alternative 0x0001D406 is a PL1-RO 1 MiB section at PA 0, XN=0")

    # --- S: the slice re-derivation ---------------------------------------
    sl = read_slice()
    checks.ok(word(sl, 0x400010A4) == 0xE3051615, "S builder movw r1,#0x5615 (0x400010A4)")
    checks.ok(word(sl, 0x400010DC) == 0xE59F2054, "S builder ldr r2,=0x3F006001 (0x400010DC)")
    checks.ok(word(sl, 0x400010E4) == 0xE5832000, "S builder str r2,[r3] -> L1[0] (0x400010E4)")
    checks.ok(word(sl, 0x40001138) == 0x3F006001, "S literal 0x40001138 = 0x3F006001")
    checks.ok(word(sl, 0x40001134) == 0x3F004000, "S literal 0x40001134 = 0x3F004000")
    checks.ok(word(sl, 0x40001148) == 0x3F006401, "S literal 0x40001148 = 0x3F006401")
    # the firmware's own clear helper (0x40001840) and map helper (0x4000186c)
    clear = [word(sl, 0x40001840 + 4 * i) for i in range(10)]
    mapp = [word(sl, 0x4000186C + 4 * i) for i in range(11)]
    print("# firmware clear helper 0x40001840: " + " ".join(f"{w:08X}" for w in clear))
    print("# firmware map   helper 0x4000186C: " + " ".join(f"{w:08X}" for w in mapp))
    checks.ok(clear[:4] == [0xF57FF05F, 0xE59F201C, 0xE3A03000, 0xE5823000],
              "S clear helper: DMB; LDR r2,=TTB; MOV r3,#0; STR r3,[r2]")
    checks.ok(clear[4:8] == [0xF57FF04F, 0xEE083F37, 0xEE073FD5, 0xF57FF04F],
              "S clear helper: DSB; TLBIMVA(0); BPIALL; DSB")
    checks.ok(clear[8] == 0xF57FF06F and clear[9] == 0xE12FFF1E,
              "S clear helper: ISB; BX LR  (no cache clean anywhere)")
    checks.ok(mapp[0:4] == [0xF57FF05F, 0xE59F2020, 0xE59F3020, 0xE5832000],
              "S map helper: DMB; LDR r2,=0x1D406; LDR r3,=TTB; STR r2,[r3]")
    checks.ok(mapp[4:9] == [0xF57FF04F, 0xE3A03000, 0xEE083F37, 0xEE073FD5, 0xF57FF04F],
              "S map helper: DSB; MOV r3,#0; TLBIMVA(0); BPIALL; DSB  (no cache clean)")
    checks.ok(mapp[9] == 0xF57FF06F and mapp[10] == 0xE12FFF1E,
              "S map helper: ISB; BX LR")
    # the reset path's own maintenance after the builder
    checks.ok(word(sl, 0x400011A0) == 0xEE084F37, "S reset path: TLBIMVA 0 (0x400011A0)")
    checks.ok(word(sl, 0x400011A8) == 0xEE083F37, "S reset path: TLBIMVA 0x3F000000 (0x400011A8)")
    checks.ok(word(sl, 0x400011B0) == 0xEE073FD5, "S reset path: BPIALL (0x400011B0)")
    # the CP15 enable body (the measured values' writer)
    checks.ok(word(sl, 0x4000144C) == 0xEE023F10, "S MMU enable: TTBR0 (0x4000144C)")
    checks.ok(word(sl, 0x40001454) == 0xEE020F50, "S MMU enable: TTBCR (0x40001454)")
    checks.ok(word(sl, 0x4000145C) == 0xEE033F10, "S MMU enable: DACR (0x4000145C)")
    checks.ok(word(sl, 0x40001468) == 0xEE013F10, "S MMU enable: SCTLR (0x40001468)")
    checks.ok(word(sl, 0x40001474) == TTBR0 and word(sl, 0x40001478) == SCTLR,
              "S the enable-body literals are the measured TTBR0 and SCTLR")
    # the enable body ISBs after the CP15 writes (an in-firmware precedent for ISB)
    checks.ok(word(sl, 0x40001444) == 0xF57FF06F and word(sl, 0x40001460) == 0xF57FF06F,
              "S the MMU-enable body ISBs after the ACTLR/TTBCR and SCTLR writes")

    # --- T: the tool constants and the budget ------------------------------
    tool = read_text(TOOL)
    def const(name):
        m = re.search(rf"^{name}\s*=\s*(0x[0-9A-Fa-f]+|\d+)", tool, re.M)
        if not m:
            raise KeyError(name)
        return int(m.group(1), 0)

    code_span = const("MR_CODE_SPAN")
    if not re.search(r"^MR_CODE_BLOCKS\s*=\s*MR_CODE_SPAN\s*//\s*16", tool, re.M):
        raise KeyError("MR_CODE_BLOCKS")
    code_blocks = code_span // 16
    out_len = const("MR_OUT_LEN")
    data_off = const("MR_DATA_OFF")
    b_off = const("MR_B_A_OFF")
    if not re.search(r"^MR_B_A_VA\s*=\s*REC_BASE\s*\+\s*MR_B_A_OFF", tool, re.M):
        raise KeyError("MR_B_A_VA")
    rec = const("REC_BASE")
    b_va = rec + b_off
    if not re.search(r"^MR_SEED\s*=\s*COUNTER_SEED", tool, re.M):
        raise KeyError("MR_SEED")
    seed = const("COUNTER_SEED")
    tail_target = const("TAIL_TARGET")
    zp_off = const("ZP_HOOK_OFF")
    zp_worker = const("ZP_WORKER")
    merged = const("MERGED_GADGET")
    print(f"# tool: span {code_span:#x} ({code_blocks} blocks), output {out_len:#x} "
          f"(data at +{data_off:#x}), layout-B A {b_va:#010x} (off {b_off:#x})")
    checks.ok(code_span == 0x1B0 and code_blocks == 27, "T MR_CODE_SPAN = 27 blocks")
    checks.ok(out_len == 0x1A0 and data_off == 0x40, "T output 0x1A0 with data at +0x40")
    checks.ok(rec == REC_BASE and b_off == 0x100E and b_va == A,
              "T layout-B entry A = 0x40E4EF10 (window offset 0x100E)")
    checks.ok(seed == SEED and tail_target == 0x4005B90C and zp_worker == 0x4005B8C4,
              "T seed/TAIL/worker: 0x5A5A0000 / 0x4005B90C / 0x4005B8C4")
    checks.ok(zp_off == 0x124A and merged == 0x40002740,
              "T the k=1 grain 0x124A and the merged gadget 0x40002740")

    blocks = (IMAGE_LEN + 15) // 16
    cap = out_len - data_off
    print(f"# fit: image {IMAGE_LEN} B = {IMAGE_LEN // 4} words -> {blocks} blocks "
          f"(budget {code_blocks}); margin {code_span - IMAGE_LEN} B; "
          f"end {A + IMAGE_LEN:#010x}; obj1+0x400 {0x40E4F0E8:#010x}")
    checks.ok(blocks <= code_blocks, "T the image fits the 27-block span", str(blocks))
    checks.ok(A + IMAGE_LEN <= 0x40E4F0E8, "T the image ends below object 1's +0x400 block")
    checks.ok(A >= 0x40E4EEF8 + 4, "T the entry clears object 1's short-name field")
    checks.ok(cap == LEN, "T the data area is exactly 0x160 B = our round length")

    rounds, rem = divmod(0x10000, LEN)
    if rem:
        rounds += 1
    print(f"# dump plan: {0x10000:#x} B / {LEN:#x} B = {rounds} rounds "
          f"({0x10000 // LEN} full + {rem or LEN} B)")
    checks.ok(rounds == 187 and rem == 0x40, "T the 64 KB dump is 187 rounds (last 64 B)")

    # the unproven larger-output option
    gap = A - (OUT + out_len)
    big_cap = cap + gap
    big_rounds = -(-0x10000 // big_cap)
    print(f"# larger-output option: {gap:#x} B of unlabeled BSS up to the code span -> "
          f"{big_cap:#x} B/round -> {big_rounds} rounds (UNPROVEN region)")

    req_check = (MODE + 0 + LEN + 0 + SALT) & 0xFFFFFFFF
    print(f"# mode {MODE} request: arg0=0, arg1={LEN:#x}, checksum {req_check:#010x}, "
          f"counter {SEED:#010x}; the first action is the vectors [0, 0x160)")
    checks.ok(req_check == 0x5A5A5BBE, "T mode-4 request checksum = 0x5A5A5BBE")

    # the image's expected end (the report's numbers)
    checks.ok(A + IMAGE_LEN == 0x40E4F0B8, "T image end = 0x40E4F0B8 (the T-261 end)")

    rc = checks.summary()
    if rc:
        print("# FAILED")
        return 1
    print("# PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (FileNotFoundError, KeyError, ValueError, OSError) as exc:
        print(f"input error: {exc}")
        sys.exit(2)
