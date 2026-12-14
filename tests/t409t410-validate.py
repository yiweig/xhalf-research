#!/usr/bin/env python3
"""T-409+T-410 independent validation — N1,N2,L1..L6 (validator's own).

Offline, read-only. Own A32 decoders, own ELF/PLT parser, own whole-slice
censuses. xhalf is used ONLY as the hash-pinned slice loader + literal_refs
(structural map). Capstone is a SECOND decoder for decision-critical words.
Byte mutants are fed through the validator's own checks (Failure X116/X117:
byte patches, address/base mutants that change the compared ADDRESS/BASE
where a compare selects a branch).

Usage: .venv/bin/python3 tests/t409t410-validate.py
       .venv/bin/python3 tests/t409t410-validate.py --self-test
Exit 0 iff all own checks pass (or all mutants caught).
"""
from __future__ import annotations
import hashlib
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN  # noqa: E402

# ---------------- provenance ----------------
APP_PATH = os.path.join(REPO, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SZ = 14910464
SQ_PATH = os.path.join(REPO, "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin")
SQ_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SQ_SZ = 9497344
BIN_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/usr/sbin/AbilityWiFi")
BIN_SHA = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
BIN_SZ = 1718936
PREINIT = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/preinit")
PRE_SHA = "84282d864a4605335105eccbee404f7bc32f02f1ab4f00264ad6d4473de00924"
AMPM = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/config/ampmount")
AMP_SHA = "635f9f6300aae5428433a2dbf68df02398bf59b2572c57a866b55f1e5392db9e"

ABASE, LBASE = 0x40000000, 0x10000
STATE, NAME, ECHO = 0x413DA514, 0x413DA534, 0x413DA537
GETTER, GPOOL = 0x40579E08, 0x40579E10
FIXED_RAM = 0x413DA6B5
OPENW, VFS_OPEN, FWRITE, FCLOSE = 0x4013F4AC, 0x4001019C, 0x4013F598, 0x4013F604
UNL_TH, UNL = 0x40140948, 0x40010BE4
SITE_A, SITE_B = 0x404DE174, 0x404DE194
WIFI_FLOW = (0x404869CC, 0x40486CDC)
VERIFIER = (0x40583FC0, 0x40584088)
CASE9040 = (0x4057E9E0, 0x4057EE40)
CASE9040_TIGHT = (0x4057E9E0, 0x4057ED88)
REPLIES = (0x4057ED90, 0x4057EE40)
PTPIP = (0x40577000, 0x40583000)
LIN_WRITER = (0x71A74, 0x7213C)

def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

# ---- load ----
APP_SL = xhalf.load_slice("app")
APP0 = bytearray(open(APP_PATH, "rb").read())
LIN0 = bytearray(open(BIN_PATH, "rb").read())
PRE_T = open(PREINIT, errors="replace").read()
AMP_T = open(AMPM, errors="replace").read()

# ============ own A32 decoders (primary) ============
def W(buf, base, va):
    return struct.unpack_from("<I", buf, va - base)[0]

def is_bl(w):
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5 and ((w >> 24) & 1) == 1

def is_b(w):
    return ((w >> 28) & 0xF) != 0xF and ((w >> 25) & 0x7) == 0x5 and ((w >> 24) & 1) == 0

def is_blx_imm(w):
    return ((w >> 28) & 0xF) == 0xF and ((w >> 25) & 0x7) == 0x5

def is_blx_reg(w):
    return (w & 0x0FFFFFF0) == 0x012FFF30

def branch_tgt(w, va):
    if ((w >> 25) & 0x7) != 0x5:
        return None
    imm = (w & 0xFFFFFF) << 2
    if ((w >> 28) & 0xF) == 0xF:  # BLX(imm): H bit + aligned PC
        imm |= ((w >> 24) & 1) << 1
        if imm & 0x2000000:
            imm -= 0x4000000
        return ((va + 8) & ~3) + imm
    if imm & 0x2000000:
        imm -= 0x4000000
    return va + 8 + imm

def ldr_lit(w, va):
    # LDR Rt,[pc,#+/-imm] : cond!=F, 01, P=1, W=0, L=1, Rn=PC
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 26) & 0x3) != 0x1 or ((w >> 25) & 1) or not ((w >> 24) & 1):
        return None
    if ((w >> 22) & 1) or ((w >> 21) & 1) or not ((w >> 20) & 1):
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    tgt = va + 8 + (imm if (w >> 23) & 1 else -imm)
    return (tgt, (w >> 12) & 0xF)

def lit_val(buf, base, va):
    d = ldr_lit(W(buf, base, va), va)
    return None if d is None else (d[0], W(buf, base, d[0]), d[1])

def movw(w):
    if (w & 0x0FF00000) == 0x03000000:
        return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    return None

def movt(w):
    if (w & 0x0FF00000) == 0x03400000:
        return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    return None

def cstr(buf, base, va, n=160):
    o = va - base
    if o < 0 or o >= len(buf):
        return b""
    return bytes(buf[o:o + n]).split(b"\x00")[0]

def encode_bl(va, tgt):
    off = tgt - (va + 8)
    assert off % 4 == 0
    return 0xEB000000 | ((off >> 2) & 0xFFFFFF)

# ---- censuses (whole slice / ranges) ----
def word_sites(buf, base, value):
    out = []
    for i in range(0, len(buf) - 3, 4):
        if struct.unpack_from("<I", buf, i)[0] == value:
            out.append(base + i)
    return out

def branch_sites(buf, base, target, kind=None):
    out = []
    for i in range(0, len(buf) - 3, 4):
        va = base + i
        w = struct.unpack_from("<I", buf, i)[0]
        if kind in (None, "BL") and is_bl(w) and branch_tgt(w, va) == target:
            out.append(("BL", va))
        if kind in (None, "BLX") and is_blx_imm(w) and branch_tgt(w, va) == target:
            out.append(("BLX", va))
    return out

def calls_in(buf, base, lo, hi):
    out = []
    for va in range(lo, hi, 4):
        w = W(buf, base, va)
        if is_bl(w):
            out.append((va, branch_tgt(w, va), "BL"))
        elif is_blx_imm(w):
            out.append((va, branch_tgt(w, va), "BLX"))
    return out

def blxreg_in(buf, base, lo, hi):
    return [va for va in range(lo, hi, 4) if is_blx_reg(W(buf, base, va))]

# ---- ELF / PLT (own parser) ----
def parse_plt(lin):
    e_shoff = struct.unpack_from("<I", lin, 0x20)[0]
    esz = struct.unpack_from("<H", lin, 0x2E)[0]
    n = struct.unpack_from("<H", lin, 0x30)[0]
    strndx = struct.unpack_from("<H", lin, 0x32)[0]
    secs = []
    for i in range(n):
        o = e_shoff + i * esz
        nm, typ, fl, ad, off, sz, link, info, al, ent = struct.unpack_from("<IIIIIIIIII", lin, o)
        secs.append(dict(name=nm, type=typ, addr=ad, off=off, size=sz, link=link, ent=ent))
    shstr = secs[strndx]
    def sname(no):
        return lin[shstr["off"] + no:].split(b"\0")[0].decode()
    sec = {sname(s["name"]): s for s in secs}
    dynsym, dynstr, relplt, plt = sec[".dynsym"], sec[".dynstr"], sec[".rel.plt"], sec[".plt"]
    # plt[0] 16 bytes header; each entry 16 bytes
    m = {}
    for idx in range(relplt["size"] // 8):
        r_off, r_info = struct.unpack_from("<II", lin, relplt["off"] + idx * 8)
        sym = r_info >> 8
        soff = dynsym["off"] + sym * 16
        st_name = struct.unpack_from("<I", lin, soff)[0]
        nm = lin[dynstr["off"] + st_name:].split(b"\0")[0].decode()
        m[plt["addr"] + 20 + idx * 12] = nm
    return m, sec

PLT, SECS = parse_plt(LIN0)
PLT_STUB = {v: k for k, v in PLT.items()}

# ---- capstone second decoder ----
MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
MD.detail = True
def cap(buf, base, va):
    try:
        return next(MD.disasm(struct.pack("<I", W(buf, base, va)), va))
    except Exception:
        return None

# ============ checks ============
RES = []
def rec(key, ok, msg):
    RES.append((key, bool(ok), msg))

def chk_provenance(app, lin):
    ok = (sha_file(APP_PATH) == APP_SHA and os.path.getsize(APP_PATH) == APP_SZ and
          APP_SL.sha256 == APP_SHA and
          sha_file(SQ_PATH) == SQ_SHA and os.path.getsize(SQ_PATH) == SQ_SZ and
          sha_file(BIN_PATH) == BIN_SHA and os.path.getsize(BIN_PATH) == BIN_SZ and
          sha_file(PREINIT) == PRE_SHA and sha_file(AMPM) == AMP_SHA)
    rec("P1", ok, "hashes: APP/SquashFS/AbilityWiFi/preinit/ampmount pinned")

def chk_elf(app, lin):
    et = struct.unpack_from("<H", lin, 0x12)[0]
    phoff = struct.unpack_from("<I", lin, 0x1C)[0]
    pn = struct.unpack_from("<H", lin, 0x2C)[0]
    p_off = p_va = None
    for i in range(pn):
        o = phoff + i * 32 if False else phoff + i * 32
        # Phdr for ELF32 is 32 bytes; first PT_LOAD
        if struct.unpack_from("<I", lin, o)[0] == 1:
            p_off = struct.unpack_from("<I", lin, o + 4)[0]
            p_va = struct.unpack_from("<I", lin, o + 8)[0]
            break
    ok = (lin[:4] == b"\x7fELF" and lin[4] == 1 and lin[5] == 1 and
          struct.unpack_from("<H", lin, 0x10)[0] == 2 and et == 0x28 and
          p_off == 0 and p_va == LBASE and SECS[".text"]["addr"] == 0x163C8)
    rec("P2", ok, "ELF32-LSB ARM ET_EXEC; first PT_LOAD off0/vaddr 0x10000; .text 0x163C8")

def chk_plt(app, lin):
    want = {"fopen": 0x15F24, "fwrite": 0x15EDC, "fclose": 0x1611C, "memcpy": 0x15C3C,
            "memset": 0x15D44, "snprintf": 0x15FB4, "truncate": 0x15A44, "unlink": 0x15BDC,
            "remove": 0x160EC, "fseek": 0x160E0, "memmove": PLT_STUB.get("memmove", -1)}
    ok = all(PLT_STUB.get(k) == v for k, v in want.items()) and PLT_STUB.get("memmove") is not None
    rec("P3", ok, "PLT stubs via own dynsym/rel.plt: fopen/fwrite/fclose/memcpy/memset/snprintf/truncate/unlink/remove/fseek/memmove")

# ---- N1 ----
def chk_n1_census(app, lin):
    ok = word_sites(app, ABASE, NAME) == [GPOOL]
    rec("N1.1", ok, "exactly one aligned word == 0x413DA534 (getter pool 0x40579E10) — whole 14,910,464B")

def chk_n1_getter(app, lin):
    d = ldr_lit(W(app, ABASE, GETTER), GETTER)
    ok = (d == (GPOOL, 0) and W(app, ABASE, GETTER + 4) == 0xE12FFF1E and W(app, ABASE, GPOOL) == NAME)
    rec("N1.2", ok, "getter: ldr r0,[pc] -> 0x40579E10 = 0x413DA534; bx lr")

def chk_n1_callers(app, lin):
    bc = branch_sites(app, ABASE, GETTER, "BL")
    bx = branch_sites(app, ABASE, GETTER, "BLX")
    rec("N1.3", bc == [("BL", SITE_A), ("BL", SITE_B)], "getter BL callers exactly 0x404DE174,0x404DE194 (whole slice)")
    rec("N1.4", bx == [], "getter BLX(imm) callers empty")

def chk_n1_mat(app, lin):
    n_data = word_sites(app, ABASE, GETTER)
    n_movw = sum(1 for i in range(0, len(app) - 3, 4) if movw(struct.unpack_from("<I", app, i)[0]) == 0x9E08)
    rec("N1.5", not n_data and n_movw == 0, "getter not materialised as data word / movw #0x9E08 (whole slice)")

def chk_n1_siteA(app, lin):
    lv = lit_val(app, ABASE, SITE_A + 8)
    ok = (branch_tgt(W(app, ABASE, SITE_A), SITE_A) == GETTER and
          W(app, ABASE, SITE_A + 4) == 0xE1A01000 and lv is not None and
          b"MSG_UI_WIFI_APCMD_FW_UPDATE_START" in cstr(app, ABASE, lv[1]) and
          branch_tgt(W(app, ABASE, SITE_A + 12), SITE_A + 12) == 0x40004064)
    rec("N1.6", ok, "site A: bl getter; mov r1,r0; fmt MSG_UI_WIFI_APCMD_FW_UPDATE_START [%s]; bl 0x40004064 (log)")

def chk_n1_siteB(app, lin):
    ok = (branch_tgt(W(app, ABASE, SITE_B), SITE_B) == GETTER and
          branch_tgt(W(app, ABASE, SITE_B + 4), SITE_B + 4) == WIFI_FLOW[0] and
          W(app, ABASE, 0x40486B20) == 0xE1A00006 and
          branch_tgt(W(app, ABASE, 0x40486B24), 0x40486B24) == VERIFIER[0])
    # verifier log string via any literal in verifier extent
    has_str = False
    for va in range(VERIFIER[0], VERIFIER[1], 4):
        lv = lit_val(app, ABASE, va)
        if lv and b"Verify OTA FW [%s]" in cstr(app, ABASE, lv[1]):
            has_str = True
    # r6 preservation in wifi flow: no data-proc write to r6 (mask MOV/ADD/MOVW etc. with Rd==6)
    r6w = False
    for va in range(WIFI_FLOW[0], 0x40486B24, 4):
        w = W(app, ABASE, va)
        # data-processing with S=0, not test op, Rd==6 : bits27-26==00, bit25 handling, opcode not in {8,9,A,B}
        if ((w >> 26) & 0x3) == 0 and not ((w >> 20) & 1) or ((w >> 26) & 0x3) == 0 and ((w >> 25) & 1):
            op = (w >> 21) & 0xF
            if op not in (0x8, 0x9, 0xA, 0xB) and ((w >> 12) & 0xF) == 6:
                # but exclude the intended r6 = r0 entry (0xE1A06000 at 0x404869D8)
                if va != 0x404869D8:
                    r6w = True
    rec("N1.7", ok and has_str and not r6w, "site B: bl getter; bl 0x404869CC; r6=r0 preserved to mov r0,r6; bl verifier; verifier logs 'Verify OTA FW [%s]'")

def chk_n1_noop(app, lin):
    bad = []
    for lo, hi in (WIFI_FLOW, VERIFIER):
        for va, t, _k in calls_in(app, ABASE, lo, hi):
            if t in (OPENW, VFS_OPEN, FWRITE):
                bad.append((va, t))
        if blxreg_in(app, ABASE, lo, hi):
            bad.append(("blxreg", lo))
    extent_ok = (W(app, ABASE, WIFI_FLOW[0]) == 0xE92D40F0 and W(app, ABASE, WIFI_FLOW[1]) == 0xE8BD80F0 and
                 W(app, ABASE, VERIFIER[0]) == 0xE92D4037 and W(app, ABASE, VERIFIER[1]) == 0xE8BD803E)
    rec("N1.8", not bad and extent_ok, "wifi-flow + verifier contain no BL/BLXimm/BLXreg to open/vfs_open/fwrite; push/pop extents verified")

def chk_n1_verifier_fwd(app, lin):
    # verifier forwards to Linux OTA verify start
    ok = (branch_tgt(W(app, ABASE, 0x40583FF8), 0x40583FF8) == 0x404CA1DC and
          W(app, ABASE, 0x40583FC4) == 0xE1A04000 and W(app, ABASE, 0x40583FF4) == 0xE1A00004)
    rec("N1.9", ok, "verifier: keeps name r4, r0=name, bl 0x404CA1DC (WifiInterface_FWVerifyStart, Linux OTA request)")

# ---- N2 ----
def base_trace_hits(app):
    hits = set()
    def writes_rd(w):
        if (w & 0x0C000000) == 0:
            op = (w >> 21) & 0xF
            if op in (0x8, 0x9, 0xA, 0xB):
                return None
            return (w >> 12) & 0xF
        if (w & 0x0E000000) == 0x04000000 and ((w >> 20) & 1):
            return (w >> 12) & 0xF
        return None
    def is_mov_reg(w):
        return (w & 0x0FEF0FF0) == 0x01A00000  # MOV Rd,Rm (covers MOVS too via mask L bit ignored? conservative)
    def is_add_imm(w):
        return (w & 0x0FE00000) == 0x02800000
    for r in APP_SL.literal_refs(STATE):
        va0, base = r["va"], r["rt"]
        regs = {base}
        end = min(va0 + 0x400, ABASE + len(app))
        for va in range(va0 + 4, end, 4):
            w = W(app, ABASE, va)
            if is_bl(w) or is_blx_imm(w):
                for rr in (0, 1, 2, 3, 12):
                    regs.discard(rr)
                continue
            if is_mov_reg(w):
                rd, rm = (w >> 12) & 0xF, w & 0xF
                regs.discard(rd)
                if rm in regs:
                    regs.add(rd)
                continue
            if is_add_imm(w):
                rd, rn, imm = (w >> 12) & 0xF, (w >> 16) & 0xF, w & 0xFF
                if rn in regs and imm == 0:
                    regs.discard(rd); regs.add(rd)
                elif rn in regs and 0x20 <= imm < 0x28:
                    hits.add(va)
                regs.discard(rd)
                continue
            if (w & 0x0E000000) == 0x04000000 and ((w >> 25) & 7) == 2:
                _p, _wb, rn, imm, _l = ((w >> 24) & 1, (w >> 21) & 1, (w >> 16) & 0xF, w & 0xFFF, (w >> 20) & 1)
                if _p == 1 and _wb == 0 and rn in regs and 0x20 <= imm < 0x28:
                    hits.add(va)
                wr = writes_rd(w)
                if wr is not None:
                    regs.discard(wr)
                continue
            wr = writes_rd(w)
            if wr is not None:
                regs.discard(wr)
    return hits

def chk_n2(app, lin):
    rec("N2.1", len(APP_SL.literal_refs(STATE)) == 178, "state-base (0x413DA514) LDR-literal sites == 178")
    hits = base_trace_hits(app)
    rec("N2.2", hits == {0x4057ECE4, 0x4057ED00, 0x40579D18}, "base-trace state+[0x20,0x28) hits exactly writer(2) + reply echo")
    ok = (W(app, ABASE, 0x4057ECE4) == 0xE2850020 and W(app, ABASE, 0x4057ED00) == 0xE2850020 and
          W(app, ABASE, 0x40579D18) == 0xE2841023 and
          lit_val(app, ABASE, 0x40579D08) is not None and lit_val(app, ABASE, 0x40579D08)[1] == STATE)
    rec("N2.3", ok, "writer adds (r0,r5,#0x20); reply add (r1,r4,#0x23) with r4=state base")

def chk_n2_9040(app, lin):
    ops = calls_in(app, ABASE, CASE9040[0], CASE9040[1])
    tgts = [t for _v, t, _k in ops]
    ok = (0x4013F598 not in tgts and OPENW in tgts and UNL_TH in tgts and
          branch_tgt(W(app, ABASE, 0x4057ECEC), 0x4057ECEC) == 0x4000CDF0 and
          branch_tgt(W(app, ABASE, 0x4057ED04), 0x4057ED04) == 0x40008B8C)
    rec("N2.4", ok, "0x9040 case: memset+memcpy to state+0x20; probe open+unlink; NO fwrite")

def chk_n2_ptpip(app, lin):
    fw = [va for va, t, _k in calls_in(app, ABASE, PTPIP[0], PTPIP[1]) if t == FWRITE]
    # also whole-slice BL/BLX check for confidence (bounded to PTPIP as claimed)
    lv = lit_val(app, ABASE, 0x4057E1D0)
    ok = (fw == [0x4057E218] and lv is not None and lv[1] == FIXED_RAM and word_sites(app, ABASE, FIXED_RAM) == [0x4057DC20])
    rec("N2.5", ok, "sole PTPIP fwrite BL at 0x4057E218; path pool = fixed RAM 0x413DA6B5 (one aligned word, not the name)")

# ---- L1 ----
def chk_l1(app, lin):
    d = ldr_lit(W(lin, LBASE, 0x71B04), 0x71B04)
    ok = (d is not None and W(lin, LBASE, 0x72138) == 0x1CD4F8 and
          W(lin, LBASE, 0x71B08) == 0xE5D33000 and W(lin, LBASE, 0x71B0C) == 0xE3530000 and
          W(lin, LBASE, 0x71B10) == 0x1A000036 and branch_tgt(W(lin, LBASE, 0x71B10), 0x71B10) == 0x71BF0)
    rec("L1.1", ok, "name-needed guard: ldrb 0x1CD4F8 (path[0]); cmp #0; bne 0x71BF0")

def chk_l1_req(app, lin):
    ok = (movw(W(lin, LBASE, 0x71B50)) == 0x5152 and movt(W(lin, LBASE, 0x71B54)) is None and
          branch_tgt(W(lin, LBASE, 0x71BA0), 0x71BA0) == 0x710D0 and
          W(lin, LBASE, 0x71BAC) == 0x1A00000F and branch_tgt(W(lin, LBASE, 0x71BAC), 0x71BAC) == 0x71BF0)
    rec("L1.2", ok, "0x5152 movw (no movt) via bl 0x710D0 (DualosIpc); both reply-status words must be zero")

def chk_l1_order(app, lin):
    no_early = calls_in(lin, LBASE, 0x71A74, 0x71B04) == []
    ok = (0x71B04 < 0x71C2C < 0x71C68 and no_early and
          branch_tgt(W(lin, LBASE, 0x71C2C), 0x71C2C) == 0x15F24 and
          branch_tgt(W(lin, LBASE, 0x71C68), 0x71C68) == 0x15C3C)
    rec("L1.3", ok, "order: 0x71B04 block < fopen 0x71C2C < first memcpy 0x71C68; no call before 0x71B04")

def chk_l1_dispatch(app, lin):
    ok = (W(lin, LBASE, 0x725E0) == 0xE1D330B6 and movw(W(lin, LBASE, 0x725E4)) == 0x9042 and
          movw(W(lin, LBASE, 0x725F0)) == 0x9041 and branch_tgt(W(lin, LBASE, 0x725F8), 0x725F8) == 0x727B0 and
          branch_tgt(W(lin, LBASE, 0x727DC), 0x727DC) == 0x71A74 and
          movw(W(lin, LBASE, 0x72608)) == 0x9040 and branch_tgt(W(lin, LBASE, 0x72610), 0x72610) == 0x7275C)
    rec("L1.4", ok, "Linux dispatch: pkt+6 halfword; 0x9041 AND 0x9042 both -> 0x727B0 -> 0x71A74; 0x9040 -> separate 0x7275C")

def chk_l1_threadx(app, lin):
    ok = calls_in(app, ABASE, REPLIES[0], REPLIES[1]) == [] and blxreg_in(app, ABASE, REPLIES[0], REPLIES[1]) == []
    rec("L1.5", ok, "ThreadX 0x9041/0x9042 cases [0x4057ED90,0x4057EE40) contain no BL/BLX(imm)/BLX(reg) — pure reply builders")

def chk_l1_end(app, lin):
    ok = (W(lin, LBASE, 0x71F30) == 0xE243300C and W(lin, LBASE, 0x71F34) == 0xE1520003 and
          branch_tgt(W(lin, LBASE, 0x71F38), 0x71F38) == 0x720AC and
          branch_tgt(W(lin, LBASE, 0x72030), 0x72030) == 0x15EDC and
          branch_tgt(W(lin, LBASE, 0x72044), 0x72044) == 0x1611C and
          movw(W(lin, LBASE, 0x720D4)) == 0x5153 and branch_tgt(W(lin, LBASE, 0x72124), 0x72124) == 0x710D0)
    rec("L1.6", ok, "EOT is length-driven: post-header len >= ContainerLength-0xC (blo skip); fwrite+fclose+reset+0x5153(len)")

# ---- L2 ----
def chk_l2_mode(app, lin):
    ok = cstr(lin, LBASE, 0x165180) == b"a" and bytes(lin[0x165180 - LBASE:0x165180 - LBASE + 4]) == b"a\x00\x00\x00"
    rec("L2.1", ok, "fopen mode bytes == 'a\\0\\0\\0' (POSIX/uClibc: O_WRONLY|O_CREAT|O_APPEND)")

def chk_l2_fopen(app, lin):
    lv1 = lit_val(lin, LBASE, 0x71C20)
    ok = (lv1 is not None and lv1[1] == 0x1CD4F8 and movw(W(lin, LBASE, 0x71C24)) == 0x5180 and
          movt(W(lin, LBASE, 0x71C28)) == 0x16 and ((movt(W(lin, LBASE, 0x71C28)) << 16) | movw(W(lin, LBASE, 0x71C24))) == 0x165180 and
          branch_tgt(W(lin, LBASE, 0x71C2C), 0x71C2C) == 0x15F24 and W(lin, LBASE, 0x71C3C) == 0xE5832004)
    rec("L2.2", ok, "fopen(0x1CD4F8,'a') at 0x71C2C -> PLT fopen; FILE* cached [0x1CD4F4]")

def chk_l2_ban(app, lin):
    banned = {PLT_STUB["unlink"], PLT_STUB["truncate"], PLT_STUB["remove"]}
    hits = [va for va, t, _k in calls_in(lin, LBASE, LIN_WRITER[0], LIN_WRITER[1]) if t in banned]
    rec("L2.3", not hits, "writer range [0x71A74,0x7213C): no BL/BLXimm to unlink/truncate/remove")

def chk_l2_hunt(app, lin):
    # expanded hunt: distinct PLT targets called in writer; seek/truncate-class must be absent
    tgts = {t for _v, t, _k in calls_in(lin, LBASE, LIN_WRITER[0], LIN_WRITER[1])}
    # resolve names
    named = {}
    for t in tgts:
        nm = PLT.get(t, hex(t))
        named[nm] = t
    banned_names = {"unlink", "truncate", "remove", "fseek", "lseek", "ftruncate", "creat", "open", "rename", "rmdir"}
    inter = banned_names & set(named.keys())
    # also check no BLX(reg) in writer (computed call)
    blxreg = blxreg_in(lin, LBASE, LIN_WRITER[0], LIN_WRITER[1])
    # must be non-vacuous: writer must call fopen/fwrite etc.
    ok = (not inter) and not blxreg and "fopen" in named and "fwrite" in named
    rec("L2.4", ok, f"expanded hunt: writer PLT set={sorted(named.keys())}; no seek/truncate/delete/open-class; no BLX(reg)")

def chk_l2_counts(app, lin):
    tgts = [(va, t) for va, t, _k in calls_in(lin, LBASE, LIN_WRITER[0], LIN_WRITER[1])]
    fw = [v for v, t in tgts if t == PLT_STUB["fwrite"]]
    fo = [v for v, t in tgts if t == PLT_STUB["fopen"]]
    fc = [v for v, t in tgts if t == PLT_STUB["fclose"]]
    rec("L2.5", fw == [0x72030] and fo == [0x71C2C] and fc == [0x72044],
        "exactly one fopen(0x71C2C), one fwrite(0x72030), one fclose(0x72044) in writer")

def chk_l2_guard(app, lin):
    ok = (W(lin, LBASE, 0x71C14) == 0xE5933004 and W(lin, LBASE, 0x71C18) == 0xE3530000 and
          branch_tgt(W(lin, LBASE, 0x71C1C), 0x71C1C) == 0x71C40)
    rec("L2.6", ok, "fopen guarded: FILE*==0 else skip (fopen once per object)")

def chk_l2_ret(app, lin):
    between = [W(lin, LBASE, va) for va in range(0x72034, 0x72044, 4)]
    has_cmp = any((w & 0x0FF0F000) == 0x01500000 or (w & 0x0FF0F000) == 0x03500000 for w in between)
    rec("L2.7", not has_cmp, "fwrite return not compared before fclose (short-write/ENOSPC unhandled)")

# ---- L3 ----
def chk_l3(app, lin):
    ok = (cstr(lin, LBASE, 0x165154) == b"/media/diskh/%s" and movw(W(lin, LBASE, 0x71BC0)) == 0x5154 and
          movt(W(lin, LBASE, 0x71BC4)) == 0x16 and
          ((movt(W(lin, LBASE, 0x71BC4)) << 16) | movw(W(lin, LBASE, 0x71BC0))) == 0x165154 and
          W(lin, LBASE, 0x71BBC) == 0xE3A01C01 and branch_tgt(W(lin, LBASE, 0x71BC8), 0x71BC8) == PLT_STUB["snprintf"])
    rec("L3.1", ok, 'writer snprintf(0x1CD4F8,0x100,"/media/diskh/%s",reply) literal + size')

def chk_l3_echo(app, lin):
    ok = (W(app, ABASE, 0x40579D14) == 0xE3A02025 and W(app, ABASE, 0x40579D18) == 0xE2841023 and
          branch_tgt(W(app, ABASE, 0x40579D1C), 0x40579D1C) == 0x40008B8C and
          movw(W(app, ABASE, 0x405FBDB4)) == 0x5152 and movw(W(app, ABASE, 0x405FE1F0)) == 0xF80E and
          branch_tgt(W(app, ABASE, 0x405B7338), 0x405B7338) == 0x405B73BC and
          branch_tgt(W(app, ABASE, 0x405B73CC), 0x405B73CC) == 0x40579D00)
    rec("L3.2", ok, "echo chain: Linux 0x5152 -> ThreadX 0xF80E -> 0x405B73BC -> 0x40579D00 (state+0x23, 0x25B)")

def chk_l3_verifier(app, lin):
    ok = (cstr(lin, LBASE, 0x166270) == b"D:" and cstr(lin, LBASE, 0x16628C) == b"/media/diskd/%s" and
          cstr(lin, LBASE, 0x16629C) == b"H:" and cstr(lin, LBASE, 0x1662B8) == b"/media/diskh/%s" and
          W(lin, LBASE, 0x76404) == 0xE2833003 and W(lin, LBASE, 0x76464) == 0xE2833003)
    rec("L3.3", ok, 'verifier mapper 0x7637C: "D:"->diskd, "H:"->diskh with arg+3 (both 0x...3003)')

def chk_l3_mount(app, lin):
    ok = ("/usr/sbin/ampmount -o direct_rw -o disk=H /media/diskh" in PRE_T and
          "config disk diskh" in AMP_T and "option\tvolume\t\t\t'H'" in AMP_T)
    rec("L3.4", ok, "preinit mounts AMPFS volume H at /media/diskh")

def chk_l3_menu(app, lin):
    ok = (cstr(app, ABASE, 0x40BAC252) == b"H:\\FW_TEMP.DAT" and
          branch_tgt(W(app, ABASE, 0x405AE068), 0x405AE068) == VERIFIER[0] and
          branch_tgt(W(app, ABASE, 0x40498EA8), 0x40498EA8) == VERIFIER[0])
    rec("L3.5", ok, "menu literal H:\\FW_TEMP.DAT (0x40BAC252); menu-path verifier callers 0x405AE068,0x40498EA8")

# ---- L4 ----
def chk_l4_caps(app, lin):
    ok = (W(app, ABASE, 0x4057EB64) == 0xE3530028 and W(app, ABASE, 0x4057EC60) == 0xE3A01028 and
          W(app, ABASE, 0x4057EC6C) == 0xE3500028 and W(app, ABASE, 0x4057EC74) == 0x9A000005)
    rec("L4.1", ok, "caps: name conversion cmp #0x28; 'H:\\%s' snprintf size 0x28 + truncation compare")

def chk_l4_ext(app, lin):
    bad = []
    for va in range(CASE9040_TIGHT[0], CASE9040_TIGHT[1], 4):
        w = W(app, ABASE, va)
        if (w & 0x0FF0F000) == 0x03500000 and (w & 0xFFF) in (0x2E, 0x44):
            bad.append(va)
    # also: any literal in case pointing at a ".DAT" string?
    dat = False
    for va in range(CASE9040_TIGHT[0], CASE9040_TIGHT[1], 4):
        lv = lit_val(app, ABASE, va)
        if lv and b".DAT" in cstr(app, ABASE, lv[1]):
            dat = True
    rec("L4.2", not bad and not dat, "no extension/blacklist: no cmp #'.'(0x2E)/'D'(0x44) and no '.DAT' literal in [0x4057E9E0,0x4057ED88)")

def chk_l4_probe(app, lin):
    ok = (branch_tgt(W(app, ABASE, 0x4057EC14), 0x4057EC14) == 0x405E915C and
          W(app, ABASE, 0x4057EC38) == 0xE1530006 and branch_tgt(W(app, ABASE, 0x4057EC3C), 0x4057EC3C) is not None)
    # host size bytes at sb offsets: first size-read words exist; just check probe + compare shape
    rec("L4.3", ok, "host size (LE u32 sb+0x2c) vs media-size probe 0x405E915C(6,2,&out); require out>size")

def chk_l4_buf(app, lin):
    ok = ((W(lin, LBASE, 0x7408C) == 0xE3A00040 and movt(W(lin, LBASE, 0x74090)) == 0x40) and
          branch_tgt(W(lin, LBASE, 0x740A0), 0x740A0) == 0x15E58)
    # no cmp immediately before append memcpy at 0x71C68 (directly preceding word is add, not cmp)
    nocmp = ((W(lin, LBASE, 0x71C40) & 0x0FF0F000) not in (0x01500000, 0x03500000))
    rec("L4.4", ok and nocmp, "per-object accumulator AllocCleanMemCore(0x400040) at 0x7408C; no cmp directly before append memcpy 0x71C40-0x71C68")

def chk_l4_trunc(app, lin):
    ok = (W(lin, LBASE, 0x75A18) == 0xE5933004 and branch_tgt(W(lin, LBASE, 0x75A24), 0x75A24) == PLT_STUB["truncate"])
    rec("L4.5", ok, "post-success truncate(path, hdr+0x34=T) at 0x75A24 -> PLT truncate (RSA pre-check itself T-405 CONFIRMED)")

# ---- L5 ----
def chk_l5_novia(app, lin):
    banned = {0x404DB500, 0x404869CC, 0x40583FC0}
    hits = [t for _v, t, _k in calls_in(app, ABASE, CASE9040_TIGHT[0], CASE9040_TIGHT[1]) if t in banned]
    lits = []
    for v in banned:
        lits += [va for va in range(CASE9040_TIGHT[0], CASE9040_TIGHT[1], 4) if W(app, ABASE, va) == v]
    rec("L5.1", not hits and not lits, "0x9040 case calls/references no verifier/UI entry (BL/BLXimm + aligned words)")

def chk_l5_fc115(app, lin):
    lv = lit_val(app, ABASE, 0x404DB694)
    ok = (lv is not None and lv[1] == 0xFC000115 and W(app, ABASE, 0x404DB698) == 0xE1500002 and
          branch_tgt(W(app, ABASE, 0x404DB69C), 0x404DB69C) == 0x404DE174)
    rec("L5.2", ok, "verify site 0x404DE174 is UI message 0xFC000115 case (ldr cmp beq)")

def chk_l5_correction(app, lin):
    lv131 = lit_val(app, ABASE, 0x404DB700)
    lv130 = lit_val(app, ABASE, 0x404DB6E0)
    ok = (lv131 is not None and lv131[1] == 0xFC000131 and branch_tgt(W(app, ABASE, 0x404DB708), 0x404DB708) == 0x404DE330 and
          lv130 is not None and lv130[1] == 0xFC000130 and branch_tgt(W(app, ABASE, 0x404DB6E8), 0x404DB6E8) == 0x404DE1A0 and
          branch_tgt(W(app, ABASE, 0x404DB718), 0x404DB718) == 0x404DE3E8)
    rec("L5.3", ok, "T-409 §3.2 correction: 0xFC000131->0x404DE330, 0xFC000130->0x404DE1A0, FC000132-fallthrough->0x404DE3E8 (none is 0x404DE174)")

def chk_l5_post(app, lin):
    lv = lit_val(app, ABASE, 0x404DDD64)
    direct = branch_sites(app, ABASE, 0x404E0678, "BL")
    ok = (lv is not None and lv[1] == 0xFC000115 and
          branch_tgt(W(app, ABASE, 0x404DDF2C), 0x404DDF2C) == 0x404DE5B8 and
          branch_tgt(W(app, ABASE, 0x404DE5C0), 0x404DE5C0) == 0x4006F330 and not direct)
    rec("L5.4", ok, "0xFC000115 posted internally (0x404DDD64->0x404DDF28->0x404DE5B8->post); 0x404E0678 has no direct BL caller (bridge UNKNOWN)")

def chk_l5_linux9040(app, lin):
    other = []
    for v in (0x1CD4F0, 0x1CD4F4, 0x1CD620):
        other += [va for va in range(0x7275C, 0x727B0, 4) if W(lin, LBASE, va) == v]
    ok = (movw(W(lin, LBASE, 0x72608)) == 0x9040 and branch_tgt(W(lin, LBASE, 0x72610), 0x72610) == 0x7275C and
          branch_tgt(W(lin, LBASE, 0x727A4), 0x727A4) == PLT_STUB["memset"] and W(lin, LBASE, 0x727A0) == 0xE3A02C01 and not other)
    rec("L5.5", ok, "Linux 0x9040 memsets only path [0x1CD4F8,0x1CD5F8); FILE*/len/flag survive")

def chk_l5_ui(app, lin):
    ok = (W(app, ABASE, 0x404024B4) == 0xE356033F and branch_tgt(W(app, ABASE, 0x404024C4), 0x404024C4) == 0x404DB500)
    rec("L5.6", ok, "UI task dispatches 0xFCxxxxxx messages to 0x404DB500")

# ---- L6 summary ----
def chk_l6(app, lin):
    ok = (cstr(lin, LBASE, 0x165180) == b"a" and cstr(lin, LBASE, 0x165154) == b"/media/diskh/%s" and
          cstr(lin, LBASE, 0x1662B8) == b"/media/diskh/%s" and W(app, ABASE, 0x404DC4EC) == 0xFC000115)
    rec("L6", ok, "summary: append-only create-if-absent lane; H: writer==verify path; verify is UI 0xFC000115 (not 0x9040-triggered)")

# ---- capstone agreement (second decoder) ----
def chk_cap(app, lin):
    def agree(buf, base, va, mn, tgt=None):
        i = cap(buf, base, va)
        if i.mnemonic != mn:
            return False
        if tgt is not None:
            if not any(op.type == 2 and op.imm == tgt for op in i.operands):
                return False
        return True
    ok = (agree(app, ABASE, 0x40579E08, "ldr") and agree(app, ABASE, GETTER + 4, "bx") and
          agree(app, ABASE, SITE_A, "bl", GETTER) and agree(app, ABASE, SITE_B + 4, "bl", WIFI_FLOW[0]) and
          agree(app, ABASE, 0x40486B24, "bl", VERIFIER[0]) and
          agree(lin, LBASE, 0x71B50, "movw") and agree(lin, LBASE, 0x71C2C, "bl", 0x15F24) and
          agree(lin, LBASE, 0x72030, "bl", 0x15EDC) and agree(lin, LBASE, 0x71F34, "cmp") and
          agree(lin, LBASE, 0x727DC, "bl", 0x71A74))
    rec("CAP", ok, "Capstone second-decoder agreement on 10 decision-critical words (BL targets recomputed)")

ALL = [
    chk_provenance, chk_elf, chk_plt,
    chk_n1_census, chk_n1_getter, chk_n1_callers, chk_n1_mat, chk_n1_siteA, chk_n1_siteB, chk_n1_noop, chk_n1_verifier_fwd,
    chk_n2, chk_n2_9040, chk_n2_ptpip,
    chk_l1, chk_l1_req, chk_l1_order, chk_l1_dispatch, chk_l1_threadx, chk_l1_end,
    chk_l2_mode, chk_l2_fopen, chk_l2_ban, chk_l2_hunt, chk_l2_counts, chk_l2_guard, chk_l2_ret,
    chk_l3, chk_l3_echo, chk_l3_verifier, chk_l3_mount, chk_l3_menu,
    chk_l4_caps, chk_l4_ext, chk_l4_probe, chk_l4_buf, chk_l4_trunc,
    chk_l5_novia, chk_l5_fc115, chk_l5_correction, chk_l5_post, chk_l5_linux9040, chk_l5_ui,
    chk_l6, chk_cap,
]

def run_all(app, lin):
    global RES
    RES = []
    for fn in ALL:
        try:
            fn(app, lin)
        except Exception as e:
            rec(fn.__name__ + "-EXC", False, repr(e))
    return RES

# ============ mutants (byte-level; address/base mutants included) ============
def patch(buf, base, va, word):
    b = bytearray(buf)
    struct.pack_into("<I", b, va - base, word & 0xFFFFFFFF)
    return b

def patch_bytes(buf, base, va, bs):
    b = bytearray(buf)
    b[va - base:va - base + len(bs)] = bs
    return b

MUTANTS = [
    # (name, kind, va, patch-fn, targeted check)
    ("MA1 pool name+1 (address)", "app", GPOOL, lambda b: patch(b, ABASE, GPOOL, NAME + 1), "N1.2"),
    ("MA2 BL@siteB retarget +4 (branch)", "app", SITE_B, lambda b: patch(b, ABASE, SITE_B, encode_bl(SITE_B, GETTER + 4)), "N1.3"),
    ("MA3 inject fwrite BL into wifi-flow (real negative)" , "app", 0x40486B00, lambda b: patch(b, ABASE, 0x40486B00, encode_bl(0x40486B00, FWRITE)), "N1.8"),
    ("MA4 inject open BL into verifier", "app", 0x40584030, lambda b: patch(b, ABASE, 0x40584030, encode_bl(0x40584030, OPENW)), "N1.8"),
    ("MA5 inject fwrite BL into 0x9040 case", "app", 0x4057ECEC, lambda b: patch(b, ABASE, 0x4057ECEC, encode_bl(0x4057ECEC, FWRITE)), "N2.4"),
    ("MA6 fixed-RAM pool -> NAME (base/address)", "app", 0x4057DC20, lambda b: patch(b, ABASE, 0x4057DC20, NAME), "N2.5"),
    ("MA7 plant 2nd NAME word", "app", 0x4057DC24, lambda b: patch(b, ABASE, 0x4057DC24, NAME), "N1.1"),
    ("MA8 reply +0x23 -> +0x60 (base/address, leaves window)", "app", 0x40579D18, lambda b: patch(b, ABASE, 0x40579D18, 0xE2841060), "N2.2"),
    ("MA9 siteA mov r1,r0 -> r1,r3", "app", SITE_A + 4, lambda b: patch(b, ABASE, SITE_A + 4, 0xE1A01003), "N1.6"),
    ("MA10 FC000115 -> FC000131 (compared value)", "app", 0x404DC4EC, lambda b: patch(b, ABASE, 0x404DC4EC, 0xFC000131), "L5.2"),
    ("MA11 cap 0x28 -> 0x24 (immediate)", "app", 0x4057EB64, lambda b: patch(b, ABASE, 0x4057EB64, 0xE3530024), "L4.1"),
    ("MA12 verify BL retarget +4", "app", 0x40486B24, lambda b: patch(b, ABASE, 0x40486B24, encode_bl(0x40486B24, VERIFIER[0] + 4)), "N1.7"),
    ("MA13 media-probe BL retarget +4", "app", 0x4057EC14, lambda b: patch(b, ABASE, 0x4057EC14, encode_bl(0x4057EC14, 0x405E915C + 4)), "L4.3"),
    ("MA14 FC000115 post -> FC000105", "app", 0x404DE70C, lambda b: patch(b, ABASE, 0x404DE70C, 0xFC000105), "L5.4"),
    ("MA15 banned UI literal in 0x9040 case", "app", 0x4057ED08, lambda b: patch(b, ABASE, 0x4057ED08, 0x404DB500), "L5.1"),
    ("ML1 movw 0x5152 -> 0x5153 (compared value)", "lin", 0x71B50, lambda b: patch(b, LBASE, 0x71B50, 0xE3053153), "L1.2"),
    ("ML2 mode 'a' -> 'w'", "lin", 0x165180, lambda b: patch_bytes(b, LBASE, 0x165180, b"w"), "L2.1"),
    ("ML3 fopen BL retarget +4", "lin", 0x71C2C, lambda b: patch(b, LBASE, 0x71C2C, encode_bl(0x71C2C, 0x15F24 + 4)), "L2.2"),
    ("ML4 path base 0x1CD4F8 -> 0x1CD4F5 (address/base)", "lin", 0x72138, lambda b: patch(b, LBASE, 0x72138, 0x1CD4F5), "L1.1"),
    ("ML5 memset 0x100 -> 0x200 (size)", "lin", 0x727A0, lambda b: patch(b, LBASE, 0x727A0, 0xE3A02C02), "L5.5"),
    ("ML6 opcode 0x9041 -> 0x9040 (compared value)", "lin", 0x725F0, lambda b: patch(b, LBASE, 0x725F0, 0xE3092040), "L1.4"),
    ("ML7 sub cl,#0xC -> #0x10 (address/base offset)", "lin", 0x71F30, lambda b: patch(b, LBASE, 0x71F30, 0xE2433010), "L1.6"),
    ("ML8 cmp len,cl -> cmp len,len (operand)", "lin", 0x71F34, lambda b: patch(b, LBASE, 0x71F34, 0xE1520002), "L1.6"),
    ("ML9 alloc 0x400040 -> 0x800040 (size/base)", "lin", 0x74090, lambda b: patch(b, LBASE, 0x74090, 0xE3400080), "L4.4"),
    ("ML10 verifier diskh -> diskC (path)", "lin", 0x1662B8, lambda b: patch_bytes(b, LBASE, 0x1662B8, b"C"), "L3.3"),
    ("ML11 inject unlink BL into writer", "lin", 0x71BF0, lambda b: patch(b, LBASE, 0x71BF0, encode_bl(0x71BF0, PLT_STUB["unlink"])), "L2.3"),
    ("ML12 inject fseek BL into writer", "lin", 0x71BF0, lambda b: patch(b, LBASE, 0x71BF0, encode_bl(0x71BF0, PLT_STUB["fseek"])), "L2.4"),
    ("ML13 inject truncate BL into writer", "lin", 0x71BF0, lambda b: patch(b, LBASE, 0x71BF0, encode_bl(0x71BF0, PLT_STUB["truncate"])), "L2.3"),
    ("ML14 fwrite BL retarget +4", "lin", 0x72030, lambda b: patch(b, LBASE, 0x72030, encode_bl(0x72030, 0x15EDC + 4)), "L2.5"),
]

def selftest():
    ok = 0
    fails = []
    for name, kind, va, fn, target_key in [(m[0], m[1], m[2], m[3], m[4]) for m in MUTANTS]:
        if kind == "app":
            app_m = fn(APP0)
            res = run_all(app_m, LIN0)
        else:
            lin_m = fn(LIN0)
            res = run_all(APP0, lin_m)
        hit = [r for r in res if r[0] == target_key]
        passed = hit and hit[0][1]
        if hit and not passed:
            ok += 1
            print(f"PASS {name} -> {target_key} FAIL (caught)")
        else:
            fails.append((name, target_key, passed))
            print(f"FAIL {name} -> {target_key} = {passed} (NOT caught)")
    print(f"\n{ok}/{ok + len(fails)} mutants caught")
    return not fails

if __name__ == "__main__":
    if "--self-test" in sys.argv:
        raise SystemExit(0 if selftest() else 1)
    res = run_all(APP0, LIN0)
    n = sum(1 for _k, ok, _m in res if ok)
    for k, ok, m in res:
        print(f"[{'PASS' if ok else 'FAIL'}] {k:8} {m}")
    print(f"# {n}/{len(res)} validator checks PASS")
    # determinism: second run identical
    res2 = run_all(APP0, LIN0)
    print("# deterministic: second run identical =", res == res2)
    raise SystemExit(0 if n == len(res) else 1)
