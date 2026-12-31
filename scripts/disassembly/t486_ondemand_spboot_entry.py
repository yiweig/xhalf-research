#!/usr/bin/env python3
"""T-486 (XHF-738) — on-demand SPBoot>/pre-handoff entry census (offline, read-only).

Question: can a user on-demand trigger SPBoot> (PA-0 BootROM console), a
USB-ISP loader, or another pre-handoff recovery console at power-on when
NAND stage 9 is healthy, [0x100040B4..B8]==0, strap blank,
[0x10004054]=0x0100?  Static A32 census of UPD + early APP + PA-0 page.

Address spaces (resolved before any claim):
  * UPD slice  VA = 0x40000000 + file_offset   (UPD linked at 0x40000000)
  * APP slice  VA = 0x40000000 + app_offset    (APP linked at 0x40000000 too)
  * PA-0 page  PA = page offset (0x31D8, 0x2DB4, 0xD814, ... are PA-0
    offsets, NOT UPD VAs; UPD/APP have no SPBoot> strings at all)

Hash-gated fail-closed (exit 2 BLOCKED on mismatch).  Read-only; no
firmware writes, no execution.  Usage:
  python3 -B scripts/disassembly/t486_ondemand_spboot_entry.py
Exit 0 iff every check PASSes.
"""
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, "scripts/analysis")
import hashlib
import pathlib
import struct

import capstone
import xhalf
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

PASS = FAIL = 0
def ck(cond, label, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS {label}" + (f" :: {detail}" if detail else ""))
    else:
        FAIL += 1
        print(f"FAIL {label}" + (f" :: {detail}" if detail else ""))
    return cond

ROOT = pathlib.Path(xhalf.find_repo_root())
PA0_PATH = ROOT / "firmware/extracted/pa0-page-composed-2026-12-05.bin"
PA0_SHA = "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"
PA0_SIZE = 65536

def blocked(msg):
    print(f"BLOCKED {msg}")
    sys.exit(2)

# ---------- S0 provenance ----------
try:
    upd = xhalf.load_slice("upd").verify()
    app = xhalf.load_slice("app").verify()
except Exception as e:
    blocked(f"slice verify failed: {e}")
ck((upd.sha256, upd.size) == ("4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976", 666112),
   "S0.upd-pin", f"{upd.sha256} {upd.size}")
ck((app.sha256, app.size) == ("80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923", 14910464),
   "S0.app-pin", f"{app.sha256} {app.size}")
if not PA0_PATH.is_file():
    blocked(f"PA-0 page missing: {PA0_PATH}")
pa = PA0_PATH.read_bytes()
ck((len(pa), hashlib.sha256(pa).hexdigest()) == (PA0_SIZE, PA0_SHA),
   "S0.pa0-pin (pre-existing approved composed page, read-only)",
   f"{hashlib.sha256(pa).hexdigest()[:16]}... {len(pa)}")
print(f"INFO python {sys.version.split()[0]} capstone {capstone.__version__}")

upb = upd.read(0, upd.size)
apb = app.read(0, app.size)
MD = Cs(CS_ARCH_ARM, CS_MODE_ARM); MD.detail = False

def u32(blob, off): return struct.unpack_from("<I", blob, off)[0]
def dis(blob, base, va, n):
    return list(MD.disasm(blob[va - base: va - base + n], va))
def one(blob, base, va):
    ins = dis(blob, base, va, 4)
    return ins[0] if ins else None
def w_at(blob, base, va): return u32(blob, va - base)
def s_at(blob, base, va, maxlen=80):
    if not (base <= va < base + len(blob)): return None
    b = blob[va - base: va - base + maxlen]
    z = b.find(b"\x00")
    if z >= 0: b = b[:z]
    return b.decode("ascii", errors="replace")

def branch_sites(blob, base, targets, lo_off=0, hi_off=None):
    """Aligned A32 B/BL/BLXimm sites whose target is in `targets` set."""
    hi = len(blob) if hi_off is None else hi_off
    out = {t: [] for t in targets}
    for off in range(lo_off, hi - 3, 4):
        w = u32(blob, off); va = base + off
        if ((w >> 25) & 0x7) != 0x5: continue
        if ((w >> 28) & 0xF) == 0xF:
            imm = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
            tgt = va + 8 + (imm - (1 << 26) if imm >> 25 else imm)
            kind = "blx"
        else:
            imm = (w & 0xFFFFFF) << 2
            tgt = va + 8 + (imm - (1 << 26) if imm >> 25 else imm)
            kind = "bl" if (w >> 24) & 1 else "b"
        tgt &= 0xFFFFFFFF
        if tgt in out: out[tgt].append((va, kind, w))
    return out

def ldr_lit_sites(blob, base, want_value):
    """LDR-literal (A32 word form) sites whose pool word == want_value."""
    out = []
    for off in range(0, len(blob) - 3, 4):
        w = u32(blob, off); va = base + off
        if ((w >> 28) & 0xF) == 0xF or ((w >> 26) & 0x3) != 1: continue
        if (w >> 25) & 1 or not ((w >> 24) & 1) or (w >> 22) & 1 or (w >> 21) & 1: continue
        if not ((w >> 20) & 1) or ((w >> 16) & 0xF) != 0xF: continue
        imm = w & 0xFFF
        pool = va + 8 + (imm if (w >> 23) & 1 else -imm)
        po = pool - base
        if 0 <= po <= len(blob) - 4 and u32(blob, po) == want_value:
            out.append((va, (w >> 12) & 0xF, pool))
    return out

# ---------- S1 VA anchors ----------
ck(w_at(upb, 0x40000000, 0x40000000) == 0xEA0000CE, "S1.upd-reset-word b 0x40000340")
ck(w_at(apb, 0x40000000, 0x40000000) == 0xEA0003AE, "S1.app-reset-word b 0x40000EC0")
ck(app.read(0xA14, 20) == b"cksum: %04x != %04x\n", "S1.app-fmtstring@0x40000A14",
   repr(app.read(0xA14, 20)))
ck(b"skip load FW" in upd.read(0x8F06C, 16), "S1.upd-skipstr@0x4008F06C")
ins = one(upb, 0x40000000, 0x400003B8)
ck(ins is not None and "c12" in ins.op_str and ins.mnemonic == "mcr",
   "S1.upd-VBAR-write@0x400003B8", f"{ins.mnemonic} {ins.op_str}" if ins else "")
ck(u32(pa, 0x1354) == 0x1C200, "S1.pa0-baud-pool@0x1354=115200")
ck(pa[0xF740:0xF747] == b"SPBoot>", 'S1.pa0-"SPBoot>"@0xF740')
ck(pa[0xE163:0xE16E] == b"Entering SP-Boot"[:11] or pa[0xE163:0xE172].startswith(b"Entering SP"), "S1.pa0-Entering@0xE163", repr(pa[0xE163:0xE176]))

# ---------- S2 address-space resolution ----------
for pat in ("SPBoot", "Entering SP-Boot", "uartld", "usbld", "loadfw"):
    ck(upd.find_strings(pat) == [], f"S2.upd-no-{pat!r}")
    ck(app.find_strings(pat) == [], f"S2.app-no-{pat!r}")
for pat, off in ((b"SPBoot>", 0xF740), (b"Entering SP-Boot", 0xE163), (b"uartld", 0xD9E4),
                 (b"usbld", 0xD9F4), (b"loadfw", 0xD8E4), (b"DEAD>", 0xD690)):
    ck(pa.find(pat) == off, f"S2.pa0-{pat!r}@{off:#x}", f"found {pa.find(pat):#x}")
def raw_words(blob, base, v):
    return [base + o for o in range(0, len(blob) - 3, 4) if u32(blob, o) == v]
ck(raw_words(upb, 0x40000000, 0x31D8) == [], "S2.upd-no-word-0x31D8")
ck(raw_words(pa, 0, 0x31D8) == [], "S2.pa0-no-word-0x31D8 (entries are direct B)")
app31 = raw_words(apb, 0x40000000, 0x31D8)
ck(app31 == [0x400007F0, 0x40B78F94], "S2.app-word-0x31D8 sites", str([hex(x) for x in app31]))
ck(w_at(apb, 0x40000000, 0x40B78F90) == 0x31D7 and w_at(apb, 0x40000000, 0x40B78F98) == 0x31D9,
   "S2.app-0x40B78F94-is-increment-table-coincidence (neighbours 0x31D7/0x31D9)")
lr31 = app.literal_refs(0x31D8)
ck([(h["va"], h["pool_va"]) for h in lr31] == [(0x40000788, 0x400007F0)],
   "S2.app-literal-0x31D8 sole site", str([(hex(h["va"]), hex(h["pool_va"])) for h in lr31]))
ck(upd.literal_refs(0x31D8) == [], "S2.upd-literal-0x31D8 none")

def movw_pairs(blob, base, targets):
    """Adjacent A32 MOVW->MOVT same-Rd pairs forming a target constant."""
    hits = []
    for off in range(0, len(blob) - 7, 4):
        w1, w2 = u32(blob, off), u32(blob, off + 4)
        def f(w):
            if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0x3: return None
            op = (w >> 20) & 0xF
            if op not in (0, 4): return None
            return ("movw" if op == 0 else "movt", (w >> 12) & 0xF,
                    (((w >> 16) & 0xF) << 12) | (w & 0xFFF))
        a, b = f(w1), f(w2)
        if a and b and a[0] == "movw" and b[0] == "movt" and a[1] == b[1]:
            v = a[2] | (b[2] << 16)
            if v in targets: hits.append((base + off, a[1], v))
    return hits
TGT = {0x31D8, 0x0B9C, 0x2DB4, 0x10004054, 0x100040B4}
ck(movw_pairs(upb, 0x40000000, TGT) == [], "S2.upd-no-MOVWpair-targets")
ck(movw_pairs(apb, 0x40000000, TGT) == [], "S2.app-no-MOVWpair-targets")

def thumb_targets(blob, base, targets, singles):
    hits, npairs = [], 0
    n = len(blob) // 2
    hw = struct.unpack(f"<{n}H", blob[:n * 2])
    movs = {}
    for i in range(n):
        h = hw[i]
        if (h & 0xFBF0) in (0xF240, 0xF2C0):
            kind = "movw" if (h & 0xFBF0) == 0xF240 else "movt"
            imm = ((h & 0xF) << 12) | (((h >> 10) & 1) << 11)
            if i + 1 < n:
                h2 = hw[i + 1]
                if (h2 >> 15) == 0:
                    imm |= (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
                    rd = (h2 >> 8) & 0xF
                    movs[i * 2] = (kind, rd, imm)
                    if kind == "movw" and imm in singles:
                        hits.append((base + i * 2, rd, imm))
    for off, (k, rd, imm) in movs.items():
        if k == "movt" and (off - 4) in movs:
            pk, prd, pimm = movs[off - 4]
            if pk == "movw" and prd == rd:
                npairs += 1
                if (pimm | (imm << 16)) in targets:
                    hits.append((base + off - 4, rd, pimm | (imm << 16)))
    # window pairs: movw then movt (same Rd) within the next 16 bytes
    for off, (k, rd, imm) in sorted(movs.items()):
        if k != "movw": continue
        for d in (4, 8, 12, 16):
            o2 = movs.get(off + d)
            if o2 and o2[0] == "movt" and o2[1] == rd and (imm | (o2[2] << 16)) in targets:
                hits.append((base + off, rd, imm | (o2[2] << 16)))
    return hits, npairs
for nm, blob in (("upd", upb), ("app", apb)):
    hits, npairs = thumb_targets(blob, 0x40000000, TGT, {0x31D8, 0x2DB4, 0x0B9C})
    ck(hits == [], f"S2.{nm}-no-ThumbMOVW-targets", f"pairs={npairs} hits={hits}")

# PA-0 command table @0xD814: 32 entries, inline 8-byte name, handler at +8, help at +12
tbl_ok, tbl_names = True, {}
for i in range(32):
    e = 0xD814 + i * 16
    nm = pa[e:e + 8].split(b"\x00")[0].decode("ascii", errors="replace")
    hd = u32(pa, e + 8)
    tbl_names[nm] = hd
    if not nm or not (0xAF00 <= hd < 0xCC00): tbl_ok = False
ck(tbl_ok and tbl_names.get("uartld") == 0xBCD4 and tbl_names.get("usbld") == 0xB0F4
   and tbl_names.get("loadfw") == 0xBC04,
   "S2.pa0-cmdtable@0xD814 32 entries (uartld/usbld/loadfw handlers)",
   str({k: hex(v) for k, v in tbl_names.items() if k in ("uartld", "usbld", "loadfw")}))

# ---------- S3 PA-0 + APP SPBoot entry census ----------
pa_br = branch_sites(pa, 0, {0x31D8, 0xB9C, 0x31A0, 0x2DB4, 0x26EC, 0x2DF8, 0x2D38, 0x1340, 0x1A94, 0x3194, 0x25D0})
def sites(t): return [a for a, k, w in pa_br[t]]
ck(sites(0x31D8) == [0xBA0, 0xF28], "S3.pa0-branch->0x31D8", str([hex(x) for x in sites(0x31D8)]))
ck(sites(0xB9C) == [] and raw_words(pa, 0, 0xB9C) == [] and raw_words(upb, 0x40000000, 0xB9C) == []
   and raw_words(apb, 0x40000000, 0xB9C) == [], "S3.wrapper-0xB9C no branch/literal caller in any slice")
ck(sites(0x31A0) == [0x1A78, 0x1AA8], "S3.pa0-DEAD-entry-0x31A0 callers", str([hex(x) for x in sites(0x31A0)]))
ck(sites(0x2DB4) == [0x26F0, 0xBD0C], "S3.pa0-getc-0x2DB4 callers (wait-loop + uartld)", str([hex(x) for x in sites(0x2DB4)]))
ck(sites(0x26EC) == [0x2E00, 0x2F4C], "S3.pa0-getcwait-0x26EC callers (line readers)", str([hex(x) for x in sites(0x26EC)]))
ck(sites(0x2DF8) == [0x31C4, 0x31E4], "S3.pa0-lineread-0x2DF8 callers (DEAD loop + SPBoot loop)", str([hex(x) for x in sites(0x2DF8)]))
ck(sites(0x2D38) == [0xDBC], "S3.pa0-uartinit-0x2D38 sole caller", str([hex(x) for x in sites(0x2D38)]))
ck(len(sites(0x1340)) == 17, "S3.pa0-failure-converge-0x1340 branch count=17", str([hex(x) for x in sites(0x1340)]))
ck(sites(0x3194) == [0x3054] and sites(0x1A94) == [0x3194], "S3.pa0-armB->DEAD chain pins")
ck(len(sites(0x25D0)) == 11, "S3.pa0-strap-getter-0x25D0 callers=11", str([hex(x) for x in sites(0x25D0)]))
ins = one(pa, 0, 0x31E4); ins2 = one(pa, 0, 0x31E8)
ck(ins.mnemonic == "bl" and "0x2df8" in ins.op_str
   and ins2.mnemonic == "b" and "0x31e4" in ins2.op_str,
   "S3.pa0-SPBoot-loop@0x31D8 (31E4 bl 2DF8; 31E8 b 31E4)", f"{ins.mnemonic} {ins.op_str} / {ins2.mnemonic} {ins2.op_str}")
ck(s_at(pa, 0, u32(pa, 0x31DC + 8 + ((u32(pa, 0x31DC) & 0xFFF)))) == "Entering SP-Boot\n",
   "S3.pa0-entry-prints-Entering-SP-Boot")
for va, frag in ((0xE10, "#2"), (0xF14, "#0x60"), (0xE4C, "#0xe0")):
    i1 = one(pa, 0, va)
    ck(i1 is not None and frag in i1.op_str, f"S3.pa0-D9C-strap-arm@{va:#x}", f"{i1.mnemonic} {i1.op_str}" if i1 else "")
ck(one(pa, 0, 0xE14).op_str.find("0xe3c") >= 0, "S3.pa0-low2==2 arm ->0xE3C")
ck(one(pa, 0, 0x1348).mnemonic == "beq" and "0xf28" in one(pa, 0, 0x1348).op_str
   and one(pa, 0, 0x134C).mnemonic == "bl" and "0xaf1c" in one(pa, 0, 0x134C).op_str,
   "S3.pa0-0x1340 converge: AF00==0 ->F28 else AF1C ->F28 ->bl 0x31D8")
# APP verifier failure tail
i1 = one(apb, 0x40000000, 0x40000788)
ck(i1.mnemonic == "ldr" and w_at(apb, 0x40000000, 0x400007F0) == 0x31D8
   and w_at(apb, 0x40000000, 0x4000078C) == 0xE12FFF33,
   "S3.app-fail-tail 0x40000788 ldr=0x31D8; 0x4000078C blx r3")
ck(one(apb, 0x40000000, 0x400005E4).mnemonic == "b" and "0x40000778" in one(apb, 0x40000000, 0x400005E4).op_str,
   "S3.app-mismatch b 0x400005E4 -> 0x40000778")

# ---------- S4 UPD pre-handoff flow + monitor ----------
for va, tgt in ((0x40001260, 0x4007A840), (0x40001274, 0x40079F18), (0x40001390, 0x400009C4),
                (0x40000814, 0x40009CA0), (0x40009C50, 0x40009C28), (0x40009C54, 0x40001150),
                (0x40009C68, 0x40009B0C), (0x40009B14, 0x40009944), (0x40009948, 0x4007AAB0)):
    i1 = one(upb, 0x40000000, va)
    ck(i1 is not None and f"{tgt:#x}" in i1.op_str, f"S4.upd-pin@{va:#x} ->{tgt:#x}",
       f"{i1.mnemonic} {i1.op_str}" if i1 else "")
ck(u32(upb, 0x139C) == 0x1C200, "S4.upd-uartInit-baud-pool@0x4000139C=115200")
i1 = one(upb, 0x40000000, 0x40001398)
ck(i1.mnemonic == "b" and "0x400007f4" in i1.op_str, "S4.startup-task b 0x400007F4 after decision")
ck(u32(upb, 0x10EC) == 0x10001000 and u32(upb, 0x10F0) == 0x10004000,
   "S4.decision-pools 0x10001000/0x10004000")
for va, frag in ((0x400009D0, "#0x300"), (0x400009EC, "#0xb4"), (0x400009F4, "#0xb5"),
                 (0x40000A00, "#0xb6"), (0x40000A08, "#0xb7"), (0x40000D20, "#0xb7"), (0x40000D24, "#0xb8")):
    i1 = one(upb, 0x40000000, va)
    ck(i1 is not None and frag in i1.op_str, f"S4.decision-load@{va:#x}", f"{i1.mnemonic} {i1.op_str}" if i1 else "")
ck(one(upb, 0x40000000, 0x400009DC).op_str.find("0x4006b194") >= 0
   and one(upb, 0x40000000, 0x400009E0).op_str.replace(" ", "") == "r0,#0x80"
   and "0x40000d0c" in one(upb, 0x40000000, 0x400009E4).op_str
   and "0x40000c68" in one(upb, 0x40000000, 0x40000A04).op_str
   and "0x400010c0" in one(upb, 0x40000000, 0x400009D8).op_str,
   "S4.decision-gates: [0x10001300]==0->10C0; bit7->D0C; B4==0->C68")
# single return in decision function [0x400009C4, 0x400010EC)
rets = [0x400009C4 + o for o in range(0, 0x400010EC - 0x400009C4, 4)
        if (u32(upb, o + 0x9C4) >> 16) == 0xE8BD and (u32(upb, o + 0x9C4) & 0x8000)]
ck(rets == [0x400010E8], "S4.decision-single-pop-pc-return", str([hex(x) for x in rets]))
# monitor create sites: exactly 2 branch sites in whole UPD
upd_br = branch_sites(upb, 0x40000000, {0x40009CA0, 0x4007AAB0, 0x40079F18, 0x4000F270, 0x4000FC70, 0x400172AC})
def usites(t): return [(a, k) for a, k, w in upd_br[t]]
ck([a for a, k in usites(0x40009CA0)] == [0x40000814, 0x4000103C],
   "S4.upd-monitor-create sites (7F4 + card-ISP arm)", str(usites(0x40009CA0)))
ck(u32(upb, 0x9D14) == 0x40009C48 and s_at(upb, 0x40000000, u32(upb, 0x9D10)) == "Cmd",
   "S4.monitor-thread entry 0x40009C48 name 'Cmd' (pools 9D14/9D10)",
   f"entry={u32(upb,0x9D14):#x}")
ck(s_at(upb, 0x40000000, 0x4008F115) is not None and "Press 'Enter' to continue" in (s_at(upb, 0x40000000, 0x4008F115) or ""),
   "S4.monitor-banner string@0x4008F115")
ck(w_at(upb, 0x40000000, 0x40009B1C) == 0x08BD8010, "S4.monitor-loop popeq exit@0x40009B1C")
ck(one(upb, 0x40000000, 0x4000996C).mnemonic == "blt" and "0x400099dc" in one(upb, 0x40000000, 0x4000996C).op_str
   and w_at(upb, 0x40000000, 0x400099DC) == 0xE3A00000,
   "S4.line-reader getc<0 -> mov r0,#0 (99DC) -> thread exit")
getc_in_decision = [a for a, k in usites(0x4007AAB0) if 0x400009C4 <= a < 0x400010EC]
ck(getc_in_decision == [], "S4.no-getc(0x4007AAB0)-call-in-decision-function",
   f"whole-UPD getc sites={len(usites(0x4007AAB0))}")
ck([a for a, k in usites(0x40079F18)] == [0x40001274, 0x4000DE30],
   "S4.uartInit callers", str([hex(a) for a, k in usites(0x40079F18)]))
ck([a for a, k in usites(0x4000FC70)] == [0x40001048, 0x40009E64],
   "S4.card-ISP sites (decision .brn arm + monitor isp tail)")
ck([a for a, k in usites(0x400172AC)] == [0x4000FCA8], "S4.ISP-tail sole ref 0x4000FCA8 b")
ck(one(upb, 0x40000000, 0x40087DE4).op_str.replace(" ", "") == "r2,[r3,#0x910]",
   "S4.upd-uart-open writes [0x10000910]=1 @0x40087DE4")
# monitor command arrays via registration tail-sites (b ->0x40009C28, prev ldr r0=pool)
reg_sites = [a for a, k, w in branch_sites(upb, 0x40000000, {0x40009C28})[0x40009C28] if k == "b"]
cmd_names, arrays = {}, [u32(upb, 0x9C70)]  # base array registered by monitor entry ldr@0x40009C48
for s in reg_sites:
    pw = w_at(upb, 0x40000000, s - 4)
    if ((pw >> 16) & 0xFFF) != 0x59F or ((pw >> 12) & 0xF) != 0: continue
    pool = (s - 4) + 8
    arr = u32(upb, pool - 0x40000000)
    if not (0x40000000 <= arr < 0x40000000 + upd.size): continue
    arrays.append(arr)
for arr in arrays:
    for i in range(48):
        e = arr + i * 16; eo = e - 0x40000000
        if eo + 16 > len(upb): break
        nw = u32(upb, eo)
        if nw == 0: break
        nm = s_at(upb, 0x40000000, nw)
        if nm is None: break
        cmd_names[nm] = u32(upb, eo + 4)
ck("j" not in cmd_names, "S4.upd-monitor-has-NO-j-command",
   f"arrays={[hex(x) for x in arrays]} names={sorted(cmd_names)}")
ck(cmd_names.get("boot") == 0x40009D84 and cmd_names.get("isp") == 0x40009DE4
   and {"dump", "r", "w", "help", "ver", "hwver", "nandpw", "nander", "rsvfww"} <= set(cmd_names),
   "S4.upd-monitor boot/isp/mem/nand nodes", str({k: hex(cmd_names[k]) for k in ("boot", "isp") if k in cmd_names}))
ck(u32(upb, 0x9E84) == 0x4009D708, "S4.boot/isp array pool@0x40009E84=0x4009D708")

# ---------- S5 strap/getter census (UPD) ----------
ck(one(upb, 0x40000000, 0x4006B194).mnemonic == "ldr" and "0x54" in one(upb, 0x40000000, 0x4006B198).op_str
   and u32(upb, 0x4006B1A0 - 0x40000000) == 0x10004000,
   "S5.upd-getter-0x4006B194 ldrh [0x10004000,#0x54]")
getter = branch_sites(upb, 0x40000000, {0x4006B194})[0x4006B194]
gsites = [a for a, k, w in getter]
ck(len(gsites) == 22 and gsites[0] == 0x400009DC and gsites[1] == 0x40000EE8,
   "S5.upd-getter-callers=22 (first=decision bit7, second=decision-card bit2)",
   str([hex(x) for x in gsites]))
follow = []
for s in gsites:
    nx = one(upb, 0x40000000, s + 4)
    follow.append(f"{s:#x}:{nx.mnemonic} {nx.op_str}" if nx else f"{s:#x}:?")
print("INFO getter follow-ups: " + " | ".join(follow))
def base_b0c3_hits(blob, base, slice_obj):
    hits = []
    for h in slice_obj.literal_refs(0x10004000):
        site, rt = h["va"], h["rt"]
        for k in range(1, 9):
            va = site + 4 * k; off = va - base
            if off + 4 > len(blob): break
            w = u32(blob, off)
            if ((w >> 26) & 0x3) != 1 or ((w >> 25) & 1): continue
            rn, imm = (w >> 16) & 0xF, w & 0xFFF
            if rn == rt and 0xB0 <= imm <= 0xC3:
                hits.append((site, va, imm, bool((w >> 20) & 1)))
    return hits
hits = base_b0c3_hits(upb, 0x40000000, upd)
ck([(hex(a), hex(b), hex(c)) for a, b, c, d in hits] ==
   [("0x400009e8", "0x400009ec", "0xb4"), ("0x400009e8", "0x400009f4", "0xb5"),
    ("0x400009e8", "0x40000a00", "0xb6"), ("0x400009e8", "0x40000a08", "0xb7"),
    ("0x40000d1c", "0x40000d20", "0xb7"), ("0x40000d1c", "0x40000d24", "0xb8")],
   "S5.upd-B4..B8-loads exactly 6, all in decision fn (lookahead<=8)",
   str([(hex(a), hex(b), hex(c)) for a, b, c, d in hits]))
ck([h["va"] for h in upd.literal_refs(0x100040B9)] == [0x40000F0C]
   and [h["va"] for h in upd.literal_refs(0x100040C1)] == [0x40000F10, 0x40000F70],
   "S5.upd-strap-name/ext pointer refs only in decision filename builder F0C/F10/F70")
ck(upd.literal_refs(0x100040B4) == [] and upd.literal_refs(0x10004054) == [],
   "S5.upd-no-exact-literal 0x100040B4/0x10004054 (base+offset form used)")
# PA-0 getter body + B-range literal scan
ck(one(pa, 0, 0x25D4).mnemonic == "ldrh" and "#0x54" in one(pa, 0, 0x25D4).op_str
   and u32(pa, 0x25DC) == 0x10004000, "S5.pa0-getter-0x25D0 ldrh [#0x54] pool 0x10004000")
hitp = []
for va, rt, pool in ldr_lit_sites(pa, 0, 0x10004000):
    for k in range(1, 9):
        a2 = va + 4 * k
        if a2 + 4 > len(pa): break
        w = u32(pa, a2)
        if ((w >> 26) & 0x3) != 1 or ((w >> 25) & 1): continue
        if ((w >> 16) & 0xF) == rt and 0xB0 <= (w & 0xFFF) <= 0xC3:
            hitp.append((va, a2, w & 0xFFF))
ck(hitp == [], "S5.pa0-base0x10004000 B0..C3 hits none (lookahead<=8)", str(hitp))

# ---------- S6 APP early ----------
ck(w_at(apb, 0x40000000, 0x4000F290) == 0xEAFFFFFE and w_at(apb, 0x40000000, 0x4000F35C) == 0xEAFFFFFE,
   "S6.app-thrMboot-hangs are b . (0x4000F290/0x4000F35C)")
ck(one(apb, 0x40000000, 0x400034D0).op_str.find("0x4000e2e8") >= 0
   and u32(apb, 0x40003754 - 0x40000000) == 0x1C200,
   "S6.app-sysAppInit uartInit(0,115200)@0x400034D0 pool@0x40003754")
ck(one(apb, 0x40000000, 0x40003608).mnemonic == "beq" and "0x4000361c" in one(apb, 0x40000000, 0x40003608).op_str
   and one(apb, 0x40000000, 0x4000360C).op_str.find("0x401efc90") >= 0
   and u32(apb, 0x4000374C - 0x40000000) == 0x40E38074,
   "S6.app-CmdTaskInit on boot-mode!=0 branch (3608 beq/360C bl); zero-branch via appInit (T-467)")
app_br = branch_sites(apb, 0x40000000, {0x401EFC90, 0x4002A650, 0x4000E55C})
ck([a for a, k, w in app_br[0x401EFC90]] == [0x4000360C, 0x400F8758],
   "S6.app-CmdTaskInit whole-APP branch sites =2",
   str([hex(a) for a, k, w in app_br[0x401EFC90]]))
thr_getc = [a for a, k, w in app_br[0x4002A650] + app_br[0x4000E55C] if 0x4000F064 <= a < 0x4000F314]
ck(thr_getc == [], "S6.no-getc-call-in-thrMboot[0x4000F064,0x4000F314)",
   f"whole-APP sites 2A650={[hex(a) for a,k,w in app_br[0x4002A650]]} E55C={[hex(a) for a,k,w in app_br[0x4000E55C]]}")
ck(b"DEAD>" in apb[0xB18810:0xB18816], "S6.app-DEAD>-string@0x40B18810 (fault console, post-main)")

# ---------- S7 positive controls / mutants ----------
mut = bytearray(upb)
mut[0x7000:0x7004] = struct.pack("<I", 0x31D8)                      # planted literal word
# plant BL to 0x40009C48 at 0x40007004: target-(va+8) = 0x9C48-0x700C = 0x2C3C -> imm24=0xB0F, link=1
mut[0x7004:0x7008] = struct.pack("<I", 0xEB000B0F)
mhits = raw_words(bytes(mut), 0x40000000, 0x31D8)
mbr = branch_sites(bytes(mut), 0x40000000, {0x40009C48})
ck(0x40007000 in mhits and [a for a, k, w in mbr[0x40009C48]] == [0x40007004],
   "S7.mutant-planted-literal+BL found by scanners (positive control)")
# address/base mutant: decision B4 identification depends on pool base value
base_ok = u32(upb, 0x400010F0 - 0x40000000)
ck(base_ok == 0x10004000 and (0x10004010 + 0xB4) not in range(0x100040B0, 0x100040C4),
   "S7.base-mutant 0x10004010+B4 falls outside B0..C3 window (base is load-bearing)")
# branch-target recompute (independent of xhalf): beq at 0x40000A04 word
w = w_at(upb, 0x40000000, 0x40000A04)
imm = (w & 0xFFFFFF) << 2
ck(((w >> 28) & 0xF) == 0x0 and (0x40000A04 + 8 + imm) == 0x40000C68,
   "S7.beq@0x40000A04 recomputed ->0x40000C68", f"word={w:#x}")

print(f"=== TOTALS: {PASS} PASS, {FAIL} FAIL ===")
sys.exit(0 if FAIL == 0 else 1)
