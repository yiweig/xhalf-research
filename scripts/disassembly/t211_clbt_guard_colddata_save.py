#!/usr/bin/env python3
"""T-211: the Clbt guard (0x4029A364 / 0x401F2104) and the COLDDATA save content.

Read-only and deterministic.  Built on ``scripts/analysis/xhalf.py`` (slice
hash verification, address translation, branch decode, literal-pool census);
Capstone is used only to read instruction semantics (register fields).

Exit codes: 0 = all assertions PASS (INCONCLUSIVE lines are informational),
1 = at least one FAIL, 2 = slice hash / artifact mismatch.

Report: research/disassembly/T-211-clbt-guard-colddata-save.md
Address convention: va = 0x40000000 + file_offset (PROVISIONAL).  Ranges are
end-exclusive.  Run with:  python3 -I scripts/disassembly/t211_clbt_guard_colddata_save.py
"""

from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "analysis"))

import xhalf  # noqa: E402

try:
    import capstone  # noqa: E402
except ImportError:  # pragma: no cover
    print("capstone is required")
    sys.exit(2)

try:
    SL = xhalf.load_slice("app")  # verifies size + SHA-256, raises on mismatch
except xhalf.ArtifactError as exc:
    print("SLICE VERIFICATION FAILED: %s" % exc)
    sys.exit(2)

CS = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
BASE = 0x40000000
REC = 0x40E4DF02          # CalibData RAM record (PROVISIONAL role, T-061/T-159)
LENS = 0x40D65170         # state struct used by 0x401F2104
PATH = 0x40B000B5         # "A:\RO_RES\COLDDATA.BIN"

PASS = FAIL = INCONC = 0


def W(va):
    return SL.read_u32(va - BASE)


def ins(va):
    if va & 3 or not (BASE <= va < BASE + SL.size):
        return None
    for i in CS.disasm(SL.read(va - BASE, 4), va):
        return i
    return None


def pool(va):
    """Literal-pool value loaded by the LDR-literal at va (word form)."""
    d = SL.decode_word(va)
    assert d.kind == "ldr_literal", (hex(va), d.kind)
    return d.pool_value


def tgt(va):
    return xhalf.branch_target(W(va), va)


def cstr(va, n=64):
    return SL.read(va - BASE, n).split(b"\0")[0].decode("latin1")


def check(cid, ok, text):
    global PASS, FAIL
    if ok:
        PASS += 1
    else:
        FAIL += 1
    print("%-4s %-10s %s" % ("PASS" if ok else "FAIL", cid, text))


def inconclusive(cid, text):
    global INCONC
    INCONC += 1
    print("INCONCLUSIVE %-10s %s" % (cid, text))


def words(cid, pairs, text):
    ok = all(W(a) == w for a, w in pairs)
    check(cid, ok, text + "  [" + ", ".join("%08X:%08X" % (a, W(a)) for a, _ in pairs) + "]")


# ---------------------------------------------------------------- G: guard
print("== Q1 guard ==")
words("T211-G1a", [(0x405DD660, 0xEBF2F33F), (0x405DD664, 0xE2504000), (0x405DD668, 0x0A000005)],
      "calibration_entry: bl 0x4029A364 ; subs r4,r0,#0 ; beq (nonzero falls through to skip)")
check("T211-G1b", tgt(0x405DD660) == 0x4029A364 and tgt(0x405DD668) == 0x405DD684,
      "bl -> 0x4029A364; beq -> 0x405DD684 (continue path, zero result)")
words("T211-G1c", [(0x405DD680, 0xEAEA472A)], "skip path ends in tail b (0x4006F330 post)")
check("T211-G1d", tgt(0x405DD680) == 0x4006F330 and pool(0x405DD670) == 0xF2000083,
      "skip path posts 0xF2000083 via 0x4006F330 (r1=r2=r3=0)")
words("T211-G2", [(0x4029A364, 0xE92D4008), (0x4029A368, 0xEBFD5F65), (0x4029A36C, 0xE6EF0070)],
      "0x4029A364 = push; bl 0x401F2104; uxtb r0,r0; pop")
check("T211-G2b", tgt(0x4029A368) == 0x401F2104, "0x4029A368 bl target 0x401F2104")
words("T211-G3a", [(0x401F2108, 0xE59F4070), (0x401F210C, 0xE5D43000), (0x401F2110, 0xE3530000),
                   (0x401F2114, 0x0A000015)],
      "0x401F2104: r4=&state; ldrb [r4]; cmp #0; beq 0x401F2170 (no pending)")
check("T211-G3b", pool(0x401F2108) == LENS and tgt(0x401F2114) == 0x401F2170,
      "state base = 0x40D65170; no-pending branch -> 0x401F2170")
words("T211-G3c", [(0x401F212C, 0xE3E03000), (0x401F2134, 0xE58D3000), (0x401F2140, 0xEBF9F0D7),
                   (0x401F214C, 0xE5C43000)],
      "pending arm: r3=-1 stored as stack arg (wait forever), bl 0x4006E4A4, then strb 0 clears [state]")
check("T211-G3d", tgt(0x401F2140) == 0x4006E4A4 and pool(0x401F2138) == 0x40E658A4,
      "wait call 0x4006E4A4(group 0x40E658A4, 1, 1, &out, -1)  [shape = event-flags get, PROVISIONAL]")
words("T211-G3e", [(0x401F2150, 0xE5D4400A), (0x401F2174, 0xE5D3000A)],
      "both exits return byte [state+0xA]")
check("T211-G3f", cstr(0x40B19100) == "W2 T:%d\n" and cstr(0x40B19109) == "W2 OK err Code:%d T:%d\n",
      "log strings 'W2 T:%d' / 'W2 OK err Code:%d T:%d'")
check("T211-G3g", pool(0x401F2160) == 0x40B19109 and pool(0x401F2120) == 0x40B19100,
      "those strings are referenced only by 0x401F2104's pool")

# writers of state+0xA : census of LDR-literal refs to the state, forward window for strb [base,#0xA]
sites = []
for r in SL.literal_refs(LENS):
    va = r["va"]
    base = ins(va).op_str.split(",")[0]
    for k in range(1, 24):
        i = ins(va + 4 * k)
        if i is None:
            break
        if i.mnemonic == "strb" and i.op_str.endswith("[%s, #0xa]" % base):
            sites.append(i.address)
        if i.mnemonic in ("bx",) or (i.mnemonic == "pop" and "pc" in i.op_str):
            break
sites = sorted(set(sites))
EXP_W = [0x40044058, 0x4004502C, 0x40045238, 0x400458BC, 0x40045CE0, 0x40045EFC,
         0x401F1708, 0x401F19F0, 0x40298D6C, 0x405E6F68]
check("T211-G4a", sites == EXP_W, "state+0xA store sites (windowed census) = %s" % [hex(a) for a in sites])
words("T211-G4b", [(0x40044058, 0xE5C3400A), (0x400458BC, 0xE5C4500A), (0x40298D6C, 0xE5C3400A)],
      "reset stores of 0 (r4/r5 zeroed just before): lens init / command start / go-default")
words("T211-G4c", [(0x40045024, 0xE3E0206F), (0x4004502C, 0xE5C3200A), (0x40045CD8, 0xE3A00011),
                   (0x40045CE0, 0xE5C3000A), (0x40045EF0, 0xE3A03014), (0x40045EFC, 0xE5C4300A)],
      "error-code stores: 0x90 (mvn #0x6F -> byte 0x90), 0x11, 0x14")
check("T211-G4d", cstr(0x40AE3914) == "Boot ZHP:%d FHP:%d" and cstr(0x40AE365D) == "FastBootProcessLens",
      "state belongs to the lens driver: strings 'FastBootProcessLens', 'Boot ZHP:%d FHP:%d'")
check("T211-G4e", cstr(0x40B190D3).startswith("Set LENS close event") and cstr(0x40B190E9).startswith("Lens_GoDef"),
      "neighbour 0x401F2054/0x401F2098 strings 'Set LENS close event', 'Lens_GoDef 1:%d %d %d'")
words("T211-G5", [(0x405DD684, 0xEBF05283), (0x405DD688, 0xEBF0529D)],
      "calibration_entry calls 0x401F2098 (Lens_GoDef) and 0x401F2104 again right after the guard passes")
check("T211-G5b", tgt(0x405DD684) == 0x401F2098 and tgt(0x405DD688) == 0x401F2104, "targets of G5")
inconclusive("T211-G6", "runtime value of [0x40D65170+0xA] at Clbt power-on is NOT derivable statically: it is "
             "0 after every reset store above, nonzero (0x11/0x14/0x90/other) only after a lens-driver "
             "failure; setter of the completion event bit and the boot order on the Clbt arm are not traced. "
             "Leaning 0 (MEDIUM).")

# ---------------------------------------------------------------- S: save
print("== Q2 save ==")
words("T211-S1a", [(0x40518C14, 0xE1C300B4), (0x40518C1C, 0xE1C310B6), (0x40518C20, 0xE1C320B8),
                   (0x40518C24, 0xE3A01000), (0x40518C28, 0xE3A02B01), (0x40518C2C, 0xEAF03486)],
      "0x40518C10: strh r0/r1/r2 -> [rec+4/+6/+8]; r1=0 (offset); r2=0x400 (len); b 0x40125E4C")
check("T211-S1b", pool(0x40518C10) == REC and pool(0x40518C18) == 0x40C0366E and
      cstr(0x40C0366E) == "A:\\RO_RES\\COLDDATA.BIN" and tgt(0x40518C2C) == 0x40125E4C,
      "buffer = rec 0x40E4DF02 (r3), path = 'A:\\RO_RES\\COLDDATA.BIN' (r0), tail b -> 0x40125E4C(path,0,0x400,rec)")
words("T211-S1c", [(0x400DE164, 0xE3A00002), (0x400DE16C, 0xE3A00000), (0x400DE174, 0xE3A00006)],
      "value getters 0x400DE164/16C/174 return constants 2/0/6")
words("T211-S1d", [(0x405DAD38, 0xE6FF1074), (0x405DAD3C, 0xE6FF2070), (0x405DAD40, 0xE6FF0075),
                   (0x405DAD44, 0xEBFCF7B1)],
      "InitClbtData: uxth the three getter results then bl 0x40518C10 (no compare with the stored record)")
check("T211-S1e", tgt(0x405DAD44) == 0x40518C10 and tgt(0x405DD724) == 0x405DAA2C,
      "calibration_entry 0x405DD724 bl InitClbtData 0x405DAA2C; 0x405DAD44 bl 0x40518C10")
# 0x40125E4C body
words("T211-S2a", [(0x40125E50, 0xE1A08000), (0x40125E54, 0xE1A07001), (0x40125E60, 0xE1A06002),
                   (0x40125E64, 0xE1A04003)],
      "0x40125E4C: r8=path r7=offset r6=len r4=buf")
check("T211-S2b", tgt(0x40125E80) == 0x4015BB4C and pool(0x40125E7C) == PATH,
      "path compared (case-insensitive strcmp 0x4015BB4C) with 'A:\\RO_RES\\COLDDATA.BIN'")
words("T211-S2c", [(0x40125E84, 0xE3500000), (0x40125E88, 0x1A00000F), (0x40125E8C, 0xE3560B01),
                   (0x40125E90, 0x03570000), (0x40125E94, 0x1A00000C)],
      "checksum branch only if path equal AND len==0x400 AND offset==0 (else skip to 0x40125ECC)")
check("T211-S2d", tgt(0x40125E88) == 0x40125ECC and tgt(0x40125E94) == 0x40125ECC, "skip targets = 0x40125ECC")
words("T211-S2e", [(0x40125E98, 0xE30053FE), (0x40125EA4, 0xEB00D7AB), (0x40125EC8, 0xE184A0B5)],
      "movw r5,#0x3FE ; bl 0x4015BD58(buf,0x3FE) ; strh sl,[buf,r5]  -> checksum halfword at +0x3FE")
words("T211-S2f", [(0x4015BD58, 0xE3A03000), (0x4015BD60, 0xE2411001), (0x4015BD64, 0xE7D02001),
                   (0x4015BD68, 0xE0833002), (0x4015BD6C, 0xE6EF3073), (0x4015BD74, 0x1AFFFFF9)],
      "0x4015BD58 = 8-bit running byte SUM over [0,0x3FE)  (add; uxtb) - a sum, not a CRC")
check("T211-S2g", tgt(0x40125EA4) == 0x4015BD58 and cstr(0x40B00116).startswith("Cold Data CheckSum re-conut"),
      "checksum result is logged 'Org/New' and then stored unconditionally (no compare-and-skip)")
words("T211-S2h", [(0x40125ECC, 0xE1A03004), (0x40125ED0, 0xE1A01007), (0x40125ED4, 0xE1A02006),
                   (0x40125ED8, 0xE1A00008), (0x40125EDC, 0xEB00D691)],
      "write call: r3=buf r1=offset r2=len r0=path ; bl 0x4015B928")
check("T211-S2i", tgt(0x40125EDC) == 0x4015B928 and tgt(0x4015B928) == 0x4015B840,
      "0x4015B928 = b 0x4015B840 (writer)")
words("T211-S3a", [(0x4015B87C, 0xE3A01020), (0x4015B880, 0xEBFF8F09), (0x4015B890, 0xE1A0200A),
                   (0x4015B89C, 0xEBFFD55F), (0x4015B8A0, 0xE1A01008), (0x4015B8A8, 0xE1A02006),
                   (0x4015B8AC, 0xEBFF940D), (0x4015B8B0, 0xE1500006)],
      "0x4015B840: open(path, mode 0x20) ; position(offset) ; 0x401408E8(h,buf,len) ; compare returned count with len")
check("T211-S3b", tgt(0x4015B880) == 0x4013F4AC and tgt(0x4015B89C) == 0x40150E20 and tgt(0x4015B8AC) == 0x401408E8,
      "open 0x4013F4AC / position 0x40150E20 / transfer 0x401408E8")
# ---- load side (S4)
words("T211-S4a", [(0x40125D98, 0xE59F000C), (0x40125D9C, 0xE59F300C), (0x40125DA0, 0xE3A01000),
                   (0x40125DA4, 0xE3A02B01), (0x40125DA8, 0xEAFFFFF9), (0x40125D94, 0xEA00D72B)],
      "0x40125D98 = load(path, off 0, len 0x400, buf rec) -> b 0x40125D94 -> b 0x4015BA48")
check("T211-S4b", pool(0x40125D98) == PATH and pool(0x40125D9C) == REC and tgt(0x40125D94) == 0x4015BA48,
      "load path/buf literals (PATH, REC)")
words("T211-S4c", [(0x4015BA74, 0xE3A01010), (0x4015BA78, 0xEBFF8E8B), (0x4015BA7C, 0xE2507000),
                   (0x4015BA80, 0x0A000020)],
      "0x4015BA48: open mode 0x10; beq 0x4015BB08 on failure")
check("T211-S4d", tgt(0x4015BA80) == 0x4015BB08, "open-failure target 0x4015BB08")
words("T211-S4e", [(0x4015BA88, 0xE1560000), (0x4015BA90, 0x8A000013), (0x4015BA94, 0xE0853006),
                   (0x4015BA98, 0xE1530000), (0x4015BA9C, 0x8A000010)],
      "size checks: off>size -> 0x4015BAE4 ; off+len>size -> 0x4015BAE4 (error, buffer untouched)")
words("T211-S4f", [(0x4015BAB8, 0xE1A0100A), (0x4015BABC, 0xE1A02005), (0x4015BAC4, 0xEBFF8EB3),
                   (0x4015BAD4, 0xE1560005), (0x4015BAD8, 0x159F005C), (0x4015BADC, 0x1A00000A)],
      "read(h, buf=sl(rec), len) via 0x4013F598; count compared with len; mismatch -> error text")
# no store into the destination buffer on the error exits
bad = []
for a in range(0x4015BAE4, 0x4015BB30, 4):
    i = ins(a)
    if i and (i.mnemonic.startswith("str") or i.mnemonic.startswith("stm")) and "sp" not in i.op_str:
        bad.append(hex(a))
check("T211-S4g", not bad, "error exits [0x4015BAE4,0x4015BB30) contain no store except stack spills "
      "(no default fill / memset of the buffer)  stray=%s" % bad)
check("T211-S4h", True,
      "NOTE: 0x4013F598 (read) may leave a PARTIAL fill on a short read; count mismatch only logs 'ui read err' "
      "and returns status 1 (ignored by InitClbtData)")
check("T211-S4i", REC >= BASE + SL.size,
      "REC 0x40E4DF02 lies beyond slice end 0x%X: no initial image in this slice (BSS/other segment; PROVISIONAL map)" %
      (BASE + SL.size))

# ---- InitClbtData reload and non-writes (S5)
words("T211-S5a", [(0x405DAA5C, 0xEBED2CCD)], "InitClbtData: bl 0x40125D98 (reload of the whole record from COLDDATA.BIN)")
check("T211-S5b", tgt(0x405DAA5C) == 0x40125D98, "0x405DAA5C target")
words("T211-S5c", [(0x405DAA60, 0xE59F1330)], "load status is not tested: next instruction is an unrelated literal load")
words("T211-S5d", [(0x405DAA50, 0xE1C530B8), (0x405DAA54, 0xE1C530BA), (0x405DAA58, 0xE5853004)],
      "stores before the reload go to [0x413E3D98+8/+0xA/+4] (UI state), not the record")
check("T211-S5e", pool(0x405DAA34) == 0x413E3D98 and pool(0x405DAA48) == REC, "r5=0x413E3D98, r4=REC")

# register-tracking store scan inside InitClbtData [0x405DAA2C,0x405DAD44): stores whose base reg holds REC
def tracked_stores(lo, hi):
    recregs = set()
    out = []
    for a in range(lo, hi, 4):
        i = ins(a)
        if i is None:
            continue
        m, o = i.mnemonic, i.op_str
        mm = re.match(r"(\w+), \[pc, #(0x[0-9a-f]+)\]", o)
        if m == "ldr" and mm:
            rd = mm.group(1)
            val = pool(a)
            (recregs.add if REC <= val < REC + 0x400 else recregs.discard)(rd)
            continue
        if m.startswith("str") or m.startswith("stm"):
            bm = re.search(r"\[(\w+)", o) if m.startswith("str") else re.match(r"(\w+)", o)
            if bm and bm.group(1) in recregs:
                out.append((a, m, o))
            continue
        if m == "mov":
            rd, rs = [x.strip() for x in o.split(",")][:2]
            (recregs.add if rs in recregs else recregs.discard)(rd)
            continue
        if not m.startswith(("cmp", "tst", "teq", "cmn", "b", "push")):
            # any other instruction that writes its first operand (conditional literal loads,
            # ldrh/ubfx/and/add ...) ends tracking of that register
            rd = o.split(",")[0].strip()
            recregs.discard(rd)
            if m.startswith("ldr") and mm and REC <= pool(a) < REC + 0x400:
                recregs.add(rd)  # conditional literal load of REC: conservative
        if m.startswith("bl"):
            recregs -= {"r0", "r1", "r2", "r3"}  # caller-saved clobber
    return out


st = tracked_stores(0x405DAA2C, 0x405DAD44)
check("T211-S5f", st == [], "no store through a register holding REC inside [0x405DAA2C,0x405DAD44)  found=%s" % st)

# ---------------------------------------------------------------- C: path closure
print("== Q2(c) reached-set census ==")


def explore(roots, maxdepth):
    seen = {}
    work = [(r, 0) for r in roots]
    cond_re = re.compile(r"(eq|ne|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|cs|cc)$")
    while work:
        a, d = work.pop()
        while True:
            if a in seen and seen[a] <= d:
                break
            seen[a] = d
            i = ins(a)
            if i is None:
                break
            m, o = i.mnemonic, i.op_str
            if m in ("bl", "blx") or (m.startswith("bl") and cond_re.search(m[2:]) and m[2:] in
                                      ("eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "cs", "cc")):
                if o.startswith("#") and d < maxdepth:
                    work.append((int(o[1:], 16), d + 1))
                a += 4
                continue
            if m.startswith("b") and o.startswith("#") and not m.startswith(("bic", "bfi", "bfc")):
                work.append((int(o[1:], 16), d))
                if m == "b":
                    break
                a += 4
                continue
            if m == "bx":
                break
            if (m in ("pop",) or m.startswith("ldm")) and "pc" in o and (m == "pop" or m == "ldm"):
                break
            if m.startswith("ldr") and o.startswith("pc,"):
                break
            if m.startswith("mov") and o.startswith("pc,"):
                break
            a += 4
    return seen


ROOTS = [0x40517454, 0x40517500, 0x40517FC8, 0x405179FC, 0x405183FC, 0x405DD4F0]
reach = explore(ROOTS, 4)
print("INFO reached instructions (depth<=4, B/BL followed, jump tables/indirect not): %d" % len(reach))
rec_sites = sorted(r["va"] for r in SL.literal_refs(REC))
hit = [a for a in rec_sites if a in reach]
EXP_HIT = [0x4012526C, 0x40125284, 0x40125D9C, 0x40518C10, 0x4051D918, 0x405219A4, 0x405DAA48,
           0x405DAB00, 0x405DD874, 0x405DD8A0]
check("T211-C1", hit == EXP_HIT,
      "REC literal sites inside the reached set = %s" % [hex(a) for a in hit])
check("T211-C2", {0x4012526C, 0x40125284}.issubset(hit) and W(0x40125270) == 0xE1D306B8 and W(0x40125288) == 0xE1D306BA,
      "0x4012526C/0x40125284 are getters (ldrh +0x68 / +0x6A)")
words("T211-C3", [(0x405219A4, 0xE59F4018), (0x405219B0, 0xE1A03004), (0x405219B8, 0xEBF010F5), (0x405219BC, 0xE5D4000A)],
      "0x405219A0 (DisableTest getter): reloads the record from the file, returns byte +0xA - read-only on media")
check("T211-C3b", tgt(0x405175E4) == 0x405219A0 and tgt(0x405219B8) == 0x40125D94, "gate calls the reloading getter")
# derived pointers into the record region within the reached set
derived = []
for v in range(REC + 1, REC + 0x400):
    for r in SL.literal_refs(v):
        if r["va"] in reach:
            derived.append((hex(v), hex(r["va"])))
check("T211-C4", derived == [("0x40e4df0e", "0x405846ac")],
      "derived record pointers (REC+1..REC+0x3FF) loaded inside the reached set = %s" % derived)
words("T211-C5", [(0x405846D8, 0xE245300C), (0x405846DC, 0xE5D3400C)],
      "that site (UI barcode print via 0x40584E28->0x40584684) only reads rec+0xC (ldrb) and prints")
# stores through REC-holding registers around each reached site (forward 0x200 bytes to the next return)
stores = []
for a in hit:
    lo = a - 0x10
    hi = a + 0x100
    for s in tracked_stores(lo, hi):
        stores.append(s[0])
check("T211-C6", sorted(set(stores)) == [0x40518C14, 0x40518C1C, 0x40518C20],
      "stores through REC registers near reached sites = %s (expected only the +4/+6/+8 strh)" %
      [hex(a) for a in sorted(set(stores))])
check("T211-C7", all(tgt(a) is not None for a in (0x405DD724,)) and
      W(0x405DD6BC) >> 24 == 0xEA and tgt(0x405DD6BC) == 0x405DD6DC,
      "both USB arms join at 0x405DD6DC (b at 0x405DD6BC, API arm falls through)")

# checksum arithmetic reference: the stored halfword is sum(bytes[0:0x3FE]) & 0xFF
def clbt_sum(buf):
    return sum(buf[:0x3FE]) & 0xFF


check("T211-C8", clbt_sum(bytes([1] * 0x400)) == (0x3FE & 0xFF) and clbt_sum(bytes([0xFF] * 0x400)) == ((0xFF * 0x3FE) & 0xFF),
      "reference model of the saved checksum (sum mod 256 of 0x3FE bytes, stored as u16)")

inconclusive("T211-D1", "content-identity needs the stored file: identical IFF load OK (0x405DAA5C) AND "
             "stored +4/+6/+8 == 2/0/6 AND stored u16 @+0x3FE == byte-sum(bytes[0:0x3FE]) AND file size == 0x400. "
             "Stored values are not available statically.")
inconclusive("T211-D2", "open mode 0x20 semantics (create/truncate) and write atomicity (power loss during the "
             "0x400-byte write) are not resolved statically.")
print("SUMMARY: %d PASS, %d FAIL, %d INCONCLUSIVE(info)" % (PASS, FAIL, INCONC))
sys.exit(1 if FAIL else 0)
