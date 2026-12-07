#!/usr/bin/env python3
"""T-347: independent validation of T-346 plan sections 3/4/5 vs APP bytes + tool source.

Read-only, deterministic, fail-closed on slice/tool hashes. Own A32 field decoder;
capstone only as second decoder for cross-check. No analyst script imported
(xhalf used only for hash-pinned slice load).
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "analysis"))
import xhalf  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # noqa: E402

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
TOOL_SHA = "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3"
PLAN_SHA = "5eea3867b2bf73f25f8526d98e55df4086c3acd6cce30c2b9f51fa6ad26d16d5"
VA_BASE = 0x40000000

fails = []
npass = 0


def check(ok, msg):
    global npass
    if ok:
        npass += 1
        print(f"PASS: {msg}")
    else:
        fails.append(msg)
        print(f"FAIL: {msg}")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


for path, expect, label in [
    (ROOT / "research/plans/2026-12-07-t346-lever-review-readonly-round.md", PLAN_SHA, "plan"),
    (ROOT / "tools/h12/sidc-payload.py", TOOL_SHA, "tool"),
]:
    got = sha256_file(path)
    check(got == expect, f"{label} sha256 {got[:12]}... == sealed {expect[:12]}...")
    if got != expect:
        print(f"  expected {expect}\n  got      {got}")
        raise SystemExit(2)

sl = xhalf.load_slice("app")
check(sl.sha256 == APP_SHA, f"APP slice sha256 {sl.sha256[:12]}... == {APP_SHA[:12]}...")
_blob = sl.read(0, sl.size)


def word(va: int) -> int:
    return struct.unpack_from("<I", _blob, sl.va_to_off(va))[0]


def pool(va: int) -> int:
    return word(va)


def rol32(v, r):
    r %= 32
    return ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF if r else v & 0xFFFFFFFF


def imm_rot(w):
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return rol32(imm8, 32 - rot) if rot else imm8


def ldr_literal_pool_va(w, va):
    """Pool VA if w is LDR-literal (bits27-26=01, I=bit25=0, L=bit20=1, Rn=15)."""
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) != 0 or ((w >> 20) & 1) != 1:
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm12 = w & 0xFFF
    return va + 8 + (imm12 if (w >> 23) & 1 else -imm12)


def ldrstr_imm(w):
    """Single data transfer immediate form (bits27-26=01, I=bit25=0)."""
    if ((w >> 26) & 3) != 1 or ((w >> 25) & 1) != 0:
        return None
    return {
        "L": (w >> 20) & 1, "B": (w >> 22) & 1, "P": (w >> 24) & 1,
        "U": (w >> 23) & 1, "W": (w >> 21) & 1,
        "Rn": (w >> 16) & 0xF, "Rd": (w >> 12) & 0xF, "imm12": w & 0xFFF,
    }


def halfword(w):
    """Extra load/store halfword immediate (bits27-25=000, S=0,H=1)."""
    if ((w >> 25) & 7) != 0:
        return None
    if ((w >> 7) & 1) != 1 or ((w >> 4) & 1) != 1 or ((w >> 5) & 1) != 1:
        return None
    imm = (((w >> 8) & 0xF) << 4) | (w & 0xF)
    return {"L": (w >> 20) & 1, "P": (w >> 24) & 1, "U": (w >> 23) & 1,
            "I": (w >> 22) & 1, "W": (w >> 21) & 1, "Rn": (w >> 16) & 0xF,
            "Rd": (w >> 12) & 0xF, "imm": imm}


def movw_imm(w):
    if (w & 0x0FF00000) == 0x03000000:
        return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    return None


def cmp_imm(w):
    if ((w >> 25) & 7) != 1 or ((w >> 21) & 0xF) != 0xA or ((w >> 20) & 1) != 1:
        return None
    if ((w >> 12) & 0xF) != 0:
        return None
    return imm_rot(w)


md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
md.detail = False


def cap(va, w):
    ins = list(md.disasm(struct.pack("<I", w), va))
    return f"{ins[0].mnemonic} {ins[0].op_str}" if ins else "??"


def expect_word(va, expect, label):
    got = word(va)
    check(got == expect, f"{label} @{va:#x} word == {expect:#010x} (got {got:#010x}; {cap(va, got)})")
    return got


print("== S3 item 1a: OSD layer byte base 0x40D7BCE0 ==")
w = expect_word(0x401FF9D4, 0xE59F3004, "FUN_401FF9D4 ldr")
check(ldr_literal_pool_va(w, 0x401FF9D4) == 0x401FF9E0,
      f"ldr pool VA == 0x401FF9E0 (got {ldr_literal_pool_va(w, 0x401FF9D4)!r})")
check(pool(0x401FF9E0) == 0x40D7BCE0, f"pool word == 0x40D7BCE0 (got {pool(0x401FF9E0):#x})")
w2 = expect_word(0x401FF9D8, 0xE5C30014, "strb [r3,#0x14]")
check(ldrstr_imm(w2) is not None and ldrstr_imm(w2)["imm12"] == 0x14
      and ldrstr_imm(w2)["Rn"] == 3 and ldrstr_imm(w2)["B"] == 1,
      f"strb offset 0x14 Rn=r3 B=1 (got {ldrstr_imm(w2)})")
check(0x40D7BCE0 + 0x14 == 0x40D7BCF4, "0x40D7BCE0+0x14 == 0x40D7BCF4")
check(cap(0x401FF9D4, w).startswith("ldr"), "capstone agrees ldr")
check(cap(0x401FF9D8, w2).startswith("strb"), "capstone agrees strb")

print("== S3 item 2: still slot 0x40E0F51C via pool @0x4055E2EC ==")
w = expect_word(0x4055D89C, 0xE59F6A48, "FUN_4055D75C ldr r6")
check(ldr_literal_pool_va(w, 0x4055D89C) == 0x4055E2EC,
      f"pool VA == 0x4055E2EC (got {ldr_literal_pool_va(w, 0x4055D89C)!r})")
check(pool(0x4055E2EC) == 0x40E0F51C, f"pool word == 0x40E0F51C (got {pool(0x4055E2EC):#x})")
w = expect_word(0x4055D8A4, 0xE5963000, "ldr r3,[r6]")
d = ldrstr_imm(w)
check(d is not None and d["Rn"] == 6 and d["Rd"] == 3 and d["imm12"] == 0, f"ldr r3,[r6] (got {d})")
w = expect_word(0x4055D8AC, 0xE1E380B6, "strh zero [+6] (T-345 corrected)")
h = halfword(w)
check(h is not None and h["L"] == 0 and h["imm"] == 6, f"strh offset 6 (got {h})")
w = expect_word(0x4055D8CC, 0xE1E385BE, "strh zero [+0x5E]")
h = halfword(w)
check(h is not None and h["L"] == 0 and h["imm"] == 0x5E, f"strh offset 0x5E (got {h})")
w = expect_word(0x4055D8D4, 0xE3012401, "movw r2,#0x1401")
check(movw_imm(w) == 0x1401, f"movw imm == 0x1401 (got {movw_imm(w)!r})")
w = expect_word(0x4055D8EC, 0xE5C6805C, "strb [r6,#0x5C]")
d = ldrstr_imm(w)
check(d is not None and d["imm12"] == 0x5C, f"strb offset 0x5C (got {d})")

print("== S3 items 2/3a: display slot 0x40E0F514, [r3,#8] ==")
w = expect_word(0x40561F70, 0xE59F3250, "FUN_40561F64 ldr r3")
check(ldr_literal_pool_va(w, 0x40561F70) == 0x405621C8,
      f"pool VA == 0x405621C8 (got {ldr_literal_pool_va(w, 0x40561F70)!r})")
check(pool(0x405621C8) == 0x40E0F514, f"pool word == 0x40E0F514 (got {pool(0x405621C8):#x})")
w = expect_word(0x40561F74, 0xE5932008, "ldr r2,[r3,#8]")
d = ldrstr_imm(w)
check(d is not None and d["imm12"] == 8 and d["Rn"] == 3, f"offset 8 (got {d})")
check(0x40E0F514 + 8 == 0x40E0F51C, "0x40E0F514+8 == 0x40E0F51C")
check(0x40E0F520 != 0x40E0F51C and 0x40E0F520 == 0x40E0F51C + 4,
      "dump slot 0x40E0F520 distinct (+4)")

print("== S3 item 4: dump slot 0x40E0F520 via pool @0x4068388C ==")
check(pool(0x4068388C) == 0x40E0F520, f"pool word == 0x40E0F520 (got {pool(0x4068388C):#x})")
found = []
for off in range(0, len(_blob) - 4, 4):
    ww = struct.unpack_from("<I", _blob, off)[0]
    va = VA_BASE + off
    if ldr_literal_pool_va(ww, va) == 0x4068388C:
        found.append(va)
check(found == [0x4068303C],
      f"sole LDR-literal loader of pool 0x4068388C is @0x4068303C (got {[hex(x) for x in found]})")
w = expect_word(0x4068342C, 0xE5D3105C, "dump ldrb [+0x5C]")
check(ldrstr_imm(w) is not None and ldrstr_imm(w)["imm12"] == 0x5C, f"offset 0x5C (got {ldrstr_imm(w)})")
w = expect_word(0x4068343C, 0xE1D315BE, "dump ldrh [+0x5E]")
h = halfword(w)
check(h is not None and h["imm"] == 0x5E and h["L"] == 1, f"ldrh offset 0x5E (got {h})")
check(pool(0x406839A8) == 0x40E0F514, f"dump second pool == 0x40E0F514 (got {pool(0x406839A8):#x})")

print("== S3 item 5: psViewEffect 0x40D65418 via 0x4022AADC, +7 ==")
w = expect_word(0x4022A5A8, 0xE59F552C, "FilmFilter ldr r5")
check(ldr_literal_pool_va(w, 0x4022A5A8) == 0x4022AADC,
      f"pool VA == 0x4022AADC (got {ldr_literal_pool_va(w, 0x4022A5A8)!r})")
check(pool(0x4022AADC) == 0x40D65418, f"pool word == 0x40D65418 (got {pool(0x4022AADC):#x})")
w = expect_word(0x4022A6E4, 0xE5D31007, "log ldrb [r3,#7]")
check(ldrstr_imm(w) is not None and ldrstr_imm(w)["imm12"] == 7, f"offset 7 log (got {ldrstr_imm(w)})")
w = expect_word(0x4022A6F4, 0xE5D33007, "map ldrb [r3,#7]")
check(ldrstr_imm(w) is not None and ldrstr_imm(w)["imm12"] == 7, f"offset 7 map (got {ldrstr_imm(w)})")

print("== S3/S2 field offsets in FUN_40561F64 ==")
w = expect_word(0x40561F78, 0xE5D23048, "ldrb [+0x48]")
check(ldrstr_imm(w) is not None and ldrstr_imm(w)["imm12"] == 0x48, f"offset 0x48 (got {ldrstr_imm(w)})")
w = expect_word(0x40561F8C, 0xE1D230B6, "ldrh [+6]")
h = halfword(w)
check(h is not None and h["imm"] == 6 and h["L"] == 1, f"offset 6 (got {h})")
w = expect_word(0x40562048, 0xE592304C, "ldr [+0x4C]")
d = ldrstr_imm(w)
check(d is not None and d["imm12"] == 0x4C, f"offset 0x4C (got {d})")
w = expect_word(0x40561FF0, 0xE1D235BE, "ldrh [+0x5E]")
h = halfword(w)
check(h is not None and h["imm"] == 0x5E, f"offset 0x5E (got {h})")
w = expect_word(0x40561F64, 0xE5D031A0, "entry ldrb [r1,#0x1A0]")
d = ldrstr_imm(w)
check(d is not None and d["imm12"] == 0x1A0 and d["Rn"] == 0, f"entry 0x1A0 Rn=r0 (got {d})")
w = expect_word(0x40561F68, 0xE3530029, "cmp #0x29")
check(cmp_imm(w) == 0x29, f"cmp imm == 0x29 (got {cmp_imm(w)!r})")
w = expect_word(0x40561F6C, 0x112FFF1E, "bxne lr")
check((w & 0x0FFFFFFF) == 0x012FFF1E, f"bxne lr encoding (got {w:#x})")
w = expect_word(0x405621C0, 0xE5C031A0, "store strb [r1,#0x1A0]")
d = ldrstr_imm(w)
check(d is not None and d["imm12"] == 0x1A0, f"store 0x1A0 (got {d})")
hits5c = []
for va in range(0x40561F64, 0x405621C8, 4):
    ww = word(va)
    dd = ldrstr_imm(ww)
    if dd is not None and dd["imm12"] == 0x5C:
        hits5c.append(va)
    hh = halfword(ww)
    if hh is not None and hh["imm"] == 0x5C:
        hits5c.append(va)
check(hits5c == [], f"no +0x5C in FUN_40561F64 (got {[hex(x) for x in hits5c]})")
for va, imm, label in [(0x40561FF4, 0x120, "0x120->2"), (0x40562000, 0x200, "0x200->1"),
                       (0x4056200C, 0x600, "0x600->3"), (0x40562018, 0x700, "0x700->7"),
                       (0x40562024, 0x800, "0x800->5"), (0x40562030, 0xA00, "0xA00->6"),
                       (0x4056203C, 0xB00, "0xB00->4")]:
    got = cmp_imm(word(va))
    check(got == imm, f"cmp {label} @{va:#x} == {imm:#x} (got {got!r})")
w = word(0x40561FE4)
check(cmp_imm(w) == 0x8000, f"cmp 0x8000 @{0x40561FE4:#x} ({cap(0x40561FE4, w)})")

print("== FSIM table 0x40B957C0 ==")
entries = [pool(0x40B957C0 + 4 * i) for i in range(14)]
check(len(set(entries)) == 14, f"14 distinct entries (got {len(set(entries))})")
names = []
for p in entries:
    off = sl.va_to_off(p)
    s = _blob[off:off + 48].split(b"\x00")[0].decode("ascii", "replace")
    names.append(s)
check("FIC\\FSIM\\PRO.PNG" in names[0], f"[0] Provia ({names[0]})")
check("FIC\\FSIM\\CNEG.PNG" in names[7], f"[7] CNEG ({names[7]})")
check(all("FIC\\FSIM\\" in s for s in names), "all 14 are FIC\\FSIM\\*.PNG")

print("== mutants (address/base) ==")
for va, want_pool, want_val in [(0x401FF9D4, 0x401FF9E0, 0x40D7BCE0),
                                (0x4055D89C, 0x4055E2EC, 0x40E0F51C),
                                (0x40561F70, 0x405621C8, 0x40E0F514),
                                (0x4022A5A8, 0x4022AADC, 0x40D65418)]:
    w = word(va)
    good = ldr_literal_pool_va(w, va) == want_pool and pool(want_pool) == want_val
    bad_pool = ldr_literal_pool_va(w, va) + 4
    bad = not (bad_pool == want_pool and pool(bad_pool) == want_val)
    check(good and bad,
          f"pool mutant @{va:#x}: +4 breaks check (good={good}, fails={bad})")
w6 = word(0x40561F8C)
mut = w6 ^ 0x1
check(halfword(w6)["imm"] == 6 and halfword(mut)["imm"] == 7,
      f"offset mutant [r2,#6]->[r2,#7] ({w6:#x}->{mut:#x})")

print(f"\nAPP/S3 checks: {npass} pass, {len(fails)} fail")
if fails:
    for f in fails:
        print("FAIL:", f)
    raise SystemExit(1)
print("APP-OK")
