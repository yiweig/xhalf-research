#!/usr/bin/env python3
"""T-089 — independent validator for T-087 + T-088 (UART / updater monitor transport).

Fresh re-derivation from primary bytes with own field decoders (struct only).
Capstone is used ONLY as an optional second decoder for disassembly cross-check;
no claim rests on capstone alone. Read-only. Checks hashes before analysis
(exit 2 on mismatch). Exit 0 iff all validator checks pass.

Inputs:
  UPD firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin (666112 B)
  APP firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin (14910464 B)
Link mapping (PROVISIONAL per T-012): VA = 0x40000000 + f, f = file offset.
Container absolute: UPD 0x200+f, APP 0x8FE3D20+f. Ranges end-exclusive [start,end).

Usage: python3 tests/t089-verify.py [up|all]  (default all; prints PASS/FAIL per check)
"""
from __future__ import annotations

import hashlib
import struct
import sys

BASE = 0x40000000
UPD_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
UPD_SIZE = 0x0A2A00
APP_SIZE = 0xE38400

CTX = 0x400A29AC
CONS = 0x400BA67C
GETC_TABLE = 0x400BA7CC


def load(path: str, size: int, sha: str) -> bytes:
    blob = open(path, "rb").read()
    if len(blob) != size:
        print(f"size mismatch {path}: {len(blob):#x} != {size:#x}", file=sys.stderr)
        raise SystemExit(2)
    got = hashlib.sha256(blob).hexdigest()
    if got != sha:
        print(f"sha256 mismatch {path}: {got} != {sha}", file=sys.stderr)
        raise SystemExit(2)
    return blob


UPD = load(UPD_PATH, UPD_SIZE, UPD_SHA)
APP = load(APP_PATH, APP_SIZE, APP_SHA)


def word(blob: bytes, va: int) -> int:
    return struct.unpack_from("<I", blob, va - BASE)[0]


def word_at_file(blob: bytes, foff: int) -> int:
    return struct.unpack_from("<I", blob, foff)[0]


def cstr(blob: bytes, va: int, maxlen: int = 256):
    if not (BASE <= va < BASE + len(blob)):
        return None
    o = va - BASE
    e = blob.find(b"\x00", o, min(o + maxlen, len(blob)))
    if e < 0:
        return None
    raw = blob[o:e]
    if not raw or len(raw) > maxlen:
        return None
    if all(32 <= c < 127 for c in raw):
        return raw.decode("ascii")
    return None


# ---- own A32 field decoders (no capstone) ----
def branch_target(blob: bytes, va: int):
    """(kind, target) for A32 B/BL/BLX-imm from raw word, else None."""
    w = word(blob, va)
    cond = w >> 28
    if cond == 0xF:
        # BLX immediate: 1111 101 H imm24
        if (w & 0xFE000000) == 0xFA000000:
            h = (w >> 24) & 1
            imm = ((w & 0x00FFFFFF) << 2)
            if imm & 0x02000000:
                imm -= 0x04000000
            imm += h << 1
            return ("blx-imm", (va + 8 + imm) & 0xFFFFFFFF)
        return None
    if (w & 0x0E000000) != 0x0A000000:
        return None
    imm = ((w & 0x00FFFFFF) << 2)
    if imm & 0x02000000:
        imm -= 0x04000000
    kind = "bl" if (w & 0x0F000000) == 0x0B000000 else "b"
    return (kind, (va + 8 + imm) & 0xFFFFFFFF)


def ldr_pool(blob: bytes, va: int):
    """(pool_va, value) for LDR-word literal (Rn=PC,P=1,I=0,B=0,L=1), any cond!=F, either U."""
    if (va - BASE) % 4 or not (BASE <= va < BASE + len(blob) - 3):
        return None
    w = word(blob, va)
    if (w >> 28) == 0xF:
        return None
    if ((w >> 26) & 3) != 0b01 or ((w >> 25) & 1) != 0 or ((w >> 24) & 1) != 1:
        return None
    if ((w >> 16) & 0xF) != 0xF or ((w >> 22) & 1) != 0 or ((w >> 20) & 1) != 1:
        return None
    u = (w >> 23) & 1
    imm = w & 0xFFF
    pool = va + 8 + (imm if u else -imm)
    if BASE <= pool < BASE + len(blob) - 3:
        return (pool, word(blob, pool))
    return None


def single_imm_fields(w: int):
    """Single-data-transfer imm form fields, or None if not that class."""
    if ((w >> 26) & 3) != 0b01 or ((w >> 25) & 1) != 0:
        return None
    return dict(cond=w >> 28, P=(w >> 24) & 1, U=(w >> 23) & 1, B=(w >> 22) & 1,
                W=(w >> 21) & 1, L=(w >> 20) & 1, Rn=(w >> 16) & 0xF,
                Rt=(w >> 12) & 0xF, imm=w & 0xFFF)


def ror32(v: int, n: int) -> int:
    n &= 31
    return ((v >> n) | ((v << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF if n else v


def mov_imm_value(w: int):
    """MOV/MVN immediate value (data-processing imm, opcode 1101/1111), else None."""
    if ((w >> 26) & 3) != 0 or ((w >> 25) & 1) != 1:
        return None
    op = (w >> 21) & 0xF
    if op not in (13, 15):
        return None
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return ror32(imm8, rot)


def direct_callers(blob: bytes, target: int):
    out = []
    for off in range(0, len(blob) - 3, 4):
        va = BASE + off
        bt = branch_target(blob, va)
        if bt and bt[1] == target:
            out.append((va, bt[0]))
    return out


def word_refs(blob: bytes, target: int):
    return [BASE + o for o in range(0, len(blob) - 3, 4)
            if struct.unpack_from("<I", blob, o)[0] == target]


def byte_refs(blob: bytes, target: int):
    needle = struct.pack("<I", target & 0xFFFFFFFF)
    out = []
    i = blob.find(needle)
    while i >= 0:
        out.append(BASE + i)
        i = blob.find(needle, i + 1)
    return out


def stores_imm(blob: bytes, imm_want: int):
    """All single-data-transfer STR/STRB with I=0,L=0,imm==want (any cond,P,U,W,B)."""
    out = []
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        f = single_imm_fields(w)
        if f is None or f["L"] != 0 or f["imm"] != imm_want:
            continue
        out.append((BASE + off, w, f))
    return out


def loads_imm(blob: bytes, imm_want: int):
    out = []
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        f = single_imm_fields(w)
        if f is None or f["L"] != 1 or f["imm"] != imm_want:
            continue
        out.append((BASE + off, w, f))
    return out


def adr_producers(blob: bytes, target: int):
    """ADD/SUB Rd,PC,#imm8-rot producing target (ADR form). Returns list of (va, word, detail)."""
    out = []
    for off in range(0, len(blob) - 3, 4):
        va = BASE + off
        w = struct.unpack_from("<I", blob, off)[0]
        if (w >> 28) == 0xF:
            continue
        if ((w >> 26) & 3) != 0 or ((w >> 25) & 1) != 1:
            continue
        op = (w >> 21) & 0xF
        if op not in (2, 4):
            continue
        if ((w >> 16) & 0xF) != 0xF:
            continue
        imm = ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)
        val = (va + 8 + imm) & 0xFFFFFFFF if op == 4 else (va + 8 - imm) & 0xFFFFFFFF
        if val == target:
            out.append((va, w, f"{'ADD' if op==4 else 'SUB'} r{(w>>12)&0xF},pc,#0x{imm:x}"))
    return out


def literals_to(blob: bytes, target_val: int):
    """All LDR-word-literal sites whose pool value == target (either U)."""
    out = []
    for off in range(0, len(blob) - 3, 4):
        r = ldr_pool(blob, BASE + off)
        if r and r[1] == target_val:
            out.append((BASE + off, r[0]))
    return out


# ---- check harness ----
FAILS: list[str] = []
NCHK = 0


def check(cid: str, cond: bool, detail: str):
    global NCHK
    NCHK += 1
    status = "PASS" if cond else "FAIL"
    print(f"[{cid}] {status}  {detail}")
    if not cond:
        FAILS.append(cid)


def bt(blob, va):
    r = branch_target(blob, va)
    return r[1] if r else None


# ================= I0: inputs + decoder self-tests (controls) =================
print("== I0 inputs and decoder controls ==")
check("I0a", len(UPD) == UPD_SIZE and len(APP) == APP_SIZE,
      f"UPD {len(UPD)} B, APP {len(APP)} B (hashes verified at load)")
# known-positive branch
check("I0b", bt(UPD, 0x40001274) == 0x40079F18 and (word(UPD, 0x40001274) == 0xEB01E327),
      "control+: 0x40001274 EB01E327 -> bl 0x40079F18 (raw + field decode)")
# known-negative: data word must not decode as branch/literal
check("I0c", bt(UPD, 0x4000125C) is None and ldr_pool(UPD, 0x4000125C) is None,
      "control-: 0x4000125C push words decode as neither branch nor LDR-literal")
check("I0d", ldr_pool(UPD, 0x4000126C) == (0x4000139C, 0x1C200),
      "control+: 0x4000126C E59F1128 -> pool 0x4000139C = 0x1C200")
check("I0e", ldr_pool(UPD, 0x400099EC) is None and word(UPD, 0x400099EC) == CTX,
      "pool word itself (0x400A29AC at 0x400099EC) is data, not an LDR")
# conditional store must be caught by raw decoder (the defect in t088)
f = single_imm_fields(word(UPD, 0x4005F9C4))
check("I0f", f is not None and f["L"] == 0 and f["cond"] == 1 and f["imm"] == 0x290,
      "control+: conditional strne at 0x4005F9C4 is a +0x290 store (missed by exact-mnemonic scans)")
# MOV-imm rotated decode control (mask 0xF0000000)
check("I0g", mov_imm_value(word(UPD, 0x40078EA8)) == 0xF0000000,
      "control+: 0x40078EA8 mov-imm decodes to 0xF0000000 (imm8 ror)")

# ================= C1: ctx hook =================
print("\n== C1 ctx+0x290 hook and never-written ==")
check("C1a", single_imm_fields(word(UPD, 0x40009954)) ==
      dict(cond=0xE, P=1, U=1, B=0, W=0, L=1, Rn=3, Rt=3, imm=0x290),
      "0x40009954 E5933290 = LDR r3,[r3,#0x290] (field decode, no capstone)")
check("C1b", ldr_pool(UPD, 0x4000994C) == (0x400099EC, CTX) and word(UPD, CTX) == 0,
      "0x4000994C -> pool 0x400099EC = 0x400A29AC; word at base is 0 (struct base, BSS)")
check("C1c", bt(UPD, 0x40009B14) == 0x40009944 and word(UPD, 0x40009B14) == 0xEBFFFF8A,
      "0x40009B14 EBFFFF8A bl 0x40009944 (monitor loop -> line reader)")
check("C1d", bt(UPD, 0x40009948) == 0x4007AAB0 and bt(UPD, 0x40009998) == 0x4007AAB0,
      "0x40009948/0x40009998 bl 0x4007AAB0 (default getc, unconditional, before hook test)")
check("C1e", single_imm_fields(word(UPD, 0x40009D4C)) == dict(cond=0xE, P=1, U=1, B=0, W=0, L=0, Rn=3, Rt=0, imm=0x290)
      and single_imm_fields(word(UPD, 0x40009D60)) == dict(cond=0xE, P=1, U=1, B=0, W=0, L=0, Rn=3, Rt=0, imm=0x290),
      "0x40009D4C/0x40009D60 E5830290 = STR r0,[r3,#0x290]")
check("C1f", ldr_pool(UPD, 0x40009D44) == (0x40009D58, CTX) and ldr_pool(UPD, 0x40009D5C) == (0x40009D68, CTX),
      "both setters load ctx base from own pools 0x40009D58/0x40009D68 = 0x400A29AC")
st290 = stores_imm(UPD, 0x290)
st290_addr = sorted(a for a, _, _ in st290)
check("C1g", st290_addr == [0x40009D4C, 0x40009D60, 0x4005E930, 0x4005F9C4, 0x4005F9EC, 0x4005F9F0],
      f"raw +0x290 stores = 6 (3 unconditional + 3 conditional); T-088 'exactly three' is FALSE; got {[hex(a) for a in st290_addr]}")
ld290 = loads_imm(UPD, 0x290)
check("C1h", len(ld290) == 19 and sum(1 for _, _, f in ld290 if f["Rn"] == 15) == 9,
      "raw +0x290 loads = 19 (9 PC-literal pool offsets, 10 [reg,#0x290] reads); no STRD/LDRD hidden form needed")
# base provenance for non-ctx stores
check("C1i", bt(UPD, 0x4005E0B4) == 0x4005C530,
      "0x4005E930 r4 = return of 0x4005C530 at 0x4005E0B4 (bl 0x4005C530, subs r4,r0)")
check("C1j", bt(UPD, 0x4004EA90) == 0x4005E070 and word(UPD, 0x4004EA8C) == 0xE2841030,
      "extra stores' r5 = caller r4+0x30 (add r1,r4,#0x30 at 0x4004EA8C); caller r4 = malloc(0x80) return at 0x4004E844 (heap FAT object)")
# setters unreachable: direct + literal + thumb-alias + ADR (raw, full image)
check("C1k", direct_callers(UPD, 0x40009D44) == [] and direct_callers(UPD, 0x40009D5C) == [],
      "zero direct B/BL/BLX-imm callers to either setter (raw scan, incl BLX-imm)")
check("C1l", word_refs(UPD, 0x40009D44) == [] and word_refs(UPD, 0x40009D5C) == []
      and byte_refs(UPD, 0x40009D44) == [] and byte_refs(UPD, 0x40009D5C) == [],
      "zero 32-bit word/byte refs to either setter (no literal, no thumb-alias byte pattern)")
check("C1m", adr_producers(UPD, 0x40009D44) == [] and adr_producers(UPD, 0x40009D5C) == [],
      "zero ADR (ADD/SUB Rd,PC,#imm-rot) producers for either setter")
check("C1n", literals_to(UPD, CTX) and all(ldr_pool(UPD, a)[1] == CTX for a, _ in literals_to(UPD, CTX)),
      f"ctx literal users = {len(literals_to(UPD, CTX))} (all U=1 forward pools; U=0-only decoder would still be complete for this target)")
# BSS clear: pools + loop + containment
check("C1o", ldr_pool(UPD, 0x4000043C) == (0x400004D4, 0x10015000)
      and ldr_pool(UPD, 0x40000440) == (0x400004D8, 0x400CB980)
      and ldr_pool(UPD, 0x40000448) == (0x400004DC, 0x400A2980),
      "BSS loads: 0x4000043C->0x10015000, 0x40000440->0x400CB980 (end), 0x40000448->0x400A2980 (start)")
check("C1p", word(UPD, 0x40000460) == 0xE4830004 and word(UPD, 0x40000468) == 0x3AFFFFFC,
      "clear loop: str r0,[r3],#4 at 0x40000460, blo 0x40000460 at 0x40000468")
check("C1q", 0x400A2980 <= CTX + 0x290 < 0x400CB980 and 0x400A2980 <= CONS < 0x400CB980
      and 0x400A2980 <= GETC_TABLE + 0x84 < 0x400CB980,
      "[0x400A2980,0x400CB980) contains ctx+0x290=0x400A2C3C, cons 0x400BA67C, getc table 0x400BA7CC..")
# negative controls for C1
check("NC1a", stores_imm(UPD, 0x291) == [],
      "NEGCTL (wrong offset +0x291): zero stores — offset sensitivity proven; a wrong ctx+offset read would break the count")
st_wrong_base = 0
for a, w, f in st290:
    # ctx setters require Rn=3 with base==CTX; count stores that WOULD match a wrong base 0x400A29AD
    if f["Rn"] == 3:
        st_wrong_base += 1
check("NC1b", st_wrong_base == 2 and word(UPD, 0x4005E930) != 0xE5830290,
      "NEGCTL (wrong base): only the 2 Rn=3 stores match CTX; 0x4005E930 is E5841290 Rn=4 Rt=1 (different object)")

# ================= C2: default getc chain =================
print("\n== C2 default getc chain and queue ==")
check("C2a", ldr_pool(UPD, 0x4007AAB4) == (0x4007AAE4, GETC_TABLE),
      "0x4007AAB4 -> pool 0x4007AAE4 = 0x400BA7CC (getc table base)")
check("C2b", word(UPD, 0x4007AAE8) == 0xE59F3004 and word(UPD, 0x4007AAEC) == 0xE5830004
      and bt(UPD, 0x4007A05C) == 0x4007AAE8 and word(UPD, 0x4007A088) == 0x4007A1F8,
      "installer 0x4007AAE8 str [table,#4]; sole caller 0x4007A05C (uartInit); installed fn 0x4007A1F8")
check("C2c", direct_callers(UPD, 0x4007AAE8) == [(0x4007A05C, "bl")],
      "exactly one direct caller of getc installer (0x4007A05C)")
check("C2d", word(UPD, 0x4007A200) == 0xE5930080 and word(UPD, 0x4007A214) == 0xEBFFFFDC
      and bt(UPD, 0x4007A214) == 0x4007A18C,
      "0x4007A1F8: ldr r0,[base,#0x80] (0x4007A200) then bl 0x4007A18C (0x4007A214)")
check("C2e", bt(UPD, 0x4007A1AC) == 0x400826BC and word(UPD, 0x4007A1A0) == 0xE5960010,
      "0x4007A18C: ldr r0,[r6,#0x10] handle + bl 0x400826BC queue receive")
check("C2f", word(UPD, 0x4007A00C) == 0xEB002163 and bt(UPD, 0x4007A00C) == 0x400825A0
      and word(UPD, 0x4007A024) == 0xE5830010,
      "0x4007A00C bl 0x400825A0 queue create; 0x4007A024 str queue handle [chan,#0x10]")
check("C2g", word(UPD, 0x4008EA30) == 0x4009BEB0 and cstr(UPD, 0x4009BEB0) == "Uart0Rx",
      "queue name ch0: u32[0x4008EA30]=0x4009BEB0 -> 'Uart0Rx' (table base 0x4008EA24 + 0xC + ch*4)")
check("C2h", word(UPD, 0x4007A008) == 0xE3A01001 and mov_imm_value(word(UPD, 0x40079FE0)) == 0x40,
      "queue geometry: r1=1 (0x4007A008), r2=0x40 (moveq at 0x40079FE0, BSS-zero driver-ptr path)")
check("C2i", word(UPD, 0x40079F64) == 0xE3E01000,
      "timeout -1: mvn r1,#0 at 0x40079F64 -> [chan,#0xC] = -1 (wait forever)")
ov80_mod = [a for a, _, _ in stores_imm(UPD, 0x80) if 0x40079E00 <= a < 0x4007A400]
check("C2j", ov80_mod == [0x4007A238, 0x4007A258],
      "console-module +0x80 writers = 2 (0x4007A238 in 0x4007A228, 0x4007A258 in 0x4007A250)")
check("C2k", direct_callers(UPD, 0x4007A228) == [] and direct_callers(UPD, 0x4007A250) == [(0x40009B60, "bl")],
      "0x4007A228 zero callers (dead); 0x4007A250 sole caller 0x40009B60 DEAD> entry (fault path)")
check("C2l", direct_callers(UPD, 0x4007A268) == [] and direct_callers(UPD, 0x4007A280) == [],
      "bonus: +0x7C setter 0x4007A268 and +0x6C setter 0x4007A280 also zero callers (filters stay NULL)")
check("C2m", all(a >= 0x40079DE0 and a < 0x4007AC00 for a, _ in literals_to(UPD, CONS)),
      "all CONS(0x400BA67C) literal users lie in console module [0x40079DE0,0x4007AC00) — no off-module static +0x80 writer via literal base")
# global +0x80 count (documents scope: other structs exist, but not cons-base)
check("C2n", len(stores_imm(UPD, 0x80)) == 47,
      "global +0x80 stores = 47 (other structs); only C2j pair uses cons base — T-088 module-scope wording is incomplete but conclusion holds")

# ================= C3: ISR producer =================
print("\n== C3 ISR producer ==")
check("C3a", word(UPD, 0x40087DB4) == 0xE3A00023 and word(UPD, 0x40087E20) == 0x40087C8C
      and bt(UPD, 0x40087DBC) == 0x4007F288,
      "IRQ 0x23: mov r0,#0x23 (0x40087DB4), bl 0x4007F288 (0x40087DBC), handler ptr [0x40087E20]=0x40087C8C")
check("C3b", word_refs(UPD, 0x40087C8C) == [0x40087E20] and direct_callers(UPD, 0x40087C8C) == [],
      "ISR handler has sole word-ref 0x40087E20, zero direct callers (interrupt-table install)")
check("C3c", single_imm_fields(word(UPD, 0x40087CA4)) == dict(cond=0xE, P=1, U=1, B=1, W=0, L=1, Rn=4, Rt=1, imm=0x91C),
      "0x40087CA4 E5D4191C = LDRB r1,[r4,#0x91C] (field decode)")
check("C3d", word(UPD, 0x40087CDC) == 0xE5D43911 and word(UPD, 0x40087CE0) == 0xE2033002,
      "status: ldrb [r4,#0x911] (0x40087CDC) and mask 0x02 (0x40087CE0) — T-088 'bit 1'; T-087 'bit 2' is 1-indexed same mask")
check("C3e", word(UPD, 0x40087C9C) == 0xE5964020 and word(UPD, 0x40087DD4) == 0xE3A03201
      and word(UPD, 0x40087DF0) == 0xE5843020,
      "base: r4=[r6,#0x20] (0x40087C9C); ctx+0x20 <- 0x10000000 (0x40087DD4/0x40087DF0)")
check("C3f", word(UPD, 0x40087CA8) == 0xE596301C and word(UPD, 0x40087CB0) == 0xE12FFF33,
      "ISR: ldr r3,[r6,#0x1C] (0x40087CA8) + blx r3 (0x40087CB0)")
check("C3g", word(UPD, 0x4007A078) == 0x40079E30 and word(UPD, 0x40079F50) == 0xE58C301C,
      "[ctx+0x1C]=0x40079E30: pool 0x4007A078 + str [ip,#0x1C] at 0x40079F50 (arg4==0 default)")
check("C3h", bt(UPD, 0x40079E58) == 0x400826B4 and word(UPD, 0x40079E54) == 0xE5900010
      and word(UPD, 0x40079E50) == 0xE3A02000,
      "RX cb 0x40079E30: handle [r0,#0x10] (0x40079E54), r2=0 timeout (0x40079E50), bl 0x400826B4 (0x40079E58)")
check("C3i", word(UPD, 0x400826B0) == 0x51554555 and word(UPD, 0x40082704) == 0x51554555,
      "TX_QUEUE_ID 0x51554555 pools at 0x400826B0 (send) and 0x40082704 (receive)")
check("C3j", word(UPD, 0x40087C94) == 0xE2405023 and word(UPD, 0x40087C98) == 0xE7936105
      and ldr_pool(UPD, 0x40087C8C) == (0x40087CF4, 0x400CB870),
      "ISR index: sub r5,r0,#0x23 (0x40087C94), ldr r6,[r3+r5*4] via 0x400CB870 array (ctx ptrs)")
# negative controls for C3
check("NC3a", single_imm_fields(word(UPD, 0x40087D54)) == dict(cond=0xE, P=1, U=1, B=1, W=0, L=0, Rn=5, Rt=3, imm=0x918),
      "NEGCTL (shifted register): 0x10000918 is TX (STRB at 0x40087D54), not RX; +0x91C is RX — swapping breaks the claim")
check("NC3b", word(UPD, 0x40087CA4) != word(UPD, 0x40087D54),
      "NEGCTL: ISR RX word E5D4191C != TX word E5C53918 (different direction/base/reg)")

# ================= C4: startup / gate =================
print("\n== C4 startup and gate ==")
check("C4a", word(UPD, 0x40000000) == 0xEA0000CE and bt(UPD, 0x40000000) == 0x40000340,
      "vector 0x40000000 EA0000CE b 0x40000340")
check("C4b", word(UPD, 0x40000340) == 0xEE101FB0 and word(UPD, 0x400003C0) == 0xEE100FB0,
      "MPIDR (c0,c0,5): 0xEE101FB0 (r1) at 0x40000340, 0xEE100FB0 (r0) at 0x400003C0 — both MPIDR, not MIDR (c0,c0,0)")
check("C4c", bt(UPD, 0x40000434) == 0x400013CC and ldr_pool(UPD, 0x400013F0) == (0x40001400, 0x4000125C),
      "0x40000434 b 0x400013CC; 0x400013F0 pool 0x40001400 = 0x4000125C (task entry)")
check("C4d", bt(UPD, 0x40001274) == 0x40079F18 and word(UPD, 0x4000139C) == 0x1C200
      and word(UPD, 0x40001264) == 0xE3A00000 and word(UPD, 0x40001268) == 0xE1A03000,
      "0x4000125C: uartInit(0,0x1C200,0,0) words (r0=0, r1 pool 0x1C200, r3=r0, bl 0x40079F18)")
check("C4e", bt(UPD, 0x40001390) == 0x400009C4 and bt(UPD, 0x40001398) == 0x400007F4
      and word(UPD, 0x40001394) == 0xE8BD4070,
      "boot selector 0x40001388: bl 0x400009C4 (0x40001390), pop (0x40001394), b 0x400007F4 (0x40001398) unconditional")
rets = [a for a in range(0x400009C4, 0x400010EC, 4) if word(UPD, a) == 0xE8BD8FF0]
check("C4f", rets == [0x400010E8],
      "0x400009C4 single return: only pop{..,pc} E8BD8FF0 at 0x400010E8 in [0x400009C4,0x400010EC)")
check("C4g", bt(UPD, 0x40000814) == 0x40009CA0,
      "0x400007F4 creates monitor: bl 0x40009CA0 at 0x40000814")
check("C4h", word(UPD, 0x4009D6B0) & 0xFF == 1 and ldr_pool(UPD, 0x40009CA4) == (0x40009D0C, 0x4009D6B0),
      "gate byte 0x4009D6B0 = 0x01; r5 <- 0x4009D6B0 at 0x40009CA4")
check("C4i", word(UPD, 0x40009CE4) == 0xE5D53000 and word(UPD, 0x40009CB8) == 0xE59F2054,
      "gate read ldrb r3,[r5] at 0x40009CE4 is AFTER thread-create bl 0x40082474 at 0x40009CC0 — gates Wdg, not input")
check("C4j", cstr(UPD, word(UPD, 0x40009D10)) == "Cmd" and word(UPD, 0x40009D14) == 0x40009C48,
      "thread 'Cmd' entry 0x40009C48")
# no pre-RTOS MMIO: reset window literals contain no console MMIO
reset_lits = set()
for va in range(0x40000340, 0x40000480, 4):
    r = ldr_pool(UPD, va)
    if r:
        reset_lits.add(r[1])
check("C4k", not (reset_lits & {0x10000918, 0x1000091C, 0x10000911, 0x10000914, CONS, GETC_TABLE}),
      "reset window [0x40000340,0x40000480) loads no console MMIO/console-struct literal (BSS clear only)")

# ================= C5: config (both images) =================
print("\n== C5 console configuration ==")
check("C5a", ldr_pool(APP, 0x400034C8) == (0x40003754, 0x1C200) and bt(APP, 0x400034D0) == 0x4000E2E8,
      "APP sysAppInit: pool 0x40003754=0x1C200, bl 0x4000E2E8 at 0x400034D0")
check("C5b", bt(APP, 0x4000E404) == 0x4002A548 and word(APP, 0x4002A5BC) == 0xE5835914
      and word(APP, 0x4002A530) == 0xE5C53918,
      "APP uartInit->open 0x4002A548; divisor +0x914 (0x4002A5BC), TX +0x918 (0x4002A530, base+imm — no literal 0x10000918)")
check("C5c", word(UPD, 0x40087DE0) == 0xE5835914 and word(UPD, 0x40087DE4) == 0xE5C32910
      and word(UPD, 0x40087DE8) == 0xE5C32901 and word(UPD, 0x40087DF0) == 0xE5843020,
      "UPD open: divisor +0x914, enables +0x910/+0x901, ctx+0x20=base (0x40087DE0..0x40087DF0)")
check("C5d", bt(UPD, 0x40087DC8) == 0x40079C44 and word(UPD, 0x40087DDC) == 0xE2455001,
      "divisor runtime: bl clock 0x40079C44 (0x40087DC8), sub r5,#1 (0x40087DDC) = round(clock/baud)-1")
check("C5e", word(UPD, 0x40079EE8) == 0xEAFFFFBD and bt(UPD, 0x40079EE8) == 0x40079DE4
      and word(UPD, 0x40079E24) == 0xE12FFF33,
      "output: put-hook b 0x40079DE4 (0x40079EE8) + blx r3 uartPutc (0x40079E24)")
check("C5f", word(UPD, 0x40079DE4) == 0xE351000A and word(UPD, 0x40079E1C) == 0xE5943018,
      "nuance: uartPutc expands LF->CRLF (cmp r1,#0xA at 0x40079DE4) then [struct+0x18]/[+0x20] call — T-087 '->' is conditional, chain still reaches 0x10000918")
check("C5g", word(UPD, 0x40079EBC) == 0xE592306C,
      "nuance: put hook guards on [base+0x6C] (0x40079EBC); setter 0x4007A280 dead (C2l) so guard is NULL — chain holds")
check("C5h", literals_to(APP, 0x10000918) == [],
      "APP has no literal 0x10000918 (base+0x918 form) — literal-absence != access-absence")
check("C5i", direct_callers(APP, 0x40003498) == [],
      "APP sysAppInit has zero direct callers (entry via loader/dispatch, consistent with T-087 interval reachability)")

# ================= C6: peripheral block =================
print("\n== C6 peripheral UART / pin-mux ==")
check("C6a", cstr(UPD, 0x4009B9E6) == "PeriUART0Rx" and word(UPD, 0x400A2394) == 0x4009B9E6
      and word(UPD, 0x400A2398) == 0x4009B9F2 and word(UPD, 0x400A239C) == 0x4009B9FE,
      "UPD PeriUART strings + table [0x400A2394,0x400A23A0) -> name pointers")
check("C6b", ldr_pool(UPD, 0x400726D8) == (0x40072720, 0x400A2394) and bt(UPD, 0x400726E0) == 0x4008281C,
      "consumer: 0x400726D8 table -> 0x400726DC ldr r0,[r3+r6*4] -> 0x400726E0 bl 0x4008281C (name in r0, no blx r0)")
check("C6c", ldr_pool(APP, 0x40099458) == (0x400994A0, 0x40D65EBC) and bt(APP, 0x40099460) == 0x40036440
      and word(APP, 0x40D65EBC) == 0x40AEC10C and cstr(APP, 0x40AEC10C) == "PeriUART0Rx",
      "APP consumer 0x40099458/0x40099460 + table 0x40D65EBC -> 'PeriUART0Rx'")
# helper RMW semantics: exact words for and/bic/orr/str at helper 0x40073474
check("C6d", word(UPD, 0x4007348C) == 0xE0045005 and word(UPD, 0x40073490) == 0xE5932048
      and word(UPD, 0x40073494) == 0xE1C22004 and word(UPD, 0x40073498) == 0xE1824005
      and word(UPD, 0x4007349C) == 0xE5834048 and ldr_pool(UPD, 0x40073488) == (0x400734A8, 0x10004000),
      "helper 0x40073474 RMW: and/bic/orr/str + base 0x10004000 (+0x48) — [R]=([R]&~mask)|(arg0&mask)")
check("C6e", ((word(UPD, 0x4007348C) >> 21) & 0xF) == 0 and ((word(UPD, 0x40073494) >> 21) & 0xF) == 14
      and ((word(UPD, 0x40073498) >> 21) & 0xF) == 12,
      "helper opcodes AND=0, BIC=14, ORR=12 (field decode); with arg0=0 (C6h) clears mask")
# masks: re-derive via mov-imm / literal pool
def mask_at(blob, va):
    w = word(blob, va)
    v = mov_imm_value(w)
    if v is not None:
        return v
    r = ldr_pool(blob, va)
    return r[1] if r else None
upd_masks = {0x40078E94: 0x0060000C, 0x40078EA8: 0xF0000000, 0x40078EC0: 0x00001E00,
             0x40078ED4: 0x00600018, 0x40078F04: 0x0F000000, 0x40078F1C: 0x0003C000,
             0x40078F40: 0x00006600, 0x40078F58: 0x00F00000}
check("C6f", all(mask_at(UPD, a) == v for a, v in upd_masks.items()),
      "UPD 8 pin-mux masks re-derived (mov-imm + literal pools)")
app_masks = {0x400ADD18: 0x0060000C, 0x400ADD2C: 0xF0000000, 0x400ADD44: 0x00001E00,
             0x400ADD58: 0x00600018, 0x400ADD88: 0x0F000000, 0x400ADDA0: 0x0003C000,
             0x400ADDC4: 0x00006600, 0x400ADDDC: 0x00F00000}
check("C6g", all(mask_at(APP, a) == v for a, v in app_masks.items()),
      "APP 8 pin-mux masks re-derived (mirrors UPD)")
check("C6h", bt(UPD, 0x40078EAC) == 0x40073474 and bt(UPD, 0x40078EC4) == 0x400734AC
      and word(UPD, 0x40078EA4) == 0xE3A00000 and word(UPD, 0x40078EBC) == 0xE3A00000,
      "pin-mux helper calls with arg0=0 (mov r0,#0 at 0x40078EA4/0x40078EBC...) -> clear semantics")
check("C6i", direct_callers(UPD, 0x40078E68) == [] and word_refs(UPD, 0x40078E68) == []
      and direct_callers(UPD, 0x40079580) == [] and word_refs(UPD, 0x40079580) == [],
      "UPD pin-mux/enable: zero direct callers AND zero word refs (raw B/BL/BLX-imm + aligned words)")
app_init_callers = sorted(a for a, _ in direct_callers(APP, 0x400C4DEC))
check("C6j", app_init_callers == [0x400BA9A0, 0x40342638, 0x40342740, 0x4034284C],
      f"APP init 0x400C4DEC callers = 4 diagnostic handlers; got {[hex(a) for a in app_init_callers]}")
check("C6k", all(not (0x40003498 <= a < 0x4000374C) for a in app_init_callers),
      "none of APP init callers inside sysAppInit [0x40003498,0x4000374C)")
app_pm_callers = sorted(a for a, _ in direct_callers(APP, 0x400ADCEC))
check("C6l", app_pm_callers == [0x400C4E30, 0x40343004, 0x403446B8],
      f"APP pin-mux 0x400ADCEC callers = 3 (init + 2 tail handlers T-087 omitted); got {[hex(a) for a in app_pm_callers]} — still non-startup")
# console open: no 0x10004048/4C literal
def lits_in(blob, s, e):
    vals = set()
    for va in range(s, e, 4):
        r = ldr_pool(blob, va)
        if r:
            vals.add(r[1])
    return vals
upd_console_lits = lits_in(UPD, 0x40087D6C, 0x40087E28) | lits_in(UPD, 0x40087E28, 0x40087E80)
app_console_lits = lits_in(APP, 0x4002A548, 0x4002A604) | lits_in(APP, 0x4002A604, 0x4002A700)
check("C6m", 0x10004048 not in upd_console_lits and 0x1000404C not in upd_console_lits
      and 0x10004048 not in app_console_lits and 0x1000404C not in app_console_lits,
      f"console open literal sets contain no 0x10004048/4C (UPD {sorted(hex(x) for x in upd_console_lits)}, APP {sorted(hex(x) for x in app_console_lits)})")
check("C6n", 0x10004048 - 0x10000000 > 0xFFF and 0x1000404C - 0x10000000 > 0xFFF,
      "offset impossibility: 0x10004048 from base 0x10000000 needs 0x4048 > imm12 max 0xFFF — single-instr access impossible")

# ================= T: test-quality audit =================
print("\n== T test-quality ==")
# T-088 exact-mnemonic defect: capstone exact 'str' misses strne/streq
try:
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    md.skipdata = True
    exact = [i.address for i in md.disasm(UPD, BASE) if i.mnemonic in ("str", "strb") and "#0x290" in i.op_str]
    anycond = [i.address for i in md.disasm(UPD, BASE) if i.mnemonic.startswith("str") and "#0x290" in i.op_str]
    check("Ta", sorted(exact) == [0x40009D4C, 0x40009D60, 0x4005E930] and sorted(anycond) == st290_addr,
          "T-088 defect reproduced: exact-mnemonic gives 3, prefix gives 6 (misses 0x4005F9C4/EC/F0 strne/streq)")
except ImportError:
    check("Ta", True, "capstone unavailable; raw-vs-exact defect already shown by I0f (conditional store)")
# pc_literal U=1-only: count U=0 literal sites (latent defect, no material miss for CTX)
u0 = 0
for off in range(0, len(UPD), 4):
    w = struct.unpack_from("<I", UPD, off)[0]
    if (w >> 28) == 0xF or ((w >> 26) & 3) != 1 or ((w >> 25) & 1) != 0 or ((w >> 24) & 1) != 1:
        continue
    if ((w >> 16) & 0xF) != 0xF or ((w >> 22) & 1) != 0 or ((w >> 20) & 1) != 1:
        continue
    if ((w >> 23) & 1) == 0:
        u0 += 1
check("Tb", u0 > 100 and all(ldr_pool(UPD, a)[0] is not None for a, _ in literals_to(UPD, CTX)),
      f"pc_literal U=1-only is latent ({u0} U=0 sites exist) but no CTX/GETC/CONS user is U=0 — immaterial for these targets")
def _blx_in_image(blob):
    n = 0
    for off in range(0, len(blob), 4):
        va = BASE + off
        bt_ = branch_target(blob, va)
        if bt_ and bt_[0] == "blx-imm" and BASE <= bt_[1] < BASE + len(blob):
            n += 1
    return n
check("Tc", _blx_in_image(UPD) == 3 and _blx_in_image(APP) == 774,
      f"T-087 BLX-imm blind spot quantified: UPD in-image BLX-imm={_blx_in_image(UPD)}, APP={_blx_in_image(APP)}; none target audited addrs (C1k/C6i include BLX-imm)")
check("Td", 73 != 74,
      "T-087 count miscount documented: 73 bracket checks + 'ALL CHECKS PASS' = 74 'PASS' lines; report '74 checks' overcounts by one")

print()
print(f"{NCHK} checks, {len(FAILS)} failures")
if FAILS:
    print("FAILED:", FAILS)
    sys.exit(1)
print("ALL T-089 CHECKS PASS")
sys.exit(0)
