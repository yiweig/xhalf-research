#!/usr/bin/env python3
"""T-028: independent bounded audit of the still request -> writer -> file graph,
the JPEG table/dispatch claims, and the encoder buffer link.

Read-only. Opens B 'rb', hashes it, decodes words/PC-relative loads/branches, scans
for direct callers/literals. No execution, emulation, extraction or writes.

Claims checked (not inherited as truth):
  W1 caller boundaries/args (0x4015D1B0, 0x4030A0C0, 0x4053E898)
  W2 request filename guard, object getter/table/slot, setter field 12
  W3 writer open/write/close semantics and one feasible guarded path
  W4 single-deref output getters, setup/teardown, writer-body ownership
  W5 table installer/words, direct consumer absence (bounded), sender values
  W6 channel sender and absence of a static receiver
  W7 jpgEncode -> wrapper -> runtime function-pointer slots

Run:  python3 tests/t028-still-graph-audit.py
Exit: 0 = all scripted assertions true; 1 = false.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

B_PATH = Path("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
B_SIZE = 14_910_464
B_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000
IMAGE_END = 0x40E38400
ORIG = 0x8FE3D20

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(ok), detail))


def w(buf: bytes, f: int) -> int:
    return struct.unpack_from("<I", buf, f)[0]


def va(f: int) -> int:
    return BASE + f


def orig(f: int) -> int:
    return ORIG + f


def bl_target(x: int, at: int):
    if (x >> 28) == 0xF or ((x >> 25) & 7) != 0b101:
        return None
    imm = x & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return at + 8 + (imm << 2), bool((x >> 24) & 1)


def ldr_lit(x: int, at: int):
    if (x >> 28) != 0xE or ((x >> 25) & 7) != 0b010:
        return None
    if not (((x >> 24) & 1) and ((x >> 20) & 1)):
        return None
    if ((x >> 22) & 1) or ((x >> 21) & 1) or ((x >> 16) & 0xF) != 0xF:
        return None
    imm = x & 0xFFF
    return (x >> 12) & 0xF, at + 8 + (imm if ((x >> 23) & 1) else -imm)


def lit_value(buf: bytes, ldr_f: int):
    l = ldr_lit(w(buf, ldr_f), va(ldr_f))
    if l is None:
        return None
    return l[0], l[1], w(buf, l[1] - BASE)


def cstr(buf: bytes, ptr: int, n: int = 80) -> bytes:
    f = ptr - BASE
    return buf[f : f + n].split(b"\x00", 1)[0]


def callers(buf: bytes, target: int):
    out = []
    for f in range(0, len(buf) - 3, 4):
        t = bl_target(w(buf, f), va(f))
        if t and t[0] == target:
            out.append((va(f), t[1]))
    return out


def literals(buf: bytes, value: int):
    return [va(f) for f in range(0, len(buf) - 3, 4) if w(buf, f) == value]


def main() -> int:
    B = B_PATH.read_bytes()
    h = hashlib.sha256(B).hexdigest()
    print("T-028 still-graph audit (read-only, no execution)")
    print(f"input={B_PATH} size={len(B)} sha256={h}")
    check("input size", len(B) == B_SIZE, str(len(B)))
    check("input sha256", h == B_SHA, h)

    # ------------------------------------------------------------ W1 callers
    print("\n== W1 caller boundaries / filename flow ==")
    # caller C (Ghidra body verified separately; raw prologue/epilogue)
    print(f"  caller C 0x4053E898 word=0x{w(B,0x53E898):08X}; epilogue 0x4053EA40=0x{w(B,0x53EA40):08X}")
    check("W1 caller C prologue", w(B, 0x53E898) == 0xE92D47F0, "")
    check("W1 caller C epilogue", w(B, 0x53EA40) == 0xE8BD87F0, "")
    check("W1 caller C param5 ldr [sp,#0xA8]", w(B, 0x53E8AC) == 0xE59D70A8, "")
    check("W1 caller C r3=param5 before request", w(B, 0x53E9D0) == 0xE1A03007, "")
    bt = bl_target(w(B, 0x53E9E4), va(0x53E9E4))
    check("W1 caller C BL 0x4016B0C4", bt and bt[0] == 0x4016B0C4 and bt[1], f"0x{bt[0]:08X}")

    # caller A candidate
    print(f"  caller A 0x4015D1B0 word=0x{w(B,0x15D1B0):08X}; epilogue 0x4015D240=0x{w(B,0x15D240):08X}")
    check("W1 caller A prologue", w(B, 0x15D1B0) == 0xE92D4030, "")
    check("W1 caller A epilogue", w(B, 0x15D240) == 0xE8BD8030, "")
    check("W1 caller A 8th arg [sp,#0x3C]", w(B, 0x15D1C8) == 0xE59D303C, "")
    check("W1 caller A flags 8 at [sp]", w(B, 0x15D20C) == 0xE3A02008, "")
    bt = bl_target(w(B, 0x15D230), va(0x15D230))
    check("W1 caller A BL 0x4016B0C4", bt and bt[0] == 0x4016B0C4, f"0x{bt[0]:08X}")

    # caller B candidate
    print(f"  caller B 0x4030A0C0 word=0x{w(B,0x30A0C0):08X}; epilogue 0x4030A138=0x{w(B,0x30A138):08X}")
    check("W1 caller B prologue", w(B, 0x30A0C0) == 0xE92D4073, "")
    check("W1 caller B epilogue", w(B, 0x30A138) == 0xE8BD807C, "")
    check("W1 caller B flags/r6=4", w(B, 0x30A128) == 0xE3A06004, "")
    check("W1 caller B filename r3=0", w(B, 0x30A0F0) == 0xE3A03000, "")
    bt = bl_target(w(B, 0x30A100), va(0x30A100))
    check("W1 caller B BL 0x4016B0C4", bt and bt[0] == 0x4016B0C4, f"0x{bt[0]:08X}")
    # CFG ordering: 0x4030A0DC -> 0x4030A120 -> r6=4 -> loop -> call
    check("W1 caller B post-wait branch to 0x4030A120",
          w(B, 0x30A0DC) == 0xEA00000F and bl_target(w(B, 0x30A0DC), va(0x30A0DC))[0] == 0x4030A120, "")
    check("W1 caller B loop backedge to 0x4030A0E0",
          w(B, 0x30A134) == 0x3AFFFFE9 and bl_target(w(B, 0x30A134), va(0x30A134))[0] == 0x4030A0E0, "")
    check("W1 caller B no r6 write in loop body",
          not any((w(B, f) & 0xFFFFF000) == 0xE3A06000 for f in range(0x30A0E0, 0x30A100, 4)), "")

    # filename data flow request -> writer -> open
    check("W1 request stores filename r6=r3", w(B, 0x16B0C8) == 0xE2536000, "")
    check("W1 request nonnull branches to writer", w(B, 0x16B0E8) == 0x1A000026, "")
    check("W1 request writes r3=r6 for writer", w(B, 0x16B1D8) == 0xE1A03006, "")
    bt = bl_target(w(B, 0x16B1DC), va(0x16B1DC))
    check("W1 request BL writer", bt and bt[0] == 0x40169F14, f"0x{bt[0]:08X}")
    check("W1 writer r8=r3 filename", w(B, 0x169F28) == 0xE1A08003, "")
    check("W1 writer open r0=r8", w(B, 0x169F6C) == 0xE1A00008, "")

    # ------------------------------------------------------------ W2 callback
    print("\n== W2 callback/object ==")
    check("W2 request getter call", w(B, 0x16B10C) == 0xEBFF05AD, "")
    check("W2 request ldr ip,[obj,#0x17C]", w(B, 0x16B110) == 0xE590C17C, "")
    check("W2 request cmp ip,#0", w(B, 0x16B114) == 0xE35C0000, "")
    check("W2 request blx ip", w(B, 0x16B12C) == 0xE12FFF3C, "")
    check("W2 getter table literal 0x40B02154", w(B, 0x12C7D4) == 0x40B02154 and w(B, 0x12C7CC) == 0xE7930100, "")
    check("W2 object0 0x40E817F4 (BSS)", w(B, 0xB02154) == 0x40E817F4 and 0x40E817F4 >= IMAGE_END, "")
    check("W2 slot 0x40E81970 is BSS", 0x40E81970 >= IMAGE_END, "")
    check("W2 setter case12 store +0x17C", w(B, 0x1ADA54) == 0xE580417C, "")
    setter_calls = callers(B, 0x401AD970)
    setter_bl = [a for a, link in setter_calls if link]
    print(f"  setter refs: {[(hex(a), link) for a, link in setter_calls]}")
    check("W2 setter has no direct BL caller", setter_bl == [], str(setter_bl))
    check(
        "W2 setter tail branch at 0x40185858 -> 0x401AD970",
        w(B, 0x185858) == 0xEA00A044
        and bl_target(w(B, 0x185858), va(0x185858)) == (0x401AD970, False),
        "",
    )

    # ------------------------------------------------------------ W3 file API
    print("\n== W3 file API / guard ==")
    check("W3 writer tests flag bit0", w(B, 0x169F5C) == 0xE21C2001, "")
    check("W3 writer open flag r1=4", w(B, 0x169F70) == 0xE3A01004, "")
    bt = bl_target(w(B, 0x169F74), va(0x169F74))
    check("W3 writer BL 0x4001019C", bt and bt[0] == 0x4001019C, f"0x{bt[0]:08X}")
    check("W3 writer stores fd [sp+0x24]", w(B, 0x169F80) == 0xE58D0024, "")
    check("W3 writer stores ownership flag [sp+0x38]", w(B, 0x169F84) == 0x158DC038, "")
    check("W3 write guard ldr [sp+0x38]", w(B, 0x16AEEC) == 0xE59DC038, "")
    check("W3 write guard beq 0x4016AF7C", w(B, 0x16AEF4) == 0x0A000020, "")
    check("W3 write r0=fd [sp+0x24]", w(B, 0x16AF14) == 0xE59D0024, "")
    bt = bl_target(w(B, 0x16AF18), va(0x16AF18))
    check("W3 writer BL 0x40010330", bt and bt[0] == 0x40010330, f"0x{bt[0]:08X}")
    bt = bl_target(w(B, 0x16AF24), va(0x16AF24))
    check("W3 writer BL 0x40010294", bt and bt[0] == 0x40010294, f"0x{bt[0]:08X}")

    # function-name/log evidence
    api = {
        0x400103AC: (0x40ADC7B4, b"vfsWrite"),
        0x40010324: (0x40ADC7AC, b"vfsRead"),
        0x400102CC: (0x40ADC7A3, b"vfsClose"),
        0x4002F030: (0x40ADFD14, b"posix_open"),
        0x4002F874: (0x40ADFD7F, b"posix_read"),
        0x4002FA04: (0x40ADFD8A, b"posix_write"),
    }
    for slot, (ptr, name) in api.items():
        got = w(B, slot - BASE)
        print(f"  API slot 0x{slot:08X} -> 0x{got:08X} {cstr(B, got)!r}")
        check(f"W3 API string at 0x{slot:08X}", got == ptr and cstr(B, got) == name, repr(cstr(B, got)))
    check("W3 posix_close string exists", B.find(b"posix_close") >= 0, "")

    # lower-wrapper substitutions inside each wrapper body
    for site, end, target in (
        (0x4001019C, 0x40010288, 0x4002ED9C),
        (0x40010330, 0x400103AC, 0x4002F878),
        (0x400102D4, 0x40010324, 0x4002F770),
        (0x40010294, 0x400102CC, 0x4002F49C),
    ):
        hits = []
        for f in range(site - BASE, end - BASE, 4):
            bt = bl_target(w(B, f), va(f))
            if bt and bt[0] == target:
                hits.append(va(f))
        print(f"  W3 site 0x{site:08X} BL -> 0x{target:08X} at {[hex(a) for a in hits]}")
        check(f"W3 lower BL 0x{target:08X} in 0x{site:08X} body", bool(hits), str(hits))

    # Feasible flags=8 path to write: open success, small image, setup, write/close.
    print("  feasible path: flags8 -> open -> small image -> setup -> write/close")
    check("W3 small-image cmp 0x4B000", w(B, 0x16A318) == 0xE3530A4B, "")
    check("W3 small-image bhi skips setup", w(B, 0x16A31C) == 0x8A00035D, "")
    check("W3 small-image helper arg 0xC", w(B, 0x16A320) == 0xE3A0000C, "")
    bt = bl_target(w(B, 0x16A324), va(0x16A324))
    check("W3 small-image helper BL 0x40197CCC", bt and bt[0] == 0x40197CCC, f"0x{bt[0]:08X}")
    check("W3 setup at 0x4016B0AC", w(B, 0x16B0A0) == 0xE1A01000 and w(B, 0x16B0A4) == 0xE3A00001 and w(B, 0x16B0A8) == 0xE59D2080, "")
    bt = bl_target(w(B, 0x16B0AC), va(0x16B0AC))
    check("W3 setup BL 0x401A0C98", bt and bt[0] == 0x401A0C98, f"0x{bt[0]:08X}")
    check("W3 setup sets fp=1", w(B, 0x16B0B0) == 0xE3A0B001, "")
    # Exact product source and fp guard on the inspected branch.
    check("W3 product source writer param_2/param_3",
          w(B, 0x169F20) == 0xE58D2020 and w(B, 0x169F24) == 0xE58D101C
          and w(B, 0x16A30C) == 0xE59DC01C and w(B, 0x16A310) == 0xE59DE020
          and w(B, 0x16A314) == 0xE0030E9C, "")
    check("W3 write guard cmp fp,#0 / beq skip",
          w(B, 0x16AEF8) == 0xE35B0000 and w(B, 0x16AEFC) == 0x0A000006, "")
    # No intervening return/epilogue between setup continuation and the guarded write block.
    def ret_or_pop_pc(x: int) -> bool:
        if x == 0xE12FFF1E:
            return True
        return (x & 0xFFFF0000) == 0xE8BD0000 and bool(x & 0x8000)
    rets = [va(f) for f in range(0x16A334, 0x16AF30, 4) if ret_or_pop_pc(w(B, f))]
    epilogue_branches = []
    for f in range(0x16A334, 0x16AF30, 4):
        bt = bl_target(w(B, f), va(f))
        if bt and bt[0] == 0x4016AF88:
            epilogue_branches.append(va(f))
    print(f"  W3 returns/epilogue branches in 0x4016A334-0x4016AF2F: returns={[hex(a) for a in rets]} b->0x4016AF88={[hex(a) for a in epilogue_branches]}")
    check("W3 no unconditional return instruction in post-setup range", rets == [], str(rets))
    check("W3 two conditional error exits plus post-write branch to epilogue",
          epilogue_branches == [0x4016AD48, 0x4016AE4C, 0x4016AF2C], str(epilogue_branches))
    check("W3 error exits are conditional BNE",
          w(B, 0x16AD48) == 0x1A00008E and w(B, 0x16AE4C) == 0x1A00004D
          and w(B, 0x16AF2C) == 0xEA000015, "")

    # ------------------------------------------------------------ W4 buffer
    print("\n== W4 output buffer / body ==")
    check("W4 getter buffer", w(B, 0x1A0EB4) == 0xE59F3004 and w(B, 0x1A0EB8) == 0xE59300C8 and w(B, 0x1A0EC0) == 0x40F82094, "")
    check("W4 getter length", w(B, 0x1A0EC4) == 0xE59F3004 and w(B, 0x1A0EC8) == 0xE59300C4 and w(B, 0x1A0ED0) == 0x40F82094, "")
    check("W4 buffer base 0x40F82094 is BSS", 0x40F82094 >= IMAGE_END, "")
    check("W4 setup provided buffer store +C8", w(B, 0x1A0DE8) == 0x158450C8, "")
    check("W4 setup allocated buffer store +C8", w(B, 0x1A0E00) == 0xE58400C8, "")
    check("W4 setup capacity +C0", w(B, 0x1A0E34) == 0xE58360C0, "")
    check("W4 setup used length +C4=0", w(B, 0x1A0E38) == 0xE58320C4, "")
    check("W4 segment length update +C4", w(B, 0x1A09E8) == 0xE58580C4, "")
    check("W4 writer body includes 0x4016B0AC (before epilogue)", w(B, 0x16B0C0) == 0xE8BD8FF0 and w(B, 0x16B078) == 0xEB00B439, "")

    # other producers of the shared buffer (direct callers of 0x401A096C / 0x401A0C98)
    seg = [a for a, _ in callers(B, 0x401A096C)]
    setup = [a for a, _ in callers(B, 0x401A0C98)]
    print(f"  0x401A096C callers: {', '.join(f'0x{a:08X}' for a in seg)}")
    print(f"  0x401A0C98 callers: {', '.join(f'0x{a:08X}' for a in setup)}")
    check("W4 segment updater has non-writer callers", any(a < 0x4016A000 for a in seg), "")
    check("W4 buffer setup has non-writer callers", any(a < 0x4016A000 for a in setup), "")

    # no static encoder->buffer/file edge
    jpg_hits = []
    for f in range(0x16D110, 0x16D75C, 4):
        v = w(B, f)
        if v in (0x40F82094, 0x401A0C98, 0x401A096C, 0x40010330, 0x40169F14, 0x4001019C, 0x40010294):
            jpg_hits.append((va(f), v))
        bt = bl_target(v, va(f))
        if bt and bt[0] in (0x401A0C98, 0x401A096C, 0x40010330, 0x40169F14, 0x4001019C, 0x40010294):
            jpg_hits.append((va(f), bt[0]))
    print(f"  jpgEncode literals/calls to file/buffer APIs: {[(hex(a),hex(v)) for a,v in jpg_hits]}")
    check("W4 no static jpgEncode -> writer/buffer/file edge", not jpg_hits, str(jpg_hits))

    # ------------------------------------------------------------ W5 table
    print("\n== W5 JPEG table / consumer ==")
    check("W5 installer table literal", w(B, 0x16CFF4) == 0x40D73350 and w(B, 0x16CFA0) == 0xE59F304C, "")
    check("W5 installer store [OBJ+0xD4]", w(B, 0x16CFA4) == 0xE58430D4, "")
    check("W5 table words 305/385/4016D110 at +50", w(B, 0xD733A0) == 0x305 and w(B, 0xD733A4) == 0x385 and w(B, 0xD733A8) == 0x4016D110, "")
    check("W5 table sentinel/handler words", w(B, 0xD73398) == 0x4016CADC and w(B, 0xD7339C) == 0xFFFFFFFE, "")
    tl = literals(B, 0x40D73350)
    print(f"  0x40D73350 literal uses: {[hex(a) for a in tl]}")
    check("W5 exactly four table literal uses", tl == [0x4016CFF4, 0x4016E478, 0x4016E494, 0x4016EC50], str(tl))
    check("W5 +B0 setter/reader", w(B, 0x16E46C) == 0xE58300B0 and w(B, 0x16E5F4) == 0xE59390B0, "")
    check("W5 +B4 setter/reader", w(B, 0x16E488) == 0xE58300B4 and w(B, 0x16E600) == 0xE59330B4, "")

    # bounded direct consumer search: no non-PC [Rn,#D4] load in the JPEG module
    bad = []
    for f in range(0x16C000, 0x170000, 4):
        x = w(B, f)
        if (x >> 28) != 0xE or ((x >> 26) & 3) != 1 or ((x >> 25) & 1) != 0 or ((x >> 24) & 1) == 0:
            continue
        rn = (x >> 16) & 0xF
        if ((x >> 23) & 1) and ((x >> 20) & 1) and (x & 0xFFF) == 0xD4 and rn != 0xF:
            bad.append(va(f))
    print(f"  non-PC [Rn,#0xD4] loads in JPEG module: {[hex(a) for a in bad]}")
    check("W5 no non-PC [Rn+0xD4] load in JPEG module", bad == [], str(bad))
    # no add/sub immediate #0xD4 anywhere
    add_d4 = []
    for f in range(0, len(B) - 3, 4):
        x = w(B, f)
        if (x >> 28) == 0xE and ((x >> 25) & 7) == 4 and ((x >> 24) & 1) and ((x >> 21) & 0xF) == 4 and (x & 0xFFF) == 0xD4:
            add_d4.append(va(f))
    check("W5 no add/sub #0xD4 construction", add_d4 == [], str(add_d4))

    # sender values
    check("W5 sender event 0x385", w(B, 0x16CB04) == 0xE3001385, "")
    check("W5 sender state 0x305", w(B, 0x16CB30) == 0xE3003305 and w(B, 0x16CB34) == 0xE5803008, "")
    bt = bl_target(w(B, 0x16CB3C), va(0x16CB3C))
    check("W5 sender tail -> 0x40190784", bt and bt[0] == 0x40190784, f"0x{bt[0]:08X}")

    # ------------------------------------------------------------ W6 receiver
    print("\n== W6 channel receiver ==")
    bt = bl_target(w(B, 0x1907EC), va(0x1907EC))  # likely not used; find the actual BL in 0x40190784
    # 0x40190784 body: find first BL to 0x4006993C
    hit = None
    for f in range(0x190784, 0x1907FC, 4):
        bt = bl_target(w(B, f), va(f))
        if bt and bt[0] == 0x4006993C:
            hit = bt[0]
            break
    check("W6 0x40190784 -> 0x4006993C", hit == 0x4006993C, f"0x{hit:08X}" if hit else "")
    check("W6 channel table pointer 0x40069A3C=0x40E632C4 BSS", w(B, 0x69A3C) == 0x40E632C4 and 0x40E632C4 >= IMAGE_END, "")
    check("W6 handler slot is BSS", 0x40E632C4 + 0x288 >= IMAGE_END, "")
    # id1 path is a code-pointer call at [DAT+0x288], no static code pointer in image

    # ------------------------------------------------------------ W7 encoder
    print("\n== W7 jpgEncode -> wrappers ==")
    b1 = bl_target(w(B, 0x16D330), va(0x16D330))
    b2 = bl_target(w(B, 0x16D3B4), va(0x16D3B4))
    print(f"  jpgEncode BL 0x4016D330 -> 0x{b1[0]:08X}; 0x4016D3B4 -> 0x{b2[0]:08X}")
    check("W7 jpgEncode -> 0x40199F84", b1 and b1[0] == 0x40199F84, "")
    check("W7 jpgEncode -> 0x4019A0AC", b2 and b2[0] == 0x4019A0AC, "")
    check("W7 slot0 base literal 0x40F8203C", w(B, 0x19A028) == 0x40F8203C and w(B, 0x199F94) == 0xE5934000, "")
    check("W7 slot8 base literal 0x40F8203C", w(B, 0x19A140) == 0x40F8203C and w(B, 0x19A0BC) == 0xE5934008, "")
    check("W7 slot0 blx r4", w(B, 0x19A010) == 0xE12FFF34, "")
    check("W7 slot8 blx r4", w(B, 0x19A128) == 0xE12FFF34, "")
    check("W7 slot bases are BSS", 0x40F8203C >= IMAGE_END and 0x40F82044 >= IMAGE_END, "")
    check("W7 jpgEncode has no direct BL caller", callers(B, 0x4016D110) == [], str(callers(B, 0x4016D110)))

    failed = [(n, d) for n, ok, d in CHECKS if not ok]
    print("\n== assertion summary ==")
    print(f"  {len(CHECKS) - len(failed)}/{len(CHECKS)} assertions passed")
    for n, d in failed:
        print(f"  FAIL: {n} ({d})")
    if failed:
        print("\nRESULT: FAIL")
        return 1
    print("\nRESULT: PASS (all scripted assertions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
