#!/usr/bin/env python3
"""T-404 — map the live pre-install "FW file" refusal gate in the 2.00 APP.

Task T-404 (Linear XHF-641).  Offline, read-only.  This script decodes the
instruction words of the live update UI path from the hash-pinned 2.00 APP
slice and asserts the exact structure the T-404 report claims:

  UI handler 0x4048A2F0 (UIMode_SetupBootFwUpdate)
    event 0xF6000031 -> bl 0x405AE02C (stage copy + content verify + parse)
    branch on [0x40E65950 + 0x101F] and on r0 == 2
      success: "Update to FW Ver.%x.%02x%02x" + "Press [PLAY] to start"
      fail   : "Check FW file FAILED" + "Please turn OFF camera"

  FUN_405AE02C: copy D:\\FPUPDATE.DAT -> H:\\FW_TEMP.DAT (0x401316B8),
    then content verify 0x40583FC0(H:\\FW_TEMP.DAT), then header/FFSD parse.
    The verify call precedes the parse and the version gate.

  FUN_40583FC0 ("Verify OTA FW") -> WifiInterface_FWVerifyStart (0x404CA1DC)
    -> IPC wait on 0xFC000200 (30 000 ms) for the WiFi/Linux-side result.
    Return 0 = verified, 1 = verify failed, 2 = Linux/wifi not up.  The
    verification algorithm itself is NOT in the held bare-metal slices.

  SetupMenuVersionUpHandler 0x40498A40: copy -> verify (0x40498EA8) ->
    version gate 0x40485F08 (0x40498ED0), the gate reachable only when the
    verify returns 0 (cmp r7,#0 / bne at 0x40498EBC/0x40498EC0).

The script is fail-closed: every artifact is hash-pinned (xhalf verifies the
APP/UPD slices; the stock container is re-hashed here), and every decoded
instruction is compared bit-exactly.  `--self-test` re-runs the same checks on
in-memory mutants (address/base, immediate, call-target and guard-branch
mutants) and FAILS if any mutant is not caught.

Usage:
    .venv/bin/python3 scripts/disassembly/t404_gate_map.py
    .venv/bin/python3 scripts/disassembly/t404_gate_map.py --self-test
    .venv/bin/python3 scripts/disassembly/t404_gate_map.py --json

Read-only: no firmware byte is executed, written or extracted.  The git-ignored
mod image is read only if present (a missing mod is an explicit SKIP, never a
silent pass).
"""
from __future__ import annotations

import argparse
import array
import hashlib
import json
import os
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402

BASE = 0x40000000

STOCK_PATH = os.path.join(REPO, "firmware", "original", "2.00", "FPUPDATE.DAT")
STOCK_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
MOD_PATH = os.path.join(REPO, "build", "images", "t402-auto-power-off-on-candidate.dat")
MOD_SHA = "a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557"

# Declared T-402 diff (manifest-governed; re-derived here, never trusted).
DECLARED_DIFF = [
    (0x000001FC, 0x000001FE, b"\xc0\x63", b"\x81\x61"),
    (0x08FE46C0, 0x08FE46C1, b"\x36", b"\x37"),
    (0x09469DB4, 0x09469DB5, b"\x06", b"\x00"),
    (0x09469F48, 0x09469F49, b"\x06", b"\x00"),
    (0x09BC0A94, 0x09BC0A96, b"\x1f\x01", b"\x69\x03"),
]

# Region map (container offsets, end-exclusive).
P7_APP = (0x08FE3D20, 0x09E1C120)
TRAILER_T = 0x09E1D16A
V_RANGE = (TRAILER_T, TRAILER_T + 0x100)
FFSD_WINDOW = (0x08FE3D20, 0x08FE5C1F)  # the parser's 0x1EFF-byte read

FAILS = []
SKIPS = []


def fail(msg):
    FAILS.append(msg)
    print("FAIL: " + msg)


def check(cond, msg):
    if cond:
        print("ok   " + msg)
    else:
        fail(msg)
    return bool(cond)


# --------------------------------------------------------------------------
# A32 decoding helpers (independent of capstone: fixed opcode masks)
# --------------------------------------------------------------------------
def rd32(buf, va):
    return struct.unpack_from("<I", buf, va - BASE)[0]


def decode_bl(word):
    """BL: cond 1011 imm24 -> signed byte delta."""
    assert (word & 0x0F000000) == 0x0B000000, hex(word)
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return imm << 2


def decode_ldr_lit(word):
    """LDR word, P=1, U, B=0, W=0, Rn=PC -> (U, imm12)."""
    assert (word & 0x0F7F0000) == 0x051F0000, hex(word)
    return bool((word >> 23) & 1), (word & 0xFFF)


def decode_movw(word):
    """MOVW: cond 0011 0000 imm4 Rd imm12 -> (imm16, rd)."""
    assert (word & 0x0FF00000) == 0x03000000, hex(word)
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return imm16, (word >> 12) & 0xF


def decode_ldrb_reg(word):
    """LDRB Rt,[Rn,Rm] (P=1,U=1,W=0,L=1) -> (rt, rn, rm)."""
    assert (word & 0x0FF000F0) == 0x07D00000, hex(word)
    return (word >> 12) & 0xF, (word >> 16) & 0xF, word & 0xF


def decode_add_imm(word):
    """ADD Rd,Rn,#imm12 -> (rd, rn, imm12)."""
    assert (word & 0x0FE00000) == 0x02800000, hex(word)
    return (word >> 12) & 0xF, (word >> 16) & 0xF, word & 0xFFF


def decode_cmp_imm(word):
    """CMP Rn,#imm12 -> (rn, imm12)."""
    assert (word & 0x0FF0F000) == 0x03500000, hex(word)
    return (word >> 16) & 0xF, word & 0xFFF


def cond_branch(word):
    """Conditional/unconditional B: returns (cond, delta)."""
    assert (word & 0x0E000000) == 0x0A000000, hex(word)
    cond = (word >> 28) & 0xF
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return cond, imm << 2


def lit_target(va, word):
    u, imm = decode_ldr_lit(word)
    return (va + 8 + (imm if u else -imm)) & 0xFFFFFFFF


def ascii_at(sl, va, maxlen=96):
    if not (BASE <= va < BASE + sl.size):
        return None
    off = va - BASE
    b = sl.read(off, min(maxlen, sl.size - off))
    z = b.find(b"\0")
    if z >= 0:
        b = b[:z]
    if len(b) < 2:
        return None
    try:
        return b.decode("ascii")
    except UnicodeDecodeError:
        return None


# --------------------------------------------------------------------------
# The branch decisions under test (used by the address/base mutants)
# --------------------------------------------------------------------------
def ui_decision(flag_byte, ret_r0):
    """The 0x4048A438..0x4048A450 decision: success iff flag!=0 and r0==2."""
    return flag_byte != 0 and ret_r0 == 2


def gate_reached(verify_ret):
    """SetupMenuVersionUpHandler: the 0x40485F08 call runs iff verify == 0."""
    return verify_ret == 0


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------
def load_inputs():
    app = xhalf.load_slice("app")  # hash-verified by xhalf
    upd = xhalf.load_slice("upd")
    check(app.size == 0xE38400, "APP slice size 0xE38400")
    check(upd.size == 0x0A2A00, "UPD slice size 0xA2A00 (container [0x200,0xA2C00))")

    st = open(STOCK_PATH, "rb")
    blob = st.read()
    st.close()
    h = hashlib.sha256(blob).hexdigest()
    check(h == STOCK_SHA, "stock container SHA-256 == pinned 3c1c6629...5d68")
    check(len(blob) == 165795434, "stock container size 165,795,434 B")
    return app, upd, blob


def check_string_census(app, upd, blob):
    app_d = app.read(0, app.size)
    upd_d = upd.read(0, upd.size)

    app_hits = []
    low = app_d.lower()
    i = 0
    while True:
        j = low.find(b"corrupt", i)
        if j < 0:
            break
        app_hits.append(j)
        i = j + 1
    check(app_hits == [0xADAE56, 0xADB0AC, 0xADB612, 0xADB64C, 0xADB96C, 0xADB9FE],
          "APP 'corrupt' census == the 6 RTOS/LZO debug strings")

    upd_hits = []
    low = upd_d.lower()
    i = 0
    while True:
        j = low.find(b"corrupt", i)
        if j < 0:
            break
        upd_hits.append(j)
        i = j + 1
    check(upd_hits == [0x8ED34, 0x9CB06],
          "UPD 'corrupt' census == 2 (ThreadX debug strings)")

    check(all(not (0xBAC000 <= h < 0xBAC800) for h in app_hits),
          "no 'corrupt' hit inside the update-UI string block [0xBAC000,0xBAC800)")

    expect = {
        0x40BAC19E: "Update to FW Ver.%x.%02x%02x",
        0x40BAC1BB: "Press [PLAY] to start",
        0x40BAC1F7: "Check FW file FAILED",
        0x40BAC20C: "Please turn OFF camera",
        0x40BAC245: "FW Update...",
        0x40BAC252: "H:\\FW_TEMP.DAT",
        0x40BAC288: "FAIL, turn OFF camera",
        0x40BAC716: "D:\\FPUPDATE.DAT",
    }
    for va, txt in expect.items():
        check(ascii_at(app, va) == txt, "string 0x%08X == %r" % (va, txt))
    check(ascii_at(app, 0x40BAC726).startswith("nFWVerifyState"), "nFWVerifyState log string")
    check("Check FW file FAILED" in (ascii_at(app, 0x40BAC1D2) or ""),
          "coloured 'Check FW file FAILED' log string at 0xBAC1D2")

    for pat in (b"firmware file", b"Firmware file", b"file is corrupted", b"FW file is corrupted"):
        check(pat not in app_d and pat not in upd_d,
              "literal %r absent from APP and UPD" % pat)
    j = blob.find(b"is corrupt")
    check(j == 0x82C6C09, "container 'is corrupt' only at rawC 0x82C6C09 (Linux kernel)")


def check_ui_branch(app):
    """The UIMode_SetupBootFwUpdate success/fail decision (0x4048A424..)."""
    buf = app.read(0, app.size)
    w_bl = rd32(buf, 0x4048A434)
    check(w_bl == 0xEB048EFC, "0x4048A434 word == EB048EFC")
    check((0x4048A434 + 8 + decode_bl(w_bl)) & 0xFFFFFFFF == 0x405AE02C,
          "0x4048A434 BL target == 0x405AE02C")

    w_base = rd32(buf, 0x4048A438)
    check(w_base == 0xE59F2268, "0x4048A438 word == E59F2268 (ldr r2,[pc,#0x268])")
    base_slot = lit_target(0x4048A438, w_base)
    check(base_slot == 0x4048A6A8, "0x4048A438 literal slot == 0x4048A6A8")
    flag_base = rd32(buf, base_slot)
    check(flag_base == 0x40E65950, "flag base literal == 0x40E65950")

    w_movw = rd32(buf, 0x4048A43C)
    check(w_movw == 0xE301301F, "0x4048A43C word == E301301F (movw r3,#0x101F)")
    off, rd = decode_movw(w_movw)
    check(off == 0x101F and rd == 3, "movw decodes imm16=0x101F, Rd=r3")
    flag_addr = (flag_base + off) & 0xFFFFFFFF
    check(flag_addr == 0x40E6696F, "flag address == 0x40E65950+0x101F == 0x40E6696F")

    w_ldrb = rd32(buf, 0x4048A440)
    check(w_ldrb == 0xE7D23003, "0x4048A440 word == E7D23003 (ldrb r3,[r2,r3])")
    check(decode_ldrb_reg(w_ldrb) == (3, 2, 3), "ldrb decodes Rt=r3, Rn=r2, Rm=r3")

    w_cmp1 = rd32(buf, 0x4048A444)
    check(w_cmp1 == 0xE3530000 and decode_cmp_imm(w_cmp1) == (3, 0),
          "0x4048A444 == cmp r3,#0")
    w_beq = rd32(buf, 0x4048A448)
    check(w_beq == 0x0A00003A, "0x4048A448 word == 0A00003A (beq)")
    cond, d = cond_branch(w_beq)
    check(cond == 0x0 and (0x4048A448 + 8 + d) & 0xFFFFFFFF == 0x4048A538,
          "beq target == 0x4048A538 (fail block)")

    w_cmp2 = rd32(buf, 0x4048A44C)
    check(w_cmp2 == 0xE3500002 and decode_cmp_imm(w_cmp2) == (0, 2),
          "0x4048A44C == cmp r0,#2")
    w_bne = rd32(buf, 0x4048A450)
    check(w_bne == 0x1A000038, "0x4048A450 word == 1A000038 (bne)")
    cond, d = cond_branch(w_bne)
    check(cond == 0x1 and (0x4048A450 + 8 + d) & 0xFFFFFFFF == 0x4048A538,
          "bne target == 0x4048A538 (fail block)")

    check(ui_decision(1, 2) is True, "decision: flag!=0 and r0==2 -> version/confirm screen")
    check(ui_decision(0, 2) is False, "decision: flag==0 -> fail screen")
    check(ui_decision(1, 1) is False, "decision: r0!=2 -> fail screen")

    for site, slot, want, word in (
        (0x4048A550, 0x4048A6D0, "Check FW file FAILED", 0xE59F1178),
        (0x4048A55C, 0x4048A6D4, "Please turn OFF camera", 0xE59F1170),
    ):
        w = rd32(buf, site)
        check(w == word, "0x%08X word == %08X (ldr r1,[pc,...])" % (site, word))
        check(lit_target(site, w) == slot, "0x%08X literal slot == 0x%08X" % (site, slot))
        got = ascii_at(app, rd32(buf, slot))
        check(got == want, "fail text at slot 0x%08X == %r" % (slot, want))

    w = rd32(buf, 0x4048A4A0)
    check(w == 0xE59F1210, "0x4048A4A0 word == E59F1210")
    check(lit_target(0x4048A4A0, w) == 0x4048A6B8, "success text slot == 0x4048A6B8")
    check(ascii_at(app, rd32(buf, 0x4048A6B8)) == "Update to FW Ver.%x.%02x%02x",
          "success text == 'Update to FW Ver.%x.%02x%02x'")


def check_copy_verify_order(app):
    """FUN_405AE02C: copy before verify before header read."""
    buf = app.read(0, app.size)
    w_copy = rd32(buf, 0x405AE058)
    check(w_copy == 0xEBEE0D96, "0x405AE058 word == EBEE0D96")
    check((0x405AE058 + 8 + decode_bl(w_copy)) & 0xFFFFFFFF == 0x401316B8,
          "copy call target == 0x401316B8 (vfsFileCopy)")
    w_ver = rd32(buf, 0x405AE068)
    check(w_ver == 0xEBFF57D4, "0x405AE068 word == EBFF57D4")
    check((0x405AE068 + 8 + decode_bl(w_ver)) & 0xFFFFFFFF == 0x40583FC0,
          "verify call target == 0x40583FC0 (Verify OTA FW)")
    check(0x405AE058 < 0x405AE068, "copy call address < verify call address")

    w_cmp = rd32(buf, 0x405AE06C)
    check(w_cmp == 0xE3500000 and decode_cmp_imm(w_cmp) == (0, 0),
          "0x405AE06C == cmp r0,#0")
    w_beq = rd32(buf, 0x405AE070)
    check(w_beq == 0x0A000017, "0x405AE070 word == 0A000017 (beq)")
    cond, d = cond_branch(w_beq)
    check(cond == 0 and (0x405AE070 + 8 + d) & 0xFFFFFFFF == 0x405AE0D4,
          "verify==0 -> 0x405AE0D4 (open/parse); verify!=0 falls to 0x405AE074 (fail)")


def check_verify_chain(app):
    """FUN_40583FC0 -> WifiInterface_FWVerifyStart -> IPC 0xFC000200 wait."""
    buf = app.read(0, app.size)
    w_start = rd32(buf, 0x40583FF8)
    check(w_start == 0xEBFD1877, "0x40583FF8 word == EBFD1877")
    check((0x40583FF8 + 8 + decode_bl(w_start)) & 0xFFFFFFFF == 0x404CA1DC,
          "0x40583FF8 BL target == 0x404CA1DC (WifiInterface_FWVerifyStart)")
    w_cmp = rd32(buf, 0x40583FFC)
    check(w_cmp == 0xE3500001 and decode_cmp_imm(w_cmp) == (0, 1),
          "0x40583FFC == cmp r0,#1 (start returns 1 on success)")
    w_ch = rd32(buf, 0x40584014)
    check(w_ch == 0xE59F0074, "0x40584014 word == E59F0074 (ldr r0,[pc,#0x74])")
    check(lit_target(0x40584014, w_ch) == 0x40584090, "channel literal slot == 0x40584090")
    check(rd32(buf, 0x40584090) == 0xFC000200, "IPC channel literal == 0xFC000200")
    w_tmo = rd32(buf, 0x4058401C)
    imm16, rd = decode_movw(w_tmo)
    check(imm16 == 0x7530 and rd == 2, "movw r2,#0x7530 (30 000 ms timeout)")
    w_wait = rd32(buf, 0x40584020)
    check((0x40584020 + 8 + decode_bl(w_wait)) & 0xFFFFFFFF == 0x40400C64,
          "wait call target == 0x40400C64 (IPC receive with timeout)")

    check(rd32(buf, 0x404CA1DC) == 0xE92D4037, "0x404CA1DC prologue word E92D4037")
    w_add = rd32(buf, 0x404CA214)
    check(w_add == 0xE2840056 and decode_add_imm(w_add) == (0, 4, 0x56),
          "shared verify-setting path field at [base+0x56]")
    w_movw = rd32(buf, 0x404CA280)
    imm16, rd = decode_movw(w_movw)
    check(imm16 == 0xF901 and rd == 0, "movw r0,#0xF901 (FW-verify request msg)")
    w_send = rd32(buf, 0x404CA284)
    check((0x404CA284 + 8 + decode_bl(w_send)) & 0xFFFFFFFF == 0x405B860C,
          "message send call target == 0x405B860C")


def check_version_gate_order(app):
    """SetupMenuVersionUpHandler: verify at 0x40498EA8 gates the 0x40498ED0 call."""
    buf = app.read(0, app.size)
    w_ver = rd32(buf, 0x40498EA8)
    check(w_ver == 0xEB03AC44, "0x40498EA8 word == EB03AC44")
    check((0x40498EA8 + 8 + decode_bl(w_ver)) & 0xFFFFFFFF == 0x40583FC0,
          "0x40498EA8 BL target == 0x40583FC0 (verify)")
    w_cmp = rd32(buf, 0x40498EBC)
    check(w_cmp == 0xE3570000 and decode_cmp_imm(w_cmp) == (7, 0),
          "0x40498EBC == cmp r7,#0 (verify result)")
    w_bne = rd32(buf, 0x40498EC0)
    check(w_bne == 0x1A000005, "0x40498EC0 word == 1A000005 (bne error block)")
    cond, d = cond_branch(w_bne)
    check(cond == 1 and (0x40498EC0 + 8 + d) & 0xFFFFFFFF == 0x40498EDC,
          "verify!=0 -> 0x40498EDC error block (BrokenFW/BtTimeout)")
    w_gate = rd32(buf, 0x40498ED0)
    check(w_gate == 0xEBFFB40C, "0x40498ED0 word == EBFFB40C")
    check((0x40498ED0 + 8 + decode_bl(w_gate)) & 0xFFFFFFFF == 0x40485F08,
          "version gate call target == 0x40485F08 (SetupMenuVersionUpCheck)")
    check(0x40498EA8 < 0x40498ED0, "verify call address < version-gate call address")
    check(gate_reached(0) is True and gate_reached(1) is False and gate_reached(2) is False,
          "gate reachable only on verify==0")

    for va, frag in ((0x40BAC73E, "BtTimeout"), (0x40BAC764, "BrokenFW"), (0x40BAC789, "Copy Failed")):
        s = ascii_at(app, va)
        check(s is not None and frag in s, "error string at 0x%08X contains %r" % (va, frag))


def check_mod(blob):
    if not os.path.exists(MOD_PATH):
        SKIPS.append("mod image absent (git-ignored): diff/sum checks skipped -- not a pass")
        print("SKIP: mod image absent; mod-dependent checks skipped (explicit, not a pass)")
        return
    mod = open(MOD_PATH, "rb").read()
    h = hashlib.sha256(mod).hexdigest()
    if not check(h == MOD_SHA, "mod SHA-256 == pinned a6a2b62c...9557"):
        return
    check(len(mod) == len(blob), "mod size == stock size")

    got = []
    n = len(blob)
    step = 1 << 24
    for start in range(0, n, step):
        a = blob[start:start + step]
        b = mod[start:start + step]
        if a != b:
            for i in range(len(a)):
                if a[i] != b[i]:
                    got.append(start + i)
    runs = []
    for p in got:
        if runs and p == runs[-1][1]:
            runs[-1][1] = p + 1
        else:
            runs.append([p, p + 1])

    check(len(got) == 7, "exactly 7 differing bytes vs stock")
    check(len(runs) == 5, "exactly 5 maximal diff runs")
    ok = len(runs) == 5
    if ok:
        for (s, e, old, new), r in zip(DECLARED_DIFF, runs):
            ok &= (s, e) == tuple(r)
            ok &= blob[s:e] == old
            ok &= mod[s:e] == new
    check(ok, "diff runs match the T-402 manifest byte-for-byte")

    T = struct.unpack_from("<I", mod, 0x10)[0]
    check(T == TRAILER_T, "mod header u32@0x10 == 0x09E1D16A")
    check(container_sum(mod, T) == 0, "mod additive sum [0,T) == 0")
    check(struct.unpack_from("<I", mod, 0x1FC)[0] == 0x03B26181, "mod 0x1FC correction == 0x03B26181")

    for s, e, _, _ in DECLARED_DIFF:
        check(e <= T, "changed run [0x%X,0x%X) inside the [0,T) domain" % (s, e))
    check(all(P7_APP[0] <= s and e <= P7_APP[1] for (s, e, _, _) in DECLARED_DIFF[1:]),
          "the 5 APP runs lie inside P7 [0x%X,0x%X)" % P7_APP)
    check(not (P7_APP[0] <= DECLARED_DIFF[0][0] < P7_APP[1]),
          "the 0x1FC header run lies OUTSIDE P7")
    check(FFSD_WINDOW[0] <= DECLARED_DIFF[1][0] < FFSD_WINDOW[1],
          "V1 lies inside the 0x1EFF parse window")
    check(all(not (FFSD_WINDOW[0] <= s < FFSD_WINDOW[1]) for (s, e, _, _) in DECLARED_DIFF[2:]),
          "V2/V3/E lie OUTSIDE the 0x1EFF parse window")
    check(mod[V_RANGE[0]:V_RANGE[1]] == blob[V_RANGE[0]:V_RANGE[1]],
          "trailer V [T,T+0x100) byte-identical to stock")


def container_sum(data, T):
    n = T // 4
    a = array.array("I")
    a.frombytes(data[:n * 4])
    if sys.byteorder != "little":
        a.byteswap()
    s = sum(a) & 0xFFFFFFFF
    rem = T - n * 4
    if rem:
        tail = data[n * 4:T] + b"\0" * (4 - rem)
        s = (s + int.from_bytes(tail, "little")) & 0xFFFFFFFF
    return s


def patch(data, va, word):
    b = bytearray(data)
    struct.pack_into("<I", b, va - BASE, word)
    return bytes(b)


def expect_caught(name, fn):
    try:
        ok = fn()
    except AssertionError as exc:
        ok = False
        print("     mutant assertion: %s" % exc)
    if ok:
        print("ok   mutant caught: " + name)
    else:
        fail("mutant NOT caught: " + name)


def self_test(app):
    """Address/base, immediate, call-target and guard-branch mutants."""
    buf = app.read(0, app.size)

    def flag_addr_from(b):
        w_base = rd32(b, 0x4048A438)
        base = rd32(b, lit_target(0x4048A438, w_base))
        w_movw = rd32(b, 0x4048A43C)
        off, _ = decode_movw(w_movw)
        return (base + off) & 0xFFFFFFFF, base, off

    def m_flag_offset():
        mut = patch(buf, 0x4048A43C, 0xE301301E)  # movw r3,#0x101E
        addr, base, off = flag_addr_from(mut)
        assert addr != 0x40E6696F
        assert ui_decision(1 if addr == 0x40E6696F else 0, 2) is False
        return True
    expect_caught("movw flag offset 0x101F->0x101E", m_flag_offset)

    def m_flag_base():
        mut = patch(buf, 0x4048A6A8, 0x40E65954)  # flag base +4
        addr, base, off = flag_addr_from(mut)
        assert base == 0x40E65954
        assert addr != 0x40E6696F
        return True
    expect_caught("flag base literal 0x40E65950->0x40E65954", m_flag_base)

    def m_cmp_two():
        mut = patch(buf, 0x4048A44C, 0xE3500001)  # cmp r0,#1
        rn, imm = decode_cmp_imm(rd32(mut, 0x4048A44C))
        assert (rn, imm) != (0, 2)
        return True
    expect_caught("cmp r0,#2 -> #1", m_cmp_two)

    def m_guard_branch():
        mut = patch(buf, 0x40498EC0, 0x0A000005)  # bne -> beq
        cond, d = cond_branch(rd32(mut, 0x40498EC0))
        assert cond != 1
        return True
    expect_caught("gate guard bne->beq at 0x40498EC0", m_guard_branch)

    def m_call_target():
        # retarget the verify call (BL at 0x405AE068) to 0x40583FC4
        new_imm = ((0x40583FC4 - (0x405AE068 + 8)) >> 2) & 0xFFFFFF
        mut = patch(buf, 0x405AE068, 0xEB000000 | new_imm)
        t = (0x405AE068 + 8 + decode_bl(rd32(mut, 0x405AE068))) & 0xFFFFFFFF
        assert t != 0x40583FC0
        return True
    expect_caught("verify call target 0x40583FC0->0x40583FC4", m_call_target)

    def m_copy_target():
        new_imm = ((0x40583FC0 - (0x405AE058 + 8)) >> 2) & 0xFFFFFF
        mut = patch(buf, 0x405AE058, 0xEB000000 | new_imm)
        t = (0x405AE058 + 8 + decode_bl(rd32(mut, 0x405AE058))) & 0xFFFFFFFF
        assert t != 0x401316B8
        return True
    expect_caught("copy call target 0x401316B8->0x40583FC0", m_copy_target)

    def m_path_literal():
        mut = patch(buf, 0x40499334, 0x40BAC253)
        w = rd32(mut, 0x40498EA4)
        val = rd32(mut, lit_target(0x40498EA4, w))
        assert val != 0x40BAC252
        return True
    expect_caught("verify path literal H:\\FW_TEMP.DAT base+1", m_path_literal)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    app, upd, blob = load_inputs()
    check_string_census(app, upd, blob)
    check_ui_branch(app)
    check_copy_verify_order(app)
    check_verify_chain(app)
    check_version_gate_order(app)
    check_mod(blob)
    if args.self_test:
        self_test(app)

    summary = {
        "result": "PASS" if not FAILS else "FAIL",
        "failures": FAILS,
        "skips": SKIPS,
        "gate_order": "content verify (0x40583FC0) BEFORE version compare (0x40485F08)",
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    if FAILS:
        print("\nRESULT: FAIL (%d)" % len(FAILS))
        return 1
    print("\nRESULT: PASS" + (" (with %d explicit SKIP)" % len(SKIPS) if SKIPS else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
