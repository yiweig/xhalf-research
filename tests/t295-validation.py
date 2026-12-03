#!/usr/bin/env python3
"""T-295 independent validation (validator's own reproduction).

Deterministic, bounded, read-only. Hash-pins every input; never writes
anywhere, never materialises blocks; no device/USB/camera/Linear.

Run from anywhere:  python3 -I tests/t295-validation.py
Exit 0 only if every check passes; exit 2 on missing/hash-mismatched input.

Independence: this script does NOT import or rerun
scripts/firmware-format/t295_substitution_check.py as validation. It
re-derives: (1) the tail substitution byte-for-byte including the final
half-word the agent's loop does not cover; (2) both fold models (the
agent's full-sum fold and the firmware-true truncated fold implied by
the helper's UXTH); (3) both checksum half-words (+0x40 and +0x4A)
from the decoded finalizer tail; (4) the extent/zeroing instructions
via xhalf VA->file translation plus the validator's own A32 field
decoders. Capstone, when present, is used only as a second-decoder
listing cross-check for the UXTH/UXTB/fold-tail words.

Fold models (16-bit helper return S = bsum & 0xFFFF):
  firmware-true (T-294 fw_fold40, UXTH-truncated):
      r3 = S & 0xFF; r2 = (r3 + (S>>8) + 0x100) & 0xFF00;
      fold = ((S + r2) & 0xFF00) | 0x32
  agent full-sum (T-295 / runbook S56 restatement, no truncation):
      same shape with bsum (full) in place of S.
"""

import hashlib
import os
import struct
import sys

# tests/<this> -> repo root is one level up
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))
import xhalf  # noqa: E402  (VA<->file translation + hash gate; no decoders copied)

CAP_PATH = os.path.join(ROOT, "research", "captures", "t294-dual-read-2026-12-03.bin")
F100_PATH = os.path.join(ROOT, "research", "captures", "f100-discriminator-2026-12-03.bin")
FW_PATH = os.path.join(ROOT, "firmware", "original", "2.00", "FPUPDATE.DAT")
AGENT_SCRIPT = os.path.join(ROOT, "scripts", "firmware-format", "t295_substitution_check.py")

CAP_SHA = "c5a856ae02668d7f18e8c975fbea492fad247c741b496757d0e53aba4fc4a94b"
F100_SHA = "9638e9a249651e78a0dc58d74f61856db6f95c87a6f10ff0744e9f91f55cc6dd"
FW_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
AGENT_SHA = "b5b79fbfb24e7a1f4053b83b48ce1c4f34788244caab8da095548e9fe3dca8dc"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

CAP_LEN = 0x3E00
F100_LEN = 0x238
DRAMPAR3V_OFF = 0x9E1CA70
DRAMPAR3V_LEN = 0x6FA
APP_BLOCK_CTRL_OFF = 0x9E1BB20
BLOCK_LEN = 0x4000
HEADER_LEN = 0x200
CAPTURED_FOLD = 0x9732
CAPTURED_CK2 = 0x5859

CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append((name, bool(ok), detail))
    return bool(ok)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load(path, want_sha, want_len=None):
    if not os.path.exists(path):
        print("MISSING INPUT: %s" % path)
        sys.exit(2)
    got = sha256_file(path)
    print("sha256 %s  %s" % (got, os.path.relpath(path, ROOT)))
    if got != want_sha:
        print("HASH MISMATCH: %s\n  want %s\n  got  %s" % (path, want_sha, got))
        sys.exit(2)
    data = open(path, "rb").read()
    if want_len is not None and len(data) != want_len:
        print("LENGTH MISMATCH: %s want 0x%X got 0x%X" % (path, want_len, len(data)))
        sys.exit(2)
    return data


def u16(b, off):
    return b[off] | (b[off + 1] << 8)


def u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def fold_full(bsum):
    """Agent/T-295 fold: no 16-bit truncation."""
    r3 = bsum & 0xFF
    r2 = (r3 + (bsum >> 8) + 0x100) & 0xFF00
    return ((bsum + r2) & 0xFF00) | 0x32


def fold_fw(bsum):
    """Firmware-true fold: helper returns uxth(bitsum); fold sees S=bsum&0xFFFF.
    Identical shape to fold_full but on the truncated sum (T-294 fw_fold40)."""
    s = bsum & 0xFFFF
    r3 = s & 0xFF
    r2 = (r3 + (s >> 8) + 0x100) & 0xFF00
    return ((s + r2) & 0xFF00) | 0x32


def ck2_from_full(bsum):
    """+0x4A chain [0x400C76F0,0x400C7704) emulated on the truncated sum:
    sub r2,r2,r0,lsr#8; rsb r2,r3,r2; ubfx r3,r2,#1,#0x10;
    add r2,r2,r3,lsl#8; rsb r3,r3,r2; strh r3,[r4,#0x4A]."""
    s = bsum & 0xFFFF
    r3 = s & 0xFF
    r2 = (r3 + (s >> 8) + 0x100) & 0xFF00
    r0 = ((r2 + s) & 0xFF00) | 0x32
    r2 = (r2 - (r0 >> 8)) & 0xFFFFFFFF
    r2 = (r2 - r3) & 0xFFFFFFFF
    r3n = (r2 >> 1) & 0xFFFF
    r2 = (r2 + (r3n << 8)) & 0xFFFFFFFF
    r3 = (r2 - r3n) & 0xFFFFFFFF
    return r0 & 0xFFFF, r3 & 0xFFFF


def rebuild(header, payload, beyond):
    blk = bytearray(BLOCK_LEN)
    blk[0:HEADER_LEN] = header
    blk[HEADER_LEN:HEADER_LEN + len(payload)] = payload
    blk[HEADER_LEN + len(payload):] = beyond
    blk[0x40] = 0
    blk[0x41] = 0
    blk[0x4A] = 0
    blk[0x4B] = 0
    return blk


def main():
    cap = load(CAP_PATH, CAP_SHA, CAP_LEN)
    f100 = load(F100_PATH, F100_SHA, F100_LEN)
    if not os.path.exists(FW_PATH):
        print("MISSING INPUT: %s" % FW_PATH)
        sys.exit(2)
    fw_sha = sha256_file(FW_PATH)
    print("sha256 %s  %s" % (fw_sha, os.path.relpath(FW_PATH, ROOT)))
    if fw_sha != FW_SHA:
        print("HASH MISMATCH FW\n  want %s\n  got  %s" % (FW_SHA, fw_sha))
        sys.exit(2)
    with open(FW_PATH, "rb") as f:
        f.seek(DRAMPAR3V_OFF)
        dram = f.read(DRAMPAR3V_LEN)
    got_agent = sha256_file(AGENT_SCRIPT)
    print("sha256 %s  %s" % (got_agent, os.path.relpath(AGENT_SCRIPT, ROOT)))
    check("agent script sha == reported b5b79fbf...", got_agent == AGENT_SHA,
          "got %s" % got_agent)
    app = xhalf.load_slice("app")  # performs size+SHA gate (exit via exception)
    check("app slice sha == 80350bd2...", app.sha256 == APP_SHA, app.sha256)

    header = f100[0x14:0x214]
    check("header len 0x200", len(header) == HEADER_LEN, "0x%X" % len(header))
    check("header +0x40 == 0x9732", u16(header, 0x40) == CAPTURED_FOLD,
          "0x%04X" % u16(header, 0x40))
    check("header +0x4A == 0x5859", u16(header, 0x4A) == CAPTURED_CK2,
          "0x%04X" % u16(header, 0x4A))
    check("dram magic DRAMPAR3V", dram[:9] == b"DRAMPAR3V", dram[:9].hex())

    # ---- CLAIM 1: substitution, byte-exact incl final half-word ----
    sub_cap = cap[0x474:0x6FA]
    sub_blk = dram[0x474:0x6FA]
    check("C1 tail len 0x286", len(sub_cap) == 0x286, "0x%X" % len(sub_cap))
    check("C1 FULL BYTE equality [0x474,0x6FA)", sub_cap == sub_blk,
          "diff bytes=%d" % sum(1 for a, b in zip(sub_cap, sub_blk) if a != b))
    nw = sum(1 for i in range(0, len(sub_cap) - 3, 4) if sub_cap[i:i+4] != sub_blk[i:i+4])
    check("C1 0/161 differing words", nw == 0, "differing=%d" % nw)
    check("C1 final half-word cap [0x6F8,0x6FA) == 0xFFFF",
          sub_cap[-2:] == b"\xff\xff", sub_cap[-2:].hex())
    check("C1 final half-word container == 0xFFFF",
          sub_blk[-2:] == b"\xff\xff", sub_blk[-2:].hex())
    check("C1 final half-word equal on both sides",
          sub_cap[-2:] == sub_blk[-2:], "%s vs %s" % (sub_cap[-2:].hex(), sub_blk[-2:].hex()))
    # agent loop coverage gap (source fact, verified by reading the loop):
    # range(0, len-(len%4), 4) stops at 0x284; the 2 tail bytes are never compared.
    src = open(AGENT_SCRIPT, "r").read()
    check("C1 agent loop truncates to 0x284 (omits final 2 B)",
          "len(sub_cap) % 4" in src, "word-loop bound present")
    check("C1 agent compares words only (no byte-exact tail assertion)",
          "sub_cap == sub_blk" not in src, "")

    pos = cap[0:0x474]
    with open(FW_PATH, "rb") as f:
        f.seek(APP_BLOCK_CTRL_OFF)
        pos_ref = f.read(0x474 + 8)
    check("C1+ positive ctrl cap[0,0x474)==container[0x9E1BB20,+0x474)",
          pos == pos_ref[:0x474], "")
    check("C1- own negative: 1-byte-shifted same-length differs",
          pos != pos_ref[1:1 + 0x474], "")
    check("C1- own negative: 4-byte-shifted same-length differs",
          pos != pos_ref[4:4 + 0x474], "")
    with open(FW_PATH, "rb") as f:
        f.seek(DRAMPAR3V_OFF)
        dram_wide = f.read(DRAMPAR3V_LEN + 8)
    check("C1- own negative: tail vs container shifted +4 differs",
          sub_cap != dram_wide[0x474 + 4:0x6FA + 4], "len=0x%X" % len(dram_wide[0x474 + 4:0x6FA + 4]))
    with open(FW_PATH, "rb") as f:
        f.seek(DRAMPAR3V_OFF)
        dram_plus = f.read(DRAMPAR3V_LEN + 8)
    check("C1- own negative: tail vs container shifted -4 differs",
          sub_cap != dram_plus[0x474 - 4:0x6FA - 4] if 0x474 >= 4 else False, "")

    # ---- CLAIM 4: extent / zeroing / strh (words via xhalf, own masks) ----
    def W(va):
        return app.read_u32(app.va_to_off(va))

    def off(va):
        return app.va_to_off(va)

    def is_bl(w):
        return ((w >> 25) & 7) == 5 and ((w >> 28) & 0xF) != 0xF

    def bl_tgt(w, va):
        imm = w & 0xFFFFFF
        if imm & (1 << 23):
            imm -= (1 << 24)
        return (va + 8 + (imm << 2)) & 0xFFFFFFFF

    # exact words (byte-true reproduction)
    expect = {
        0x400C76C4: 0xE3A03000, 0x400C76C8: 0xE1C434B0, 0x400C76CC: 0xE1C434BA,
        0x400C767C: 0xE3A01901, 0x400C7698: 0xE1A00004, 0x400C76D0: 0xEBFE419A,
        0x400C76D4: 0xE6EF3070, 0x400C76D8: 0xE0832420, 0x400C76DC: 0xE2822C01,
        0x400C76E0: 0xE2022CFF, 0x400C76E4: 0xE0820000, 0x400C76E8: 0xE2000CFF,
        0x400C76EC: 0xE3800032, 0x400C76F0: 0xE0422420, 0x400C76F4: 0xE0632002,
        0x400C76F8: 0xE7EF30D2, 0x400C76FC: 0xE0822403, 0x400C7700: 0xE0633002,
        0x400C7704: 0xE1C434BA, 0x400C7708: 0xE1C404B0,
        0x40057D40: 0xE3A03000, 0x40057D4C: 0xE7D0C003, 0x40057D60: 0xE6FF0072,
    }
    for va, want in sorted(expect.items()):
        check("C4 word 0x%08X == 0x%08X" % (va, want), W(va) == want,
              "got 0x%08X off 0x%X" % (W(va), off(va)))
    # field decodes (own masks)
    mov0 = W(0x400C76C4)
    check("C4 mov r3,#0 fields", ((mov0 >> 21) & 0xF) == 0xD and ((mov0 >> 12) & 0xF) == 3 and (mov0 & 0xFFF) == 0, "0x%08X" % mov0)
    def strh_off(w):
        return (((w >> 4) & 0xF0) | (w & 0xF))
    s40 = W(0x400C76C8)
    check("C4 strh r3,[r4,#0x40] fields", ((s40 >> 16) & 0xF) == 4 and ((s40 >> 12) & 0xF) == 3 and strh_off(s40) == 0x40 and ((s40 >> 20) & 1) == 0, "0x%08X off 0x%X" % (s40, strh_off(s40)))
    s4a = W(0x400C76CC)
    check("C4 strh r3,[r4,#0x4A] fields", ((s4a >> 16) & 0xF) == 4 and ((s4a >> 12) & 0xF) == 3 and strh_off(s4a) == 0x4A, "0x%08X off 0x%X" % (s4a, strh_off(s4a)))
    check("C4 len mov r1,#0x4000", ((W(0x400C767C) >> 12) & 0xF) == 1 and W(0x400C767C) == 0xE3A01901, "")
    check("C4 base mov r0,r4", W(0x400C7698) == 0xE1A00004, "")
    check("C4 bl target 0x40057D40", is_bl(W(0x400C76D0)) and bl_tgt(W(0x400C76D0), 0x400C76D0) == 0x40057D40, "")
    check("C4 xhalf agrees on bl target", xhalf.branch_target(W(0x400C76D0), 0x400C76D0) == 0x40057D40, "")
    uxth = W(0x40057D60)
    check("C4 uxth r0,r2 fields (Rd=0,Rm=2)", ((uxth >> 12) & 0xF) == 0 and (uxth & 0xF) == 2 and ((uxth >> 24) & 0xF) == 6, "0x%08X" % uxth)
    uxtb = W(0x400C76D4)
    check("C4 uxtb r3,r0 fields (Rd=3,Rm=0)", ((uxtb >> 12) & 0xF) == 3 and (uxtb & 0xF) == 0, "0x%08X" % uxtb)
    check("C4 zeroing precedes sum", 0x400C76C8 < 0x400C76D0 and 0x400C76CC < 0x400C76D0, "")
    check("C4 strh +0x4A follows sum", 0x400C7704 > 0x400C76D0, "")
    check("C4 +0x4A inside 0x4000 extent", 0x4A < 0x4000, "")
    # second-decoder cross-check when capstone present (listing only)
    try:
        import capstone  # type: ignore
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        lis = {}
        for va in (0x40057D60, 0x400C76D4, 0x400C76D8, 0x400C76DC, 0x400C76E0, 0x400C76E4, 0x400C76E8, 0x400C76EC,
                   0x400C76F0, 0x400C76F4, 0x400C76F8, 0x400C76FC, 0x400C7700):
            b = struct.pack("<I", W(va))
            ins = next(md.disasm(b, va))
            lis[va] = (ins.mnemonic, ins.op_str)
        check("C4 capstone agrees uxth", lis[0x40057D60] == ("uxth", "r0, r2"), str(lis[0x40057D60]))
        check("C4 capstone agrees uxtb", lis[0x400C76D4] == ("uxtb", "r3, r0"), str(lis[0x400C76D4]))
        check("C4 capstone agrees ubfx", lis[0x400C76F8][0] == "ubfx", str(lis[0x400C76F8]))
        print("capstone second decoder: present, checked")
    except ImportError:
        print("capstone second decoder: ABSENT (skip; own masks are primary)")
        for nm in ("C4 capstone agrees uxth", "C4 capstone agrees uxtb", "C4 capstone agrees ubfx"):
            check(nm, True, "SKIP capstone absent")

    # ---- CLAIM 2: folds incl truncated correction ----
    ctrl = rebuild(header, cap[0:0x3E00], b"")
    ctrl_sum = sum(ctrl)
    check("C2 control sum == 0x28413", ctrl_sum == 0x28413, "0x%X" % ctrl_sum)
    check("C2 control full-fold == 0x8732 (agent model)", fold_full(ctrl_sum) == 0x8732, "0x%04X" % fold_full(ctrl_sum))
    check("C2 control fw-fold == 0x8532 (firmware model)", fold_fw(ctrl_sum) == 0x8532, "0x%04X" % fold_fw(ctrl_sum))

    a = rebuild(header, dram, bytes(BLOCK_LEN - HEADER_LEN - len(dram)))
    a_sum = sum(a)
    check("C2 var(a) sum == 0x195B8", a_sum == 0x195B8, "0x%X" % a_sum)
    check("C2 var(a) S16 == 0x95B8", (a_sum & 0xFFFF) == 0x95B8, "0x%04X" % (a_sum & 0xFFFF))
    check("C2 var(a) full-fold == 0x9832 (agent number reproduces)", fold_full(a_sum) == 0x9832, "0x%04X" % fold_full(a_sum))
    check("C2 var(a) FW-fold == 0x9732 (MATCHES captured)", fold_fw(a_sum) == CAPTURED_FOLD, "0x%04X" % fold_fw(a_sum))
    fa, ca = ck2_from_full(a_sum)
    check("C2 var(a) FW pair == (0x9732,0x5859)", (fa, ca) == (0x9732, 0x5859), "(0x%04X,0x%04X)" % (fa, ca))
    check("C2 header-zeroed sum == 0xCF1", sum(bytearray(header[:0x40]) + b"\0\0" + header[0x42:0x4A] + b"\0\0" + header[0x4C:]) == 0xCF1, "")
    check("C2 dram sum == 0x188C7", sum(dram) == 0x188C7, "0x%X" % sum(dram))

    today = cap[0x6FA:0x3E00]
    check("C2 today len 0x3706", len(today) == BLOCK_LEN - HEADER_LEN - len(dram), "0x%X" % len(today))
    check("C2 today sum == 0xABC", sum(today) == 0xABC, "0x%X" % sum(today))
    check("C2 today nonzero words == 15", sum(1 for i in range(0, len(today) - 3, 4) if u32(today, i) != 0) == 15, "")
    b = rebuild(header, dram, today)
    b_sum = sum(b)
    check("C2 var(b) sum == 0x1A074", b_sum == 0x1A074, "0x%X" % b_sum)
    check("C2 var(b) full-fold == 0xA332 (agent number)", fold_full(b_sum) == 0xA332, "0x%04X" % fold_full(b_sum))
    check("C2 var(b) FW-fold == 0xA232 (also != 0x9732)", fold_fw(b_sum) == 0xA232, "0x%04X" % fold_fw(b_sum))
    fb, cb = ck2_from_full(b_sum)
    check("C2 var(b) FW pair != captured pair", (fb, cb) != (CAPTURED_FOLD, CAPTURED_CK2), "(0x%04X,0x%04X)" % (fb, cb))
    # uniqueness: only one S16 yields both captured half-words
    both = [s for s in range(0x10000) if ck2_from_full(s) == (CAPTURED_FOLD, CAPTURED_CK2)]
    check("C2 S16 yielding (0x9732,0x5859) is unique == 0x95B8", both == [0x95B8], "[%s]" % ",".join("0x%04X" % s for s in both))
    check("C2 full vs fw differ whenever sum > 0xFFFF (sample)",
          fold_full(0x195B8) != fold_fw(0x195B8), "0x%04X vs 0x%04X" % (fold_full(0x195B8), fold_fw(0x195B8)))
    check("C2 full vs fw agree for sums < 0x10000 (sample)",
          fold_full(0x1234) == fold_fw(0x1234), "0x%04X" % fold_full(0x1234))

    # ---- CLAIM 3: bands + candidates under both models; writer order ----
    fw_band = [s for s in range(0x10000) if fold_fw(s) == CAPTURED_FOLD]
    check("C3 fw band16 == [0x956B,0x9669]", (min(fw_band), max(fw_band), len(fw_band)) == (0x956B, 0x9669, 255),
          "[0x%X,0x%X] n=%d" % (min(fw_band), max(fw_band), len(fw_band)))
    check("C3 var(a) S16 inside fw band", 0x956B <= (a_sum & 0xFFFF) <= 0x9669, "0x%04X" % (a_sum & 0xFFFF))
    full_band = [s for s in range(a_sum - 0x2000, a_sum + 1) if fold_full(s) == CAPTURED_FOLD]
    check("C3 agent band (full model) == [0x1946C,0x1956A]", (min(full_band), max(full_band)) == (0x1946C, 0x1956A),
          "[0x%X,0x%X]" % (min(full_band), max(full_band)))
    check("C3 agent deficit 0x4E..0x14C reproduces under full model",
          (a_sum - max(full_band), a_sum - min(full_band)) == (0x4E, 0x14C),
          "0x%X..0x%X" % (a_sum - max(full_band), a_sum - min(full_band)))
    check("C3 header +0x42 == 0x3828 bs 0x60", u16(header, 0x42) == 0x3828 and sum(header[0x42:0x44]) == 0x60,
          "0x%04X/%x" % (u16(header, 0x42), sum(header[0x42:0x44])))
    check("C3 header +0x44 == 0x3FA3 bs 0xE2", u16(header, 0x44) == 0x3FA3 and sum(header[0x44:0x46]) == 0xE2,
          "0x%04X/%x" % (u16(header, 0x44), sum(header[0x44:0x46])))
    check("C3 header +0x2C == 0x1E7 bs 0xE8", u32(header, 0x2C) == 0x1E7 and sum(header[0x2C:0x30]) == 0xE8, "")
    check("C3 header +0x10 == 0x6FA bs 0x100", u32(header, 0x10) == 0x6FA and sum(header[0x10:0x14]) == 0x100, "")
    cands = [(0x60, "0x19558"), (0xE2, "0x194D6"), (0x142, "0x19476"), (0xE8, "0x194D0"), (0x100, "0x194B8")]
    for bs, want in cands:
        s = a_sum - bs
        check("C3 candidate S=0x%X full-folds to 0x9732" % s, fold_full(s) == 0x9732 and s == int(want, 16),
              "full=0x%04X fw=0x%04X" % (fold_full(s), fold_fw(s)))
        check("C3 candidate S=0x%X FW-folds to 0x9632 (not 0x9732)" % s, fold_fw(s) == 0x9632, "0x%04X" % fold_fw(s))
    # writer-order words: +0x2C store 0x400C75F8 before sum bl; +0x10 store 0x400C8004 before bl finalizer
    w2c = W(0x400C75F8)
    check("C3 +0x2C store word E584302C", w2c == 0xE584302C, "0x%08X" % w2c)
    check("C3 +0x2C store precedes sum bl 0x400C76D0", 0x400C75F8 < 0x400C76D0, "")
    w10 = W(0x400C8004)
    wbl = W(0x400C801C)
    check("C3 +0x10 store word E5845010", w10 == 0xE5845010, "0x%08X" % w10)
    check("C3 method-7 bl targets finalizer 0x400C7394", is_bl(wbl) and bl_tgt(wbl, 0x400C801C) == 0x400C7394, "0x%08X" % wbl)
    check("C3 +0x10 store precedes finalizer bl", 0x400C8004 < 0x400C801C, "")
    # activation writes tags then calls finalizer (ordering paradox note)
    check("C3 activate strh +0x42/+0x44 words", W(0x400C814C) == 0xE1C4A4B2 and W(0x400C8150) == 0xE1C484B4, "")
    check("C3 activate bl finalizer at 0x400C8168", is_bl(W(0x400C8168)) and bl_tgt(W(0x400C8168), 0x400C8168) == 0x400C7394, "")

    failed = [c for c in CHECKS if not c[1]]
    print("\n%d checks, %d failed" % (len(CHECKS), len(failed)))
    for name, ok, detail in CHECKS:
        print("  %s  %s%s" % ("PASS" if ok else "FAIL", name, ("  [" + detail + "]") if detail else ""))
    if failed:
        print("\nVALIDATION: FAIL")
        return 1
    print("\nVALIDATION: all checks green")
    return 0


if __name__ == "__main__":
    sys.exit(main())
