#!/usr/bin/env python3
"""T-270: independent validation of T-267 (the 0x674 block-writer stage trace).

Independent re-derivation harness for research/disassembly/T-267-block-writer.md.
It NEVER imports t267_*; it uses xhalf only for hash-pinned slice loading
(and to demonstrate fail-closed behaviour with a wrong pin), its own A32
decoders for B/BL/BLX(imm), MOVW/MOVT and data-processing immediates, and
capstone as a second decoder on the load-bearing instruction words.

Sections V1..V6 mirror the T-270 claim cards:
  V1  S1 census and both gates (slice-wide branch/literal/MOVW-MOVT census,
      stub route, state-6 USB path, loader descriptor gate, copy block).
  V2  S2 signature search over every held component.
  V3  S3 scoping of the 0x3F000000 window (builder, stack, MMU routine, citation).
  V4  S4 parser magics, checksum and TLV walk against DRAMPAR3V.
  V5  Corrections (T-249 low-page value) and verdict structure.
  V6  Mutation-sensitivity of the load-bearing comparisons (the t267 script
      itself was re-run separately by the validator; see research/validation/T-270.md).

Canonical invocation: python3 -I tests/t270-blockwriter-validation.py
Read-only: no file under firmware/ is written; FPUPDATE.DAT is read in place.
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

import xhalf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM  # noqa: E402

# --- pinned provenance (T-267 §0; re-verified at run time, fail closed) -------
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14910464
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
CAP_SHA = "7e07280ad13eb59142ed99eca7d476a76acf4274d363a57bd42b4397aa3ee0ad"
ZIMG_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
SQFS_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
ORIG_SHA = {  # container-map.md §1 / extraction-manifest sources
    "1.01": "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d",
    "1.20": "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9",
    "1.30": "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b",
    "2.00": "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
}
# container-map.md component table (header fields 0x1C start / 0x24 end / 0x28 dpar)
COMP = {
    "1.01": (0x8D43D20, 0x9ABBF20, 0x9ABC790),
    "1.20": (0x8EA3D20, 0x9C23320, 0x9C23B90),
    "1.30": (0x8E83D20, 0x9C0B920, 0x9C0C270),
    "2.00": (0x8FE3D20, 0x9E1C120, 0x9E1CA70),
}
BLK_LEN = 0x674
VA = 0x40000000


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def read_rel(rel: str) -> bytes:
    with open(os.path.join(REPO, rel), "rb") as f:
        return f.read()


def u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def find_all(hay: bytes, pat: bytes) -> list[int]:
    out, i = [], hay.find(pat)
    while i != -1:
        out.append(i)
        i = hay.find(pat, i + 1)
    return out


def aligned_hits(data: bytes, value: int) -> list[int]:
    pat = struct.pack("<I", value)
    return [i for i in find_all(data, pat) if i % 4 == 0]


# --- own A32 decoders (independent of xhalf / t267) --------------------------

def _sext(v: int, bits: int) -> int:
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def own_branch_target(w: int, va: int) -> int | None:
    """B/BL (cond!=0xF) and BLX(imm) (cond==0xF); bits[27:25]==0b101.
    BLX offset = (imm24<<2)|(H<<1) with H at bit 24."""
    if ((w >> 25) & 0x7) != 0x5:
        return None
    if ((w >> 28) & 0xF) == 0xF:
        imm26 = ((w & 0xFFFFFF) << 2) | (((w >> 24) & 1) << 1)
    else:
        imm26 = (w & 0xFFFFFF) << 2
    return (va + 8 + _sext(imm26, 26)) & 0xFFFFFFFF


def own_mov16(w: int) -> tuple[str, int, int] | None:
    """MOVW/MOVT fields; imm16 = imm4[19:16] : imm12[11:0]."""
    if ((w >> 28) & 0xF) == 0xF or ((w >> 24) & 0xF) != 0x3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    return ("movw" if op == 0x0 else "movt",
            (w >> 12) & 0xF,
            (((w >> 16) & 0xF) << 12) | (w & 0xFFF))


def own_dp_imm(w: int) -> tuple[str, int, int] | None:
    """Data-processing immediate (cmp/cmn/teq/tst/mov/mvn/add/sub/...): returns
    (mnemonic, Rn, expanded immediate)."""
    if ((w >> 26) & 0x3) != 0 or not ((w >> 25) & 1) or ((w >> 28) & 0xF) == 0xF:
        return None
    op = (w >> 21) & 0xF
    names = {0xA: "cmp", 0xB: "cmn", 0x9: "teq", 0x8: "tst",
             0xD: "mov", 0xF: "mvn", 0x4: "add", 0x2: "sub"}
    mn = names.get(op)
    if mn is None or (mn in ("cmp", "cmn", "teq", "tst") and not ((w >> 20) & 1)):
        return None
    imm8, rot = w & 0xFF, (w >> 8) & 0xF
    imm = ((imm8 >> (2 * rot)) | (imm8 << (32 - 2 * rot))) & 0xFFFFFFFF if rot else imm8
    return (mn, (w >> 16) & 0xF, imm)


def branch_census(data: bytes) -> tuple[int, list[int], list[int]]:
    """(n_branch_words, hits_to_0x40000338, hits_to_0x40000200) over all words."""
    n = 0
    h338: list[int] = []
    h200: list[int] = []
    for i in range(len(data) // 4):
        va = VA + i * 4
        t = own_branch_target(u32(data, i * 4), va)
        if t is None:
            continue
        n += 1
        if t == 0x40000338:
            h338.append(va)
        elif t == 0x40000200:
            h200.append(va)
    return n, h338, h200


def gate_value(head_words: list[int]) -> int:
    """Loader gate [0x40000AD4] per 0x4000081C for a 32-word SRAM head:
    r0s selects [+0x14]/[+0x18], r1s [+0x1C]/[+0x20]; both are zero in the
    measured head so the tst branch is immaterial; evaluate both anyway."""
    outs = set()
    for hi in (0x14 // 4, 0x18 // 4):
        for hj in (0x1C // 4, 0x20 // 4):
            r0s, r1s = head_words[hi], head_words[hj]
            outs.add(((r1s + 0x1FC + 3) >> 9) & 0xFFFFFFFF)
    return outs.pop() if len(outs) == 1 else -1


def parse_capture(raw: bytes) -> list[int] | None:
    words: list[int] = []
    prev = None
    for ln in raw.decode("ascii").splitlines():
        if ":" not in ln:
            continue
        left, right = ln.split(":", 1)
        addr = int(left.strip().split()[0], 16)
        if prev is not None and addr != prev + 0x10:
            return None
        prev = addr
        bs = bytes(int(b, 16) for b in right.split())
        if len(bs) != 16:
            return None
        words.extend(struct.unpack("<4I", bs))
    return words


# --- capstone second-decoder helpers ------------------------------------------

_MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def cap1(data: bytes, va: int) -> tuple[str, str]:
    ins = next(_MD.disasm(data[va - VA: va - VA + 4], va))
    return ins.mnemonic, ins.op_str


def cap_range(data: bytes, va: int, n: int) -> list[tuple[int, str, str]]:
    return [(i.address, i.mnemonic, i.op_str)
            for i in _MD.disasm(data[va - VA: va - VA + 4 * n], va)]


def cap_blk(blk: bytes, off: int) -> list[tuple[int, str, str]]:
    """Disassemble the 0x674 block (linked at 0x3F000000) at block offset."""
    va = 0x3F000000 + off
    return [(i.address, i.mnemonic, i.op_str)
            for i in _MD.disasm(blk[off: off + 4], va)]


class Checks:
    def __init__(self) -> None:
        self.rows: list[tuple[str, bool, str]] = []

    def ok(self, cid: str, cond: bool, detail: str = "") -> bool:
        self.rows.append((cid, bool(cond), detail))
        return bool(cond)

    def fails(self) -> int:
        return sum(1 for _, c, _ in self.rows if not c)


def main() -> int:
    C = Checks()

    # ---------- inputs, fail closed -----------------------------------------
    app = xhalf.load_slice("app")  # raises on any size/SHA mismatch
    A = app.read(0, app.size)
    C.ok("I1 APP slice hash+size pinned (xhalf.load_slice)",
         app.sha256 == APP_SHA and len(A) == APP_SIZE,
         "%d B sha %s" % (len(A), app.sha256))
    upd = xhalf.load_slice("upd")
    U = upd.read(0, upd.size)
    C.ok("I2 UPD slice hash pinned (xhalf.load_slice)", upd.sha256 == UPD_SHA,
         "%d B sha %s" % (len(U), upd.sha256))
    # fail-closed demonstration: wrong pin must raise, never analyse
    refused = False
    try:
        xhalf.Slice("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
                    expected_sha256="00" * 32, expected_size=APP_SIZE).verify()
    except xhalf.ArtifactError:
        refused = True
    C.ok("I3 fail-closed: wrong slice pin raises ArtifactError", refused, "refused")

    cap_raw = read_rel("research/captures/boundedread-stage3b-capture-2026-12-01.txt")
    C.ok("I4 capture file hash", sha256(cap_raw) == CAP_SHA, sha256(cap_raw))
    cap = parse_capture(cap_raw)
    C.ok("I5 capture structure 26x16B consecutive +0x10", cap is not None and len(cap) == 104,
         "%s words" % (len(cap) if cap else "parse-fail"))
    head = cap[16:48] if cap and len(cap) == 104 else []
    req = cap[:16] if cap else []
    C.ok("I6 capture request block carries RD 0x3F000000 len 0x160",
         0x3F000000 in req and 0x160 in req, "%s" % [hex(x) for x in req])

    def W(va: int) -> int:
        return u32(A, va - VA)

    # ---------- V1: census and gates -----------------------------------------
    # decoder known-answer controls (my own branch decoder)
    C.ok("V1.1 own-decoder KNOWN-ANSWER 0xEA000041@0x4000022C -> 0x40000338",
         own_branch_target(0xEA000041, 0x4000022C) == 0x40000338, "pc+0x104")
    C.ok("V1.2 own-decoder BLX(imm) H=1 control 0xFB000000@0x40000000 -> 0x4000000A",
         own_branch_target(0xFB000000, 0x40000000) == 0x4000000A, "H<<1 bit1")
    C.ok("V1.3 own-decoder BL control 0xEB000000@0x40000000 -> 0x40000008",
         own_branch_target(0xEB000000, 0x40000000) == 0x40000008, "link bit ignored")

    n_br, h338, h200 = branch_census(A)
    C.ok("V1.4 branch-word census total == 510336 over 3,727,616 words",
         len(A) // 4 == 3727616 and n_br == 510336,
         "words=%d branches=%d" % (len(A) // 4, n_br))
    C.ok("V1.5 exactly ONE direct branch targets 0x40000338 (at 0x4000022C)",
         h338 == [0x4000022C], "%s" % [hex(x) for x in h338])
    C.ok("V1.6 NO direct branch targets 0x40000200", h200 == [], "%s" % [hex(x) for x in h200])
    mn, op = cap1(A, 0x4000022C)
    C.ok("V1.7 second decoder: capstone 0x4000022C is b -> 0x40000338",
         mn == "b" and "0x40000338" in op, "%s %s" % (mn, op))

    C.ok("V1.8 literal 0x40000200 exactly once (0x401ED170)",
         aligned_hits(A, 0x40000200) == [0x1ED170],
         "%s" % [hex(x) for x in aligned_hits(A, 0x40000200)])
    C.ok("V1.9 literal 0xB34 exactly twice (0x400007D4, 0x401ED16C)",
         aligned_hits(A, 0x00000B34) == [0x7D4, 0x1ED16C],
         "%s" % [hex(x) for x in aligned_hits(A, 0x00000B34)])
    C.ok("V1.10 literal 0x3F000674 at {0x400007A4, 0x40003494}",
         aligned_hits(A, 0x3F000674) == [0x7A4, 0x3494],
         "%s" % [hex(x) for x in aligned_hits(A, 0x3F000674)])
    C.ok("V1.11 literal 0x40E37C00 nine hits incl. loader pool 0x400007D0",
         aligned_hits(A, 0x40E37C00) == [0x7D0, 0x1DA8, 0x1DBC, 0x1DCC, 0x1DDC,
                                         0x1DEC, 0x1E00, 0x1E3C, 0x2154],
         "%d hits" % len(aligned_hits(A, 0x40E37C00)))

    # MOVW/MOVT scan (own decoder, forward same-Rd within 16 words)
    mv = []
    for i in range(len(A) // 4):
        m = own_mov16(u32(A, i * 4))
        if m is None or m[0] != "movw":
            continue
        rd = m[1]
        for j in range(1, 17):
            if i + j >= len(A) // 4:
                break
            m2 = own_mov16(u32(A, (i + j) * 4))
            if m2 and m2[0] == "movt" and m2[1] == rd:
                v = (m2[2] << 16) | m[2]
                if v in (0x40000200, 0x40000338, 0x40000000, 0x3F000000):
                    mv.append((VA + i * 4, VA + (i + j) * 4, v))
                break
    C.ok("V1.12 only MOVW/MOVT pair builds 0x40000000 (VBAR @0x40000F2C/F30)",
         mv == [(0x40000F2C, 0x40000F30, 0x40000000)], "%s" % [(hex(a), hex(b), hex(v)) for a, b, v in mv])
    seg = cap_range(A, 0x40000F2C, 3)
    C.ok("V1.13 second decoder: movw/movt + mcr p15,c12 (VBAR)",
         [s[1] for s in seg] == ["movw", "movt", "mcr"] and "c12" in seg[2][2],
         "%s" % " | ".join("%s %s" % (s[1], s[2]) for s in seg))

    # stub special case
    stub = {0x401ED130: 0xE59F3034, 0x401ED134: 0xE12FFF33, 0x401ED144: 0xE3540101,
            0x401ED148: 0x1A000001, 0x401ED14C: 0xE59F301C, 0x401ED150: 0xE12FFF33,
            0x401ED154: 0xE12FFF34, 0x401ED16C: 0x00000B34, 0x401ED170: 0x40000200}
    bad = [a for a, w in stub.items() if W(a) != w]
    C.ok("V1.14 stub words: pbaseBuf==0x40000000 -> blx 0x40000200 (lit 0x401ED170)",
         not bad, "mismatches %s" % [hex(a) for a in bad])
    seg = cap_range(A, 0x401ED144, 5)
    C.ok("V1.15 second decoder: cmp/bne/ldr/blx/blx shape in stub",
         [s[1] for s in seg] == ["cmp", "bne", "ldr", "blx", "blx"],
         "%s" % " | ".join("%s %s" % (s[1], s[2]) for s in seg))

    # USB path: bRequest 0xFD compare (upstream) + arithmetic wIndex dispatch
    C.ok("V1.16 bRequest compare raw E35100FD (cmp r1,#0xFD) @0x401E1A34",
         W(0x401E1A34) == 0xE35100FD and own_dp_imm(W(0x401E1A34)) == ("cmp", 1, 0xFD),
         "own decoder + raw word")
    seg = cap_range(A, 0x401E1B00, 4)
    C.ok("V1.17 second decoder: wIndex guard sub r3,r6,#0x4F0/#4; cmp #1",
         seg[0] == (0x401E1B00, "sub", "r3, r6, #0x4f0") and seg[2][1] == "cmp",
         "%s" % " | ".join("%s %s" % (s[1], s[2]) for s in seg))
    tbl = [W(0x401E1B60 + 4 * k) for k in range(7)]
    C.ok("V1.18 7-entry dispatch table 0x401E1B60, [6]=0x401E1D20 (wIndex 0x4F7)",
         tbl == [0x401E1B7C, 0x401E1BA0, 0x401E1BB4, 0x401E1CA8, 0x401E1CE4,
                 0x401E1DA8, 0x401E1D20], "%s" % [hex(x) for x in tbl])
    h = {0x401E1D60: 0xE2840008, 0x401E1D74: 0xE584003C, 0x401E1D98: 0xE3A02006,
         0x401E1DA0: 0xE5C32000, 0x401E2000: 0x40D79B21}
    badh = [a for a, w in h.items() if W(a) != w]
    C.ok("V1.19 0x4F7 handler: +0x3C:=payload+8; state byte [0x40D79B21]:=6",
         not badh and W(0x401E1D9C) == 0xE59F325C, "mismatches %s" % [hex(a) for a in badh])
    C.ok("V1.20 state-6 entry defaults pbaseBuf=0x40000000 when struct+0x3C==0",
         W(0x401E1F58) == 0xE594303C and W(0x401E1F60) == 0xE3530000 and
         W(0x401E1F64) == 0x059F3098 and
         W(0x401E1F68) == 0x03A02101 and W(0x401E1F6C) == 0x0583203C,
         "ldr/cmp/ldreq/moveq/streq")
    C.ok("V1.21 state-6 0x4000 memcpy to 0x3F000000 then wrapper blx",
         W(0x401E1FAC) == 0xE3A02901 and W(0x401E1FB0) == 0xE2811B02 and
         W(0x401E1FB8) == 0xE3A0043F and W(0x401E1FBC) == 0xE12FFF33 and
         W(0x401E1FD8) == 0xE59FC104 and W(0x401E1FDC) == 0xE12FFF3C and
         W(0x401E20E4) == 0x401EB1EC,
         "mov r2,#0x4000; add r1,#0x800; mov r0,#0x3F000000; blx; ldr ip,=0x401EB1EC; blx ip")
    C.ok("V1.22 same struct 0x40FD0D50 from USB path and state-6 pools",
         W(0x401E2004) == 0x40FD0D50 and W(0x401E1D6C) == 0xE59F4290,
         "both ldr pools -> 0x401E2004")

    # loader gates
    C.ok("V1.23 loader entry ldr r6,=0x40000AD0; check ldr/cmp/beq 0x40000768",
         W(0x40000338) == 0xE59F6450 and W(0x40000790) == 0x40000AD0 and
         W(0x40000344) == 0xE5961004 and W(0x40000348) == 0xE3510000 and
         own_branch_target(W(0x4000034C), 0x4000034C) == 0x40000768 and
         W(0x40000768) == 0xE3A03002,
         "r6->0x40000AD0 so [r6,#4]==[0x40000AD4]; bail mov r3,#2")
    gate_w = {0x40000824: 0xE3A0343F, 0x40000828: 0xE3100002, 0x4000082C: 0xE593200C,
              0x40000830: 0x15930018, 0x40000834: 0x05930014, 0x40000838: 0x15931020,
              0x4000083C: 0x0593101C, 0x40000840: 0xE0000092, 0x40000848: 0xE2811F7F,
              0x40000850: 0xE2811003, 0x40000858: 0xE1A014A1, 0x40000868: 0xE5831004,
              0x40000844: 0xE59F3028}
    badg = [a for a, w in gate_w.items() if W(a) != w]
    C.ok("V1.24 gate words: SRAM +0xC/+0x14..+0x20, mul, +0x1FC/+3, lsr#9, str[r3,#4]",
         not badg, "mismatches %s" % [hex(a) for a in badg])
    C.ok("V1.25 gate retarget ldr r3,=0x40000AD0 @0x40000844 (pool 0x40000874)",
         W(0x40000874) == 0x40000AD0, "pool=%08x" % W(0x40000874))
    C.ok("V1.26 measured head words: [0x14..0x20]==0, [+0xC]=0x13, magic IPC- @+4",
         len(head) == 32 and head[1] == 0x4950432D and head[3] == 0x13 and
         head[5] == 0 and head[6] == 0 and head[7] == 0 and head[8] == 0,
         "head[1..8]=%s" % [hex(x) for x in head[1:9]])
    C.ok("V1.27 gate value on measured normal-boot head == 0 (gate FAILS)",
         gate_value(head) == 0, "[0x40000AD4] <- %#x" % gate_value(head))

    # copy block + BSS zero + exit
    copy_w = {0x400005F4: 0xE59F11B0, 0x400005F8: 0xE59F21A4, 0x400005FC: 0xE59FE1CC,
              0x40000604: 0xE79E0003, 0x40000608: 0xE7830001, 0x4000060C: 0xE2833004,
              0x40000614: 0xE15C0002, 0x4000061C: 0x1AFFFFF8, 0x400007A4: 0x3F000674,
              0x400007AC: 0x3F000000, 0x400007D0: 0x40E37C00, 0x400007D4: 0x00000B34}
    badc = [a for a, w in copy_w.items() if W(a) != w]
    C.ok("V1.28 copy loop words + pools (dest 0x3F000000..0x3F000674, src 0x40E37C00)",
         not badc, "mismatches %s" % [hex(a) for a in badc])
    C.ok("V1.29 BSS zero from exactly blob base (bounds 0x00E37C00/0x00E68858)",
         W(0x40000B1C) == 0x00E37C00 and W(0x40000B2C) == 0x00E68858 and
         W(0x40000688) == 0xE592301C and W(0x4000068C) == 0xE592202C,
         "align-up end 0x00E68880")
    C.ok("V1.30 loader ends blx 0x40000000 (mov r3,#0x40000000 @0x40000760)",
         W(0x40000760) == 0xE3A03101 and cap1(A, 0x40000760) == ("mov", "r3, #0x40000000") and
         W(0x40000764) == 0xEA000008 and own_branch_target(W(0x40000764), 0x40000764) == 0x4000078C and
         W(0x4000078C) == 0xE12FFF33,
         "rotated-imm E3A03101 == mov r3,#0x40000000")

    # ---------- V2: signature search -----------------------------------------
    blk = A[0xE37C00:0xE37C00 + BLK_LEN]
    blk_sha = sha256(blk)
    C.ok("V2.1 block 0x674 B at slice 0xE37C00, SHA d84750d2...",
         len(blk) == BLK_LEN and blk_sha ==
         "d84750d2654065b9908e6d7651af2bc1aa9ac517e7561b563e5cb97008b79a6b",
         "%d B sha %s" % (len(blk), blk_sha))
    tail = blk[0x80:]
    C.ok("V2.2 APP: full block once (0xE37C00), tail once (0xE37C80)",
         find_all(A, blk) == [0xE37C00] and find_all(A, tail) == [0xE37C80],
         "full=%s tail=%s" % ([hex(x) for x in find_all(A, blk)], [hex(x) for x in find_all(A, tail)]))

    updwin_sha = {}
    for ver in ("1.01", "1.20", "1.30", "2.00"):
        raw = read_rel("firmware/original/%s/FPUPDATE.DAT" % ver)
        C.ok("V2.3 %s FPUPDATE.DAT sha pinned" % ver, sha256(raw) == ORIG_SHA[ver],
             sha256(raw)[:16])
        updwin_sha[ver] = sha256(raw[0x200:0xA2C00])
        c0, c1, dpar = COMP[ver]
        hdr = (u32(raw, 0x1C), u32(raw, 0x24), u32(raw, 0x28))
        C.ok("V2.4 %s header fields 0x1C/0x24/0x28 match container-map" % ver,
             hdr == (c0, c1, dpar), "%s" % [hex(x) for x in hdr])
        hits = find_all(raw[c0:c1], blk)
        want = (c1 - c0) - (0x780 if ver == "1.20" else 0x800)
        C.ok("V2.5 %s APP block once at component end-%s" % (ver, hex(0x780 if ver == "1.20" else 0x800)),
             len(hits) == 1 and hits == [want] and raw[c0 + hits[0]: c0 + hits[0] + BLK_LEN] == blk,
             "hits=%s want=%#x" % ([hex(x) for x in hits], want))
    C.ok("V2.6 updater window [0x200,0xA2C00) identical all 4 versions == slice",
         len(set(updwin_sha.values())) == 1 and updwin_sha["2.00"] == UPD_SHA,
         "%s" % {k: v[:12] for k, v in updwin_sha.items()})
    frag = blk[0x80:0xA0]
    C.ok("V2.7 updater window: 0 hits (full/tail/fragment) + 0 aligned lits",
         find_all(U, blk) == [] and find_all(U, tail) == [] and find_all(U, frag) == [] and
         aligned_hits(U, 0x40E37C00) == [] and aligned_hits(U, 0x3F000674) == [] and
         aligned_hits(U, 0x00000B34) == [] and aligned_hits(U, 0x3F000000) == [],
         "0/0/0; lits 0/0/0/0")
    zimg = read_rel("firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin")
    sqfs = read_rel("firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin")
    C.ok("V2.8 zImage sha pinned + 0 hits", sha256(zimg) == ZIMG_SHA and
         find_all(zimg, blk) == [] and find_all(zimg, tail) == [] and find_all(zimg, frag) == [],
         "%d B sha %s" % (len(zimg), sha256(zimg)[:16]))
    C.ok("V2.9 SquashFS sha pinned + 0 hits", sha256(sqfs) == SQFS_SHA and
         find_all(sqfs, blk) == [] and find_all(sqfs, tail) == [] and find_all(sqfs, frag) == [],
         "%d B sha %s" % (len(sqfs), sha256(sqfs)[:16]))

    # ---------- V3: window scoping -------------------------------------------
    seg = cap_range(A, 0x400010A0, 0x7)
    mnem = [s[1] for s in seg]
    C.ok("V3.1 builder: movw r1,#0x5615 then store loop, NO movt on r1 (r1=0x00005615)",
         W(0x400010A4) == 0xE3051615 and "movt" not in mnem and
         cap1(A, 0x400010A4) == ("movw", "r1, #0x5615"),
         "MOVW zeroes top half (A32 rule); T-249 value has no movt source")
    C.ok("V3.2 builder pools: L1[0] desc 0x3F006001, L2 filler 0x3F005415, L1[0x3F0] 0x3F006401",
         W(0x40001138) == 0x3F006001 and W(0x4000113C) == 0x3F005415 and W(0x40001148) == 0x3F006401,
         "L2 bases (desc & ~0x3FF): %#x / %#x" %
         (W(0x40001138) & ~0x3FF, W(0x40001148) & ~0x3FF))
    C.ok("V3.3 L1 stores: [L1+0]=0x3F006001; [L1+0xFC0 (idx 0x3F0)]=0x3F006401",
         W(0x400010E4) == 0xE5832000 and W(0x40001124) == 0xE5832FC0,
         "str r2,[r3] / str r2,[r3,#0xFC0]")
    seg = cap_range(A, 0x40000EC0, 9)
    C.ok("V3.4 reset: mrc MPIDR (c0,c0,5) then sp=0x3F010000 before MMU builder",
         seg[0][1] == "mrc" and seg[0][2] == "p15, #0, r1, c0, c0, #5" and
         cap1(A, 0x40000EC4) == ("movw", "sp, #0") and
         cap1(A, 0x40000EC8) == ("movt", "sp, #0x3f01") and
         own_branch_target(W(0x40000EF0), 0x40000EF0) == 0x40001180 and
         own_branch_target(W(0x40000EF4), 0x40000EF4) == 0x4000147C,
         "MPIDR not MIDR; sp 0x3F010000")
    bm = [s[1] for s in cap_range(A, 0x40000ED4, 7)]
    C.ok("V3.5 banked stacks sub/msr(sp_irq,fiq,abt,und) before builder",
         bm == ["sub", "sub", "sub", "msr", "msr", "msr", "msr"],
         "%s" % bm)
    C.ok("V3.6 MMU pool TTBR0 0x3F00404A, SCTLR 0x20C5187D",
         W(0x40001474) == 0x3F00404A and W(0x40001478) == 0x20C5187D, "raw pools")
    sym = blk[0x34:0x70]
    apmu = A[0x143C:0x1478]
    diff = [i for i in range(0x3C) if sym[i] != apmu[i]]
    C.ok("V3.7 block 0x34..0x70 == APP 0x4000143C except TTBCR bytes +0x14..16,+0x19",
         diff == [0x14, 0x15, 0x16, 0x19] and u32(sym, 0x18) != u32(apmu, 0x18),
         "diff=%s (mov r3,#0x21 vs orr r0,r0,#0x20)" % [hex(x) for x in diff])
    t134 = read_rel("research/disassembly/T-134-threadx-mailbox-alias.md").decode("utf-8", "replace")
    C.ok("V3.8 Linux citation faithful to T-134 §4 (0xF1000000/0x3F000000/0x10000/0x0A)",
         all(s in t134 for s in ("0xF1000000", "0x3F000000", "0x10000", "0x0A",
                                 "spca6500_internal_map")),
         "citation, not re-derivation (Image not held)")

    # ---------- V4: parser / DRAMPAR3V ---------------------------------------
    C.ok("V4.1 magics +484='PAR3' +488='DRAM' (LE words)",
         u32(blk, 0x484) == 0x33524150 and u32(blk, 0x488) == 0x4D415244,
         "%08x %08x" % (u32(blk, 0x484), u32(blk, 0x488)))
    C.ok("V4.2 parser header words ldr r7/r8 cmp/cmpeq bne 0x3F00047C",
         u32(blk, 0xA8) == 0xE59F73D4 and u32(blk, 0xAC) == 0xE59F83D4 and
         u32(blk, 0xCC) == 0xE1560008 and u32(blk, 0xD0) == 0x01500007 and
         u32(blk, 0xD8) == 0x1A0000E7,
         "pools -> 0x3F000484/0x3F000488 by VA+8+imm")
    C.ok("V4.3 checksum loop words ldrh/add/cmp/blo/uxth/cmp/bne",
         u32(blk, 0x118) == 0xE0D310B2 and u32(blk, 0x11C) == 0xE0844001 and
         u32(blk, 0x124) == 0x3AFFFFFB and u32(blk, 0x128) == 0xE6FF4074 and
         u32(blk, 0x12C) == 0xE1560004 and u32(blk, 0x130) == 0x1A0000D1,
         "[base+0x10, base+0x0E+len), exclusive end")
    raw200 = read_rel("firmware/original/2.00/FPUPDATE.DAT")
    dpar = raw200[COMP["2.00"][2]: COMP["2.00"][2] + 0x800]
    w0, w1, w2 = struct.unpack_from("<3I", dpar, 0)
    dlen, dsum = w2 & 0xFFFF, w2 >> 16
    calc = sum(struct.unpack_from("<%dH" % (((0x0E + dlen) - 0x10) // 2), dpar, 0x10)) & 0xFFFF
    C.ok("V4.4 DRAMPAR3V header 'DRAM'+'PAR3'+'V'; +8=0x6F8B0356",
         w0 == 0x4D415244 and w1 == 0x33524150 and dpar[8:9] == b"V" and w2 == 0x6F8B0356,
         "off %#x len %#x" % (COMP["2.00"][2], dlen))
    C.ok("V4.5 checksum reproduces stored 0x6F8B exactly", calc == dsum == 0x6F8B,
         "calc %#x" % calc)
    pos, end, nrec, ops, invalid = 0x10, 0x10 + dlen, 0, {}, None
    while pos < end and nrec < 2000:
        hw = struct.unpack_from("<H", dpar, pos)[0]
        op, low = hw >> 12, hw & 0xFFF
        ops[op] = ops.get(op, 0) + 1
        if op == 1: size = 2
        elif op == 4: size = 3
        elif op == 5: size = 4
        elif op == 6: size = 6
        elif op == 7:
            by = dpar[pos + 2]
            size = 3 + ((by & 0x3F) + 1) * {2: 4, 1: 2}.get(by >> 6, 1)
        elif op == 8: size = 4
        elif op == 9: size = 6
        elif op == 10: size = 10
        elif op == 11: size = {1: 10, 2: 10, 3: 10, 4: 2, 5: 7}.get((hw >> 8) & 0xF, 2)
        elif 12 <= op <= 15: size = 2
        else: invalid = op; break
        pos += size
        nrec += 1
    C.ok("V4.6 TLV walk: 169 records ending exactly at base+0x366, no rejected op",
         invalid is None and nrec == 169 and pos == 0x366 and
         ops == {1: 8, 4: 36, 5: 4, 6: 106, 8: 4, 10: 5, 11: 5, 15: 1},
         "n=%d pos=%#x ops=%s" % (nrec, pos, sorted(ops.items())))
    tbl = [u32(blk, 0x170 + 4 * k) for k in range(15)]
    C.ok("V4.7 dispatcher jump table 15 entries in-block; ops 2/3 -> fail 0x3F00047C",
         all(0x3F000000 <= t < 0x3F000674 for t in tbl) and tbl[1] == tbl[2] == 0x3F00047C,
         "%s" % [hex(x) for x in tbl[:4]])
    C.ok("V4.8 dispatcher reads [0x3F00E2C0+0xC/+0x10] (pools 0x5F8/0x630)",
         u32(blk, 0x48C) == 0xE59F3164 and u32(blk, 0x5F8) == 0x3F00E2C0 and
         u32(blk, 0x630) == 0x3F00E2C0 and
         cap_blk(blk, 0x48C)[0][1:] == ("ldr", "r3, [pc, #0x164]"),
         "ldr r3,[pc,#0x164] -> pool 0x3F0005F8")
    reg = [0x400490E0, 0x40049170, 0x400491B0, 0x40049240, 0x40049280, 0x40049368]
    C.ok("V4.9 APP normal code literals 0x3F00E2C0 (6 sites, [0x400490B4,0x40049358))",
         all(W(a) == 0x3F00E2C0 for a in reg) and
         cap1(A, 0x400490B8) == ("ldr", "r4, [pc, #0x20]"),
         "%s" % [hex(a) for a in reg])
    store_words = [W(0x40049120), W(0x40049160), W(0x400491F0), W(0x40049230)]
    C.ok("V4.10 APP stores +0xC/+0x14/+0x10/+0x18 into the struct",
         store_words == [0xE587000C, 0xE5853014, 0xE5870010, 0xE5853018],
         "%s" % [hex(x) for x in store_words])

    # ---------- V5: corrections and verdict structure -------------------------
    t249 = read_rel("research/disassembly/T-249-memory-read-payload.md").decode("utf-8", "replace")
    t161 = read_rel("research/disassembly/T-161-lowva-call.md").decode("utf-8", "replace")
    C.ok("V5.1 T-249 §7.4 prints 0x3F005615 (the value under correction)",
         "0x3F005615" in t249, "text fact")
    C.ok("V5.2 T-161 reads 16x0x00005615 at PA 0 (stands)",
         "0x00005615" in t161 and "PA 0" in t161, "text fact")
    C.ok("V5.3 bytes decide: builder stores 0x00005615 (V3.1) -> correction validated",
         W(0x400010A4) == 0xE3051615 and W(0x40001138) == 0x3F006001,
         "no instruction sets r1 top to 0x3F00")
    t267 = read_rel("research/disassembly/T-267-block-writer.md").decode("utf-8", "replace")
    C.ok("V5.4 verdict structure: overall INCONCLUSIVE with (a)(b)(c) recorded",
         "INCONCLUSIVE" in t267 and "Leading PROVISIONAL candidate" in t267,
         "text fact")

    # ---------- V6: mutation sensitivity of every load-bearing comparison ----
    mut = bytearray(A)
    struct.pack_into("<I", mut, 0x4000022C - VA, 0xEA000040)  # retarget 0x40000338->0x40000334
    _, mh338, _ = branch_census(bytes(mut))
    C.ok("V6.1 census sensitive: +1 flipped branch word -> 0 hits to 0x40000338",
         mh338 == [], "%s" % [hex(x) for x in mh338])
    mut2 = bytearray(A)
    struct.pack_into("<I", mut2, 0x1ED170, 0x40000204)  # stub literal 0x40000200->...04
    C.ok("V6.2 literal census sensitive: flipped pool -> 0 hits for 0x40000200",
         aligned_hits(bytes(mut2), 0x40000200) == [], "was [0x1ed170]")
    nmut = bytearray(blk)
    nmut[0x90] ^= 0x01
    C.ok("V6.3 needle search sensitive: 1 flipped byte -> 0 hits (was 1)",
         find_all(A, bytes(nmut)) == [] and find_all(A, blk) == [0xE37C00],
         "mutated 0; unmutated 1")
    C.ok("V6.4 gate sensitive to the r1s words: head[7]=head[8]=1 -> [0x40000AD4]=1",
         gate_value([*head[:7], 1, 1, *head[9:]]) == 1, "was 0 on measured head")
    C.ok("V6.4b gate partial flip (only head[7]=1) is tst-ambiguous (-1), not silently 0/1",
         gate_value([*head[:7], 1, *head[8:]]) == -1,
         "measured head is unanimous-0 on both branches (words 7,8 both 0)")
    dmut = bytearray(dpar)
    dmut[0x20] ^= 0x01
    calc_m = sum(struct.unpack_from("<%dH" % (((0x0E + dlen) - 0x10) // 2),
                                    bytes(dmut), 0x10)) & 0xFFFF
    C.ok("V6.5 checksum sensitive: 1 flipped payload byte -> calc != stored",
         calc_m != dsum, "calc %#x vs stored %#x" % (calc_m, dsum))

    print("T-270 independent validation (APP %s)" % app.sha256)
    print("block sha256 %s (%d B)" % (blk_sha, len(blk)))
    for cid, cond, detail in C.rows:
        print("  %-4s %s [%s]" % ("PASS" if cond else "FAIL", cid, detail))
    print("  %d checks, %d failed" % (len(C.rows), C.fails()))
    return 0 if C.fails() == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
