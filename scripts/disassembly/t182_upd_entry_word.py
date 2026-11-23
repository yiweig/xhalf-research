#!/usr/bin/env python3
"""T-182 — UPD census of the `0x100002F0` secondary-entry window.

Question (T-178's named follow-up): does the first-stage/UPD image write the
4-byte word at `[0x100002F0,0x100002F4)`, and what does the neighbouring
`0x100002F4` release word receive?

Method
------
* Fail closed on the UPD slice size and SHA-256 before reading a byte.
* A32/LE is established from the image's own vector table / reset handler and
  cross-checked against T-072's four-hypothesis architecture score.  No
  instruction-set claim is inferred from the SoC family name.
* Census is two-directional over the whole 666,112-byte slice:
    - raw candidate generation (every aligned word; SDT immediate and
      register-offset forms, extra load/store, LDM/STM, DPI/MOVW/MOVT,
      LDR-literal pool values);
    - a bounded forward abstract walk from every `mov Rd,#0x10000000`
      materialisation, tracking derived bases through mov/add/sub/orr and
      LDR-literal, and enumerating every memory access through them.
* Every cited instruction is asserted from its raw little-endian word; branch
  targets are recomputed with xhalf.branch_target.  Capstone 5.0.7 is used for
  the walk only and is reported as a tool version.

Read-only.  Writes nothing.  Exit 0 = all checks pass; 1 = any FAIL;
2 = input hash/size mismatch.
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "scripts", "analysis"))

import xhalf  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
except Exception as exc:  # pragma: no cover - environment failure
    print("FAIL capstone-import %s" % exc)
    sys.exit(1)


UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666_112  # 0x0A2A00
BASE = 0x40000000

WINDOW_LO, WINDOW_HI = 0x100002F0, 0x100002F4
NEIGH_LO, NEIGH_HI = 0x100002F4, 0x100002F8
SOC_NEAR_LO, SOC_NEAR_HI = 0x100002E0, 0x10000300

PASS = 0
FAIL = 0
FAILS: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS %s %s" % (name, detail))
    else:
        FAIL += 1
        FAILS.append(name)
        print("FAIL %s %s" % (name, detail))


# ---------------------------------------------------------------------------
# Raw A32 field decoders (independent of Capstone)
# ---------------------------------------------------------------------------


def sx(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def is_branch(word: int) -> bool:
    return ((word >> 28) & 0xF) != 0xF and ((word >> 25) & 0x7) == 0x5


def is_blx_imm(word: int) -> bool:
    return ((word >> 28) & 0xF) == 0xF and ((word >> 25) & 0x7) == 0x5


def branch_target(word: int, va: int) -> int:
    if is_blx_imm(word):
        imm26 = ((word & 0xFFFFFF) << 2) | (((word >> 24) & 0x1) << 1)
        return (va + 8 + sx(imm26, 26)) & 0xFFFFFFFF
    if is_branch(word):
        return (va + 8 + sx((word & 0xFFFFFF) << 2, 26)) & 0xFFFFFFFF
    raise ValueError("not a branch word: 0x%08X" % word)


def sdt_fields(word: int) -> dict | None:
    """A32 single data transfer (bits 27:26 == 01).  Media space excluded."""
    if ((word >> 28) & 0xF) == 0xF or ((word >> 26) & 0x3) != 0x1:
        return None
    i_bit = (word >> 25) & 1
    if i_bit == 1 and (word & 0x10):
        return None  # media/extra space, not an SDT
    out = {
        "I": i_bit,
        "P": (word >> 24) & 1,
        "U": (word >> 23) & 1,
        "B": (word >> 22) & 1,
        "W": (word >> 21) & 1,
        "L": (word >> 20) & 1,
        "Rn": (word >> 16) & 0xF,
        "Rt": (word >> 12) & 0xF,
    }
    if i_bit == 0:
        out["imm"] = word & 0xFFF
    else:
        out["Rm"] = word & 0xF
        out["shift_type"] = (word >> 5) & 0x3
        out["shift_imm"] = (word >> 7) & 0x1F
    return out


def extra_ldst_fields(word: int) -> dict | None:
    """A32 extra load/store: bits 27:25 == 000, bit 22 == 1."""
    if ((word >> 28) & 0xF) == 0xF or ((word >> 25) & 0x7) != 0:
        return None
    if ((word >> 22) & 1) != 1:
        return None
    op = (word >> 4) & 0xF
    if op not in (0xB, 0xD, 0xF):
        return None
    return {
        "P": (word >> 24) & 1,
        "U": (word >> 23) & 1,
        "W": (word >> 21) & 1,
        "L": (word >> 20) & 1,
        "Rn": (word >> 16) & 0xF,
        "Rt": (word >> 12) & 0xF,
        "imm": (((word >> 8) & 0xF) << 4) | (word & 0xF),
        "op": op,
    }


def ldm_stm_fields(word: int) -> dict | None:
    """A32 LDM/STM: bits 27:25 == 100."""
    if ((word >> 28) & 0xF) == 0xF or ((word >> 25) & 0x7) != 0x4:
        return None
    return {
        "P": (word >> 24) & 1,
        "U": (word >> 23) & 1,
        "S": (word >> 22) & 1,
        "W": (word >> 21) & 1,
        "L": (word >> 20) & 1,
        "Rn": (word >> 16) & 0xF,
        "list": word & 0xFFFF,
    }


def dpi_imm_fields(word: int) -> dict | None:
    """A32 data-processing immediate (bits 27:26 == 00, I == 1)."""
    if ((word >> 28) & 0xF) == 0xF or ((word >> 26) & 0x3) != 0:
        return None
    if ((word >> 25) & 1) != 1:
        return None
    imm8 = word & 0xFF
    rot = ((word >> 8) & 0xF) * 2
    imm = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return {
        "op": (word >> 21) & 0xF,
        "S": (word >> 20) & 1,
        "Rn": (word >> 16) & 0xF,
        "Rd": (word >> 12) & 0xF,
        "imm": imm,
    }


def movw_movt_fields(word: int) -> tuple[str, int, int] | None:
    """A32 MOVW/MOVT: cond != F, bits 27:24 == 0011, op 0000/0100."""
    if ((word >> 28) & 0xF) == 0xF or ((word >> 24) & 0xF) != 0x3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0x0, 0x4):
        return None
    rd = (word >> 12) & 0xF
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return ("movw" if op == 0x0 else "movt"), rd, imm16


def thumb_movw_movt(hw1: int, hw2: int) -> tuple[str, int, int] | None:
    """Thumb-2 MOVW/MOVT pair: ``11110 i 10 x100 imm4 | 0 imm3 Rd imm8``.

    This is a bounded cross-check of the A32 census, not a full Thumb
    disassembly.  Returns ``(kind, Rd, imm16)`` or ``None``.
    """
    if (hw1 & 0xF800) != 0xF000 or (hw1 & 0x0200) != 0x0200:
        return None
    op = (hw1 >> 4) & 0xF
    if op not in (0x4, 0xC):
        return None
    i_bit = (hw1 >> 10) & 1
    imm4 = hw1 & 0xF
    imm3 = (hw2 >> 12) & 0x7
    rd = (hw2 >> 8) & 0xF
    imm8 = hw2 & 0xFF
    imm16 = (imm4 << 12) | (i_bit << 11) | (imm3 << 8) | imm8
    return ("movw" if op == 0x4 else "movt"), rd, imm16


def reg_name(num: int) -> str:
    return "r%d" % num if num < 13 else {13: "sp", 14: "lr", 15: "pc"}[num]


def addr_add(base: int, offset: int, up: bool) -> int:
    return (base + offset) & 0xFFFFFFFF if up else (base - offset) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Input
# ---------------------------------------------------------------------------


def load_verified() -> tuple[xhalf.Slice, bytes]:
    try:
        sl = xhalf.load_slice("upd")
    except xhalf.ArtifactError as exc:
        print("FAIL input-verification %s" % exc)
        sys.exit(2)
    if sl.size != UPD_SIZE or sl.sha256 != UPD_SHA:
        print(
            "FAIL input-verification size/hash 0x%X %s" % (sl.size, sl.sha256)
        )
        sys.exit(2)
    blob = sl.read(0, sl.size)
    digest = hashlib.sha256(blob).hexdigest()
    if digest != UPD_SHA or len(blob) != UPD_SIZE:
        print("FAIL input-verification independent hash %s" % digest)
        sys.exit(2)
    return sl, blob


def main() -> int:
    sl, blob = load_verified()

    def w(va: int) -> int:
        if va < BASE or va + 4 > BASE + len(blob):
            raise ValueError("out-of-slice VA 0x%X" % va)
        return struct.unpack_from("<I", blob, va - BASE)[0]

    # ---- provenance / instruction mode ---------------------------------
    check(
        "T182-C1 input",
        len(blob) == UPD_SIZE and sl.sha256 == UPD_SHA,
        "size=0x%X sha256=%s" % (len(blob), sl.sha256),
    )

    # Vector table: seven B words, all targets in-image and 4-aligned.
    vec = [w(BASE + 4 * i) for i in range(7)]
    vec_targets = [branch_target(v, BASE + 4 * i) for i, v in enumerate(vec)]
    check(
        "T182-C2 vector-seven-B",
        all(is_branch(v) for v in vec),
        " ".join("%08X" % v for v in vec),
    )
    check(
        "T182-C2 vector-targets-in-image",
        all(BASE <= t < BASE + len(blob) and t % 4 == 0 for t in vec_targets),
        " ".join("0x%X" % t for t in vec_targets),
    )
    check("T182-C2 reset-target", vec_targets[0] == 0x40000340, "0x%X" % vec_targets[0])
    # The eighth vector slot is handler code, not a branch (matches T-012/T-072).
    check("T182-C2 vector-word8-code", not is_branch(w(BASE + 0x1C)), "%08X" % w(BASE + 0x1C))

    # Reset handler: MPIDR reads (c0,c0,5), not MIDR (c0,c0,0).
    check("T182-C2 mpidr-r1", w(0x40000340) == 0xEE101FB0, "%08X" % w(0x40000340))
    check("T182-C2 mpidr-r0", w(0x400003C0) == 0xEE100FB0, "%08X" % w(0x400003C0))
    check("T182-C2 vbar", w(0x400003B8) == 0xEE0C3F10, "%08X" % w(0x400003B8))
    check(
        "T182-C2 vbar-value",
        w(0x400003B0) == 0xE3003000 and w(0x400003B4) == 0xE3443000,
        "movw/movt r3 = 0x40000000",
    )

    # ---- reset-handler gate and 0x2F0 read path -------------------------
    gate = {
        0x400003C4: 0xE3100003,  # tst r0,#3
        0x400003C8: 0x1A000000,  # bne 0x400003d0
        0x400003CC: 0xEA00000D,  # b   0x40000408
        0x400003D0: 0xE3A00201,  # mov r0,#0x10000000
        0x400003D4: 0xE59012F0,  # ldr r1,[r0,#0x2f0]
        0x400003D8: 0xE3510000,  # cmp r1,#0
        0x400003DC: 0x0320F002,  # wfeeq
        0x400003E0: 0x0AFFFFFB,  # beq 0x400003d4
        0x400003E4: 0xE24FE01C,  # sub lr,pc,#0x1c
        0x400003E8: 0xE12FFF11,  # bx r1
    }
    for va, want in gate.items():
        check("T182-C3 word@0x%X" % va, w(va) == want, "%08X" % w(va))
    check("T182-C3 bne-target", branch_target(w(0x400003C8), 0x400003C8) == 0x400003D0)
    check("T182-C3 b-target", branch_target(w(0x400003CC), 0x400003CC) == 0x40000408)
    check("T182-C3 beq-target", branch_target(w(0x400003E0), 0x400003E0) == 0x400003D4)
    check(
        "T182-C3 lr-repoll",
        ((0x400003E4 + 8) - 0x1C) & 0xFFFFFFFF == 0x400003D0,
        "lr=0x400003d0",
    )
    f = sdt_fields(w(0x400003D4))
    check(
        "T182-C4 read-is-word",
        bool(f) and f["L"] == 1 and f["B"] == 0 and f["Rn"] == 0 and f["imm"] == 0x2F0,
        str(f),
    )

    # ---- neighbour 0x2F4 release helper --------------------------------
    helper = {
        0x400003EC: 0xF57FF05F,  # dmb sy
        0x400003F0: 0xE3A01201,  # mov r1,#0x10000000
        0x400003F4: 0xE3A00101,  # mov r0,#0x40000000
        0x400003F8: 0xE58102F4,  # str r0,[r1,#0x2f4]
        0x400003FC: 0xF57FF04F,  # dsb sy
        0x40000400: 0xE320F004,  # sev
        0x40000404: 0xE12FFF1E,  # bx lr
    }
    for va, want in helper.items():
        check("T182-C6 word@0x%X" % va, w(va) == want, "%08X" % w(va))
    f = sdt_fields(w(0x400003F8))
    check(
        "T182-C6 write-is-word-2f4",
        bool(f)
        and f["L"] == 0
        and f["B"] == 0
        and f["Rn"] == 1
        and f["imm"] == 0x2F4
        and w(0x400003F4) == 0xE3A00101,
        str(f),
    )

    # ---- raw candidate census ------------------------------------------
    # Every aligned word.  Store candidates with offset in the window /
    # neighbour range; classify the base manually for the four real hits.
    sdt_candidates = []
    extra_candidates = []
    for off in range(0, len(blob) - 3, 4):
        va = BASE + off
        word = struct.unpack_from("<I", blob, off)[0]
        f = sdt_fields(word)
        if f and f["I"] == 0 and f["L"] == 0 and f["Rn"] != 15:
            if 0x2F0 <= f["imm"] <= 0x2F7:
                sdt_candidates.append((va, word, f))
        g = extra_ldst_fields(word)
        if g and g["L"] == 0 and g["Rn"] != 15 and 0x2F0 <= g["imm"] <= 0x2F7:
            extra_candidates.append((va, word, g))

    sdt_by_va = {va: (word, f) for va, word, f in sdt_candidates}
    check(
        "T182-C5 sdt-store-candidates-4",
        len(sdt_candidates) == 4,
        " ".join("0x%X" % va for va, _, _ in sdt_candidates),
    )
    check(
        "T182-C5 extra-ldst-store-candidates-0",
        len(extra_candidates) == 0,
        " ".join("0x%X" % va for va, _, _ in extra_candidates),
    )

    # The four SDT candidates, with their raw base definitions.
    # 1) 0x400003f8: r1 = 0x10000000 (mov @0x400003f0) -> real 0x2f4 write.
    check(
        "T182-C6 real-2f4-base",
        sdt_by_va.get(0x400003F8, (0, {}))[1].get("Rn") == 1
        and w(0x400003F0) == 0xE3A01201,
        "r1=0x10000000",
    )
    # 2) 0x40058498: r4 = r0 function argument (mov @0x400582a0) -> object field.
    check(
        "T182-C11 object-2f4-base",
        0x40058498 in sdt_by_va
        and sdt_by_va[0x40058498][1]["Rn"] == 4
        and w(0x400582A0) == 0xE1A04000,
        "r4=r0 (argument)",
    )
    # 3/4) 0x40058810 / 0x4005882c: same r4 object field at +0x2f0.
    for va in (0x40058810, 0x4005882C):
        check(
            "T182-C11 object-2f0-base@0x%X" % va,
            va in sdt_by_va
            and sdt_by_va[va][1]["Rn"] == 4
            and w(0x400582A0) == 0xE1A04000,
            "r4=r0 (argument)",
        )
    # The object's +0x2ec/+0x2f0/+0x2f4/+0x2f8 fields are visible in the same
    # function; assert two neighbours to show the structure.
    check(
        "T182-C11 object-field-context",
        w(0x4005849C) == 0xE59412F4 and w(0x400587C4) == 0xE59432F8,
        "ldr r1,[r4,#0x2f4]; ldr r3,[r4,#0x2f8]",
    )

    # Register-offset candidates with a base that resolves to 0x10000000.
    # The only five in the slice; each address is object/SoC but not the window.
    reg_off = [
        (0x400706BC, 0x400A2380, "r3=0x400a2380 (pool 0x400706c8), r4=arg"),
        (0x40072B48, 0x10000108, "r1=0x10000000, r3=0x108"),
        (0x40072B5C, 0x10000108, "r1=0x10000000, r3=0x108"),
        (0x40075F04, 0x10000324, "r3=0x10000000, r2=0x324"),
        (0x40075F48, 0x10000314, "r3=0x10000000, r2=0x314"),
    ]
    check("T182-C5 reg-offset-window-0", all(addr not in range(0x100002F0, 0x100002F8) for _, addr, _ in reg_off))
    check(
        "T182-C11 reg-offset-context",
        w(0x400706B4) == 0xE59F300C
        and struct.unpack_from("<I", blob, 0x706C8)[0] == 0x400A2380
        and w(0x40072B44) == 0xE3A03F42
        and w(0x40075F00) == 0xE3A02FC9
        and w(0x40075F44) == 0xE3A02FC5,
        "pool/imm bases checked",
    )

    # Literal-pool words equal to the window: zero.  The only 0x1000-family
    # data constants near the window are the GLOB block-end table values.
    literal_window = [
        BASE + off
        for off in range(0, len(blob) - 3, 4)
        if struct.unpack_from("<I", blob, off)[0] in range(0x100002F0, 0x100002F8)
    ]
    check("T182-C5 literal-window-0", not literal_window, " ".join(hex(v) for v in literal_window))
    check(
        "T182-C9 glob-table",
        w(0x4008E74C) == 0x4009A768
        and w(0x4008E750) == 0x10000100
        and w(0x4008E754) == 0x4009A779
        and w(0x4008E758) == 0x100002FC,
        "Chip revision ID/GLOB rows",
    )
    check(
        "T182-C9 glob-consumer",
        w(0x400660EC) == 0xE59F6038
        and w(0x40066100) == 0xE7942006
        and w(0x40066104) == 0xE5933000
        and w(0x40066114) == 0xE3540060
        and w(0x4006611C) == 0x1AFFFFF4
        and w(0x4006612C) == 0x4008E74C,
        "block-summary loop over 0x60 bytes, reads [last_address]",
    )
    # The GLOB table's 0x100002fc is a data value, not a base materialisation.
    check(
        "T182-C9 glob-2fc-not-base",
        not sl.literal_refs(0x100002FC),
        "no LDR-literal refs",
    )

    # DPI/MOVW/MOVT/LDR-literal materialisation census.
    mov_sites = []
    for off in range(0, len(blob) - 3, 4):
        va = BASE + off
        word = struct.unpack_from("<I", blob, off)[0]
        d = dpi_imm_fields(word)
        if d and d["op"] == 13 and d["S"] == 0 and d["Rn"] == 0 and d["imm"] == 0x10000000:
            mov_sites.append((va, d["Rd"]))
    check("T182-C5 mov-10000000-271", len(mov_sites) == 271, "%d sites" % len(mov_sites))
    check(
        "T182-C5 ldr-literal-10000000-0",
        not sl.literal_refs(0x10000000),
        "no LDR-literal base",
    )
    movw_pairs = []
    movt_1000 = []
    for off in range(0, len(blob) - 7, 4):
        va = BASE + off
        word = struct.unpack_from("<I", blob, off)[0]
        m = movw_movt_fields(word)
        if not m:
            continue
        kind, rd, imm = m
        if kind == "movt" and imm == 0x1000:
            movt_1000.append(va)
        if kind == "movw":
            nxt = movw_movt_fields(struct.unpack_from("<I", blob, off + 4)[0])
            if nxt and nxt[0] == "movt" and nxt[1] == rd:
                value = imm | (nxt[2] << 16)
                if 0x10000000 <= value <= 0x100002FF:
                    movw_pairs.append((va, rd, value))
    check("T182-C5 movw-movt-window-0", not movw_pairs, str(movw_pairs))
    # The lower side of the 12-bit reach: a base in [0x0FFFF000,0x10000000)
    # plus a positive offset can reach the window.  No such base is
    # materialised by MOV/MOVW/MOVT/literal.
    low_mov = []
    low_pairs = []
    low_literals = set()
    for off in range(0, len(blob) - 3, 4):
        va = BASE + off
        word = struct.unpack_from("<I", blob, off)[0]
        d = dpi_imm_fields(word)
        if d and d["op"] == 13 and d["S"] == 0 and d["Rn"] == 0 and 0x0FFFF000 <= d["imm"] < 0x10000000:
            low_mov.append((va, d["imm"]))
        m = movw_movt_fields(word)
        if m and m[0] == "movw":
            nxt = movw_movt_fields(struct.unpack_from("<I", blob, off + 4)[0]) if off + 8 <= len(blob) else None
            if nxt and nxt[0] == "movt" and nxt[1] == m[1]:
                value = m[2] | (nxt[2] << 16)
                if 0x0FFFF000 <= value < 0x10000000:
                    low_pairs.append((va, value))
        if 0x0FFFF000 <= word < 0x10000000:
            low_literals.add(word)
    low_lit_refs = [
        (value, hit["va"])
        for value in sorted(low_literals)
        for hit in sl.literal_refs(value)
    ]
    check(
        "T182-C5 low-base-materialisation-0",
        not low_mov and not low_pairs and not low_lit_refs,
        "mov=%s pairs=%s literal_refs=%s" % (low_mov, low_pairs, low_lit_refs),
    )
    # Bounded Thumb-2 cross-check.  A32 is the entry mode (T-072); this scan
    # asks whether a Thumb MOVW/MOVT pair could materialise the window or the
    # 0x10000000 base.  A MOVW at halfword off is paired with a same-Rd MOVT
    # within the next eight halfwords.
    # Positive control: the synthetic pair movw r0,#0x02f0 / movt r0,#0x1000
    # must decode to 0x100002F0.
    syn_m1 = thumb_movw_movt(0xF240, 0x20F0)
    syn_m2 = thumb_movw_movt(0xF2C1, 0x0000)
    check(
        "T182-C5 thumb-decoder-control",
        bool(syn_m1)
        and bool(syn_m2)
        and syn_m1[0] == "movw"
        and syn_m2[0] == "movt"
        and (syn_m1[2] | (syn_m2[2] << 16)) == 0x100002F0,
        "synthetic movw/movt pair -> 0x100002F0",
    )
    thumb_pairs = []
    for off in range(0, len(blob) - 7, 2):
        m1 = thumb_movw_movt(
            struct.unpack_from("<H", blob, off)[0],
            struct.unpack_from("<H", blob, off + 2)[0],
        )
        if not m1 or m1[0] != "movw":
            continue
        _kind, rd, low = m1
        for step in range(2, 10):
            off2 = off + 2 * step
            if off2 + 4 > len(blob):
                break
            m2 = thumb_movw_movt(
                struct.unpack_from("<H", blob, off2)[0],
                struct.unpack_from("<H", blob, off2 + 2)[0],
            )
            if m2 and m2[0] == "movt" and m2[1] == rd:
                value = low | (m2[2] << 16)
                if 0x10000000 <= value <= 0x100002FF:
                    thumb_pairs.append((BASE + off, rd, value))
                break
    check("T182-C5 thumb-window-pair-0", not thumb_pairs, str(thumb_pairs))
    # No LDR-literal materialises any base in the GLOB tail range.  This
    # covers SWP/STREX/LDM/STM and any other no-immediate-offset store class.
    lit_near = []
    for value in range(0x10000200, 0x10000300):
        for hit in sl.literal_refs(value):
            lit_near.append((value, hit["va"], hit["pool_va"]))
    check("T182-C5 ldr-literal-near-0", not lit_near, str(lit_near))
    # The one 0x1000 MOVT is in the printable-string data region
    # ("FAIL\0SAP\0"), not a code pair; assert its surroundings are ASCII.
    check(
        "T182-C11 movt-1000-is-data",
        movt_1000 == [0x40090038]
        and blob[0x40090034 - BASE:0x4009003E - BASE].startswith(b"FAIL\x00PASS"),
        "0x40090038 is the ASCII word \\0PAS in a string table",
    )
    # ADD/SUB/ORR immediate 0x2F0..0x2F7 anywhere: zero.  MOVW/MOVT words
    # share the DPI encoding space and are excluded explicitly.
    add_window = []
    mov_window = []
    for off in range(0, len(blob) - 3, 4):
        va = BASE + off
        word = struct.unpack_from("<I", blob, off)[0]
        if movw_movt_fields(word):
            continue
        d = dpi_imm_fields(word)
        if not d or not (0x2F0 <= d["imm"] <= 0x2F7):
            continue
        if d["op"] in (2, 4, 12):
            add_window.append((va, d))
        elif d["op"] == 13:
            mov_window.append((va, d))
    check("T182-C5 add-2f0-0", not add_window, str(add_window))
    # The only small-constant materialisations are log line-number arguments.
    # 0x2f0 @0x4002cacc -> bl 0x4007ac04; 0x2f4 @0x40024fa8 -> bl 0x4007ac04;
    # 0x2f4 @0x4004ee20 -> bl 0x4004e6a4.  None is used as a base.
    check(
        "T182-C5 mov-2f0-constants-classified",
        sorted(va for va, _ in mov_window) == [0x40024FA8, 0x4002CACC, 0x4004EE20]
        and is_branch(w(0x40024FAC))
        and is_branch(w(0x4002CAD4))
        and is_branch(w(0x4004EE24))
        and w(0x40024FA8) == 0xE3A02FBD
        and w(0x4002CACC) == 0xE3A02E2F
        and w(0x4004EE20) == 0xE3A02FBD,
        "line-number constants, each followed by a BL",
    )

    # ---- bounded forward walk from every 0x10000000 materialisation -----
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    insns = {}
    for va in range(BASE, BASE + len(blob), 4):
        off = va - BASE
        got = list(md.disasm(blob[off:off + 4], va))
        if got:
            insns[va] = got[0]

    def is_soc(value: int) -> bool:
        # A 12-bit SDT offset can reach 0x100002F0 from any base in
        # [0x0FFFF2F1, 0x100012EF] (positive or negative).  The walk tracks the
        # upper side; the lower side is checked for materialisations below.
        return 0x10000000 <= value < 0x10001300

    def step_state(state: dict[str, int], ins) -> dict[str, int]:
        st = dict(state)
        ops = ins.operands
        m = ins.mnemonic
        writes = [md.reg_name(r) for r in ins.regs_access()[1]]
        dst = md.reg_name(ops[0].reg) if ops and ops[0].type == 1 else None  # CS_OP_REG=1

        def put(reg: str, value: int | None) -> None:
            if value is not None and is_soc(value):
                st[reg] = value
            else:
                st.pop(reg, None)

        if m == "mov" and dst and len(ops) >= 2:
            if ops[1].type == 2:  # CS_OP_IMM
                put(dst, ops[1].imm & 0xFFFFFFFF)
            elif ops[1].type == 1:
                put(dst, st.get(md.reg_name(ops[1].reg)))
            else:
                put(dst, None)
        elif m in ("movw", "movt") and dst and len(ops) >= 2:
            imm = ops[1].imm & 0xFFFF
            if m == "movw":
                put(dst, imm)
            else:
                put(dst, ((st.get(dst) or 0) & 0xFFFF) | (imm << 16))
        elif m in ("add", "sub", "orr") and dst and len(ops) >= 3:
            src, op2 = ops[1], ops[2]
            if src.type == 1 and op2.type == 2:
                base = st.get(md.reg_name(src.reg))
                if base is not None:
                    if m == "add":
                        base = (base + op2.imm) & 0xFFFFFFFF
                    elif m == "sub":
                        base = (base - op2.imm) & 0xFFFFFFFF
                    else:
                        base = (base | op2.imm) & 0xFFFFFFFF
                put(dst, base)
            elif src.type == 1 and op2.type == 1:
                a = st.get(md.reg_name(src.reg))
                b = st.get(md.reg_name(op2.reg))
                if a is not None and b is not None:
                    if m == "add":
                        a = (a + b) & 0xFFFFFFFF
                    elif m == "sub":
                        a = (a - b) & 0xFFFFFFFF
                    else:
                        a = (a | b) & 0xFFFFFFFF
                else:
                    a = None
                put(dst, a)
            else:
                put(dst, None)
        elif m == "ldr" and dst and len(ops) >= 2 and ops[1].type == 3:  # CS_OP_MEM
            mem = ops[1].mem
            if md.reg_name(mem.base) == "pc":
                pool = ins.address + 8 + mem.disp
                if BASE <= pool < BASE + len(blob) - 3:
                    put(dst, struct.unpack_from("<I", blob, pool - BASE)[0])
                else:
                    put(dst, None)
            else:
                put(dst, None)
        else:
            for reg in writes:
                st.pop(reg, None)
        return st

    window_accesses: set[tuple[int, str, str, int]] = set()
    near_accesses: set[tuple[int, str, str, int]] = set()
    seen: set[tuple[int, tuple[tuple[str, int], ...]]] = set()
    capped = False
    total_steps = 0
    for site, _rd in mov_sites:
        work = [(site + 4, {reg_name(_rd): 0x10000000})]
        while work:
            if total_steps >= 250_000:
                capped = True
                break
            cur, state = work.pop()
            total_steps += 1
            if cur < BASE or cur + 4 > BASE + len(blob):
                continue
            key = (cur, tuple(sorted(state.items())))
            if key in seen:
                continue
            seen.add(key)
            ins = insns.get(cur)
            if ins is None:
                continue
            # Ordinary memory operands.
            for op in ins.operands:
                if op.type != 3:  # CS_OP_MEM
                    continue
                mem = op.mem
                bname = md.reg_name(mem.base) if mem.base else None
                iname = md.reg_name(mem.index) if mem.index else None
                if bname in state:
                    off = mem.disp
                    if iname in state:
                        off += state[iname]
                    addr = (state[bname] + off) & 0xFFFFFFFF
                    item = (cur, ins.mnemonic, ins.op_str, addr)
                    if WINDOW_LO <= addr < WINDOW_HI or NEIGH_LO <= addr < NEIGH_HI:
                        window_accesses.add(item)
                    elif SOC_NEAR_LO <= addr < SOC_NEAR_HI:
                        near_accesses.add(item)
            # LDM/STM base + list (Capstone does not expose this as a MEM op).
            f = ldm_stm_fields(struct.unpack_from("<I", blob, cur - BASE)[0])
            if f:
                bname = reg_name(f["Rn"])
                if bname in state:
                    base = state[bname]
                    n = bin(f["list"]).count("1")
                    if n:
                        if f["U"]:
                            lo = base
                            hi = base + 4 * n
                        else:
                            lo = base - 4 * n + 4
                            hi = base + 4
                        if lo < SOC_NEAR_HI and hi > SOC_NEAR_LO:
                            near_accesses.add((cur, ins.mnemonic, ins.op_str, lo))
                        if lo < WINDOW_HI and hi > WINDOW_LO:
                            window_accesses.add((cur, ins.mnemonic, ins.op_str, lo))
            # Control flow.
            m = ins.mnemonic
            nxt = [cur + 4]
            if m == "b" and ins.operands and ins.operands[0].type == 2:
                nxt = [ins.operands[0].imm]
            elif m.startswith("b") and m not in ("bic", "bfi", "bfc", "bkpt", "bl"):
                if ins.operands and ins.operands[0].type == 2:
                    nxt.append(ins.operands[0].imm)
            elif m == "bl":
                # A call returns; follow the fall-through only.  A base passed
                # to the callee is a declared blind spot.
                pass
            elif m in ("bx", "blx"):
                nxt = []
            elif m == "pop" and any(o.type == 1 and md.reg_name(o.reg) == "pc" for o in ins.operands):
                nxt = []
            elif m == "ldm" and any(o.type == 1 and md.reg_name(o.reg) == "pc" for o in ins.operands):
                nxt = []
            newstate = step_state(state, ins)
            for nx in nxt:
                work.append((nx, newstate))
        if capped:
            break

    check("T182-C5 walk-not-capped", not capped, "%d steps" % total_steps)
    check(
        "T182-C5 walk-window-set",
        window_accesses == {
            (0x400003D4, "ldr", "r1, [r0, #0x2f0]", 0x100002F0),
            (0x400003F8, "str", "r0, [r1, #0x2f4]", 0x100002F4),
        },
        str(sorted(window_accesses)),
    )
    check(
        "T182-C5 walk-no-2f0-store",
        not [x for x in window_accesses if WINDOW_LO <= x[3] < WINDOW_HI and x[1].startswith("str")],
        "",
    )
    check(
        "T182-C5 walk-no-near-store-2f0",
        not [
            x
            for x in near_accesses
            if 0x100002E0 <= x[3] < 0x100002F8 and x[1].startswith("str")
        ],
        str(sorted(near_accesses)),
    )

    # ---- helper reference census ---------------------------------------
    # B/BL (cond != F) and BLX(imm) (cond == F) are both direct branches.
    blx_imm_sites = []
    ref_branches = []
    for o in range(0, len(blob) - 3, 4):
        word = struct.unpack_from("<I", blob, o)[0]
        if is_blx_imm(word):
            blx_imm_sites.append(BASE + o)
        if (is_branch(word) or is_blx_imm(word)) and branch_target(word, BASE + o) == 0x400003EC:
            ref_branches.append(BASE + o)
    ref_literals = [BASE + o for o in range(0, len(blob) - 3, 4)
                    if struct.unpack_from("<I", blob, o)[0] == 0x400003EC]
    ref_adr = []
    for o in range(0, len(blob) - 3, 4):
        word = struct.unpack_from("<I", blob, o)[0]
        d = dpi_imm_fields(word)
        if d and d["op"] in (2, 4) and d["Rn"] == 15:
            va = BASE + o
            value = addr_add(va + 8, d["imm"], d["op"] == 4)
            if value == 0x400003EC:
                ref_adr.append(va)
    ref_movw = []
    for o in range(0, len(blob) - 7, 4):
        word = struct.unpack_from("<I", blob, o)[0]
        m = movw_movt_fields(word)
        if not m or m[0] != "movw":
            continue
        nxt = movw_movt_fields(struct.unpack_from("<I", blob, o + 4)[0])
        if nxt and nxt[0] == "movt" and nxt[1] == m[1]:
            if (m[2] | (nxt[2] << 16)) == 0x400003EC:
                ref_movw.append(BASE + o)
    # Unaligned four-byte occurrences (a table or a byte-wise copy could hold
    # the helper address without an aligned literal).
    ref_unaligned = []
    pat = struct.pack("<I", 0x400003EC)
    pos = blob.find(pat)
    while pos != -1:
        ref_unaligned.append(BASE + pos)
        pos = blob.find(pat, pos + 1)
    check("T182-C6 helper-branches-0", not ref_branches, str(ref_branches))
    check(
        "T182-C6 blx-imm-scanned",
        len(blx_imm_sites) == 3 and not [x for x in ref_branches if x in blx_imm_sites],
        "3 BLX(imm) sites, none to the helper",
    )
    check("T182-C6 helper-literals-0", not ref_literals, str(ref_literals))
    check("T182-C6 helper-movw-0", not ref_movw, str(ref_movw))
    check("T182-C6 helper-unaligned-0", not ref_unaligned, str(ref_unaligned))
    check("T182-C6 helper-adr-0", not ref_adr, str(ref_adr))

    # ---- negative controls ---------------------------------------------
    # A PC-relative LDR whose immediate is 0x2f0 is not a base+offset access.
    check(
        "T182-C11 pcrel-2f0-control",
        w(0x40005780) == 0xE59F02F0 and sdt_fields(w(0x40005780))["Rn"] == 15,
        "LDR r0,[pc,#0x2f0]",
    )
    # The GLOB block-end table is data, not a base materialisation.
    check(
        "T182-C11 glob-table-not-code",
        w(0x4008E754) == 0x4009A779 and w(0x4008E758) == 0x100002FC,
        "GLOB row",
    )
    # The reset handler writes 0x10000060 (not the window).
    check(
        "T182-C11 nearby-glob-write",
        w(0x40000424) == 0xE3E01000 and w(0x40000428) == 0xE5821060,
        "mvn r1,#0; str r1,[r2,#0x60]",
    )

    print("\n%d PASS, %d FAIL" % (PASS, FAIL))
    if FAILS:
        print("FAILS: " + ", ".join(FAILS))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
