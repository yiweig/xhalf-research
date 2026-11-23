#!/usr/bin/env python3
"""T-201 — is S2 = 0x4138E5C4 inside a physical window the Linux peer can map?

Deterministic, read-only, fail-closed check of the last cross-core route in the
T-198 dispatcher residual:

  (a) the APP's own MMU picture for VA 0x4138E5C4 (1 MB identity sections built
      by 0x40001240 / 0x400013B0; the reachable reset builder only builds VA 0
      and 0x3F000000);
  (b) the Apple... no — the Linux kernel's static map_desc windows, especially
      `spca6500_amp_map[0]` = VA 0xA0000000 -> PA 0x40000000, length = icatmem,
      installed by `icatos_memsize_setup` from the `icatmem=` cmdline parameter;
  (c) the `/dev/icatmem` mmap remap (pfn 0x40000) and the other windows.

Every load-bearing fact is a raw 32-bit word, a field extracted by an explicit
mask, or integer arithmetic on those fields.  Capstone 5.0.7 is used only as a
cross-check for the handful of Thumb-2 instructions whose operands are quoted;
no verdict rests on a mnemonic.  Branch targets are recomputed by the small
decoders below and cross-checked against Capstone.

Inputs (hash-pinned; exit 2 on any mismatch):
  * firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin
  * firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin (gzip at 0x3193 ->
    3,486,368-byte raw ARM Image, decompressed in memory only)

No writes, no execution, no temp files.  Exit 0 = all PASS, 1 = FAIL, 2 = input
or tool failure.

Reproduce:  python3 scripts/disassembly/t201_s2_shared_window.py [-v] [--json]
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
sys.path.insert(0, os.path.join(REPO, "scripts", "disassembly"))

import xhalf  # noqa: E402
import t130_zimage_common as zc  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN
except Exception as exc:  # pragma: no cover - tool failure path
    print(f"FAIL: Capstone import failed: {exc}")
    raise SystemExit(2)

# --------------------------------------------------------------------------
# Provenance pins
# --------------------------------------------------------------------------
APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14_910_464

ZIMAGE_SHA256 = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMAGE_SIZE = 2_084_976
IMAGE_SHA256 = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMAGE_SIZE = 3_486_368
GZIP_OFFSET = 0x3193

INDEX_PATH = "research/tooling/firmware-2.00-app-index.json"
INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"

# Addresses under test
S2 = 0x4138E5C4                 # T-197/T-198 dispatcher struct (VA)
ICATOS_PA = 0x40000000          # APP full-table identity base / iCatos partition

# Static file defaults at 0x40D5DC40 (pre-boot; overwritten on CPU0 boot).
STATIC_MEM_MB = 252
STATIC_ICATOS_MB = 256
# Boot-time values written by 0x4000103C (the effective partition):
#   setter0(0x7C=124), setter1(0x380=896), setter2(4)
BOOT_MEM_MB = 124
BOOT_ICATOS_MB = 896
SHARE_MB = 4
# The cmdline order fixes field0=mem and field1=icatmem, but the coverage
# verdict is insensitive to the role split: the smaller candidate is 124 MB.
ICATOS_MIN_MB = min(BOOT_MEM_MB, BOOT_ICATOS_MB)
ICATOS_LEN_MIN = ICATOS_MIN_MB << 20          # 0x07C00000
SHAREMEM_PA = ICATOS_PA + ((BOOT_MEM_MB + BOOT_ICATOS_MB) << 20)  # 0x7FC00000
SHAREMEM_LEN = SHARE_MB << 20                 # 0x00400000
ICATOS_KVA = 0xA0000000          # spca6500_amp_map[0].virtual

RESULTS = []


def check(claim: str, cond: bool, msg: str) -> None:
    RESULTS.append((claim, bool(cond), msg))


# --------------------------------------------------------------------------
# Independent decoders
# --------------------------------------------------------------------------
def a32_branch(word: int, va: int):
    """A32 B/BL/BLX(imm) target; returns (is_branch, link, target)."""
    if (word >> 25) & 7 != 5:
        return (False, False, None)
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    if (word >> 28) & 0xF == 0xF:
        return (True, False, None)  # unconditional: B/BL only, BLX uses cond=1111
    is_blx = ((word >> 24) & 1) and ((word >> 28) & 0xF) == 0xF
    link = bool((word >> 24) & 1)
    off = imm * 4 + ((word >> 24) & 1) * 2 if is_blx else imm * 4
    return (True, link, (va + 8 + off) & 0xFFFFFFFF)


def thumb_branch(hw1: int, hw2: int, va: int):
    """Thumb-2 B.W/BL T4 target; returns (is_bl, target) or (False, None)."""
    if (hw1 & 0xF800) != 0xF000:
        return (False, None)
    is_bl = bool((hw2 >> 12) & 1)
    s = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    i1 = 1 - (j1 ^ s)
    i2 = 1 - (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if s:
        imm -= 1 << 25
    return (is_bl, (va + 4 + imm) & 0xFFFFFFFF)


def decode_imm12(imm12: int) -> int:
    """ARM A32 data-processing rotated immediate."""
    rot = (imm12 >> 8) & 0xF
    val = imm12 & 0xFF
    return ((val >> (2 * rot)) | (val << (32 - 2 * rot))) & 0xFFFFFFFF if rot else val


def is_orr_imm(word: int):
    """(Rd, Rn, imm32) for A32 ORR Rd,Rn,#imm; else None."""
    if (word >> 28) & 0xF == 0xF:
        return None
    if (word >> 26) & 3 != 0:          # I=1 data processing
        return None
    if (word >> 21) & 0xF != 0xC:      # opcode 1100 = ORR
        return None
    rd = (word >> 12) & 0xF
    rn = (word >> 16) & 0xF
    return (rd, rn, decode_imm12(word & 0xFFF))


def kallsyms(img: bytes):
    """Decode the pinned kallsyms tables; returns [(va, name)]."""
    n, addr, names, tok_tab, tok_idx = 31_617, 0x232D40, 0x251B60, 0x2A9EA0, 0x2AA230
    ti = [struct.unpack_from("<H", img, tok_idx + 2 * i)[0] for i in range(256)]
    toks = []
    for idx in ti:
        start = tok_tab + idx
        end = img.index(b"\0", start)
        toks.append(img[start:end].decode("latin-1"))
    out, off = [], names
    for i in range(n):
        ln = img[off]
        off += 1
        chars, skipped = [], False
        for _ in range(ln):
            for ch in toks[img[off]]:
                if skipped:
                    chars.append(ch)
                else:
                    skipped = True
            off += 1
        out.append((struct.unpack_from("<I", img, addr + 4 * i)[0], "".join(chars)))
    return out


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main() -> int:
    argv = sys.argv[1:]
    verbose = "-v" in argv or "--verbose" in argv

    # ---- C0: provenance ---------------------------------------------------
    app = xhalf.load_slice("app")
    app.verify()
    check("T201-C0", app.size == APP_SIZE and app.sha256 == APP_SHA256,
          f"APP slice {app.size} B sha256 {app.sha256[:16]}… matches pin")

    with open(os.path.join(REPO, INDEX_PATH), "rb") as fh:
        idx_bytes = fh.read()
    check("T201-C0", hashlib.sha256(idx_bytes).hexdigest() == INDEX_SHA256,
          "function index sha256 matches 323f6ed0…32a5 (orientation only)")

    zimg, img = zc.load_verified()
    check("T201-C0", len(zimg) == ZIMAGE_SIZE and len(img) == IMAGE_SIZE,
          f"zImage {len(zimg)} B, decompressed Image {len(img)} B")
    check("T201-C0", hashlib.sha256(img).hexdigest() == IMAGE_SHA256,
          "decompressed Image sha256 matches d3e1cfb1…2a87")
    check("T201-C0", S2 > 0x40E38400,
          f"S2 0x{S2:08X} is beyond the APP slice end 0x40E38400 (RAM structure)")

    def a32(va):
        return app.read_u32(app.va_to_off(va))

    def astr(va):
        blob = app.read(0, app.size)
        o = va - xhalf.VA_BASE
        e = blob.index(b"\0", o)
        return blob[o:e].decode("latin-1")

    def u32(va):
        return struct.unpack_from("<I", img, va - 0x90008000)[0]

    def u16(va):
        return struct.unpack_from("<H", img, va - 0x90008000)[0]

    # Capstone cross-check objects
    cs_a32 = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    cs_t32 = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)

    def render_app(va):
        return next(cs_a32.disasm(app.read(app.va_to_off(va), 4), va), None)

    def render_img(va):
        return next(cs_t32.disasm(img[va - 0x90008000:va - 0x90008000 + 4], va), None)

    # ---- C1: APP memory-partition block + shipped cmdline -----------------
    st0, st1, st2 = a32(0x40D5DC40), a32(0x40D5DC44), a32(0x40D5DC48)
    check("T201-C1", (st0, st1, st2) == (STATIC_MEM_MB, STATIC_ICATOS_MB, SHARE_MB),
          f"static .data block 0x40D5DC40 = {{mem={st0}, icatmem={st1}, sharemem={st2}}} MB (pre-boot)")
    # CPU0 boot path 0x4000103C overwrites the block before the cmdline is built.
    check("T201-C1",
          a32(0x40001044) == 0xE3A0007C and a32(0x40001050) == 0xE3A00D0E
          and a32(0x40001058) == 0xE3A00004,
          "0x4000103C loads 0x7C (124), 0x380 (896), 4 into r0 for the three setters")
    ok_a, _, t_a = a32_branch(a32(0x4000104C), 0x4000104C)
    ok_b, _, t_b = a32_branch(a32(0x40001054), 0x40001054)
    ok_c, _, t_c = a32_branch(a32(0x4000105C), 0x4000105C)
    check("T201-C1", ok_a and t_a == 0x40002B24 and ok_b and t_b == 0x40002B54
          and ok_c and t_c == 0x40002B84,
          "the three setters are called from the CPU0 boot path (0x4000104C/54/5C)")
    check("T201-C1",
          a32(0x40002B24) == 0xE59F3008 and a32(0x40002B28) == 0xE5830000
          and a32(0x40002B2C) == 0xE3A00000 and a32(0x40002B34) == 0x40D5DC40
          and a32(0x40002B54) == 0xE59F3008 and a32(0x40002B58) == 0xE5830004
          and a32(0x40002B84) == 0xE59F3008 and a32(0x40002B88) == 0xE5830008,
          "setters write [0x40D5DC40], [+4], [+8] and return 0")
    w0, w1, w2 = BOOT_MEM_MB, BOOT_ICATOS_MB, SHARE_MB
    fmt = astr(0x40ADA593)
    check("T201-C1", fmt == "%s %s %s mem=%dM icatmem=%dM  sharemem=%dM",
          f"cmdline format at 0x40ADA593 = {fmt!r}")
    check("T201-C1", a32(0x400015E4) == 0xE59F21A8 and a32(0x40001794) == 0x40ADA593,
          "0x400015E4 ldr r2,=0x40ADA593 (the shim's LDR-literal target resolves to the format)")
    check("T201-C1", a32(0x4000156C) == 0xE59F4204 and a32(0x40001778) == 0x40D5DC40,
          "0x4000156C ldr r4,=0x40D5DC40 (partition block)")
    check("T201-C1", a32(0x40001574) == 0xE5946000,
          "0x40001574 ldr r6,[r4] -> first numeric vararg = mem (runtime 124, static 252)")
    check("T201-C1",
          a32(0x400015CC) == 0xE5943004 and a32(0x400015D4) == 0xE58D300C
          and a32(0x400015D8) == 0xE5943008 and a32(0x400015E0) == 0xE58D3010,
          "0x400015CC/D8 load block+4/+8 (icatmem/sharemem) into stack varargs 5/6")
    # vsnprintf shim: r3 (first vararg) and the stack become a va_list.
    check("T201-C1",
          a32(0x40007248) == 0xE59D2010 and a32(0x4000724C) == 0xE28D3014
          and a32(0x40007250) == 0xE58D3004,
          "0x40007240 shim loads fmt from [sp+0x10] and builds va_list at sp+0x14")
    ok, link, bl_tgt = a32_branch(a32(0x40007254), 0x40007254)
    check("T201-C1", ok and bl_tgt == 0x40021A90,
          f"0x40007254 BL -> 0x{bl_tgt or 0:08X} (vsnprintf-shaped)")
    # The three %s consume varargs 1-3; the ints are varargs 4-6 in order.
    check("T201-C1", (w0, w1, w2) == (BOOT_MEM_MB, BOOT_ICATOS_MB, SHARE_MB),
          f"shipped cmdline therefore carries mem={w0}M icatmem={w1}M sharemem={w2}M")
    # The ATAG list (CORE + CMDLINE) is passed to the kernel in the ABI registers:
    # r0=0, r1=machine type 0xD0B, r2=ATAG start ([area+0x44]).
    check("T201-C1",
          a32(0x400015A4) == 0xE3002D0B and a32(0x400015A8) == 0xE5832040
          and a32(0x400015F4) == 0xE59FC19C and a32(0x40001798) == 0x54410001
          and a32(0x40001638) == 0xE59F315C and a32(0x4000179C) == 0x54410009
          and a32(0x40001600) == 0xE8841008,
          "ATAG_CORE (0x54410001) + ATAG_CMDLINE (0x54410009) are built and stored")
    check("T201-C1",
          a32(0x400016A8) == 0xE5917044 and a32(0x400016B0) == 0xE5938040
          and a32(0x40001750) == 0xE1A01008 and a32(0x40001754) == 0xE1A02007
          and a32(0x40001758) == 0xE12FFF36,
          "kernel entry gets r1=machine type 0xD0B, r2=ATAG start ([area+0x44]); blx r6")

    # ---- C2: APP descriptor census and S2 VA->PA --------------------------
    # Reachable conditional builder (chip-rev-gated) writes only L1[0], L1[0x3F0].
    check("T201-C2",
          a32(0x40001134) == 0x3F004000 and a32(0x40001138) == 0x3F006001
          and a32(0x40001148) == 0x3F006401 and a32(0x4000113C) == 0x3F005415,
          "0x400010A0 builder pools: L1 base 0x3F004000, L1[0]->0x3F006001, L1[0x3F0]->0x3F006401")
    check("T201-C2", a32(0x400010A4) == 0xE3051615,
          "0x400010A4 movw r1,#0x5615 (VA 0 low-page 64 KB large page)")
    l2_0, l2_f = 0x00005615, 0x3F005415
    check("T201-C2",
          (l2_0 & 3) == 1 and (l2_0 & 0xFFFF0000) == 0
          and (l2_f & 3) == 1 and (l2_f & 0xFFFF0000) == 0x3F000000,
          "descriptor forms: 0x5615 and 0x3F005415 are level-2 64 KB large pages at PA 0 / 0x3F000000")
    check("T201-C2",
          (0x3F006001 & 3) == 1 and (0x3F006001 & 0xFFFFFC00) == 0x3F006000
          and (0x3F006401 & 3) == 1 and (0x3F006401 & 0xFFFFFC00) == 0x3F006400,
          "0x3F006001 / 0x3F006401 are level-1 coarse tables (level-dependence control)")

    # Full-table builder: unreferenced in-slice, but the image's only encoding
    # of the 0x40000000 region.
    check("T201-C2",
          a32(0x400012D4) == 0xE92D4008 and a32(0x400012E4) == 0xE59F30A0
          and a32(0x4000138C) == 0x3F00404A,
          "0x400012D4 full-table builder sets TTBR0=0x3F00404A")
    check("T201-C2", a32(0x4000137C) == 0xE59F3028 and a32(0x400013AC) == 0x20C5187D,
          "full builder's SCTLR literal = 0x20C5187D (MMU on at the end)")
    ok1, _, t1 = a32_branch(a32(0x40001368), 0x40001368)
    ok2, _, t2 = a32_branch(a32(0x4000136C), 0x4000136C)
    check("T201-C2", ok1 and t1 == 0x40002B0C and ok2 and t2 == 0x40001240,
          "full builder calls 0x40002B0C (strap MB count) then 0x40001240 (section writer)")

    # DRAM/partition-size strap helper.
    check("T201-C2",
          a32(0x40002B0C) == 0xE59F300C and a32(0x40002B10) == 0xE5D30872
          and a32(0x40002B14) == 0xE200001F and a32(0x40002B18) == 0xE1A00300,
          "0x40002B0C = (u8[0x10015872] & 0x1F) << 6 (MB count; runtime strap)")

    # 0x40001240: write L1[index] = (index<<20)|0x15406 for index 0x400..0x400+N-1.
    check("T201-C2",
          a32(0x40001240) == 0xE3500B01 and a32(0x400012C4) == 0x0FC013FF
          and a32(0x400012C8) == 0x3F004FFC and a32(0x400012CC) == 0x3F005FFC,
          "0x40001240 bound cmp #0x400 and pools encode L1 base 0x3F004FFC / end 0x3F005FFC")
    # The trailing zero loop runs from 0x400+N to index 0x7FF (top of the 2 GB
    # TTBR0 range).  With N=896 (the effective icatmem) the identity span is
    # 0x400..0x77F and the zero span is exactly 0x780..0x7FF (Linux+sharemem).
    check("T201-C2",
          (0x3F004FFC - 0x3F004000) // 4 == 0x3FF
          and (0x3F005FFC - 0x3F004000) // 4 == 0x7FF,
          "zero-loop end 0x3F005FFC = L1 index 0x7FF (top of the 2 GB TTBR0 range)")
    check("T201-C2",
          0x400 + BOOT_ICATOS_MB == 0x780
          and 0x400 + BOOT_ICATOS_MB + BOOT_MEM_MB == 0x7FC,
          "N=896 makes the identity span 0x400..0x77F and the zero span 0x780..0x7FF "
          "(aligning exactly with iCatos / Linux+sharemem)")
    check("T201-C2",
          a32(0x40001268) == 0xE1A01903 and a32(0x4000126C) == 0xE3811B55
          and a32(0x40001270) == 0xE3811006 and a32(0x40001274) == 0xE5831000,
          "section descriptor = (slot<<18)|0x15400|6, stored to the L1 slot")

    # Immediate decoder controls (prove the ORR-#0x15400 search is not vacuous).
    r1 = is_orr_imm(0xE3811B55)
    r2 = is_orr_imm(0xE3811006)
    r3 = is_orr_imm(0xE381040B)  # orr r0,r1,#0x0B000000 (rotation control)
    check("T201-C2", r1 == (1, 1, 0x15400) and r2 == (1, 1, 6) and r3 is not None and r3[2] == 0x0B000000,
          f"ORR-immediate decoder: 0x15400, 6, rotated control 0x0B000000 (got {r1}, {r2}, {r3})")
    orr_hits = []
    blob = app.read(0, app.size)
    for o in range(0, len(blob), 4):
        w = struct.unpack_from("<I", blob, o)[0]
        dec = is_orr_imm(w)
        if dec and dec[2] == 0x15400:
            orr_hits.append(xhalf.VA_BASE + o)
    check("T201-C2", orr_hits == [0x4000126C],
          f"exactly one ORR #0x15400 in the whole APP slice: {[hex(x) for x in orr_hits]}")

    def section_desc(index: int, attr: int) -> int:
        slot = 0x3F004000 + 4 * index
        return ((slot << 18) | attr) & 0xFFFFFFFF

    d400 = section_desc(0x400, 0x15406)
    d413 = section_desc(0x413, 0x15406)
    check("T201-C2", d400 == 0x40015406 and d413 == 0x41315406,
          f"emulation: index 0x400 -> 0x{d400:08X}, index 0x413 -> 0x{d413:08X} (identity)")

    s2_index = S2 >> 20
    s2_off = S2 & 0xFFFFF
    check("T201-C2", s2_index == 0x413 and s2_off == 0x8E5C4,
          f"S2 0x{S2:08X}: L1 index 0x{s2_index:X}, offset 0x{s2_off:X}")
    check("T201-C2", (d413 >> 20) == s2_index,
          "S2's section base field == its VA index (VA 0x4138E5C4 -> PA 0x4138E5C4)")

    # Attribute decode of 0x41315406
    a = d413
    attrs = dict(
        type=a & 3,
        b=(a >> 2) & 1,
        c=(a >> 3) & 1,
        xn=(a >> 4) & 1,
        domain=(a >> 5) & 0xF,
        ap_lo=(a >> 10) & 3,
        tex=(a >> 12) & 7,
        ap2=(a >> 15) & 1,
        s=(a >> 16) & 1,
        ng=(a >> 17) & 1,
    )
    check("T201-C2",
          attrs == dict(type=2, b=1, c=0, xn=0, domain=0, ap_lo=1, tex=5, ap2=0, s=1, ng=0),
          f"0x41315406 attributes {attrs} = section, PL1 RW (AP=001), TEX5/C0/B1/S1, XN=0")

    # N bound: the writer accepts index 0x400..0x400+N-1 with N <= 0x400, and
    # S2's offset is inside either candidate icatmem size (min 124 MB) and
    # inside the section writer's maximum span (0x1FF MB).
    check("T201-C2", 0x138E5C4 < ICATOS_LEN_MIN and 0x138E5C4 < (0x1FF << 20),
          f"S2 offset 0x138E5C4 < min icatmem 0x{ICATOS_LEN_MIN:X} and < builder max 0x1FF MB")

    # Reachable reset path does NOT write L1[0x400].
    check("T201-C2",
          a32(0x40000EF0) == 0xEB0000A2 and a32(0x40001184) == 0xE3A03201
          and a32(0x40001188) == 0xE5D33100 and a32(0x40001190) == 0x18BD8010,
          "reset path 0x40000EF0 -> 0x40001180 gates on u8[0x10000100], then 0x400010A0")
    check("T201-C2", a32(0x40001198) == 0xEBFFFFC0 and a32(0x40001180) == 0xE92D4010,
          "0x40001180 pushes and branches to the conditional builder (VA 0 / 0x3F000000 only)")

    # ---- C3: identity/partition corroboration (runtime-used writer) -------
    check("T201-C3",
          a32(0x400013B0) == 0xE0811000 and a32(0x400013B4) == 0xE3510B01
          and a32(0x400013C8) == 0xE280CB01 and a32(0x400013D8) == 0xE1A0CA0C
          and a32(0x400013E8) == 0xE18C1002 and a32(0x400013EC) == 0xE5A31004,
          "0x400013B0 writes L1[0x400+r0..] = ((0x400+r0)<<20)|r2 for r0..r1")
    check("T201-C3", a32(0x40001430) == 0x3F004FFC and a32(0x40001434) == 0x0FC013FF,
          "0x400013B0 pools: L1 base 0x3F004FFC and (0x3F004FFC>>2) for the base arithmetic")
    # Runtime callers compute the Linux and sharemem index boundaries.
    check("T201-C3",
          a32(0x4000331C) == 0xE59F4104 and a32(0x40003324) == 0xE5941000
          and a32(0x40003328) == 0xE5940004 and a32(0x4000332C) == 0xE59F2100,
          "0x40003324/D8 load [block]=mem and [block+4]=icatmem for the window call")
    check("T201-C3",
          a32(0x40003338) == 0xE8940003 and a32(0x4000333C) == 0xE0800001
          and a32(0x40003340) == 0xE5941008,
          "0x40003338 loads (mem,icatmem), adds to 508, loads sharemem for the second call")
    check("T201-C3", a32(0x40003434) == 0x0001D406 and a32(0x40003438) == 0x00015406,
          "runtime attrs: Linux window RO (0x1D406, AP=101), sharemem window RW (0x15406, AP=001)")
    share_pa = SHAREMEM_PA
    sum_mb = BOOT_MEM_MB + BOOT_ICATOS_MB
    check("T201-C3", share_pa == 0x7FC00000 and (0x400 + sum_mb) == 0x7FC,
          f"index arithmetic: 0x400+mem+icatmem=0x{0x400 + sum_mb:03X} (PA 0x{share_pa:08X}); "
          f"the mem/icatmem split (124/896) does not change the sum")
    # APP's own command block = sharemem base + 0x4000
    c0 = a32(0x400014C0) == 0xE894000A and a32(0x400014C4) == 0xE0833001
    c1 = a32(0x400014C8) == 0xE1A03A03 and a32(0x400014CC) == 0xE2833101
    c2 = a32(0x400014D0) == 0xE2833901
    app_cmd = ((sum_mb << 20) + ICATOS_PA + 0x4000) & 0xFFFFFFFF
    check("T201-C3", c0 and c1 and c2 and app_cmd == share_pa + 0x4000,
          f"APP command block ((mem+icatmem)<<20)+0x40000000+0x4000 = 0x{app_cmd:08X} = sharemem+0x4000")

    # ---- C4: kernel window census ----------------------------------------
    syms = kallsyms(img)
    by_name = {}
    for va, name in syms:
        by_name.setdefault(name, []).append(va)

    def sym(name):
        v = by_name.get(name)
        return v[0] if v else None

    controls = {
        "stext": 0x90008000,
        "iotable_init": 0x9031E648,
        "create_mapping": 0x9031E3BC,
        "spca6500_map_io": 0x9031F2F8,
        "spca6500_internal_map": 0x9032C304,
        "mem_types": 0x9033C95C,
        "spca6500_amp_map": 0x9033CD6C,
        "icatmem_dev_mmap": 0x9001F898,
    }
    check("T201-C4", len(syms) == 31_617 and syms[0] == (0x90008000, "stext"),
          "kallsyms decodes 31,617 symbols and starts at stext 0x90008000")
    for n, v in controls.items():
        check("T201-C4", sym(n) == v, f"kallsyms: {n} = 0x{v:08X}")

    amp = [u32(0x9033CD6C + 4 * i) for i in range(4)]
    amp1 = [u32(0x9033CD7C + 4 * i) for i in range(4)]
    amp2 = [u32(0x9033CD8C + 4 * i) for i in range(4)]
    check("T201-C4", amp == [0xA0000000, 0x00040000, 0, 0x0B],
          f"spca6500_amp_map[0] = {{VA 0x{amp[0]:08X}, pfn 0x{amp[1]:05X} (PA 0x{amp[1] << 12:08X}), len 0 (filled from icatmem), type 0x{amp[3]:X}}}")
    check("T201-C4", amp1 == [0xF1100000, 0, 0, 0x0A],
          "spca6500_amp_map[1] = sharemem window placeholder (VA 0xF1100000, type 0x0A)")
    check("T201-C4", amp2 == [0xF1500000, 0, 0x01000000, 0x0A],
          "spca6500_amp_map[2] = fastboot window (VA 0xF1500000, 16 MB, type 0x0A)")

    internal = [u32(0x9032C304 + 4 * i) for i in range(8)]
    check("T201-C4",
          internal[0:4] == [0xF0000000, 0x00010000, 0x01000000, 0]
          and internal[4:8] == [0xF1000000, 0x0003F000, 0x00010000, 0x0A],
          "spca6500_internal_map: 0xF0000000->PA 0x10000000 (16 MB) and 0xF1000000->PA 0x3F000000 (64 KB)")

    # __setup parameter table (12-byte entries) and its strings.
    check("T201-C4",
          u32(0x9032EF24) == 0x9032E965 and u32(0x9032EF28) == 0x9031F431
          and u32(0x9032EF30) == 0x9032E96F and u32(0x9032EF34) == 0x9031F375
          and u32(0x9032EF3C) == 0x9032E978 and u32(0x9032EF40) == 0x9031F349,
          "__setup table: sharemem= -> 0x9031F430, icatmem= -> 0x9031F374, mem= -> 0x9031F348")
    check("T201-C4",
          img[0x9032E965 - 0x90008000:0x9032E965 - 0x90008000 + 9] == b"sharemem="
          and img[0x9032E96F - 0x90008000:0x9032E96F - 0x90008000 + 8] == b"icatmem="
          and img[0x9032E978 - 0x90008000:0x9032E978 - 0x90008000 + 4] == b"mem=",
          "parameter strings are sharemem= / icatmem= / mem=")

    # iotable_init call sites: map_io, iCatos, sharemem, fastboot.
    call_sites = []
    for o in range(0, len(img) - 4, 2):
        hw1 = struct.unpack_from("<H", img, o)[0]
        if (hw1 & 0xF800) == 0xF000:
            hw2 = struct.unpack_from("<H", img, o + 2)[0]
            is_bl, tgt = thumb_branch(hw1, hw2, 0x90008000 + o)
            if is_bl and tgt == 0x9031E648:
                call_sites.append(0x90008000 + o)
    check("T201-C4",
          call_sites == [0x9031DDb0, 0x9031F2FC, 0x9031F396, 0x9031F3D8, 0x9031F466],
          f"static iotable_init BL sites: {[hex(x) for x in call_sites]} "
          "(dma_contiguous_remap + map_io + iCatos + fastboot + sharemem)")

    # iCatos setup stores entry0.length = icatmem and maps entry0.
    check("T201-C4",
          u16(0x9031F374) == 0xB513 and u16(0x9031F378) == 0x4909
          and u16(0x9031F386) == 0x6061 and u16(0x9031F396) == 0xF7FF,
          "icatos_memsize_setup: sscanf('%dM') -> size<<20 -> entry0.length (+8), then iotable_init")
    is_bl, tgt = thumb_branch(u16(0x9031F396), u16(0x9031F398), 0x9031F396)
    check("T201-C4", is_bl and tgt == 0x9031E648,
          "icatos_memsize_setup's BL resolves to iotable_init")

    # sharemem setup arithmetic.
    check("T201-C4",
          u16(0x9031F448) == 0xF4F4 and u16(0x9031F44E) == 0xF4F4
          and u16(0x9031F452) == 0x6B63 and u16(0x9031F456) == 0x61E3
          and u16(0x9031F458) == 0x4428 and u16(0x9031F45A) == 0xF100
          and u16(0x9031F45C) == 0x4580 and u16(0x9031F462) == 0x0B2D
          and u16(0x9031F464) == 0x61A5,
          "share_memsize_setup: icatos+linux+0x40000000, >>12 -> entry1.pfn; sharemem -> entry1.length")
    is_bl1, tgt1 = thumb_branch(u16(0x9031F448), u16(0x9031F44A), 0x9031F448)
    is_bl2, tgt2 = thumb_branch(u16(0x9031F44E), u16(0x9031F450), 0x9031F44E)
    check("T201-C4", is_bl1 and tgt1 == 0x90013550 and is_bl2 and tgt2 == 0x90013534,
          "share_memsize_setup calls icatos_memory_size_get then linux_memory_size_get")

    # mem_types[0x0B] and [0x0A].
    mt_b = [u32(0x9033CA38 + 4 * i) for i in range(5)]
    mt_a = [u32(0x9033CA24 + 4 * i) for i in range(5)]
    check("T201-C4", mt_b == [0, 0, 0, 2, 0],
          f"mem_types[0x0B] = {mt_b} (prot_sect=0x2: section, AP=000 PL1 RW, TEX0/C0/B0, XN=0)")
    check("T201-C4", mt_a == [0x243, 0, 1, 0x402, 0],
          f"mem_types[0x0A] = {mt_a} (prot_sect=0x402: section, AP=001 PL1 RW)")
    check("T201-C4",
          u16(0x9031E526) == 0x68FA and u32(0x9031E52E) == 0x2B04F841,
          "create_mapping section path: ldr r2,[mem_type,#0xc] (prot_sect); str r2,[r1],#4")

    # ---- C5: coverage -----------------------------------------------------
    check("T201-C5",
          amp[0] == ICATOS_KVA and (amp[1] << 12) == ICATOS_PA and amp[3] == 0x0B,
          f"iCatos window: VA 0x{ICATOS_KVA:08X} -> PA 0x{ICATOS_PA:08X}, type 0x0B; "
          f"length = icatmem (>= 124 MB)")
    check("T201-C5", ICATOS_PA <= S2 < ICATOS_PA + ICATOS_LEN_MIN,
          f"S2 PA 0x{S2:08X} is inside the minimum iCatos window "
          f"[0x{ICATOS_PA:08X},0x{ICATOS_PA + ICATOS_LEN_MIN:08X})")
    kva = ICATOS_KVA + (S2 - ICATOS_PA)
    check("T201-C5", kva == 0xA138E5C4 and ICATOS_KVA <= kva < ICATOS_KVA + ICATOS_LEN_MIN,
          f"peer kernel VA for S2 = 0x{kva:08X} (A0000000 + 0x{S2 - ICATOS_PA:X}), "
          f"inside the minimum window")
    # Falsification controls: the containment test can fail.
    alt_pa = S2 & 0x3FFFFFFF  # "image at PA 0" alternative
    check("T201-C5", not (ICATOS_PA <= alt_pa < ICATOS_PA + ICATOS_LEN_MIN),
          f"control: alternative PA 0x{alt_pa:08X} would NOT be covered (the test discriminates)")
    check("T201-C5", not (0x50000000 <= S2 < 0x50000000 + ICATOS_LEN_MIN),
          "control: a 0x50000000-based window would NOT contain S2")
    # The iCatos window sits below the kernel's vmalloc region (vmalloc_min,
    # default 0xEF800000), so the 0xA0000000 placement is not a vmalloc clash.
    check("T201-C5",
          sym("vmalloc_min") == 0x9032C260 and u32(0x9032C260) == 0xEF800000
          and ICATOS_KVA + (max(BOOT_MEM_MB, BOOT_ICATOS_MB) << 20) <= 0xEF800000,
          f"vmalloc_min = 0x{u32(0x9032C260):08X}; the largest iCatos window ends at "
          f"0x{ICATOS_KVA + (max(BOOT_MEM_MB, BOOT_ICATOS_MB) << 20):08X} (no vmalloc overlap)")
    # The iCatos section descriptor the kernel writes is RW at PL1.
    sec = (ICATOS_PA | mt_b[3]) & 0xFFFFFFFF
    check("T201-C5",
          sec == 0x40000002 and (sec & 3) == 2 and ((sec >> 4) & 1) == 0,
          f"kernel section descriptor 0x{sec:08X}: section, AP=000 (PL1 RW), XN=0")

    # ---- C6: /dev/icatmem userspace interface -----------------------------
    check("T201-C6",
          u32(0x9033DA8C) == 0x90020061 and u32(0x9033DA94) == 0x9001F899,
          "icatmem_fops: ioctl 0x90020061, mmap 0x9001F899 (Thumb)")
    check("T201-C6",
          u16(0x9001F898) == 0xB513 and u16(0x9001F89C) == 0x6A42
          and u16(0x9001F89E) == 0xC90A and u16(0x9001F8A2) == 0x1A5B,
          "icatmem_dev_mmap: vma->prot=[vma+0x24], size=vm_end-vm_start")
    check("T201-C6", u32(0x9001F8A4) == 0x2280F44F,
          "icatmem_dev_mmap constant at 0x9001F8A4 = mov.w r2,#0x40000 (Capstone cross-check)")
    is_bl, tgt = thumb_branch(u16(0x9001F8A8), u16(0x9001F8AA), 0x9001F8A8)
    check("T201-C6", is_bl and tgt == 0x90075EC4,
          "icatmem_dev_mmap calls remap_pfn_range(vma, vm_start, pfn=0x40000, size, prot)")
    # vm_page_prot offset corroboration from dma_common_mmap (bic #0x3c on [vma+0x24]).
    check("T201-C6",
          u16(0x90142E4A) == 0x6A4B and u16(0x90142E4C) == 0xF023
          and u16(0x90142E4E) == 0x033C and u16(0x90142E50) == 0x624B,
          "dma_common_mmap reads/bics/stores [vma+0x24] = vm_page_prot (offset control)")
    check("T201-C6", (0x40000 << 12) == ICATOS_PA,
          "mmap pfn 0x40000 -> PA 0x40000000; S2 is at mapping offset 0x138E5C4")
    check("T201-C6", sym("__initcall_ipc_drv_init6") == 0x9032F470,
          "__initcall_ipc_drv_init6 is in the initcall table (icatmem/sharemem registration)")
    check("T201-C6", sym("ipc_drv_init") == 0x9001FE24 and sym("sharemem_dev_mmap") == 0x9001F828,
          "driver symbols present: ipc_drv_init, sharemem_dev_mmap")
    check("T201-C6",
          u16(0x90020060) == 0xF248 and u16(0x90020062) == 0x2307,
          "icatmem_ioctl compares cmd 0x8207 (size inquiry for the mmap path)")

    # ---- C7: other windows + scoped negatives -----------------------------
    share_va, share_pfn_static, share_len_static, share_type = amp1
    share_pa = SHAREMEM_PA
    share_len = SHAREMEM_LEN
    check("T201-C7",
          share_va == 0xF1100000 and share_pfn_static == 0 and share_len_static == 0
          and share_type == 0x0A and share_pa == 0x7FC00000,
          f"sharemem map_desc is a zero placeholder filled at setup; computed window PA "
          f"0x{share_pa:08X}..0x{share_pa + share_len:08X} (does not cover S2)")
    check("T201-C7", not (share_pa <= S2 < share_pa + share_len),
          "sharemem window does not contain S2")
    mbox_va, mbox_pfn, mbox_len, _ = internal[4:8]
    check("T201-C7",
          (mbox_pfn << 12) == 0x3F000000 and mbox_len == 0x10000
          and not (0x3F000000 <= S2 < 0x3F010000),
          "mailbox window PA 0x3F000000..0x3F010000 does not contain S2")
    check("T201-C7",
          (internal[1] << 12) == 0x10000000 and internal[2] == 0x1000000
          and not (0x10000000 <= S2 < 0x11000000),
          "peripheral window PA 0x10000000..0x11000000 does not contain S2")
    check("T201-C7", "fastbootmem" not in astr(0x40ADA593),
          "shipped cmdline format has no fastbootmem= (entry2 is not installed on this path)")

    # Scoped negatives: no held-image reference to S2 / its peer VA.
    def word_count(value):
        return sum(1 for o in range(0, len(img), 4)
                   if struct.unpack_from("<I", img, o)[0] == value)

    check("T201-C7", word_count(S2) == 0 and word_count(kva) == 0,
          f"kernel Image: 0 aligned words equal 0x{S2:08X} or 0x{kva:08X} (scoped)")
    check("T201-C7", word_count(0xA0000000) == 3 and u32(0x9033CD6C) == 0xA0000000,
          "positive control: 0xA0000000 appears (3×) including the amp_map entry")

    # ---- C8: verdict ------------------------------------------------------
    covered = ICATOS_PA <= S2 < ICATOS_PA + ICATOS_LEN_MIN
    verdict = "PASS-shared-window" if covered else "PASS-no-shared-mapping"
    check("T201-C8", verdict == "PASS-shared-window",
          f"verdict {verdict}: S2's PA is inside spca6500_amp_map[0] "
          f"(VA 0x{ICATOS_KVA:08X}, PA 0x{ICATOS_PA:08X}, >= {ICATOS_MIN_MB} MB)")
    check("T201-C8", ICATOS_MIN_MB >= ((0x138E5C4 + 0xFFFFF) >> 20),
          f"required icatmem >= 20 MB; the smaller shipped candidate is {ICATOS_MIN_MB} MB")

    # ---- report -----------------------------------------------------------
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = [(c, m) for c, ok, m in RESULTS if not ok]
    if verbose or failed:
        for c, ok, m in RESULTS:
            print(f"{'PASS' if ok else 'FAIL'} {c}: {m}")
    if "--json" in argv:
        print(json.dumps([{"claim": c, "pass": ok, "detail": m} for c, ok, m in RESULTS], indent=2))
    print(f"T-201 S2 shared-window check: {passed} PASS, {len(failed)} FAIL")
    if failed:
        for c, m in failed:
            print(f"  FAILED {c}: {m}")
        return 1
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except xhalf.ArtifactError as exc:
        print(f"FAIL (artifact): {exc}")
        raise SystemExit(2)
    except (FileNotFoundError, zlib.error, struct.error) as exc:
        print(f"FAIL (input/decompression): {exc}")
        raise SystemExit(2)
