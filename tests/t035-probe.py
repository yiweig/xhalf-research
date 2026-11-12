#!/usr/bin/env python3
"""T-035 independent read-only probe for the two approved 2.00 slices.

Written from scratch for validation. No extraction, no execution, no writes.
Own A32 decoder for decision-critical encodings (branch, mov/sub immediate,
single data transfer) so that Capstone is a second, not the only, decoder.

f = slice offset. UPD orig = f + 0x200, APP orig = f + 0x8FE3D20.
VA = 0x40000000 + f is a working/link hypothesis only.
"""
import sys, struct, hashlib

UPD_PATH = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
APP_PATH = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
ORIG_PATH = "firmware/original/2.00/FPUPDATE.DAT"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
ORIG_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
IMG = {
    "upd": (UPD_PATH, 0x200, UPD_SHA, 0xA2A00),
    "app": (APP_PATH, 0x8FE3D20, APP_SHA, 0xE38400),
}
BASE = 0x40000000
_cache = {}


def load(img):
    if img in _cache:
        return _cache[img]
    path, orig, sha, size = IMG[img]
    with open(path, "rb") as fh:
        data = fh.read()
    got = hashlib.sha256(data).hexdigest()
    assert got == sha, f"{img} hash {got}"
    assert len(data) == size, f"{img} size {len(data)}"
    _cache[img] = data
    return data


def u32(data, f):
    return struct.unpack_from("<I", data, f)[0]


# ---- own A32 field decoders -------------------------------------------------
def sext(v, bits):
    m = 1 << (bits - 1)
    return (v & (m - 1)) - (v & m)


def dec_branch(w, va):
    """Return (kind, cond, target_va_or_None, imm24) or None.

    B/BL: bits 27:25 == 101, cond != 1111, bit 24 = L.
    BLX(imm): cond == 1111, bits 27:25 == 101, bit 24 == 1 (H bit is imm[1]).
    `va` is the address of the branch instruction (PC = va + 8).
    """
    if (w >> 25) & 0x7 != 0x5:
        return None
    cond = (w >> 28) & 0xF
    imm24 = w & 0xFFFFFF
    if imm24 & 0x800000:          # sign-extend 24-bit branch offset
        imm24 -= 0x1000000
    if cond == 0xF:
        # BLX imm: target = Align(PC,4) + (imm24<<2) + (H<<1); H is bit 24 and may be 0/1.
        h = (w >> 24) & 1
        target = ((va + 8) & ~3) + (imm24 << 2) + (h << 1)
        return ("blx", cond, target & 0xFFFFFFFF, imm24)
    kind = "bl" if (w >> 24) & 1 else "b"
    return (kind, cond, (va + 8 + (imm24 << 2)) & 0xFFFFFFFF, imm24)


def dec_mov_imm(w):
    """MOV (immediate) A1: cond 00 1 1101 0000 Rd imm12 -> (rd, value)."""
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    rd = (w >> 12) & 0xF
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return (rd, val)


def dec_addsub_imm(w):
    """ADD/SUB (immediate, A1) only: 0x02800000 / 0x02400000.
    Rejects MOV/CMP/other DP-immediate classes and applies ARM imm8 ROR.
    """
    if (w & 0x0FE00000) not in (0x02800000, 0x02400000):
        return None
    op = "add" if (w & 0x0FE00000) == 0x02800000 else "sub"
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return (op, (w >> 20) & 1, (w >> 16) & 0xF, (w >> 12) & 0xF, val)


def dec_sdt(w):
    """Single data transfer LDR/STR (immediate offset, A1).

    Returns dict with load, byte, rn, rd, imm12, pre, up, writeback, or None.
    bits 27:26 == 01; bit 25 == 0 -> immediate offset form.
    """
    if (w >> 26) & 0x3 != 0x1 or (w >> 25) & 1:
        return None
    return {
        "load": (w >> 20) & 1,
        "byte": (w >> 22) & 1,
        "rn": (w >> 16) & 0xF,
        "rd": (w >> 12) & 0xF,
        "imm12": w & 0xFFF,
        "pre": (w >> 24) & 1,
        "up": (w >> 23) & 1,
        "wb": (w >> 21) & 1,
    }


def dec_blx_reg(w):
    if (w & 0x0FFFFFF0) == 0x012FFF30:
        return (w & 0xF)
    return None


# optional second decoder
try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = True
except Exception:  # pragma: no cover
    md = None


def capstone(f, data):
    if md is None:
        return "(no capstone)"
    ins = next(md.disasm(data[f:f + 4], BASE + f), None)
    if ins is None:
        return "(undecoded)"
    return f"{ins.mnemonic} {ins.op_str}"


def show_dis(img, f, ln):
    data = load(img)
    end = min(f + ln, len(data))
    print(f"# {img} f=[0x{f:X},0x{end:X}) orig=[0x{IMG[img][1]+f:X},0x{IMG[img][1]+end:X})")
    for o in range(f, end, 4):
        w = u32(data, o)
        b = dec_branch(w, BASE + o)
        extra = ""
        if b:
            extra = f"  ; branch {b[0]} cond={b[1]:X} target=0x{b[2]:08X}"
        print(f"f=0x{o:05X} VA=0x{BASE+o:08X} word=0x{w:08X}  {capstone(o, data):<40}{extra}")


def show_words(img, f, n):
    data = load(img)
    for i in range(n):
        o = f + 4 * i
        if o + 4 > len(data):
            break
        w = u32(data, o)
        raw = data[o:o + 4].hex()
        print(f"f=0x{o:05X} orig=0x{IMG[img][1]+o:X} bytes={raw} LE=0x{w:08X} BE=0x{int.from_bytes(data[o:o+4],'big'):08X}")


def bscan(img, lo, hi):
    """Own branch scan: every aligned word in [lo,hi), decode branch targets."""
    data = load(img)
    for o in range(lo, min(hi, len(data)) - 3, 4):
        w = u32(data, o)
        b = dec_branch(w, BASE + o)
        if b:
            print(f"f=0x{o:05X} {b[0]} cond={b[1]:X} -> 0x{b[2]:08X} (f=0x{b[2]-BASE:05X}) word=0x{w:08X}")


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    cmd, img = argv[1], argv[2]
    if cmd == "dis":
        show_dis(img, int(argv[3], 0), int(argv[4], 0))
    elif cmd == "words":
        show_words(img, int(argv[3], 0), int(argv[4], 0))
    elif cmd == "bscan":
        bscan(img, int(argv[3], 0), int(argv[4], 0))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
