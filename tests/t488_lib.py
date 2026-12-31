#!/usr/bin/env python3
"""T-488 independent-validator shared helpers.

Fresh code for the T-488 audit (Q1 = T-486, Q2/Q3 = T-487).  Reads only the
hash-pinned extracted slices and the stock container (hash check only).
Nothing under firmware/ is ever written.  No T-486/T-487/builder script is
imported, executed or copied.

Run with python3 -B (bytecode disabled by the caller; also set here).
"""
import hashlib
import os
import struct
import sys

sys.dont_write_bytecode = True

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PATHS = {
    "app": os.path.join(REPO, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"),
    "upd": os.path.join(REPO, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"),
    "pa0": os.path.join(REPO, "firmware/extracted/pa0-page-composed-2026-12-05.bin"),
    "dat": os.path.join(REPO, "firmware/original/2.00/FPUPDATE.DAT"),
}

SHA = {
    "app": "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923",
    "upd": "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
    "pa0": "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211",
    "dat": "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
}

SIZE = {
    "app": 0xE38400,
    "upd": 0xA2A00,
    "pa0": 0x10000,
    "dat": 165795434,
}

APP_BASE = 0x40000000
UPD_BASE = 0x40000000
PA0_BASE = 0x00000000


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def load_verified(verbose=True):
    """Hash-gate all four inputs (fail closed -> SystemExit(2))."""
    out = {}
    for key in ("app", "upd", "pa0", "dat"):
        p = PATHS[key]
        if not os.path.exists(p):
            print("[BLOCKED] missing input %s" % p)
            raise SystemExit(2)
        sz = os.path.getsize(p)
        if sz != SIZE[key]:
            print("[BLOCKED] size mismatch %s: %d != %d" % (key, sz, SIZE[key]))
            raise SystemExit(2)
        h = sha256_file(p)
        if h != SHA[key]:
            print("[BLOCKED] hash mismatch %s: %s != %s" % (key, h, SHA[key]))
            raise SystemExit(2)
        if key != "dat":
            with open(p, "rb") as f:
                out[key] = f.read()
        else:
            out[key] = None
        if verbose:
            print("[hash] %s ok size=%d sha256=%s" % (key, sz, h))
    return out["app"], out["upd"], out["pa0"]


def u32(buf, va, base=APP_BASE):
    return struct.unpack_from("<I", buf, va - base)[0]


def u16(buf, va, base=APP_BASE):
    return struct.unpack_from("<H", buf, va - base)[0]


def s8(buf, off):
    return struct.unpack_from("<b", buf, off)[0]


def cstr(buf, va, base=APP_BASE, maxlen=200):
    off = va - base
    if off < 0 or off >= len(buf):
        return None
    end = buf.find(b"\x00", off, min(off + maxlen, len(buf)))
    if end < 0:
        return None
    try:
        return buf[off:end].decode("ascii")
    except UnicodeDecodeError:
        return None


def cstr_off(buf, off, maxlen=200):
    return cstr(buf, off, 0, maxlen)


def branch_target(w, va):
    """A32 B/BL/BLX(imm) target, None if not one of those encodings."""
    cond = (w >> 28) & 0xF
    op = (w >> 24) & 0xF
    if cond != 0xF and op in (0xA, 0xB):
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return va + 8 + imm * 4
    if cond == 0xF and op in (0xA, 0xB):
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        h = (w >> 24) & 1
        return va + 8 + imm * 4 + (h << 1)
    return None


def branch_kind(w, va):
    cond = (w >> 28) & 0xF
    op = (w >> 24) & 0xF
    if cond == 0xF:
        return "BLX"
    return "B" if op == 0xA else "BL"


def scan_branch_sites(buf, base, targets):
    """Scan aligned words for direct A32 branches to any target VA."""
    targets = set(targets)
    res = {t: [] for t in targets}
    for off in range(0, len(buf) - 4, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        t = branch_target(w, base + off)
        if t in targets:
            res[t].append((base + off, branch_kind(w, base + off)))
    return res


def scan_words(buf, value):
    """All aligned occurrences of a 32-bit word (data or code)."""
    pat = struct.pack("<I", value & 0xFFFFFFFF)
    out = []
    off = 0
    while True:
        i = buf.find(pat, off)
        if i < 0:
            break
        if i % 4 == 0:
            out.append(i)
        off = i + 1
    return out


def scan_word_pairs(buf, base, value):
    return [base + i for i in scan_words(buf, value)]


def decode_insn(buf, base, va):
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    ins = next(md.disasm(buf[va - base:va - base + 4], va), None)
    return ins


def bss_decode_word(w):
    """Decode an ARMv7 short-descriptor section word (fields per ARM ARM)."""
    return {
        "type": w & 3,
        "B": (w >> 2) & 1,
        "C": (w >> 3) & 1,
        "XN": (w >> 4) & 1,
        "domain": (w >> 5) & 0xF,
        "AP10": (w >> 10) & 3,
        "TEX": (w >> 12) & 7,
        "AP2": (w >> 15) & 1,
        "S": (w >> 16) & 1,
        "nG": (w >> 17) & 1,
        "NS": (w >> 19) & 1,
        "base": w & 0xFFF00000,
    }


def section_va_to_pa(desc, va):
    """Short-descriptor section translation (1 MiB): base + VA[19:0]."""
    if (desc & 3) != 2:
        raise ValueError("not a section descriptor: %08x" % desc)
    return (desc & 0xFFF00000) | (va & 0xFFFFF)


class Checks:
    def __init__(self, title):
        self.title = title
        self.npass = 0
        self.nfail = 0
        print("=" * 72)
        print(title)
        print("=" * 72)

    def ok(self, name, cond, detail=""):
        if cond:
            self.npass += 1
            line = "[PASS] " + name
        else:
            self.nfail += 1
            line = "[FAIL] " + name
        if detail:
            line += " — " + str(detail)
        print(line)
        return bool(cond)

    def info(self, text):
        print("[info] " + str(text))

    def finish(self):
        print("SUMMARY: %d PASS, %d FAIL" % (self.npass, self.nfail))
        return 0 if self.nfail == 0 else 1


# ---- Unicorn helpers (fresh) ------------------------------------------------
def unicorn_version():
    try:
        import unicorn

        return str(getattr(unicorn, "__version__", "unknown"))
    except Exception as exc:  # pragma: no cover
        return "unavailable: %s" % exc


def make_uc():
    import unicorn

    return unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)


def map_bytes(uc, base, data, extra_pages=0):
    size = len(data)
    total = ((size + 0xFFF) & ~0xFFF) + extra_pages * 0x1000
    uc.mem_map(base, total)
    uc.mem_write(base, data)
    return total


def map_zero(uc, base, size):
    uc.mem_map(base, (size + 0xFFF) & ~0xFFF)


def write_u32(uc, va, val):
    uc.mem_write(va, struct.pack("<I", val & 0xFFFFFFFF))


def write_u16(uc, va, val):
    uc.mem_write(va, struct.pack("<H", val & 0xFFFF))


def write_u8(uc, va, val):
    uc.mem_write(va, struct.pack("<B", val & 0xFF))


def read_u32(uc, va):
    return struct.unpack("<I", uc.mem_read(va, 4))[0]


def read_u16(uc, va):
    return struct.unpack("<H", uc.mem_read(va, 2))[0]


def u8(uc, va):
    return uc.mem_read(va, 1)[0]
