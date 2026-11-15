#!/usr/bin/env python3
"""T-103 shared helpers: hash gate, string table, ARM literal-load xref scan.

Read-only. Deterministic. No external tools beyond capstone for decode checks.
VA mapping used throughout: VA = 0x40000000 + f (provisional link base, validated
in prior tasks); orig file offset = 0x8FE3D20 + f.
"""
import hashlib
import struct
import sys

APP = 'firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin'
APP_SHA = '80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923'
BASE = 0x40000000
ORIG_BASE = 0x8FE3D20


def load(path=APP, sha=APP_SHA):
    data = open(path, 'rb').read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        print('HASH MISMATCH', got, file=sys.stderr)
        sys.exit(2)
    return data


def va(off):
    return BASE + off


def off(v):
    return v - BASE


def orig(f):
    return ORIG_BASE + f


def cstr(data, v):
    o = off(v)
    e = data.index(b'\0', o)
    return data[o:e].decode('latin1')


def strings(data, minlen=5):
    """[(file_offset, text)] compressed-run ascii strings."""
    out = []
    i, n = 0, len(data)
    while i < n:
        if 32 <= data[i] < 127:
            j = i
            while j < n and 32 <= data[j] < 127:
                j += 1
            if j - i >= minlen:
                out.append((i, data[i:j].decode('latin1')))
            i = j
        else:
            i += 1
    return out


def find_string(data, needle, exact=False):
    """Return list of VA whose cstring equals/contains needle."""
    res = []
    for o, s in strings(data, 1):
        if (s == needle) if exact else (needle in s):
            res.append((BASE + o, s))
    return res


def ldr_literal_sites(data, target_va, window=None):
    """All A32 PC-relative loads whose *literal value* == target_va.

    Two encodings are honoured:
      ldr Rt,[pc,#+imm]  bits27..16 == 0x59F, literal address = insn+8+imm
      add Rd,pc,#imm     bits27..16 == 0x28F, value        = insn+8+imm
    A pool word that merely equals target_va is additionally reported by
    pool_word_sites(); no table semantics are assumed.
    """
    hits = []
    n = len(data)
    for o in range(0, n - 3, 4):
        w = struct.unpack_from('<I', data, o)[0]
        a = BASE + o
        if (w & 0x0FFF0000) == 0x059F0000:
            p = a + 8 + (w & 0xFFF)
            po = p - BASE
            if 0 <= po <= n - 4 and struct.unpack_from('<I', data, po)[0] == target_va:
                hits.append((a, 'ldr', w & 0xFFF))
        elif (w & 0x0FFF0000) == 0x028F0000:
            if a + 8 + (w & 0xFFF) == target_va:
                hits.append((a, 'adr', w & 0xFFF))
    return hits


def pool_word_sites(data, target_va):
    """File offsets whose aligned little-endian word equals target_va."""
    t = struct.pack('<I', target_va)
    return [o for o in range(0, len(data) - 3, 4) if data[o:o + 4] == t]


PROLOGUE_LR = 0xE92D4000  # push {...,lr} family


def is_push_lr(w):
    return (w & 0xFFFF0000) == 0xE92D0000 and (w & 0x4000) != 0


def nearest_prologue(data, site_va, limit=0x1200):
    o = site_va - BASE
    o &= ~3
    for p in range(o, max(0, o - limit), -4):
        w = struct.unpack_from('<I', data, p)[0]
        if is_push_lr(w):
            return BASE + p
    return None


def epilogue_at(data, a_va):
    w = struct.unpack_from('<I', data, a_va - BASE)[0]
    if (w & 0xFFFF0000) == 0xE8BD0000:  # pop {...,pc}
        return True
    # bx lr
    if w == 0xE12FFF1E:
        return True
    return False


def bl_target(data, a_va):
    """Decode a BL/BLX-immediate at a_va; return target VA or None."""
    o = a_va - BASE
    w = struct.unpack_from('<I', data, o)[0]
    if (w & 0x0F000000) == 0x0B000000:  # BL
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm |= ~0xFFFFFF
        return (a_va + 8 + (imm << 2)) & 0xFFFFFFFF
    return None
