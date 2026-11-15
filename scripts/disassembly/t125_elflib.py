#!/usr/bin/env python3
"""T-125 minimal read-only ELF32-ARM helper.

Deliberately small and dependency-light: hand-rolled ELF section/dynsym parser,
Capstone A32 decoder for instruction semantics, plus an independent bit-field
decoder for the handful of instruction classes used in assertions (so a
Capstone mistake cannot silently pass a test).

No imports from other research scripts; nothing here writes outside stdout.
"""
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

EM_ARM = 40


class Elf:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        d = self.data
        if d[:4] != b"\x7fELF" or d[4] != 1 or d[5] != 1:
            raise ValueError("not ELF32 LSB")
        (self.e_type, self.e_machine) = struct.unpack_from("<HH", d, 0x10)
        if self.e_machine != EM_ARM:
            raise ValueError("not EM_ARM")
        self.entry = struct.unpack_from("<I", d, 0x18)[0]
        self.phoff = struct.unpack_from("<I", d, 0x1C)[0]
        self.shoff = struct.unpack_from("<I", d, 0x20)[0]
        self.phentsize, self.phnum = struct.unpack_from("<HH", d, 0x2A)
        self.shentsize, self.shnum, self.shstrndx = struct.unpack_from("<HHH", d, 0x2E)
        self.sections = []
        for i in range(self.shnum):
            o = self.shoff + i * self.shentsize
            (name, typ, flags, addr, off, size, link, info,
             align, entsize) = struct.unpack_from("<IIIIIIIIII", d, o)
            self.sections.append(dict(idx=i, name_off=name, type=typ, flags=flags,
                                      addr=addr, off=off, size=size, link=link,
                                      info=info, entsize=entsize))
        shstr = self.sections[self.shstrndx]
        for s in self.sections:
            s["name"] = self._cstr(shstr["off"] + s["name_off"])
        self.by_name = {s["name"]: s for s in self.sections}

    def _cstr(self, off):
        end = self.data.index(b"\0", off)
        return self.data[off:end].decode("latin-1")

    def sec(self, name):
        return self.by_name[name]

    def va_to_off(self, va):
        for s in self.sections:
            if s["type"] != 8 and s["addr"] <= va < s["addr"] + s["size"] and s["off"]:
                return s["off"] + (va - s["addr"])
        return None

    def read(self, va, n):
        off = self.va_to_off(va)
        if off is None:
            raise KeyError(hex(va))
        return self.data[off:off + n]

    def u32(self, va):
        return struct.unpack("<I", self.read(va, 4))[0]

    def cstr_at(self, va, maxlen=256):
        off = self.va_to_off(va)
        if off is None:
            return None
        end = self.data.find(b"\0", off, off + maxlen)
        if end < 0:
            return None
        return self.data[off:end].decode("latin-1")

    def dynsym(self):
        """Return list of (idx, name, value, size, bind, type, shndx)."""
        ds = self.by_name[".dynsym"]
        st = self.sections[ds["link"]]
        out = []
        for j in range(ds["size"] // 16):
            n, val, sz, inf, other, shndx = struct.unpack_from(
                "<IIIBBH", self.data, ds["off"] + j * 16)
            out.append(dict(idx=j, name=self._cstr(st["off"] + n), value=val,
                            size=sz, bind=inf >> 4, type=inf & 0xF, shndx=shndx))
        return out

    def imports(self):
        return [s["name"] for s in self.dynsym() if s["shndx"] == 0 and s["name"]]

    def exports(self):
        return [s for s in self.dynsym() if s["shndx"] != 0 and s["name"]]

    def text(self):
        s = self.sec(".text")
        return s["addr"], self.data[s["off"]:s["off"] + s["size"]]


# ---------------------------------------------------------------- A32 decoding

_MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)


def insns(elf, va=None):
    base, blob = elf.text()
    if va is None:
        va = base
    off = va - base
    for i in _MD.disasm(blob[off:], va):
        yield i


def disasm_at(elf, va, count=1):
    out = []
    for i in insns(elf, va):
        out.append(i)
        if len(out) >= count:
            break
    return out


def is_ldr_literal(w):
    # cond != 0xF, 01 0 P=1 U=0? L=1 : LDR Rt,[PC,#+/-imm12]
    if (w >> 28) == 0xF:
        return False
    if ((w >> 26) & 3) != 1:
        return False
    if ((w >> 25) & 1) != 0:  # must be immediate offset form
        return False
    if ((w >> 24) & 1) != 1:  # P
        return False
    if ((w >> 20) & 1) != 1:  # L
        return False
    return True


def ldr_literal_target(w, pc):
    """pc = address of the instruction. Returns (rt, target_va)."""
    rt = (w >> 12) & 0xF
    imm = w & 0xFFF
    base = (pc + 8) & ~3
    return rt, (base + imm) if ((w >> 23) & 1) else (base - imm)


def is_bl(w):
    return ((w >> 25) & 0x7) == 0b101 and ((w >> 24) & 1) == 1  # 0xEB


def is_b(w):
    return ((w >> 25) & 0x7) == 0b101 and ((w >> 24) & 1) == 0  # 0xEA


def branch_target(w, pc):
    imm24 = w & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 1 << 24
    return pc + 8 + (imm24 << 2)


def is_movw(w):
    # cond 0011 0000 imm4 Rd imm12  (0xE30xxxxx family, cond ignored)
    return ((w >> 20) & 0xFF) == 0x30 and ((w >> 28) != 0xF)


def is_movt(w):
    return ((w >> 20) & 0xFF) == 0x34 and ((w >> 28) != 0xF)


def movw_imm(w):
    return ((w >> 4) & 0xF000) | (w & 0xFFF)


def movt_imm(w):
    return ((w >> 4) & 0xF000) | (w & 0xFFF)


def mov_imm(w):
    """MOV Rd,#imm8 rotated. Returns (rd, value) or None."""
    if ((w >> 26) & 3) != 0:
        return None
    if (w >> 28) == 0xF:
        return None
    if ((w >> 21) & 0xF) != 0b1101:  # MOV
        return None
    if ((w >> 20) & 1) != 0:  # S bit irrelevant but require Rd!=PC
        pass
    rd = (w >> 12) & 0xF
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    v = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return rd, v


def literals(elf, lo=None, hi=None):
    """All LDR-literal (insn_va, rt, target_va, value) in .text."""
    base, blob = elf.text()
    n = len(blob) // 4
    out = []
    for k in range(n):
        va = base + 4 * k
        w = struct.unpack_from("<I", blob, 4 * k)[0]
        if is_ldr_literal(w):
            rt, tgt = ldr_literal_target(w, va)
            if lo is not None and not (lo <= tgt < hi):
                continue
            try:
                v = elf.u32(tgt)
            except KeyError:
                continue
            out.append((va, rt, tgt, v))
    return out


def calls(elf):
    """All direct BL targets in .text: (insn_va, target_va)."""
    base, blob = elf.text()
    out = []
    for k in range(len(blob) // 4):
        va = base + 4 * k
        w = struct.unpack_from("<I", blob, 4 * k)[0]
        if is_bl(w):
            out.append((va, branch_target(w, va)))
    return out


def functions(elf):
    """Entry candidates: BL targets inside .text plus 'push {...,lr}' prologues."""
    base, blob = elf.text()
    lo, hi = base, base + len(blob)
    ents = {t for _, t in calls(elf) if lo <= t < hi}
    for k in range(len(blob) // 4):
        va = base + 4 * k
        w = struct.unpack_from("<I", blob, 4 * k)[0]
        # STMDB sp!, {.., lr}  -> 0xE92Dxxxx with bit14 (lr) set
        if (w & 0xFFFF4000) == 0xE92D4000:
            ents.add(va)
    return sorted(ents)


if __name__ == "__main__":
    import sys
    e = Elf(sys.argv[1])
    print("type=%d machine=%d entry=0x%x" % (e.e_type, e.e_machine, e.entry))
    print("imports:", ", ".join(sorted(e.imports())))
    print("exports:", ", ".join(sorted(s["name"] for s in e.exports())))
