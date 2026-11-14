#!/usr/bin/env python3
"""T-074 shared helpers: ELF32/ARM parsing + Capstone decode (read-only).

Targets (both uncompressed from the 2.00 SquashFS, extracted only into an
out-of-repo temp dir; see t074_repro.py for provenance):

  libdualosipc.so.1.0.0  /usr/lib/  sha256 27b3b5b9...df7eaa
  systemipcd             /usr/bin/  sha256 87881f37...728a82

Nothing here writes to firmware/ or executes a target.  Ranges are [start,end).

VA model: these are unrelocated ELF images.  For the shared object every
PT_LOAD-less section has sh_addr == sh_offset, so file offset == VA is the
*image-local* address used by objdump/readelf.  The real process load base is
chosen by the dynamic linker and is NOT claimed; any absolute address printed
is image-local unless stated otherwise.
"""
import hashlib
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TEMP = os.environ.get("T074_TMP", "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn"
                      "/T/opencode/ipc-t074")
LIB_PATH = os.path.join(TEMP, "rootfs", "usr", "lib", "libdualosipc.so.1.0.0")
SIP_PATH = os.path.join(TEMP, "rootfs", "usr", "bin", "systemipcd")

LIB_SHA = "27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa"
SIP_SHA = "87881f377a349c0a7b2ab41b3566b0dc052d7ffdb067d1ad02c66f7a1d728a82"

APP_PATH = os.path.join(ROOT, "firmware", "extracted", "2.00",
                        "main-app_0x8FE3D20-0x9E1C120.bin")
APP_SHA = None  # checked in t074_app.py

SHT_SYMTAB, SHT_STRTAB, SHT_REL, SHT_DYNSYM, SHT_NOBITS = 2, 3, 9, 11, 8


class Elf:
    def __init__(self, path, expect_sha=None):
        with open(path, "rb") as f:
            self.data = f.read()
        self.path = path
        self.sha = hashlib.sha256(self.data).hexdigest()
        if expect_sha and self.sha != expect_sha:
            sys.exit("FATAL hash mismatch %s != %s" % (self.sha, expect_sha))
        b = self.data
        assert b[:4] == b"\x7fELF" and b[4] == 1 and b[5] == 1, "not ELF32 LSB"
        (self.e_type, self.e_machine, _v, self.e_entry, self.e_phoff,
         self.e_shoff, self.e_flags, _eh, self.e_phentsize, self.e_phnum,
         self.e_shentsize, self.e_shnum, self.e_shstrndx) = struct.unpack_from(
            "<HHIIIIIHHHHHH", b, 16)
        self.secs = []
        for i in range(self.e_shnum):
            (name, typ, flags, addr, off, size, link, info, align,
             entsize) = struct.unpack_from("<IIIIIIIIII", b,
                                           self.e_shoff + i * self.e_shentsize)
            self.secs.append(dict(name_off=name, type=typ, flags=flags, addr=addr,
                                  off=off, size=size, link=link, info=info,
                                  align=align, entsize=entsize))
        shstr = self.secs[self.e_shstrndx]
        self.shstrtab = b[shstr["off"]:shstr["off"] + shstr["size"]]
        for s in self.secs:
            s["name"] = self._cstr(self.shstrtab, s["name_off"])
        self.phdrs = []
        for i in range(self.e_phnum):
            (p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags,
             p_align) = struct.unpack_from("<IIIIIIII", b,
                                           self.e_phoff + i * self.e_phentsize)
            self.phdrs.append(dict(type=p_type, off=p_offset, vaddr=p_vaddr,
                                   filesz=p_filesz, memsz=p_memsz,
                                   flags=p_flags))
        self._parse_dynsym()
        self._parse_relocs()
        self._build_plt()

    @staticmethod
    def _cstr(tab, off):
        end = tab.find(b"\0", off)
        return tab[off:end].decode("latin-1")

    def sec(self, name):
        for s in self.secs:
            if s["name"] == name:
                return s
        return None

    def _parse_dynsym(self):
        sym = self.sec(".dynsym")
        self.syms = []
        if not sym:
            return
        strtab = self.data[self.secs[sym["link"]]["off"]:
                           self.secs[sym["link"]]["off"] +
                           self.secs[sym["link"]]["size"]]
        for i in range(sym["size"] // 16):
            name, value, size, info, other, shndx = struct.unpack_from(
                "<IIIBBH", self.data, sym["off"] + i * 16)
            self.syms.append(dict(name=self._cstr(strtab, name), value=value,
                                  size=size, info=info, shndx=shndx))
        # exported function names by value (helps provisional labelling only)
        self.sym_at = {}
        for s in self.syms:
            if s["name"] and s["value"]:
                self.sym_at.setdefault(s["value"], s["name"])

    def _parse_relocs(self):
        self.rel_plt = {}   # GOT slot VA -> symbol name
        self.rel_dyn = {}   # patch VA -> (symbol name or None, addend)
        for s in self.secs:
            if s["type"] != SHT_REL:
                continue
            target = {".rel.plt": self.rel_plt, ".rel.dyn": self.rel_dyn}[s["name"]]
            for i in range(s["size"] // 8):
                r_offset, r_info = struct.unpack_from("<II", self.data,
                                                      s["off"] + i * 8)
                symidx, rtype = r_info >> 8, r_info & 0xFF
                name = self.syms[symidx]["name"] if symidx else None
                if s["name"] == ".rel.plt":
                    target[r_offset] = name
                else:
                    target[r_offset] = (name, rtype)

    @staticmethod
    def arm_imm(imm12):
        """ARM modified immediate: imm8 ror (2*rot)."""
        imm8, rot = imm12 & 0xFF, (imm12 >> 8) & 0xF
        r = (imm8 >> (2 * rot)) | ((imm8 << (32 - 2 * rot)) & 0xFFFFFFFF) if rot else imm8
        return r & 0xFFFFFFFF

    def _build_plt(self):
        """Decode ARM .plt stubs:
             add ip, pc, #imm1      ; e28fc...
             add ip, ip, #imm2      ; e28cc...
             ldr pc, [ip, #+/-imm3]!; e5bcf... / e5bcf... with U bit
        and map stub VA -> (import name, GOT slot)."""
        plt = self.sec(".plt")
        self.plt = {}    # stub VA -> (import name, GOT slot VA)
        if not plt:
            return
        words = list(struct.unpack_from("<%dI" % (plt["size"] // 4),
                                        self.data, plt["off"]))
        for k in range(0, len(words) - 2):
            w0, w1, w2 = words[k], words[k + 1], words[k + 2]
            if (w0 & 0xFFFFF000) != 0xE28FC000:
                continue
            if (w1 & 0xFFFFF000) != 0xE28CC000:
                continue
            if (w2 & 0x0FFF0000) != 0x05BC0000 or not (w2 & 0x00800000):
                continue
            addr = plt["addr"] + k * 4
            imm1 = self.arm_imm(w0 & 0xFFF)
            imm2 = self.arm_imm(w1 & 0xFFF)
            imm3 = w2 & 0xFFF
            if w2 & 0x00800000:      # U=1 -> add
                got = addr + 8 + imm1 + imm2 + imm3
            else:
                got = addr + 8 + imm1 + imm2 - imm3
            name = self.rel_plt.get(got)
            if name:
                self.plt[addr] = (name, got)

    # --- byte/word access by image-local VA -------------------------------
    def _off(self, va):
        for s in self.secs:
            if s["type"] != SHT_NOBITS and s["addr"] <= va < s["addr"] + s["size"]:
                return s["off"] + (va - s["addr"])
        # fall back to identity (segment mapping)
        return va

    def u32(self, va):
        return struct.unpack_from("<I", self.data, self._off(va))[0]

    def u16(self, va):
        return struct.unpack_from("<H", self.data, self._off(va))[0]

    def u8(self, va):
        return self.data[self._off(va)]

    def cstr(self, va, maxlen=512):
        o = self._off(va)
        end = self.data.find(b"\0", o, o + maxlen)
        if end < 0:
            end = o + maxlen
        return self.data[o:end].decode("latin-1")

    def read(self, va, n):
        return self.data[self._off(va):self._off(va) + n]

    def has(self, va):
        """True if va is inside a file-backed section."""
        return any(s["type"] != SHT_NOBITS and s["addr"] <= va < s["addr"] + s["size"]
                   for s in self.secs)

    # --- disassembly ------------------------------------------------------
    def code(self, start, end, count=0):
        """Disassemble [start,end) as ARM (A32)."""
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        md.detail = True
        blob = self.read(start, end - start)
        return list(md.disasm(blob, start, count=count))

    def lit(self, insn):
        """Value of an LDR Rt,[pc,#imm] literal, or None."""
        if insn is None or insn.id == 0:
            return None
        m = insn.mnemonic
        if m in ("ldr", "ldr.w") and "[pc," in insn.op_str:
            try:
                imm = int(insn.op_str.split("#")[1].split("]")[0], 0)
            except (IndexError, ValueError):
                return None
            addr = ((insn.address + 8) & ~3) + imm
            if not self.has(addr):
                return None
            return self.u32(addr)
        if m == "adr" and "[pc," in insn.op_str:
            try:
                imm = int(insn.op_str.split("#")[1].split("]")[0], 0)
            except (IndexError, ValueError):
                return None
            return ((insn.address + 8) & ~3) + imm
        return None


def fmt(insns):
    return "\n".join("  %08x  %-8s %s" % (i.address, i.mnemonic, i.op_str)
                     for i in insns)


def find_words(elf, values, ranges=None):
    """Exact LE u32 literal search over file-backed sections (or given ranges)."""
    hits = []
    for v in values:
        pat = struct.pack("<I", v)
        for s in elf.secs:
            if s["type"] in (SHT_NOBITS, 0) or s["size"] == 0:
                continue
            if ranges and not any(a <= s["addr"] < b for a, b in ranges):
                continue
            base = s["off"]
            blob = elf.data[base:base + s["size"]]
            i = blob.find(pat)
            while i >= 0:
                if i % 4 == 0:
                    hits.append((v, s["addr"] + i, s["name"]))
                i = blob.find(pat, i + 1)
    return hits


def bl_targets(elf):
    """All direct B/BL targets inside executable sections, with call sites."""
    out = []
    for s in elf.secs:
        if not (s["flags"] & 0x4) or s["type"] != 1:
            continue
        for insn in elf.code(s["addr"], s["addr"] + s["size"]):
            if insn.mnemonic in ("bl", "blx", "b") and insn.op_str.startswith("#"):
                try:
                    t = int(insn.op_str[1:], 0)
                except ValueError:
                    continue
                out.append((insn.address, insn.mnemonic, t))
    return out


def check(cond, label, detail=""):
    print(("PASS  " if cond else "FAIL  ") + label + (" :: " + detail if detail else ""))
    return cond


if __name__ == "__main__":
    for p, h in ((LIB_PATH, LIB_SHA), (SIP_PATH, SIP_SHA)):
        e = Elf(p, h)
        print(e.path.split("/")[-1], e.sha, "type=%d machine=%d" % (e.e_type, e.e_machine))
        print("  imports via PLT:", len(e.plt))
        for a, (n, g) in sorted(e.plt.items()):
            print("   plt %#06x -> %-28s got %#06x" % (a, n, g))
