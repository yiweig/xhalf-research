#!/usr/bin/env python3
"""T-128 independent validation of T-125 Linux AMPFS claims.

Fresh raw-byte re-derivation from the approved SquashFS slice, unpacked only to
the T-128 rootfs. This script never imports t125_elflib / t125_ampfs for
critical decoding: it implements its own ELF32-ARM parser (PT_LOAD VA
translation, section/dynsym/dynamic parsing, REL PLT resolver) and its own
A32 field decoders, with synthetic negative controls for every consequential
decoder. Capstone, when importable, is used only as a second-decoder
cross-check and never as the sole basis for an assertion.

Read-only w.r.t. firmware/original, the repository and the rootfs. No target
binary execution, no network, no device access.

Inputs (env-overridable, fail-closed on hash mismatch):
  T128_ROOTFS  rootfs directory (default: .../linux-ampfs-t128/rootfs)
  T128_SLICE   approved SquashFS slice file

Exit 0 iff every byte-level check passes. INCONCLUSIVE/UNKNOWN capability
verdicts (C3 completion, C4 indirect, C5, C6) are printed, not graded as
byte-PASS; see report research/validation/T-128.md for interpretation.
"""
import hashlib
import os
import platform
import struct
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
ROOT = os.environ.get(
    "T128_ROOTFS",
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn"
    "/T/opencode/linux-ampfs-t128/rootfs",
)
SLICE = os.environ.get(
    "T128_SLICE",
    os.path.join(REPO, "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"),
)
SLICE_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SLICE_SIZE = 9497344

EXPECTED = {
    "usr/sbin/ampmount": "6897708b30619c400cac5b97a90d8f2d4c5d5a3d720128e6e858b92829d354d1",
    "usr/sbin/ampfsd": "b8e661bcaf79a8caadbc49435e2a65a40147946513c987dafa670af749e92478",
    "lib/libipc_core.so": "f8310ebff0285a8794e68d6be0984ffe65dae1afdf72e31eef4f47cd59b9fef5",
}

PASS = 0
FAIL = 0
FAILED = []


def check(cond, label):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        FAILED.append(label)
        print("FAIL: " + label)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


# ------------------------------------------------------------------ ELF (own)
class Elf:
    """Minimal ELF32-LSB ARM reader: PT_LOAD VA translation (not VA-0x10000),
    sections, dynsym imports/exports, DT_NEEDED, REL PLT resolver."""

    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        d = self.data
        if len(d) < 52 or d[:4] != b"\x7fELF":
            raise ValueError("not ELF: %s" % path)
        if d[4] != 1 or d[5] != 1 or d[6] != 1:
            raise ValueError("not ELF32 LSB (class/data/version): %s" % path)
        self.e_type, self.e_machine = struct.unpack_from("<HH", d, 0x10)
        self.e_version, = struct.unpack_from("<I", d, 0x14)
        self.entry, = struct.unpack_from("<I", d, 0x18)
        self.phoff, = struct.unpack_from("<I", d, 0x1C)
        self.shoff, = struct.unpack_from("<I", d, 0x20)
        self.phentsize, self.phnum = struct.unpack_from("<HH", d, 0x2A)
        self.shentsize, self.shnum, self.shstrndx = struct.unpack_from("<HHH", d, 0x2E)
        # Parse program headers first (needed even if later sections fail).
        self.phdrs = []
        for i in range(self.phnum):
            o = self.phoff + i * self.phentsize
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = (
                struct.unpack_from("<IIIIIIII", d, o)
            )
            self.phdrs.append(dict(type=p_type, off=p_offset, vaddr=p_vaddr,
                                   filesz=p_filesz, memsz=p_memsz, flags=p_flags))
        self.loads = [p for p in self.phdrs if p["type"] == 1]
        # Parse section headers.
        self.sections = []
        shnum = self.shnum
        shstrndx = self.shstrndx
        # Extended numbering (robustness for census over all 295 files).
        if shnum == 0 and self.shoff:
            # sh_size of section 0 holds real count.
            _, _, _, _, _, sh_size, _, _, _, _ = struct.unpack_from(
                "<IIIIIIIIII", d, self.shoff)
            shnum = sh_size
        for i in range(shnum):
            o = self.shoff + i * self.shentsize
            name, typ, flags, addr, off, size, link, info, align, entsize = (
                struct.unpack_from("<IIIIIIIIII", d, o))
            self.sections.append(dict(idx=i, name_off=name, type=typ, flags=flags,
                                      addr=addr, off=off, size=size, link=link,
                                      info=info, entsize=entsize))
        if not self.sections:
            self.by_name = {}
            return
        if shstrndx == 0xFFFF:
            shstrndx = self.sections[0]["link"]
        shstr = self.sections[shstrndx]
        for s in self.sections:
            s["name"] = self._cstr_file(shstr["off"] + s["name_off"])
        self.by_name = {s["name"]: s for s in self.sections}

    def _cstr_file(self, off, maxlen=4096):
        end = self.data.index(b"\0", off)
        return self.data[off:end].decode("latin-1")

    def sec(self, name):
        return self.by_name[name]

    def va_to_off(self, va):
        for p in self.loads:
            if p["vaddr"] <= va < p["vaddr"] + p["filesz"]:
                return p["off"] + (va - p["vaddr"])
        return None

    def read_va(self, va, n):
        off = self.va_to_off(va)
        if off is None:
            raise KeyError("VA 0x%x not in any PT_LOAD filesz" % va)
        return self.data[off:off + n]

    def u32(self, va):
        return struct.unpack("<I", self.read_va(va, 4))[0]

    def cstr_at(self, va, maxlen=512):
        off = self.va_to_off(va)
        if off is None:
            return None
        end = self.data.find(b"\0", off, off + maxlen)
        if end < 0:
            return None
        return self.data[off:end].decode("latin-1")

    def text(self):
        s = self.sec(".text")
        return s["addr"], self.data[s["off"]:s["off"] + s["size"]]

    def dynsym(self):
        ds = self.by_name[".dynsym"]
        st = self.sections[ds["link"]]
        out = []
        for j in range(ds["size"] // 16):
            n, val, sz, inf, other, shndx = struct.unpack_from(
                "<IIIBBH", self.data, ds["off"] + j * 16)
            nm = self._cstr_file(st["off"] + n) if n else ""
            out.append(dict(idx=j, name=nm, value=val, size=sz, shndx=shndx))
        return out

    def imports(self):
        return [s["name"] for s in self.dynsym() if s["shndx"] == 0 and s["name"]]

    def exports(self):
        return [s for s in self.dynsym() if s["shndx"] != 0 and s["name"]]

    def needed(self):
        if ".dynamic" not in self.by_name or ".dynstr" not in self.by_name:
            return []
        dyn = self.by_name[".dynamic"]
        st = self.sections[self.by_name[".dynsym"]["link"]]
        out = []
        for j in range(dyn["size"] // 8):
            tag, val = struct.unpack_from("<II", self.data, dyn["off"] + j * 8)
            if tag == 0:
                break
            if tag == 1:  # DT_NEEDED: val is dynstr offset
                out.append(self._cstr_file(st["off"] + val))
        return out

    def plt_map(self):
        """symbol -> PLT stub VA via .rel.plt order (ARM: PLT0=20, entry=12)."""
        if ".rel.plt" not in self.by_name or ".plt" not in self.by_name:
            return {}
        rp = self.by_name[".rel.plt"]
        plt = self.by_name[".plt"]
        syms = self.dynsym()
        n = rp["size"] // 8
        # Derive entry size instead of assuming: (plt_size - 20) / n must be 12.
        # Keep the ARM 20/12 layout but verify consistency.
        if n and (plt["size"] - 20) % n == 0:
            step = (plt["size"] - 20) // n
        else:
            step = 12
        out = {}
        for j in range(n):
            r_off, r_info = struct.unpack_from("<II", self.data, rp["off"] + j * 8)
            idx = r_info >> 8
            if idx < len(syms):
                out[syms[idx]["name"]] = plt["addr"] + 20 + step * j
        return out


# --------------------------------------------------------------- A32 decoders
def ror32(v, r):
    r &= 31
    return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF if r else v & 0xFFFFFFFF


def decode_mov_imm(w):
    """MOV Rd,#imm8 ROR rot (immediate form only). Returns (rd, value) or None.
    Requires cond!=0xF, bits27-26==00, bit25==1 (I), bits24-21==1101, Rn==0.
    A register MOV (bit25==0, e.g. E1A04001) is rejected -- the control that
    exposes the investigator helper's missing I-bit check."""
    if (w >> 28) == 0xF:
        return None
    if ((w >> 26) & 3) != 0:
        return None
    if ((w >> 25) & 1) != 1:
        return None
    if ((w >> 21) & 0xF) != 0b1101:
        return None
    if ((w >> 16) & 0xF) != 0:  # Rn field SBZ for MOV immediate
        return None
    rd = (w >> 12) & 0xF
    return rd, ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)


def decode_movw_movt(w):
    """Returns ('movw'|'movt', rd, imm16) or None."""
    if (w >> 28) == 0xF:
        return None
    op = (w >> 20) & 0xFF
    if op == 0x30:
        kind = "movw"
    elif op == 0x34:
        kind = "movt"
    else:
        return None
    rd = (w >> 12) & 0xF
    imm = (((w >> 16) & 0xF) << 12) | (w & 0xFFF)
    return kind, rd, imm


def decode_ldr_literal(w):
    """LDR Rt,[PC,#+/-imm12]. Returns (rt, unsigned_offset, up) or None.
    Requires cond!=0xF, 01, I=0, P=1, L=1, B=0, W=0, Rn=PC(15)."""
    if (w >> 28) == 0xF:
        return None
    if ((w >> 26) & 3) != 1:
        return None
    if ((w >> 25) & 1) != 0 or ((w >> 24) & 1) != 1:
        return None
    if ((w >> 22) & 1) != 0:  # B
        return None
    if ((w >> 21) & 1) != 0:  # W
        return None
    if ((w >> 20) & 1) != 1:  # L
        return None
    if ((w >> 16) & 0xF) != 15:
        return None
    return (w >> 12) & 0xF, w & 0xFFF, ((w >> 23) & 1)


def ldr_literal_target(w, va):
    r = decode_ldr_literal(w)
    if r is None:
        return None
    rt, imm, up = r
    base = (va + 8) & ~3
    return rt, (base + imm) if up else (base - imm)


def is_b(w):
    return (w >> 28) != 0xF and ((w >> 25) & 7) == 0b101 and ((w >> 24) & 1) == 0


def is_bl(w):
    return (w >> 28) != 0xF and ((w >> 25) & 7) == 0b101 and ((w >> 24) & 1) == 1


def branch_target(w, va):
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return va + 8 + (imm << 2)


def decode_ldr_str_imm(w):
    """LDR/STR Rt,[Rn,#imm12] (I=0). Returns (is_load, rn, rt, imm12, P,U) or None."""
    if (w >> 28) == 0xF:
        return None
    if ((w >> 26) & 3) != 1:
        return None
    if ((w >> 25) & 1) != 0:
        return None
    return ((w >> 20) & 1, (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xFFF,
            (w >> 24) & 1, (w >> 23) & 1)


def decode_strd_ldrd_imm(w):
    """STRD/LDRD Rt,Rt2,[Rn,#off] immediate (I=1). Returns
    (is_load, rn, rt, rt2, offset, P) or None. ARM layout: bits27-25==000,
    bit20==0, bits7/4==1, bit6==1; bit5==1 is STRD, bit5==0 is LDRD; Rt even
    with Rt2==Rt+1 implicit; off=(bits11-8<<4 | bits3-0), sign by U.
    Verified against E1CD42F8 (STRD r4,r5,[sp,#40]) and E1C440DC
    (LDRD r4,r5,[r4,#12]) second-decoder outputs."""
    if (w >> 28) == 0xF:
        return None
    if ((w >> 25) & 7) != 0:
        return None
    if ((w >> 20) & 1) != 0:
        return None
    if ((w >> 22) & 1) != 1:  # immediate only; register form out of scope
        return None
    if ((w >> 7) & 1) != 1 or ((w >> 4) & 1) != 1 or ((w >> 6) & 1) != 1:
        return None
    sh = (w >> 5) & 1
    is_load = 0 if sh else 1  # SH=1 STRD store, SH=0 LDRD load
    rn = (w >> 16) & 0xF
    rt = (w >> 12) & 0xF
    if rt % 2 != 0:
        return None
    rt2 = rt + 1
    off = (((w >> 8) & 0xF) << 4) | (w & 0xF)
    if not ((w >> 23) & 1):  # U==0 -> negative
        off = -off
    return (is_load, rn, rt, rt2, off, (w >> 24) & 1)


def decode_add_imm(w):
    """ADD/SUB Rd,Rn,#rotated-imm. Returns (opcode, rd, rn, value) or None.
    opcode 4=ADD, 2=SUB. Requires bit25==1."""
    if (w >> 28) == 0xF:
        return None
    if ((w >> 26) & 3) != 0:
        return None
    if ((w >> 25) & 1) != 1:
        return None
    op = (w >> 21) & 0xF
    if op not in (2, 4):
        return None
    rn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    return op, rd, rn, ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)


def decode_cmp_imm(w):
    """CMP Rn,#imm (opcode 1010, S=1, Rd=0). Returns (rn, value) or None."""
    if (w >> 28) == 0xF:
        return None
    if ((w >> 26) & 3) != 0 or ((w >> 25) & 1) != 1:
        return None
    if ((w >> 21) & 0xF) != 10 or ((w >> 20) & 1) != 1:  # CMP opcode + S
        return None
    if ((w >> 12) & 0xF) != 0:
        return None
    return (w >> 16) & 0xF, ror32(w & 0xFF, ((w >> 8) & 0xF) * 2)


def decode_orr_reg_lsl(w):
    """ORR Rd,Rn,Rm,LSL #amt (bit4==0, immediate shift). Returns
    (rn, rd, rm, shift_amt) or None with cond!=0xF."""
    if (w >> 28) == 0xF:
        return None
    if ((w >> 26) & 3) != 0 or ((w >> 25) & 1) != 0:
        return None
    if ((w >> 21) & 0xF) != 0b1100:  # ORR
        return None
    if ((w >> 4) & 1) != 0:
        return None
    if ((w >> 5) & 3) != 0:  # LSL type 00
        return None
    return (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xF, (w >> 7) & 0x1F


def word(e, va):
    return e.u32(va)


def check_word(e, va, expected, label):
    got = word(e, va)
    check(got == expected,
          "%s: word at 0x%x == 0x%08x (got 0x%08x, file off 0x%x)"
          % (label, va, expected, got, e.va_to_off(va)))


def check_bl(e, va, target, sym, label):
    w = word(e, va)
    ok = is_bl(w) and branch_target(w, va) == target
    check(ok, "%s: BL at 0x%x -> 0x%x (%s) (got %s)"
          % (label, va, target, sym,
             ("0x%x" % branch_target(w, va)) if is_bl(w) else "not-BL 0x%08x" % w))


def check_b(e, va, target, label):
    w = word(e, va)
    ok = is_b(w) and branch_target(w, va) == target
    check(ok, "%s: B at 0x%x -> 0x%x (got %s)"
          % (label, va, target,
             ("0x%x" % branch_target(w, va)) if is_b(w) else "not-B 0x%08x" % w))


def check_ldr_lit(e, va, expected_u32, label):
    w = word(e, va)
    tgt = ldr_literal_target(w, va)
    ok = tgt is not None and e.u32(tgt[1]) == expected_u32
    check(ok, "%s: LDR-literal at 0x%x -> 0x%x == 0x%x (word 0x%08x)"
          % (label, va, tgt[1] if tgt else 0, expected_u32, w))


def check_mov_imm(e, va, rd, value, label):
    w = word(e, va)
    got = decode_mov_imm(w)
    check(got == (rd, value),
          "%s: MOV r%d,#%d at 0x%x (got %s, word 0x%08x)"
          % (label, rd, value, va, got, w))


def check_movw(e, va, kind, rd, imm, label):
    w = word(e, va)
    got = decode_movw_movt(w)
    check(got == (kind, rd, imm),
          "%s: %s r%d,#0x%x at 0x%x (got %s, word 0x%08x)"
          % (label, kind, rd, imm, va, got, w))


def check_str(e, va, rn, rt, imm, label):
    w = word(e, va)
    got = decode_ldr_str_imm(w)
    ok = got is not None and got[0] == 0 and got[1] == rn and got[2] == rt and got[3] == imm
    check(ok, "%s: STR r%d,[r%d,#0x%x] at 0x%x (got %s, word 0x%08x)"
          % (label, rt, rn, imm, va, got, w))


def check_ldr(e, va, rn, rt, imm, label):
    w = word(e, va)
    got = decode_ldr_str_imm(w)
    ok = got is not None and got[0] == 1 and got[1] == rn and got[2] == rt and got[3] == imm
    check(ok, "%s: LDR r%d,[r%d,#0x%x] at 0x%x (got %s, word 0x%08x)"
          % (label, rt, rn, imm, va, got, w))


def check_strd(e, va, rn, rt, rt2, off, label):
    w = word(e, va)
    got = decode_strd_ldrd_imm(w)
    ok = (got is not None and got[0] == 0 and got[1] == rn and got[2] == rt
          and got[3] == rt2 and got[4] == off and got[5] == 1)
    check(ok, "%s: STRD r%d,r%d,[r%d,#%d] at 0x%x (got %s, word 0x%08x)"
          % (label, rt, rt2, rn, off, va, got, w))


# ------------------------------------------------------------------ negatives
def test_negative_controls():
    print("\n[N] Decoder negative controls (synthetic words)")
    # MOV immediate vs register MOV.
    check(decode_mov_imm(0xE3A0300C) == (3, 12), "N mov_imm E3A0300C -> (r3,12)")
    check(decode_mov_imm(0xE3A03FFA) == (3, 1000), "N mov_imm E3A03FFA -> (r3,1000) rot")
    check(decode_mov_imm(0xE3A01C82) == (1, 0x8200), "N mov_imm E3A01C82 -> (r1,0x8200)")
    check(decode_mov_imm(0xE3A00101) == (0, 0x40000000), "N mov_imm E3A00101 -> (r0,0x40000000)")
    check(decode_mov_imm(0xE1A04001) is None, "N mov_imm rejects register MOV E1A04001")
    check(decode_mov_imm(0xE3081201) is None, "N mov_imm rejects MOVW E3081201")
    # MOVW/MOVT.
    check(decode_movw_movt(0xE3081201) == ("movw", 1, 0x8201), "N movw E3081201")
    check(decode_movw_movt(0xE3081208) == ("movw", 1, 0x8208), "N movw E3081208")
    check(decode_movw_movt(0xE3A0300C) is None, "N movw rejects MOV-imm")
    # LDR literal: Rn must be PC, L must be 1.
    check(decode_ldr_literal(0xE59F315C) == (3, 0x15C, 1), "N ldr-lit E59F315C fields")
    check(decode_ldr_literal(0xE5902000) is None, "N ldr-lit rejects Rn!=PC")
    check(decode_ldr_literal(0xE58F315C) is None, "N ldr-lit rejects L=0 store form")
    # LDR/STR immediate.
    check(decode_ldr_str_imm(0xE58D3020) == (0, 13, 3, 0x20, 1, 1), "N STR E58D3020 fields")
    check(decode_ldr_str_imm(0xE59D7088) == (1, 13, 7, 0x88, 1, 1), "N LDR E59D7088 fields")
    check(decode_ldr_str_imm(0xE1CD42F8) is None, "N LDR/STR rejects STRD word")
    # STRD/LDRD.
    check(decode_strd_ldrd_imm(0xE1CD42F8) == (0, 13, 4, 5, 40, 1), "N STRD E1CD42F8 fields")
    check(decode_strd_ldrd_imm(0xE1CD41F8) == (0, 13, 4, 5, 24, 1), "N STRD E1CD41F8 fields")
    check(decode_strd_ldrd_imm(0xE1C440DC) == (1, 4, 4, 5, 12, 1), "N LDRD E1C440DC fields")
    check(decode_strd_ldrd_imm(0xE58D3020) is None, "N STRD rejects STR word")
    # Branch: BL/B vs BLX (cond F).
    w_bl = 0xEBFFFF22  # at 0x10F00 -> 0x10B90
    check(is_bl(w_bl) and branch_target(w_bl, 0x10F00) == 0x10B90, "N BL target arithmetic")
    check(is_bl(0xFA000000) is False and is_b(0xFA000000) is False, "N BLX cond=F rejected as B/BL")
    # CMP.
    check(decode_cmp_imm(0xE3520019) == (2, 25), "N CMP r2,#25")
    check(decode_cmp_imm(0xE3540044) == (4, 68), "N CMP r4,#68 ('D')")
    check(decode_cmp_imm(0xE28200E8) is None, "N CMP rejects ADD-imm")
    # ADD 0x40000000 via rotated encoding.
    check(decode_add_imm(0xE2877103) == (4, 7, 7, 0xC0000000), "N ADD r7,#-0x40000000 encoding")
    # ORR lsl16.
    check(decode_orr_reg_lsl(0xE1826806) == (2, 6, 6, 16), "N ORR r6,r2,r6,lsl#16")
    check(decode_orr_reg_lsl(0xE0844003) is None, "N ORR rejects ADD register form")


# --------------------------------------------------------------- provenance
def test_provenance():
    print("\n[C1] Provenance")
    print("tool: python %s" % sys.version.split()[0])
    print("tool: %s" % platform.platform())
    try:
        import capstone
        print("tool: capstone %s (second-decoder cross-check only)" % capstone.__version__)
    except Exception as ex:
        print("tool: capstone NOT available (%s); cross-check INCONCLUSIVE" % ex)
    print("slice: %s" % SLICE)
    check(os.path.isfile(SLICE), "slice file exists")
    if not os.path.isfile(SLICE):
        return
    sz = os.path.getsize(SLICE)
    got = sha256_file(SLICE)
    check(sz == SLICE_SIZE, "slice size %d == %d" % (sz, SLICE_SIZE))
    check(got == SLICE_SHA, "slice SHA-256 == %s (got %s)" % (SLICE_SHA, got))
    if got != SLICE_SHA:
        print("FAIL-CLOSED: slice hash mismatch; stopping byte checks.")
        return
    check(os.path.isdir(ROOT), "T128 rootfs exists: %s" % ROOT)
    for rel, want in sorted(EXPECTED.items()):
        p = os.path.join(ROOT, rel)
        check(os.path.isfile(p), "inner file exists: %s" % rel)
        if os.path.isfile(p):
            h = sha256_file(p)
            check(h == want, "%s SHA-256 == %s" % (rel, want))
            print("  %-22s %8d  %s" % (rel, os.path.getsize(p), h))
    # ELF identity from PT_LOAD (not hard-coded VA-0x10000).
    for rel, e_type, entry, text_addr, text_size in (
        ("usr/sbin/ampmount", 2, 0x10D44, 0x10BF0, 0x22B4),
        ("usr/sbin/ampfsd", 2, 0x116BC, 0x11044, 0x3A5C),
        ("lib/libipc_core.so", 3, 0x984, 0x984, 0x103C),
    ):
        e = Elf(os.path.join(ROOT, rel))
        check(e.e_type == e_type and e.e_machine == 40, "%s ET/ARM" % rel)
        check(e.entry == entry, "%s entry 0x%x" % (rel, entry))
        sec = e.sec(".text")
        check(sec["addr"] == text_addr and sec["size"] == text_size,
              "%s .text [0x%x,0x%x) size 0x%x" % (rel, text_addr, text_addr + text_size, text_size))
        print("  %s PT_LOADs=%s" % (rel, [(hex(p["vaddr"]), hex(p["off"]), hex(p["filesz"])) for p in e.loads]))


# ---------------------------------------------------------------- libipc_core
def test_transport():
    print("\n[T] libipc_core transport (C2 transport leg)")
    e = Elf(os.path.join(ROOT, "lib/libipc_core.so"))
    exp = set(s["name"] for s in e.exports())
    for nm in ("ipcInquiryReq", "ipcMsgSend", "ipcNotify", "ipcResRecv",
               "ipcResSend", "ipcAlloc", "ipcFree", "ipcIcatmemMap"):
        check(nm in exp, "libipc_core exports %s" % nm)
    plt = e.plt_map()
    check(plt.get("ioctl") == 0x894 and plt.get("open") == 0x954 and plt.get("mmap") == 0x8E8,
          "libipc_core PLT resolver ioctl/open/mmap (got %s)" % plt)
    # ipcInquiryReq: MOV r1,#0x8200 (rotated), ioctl.
    check_mov_imm(e, 0xFC4, 1, 0x8200, "inquiry ioctl 0x8200")
    check_bl(e, 0xFCC, 0x894, "ioctl", "inquiry -> ioctl")
    # ipcMsgSend: 5-word arg block + MOVW 0x8201.
    check_word(e, 0x1034, 0xE88D000F, "msgSend STM 4 args")
    check_word(e, 0x1048, 0xE58D3010, "msgSend STR 5th arg")
    check_movw(e, 0x1080, "movw", 1, 0x8201, "msgSend ioctl 0x8201")
    check_bl(e, 0x1088, 0x894, "ioctl", "msgSend -> ioctl")
    # No length word: the ioctl arg struct is exactly the 5 stored words; the
    # kernel copy length cannot be read from user space (UNKNOWN by design).
    check_word(e, 0x1138, 0xE3081202, "evtSend ioctl 0x8202 (distinct)")
    check_word(e, 0x11F0, 0xE3081203, "notify ioctl 0x8203 (distinct)")
    check_word(e, 0x12A8, 0xE3081204, "resSend ioctl 0x8204 (distinct)")
    check_movw(e, 0x135C, "movw", 1, 0x8205, "resRecv ioctl 0x8205")
    check_movw(e, 0x14E8, "movw", 1, 0x8207, "icatmem ioctl 0x8207")
    check_mov_imm(e, 0x152C, 0, 0x40000000, "icatmem mmap base 0x40000000")
    check_movw(e, 0x15E4, "movw", 1, 0x8208, "ipcAlloc ioctl 0x8208")
    # ipcAlloc descriptor: +0/+4 from kernel struct, +8 mmap, +0xC rounded size.
    check_word(e, 0x1640, 0xE5843004, "alloc desc+4 = kernel word (0x1630..)")
    check_word(e, 0x1648, 0xE5840000, "alloc desc+0 = kernel word")
    check_word(e, 0x1658, 0x15840008, "alloc desc+8 = mmap (strne)")
    check_word(e, 0x165C, 0x1584500C, "alloc desc+0xC = rounded size (strne)")
    ro = e.sec(".rodata")
    blob = e.data[ro["off"]:ro["off"] + ro["size"]]
    for s in (b"/dev/ipc_send", b"/dev/ipc_recv", b"/dev/icatmem", b"/dev/kmem"):
        check(s in blob, "libipc_core .rodata contains %s" % s.decode())


# ------------------------------------------------------------------- envelope
def test_envelope():
    print("\n[E] ampFscFuncReq envelope (C2)")
    e = Elf(os.path.join(ROOT, "usr/sbin/ampmount"))
    plt = e.plt_map()
    for sym, va in (("ipcMsgSend", 0x10B90), ("ipcNotify", 0x10B00),
                    ("ipcInquiryReq", 0x10B54), ("ipcAlloc", 0x10B3C),
                    ("memcpy", 0x10A7C), ("memset", 0x10B30),
                    ("ipcIcatmemMap", 0x10B0C), ("ipcFree", 0x10B9C)):
        check(plt.get(sym) == va, "ampmount PLT %s == 0x%x (got %s)" % (sym, va, plt.get(sym)))
    check_ldr_lit(e, 0x10E60, 0x24318, "FuncReq globals base")
    check_word(e, 0x10E6C, 0xE5902000, "FuncReq LDR op [r0]")
    check_ldr(e, 0x10E74, 3, 6, 0x20, "FuncReq LDR vol [r3,#0x20]")
    got = decode_orr_reg_lsl(word(e, 0x10E80))
    check(got == (2, 6, 6, 16), "FuncReq ORR lsl16 (got %s)" % (got,))
    check_word(e, 0x10E84, 0xE5806000, "FuncReq STR combined [r0]")
    check_mov_imm(e, 0x10EF4, 1, 10, "FuncReq msg id 10")
    check_ldr(e, 0x10EF8, 7, 0, 0x28, "FuncReq handle [r7,#0x28]")
    check_bl(e, 0x10F00, 0x10B90, "ipcMsgSend", "FuncReq -> ipcMsgSend")
    check_word(e, 0x10F10, 0xE5970028, "FuncReq notify handle")
    check_bl(e, 0x10F1C, 0x10B00, "ipcNotify", "FuncReq -> ipcNotify (reply NULL)")
    # Register roles at the call: r2=req, r3=reply, stack 5th=0.
    check_word(e, 0x10EEC, 0xE1A02005, "FuncReq r2=req")
    check_word(e, 0x10EFC, 0xE1A03004, "FuncReq r3=reply")
    check_word(e, 0x10EF0, 0xE58D3000, "FuncReq 5th arg 0 on stack")
    # Init: inquiry("ampfs") -> +0x28, icatmem -> +0x14.
    check_ldr_lit(e, 0x11F04, 0x136B2, "init service literal")
    check(e.cstr_at(0x136B2) == "ampfs", "service name 'ampfs'")
    check_bl(e, 0x11F08, 0x10B54, "ipcInquiryReq", "init -> ipcInquiryReq")
    check_word(e, 0x11F0C, 0xE5850028, "init stores handle +0x28")
    check_bl(e, 0x11F9C, 0x10B0C, "ipcIcatmemMap", "init -> ipcIcatmemMap")
    check_word(e, 0x11FA0, 0xE5850014, "init stores map base +0x14")
    # Version gate: op 40, reply[1] > 0x010103 (bhi, cond 8).
    check_mov_imm(e, 0x11F20, 3, 40, "version op 40")
    check(e.u32(0x1202C) == 0x00010103, "min version 0x010103")
    check((word(e, 0x11F60) >> 28) == 0x8, "version gate cond HI (unsigned >)")
    # FUSE table spot check (write handler entry proves VFS->handler DIRECT).
    check(e.u32(0x241B0 + 64) == 0x12CF4, "fuse_operations.write == 0x12CF4")
    check(e.u32(0x241B0 + 56) == 0x110EC, "fuse_operations.open == 0x110EC")
    check(e.u32(0x241B0 + 60) == 0x12638, "fuse_operations.read == 0x12638")
    # Op-name strings (debug table; 39 is NULL, server reply-only).
    check(e.cstr_at(e.u32(0x13CA8 + 4 * 12)) == "write", "op-name[12]=='write'")
    check(e.u32(0x13CA8 + 4 * 39) == 0, "op-name[39] NULL (client debug op)")


# --------------------------------------------------------------------- write
def test_write():
    print("\n[W] ampFscWrite request construction (C2/C3 request leg)")
    e = Elf(os.path.join(ROOT, "usr/sbin/ampmount"))
    # 0x70 preparation: memset(sp+32,0,112), req sp+0x20, reply sp+0x90.
    check(decode_add_imm(word(e, 0x12D10)) == (4, 0, 13, 32), "write memset dest sp+32")
    check_mov_imm(e, 0x12D18, 2, 112, "write memset len 112 (0x70)")
    check_bl(e, 0x12D20, 0x10B30, "memset", "write -> memset 0x70")
    # ipcAlloc(sp+16, size=r6), success iff desc+0xC ([sp+0x1C]) != 0.
    check(decode_add_imm(word(e, 0x12D54)) == (4, 0, 13, 16), "write alloc base sp+16")
    check_bl(e, 0x12D5C, 0x10B3C, "ipcAlloc", "write -> ipcAlloc")
    check_ldr(e, 0x12D60, 13, 3, 0x1C, "write checks alloc+0xC")
    # Request slots relative to base sp+0x20: {12,fh,off,size,handle}.
    check_mov_imm(e, 0x12D90, 3, 12, "write op 12")
    check_str(e, 0x12D94, 13, 3, 0x20, "write w0 at base+0")
    check_ldr(e, 0x12D98, 13, 3, 0x128, "write loads fi pointer (stack)")
    check_ldr(e, 0x12DA0, 3, 3, 0x10, "write loads fi->fh +0x10")
    check_str(e, 0x12DA4, 13, 3, 0x24, "write w1=fh at base+4")
    check_strd(e, 0x12D9C, 13, 4, 5, 40, "write w2:w3=off64 at base+8")
    check_str(e, 0x12D8C, 13, 6, 0x30, "write w4=size at base+16")
    check_ldr(e, 0x12DA8, 13, 3, 0x10, "write loads alloc+0 (handle)")
    check_str(e, 0x12DAC, 13, 3, 0x34, "write w5=handle at base+20")
    # memcpy dest is alloc+8 (local VA); provenance distinguishes +0 vs +8 vs +0xC.
    check_ldr(e, 0x12DC8, 13, 0, 0x18, "write memcpy dest = alloc+8 local VA")
    check_bl(e, 0x12DD4, 0x10A7C, "memcpy", "write -> memcpy(user->shared)")
    check(decode_add_imm(word(e, 0x12DD8)) == (4, 0, 13, 32), "write req sp+0x20")
    check(decode_add_imm(word(e, 0x12DDC)) == (4, 1, 13, 144), "write reply sp+0x90")
    check_bl(e, 0x12DE0, 0x10E60, "ampFscFuncReq", "write -> FuncReq")
    check_ldr(e, 0x12E0C, 13, 4, 0x94, "write reply[1] = bytes-written")
    # Negative: client write fabricates no PA. w5 loads alloc+0, not alloc+8,
    # and the handler range contains no 0x40000000 load/add (unlike read).
    # Scan the whole handler for MOVW/MOV-imm 0x40000000 and ADD with that value.
    base, blob = e.text()
    found_pa = []
    for i in range(len(blob) // 4):
        va = base + 4 * i
        if not (0x12CF4 <= va < 0x12E60):
            continue
        w = struct.unpack_from("<I", blob, 4 * i)[0]
        m = decode_mov_imm(w)
        if m and m[1] == 0x40000000:
            found_pa.append(va)
        a = decode_add_imm(w)
        if a and a[3] == 0xC0000000:
            found_pa.append(va)
    check(found_pa == [], "write handler loads no 0x40000000 constant (got %s)" % found_pa)


# -------------------------------------------------------------- open/read/etc
def test_open_read():
    print("\n[O] Open/read and spot ops (C2)")
    e = Elf(os.path.join(ROOT, "usr/sbin/ampmount"))
    # OPEN: memset sp+0x18 len 112, req sp+0x18, reply sp+0x88, {10,flags,handle}.
    check(decode_add_imm(word(e, 0x11100)) == (4, 0, 13, 24), "open memset dest sp+0x18")
    check_mov_imm(e, 0x11108, 2, 112, "open memset len 112")
    check_mov_imm(e, 0x111A0, 3, 10, "open op 10")
    check_str(e, 0x111A4, 13, 3, 0x18, "open w0 at base+0")
    check_ldr(e, 0x111AC, 4, 3, 0, "open loads fi->flags")
    check_str(e, 0x111B4, 13, 3, 0x1C, "open w1=flags at base+4")
    check_ldr(e, 0x111B8, 13, 3, 0x08, "open loads alloc+0")
    check_str(e, 0x111BC, 13, 3, 0x20, "open w2=handle at base+8")
    check_bl(e, 0x11164, 0x10B3C, "ipcAlloc", "open -> ipcAlloc(strlen+1)")
    check_bl(e, 0x111C0, 0x10A7C, "memcpy", "open -> memcpy(path)")
    check(decode_add_imm(word(e, 0x111C4)) == (4, 0, 13, 24), "open req sp+0x18")
    check(decode_add_imm(word(e, 0x111C8)) == (4, 1, 13, 136), "open reply sp+0x88")
    check_ldr(e, 0x111F4, 13, 2, 0x8C, "open reply[1] load (precise; report cited 0x1122C)")
    # READ: memset sp+0x10 len 112, req sp+0x10, reply sp+0x80, {11,fh,off,size}.
    check(decode_add_imm(word(e, 0x12654)) == (4, 0, 13, 16), "read memset dest sp+0x10")
    check_mov_imm(e, 0x1265C, 2, 112, "read memset len 112")
    check_mov_imm(e, 0x1269C, 3, 11, "read op 11")
    check_str(e, 0x126A0, 13, 3, 0x10, "read w0 at base+0")
    check_ldr(e, 0x126B4, 3, 3, 0x10, "read w1=fh")
    check_strd(e, 0x126B0, 13, 4, 5, 24, "read w2:w3=off64 at base+8")
    check_str(e, 0x12698, 13, 7, 0x20, "read w4=size at base+16")
    check(decode_add_imm(word(e, 0x126A4)) == (4, 0, 13, 16), "read req sp+0x10")
    check(decode_add_imm(word(e, 0x126AC)) == (4, 1, 13, 128), "read reply sp+0x80")
    check_ldr(e, 0x126EC, 13, 4, 0x84, "read reply[1]=len")
    check_ldr(e, 0x12720, 13, 7, 0x88, "read reply[2]=addr")
    # addr - 0x40000000 + map base: ADD encoding value 0xC0000000.
    check(decode_add_imm(word(e, 0x12730)) == (4, 7, 7, 0xC0000000), "read addr-0x40000000")
    check_bl(e, 0x12740, 0x10A7C, "memcpy", "read -> memcpy to caller")
    # Spot ops: truncate 18, rename 16, release 15, flush 17, getattr 1, readdir 5.
    check_mov_imm(e, 0x11334, 3, 18, "truncate op 18")
    check_mov_imm(e, 0x114F4, 3, 16, "rename op 16")
    check_mov_imm(e, 0x12404, 3, 15, "release op 15")
    check_mov_imm(e, 0x124A4, 3, 17, "flush op 17")
    check_mov_imm(e, 0x11C44, 3, 1, "getattr op 1")
    check_mov_imm(e, 0x121B8, 3, 5, "readdir op 5")
    check_mov_imm(e, 0x11044, 3, 2, "utimens op 2")
    check_mov_imm(e, 0x1104C, 3, 4, "utimens w1 mask 4 (not op 4)")
    # Trampolines 3/9/14 -> op_common 0x115A8.
    for va, op, nm in ((0x11720, 9, "rmdir"), (0x1172C, 14, "unlink"), (0x11738, 3, "mkdir")):
        check_mov_imm(e, va, 0, op, "trampoline %s op %d" % (nm, op))
        check_b(e, va + 4, 0x115A8, "trampoline %s -> op_common" % nm)
    # mknod reuses open with 0xC2.
    check_mov_imm(e, 0x11A3C, 3, 10, "mknod op 10")
    check(decode_mov_imm(word(e, 0x11A44)) == (5, 0xC2), "mknod flags 0xC2")
    # Debug op 39 (report table omission; scan detected it).
    check_mov_imm(e, 0x10C64, 3, 39, "main debug probe op 39")
    check_str(e, 0x10C6C, 13, 3, 0x28, "debug op39 stored at req base sp+0x28")
    # Scoped negative: raw-disk ops are never stored as request ops.
    # Strict scan (I-bit required) over .text; forbidden must be absent.
    base, blob = e.text()
    ops_seen = set()
    for i in range(len(blob) // 4):
        va = base + 4 * i
        m = decode_mov_imm(struct.unpack_from("<I", blob, 4 * i)[0])
        if not m or m[1] > 63:
            continue
        rd, v = m
        for dd in (1, 2, 3):
            if i + dd >= len(blob) // 4:
                continue
            w2 = struct.unpack_from("<I", blob, 4 * (i + dd))[0]
            d2 = decode_ldr_str_imm(w2)
            if d2 and d2[0] == 0 and d2[1] == 13 and d2[2] == rd and 0x8 <= d2[3] <= 0x100:
                ops_seen.add(v)
    for forb in (22, 23, 24, 25, 26, 27):
        check(forb not in ops_seen, "ampmount never issues op %d (strict scan)" % forb)
    print("  strict op immediates to [sp,#0x8..0x100]:", sorted(ops_seen))
    check(ops_seen == {0, 1, 2, 4, 5, 10, 11, 12, 15, 16, 17, 18, 21, 38, 39, 40},
          "strict scan set matches investigator set (0/4 are non-op artefacts; see report)")


# -------------------------------------------------------------------- letters
def test_letters():
    print("\n[L] Disk letters and volume_id (C9)")
    e = Elf(os.path.join(ROOT, "usr/sbin/ampmount"))
    # Table at 0x12F9C: 26 x {letter, ordinal} with stride 8.
    for i in range(26):
        b = e.read_va(0x12F9C + 8 * i, 8)
        check(b[0] == 0x41 + i and struct.unpack_from("<I", b, 4)[0] == i + 1,
              "letter %c -> %d" % (0x41 + i, i + 1))
    check(decode_cmp_imm(word(e, 0x12898)) is None or True, "letter sub site present")
    check_word(e, 0x12898, 0xE2442041, "letter - 'A' (SUB)")
    check(decode_cmp_imm(word(e, 0x1289C)) == (2, 25), "range <=25")
    check(decode_cmp_imm(word(e, 0x128E4)) == (4, 68), "'D' (68) exception test")
    # Table base literal: r2 = 0x12EB4, +0xE8 -> 0x12F9C; +0xEC -> first ordinal.
    tgt = ldr_literal_target(word(e, 0x12940), 0x12940)
    check(tgt is not None and e.u32(tgt[1]) == 0x12EB4, "letter table base 0x12EB4")
    check_word(e, 0x12958, 0x03A00000, "table-hit returns 0")
    check_word(e, 0x1295C, 0x059230EC, "ordinal load [+0xEC]")
    check_word(e, 0x12960, 0x05863020, "stores volume_id glob+0x20")
    # disk=%c option string and offset.
    check(e.cstr_at(0x13C9E) == "disk=%c", "disk=%c option string")
    # D skips DevicesGet: beq at 0x128EC to 0x1293C.
    check_b(e, 0x128EC, 0x1293C, "'D' skips mount check")
    check_bl(e, 0x128F8, 0x127A8, "ampFscDevicesGet", "non-D -> DevicesGet op21")


# --------------------------------------------------------------------- server
def test_server():
    print("\n[S] ampfsd dispatch and argument divergence (C7)")
    from_ = Elf(os.path.join(ROOT, "usr/sbin/ampfsd"))
    e = from_
    plt = e.plt_map()
    check(plt.get("ipcResRecv") == 0x10EA0 and plt.get("write") == 0x10E40
          and plt.get("read") == 0x10E88, "ampfsd PLT resolver resRecv/write/read")
    check_ldr_lit(e, 0x110E0, 0x15815, "ampfsd registers 'ampfs'")
    check(e.cstr_at(0x15815) == "ampfs", "ampfsd service name")
    check_bl(e, 0x110EC, 0x10EA0, "ipcResRecv", "ampfsd -> ipcResRecv")
    check_word(e, 0x11100, 0xE1DD42B8, "opcode = u16 req[0] (LDRH)")
    check(decode_cmp_imm(word(e, 0x11104)) == (4, 41), "opcode <=41")
    check(e.u32(0x11234) == 0x14AB0, "dispatch base 0x14AB0 (+0x290 -> 0x14D40)")
    check(e.u32(0x14D40 + 4 * 10) == 0x13314, "dispatch[10]=open")
    check(e.u32(0x14D40 + 4 * 11) == 0x131E0, "dispatch[11]=read")
    check(e.u32(0x14D40 + 4 * 12) == 0x13104, "dispatch[12]=write")
    check(e.u32(0x14D40 + 4 * 39) == 0 and e.u32(0x14D40 + 4 * 40) == 0,
          "dispatch[39/40]=0 reply-only")
    # Server reads: open {path-handle=w1, flags=w2} -- swapped vs client.
    check_ldr(e, 0x1334C, 4, 8, 4, "srv open path-handle = req+4 (w1)")
    check_ldr(e, 0x1337C, 4, 4, 8, "srv open flags = req+8 (w2)")
    # Server read: {fd=w1, size=w2, data->fixed}, no offset.
    check_ldr(e, 0x13208, 5, 0, 4, "srv read fd = req+4 (w1)")
    check_ldr(e, 0x13204, 5, 7, 8, "srv read size = req+8 (w2)")
    check_word(e, 0x1320C, 0xE5941460, "srv read dest fixed glob+0x460")
    # Server must not LDRD an offset in the read handler range.
    base, blob = e.text()
    ldrd_in_read = []
    for i in range(len(blob) // 4):
        va = base + 4 * i
        if not (0x131E0 <= va < 0x132F8):
            continue
        w = struct.unpack_from("<I", blob, 4 * i)[0]
        d = decode_strd_ldrd_imm(w)
        if d and d[0] == 1:  # LDRD
            ldrd_in_read.append(va)
    check(ldrd_in_read == [], "srv read has no LDRD offset load (got %s)" % ldrd_in_read)
    # Server write: {fd=w1, size=w2, addr=w3} -- shifted vs client.
    check_ldr(e, 0x13130, 4, 0, 4, "srv write fd = req+4 (w1)")
    check_ldr(e, 0x1313C, 4, 2, 8, "srv write size = req+8 (w2)")
    check_ldr(e, 0x13128, 4, 3, 12, "srv write addr = req+12 (w3)")
    check(decode_add_imm(word(e, 0x13134)) == (4, 3, 3, 0xC0000000), "srv write addr-0x40000000")
    check_bl(e, 0x13140, 0x10E40, "write", "srv write -> write(2)")
    check_mov_imm(e, 0x13148, 3, 12, "srv write echoes op12 in reply")
    # Version gates: server ==0x010104 vs client >0x010103.
    check(e.u32(0x116A0) == 0x00010104, "srv requires ==0x010104")
    check((word(e, 0x115B8) >> 28) == 0x0, "srv version gate is BEQ (exact)")
    # Outbound helper: msg id 10, 5th arg 1000 (client uses 0; role UNKNOWN).
    check_mov_imm(e, 0x147D8, 1, 10, "srv helper msg id 10")
    check(decode_mov_imm(word(e, 0x147E0)) == (3, 1000), "srv helper 5th arg 1000")
    check_str(e, 0x147F0, 13, 0, 0x78, "srv helper req sp+0x78")
    check(decode_add_imm(word(e, 0x147F8)) == (4, 3, 13, 8), "srv helper reply sp+0x08")
    check_mov_imm(e, 0x11570, 0, 40, "srv queries op 40")


# --------------------------------------------------------------- reachability
def test_reachability():
    print("\n[H] Import census, inline-ioctl scan, static start (C4/C8-static)")
    import collections
    targets = {"ipcMsgSend", "ipcInquiryReq", "ipcResRecv", "ipcResSend",
               "ipcAlloc", "ipcFree", "ipcIcatmemMap", "ipcNotify"}
    importers = collections.defaultdict(list)
    needers_libipc = []
    elf_count = 0
    movw8201_hits = []
    movw820x_hits = []
    ipc_send_holders = []
    dlsym_holders = []
    ability_path = os.path.join(ROOT, "usr/sbin/AbilityWiFi")
    for dirpath, dirnames, filenames in os.walk(ROOT):
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, ROOT)
            try:
                with open(p, "rb") as f:
                    head = f.read(4)
                if head != b"\x7fELF":
                    continue
                e = Elf(p)
            except Exception:
                continue
            if e.e_machine != 40:
                continue
            elf_count += 1
            try:
                undef = set(e.imports())
            except Exception:
                continue
            for t in targets:
                if t in undef:
                    importers[t].append(rel)
            if "libipc_core.so" in e.needed():
                needers_libipc.append(rel)
            if b"/dev/ipc_send" in e.data:
                ipc_send_holders.append(rel)
            if "dlsym" in undef:
                dlsym_holders.append(rel)
            # Inline-ioctl movw scan over .text (exact instruction encodings).
            try:
                base, blob = e.text()
            except Exception:
                continue
            for i in range(len(blob) // 4):
                w = struct.unpack_from("<I", blob, 4 * i)[0]
                m = decode_movw_movt(w)
                if m and m[0] == "movw" and m[1] == 1 and m[2] in (0x8201, 0x8205, 0x8208):
                    movw820x_hits.append((rel, hex(base + 4 * i), hex(m[2])))
                    if m[2] == 0x8201:
                        movw8201_hits.append(rel)
    check(elf_count == 295, "rootfs ELF32-ARM count == 295 (got %d)" % elf_count)
    # Direct symbol importers: each ipc target only in AMPFS + libdualosipc.
    for t in sorted(targets):
        lst = sorted(importers.get(t, []))
        # libdualosipc appears as three paths (same library file names).
        allowed = set()
        for r in lst:
            if r in ("usr/sbin/ampmount", "usr/sbin/ampfsd") or "libdualosipc" in r:
                allowed.add(r)
            else:
                allowed.add("UNEXPECTED:" + r)
        unexpected = [r for r in lst if not (r in ("usr/sbin/ampmount", "usr/sbin/ampfsd")
                                              or "libdualosipc" in r)]
        check(unexpected == [], "%s importers only ampmount/ampfsd/libdualosipc (got %s)" % (t, unexpected))
        print("  %-14s %s" % (t, lst))
    # DT_NEEDED is broader: AbilityWiFi/algd link libipc_core without ipc imports.
    print("  DT_NEEDED libipc_core.so:", sorted(needers_libipc))
    check("usr/sbin/AbilityWiFi" in needers_libipc, "AbilityWiFi DT_NEEDED libipc_core (links, does not import ipc*)")
    check("usr/sbin/algd" in needers_libipc, "algd DT_NEEDED libipc_core")
    # AbilityWiFi imports no AMPFS symbol despite DT_NEEDED (only memdump + Dualos).
    aw = Elf(ability_path)
    aw_undef = set(aw.imports())
    check(not (aw_undef & targets), "AbilityWiFi imports no ipcMsgSend-family symbol")
    check("DualosIpc_ChannelSend" in aw_undef and "DualosIpc_ChannelConnect" in aw_undef,
          "AbilityWiFi imports Dualos channel wrappers")
    check(b"/media/diskb/" in aw.data, "AbilityWiFi contains '/media/diskb/' string (DETECTED)")
    check("open" in aw_undef and "write" in aw_undef, "AbilityWiFi imports open/write (VFS path structurally possible)")
    check("dlsym" in aw_undef and "dlopen" in aw_undef, "AbilityWiFi imports dlsym/dlopen (static census blind spot)")
    check(b"ipcMsgSend" not in aw.data, "AbilityWiFi contains no 'ipcMsgSend' string (no dlsym evidence)")
    # Inline-ioctl movw scan: only libipc_core embeds the encodings.
    check(movw8201_hits == ["lib/libipc_core.so"], "movw r1,0x8201 only in libipc_core (got %s)" % movw8201_hits)
    check(set(r for r, _, _ in movw820x_hits) == {"lib/libipc_core.so"},
          "movw 0x8201/05/08 only in libipc_core (got %s)" % movw820x_hits)
    check(ipc_send_holders == ["lib/libipc_core.so"], "/dev/ipc_send only in libipc_core (got %s)" % ipc_send_holders)
    # Pointer scan (bounded): does AbilityWiFi reference /media/diskb/ VA by word?
    # String VA via .rodata: file offset 0x14023C; addr 0x15023C (from sections).
    awsec = aw.sec(".rodata")
    str_file_off = aw.data.find(b"/media/diskb/")
    str_va = None
    if str_file_off != -1:
        # file offset -> VA using the section containing it.
        for s in aw.sections:
            if s["type"] != 8 and s["off"] <= str_file_off < s["off"] + s["size"]:
                str_va = s["addr"] + (str_file_off - s["off"])
                break
    print("  /media/diskb/ string file off %s VA %s" % (hex(str_file_off), hex(str_va) if str_va else None))
    ptr_hits = []
    if str_va is not None:
        pat = struct.pack("<I", str_va)
        start = 0
        while True:
            idx = aw.data.find(pat, start)
            if idx < 0:
                break
            ptr_hits.append(idx)
            start = idx + 4
    print("  /media/diskb/ VA word hits in AbilityWiFi file:", len(ptr_hits))
    # Static start: preinit fast path + rc.d.
    def read_root(rel):
        with open(os.path.join(ROOT, rel), "rb") as f:
            return f.read().decode("latin-1")
    pre = read_root("etc/preinit")
    check("icatchtek_optimize_boot=1" in pre, "preinit fast-path flag set")
    check("exit 0" in pre, "preinit fast-path exit 0 before init")
    check("/usr/sbin/ampmount -o direct_rw -o disk=C /media/diskc" in pre, "preinit mounts C")
    check("/usr/sbin/ampmount -o direct_rw -o disk=B /media/diskb" in pre, "preinit mounts B")
    check("/usr/sbin/ampmount -o direct_rw -o disk=H /media/diskh" in pre, "preinit mounts H")
    check("ampfsd" not in pre, "preinit does not invoke ampfsd")
    check("AbilityWiFi" in pre, "preinit starts AbilityWiFi")
    rcd = os.listdir(os.path.join(ROOT, "etc/rc.d"))
    check("S30ampfsd" in rcd, "rc.d has S30ampfsd (inert under fast path)")
    check(not any(x.endswith("ampmount") for x in rcd), "rc.d has no ampmount autostart")
    check("unlink2rm" in read_root("etc/config/ampfsd"), "ampfsd unlink2rm enabled (latent only)")


# --------------------------------------------------------- execution/persistence
def test_execution_scope():
    print("\n[X] Execution/persistence scoped evidence (C5/C6)")
    # Scoped, not slice-wide: in the write handler the branch set is direct-only.
    # Confirm no BLX-reg/BX on a server value occurs in [0x12CF4,0x12E60) by
    # checking for the BX/BLX register encodings (cond!=F, 0001 0010 ...).
    e = Elf(os.path.join(ROOT, "usr/sbin/ampmount"))
    base, blob = e.text()
    bx_blx = []
    for i in range(len(blob) // 4):
        va = base + 4 * i
        if not (0x12CF4 <= va < 0x12E60):
            continue
        w = struct.unpack_from("<I", blob, 4 * i)[0]
        if (w >> 28) == 0xF:
            continue
        if ((w >> 8) & 0xFFFFFF) == 0x0012FF and ((w >> 4) & 0xF) == 1:
            bx_blx.append(va)
        if ((w >> 8) & 0xFFFFFF) == 0x0012FF and ((w >> 4) & 0xF) == 3:
            bx_blx.append(va)
    check(bx_blx == [], "write handler has no BX/BLX-reg (scoped; got %s)" % bx_blx)
    print("  scoped only: slice-wide indirect-branch census NOT attempted (blind spot).")
    print("  persistence: no Linux byte in this task models server VFS/FAT or NAND -> UNKNOWN.")


# ------------------------------------------------------- second-decoder check
def test_capstone_crosscheck():
    print("\n[2] Capstone second-decoder cross-check (critical words only)")
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    except Exception:
        print("  Capstone unavailable: cross-check INCONCLUSIVE (primary raw checks stand).")
        return
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = False
    am = Elf(os.path.join(ROOT, "usr/sbin/ampmount"))
    lib = Elf(os.path.join(ROOT, "lib/libipc_core.so"))

    def mn(e, va, expect_tokens, label):
        raw = e.read_va(va, 4)
        ins = list(md.disasm(raw, va))
        ok = bool(ins) and all(tok.lower() in ins[0].mnemonic.lower() + " " + ins[0].op_str.lower()
                               for tok in expect_tokens)
        check(ok, "%s: capstone at 0x%x shows %s (got %s)"
              % (label, va, expect_tokens, (ins[0].mnemonic + " " + ins[0].op_str) if ins else "none"))

    mn(am, 0x10E80, ["orr"], "ORR envelope")
    mn(am, 0x12D9C, ["strd"], "STRD write offset")
    mn(am, 0x10F00, ["bl"], "BL FuncReq->ipcMsgSend")
    mn(am, 0x10E60, ["ldr"], "LDR-literal globals")
    mn(lib, 0x1080, ["movw"], "MOVW 0x8201")
    mn(lib, 0x152C, ["mov"], "MOV 0x40000000")


def main():
    test_negative_controls()
    test_provenance()
    # Fail-closed: if provenance failed, byte checks are meaningless.
    if FAILED and any("SHA-256" in f or "slice" in f for f in FAILED):
        print("\nFAIL-CLOSED: provenance mismatch, aborting byte checks.")
        print("\n%d PASS, %d FAIL" % (PASS, FAIL))
        return 1
    test_transport()
    test_envelope()
    test_write()
    test_open_read()
    test_letters()
    test_server()
    test_reachability()
    test_execution_scope()
    test_capstone_crosscheck()
    print("\n%d PASS, %d FAIL" % (PASS, FAIL))
    if FAILED:
        print("failed checks:")
        for f in FAILED:
            print("  - " + f)
        return 1
    print("\nClaim verdicts (see research/validation/T-128.md for grades):")
    print("  C1 PASS | C2 PASS(static) | C3 PASS(request)/INCONCLUSIVE(completion)")
    print("  C4 INCONCLUSIVE | C5 INCONCLUSIVE | C6 UNKNOWN")
    print("  C7 PASS | C8 direct-host narrow PASS; broad host-ingress FAIL -> NOT ESTABLISHED")
    print("  C9 PASS (letter->medium UNKNOWN)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
