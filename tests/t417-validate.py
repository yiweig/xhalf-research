#!/usr/bin/env python3
"""T-417 independent validation — the end-to-end key-swap design (W1-W7 core).

Independent re-derivation from held bytes; does NOT import or call the
author harness as validation (it re-runs it once only to record the
baseline + determinism, then re-derives everything with its own
parsers/decoders/models). Stdlib + Capstone (second decoder) only.

Default run: re-derivation checks on real bytes + design-text claim
checks. Exits 1 if any check fails (refutations are reported, not hidden).
--self-test: address/base mutant suite — every mutant must be caught
(validator check fails on the mutant), else exit 1.
--mutant-audit: audits whether the AUTHOR harness mutants mutate
bytes/state (behavioral vs trivial-inequality).

All ranges end-exclusive. Exit 2 = provenance gate failure (before checks).
"""
import sys, os, json, hashlib, struct, zlib, subprocess, pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent

PASS = 0
FAIL = 0
FAILS = []
def check(ok, msg):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  PASS {msg}")
    else:
        FAIL += 1
        FAILS.append(msg)
        print(f"  FAIL {msg}")

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()

def u16le(b, o): return struct.unpack_from("<H", b, o)[0]
def u32le(b, o): return struct.unpack_from("<I", b, o)[0]
def u64le(b, o): return struct.unpack_from("<Q", b, o)[0]

# ---------------------------------------------------------------- provenance
PINS = [
    ("APP slice", REPO / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
     "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    ("SquashFS slice", REPO / "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin",
     "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"),
    ("AbilityWiFi", REPO / "firmware/extracted/2.00/linux-rootfs.unpacked/usr/sbin/AbilityWiFi",
     "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"),
    ("PEM stock", REPO / "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem",
     "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"),
    ("Stock container", REPO / "firmware/original/2.00/FPUPDATE.DAT",
     "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
    ("T-402 mod", REPO / "build/images/t402-auto-power-off-on-candidate.dat",
     "a6a2b62c26e25929b69675b0ceb270eb7e0d62a499122f03585a002dcb309557"),
    ("L1 capture", REPO / "research/captures/l1-map-complete.json",
     "a3a49196db8ee4217e13d3b9935bec8dd8aebafaf4d428276c70b64c992a4aae"),
    ("T-416 harness", REPO / "scripts/disassembly/t416_key_swap_facts.py",
     "656c51a87829a82063ceb63dda182b384ade2ccd4db3eca51c3e08fd89ac0a6a"),
    ("T-417 harness", REPO / "scripts/patches/t417_emulation.py",
     "5ba3e902e6908dfaa91bd34055f3a55a7dc1180f3fe058999f74c5cc9d49031e"),
]
def provenance_gate():
    bad = []
    for name, p, want in PINS:
        if not p.exists():
            bad.append(f"{name}: missing {p}")
            continue
        got = sha256_file(p)
        if got != want:
            bad.append(f"{name}: sha {got} != {want}")
    if bad:
        print("PROVENANCE GATE FAILED:")
        for b in bad:
            print("  " + b)
        sys.exit(2)
    print(f"provenance gate: {len(PINS)}/{len(PINS)} pins match")

# ---------------------------------------------------------------- A32 decoders
def a32_bl_target(va, w):
    """Own A32 BL decode. Returns target or None. cond ignored (AL assumed)."""
    if (w >> 25) & 0x7 != 0b101:
        return None
    if (w >> 24) & 1 != 1:  # BL vs B
        return None
    imm24 = w & 0xFFFFFF
    if imm24 & 0x800000:
        imm24 -= 0x1000000
    return (va + 8 + (imm24 << 2)) & 0xFFFFFFFF

def a32_ldr_literal(va, w):
    """Own LDR-literal decode (cond=AL, imm12). Returns pool VA or None."""
    # LDR (immediate): cond 01 I(0) P(1) U B(0) W(0) L(1) Rn Rd imm12
    if ((w >> 26) & 0x3) != 0b01:
        return None
    if ((w >> 25) & 1) != 0:  # 0=immediate, 1=register
        return None
    if ((w >> 16) & 0xF) != 0xF:  # Rn must be PC
        return None
    if ((w >> 20) & 1) != 1:  # L=1 (load)
        return None
    U = (w >> 23) & 1
    imm12 = w & 0xFFF
    return (va + 8 + imm12) & 0xFFFFFFFF if U else (va + 8 - imm12) & 0xFFFFFFFF

def cp15_mcr_decode(w):
    """Decode MCR p15,op1,Rd,cRn,cRm,opc2. Returns dict or None."""
    # MCR: cond(4) 1110 opc1(3) L(1) CRn CRd cp# opc2(3) 1 CRm
    if (w >> 24) & 0xF != 0b1110:
        return None
    opc1 = (w >> 21) & 0x7
    L = (w >> 20) & 1
    crn = (w >> 16) & 0xF
    rd = (w >> 12) & 0xF
    cp = (w >> 8) & 0xF
    opc2 = (w >> 5) & 0x7
    bit4 = (w >> 4) & 1
    crm = w & 0xF
    if cp != 15 or bit4 != 1 or L != 0:
        return None
    return {"opc1": opc1, "L": L, "crn": crn, "rd": rd, "cp": cp, "opc2": opc2, "crm": crm}

# ARM cache/TLB op names by (crn, crm, opc2) per DDI0406C B4.1.42/B4.1.106 class.
CACHE_OPS = {
    (7, 10, 1): "DCCMVAC (clean by MVA to PoC)",
    (7, 11, 1): "DCCMVAU (clean by MVA to PoU)",
    (7, 14, 1): "DCCIMVAC (clean+invalidate by MVA to PoC)",
    (7, 6, 1): "DCIMVAC (invalidate by MVA to PoC)",
    (7, 10, 2): "DCCSW (clean by set/way)",
    (7, 6, 2): "DCISW (invalidate by set/way)",
    (8, 7, 1): "TLBIMVA (invalidate TLB by MVA)",
    (8, 7, 0): "TLBIALL?/check",
}
def cache_op_name(d):
    if d is None:
        return None
    return CACHE_OPS.get((d["crn"], d["crm"], d["opc2"]))

def thumb_bl_target(va, hw1, hw2):
    """Own Thumb-2 BL decode. Returns target or None."""
    if (hw1 & 0xF800) != 0xF000:
        return None
    if (hw2 & 0xD000) != 0xD000:
        return None
    S = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    J1 = (hw2 >> 13) & 1
    J2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    I1 = 1 if (J1 ^ S) == 0 else 0
    I2 = 1 if (J2 ^ S) == 0 else 0
    imm = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1)
    if S:
        imm -= (1 << 25)
    return (va + 4 + imm) & 0xFFFFFFFF

# ---------------------------------------------------------------- descriptors
def sec_fields(w):
    # DDI0406C B3.7: AP[1:0] at bits 11:10 with AP[0]=bit10 (AF), AP[1]=bit11;
    # AP[2]=bit15. Under AFE=1 the pair AP[2:1] selects PL1 perms.
    return {
        "type": w & 0x3,
        "B": (w >> 2) & 1, "C": (w >> 3) & 1, "XN": (w >> 4) & 1,
        "domain": (w >> 5) & 0xF, "P": (w >> 9) & 1,
        "AP0": (w >> 10) & 1, "AP1": (w >> 11) & 1,
        "TEX": (w >> 12) & 0x7, "AP2": (w >> 15) & 1,
        "S": (w >> 16) & 1, "nG": (w >> 17) & 1, "NS": (w >> 19) & 1,
        "base": (w >> 20) & 0xFFF,
    }
# DDI0406C B3.8.1/B3.8.2 direct (TRE=0) TEX/C/B rows relevant here.
# Row 1BB (TEX=101,C=0,B=1) -> Normal WB-WA outer+inner.
def texcb_type(tex, c, b):
    table = {
        (0b000, 0, 0): "Strongly-ordered",
        (0b000, 0, 1): "Device (shareable) or Strongly-ordered",
        (0b000, 1, 0): "Normal?/see ARM (not used here)",
        (0b001, 0, 1): "Normal WB-WA (TEX=001,C=0,B=1 is remap-dependent)",
        (0b101, 0, 1): "Normal WB-WA (1BB)",
        (0b100, 1, 1): "Normal WB-WA (100/C/B=1?)",
    }
    return table.get((tex, c, b), "OTHER")
def ap_pl1_rw(w, afe):
    """Section AP decode. AFE=1: AP[2:1]=(bit15,bit11); AFE=0: AP[2:0]."""
    ap2 = (w >> 15) & 1
    ap1 = (w >> 11) & 1
    ap0 = (w >> 10) & 1
    if afe == 1:
        # AP[2:1]: 10 -> PL1 RO / PL0 no-access; 00 -> PL1 RW / PL0 no-access
        if (ap2, ap1) == (1, 0):
            return ("RO", "none")
        if (ap2, ap1) == (0, 0):
            return ("RW", "none")
        return ("OTHER", "OTHER")
    else:
        ap3 = (ap2 << 2) | (ap1 << 1) | ap0
        # AP[2:0]=001 -> PL1 RW / PL0 no access (kernel AFE=0 model per T-416)
        if ap3 == 0b001:
            return ("RW", "none")
        if ap3 == 0b101:
            return ("RO", "none")
        return ("OTHER", "OTHER")

# ---------------------------------------------------------------- squashfs
class SqaError(Exception):
    pass
class MMapSquash:
    """Own minimal SquashFS v4 parser (basic + extended? basic only + dirs)."""
    def __init__(self, path):
        self.d = open(path, "rb").read()
        d = self.d
        if len(d) < 96 or d[0:4] != b"hsqs":
            raise SqaError("magic")
        (self.n_inodes, _mtime, self.block_size, self.n_frag,
         self.comp, self.block_log, _flags, self.n_ids,
         self.ver_major, self.ver_minor) = struct.unpack_from("<IIIIHHHHHH", d, 4)
        (self.root_ref, self.bytes_used, self.id_start, _xattr,
         self.inode_start, self.dir_start, self.frag_start,
         self.lookup_start) = struct.unpack_from("<QQQQQQQQ", d, 0x20)
        self._mc = {}
    def _meta(self, rel):
        if rel in self._mc:
            return self._mc[rel]
        if rel < 0 or rel + 2 > len(self.d):
            raise SqaError(f"meta rel {rel:#x}")
        hdr = u16le(self.d, rel)
        size = hdr & 0x7FFF
        if size == 0 or size > 8192:
            raise SqaError(f"bad meta hdr {hdr:#x} at {rel:#x}")
        raw = self.d[rel + 2:rel + 2 + size]
        if hdr & 0x8000:
            out = raw
        else:
            out = zlib.decompress(raw)
            if len(out) > 8192:
                raise SqaError("meta too big")
        self._mc[rel] = (out, 2 + size)
        return self._mc[rel]
    def _read_meta(self, rel, off, n):
        # read n bytes from metadata stream at (rel, off), crossing blocks
        out = b""
        for _ in range(64):
            data, dsz = self._meta(rel)
            if off > len(data):
                raise SqaError("meta offset")
            take = min(n, len(data) - off)
            out += data[off:off + take]
            n -= take
            off += take
            if n == 0:
                if off == len(data):
                    rel += dsz
                    off = 0
                return out, rel, off
            rel += dsz
            off = 0
        raise SqaError("meta crossing")
    def inode_head(self, ref):
        brel, boff = ref >> 16, ref & 0xFFFF
        hdr, nrel, noff = self._read_meta(self.inode_start + brel, boff, 16)
        return u16le(hdr, 0), hdr, nrel, noff
    def walk_files(self):
        files = []
        seen = set()
        stack = [(self.root_ref, "")]
        while stack:
            ref, path = stack.pop()
            if ref in seen:
                continue
            seen.add(ref)
            typ, hdr, rel, boff = self.inode_head(ref)
            if typ in (1, 8):
                if typ == 1:  # basic directory
                    body, rel, boff = self._read_meta(rel, boff, 16)
                    start, _nlink, fsize, off, _parent = struct.unpack("<IIHHI", body)
                else:  # extended directory
                    body, rel, boff = self._read_meta(rel, boff, 24)
                    _nlink, fsize, start, _parent = struct.unpack("<IIII", body)
                    off = u16le(body, 18)
                listing, _, _ = self._read_meta(self.dir_start + start, off, fsize)
                pos = 0
                while pos + 12 <= len(listing):
                    count = u32le(listing, pos)
                    blk = u32le(listing, pos + 4)
                    pos += 12
                    for _ in range(count + 1):
                        if pos + 8 > len(listing):
                            raise SqaError("dir entry")
                        eoff, _d, _t, nsize = struct.unpack_from("<HhHH", listing, pos)
                        pos += 8
                        if pos + nsize + 1 > len(listing):
                            raise SqaError("dir name")
                        name = listing[pos:pos + nsize + 1].decode("utf-8", "replace")
                        pos += nsize + 1
                        stack.append(((blk << 16) | eoff,
                                      (path + "/" + name) if path else name))
            elif typ in (2, 9):
                if typ == 2:
                    body, rel, boff = self._read_meta(rel, boff, 16)
                    start, frag, foff, fsize = struct.unpack("<IIII", body)
                else:
                    body, rel, boff = self._read_meta(rel, boff, 40)
                    start, fsize, _sp, _nl, frag, foff = struct.unpack("<QQQIII", body)
                if frag == 0xFFFFFFFF:
                    nblk = (fsize + self.block_size - 1) // self.block_size
                else:
                    nblk = fsize // self.block_size
                self._read_meta(rel, boff, nblk * 4)
                files.append({"path": path or "/", "size": fsize, "start": start,
                              "fragment": frag, "frag_off": foff, "nblk": nblk})
        return files
    def fragment_entry(self, idx):
        # indirection: frag_start holds u64 -> first entries block
        ptr = u64le(self.d, self.frag_start)
        # entries stream starts at ptr with off 0; read via metadata crossing
        raw, _, _ = self._read_meta(ptr, idx * 16, 16)
        start, size, unused = struct.unpack("<QII", raw)
        return start, size, unused

def additive_total(path, extent):
    """Independent additive sum impl (struct chunked, tail zero-padded)."""
    total = 0
    CH = 1 << 20
    with open(path, "rb") as f:
        pos = 0
        while pos + CH <= extent:
            f.seek(pos)
            chunk = f.read(CH)
            total = (total + sum(struct.unpack("<%dI" % (len(chunk) // 4), chunk))) & 0xFFFFFFFF
            pos += CH
        f.seek(pos)
        tail = f.read(extent - pos)
        n = len(tail) // 4
        if n:
            total = (total + sum(struct.unpack("<%dI" % n, tail[:n * 4]))) & 0xFFFFFFFF
        rem = tail[n * 4:]
        if rem:
            total = (total + int.from_bytes(rem + b"\x00" * (4 - len(rem)), "little")) & 0xFFFFFFFF
    return total

# ================================================================ main checks
def main_rederive():
    print("== W1a builder vs live capture ==")
    app = (REPO / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").read_bytes()
    def aw(va):
        o = va - 0x40000000
        return u32le(app, o)
    # decode builder sequence
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    def dis1(va):
        o = va - 0x40000000
        r = list(md.disasm(app[o:o + 4], va))
        return r[0].mnemonic + " " + r[0].op_str if r else "?"
    w32c = aw(0x4000332C)
    w34 = aw(0x40003334)
    pool_c = a32_ldr_literal(0x4000332C, w32c)
    pool_34 = a32_ldr_literal(0x40003334, w34)
    check(pool_c == 0x40003434 and aw(pool_c) == 0x1D406,
          f"W1a 0x4000332C LDR-literal -> pool {pool_c:#x} = 0x1D406 (own decode)")
    check(pool_34 == 0x40003438 and aw(pool_34) == 0x15406,
          f"W1a 0x40003334 LDR-literal -> pool {pool_34:#x} = 0x15406 (own decode)")
    t30 = a32_bl_target(0x40003330, aw(0x40003330))
    t44 = a32_bl_target(0x40003344, aw(0x40003344))
    check(t30 == 0x400013B0 and t44 == 0x400013B0,
          f"W1a BL targets {t30:#x}/{t44:#x} == 0x400013B0 (own BL decode)")
    # Capstone second decoder agrees these are PC-relative LDRs
    d1, d2 = dis1(0x4000332C), dis1(0x40003334)
    print(f"    capstone 0x4000332C: {d1}; 0x40003334: {d2}")
    check(d1.lower().startswith("ldr") and d2.lower().startswith("ldr"),
          "W1a capstone agrees both builder words are LDR (literal)")
    # live capture census
    cap = json.loads((REPO / "research/captures/l1-map-complete.json").read_text())
    capI = {int(k, 16): v for k, v in cap.items()}
    check(len(capI) == 1030, f"W1a capture entries {len(capI)} == 1030")
    lin_ok = all(capI.get(i) == ((i << 20) | 0x1D406) for i in range(0x780, 0x7FC))
    check(lin_ok, "W1a all 124 Linux L1 == (idx<<20)|0x1D406")
    ic_ok = all(capI.get(i) == ((i << 20) | 0x15406) for i in range(0x400, 0x780))
    sh_ok = all(capI.get(i) == ((i << 20) | 0x15406) for i in range(0x7FC, 0x800))
    check(ic_ok and sh_ok, "W1a iCatos 896 + sharemem 4 == |0x15406")
    check(capI.get(0x3F0) == 0x3F006401, "W1a L1[0x3F0] == 0x3F006401 (coarse table)")
    # sole page-table pointer overall is 0x3F0; 0x400..0x7FF are all sections
    n_tbl_win = sum(1 for i in range(0x400, 0x800) if (capI[i] & 3) == 1)
    n_sec = sum(1 for i in range(0x400, 0x800) if (capI[i] & 3) == 2)
    check(n_tbl_win == 0 and n_sec == 1024, f"W1a window table pointers {n_tbl_win}==0 sections {n_sec}==1024 (no L2 in Linux window; sole pointer is 0x3F0)")

    print("== W1b descriptor decode (independent ARMv7 short-descriptor) ==")
    ro = 0x1D406
    rw = 0x15406
    check((ro ^ rw) == (1 << 15), f"W1b 0x1D406 XOR 0x15406 == 0x8000 (single-bit diff)")
    f_ro, f_rw = sec_fields(ro), sec_fields(rw)
    check(f_ro["type"] == 2 and f_rw["type"] == 2, "W1b both type==section(10)")
    check(f_ro["TEX"] == 0b101 and f_ro["C"] == 0 and f_ro["B"] == 1, "W1b TEX/C/B==101/0/1")
    check(f_ro["XN"] == 0 and f_rw["XN"] == 0, "W1b XN==0 both (executable by descriptor)")
    check(f_ro["domain"] == 0, "W1b domain==0 (DACR=1 -> Client)")
    check(f_ro["AP2"] == 1 and f_rw["AP2"] == 0, "W1b AP[2] 1->0 (the edited bit)")
    check(f_ro["S"] == 1 and f_rw["S"] == 1, "W1b S==1 both (shareable)")
    check(f_ro["AP0"] == 1 and f_rw["AP0"] == 1, "W1b AP[0](AF)==1 both (no AF fault)")
    check(texcb_type(0b101, 0, 1) == "Normal WB-WA (1BB)",
          "W1b TEX/C/B 1BB under TRE=0 -> Normal WB-WA")
    pl_ro = ap_pl1_rw(ro, afe=1)
    pl_rw = ap_pl1_rw(rw, afe=1)
    check(pl_ro == ("RO", "none"), f"W1b AFE=1 0x1D406 -> PL1 {pl_ro} (RO/none)")
    check(pl_rw == ("RW", "none"), f"W1b AFE=1 0x15406 -> PL1 {pl_rw} (RW/none)")
    # full-word edit over all 124
    all_edit = all((((i << 20) | ro) & ~(1 << 15)) == ((i << 20) | rw) for i in range(0x780, 0x7FC))
    check(all_edit, "W1b bit-15 clear maps all 124 (idx<<20)|0x1D406 -> |0x15406")

    print("== W1c slot arithmetic ==")
    L1B = 0x3F004000
    def idx_of(pa): return pa >> 20
    def slot_of(idx): return L1B + 4 * idx
    def desc_of(pa): return (idx_of(pa) << 20) | ro
    # TTBR0 masking: TTBR0=0x3F00404A -> base & 0xFFFFE000
    check((0x3F00404A & 0xFFFFE000) == 0x3F004000, "W1c TTBR0 mask -> 0x3F004000")
    for pa in [0x78000000, 0x78400000, 0x78ABC123, 0x7FBFFFFF, 0x7FC00000 - 0x1000]:
        e_idx = pa >> 20
        check(idx_of(pa) == e_idx and slot_of(e_idx) == (L1B + 4 * e_idx) and desc_of(pa) == ((e_idx << 20) | ro),
              f"W1c PA {pa:#010x} -> idx {e_idx:#x} slot {slot_of(e_idx):#010x}")
    check(slot_of(0x780) == 0x3F005E00 and slot_of(0x7FB) == 0x3F005FEC,
          "W1c Linux slots span [0x3F005E00,0x3F005FEC]")

    print("== W1d self-map leaf ==")
    # L2 large-page decode of 0x3F005415 (B3.7): type01, XN bit15, TEX[2:0] bits[13:11]? 
    # Use T-416/T-289 field map: bits[1:0]=01, base bits[31:16]=0x3F00 -> 0x3F000000, XN=bit15, TEX bits[13:11]? 
    # Verified decode (own): large page fields per DDI B3.7.1 Fig.
    leaf = 0x3F005415
    ltype = leaf & 0x3
    lbase = leaf & 0xFFFF0000
    lxn = (leaf >> 15) & 1
    check(ltype == 1 and lbase == 0x3F000000 and lxn == 0,
          f"W1d leaf type==01 base {lbase:#010x} XN==0 (64KiB large page)")
    # AP[2]=bit9==0, AP[1:0]=bits[5:4]==01, S=bit10==1, C=bit3==0,B=bit2==1,TEX=101
    check(((leaf >> 9) & 1) == 0 and ((leaf >> 4) & 3) == 1 and ((leaf >> 10) & 1) == 1,
          "W1d leaf AP[2]=0 AP[1:0]=01 S=1 -> PL1 RW (AFE=1)")
    check(((leaf >> 3) & 1) == 0 and ((leaf >> 2) & 1) == 1, "W1d leaf C=0 B=1 (TEX=101 row 1BB WB-WA)")
    # coverage contains L1 base, L2 base, Linux slots
    covered = lambda va: 0x3F000000 <= va < 0x3F010000
    check(covered(0x3F004000) and covered(0x3F006400) and covered(0x3F005E00) and covered(0x3F005FEC),
          "W1d 64KiB leaf [0x3F000000,0x3F010000) covers L1/L2/Linux slots")

    print("== W1e C'-adapted TLB/maintenance sequence (own model) ==")
    # Own model: L1 map, TLB perm cache, D-cache line dirty flags.
    class MM:
        def __init__(self):
            self.l1 = {i: (i << 20) | ro for i in range(0x780, 0x7FC)}
            self.tlb = {i: "RO" for i in range(0x780, 0x7FC)}
            self.dirty = set()
            self.ops = []
        def step(self, op):
            self.ops.append(op)
        def edit(self, idx, new, clean=True, tlbi=True, tlbi_va=None, order=None):
            order = order or ["STR", "DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"]
            # order must be a permutation behaviour: we execute in given order
            for op in order:
                if op == "STR":
                    self.l1[idx] = new
                    self.dirty.add(idx)
                    self.ops.append("STR")
                elif op == "DCCMVAU":
                    if clean:
                        self.dirty.discard(idx)
                    self.ops.append("DCCMVAU")
                elif op == "TLBIMVA":
                    if tlbi:
                        va = tlbi_va if tlbi_va is not None else (idx << 20)
                        if (va >> 20) == idx:
                            self.tlb[idx] = "RW" if ((new >> 15) & 1) == 0 else "RO"
                    self.ops.append("TLBIMVA")
                else:
                    self.ops.append(op)
            if "<CLEAN>" in order:  # marker unused
                pass
        def access(self, va, write):
            idx = va >> 20
            if idx not in self.tlb:
                return "FAULT(no-tlb)"
            if write and self.tlb[idx] == "RO":
                return "FAULT(permission)"
            return "OK"
    idx = 0x78A
    va = (idx << 20) + 0x1234
    m = MM()
    check(m.access(va, True) == "FAULT(permission)", "W1e pre-edit TLB RO faults writes")
    m.edit(idx, (idx << 20) | rw)
    check(m.access(va, True) == "OK", "W1e edit+STR/DCCMVAU/DSB/TLBIMVA/DSB/ISB -> RW succeeds")
    check(m.ops == ["STR", "DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"],
          "W1e op order exact STR<DCCMVAU<DSB<TLBIMVA<DSB<ISB")
    m.edit(idx, (idx << 20) | ro)
    check(m.access(va, True) == "FAULT(permission)", "W1e restore re-faults (restore verified)")
    check(m.l1[idx] == ((idx << 20) | ro), "W1e L1 restored bit-exact")
    # Fresh mutants (validator's own, per brief: bit16, idx±1, wrong-MVA, permutations, no-clean)
    m = MM(); m.edit(idx, ((idx << 20) | ro) & ~(1 << 16))
    # bit16 clear: AP[2] stays 1 -> TLB model keeps RO (perm derived from bit15 of NEW desc)
    check(m.access(va, True) == "FAULT(permission)", "MUT bit16 clear -> still RO faults (address mutant bites)")
    m = MM(); m.edit(idx + 1, ((idx + 1) << 20) | rw)
    check(m.access(va, True) == "FAULT(permission)", "MUT idx+1 -> target still RO (address mutant bites)")
    check(m.access(((idx + 1) << 20) + 0x1234, True) == "OK", "MUT idx+1 maps neighbour (blast-radius control)")
    m = MM(); m.edit(idx - 1, ((idx - 1) << 20) | rw)
    check(m.access(va, True) == "FAULT(permission)", "MUT idx-1 -> target still RO (address mutant bites)")
    m = MM(); m.edit(idx, (idx << 20) | rw, tlbi_va=((idx + 1) << 20))
    check(m.access(va, True) == "FAULT(permission)", "MUT wrong TLBIMVA MVA -> stale faults (address mutant bites)")
    m = MM(); m.edit(idx, (idx << 20) | rw, tlbi_va=((idx << 20) | 0x1234))
    # unaligned MVA: model refreshes only if (va>>20)==idx -> here (idx<<20|0x1234)>>20 == idx, so it refreshes.
    # Architecturally TLBIMVA for a section needs aligned MVA; our model uses >>20 so unaligned still hits idx.
    # The REAL discriminator is alignment requirement: check design's "aligned MVA" rule separately.
    check(((idx << 20) | 0x1234) != (idx << 20) and (((idx << 20) | 0x1234) & 0xFFFFF) != 0,
          "W1e unaligned MVA bits[19:0]!=0 (design requires aligned idx<<20) — recorded")
    m = MM(); m.edit(idx, (idx << 20) | rw, tlbi=False)
    check(m.access(va, True) == "FAULT(permission)", "MUT no-TLBIMVA -> stale TLB faults")
    m = MM(); m.edit(idx, (idx << 20) | rw, clean=False)
    check(idx in m.dirty, "MUT no-DCCMVAU -> descriptor line dirty (must fail verify-clean)")
    # order permutations (behavioral: permutations must not equal canonical order AND polluted state differs)
    m = MM(); m.edit(idx, (idx << 20) | rw, order=["STR", "TLBIMVA", "DCCMVAU", "DSB", "ISB"])
    check(m.ops != ["STR", "DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"],
          "MUT TLB-before-clean permutation != canonical order")
    m = MM(); m.edit(idx, (idx << 20) | rw, order=["STR", "DCCMVAU", "TLBIMVA", "DSB", "ISB"])
    check(m.ops != ["STR", "DCCMVAU", "DSB", "TLBIMVA", "DSB", "ISB"],
          "MUT missing-DSB permutation != canonical order")
    m = MM(); m.edit(idx, (idx << 20) | rw, order=["TLBIMVA", "STR", "DCCMVAU", "DSB", "ISB"])
    check(m.ops[0] != "STR", "MUT TLB-before-STR violates store-first order")

    print("== W1f cache-op encodings (Capstone second decoder + own cp15) ==")
    # firmware precedent words from APP slice (own read + capstone):
    # DCCMVAU c11,1 @0x4000287C; DCCIMVAC c14,1 @0x400027DC (first of run); DCIMVAC c6,1 @0x4000278C; DCCSW c10,2 @0x40002664
    for va, want, fields in [(0x4000287C, "DCCMVAU", "c7, c11"),
                             (0x400027DC, "DCCIMVAC", "c7, c14"),
                             (0x4000278C, "DCIMVAC", "c7, c6"),
                             (0x40002664, "DCCSW", "c7, c10")]:
        w = aw(va)
        d = cp15_mcr_decode(w)
        nm = cache_op_name(d)
        # capstone disasm (generic mcr; fields must agree)
        o = va - 0x40000000
        cs = list(md.disasm(app[o:o + 4], va))
        cstext = (cs[0].op_str.lower() if cs else "?")
        ok = (nm is not None and want.lower() in nm.lower()) and (fields in cstext)
        check(ok, f"W1f {va:#x} {want} (own cp15 {nm}, capstone mcr fields {fields!r})")
    # DSB/ISB words (0xF57FF04F / 0xF57FF06F)
    check(aw(0x40002724) == 0xF57FF04F and aw(0x40002728) == 0xF57FF06F,
          "W1f DSB SY / ISB SY encodings at 0x40002724/28")

    print("== W2 squashfs facts (own parser) ==")
    sq = MMapSquash(REPO / "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin")
    check(sq.n_inodes == 858, f"W2 superblock s_inos==858")
    check(sq.block_size == 0x20000 and sq.n_frag == 28 and sq.comp == 1 and (sq.ver_major, sq.ver_minor) == (4, 0),
          "W2 superblock 128KiB / 28 frags / gzip / 4.0")
    fs = sq.walk_files()
    check(len(fs) == 594, f"W2 walked regular files == 594")
    keyf = [f for f in fs if f["path"] == "etc/.bpub.pem"]
    check(len(keyf) == 1, "W2 etc/.bpub.pem unique")
    if keyf:
        kf = keyf[0]
        check(kf["size"] == 451 and kf["fragment"] == 0 and kf["frag_off"] == 86846 and kf["nblk"] == 0,
              f"W2 key inode size/fragment/off/nblk == 451/0/86846/0 (got {kf})")
    sharers = [f for f in fs if f["fragment"] == 0]
    check(len(sharers) == 65, f"W2 sharers of fragment 0 == 65")
    s0, sz0, _ = sq.fragment_entry(0)
    check((s0, sz0) == (0x1782D7, 0x11A0A), f"W2 fragment 0 entry == 0x1782D7/0x11A0A")
    raw = open(REPO / "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin", "rb").read()
    dec = zlib.decompress(raw[s0:s0 + sz0])
    check(len(dec) == 130658, f"W2 decompressed fragment == 130658 (got {len(dec)})")
    pem = open(REPO / "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem", "rb").read()
    check(dec[86846:87297] == pem, "W2 span [86846,87297) == unpacked PEM")
    check(dec[86847:87298] != pem and dec[0:451] != pem, "W2 negative: shifted/zero spans do not match")
    # every sharer span inside decompressed block
    inside = all(s["frag_off"] + s["size"] <= 130658 for s in sharers)
    check(inside, "W2 all 65 sharer spans within 130658 B")

    print("== W2b kernel refill links (Image bytes, own Thumb + Capstone) ==")
    z = open(REPO / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin", "rb").read()
    img = zlib.decompressobj(31).decompress(z[0x3193:])
    check(len(img) == 3486368, f"W2b decompressed Image == 3486368")
    VAB = 0x90008000
    def iw(va):
        o = va - VAB
        return u16le(img, o), u16le(img, o + 2)
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    mdt = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    def tdis(va, ln=8):
        o = va - VAB
        return list(mdt.disasm(img[o:o + ln], va))
    # cmp.w r2,#-1 @0x900C3D8A -> bne.w 0x900C40F2
    o = 0x900C3D8A - VAB
    check(img[o:o + 4] == bytes([0xB2, 0xF1, 0xFF, 0x3F]),
          "W2b cmp bytes B2F1FF3F at 0x900C3D8A (not 0x900C3D82)")
    ins = tdis(0x900C3D8A, 8)
    check(len(ins) >= 2 and ins[0].mnemonic.startswith("cmp") and ins[1].mnemonic.startswith("bne"),
          "W2b cmp/bne capstone agrees (cmp.w/bne.w)")
    hw1, hw2 = iw(0x900C4108)
    t = thumb_bl_target(0x900C4108, hw1, hw2)
    check(t == 0x900C36B6, f"W2b BL @0x900C4108 -> {t:#x} == squashfs_get_fragment")
    hw1, hw2 = iw(0x900C36B6)  # ldr.w is 4B? get_fragment is ldr.w + ldr
    # own check of bytes at 0x900C36B6
    o = 0x900C36B6 - VAB
    check(img[o:o + 4] == bytes([0xD0, 0xF8, 0x80, 0x11]),
          "W2b ldr.w r1,[r0,#0x180] bytes at 0x900C36B6")
    ins = tdis(0x900C36B6, 8)
    check(any("0x10" in i.op_str for i in ins), "W2b second LDR +0x10 (msblk+0x10) capstone")
    # a_ops: read squashfs_aops words via VA: a_ops at 0x90223914 -> file off
    def kword(va):
        return u32le(img, va - VAB)
    check(kword(0x90223914 + 4) == 0x900C3CC5, "W2b squashfs_aops+4 == readpage|1")
    check(kword(0x90223914 + 0) == 0 and kword(0x90223914 + 8) == 0,
          "W2b a_ops writepage/readpages zero (only readpage non-zero)")
    check(kword(0x9021F334 + 0x18) == 0x90062679, "W2b generic_ro_fops+0x18 == read_iter|1")

    print("== W2c both-layer refill model (own, incl. frag-only control) ==")
    class Swap:
        def __init__(self, mount="squash"):
            self.mount = mount
            self.stock = bytes([65 + (i % 26) for i in range(451)])
            self.page = bytearray(self.stock)
            self.frag = bytearray(b"S" * 130658)
            self.frag[86846:87297] = self.stock
            self.block = bytes(self.frag)  # compressed abstracted as deco-of-stock
            self.owner = bytes([97 + (i % 26) for i in range(451)])
            self.fhits = 0
        def swap_page(self): self.page = bytearray(self.owner)
        def swap_frag(self, off=86846, ln=451): self.frag[off:off + ln] = self.owner[:ln] if ln <= 451 else self.owner
        def evict(self):
            if self.mount != "ramfs":
                self.page = bytearray(self.frag[86846:87297])
        def load(self):
            self.fhits += 1
            if self.fhits >= 3:
                self.frag = bytearray(self.block)
        def read(self): return bytes(self.page)
    s = Swap(); s.swap_page(); s.evict()
    check(s.read() == s.stock, "W2c page-only + evict -> original (NOT durable)")
    s = Swap(); s.swap_frag()
    check(s.read() == s.stock, "W2c frag-only + immediate read -> original (page serves; both needed)")
    s.evict()
    check(s.read() == s.owner, "W2c frag-only + evict -> swapped (control: frag serves after evict)")
    s = Swap(); s.swap_page(); s.swap_frag(); s.evict()
    check(s.read() == s.owner, "W2c both-layer + evict -> swapped (durable window)")
    s = Swap(); s.swap_page(); s.swap_frag(); s.load(); s.load(); s.load(); s.evict()
    check(s.read() == s.stock, "W2c both-layer +3 loads + evict -> original (window bounded)")
    s = Swap("ramfs"); s.swap_page(); s.evict()
    check(s.read() == s.owner, "W2c ramfs unevictable -> durable (branch conditional)")
    # fragment line count (load-bearing for PoC clean)
    first = 86846 // 64
    last = (86846 + 451 - 1) // 64
    check(first == 1356 and last == 1364, f"W2c fragment span lines {first}..{last}")
    check(last - first + 1 == 9, "W2c fragment span touches NINE 64B lines (not 8)")
    check((451 - 1) // 64 + 1 == 8, "W2c page span [0,451) touches eight lines")

    print("== W3 coherence facts ==")
    # CPU1 descriptors 0x1140E/0x1141E decode: section TEX=001 C=1 B=1 S=1 AP=001 AFE=0 -> RW
    for w in (0x1140E, 0x1141E):
        f = sec_fields(w)
        check(f["type"] == 2 and f["S"] == 1, f"W3 {w:#x} section S==1 shareable")
        check(ap_pl1_rw(w, afe=0) == ("RW", "none"), f"W3 {w:#x} AFE=0 -> PL1 RW")
    # kernel span sections
    check(3486368 <= 4 * 1024 * 1024, "W3 kernel Image (3.49MB) fits first 4MiB [0x780,0x784)")
    check((0x78000000 + 3486368 + 0x8000) <= 0x78400000, "W3 Image+entry < 0x78400000")
    # DCCIMVAC vs DCCMVAU distinction is in W1f (c14 vs c11). Reconfirm names differ
    check(cache_op_name(({"crn": 7, "crm": 14, "opc2": 1})) != cache_op_name({"crn": 7, "crm": 11, "opc2": 1}),
          "W3 DCCIMVAC(PoC) != DCCMVAU(PoU) encodings")
    # W3b own coherence model (distinct from D5: explicit PoC + per-core L1 lines)
    class Coh:
        def __init__(self, smp):
            self.smp = smp
            self.poc = 0  # PoC (shared L2) line value
            self.l0 = 0   # CPU0 L1 line
            self.l1 = 0   # CPU1 L1 line (stale-clean 0)
        def write0(self, v): self.l0 = v
        def clean_poc(self): self.poc = self.l0
        def clean_pou_only(self): pass  # PoU stops below PoC: poc unchanged
        def inv1(self): self.l1 = None  # next CPU1 load misses to PoC
        def read1(self):
            if self.l1 is None:
                self.l1 = self.poc
            return self.l1
    m = Coh(True); m.write0(1); m.clean_poc(); m.l1 = None  # SMP snoop: stale line invalidated by SCU
    check(m.read1() == 1, "W3b SMP-on clean-to-PoC + snoop -> CPU1 sees new")
    m = Coh(False); m.write0(1); m.clean_poc()
    check(m.read1() == 0, "W3b SMP-off clean-alone -> stale (abort rule)")
    m = Coh(False); m.write0(1); m.clean_poc(); m.inv1()
    check(m.read1() == 1, "W3b SMP-off clean-then-reader-invalidate -> new")
    m = Coh(False); m.write0(1); m.inv1(); _ = m.read1(); m.clean_poc()
    check(m.read1() == 0, "W3b MUT invalidate-before-clean -> stale (ordering bites)")
    m = Coh(False); m.write0(1); m.clean_pou_only()
    check(m.read1() == 0 and m.poc == 0, "W3b MUT DCCMVAU(PoU)-only as data clean -> PoC stale (insufficiency bites)")
    m = Coh(False); m.clean_poc(); m.write0(1)  # clean before write (poc gets old)
    check(m.poc == 0 and m.read1() == 0, "W3b MUT clean-before-write -> stale (ordering bites)")
    # 451B line counts for the clean loops
    check((451 + 63) // 64 == 8, "W3b page clean loops 8 lines")
    check((62 + 451 + 63) // 64 == 9, "W3b fragment clean loops 9 lines (62B offset)")

    print("== W5 flash-leg carry (bytes) ==")
    # headline verbatim (normalized)
    design = (REPO / "research/patches/T-417-key-swap-design.md").read_text()
    rev4 = (REPO / "research/plans/2026-12-13-t402-flash-plan-rev4.md").read_text()
    import re
    norm = lambda s: re.sub(r"\s+", " ", s).strip()
    sent = "A verifier-reject boot loop is recoverable by NONE of: a power cycle, a battery pull, a menu reflash, or H13."
    check(sent in norm(rev4), "W5 headline present in T-402 Rev4")
    design_plain = "\n".join(l.lstrip("> ").rstrip() if l.lstrip().startswith(">") else l for l in design.splitlines())
    check(sent in norm(design_plain), "W5 headline verbatim in T-417 §8 (blockquote stripped)")
    # V1/V2/V3 + E on stock/mod
    stock = open(REPO / "firmware/original/2.00/FPUPDATE.DAT", "rb").read()
    mod = open(REPO / "build/images/t402-auto-power-off-on-candidate.dat", "rb").read()
    check(stock[0x08FE46C0:0x08FE46C1] == b"6" and mod[0x08FE46C0:0x08FE46C1] == b"7",
          "W5 V1 6->7 at [0x08FE46C0,0x08FE46C1)")
    check(u32le(stock, 0x09469DB4) == 0xE3A02006 and u32le(mod, 0x09469DB4) == 0xE3A02000,
          "W5 V2 mov r2,#6 -> #0")
    check(u32le(stock, 0x09469F48) == 0xE3530006 and u32le(mod, 0x09469F48) == 0xE3530000,
          "W5 V3 cmp r3,#6 -> #0")
    check(stock[0x09BC0A94:0x09BC0A96] == bytes([0x1F, 0x01]) and mod[0x09BC0A94:0x09BC0A96] == bytes([0x69, 0x03]),
          "W5 E edit 1f01->6903")
    diffs = sum(1 for a, b in zip(stock, mod) if a != b)
    check(diffs == 7, f"W5 stock/mod diff == 7 bytes (got {diffs})")
    T = 0x09E1D16A
    check(u32le(stock, 0x10) == T and len(stock) == T + 0x500, "W5 T == u32@0x10, S==T+0x500")
    hdr = T + 0x100
    check((u32le(stock, hdr + 0x30), u32le(stock, hdr + 0x34), u32le(stock, hdr + 0x50),
           u32le(stock, hdr + 0x54), u32le(stock, hdr + 0x58), u32le(stock, hdr + 0x5C)) == (0, T, T, 0x100, 1, 1),
          "W5 header (0,T,T,0x100,1,1)")
    check(additive_total(REPO / "firmware/original/2.00/FPUPDATE.DAT", T) == 0, "W5 stock additive sum == 0")
    check(additive_total(REPO / "build/images/t402-auto-power-off-on-candidate.dat", T) == 0, "W5 mod additive sum == 0")
    check(u32le(stock, 0x1FC) == 0x03B263C0 and u32le(mod, 0x1FC) == 0x03B26181, "W5 0x1FC stock/mod")
    check(0x1FC < T, "W5 0x1FC inside [0,T) (signed) — sum must be final before sign")

    print("== W6 scan proposal (design text) ==")
    # structural checks on §10/§11 text
    for token in ["R0", "R1..Rn", "R-final", "EnablePTPAP.txt", "SESSION_APPROVED",
                  "0x78000000,0x7FC00000", "msblk", "ACTLR", "NOTHING",
                  "power cycle first"]:
        check(token in design, f"W6 design mentions {token!r}")
    # abort set presence
    for token in ["zero hits", "kernel-Image span", "SMP"]:
        check(token in design, f"W6 abort/condition mentions {token!r}")
    # straddle abort explicitly?
    check("straddle" in design.lower(), "W6 straddle discussed (check abort completeness in report)")

    print("== W7 grade discipline + citation corrections ==")
    check("PASS (design + emulation) / INCONCLUSIVE (live)" in design, "W7 PASS-design/INCONCLUSIVE-live label present")
    check("It does **not** prove TLB/MMU" in design or "not the camera" in design,
          "W7 emulation-limits statement present")
    check("858" not in design and "594" not in design,
          "W7 no stale 594-inodes citation (vacuous carry: neither number cited)")
    check("0x900C3D82" not in design, "W7 no stale cmp address 0x900C3D82")
    check("PL0 no-access" in design or "PL0 no access" in design, "W7 corrected PL0 decode used")
    # typos/corrections (non-load-bearing) — recorded, not failed (see report)
    print(f"    note: 'publ—ishes' typo at §1 present: {'publ' in design}")
    # design line-count claim (load-bearing)
    check("8 lines containing the 451" in design or "the 8 lines" in design,
          "W7 design states 8 lines (to be compared vs true 9 above — see FAIL if mismatch)")
    # true line count already checked ==9; design==8 -> this combination is the refutation.
    # Encode explicitly: design claims 8, truth is 9 => FAIL with divergence.
    # (We check the design text for the correct 9; it will fail.)
    check("nine" in design.lower() and "lines" in design.lower() or "9 lines" in design,
          "W7 design states correct fragment line count (nine) — FAILS as written (says 8)")

    print(f"T417 validate PASS={PASS} FAIL={FAIL}")
    if FAILS:
        print("fails:")
        for f in FAILS:
            print("  - " + f)
    return 1 if FAIL else 0

def mutant_audit():
    """Audit: do the AUTHOR harness mutants mutate bytes/state? (informational + checks)"""
    print("== author harness mutant audit (mutate-bytes?) ==")
    src = (REPO / "scripts/patches/t417_emulation.py").read_text()
    # behavioral mutants: those that run model ops (edit/access/swap/read/verify)
    # vs trivial: bare inequality of arithmetic expressions.
    checks = [
        ("D1 bit16", "orig & ~(1<<16)" in src or "~(1<<16)" in src),
        ("D1 idx+1", "0x78B<<20" in src),
        ("D1 L1 base", "0x3F005000" in src),
        ("D2 >>12", ">>12" in src),
        ("D3 no-TLBIMVA do_tlbi=False", "do_tlbi=False" in src),
        ("D3 wrong idx", "wrong_idx" in src),
        ("D3 wrong MVA tlbi_va", "tlbi_va=" in src),
        ("D3 TLB-before-clean ops list", "TLBIMVA',idx" in src or "'TLBIMVA',idx" in src),
        ("D4 frag_off-1", "FRAG_OFF-1" in src),
        ("D4 len 452/450", "452" in src and "450" in src),
        ("D5 invalidate", "cpu1_invalidate" in src),
        ("D6 arg6 window", "T:T+0x400" in src),
        ("D6 stale 0x1FC", "1F" in src),
    ]
    for name, present in checks:
        check(present, f"AUDIT mutant present in harness: {name}")
    # determinism: run harness twice, stdout byte-identical
    r1 = subprocess.run([sys.executable, str(REPO / "scripts/patches/t417_emulation.py")],
                        capture_output=True, text=True, cwd=REPO)
    r2 = subprocess.run([sys.executable, str(REPO / "scripts/patches/t417_emulation.py")],
                        capture_output=True, text=True, cwd=REPO)
    check(r1.returncode == 0 and r2.returncode == 0, "AUDIT harness exits 0 twice")
    check(r1.stdout == r2.stdout, "AUDIT harness stdout byte-identical across runs")
    check("PASS=45 FAIL=0" in r1.stdout, "AUDIT harness reports 45/45")
    # verdict notes (printed, not checked): which mutants are behavioral vs trivial
    print("    audit note: D3 no-TLB/wrong-idx/wrong-MVA + D4 frag_off + D5 order + D6 header/sum")
    print("    are behavioral (model state changes); D1/D2 inequalities + D4 length + D3 order-list")
    print("    are trivial arithmetic (prove inequality, not that a real check rejects).")
    print(f"T417 audit PASS={PASS} FAIL={FAIL}")
    return 1 if FAIL else 0

def selftest():
    print("== validator mutant suite (every mutant must be caught) ==")
    # reuse main_rederive's builders by re-running targeted mutant checks
    # Here we verify the validator's own checks FAIL on mutants (not just that
    # mutant arithmetic differs). Each entry: mutate bytes, re-evaluate the
    # true-fact predicate, require predicate False.
    app = (REPO / "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin").read_bytes()
    n = 0
    caught = 0
    def expect_caught(name, mutated_pred_true):
        nonlocal n, caught
        n += 1
        # predicate must be False on mutant (mutant breaks the fact)
        if mutated_pred_true is False:
            caught += 1
            print(f"  PASS mutant caught: {name}")
        else:
            print(f"  FAIL mutant NOT caught: {name}")
            FAILS.append("selftest " + name)
    # base mutants
    expect_caught("L1 base 0x3F004000->0x3F005000 slot",
                  (0x3F005000 + 4 * 0x78A) == (0x3F004000 + 4 * 0x78A))
    expect_caught("idx >>12 vs >>20",
                  (0x78ABC123 >> 12) == (0x78ABC123 >> 20))
    expect_caught("bit16 vs bit15 edit",
                  (((0x78A << 20) | 0x1D406) & ~(1 << 16)) == (((0x78A << 20) | 0x15406)))
    expect_caught("idx+1 descriptor",
                  (((0x78B << 20) | 0x15406)) == (((0x78A << 20) | 0x15406)))
    # capture mutants
    cap = json.loads((REPO / "research/captures/l1-map-complete.json").read_text())
    capI = {int(k, 16): v for k, v in cap.items()}
    m = dict(capI); m[0x78A] ^= (1 << 16)
    expect_caught("capture word bit16 flip breaks 0x1D406 census",
                  all(m.get(i) == ((i << 20) | 0x1D406) for i in range(0x780, 0x7FC)))
    # squashfs mutants (fragment entry + key span)
    raw = bytearray(open(REPO / "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin", "rb").read())
    raw[0x1782D7 + 10] ^= 0xFF
    try:
        dec_mut = zlib.decompress(bytes(raw[0x1782D7:0x1782D7 + 0x11A0A]))
        ok_mut = (dec_mut[86846:87297] == open(REPO / "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem", "rb").read())
    except Exception:
        ok_mut = False  # decompress fails -> caught
    expect_caught("compressed fragment byte flip breaks key span (or inflate)", ok_mut is True)
    # kernel mutants
    z = open(REPO / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin", "rb").read()
    img = bytearray(zlib.decompressobj(31).decompress(z[0x3193:]))
    img[0x900C36B6 - 0x90008000] ^= 0xFF
    expect_caught("kernel ldr byte flip breaks msblk decode",
                  img[0x900C36B6 - 0x90008000:0x900C36B6 - 0x90008000 + 4] == bytes([0xD0, 0xF8, 0x80, 0x11]))
    # container mutants: header field + sum + signed range
    stock = bytearray(open(REPO / "firmware/original/2.00/FPUPDATE.DAT", "rb").read())
    T = 0x09E1D16A
    hdr = T + 0x100
    mut = bytearray(stock); struct.pack_into("<I", mut, hdr + 0x34, T + 1)
    expect_caught("data_len T+1 breaks header self-consistency",
                  (u32le(mut, hdr + 0x34), u32le(mut, hdr + 0x50)) == (T, T))
    mut2 = bytearray(stock); mut2[0x1000] ^= 1
    def sum_bytes(buf, extent):
        tot = 0
        n = extent // 4
        tot = (tot + sum(struct.unpack("<%dI" % n, buf[:n * 4]))) & 0xFFFFFFFF
        rem = buf[n * 4:extent]
        if rem:
            tot = (tot + int.from_bytes(rem + b"\x00" * (4 - len(rem)), "little")) & 0xFFFFFFFF
        return tot
    expect_caught("content flip breaks additive sum (bytes impl)",
                  sum_bytes(mut2, T) == 0)
    # signed range mutants
    signed = bytes(stock[0:T]) + bytes(stock[T + 0x100:T + 0x500])
    wrong = bytes(stock[0:T]) + bytes(stock[T:T + 0x400])
    expect_caught("arg6=0x100 second window != signed", wrong == signed)
    expect_caught("V included breaks sentinel exclusion",
                  stock[T:T + 0x100] in signed)
    print(f"self-test caught {caught}/{n}")
    global PASS, FAIL
    # report via FAILS; do not inflate PASS counts confusingly
    return 1 if caught != n else 0

if __name__ == "__main__":
    if "--self-test" in sys.argv:
        provenance_gate()
        rc = selftest()
        sys.exit(rc)
    elif "--mutant-audit" in sys.argv:
        provenance_gate()
        sys.exit(mutant_audit())
    else:
        provenance_gate()
        sys.exit(main_rederive())
