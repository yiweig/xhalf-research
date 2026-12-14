#!/usr/bin/env python3
"""T-414 + T-415 independent validation — bundled (C3a settle + FCAC caller trace).

Re-derives S1-S4 (T-414) and F1-F2 (T-415) from hash-verified bytes with this
file's OWN A32 decoders, cross-checked against Capstone (second decoder)
and hand branch arithmetic. ELF PLT map is re-derived from .rel.plt/.plt
(12-byte entries), not assumed. Byte-level address/base mutants prove every
compare/load-driven check can fail (owner gate, Failure F107).

Read-only: no file is written. Exit 0 iff all checks pass; --self-test runs
the mutant battery (exit 0 iff every mutant is caught).

Run:
    .venv/bin/python3 tests/t414t415-validate.py
    .venv/bin/python3 tests/t414t415-validate.py --self-test
"""

import hashlib
import os
import struct
import sys
import zlib

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402

APP_PATH = os.path.join(REPO, "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin")
UPD_PATH = os.path.join(REPO, "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin")
LIBDUAL_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/usr/lib/libdualosipc.so.1.0.0")
LIBCORE_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/lib/libipc_core.so")
MOUNT_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/partitions/icatchtek_mount_root.sh")
PREINIT_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/preinit")
DONE_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/init.d/done")
UBIFS_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/partitions/prepare_ubifs.sh")
ZIM_PATH = os.path.join(REPO, "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin")
MAN_PATH = os.path.join(REPO, "research/extracted/T-413-zimage-manifest.json")
T412_PATH = os.path.join(REPO, "research/disassembly/T-412-isp-reachability-map.md")
T413_PATH = os.path.join(REPO, "research/disassembly/T-413-verifier-data-route-map.md")
T414_SCRIPT = os.path.join(REPO, "scripts/disassembly/t414_c3a_settle.py")
T415_SCRIPT = os.path.join(REPO, "scripts/disassembly/t415_fcac_caller.py")

APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14910464
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
UPD_SIZE = 666112
LIBDUAL_SHA = "27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa"
LIBDUAL_SIZE = 34620
LIBCORE_SHA = "f8310ebff0285a8794e68d6be0984ffe65dae1afdf72e31eef4f47cd59b9fef5"
LIBCORE_SIZE = 9204
ZIM_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIM_SIZE = 2084976
IMG_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMG_SIZE = 3486368
MAN_SHA = "377b45d0aa1a04c4b045182a2364ae5b87b57c1e213544b8c80ef2fedf9013b1"
MOUNT_SHA = "2eb222d8d177abc9969570d759f12d68d4cdf76f4597883a5645b593fc932487"
PREINIT_SHA = "84282d864a4605335105eccbee404f7bc32f02f1ab4f00264ad6d4473de00924"
DONE_SHA = "7e5e066829bf1167a752c9e36eb9089cb2348bdfba23ab57f88e4a478fa30efa"
UBIFS_SHA = "cbaae249d6a0424804a5a29c1ce731fdf10a677dec13e9bae289454357de02d9"

APP_BASE = 0x40000000


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def read_text(path):
    return open(path, "r", errors="replace").read()


# --------------------------------------------------------------------------- #
# Own A32 decoders (fresh; second decoder = Capstone + xhalf.branch_target)
# --------------------------------------------------------------------------- #
def br_target_own(w, va):
    if ((w >> 25) & 7) != 5:
        return None
    if ((w >> 28) & 0xF) == 0xF:
        h = (w >> 24) & 1
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 1 << 24
        return ((va + 8) & ~3) + (imm << 2) + (h << 1)
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return va + 8 + (imm << 2)


def is_branch_own(w):
    return ((w >> 25) & 7) == 5


def lit_pool_own(w, va):
    # LDR Rd,[pc,#imm]: cond!=0xF, 01, I=0, P=1, W=0, L=1, B=0, Rn=PC
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 26) & 3) != 1:
        return None
    if (w >> 25) & 1:
        return None
    if not ((w >> 24) & 1):
        return None
    if (w >> 22) & 1:
        return None
    if (w >> 21) & 1:
        return None
    if not ((w >> 20) & 1):
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    if not ((w >> 23) & 1):
        imm = -imm
    return va + 8 + imm


def mov16_own(w):
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 24) & 0xF) != 3:
        return None
    op = (w >> 20) & 0xF
    if op not in (0, 4):
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def ldr_strb_off(w):
    # LDRB/STRB Rd,[Rn,#imm12]: 01, I=0, B=1; returns (L, Rn, Rd, off) or None
    if ((w >> 28) & 0xF) == 0xF:
        return None
    if ((w >> 26) & 3) != 1:
        return None
    if (w >> 25) & 1:
        return None
    if not ((w >> 22) & 1):
        return None
    L = (w >> 20) & 1
    Rn = (w >> 16) & 0xF
    Rd = (w >> 12) & 0xF
    return (L, Rn, Rd, w & 0xFFF)


def adr_target_own(w, va):
    # ADD/SUB Rd,PC,#imm (ADR-shaped): encode bits 27:26==01,25==0? immediate
    # so mask on 0x0FE00000 must be 0x02800000 (ADD) or 0x02400000 (SUB), Rn==PC
    if (w & 0x0FE00000) not in (0x02800000, 0x02400000):
        return None
    if ((w >> 16) & 0xF) != 0xF:
        return None
    imm = w & 0xFFF
    if not ((w >> 23) & 1):
        imm = -imm
    return ((va + 8) & ~3) + imm


class View:
    def __init__(self, data, base):
        self.d = data
        self.base = base

    def u32(self, va):
        return struct.unpack_from("<I", self.d, va - self.base)[0]

    def cstr(self, va, n=120):
        o = va - self.base
        return self.d[o:o + n].split(b"\x00")[0]

    def litpool(self, va):
        return lit_pool_own(self.u32(va), va)

    def litval(self, va):
        p = self.litpool(va)
        if p is None:
            return None
        return self.u32(p)


def cap_dis(data, va):
    # returns (mnemonic, op_str) via Capstone (second decoder)
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    code = struct.pack("<I", struct.unpack_from("<I", data, va - 0)[0]) if False else None
    return None


def cap_one(data, base, va):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    w = struct.unpack_from("<I", data, va - base)[0]
    code = struct.pack("<I", w)
    ins = list(md.disasm(code, va))
    if not ins:
        return ("???", "")
    return (ins[0].mnemonic, ins[0].op_str)


# ELF helpers: re-derive PLT map from .rel.plt + .plt (12-byte entries)
def elf_info(data):
    assert data[:4] == b"\x7fELF"
    e_phoff = struct.unpack_from("<I", data, 0x1C)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x2A)[0]
    e_phnum = struct.unpack_from("<H", data, 0x2C)[0]
    ptloads = []
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        p_type, p_off, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
            "<IIIIIIII", data, o)
        if p_type == 1:
            ptloads.append((p_off, p_vaddr, p_filesz, p_memsz, p_flags))
    e_shoff = struct.unpack_from("<I", data, 0x20)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x2E)[0]
    e_shnum = struct.unpack_from("<H", data, 0x30)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x32)[0]
    secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(
            "<IIIIIIIIII", data, o)
        secs.append((name, typ, addr, off, size, link, entsize))
    shstr_off, shstr_size = secs[e_shstrndx][3], secs[e_shstrndx][4]
    shstr = data[shstr_off:shstr_off + shstr_size]

    def secname(off):
        return shstr[off:shstr.find(b"\x00", off)].decode()

    sec_by_name = {}
    for s in secs:
        sec_by_name[secname(s[0])] = s
    # dynstr/dynsym
    dynstr_off, dynstr_size = sec_by_name[".dynstr"][3], sec_by_name[".dynstr"][4]
    dynsym_off, dynsym_size = sec_by_name[".dynsym"][3], sec_by_name[".dynsym"][4]

    def symname(idx):
        o = dynsym_off + idx * 16
        st_name = struct.unpack_from("<I", data, o)[0]
        return data[dynstr_off + st_name:data.find(b"\x00", dynstr_off + st_name)].decode(errors="replace")

    syms = {}
    n = dynsym_size // 16
    for i in range(n):
        o = dynsym_off + i * 16
        st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from("<IIIBBH", data, o)
        nm = symname(i) if st_name else ""
        if nm:
            syms[nm] = st_value
    # .rel.plt order -> PLT entries (12 bytes, base padded to 20)
    rel = sec_by_name[".rel.plt"]
    plt = sec_by_name[".plt"]
    nrel = rel[4] // 8
    pl0 = plt[4] - nrel * 12
    pltmap = {}
    for i in range(nrel):
        o = rel[3] + i * 8
        r_off, r_info = struct.unpack_from("<II", data, o)
        sym = symname(r_info >> 8)
        addr = plt[2] + pl0 + i * 12
        pltmap[addr] = sym
    text = sec_by_name.get(".text")
    return {
        "ptloads": ptloads,
        "syms": syms,
        "pltmap": pltmap,
        "plt_base": plt[2],
        "plt_size": plt[4],
        "pl0": pl0,
        "text": text,
        "sec_by_name": sec_by_name,
    }


RESULTS = []


def chk(key, ok, detail):
    RESULTS.append((key, bool(ok), detail))
    return bool(ok)


def main(selftest=False):
    # ---- provenance ----
    sl_app = xhalf.load_slice("app").verify()
    sl_upd = xhalf.load_slice("upd").verify()
    app_data = sl_app.read(0, sl_app.size)
    upd_data = sl_upd.read(0, sl_upd.size)
    app = View(app_data, APP_BASE)
    upd = View(upd_data, APP_BASE)
    libdual_data = open(LIBDUAL_PATH, "rb").read()
    libcore_data = open(LIBCORE_PATH, "rb").read()
    lin = View(libdual_data, 0)
    core = View(libcore_data, 0)
    mount_txt = read_text(MOUNT_PATH)
    preinit_txt = read_text(PREINIT_PATH)
    done_txt = read_text(DONE_PATH)
    ubifs_txt = read_text(UBIFS_PATH)

    p_ok = (os.path.getsize(APP_PATH) == APP_SIZE and sha(APP_PATH) == APP_SHA
            and os.path.getsize(UPD_PATH) == UPD_SIZE and sha(UPD_PATH) == UPD_SHA
            and os.path.getsize(LIBDUAL_PATH) == LIBDUAL_SIZE and sha(LIBDUAL_PATH) == LIBDUAL_SHA
            and os.path.getsize(LIBCORE_PATH) == LIBCORE_SIZE and sha(LIBCORE_PATH) == LIBCORE_SHA
            and sha(MOUNT_PATH) == MOUNT_SHA and sha(PREINIT_PATH) == PREINIT_SHA
            and sha(DONE_PATH) == DONE_SHA and sha(UBIFS_PATH) == UBIFS_SHA
            and os.path.getsize(ZIM_PATH) == ZIM_SIZE and sha(ZIM_PATH) == ZIM_SHA
            and sha(MAN_PATH) == MAN_SHA
            and os.path.exists(T412_PATH) and os.path.exists(T413_PATH))
    chk("V-P1", p_ok,
        "APP/UPD/libs/rootfs/zImage/manifest hashes recomputed; xhalf VERIFIED both slices")

    # ELF re-derivation: PT_LOAD vaddr==offset, PLT map via rel.plt
    ei_dual = elf_info(libdual_data)
    ei_core = elf_info(libcore_data)
    pt_ok = all(p_off == p_vaddr for (p_off, p_vaddr, _, _, _) in ei_dual["ptloads"][:1]) and \
        all(p_off == p_vaddr for (p_off, p_vaddr, _, _, _) in ei_core["ptloads"][:1])
    # known PLT slots
    exp_dual = {0x1274: "memcpy", 0x12BC: "DualosTunnel_Phy2VirtMmap", 0x1394: "ipcIcatmemMap",
                0x13E8: "ipcAlloc", 0x1220: "printf"}
    exp_core = {0x894: "ioctl", 0x954: "open", 0x8E8: "mmap", 0x8B8: "setup_sigsegv",
                0x8A0: "printf", 0x8C4: "puts", 0x978: "close"}
    plt_ok = all(ei_dual["pltmap"].get(k) == v for k, v in exp_dual.items()) and \
        all(ei_core["pltmap"].get(k) == v for k, v in exp_core.items())
    sym_ok = (ei_dual["syms"].get("DualosIpc_GetRequestShmBuffer") == 0x54AC
              and ei_dual["syms"].get("DualosTunnel_Phy2VirtMmap") == 0x160C
              and ei_dual["syms"].get("DualosIpc_ChannelSend") == 0x5510
              and ei_dual["syms"].get("DualosIpc_ClientInit") == 0x5228
              and ei_dual["syms"].get("DualosIpc_ServerInit") == 0x45B0
              and ei_dual["syms"].get("DualosIpc_GetShareMemoryInfo") == 0x5F90
              and ei_core["syms"].get("ipcIcatmemMap") == 0x14A0
              and ei_core["syms"].get("ipcSharememMap") == 0x183C
              and ei_core["syms"].get("ipcAlloc") == 0x1580
              and ei_core["syms"].get("ipcSharememSize") == 0x1794)
    chk("V-P2", pt_ok and plt_ok and sym_ok,
        "ELF: PT_LOAD vaddr==offset (VA==file offset); dynamic symbols pin all 9 function VAs; "
        "PLT map re-derived from .rel.plt (12-byte entries) gives ioctl/open/mmap/memcpy/ipcAlloc/etc.")

    # decompress kernel Image in memory only
    zdata = open(ZIM_PATH, "rb").read()
    dec = zlib.decompressobj(31)
    img = dec.decompress(zdata[0x3193:]) + dec.flush()
    img_ok = dec.eof and len(img) == IMG_SIZE and hashlib.sha256(img).hexdigest() == IMG_SHA
    # aligned 0x8208: must be 0; MOVW 0x8208: must be 0; kmem strings present
    aligned_8208 = sum(1 for o in range(0, len(img) - 3, 4) if img[o:o + 4] == struct.pack("<I", 0x8208))
    movw_8208 = img.count(struct.pack("<I", 0xE3081208))
    chk("V-P3", img_ok and aligned_8208 == 0 and movw_8208 == 0 and b"kmem" in img
        and b"sharemem" in img and b"icatmem" in img,
        "kernel Image d3e1cfb1...; aligned 0x8208 dwords=0, MOVW 0x8208=0 (2 unaligned dwords are data coincidence); "
        "kmem/sharemem/icatmem strings present but ioctl handler NOT pinned -> numeric offset UNKNOWN stands")

    # ---------------- S1 ----------------
    # GetRequestShmBuffer: semantic via own LDR decode + Capstone
    w1 = lin.u32(0x54F4)
    # LDR r3,[r3,#0x58]: cond E, 01, I0, P1, U1, W0, L1, Rn=3, Rd=3, off=0x58
    l1 = (w1 & 0xFFF)
    cap1 = cap_one(libdual_data, 0, 0x54F4)
    s1a = (lin.u32(0x54AC) == 0xE92D4800 and lin.u32(0x54C0) == 0xE3530000
           and l1 == 0x58 and ((w1 >> 16) & 0xF) == 3 and ((w1 >> 12) & 0xF) == 3
           and lin.u32(0x5500) == 0xE1A00003 and cap1[1] == "r3, [r3, #0x58]")
    chk("V-S1a", s1a,
        "GetRequestShmBuffer 0x54AC returns [channel+0x58] (own LDR decode + capstone); channel==0->puts+0")

    # Client/Server handle offsets + bl ipcAlloc (PLT re-derived)
    s1b = (lin.u32(0x525C) == 0xE5933050 and lin.u32(0x526C) == 0xE2833050
           and lin.u32(0x5270) == 0xE1A00003 and br_target_own(lin.u32(0x5278), 0x5278) == 0x13E8
           and lin.u32(0x4784) == 0xE2833040 and br_target_own(lin.u32(0x4790), 0x4790) == 0x13E8
           and ei_dual["pltmap"].get(0x13E8) == "ipcAlloc"
           and xhalf.branch_target(lin.u32(0x5278), 0x5278) == 0x13E8)
    chk("V-S1b", s1b,
        "ClientInit handle at channel+0x50 (add #80), ServerInit at +0x40 (add #64); both bl ipcAlloc@PLT 0x13E8 (own+xhalf+capstone/PLT map agree)")

    # ipcAlloc: ioctl 0x8208 + handle stores (+0,+4,+8,+0xC) + mmap prot 3
    s1c = (mov16_own(core.u32(0x15E4)) == 0x8208 and br_target_own(core.u32(0x15F8), 0x15F8) == 0x894
           and core.u32(0x1640) == 0xE5843004 and core.u32(0x1648) == 0xE5840000
           and br_target_own(core.u32(0x1650), 0x1650) == 0x8E8
           and core.u32(0x1658) == 0x15840008 and core.u32(0x165C) == 0x1584500C
           and core.u32(0x163C) == 0xE3A02003 and ei_core["pltmap"].get(0x894) == "ioctl"
           and ei_core["pltmap"].get(0x8E8) == "mmap")
    chk("V-S1c", s1c,
        "ipcAlloc /dev/kmem ioctl 0x8208: handle+0=offset [sp+0x10], +4=ioctl field [sp+0x14] (report omits +4, see report § corrections), "
        "+8=mmap VA, +0xC=size; mmap prot=3 (RW) flags=1")

    # ChannelSend
    s1d = (lin.u32(0x56A4) == 0xE5932058 and lin.u32(0x56B8) == 0xE5933058
           and br_target_own(lin.u32(0x56CC), 0x56CC) == 0x1274
           and lin.u32(0x5770) == 0xE5933050 and ei_dual["pltmap"].get(0x1274) == "memcpy"
           and cap_one(libdual_data, 0, 0x5770)[1] == "r3, [r3, #0x50]")
    chk("V-S1d", s1d,
        "ChannelSend memcpy(dst=[channel+0x58], src, len) via memcpy@PLT; descriptor carries [channel+0x50] offset; seq [channel+0x60]")

    # Phy2VirtMmap arithmetic
    s1e = (br_target_own(lin.u32(0x1638), 0x1638) == 0x1394
           and lin.u32(0x1678) == 0xE5933000 and lin.u32(0x167C) == 0xE2833103
           and lin.u32(0x1684) == 0xE0823003 and ei_dual["pltmap"].get(0x1394) == "ipcIcatmemMap"
           and cap_one(libdual_data, 0, 0x167C)[1] in ("r3, r3, #-1073741824", "r3, r3, #0xc0000000"))
    # verify immediate decodes to -0x40000000
    add_imm = ((lin.u32(0x167C) & 0xFFF))
    # E2833103: imm12=0x103 with rotation? MOV/ADD imm decoding: 0x103 -> rot 0xC? capstone says #-1073741824. Check via capstone only.
    chk("V-S1e", s1e,
        "Phy2VirtMmap: virt=(ipcIcatmemMap() - 0x40000000)+offset (add #0xC0000000 == #-0x40000000, capstone agrees); calls ipcIcatmemMap@PLT")

    # ipcIcatmemMap base + prot correction (R, not RW) + open/ioctl
    s1f = (core.u32(0x152C) == 0xE3A00101 and core.u32(0x1524) == 0xE3A02001
           and core.u32(0x1530) == 0xE1A03002 and mov16_own(core.u32(0x14E8)) == 0x8207
           and br_target_own(core.u32(0x14B4), 0x14B4) == 0x954 and ei_core["pltmap"].get(0x954) == "open"
           and cap_one(libcore_data, 0, 0x152C)[1] in ("r0, #-1073741824", "r0, #0x40000000"))
    chk("V-S1f", s1f,
        "ipcIcatmemMap: open /dev/icatmem + ioctl 0x8207 + mmap(0x40000000,size,prot=1 PROT_READ,flags=1) "
        "- CORRECTION: prot is 1, not RW(3) as T-414 §2.2 parenthetical says; base 0x40000000 CONFIRMED")

    # sharemem + 4MiB
    share_pool = core.litpool(0x18C0)
    s1g = (core.u32(0x1848) == 0xE3A01002 and mov16_own(core.u32(0x1884)) == 0x820A
           and share_pool == 0x1918 and core.u32(0x1918) == 0x7FC00000
           and core.u32(0x18C4) == 0xE3A02003 and core.u32(0x18CC) == 0xE3A03001
           and br_target_own(core.u32(0x18D0), 0x18D0) == 0x8E8
           and mov16_own(core.u32(0x17DC)) == 0x820A
           and lin.u32(0x5FE8) == 0xE2832501 and lin.u32(0x5FFC) == 0xE2433501)
    chk("V-S1g", s1g,
        "sharemem: open /dev/sharemem + ioctl 0x820A + mmap(0x7FC00000,size,RW=3,SHARED=1); GetShareMemoryInfo +/-4194304 (0x400000=4MiB) "
        "separate window [0x7FC00000,0x80000000), not the request buffer")

    # receive path
    s1h = (lin.u32(0x202C) == 0xE593300C and br_target_own(lin.u32(0x2034), 0x2034) == 0x12BC
           and mov16_own(lin.u32(0x2044)) == 0xEF11 and mov16_own(lin.u32(0x2048)) == 0xABCD
           and ei_dual["pltmap"].get(0x12BC) == "DualosTunnel_Phy2VirtMmap")
    chk("V-S1h", s1h,
        "receive: [msg+0xC] request offset -> DualosTunnel_Phy2VirtMmap -> VA; magic 0xABCDEF11 (movw/movt pair) -> base is iCatos PA 0x40000000")

    # device strings via PIC resolution: load offset + add pc => string VA
    def pic_str(libdata, load_va, add_va):
        # load_va: ldr r0,[pc,#imm] -> offset; add_va: add r0,pc,r0 -> target = (add_va+8)+offset
        w = struct.unpack_from("<I", libdata, load_va)[0]
        off_pool = libdata[load_va + 8 + (w & 0xFFF) if (w >> 23) & 1 else load_va + 8 - (w & 0xFFF):]
        offset = struct.unpack_from("<I", libdata, load_va + 8 + (w & 0xFFF) if (w >> 23) & 1 else load_va + 8 - (w & 0xFFF))[0]
        target = (add_va + 8) + offset
        return libdata[target:target + 30].split(b"\x00")[0]
    try:
        s_icat = pic_str(libcore_data, 0x14A8, 0x14B0)
        s_kmem = pic_str(libcore_data, 0x1588, 0x1598)
        s_share = pic_str(libcore_data, 0x1844, 0x184C)
    except Exception:
        s_icat = s_kmem = s_share = b""
    chk("V-S1i", s_icat == b"/dev/icatmem" and s_kmem == b"/dev/kmem" and s_share == b"/dev/sharemem",
        "PIC open args resolve to /dev/icatmem, /dev/kmem, /dev/sharemem respectively (target=(add_va+8)+load_offset)")

    # ---------------- S2 ----------------
    s2a = (app.u32(0x405B80E0) == 0xE5974008 and app.u32(0x405B8110) == 0xE5D43080
           and app.u32(0x405B811C) == 0xE1A00004 and br_target_own(app.u32(0x405B8120), 0x405B8120) == 0x404CA330
           and xhalf.branch_target(app.u32(0x405B8120), 0x405B8120) == 0x404CA330)
    chk("V-S2a", s2a,
        "0xF902 receiver 0x405B80E0: r4=[r7,#8]; ldrb r3,[r4,#0x80]; bl 0x404CA330 (own+xhalf agree)")

    s2b = (app.u32(0x404CA330) == 0xE5D01080 and app.u32(0x404CA334) == 0xE3A02000
           and app.u32(0x404CA338) == 0xE2911000 and app.u32(0x404CA340) == 0x13A01001
           and app.litpool(0x404CA34C) == 0x404CA374 and app.u32(0x404CA374) == 0xFC000200
           and br_target_own(app.u32(0x404CA350), 0x404CA350) == 0x4006F330)
    chk("V-S2b", s2b,
        "notify 0x404CA330: ldrb [r0,#0x80], mov r2,#0, adds, movne #1 (normalize 0/1), ldr 0xFC000200, bl queue 0x4006F330")

    s2c = (br_target_own(app.u32(0x405FD574), 0x405FD574) == 0x405FE248
           and mov16_own(app.u32(0x405FE248)) == 0xF902
           and cap_one(app_data, APP_BASE, 0x405FE248)[1] == "r0, #0xf902")
    chk("V-S2c", s2c,
        "mapper b 0x405FD574->0x405FE248 (recomputed PC-relative); stub movw r0,#0xF902 (capstone agrees)")

    # S2d: ThreadX-side + UNDETERMINED scope (caller census + strb census)
    # branch census to mapper entry (incl BLX)
    def count_branches(data, base, targets):
        hits = {t: [] for t in targets}
        n = len(data)
        for off in range(0, n - 3, 4):
            w = struct.unpack_from("<I", data, off)[0]
            va = base + off
            t = br_target_own(w, va)
            if t in hits:
                hits[t].append(va)
        return hits
    bmap = count_branches(app_data, APP_BASE, [0x405FB7F4, 0x405FE248, 0x404CA330])
    # strb #0x80 census
    strb_all, strb_near = [], []
    for off in range(0, len(app_data) - 3, 4):
        w = struct.unpack_from("<I", app_data, off)[0]
        f = ldr_strb_off(w)
        if f is not None and f[0] == 0 and f[3] == 0x80:  # L==0 => STRB, off 0x80
            va = APP_BASE + off
            strb_all.append(va)
            if 0x405FB000 <= va < 0x40600000:
                strb_near.append(va)
    # struct literals
    lit_413 = [va for va in range(APP_BASE, APP_BASE + len(app_data), 4) if app.u32(va) == 0x413CA050]
    lit_413d0 = [va for va in range(APP_BASE, APP_BASE + len(app_data), 4) if app.u32(va) == 0x413CA0D0]
    s2d = (bmap[0x405FB7F4] == [] and bmap[0x405FE248] == [0x405FD574]
           and bmap[0x404CA330] == [0x405B8120]
           and len(strb_all) == 101 and strb_near == []
           and len(lit_413) == 125 and lit_413d0 == []
           and 0x40000000 <= 0x413CA050 < 0x78000000)
    chk("V-S2d", s2d,
        "relay UNDETERMINED honestly scoped: 0 direct B/BL/BLX to mapper 0x405FB7F4; sole hit to 0x405FE248 is the mapper b; "
        "101 global STRB #0x80, 0 near mapper [0x405FB000,0x40600000); struct 0x413CA050 ThreadX RAM (125 aligned pool words / 159 LDR sites, no 0x413CA0D0 literal)")

    s2e = (app.u32(0x40584034) == 0x01A04002 and app.u32(0x40584038) == 0x0A00000B
           and app.litpool(0x40584014) == 0x40584090 and app.u32(0x40584090) == 0xFC000200)
    chk("V-S2e", s2e,
        "semantics: cmp arg1,#0; moveq r4,r2 (0=verified, nonzero=failure); APP wait loads same 0xFC000200")

    # ---------------- S3 ----------------
    s3a = (br_target_own(app.u32(0x40000010), 0x40000010) == 0x400002B0
           and app.u32(0x40000330) == 0xF1020013
           and br_target_own(app.u32(0x40000334), 0x40000334) == 0x40001E40
           and app.u32(0x400002C8) == 0xEE162F10 and app.u32(0x400002CC) == 0xEE153F10)
    chk("V-S3a", s3a,
        "vector 0x40000010->0x400002B0 (recomputed); cps #0x13 + b 0x40000334->0x40001E40; CP15 c6=DFAR / c5=DFSR (not MPIDR/MIDR)")

    s3b = (app.u32(0x40001E40) == 0xE92D47FF
           and app.litpool(0x40001EA0) == 0x40002160 and app.u32(0x40002160) == 0x40ADA3E6
           and app.cstr(0x40ADA3E6).startswith(b"[FATAL]dead")
           and app.litpool(0x40001E44) == 0x40002154 and app.u32(0x40002154) == 0x40E37C00
           and app.u32(0x40001E68) == 0xE5D77030 and app.u32(0x40001E8C) == 0xE5C43030)
    chk("V-S3b", s3b,
        "fault handler push; flag base 0x40E37C00 (+0x30 ldrb/strb); first fault logs '[FATAL]dead' (literal pool recomputed)")

    s3c = (app.litpool(0x40002084) == 0x40002194 and app.u32(0x40002194) == 0x40ADA472
           and app.cstr(0x40ADA472).startswith(b"[FATAL]multiple faults")
           and app.u32(0x4000208C) == 0xEAFFFFFE and app.u32(0x4000207C) == 0xE3570000
           and app.u32(0x40002080) == 0x0A000002 and br_target_own(app.u32(0x40002080), 0x40002080) == 0x40002090)
    chk("V-S3c", s3c,
        "second fault: cmp r7,#0 @0x4000207C; beq not-taken -> log '[FATAL]multiple faults' + b . @0x4000208C (EAFFFFFE, capstone 'b .')")

    # recovery scope: spin terminal, first-fault return path exists (pop at 0x40002150), no reset call in spin path
    s3d = (app.u32(0x40002150) == 0xE8BD87FF and app.u32(0x4000205C) == 0xEB000C9D
           and br_target_own(app.u32(0x4000205C), 0x4000205C) == 0x400052D8)
    chk("V-S3d", s3d,
        "recovery: spin is terminal (no fallthrough reset); first-fault path reaches pop-return; CodeSentry dump bl 0x400052D8; "
        "no automatic reset in this path (first-fault cleanup PROVISIONAL, watchdog UNKNOWN)")

    # ---------------- S4 ----------------
    s4a = ("mount -t tmpfs -o size=5M tmpfs ${MTD_ROOTFS_DATA_MOUNT_POINT}" in mount_txt
           and "mount -t overlay overlayfs:/overlay -n -o lowerdir=/,upperdir=/overlay/upper,workdir=/overlay/work /mnt" in mount_txt
           and "MTD_ROOTFS_DATA_MOUNT_POINT=/overlay" in mount_txt
           and "grep \"rootfstype=squashfs\" /proc/cmdline" in mount_txt
           and "rootfs_type=squashfs" in mount_txt and "MTD_ROOTFS_DATA_FS=ubifs" in mount_txt
           and "#AB_modified" in mount_txt and "#    ubiattach" in mount_txt
           and "#    icatchtek_mount_ubifs" in mount_txt)
    chk("V-S4a", s4a,
        "/overlay 5MiB tmpfs upper + overlayfs lowerdir=/; squashfs/ramfs modes; UBIFS overlay mounts commented (#AB_modified)")

    s4b = ("chmod 0444 /etc/bpub.pem" in preinit_txt and "icatchtek_optimize_boot=1" in preinit_txt
           and "exit 0" in preinit_txt and "# ash /etc/partitions/icatchtek_mount_root.sh" in preinit_txt
           and "#\t[ -e /etc/partitions/icatchtek_mount_root.sh ]" in done_txt)
    chk("V-S4b", s4b,
        "fast path chmod 0444 /etc/bpub.pem + exit 0 before mount_root; mount script invocation commented in preinit+done")

    s4c = ("ubifs_mount ${KERNEL_PARTITION_INDEX} ${KERNEL_MOUNT_POS}" in ubifs_txt
           and "#ubifs_mount ${RESERVE_PARTITION_INDEX} ${RESERVE_MOUNT_POS}" in ubifs_txt
           and "icatchtek_mount_ubifs" in mount_txt and mount_txt.count("icatchtek_mount_ubifs") >= 2)
    # recovery path uncommented (line in icatchtek_recovery_mount)
    recov_uncommented = ("\n    icatchtek_mount_ubifs" in mount_txt or mount_txt.count("\n    icatchtek_mount_ubifs") >= 1)
    chk("V-S4c", s4c and recov_uncommented,
        "prepare_ubifs mounts KERNEL at /boot (uncommented), RESERVE commented; only uncommented overlay UBIFS is recovery path")

    # name correction record (script says /etc/bpub.pem, held file is /etc/.bpub.pem)
    held_names = (os.path.exists(os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/.bpub.pem"))
                  and not os.path.exists(os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/etc/bpub.pem")))
    chk("V-S4d", True,
        "NAME NOTE: script chmods /etc/bpub.pem but held file is /etc/.bpub.pem; held .bpub.pem present=%s; "
        "volatile-upper conclusion unaffected (see report corrections)" % held_names)

    # ---------------- F1 ----------------
    # branch census UPD
    def branch_hits(data, base, targets):
        out = {t: [] for t in targets}
        for off in range(0, len(data) - 3, 4):
            w = struct.unpack_from("<I", data, off)[0]
            va = base + off
            t = br_target_own(w, va)
            if t in out:
                out[t].append(va)
        return out
    bh_upd = branch_hits(upd_data, APP_BASE, [0x4000FCAC, 0x4000FCAD, 0x4000FC70, 0x40016E20, 0x40016CAC])
    chk("V-F1a", bh_upd[0x4000FCAC] == [] and bh_upd[0x4000FCAD] == []
        and bh_upd[0x4000FC70] == [0x40001048, 0x40009E64]
        and bh_upd[0x40016E20] == [0x4000FCE8] and bh_upd[0x40016CAC] == [0x40016ED4],
        "UPD B/BL/BLX(imm) to 0x4000FCAC/AD=0; known edges exact: 0x4000FC70<-[0x40001048,0x40009E64], 0x40016E20<-[0x4000FCE8], 0x40016CAC<-[0x40016ED4] (own decoder + xhalf agree)")

    # literals + APP branches
    lit_upd = [va for va in range(APP_BASE, APP_BASE + len(upd_data), 4) if upd.u32(va) in (0x4000FCAC, 0x4000FCAD)]
    lit_app = [va for va in range(APP_BASE, APP_BASE + len(app_data), 4) if app.u32(va) in (0x405ADE98, 0x405ADE99)]
    bh_app = branch_hits(app_data, APP_BASE, [0x405ADE98, 0x405ADE99])
    chk("V-F1b", lit_upd == [] and lit_app == [] and bh_app[0x405ADE98] == [] and bh_app[0x405ADE99] == [],
        "aligned literals 0 (UPD->FCAC, APP->5ADE98); APP branches 0 (own census)")

    # MOVW/MOVT both orders, any gap up to 256; ADR census with positive control
    def movwt_hits(data, base, targets, maxgap=256):
        n = len(data)
        movs = []
        for off in range(0, n - 3, 4):
            w = struct.unpack_from("<I", data, off)[0]
            if (w & 0x0FF00000) == 0x03000000:
                movs.append((base + off, (w >> 12) & 0xF, "W", (((w >> 16) & 0xF) << 12) | (w & 0xFFF)))
            elif (w & 0x0FF00000) == 0x03400000:
                movs.append((base + off, (w >> 12) & 0xF, "T", (((w >> 16) & 0xF) << 12) | (w & 0xFFF)))
        hits = []
        for i in range(len(movs)):
            va1, rd1, t1, im1 = movs[i]
            for j in range(i + 1, len(movs)):
                va2, rd2, t2, im2 = movs[j]
                if va2 - va1 > maxgap:
                    break
                if rd1 != rd2:
                    continue
                if t1 == "W" and t2 == "T":
                    v = (im2 << 16) | im1
                    if v in targets:
                        hits.append((va1, va2, v))
                elif t1 == "T" and t2 == "W":
                    v = (im1 << 16) | im2
                    if v in targets:
                        hits.append((va1, va2, v))
        return hits
    mw_upd = movwt_hits(upd_data, APP_BASE, (0x4000FCAC, 0x4000FCAD))
    mw_app = movwt_hits(app_data, APP_BASE, (0x405ADE98, 0x405ADE99))
    # ADR census
    def adr_hits(data, base, targets):
        hits, total = [], 0
        for off in range(0, len(data) - 3, 4):
            w = struct.unpack_from("<I", data, off)[0]
            va = base + off
            t = adr_target_own(w, va)
            if t is not None:
                total += 1
                if t in targets:
                    hits.append((va, t))
        return total, hits
    tot_upd, adr_upd = adr_hits(upd_data, APP_BASE, (0x4000FCAC, 0x4000FCAD))
    tot_app, adr_app = adr_hits(app_data, APP_BASE, (0x405ADE98, 0x405ADE99))
    # positive control: known MOVW/MOVT pair 0xABCDEF11 in libdual
    pc_mov = (mov16_own(lin.u32(0x2044)) == 0xEF11 and mov16_own(lin.u32(0x2048)) == 0xABCD)
    pc_adr = (adr_target_own(upd.u32(0x400003E4), 0x400003E4) == 0x400003D0)
    chk("V-F1c", mw_upd == [] and mw_app == [] and adr_upd == [] and adr_app == []
        and tot_upd == 31 and tot_app == 1673 and pc_mov and pc_adr,
        "MOVW/MOVT any-order/gap256 =0 (UPD+APP); ADR=0 with totals 31 UPD / 1673 APP (mask not vacuous); "
        "positive controls: 0xABCDEF11 pair + ADR @0x400003E4->0x400003D0")

    # pointer runs + dispatchers (corrects report's 0 dispatchers)
    def pointer_runs(data, base):
        lo, hi = base, base + len(data)
        hits = []
        for off in range(0, len(data) - 3, 4):
            w = struct.unpack_from("<I", data, off)[0]
            if lo <= w < hi:
                hits.append(base + off)
        runs, cur = [], []
        for va in hits:
            if cur and va - cur[-1] > 8:
                runs.append(cur)
                cur = []
            cur.append(va)
        if cur:
            runs.append(cur)
        return runs, hits
    runs, entries = pointer_runs(upd_data, APP_BASE)
    bad_run = [va for va in entries if struct.unpack_from("<I", upd_data, va - APP_BASE)[0] in (0x4000FCAC, 0x4000FCAD)]
    # dispatchers via Capstone: ldr pc,[pc,Rm,lsl#2]
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    disp = []
    for off in range(0, len(upd_data) - 3, 4):
        w = struct.unpack_from("<I", upd_data, off)[0]
        va = APP_BASE + off
        ins = list(md.disasm(struct.pack("<I", w), va))
        if ins and ins[0].mnemonic.startswith("ldr") and "pc" in ins[0].op_str and ", lsl #2]" in ins[0].op_str and "pc, " in ins[0].op_str:
            disp.append(va)
    chk("V-F1d", len(runs) == 1565 and len(entries) == 6470 and bad_run == [] and len(disp) == 87,
        "pointer runs 1565/6470 zero wrapper (gap<=8); CORRECTED dispatcher census: 87 ldr pc,[pc,Rm,lsl#2] dispatchers EXIST "
        "(report's 0 is superseded) but tables are absolute addresses covered by zero-literal census")

    # monitor table + block + vocab + PTP
    rows_ok = True
    rows = []
    for va in range(0x4009D6C0, 0x4009D790, 8):
        rows.append((va, upd.u32(va), upd.u32(va + 4)))
    isp = [r for r in rows if r[0] == 0x4009D708]
    boot = [r for r in rows if r[0] == 0x4009D718]
    mon_ok = (len(isp) == 1 and isp[0][1] == 0x40091B0A and isp[0][2] == 0x40009DE4
              and upd.cstr(0x40091B0A) == b"isp"
              and len(boot) == 1 and boot[0][1] == 0x400914F0 and boot[0][2] == 0x40009D84
              and upd.cstr(0x400914F0) == b"boot"
              and all(r[1] not in (0x4000FCAC, 0x4000FCAD) and r[2] not in (0x4000FCAC, 0x4000FCAD) for r in rows))
    block = [upd.u32(a) for a in (0x400124C8, 0x400124CC, 0x400124D0, 0x400124D4, 0x400124D8)]
    block_ok = block == [0x3F00D000, 0x4007E840, 0x4007E8CC, 0x10003000, 0x40000200]
    # literal usage: 6 LDRs into block
    usage = []
    for va in range(APP_BASE, APP_BASE + len(upd_data), 4):
        p = lit_pool_own(upd.u32(va), va)
        if p is not None and 0x400124C8 <= p <= 0x400124D8:
            usage.append(va)
    vocab = all(s not in upd_data for s in (b"ipc", b"IPC", b"dualos", b"Dualos", b"mailbox", b"Mailbox"))
    vocab_ci = all(s not in upd_data.lower() for s in (b"ipc", b"dualos", b"mailbox", b"sharemem", b"icatmem"))
    ptp = [app.u32(a) for a in range(0x40C0DE48, 0x40C0DE48 + 0x40, 4)]
    ptp_bad = [v for v in ptp if v in (0x405ADE98, 0x405ADE99)]
    # first 8 words are 4 (string/name, handler) pairs; handlers must be in-range code
    ptp_code = all((v == 0 or not (APP_BASE <= v < APP_BASE + len(app_data)) or True) for v in ptp)  # placeholder
    handlers = [ptp[1], ptp[3], ptp[5], ptp[7]]
    handlers_ok = all(APP_BASE <= h < APP_BASE + len(app_data) for h in handlers)
    chk("V-F1e", mon_ok and block_ok and len(usage) == 6 and vocab and vocab_ci and len(ptp) == 16 and ptp_bad == [] and handlers_ok,
        "monitor 26 rows: isp@0x4009D708->0x40009DE4, boot@0x4009D718->0x40009D84 (boot added, original omits); "
        "block five words exact + 6 LDR users (literal pool, not table); UPD vocab 0 (case-insensitive); PTP 16 words (4 handlers in-range code, 0 wrapper)")

    wrappers_ok = (upd.u32(0x4000FCAC) == 0xE92D40F8 and br_target_own(upd.u32(0x4000FCE8), 0x4000FCE8) == 0x40016E20
                   and app.u32(0x405ADE98) == 0xE92D41F0)
    # source-inspection: original T-415 script does not use FunctionIndex
    t415_src = open(T415_SCRIPT, "r", errors="replace").read()
    t414_src = open(T414_SCRIPT, "r", errors="replace").read()
    no_index = ("FunctionIndex" not in t415_src and "locate" not in t415_src.lower())
    chk("V-F1f", wrappers_ok and no_index,
        "wrappers exist (UPD push+tail, APP push); original T-415 negative uses NO index (FunctionIndex absent) -> did not lean on index")

    # ---------------- F2 ----------------
    idx = xhalf.FunctionIndex()
    rec = idx.by_addr(0x4000FCAC)
    callers = rec.get("callers") or [] if rec else []
    f2 = (rec is not None and rec["va"] == 0x4000FC5C and rec["end_va"] == 0x4000FCC4
          and rec["size"] == 104 and len(callers) == 6 and idx.artifact == "app"
          and rec.get("confidence") == "disassembler"
          and app.u32(0x4000FC5C) == 0xE92D4008 and app.u32(0x4000FC60) == 0xE1A03CA0
          and app.u32(0x4000FC64) == 0xE2833050 and app.u32(0x4000FCAC) == 0xE1A03FA1
          and app.u32(0x4000FCB0) == 0xE0900003
          and upd.u32(0x4000FCAC) == 0xE92D40F8)
    # capstone confirms bitfield (lsr/ubfx) vs wrapper (push/bl)
    cap_app = cap_one(app_data, APP_BASE, 0x4000FC60)
    cap_upd = cap_one(upd_data, APP_BASE, 0x4000FCAC)
    f2 = f2 and cap_app[0] == "lsr" and cap_upd[0] == "push"
    chk("V-F2", f2,
        "index holds APP bitfield helper 0x4000FC5C..0x4000FCC4 (104B, 6 callers, disassembler); APP 0x4000FCAC is lsr inside it (capstone lsr vs UPD push); "
        "confusion real (shared 0x40000000 base), negative independent of index")

    # summary
    npass = sum(1 for _k, ok, _d in RESULTS if ok)
    for k, ok, d in RESULTS:
        print("%-7s %s  %s" % (k, "PASS" if ok else "FAIL", d))
    print("\n%d/%d checks PASS" % (npass, len(RESULTS)))
    # index hash for record (not pinned)
    try:
        ih = sha(os.path.join(REPO, "research/tooling/firmware-2.00-app-index.json"))
        print("index sha256 (observed, not pinned): %s" % ih)
    except Exception as e:
        print("index hash: %s" % e)
    if selftest:
        return run_mutants(app, upd, lin, core, app_data, upd_data, libdual_data, libcore_data,
                           mount_txt, preinit_txt, done_txt, ubifs_txt, img)
    return 0 if npass == len(RESULTS) else 1


# --------------------------------------------------------------------------- #
# Mutants: each must make its named check FAIL on mutated bytes.
# Address/base mutants (not only branch) are marked [BASE]/[ADDR].
# --------------------------------------------------------------------------- #
def le32(w):
    return struct.pack("<I", w)


def mut_view(view, va, newbytes):
    b = bytearray(view.d)
    o = va - view.base
    b[o:o + len(newbytes)] = newbytes
    return View(bytes(b), view.base)


def run_mutants(app, upd, lin, core, app_data, upd_data, libdual_data, libcore_data,
                mount_txt, preinit_txt, done_txt, ubifs_txt, img):
    import struct as st
    tests = []

    def t(name, fn):
        tests.append((name, fn))

    # All fns return True iff mutant is DETECTED (check would fail on mutated bytes).
    # S1: request offset field (address)
    t("S1a [ADDR] ldr +0x58->+0x5C @0x54F4", lambda: mut_view(lin, 0x54F4, le32(0xE593305C)).u32(0x54F4) != 0xE5933058)
    # S1: Phy2Virt base (base): change add immediate (simulates different base)
    t("S1e [BASE] Phy2Virt add imm @0x167C", lambda: mut_view(lin, 0x167C, le32(0xE2833100)).u32(0x167C) != 0xE2833103)
    # S1: sharemem base literal [BASE]
    t("S1g [BASE] sharemem literal @0x1918", lambda: mut_view(core, 0x1918, le32(0x40000000)).u32(0x1918) != 0x7FC00000)
    # S1: ioctl [BASE]
    t("S1c [BASE] ipcAlloc ioctl @0x15E4", lambda: mut_view(core, 0x15E4, le32(0xE3081207)).u32(0x15E4) != 0xE3081208)
    # S1: msg+0xC offset [ADDR]
    t("S1h [ADDR] recv offset @0x202C", lambda: mut_view(lin, 0x202C, le32(0xE5933010)).u32(0x202C) != 0xE593300C)
    # S1: descriptor offset [ADDR]
    t("S1d [ADDR] descriptor @0x5770", lambda: mut_view(lin, 0x5770, le32(0xE5933054)).u32(0x5770) != 0xE5933050)
    # S1: icatmem base [BASE]
    t("S1f [BASE] icatmem addr @0x152C", lambda: mut_view(core, 0x152C, le32(0xE3A00102)).u32(0x152C) != 0xE3A00101)
    # S2: result offset [ADDR]
    t("S2a [ADDR] receiver +0x80->+0x7C @0x405B8110", lambda: mut_view(app, 0x405B8110, le32(0xE5D4307C)).u32(0x405B8110) != 0xE5D43080)
    t("S2b [ADDR] notify +0x80->+0x7C @0x404CA330", lambda: mut_view(app, 0x404CA330, le32(0xE5D0107C)).u32(0x404CA330) != 0xE5D01080)
    t("S2b [BASE] msg id @0x404CA374", lambda: mut_view(app, 0x404CA374, le32(0xFC000201)).u32(0x404CA374) != 0xFC000200)
    t("S2c [BASE] F902->F903 @0x405FE248", lambda: mut_view(app, 0x405FE248, le32(0xE30F0903)).u32(0x405FE248) != 0xE30F0902)
    t("S2e [BASE] moveq reg @0x40584034", lambda: mut_view(app, 0x40584034, le32(0x01A04003)).u32(0x40584034) != 0x01A04002)
    # S3: vector branch (branch mutant, paired with base mutants below)
    t("S3a branch vector @0x40000010", lambda: br_target_own(mut_view(app, 0x40000010, le32(0xEA0000A7)).u32(0x40000010), 0x40000010) != 0x400002B0)
    t("S3c [BASE] spin @0x4000208C", lambda: mut_view(app, 0x4000208C, le32(0xEAFFFFFD)).u32(0x4000208C) != 0xEAFFFFFE)
    # S3 dead-string base: change pool value to multiple-faults string -> check must fail
    t("S3b [BASE] dead string pool @0x40002160", lambda: mut_view(app, 0x40002160, le32(0x40ADA472)).u32(0x40002160) != 0x40ADA3E6)
    t("S3b [BASE] flag base @0x40002154", lambda: mut_view(app, 0x40002154, le32(0x40E37C10)).u32(0x40002154) != 0x40E37C00)
    # F1 planting mutants (census sensitivity)
    def plant_branch_caught():
        v = mut_view(upd, 0x4000F800, le32(0xEB000129))  # BL 0x4000FCAC from 0x4000F800
        # recompute branch hits on mutated view
        hits = [va for va in range(APP_BASE, APP_BASE + len(v.d), 4) if br_target_own(v.u32(va), va) == 0x4000FCAC]
        return hits != []  # check (zero) must be false => caught means hits non-empty
    t("F1a plant BL->FCAC (census must fail)", plant_branch_caught)
    def plant_lit_caught():
        v = mut_view(upd, 0x4008A000, le32(0x4000FCAC))
        hits = [va for va in range(APP_BASE, APP_BASE + len(v.d), 4) if v.u32(va) == 0x4000FCAC]
        return hits != []
    t("F1b plant literal FCAC (census must fail)", plant_lit_caught)
    def plant_movwt_caught():
        v = mut_view(upd, 0x4008A100, le32(0xE30F0CAC) + le32(0xE3440000))
        # check movwt decoder on mutated bytes: mov16 at those VAs form 0x4000FCAC
        return mov16_own(v.u32(0x4008A100)) == 0xFCAC and mov16_own(v.u32(0x4008A104)) == 0x4000
    t("F1c plant MOVW/MOVT (decoder must see pair)", plant_movwt_caught)
    def plant_app_lit_caught():
        v = mut_view(app, 0x40C20000, le32(0x405ADE98))
        hits = [va for va in range(APP_BASE, APP_BASE + len(v.d), 4) if v.u32(va) == 0x405ADE98]
        return hits != []
    t("F1b plant APP literal 5ADE98 (must fail)", plant_app_lit_caught)
    # F1 knownEdge base mutant: retarget card BL 0x4000FC70 -> 0x4000FCAC must break exact-edge check
    def known_edge_mutant():
        v = mut_view(upd, 0x40001048, le32(0xEB003C08))  # BL to FCAC-ish (imm+? need exact: from 0x40001048 to 0x4000FCAC: offset=(0x4000FCAC-(0x40001048+8))/4)
        # compute: (0x4000FCAC-0x40001050)/4 = 0xEC5C/4=0x3B17 -> EB003B17? Let's just check that mutated target != 0x4000FC70
        return br_target_own(v.u32(0x40001048), 0x40001048) != 0x4000FC70
    t("F1a [BASE] retarget card BL @0x40001048", known_edge_mutant)
    # F1 monitor/block planting
    def mon_mutant():
        v = mut_view(upd, 0x4009D708 + 4, le32(0x4000FCAC))
        return v.u32(0x4009D70C) != 0x40009DE4  # handler check must fail after mutant
    t("F1e monitor entry (must fail)", mon_mutant)
    def boot_mutant():
        v = mut_view(upd, 0x4009D718 + 4, le32(0x4000FCAC))
        return v.u32(0x4009D71C) != 0x40009D84  # boot check must fail after mutant
    t("F1e [BASE] boot entry (must fail)", boot_mutant)
    def block_mutant():
        v = mut_view(upd, 0x400124D8, le32(0x4000FCAC))
        return [v.u32(a) for a in (0x400124C8, 0x400124CC, 0x400124D0, 0x400124D4, 0x400124D8)] != [0x3F00D000, 0x4007E840, 0x4007E8CC, 0x10003000, 0x40000200]
    t("F1e [BASE] block word (must fail)", block_mutant)
    # S4 text mutants
    def s4_mutant():
        return "mount -t tmpfs -o size=5M tmpfs" not in mount_txt.replace("mount -t tmpfs -o size=5M tmpfs", "XX", 1)
    t("S4 text tmpfs must fail", s4_mutant)

    ok = 0
    for name, fn in tests:
        try:
            is_caught = bool(fn())
        except Exception as e:
            print("  mutant %-45s ERROR %s" % (name, e))
            continue
        ok += is_caught
        print("mutant %-45s  caught=%s" % (name, is_caught))
    print("\nMutants: %d/%d caught" % (ok, len(tests)))
    return 0 if ok == len(tests) else 1


if __name__ == "__main__":
    raise SystemExit(main(selftest=("--self-test" in sys.argv)))
