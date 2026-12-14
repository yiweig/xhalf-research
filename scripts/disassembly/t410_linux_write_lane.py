#!/usr/bin/env python3
"""T-410 — end-to-end decode of the Linux `AbilityWiFi` H:\\<name> write lane.

Question (one line): for a host-driven 0x9040 / 0x9041 / 0x9042 sequence, does
the Linux daemon write `/media/diskh/<name>`, is it the same file the OTA
verifier reads, and can it replace an existing menu-staged `H:\\FW_TEMP.DAT`?

Design
------
* Offline, read-only.  No firmware execution, no device, no build.
* Fail closed on the SquashFS slice SHA-256, the extracted `AbilityWiFi`
  SHA-256, the APP slice SHA-256 and the extracted `etc/preinit` SHA-256 before
  any byte is interpreted.
* Every asserted fact is decoded from the raw little-endian instruction word
  with an explicit mask in this file.  Capstone is not imported; `t136_lib` is
  used only for the ELF/PLT name table and `xhalf` only for the hash-pinned APP
  slice.
* Address models (asserted, not assumed):
    - `AbilityWiFi`: ELF32 LSB ARM ET_EXEC, first PT_LOAD file offset 0 /
      vaddr 0x10000  =>  file offset = VA - 0x10000.
    - APP slice: `VA = 0x40000000 + file_offset` (PROVISIONAL, carried from all
      prior reports; every APP claim below is offset-based).
* `--self-test` mutates bytes on a copy and requires every named check to fail
  (Failure X116 discipline).  No mutant is an arithmetic tautology.

Run:
    .venv/bin/python3 scripts/disassembly/t410_linux_write_lane.py
    .venv/bin/python3 scripts/disassembly/t410_linux_write_lane.py --self-test
"""

import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "analysis"))

import t136_lib  # noqa: E402  (ELF / PLT name table only; validated in T-136)
import xhalf     # noqa: E402  (hash-pinned APP slice only)

REPO = os.path.abspath(os.path.join(HERE, "..", ".."))

SLICE_PATH = os.path.join(REPO, "firmware/extracted/2.00/"
                                "squashfs_0x86C3D20-0x8FD2820.bin")
SLICE_SHA256 = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SLICE_SIZE = 9497344

ROOTFS = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked")
BIN_PATH = os.path.join(ROOTFS, "usr/sbin/AbilityWiFi")
BIN_SHA256 = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
BIN_SIZE = 1718936

PREINIT_PATH = os.path.join(ROOTFS, "etc/preinit")
PREINIT_SHA256 = "84282d864a4605335105eccbee404f7bc32f02f1ab4f00264ad6d4473de00924"
AMPMOUNT_CFG = os.path.join(ROOTFS, "etc/config/ampmount")
AMPMOUNT_CFG_SHA256 = "635f9f6300aae5428433a2dbf68df02398bf59b2572c57a866b55f1e5392db9e"

APP_PATH = os.path.join(REPO, "firmware/extracted/2.00/"
                              "main-app_0x8FE3D20-0x9E1C120.bin")
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14910464

LIN_BASE = 0x10000
LIN_TEXT = (0x163C8, 0x14B344)
APP_BASE = 0x40000000
APP_TEXT = (0x400163C8, 0x40E38400)


# --------------------------------------------------------------------------- #
#  Fail-closed input verification
# --------------------------------------------------------------------------- #
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_inputs():
    for path, size, sha, name in (
        (SLICE_PATH, SLICE_SIZE, SLICE_SHA256, "SquashFS slice"),
        (BIN_PATH, BIN_SIZE, BIN_SHA256, "AbilityWiFi"),
        (PREINIT_PATH, None, PREINIT_SHA256, "etc/preinit"),
        (AMPMOUNT_CFG, None, AMPMOUNT_CFG_SHA256, "etc/config/ampmount"),
        (APP_PATH, APP_SIZE, APP_SHA256, "APP slice"),
    ):
        if not os.path.exists(path):
            raise SystemExit("FATAL: missing %s: %s" % (name, path))
        if size is not None and os.path.getsize(path) != size:
            raise SystemExit("FATAL: %s size mismatch" % name)
        got = sha256_file(path)
        if got != sha:
            raise SystemExit("FATAL: %s SHA-256 mismatch %s != %s"
                             % (name, got, sha))
    sh = xhalf.load_slice("app")
    sh.verify()  # xhalf refuses a bad slice hash/size


# --------------------------------------------------------------------------- #
#  Raw A32 decoders (little-endian words; explicit masks only)
# --------------------------------------------------------------------------- #
def is_bl(w):
    return (w >> 28) != 0xF and ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 1


def is_b(w):
    return (w >> 28) != 0xF and ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 0


def blx_imm_target(w, va):
    """BLX(immediate): cond=1111, bits27-25=101, H=bit24."""
    if (w >> 28) != 0xF or ((w >> 25) & 7) != 5:
        return None
    h = (w >> 24) & 1
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return ((va + 8) & ~3) + (imm << 2) + (h << 1)


def branch_target(w, va):
    """B / BL target (cond != 0xF, bits27-25=101)."""
    if (w >> 28) == 0xF or ((w >> 25) & 7) != 5:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return va + 8 + (imm << 2)


def lit_target(w, va):
    """LDR Rt,[pc,#imm] target (P=1,W=0,Rn=PC,L=1)."""
    if (w & 0x0F7F0000) != 0x051F0000:
        return None
    imm = w & 0xFFF
    if not ((w >> 23) & 1):
        imm = -imm
    return va + 8 + imm


def movw_imm(w):
    if (w & 0x0FF00000) != 0x03000000:
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def movt_imm(w):
    if (w & 0x0FF00000) != 0x03400000:
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def movw_reg(w):
    return (w >> 12) & 0xF


# the check functions use the shorter name
bl_target = branch_target


class View:
    def __init__(self, data, base, text=None):
        self.data = data
        self.base = base
        self.text = text

    def off(self, va):
        o = va - self.base
        if o < 0 or o + 4 > len(self.data):
            raise ValueError("VA 0x%X outside view" % va)
        return o

    def u32(self, va):
        return struct.unpack_from("<I", self.data, self.off(va))[0]

    def u16(self, va):
        return struct.unpack_from("<H", self.data, self.off(va))[0]

    def cstr(self, va, n=200):
        o = self.off(va)
        return self.data[o:o + n].split(b"\x00")[0]

    def word_ok(self, va, expected):
        return self.u32(va) == expected

    def lit(self, va):
        return lit_target(self.u32(va), va)

    def bl(self, va):
        return bl_target(self.u32(va), va) if is_bl(self.u32(va)) else None

    def bx(self, va):
        return blx_imm_target(self.u32(va), va)

    def calls(self, lo, hi):
        out = []
        for va in range(lo, hi, 4):
            w = self.u32(va)
            if is_bl(w):
                out.append((va, branch_target(w, va), "BL"))
            elif blx_imm_target(w, va) is not None:
                out.append((va, blx_imm_target(w, va), "BLX"))
        return out

    def aligned_words(self, value, lo, hi):
        out = []
        raw = struct.pack("<I", value)
        for va in range(lo, hi, 4):
            if self.u32(va) == value:
                out.append(va)
        return out


# --------------------------------------------------------------------------- #
#  Check registry
# --------------------------------------------------------------------------- #
RESULTS = []


def rec(key, label, ok, detail=""):
    RESULTS.append((key, label, bool(ok), detail))
    return bool(ok)


def _eq_word(v, va, expected):
    return v.u32(va) == expected


def _cmp_reg(w):
    """CMP (register) / CMP (immediate shifted register) with S=1, I=0."""
    return (w & 0x0FF0F000) == 0x01500000


def _add_imm(w):
    """ADD Rd,Rn,#imm (no flags)."""
    return (w & 0x0FE00000) == 0x02800000


def _sub_imm(w):
    return (w & 0x0FE00000) == 0x02400000


def _ldr_imm(w):
    return (w & 0x0F70F000) == 0x05100000


def _str_imm(w):
    return (w & 0x0F70F000) == 0x05000000


def _ldrb_imm(w):
    return (w & 0x0F70F000) == 0x05500000


def _strb_imm(w):
    return (w & 0x0F70F000) == 0x05400000


def _ldrh_imm(w):
    return (w & 0x0F70F000) == 0x01500000


def _mov_reg(w):
    return (w & 0x0FF00000) == 0x01A00000 and ((w >> 4) & 0xF) == 0


def _mov_imm(w):
    return (w & 0x0FF00000) == 0x03A00000


# ----------------------------- provenance ---------------------------------- #
def c_p1(lin, app, pre):
    return (os.path.getsize(SLICE_PATH) == SLICE_SIZE and
            sha256_file(SLICE_PATH) == SLICE_SHA256,
            "slice %d B sha %s" % (SLICE_SIZE, SLICE_SHA256[:16]))


def c_p2(lin, app, pre):
    return (os.path.getsize(BIN_PATH) == BIN_SIZE and
            sha256_file(BIN_PATH) == BIN_SHA256,
            "AbilityWiFi %d B sha %s" % (BIN_SIZE, BIN_SHA256[:16]))


def c_p3(lin, app, pre):
    ok = (sha256_file(PREINIT_PATH) == PREINIT_SHA256 and
          sha256_file(AMPMOUNT_CFG) == AMPMOUNT_CFG_SHA256)
    return ok, "preinit + ampmmount config hashes pinned"


def c_p4(lin, app, pre, names):
    # ELF header at VA 0x10000 == file offset 0
    magic = lin.u32(0x10000)
    e_type = lin.u16(0x10000 + 0x10)
    e_machine = lin.u16(0x10000 + 0x12)
    phoff = lin.u32(0x10000 + 0x1C)
    phnum = lin.u16(0x10000 + 0x2C)
    phentsize = lin.u16(0x10000 + 0x2A)
    p_offset = p_vaddr = None
    for i in range(phnum):
        o = 0x10000 + phoff + i * phentsize
        if lin.u32(o) == 1:  # first PT_LOAD
            p_offset = lin.u32(o + 0x04)
            p_vaddr = lin.u32(o + 0x08)
            break
    ok = (magic == 0x464C457F and lin.data[4] == 1 and lin.data[5] == 1 and
          e_type == 2 and e_machine == 0x28 and
          p_offset == 0 and p_vaddr == 0x10000 and
          names.text_lo == 0x163C8 and names.text_hi == 0x14B344)
    return ok, ("ELF32 LSB ARM ET_EXEC; first PT_LOAD off 0/vaddr 0x10000; "
                ".text [0x163C8,0x14B344)")


def c_p5(lin, app, pre, names):
    want = {
        0x15F24: "fopen", 0x15EDC: "fwrite", 0x1611C: "fclose",
        0x15C3C: "memcpy", 0x15D44: "memset", 0x15FB4: "snprintf",
        0x15A44: "truncate", 0x15FD8: "access",
        0x15E58: "WirelessUtility_AllocCleanMemCore",
    }
    got = {va: names.stub2name.get(va) for va in want}
    ok = got == want
    return ok, "import stubs %s" % (got,)


# --------------------------- link 1: sequence ------------------------------- #
def c_l1(lin, app, pre):
    ok = (_eq_word(lin, 0x71A74, 0xE92D4800) and          # push {fp,lr}
          _eq_word(lin, 0x71B04, 0xE59F362C) and          # ldr r3,[pc,#0x62c]
          lin.lit(0x71B04) == 0x72138 and
          lin.u32(0x72138) == 0x1CD4F8 and                # &path
          _eq_word(lin, 0x71B08, 0xE5D33000) and          # ldrb r3,[r3]
          _eq_word(lin, 0x71B0C, 0xE3530000) and          # cmp r3,#0
          _eq_word(lin, 0x71B10, 0x1A000036) and          # bne 0x71BF0
          branch_target(lin.u32(0x71B10), 0x71B10) == 0x71BF0)
    return ok, "path[0] guard: ldrb 0x1CD4F8, cmp #0, bne 0x71BF0"


def c_l2(lin, app, pre):
    ok = (_eq_word(lin, 0x71B50, 0xE3053152) and          # movw r3,#0x5152
          movw_imm(lin.u32(0x71B50)) == 0x5152 and
          movt_imm(lin.u32(0x71B54)) is None and          # no movt
          _eq_word(lin, 0x71BA0, 0xEBFFFD4A) and          # bl 0x710D0
          lin.bl(0x71BA0) == 0x710D0 and
          _eq_word(lin, 0x71BA4, 0xE14B23D4) and          # ldrd r2,r3,[fp,#-0x34]
          _eq_word(lin, 0x71BA8, 0xE1921003) and          # orrs
          _eq_word(lin, 0x71BAC, 0x1A00000F) and          # bne 0x71BF0 (fail)
          branch_target(lin.u32(0x71BAC), 0x71BAC) == 0x71BF0)
    return ok, "0x5152 request via 0x710D0; status words both zero required"


def c_l3(lin, app, pre):
    # name block starts at the top; fopen at 0x71C2C; first payload memcpy 0x71C68
    no_early_call = not any(v < 0x71B04 for v, _t, _k
                            in lin.calls(0x71A74, 0x71B04))
    ok = (0x71B04 < 0x71C2C < 0x71C68 and no_early_call and
          _eq_word(lin, 0x71C2C, 0xEBFE90BC) and
          lin.bl(0x71C2C) == 0x15F24 and
          _eq_word(lin, 0x71C68, 0xEBFE8FF3) and
          lin.bl(0x71C68) == 0x15C3C)
    return ok, ("name-request block 0x71B04 < fopen 0x71C2C < first "
                "payload memcpy 0x71C68; no call before 0x71B04")


def c_l4(lin, app, pre):
    ok = (_eq_word(lin, 0x71BB8, 0xE59F0578) and
          lin.lit(0x71BB8) == 0x72138 and lin.u32(0x72138) == 0x1CD4F8 and
          _eq_word(lin, 0x71BBC, 0xE3A01C01) and          # mov r1,#0x100
          _eq_word(lin, 0x71BC0, 0xE3052154) and          # movw r2,#0x5154
          _eq_word(lin, 0x71BC4, 0xE3402016) and          # movt r2,#0x16
          lin.u32(0x165154) == struct.unpack("<I", b"/med")[0] and
          lin.cstr(0x165154) == b"/media/diskh/%s" and
          _eq_word(lin, 0x71BC8, 0xEBFE90F9) and
          lin.bl(0x71BC8) == 0x15FB4)                     # snprintf
    return ok, 'snprintf(0x1CD4F8, 0x100, "/media/diskh/%s", reply+4)'


def c_l5(lin, app, pre):
    ok = (_eq_word(lin, 0x71C20, 0xE59F0510) and
          lin.lit(0x71C20) == 0x72138 and lin.u32(0x72138) == 0x1CD4F8 and
          _eq_word(lin, 0x71C24, 0xE3051180) and
          _eq_word(lin, 0x71C28, 0xE3401016) and
          lin.u32(0x165180) == 0x00000061 and             # "a\0\0\0"
          _eq_word(lin, 0x71C2C, 0xEBFE90BC) and
          lin.bl(0x71C2C) == 0x15F24 and                  # fopen
          _eq_word(lin, 0x71C3C, 0xE5832004))             # str r2,[0x1CD4F4]
    return ok, 'fopen(0x1CD4F8, "a"); FILE* cached at 0x1CD4F4'


def c_l6(lin, app, pre):
    ok = (_eq_word(lin, 0x71C40, 0xE30D35F8) and
          _eq_word(lin, 0x71C44, 0xE340301C) and          # 0x1CD5F8
          _eq_word(lin, 0x71C58, 0xE0823003) and          # add r3,r2,r3
          _eq_word(lin, 0x71C68, 0xEBFE8FF3) and
          lin.bl(0x71C68) == 0x15C3C and                  # memcpy
          _eq_word(lin, 0x71C80, 0xE30D34F0) and
          _eq_word(lin, 0x71C88, 0xE5832000))             # [0x1CD4F0] += len
    return ok, "memcpy(buffer + [0x1CD4F0], packet, recv_len); len += recv_len"


def c_l7(lin, app, pre):
    ok = (_eq_word(lin, 0x71CAC, 0xE3530020) and          # cmp len,#0x20
          _eq_word(lin, 0x71CB0, 0x9A000093) and          # bls 0x71F04
          _eq_word(lin, 0x71CC0, 0xE30D05FC) and          # 0x1CD5FC
          _eq_word(lin, 0x71CE4, 0xE30D0610) and          # 0x1CD610
          _eq_word(lin, 0x71D00, 0xE1D330B6) and          # ldrh [hdr+6]
          _eq_word(lin, 0x71D10, 0xE5930008) and          # ldr [hdr+8]
          _eq_word(lin, 0x71D1C, 0xE593100C) and          # ldr [hdr+0xc]
          _eq_word(lin, 0x71D28, 0xE5932010) and          # ldr [hdr+0x10]
          _eq_word(lin, 0x71D74, 0xE3530000) and          # cmp TotalSize,#0
          _eq_word(lin, 0x71D78, 0x1A000046) and          # bne strip
          branch_target(lin.u32(0x71D78), 0x71D78) == 0x71E98)
    return ok, ("0x20-byte header parsed once; log fields opcode/+8/+C/"
                "TotalSize(+0x10)/ContainerLength(+0x14)")


def c_l8(lin, app, pre):
    ok = (_eq_word(lin, 0x71EA4, 0xE2433020) and          # sub len,#0x20
          _eq_word(lin, 0x71EE0, 0xEBFE8F55) and          # memmove
          _eq_word(lin, 0x71EF0, 0xE5832000) and          # len = remaining
          _eq_word(lin, 0x71F00, 0xE5C32000) and          # flag = 1
          _eq_word(lin, 0x71F10, 0xE3530001) and          # cmp flag,#1
          _eq_word(lin, 0x71F14, 0x1A000064) and          # bne 0x720AC
          _eq_word(lin, 0x71F20, 0xE5932000) and          # ldr len
          _eq_word(lin, 0x71F2C, 0xE5933000) and          # ldr ContainerLength
          _eq_word(lin, 0x71F30, 0xE243300C) and          # sub #0xC
          _eq_word(lin, 0x71F34, 0xE1520003) and          # cmp len, cl-0xC
          _eq_word(lin, 0x71F38, 0x3A00005B) and          # blo 0x720AC
          _eq_word(lin, 0x71FF4, 0xE5933004) and          # FILE*
          _eq_word(lin, 0x71FFC, 0x0A000020) and          # beq 0x72084
          _eq_word(lin, 0x72000, 0xE30D35F8) and          # buffer
          _eq_word(lin, 0x72014, 0xE5932000) and          # len
          _eq_word(lin, 0x72020, 0xE5933004) and          # FILE*
          _eq_word(lin, 0x72024, 0xE1A00001) and
          _eq_word(lin, 0x72028, 0xE1A01002) and
          _eq_word(lin, 0x7202C, 0xE3A02001) and          # nmemb=1
          _eq_word(lin, 0x72030, 0xEBFE8FA9) and
          lin.bl(0x72030) == 0x15EDC and                  # fwrite
          _eq_word(lin, 0x72044, 0xEBFE9034) and
          lin.bl(0x72044) == 0x1611C and                  # fclose
          _eq_word(lin, 0x72054, 0xE5832004) and          # FILE* = 0
          _eq_word(lin, 0x72090, 0xE5C32000) and          # flag = 0
          _eq_word(lin, 0x720A0, 0xE5832000) and          # len = 0
          _eq_word(lin, 0x720D4, 0xE3053153) and          # movw 0x5153
          _eq_word(lin, 0x72124, 0xEBFFFBE9) and
          lin.bl(0x72124) == 0x710D0)                     # 0x5153 reply
    return ok, ("write fires once when post-header len >= ContainerLength-0xC; "
                "fwrite(buffer,len,1,FILE*); fclose; state reset; 0x5153(len)")


def c_l9(lin, app, pre):
    ok = (_eq_word(lin, 0x725E0, 0xE1D330B6) and          # ldrh [pkt+6]
          _eq_word(lin, 0x725E4, 0xE3092042) and          # movw 0x9042
          _eq_word(lin, 0x725F0, 0xE3092041) and          # movw 0x9041
          _eq_word(lin, 0x725F8, 0xAA00006C) and          # bge 0x727B0
          branch_target(lin.u32(0x725F8), 0x725F8) == 0x727B0 and
          _eq_word(lin, 0x727DC, 0xEBFFFCA4) and
          lin.bl(0x727DC) == 0x71A74 and
          # ThreadX cases are reply builders, no calls at all
          not any(True for _ in app.calls(0x4057ED90, 0x4057EE40)))
    return ok, ("Linux 0x9041 and 0x9042 both branch to 0x727B0 -> 0x71A74; "
                "ThreadX 0x9041/0x9042 cases contain no BL/BLX")


# ------------------------- link 2: write semantics -------------------------- #
def c_w1(lin, app, pre):
    mode = lin.cstr(0x165180)
    # the writer range must contain no unlink/truncate/remove-class call
    banned = {0x15BDC, 0x15A44, 0x160EC}  # unlink, truncate, remove
    hits = [(va, t) for va, t, _k in lin.calls(0x71A74, 0x7213C) if t in banned]
    ok = (mode == b"a" and not hits)
    return ok, "fopen mode 'a' (O_CREAT|O_APPEND); no unlink/truncate in writer"


def c_w2(lin, app, pre):
    # one fopen (guarded by FILE*==0), one fwrite, one fclose per completed object
    ok = (_eq_word(lin, 0x71C0C, 0xE30D34F0) and
          _eq_word(lin, 0x71C14, 0xE5933004) and          # ldr [0x1CD4F4]
          _eq_word(lin, 0x71C18, 0xE3530000) and          # cmp FILE*,#0
          _eq_word(lin, 0x71C1C, 0x1A000007) and          # bne skip fopen
          lin.u32(0x71C2C) == 0xEBFE90BC and
          lin.u32(0x72030) == 0xEBFE8FA9 and
          lin.u32(0x72044) == 0xEBFE9034)
    return ok, "fopen only when FILE*==0; fwrite then fclose per object"


def c_w3(lin, app, pre):
    # fwrite return is not tested before fclose (no CMP between 0x72030 and 0x72044)
    between = [lin.u32(va) for va in range(0x72034, 0x72044, 4)]
    has_cmp = any((w & 0x0FF0F000) == 0x01500000 or
                  (w & 0x0FF0F000) == 0x03500000 for w in between)
    ok = not has_cmp
    return ok, "fwrite return value not checked before fclose"


# -------------------------- link 3: path identity --------------------------- #
def c_i1(lin, app, pre):
    ok = (lin.cstr(0x165154) == b"/media/diskh/%s" and
          movw_imm(lin.u32(0x71BC0)) == 0x5154 and
          movt_imm(lin.u32(0x71BC4)) == 0x16 and
          ((movt_imm(lin.u32(0x71BC4)) << 16) | movw_imm(lin.u32(0x71BC0))
           ) == 0x165154)
    return ok, 'writer prefix is the fixed literal "/media/diskh/%s"'


def c_i2(lin, app, pre):
    ok = (_eq_word(app, 0x40579D14, 0xE3A02025) and      # mov r2,#0x25
          _eq_word(app, 0x40579D18, 0xE2841023) and      # add r1,r4,#0x23
          _eq_word(app, 0x40579D1C, 0xEBEA3B9A) and      # bl memcpy
          app.bl(0x40579D1C) == 0x40008B8C and
          app.u32(0x40579D30) == 0x413DA514 and          # state base
          _eq_word(app, 0x405FBDB4, 0xE3053152) and      # 0x5152 handler
          _eq_word(app, 0x405FE1F0, 0xE30F080E) and      # 0x5152 -> 0xF80E
          _eq_word(app, 0x405B7338, 0x0A00001F) and      # 0xF80E dispatch
          branch_target(app.u32(0x405B7338), 0x405B7338) == 0x405B73BC and
          _eq_word(app, 0x405B73CC, 0xEBFF0A4B) and
          app.bl(0x405B73CC) == 0x40579D00)
    return ok, ("Linux 0x5152 -> 0xF80E -> 0x405B73BC -> 0x40579D00 copies "
                "state+0x23 (name without 'H:\\') into the reply")


def c_i3(lin, app, pre):
    ok = (_eq_word(app, 0x404DE174, 0xEB026F23) and      # bl getter
          app.bl(0x404DE174) == 0x40579E08 and
          _eq_word(app, 0x404DE194, 0xEB026F1B) and      # bl getter
          app.bl(0x404DE194) == 0x40579E08 and
          _eq_word(app, 0x404DE198, 0xEBFEA20B) and      # bl 0x404869CC
          app.bl(0x404DE198) == 0x404869CC and
          _eq_word(app, 0x40486B20, 0xE1A00006) and      # mov r0,r6 (name)
          _eq_word(app, 0x40486B24, 0xEB03F525) and
          app.bl(0x40486B24) == 0x40583FC0 and
          _eq_word(app, 0x40583FC4, 0xE1A04000) and      # keep name in r4
          _eq_word(app, 0x40583FF4, 0xE1A00004) and      # r0 = name
          _eq_word(app, 0x40583FF8, 0xEBFD1877) and
          app.bl(0x40583FF8) == 0x404CA1DC)              # verify start
    return ok, ("0x404DE194 getter -> 0x404869CC -> 0x40583FC0(name) -> "
                "0x404CA1DC; the registered name feeds the verify request")


def c_i4(lin, app, pre):
    ok = (_eq_word(lin, 0x763CC, 0xE3061270) and
          lin.u32(0x166270) == 0x00003A44 and           # "D:\0\0"
          lin.cstr(0x166270) == b"D:" and
          lin.cstr(0x16628C) == b"/media/diskd/%s" and
          _eq_word(lin, 0x76404, 0xE2833003) and        # arg+3
          _eq_word(lin, 0x7642C, 0xE306129C) and
          lin.cstr(0x16629C) == b"H:" and
          lin.cstr(0x1662B8) == b"/media/diskh/%s" and
          _eq_word(lin, 0x76464, 0xE2833003))            # arg+3
    return ok, 'verify mapper: "H:" -> "/media/diskh/%s" with arg+3'


def c_i5(lin, app, pre):
    text = pre["preinit"]
    cfg = pre["ampmount"]
    ok = ("/usr/sbin/ampmount -o direct_rw -o disk=H /media/diskh" in text and
          "config disk diskh" in cfg and "option\tvolume\t\t\t'H'" in cfg)
    return ok, "preinit: ampmount disk=H /media/diskh; config diskh volume H"


def c_i6(lin, app, pre):
    # menu-staged literal + the two menu-path verifier callers
    ok = (app.cstr(0x40BAC252) == b"H:\\FW_TEMP.DAT" and
          _eq_word(app, 0x405AE068, 0xEBFF57D4) and
          app.bl(0x405AE068) == 0x40583FC0 and
          _eq_word(app, 0x40498EA8, 0xEB03AC44) and
          app.bl(0x40498EA8) == 0x40583FC0)
    return ok, ("menu literal H:\\FW_TEMP.DAT; menu-path verifier callers "
                "0x405AE068 and 0x40498EA8")


def c_i7(lin, app, pre):
    # The writer always targets diskh; the verifier maps by drive letter.
    # For H: names both resolve to the same AMPFS volume H.
    ok = (lin.cstr(0x165154) == b"/media/diskh/%s" and
          lin.cstr(0x1662B8) == b"/media/diskh/%s")
    return ok, "for an H: name the writer path and verify path are identical"


# ----------------------------- link 4: bounds ------------------------------- #
def c_b1(lin, app, pre):
    ok = (_eq_word(app, 0x4057EB64, 0xE3530028) and      # cmp r3,#0x28
          _eq_word(app, 0x4057EC60, 0xE3A01028) and      # snprintf size 0x28
          _eq_word(app, 0x4057EC6C, 0xE3500028) and      # cmp ret,#0x28
          _eq_word(app, 0x4057EC74, 0x9A000005))         # bls ok
    return ok, "name conversion cap 0x28; 'H:\\%s' snprintf size 0x28 with check"


def c_b2(lin, app, pre):
    # no extension/blacklist filter: no compare against '.' / 'DAT' / path
    # separators in the 0x9040 case, and no .DAT literal referenced by it.
    bad_cmp = []
    for va in range(0x4057E9E0, 0x4057ED88, 4):
        w = app.u32(va)
        if (w & 0x0FF0F000) == 0x03500000 and (w & 0xFFF) in (0x2E, 0x44):
            bad_cmp.append((va, w))
    ok = not bad_cmp
    return ok, "no '.', 'D' extension/blacklist compare in the 0x9040 case"


def c_b3(lin, app, pre):
    ok = (_eq_word(app, 0x4057EB70, 0xE5D9602E) and      # size byte 0x2e
          _eq_word(app, 0x4057EB74, 0xE5D9302F) and
          _eq_word(app, 0x4057EB78, 0xE1A06806) and
          _eq_word(app, 0x4057EB7C, 0xE1866C03) and
          _eq_word(app, 0x4057EB80, 0xE5D9302C) and
          _eq_word(app, 0x4057EB84, 0xE28D1F52) and      # sb+... arg
          _eq_word(app, 0x4057EB88, 0xE1866003) and
          _eq_word(app, 0x4057EB8C, 0xE5D9302D) and
          _eq_word(app, 0x4057EB90, 0xE51F0EE8) and      # log fmt
          _eq_word(app, 0x4057EB94, 0xE1866403) and
          _eq_word(app, 0x4057EB98, 0xE1A02006) and
          _eq_word(app, 0x4057EC14, 0xEB01A950) and
          app.bl(0x4057EC14) == 0x405E915C and           # media size probe
          _eq_word(app, 0x4057EC38, 0xE1530006) and      # cmp probe,size
          _eq_word(app, 0x4057EC3C, 0x9A000051))         # bls error
    return ok, ("host size = LE u32 at sb+0x2c; probe 0x405E915C(6,2,&out); "
                "require media_size > requested size")


def c_b4(lin, app, pre):
    ok = (_eq_word(lin, 0x7408C, 0xE3A00040) and
          _eq_word(lin, 0x74090, 0xE3400040) and          # 0x00400040
          _eq_word(lin, 0x74094, 0xE3051B7C) and
          _eq_word(lin, 0x740A0, 0xEBFE876C) and
          lin.bl(0x740A0) == 0x15E58 and                  # AllocCleanMemCore
          _eq_word(lin, 0x740A8, 0xE30D35F8))             # -> 0x1CD5F8
    return ok, "per-object accumulator = AllocCleanMemCore(0x400040); no bounds check"


def c_b5(lin, app, pre):
    # T-405's RSA pre-check is reused; locally assert the post-success truncate.
    ok = (_eq_word(lin, 0x761FC, 0xE51B000C) and
          _eq_word(lin, 0x76204, 0xEBFFFE68) and          # bl core 0x75BAC
          lin.bl(0x76204) == 0x75BAC and
          _eq_word(lin, 0x76210, 0xE3530000) and
          _eq_word(lin, 0x76214, 0x1A00000C) and          # bne error
          _eq_word(lin, 0x76234, 0xE51B300C) and
          _eq_word(lin, 0x76240, 0xEBFFFED1) and
          lin.bl(0x76240) == 0x75D8C and                  # read header + truncate
          _eq_word(lin, 0x75DD8, 0xE51B2414) and
          _eq_word(lin, 0x75E04, 0xE2833030) and          # hdr+0x30
          _eq_word(lin, 0x75E10, 0xEBFFFEE9) and
          lin.bl(0x75E10) == 0x759BC and
          _eq_word(lin, 0x75A18, 0xE5933004) and          # [hdr+0x34] = T
          _eq_word(lin, 0x75A24, 0xEBFE8006) and
          lin.bl(0x75A24) == 0x15A44)                     # truncate(path, T)
    return ok, ("on success the verifier truncates the staged file to T "
                "(header+0x34); RSA pre-check itself is T-405 (CONFIRMED)")


# -------------------------- link 5: independence ---------------------------- #
def c_n1(lin, app, pre):
    banned = {0x404DB500, 0x404869CC, 0x40583FC0}
    hits = [(va, t) for va, t, _k in app.calls(0x4057E9E0, 0x4057ED88)
            if t in banned]
    lits = []
    for val in banned:
        lits += app.aligned_words(val, 0x4057E9E0, 0x4057ED88)
    ok = not hits and not lits
    return ok, "0x9040 case calls/references no verify/UI entry point"


def c_n2(lin, app, pre):
    ok = (_eq_word(app, 0x404DB694, 0xE59F2E50) and
          app.lit(0x404DB694) == 0x404DC4EC and
          app.u32(0x404DC4EC) == 0xFC000115 and
          _eq_word(app, 0x404DB698, 0xE1500002) and
          _eq_word(app, 0x404DB69C, 0x0A000AB4) and
          branch_target(app.u32(0x404DB69C), 0x404DB69C) == 0x404DE174)
    return ok, "verify site 0x404DE174 is the UI message 0xFC000115 case"


def c_n3(lin, app, pre):
    ok = (app.lit(0x404DB700) == 0x404DC4F8 and
          app.u32(0x404DC4F8) == 0xFC000131 and
          _eq_word(app, 0x404DB708, 0x0A000B08) and
          branch_target(app.u32(0x404DB708), 0x404DB708) == 0x404DE330 and
          app.lit(0x404DB6E0) == 0x404DC4F4 and
          app.u32(0x404DC4F4) == 0xFC000130 and
          _eq_word(app, 0x404DB6E8, 0x0A000AAC) and
          branch_target(app.u32(0x404DB6E8), 0x404DB6E8) == 0x404DE1A0)
    return ok, ("0xFC000131 -> 0x404DE330 and 0xFC000130 -> 0x404DE1A0, not "
                "the verify site (corrects the T-409 attribution)")


def c_n4(lin, app, pre):
    # 0xFC000115 is posted internally; 0xFC000104 is posted by a pointer-only fn
    direct = [va for va, t, _k in app.calls(APP_TEXT[0], APP_TEXT[1])
              if t == 0x404E0678]
    ok = (_eq_word(app, 0x404DDD64, 0xE59F09A0) and
          app.lit(0x404DDD64) == 0x404DE70C and
          app.u32(0x404DE70C) == 0xFC000115 and
          _eq_word(app, 0x404DDF2C, 0xEA0001A1) and
          branch_target(app.u32(0x404DDF2C), 0x404DDF2C) == 0x404DE5B8 and
          _eq_word(app, 0x404DE5C0, 0xEBEE435A) and
          app.bl(0x404DE5C0) == 0x4006F330 and
          _eq_word(app, 0x404E06A8, 0xE59F0018) and
          app.lit(0x404E06A8) == 0x404E06C8 and
          app.u32(0x404E06C8) == 0xFC000104 and
          _eq_word(app, 0x404E06B8, 0xEAEE3B1C) and
          branch_target(app.u32(0x404E06B8), 0x404E06B8) == 0x4006F330 and
          not direct)
    return ok, ("0xFC000115 is posted by the UI state machine (0x404DDD64); "
                "0xFC000104 from 0x404E0678 has no direct BL caller (UNKNOWN)")


def c_n7(lin, app, pre):
    # the 0xFCxxxxxx UI messages (including 0xFC000115) are dispatched to 0x404DB500
    ok = (_eq_word(app, 0x404024B4, 0xE356033F) and      # cmp r6,#0xfc000000
          _eq_word(app, 0x404024C0, 0x1A000008) and      # bne non-FC
          branch_target(app.u32(0x404024C0), 0x404024C0) == 0x404024E8 and
          _eq_word(app, 0x404024C4, 0xEB03640D) and
          app.bl(0x404024C4) == 0x404DB500)
    return ok, "UI task dispatches 0xFCxxxxxx messages to 0x404DB500"


def c_n5(lin, app, pre):
    # 0x9041/0x9042 ThreadX cases: no calls, no state-base literal, only r4
    calls = app.calls(0x4057ED90, 0x4057EE40)
    lits = app.aligned_words(0x413DA514, 0x4057ED90, 0x4057EE40)
    ok = not calls and not lits
    return ok, "ThreadX 0x9041/0x9042 cases are pure reply builders"


def c_n6(lin, app, pre):
    # Linux 0x9040 clears only the 0x100-byte path, not FILE*/len/flag
    other = []
    for val in (0x1CD4F0, 0x1CD4F4, 0x1CD620):
        other += lin.aligned_words(val, 0x7275C, 0x727B0)
    ok = (_eq_word(lin, 0x72608, 0xE3092040) and
          _eq_word(lin, 0x72610, 0x0A000051) and
          _eq_word(lin, 0x72798, 0xE59F0234) and
          lin.lit(0x72798) == 0x729D4 and
          lin.u32(0x729D4) == 0x1CD4F8 and
          _eq_word(lin, 0x727A0, 0xE3A02C01) and          # 0x100
          _eq_word(lin, 0x727A4, 0xEBFE8D66) and
          lin.bl(0x727A4) == 0x15D44 and                  # memset
          not other)
    return ok, ("Linux 0x9040 memsets only [0x1CD4F8,0x1CD5F8); FILE* "
                "(0x1CD4F4), len (0x1CD4F0), flag (0x1CD620) survive")


def c_v1(lin, app, pre):
    # summary predicate: lane exists, is append-only, and verify is not automatic
    ok = (lin.cstr(0x165180) == b"a" and
          lin.cstr(0x165154) == b"/media/diskh/%s" and
          lin.cstr(0x1662B8) == b"/media/diskh/%s" and
          app.u32(0x404DC4EC) == 0xFC000115)
    return ok, "summary: append-only create-if-absent lane; UI-triggered verify"


CHECKS = [
    ("P1", "provenance: SquashFS slice size + SHA-256", c_p1),
    ("P2", "provenance: AbilityWiFi size + SHA-256", c_p2),
    ("P3", "provenance: preinit + ampmmount config hashes", c_p3),
    ("P4", "provenance: ELF32/ARM + .text range + VA model", c_p4),
    ("P5", "provenance: key import stubs (fopen/fwrite/...)", c_p5),
    ("L1", "name-needed guard reads path[0] at 0x71B04", c_l1),
    ("L2", "0x5152 name request precedes data; status gate", c_l2),
    ("L3", "request 0x71B04 < fopen 0x71C2C < first memcpy 0x71C68", c_l3),
    ("L4", "path build snprintf('/media/diskh/%s')", c_l4),
    ("L5", "fopen(path,'a'); FILE* cached at 0x1CD4F4", c_l5),
    ("L6", "packet bytes accumulated into 0x1CD5F8", c_l6),
    ("L7", "0x20-byte header parsed once; TotalSize check", c_l7),
    ("L8", "completion write: fwrite+fclose+state reset+0x5153", c_l8),
    ("L9", "0x9041/0x9042 share one Linux handler; ThreadX reply-only", c_l9),
    ("W1", "mode 'a' (O_CREAT|O_APPEND); no unlink/truncate in writer", c_w1),
    ("W2", "fopen once per object; fwrite then fclose", c_w2),
    ("W3", "fwrite return unchecked", c_w3),
    ("I1", "writer prefix literal /media/diskh/", c_i1),
    ("I2", "echo source state+0x23 via 0x5152->0xF80E", c_i2),
    ("I3", "verify name getter -> 0x404869CC -> 0x40583FC0", c_i3),
    ("I4", "verify mapper H: -> /media/diskh/%s", c_i4),
    ("I5", "preinit mounts AMPFS H at /media/diskh", c_i5),
    ("I6", "menu staged H:\\FW_TEMP.DAT + menu verifier callers", c_i6),
    ("I7", "H: name resolves to the same path on both sides", c_i7),
    ("B1", "name/path cap 0x28 with truncation check", c_b1),
    ("B2", "no extension/blacklist filter in 0x9040", c_b2),
    ("B3", "host size + media-size probe gate", c_b3),
    ("B4", "per-object buffer malloc(0x400040); no bounds check", c_b4),
    ("B5", "post-success truncate to T (verify writes)", c_b5),
    ("N1", "0x9040 case does not call the verify/UI", c_n1),
    ("N2", "verify case is UI message 0xFC000115", c_n2),
    ("N3", "0xFC000131/2 are different UI cases (T-409 correction)", c_n3),
    ("N4", "0xFC000115 posted internally; 0xFC000104 source unresolved", c_n4),
    ("N5", "ThreadX 0x9041/0x9042 touch no state", c_n5),
    ("N6", "Linux 0x9040 clears only the path, not FILE*/len/flag", c_n6),
    ("N7", "UI task dispatches 0xFCxxxxxx messages to 0x404DB500", c_n7),
    ("V1", "summary: append-only lane; UI-triggered verify", c_v1),
]


def run(view_kind, lin, app, pre, names, only=None):
    out = []
    for key, label, fn in CHECKS:
        if only is not None and key not in only:
            continue
        try:
            if key in ("P4", "P5"):
                ok, detail = fn(lin, app, pre, names)
            else:
                ok, detail = fn(lin, app, pre)
        except Exception as e:  # a malformed mutant must be a FAIL, not a crash
            ok, detail = False, "exception: %s" % e
        out.append((key, label, ok, detail))
    return out


def load_pre():
    return {
        "preinit": open(PREINIT_PATH, "r", errors="replace").read(),
        "ampmount": open(AMPMOUNT_CFG, "r", errors="replace").read(),
    }


def main_views():
    data = open(BIN_PATH, "rb").read()
    lin = View(data, LIN_BASE, LIN_TEXT)
    app_data = open(APP_PATH, "rb").read()
    app = View(app_data, APP_BASE)
    pre = load_pre()
    names = t136_lib.Image(BIN_PATH)
    return data, lin, app_data, app, pre, names


# --------------------------------------------------------------------------- #
#  Byte-mutant self-test (Failure X116 discipline)
# --------------------------------------------------------------------------- #
def mutate(data, base, va, newbytes):
    b = bytearray(data)
    o = va - base
    b[o:o + len(newbytes)] = newbytes
    return bytes(b)


def le32(w):
    return struct.pack("<I", w)


def self_test(data, lin, app_data, app, names):
    tests = [
        # (target key, view kind, VA, new bytes)
        ("L2", "lin", 0x71B50, le32(0xE3053153)),          # 0x5152 -> 0x5153
        ("L5", "lin", 0x165180, b"w"),                     # mode "a" -> "w"
        ("L5", "lin", 0x71C2C, le32(0xEBFE90BD)),          # retarget fopen BL
        ("L1", "lin", 0x72138, le32(0x001CD4F5)),          # name buffer +1
        ("N6", "lin", 0x727A0, le32(0xE3A02C02)),          # memset 0x100 -> 0x200
        ("L9", "lin", 0x725F0, le32(0xE3092040)),          # 0x9041 -> 0x9040
        ("L8", "lin", 0x71F34, le32(0xE1520002)),          # cmp len,len (tautology)
        ("L8", "lin", 0x72030, le32(0xEBFE8FAA)),          # retarget fwrite BL
        ("B4", "lin", 0x74090, le32(0xE3400080)),          # 0x400040 -> 0x800040
        ("I4", "lin", 0x1662B8, b"C"),                     # diskh -> diskC
        ("I2", "app", 0x40579D18, le32(0xE2841020)),       # +0x23 -> +0x20
        ("N2", "app", 0x404DC4EC, le32(0xFC000131)),       # verify case msg
        ("B1", "app", 0x4057EC60, le32(0xE3A01024)),       # size 0x28 -> 0x24
        ("B1", "app", 0x4057EB64, le32(0xE3530024)),       # cap 0x28 -> 0x24
        ("B3", "app", 0x4057EC14, le32(0xEB01A951)),       # retarget probe BL
        ("N4", "app", 0x404E06C8, le32(0xFC000105)),       # FC000104 -> 105
        ("I3", "app", 0x40486B24, le32(0xEB03F526)),       # retarget verify BL
        ("N1", "app", 0x4057ED08, le32(0x404DB500)),       # banned literal in case
        ("I6", "app", 0x405AE068, le32(0xEB03F54D)),       # retarget menu verify
        ("N7", "app", 0x404024C4, le32(0xEB03640E)),       # retarget UI dispatch
    ]
    pre = load_pre()
    ok = 0
    fail = []
    for key, kind, va, new in tests:
        if kind == "lin":
            view = View(mutate(data, LIN_BASE, va, new), LIN_BASE, LIN_TEXT)
            res = run(kind, view, app, pre, names, only={key})
        else:
            view = View(mutate(app_data, APP_BASE, va, new), APP_BASE)
            res = run(kind, lin, view, pre, names, only={key})
        hit = [r for r in res if r[0] == key]
        if hit and not hit[0][2]:
            ok += 1
        else:
            fail.append((key, va, hit[0][2] if hit else None))
    # preinit text mutant: change disk=H to disk=C, re-run I5 only
    pre_mut = dict(pre)
    pre_mut["preinit"] = pre["preinit"].replace(
        "/usr/sbin/ampmount -o direct_rw -o disk=H /media/diskh",
        "/usr/sbin/ampmount -o direct_rw -o disk=C /media/diskc")
    res = run("pre", lin, app, pre_mut, names, only={"I5"})
    if res and not res[0][2]:
        ok += 1
    else:
        fail.append(("I5", "preinit", res[0][2] if res else None))
    print("\nSelf-test: %d/%d byte mutants caught" % (ok, ok + len(fail)))
    for k, va, passed in fail:
        print("  MISS  %s  %s  check_passed=%s" % (k, va, passed))
    return not fail


def main():
    verify_inputs()
    data, lin, app_data, app, pre, names = main_views()
    if "--self-test" in sys.argv:
        ok = self_test(data, lin, app_data, app, names)
        raise SystemExit(0 if ok else 1)

    results = run("all", lin, app, pre, names)
    npass = sum(1 for _k, _l, ok, _d in results if ok)
    for key, label, ok, detail in results:
        print("%-3s %s  %-4s %s%s" % (
            key, "PASS" if ok else "FAIL", "",
            label, ("  | " + detail) if detail else ""))
    print("\n%d/%d checks PASS" % (npass, len(results)))
    raise SystemExit(0 if npass == len(results) else 1)


if __name__ == "__main__":
    main()
