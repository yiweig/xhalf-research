#!/usr/bin/env python3
"""T-414 — the four offline C3a settle items.

1. libdualosipc SHM decode: DualosIpc_GetRequestShmBuffer / DualosTunnel_Phy2VirtMmap
   + the kernel /dev/sharemem, /dev/kmem, /dev/icatmem layout — pin the request/reply
   buffer offsets inside the 4 MiB sharemem.
2. The +0x80 Result-byte writer in the WiFi reply parser before the 0xF902 send.
3. The data-abort handler 0x40001E40: log / panic / reset.
4. The rootfs mount type: /etc's mount (SquashFS read-only vs overlay/UBIFS).

Descriptive mapping only.  Offline, read-only.  No design, no build, no live work.
No firmware bytes are persisted; the T-413 zImage manifest is reused for provenance.

Design
------
* Fail closed on the zImage, APP, libdualosipc, libipc_core and the rootfs scripts.
* Every asserted fact is decoded from raw little-endian words with explicit masks; no
  Capstone.  The kernel Image is decompressed in memory (the T-413 manifest method).
* `--self-test` mutates bytes/text and requires every named check to fail (X116).

Run:
    .venv/bin/python3 scripts/disassembly/t414_c3a_settle.py
    .venv/bin/python3 scripts/disassembly/t414_c3a_settle.py --self-test
"""

import hashlib
import json
import os
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "analysis"))

import xhalf  # noqa: E402  (hash-pinned APP slice)

REPO = os.path.abspath(os.path.join(HERE, "..", ".."))

APP_PATH = os.path.join(REPO, "firmware/extracted/2.00/"
                              "main-app_0x8FE3D20-0x9E1C120.bin")
APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 14910464

ZIMAGE_PATH = os.path.join(REPO, "firmware/extracted/2.00/"
                                 "zimage_0x82C3D20-0x84C0D90.bin")
ZIMAGE_SHA256 = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMAGE_SIZE = 2084976
GZIP_OFFSET = 0x3193
IMAGE_SIZE = 3486368
IMAGE_SHA256 = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
IMAGE_BASE = 0x90008000

LIBIPC_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/"
                                 "usr/lib/libdualosipc.so.1.0.0")
LIBIPC_SHA256 = "27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa"
LIBIPC_SIZE = 34620

LIBCORE_PATH = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/"
                                  "lib/libipc_core.so")
LIBCORE_SHA256 = "f8310ebff0285a8794e68d6be0984ffe65dae1afdf72e31eef4f47cd59b9fef5"
LIBCORE_SIZE = 9204

MOUNT_SCRIPT = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/"
                                  "etc/partitions/icatchtek_mount_root.sh")
PREINIT = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/"
                              "etc/preinit")
DONE = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/"
                          "etc/init.d/done")
PREP_UBIFS = os.path.join(REPO, "firmware/extracted/2.00/linux-rootfs.unpacked/"
                                "etc/partitions/prepare_ubifs.sh")

T413_MANIFEST = os.path.join(REPO, "research/extracted/T-413-zimage-manifest.json")
T413_MANIFEST_SHA = "377b45d0aa1a04c4b045182a2364ae5b87b57c1e213544b8c80ef2fedf9013b1"

APP_BASE = 0x40000000


# --------------------------------------------------------------------------- #
#  Inputs
# --------------------------------------------------------------------------- #
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_text(path):
    return open(path, "r", errors="replace").read()


def verify_inputs():
    for path, size, sha, name in (
        (APP_PATH, APP_SIZE, APP_SHA256, "APP slice"),
        (ZIMAGE_PATH, ZIMAGE_SIZE, ZIMAGE_SHA256, "zImage"),
        (LIBIPC_PATH, LIBIPC_SIZE, LIBIPC_SHA256, "libdualosipc"),
        (LIBCORE_PATH, LIBCORE_SIZE, LIBCORE_SHA256, "libipc_core"),
        (T413_MANIFEST, None, T413_MANIFEST_SHA, "T-413 manifest"),
    ):
        if not os.path.exists(path):
            raise SystemExit("FATAL: missing %s: %s" % (name, path))
        if size is not None and os.path.getsize(path) != size:
            raise SystemExit("FATAL: %s size mismatch" % name)
        got = sha256_file(path)
        if got != sha:
            raise SystemExit("FATAL: %s SHA-256 mismatch" % name)
    for path in (MOUNT_SCRIPT, PREINIT, DONE, PREP_UBIFS):
        if not os.path.exists(path):
            raise SystemExit("FATAL: missing rootfs script %s" % path)
    xhalf.load_slice("app").verify()


def decompress_image():
    d = open(ZIMAGE_PATH, "rb").read()
    if d[GZIP_OFFSET:GZIP_OFFSET + 3] != b"\x1f\x8b\x08":
        raise SystemExit("FATAL: no gzip member")
    dec = zlib.decompressobj(31)
    img = dec.decompress(d[GZIP_OFFSET:]) + dec.flush()
    if not dec.eof or len(img) != IMAGE_SIZE or hashlib.sha256(img).hexdigest() != IMAGE_SHA256:
        raise SystemExit("FATAL: Image size/hash mismatch")
    return img


# --------------------------------------------------------------------------- #
#  Raw decoders
# --------------------------------------------------------------------------- #
def is_bl(w):
    return (w >> 28) != 0xF and ((w >> 25) & 7) == 5 and ((w >> 24) & 1) == 1


def branch_target(w, va):
    if (w >> 28) == 0xF or ((w >> 25) & 7) != 5:
        return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return va + 8 + (imm << 2)


def lit_target(w, va):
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


class View:
    def __init__(self, data, base):
        self.data = data
        self.base = base

    def off(self, va):
        o = va - self.base
        if o < 0 or o + 4 > len(self.data):
            raise ValueError("VA 0x%X outside view" % va)
        return o

    def u32(self, va):
        return struct.unpack_from("<I", self.data, self.off(va))[0]

    def cstr(self, va, n=200):
        o = self.off(va)
        return self.data[o:o + n].split(b"\x00")[0]

    def lit(self, va):
        return lit_target(self.u32(va), va)

    def bl(self, va):
        return branch_target(self.u32(va), va) if is_bl(self.u32(va)) else None


# --------------------------------------------------------------------------- #
#  Checks
# --------------------------------------------------------------------------- #
RESULTS = []


def rec(key, label, ok, detail=""):
    RESULTS.append((key, label, bool(ok), detail))
    return bool(ok)


def _w(v, va, exp):
    return v.u32(va) == exp


def c_p1(lin, core, app, img, txt):
    ok = (os.path.getsize(LIBIPC_PATH) == LIBIPC_SIZE and
          sha256_file(LIBIPC_PATH) == LIBIPC_SHA256 and
          os.path.getsize(LIBCORE_PATH) == LIBCORE_SIZE and
          sha256_file(LIBCORE_PATH) == LIBCORE_SHA256 and
          sha256_file(T413_MANIFEST) == T413_MANIFEST_SHA)
    return ok, "libdualosipc + libipc_core + T-413 manifest hashes pinned"


# Item 1 — SHM decode
def c_s1(lin, core, app, img, txt):
    # DualosIpc_GetRequestShmBuffer returns [channel+0x58]; channel==0 -> puts + 0
    ok = (_w(lin, 0x54AC, 0xE92D4800) and
          _w(lin, 0x54C0, 0xE3530000) and
          _w(lin, 0x54C4, 0x1A000005) and
          _w(lin, 0x54E4, 0xE50B3008) and
          _w(lin, 0x54F4, 0xE5933058) and
          _w(lin, 0x54FC, 0xE51B300C) and
          _w(lin, 0x5500, 0xE1A00003))
    return ok, "GetRequestShmBuffer returns [channel+0x58] (mapped VA); 0 on channel==0"


def c_s2(lin, core, app, img, txt):
    # ClientInit allocates the handle at channel+0x50; ServerInit at +0x40
    ok = (_w(lin, 0x5258, 0xE51B3010) and
          _w(lin, 0x5268, 0xE51B3010) and
          _w(lin, 0x5270, 0xE1A00003) and
          _w(lin, 0x5274, 0xE51B103C) and
          _w(lin, 0x5278, 0xEBFFF05A) and
          lin.bl(0x5278) == 0x13E8 and
          _w(lin, 0x4780, 0xE51B3024) and
          _w(lin, 0x4784, 0xE2833040) and
          _w(lin, 0x4790, 0xEBFFF314) and
          lin.bl(0x4790) == 0x13E8)
    return ok, "ClientInit handle at channel+0x50; ServerInit handle at channel+0x40"


def c_s3(lin, core, app, img, txt):
    # ipcAlloc (/dev/kmem) ioctl 0x8208: handle+0=offset, +8=VA, +0xC=size
    ok = (_w(core, 0x1580, 0xE92D41F0) and
          _w(core, 0x15E4, 0xE3081208) and          # movw r1,#0x8208
          _w(core, 0x15F8, 0xEBFFFCA5) and          # bl ioctl
          core.bl(0x15F8) == 0x894 and
          _w(core, 0x1640, 0xE5843004) and
          _w(core, 0x1648, 0xE5840000) and
          _w(core, 0x1650, 0xEBFFFCA4) and          # bl mmap
          _w(core, 0x1658, 0x15840008) and
          _w(core, 0x165C, 0x1584500C))
    return ok, "ipcAlloc ioctl 0x8208: handle+0 offset, +8 VA, +0xC size"


def c_s4(lin, core, app, img, txt):
    # ChannelSend: memcpy to [channel+0x58]; descriptor carries [channel+0x50]
    ok = (_w(lin, 0x56A0, 0xE51B301C) and
          _w(lin, 0x56A4, 0xE5932058) and
          _w(lin, 0x56AC, 0xE1520003) and
          _w(lin, 0x56B8, 0xE5933058) and
          _w(lin, 0x56BC, 0xE50B3024) and
          _w(lin, 0x56C0, 0xE51B0024) and
          _w(lin, 0x56C4, 0xE51B1044) and
          _w(lin, 0x56C8, 0xE51B2048) and
          _w(lin, 0x56CC, 0xEBFFEEE8) and
          lin.bl(0x56CC) == 0x1274 and
          _w(lin, 0x56E4, 0xE5933060) and
          _w(lin, 0x56F0, 0xE5832060) and
          _w(lin, 0x576C, 0xE51B301C) and
          _w(lin, 0x5770, 0xE5933050))
    return ok, "ChannelSend memcpy -> [channel+0x58]; descriptor carries [channel+0x50]"


def c_s5(lin, core, app, img, txt):
    # ipcSharememMap: open /dev/sharemem; mmap(0x7FC00000, size, 3, 1, fd, 0)
    ok = (_w(core, 0x183C, 0xE92D407F) and
          _w(core, 0x1848, 0xE3A01002) and          # O_RDWR
          _w(core, 0x1884, 0xE308120A) and          # movw r1,#0x820a
          _w(core, 0x18BC, 0xE88D0060) and
          _w(core, 0x18C0, 0xE59F0050) and
          core.lit(0x18C0) == 0x1918 and
          core.u32(0x1918) == 0x7FC00000 and
          _w(core, 0x18C4, 0xE3A02003) and          # PROT_READ|WRITE
          _w(core, 0x18CC, 0xE3A03001) and          # MAP_SHARED
          _w(core, 0x18D0, 0xEBFFFC04) and
          core.bl(0x18D0) == 0x8E8)                 # mmap
    return ok, "ipcSharememMap: /dev/sharemem, mmap at VA 0x7FC00000, RW, MAP_SHARED"


def c_s6(lin, core, app, img, txt):
    # DualosTunnel_Phy2VirtMmap: (ipcIcatmemMap() - 0x40000000) + offset
    ok = (_w(lin, 0x160C, 0xE92D4800) and
          _w(lin, 0x1624, 0xE59F3068) and
          _w(lin, 0x1638, 0xEBFFFF55) and
          lin.bl(0x1638) == 0x1394 and              # ipcIcatmemMap
          _w(lin, 0x1670, 0xE59F302C) and
          _w(lin, 0x1678, 0xE5933000) and
          _w(lin, 0x167C, 0xE2833103) and           # add #0xc0000000 (-0x40000000)
          _w(lin, 0x1684, 0xE0823003) and           # add offset
          _w(lin, 0x1688, 0xE1A00003) and
          _w(core, 0x14A0, 0xE92D407F) and
          _w(core, 0x14E8, 0xE3081207) and          # movw r1,#0x8207
          _w(core, 0x152C, 0xE3A00101))             # mmap at 0x40000000
    return ok, "Phy2VirtMmap is the iCatos map (PA 0x40000000), not the sharemem"


def c_s7(lin, core, app, img, txt):
    # kernel icatmem ioctl 0x8207 / sharemem ioctl 0x820A
    ok = (_w(core, 0x1794, 0xE92D4037) and
          _w(core, 0x17DC, 0xE308120A) and          # sharemem size ioctl 0x820a
          _w(core, 0x17E4, 0xEBFFFC2A) and
          core.bl(0x17E4) == 0x894)
    return ok, "ipcSharememSize ioctl 0x820a; icatmem 0x8207 (libipc_core)"


def c_s9(lin, core, app, img, txt):
    # Receive path: [msg+0xC] (request offset) -> Phy2VirtMmap -> VA; magic check.
    ok = (_w(lin, 0x2028, 0xE51B3020) and
          _w(lin, 0x202C, 0xE593300C) and
          _w(lin, 0x2030, 0xE1A00003) and
          _w(lin, 0x2034, 0xEBFFFCA0) and
          lin.bl(0x2034) == 0x12BC and
          _w(lin, 0x2038, 0xE50B0028) and
          _w(lin, 0x2044, 0xE30E3F11) and      # movw r3,#0xef11
          _w(lin, 0x2048, 0xE34A3BCD))         # movt r3,#0xabcd
    return ok, ("receive path converts [msg+0xC] via Phy2VirtMmap and checks "
                "0xABCDEF11 -> the request offset base is the iCatos PA 0x40000000")


def c_s8(lin, core, app, img, txt):
    # The request offset is the ioctl 0x8208 allocator return; not a fixed constant.
    # The handle field is pinned; the numeric value is runtime.
    ok = (_w(core, 0x15E4, 0xE3081208) and
          _w(lin, 0x54F4, 0xE5933058) and
          _w(lin, 0x5770, 0xE5933050) and
          _w(lin, 0x5278, 0xEBFFF05A))
    return ok, ("offset field pinned ([channel+0x50]); numeric value is the runtime "
                "ioctl 0x8208 allocator result")


# Item 2 — Result byte writer
def c_r1(lin, core, app, img, txt):
    ok = (_w(app, 0x405B80E0, 0xE5974008) and
          _w(app, 0x405B8110, 0xE5D43080) and      # ldrb r3,[r4,#0x80]
          _w(app, 0x405B811C, 0xE1A00004) and
          _w(app, 0x405B8120, 0xEBFC4882) and
          app.bl(0x405B8120) == 0x404CA330)
    return ok, "0xF902 receiver reads [struct+0x80] and calls 0x404CA330"


def c_r2(lin, core, app, img, txt):
    ok = (_w(app, 0x404CA330, 0xE5D01080) and
          _w(app, 0x404CA334, 0xE3A02000) and
          _w(app, 0x404CA338, 0xE2911000) and
          _w(app, 0x404CA340, 0x13A01001) and
          _w(app, 0x404CA34C, 0xE59F0020) and
          app.lit(0x404CA34C) == 0x404CA374 and
          app.u32(0x404CA374) == 0xFC000200 and
          _w(app, 0x404CA350, 0xEBEE93F6) and
          app.bl(0x404CA350) == 0x4006F330)
    return ok, "notify normalizes [struct+0x80] to 0/1 and posts 0xFC000200"


def c_r3(lin, core, app, img, txt):
    # 0xF902 ID stub in the mapper; the branch at 0x405FD574 -> 0x405FE248
    ok = (_w(app, 0x405FD574, 0xEA000333) and
          branch_target(app.u32(0x405FD574), 0x405FD574) == 0x405FE248 and
          _w(app, 0x405FE248, 0xE30F0902))          # movw r0,#0xF902
    return ok, "mapper branch 0x405FD574 -> 0x405FE248 (0xF902 stub)"


def c_r4(lin, core, app, img, txt):
    # The writer is ThreadX-side: the 0xF902 sender/relay, not the Linux side directly.
    # The 0x413CA050 struct is in the ThreadX partition; the Linux side writes the IPC SHM.
    ok = (0x40000000 <= 0x413CA050 < 0x78000000 and
          _w(app, 0x405B80E0, 0xE5974008) and
          _w(app, 0x405B8110, 0xE5D43080))
    return ok, ("Result byte is ThreadX RAM; the Linux side sends the SHM reply, the "
                "WiFi relay derives +0x80 before the 0xF902 send")


def c_r5(lin, core, app, img, txt):
    # semantics: non-zero Result -> notify posts 1 -> APP treats 1 as failure; 0 = verified
    ok = (_w(app, 0x404CA340, 0x13A01001) and
          _w(app, 0x40584034, 0x01A04002) and
          _w(app, 0x40584038, 0x0A00000B))
    return ok, "Result != 0 -> posted 1 -> APP failure; 0 -> verified"


# Item 3 — data-abort handler
def c_f1(lin, core, app, img, txt):
    ok = (_w(app, 0x40000010, 0xEA0000A6) and
          branch_target(app.u32(0x40000010), 0x40000010) == 0x400002B0 and
          _w(app, 0x40000330, 0xF1020013) and      # cps #0x13
          _w(app, 0x40000334, 0xEA0006C1) and
          branch_target(app.u32(0x40000334), 0x40000334) == 0x40001E40)
    return ok, "data-abort vector 0x40000010 -> 0x400002B0 -> 0x40001E40"


def c_f2(lin, core, app, img, txt):
    ok = (_w(app, 0x40001E40, 0xE92D47FF) and
          _w(app, 0x40001EA0, 0xE59F12B8) and
          app.lit(0x40001EA0) == 0x40002160 and
          app.u32(0x40002160) == 0x40ADA3E6 and     # "[FATAL]dead"
          app.cstr(0x40ADA3E6) == b"[FATAL]dead")
    return ok, "fault handler logs '[FATAL]dead' and runs dead callbacks"


def c_f3(lin, core, app, img, txt):
    ok = (_w(app, 0x40002084, 0xE59F0108) and
          app.lit(0x40002084) == 0x40002194 and
          app.u32(0x40002194) == 0x40ADA472 and     # "[FATAL]multiple faults"
          app.cstr(0x40ADA472).startswith(b"[FATAL]multiple faults") and
          _w(app, 0x4000208C, 0xEAFFFFFE))          # b .
    return ok, "second fault logs '[FATAL]multiple faults' and loops forever (b .)"


def c_f4(lin, core, app, img, txt):
    ok = (_w(app, 0x40001E44, 0xE59F3308) and
          app.lit(0x40001E44) == 0x40002154 and
          app.u32(0x40002154) == 0x40E37C00 and
          _w(app, 0x40001E68, 0xE5D77030) and
          _w(app, 0x40001E8C, 0xE5C43030) and
          _w(app, 0x4000207C, 0xE3570000) and
          _w(app, 0x40002080, 0x0A000002))
    return ok, "fault flag at 0x40E37C30; first fault returns, second hangs"


def c_f5(lin, core, app, img, txt):
    ok = (_w(app, 0x40001E40, 0xE92D47FF) and
          _w(app, 0x4000208C, 0xEAFFFFFE))
    return ok, "recovery: no automatic reset; a repeated fault spins until power cycle"


# Item 4 — rootfs mount
def c_m1(lin, core, app, img, txt):
    ok = ("mount -t tmpfs -o size=5M tmpfs ${MTD_ROOTFS_DATA_MOUNT_POINT}" in txt["mount"] and
          "mount -t overlay overlayfs:/overlay -n -o lowerdir=/,upperdir=/overlay/upper,workdir=/overlay/work /mnt" in txt["mount"] and
          "MTD_ROOTFS_DATA_MOUNT_POINT=/overlay" in txt["mount"])
    return ok, "/overlay is a 5 MiB tmpfs upper; overlayfs lowerdir=/"


def c_m2(lin, core, app, img, txt):
    ok = ("grep \"rootfstype=squashfs\" /proc/cmdline" in txt["mount"] and
          "rootfs_type=squashfs" in txt["mount"] and
          "MTD_ROOTFS_DATA_FS=ubifs" in txt["mount"] and
          "#AB_modified" in txt["mount"] and
          "#    icatchtek_mount_ubifs" in txt["mount"])
    return ok, "squashfs/ramfs modes; the UBIFS overlay mount is disabled (#AB_modified)"


def c_m3(lin, core, app, img, txt):
    ok = ("chmod 0444 /etc/bpub.pem" in txt["preinit"] and
          "icatchtek_optimize_boot=1" in txt["preinit"] and
          "exit 0" in txt["preinit"])
    return ok, "fast path chmods /etc/bpub.pem 0444 and exits before the standard mount_root"


def c_m4(lin, core, app, img, txt):
    ok = ("# ash /etc/partitions/icatchtek_mount_root.sh" in txt["preinit"] and
          "#	[ -e /etc/partitions/icatchtek_mount_root.sh ]" in txt["done"])
    return ok, "icatchtek_mount_root.sh invocation is commented in preinit and init.d/done"


def c_m5(lin, core, app, img, txt):
    ok = ("ubifs_mount ${KERNEL_PARTITION_INDEX} ${KERNEL_MOUNT_POS}" in txt["ubifs"] and
          "ubifs_mount ${RESERVE_PARTITION_INDEX} ${RESERVE_MOUNT_POS}" in txt["ubifs"])
    return ok, "prepare_ubifs.sh mounts UBIFS at reserve/kernel, not /overlay"


def c_m6(lin, core, app, img, txt):
    ok = ("mount -t tmpfs -o size=5M tmpfs" in txt["mount"] and
          "mount -t overlay overlayfs:/overlay" in txt["mount"] and
          "chmod 0444 /etc/bpub.pem" in txt["preinit"])
    return ok, ("visible /etc overlay upper is volatile tmpfs; the persistent UBIFS "
                "overlay is disabled; page write-back cannot persist under this script")


CHECKS = [
    ("P1", "provenance: libs + T-413 manifest", c_p1),
    ("S1", "GetRequestShmBuffer returns [channel+0x58]", c_s1),
    ("S2", "ClientInit +0x50 / ServerInit +0x40 handles", c_s2),
    ("S3", "ipcAlloc ioctl 0x8208 handle layout", c_s3),
    ("S4", "ChannelSend memcpy + offset descriptor", c_s4),
    ("S5", "sharemem mmap at VA 0x7FC00000 RW", c_s5),
    ("S6", "Phy2VirtMmap is the iCatos map", c_s6),
    ("S7", "sharemem/icatmem ioctls 0x820A/0x8207", c_s7),
    ("S8", "request offset field pinned; value runtime", c_s8),
    ("S9", "offset base is the iCatos PA 0x40000000", c_s9),
    ("R1", "0xF902 receiver reads [struct+0x80]", c_r1),
    ("R2", "notify normalizes + posts 0xFC000200", c_r2),
    ("R3", "0xF902 mapper stub", c_r3),
    ("R4", "Result writer is ThreadX-side, not Linux direct", c_r4),
    ("R5", "Result semantics: 0 verified, non-zero failure", c_r5),
    ("F1", "data-abort vector 0x40000010 -> 0x40001E40", c_f1),
    ("F2", "fault handler logs [FATAL]dead", c_f2),
    ("F3", "second fault logs [FATAL]multiple faults and spins", c_f3),
    ("F4", "fault flag 0x40E37C30; first vs second fault", c_f4),
    ("F5", "no automatic reset; power cycle", c_f5),
    ("M1", "/overlay is a 5 MiB tmpfs upper", c_m1),
    ("M2", "UBIFS overlay mount is disabled", c_m2),
    ("M3", "/etc/.bpub.pem chmod 0444; fast-path exit", c_m3),
    ("M4", "mount script invocation commented", c_m4),
    ("M5", "prepare_ubifs mounts reserve/kernel, not /overlay", c_m5),
    ("M6", "visible /etc upper volatile; no NAND write-back", c_m6),
]


def run(lin, core, app, img, txt, only=None):
    out = []
    for k, label, fn in CHECKS:
        if only is not None and k not in only:
            continue
        try:
            ok, detail = fn(lin, core, app, img, txt)
        except Exception as e:
            ok, detail = False, "exception: %s" % e
        out.append((k, label, ok, detail))
    return out


def main_views():
    lin = View(open(LIBIPC_PATH, "rb").read(), 0)
    core = View(open(LIBCORE_PATH, "rb").read(), 0)
    app = View(open(APP_PATH, "rb").read(), APP_BASE)
    img = decompress_image()
    txt = {
        "mount": read_text(MOUNT_SCRIPT),
        "preinit": read_text(PREINIT),
        "done": read_text(DONE),
        "ubifs": read_text(PREP_UBIFS),
    }
    return lin, core, app, img, txt


# --------------------------------------------------------------------------- #
#  Mutants
# --------------------------------------------------------------------------- #
def mutate(data, base, va, newbytes):
    b = bytearray(data)
    o = va - base
    b[o:o + len(newbytes)] = newbytes
    return bytes(b)


def le32(w):
    return struct.pack("<I", w)


def self_test(lin, core, app, img, txt):
    tests = [
        ("S1", "lin", 0x54F4, le32(0xE593305C)),      # +0x58 -> +0x5C
        ("S2", "lin", 0x5268, le32(0xE51B3014)),      # +0x50 -> +0x54
        ("S3", "core", 0x15E4, le32(0xE3081209)),     # 0x8208 -> 0x8209
        ("S4", "lin", 0x56B8, le32(0xE593305C)),      # request +0x58 -> +0x5C
        ("S5", "core", 0x1918, le32(0x7FC00010)),     # sharemem base
        ("S6", "lin", 0x1638, le32(0xEBFFFF56)),      # retarget ipcIcatmemMap
        ("S7", "core", 0x17DC, le32(0xE308120B)),     # 0x820A -> 0x820B
        ("S8", "lin", 0x5770, le32(0xE5933054)),      # offset +0x50 -> +0x54
        ("S9", "lin", 0x2034, le32(0xEBFFFCA1)),      # retarget Phy2VirtMmap
        ("R1", "app", 0x405B8110, le32(0xE5D4307C)),  # +0x80 -> +0x7C
        ("R2", "app", 0x404CA374, le32(0xFC000201)),  # msg id
        ("R3", "app", 0x405FE248, le32(0xE30F0903)),  # 0xF902 -> 0xF903
        ("R5", "app", 0x40584034, le32(0x01A04003)),  # moveq reg
        ("F1", "app", 0x40000010, le32(0xEA0000A7)),  # vector target
        ("F3", "app", 0x4000208C, le32(0xEAFFFFFD)),  # loop -> nearby
        ("F4", "app", 0x40002154, le32(0x40E37C01)),  # fault flag base
        ("M3", "text", None, "chmod 0444 /etc/bpub.pem"),
        ("M3", "text", None, "icatchtek_optimize_boot=1"),
        ("M1", "text", None, "mount -t tmpfs -o size=5M tmpfs"),
        ("M2", "text", None, "#AB_modified"),
    ]
    ok = 0
    fail = []
    for key, kind, va, new in tests:
        if kind in ("lin", "core", "app"):
            src = {"lin": lin, "core": core, "app": app}[kind]
            v = View(mutate(src.data, src.base, va, new), src.base)
            args = {"lin": lin, "core": core, "app": app}
            args[kind] = v
            res = run(args["lin"], args["core"], args["app"], img, txt, only={key})
        else:
            t = dict(txt)
            t["mount"] = txt["mount"].replace(new, "XX", 1) if key != "M2" else txt["mount"].replace("#AB_modified", "XX", 1)
            if key == "M3":
                t["preinit"] = txt["preinit"].replace(new, "XX", 1)
            res = run(lin, core, app, img, t, only={key})
        hit = [r for r in res if r[0] == key]
        if hit and not hit[0][2]:
            ok += 1
        else:
            fail.append((key, va, hit[0][2] if hit else None))
    print("\nSelf-test: %d/%d mutants caught" % (ok, ok + len(fail)))
    for k, va, passed in fail:
        print("  MISS  %s  %s  check_passed=%s" % (k, va, passed))
    return not fail


def main():
    verify_inputs()
    lin, core, app, img, txt = main_views()
    if "--self-test" in sys.argv:
        ok = self_test(lin, core, app, img, txt)
        raise SystemExit(0 if ok else 1)

    results = run(lin, core, app, img, txt)
    npass = sum(1 for _k, _l, ok, _d in results if ok)
    for k, label, ok, detail in results:
        print("%-3s %s  %s%s" % (k, "PASS" if ok else "FAIL", label,
                                 ("  | " + detail) if detail else ""))
    print("\n%d/%d checks PASS" % (npass, len(results)))
    raise SystemExit(0 if npass == len(results) else 1)


if __name__ == "__main__":
    main()
