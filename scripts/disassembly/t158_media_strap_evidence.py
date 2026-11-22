#!/usr/bin/env python3
"""T-158 — media-strap evidence: is the X-HF1's storage medium NAND?

Read-only, offline, deterministic. Writes nothing. Fails closed:
  exit 2  -> an input hash/size does not match its pin (inputs untrusted)
  exit 1  -> at least one assertion FAILED
  exit 0  -> all assertions passed

Question (T-158): which branch of the media strap `[0x10000058] & 0xE0` is
effective on this device -- libnand {0x00,0x20,0x40} or eSD 0x80 / eMMC 0xA0 /
SPI 0xC0 (T-156 C7)?  This script assembles the *storage-medium* evidence from
the primary artifacts.  It does NOT read the strap register (impossible
offline); it tests the image/photographic evidence that the medium the platform
uses is NAND.

Inputs (all verified, nothing materialised to disk):
  firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin
      2,084,976 B  sha256 877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118
      gzip piggy at 0x3193 -> ARM Image 3,486,368 B
      sha256 d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87
  firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin
      9,497,344 B  sha256 8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113
  firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
      666,112 B    sha256 4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976
  firmware/original/2.00/FPUPDATE.DAT (read-only, seek/read only)
      sha256 3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68
  hardware/fcc-notes.md, research/icatch/photo-inspection.md (text baseline)

External tool used: `unsquashfs -cat` (squashfs 4.7.5) to read files *out of*
the hash-verified squashfs slice without extracting a tree.  Its version is
recorded and asserted.

Provenance model:
  - the kernel Image is file-offset == VA - 0x90008000 (PROVISIONAL link base,
    derived mechanically in this script and asserted; the base does not matter
    for the string census, which is offset-free);
  - every quoted byte range is end-exclusive `[start, end)` in the named file.

What this script does NOT prove:
  - the runtime value of `[0x10000058] & 0xE0`;
  - that a FAT is mounted on `A:`;
  - NAND layout/partition-to-volume assignment (mtd indices vs ThreadX A:/B:);
  - the presence/absence of a chip that the FCC photographs did not show.
"""

import hashlib
import io
import re
import struct
import subprocess
import sys
import zlib

REPO = "."

ZIMAGE = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
ZIMAGE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
SQUASHFS = "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
SQUASHFS_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
UPD = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
ORIG = "firmware/original/2.00/FPUPDATE.DAT"
ORIG_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

KERNEL_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
KERNEL_SIZE = 3_486_368
GZIP_OFF = 0x3193
KERNEL_BASE = 0x90008000  # provisional file-offset->VA base, re-derived below

FCC_NOTES = "hardware/fcc-notes.md"
PHOTO_REPORT = "research/icatch/photo-inspection.md"

PASS = []
FAIL = []


def check(claim, name, ok, detail=""):
    (PASS if ok else FAIL).append((claim, name, detail))
    print("%s %-4s %-14s %s%s" % ("PASS" if ok else "FAIL", "", claim, name,
                                  ("  -- " + detail) if detail else ""))


def die(msg):
    print("INPUT: " + msg)
    sys.exit(2)


def sha256_file(path):
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def verify(path, want_sha, want_size=None):
    try:
        got, size = sha256_file(path)
    except OSError as e:
        die("cannot read %s: %s" % (path, e))
    if got != want_sha:
        die("hash mismatch %s: %s != %s" % (path, got, want_sha))
    if want_size is not None and size != want_size:
        die("size mismatch %s: %d != %d" % (path, size, want_size))
    return size


# ---------------------------------------------------------------- assertions

def word(b, off):
    return struct.unpack_from("<I", b, off)[0]


def strings(blob, minlen=4):
    """printable ASCII runs -- the census primitive (offset-free)."""
    return [m.group().decode("latin-1")
            for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, blob)]


def main():
    print("== T-158 media-strap evidence ==")

    # ---------------------------------------------------------------- T158-C1
    zsize = verify(ZIMAGE, ZIMAGE_SHA)
    ssize = verify(SQUASHFS, SQUASHFS_SHA)
    usize = verify(UPD, UPD_SHA)
    osize = verify(ORIG, ORIG_SHA)
    check("T158-C1", "slice hashes", True,
          "zImage %d B, squashfs %d B, UPD %d B, original %d B" %
          (zsize, ssize, usize, osize))

    zi = open(ZIMAGE, "rb").read()
    check("T158-C1", "zImage gzip piggy", zi[GZIP_OFF:GZIP_OFF + 3] == b"\x1f\x8b\x08",
          "magic 1f8b08 at zImage offset 0x3193")
    kern = zlib.decompressobj(31).decompress(zi[GZIP_OFF:])
    ksha = hashlib.sha256(kern).hexdigest()
    check("T158-C1", "kernel Image", ksha == KERNEL_SHA and len(kern) == KERNEL_SIZE,
          "%d B sha256 %s" % (len(kern), ksha))
    # ARM `stext` endianness-switch entry: add r9,pc,#1 ; bx r9
    check("T158-C1", "kernel is A32", word(kern, 0) == 0xE28F9001 and
          word(kern, 4) == 0xE12FFF19,
          "entry words %08x %08x (add r9,pc,#1; bx r9)" % (word(kern, 0), word(kern, 4)))

    ks = strings(kern)
    kset = "\n".join(ks)
    print("\n-- kernel string census (substring counts, %d strings >=4 chars) --" % len(ks))
    for pat in ("nand", "mtd", "ubi", "ubifs", "squashfs", "jffs", "mmc", "sdio",
                "sdhci", "spi", "emmc"):
        print("   %-9s %d" % (pat, sum(1 for s in ks if pat in s.lower())))
    print()

    # provisional link base: string addresses in literal pools/tables
    wpos = {}
    for i in range(0, len(kern) - 3, 4):
        wpos.setdefault(struct.unpack_from("<I", kern, i)[0], []).append(i)
    hits = 0
    total = 0
    for m in re.finditer(rb"[\x20-\x7e]{12,}", kern):
        total += 1
        if (m.start() + KERNEL_BASE) & 0xFFFFFFFF in wpos:
            hits += 1
    check("T158-C1", "link base", hits > 5000,
          "off+0x%08x referenced by %d/%d (>=12 char) strings -- PROVISIONAL base, "
          "only used for the C2 sanity note; census below is offset-free" %
          (KERNEL_BASE, hits, total))

    # ---------------------------------------------------------------- T158-C2
    vs = [s for s in ks if s.startswith("Linux version")]
    check("T158-C2", "kernel version", any("3.18.11" in s for s in vs),
          (vs[0][:96] if vs else "absent"))
    for s in ("arch/arm/mach-spca6500/common/hal/hal_flash/hal_peripheral_dma.c",
              "arch/arm/mach-spca6500/drivers/sdio/hal/hal_peripheral_sdio.c",
              "drivers/mtd/nand/nand_base.c",
              "icatchtek,spca6500"):
        check("T158-C2", "spca6500 build", s in kset, s)

    # ---------------------------------------------------------------- T158-C3
    # positive controls: strings that MUST be present if the census works
    for s in ("nand_base.c", "nand_bbt", "nand_flash_ids",
              "nand: device found, Manufacturer ID: 0x%02x, Chip ID: 0x%02x",
              "icatchtek-nand", "icatchtek_nand_cmdfunc",
              "---iCatchTek NAND Init ---",
              "icatchtek nand driver can not support %d size page.",
              "mtdblock", "cmdlinepart", "UBI error:", "ubi_attach_mtd_dev",
              "ubifs", "squashfs", "devtmpfs"):
        check("T158-C3", "nand stack present", s in kset, s)
    # mmc-family positive controls: the SoC's SDIO controller + mmc core for the
    # Broadcom wifi -- these prove an "mmc" search is not broken.
    for s in ("icatchtek-sdio", "drivers/mmc/core/core.c", "drivers/mmc/core/sdio_irq.c",
              "SDIO"):
        check("T158-C3", "sdio stack present", s in kset, s)
    # negatives: block-MMC / SDHCI / SPI-NOR storage drivers
    for s in ("mmcblk", "mmc_blk", "sdhci", "dw_mmc", "m25p80", "spi_nor",
              "spi-nor", "sdblk", "spi_master"):
        check("T158-C3", "no %s" % s, s.lower() not in kset.lower(), s)
    # false-positive control: 'msblk' hits only the mtd_blkdevs struct field, not
    # a device name -- recorded so the negative list is not built from substrings.
    ms = [s for s in ks if "msblk" in s]
    check("T158-C3", "msblk is struct", ms == ["&msblk->meta_index_mutex"],
          "only occurrence: %s (mtd_blkdevs meta_index, not a block device)" % ms)

    # ---------------------------------------------------------------- squashfs
    try:
        ver = subprocess.run(["unsquashfs", "-version"], capture_output=True, text=True)
    except FileNotFoundError:
        die("unsquashfs not installed")
    verline = ver.stdout.splitlines()[0] if ver.stdout else "?"
    check("T158-C4", "tool version", "4.7.5" in verline, verline)

    def cat(path):
        r = subprocess.run(["unsquashfs", "-cat", SQUASHFS, path],
                           capture_output=True)
        return r.returncode, r.stdout.decode("latin-1", "replace")

    def must(path):
        rc, txt = cat(path)
        if rc != 0:
            die("unsquashfs -cat %s failed (rc=%d)" % (path, rc))
        return txt

    builtin = must("lib/modules/3.18.11/modules.builtin")
    check("T158-C4", "builtin nand drv",
          "arch/arm/mach-spca6500/drivers/mtd/nand/icatchtek_nand.ko" in builtin,
          "board NAND controller driver is built into the shipped kernel")
    for s in ("kernel/drivers/mtd/nand/nand.ko", "nand_ecc.ko", "nand_ids.ko",
              "kernel/drivers/mtd/mtd.ko", "cmdlinepart.ko", "mtdblock.ko",
              "kernel/drivers/mtd/ubi/ubi.ko", "kernel/fs/ubifs/ubifs.ko",
              "kernel/fs/squashfs/squashfs.ko", "kernel/drivers/mmc/core/mmc_core.ko"):
        check("T158-C4", "builtin has %s" % s.split("/")[-1], s in builtin, s)
    for s in ("mmc_block.ko", "sdhci", "spi_nor", "m25p80", "spi-nor"):
        check("T158-C4", "builtin no %s" % s, s not in builtin, s)

    pcommon = must("etc/partitions/partitions_common.sh")
    mtd_rows = re.findall(r"#\s*mtd\d:\s*([0-9a-f]{8})\s+([0-9a-f]{8})\s+\"(\w+)\"",
                          pcommon)
    check("T158-C4", "mtd map rows", len(mtd_rows) == 7,
          "7 partitions: " + ", ".join("%s(%s)" % (n, s) for s, e, n in mtd_rows))
    check("T158-C5", "eraseblock", all(e == "00020000" for s, e, n in mtd_rows),
          "erase size 0x20000 (128 KiB) on every row")
    names = [n for s, e, n in mtd_rows]
    check("T158-C5", "mtd names", names == ["RSV_Header", "UBoot_Env", "Reserve",
                                            "UBoot", "Resource", "Kernel", "Root"],
          ",".join(names))
    total = sum(int(s, 16) for s, e, n in mtd_rows)
    check("T158-C5", "mtd total", total == 0x7F60000,
          "0x%x = %.1f MiB documented" % (total, total / 1048576.0))

    pub = must("etc/partitions/prepare_ubifs.sh")
    check("T158-C4", "ubifs mount", "ubiattach -m" in pub and
          "mount -t ubifs" in pub and "KERNEL_PARTITION_INDEX" in pub,
          "mounts /dev/ubi<mtd>_0 (NAND UBIFS) at /boot")
    pj = must("etc/partitions/prepare_jffs2.sh")
    check("T158-C4", "jffs2 on mtd", "mount -t jffs2 /dev/mtdblock" in pj,
          "Resource partition mounted from /dev/mtdblock4 at /usr/res/A")
    check("T158-C4", "disk A is mtd", "Disk A is mounted in ReadOnly Mode" in pj,
          "script comment ties 'Disk A' to the mtd resource partition")
    preinit = must("etc/preinit")
    check("T158-C4", "ampmount disks", "ampmount -o direct_rw -o disk=C" in preinit and
          "ampmount -o direct_rw -o disk=B" in preinit and
          "ampmount -o direct_rw -o disk=H" in preinit,
          "Linux sees the letter disks through AMPFS (FUSE), not a local block driver")
    check("T158-C7", "sd via ampfs", "#mount SD card" in preinit and "disk=D" in preinit,
          "SD card is disk D: over AMPFS (commented-out line)")
    uconf = must("etc/upgrade.conf")
    check("T158-C4", "boot image path", 'BOOT_IMAGE="/boot/uImage"' in uconf,
          "/boot is the UBIFS mtd5 mount point, not a squashfs path")
    # nuance: the JFFS2 script is design-intent evidence only -- this kernel has
    # no JFFS2 (no jffs2.ko in modules.builtin, no "jffs" string), so that mount
    # would fail as built.  The live flash filesystems are squashfs + UBIFS.
    check("T158-C4", "no jffs2 in kernel", "jffs" not in kset.lower() and
          "jffs2" not in builtin,
          "prepare_jffs2.sh (/dev/mtdblock4) is not backed by this kernel build; "
          "recorded as NAND design intent, not a live mount")
    rc, _ = cat("etc/fstab")
    check("T158-C4", "no /etc/fstab", rc != 0, "absent (exit %d from unsquashfs)" % rc)
    _, mdev = cat("etc/mdev.conf")
    check("T158-C4", "pattern control", "mmcblk[0-9]" in mdev,
          "control: the same 'mmcblk' pattern DOES match the stock hotplug rule, so "
          "the kernel-side absence is not a broken matcher")

    # ---------------------------------------------------------------- T158-C8
    upd = open(UPD, "rb").read()
    want = {0xC80: 0xE3A03201, 0xC84: 0xE1D315B8, 0xC88: 0xE20130E0,
            0xC8C: 0xE3530040, 0xC90: 0x0A00000E}
    got = {o: word(upd, o) for o in want}
    check("T158-C8", "strap block words", got == want,
          "0xC80 mov r3,#0x10000000; 0xC84 ldrh r1,[r3,#0x58]; 0xC88 and r3,r1,#0xE0; "
          "0xC8C cmp r3,#0x40; 0xC90 beq")
    lit = struct.pack("<I", 0x10000058)
    n = sum(1 for i in range(0, len(upd) - 3) if upd[i:i + 4] == lit)
    check("T158-C8", "no 0x10000058 lit", n == 0,
          "no literal in the UPD slice (base+offset blind spot: T-041's tracker / "
          "T-156 found no writer either)")

    # ---------------------------------------------------------------- T158-C9
    # the update container carries the FAT images of the internal A:/B: volumes
    org = open(ORIG, "rb")
    hdr = org.read(0x200)
    check("T158-C9", "container id", hdr[:4] == b"SUNP", hdr[:16].hex(" "))
    hdr3_off = struct.unpack_from("<I", hdr, 0x24)[0]
    org.seek(hdr3_off)
    hdr3 = org.read(0x40)
    check("T158-C9", "HDR3 id", hdr3[:16] == b"SUNP BURN HDR 3\x00",
          "HDR3 at 0x%x" % hdr3_off)
    count = struct.unpack_from("<I", hdr3, 0x10)[0]
    org.seek(hdr3_off + 0x20)
    recs = org.read(count * 0x70)
    paths = []
    for i in range(count):
        rec = recs[i * 0x70:(i + 1) * 0x70]
        name = rec.split(b"\x00")[0].decode("latin-1")
        if name:
            paths.append(name)
    check("T158-C9", "HDR3 A:/B:", count == 21 and len(paths) == 21 and
          all(p.startswith(("A:\\RO_RES", "B:\\USER_RES")) for p in paths),
          "%d records, all A:\\RO_RES/* or B:\\USER_RES/*" % len(paths))

    def fatroot(vol, tot):
        org.seek(vol)
        bs = org.read(512)
        if bs[510:512] != b"\x55\xaa":
            die("no FAT signature at 0x%x" % vol)
        bps = struct.unpack_from("<H", bs, 11)[0]
        nf = bs[16]
        rootent = struct.unpack_from("<H", bs, 17)[0]
        spf = struct.unpack_from("<H", bs, 22)[0]
        tot_sec = struct.unpack_from("<I", bs, 32)[0]
        if tot_sec == 0:
            tot_sec = struct.unpack_from("<H", bs, 19)[0]
        if tot_sec != tot // bps:
            die("FAT total sectors mismatch at 0x%x" % vol)
        org.seek(vol + (1 + nf * spf) * bps)
        ents = org.read(rootent * 32)
        return [ents[i * 32:i * 32 + 11] for i in range(rootent)
                if ents[i * 32] not in (0, 0xE5)]

    ra = fatroot(0xA3D20, 0x07800000)
    rb = fatroot(0x78A3D20, 0x00A00000)
    check("T158-C9", "vol A = RO_RES", ra == [b"RO_RES     "],
          "120 MiB FAT16 volume root: %s" % ra)
    check("T158-C9", "vol B = USER_RES", rb == [b"USER_RES   "],
          "10 MiB FAT16 volume root: %s" % rb)
    org.close()

    # ---------------------------------------------------------------- T158-C6
    for path, needles in (
        (FCC_NOTES, ["TC58NVG2S0H", "Raw NAND flash"]),
        (PHOTO_REPORT, ["TC58NVG2S0H", "no eMMC", "no second NAND"]),
    ):
        try:
            txt = open(path, "r", encoding="utf-8").read()
        except OSError as e:
            die("cannot read %s: %s" % (path, e))
        h = hashlib.sha256(txt.encode("utf-8")).hexdigest()
        for s in needles:
            check("T158-C6", "%s: %s" % (path.split("/")[-1], s), s in txt, h[:16])

    # ---------------------------------------------------------------- summary
    print("\n%d PASS, %d FAIL" % (len(PASS), len(FAIL)))
    if FAIL:
        print("FAILED: " + ", ".join("%s/%s" % (c, n) for c, n, d in FAIL))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
