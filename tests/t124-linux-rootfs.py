#!/usr/bin/env python3
"""T-124 independent reproduction of linux-rootfs.md (2.00 zImage + SquashFS).

Fresh, deterministic, read-only w.r.t. the repository. Treats
research/firmware-format/linux-rootfs.md as claims only; nothing here imports
T-074/T-075 code or re-derives IPC framing/dispatch (deferred to T-075/F43).

Materializes ONLY the two owner-approved slices from
firmware/original/2.00/FPUPDATE.DAT into TMPDIR (external task dir), verifies
SHA-256 + byte-equality against the original ranges, decompresses the kernel
with Python zlib (fresh code), unpacks the rootfs with unsquashfs, and checks
each §1-§6 claim against primary bytes. Never executes any target binary:
the only executables run are python3, unsquashfs (for -s/-d and -version),
and `file` (optional, for identification only).

Fail-closed: aborts (exit 2) before extraction if the original container
size/hash is wrong. Exit 0 = all counted checks PASS; exit 1 = any FAIL.

Tool versions (Python 3.14.6, unsquashfs 4.7.5, file 5.41 on the validation
host) are printed at start-up; no network, no device, no NAND access.

Usage: python3 tests/t124-linux-rootfs.py
Env: T124_TMP overrides TMPDIR (default linux-rootfs-t124 under the macOS
private temp root). Rerunnable: slices/vmlinux are overwritten; rootfs/ is
removed and re-created in TMPDIR only.
"""
import gzip
import hashlib
import io
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORIG = os.path.join(ROOT, "firmware", "original", "2.00", "FPUPDATE.DAT")
EXTDIR = os.path.join(ROOT, "firmware", "extracted", "2.00")
TMPDIR = os.environ.get(
    "T124_TMP",
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/linux-rootfs-t124",
)
ROOTFS = os.path.join(TMPDIR, "rootfs")

ORIG_SIZE = 165795434
ORIG_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
Z_START, Z_END = 0x82C3D20, 0x84C0D90
Z_SIZE = 2084976
Z_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
S_START, S_END = 0x86C3D20, 0x8FD2820
S_SIZE = 9497344
S_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
GZIP_OFF = 0x3193
VMLINUX_SIZE = 3486368
VMLINUX_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
LIBDUALOS_SHA = "27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa"
SYSTEMIPCD_SHA = "87881f377a349c0a7b2ab41b3566b0dc052d7ffdb067d1ad02c66f7a1d728a82"

PASSES = 0
FAILS = 0
FAIL_NAMES = []


def check(name, ok, detail=""):
    global PASSES, FAILS
    if ok:
        PASSES += 1
        print(f"[PASS] {name}" + (f" -- {detail}" if detail else ""))
    else:
        FAILS += 1
        FAIL_NAMES.append(name)
        print(f"[FAIL] {name}" + (f" -- {detail}" if detail else ""))
    return ok


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def sha256_range(path, start, end):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        f.seek(start)
        left = end - start
        while left:
            b = f.read(min(1 << 20, left))
            if not b:
                break
            h.update(b)
            left -= len(b)
    return h.hexdigest()


def bytes_equal_range(path, start, end, other_path):
    """Streaming byte-equality of orig[start:end) vs other_path (exact)."""
    with open(path, "rb") as f1, open(other_path, "rb") as f2:
        f1.seek(start)
        left = end - start
        while left:
            n = min(1 << 20, left)
            b1 = f1.read(n)
            b2 = f2.read(n)
            if b1 != b2 or len(b1) != len(b2):
                return False
            left -= len(b1)
        return f2.read(1) == b""


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def read_rootfs(rel):
    with open(os.path.join(ROOTFS, rel), "rb") as f:
        return f.read()


def rootfs_text(rel):
    return read_rootfs(rel).decode(errors="replace")


def raw_decompress_fails(blob, wbits=31):
    try:
        zlib.decompressobj(wbits).decompress(blob)
    except (zlib.error, EOFError):
        return True
    return False


def main():
    print(f"python {platform.python_version()} ({sys.executable})")
    print(f"platform {platform.platform()}")
    print(f"TMPDIR {TMPDIR}")
    r = run(["unsquashfs", "-version"])
    print("unsquashfs -version:", (r.stdout + r.stderr).strip().splitlines()[0] if (r.stdout + r.stderr).strip() else "unavailable")
    r2 = run(["file", "--version"])
    print("file --version:", (r2.stdout + r2.stderr).strip().splitlines()[0] if (r2.stdout + r2.stderr).strip() else "unavailable (optional)")
    print()

    # ---------- §1 provenance (fail-closed on original) ----------
    print("== §1 provenance ==")
    if not os.path.exists(ORIG):
        print(f"[FAIL] original missing: {ORIG}")
        return 2
    size = os.path.getsize(ORIG)
    if not check("§1 original size", size == ORIG_SIZE, f"size={size}"):
        print("FATAL: original size wrong; fail-closed abort")
        return 2
    orig_sha = sha256_file(ORIG)
    if not check("§1 original SHA-256", orig_sha == ORIG_SHA, orig_sha):
        print(f"FATAL: original hash wrong (got {orig_sha}); fail-closed abort")
        return 2

    check("§1 zImage range length", Z_END - Z_START == Z_SIZE, f"{Z_SIZE}")
    check("§1 SquashFS range length", S_END - S_START == S_SIZE, f"{S_SIZE}")
    check("§1 zImage orig-range SHA-256", sha256_range(ORIG, Z_START, Z_END) == Z_SHA)
    check("§1 SquashFS orig-range SHA-256", sha256_range(ORIG, S_START, S_END) == S_SHA)

    os.makedirs(TMPDIR, exist_ok=True)
    z_path = os.path.join(TMPDIR, "zimage_slice.bin")
    s_path = os.path.join(TMPDIR, "squashfs_slice.bin")
    vm_path = os.path.join(TMPDIR, "vmlinux_raw.bin")
    with open(ORIG, "rb") as f:
        f.seek(Z_START)
        with open(z_path, "wb") as out:
            left = Z_END - Z_START
            while left:
                b = f.read(min(1 << 20, left))
                out.write(b)
                left -= len(b)
        f.seek(S_START)
        with open(s_path, "wb") as out:
            left = S_END - S_START
            while left:
                b = f.read(min(1 << 20, left))
                out.write(b)
                left -= len(b)
    check("§1 materialized zImage SHA-256", sha256_file(z_path) == Z_SHA)
    check("§1 materialized SquashFS SHA-256", sha256_file(s_path) == S_SHA)
    check("§1 materialized zImage byte-equals orig range", bytes_equal_range(ORIG, Z_START, Z_END, z_path))
    check("§1 materialized SquashFS byte-equals orig range", bytes_equal_range(ORIG, S_START, S_END, s_path))
    check("§1 original unchanged after extraction", sha256_file(ORIG) == ORIG_SHA)

    # Informational: compare against existing extracted copies if present
    # (git-ignored; not gating when absent).
    for label, start, end, fname in [("zImage", Z_START, Z_END, "zimage_0x82C3D20-0x84C0D90.bin"),
                                     ("SquashFS", S_START, S_END, "squashfs_0x86C3D20-0x8FD2820.bin")]:
        ep = os.path.join(EXTDIR, fname)
        if os.path.exists(ep):
            check(f"§1 existing extracted {label} matches orig range",
                  sha256_file(ep) == sha256_range(ORIG, start, end))
        else:
            print(f"[INFO] existing extracted {label} absent (skipped, not counted)")

    # ---------- §2a zImage / kernel ----------
    print("\n== §2 zImage decompression + kernel identity ==")
    with open(z_path, "rb") as f:
        zi = f.read()
    check("§2 zImage magic 0x016F2818 at +0x24", struct.unpack_from("<I", zi, 0x24)[0] == 0x016F2818,
          hex(struct.unpack_from("<I", zi, 0x24)[0]))
    z_start, z_end = struct.unpack_from("<II", zi, 0x28)
    check("§2 zImage header start=0", z_start == 0, hex(z_start))
    check("§2 zImage header end=0x1FD070", z_end == 0x1FD070, hex(z_end))
    check("§2 zImage header end-start == slice length", z_end - z_start == len(zi))
    check("§2 gzip magic 1f 8b 08 at 0x3193", zi[GZIP_OFF:GZIP_OFF + 3] == b"\x1f\x8b\x08",
          zi[GZIP_OFF:GZIP_OFF + 3].hex())

    dec = zlib.decompressobj(31)
    try:
        vm = dec.decompress(zi[GZIP_OFF:])
    except zlib.error as e:
        check("§2 zlib.decompressobj(31) at 0x3193 succeeds", False, str(e))
        vm = b""
    check("§2 decompressed size 3486368", len(vm) == VMLINUX_SIZE, f"len={len(vm)}")
    check("§2 decompressor reached EOF", dec.eof is True)
    check("§2 decompressor unused tail 57 bytes (padding + zero + next-record bytes)", len(dec.unused_data) == 57,
          f"unused={len(dec.unused_data)}")
    if vm:
        vm_sha = hashlib.sha256(vm).hexdigest()
        check("§2 vmlinux SHA-256 (re-derived)", vm_sha == VMLINUX_SHA, vm_sha)
        with open(vm_path, "wb") as f:
            f.write(vm)
        # Second decoder on the exact gzip stream must agree.
        consumed = len(zi[GZIP_OFF:]) - len(dec.unused_data)
        try:
            vm2 = gzip.decompress(zi[GZIP_OFF:GZIP_OFF + consumed])
            check("§2 second decoder (gzip.decompress, exact stream) agrees", vm2 == vm)
        except Exception as e:  # noqa: BLE001
            check("§2 second decoder (gzip.decompress, exact stream) agrees", False, str(e))
        check("§2 vmlinux is raw image, not ELF at offset 0", vm[:4] != b"\x7fELF", vm[:4].hex())
        # Banner: exactly one Linux version line, exact components.
        check("§2 exactly one 'Linux version' banner", vm.count(b"Linux version") == 1,
              f"count={vm.count(b'Linux version')}")
        for token in [b"Linux version 3.18.11", b"(oscar_lin@RDFW-SRV13232)",
                      b"gcc version 4.8.3", b"OpenWrt/Linaro GCC 4.8-2014.04",
                      b"#638 PREEMPT Fri Aug 14 10:47:30 CST 2026"]:
            check(f"§2 banner contains {token.decode(errors='replace')}", token in vm)
        for token in [b"spca6500_init_early", b"SPCA6500", b"rdinit=/etc/preinit", b"cmdlinepart.mtdparts"]:
            check(f"§2 kernel contains {token.decode()}", token in vm)
        idx = vm.find(b"mtdparts=")
        check("§2 kernel 'mtdparts=' default is empty (NUL follows; no pinned partition string)",
              idx >= 0 and vm[idx + len(b"mtdparts=")] == 0, f"off={hex(idx) if idx >= 0 else -1}")

    # Negative controls (each must fail to decompress).
    check("§2 NEG offset 0x0 fails", raw_decompress_fails(zi[0x0:]))
    check("§2 NEG offset 0x3192 fails", raw_decompress_fails(zi[0x3192:]))
    check("§2 NEG offset 0x3194 fails", raw_decompress_fails(zi[0x3194:]))
    check("§2 NEG wchar zlib (wbits=15) at 0x3193 fails", raw_decompress_fails(zi[GZIP_OFF:], wbits=15))
    check("§2 NEG random bytes fail", raw_decompress_fails(os.urandom(1000)))
    with open(s_path, "rb") as f:
        sq_bytes = f.read()
    check("§2 NEG SquashFS bytes at gzip offset fail", raw_decompress_fails(sq_bytes[GZIP_OFF:]))

    r = run(["file", z_path])
    print("[INFO] file zImage:", r.stdout.strip())
    check("§2 file identifies slice as zImage (if file present)",
          ("zImage" in r.stdout) or (r.returncode != 0 and "unavailable" in (r.stderr + r.stdout).lower()))

    # ---------- §2b SquashFS superblock + unpack ----------
    print("\n== §2 SquashFS identity + unpack ==")
    check("§2 SquashFS magic hsqs", sq_bytes[:4] == b"hsqs")
    magic = struct.unpack_from("<I", sq_bytes, 0)[0]
    block_size = struct.unpack_from("<I", sq_bytes, 12)[0]
    comp = struct.unpack_from("<H", sq_bytes, 20)[0]
    smaj, smin = struct.unpack_from("<HH", sq_bytes, 28)
    bytes_used = struct.unpack_from("<Q", sq_bytes, 40)[0]
    check("§2 SquashFS magic word 0x73717368", magic == 0x73717368, hex(magic))
    check("§2 SquashFS version 4.0", (smaj, smin) == (4, 0), f"{smaj}.{smin}")
    check("§2 SquashFS compression 1 (zlib)", comp == 1, str(comp))
    check("§2 SquashFS block size 131072", block_size == 131072, str(block_size))
    check("§2 SquashFS bytes_used == slice length", bytes_used == len(sq_bytes) == S_SIZE,
          f"bytes_used={bytes_used}")

    r = run(["unsquashfs", "-s", s_path])
    check("§2 unsquashfs -s succeeds", r.returncode == 0, (r.stdout + r.stderr).strip().splitlines()[0:1] and "")
    check("§2 unsquashfs -s reports SQUASHFS 4:0", "SQUASHFS 4:0" in r.stdout)
    check("§2 unsquashfs -s reports Compression gzip", "Compression gzip" in r.stdout)
    check("§2 unsquashfs -s reports 858 inodes", "Number of inodes 858" in r.stdout)

    if os.path.isdir(ROOTFS):
        shutil.rmtree(ROOTFS)
    r = run(["unsquashfs", "-d", ROOTFS, s_path])
    check("§2 unsquashfs -d succeeds", r.returncode == 0,
          (r.stdout + r.stderr).strip().replace("\n", " ")[-160:])
    check("§2 unsquashfs reports 72 directories", "created 72 directories" in r.stdout)
    check("§2 unsquashfs reports 192 symlinks", "created 192 symlinks" in r.stdout)
    check("§2 unsquashfs reports 594 files", "created 594 files" in r.stdout)

    # Filesystem census (lstat-based; root itself counts toward dirs/inodes).
    n_dirs = n_syms = n_files = 0
    for dirpath, dirnames, filenames in os.walk(ROOTFS):
        for name in dirnames:
            p = os.path.join(dirpath, name)
            if os.path.islink(p):
                n_syms += 1
            else:
                n_dirs += 1
        for name in filenames:
            p = os.path.join(dirpath, name)
            if os.path.islink(p):
                n_syms += 1
            else:
                # FIFOs/sockets/devices would land here; unsquashfs reports 0 of each.
                if os.path.isfile(p):
                    n_files += 1
                else:
                    n_files += 1
    n_dirs += 1  # ROOTFS itself
    check("§2 census dirs (incl. root) == 72", n_dirs == 72, f"dirs={n_dirs}")
    check("§2 census symlinks == 192", n_syms == 192, f"syms={n_syms}")
    check("§2 census files == 594", n_files == 594, f"files={n_files}")
    check("§2 census inodes 594+72+192 == 858", n_files + n_dirs + n_syms == 858)

    for d in ["bin", "sbin", "usr", "lib", "etc", "www", "rom", "overlay"]:
        check(f"§2 rootfs dir {d}/ exists", os.path.isdir(os.path.join(ROOTFS, d)))
    check("§2 rootfs top-level contains report's 8 dirs", all(os.path.isdir(os.path.join(ROOTFS, d)) for d in ["bin", "sbin", "usr", "lib", "etc", "www", "rom", "overlay"]))
    check("§2 rootfs top-level set (16 dirs, report's '…' covers the rest)", sorted(os.listdir(ROOTFS)) == sorted(["bin", "dev", "etc", "lib", "media", "mnt", "overlay", "proc", "rom", "root", "sbin", "sys", "tmp", "usr", "var", "www"]),
          str(sorted(os.listdir(ROOTFS))))

    # Distribution identity.
    rel = rootfs_text("etc/openwrt_release")
    for line in ["DISTRIB_ID='OpenWrt'", "DISTRIB_RELEASE='Chaos Calmer'", "DISTRIB_CODENAME='chaos_calmer'",
                 "DISTRIB_TARGET='spca6500/SBC'", "DISTRIB_DESCRIPTION='OpenWrt Chaos Calmer 15.05'",
                 "DISTRIB_TAINTS='no-all no-ipv6 busybox'"]:
        check(f"§2 openwrt_release has {line}", line in rel)

    # Negative controls for SquashFS.
    r = run(["unsquashfs", "-s", z_path])
    check("§2 NEG zImage slice as SquashFS fails", r.returncode != 0, (r.stderr + r.stdout).strip()[:120])
    trunc_path = os.path.join(TMPDIR, "squash_trunc.bin")
    with open(trunc_path, "wb") as f:
        f.write(sq_bytes[:100000])
    check("§2 NEG truncated SquashFS (100000 B) unpack fails",
          run(["unsquashfs", "-d", os.path.join(TMPDIR, "rootfs-trunc"), trunc_path]).returncode != 0)
    r = run(["file", s_path])
    print("[INFO] file SquashFS:", r.stdout.strip())
    check("§2 file identifies slice as Squashfs (if file present)",
          ("Squashfs" in r.stdout) or (r.returncode != 0 and "unavailable" in (r.stderr + r.stdout).lower()))

    # ---------- §3 NAND geometry ----------
    print("\n== §3 NAND partition map + RAWC caveat ==")
    pat = re.compile(r"# mtd(\d+): ([0-9a-fA-F]+) ([0-9a-fA-F]+) \"([^\"]+)\"")
    t1 = pat.findall(rootfs_text("etc/partitions/partitions.sh"))
    t2 = pat.findall(rootfs_text("etc/partitions/partitions_common.sh"))
    expected = [("0", "00020000", "00020000", "RSV_Header"), ("1", "00080000", "00020000", "UBoot_Env"),
                ("2", "01120000", "00020000", "Reserve"), ("3", "000a0000", "00020000", "UBoot"),
                ("4", "00240000", "00020000", "Resource"), ("5", "01140000", "00020000", "Kernel"),
                ("6", "05980000", "00020000", "Root")]
    check("§3 partitions.sh mtd table exact (7 rows)", t1 == expected, str(t1))
    check("§3 partitions_common.sh table identical", t2 == expected)
    check("§3 erasesize 0x20000 throughout", all(e == "00020000" for _, _, e, _ in t1))
    sizes = [int(s, 16) for _, s, _, _ in t1]
    check("§3 total documented size 0x7F60000 (127.375 MiB)", sum(sizes) == 0x7F60000, hex(sum(sizes)))
    # Decimal labels: file is authoritative via hex; verify conversions.
    dec_ok = all(int(s, 16) == d for d, s in zip([131072, 524288, 17956864, 655360, 2359296, 18087936, 93847552], [x[1] for x in t1]))
    check("§3 hex->byte sizes exact", dec_ok)
    check("§3 mtd6 0x5980000 == 89.5 MiB (report 89.25 is a mislabel; hex governs)",
          int("05980000", 16) / 1048576 == 89.5, f"{int('05980000',16)/1048576}")
    # RAWC second scheme.
    rw = rootfs_text("etc/partitions/icatchtek_mount_root.sh")
    check("§3 RAWC header present", "RAWC" in rw)
    check("§3 RAWC MTD_KERNEL_INDEX=0", "MTD_KERNEL_INDEX=0" in rw)
    check("§3 RAWC MTD_ROOTFS_INDEX=1", "MTD_ROOTFS_INDEX=1" in rw)
    check("§3 RAWC MTD_ROOTFS_DATA_INDEX=3", "MTD_ROOTFS_DATA_INDEX=3" in rw)
    check("§3 RAWC mtd0=kernel differs from table mtd0=RSV_Header (two schemes)",
          ("mtd0" in rw and "kenrel" in rw.lower()) and t1[0][3] == "RSV_Header")
    check("§3 RAWC mtd2 = fastboot suspend image (comment)", "fastboot" in rw)
    check("§3 RAWC mtd3 = rootfs data overlayfs (comment)", "overlayfs" in rw)
    # Kernel cmdline-part pointer already checked in §2; restate role caveat.
    with open(vm_path, "rb") as f:
        vm_bytes = f.read()
    check("§3 kernel cmdlinepart.mtdparts present (live indices are cmdline-driven)",
          b"cmdlinepart.mtdparts" in vm_bytes)
    # U-Boot names are table text only in this evidence.
    for name in ["RSV_Header", "UBoot_Env", "UBoot"]:
        check(f"§3 table names {name} (text only)", name in [x[3] for x in t1])

    # ---------- §4 boot + overlay (static text only) ----------
    print("\n== §4 boot + overlay (static text; runtime PROVISIONAL) ==")
    pre = rootfs_text("etc/preinit")
    check("§4 preinit icatchtek_optimize_boot=1", "icatchtek_optimize_boot=1" in pre)
    check("§4 preinit starts systemipcd", "/usr/bin/systemipcd" in pre)
    check("§4 preinit starts AbilityWiFi", "AbilityWiFi" in pre)
    for disk in ["disk=B", "disk=C", "disk=H"]:
        check(f"§4 preinit ampmount {disk}", disk in pre)
    check("§4 preinit fast path exit 0 precedes preinit_mount_root hook",
          pre.find("exit 0") != -1 and pre.find("preinit_mount_root") != -1 and pre.find("exit 0") < pre.find("preinit_mount_root"))
    commented = [ln for ln in pre.splitlines() if "icatchtek_mount_root" in ln and ln.strip().startswith("#")]
    check("§4 preinit icatchtek_mount_root.sh call is commented out", len(commented) >= 1)
    check("§4 rdinit default points at /etc/preinit (kernel string)", b"rdinit=/etc/preinit" in vm_bytes)
    check("§4 mount_root_prepare mounts 5M tmpfs at /overlay", "mount -t tmpfs -o size=5M tmpfs" in rw)
    check("§4 mount_root marks #AB_modified", "#AB_modified" in rw)
    check("§4 UBIFS branch commented (ubiattach lines start with #)",
          any(ln.strip().startswith("#") and "ubiattach" in ln for ln in rw.splitlines()))
    check("§4 overlayfs lowerdir=/ upperdir=/overlay/upper",
          "lowerdir=/" in rw and "upperdir=/overlay/upper" in rw and "workdir=/overlay/work" in rw)
    check("§4 80_mount_root masks stock mount_root ('masked by iCatchtek')",
          "masked by iCatchtek" in rootfs_text("lib/preinit/80_mount_root"))

    # ---------- §5 update paths (separate; scoped) ----------
    print("\n== §5 Linux update paths (scoped; H4 separate) ==")
    sig_tokens = ["openssl", "sha256", "sha1", "md5sum", "signature", "usign", "verify"]
    for rel in ["etc/upgrade.conf", "lib/upgrade/platform.sh", "usr/scripts/upgrade.sh"]:
        txt = rootfs_text(rel).lower()
        found = [t for t in sig_tokens if t in txt]
        check(f"§5 {rel} has no crypto/signature tokens {sig_tokens}", found == [], f"found={found}")
    # Positive controls: token search can find signature tooling elsewhere.
    check("§5 POS usign binary exists (search not blind)", os.path.isfile(os.path.join(ROOTFS, "usr/bin/usign")))
    check("§5 POS UBoot token found in partitions.sh (search not blind)", "UBoot" in rootfs_text("etc/partitions/partitions.sh"))

    upg = rootfs_text("etc/upgrade.conf")
    check("§5.1 upgrade.conf reads /proc/icatch_upgrade", "/proc/icatch_upgrade" in upg)
    check("§5.1 upgrade.conf target /boot/uImage", "/boot/uImage" in upg)
    check("§5.1 upgrade.conf dd bs=512 conv=sync via $BOOT_IMAGE var", "dd bs=512 if=$UPGRADE_RET of=$BOOT_IMAGE conv=sync" in upg)
    check("§5.1 upgrade.conf BOOT_IMAGE=/boot/uImage", 'BOOT_IMAGE="/boot/uImage"' in upg)
    check("§5.1 upgrade.conf writes NULL back", '"NULL" > /proc/icatch_upgrade' in upg)
    check("§5.1 upgrade.conf guards NULL and BOOT_IMAGE", '!= "NULL"' in upg and '!= "$BOOT_IMAGE"' in upg)

    plat = rootfs_text("lib/upgrade/platform.sh")
    check("§5.2 platform.sh spca6350 magic 36333530", "spca6350" in plat and "36333530" in plat)
    check("§5.2 platform.sh spca6550 magic 36353530", "spca6550" in plat and "36353530" in plat)
    check("§5.2 platform.sh has NO spca6500 case", "spca6500" not in plat)
    check("§5.2 platform.sh 'Sysupgrade is not yet supported'", "Sysupgrade is not yet supported" in plat)
    common = rootfs_text("lib/upgrade/common.sh")
    check("§5.2 get_magic_long reads only 4 bytes (dd bs=4 count=1)", "dd bs=4 count=1" in common)
    check("§5.2 platform_do_upgrade runs $Upgrade -u", "$Upgrade -u" in plat)
    check("§5.2 Upgrade=/sbin/upgrade", "Upgrade=/sbin/upgrade" in plat)
    check("§5.2 /sbin/upgrade binary ABSENT", not os.path.exists(os.path.join(ROOTFS, "sbin/upgrade")) and not os.path.islink(os.path.join(ROOTFS, "sbin/upgrade")))
    check("§5.2 /sbin/upgraded present", os.path.isfile(os.path.join(ROOTFS, "sbin/upgraded")))
    check("§5.2 /sbin/sysupgrade present", os.path.isfile(os.path.join(ROOTFS, "sbin/sysupgrade")))
    ic = rootfs_text("lib/icatchtek.sh")
    check("§5.2 icatchtek.sh detects SPCA6350", "SPCA6350" in ic)
    check("§5.2 icatchtek.sh detects SPCA6550", "SPCA6550" in ic)
    check("§5.2 icatchtek.sh has NO SPCA6500/SPCA6500", "6500" not in ic)
    check("§5.2 icatchtek.sh falls back to generic", "generic" in ic)
    # Static-logic replica of the case statement (not executing target code).
    labels = re.findall(r"^\s*(spca\d+)\)", plat, flags=re.M)
    check("§5.2 case labels exactly [spca6350, spca6550]", labels == ["spca6350", "spca6550"], str(labels))
    def platform_result(board, magic):
        if board == "spca6350":
            return 0 if magic == "36333530" else 1
        if board == "spca6550":
            return 0 if magic == "36353530" else 1
        return 1  # falls through to 'not yet supported'
    check("§5.2 INACTIVE spca6500->1", platform_result("spca6500", "36333530") == 1)
    check("§5.2 INACTIVE generic->1 (6500 board-name fallback)", platform_result("generic", "36353530") == 1)
    check("§5.2 POS spca6350 correct magic->0", platform_result("spca6350", "36333530") == 0)
    check("§5.2 NEG spca6350 wrong magic->1", platform_result("spca6350", "36353530") == 1)

    us = rootfs_text("usr/scripts/upgrade.sh")
    check("§5.3 upgrade.sh DEFAULT_URL ftp.icatchtek.com/upgrade/upgrade-1.0.0.tar",
          'DEFAULT_URL="ftp.icatchtek.com/upgrade/upgrade-1.0.0.tar"' in us)
    check("§5.3 upgrade.sh DEFAULT_USER bsp", 'DEFAULT_USER="bsp"' in us)
    check("§5.3 upgrade.sh DEFAULT_PASSWORD bsp@ic", 'DEFAULT_PASSWORD="bsp@ic"' in us)
    check("§5.3 upgrade.sh uses wget", "wget" in us)
    check("§5.3 upgrade.sh runs upgrade -u", "upgrade -u" in us)
    check("§5.3 upgrade.sh requires root (id -u)", "id -u" in us)

    nand = rootfs_text("lib/upgrade/nand.sh")
    check("§5 nand.sh CI_UBIPART=ubi", 'CI_UBIPART="ubi"' in nand)
    check("§5 nand.sh CI_KERNPART=kernel", 'CI_KERNPART="kernel"' in nand)
    check("§5 nand.sh rootfs/rootfs_data volumes", "rootfs_data" in nand and "rootfs" in nand)
    prep = rootfs_text("etc/partitions/prepare_ubifs.sh")
    check("§5 prepare_ubifs.sh creates .RECOVERY/KERNEL", ".RECOVERY/KERNEL" in prep)
    check("§5 prepare_ubifs.sh creates .RECOVERY/OTHERS", ".RECOVERY/OTHERS" in prep)
    pc = rootfs_text("etc/partitions/partitions_common.sh")
    check("§5 partitions_common.sh RESERVE index 2 / KERNEL index 5",
          "RESERVE_PARTITION_INDEX=2" in pc and "KERNEL_PARTITION_INDEX=5" in pc)
    # H4 non-bearing (scoped): no container-trailer tokens in the update scripts.
    for rel in ["etc/upgrade.conf", "lib/upgrade/platform.sh", "lib/upgrade/nand.sh", "usr/scripts/upgrade.sh"]:
        txt = rootfs_text(rel).lower()
        check(f"§5 H4 {rel} mentions no FPUPDATE/0x500/trailer", all(t not in txt for t in ["fpupdate", "0x500", "trailer"]))

    # ---------- §6 mechanism (existence only; details deferred to T-075/F43) ----------
    print("\n== §6 dual-OS IPC mechanism (existence only; framing/dispatch in T-075) ==")
    print("[INFO] §6 does NOT re-derive framing/dispatch; those are T-075/F43 scope.")
    def inner_hash(rel):
        return sha256_file(os.path.join(ROOTFS, rel))
    check("§6 libdualosipc.so.1.0.0 size 34620", os.path.getsize(os.path.join(ROOTFS, "usr/lib/libdualosipc.so.1.0.0")) == 34620)
    check("§6 libdualosipc hash matches T-075", inner_hash("usr/lib/libdualosipc.so.1.0.0") == LIBDUALOS_SHA)
    check("§6 systemipcd size 8220", os.path.getsize(os.path.join(ROOTFS, "usr/bin/systemipcd")) == 8220)
    check("§6 systemipcd hash matches T-075", inner_hash("usr/bin/systemipcd") == SYSTEMIPCD_SHA)
    lib = read_rootfs("usr/lib/libdualosipc.so.1.0.0")
    check("§6 libdualosipc is ELF", lib[:4] == b"\x7fELF")
    for s in [b"DualosIpc_ChannelInit", b"DualosIpc_ChannelConnect", b"DualosIpc_ChannelDeInit"]:
        check(f"§6 libdualosipc contains {s.decode()}", s in lib)
    sysb = read_rootfs("usr/bin/systemipcd")
    check("§6 systemipcd is ELF", sysb[:4] == b"\x7fELF")
    for s in [b"LinuxSystemipcd_CmdChannelInit", b"LinuxSystemipcd_CmdChannelServerCB",
              b"LinuxSystemipcd_CtrlChannelServerCB", b"iAMW_Os_MountDiskEx", b"iAMW_Os_UnmountDiskEx",
              b"Unknow SYSTEM"]:
        check(f"§6 systemipcd contains {s.decode(errors='replace')}", s in sysb)
    amp = read_rootfs("usr/sbin/ampmount")
    check("§6 ampmount is ELF", amp[:4] == b"\x7fELF")
    for s in [b"ampFscOpen", b"ampFscGetAttr", b"ampFscMknod", b"ampFscFlush", b"ampFscFuncReq",
              b"fuse_main_real", b"the AMPFS server version(%d.%d.%d) is too old, please update FW",
              b"disk=[A/B/C/D/...]"]:
        check(f"§6 ampmount contains {s.decode(errors='replace')}", s in amp)
    for rel in ["usr/sbin/AbilityWiFi", "etc/bcm/wifi.sh", "usr/sbin/bcmdhd-probe.sh",
                "lib/modules/3.18.11/kernel/drivers/net/wireless/bcmdhd/bcmdhd.ko", "bin/bsa_app/bsa_server"]:
        check(f"§6/§2 path exists {rel}", os.path.isfile(os.path.join(ROOTFS, rel)))

    check("§1 original unchanged at end", sha256_file(ORIG) == ORIG_SHA)
    print(f"\nTOTAL: {PASSES} PASS, {FAILS} FAIL")
    if FAIL_NAMES:
        print("Failing checks:")
        for n in FAIL_NAMES:
            print(f"  - {n}")
    return 0 if FAILS == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
