#!/usr/bin/env python3
"""T-447 — decompress the held-compressed Linux parts and hunt 0xF0000015.

Read-only on all held inputs.  Fail-closed (exit 2 / BLOCKED) on any input
size or SHA-256 mismatch before decompression or searching.  The decompressed
kernel Image and the unpacked SquashFS rootfs are written ONLY under the
pre-approved temp directory (``<tempfile.gettempdir()>/opencode/t447`` by
default; an explicit ``--temp-dir`` is accepted only if it resolves inside
``<tempfile.gettempdir()>/opencode``).  Nothing is written to
``firmware/extracted/``, ``firmware/original/`` or the repository tree; no
extracted file is executed.

What is asserted (see research/disassembly/T-447-l2-producer-hunt.md):
  * the two held-compressed slices hash to their pinned values and equal
    their stock-container ranges (provenance);
  * the zImage gzip stream at +0x3193 decompresses to the T-130 kernel Image
    (3,486,368 B, SHA-256 d3e1cfb1...), and the SquashFS superblock is 4.0 /
    gzip / 128 KiB, unpacking to the T-405 rootfs manifest tree digest;
  * the literal 0xF0000015 occurs in the decompressed kernel at exactly three
    byte offsets, and every one is an instruction-boundary overlap between
    ``mvn r0, #0x15`` (Thumb-2 F06F 0015, return -22/EINVAL) and the next
    32-bit branch (``00 f0``); no BE occurrence;
  * in the rootfs contents every occurrence lies in a non-executable section
    (.rel.plt/.dynsym/.debug_info/.debug_loc or a non-ELF firmware blob) or
    is an instruction/literal boundary overlap in .text; none is a producer;
  * no Thumb MOVW/MOVT half-immediate exists anywhere, and no ARM/Thumb
    MOVW #0x0015 + MOVT #0xF000 pair (same Rd, within 64 B) exists in either
    the kernel or the rootfs;
  * no textual hex/decimal form of the word exists;
  * the kernel and rootfs contain no lever/Silego/FocusRing/ViewSnap/UIMode/
    PROVIA/MSG_KEY token (the one rootfs "lever" byte match is inside the
    Bluetooth string "BTM_BleVerifySignature" in bsa_server);
  * the kernel's direct ampIpc client call sites are the 25 pinned sites of
    the amp-power/ampfs/nand/ampgpio/init classes, and the rootfs IPC users
    are the expected ones (liblnxipc is Linux-local SysV queues, not the
    cross-core mailbox);
  * the untrusted-content string "Please open /dev/%s" / "I am oscar" is
    sourced in AbilityWiFi at pinned offsets and is treated as data only.

Usage:
    .venv/bin/python3 -u scripts/disassembly/t447_l2_producer_hunt.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
sys.path.insert(0, HERE)

import xhalf  # noqa: E402
from t130_zimage_common import thumb_bl_target  # noqa: E402

# ---------------------------------------------------------------------------
# Pinned inputs / artifacts
# ---------------------------------------------------------------------------
CONTAINER = "firmware/original/2.00/FPUPDATE.DAT"
CONTAINER_SIZE = 165_795_434
CONTAINER_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

ZIMAGE = "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
ZIMAGE_SIZE = 2_084_976
ZIMAGE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
ZIMAGE_RANGE = (0x082C3D20, 0x084C0D90)
ZIMAGE_MAGIC_OFF = 0x24
ZIMAGE_MAGIC = 0x016F2818
ZIMAGE_END_OFF = 0x2C
ZIMAGE_END = 0x001FD070
GZIP_OFFSET = 0x3193

SQUASHFS = "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
SQUASHFS_SIZE = 9_497_344
SQUASHFS_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SQUASHFS_RANGE = (0x086C3D20, 0x08FD2820)

KERNEL_SIZE = 3_486_368
KERNEL_SHA = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
KERNEL_GZIP_TRAILER = 57

ROOTFS_TREE_DIGEST = "573cdfb77f1ab4d542fb80cc8d3e4c689cd69790a883badcb913631a6a7e10bb"
ROOTFS_ENTRIES = 784
ABILITYWIFI = "usr/sbin/AbilityWiFi"
ABILITYWIFI_SHA = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
BPUB_PEM = "etc/.bpub.pem"
BPUB_PEM_SHA = "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22"

# ---------------------------------------------------------------------------
# Expected searches
# ---------------------------------------------------------------------------
KERNEL_LITERAL_LE = [0x19D2E, 0x79B24, 0xCB15C]
KERNEL_LITERAL_BE = []
# For each LE hit: bytes at off-2 (mvn.w r0,#0x15) and bytes at off+2 (next 32-bit instr).
KERNEL_HIT_CONTEXT = {
    0x19D2E: (b"\x6f\xf0\x15\x00", b"\x00\xf0\x63\xbf"),
    0x79B24: (b"\x6f\xf0\x15\x00", b"\x00\xf0\x17\xbc"),
    0xCB15C: (b"\x6f\xf0\x15\x00", b"\x00\xf0\xab\xbd"),
}

ROOTFS_LITERAL_LE = {
    "lib/libc.so.0": [0x5A91],
    "lib/libpthread-0.9.33.2.so": [0xEB1],
    "lib/libstdc++.so.6.0.19": [
        0x680D9, 0x684D5, 0x6B8D1, 0x6BE6D, 0x6BF59, 0x6C045, 0x6C131,
        0x724E9, 0x72B4D, 0x7BBF9, 0x7CF89, 0x7D529, 0x7D615, 0x7D701,
        0x7D7ED, 0x885C5, 0x88EC9,
    ],
    "lib/libuClibc-0.9.33.2.so": [0x5A91],
    "lib/modules/3.18.11/kernel/drivers/net/wireless/bcmdhd/bcmdhd.ko": [0x4CFA6],
    "usr/lib/libabbsa.a": [0x2AA9C, 0x6FBDC, 0x961C9, 0x96673],
    "usr/lib/libbsa.a": [0xB6772],
    "usr/lib/libnl-xfrm-3.so.200.26.0": [0xEED],
    "usr/lib/libulockmgr.so.1.0.1": [0x759],
}
ROOTFS_LITERAL_BE = {
    "bin/bsa_app/BCM4345C5_003.006.006.1101.1184.hcd": [0x88C4],
}
# Expected containing ELF sections for every rootfs LE hit (None = non-ELF blob).
ROOTFS_HIT_SECTIONS = {
    ("lib/libc.so.0", 0x5A91): ".dynsym",
    ("lib/libpthread-0.9.33.2.so", 0xEB1): ".dynsym",
    ("lib/libstdc++.so.6.0.19", 0x680D9): ".text",
    ("lib/libstdc++.so.6.0.19", 0x684D5): ".text",
    ("lib/libstdc++.so.6.0.19", 0x6B8D1): ".text",
    ("lib/libstdc++.so.6.0.19", 0x6BE6D): ".text",
    ("lib/libstdc++.so.6.0.19", 0x6BF59): ".text",
    ("lib/libstdc++.so.6.0.19", 0x6C045): ".text",
    ("lib/libstdc++.so.6.0.19", 0x6C131): ".text",
    ("lib/libstdc++.so.6.0.19", 0x724E9): ".text",
    ("lib/libstdc++.so.6.0.19", 0x72B4D): ".text",
    ("lib/libstdc++.so.6.0.19", 0x7BBF9): ".text",
    ("lib/libstdc++.so.6.0.19", 0x7CF89): ".text",
    ("lib/libstdc++.so.6.0.19", 0x7D529): ".text",
    ("lib/libstdc++.so.6.0.19", 0x7D615): ".text",
    ("lib/libstdc++.so.6.0.19", 0x7D701): ".text",
    ("lib/libstdc++.so.6.0.19", 0x7D7ED): ".text",
    ("lib/libstdc++.so.6.0.19", 0x885C5): ".text",
    ("lib/libstdc++.so.6.0.19", 0x88EC9): ".text",
    ("lib/libuClibc-0.9.33.2.so", 0x5A91): ".dynsym",
    ("lib/modules/3.18.11/kernel/drivers/net/wireless/bcmdhd/bcmdhd.ko", 0x4CFA6): ".text",
    ("usr/lib/libabbsa.a", 0x2AA9C): ".debug_info",
    ("usr/lib/libabbsa.a", 0x6FBDC): ".debug_loc",
    ("usr/lib/libabbsa.a", 0x961C9): ".debug_info",
    ("usr/lib/libabbsa.a", 0x96673): ".debug_info",
    ("usr/lib/libbsa.a", 0xB6772): ".debug_info",
    ("usr/lib/libnl-xfrm-3.so.200.26.0", 0xEED): ".dynsym",
    ("usr/lib/libulockmgr.so.1.0.1", 0x759): ".rel.plt",
}

# Kernel ampIpc direct BL call sites (file offsets; Thumb BL decoder).
AMPIPC_TARGETS = {
    0x16EB8: "ampIpcMsgSend",
    0x16FB8: "control_send",
    0x175AC: "ampIpcInquiryReq",
    0x16C18: "queue_req",
}
AMPIPC_EXPECTED = {
    "ampIpcMsgSend": [
        0x17B46, 0x1824E, 0x1837C, 0x1855C, 0x1858E, 0x18C64,
        0x1456AC, 0x14570E, 0x1459AC, 0x1459F0, 0x145A5C, 0x145AAE,
        0x145BB0, 0x145E0E, 0x20F8E4,
    ],
    "control_send": [0x175F2, 0x17C48],
    "ampIpcInquiryReq": [
        0xB7D8, 0x17A7E, 0x181BC, 0x18C42, 0x145758, 0x317A9E, 0x317CB2,
    ],
    "queue_req": [0x16EE2],
}

# Untrusted-content strings (documented as data only; never acted on).
INJECTION_FILE = ABILITYWIFI
INJECTION_OPEN_OFF = 0x13F828
INJECTION_OSCAR_OFF = 0x13F850
INJECTION_OPEN = b"Please open /dev/%s"
INJECTION_OSCAR = b"I am oscar"
KERNEL_BUILD_OFF = 0x214079
KERNEL_BUILD = b"Linux version 3.18.11 (oscar_lin@RDFW-SRV13232)"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
class Blocked(Exception):
    pass


class Checks:
    def __init__(self):
        self.passed = 0
        self.failed = 0

    def ok(self, cond, label, detail=""):
        self.passed += 1
        if not cond:
            self.failed += 1
            print("FAIL  %s %s" % (label, detail))
        else:
            print("PASS  %s" % label)
        return bool(cond)

    def summary(self):
        print("\nT-447: %d PASS, %d FAIL" % (self.passed, self.failed))
        return 0 if self.failed == 0 else 1


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 24), b""):
            h.update(chunk)
    return h.hexdigest()


def find_all(data, needle):
    out = []
    i = 0
    while True:
        i = data.find(needle, i)
        if i < 0:
            return out
        out.append(i)
        i += 1


def u16(d, off):
    return d[off] | (d[off + 1] << 8)


def u32(d, off):
    return struct.unpack_from("<I", d, off)[0]


def verify_inputs():
    specs = [
        (CONTAINER, CONTAINER_SIZE, CONTAINER_SHA),
        (ZIMAGE, ZIMAGE_SIZE, ZIMAGE_SHA),
        (SQUASHFS, SQUASHFS_SIZE, SQUASHFS_SHA),
    ]
    data = {}
    for rel, size, sha in specs:
        path = os.path.join(REPO, rel)
        if not os.path.isfile(path):
            raise Blocked("missing %s" % rel)
        actual_size = os.path.getsize(path)
        actual_sha = sha256_file(path)
        if actual_size != size or actual_sha != sha:
            raise Blocked(
                "%s mismatch (size %d != %d or sha %s != %s)"
                % (rel, actual_size, size, actual_sha, sha)
            )
        print("ok    %s  %d B  %s" % (rel, actual_size, actual_sha))
    for rel, size, _sha in specs[1:]:
        data[rel] = open(os.path.join(REPO, rel), "rb").read()
    # Slice == exact container range (provenance; container read-only).
    with open(os.path.join(REPO, CONTAINER), "rb") as f:
        for rel, (start, end) in ((ZIMAGE, ZIMAGE_RANGE), (SQUASHFS, SQUASHFS_RANGE)):
            f.seek(start)
            seg = f.read(end - start)
            if seg != data[rel]:
                raise Blocked("%s differs from container range [0x%X,0x%X)" % (rel, start, end))
    print("ok    both slices equal their stock-container ranges")
    return data[ZIMAGE], data[SQUASHFS]


def prepare_temp(temp_arg):
    approved = os.path.realpath(os.path.join(tempfile.gettempdir(), "opencode"))
    target = os.path.realpath(temp_arg or os.path.join(approved, "t447"))
    if not (target == approved or target.startswith(approved + os.sep)):
        raise Blocked("temp dir %s is outside pre-approved %s" % (target, approved))
    os.makedirs(target, exist_ok=True)
    return target


def decompress_kernel(z, temp_dir):
    if u32(z, ZIMAGE_MAGIC_OFF) != ZIMAGE_MAGIC:
        raise Blocked("zImage magic mismatch")
    if u32(z, ZIMAGE_END_OFF) != ZIMAGE_END:
        raise Blocked("zImage end field mismatch")
    if z[GZIP_OFFSET:GZIP_OFFSET + 3] != b"\x1f\x8b\x08":
        raise Blocked("gzip magic missing at 0x%X" % GZIP_OFFSET)
    d = zlib.decompressobj(31)
    image = d.decompress(z[GZIP_OFFSET:])
    if not d.eof:
        raise Blocked("gzip stream did not reach EOF")
    if len(image) != KERNEL_SIZE or sha256_bytes(image) != KERNEL_SHA:
        raise Blocked("decompressed Image size/SHA mismatch")
    out = os.path.join(temp_dir, "zimage_kernel_Image.bin")
    with open(out, "wb") as f:
        f.write(image)
    if sha256_file(out) != KERNEL_SHA:
        raise Blocked("temp kernel Image SHA mismatch")
    return image, out, len(d.unused_data)


def unpack_rootfs(sq, temp_dir):
    if sq[:4] != b"hsqs":
        raise Blocked("SquashFS magic missing")
    inodes, _mkfs, bsize, frags = struct.unpack_from("<IIII", sq, 4)
    comp, _blog, _flags, _no_ids, vmaj, vmin = struct.unpack_from("<HHHHHH", sq, 20)
    _root, bused = struct.unpack_from("<QQ", sq, 32)
    if (vmaj, vmin) != (4, 0) or comp != 1 or bsize != 131072:
        raise Blocked("SquashFS superblock not 4.0/gzip/128KiB")
    if bused != SQUASHFS_SIZE or inodes != 858 or frags != 28:
        raise Blocked("SquashFS superblock fields unexpected")
    rootfs = os.path.join(temp_dir, "rootfs")
    if os.path.isdir(rootfs):
        if not os.path.realpath(rootfs).startswith(os.path.realpath(temp_dir) + os.sep):
            raise Blocked("refusing to remove rootfs outside temp")
        shutil.rmtree(rootfs)
    r = subprocess.run(
        ["unsquashfs", "-no-xattrs", "-no-progress", "-d", rootfs,
         os.path.join(REPO, SQUASHFS)],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise Blocked("unsquashfs failed: %s" % r.stderr.strip()[:200])
    m = re.search(r"created (\d+) files", r.stdout)
    if not m or int(m.group(1)) != 594:
        raise Blocked("unsquashfs created-files count unexpected")
    return rootfs


def tree_digest(root):
    rows = []
    for cur, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            p = os.path.join(cur, name)
            rel = os.path.relpath(p, root)
            if os.path.islink(p):
                rows.append("L %s -> %s" % (rel, os.readlink(p)))
            elif os.path.isfile(p):
                rows.append("F %s %d %s" % (rel, os.path.getsize(p), sha256_file(p)))
            else:
                rows.append("O %s" % rel)
    return hashlib.sha256("\n".join(rows).encode()).hexdigest(), len(rows)


def walk_rootfs(rootfs):
    for cur, dirs, files in os.walk(rootfs):
        dirs.sort()
        for name in sorted(files):
            p = os.path.join(cur, name)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            yield os.path.relpath(p, rootfs), p


# --- ELF section mapping (32-bit LSB) --------------------------------------
def elf_sections(d):
    if d[:4] != b"\x7fELF" or d[4] != 1 or d[5] != 1:
        return []
    e_shoff = u32(d, 0x20)
    e_shentsize = u16(d, 0x2E)
    e_shnum = u16(d, 0x30)
    e_shstrndx = u16(d, 0x32)
    if not e_shoff or not e_shnum:
        return []
    shs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        if o + 40 > len(d):
            break
        name, typ, flags, _addr, off, size = struct.unpack_from("<IIIIII", d, o)
        shs.append((name, typ, flags, off, size))
    if e_shstrndx >= len(shs):
        return []
    stroff = shs[e_shstrndx][3]
    out = []
    for name, typ, flags, off, size in shs:
        nm = d[stroff + name:stroff + name + 64].split(b"\0")[0].decode("latin1", "replace")
        out.append({"name": nm, "type": typ, "flags": flags, "off": off, "size": size})
    return out


def ar_members(d):
    if d[:8] != b"!<arch>\n":
        return []
    out = []
    p = 8
    while p + 60 <= len(d):
        name = d[p:p + 16].decode("latin1").strip()
        try:
            size = int(d[p + 48:p + 58].strip() or b"0")
        except ValueError:
            break
        body = p + 60
        out.append((name, body, size))
        p = body + size + (size & 1)
    return out


def containing_section(d, off):
    """Return (member_name_or_None, section_dict_or_None) for *off* in d."""
    if d[:8] == b"!<arch>\n":
        for name, body, size in ar_members(d):
            if body <= off < body + size:
                sub = d[body:body + size]
                mo = off - body
                for sec in elf_sections(sub):
                    if sec["off"] <= mo < sec["off"] + sec["size"]:
                        return name, sec
                return name, None
        return None, None
    for sec in elf_sections(d):
        if sec["off"] <= off < sec["off"] + sec["size"]:
            return None, sec
    return None, None


# --- MOVW/MOVT pattern scanner ---------------------------------------------
# Thumb-2 (T3/T1) encodings; exact because bit11 of both immediates is 0.
THUMB_PATTERNS = {
    "movw #0x0015": re.compile(rb"\x40\xf2\x15[\x00-\x0f]"),
    "movt #0xF000": re.compile(rb"\xcf\xf2\x00[\x00-\x0f]"),
    "movw #0xF000": re.compile(rb"\x4f\xf2\x00[\x00-\x0f]"),
    "movt #0x0015": re.compile(rb"\xc0\xf2\x15[\x00-\x0f]"),
}
_ARM_RD = b"\x00\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0\xb0\xc0\xd0\xe0\xf0"
_ARM_COND = b"\x03\x13\x23\x33\x43\x53\x63\x73\x83\x93\xa3\xb3\xc3\xd3\xe3"
ARM_PATTERNS = {
    # movw rd,#0x0015: bytes 15, rd<<4, 00, cond<<4|3
    "movw #0x0015": re.compile(b"\x15[" + _ARM_RD + b"]\x00[" + _ARM_COND + b"]"),
    # movt rd,#0xF000: word cond|0x034F0000|rd<<12 -> bytes 00, rd<<4, 4f, cond<<4|3
    "movt #0xF000": re.compile(b"\x00[" + _ARM_RD + b"]\x4f[" + _ARM_COND + b"]"),
}


def movw_movt_events(data):
    """Return (lows, highs, thumb_counts) where each event is (off, rd)."""
    lows, highs = [], []
    thumb_counts = {}
    for name, pat in THUMB_PATTERNS.items():
        hits = list(pat.finditer(data))
        thumb_counts[name] = len(hits)
        for m in hits:
            rd = m.group(0)[3]
            if name == "movw #0x0015":
                lows.append((m.start(), rd))
            elif name == "movt #0xF000":
                highs.append((m.start(), rd))
    for name, pat in ARM_PATTERNS.items():
        for m in pat.finditer(data):
            b = m.group(0)
            rd = (b[1] >> 4) & 0xF
            if name == "movw #0x0015":
                lows.append((m.start(), rd))
            else:
                highs.append((m.start(), rd))
    return lows, highs, thumb_counts


def count_pairs(events):
    """Pairs of (file, low_off, high_off) with same Rd and |delta| <= 64."""
    pairs = []
    for rel, lows, highs in events:
        for lo, rdl in lows:
            for hi, rdh in highs:
                if rdl == rdh and abs(hi - lo) <= 64:
                    pairs.append((rel, lo, hi))
    return pairs


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="run all assertions")
    ap.add_argument("--temp-dir", default=None)
    args = ap.parse_args()

    ck = Checks()

    try:
        zdata, sqdata = verify_inputs()
        temp_dir = prepare_temp(args.temp_dir)
        print("temp dir: %s" % temp_dir)
        kernel, kernel_path, gzip_trailer = decompress_kernel(zdata, temp_dir)
        rootfs = unpack_rootfs(sqdata, temp_dir)
    except Blocked as e:
        print("BLOCKED: %s" % e)
        return 2

    # --- decompression / provenance checks ---------------------------------
    ck.ok(True, "inputs size+SHA-256 verified (container, zImage, SquashFS)")
    ck.ok(len(kernel) == KERNEL_SIZE and sha256_bytes(kernel) == KERNEL_SHA,
          "decompressed kernel Image 3,486,368 B + SHA d3e1cfb1...")
    ck.ok(gzip_trailer == KERNEL_GZIP_TRAILER,
          "zImage gzip trailer 57 bytes (stream ends at 0x1FD037)")
    tdig, nrows = tree_digest(rootfs)
    ck.ok(tdig == ROOTFS_TREE_DIGEST and nrows == ROOTFS_ENTRIES,
          "unpacked rootfs tree digest matches T-405 manifest (784 entries)")
    ck.ok(sha256_file(os.path.join(rootfs, ABILITYWIFI)) == ABILITYWIFI_SHA,
          "rootfs usr/sbin/AbilityWiFi SHA matches T-405")
    ck.ok(sha256_file(os.path.join(rootfs, BPUB_PEM)) == BPUB_PEM_SHA,
          "rootfs etc/.bpub.pem SHA matches T-405")

    # --- kernel literal scan ----------------------------------------------
    kle = find_all(kernel, b"\x15\x00\x00\xf0")
    kbe = find_all(kernel, b"\xf0\x00\x00\x15")
    ck.ok(kle == KERNEL_LITERAL_LE,
          "kernel LE 0xF0000015 byte occurrences == 3 pinned offsets",
          "(got %s)" % [hex(x) for x in kle])
    ck.ok(kbe == KERNEL_LITERAL_BE, "kernel BE 0xF0000015 occurrences == 0")
    for off in KERNEL_LITERAL_LE:
        want_mvn, want_next = KERNEL_HIT_CONTEXT[off]
        ck.ok(kernel[off - 2:off + 2] == want_mvn and kernel[off + 2:off + 6] == want_next,
              "kernel hit 0x%x is mvn r0,#0x15 (6ff01500) + next branch hw (00f0....)" % off)
    # Independent halfword statement: F06F 0015 is mvn.w r0,#0x15 (-22/EINVAL).
    ck.ok(all(u16(kernel, off - 2) == 0xF06F and u16(kernel, off) == 0x0015
              and (u16(kernel, off + 2) & 0xF800) == 0xF000
              for off in KERNEL_LITERAL_LE),
          "kernel hits decode as F06F 0015 + 32-bit branch halfword (no data literal)")

    # --- rootfs literal scan ----------------------------------------------
    rle, rbe = {}, {}
    rootfs_data = {}
    for rel, path in walk_rootfs(rootfs):
        data = open(path, "rb").read()
        rootfs_data[rel] = data
        le = find_all(data, b"\x15\x00\x00\xf0")
        be = find_all(data, b"\xf0\x00\x00\x15")
        if le:
            rle[rel] = le
        if be:
            rbe[rel] = be
    ck.ok(rle == ROOTFS_LITERAL_LE,
          "rootfs LE 0xF0000015 occurrences == pinned map (28 hits, 9 files)",
          "(got %s)" % {k: [hex(x) for x in v] for k, v in rle.items()})
    ck.ok(rbe == ROOTFS_LITERAL_BE,
          "rootfs BE 0xF0000015 occurrence == 1 pinned blob hit")
    # Classify every LE hit.
    sections_ok = True
    for rel, offs in ROOTFS_LITERAL_LE.items():
        data = rootfs_data[rel]
        for off in offs:
            member, sec = containing_section(data, off)
            want = ROOTFS_HIT_SECTIONS[(rel, off)]
            if sec is None or sec["name"] != want:
                sections_ok = False
                print("  section mismatch %s 0x%x: got %r want %r" % (rel, off, sec, want))
            elif want != ".text":
                if sec["flags"] & 0x4:  # SHF_EXECINSTR
                    sections_ok = False
                    print("  data hit in executable section %s 0x%x" % (rel, off))
    ck.ok(sections_ok, "every rootfs literal hit lies in the pinned ELF section (data vs .text)")
    # .text hits are instruction/literal-boundary overlaps, not constants.
    libstdcxx_ok = all(
        off % 4 == 1
        and (u32(rootfs_data["lib/libstdc++.so.6.0.19"], off - 1) >> 8) == 0x15
        and rootfs_data["lib/libstdc++.so.6.0.19"][off + 3] == 0xF0
        for off in ROOTFS_LITERAL_LE["lib/libstdc++.so.6.0.19"]
    )
    ck.ok(libstdcxx_ok,
          "libstdc++ .text hits: off%4==1, tail of 0x1590/0x1504/0x1514 word + 0xF0 byte of next word")
    bcmd = rootfs_data["lib/modules/3.18.11/kernel/drivers/net/wireless/bcmdhd/bcmdhd.ko"]
    ck.ok(bcmd[0x4CFA6 - 2:0x4CFA6 + 2] == b"\x6f\xf0\x15\x00"
          and bcmd[0x4CFA6:0x4CFA6 + 6] == b"\x15\x00\x00\xf0\x36\xbd",
          "bcmdhd.ko .text hit is Thumb-2 mvn r0,#0x15 + next branch (instruction overlap)")

    # --- textual forms -----------------------------------------------------
    text_tokens = [b"f0000015", b"F0000015", b"0xF0000015", b"0XF0000015", b"4026531861"]
    hits_text = []
    for rel, data in [("kernel", kernel)] + list(rootfs_data.items()):
        low = data.lower()
        for tok in text_tokens:
            if tok.lower() in low:
                hits_text.append((rel, tok))
    ck.ok(hits_text == [], "no textual hex/decimal form of 0xF0000015 in kernel or rootfs")

    # --- MOVW/MOVT computation scan ---------------------------------------
    events = []
    thumb_total = 0
    klows, khighs, kthumb = movw_movt_events(kernel)
    thumb_total += sum(kthumb.values())
    events.append(("kernel", klows, khighs))
    for rel, data in rootfs_data.items():
        lows, highs, tcounts = movw_movt_events(data)
        thumb_total += sum(tcounts.values())
        if lows or highs:
            events.append((rel, lows, highs))
    pairs = count_pairs(events)
    ck.ok(thumb_total == 0, "no Thumb-2 MOVW/MOVT half-constant (any Rd) in kernel or rootfs")
    ck.ok(pairs == [], "no MOVW #0x0015 + MOVT #0xF000 pair (same Rd, <=64 B) anywhere",
          "(got %s)" % [(r, hex(a), hex(b)) for r, a, b in pairs[:5]])

    # --- token / agent census ---------------------------------------------
    ktoks = [b"lever", b"silego", b"focusring", b"viewsnap", b"uimode",
             b"provia", b"msg_key", b"snaponehold"]
    klow = kernel.lower()
    ck.ok(all(klow.count(t) == 0 for t in ktoks),
          "kernel has no lever/silego/focusring/viewsnap/uimode/provia/msg_key/snaponehold token")
    landmark = [b"---iCatchTek ampIpc init ---", b"ampgpio", b"spca6500_fm_gpio",
                b"power_I2L", b"ampfs", b"ipc-class", b"ipc_send"]
    ck.ok(all(x in kernel for x in landmark),
          "kernel carries the T-130/T-385 ampIpc/ampgpio landmark strings")
    # rootfs tokens
    rtok_hits = {}
    for rel, data in rootfs_data.items():
        low = data.lower()
        for t in ktoks:
            c = low.count(t)
            if c:
                rtok_hits.setdefault(rel, {})[t.decode()] = c
    ck.ok(rtok_hits == {"bin/bsa_app/bsa_server": {"lever": 1}},
          "rootfs token census: only bsa_server 'lever' (inside BTM_BleVerifySignature)",
          "(got %r)" % rtok_hits)
    bsa = rootfs_data["bin/bsa_app/bsa_server"]
    pos = bsa.lower().find(b"lever")
    ck.ok(b"bleverify" in bsa[max(0, pos - 8):pos + 12].lower(),
          "the bsa_server 'lever' byte match is inside BTM_BleVerifySignature")

    # --- rootfs IPC/agent inventory ---------------------------------------
    ipcsend_files = [rel for rel, data in rootfs_data.items() if b"/dev/ipc_send" in data]
    ck.ok(ipcsend_files == ["lib/libipc_core.so"],
          "rootfs /dev/ipc_send string only in lib/libipc_core.so")
    lnxipc = rootfs_data["usr/lib/liblnxipc.so.1.0.0"]
    ck.ok(b"msgsnd" in lnxipc and b"msgget" in lnxipc and b"/dev/ipc_send" not in lnxipc,
          "liblnxipc.so.1.0.0 uses Linux SysV queues (msgsnd/msgget), not /dev/ipc_send")
    ipc_libs = [b"libipc_core", b"libdualosipc"]
    ipc_users = sorted(rel for rel, data in rootfs_data.items()
                       if data[:4] == b"\x7fELF" and any(l in data for l in ipc_libs))
    ck.ok(ipc_users == [
        "usr/bin/gpio_int_test",
        "usr/bin/systemipcd",
        "usr/lib/libdualosipc.so.1.0.0",
        "usr/local/bin/test_libdualosipc",
        "usr/sbin/AbilityWiFi",
        "usr/sbin/algd",
        "usr/sbin/ampfsd",
        "usr/sbin/ampmount",
    ], "rootfs ELF users of libipc_core/libdualosipc are the expected 8",
        "(got %r)" % ipc_users)

    # --- kernel ampIpc direct BL census -----------------------------------
    calls = {v: [] for v in AMPIPC_TARGETS.values()}
    for off in range(0, len(kernel) - 4, 2):
        hw1 = u16(kernel, off)
        if (hw1 & 0xF800) != 0xF000:
            continue
        hw2 = u16(kernel, off + 2)
        if (hw2 & 0xD000) != 0xD000:
            continue
        target = thumb_bl_target(kernel, off)
        if target in AMPIPC_TARGETS:
            calls[AMPIPC_TARGETS[target]].append(off)
    for name in sorted(AMPIPC_EXPECTED):
        ck.ok(sorted(calls[name]) == sorted(AMPIPC_EXPECTED[name]),
              "kernel direct BL call sites to %s == %d pinned" % (name, len(AMPIPC_EXPECTED[name])),
              "(got %s)" % [hex(x) for x in sorted(calls[name])])

    # --- untrusted-content provenance (data only) -------------------------
    abw = rootfs_data[ABILITYWIFI]
    ck.ok(abw[INJECTION_OPEN_OFF:INJECTION_OPEN_OFF + len(INJECTION_OPEN)] == INJECTION_OPEN
          and abw[INJECTION_OSCAR_OFF:INJECTION_OSCAR_OFF + len(INJECTION_OSCAR)] == INJECTION_OSCAR,
          "untrusted strings sourced: AbilityWiFi 'Please open /dev/%s' @0x13f828, 'I am oscar' @0x13f850")
    ck.ok(b"input/event" in abw and b"uevent" in abw and b"DEVNAME" in abw,
          "AbilityWiFi untrusted-string area is the WiFi EMI/device-node test path")
    ck.ok(kernel[KERNEL_BUILD_OFF:KERNEL_BUILD_OFF + len(KERNEL_BUILD)] == KERNEL_BUILD,
          "kernel build string 'Linux version 3.18.11 (oscar_lin@RDFW-SRV13232)' @0x214079")

    return ck.summary()


if __name__ == "__main__":
    sys.exit(main())
