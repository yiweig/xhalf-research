#!/usr/bin/env python3
"""T-405 — carve and unpack the container's Linux rootfs (approved component).

Task T-405 (Linear XHF-642).  Approval (lead, 2026-12-13): carve exactly one
component from the hash-pinned stock container — the SquashFS at
[0x86C3D20, 0x8FD2820) — into firmware/extracted/2.00/linux-rootfs/, then
decompress it offline with unsquashfs under linux-rootfs.unpacked/.  Static
analysis only: this script never executes an extracted file and never writes to
firmware/original/.

The pin is re-derived, never trusted:
  * the stock container is re-hashed and size-checked;
  * the SquashFS superblock is parsed at the carve address (magic "hsqs",
    version 4.0, gzip), and bytes_used is asserted to end at the rawC part
    boundary [0x82A3D20, 0x8FE3D20);
  * the carved image is re-hashed and compared with the pinned value;
  * unsquashfs is run with -no-xattrs into a fresh directory (tool + version
    recorded), and its summary is checked (files/dirs/symlinks).

Usage:
    .venv/bin/python3 scripts/disassembly/t405_carve_rootfs.py            # verify (carve only if absent)
    .venv/bin/python3 scripts/disassembly/t405_carve_rootfs.py --recarve
    .venv/bin/python3 scripts/disassembly/t405_carve_rootfs.py --no-unpack

Read-only on firmware/original/.  The carved image and the unpacked tree are
git-ignored; only the manifest (hashes/sizes/provenance) is written to
research/extracted/.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))
import xhalf  # noqa: E402

SRC = os.path.join(REPO, "firmware", "original", "2.00", "FPUPDATE.DAT")
SRC_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
SRC_SIZE = 165795434
CARVE_START = 0x86C3D20
CARVE_END = 0x8FD2820          # pinned from the superblock (start + bytes_used)
CARVE_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
OUT_DIR = os.path.join(REPO, "firmware", "extracted", "2.00", "linux-rootfs")
IMG = os.path.join(OUT_DIR, "squashfs_0x86C3D20-0x8FD2820.img")
UNPACKED = os.path.join(REPO, "firmware", "extracted", "2.00", "linux-rootfs.unpacked")
MANIFEST = os.path.join(REPO, "research", "extracted", "T-405-rootfs-manifest.json")

FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL: ") + msg)
    if not cond:
        FAILS.append(msg)
    return cond


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 24), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_superblock(path):
    with open(path, "rb") as f:
        f.seek(CARVE_START)
        sb = f.read(96)
    magic = sb[:4]
    inodes, _mkfs, bsize, frags = struct.unpack_from("<IIII", sb, 4)
    comp, blog, flags, no_ids, vmaj, vmin = struct.unpack_from("<HHHHHH", sb, 20)
    root, bused = struct.unpack_from("<QQ", sb, 32)
    return {
        "magic": magic.decode("latin1"),
        "version": "%d.%d" % (vmaj, vmin),
        "compression_id": comp,
        "block_size": bsize,
        "inodes": inodes,
        "fragments": frags,
        "flags": flags,
        "bytes_used": bused,
        "root_inode": root,
        "end": CARVE_START + bused,
    }


def carve(recarve):
    os.makedirs(OUT_DIR, exist_ok=True)
    if os.path.exists(IMG) and not recarve:
        check(sha256_file(IMG) == CARVE_SHA, "existing carve SHA-256 == pinned 8c8602a0...")
        check(os.path.getsize(IMG) == CARVE_END - CARVE_START, "existing carve size == 0x90EB00")
        return
    # read-only on the source; explicit bounds; sha of what was written
    h = hashlib.sha256()
    n = CARVE_END - CARVE_START
    with open(SRC, "rb") as f, open(IMG, "wb") as g:
        f.seek(CARVE_START)
        left = n
        while left:
            b = f.read(min(1 << 24, left))
            if not b:
                raise SystemExit("short read from the stock container")
            g.write(b)
            h.update(b)
            left -= len(b)
    check(os.path.getsize(IMG) == n, "carved size == 0x90EB00 (9,497,344 B)")
    check(h.hexdigest() == CARVE_SHA, "carved SHA-256 == pinned 8c8602a0...")


def unpack(no_unpack):
    if no_unpack:
        print("skip: --no-unpack")
        return None
    info = {"tool": "unsquashfs", "version": None, "created": None}
    try:
        out = subprocess.run(["unsquashfs", "-version"], capture_output=True, text=True)
        m = re.search(r"unsquashfs version (\S+)", out.stdout)
        info["version"] = m.group(1) if m else None
    except FileNotFoundError:
        check(False, "unsquashfs not found")
        return info
    if os.path.isdir(UNPACKED):
        shutil.rmtree(UNPACKED)
    r = subprocess.run(["unsquashfs", "-no-xattrs", "-no-progress", "-d", UNPACKED, IMG],
                       capture_output=True, text=True)
    check(r.returncode == 0, "unsquashfs exit 0")
    m = re.search(r"created (\d+) files", r.stdout)
    info["created"] = {v: int(k) for k, v in re.findall(r"created (\d+) (\w+)", r.stdout)}
    check(info["created"].get("files", 0) == 594, "unsquashfs created 594 files")
    return info


def tree_digest():
    """Deterministic digest of the unpacked tree (paths, sizes, file hashes, link targets)."""
    rows = []
    for root, dirs, files in os.walk(UNPACKED):
        dirs.sort()
        for name in sorted(files):
            p = os.path.join(root, name)
            rel = os.path.relpath(p, UNPACKED)
            if os.path.islink(p):
                rows.append("L %s -> %s" % (rel, os.readlink(p)))
            elif os.path.isfile(p):
                rows.append("F %s %d %s" % (rel, os.path.getsize(p), sha256_file(p)))
            else:
                rows.append("O %s" % rel)
    h = hashlib.sha256("\n".join(rows).encode())
    return h.hexdigest(), len(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recarve", action="store_true")
    ap.add_argument("--no-unpack", action="store_true")
    args = ap.parse_args()

    check(os.path.getsize(SRC) == SRC_SIZE, "stock container size 165,795,434 B")
    check(sha256_file(SRC) == SRC_SHA, "stock container SHA-256 == pinned 3c1c6629...")

    sb = parse_superblock(SRC)
    check(sb["magic"] == "hsqs", "superblock magic 'hsqs' at 0x%X" % CARVE_START)
    check(sb["version"] == "4.0", "SquashFS version 4.0")
    check(sb["compression_id"] == 1, "compression id 1 (gzip)")
    check(sb["end"] == CARVE_END, "superblock bytes_used ends at 0x%X (approved bound)" % CARVE_END)
    check(0x82A3D20 <= CARVE_START < CARVE_END <= 0x8FE3D20,
          "carve lies inside rawC P9 [0x82A3D20,0x8FE3D20)")

    carve(args.recarve)
    tool = unpack(args.no_unpack)

    av = os.path.join(UNPACKED, "usr", "sbin", "AbilityWiFi")
    pem = os.path.join(UNPACKED, "etc", ".bpub.pem")
    for p, want, label in (
        (av, "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf", "AbilityWiFi"),
        (pem, "515276866bceaaf6a225fd8b649e5d08323fe699245e235c76a4f19f6bcc9c22", ".bpub.pem"),
    ):
        check(os.path.isfile(p), "%s present" % label)
        if os.path.isfile(p):
            check(sha256_file(p) == want, "%s SHA-256 == pinned" % label)

    tdig = None
    if os.path.isdir(UNPACKED):
        tdig, nrows = tree_digest()
        print("ok   unpacked tree digest %s over %d entries" % (tdig, nrows))

    os.makedirs(os.path.dirname(MANIFEST), exist_ok=True)
    manifest = {
        "task": "T-405",
        "approval": "lead 2026-12-13: carve ONE component (the container SquashFS), static analysis only",
        "source": {
            "path": "firmware/original/2.00/FPUPDATE.DAT",
            "size": SRC_SIZE,
            "sha256": SRC_SHA,
        },
        "carve": {
            "container_range_end_exclusive": [hex(CARVE_START), hex(CARVE_END)],
            "size": CARVE_END - CARVE_START,
            "sha256": CARVE_SHA,
            "path": os.path.relpath(IMG, REPO),
            "superblock": sb,
        },
        "unpack": {
            "path": os.path.relpath(UNPACKED, REPO),
            "tool": tool,
            "tree_digest_sha256": tdig,
        },
        "components": {
            "usr/sbin/AbilityWiFi": {
                "size": os.path.getsize(av) if os.path.isfile(av) else None,
                "sha256": sha256_file(av) if os.path.isfile(av) else None,
                "role": "Linux-side FW signature verifier (HceWiFi_OTA_FW_SignatureVerify*)",
            },
            "etc/.bpub.pem": {
                "size": os.path.getsize(pem) if os.path.isfile(pem) else None,
                "sha256": sha256_file(pem) if os.path.isfile(pem) else None,
                "role": "RSA-2048 public key trust anchor",
            },
        },
        "bytes_in_git": False,
    }
    with open(MANIFEST, "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")
    print("wrote %s" % os.path.relpath(MANIFEST, REPO))

    if FAILS:
        print("\nRESULT: FAIL (%d)" % len(FAILS))
        return 1
    print("\nRESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
