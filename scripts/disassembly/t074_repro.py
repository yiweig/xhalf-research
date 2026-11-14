#!/usr/bin/env python3
"""T-074 Part 1 — provenance reproduction (read-only w.r.t. firmware/).

Checks, in order:
  1. SHA-256 of firmware/original/2.00/FPUPDATE.DAT
  2. size + SHA-256 of each approved slice in firmware/extracted/2.00/
  3. byte-for-byte equality of each slice with its claimed original range
  4. unmaterialised working copy in an out-of-repo temp dir (unsquashfs only)
  5. identity of libdualosipc.so.1.0.0 and systemipcd inside that copy

Nothing is written inside the repository.  Files are opened 'rb' only.
Exit code 0 = every check PASS; 1 = at least one FAIL (printed).

Usage:  python3 scripts/disassembly/t074_repro.py [--no-extract]
"""
import hashlib
import os
import shutil
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ORIG = os.path.join(ROOT, "firmware", "original", "2.00", "FPUPDATE.DAT")
EXTRACTED = os.path.join(ROOT, "firmware", "extracted", "2.00")
TEMP = os.environ.get(
    "T074_TMP",
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/ipc-t074")

ORIG_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

# name, [start,end) end-exclusive, expected sha256
SLICES = [
    ("zimage_0x82C3D20-0x84C0D90.bin", 0x82C3D20, 0x84C0D90,
     "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"),
    ("squashfs_0x86C3D20-0x8FD2820.bin", 0x86C3D20, 0x8FD2820,
     "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"),
]

TARGETS = [
    ("usr/lib/libdualosipc.so.1.0.0",
     "27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa"),
    ("usr/bin/systemipcd",
     "87881f377a349c0a7b2ab41b3566b0dc052d7ffdb067d1ad02c66f7a1d728a82"),
]

fails = []


def check(ok, label, detail=""):
    print(("PASS  " if ok else "FAIL  ") + label + (" :: " + detail if detail else ""))
    if not ok:
        fails.append(label)
    return ok


def sha(b):
    return hashlib.sha256(b).hexdigest()


def elf_identity(path):
    with open(path, "rb") as f:
        b = f.read(64)
    (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
     e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
     e_shstrndx) = struct.unpack_from("<HHIIIIIHHHHHH", b, 16)
    return dict(magic=b[:4], cls=b[4], data=b[5], version=b[6], osabi=b[7],
                e_type=e_type, e_machine=e_machine, e_entry=e_entry,
                e_flags=e_flags, e_phnum=e_phnum, e_shnum=e_shnum)


def main():
    no_extract = "--no-extract" in sys.argv

    print("== 1. original container ==")
    with open(ORIG, "rb") as f:
        orig = f.read()
    check(len(orig) == 165795434, "FPUPDATE.DAT size 165795434 (0x9E1D66A)",
          "got %d (0x%X)" % (len(orig), len(orig)))
    check(sha(orig) == ORIG_SHA, "FPUPDATE.DAT sha256 == item-14 value", sha(orig))

    print("\n== 2/3. approved slices: hash + byte-equality with original range ==")
    for name, a, b, want in SLICES:
        p = os.path.join(EXTRACTED, name)
        if not os.path.exists(p):
            check(False, "slice present: " + name, "missing")
            continue
        with open(p, "rb") as f:
            blob = f.read()
        orig_range = orig[a:b]
        check(len(blob) == b - a, "%s size %d" % (name, b - a),
              "got %d" % len(blob))
        check(sha(blob) == want, "%s sha256" % name, sha(blob))
        check(blob == orig_range, "%s == FPUPDATE.DAT[0x%X,0x%X)" % (name, a, b),
              "in-place byte comparison")

    print("\n== 4. out-of-repo working copy ==")
    rootfs = os.path.join(TEMP, "rootfs")
    if not os.path.isdir(rootfs) and not no_extract:
        if os.path.isdir(TEMP):
            shutil.rmtree(TEMP)
        os.makedirs(TEMP, exist_ok=True)
        sq = os.path.join(EXTRACTED, SLICES[1][0])
        with open(os.path.join(TEMP, "unsquashfs.log"), "wb") as log:
            rc = subprocess.call(["unsquashfs", "-d", rootfs, "-no-progress", sq],
                                 stdout=log, stderr=subprocess.STDOUT)
        check(rc == 0, "unsquashfs exit 0", "rc=%d" % rc)
    check(os.path.isdir(rootfs), "rootfs extracted outside the repo", rootfs)
    check(os.path.abspath(rootfs).startswith(os.path.abspath(TEMP)),
          "extraction path is the temp dir, not the repository", rootfs)

    print("\n== 5. target identity inside the rootfs ==")
    for rel, want in TARGETS:
        p = os.path.join(rootfs, rel)
        if not os.path.exists(p):
            check(False, "target present: " + rel, "missing")
            continue
        with open(p, "rb") as f:
            blob = f.read()
        ident = elf_identity(p)
        check(sha(blob) == want, "%s sha256" % rel, sha(blob))
        check(0 < len(blob) < 0x10000, "%s size in (0,64K)" % rel,
              "%d (0x%X)" % (len(blob), len(blob)))
        check(ident["magic"] == b"\x7fELF" and ident["cls"] == 1 and ident["data"] == 1,
              "%s ELF32 little-endian" % rel,
              "class=%d data=%d" % (ident["cls"], ident["data"]))
        check(ident["e_machine"] == 40, "%s e_machine == EM_ARM(40)" % rel,
              str(ident["e_machine"]))
        check(ident["e_flags"] & 0x05000000 == 0x05000000,
              "%s EABI version 5" % rel, "e_flags=0x%X" % ident["e_flags"])
        kind = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN"}.get(ident["e_type"], "?")
        print("      e_type=%s entry=0x%X phnum=%d shnum=%d"
              % (kind, ident["e_entry"], ident["e_phnum"], ident["e_shnum"]))
        if rel.endswith("systemipcd"):
            check(ident["e_type"] == 2, "systemipcd is ET_EXEC (fixed-address exe)")
            interp = blob[0xF4:0xF4 + 0x14].split(b"\0")[0].decode()
            check(interp == "/lib/ld-uClibc.so.0", "systemipcd interpreter",
                  interp)
        else:
            check(ident["e_type"] == 3, "libdualosipc is ET_DYN (shared object)")

    print("\n== summary ==")
    if fails:
        print("FAILED %d check(s): %s" % (len(fails), ", ".join(fails)))
        return 1
    print("ALL CHECKS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
