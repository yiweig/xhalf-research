#!/usr/bin/env python3
"""T-125 provenance: verify the approved SquashFS slice and hash every
analyzed component, with an optional fresh-extraction reproducibility check.

Usage:
  python3 scripts/disassembly/t125_provenance.py
  python3 scripts/disassembly/t125_provenance.py --re-extract DIR

Read-only w.r.t. firmware/original and the repository. --re-extract creates
DIR with unsquashfs and compares the analyzed files byte-for-byte.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SLICE = os.path.join(REPO, "firmware/extracted/2.00/"
                           "squashfs_0x86C3D20-0x8FD2820.bin")
SLICE_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SLICE_SIZE = 9497344
DEFAULT_ROOT = ("/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/"
                "T/opencode/linux-ampfs-t125/rootfs")

# path -> (sha256, size) as measured on 2026-11-15 from the approved slice
FILES = {
    "usr/sbin/ampmount": ("6897708b30619c400cac5b97a90d8f2d4c5d5a3d720128e6e858b92829d354d1", 18436),
    "usr/sbin/ampfsd": ("b8e661bcaf79a8caadbc49435e2a65a40147946513c987dafa670af749e92478", 26292),
    "usr/bin/systemipcd": ("87881f377a349c0a7b2ab41b3566b0dc052d7ffdb067d1ad02c66f7a1d728a82", 8220),
    "usr/lib/libdualosipc.so.1.0.0": ("27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa", 34620),
    "usr/lib/liblnxipc.so.1.0.0": ("97632d5c857e49705c332b241b2b0a4dc7da030d30c5407fa7d246f1378e81ff", 7564),
    "lib/libipc_core.so": ("f8310ebff0285a8794e68d6be0984ffe65dae1afdf72e31eef4f47cd59b9fef5", 9204),
    "usr/lib/libfuse.so.2.9.7": ("c28314444da9125fdb81327ff42eb1d61239ceccfc8c0f4fbe7ad14cf67e9a25", 152524),
    "etc/preinit": ("84282d864a4605335105eccbee404f7bc32f02f1ab4f00264ad6d4473de00924", None),
    "etc/init.d/ampmount": ("9289496764b16402024d07384f07222d3493daf6e707fba142c181cae11220a6", None),
    "etc/init.d/ampfsd": ("410578c165526cb4079088507fa669ed827bc55148e11bd1960e8b9aa6aaf254", None),
    "etc/config/ampmount": ("635f9f6300aae5428433a2dbf68df02398bf59b2572c57a866b55f1e5392db9e", None),
    "etc/config/ampfsd": ("4603bb803b373b3795adad0903cca3dced1113e7fd03ccad44c681d3b0792ee6", None),
    "usr/scripts/udiskformat.sh": (None, None),
    "usr/scripts/udiskrm.sh": (None, None),
    "usr/scripts/udiskremount.sh": (None, None),
    "usr/scripts/ampfsdstate2host.sh": (None, None),
    "usr/sbin/mountdisk": (None, None),
    "etc/hotplug.d/block/10-udisk": (None, None),
}

FAIL = 0


def sha256(path, limit=None):
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            if limit is not None and n + len(b) > limit:
                b = b[:limit - n]
            h.update(b)
            n += len(b)
            if limit is not None and n >= limit:
                break
    return h.hexdigest()


def main():
    global FAIL
    print("tool: python %s" % sys.version.split()[0])
    try:
        import capstone
        print("tool: capstone %s (used only for exploratory disassembly)"
              % capstone.__version__)
    except Exception:
        print("tool: capstone NOT available")
    try:
        print("tool: %s" % subprocess.check_output(["objdump", "--version"],
                                                   text=True).splitlines()[0])
    except Exception:
        print("tool: objdump not found")

    print("\ninput slice:", SLICE)
    size = os.path.getsize(SLICE)
    got = sha256(SLICE)
    ok = (size == SLICE_SIZE and got == SLICE_SHA)
    print("  size  %d (expect %d)  %s" % (size, SLICE_SIZE,
                                          "OK" if size == SLICE_SIZE else "MISMATCH"))
    print("  sha256 %s" % got)
    print("  %s" % ("PASS" if ok else "FAIL"))
    if not ok:
        FAIL += 1

    root = os.environ.get("T125_ROOTFS", DEFAULT_ROOT)
    print("\nrootfs:", root)
    if not os.path.isdir(root):
        print("  MISSING")
        return 1

    print("\n%-38s %10s  %s" % ("path", "size", "sha256"))
    for rel, (want, wantsz) in sorted(FILES.items()):
        p = os.path.join(root, rel)
        if not os.path.isfile(p):
            print("%-38s %10s  MISSING" % (rel, "-"))
            FAIL += 1
            continue
        sz = os.path.getsize(p)
        h = sha256(p)
        status = ""
        if want and h != want:
            status = "  MISMATCH (expected %s)" % want
            FAIL += 1
        if wantsz is not None and sz != wantsz:
            status += "  SIZE MISMATCH (expected %d)" % wantsz
            FAIL += 1
        print("%-38s %10d  %s%s" % (rel, sz, h, status))

    # ELF identity of the analyzed binaries
    print("\nELF identity:")
    for rel in ("usr/sbin/ampmount", "usr/sbin/ampfsd", "usr/lib/libdualosipc.so.1.0.0",
                "lib/libipc_core.so", "usr/bin/systemipcd"):
        p = os.path.join(root, rel)
        with open(p, "rb") as f:
            d = f.read(64)
        etype, mach = struct.unpack_from("<HH", d, 0x10)
        print("  %-34s e_type=%d e_machine=%d flags=0x%08x"
              % (rel, etype, mach, struct.unpack_from("<I", d, 0x24)[0]))

    if "--re-extract" in sys.argv:
        dst = sys.argv[sys.argv.index("--re-extract") + 1]
        if os.path.exists(dst):
            print("\nre-extract: destination exists, refusing: %s" % dst)
            return 2
        print("\nre-extract: unsquashfs -n -d %s <slice>" % dst)
        subprocess.check_call(["unsquashfs", "-n", "-d", dst, SLICE],
                              stdout=subprocess.DEVNULL)
        bad = 0
        for rel in FILES:
            a = os.path.join(root, rel)
            b = os.path.join(dst, rel)
            if not os.path.isfile(a) or not os.path.isfile(b):
                print("  missing in one tree:", rel)
                bad += 1
                continue
            if sha256(a) != sha256(b):
                print("  BYTE DIFF:", rel)
                bad += 1
        print("  %s (%d files compared)"
              % ("PASS: fresh extraction is byte-identical" if bad == 0
                 else "FAIL: %d differences" % bad, len(FILES)))
        if bad:
            FAIL += 1
        shutil.rmtree(dst, ignore_errors=True)

    print("\n%s" % ("ALL PROVENANCE CHECKS PASS" if FAIL == 0
                    else "%d PROVENANCE FAILURES" % FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
