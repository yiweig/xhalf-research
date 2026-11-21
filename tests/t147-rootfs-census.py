#!/usr/bin/env python3
"""T-147: independent vocabulary census of the 2.00 rootfs (unsquashfs slice).

Re-derives T146-C1/C2/C3(membership-half) from primary bytes with the
validator's own methodology:
  * raw-byte substring census over every regular file (case-sensitive and
    case-insensitive), NOT the printable-run >= 4 filter used by T-146;
  * positive controls (ampmount, linuxipctest) must hit, else FAIL;
  * gzip-variant probe (no gzip members => raw scan cannot miss by encoding);
  * filenames, .ko inventory, gadget scripts, /dev/sharemem reference.

Fail-closed on the slice SHA-256. Rootfs is extracted (once) to the
pre-approved temp dir outside the repo and never committed.
"""
import hashlib
import os
import subprocess
import sys

SLICE = "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
SLICE_SHA256 = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
ROOTFS = "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/pcproc-t147/rootfs"

FAILS = []


def check(label, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + label + (" | " + detail if detail else ""))
    if not cond:
        FAILS.append(label)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    check("slice SHA-256", sha256(SLICE) == SLICE_SHA256,
          "recomputed 8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113")
    if not os.path.isdir(ROOTFS):
        subprocess.run(["unsquashfs", "-no-progress", "-d", ROOTFS, SLICE], check=True)
    files = []
    for dp, dn, fn in os.walk(ROOTFS):
        for f in fn:
            p = os.path.join(dp, f)
            if not os.path.islink(p):
                files.append(p)
    files.sort()
    check("594 regular files", len(files) == 594, "count=%d" % len(files))

    def census(needle, ci=False):
        hits = []
        n = needle.lower() if ci else needle
        for p in files:
            with open(p, "rb") as fh:
                data = fh.read()
            if (data.lower() if ci else data).find(n) >= 0:
                hits.append(p)
        return hits

    for ctrl in (b"ampmount", b"linuxipctest"):
        h = census(ctrl)
        check("POSITIVE CONTROL %s" % ctrl.decode(), len(h) > 0,
              "files=%d %s" % (len(h), [os.path.relpath(p, ROOTFS) for p in h][:3]))

    for term in (b"PcProc", b"FromPcProc", b"EUC_SERVNO", b"FWD_CMD",
                 b"USBUVC", b"uvc_req_share", b"RO_RES"):
        h = census(term)
        check("absent %s" % term.decode(), len(h) == 0, "files=%d" % len(h))
    h = census(b"EUC")
    check("EUC only in bsa_server", [os.path.basename(p) for p in h] == ["bsa_server"],
          str([os.path.relpath(p, ROOTFS) for p in h]))
    check("no 'uvc' (ci) anywhere", len(census(b"uvc", ci=True)) == 0)
    check("no 'pcproc' (ci) anywhere", len(census(b"pcproc", ci=True)) == 0)
    check("no filename with uvc (ci)",
          all("uvc" not in os.path.basename(p).lower() for p in files))
    check("no gzip members", not [p for p in files
          if open(p, "rb").read(2) == b"\x1f\x8b"])
    # EUC-JP charset context in bsa_server
    data = open(os.path.join(ROOTFS, "bin/bsa_app/bsa_server"), "rb").read()
    check("EUC-JP charset present", b"EUC-JP" in data)
    # C2: 11 modules, none UVC; gadget scripts ECM/EEM/MSDC only
    kos = [p for p in files if p.endswith(".ko")]
    check("11 kernel modules, none UVC", len(kos) == 11
          and not any("uvc" in os.path.basename(p).lower() for p in kos),
          "%d modules" % len(kos))
    eem = open(os.path.join(ROOTFS, "usr/sbin/gadget_eem.sh")).read()
    msd = open(os.path.join(ROOTFS, "usr/sbin/gadget_msdc.sh")).read()
    check("gadget scripts ECM/EEM/MSDC only",
          "usb_f_ecm.ko" in eem and "usb_f_eem.ko" in eem
          and "usb_f_mass_storage.ko" in msd and "uvc" not in (eem + msd).lower())
    # C3-half: /dev/sharemem referenced by exactly one file
    shm = [os.path.relpath(p, ROOTFS) for p in files
           if b"/dev/sharemem" in open(p, "rb").read()]
    check("/dev/sharemem in exactly one file",
          shm == ["lib/libipc_core.so"], str(shm))
    print("\n%d FAILS" % len(FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
