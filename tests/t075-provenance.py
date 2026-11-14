#!/usr/bin/env python3
"""T-075 provenance: independent re-derivation (read-only, no execution).

Verifies, from primary bytes:
  - FPUPDATE.DAT size + SHA-256
  - squashfs/zImage/APP slice sizes + SHA-256 + byte-equality vs original ranges
    (streaming comparison, end-exclusive [start,end))
  - SquashFS extraction into OUR OWN temp dir outside the repo (unsquashfs only,
    never executed, never committed) and hashes of the two inner binaries
  - ELF class/machine/type/flags for the inner binaries (hand-parsed EI_ + ehdr)
  - /etc/preinit root-launch evidence for systemipcd (static file only)

Temp dir: $T075_TMP or /private/var/folders/.../T/opencode/ipc-t075.
Never writes inside the repository except via the caller's stdout.
Exit 0 = all PASS.
"""
import hashlib
import os
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORIG = os.path.join(ROOT, "firmware", "original", "2.00", "FPUPDATE.DAT")
EXT = os.path.join(ROOT, "firmware", "extracted", "2.00")
TMP = os.environ.get(
    "T075_TMP",
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/ipc-t075",
)

ORIG_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
SLICES = [
    ("squashfs_0x86C3D20-0x8FD2820.bin", 0x86C3D20, 0x8FD2820,
     "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"),
    ("zimage_0x82C3D20-0x84C0D90.bin", 0x82C3D20, 0x84C0D90,
     "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"),
    ("main-app_0x8FE3D20-0x9E1C120.bin", 0x8FE3D20, 0x9E1C120,
     "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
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


def sha_stream_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            c = f.read(1 << 20)
            if not c:
                break
            h.update(c)
    return h.hexdigest()


def sha_range(f, a, b):
    f.seek(a)
    h = hashlib.sha256()
    left = b - a
    while left > 0:
        c = f.read(min(1 << 20, left))
        if not c:
            break
        h.update(c)
        left -= len(c)
    return h.hexdigest()


def slice_equals_orig(orig_path, ext_path, a, b):
    """Streaming byte-equality of extract vs orig[a:b] without loading all."""
    with open(orig_path, "rb") as fo, open(ext_path, "rb") as fe:
        fo.seek(a)
        left = b - a
        while left > 0:
            n = min(1 << 20, left)
            co = fo.read(n)
            ce = fe.read(n)
            if co != ce:
                return False
            left -= len(co)
        # ensure no trailing bytes in the extract
        return fe.read(1) == b""


def elf_head(path):
    with open(path, "rb") as f:
        b = f.read(64)
    et, mach, _ver, entry, phoff, shoff, flags, ehsize, phent, phnum, shent, shnum, shstrndx = (
        struct.unpack_from("<HHIIIIIHHHHHH", b, 16)
    )
    return dict(magic=b[:4], cls=b[4], data=b[5], ver=b[6], osabi=b[7],
                et=et, mach=mach, entry=entry, flags=flags, phnum=phnum, shnum=shnum)


def main():
    print("== 1. container ==")
    sz = os.path.getsize(ORIG)
    check(sz == 165795434, "FPUPDATE.DAT size 165795434 (0x9E1D66A)", "got %d (0x%X)" % (sz, sz))
    h = sha_stream_file(ORIG)
    check(h == ORIG_SHA, "FPUPDATE.DAT sha256 == 3c1c6629…6dac0df755d68", h)

    print("\n== 2. slices: size + hash + byte-equality ==")
    for name, a, b, want in SLICES:
        p = os.path.join(EXT, name)
        ok = os.path.exists(p)
        check(ok, "slice present: " + name, "" if ok else "MISSING")
        if not ok:
            continue
        size = os.path.getsize(p)
        check(size == b - a, "%s size %d (0x%X)" % (name, b - a, b - a), "got %d" % size)
        gh = sha_stream_file(p)
        check(gh == want, "%s sha256" % name, gh)
        # hash computed from original range (independent path)
        with open(ORIG, "rb") as fo:
            oh = sha_range(fo, a, b)
        check(oh == want, "%s sha256 recomputed from FPUPDATE.DAT[0x%X,0x%X)" % (name, a, b), oh)
        eq = slice_equals_orig(ORIG, p, a, b)
        check(eq, "%s byte-identical to FPUPDATE.DAT range" % name, "streaming cmp")

    print("\n== 3. extraction into OUR temp dir (never executed, never committed) ==")
    rootfs = os.path.join(TMP, "rootfs")
    check(os.path.abspath(TMP).startswith("/private/var/folders/"),
          "temp dir is outside the repo", TMP)
    if not os.path.isdir(rootfs):
        os.makedirs(TMP, exist_ok=True)
        sq = os.path.join(EXT, SLICES[0][0])
        log = os.path.join(TMP, "unsquashfs.log")
        with open(log, "wb") as lf:
            rc = subprocess.call(["unsquashfs", "-d", rootfs, "-no-progress", sq],
                                 stdout=lf, stderr=subprocess.STDOUT)
        check(rc == 0, "unsquashfs exit 0", "rc=%d log=%s" % (rc, log))
    else:
        check(True, "rootfs already extracted in our temp dir", rootfs)
    check(os.path.abspath(rootfs).startswith(os.path.abspath(TMP)),
          "extraction path is our temp dir, not the repository", rootfs)
    # guard: never committed — the extracted files must not appear in git status
    # (the caller verifies; here we assert the paths are not under ROOT)
    check(os.path.commonpath([os.path.abspath(rootfs), os.path.abspath(ROOT)]) != os.path.abspath(ROOT),
          "rootfs is not under the repository worktree", rootfs)

    print("\n== 4. inner binary identity ==")
    for rel, want in TARGETS:
        p = os.path.join(rootfs, rel)
        ok = os.path.exists(p)
        check(ok, "target present: " + rel, "" if ok else "MISSING")
        if not ok:
            continue
        blob_sz = os.path.getsize(p)
        gh = sha_stream_file(p)
        check(gh == want, "%s sha256 == %s" % (rel, want[:8] + "…" + want[-4:]), gh)
        head = elf_head(p)
        check(head["magic"] == b"\x7fELF" and head["cls"] == 1 and head["data"] == 1,
              "%s is ELF32 LSB (class=1,data=1)" % rel,
              "cls=%d data=%d" % (head["cls"], head["data"]))
        check(head["mach"] == 40, "%s e_machine == 40 (EM_ARM)" % rel, str(head["mach"]))
        check(head["flags"] == 0x05000402, "%s e_flags == 0x05000402 (EABI5)" % rel,
              "0x%08X" % head["flags"])
        name = rel.split("/")[-1]
        if name == "systemipcd":
            check(head["et"] == 2, "systemipcd e_type == ET_EXEC(2)", "et=%d" % head["et"])
            with open(p, "rb") as f:
                b = f.read()
            # PT_INTERP string lives in the first loadable segment; scan for the
            # interpreter string directly (read-only) rather than assuming an offset.
            idx = b.find(b"/lib/ld-uClibc.so.0\x00")
            check(idx >= 0, "systemipcd interpreter /lib/ld-uClibc.so.0 present", "off=%s" % hex(idx) if idx >= 0 else "absent")
        else:
            check(head["et"] == 3, "libdualosipc e_type == ET_DYN(3)", "et=%d" % head["et"])
        print("      %s: %d bytes (0x%X) entry=0x%X phnum=%d shnum=%d"
              % (name, blob_sz, blob_sz, head["entry"], head["phnum"], head["shnum"]))

    print("\n== 5. /etc/preinit: root launch (static evidence only) ==")
    pre = os.path.join(rootfs, "etc", "preinit")
    with open(pre, "r", errors="replace") as f:
        txt = f.read()
    check("/usr/bin/systemipcd > /dev/ttyS0 2>&1 &" in txt,
          "preinit launches /usr/bin/systemipcd", "line present")
    # no privilege drop in the fast path: look for su/sudo/su-exec/sethuid before exit 0
    fast = txt.split("exit 0")[0]
    check(not any(t in fast for t in ("su ", "sudo", "su-exec", "sethuid", "setuid")),
          "no user-switch primitive in the preinit fast path", "scan of text before exit 0")
    st = os.stat(os.path.join(rootfs, "usr", "bin", "systemipcd"))
    check((st.st_mode & 0o7777) == 0o755, "systemipcd mode 0755 (no setuid)", oct(st.st_mode & 0o7777))

    print("\n== summary ==")
    if fails:
        print("FAILED %d check(s): %s" % (len(fails), ", ".join(fails)))
        return 1
    print("ALL CHECKS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
