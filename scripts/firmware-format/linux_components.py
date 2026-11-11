#!/usr/bin/env python3
"""T-013: in-place, read-only verification of legacy Linux-component claims.

Verifies, without materialising any bytes to disk:
  * zImage  [0x82C3D20, 0x84C0D90) in 2.00 -- SHA-256, ARM zImage header fields
  * SquashFS[0x86C3D20, 0x8FD2820) in 2.00 -- SHA-256, SquashFS 4.0 superblock
  * firstburn text in all four versions        -- lengths vs the two claims
  * padding gaps around the two components     -- maximal fill runs
  * P1: additive LE-u32 checksum over [0, field_0x10) including the stored
        word at 0x1FC, final partial word zero-padded, trailer excluded.

Modes
  (default)     P0 report (components, firstburn, padding)
  --checksum    P1 checksum table for all four versions
  --selftest    in-memory negative control: flip ONE byte of the 2.00 extent
                (never written to disk) and show the total becomes non-zero.
  --alternates  discriminating tests against competing checksum hypotheses
                (big-endian words, trailer included, partial word dropped).

Every file is opened 'rb'; nothing is written anywhere. Usage:
    python3 scripts/firmware-format/linux_components.py
    python3 scripts/firmware-format/linux_components.py --checksum
    python3 scripts/firmware-format/linux_components.py --selftest
"""
import argparse
import hashlib
import os
import re
import struct
import sys

# ---- provenance constants recorded in the T-013 assignment ----------------
FILES = {
    "1.01": ("firmware/original/1.01/FPUPDATE.DAT", 162254474,
             "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d"),
    "1.20": ("firmware/original/1.20/FPUPDATE.DAT", 163727242,
             "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9"),
    "1.30": ("firmware/original/1.30/FPUPDATE.DAT", 163630698,
             "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b"),
    "2.00": ("firmware/original/2.00/FPUPDATE.DAT", 165795434,
             "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
}
ZIMG = (0x82C3D20, 0x84C0D90)
SQFS = (0x86C3D20, 0x8FD2820)
ZIMG_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
SQFS_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
FIRSTBURN = 0x82A3D20
ZIMG_MAGIC = 0x016F2818
CHECKSUM_FIELD = 0x1FC
CHUNK = 1 << 20  # 1 MiB, multiple of 4 so u32 words never straddle chunks


def open_verified(label, root):
    path, size, digest = FILES[label]
    full = os.path.join(root, path)
    st = os.stat(full)
    if st.st_size != size:
        sys.exit(f"STOP: {path} size {st.st_size} != expected {size}")
    h = hashlib.sha256()
    with open(full, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
    if h.hexdigest() != digest:
        sys.exit(f"STOP: {path} sha256 {h.hexdigest()} != expected {digest}")
    return full


def sha256_range(f, start, end):
    h = hashlib.sha256()
    f.seek(start)
    left = end - start
    while left:
        b = f.read(min(CHUNK, left))
        if not b:
            sys.exit(f"STOP: short read at {f.tell():#x}")
        h.update(b)
        left -= len(b)
    return h.hexdigest()


def read_at(f, off, n):
    f.seek(off)
    b = f.read(n)
    if len(b) != n:
        sys.exit(f"STOP: short read {n} at {off:#x}")
    return b


def maximal_run(f, lo, hi, target):
    """Return the maximal run of `target` bytes that contains [lo,hi),
    scanning outwards with a bounded window and reporting absolute bounds.
    Requires every byte in [lo,hi) to equal target."""
    # confirm interior
    f.seek(lo)
    n = hi - lo
    while n:
        b = f.read(min(CHUNK, n))
        if any(x != target for x in b):
            return None
        n -= len(b)
    step = 4096
    # extend left
    left = lo
    while left > 0:
        s = max(0, left - step)
        blk = read_at(f, s, left - s)
        k = len(blk)
        while k > 0 and blk[k - 1] == target:
            k -= 1
        left = s + k
        if k > 0:
            break
    # extend right
    right = hi
    fsize = os.fstat(f.fileno()).st_size
    while right < fsize:
        blk = read_at(f, right, min(step, fsize - right))
        k = 0
        while k < len(blk) and blk[k] == target:
            k += 1
        right += k
        if k < len(blk):
            break
    return left, right


def p0(root):
    print(f"# tool: python {sys.version.split()[0]}, hashlib.sha256, struct\n")
    print("## Input verification")
    paths = {}
    for label in ("2.00", "1.01", "1.20", "1.30"):
        p = open_verified(label, root)
        paths[label] = p
        print(f"  {label}: OK  {FILES[label][0]}  {os.path.getsize(p):,} B  {FILES[label][2]}")

    f = open(paths["2.00"], "rb")

    # ---------------- zImage ----------------
    print("\n## zImage [0x%X, 0x%X)" % ZIMG)
    zlen = ZIMG[1] - ZIMG[0]
    print(f"  length arithmetic: 0x{ZIMG[1]:X} - 0x{ZIMG[0]:X} = 0x{zlen:X} = {zlen:,} B")
    zsha = sha256_range(f, *ZIMG)
    print(f"  sha256 = {zsha}")
    print(f"  claimed = {ZIMG_SHA}")
    print(f"  HASH {'PASS' if zsha == ZIMG_SHA else 'FAIL'}")
    hdr = read_at(f, ZIMG[0], 0x40)
    magic = struct.unpack_from("<I", hdr, 0x24)[0]
    start = struct.unpack_from("<I", hdr, 0x28)[0]
    end = struct.unpack_from("<I", hdr, 0x2C)[0]
    w30 = struct.unpack_from("<I", hdr, 0x30)[0]
    print(f"  u32 @z+0x24 (magic) = 0x{magic:08X}  {'PASS' if magic == ZIMG_MAGIC else 'FAIL'}"
          f" (ARM zImage magic 0x016F2818)")
    print(f"  u32 @z+0x28 (start) = 0x{start:08X} = {start:,}")
    print(f"  u32 @z+0x2C (end)   = 0x{end:08X} = {end:,}")
    print(f"  end-start           = 0x{end - start:X} = {end - start:,}  "
          f"{'PASS' if end - start == zlen else 'FAIL'} vs range length")
    print(f"  u32 @z+0x30         = 0x{w30:08X} (informational, not validated)")
    # DETECTED-only string observations
    f.seek(ZIMG[0])
    blob = f.read(zlen)
    for pat in (rb"Linux version [0-9][^\x00\n]{0,80}", rb"3\.18\.11"):
        ms = list(re.finditer(pat, blob))
        if ms:
            for m in ms[:3]:
                txt = m.group(0).decode("latin-1")
                print(f"  DETECTED {txt!r} at z+0x{m.start():X} (abs 0x{ZIMG[0] + m.start():X})")
        else:
            print(f"  DETECTED none for {pat!r}")
    print(f"  first 32 B: {hdr[:32].hex()}")

    # ---------------- SquashFS ----------------
    print("\n## SquashFS [0x%X, 0x%X)" % SQFS)
    slen = SQFS[1] - SQFS[0]
    print(f"  length arithmetic: 0x{SQFS[1]:X} - 0x{SQFS[0]:X} = 0x{slen:X} = {slen:,} B")
    ssha = sha256_range(f, *SQFS)
    print(f"  sha256 = {ssha}")
    print(f"  claimed = {SQFS_SHA}")
    print(f"  HASH {'PASS' if ssha == SQFS_SHA else 'FAIL'}")
    sb = read_at(f, SQFS[0], 96)
    magic, inodes, mtime, bsize, frags, comp, blog, flags, no_ids, vmaj, vmin = \
        struct.unpack_from("<4sIIIIHHHHHH", sb, 0)
    root_inode, bytes_used, id_start, xattr_start, inode_start, dir_start, frag_start, lookup_start = \
        struct.unpack_from("<QQQQQQQQ", sb, 32)
    print(f"  magic                 = {magic!r}  {'PASS' if magic == b'hsqs' else 'FAIL'}")
    print(f"  inodes                = {inodes}")
    print(f"  mkfs_time             = 0x{mtime:08X} = {mtime}")
    print(f"  block_size            = {bsize} (0x{bsize:X})  power-of-two={bsize & (bsize - 1) == 0}"
          f"  in[4096,1048576]={4096 <= bsize <= 1048576}")
    print(f"  fragments             = {frags}")
    print(f"  compression           = {comp} (1=zlib)")
    print(f"  block_log             = {blog} (2^{blog}={1 << blog}; consistent={1 << blog == bsize})")
    print(f"  flags                 = 0x{flags:04X}")
    print(f"  no_ids                = {no_ids}")
    print(f"  version               = {vmaj}.{vmin}  {'PASS' if (vmaj, vmin) == (4, 0) else 'FAIL'}")
    print(f"  root_inode            = 0x{root_inode:016X}")
    print(f"  bytes_used            = {bytes_used:,} (0x{bytes_used:X})")
    print(f"  bytes_used == length  = {'PASS' if bytes_used == slen else 'FAIL'}")
    for nm, v in (("id_table_start", id_start), ("xattr_id_table_start", xattr_start),
                  ("inode_table_start", inode_start), ("directory_table_start", dir_start),
                  ("fragment_table_start", frag_start), ("lookup_table_start", lookup_start)):
        inside = "n/a" if v == 0xFFFFFFFFFFFFFFFF else str(v <= bytes_used)
        print(f"  {nm:20s}= 0x{v:016X}  <=bytes_used:{inside}")
    f.seek(SQFS[0])
    sblob = f.read(slen)
    hits = 0
    for pat in (rb"OpenWrt", rb"Chaos Calmer", rb"spca6500", rb"SPCA6500", rb"15\.05"):
        ms = list(re.finditer(pat, sblob))
        print(f"  DETECTED {pat!r}: {len(ms)} hit(s)" +
              (f" first at s+0x{ms[0].start():X}" if ms else ""))
        hits += len(ms)

    # ---------------- firstburn ----------------
    print("\n## firstburn @ 0x%X" % FIRSTBURN)
    vals = {}
    for label in ("1.01", "1.20", "1.30", "2.00"):
        g = open(paths[label], "rb")
        raw = read_at(g, FIRSTBURN, 128)
        txt = raw.split(b"\x00")[0].decode("latin-1")
        nums = [int(x) for x in txt.split("\n")[1:] if x.strip().isdigit()]
        vals[label] = nums
        print(f"  {label}: {txt!r} -> {nums}")
        g.close()
    n = vals["2.00"]
    print(f"  2.00 value1 == zImage length {zlen:,}: "
          f"{'PASS' if n[0] == zlen else 'FAIL'} (value1={n[0]})")
    print(f"  2.00 value2 == SquashFS length {slen:,}: "
          f"{'PASS' if n[1] == slen else 'FAIL'} (value2={n[1]})")

    # ---------------- padding / boundary map ----------------
    print("\n## Gap and fill map (2.00)")
    g1 = maximal_run(f, ZIMG[1], SQFS[0], 0)
    print(f"  gap1 [zImage end, SquashFS start) = [0x{ZIMG[1]:X}, 0x{SQFS[0]:X}) "
          f"len {SQFS[0] - ZIMG[1]:,}")
    if g1:
        print(f"  maximal 0x00 run containing gap1: [0x{g1[0]:X}, 0x{g1[1]:X}) "
              f"len {g1[1] - g1[0]:,}; starts {ZIMG[1] - g1[0]} B before zImage end")
    else:
        print("  gap1 is NOT uniformly 0x00 (FAIL of fill claim)")
    nxt = 0x8FE3D20  # T-012 candidate boundary, arithmetic only
    g2 = maximal_run(f, SQFS[1], nxt, 0)
    print(f"  gap2 [SquashFS end, 0x8FE3D20) = [0x{SQFS[1]:X}, 0x{nxt:X}) "
          f"len {nxt - SQFS[1]:,}")
    if g2:
        print(f"  maximal 0x00 run containing gap2: [0x{g2[0]:X}, 0x{g2[1]:X}) "
              f"len {g2[1] - g2[0]:,}")
    else:
        hd = read_at(f, SQFS[1], 32)
        print(f"  gap2 not uniformly 0x00; bytes at SquashFS end: {hd.hex()}")
    f.close()


def checksum_total(f, extent, flip=None):
    """Sum LE u32 over [0, extent); final partial word zero-padded.
    flip=(abs_offset, xor_mask) applies in memory only. Returns (total, words, rem)."""
    total = 0
    words = 0
    rem = extent % 4
    f.seek(0)
    done = 0
    while done < extent - rem:
        b = f.read(min(CHUNK, extent - rem - done))
        if flip and 0 <= flip[0] - done < len(b):
            i = flip[0] - done
            b = b[:i] + bytes([b[i] ^ flip[1]]) + b[i + 1:]
        for (v,) in struct.iter_unpack("<I", b):
            total = (total + v) & 0xFFFFFFFF
        words += len(b) // 4
        done += len(b)
    if rem:
        tail = f.read(rem)
        if flip and 0 <= flip[0] - done < rem:
            i = flip[0] - done
            tail = tail[:i] + bytes([tail[i] ^ flip[1]]) + tail[i + 1:]
        v = int.from_bytes(tail + b"\x00" * (4 - rem), "little")
        total = (total + v) & 0xFFFFFFFF
        words += 1
    return total, words, rem


def p1(root, selftest=False):
    print("# P1 additive checksum: LE u32 sum over [0, field@0x10), stored word "
          "at 0x1FC included, final partial word zero-padded, trailer excluded")
    print("# chunking: 1 MiB reads, struct.iter_unpack('<I'); remainder padded once\n")
    for label in ("1.01", "1.20", "1.30", "2.00"):
        p = open_verified(label, root)
        f = open(p, "rb")
        hdr = read_at(f, 0, 0x200)
        extent = struct.unpack_from("<I", hdr, 0x10)[0]
        stored = struct.unpack_from("<I", hdr, CHECKSUM_FIELD)[0]
        fsize = os.path.getsize(p)
        total, words, rem = checksum_total(f, extent)
        print(f"  {label}: file={fsize:,} extent=0x{extent:X} ({extent:,}) "
              f"stored[0x1FC]=0x{stored:08X} words={words} rem={rem}")
        print(f"        total=0x{total:08X}  {'PASS' if total == 0 else 'FAIL'}")
        if selftest and label == "2.00":
            # flip one byte well inside the extent, away from the header
            off = 0x100000
            orig = read_at(f, off, 1)[0]
            total2, _, _ = checksum_total(f, extent, flip=(off, 0xFF))
            print(f"        NEGATIVE CONTROL (in memory only): flip byte at 0x{off:X} "
                  f"0x{orig:02X}->0x{orig ^ 0xFF:02X} -> total=0x{total2:08X} "
                  f"{'PASS (non-zero)' if total2 != 0 else 'FAIL (still zero)'}")
            print(f"        on-disk byte unchanged: {read_at(f, off, 1)[0] == orig}")
        f.close()


def checksum_be(f, extent):
    """Same range, but big-endian u32 interpretation (competing hypothesis)."""
    total = 0
    f.seek(0)
    done = 0
    rem = extent % 4
    while done < extent - rem:
        b = f.read(min(CHUNK, extent - rem - done))
        for (v,) in struct.iter_unpack(">I", b):
            total = (total + v) & 0xFFFFFFFF
        done += len(b)
    if rem:
        tail = f.read(rem)
        v = int.from_bytes(tail + b"\x00" * (4 - rem), "big")
        total = (total + v) & 0xFFFFFFFF
    return total


def p_alternates(root):
    print("# Competing-hypothesis tests for the stored word at 0x1FC")
    print("# Expected: only the declared LE form sums to zero.\n")
    for label in ("1.01", "1.20", "1.30", "2.00"):
        p = open_verified(label, root)
        f = open(p, "rb")
        hdr = read_at(f, 0, 0x200)
        extent = struct.unpack_from("<I", hdr, 0x10)[0]
        stored = struct.unpack_from("<I", hdr, CHECKSUM_FIELD)[0]
        fsize = os.path.getsize(p)
        le0, _, _ = checksum_total(f, extent)
        be = checksum_be(f, extent)
        # stored word zeroed (sum of all other words): should equal -stored
        f.seek(CHECKSUM_FIELD)
        orig = f.read(4)
        le_rest = (le0 - stored) & 0xFFFFFFFF
        whole, _, _ = checksum_total(f, fsize)
        no_tail, _, _ = checksum_total(f, extent - (extent % 4))
        print(f"  {label}: stored=0x{stored:08X}")
        print(f"    LE over [0,0x{extent:X})            = 0x{le0:08X}  "
              f"{'ZERO' if le0 == 0 else 'nonzero'}")
        print(f"    BE over same range                 = 0x{be:08X}  "
              f"{'ZERO' if be == 0 else 'nonzero'}")
        print(f"    LE sum of other words (-stored)    = 0x{le_rest:08X}  "
              f"{'equals -stored' if le_rest == (-stored) & 0xFFFFFFFF else 'MISMATCH'}")
        print(f"    LE over whole file (trailer incl.) = 0x{whole:08X}  "
              f"{'ZERO' if whole == 0 else 'nonzero'}")
        print(f"    LE dropping final partial word     = 0x{no_tail:08X}  "
              f"{'ZERO' if no_tail == 0 else 'nonzero'}")
        f.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.getcwd())
    ap.add_argument("--checksum", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--alternates", action="store_true")
    a = ap.parse_args()
    if a.alternates:
        p_alternates(a.root)
    elif a.checksum or a.selftest:
        p1(a.root, selftest=a.selftest)
    else:
        p0(a.root)


if __name__ == "__main__":
    main()
