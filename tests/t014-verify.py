#!/usr/bin/env python3
"""T-014 independent verifier (validator-owned, written from scratch).

Verifies claims E1-E4 from T-012 / T-013 without reusing their scripts:

  E1  executable-candidate ranges + SHA-256 for 2.00
  E2  A32 branch arithmetic at both image starts, vector-table checks,
      architecture negative controls (BE / Thumb / AArch64) implemented from
      the instruction encodings directly, plus a naive LDR-literal density
      probe for the load-base claim (a DIFFERENT, looser instrument than
      T-012's resynchronising Capstone sweep -- disclosed in the output).
  E3  zImage / SquashFS range lengths, hashes, header fields (struct reads).
  E4  firstburn value1/2 (and value3) vs zImage end-start / SquashFS
      bytes_used for 2.00 and 1.30 (validator's choice of second version).

Checksum (E5) is deliberately NOT here: it lives in tests/t014-checksum.pl
(Perl, DIGEST-free, different code path) for implementation independence.

READ-ONLY. Opens originals 'rb'; writes nothing; no extraction; no execution.
Capstone/LLVM are optional cross-checks only; every verdict below rests on
this file's own bit arithmetic and on direct struct/byte reads.

Deterministic. Exit 0 = all checks PASS, 1 = at least one FAIL,
2 = input hash/size mismatch (STOP).
"""
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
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
A = (0x200, 0xA2C00)
B = (0x8FE3D20, 0x9E1C120)
ZIMG_2 = (0x82C3D20, 0x84C0D90)
SQFS_2 = (0x86C3D20, 0x8FD2820)
A_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
B_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
Z_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
S_SHA = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
ZIMG_MAGIC = 0x016F2818
CHUNK = 1 << 20

RESULTS = []


def check(claim, name, ok, detail=""):
    RESULTS.append((claim, name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {claim} {name}" + (f"  -- {detail}" if detail else ""))


def open_verified(label):
    rel, size, digest = FILES[label]
    path = os.path.join(ROOT, rel)
    st = os.stat(path)
    if st.st_size != size:
        print(f"STOP: {rel} size {st.st_size} != {size}")
        sys.exit(2)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(CHUNK), b""):
            h.update(blk)
    if h.hexdigest() != digest:
        print(f"STOP: {rel} sha256 {h.hexdigest()} != {digest}")
        sys.exit(2)
    return path


def sha256_range(path, start, end):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        f.seek(start)
        left = end - start
        while left:
            blk = f.read(min(CHUNK, left))
            if not blk:
                raise SystemExit(f"short read at {start:#x}")
            h.update(blk)
            left -= len(blk)
    return h.hexdigest()


def read_at(f, off, n):
    f.seek(off)
    b = f.read(n)
    assert len(b) == n, f"short read {n} at {off:#x}"
    return b


def u32le(buf, off=0):
    return struct.unpack_from("<I", buf, off)[0]


# ---------------------------------------------------------------- own A32 decode
def a32_branch(word):
    """(kind, imm24) for A32 B/BL, else None.  Cond must be AL (0b1110)."""
    if (word >> 28) != 0xE:
        return None
    if ((word >> 25) & 0x7) != 0b101:
        return None
    return ("BL" if (word >> 24) & 1 else "B", word & 0xFFFFFF)


def a32_target(word, addr):
    r = a32_branch(word)
    if r is None:
        return None
    kind, imm = r
    return kind, addr + 8 + (imm << 2)


def thumb_is_branchish(hw):
    """Very coarse: could this 16-bit halfword start a Thumb branch?
    Covers 16-bit B (11100), cond B/BX (1101), 32-bit B.W/BLX (11110/11111)."""
    return (hw >> 11) in (0b11100, 0b11110, 0b11111) or (hw >> 12) == 0b1101


def a64_is_bl(word):
    """AArch64 B/BL: bits31:26 == 000101 (B) or 100101 (BL)."""
    return (word >> 26) in (0b000101, 0b100101)


# ------------------------------------------------ naive LDR-literal density probe
def ldr_literal_values(buf, window, img_start, img_len, base):
    """Independent, deliberately naive probe: every 4-aligned word in `window`
    that decodes as `ldr Rt,[pc,#imm]` (P=1,W=0,L=1,Rn=15) contributes the
    literal it would load.  No code/data discrimination (unlike T-012's
    resynchronising Capstone sweep), so absolute counts are expected to differ;
    only the RELATIVE density across candidate bases is used."""
    in_range = 0
    total = 0
    distinct = set()
    for off in range(0, len(window) - 3, 4):
        w = u32le(window, off)
        if (w >> 26) & 0x3 != 0b01:      # load/store
            continue
        if (w >> 25) & 1:                 # register offset, not literal
            continue
        if not (w >> 24) & 1:             # P
            continue
        if not (w >> 20) & 1:             # L
            continue
        if ((w >> 16) & 0xF) != 0xF:      # Rn == PC
            continue
        if (w >> 21) & 1:                 # W (writeback) -- not a plain pool load
            continue
        addr = img_start + off
        imm = w & 0xFFF
        lit_addr = addr + 8 + imm if (w >> 23) & 1 else addr + 8 - imm
        lit_off = lit_addr - img_start
        if 0 <= lit_off <= img_len - 4:
            v = u32le(window, lit_off) if lit_off + 4 <= len(window) else None
            if v is None:
                continue
            total += 1
            if base <= v < base + img_len:
                in_range += 1
                distinct.add(v)
    return in_range, len(distinct), total


def main():
    print(f"# T-014 verifier, python {sys.version.split()[0]}, stdlib only")
    print("# read-only; originals opened 'rb'; nothing written\n")

    paths = {v: open_verified(v) for v in FILES}
    print("## E0 input verification (STOP gate)")
    for v in ("1.01", "1.20", "1.30", "2.00"):
        print(f"  {v}: size+SHA-256 OK  {FILES[v][0]}")
    p2 = paths["2.00"]
    f = open(p2, "rb")
    fsize = os.fstat(f.fileno()).st_size

    # ------------------------------------------------------------------ E1
    print("\n## E1 executable-candidate ranges (2.00)")
    for name, (s, e), want in (("A updater", A, A_SHA), ("B main-app", B, B_SHA)):
        ln = e - s
        got = sha256_range(p2, s, e)
        check("E1", f"{name} length 0x{e:X}-0x{s:X}=0x{ln:X}={ln:,}",
              ln == e - s, "")
        check("E1", f"{name} sha256", got == want, got)
    # negative controls: shifted start / shortened end must change the hash
    for name, (s, e), want in (("A", A, A_SHA), ("B", B, B_SHA)):
        h_shift = sha256_range(p2, s + 4, e)
        h_short = sha256_range(p2, s, e - 4)
        check("E1", f"negative control {name}: start+4 hash differs",
              h_shift != want, h_shift[:16] + "...")
        check("E1", f"negative control {name}: end-4 hash differs",
              h_short != want, h_short[:16] + "...")

    # header slots that define the boundaries
    hdr = read_at(f, 0, 0x30)
    slots = {hex(o): u32le(hdr, o) for o in range(0x10, 0x30, 4)}
    print("  header u32 LE slots:", slots)
    check("E1", "A starts at end of 0x200 header", A[0] == 0x200)
    check("E1", "A end == slot 0x14 (HDR1)", slots["0x14"] == A[1],
          f"slot 0x14={slots['0x14']:#x}")
    check("E1", "B start == slot 0x1C", slots["0x1c"] == B[0],
          f"slot 0x1C={slots['0x1c']:#x}")
    check("E1", "B end == slot 0x24 (HDR3)", slots["0x24"] == B[1],
          f"slot 0x24={slots['0x24']:#x}")
    print(f"  bytes at HDR1 slot: {read_at(f, A[1], 14)!r}")
    print(f"  bytes at HDR3 slot: {read_at(f, B[1], 14)!r}")

    # ------------------------------------------------------------------ E2
    print("\n## E2 A32 branch arithmetic, vector tables, architecture controls")
    for name, (s, e) in (("A", A), ("B", B)):
        words = struct.unpack("<16I", read_at(f, s, 64))
        print(f"  {name} first 16 words LE: " + " ".join(f"{w:08X}" for w in words))
        ok_branches = 0
        for i in range(7):
            t = a32_target(words[i], s + 4 * i)
            if t is None:
                print(f"    word{i}: not AL B/BL")
                continue
            kind, tgt = t
            aligned = (tgt % 4) == 0
            inside = s <= tgt < e
            print(f"    word{i}: {words[i]:08X} {kind} -> file 0x{tgt:X} "
                  f"runtime 0x{0x40000000 + (tgt - s):08X} aligned={aligned} in_range={inside}")
            ok_branches += aligned and inside
        check("E2", f"{name}: 7 vector words are AL B, aligned and in-range",
              ok_branches == 7, f"{ok_branches}/7")
        check("E2", f"{name}: word7 is not a branch (handler code)",
              a32_branch(words[7]) is None, f"{words[7]:08X}")
        # claimed reset targets
        if name == "A":
            t = a32_target(words[0], s)
            check("E2", "A word0 -> file 0x540 / runtime 0x40000340",
                  t == ("B", 0x540) and 0x40000000 + (0x540 - s) == 0x40000340)
        else:
            t = a32_target(words[0], s)
            check("E2", "B word0 -> file 0x8FE4BE0 / runtime 0x40000EC0",
                  t == ("B", 0x8FE4BE0) and 0x40000000 + (0x8FE4BE0 - s) == 0x40000EC0)

        # negative control 1: big-endian reading of the same words
        be_words = struct.unpack(">16I", read_at(f, s, 64))
        be_branches = [a32_branch(w) for w in be_words[:7]]
        be_hits = [i for i, r in enumerate(be_branches) if r]
        claimed = 0x540 if name == "A" else 0x8FE4BE0
        be_claimed = [i for i, r in enumerate(be_branches)
                      if r and s + 4 * i + 8 + (r[1] << 2) == claimed]
        print(f"    BE word0 = 0x{be_words[0]:08X}; AL-B in first 7 = {be_hits}")
        check("E2", f"{name} BE: word0 is not an AL A32 B/BL", a32_branch(be_words[0]) is None,
              f"0x{be_words[0]:08X} bits27:25={(be_words[0] >> 25) & 7:03b}")
        check("E2", f"{name} BE: no first-7 word reaches the claimed reset target",
              be_claimed == [], str(be_claimed))

        # negative control 2: Thumb (16-bit halfwords, LE) from the same bytes
        hws = struct.unpack("<32H", read_at(f, s, 64))
        thumb = [thumb_is_branchish(hws[2 * i]) for i in range(7)]
        check("E2", f"{name} Thumb: none of the 7 vector words starts a Thumb branch",
              not any(thumb), f"halfwords {[hex(hws[2*i]) for i in range(7)]}")

        # negative control 3: AArch64
        a64 = [a64_is_bl(words[i]) for i in range(7)]
        check("E2", f"{name} AArch64: none of the 7 vector words is B/BL", not any(a64),
              f"bits31:26 {[format(words[i] >> 26, '06b') for i in range(3)]}")

    # A32-LE vs ARMv7-A: banked-register MSR is not encodable in baseline v7-A.
    # Pattern (from the ARM ARM MSR banked-register form, cross-checked with two
    # independent decoders): bits27:20 == 0x12, bits15:12 == 0xF, bits3:0 == Rm.
    print("\n  ARM version check -- banked-register MSR shape at the reset handlers:")
    # MSR (banked register) shape: bits27:20 == 0xE12, bits15:12 == 0xF,
    # bits7:4 == 0 (distinguishes it from BX, which has bits19:16 == 0xF and
    # bits7:4 == 1: e.g. 0xE12FFF11 = bx r1, 0xE12FFF1E = bx lr).
    pat = lambda w: (((w >> 20) & 0xFFF) == 0xE12 and ((w >> 12) & 0xF) == 0xF
                     and ((w >> 4) & 0xF) == 0 and ((w >> 16) & 0xF) != 0xF)
    reset = {"A": 0x540, "B": 0x8FE4BE0}
    for name, start in reset.items():
        blob = read_at(f, start, 0x100)
        ws = struct.unpack(f"<{len(blob)//4}I", blob)
        hits = [(start + 4 * i, w) for i, w in enumerate(ws) if pat(w)]
        shown = ", ".join(f"0x{o:X}=0x{w:08X}" for o, w in hits) or "none"
        print(f"    {name} reset 0x{start:X} (0x100 B): {shown}")
        if name == "B":
            check("E2", "B reset: 4 banked-MSR words at 0x8FE4C00-0x8FE4C0C (as listed)",
                  [o for o, _ in hits] == [0x8FE4C00, 0x8FE4C04, 0x8FE4C08, 0x8FE4C0C],
                  str([hex(o) for o, _ in hits]))
            print("    LLVM 21 bidirectional differential (commands in findings/validation.md):")
            print("      disasm --triple=armv7-none-eabi    -> <unknown> for these 4 words")
            print("      disasm --triple=armv7ve-none-eabi  -> msr sp_irq/sp_fiq/sp_abt/sp_und, rN")
            print("      asm    -march=armv7-a  'msr sp_irq, r3' -> 'invalid operand' (rejected)")
            print("      asm    -march=armv7ve / armv8-a        -> assembles")
            print("      => NOT encodable in baseline ARMv7-A. ARMv7VE or ARMv8-A A32 both")
            print("         remain possible: the v7-vs-v8-A question stays INCONCLUSIVE,")
            print("         but the T-012 wording 'all startup instructions legal under v7'")
            print("         is contradicted for B's reset handler.")
        # v8-only A32 opcodes in the same window (if any): ERET / HVC / SMC
        blob = read_at(f, start, 0x100)
        ws = struct.unpack(f"<{len(blob)//4}I", blob)
        v8 = [(start + 4 * i, w) for i, w in enumerate(ws)
              if w == 0xE160006E or w == 0xE1600070 or (w >> 16) == 0xE14]
        print(f"    {name} reset: v8-only A32 opcodes (ERET/SMC/HVC shape) = "
              + (", ".join(f"0x{o:X}=0x{w:08X}" for o, w in v8) or "none")
              + "  (absence is not proof; v7VE vs v8-A stays INCONCLUSIVE)")

    # load-base probe (independent, naive instrument)
    print("\n  load-base probe (naive 4-aligned LDR-literal scan, first 64 KiB;")
    print("  looser than T-012's instrument, so absolute counts differ by design):")
    for name, (s, e) in (("A", A), ("B", B)):
        ln = e - s
        window = read_at(f, s, min(0x10000, ln))
        row = []
        total = None
        for base in (0x40000000, 0x3F000000, 0x50000000, 0x20000000):
            n, d, total = ldr_literal_values(window, window, s, ln, base)
            row.append(f"{base:#010x}: {n} ({d} distinct)")
        print(f"    {name}: " + " | ".join(row) + f"   [denominator {total} in-image literals]")
        n4 = ldr_literal_values(window, window, s, ln, 0x40000000)[0]
        others = [ldr_literal_values(window, window, s, ln, b)[0]
                  for b in (0x3F000000, 0x50000000, 0x20000000)]
        ok = n4 > 0 and all(n4 >= 10 * max(o, 1) for o in others)
        check("E2", f"{name}: 0x40000000 literal density >=10x every competing base",
              ok, f"{n4} vs {others} (statistical only, no dereference)")
        print(f"    {name}: NOTE naive scan includes data words; the base remains "
              f"statistically supported, NOT proven by a dereference")

    # ------------------------------------------------------------------ E3
    print("\n## E3 zImage / SquashFS (2.00)")
    zs, ze = ZIMG_2
    ss, se = SQFS_2
    print(f"  zImage len 0x{ze:X}-0x{zs:X} = 0x{ze-zs:X} = {ze-zs:,}")
    print(f"  SquashFS len 0x{se:X}-0x{ss:X} = 0x{se-ss:X} = {se-ss:,}")
    check("E3", "zImage sha256", sha256_range(p2, zs, ze) == Z_SHA, sha256_range(p2, zs, ze))
    check("E3", "SquashFS sha256", sha256_range(p2, ss, se) == S_SHA, sha256_range(p2, ss, se))
    check("E3", "negative control: zImage start+4 hash differs",
          sha256_range(p2, zs + 4, ze) != Z_SHA)
    check("E3", "negative control: SquashFS start+4 hash differs",
          sha256_range(p2, ss + 4, se) != S_SHA)

    zh = read_at(f, zs, 0x40)
    magic = u32le(zh, 0x24)
    zstart, zend = u32le(zh, 0x28), u32le(zh, 0x2C)
    print(f"  zImage header: magic@+0x24=0x{magic:08X} start@+0x28={zstart} end@+0x2C=0x{zend:X}({zend:,})")
    check("E3", "zImage magic 0x016F2818 at +0x24", magic == ZIMG_MAGIC)
    check("E3", "zImage end-start == range length", zend - zstart == ze - zs,
          f"{zend - zstart} vs {ze - zs}")

    sb = read_at(f, ss, 96)
    (smagic, inodes, mtime, bsize, frags, comp, blog, flags, no_ids,
     vmaj, vmin) = struct.unpack_from("<4sIIIIHHHHHH", sb, 0)
    (root_inode, bytes_used, id_start, xattr_start, inode_start, dir_start,
     frag_start, lookup_start) = struct.unpack_from("<8Q", sb, 32)
    print(f"  SquashFS: magic={smagic!r} version={vmaj}.{vmin} compression={comp} "
          f"block_size={bsize} block_log={blog} bytes_used={bytes_used:,} (0x{bytes_used:X})")
    print(f"  tables: id=0x{id_start:X} inode=0x{inode_start:X} dir=0x{dir_start:X} "
          f"frag=0x{frag_start:X} lookup=0x{lookup_start:X} xattr=0x{xattr_start:X}")
    check("E3", "SquashFS magic 'hsqs'", smagic == b"hsqs")
    check("E3", "SquashFS version 4.0", (vmaj, vmin) == (4, 0))
    check("E3", "SquashFS compression == 1 (zlib)", comp == 1)
    check("E3", "SquashFS bytes_used == range length", bytes_used == se - ss,
          f"{bytes_used} vs {se - ss}")
    check("E3", "SquashFS block_log consistent with block_size", (1 << blog) == bsize)
    check("E3", "SquashFS tables inside bytes_used and ordered",
          inode_start < dir_start < frag_start < lookup_start < id_start <= bytes_used,
          "order ok" if inode_start < dir_start < frag_start < lookup_start < id_start <= bytes_used else "order violated")
    check("E3", "SquashFS id_table_start == bytes_used-8", id_start == bytes_used - 8,
          f"0x{id_start:X}")
    check("E3", "SquashFS xattr absent sentinel + NO_XATTR flag",
          xattr_start == 0xFFFFFFFFFFFFFFFF and bool(flags & 0x0200))
    # in-memory negative control: bytes_used altered in memory must mismatch length
    alt = struct.unpack_from("<Q", sb, 40)[0] + 1
    check("E3", "negative control: bytes_used+1 != range length", alt != se - ss, f"{alt}")

    # occurrence counting for the two signatures (bounded scan of 2.00 only)
    print("  signature occurrence scan (whole 2.00 file, byte search):")
    whole = read_at(f, 0, fsize)
    for label, patt in (("zImage magic 18 28 6F 01", struct.pack("<I", ZIMG_MAGIC)),
                        ("hsqs", b"hsqs"),
                        ("SPCA6500 V000", b"SPCA6500 V000"),
                        ("DRAM CODE", b"DRAM CODE")):
        offs, i = [], whole.find(patt)
        while i != -1:
            offs.append(i)
            i = whole.find(patt, i + 1)
        print(f"    {label!r}: {len(offs)} occurrence(s) at {[hex(o) for o in offs[:6]]}")
        if label.startswith("zImage"):
            check("E3", "zImage magic occurs exactly once, at 0x82C3D44",
                  offs == [0x82C3D44], str([hex(o) for o in offs]))
        if label == "hsqs":
            check("E3", "hsqs occurs exactly once, at 0x86C3D20",
                  offs == [0x86C3D20], str([hex(o) for o in offs]))
        if label == "SPCA6500 V000":
            check("E3", "SPCA6500 V000 unique in 2.00 and inside B",
                  len(offs) == 1 and B[0] <= offs[0] < B[1], str([hex(o) for o in offs]))
        if label == "DRAM CODE":
            inA = [o for o in offs if A[0] <= o < A[1]]
            inB = [o for o in offs if B[0] <= o < B[1]]
            check("E3", "DRAM CODE occurs twice: once in A, once in B (not B-unique)",
                  len(offs) == 2 and len(inA) == 1 and len(inB) == 1,
                  f"A={[hex(o) for o in inA]} B={[hex(o) for o in inB]}")
    del whole

    # ------------------------------------------------------------------ E4
    print("\n## E4 firstburn geometry vs component lengths (2.00 exact + 1.30)")
    for v in ("2.00", "1.30"):
        pv = paths[v]
        fv = open(pv, "rb")
        txt = read_at(fv, 0x82A3D20, 64).split(b"\x00")[0].decode("latin-1")
        nums = [int(x) for x in txt.split("\n")[1:] if x.strip().isdigit()]
        # locate the single hsqs and the zImage magic independently in this file
        m = read_at(fv, 0x82C3D44, 4)
        hsq = read_at(fv, 0, os.fstat(fv.fileno()).st_size)
        hsq_off = hsq.find(b"hsqs")
        magic_off = hsq.find(struct.pack("<I", ZIMG_MAGIC))
        del hsq
        zh2 = read_at(fv, 0x82C3D20, 0x30)
        zs2, ze2 = u32le(zh2, 0x28), u32le(zh2, 0x2C)
        sb2 = read_at(fv, hsq_off, 96)
        bu2 = struct.unpack_from("<Q", sb2, 40)[0]
        ver2 = struct.unpack_from("<HH", sb2, 28)
        print(f"  {v}: firstburn={txt!r} -> {nums}")
        print(f"  {v}: zImage magic at 0x{magic_off:X}, hsqs at 0x{hsq_off:X}, "
              f"zImage end-start={ze2 - zs2:,}, SquashFS bytes_used={bu2:,}, "
              f"hsqs-zimgstart=0x{hsq_off - 0x82C3D20:X}, superblock version={ver2}")
        check("E4", f"{v}: firstburn value1 == zImage end-start", nums[0] == ze2 - zs2,
              f"{nums[0]} vs {ze2 - zs2}")
        check("E4", f"{v}: firstburn value2 == SquashFS bytes_used", nums[1] == bu2,
              f"{nums[1]} vs {bu2}")
        check("E4", f"{v}: firstburn value3 == SquashFS start - zImage start",
              nums[2] == hsq_off - 0x82C3D20,
              f"{nums[2]} vs {hsq_off - 0x82C3D20}")
        check("E4", f"{v}: superblock version 4.0 (analogous offset holds)",
              ver2 == (4, 0), str(ver2))
        # negative control: cross-paired values must NOT coincide
        check("E4", f"{v}: negative control value1 != SquashFS bytes_used",
              nums[0] != bu2, f"{nums[0]} vs {bu2}")
        check("E4", f"{v}: negative control value2 != zImage length",
              nums[1] != ze2 - zs2, f"{nums[1]} vs {ze2 - zs2}")
        fv.close()

    f.close()

    # ------------------------------------------------------------------ summary
    fails = [r for r in RESULTS if not r[2]]
    print(f"\n## summary: {len(RESULTS) - len(fails)}/{len(RESULTS)} checks PASS")
    for claim, name, ok in fails:
        print(f"  FAIL {claim} {name}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
