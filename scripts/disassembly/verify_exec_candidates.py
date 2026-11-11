#!/usr/bin/env python3
"""T-012: in-place verification of legacy executable-candidate claims for FPUPDATE.DAT 2.00.

READ-ONLY. Opens the original firmware, seeks to explicit [start,end) ranges,
hashes and decodes them in memory. Writes nothing except stdout.

Claims tested (see research/disassembly/executable-candidates.md):
  A  updater  [0x200, 0xA2C00)      len 666112      sha256 4bdcdb06...8976
  B  main app [0x8FE3D20,0x9E1C120) len 0xE38400    sha256 80350bd2...d923

Disassembler: Capstone (recorded version printed). Negative controls: ARM BE,
Thumb-2 LE, AArch64 LE on the identical bytes.

Deterministic; no network, no temp files, no extraction. Every seek() is
bounds-checked against the file size.
"""
import hashlib
import itertools
import os
import struct
import sys

from capstone import (
    Cs, CS_ARCH_ARM, CS_ARCH_ARM64, CS_MODE_ARM, CS_MODE_THUMB,
    CS_MODE_LITTLE_ENDIAN, CS_MODE_BIG_ENDIAN, CS_GRP_JUMP, CS_GRP_CALL,
)
from capstone.arm import ARM_REG_PC

PATH = "firmware/original/2.00/FPUPDATE.DAT"
EXPECT_SIZE = 165795434
EXPECT_SHA = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"

A = dict(name="A updater", start=0x200, end=0xA2C00,
         sha="4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976")
B = dict(name="B main-app", start=0x8FE3D20, end=0x9E1C120,
         sha="80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923")

MARKERS = [b"SPCA6500 V000", b"DRAM CODE"]


def sign_extend(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def arm_b_target(word, pc):
    """Decode one A32 word as B/BL. Returns (kind, target) or None.

    Encoding: cond(31:28) 101 L(24) imm24(23:0); target = pc + 8 + imm24<<2.
    Only unconditional (cond==0xE) form is reported as a real branch here;
    cond==0xF is the BLX-immediate space and is reported separately.
    """
    cond = word >> 28
    if cond != 0xE:
        return None
    if (word >> 25) & 0x7 != 0b101:
        return None
    imm = word & 0xFFFFFF
    return ("bl" if (word >> 24) & 1 else "b", pc + 8 + (imm << 2))


def classify_a32(word):
    """Coarse opcode-class by bit pattern, independent of any disassembler."""
    cond = word >> 28
    if cond == 0xF:
        return "cond=1111 space"
    b2725 = (word >> 25) & 0x7
    if b2725 == 0b101:
        return "B" if (word >> 24) & 1 == 0 else "BL"
    if (word & 0x0FBF0FFF) == 0x010F0000:
        return "MRS cpsr"
    if (word & 0x0FBF0FFF) == 0x014F0000:
        return "MRS spsr"
    if (word & 0xFFFFFE20) == 0xF1020000:
        return "CPS"
    if (word & 0x0FB0FFF0) == 0x0120F000:
        return "MSR reg"
    if (word & 0x0FB0F000) == 0x0320F000:
        return "MSR imm"
    if (word >> 26) & 0x3 == 0b01:
        return "LDR/STR"
    if (word >> 26) & 0x3 == 0b00:
        if (word >> 25) & 0x7 == 0 and (word >> 4) & 0xF == 0x9:
            return "multiply/misc"
        return "data-proc"
    if (word >> 25) & 0x7 == 0b100:
        return "LDM/STM"
    if (word >> 25) & 0x7 in (0b110, 0b111):
        return "coproc/SVC"
    return "other"


class Firmware:
    def __init__(self, path, expect_size, expect_sha):
        self.path = path
        self.size = os.stat(path).st_size
        if self.size != expect_size:
            sys.exit(f"STOP: size {self.size} != expected {expect_size}")
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        self.sha = h.hexdigest()
        if self.sha != expect_sha:
            sys.exit(f"STOP: sha256 {self.sha} != expected {expect_sha}")
        self.f = open(path, "rb")

    def read(self, off, n):
        if off < 0 or n < 0 or off + n > self.size:
            raise ValueError(f"out of bounds [{off:#x},{off+n:#x}) vs {self.size:#x}")
        self.f.seek(off)
        b = self.f.read(n)
        if len(b) != n:
            raise IOError(f"short read at {off:#x}")
        return b

    def u32(self, off):
        return struct.unpack("<I", self.read(off, 4))[0]


def key_metrics(buf, base, arch, mode, n=256, thumb=False):
    """Decode up to n instructions; return coherence counters."""
    md = Cs(arch, mode)
    md.detail = True
    insns = list(itertools.islice(md.disasm(buf, base), n))
    undef = 0
    branches = 0
    in_range = 0
    aligned = 0
    indirect = 0
    calls = 0
    privileged = 0
    stack = 0
    mnemonics = []
    for ins in insns:
        mnemonics.append(ins.mnemonic)
        if ins.mnemonic in ("invalid", "") or ins.id == 0:
            undef += 1
            continue
        if ins.mnemonic in ("mrs", "msr", "cps", "cpsid", "cpsie", "rfe", "srs"):
            privileged += 1
        if ins.mnemonic in ("push", "pop") or ins.mnemonic.startswith(("ldm", "stm")):
            stack += 1
        is_jump = ins.group(CS_GRP_JUMP) or ins.group(CS_GRP_CALL)
        if is_jump:
            branches += 1
            if ins.group(CS_GRP_CALL):
                calls += 1
            imm_ops = [o for o in ins.operands if o.type == 2]  # ARM_OP_IMM
            if imm_ops:
                t = imm_ops[0].imm
                if base <= t < base + len(buf):
                    in_range += 1
                if t % (2 if thumb else 4) == 0:
                    aligned += 1
            else:
                indirect += 1
    stop_addr = None
    stop_word = None
    if len(insns) < n:
        # decoder ran out (invalid instruction or EOF): record exactly where
        stop_addr = base + (insns[-1].address + insns[-1].size - base) if insns else base
        rel = stop_addr - base
        if 0 <= rel <= len(buf) - 4:
            stop_word = struct.unpack("<I", buf[rel:rel + 4])[0]
        elif 0 <= rel <= len(buf) - 2:
            stop_word = struct.unpack("<H", buf[rel:rel + 2])[0]
    return dict(n=len(insns), undef=undef, branches=branches, in_range=in_range,
                aligned=aligned, indirect=indirect, calls=calls,
                privileged=privileged, stack=stack,
                mnemonics=mnemonics, insns=insns, stop_addr=stop_addr,
                stop_word=stop_word,
                span_bytes=len(buf) if len(insns) < n else (insns[-1].address - base + insns[-1].size))


def fmt_metrics(m):
    s = (f"n={m['n']:3d} undef={m['undef']:3d} branches={m['branches']:3d} "
         f"in-range={m['in_range']:3d} aligned={m['aligned']:3d} "
         f"indirect={m['indirect']:2d} calls={m['calls']:3d} "
         f"priv={m['privileged']:2d} stackops={m['stack']:3d}")
    if m["stop_addr"] is not None:
        w = m["stop_word"]
        s += f" stop@{m['stop_addr']:#x}"
        if w is not None:
            s += f" word={w:#010x}"
            b = w.to_bytes(4, "little")
            if all(0x20 <= c < 0x7F or c == 0 for c in b):
                s += f" ascii={b!r}"
    return s


def main():
    fw = Firmware(PATH, EXPECT_SIZE, EXPECT_SHA)
    print(f"# file {fw.path}")
    print(f"# size {fw.size} ({fw.size:#x})")
    print(f"# sha256 {fw.sha}  (matches assignment)")
    print(f"# capstone {'.'.join(map(str, __import__('capstone').__version__.split('.')))} "
          f"python {sys.version.split()[0]}")
    print()

    print("## header slots [0x10,0x2C) little-endian")
    for i, off in enumerate(range(0x10, 0x2C, 4)):
        v = fw.u32(off)
        print(f"  slot {off:#04x} = {v:#010x} ({v}, in-file={v <= fw.size})")
    print()

    # ---------- candidate A ----------
    print("=" * 78)
    print(f"## {A['name']}  [{A['start']:#x},{A['end']:#x})")
    a_len = A["end"] - A["start"]
    abuf = fw.read(A["start"], a_len)
    a_sha = hashlib.sha256(abuf).hexdigest()
    print(f"  length arithmetic: {A['end']:#x} - {A['start']:#x} = {a_len} (0x{a_len:x})")
    print(f"  sha256={a_sha}")
    print(f"  claimed={A['sha']}")
    print(f"  VERDICT: {'PASS' if a_sha == A['sha'] else 'FAIL'}")
    print("  first 16 words (LE):")
    a_words = struct.unpack("<16I", abuf[:64])
    for i, w in enumerate(a_words):
        off = A["start"] + 4 * i
        dec = arm_b_target(w, off)
        extra = ""
        if dec:
            k, t = dec
            runtime = 0x40000000 + (t - A["start"])
            extra = (f" {k} -> file {t:#x} runtime 0x{runtime:08x} "
                     f"in-range={A['start'] <= t < A['end']} aligned4={t % 4 == 0}")
        print(f"    [{off:#07x}] {w:#010x}  {classify_a32(w):18s}{extra}")
    print("  manual word0 decode: cond=0x%X opcode=%s L=%d imm24=0x%X"
          % (a_words[0] >> 28, bin((a_words[0] >> 25) & 7), (a_words[0] >> 24) & 1,
             a_words[0] & 0xFFFFFF))
    w0 = a_words[0]
    tgt = A["start"] + 8 + ((w0 & 0xFFFFFF) << 2)
    print(f"  word0 arithmetic: {A['start']:#x} + 8 + 0x{w0 & 0xFFFFFF:x}*4 = {tgt:#x}"
          f"  -> runtime 0x{0x40000000 + (tgt - A['start']):08x}"
          f"  (claimed runtime 0x40000340 / file 0x540)")
    print(f"  branch-table entries at image head:")
    for i in range(7):
        off = A["start"] + 4 * i
        dec = arm_b_target(a_words[i], off)
        if dec:
            print(f"    entry{i} @ {off:#x}: {dec[0]} -> file {dec[1]:#x} "
                  f"runtime 0x{0x40000000 + dec[1] - A['start']:08x} "
                  f"aligned4={dec[1] % 4 == 0} in-range={A['start'] <= dec[1] < A['end']}")
    print()

    # ---------- candidate B ----------
    print("=" * 78)
    print(f"## {B['name']}  [{B['start']:#x},{B['end']:#x})")
    b_len = B["end"] - B["start"]
    bbuf = fw.read(B["start"], b_len)
    b_sha = hashlib.sha256(bbuf).hexdigest()
    print(f"  length arithmetic: {B['end']:#x} - {B['start']:#x} = {b_len} (0x{b_len:x})")
    print(f"  sha256={b_sha}")
    print(f"  claimed={B['sha']}")
    print(f"  VERDICT: {'PASS' if b_sha == B['sha'] else 'FAIL'}")
    print(f"  end vs file size: {fw.size:#x} - {B['end']:#x} = {fw.size - B['end']:#x} trailing bytes")
    print("  first 16 words (LE):")
    b_words = struct.unpack("<16I", bbuf[:64])
    for i, w in enumerate(b_words):
        off = B["start"] + 4 * i
        dec = arm_b_target(w, off)
        extra = ""
        if dec:
            k, t = dec
            runtime = 0x40000000 + (t - B["start"])
            extra = (f" {k} -> file {t:#x} runtime 0x{runtime:08x} "
                     f"in-range={B['start'] <= t < B['end']} aligned4={t % 4 == 0}")
        print(f"    [{off:#09x}] {w:#010x}  {classify_a32(w):18s}{extra}")
    w0 = b_words[0]
    tgt = B["start"] + 8 + ((w0 & 0xFFFFFF) << 2)
    print(f"  word0 arithmetic: {B['start']:#x} + 8 + 0x{w0 & 0xFFFFFF:x}*4 = {tgt:#x}"
          f"  -> runtime 0x{0x40000000 + (tgt - B['start']):08x}"
          f"  (claimed runtime 0x40000EC0)")
    print()
    print("  vector-table entries (first 8 words):")
    for i in range(8):
        off = B["start"] + 4 * i
        dec = arm_b_target(b_words[i], off)
        if dec:
            print(f"    vec{i} @ +{4*i:#04x}: {dec[0]} -> file {dec[1]:#x} "
                  f"runtime 0x{0x40000000 + dec[1] - B['start']:08x} "
                  f"aligned4={dec[1] % 4 == 0} in-range={B['start'] <= dec[1] < B['end']}")
        else:
            print(f"    vec{i} @ +{4*i:#04x}: NOT a branch ({classify_a32(b_words[i])}) "
                  f"word={b_words[i]:#010x}")
    print()

    # ---------- structural boundaries ----------
    print("=" * 78)
    print("## range boundaries vs container structures (independent of legacy hashes)")
    for label, off in [("A start", A["start"]), ("A end", A["end"]),
                       ("B start", B["start"]), ("B end", B["end"])]:
        b = fw.read(off, 32)
        printable = "".join(chr(c) if 0x20 <= c < 0x7F else "." for c in b[:20])
        print(f"  {label:8s} {off:#09x}: {b[:16].hex()}  |{printable}|")
    print(f"  A start == end of 0x200-byte container header: {A['start'] == 0x200}")
    print(f"  A end   == slot 0x14 target (HDR1 offset):     {A['end'] == fw.u32(0x14)}")
    print(f"  B start == slot 0x1C target:                   {B['start'] == fw.u32(0x1C)}")
    print(f"  B end   == slot 0x24 target:                   {B['end'] == fw.u32(0x24)}")
    h3 = fw.u32(0x24)
    cnt = fw.u32(h3 + 0x10)
    print(f"  HDR3 identity: slot0x24 + 0x20 + count*0x70 = {h3 + 0x20 + cnt * 0x70:#x} "
          f"vs slot0x28 {fw.u32(0x28):#x}  match={h3 + 0x20 + cnt * 0x70 == fw.u32(0x28)}")
    print()

    # ---------- markers ----------
    print("=" * 78)
    print("## embedded markers (byte-level, full-file occurrence counting)")
    full = fw.read(0, fw.size)
    for m in MARKERS:
        offs = []
        i = full.find(m)
        while i != -1:
            offs.append(i)
            i = full.find(m, i + 1)
        print(f"  {m.decode()!r}: count={len(offs)} offsets={[hex(o) for o in offs]}")
        for o in offs:
            in_b = B["start"] <= o < B["end"]
            in_a = A["start"] <= o < A["end"]
            ctx = full[max(0, o - 16):o + len(m) + 16]
            print(f"    @ {o:#x}  in_B={in_b} in_A={in_a}  rel_B=+{o - B['start']:#x}")
            print(f"      ctx: {ctx!r}")
    print()

    # ---------- coherence ----------
    print("=" * 78)
    print("## architecture coherence, 256-instruction windows (capstone 5.0.7)")
    windows = [
        (f"A start (file {A['start']:#x})", abuf, 0x40000000, CS_ARCH_ARM,
         CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN, False),
        (f"A reset target (file 0x540)", fw.read(0x540, min(1024, a_len)), 0x40000340,
         CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN, False),
        (f"B start (file {B['start']:#x})", bbuf, 0x40000000, CS_ARCH_ARM,
         CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN, False),
        (f"B reset target (file {B['start'] + 0xEC0:#x})", fw.read(B["start"] + 0xEC0, 1024),
         0x40000EC0, CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN, False),
    ]
    results = {}
    for label, buf, base, arch, mode, thumb in windows:
        m = key_metrics(buf, base, arch, mode, thumb=thumb)
        results[label] = m
        print(f"  ARM LE  {label:44s} {fmt_metrics(m)}")
    print()
    print("  first 12 instructions at each window (ARM LE):")
    for label, _, _b, _a, _m, _t in windows:
        print(f"   -- {label}")
        for ins in results[label]["insns"][:12]:
            print(f"      {ins.address:#010x}  {ins.bytes.hex():8s}  {ins.mnemonic:8s} {ins.op_str}")
    print()

    # negative controls, same byte windows
    print("## negative controls on the SAME bytes")
    controls = [
        ("ARM BE (CS_MODE_BIG_ENDIAN)", CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_BIG_ENDIAN, False),
        ("Thumb-2 LE from byte 0", CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN, True),
        ("AArch64 LE", CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, False),
    ]
    for clabel, arch, mode, thumb in controls:
        print(f"  -- {clabel}")
        for label, buf, base, _a, _m, _t in windows:
            m = key_metrics(buf, base, arch, mode, thumb=thumb)
            # for BE the "coherence" question is whether branches land on the claimed
            # targets; print the first 4 mnemonics for the image head only
            print(f"     {label:44s} {fmt_metrics(m)}")
        # show head of B under this reading for the report
        print(f"     B head decode: " + "; ".join(
            f"{i.mnemonic} {i.op_str}" for i in
            key_metrics(bbuf, 0x40000000, arch, mode, n=8, thumb=thumb)["insns"][:4]))
    print()

    # ---------- load-base probe ----------
    print("=" * 78)
    print("## load-base probe: are absolute in-image pointers present?")
    print("   method: decode ARM LE over the first 512 KiB of each image, collect")
    print("   LDR-literal values, and count how many land inside the image under")
    print("   each candidate runtime base (identical window size = image length).")
    probe_len = 0x80000
    for cand, buf, start in ((A, abuf, A["start"]), (B, bbuf, B["start"])):
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
        md.detail = True
        img_len = cand["end"] - cand["start"]
        pbuf = buf[:probe_len]

        def resync_sweep(pbuf):
            """Linear sweep that skips over data islands (4 bytes at a time)."""
            pos, insns, restarts = 0, [], 0
            while pos < len(pbuf) - 3:
                before = len(insns)
                for ins in md.disasm(pbuf[pos:], 0x40000000 + pos):
                    insns.append(ins)
                if len(insns) == before:      # nothing decoded here: data byte(s)
                    restarts += 1
                    pos += 4
                else:
                    pos = insns[-1].address - 0x40000000 + insns[-1].size
            return insns, restarts

        insns, restarts = resync_sweep(pbuf)
        vals = []
        n_ldr = 0
        for ins in insns:
            if not ins.mnemonic.startswith("ldr"):
                continue
            for op in ins.operands:
                if op.type == 3 and op.mem.base == ARM_REG_PC:  # ARM_OP_MEM, [pc, #disp]
                    lit = ins.address + 8 + op.mem.disp
                    rel = lit - 0x40000000
                    if 0 <= rel <= len(pbuf) - 4:
                        vals.append((ins.address, lit, struct.unpack("<I", pbuf[rel:rel + 4])[0]))
                        n_ldr += 1
        print(f"  {cand['name']}: resync sweep decoded {len(insns)} instructions "
              f"({restarts} data-island resyncs), {n_ldr} pc-relative LDR literals "
              f"in first {probe_len:#x} bytes")
        for cbase in (0x40000000, 0x3F000000, 0x50000000, 0x20000000):
            hits = [v for _, _, v in vals if cbase <= v < cbase + img_len]
            uniq = sorted(set(v for v in hits))
            print(f"    base {cbase:#010x}: in-image literals={len(hits):4d} "
                  f"distinct={len(uniq):4d}"
                  + (f" examples={[hex(x) for x in uniq[:6]]}" if uniq else ""))
        # do the 0x40000000 literals point at decodable code?
        aligned = [v for v in (v for _, _, v in vals)
                   if v % 4 == 0 and 0x40000000 <= v <= 0x40000000 + len(pbuf) - 4]
        ok = 0
        for v in aligned[:40]:
            rel = v - 0x40000000
            w = struct.unpack("<I", pbuf[rel:rel + 4])[0]
            dec = list(md.disasm(struct.pack("<I", w), v))
            ok += 1 if dec else 0
        print(f"    of first {min(40, len(aligned))} aligned 0x4000xxxx literals, "
              f"{ok} point at a word that decodes as a valid ARM instruction")
        # raw 4-aligned word histogram for the same window, as a second view
        for cbase in (0x40000000,):
            cnt = 0
            for i in range(0, len(pbuf) - 3, 4):
                v = struct.unpack("<I", pbuf[i:i + 4])[0]
                if cbase <= v < cbase + img_len:
                    cnt += 1
            exp = (len(pbuf) // 4) * img_len / 2**32
            print(f"    raw aligned words in [{cbase:#x},{cbase + img_len:#x}): {cnt} "
                  f"(random expectation ~{exp:.0f})")
    print()

    # ---------- cross-version check for A ----------
    print("=" * 78)
    print("## cross-version check of candidate A range (all four images)")
    import glob
    for p in sorted(glob.glob("firmware/original/*/FPUPDATE.DAT")):
        sz = os.stat(p).st_size
        with open(p, "rb") as f:
            f.seek(A["start"])
            r = f.read(A["end"] - A["start"])
            filehash = hashlib.sha256()
            f.seek(0)
            for chunk in iter(lambda: f.read(1 << 20), b""):
                filehash.update(chunk)
        w0 = struct.unpack("<I", r[:4])[0]
        t = A["start"] + 8 + ((w0 & 0xFFFFFF) << 2)
        print(f"  {p}: size={sz} file_sha={filehash.hexdigest()[:16]}… "
              f"range_sha={hashlib.sha256(r).hexdigest()[:16]}… "
              f"word0={w0:#010x} reset_file={t:#x} runtime=0x{0x40000000 + t - A['start']:08x} "
              f"range_match={hashlib.sha256(r).hexdigest() == A['sha']}")


if __name__ == "__main__":
    main()
