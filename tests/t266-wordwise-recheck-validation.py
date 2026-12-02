#!/usr/bin/env python3
"""T-266: independent validation of the T-265 correction check (XHF-457).

Own implementation throughout: it never imports t265_*. The slice is loaded
directly with its SHA-256 pinned (fail-closed); the capture is parsed with an
independent line/address check; A32 is decoded with capstone as a second
decoder PLUS manual bit-field / PC-relative arithmetic for every
decision-critical word; the word-wise comparison is re-derived, with
negative controls (shifted offset, wrong endianness, wrong region) and a
staged mutation-sensitivity check (a flipped DATA word in a temp-dir copy
of the capture must break the MATCH). A clearly-labelled subprocess re-run
of the committed T-265 script is included only as the V6 regression check;
no V1-V5 verdict depends on it.

Canonical invocation:  python3 -I tests/t266-wordwise-recheck-validation.py
Exit 0 iff every check passes. Read-only except for a staged capture copy
in a temporary directory (removed on exit).
"""
import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SLICE_REL = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
CAP_REL = "research/captures/boundedread-stage3b-capture-2026-12-01.txt"
APP_BASE = 0x40000000
BLOCK_BASE = 0x3F000000
BLOCK_LEN = 0x674
SRC_VA = 0x40E37C00

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print("  %s  %s  [%s]" % ("PASS" if cond else "FAIL", name, detail))
    return bool(cond)


def load_capture_words(path):
    """Independent capture parser: validates line addresses are consecutive
    0x10 apart and each line carries exactly 16 bytes."""
    words = []
    addrs = []
    for ln in open(path):
        m = re.match(r"\s*0x([0-9a-fA-F]+)\s*\(\+0x[0-9a-fA-F]+\):\s*(.*)$", ln.rstrip("\n"))
        if not m:
            raise ValueError("unparseable capture line: %r" % ln)
        addrs.append(int(m.group(1), 16))
        toks = m.group(2).split()
        if len(toks) != 16:
            raise ValueError("capture line has %d bytes, expected 16" % len(toks))
        words.extend(struct.unpack("<4I", bytes(int(t, 16) for t in toks)))
    for a, b in zip(addrs, addrs[1:]):
        if b - a != 0x10:
            raise ValueError("capture line addresses not consecutive: %x -> %x" % (a, b))
    return words


def sext24(v):
    return v - 0x1000000 if v & 0x800000 else v


def branch_target(word, va):
    """PC-relative target for A32 B/BL class (bits 27-25 == 101), else None.
    PC at execution = va + 8."""
    if (word >> 25) & 0x7 != 0b101:
        return None
    return (va + 8 + (sext24(word & 0xFFFFFF) << 2)) & 0xFFFFFFFF


def main():
    # ---- fail-closed slice load -------------------------------------------------
    slice_path = os.path.join(ROOT, SLICE_REL)
    s = open(slice_path, "rb").read()
    digest = hashlib.sha256(s).hexdigest()
    if digest != SLICE_SHA:
        print("FAIL: slice SHA-256 %s != pinned %s" % (digest, SLICE_SHA))
        return 1
    print("T-266 independent validation of the T-265 correction check")
    print("  slice SHA-256 pinned: %s (size %d)" % (digest, len(s)))

    cap_path = os.path.join(ROOT, CAP_REL)
    w = load_capture_words(cap_path)
    check("V0 capture holds exactly 104 words (26 lines x 16 B)", len(w) == 104,
          "%d words" % len(w))
    if len(w) != 104:
        return 1
    data = w[16:104]
    check("V0 DATA region is 88 words (capture words 16..103)", len(data) == 88, "")

    # ---- V1 the zero count ------------------------------------------------------
    zero_idx = [i for i, x in enumerate(data) if x == 0]
    check("V1 exactly 28/88 DATA words are zero", len(zero_idx) == 28,
          "%d/88 zero" % len(zero_idx))
    check("V1 zero indices are exactly {0} U [5..31]",
          zero_idx == [0] + list(range(5, 32)),
          "indices=%s" % zero_idx)
    check("V1 non-zero count is 60 (the runbook's transposed figure)",
          sum(1 for x in data if x != 0) == 60, "")

    # ---- V2 the A32 decode ------------------------------------------------------
    resident = data[32:88]
    check("V2 resident span is 56 words", len(resident) == 56, "")
    expected_first9 = [0xEE113F10, 0xEE083F17, 0xF57FF06F, 0xF57FF04F,
                       0xE3833B06, 0xE3833004, 0xEE013F10, 0xF57FF06F, 0xE12FFF1E]
    check("V2 first 9 raw words are the documented SCTLR/TLBIALL/I+Z+C sequence",
          resident[:9] == expected_first9,
          "raw=%s" % ",".join("%08x" % x for x in resident[:9]))

    # Manual CP15 field decode (independent of capstone):
    # MRC/MCR p15: cond=1110, bits27-21 etc. Extract CRn(bits19-16), Rt(15-12),
    # CRm(3-0), opcode2(7-5).
    def cp15_fields(word):
        return ((word >> 16) & 0xF, (word >> 12) & 0xF, (word >> 5) & 0x7, word & 0xF)

    # mrc p15,0,r3,c1,c0,0 -> CRn=1,Rt=3,op2=0,CRm=0 ; mcr p15,0,r3,c8,c7,0 -> CRn=8,Rt=3,op2=0,CRm=7
    check("V2 word32 is mrc p15,0,r3,c1,c0,0 (manual fields)",
          cp15_fields(resident[0]) == (1, 3, 0, 0), "fields=%s" % (cp15_fields(resident[0]),))
    check("V2 word33 is mcr p15,0,r3,c8,c7,0 (manual fields)",
          cp15_fields(resident[1]) == (8, 3, 0, 7), "fields=%s" % (cp15_fields(resident[1]),))
    check("V2 word38 is mcr p15,0,r3,c1,c0,0 (manual fields)",
          cp15_fields(resident[6]) == (1, 3, 0, 0), "fields=%s" % (cp15_fields(resident[6]),))
    check("V2 word32/38 differ only in the MRC/MCR direction bit (bit20)",
          (resident[0] ^ resident[6]) == 0x00100000,
          "xor=%08x" % (resident[0] ^ resident[6]))

    # Manual modified-immediate decode for the ORRs:
    # E3833B06: imm8=0x06, rot=0xB (r20) -> 0x06 ror 22 = 0x1800
    # E3833004: imm8=0x04, rot=0 -> 4
    def mod_imm(word):
        imm8 = word & 0xFF
        rot = ((word >> 8) & 0xF) * 2
        return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8

    check("V2 word36 orr immediate == 0x1800 (I+Z)", mod_imm(resident[4]) == 0x1800,
          "imm=%#x" % mod_imm(resident[4]))
    check("V2 word37 orr immediate == 4 (C)", mod_imm(resident[5]) == 4,
          "imm=%#x" % mod_imm(resident[5]))

    # Capstone as second decoder over the same 56 words.
    try:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        md.detail = True
        code = b"".join(struct.pack("<I", x) for x in resident)
        ins = list(md.disasm(code, 0x3F000080))
        first9 = [i.mnemonic for i in ins[:9]]
        check("V2 capstone decodes 56/56 words as A32, first9=mrc,mcr,isb,dsb,orr,orr,mcr,isb,bx",
              len(ins) == 56 and first9 == ["mrc", "mcr", "isb", "dsb", "orr", "orr", "mcr", "isb", "bx"],
              "%d insns; first9=%s" % (len(ins), ",".join(first9)))
        check("V2 capstone word41 (--DATA41) is push {r3-r11,lr} at VA 0x3F0000A4",
              ins[9].mnemonic == "push" and ins[9].address == 0x3F0000A4,
              "%s %s @ %#x" % (ins[9].mnemonic, ins[9].op_str, ins[9].address))
        # The two magic loads via [pc,#0x3d4]
        ldr_pc = [i for i in ins if i.mnemonic == "ldr" and "pc,#0x3d4" in i.op_str.replace(" ", "")]
        check("V2 two ldr [pc,#0x3d4] magic loads present", len(ldr_pc) == 2,
              "%d found" % len(ldr_pc))
        # Branch targets via capstone groups (NOT a mnemonic whitelist: the
        # committed T-265 filter misses e.g. 'blo' -- a recorded coverage
        # defect that does not change its >=5 assertion; see T-266 report).
        cap_targets = []
        for i in ins:
            if (capstone.CS_GRP_JUMP in i.groups or capstone.CS_GRP_CALL in i.groups) \
                    and i.op_str.startswith("#"):
                cap_targets.append(int(i.op_str[1:], 0))
    except ImportError:
        check("V2 capstone available", False, "capstone missing")
        cap_targets = []

    # Manual PC-relative branch recomputation (independent of capstone op_str).
    manual_targets = []
    for k, word in enumerate(resident):
        va = 0x3F000080 + 4 * k
        t = branch_target(word, va)
        if t is not None:
            manual_targets.append(t)
    in_block = [t for t in manual_targets if BLOCK_BASE <= t < BLOCK_BASE + BLOCK_LEN]
    check("V2 every in-span B/BL target falls inside [0x3F000000, 0x3F000674)",
          len(in_block) == len(manual_targets) and len(manual_targets) >= 5,
          "%d branch insns, %d in-block, targets=%s"
          % (len(manual_targets), len(in_block), ",".join("%08x" % t for t in in_block)))
    named = {0x3F00047C, 0x3F000634, 0x3F00064C}
    check("V2 named targets 0x3F00047C/0x3F000634/0x3F00064C are present (manual arithmetic)",
          named.issubset(set(manual_targets)),
          "named-missing=%s" % sorted(named - set(manual_targets)))
    check("V2 manual branch targets agree with capstone's (set equality)",
          set(manual_targets) == set(cap_targets),
          "manual=%d capstone=%d" % (len(set(manual_targets)), len(set(cap_targets))))

    # ---- V3 the decisive word-wise comparison -----------------------------------
    base = SRC_VA - APP_BASE
    exp_hi = struct.unpack("<56I", s[base + 0x80:base + 0x160])
    exp_lo = struct.unpack("<32I", s[base:base + 0x80])
    eq_hi = sum(1 for a, b in zip(data[32:88], exp_hi) if a == b)
    eq_lo = sum(1 for a, b in zip(data[0:32], exp_lo) if a == b)
    check("V3 DATA words 32..87 == slice [0x40E37C80,0x40E37D60): 56/56",
          eq_hi == 56, "%d/56" % eq_hi)
    check("V3 DATA words 0..31 vs slice [0x40E37C00,0x40E37C80): 0/32",
          eq_lo == 0, "%d/32" % eq_lo)
    verdict = ("MATCH" if eq_hi == 56 and eq_lo == 0 else
               "PARTIAL" if eq_hi > 0 else "MISMATCH")
    print("  VERDICT (V3): %s -- the 0x674-byte loader block IS RESIDENT; "
          "[0x3F000000,+0x80) is the IPC-mailbox overlay" % verdict if verdict == "MATCH"
          else "  VERDICT (V3): %s (%d/56)" % (verdict, eq_hi))
    check("V3 verdict is MATCH", verdict == "MATCH", verdict)

    # Negative controls.
    shifted = struct.unpack("<56I", s[base + 0x84:base + 0x164])
    eq_shift = sum(1 for a, b in zip(data[32:88], shifted) if a == b)
    check("V3 control: comparison shifted by one word is NOT a match",
          eq_shift != 56, "%d/56 at +4 shift" % eq_shift)
    exp_hi_be = struct.unpack(">56I", s[base + 0x80:base + 0x160])
    eq_be = sum(1 for a, b in zip(data[32:88], exp_hi_be) if a == b)
    check("V3 control: big-endian interpretation is NOT a match (LE pinned)",
          eq_be != 56, "%d/56 in BE" % eq_be)
    eq_cross = sum(1 for a, b in zip(data[32:88], exp_lo + exp_lo[:24]) if a == b)
    check("V3 control: resident words vs the source HEAD block are NOT a match",
          eq_cross != 56, "%d/56 vs head" % eq_cross)

    # Mutation sensitivity: stage a copy of the capture with one DATA word
    # flipped; the re-derived comparison must drop below 56/56.
    with tempfile.TemporaryDirectory(prefix="t266-") as td:
        staged = os.path.join(td, "mutated-capture.txt")
        lines = open(cap_path).read().splitlines()
        # DATA word 40 is bx lr: capture word 56 = line index 14, byte lane 0.
        # Flip its last hex byte token (word bytes are little-endian printed
        # in address order; flipping any byte changes the word).
        toks = lines[14].split()
        colon = next(i for i, t in enumerate(toks) if t.endswith(":"))
        toks[colon + 1] = "%02x" % (int(toks[colon + 1], 16) ^ 0xFF)
        lines[14] = " ".join(toks)
        open(staged, "w").write("\n".join(lines) + "\n")
        w_mut = load_capture_words(staged)
        check("V3 mutation: staged capture still parses to 104 words",
              len(w_mut) == 104, "")
        eq_mut = sum(1 for a, b in zip(w_mut[16:104][32:88], exp_hi) if a == b)
        check("V3 mutation: one flipped DATA word breaks the MATCH (55/56)",
              eq_mut == 55, "%d/56 after one-byte flip" % eq_mut)

    # ---- V4 prior art ------------------------------------------------------------
    head = data[:5]
    check("V4 captured head is 00000000 4950432d 0500000b 00000013 abcdef01",
          head == [0x00000000, 0x4950432D, 0x0500000B, 0x00000013, 0xABCDEF01],
          "head=%s" % ",".join("%08x" % x for x in head))
    t130 = open(os.path.join(ROOT, "research/disassembly/T-130-zimage-ipc-driver-routing.md")).read()
    check("V4 T-130 records [0xF1002004]==0x4950432d check, 0x80 memset, magic writes",
          ("[0xF1002004] == 0x4950432d" in t130 and "memsets 0x80 bytes" in t130
           and "0x4950432d` magic to `0xF1001004` and `0xF1000004`" in t130), "")
    t134 = open(os.path.join(ROOT, "research/disassembly/T-134-threadx-mailbox-alias.md")).read()
    check("V4 T-134 maps 0xF1000000..0xF100FFFF to PA 0x3F000000..0x3F00FFFF",
          ("0xF1000000..0xF100FFFF" in t134 and "PA `0x3F000000..0x3F00FFFF`" in t134), "")
    bridge = open(os.path.join(ROOT, "research/disassembly/linux-ipc-bridge.md")).read()
    check("V4 linux-ipc-bridge records 0xABCDEF01 as connect/handshake",
          "0xABCDEF01` — connect/handshake" in bridge, "")

    # ---- V5 the T-161-C3 record (re-derived from slice bytes) --------------------
    def va_word(va):
        off = va - APP_BASE
        return struct.unpack("<I", s[off:off + 4])[0]

    loader_expect = {
        0x400005F0: 0xE3A03000, 0x400005F4: 0xE59F11B0, 0x400005F8: 0xE59F21A4,
        0x400005FC: 0xE59FE1CC, 0x40000604: 0xE79E0003, 0x40000608: 0xE7830001,
        0x40000620: 0xE0602002, 0x40000634: 0xE59F3198, 0x40000638: 0xE0601002,
        0x4000063C: 0xE12FFF33,
    }
    bad = ["%#x:%08x!=%08x" % (va, va_word(va), exp) for va, exp in loader_expect.items()
           if va_word(va) != exp]
    check("V5 loader words at 0x400005F0..0x4000063C match T-161-C3 exactly",
          not bad and va_word(0x4000063C) == 0xE12FFF33, "mismatches=%s" % bad)
    check("V5 blx r3 at 0x4000063C (E12FFF33)", va_word(0x4000063C) == 0xE12FFF33, "")
    check("V5 literals: [0x400007D4]=0x00000B34, [0x400007AC]=0x3F000000, "
          "[0x400007A4]=0x3F000674, [0x400007D0]=0x40E37C00",
          (va_word(0x400007D4), va_word(0x400007AC), va_word(0x400007A4), va_word(0x400007D0))
          == (0x00000B34, 0x3F000000, 0x3F000674, 0x40E37C00),
          "%08x %08x %08x %08x" % (va_word(0x400007D4), va_word(0x400007AC),
                                   va_word(0x400007A4), va_word(0x400007D0)))

    # ---- V6 the committed check script (regression re-run only) ------------------
    proc = subprocess.run([sys.executable, "-I", "scripts/disassembly/t265_wordwise_recheck.py"],
                          cwd=ROOT, capture_output=True, text=True)
    check("V6 t265_wordwise_recheck.py re-runs 4/4 with rc 0",
          proc.returncode == 0 and "4/4 checks PASS" in proc.stdout,
          "rc=%d; tail=%s" % (proc.returncode, proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else proc.stderr.strip()[-120:]))
    # The script's own fail-closed / sensitivity behaviour is covered by the
    # V0 hash pin above and the V3 staged mutation of THIS test's comparison;
    # the committed script's assertions were additionally audited by hand
    # (see the T-266 report) rather than imported here.

    n = sum(1 for _, c, _ in RESULTS if c)
    print("T-266: %d/%d checks PASS" % (n, len(RESULTS)))
    return 0 if n == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
