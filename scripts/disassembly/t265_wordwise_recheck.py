#!/usr/bin/env python3
"""T-265: the word-wise recheck of the T-264 capture (the external-review corrections).

Deterministic, read-only, slice-hash-pinned. Verifies, from the committed capture alone:
  C1  the zero count (28/88 zero; the runbook's '60/88 zero' inverted it);
  C2  words 32..87 decode as resident A32 (an SCTLR/TLBIALL/I+Z+C enable routine, then
      a record parser; branches target inside the 0x674-byte block);
  C3  the decisive word-wise comparison: capture words 32..87 vs the slice's T-161 source
      block at [0x40E37C80, 0x40E37D60) — pre-declared MATCH/PARTIAL/MISMATCH;
  C4  the head words 0..31 vs [0x40E37C00, 0x40E37C80) (the IPC-mailbox overlay).
Fails closed on the slice hash or a missing capture. --check prints the summary.
"""
import struct, sys, hashlib

SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
CAP = "research/captures/boundedread-stage3b-capture-2026-12-01.txt"
SRC_VA = 0x40E37C00          # the T-161 C3 copy source (VA = 0x40000000 + file offset)

def load_words(path):
    words = []
    for ln in open(path):
        bs = bytes(int(b, 16) for b in ln.split(":")[1].split())
        words.extend(struct.unpack("<4I", bs))
    return words

def main():
    s = open(SLICE, "rb").read()
    if hashlib.sha256(s).hexdigest() != SLICE_SHA:
        print("FAIL: slice hash mismatch"); return 1
    w = load_words(CAP)
    if len(w) != 104:
        print("FAIL: capture word count %d != 104" % len(w)); return 1
    data = w[16:104]
    res = []
    ok = lambda name, cond, detail="": (res.append((name, cond, detail)), cond)

    # C1 the zero count
    zeros = sum(1 for x in data if x == 0)
    ok("C1 zero count is 28/88 (the runbook inverted it)", zeros == 28, "%d/88 zero" % zeros)

    # C2 the resident A32 at words 32..87
    try:
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        code = b"".join(struct.pack("<I", x) for x in data[32:88])
        ins = list(md.disasm(code, 0x3F000080))
        first9 = [i.mnemonic for i in ins[:9]]
        expect9 = ["mrc", "mcr", "isb", "dsb", "orr", "orr", "mcr", "isb", "bx"]
        tgts_in = [int(i.op_str[1:], 0) for i in ins
                   if i.mnemonic in ("b", "bl", "bne", "beq", "blx", "blo")
                   and i.op_str.startswith("#")
                   and 0x3F000000 <= int(i.op_str[1:], 0) < 0x3F000674]
        ok("C2 words 32..87 decode as A32 (>=50 insns, the SCTLR/TLBIALL/I+Z+C sequence, in-block branches)",
           len(ins) >= 50 and first9 == expect9 and len(tgts_in) >= 5,
           "%d insns; first9=%s; %d in-block targets" % (len(ins), ",".join(first9), len(tgts_in)))
    except ImportError:
        ok("C2 capstone available", False, "capstone missing")

    # C3/C4 the word-wise comparison
    base = SRC_VA - 0x40000000
    exp_hi = struct.unpack("<56I", s[base + 0x80:base + 0x160])
    exp_lo = struct.unpack("<32I", s[base:base + 0x80])
    eq_hi = sum(1 for a, b in zip(data[32:88], exp_hi) if a == b)
    eq_lo = sum(1 for a, b in zip(data[0:32], exp_lo) if a == b)
    if eq_hi == 56:
        verdict = "MATCH: the 0x674-byte loader block IS RESIDENT at runtime; [0x3F000000,+0x80) is the IPC-mailbox overlay"
    elif eq_hi > 0:
        verdict = "PARTIAL: %d/56 words match" % eq_hi
    else:
        verdict = "MISMATCH: different resident code"
    ok("C3 words 32..87 == the slice source block (56/56)", eq_hi == 56, "%d/56" % eq_hi)
    ok("C4 the head 0..31 mismatches the source head (the mailbox overlay)", eq_lo == 0, "%d/32 match" % eq_lo)

    print("T-265 word-wise recheck of the T-264 capture")
    for name, cond, detail in res:
        print("  %s  %s  [%s]" % ("PASS" if cond else "FAIL", name, detail))
    print("  VERDICT: %s" % verdict)
    n = sum(1 for _, c, _ in res if c)
    print("T-265: %d/%d checks PASS" % (n, len(res)))
    return 0 if n == len(res) else 1

if __name__ == "__main__":
    sys.exit(main())
