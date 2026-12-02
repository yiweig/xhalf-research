#!/usr/bin/env python3
"""T-274: the cold-boot capture's word-wise comparison (the t265 method, T-274's range).

Deterministic, read-only, slice-hash-pinned. Two uses:
  --selftest                       the controls only (no live capture needed);
  <capture-file>                   the real comparison after the owner-gated round.

The round reads memory [0x3F000080, 0x3F0001E0) (src 0x3f000080, len 0x160 - 88 words,
skipping the mailbox-overlaid head and extending 0x80 B deeper into the 0x674 block
than the runbook's S35). The verdict is WORD-WISE against the APP slice's T-161 source
block at [0x40E37C80, 0x40E37DE0) - never a single sum or a zero count (the F91 lesson):

  MATCH     all 88 words equal  -> the block is written on every boot (a boot-stage
                                   writer; the two F95-named mechanisms are candidates);
  ZEROS     all 88 words zero   -> S35's residency was retention from an earlier session;
  MISMATCH  anything else       -> the per-word detail decides the reading (a finding).

Header checks (from the capture itself): the arg0 echo == 0x3f000080, RES_STATE == 1,
counter == 0x5A5A0003 (seed+3, the two-pop pattern), RES_COUNT == 88, RES_SUM == the
sum of the delivered words (a consistency cross-check, never the verdict), and RES_DESC
recorded with the T-261 mask applied ((w & 0xFFFF0033) == 0x3F000011; the static word
is 0x3F005415 - a different passing word is accepted and recorded).

Self-test controls: (1) the S35 real-capture control - S35's data words 32..87 (memory
[0x3F000080, 0x3F000160)) must equal the slice's [0x40E37C80, 0x40E37D60) 56/56 (the
T-266-validated MATCH), proving the parser + comparator on real bytes; (2) a synthetic
MATCH; (3) a synthetic ZEROS; (4) a synthetic one-word MISMATCH with the index named;
(5) the S35 control's mutation sensitivity (one flipped byte breaks the 56/56).
"""
import hashlib
import struct
import sys

SLICE = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SLICE_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
S35_CAP = "research/captures/boundedread-stage3b-capture-2026-12-01.txt"

ROUND_SRC_VA = 0x3F000080          # the round's src (memory)
ROUND_LEN_WORDS = 88               # 0x160 / 4
CMP_SLICE_VA = 0x40E37C80          # the slice comparison base (VA = 0x40000000 + off)
MASK = 0xFFFF0033                  # the T-261 descriptor mask
DESC_EXP = 0x3F000011              # the masked expectation
DESC_STATIC = 0x3F005415           # the builder's word, measured three times


def load_slice_words(va, n):
    s = open(SLICE, "rb").read()
    if hashlib.sha256(s).hexdigest() != SLICE_SHA:
        raise SystemExit("FAIL: slice hash mismatch")
    off = va - 0x40000000
    return list(struct.unpack("<%dI" % n, s[off:off + 4 * n]))


def load_words(path):
    words = []
    for ln in open(path):
        if ":" not in ln:
            continue
        bs = bytes(int(b, 16) for b in ln.split(":")[1].split())
        if len(bs) != 16:
            raise SystemExit("FAIL: capture line does not hold 16 bytes: %r" % ln[:40])
        words.extend(struct.unpack("<4I", bs))
    return words


def header_checks(w):
    """The capture's own header, word-indexed (OUT+0x00 .. OUT+0x40 = words 0..15)."""
    res = []

    def ok(name, cond, detail=""):
        res.append((name, cond, detail))
    ok("arg0 echo is the round's src 0x3f000080", w[2] == ROUND_SRC_VA, "%#010x" % w[2])
    ok("RES_STATE is 1", w[9] == 1, "%#010x" % w[9])
    ok("counter is 0x5A5A0003 (seed+3, the two-pop pattern)",
       w[8] == 0x5A5A0003, "%#010x" % w[8])
    ok("RES_COUNT is 88 delivered words", w[10] == ROUND_LEN_WORDS, "%d" % w[10])
    # the results area: +0x30 magic, +0x34 RES_ARG0, +0x38 RES_ARG1, +0x3C RES_DESC
    ok("RES_MAGIC is the READ magic", w[12] == 0x52454144, "%#010x" % w[12])
    ok("RES_ARG0 echoes the round's src", w[13] == ROUND_SRC_VA, "%#010x" % w[13])
    ok("RES_ARG1 echoes the round's len", w[14] == 0x160, "%#010x" % w[14])
    desc = w[15]
    passes = (desc & MASK) == DESC_EXP
    ok("RES_DESC passes the T-261 mask (recorded%s)"
       % ("" if desc == DESC_STATIC else "; NOT the static 0x3F005415 - record it"),
       passes, "%#010x" % desc)
    return res, desc


def compare(data, slice_words):
    """The word-wise verdict + per-word detail. Never a single sum."""
    eq = [i for i in range(ROUND_LEN_WORDS) if data[i] == slice_words[i]]
    z = [i for i in range(ROUND_LEN_WORDS) if data[i] == 0]
    if len(eq) == ROUND_LEN_WORDS:
        verdict = "MATCH"
    elif len(z) == ROUND_LEN_WORDS:
        verdict = "ZEROS"
    else:
        verdict = "MISMATCH"
    diff = [i for i in range(ROUND_LEN_WORDS) if data[i] != slice_words[i]]
    detail = ("%d/88 equal; %d/88 zero; %d/88 other-vs-slice"
              % (len(eq), len(z), ROUND_LEN_WORDS - len(eq) - len(z)))
    if diff:
        shown = ", ".join("w%d mem=%#010x slice=%#010x"
                          % (i, data[i], slice_words[i]) for i in diff[:6])
        detail += "; first diffs: " + shown + (" ..." if len(diff) > 6 else "")
    # the S35 overlap: words 0..55 are the memory S35 already measured as matching
    ov = sum(1 for i in range(56) if data[i] == slice_words[i])
    detail += "; S35-overlap words 0..55: %d/56 equal" % ov
    return verdict, detail


def selftest():
    fails = 0
    slice_full = load_slice_words(CMP_SLICE_VA, ROUND_LEN_WORDS)

    # (1) the S35 real-capture control: its data words 32..87 vs the slice's first 56
    w35 = load_words(S35_CAP)
    if len(w35) != 104:
        print("FAIL: S35 capture word count %d != 104" % len(w35)); return 1
    d35 = w35[16 + 32:104]                     # memory [0x3F000080, 0x3F000160)
    n_eq = sum(1 for i in range(56) if d35[i] == slice_full[i])
    print(("PASS" if n_eq == 56 else "FAIL"),
          "the S35 control: S35 words 32..87 equal the slice's [0x40E37C80, 0x40E37D60)"
          " 56/56 (the T-266-validated MATCH) [%d/56]" % n_eq)
    fails += n_eq != 56

    # (2) a synthetic MATCH
    v, _ = compare(slice_full, slice_full)
    print(("PASS" if v == "MATCH" else "FAIL"),
          "the synthetic MATCH control [%s]" % v)
    fails += v != "MATCH"

    # (3) a synthetic ZEROS
    v, _ = compare([0] * ROUND_LEN_WORDS, slice_full)
    print(("PASS" if v == "ZEROS" else "FAIL"),
          "the synthetic ZEROS control [%s]" % v)
    fails += v != "ZEROS"

    # (4) a synthetic one-word MISMATCH, the index named
    mut = list(slice_full)
    mut[77] ^= 1
    v, det = compare(mut, slice_full)
    named = "w77" in det
    print(("PASS" if (v == "MISMATCH" and named) else "FAIL"),
          "the synthetic MISMATCH control names the word [%s; %s]" % (v, det.split(";")[0]))
    fails += not (v == "MISMATCH" and named)

    # (5) the S35 control's mutation sensitivity
    d35m = list(d35)
    d35m[30] ^= 0xFF
    n_eqm = sum(1 for i in range(56) if d35m[i] == slice_full[i])
    print(("PASS" if n_eqm == 55 else "FAIL"),
          "the S35 control is mutation-sensitive (one flipped byte -> 55/56) [%d/56]" % n_eqm)
    fails += n_eqm != 55

    print("SELFTEST: %s (%d failures)" % ("PASS" if fails == 0 else "FAIL", fails))
    return 1 if fails else 0


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--selftest":
        return selftest()
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    w = load_words(sys.argv[1])
    if len(w) != 104:
        print("FAIL: capture word count %d != 104" % len(w))
        return 1
    hdr, desc = header_checks(w)
    data = w[16:104]
    # the RES_SUM consistency cross-check (never the verdict)
    res_sum = w[11]
    calc = sum(data) & 0xFFFFFFFF
    hdr.append(("RES_SUM equals the delivered words' sum (a cross-check, not the verdict)",
                res_sum == calc, "stored %#010x calc %#010x" % (res_sum, calc)))
    slice_full = load_slice_words(CMP_SLICE_VA, ROUND_LEN_WORDS)
    verdict, detail = compare(data, slice_full)
    print("T-274 cold-boot capture: %s" % sys.argv[1])
    print("RES_DESC %#010x (static %#010x)" % (desc, DESC_STATIC))
    for name, cond, d in hdr:
        tag = "PASS" if cond else "FAIL"
        note = (" [%s]" % d) if d else ""
        print("  %s  %s%s" % (tag, name, note))
    print("VERDICT: %s" % verdict)
    print("  %s" % detail)
    print("Interpretation: MATCH -> the block is written on every boot (a boot-stage"
          " writer; the two F95-named mechanisms are candidates). ZEROS -> S35's"
          " residency was retention. MISMATCH -> the per-word detail decides.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
