#!/usr/bin/env python3
"""T-074 framing test with negative controls (mutants MUST fail).

1. Extract the descriptor layout mechanically from BOTH binaries:
     libdualosipc.so.1.0.0 : DualosIpc_ChannelSend  (0x5510)
     APP slice             : FUN_4061A064          (0x4061A064)
   by decoding the store instructions that write the 24-byte frame and
   walking each source register back to its producing instruction
   (movw/movt, mov, add, ldr/ldrb with the observed struct offsets).
2. Materialise one frame from each extracted layout with the same inputs and
   require the two frames to be byte-identical.
3. Run a contract validator over the frame and over six mutants; every mutant
   must be REJECTED.  A green validator on a mutant would mean the test does
   not test the claim.

The validator encodes the *claimed* protocol contract (magic first, channel
id, length, buffer-address tag, reserved zero, sequence).  It is NOT an
emulator: whether the firmware itself rejects a frame is answered by the
absence of bounds checks in t074_app.py (C5), not by this script.
"""
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import t074_common as C  # noqa: E402

BASE = 0x40000000
MAGIC_REQ = 0xABCDEF11
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"

fails = []


def check(ok, label, detail=""):
    print(("PASS  " if ok else "FAIL  ") + label + (" :: " + detail if detail else ""))
    if not ok:
        fails.append(label)
    return ok


def movw_imm(w):
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF) if (w & 0x0FF00000) == 0x03000000 else None


def movt_imm(w):
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF) if (w & 0x0FF00000) == 0x03400000 else None


def mov_imm(w):
    """(Rd, imm) for MOV Rd,#imm (rotated immediate), else None."""
    if (w & 0x0FE00000) != 0x03A00000:
        return None
    rd = (w >> 12) & 0xF
    imm8, rot = w & 0xFF, ((w >> 8) & 0xF) * 2
    val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return rd, val


def mov_reg(w):
    """(Rd, Rm) for MOV Rd,Rm (no shift), else None."""
    if (w & 0x0FF00000) != 0x01A00000:
        return None
    return (w >> 12) & 0xF, w & 0xF


def add_imm_same(w):
    """(Rd, Rm, imm) for ADD Rd,Rm,#imm with Rd==Rm, else None."""
    if (w & 0x0FE00000) != 0x02800000:
        return None
    rd, rn = (w >> 12) & 0xF, (w >> 16) & 0xF
    if rd != rn:
        return None
    imm8, rot = w & 0xFF, ((w >> 8) & 0xF) * 2
    val = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8
    return rd, rn, val


def mem_op(w):
    """(load?, Rn, Rt, imm12, byte) for LDR/STR immediate with P=1,W=0."""
    if (w & 0x0E000000) != 0x04000000:
        return None
    if not (w & 0x01000000) or (w & 0x00200000):
        return None
    load = bool(w & 0x00100000)
    up = (w >> 23) & 1
    imm = (w & 0xFFF) if up else -(w & 0xFFF)
    return load, (w >> 16) & 0xF, (w >> 12) & 0xF, imm, bool(w & 0x00400000)


class Ctx:
    def __init__(self, u32, lo, hi):
        self.u32 = u32
        self.lo, self.hi = lo, hi

    def word(self, va):
        return self.u32(va) if self.lo <= va < self.hi else None

    def producer(self, before, reg, depth=0):
        """Walk back from `before` to the instruction that last writes `reg`."""
        if depth > 6:
            return "unknown"
        for va in range(before - 4, self.lo - 4, -4):
            w = self.word(va)
            if w is None:
                break
            mr = mov_reg(w)
            if mr and mr[0] == reg:
                return self.producer(va, mr[1], depth + 1)
            ai = add_imm_same(w)
            if ai and ai[0] == reg:
                base = self.producer(va, reg, depth + 1)
                return base + "+%d" % ai[2] if base == "seq" else \
                       ("seq" if base == "seq" else base)
            mi = mov_imm(w)
            if mi and mi[0] == reg:
                return "magic" if mi[1] == MAGIC_REQ else \
                       ("zero" if mi[1] == 0 else "const_%X" % mi[1])
            mw = movw_imm(w)
            if mw is not None and ((w >> 12) & 0xF) == reg:
                mt = None
                for va2 in range(va + 4, min(va + 40, self.hi), 4):
                    m = movt_imm(self.word(va2))
                    if m is not None and ((self.word(va2) >> 12) & 0xF) == reg:
                        mt = m
                        break
                val = ((mt or 0) << 16) | mw
                return "magic" if val == MAGIC_REQ else \
                       ("zero" if val == 0 else "const_%X" % val)
            mo = mem_op(w)
            if mo and mo[2] == reg and mo[0]:
                load, rn, rt, off, byte = mo
                if rn == 15:                      # literal pool
                    base = ((va + 8) & ~3) + off
                    val = self.u32(base)
                    return "magic" if val == MAGIC_REQ else \
                           ("zero" if val == 0 else "const_%X" % val)
                if rn == 11 and off == -0x48:
                    return "len"
                a = abs(off)
                if off > 0 and a == 0x24:
                    return "chan_id"
                if off > 0 and a == 0x50:
                    return "tag"
                if off > 0 and a == 0x60:
                    return "seq"
                return "chanfield_%X" % a
        return "arg_r%d" % reg


def extract(ctx, base_slot, first_va, last_va, slot_reg, word_of):
    out = {}
    for va in range(first_va, last_va, 4):
        w = ctx.word(va)
        if w is None:
            continue
        mo = mem_op(w)
        if not mo or mo[0]:
            continue
        load, rn, rt, off, byte = mo
        if rn != slot_reg:
            continue
        try:
            idx = word_of(off)
        except KeyError:
            continue
        if idx is None:
            continue
        out[idx] = ctx.producer(va, rt)
    return out


# The two senders name the same slots differently:
#   lib : word[2] is loaded from the saved third argument [fp-0x48]  -> "len"
#   app : word[2] is r8, which holds the third argument (mov r8,r2)  -> "arg_r2"
# and both bump the sequence before storing it, so "seq" == "seq+1" in value.
NORMALISE = {"arg_r2": "len", "seq+1": "seq"}


def normalise(layout):
    return {k: NORMALISE.get(v, v) for k, v in layout.items()}


def materialise(layout, chan_id, length, tag, seq):
    vals = []
    for i in range(6):
        tag_ = layout.get(i, "zero")
        if tag_ == "magic":
            vals.append(MAGIC_REQ)
        elif tag_ == "zero":
            vals.append(0)
        elif tag_ == "chan_id":
            vals.append(chan_id)
        elif tag_ == "len":
            vals.append(length)
        elif tag_ == "tag":
            vals.append(tag)
        elif tag_ == "seq":
            vals.append(seq)
        elif tag_.startswith("seq+"):
            vals.append(seq + int(tag_.split("+")[1]))
        else:
            raise SystemExit("cannot materialise word[%d] from %r" % (i, tag_))
    return struct.pack("<6I", *vals)


def validate(frame, last_seq=None, registered=(0, 1), max_len=0x200):
    if len(frame) != 24:
        return False, ["size %d != 24" % len(frame)]
    w = struct.unpack("<6I", frame)
    r = []
    if w[0] != MAGIC_REQ:
        r.append("word0 0x%08X != 0x%08X" % (w[0], MAGIC_REQ))
    if w[4] != 0:
        r.append("word4 reserved = 0x%X, must be 0" % w[4])
    if w[1] not in registered:
        r.append("channel id %d not in %s" % (w[1], list(registered)))
    if not (5 <= w[2] <= max_len):
        r.append("length %d outside [5,0x%X]" % (w[2], max_len))
    if w[3] < 0x1000:
        r.append("word3 buffer-address tag implausible: 0x%X" % w[3])
    if last_seq is not None and w[5] != ((last_seq + 1) & 0xFFFFFFFF):
        r.append("sequence %d != last+1 (%d)" % (w[5], last_seq + 1))
    return (not r), r


def main():
    lib = C.Elf(C.LIB_PATH, C.LIB_SHA)
    with open(C.APP_PATH, "rb") as f:
        app_data = f.read()
    app_sha = hashlib.sha256(app_data).hexdigest()
    if app_sha != APP_SHA:
        sys.exit("FATAL app slice hash %s" % app_sha)

    def app_u32(va):
        return struct.unpack_from("<I", app_data, va - BASE)[0]

    libctx = Ctx(lib.u32, 0x5510, 0x5BF0)
    appctx = Ctx(app_u32, 0x4061A064, 0x4061A150)

    # lib: descriptor base fp-0x3C .. fp-0x24 ; stores are 'str rX,[fp,#-off]'
    def lib_word(off):
        table = {-0x3C: 0, -0x38: 1, -0x34: 2, -0x30: 3, -0x2C: 4, -0x28: 5}
        if off not in table:
            raise KeyError(off)
        return table[off]
    lw = extract(libctx, None, 0x5520, 0x5B90, 11, lib_word)

    # app: descriptor base sp+8 .. sp+0x20 ; stores are 'str rX,[sp,#off]'
    def app_word(off):
        table = {8: 0, 0xC: 1, 0x10: 2, 0x14: 3, 0x18: 4, 0x1C: 5}
        if off not in table:
            raise KeyError(off)
        return table[off]
    aw = extract(appctx, None, 0x4061A064, 0x4061A150, 13, app_word)

    print("\n== extracted layout: libdualosipc DualosIpc_ChannelSend ==")
    for i in range(6):
        print("  word[%d] <- %s" % (i, lw.get(i, "zero (not written)")))
    print("\n== extracted layout: APP FUN_4061A064 ==")
    for i in range(6):
        print("  word[%d] <- %s" % (i, aw.get(i, "zero (not written)")))

    check(sorted(lw) == [0, 1, 2, 3, 5],
          "lib writes words 0,1,2,3,5 and leaves word 4 zero",
          "raw=%s" % lw)
    check(sorted(aw) == [0, 1, 2, 3, 4, 5],
          "APP writes all six words (word 4 = literal zero)", "raw=%s" % aw)
    ln, an = normalise(lw), normalise(aw)
    check([ln.get(i, "zero") for i in range(6)] == [an.get(i, "zero") for i in range(6)],
          "both senders produce the same source order (after name normalisation)",
          "lib=%s app=%s" % ([ln.get(i, "zero") for i in range(6)],
                             [an.get(i, "zero") for i in range(6)]))
    check([ln.get(i, "zero") for i in range(6)] ==
          ["magic", "chan_id", "len", "tag", "zero", "seq"],
          "order == {magic, channel_id, len, tag, 0, seq}", "claimed C1 layout")

    print("\n== materialised frames (id=0, len=0x18, tag=0x3F000000, seq=7) ==")
    args = dict(chan_id=0, length=0x18, tag=0x3F000000, seq=7)
    fl, fa = materialise(ln, **args), materialise(an, **args)
    print("  lib: " + " ".join("%08X" % v for v in struct.unpack("<6I", fl)))
    print("  app: " + " ".join("%08X" % v for v in struct.unpack("<6I", fa)))
    check(fl == fa, "the two senders emit a byte-identical 24-byte frame")
    ok, why = validate(fl, last_seq=6)
    check(ok, "control frame accepted by the contract validator", str(why))

    print("\n== mutants (each MUST be rejected) ==")
    w = list(struct.unpack("<6I", fl))
    muts = []
    m = list(w); m[0] = 0xABCDEF10
    muts.append(("wrong magic 0xABCDEF10", struct.pack("<6I", *m)))
    m = list(w); m[0] = 0x11EFCDAB
    muts.append(("byte-swapped magic (endianness)", struct.pack("<6I", *m)))
    m = list(w); m[1], m[2] = m[2], m[1]
    muts.append(("words 1<->2 swapped (id/len order)", struct.pack("<6I", *m)))
    m = list(w); m[4] = 1
    muts.append(("reserved word4 != 0", struct.pack("<6I", *m)))
    m = list(w); m[5] = 2
    muts.append(("sequence not last+1", struct.pack("<6I", *m)))
    muts.append(("truncated frame (20 bytes)", fl[:20]))
    for label, frame in muts:
        ok, why = validate(frame, last_seq=6)
        check(not ok, "rejected: " + label, "; ".join(why))

    print("\n== contract-violating frame the *code* would still index ==")
    m = list(w); m[1] = 0x1000
    ok, why = validate(struct.pack("<6I", *m), last_seq=6)
    check(not ok, "channel id 0x1000 violates the contract", "; ".join(why))
    print("  NOTE: t074_app.py C5 shows the ThreadX server has no bound check on")
    print("  this field; this validator is a contract check, not an emulation.")

    print("\n== summary ==")
    if fails:
        print("FAILED %d check(s): %s" % (len(fails), ", ".join(fails)))
        return 1
    print("ALL CHECKS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
