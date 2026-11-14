#!/usr/bin/env python3
"""T-075 C1 framing: independent re-derivation (read-only, no execution).

Deliberately does NOT import t074_common. All ARM words are decoded from raw
little-endian bytes with hand-rolled field checks (movw/movt, LDR/STR imm12,
LDRB, ADD, MOV, BL) — bitfield decoding independent of the T-074 producer
walker. Capstone is used only to render a second opinion for the reader; the
assertions are on raw word values and offsets.

Claims tested:
  - ELF (libdualosipc) DualosIpc_ChannelSend builds magic 0xABCDEF11 at
    0x5740 (movw) / 0x5744 (movt); six-word order
    {magic, chan_id, len, tag, 0, ++seq}; payload memcpy to *(chan+0x58);
    0x18-byte descriptor send; reply semaphore wait (literal 40000, unit NOT
    asserted — see T-075 report).
  - APP FUN_4061A064 builds the identical descriptor (movw at 0x4061A0C4,
    movt at 0x4061A0DC) with the same order.
  - Mutant discipline with OUR OWN strict validator: wrong magic, byte-swapped
    magic, id/len swap, nonzero word 4, seq mismatch, truncation must all be
    REJECTED; the control frame must be ACCEPTED. A separate contract-violating
    frame (id=0x1000) is also rejected by the validator but — per C5 evidence —
    would still be *indexed* by the firmware (validator != firmware).

Inputs: lib from our temp rootfs (hash-gated), APP slice from firmware/extracted.
Exit 0 = all PASS.
"""
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = os.environ.get(
    "T075_TMP",
    "/private/var/folders/6v/54rg6r5n4x13cdxgll_fxvfh0000gn/T/opencode/ipc-t075",
)
LIB = os.path.join(TMP, "rootfs", "usr", "lib", "libdualosipc.so.1.0.0")
LIB_SHA = "27b3b5b993fd9c33e59b608b0b2f6279342d0da105b9a56372a112f146df7eaa"
APP = os.path.join(ROOT, "firmware", "extracted", "2.00", "main-app_0x8FE3D20-0x9E1C120.bin")
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000
MAGIC = 0xABCDEF11

fails = []


def check(ok, label, detail=""):
    print(("PASS  " if ok else "FAIL  ") + label + (" :: " + detail if detail else ""))
    if not ok:
        fails.append(label)
    return ok


# ---- raw ARM field helpers (hand-rolled, no shared code with T-074) ----

def movw_imm(w):
    if (w & 0x0FF00000) != 0x03000000:
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def movt_imm(w):
    if (w & 0x0FF00000) != 0x03400000:
        return None
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def movw_pair_value(w_lo, w_hi):
    lo = movw_imm(w_lo)
    hi = movt_imm(w_hi)
    if lo is None or hi is None:
        return None
    return (hi << 16) | lo


def is_ldr_imm(w):
    return (w & 0x0E000000) == 0x04000000 and (w & 0x01000000) != 0 and (w & 0x00200000) == 0 and (w & 0x00100000) != 0


def is_str_imm(w):
    return (w & 0x0E000000) == 0x04000000 and (w & 0x01000000) != 0 and (w & 0x00200000) == 0 and (w & 0x00100000) == 0


def is_ldrb_imm(w):
    return is_ldr_imm(w) and (w & 0x00400000) != 0


def rn_of(w):
    return (w >> 16) & 0xF


def rd_of(w):
    return (w >> 12) & 0xF


def off_of(w):
    up = (w >> 23) & 1
    imm = w & 0xFFF
    return imm if up else -imm


def bl_tgt(w, addr):
    if ((w >> 24) & 0xF) != 0xB or (w & 0x0E000000) != 0x0A000000:
        return None
    # top nibble check: BL/BLX-imm have bits 27-24 == 1011
    if (w >> 28) != 0xE:
        # condition field: allow any cond, bits 27-24 must be 1011
        if ((w >> 24) & 0xF) != 0xB:
            return None
    imm = w & 0xFFFFFF
    if imm & 0x800000:
        imm -= 0x1000000
    return addr + 8 + (imm << 2)


# ---- ELF: minimal section walker (independent of t074_common) ----

class ElfImg:
    def __init__(self, path, want_sha):
        with open(path, "rb") as f:
            self.b = f.read()
        assert hashlib.sha256(self.b).hexdigest() == want_sha, "FATAL hash " + path
        assert self.b[:4] == b"\x7fELF" and self.b[4] == 1 and self.b[5] == 1
        (self.et, self.mach, _v, self.entry, self.phoff, self.shoff, self.flags,
         _eh, self.phent, self.phnum, self.shent, self.shnum, self.shstrndx) = (
            struct.unpack_from("<HHIIIIIHHHHHH", self.b, 16))
        self.secs = []
        for i in range(self.shnum):
            name, typ, fl, addr, off, size, link, info, al, entsz = struct.unpack_from(
                "<IIIIIIIIII", self.b, self.shoff + i * self.shent)
            self.secs.append(dict(name=name, typ=typ, fl=fl, addr=addr, off=off,
                                  size=size, link=link, info=info, entsz=entsz))
        shstr = self.secs[self.shstrndx]
        tab = self.b[shstr["off"]:shstr["off"] + shstr["size"]]
        for s in self.secs:
            end = tab.find(b"\0", s["name"])
            s["nm"] = tab[s["name"]:end].decode("latin-1")

    def sec(self, nm):
        for s in self.secs:
            if s["nm"] == nm:
                return s
        return None

    def voff(self, va):
        for s in self.secs:
            if s["typ"] == 8:  # NOBITS
                continue
            if s["addr"] <= va < s["addr"] + s["size"]:
                return s["off"] + (va - s["addr"])
        raise ValueError("VA %s not in a file-backed section" % hex(va))

    def u32(self, va):
        return struct.unpack_from("<I", self.b, self.voff(va))[0]

    def bytes_at(self, va, n):
        o = self.voff(va)
        return self.b[o:o + n]


def plt_imports(elf):
    """Map PLT stub VA -> import name using .rel.plt + .plt decode."""
    # .rel.plt gives GOT VA -> dynsym index; .dynsym gives name.
    dynsym = elf.sec(".dynsym")
    strtab = elf.secs[dynsym["link"]]
    strb = elf.b[strtab["off"]:strtab["off"] + strtab["size"]]
    names = []
    for i in range(dynsym["size"] // 16):
        noff, _val, _sz, _info, _oth, _ndx = struct.unpack_from(
            "<IIIBBH", elf.b, dynsym["off"] + i * 16)
        end = strb.find(b"\0", noff)
        names.append(strb[noff:end].decode("latin-1"))
    relplt = elf.sec(".rel.plt")
    got2name = {}
    for i in range(relplt["size"] // 8):
        roff, rinfo = struct.unpack_from("<II", elf.b, relplt["off"] + i * 8)
        got2name[roff] = names[rinfo >> 8] if (rinfo >> 8) else None
    pltsec = elf.sec(".plt")
    words = struct.unpack_from("<%dI" % (pltsec["size"] // 4), elf.b, pltsec["off"])
    out = {}
    for k in range(len(words) - 2):
        w0, w1, w2 = words[k], words[k + 1], words[k + 2]
        if (w0 & 0xFFFFF000) != 0xE28FC000 or (w1 & 0xFFFFF000) != 0xE28CC000:
            continue
        if (w2 & 0x0FFF0000) != 0x05BC0000 or not (w2 & 0x00800000):
            continue
        def arm_imm(x):
            imm8, rot = x & 0xFF, ((x >> 8) & 0xF) * 2
            return (((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF) if rot else imm8
        va = pltsec["addr"] + k * 4
        got = va + 8 + arm_imm(w0 & 0xFFF) + arm_imm(w1 & 0xFFF) + (w2 & 0xFFF)
        if got in got2name and got2name[got]:
            out[va] = got2name[got]
    return out


class AppImg:
    def __init__(self, path):
        with open(path, "rb") as f:
            self.b = f.read()
        assert hashlib.sha256(self.b).hexdigest() == APP_SHA, "FATAL app hash"

    def u32(self, va):
        return struct.unpack_from("<I", self.b, va - BASE)[0]

    def bytes_at(self, va, n):
        return self.b[va - BASE:va - BASE + n]


# ---- OUR strict framing validator (contract, not firmware emulation) ----

def validate_frame(frame, expect_id=0, expect_len=0x18, expect_tag=None, expect_seq=None, last_seq=None):
    """Strict contract: 24 bytes; word0 magic; word1 in {0..7} (registered);
    word2 in [4, 0x200] (payload+header bound from sender); word3 != 0;
    word4 == 0; word5 == last_seq+1 if last_seq given. Returns (ok, reasons)."""
    reasons = []
    if len(frame) != 24:
        return False, ["size %d != 24" % len(frame)]
    w = struct.unpack("<6I", frame)
    if w[0] != MAGIC:
        reasons.append("word0=0x%08X want 0x%08X" % (w[0], MAGIC))
    if w[4] != 0:
        reasons.append("word4=0x%X want 0" % w[4])
    if not (0 <= w[1] <= 7):
        reasons.append("id=%d outside 0..7" % w[1])
    if not (4 <= w[2] <= 0x200):
        reasons.append("len=%d outside [4,0x200]" % w[2])
    if w[3] == 0:
        reasons.append("word3 zero (buffer address must be non-zero)")
    if expect_id is not None and w[1] != expect_id:
        reasons.append("id=%d want %d" % (w[1], expect_id))
    if expect_len is not None and w[2] != expect_len:
        reasons.append("len=0x%X want 0x%X" % (w[2], expect_len))
    if expect_tag is not None and w[3] != expect_tag:
        reasons.append("tag=0x%08X want 0x%08X" % (w[3], expect_tag))
    if expect_seq is not None and w[5] != expect_seq:
        reasons.append("seq=%d want %d" % (w[5], expect_seq))
    if last_seq is not None and w[5] != ((last_seq + 1) & 0xFFFFFFFF):
        reasons.append("seq=%d != last+1=%d" % (w[5], last_seq + 1))
    return (not reasons), reasons


def main():
    lib = ElfImg(LIB, LIB_SHA)
    app = AppImg(APP)
    plt = plt_imports(lib)
    print("lib PLT imports: %d" % len(plt))

    print("\n== ELF magic build (independent movw/movt decode) ==")
    w_lo, w_hi = lib.u32(0x5740), lib.u32(0x5744)
    check(movw_imm(w_lo) == 0xEF11 and movt_imm(w_hi) == 0xABCD,
          "0x5740=movw 0xEF11, 0x5744=movt 0xABCD", "%08X %08X" % (w_lo, w_hi))
    check(movw_pair_value(w_lo, w_hi) == MAGIC,
          "pair assembles 0xABCDEF11", "0x%08X" % (movw_pair_value(w_lo, w_hi) or 0))
    check(lib.u32(0x5748) == 0xE50B303C,
          "magic stored to descriptor word0 (str r3,[fp,#-0x3C])", "%08X" % lib.u32(0x5748))
    # No pooled literal word 0xABCDEF11 anywhere in the .so (independent scan
    # over all file-backed sections, aligned only).
    needle = struct.pack("<I", MAGIC)
    found = []
    for s in lib.secs:
        if s["typ"] == 8 or s["size"] == 0:
            continue
        blob = lib.b[s["off"]:s["off"] + s["size"]]
        i = blob.find(needle)
        while i >= 0:
            if i % 4 == 0:
                found.append(s["addr"] + i)
            i = blob.find(needle, i + 1)
    check(found == [], "0xABCDEF11 literal word absent from entire .so", str(found))

    print("\n== ELF six-word order (store destinations + source fields) ==")
    # descriptor base fp-0x3C; map each str [fp,#-off] to word index.
    # We assert the *store offsets* and the *source* encodings directly.
    def store_word_at(va):
        w = lib.u32(va)
        if not is_str_imm(w) or rn_of(w) != 11:
            return None
        off = off_of(w)
        table = {-0x3C: 0, -0x38: 1, -0x34: 2, -0x30: 3, -0x2C: 4, -0x28: 5}
        return table.get(off)
    # Scan the build region for stores to the descriptor.
    stores = {}
    for va in range(0x5748, 0x5778, 4):
        idx = store_word_at(va)
        if idx is not None:
            stores[idx] = va
    check(sorted(stores) == [0, 1, 2, 3, 5],
          "ELF explicit stores to words 0,1,2,3,5; word4 keeps zero", str(sorted(stores)))
    # word1: LDRB r3,[r3,#0x24] (E5D33024) then store
    w = lib.u32(0x5750)
    check(w == 0xE5D33024 and is_ldrb_imm(w) and (w & 0xFFF) == 0x24,
          "word1 source = LDRB chan+0x24 (channel id byte)", "%08X" % w)
    # word2: len argument saved at fp-0x48, reloaded with LDR [fp,#-0x48]
    check(lib.u32(0x5524) == 0xE50B2048, "arg2 saved at fp-0x48", "%08X" % lib.u32(0x5524))
    check(lib.u32(0x5764) == 0xE51B3048, "word2 source = LDR [fp,#-0x48] (len)", "%08X" % lib.u32(0x5764))
    # word3: LDR [r3,#0x50]
    check(lib.u32(0x5770) == 0xE5933050, "word3 source = LDR chan+0x50", "%08X" % lib.u32(0x5770))
    # word5: LDR chan+0x60 with post-increment (ldr/add/str at 0x56E4..0x56F0)
    check(lib.u32(0x56E4) == 0xE5933060 and lib.u32(0x56E8) == 0xE2832001 and lib.u32(0x56F0) == 0xE5832060,
          "seq = ++chan[0x60]", "%08X %08X %08X" % (lib.u32(0x56E4), lib.u32(0x56E8), lib.u32(0x56F0)))
    # zero-init: 6x {mov r2,#0; str r2,[r3]; add r3,#4} covering words 0..5
    seq = [lib.u32(va) for va in range(0x56F4, 0x5740, 4)]
    check(seq.count(0xE3A02000) == 6 and seq.count(0xE5832000) == 6 and seq.count(0xE2833004) == 6,
          "six zero stores clear words 0..5 (incl. word4)", "counts 6/6/6")

    print("\n== ELF payload + doorbell + semaphore ==")
    check(lib.u32(0x56B8) == 0xE5933058, "payload dst pointer = *(chan+0x58)", "%08X" % lib.u32(0x56B8))
    mall = [0x56C0, 0x56C4, 0x56C8, 0x56CC]
    bl = lib.u32(0x56CC)
    tgt = bl_tgt(bl, 0x56CC)
    check(plt.get(tgt) == "memcpy", "payload memcpy(*(chan+0x58),buf,len) @0x56CC", "tgt=%s -> %s" % (hex(tgt) if tgt else "None", plt.get(tgt)))
    check(plt.get(bl_tgt(lib.u32(0x57F8), 0x57F8)) == "DualOsTunnelClient_Send",
          "doorbell DualOsTunnelClient_Send @0x57F8", "")
    check(lib.u32(0x3094) == 0xE28330B0 and lib.u32(0x30A0) == 0xE3A02018
          and plt.get(bl_tgt(lib.u32(0x30A4), 0x30A4)) == "memcpy",
          "client send copies 0x18 (6 words) into obj+0xB0", "")
    sem_lo = lib.u32(0x59A0)
    check(movw_imm(sem_lo) == 0x9C40 and plt.get(bl_tgt(lib.u32(0x59B4), 0x59B4)) == "iAMW_Os_Semaphore2GetEx"
          and lib.u32(0x5998) == 0xE5933074,
          "reply wait on chan+0x74 with literal 40000 (0x9C40) — UNIT NOT ASSERTED",
          "movw @0x59A0=%08X" % sem_lo)

    print("\n== APP magic build (same independent decode) ==")
    a_lo, a_hi = app.u32(0x4061A0C4), app.u32(0x4061A0DC)
    check(movw_imm(a_lo) == 0xEF11 and movt_imm(a_hi) == 0xABCD,
          "APP 0x4061A0C4=movw 0xEF11, 0x4061A0DC=movt 0xABCD", "%08X %08X" % (a_lo, a_hi))
    check(movw_pair_value(a_lo, a_hi) == MAGIC, "APP pair == 0xABCDEF11", "")
    # Store words: sp+8..0x1C, all six written (word4 = mov ip,#0 at 0x4061A0E4)
    exp = {0x4061A0F0: 0xE58D2008, 0x4061A0F4: 0xE58D000C, 0x4061A0FC: 0xE58D8010,
           0x4061A100: 0xE58D1014, 0x4061A0EC: 0xE58DC018, 0x4061A0F8: 0xE58D301C}
    ok = all(app.u32(va) == w for va, w in exp.items())
    check(ok, "APP stores all six words at sp+8/+0xC/+0x10/+0x14/+0x18/+0x1C",
          str({hex(k): hex(app.u32(k)) for k in exp}))
    check(app.u32(0x4061A0E4) == 0xE3A0C000, "APP word4 source = mov ip,#0", "%08X" % app.u32(0x4061A0E4))
    check(app.u32(0x4061A120) == 0xE1A00007 and app.u32(0x4061A124) == 0xE28D1008,
          "APP tunnel send(chan[0x20], &desc)", "")

    print("\n== OUR validator: control frame + mutants (all mutants MUST fail) ==")
    control = struct.pack("<6I", MAGIC, 0, 0x18, 0x3F000000, 0, 7)
    ok, why = validate_frame(control, expect_id=0, expect_len=0x18, expect_tag=0x3F000000,
                             expect_seq=7, last_seq=6)
    check(ok, "CONTROL frame accepted", str(why))
    w = list(struct.unpack("<6I", control))
    muts = []
    m = list(w); m[0] = 0xABCDEF10; muts.append(("wrong magic 0xABCDEF10", struct.pack("<6I", *m)))
    m = list(w); m[0] = 0x11EFCDAB; muts.append(("byte-swapped magic 0x11EFCDAB", struct.pack("<6I", *m)))
    m = list(w); m[1], m[2] = m[2], m[1]; muts.append(("id/len swap (1<->2)", struct.pack("<6I", *m)))
    m = list(w); m[4] = 1; muts.append(("nonzero word4=1", struct.pack("<6I", *m)))
    m = list(w); m[5] = 6; muts.append(("seq mismatch (6, want 7)", struct.pack("<6I", *m)))
    muts.append(("truncated 20 bytes", control[:20]))
    muts.append(("oversized 28 bytes", control + b"\x00" * 4))
    m = list(w); m[3] = 0; muts.append(("zero word3", struct.pack("<6I", *m)))
    for label, fr in muts:
        ok2, why2 = validate_frame(fr, expect_id=0, expect_len=0x18,
                                   expect_tag=0x3F000000, expect_seq=7, last_seq=6)
        check(not ok2, "REJECTED: " + label, "; ".join(why2))
    # Validator is a contract, not the firmware: a frame violating the contract
    # on id (0x1000) is rejected here, but C5 evidence says the server indexes it.
    m = list(w); m[1] = 0x1000
    ok3, why3 = validate_frame(struct.pack("<6I", *m), expect_id=0, expect_len=0x18,
                               expect_tag=0x3F000000, expect_seq=7, last_seq=6)
    check(not ok3, "contract-violating id=0x1000 rejected BY VALIDATOR (firmware would index)", "; ".join(why3))

    print("\n== summary ==")
    if fails:
        print("FAILED %d check(s): %s" % (len(fails), ", ".join(fails)))
        return 1
    print("ALL CHECKS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
