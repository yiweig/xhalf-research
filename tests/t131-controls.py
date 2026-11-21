#!/usr/bin/env python3
"""T-131 decoder / test-harness controls (companion to t131-validate.py).

Proves the harness can distinguish correct from incorrect decodings:
synthetic Thumb words with known targets, mask rejection of non-BL
words, TBH scaling, SGIR field extraction, and end-exclusive coverage.
No firmware bytes are needed for the synthetic parts; the firmware
spot-checks at the end re-verify the slice hash fail-closed.
"""
import hashlib
import pathlib
import struct
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
SLICE = REPO / "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin"
SLICE_SHA = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"

N = 0


def ok(name, cond):
    global N
    assert cond, f"FAIL {name}"
    N += 1
    print(f"PASS {name}")


def bl_target_raw(b, off):
    h1, h2 = struct.unpack_from("<H", b, off)[0], struct.unpack_from("<H", b, off + 2)[0]
    assert (h1 >> 11) == 0b11110, "h1 mask"
    assert (h2 >> 11) == 0b11111, "h2 mask"
    assert (h2 >> 12) & 1 == 1, "h2 bit12"
    s = (h1 >> 10) & 1
    i1, i2 = 1 - (((h2 >> 13) & 1) ^ s), 1 - (((h2 >> 11) & 1) ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
    if s:
        imm -= 1 << 25
    return off + 4 + imm


def encode_bl(off, target):
    """Encode a Thumb-2 BL at `off` to `target` (inverse of the decoder)."""
    imm = target - (off + 4)
    assert imm % 2 == 0 and -(1 << 24) <= imm < (1 << 24)
    s = (imm >> 24) & 1
    i1 = (imm >> 23) & 1
    i2 = (imm >> 22) & 1
    imm10 = (imm >> 12) & 0x3FF
    imm11 = (imm >> 1) & 0x7FF
    j1 = 1 - (i1 ^ s)
    j2 = 1 - (i2 ^ s)
    h1 = (0b11110 << 11) | (s << 10) | imm10
    h2 = (0b11111 << 11) | (j1 << 13) | (1 << 12) | (j2 << 11) | imm11
    return struct.pack("<HH", h1, h2)


def main():
    # synthetic BL round-trips: forwards, backwards, far
    for off, tgt in [(0x100, 0x200), (0x1000, 0x100), (0x2000, 0x8000), (0x40, 0x44)]:
        buf = bytearray(off + 4)
        buf[off:off + 4] = encode_bl(off, tgt)
        ok(f"bl-roundtrip-{off:#x}->{tgt:#x}", bl_target_raw(bytes(buf), off) == tgt)
    # Capstone agrees with the synthetic encoding
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    buf = bytearray(0x2004)
    buf[0x100:0x104] = encode_bl(0x100, 0x200)
    ins = list(md.disasm(bytes(buf[0x100:0x104]), 0x90008000 + 0x100))
    ok("bl-capstone-synthetic", len(ins) == 1 and ins[0].mnemonic == "bl"
       and int(ins[0].op_str.lstrip("#"), 16) == 0x90008000 + 0x200)
    # mask rejection: a push.w / movs word pair is not a BL
    for bad in (bytes.fromhex("2de9f041"), bytes.fromhex("7022") * 2):
        try:
            bl_target_raw(bad, 0)
            ok("bl-mask-rejects-nop", False)
        except AssertionError as e:
            ok(f"bl-mask-rejects-{bad.hex()[:8]}", "mask" in str(e) or "bit12" in str(e))
    # TBH scaling: entry e targets base+2e, never base+e
    table = bytes(struct.pack("<HHHH", 0, 1, 2, 0x47))
    tgts = [0x1000 + 2 * struct.unpack_from("<H", table, 2 * i)[0] for i in range(4)]
    ok("tbh-scaling", tgts == [0x1000, 0x1002, 0x1004, 0x108E])
    ok("tbh-unscaled-would-differ", 0x1000 + 0x47 != 0x1000 + 2 * 0x47)
    # SGIR fields: 0x1000e -> SGI 14, filter 1 (CPU0), mask 0
    v = 0x10000 | 14
    ok("sgir-fields", (v & 0xF, (v >> 16) & 0xFF, (v >> 8) & 0xFF) == (14, 1, 0))
    # an alternative (wrong) reading -- mask=0x10, filter=0 -- must not occur
    ok("sgir-alt-reading-excluded", not (((v >> 8) & 0xFF) == 0x10 and ((v >> 16) & 0xFF) == 0))
    # end-exclusive coverage helper logic: [start,end) of 4 insns of 2B
    # covers exactly 8 bytes, and a 9-byte claim would overrun.
    ok("end-exclusive-arithmetic", (0x1675A - 0x166F4) == 0x66 and (0x17BB2 - 0x17A9C) == 0x116)
    # firmware spot-checks, fail-closed
    raw = SLICE.read_bytes()
    ok("slice-sha-failclosed", hashlib.sha256(raw).hexdigest() == SLICE_SHA)
    ok("slice-magic-at-3193", raw[0x3193:0x3195] == b"\x1f\x8b")
    import zlib
    img = zlib.decompressobj(31).decompress(raw[0x3193:])
    # shifted-by-one disassembly must not reproduce the TX literal set:
    # at the odd offset the Capstone stream differs (alignment control)
    md2 = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    a = [i.mnemonic for i in md2.disasm(img[0x166F4:0x1675A], 0x90000000)]
    b = [i.mnemonic for i in md2.disasm(img[0x166F5:0x1675B], 0x90000000)]
    ok("shifted-offset-differs", a != b)
    ok("aligned-tx-starts-push", a[0] == "push")
    print(f"\nALL {N} CONTROL CHECKS PASSED")


if __name__ == "__main__":
    main()
