#!/usr/bin/env python3
"""T-033 independent primary-byte probe. Deterministic, read-only.

No imports from investigator scripts. A32LE decoding via Capstone.
VA base 0x40000000 is treated only as a working/link hypothesis.
Range convention: [start,end) in slice-relative bytes f; orig = f + slice_base.
"""
import sys, hashlib, struct, argparse
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

ART = {
    "upd": ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin", 0x200),
    "app": ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin", 0x8FE3D20),
}
BASE = 0x40000000

md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
md.detail = True


def load(key):
    path, sbase = ART[key]
    with open(path, "rb") as fh:
        data = fh.read()
    return data, sbase, path


def show_range(key, off, n):
    data, sbase, _ = load(key)
    if off < 0 or off + n > len(data):
        raise SystemExit(f"range out of bounds: f={off:#x}+{n:#x} size={len(data):#x}")
    return data, sbase


def cmd_info(_a):
    for k, (path, sbase) in ART.items():
        data, _, _ = load(k)
        print(f"{k}: path={path} size={len(data)} ({len(data):#x}) sha256={hashlib.sha256(data).hexdigest()}")
        print(f"    orig=[{sbase:#x},{sbase+len(data):#x}) working VA=[{BASE:#x},{BASE+len(data):#x})")
    print(f"capstone={__import__('capstone').__version__} python={sys.version.split()[0]}")


def cmd_dump(a):
    data, sbase = show_range(a.art, a.off, a.n)
    chunk = data[a.off:a.off + a.n]
    for i in range(0, len(chunk) - (len(chunk) % 4), 4):
        w = struct.unpack_from("<I", chunk, i)[0]
        f = a.off + i
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk[i:i + 4])
        print(f"f={f:#08x} va={BASE+f:#010x} orig={sbase+f:#010x} word={w:#010x} le={chunk[i:i+4].hex()} ascii={asc!r}")


def cmd_dis(a):
    data, sbase = show_range(a.art, a.off, a.n)
    chunk = data[a.off:a.off + a.n]
    va = a.base + a.off
    for ins in md.disasm(chunk, va):
        f = ins.address - a.base
        raw = chunk[f - a.off:f - a.off + ins.size]
        print(f"f={f:#08x} va={ins.address:#010x} orig={sbase+f:#010x} "
              f"{raw.hex():<8} {ins.mnemonic:<8} {ins.op_str}")
    print(f"# decoded {sum(1 for _ in md.disasm(chunk, va))} insns over {len(chunk)} bytes")


def cmd_raw(a):
    data, sbase = show_range(a.art, a.off, a.n)
    chunk = data[a.off:a.off + a.n]
    print(f"bytes f=[{a.off:#x},{a.off+a.n:#x}) orig=[{sbase+a.off:#x},{sbase+a.off+a.n:#x})")
    print(chunk.hex())
    print("latin1:", "".join(chr(b) if 32 <= b < 127 else "." for b in chunk))


def cmd_str(a):
    data, sbase, _ = load(a.art)
    needle = a.text.encode()
    hits = []
    start = 0
    while True:
        i = data.find(needle, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
    print(f"{a.art}: {len(hits)} hit(s) for {a.text!r}")
    for f in hits[:40]:
        print(f"  f={f:#x} va={BASE+f:#x} orig={sbase+f:#x}")


def branch_target(ins):
    # Capstone gives absolute target for A32 b/bl when address is VA.
    try:
        ops = ins.operands
    except Exception:
        return None
    if not ops:
        return None
    op = ops[0]
    if op.type == 2:  # ARM_OP_IMM
        return op.imm
    return None


def cmd_blrefs(a):
    data, sbase, _ = load(a.art)
    lo, hi = a.lo, a.hi
    out = []
    for f in range(0, len(data) - 3, 4):
        w = struct.unpack_from("<I", data, f)[0]
        # BL: cond=1110, bits27..24=1011
        if (w >> 24) == 0xEB:
            off = w & 0xFFFFFF
            if off & 0x800000:
                off -= 0x1000000
            tgt = BASE + f + 8 + (off << 2)
            if lo <= tgt < hi:
                out.append((f, w, tgt))
        # BLX imm: cond=1111, bits27..25=101, bit24=H
        elif (w >> 25) == 0xFA:
            off = w & 0xFFFFFF
            if off & 0x800000:
                off -= 0x1000000
            h = (w >> 24) & 1
            tgt = BASE + f + 8 + (off << 2) + (h << 1)
            if lo <= tgt < hi:
                out.append((f, w, tgt))
    print(f"{a.art}: BL/BLX targets in [{lo:#x},{hi:#x}): {len(out)}")
    for f, w, tgt in out:
        print(f"  f={f:#x} va={BASE+f:#x} orig={sbase+f:#x} word={w:#010x} target_va={tgt:#x} target_f={tgt-BASE:#x}")


def cmd_ptrwords(a):
    data, sbase, _ = load(a.art)
    val = a.value
    hits = []
    for f in range(0, len(data) - 3):
        w = struct.unpack_from("<I", data, f)[0]
        if w == val:
            hits.append(f)
    print(f"{a.art}: {len(hits)} little-endian word(s) == {val:#x} (all byte offsets)")
    for f in hits[:60]:
        print(f"  f={f:#x} va={BASE+f:#x} orig={sbase+f:#x}")
    if len(hits) > 60:
        print(f"  ... {len(hits)-60} more")


def cmd_indirect(a):
    data, sbase, _ = load(a.art)
    counts = {}
    samples = {}
    for f in range(0, len(data) - 3, 4):
        w = struct.unpack_from("<I", data, f)[0]
        m = None
        # bx rM: cond 1110 0001 0010 1111 1111 1111 0001 rM
        if (w & 0x0FFFFFF0) == 0x012FFF10:
            m = "bx"
        # blx rM
        elif (w & 0x0FFFFFF0) == 0x012FFF30:
            m = "blx"
        # ldr pc,[...]: 1110 0101 1001 1111 ... (ldr pc, imm) / 0111 1001
        elif (w & 0x0E5F0000) == 0x041F0000 and ((w >> 12) & 0xF) == 0xF:
            m = "ldr_pc"
        # mov pc,rM: 1110 0001 1010 1111 0000 0000 0000 rM
        elif (w & 0x0FFFFFFF) == 0x01A0F000:
            m = "mov_pc"
        if m:
            counts[m] = counts.get(m, 0) + 1
            samples.setdefault(m, []).append((f, w))
    print(f"{a.art}: indirect-transfer word counts (naive aligned A32 masks; data included):")
    for k, v in sorted(counts.items()):
        print(f"  {k}: {v}")
        for f, w in samples[k][:12]:
            print(f"    f={f:#x} va={BASE+f:#x} orig={sbase+f:#x} word={w:#010x}")


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("info"); q.set_defaults(fn=cmd_info)
    q = sub.add_parser("dump"); q.add_argument("art", choices=ART); q.add_argument("off", type=lambda s: int(s, 0)); q.add_argument("n", type=lambda s: int(s, 0)); q.set_defaults(fn=cmd_dump)
    q = sub.add_parser("dis"); q.add_argument("art", choices=ART); q.add_argument("off", type=lambda s: int(s, 0)); q.add_argument("n", type=lambda s: int(s, 0)); q.add_argument("--base", type=lambda s: int(s, 0), default=BASE); q.set_defaults(fn=cmd_dis)
    q = sub.add_parser("raw"); q.add_argument("art", choices=ART); q.add_argument("off", type=lambda s: int(s, 0)); q.add_argument("n", type=lambda s: int(s, 0)); q.set_defaults(fn=cmd_raw)
    q = sub.add_parser("str"); q.add_argument("art", choices=ART); q.add_argument("text"); q.set_defaults(fn=cmd_str)
    q = sub.add_parser("blrefs"); q.add_argument("art", choices=ART); q.add_argument("lo", type=lambda s: int(s, 0)); q.add_argument("hi", type=lambda s: int(s, 0)); q.set_defaults(fn=cmd_blrefs)
    q = sub.add_parser("ptrwords"); q.add_argument("art", choices=ART); q.add_argument("value", type=lambda s: int(s, 0)); q.set_defaults(fn=cmd_ptrwords)
    q = sub.add_parser("indirect"); q.add_argument("art", choices=ART); q.set_defaults(fn=cmd_indirect)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
