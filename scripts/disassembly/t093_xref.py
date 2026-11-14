#!/usr/bin/env python3
"""T-093: mask-based direct-branch xref census (robust to linear-sweep desync).

Read-only. Usage: t093_xref.py <target_va> [...]

Scans every 4-byte-aligned word as an ARM B/BL/BLX and recomputes the target
with the ARMv7-A32 encoding (sign-extended imm24<<2 added to PC+8). This is a
*structural* census: it does not need a correct instruction stream and it is
not confused by literal pools. Blind spots: Thumb, computed/indirect targets,
and any code outside the two slices.
"""
import sys, hashlib

IMGS = {
    "UPD": ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
            "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
    "APP": ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
            "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
}
BASE = 0x40000000


def decode_branch(w, pc):
    """Return (kind, target) for an A32 A1 B/BL/BLX word, else None."""
    if (w & 0xFE000000) == 0xFA000000:              # BLX imm
        imm = w & 0x00FFFFFF
        if imm & 0x00800000:
            imm -= 0x01000000
        off = (imm << 2) + (((w >> 24) & 1) << 1)
        return "blx", (pc + 8 + off) & 0xFFFFFFFF
    if (w & 0x0E000000) == 0x0A000000:              # B / BL
        imm = w & 0x00FFFFFF
        if imm & 0x00800000:
            imm -= 0x01000000
        off = imm << 2
        kind = "bl" if (w >> 24) & 1 else "b"
        return kind, (pc + 8 + off) & 0xFFFFFFFF
    return None


def main():
    targets = {int(x, 0) for x in sys.argv[1:]}
    for name, (path, sha) in IMGS.items():
        b = open(path, "rb").read()
        assert hashlib.sha256(b).hexdigest() == sha, name
        n = len(b) // 4
        hits = {t: [] for t in targets}
        for k in range(n):
            w = int.from_bytes(b[4 * k:4 * k + 4], "little")
            pc = BASE + 4 * k
            r = decode_branch(w, pc)
            if r and r[1] in hits:
                hits[r[1]].append((pc, r[0]))
        for t in sorted(targets):
            print(f"{name} target=0x{t:08X}  ({len(hits[t])} direct branches)")
            for pc, kind in hits[t]:
                print(f"    {kind:<4} at 0x{pc:08X} (f=0x{pc-BASE:06X})")
        print()


if __name__ == "__main__":
    main()
