#!/usr/bin/env python3
"""T-093: locate and characterise occurrences of a 32-bit constant in APP/UPD.

For each occurrence: slice offset f, VA, 4-byte alignment, the 24 bytes before,
and whether an `ldr rX,[pc,#N]` reaching that word exists within the same
literal-pool window.

Read-only.
"""
import sys, struct, hashlib
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

IMGS = {
    "APP": ("firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin",
            "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"),
    "UPD": ("firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin",
            "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"),
}
BASE = 0x40000000


def load(name):
    p, h = IMGS[name]
    b = open(p, "rb").read()
    if hashlib.sha256(b).hexdigest() != h:
        sys.exit("hash mismatch " + name)
    return b


def main():
    name = sys.argv[1]
    val = int(sys.argv[2], 0)
    b = load(name)
    pat = struct.pack("<I", val)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    i = b.find(pat)
    n = 0
    while i >= 0 and n < 60:
        n += 1
        aligned = (i % 4 == 0)
        # find the nearest preceding `ldr rX,[pc,#imm]` within 4 KiB whose
        # computed target == BASE+i
        hits = []
        for back in range(4, 4096, 4):
            j = i - back
            if j < 0:
                break
            start = j
            w = b[start:start + 4]
            for ins in md.disasm(w, BASE + start):
                if (ins.mnemonic == "ldr" and "[pc," in ins.op_str
                        and ins.address + 8 + int(ins.op_str.split("#")[-1].rstrip("]"), 0)
                        == BASE + i):
                    hits.append(ins.address)
        print(f"{name} f=0x{i:06X} VA=0x{BASE+i:08X} aligned={aligned} "
              f"ctx={b[max(0,i-8):i].hex()} | {b[i:i+4].hex()} "
              f"ldr_sites={[hex(x) for x in hits[:6]]}")
        i = b.find(pat, i + 1)
    print(f"--- total shown {n} ---")


if __name__ == "__main__":
    main()
