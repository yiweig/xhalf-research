#!/usr/bin/env python3
"""T-040 bounded discovery: USB/service-related strings and direct literal references.

Read-only. Input: extracted 2.00 main-app slice (hash pinned below).
Mapping assumption: VA = 0x40000000 + slice_offset; original = 0x8FE3D20 + slice_offset.

Outputs:
  1. printable ASCII strings (len>=5) matching a USB/PTP/service keyword set
  2. every 4-aligned 32-bit word equal to (0x40000000 + string_offset), i.e. a
     candidate literal-pool pointer to that string (DETECTED only, not an xref)
  3. counts of likely instruction-bearing words for sanity (no ISA claim)

Exit 0 on success; nonzero on hash/size mismatch.
"""
import hashlib
import re
import struct
import sys

APP = "firmware/extracted/2.00/main-app_0x8FE3D20-0x9E1C120.bin"
SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
BASE = 0x40000000
ORIG = 0x8FE3D20

KEY = re.compile(
    rb"(?i)(usb|ptp|mtp|msc|scsi|mass.?storage|sidc|fuji|dfu|bootloader|"
    rb"firmware|update|recovery|download|vendor|interface|endpoint|"
    rb"bulk|control.?request|device.?desc|config.?desc|string.?desc|"
    rb"usbd|usbdev|host.?mode|connect|disconnect|vbus|otg|charger|"
    rb"uvc|webcam|tether|pc.?mode|card.?reader)"
)


def main() -> int:
    data = open(APP, "rb").read()
    h = hashlib.sha256(data).hexdigest()
    print(f"file={APP} size={len(data)} sha256={h}")
    if h != SHA:
        print("HASH MISMATCH", file=sys.stderr)
        return 2

    # Build VA -> little-endian word index for literal-pointer scan.
    words = {}
    for off in range(0, len(data) - 3, 4):
        words.setdefault(struct.unpack_from("<I", data, off)[0], []).append(off)

    hits = 0
    for m in re.finditer(rb"[\x20-\x7e]{5,}", data):
        s = m.group(0)
        if not KEY.search(s):
            continue
        off = m.start()
        va = BASE + off
        refs = words.get(va, [])
        hits += 1
        print(f"STR f=0x{off:07X} va=0x{va:08X} orig=0x{ORIG+off:08X} "
              f"len={len(s):3d} refs={len(refs)} :: {s[:160].decode('ascii')}")
        for r in refs[:8]:
            print(f"    LIT f=0x{r:07X} va=0x{BASE+r:08X} orig=0x{ORIG+r:08X}")
    print(f"#keyword_strings={hits}")

    # Sanity: count 'bl' words (cond=AL opcode=1011) and 'b' words. Not used as ISA proof.
    bl = 0
    b = 0
    for off in range(0, len(data) - 3, 4):
        w = struct.unpack_from("<I", data, off)[0]
        if (w >> 24) == 0xEB:
            bl += 1
        elif (w >> 24) == 0xEA:
            b += 1
    print(f"#word_eq_0xEBxxxxxx={bl} #word_eq_0xEAxxxxxx={b} (arm-mode AL BL/B encodings)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
