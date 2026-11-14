#!/usr/bin/env python3
"""T-093: annotated A32 disassembly of the UPD slice.

Read-only. Usage: t093_udis.py <start_f> <end_f> [--lits]
Annotates every ldr rX,[pc,#imm] with target address and word value, and
string pointers. f = slice offset; VA = 0x40000000+f; container = f+0x200.
"""
import sys, struct, hashlib
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN

UPD = "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"
UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
BASE = 0x40000000
IMG = None


def load():
    global IMG
    b = open(UPD, "rb").read()
    h = hashlib.sha256(b).hexdigest()
    if h != UPD_SHA:
        sys.exit("UPD hash mismatch: " + h)
    IMG = b
    return b


def word(va):
    f = va - BASE
    if 0 <= f <= len(IMG) - 4:
        return struct.unpack_from("<I", IMG, f)[0]
    return None


def cstr(va):
    f = va - BASE
    if f < 0 or f >= len(IMG):
        return None
    e = IMG.find(b"\x00", f)
    if e < 0 or e - f > 120 or e - f < 2:
        return None
    s = IMG[f:e]
    if sum(32 <= c < 127 for c in s) / len(s) > 0.85:
        return s.decode("latin1")
    return None


def note_for(mnem, ops, addr):
    """Annotate ldr rX,[pc,#imm] with resolved target+value."""
    if mnem != "ldr" or "[pc," not in ops:
        return ""
    try:
        imm = int(ops.split("#")[-1].rstrip("]"), 0)
    except ValueError:
        return ""
    tgt = addr + 8 + imm
    v = word(tgt)
    if v is None:
        return f"   ; lit@{tgt:08X}=<out of slice>"
    extra = ""
    s = cstr(v)
    if s:
        extra = f' "{s}"'
    return f"   ; [0x{tgt:08X}]={v:#010x}{extra}"


def main():
    a = sys.argv[1:]
    if len(a) < 2:
        sys.exit(__doc__)
    start, end = int(a[0], 0), int(a[1], 0)
    b = load()
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    md.detail = False
    for i in md.disasm(b[start:end], BASE + start):
        note = note_for(i.mnemonic, i.op_str, i.address)
        print(f"{i.address:08X} f={i.address-BASE:06X}  {i.bytes.hex():>8}  {i.mnemonic:<8}{i.op_str}{note}")


if __name__ == "__main__":
    main()
