#!/usr/bin/env python3
"""T-136 census: provenance, import/PLT census, and direct-reference scan for
the AMPFS mount-root strings in the extracted `AbilityWiFi` binary.

Fail-closed: refuses to run unless the SquashFS slice SHA-256 and the extracted
`AbilityWiFi` SHA-256 match the values recorded by the task/lead.

Run from the repository root:
    python3 scripts/disassembly/t136_census.py

Exit code 0 iff every assertion passes.  All addresses are image-local VAs
(file offset = VA - 0x10000).  Ranges are end-exclusive.
"""
import struct
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import t136_lib as L  # noqa: E402
from t125_elflib import (  # noqa: E402
    is_movw, is_movt, movw_imm, movt_imm, is_ldr_literal, ldr_literal_target,
)

EXPECTED_SLICE = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
EXPECTED_BIN = "d9770f5c8142a539f5c9f7311f09f871c76696335b570883d008816117219dbf"
EXPECTED_BIN_SIZE = 1718936

NETWORK = ("socket", "bind", "listen", "accept", "recv", "send", "sendto",
           "recvfrom", "connect", "select", "poll", "setsockopt", "shutdown",
           "getaddrinfo", "getprotobyname", "socketpair", "freeaddrinfo")
WRITE_CLASS = ("write", "fwrite", "fputc", "__fputc_unlocked", "open", "fopen",
               "fopen64", "creat", "unlink", "remove", "truncate", "ftruncate",
               "rename", "mkdir", "rmdir", "system", "popen")

MOUNT_STRINGS = {
    0x15023C: "/media/diskb/",
    0x15024C: "/media/diskc/DCIM",
    0x165154: "/media/diskh/%s",
    0x16628C: "/media/diskd/%s",
    0x1662B8: "/media/diskh/%s",
    0x1585A0: "/media/diskc/DCIM/test.txt",
    0x15ED04: "/media/diskc/DCIM/h264_test_%04d.h264",
    0x15ED74: "/media/diskc/DCIM/VS8000H264.avi",
}

_fail = []


def check(claim, cond, detail=""):
    tag = "PASS" if cond else "FAIL"
    print(f"[{tag}] {claim}" + (f"  ({detail})" if detail else ""))
    if not cond:
        _fail.append(claim)


def main():
    sh, bh = L.verify_inputs()
    print(f"slice   SHA-256 = {sh}")
    print(f"binary  SHA-256 = {bh}")

    im = L.Image()
    e = im.elf

    # ---------------------------------------------------------- provenance
    size = os.path.getsize(L.BINARY_PATH)
    check("T136-C1a slice hash matches", sh == EXPECTED_SLICE, sh)
    check("T136-C1b binary hash matches", bh == EXPECTED_BIN, bh)
    check("T136-C1c binary size is 1,718,936 B", size == EXPECTED_BIN_SIZE, str(size))
    check("T136-C1d ELF32 LSB EM_ARM ET_EXEC",
          e.e_type == 2 and e.e_machine == 40 and e.data[4] == 1,
          f"type={e.e_type} machine={e.e_machine}")
    # first PT_LOAD maps vaddr 0x10000 <-> file offset 0
    ph0 = struct.unpack_from("<IIIIIIII", e.data, e.phoff + 2 * e.phentsize)
    check("T136-C1e first PT_LOAD vaddr 0x10000 @ off 0",
          ph0[1] == 0 and ph0[2] == 0x10000,
          f"off={ph0[1]:#x} vaddr={ph0[2]:#x}")

    # ------------------------------------------------------------ PLT map
    check("T136-C2a PLT geometry (20-byte PLT0 + 12-byte entries)",
          im.plt_base == e.sec(".plt")["addr"] + 20,
          f"entries={len(im.import_names)}")
    check("T136-C2b exactly 218 dynamic imports",
          len(im.import_names) == 218, str(len(im.import_names)))

    print("\n-- network imports (symbol: BL sites) --")
    net_sites = 0
    for n in NETWORK:
        s = im.import_sites.get(n, [])
        net_sites += len(s)
        if s:
            print(f"   {n:16s} {len(s):3d}  " + " ".join(hex(x) for x in s))
    print(f"   total network BL sites = {net_sites}")
    check("T136-C2c a listening TCP server primitive set exists",
          all(len(im.import_sites.get(n, [])) >= 1
              for n in ("socket", "bind", "listen", "accept")))

    print("\n-- write-class imports (symbol: BL sites) --")
    wc_sites = 0
    for n in WRITE_CLASS:
        s = im.import_sites.get(n, [])
        wc_sites += len(s)
        if s:
            print(f"   {n:16s} {len(s):3d}")
    print(f"   total write-class BL sites = {wc_sites}")

    # ------------------------------------- direct reference scan (T-125 §8.3)
    # Independent raw-word decoders (not Capstone) for movw/movt/LDR-literal.
    words = im.words
    base = im.text_lo
    pairs = {}
    for k, w in enumerate(words):
        if not is_movw(w):
            continue
        rd = (w >> 12) & 0xF
        lo = movw_imm(w)
        for j in range(1, 7):
            if k + j >= len(words):
                break
            w2 = words[k + j]
            if is_movt(w2) and ((w2 >> 12) & 0xF) == rd:
                pairs.setdefault((movt_imm(w2) << 16) | lo, []).append(base + 4 * k)
                break
    ldr_lits = {}
    for k, w in enumerate(words):
        if not is_ldr_literal(w):
            continue
        _, tgt = ldr_literal_target(w, base + 4 * k)
        try:
            v = e.u32(tgt)
        except KeyError:
            continue
        ldr_lits.setdefault(v, []).append(base + 4 * k)

    # pointer-table entries in file-backed data sections
    raw = {}
    for secname in (".rodata", ".data.rel.ro", ".data"):
        s = e.sec(secname)
        for o in range(0, s["size"] - 3, 4):
            v = struct.unpack_from("<I", e.data, s["off"] + o)[0]
            raw.setdefault(v, []).append((secname, s["addr"] + o))

    print("\n-- direct references to mount-root strings --")
    for addr, name in MOUNT_STRINGS.items():
        got = e.cstr_at(addr, len(name) + 8)
        ok = got is not None and got.startswith(name.rstrip("\0"))
        print(f"   {name!r} @ {addr:#x}: pair={[hex(x) for x in pairs.get(addr, [])]} "
              f"ldrlit={[hex(x) for x in ldr_lits.get(addr, [])]} "
              f"rawdata={raw.get(addr, [])}")

    # The T-125 §8.3 negative is falsified by this exact pair.
    check("T136-C8a /media/diskb/ string bytes are present",
          e.cstr_at(0x15023C, 14) == "/media/diskb/")
    check("T136-C8b movw/movt 0x2E944/0x2E948 materialises 0x15023C",
          0x2E944 in pairs.get(0x15023C, []),
          f"pair sites={[hex(x) for x in pairs.get(0x15023C, [])]}")
    # raw words themselves (mojibake would be a decoding error)
    w1 = struct.unpack_from("<I", e.data, e.va_to_off(0x2E944))[0]
    w2 = struct.unpack_from("<I", e.data, e.va_to_off(0x2E948))[0]
    check("T136-C8c raw words are movw r3,#0x23c / movt r3,#0x15",
          is_movw(w1) and is_movt(w2) and movw_imm(w1) == 0x23C
          and movt_imm(w2) == 0x15,
          f"{w1:#010x} {w2:#010x}")
    # No LDR-literal and no pointer-table entry reference these strings.
    any_lit = any(ldr_lits.get(a) for a in MOUNT_STRINGS)
    any_raw = any(raw.get(a) for a in MOUNT_STRINGS)
    check("T136-C8d no LDR-literal references a mount string", not any_lit)
    check("T136-C8e no pointer-table entry references a mount string", not any_raw)

    print("\n== summary ==")
    if _fail:
        print(f"FAIL ({len(_fail)}): " + "; ".join(_fail))
        return 1
    print("PASS: all census assertions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
