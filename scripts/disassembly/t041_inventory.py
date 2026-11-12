#!/usr/bin/env python3
"""T-041 package/stage inventory — deterministic, read-only.

Question: which boot-relevant stages/structures are *bytes in the supplied
artifacts*?  This script only reads files; it writes nothing.

Inputs (hashes verified here):
  firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin
  firmware/original/<ver>/FPUPDATE.DAT  (in place)

Outputs (stdout) sections:
  S0 hash/provenance
  S1 container header slots + known structure offsets
  S2 HDR1 / HDR2 field dump; HDR2 XOR-0x7A readability test
  S3 HDR3 name list
  S4 firstburn record
  S5 FAT16 volume A/B root + one level of subdirectories (bounded)
  S6 whole-file ARM A32 vector-table census (strict and loose)
  S7 boot/selection-relevant string census with exact offsets
Exit status 0 always unless an input hash mismatch (then 2).
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ORIG = ROOT / "firmware/original"
UPD = ROOT / "firmware/extracted/2.00/updater_0x000200-0x0A2C00.bin"

EXPECT = {
    "updater": "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976",
    "2.00": "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
    "1.01": "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d",
    "1.20": "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9",
    "1.30": "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b",
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def sec(t):
    print("\n" + "=" * 78 + f"\n{t}\n" + "=" * 78)


def main():
    fail = False
    sec("S0 provenance")
    upd = UPD.read_bytes()
    print(f"updater slice {UPD.relative_to(ROOT)} size={len(upd)} (0x{len(upd):X}) sha256={sha(upd)}")
    if sha(upd) != EXPECT["updater"]:
        fail = True
    data = {}
    for ver in ("1.01", "1.20", "1.30", "2.00"):
        p = ORIG / ver / "FPUPDATE.DAT"
        b = p.read_bytes()
        data[ver] = b
        h = sha(b)
        print(f"original {ver} size={len(b)} (0x{len(b):X}) sha256={h} match={h == EXPECT[ver]}")
        if h != EXPECT[ver]:
            fail = True
    if fail:
        print("HASH MISMATCH — aborting analysis")
        return 2
    d = data["2.00"]

    # cross-version identity of the frozen updater region
    print("\nfrozen region [0x200,0xA2C00) per version:")
    for ver, b in data.items():
        print(f"  {ver}: sha256={sha(b[0x200:0xA2C00])}")

    sec("S1 container header [0x000,0x200)")
    print(f"magic  = {d[0:16]!r}")
    names = {0x10: "content length", 0x14: "slot1", 0x18: "slot2", 0x1C: "slot3",
             0x20: "slot4", 0x24: "slot5", 0x28: "slot6", 0x1FC: "checksum word"}
    for off, nm in names.items():
        v = u32(d, off)
        print(f"  +0x{off:02X} {nm:14s} = 0x{v:08X} ({v})")
    for off in range(0x10, 0x2C, 4):
        t = u32(d, off)
        if 0 < t < len(d) - 16:
            print(f"    target 0x{t:X}: {d[t:t+16]!r}")

    sec("S2 HDR1 (0xA2C00) and HDR2 (0xA3C00)")
    h1 = d[0xA2C00:0xA3C00]
    h2 = d[0xA3C00:0xA3D20]
    print(f"HDR1 magic={h1[0:16]!r} u32 at +0x10={u32(h1,0x10)} +0x20={u32(h1,0x20)} +0x40=0x{u32(h1,0x40):08X}")
    print("HDR1 nonzero u32 fields:")
    for off in range(0, 0x1000, 4):
        v = u32(h1, off)
        if v:
            print(f"  +0x{off:03X} = 0x{v:08X} ({v})")
    print(f"\nHDR2 magic={h2[0:16]!r} u32 at +0x10={u32(h2,0x10)}")
    # hypothesis: 0x7A is XOR fill; test readability of the two 0x60-byte records
    for rec_off in (0x20, 0xA0):
        raw = h2[rec_off:rec_off + 0x60]
        dec = bytes(x ^ 0x7A for x in raw)
        printable = sum(1 for c in dec if 32 <= c < 127 or c == 0)
        print(f"\n  record @0xA3C{rec_off:02X} raw={raw[:16].hex()} xor7a={dec[:48]!r}")
        print(f"    xor7a printable/NUL {printable}/{len(dec)} ; ascii runs:")
        run = b""
        base = 0xA3C00 + rec_off
        for i, c in enumerate(dec):
            if 32 <= c < 127:
                run += bytes([c])
            else:
                if len(run) >= 4:
                    print(f"      @0x{base+i-len(run):X} {run.decode()!r}")
                run = b""
        if len(run) >= 4:
            print(f"      @0x{base+len(dec)-len(run):X} {run.decode()!r}")

    sec("S3 HDR3 name list (0x9E1C120)")
    h3 = 0x9E1C120
    print(f"magic={d[h3:h3+16]!r} count={u32(d,h3+0x10)}")
    cnt = u32(d, h3 + 0x10)
    for i in range(cnt):
        rec = d[h3 + 0x20 + i * 0x70:h3 + 0x20 + (i + 1) * 0x70]
        name = rec.split(b"\0", 1)[0]
        print(f"  [{i:2d}] +0x{h3+0x20+i*0x70:X} {name.decode('latin1')}")

    sec("S4 firstburn record (0x82A3D20)")
    fb = d[0x82A3D20:0x82A3DA0]
    print(repr(fb[:0x60]))
    print("nonzero words in [0x82A3D20,0x82C3D20):")
    base = 0x82A3D20
    nz = [o for o in range(0, 0x20000, 4) if d[base + o:base + o + 4] != b"\0\0\0\0"]
    print(f"  count={len(nz)} offsets={[hex(o) for o in nz]}")

    sec("S5 FAT16 volumes — root directory only (complete for the root area)")
    # NOTE: only the fixed root-directory area is listed here.  Sub-directory
    # enumeration requires FAT chain traversal and is deliberately out of scope
    # for this task; validated tree facts are in findings/confirmed.md item 9.
    def fat_root(vol_off):
        bpb = d[vol_off:vol_off + 512]
        bps = struct.unpack_from("<H", bpb, 11)[0]
        spc = bpb[13]
        resv = struct.unpack_from("<H", bpb, 14)[0]
        nfats = bpb[16]
        rootent = struct.unpack_from("<H", bpb, 17)[0]
        totsec = struct.unpack_from("<H", bpb, 19)[0] or struct.unpack_from("<I", bpb, 32)[0]
        fatsz = struct.unpack_from("<H", bpb, 22)[0]
        rootsec = (rootent * 32 + bps - 1) // bps
        root_off = vol_off + (resv + nfats * fatsz) * bps
        print(f"  vol@0x{vol_off:X} bps={bps} spc={spc} resv={resv} nfats={nfats} "
              f"rootent={rootent} totsec={totsec} fatsz={fatsz} root@0x{root_off:X}")
        out = []
        for e in range(rootent):
            ent = d[root_off + e * 32:root_off + e * 32 + 32]
            if ent[0] == 0:
                break
            if ent[0] == 0xE5:
                continue
            nm = ent[0:8].decode("latin1").rstrip() + "." + ent[8:11].decode("latin1").rstrip()
            attr = ent[11]
            size = struct.unpack_from("<I", ent, 28)[0]
            cl = struct.unpack_from("<H", ent, 26)[0]
            kind = "DIR" if attr & 0x10 else ("LFN" if attr == 0x0F else "FILE")
            if kind == "LFN":
                continue
            out.append((nm, kind, size, cl))
        return out

    for vo in (0xA3D20, 0x78A3D20):
        for nm, kind, size, cl in fat_root(vo):
            print(f"    {kind:4s} {nm:14s} size={size} cluster={cl}")

    sec("S6 strict A32 vector signature (7 B + 0xE24EE004), whole file")
    # A loose "7 consecutive B words" count is meaningless (code is dense with
    # branches).  The signature used here is the one both supplied images carry:
    # seven B words then the FIQ stub 0xE24EE004, with all seven relative
    # targets inside a 1 MiB forward window.  Authoritative run:
    # scripts/disassembly/t041_negatives.py N1.
    hits = []
    for off in range(0, len(d) - 32, 4):
        ws = struct.unpack_from("<8I", d, off)
        if ws[7] != 0xE24EE004:
            continue
        rel, ok = [], True
        for i in range(7):
            w = ws[i]
            if (w >> 28) == 0xF or ((w >> 25) & 7) != 5:
                ok = False
                break
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            rel.append(4 * i + 8 + imm * 4)
        if ok and all(0 <= r < 0x100000 for r in rel):
            hits.append((off, rel))
    print(f"hits: {len(hits)}")
    for off, rel in hits:
        print(f"  file 0x{off:X} relative targets {[hex(r) for r in rel]}")

    sec("S7 boot/selection-relevant string census (2.00, whole file)")
    terms = [b"sdboot", b"rsvfwr", b"spiBootCmd", b"BootInfo", b"Boot cfg", b"bootinfo",
             b"RAWCBOOT", b"NO_BOOT", b"DEF_FW", b"firmware.brn", b"FFSD_BRN", b"@cksum",
             b"can't recovery", b"backdoor", b"firstburn", b"burn", b"BURN", b"USB",
             b"usb", b"UART", b"uart", b"download", b"Download", b"strap", b"boot from",
             b"bootrom", b"BootROM", b"mask", b"eMMC", b"NAND", b"nand", b"SPI", b"spi",
             b"SDLDR", b"load image", b"Load image", b"jump", b"Jump", b"entry", b"Entry",
             b"SPCA6500", b"iCatch", b"ICATCH", b"MAIN-", b"Firmware"]
    for t in terms:
        offs = []
        i = d.find(t)
        while i != -1 and len(offs) < 12:
            offs.append(i)
            i = d.find(t, i + 1)
        if offs:
            inupd = sum(1 for o in offs if 0x200 <= o < 0xA2C00)
            print(f"  {t.decode('latin1'):18s} hits={len(offs):2d} (in updater slice: {inupd}) "
                  f"first offsets={[hex(o) for o in offs[:6]]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
