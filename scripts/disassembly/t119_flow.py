"""T-119 read-only flow viewer for the official update path (UPD) and boot hooks (APP).

Usage (all read-only; no firmware is executed or written):

    python3 scripts/disassembly/t119_flow.py eng  0x4001831C 0x40018440
    python3 scripts/disassembly/t119_flow.py dis  app 0x4000EF80 0x4000F380
    python3 scripts/disassembly/t119_flow.py lit  0x40019310 0x40019530
    python3 scripts/disassembly/t119_flow.py callers 0x4001C840
    python3 scripts/disassembly/t119_flow.py stage-map
    python3 scripts/disassembly/t119_flow.py boot-map

Addresses are VAs under the PROVISIONAL mapping VA = 0x40000000 + file_offset.
`stage-map` and `boot-map` print the fixed evidence windows this task relies on.
"""

from __future__ import annotations

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import t119_lib as L  # noqa: E402

BASE = 0x40000000

# Fixed windows used by the report.  Ranges are end-exclusive.
WINDOWS = {
    "checksum": (0x4001831C, 0x40018420),
    "storage-check": (0x40018494, 0x40018680),
    "backup-stage": (0x400186E0, 0x4001883C),
    "fw-stages": (0x40018AE0, 0x40018B90),
    "worker": (0x400176CC, 0x40017B50),
    "res-loop": (0x4001973C, 0x40019750),
    "rawc-stage": (0x4001976C, 0x40019910),
    "rawc-handler": (0x4001C7A0, 0x4001C8B0),
    "dram-stage": (0x40019B8C, 0x40019DB4),
    "tail": (0x4001A04C, 0x4001A0D8),
}


def words(sl, start, end):
    blob = sl.read(start - BASE, end - start)
    return [struct.unpack_from("<I", blob, i)[0] for i in range(0, len(blob) - 3, 4)]


def cmd_eng(sl, start, end):
    for va, size, mnem, ops, text, comment in L.dis(sl, start, end):
        print("f=0x%05X  0x%08X  %-32s %s" % (va - BASE, va, text, comment))


def cmd_lit(sl, start, end):
    for va in range(start, end, 4):
        w = struct.unpack_from("<I", sl._blob(), va - BASE)[0]
        s = L.ascii_at(sl, w, 64) if 0x40080000 <= w < 0x40100000 else None
        print("0x%08X: 0x%08X %s" % (va, w, ('"%s"' % s) if s else ""))


def cmd_callers(sl, target):
    for va, kind, how in L.call_sites(sl, target):
        print("0x%08X %s %s" % (va, kind, how))


def cmd_stage_map(sl):
    """Print the engine's stage order anchors with the guard word at each anchor."""
    anchors = [
        ("entry / checksum length", 0x40018330),
        ("checksum helper slot", 0x4001833C),
        ("checksum pass guard", 0x40018400),
        ("checksum fail return 9", 0x40018418),
        ("first storage switch", 0x40018494),
        ("storageType mismatch log", 0x40018674),
        ("backup stage guard (obj+0x264)", 0x400186E0),
        ("checksum-repair guard (desc+8 b1)", 0x40018840),
        ("prepare/geometry op 0", 0x40018AB0),
        ("FW1 guard (obj+0x1C)", 0x40018AE8),
        ("FW1 worker", 0x40018B10),
        ("FW2 guard (obj+0x234)", 0x40018B40),
        ("FW2 worker", 0x40018B60),
        ("res files banner", 0x40018B84),
        ("disk image write", 0x40018DC0),
        ("disk image verify", 0x40018E14),
        ("rawC guard (obj+0x20)", 0x4001976C),
        ("rawC handler get", 0x400198C8),
        ("rawC verify gate (obj+0x22C)", 0x40019900),
        ("DRAM guard (obj+0x28)", 0x40019B8C),
        ("DRAM magic compare", 0x40019C50),
        ("DRAM program op 7", 0x40019CF0),
        ("DRAM verify gate", 0x40019D14),
        ("auto power off flag (obj+0x230)", 0x4001A04C),
        ("retry decrement", 0x4001A0CC),
    ]
    for label, va in anchors:
        w = struct.unpack_from("<I", sl._blob(), va - BASE)[0]
        dec = [r for r in L.dis(sl, va, va + 4)][0]
        print("0x%08X  0x%08X  %-30s  ; %s" % (va, w, dec[4], label))


def cmd_boot_map(sl):
    anchors = [
        ("APP hook table base literal", 0x4000F370),
        ("APP stage table literal", 0x4000F374),
        ("slot +4 load", 0x4000F070),
        ("slot +8 load (trampoline)", 0x4000EFEC),
        ("slot +0xC load (per stage)", 0x4000F244),
        ("slot +0xC load (final)", 0x4000F318),
        ("slot 0 load", 0x4000F568),
        ("stage copy dest 0x40000000+", 0x4000F1A0),
        ("reboot sentinel compare", 0x4000F340),
        ("reboot MMIO 0x1000003C", 0x4000F358),
    ]
    for label, va in anchors:
        w = struct.unpack_from("<I", sl._blob(), va - BASE)[0]
        dec = [r for r in L.dis(sl, va, va + 4)][0]
        print("0x%08X  0x%08X  %-30s  ; %s" % (va, w, dec[4], label))


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "eng":
        sl = L.open_slice("upd")
        start, end = int(argv[2], 0), int(argv[3], 0)
        cmd_eng(sl, start, end)
    elif cmd == "lit":
        sl = L.open_slice(argv[2] if argv[2] in ("upd", "app") else "upd")
        idx = 3 if argv[2] in ("upd", "app") else 2
        cmd_lit(sl, int(argv[idx], 0), int(argv[idx + 1], 0))
    elif cmd == "dis":
        sl = L.open_slice(argv[2])
        cmd_eng(sl, int(argv[3], 0), int(argv[4], 0))
    elif cmd == "callers":
        name = "upd"
        args = argv[2:]
        if args[0] in ("upd", "app"):
            name, args = args[0], args[1:]
        cmd_callers(L.open_slice(name), int(args[0], 0))
    elif cmd == "stage-map":
        cmd_stage_map(L.open_slice("upd"))
    elif cmd == "boot-map":
        cmd_boot_map(L.open_slice("app"))
    elif cmd == "window":
        sl = L.open_slice(argv[2])
        start, end = WINDOWS[argv[3]]
        cmd_eng(sl, start, end)
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
