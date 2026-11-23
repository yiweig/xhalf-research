#!/usr/bin/env python3
"""T-202 — userspace census of the Linux rootfs for users of the /dev/icatmem window.

Deterministic, read-only static census over the approved, hash-pinned SquashFS
rootfs slice.  It answers one question: does any *held userspace* component use
the peer window that T-201 proved exists (`spca6500_amp_map[0]`: VA
0xA0000000 -> PA 0x40000000, length = icatmem; `/dev/icatmem` mmap remaps from
PA 0x40000000), and with what offset arithmetic?

Interfaces censused
  I1  the device path string  "/dev/icatmem"
  I2  the driver ioctl       0x8207          (A32/Thumb-2 MOVW immediate)
  I3  the wrapper symbol     ipcIcatmemMap   (defined / imported / called)
  I4  S2                     0x4138E5C4      (aligned A32 word; MOVW/MOVT pair)
  I5  S2 offset              0x0138E5C4      (aligned A32 word; MOVW/MOVT pair)
  I6  S2 peer VA             0xA138E5C4      (aligned A32 word; MOVW/MOVT pair)
  I7  base+offset arithmetic of the form  base + (peer_phys - 0x40000000)
      i.e. A32 `add rX, rY, #0xC0000000` / `sub rX, rY, #0x40000000`

Decompression (owner-approved 2026-11-22, scope recorded on XHF-359):
  input  firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin   (immutable,
         hash-pinned below; the script exits 2 on any mismatch)
  output the *temporary* tree <tmp>/t202-rootfs/rootfs only; it is deleted and
         rebuilt on each run unless --reuse is given.  Nothing is written under
         firmware/ and no tree content is ever committed.  No decompressed
         binary is executed: the script only reads bytes and decodes aligned
         instruction words with struct.

Every load-bearing fact below is an asserted raw 32-bit word, a field extracted
by mask, or integer arithmetic on those fields.  Positive controls prove that
each scanner fires on a known-present site (I1-I3, I4-pair decoder, I7, BL
decoder); a negative control proves that an absent constant is not invented.

Exit 0 = all assertions PASS, 1 = a check FAILED, 2 = input/tool failure.

Reproduce:
  python3 scripts/disassembly/t202_userspace_census.py
  python3 scripts/disassembly/t202_userspace_census.py --reuse      # keep tree
  python3 scripts/disassembly/t202_userspace_census.py --json
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

# ---------------------------------------------------------------------------
# Provenance pins
# ---------------------------------------------------------------------------
SLICE_PATH = "firmware/extracted/2.00/squashfs_0x86C3D20-0x8FD2820.bin"
SLICE_SHA256 = "8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113"
SLICE_SIZE = 9_497_344

# T-201 sealed facts this census re-verifies where it relies on them.
ICATMEM_PA_BASE = 0x40000000
S2 = 0x4138E5C4
S2_OFF = 0x0138E5C4
S2_PEER_VA = 0xA138E5C4

IOCTL_ICATMEM = 0x8207

EM_ARM = 40

CHECKS: list[dict] = []


def check(cid: str, desc: str, ok: bool, detail: str) -> bool:
    CHECKS.append({"id": cid, "desc": desc, "ok": bool(ok), "detail": detail})
    return ok


# ---------------------------------------------------------------------------
# ELF (ELF32, little-endian, ARM) parsing — no external tools
# ---------------------------------------------------------------------------
def elf_parse(d: bytes) -> dict | None:
    if d[:4] != b"\x7fELF" or d[4] != 1 or d[5] != 1:
        return None
    (e_type, e_machine, _ver, e_entry, e_phoff, e_shoff, _flags, _ehsize,
     _phentsize, _phnum, e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from(
        "<HHIIIIIHHHHHH", d, 16)
    if e_machine != EM_ARM:
        return None
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        f = struct.unpack_from("<IIIIIIIIII", d, off)
        secs.append(dict(zip(
            ["name", "typ", "flags", "addr", "off", "size", "link", "info",
             "align", "entsize"], f)))
    if e_shnum:
        shstr = secs[e_shstrndx]

        def str_at(base: int, idx: int) -> str:
            s = base + idx
            return d[s:d.index(b"\0", s)].decode("latin1")

        for s in secs:
            s["sname"] = str_at(shstr["off"], s["name"])
    syms = []
    for s in secs:
        if s["typ"] in (2, 11):  # SYMTAB / DYNSYM
            st = secs[s["link"]]
            for i in range(s["size"] // 16):
                nm, val, sz, info, _other, shndx = struct.unpack_from(
                    "<IIIBBH", d, s["off"] + i * 16)
                name = str_at(st["off"], nm)
                if name:
                    syms.append(dict(tab=s["sname"], idx=i, name=name, val=val,
                                     size=sz, bind=info >> 4, typ=info & 0xF,
                                     shndx=shndx))
    rels = []
    for s in secs:
        if s["typ"] == 9:  # SHT_REL
            st = secs[s["link"]]
            tgt = secs[s["info"]]
            strsec = secs[st["link"]]
            for i in range(s["size"] // 8):
                r_off, r_info = struct.unpack_from("<II", d, s["off"] + i * 8)
                sym = r_info >> 8
                typ = r_info & 0xFF
                name = ""
                if sym:
                    nm = struct.unpack_from("<I", d, st["off"] + sym * 16)[0]
                    name = str_at(strsec["off"], nm)
                rels.append(dict(sec=s["sname"], tgt=tgt["sname"], off=r_off,
                                 sym=sym, name=name, typ=typ))
    return dict(sections=secs, syms=syms, relocs=rels, entry=e_entry, type=e_type)


def sec_by_name(elf: dict, name: str) -> dict | None:
    return next((s for s in elf["sections"] if s["sname"] == name), None)


def off_to_va(elf: dict, off: int) -> int | None:
    """Map a file offset to a link-time VA through the PT_LOAD/section layout."""
    for s in elf["sections"]:
        if s["typ"] in (1, 14, 15) and s["addr"] and \
                s["off"] <= off < s["off"] + s["size"]:
            return s["addr"] + (off - s["off"])
    return None


def va_to_off(elf: dict, va: int) -> int | None:
    for s in elf["sections"]:
        if s["typ"] in (1, 14, 15) and s["addr"] and \
                s["addr"] <= va < s["addr"] + s["size"]:
            return s["off"] + (va - s["addr"])
    return None


# ---------------------------------------------------------------------------
# Instruction decoders (A32 + Thumb-2)
# ---------------------------------------------------------------------------
def a32_movw(w: int) -> bool:
    return (w & 0x0FF00000) == 0x03000000


def a32_movt(w: int) -> bool:
    return (w & 0x0FF00000) == 0x03400000


def imm16_a32(w: int) -> int:
    return (((w >> 16) & 0xF) << 12) | (w & 0xFFF)


def arm_dp_imm(w: int) -> int:
    """ARM data-processing modified immediate: imm8 ROR (2*rot)."""
    v = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if not rot:
        return v
    return ((v >> rot) | (v << (32 - rot))) & 0xFFFFFFFF


def a32_reg(w: int) -> int:
    return (w >> 12) & 0xF


def bl_target(w: int, addr: int) -> int | None:
    """BL (cond != 0xF) or BLX(imm) target, mechanically from the word."""
    if (w & 0x0F000000) == 0x0B000000:
        imm = w & 0xFFFFFF
        if imm & 0x800000:
            imm -= 0x1000000
        return addr + 8 + (imm << 2)
    if (w & 0xFE000000) == 0xFA000000:
        imm = (w & 0xFFFFFF) | (((w >> 24) & 1) << 24)
        if imm & 0x1000000:
            imm -= 0x2000000
        return addr + 8 + (imm << 2)
    return None


def is_add_c0000000(w: int) -> bool:
    # ADD{S} Rd, Rn, #0xC0000000  (imm8=0xC0, rot=4 -> imm12=0x4C0? no: 0x103)
    return (w & 0x0FE00000) == 0x02800000 and (w & 0xFFF) == 0x103


def is_sub_40000000(w: int) -> bool:
    # SUB{S} Rd, Rn, #0x40000000  (imm8=0x01, rot=2 -> imm12=0x201)
    return (w & 0x0FE00000) == 0x02400000 and (w & 0xFFF) == 0x201


def movw_movt_pairs(d: bytes, want_low: int, want_highs: set[int]) -> list[tuple]:
    """A32 MOVW imm16=want_low followed within 40 bytes by MOVT (same Rd)."""
    out = []
    n = len(d)
    for i in range(0, n - 3, 4):
        w = struct.unpack_from("<I", d, i)[0]
        if not a32_movw(w) or imm16_a32(w) != want_low:
            continue
        rd = a32_reg(w)
        for j in range(i + 4, min(i + 40, n - 3), 4):
            w2 = struct.unpack_from("<I", d, j)[0]
            if a32_movt(w2) and a32_reg(w2) == rd and imm16_a32(w2) in want_highs:
                out.append((i, j, imm16_a32(w2)))
            if a32_movw(w2) and a32_reg(w2) == rd:
                break
    return out


def movw_sites(d: bytes, imm: int) -> list[int]:
    out = []
    for i in range(0, len(d) - 3, 4):
        w = struct.unpack_from("<I", d, i)[0]
        if a32_movw(w) and imm16_a32(w) == imm:
            out.append(i)
    return out


# ---------------------------------------------------------------------------
# PLT resolution: map an imported symbol to its stub address, mechanically
# ---------------------------------------------------------------------------
def plt_stub_map(d: bytes, elf: dict) -> tuple[dict[str, int], list[str]]:
    """Return {symbol: stub_va} by decoding each stub and matching its GOT slot
    against the .rel.plt r_offset list.  Returns (map, diagnostics)."""
    plt = sec_by_name(elf, ".plt")
    slots = [r for r in elf["relocs"] if r["sec"] == ".rel.plt"]
    diag: list[str] = []
    if not plt or not slots:
        return {}, diag
    out: dict[str, int] = {}
    n_entries = (plt["size"] - 20) // 12
    if n_entries != len(slots):
        diag.append(f".plt header/entry count mismatch: {n_entries} vs {len(slots)}")
    for i, rel in enumerate(slots):
        base = plt["off"] + 20 + 12 * i
        if base + 12 > plt["off"] + plt["size"]:
            break
        stub_va = plt["addr"] + 20 + 12 * i
        w0, w1, w2 = struct.unpack_from("<III", d, base)
        # add ip, pc, #<dp imm> ; add ip, ip, #<dp imm> ; ldr pc, [ip, #<plain imm12>]!
        if (w0 & 0xFFFFF000) != 0xE28FC000 or (w1 & 0xFFFFF000) != 0xE28CC000 \
                or (w2 & 0xFFF0F000) != 0xE5B0F000 or ((w2 >> 16) & 0xF) != 12:
            diag.append(f"stub 0x{stub_va:x} not in expected form")
            continue
        got = stub_va + 8 + arm_dp_imm(w0) + arm_dp_imm(w1) + (w2 & 0xFFF)
        if got != rel["off"]:
            diag.append(f"stub slot mismatch at entry {i}: got 0x{got:x} != "
                        f"reloc 0x{rel['off']:x}")
        out[rel["name"]] = stub_va
    return out, diag


# ---------------------------------------------------------------------------
# Decompression (temp only)
# ---------------------------------------------------------------------------
def temp_root() -> str:
    return os.path.join(tempfile.gettempdir(), "t202-rootfs")


def decompress(slice_path: str, root: str) -> dict:
    tmpbase = os.path.realpath(tempfile.gettempdir())
    parent = os.path.realpath(os.path.dirname(root))
    if not parent.startswith(tmpbase) or os.path.basename(root) != "rootfs":
        raise SystemExit(f"refusing to clean non-temp path: {root}")
    shutil.rmtree(parent, ignore_errors=True)
    os.makedirs(parent, exist_ok=True)
    unsquashfs = shutil.which("unsquashfs")
    if not unsquashfs:
        raise SystemExit("FAIL: unsquashfs not found on PATH (exit 2)")
    ver = subprocess.run([unsquashfs, "-version"], capture_output=True,
                         text=True, timeout=60).stdout.splitlines()
    proc = subprocess.run([unsquashfs, "-no-progress", "-d", root, slice_path],
                          capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        raise SystemExit(f"FAIL: unsquashfs exit {proc.returncode}: "
                         f"{proc.stderr.strip()[:400]} (exit 2)")
    stats = {}
    for line in proc.stdout.splitlines():
        parts = line.split()
        if line.startswith("created ") and len(parts) == 3 and parts[1].isdigit():
            stats[parts[2]] = int(parts[1])
    return {"tool": ver[0] if ver else "unsquashfs", "stats": stats,
            "stdout_tail": proc.stdout.strip().splitlines()[-3:]}


def tree_summary(root: str) -> dict:
    n_files = n_dirs = n_links = 0
    total = 0
    for dp, dns, fns in os.walk(root):
        for dn in dns:
            p = os.path.join(dp, dn)
            if os.path.islink(p):
                n_links += 1     # os.walk lists dir symlinks but does not descend
            else:
                n_dirs += 1
        for f in fns:
            p = os.path.join(dp, f)
            if os.path.islink(p):
                n_links += 1
            else:
                n_files += 1
                try:
                    total += os.path.getsize(p)
                except OSError:
                    pass
    return {"files": n_files, "dirs": n_dirs, "symlinks": n_links,
            "bytes": total}


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv: list[str]) -> int:
    reuse = "--reuse" in argv
    as_json = "--json" in argv
    root_override = None
    if "--root" in argv:
        root_override = argv[argv.index("--root") + 1]

    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.dirname(os.path.dirname(here))
    slice_path = os.path.join(repo, SLICE_PATH)

    # --- P0 provenance -----------------------------------------------------
    if not os.path.isfile(slice_path):
        print(f"FAIL: slice missing: {slice_path}")
        return 2
    h = hashlib.sha256()
    with open(slice_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    digest = h.hexdigest()
    size = os.path.getsize(slice_path)
    ok = digest == SLICE_SHA256 and size == SLICE_SIZE
    check("T202-P0", "SquashFS slice hash+size match the pinned record", ok,
          f"{digest} / {size} B")
    if not ok:
        print(f"FAIL: slice hash mismatch: {digest} != {SLICE_SHA256}")
        return 2

    # --- P1 decompression --------------------------------------------------
    root = root_override or os.path.join(temp_root(), "rootfs")
    if reuse and os.path.isdir(root):
        dstat = {"tool": "reused existing tree", "stats": tree_summary(root),
                 "stdout_tail": []}
    else:
        dstat = decompress(slice_path, root)
    summ = tree_summary(root)
    check("T202-P1", "rootfs decompressed into the temp dir", summ["files"] > 500,
          f"{dstat['tool']}; unsquashfs counters {dstat['stats']}; "
          f"walk {summ}")

    # --- walk --------------------------------------------------------------
    files: list[tuple[str, bytes]] = []
    elfs: dict[str, dict] = {}
    for dp, _dns, fns in os.walk(root):
        for f in sorted(fns):
            p = os.path.join(dp, f)
            if os.path.islink(p):
                continue
            rel = os.path.relpath(p, root)
            try:
                d = open(p, "rb").read()
            except OSError:
                continue
            files.append((rel, d))
            e = elf_parse(d)
            if e:
                elfs[rel] = e

    # --- I1: device path string -------------------------------------------
    i1 = sorted(rel for rel, d in files if b"/dev/icatmem" in d)
    check("T202-C1", "I1 /dev/icatmem string: exactly the wrapper library",
          i1 == ["lib/libipc_core.so"], f"hits={i1}")
    # The bare token also occurs in the three importers' .dynstr as part of the
    # exported symbol name.  Attribute every non-wrapper occurrence to that name.
    residual = {}
    for rel, d in files:
        if rel == "lib/libipc_core.so":
            continue
        if b"icatmem" not in d:
            continue
        stripped = d.replace(b"ipcIcatmemMap", b"")
        if b"icatmem" in stripped:
            residual[rel] = [i for i in range(len(stripped))
                             if stripped.startswith(b"icatmem", i)][:5]
    check("T202-C1b", "every non-wrapper 'icatmem' occurrence is the symbol name "
          "'ipcIcatmemMap' (no other reference)", not residual,
          f"unattributed={residual}")

    # --- I2: ioctl 0x8207 --------------------------------------------------
    i2 = []
    for rel, d in files:
        for off in movw_sites(d, IOCTL_ICATMEM):
            i2.append((rel, off))
    i2_wrap = [(r, o) for r, o in i2 if r == "lib/libipc_core.so"]
    check("T202-C2", "I2 ioctl 0x8207 (MOVW imm16) present in the wrapper",
          i2_wrap == [("lib/libipc_core.so", 0x14E8)], f"sites={i2}")

    # --- I3: ipcIcatmemMap ------------------------------------------------
    defines = {}
    imports = {}
    for rel, e in elfs.items():
        for s in e["syms"]:
            if s["name"] != "ipcIcatmemMap":
                continue
            if s["shndx"] != 0:
                defines[rel] = s
            elif s["tab"] == ".dynsym":
                imports.setdefault(rel, []).append(s)
    ok_def = ("lib/libipc_core.so" in defines and
              defines["lib/libipc_core.so"]["val"] == 0x14A0 and
              defines["lib/libipc_core.so"]["size"] == 224)
    check("T202-C3", "I3 ipcIcatmemMap defined in libipc_core.so at 0x14A0 "
          "(size 224)", ok_def,
          f"defines={ {k: hex(v['val']) for k, v in defines.items()} }; "
          f"imports={sorted(imports)}")

    # --- I4: call sites of the ipcIcatmemMap stub -------------------------
    calls = {}
    diag_all = {}
    for rel in sorted(imports):
        d = dict(files)[rel]
        e = elfs[rel]
        stubmap, diag = plt_stub_map(d, e)
        diag_all[rel] = diag
        stub = stubmap.get("ipcIcatmemMap")
        if stub is None:
            calls[rel] = []
            continue
        text = sec_by_name(e, ".text")
        sites = []
        for i in range(0, text["size"] - 3, 4):
            w = struct.unpack_from("<I", d, text["off"] + i)[0]
            t = bl_target(w, text["addr"] + i)
            if t == stub:
                sites.append(text["addr"] + i)
        calls[rel] = sites
    expect_calls = {
        "usr/sbin/ampmount": [0x11F9C],
        "usr/sbin/ampfsd": [0x114A0],
        "usr/lib/libdualosipc.so.1.0.0": [0x1638],
    }
    check("T202-C4", "I4 BL/BLX call sites of the ipcIcatmemMap stub",
          calls == expect_calls, f"calls={ {k: [hex(x) for x in v] for k, v in calls.items()} }")
    check("T202-C4b", "PLT stubs decode to the expected GOT slots",
          all(not v for v in diag_all.values()), f"diagnostics={diag_all}")

    # --- C5: the wrapper body: ioctl + read-only mmap ---------------------
    w = dict(files)["lib/libipc_core.so"]
    body = {
        "movw_r1_8207": struct.unpack_from("<I", w, 0x14E8)[0],
        "mov_r2_1_prot_read": struct.unpack_from("<I", w, 0x1524)[0],
        "stm_sp_r5_r6": struct.unpack_from("<I", w, 0x1528)[0],
        "mov_r0_40000000": struct.unpack_from("<I", w, 0x152C)[0],
        "mov_r3_r2_flags": struct.unpack_from("<I", w, 0x1530)[0],
        "bl_mmap_site": struct.unpack_from("<I", w, 0x1534)[0],
    }
    ok = (body["movw_r1_8207"] == 0xE3081207 and
          body["mov_r2_1_prot_read"] == 0xE3A02001 and
          body["stm_sp_r5_r6"] == 0xE88D0060 and
          body["mov_r0_40000000"] == 0xE3A00101 and
          body["mov_r3_r2_flags"] == 0xE1A03002 and
          body["bl_mmap_site"] == 0xEBFFFCEB)
    check("T202-C5", "wrapper maps with PROT_READ(1)|MAP_SHARED(1) at hint "
          "0x40000000 after ioctl 0x8207 returns the length", ok,
          f"words={ {k: format(v, '08x') for k, v in body.items()} }")

    # --- C5b: the sibling sharemem mapping is writable (contrast control) --
    # ipcSharememMap 0x183C: movw r1,#0x820A ; mov r2,#3 (RW) ; mov r0,=0x7FC00000
    # ; mov r3,#1 (MAP_SHARED).  The RO choice for icatmem is therefore a
    # deliberate per-window decision, not a wrapper-wide property.
    share = {
        "movw_r1_820a": struct.unpack_from("<I", w, 0x1884)[0],
        "mov_r2_3_rw": struct.unpack_from("<I", w, 0x18C4)[0],
        "mov_r0_pool": struct.unpack_from("<I", w, 0x18C0)[0],
        "mov_r3_1": struct.unpack_from("<I", w, 0x18CC)[0],
        "hint_literal": struct.unpack_from("<I", w, 0x1918)[0],
    }
    check("T202-C5b", "sibling ipcSharememMap maps PROT_READ|PROT_WRITE at "
          "0x7FC00000 (per-window contrast)",
          share["movw_r1_820a"] == 0xE308120A and
          share["mov_r2_3_rw"] == 0xE3A02003 and
          share["mov_r3_1"] == 0xE3A03001 and
          share["hint_literal"] == 0x7FC00000,
          f"words={ {k: format(v, '08x') for k, v in share.items()} }")

    # --- C6: S2 constants --------------------------------------------------
    word_hits = {hex(v): [] for v in (S2, S2_OFF, S2_PEER_VA)}
    for rel, d in files:
        for v in (S2, S2_OFF, S2_PEER_VA):
            needle = struct.pack("<I", v)
            i = d.find(needle)
            while i >= 0:
                if i % 4 == 0:
                    word_hits[hex(v)].append((rel, i))
                i = d.find(needle, i + 1)
    pair_hits = []
    for rel, d in files:
        for pair in movw_movt_pairs(d, 0xE5C4, {0x0138, 0x4138, 0xA138}):
            pair_hits.append((rel, pair))
    total_const = sum(len(v) for v in word_hits.values()) + len(pair_hits)
    check("T202-C6", "I4/I5/I6 S2 constants absent (aligned words and "
          "MOVW/MOVT pairs) in the whole tree",
          total_const == 0,
          f"word_hits={ {k: v for k, v in word_hits.items() if v} }; "
          f"pair_hits={pair_hits}")

    # --- C7: base + (peer_phys - 0x40000000) forms ------------------------
    # Tree-wide A32 `add rX, rY, #0xC0000000` / `sub rX, rY, #0x40000000` is a
    # common idiom; the load-bearing check is the three-instruction form inside
    # the icatmem users, which uses the cached mapping base.
    phy_all = []
    for rel, d in files:
        for i in range(0, len(d) - 3, 4):
            wrd = struct.unpack_from("<I", d, i)[0]
            if (wrd >> 28) != 0xE:
                continue
            if is_add_c0000000(wrd) or is_sub_40000000(wrd):
                phy_all.append((rel, i, wrd))
    idiom_sites = []
    ampfsd = dict(files)["usr/sbin/ampfsd"]
    libd = dict(files)["usr/lib/libdualosipc.so.1.0.0"]
    ampm = dict(files)["usr/sbin/ampmount"]

    def rd(buf: bytes, va: int, base: int) -> int:
        return struct.unpack_from("<I", buf, va - base)[0]

    # Each entry: (file, load-word VA, add-site VA, combine-site VA,
    #              expected load/add/combine words, description)
    idioms = [
        ("usr/sbin/ampfsd", 0x128CC, 0x128D0, 0x128D8,
         (0xE592C454, 0xE2833103, 0xE08C3003), 0x10000,
         "ampFsd*: ldr ip,[ctx,#0x454] / add #0xC0000000 / add r3,ip,r3"),
        ("usr/sbin/ampfsd", 0x12EF0, 0x12EF8, 0x12EFC,
         (0xE5950454, 0xE2833103, 0xE0800003), 0x10000,
         "ampFsd*: ldr r0,[ctx,#0x454] / add #0xC0000000 / add r0,r0,r3"),
        ("usr/sbin/ampfsd", 0x1312C, 0x13134, 0x13138,
         (0xE5921454, 0xE2833103, 0xE0811003), 0x10000,
         "ampFsdWrite: ldr r1,[ctx,#0x454] / add #0xC0000000 / add r1,r1,r3"),
        ("usr/sbin/ampfsd", 0x1409C, 0x140F0, 0x140F8,
         (0xE5930454, 0xE2833103, 0xE0800003), 0x10000,
         "ampFsd*: ldr r0,[ctx,#0x454] / add #0xC0000000 / add r0,r0,r3"),
        ("usr/lib/libdualosipc.so.1.0.0", 0x1678, 0x167C, 0x1684,
         (0xE5933000, 0xE2833103, 0xE0823003), 0,
         "DualosTunnel_Phy2VirtMmap: ldr r3,[cached_base] / add #0xC0000000 "
         "/ add r3,r2,r3"),
        ("usr/sbin/ampmount", 0x12290, 0x12294, 0x12298,
         (0xE5956014, 0xE2832103, 0xE0866002), 0x10000,
         "ampmount: ldr r6,[ctx,#0x14] / add #0xC0000000 / add r6,r6,r2"),
    ]
    bufs = {"usr/sbin/ampfsd": ampfsd,
            "usr/lib/libdualosipc.so.1.0.0": libd,
            "usr/sbin/ampmount": ampm}
    for rel, lva, ava, cva, want, base, desc in idioms:
        got = (rd(bufs[rel], lva, base), rd(bufs[rel], ava, base),
               rd(bufs[rel], cva, base))
        if got == want:
            idiom_sites.append((rel, ava, desc))
    check("T202-C7", "I7 base+(peer_phys-0x40000000) idiom at all 6 sites in the "
          "three icatmem users", len(idiom_sites) == 6,
          f"idiom_sites={[(r, hex(a)) for r, a, _d in idiom_sites]}; "
          f"tree-wide ADD#0xC0000000/SUB#0x40000000 sites={len(phy_all)} "
          f"({sorted({r for r, _o, _w in phy_all})})")

    # --- C7b: ampFsdWrite consumes the translated pointer as a *read* source
    stubmap_fsd, _diag2 = plt_stub_map(ampfsd, elfs["usr/sbin/ampfsd"])
    ok_dir = (stubmap_fsd.get("write") == 0x10E40 and
              rd(ampfsd, 0x13128, 0x10000) == 0xE594300C and   # ldr r3,[r4,#0xc]
              rd(ampfsd, 0x13130, 0x10000) == 0xE5940004 and   # ldr r0,[r4,#4]
              rd(ampfsd, 0x1313C, 0x10000) == 0xE5942008 and   # ldr r2,[r4,#8]
              bl_target(rd(ampfsd, 0x13140, 0x10000), 0x13140) == 0x10E40)
    check("T202-C7b", "ampFsdWrite passes the translated pointer as the 2nd "
          "argument of write() (mapping read, not written)", ok_dir,
          f"write_stub={hex(stubmap_fsd.get('write') or 0)}; "
          f"argwords="
          f"{[format(rd(ampfsd, v, 0x10000), '08x') for v in (0x13128, 0x13130, 0x1313C)]}")

    # --- C11: cross-check the driver's prot argument (T-201 dependency) ----
    # The RO conclusion depends on remap_pfn_range receiving vma->vm_page_prot.
    # Decode the single call site in Thumb-2 (the kernel's instruction mode).
    zpath = os.path.join(repo, "firmware/extracted/2.00/zimage_0x82C3D20-0x84C0D90.bin")
    zsha = "877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118"
    isha = "d3e1cfb1fb3810fa386e1281b30df98f7cf21a404e2afb1c1e65bd4b7ac28a87"
    if not os.path.isfile(zpath):
        check("T202-C11", "kernel icatmem mmap call site (Thumb-2) passes "
              "vma->vm_page_prot", False, f"zImage missing: {zpath}")
    else:
        z = open(zpath, "rb").read()
        ok_z = hashlib.sha256(z).hexdigest() == zsha and len(z) == 2_084_976
        img = zlib.decompressobj(31).decompress(z[0x3193:])
        ok_i = hashlib.sha256(img).hexdigest() == isha and len(img) == 3_486_368
        site = 0x9001F898 - 0x90008000      # VA -> file offset (T-201 convention)
        want = [0x4608B513, 0xC90A6A42, 0x1A5B9200, 0x2280F44F, 0xFB0CF056]
        got = [struct.unpack_from("<I", img, site + 4 * k)[0] for k in range(5)]
        check("T202-C11", "kernel icatmem mmap call site (Thumb-2) passes "
              "vma->vm_page_prot",
              ok_z and ok_i and got == want,
              "Thumb-2 halves: push {r0,r1,r4,lr} / mov r0,r1 / ldr r2,[r0,#0x24] "
              "/ ldm r1,{r1,r3} / str r2,[sp] (prot = vma->vm_page_prot) / "
              "subs r3,r3,r1 / mov.w r2,#0x40000 (pfn) / bl remap_pfn_range"
              if got == want else f"words={[format(w, '08x') for w in got]}")

    # --- C8: mprotect is not imported by any application -------------------
    mp = []
    for rel, e in elfs.items():
        if any(s["name"] == "mprotect" and s["shndx"] == 0 for s in e["syms"]):
            mp.append(rel)
    check("T202-C9", "no application imports mprotect (no held upgrade of the "
          "read-only mapping)", all(r.startswith("lib/") for r in mp),
          f"importers={sorted(mp)}")

    # --- C9: kernel modules carry no icatmem reference ---------------------
    mods = sorted(rel for rel, d in files if rel.startswith("lib/modules/")
                  and b"icatmem" in d.lower())
    check("T202-C10", "rootfs kernel modules contain no 'icatmem' string", not mods,
          f"modules={mods}; module_count="
          f"{sum(1 for r in elfs if r.startswith('lib/modules/'))}")

    # --- controls ----------------------------------------------------------
    # MOVW/MOVT pair decoder control: libdualosipc 0x2044/0x2048 = 0xEF11/0xABCD
    wl = dict(files)["usr/lib/libdualosipc.so.1.0.0"]
    pairs = movw_movt_pairs(wl, 0xEF11, {0xABCD})
    check("T202-X1", "MOVW/MOVT pair decoder control (0xEF11/0xABCD)",
          (0x2044, 0x2048, 0xABCD) in pairs, f"pairs={[(hex(a), hex(b), hex(c)) for a, b, c in pairs]}")
    # BL decoder control
    check("T202-X2", "BL decoder control 0x114A0 -> 0x10EC4",
          bl_target(0xEBFFFE87, 0x114A0) == 0x10EC4, "EBFFFE87")
    # phy2virt decoder control
    check("T202-X3", "add #0xC0000000 decoder control (e2833103)",
          is_add_c0000000(0xE2833103), "e2833103")
    # ioctl control
    check("T202-X4", "MOVW imm16 decoder control (e3081207 -> 0x8207)",
          a32_movw(0xE3081207) and imm16_a32(0xE3081207) == 0x8207, "e3081207")
    # negative control
    neg = sum(1 for _rel, d in files if struct.pack("<I", 0x0BADF00D) in d)
    check("T202-X5", "negative control: 0x0BADF00D word absent", neg == 0,
          f"files_with_word={neg}")

    # --- report ------------------------------------------------------------
    npass = sum(1 for c in CHECKS if c["ok"])
    nfail = len(CHECKS) - npass
    if as_json:
        print(json.dumps({"checks": CHECKS, "tree": summ,
                          "decompress": dstat, "interfaces": {
                              "I1": i1, "I2": i2, "defines": {k: v["val"] for k, v in defines.items()},
                              "imports": sorted(imports),
                              "calls": {k: [hex(x) for x in v] for k, v in calls.items()},
                              "phy2virt": [(r, hex(a)) for r, a, _d in idiom_sites],
                              "phy2virt_total_sites": len(phy_all),
                          }}, indent=2))
    else:
        print(f"tree: {summ}")
        print(f"decompress: {dstat['tool']} {dstat['stats']}")
        for c in CHECKS:
            print(("PASS " if c["ok"] else "FAIL ") + c["id"] + "  " + c["desc"])
            if not c["ok"] or "-v" in argv:
                print("        " + c["detail"])
        print(f"\n{npass} PASS, {nfail} FAIL")
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
