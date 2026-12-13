#!/usr/bin/env python3
"""T-399 (XHF-635) -- cross-version container header / part-descriptor / trailer diff.

Owner question (2026-12-12): does the official-update argument for the flash plan's
ROM-leg bound have a stored-checksum hole -- i.e. is there a field in the container
header, a part descriptor or the trailer that every official release maintained
silently and that the two candidate images (T-388 / T-396) do not update?

Method: byte-accurate, field-mapped comparison of the four held official containers
(1.01 / 1.20 / 1.30 / 2.00), aligned by detected structure (never a blob diff).
Each differing field is classified:

  VERSION      a release-version field
  SIZE         a size / length / offset / record-count
  CORRECTION   the 0x1FC additive-sum correction word
  RECOMPUTED   a value the updater recomputes at flash time (installed side)
  UNEXPLAINED  anything that fits none of the above

The script fails closed:
  * exit 2 on any input size / SHA-256 drift from the pinned official files;
  * exit 2 on any structural identity failure (tiling, magics, arithmetic);
  * exit 1 if a differing byte lies outside the declared field map (UNCLASSIFIED),
    so a newly discovered field cannot be silently ignored.

Read-only: the four originals are opened "rb" and never written.  No execution,
extraction, device, USB, network or Linear access.

Run:  python3 -I -B scripts/version-diff/t399_header_diff.py
      python3 -I -B scripts/version-diff/t399_header_diff.py --json
"""

from __future__ import annotations

import array
import hashlib
import json
import struct
import sys

# ----------------------------------------------------------------------------
# Pinned provenance (verified in-run; abort on any mismatch)
# ----------------------------------------------------------------------------
BASE = "firmware/original"
VERSIONS = ("1.01", "1.20", "1.30", "2.00")
PIN = {
    "1.01": (162_254_474, "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d"),
    "1.20": (163_727_242, "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9"),
    "1.30": (163_630_698, "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b"),
    "2.00": (165_795_434, "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
}

TRAILER_LEN = 0x500
HEADER_LEN = 0x200
HDR1_LEN = 0x1000
HDR2_LEN = 0x120
BPB_LEN = 0x200
DRAM_LEN = 0x6FA
FFSD_BLOCK_LEN = 0x40
FFSD_OFF_IN_APP = 0x984


class InputError(RuntimeError):
    pass


def u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


# ----------------------------------------------------------------------------
# Provenance
# ----------------------------------------------------------------------------
def load_versions() -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for v in VERSIONS:
        path = f"{BASE}/{v}/FPUPDATE.DAT"
        with open(path, "rb") as fh:
            data = fh.read()
        size, sha = PIN[v]
        if len(data) != size:
            raise InputError(f"{path}: size {len(data)} != pinned {size}")
        got = hashlib.sha256(data).hexdigest()
        if got != sha:
            raise InputError(f"{path}: sha256 {got} != pinned {sha}")
        out[v] = data
    return out


# ----------------------------------------------------------------------------
# Structure derivation (per version) + identities that would break on drift
# ----------------------------------------------------------------------------
def derive(v: str, d: bytes) -> dict:
    if d[:16] != b"SUNP BURN FILE\x00\x00":
        raise InputError(f"{v}: container magic")
    T = u32(d, 0x10)
    hdr1 = u32(d, 0x14)
    hdr2 = u32(d, 0x18)
    fw1 = u32(d, 0x1C)
    firstburn = u32(d, 0x20)
    hdr3 = u32(d, 0x24)
    dram = u32(d, 0x28)
    correction = u32(d, 0x1FC)

    has_trailer = len(d) - T == TRAILER_LEN
    if not has_trailer and len(d) != T:
        raise InputError(f"{v}: size - T = {len(d)-T:#x}, not 0 or 0x500")
    if T % 4 != 2:
        raise InputError(f"{v}: T mod 4 != 2")

    # P0 header table
    if hdr1 != 0x000A2C00:
        raise InputError(f"{v}: HDR1 offset {hdr1:#x}")
    if hdr2 != 0x000A3C00:
        raise InputError(f"{v}: HDR2 offset {hdr2:#x}")
    if firstburn != 0x082A3D20:
        raise InputError(f"{v}: firstburn offset {firstburn:#x}")
    if any(d[i] for i in range(0x2C, 0x1FC)):
        raise InputError(f"{v}: header [0x2C,0x1FC) not zero")

    # HDR1
    if d[hdr1:hdr1 + 16] != b"SUNP BURN HDR 1\x00":
        raise InputError(f"{v}: HDR1 magic")
    vola = u32(d, hdr1 + 0x74)
    volb = u32(d, hdr1 + 0x78)
    if vola != 0x07800000 or volb != 0x00A00000:
        raise InputError(f"{v}: HDR1 volume sizes {vola:#x}/{volb:#x}")

    # HDR2
    if d[hdr2:hdr2 + 16] != b"SUNP BURN HDR 2\x00":
        raise InputError(f"{v}: HDR2 magic")
    count2 = u32(d, hdr2 + 0x10)
    if count2 != 2:
        raise InputError(f"{v}: HDR2 count {count2}")
    rec = bytes(b ^ 0x7A for b in d[hdr2 + 0x20:hdr2 + 0x20 + count2 * 0x80])
    recs = [rec[i * 0x80:(i + 1) * 0x80] for i in range(count2)]
    if u32(recs[0], 0x70) != 0x000A3D20 or u32(recs[0], 0x74) != vola:
        raise InputError(f"{v}: HDR2 rec0 offset/size")
    if u32(recs[1], 0x70) != 0x078A3D20 or u32(recs[1], 0x74) != volb:
        raise InputError(f"{v}: HDR2 rec1 offset/size")

    # BPBs
    for off, total in ((0x000A3D20, vola), (0x078A3D20, volb)):
        bs = d[off:off + 512]
        if bs[3:11] != b"ICATCH  " or bs[0x36:0x3E] != b"FAT16   ":
            raise InputError(f"{v}: BPB identity at {off:#x}")
        if bs[510:512] != b"\x55\xaa" or u16(bs, 0x0B) != 512:
            raise InputError(f"{v}: BPB trailer/geometry at {off:#x}")
        sectors = u16(bs, 0x13) or u32(bs, 0x20)
        if sectors * 512 != total:
            raise InputError(f"{v}: BPB length at {off:#x}")

    # firstburn text + zImage/SquashFS arithmetic
    fb = d[firstburn:firstburn + 0x2C]
    if not fb.startswith(b"firstburn\n"):
        raise InputError(f"{v}: firstburn text")
    tokens = fb.split(b"\n")
    zlen, qlen, qdelta = (int(tokens[i]) for i in (1, 2, 3))
    if int(tokens[4]) != 33554432:
        raise InputError(f"{v}: firstburn constant")
    zimg = firstburn + 0x20000
    if u32(d, zimg + 0x24) != 0x016F2818:
        raise InputError(f"{v}: zImage magic")
    if u32(d, zimg + 0x2C) != zlen:
        raise InputError(f"{v}: zImage end field")
    squash = zimg + qdelta
    if d[squash:squash + 4] != b"hsqs":
        raise InputError(f"{v}: SquashFS magic")
    if u32(d, squash + 40) | (u32(d, squash + 44) << 32) != qlen:
        raise InputError(f"{v}: SquashFS bytes_used")

    # HDR3
    if d[hdr3:hdr3 + 16] != b"SUNP BURN HDR 3\x00":
        raise InputError(f"{v}: HDR3 magic")
    count3 = u32(d, hdr3 + 0x10)
    if count3 not in (19, 21):
        raise InputError(f"{v}: HDR3 count {count3}")
    if hdr3 + 0x20 + count3 * 0x70 != dram:
        raise InputError(f"{v}: HDR3 stride identity")
    if any(d[hdr3 + 0x14:hdr3 + 0x20]):
        raise InputError(f"{v}: HDR3 reserved bytes")

    # DRAMPAR3V
    if d[dram:dram + 9] != b"DRAMPAR3V":
        raise InputError(f"{v}: DRAMPAR3V magic")
    if T - dram != DRAM_LEN:
        raise InputError(f"{v}: DRAMPAR3V length {T-dram:#x}")

    # Part lengths the engine derives
    app_len = hdr3 - fw1
    raw_len = fw1 - firstburn

    return {
        "v": v,
        "size": len(d),
        "T": T,
        "hdr1": hdr1,
        "hdr2": hdr2,
        "fw1": fw1,
        "firstburn": firstburn,
        "hdr3": hdr3,
        "dram": dram,
        "correction": correction,
        "has_trailer": has_trailer,
        "count3": count3,
        "vola": vola,
        "volb": volb,
        "app_len": app_len,
        "raw_len": raw_len,
        "zlen": zlen,
        "qlen": qlen,
        "qdelta": qdelta,
        "count2": count2,
        "recs": recs,
    }


# ----------------------------------------------------------------------------
# Additive checksum (LE u32 over [start,end), final partial word zero-padded)
# ----------------------------------------------------------------------------
def add_sum(d: bytes, start: int, end: int) -> int:
    if end < start:
        raise InputError("negative checksum range")
    if sys.byteorder != "little":
        raise InputError("this implementation requires a little-endian host")
    total = 0
    pos = start
    while pos + 4 <= end:
        n = min(1 << 20, end - pos) & ~3
        a = array.array("I")
        a.frombytes(memoryview(d)[pos:pos + n])
        total = (total + sum(a)) & 0xFFFFFFFF
        pos += n
    tail = d[pos:end]
    if tail:
        tail = tail + b"\x00" * (4 - len(tail))
        total = (total + u32(tail, 0)) & 0xFFFFFFFF
    return total


# ----------------------------------------------------------------------------
# Field maps (relative offsets inside each region)
# ----------------------------------------------------------------------------
HEADER_FIELDS = [
    (0x000, 0x010, "container magic", "CONST"),
    (0x010, 0x014, "content length T (checksum domain end)", "SIZE"),
    (0x014, 0x018, "HDR1 offset", "SIZE"),
    (0x018, 0x01C, "HDR2 offset", "SIZE"),
    (0x01C, 0x020, "FW1/APP offset", "SIZE"),
    (0x020, 0x024, "firstburn offset", "SIZE"),
    (0x024, 0x028, "HDR3 offset", "SIZE"),
    (0x028, 0x02C, "DRAMPAR3V offset", "SIZE"),
    (0x02C, 0x1FC, "zero padding", "CONST"),
    (0x1FC, 0x200, "0x1FC correction word", "CORRECTION"),
]

HDR1_FIELDS = [
    (0x000, 0x010, "SUNP BURN HDR 1 magic", "CONST"),
    (0x020, 0x024, "storage mode = 5", "CONST"),
    (0x040, 0x044, "0xFFFFFFFF sentinel", "CONST"),
    (0x074, 0x078, "volume A size", "SIZE"),
    (0x078, 0x07C, "volume B size", "SIZE"),
    (0x07C, 0x080, "0x04000000 constant", "CONST"),
    (0x080, 0x084, "read-back enable = 1", "CONST"),
    (0x0A0, 0x0A4, "FW2 flag = 0", "CONST"),
    (0x0A4, 0x0A8, "declared FW1 length = 0", "CONST"),
    (0x0A8, 0x0AC, "declared FW2 length = 0", "CONST"),
]

HDR2_FIELDS = [
    (0x000, 0x010, "SUNP BURN HDR 2 magic", "CONST"),
    (0x010, 0x014, "record count = 2", "CONST"),
    (0x020, 0x120, "two XOR-0x7A volume records (tag, offset +0x70, size +0x74)", "CONST"),
]

BPB_FIELDS = [
    (0x000, 0x200, "FAT16 BPB descriptor (geometry, total sectors, 55AA)", "CONST"),
]

DRAM_FIELDS = [
    (0x000, 0x6FA, "DRAMPAR3V parameter block (3 records)", "CONST"),
]

# P7 in-part descriptor: the FFSD_BRN block at APP+0x984.
# String layout (all four): "FFSD_BRN:KC36D10 vX.0xNN.0xRR@HW_KC36D10_B0"
#   0x00..0x12  "FFSD_BRN:" + "KC36D10 " + 'v'
#   0x12        major digit
#   0x16..0x18  minor digits
#   0x1B..0x1D  revision digits
FFSD_FIELDS = [
    (0x00, 0x12, "FFSD_BRN: + project code + 'v'", "CONST"),
    (0x12, 0x13, "major version digit", "VERSION"),
    (0x13, 0x16, "'.0x' separator (minor prefix)", "CONST"),
    (0x16, 0x18, "minor version digits", "VERSION"),
    (0x18, 0x1B, "'.0x' separator (rev prefix)", "CONST"),
    (0x1B, 0x1D, "revision digits", "VERSION"),
    (0x1D, 0x40, "HW tag + NUL padding", "CONST"),
]

TRAILER_FIELDS = [
    (0x000, 0x100, "opaque per-build value V", "UNEXPLAINED"),
    (0x100, 0x120, "descending 32..1 constant", "CONST"),
    (0x120, 0x130, "container-format version '0.001.000'", "CONST"),
    (0x130, 0x134, "zero slot", "CONST"),
    (0x134, 0x138, "descriptor word = T", "SIZE"),
    (0x138, 0x150, "flag/zero slots", "CONST"),
    (0x150, 0x154, "descriptor word = T", "SIZE"),
    (0x154, 0x174, "V length / flags / zero slots", "CONST"),
    (0x174, 0x500, "zero fill", "CONST"),
]


def firstburn_fields(fb: bytes) -> list[tuple[int, int, str, str]]:
    """Derive field boundaries from the actual token layout (fixed in all four)."""
    fields: list[tuple[int, int, str, str]] = []
    nl = fb.index(b"\n") + 1
    fields.append((0, nl, "literal 'firstburn'", "CONST"))
    pos = nl
    for name in ("zImage length", "SquashFS bytes_used", "SquashFS offset delta"):
        nl = fb.index(b"\n", pos) + 1
        fields.append((pos, nl, f"{name} (decimal ASCII)", "SIZE"))
        pos = nl
    nl = fb.index(b"\n", pos) + 1
    fields.append((pos, nl, "32 MiB constant (decimal ASCII)", "CONST"))
    pos = nl
    if pos < len(fb):
        fields.append((pos, len(fb), "NUL padding", "CONST"))
    return fields


# ----------------------------------------------------------------------------
# Diff helpers (relative offsets; versions compared against 2.00)
# ----------------------------------------------------------------------------
def runs_of_diff(ref: bytes, other: bytes) -> list[tuple[int, int]]:
    n = min(len(ref), len(other))
    runs: list[tuple[int, int]] = []
    start = None
    for i in range(n):
        if ref[i] != other[i]:
            if start is None:
                start = i
        else:
            if start is not None:
                runs.append((start, i))
                start = None
    if start is not None:
        runs.append((start, n))
    return runs


def map_bytes(runs: list[tuple[int, int]], fields) -> list[dict]:
    """Every differing run must lie inside exactly one declared field."""
    out = []
    for (a, b) in runs:
        hits = [f for f in fields if f[0] <= a and b <= f[1]]
        if len(hits) != 1:
            out.append({"start": a, "end": b, "field": None,
                        "class": "UNCLASSIFIED",
                        "reason": f"{len(hits)} field candidates"})
        else:
            s, e, name, cls = hits[0]
            out.append({"start": a, "end": b, "field": f"{name} [{s:#x},{e:#x})",
                        "class": cls, "name": name})
    return out


# ----------------------------------------------------------------------------
# Main analysis
# ----------------------------------------------------------------------------
def analyse() -> dict:
    D = load_versions()
    M = {v: derive(v, D[v]) for v in VERSIONS}

    for v in VERSIONS:
        m = M[v]
        if m["hdr1"] != M["2.00"]["hdr1"] or m["hdr2"] != M["2.00"]["hdr2"]:
            raise InputError(f"{v}: scaffolding offsets differ")
        if m["T"] != m["size"] - (TRAILER_LEN if m["has_trailer"] else 0):
            raise InputError(f"{v}: T vs size")
        if m["fw1"] == 0 or m["hdr3"] <= m["fw1"]:
            raise InputError(f"{v}: FW1/HDR3 order")

    result: dict = {"versions": list(VERSIONS), "provenance": {}, "regions": {},
                    "checksum": {}, "trailer": {}, "fields": [],
                    "structures": {}}

    for v in VERSIONS:
        m = M[v]
        result["provenance"][v] = {"size": m["size"], "sha256": PIN[v][1]}
        result["structures"][v] = {
            "T": m["T"], "hdr1": m["hdr1"], "hdr2": m["hdr2"], "fw1": m["fw1"],
            "firstburn": m["firstburn"], "hdr3": m["hdr3"], "dram": m["dram"],
            "correction": m["correction"], "has_trailer": m["has_trailer"],
            "hdr3_count": m["count3"], "app_len": m["app_len"], "raw_len": m["raw_len"],
        }

    def rel(v: str, region: str) -> bytes:
        m = M[v]
        d = D[v]
        if region == "P0":
            return d[0:HEADER_LEN]
        if region == "P1":
            return d[0x200:m["hdr1"]]
        if region == "P2":
            return d[m["hdr1"]:m["hdr1"] + HDR1_LEN]
        if region == "P3":
            return d[m["hdr2"]:m["hdr2"] + HDR2_LEN]
        if region == "P4":
            return d[0x000A3D20:0x000A3D20 + BPB_LEN]
        if region == "P5":
            return d[0x078A3D20:0x078A3D20 + BPB_LEN]
        if region == "P6":
            return d[m["firstburn"]:m["firstburn"] + 0x2C]
        if region == "P7first16":
            return d[m["fw1"]:m["fw1"] + 16]
        if region == "P7ffsd":
            return d[m["fw1"] + FFSD_OFF_IN_APP:m["fw1"] + FFSD_OFF_IN_APP + FFSD_BLOCK_LEN]
        if region == "P8":
            return d[m["hdr3"]:m["hdr3"] + 0x20 + m["count3"] * 0x70]
        if region == "P9":
            return d[m["dram"]:m["dram"] + DRAM_LEN]
        if region == "P10":
            return d[m["T"]:m["T"] + TRAILER_LEN] if m["has_trailer"] else b""
        raise KeyError(region)

    region_fields = {
        "P0": HEADER_FIELDS,
        "P1": [(0, len(D["1.01"]) - 0x200, "updater code (whole part)", "CONST")],
        "P2": HDR1_FIELDS,
        "P3": HDR2_FIELDS,
        "P4": BPB_FIELDS,
        "P5": BPB_FIELDS,
        "P6": firstburn_fields(rel("2.00", "P6")),
        "P7first16": [(0, 16, "ARM branch table (payload head)", "CONST")],
        "P7ffsd": FFSD_FIELDS,
        "P9": DRAM_FIELDS,
        "P10": TRAILER_FIELDS,
    }

    def region_hashes(region: str) -> dict[str, str]:
        return {v: hashlib.sha256(rel(v, region)).hexdigest() for v in VERSIONS}

    def compare(region: str, fields) -> dict:
        ref_v = "2.00"
        base = rel(ref_v, region)
        info: dict = {"hashes": region_hashes(region), "diffs": {}}
        for v in VERSIONS:
            if v == ref_v:
                continue
            other = rel(v, region)
            if not other:
                info["diffs"][v] = {"present": False, "runs": []}
                continue
            if len(other) != len(base):
                info["diffs"][v] = {"present": True,
                                    "len_mismatch": [len(other), len(base)], "runs": []}
                continue
            runs = runs_of_diff(base, other)
            info["diffs"][v] = {"present": True, "runs": runs,
                                "mapped": map_bytes(runs, fields) if fields else []}
        return info

    for region in ("P0", "P1", "P2", "P3", "P4", "P5", "P6",
                   "P7first16", "P7ffsd", "P9"):
        result["regions"][region] = compare(region, region_fields[region])

    # P8 -- variable length: compare the 0x870 common prefix, then the extension
    p8: dict = {"hashes": region_hashes("P8"), "prefix_runs": {}, "extension": {}}
    base8 = rel("2.00", "P8")
    common = 0x870
    for v in VERSIONS:
        other = rel(v, "P8")
        p8["prefix_runs"][v] = runs_of_diff(base8[:common], other[:common])
        if len(other) != len(base8):
            delta = len(other) - len(base8)
            p8["extension"][v] = {
                "len": len(other), "delta_vs_2_00": delta,
                "tail": other[common:].hex(" ") if delta > 0 else "",
                "tail_len": max(delta, 0),
            }
    result["regions"]["P8"] = p8

    # P10 -- present only in 1.20/1.30/2.00; 1.01 is the no-trailer control
    result["regions"]["P10"] = compare("P10", TRAILER_FIELDS)
    result["regions"]["P10"]["hashes"]["1.01"] = "ABSENT"

    # ---------------- 0x1FC verification (per container) ----------------
    for v in VERSIONS:
        m = M[v]
        total = add_sum(D[v], 0, m["T"])
        # Independent relation: the rest of the words sum to -correction.
        # 0x1FC is 4-byte aligned, so the two sub-ranges stay on the word grid.
        sum_excl = (add_sum(D[v], 0, 0x1FC) + add_sum(D[v], 0x200, m["T"])) & 0xFFFFFFFF
        expected_excl = (-m["correction"]) & 0xFFFFFFFF
        eof_sum = add_sum(D[v], 0, m["size"])
        tail_sum = add_sum(D[v], m["T"], m["size"]) if m["has_trailer"] else 0
        result["checksum"][v] = {
            "T": m["T"],
            "sum_0_T": total,
            "sum_excluding_0x1FC": sum_excl,
            "expected_excluding_0x1FC": expected_excl,
            "stored_0x1FC": m["correction"],
            "stored_equals_negative_of_rest": sum_excl == expected_excl,
            "sum_0_EOF": eof_sum,
            "sum_T_EOF": tail_sum,
            "trailer_outside_domain": (eof_sum != 0) if m["has_trailer"] else None,
        }
        if total != 0:
            raise InputError(f"{v}: additive sum over [0,T) = {total:#x}, not 0")
        if sum_excl != expected_excl:
            raise InputError(f"{v}: 0x1FC is not the negative of the other words")
        if m["has_trailer"] and eof_sum == 0:
            raise InputError(f"{v}: summing to EOF unexpectedly stays zero")

    # ---------------- trailer field values + digest negatives ----------------
    tr: dict = {}
    for v in VERSIONS:
        m = M[v]
        if not m["has_trailer"]:
            tr[v] = {"present": False}
            continue
        b = D[v][m["T"]:m["T"] + TRAILER_LEN]
        tr[v] = {
            "present": True,
            "V_sha256": hashlib.sha256(b[0:0x100]).hexdigest(),
            "desc_134": u32(b, 0x134),
            "desc_150": u32(b, 0x150),
            "desc_154": u32(b, 0x154),
            "T": m["T"],
            "digest_hits": {},
        }
        for algo in ("md5", "sha1", "sha256"):
            for start, label in ((0, "0_T"), (0x200, "200_T")):
                dig = hashlib.new(algo, D[v][start:m["T"]]).digest()
                hit = b.find(dig)
                tr[v]["digest_hits"][f"{algo}_{label}"] = (hit if hit >= 0 else None)
        if tr[v]["desc_134"] != m["T"] or tr[v]["desc_150"] != m["T"]:
            raise InputError(f"{v}: trailer T-shaped descriptor words != T")
        if tr[v]["desc_154"] != 0x100:
            raise InputError(f"{v}: trailer V length != 0x100")
    result["trailer"] = tr

    # ---------------- field value tables ----------------
    for off, end, name, cls in HEADER_FIELDS:
        vals = {}
        for v in VERSIONS:
            vals[v] = u32(D[v], off) if end - off == 4 else D[v][off:end].hex()
        result["fields"].append({"region": "P0", "range": [off, end],
                                 "name": name, "class": cls, "values": vals})

    for off, end, name, cls in region_fields["P6"]:
        vals = {}
        for v in VERSIONS:
            vals[v] = rel(v, "P6")[off:end].decode("ascii", "replace").rstrip("\n")
        result["fields"].append({"region": "P6", "range": [off, end],
                                 "name": name, "class": cls, "values": vals})

    for off, end, name, cls in FFSD_FIELDS:
        if cls != "VERSION":
            continue
        vals = {}
        for v in VERSIONS:
            vals[v] = rel(v, "P7ffsd")[off:end].decode("ascii", "replace")
        result["fields"].append({"region": "P7 (APP+0x984)",
                                 "range": [FFSD_OFF_IN_APP + off, FFSD_OFF_IN_APP + end],
                                 "name": name, "class": cls, "values": vals})

    result["fields"].append({
        "region": "P8", "range": [0x10, 0x14], "name": "HDR3 record count",
        "class": "SIZE",
        "values": {x: u32(D[x], M[x]["hdr3"] + 0x10) for x in VERSIONS}})

    for off, end, name, cls in TRAILER_FIELDS:
        vals = {}
        for v in VERSIONS:
            if not M[v]["has_trailer"]:
                vals[v] = None
                continue
            b = D[v][M[v]["T"]:M[v]["T"] + TRAILER_LEN]
            vals[v] = u32(b, off) if (end - off == 4 and cls in ("SIZE", "CONST")) \
                else b[off:end].hex()
        result["fields"].append({"region": "P10", "range": [off, end],
                                 "name": name, "class": cls, "values": vals})

    # ---------------- classification accounting ----------------
    unclassified = []
    for region, info in result["regions"].items():
        if region == "P8":
            for v, runs in info["prefix_runs"].items():
                for m in map_bytes(runs, [(0x10, 0x14, "HDR3 record count", "SIZE")]):
                    if m["class"] == "UNCLASSIFIED":
                        unclassified.append({"region": region, "version": v, **m})
            continue
        for v, d in info.get("diffs", {}).items():
            for m in d.get("mapped", []):
                if m["class"] == "UNCLASSIFIED":
                    unclassified.append({"region": region, "version": v, **m})
    result["unclassified"] = unclassified

    result["unexplained_fields"] = [f for f in result["fields"]
                                    if f["class"] == "UNEXPLAINED"]

    # ---------------- transition / APP-correlation table ----------------
    transitions = []
    for a, b in zip(VERSIONS, VERSIONS[1:]):
        appa = D[a][M[a]["fw1"]:M[a]["hdr3"]]
        appb = D[b][M[b]["fw1"]:M[b]["hdr3"]]
        ta, tb = tr[a], tr[b]
        transitions.append({
            "pair": f"{a}->{b}",
            "app_identical": hashlib.sha256(appa).digest() == hashlib.sha256(appb).digest(),
            "app_len_delta": len(appb) - len(appa),
            "V_changed": (ta.get("V_sha256") != tb.get("V_sha256"))
            if (ta.get("present") and tb.get("present")) else None,
            "hdr3_identical": rel(a, "P8") == rel(b, "P8"),
            "hdr1_identical": rel(a, "P2") == rel(b, "P2"),
            "hdr2_identical": rel(a, "P3") == rel(b, "P3"),
            "dram_identical": rel(a, "P9") == rel(b, "P9"),
        })
    result["transitions"] = transitions
    return result


# ----------------------------------------------------------------------------
# Reporting
# ----------------------------------------------------------------------------
def dump_text(r: dict) -> None:
    print("T-399 cross-version container header / part-descriptor / trailer diff")
    print("=" * 78)
    print("Provenance (size / SHA-256), verified in-run:")
    for v in r["versions"]:
        p = r["provenance"][v]
        print(f"  {v}: {p['size']:>10} B  {p['sha256']}")
    print()

    print("0x1FC correction word, verified per container (sum over [0,T)):")
    for v in r["versions"]:
        c = r["checksum"][v]
        tail = "n/a" if c["trailer_outside_domain"] is None else \
               ("yes" if c["trailer_outside_domain"] else "NO")
        print(f"  {v}: sum[0,T)=0x{c['sum_0_T']:08x}  "
              f"sum-excl-0x1FC=0x{c['sum_excluding_0x1FC']:08x}  "
              f"-0x1FC=0x{c['expected_excluding_0x1FC']:08x}  "
              f"0x1FC=0x{c['stored_0x1FC']:08x}  "
              f"neg-of-rest={'yes' if c['stored_equals_negative_of_rest'] else 'NO'}  "
              f"sum[0,EOF)=0x{c['sum_0_EOF']:08x}  trailer-outside-domain={tail}")
    print()

    print("Structure offsets (per version):")
    for v in r["versions"]:
        s = r["structures"][v]
        print(f"  {v}: T={s['T']:#x} fw1={s['fw1']:#x} hdr3={s['hdr3']:#x} "
              f"dram={s['dram']:#x} app_len={s['app_len']:#x} raw_len={s['raw_len']:#x} "
              f"hdr3_n={s['hdr3_count']} trailer={s['has_trailer']}")
    print()

    print("Region identity (SHA-256 prefix) across the four containers:")
    for region, info in r["regions"].items():
        hs = info.get("hashes", {})
        print(f"  {region:10} " + "  ".join(f"{v}:{str(hs.get(v,'-'))[:16]}"
                                             for v in r["versions"]))
    print()

    print("Differing bytes, mapped to fields (relative to each region):")
    for region, info in r["regions"].items():
        if region == "P8":
            print("  P8 HDR3 (variable length; 2.00 = 0x950):")
            for v in r["versions"]:
                runs = info["prefix_runs"].get(v, [])
                ext = info["extension"].get(v)
                if runs:
                    print(f"    vs {v}: prefix runs {[(hex(a),hex(b)) for a,b in runs]}")
                if ext:
                    if ext["delta_vs_2_00"] > 0:
                        print(f"    vs {v}: +{ext['delta_vs_2_00']} B vs 2.00: "
                              f"{ext['tail'][:64]}...")
                    elif ext["delta_vs_2_00"] < 0:
                        print(f"    vs {v}: {-ext['delta_vs_2_00']} B shorter than 2.00")
            continue
        for v, d in info.get("diffs", {}).items():
            if not d.get("present", True):
                continue
            if d.get("len_mismatch"):
                print(f"  {region} vs {v}: LENGTH MISMATCH {d['len_mismatch']}")
                continue
            if not d.get("runs"):
                continue
            print(f"  {region} vs {v}:")
            for m in d["mapped"]:
                print(f"    [{m['start']:#05x},{m['end']:#05x})  "
                      f"{m['class']:11}  {m['field']}")
    print()

    print("UNCLASSIFIED differing bytes:", len(r["unclassified"]))
    for u in r["unclassified"]:
        print("  ", u)
    print()

    print("Field value table (only fields with a cross-version difference):")
    for f in r["fields"]:
        vals = f["values"]
        uniq = {str(vals[v]) for v in r["versions"] if vals[v] is not None}
        if len(uniq) <= 1:
            continue
        print(f"  {f['region']} [{f['range'][0]:#06x},{f['range'][1]:#06x})  "
              f"{f['name']}  [{f['class']}]")
        for v in r["versions"]:
            print(f"      {v}: {vals[v]}")
    print()

    print("Trailer V / descriptor:")
    for v in r["versions"]:
        t = r["trailer"][v]
        if not t["present"]:
            print(f"  {v}: trailer ABSENT (no-trailer control)")
            continue
        hits = {k: ("hit@%#x" % h if h is not None else "no-hit")
                for k, h in t["digest_hits"].items()}
        print(f"  {v}: V sha256={t['V_sha256'][:16]}  desc134={t['desc_134']:#x}  "
              f"desc150={t['desc_150']:#x}  desc154={t['desc_154']}  digests={hits}")
    print()

    print("Transition / APP-correlation table:")
    for t in r["transitions"]:
        vchg = "n/a" if t["V_changed"] is None else ("yes" if t["V_changed"] else "no")
        print(f"  {t['pair']}: APP-identical={'yes' if t['app_identical'] else 'no'} "
              f"APP-len-delta={t['app_len_delta']:+#x}  V-changed={vchg}  "
              f"HDR1-identical={'yes' if t['hdr1_identical'] else 'no'}  "
              f"HDR2-identical={'yes' if t['hdr2_identical'] else 'no'}  "
              f"HDR3-identical={'yes' if t['hdr3_identical'] else 'no'}  "
              f"DRAM-identical={'yes' if t['dram_identical'] else 'no'}")
    print()

    print("Classification accounting (fields declared in the map):")
    counts: dict[str, int] = {}
    for f in r["fields"]:
        counts[f["class"]] = counts.get(f["class"], 0) + 1
    for k in sorted(counts):
        print(f"  {k:11} {counts[k]}  (declared)")
    print()

    diff_fields = []
    for f in r["fields"]:
        vals = f["values"]
        if len({str(vals[v]) for v in r["versions"] if vals[v] is not None}) > 1:
            diff_fields.append(f)
    dcounts: dict[str, int] = {}
    for f in diff_fields:
        dcounts[f["class"]] = dcounts.get(f["class"], 0) + 1
    print(f"Differing fields: {len(diff_fields)}")
    for k in sorted(dcounts):
        print(f"  {k:11} {dcounts[k]}")
    print()


def dump_json(r: dict) -> None:
    print(json.dumps(r, indent=2, sort_keys=True))


# ----------------------------------------------------------------------------
# Fail-closed self-test: in-memory mutants only; no file is written
# ----------------------------------------------------------------------------
def self_test() -> int:
    D = load_versions()
    checks = []

    def expect_derive_fail(name: str, data: bytes, needle: str) -> None:
        try:
            derive("2.00", data)
        except InputError as exc:
            ok = needle in str(exc)
            checks.append((name, ok, str(exc)))
        else:
            checks.append((name, False, "did not fail"))

    d = bytearray(D["2.00"])
    d[0] ^= 0x01
    expect_derive_fail("mutant: container magic", bytes(d), "magic")

    d = bytearray(D["2.00"])
    struct.pack_into("<I", d, 0x10, u32(d, 0x10) + 4)
    expect_derive_fail("mutant: extent +4", bytes(d), "0 or 0x500")

    d = bytearray(D["2.00"])
    struct.pack_into("<I", d, 0x1FC, u32(d, 0x1FC) ^ 1)
    total = add_sum(bytes(d), 0, u32(d, 0x10))
    checks.append(("mutant: 0x1FC bit flip -> nonzero sum", total != 0, f"{total:#x}"))

    d = bytearray(D["2.00"])
    d[0x100000] ^= 0x01
    total = add_sum(bytes(d), 0, u32(d, 0x10))
    checks.append(("mutant: data byte flip -> nonzero sum", total != 0, f"{total:#x}"))

    d = bytearray(D["2.00"])
    h3 = u32(d, 0x24)
    struct.pack_into("<I", d, h3 + 0x10, u32(d, h3 + 0x10) + 1)
    expect_derive_fail("mutant: HDR3 count +1", bytes(d), "HDR3 count")

    d = bytearray(D["2.00"])
    struct.pack_into("<I", d, 0x28, u32(d, 0x28) + 4)
    expect_derive_fail("mutant: DRAM offset +4", bytes(d), "stride")

    mapped = map_bytes([(0x100, 0x101)], [(0x000, 0x080, "short map", "CONST")])
    checks.append(("mutant: field-map gap -> UNCLASSIFIED",
                   mapped and mapped[0]["class"] == "UNCLASSIFIED",
                   str(mapped[0]["class"])))

    for name, ok, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'} {name} :: {detail}")
    failed = sum(1 for _, ok, _ in checks if not ok)
    print(f"{len(checks)} self-test checks, {failed} failed")
    return 0 if failed == 0 else 1


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        try:
            return self_test()
        except InputError as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 2
    try:
        r = analyse()
    except InputError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2
    if "--json" in argv:
        dump_json(r)
    else:
        dump_text(r)
    if r["unclassified"]:
        print("FAIL: unclassified differing bytes present", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
