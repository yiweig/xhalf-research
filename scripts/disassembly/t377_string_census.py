#!/usr/bin/env python3
"""T-377 — string-location census: where do the settings-menu label strings live?

Question (one, falsifiable): does the 2.00 APP image contain the settings-menu
label text (candidate A), or is the text stored in the update container's
resource volume `A:\\RO_RES\\TXT\\<LANG>.txt`?

Result pinned by this script: the text is in the resource volume.  The APP
contains only *text IDs* and the per-language file names; the OSD text layer
(`pg_TxtStringOffSetTable` / `pg_bufTxtStringFix`) resolves an ID through
`A:\\RO_RES\\TXT\\offset_<LANG>.txt` into `A:\\RO_RES\\TXT\\<LANG>.txt`.

The 2026-12-11 follow-up (C28-C36) also pins the concrete APP-only substitute:
the AUTO POWER OFF option array 0x40BDCD6A, its single owner (0x405965D0) and
single call site (0x4066E600), the swap site 0x40BDCD74, and the fact that the
budget/update/boot branches never read it.

Read-only.  Never writes to `firmware/`, never extracts a component, never
executes firmware bytes.  Deterministic.  Exit 2 on input/provenance failure,
exit 1 on any FAIL, exit 0 otherwise.

Path note: the task prompt asked for `tests/t377-*.py`; this role's edit
permission covers only `research/disassembly/*` and `scripts/disassembly/*`,
so the script lives at `scripts/disassembly/t377_string_census.py`.

Usage:
  python3 -I scripts/disassembly/t377_string_census.py [--check]

--check prints only failures plus the summary line.
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "analysis"))

import xhalf  # noqa: E402

# ---------------------------------------------------------------------------
# Provenance pins (re-computed, not trusted)
# ---------------------------------------------------------------------------

UPD_RELPATH = "firmware/original/2.00/FPUPDATE.DAT"
UPD_SHA256 = "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"
UPD_SIZE = 165_795_434

APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400

# Older held containers, used only to show the same TXT/ENG.txt path exists
# there too (T-376 hashes).
CROSS_VERSIONS = [
    ("1.20", "firmware/original/1.20/FPUPDATE.DAT",
     "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9", 163_727_242),
    ("1.30", "firmware/original/1.30/FPUPDATE.DAT",
     "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b", 163_630_698),
]
CROSS_TXT_DIR_CLUSTER = 188  # 1.01/1.20/1.30 layout (fat-parse.md §6.3)

# Volume A (P4 of the T-339 container map), absolute container range.
VOL_A_START = 0x000A3D20
VOL_A_END = 0x078A3D20

# FAT16 geometry derived from the BPB at VOL_A_START (checked below).
BPB_EXPECT = {
    "bytes_per_sector": 512,
    "sectors_per_cluster": 4,
    "reserved_sectors": 1,
    "num_fats": 2,
    "root_entries": 512,
    "sectors_per_fat": 240,
}
DATA_START = 0x000E3F20  # VOL_A_START + 1*512 + 2*240*512 + 512*32

# TXT directory (first cluster 202 in 2.00 per research/firmware-format/fat-parse.md).
TXT_DIR_CLUSTER = 202
ENG_83 = "ENG~1"            # 8.3 alias of ENG.txt
OFFSET_83_PREFIX = "OFFSET"  # 8.3 alias base of offset_ENG.txt (offset~1.txt)
ENG_SIZE = 37_524
OFFSET_SIZE = 7_188
OFFSET_RECORD = 6            # "xxxx\r\n"

# Long, distinctive settings-menu strings that candidate A requires in the APP.
LABEL_NEEDLES = [
    "POWER MANAGEMENT",
    "SCREEN SET-UP",
    "SOUND SETTING",
    "FIRMWARE UPDATE",
    "USER SETTING",
    "DATE/TIME",
    "AUTO POWER OFF TEMP.",
    "IMAGE QUALITY SETTING",
    "RESET ALL",
]

# (va, expected little-endian word, note) for the instruction-level chain.
CHAIN_WORDS = [
    # OSDLib_SetLanguage -> language-file selector
    (0x401F86DC, 0xE92D4010, "OSDLib_SetLanguage entry: push {r4,lr}"),
    (0x401F8724, 0xE3540008, "cmp r4,#8  (RTL check; id 8 = ARABIC)"),
    (0x401F8754, 0xEBFFFE91, "bl 0x401F81A0 (language-file selector)"),
    # selector: 34-arm jump table on (id-1); fallback arm = ENG
    (0x401F81A0, 0xE2400001, "sub r0,r0,#1"),
    (0x401F81A4, 0xE3500021, "cmp r0,#0x21 (33 -> 34 arms)"),
    (0x401F81A8, 0x979FF100, "ldrls pc,[pc,r0,lsl#2]"),
    (0x401F8238, 0xE59F019C, "ENG fallback: ldr r0,=A:\\RO_RES\\TXT\\ENG.txt"),
    (0x401F823C, 0xE59F119C, "ENG fallback: ldr r1,=A:\\RO_RES\\TXT\\offset_ENG.txt"),
    # offset-file loader: 6-byte stride * 0x4AF records
    (0x401F8064, 0xE92D4070, "offset loader entry"),
    (0x401F8098, 0xE3A00006, "mov r0,#6 (fixed record size)"),
    (0x401F809C, 0xE0000590, "mul r0,r0,r5 (r5 = 0x4AF)"),
    (0x401F80A4, 0xE5860198, "str r0,[r6,#0x198] (pg_TxtStringOffSetTable)"),
    # text-file loader
    (0x401F80D0, 0xE92D4073, "text-file loader entry"),
    (0x401F811C, 0xE586019C, "str r0,[r6,#0x19C] (pg_bufTxtStringFix)"),
    # ID -> offset: 6*id + table base, parse "%04x", length = next - cur - 2
    (0x401F9C08, 0xE92D40F8, "text-length/offset parser entry"),
    (0x401F9C14, 0xE5933198, "ldr r3,[r3,#0x198] (offset table)"),
    (0x401F9C68, 0xE3A06006, "mov r6,#6 (stride)"),
    (0x401F9C78, 0xE0200596, "mla r0,r6,r5,r0  (id*6)"),
    (0x401F9CA4, 0xE2422002, "sub r2,r2,#2  (CRLF is inside the offset space)"),
    (0x401F9CA8, 0xE0632002, "rsb r2,r3,r2  (length = next - 2 - cur)"),
    # ID -> text: pointer into pg_bufTxtStringFix, UTF-16, '{...}' token parse
    (0x401FA22C, 0xEAFFFFC9, "b 0x401FA158 (text draw entry, from 0x401FA20C)"),
    (0x401FA1C0, 0xEBFFFE90, "bl 0x401F9C08 (id -> offset/length)"),
    (0x401FA1D0, 0xEBFFFF25, "bl 0x401F9E6C (copy text from pg_bufTxtStringFix)"),
    (0x401F9D48, 0xE59F306C, "text-copy entry"),
    (0x401F9D50, 0xE593319C, "ldr r3,[r3,#0x19C] (text buffer)"),
    (0x401F9D68, 0xE0830080, "add r0,r3,r0,lsl#1 (UTF-16 char index)"),
    (0x401F9E6C, 0xE92D4FF0, "token-aware copy entry"),
    (0x401F9EFC, 0xE353007B, "cmp r3,#0x7b ('{')"),
    (0x401F9F04, 0xE353007D, "cmp r3,#0x7d ('}')"),
    # ID-list terminator 0x4AC
    (0x401F9CD0, 0xE92D45F8, "ID-list counter entry"),
    (0x401F9CE8, 0xE300A4AC, "movw sl,#0x4ac (terminator)"),
    (0x401F9CF8, 0xE150000A, "cmp r0,sl"),
    # settings drawer -> OSD text entry, with the 0x4AC terminator compare
    (0x40222974, 0xE3000123, "movw r0,#0x123 (small integer text-layer argument)"),
    (0x40222984, 0xEBFF5E20, "bl 0x401FA20C (OSD text draw)"),
    (0x40222994, 0xE300B4AC, "movw fp,#0x4ac (ID-list terminator)"),
    (0x402229D8, 0x0A00000B, "beq 0x40222A0C (terminator test)"),
    # APP-rodata ID arrays used by two setup drawers
    (0x40597F74, 0xE59F13AC, "ldr r1,=0x40BDCFBA (ID pair 445,446)"),
    (0x40597F84, 0xE59F13A0, "ldr r1,=0x40BDCFBE (IDs 437..440)"),
]

CHECKS: list[tuple[str, bool, str]] = []


def check(cid: str, ok: bool, detail: str) -> None:
    CHECKS.append((cid, bool(ok), detail))


def fail(msg: str) -> None:
    print("ERROR: " + msg, file=sys.stderr)
    raise SystemExit(2)


# ---------------------------------------------------------------------------
# Read-only helpers
# ---------------------------------------------------------------------------


class Container:
    def __init__(self, relpath: str, sha: str, size: int) -> None:
        path = os.path.join(REPO, relpath)
        if not os.path.isfile(path):
            fail("missing input: " + relpath)
        with open(path, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        actual = os.path.getsize(path)
        if actual != size or digest != sha:
            fail(
                "container mismatch: %s size=%d sha=%s (expected %d / %s)"
                % (relpath, actual, digest, size, sha)
            )
        self.fd = open(path, "rb")
        self.path = path
        self.size = size

    def read(self, off: int, length: int) -> bytes:
        if off < 0 or length < 0 or off + length > self.size:
            raise ValueError("read out of bounds: [0x%X,0x%X)" % (off, off + length))
        self.fd.seek(off)
        return self.fd.read(length)

    def close(self) -> None:
        self.fd.close()


def u16(b: bytes, off: int = 0) -> int:
    return struct.unpack_from("<H", b, off)[0]


def u32(b: bytes, off: int = 0) -> int:
    return struct.unpack_from("<I", b, off)[0]


class VolumeA:
    """FAT16 view of volume A, metadata only; reads follow the real chains."""

    def __init__(self, c: Container) -> None:
        self.c = c
        bpb = c.read(VOL_A_START, 512)
        self.bps = u16(bpb, 11)
        self.spc = bpb[13]
        self.rsvd = u16(bpb, 14)
        self.nfat = bpb[16]
        self.root_entries = u16(bpb, 17)
        self.spf = u16(bpb, 22)
        self.root_dir_off = VOL_A_START + (self.rsvd + self.nfat * self.spf) * self.bps
        self.data_off = self.root_dir_off + self.root_entries * 32
        self.fat_off = VOL_A_START + self.rsvd * self.bps
        self.cluster_bytes = self.bps * self.spc

    def geometry_ok(self) -> bool:
        return (
            self.bps == BPB_EXPECT["bytes_per_sector"]
            and self.spc == BPB_EXPECT["sectors_per_cluster"]
            and self.rsvd == BPB_EXPECT["reserved_sectors"]
            and self.nfat == BPB_EXPECT["num_fats"]
            and self.root_entries == BPB_EXPECT["root_entries"]
            and self.spf == BPB_EXPECT["sectors_per_fat"]
            and self.data_off == DATA_START
        )

    def cluster_off(self, cluster: int) -> int:
        return self.data_off + (cluster - 2) * self.cluster_bytes

    def next_cluster(self, cluster: int) -> int:
        return u16(self.c.read(self.fat_off + 2 * cluster, 2))

    def chain(self, first: int, limit: int = 512) -> list[int]:
        out: list[int] = []
        c = first
        while 2 <= c < 0xFFF8 and len(out) < limit:
            out.append(c)
            nxt = self.next_cluster(c)
            if nxt == c:
                raise ValueError("self-referencing cluster chain")
            c = nxt
        return out

    def read_file(self, first: int, size: int) -> bytes:
        ch = self.chain(first)
        parts = [self.c.read(self.cluster_off(c), self.cluster_bytes) for c in ch]
        blob = b"".join(parts)
        if len(blob) < size:
            raise ValueError("chain shorter than file size")
        return blob[:size]

    def dir_entries(self, cluster: int) -> list[dict]:
        d = self.c.read(self.cluster_off(cluster), self.cluster_bytes)
        out = []
        lfn_parts = []
        for i in range(0, len(d), 32):
            e = d[i : i + 32]
            if e[0] == 0x00:
                break
            if e[0] == 0xE5:
                continue
            name83 = e[0:8].decode("latin-1").strip()
            ext = e[8:11].decode("latin-1").strip()
            attr = e[11]
            if attr == 0x0F:
                lfn_parts.append(e)
                continue
            size = u32(e, 28)
            hi = u16(e, 20)
            lo = u16(e, 26)
            full = None
            if lfn_parts:
                seqs = sorted(lfn_parts, key=lambda x: x[0] & 0x1F)
                chars = ""
                for le in seqs:
                    for k in list(range(1, 11, 2)) + list(range(14, 26, 2)) + list(range(28, 32, 2)):
                        chars += chr(u16(le, k))
                full = chars.split("\x00")[0].replace("\uffff", "")
                lfn_parts = []
            out.append(
                {
                    "lfn": False,
                    "lfn_name": full,
                    "name83": name83,
                    "ext": ext,
                    "attr": attr,
                    "first": (hi << 16) | lo,
                    "size": size,
                }
            )
        return out


def blob_char_to_container_off(vol: VolumeA, chain: list[int], char_index: int) -> int:
    byte = 2 * char_index
    cl = byte // vol.cluster_bytes
    within = byte % vol.cluster_bytes
    if cl >= len(chain):
        raise ValueError("char index past end of chain")
    return vol.cluster_off(chain[cl]) + within


def main(argv: list[str]) -> int:
    check_only = "--check" in argv

    app = xhalf.load_slice("app")  # fails closed on size/SHA mismatch
    upd = Container(UPD_RELPATH, UPD_SHA256, UPD_SIZE)

    check("C1", app.size == APP_SIZE and app.sha256 == APP_SHA256,
          "APP slice %d B sha %s" % (app.size, app.sha256[:16]))
    check("C2", upd.size == UPD_SIZE, "2.00 container %d B sha %s" % (upd.size, UPD_SHA256[:16]))

    vol = VolumeA(upd)
    check("C3", vol.geometry_ok(),
          "volume A BPB geometry bps=%d spc=%d nfat=%d spf=%d root=%d data=0x%X"
          % (vol.bps, vol.spc, vol.nfat, vol.spf, vol.root_entries, vol.data_off))
    check("C4", VOL_A_START == 0xA3D20 and VOL_A_END == 0x78A3D20,
          "volume A absolute range [0x%X,0x%X)" % (VOL_A_START, VOL_A_END))

    # --- TXT directory and the English pair --------------------------------
    entries = vol.dir_entries(TXT_DIR_CLUSTER)
    eng = None
    offs = None
    for e in entries:
        if e["lfn"]:
            continue
        lname = (e.get("lfn_name") or "").lower()
        if e["name83"].upper() == ENG_83 or lname == "eng.txt":
            eng = e
        if lname == "offset_eng.txt":
            offs = e
    check("C5", eng is not None and eng["size"] == ENG_SIZE,
          "TXT/ENG entry cluster=%s size=%s (expected %d)"
          % (eng["first"] if eng else None, eng["size"] if eng else None, ENG_SIZE))
    check("C6", offs is not None and offs["size"] == OFFSET_SIZE,
          "TXT/offset entry cluster=%s size=%s (expected %d)"
          % (offs["first"] if offs else None, offs["size"] if offs else None, OFFSET_SIZE))

    if eng is None or offs is None:
        upd.close()
        app.close()
        return report(check_only)

    eng_chain = vol.chain(eng["first"])
    off_chain = vol.chain(offs["first"])
    check("C7", len(eng_chain) * vol.cluster_bytes >= ENG_SIZE,
          "ENG chain %d clusters covers %d B" % (len(eng_chain), ENG_SIZE))
    check("C8", len(off_chain) * vol.cluster_bytes >= OFFSET_SIZE,
          "offset chain %d clusters covers %d B" % (len(off_chain), OFFSET_SIZE))

    eng_blob = vol.read_file(eng["first"], ENG_SIZE)
    off_blob = vol.read_file(offs["first"], OFFSET_SIZE)
    check("C9", eng_blob[:2] == b"\xff\xfe", "ENG.txt starts with UTF-16LE BOM")
    try:
        eng_text = eng_blob.decode("utf-16-le")
        ok = True
    except UnicodeDecodeError:
        eng_text = ""
        ok = False
    check("C10", ok and len(eng_text) > 1000,
          "ENG.txt decodes as UTF-16LE (%d code units)" % len(eng_text))

    recs = [off_blob[i : i + OFFSET_RECORD] for i in range(0, OFFSET_SIZE, OFFSET_RECORD)]
    good = sum(1 for r in recs if re.fullmatch(rb"[0-9a-f]{4}\r\n", r) is not None)
    check("C11", good == len(recs),
          "offset table %d/%d records match ^[0-9a-f]{4}\\r\\n$" % (good, len(recs)))
    values = [int(r[:4], 16) for r in recs if re.fullmatch(rb"[0-9a-f]{4}\r\n", r)]
    check("C12", len(values) == 1198 and values and values[0] == 0 and values == sorted(values),
          "offset values %d, first 0x%X, monotonic, last 0x%X"
          % (len(values), values[0], values[-1]) if values else "no offset values")
    if values:
        check("C13", values[-1] < len(eng_text),
              "last offset 0x%X < text length %d" % (values[-1], len(eng_text)))
    # The runtime text buffer is the file minus the 2-byte BOM (0x401F812C:
    # seek 2, read size-2).  In that buffer the table is exact:
    # value[k] = start of line k, and (value[k+1] - 2 - value[k]) = len(line k).
    runtime = eng_text[1:]  # drop the BOM
    starts = [0]
    i = 0
    while True:
        j = runtime.find("\r\n", i)
        if j < 0:
            break
        starts.append(j + 2)
        i = j + 2
    lines = runtime.split("\r\n")
    exact = bool(values) and len(values) == len(starts) - 1 and list(values) == starts[: len(values)]
    lengths_ok = exact and all(
        values[k + 1] - 2 - values[k] == len(lines[k]) for k in range(len(values) - 1)
    )
    check("C13b", bool(exact and lengths_ok),
          "ID k = line k of the BOM-stripped text for all %d records "
          "(value[k]=line start; next-2-cur=len(line))" % len(values))

    # The label needles exist in the volume text (this is the text inventory).
    for lab in LABEL_NEEDLES:
        pos = eng_text.find(lab)
        if pos < 0:
            check("C14:%s" % lab, False, "label not found in ENG.txt")
            continue
        abs_off = blob_char_to_container_off(vol, eng_chain, pos)
        back = upd.read(abs_off, 2 * len(lab)).decode("utf-16-le")
        check(
            "C14:%s" % lab,
            back == lab and VOL_A_START <= abs_off < VOL_A_END,
            "ENG.txt char 0x%X -> container [0x%X,0x%X) -> %r"
            % (pos, abs_off, abs_off + 2 * len(lab), back),
        )

    eng_abs_start = vol.cluster_off(eng_chain[0])
    eng_abs_end = vol.cluster_off(eng_chain[-1]) + vol.cluster_bytes
    off_abs_start = vol.cluster_off(off_chain[0])
    off_abs_end = vol.cluster_off(off_chain[-1]) + vol.cluster_bytes
    check("C15",
          VOL_A_START <= eng_abs_start < eng_abs_end <= VOL_A_END
          and VOL_A_START <= off_abs_start < off_abs_end <= VOL_A_END,
          "ENG [0x%X,0x%X) offset table [0x%X,0x%X) inside volume A"
          % (eng_abs_start, eng_abs_end, off_abs_start, off_abs_end))

    # --- APP negative: the label text is not in the image ------------------
    app_blob = app.read(0, app.size)
    app_lower = app_blob.lower()
    for lab in LABEL_NEEDLES:
        a = app_blob.find(lab.encode("ascii"))
        u = app_blob.find(lab.encode("utf-16-le"))
        check(
            "C16:%s" % lab,
            a < 0 and u < 0,
            "APP exact-case ascii=%s utf16=%s (both must be absent)"
            % (hex(a) if a >= 0 else "-", hex(u) if u >= 0 else "-"),
        )
    # Case-insensitive near-misses: exactly the two known debug strings, which
    # are printf formats/logs and not display labels.
    near_hits: dict[str, list[int]] = {}
    for lab in LABEL_NEEDLES:
        pat = lab.lower().encode("ascii")
        pos = app_lower.find(pat)
        if pos >= 0:
            near_hits[lab] = [0x40000000 + pos]
    expect_near = {"DATE/TIME": [0x40BD9537], "RESET ALL": [0x40AE3927]}
    check("C17", near_hits == expect_near,
          "case-insensitive near-misses %s (expected %s; both are debug logs)"
          % ({k: [hex(x) for x in v] for k, v in near_hits.items()},
             {k: [hex(x) for x in v] for k, v in expect_near.items()}))

    # --- instruction-level chain -----------------------------------------
    words_ok = True
    for va, expected, note in CHAIN_WORDS:
        got = u32(app.read(va - 0x40000000, 4))
        if got != expected:
            words_ok = False
            check("C18:%08X" % va, False, "word 0x%08X != 0x%08X (%s)" % (got, expected, note))
    check("C18", words_ok, "%d chain words re-decoded from the slice" % len(CHAIN_WORDS))

    t = xhalf.branch_target(u32(app.read(0x40222984 - 0x40000000, 4)), 0x40222984)
    check("C19", t == 0x401FA20C, "BL at 0x40222984 -> 0x%X (OSD text draw)" % t)
    t = xhalf.branch_target(u32(app.read(0x401F8754 - 0x40000000, 4)), 0x401F8754)
    check("C20", t == 0x401F81A0, "BL at 0x401F8754 -> 0x%X (language selector)" % t)

    # 34-entry jump table; no arm loads ENG.txt (English is the fallback arm).
    eng_arm_hits = 0
    tbl_ok = True
    for k in range(34):
        e = u32(app.read(0x401F81B0 + 4 * k - 0x40000000, 4))
        if not (0x401F8238 < e < 0x401F83D8):
            tbl_ok = False
        w0 = u32(app.read(e - 0x40000000, 4))
        imm = w0 & 0xFFF
        pc = e + 8
        pool = pc + imm if (w0 >> 23) & 1 else pc - imm
        val = u32(app.read(pool - 0x40000000, 4))
        if val == 0x40B1A868:
            eng_arm_hits += 1
    check("C21", tbl_ok and eng_arm_hits == 0,
          "34 arms in (0x401F8238,0x401F83D8); %d arms load ENG.txt "
          "(English is the out-of-range fallback at 0x401F8238)" % eng_arm_hits)
    fb0 = u32(app.read(0x401F8238 - 0x40000000, 4))
    fb1 = u32(app.read(0x401F823C - 0x40000000, 4))
    p0 = 0x401F8238 + 8 + (fb0 & 0xFFF)
    p1 = 0x401F823C + 8 + (fb1 & 0xFFF)
    s0 = app.read(u32(app.read(p0 - 0x40000000, 4)) - 0x40000000, 26).split(b"\x00")[0]
    s1 = app.read(u32(app.read(p1 - 0x40000000, 4)) - 0x40000000, 33).split(b"\x00")[0]
    check("C22", s0 == rb"A:\RO_RES\TXT\ENG.txt" and s1 == rb"A:\RO_RES\TXT\offset_ENG.txt",
          "fallback pool -> %r + %r" % (s0, s1))

    # --- T-377 follow-up: the concrete text-ID-swap candidate -----------------
    SWAP_VA = 0x40BDCD74          # array entry 5 of the AUTO POWER OFF option array
    ARRAY_VA = 0x40BDCD6A
    arr = [u16(app.read(ARRAY_VA - 0x40000000 + 2 * k, 2)) for k in range(6)]
    check("C28", arr == [282, 283, 284, 285, 286, 287],
          "AutoPowerOff option array 0x%X = %s (lines %s)"
          % (ARRAY_VA, arr, [lines[v][:12] for v in arr]))
    old_id = u16(app.read(SWAP_VA - 0x40000000, 2))
    check("C29", old_id == 287,
          "swap site 0x%X currently holds ID %d = %r" % (SWAP_VA, old_id, lines[old_id]))
    check("C30", lines[206] == "DATE/TIME" and lines[287] == "OFF",
          "target ID 206 = %r; old ID 287 = %r" % (lines[206], lines[287]))

    # The array address occurs exactly once as a 4-byte word in the slice:
    # the drawer's literal pool.  No MOVW/MOVT builds it.
    blob_words = app.read(0, app.size)
    word = struct.pack("<I", ARRAY_VA)
    occ = []
    i = 0
    while True:
        j = blob_words.find(word, i)
        if j < 0:
            break
        occ.append(0x40000000 + j)
        i = j + 1
    movw_hits = 0
    for a in range(0, app.size - 4, 4):
        w = u32(app.read(a, 4))
        if (w & 0x0FF00000) == 0x03000000 and (((w >> 16) & 0xF) << 12 | (w & 0xFFF)) == 0xCD6A:
            movw_hits += 1
        if (w & 0x0FF00000) == 0x03400000 and (((w >> 16) & 0xF) << 12 | (w & 0xFFF)) == 0x40BD:
            movw_hits += 1
    check("C31", occ == [0x4059683C] and movw_hits == 0,
          "array 0x%X referenced by exactly one word: 0x4059683C (drawer pool); "
          "no MOVW/MOVT builds it" % ARRAY_VA)

    # The drawer has exactly one BL caller, inside view 0x2e / sub-id 2.
    bl_hits = []
    for a in range(0, app.size - 4, 4):
        w = u32(app.read(a, 4))
        if (w >> 24) == 0xEB and xhalf.branch_target(w, 0x40000000 + a) == 0x405965D0:
            bl_hits.append(0x40000000 + a)
    # no MOVW/MOVT pair builds the drawer address either (so no indirect install)
    drawer_mov = 0
    for a in range(0, app.size - 4, 4):
        w = u32(app.read(a, 4))
        if (w & 0x0FF00000) == 0x03000000 and (((w >> 16) & 0xF) << 12 | (w & 0xFFF)) == 0x65D0:
            drawer_mov += 1
        if (w & 0x0FF00000) == 0x03400000 and (((w >> 16) & 0xF) << 12 | (w & 0xFFF)) == 0x4059:
            drawer_mov += 1
    check("C32", bl_hits == [0x4066E600] and drawer_mov == 0,
          "drawer 0x405965D0 has exactly one BL caller %s; no MOVW/MOVT builds its address"
          % [hex(x) for x in bl_hits])
    view2e = [u32(app.read(va - 0x40000000, 4)) for va in (0x4066CA88, 0x4066CA8C, 0x4066CA90)]
    sub2 = [u32(app.read(va - 0x40000000, 4)) for va in (0x4066E5B8, 0x4066E5F0)]
    check("C33",
          view2e == [0xE355002E, 0x1A001293, 0xEA0006C1] and sub2 == [0xE5940008, 0xE3500002],
          "reached only when view word [r4+4]=0x2e and sub-id [r4+8]=2 "
          "(cmp #0x2e / b 0x4066E59C; ldr [r4,#8] / cmp #2)")
    # update view is a different block (view 0x0e), with its own drawers
    view0e = [u32(app.read(va - 0x40000000, 4)) for va in (0x4066C8C0, 0x4066C8C4)]
    check("C34", view0e == [0xE355000E, 0x0A000395],
          "firmware-update view is 0x0e (block 0x4066D720), separate from 0x2e")

    # The boot-side language loader performs no text drawing.
    loader_ranges = [(0x401F8020, 0x401F8064), (0x401F8064, 0x401F80D0),
                     (0x401F80D0, 0x401F8164), (0x401F81A0, 0x401F83D8),
                     (0x401F86DC, 0x401F8780)]
    draw_entries = {0x401FA20C, 0x401FB8B0, 0x401F9CD0, 0x401FA158, 0x401FA12C}
    loader_draws = 0
    for lo, hi in loader_ranges:
        for a in range(lo, hi, 4):
            w = u32(app.read(a - 0x40000000, 4))
            if (w >> 24) == 0xEB and xhalf.branch_target(w, a) in draw_entries:
                loader_draws += 1
    check("C35", loader_draws == 0,
          "language loader bodies (0x401F8020-0x401F83D8, 0x401F86DC) contain 0 text-draw calls")

    # The shared power-off-temperature arrays are referenced by a PowerOn drawer
    # (boot-path family): disqualified for the owner's condition.
    poweron_refs = []
    for site, expect in ((0x40597F74, 0x40BDCFBA), (0x40597F84, 0x40BDCFBE),
                         (0x40598558, 0x40BDCFBA), (0x40598568, 0x40BDCFBE)):
        w = u32(app.read(site - 0x40000000, 4))
        imm = w & 0xFFF
        pool = site + 8 + imm if (w >> 23) & 1 else site + 8 - imm
        if u32(app.read(pool - 0x40000000, 4)) == expect:
            poweron_refs.append(site)
    check("C36", poweron_refs == [0x40597F74, 0x40597F84, 0x40598558, 0x40598568],
          "0x40BDCFBA/BE are shared by 0x40597F48 and the PowerOn drawer 0x4059852C "
          "(boot family; disqualified)")

    # C23 (index scan) is below; first the cross-version presence check.
    for ver, rel, sha, size in CROSS_VERSIONS:
        try:
            other = Container(rel, sha, size)
            ovol = VolumeA(other)
            oeng = None
            for e in ovol.dir_entries(CROSS_TXT_DIR_CLUSTER):
                if not e["lfn"] and e["name83"].upper() == ENG_83:
                    oeng = e
                    break
            if oeng is None:
                check("C24:%s" % ver, False, "TXT/ENG entry not found")
            else:
                otxt = ovol.read_file(oeng["first"], oeng["size"]).decode("utf-16-le", "replace")
                check("C24:%s" % ver,
                      ovol.geometry_ok() and "POWER MANAGEMENT" in otxt
                      and VOL_A_START <= ovol.cluster_off(oeng["first"]) < VOL_A_END,
                      "%s ENG.txt %d B at [0x%X,..) inside volume A, label present"
                      % (ver, oeng["size"], ovol.cluster_off(oeng["first"])))
            other.close()
        except (SystemExit, ValueError, xhalf.ArtifactError) as exc:
            check("C24:%s" % ver, False, "cross-version read failed: %s" % exc)

    # Drawers that must resolve text through the same layer: settings screens and
    # the firmware-update screens.  Each body must contain a BL to a text entry.
    text_entries = {0x401F9CD0, 0x401FA20C, 0x401FB8B0, 0x401FA158, 0x401FA12C}
    drawer_bodies = [
        ("settings:DisplaySet", 0x402223D0, 0x40222A2C),
        ("settings:SetupMenu", 0x40225740, 0x4022586C),
        ("settings:AutoPowerOff", 0x40597F48, 0x4059831C),
        ("update:VerUpPowerMsg", 0x4058E990, 0x4058EBC0),
        ("update:VerUpProcess", 0x4058EBD0, 0x4058EECC),
        ("update:VerUpCancel", 0x4058F9FC, 0x4058FBC4),
    ]
    for name, start, end in drawer_bodies:
        hits = []
        for a in range(start, end, 4):
            w = u32(app.read(a - 0x40000000, 4))
            if (w >> 24) != 0xEB:
                continue
            tgt = xhalf.branch_target(w, a)
            if tgt in text_entries:
                hits.append((a, tgt))
        check("C25:%s" % name, bool(hits),
              "%s [0x%X,0x%X): %d BL to a text entry%s"
              % (name, start, end, len(hits),
                 (" (first 0x%X->0x%X)" % hits[0]) if hits else ""))

    # APP-rodata text-ID arrays used by the two power-off-temperature drawers.
    id_pair = [u16(app.read(0x40BDCFBA - 0x40000000 + 2 * k, 2)) for k in range(2)]
    id_quad = [u16(app.read(0x40BDCFBE - 0x40000000 + 2 * k, 2)) for k in range(4)]
    check("C26", id_pair == [445, 446] and id_quad == [437, 438, 439, 440],
          "APP rodata ID arrays: 0x40BDCFBA=%s 0x40BDCFBE=%s" % (id_pair, id_quad))
    # both drawers reference both arrays (two screens share them)
    ref_ok = True
    for site, expect in ((0x40597F74, 0x40BDCFBA), (0x40597F84, 0x40BDCFBE),
                         (0x40598558, 0x40BDCFBA), (0x40598568, 0x40BDCFBE)):
        w = u32(app.read(site - 0x40000000, 4))
        imm = w & 0xFFF
        pool = site + 8 + imm if (w >> 23) & 1 else site + 8 - imm
        val = u32(app.read(pool - 0x40000000, 4))
        ref_ok = ref_ok and val == expect
    check("C27", ref_ok,
          "array refs: 0x40597F74/0x40598558 -> 0x40BDCFBA, 0x40597F84/0x40598568 -> 0x40BDCFBE")

    # No literal-string draw path: no `ldr r0,=<printable rodata>` in the 8
    # words before any BL into the OSD text entries, across all callers.
    try:
        idx = xhalf.FunctionIndex()
        n_callers = 0
        n_literal = 0
        text_entries = {0x401FA20C, 0x401FB8B0, 0x401FA158, 0x401FA12C}
        for rec in idx.all():
            if not (set(rec.get("callees", [])) & text_entries):
                continue
            n_callers += 1
            start = rec["va"]
            end = max(r[1] for r in rec["ranges"])
            code = app.read(start - 0x40000000, min(end - start, 0x1000))
            for i in range(0, len(code) - 4, 4):
                w = u32(code, i)
                if (w >> 24) != 0xEB:
                    continue
                tgt = xhalf.branch_target(w, start + i)
                if tgt not in text_entries:
                    continue
                for j in range(max(0, i - 32), i, 4):
                    wj = u32(code, j)
                    if (wj & 0x0F7F0000) != 0x051F0000:  # ldr r0,[pc,#imm]
                        continue
                    imm = wj & 0xFFF
                    site = start + j
                    pool = site + 8 + imm if (wj >> 23) & 1 else site + 8 - imm
                    if not (0x40000000 <= pool < 0x40000000 + app.size - 4):
                        continue
                    val = u32(app.read(pool - 0x40000000, 4))
                    if not (0x40000000 <= val < 0x40000000 + app.size):
                        continue
                    raw = app.read(val - 0x40000000, 24).split(b"\x00")[0]
                    if len(raw) >= 4 and all(32 <= b < 127 for b in raw):
                        n_literal += 1
        check("C23", n_callers > 100 and n_literal == 0,
              "%d functions call the OSD text entries; %d pass a literal printable "
              "rodata pointer via r0" % (n_callers, n_literal))
    except (xhalf.ArtifactError, ValueError) as exc:
        check("C23", False, "index/scan unavailable: %s" % exc)

    upd.close()
    app.close()
    return report(check_only)


def report(check_only: bool) -> int:
    failures = [c for c in CHECKS if not c[1]]
    total = len(CHECKS)
    if not check_only:
        for cid, ok, detail in CHECKS:
            print("%s %-28s %s" % ("PASS" if ok else "FAIL", cid, detail))
    else:
        for cid, ok, detail in failures:
            print("FAIL %-28s %s" % (cid, detail))
    print("%d checks, %d PASS, %d FAIL" % (total, total - len(failures), len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
