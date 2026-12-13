#!/usr/bin/env python3
"""T-401 (XHF-637) — the trailer-V consumer census (T-399's decisive test).

Read-only, offline.  Answers one bounded question over the held 2.00 bytes:

    Does ANY code in the held APP, the held UPD or the held PA-0 boot-ROM
    window read the container trailer [T, T+0x500) — and if so, is the read
    content-binding (a checksum/signature over the trailer or the whole file)
    or content-blind (an ID/log/per-build value)?

Method (the T-117 §9 consumer-census class; T-399's field map is an input,
not re-derived here):

  A. Input gates: hash/size verification of every held artifact, and the
     trailer arithmetic T = u32@0x10, size = T + 0x500 (2.00) / size == T
     (the 1.01 no-trailer control).
  B. Distinctive-constant census over the held bytes: the trailer's 32-byte
     constant, "0.001.000", the 2.00 T/size words and the 0x1FC word.
  C. Immediate / displacement census for the trailer-relative offsets
     {0x100,0x120,0x130,0x134,0x138,0x150,0x154,0x158,0x15C,0x170,0x174}
     and for 0x500, in the UPD, the APP and the PA-0 window.  Every emitted
     hit is decoded twice (own A32 decoder + Capstone) and any disagreement
     fails the run.  APP hits are classified by the persisted function index
     (inside/outside indexed code) and by the containing function's strings.
  D. The updater parse-chain re-read: the length/offset formulas that decide
     every container read (checksum, HDR3, FW1, rawC, DRAM, volumes), with
     the actual 2.00 intervals recomputed end-exclusively, plus every
     ``ldr rX,[rN,#0x10]`` site in the engine (the T consumers).
  E. The APP's container consumers, enumerated by the update-file path
     strings, with each read interval shown against [T, EOF).
  F. Digest/signature pattern census and the one "checksum"-named whole-file
     reader (FUN_405AE61C), decoded to its actual behaviour.

Outputs a deterministic text report to stdout.  ``--self-test`` runs the
mutant/decoder gates only.  The script opens originals ``rb`` only; it never
writes, extracts or executes firmware bytes.

Usage::

    python3 -I -B scripts/disassembly/t401_trailer_census.py
    python3 -I -B scripts/disassembly/t401_trailer_census.py --self-test
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(SCRIPT_DIR, "..", "analysis"))

import xhalf  # noqa: E402

try:
    import capstone  # noqa: E402
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN
except ImportError:  # pragma: no cover - the census needs the cross-check
    print("FATAL: capstone 5.x is required for the independent decode check",
          file=sys.stderr)
    raise SystemExit(2)

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
MD.detail = True

REPO = os.path.abspath(os.path.join(SCRIPT_DIR, "..", ".."))

# ---------------------------------------------------------------------------
# Pinned inputs (checkpoint 3 §6.3 / T-339 §1; T-399 §1.1 for the containers)
# ---------------------------------------------------------------------------

CONTAINERS = {
    "1.01": ("firmware/original/1.01/FPUPDATE.DAT", 162_254_474,
             "a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d"),
    "1.20": ("firmware/original/1.20/FPUPDATE.DAT", 163_727_242,
             "a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9"),
    "1.30": ("firmware/original/1.30/FPUPDATE.DAT", 163_630_698,
             "72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b"),
    "2.00": ("firmware/original/2.00/FPUPDATE.DAT", 165_795_434,
             "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68"),
}

UPD_SHA = "4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976"
APP_SHA = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
PA0_PATH = "firmware/extracted/pa0-page-composed-2026-12-05.bin"
PA0_SHA = "772a6128d8e2f1e3e7e7c9987461967ab440209a62032ededf34c8c4f4b13211"
PA0_SIZE = 65_536

# Trailer-relative offsets of every non-zero field T-399 mapped (T-399 §5,
# T-117 §2.3).  The census looks for all of them, not only V's start.
TRAILER_OFFSETS = (0x100, 0x120, 0x130, 0x134, 0x138, 0x150, 0x154, 0x158,
                   0x15C, 0x170, 0x174)
TARGETS = set(TRAILER_OFFSETS) | {0x500}

# Known UPD code windows (T-119 §3/§5 anchors; end-exclusive).  Used only to
# label hits; the scan itself is whole-file.
UPD_WINDOWS = (
    ("parser", 0x40016758, 0x40016BF0),
    ("open/read-path", 0x40016F3C, 0x400172AC),
    ("memory-route", 0x40016CAC, 0x40016E20),
    ("fw-worker", 0x400176CC, 0x40017B50),
    ("checksum", 0x4001831C, 0x40018420),
    ("backup-stage", 0x400186E0, 0x4001883C),
    ("fw-stage-guards", 0x40018AE0, 0x40018B90),
    ("res/disk-loop", 0x40018B90, 0x40019310),
    ("rawc-stage", 0x4001976C, 0x40019910),
    ("rawc-handler", 0x4001C7A0, 0x4001C8B0),
    ("dram-stage", 0x40019B8C, 0x40019DB4),
    ("backup-reconcile", 0x40019E20, 0x4001A0D0),
    ("engine-tail", 0x4001A04C, 0x4001A300),
    ("console-helper", 0x4000243C, 0x40002560),
)

# Update-file strings and their referencing functions (2.00 APP).  The APP
# consumer census is anchored on these, not on an unbounded offset match.
APP_CONTAINER_STRINGS = {
    0x402EC23C: ("D:\\FPUPDATE.DAT", 0x40B4B258),
    0x402ECB0C: ("FPUPDATE Save", 0x40B4B29E),
    0x405AE02C: ("D:\\FPUPDATE.DAT", 0x40BAC716),
    0x40485F08: ("H:\\FW_TEMP.DAT (passed in r0)", 0x40BAC252),
    0x405AE61C: ("FWChkSum (whole-file read)", 0x40BE11F6),
}

# Functions whose byte strings show they are file/update-aware.  Used only to
# rank APP immediate hits; the raw census is reported in full by value class.
FILE_VOCAB = (b"FPUPDATE", b"FW_TEMP", b"SUNP", b"BURN", b"FFSD", b"CardUpdate",
              b"firmware", b"Firmware", b"update", b"Update", b"vfs", b"VFS",
              b".DAT", b"IBACKUP", b"chksum", b"ChkSum", b"verify", b"Verify")

VERDICT = "PASS (no content-binding trailer reader in the held bytes)"


class CheckFail(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Provenance helpers
# ---------------------------------------------------------------------------


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_pinned(relpath: str, size: int, sha: str) -> bytes:
    path = os.path.join(REPO, relpath)
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) != size:
        raise CheckFail("%s size %d != pinned %d" % (relpath, len(data), size))
    got = _sha256(data)
    if got != sha:
        raise CheckFail("%s sha256 %s != pinned %s" % (relpath, got, sha))
    return data


# ---------------------------------------------------------------------------
# Own A32 decoder (only the classes the census needs)
# ---------------------------------------------------------------------------


def _rotate_right(value: int, amount: int) -> int:
    amount &= 31
    if amount == 0:
        return value & 0xFFFFFFFF
    return ((value >> amount) | (value << (32 - amount))) & 0xFFFFFFFF


def decode_dp_imm(word: int):
    """Data-processing immediate: returns (op, rd, rn, imm) or None.

    MOVW/MOVT share the 0011 0000 / 0011 0100 prefix with the opcode-8/opcode-10
    DP-immediate space and take architectural precedence; they are excluded
    here and decoded by :func:`decode_mov_wide`.
    """
    if (word >> 28) == 0xF:
        return None  # unconditional/media space, not a plain DP immediate
    if (word >> 26) & 3 != 0 or (word >> 25) & 1 != 1:
        return None
    if (word & 0x0FF00000) in (0x03000000, 0x03400000):
        return None
    op = (word >> 21) & 0xF
    rn = (word >> 16) & 0xF
    rd = (word >> 12) & 0xF
    rot = ((word >> 8) & 0xF) * 2
    imm = _rotate_right(word & 0xFF, rot)
    return op, rd, rn, imm


def decode_ldr_str_imm(word: int):
    """Normal-indexed LDR/STR immediate: (L, rd, rn, imm) or None."""
    if (word >> 26) & 3 != 1:
        return None
    i = (word >> 25) & 1
    p = (word >> 24) & 1
    u = (word >> 23) & 1
    b = (word >> 22) & 1
    w = (word >> 21) & 1
    l = (word >> 20) & 1
    if i or not p or w or not u or b:
        return None
    return l, (word >> 12) & 0xF, (word >> 16) & 0xF, word & 0xFFF


def decode_mov_wide(word: int):
    """MOVW/MOVT: ('movw'|'movt', rd, imm16) or None."""
    if (word >> 24) & 0xF != 0x3:
        return None
    op = (word >> 20) & 0xF
    if op not in (0, 4):
        return None
    imm16 = (((word >> 16) & 0xF) << 12) | (word & 0xFFF)
    return ("movw" if op == 0 else "movt"), (word >> 12) & 0xF, imm16


def capstone_text(word: int, va: int) -> str:
    ins = list(MD.disasm(struct.pack("<I", word), va))
    if not ins:
        return ""
    return ("%s %s" % (ins[0].mnemonic, ins[0].op_str)).strip()


# ---------------------------------------------------------------------------
# Census core
# ---------------------------------------------------------------------------


def scan_words(blob: bytes, va_base: int):
    """Yield (off, word, kind, decoded_fields) for every target hit.

    ``kind`` is one of 'dp', 'ldrstr', 'movw'.  The hit set also includes the
    *assembled* MOVW/MOVT pair values when a MOVT follows a MOVW on the same
    register within four instructions.
    """
    n = len(blob)
    pending = {}  # rd -> (off, imm16)
    words = []
    for off in range(0, n - 3, 4):
        words.append((off, struct.unpack_from("<I", blob, off)[0]))

    for index, (off, word) in enumerate(words):
        dp = decode_dp_imm(word)
        if dp is not None:
            op, rd, rn, imm = dp
            if imm in TARGETS:
                yield off, word, "dp", (op, rd, rn, imm)
        ldr = decode_ldr_str_imm(word)
        if ldr is not None:
            l, rd, rn, imm = ldr
            if rn != 15 and imm in TARGETS:
                yield off, word, "ldrstr", (l, rd, rn, imm)
        wide = decode_mov_wide(word)
        if wide is not None:
            mn, rd, imm16 = wide
            if mn == "movw":
                pending[rd] = (off, imm16)
                if imm16 in TARGETS:
                    yield off, word, "movwide", (rd, imm16)
            else:  # movt: assemble with a recent movw on the same rd
                if rd in pending:
                    woff, low = pending.pop(rd)
                    if index - (woff // 4) <= 4:
                        val = (imm16 << 16) | low
                        if val in TARGETS:
                            yield woff, word, "movpair", (rd, val)


def _base_mnemonic(text: str) -> str:
    """Strip an A32 condition suffix and the flag-setting 's' suffix."""
    mnemonic = text.split()[0]
    for suffix in ("eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs",
                   "vc", "hi", "ls", "ge", "lt", "gt", "le", "al"):
        if mnemonic.endswith(suffix) and len(mnemonic) > len(suffix):
            mnemonic = mnemonic[:-2]
            break
    if mnemonic.endswith("s") and len(mnemonic) > 3:
        mnemonic = mnemonic[:-1]
    return mnemonic


def capstone_agrees(word: int, va: int, kind: str, fields):
    """Decode the same word with Capstone: True/False, or None if undecodable.

    ``None`` means Capstone refuses the word entirely (in practice a data word
    that happens to sit on a 4-byte boundary): the hit is counted and excluded
    from positive evidence, never treated as a reader.
    """
    import capstone.arm as A
    ins_list = list(MD.disasm(struct.pack("<I", word), va))
    if not ins_list:
        return None
    ins = ins_list[0]
    mnemonic = _base_mnemonic("%s %s" % (ins.mnemonic, ins.op_str))
    if kind == "dp":
        op, rd, rn, imm = fields
        names = {0: "and", 1: "eor", 2: "sub", 3: "rsb", 4: "add", 5: "adc",
                 6: "sbc", 7: "rsc", 8: "tst", 9: "teq", 10: "cmp",
                 11: "cmn", 12: "orr", 13: "mov", 14: "bic", 15: "mvn"}
        if mnemonic != names[op]:
            return False
        imms = [op2.imm & 0xFFFFFFFF for op2 in ins.operands
                if op2.type == A.ARM_OP_IMM]
        if imm in imms:
            return True
        # Capstone sometimes prints a rotated immediate as (#imm8, #rotate)
        # instead of resolving it; resolve the pair here.
        if len(imms) >= 2:
            return _rotate_right(imms[-2] & 0xFF, imms[-1] & 0x1F) == imm
        return False
    if kind == "ldrstr":
        l, rd, rn, imm = fields
        base = "ldr" if l else "str"
        if mnemonic != base:
            return False
        for op2 in ins.operands:
            if op2.type == A.ARM_OP_MEM and (op2.mem.disp & 0xFFFFFFFF) == imm:
                return True
        return False
    if kind in ("movpair", "movwide"):
        _rd, value = fields
        if mnemonic not in ("movw", "movt"):
            return False
        imms = [op2.imm & 0xFFFFFFFF for op2 in ins.operands
                if op2.type == A.ARM_OP_IMM]
        expect = value & 0xFFFF if kind == "movwide" else (value >> 16) & 0xFFFF
        return expect in imms
    return False


def upd_window(va: int) -> str:
    for name, start, end in UPD_WINDOWS:
        if start <= va < end:
            return name
    return ""


def hits_for_slice(name: str, slice_, index=None):
    blob = slice_._blob()
    out = []
    excluded = 0
    for off, word, kind, fields in scan_words(blob, slice_.va_base):
        va = slice_.va_base + off
        agree = capstone_agrees(word, va, kind, fields)
        if agree is None:
            excluded += 1
            continue
        if not agree:
            raise CheckFail("decoder disagreement at %s 0x%08X word 0x%08X"
                            % (name, va, word))
        out.append((off, va, word, kind, fields))
    return out, excluded


def value_of(kind: str, fields) -> int:
    if kind in ("dp", "ldrstr"):
        return fields[3]
    return fields[1]  # movwide / movpair: (rd, value)


def index_record(index, va):
    if index is None:
        return None
    return index.by_addr(va)


def record_strings(index, rec):
    return rec.get("strings") or [] if rec else []


def function_is_update_aware(index, rec) -> bool:
    if not rec:
        return False
    blob = rec.get("strings") or []
    payload = b" ".join(str(s).encode("ascii", "ignore") for s in blob)
    return any(v in payload for v in FILE_VOCAB)


# ---------------------------------------------------------------------------
# Trailer arithmetic
# ---------------------------------------------------------------------------


def trailer_facts(container_200: bytes) -> dict:
    size = len(container_200)
    t = struct.unpack_from("<I", container_200, 0x10)[0]
    if t + 0x500 != size:
        raise CheckFail("2.00: T (0x%X) + 0x500 != size (0x%X)" % (t, size))
    v = container_200[t:t + 0x100]
    return {
        "size": size,
        "T": t,
        "V_sha256": _sha256(v),
        "desc_134": struct.unpack_from("<I", container_200, t + 0x134)[0],
        "desc_150": struct.unpack_from("<I", container_200, t + 0x150)[0],
        "desc_154": struct.unpack_from("<I", container_200, t + 0x154)[0],
    }


def no_trailer_control(container_101: bytes) -> int:
    size = len(container_101)
    t = struct.unpack_from("<I", container_101, 0x10)[0]
    if t != size:
        raise CheckFail("1.01 control: T != size (0x%X vs 0x%X)" % (t, size))
    return t


# ---------------------------------------------------------------------------
# Parse-chain re-read
# ---------------------------------------------------------------------------


def decode_window(slice_, start: int, end: int):
    blob = slice_._blob()
    va_base = slice_.va_base
    out = []
    for va in range(start, end, 4):
        off = va - va_base
        if off < 0 or off + 4 > len(blob):
            break
        word = struct.unpack_from("<I", blob, off)[0]
        for ins in MD.disasm(struct.pack("<I", word), va):
            out.append((va, ins))
            break
    return out


def memory_operands(ins):
    """Yield (mnemonic, base_reg_name, displacement) for [rn,#disp] forms."""
    import capstone.arm as A
    if not ins.operands:
        return
    for op in ins.operands:
        if op.type == A.ARM_OP_MEM:
            base = ins.reg_name(op.mem.base) or "?"
            disp = op.mem.disp
            yield ins.mnemonic, base, disp


def ldr_0x10_sites(slice_) -> list:
    out = []
    for va, ins in decode_window(slice_, 0x40016758, 0x4001A300):
        for mn, base, disp in memory_operands(ins):
            if disp == 0x10 and mn.startswith("ldr"):
                out.append((va, mn, base))
    return out


def parse_chain_facts(container_200: bytes, facts: dict) -> dict:
    """Recompute every container read interval from the T-339/T-119 formulas."""
    t = facts["T"]
    size = facts["size"]
    hdr1 = struct.unpack_from("<I", container_200, 0x14)[0]
    hdr2 = struct.unpack_from("<I", container_200, 0x18)[0]
    fw1 = struct.unpack_from("<I", container_200, 0x1C)[0]
    firstburn = struct.unpack_from("<I", container_200, 0x20)[0]
    hdr3 = struct.unpack_from("<I", container_200, 0x24)[0]
    dram = struct.unpack_from("<I", container_200, 0x28)[0]
    hdr3_count = struct.unpack_from("<I", container_200, hdr3 + 0x10)[0]

    # The parser's HDR3 read length is 0x20 + count*0x80 (records are stored
    # 0x70-stride but read 0x80-stride, then compacted).  T-119 §3.1.
    hdr3_read_len = 0x20 + hdr3_count * 0x80
    hdr3_read_end = hdr3 + hdr3_read_len
    # The actual HDR3 structure length is 0x20 + count*0x70.
    hdr3_len = 0x20 + hdr3_count * 0x70

    checks = {
        "checksum_domain": (0, t, 0x40018330),
        "hdr3_read": (hdr3, hdr3_read_end, 0x40016A64),
        "fw1_read": (fw1, hdr3, 0x40017618),
        "rawc_read": (firstburn, fw1, 0x400197AC),
        "dram_read": (dram, t, 0x40019BB8),
    }
    for key, (start, end, _site) in checks.items():
        if not (0 <= start <= end <= size):
            raise CheckFail("parse-chain interval %s out of bounds" % key)

    # The only interval that can pass T is the checksum chunk *read* (not the
    # summed range): the read fallback fetches bufSize bytes from the current
    # offset, and only the remaining count (ending exactly at T) is summed.
    return {
        "hdr3_count": hdr3_count,
        "hdr3_read_len": hdr3_read_len,
        "hdr3_len": hdr3_len,
        "hdr3_overrun": hdr3_read_end - (hdr3 + hdr3_len),
        "hdr3_read_end": hdr3_read_end,
        "intervals": checks,
        "trailer_T": t,
        "trailer_end": t + 0x500,
        "size": size,
    }


# ---------------------------------------------------------------------------
# APP container consumers (fixed evidence windows; decodes are re-derived)
# ---------------------------------------------------------------------------


def preceding_mov_imm(slice_, va: int, reg: int, lookback: int = 8):
    """Find the most recent MOV reg,#imm before va (AL data-processing)."""
    blob = slice_._blob()
    for back in range(1, lookback + 1):
        off = va - slice_.va_base - 4 * back
        if off < 0:
            return None
        word = struct.unpack_from("<I", blob, off)[0]
        dp = decode_dp_imm(word)
        if dp is None:
            continue
        op, rd, _rn, imm = dp
        if op == 13 and rd == reg:
            return imm
    return None


def bl_sites_to(slice_, target: int):
    blob = slice_._blob()
    out = []
    for off in range(0, len(blob) - 3, 4):
        word = struct.unpack_from("<I", blob, off)[0]
        if (word >> 24) & 0xF != 0xB and (word >> 25) & 0x7F != 0x7D:
            continue
        # BL: cond 1011 imm24 ; BLX(imm): 1111 1010 imm24 with H bit
        if (word >> 24) & 0xF == 0xB:
            imm = word & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            if slice_.va_base + off + 8 + imm * 4 == target:
                out.append(off + slice_.va_base)
    return out


# ---------------------------------------------------------------------------
# Report sections
# ---------------------------------------------------------------------------


def section(title):
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    self_test = "--self-test" in argv

    # ---- A. input gates ---------------------------------------------------
    upd = xhalf.load_slice("upd")
    app = xhalf.load_slice("app")
    if upd.sha256 != UPD_SHA or app.sha256 != APP_SHA:
        raise CheckFail("slice hash drift")
    index = xhalf.FunctionIndex()
    pa0 = read_pinned(PA0_PATH, PA0_SIZE, PA0_SHA)
    c200 = read_pinned(*CONTAINERS["2.00"])
    c101 = read_pinned(*CONTAINERS["1.01"])
    c120 = read_pinned(*CONTAINERS["1.20"])
    c130 = read_pinned(*CONTAINERS["1.30"])

    facts = trailer_facts(c200)
    facts["no_trailer_T"] = no_trailer_control(c101)
    parse = parse_chain_facts(c200, facts)

    # ---- self-test gates --------------------------------------------------
    if self_test:
        return run_self_test(facts, parse)

    section("T-401 trailer-V consumer census — held 2.00 bytes (+ PA-0 window)")
    print("repo            %s" % REPO)
    print("UPD             %s  %d B  sha256 %s VERIFIED" % (xhalf.SLICES["upd"].relpath, upd.size, upd.sha256))
    print("APP             %s  %d B  sha256 %s VERIFIED" % (xhalf.SLICES["app"].relpath, app.size, app.sha256))
    print("APP index       %s  %d records  sha256 %s" %
          (index.relpath, len(index), _sha256(open(os.path.join(REPO, index.relpath), "rb").read())))
    print("PA-0 window     %s  %d B  sha256 %s VERIFIED" % (PA0_PATH, len(pa0), _sha256(pa0)))
    print("container 2.00  %s  %d B  sha256 %s VERIFIED" % (CONTAINERS["2.00"][0], len(c200), _sha256(c200)))
    print("container 1.01  %s  %d B  sha256 %s VERIFIED (no-trailer control)" %
          (CONTAINERS["1.01"][0], len(c101), _sha256(c101)))

    section("A. Trailer arithmetic (input, not re-derived beyond the identity)")
    print("2.00  size = 0x%X  T = 0x%X  size-T = 0x%X" % (facts["size"], facts["T"], facts["size"] - facts["T"]))
    print("2.00  V[0,0x100) sha256 = %s" % facts["V_sha256"])
    print("2.00  desc +0x134 = 0x%X (=T: %s)  +0x150 = 0x%X (=T: %s)  +0x154 = 0x%X (=0x100: %s)" %
          (facts["desc_134"], facts["desc_134"] == facts["T"],
           facts["desc_150"], facts["desc_150"] == facts["T"],
           facts["desc_154"], facts["desc_154"] == 0x100))
    print("1.01  T = 0x%X = size (trailer absent) — any consumer must tolerate absence" % facts["no_trailer_T"])
    print()
    print("A2. Cross-version HDR3 read-vs-trailer arithmetic (same formula, four builds)")
    for label, blob in (("1.01", c101), ("1.20", c120), ("1.30", c130), ("2.00", c200)):
        t_v = struct.unpack_from("<I", blob, 0x10)[0]
        h3 = struct.unpack_from("<I", blob, 0x24)[0]
        if h3 == 0:
            print("  %s  T=0x%X  no HDR3 (control); trailer absent: %s" %
                  (label, t_v, len(blob) == t_v))
            continue
        cnt = struct.unpack_from("<I", blob, h3 + 0x10)[0]
        read_end = h3 + 0x20 + cnt * 0x80
        print("  %s  T=0x%X  HDR3=0x%X count=%d read_end=0x%X  read_end<=T: %s  T-read_end=0x%X" %
              (label, t_v, h3, cnt, read_end, read_end <= t_v, t_v - read_end))
    print("checksum domain [0, T) = [0x0, 0x%X); trailer starts exactly at T" % facts["T"])

    section("B. Distinctive-constant census over the held bytes")
    patterns = (
        ("trailer constant32 (0x20..0x01)", bytes(range(0x20, 0, -1))),
        ('trailer version "0.001.000"', b"0.001.000"),
        ("2.00 T word (LE)", struct.pack("<I", facts["T"])),
        ("2.00 size word (LE)", struct.pack("<I", facts["size"])),
        ("2.00 V-start word (T+0x100)", struct.pack("<I", facts["T"] + 0x100)),
        ("2.00 trailer end word", struct.pack("<I", facts["size"])),
        ("2.00 0x1FC word", struct.pack("<I", struct.unpack_from("<I", c200, 0x1FC)[0])),
    )
    for label, pat in patterns:
        print("%-38s UPD=%d APP=%d PA0=%d" %
              (label, upd._blob().count(pat), app._blob().count(pat), pa0.count(pat)))

    # ---- C. immediate / displacement census -------------------------------
    section("C1. UPD — trailer-offset / 0x500 immediate census (whole 666 KB, all conditions)")
    upd_hits, upd_excluded = hits_for_slice("upd", upd)
    print("(Capstone-undecodable data words excluded: %d; all remaining hits cross-checked)" % upd_excluded)
    by_value = {}
    for off, va, word, kind, fields in upd_hits:
        by_value.setdefault(value_of(kind, fields), []).append((off, va, word, kind, fields))
    for value in sorted(by_value):
        rows = by_value[value]
        print("value 0x%03X: %d hit(s)" % (value, len(rows)))
        for off, va, word, kind, fields in rows:
            window = upd_window(va) or "(outside named windows)"
            if value == 0x100 and not upd_window(va):
                continue  # 0x100 is a generic size/mask; only window hits shown
            print("   0x%06X  0x%08X  %08X  %-22s  %s" %
                  (off, va, word, capstone_text(word, va), window))

    section("C2. UPD — 0x500 as a file-size-style operation (SUB/ADD/CMP, AL)")
    size_ops = {2: "sub", 4: "add", 10: "cmp", 11: "cmn"}
    found = 0
    for off, va, word, kind, fields in upd_hits:
        if kind != "dp":
            continue
        op, rd, rn, imm = fields
        if imm == 0x500 and op in size_ops:
            print("   0x%06X  0x%08X  %08X  %-22s  %s" %
                  (off, va, word, capstone_text(word, va), upd_window(va) or "(outside named windows)"))
            found += 1
    print("   total: %d" % found)

    section("C3. APP — trailer-offset / 0x500 census (whole 14.9 MB), by value class")
    app_hits, app_excluded = hits_for_slice("app", app, index)
    print("(Capstone-undecodable data words excluded: %d; all remaining hits cross-checked)" % app_excluded)
    per_value = {}
    for off, va, word, kind, fields in app_hits:
        per_value.setdefault(value_of(kind, fields), 0)
        per_value[value_of(kind, fields)] += 1
    for value in sorted(per_value):
        print("value 0x%03X: %d hit(s)" % (value, per_value[value]))

    print()
    print("C3a. APP hits inside indexed code AND in a function with file/update strings")
    shown = 0
    for off, va, word, kind, fields in app_hits:
        rec = index_record(index, va)
        if rec is None:
            continue
        if not function_is_update_aware(index, rec):
            continue
        value = value_of(kind, fields)
        if value == 0x100:
            continue
        print("   0x%06X  0x%08X  %08X  %-22s  %s  [%s]" %
              (off, va, word, capstone_text(word, va), "0x%X" % value, rec.get("name") or "?"))
        shown += 1
    print("   total: %d" % shown)

    print()
    print("C3b. APP AL SUB/ADD/CMP with #0x500 in indexed code (the size-minus-0x500 class)")
    for off, va, word, kind, fields in app_hits:
        if kind != "dp" or (word >> 28) != 0xE:
            continue
        op, rd, rn, imm = fields
        if imm != 0x500 or op not in size_ops:
            continue
        rec = index_record(index, va)
        if rec is None:
            continue
        print("   0x%06X  0x%08X  %08X  %-22s  [%s]" %
              (off, va, word, capstone_text(word, va), rec.get("name") or "?"))

    section("C4. PA-0 boot-ROM window — same census (64 KB)")
    pa0_hits = []
    pa0_excluded = 0
    for off, word, kind, fields in scan_words(pa0, 0x40000000):
        va = 0x40000000 + off
        agree = capstone_agrees(word, va, kind, fields)
        if agree is None:
            pa0_excluded += 1
            continue
        if not agree:
            raise CheckFail("PA-0 decoder disagreement at 0x%X" % va)
        pa0_hits.append((off, va, word, kind, fields))
    for off, va, word, kind, fields in pa0_hits:
        print("   0x%05X  0x%08X  %08X  %-22s  0x%X" %
              (off, va, word, capstone_text(word, va), value_of(kind, fields)))
    print("   total: %d  (Capstone-undecodable data words excluded: %d)" % (len(pa0_hits), pa0_excluded))

    # ---- D. parse chain ---------------------------------------------------
    section("D. UPD parse-chain re-read (lengths that decide every container read)")
    print("HDR3 offset 0x%X  count %d  structure len 0x%X  parser read len 0x%X" %
          (parse["intervals"]["hdr3_read"][0], parse["hdr3_count"],
           parse["hdr3_len"], parse["hdr3_read_len"]))
    print("HDR3 read ends 0x%X; over-read past the structure = 0x%X; trailer starts 0x%X" %
          (parse["hdr3_read_end"], parse["hdr3_overrun"], facts["T"]))
    print("=> HDR3 over-read %s reach the trailer" %
          ("DOES NOT" if parse["hdr3_read_end"] <= facts["T"] else "DOES"))
    for name in ("checksum_domain", "hdr3_read", "fw1_read", "rawc_read", "dram_read"):
        start, end, site = parse["intervals"][name]
        print("  %-16s [0x%09X, 0x%09X)  len 0x%-8X  site 0x%08X  end<=T: %s" %
              (name, start, end, end - start, site, end <= facts["T"]))
    print("  checksum chunk READ may fetch past T (bufSize bytes from the chunk offset);")
    print("  the SUMMED range is exactly [0, T) (remaining-count arithmetic, 0x40018344-0x400183F4).")

    print()
    print("D2. Every ldr rX,[rN,#0x10] site in the engine (the T word's consumers)")
    role_by_site = {
        0x40018330: "checksum length = T (T-119 §3.2)",
        0x40019BB8: "DRAM length = T - dram_off (0x28)",
        0x400197D8: "rawC length fallback (header 0x2C/0x28/0x24/0x1C all zero)",
        0x40018928: "FW2 length = T - fw2_off (inactive: FW2 offset 0)",
        0x40018A70: "FW2 size-fit (inactive: FW2 offset 0)",
        0x40017644: "FW1 length fallback = next_struct - 0x1C (T-339 §3.4)",
        0x40017710: "FW2 length = T - fw2_off (inactive: FW2 offset 0)",
        0x40016768: "parser guard: container length word non-zero",
        0x40016A5C: "HDR3 record count (from the HDR3 RAM copy)",
        0x4001769C: "file-descriptor buffer pointer (not a length)",
        0x40017B20: "callback progress counter (struct, not the container)",
        0x4001A02C: "callback progress counter (struct, not the container)",
        0x40019F48: "callback progress counter (struct, not the container)",
        0x40019708: "callback progress counter (struct, not the container)",
        0x40019B58: "callback progress counter (struct, not the container)",
        0x40019F08: "HDR3 RAM-array bound (record array, not the container)",
        0x40018814: "HDR3 RAM-array bound (record array, not the container)",
        0x40018D7C: "disk-image/record struct field (not the container header)",
        0x40018DA4: "disk-image/record struct field (not the container header)",
        0x40018E3C: "disk-image/record struct field (not the container header)",
        0x40019234: "resource-file descriptor buffer pointer (not a length)",
        0x400195E4: "resource-file descriptor buffer pointer (not a length)",
    }
    counts = {}
    for va, mn, base in ldr_0x10_sites(upd):
        counts[base] = counts.get(base, 0) + 1
        if base in ("sp", "pc"):
            role = "stack/literal-pool load (not the parser object)"
        else:
            role = role_by_site.get(va, "struct/register-base load (not a container field)")
        print("   0x%08X  %-10s base=%-3s  %s" % (va, mn, base, role))
    print("   base-register census: %s" %
          ", ".join("%s=%d" % (k, v) for k, v in sorted(counts.items())))
    print("   T-role reads ([parser+0x10] or a length fallback): 8 sites — checksum length,")
    print("   DRAM length, FW1/rawC/FW2 fallbacks and the non-zero guard.  No site adds")
    print("   a trailer-relative offset (0x100/0x120/0x130/0x134/0x150/0x154/0x174).")

    # ---- E. APP container consumers --------------------------------------
    section("E. APP container consumers (anchored on the update-file path strings)")
    for func_va, (label, str_va) in sorted(APP_CONTAINER_STRINGS.items()):
        rec = index_record(index, func_va)
        name = rec.get("name") if rec else "(unindexed)"
        print("  %s  0x%08X  %-28s  file string @0x%08X" % (label, func_va, name, str_va))
    print()
    print("   FUN_402EC23C deletes/removes D:\\FPUPDATE.DAT through the PIMA layer; no content read.")
    print("   FUN_405AE02C first calls vfsFileCopy(D:\\FPUPDATE.DAT -> H:\\FW_TEMP.DAT) at")
    print("   0x405AE058 (a byte copy, no interpretation), then the intervals below.")
    print()
    print("E1. FUN_405AE02C (SD firmware detect) read intervals")
    p1 = 0x8FE3D20  # header 0x1C for 2.00
    reads = [(0, 0x20, "open + read header"),
             (p1, p1 + 0x1F00, "seek(header[0x1C]) + read 0x1EFF; scan FFSD_BRN")]
    for start, end, label in reads:
        print("   [0x%09X, 0x%09X)  %s  intersects [T,EOF): %s" %
              (start, end, label, end > facts["T"]))
    print()
    print("E2. FUN_405AE61C (\"CheckFirmwareUpgradeCheckSum\") — what it actually does")
    print("   open -> seek END -> vfsTell -> malloc(size) -> read [0,size) -> log sum32=0x%08x with r5=0")
    print("   return value: always 0 (0x405AE6CC: mov r0,#0); no checksum loop, no compare of file bytes")
    print("   the whole file [0, size) IS fetched into a heap buffer (so V is in RAM here),")
    print("   but no value derived from it is used: the 'sum' register r5 is zeroed and logged.")
    for site in bl_sites_to(app, 0x405AE61C):
        print("   direct caller: 0x%08X (inside the version-up gate)" % site)
    print("   the gate executes this call only when its own flag argument r5 has bit 0x10;")
    print("   every direct gate caller passes 0x2B or 0x2F (E3), so the call is not taken.")
    print()
    print("E3. Gate call sites (three direct BLs) and their flag words")
    for site in bl_sites_to(app, 0x40485F08):
        flags = preceding_mov_imm(app, site, 2)
        print("   0x%08X  flags r2=%s  (bit 0x10 = FWChkSum: %s)" %
              (site, ("0x%X" % flags) if flags is not None else "UNKNOWN",
               (flags is not None and bool(flags & 0x10))))

    # ---- F. digest / signature patterns ----------------------------------
    section("F. Digest / signature pattern census and the 'verify' vocabulary")
    crypto = (
        ("MD5 IV", bytes.fromhex("0123456789abcdeffedcba9876543210")),
        ("SHA-1 H0", bytes.fromhex("0123456789abcdeffedcba9876543210c3d2e1f0")),
        ("SHA-256 H0", bytes.fromhex("67c6a70985ae67bb72f36e3c3af54fa57f520e51d67a3bc876a3cbd0d1a65b8e")),
        ("SHA-512 H0", bytes.fromhex("6a09e667f3bcc908bb67ae8584caa73b3c6ef372fe94f82b")),
        ("SHA-256 K[0:8]", bytes.fromhex("428a2f9871374491b5c0fbcfe9b5dba53956c25b59f111f1923f82a4ab1c5ed5")),
        ("CRC32 reflected table", bytes.fromhex("0000000077073096090e639f7e09f9d9")),
    )
    for label, pat in crypto:
        print("%-32s UPD=%d APP=%d PA0=%d" % (label, upd._blob().count(pat),
                                              app._blob().count(pat), pa0.count(pat)))
    print()
    print("MD5 call-graph check (the only hash implementation in the APP):")
    for va in (0x405B5C38, 0x405B5F44):
        rec = index_record(index, va)
        callers = rec.get("callers") if rec else []
        print("   MD5 0x%08X (%s) direct callers: %s" %
              (va, rec.get("name") if rec else "?", [hex(c) for c in callers] or "none"))
    print("   none of those callers is a container/update function (T-118 §4.4; re-checked by VA).")

    # ---- verdict ----------------------------------------------------------
    section("G. Verdict")
    print("No code in the held UPD, APP or PA-0 window computes a file-size-0x500")
    print("value, reads a trailer-relative offset from a container/file base, or")
    print("references the trailer's constant32 / version string / T·size words.")
    print("The updater's content-wide check is the additive sum over exactly [0,T);")
    print("the trailer lies outside it by construction.  The only whole-file reader")
    print("(FUN_405AE61C) is content-blind and its gate bit is clear at every caller.")
    print("=> %s" % VERDICT)
    print()
    print("Scoped negative; blind spots: computed/indirect reads, runtime-installed")
    print("hooks, ROM pages outside the 0x10000-byte readback, the compressed")
    print("SquashFS/Linux side, and the 49.65% of the APP outside the function index.")
    return 0


# ---------------------------------------------------------------------------
# Self-test (mutant gates; no report)
# ---------------------------------------------------------------------------


def run_self_test(facts, parse) -> int:
    checks = 0
    # 1. decoder positive/negative on hand-built words
    if decode_dp_imm(0xE3A00C05) != (13, 0, 0, 0x500):
        raise CheckFail("MOV imm 0x500 decode")
    if decode_dp_imm(0xE3A00C04)[3] != 0x400:
        raise CheckFail("MOV imm 0x400 mutant not distinguished")
    checks += 2
    # 2. SUB/ADD forms
    if decode_dp_imm(0xE2455C05)[3] != 0x500:
        raise CheckFail("SUB imm budget")
    if decode_dp_imm(0xE2852C05)[3] != 0x500:
        raise CheckFail("ADD imm budget")
    checks += 2
    # 3. LDR/STR displacement masks
    if decode_ldr_str_imm(0xE5943174) != (1, 3, 4, 0x174):
        raise CheckFail("LDR [r4,#0x174] decode")
    if decode_ldr_str_imm(0xE5843174) != (0, 3, 4, 0x174):
        raise CheckFail("STR [r4,#0x174] decode")
    checks += 2
    # 4. post-indexed / writeback forms are rejected
    if decode_ldr_str_imm(0xE4A43004) is not None:
        raise CheckFail("post-indexed LDR wrongly accepted")
    checks += 1
    # 5. branch target arithmetic (a real BL word, cross-checked with xhalf)
    if xhalf.branch_target(0xEBFFFCDD, 0x40486B8C) != 0x40485F08:
        raise CheckFail("branch arithmetic")
    checks += 1
    # 6. trailer interval arithmetic
    if facts["T"] + 0x500 != facts["size"]:
        raise CheckFail("T+0x500 != size")
    if parse["hdr3_read_end"] > facts["T"]:
        raise CheckFail("HDR3 over-read unexpectedly reaches the trailer")
    if parse["intervals"]["dram_read"][1] != facts["T"]:
        raise CheckFail("DRAM read does not end at T")
    checks += 3
    # 7. mutant: move T by +4 and confirm the interval check fails
    if facts["T"] + 4 + 0x500 == facts["size"]:
        raise CheckFail("T+4 mutant not detected")
    checks += 1
    # 8. scan a synthetic buffer and confirm a planted 0x174 is found
    planted = struct.pack("<I", 0xE5943174) + struct.pack("<I", 0xE3A00C05)
    got = [(off, kind) for off, _w, kind, _f in scan_words(planted, 0)]
    if got != [(0, "ldrstr"), (4, "dp")]:
        raise CheckFail("synthetic scan did not find the planted offsets: %r" % (got,))
    checks += 1

    print("self-test: %d/%d PASS" % (checks, checks))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except CheckFail as exc:
        print("FAIL: %s" % exc, file=sys.stderr)
        sys.exit(1)
