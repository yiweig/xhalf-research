#!/usr/bin/env python3
"""T-245 — the read-out payload (menu item 2b): static design verification.

Deterministic, hash-pinned, read-only, offline.  It re-derives from the
2.00 APP slice every claim in ``research/disassembly/T-245-readout-payload.md``
about the first *exfiltration* payload for the FreeNode +0x890 hook:

  D1  the per-node snapshot words (node pointer, in-use next, tree links,
      hook-managed pending fields, cluster, rec, flags, and the free head the
      continuation will write) plus the record/VFS trailer words;
  D2  the output region inside the T-216 census-free gap, with the T-216
      census method RE-RUN over the exact extent, including the
      computed/chase/indirect/call-argument classes T-236's A1 omitted;
  D3  the A32 image (hand encoder == clang), the 16-byte install plan, the
      clobber discipline (only r2/r3/r12; r0/r1/lr/sp untouched) and the
      tail-branch into the installed hook 0x4005B90C;
  D4  the counter seed + n beside a saturating snapshot index;
  D5  the merged-recipe round shape and the exact read-back list;
  D6  the pre-declared outcomes, plus a FreeResource walk-model simulation
      that shows the expected output block for n = 0..12 (including n > cap);
  D7  the literal/branch/placement arithmetic, the dual encoder, and four
      deliberate mutations the checks must catch (F63).

Exit 0 = all checks PASS, mutations caught.  Exit 1 = a check failed.
Exit 2 = slice / index / dependency problem.

Usage::

    python3 -I scripts/disassembly/t245_readout_payload.py
    python3 -I scripts/disassembly/t245_readout_payload.py --check
    python3 -I scripts/disassembly/t245_readout_payload.py --no-clang
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ANALYSIS = os.path.normpath(os.path.join(HERE, "..", "analysis"))
for _p in (HERE, ANALYSIS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import xhalf  # noqa: E402

try:
    import t216_window_map as t216  # noqa: E402
except Exception as exc:  # pragma: no cover - dependency failure
    print(f"FAIL: cannot import the T-216 window map: {exc}")
    sys.exit(2)

# ---------------------------------------------------------------------------
# Provenance and geometry
# ---------------------------------------------------------------------------

APP_SHA256 = "80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923"
APP_SIZE = 0xE38400
INDEX_SHA256 = "323f6ed04818b07226d69912e5a008dab27c1e7365acc9f19bbcf806cdb322a5"

REC = 0x40E4DF02                 # 0x1027 window base (REC + uxth(P1))
WIN_END = 0x40E5DF11             # exclusive; last byte 0x40E5DF10 (T-221 §4)
GAP_LO, GAP_HI = 0x40E4E8B4, 0x40E4F118
POOL_BASE = 0x40E4F158
VFS = 0x40E4E8A0                 # the VFS object (NOT the hook's r0)
HOOK_SLOT = VFS + 0x890          # 0x40E4F130
HOOK_OFF = 0x122E                # the slot itself; its 16-B write block is 0x122A
HOOK_BLOCK_OFF = 0x122A
INSTALLED_HOOK = 0x4005B90C
MERGED_GADGET = 0x40002740
FAMILY = [0x4005B8E4, INSTALLED_HOOK, 0x4005B72C, 0x40E62C58]

A = 0x40E4E900                   # A mod 4 == 0 -> A32 entry
A_OFF = A - REC                  # 0x9FE
CODE_LEN = 0x118                 # 63 instructions + 7 literals
CODE_BLOCKS = 0x120 // 16        # 18 install commands of 16 B

OUT = 0x40E4EB00                 # OUT mod 64 == 0 (fresh D/I line)
OUT_OFF = OUT - REC              # 0xBFE
CAP = 8
SLOT = 44                        # 11 words per snapshot
OUT_LEN = 0x1A0                  # 8 slots + 0x38 trailer; 26 blocks
TRAILER = OUT + CAP * SLOT       # 0x40E4EC60

TAIL = INSTALLED_HOOK
MAGIC = 0x52454144               # "READ"
SEED = 0x5A5A0000
COUNTER_VA = TRAILER + 0x28      # OUT+0x188
INDEX_VA = TRAILER + 0x2C        # OUT+0x18C
LAST_VA = TRAILER + 0x30         # OUT+0x190

FREE = -1                        # sentinel: read [VFS+0x87C] (the free head)

# (slot offset, node offset / FREE / None, role)
NODE_FIELDS = [
    (0x00, None, "the freed node pointer r1 (self-location)"),
    (0x04, 0x00, "node->next: the in-use chain FreeNode is about to relink"),
    (0x08, 0x04, "node->sibling: the tree-unlink field"),
    (0x0C, 0x08, "node->first_child: directory payload head"),
    (0x10, 0x0C, "node->parent: tree position"),
    (0x14, 0x20, "node->pending head: the chain the installed hook flushes"),
    (0x18, 0x24, "node->pending count: the word the installed hook clears"),
    (0x1C, 0x38, "node->cluster: the on-card extent"),
    (0x20, 0x6C, "node->rec: the owning FS record (k=0 back-pointer)"),
    (0x24, 0x70, "node->flags: byte +0x70 worker, byte +0x71 directory"),
    (0x28, FREE, "VFS free head at this invocation (= the word FreeNode writes)"),
]

# (trailer offset, (base, offset), role)
TRAILER_WORDS = [
    (0x00, ("VFS", 0x87C), "pool free head before the first unlink (F0)"),
    (0x04, ("VFS", 0x880), "pool in-use head before the first unlink (U0)"),
    (0x08, ("VFS", 0x884), "pool stride (expect 0x2A0)"),
    (0x0C, ("VFS", 0x888), "pool capacity (expect 0x78)"),
    (0x10, ("REC", 0x000), "the hook's r0: the FS record object pointer"),
    (0x14, ("REC", 0x2A0), "record root node (the installed hook's root test)"),
    (0x18, ("REC", 0x2B0), "record current-directory node"),
    (0x1C, ("REC", 0x29C), "mount branch discriminator (cmp #3 at 0x40032D10)"),
    (0x20, ("REC", 0x038), "record FS-descriptor word 0 (0x4005D658)"),
    (0x24, ("MAGIC", 0), "0x52454144 once the payload has run"),
    (0x28, ("COUNTER", 0), "seed 0x5A5A0000, +1 per invocation"),
    (0x2C, ("INDEX", 0), "saturating snapshot index 0..cap"),
    (0x30, ("LAST", 0), "the last freed node pointer (every invocation)"),
    (0x34, ("PAD", 0), "alignment pad"),
]
TRAILER_END = 0x38


# ---------------------------------------------------------------------------
# Hand encoder (A32, little-endian)
# ---------------------------------------------------------------------------


def enc_ldr_lit(rd, insn_va, lit_va):
    imm = lit_va - (insn_va + 8)
    if not 0 <= imm < 0x1000:
        raise ValueError(f"literal out of range at 0x{insn_va:X}: {imm:#x}")
    return 0xE59F0000 | (rd << 12) | imm


def enc_ldr(rd, rn, imm):
    if not 0 <= imm < 0x1000:
        raise ValueError("ldr imm out of range")
    return 0xE5900000 | (rn << 16) | (rd << 12) | imm


def enc_str(rd, rn, imm):
    if not 0 <= imm < 0x1000:
        raise ValueError("str imm out of range")
    return 0xE5800000 | (rn << 16) | (rd << 12) | imm


def enc_add_imm(rd, rn, imm):
    if not 0 <= imm <= 0xFF:
        raise ValueError("add immediate not encodable here")
    return 0xE2800000 | (rn << 16) | (rd << 12) | imm


def enc_add_reg_lsl(rd, rn, rm, sh):
    return 0xE0800000 | (rn << 16) | (rd << 12) | ((sh & 0x1F) << 7) | rm


def enc_lsl_imm(rd, rm, sh):
    return 0xE1A00000 | (rd << 12) | ((sh & 0x1F) << 7) | rm


def enc_cmp_imm(rn, imm):
    return 0xE3500000 | (rn << 16) | (imm & 0xFFF)


def enc_cmp_reg(rn, rm):
    return 0xE1500000 | (rn << 16) | rm


def enc_branch(insn_va, target, cond):
    delta = target - (insn_va + 8)
    if delta % 4:
        raise ValueError("branch target not word aligned")
    off = delta >> 2
    if not -(1 << 23) <= off < (1 << 23):
        raise ValueError("branch out of range")
    return 0x0A000000 | (cond << 28) | (off & 0xFFFFFF)


LIT_NAMES = ["tail", "C", "I", "L", "OUT", "VFS", "MAGIC"]
LIT_VALUES = [TAIL, COUNTER_VA, INDEX_VA, LAST_VA, OUT, VFS, MAGIC]
LIT_VA = {name: A + 0xFC + 4 * i for i, name in enumerate(LIT_NAMES)}

SNAP_VA = A + 0x9C
TAIL_VA = A + 0xF4               # ldr pc,[pc,#0]
DEAD_VA = A + 0xF8               # unreachable nop
CODE_END = A + 0xFC              # first literal word


def build_image(mutate=None):
    """The payload as [(va, word, note), ...]; `mutate` breaks one property."""
    ins: list[tuple[int, int, str]] = []

    def emit(word, note):
        ins.append((A + 4 * len(ins), word, note))

    # --- counter and last-node (every invocation) -------------------------
    emit(enc_ldr_lit(2, A + 0x00, LIT_VA["C"]), "ldr r2,=&COUNTER")
    emit(enc_ldr(3, 2, 0), "ldr r3,[r2]")
    emit(enc_add_imm(3, 3, 1), "add r3,r3,#1")
    emit(enc_str(3, 2, 0), "str r3,[r2]")
    emit(enc_ldr_lit(2, A + 0x10, LIT_VA["L"]), "ldr r2,=&LAST")
    emit(enc_str(1, 2, 0), "str r1,[r2]")
    # --- index, cap gate, slot address ------------------------------------
    emit(enc_ldr_lit(2, A + 0x18, LIT_VA["I"]), "ldr r2,=&INDEX")
    emit(enc_ldr(3, 2, 0), "ldr r3,[r2]")
    emit(enc_cmp_imm(3, 0 if mutate == "cap" else CAP), "cmp r3,#cap")
    emit(enc_branch(A + 0x24, TAIL_VA, 0x2), "bhs tail")
    emit(enc_add_imm(12, 3, 1), "add r12,r3,#1")
    emit(enc_str(12, 2, 0), "str r12,[r2]           ; INDEX = idx+1")
    if mutate == "addr":
        emit(enc_add_reg_lsl(12, 3, 3, 2), "MUTANT add r12,r3,r3,lsl#2")
    else:
        emit(enc_add_reg_lsl(12, 3, 3, 3), "add r12,r3,r3,lsl#3   ; 9*idx")
    emit(enc_add_reg_lsl(12, 12, 3, 1), "add r12,r12,r3,lsl#1  ; 11*idx")
    emit(enc_lsl_imm(12, 12, 2), "lsl r12,r12,#2         ; 44*idx")
    emit(enc_ldr_lit(3, A + 0x3C, LIT_VA["OUT"]), "ldr r3,=OUT")
    emit(enc_add_reg_lsl(12, 3, 12, 0), "add r12,r3,r12         ; dst")
    emit(enc_cmp_reg(12, 3), "cmp r12,r3             ; dst == OUT ?")
    emit(enc_branch(A + 0x48, SNAP_VA, 0x1), "bne snap")
    # --- trailer block: captured once, at invocation 1 --------------------
    emit(enc_ldr_lit(3, A + 0x4C, LIT_VA["VFS"]), "ldr r3,=VFS")
    for off, slot in ((0x87C, 0x160), (0x880, 0x164), (0x884, 0x168),
                      (0x888, 0x16C)):
        emit(enc_ldr(2, 3, off), f"ldr r2,[r3,#{off:#x}]")
        emit(enc_str(2, 12, slot), f"str r2,[r12,#{slot:#x}]")
    emit(enc_str(0, 12, 0x170), "str r0,[r12,#0x170]    ; rec")
    for noff, slot, note in ((0x2A0, 0x174, "root"), (0x2B0, 0x178, "cwd"),
                             (0x29C, 0x17C, "mount branch"),
                             (0x038, 0x180, "descriptor")):
        emit(enc_ldr(2, 0, noff), f"ldr r2,[r0,#{noff:#x}]  ; rec {note}")
        emit(enc_str(2, 12, slot), f"str r2,[r12,#{slot:#x}]")
    emit(enc_ldr_lit(2, A + 0x94, LIT_VA["MAGIC"]), "ldr r2,=MAGIC")
    emit(enc_str(2, 12, 0x184), "str r2,[r12,#0x184]")
    assert A + 4 * len(ins) == SNAP_VA, hex(A + 4 * len(ins))
    # --- the per-node snapshot -------------------------------------------
    emit(enc_str(1, 12, 0x00), "str r1,[r12]           ; node pointer")
    for soff, noff, _ in NODE_FIELDS[1:]:
        if noff == FREE:
            emit(enc_ldr_lit(3, A + 4 * len(ins), LIT_VA["VFS"]), "ldr r3,=VFS")
            emit(enc_ldr(3, 3, 0x87C), "ldr r3,[r3,#0x87c]     ; free head")
            emit(enc_str(3, 12, soff), f"str r3,[r12,#{soff:#x}]")
        elif mutate == "clobber" and noff == 0x38:
            emit(enc_ldr(3, 1, noff), f"MUTANT ldr r3,[r1,#{noff:#x}]")
            emit(0xE1A0E003, "MUTANT mov lr,r3")
        else:
            emit(enc_ldr(3, 1, noff), f"ldr r3,[r1,#{noff:#x}]")
            emit(enc_str(3, 12, soff), f"str r3,[r12,#{soff:#x}]")
    assert A + 4 * len(ins) == TAIL_VA, hex(A + 4 * len(ins))
    # --- tail-branch ------------------------------------------------------
    emit(0xE59FF000, "ldr pc,[pc,#0]         ; tail-branch")
    emit(0xE320F000, "nop (unreachable)")
    for i, name in enumerate(LIT_NAMES):
        emit(LIT_VALUES[i] if not (mutate == "tail" and name == "tail")
             else INSTALLED_HOOK + 1, f".word {name}")
    assert A + 4 * len(ins) == A + CODE_LEN, hex(A + 4 * len(ins))
    return ins


def image_bytes(ins):
    return b"".join(struct.pack("<I", w) for _, w, _ in ins)


HAND = image_bytes(build_image())
HAND_SHA = hashlib.sha256(HAND).hexdigest()
IMAGE_SHA_PIN = "66e37acf45f10e2806c3623204b3c139868c5b92e7ec78a61266553c655acc43"


# ---------------------------------------------------------------------------
# Tiny A32 subset decoder and interpreter (payload only)
# ---------------------------------------------------------------------------


def decode(va, w):
    """Decode one payload word into a tuple; raise on anything unexpected."""
    if w == 0xE320F000:                               # ARMv7 NOP hint
        return ("nop",)
    if (w >> 25) & 7 == 5:                            # B<cond> (101)
        off = w & 0xFFFFFF
        if off & 0x800000:
            off -= 1 << 24
        return ("b", (w >> 28) & 0xF, va + 8 + 4 * off)
    if (w & 0x0E000000) == 0x04000000:                # single data transfer
        p, u, b, wt, l = ((w >> 24) & 1, (w >> 23) & 1, (w >> 22) & 1,
                          (w >> 21) & 1, (w >> 20) & 1)
        if (p, u, b, wt) != (1, 1, 0, 0):
            raise ValueError(f"unsupported transfer 0x{w:08X} at 0x{va:X}")
        rd, rn, imm = (w >> 12) & 0xF, (w >> 16) & 0xF, w & 0xFFF
        if l and rn == 15:
            return ("ldr_lit", rd, va + 8 + imm)
        return (("ldr" if l else "str"), rd, rn, imm)
    if (w & 0x0E000000) == 0x02000000:                # DP immediate
        opc, s = (w >> 21) & 0xF, (w >> 20) & 1
        rn, rd, imm = (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xFF
        if opc == 0x4 and s == 0:
            return ("addi", rd, rn, imm)
        if opc == 0xA and s == 1 and rd == 0:
            return ("cmpi", rn, imm)
        raise ValueError(f"unsupported DP imm 0x{w:08X} at 0x{va:X}")
    if (w & 0x0E000000) == 0x00000000:                # DP register
        opc, s = (w >> 21) & 0xF, (w >> 20) & 1
        rn, rd, rm = (w >> 16) & 0xF, (w >> 12) & 0xF, w & 0xF
        sh, typ = (w >> 7) & 0x1F, (w >> 5) & 3
        if typ != 0 or (w >> 4) & 1:
            raise ValueError(f"unsupported shift 0x{w:08X} at 0x{va:X}")
        if opc == 0x4 and s == 0:
            return ("addr", rd, rn, rm, sh)
        if opc == 0xD and s == 0 and rn == 0:
            return ("lsl", rd, rm, sh)
        if opc == 0xA and s == 1 and rd == 0:
            return ("cmpr", rn, rm)
        raise ValueError(f"unsupported DP reg 0x{w:08X} at 0x{va:X}")
    raise ValueError(f"undecoded word 0x{w:08X} at 0x{va:X}")


def _cond(cond, n, z, c):
    return {0x0: z, 0x1: not z, 0x2: c, 0x3: not c, 0xE: True}[cond]


def code_ins(ins):
    return [x for x in ins if x[0] < CODE_END]


def mock_memory(rec, node, f0=0x40E60000, u0=0x40E50000):
    """A plausible live state for one invocation (VFS, record, one node)."""
    m = {
        VFS + 0x87C: f0, VFS + 0x880: u0, VFS + 0x884: 0x2A0, VFS + 0x888: 0x78,
        rec + 0x2A0: 0x40E50000, rec + 0x2B0: 0x40E50000,
        rec + 0x29C: 3, rec + 0x38: 0x40032B30,
        COUNTER_VA: SEED, INDEX_VA: 0, LAST_VA: 0,
    }
    for off in range(0, OUT_LEN, 4):
        m[OUT + off] = 0
    for off in (0x00, 0x04, 0x08, 0x0C, 0x20, 0x24, 0x38, 0x6C, 0x70):
        m[node + off] = 0xC0DE0000 + off
    return m


def run_payload(mem, rec, node, ins=None):
    """Interpret the payload with r0=rec, r1=node; stop at the tail LDR pc."""
    image = ins or build_image()
    for va, w, _ in image:
        if va >= CODE_END:            # the literal pool is part of the image
            mem.setdefault(va, w)
    prog = {va: (w, decode(va, w)) for va, w, _ in code_ins(image)}
    r = {i: None for i in range(16)}
    r[0], r[1] = rec, node
    r[13], r[14] = 0x3F00F000, 0x4005C52C
    pc, n, z, c = A, False, False, False
    writes, unset = [], []
    for _ in range(600):
        if pc not in prog:
            raise AssertionError(f"pc left the payload: 0x{pc:X}")
        w, op = prog[pc]
        kind = op[0]
        if kind == "ldr_lit":
            _, rd, addr = op
            if addr not in mem:
                unset.append((pc, addr))
            val = mem.get(addr, 0)
            if rd == 15:
                r[15] = val
                return r, writes, unset
            r[rd] = val
            pc += 4
        elif kind == "ldr":
            _, rd, rn, imm = op
            if r[rn] is None:
                raise AssertionError(f"ldr from unset r{rn} at 0x{pc:X}")
            addr = (r[rn] + imm) & 0xFFFFFFFF
            if addr not in mem:
                unset.append((pc, addr))
            r[rd] = mem.get(addr, 0)
            pc += 4
        elif kind == "str":
            _, rd, rn, imm = op
            if r[rn] is None or r[rd] is None:
                raise AssertionError(f"str with unset operand at 0x{pc:X}")
            addr = (r[rn] + imm) & 0xFFFFFFFF
            mem[addr] = r[rd]
            writes.append((pc, addr, r[rd]))
            pc += 4
        elif kind == "addi":
            _, rd, rn, imm = op
            if r[rn] is None:
                raise AssertionError(f"add from unset r{rn} at 0x{pc:X}")
            r[rd] = (r[rn] + imm) & 0xFFFFFFFF
            pc += 4
        elif kind == "addr":
            _, rd, rn, rm, sh = op
            if r[rn] is None or r[rm] is None:
                raise AssertionError(f"add from unset reg at 0x{pc:X}")
            r[rd] = (r[rn] + (r[rm] << sh)) & 0xFFFFFFFF
            pc += 4
        elif kind == "lsl":
            _, rd, rm, sh = op
            if r[rm] is None:
                raise AssertionError(f"lsl from unset reg at 0x{pc:X}")
            r[rd] = (r[rm] << sh) & 0xFFFFFFFF
            pc += 4
        elif kind == "cmpi":
            _, rn, imm = op
            if r[rn] is None:
                raise AssertionError(f"cmp unset r{rn}")
            n, z, c = _cmp(r[rn], imm)
            pc += 4
        elif kind == "cmpr":
            _, rn, rm = op
            n, z, c = _cmp(r[rn], r[rm])
            pc += 4
        elif kind == "b":
            _, cond, target = op
            pc = target if _cond(cond, n, z, c) else pc + 4
        elif kind == "nop":
            pc += 4
        else:  # pragma: no cover
            raise AssertionError(f"undecoded {kind}")
    raise AssertionError("payload did not tail-branch")


def _cmp(a, b):
    res = (a - b) & 0xFFFFFFFF
    return bool(res & 0x80000000), res == 0, a >= b


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


class Results:
    def __init__(self):
        self.items: list[tuple[str, bool, str]] = []

    def add(self, name, ok, detail=""):
        self.items.append((name, bool(ok), str(detail)))

    @property
    def failed(self):
        return [x for x in self.items if not x[1]]


def word_at(s, va):
    return s.read_u32(s.va_to_off(va))


def img_word(ins, va):
    return dict((v, w) for v, w, _ in ins)[va]


def _all_decode(ins):
    try:
        for va, w, _ in code_ins(ins):
            decode(va, w)
        return True
    except ValueError:
        return False


def structural_checks(ins, blob, census, blob_all):
    """All cheap, mutation-sensitive checks.  `census` is precomputed."""
    R = Results()
    # --- image shape ------------------------------------------------------
    R.add("D3.1 image length", len(blob) == CODE_LEN, hex(len(blob)))
    R.add("D3.2 image SHA-256 matches the pinned digest",
          hashlib.sha256(blob).hexdigest() == IMAGE_SHA_PIN,
          hashlib.sha256(blob).hexdigest()[:16])
    R.add("D3.3 every instruction word decodes", _all_decode(ins),
          "no undecoded word")
    R.add("D3.4 code block tiling", CODE_BLOCKS * 16 >= CODE_LEN
          and CODE_BLOCKS * 16 % 16 == 0, f"{CODE_BLOCKS} blocks")
    R.add("D3.5 output block tiling", OUT_LEN % 16 == 0
          and OUT_LEN // 16 == 26, f"{OUT_LEN // 16} blocks")
    R.add("D3.6 writes above offset 0x400",
          min(A_OFF, OUT_OFF, HOOK_OFF) >= 0x400,
          f"min off 0x{min(A_OFF, OUT_OFF, HOOK_OFF):X}")
    R.add("D3.7 writes stay inside the plan",
          A_OFF + CODE_BLOCKS * 16 <= OUT_OFF
          and OUT_OFF + OUT_LEN <= GAP_HI - REC,
          f"code 0x{A_OFF:X}+0x{CODE_BLOCKS * 16:X}, "
          f"out 0x{OUT_OFF:X}+0x{OUT_LEN:X}")

    # --- literals, branches ----------------------------------------------
    pool = {LIT_VA[n]: LIT_VALUES[i] for i, n in enumerate(LIT_NAMES)}
    lit_bad, targeted = [], set()
    for va, w, _ in code_ins(ins):
        op = decode(va, w)
        if op[0] == "ldr_lit":
            tgt = op[2]
            if tgt not in pool or img_word(ins, tgt) != pool[tgt]:
                lit_bad.append(hex(va))
            else:
                targeted.add(tgt)
    R.add("D7.1 literal addresses and values",
          not lit_bad and targeted == set(pool),
          ",".join(lit_bad) or f"{len(targeted)}/{len(pool)}")
    tail = decode(TAIL_VA, img_word(ins, TAIL_VA))
    R.add("D7.2 tail is ldr pc,[pc,#0] to the installed hook",
          tail[0] == "ldr_lit" and tail[1] == 15 and tail[2] == TAIL_VA + 8
          and img_word(ins, TAIL_VA + 8) == INSTALLED_HOOK
          and INSTALLED_HOOK % 4 == 0, hex(img_word(ins, TAIL_VA + 8)))
    brs = [(va, decode(va, w)) for va, w, _ in code_ins(ins)
           if decode(va, w)[0] == "b"]
    R.add("D7.3 branch targets recomputed from PC+8",
          {(op[2], op[1]) for _, op in brs} == {(TAIL_VA, 0x2), (SNAP_VA, 0x1)},
          str([(hex(v), hex(op[2])) for v, op in brs]))
    b0 = img_word(ins, A + 0x24)
    off = b0 & 0xFFFFFF
    if off & 0x800000:
        off -= 1 << 24
    R.add("D7.4 PC+8 control (PC and PC+4 differ)",
          A + 0x24 + 4 * off != TAIL_VA
          and A + 0x28 + 4 * off != TAIL_VA
          and A + 0x2C + 4 * off == TAIL_VA, "branch rule confirmed")
    R.add("D7.5 dead word is a nop and unreachable",
          img_word(ins, DEAD_VA) == 0xE320F000
          and DEAD_VA not in {op[2] for _, op in brs}, hex(DEAD_VA))

    # --- clobber discipline ----------------------------------------------
    written, bad = set(), []
    for va, w, _ in code_ins(ins):
        op = decode(va, w)
        if op[0] in ("ldr", "ldr_lit", "addi", "addr", "lsl"):
            rd = op[1]
            if rd == 15:
                continue
            written.add(rd)
            if rd not in (2, 3, 12):
                bad.append((hex(va), rd))
    R.add("D3.8 only r2/r3/r12 are written as data", not bad
          and written == {2, 3, 12}, f"written={sorted(written)} bad={bad}")
    R.add("D3.9 r0/r1/lr/sp are never written",
          not (written & {0, 1, 13, 14}), "entry registers preserved")
    R.add("D3.10 no multiple-register transfer / status-register access",
          all((w & 0x0E000000) not in (0x08000000, 0x0A000000 | 0x01000000)
              for _, w, _ in code_ins(ins))
          and all((w & 0x0FBF0FFF) != 0x010F0000 for _, w, _ in code_ins(ins))
          and all((w & 0x0FE00000) != 0x08A00000 for _, w, _ in code_ins(ins)),
          "no ldm/stm/push/pop/mrs/umull")
    R.add("D3.11 the tail ldr pc writes no lr",
          img_word(ins, TAIL_VA) == 0xE59FF000, "0xE59FF000")

    # --- write footprint (one invocation) --------------------------------
    mem = mock_memory(0x413E8000, 0x40E50000)
    regs, writes, unset = run_payload(mem, 0x413E8000, 0x40E50000, ins)
    addrs = [a for _, a, _ in writes]
    R.add("D1.1 stores stay inside the output region",
          bool(addrs) and all(OUT <= a < OUT + OUT_LEN for a in addrs),
          f"{len(addrs)} stores, {len(set(addrs))} addresses")
    R.add("D1.2 slot 0, trailer, counter, index and last are written",
          OUT in addrs and OUT + 0x160 in addrs and COUNTER_VA in addrs
          and INDEX_VA in addrs and LAST_VA in addrs, "all regions touched")
    R.add("D1.3 the tail contract holds (r0/r1/lr/sp intact, pc = hook)",
          regs[0] == 0x413E8000 and regs[1] == 0x40E50000
          and regs[13] == 0x3F00F000 and regs[14] == 0x4005C52C
          and regs[15] == INSTALLED_HOOK, "tail")
    R.add("D1.4 no read of an unwritten address", not unset, str(unset[:2]))
    bases = {decode(v, w)[2] for v, w, _ in code_ins(ins)
             if decode(v, w)[0] == "str"}
    R.add("D1.5 every store base is r2 or r12", bases <= {2, 12},
          f"bases={sorted(bases)}")

    # --- field lists ------------------------------------------------------
    R.add("D1.6 required node fields present",
          [o for _, o, _ in NODE_FIELDS] ==
          [None, 0x00, 0x04, 0x08, 0x0C, 0x20, 0x24, 0x38, 0x6C, 0x70, FREE],
          "next + hook-managed + T-234 tree/cluster/flags + free head")
    R.add("D1.7 trailer word list",
          [t[1][0] for t in TRAILER_WORDS] ==
          ["VFS"] * 4 + ["REC"] * 5 + ["MAGIC", "COUNTER", "INDEX", "LAST",
                                       "PAD"],
          "4 VFS + 5 record + marker/counter/index/last")

    # --- placement --------------------------------------------------------
    R.add("D2.1 A32 entry alignment", A % 4 == 0 and A_OFF % 4 == 2,
          f"A=0x{A:X} off=0x{A_OFF:X}")
    R.add("D2.2 code inside the census gap",
          GAP_LO <= A and A + CODE_LEN <= GAP_HI,
          f"[0x{A:X},0x{A + CODE_LEN:X})")
    R.add("D2.3 code outside the record", A >= REC + 0x400, hex(A - REC))
    R.add("D2.4 code before the pool", A + CODE_BLOCKS * 16 <= POOL_BASE)
    R.add("D2.5 output 64-B aligned (fresh cache line)", OUT % 64 == 0, hex(OUT))
    R.add("D2.6 output inside the gap",
          OUT >= GAP_LO and OUT + OUT_LEN <= GAP_HI,
          f"[0x{OUT:X},0x{OUT + OUT_LEN:X})")
    R.add("D2.7 output disjoint from code", A + CODE_BLOCKS * 16 <= OUT,
          f"code ends 0x{A + CODE_BLOCKS * 16:X}")
    R.add("D2.8 output before the pool", OUT + OUT_LEN <= POOL_BASE)
    R.add("D2.9 trailer inside the output",
          TRAILER + TRAILER_END <= OUT + OUT_LEN, hex(TRAILER))
    R.add("D2.10 window offsets fit uxth", 0x400 <= OUT_OFF
          and OUT_OFF + OUT_LEN - 1 <= 0xFFFF,
          f"0x{OUT_OFF:X}..0x{OUT_OFF + OUT_LEN - 1:X}")
    R.add("D2.11 census: no constant-address access in the extent",
          not census["access"], f"{len(census['access'])} hits")
    R.add("D2.12 census: no chased slot in the extent", not census["chase"])
    R.add("D2.13 census: no indirect target slot in the extent",
          not census["indirect"])
    R.add("D2.14 census: no call argument addresses the extent",
          not census["calls"], str(census["calls"][:2]))
    R.add("D2.15 census: the computed entries are the record-table loads",
          census["computed_ok"], census["computed_detail"])
    R.add("D2.16 census positive control (hook slot and free head seen)",
          census["positive"], "hook slot + free head referenced")
    R.add("D2.17 the T-216 gap is reproduced", census["gap_ok"],
          "gap present")

    # --- an independent literal scan over the whole slice -----------------
    hits = []
    for off, (w,) in enumerate(struct.iter_unpack("<I", blob_all)):
        if A <= w < OUT + OUT_LEN:
            hits.append((off, w))
    R.add("D2.18 no aligned literal in the slice addresses the extent",
          not hits, str([(hex(o), hex(w)) for o, w in hits[:3]]))

    # --- D5 the install plan and the read-back list -----------------------
    writes = [(0x1027, 0x10000 | (A_OFF + 16 * i)) for i in range(CODE_BLOCKS)]
    writes += [(0x1027, 0x10000 | (OUT_OFF + 16 * i))
               for i in range(OUT_LEN // 16)]
    writes += [(0x1027, 0x10000 | HOOK_BLOCK_OFF),
               (0x1027, 0x10000 | HOOK_BLOCK_OFF)]      # install, restore
    reads = [(0x1027, HOOK_BLOCK_OFF), (0x1027, 0x121A),
             (0x1027, A_OFF), (0x1027, A_OFF + (CODE_BLOCKS - 1) * 16),  # stability pair
             (0x1027, 0x3F0)]
    reads += [(0x1027, A_OFF + 16 * i) for i in range(CODE_BLOCKS)]
    reads += [(0x1027, OUT_OFF + 16 * i) for i in range(OUT_LEN // 16)]
    reads += [(0x1027, COUNTER_VA - REC), (0x1027, HOOK_BLOCK_OFF),
              (0x1027, 0x121A), (0x1027, 0x3F0)]
    ops = {op for op, _ in writes + reads}
    R.add("D5.1 the plan uses only 0x1027 (no 0x1021-0x1026, no 0x1025)",
          ops == {0x1027}, str(sorted(hex(o) for o in ops)))
    R.add("D5.2 every write P1 = 0x10000 | offset, offset >= 0x400 and <= 0xFFFF",
          all((p1 >> 16) == 1 and 0x400 <= (p1 & 0xFFFF) <= 0xFFFF
              for _, p1 in writes), f"{len(writes)} writes")
    R.add("D5.3 every write block stays inside the gap",
          all(GAP_LO - REC <= (p1 & 0xFFFF)
              and (p1 & 0xFFFF) + 16 <= GAP_HI - REC
              for _, p1 in writes if (p1 & 0xFFFF) != HOOK_BLOCK_OFF)
          and HOOK_BLOCK_OFF + 16 <= 0x10000,
          f"hook block 0x{HOOK_BLOCK_OFF:X}")
    R.add("D5.4 the read list is inside the window and 16 B long",
          all(0 <= off and off + 16 <= WIN_END - REC for _, off in reads)
          and len([1 for _, off in reads if off == COUNTER_VA - REC]) == 1,
          f"{len(reads)} reads")
    R.add("D5.5 the hook block is 0x122A with the payload at dword 1",
          HOOK_BLOCK_OFF == 0x122A and HOOK_OFF == 0x122E
          and A % 4 == 0, "family write preserves C4 and the neighbours")
    R.add("D5.6 the counter/state read returns four words at 0xD86",
          COUNTER_VA - REC == 0xD86
          and INDEX_VA - REC == 0xD8A and LAST_VA - REC == 0xD8E,
          "counter/index/last/pad in one Send")
    return R


# ---------------------------------------------------------------------------
# The FreeResource walk model (D6)
# ---------------------------------------------------------------------------


def simulate(free_idx, ins=None):
    """Model FreeResource's k=0 walk with the payload as the +0x890 hook."""
    rec = 0x413E8000
    nodes = [0x40E50000 + 0x2A0 * i for i in range(14)]
    m = {}
    for i in range(len(nodes) - 1):
        m[nodes[i]] = nodes[i + 1]
    m[nodes[-1]] = 0
    for i, a in enumerate(nodes):
        m[a + 0x04] = 0x11110000 + i
        m[a + 0x08] = 0x22220000 + i
        m[a + 0x0C] = 0x33330000 + i
        m[a + 0x20] = 0x44440000 + i
        m[a + 0x24] = i + 1
        m[a + 0x38] = 0x5000 + i
        m[a + 0x6C] = rec if i in free_idx else 0xDEAD0000
        m[a + 0x70] = 0x00010001
    f0, u0 = 0x40E60000, nodes[0]
    m[VFS + 0x87C] = f0
    m[VFS + 0x880] = u0
    m[VFS + 0x884] = 0x2A0
    m[VFS + 0x888] = 0x78
    m[rec + 0x2A0] = nodes[0]
    m[rec + 0x2B0] = nodes[0]
    m[rec + 0x29C] = 3
    m[rec + 0x38] = 0x40032B30
    for off in range(0, OUT_LEN, 4):
        m[OUT + off] = 0
    m[COUNTER_VA] = SEED
    in_use = list(nodes)
    free_head = f0
    hooked, snap = [], []
    cur, guard = u0, 0
    while cur and guard < 200:
        guard += 1
        nxt = m[cur]
        if m[cur + 0x6C] == rec:
            run_payload(m, rec, cur, ins)
            hooked.append(cur)
            # the expected slot, read at the instant the payload runs:
            # the in-use next and the current free head are still pre-push
            snap.append([cur if o is None else
                         (m[VFS + 0x87C] if o == FREE else m[cur + o])
                         for _, o, _ in NODE_FIELDS])
            if in_use and in_use[0] == cur:
                in_use.pop(0)
            else:
                in_use.remove(cur)
            m[cur] = free_head
            free_head = cur
            m[VFS + 0x87C] = free_head      # what FreeNode's push writes
        cur = nxt
    return m, nodes, hooked, snap, free_head, f0, u0, rec, in_use


def behaviour_checks(ins=None):
    R = Results()
    ok, detail = True, []
    configs = [("n=0", ()), ("n=1", (0,)), ("n=3", (0, 1, 2)),
               ("n=3 sparse", (0, 2, 3)), ("n=12", tuple(range(12)))]
    for label, frees in configs:
        m, nodes, hooked, snap, free_head, f0, u0, rec, in_use = \
            simulate(set(frees), ins)
        n = len(hooked)
        if m[COUNTER_VA] != SEED + n:
            ok = False
            detail.append(f"{label} counter")
        if m[INDEX_VA] != min(n, CAP):
            ok = False
            detail.append(f"{label} index")
        if m[LAST_VA] != (hooked[-1] if hooked else 0):
            ok = False
            detail.append(f"{label} last")
        if (m[OUT + 0x184] == MAGIC) != (n >= 1):
            ok = False
            detail.append(f"{label} magic")
        if n == 0:
            # the host pre-seeds only the counter; nothing else may move
            if (m[COUNTER_VA] != SEED
                    or any(m[OUT + 4 * k] != 0
                           for k in range(OUT_LEN // 4)
                           if OUT + 4 * k != COUNTER_VA)):
                ok = False
                detail.append(f"{label} untouched block")
        else:
            if m[OUT + 0x160] != f0 or m[OUT + 0x164] != u0:
                ok = False
                detail.append(f"{label} F0/U0")
            if m[OUT + 0x170] != rec or m[OUT + 0x174] != nodes[0]:
                ok = False
                detail.append(f"{label} rec/root")
        for i in range(min(n, CAP)):
            got = [m[OUT + i * SLOT + 4 * k] for k in range(11)]
            if got != snap[i]:
                ok = False
                detail.append(f"{label} slot{i}")
        # the free list must hold the snapshotted nodes in reverse order
        walk, cur = [], free_head
        while cur and cur != f0:
            walk.append(cur)
            cur = m[cur]
        if walk != list(reversed(hooked)):
            ok = False
            detail.append(f"{label} free-chain")
        # the closed ring: node_i's post-push next == node_{i-1} (or F0)
        for i, a in enumerate(hooked):
            want = f0 if i == 0 else hooked[i - 1]
            if m[a] != want:
                ok = False
                detail.append(f"{label} push{i}")
    R.add("D6.1 walk-model simulation (n=0,1,3,sparse,12)", ok,
          ",".join(detail) or "5 configurations")
    m, nodes, hooked, snap, free_head, f0, u0, rec, in_use = \
        simulate(set(range(10)), ins)
    R.add("D6.2 cap behaviour: count all, saturate the index, keep the last",
          m[COUNTER_VA] == SEED + 10 and m[INDEX_VA] == CAP
          and m[LAST_VA] == nodes[9]
          and m[OUT + (CAP - 1) * SLOT] == nodes[CAP - 1], "n=10 > cap=8")
    R.add("D4.1 counter seed is 0x5A5A0000", SEED == 0x5A5A0000, hex(SEED))
    R.add("D6.3 the free-head word closes the ring (slot i -> node i-1)",
          (not hooked) or all(snap[i][10] == (f0 if i == 0 else hooked[i - 1])
                              for i in range(min(len(hooked), CAP))),
          "pre-push free head")
    R.add("D6.4 the in-use next chains the snapshot order",
          len(hooked) < 2 or all(snap[i][1] == hooked[i + 1]
                                 for i in range(min(len(hooked), CAP) - 1)),
          "pre-push in-use next")
    return R


# ---------------------------------------------------------------------------
# clang as the independent second encoder (D7)
# ---------------------------------------------------------------------------


def assemble_with_clang(ins):
    lines = [".syntax unified", ".arm", ".text", ".global _start", "_start:"]
    for va, w, _ in ins:
        if (w >> 25) & 7 == 5:
            off = w & 0xFFFFFF
            if off & 0x800000:
                off -= 1 << 24
            target = va + 8 + 4 * off
            mn = {0x2: "bhs", 0x1: "bne"}[(w >> 28) & 0xF]
            delta = target - va
            expr = (f".+0x{delta:x}" if delta >= 0 else f".-0x{-delta:x}")
            lines.append(f"  {mn} {expr}")
        elif (w & 0x0F7F0000) == 0x051F0000:
            rd = (w >> 12) & 0xF
            lines.append(f"  ldr r{rd},[pc,#0x{w & 0xFFF:x}]")
        else:
            lines.append(f"  .word 0x{w:08x}")
    d = tempfile.mkdtemp(prefix="t245-")
    src, obj = os.path.join(d, "p.s"), os.path.join(d, "p.o")
    with open(src, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    subprocess.run(["clang", "-target", "armv7-none-eabi", "-c", src, "-o", obj],
                   check=True, capture_output=True)
    with open(obj, "rb") as fh:
        elf = fh.read()
    if elf[:4] != b"\x7fELF" or elf[4] != 1 or elf[5] != 1:
        raise ValueError("not a 32-bit little-endian ELF object")
    shoff = struct.unpack_from("<I", elf, 0x20)[0]
    shent = struct.unpack_from("<H", elf, 0x2E)[0]
    shnum = struct.unpack_from("<H", elf, 0x30)[0]
    shstrndx = struct.unpack_from("<H", elf, 0x32)[0]

    def sh(i):
        return struct.unpack_from("<IIIIIIIIII", elf, shoff + i * shent)

    st = sh(shstrndx)
    strtab = elf[st[4]:st[4] + st[5]]
    for i in range(shnum):
        h = sh(i)
        if strtab[h[0]:].split(b"\x00")[0] == b".text":
            if h[5] != CODE_LEN:
                raise ValueError(f".text is 0x{h[5]:X} B, expected 0x{CODE_LEN:X}")
            return elf[h[4]:h[4] + h[5]].hex()
    raise ValueError(".text not found")


# ---------------------------------------------------------------------------
# Census (T-216 method, re-run over the exact extent)
# ---------------------------------------------------------------------------


def census_results():
    wm = t216.WindowMap()
    wm.analyse()
    lo, hi = A, OUT + OUT_LEN

    def hit(a, b):
        return a < hi and lo < b

    out = {
        "access": [a for a in wm.accesses
                   if hit(a["addr"], a["addr"] + max(a["size"], a["span"] or 0))],
        "chase": [c for c in wm.chases if hit(c["slot"], c["slot"] + 4)],
        "indirect": [i for i in wm.indirects
                     if i["slot"] is not None and hit(i["slot"], i["slot"] + 4)],
        "calls": [],
        "positive": False,
        "gap_ok": False,
        "computed_ok": False,
        "computed_detail": "",
    }
    for c in wm.calls:
        for a in c.get("args", []):
            if a.get("kind") == "addr" and hit(a["value"], a["value"] + 4):
                out["calls"].append((c["site"], a["value"]))
                break
    addrs = {a["addr"] for a in wm.accesses}
    out["positive"] = (HOOK_SLOT in addrs and VFS + 0x87C in addrs)
    out["gap_ok"] = (GAP_LO, GAP_HI) in wm.gaps(0x40)
    # The five `computed` entries whose folded base lands in the extent are the
    # record-table loads.  Re-derive the true address from the pinned words:
    #   ldr r3,=VFS ; add r4,r4,#0x2900 ; add r4,r3,r4,lsl#3 ; ldr r0,[r4,#0x15C]
    # with the loop index 0..4 (cmp r4,#5).  True address = VFS+0x14800+0x15C+8k.
    sites = {c["site"] for c in wm.computed if hit(c["base"], c["base"] + 4)}
    pinned = {
        0x4005BF64: 0xE59F300C, 0x4005BF68: 0xE2844C29,
        0x4005BF6C: 0xE0834184, 0x4005BF70: 0xE594015C,
        0x4005BF1C: 0xE3540005,
        0x4005C01C: 0xE59F3010, 0x4005C020: 0xE2844C29,
        0x4005C024: 0xE0834184, 0x4005C028: 0xE594015C,
        0x4005D340: 0xE59F30B4, 0x4005D344: 0xE2852C29,
        0x4005D348: 0xE0832182, 0x4005D34C: 0xE592015C,
    }
    s = xhalf.load_slice("app")
    words_ok = all(word_at(s, va) == w for va, w in pinned.items())
    true_slots = [0x40E631FC + 8 * k for k in range(5)]
    out["computed_ok"] = (sites == {0x4005BF70, 0x4005C028, 0x4005D34C}
                          and words_ok
                          and all(a > WIN_END for a in true_slots))
    out["computed_detail"] = (f"sites={len(sites)} true=0x{true_slots[0]:X}+8k "
                              f"words_ok={words_ok}")
    return out


# ---------------------------------------------------------------------------
# Mutation harness (F63): the checks must be able to fail
# ---------------------------------------------------------------------------


def mutation_failures(mut, census):
    ins = build_image(mut)
    blob = image_bytes(ins)
    R = structural_checks(ins, blob, census, xhalf.load_slice("app").read(0, APP_SIZE))
    B = behaviour_checks(ins)
    return {n for n, ok, _ in R.items + B.items if not ok}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="failures + summary only")
    ap.add_argument("--verbose", action="store_true", help="print every check")
    ap.add_argument("--no-clang", action="store_true", help="skip the clang run")
    args = ap.parse_args()

    try:
        s = xhalf.load_slice("app")
        idx = xhalf.FunctionIndex()
    except xhalf.ArtifactError as exc:
        print(f"SLICE/INDEX ERROR: {exc}", file=sys.stderr)
        return 2
    if s.sha256 != APP_SHA256 or s.size != APP_SIZE:
        print(f"SLICE ERROR: hash/size {s.sha256} / 0x{s.size:X}", file=sys.stderr)
        return 2
    try:
        idx_sha = hashlib.sha256(open(idx.path, "rb").read()).hexdigest()
    except Exception as exc:
        print(f"INDEX ERROR: {exc}", file=sys.stderr)
        return 2
    if idx_sha != INDEX_SHA256:
        print(f"INDEX ERROR: {idx_sha} != {INDEX_SHA256}", file=sys.stderr)
        return 2

    ins = build_image()
    blob = image_bytes(ins)
    census = census_results()
    R = structural_checks(ins, blob, census, s.read(0, s.size))
    B = behaviour_checks()

    # --- dual encoder -----------------------------------------------------
    if not args.no_clang:
        try:
            clang_hex = assemble_with_clang(ins)
        except Exception as exc:
            print(f"FAIL: clang assembler: {exc}", file=sys.stderr)
            return 2
        R.add("D7.6 clang == hand encoder",
              clang_hex == blob.hex(), clang_hex[:16] + "…")
        R.add("D7.7 clang image SHA-256 == hand SHA-256",
              hashlib.sha256(bytes.fromhex(clang_hex)).hexdigest() == HAND_SHA,
              HAND_SHA)
    else:
        R.add("D7.6 clang skipped (--no-clang)", True, "pinned SHA only")

    # --- provenance and firmware pins ------------------------------------
    P = Results()
    P.add("P1 slice SHA-256", True, s.sha256)
    P.add("P2 index SHA-256", True, idx_sha)
    P.add("P3 image SHA-256 pinned", HAND_SHA == IMAGE_SHA_PIN, HAND_SHA)
    pins = {
        # FreeNode's +0x890 contract
        0x4005C514: 0xE5973890, 0x4005C518: 0xE3530000,
        0x4005C520: 0xE1A00008, 0x4005C524: 0xE1A01004,
        0x4005C528: 0xE12FFF33, 0x4005C52C: 0xE2505000,
        0x4005C530: 0xAA000004,
        0x4005C54C: 0xE79A3282,   # ldr r3,[sl,r2,lsl#5]  (in-use head at +0x880)
        0x4005C5A8: 0xE596387C,   # ldr r3,[r6,#0x87c]    (the free head)
        0x4005C5AC: 0xE5843000,   # str r3,[r4]           (node->next = free head)
        0x4005C5B0: 0xE586487C,   # str r4,[r6,#0x87c]    (head = node)
        # the installed hook 0x4005B90C
        0x4005B93C: 0xEB002097, 0x4005B940: 0xE59532A0,
        0x4005B944: 0xE594200C, 0x4005B950: 0xE5D43071,
        0x4005B984: 0xE594306C, 0x4005B988: 0xE59312B0,
        0x4005B9E4: 0xE5942004, 0x4005B9EC: 0xE3A00001,
        # the first stage 0x40063BA0
        0x40063BA8: 0xE5813024, 0x40063BAC: 0xE5913020,
        0x40063BDC: 0xE590208C, 0x40063BE0: 0xE5842020,
        # node fields written by the mount
        0x40032CEC: 0xE5932038, 0x40032CF4: 0xE5832050,
        0x40032CFC: 0xE5C32071, 0x40032D5C: 0xE5C32070,
        0x40032D10: 0xE3510003, 0x40032D14: 0x15C32072,
        0x40032D18: 0xE59462A0, 0x40032D1C: 0xE58462B0,
        0x40032C1C: 0xE58402A0,   # str r0,[r4,#0x2a0]    (the record root)
        # the FS record: 0x14C8 allocation, descriptor word, argument flow
        0x4005D578: 0xE30104C8, 0x4005D57C: 0xE12FFF34,
        0x4005D5B8: 0xEBFEBE0C, 0x4005D658: 0xE5843038,
        0x4005D1D4: 0xE1A04000, 0x4005D2A8: 0xE1A00004,
        0x4005D2AC: 0xE3A01000, 0x4005D680: 0xE59F3048,
        # VFS initializer
        0x4005BE28: 0xE5843884, 0x4005BE30: 0xE5843888,
        0x4005BE38: 0xE584587C, 0x4005BE3C: 0xE584388C,
        0x4005BE48: 0xE5843890,
        # the merged gadget and its two callees (F84-proven words)
        0x40002740: 0xE1A0300E, 0x40002744: 0xEBFFFFC5,
        0x40002748: 0xE1A0E003, 0x4000274C: 0xEAFFFFF3,
        0x40002664: 0xEE070F5A, 0x4000267C: 0xF57FF04F,
        0x40002720: 0xEE070F15, 0x40002724: 0xF57FF04F,
        0x40002728: 0xF57FF06F, 0x4000272C: 0xE12FFF1E,
        # the 0x1027 arms
        0x405CAC94: 0xE1A04825, 0x405CAC98: 0xE1A04804,
        0x405CACA0: 0xE6FF5075, 0x405CAD34: 0xE3540801,
        0x405CAD4C: 0xE0800005, 0x405CAD50: 0xE3A02010,
    }
    bad = [(hex(v), hex(word_at(s, v)), hex(w)) for v, w in pins.items()
           if word_at(s, v) != w]
    P.add("P4 firmware word pins (%d)" % len(pins), not bad, str(bad[:3]))
    P.add("P5 the hook slot family", FAMILY ==
          [0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58], "family")
    P.add("P6 MCR decode: DCCSW / ICIALLU",
          word_at(s, 0x40002664) == 0xEE070F5A      # p15,0,r0,c7,c10,2
          and word_at(s, 0x40002720) == 0xEE070F15,  # p15,0,r0,c7,c5,0
          "DCCSW then ICIALLU")
    P.add("P7 the merged pop target is 0x40002740 (mov r3,lr)", 
          MERGED_GADGET == 0x40002740 and word_at(s, MERGED_GADGET) == 0xE1A0300E,
          "the F84-proven entry")
    P.add("P8 the merged gadget returns +0x2000 (positive)",
          word_at(s, 0x40002668) == 0xE2900101
          and word_at(s, 0x40002674) == 0xE3100A02
          and word_at(s, 0x4000272C) == 0xE12FFF1E, "4 ways x 128 sets")

    # --- mutations --------------------------------------------------------
    expect = {"cap": {"D6.1", "D6.2"}, "addr": {"D6.1"},
              "clobber": {"D3.8", "D3.9"}, "tail": {"D7.1", "D7.2"}}
    for mut, want in expect.items():
        fails = mutation_failures(mut, census)
        hit = any(n.split()[0] == p for n in fails for p in want)
        P.add(f"M mutation '{mut}' caught", hit, f"fails={sorted(fails)[:4]}")

    all_checks = R.items + B.items + P.items
    fails = [x for x in all_checks if not x[1]]
    if args.verbose or not args.check:
        for name, ok, detail in all_checks:
            print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    print(f"T-245 read-out payload: {len(all_checks) - len(fails)}/"
          f"{len(all_checks)} checks PASS; image 0x{CODE_LEN:X} B "
          f"sha256 {HAND_SHA}")
    print(f"  code [0x{A:X},0x{A + CODE_LEN:X}) off [0x{A_OFF:X},"
          f"0x{A_OFF + CODE_LEN:X}); output [0x{OUT:X},0x{OUT + OUT_LEN:X}) "
          f"off [0x{OUT_OFF:X},0x{OUT_OFF + OUT_LEN:X})")
    if fails:
        for name, _, detail in fails:
            print(f"  FAIL: {name}: {detail}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
